#!/usr/bin/env python3
"""
dashboard.py — live terminal dashboard for tracee network events.

Events tracked:
  net_tcp_connect         — outbound TCP (dst, port, reverse DNS)
  net_packet_udp          — UDP packets (src/dst, direction)
  net_packet_dns          — DNS queries + responses
  security_socket_connect — raw socket connects (AF_INET/AF_INET6 only)

IPs in the connections table are resolved via resolver.py (rdns → rdap → ip-api)
and cached in memory for the lifetime of the dashboard.
"""

import argparse
import json
import os
import sys
import time
import threading
from collections import deque
from datetime import datetime, timezone

import requests
import urllib3
from rich.console import Console
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

import resolver

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

LOKI_URL         = "http://localhost:3101"
REFRESH_INTERVAL = 3
MAX_EVENTS       = 200
DISPLAY_ROWS     = 25


# ── Loki ──────────────────────────────────────────────────────────────────────

def loki_query(since_ns: int, event_name: str) -> list[dict]:
    query = f'{{job="netmon-tracee",eventName="{event_name}"}}'
    try:
        resp = requests.get(
            f"{LOKI_URL}/loki/api/v1/query_range",
            params={"query": query, "start": str(since_ns), "limit": "500"},
            timeout=5,
        )
        resp.raise_for_status()
        events = []
        for stream in resp.json().get("data", {}).get("result", []):
            for _ts, line in stream.get("values", []):
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
        return events
    except Exception:
        return []


def check_loki() -> bool:
    try:
        r = requests.get(f"{LOKI_URL}/ready", timeout=3)
        return r.status_code == 200
    except Exception:
        return False


def get_arg(args: list, name: str):
    for a in args:
        if a.get("name") == name:
            return a.get("value")
    return None


# ── Event parsers ─────────────────────────────────────────────────────────────

def _ts(ev: dict) -> str:
    try:
        dt = datetime.fromtimestamp(ev.get("timestamp", 0) / 1e9, tz=timezone.utc).astimezone()
        return dt.strftime("%H:%M:%S")
    except Exception:
        return "?"


def parse_tcp_connect(ev: dict) -> dict | None:
    args = ev.get("args", [])
    dst  = get_arg(args, "dst")
    if not dst:
        return None
    dst_dns = get_arg(args, "dst_dns") or []
    return {
        "time":     _ts(ev),
        "proc":     ev.get("processName", "?"),
        "pid":      ev.get("hostProcessId", ev.get("processId", "?")),
        "dst":      dst,
        "dst_port": get_arg(args, "dst_port") or "?",
        "dns":      ", ".join(dst_dns) if dst_dns else "",
        "proto":    "TCP",
    }


def parse_udp_packet(ev: dict) -> dict | None:
    args = ev.get("args", [])
    dst  = get_arg(args, "dst")
    if not dst:
        return None
    src      = get_arg(args, "src")
    metadata = get_arg(args, "metadata") or {}
    direction = metadata.get("direction", "?") if isinstance(metadata, dict) else "?"
    return {
        "time":      _ts(ev),
        "proc":      ev.get("processName", "?"),
        "pid":       ev.get("hostProcessId", ev.get("processId", "?")),
        "src":       f"{src}:{get_arg(args, 'src_port')}" if src else "?",
        "dst":       f"{dst}:{get_arg(args, 'dst_port')}",
        "direction": direction,
        "proto":     "UDP",
    }


def parse_dns(ev: dict) -> list[dict]:
    args      = ev.get("args", [])
    proto_dns = get_arg(args, "proto_dns") or {}
    ts        = _ts(ev)
    proc      = ev.get("processName", "?")
    pid       = ev.get("hostProcessId", ev.get("processId", "?"))
    results   = []

    for q in (proto_dns.get("questions") or []):
        name = q.get("name", "")
        if name:
            results.append({"time": ts, "proc": proc, "pid": pid,
                            "direction": "Q", "name": name,
                            "type": q.get("type", "?"), "answer": ""})

    for a in (proto_dns.get("answers") or []):
        name   = a.get("name", "")
        answer = a.get("IP") or a.get("CNAME") or a.get("NS") or a.get("PTR") or a.get("TXT") or ""
        if name:
            results.append({"time": ts, "proc": proc, "pid": pid,
                            "direction": "R", "name": name,
                            "type": a.get("type", "?"), "answer": answer})
    return results


def parse_socket_connect(ev: dict) -> dict | None:
    args   = ev.get("args", [])
    remote = get_arg(args, "remote_addr")
    if not isinstance(remote, dict):
        return None
    family = remote.get("sa_family", "")
    if family == "AF_INET":
        ip, port = remote.get("sin_addr", "?"), remote.get("sin_port", "?")
    elif family == "AF_INET6":
        ip, port = remote.get("sin6_addr", "?"), remote.get("sin6_port", "?")
    else:
        return None
    return {
        "time":     _ts(ev),
        "proc":     ev.get("processName", "?"),
        "pid":      ev.get("hostProcessId", ev.get("processId", "?")),
        "dst":      ip,
        "dst_port": port,
        "family":   family,
        "proto":    "SOCK",
    }


# ── Background resolver ───────────────────────────────────────────────────────

def _resolve_bg(ips: set[str], whoisxml_key: str) -> None:
    """Fire-and-forget: resolve IPs that aren't cached yet."""
    uncached = {ip for ip in ips if resolver.cache_get(ip) is None}
    if uncached:
        resolver.resolve_all(uncached, whoisxml_key=whoisxml_key, workers=20)


# ── Tables ────────────────────────────────────────────────────────────────────

def build_connections_table(tcp_events: deque, udp_events: deque,
                            sock_events: deque) -> Table:
    t = Table(title="[bold cyan]Connections[/]", expand=True,
              show_lines=False, header_style="bold magenta")
    t.add_column("Time",      width=9,  no_wrap=True)
    t.add_column("Proto",     width=6,  no_wrap=True)
    t.add_column("Process",   width=16, no_wrap=True)
    t.add_column("PID",       width=7,  no_wrap=True)
    t.add_column("Dst / Host",          min_width=28)
    t.add_column("Port",      width=7,  no_wrap=True)
    t.add_column("Info",                min_width=16)

    rows = []
    for e in tcp_events:
        # prefer cached resolved name, fall back to raw IP
        display = resolver.display_name(e["dst"])
        info    = e.get("dns", "") or (display if display != e["dst"] else "")
        rows.append(("TCP",  e["time"], e["proc"], str(e["pid"]),
                     display, str(e["dst_port"]), info))
    for e in udp_events:
        rows.append(("UDP",  e["time"], e["proc"], str(e["pid"]),
                     f'{e["src"]} → {e["dst"]}', "", e.get("direction", "")))
    for e in sock_events:
        display = resolver.display_name(e["dst"])
        rows.append(("SOCK", e["time"], e["proc"], str(e["pid"]),
                     display, str(e["dst_port"]), e.get("family", "")))

    rows.sort(key=lambda r: r[1], reverse=True)
    for proto, ts, proc, pid, dst, port, info in rows[:DISPLAY_ROWS]:
        color = {"TCP": "green", "UDP": "yellow", "SOCK": "blue"}.get(proto, "white")
        t.add_row(ts, f"[{color}]{proto}[/]", proc, pid, dst, port, info)
    return t


def build_dns_table(dns_events: deque) -> Table:
    t = Table(title="[bold cyan]DNS[/]", expand=True,
              show_lines=False, header_style="bold magenta")
    t.add_column("Time",    width=9,  no_wrap=True)
    t.add_column("Q/R",     width=4,  no_wrap=True)
    t.add_column("Process", width=16, no_wrap=True)
    t.add_column("Type",    width=6,  no_wrap=True)
    t.add_column("Name",    min_width=28)
    t.add_column("Answer",  min_width=20)

    for e in sorted(dns_events, key=lambda e: e["time"], reverse=True)[:DISPLAY_ROWS]:
        qr_color = "yellow" if e["direction"] == "Q" else "green"
        t.add_row(e["time"], f"[{qr_color}]{e['direction']}[/]",
                  e["proc"], e["type"], e["name"], e["answer"])
    return t


def build_stats_panel(tcp_events: deque, udp_events: deque,
                      dns_events: deque, sock_events: deque,
                      poll_count: int, last_poll: str) -> Panel:
    cached = len(resolver.cache_snapshot())
    lines  = [
        f"[bold]TCP:[/]      {len(tcp_events)}",
        f"[bold]UDP:[/]      {len(udp_events)}",
        f"[bold]DNS:[/]      {len(dns_events)}",
        f"[bold]SOCK:[/]     {len(sock_events)}",
        f"[bold]Resolved:[/] {cached} IPs",
        "",
        f"[dim]Polls:   {poll_count}[/]",
        f"[dim]Last:    {last_poll}[/]",
        f"[dim]Refresh: {REFRESH_INTERVAL}s[/]",
    ]
    return Panel("\n".join(lines), title="[bold]Stats[/]", width=24)


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    global LOKI_URL, REFRESH_INTERVAL

    parser = argparse.ArgumentParser(description="net-monitor dashboard")
    parser.add_argument("--loki",         default="http://localhost:3101")
    parser.add_argument("--refresh",      type=int, default=3,   help="Poll interval (s)")
    parser.add_argument("--lookback",     type=int, default=300, help="Initial history (s)")
    parser.add_argument("--whoisxml-key", default=os.environ.get("WHOISXML_API_KEY", ""),
                        help="WhoisXML API key for passive DNS (or set WHOISXML_API_KEY env)")
    args = parser.parse_args()

    LOKI_URL         = args.loki
    REFRESH_INTERVAL = args.refresh
    whoisxml_key     = args.whoisxml_key

    console = Console()
    if not check_loki():
        console.print(f"[red]✗ Loki not reachable at {LOKI_URL}/ready[/]")
        console.print("  Run: [bold]make up[/]")
        sys.exit(1)
    console.print(f"[green]✓ Loki ready[/]")

    tcp_events  = deque(maxlen=MAX_EVENTS)
    udp_events  = deque(maxlen=MAX_EVENTS)
    dns_events  = deque(maxlen=MAX_EVENTS)
    sock_events = deque(maxlen=MAX_EVENTS)
    seen: set[str] = set()
    poll_count    = 0
    last_poll_str = "—"
    since_ns      = int((time.time() - args.lookback) * 1e9)

    def _eid(ev: dict) -> str:
        return f"{ev.get('timestamp',0)}-{ev.get('threadId',0)}-{ev.get('eventName','')}"

    def poll():
        nonlocal since_ns, poll_count, last_poll_str
        new_since = int(time.time() * 1e9)
        new_ips: set[str] = set()

        for ev in loki_query(since_ns, "net_tcp_connect"):
            if _eid(ev) not in seen:
                seen.add(_eid(ev))
                p = parse_tcp_connect(ev)
                if p:
                    tcp_events.appendleft(p)
                    new_ips.add(p["dst"])

        for ev in loki_query(since_ns, "net_packet_udp"):
            if _eid(ev) not in seen:
                seen.add(_eid(ev))
                p = parse_udp_packet(ev)
                if p:
                    udp_events.appendleft(p)

        for ev in loki_query(since_ns, "net_packet_dns"):
            if _eid(ev) not in seen:
                seen.add(_eid(ev))
                for d in parse_dns(ev):
                    dns_events.appendleft(d)

        for ev in loki_query(since_ns, "security_socket_connect"):
            if _eid(ev) not in seen:
                seen.add(_eid(ev))
                p = parse_socket_connect(ev)
                if p:
                    sock_events.appendleft(p)
                    new_ips.add(p["dst"])

        # resolve new IPs in background — results land in shared cache
        if new_ips:
            threading.Thread(target=_resolve_bg, args=(new_ips, whoisxml_key),
                             daemon=True).start()

        since_ns      = new_since
        poll_count   += 1
        last_poll_str = datetime.now().strftime("%H:%M:%S")

    def render() -> Layout:
        layout = Layout()
        layout.split_column(
            Layout(name="header", size=3),
            Layout(name="body"),
            Layout(name="footer", size=1),
        )
        layout["body"].split_row(
            Layout(name="main",    ratio=5),
            Layout(name="sidebar", ratio=1, minimum_size=26),
        )
        layout["main"].split_column(
            Layout(name="conns"),
            Layout(name="dns"),
        )
        layout["header"].update(
            Panel(Text("🔭  net-monitor  |  tracee → loki", justify="center",
                       style="bold white"), style="on dark_blue")
        )
        layout["conns"].update(build_connections_table(tcp_events, udp_events, sock_events))
        layout["dns"].update(build_dns_table(dns_events))
        layout["sidebar"].update(
            build_stats_panel(tcp_events, udp_events, dns_events, sock_events,
                              poll_count, last_poll_str)
        )
        layout["footer"].update(
            Text(f"  Ctrl-C to quit  |  refresh {REFRESH_INTERVAL}s", style="dim")
        )
        return layout

    poll()
    with Live(render(), console=console, refresh_per_second=1, screen=True) as live:
        try:
            while True:
                time.sleep(REFRESH_INTERVAL)
                poll()
                live.update(render())
        except KeyboardInterrupt:
            pass

    console.print("[dim]bye[/]")


if __name__ == "__main__":
    main()
