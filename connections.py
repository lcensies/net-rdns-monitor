#!/usr/bin/env python3
"""
connections.py — list unique network destinations seen on the host.

Pulls events from Loki (tracee), deduplicates IPs, resolves names via
rdns → whoisxml → rdap → ip-api chain, prints a table.

Usage:
    python3 connections.py [--lookback SEC] [--min-count N] [--loki URL] [--json]
"""

import argparse
import json
import os
import time
from collections import Counter

import requests
import urllib3

import resolver

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

LOKI_URL = "http://localhost:3101"
WHOISXML_API_KEY = os.environ.get("WHOISXML_API_KEY", "")


# ── Loki ──────────────────────────────────────────────────────────────────────

def loki_query(loki_url: str, since_ns: int, event_name: str) -> list[dict]:
    query = f'{{job="netmon-tracee",eventName="{event_name}"}}'
    try:
        resp = requests.get(
            f"{loki_url}/loki/api/v1/query_range",
            params={"query": query, "start": str(since_ns), "limit": "500", "direction": "backward"},
            timeout=30,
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
    except Exception as e:
        print(f"[warn] loki query failed ({event_name}): {e}")
        return []


def get_arg(args: list, name: str):
    for a in args:
        if a.get("name") == name:
            return a.get("value")
    return None


def extract_ips(loki_url: str, since_ns: int) -> Counter:
    """Return Counter of dst IPs across all event types."""
    counts: Counter = Counter()

    for ev in loki_query(loki_url, since_ns, "net_tcp_connect"):
        dst = get_arg(ev.get("args", []), "dst")
        if dst:
            counts[dst.strip()] += 1

    for ev in loki_query(loki_url, since_ns, "security_socket_connect"):
        remote = get_arg(ev.get("args", []), "remote_addr")
        if isinstance(remote, dict):
            family = remote.get("sa_family", "")
            if family == "AF_INET":
                ip = remote.get("sin_addr")
            elif family == "AF_INET6":
                ip = remote.get("sin6_addr")
            else:
                ip = None
            if ip:
                counts[ip.strip()] += 1

    for ev in loki_query(loki_url, since_ns, "net_packet_udp"):
        dst = get_arg(ev.get("args", []), "dst")
        if dst:
            counts[dst.strip()] += 1

    return counts


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="List recent unique connections with rDNS")
    parser.add_argument("--loki", default=LOKI_URL)
    parser.add_argument("--lookback", type=int, default=3600,
                        help="Lookback window in seconds (default: 3600)")
    parser.add_argument("--min-count", type=int, default=1,
                        help="Only show IPs seen at least N times (default: 1)")
    parser.add_argument("--whoisxml-key", default=WHOISXML_API_KEY,
                        help="WhoisXML API key (or set WHOISXML_API_KEY env)")
    parser.add_argument("--json", action="store_true", help="Output as JSON")
    args = parser.parse_args()

    since_ns = int((time.time() - args.lookback) * 1e9)

    print(f"Querying Loki ({args.loki}) last {args.lookback}s ...", flush=True)
    counts = extract_ips(args.loki, since_ns)

    if args.min_count > 1:
        counts = Counter({ip: n for ip, n in counts.items() if n >= args.min_count})

    ips = set(counts.keys())
    print(f"Found {len(ips)} unique IPs (min-count={args.min_count}), resolving ...", flush=True)

    results = resolver.resolve_all(ips, whoisxml_key=args.whoisxml_key)
    # attach counts
    for r in results:
        r["count"] = counts[r["ip"]]
    results.sort(key=lambda r: (-r["count"], r["ip"]))

    if args.json:
        print(json.dumps(results, indent=2))
        return

    ip_w  = max((len(r["ip"]) for r in results), default=15) + 2
    cnt_w = 7
    print(f"\n{'COUNT':<{cnt_w}} {'IP':<{ip_w}} {'HOSTNAME':<50} SOURCE")
    print("-" * (cnt_w + ip_w + 60))
    for r in results:
        hostname = r["hostname"] or "—"
        source   = r["source"] or "—"
        print(f'{r["count"]:<{cnt_w}} {r["ip"]:<{ip_w}} {hostname:<50} {source}')
    print(f"\n{len(results)} unique destinations")


if __name__ == "__main__":
    main()
