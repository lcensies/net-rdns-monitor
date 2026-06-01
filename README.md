# net-monitor

Host network monitor using tracee (eBPF) + Loki. Shows TCP/UDP connections and DNS queries. Resolves IPs to hostnames.

## Stack

```
tracee (eBPF) → stdout JSON → promtail → loki
                                            ↑
                              dashboard.py / connections.py
```

**Tracee events:**
- `net_tcp_connect` — outbound TCP: dst IP, port, reverse DNS
- `net_packet_udp` — UDP packets: src/dst, direction
- `net_packet_dns` — DNS questions and answers
- `security_socket_connect` — raw AF_INET/AF_INET6 connects

**Ports:** Loki on `:3101`, tracee metrics on `:3367` (avoids conflicts with other stacks).

## Usage

```sh
make deps        # pip install rich requests urllib3
make up          # start tracee + loki + promtail
make dashboard   # live terminal UI (last 5 min)
make dashboard-1h
make connections # dump unique IPs with resolved names (last hour)
make down
```

## connections.py

```
python3 connections.py [--lookback SEC] [--min-count N] [--loki URL] [--json]
```

`--min-count N` — only show IPs seen at least N times. Useful for filtering noise.

Output columns: `COUNT  IP  HOSTNAME  SOURCE`

## dashboard.py

```
python3 dashboard.py [--lookback SEC] [--refresh SEC] [--loki URL]
```

Two tables (connections top, DNS bottom) + stats sidebar. Refreshes every 3s.
IPs are resolved in background threads and names appear as the cache fills.

## IP resolution chain

`resolver.py` is shared by both tools:

1. PTR record (`socket.gethostbyaddr`)
2. WhoisXML passive DNS (set `WHOISXML_API_KEY` env or `--whoisxml-key`)
3. RDAP via ARIN bootstrap (redirects to correct RIR — RIPE, APNIC, etc.)
4. ip-api.com ISP/AS name (free, 45 req/min)

Results are cached in memory for the process lifetime.

## Config

```
config/
  loki/loki.yml
  promtail/promtail.yml
```

Promtail scrapes the `netmon-tracee` container and extracts `eventName` / `processName` as Loki labels.
