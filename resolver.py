"""
resolver.py — reverse DNS lookup with multi-tier fallback and in-memory cache.

Lookup chain (stops at first hit):
  1. socket.gethostbyaddr  (PTR record)
  2. WhoisXML passive DNS  (requires WHOISXML_API_KEY)
  3. RDAP via ARIN bootstrap (redirects to correct RIR)
  4. ip-api.com ISP/AS name (free, 45 req/min)
"""

import socket
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ── Cache ─────────────────────────────────────────────────────────────────────

_cache: dict[str, dict] = {}
_cache_lock = threading.Lock()


def cache_get(ip: str) -> dict | None:
    with _cache_lock:
        return _cache.get(ip)


def cache_set(ip: str, result: dict) -> None:
    with _cache_lock:
        _cache[ip] = result


def cache_snapshot() -> dict[str, dict]:
    """Return a shallow copy of the current cache (ip → result)."""
    with _cache_lock:
        return dict(_cache)


# ── Lookup backends ───────────────────────────────────────────────────────────

def _rdns(ip: str) -> str | None:
    try:
        hostname, _, _ = socket.gethostbyaddr(ip)
        return hostname
    except (socket.herror, socket.gaierror):
        return None


def _whoisxml(ip: str, api_key: str) -> str | None:
    try:
        r = requests.get(
            "https://reverse-ip.whoisxmlapi.com/api/v1",
            params={"apiKey": api_key, "ip": ip},
            timeout=10,
            verify=False,
        )
        if r.status_code == 200:
            records = r.json().get("result", [])
            if records:
                return records[0].get("name")
    except Exception:
        pass
    return None


def _rdap(ip: str) -> str | None:
    try:
        r = requests.get(
            f"https://rdap.arin.net/registry/ip/{ip}",
            headers={"Accept": "application/rdap+json"},
            timeout=10,
            allow_redirects=True,
            verify=False,
        )
        if r.status_code == 200:
            name = r.json().get("name")
            if name:
                return f"[{name}]"
    except Exception:
        pass
    return None


def _ipapi(ip: str) -> str | None:
    try:
        r = requests.get(
            f"http://ip-api.com/json/{ip}",
            params={"fields": "status,isp,org,as"},
            timeout=5,
        )
        if r.status_code == 200:
            d = r.json()
            if d.get("status") == "success":
                name = d.get("isp") or d.get("org") or d.get("as")
                if name:
                    return f"[{name}]"
    except Exception:
        pass
    return None


# ── Main resolve ──────────────────────────────────────────────────────────────

def resolve(ip: str, whoisxml_key: str = "") -> dict:
    """
    Resolve ip → hostname/netname with caching.
    Returns: {"ip": str, "hostname": str|None, "source": str|None}
    """
    cached = cache_get(ip)
    if cached is not None:
        return cached

    hostname = _rdns(ip)
    if hostname:
        result = {"ip": ip, "hostname": hostname, "source": "rdns"}
        cache_set(ip, result)
        return result

    if whoisxml_key:
        hostname = _whoisxml(ip, whoisxml_key)
        if hostname:
            result = {"ip": ip, "hostname": hostname, "source": "passive"}
            cache_set(ip, result)
            return result

    hostname = _rdap(ip)
    if hostname:
        result = {"ip": ip, "hostname": hostname, "source": "rdap"}
        cache_set(ip, result)
        return result

    hostname = _ipapi(ip)
    if hostname:
        result = {"ip": ip, "hostname": hostname, "source": "ip-api"}
        cache_set(ip, result)
        return result

    result = {"ip": ip, "hostname": None, "source": None}
    cache_set(ip, result)
    return result


def resolve_all(ips: set[str], whoisxml_key: str = "", workers: int = 50) -> list[dict]:
    """Resolve a set of IPs concurrently. Returns list sorted by IP."""
    results = []
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futures = {ex.submit(resolve, ip, whoisxml_key): ip for ip in ips}
        for fut in as_completed(futures):
            results.append(fut.result())
    results.sort(key=lambda r: r["ip"])
    return results


def display_name(ip: str) -> str:
    """Return best display name from cache, or raw IP if not cached."""
    cached = cache_get(ip)
    if cached and cached.get("hostname"):
        return cached["hostname"]
    return ip
