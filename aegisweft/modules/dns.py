from __future__ import annotations
import socket
try:
    import dns.resolver
except ImportError:
    dns = None

RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA")


def enumerate_dns(domain: str, timeout: float = 4.0) -> dict:
    results: dict[str, list[str]] = {kind: [] for kind in RECORD_TYPES}
    try:
        results["A"] = sorted({item[4][0] for item in socket.getaddrinfo(domain, None, socket.AF_INET)})
    except OSError:
        pass
    try:
        results["AAAA"] = sorted({item[4][0] for item in socket.getaddrinfo(domain, None, socket.AF_INET6)})
    except OSError:
        pass
    if dns is not None:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = timeout
        for kind in ("CNAME", "MX", "NS", "TXT", "SOA"):
            try:
                results[kind] = sorted(str(answer).strip('"') for answer in resolver.resolve(domain, kind))
            except Exception:
                continue
    return results
