from __future__ import annotations
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
import socket
from urllib.parse import urlparse
from .modules.domain import enumerate_domains
from .modules.dns import enumerate_dns
from .modules.web import (probe_url, inspect_tls, analyze_headers, discover_paths,
                          crawl_site, RequestPolicy)
from .utils import in_scope


def resolve_ips(host: str) -> list[str]:
    try:
        return sorted({item[4][0] for item in socket.getaddrinfo(host, None)})
    except OSError:
        return []


def run_recon(target: str, wordlist: Path, timeout: float = 5, workers: int = 8, passive: bool = True,
              rate_limit: float = 1.0, retries: int = 2, crawl_depth: int = 2, max_pages: int = 40) -> dict:
    started = datetime.now(timezone.utc).isoformat()
    errors: list[str] = []
    policy = RequestPolicy(rate=rate_limit, retries=retries)
    domains = [target]
    if passive:
        try:
            domains = enumerate_domains(target, int(max(timeout, 3)))
        except Exception as exc:
            errors.append(str(exc))
    candidates = set(domains)
    if wordlist.exists():
        labels = [x.strip().lower() for x in wordlist.read_text(errors='ignore').splitlines()
                  if x.strip() and not x.startswith('#')]
        def check(label):
            host = f"{label}.{target}"
            try:
                socket.getaddrinfo(host, None)
                return host
            except OSError:
                return None
        with ThreadPoolExecutor(max_workers=min(workers, 20)) as pool:
            for result in pool.map(check, labels[:500]):
                if result and in_scope(result, target):
                    candidates.add(result)
    domains = sorted(candidates)
    dns_data = {host: enumerate_dns(host, timeout) for host in domains}
    ip_data = {host: resolve_ips(host) for host in domains}
    urls = [f"{scheme}://{host}" for host in domains for scheme in ("https", "http")]
    web_results = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(probe_url, url, timeout, policy): url for url in urls}
        for future in as_completed(futures):
            try:
                item = future.result()
                if item["status"] is not None:
                    web_results.append(item)
            except Exception as exc:
                errors.append(f"{futures[future]}: {exc}")
    web_results.sort(key=lambda x: x["url"])
    tls_results, headers_results, crawl_results, directory_results = [], [], {}, {}
    paths = ["admin", "login", "api", "swagger", "docs", ".git/HEAD", ".env", "backup", "robots.txt", "sitemap.xml"]
    for item in web_results:
        parsed = urlparse(item["url"])
        if parsed.scheme == "https":
            tls_results.append(inspect_tls(parsed.hostname, timeout=timeout))
        headers_results.append({"url": item["url"], **analyze_headers(item["headers"])})
        crawl_results[item["url"]] = crawl_site(item["url"], timeout, policy, crawl_depth, max_pages)
        directory_results[item["url"]] = discover_paths(item["url"], paths, timeout, policy)
    return {
        "metadata": {"tool": "AegisWeft", "version": "2.0.0", "target": target,
                     "started_at": started, "completed_at": datetime.now(timezone.utc).isoformat(), "errors": errors,
                     "settings": {"workers": workers, "rate_limit_per_origin": rate_limit, "retries": retries,
                                  "crawl_depth": crawl_depth, "max_pages_per_origin": max_pages}},
        "assets": [{"domain": host, "ips": ip_data.get(host, [])} for host in domains],
        "dns": dns_data, "web": web_results, "tls": tls_results,
        "security_headers": headers_results, "crawl": crawl_results, "directories": directory_results,
        "endpoints": {url: result["endpoints"] for url, result in crawl_results.items()},
    }
