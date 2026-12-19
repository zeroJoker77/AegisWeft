from __future__ import annotations
import argparse
import sys
from pathlib import Path
from . import __version__
from .engine import run_recon
from .report import write_reports
from .database import save_scan
from .utils import normalize_domain

BANNER = r"""
 ____                                 __        __
|  _ \ ___  ___ ___  _ __  __      __\ \      / /
| |_) / _ \/ __/ _ \| '_ \ \ \ /\ / / \ \ /\ / /
|  _ <  __/ (_| (_) | | | | \ V  V /   \ V  V /
|_| \_\___|\___\___/|_| |_|  \_/\_/     \_/\_/
                 Native Python Recon Framework
"""


def main(argv=None):
    parser = argparse.ArgumentParser(prog="aegisweft", description="Native Python reconnaissance for authorized security testing.")
    parser.add_argument("-t", "--target", required=True, help="Root domain in scope (e.g. example.com)")
    parser.add_argument("-o", "--output", default="reports", help="Output directory (default: reports)")
    parser.add_argument("-w", "--wordlist", default=str(Path(__file__).resolve().parent.parent / "wordlists" / "subdomains.txt"), help="Subdomain wordlist")
    parser.add_argument("--timeout", type=float, default=5.0, help="Network timeout in seconds (1-30; default: 5)")
    parser.add_argument("--workers", type=int, default=8, help="Concurrent workers (1-20; default: 8)")
    parser.add_argument("--rate-limit", type=float, default=2.0, help="Maximum requests per second per origin (default: 2)")
    parser.add_argument("--retries", type=int, default=2, help="Retries for transient errors and HTTP 429/5xx (0-5)")
    parser.add_argument("--crawl-depth", type=int, default=2, help="Same-origin crawl depth (0-5)")
    parser.add_argument("--max-pages", type=int, default=40, help="Maximum pages crawled per origin (1-200)")
    parser.add_argument("--db", default=None, help="SQLite database path (default: OUTPUT/aegisweft.sqlite3)")
    parser.add_argument("--no-passive", action="store_true", help="Skip Certificate Transparency enumeration")
    parser.add_argument("--version", action="version", version=f"AegisWeft {__version__}")
    args = parser.parse_args(argv)
    if not 1 <= args.workers <= 20: parser.error("--workers must be between 1 and 20")
    if not 1 <= args.timeout <= 30: parser.error("--timeout must be between 1 and 30 seconds")
    if not 0.1 <= args.rate_limit <= 20: parser.error("--rate-limit must be between 0.1 and 20 requests/second")
    if not 0 <= args.retries <= 5: parser.error("--retries must be between 0 and 5")
    if not 0 <= args.crawl_depth <= 5: parser.error("--crawl-depth must be between 0 and 5")
    if not 1 <= args.max_pages <= 200: parser.error("--max-pages must be between 1 and 200")
    try:
        target = normalize_domain(args.target)
    except ValueError as exc:
        parser.error(str(exc))
    output = Path(args.output)
    db_path = Path(args.db) if args.db else output / "aegisweft.sqlite3"
    print(BANNER)
    print(f"[+] Target: {target}\n[+] Authorized scope only. Starting AegisWeft v{__version__}.\n")
    data = run_recon(target, Path(args.wordlist), args.timeout, args.workers, not args.no_passive,
                     args.rate_limit, args.retries, args.crawl_depth, args.max_pages)
    report_paths = write_reports(data, output)
    scan_id = save_scan(db_path, data)
    print(f"[+] Discovered assets : {len(data['assets'])}")
    print(f"[+] Web services      : {len(data['web'])}")
    print(f"[+] Technologies      : {sum(len(w.get('technologies', [])) for w in data['web'])}")
    print(f"[+] Crawled pages     : {sum(c.get('pages_crawled', 0) for c in data.get('crawl', {}).values())}")
    print(f"[+] Scan stored       : SQLite scan #{scan_id} ({db_path})")
    print("\n[+] Reports generated:")
    for path in report_paths:
        print(f"    - {path}")
    if data["metadata"]["errors"]:
        for error in data["metadata"]["errors"]:
            print(f"[!] {error}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
