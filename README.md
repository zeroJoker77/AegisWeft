# AegisWeft

**AegisWeft 2.0.0** is a modular, native-Python reconnaissance framework for authorized penetration testing and controlled lab environments. It combines domain discovery, DNS enumeration, web probing, heuristic technology fingerprinting, bounded same-origin crawling, JavaScript endpoint extraction, TLS/header inspection, and persistent SQLite storage.
> Originally built in 2019 as a simple recon script; rebuilt in 2026 as the modular framework in this repo (v2.0.0).
## Features

- Passive subdomain discovery through Certificate Transparency (`crt.sh`)
- DNS-based subdomain discovery using a small built-in wordlist
- DNS records: A, AAAA, CNAME, MX, NS, TXT and SOA
- IP address discovery
- HTTP/HTTPS probing and HTTP metadata collection
- Heuristic technology fingerprinting using response headers, cookies and HTML/asset markers
- Bounded same-origin web crawler
- HTML links, form actions, script references, `robots.txt` and `sitemap.xml` discovery
- JavaScript asset inspection and same-origin API/route endpoint extraction
- Common-path discovery
- TLS certificate, protocol and cipher inspection
- HTTP security-header analysis
- Per-origin request rate limiting
- Bounded retry handling with exponential backoff and `Retry-After` support for transient failures and HTTP 429/5xx
- SQLite scan history and normalized asset, DNS, web, technology, endpoint, TLS and header records
- JSON, CSV and HTML reports
- Configurable workers, timeout, rate limit, retry count and crawl bounds

> Technology identification is heuristic and evidence-based. It can produce false positives or miss technologies; manually validate findings.

## Requirements

- Python 3.11+
- `dnspython` (installed automatically)

## Installation

```bash
git clone https://github.com/zeroJoker77/AegisWeft.git
cd AegisWeft
python -m venv .venv

# Linux / macOS
source .venv/bin/activate

# Windows PowerShell
# .venv\Scripts\Activate.ps1

python -m pip install -e .
```

## Usage

```bash
aegisweft -t example.com -o reports
```

Or:

```bash
python -m aegisweft -t example.com -o reports
```

### Options

```text
-t, --target       Root domain in scope (required)
-o, --output       Report directory (default: reports)
-w, --wordlist     Subdomain wordlist
--timeout          Network timeout, 1-30 seconds (default: 5)
--workers          Concurrent workers, 1-20 (default: 8)
--rate-limit       Maximum requests/second per origin (default: 2)
--retries          Retry count for transient errors and 429/5xx (0-5; default: 2)
--crawl-depth      Same-origin crawl depth (0-5; default: 2)
--max-pages        Maximum pages per origin (1-200; default: 40)
--db               SQLite path (default: OUTPUT/aegisweft.sqlite3)
--no-passive       Skip Certificate Transparency lookup
--version          Show version
```

Example with conservative pacing:

```bash
aegisweft -t example.com -o ./reports --workers 5 --rate-limit 1 --retries 2 --crawl-depth 2 --max-pages 30
```

## Output

- `aegisweft-report.json` — complete structured scan data
- `assets.csv` — discovered domains and IP addresses
- `index.html` — human-readable report with technologies and endpoints
- `aegisweft.sqlite3` — persistent scan history and normalized records

Each run is stored as a separate scan. SQLite tables include `scans`, `assets`, `dns_records`, `web_services`, `technologies`, `endpoints`, `tls_results`, `security_headers`, and `directory_results`.

## Scope and safety

Use only against domains and systems you own or are explicitly authorized to assess. AegisWeft accepts a root domain as its scope boundary. Crawling and JavaScript endpoint extraction are restricted to the same origin; redirects are not followed. The crawler has configurable depth/page limits, and HTTP requests are paced per origin. Respect written authorization, program rules, and service rate limits. The built-in common-path checks may request potentially sensitive paths; use only with explicit permission.

## Limitations

- Certificate Transparency coverage depends on the availability and response quality of `crt.sh`.
- Technology fingerprinting is heuristic, not a definitive fingerprint.
- JavaScript endpoint extraction uses static pattern matching; it does not execute JavaScript or discover runtime-generated routes.
- The crawler is same-origin only and bounded by depth/page count.
- This is a reconnaissance framework, not an exploitation tool or a full vulnerability scanner.

## Development and tests

```bash
python -m compileall aegisweft
python -m unittest discover -s tests -v
```

## License

MIT. See [LICENSE](LICENSE).
