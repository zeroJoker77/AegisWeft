from __future__ import annotations
import re
import socket
import ssl
import threading
import time
from collections import deque
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlparse
from urllib.request import Request, build_opener, HTTPRedirectHandler
from datetime import datetime, timezone

USER_AGENT = "AegisWeft/2.0 (+authorized security testing)"
SECURITY_HEADERS = (
    "strict-transport-security", "content-security-policy", "x-content-type-options",
    "x-frame-options", "referrer-policy", "permissions-policy",
)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class RequestPolicy:
    """Thread-safe per-origin pacing and bounded retry policy for GET requests."""
    def __init__(self, rate: float = 1.0, retries: int = 2, backoff: float = 0.5):
        self.interval = 1.0 / max(rate, 0.05)
        self.retries = max(0, min(retries, 5))
        self.backoff = max(0.1, backoff)
        self._lock = threading.Lock()
        self._next: dict[str, float] = {}

    def wait(self, url: str) -> None:
        origin = f"{urlparse(url).scheme}://{urlparse(url).netloc}".lower()
        with self._lock:
            now = time.monotonic()
            due = self._next.get(origin, now)
            delay = max(0.0, due - now)
            self._next[origin] = max(now, due) + self.interval
        if delay:
            time.sleep(delay)

    def delay(self, attempt: int, headers=None) -> float:
        retry_after = (headers or {}).get("Retry-After")
        if retry_after:
            try:
                return min(10.0, max(0.0, float(retry_after)))
            except ValueError:
                try:
                    dt = parsedate_to_datetime(retry_after)
                    return min(10.0, max(0.0, (dt - datetime.now(timezone.utc)).total_seconds()))
                except Exception:
                    pass
        return min(8.0, self.backoff * (2 ** attempt))


class PageParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.references: set[str] = set()
        self.scripts: set[str] = set()
        self.forms: set[str] = set()
        self.title_parts: list[str] = []
        self.in_title = False
        self.meta: list[tuple[str, str]] = []

    def handle_starttag(self, tag, attrs):
        attrs = {k.lower(): (v or "") for k, v in attrs}
        if tag.lower() == "title":
            self.in_title = True
        for key in ("href", "src", "action"):
            value = attrs.get(key)
            if value:
                self.references.add(value)
                if tag.lower() == "script" and key == "src":
                    self.scripts.add(value)
                if tag.lower() == "form" and key == "action":
                    self.forms.add(value)
        if tag.lower() == "meta":
            name = attrs.get("name") or attrs.get("property")
            content = attrs.get("content")
            if name and content:
                self.meta.append((name.lower(), content[:300]))

    def handle_endtag(self, tag):
        if tag.lower() == "title":
            self.in_title = False

    def handle_data(self, data):
        if self.in_title and data.strip():
            self.title_parts.append(data.strip())


def request(url: str, timeout: float = 5.0, policy: RequestPolicy | None = None, max_bytes: int = 1_500_000):
    """Return (status, headers, body); retries transient failures and 429/5xx only."""
    policy = policy or RequestPolicy(rate=1000, retries=0)
    last_error = "request failed"
    for attempt in range(policy.retries + 1):
        policy.wait(url)
        req = Request(url, headers={"User-Agent": USER_AGENT, "Accept": "text/html,application/javascript,text/plain,*/*"})
        opener = build_opener(NoRedirect)
        try:
            with opener.open(req, timeout=timeout) as response:
                status, headers = response.status, response.headers
                body = response.read(max_bytes).decode("utf-8", "replace")
            if status not in (429,) and status < 500:
                return status, headers, body
            last_error = f"HTTP {status}"
            if attempt < policy.retries:
                time.sleep(policy.delay(attempt, headers))
        except HTTPError as exc:
            headers = exc.headers or {}
            try:
                body = exc.read(min(max_bytes, 200_000)).decode("utf-8", "replace")
            except Exception:
                body = ""
            if exc.code != 429 and exc.code < 500:
                return exc.code, headers, body
            last_error = f"HTTP {exc.code}"
            if attempt < policy.retries:
                time.sleep(policy.delay(attempt, headers))
        except (URLError, OSError, TimeoutError) as exc:
            last_error = str(exc)
            if attempt < policy.retries:
                time.sleep(policy.delay(attempt))
    return None, {}, last_error


def probe_url(url: str, timeout: float = 5.0, policy: RequestPolicy | None = None) -> dict:
    status, headers, body = request(url, timeout, policy)
    title = ""
    if status is not None:
        match = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
        if match:
            title = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", match.group(1))).strip()[:200]
    return {"url": url, "status": status, "title": title, "server": headers.get("Server", ""),
            "content_type": headers.get("Content-Type", ""),
            "headers": {k.lower(): v for k, v in headers.items()},
            "cookies": headers.get_all("Set-Cookie", []) if hasattr(headers, "get_all") else [],
            "technologies": fingerprint_technology({"url": url, "headers": {k.lower(): v for k, v in headers.items()},
                                                       "server": headers.get("Server", ""),
                                                       "cookies": headers.get_all("Set-Cookie", []) if hasattr(headers, "get_all") else []}, body) if status is not None else [],
            "error": body if status is None else None}


def fingerprint_technology(page: dict, body: str = "") -> list[dict]:
    """Heuristic, evidence-backed web technology identification (not definitive)."""
    headers = {str(k).lower(): str(v) for k, v in (page.get("headers") or {}).items()}
    cookies = " ".join(page.get("cookies") or []).lower()
    text = (body or "").lower()
    url = page.get("url", "")
    rules = [
        ("Cloudflare", "CDN / WAF", ["server:cloudflare", "cf-ray", "__cf_bm"]),
        ("Nginx", "Web server", ["server:nginx"]),
        ("Apache", "Web server", ["server:apache"]),
        ("Microsoft IIS", "Web server", ["server:microsoft-iis"]),
        ("PHP", "Runtime", ["x-powered-by:php", "phpsessid"]),
        ("ASP.NET", "Framework", ["x-powered-by:asp.net", "asp.net_sessionid", "__viewstate"]),
        ("Express", "Framework", ["x-powered-by:express", "connect.sid"]),
        ("Laravel", "Framework", ["laravel_session", "x-powered-by:laravel"]),
        ("Django", "Framework", ["csrftoken", "django"]),
        ("WordPress", "CMS", ["/wp-content/", "/wp-includes/", "wp-json"]),
        ("Drupal", "CMS", ["drupal.settings", "/sites/default/"]),
        ("Joomla", "CMS", ["/media/system/js/", "com_content"]),
        ("React", "JavaScript framework", ["__react", "react-dom", "data-reactroot"]),
        ("Next.js", "JavaScript framework", ["/_next/", "__next_data__"]),
        ("Vue.js", "JavaScript framework", ["data-v-app", "__vue__", "vue.runtime"]),
        ("Nuxt", "JavaScript framework", ["/_nuxt/", "__nuxt__"]),
        ("Angular", "JavaScript framework", ["ng-version", "ng-app"]),
        ("jQuery", "JavaScript library", ["jquery", "/jquery.min.js"]),
        ("Bootstrap", "CSS framework", ["bootstrap.min.css", "bootstrap.bundle"]),
    ]
    evidence_text = "\n".join([f"{k}:{v}" for k, v in headers.items()]) + "\n" + cookies + "\n" + text
    found = []
    seen = set()
    for name, category, markers in rules:
        matches = [marker for marker in markers if marker in evidence_text]
        if matches and name not in seen:
            seen.add(name)
            found.append({"name": name, "category": category, "confidence": "high" if len(matches) > 1 else "medium",
                          "evidence": matches[:4]})
    server = page.get("server", "")
    if server and not any(x[0].lower() in server.lower() for x in rules):
        found.append({"name": server[:100], "category": "Server", "confidence": "low", "evidence": [f"server:{server[:100]}"]})
    return found


def inspect_tls(host: str, port: int = 443, timeout: float = 5.0) -> dict:
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                return {"host": host, "port": port, "tls_version": tls.version(),
                        "cipher": tls.cipher()[0] if tls.cipher() else None,
                        "subject": dict(x[0] for x in cert.get("subject", [])),
                        "issuer": dict(x[0] for x in cert.get("issuer", [])),
                        "not_after": cert.get("notAfter"), "verified": True}
    except Exception as exc:
        return {"host": host, "port": port, "verified": False, "error": str(exc)}


def analyze_headers(headers: dict) -> dict:
    normalized = {k.lower(): v for k, v in headers.items()}
    return {"present": {h: normalized[h] for h in SECURITY_HEADERS if h in normalized},
            "missing": [h for h in SECURITY_HEADERS if h not in normalized]}


def discover_paths(base_url: str, paths: list[str], timeout: float = 5.0, policy: RequestPolicy | None = None) -> list[dict]:
    results = []
    for path in paths:
        url = urljoin(base_url.rstrip('/') + '/', path.lstrip('/'))
        status, headers, _ = request(url, timeout, policy, max_bytes=100_000)
        if status is not None and status not in (404, 410):
            results.append({"url": url, "status": status, "content_type": headers.get("Content-Type", "")})
    return results


def _same_origin(candidate: str, origin: str) -> bool:
    a, b = urlparse(candidate), urlparse(origin)
    return a.scheme == b.scheme and a.scheme in ("http", "https") and a.netloc.lower() == b.netloc.lower()


def crawl_site(base_url: str, timeout: float = 5.0, policy: RequestPolicy | None = None,
               max_depth: int = 2, max_pages: int = 40) -> dict:
    """Bounded same-origin crawler; parses HTML and same-origin JavaScript assets."""
    root = urlparse(base_url)
    origin = f"{root.scheme}://{root.netloc}"
    queue = deque([(base_url, 0)])
    visited: set[str] = set()
    endpoints: set[str] = set()
    js_files: set[str] = set()
    js_endpoints: set[str] = set()
    page_records = []
    endpoint_patterns = [
        re.compile(r"[\"'`]((?:https?://[^\s\"'`]+)?/(?:api|graphql|rest|v[0-9]+|auth|oauth)[^\s\"'`<>]*)[\"'`]", re.I),
        re.compile(r"[\"'`]((?:\./|\.\./)?[a-zA-Z0-9_./-]+\.(?:json|php|aspx?)(?:\?[^\"'`]*)?)[\"'`]", re.I),
    ]
    while queue and len(visited) < max_pages:
        url, depth = queue.popleft()
        url = url.split('#', 1)[0]
        if url in visited or not _same_origin(url, origin):
            continue
        visited.add(url)
        status, headers, body = request(url, timeout, policy)
        if status is None or status >= 400:
            continue
        ctype = str(headers.get("Content-Type", "")).lower()
        page_records.append({"url": url, "status": status, "content_type": ctype})
        if "javascript" in ctype or urlparse(url).path.lower().endswith(".js"):
            for pattern in endpoint_patterns:
                for match in pattern.findall(body):
                    candidate = urljoin(url, match)
                    if _same_origin(candidate, origin):
                        js_endpoints.add(candidate)
                        endpoints.add(candidate)
            continue
        if "html" not in ctype and not body.lstrip().lower().startswith(("<!doctype html", "<html")):
            continue
        parser = PageParser()
        try:
            parser.feed(body)
        except Exception:
            pass
        for ref in parser.references:
            absolute = urljoin(url, ref).split('#', 1)[0]
            if _same_origin(absolute, origin):
                endpoints.add(absolute)
                if depth < max_depth and absolute not in visited:
                    # Avoid crawling obvious static assets as HTML pages.
                    if not re.search(r"\.(?:png|jpe?g|gif|svg|ico|css|pdf|zip|woff2?)(?:\?|$)", absolute, re.I):
                        queue.append((absolute, depth + 1))
        for script in parser.scripts:
            absolute = urljoin(url, script).split('#', 1)[0]
            if _same_origin(absolute, origin):
                js_files.add(absolute)
                if absolute not in visited:
                    queue.append((absolute, depth + 1))
        for form in parser.forms:
            absolute = urljoin(url, form)
            if _same_origin(absolute, origin):
                endpoints.add(absolute)
    # Robots and sitemap are useful seed sources and stay same-origin.
    for special in ("robots.txt", "sitemap.xml"):
        special_url = urljoin(origin + "/", special)
        status, _, body = request(special_url, timeout, policy, max_bytes=500_000)
        if status and status < 400:
            if special == "robots.txt":
                for line in body.splitlines():
                    if line.lower().startswith(("allow:", "disallow:")):
                        value = line.split(':', 1)[1].strip()
                        if value.startswith('/'):
                            endpoints.add(urljoin(origin, value))
            else:
                for loc in re.findall(r"<loc>\s*(.*?)\s*</loc>", body, re.I | re.S):
                    candidate = urljoin(origin, loc.strip())
                    if _same_origin(candidate, origin):
                        endpoints.add(candidate)
    return {"pages": page_records, "endpoints": sorted(endpoints), "javascript_files": sorted(js_files),
            "javascript_endpoints": sorted(js_endpoints), "pages_crawled": len(page_records)}


def discover_endpoints(base_url: str, timeout: float = 5.0, policy: RequestPolicy | None = None) -> list[str]:
    """Backward-compatible endpoint discovery wrapper."""
    return crawl_site(base_url, timeout, policy, max_depth=1, max_pages=20)["endpoints"]
