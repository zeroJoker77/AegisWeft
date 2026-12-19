import tempfile
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
from pathlib import Path
from aegisweft.modules.web import RequestPolicy, fingerprint_technology, crawl_site, _same_origin
from aegisweft.database import save_scan


class AegisWeftTests(unittest.TestCase):
    def test_fingerprint_detects_common_stack(self):
        page = {
            "url": "https://example.test",
            "server": "nginx",
            "headers": {"server": "nginx", "x-powered-by": "PHP/8.2", "content-type": "text/html"},
            "cookies": ["PHPSESSID=abc"],
        }
        found = fingerprint_technology(page, '<script src="/wp-includes/js/jquery.js"></script>')
        names = {item["name"] for item in found}
        self.assertIn("Nginx", names)
        self.assertIn("PHP", names)
        self.assertIn("WordPress", names)
        self.assertIn("jQuery", names)


    def test_same_origin_crawler_extracts_javascript_endpoints(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/":
                    body, ctype = b'<html><script src="/assets/app.js"></script><a href="/about">About</a></html>', "text/html"
                elif self.path == "/assets/app.js":
                    body, ctype = b'fetch("/api/v1/users"); fetch("/graphql");', "application/javascript"
                else:
                    body, ctype = b'<html><title>Lab</title></html>', "text/html"
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.end_headers()
                self.wfile.write(body)
            def log_message(self, *_args):
                pass
        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{server.server_port}"
            result = crawl_site(base, policy=RequestPolicy(rate=100, retries=0), max_depth=2, max_pages=10)
            self.assertTrue(any("/api/v1/users" in item for item in result["javascript_endpoints"]))
            self.assertTrue(any(item.endswith("/assets/app.js") for item in result["javascript_files"]))
            self.assertTrue(any(item.endswith("/about") for item in result["endpoints"]))
        finally:
            server.shutdown()
            thread.join(timeout=2)
            server.server_close()

    def test_origin_check_includes_scheme(self):
        self.assertTrue(_same_origin("https://example.test/a", "https://example.test"))
        self.assertFalse(_same_origin("http://example.test/a", "https://example.test"))

    def test_policy_bounds_retries(self):
        policy = RequestPolicy(rate=2, retries=99)
        self.assertEqual(policy.retries, 5)

    def test_sqlite_persists_scan(self):
        sample = {
            "metadata": {"target": "example.test", "version": "2.0.0", "started_at": "start", "completed_at": "end"},
            "assets": [{"domain": "example.test", "ips": ["192.0.2.1"]}],
            "dns": {"example.test": {"A": ["192.0.2.1"]}},
            "web": [{"url": "https://example.test", "status": 200, "title": "Example", "server": "nginx",
                     "content_type": "text/html", "technologies": [{"name": "Nginx", "category": "Web server", "confidence": "high", "evidence": ["server:nginx"]}]}],
            "crawl": {"https://example.test": {"endpoints": ["https://example.test/api"], "javascript_endpoints": ["https://example.test/api/v1/users"]}},
            "tls": [], "security_headers": [], "directories": {},
        }
        with tempfile.TemporaryDirectory() as temp:
            db = Path(temp) / "scan.sqlite3"
            scan_id = save_scan(db, sample)
            self.assertEqual(scan_id, 1)
            import sqlite3
            with sqlite3.connect(db) as conn:
                self.assertEqual(conn.execute("select count(*) from technologies").fetchone()[0], 1)
                self.assertEqual(conn.execute("select count(*) from endpoints").fetchone()[0], 2)


if __name__ == "__main__":
    unittest.main()
