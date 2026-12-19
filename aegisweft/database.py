from __future__ import annotations
import json
import sqlite3
from pathlib import Path
from datetime import datetime, timezone

SCHEMA = """
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT NOT NULL, tool_version TEXT NOT NULL,
  started_at TEXT NOT NULL, completed_at TEXT NOT NULL, metadata_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS assets (
  id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  domain TEXT NOT NULL, ips_json TEXT NOT NULL, UNIQUE(scan_id, domain)
);
CREATE TABLE IF NOT EXISTS dns_records (
  id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  domain TEXT NOT NULL, record_type TEXT NOT NULL, value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS web_services (
  id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  url TEXT NOT NULL, status INTEGER, title TEXT, server TEXT, content_type TEXT, details_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS technologies (
  id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  url TEXT NOT NULL, name TEXT NOT NULL, category TEXT, confidence TEXT, evidence_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS endpoints (
  id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  url TEXT NOT NULL, source TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tls_results (
  id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  host TEXT NOT NULL, details_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS security_headers (
  id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  url TEXT NOT NULL, details_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS directory_results (
  id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  base_url TEXT NOT NULL, url TEXT NOT NULL, status INTEGER, content_type TEXT
);
"""


def save_scan(database: Path, data: dict) -> int:
    database.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(database) as conn:
        conn.executescript(SCHEMA)
        meta = data["metadata"]
        cur = conn.execute(
            "INSERT INTO scans(target,tool_version,started_at,completed_at,metadata_json) VALUES(?,?,?,?,?)",
            (meta["target"], meta["version"], meta["started_at"], meta["completed_at"], json.dumps(meta, ensure_ascii=False)),
        )
        scan_id = int(cur.lastrowid)
        for asset in data.get("assets", []):
            conn.execute("INSERT INTO assets(scan_id,domain,ips_json) VALUES(?,?,?)",
                         (scan_id, asset["domain"], json.dumps(asset.get("ips", []))))
        for domain, records in data.get("dns", {}).items():
            for kind, values in records.items():
                for value in values:
                    conn.execute("INSERT INTO dns_records(scan_id,domain,record_type,value) VALUES(?,?,?,?)",
                                 (scan_id, domain, kind, str(value)))
        for web in data.get("web", []):
            conn.execute("INSERT INTO web_services(scan_id,url,status,title,server,content_type,details_json) VALUES(?,?,?,?,?,?,?)",
                         (scan_id, web["url"], web.get("status"), web.get("title"), web.get("server"),
                          web.get("content_type"), json.dumps(web, ensure_ascii=False)))
            for tech in web.get("technologies", []):
                conn.execute("INSERT INTO technologies(scan_id,url,name,category,confidence,evidence_json) VALUES(?,?,?,?,?,?)",
                             (scan_id, web["url"], tech["name"], tech.get("category"), tech.get("confidence"),
                              json.dumps(tech.get("evidence", []), ensure_ascii=False)))
        for base_url, crawl in data.get("crawl", {}).items():
            for endpoint in crawl.get("endpoints", []):
                conn.execute("INSERT INTO endpoints(scan_id,url,source) VALUES(?,?,?)", (scan_id, endpoint, "crawler"))
            for endpoint in crawl.get("javascript_endpoints", []):
                conn.execute("INSERT INTO endpoints(scan_id,url,source) VALUES(?,?,?)", (scan_id, endpoint, "javascript"))
        for item in data.get("tls", []):
            conn.execute("INSERT INTO tls_results(scan_id,host,details_json) VALUES(?,?,?)",
                         (scan_id, item.get("host", ""), json.dumps(item, ensure_ascii=False)))
        for item in data.get("security_headers", []):
            conn.execute("INSERT INTO security_headers(scan_id,url,details_json) VALUES(?,?,?)",
                         (scan_id, item.get("url", ""), json.dumps(item, ensure_ascii=False)))
        for base_url, items in data.get("directories", {}).items():
            for item in items:
                conn.execute("INSERT INTO directory_results(scan_id,base_url,url,status,content_type) VALUES(?,?,?,?,?)",
                             (scan_id, base_url, item.get("url", ""), item.get("status"), item.get("content_type", "")))
        conn.commit()
        return scan_id
