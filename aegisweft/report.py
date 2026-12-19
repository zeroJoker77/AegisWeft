from __future__ import annotations
import csv
import html
import json
from pathlib import Path


def write_reports(data: dict, output: Path) -> list[Path]:
    output.mkdir(parents=True, exist_ok=True)
    json_path = output / "aegisweft-report.json"
    json_path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    csv_path = output / "assets.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["domain", "ips"])
        writer.writeheader()
        for asset in data["assets"]:
            writer.writerow({"domain": asset["domain"], "ips": ", ".join(asset["ips"])})
    asset_rows = "".join(f"<tr><td>{html.escape(a['domain'])}</td><td>{html.escape(', '.join(a['ips']))}</td></tr>" for a in data["assets"])
    web_rows = "".join(f"<tr><td>{html.escape(w['url'])}</td><td>{w['status']}</td><td>{html.escape(w['title'])}</td><td>{html.escape(w['server'])}</td><td>{html.escape(', '.join(t['name'] for t in w.get('technologies', [])))}</td></tr>" for w in data["web"])
    tech_rows = "".join(f"<li><b>{html.escape(t['name'])}</b> ({html.escape(t.get('category',''))}; {html.escape(t.get('confidence',''))}) — {html.escape(w['url'])}</li>" for w in data["web"] for t in w.get("technologies", []))
    endpoint_rows = "".join(f"<li><code>{html.escape(endpoint)}</code> <small>({html.escape(source)})</small></li>" for base, crawl in data.get("crawl", {}).items() for endpoint in crawl.get("endpoints", []) for source in ["crawler"])
    js_rows = "".join(f"<li><code>{html.escape(endpoint)}</code></li>" for crawl in data.get("crawl", {}).values() for endpoint in crawl.get("javascript_endpoints", []))
    missing = "".join(f"<li>{html.escape(x['url'])}: {html.escape(', '.join(x['missing']))}</li>" for x in data["security_headers"])
    page = f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>AegisWeft Report</title><style>body{{font:15px system-ui;max-width:1150px;margin:40px auto;padding:0 20px;color:#18212b}}h1{{border-bottom:2px solid #263746;padding-bottom:12px}}table{{border-collapse:collapse;width:100%;margin:16px 0 30px}}th,td{{border:1px solid #d8dee5;padding:9px;text-align:left;vertical-align:top}}th{{background:#eef2f6}}code{{background:#f1f3f5;padding:2px 5px;overflow-wrap:anywhere}}li{{margin:5px 0}}.muted{{color:#64748b}}</style></head><body><h1>AegisWeft Reconnaissance Report</h1><p><b>Target:</b> {html.escape(data['metadata']['target'])}</p><p><b>Started:</b> {html.escape(data['metadata']['started_at'])}</p><p class="muted">Heuristic reconnaissance results; manually validate before drawing security conclusions.</p><h2>Discovered Assets</h2><table><tr><th>Domain</th><th>IP addresses</th></tr>{asset_rows}</table><h2>Web Services & Fingerprinting</h2><table><tr><th>URL</th><th>Status</th><th>Title</th><th>Server</th><th>Detected technologies</th></tr>{web_rows}</table><h2>Technology Evidence</h2><ul>{tech_rows}</ul><h2>Discovered Endpoints</h2><ul>{endpoint_rows}</ul><h2>JavaScript Endpoints</h2><ul>{js_rows}</ul><h2>Missing Security Headers</h2><ul>{missing}</ul></body></html>'''
    html_path = output / "index.html"
    html_path.write_text(page, encoding="utf-8")
    return [json_path, csv_path, html_path]
