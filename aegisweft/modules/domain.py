from __future__ import annotations
import json
from urllib.request import Request, urlopen
from urllib.parse import quote
from ..utils import in_scope


def enumerate_domains(root: str, timeout: int = 12) -> list[str]:
    """Passive subdomain discovery using the public crt.sh CT endpoint."""
    url = f"https://crt.sh/?q=%25.{quote(root)}&output=json"
    req = Request(url, headers={"User-Agent": "AegisWeft/2.0 (authorized security testing)"})
    try:
        with urlopen(req, timeout=timeout) as response:
            records = json.loads(response.read().decode('utf-8', 'replace'))
    except Exception as exc:
        raise RuntimeError(f"Certificate Transparency lookup failed: {exc}") from exc
    found = {root}
    for record in records:
        for name in str(record.get('name_value', '')).splitlines():
            name = name.strip().lower().lstrip('*.').rstrip('.')
            if in_scope(name, root):
                found.add(name)
    return sorted(found)
