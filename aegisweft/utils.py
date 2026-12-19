from __future__ import annotations
import ipaddress
import re
from urllib.parse import urlparse


def normalize_domain(value: str) -> str:
    value = value.strip().lower().rstrip('.')
    if '://' in value:
        value = urlparse(value).hostname or ''
    value = value.split('/')[0].split(':')[0]
    if not value or len(value) > 253 or not re.fullmatch(r"[a-z0-9.-]+", value):
        raise ValueError(f"Invalid domain: {value!r}")
    if value.startswith('.') or '..' in value or '.' not in value:
        raise ValueError("Please provide a valid fully-qualified domain name")
    return value


def in_scope(host: str, root: str) -> bool:
    host = (host or '').lower().rstrip('.')
    root = (root or '').lower().rstrip('.')
    return host == root or host.endswith('.' + root)


def valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False
