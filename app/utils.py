from __future__ import annotations

import re
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse


_DOMAIN_RE = re.compile(r"^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def extract_domain_from_email(address: Optional[str]) -> Optional[str]:
    if not address:
        return None
    address = address.strip()
    if "@" not in address:
        return None
    domain = address.rsplit("@", 1)[-1].strip().lower().strip(">")
    if not domain:
        return None
    return domain


def extract_domain_from_url(url: str) -> Optional[str]:
    url = (url or "").strip()
    if not url:
        return None

    if url.startswith("www."):
        url = "http://" + url

    try:
        parsed = urlparse(url)
    except Exception:
        return None

    host = (parsed.hostname or "").lower()
    if not host:
        return None
    return host


def is_ip_host(host: Optional[str]) -> bool:
    if not host:
        return False
    host = host.strip()
    if not _IP_RE.match(host):
        return False
    parts = host.split(".")
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except Exception:
        return False


def safe_filename(name: str) -> str:
    name = (name or "").strip()
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", name)
    name = name.strip("._")
    return name or "upload.eml"


def ensure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
