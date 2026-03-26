from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

from .analysis import analyze_email
from .config import SAMPLE_DATA_DIR, UPLOADS_DIR
from .db import count_cases, create_case
from .utils import ensure_dir, safe_filename


def seed_demo_cases() -> None:
    if os.environ.get("MAILSCOPE_DEMO_SEED", "1") != "1":
        return
    if count_cases() > 0:
        return

    ensure_dir(UPLOADS_DIR)

    demos = [
        {
            "label": "Demo: HR portal password reset (suspicious)",
            "source_type": "eml",
            "eml_path": SAMPLE_DATA_DIR / "demo_hr_reset.eml",
            "headers_path": None,
            "body_path": None,
            "notes": "Demo case seeded on first run. Review domains and link patterns.",
        },
        {
            "label": "Demo: Invoice follow-up (medium risk)",
            "source_type": "eml",
            "eml_path": SAMPLE_DATA_DIR / "demo_invoice_followup.eml",
            "headers_path": None,
            "body_path": None,
            "notes": "Demo case seeded on first run. Contains payment language and a shortened link.",
        },
        {
            "label": "Demo: Header-only sample (low risk)",
            "source_type": "headers",
            "eml_path": None,
            "headers_path": SAMPLE_DATA_DIR / "demo_headers_only.txt",
            "body_path": SAMPLE_DATA_DIR / "demo_body_only.txt",
            "notes": "Demo header-only case seeded on first run.",
        },
    ]

    for d in demos:
        raw_headers = _read_text(d.get("headers_path"))
        raw_body = _read_text(d.get("body_path"))
        eml_path = d.get("eml_path")
        eml_bytes = _read_bytes(eml_path)

        upload_path = None
        if eml_path and eml_bytes:
            seeded_name = safe_filename(f"demo_{eml_path.name}")
            target = UPLOADS_DIR / seeded_name
            if not target.exists():
                target.write_bytes(eml_bytes)
            upload_path = seeded_name

        out = analyze_email(raw_headers=raw_headers, eml_bytes=eml_bytes, raw_body=raw_body)

        create_case(
            label=d["label"],
            source_type=d["source_type"],
            raw_headers=raw_headers,
            raw_body=raw_body,
            upload_path=upload_path,
            analyst_notes=d.get("notes"),
            analysis=out.analysis,
            risk_score=out.risk_score,
            risk_level=out.risk_level,
            suspicious_domains=out.suspicious_domains,
        )


def _read_text(p: Optional[Path]) -> Optional[str]:
    if not p:
        return None
    try:
        return p.read_text(encoding="utf-8")
    except Exception:
        return p.read_text(errors="replace")


def _read_bytes(p: Optional[Path]) -> Optional[bytes]:
    if not p:
        return None
    return p.read_bytes()
