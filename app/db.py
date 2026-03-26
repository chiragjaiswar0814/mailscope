from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from typing import Optional

from .config import DB_PATH


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db() -> None:
    with get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS cases (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                label TEXT NOT NULL,
                source_type TEXT NOT NULL,
                raw_headers TEXT,
                raw_body TEXT,
                upload_path TEXT,
                analyst_notes TEXT,
                analysis_json TEXT,
                risk_score INTEGER NOT NULL DEFAULT 0,
                risk_level TEXT NOT NULL DEFAULT 'low',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS case_domains (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id INTEGER NOT NULL,
                domain TEXT NOT NULL,
                suspicious INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                FOREIGN KEY(case_id) REFERENCES cases(id) ON DELETE CASCADE
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_cases_created_at ON cases(created_at)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_cases_risk_level ON cases(risk_level)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_case_domains_domain ON case_domains(domain)")


@dataclass
class CaseRecord:
    id: int
    label: str
    source_type: str
    raw_headers: Optional[str]
    raw_body: Optional[str]
    upload_path: Optional[str]
    analyst_notes: Optional[str]
    analysis: Optional[dict[str, Any]]
    risk_score: int
    risk_level: str
    created_at: str
    updated_at: str


def create_case(
    *,
    label: str,
    source_type: str,
    raw_headers: Optional[str],
    raw_body: Optional[str],
    upload_path: Optional[str],
    analyst_notes: Optional[str],
    analysis: Optional[dict[str, Any]],
    risk_score: int,
    risk_level: str,
    suspicious_domains: set[str],
) -> int:
    now = _utcnow_iso()
    analysis_json = json.dumps(analysis or {}, ensure_ascii=False)

    with get_connection() as conn:
        cur = conn.execute(
            """
            INSERT INTO cases (
                label, source_type, raw_headers, raw_body, upload_path,
                analyst_notes, analysis_json, risk_score, risk_level,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                label,
                source_type,
                raw_headers,
                raw_body,
                upload_path,
                analyst_notes,
                analysis_json,
                int(risk_score),
                risk_level,
                now,
                now,
            ),
        )
        case_id = int(cur.lastrowid)

        _replace_domains(conn, case_id, suspicious_domains)
        return case_id


def update_case_notes(*, case_id: int, analyst_notes: Optional[str]) -> None:
    with get_connection() as conn:
        conn.execute(
            "UPDATE cases SET analyst_notes = ?, updated_at = ? WHERE id = ?",
            (analyst_notes, _utcnow_iso(), int(case_id)),
        )


def update_case_analysis(
    *,
    case_id: int,
    analysis: dict[str, Any],
    risk_score: int,
    risk_level: str,
    suspicious_domains: set[str],
) -> None:
    analysis_json = json.dumps(analysis or {}, ensure_ascii=False)

    with get_connection() as conn:
        conn.execute(
            """
            UPDATE cases
            SET analysis_json = ?, risk_score = ?, risk_level = ?, updated_at = ?
            WHERE id = ?
            """,
            (analysis_json, int(risk_score), risk_level, _utcnow_iso(), int(case_id)),
        )
        _replace_domains(conn, int(case_id), suspicious_domains)


def _replace_domains(conn: sqlite3.Connection, case_id: int, suspicious_domains: set[str]) -> None:
    conn.execute("DELETE FROM case_domains WHERE case_id = ?", (int(case_id),))
    now = _utcnow_iso()

    for dom in sorted({d.lower() for d in suspicious_domains if d}):
        conn.execute(
            "INSERT INTO case_domains(case_id, domain, suspicious, created_at) VALUES (?, ?, 1, ?)",
            (int(case_id), dom, now),
        )


def get_case(case_id: int) -> Optional[CaseRecord]:
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM cases WHERE id = ?", (int(case_id),)).fetchone()
        if not row:
            return None
        return _row_to_case(row)


def list_cases(*, limit: int = 50, risk_level: Optional[str] = None) -> list[CaseRecord]:
    q = "SELECT * FROM cases"
    params: list[Any] = []

    if risk_level:
        q += " WHERE risk_level = ?"
        params.append(risk_level)

    q += " ORDER BY created_at DESC LIMIT ?"
    params.append(int(limit))

    with get_connection() as conn:
        rows = conn.execute(q, params).fetchall()
        return [_row_to_case(r) for r in rows]


def count_cases() -> int:
    with get_connection() as conn:
        return int(conn.execute("SELECT COUNT(1) FROM cases").fetchone()[0])


def risk_distribution() -> dict[str, int]:
    out = {"low": 0, "medium": 0, "high": 0}
    with get_connection() as conn:
        rows = conn.execute("SELECT risk_level, COUNT(1) AS c FROM cases GROUP BY risk_level").fetchall()
        for r in rows:
            lvl = str(r["risk_level"])
            out[lvl] = int(r["c"])
    return out


def common_suspicious_domains(*, limit: int = 8) -> list[tuple[str, int]]:
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT domain, COUNT(1) AS c
            FROM case_domains
            WHERE suspicious = 1
            GROUP BY domain
            ORDER BY c DESC, domain ASC
            LIMIT ?
            """,
            (int(limit),),
        ).fetchall()
        return [(str(r["domain"]), int(r["c"])) for r in rows]


def _row_to_case(row: sqlite3.Row) -> CaseRecord:
    analysis = None
    try:
        analysis = json.loads(row["analysis_json"] or "{}")
    except Exception:
        analysis = {}

    return CaseRecord(
        id=int(row["id"]),
        label=str(row["label"]),
        source_type=str(row["source_type"]),
        raw_headers=row["raw_headers"],
        raw_body=row["raw_body"],
        upload_path=row["upload_path"],
        analyst_notes=row["analyst_notes"],
        analysis=analysis,
        risk_score=int(row["risk_score"] or 0),
        risk_level=str(row["risk_level"] or "low"),
        created_at=str(row["created_at"]),
        updated_at=str(row["updated_at"]),
    )
