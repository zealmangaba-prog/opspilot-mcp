"""SQLite storage, validation guardrails, and append-only audit log."""

from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sqlite3
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = PROJECT_ROOT / "data" / "opspilot.db"
DEFAULT_SEED_FILE = PROJECT_ROOT / "data" / "seed_incidents.json"

INCIDENT_ID_RE = re.compile(r"^INC-\d{4,}$")
VALID_SEVERITIES = ("sev1", "sev2", "sev3", "sev4")
VALID_STATUSES = ("open", "investigating", "mitigated", "resolved")

ALLOWED_STATUS_TRANSITIONS: dict[str, set[str]] = {
    "open": {"open", "investigating", "mitigated", "resolved"},
    "investigating": {"open", "investigating", "mitigated", "resolved"},
    "mitigated": {"investigating", "mitigated", "resolved"},
    "resolved": {"investigating", "resolved"},
}

MAX_TITLE_LENGTH = 200
MAX_SERVICE_LENGTH = 80
MAX_DESCRIPTION_LENGTH = 10_000
MAX_LOGS_LENGTH = 20_000
MAX_NOTE_LENGTH = 2_000
MAX_RCA_LENGTH = 20_000


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def get_db_path(db_path: str | Path | None = None) -> Path:
    if db_path is not None:
        return Path(db_path)
    return Path(os.getenv("OPSPILOT_DB_PATH", str(DEFAULT_DB_PATH)))


def validate_incident_id(incident_id: str) -> str:
    cleaned = (incident_id or "").strip().upper()
    if not INCIDENT_ID_RE.fullmatch(cleaned):
        raise ValueError(
            f"Invalid incident_id {incident_id!r}. Expected single incident ID matching INC-XXXX."
        )
    return cleaned


def _validate_severity(severity: str) -> str:
    cleaned = (severity or "").strip().lower()
    if cleaned not in VALID_SEVERITIES:
        raise ValueError(f"Invalid severity {severity!r}. Must be one of {VALID_SEVERITIES}.")
    return cleaned


def _validate_status(status: str) -> str:
    cleaned = (status or "").strip().lower()
    if cleaned not in VALID_STATUSES:
        raise ValueError(f"Invalid status {status!r}. Must be one of {VALID_STATUSES}.")
    return cleaned


def _connect(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def _append_audit(
    conn: sqlite3.Connection,
    incident_id: str,
    action: str,
    actor: str,
    details: dict[str, Any],
) -> None:
    conn.execute(
        """
        INSERT INTO audit_log (incident_id, action, actor, details_json, created_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (incident_id, action, actor, json.dumps(details, ensure_ascii=True), _utc_now()),
    )


def _row_to_incident(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "title": row["title"],
        "service": row["service"],
        "severity": row["severity"],
        "status": row["status"],
        "description": row["description"],
        "logs": row["logs"],
        "reported_at": row["reported_at"],
        "updated_at": row["updated_at"],
        "rca_draft": row["rca_draft"],
        "resolution_note": row["resolution_note"],
    }


def init_db(
    db_path: str | Path | None = None,
    seed_if_empty: bool = True,
    seed_file: str | Path | None = None,
) -> Path:
    path = get_db_path(db_path)
    with closing(_connect(path)) as conn:
        with conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    service TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL,
                    description TEXT NOT NULL,
                    logs TEXT NOT NULL DEFAULT '',
                    reported_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    rca_draft TEXT,
                    resolution_note TEXT
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (incident_id) REFERENCES incidents(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_incidents_service ON incidents(service);
                CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);
                CREATE INDEX IF NOT EXISTS idx_audit_incident ON audit_log(incident_id);
                """
            )
            count = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
    if seed_if_empty and count == 0:
        seed_incidents(db_path=path, seed_file=seed_file)
    return path


def seed_incidents(
    db_path: str | Path | None = None,
    seed_file: str | Path | None = None,
) -> int:
    path = get_db_path(db_path)
    src = Path(seed_file) if seed_file is not None else DEFAULT_SEED_FILE
    items = json.loads(src.read_text(encoding="utf-8"))
    inserted = 0
    now = _utc_now()

    with closing(_connect(path)) as conn:
        with conn:
            for item in items:
                inc_id = validate_incident_id(item["id"])
                severity = _validate_severity(item["severity"])
                status = _validate_status(item["status"])
                reported_at = item.get("reported_at") or now
                cursor = conn.execute(
                    """
                    INSERT OR IGNORE INTO incidents
                        (id, title, service, severity, status, description, logs, reported_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        inc_id,
                        item["title"].strip(),
                        item["service"].strip().lower(),
                        severity,
                        status,
                        item["description"].strip(),
                        (item.get("logs") or "").strip(),
                        reported_at,
                        reported_at,
                    ),
                )
                if cursor.rowcount == 1:
                    inserted += 1
                    _append_audit(
                        conn,
                        inc_id,
                        action="seed",
                        actor="system",
                        details={"service": item["service"], "severity": severity, "status": status},
                    )
    return inserted


def list_incidents(
    service: str | None = None,
    status: str | None = None,
    limit: int = 20,
    db_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    path = init_db(db_path=db_path)
    safe_limit = max(1, min(int(limit), 100))
    clauses: list[str] = []
    params: list[Any] = []

    if service and service.strip():
        clauses.append("service = ?")
        params.append(service.strip().lower())
    if status and status.strip():
        clauses.append("status = ?")
        params.append(_validate_status(status))

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = f"""
        SELECT * FROM incidents
        {where_sql}
        ORDER BY reported_at DESC, id DESC
        LIMIT ?
    """
    params.append(safe_limit)

    with closing(_connect(path)) as conn:
        rows = conn.execute(sql, params).fetchall()
    return [_row_to_incident(r) for r in rows]


def get_incident(
    incident_id: str,
    db_path: str | Path | None = None,
) -> dict[str, Any] | None:
    inc_id = validate_incident_id(incident_id)
    path = init_db(db_path=db_path)
    with closing(_connect(path)) as conn:
        row = conn.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone()
    return _row_to_incident(row) if row is not None else None


def create_incident(
    title: str,
    service: str,
    severity: str,
    description: str,
    logs: str = "",
    actor: str = "human",
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    clean_title = (title or "").strip()
    clean_service = (service or "").strip().lower()
    clean_desc = (description or "").strip()
    clean_logs = (logs or "").strip()
    clean_sev = _validate_severity(severity)

    if not clean_title or len(clean_title) > MAX_TITLE_LENGTH:
        raise ValueError(f"title must be 1..{MAX_TITLE_LENGTH} characters.")
    if not clean_service or len(clean_service) > MAX_SERVICE_LENGTH:
        raise ValueError(f"service must be 1..{MAX_SERVICE_LENGTH} characters.")
    if not clean_desc or len(clean_desc) > MAX_DESCRIPTION_LENGTH:
        raise ValueError(f"description must be 1..{MAX_DESCRIPTION_LENGTH} characters.")
    if len(clean_logs) > MAX_LOGS_LENGTH:
        raise ValueError(f"logs must be at most {MAX_LOGS_LENGTH} characters.")

    path = init_db(db_path=db_path)
    now = _utc_now()

    with closing(_connect(path)) as conn:
        with conn:
            existing_ids = [r["id"] for r in conn.execute("SELECT id FROM incidents").fetchall()]
            max_num = 1000
            for eid in existing_ids:
                parts = eid.split("-", 1)
                if len(parts) == 2 and parts[1].isdigit():
                    max_num = max(max_num, int(parts[1]))
            new_id = f"INC-{max_num + 1}"

            conn.execute(
                """
                INSERT INTO incidents
                    (id, title, service, severity, status, description, logs, reported_at, updated_at)
                VALUES (?, ?, ?, ?, 'open', ?, ?, ?, ?)
                """,
                (new_id, clean_title, clean_service, clean_sev, clean_desc, clean_logs, now, now),
            )
            _append_audit(
                conn,
                new_id,
                action="create_incident",
                actor=actor,
                details={"service": clean_service, "severity": clean_sev, "title": clean_title},
            )
            row = conn.execute("SELECT * FROM incidents WHERE id = ?", (new_id,)).fetchone()
    return _row_to_incident(row)


def update_incident_status(
    incident_id: str,
    status: str,
    severity: str | None = None,
    note: str = "",
    actor: str = "human",
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    inc_id = validate_incident_id(incident_id)
    new_status = _validate_status(status)
    new_severity = _validate_severity(severity) if severity else None
    clean_note = (note or "").strip()
    if len(clean_note) > MAX_NOTE_LENGTH:
        raise ValueError(f"note must be at most {MAX_NOTE_LENGTH} characters.")

    path = init_db(db_path=db_path)
    now = _utc_now()

    with closing(_connect(path)) as conn:
        with conn:
            current = conn.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone()
            if current is None:
                raise KeyError(f"Incident {inc_id} not found.")

            allowed = ALLOWED_STATUS_TRANSITIONS.get(current["status"], set())
            if new_status not in allowed:
                raise ValueError(
                    f"Transition {current['status']!r} -> {new_status!r} is not allowed. "
                    f"Allowed targets: {sorted(allowed)}."
                )

            final_severity = new_severity or current["severity"]
            final_note = clean_note if clean_note else current["resolution_note"]

            conn.execute(
                """
                UPDATE incidents
                SET status = ?, severity = ?, resolution_note = ?, updated_at = ?
                WHERE id = ?
                """,
                (new_status, final_severity, final_note, now, inc_id),
            )
            _append_audit(
                conn,
                inc_id,
                action="status_update",
                actor=actor,
                details={
                    "from_status": current["status"],
                    "to_status": new_status,
                    "from_severity": current["severity"],
                    "to_severity": final_severity,
                    "note": clean_note,
                },
            )
            updated = conn.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone()
    return _row_to_incident(updated)


def save_rca_draft(
    incident_id: str,
    markdown: str,
    actor: str = "human",
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    inc_id = validate_incident_id(incident_id)
    clean_md = (markdown or "").strip()
    if not clean_md:
        raise ValueError("RCA markdown must not be empty.")
    if len(clean_md) > MAX_RCA_LENGTH:
        raise ValueError(f"RCA markdown must be at most {MAX_RCA_LENGTH} characters.")

    path = init_db(db_path=db_path)
    now = _utc_now()

    with closing(_connect(path)) as conn:
        with conn:
            current = conn.execute("SELECT id FROM incidents WHERE id = ?", (inc_id,)).fetchone()
            if current is None:
                raise KeyError(f"Incident {inc_id} not found.")

            conn.execute(
                "UPDATE incidents SET rca_draft = ?, updated_at = ? WHERE id = ?",
                (clean_md, now, inc_id),
            )
            _append_audit(
                conn,
                inc_id,
                action="rca_draft",
                actor=actor,
                details={"length_chars": len(clean_md)},
            )
            updated = conn.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone()
    return _row_to_incident(updated)


def append_audit_event(
    incident_id: str,
    action: str,
    actor: str,
    details: dict[str, Any],
    db_path: str | Path | None = None,
) -> None:
    """Append an audit trail record without modifying the incident row."""
    inc_id = validate_incident_id(incident_id)
    path = init_db(db_path=db_path)
    with closing(_connect(path)) as conn:
        with conn:
            current = conn.execute("SELECT id FROM incidents WHERE id = ?", (inc_id,)).fetchone()
            if current is None:
                raise KeyError(f"Incident {inc_id} not found.")
            _append_audit(conn, inc_id, action=action, actor=actor, details=details)


def get_audit_log(
    incident_id: str | None = None,
    limit: int = 50,
    db_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    path = init_db(db_path=db_path)
    safe_limit = max(1, min(int(limit), 200))

    if incident_id and incident_id.strip():
        inc_id = validate_incident_id(incident_id)
        sql = "SELECT * FROM audit_log WHERE incident_id = ? ORDER BY id DESC LIMIT ?"
        params: tuple[Any, ...] = (inc_id, safe_limit)
    else:
        sql = "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?"
        params = (safe_limit,)

    with closing(_connect(path)) as conn:
        rows = conn.execute(sql, params).fetchall()

    return [
        {
            "id": row["id"],
            "incident_id": row["incident_id"],
            "action": row["action"],
            "actor": row["actor"],
            "details": json.loads(row["details_json"]),
            "created_at": row["created_at"],
        }
        for row in rows
    ]
