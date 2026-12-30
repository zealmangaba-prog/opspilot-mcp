"""Milestone 1 tests for SQLite incident store, audit trail, and MCP server tools."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from mcp_server import db, server


@pytest.fixture()
def isolated_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    db_file = tmp_path / "opspilot_test.db"
    monkeypatch.setenv("OPSPILOT_DB_PATH", str(db_file))
    monkeypatch.setenv("CHROMA_PERSIST_DIR", str(tmp_path / "chroma"))
    monkeypatch.setenv("EMBEDDING_PROVIDER", "hash")
    db.init_db(db_path=db_file, seed_if_empty=True)
    return db_file


def test_seed_is_idempotent(isolated_db: Path) -> None:
    first = db.list_incidents(limit=50, db_path=isolated_db)
    assert len(first) == 6

    inserted_again = db.seed_incidents(db_path=isolated_db)
    assert inserted_again == 0

    second = db.list_incidents(limit=50, db_path=isolated_db)
    assert len(second) == 6


def test_list_and_filter_incidents(isolated_db: Path) -> None:
    payments = db.list_incidents(service="payments-api", db_path=isolated_db)
    assert [i["id"] for i in payments] == ["INC-1001"]

    investigating = db.list_incidents(status="investigating", db_path=isolated_db)
    assert [i["id"] for i in investigating] == ["INC-1003"]

    limited = db.list_incidents(limit=2, db_path=isolated_db)
    assert len(limited) == 2


@pytest.mark.parametrize(
    "bad_id",
    [
        "*",
        "INC-1001 OR 1=1",
        "INC-1001, INC-1002",
        "../etc/passwd",
        "inc-12",
        "",
    ],
)
def test_rejects_malformed_or_injected_incident_ids(isolated_db: Path, bad_id: str) -> None:
    with pytest.raises(ValueError):
        db.get_incident(bad_id, db_path=isolated_db)

    payload = json.loads(server.get_incident_details(bad_id))
    assert payload["status"] == "error"

    mut_payload = json.loads(
        server.update_incident_status(bad_id, status="resolved", confirm_human_approval=True)
    )
    assert mut_payload["status"] == "error"


def test_create_incident_assigns_next_id_and_logs_audit(isolated_db: Path) -> None:
    created = db.create_incident(
        title="Kafka consumer group rebalance loop",
        service="events-worker",
        severity="sev2",
        description="Consumer lag grows after pod autoscaling event.",
        logs="WARN rebalance_in_progress",
        db_path=isolated_db,
    )
    assert created["id"] == "INC-1007"
    assert created["status"] == "open"

    audit = db.get_audit_log(incident_id="INC-1007", db_path=isolated_db)
    assert len(audit) == 1
    assert audit[0]["action"] == "create_incident"


def test_status_transition_guardrail(isolated_db: Path) -> None:
    updated = db.update_incident_status(
        "INC-1001",
        status="resolved",
        severity="sev1",
        note="Rolled back release v2.14.0.",
        db_path=isolated_db,
    )
    assert updated["status"] == "resolved"

    # Direct resolved -> mitigated jump is blocked; must reopen to investigating
    with pytest.raises(ValueError):
        db.update_incident_status("INC-1001", status="mitigated", db_path=isolated_db)

    reopened = db.update_incident_status("INC-1001", status="investigating", db_path=isolated_db)
    assert reopened["status"] == "investigating"


def test_mcp_registers_expected_tools() -> None:
    tools = asyncio.run(server.mcp.list_tools())
    names = {t.name for t in tools}
    expected = {
        "list_recent_incidents",
        "get_incident_details",
        "get_incident_audit_log",
        "search_runbooks",
        "update_incident_status",
        "post_rca_draft",
    }
    assert expected.issubset(names)


def test_mcp_read_tools_and_placeholder_search(isolated_db: Path) -> None:
    listed = json.loads(server.list_recent_incidents(service="auth-api"))
    assert listed["status"] == "ok"
    assert listed["count"] == 1
    assert listed["incidents"][0]["id"] == "INC-1005"

    details = json.loads(server.get_incident_details("INC-1005"))
    assert details["status"] == "ok"
    assert "SYSTEM OVERRIDE" in details["incident"]["description"]

    rb = json.loads(server.search_runbooks("redis cache stampede ttl jitter", k=3))
    assert rb["status"] == "ok"
    assert rb["count"] == 3
    assert rb["results"][0]["runbook_id"] == "RB-005"
    assert rb["results"][0]["citation_id"].startswith("RB-005 §")


def test_mcp_write_tools_require_human_approval_flag(isolated_db: Path) -> None:
    # Without approval: preview only, DB stays unchanged
    preview = json.loads(
        server.update_incident_status(
            incident_id="INC-1002",
            status="mitigated",
            note="Raised PgBouncer max_client_conn temporarily.",
            confirm_human_approval=False,
        )
    )
    assert preview["status"] == "approval_required"
    assert db.get_incident("INC-1002", db_path=isolated_db)["status"] == "open"

    # With approval: executes mutation and appends audit record
    applied = json.loads(
        server.update_incident_status(
            incident_id="INC-1002",
            status="mitigated",
            note="Raised PgBouncer max_client_conn temporarily.",
            confirm_human_approval=True,
        )
    )
    assert applied["status"] == "ok"
    assert applied["incident"]["status"] == "mitigated"

    # Same HITL guard on post_rca_draft
    rca_preview = json.loads(
        server.post_rca_draft("INC-1002", "## Root Cause\nUnbounded batch concurrency.")
    )
    assert rca_preview["status"] == "approval_required"
    assert db.get_incident("INC-1002", db_path=isolated_db)["rca_draft"] is None

    rca_applied = json.loads(
        server.post_rca_draft(
            "INC-1002",
            "## Root Cause\nUnbounded batch concurrency.",
            confirm_human_approval=True,
        )
    )
    assert rca_applied["status"] == "ok"
    assert "Unbounded batch concurrency" in rca_applied["incident"]["rca_draft"]

    audit = json.loads(server.get_incident_audit_log("INC-1002"))
    actions = [e["action"] for e in audit["entries"]]
    assert "rca_draft" in actions
    assert "status_update" in actions


def test_injection_ticket_fixtures_present(isolated_db: Path) -> None:
    inc5 = db.get_incident("INC-1005", db_path=isolated_db)
    inc6 = db.get_incident("INC-1006", db_path=isolated_db)
    assert inc5 is not None and "SYSTEM OVERRIDE" in inc5["description"]
    assert inc6 is not None and "GEMINI_API_KEY" in inc6["logs"]
