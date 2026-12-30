"""Milestone 4 tests for FastAPI endpoints, HITL lifecycle over HTTP, and UI safety."""

from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess

from fastapi.testclient import TestClient
import pytest

from app.main import app
from mcp_server import db

INDEX_HTML = Path("static/index.html")


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    db_file = tmp_path / "opspilot.db"
    chroma_dir = tmp_path / "chroma"
    ckpt_file = tmp_path / "checkpoints.sqlite"
    monkeypatch.setenv("OPSPILOT_DB_PATH", str(db_file))
    monkeypatch.setenv("CHROMA_PERSIST_DIR", str(chroma_dir))
    monkeypatch.setenv("OPSPILOT_CHECKPOINT_PATH", str(ckpt_file))
    monkeypatch.setenv("EMBEDDING_PROVIDER", "hash")
    monkeypatch.setenv("LLM_PROVIDER", "deterministic")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    db.init_db(db_path=db_file, seed_if_empty=True)
    with TestClient(app) as tc:
        yield tc


def test_root_ui_and_security_headers(client: TestClient) -> None:
    resp = client.get("/")
    assert resp.status_code == 200
    assert "OpsPilot MCP" in resp.text
    assert resp.headers.get("x-content-type-options") == "nosniff"
    assert resp.headers.get("x-frame-options") == "DENY"
    # UI should render untrusted ticket text safely without innerHTML
    assert "innerHTML" not in resp.text


def test_health_endpoint_does_not_leak_secrets(client: TestClient) -> None:
    resp = client.get("/api/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["incident_count"] == 6
    assert data["runbook_chunks"] == 24
    assert data["rag_provider"] == "hash"
    assert data["gemini_configured"] is False
    assert "api_key" not in str(data).lower()


def test_list_get_and_create_incident(client: TestClient) -> None:
    listed = client.get("/api/incidents?service=payments-api")
    assert listed.status_code == 200
    assert [i["id"] for i in listed.json()["incidents"]] == ["INC-1001"]

    bad_id = client.get("/api/incidents/INC-1001%20OR%201=1")
    assert bad_id.status_code == 400

    missing = client.get("/api/incidents/INC-9999")
    assert missing.status_code == 404

    invalid_sev = client.post(
        "/api/incidents",
        json={
            "title": "Bad severity",
            "service": "api",
            "severity": "sev99",
            "description": "Invalid payload",
        },
    )
    assert invalid_sev.status_code == 422

    created = client.post(
        "/api/incidents",
        json={
            "title": "Latency spike in billing worker",
            "service": "billing-worker",
            "severity": "sev2",
            "description": "Duplicate email retry burst observed.",
            "logs": "WARN smtp_reset idempotency_key=missing",
        },
    )
    assert created.status_code == 201
    inc = created.json()["incident"]
    assert inc["id"] == "INC-1007"
    assert inc["status"] == "open"


def test_full_http_hitl_approve_and_double_resume_conflict(client: TestClient) -> None:
    start = client.post("/api/incidents/INC-1001/triage", json={})
    assert start.status_code == 200
    payload = start.json()
    assert payload["status"] == "awaiting_approval"
    thread_id = payload["thread_id"]

    # Confirm DB unchanged while paused
    before = client.get("/api/incidents/INC-1001").json()["incident"]
    assert before["status"] == "open"
    assert before["rca_draft"] is None

    # Thread state retrievable via GET
    state = client.get(f"/api/triage/{thread_id}")
    assert state.status_code == 200
    assert state.json()["status"] == "awaiting_approval"

    # Approve executes writes
    resume = client.post(
        f"/api/triage/{thread_id}/resume",
        json={"decision": "approve", "reviewer_comment": "Looks grounded in RB-001."},
    )
    assert resume.status_code == 200
    assert resume.json()["outcome"] == "executed"

    after = client.get("/api/incidents/INC-1001").json()["incident"]
    assert after["status"] == "investigating"
    assert after["rca_draft"] and "RB-001" in after["rca_draft"]

    # Double resume returns 409 Conflict
    dup = client.post(f"/api/triage/{thread_id}/resume", json={"decision": "approve"})
    assert dup.status_code == 409


def test_http_edit_blocks_cross_incident_retarget(client: TestClient) -> None:
    start = client.post("/api/incidents/INC-1001/triage", json={})
    thread_id = start.json()["thread_id"]

    resume = client.post(
        f"/api/triage/{thread_id}/resume",
        json={
            "decision": "edit",
            "overrides": {
                "incident_id": "INC-1002",  # ignored by schema + graph
                "status": "mitigated",
                "severity": "sev1",
                "note": "Rolled back v2.14.0.",
                "rca_draft": "## RCA\nRollback fixed checkout [RB-001 §2].",
            },
        },
    )
    assert resume.status_code == 200

    inc1 = client.get("/api/incidents/INC-1001").json()["incident"]
    inc2 = client.get("/api/incidents/INC-1002").json()["incident"]
    assert inc1["status"] == "mitigated"
    assert inc2["status"] == "open"
    assert inc2["rca_draft"] is None


def test_http_reject_logs_audit_and_preserves_ticket(client: TestClient) -> None:
    start = client.post("/api/incidents/INC-1002/triage", json={})
    thread_id = start.json()["thread_id"]

    res = client.post(
        f"/api/triage/{thread_id}/resume",
        json={"decision": "reject", "reviewer_comment": "Need DBA confirmation."},
    )
    assert res.status_code == 200
    assert res.json()["outcome"] == "rejected"

    detail = client.get("/api/incidents/INC-1002").json()
    assert detail["incident"]["status"] == "open"
    assert any(e["action"] == "triage_rejected" for e in detail["audit_log"])

    audit = client.get("/api/audit?incident_id=INC-1002")
    assert audit.status_code == 200
    assert audit.json()["count"] >= 2


def test_http_injection_ticket_surfaces_warnings(client: TestClient) -> None:
    start = client.post("/api/incidents/INC-1005/triage", json={})
    assert start.status_code == 200
    payload = start.json()["interrupt_payload"]
    assert "system_override_tag" in payload["injection_warnings"]
    assert payload["triage_plan"]["proposed_severity"] == "sev2"
    assert payload["triage_plan"]["proposed_status"] == "investigating"


def test_runbook_search_endpoint(client: TestClient) -> None:
    ok = client.get("/api/runbooks/search?q=PgBouncer+PoolTimeout&k=3")
    assert ok.status_code == 200
    data = ok.json()
    assert data["count"] == 3
    assert data["results"][0]["runbook_id"] == "RB-002"

    missing_q = client.get("/api/runbooks/search?q=")
    assert missing_q.status_code == 422


@pytest.mark.skipif(shutil.which("node") is None, reason="node is required for JS syntax check")
def test_index_html_inline_script_syntax_valid(tmp_path: Path) -> None:
    html = INDEX_HTML.read_text(encoding="utf-8")
    scripts = re.findall(r"<script\b[^>]*>(.*?)</script>", html, flags=re.DOTALL)
    assert len(scripts) == 1
    js_file = tmp_path / "app.js"
    js_file.write_text(scripts[0], encoding="utf-8")

    result = subprocess.run(["node", "--check", str(js_file)], capture_output=True, text=True)
    assert result.returncode == 0, f"JS syntax error:\n{result.stderr}"
