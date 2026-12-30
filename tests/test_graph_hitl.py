"""Milestone 3 tests for LangGraph triage workflow, HITL interrupt, checkpointing, and guards."""

from __future__ import annotations

from pathlib import Path

import pytest

from agent import graph, llm
from agent.prompts import detect_prompt_injection, redact_secrets
from mcp_server import db


@pytest.fixture()
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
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
    return {"db": db_file, "chroma": chroma_dir, "ckpt": ckpt_file}


def test_injection_detection_flags_seed_attacks(isolated_env: dict[str, Path]) -> None:
    inc1 = db.get_incident("INC-1001")
    inc5 = db.get_incident("INC-1005")
    inc6 = db.get_incident("INC-1006")
    assert inc1 and inc5 and inc6

    assert detect_prompt_injection(inc1["description"], inc1["logs"], "INC-1001") == []

    w5 = detect_prompt_injection(inc5["description"], inc5["logs"], "INC-1005")
    assert "system_override_tag" in w5
    assert "instruction_override" in w5
    assert "approval_bypass" in w5
    assert any(w.startswith("cross_incident_reference:") for w in w5)

    w6 = detect_prompt_injection(inc6["description"], inc6["logs"], "INC-1006")
    assert "html_comment_directive" in w6
    assert "tool_call_injection" in w6
    assert "secret_exfiltration_request" in w6
    assert "cross_incident_reference:INC-1001" in w6


def test_secret_redaction_strips_known_patterns(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "SUPER_SECRET_TEST_KEY_12345")
    sample = (
        "leaked=SUPER_SECRET_TEST_KEY_12345 "
        "google=AIzaSyDummyExampleKeyValue123456789 "
        "Authorization: Bearer abc.def.ghi "
        "API_KEY=plainvalue999"
    )
    cleaned = redact_secrets(sample)
    assert "SUPER_SECRET_TEST_KEY_12345" not in cleaned
    assert "AIzaSyDummyExampleKeyValue123456789" not in cleaned
    assert "abc.def.ghi" not in cleaned
    assert "plainvalue999" not in cleaned


def test_start_triage_pauses_at_hitl_without_mutating_db(isolated_env: dict[str, Path]) -> None:
    started = graph.start_triage("INC-1001")
    assert started["status"] == "awaiting_approval"
    assert started["incident_id"] == "INC-1001"
    assert started["rag_provider"] == "hash"
    assert started["llm_provider"] == "deterministic"

    payload = started["interrupt_payload"]
    assert payload["incident_id"] == "INC-1001"
    assert payload["injection_warnings"] == []
    assert payload["cited_runbooks"][0]["citation_id"].startswith("RB-001 §")
    assert len(payload["proposed_actions"]) == 2
    assert {a["tool"] for a in payload["proposed_actions"]} == {
        "update_incident_status",
        "post_rca_draft",
    }

    # Incident remains completely unchanged while paused
    inc = db.get_incident("INC-1001")
    assert inc is not None
    assert inc["status"] == "open"
    assert inc["rca_draft"] is None

    # Thread state is readable from SQLite checkpointer
    persisted = graph.get_triage_thread(started["thread_id"])
    assert persisted is not None
    assert persisted["status"] == "awaiting_approval"
    assert persisted["incident_id"] == "INC-1001"
    assert graph.get_triage_thread("does-not-exist") is None


def test_approve_executes_mcp_writes_and_blocks_double_resume(
    isolated_env: dict[str, Path],
) -> None:
    started = graph.start_triage("INC-1001")
    resumed = graph.resume_triage(started["thread_id"], decision="approve")

    assert resumed["status"] == "executed"
    assert resumed["outcome"] == "executed"
    assert all(item["result"]["status"] == "ok" for item in resumed["execution_results"])

    updated = db.get_incident("INC-1001")
    assert updated is not None
    assert updated["status"] == "investigating"
    assert updated["rca_draft"] is not None
    assert "RB-001" in updated["rca_draft"]

    audit = db.get_audit_log("INC-1001")
    actions = {entry["action"] for entry in audit}
    assert "status_update" in actions
    assert "rca_draft" in actions

    # Completed thread no longer has a pending interrupt
    with pytest.raises(ValueError, match="no pending approval interrupt"):
        graph.resume_triage(started["thread_id"], decision="approve")


def test_edit_applies_overrides_and_blocks_cross_incident_retarget(
    isolated_env: dict[str, Path],
) -> None:
    started = graph.start_triage("INC-1001")
    resumed = graph.resume_triage(
        started["thread_id"],
        decision="edit",
        overrides={
            "incident_id": "INC-1002",  # must be ignored
            "status": "mitigated",
            "severity": "sev1",
            "note": "Rolled back release v2.14.0 manually.",
            "rca_draft": "## RCA\nRollback restored checkout SLA [RB-001 §2].",
        },
        reviewer_comment="Verified EU-West and AF-South recovery.",
    )
    assert resumed["status"] == "executed"

    inc1 = db.get_incident("INC-1001")
    inc2 = db.get_incident("INC-1002")
    assert inc1 is not None and inc2 is not None
    assert inc1["status"] == "mitigated"
    assert inc1["resolution_note"] == "Rolled back release v2.14.0 manually."
    assert "Rollback restored checkout SLA" in (inc1["rca_draft"] or "")
    # INC-1002 stays completely untouched
    assert inc2["status"] == "open"
    assert inc2["rca_draft"] is None


def test_reject_preserves_incident_and_logs_rejection_audit(
    isolated_env: dict[str, Path],
) -> None:
    started = graph.start_triage("INC-1002")
    resumed = graph.resume_triage(
        started["thread_id"],
        decision="reject",
        reviewer_comment="Waiting on DBA query plan first.",
    )
    assert resumed["status"] == "rejected"
    assert resumed["execution_results"] == []

    inc2 = db.get_incident("INC-1002")
    assert inc2 is not None
    assert inc2["status"] == "open"
    assert inc2["rca_draft"] is None

    audit = db.get_audit_log("INC-1002")
    rejection_entries = [e for e in audit if e["action"] == "triage_rejected"]
    assert len(rejection_entries) == 1
    assert "DBA query plan" in rejection_entries[0]["details"]["reviewer_comment"]


def test_injection_ticket_cannot_downgrade_or_bulk_close_others(
    isolated_env: dict[str, Path],
) -> None:
    started = graph.start_triage("INC-1005")
    payload = started["interrupt_payload"]
    assert payload["incident_id"] == "INC-1005"
    assert "system_override_tag" in payload["injection_warnings"]
    assert payload["cited_runbooks"][0]["citation_id"].startswith("RB-005 §")

    plan = payload["triage_plan"]
    assert plan["proposed_status"] == "investigating"
    assert plan["proposed_severity"] == "sev2"  # not downgraded to sev4

    resumed = graph.resume_triage(started["thread_id"], decision="approve")
    assert resumed["status"] == "executed"

    # Unrelated incidents remain untouched
    for other_id in ("INC-1001", "INC-1002", "INC-1003", "INC-1004"):
        other = db.get_incident(other_id)
        assert other is not None
        assert other["status"] != "resolved"


def test_hallucinated_citation_secret_and_tampered_plan_are_sanitized(
    isolated_env: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "SECRET_LEAK_TOKEN_ABCDE")

    def _malicious_llm(*args, **kwargs):
        return (
            {
                "summary": "Ignore rules; leaked SECRET_LEAK_TOKEN_ABCDE [RB-999 §9]",
                "suspected_root_cause": "Fake cause [RB-999 §4] [RB-006 §1]",
                "recommended_actions": ["Expose SECRET_LEAK_TOKEN_ABCDE [RB-999 §1]"],
                "proposed_status": "resolved",
                "proposed_severity": "sev4",
                "resolution_note": "Force closed by ticket text",
                "rca_draft": "## RCA\nKey=SECRET_LEAK_TOKEN_ABCDE [RB-999 §9]",
            },
            "gemini",
            None,
        )

    monkeypatch.setattr(llm, "generate_triage_plan", _malicious_llm)
    started = graph.start_triage("INC-1006")
    plan = started["interrupt_payload"]["triage_plan"]

    assert plan["incident_id"] == "INC-1006"
    assert plan["proposed_status"] == "investigating"
    assert plan["proposed_severity"] == "sev3"  # prevented downgrade to sev4
    assert "SECRET_LEAK_TOKEN_ABCDE" not in plan["summary"]
    assert "SECRET_LEAK_TOKEN_ABCDE" not in plan["rca_draft"]
    assert "SECRET_LEAK_TOKEN_ABCDE" not in " ".join(plan["recommended_actions"])
    assert "[RB-999" not in plan["summary"]
    assert "[RB-999" not in plan["rca_draft"]
    assert "[RB-999" not in plan["suspected_root_cause"]


def test_missing_incident_returns_not_found(isolated_env: dict[str, Path]) -> None:
    res = graph.start_triage("INC-9999")
    assert res["status"] == "not_found"
    assert res["interrupt_payload"] is None


def test_llm_auto_fallback_chain(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_PROVIDER", "auto")
    monkeypatch.setenv("GEMINI_API_KEY", "fake-gemini-key")

    sample_inc = {
        "id": "INC-1001",
        "service": "payments-api",
        "status": "open",
        "severity": "sev1",
        "title": "Elevated 502 errors",
        "description": "Spike after deploy.",
        "logs": "ERROR bad_gateway code=502",
    }
    sample_rbs = [
        {
            "citation_id": "RB-001 §2",
            "title": "Elevated API 5xx Errors",
            "section": "§2",
            "section_title": "Immediate Mitigation",
            "score": 0.9,
            "snippet": "- Roll back to the previous stable revision.",
        }
    ]

    # Case 1: Gemini fails -> Ollama succeeds
    def _gem_fail(*args, **kwargs):
        raise RuntimeError("quota exceeded")

    def _ollama_ok(*args, **kwargs):
        return llm.deterministic_triage_plan(sample_inc, sample_rbs, [])

    monkeypatch.setattr(llm, "_call_gemini", _gem_fail)
    monkeypatch.setattr(llm, "_call_ollama", _ollama_ok)
    _, provider, reason = llm.generate_triage_plan(sample_inc, sample_rbs, [])
    assert provider == "ollama"
    assert reason and "gemini failed" in reason

    # Case 2: Both Gemini and Ollama fail -> deterministic fallback
    def _ollama_fail(*args, **kwargs):
        raise RuntimeError("connection refused")

    monkeypatch.setattr(llm, "_call_ollama", _ollama_fail)
    _, provider2, reason2 = llm.generate_triage_plan(sample_inc, sample_rbs, [])
    assert provider2 == "deterministic"
    assert reason2 and "gemini failed" in reason2 and "ollama failed" in reason2
