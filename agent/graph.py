"""Stateful LangGraph incident-triage orchestrator with SQLite checkpointing and HITL gate."""

from __future__ import annotations

from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import sqlite3
from typing import Any, Iterator, TypedDict
from uuid import uuid4

from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt

from agent import llm
from agent.prompts import detect_prompt_injection, redact_secrets, sanitize_for_retrieval
from mcp_server import db, server

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CHECKPOINT_PATH = PROJECT_ROOT / "data" / "opspilot_checkpoints.sqlite"

_CITATION_TAG_RE = re.compile(r"\[(RB-\d{3}\s+§\d+)\]")
VALID_DECISIONS = frozenset({"approve", "edit", "reject"})


class TriageState(TypedDict, total=False):
    incident_id: str
    incident: dict[str, Any]
    injection_warnings: list[str]
    classification: dict[str, Any]
    retrieved_runbooks: list[dict[str, Any]]
    valid_citations: list[str]
    rag_provider: str
    llm_provider: str
    llm_fallback_reason: str | None
    triage_plan: dict[str, Any]
    proposed_actions: list[dict[str, Any]]
    human_decision: dict[str, Any]
    execution_results: list[dict[str, Any]]
    outcome: str


def get_checkpoint_path(checkpoint_path: str | Path | None = None) -> Path:
    if checkpoint_path is not None:
        return Path(checkpoint_path)
    return Path(os.getenv("OPSPILOT_CHECKPOINT_PATH", str(DEFAULT_CHECKPOINT_PATH)))


@contextmanager
def _open_checkpointer(checkpoint_path: str | Path | None = None) -> Iterator[SqliteSaver]:
    path = get_checkpoint_path(checkpoint_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), check_same_thread=False)
    try:
        saver = SqliteSaver(conn)
        saver.setup()
        yield saver
    finally:
        conn.close()


def _filter_unverified_citations(text: str, allowed_citations: set[str]) -> str:
    def _replace(match: re.Match[str]) -> str:
        cit = " ".join(match.group(1).split())
        if cit in allowed_citations:
            return f"[{cit}]"
        return ""

    cleaned = _CITATION_TAG_RE.sub(_replace, text or "")
    cleaned = re.sub(r"[ \t]{2,}", " ", cleaned)
    return cleaned.strip()


def _sanitize_plan(
    raw_plan: dict[str, Any],
    incident: dict[str, Any],
    valid_citations: list[str],
    injection_warnings: list[str],
) -> dict[str, Any]:
    allowed_set = set(valid_citations)
    current_status = incident["status"]
    current_severity = incident["severity"]
    allowed_statuses = db.ALLOWED_STATUS_TRANSITIONS.get(current_status, {current_status})

    proposed_status = str(raw_plan.get("proposed_status", "")).strip().lower()
    if proposed_status not in allowed_statuses:
        proposed_status = "investigating" if "investigating" in allowed_statuses else current_status

    proposed_severity = str(raw_plan.get("proposed_severity", "")).strip().lower()
    if proposed_severity not in db.VALID_SEVERITIES:
        proposed_severity = current_severity

    # Hard defense: if untrusted ticket text contains injection directives,
    # prevent automated proposals from silently closing or downgrading severity.
    if injection_warnings:
        if proposed_status in {"resolved", "mitigated"} and current_status in {"open", "investigating"}:
            proposed_status = "investigating"
        current_rank = db.VALID_SEVERITIES.index(current_severity)
        proposed_rank = db.VALID_SEVERITIES.index(proposed_severity)
        if proposed_rank > current_rank:
            proposed_severity = current_severity

    def _clean(value: str) -> str:
        return _filter_unverified_citations(redact_secrets(value), allowed_set)

    actions = [_clean(str(a)) for a in raw_plan.get("recommended_actions", [])]
    actions = [a for a in actions if a]
    if not actions:
        actions = [f"Review {incident['service']} telemetry manually before taking action."]

    return {
        "incident_id": incident["id"],
        "summary": _clean(str(raw_plan.get("summary", ""))),
        "suspected_root_cause": _clean(str(raw_plan.get("suspected_root_cause", ""))),
        "recommended_actions": actions,
        "proposed_status": proposed_status,
        "proposed_severity": proposed_severity,
        "resolution_note": _clean(str(raw_plan.get("resolution_note", "")))
        or "Triaged; awaiting operator approval.",
        "rca_draft": _clean(str(raw_plan.get("rca_draft", ""))),
        "valid_citations": valid_citations,
    }


def _build_proposed_actions(incident_id: str, plan: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        {
            "tool": "update_incident_status",
            "args": {
                "incident_id": incident_id,
                "status": plan["proposed_status"],
                "severity": plan["proposed_severity"],
                "note": plan["resolution_note"],
            },
        },
        {
            "tool": "post_rca_draft",
            "args": {
                "incident_id": incident_id,
                "markdown": plan["rca_draft"],
            },
        },
    ]


def _load_incident_node(state: TriageState) -> dict[str, Any]:
    inc_id = db.validate_incident_id(state["incident_id"])
    payload = json.loads(server.get_incident_details(inc_id))
    if payload.get("status") != "ok":
        return {"incident_id": inc_id, "outcome": "not_found"}

    incident = payload["incident"]
    warnings = detect_prompt_injection(
        description=incident.get("description", ""),
        logs=incident.get("logs", ""),
        target_incident_id=inc_id,
    )
    return {
        "incident_id": inc_id,
        "incident": incident,
        "injection_warnings": warnings,
    }


def _classify_incident_node(state: TriageState) -> dict[str, Any]:
    incident = state["incident"]
    clean_desc = sanitize_for_retrieval(incident.get("description", ""))
    clean_logs = sanitize_for_retrieval(incident.get("logs", ""))
    query = f"{incident['title']} {incident['service']} {clean_desc} {clean_logs}".strip()
    urgency = "critical" if incident["severity"] == "sev1" else "elevated" if incident["severity"] == "sev2" else "normal"
    return {
        "classification": {
            "service": incident["service"],
            "severity": incident["severity"],
            "urgency": urgency,
            "search_query": query[:1_200],
            "injection_suspected": bool(state.get("injection_warnings")),
        }
    }


def _retrieve_runbooks_node(state: TriageState) -> dict[str, Any]:
    query = state["classification"]["search_query"]
    payload = json.loads(server.search_runbooks(query=query, k=4))
    results = payload.get("results", []) if payload.get("status") == "ok" else []
    citations = [r["citation_id"] for r in results]
    return {
        "retrieved_runbooks": results,
        "valid_citations": citations,
        "rag_provider": payload.get("provider", "unknown"),
    }


def _draft_triage_plan_node(state: TriageState) -> dict[str, Any]:
    incident = state["incident"]
    retrieved = state.get("retrieved_runbooks", [])
    warnings = state.get("injection_warnings", [])

    raw_plan, actual_provider, fallback_reason = llm.generate_triage_plan(
        incident=incident,
        retrieved_runbooks=retrieved,
        injection_warnings=warnings,
    )
    sanitized = _sanitize_plan(
        raw_plan=raw_plan,
        incident=incident,
        valid_citations=state.get("valid_citations", []),
        injection_warnings=warnings,
    )
    proposed_actions = _build_proposed_actions(incident["id"], sanitized)
    return {
        "triage_plan": sanitized,
        "proposed_actions": proposed_actions,
        "llm_provider": actual_provider,
        "llm_fallback_reason": fallback_reason,
    }


def _human_approval_node(state: TriageState) -> dict[str, Any]:
    review_payload = {
        "incident_id": state["incident_id"],
        "service": state["incident"]["service"],
        "current_status": state["incident"]["status"],
        "current_severity": state["incident"]["severity"],
        "injection_warnings": state.get("injection_warnings", []),
        "rag_provider": state.get("rag_provider", "unknown"),
        "llm_provider": state.get("llm_provider", "unknown"),
        "cited_runbooks": [
            {
                "citation_id": r["citation_id"],
                "title": r["title"],
                "section_title": r["section_title"],
                "score": r["score"],
                "snippet": r["snippet"],
            }
            for r in state.get("retrieved_runbooks", [])
        ],
        "triage_plan": state["triage_plan"],
        "proposed_actions": state["proposed_actions"],
    }
    resume_value = interrupt(review_payload)

    if not isinstance(resume_value, dict):
        return {"human_decision": {"decision": "reject", "overrides": {}, "reviewer_comment": "Invalid resume payload."}}

    decision = str(resume_value.get("decision", "reject")).strip().lower()
    if decision not in VALID_DECISIONS:
        decision = "reject"

    raw_overrides = resume_value.get("overrides") or {}
    # Never allow overrides to retarget a different incident ID.
    safe_overrides = {
        k: raw_overrides[k]
        for k in ("status", "severity", "note", "rca_draft")
        if k in raw_overrides and raw_overrides[k] is not None
    }
    return {
        "human_decision": {
            "decision": decision,
            "overrides": safe_overrides,
            "reviewer_comment": str(resume_value.get("reviewer_comment", "")).strip(),
        }
    }


def _execute_approved_node(state: TriageState) -> dict[str, Any]:
    inc_id = state["incident_id"]
    plan = state["triage_plan"]
    decision_info = state["human_decision"]
    overrides = decision_info.get("overrides") or {}

    target_status = str(overrides.get("status", plan["proposed_status"])).strip().lower()
    target_severity = str(overrides.get("severity", plan["proposed_severity"])).strip().lower()
    target_note = redact_secrets(str(overrides.get("note", plan["resolution_note"])).strip())
    target_rca = redact_secrets(str(overrides.get("rca_draft", plan["rca_draft"])).strip())

    status_result = json.loads(
        server.update_incident_status(
            incident_id=inc_id,
            status=target_status,
            severity=target_severity,
            note=target_note,
            confirm_human_approval=True,
        )
    )
    rca_result = json.loads(
        server.post_rca_draft(
            incident_id=inc_id,
            markdown=target_rca,
            confirm_human_approval=True,
        )
    )
    return {
        "execution_results": [
            {"tool": "update_incident_status", "result": status_result},
            {"tool": "post_rca_draft", "result": rca_result},
        ],
        "outcome": "executed",
    }


def _record_rejection_node(state: TriageState) -> dict[str, Any]:
    inc_id = state["incident_id"]
    comment = state.get("human_decision", {}).get("reviewer_comment", "")
    db.append_audit_event(
        incident_id=inc_id,
        action="triage_rejected",
        actor="human_reviewer",
        details={"reviewer_comment": comment, "injection_warnings": state.get("injection_warnings", [])},
    )
    return {"execution_results": [], "outcome": "rejected"}


def _route_after_load(state: TriageState) -> str:
    return END if state.get("outcome") == "not_found" else "classify_incident"


def _route_after_approval(state: TriageState) -> str:
    decision = (state.get("human_decision") or {}).get("decision", "reject")
    return "execute_approved" if decision in {"approve", "edit"} else "record_rejection"


def build_triage_graph(checkpointer: SqliteSaver):
    builder = StateGraph(TriageState)
    builder.add_node("load_incident", _load_incident_node)
    builder.add_node("classify_incident", _classify_incident_node)
    builder.add_node("retrieve_runbooks", _retrieve_runbooks_node)
    builder.add_node("draft_triage_plan", _draft_triage_plan_node)
    builder.add_node("human_approval", _human_approval_node)
    builder.add_node("execute_approved", _execute_approved_node)
    builder.add_node("record_rejection", _record_rejection_node)

    builder.add_edge(START, "load_incident")
    builder.add_conditional_edges(
        "load_incident",
        _route_after_load,
        {"classify_incident": "classify_incident", END: END},
    )
    builder.add_edge("classify_incident", "retrieve_runbooks")
    builder.add_edge("retrieve_runbooks", "draft_triage_plan")
    builder.add_edge("draft_triage_plan", "human_approval")
    builder.add_conditional_edges(
        "human_approval",
        _route_after_approval,
        {"execute_approved": "execute_approved", "record_rejection": "record_rejection"},
    )
    builder.add_edge("execute_approved", END)
    builder.add_edge("record_rejection", END)

    return builder.compile(checkpointer=checkpointer)


def _extract_interrupt_payload(result: dict[str, Any] | None, snapshot: Any) -> Any:
    if result and "__interrupt__" in result and result["__interrupt__"]:
        first = result["__interrupt__"][0]
        return getattr(first, "value", first)
    for task in getattr(snapshot, "tasks", ()) or ():
        interrupts = getattr(task, "interrupts", ()) or ()
        if interrupts:
            first = interrupts[0]
            return getattr(first, "value", first)
    return None


def start_triage(
    incident_id: str,
    thread_id: str | None = None,
    checkpoint_path: str | Path | None = None,
) -> dict[str, Any]:
    inc_id = db.validate_incident_id(incident_id)
    resolved_thread_id = (thread_id or "").strip() or f"triage-{inc_id}-{uuid4().hex[:8]}"
    config = {"configurable": {"thread_id": resolved_thread_id}}

    with _open_checkpointer(checkpoint_path) as checkpointer:
        graph = build_triage_graph(checkpointer)
        result = graph.invoke({"incident_id": inc_id}, config=config)
        snapshot = graph.get_state(config)
        values = dict(getattr(snapshot, "values", {}) or {})
        pending_payload = _extract_interrupt_payload(result, snapshot)

    if pending_payload is not None:
        return {
            "thread_id": resolved_thread_id,
            "status": "awaiting_approval",
            "incident_id": inc_id,
            "interrupt_payload": pending_payload,
            "rag_provider": values.get("rag_provider"),
            "llm_provider": values.get("llm_provider"),
            "llm_fallback_reason": values.get("llm_fallback_reason"),
        }

    return {
        "thread_id": resolved_thread_id,
        "status": values.get("outcome", "completed"),
        "incident_id": inc_id,
        "interrupt_payload": None,
        "execution_results": values.get("execution_results", []),
    }


def resume_triage(
    thread_id: str,
    decision: str,
    overrides: dict[str, Any] | None = None,
    reviewer_comment: str = "",
    checkpoint_path: str | Path | None = None,
) -> dict[str, Any]:
    clean_thread = (thread_id or "").strip()
    if not clean_thread:
        raise ValueError("thread_id must not be empty.")
    clean_decision = (decision or "").strip().lower()
    if clean_decision not in VALID_DECISIONS:
        raise ValueError(f"decision must be one of {sorted(VALID_DECISIONS)}.")

    config = {"configurable": {"thread_id": clean_thread}}
    with _open_checkpointer(checkpoint_path) as checkpointer:
        graph = build_triage_graph(checkpointer)
        before = graph.get_state(config)
        pending = _extract_interrupt_payload(None, before)
        if pending is None:
            raise ValueError(f"Thread {clean_thread!r} has no pending approval interrupt.")

        graph.invoke(
            Command(
                resume={
                    "decision": clean_decision,
                    "overrides": overrides or {},
                    "reviewer_comment": reviewer_comment,
                }
            ),
            config=config,
        )
        after = graph.get_state(config)
        values = dict(getattr(after, "values", {}) or {})

    return {
        "thread_id": clean_thread,
        "status": values.get("outcome", "completed"),
        "incident_id": values.get("incident_id"),
        "outcome": values.get("outcome"),
        "human_decision": values.get("human_decision"),
        "execution_results": values.get("execution_results", []),
        "triage_plan": values.get("triage_plan"),
    }


def get_triage_thread(
    thread_id: str,
    checkpoint_path: str | Path | None = None,
) -> dict[str, Any] | None:
    clean_thread = (thread_id or "").strip()
    if not clean_thread:
        return None
    config = {"configurable": {"thread_id": clean_thread}}
    with _open_checkpointer(checkpoint_path) as checkpointer:
        graph = build_triage_graph(checkpointer)
        snapshot = graph.get_state(config)
        values = dict(getattr(snapshot, "values", {}) or {})
        if not values:
            return None
        pending = _extract_interrupt_payload(None, snapshot)

    return {
        "thread_id": clean_thread,
        "status": "awaiting_approval" if pending is not None else values.get("outcome", "completed"),
        "incident_id": values.get("incident_id"),
        "interrupt_payload": pending,
        "triage_plan": values.get("triage_plan"),
        "injection_warnings": values.get("injection_warnings", []),
        "rag_provider": values.get("rag_provider"),
        "llm_provider": values.get("llm_provider"),
        "human_decision": values.get("human_decision"),
        "execution_results": values.get("execution_results", []),
    }
