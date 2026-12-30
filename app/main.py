"""FastAPI backend exposing OpsPilot MCP, ChromaDB runbook RAG, and LangGraph HITL endpoints."""

from __future__ import annotations

from contextlib import asynccontextmanager
import logging
import os
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse

from agent import graph
from app.models import CreateIncidentRequest, ResumeTriageRequest, StartTriageRequest
from mcp_server import db, runbooks_index

load_dotenv()
logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
STATIC_INDEX = PROJECT_ROOT / "static" / "index.html"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    db.init_db()
    try:
        runbooks_index.ensure_index()
    except Exception as exc:
        logger.warning("Runbook index warm-up skipped on startup: %s", exc)
    yield


app = FastAPI(
    title="OpsPilot MCP",
    description="Stateful LangGraph + MCP incident triage workspace with RAG citations and HITL approvals.",
    version="1.0.0",
    lifespan=lifespan,
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["X-Frame-Options"] = "DENY"
    return response


@app.get("/", include_in_schema=False)
def serve_index() -> FileResponse:
    if not STATIC_INDEX.exists():
        raise HTTPException(status_code=500, detail="Frontend static/index.html is missing.")
    return FileResponse(STATIC_INDEX, media_type="text/html; charset=utf-8")


@app.get("/api/health")
def health() -> dict[str, Any]:
    incidents = db.list_incidents(limit=100)
    rag_provider = "unknown"
    chunk_count = 0
    try:
        info = runbooks_index.ensure_index()
        rag_provider = info.get("provider", "unknown")
        chunk_count = int(info.get("chunk_count", 0))
    except Exception as exc:
        logger.warning("Health check RAG status unavailable: %s", exc)

    return {
        "status": "ok",
        "incident_count": len(incidents),
        "runbook_chunks": chunk_count,
        "rag_provider": rag_provider,
        "llm_mode": os.getenv("LLM_PROVIDER", "auto").strip().lower(),
        "gemini_configured": bool(os.getenv("GEMINI_API_KEY", "").strip()),
    }


@app.get("/api/incidents")
def list_incidents(
    service: str | None = Query(default=None, max_length=80),
    status: str | None = Query(default=None, max_length=32),
    limit: int = Query(default=50, ge=1, le=100),
) -> dict[str, Any]:
    try:
        items = db.list_incidents(service=service, status=status, limit=limit)
        return {"status": "ok", "count": len(items), "incidents": items}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/incidents/{incident_id}")
def get_incident(incident_id: str) -> dict[str, Any]:
    try:
        incident = db.get_incident(incident_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if incident is None:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found.")
    audit = db.get_audit_log(incident_id=incident["id"], limit=50)
    return {"status": "ok", "incident": incident, "audit_log": audit}


@app.post("/api/incidents", status_code=201)
def create_incident(payload: CreateIncidentRequest) -> dict[str, Any]:
    try:
        incident = db.create_incident(
            title=payload.title,
            service=payload.service,
            severity=payload.severity,
            description=payload.description,
            logs=payload.logs,
            actor="operator_ui",
        )
        return {"status": "ok", "incident": incident}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/incidents/{incident_id}/triage")
def start_incident_triage(
    incident_id: str,
    payload: StartTriageRequest | None = None,
) -> dict[str, Any]:
    thread_id = payload.thread_id if payload else None
    try:
        result = graph.start_triage(incident_id=incident_id, thread_id=thread_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Triage run failed for %s", incident_id)
        raise HTTPException(status_code=500, detail="Triage workflow failed.") from exc

    if result.get("status") == "not_found":
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found.")
    return result


@app.get("/api/triage/{thread_id}")
def get_triage_state(thread_id: str) -> dict[str, Any]:
    state = graph.get_triage_thread(thread_id)
    if state is None:
        raise HTTPException(status_code=404, detail=f"Triage thread {thread_id} not found.")
    return state


@app.post("/api/triage/{thread_id}/resume")
def resume_incident_triage(
    thread_id: str,
    payload: ResumeTriageRequest,
) -> JSONResponse:
    overrides_dict = (
        payload.overrides.model_dump(exclude_none=True)
        if payload.overrides is not None
        else {}
    )
    try:
        result = graph.resume_triage(
            thread_id=thread_id,
            decision=payload.decision,
            overrides=overrides_dict,
            reviewer_comment=payload.reviewer_comment,
        )
    except ValueError as exc:
        msg = str(exc)
        status_code = 409 if "no pending approval interrupt" in msg.lower() else 400
        raise HTTPException(status_code=status_code, detail=msg) from exc
    except Exception as exc:
        logger.exception("Failed resuming triage thread %s", thread_id)
        raise HTTPException(status_code=500, detail="Failed to resume triage thread.") from exc

    return JSONResponse(status_code=200, content=result)


@app.get("/api/runbooks/search")
def search_runbooks(
    q: str = Query(..., min_length=1, max_length=runbooks_index.MAX_QUERY_LENGTH),
    k: int = Query(default=4, ge=1, le=10),
) -> dict[str, Any]:
    try:
        return runbooks_index.search_runbooks(query=q, k=k)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Runbook search failed")
        raise HTTPException(status_code=500, detail="Runbook search failed.") from exc


@app.get("/api/audit")
def list_audit_log(
    incident_id: str | None = Query(default=None, max_length=32),
    limit: int = Query(default=50, ge=1, le=200),
) -> dict[str, Any]:
    try:
        entries = db.get_audit_log(incident_id=incident_id, limit=limit)
        return {"status": "ok", "count": len(entries), "entries": entries}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
