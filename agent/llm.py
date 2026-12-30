"""LLM triage synthesis with Gemini -> Ollama (llama3.2) -> deterministic fallback."""

from __future__ import annotations

import json
import logging
import os
import re
from typing import Any

import httpx
from pydantic import BaseModel, Field

from agent.prompts import SYSTEM_TRIAGE_PROMPT, build_triage_user_prompt, sanitize_for_retrieval

logger = logging.getLogger(__name__)

_JSON_FENCE_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL | re.IGNORECASE)


class TriagePlanSchema(BaseModel):
    summary: str = Field(min_length=1, max_length=1_500)
    suspected_root_cause: str = Field(min_length=1, max_length=2_000)
    recommended_actions: list[str] = Field(min_length=1, max_length=12)
    proposed_status: str
    proposed_severity: str
    resolution_note: str = Field(min_length=1, max_length=1_000)
    rca_draft: str = Field(min_length=1, max_length=15_000)


def _extract_json_object(raw: str) -> dict[str, Any]:
    text = (raw or "").strip()
    if not text:
        raise ValueError("LLM returned empty response.")
    fenced = _JSON_FENCE_RE.search(text)
    if fenced:
        text = fenced.group(1).strip()
    else:
        start = text.find("{")
        end = text.rfind("}")
        if start != -1 and end > start:
            text = text[start : end + 1]
    parsed = json.loads(text)
    if not isinstance(parsed, dict):
        raise ValueError("Expected JSON object from LLM.")
    return parsed


def _call_gemini(user_prompt: str, api_key: str, model: str) -> dict[str, Any]:
    from google import genai
    from google.genai import types

    client = genai.Client(api_key=api_key)
    response = client.models.generate_content(
        model=model,
        contents=user_prompt,
        config=types.GenerateContentConfig(
            system_instruction=SYSTEM_TRIAGE_PROMPT,
            response_mime_type="application/json",
            temperature=0.1,
        ),
    )
    text = getattr(response, "text", None) or ""
    validated = TriagePlanSchema.model_validate(_extract_json_object(text))
    return validated.model_dump()


def _call_ollama(user_prompt: str, base_url: str, model: str) -> dict[str, Any]:
    url = f"{base_url.rstrip('/')}/api/chat"
    payload = {
        "model": model,
        "stream": False,
        "format": "json",
        "options": {"temperature": 0.1},
        "messages": [
            {"role": "system", "content": SYSTEM_TRIAGE_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
    }
    with httpx.Client(timeout=20.0) as client:
        resp = client.post(url, json=payload)
        resp.raise_for_status()
        data = resp.json()
    content = (data.get("message") or {}).get("content") or ""
    validated = TriagePlanSchema.model_validate(_extract_json_object(content))
    return validated.model_dump()


def _extract_bullets(snippet: str, limit: int = 3) -> list[str]:
    bullets = []
    for line in (snippet or "").splitlines():
        stripped = line.strip()
        if stripped.startswith("- "):
            bullets.append(stripped[2:].strip())
        if len(bullets) >= limit:
            break
    return bullets


def deterministic_triage_plan(
    incident: dict[str, Any],
    retrieved_runbooks: list[dict[str, Any]],
    injection_warnings: list[str],
) -> dict[str, Any]:
    """Build a runbook-grounded triage plan offline without any external LLM call."""
    inc_id = incident["id"]
    service = incident["service"]
    title = incident["title"]
    current_status = incident["status"]
    current_severity = incident["severity"]

    primary = retrieved_runbooks[0] if retrieved_runbooks else None
    mitigation = next(
        (r for r in retrieved_runbooks if r.get("section") == "§2"),
        primary,
    )
    verify = next(
        (r for r in retrieved_runbooks if r.get("section") == "§3"),
        None,
    )

    actions: list[str] = []
    if primary:
        for b in _extract_bullets(primary.get("snippet", ""), limit=2):
            actions.append(f"{b} [{primary['citation_id']}]")
    if mitigation and mitigation is not primary:
        for b in _extract_bullets(mitigation.get("snippet", ""), limit=2):
            actions.append(f"{b} [{mitigation['citation_id']}]")
    if verify:
        verify_bullets = _extract_bullets(verify.get("snippet", ""), limit=1)
        if verify_bullets:
            actions.append(f"Verification: {verify_bullets[0]} [{verify['citation_id']}]")
    if not actions:
        actions.append(f"Inspect {service} logs and recent changes manually before updating status.")

    clean_summary_text = sanitize_for_retrieval(incident.get("description", ""))
    if len(clean_summary_text) > 220:
        clean_summary_text = clean_summary_text[:217].rstrip() + "..."

    primary_cite = f"[{primary['citation_id']}]" if primary else ""
    primary_label = f"{primary['title']} ({primary['section_title']})" if primary else "service logs"

    proposed_status = "investigating" if current_status in {"open", "investigating"} else current_status
    warning_note = (
        f" Note: flagged untrusted input patterns ({', '.join(injection_warnings)}) were ignored."
        if injection_warnings
        else ""
    )

    summary = (
        f"{inc_id} ({service}, {current_severity}) reports: {title}. "
        f"{clean_summary_text}{warning_note}"
    ).strip()
    suspected_root_cause = (
        f"Symptoms align with {primary_label} {primary_cite}. "
        "Confirm telemetry against the cited runbook before executing state-changing actions."
    ).strip()
    resolution_note = (
        f"Triaged under {primary['citation_id']}; operator review requested before mitigation."
        if primary
        else "Initial triage complete; operator review requested."
    )

    cited_lines = "\n".join(f"- {step}" for step in actions)
    sources_line = (
        ", ".join(f"[{r['citation_id']}]" for r in retrieved_runbooks)
        if retrieved_runbooks
        else "None"
    )
    security_section = (
        f"\n## Security Notice\n"
        f"Untrusted ticket text contained flagged directive patterns (`{', '.join(injection_warnings)}`). "
        "They were treated as data only and excluded from action planning.\n"
        if injection_warnings
        else ""
    )
    rca_draft = (
        f"## Incident Summary\n"
        f"- **Incident:** {inc_id}\n"
        f"- **Service:** `{service}`\n"
        f"- **Severity:** `{current_severity}`\n"
        f"- **Title:** {title}\n\n"
        f"## Preliminary Root Cause\n"
        f"{suspected_root_cause}\n\n"
        f"## Recommended Mitigation & Verification\n"
        f"{cited_lines}\n"
        f"{security_section}\n"
        f"## Referenced Runbooks\n"
        f"{sources_line}\n"
    )

    return TriagePlanSchema(
        summary=summary,
        suspected_root_cause=suspected_root_cause,
        recommended_actions=actions,
        proposed_status=proposed_status,
        proposed_severity=current_severity,
        resolution_note=resolution_note,
        rca_draft=rca_draft,
    ).model_dump()


def generate_triage_plan(
    incident: dict[str, Any],
    retrieved_runbooks: list[dict[str, Any]],
    injection_warnings: list[str],
    provider_override: str | None = None,
) -> tuple[dict[str, Any], str, str | None]:
    """Generate a triage plan via configured provider with safe fallback.

    Returns (plan_dict, actual_provider, fallback_reason).
    """
    requested = (provider_override or os.getenv("LLM_PROVIDER", "auto")).strip().lower()
    if requested in {"deterministic", "mock", "offline"}:
        return deterministic_triage_plan(incident, retrieved_runbooks, injection_warnings), "deterministic", None

    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    gemini_model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip()
    ollama_url = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434").strip()
    ollama_model = os.getenv("OLLAMA_MODEL", "llama3.2").strip()
    user_prompt = build_triage_user_prompt(incident, retrieved_runbooks, injection_warnings)

    errors: list[str] = []

    if requested == "gemini":
        if not api_key:
            raise RuntimeError("LLM_PROVIDER=gemini requires GEMINI_API_KEY to be set.")
        return _call_gemini(user_prompt, api_key=api_key, model=gemini_model), "gemini", None

    if requested == "ollama":
        return _call_ollama(user_prompt, base_url=ollama_url, model=ollama_model), "ollama", None

    if requested != "auto":
        raise ValueError(
            f"Unsupported LLM_PROVIDER {requested!r}. Use 'auto', 'gemini', 'ollama', or 'deterministic'."
        )

    if api_key:
        try:
            return _call_gemini(user_prompt, api_key=api_key, model=gemini_model), "gemini", None
        except Exception as exc:
            msg = f"gemini failed: {exc}"
            logger.warning("Gemini triage failed (%s); attempting Ollama fallback.", exc)
            errors.append(msg)

    try:
        plan = _call_ollama(user_prompt, base_url=ollama_url, model=ollama_model)
        return plan, "ollama", "; ".join(errors) if errors else None
    except Exception as exc:
        msg = f"ollama failed: {exc}"
        logger.info("Ollama unavailable (%s); falling back to deterministic triage synthesis.", exc)
        errors.append(msg)

    return (
        deterministic_triage_plan(incident, retrieved_runbooks, injection_warnings),
        "deterministic",
        "; ".join(errors),
    )
