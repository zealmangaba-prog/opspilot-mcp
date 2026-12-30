"""Pydantic request and response schemas for the OpsPilot FastAPI layer."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["sev1", "sev2", "sev3", "sev4"]
IncidentStatus = Literal["open", "investigating", "mitigated", "resolved"]
TriageDecision = Literal["approve", "edit", "reject"]


class CreateIncidentRequest(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    service: str = Field(min_length=1, max_length=80)
    severity: Severity = "sev2"
    description: str = Field(min_length=1, max_length=10_000)
    logs: str = Field(default="", max_length=20_000)


class StartTriageRequest(BaseModel):
    thread_id: str | None = Field(default=None, max_length=120)


class TriageOverrides(BaseModel):
    """Explicit allow-list of editable fields (incident_id is never overridable)."""

    status: IncidentStatus | None = None
    severity: Severity | None = None
    note: str | None = Field(default=None, max_length=2_000)
    rca_draft: str | None = Field(default=None, max_length=20_000)


class ResumeTriageRequest(BaseModel):
    decision: TriageDecision
    overrides: TriageOverrides | None = None
    reviewer_comment: str = Field(default="", max_length=1_000)
