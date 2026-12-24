"""Canonical data contracts for AIRA.

Every connected data source normalizes into `EvidenceRecord` so the
4-Lens Reasoning Council remains 100% vendor-independent.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class EvidenceRecord(BaseModel):
    """Universal canonical evidence record across all connectors."""
    evidence_id: str
    kind: Literal["metric", "log", "event", "dependency", "alert"]
    source: str
    timestamp: str
    service: str
    signal: str
    value: Optional[float] = None
    baseline: Optional[float] = None
    unit: Optional[str] = None
    severity: Literal["INFO", "WARN", "ERROR", "CRITICAL"] = "INFO"
    message: str = ""
    entity: Optional[str] = None
    trace_id: Optional[str] = None
    redacted: bool = False
    prompt_injection_flagged: bool = False
    query_ref: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)


class TimeWindow(BaseModel):
    start: str
    end: str


class InvestigationBudget(BaseModel):
    max_tool_calls: int = 12
    max_duration_seconds: int = 60
    max_window_minutes: int = 180


class IncidentTrigger(BaseModel):
    source: str
    name: str
    service: str
    metric_name: str
    observed_value: float
    threshold: float
    timestamp: str
    description: str = ""


class IncidentContext(BaseModel):
    incident_id: str
    status: Literal["open", "investigating", "diagnosed", "inconclusive"] = "investigating"
    created_at: str = Field(default_factory=utc_now_iso)
    severity: Literal["low", "medium", "high", "critical"] = "high"
    trigger: IncidentTrigger
    time_window: TimeWindow
    budget: InvestigationBudget = Field(default_factory=InvestigationBudget)


class LensFinding(BaseModel):
    """Structured output from one of the 4 reasoning lenses."""
    lens_name: Literal["Detective", "Systems", "Timeline", "Skeptic"]
    thinking_style: str
    core_question: str
    headline: str
    details: List[str]
    supporting_evidence_ids: List[str] = Field(default_factory=list)
    disproving_evidence_ids: List[str] = Field(default_factory=list)
    blind_spots: List[str] = Field(default_factory=list)
    score_hint: float = Field(default=0.5, ge=0.0, le=1.0)


class Hypothesis(BaseModel):
    hypothesis_id: str
    title: str
    category: str
    suspected_component: str
    explanation: str
    supporting_evidence: List[str] = Field(default_factory=list)
    contradicting_evidence: List[str] = Field(default_factory=list)
    missing_evidence: List[str] = Field(default_factory=list)
    status: Literal["leading_hypothesis", "alternative", "weakened", "inconclusive"]
    score: float = Field(ge=0.0, le=100.0)


class ConfidenceBreakdown(BaseModel):
    evidence_strength: float = Field(ge=0.0, le=1.0)
    temporal_fit: float = Field(ge=0.0, le=1.0)
    corroboration: float = Field(ge=0.0, le=1.0)
    specificity: float = Field(ge=0.0, le=1.0)
    data_completeness: float = Field(ge=0.0, le=1.0)
    contradiction_penalty: float = Field(default=0.0, ge=0.0, le=50.0)
    total_index: float = Field(ge=0.0, le=100.0)
    label: Literal[
        "Low support / Inconclusive",
        "Possible explanation",
        "Likely explanation",
        "Strong evidence support",
    ]
    caveat: str


class TimelineEntry(BaseModel):
    timestamp: str
    service: str
    kind: str
    observation: str
    interpretation: str
    evidence_id: str


class AuditEntry(BaseModel):
    timestamp: str = Field(default_factory=utc_now_iso)
    action: str
    tool_name: str
    http_method: str = "GET"
    target: str = ""
    decision: Literal["ALLOWED", "BLOCKED_POLICY_VIOLATION", "PARTIAL_FAILURE"]
    reason: str
    duration_ms: float = 0.0
    records_returned: int = 0


class Level2Handoff(BaseModel):
    """Architectural seam for Level 2 Remediation & Human Approval Gate."""
    remediation_gate: Literal["LOCKED_READ_ONLY"] = "LOCKED_READ_ONLY"
    human_approval_required: bool = True
    suggested_human_checks: List[str] = Field(default_factory=list)
    risk_preview: str = ""
    rollback_anchor: str = ""


class InvestigationReport(BaseModel):
    incident: IncidentContext
    scenario_id: Optional[str] = None
    what_happened: str
    where_origin: str
    where_impacted: List[str]
    why_leading: str
    ops_plain_summary: str
    engineer_summary: str
    confidence: ConfidenceBreakdown
    observed_facts: List[Dict[str, Any]]
    hypotheses: List[Hypothesis]
    blind_spots: List[str]
    lens_findings: List[LensFinding]
    timeline: List[TimelineEntry]
    evidence_store: List[EvidenceRecord]
    audit_trail: List[AuditEntry]
    connector_failures: List[str] = Field(default_factory=list)
    duration_ms: float = 0.0
    citation_coverage_pct: float = 100.0
    level2_handoff: Level2Handoff
