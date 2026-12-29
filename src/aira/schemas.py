"""Canonical Pydantic v2 Data Contracts for AIRA V2 (Level 1 + Level 2).

Every vendor telemetry record normalizes into one flat contract:
  (timestamp, source, entity, signal_type, payload) -> EvidenceRecord
so all reasoning lenses, blast-radius calculations, and remediation packages
stay 100% vendor-independent and offline-capable.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class EvidenceRecord(BaseModel):
    """Canonical normalized record across Prometheus, Loki, Alertmanager, REST, or files."""
    evidence_id: str
    kind: Literal["metric", "log", "event", "dependency", "alert"]
    source: str
    timestamp: str
    service: str  # canonical entity
    signal: str   # canonical signal_type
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
    onset_timestamp: Optional[str] = None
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
    """Structured output from one of the 4 reasoning lenses (matching AIRA Manual)."""
    lens_name: Literal["The Detective", "The Systems Reader", "The Historian", "The Skeptic"]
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
    """Transparent 5-factor Evidence-Support Index (not a fake probability)."""
    evidence_strength: float = Field(ge=0.0, le=1.0)
    temporal_fit: float = Field(ge=0.0, le=1.0)
    corroboration: float = Field(ge=0.0, le=1.0)
    specificity: float = Field(ge=0.0, le=1.0)
    data_completeness: float = Field(ge=0.0, le=1.0)
    contradiction_penalty: float = Field(default=0.0, ge=0.0, le=50.0)
    total_index: float = Field(ge=0.0, le=100.0)
    label: Literal[
        "Inconclusive",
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


class PlannerStep(BaseModel):
    """Visible planned step proving deterministic state-machine orchestration."""
    step_number: int
    stage: Literal["INGEST", "PLAN", "REASON", "VERIFY", "BRIEF", "REMEDIATION_GATE"]
    tool_name: str
    rationale: str
    status: Literal["EXECUTED", "SKIPPED", "PARTIAL_FAILURE", "BLOCKED_BY_POLICY", "LOCKED_AT_GATE"]
    records_returned: int = 0
    duration_ms: float = 0.0


class AuditEntry(BaseModel):
    timestamp: str = Field(default_factory=utc_now_iso)
    action: str
    tool_name: str
    http_method: str = "GET"
    target: str = ""
    decision: Literal[
        "ALLOWED",
        "BLOCKED_POLICY_VIOLATION",
        "BLOCKED_ACTUATION_DISABLED",
        "CREDENTIAL_REJECTED",
        "PARTIAL_FAILURE",
    ]
    reason: str
    duration_ms: float = 0.0
    records_returned: int = 0


# ==============================================================================
# LEVEL 2 CONTRACTS: BLAST RADIUS, RISK, VALIDATION, ROLLBACK & APPROVAL GATE
# ==============================================================================

class BlastRadiusAnalysis(BaseModel):
    """Reverse-BFS graph analysis of upstream callers and downstream dependencies."""
    target_component: str
    criticality_tier: Literal["low", "medium", "high", "critical", "unknown"] = "medium"
    service_owner: str = "Platform SRE"
    upstream_impacted_services: List[str] = Field(default_factory=list)
    downstream_dependencies: List[str] = Field(default_factory=list)
    healthy_siblings: List[str] = Field(default_factory=list)
    hop_map: Dict[str, int] = Field(default_factory=dict)
    blast_radius_score: float = Field(ge=0.0, le=100.0)
    summary: str


class RiskAssessment(BaseModel):
    """4-Factor transparent risk & customer-impact score."""
    risk_level: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    risk_score: float = Field(ge=0.0, le=100.0)
    service_criticality_pts: float = Field(ge=0.0, le=30.0)
    blast_radius_pts: float = Field(ge=0.0, le=30.0)
    reversibility_pts: float = Field(ge=0.0, le=20.0)
    uncertainty_pts: float = Field(ge=0.0, le=20.0)
    customer_impact: str
    key_risks: List[str] = Field(min_length=1)
    mitigation_safeguards: List[str] = Field(min_length=1)


class ValidationPlan(BaseModel):
    """Pre-flight checks, post-change validation SLAs, soak time, and abort triggers."""
    pre_flight_checks: List[str] = Field(min_length=1)
    post_change_metrics: List[str] = Field(min_length=1)
    soak_duration_minutes: int = Field(ge=1)
    success_criteria: str
    abort_triggers: List[str] = Field(min_length=1)


class RollbackPlan(BaseModel):
    """Explicit rollback steps written BEFORE any change is considered."""
    rollback_steps: List[str] = Field(min_length=1)
    estimated_rto_minutes: int = Field(ge=1)
    rollback_triggers: List[str] = Field(min_length=1)
    rollback_owner_role: str = "On-Call SRE Lead"
    data_safety_note: str


class RemediationOption(BaseModel):
    """One structured, manual-only remediation proposal."""
    option_id: Literal["OPT-A", "OPT-B", "OPT-C"]
    strategy_type: Literal["fast_mitigation", "structural_fix", "safe_observe_escalate"]
    title: str
    summary: str
    target_component: str
    manual_steps: List[str] = Field(min_length=1)
    evidence_ids_cited: List[str] = Field(default_factory=list)
    reversibility: Literal["high", "medium", "low"]
    estimated_ttr_minutes: int = Field(ge=1)
    recommended: bool = False
    execution_mode: Literal["MANUAL_HUMAN_ONLY_NO_AUTO_APPLY"] = "MANUAL_HUMAN_ONLY_NO_AUTO_APPLY"
    risk_assessment: RiskAssessment
    validation_plan: ValidationPlan
    rollback_plan: RollbackPlan


class ApprovalDecision(BaseModel):
    """Tamper-evident SHA-256 hash-chained human decision record."""
    decision_id: str
    package_id: str
    incident_id: str
    reviewer_name: str
    reviewer_role: str
    decision: Literal["APPROVED_MANUAL_HANDOFF", "CHANGES_REQUESTED", "REJECTED"]
    selected_option_id: Optional[str] = None
    comments: str = ""
    timestamp: str = Field(default_factory=utc_now_iso)
    prev_hash: str
    entry_hash: str
    actuation_status: Literal["ZERO_PRODUCTION_WRITES_APPLIED"] = "ZERO_PRODUCTION_WRITES_APPLIED"


class ChangeApprovalPackage(BaseModel):
    """Complete Level 2 Approval Package — stops strictly at a human signature."""
    package_id: str
    incident_id: str
    created_at: str = Field(default_factory=utc_now_iso)
    gate_state: Literal[
        "DIAGNOSTIC_ONLY_CONFIDENCE_LOCKED",
        "AWAITING_HUMAN_APPROVAL",
        "APPROVED_MANUAL_HANDOFF",
        "CHANGES_REQUESTED",
        "REJECTED",
    ]
    confidence_gate_passed: bool
    confidence_gate_threshold: float = 40.0
    confidence_gate_reason: str
    root_cause_summary: str
    blast_radius: BlastRadiusAnalysis
    remediation_options: List[RemediationOption] = Field(default_factory=list)
    diagnostic_only_checklist: List[str] = Field(default_factory=list)
    actuation_lock: Literal["DISABLED_STRICT_HUMAN_GATE"] = "DISABLED_STRICT_HUMAN_GATE"
    no_changes_applied_guarantee: str = (
        "AIRA is read-only and non-actuating by architecture. "
        "The chain stops at a human signature — zero production changes are applied."
    )
    approval_history: List[ApprovalDecision] = Field(default_factory=list)


class Level2Handoff(BaseModel):
    """Backward-compatible Level 1 -> Level 2 handoff metadata."""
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
    offline_llm_note: Optional[str] = None
    confidence: ConfidenceBreakdown
    observed_facts: List[Dict[str, Any]]
    hypotheses: List[Hypothesis]
    blind_spots: List[str]
    lens_findings: List[LensFinding]
    planner_trace: List[PlannerStep] = Field(default_factory=list)
    timeline: List[TimelineEntry]
    evidence_store: List[EvidenceRecord]
    audit_trail: List[AuditEntry]
    connector_failures: List[str] = Field(default_factory=list)
    detection_delay_seconds: float = 0.0
    duration_ms: float = 0.0
    citation_coverage_pct: float = 100.0
    topology_snapshot: Dict[str, Any] = Field(default_factory=dict)
    level2_handoff: Level2Handoff
    approval_package: ChangeApprovalPackage
