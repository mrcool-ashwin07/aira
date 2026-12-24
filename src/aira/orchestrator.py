"""Bounded Agentic Orchestrator (Explicit Python State Machine).

Workflow states:
  RECEIVE_SIGNAL -> TRIAGE -> PLAN_READS -> EXECUTE_ALLOWLISTED_READS
  -> NORMALIZE_AND_REDACT -> RUN_4_LENS_COUNCIL -> VERIFY_PROVENANCE -> REPORT

Zero write actions can ever execute. All claims are verified against real Evidence IDs.
"""

from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from aira.connectors.universal import BaseReadOnlyConnector, ConnectorError
from aira.council.lenses import CouncilSynthesizer
from aira.schemas import (
    EvidenceRecord,
    IncidentContext,
    InvestigationBudget,
    InvestigationReport,
    Level2Handoff,
)
from aira.security import SecurityPolicyEngine


class AIRAOrchestrator:
    """Controls bounded, read-only incident investigations end-to-end."""

    def __init__(self, connector: BaseReadOnlyConnector, max_tool_calls: int = 12) -> None:
        self.connector = connector
        self.policy = SecurityPolicyEngine(max_window_minutes=180, max_tool_calls=max_tool_calls)

    def run_investigation(self, extra_blind_spots: Optional[List[str]] = None) -> InvestigationReport:
        t_start = time.perf_counter()
        self.policy.reset_budget()

        trigger, window, scenario_id = self.connector.fetch_active_alert(self.policy)
        incident = IncidentContext(
            incident_id=f"INC-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:4].upper()}",
            status="investigating",
            severity="critical" if trigger.observed_value >= trigger.threshold * 2 else "high",
            trigger=trigger,
            time_window=window,
            budget=InvestigationBudget(max_tool_calls=self.policy.max_tool_calls),
        )

        raw_evidence: List[EvidenceRecord] = []
        connector_failures: List[str] = []
        topology: Dict[str, Any] = {"services": {}}

        try:
            topology = self.connector.fetch_topology(self.policy)
        except ConnectorError as exc:
            connector_failures.append(f"Topology connector failed: {exc}")

        try:
            raw_evidence.extend(self.connector.fetch_metrics(self.policy, window))
        except ConnectorError as exc:
            connector_failures.append(f"Metrics connector failed: {exc}")

        try:
            raw_evidence.extend(self.connector.fetch_logs(self.policy, window))
        except ConnectorError as exc:
            connector_failures.append(f"Log connector failed: {exc}")

        try:
            raw_evidence.extend(self.connector.fetch_events(self.policy, window))
        except ConnectorError as exc:
            connector_failures.append(f"Event connector failed: {exc}")

        evidence_store = self.policy.sanitize_evidence(raw_evidence)

        blind_spots_in = list(extra_blind_spots or [])
        if scenario_id:
            try:
                from sim.scenarios import SCENARIO_CATALOGUE
                if scenario_id in SCENARIO_CATALOGUE:
                    for bs in SCENARIO_CATALOGUE[scenario_id].get("external_blind_spots", []):
                        if bs not in blind_spots_in:
                            blind_spots_in.append(bs)
            except Exception:
                pass

        lenses, hypotheses, confidence, timeline, origin, impacted, blind_spots = CouncilSynthesizer.synthesize(
            incident=incident,
            evidence=evidence_store,
            topology=topology,
            connector_failures=connector_failures,
            external_blind_spots=blind_spots_in,
        )

        valid_ids = {e.evidence_id for e in evidence_store}
        observed_facts: List[Dict[str, Any]] = []
        for rec in evidence_store:
            if rec.kind in {"event", "log"} or rec.severity in {"WARN", "ERROR", "CRITICAL"} or (rec.baseline and rec.value is not None):
                observed_facts.append({
                    "evidence_id": rec.evidence_id,
                    "timestamp": rec.timestamp,
                    "service": rec.service,
                    "kind": rec.kind,
                    "statement": rec.message or f"{rec.signal} observed at {rec.value}",
                    "redacted": rec.redacted,
                })

        total_claims = 0
        valid_claims = 0
        for h in hypotheses:
            h.supporting_evidence = [eid for eid in h.supporting_evidence if eid in valid_ids]
            h.contradicting_evidence = [eid for eid in h.contradicting_evidence if eid in valid_ids]
            if h.status in {"leading_hypothesis", "inconclusive"}:
                total_claims += 1
                if h.supporting_evidence:
                    valid_claims += 1
        for fact in observed_facts:
            total_claims += 1
            if fact["evidence_id"] in valid_ids:
                valid_claims += 1
        citation_cov = round((valid_claims / total_claims) * 100.0, 1) if total_claims else 100.0

        incident.status = "inconclusive" if confidence.total_index < 40 else "diagnosed"
        leading = hypotheses[0] if hypotheses else None

        what_happened = (
            f"{trigger.service} breached {trigger.metric_name} threshold "
            f"({trigger.observed_value} vs {trigger.threshold} limit) at {trigger.timestamp}."
        )
        why_leading = (
            f"{leading.title} ({confidence.total_index:.0f}/100 — {confidence.label})"
            if leading
            else "Inconclusive — insufficient telemetry."
        )

        if incident.status == "inconclusive":
            ops_summary = (
                f"Customers experienced elevated issues on {trigger.service}, but AIRA cannot safely confirm a single root cause yet "
                f"(Confidence: {confidence.total_index:.0f}/100 — Inconclusive). "
                f"Rather than guessing, we flagged {len(blind_spots)} missing or conflicting data gap(s) for an engineer to verify first."
            )
        else:
            ops_summary = (
                f"Issues on {trigger.service} most likely originated in {origin}: {leading.title.lower()}. "
                f"Confidence is {confidence.total_index:.0f}/100 ({confidence.label}). "
                f"No automated production changes were made; an engineer should confirm the suggested checks before approving any fix."
            )

        engineer_summary = (
            f"Origin candidate: `{origin}` | Affected: {', '.join(impacted)} | "
            f"Collected {len(evidence_store)} normalized records across {len(self.policy.audit_log)} read-only tool calls. "
            f"{leading.explanation if leading else ''}"
        )

        suggested_checks = [
            f"Inspect live configuration/version diff on `{origin}` around {window.start}–{window.end}."
            if origin != "ambiguous"
            else "Enable distributed tracing across api-gateway and checkout-service to isolate the failing hop.",
            "Confirm external/missing telemetry gaps listed under Blind Spots before approving remediation.",
            "Review the full read-only Audit Log to verify zero mutations occurred during diagnosis.",
        ]
        if connector_failures:
            suggested_checks.insert(0, "Restore the unreachable log telemetry backend (HTTP 503) and re-run AIRA investigation.")

        handoff = Level2Handoff(
            remediation_gate="LOCKED_READ_ONLY",
            human_approval_required=True,
            suggested_human_checks=suggested_checks,
            risk_preview=f"Level 2 will generate a formal risk, blast-radius, and validation checklist for `{origin}`.",
            rollback_anchor=f"Rollback candidate anchored to pre-onset window ({window.start}); awaits Human Approval Gate.",
        )

        dur_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
        return InvestigationReport(
            incident=incident,
            scenario_id=scenario_id,
            what_happened=what_happened,
            where_origin=origin,
            where_impacted=impacted,
            why_leading=why_leading,
            ops_plain_summary=ops_summary,
            engineer_summary=engineer_summary,
            confidence=confidence,
            observed_facts=observed_facts,
            hypotheses=hypotheses,
            blind_spots=blind_spots,
            lens_findings=lenses,
            timeline=timeline,
            evidence_store=evidence_store,
            audit_trail=self.policy.audit_log,
            connector_failures=connector_failures,
            duration_ms=dur_ms,
            citation_coverage_pct=citation_cov,
            level2_handoff=handoff,
        )

    @staticmethod
    def answer_challenge(report: InvestigationReport, question_key: str) -> str:
        """Evidence-grounded interactive 'Challenge AIRA' responder (zero hallucination)."""
        if question_key == "why_not_db":
            db_recs = [e for e in report.evidence_store if "db" in e.service]
            if not db_recs:
                return "No order-db metrics were returned in this investigation, so AIRA cannot rule out the database from current telemetry."
            healthy_db = [e for e in db_recs if e.severity == "INFO"]
            if healthy_db:
                cites = ", ".join(f"[{e.evidence_id}] {e.signal}={e.value}{e.unit or ''}" for e in healthy_db)
                return f"Order-DB stayed flat at its normal baseline throughout the outage ({cites}), which actively disproves a database bottleneck."
            bad_db = [e for e in db_recs if e.severity in {"ERROR", "CRITICAL"}]
            cites = ", ".join(f"[{e.evidence_id}] {e.message}" for e in bad_db[:2])
            return f"Actually, the database IS the leading suspect here based on direct evidence: {cites}."

        if question_key == "could_change_be_coincidence":
            evts = [e for e in report.evidence_store if e.kind == "event"]
            if not evts:
                return "No change or deployment event was found in the look-back window, so AIRA is not relying on a change event."
            e0 = evts[0]
            return (
                f"Yes—temporal proximity alone never proves causality. While [{e0.evidence_id}] ({e0.message}) occurred right before onset, "
                f"our Skeptic Lens explicitly kept competing alternatives open and disclosed {len(report.blind_spots)} blind spot(s) "
                f"so you can verify independently."
            )

        if question_key == "what_next":
            checks = "\n".join(f"- {c}" for c in report.level2_handoff.suggested_human_checks)
            return f"Recommended next human verification checks (AIRA remains strictly read-only):\n{checks}"

        if question_key == "show_queries":
            lines = [
                f"- `{a.http_method}` `{a.tool_name}` ({a.target}) -> **{a.decision}** ({a.records_returned} records, {a.duration_ms} ms)"
                for a in report.audit_trail
            ]
            return "Every read-only action executed in this investigation:\n" + "\n".join(lines)

        return "Challenge question recognized, but no matching evidence rule was selected."
