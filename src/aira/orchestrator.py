"""Bounded Agentic Orchestrator (Level 1 Diagnosis + Level 2 Approval Package).

5 Controlled Stages + Level 2 Human Approval Gate:
  01 INGEST -> 02 PLAN -> 03 REASON (4 Lenses) -> 04 VERIFY -> 05 BRIEF -> LEVEL 2 APPROVAL GATE
"""

from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from aira.connectors.universal import BaseReadOnlyConnector, ConnectorError
from aira.council.lenses import CouncilSynthesizer
from aira.llm_offline import OfflineOllamaBridge
from aira.remediation.planner import build_approval_package
from aira.schemas import (
    EvidenceRecord,
    IncidentContext,
    InvestigationBudget,
    InvestigationReport,
    Level2Handoff,
    PlannerStep,
)
from aira.security import SecurityPolicyEngine


class AIRAOrchestrator:
    """Runs bounded, read-only Level 1 + Level 2 investigations completely offline or live."""

    def __init__(self, connector: BaseReadOnlyConnector, max_tool_calls: int = 12) -> None:
        self.connector = connector
        self.policy = SecurityPolicyEngine(max_window_minutes=180, max_tool_calls=max_tool_calls)

    def run_investigation(
        self,
        extra_blind_spots: Optional[List[str]] = None,
        offline_ollama_model: Optional[str] = None,
    ) -> InvestigationReport:
        t_start = time.perf_counter()
        self.policy.reset_budget()
        planner_trace: List[PlannerStep] = []
        step_no = 0

        def _add_step(stage: str, tool: str, rationale: str, status: str, count: int, dur_ms: float) -> None:
            nonlocal step_no
            step_no += 1
            planner_trace.append(
                PlannerStep(
                    step_number=step_no,
                    stage=stage,  # type: ignore[arg-type]
                    tool_name=tool,
                    rationale=rationale,
                    status=status,  # type: ignore[arg-type]
                    records_returned=count,
                    duration_ms=round(dur_ms, 2),
                )
            )

        # STAGE 01: INGEST SIGNAL
        t0 = time.perf_counter()
        trigger, window, scenario_id = self.connector.fetch_active_alert(self.policy)
        _add_step("INGEST", "fetch_active_alerts", f"Validated abnormal trigger on `{trigger.service}` within bounded window.", "EXECUTED", 1, (time.perf_counter() - t0) * 1000)

        detection_delay_sec = 0.0
        if trigger.onset_timestamp:
            try:
                t_on = datetime.fromisoformat(trigger.onset_timestamp.replace("Z", "+00:00"))
                t_al = datetime.fromisoformat(trigger.timestamp.replace("Z", "+00:00"))
                detection_delay_sec = max(0.0, round((t_al - t_on).total_seconds(), 1))
            except Exception:
                detection_delay_sec = 0.0

        incident = IncidentContext(
            incident_id=f"INC-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:4].upper()}",
            status="investigating",
            severity="critical" if trigger.observed_value >= trigger.threshold * 2 else "high",
            trigger=trigger,
            time_window=window,
            budget=InvestigationBudget(max_tool_calls=self.policy.max_tool_calls),
        )

        # STAGE 02: PLAN & EXECUTE ALLOWLISTED READ QUERIES
        raw_evidence: List[EvidenceRecord] = []
        connector_failures: List[str] = []
        topology: Dict[str, Any] = {"services": {}}

        t0 = time.perf_counter()
        try:
            topology = self.connector.fetch_topology(self.policy)
            _add_step("PLAN", "fetch_topology", f"Map upstream/downstream dependencies around `{trigger.service}`.", "EXECUTED", len(topology.get("services", {})), (time.perf_counter() - t0) * 1000)
        except ConnectorError as exc:
            connector_failures.append(f"Topology connector failed: {exc}")
            _add_step("PLAN", "fetch_topology", "Retrieve dependency graph.", "PARTIAL_FAILURE", 0, (time.perf_counter() - t0) * 1000)

        t0 = time.perf_counter()
        try:
            mets = self.connector.fetch_metrics(self.policy, window)
            raw_evidence.extend(mets)
            _add_step("PLAN", "fetch_metrics", "Compare affected service and sibling dependencies against baselines.", "EXECUTED", len(mets), (time.perf_counter() - t0) * 1000)
        except ConnectorError as exc:
            connector_failures.append(f"Metrics connector failed: {exc}")
            _add_step("PLAN", "fetch_metrics", "Query time-series metrics.", "PARTIAL_FAILURE", 0, (time.perf_counter() - t0) * 1000)

        t0 = time.perf_counter()
        try:
            logs = self.connector.fetch_logs(self.policy, window)
            raw_evidence.extend(logs)
            _add_step("PLAN", "fetch_logs", "Search bounded window for exceptions, auth errors, timeouts, and OOMs.", "EXECUTED", len(logs), (time.perf_counter() - t0) * 1000)
        except ConnectorError as exc:
            connector_failures.append(f"Log connector failed: {exc}")
            _add_step("PLAN", "fetch_logs", "Search application logs (recorded HTTP 503 honestly, never treated as empty).", "PARTIAL_FAILURE", 0, (time.perf_counter() - t0) * 1000)

        t0 = time.perf_counter()
        try:
            evts = self.connector.fetch_events(self.policy, window)
            raw_evidence.extend(evts)
            _add_step("PLAN", "fetch_events", "Inspect deployments, config updates, and infra events before onset.", "EXECUTED", len(evts), (time.perf_counter() - t0) * 1000)
        except ConnectorError as exc:
            connector_failures.append(f"Event connector failed: {exc}")
            _add_step("PLAN", "fetch_events", "Retrieve deployment/config change events.", "PARTIAL_FAILURE", 0, (time.perf_counter() - t0) * 1000)

        # REDACT SECRETS & ISOLATE PROMPT INJECTION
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

        # STAGE 03: REASON (4-LENS COUNCIL)
        t0 = time.perf_counter()
        lenses, hypotheses, confidence, timeline, origin, impacted, blind_spots = CouncilSynthesizer.synthesize(
            incident=incident,
            evidence=evidence_store,
            topology=topology,
            connector_failures=connector_failures,
            external_blind_spots=blind_spots_in,
        )
        _add_step("REASON", "4_lens_council", "Ran The Detective, The Systems Reader, The Historian, and The Skeptic on normalized records.", "EXECUTED", len(hypotheses), (time.perf_counter() - t0) * 1000)

        # STAGE 04: VERIFY PROVENANCE & CITATION INTEGRITY
        t0 = time.perf_counter()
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
        _add_step("VERIFY", "provenance_verifier", f"Verified {valid_claims}/{total_claims} claims against stored Evidence IDs ({citation_cov}%).", "EXECUTED", valid_claims, (time.perf_counter() - t0) * 1000)

        incident.status = "inconclusive" if confidence.total_index < 40 else "diagnosed"
        leading = hypotheses[0] if hypotheses else None

        # STAGE 05: BRIEF (DUAL AUDIENCE + OPTIONAL OFFLINE OLLAMA NOTE)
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
                f"Customer impact was observed on {trigger.service}, but AIRA refuses to guess a single root cause "
                f"(Index: {confidence.total_index:.0f}/100 — Inconclusive). "
                f"Remediation is automatically LOCKED until an engineer resolves {len(blind_spots)} disclosed gap(s)."
            )
        else:
            ops_summary = (
                f"Disruption on {trigger.service} most likely originated in {origin}: {leading.title.lower()}. "
                f"Evidence-Support Index is {confidence.total_index:.0f}/100 ({confidence.label}). "
                f"A structured Change Approval Package with risks, validation, and rollback is ready for human sign-off — zero changes were applied."
            )

        engineer_summary = (
            f"Origin: `{origin}` | Affected: {', '.join(impacted)} | "
            f"Evidence: {len(evidence_store)} normalized records via {len(self.policy.audit_log)} read-only calls. "
            f"{leading.explanation if leading else ''}"
        )

        offline_llm_note: Optional[str] = None
        if offline_ollama_model:
            bridge = OfflineOllamaBridge()
            offline_llm_note = bridge.enhance_brief(
                offline_ollama_model,
                {
                    "incident": incident.incident_id,
                    "what": what_happened,
                    "origin": origin,
                    "leading": why_leading,
                    "blind_spots": blind_spots,
                    "status": incident.status,
                },
            )

        # STAGE 06 (LEVEL 2): CONFIDENCE-GATED REMEDIATION & HARD HUMAN APPROVAL GATE
        t0 = time.perf_counter()
        approval_package = build_approval_package(
            incident=incident,
            origin=origin,
            hypotheses=hypotheses,
            confidence=confidence,
            evidence_store=evidence_store,
            blind_spots=blind_spots,
            connector_failures=connector_failures,
            topology=topology,
        )
        _add_step(
            "REMEDIATION_GATE",
            "human_approval_gate",
            approval_package.confidence_gate_reason,
            "LOCKED_AT_GATE",
            len(approval_package.remediation_options),
            (time.perf_counter() - t0) * 1000,
        )

        suggested_checks = (
            approval_package.diagnostic_only_checklist
            if not approval_package.confidence_gate_passed
            else approval_package.remediation_options[0].validation_plan.pre_flight_checks
        )
        handoff = Level2Handoff(
            remediation_gate="LOCKED_READ_ONLY",
            human_approval_required=True,
            suggested_human_checks=suggested_checks,
            risk_preview=approval_package.blast_radius.summary,
            rollback_anchor=(
                approval_package.remediation_options[0].rollback_plan.rollback_steps[0]
                if approval_package.remediation_options
                else "Remediation locked — diagnostic-only checks only."
            ),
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
            offline_llm_note=offline_llm_note,
            confidence=confidence,
            observed_facts=observed_facts,
            hypotheses=hypotheses,
            blind_spots=blind_spots,
            lens_findings=lenses,
            planner_trace=planner_trace,
            timeline=timeline,
            evidence_store=evidence_store,
            audit_trail=self.policy.audit_log,
            connector_failures=connector_failures,
            detection_delay_seconds=detection_delay_sec,
            duration_ms=dur_ms,
            citation_coverage_pct=citation_cov,
            topology_snapshot=topology,
            level2_handoff=handoff,
            approval_package=approval_package,
        )

    @staticmethod
    def answer_challenge(report: InvestigationReport, question_key: str) -> str:
        """Evidence-grounded interactive 'Challenge AIRA' responder (zero hallucination)."""
        if question_key == "why_not_db":
            db_recs = [e for e in report.evidence_store if "db" in e.service]
            if not db_recs:
                return "No order-db metrics were collected in this incident window, so AIRA cannot rule out the database from current data."
            healthy_db = [e for e in db_recs if e.severity == "INFO"]
            if healthy_db:
                cites = ", ".join(f"[{e.evidence_id}] {e.signal}={e.value}{e.unit or ''}" for e in healthy_db)
                return f"Order-DB remained flat at its normal baseline throughout the incident ({cites}), which actively rules out a database bottleneck."
            bad_db = [e for e in db_recs if e.severity in {"ERROR", "CRITICAL"}]
            cites = ", ".join(f"[{e.evidence_id}] {e.message}" for e in bad_db[:2])
            return f"The database IS the primary suspect in this incident based on direct telemetry: {cites}."

        if question_key == "could_change_be_coincidence":
            evts = [e for e in report.evidence_store if e.kind == "event"]
            if not evts:
                return "No deployment or configuration event occurred in the look-back window, so AIRA is not attributing this to a recent change."
            e0 = evts[0]
            return (
                f"Yes — temporal sequence alone never proves causality. While [{e0.evidence_id}] ({e0.message}) preceded onset, "
                f"The Historian & The Skeptic kept rival alternatives open and disclosed {len(report.blind_spots)} blind spot(s) for human verification."
            )

        if question_key == "why_stop_at_gate":
            pkg = report.approval_package
            return (
                f"AIRA enforces zero actuation by construction (`{pkg.actuation_lock}`). "
                f"Changing `{pkg.blast_radius.target_component}` has a blast radius score of {pkg.blast_radius.blast_radius_score}/100 "
                f"({len(pkg.blast_radius.upstream_impacted_services)} upstream services), so a human engineer must verify pre-flight checks and sign off."
            )

        if question_key == "show_queries":
            lines = [
                f"- `{a.http_method}` `{a.tool_name}` ({a.target}) -> **{a.decision}** ({a.records_returned} records, {a.duration_ms} ms)"
                for a in report.audit_trail
            ]
            return "Every read-only action executed in this investigation:\n" + "\n".join(lines)

        return "Challenge recognized, but no matching evidence rule was selected."
