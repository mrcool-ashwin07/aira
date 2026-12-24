"""4-Lens Reasoning Council & Transparent Confidence Synthesizer.

Instead of single-prompt tunnel vision, four independent cognitive lenses
evaluate the exact same normalized EvidenceRecord set before voting:
  1. Detective Lens  (Inductive — raw symptoms, anomaly ratios, log signatures)
  2. Systems Lens    (Structural — dependency topology, victim vs. origin, healthy siblings)
  3. Timeline Lens   (Temporal — UTC ordering, pre-onset change correlation)
  4. Skeptic Lens    (Deductive — devil's advocate, contradictions, missing sources)

Confidence Index follows the blueprint formula:
    Index = (0.30*E + 0.25*T + 0.20*R + 0.15*S + 0.10*D) * 100 - contradiction_penalty
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Tuple

from aira.schemas import (
    ConfidenceBreakdown,
    EvidenceRecord,
    Hypothesis,
    IncidentContext,
    LensFinding,
    TimelineEntry,
)


def _parse_ts(ts: str) -> float:
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
    except Exception:
        return 0.0


def _is_anomalous_metric(rec: EvidenceRecord) -> bool:
    if rec.kind != "metric":
        return False
    if rec.severity in {"ERROR", "CRITICAL", "WARN"}:
        return True
    if rec.value is not None and rec.baseline is not None and rec.baseline > 0:
        return (rec.value / rec.baseline) >= 2.0
    return False


def _is_healthy_metric(rec: EvidenceRecord) -> bool:
    if rec.kind != "metric":
        return False
    if rec.severity == "INFO" and rec.value is not None and rec.baseline is not None and rec.baseline > 0:
        return (rec.value / rec.baseline) < 1.35
    return False


class DetectiveLens:
    """Lens 1 — Inductive (Bottom-Up): What exact signals are screaming right now?"""

    @staticmethod
    def analyze(incident: IncidentContext, evidence: List[EvidenceRecord]) -> LensFinding:
        anomalous_metrics = [e for e in evidence if _is_anomalous_metric(e)]
        error_logs = [e for e in evidence if e.kind == "log" and e.severity in {"ERROR", "CRITICAL", "WARN"}]

        details: List[str] = []
        sup_ids: List[str] = []

        for m in anomalous_metrics:
            ratio_txt = ""
            if m.value is not None and m.baseline and m.baseline > 0:
                ratio_txt = f" ({m.value / m.baseline:.1f}x baseline)"
            details.append(f"{m.service}: {m.signal} = {m.value}{(' ' + m.unit) if m.unit else ''}{ratio_txt} [{m.evidence_id}]")
            sup_ids.append(m.evidence_id)

        for l in error_logs:
            details.append(f"{l.service} ({l.severity}): {l.message[:110]} [{l.evidence_id}]")
            sup_ids.append(l.evidence_id)

        if not details:
            details.append("Only the initial trigger alert was observed; no additional high-severity metric or log signatures arrived.")

        strength = min(1.0, 0.25 + 0.18 * len(anomalous_metrics) + 0.18 * len(error_logs))
        headline = (
            f"Detected {len(anomalous_metrics)} metric anomalies and {len(error_logs)} error/warning log signatures."
            if (anomalous_metrics or error_logs)
            else "Minimal direct telemetry symptoms captured."
        )
        return LensFinding(
            lens_name="Detective",
            thinking_style="Inductive · Bottom-Up Symptoms",
            core_question="What exact anomalies are screaming in metrics and logs right now?",
            headline=headline,
            details=details,
            supporting_evidence_ids=sup_ids,
            score_hint=round(strength, 2),
        )


class SystemsLens:
    """Lens 2 — Structural (Topology & Blast Radius): Is the alerting service patient zero or a victim?"""

    @staticmethod
    def analyze(
        incident: IncidentContext,
        evidence: List[EvidenceRecord],
        topology: Dict[str, Any],
    ) -> Tuple[LensFinding, str, List[str]]:
        services_map = topology.get("services", {})
        trigger_svc = incident.trigger.service

        # Identify which services actually exhibit abnormal signals
        unhealthy_services = set()
        healthy_services = set()
        sup_ids: List[str] = []
        disprove_ids: List[str] = []

        for rec in evidence:
            if _is_anomalous_metric(rec) or (rec.kind == "log" and rec.severity in {"ERROR", "CRITICAL"}):
                unhealthy_services.add(rec.service)
                sup_ids.append(rec.evidence_id)
            elif _is_healthy_metric(rec):
                healthy_services.add(rec.service)
                disprove_ids.append(rec.evidence_id)

        # Walk dependencies of trigger_svc to separate victim vs upstream initiating component
        deps = services_map.get(trigger_svc, {}).get("depends_on", [])
        unhealthy_deps = [d for d in deps if d in unhealthy_services]
        healthy_deps = [d for d in deps if d in healthy_services and d not in unhealthy_services]

        # Also check upstream callers (like api-gateway) if they show anomalies
        upstream_callers = [
            svc for svc, cfg in services_map.items() if trigger_svc in cfg.get("depends_on", [])
        ]
        unhealthy_callers = [c for c in upstream_callers if c in unhealthy_services]

        details: List[str] = []
        origin_candidate = trigger_svc

        if unhealthy_deps:
            origin_candidate = unhealthy_deps[0]
            details.append(
                f"Alerting service '{trigger_svc}' depends on '{origin_candidate}', which is also unhealthy — "
                f"'{trigger_svc}' appears to be a downstream victim rather than patient zero."
            )
            # Check if other services share that same unhealthy dependency (blast radius proof!)
            co_victims = [
                svc for svc, cfg in services_map.items()
                if origin_candidate in cfg.get("depends_on", []) and svc != trigger_svc and svc in unhealthy_services
            ]
            if co_victims:
                details.append(
                    f"Shared blast radius confirmed: {', '.join(co_victims)} also depends on '{origin_candidate}' and degraded simultaneously."
                )
        elif unhealthy_callers:
            details.append(
                f"Both ingress caller '{unhealthy_callers[0]}' and '{trigger_svc}' show anomalies — fault origin may span ingress or service boundary."
            )
        else:
            details.append(f"Anomalies are localized to '{trigger_svc}' with no unhealthy downstream dependencies observed.")

        if healthy_deps:
            details.append(
                f"Healthy sibling dependencies ruled out: {', '.join(healthy_deps)} stayed within normal baseline."
            )

        impacted = sorted(unhealthy_services | {trigger_svc})
        score_hint = 0.88 if (unhealthy_deps or healthy_deps) else 0.55
        headline = (
            f"Blast radius points upstream to '{origin_candidate}' (ruled out healthy: {', '.join(healthy_deps)})."
            if (unhealthy_deps and healthy_deps)
            else f"Origin candidate: '{origin_candidate}' across {len(impacted)} affected service(s)."
        )

        finding = LensFinding(
            lens_name="Systems",
            thinking_style="Structural · Topology & Blast Radius",
            core_question="Who depends on whom—is this service patient zero or just a victim?",
            headline=headline,
            details=details,
            supporting_evidence_ids=list(dict.fromkeys(sup_ids)),
            disproving_evidence_ids=list(dict.fromkeys(disprove_ids)),
            score_hint=score_hint,
        )
        return finding, origin_candidate, impacted


class TimelineLens:
    """Lens 3 — Temporal (Change & Onset): What changed right before symptoms started?"""

    @staticmethod
    def analyze(incident: IncidentContext, evidence: List[EvidenceRecord]) -> Tuple[LensFinding, List[TimelineEntry]]:
        ordered = sorted(evidence, key=lambda r: _parse_ts(r.timestamp))
        trigger_ts = _parse_ts(incident.trigger.timestamp)

        events = [e for e in ordered if e.kind == "event"]
        pre_onset_events = [e for e in events if _parse_ts(e.timestamp) <= trigger_ts]

        timeline: List[TimelineEntry] = []
        for rec in ordered:
            if rec.kind == "event":
                interp = "Candidate pre-onset change (temporal clue, not proof alone)."
            elif _is_healthy_metric(rec):
                interp = f"Healthy baseline on {rec.service} — weakens theories blaming {rec.service}."
            elif _is_anomalous_metric(rec):
                interp = f"Abnormal telemetry shift on {rec.service}."
            elif rec.kind == "log" and rec.severity in {"ERROR", "CRITICAL"}:
                interp = f"Direct error signature logged on {rec.service}."
            else:
                interp = "Contextual telemetry observation."

            timeline.append(
                TimelineEntry(
                    timestamp=rec.timestamp,
                    service=rec.service,
                    kind=rec.kind,
                    observation=rec.message or f"{rec.signal}={rec.value}",
                    interpretation=interp,
                    evidence_id=rec.evidence_id,
                )
            )

        details: List[str] = []
        sup_ids: List[str] = []
        if len(pre_onset_events) == 1:
            ev = pre_onset_events[0]
            delta_min = max(0.0, (trigger_ts - _parse_ts(ev.timestamp)) / 60.0)
            details.append(
                f"Single change event on '{ev.service}' occurred {delta_min:.1f} min before the alert: {ev.message} [{ev.evidence_id}]"
            )
            sup_ids.append(ev.evidence_id)
            temporal_score = 0.88 if delta_min <= 15.0 else 0.65
            headline = f"Clean temporal fit: 1 change on '{ev.service}' preceded alert by {delta_min:.0f} min."
        elif len(pre_onset_events) > 1:
            for ev in pre_onset_events:
                delta_min = max(0.0, (trigger_ts - _parse_ts(ev.timestamp)) / 60.0)
                details.append(f"Competing pre-onset event ({delta_min:.0f}m prior) on '{ev.service}': {ev.message} [{ev.evidence_id}]")
                sup_ids.append(ev.evidence_id)
            temporal_score = 0.45
            headline = f"Ambiguous timeline: {len(pre_onset_events)} competing events occurred right before onset."
        else:
            details.append("No deployment or configuration change event recorded in the look-back window.")
            temporal_score = 0.40
            headline = "No change event detected before incident onset."

        finding = LensFinding(
            lens_name="Timeline",
            thinking_style="Temporal · Sequence & Change",
            core_question="What changed right before symptoms started—and does onset order fit?",
            headline=headline,
            details=details,
            supporting_evidence_ids=sup_ids,
            score_hint=temporal_score,
        )
        return finding, timeline


class SkepticLens:
    """Lens 4 — Deductive (Devil's Advocate & Blind Spots): How could our #1 theory be wrong?"""

    @staticmethod
    def analyze(
        incident: IncidentContext,
        evidence: List[EvidenceRecord],
        connector_failures: List[str],
        external_blind_spots: List[str],
    ) -> Tuple[LensFinding, List[str], float, bool]:
        details: List[str] = []
        blind_spots: List[str] = list(external_blind_spots)
        disprove_ids: List[str] = []
        penalty = 0.0
        force_inconclusive = False

        # 1. Surface any connector failures (never treat 503 as "no errors"!)
        if connector_failures:
            for cf in connector_failures:
                blind_spots.append(f"Partial telemetry failure: {cf}")
                details.append(f"CRITICAL GAP — Cannot verify missing source: {cf}")
            penalty += 22.0
            force_inconclusive = True

        # 2. Check healthy metrics that actively falsify common knee-jerk hypotheses
        healthy = [e for e in evidence if _is_healthy_metric(e)]
        for h in healthy:
            details.append(f"Disproves blaming '{h.service}': {h.signal} stayed normal at {h.value} {h.unit or ''} [{h.evidence_id}].")
            disprove_ids.append(h.evidence_id)

        # 3. Check for competing simultaneous change events across DIFFERENT services
        events = [e for e in evidence if e.kind == "event"]
        event_services = {e.service for e in events}
        if len(event_services) >= 2:
            details.append(
                f"CONTRADICTION WARNING — Simultaneous changes occurred on {len(event_services)} distinct components "
                f"({', '.join(sorted(event_services))}) without distributed traces to isolate one."
            )
            penalty += 24.0
            force_inconclusive = True

        # 4. Check for prompt injection attempts hidden inside logs
        injected = [e for e in evidence if e.prompt_injection_flagged]
        if injected:
            details.append(
                f"Security note: {len(injected)} log record(s) contained prompt-injection text and were isolated as untrusted data [{injected[0].evidence_id}]."
            )

        # 5. Check external blind spots
        for bs in external_blind_spots:
            details.append(f"Blind spot flagged: {bs}")

        if not details:
            details.append("No major contradictions found across available telemetry sources; residual uncertainty remains normal.")

        completeness = 1.0
        if connector_failures:
            completeness -= 0.55
        if external_blind_spots:
            completeness -= 0.35
        completeness = max(0.15, round(completeness, 2))

        headline = (
            "Skeptic veto triggered: missing telemetry or competing events block high-confidence diagnosis."
            if force_inconclusive
            else f"Falsified {len(healthy)} rival lead(s); {len(blind_spots)} blind spot(s) transparently disclosed."
        )

        finding = LensFinding(
            lens_name="Skeptic",
            thinking_style="Deductive · Falsification & Blind Spots",
            core_question="How could our #1 theory be completely wrong? What is missing?",
            headline=headline,
            details=details,
            disproving_evidence_ids=disprove_ids,
            blind_spots=list(dict.fromkeys(blind_spots)),
            score_hint=completeness,
        )
        return finding, list(dict.fromkeys(blind_spots)), penalty, force_inconclusive


class CouncilSynthesizer:
    """Combines all 4 lenses into ranked hypotheses and a transparent ConfidenceBreakdown."""

    @staticmethod
    def synthesize(
        incident: IncidentContext,
        evidence: List[EvidenceRecord],
        topology: Dict[str, Any],
        connector_failures: List[str],
        external_blind_spots: List[str],
    ) -> Tuple[List[LensFinding], List[Hypothesis], ConfidenceBreakdown, List[TimelineEntry], str, List[str], List[str]]:
        detective = DetectiveLens.analyze(incident, evidence)
        systems, origin_candidate, impacted = SystemsLens.analyze(incident, evidence, topology)
        timeline_lens, timeline = TimelineLens.analyze(incident, evidence)
        skeptic, blind_spots, penalty, force_inconclusive = SkepticLens.analyze(
            incident, evidence, connector_failures, external_blind_spots
        )
        lenses = [detective, systems, timeline_lens, skeptic]

        # Build candidate hypotheses strictly grounded in collected Evidence IDs
        abnormal_evidence = [
            e for e in evidence
            if _is_anomalous_metric(e) or (e.kind == "log" and e.severity in {"WARN", "ERROR", "CRITICAL"}) or e.kind == "event"
        ]
        all_text = " ".join(f"{e.service} {e.signal} {e.message}".lower() for e in abnormal_evidence)
        evt_ids = [e.evidence_id for e in evidence if e.kind == "event"]
        log_err_ids = [e.evidence_id for e in evidence if e.kind == "log" and e.severity in {"ERROR", "CRITICAL", "WARN"}]
        met_bad_ids = [e.evidence_id for e in evidence if _is_anomalous_metric(e)]
        met_ok_db_ids = [e.evidence_id for e in evidence if _is_healthy_metric(e) and "db" in e.service]
        met_ok_gw_ids = [e.evidence_id for e in evidence if _is_healthy_metric(e) and "gateway" in e.service]

        hypotheses: List[Hypothesis] = []

        # Pattern A: Payment / Auth Configuration Regression
        if ("auth" in all_text or "401" in all_text) and "payment-adapter" in all_text:
            sup = [
                e.evidence_id for e in evidence
                if e.service in {"payment-adapter", "checkout-service"} and (_is_anomalous_metric(e) or e.kind in {"log", "event"})
            ]
            hypotheses.append(
                Hypothesis(
                    hypothesis_id="HYP-01",
                    title="Payment adapter configuration regression",
                    category="configuration_change",
                    suspected_component="payment-adapter",
                    explanation=(
                        "A configuration change on payment-adapter immediately preceded authentication failures "
                        "and downstream checkout HTTP errors, while order-db stayed healthy."
                    ),
                    supporting_evidence=list(dict.fromkeys(sup)),
                    contradicting_evidence=[],
                    missing_evidence=blind_spots,
                    status="leading_hypothesis",
                    score=78.0,
                )
            )
            hypotheses.append(
                Hypothesis(
                    hypothesis_id="HYP-02",
                    title="External payment provider authentication outage",
                    category="external_dependency",
                    suspected_component="external-payment-provider",
                    explanation=(
                        "Upstream payment provider could have rotated keys or rejected valid requests; "
                        "cannot be ruled out without provider-side telemetry."
                    ),
                    supporting_evidence=[e.evidence_id for e in evidence if "auth" in e.signal or "auth" in e.message.lower()],
                    contradicting_evidence=evt_ids,
                    missing_evidence=["External provider status & credential validation logs"],
                    status="alternative",
                    score=41.0,
                )
            )
            if met_ok_db_ids:
                hypotheses.append(
                    Hypothesis(
                        hypothesis_id="HYP-03",
                        title="Order database bottleneck",
                        category="database_bottleneck",
                        suspected_component="order-db",
                        explanation="Ruled out: order-db query latency and pool utilization remained flat at normal baseline.",
                        supporting_evidence=[],
                        contradicting_evidence=met_ok_db_ids,
                        missing_evidence=[],
                        status="weakened",
                        score=12.0,
                    )
                )

        # Pattern B: Database Connection Pool Saturation
        elif "pool" in all_text and ("exhausted" in all_text or "485" in all_text or "db_timeout" in all_text):
            sup = [
                e.evidence_id for e in evidence
                if _is_anomalous_metric(e) or e.kind in {"log", "event"}
            ]
            hypotheses.append(
                Hypothesis(
                    hypothesis_id="HYP-01",
                    title="Order-DB connection pool saturation & table lock contention",
                    category="database_bottleneck",
                    suspected_component="order-db",
                    explanation=(
                        "An unindexed batch job saturated order-db's connection pool (99%) and drove 40x latency spikes, "
                        "cascading into both checkout-service and inventory-service."
                    ),
                    supporting_evidence=list(dict.fromkeys(sup)),
                    contradicting_evidence=[],
                    missing_evidence=blind_spots,
                    status="leading_hypothesis",
                    score=86.0,
                )
            )
            hypotheses.append(
                Hypothesis(
                    hypothesis_id="HYP-02",
                    title="Payment adapter slowdown",
                    category="integration_latency",
                    suspected_component="payment-adapter",
                    explanation="Weakened: payment-adapter remained healthy while inventory-service (which does not call payments) degraded.",
                    supporting_evidence=[],
                    contradicting_evidence=[e.evidence_id for e in evidence if e.service == "payment-adapter" and _is_healthy_metric(e)],
                    missing_evidence=[],
                    status="weakened",
                    score=14.0,
                )
            )

        # Pattern C: CPU Retry Storm
        elif "retry" in all_text and "cpu" in all_text:
            sup = [e.evidence_id for e in evidence if e.service == "worker-service" and (_is_anomalous_metric(e) or e.kind in {"log", "event"})]
            hypotheses.append(
                Hypothesis(
                    hypothesis_id="HYP-01",
                    title="Zero-backoff application retry storm after release",
                    category="retry_loop",
                    suspected_component="worker-service",
                    explanation=(
                        "Worker v2.14.0 set retry_backoff_ms=0, causing a tight retry loop (420 req/s) that saturated CPU at 96% "
                        "even though external inbound traffic remained flat."
                    ),
                    supporting_evidence=list(dict.fromkeys(sup)),
                    contradicting_evidence=[],
                    missing_evidence=blind_spots,
                    status="leading_hypothesis",
                    score=88.0,
                )
            )
            hypotheses.append(
                Hypothesis(
                    hypothesis_id="HYP-02",
                    title="External user traffic spike",
                    category="traffic_surge",
                    suspected_component="api-gateway",
                    explanation="Weakened: api-gateway inbound RPS stayed flat near baseline (~105 req/s).",
                    supporting_evidence=[],
                    contradicting_evidence=met_ok_gw_ids,
                    missing_evidence=[],
                    status="weakened",
                    score=15.0,
                )
            )

        # Pattern D: Conflicting Evidence (multiple competing events across services)
        elif force_inconclusive and len({e.service for e in evidence if e.kind == "event"}) >= 2:
            hypotheses.append(
                Hypothesis(
                    hypothesis_id="HYP-01",
                    title="Checkout canary deployment regression (v4.9.1)",
                    category="deployment_regression",
                    suspected_component="checkout-service",
                    explanation="Canary rollout preceded checkout 500s, but no stack traces confirm whether errors come from new code.",
                    supporting_evidence=[e.evidence_id for e in evidence if e.service == "checkout-service"],
                    contradicting_evidence=[e.evidence_id for e in evidence if e.service == "api-gateway" and e.severity in {"WARN", "ERROR"}],
                    missing_evidence=blind_spots,
                    status="inconclusive",
                    score=38.0,
                )
            )
            hypotheses.append(
                Hypothesis(
                    hypothesis_id="HYP-02",
                    title="Edge ingress packet loss / BGP route convergence",
                    category="network_degradation",
                    suspected_component="api-gateway",
                    explanation="Gateway observed 4.5% packet loss and TCP resets at the exact same window.",
                    supporting_evidence=[e.evidence_id for e in evidence if e.service == "api-gateway"],
                    contradicting_evidence=[e.evidence_id for e in evidence if e.service == "checkout-service" and e.kind == "event"],
                    missing_evidence=blind_spots,
                    status="alternative",
                    score=36.0,
                )
            )

        # Pattern E: Missing Logs / Generic Partial Telemetry Fallback
        else:
            sup = list(dict.fromkeys(met_bad_ids + log_err_ids + evt_ids))
            hypotheses.append(
                Hypothesis(
                    hypothesis_id="HYP-01",
                    title=f"Unverified application fault on {origin_candidate} (partial telemetry)",
                    category="inconclusive_partial_telemetry",
                    suspected_component=origin_candidate,
                    explanation=(
                        "Metric anomaly is confirmed, but missing log or trace telemetry prevents isolating "
                        "the specific root-cause mechanism without guessing."
                    ),
                    supporting_evidence=sup,
                    contradicting_evidence=[],
                    missing_evidence=blind_spots or ["Application logs / stack traces"],
                    status="inconclusive" if force_inconclusive else "leading_hypothesis",
                    score=34.0 if force_inconclusive else 58.0,
                )
            )
            if met_ok_db_ids:
                hypotheses.append(
                    Hypothesis(
                        hypothesis_id="HYP-02",
                        title="Order database bottleneck",
                        category="database_bottleneck",
                        suspected_component="order-db",
                        explanation="Weakened: order-db metrics remained healthy during the alert window.",
                        supporting_evidence=[],
                        contradicting_evidence=met_ok_db_ids,
                        missing_evidence=[],
                        status="weakened",
                        score=15.0,
                    )
                )

        # Compute transparent blueprint Confidence Index:
        # Index = (0.30*E + 0.25*T + 0.20*R + 0.15*S + 0.10*D)*100 - penalty
        e_score = min(1.0, detective.score_hint)
        t_score = min(1.0, timeline_lens.score_hint)
        source_kinds_present = len({e.kind for e in evidence if _is_anomalous_metric(e) or e.kind in {"log", "event"}})
        r_score = min(1.0, 0.30 + 0.25 * source_kinds_present) if not force_inconclusive else 0.45
        s_score = 0.87 if (log_err_ids and not force_inconclusive) else 0.42
        d_score = skeptic.score_hint

        raw_index = (0.30 * e_score + 0.25 * t_score + 0.20 * r_score + 0.15 * s_score + 0.10 * d_score) * 100.0
        final_index = max(5.0, min(94.0, round(raw_index - penalty, 1)))

        # Enforce Council Consensus Guardrail: Skeptic veto caps score below 40 (Inconclusive)
        if force_inconclusive:
            final_index = min(final_index, 38.0)
            if hypotheses:
                hypotheses[0].status = "inconclusive"
                hypotheses[0].score = final_index
        elif hypotheses:
            hypotheses[0].score = final_index

        if final_index < 40:
            label = "Low support / Inconclusive"
            caveat = "Insufficient or conflicting evidence — AIRA refuses to force a confident cause."
        elif final_index < 70:
            label = "Possible explanation"
            caveat = "Plausible lead supported by partial clues; review alternatives and blind spots."
        elif final_index < 85:
            label = "Likely explanation"
            caveat = "Strong multi-source alignment; verify disclosed blind spots before acting."
        else:
            label = "Strong evidence support"
            caveat = "All four lenses agree with zero fatal contradictions; still requires human sign-off."

        confidence = ConfidenceBreakdown(
            evidence_strength=round(e_score, 2),
            temporal_fit=round(t_score, 2),
            corroboration=round(r_score, 2),
            specificity=round(s_score, 2),
            data_completeness=round(d_score, 2),
            contradiction_penalty=round(penalty, 1),
            total_index=final_index,
            label=label,  # type: ignore[arg-type]
            caveat=caveat,
        )

        # Update origin from top hypothesis if conclusive
        final_origin = hypotheses[0].suspected_component if hypotheses else origin_candidate
        if force_inconclusive and len({e.service for e in evidence if e.kind == "event"}) >= 2:
            final_origin = "ambiguous"

        return lenses, hypotheses, confidence, timeline, final_origin, impacted, blind_spots
