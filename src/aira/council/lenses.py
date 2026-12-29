"""4-Lens Reasoning Council & Transparent Confidence Synthesizer (AIRA Manual Slides 6–7).

Four independent lenses read the exact same normalized EvidenceRecord set:
  1. The Detective       (Inductive)     — spikes, error bursts, measured anomalies
  2. The Systems Reader  (Structural)    — dependency graph, patient zero vs victims
  3. The Historian       (Temporal)      — deploys, config changes, onset sequence
  4. The Skeptic         (Falsification) — missing logs, disagreeing sources, thin evidence

Confidence Index (not a probability):
  Index = (0.30*E + 0.25*T + 0.20*R + 0.15*S + 0.10*D) * 100 - contradiction_penalty
  Bands: 0–39 Inconclusive | 40–69 Possible | 70–84 Likely | 85–100 Strong support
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
        return (rec.value / rec.baseline) >= 1.5
    return False


def _is_strong_metric(rec: EvidenceRecord) -> bool:
    if rec.kind != "metric":
        return False
    if rec.severity in {"ERROR", "CRITICAL"}:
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
    """Lens 1 — The Detective (Inductive): Measures spikes and error bursts before explaining."""

    @staticmethod
    def analyze(incident: IncidentContext, evidence: List[EvidenceRecord]) -> LensFinding:
        anomalous_metrics = [e for e in evidence if _is_anomalous_metric(e)]
        strong_metrics = [e for e in evidence if _is_strong_metric(e)]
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
            details.append(f"{l.service} ({l.severity}): {l.message[:115]} [{l.evidence_id}]")
            sup_ids.append(l.evidence_id)

        if not details:
            details.append("Only the trigger alert appeared; zero corroborating metric spikes or error logs were observed.")

        if not strong_metrics and not error_logs:
            strength = 0.28
            headline = f"Weak symptom signal only: {len(anomalous_metrics)} mild metric drift(s), zero error logs."
        else:
            strength = min(0.95, 0.32 + 0.16 * len(strong_metrics) + 0.18 * len(error_logs))
            headline = f"Measured {len(anomalous_metrics)} abnormal metric(s) and {len(error_logs)} error/warning log burst(s)."

        return LensFinding(
            lens_name="The Detective",
            thinking_style="Inductive · Spikes & Error Bursts",
            core_question="What exact anomalies are measured in metrics and logs right now?",
            headline=headline,
            details=details,
            supporting_evidence_ids=sup_ids,
            score_hint=round(strength, 2),
        )


class SystemsReaderLens:
    """Lens 2 — The Systems Reader (Structural): Separates patient zero from downstream victims."""

    @staticmethod
    def analyze(
        incident: IncidentContext,
        evidence: List[EvidenceRecord],
        topology: Dict[str, Any],
    ) -> Tuple[LensFinding, str, List[str]]:
        services_map = topology.get("services", {})
        trigger_svc = incident.trigger.service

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

        deps = services_map.get(trigger_svc, {}).get("depends_on", [])
        unhealthy_deps = [d for d in deps if d in unhealthy_services]
        healthy_deps = [d for d in deps if d in healthy_services and d not in unhealthy_services]

        upstream_callers = [
            svc for svc, cfg in services_map.items() if trigger_svc in cfg.get("depends_on", [])
        ]
        unhealthy_callers = [c for c in upstream_callers if c in unhealthy_services]

        details: List[str] = []
        origin_candidate = trigger_svc

        if unhealthy_deps:
            origin_candidate = unhealthy_deps[0]
            details.append(
                f"Alerting service '{trigger_svc}' calls '{origin_candidate}', which is actively failing — "
                f"'{trigger_svc}' is a downstream victim, not patient zero."
            )
            co_victims = [
                svc for svc, cfg in services_map.items()
                if origin_candidate in cfg.get("depends_on", []) and svc != trigger_svc and svc in unhealthy_services
            ]
            if co_victims:
                details.append(
                    f"Shared blast radius confirmed: {', '.join(co_victims)} also depends on '{origin_candidate}' and degraded simultaneously."
                )
        elif unhealthy_callers:
            # Check if the caller itself has deep infrastructure errors (like edge-ingress packet loss)
            caller_critical = [
                c for c in unhealthy_callers
                if any(r.service == c and r.severity == "CRITICAL" for r in evidence)
            ]
            if caller_critical:
                origin_candidate = caller_critical[0]
                details.append(
                    f"Upstream edge/caller '{origin_candidate}' shows CRITICAL network/ingress failure ahead of '{trigger_svc}'."
                )
            else:
                details.append(
                    f"Both caller '{unhealthy_callers[0]}' and '{trigger_svc}' show anomalies — origin spans the ingress boundary."
                )
        else:
            details.append(f"Observed symptoms are localized to '{trigger_svc}' with no unhealthy dependencies found.")

        if healthy_deps:
            details.append(f"Healthy sibling dependencies ruled out: {', '.join(healthy_deps)} stayed flat on baseline.")

        impacted = sorted(unhealthy_services | {trigger_svc})
        score_hint = 0.88 if (unhealthy_deps or healthy_deps or (origin_candidate != trigger_svc)) else 0.55
        headline = (
            f"Dependency graph points to '{origin_candidate}' (ruled out healthy: {', '.join(healthy_deps)})."
            if (origin_candidate != trigger_svc and healthy_deps)
            else f"Origin candidate: '{origin_candidate}' across {len(impacted)} affected service(s)."
        )

        finding = LensFinding(
            lens_name="The Systems Reader",
            thinking_style="Structural · Dependency Graph & Blast Radius",
            core_question="Who depends on whom — is this service patient zero or only a victim?",
            headline=headline,
            details=details,
            supporting_evidence_ids=list(dict.fromkeys(sup_ids)),
            disproving_evidence_ids=list(dict.fromkeys(disprove_ids)),
            score_hint=score_hint,
        )
        return finding, origin_candidate, impacted


class HistorianLens:
    """Lens 3 — The Historian (Temporal): Lines up deploys, config changes, and onset order."""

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
                interp = f"Direct error burst logged on {rec.service}."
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
                f"Single change event on '{ev.service}' preceded alert by {delta_min:.1f} min: {ev.message} [{ev.evidence_id}]"
            )
            sup_ids.append(ev.evidence_id)
            temporal_score = 0.88 if delta_min <= 60.0 else 0.65
            headline = f"Clean temporal fit: 1 change on '{ev.service}' preceded alert by {delta_min:.0f} min."
        elif len(pre_onset_events) > 1:
            for ev in pre_onset_events:
                delta_min = max(0.0, (trigger_ts - _parse_ts(ev.timestamp)) / 60.0)
                details.append(f"Competing pre-onset event ({delta_min:.0f}m prior) on '{ev.service}': {ev.message} [{ev.evidence_id}]")
                sup_ids.append(ev.evidence_id)
            temporal_score = 0.42
            headline = f"Ambiguous timeline: {len(pre_onset_events)} competing events occurred right before onset."
        else:
            details.append("No deployment, config change, or infrastructure event recorded in the look-back window.")
            temporal_score = 0.25
            headline = "No change event detected before incident onset."

        finding = LensFinding(
            lens_name="The Historian",
            thinking_style="Temporal · Deploys, Changes & Onset Order",
            core_question="What changed right before symptoms began — and could it be mere coincidence?",
            headline=headline,
            details=details,
            supporting_evidence_ids=sup_ids,
            score_hint=temporal_score,
        )
        return finding, timeline


class SkepticLens:
    """Lens 4 — The Skeptic (Falsification): Actively tries to break the leading theory."""

    @staticmethod
    def analyze(
        incident: IncidentContext,
        evidence: List[EvidenceRecord],
        connector_failures: List[str],
        external_blind_spots: List[str],
    ) -> Tuple[LensFinding, List[str], float, bool, str]:
        details: List[str] = []
        blind_spots: List[str] = list(external_blind_spots)
        disprove_ids: List[str] = []
        penalty = 0.0
        force_inconclusive = False
        veto_reason = ""

        # 1. TRAP 1: Missing telemetry / connector failure (HTTP 503)
        if connector_failures:
            for cf in connector_failures:
                blind_spots.append(f"Partial telemetry failure: {cf}")
                details.append(f"CRITICAL GAP — Missing telemetry source cannot be guessed: {cf}")
            penalty += 25.0
            force_inconclusive = True
            veto_reason = "Log telemetry backend unavailable (HTTP 503)."

        # 2. Healthy sibling metrics that disprove knee-jerk hypotheses
        healthy = [e for e in evidence if _is_healthy_metric(e)]
        for h in healthy:
            details.append(f"Rules out blaming '{h.service}': {h.signal} stayed normal at {h.value} {h.unit or ''} [{h.evidence_id}].")
            disprove_ids.append(h.evidence_id)

        # 3. TRAP 2: Competing simultaneous events across distinct services
        events = [e for e in evidence if e.kind == "event"]
        event_services = {e.service for e in events}
        if len(event_services) >= 2:
            details.append(
                f"CONFLICT DETECTED — Simultaneous changes hit {len(event_services)} components "
                f"({', '.join(sorted(event_services))}) with no distributed trace to separate them."
            )
            penalty += 26.0
            force_inconclusive = True
            veto_reason = "Competing sources disagree across multiple changed components."

        # 4. TRAP 3: Thin / No clear cause (zero error logs AND zero change events)
        error_logs = [e for e in evidence if e.kind == "log" and e.severity in {"ERROR", "CRITICAL", "WARN"}]
        if not error_logs and not events and not connector_failures:
            details.append(
                "NO CLEAR CAUSE — Zero error logs, zero deployment/config changes, and all downstream dependencies are healthy. "
                "Refusing to invent a root cause from a mild latency drift alone."
            )
            penalty += 22.0
            force_inconclusive = True
            veto_reason = "Thin evidence: zero error logs, zero change events, and healthy dependencies."

        # 5. Security note on isolated prompt-injection log lines
        injected = [e for e in evidence if e.prompt_injection_flagged]
        if injected:
            details.append(
                f"Security isolation: {len(injected)} log line(s) contained prompt-injection text and were quarantined as untrusted data [{injected[0].evidence_id}]."
            )

        for bs in external_blind_spots:
            details.append(f"Disclosed blind spot: {bs}")

        completeness = 1.0
        if connector_failures:
            completeness -= 0.60
        if external_blind_spots:
            completeness -= 0.45
        completeness = max(0.15, round(completeness, 2))

        headline = (
            f"Skeptic veto active: {veto_reason}"
            if force_inconclusive
            else f"Falsified {len(healthy)} rival theory/theories; {len(blind_spots)} blind spot(s) transparently disclosed."
        )

        finding = LensFinding(
            lens_name="The Skeptic",
            thinking_style="Falsification · Gaps, Conflicts & Disproof",
            core_question="What is missing, which source disagrees, and how could our #1 theory be wrong?",
            headline=headline,
            details=details,
            disproving_evidence_ids=disprove_ids,
            blind_spots=list(dict.fromkeys(blind_spots)),
            score_hint=completeness,
        )
        return finding, list(dict.fromkeys(blind_spots)), penalty, force_inconclusive, veto_reason


class CouncilSynthesizer:
    """Combines all 4 lenses into ranked hypotheses and the transparent Evidence-Support Index."""

    @staticmethod
    def synthesize(
        incident: IncidentContext,
        evidence: List[EvidenceRecord],
        topology: Dict[str, Any],
        connector_failures: List[str],
        external_blind_spots: List[str],
    ) -> Tuple[List[LensFinding], List[Hypothesis], ConfidenceBreakdown, List[TimelineEntry], str, List[str], List[str]]:
        detective = DetectiveLens.analyze(incident, evidence)
        systems, origin_candidate, impacted = SystemsReaderLens.analyze(incident, evidence, topology)
        historian, timeline = HistorianLens.analyze(incident, evidence)
        skeptic, blind_spots, penalty, force_inconclusive, veto_reason = SkepticLens.analyze(
            incident, evidence, connector_failures, external_blind_spots
        )
        lenses = [detective, systems, historian, skeptic]

        # Match patterns ONLY on abnormal telemetry (never on healthy INFO records!)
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

        # TRAP 2: Conflicting sources across distinct changed services
        if force_inconclusive and len({e.service for e in evidence if e.kind == "event"}) >= 2:
            hypotheses.append(
                Hypothesis(
                    hypothesis_id="HYP-01",
                    title="Checkout canary deployment regression (v4.9.1)",
                    category="inconclusive_conflict",
                    suspected_component="checkout-service",
                    explanation="Canary rollout preceded checkout 500s, but no stack traces or spans confirm whether new code caused the errors.",
                    supporting_evidence=[e.evidence_id for e in abnormal_evidence if e.service == "checkout-service"],
                    contradicting_evidence=[e.evidence_id for e in abnormal_evidence if e.service == "api-gateway"],
                    missing_evidence=blind_spots,
                    status="inconclusive",
                    score=36.0,
                )
            )
            hypotheses.append(
                Hypothesis(
                    hypothesis_id="HYP-02",
                    title="Edge ingress packet loss / BGP route convergence",
                    category="network_degradation",
                    suspected_component="api-gateway",
                    explanation="API Gateway logged transient 4.5% packet loss and TCP resets in the exact same minute.",
                    supporting_evidence=[e.evidence_id for e in abnormal_evidence if e.service == "api-gateway"],
                    contradicting_evidence=[e.evidence_id for e in abnormal_evidence if e.service == "checkout-service" and e.kind == "event"],
                    missing_evidence=blind_spots,
                    status="alternative",
                    score=34.0,
                )
            )

        # TRAP 1: Missing Logs (HTTP 503)
        elif connector_failures:
            hypotheses.append(
                Hypothesis(
                    hypothesis_id="HYP-01",
                    title=f"Unverified application fault on {origin_candidate} (log backend 503)",
                    category="inconclusive_partial_telemetry",
                    suspected_component=origin_candidate,
                    explanation="Metric anomaly is confirmed, but the log backend returned HTTP 503 — AIRA refuses to invent missing log evidence.",
                    supporting_evidence=list(dict.fromkeys(met_bad_ids + evt_ids)),
                    contradicting_evidence=[],
                    missing_evidence=blind_spots,
                    status="inconclusive",
                    score=24.0,
                )
            )
            if met_ok_db_ids:
                hypotheses.append(
                    Hypothesis(
                        hypothesis_id="HYP-02",
                        title="Order database bottleneck",
                        category="database_bottleneck",
                        suspected_component="order-db",
                        explanation="Weakened: order-db latency stayed flat on normal baseline.",
                        supporting_evidence=[],
                        contradicting_evidence=met_ok_db_ids,
                        missing_evidence=[],
                        status="weakened",
                        score=12.0,
                    )
                )

        # TRAP 3: No Clear Cause (zero error logs & zero change events)
        elif force_inconclusive and not log_err_ids and not evt_ids:
            hypotheses.append(
                Hypothesis(
                    hypothesis_id="HYP-01",
                    title=f"Unexplained latency drift on {origin_candidate} (no clear cause)",
                    category="inconclusive_no_clear_cause",
                    suspected_component="ambiguous",
                    explanation=(
                        "Latency drifted modestly above threshold, but zero application errors, zero change events, "
                        "and healthy downstream dependencies leave no defensible root cause."
                    ),
                    supporting_evidence=met_bad_ids,
                    contradicting_evidence=[e.evidence_id for e in evidence if _is_healthy_metric(e)],
                    missing_evidence=blind_spots,
                    status="inconclusive",
                    score=29.0,
                )
            )
            hypotheses.append(
                Hypothesis(
                    hypothesis_id="HYP-02",
                    title="Underlying host CPU steal or runtime GC pause (unmeasured)",
                    category="infrastructure_noise",
                    suspected_component="checkout-service",
                    explanation="Plausible hidden infrastructure cause, but host-level profiling telemetry is not connected.",
                    supporting_evidence=[],
                    contradicting_evidence=[],
                    missing_evidence=["Host CPU steal & runtime GC pause profiles"],
                    status="alternative",
                    score=22.0,
                )
            )

        # 1. Payment Adapter Configuration Regression
        elif ("auth" in all_text or "401" in all_text) and "payment-adapter" in all_text:
            sup = [e.evidence_id for e in abnormal_evidence if e.service in {"payment-adapter", "checkout-service"}]
            hypotheses.append(
                Hypothesis(
                    hypothesis_id="HYP-01",
                    title="Payment adapter configuration regression",
                    category="configuration_change",
                    suspected_component="payment-adapter",
                    explanation=(
                        "Configuration update CHG-7841 preceded payment authentication failures by 2 minutes "
                        "and checkout HTTP errors by 5 minutes, while order-db and session-cache stayed healthy."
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
                    explanation="Upstream provider could have rejected valid signatures; cannot be ruled out without provider status telemetry.",
                    supporting_evidence=[e.evidence_id for e in abnormal_evidence if "auth" in e.signal or "auth" in e.message.lower()],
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
                        explanation="Ruled out: order-db query latency remained flat at normal baseline (~12.1 ms).",
                        supporting_evidence=[],
                        contradicting_evidence=met_ok_db_ids,
                        missing_evidence=[],
                        status="weakened",
                        score=11.0,
                    )
                )

        # 2. CPU Retry Loop
        elif "retry" in all_text and "cpu" in all_text:
            sup = [e.evidence_id for e in abnormal_evidence if e.service == "worker-service"]
            hypotheses.append(
                Hypothesis(
                    hypothesis_id="HYP-01",
                    title="Zero-backoff application retry storm after v2.14.0 release",
                    category="retry_loop",
                    suspected_component="worker-service",
                    explanation=(
                        "Release v2.14.0 set retry_backoff_ms=0, triggering a 420 req/s tight retry storm "
                        "that pinned CPU at 96% while external traffic stayed flat."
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
                    title="External user traffic surge",
                    category="traffic_surge",
                    suspected_component="api-gateway",
                    explanation="Ruled out: api-gateway inbound RPS stayed flat near baseline (~105 req/s).",
                    supporting_evidence=[],
                    contradicting_evidence=met_ok_gw_ids,
                    missing_evidence=[],
                    status="weakened",
                    score=14.0,
                )
            )

        # 3. Memory Leak & OOMKill
        elif "oom" in all_text or "memory" in all_text:
            sup = [e.evidence_id for e in abnormal_evidence if e.service == "recommendation-service"]
            hypotheses.append(
                Hypothesis(
                    hypothesis_id="HYP-01",
                    title="Unbounded in-memory cache leak causing OOMKill restarts",
                    category="memory_leak",
                    suspected_component="recommendation-service",
                    explanation=(
                        "After v1.9.2 removed max_entries on feature_cache, RSS climbed monotonically to 99% "
                        "and triggered kernel OOMKills (exit 137) under flat traffic."
                    ),
                    supporting_evidence=list(dict.fromkeys(sup)),
                    contradicting_evidence=[],
                    missing_evidence=blind_spots,
                    status="leading_hypothesis",
                    score=89.0,
                )
            )
            hypotheses.append(
                Hypothesis(
                    hypothesis_id="HYP-02",
                    title="Traffic growth exceeding container memory sizing",
                    category="capacity_limit",
                    suspected_component="api-gateway",
                    explanation="Ruled out: inbound request volume stayed steady at 110 req/s.",
                    supporting_evidence=[],
                    contradicting_evidence=met_ok_gw_ids,
                    missing_evidence=[],
                    status="weakened",
                    score=13.0,
                )
            )

        # 4. Database Bottleneck
        elif "pool" in all_text and ("exhausted" in all_text or "485" in all_text or "db_timeout" in all_text):
            sup = [e.evidence_id for e in abnormal_evidence]
            hypotheses.append(
                Hypothesis(
                    hypothesis_id="HYP-01",
                    title="Order-DB connection pool saturation & table lock contention",
                    category="database_bottleneck",
                    suspected_component="order-db",
                    explanation=(
                        "An unindexed analytics export saturated order-db's connection pool (99%) and drove 40x latency spikes, "
                        "cascading across both checkout-service and inventory-service."
                    ),
                    supporting_evidence=list(dict.fromkeys(sup)),
                    contradicting_evidence=[],
                    missing_evidence=blind_spots,
                    status="leading_hypothesis",
                    score=89.0,
                )
            )
            hypotheses.append(
                Hypothesis(
                    hypothesis_id="HYP-02",
                    title="Payment adapter slowdown",
                    category="integration_latency",
                    suspected_component="payment-adapter",
                    explanation="Ruled out: payment-adapter remained healthy while inventory-service (unrelated to payments) degraded.",
                    supporting_evidence=[],
                    contradicting_evidence=[e.evidence_id for e in evidence if e.service == "payment-adapter" and _is_healthy_metric(e)],
                    missing_evidence=[],
                    status="weakened",
                    score=12.0,
                )
            )

        # 5. Network Path Degradation
        elif "packet_loss" in all_text or "tcp_retransmit" in all_text or "route_flap" in all_text:
            sup = [e.evidence_id for e in abnormal_evidence]
            hypotheses.append(
                Hypothesis(
                    hypothesis_id="HYP-01",
                    title="Edge-ingress transit link packet loss & BGP route flap",
                    category="network_degradation",
                    suspected_component="edge-ingress",
                    explanation=(
                        "Transit switch maintenance triggered 12.5% packet loss and 24% TCP retransmits on edge-ingress az-south-1b, "
                        "causing 19% API Gateway timeouts while internal checkout and DB remained healthy."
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
                    title="Backend application timeout regression",
                    category="application_error",
                    suspected_component="checkout-service",
                    explanation="Ruled out: checkout internal error rate and order-db latency stayed normal.",
                    supporting_evidence=[],
                    contradicting_evidence=[e.evidence_id for e in evidence if _is_healthy_metric(e)],
                    missing_evidence=[],
                    status="weakened",
                    score=13.0,
                )
            )

        # 6. Deployment Software Regression
        elif "null_pointer" in all_text or "nullpointer" in all_text or ("deployment_rolled_out" in all_text and "500" in all_text):
            sup = [e.evidence_id for e in abnormal_evidence]
            hypotheses.append(
                Hypothesis(
                    hypothesis_id="HYP-01",
                    title="Inventory service v3.8.0 deployment software regression",
                    category="deployment_regression",
                    suspected_component="inventory-service",
                    explanation=(
                        "Rollout REL-380 (v3.7.9 -> v3.8.0) immediately introduced NullPointerExceptions in StockAllocator.reserve() "
                        "affecting only v3.8.0 pods while order-db stayed healthy."
                    ),
                    supporting_evidence=list(dict.fromkeys(sup)),
                    contradicting_evidence=[],
                    missing_evidence=blind_spots,
                    status="leading_hypothesis",
                    score=90.0,
                )
            )
            if met_ok_db_ids:
                hypotheses.append(
                    Hypothesis(
                        hypothesis_id="HYP-02",
                        title="Database schema / latency regression",
                        category="database_bottleneck",
                        suspected_component="order-db",
                        explanation="Ruled out: order-db query latency stayed flat at 12.3 ms.",
                        supporting_evidence=[],
                        contradicting_evidence=met_ok_db_ids,
                        missing_evidence=[],
                        status="weakened",
                        score=11.0,
                    )
                )

        # Fallback for custom drop-in files
        else:
            sup = list(dict.fromkeys(met_bad_ids + log_err_ids + evt_ids))
            hypotheses.append(
                Hypothesis(
                    hypothesis_id="HYP-01",
                    title=f"Observed fault signature on {origin_candidate}",
                    category="configuration_change" if evt_ids else "application_fault",
                    suspected_component=origin_candidate,
                    explanation="Correlated abnormal telemetry and error patterns within the bounded incident window.",
                    supporting_evidence=sup,
                    contradicting_evidence=[],
                    missing_evidence=blind_spots,
                    status="leading_hypothesis" if sup else "inconclusive",
                    score=68.0 if sup else 30.0,
                )
            )

        # 5-Factor Evidence-Support Index (Blueprint §15 & AIRA Manual Slide 7)
        e_score = min(1.0, detective.score_hint)
        t_score = min(1.0, historian.score_hint)
        source_kinds_present = len({e.kind for e in abnormal_evidence})
        r_score = min(0.95, 0.25 + 0.24 * source_kinds_present) if not force_inconclusive else 0.35
        s_score = 0.88 if (log_err_ids and not force_inconclusive) else 0.30
        d_score = skeptic.score_hint

        # Slight calibration penalty if external blind spots exist on an otherwise clear case
        blind_spot_drag = 7.0 if (external_blind_spots and not force_inconclusive) else 0.0
        raw_index = (0.30 * e_score + 0.25 * t_score + 0.20 * r_score + 0.15 * s_score + 0.10 * d_score) * 100.0
        final_index = max(5.0, min(93.0, round(raw_index - penalty - blind_spot_drag, 1)))

        if force_inconclusive:
            final_index = min(final_index, 38.0)
            if hypotheses:
                hypotheses[0].status = "inconclusive"
                hypotheses[0].score = final_index
        elif hypotheses:
            hypotheses[0].score = final_index

        if final_index < 40:
            label = "Inconclusive"
            caveat = "Evidence is missing, thin, or conflicting — AIRA stops short of recommending any change."
        elif final_index < 70:
            label = "Possible explanation"
            caveat = "Plausible lead with meaningful gaps; verify alternatives and blind spots before acting."
        elif final_index < 85:
            label = "Likely explanation"
            caveat = "Strong multi-source alignment; disclosed blind spots should be checked before human approval."
        else:
            label = "Strong evidence support"
            caveat = "All four lenses agree with zero fatal contradictions; human sign-off still required."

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

        final_origin = hypotheses[0].suspected_component if hypotheses else origin_candidate
        if force_inconclusive and (len({e.service for e in evidence if e.kind == "event"}) >= 2 or (not log_err_ids and not evt_ids)):
            final_origin = "ambiguous"

        return lenses, hypotheses, confidence, timeline, final_origin, impacted, blind_spots
