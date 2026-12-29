"""Confidence-Gated Remediation Planner & Validation/Rollback Designer (Level 2).

Key Architectural Rules:
  1. CONFIDENCE GATE: If Level 1 returns Inconclusive (confidence < 40),
     AIRA REFUSES to recommend production fixes and locks into
     `DIAGNOSTIC_ONLY_CONFIDENCE_LOCKED` mode with a safe data-gathering checklist.
  2. MULTI-OPTION DESIGN: For verified causes, generates 3 ranked manual options:
     - OPT-A: Fast Mitigation (lowest TTR, highest reversibility) [Recommended]
     - OPT-B: Structural Root Fix (permanent patch)
     - OPT-C: Safe Hold / Escalate (zero-touch monitoring)
  3. MANDATORY COMPLETENESS: Every option ships with Risks, Blast Radius,
     Pre-Flight & Post-Change Validation, and Rollback written BEFORE the change.
"""

from __future__ import annotations

import uuid
from typing import Any, Dict, List

from aira.remediation.risk import assess_option_risk, compute_blast_radius
from aira.schemas import (
    ChangeApprovalPackage,
    ConfidenceBreakdown,
    EvidenceRecord,
    Hypothesis,
    IncidentContext,
    RemediationOption,
    RollbackPlan,
    ValidationPlan,
)


CONFIDENCE_GATE_THRESHOLD = 40.0


def build_approval_package(
    incident: IncidentContext,
    origin: str,
    hypotheses: List[Hypothesis],
    confidence: ConfidenceBreakdown,
    evidence_store: List[EvidenceRecord],
    blind_spots: List[str],
    connector_failures: List[str],
    topology: Dict[str, Any],
) -> ChangeApprovalPackage:
    """Constructs the Level 2 Change Approval Package stopping strictly at the Human Gate."""
    pkg_id = f"CAP-{incident.incident_id.replace('INC-', '')}-{uuid.uuid4().hex[:4].upper()}"
    healthy_services = sorted({
        e.service for e in evidence_store
        if e.kind == "metric" and e.severity == "INFO" and e.baseline and e.value is not None and (e.value / e.baseline) < 1.35
    })
    blast = compute_blast_radius(origin, topology, healthy_services)
    leading = hypotheses[0] if hypotheses else None
    cited_ids = list(leading.supporting_evidence) if leading else []

    # ------------------------------------------------------------------
    # CONFIDENCE GATE CHECK (Trap scenarios MUST lock remediation!)
    # ------------------------------------------------------------------
    if incident.status == "inconclusive" or confidence.total_index < CONFIDENCE_GATE_THRESHOLD:
        diag_checklist = [
            f"Do NOT apply automated or manual production changes yet — Confidence Index is {confidence.total_index:.1f}/100 (below {CONFIDENCE_GATE_THRESHOLD:.0f} safety gate).",
        ]
        if connector_failures:
            diag_checklist.append(f"Restore unreachable telemetry backend first: {connector_failures[0]}")
        for bs in blind_spots:
            diag_checklist.append(f"Close blind spot: {bs}")
        diag_checklist.append("Re-run AIRA read-only investigation once missing telemetry or distributed traces are collected.")

        return ChangeApprovalPackage(
            package_id=pkg_id,
            incident_id=incident.incident_id,
            gate_state="DIAGNOSTIC_ONLY_CONFIDENCE_LOCKED",
            confidence_gate_passed=False,
            confidence_gate_threshold=CONFIDENCE_GATE_THRESHOLD,
            confidence_gate_reason=(
                f"Remediation LOCKED: Evidence-Support Index ({confidence.total_index:.1f}/100) is below the "
                f"{CONFIDENCE_GATE_THRESHOLD:.0f} safety threshold. Never recommend production mutations on thin or conflicting evidence."
            ),
            root_cause_summary=leading.title if leading else "Inconclusive",
            blast_radius=blast,
            remediation_options=[],
            diagnostic_only_checklist=diag_checklist,
        )

    # ------------------------------------------------------------------
    # VERIFIED CAUSE -> BUILD 3 STRUCTURED MANUAL-ONLY OPTIONS
    # ------------------------------------------------------------------
    category = leading.category if leading else "generic"
    target = leading.suspected_component if leading else origin
    options = _generate_options_for_category(category, target, cited_ids, blast, confidence, blind_spots)

    return ChangeApprovalPackage(
        package_id=pkg_id,
        incident_id=incident.incident_id,
        gate_state="AWAITING_HUMAN_APPROVAL",
        confidence_gate_passed=True,
        confidence_gate_threshold=CONFIDENCE_GATE_THRESHOLD,
        confidence_gate_reason=(
            f"Confidence Gate PASSED ({confidence.total_index:.1f}/100 — {confidence.label}). "
            f"Prepared {len(options)} manual options awaiting a human signature."
        ),
        root_cause_summary=f"{leading.title} on `{target}`" if leading else f"Verified fault on `{target}`",
        blast_radius=blast,
        remediation_options=options,
        diagnostic_only_checklist=[],
    )


def _generate_options_for_category(
    category: str,
    target: str,
    cited_ids: List[str],
    blast,
    confidence: ConfidenceBreakdown,
    blind_spots: List[str],
) -> List[RemediationOption]:
    """Produces domain-specific OPT-A (Fast Mitigate), OPT-B (Structural Fix), OPT-C (Safe Hold)."""

    # Shared Safe Hold Option C (Always available as zero-risk baseline)
    opt_c = RemediationOption(
        option_id="OPT-C",
        strategy_type="safe_observe_escalate",
        title=f"Hold changes, verify blind spots & escalate to {blast.service_owner}",
        summary="Zero-mutation option: keep production untouched while confirming external dependencies or paging service owners.",
        target_component=target,
        manual_steps=[
            f"Page `{blast.service_owner}` with this AIRA incident brief and cited Evidence IDs ({', '.join(cited_ids[:4]) or 'see report'}).",
            "Manually inspect any disclosed blind spots before modifying configuration or workloads.",
            "Monitor trigger SLA for 10 minutes; escalate to OPT-A if customer error budget continues burning.",
        ],
        evidence_ids_cited=cited_ids,
        reversibility="high",
        estimated_ttr_minutes=20,
        recommended=False,
        risk_assessment=assess_option_risk(
            blast_radius=blast,
            confidence=confidence,
            reversibility="high",
            customer_impact="Avoids change-induced risk, but ongoing customer symptoms persist until a fix is applied.",
            key_risks=["Continued SLA burn while waiting for manual verification."],
            mitigation_safeguards=["Zero write risk; preserves untouched forensic state for deeper inspection."],
        ),
        validation_plan=ValidationPlan(
            pre_flight_checks=["Confirm incident war-room channel is open and service owner acknowledged."],
            post_change_metrics=["Watch primary alert metric trend every 2 minutes for recovery or escalation."],
            soak_duration_minutes=10,
            success_criteria="Blind spots resolved and definitive go/no-go decision recorded.",
            abort_triggers=["Error rate or latency worsens by >25% -> immediately promote OPT-A."],
        ),
        rollback_plan=RollbackPlan(
            rollback_steps=["No production mutation performed — no rollback needed."],
            estimated_rto_minutes=1,
            rollback_triggers=["Not applicable (zero-change hold)."],
            rollback_owner_role=blast.service_owner,
            data_safety_note="Zero state or data modification.",
        ),
    )

    if category == "configuration_change":
        opt_a = RemediationOption(
            option_id="OPT-A",
            strategy_type="fast_mitigation",
            title="Revert payment-adapter config CHG-7841 to previous known-good profile (v1)",
            summary="Fastest reversible mitigation: restore `auth_signing_profile=v1` on a single canary pod first, then roll across payment-adapter.",
            target_component=target,
            manual_steps=[
                "Confirm external payment provider status page reports healthy (closes disclosed blind spot).",
                "Diff `payment-adapter` config CHG-7841 against the pre-14:00 UTC `v1` snapshot.",
                "Apply `auth_signing_profile=v1` manually on 1 canary pod of `payment-adapter` and watch 401 counts for 3 minutes.",
                "Once canary auth errors drop to <0.5%, roll the restored `v1` config to remaining pods.",
            ],
            evidence_ids_cited=cited_ids,
            reversibility="high",
            estimated_ttr_minutes=6,
            recommended=True,
            risk_assessment=assess_option_risk(
                blast_radius=blast,
                confidence=confidence,
                reversibility="high",
                customer_impact="Restores failing checkout payments across checkout-service and api-gateway within ~6 minutes.",
                key_risks=[
                    "If the external provider simultaneously migrated to v2_strict, reverting to v1 will not fix 401s.",
                    "Config reload briefly resets in-flight HTTP keep-alive connections on payment-adapter.",
                ],
                mitigation_safeguards=[
                    "Verify external provider status first before touching config.",
                    "Canary on 1 pod before full fleet rollout; keep CHG-7841 snapshot ready.",
                ],
            ),
            validation_plan=ValidationPlan(
                pre_flight_checks=[
                    "Confirm pre-14:00 `v1` config checksum exists in Git / config store.",
                    "Confirm external payment provider status page shows no active auth outage.",
                ],
                post_change_metrics=[
                    "`payment-adapter` `auth_failure_rate` drops from 31% to < 0.5%",
                    "`checkout-service` `http_error_rate` drops from 14% to < 1.0%",
                    "`order-db` `query_latency_ms` stays < 25 ms",
                ],
                soak_duration_minutes=10,
                success_criteria="Checkout error rate < 1.0% and zero payment HTTP 401 errors sustained for 10 minutes.",
                abort_triggers=[
                    "Canary pod auth failure rate rises above 35% or new HTTP 5xx exceptions appear.",
                    "Checkout error rate exceeds 16% during rollout.",
                ],
            ),
            rollback_plan=RollbackPlan(
                rollback_steps=[
                    "Halt config rollout immediately and drain the canary pod.",
                    "Re-apply saved `CHG-7841` (`v2_strict`) config snapshot to restore pre-mitigation baseline.",
                    "Escalate immediately to external payment provider support with failing request IDs.",
                ],
                estimated_rto_minutes=3,
                rollback_triggers=["Abort trigger breached or zero improvement on canary pod after 3 minutes."],
                rollback_owner_role="Payments Integration On-Call",
                data_safety_note="Stateless config change — zero database writes or payment double-charges.",
            ),
        )
        opt_b = RemediationOption(
            option_id="OPT-B",
            strategy_type="structural_fix",
            title="Patch v2_strict HMAC signing header & rotate staging-verified credentials",
            summary="Permanent forward fix: correct the v2_strict signing header format in CI, verify in staging, and promote with schema tests.",
            target_component=target,
            manual_steps=[
                "Inspect `v2_strict` HMAC canonical header specification against provider docs.",
                "Fix signing header serialization in `payment-adapter` repo and run contract tests in staging.",
                "Deploy patched build via staged canary rollout (10% -> 50% -> 100%).",
            ],
            evidence_ids_cited=cited_ids,
            reversibility="medium",
            estimated_ttr_minutes=35,
            recommended=False,
            risk_assessment=assess_option_risk(
                blast_radius=blast,
                confidence=confidence,
                reversibility="medium",
                customer_impact="Longer customer outage (~35 min) compared to immediate config revert, though permanently fixes v2_strict.",
                key_risks=["Rushing a live code patch during an active outage risks introducing secondary bugs."],
                mitigation_safeguards=["Prefer OPT-A first to stop customer impact, then execute OPT-B in normal CI/CD."],
            ),
            validation_plan=ValidationPlan(
                pre_flight_checks=["Staging integration test passes against provider sandbox with v2_strict enabled."],
                post_change_metrics=["Canary pod 401 rate == 0%", "Checkout P99 latency < 250 ms"],
                soak_duration_minutes=15,
                success_criteria="Zero auth errors across 100% of pods for 15 minutes.",
                abort_triggers=["Any HTTP 401/500 on canary pods."],
            ),
            rollback_plan=RollbackPlan(
                rollback_steps=["Revert deployment image tag to previous stable digest and restore `v1` config."],
                estimated_rto_minutes=5,
                rollback_triggers=["Canary validation fails or error rate exceeds 1%."],
                rollback_owner_role="Payments Integration On-Call",
                data_safety_note="Stateless adapter release; no schema migration involved.",
            ),
        )
        return [opt_a, opt_b, opt_c]

    if category == "database_bottleneck":
        opt_a = RemediationOption(
            option_id="OPT-A",
            strategy_type="fast_mitigation",
            title="Terminate blocking unindexed analytics query & shed batch traffic on order-db",
            summary="Safely cancel the lock-holding read/export query on `order-db` so the connection pool drains back to healthy capacity.",
            target_component=target,
            manual_steps=[
                "Inspect `pg_stat_activity` / active locks on `order-db` to confirm PID of the unindexed analytics export job.",
                "Pause the analytics scheduler so the job does not immediately respawn.",
                "Cancel the blocking analytics query PID (read-only export query — no transactional write loss).",
                "Verify `order-db` active connections drop below 50% and checkout/inventory timeouts clear.",
            ],
            evidence_ids_cited=cited_ids,
            reversibility="high",
            estimated_ttr_minutes=5,
            recommended=True,
            risk_assessment=assess_option_risk(
                blast_radius=blast,
                confidence=confidence,
                reversibility="high",
                customer_impact="Immediately unblocks both checkout-service and inventory-service across api-gateway.",
                key_risks=["Canceling the wrong PID could interrupt a legitimate transactional write."],
                mitigation_safeguards=["Verify query text starts with analytics export SELECT before canceling PID."],
            ),
            validation_plan=ValidationPlan(
                pre_flight_checks=["Verify target PID belongs exclusively to the analytics export role."],
                post_change_metrics=[
                    "`order-db` `connection_pool_utilization` drops from 99% to < 45%",
                    "`order-db` `query_latency_ms` drops from 485 ms to < 25 ms",
                    "`checkout-service` and `inventory-service` P99 latency return < 300 ms",
                ],
                soak_duration_minutes=10,
                success_criteria="Pool utilization < 50% and zero SQLTimeoutExceptions for 10 minutes.",
                abort_triggers=["Connection pool climbs back above 85% or replication lag increases."],
            ),
            rollback_plan=RollbackPlan(
                rollback_steps=[
                    "Re-enable analytics export scheduler during off-peak maintenance window.",
                    "If pool saturation persists, temporarily enable read-replica routing and rate-limit non-critical queries.",
                ],
                estimated_rto_minutes=4,
                rollback_triggers=["Lock contention shifts to another query or pool stays > 85%."],
                rollback_owner_role="Database Reliability On-Call",
                data_safety_note="Canceling an analytics export SELECT query preserves 100% transactional order integrity.",
            ),
        )
        opt_b = RemediationOption(
            option_id="OPT-B",
            strategy_type="structural_fix",
            title="Route analytics exports to dedicated read replica & add covering index concurrently",
            summary="Eliminates future table locks permanently by isolating analytics workloads off the primary `order-db` pool.",
            target_component=target,
            manual_steps=[
                "Point analytics job connection string to the dedicated read-only replica.",
                "Create covering index `CONCURRENTLY` during low-traffic window.",
                "Enforce a 15-second `statement_timeout` on non-checkout DB roles.",
            ],
            evidence_ids_cited=cited_ids,
            reversibility="medium",
            estimated_ttr_minutes=45,
            recommended=False,
            risk_assessment=assess_option_risk(
                blast_radius=blast,
                confidence=confidence,
                reversibility="medium",
                customer_impact="Permanent protection against lock storms, but index build requires careful I/O monitoring.",
                key_risks=["Concurrent index creation adds temporary disk I/O load on primary."],
                mitigation_safeguards=["Execute OPT-A first; run index creation only when pool < 40%."],
            ),
            validation_plan=ValidationPlan(
                pre_flight_checks=["Verify free disk space > 30% on primary and replica."],
                post_change_metrics=["Primary IOPS < 70%", "Replica lag < 2s"],
                soak_duration_minutes=15,
                success_criteria="Analytics job completes on replica with zero primary latency impact.",
                abort_triggers=["Primary IOPS > 85% or checkout P99 > 400 ms -> cancel index build."],
            ),
            rollback_plan=RollbackPlan(
                rollback_steps=["Cancel `CREATE INDEX CONCURRENTLY` and drop any invalid index stub."],
                estimated_rto_minutes=5,
                rollback_triggers=["Primary latency crosses 100 ms."],
                rollback_owner_role="Database Reliability On-Call",
                data_safety_note="Online concurrent index build does not block order writes.",
            ),
        )
        return [opt_a, opt_b, opt_c]

    if category == "retry_loop":
        opt_a = RemediationOption(
            option_id="OPT-A",
            strategy_type="fast_mitigation",
            title="Rollback worker-service v2.14.0 -> v2.13.9 to restore exponential retry backoff",
            summary="Restores `retry_backoff_ms=1000` immediately, breaking the 420 req/s zero-backoff CPU storm.",
            target_component=target,
            manual_steps=[
                "Confirm worker-service v2.13.9 artifact digest is healthy in registry.",
                "Quarantine poisoned `job_id=99142` to dead-letter queue so it stops looping.",
                "Roll back `worker-service` deployment to v2.13.9.",
                "Confirm CPU drops below 35% and retry rate drops below 10 req/s.",
            ],
            evidence_ids_cited=cited_ids,
            reversibility="high",
            estimated_ttr_minutes=5,
            recommended=True,
            risk_assessment=assess_option_risk(
                blast_radius=blast,
                confidence=confidence,
                reversibility="high",
                customer_impact="Low customer risk: `worker-service` is async/isolated with zero synchronous upstream callers.",
                key_risks=["Brief 10–20s pause in background job processing during pod recycle."],
                mitigation_safeguards=["Graceful termination drains in-flight jobs; DLQ preserves poisoned payload."],
            ),
            validation_plan=ValidationPlan(
                pre_flight_checks=["Verify dead-letter queue has capacity for malformed jobs."],
                post_change_metrics=[
                    "`worker-service` `cpu_utilization` drops from 96% to < 35%",
                    "`worker-service` `retry_rate_per_sec` drops from 420 to < 10 req/s",
                ],
                soak_duration_minutes=10,
                success_criteria="CPU < 40% and retry rate < 10 req/s sustained for 10 minutes.",
                abort_triggers=["Queue depth grows uncontrollably or new crash loops appear."],
            ),
            rollback_plan=RollbackPlan(
                rollback_steps=["Re-deploy v2.14.0 with `RETRY_BACKOFF_MS=1000` env override if v2.13.9 misses a needed schema field."],
                estimated_rto_minutes=4,
                rollback_triggers=["Deserialization errors appear on v2.13.9."],
                rollback_owner_role="Async Jobs On-Call",
                data_safety_note="Poisoned payload safely preserved in DLQ; zero job loss.",
            ),
        )
        opt_b = RemediationOption(
            option_id="OPT-B",
            strategy_type="structural_fix",
            title="Enforce exponential backoff with jitter + max_retries circuit breaker",
            summary="Adds permanent retry cap, jitter, and schema validation before re-queuing failed jobs.",
            target_component=target,
            manual_steps=[
                "Add unit-tested exponential backoff (`min=1000ms, max=30000ms, max_retries=5`) in worker-service.",
                "Route non-retryable payload exceptions straight to DLQ.",
                "Deploy through staging and canary rollout.",
            ],
            evidence_ids_cited=cited_ids,
            reversibility="medium",
            estimated_ttr_minutes=30,
            recommended=False,
            risk_assessment=assess_option_risk(
                blast_radius=blast,
                confidence=confidence,
                reversibility="medium",
                customer_impact="Prevents all future retry storms permanently.",
                key_risks=["Requires CI build and test cycle before deployment."],
                mitigation_safeguards=["Execute OPT-A first to relieve CPU saturation immediately."],
            ),
            validation_plan=ValidationPlan(
                pre_flight_checks=["Load test malformed payload confirms DLQ routing after 1 attempt."],
                post_change_metrics=["Worker CPU < 35%", "DLQ routing counter increments cleanly"],
                soak_duration_minutes=15,
                success_criteria="Zero retry loops across 15-minute soak.",
                abort_triggers=["CPU > 75%."],
            ),
            rollback_plan=RollbackPlan(
                rollback_steps=["Revert worker-service deployment to v2.13.9."],
                estimated_rto_minutes=4,
                rollback_triggers=["Worker error rate > 2%."],
                rollback_owner_role="Async Jobs On-Call",
                data_safety_note="Idempotent async jobs; safe rollback.",
            ),
        )
        return [opt_a, opt_b, opt_c]

    if category == "memory_leak":
        opt_a = RemediationOption(
            option_id="OPT-A",
            strategy_type="fast_mitigation",
            title="Rollback recommendation-service v1.9.2 -> v1.9.1 (restores bounded cache limit)",
            summary="Stops CrashLoopBackOff OOMKills immediately by restoring the previous bounded embedding cache.",
            target_component=target,
            manual_steps=[
                "Capture one heap profile snapshot from a running pod for post-mortem analysis.",
                "Roll back `recommendation-service` from v1.9.2 to v1.9.1.",
                "Confirm RSS memory stabilizes near ~42% and OOMKill restart count stops growing.",
            ],
            evidence_ids_cited=cited_ids,
            reversibility="high",
            estimated_ttr_minutes=6,
            recommended=True,
            risk_assessment=assess_option_risk(
                blast_radius=blast,
                confidence=confidence,
                reversibility="high",
                customer_impact="Eliminates recommendation dropouts through api-gateway within ~6 minutes.",
                key_risks=["Cold cache warm-up temporarily raises recommendation P95 latency for ~2 minutes."],
                mitigation_safeguards=["Rolling restart replaces 1 pod at a time; session-cache remains untouched."],
            ),
            validation_plan=ValidationPlan(
                pre_flight_checks=["Verify v1.9.1 container image digest and heap snapshot captured."],
                post_change_metrics=[
                    "`recommendation-service` `memory_utilization` flattens < 55%",
                    "Zero OOMKill / exit 137 pod restarts",
                ],
                soak_duration_minutes=15,
                success_criteria="Flat memory slope (< 1% growth over 15 min) and zero restarts.",
                abort_triggers=["Memory continues climbing > 70% or 5xx errors appear on api-gateway."],
            ),
            rollback_plan=RollbackPlan(
                rollback_steps=["Re-promote v1.9.2 with temporary memory limit bump & scheduled graceful recycling if v1.9.1 fails API contract."],
                estimated_rto_minutes=5,
                rollback_triggers=["API schema mismatch on v1.9.1."],
                rollback_owner_role="Search & ML On-Call",
                data_safety_note="Read-only ML inference cache; zero persistent data risk.",
            ),
        )
        opt_b = RemediationOption(
            option_id="OPT-B",
            strategy_type="structural_fix",
            title="Enforce bounded LRU cache (max_entries=50k, TTL=15m) + memory soak gate in CI",
            summary="Fixes the unbounded dictionary permanently with strict LRU eviction and automated leak tests.",
            target_component=target,
            manual_steps=[
                "Replace unbounded dict with bounded `LRUCache(maxsize=50000)` + TTL eviction.",
                "Add automated 30-minute memory-slope CI check before promotion.",
                "Deploy via staged canary rollout.",
            ],
            evidence_ids_cited=cited_ids,
            reversibility="medium",
            estimated_ttr_minutes=40,
            recommended=False,
            risk_assessment=assess_option_risk(
                blast_radius=blast,
                confidence=confidence,
                reversibility="medium",
                customer_impact="Permanently keeps v1.9.2 embedding improvements without OOM risk.",
                key_risks=["Slightly higher latency if LRU cache size is tuned too small."],
                mitigation_safeguards=["Run OPT-A first to stabilize production, then ship OPT-B safely."],
            ),
            validation_plan=ValidationPlan(
                pre_flight_checks=["Memory soak test in staging confirms flat RSS plateau."],
                post_change_metrics=["RSS < 60%", "Cache hit ratio > 85%"],
                soak_duration_minutes=20,
                success_criteria="Flat RSS plateau across 20-minute canary soak.",
                abort_triggers=["RSS > 75%."],
            ),
            rollback_plan=RollbackPlan(
                rollback_steps=["Revert deployment to v1.9.1."],
                estimated_rto_minutes=5,
                rollback_triggers=["Memory slope > 2%/min."],
                rollback_owner_role="Search & ML On-Call",
                data_safety_note="Stateless inference service.",
            ),
        )
        return [opt_a, opt_b, opt_c]

    if category == "network_degradation":
        opt_a = RemediationOption(
            option_id="OPT-A",
            strategy_type="fast_mitigation",
            title="Drain traffic from degraded edge-ingress az-south-1b to healthy AZs",
            summary="Bypasses the flapping transit switch port by shifting edge DNS/load-balancer weights off az-south-1b.",
            target_component=target,
            manual_steps=[
                "Verify healthy capacity headroom (>50%) on `az-south-1a` and `az-south-1c` ingress nodes.",
                "Shift ingress weight on `az-south-1b` from 33% -> 10% -> 0% over 3 minutes.",
                "Confirm `api-gateway` `upstream_timeout_rate` drops below 1%.",
            ],
            evidence_ids_cited=cited_ids,
            reversibility="high",
            estimated_ttr_minutes=5,
            recommended=True,
            risk_assessment=assess_option_risk(
                blast_radius=blast,
                confidence=confidence,
                reversibility="high",
                customer_impact="High-criticality edge change, but immediately restores 19% failing customer traffic across all routes.",
                key_risks=["Remaining AZs absorb +50% traffic load; verify headroom first."],
                mitigation_safeguards=["Gradual weight shift (33% -> 10% -> 0%) with instant weight reversal."],
            ),
            validation_plan=ValidationPlan(
                pre_flight_checks=["Confirm `az-south-1a` and `az-south-1c` CPU < 55% and zero packet loss."],
                post_change_metrics=[
                    "`api-gateway` `upstream_timeout_rate` drops from 19% to < 0.5%",
                    "Active ingress `packet_loss_rate` drops to < 0.2%",
                ],
                soak_duration_minutes=10,
                success_criteria="Timeout rate < 0.5% and packet loss < 0.2% across all active AZs for 10 min.",
                abort_triggers=["Target AZ CPU > 85% or timeouts spread to secondary AZs."],
            ),
            rollback_plan=RollbackPlan(
                rollback_steps=["Restore equal 33% ingress weights across all three AZs immediately."],
                estimated_rto_minutes=2,
                rollback_triggers=["Secondary AZ saturation or increased 5xx rate."],
                rollback_owner_role="Network SRE On-Call",
                data_safety_note="Stateless L4/L7 traffic routing change; zero data impact.",
            ),
        )
        opt_b = RemediationOption(
            option_id="OPT-B",
            strategy_type="structural_fix",
            title="Isolate transit switch port & engage carrier to roll back switch firmware",
            summary="Permanent network repair on `az-south-1b` after customer traffic is safely drained.",
            target_component=target,
            manual_steps=[
                "Open priority ticket with transit provider citing BGP flap & 12.5% NIC drops.",
                "Run synthetic packet-loss probes on `az-south-1b` until 0.0% loss holds for 30 minutes.",
                "Gradually restore `az-south-1b` ingress traffic (5% -> 33%).",
            ],
            evidence_ids_cited=cited_ids,
            reversibility="high",
            estimated_ttr_minutes=45,
            recommended=False,
            risk_assessment=assess_option_risk(
                blast_radius=blast,
                confidence=confidence,
                reversibility="high",
                customer_impact="Zero customer impact if performed after OPT-A drains the bad AZ.",
                key_risks=["Returning traffic prematurely before carrier repair completes."],
                mitigation_safeguards=["Require 30-minute zero-drop synthetic probe pass before re-entry."],
            ),
            validation_plan=ValidationPlan(
                pre_flight_checks=["Carrier confirms switch port stabilized."],
                post_change_metrics=["Synthetic probe packet loss == 0.0%"],
                soak_duration_minutes=15,
                success_criteria="Zero packet drops at 33% restored traffic.",
                abort_triggers=["Packet loss > 0.5% -> drain AZ again."],
            ),
            rollback_plan=RollbackPlan(
                rollback_steps=["Set `az-south-1b` weight back to 0%."],
                estimated_rto_minutes=2,
                rollback_triggers=["Any recurrence of TCP retransmits > 1%."],
                rollback_owner_role="Network SRE On-Call",
                data_safety_note="Stateless network routing.",
            ),
        )
        return [opt_a, opt_b, opt_c]

    # Default / Deployment Software Regression (Scenario 6 & generic)
    opt_a = RemediationOption(
        option_id="OPT-A",
        strategy_type="fast_mitigation",
        title=f"Rollback `{target}` deployment to previous known-good release (v3.7.9)",
        summary="Fastest reversible mitigation: revert the defective rollout so HTTP 500s stop immediately.",
        target_component=target,
        manual_steps=[
            f"Confirm previous stable release image for `{target}` is available and has no schema incompatibility.",
            f"Initiate rolling rollback of `{target}` to previous known-good version.",
            f"Verify HTTP 5xx error rate drops from 22% back to < 0.5% baseline.",
        ],
        evidence_ids_cited=cited_ids,
        reversibility="high",
        estimated_ttr_minutes=5,
        recommended=True,
        risk_assessment=assess_option_risk(
            blast_radius=blast,
            confidence=confidence,
            reversibility="high",
            customer_impact=f"Restores failed customer requests across {', '.join(blast.upstream_impacted_services) or target} within ~5 minutes.",
            key_risks=["New feature flags introduced in the rolled-back build will temporarily turn off."],
            mitigation_safeguards=["Confirm no destructive DB migration accompanied the release before rolling back."],
        ),
        validation_plan=ValidationPlan(
            pre_flight_checks=["Verify zero irreversible DB schema migrations ran in this release."],
            post_change_metrics=[
                f"`{target}` HTTP 5xx error rate drops below 0.5%",
                "Zero NullPointerException log bursts",
            ],
            soak_duration_minutes=10,
            success_criteria="5xx rate < 0.5% across 100% of pods for 10 minutes.",
            abort_triggers=["New error signature appears or latency exceeds 500 ms."],
        ),
        rollback_plan=RollbackPlan(
            rollback_steps=[f"Pause rollback and re-promote previous target digest if unexpected incompatibility surfaces."],
            estimated_rto_minutes=4,
            rollback_triggers=["Errors worsen after rollback of first pod."],
            rollback_owner_role=blast.service_owner,
            data_safety_note="Stateless application deployment rollback.",
        ),
    )
    opt_b = RemediationOption(
        option_id="OPT-B",
        strategy_type="structural_fix",
        title=f"Ship null-safe hotfix for `{target}` with regression unit test",
        summary="Guards against missing `sku.warehouse_zone` fields and adds contract tests before re-promoting.",
        target_component=target,
        manual_steps=[
            "Add explicit null guard and fallback zone handling in `StockAllocator.reserve()`.",
            "Add unit test covering null `warehouse_zone` payloads.",
            "Promote through staging and 10% canary rollout.",
        ],
        evidence_ids_cited=cited_ids,
        reversibility="medium",
        estimated_ttr_minutes=30,
        recommended=False,
        risk_assessment=assess_option_risk(
            blast_radius=blast,
            confidence=confidence,
            reversibility="medium",
            customer_impact="Takes longer to relieve live errors than immediate rollback.",
            key_risks=["Hotfix under outage pressure can miss edge cases."],
            mitigation_safeguards=["Execute OPT-A first to restore customer health, then ship OPT-B cleanly."],
        ),
        validation_plan=ValidationPlan(
            pre_flight_checks=["Regression test reproduces and fixes exact NullPointerException stack trace."],
            post_change_metrics=["Canary 5xx == 0%"],
            soak_duration_minutes=15,
            success_criteria="Zero 500 errors across 15-minute canary soak.",
            abort_triggers=["Any NullPointerException logged on canary."],
        ),
        rollback_plan=RollbackPlan(
            rollback_steps=[f"Revert `{target}` back to stable v3.7.9."],
            estimated_rto_minutes=4,
            rollback_triggers=["Canary 5xx > 0.5%."],
            rollback_owner_role=blast.service_owner,
            data_safety_note="Stateless service hotfix.",
        ),
    )
    return [opt_a, opt_b, opt_c]
