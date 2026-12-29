"""Graph Blast-Radius Traversal & 4-Factor SRE Risk Engine (Level 2).

Uses pure-Python reverse Breadth-First Search (BFS) over `topology.json`
to identify EVERY upstream caller that would be impacted if the target
component is modified, restarted, or degraded during remediation.
"""

from __future__ import annotations

from collections import deque
from typing import Any, Dict, List

from aira.schemas import BlastRadiusAnalysis, ConfidenceBreakdown, RiskAssessment


CRITICALITY_POINTS = {
    "critical": 30.0,
    "high": 22.0,
    "medium": 14.0,
    "low": 7.0,
    "unknown": 18.0,
}

REVERSIBILITY_POINTS = {
    "high": 4.0,     # Instant config revert / route shift
    "medium": 12.0,  # Code rollback / pod redeploy
    "low": 19.0,     # Stateful datastore lock kill / schema change
}


def compute_blast_radius(
    target_component: str,
    topology: Dict[str, Any],
    healthy_services: List[str] | None = None,
) -> BlastRadiusAnalysis:
    """Computes reverse-BFS upstream blast radius and downstream dependencies."""
    services_map: Dict[str, Any] = topology.get("services", {})
    healthy_set = set(healthy_services or [])

    if target_component not in services_map:
        return BlastRadiusAnalysis(
            target_component=target_component,
            criticality_tier="unknown",
            service_owner="On-Call SRE Team",
            upstream_impacted_services=[],
            downstream_dependencies=[],
            healthy_siblings=sorted(healthy_set),
            hop_map={},
            blast_radius_score=35.0,
            summary=f"Target '{target_component}' is ambiguous or unmapped in topology; human verification required.",
        )

    # Build reverse adjacency map: dependency -> list of callers that depend on it
    reverse_adj: Dict[str, List[str]] = {s: [] for s in services_map}
    for svc, cfg in services_map.items():
        for dep in cfg.get("depends_on", []):
            reverse_adj.setdefault(dep, []).append(svc)

    # Reverse BFS starting from target_component
    hop_map: Dict[str, int] = {target_component: 0}
    queue = deque([target_component])
    upstream_impacted: List[str] = []

    while queue:
        curr = queue.popleft()
        curr_hop = hop_map[curr]
        for caller in reverse_adj.get(curr, []):
            if caller not in hop_map:
                hop_map[caller] = curr_hop + 1
                upstream_impacted.append(caller)
                queue.append(caller)

    node_cfg = services_map[target_component]
    crit = node_cfg.get("criticality", "medium")
    owner = node_cfg.get("owner", "Platform SRE")
    downstream = list(node_cfg.get("depends_on", []))
    siblings = sorted(s for s in healthy_set if s != target_component and s not in upstream_impacted)

    # Score blast radius 0..100 based on proportion of fleet reachable upstream + criticality
    total_nodes = max(1, len(services_map) - 1)
    reach_ratio = len(upstream_impacted) / total_nodes
    crit_bonus = 34.0 if crit == "critical" else (22.0 if crit == "high" else 10.0)
    blast_score = min(100.0, round(reach_ratio * 75.0 + crit_bonus, 1))

    if upstream_impacted:
        summary = (
            f"Changing `{target_component}` ({crit} tier, owned by {owner}) directly or transitively affects "
            f"{len(upstream_impacted)} upstream service(s): {', '.join(upstream_impacted)}."
        )
    else:
        summary = (
            f"Changing `{target_component}` ({crit} tier, owned by {owner}) is isolated at the edge/leaf "
            f"with 0 upstream service callers."
        )

    return BlastRadiusAnalysis(
        target_component=target_component,
        criticality_tier=crit,  # type: ignore[arg-type]
        service_owner=owner,
        upstream_impacted_services=upstream_impacted,
        downstream_dependencies=downstream,
        healthy_siblings=siblings,
        hop_map=hop_map,
        blast_radius_score=blast_score,
        summary=summary,
    )


def assess_option_risk(
    blast_radius: BlastRadiusAnalysis,
    confidence: ConfidenceBreakdown,
    reversibility: str,
    customer_impact: str,
    key_risks: List[str],
    mitigation_safeguards: List[str],
) -> RiskAssessment:
    """Computes transparent 4-factor Risk Score (0–100)."""
    crit_pts = CRITICALITY_POINTS.get(blast_radius.criticality_tier, 18.0)
    blast_pts = round((blast_radius.blast_radius_score / 100.0) * 30.0, 1)
    rev_pts = REVERSIBILITY_POINTS.get(reversibility, 12.0)
    uncert_pts = round(((100.0 - confidence.total_index) / 100.0) * 20.0, 1)

    total = min(100.0, round(crit_pts + blast_pts + rev_pts + uncert_pts, 1))
    if total >= 72.0:
        level = "CRITICAL"
    elif total >= 52.0:
        level = "HIGH"
    elif total >= 32.0:
        level = "MEDIUM"
    else:
        level = "LOW"

    return RiskAssessment(
        risk_level=level,  # type: ignore[arg-type]
        risk_score=total,
        service_criticality_pts=crit_pts,
        blast_radius_pts=blast_pts,
        reversibility_pts=rev_pts,
        uncertainty_pts=uncert_pts,
        customer_impact=customer_impact,
        key_risks=key_risks,
        mitigation_safeguards=mitigation_safeguards,
    )
