"""What-If Digital Twin Remediation Simulator (Level 3 / V3 Upgrade).

Simulates the projected 30-minute SLA error-budget burn, remaining healthy AZ
capacity headroom, and recovery trajectory for OPT-A, OPT-B, and OPT-C BEFORE
a human signs the Approval Gate.
"""

from __future__ import annotations

from typing import Any, Dict, List

from aira.schemas import RemediationOption


def simulate_what_if(
    options: List[RemediationOption],
    current_error_rate_pct: float = 14.0,
    healthy_az_cpu_pct: float = 42.0,
    traffic_shift_pct: float = 50.0,
    horizon_minutes: int = 30,
) -> Dict[str, Any]:
    """Computes counterfactual 30-minute error-budget burn & AZ headroom for each option."""
    projected_az_cpu = round(healthy_az_cpu_pct * (1.0 + traffic_shift_pct / 100.0), 1)
    az_safe = projected_az_cpu < 82.0

    projections: List[Dict[str, Any]] = []
    for opt in options:
        ttr = max(1, int(opt.estimated_ttr_minutes))
        # Error-budget burn minutes = integral of error rate over recovery window
        if opt.strategy_type == "safe_observe_escalate":
            burn_pct_mins = round(current_error_rate_pct * horizon_minutes, 1)
            residual_err = current_error_rate_pct
            verdict = "PRESERVES FORENSICS · HIGH SLA BURN"
        else:
            # Linear decay from current_error_rate_pct to ~0.3% over TTR minutes
            burn_pct_mins = round(0.55 * current_error_rate_pct * min(ttr, horizon_minutes) + 0.3 * max(0, horizon_minutes - ttr), 1)
            residual_err = 0.3
            verdict = "SAFE & OPTIMAL" if (opt.recommended and az_safe) else ("CHECK AZ HEADROOM" if not az_safe else "VIABLE FORWARD FIX")

        projections.append({
            "option_id": opt.option_id,
            "strategy_type": opt.strategy_type,
            "estimated_ttr_minutes": ttr,
            "projected_error_budget_burn_pct_min": burn_pct_mins,
            "residual_error_rate_pct_at_30m": residual_err,
            "projected_secondary_az_cpu_pct": projected_az_cpu,
            "capacity_headroom_ok": az_safe,
            "verdict": verdict,
        })

    return {
        "horizon_minutes": horizon_minutes,
        "current_error_rate_pct": current_error_rate_pct,
        "projected_secondary_az_cpu_pct": projected_az_cpu,
        "az_headroom_safe": az_safe,
        "projections": projections,
    }
