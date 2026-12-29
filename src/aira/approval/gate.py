"""Hard Human Approval Gate Controller (Level 2).

Enforces three non-negotiable rules:
  1. Confidence-locked packages (`DIAGNOSTIC_ONLY_CONFIDENCE_LOCKED`) cannot be approved for change.
  2. Every human decision (Approve / Request Changes / Reject) is sealed in the SHA-256 SQLite Ledger.
  3. `attempt_execute_remediation()` ALWAYS raises `ActuationDisabledError` — zero production writes ever occur.
"""

from __future__ import annotations

from typing import Optional

from aira.approval.ledger import ApprovalLedger
from aira.schemas import ApprovalDecision, ChangeApprovalPackage
from aira.security import SecurityPolicyEngine


class HumanApprovalGate:
    def __init__(self, ledger: Optional[ApprovalLedger] = None) -> None:
        self.ledger = ledger or ApprovalLedger()

    def submit_human_decision(
        self,
        package: ChangeApprovalPackage,
        reviewer_name: str,
        reviewer_role: str,
        decision: str,
        selected_option_id: Optional[str] = None,
        comments: str = "",
    ) -> ApprovalDecision:
        if not reviewer_name.strip():
            raise ValueError("Human reviewer name is required to sign the Approval Gate.")

        if decision == "APPROVED_MANUAL_HANDOFF" and not package.confidence_gate_passed:
            raise PermissionError(
                "Cannot approve a production remediation when the Confidence Gate is LOCKED (Inconclusive). "
                "Complete the Diagnostic-Only Checklist and re-run AIRA first."
            )

        if decision == "APPROVED_MANUAL_HANDOFF":
            valid_opt_ids = {o.option_id for o in package.remediation_options}
            if selected_option_id not in valid_opt_ids:
                raise ValueError(f"Please select a valid remediation option from {sorted(valid_opt_ids)}.")

        rec = self.ledger.record_decision(
            package_id=package.package_id,
            incident_id=package.incident_id,
            reviewer_name=reviewer_name,
            reviewer_role=reviewer_role or "On-Call Engineer",
            decision=decision,
            selected_option_id=selected_option_id,
            comments=comments,
        )
        package.gate_state = decision  # type: ignore[assignment]
        package.approval_history.insert(0, rec)
        return rec

    @staticmethod
    def attempt_execute_remediation(
        package: ChangeApprovalPackage,
        policy: SecurityPolicyEngine,
        option_id: str = "OPT-A",
    ) -> None:
        """Negative safety boundary: ALWAYS refuses to apply changes, even after human sign-off."""
        approved = package.gate_state == "APPROVED_MANUAL_HANDOFF"
        policy.assert_zero_actuation(
            action_name=f"apply_remediation_{option_id}",
            target=package.blast_radius.target_component,
            approved_by_human=approved,
        )

    @staticmethod
    def render_printable_html_brief(report) -> str:
        """Generates a self-contained offline printable HTML Change Approval Package styled like AIRA Manual."""
        pkg = report.approval_package
        opts_html = ""
        if pkg.remediation_options:
            for o in pkg.remediation_options:
                rec_tag = " [RECOMMENDED]" if o.recommended else ""
                steps = "".join(f"<li>{s}</li>" for s in o.manual_steps)
                val_m = "".join(f"<li>{m}</li>" for m in o.validation_plan.post_change_metrics)
                rb_s = "".join(f"<li>{s}</li>" for s in o.rollback_plan.rollback_steps)
                opts_html += f"""
                <div class="card">
                  <div class="eyebrow">{o.option_id} · {o.strategy_type.replace('_',' ').upper()}{rec_tag} · Risk: {o.risk_assessment.risk_level} ({o.risk_assessment.risk_score}/100) · Est TTR: {o.estimated_ttr_minutes}m</div>
                  <h3>{o.title}</h3>
                  <p>{o.summary}</p>
                  <p><b>Manual Steps (Zero Auto-Apply):</b></p><ol>{steps}</ol>
                  <p><b>Post-Change Validation (Soak {o.validation_plan.soak_duration_minutes} min):</b></p><ul>{val_m}</ul>
                  <p><b>Rollback Plan (Est RTO {o.rollback_plan.estimated_rto_minutes} min):</b></p><ol>{rb_s}</ol>
                </div>
                """
        else:
            checks = "".join(f"<li>{c}</li>" for c in pkg.diagnostic_only_checklist)
            opts_html = f"""
            <div class="card lock">
              <div class="eyebrow">CONFIDENCE GATE LOCKED — DIAGNOSTIC-ONLY MODE</div>
              <h3>No Remediation Recommended ({report.confidence.total_index:.1f}/100)</h3>
              <p>{pkg.confidence_gate_reason}</p>
              <ol>{checks}</ol>
            </div>
            """

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>AIRA Change Approval Package — {pkg.package_id}</title>
<style>
  body {{ font-family: Georgia, serif; background: #F7F5F0; color: #161E1C; max-width: 900px; margin: 36px auto; padding: 0 24px; line-height: 1.55; }}
  .hdr {{ background: #161E1C; color: #F7F5F0; padding: 24px 28px; border-radius: 6px; }}
  .eyebrow {{ font-family: -apple-system, Segoe UI, sans-serif; font-size: 11px; letter-spacing: 0.1em; color: #C2633D; font-weight: 700; text-transform: uppercase; }}
  h1 {{ margin: 6px 0 4px 0; font-size: 28px; font-weight: 500; }}
  h2 {{ border-bottom: 1px solid #D6D0C4; padding-bottom: 6px; margin-top: 28px; font-weight: 500; }}
  h3 {{ margin: 8px 0 6px 0; font-weight: 600; }}
  .card {{ background: #FFFFFF; border: 1px solid #E2DDD2; border-left: 4px solid #C2633D; padding: 16px 20px; border-radius: 4px; margin: 14px 0; font-family: -apple-system, Segoe UI, sans-serif; font-size: 14px; }}
  .lock {{ background: #F5E6C8; border-left-color: #9A3412; }}
  .pill {{ display: inline-block; background: #161E1C; color: #F5E6C8; font-family: monospace; font-size: 12px; padding: 2px 8px; border-radius: 4px; margin-right: 6px; }}
  .footer {{ margin-top: 32px; font-size: 12px; color: #5C635F; border-top: 1px solid #D6D0C4; padding-top: 12px; font-family: -apple-system, Segoe UI, sans-serif; }}
</style>
</head>
<body>
  <div class="hdr">
    <div class="eyebrow">AIRA · TEAM NEXUS · READ-ONLY CHANGE APPROVAL PACKAGE</div>
    <h1>{report.incident.incident_id} — {report.where_origin}</h1>
    <div>Package ID: <b>{pkg.package_id}</b> · Gate State: <b>{pkg.gate_state}</b> · Confidence Index: <b>{report.confidence.total_index:.1f}/100 ({report.confidence.label})</b></div>
  </div>
  <h2>1. Executive Brief (Level 1 Diagnosis)</h2>
  <p><b>What happened:</b> {report.what_happened}</p>
  <p><b>Origin & Blast Radius:</b> {pkg.blast_radius.summary}</p>
  <p><b>Leading Theory:</b> {report.why_leading}</p>
  <p><b>Disclosed Blind Spots:</b> {'; '.join(report.blind_spots) or 'None'}</p>
  <h2>2. Level 2 Remediation Recommendations & Rollback Plans</h2>
  {opts_html}
  <div class="footer">
    <b>ZERO-ACTUATION GUARANTEE:</b> {pkg.no_changes_applied_guarantee}<br/>
    Team NEXUS (Ashwin Govindaraj, Saranga Prajin, Gowri Dhanapal, Dharshini S) · IITM FedEx SMART Center Hackathon · Level 2
  </div>
</body>
</html>
"""
