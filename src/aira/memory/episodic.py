"""SQLite FTS5 Episodic Incident Memory, Blameless Postmortem & Slack/Jira RFC Exporter.

Zero external vector DB required — uses built-in SQLite FTS5 full-text search so AIRA
remembers past outages completely offline and surfaces matching prior resolutions.
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, List

DEFAULT_MEMORY_DB = Path(__file__).resolve().parent.parent.parent.parent / "data" / "aira_episodic_memory.db"


class EpisodicIncidentMemory:
    def __init__(self, db_path: Path | str | None = None) -> None:
        self.db_path = Path(db_path) if db_path else DEFAULT_MEMORY_DB
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @contextmanager
    def _connect(self):
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE VIRTUAL TABLE IF NOT EXISTS incidents_fts USING fts5(
                    incident_id, service, root_cause, category, resolution, confidence, resolved_by
                )
                """
            )
            conn.commit()

    def store_incident(
        self,
        incident_id: str,
        service: str,
        root_cause: str,
        category: str,
        resolution: str,
        confidence: float,
        resolved_by: str = "On-Call SRE Lead",
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO incidents_fts (incident_id, service, root_cause, category, resolution, confidence, resolved_by) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (incident_id, service, root_cause, category, resolution, f"{confidence:.1f}", resolved_by),
            )
            conn.commit()

    def recall_similar(self, query: str, limit: int = 3) -> List[Dict[str, Any]]:
        safe_q = "".join(c if c.isalnum() or c == " " else " " for c in query).strip()
        if not safe_q:
            return []
        fts_query = " OR ".join(tok for tok in safe_q.split() if len(tok) > 2)[:120]
        if not fts_query:
            return []
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT incident_id, service, root_cause, category, resolution, confidence, resolved_by FROM incidents_fts WHERE incidents_fts MATCH ? LIMIT ?",
                (fts_query, limit),
            ).fetchall()
        return [dict(r) for r in rows]


def build_slack_block_kit_payload(report) -> str:
    """Generates a copy-ready Slack Block Kit approval card JSON payload (draft only)."""
    pkg = report.approval_package
    opt_a = pkg.remediation_options[0] if pkg.remediation_options else None
    payload = {
        "text": f"AIRA Change Approval Package {pkg.package_id} ({report.where_origin})",
        "blocks": [
            {"type": "header", "text": {"type": "plain_text", "text": f"AIRA · {report.incident.incident_id} · {pkg.gate_state}"}},
            {"type": "section", "text": {"type": "mrkdwn", "text": f"*Origin:* `{report.where_origin}`\n*Leading Theory:* {report.why_leading}\n*Blast Radius:* {pkg.blast_radius.blast_radius_score}/100 ({', '.join(pkg.blast_radius.upstream_impacted_services) or 'isolated'})"}},
            {"type": "section", "text": {"type": "mrkdwn", "text": f"*Recommended:* {opt_a.option_id + ' — ' + opt_a.title if opt_a else 'LOCKED (Diagnostic-Only Checklist)'}"}},
            {"type": "context", "elements": [{"type": "mrkdwn", "text": "AIRA Read-Only Guarantee: Zero production writes applied. Human signature required."}]},
        ],
    }
    return json.dumps(payload, indent=2)


def build_jira_rfc_payload(report) -> str:
    """Generates a copy-ready Jira Change Request (RFC) JSON payload."""
    pkg = report.approval_package
    opt_a = pkg.remediation_options[0] if pkg.remediation_options else None
    payload = {
        "fields": {
            "project": {"key": "SRE"},
            "issuetype": {"name": "Change Request (RFC)"},
            "summary": f"[AIRA {pkg.package_id}] {report.where_origin}: {opt_a.title if opt_a else 'Diagnostic-Only Investigation'}",
            "description": (
                f"Incident: {report.incident.incident_id}\n"
                f"Confidence Index: {report.confidence.total_index}/100 ({report.confidence.label})\n"
                f"Blast Radius: {pkg.blast_radius.summary}\n"
                f"Blind Spots: {'; '.join(report.blind_spots) or 'None'}\n"
                f"Rollback Plan: {opt_a.rollback_plan.rollback_steps[0] if opt_a else 'N/A — no change proposed'}\n"
                f"Actuation Status: ZERO_PRODUCTION_WRITES_APPLIED"
            ),
            "labels": ["aira-v3", "read-only", "human-approval-gate"],
        }
    }
    return json.dumps(payload, indent=2)


def build_blameless_postmortem_md(report) -> str:
    """Generates a structured blameless SRE postmortem Markdown document."""
    pkg = report.approval_package
    tl_lines = "\n".join(f"- `{t.timestamp}` — **{t.service}** ([`{t.evidence_id}`]): {t.observation}" for t in report.timeline[:12])
    opt_a = pkg.remediation_options[0] if pkg.remediation_options else None
    return (
        f"# Blameless Postmortem — {report.incident.incident_id}\n\n"
        f"**Origin Component:** `{report.where_origin}`  \n"
        f"**Status / Confidence:** `{report.incident.status}` ({report.confidence.total_index:.1f}/100 — {report.confidence.label})  \n"
        f"**Detection Delay:** {report.detection_delay_seconds:.1f}s  \n"
        f"**Blast Radius Score:** {pkg.blast_radius.blast_radius_score}/100 ({', '.join(pkg.blast_radius.upstream_impacted_services) or 'isolated'})  \n"
        f"**Actuation Policy:** `ZERO_PRODUCTION_WRITES_APPLIED`\n\n"
        f"## 1. Executive Summary\n{report.ops_plain_summary}\n\n"
        f"## 2. Leading Hypothesis & 5-Whys Seed\n- **Hypothesis:** {report.why_leading}\n"
        f"- **Disclosed Blind Spots:** {'; '.join(report.blind_spots) or 'None'}\n\n"
        f"## 3. Correlated UTC Timeline\n{tl_lines}\n\n"
        f"## 4. Recommended Remediation & Rollback Anchor\n"
        f"- **Option:** {opt_a.option_id + ' — ' + opt_a.title if opt_a else 'Confidence Gate Locked (Diagnostic-Only)'}\n"
        f"- **Validation Soak:** {str(opt_a.validation_plan.soak_duration_minutes) + ' minutes' if opt_a else 'N/A'}\n"
        f"- **Rollback RTO:** {str(opt_a.rollback_plan.estimated_rto_minutes) + ' minutes' if opt_a else 'N/A'}\n\n"
        f"## 5. Follow-Up Preventive Actions\n"
        f"- [ ] Complete OPT-B structural fix through normal CI/CD.\n"
        f"- [ ] Close all disclosed observability blind spots listed above.\n"
        f"- [ ] Archive sealed SHA-256 ledger receipt for compliance audit.\n"
    )
