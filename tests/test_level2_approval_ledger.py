"""Level 2 Blast-Radius Graph, Confidence Gate, SHA-256 SQLite Ledger & Tamper Detection Tests."""

import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from aira.approval.gate import HumanApprovalGate
from aira.approval.ledger import ApprovalLedger
from aira.connectors.universal import InMemoryScenarioConnector
from aira.orchestrator import AIRAOrchestrator
from aira.remediation.risk import compute_blast_radius
from sim.scenarios import load_topology


class TestLevel2ApprovalAndLedger(unittest.TestCase):
    def test_reverse_bfs_blast_radius_order_db(self):
        topo = load_topology()
        br = compute_blast_radius("order-db", topo, healthy_services=["session-cache"])
        self.assertEqual(br.criticality_tier, "critical")
        self.assertIn("checkout-service", br.upstream_impacted_services)
        self.assertIn("inventory-service", br.upstream_impacted_services)
        self.assertIn("api-gateway", br.upstream_impacted_services)
        self.assertIn("edge-ingress", br.upstream_impacted_services)
        self.assertEqual(br.hop_map["order-db"], 0)
        self.assertEqual(br.hop_map["checkout-service"], 1)
        self.assertGreaterEqual(br.blast_radius_score, 70.0)

    def test_human_approval_gate_and_sha256_tamper_detection(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_ledger.db"
            ledger = ApprovalLedger(db_path=db_path)
            gate = HumanApprovalGate(ledger=ledger)

            report = AIRAOrchestrator(InMemoryScenarioConnector("checkout_payment_failure")).run_investigation()
            pkg = report.approval_package

            # Sign decision 1: Approve OPT-A manually
            dec1 = gate.submit_human_decision(
                package=pkg,
                reviewer_name="Ashwin Govindaraj",
                reviewer_role="On-Call SRE Lead",
                decision="APPROVED_MANUAL_HANDOFF",
                selected_option_id="OPT-A",
                comments="Verified provider status page is green; approving canary revert.",
            )
            self.assertEqual(dec1.actuation_status, "ZERO_PRODUCTION_WRITES_APPLIED")
            self.assertEqual(pkg.gate_state, "APPROVED_MANUAL_HANDOFF")

            # Sign decision 2 on another package to test multi-block chaining
            report2 = AIRAOrchestrator(InMemoryScenarioConnector("database_bottleneck")).run_investigation()
            dec2 = gate.submit_human_decision(
                package=report2.approval_package,
                reviewer_name="Saranga Prajin",
                reviewer_role="Incident Commander",
                decision="CHANGES_REQUESTED",
                comments="Need DB replica lag check first.",
            )
            self.assertEqual(dec2.prev_hash, dec1.entry_hash)

            # Verify intact hash chain
            ok, count, _ = ledger.verify_chain_integrity()
            self.assertTrue(ok)
            self.assertEqual(count, 2)

            # Tamper directly with SQLite row 1 -> verify_chain_integrity MUST catch it!
            conn = sqlite3.connect(str(db_path))
            conn.execute("UPDATE approval_decisions SET comments = 'TAMPERED_TEXT' WHERE decision_id = ?", (dec1.decision_id,))
            conn.commit()
            conn.close()

            ok_after, _, msg_after = ledger.verify_chain_integrity()
            self.assertFalse(ok_after)
            self.assertIn("TAMPER DETECTED", msg_after)

    def test_cannot_approve_confidence_locked_trap_package(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            gate = HumanApprovalGate(ApprovalLedger(Path(tmpdir) / "trap.db"))
            report = AIRAOrchestrator(InMemoryScenarioConnector("missing_logs_trap")).run_investigation()
            with self.assertRaises(PermissionError):
                gate.submit_human_decision(
                    package=report.approval_package,
                    reviewer_name="Ashwin Govindaraj",
                    reviewer_role="On-Call SRE Lead",
                    decision="APPROVED_MANUAL_HANDOFF",
                    selected_option_id="OPT-A",
                )

    def test_printable_html_brief_renders_cleanly(self):
        report = AIRAOrchestrator(InMemoryScenarioConnector("checkout_payment_failure")).run_investigation()
        html = HumanApprovalGate.render_printable_html_brief(report)
        self.assertIn("AIRA Change Approval Package", html)
        self.assertIn("ZERO-ACTUATION GUARANTEE", html)
        self.assertIn("OPT-A", html)


if __name__ == "__main__":
    unittest.main()
