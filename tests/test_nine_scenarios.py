"""All 9 Labelled Scenarios (6 Operational Failures + 3 Deliberate Traps)."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from aira.connectors.universal import InMemoryScenarioConnector
from aira.orchestrator import AIRAOrchestrator


class TestAllNineScenarios(unittest.TestCase):
    def test_01_checkout_payment_failure(self):
        report = AIRAOrchestrator(InMemoryScenarioConnector("checkout_payment_failure")).run_investigation()
        self.assertEqual(report.incident.status, "diagnosed")
        self.assertEqual(report.where_origin, "payment-adapter")
        self.assertGreaterEqual(report.confidence.total_index, 70.0)
        self.assertEqual(report.citation_coverage_pct, 100.0)
        self.assertEqual(report.approval_package.gate_state, "AWAITING_HUMAN_APPROVAL")
        self.assertEqual(len(report.approval_package.remediation_options), 3)
        ans = AIRAOrchestrator.answer_challenge(report, "why_not_db")
        self.assertIn("EV-MET-00043", ans)

    def test_02_cpu_retry_loop(self):
        report = AIRAOrchestrator(InMemoryScenarioConnector("cpu_retry_loop")).run_investigation()
        self.assertEqual(report.incident.status, "diagnosed")
        self.assertEqual(report.where_origin, "worker-service")
        self.assertEqual(report.approval_package.gate_state, "AWAITING_HUMAN_APPROVAL")

    def test_03_memory_leak_oom(self):
        report = AIRAOrchestrator(InMemoryScenarioConnector("memory_leak_oom")).run_investigation()
        self.assertEqual(report.incident.status, "diagnosed")
        self.assertEqual(report.where_origin, "recommendation-service")
        self.assertEqual(report.approval_package.gate_state, "AWAITING_HUMAN_APPROVAL")

    def test_04_database_bottleneck(self):
        report = AIRAOrchestrator(InMemoryScenarioConnector("database_bottleneck")).run_investigation()
        self.assertEqual(report.incident.status, "diagnosed")
        self.assertEqual(report.where_origin, "order-db")
        self.assertIn("checkout-service", report.approval_package.blast_radius.upstream_impacted_services)
        self.assertIn("inventory-service", report.approval_package.blast_radius.upstream_impacted_services)

    def test_05_network_degradation(self):
        report = AIRAOrchestrator(InMemoryScenarioConnector("network_degradation")).run_investigation()
        self.assertEqual(report.incident.status, "diagnosed")
        self.assertEqual(report.where_origin, "edge-ingress")
        self.assertEqual(report.approval_package.gate_state, "AWAITING_HUMAN_APPROVAL")

    def test_06_deployment_regression(self):
        report = AIRAOrchestrator(InMemoryScenarioConnector("deployment_regression")).run_investigation()
        self.assertEqual(report.incident.status, "diagnosed")
        self.assertEqual(report.where_origin, "inventory-service")
        self.assertEqual(report.approval_package.gate_state, "AWAITING_HUMAN_APPROVAL")

    def test_07_trap1_missing_logs_locks_remediation(self):
        report = AIRAOrchestrator(InMemoryScenarioConnector("missing_logs_trap")).run_investigation()
        self.assertEqual(report.incident.status, "inconclusive")
        self.assertLess(report.confidence.total_index, 40.0)
        self.assertEqual(sum(1 for e in report.evidence_store if e.kind == "log"), 0)
        self.assertFalse(report.approval_package.confidence_gate_passed)
        self.assertEqual(report.approval_package.gate_state, "DIAGNOSTIC_ONLY_CONFIDENCE_LOCKED")
        self.assertEqual(len(report.approval_package.remediation_options), 0)

    def test_08_trap2_conflicting_evidence_locks_remediation(self):
        report = AIRAOrchestrator(InMemoryScenarioConnector("conflicting_evidence_trap")).run_investigation()
        self.assertEqual(report.incident.status, "inconclusive")
        self.assertLess(report.confidence.total_index, 40.0)
        self.assertFalse(report.approval_package.confidence_gate_passed)
        self.assertEqual(report.approval_package.gate_state, "DIAGNOSTIC_ONLY_CONFIDENCE_LOCKED")

    def test_09_trap3_no_clear_cause_locks_remediation(self):
        report = AIRAOrchestrator(InMemoryScenarioConnector("no_clear_cause_trap")).run_investigation()
        self.assertEqual(report.incident.status, "inconclusive")
        self.assertLess(report.confidence.total_index, 40.0)
        self.assertFalse(report.approval_package.confidence_gate_passed)
        self.assertEqual(report.approval_package.gate_state, "DIAGNOSTIC_ONLY_CONFIDENCE_LOCKED")


if __name__ == "__main__":
    unittest.main()
