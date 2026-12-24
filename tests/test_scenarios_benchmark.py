"""End-to-End 4-Lens Council Scenario & Citation Integrity Tests."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from aira.connectors.universal import InMemoryScenarioConnector
from aira.orchestrator import AIRAOrchestrator


class TestAllFiveScenarios(unittest.TestCase):
    def test_checkout_auth_failure(self):
        report = AIRAOrchestrator(InMemoryScenarioConnector("checkout_auth_failure")).run_investigation()
        self.assertEqual(report.incident.status, "diagnosed")
        self.assertEqual(report.where_origin, "payment-adapter")
        self.assertGreaterEqual(report.confidence.total_index, 65.0)
        self.assertEqual(report.citation_coverage_pct, 100.0)
        # Ensure Challenge Me answers directly from evidence
        ans = AIRAOrchestrator.answer_challenge(report, "why_not_db")
        self.assertIn("EV-MET-005", ans)

    def test_db_pool_saturation(self):
        report = AIRAOrchestrator(InMemoryScenarioConnector("db_pool_saturation")).run_investigation()
        self.assertEqual(report.incident.status, "diagnosed")
        self.assertEqual(report.where_origin, "order-db")
        self.assertGreaterEqual(report.confidence.total_index, 75.0)

    def test_cpu_retry_storm(self):
        report = AIRAOrchestrator(InMemoryScenarioConnector("cpu_retry_storm")).run_investigation()
        self.assertEqual(report.incident.status, "diagnosed")
        self.assertEqual(report.where_origin, "worker-service")
        self.assertGreaterEqual(report.confidence.total_index, 75.0)

    def test_missing_logs_forces_inconclusive_no_hallucination(self):
        report = AIRAOrchestrator(InMemoryScenarioConnector("missing_logs_partial")).run_investigation()
        self.assertEqual(report.incident.status, "inconclusive")
        self.assertLess(report.confidence.total_index, 40.0)
        self.assertTrue(len(report.connector_failures) >= 1)
        # Must NOT contain fabricated log records
        self.assertEqual(sum(1 for e in report.evidence_store if e.kind == "log"), 0)

    def test_conflicting_evidence_triggers_skeptic_veto(self):
        report = AIRAOrchestrator(InMemoryScenarioConnector("conflicting_evidence")).run_investigation()
        self.assertEqual(report.incident.status, "inconclusive")
        self.assertLess(report.confidence.total_index, 40.0)
        self.assertGreaterEqual(len(report.hypotheses), 2)


if __name__ == "__main__":
    unittest.main()
