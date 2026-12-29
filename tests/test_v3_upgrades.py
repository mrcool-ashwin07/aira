"""AIRA V3 Production Upgrade Tests (Native Adapters, EWMA, Brier, Digital Twin, Quorum, FTS5, MCP, Trained ML)."""

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from aira.analytics.calibration import compute_brier_calibration
from aira.analytics.ewma_detector import detect_ewma_anomaly
from aira.approval.quorum import DualQuorumPolicy
from aira.connectors.native_adapters import LokiAdapter, OTLPTraceAdapter, PrometheusAdapter
from aira.connectors.universal import InMemoryScenarioConnector
from aira.mcp_server import handle_mcp_request
from aira.memory.episodic import (
    EpisodicIncidentMemory,
    build_blameless_postmortem_md,
    build_jira_rfc_payload,
    build_slack_block_kit_payload,
)
from aira.models.aira_classifier import AIRARootCauseClassifier
from aira.orchestrator import AIRAOrchestrator
from aira.remediation.digital_twin import simulate_what_if


class TestAIRAV3Upgrades(unittest.TestCase):
    def test_native_prometheus_loki_otlp_adapters(self):
        prom_payload = {
            "data": {"result": [{"metric": {"__name__": "http_error_rate", "service": "checkout-service"}, "values": [[1734962700, "0.14"]]}]}
        }
        p_recs = PrometheusAdapter.normalize_query_response(prom_payload, baseline=0.005)
        self.assertEqual(len(p_recs), 1)
        self.assertEqual(p_recs[0].severity, "CRITICAL")

        loki_payload = {
            "data": {"result": [{"stream": {"service": "payment-adapter"}, "values": [["1734962700000000000", "ERROR HTTP 401 Unauthorized"]]}]}
        }
        l_recs = LokiAdapter.normalize_streams_response(loki_payload)
        self.assertEqual(len(l_recs), 1)
        self.assertEqual(l_recs[0].severity, "ERROR")

        otlp = OTLPTraceAdapter.normalize_spans([
            {"service_name": "api-gateway", "operation_name": "POST /checkout", "duration_ms": 1820, "status": "OK"},
            {"service_name": "payment-adapter", "operation_name": "HMACAuth", "duration_ms": 1790, "status": "ERROR"},
        ])
        self.assertEqual(len(otlp["records"]), 2)
        self.assertEqual(otlp["critical_path_service"], "api-gateway")

    def test_ewma_anomaly_detector(self):
        series = [12.0, 11.8, 12.2, 12.1, 11.9, 12.0, 12.3, 485.0]
        res = detect_ewma_anomaly(series)
        self.assertTrue(res["anomaly_detected"])
        self.assertGreater(res["z_score"], 5.0)

    def test_brier_calibration(self):
        preds = [
            {"confidence_index": 88.0, "correct": True},
            {"confidence_index": 92.0, "correct": True},
            {"confidence_index": 12.0, "correct": False},
        ]
        cal = compute_brier_calibration(preds)
        self.assertLess(cal["brier_score"], 0.05)
        self.assertEqual(cal["calibration_grade"], "EXCELLENT")

    def test_what_if_digital_twin_and_dual_quorum(self):
        rep = AIRAOrchestrator(InMemoryScenarioConnector("checkout_payment_failure")).run_investigation()
        sim = simulate_what_if(rep.approval_package.remediation_options, current_error_rate_pct=14.0, healthy_az_cpu_pct=42.0)
        self.assertTrue(sim["az_headroom_safe"])
        self.assertEqual(len(sim["projections"]), 3)
        self.assertLess(sim["projections"][0]["projected_error_budget_burn_pct_min"], sim["projections"][2]["projected_error_budget_burn_pct_min"])

        quorum = DualQuorumPolicy()
        self.assertEqual(quorum.required_signatures("HIGH"), 2)
        q1 = quorum.evaluate_quorum("HIGH", [{"reviewer_name": "Ashwin", "decision": "APPROVED_MANUAL_HANDOFF"}])
        self.assertFalse(q1["quorum_satisfied"])
        q2 = quorum.evaluate_quorum("HIGH", [
            {"reviewer_name": "Ashwin", "decision": "APPROVED_MANUAL_HANDOFF"},
            {"reviewer_name": "Saranga", "decision": "APPROVED_MANUAL_HANDOFF"},
        ])
        self.assertTrue(q2["quorum_satisfied"])
        sig = quorum.sign_approval_digest("CAP-1", "Ashwin", "SRE Lead", "OPT-A")
        self.assertTrue(len(sig["signature"]) >= 32)

    def test_fts5_episodic_memory_and_exporters(self):
        with tempfile.TemporaryDirectory() as td:
            mem = EpisodicIncidentMemory(Path(td) / "mem.db")
            mem.store_incident("INC-1", "payment-adapter", "HMAC auth regression", "configuration_change", "OPT-A revert CHG-7841", 81.2)
            hits = mem.recall_similar("payment HMAC auth")
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["service"], "payment-adapter")

        rep = AIRAOrchestrator(InMemoryScenarioConnector("checkout_payment_failure")).run_investigation()
        self.assertIn("AIRA Change Approval Package", build_slack_block_kit_payload(rep))
        self.assertIn("Change Request (RFC)", build_jira_rfc_payload(rep))
        self.assertIn("# Blameless Postmortem", build_blameless_postmortem_md(rep))

    def test_read_only_mcp_server(self):
        tools_resp = handle_mcp_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        self.assertEqual(len(tools_resp["result"]["tools"]), 4)
        diag = handle_mcp_request({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "diagnose_incident", "arguments": {"scenario_id": "database_bottleneck"}}})
        self.assertEqual(diag["result"]["content"]["origin"], "order-db")
        blocked = handle_mcp_request({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "restart_pod", "arguments": {}}})
        self.assertIn("error", blocked)

    def test_trained_ml_classifier_inference(self):
        clf = AIRARootCauseClassifier()
        out = clf.predict("order-db connection pool saturated 99 active locks SQLTimeoutException")
        self.assertEqual(out["predicted_category"], "database_bottleneck")
        self.assertGreaterEqual(out["cv_accuracy_pct"], 95.0)
        self.assertLess(out["brier_score"], 0.05)


if __name__ == "__main__":
    unittest.main()
