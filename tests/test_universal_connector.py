"""Plug-and-Play 3-Step Connector Tests (Auto-Mapper, Write-Refusal, Upload, Live HTTP Socket)."""

import http.server
import json
import socketserver
import sys
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from aira.connectors.universal import DropInFileConnector, LiveHTTPConnector, SmartRESTAutoMapper
from aira.orchestrator import AIRAOrchestrator
from aira.security import SecurityPolicyEngine
from sim.scenarios import get_scenario, load_topology


class _MockLiveHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_GET(self):
        sc = get_scenario("checkout_payment_failure")
        if self.path.startswith("/api/v1/health"):
            payload = {"status": "healthy", "active_scenario": "checkout_payment_failure"}
        elif self.path.startswith("/api/v1/alerts/active"):
            payload = {"scenario_id": "checkout_payment_failure", "alerts": [sc["trigger"]]}
        elif self.path.startswith("/api/v1/metrics"):
            payload = {"source": "live-socket-metrics", "items": sc["metrics"]}
        elif self.path.startswith("/api/v1/logs"):
            payload = {"source": "live-socket-logs", "items": sc["logs"]}
        elif self.path.startswith("/api/v1/events"):
            payload = {"source": "live-socket-events", "items": sc["events"]}
        elif self.path.startswith("/api/v1/topology"):
            payload = load_topology()
        else:
            self.send_response(404)
            self.end_headers()
            return

        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestUniversalConnectors(unittest.TestCase):
    def test_smart_rest_auto_mapper_infers_canonical_fields(self):
        samples = [
            {"ts": "2026-12-23T14:00:00Z", "svc": "payment-adapter", "level": "ERROR", "msg": "auth failed", "val": 0.14}
        ]
        mapping = SmartRESTAutoMapper.infer_mapping(samples)
        self.assertEqual(mapping["timestamp"], "ts")
        self.assertEqual(mapping["entity"], "svc")
        self.assertEqual(mapping["severity"], "level")
        self.assertEqual(mapping["payload"], "msg")
        self.assertEqual(mapping["value"], "val")

        records = SmartRESTAutoMapper.normalize_records(samples, mapping, "custom-api")
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].service, "payment-adapter")

    def test_drop_in_jsonl_file_end_to_end(self):
        sample_file = (ROOT / "data" / "sample_dropin_logs.jsonl").read_text(encoding="utf-8")
        conn = DropInFileConnector(sample_file, "sample_dropin_logs.jsonl")
        hs = conn.test_read_only_handshake(SecurityPolicyEngine())
        self.assertTrue(hs["write_probe_refused"])
        report = AIRAOrchestrator(conn).run_investigation()
        self.assertEqual(report.where_origin, "payment-adapter")
        self.assertTrue(any(e.redacted for e in report.evidence_store))

    def test_live_http_connector_over_real_socket(self):
        httpd = socketserver.TCPServer(("127.0.0.1", 0), _MockLiveHandler)
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            base_url = f"http://127.0.0.1:{port}"
            conn = LiveHTTPConnector(base_url)
            handshake = conn.test_read_only_handshake(SecurityPolicyEngine())
            self.assertEqual(handshake["status"], "READ_ONLY_VERIFIED")
            self.assertTrue(handshake["write_probe_refused"])

            probe = SmartRESTAutoMapper.probe_rest_endpoint(f"{base_url}/api/v1/logs", SecurityPolicyEngine())
            self.assertTrue(probe["write_probe_refused"])
            self.assertEqual(probe["sample_count"], 3)

            report = AIRAOrchestrator(conn).run_investigation()
            self.assertEqual(report.incident.status, "diagnosed")
            self.assertEqual(report.where_origin, "payment-adapter")
            self.assertEqual(report.approval_package.gate_state, "AWAITING_HUMAN_APPROVAL")
            self.assertEqual(report.citation_coverage_pct, 100.0)
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
