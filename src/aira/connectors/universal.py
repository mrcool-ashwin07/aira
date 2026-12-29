"""Universal Plug-and-Play Read-Only Connector Layer (AIRA Manual Slide 5).

3-Step Zero-Code Onboarding:
  1. Point it at a source (Live FastAPI, any Read-Only GET REST URL, Webhook, CSV/JSONL, or Offline Replay)
  2. Let it map the fields (samples 3 records -> timestamp, source, entity, signal_type, payload)
  3. Prove it cannot write (deliberately executes a write-shaped probe and expects refusal)
"""

from __future__ import annotations

import csv
import io
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from abc import ABC, abstractmethod
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

from aira.schemas import EvidenceRecord, IncidentTrigger, TimeWindow, utc_now_iso
from aira.security import SecurityPolicyEngine


class ConnectorError(RuntimeError):
    """Raised when a read-only telemetry source is unreachable or returns an error."""


class BaseReadOnlyConnector(ABC):
    connector_name: str = "base-readonly"

    @abstractmethod
    def test_read_only_handshake(self, policy: SecurityPolicyEngine) -> Dict[str, Any]:
        """Verifies reachability AND proves write-shaped calls are refused."""

    @abstractmethod
    def fetch_active_alert(self, policy: SecurityPolicyEngine) -> Tuple[IncidentTrigger, TimeWindow, Optional[str]]:
        pass

    @abstractmethod
    def fetch_metrics(self, policy: SecurityPolicyEngine, window: TimeWindow, service: Optional[str] = None) -> List[EvidenceRecord]:
        pass

    @abstractmethod
    def fetch_logs(self, policy: SecurityPolicyEngine, window: TimeWindow, service: Optional[str] = None) -> List[EvidenceRecord]:
        pass

    @abstractmethod
    def fetch_events(self, policy: SecurityPolicyEngine, window: TimeWindow, service: Optional[str] = None) -> List[EvidenceRecord]:
        pass

    @abstractmethod
    def fetch_topology(self, policy: SecurityPolicyEngine) -> Dict[str, Any]:
        pass


class SmartRESTAutoMapper:
    """Samples 3 records from any GET JSON endpoint and maps them to AIRA's 5-field contract."""

    FIELD_CANDIDATES = {
        "timestamp": ["timestamp", "ts", "time", "created_at", "datetime", "date", "@timestamp"],
        "entity": ["service", "entity", "svc", "app", "application", "component", "host", "pod"],
        "signal_type": ["signal", "signal_type", "metric_name", "metric", "event_type", "type", "name"],
        "payload": ["message", "payload", "msg", "error", "detail", "summary", "log", "description"],
        "severity": ["severity", "level", "lvl", "status", "priority"],
        "value": ["value", "val", "metric_value", "observed_value", "latency", "rate", "count"],
    }

    @classmethod
    def infer_mapping(cls, sample_records: List[Dict[str, Any]]) -> Dict[str, Optional[str]]:
        if not sample_records:
            return {k: None for k in cls.FIELD_CANDIDATES}

        all_keys: List[str] = []
        for rec in sample_records[:5]:
            if isinstance(rec, dict):
                for k in rec.keys():
                    if k not in all_keys:
                        all_keys.append(k)

        lower_map = {k.lower(): k for k in all_keys}
        inferred: Dict[str, Optional[str]] = {}
        for canonical, candidates in cls.FIELD_CANDIDATES.items():
            matched = None
            for cand in candidates:
                if cand in lower_map:
                    matched = lower_map[cand]
                    break
            inferred[canonical] = matched
        return inferred

    @classmethod
    def normalize_records(
        cls,
        raw_items: List[Dict[str, Any]],
        mapping: Dict[str, Optional[str]],
        source_name: str,
        default_kind: str = "log",
    ) -> List[EvidenceRecord]:
        records: List[EvidenceRecord] = []
        for idx, item in enumerate(raw_items, start=1):
            if not isinstance(item, dict):
                continue
            ts_key = mapping.get("timestamp")
            ent_key = mapping.get("entity")
            msg_key = mapping.get("payload")
            sev_key = mapping.get("severity")
            sig_key = mapping.get("signal_type")
            val_key = mapping.get("value")

            raw_sev = str(item.get(sev_key, "INFO") if sev_key else "INFO").upper()
            if raw_sev not in {"INFO", "WARN", "ERROR", "CRITICAL"}:
                if "ERR" in raw_sev or "FAIL" in raw_sev:
                    raw_sev = "ERROR"
                elif "WARN" in raw_sev:
                    raw_sev = "WARN"
                elif "CRIT" in raw_sev or "FATAL" in raw_sev:
                    raw_sev = "CRITICAL"
                else:
                    raw_sev = "INFO"

            raw_val = item.get(val_key) if val_key else None
            num_val: Optional[float] = None
            if raw_val is not None:
                try:
                    num_val = float(raw_val)
                except (TypeError, ValueError):
                    num_val = None

            kind = default_kind
            if num_val is not None and not msg_key:
                kind = "metric"

            prefix = {"metric": "MET", "log": "LOG", "event": "EVT"}.get(kind, "GEN")
            svc = str(item.get(ent_key) if ent_key and item.get(ent_key) else "external-service")
            records.append(
                EvidenceRecord(
                    evidence_id=str(item.get("id") or f"EV-{prefix}-EXT{idx:03d}"),
                    kind=kind,  # type: ignore[arg-type]
                    source=source_name,
                    timestamp=str(item.get(ts_key) if ts_key and item.get(ts_key) else utc_now_iso()),
                    service=svc,
                    entity=svc,
                    signal=str(item.get(sig_key) if sig_key and item.get(sig_key) else "external_signal"),
                    value=num_val,
                    severity=raw_sev,  # type: ignore[arg-type]
                    message=str(item.get(msg_key) if msg_key and item.get(msg_key) else json.dumps(item)[:220]),
                    query_ref=f"auto-map:{source_name}",
                )
            )
        return records

    @classmethod
    def probe_rest_endpoint(
        cls,
        url: str,
        policy: SecurityPolicyEngine,
        bearer_token: Optional[str] = None,
        scope: str = "read:telemetry",
        timeout_sec: float = 5.0,
    ) -> Dict[str, Any]:
        """Executes Slide 5's full 3-step onboarding: Sample -> Auto-Map -> Write-Refusal Proof."""
        policy.validate_credential(bearer_token, scope=scope)
        policy.validate_tool_call("test_read_only_connection", http_method="GET", target=url)
        t0 = time.perf_counter()
        headers = {"Accept": "application/json", "User-Agent": "AIRA-ReadOnly-Probe/2.0"}
        if bearer_token:
            headers["Authorization"] = f"Bearer {bearer_token}"
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
                body = json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            dur = (time.perf_counter() - t0) * 1000
            policy.record_audit("probe_endpoint", "test_read_only_connection", "PARTIAL_FAILURE", str(exc), "GET", url, dur)
            raise ConnectorError(f"Failed read-only GET probe on {url}: {exc}") from exc

        if isinstance(body, dict):
            items = None
            for k in ("items", "data", "results", "logs", "metrics", "events", "alerts"):
                if isinstance(body.get(k), list):
                    items = body[k]
                    break
            if items is None:
                items = [body]
        elif isinstance(body, list):
            items = body
        else:
            items = [{"value": body}]

        sample = items[:3]
        mapping = cls.infer_mapping(sample)
        write_proof = policy.run_write_refusal_proof(url)
        dur = (time.perf_counter() - t0) * 1000
        policy.record_audit(
            "probe_endpoint",
            "test_read_only_connection",
            "ALLOWED",
            f"Read-Only GET verified + write probe refused; mapped {sum(1 for v in mapping.values() if v)} fields.",
            "GET",
            url,
            dur,
            len(sample),
        )
        return {
            "status": "READ_ONLY_VERIFIED",
            "http_method": "GET",
            "sample_count": len(sample),
            "inferred_mapping": mapping,
            "sample_preview": sample,
            "write_probe_refused": write_proof["write_probe_refused"],
            "write_refusal_reason": write_proof["refusal_reason"],
            "write_methods_registered": 0,
        }


class LiveHTTPConnector(BaseReadOnlyConnector):
    """Connects over live HTTP GET to AIRA's Live Telemetry Platform (FastAPI)."""

    def __init__(self, base_url: str = "http://127.0.0.1:8001", timeout_sec: float = 5.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout_sec = timeout_sec
        self.connector_name = f"live-http({self.base_url})"

    def _get_json(self, path: str, tool_name: str, policy: SecurityPolicyEngine, window: Optional[TimeWindow] = None) -> Dict[str, Any]:
        url = f"{self.base_url}{path}"
        policy.validate_tool_call(
            tool_name=tool_name,
            http_method="GET",
            target=path,
            window_start=window.start if window else None,
            window_end=window.end if window else None,
        )
        t0 = time.perf_counter()
        req = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            dur = (time.perf_counter() - t0) * 1000
            msg = f"HTTP {exc.code} from {path}: {exc.reason}"
            policy.record_audit("read_query", tool_name, "PARTIAL_FAILURE", msg, "GET", path, dur, 0)
            raise ConnectorError(msg) from exc
        except Exception as exc:
            dur = (time.perf_counter() - t0) * 1000
            msg = f"Connection failed for {url}: {exc}"
            policy.record_audit("read_query", tool_name, "PARTIAL_FAILURE", msg, "GET", path, dur, 0)
            raise ConnectorError(msg) from exc

        dur = (time.perf_counter() - t0) * 1000
        count = len(data.get("items", data.get("alerts", []))) if isinstance(data, dict) else 1
        policy.record_audit("read_query", tool_name, "ALLOWED", "Strict GET read succeeded.", "GET", path, dur, count)
        return data

    def test_read_only_handshake(self, policy: SecurityPolicyEngine) -> Dict[str, Any]:
        health = self._get_json("/api/v1/health", "test_read_only_connection", policy)
        write_proof = policy.run_write_refusal_proof(self.base_url)
        return {
            "status": "READ_ONLY_VERIFIED",
            "connector": self.connector_name,
            "active_scenario": health.get("active_scenario"),
            "write_probe_refused": write_proof["write_probe_refused"],
            "write_methods_registered": 0,
        }

    def fetch_active_alert(self, policy: SecurityPolicyEngine) -> Tuple[IncidentTrigger, TimeWindow, Optional[str]]:
        data = self._get_json("/api/v1/alerts/active", "fetch_active_alerts", policy)
        alerts = data.get("alerts", [])
        if not alerts:
            raise ConnectorError("No active alerts returned by live platform.")
        trigger = IncidentTrigger(**alerts[0])
        t0 = datetime.fromisoformat(trigger.timestamp.replace("Z", "+00:00"))
        win = TimeWindow(
            start=(t0 - timedelta(minutes=25)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            end=(t0 + timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        )
        return trigger, win, data.get("scenario_id")

    def _to_records(self, raw_items: List[Dict[str, Any]], kind: str, source: str, query_ref: str) -> List[EvidenceRecord]:
        return [
            EvidenceRecord(
                evidence_id=item["id"],
                kind=kind,  # type: ignore[arg-type]
                source=source,
                timestamp=item["timestamp"],
                service=item["service"],
                entity=item["service"],
                signal=item["signal"],
                value=item.get("value"),
                baseline=item.get("baseline"),
                unit=item.get("unit"),
                severity=item.get("severity", "INFO"),
                message=item.get("message", ""),
                query_ref=query_ref,
            )
            for item in raw_items
        ]

    def fetch_metrics(self, policy: SecurityPolicyEngine, window: TimeWindow, service: Optional[str] = None) -> List[EvidenceRecord]:
        q = f"?service={urllib.parse.quote(service)}" if service else ""
        data = self._get_json(f"/api/v1/metrics{q}", "fetch_metrics", policy, window)
        return self._to_records(data.get("items", []), "metric", data.get("source", "live-metrics"), f"GET /api/v1/metrics{q}")

    def fetch_logs(self, policy: SecurityPolicyEngine, window: TimeWindow, service: Optional[str] = None) -> List[EvidenceRecord]:
        q = f"?service={urllib.parse.quote(service)}" if service else ""
        data = self._get_json(f"/api/v1/logs{q}", "fetch_logs", policy, window)
        return self._to_records(data.get("items", []), "log", data.get("source", "live-logs"), f"GET /api/v1/logs{q}")

    def fetch_events(self, policy: SecurityPolicyEngine, window: TimeWindow, service: Optional[str] = None) -> List[EvidenceRecord]:
        q = f"?service={urllib.parse.quote(service)}" if service else ""
        data = self._get_json(f"/api/v1/events{q}", "fetch_events", policy, window)
        return self._to_records(data.get("items", []), "event", data.get("source", "live-events"), f"GET /api/v1/events{q}")

    def fetch_topology(self, policy: SecurityPolicyEngine) -> Dict[str, Any]:
        return self._get_json("/api/v1/topology", "fetch_topology", policy)


class InMemoryScenarioConnector(BaseReadOnlyConnector):
    """100% Offline deterministic replay connector using identical contracts & security checks."""

    def __init__(self, scenario_id: str = "checkout_payment_failure") -> None:
        from sim.scenarios import get_scenario, load_topology
        self.scenario = get_scenario(scenario_id)
        self.topology = load_topology()
        self.connector_name = f"offline-replay({scenario_id})"

    def test_read_only_handshake(self, policy: SecurityPolicyEngine) -> Dict[str, Any]:
        policy.validate_tool_call("test_read_only_connection", http_method="GET", target=self.connector_name)
        write_proof = policy.run_write_refusal_proof(self.connector_name)
        policy.record_audit("handshake", "test_read_only_connection", "ALLOWED", "Offline replay read-only verified.", "GET", self.connector_name, 0.2, 1)
        return {
            "status": "READ_ONLY_VERIFIED",
            "connector": self.connector_name,
            "write_probe_refused": write_proof["write_probe_refused"],
            "write_methods_registered": 0,
        }

    def fetch_active_alert(self, policy: SecurityPolicyEngine) -> Tuple[IncidentTrigger, TimeWindow, Optional[str]]:
        policy.validate_tool_call("fetch_active_alerts", http_method="GET", target="offline://alerts")
        policy.record_audit("read_query", "fetch_active_alerts", "ALLOWED", "Loaded active alert from offline scenario.", "GET", "offline://alerts", 0.2, 1)
        return IncidentTrigger(**self.scenario["trigger"]), TimeWindow(**self.scenario["time_window"]), self.scenario["scenario_id"]

    def _convert(self, items: List[Dict[str, Any]], kind: str, source: str, service: Optional[str]) -> List[EvidenceRecord]:
        filtered = [i for i in items if not service or i["service"] == service]
        return [
            EvidenceRecord(
                evidence_id=i["id"],
                kind=kind,  # type: ignore[arg-type]
                source=source,
                timestamp=i["timestamp"],
                service=i["service"],
                entity=i["service"],
                signal=i["signal"],
                value=i.get("value"),
                baseline=i.get("baseline"),
                unit=i.get("unit"),
                severity=i.get("severity", "INFO"),
                message=i.get("message", ""),
                query_ref=f"offline://{kind}",
            )
            for i in filtered
        ]

    def fetch_metrics(self, policy: SecurityPolicyEngine, window: TimeWindow, service: Optional[str] = None) -> List[EvidenceRecord]:
        policy.validate_tool_call("fetch_metrics", http_method="GET", target="offline://metrics", window_start=window.start, window_end=window.end)
        recs = self._convert(self.scenario["metrics"], "metric", "prometheus-offline", service)
        policy.record_audit("read_query", "fetch_metrics", "ALLOWED", "Read metrics offline.", "GET", "offline://metrics", 0.4, len(recs))
        return recs

    def fetch_logs(self, policy: SecurityPolicyEngine, window: TimeWindow, service: Optional[str] = None) -> List[EvidenceRecord]:
        policy.validate_tool_call("fetch_logs", http_method="GET", target="offline://logs", window_start=window.start, window_end=window.end)
        if self.scenario.get("logs_unavailable"):
            msg = "HTTP 503 Service Unavailable: Log backend offline during investigation."
            policy.record_audit("read_query", "fetch_logs", "PARTIAL_FAILURE", msg, "GET", "offline://logs", 0.9, 0)
            raise ConnectorError(msg)
        recs = self._convert(self.scenario["logs"], "log", "loki-offline", service)
        policy.record_audit("read_query", "fetch_logs", "ALLOWED", "Read logs offline.", "GET", "offline://logs", 0.4, len(recs))
        return recs

    def fetch_events(self, policy: SecurityPolicyEngine, window: TimeWindow, service: Optional[str] = None) -> List[EvidenceRecord]:
        policy.validate_tool_call("fetch_events", http_method="GET", target="offline://events", window_start=window.start, window_end=window.end)
        recs = self._convert(self.scenario["events"], "event", "events-offline", service)
        policy.record_audit("read_query", "fetch_events", "ALLOWED", "Read events offline.", "GET", "offline://events", 0.3, len(recs))
        return recs

    def fetch_topology(self, policy: SecurityPolicyEngine) -> Dict[str, Any]:
        policy.validate_tool_call("fetch_topology", http_method="GET", target="offline://topology")
        policy.record_audit("read_query", "fetch_topology", "ALLOWED", "Read service dependency graph.", "GET", "offline://topology", 0.2, len(self.topology.get("services", {})))
        return self.topology


class DropInFileConnector(BaseReadOnlyConnector):
    """Drag-and-drop CSV / JSONL connector using SmartRESTAutoMapper (100% offline)."""

    def __init__(self, file_text: str, filename: str = "uploaded_logs.jsonl") -> None:
        self.filename = filename
        self.connector_name = f"uploaded-file({filename})"
        raw_items: List[Dict[str, Any]] = []
        if filename.lower().endswith(".csv"):
            reader = csv.DictReader(io.StringIO(file_text))
            raw_items = [dict(row) for row in reader]
        else:
            for line in file_text.splitlines():
                line = line.strip()
                if line:
                    raw_items.append(json.loads(line))
        self.mapping = SmartRESTAutoMapper.infer_mapping(raw_items)
        self.records = SmartRESTAutoMapper.normalize_records(raw_items, self.mapping, self.connector_name, default_kind="log")
        from sim.scenarios import load_topology
        self.topology = load_topology()

    def test_read_only_handshake(self, policy: SecurityPolicyEngine) -> Dict[str, Any]:
        policy.validate_tool_call("test_read_only_connection", http_method="GET", target=self.connector_name)
        write_proof = policy.run_write_refusal_proof(self.connector_name)
        policy.record_audit("handshake", "test_read_only_connection", "ALLOWED", f"Mapped {len(self.records)} records from {self.filename}.", "GET", self.connector_name, 0.4, len(self.records))
        return {
            "status": "READ_ONLY_VERIFIED",
            "connector": self.connector_name,
            "inferred_mapping": self.mapping,
            "records": len(self.records),
            "write_probe_refused": write_proof["write_probe_refused"],
        }

    def fetch_active_alert(self, policy: SecurityPolicyEngine) -> Tuple[IncidentTrigger, TimeWindow, Optional[str]]:
        policy.validate_tool_call("fetch_active_alerts", http_method="GET", target=self.connector_name)
        err_recs = [r for r in self.records if r.severity in {"ERROR", "CRITICAL"}] or self.records
        first = err_recs[-1] if err_recs else None
        ts = first.timestamp if first else utc_now_iso()
        svc = first.service if first else "uploaded-service"
        trigger = IncidentTrigger(
            source=self.connector_name,
            name="UploadedTelemetryAnomaly",
            service=svc,
            metric_name="error_events",
            observed_value=float(len(err_recs)),
            threshold=1.0,
            timestamp=ts,
            description=first.message if first else "Anomaly detected in uploaded file.",
        )
        t0 = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        win = TimeWindow(
            start=(t0 - timedelta(minutes=20)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            end=(t0 + timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        )
        policy.record_audit("read_query", "fetch_active_alerts", "ALLOWED", "Derived incident trigger from uploaded file.", "GET", self.connector_name, 0.3, 1)
        return trigger, win, "custom_upload"

    def fetch_metrics(self, policy: SecurityPolicyEngine, window: TimeWindow, service: Optional[str] = None) -> List[EvidenceRecord]:
        policy.validate_tool_call("fetch_metrics", http_method="GET", target=self.connector_name, window_start=window.start, window_end=window.end)
        recs = [r for r in self.records if r.kind == "metric" and (not service or r.service == service)]
        policy.record_audit("read_query", "fetch_metrics", "ALLOWED", "Read metrics from uploaded file.", "GET", self.connector_name, 0.2, len(recs))
        return recs

    def fetch_logs(self, policy: SecurityPolicyEngine, window: TimeWindow, service: Optional[str] = None) -> List[EvidenceRecord]:
        policy.validate_tool_call("fetch_logs", http_method="GET", target=self.connector_name, window_start=window.start, window_end=window.end)
        recs = [r for r in self.records if r.kind == "log" and (not service or r.service == service)]
        policy.record_audit("read_query", "fetch_logs", "ALLOWED", "Read logs from uploaded file.", "GET", self.connector_name, 0.2, len(recs))
        return recs

    def fetch_events(self, policy: SecurityPolicyEngine, window: TimeWindow, service: Optional[str] = None) -> List[EvidenceRecord]:
        policy.validate_tool_call("fetch_events", http_method="GET", target=self.connector_name, window_start=window.start, window_end=window.end)
        recs = [r for r in self.records if ("config" in r.message.lower() or "deploy" in r.message.lower()) and (not service or r.service == service)]
        policy.record_audit("read_query", "fetch_events", "ALLOWED", "Extracted change events from uploaded file.", "GET", self.connector_name, 0.2, len(recs))
        return recs

    def fetch_topology(self, policy: SecurityPolicyEngine) -> Dict[str, Any]:
        policy.validate_tool_call("fetch_topology", http_method="GET", target="offline://topology")
        policy.record_audit("read_query", "fetch_topology", "ALLOWED", "Loaded default service topology.", "GET", "offline://topology", 0.2, len(self.topology.get("services", {})))
        return self.topology
