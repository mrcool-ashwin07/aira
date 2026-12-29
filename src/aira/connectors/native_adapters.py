"""Native Read-Only Adapters for Prometheus (PromQL), Loki (LogQL), and OTLP Traces.

Normalizes native enterprise telemetry payloads directly into AIRA's canonical
`EvidenceRecord` schema without any vendor lock-in.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List

from aira.schemas import EvidenceRecord


def _epoch_to_iso(ts: float | int | str) -> str:
    try:
        val = float(ts)
        if val > 1e15:  # nanoseconds (Loki)
            val = val / 1e9
        elif val > 1e12:  # milliseconds
            val = val / 1e3
        return datetime.fromtimestamp(val, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return str(ts)


class PrometheusAdapter:
    """Normalizes Prometheus HTTP API `/api/v1/query_range` vector/matrix JSON responses."""

    @staticmethod
    def normalize_query_response(payload: Dict[str, Any], baseline: float | None = None) -> List[EvidenceRecord]:
        results = payload.get("data", {}).get("result", [])
        records: List[EvidenceRecord] = []
        idx = 0
        for series in results:
            metric_meta = series.get("metric", {})
            svc = metric_meta.get("service") or metric_meta.get("job") or "prometheus-service"
            sig = metric_meta.get("__name__", "prom_metric")
            values = series.get("values") or ([series["value"]] if "value" in series else [])
            for ts_raw, val_raw in values[-5:]:
                idx += 1
                try:
                    num = float(val_raw)
                except Exception:
                    continue
                sev = "INFO"
                if baseline and baseline > 0:
                    ratio = num / baseline
                    sev = "CRITICAL" if ratio >= 3.0 else ("ERROR" if ratio >= 2.0 else ("WARN" if ratio >= 1.5 else "INFO"))
                records.append(
                    EvidenceRecord(
                        evidence_id=f"EV-PROM-{idx:04d}",
                        kind="metric",
                        source="prometheus-promql",
                        timestamp=_epoch_to_iso(ts_raw),
                        service=svc,
                        entity=svc,
                        signal=sig,
                        value=round(num, 4),
                        baseline=baseline,
                        severity=sev,  # type: ignore[arg-type]
                        message=f"PromQL {sig} on {svc} measured {num:.4f}" + (f" (baseline {baseline})" if baseline else ""),
                        query_ref=f"GET /api/v1/query_range?query={sig}",
                    )
                )
        return records


class LokiAdapter:
    """Normalizes Grafana Loki `/loki/api/v1/query_range` stream JSON responses."""

    @staticmethod
    def normalize_streams_response(payload: Dict[str, Any]) -> List[EvidenceRecord]:
        streams = payload.get("data", {}).get("result", [])
        records: List[EvidenceRecord] = []
        idx = 0
        for stream in streams:
            labels = stream.get("stream", {})
            svc = labels.get("service") or labels.get("app") or "loki-service"
            for ts_ns, line in stream.get("values", []):
                idx += 1
                line_str = str(line)
                up = line_str.upper()
                sev = "CRITICAL" if ("FATAL" in up or "OOM" in up or "503" in up) else (
                    "ERROR" if ("ERROR" in up or "FAIL" in up or "401" in up or "500" in up) else (
                        "WARN" if "WARN" in up else "INFO"
                    )
                )
                records.append(
                    EvidenceRecord(
                        evidence_id=f"EV-LOKI-{idx:04d}",
                        kind="log",
                        source="loki-logql",
                        timestamp=_epoch_to_iso(ts_ns),
                        service=svc,
                        entity=svc,
                        signal="log_stream",
                        severity=sev,  # type: ignore[arg-type]
                        message=line_str,
                        query_ref=f'GET /loki/api/v1/query_range?query={{service="{svc}"}}',
                    )
                )
        return records


class OTLPTraceAdapter:
    """Normalizes OpenTelemetry OTLP trace spans & identifies critical-path bottlenecks."""

    @staticmethod
    def normalize_spans(spans: List[Dict[str, Any]]) -> Dict[str, Any]:
        records: List[EvidenceRecord] = []
        bottleneck = None
        max_dur = -1.0
        for idx, sp in enumerate(spans, start=1):
            svc = sp.get("service_name") or sp.get("service") or "unknown-span"
            op = sp.get("operation_name") or sp.get("name") or "span"
            dur_ms = float(sp.get("duration_ms", 0.0))
            status = str(sp.get("status", "OK")).upper()
            is_err = status in {"ERROR", "TIMEOUT", "UNAVAILABLE"}
            if dur_ms > max_dur or (is_err and bottleneck is None):
                max_dur = dur_ms
                bottleneck = sp
            records.append(
                EvidenceRecord(
                    evidence_id=f"EV-TRC-{idx:04d}",
                    kind="dependency",
                    source="otlp-traces",
                    timestamp=sp.get("timestamp", "2026-12-23T14:05:00Z"),
                    service=svc,
                    entity=svc,
                    signal=op,
                    value=round(dur_ms, 2),
                    unit="ms",
                    severity="ERROR" if is_err else "INFO",
                    message=f"OTLP span {svc}::{op} status={status} duration={dur_ms:.1f}ms",
                    trace_id=sp.get("trace_id"),
                    query_ref="GET /api/traces",
                )
            )
        return {
            "records": records,
            "critical_path_service": bottleneck.get("service_name") if bottleneck else None,
            "critical_path_duration_ms": round(max_dur, 2) if max_dur >= 0 else 0.0,
        }
