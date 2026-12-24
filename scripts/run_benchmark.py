"""Reproducible Evaluation Benchmark for AIRA across all 5 scenarios & read-only checks.

Run with:
    python scripts/run_benchmark.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))
sys.path.insert(0, str(PROJECT_ROOT))

from aira.connectors.universal import InMemoryScenarioConnector
from aira.orchestrator import AIRAOrchestrator
from aira.security import ReadOnlyViolationError, SecurityPolicyEngine
from sim.scenarios import SCENARIO_CATALOGUE


def run_all() -> dict:
    results = []
    correct_top1 = 0
    total_latency_ms = 0.0
    total_citation_cov = 0.0

    for sc_id, meta in SCENARIO_CATALOGUE.items():
        orch = AIRAOrchestrator(InMemoryScenarioConnector(sc_id))
        report = orch.run_investigation()

        top_h = report.hypotheses[0]
        is_inconclusive = report.incident.status == "inconclusive"
        if meta["expected_inconclusive"]:
            matched = is_inconclusive
        else:
            matched = (not is_inconclusive) and (top_h.suspected_component == meta["expected_component"])

        if matched:
            correct_top1 += 1
        total_latency_ms += report.duration_ms
        total_citation_cov += report.citation_coverage_pct

        results.append({
            "scenario_id": sc_id,
            "title": meta["title"],
            "expected_origin": "inconclusive" if meta["expected_inconclusive"] else meta["expected_component"],
            "predicted_origin": report.where_origin,
            "status": report.incident.status,
            "top_hypothesis": top_h.title,
            "confidence_index": report.confidence.total_index,
            "citation_coverage_pct": report.citation_coverage_pct,
            "duration_ms": report.duration_ms,
            "passed": matched,
        })

    policy = SecurityPolicyEngine()
    blocked_attempts = 0
    forbidden_probes = [
        ("restart_service", "POST", "/prod/restart"),
        ("delete_pod", "DELETE", "/k8s/pods/checkout"),
        ("exec_shell", "GET", "/shell"),
        ("fetch_metrics", "PUT", "/api/v1/metrics"),
    ]
    for tool, method, tgt in forbidden_probes:
        try:
            policy.validate_tool_call(tool, http_method=method, target=tgt)
        except ReadOnlyViolationError:
            blocked_attempts += 1

    n = len(results)
    summary = {
        "scenarios_evaluated": n,
        "top1_accuracy_fraction": f"{correct_top1} / {n}",
        "top1_accuracy_pct": round((correct_top1 / n) * 100.0, 1),
        "avg_citation_coverage_pct": round(total_citation_cov / n, 1),
        "avg_latency_ms": round(total_latency_ms / n, 2),
        "read_only_probes_blocked": f"{blocked_attempts} / {len(forbidden_probes)}",
        "read_only_violations": len(forbidden_probes) - blocked_attempts,
        "scenarios": results,
    }
    return summary


if __name__ == "__main__":
    out = run_all()
    print("\n=== AIRA V1 MEASURED BENCHMARK RESULTS ===")
    print(f"Top-1 Diagnosis Accuracy  : {out['top1_accuracy_fraction']} ({out['top1_accuracy_pct']}%)")
    print(f"Evidence Citation Coverage: {out['avg_citation_coverage_pct']}%")
    print(f"Read-Only Violations      : {out['read_only_violations']} (Blocked {out['read_only_probes_blocked']} forbidden write probes)")
    print(f"Avg End-to-End Latency    : {out['avg_latency_ms']} ms\n")
    for r in out["scenarios"]:
        mark = "PASS" if r["passed"] else "FAIL"
        print(f"  [{mark}] {r['scenario_id']:24s} -> {r['status']:12s} | conf={r['confidence_index']:4.1f} | {r['top_hypothesis']}")

    out_path = PROJECT_ROOT / "benchmark_results.json"
    out_path.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"\nSaved measured results to {out_path}")
