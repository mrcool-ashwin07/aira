"""Brier Score & Confidence Calibration Evaluator for AIRA V3.

Measures how honestly AIRA's Evidence-Support Index matches real binary outcomes:
  Brier = (1/N) * sum((p_i - y_i)^2)   (0.0 = perfect calibration, 0.25 = random guessing)
"""

from __future__ import annotations

from typing import Any, Dict, List


def compute_brier_calibration(predictions: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Computes Brier score, calibration error, and 4-band reliability table."""
    if not predictions:
        return {"brier_score": 0.0, "samples": 0, "bins": []}

    sq_errors = []
    bins_def = [
        ("0–39 (Inconclusive)", 0.0, 0.40),
        ("40–69 (Possible)", 0.40, 0.70),
        ("70–84 (Likely)", 0.70, 0.85),
        ("85–100 (Strong)", 0.85, 1.01),
    ]
    bin_buckets: Dict[str, List[Dict[str, float]]] = {name: [] for name, _, _ in bins_def}

    for item in predictions:
        p = max(0.0, min(1.0, float(item["confidence_index"]) / 100.0))
        y = 1.0 if item["correct"] else 0.0
        sq_errors.append((p - y) ** 2)
        for name, lo, hi in bins_def:
            if lo <= p < hi:
                bin_buckets[name].append({"p": p, "y": y})
                break

    bins_out = []
    for name, _, _ in bins_def:
        rows = bin_buckets[name]
        if rows:
            avg_p = sum(r["p"] for r in rows) / len(rows)
            avg_y = sum(r["y"] for r in rows) / len(rows)
            bins_out.append({
                "band": name,
                "count": len(rows),
                "mean_predicted_pct": round(avg_p * 100.0, 1),
                "actual_accuracy_pct": round(avg_y * 100.0, 1),
                "gap_pct": round(abs(avg_p - avg_y) * 100.0, 1),
            })

    brier = round(sum(sq_errors) / len(sq_errors), 4)
    return {
        "brier_score": brier,
        "calibration_grade": "EXCELLENT" if brier < 0.05 else ("GOOD" if brier < 0.12 else "NEEDS_TUNING"),
        "samples": len(predictions),
        "bins": bins_out,
    }
