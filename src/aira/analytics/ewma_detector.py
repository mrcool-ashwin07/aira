"""EWMA + MAD Z-Score Change-Point Anomaly Detector (100% Pure Python / Offline).

Detects sudden spikes and slow drifts on live metric series without hard-coded thresholds.
"""

from __future__ import annotations

import math
from typing import Any, Dict, List


def detect_ewma_anomaly(
    values: List[float],
    alpha: float = 0.28,
    z_threshold: float = 3.0,
) -> Dict[str, Any]:
    if len(values) < 4:
        return {"anomaly_detected": False, "z_score": 0.0, "ewma_baseline": values[-1] if values else 0.0, "latest": values[-1] if values else 0.0}

    baseline_window = values[:-1]
    latest = float(values[-1])

    ewma = float(baseline_window[0])
    for v in baseline_window[1:]:
        ewma = alpha * float(v) + (1.0 - alpha) * ewma

    sorted_vals = sorted(baseline_window)
    med = sorted_vals[len(sorted_vals) // 2]
    abs_devs = sorted(abs(v - med) for v in baseline_window)
    mad = abs_devs[len(abs_devs) // 2]
    # Robust sigma estimate (falls back to small std floor if series is flat)
    mean = sum(baseline_window) / len(baseline_window)
    std = math.sqrt(sum((v - mean) ** 2 for v in baseline_window) / max(1, len(baseline_window)))
    sigma = max(1.4826 * mad, std, abs(ewma) * 0.05, 1e-4)

    z_score = round((latest - ewma) / sigma, 2)
    return {
        "anomaly_detected": abs(z_score) >= z_threshold,
        "z_score": z_score,
        "ewma_baseline": round(ewma, 4),
        "latest": round(latest, 4),
        "sigma": round(sigma, 4),
        "direction": "spike_up" if z_score >= z_threshold else ("drop_down" if z_score <= -z_threshold else "normal"),
    }
