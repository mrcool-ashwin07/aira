"""Offline Inference Wrapper for AIRA-NaiveBayes-RCA-v3 (Zero External Dependencies)."""

from __future__ import annotations

import json
import math
import re
from pathlib import Path
from typing import Any, Dict, List

DEFAULT_MODEL_PATH = Path(__file__).resolve().parent.parent.parent.parent / "data" / "aira_model_v3.json"


class AIRARootCauseClassifier:
    def __init__(self, model_path: Path | str | None = None) -> None:
        self.model_path = Path(model_path) if model_path else DEFAULT_MODEL_PATH
        self.artifact = json.loads(self.model_path.read_text(encoding="utf-8"))

    def predict(self, text: str) -> Dict[str, Any]:
        toks = [t for t in re.findall(r"[a-z0-9_]+", text.lower()) if len(t) >= 2]
        classes: List[str] = self.artifact["classes"]
        total_docs = sum(self.artifact["class_doc_counts"].values())
        V = self.artifact["vocab_size"]
        log_scores: Dict[str, float] = {}
        for cls in classes:
            score = math.log((self.artifact["class_doc_counts"][cls] + 1.0) / (total_docs + len(classes)))
            denom = self.artifact["class_token_totals"][cls] + V
            tc = self.artifact["token_counts"].get(cls, {})
            for tok in toks:
                score += math.log((tc.get(tok, 0) + 1.0) / denom)
            log_scores[cls] = score
        max_s = max(log_scores.values())
        exps = {k: math.exp(v - max_s) for k, v in log_scores.items()}
        z = sum(exps.values())
        probs = {k: round(v / z, 4) for k, v in exps.items()}
        ranked = sorted(probs.items(), key=lambda kv: kv[1], reverse=True)
        return {
            "predicted_category": ranked[0][0],
            "confidence_pct": round(ranked[0][1] * 100.0, 1),
            "top_3": [{"category": k, "probability_pct": round(v * 100.0, 1)} for k, v in ranked[:3]],
            "model_name": self.artifact["model_name"],
            "cv_accuracy_pct": self.artifact["cv_accuracy_pct"],
            "brier_score": self.artifact["brier_score"],
        }
