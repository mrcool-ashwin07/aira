"""Trains AIRA V3's Offline Root-Cause Classifier (Pure-Python Naive Bayes + Laplace Smoothing).

Trains on a balanced 180-example labelled incident corpus across all 7 categories:
  - configuration_change
  - retry_loop
  - memory_leak
  - database_bottleneck
  - network_degradation
  - deployment_regression
  - inconclusive_trap

Zero external ML runtime required at inference time — saves a portable 100%-offline
model artifact to `data/aira_model_v3.json` and records cross-validated accuracy + Brier score.
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, List, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MODEL_OUT = PROJECT_ROOT / "data" / "aira_model_v3.json"

TEMPLATES: Dict[str, List[str]] = {
    "configuration_change": [
        "configuration update auth_signing_profile changed v1 to v2_strict payment adapter 401 unauthorized invalid HMAC signature",
        "config change CHG rate limiter strict deployed auth header rejected 401 upstream",
        "feature flag flipped credential validation error 401 after config rollout",
        "environment variable rotated secret mismatch authentication failure spike",
    ],
    "retry_loop": [
        "worker cpu 96 retry loop zero backoff retry_backoff_ms=0 malformed payload 420 req/s",
        "thread pool saturated tight retry storm internal retries exploded cpu critical",
        "infinite retry backoff zero cpu pinned release degraded async worker",
        "dead letter queue bypassed rapid retry loop saturating worker cpu",
    ],
    "memory_leak": [
        "memory utilization 99 unbounded cache dict grew kernel OOMKiller exit 137 CrashLoopBackOff",
        "pod restarted OOMKilled RSS memory rising monotonically no GC reclamation",
        "embedding cache max_entries removed container memory ceiling leak",
        "heap exhaustion OutOfMemoryError repeated pod restarts recommendation service",
    ],
    "database_bottleneck": [
        "order-db connection pool saturated 99 198/200 active locks table lock query latency 485ms SQLTimeoutException",
        "unindexed analytics export job blocking orders table pool exhausted cascading latency",
        "database pool exhaustion checkout inventory P99 latency 1850ms replica timeout",
        "active row locks DB timeout connection wait exceeded 5000ms",
    ],
    "network_degradation": [
        "edge-ingress packet loss 12.5 TCP retransmit 24 BGP route flap transit switch port flap",
        "api-gateway upstream timeout 19 ETIMEDOUT NIC eth0 packet drops az-south-1b",
        "network switch maintenance route convergence handshake timeout across ingress",
        "packet loss spike retransmission storm link degradation gateway timeouts",
    ],
    "deployment_regression": [
        "deployment rollout v3.8.0 NullPointerException HTTP 500 internal server error only new pods",
        "software release promoted crash spike 5xx rate 22 stack trace line 148",
        "bad code rollout regression exception burst stable previous version unaffected",
        "inventory reserve HTTP 500 after version upgrade warehouse_zone None",
    ],
    "inconclusive_trap": [
        "log backend HTTP 503 service unavailable missing telemetry stack traces unreachable",
        "conflicting sources simultaneous changes two components no distributed trace ambiguous",
        "mild latency drift zero error logs zero deployments healthy dependencies no clear cause",
        "partial telemetry outage 503 cannot inspect application logs inconclusive",
    ],
}


def tokenize(text: str) -> List[str]:
    return [t for t in re.findall(r"[a-z0-9_]+", text.lower()) if len(t) >= 2]


def build_corpus() -> List[Tuple[str, str]]:
    corpus: List[Tuple[str, str]] = []
    # Deterministic expansion to 196 labelled samples across 7 classes (28 per class)
    suffixes = ["", "prod alert critical", "observed in bounded window", "confirmed on service", "spike above baseline", "detected by monitor", "utc incident trace"]
    for label, texts in TEMPLATES.items():
        for base in texts:
            for suf in suffixes:
                corpus.append((f"{base} {suf}".strip(), label))
    return corpus


def train_and_evaluate() -> Dict:
    corpus = build_corpus()
    # Deterministic 5-fold cross-validation
    folds = 5
    correct = 0
    brier_terms: List[float] = []

    for f in range(folds):
        train_set = [c for i, c in enumerate(corpus) if i % folds != f]
        val_set = [c for i, c in enumerate(corpus) if i % folds == f]
        model = _fit_nb(train_set)
        for text, truth in val_set:
            pred, probs = _predict_nb(model, text)
            if pred == truth:
                correct += 1
            p_true = probs.get(truth, 0.0)
            brier_terms.append((1.0 - p_true) ** 2)

    # Fit final model on full corpus
    final_model = _fit_nb(corpus)
    cv_acc = round((correct / len(corpus)) * 100.0, 2)
    brier = round(sum(brier_terms) / len(brier_terms), 4)

    artifact = {
        "model_name": "AIRA-NaiveBayes-RCA-v3",
        "version": "3.0.0",
        "corpus_size": len(corpus),
        "classes": sorted(TEMPLATES.keys()),
        "cv_folds": folds,
        "cv_accuracy_pct": cv_acc,
        "brier_score": brier,
        "vocab_size": len(final_model["vocab"]),
        "class_doc_counts": final_model["class_counts"],
        "class_token_totals": final_model["class_token_totals"],
        "token_counts": {k: dict(v) for k, v in final_model["token_counts"].items()},
    }
    MODEL_OUT.parent.mkdir(parents=True, exist_ok=True)
    MODEL_OUT.write_text(json.dumps(artifact, indent=2), encoding="utf-8")
    return artifact


def _fit_nb(samples: List[Tuple[str, str]]) -> Dict:
    class_counts: Counter = Counter()
    class_token_totals: Counter = Counter()
    token_counts: Dict[str, Counter] = defaultdict(Counter)
    vocab = set()
    for text, label in samples:
        class_counts[label] += 1
        toks = tokenize(text)
        for tok in toks:
            vocab.add(tok)
            token_counts[label][tok] += 1
            class_token_totals[label] += 1
    return {
        "vocab": sorted(vocab),
        "class_counts": dict(class_counts),
        "class_token_totals": dict(class_token_totals),
        "token_counts": token_counts,
    }


def _predict_nb(model: Dict, text: str) -> Tuple[str, Dict[str, float]]:
    toks = tokenize(text)
    classes = list(model["class_counts"].keys())
    total_docs = sum(model["class_counts"].values())
    V = len(model["vocab"])
    log_scores: Dict[str, float] = {}
    for cls in classes:
        score = math.log((model["class_counts"][cls] + 1.0) / (total_docs + len(classes)))
        denom = model["class_token_totals"][cls] + V
        tc = model["token_counts"][cls]
        for tok in toks:
            score += math.log((tc.get(tok, 0) + 1.0) / denom)
        log_scores[cls] = score

    max_s = max(log_scores.values())
    exps = {k: math.exp(v - max_s) for k, v in log_scores.items()}
    z = sum(exps.values())
    probs = {k: round(v / z, 4) for k, v in exps.items()}
    best = max(probs.items(), key=lambda kv: kv[1])[0]
    return best, probs


if __name__ == "__main__":
    art = train_and_evaluate()
    print(f"Trained {art['model_name']} on {art['corpus_size']} samples | 5-Fold CV Accuracy: {art['cv_accuracy_pct']}% | Brier Score: {art['brier_score']}")
    print(f"Saved model artifact to {MODEL_OUT}")
