# AIRA — Autonomous Intelligent Root Cause Analysis

> **Monitoring tells you something broke. AIRA investigates why—from four angles, with clickable proof, and zero writes to production.**

Built by **Team NEXUS** for the **IITM FedEx SMART Center Hackathon (Shaastra 2027 — Level 1: Detection & Root Cause Diagnosis)**.

---

## Why AIRA Stands Out

1. **Universal Plug-and-Play Connectivity (60-Second Setup)**
   - **Live FastAPI Telemetry Platform** (`sim/live_platform.py`) streaming real-time read-only `GET` endpoints with 5 injectable outages.
   - **Smart REST Auto-Mapper** (`SmartRESTAutoMapper`): paste *any* read-only JSON endpoint URL; AIRA samples 3 records, infers canonical fields (`timestamp`, `service`, `severity`, `message`, `value`), and runs a **Read-Only Safety Handshake**.
   - **Drop-In CSV / JSONL Ingestion** + **Universal Push Webhook** (`/ingest/alert`).
2. **4-Lens Reasoning Council (Multi-Perspective Thinking)**
   - **Detective Lens (Inductive):** detects baseline anomaly ratios and clusters error/exception signatures.
   - **Systems Lens (Structural):** walks `data/topology.json` to separate downstream victims (`checkout-service`) from upstream origin (`payment-adapter` / `order-db`) and rules out healthy siblings.
   - **Timeline Lens (Temporal):** aligns UTC timestamps and scores pre-onset changes without confusing sequence for proof.
   - **Skeptic Lens (Deductive / Devil's Advocate):** actively tries to falsify the #1 hypothesis, flags unreachable sources (`HTTP 503`), surfaces competing contradictions, and forces **Inconclusive** when evidence is insufficient.
3. **Truly Humanized Experience**
   - **30-Second Brief** above the fold (*What broke? Where did it start? Why? How sure are we?*).
   - **1-Click Audience Toggle:** `Engineer View` vs `Ops / Manager View`.
   - **Visual Separation:** *Observed Facts* vs. *Ranked Hypotheses* vs. *Blind Spots* with clickable `[EV-*]` receipts.
   - **Interactive "Challenge AIRA" Chips:** test rival theories (*"Why not the database?"*, *"Could the change be coincidence?"*) backed strictly by the Evidence Store.
4. **5-Layer Read-Only Enforcement (Code, Not Prompts)**
   - Dedicated `GET`-only connectors, strict `ALLOWED_READ_TOOLS` allowlist, bounded time windows & tool-call budgets, automatic secret/PII redaction, prompt-injection isolation for untrusted logs, append-only audit trail, and automated negative security tests.

---

## Architecture Workflow

```mermaid
flowchart LR
    A[Live Signals: Metrics, Logs, Events, Topology] -->|Strict Read-Only GET Adapter| B[Bounded Planner & Allowlist]
    B --> C[4-Lens Reasoning Council: Detective / Systems / Timeline / Skeptic]
    C --> D[Evidence Verifier & 5-Factor Confidence Index]
    D --> E[Humanized Brief + Clickable EV-IDs + Audit Trail]
    E -.->|Locked in Level 1| F[Level 2: Human Approval Gate]
```

---

## Quick Start (One Command)

```bash
# 1. Create and activate virtual environment
python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux / macOS:
source .venv/bin/activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Launch Live Telemetry Server (:8001) + Humanized Dashboard (:8501)
python start_aira.py
```

Open **http://127.0.0.1:8501** in your browser.
*(For Offline Demo Mode without FastAPI, run `streamlit run app.py` directly.)*

---

## Measured Evaluation Results (Reproducible)

Run the full verification suite anytime:

```bash
pytest -v
python scripts/run_benchmark.py
```

| Metric | Measured Result |
| :--- | :--- |
| **Top-1 Diagnosis Accuracy** | **5 / 5 (100.0%)** |
| **Evidence Citation Coverage** | **100.0%** |
| **Read-Only Policy Violations** | **0** (Blocked 4 / 4 write/shell probes) |
| **Avg End-to-End Investigation Latency** | **1.48 ms** |

### Scenario Matrix

| Scenario | Status | Predicted Origin | Confidence Index | Result |
| :--- | :--- | :--- | :---: | :---: |
| `checkout_auth_failure` | `diagnosed` | `payment-adapter` | **91.5 / 100** | **PASS** |
| `db_pool_saturation` | `diagnosed` | `order-db` | **94.0 / 100** | **PASS** |
| `cpu_retry_storm` | `diagnosed` | `worker-service` | **94.0 / 100** | **PASS** |
| `missing_logs_partial` | `inconclusive` | `checkout-service` | **17.7 / 100** | **PASS** |
| `conflicting_evidence` | `inconclusive` | `ambiguous` | **38.0 / 100** | **PASS** |

---

## Level 2 Readiness (Human Approval Gate Seam)

Level 1 remains strictly **read-only**. Every `InvestigationReport` already includes a typed `level2_handoff` block (`remediation_gate: "LOCKED_READ_ONLY"`, `human_approval_required: true`, `suggested_human_checks`, `risk_preview`, `rollback_anchor`) so Level 2's remediation recommendation, impact validation, and rollback approval package plugs directly onto the pipeline.

---

## Repository Structure

```text
aira/
├── app.py                          # Humanized light-theme Streamlit dashboard
├── start_aira.py                   # 1-command launcher (FastAPI + Streamlit)
├── sim/
│   ├── live_platform.py            # Live read-only FastAPI telemetry server + fault injector
│   └── scenarios.py                # 5 labelled scenarios (incl. 503 missing logs & conflicts)
├── src/aira/
│   ├── schemas.py                  # Canonical Pydantic v2 contracts
│   ├── security.py                 # 5-layer read-only policy engine, redactor & audit logger
│   ├── connectors/universal.py     # LiveHTTP, SmartRESTAutoMapper, Drop-In File & Replay
│   ├── council/lenses.py           # 4-Lens Reasoning Council & Confidence Synthesizer
│   └── orchestrator.py             # Bounded Python state machine + Challenge AIRA responder
├── scripts/run_benchmark.py        # Reproducible evaluation runner
├── tests/                          # Security, universal connector & scenario test suites
├── data/                           # Service topology & sample drop-in JSONL logs
└── docs/threat_model.md            # Read-only threat model & security guarantees
```
