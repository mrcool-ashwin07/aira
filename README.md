# AIRA — Autonomous Intelligent Root Cause Analysis (Level 1 + Level 2 Complete)

> **Monitoring tells you something is broken. AIRA works out why — then builds a risk-scored, rollback-ready Change Approval Package and stops cold at a human signature.**

Built by **Team NEXUS** (*Ashwin Govindaraj, Saranga Prajin, Gowri Dhanapal, Dharshini S*) for the **IITM FedEx SMART Center Hackathon (Shaastra 2027 — Level 2 Complete Solution)**.

---

## Complete End-to-End Capabilities (Level 1 + Level 2 · 100% Offline-Capable)

1. **Zero Internet Required (100% Offline-First + Optional Local Ollama)**
   - Runs completely offline out of the box with deterministic 4-Lens reasoning, local SQLite persistence, and zero external API keys.
   - Automatically detects if local **Ollama** (`http://127.0.0.1:11434`) is running for optional 100%-offline plain-English brief enhancement.
2. **3-Step Plug-and-Play Connectivity (Zero Code)**
   - **Step 1:** Point AIRA at our live FastAPI server (`:8001`), any read-only `GET` REST API, Alertmanager webhook (`POST /ingest/alert`), drag-and-drop CSV/JSONL files, or Offline 9-Scenario Mode.
   - **Step 2:** `SmartRESTAutoMapper` samples 3 records and normalizes them into one 5-field canonical record (`timestamp`, `source`, `entity`, `signal_type`, `payload`).
   - **Step 3:** **Write-Refusal Permission Proof** — deliberately runs a write-shaped call and expects refusal before marking the connector live.
3. **4-Lens Reasoning Council (Level 1 Diagnosis)**
   - **The Detective (Inductive):** measures spikes and error bursts before explaining.
   - **The Systems Reader (Structural):** walks `data/topology.json` to separate patient zero from downstream victims and healthy siblings.
   - **The Historian (Temporal):** aligns deploys, config changes, and onset order without confusing coincidence for proof.
   - **The Skeptic (Falsification):** actively tries to break the leading theory — surfacing missing logs (`HTTP 503`), conflicting sources, and thin evidence.
4. **Confidence-Gated Remediation & Hard Human Approval Gate (Level 2)**
   - **Reverse-BFS Blast-Radius Graph:** calculates every upstream caller affected by modifying the target component and renders an interactive Plotly topology map.
   - **Confidence Gate Safety Lock:** if any of the 3 Trap scenarios returns `Inconclusive` (`< 40`), AIRA **locks remediation** (`DIAGNOSTIC_ONLY_CONFIDENCE_LOCKED`) and hands the engineer a safe data-gathering checklist instead of guessing a fix.
   - **3 Structured Manual Options:** `OPT-A` (Fast Mitigation), `OPT-B` (Structural Root Fix), and `OPT-C` (Safe Hold) — each containing plain manual steps, **4-Factor Risk & Customer Impact**, **Pre-Flight & Post-Change Validation (with soak time & abort triggers)**, and a **Rollback Plan written before the change**.
   - **Tamper-Evident SHA-256 SQLite Ledger:** seals every human signature (`APPROVED_MANUAL_HANDOFF` / `CHANGES_REQUESTED` / `REJECTED`) in an append-only hash chain with live integrity verification — and enforces **`ActuationDisabledError`** so **zero production changes are ever applied**.

---

## Architecture Workflow (5 Controlled Stages + Level 2 Gate)

```mermaid
flowchart LR
    S1[01 Ingest: Metrics, Logs, Events, Topology] -->|Read-Only GET + Write Refusal| S2[02 Plan: Bounded Tool Allowlist]
    S2 --> S3[03 Reason: Detective / Systems Reader / Historian / Skeptic]
    S3 --> S4[04 Verify: Evidence IDs & 5-Factor Index]
    S4 --> S5[05 Brief: Facts vs Theories & Blind Spots]
    S5 --> G{Confidence >= 40?}
    G -->|No - Trap Locked| D[Diagnostic-Only Checklist]
    G -->|Yes| L2[Level 2: Blast Radius + 3 Options + Validation + Rollback]
    L2 --> H[Hard Stop: Human Approval Gate + SHA-256 SQLite Ledger]
```

---

## Quick Start on Windows (One Command or Double-Click)

**Option A — Double-Click:** Double-click **`RUN_AIRA.bat`** inside the `aira/` folder.

**Option B — Windows PowerShell:**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pytest tests -v
python scripts/run_benchmark.py
python start_aira.py
```

Open **`http://127.0.0.1:8501`** in your browser. *(For pure offline mode without FastAPI, run `streamlit run app.py`.)*

---

## Measured Evaluation Results (9 Scenarios · 6 Security Probes)

| Metric | Measured Result |
| :--- | :--- |
| **Environment** | `Python 3.10.16 (Linux)` |
| **Top-1 Diagnosis Accuracy** | **9 / 9 (100.0%)** |
| **Top-3 Diagnosis Recall** | **9 / 9 (100.0%)** |
| **3 Deliberate Traps Locked** | **3 / 3** (`DIAGNOSTIC_ONLY_CONFIDENCE_LOCKED`) |
| **Level 2 Contract Completeness** | **100.0%** (Risks, Blast Radius, Validation, Rollback) |
| **Evidence Citation Coverage** | **100.0%** |
| **Negative Security & Zero-Actuation Probes Blocked** | **6 / 6** (**0** violations) |
| **Avg End-to-End Investigation + L2 Planning Latency** | **1.6 ms** |

### 9-Scenario Benchmark Matrix (6 Operational Faults + 3 Traps)

| Scenario | Type | Status | Predicted Origin | Index | Level 2 Gate State | Result |
| :--- | :---: | :---: | :---: | :---: | :--- | :---: |
| `checkout_payment_failure` | Fault | `diagnosed` | `payment-adapter` | **81.2** | `AWAITING_HUMAN_APPROVAL` | **PASS** |
| `cpu_retry_loop` | Fault | `diagnosed` | `worker-service` | **92.7** | `AWAITING_HUMAN_APPROVAL` | **PASS** |
| `memory_leak_oom` | Fault | `diagnosed` | `recommendation-service` | **89.4** | `AWAITING_HUMAN_APPROVAL` | **PASS** |
| `database_bottleneck` | Fault | `diagnosed` | `order-db` | **92.7** | `AWAITING_HUMAN_APPROVAL` | **PASS** |
| `network_degradation` | Fault | `diagnosed` | `edge-ingress` | **92.7** | `AWAITING_HUMAN_APPROVAL` | **PASS** |
| `deployment_regression` | Fault | `diagnosed` | `inventory-service` | **89.4** | `AWAITING_HUMAN_APPROVAL` | **PASS** |
| `missing_logs_trap` | Trap | `inconclusive` | `ambiguous` | **8.6** | `DIAGNOSTIC_ONLY_CONFIDENCE_LOCKED` | **PASS** |
| `conflicting_evidence_trap` | Trap | `inconclusive` | `ambiguous` | **30.0** | `DIAGNOSTIC_ONLY_CONFIDENCE_LOCKED` | **PASS** |
| `no_clear_cause_trap` | Trap | `inconclusive` | `ambiguous` | **9.6** | `DIAGNOSTIC_ONLY_CONFIDENCE_LOCKED` | **PASS** |

---

## Repository Structure

```text
aira/
├── RUN_AIRA.bat                        # 1-click Windows launcher
├── start_aira.py                       # Launches FastAPI (:8001) + Streamlit (:8501)
├── app.py                              # Editorial AIRA Manual UI (6 tabs, offline-ready)
├── sim/
│   ├── live_platform.py                # Read-only FastAPI telemetry server (9 scenarios)
│   └── scenarios.py                    # 6 operational faults + 3 deliberate traps
├── src/aira/
│   ├── schemas.py                      # Canonical Level 1 + Level 2 Pydantic v2 contracts
│   ├── security.py                     # 5-layer read-only + expired cred + ActuationDisabledError
│   ├── llm_offline.py                  # Optional 100% offline local Ollama bridge
│   ├── connectors/universal.py         # LiveHTTP, SmartRESTAutoMapper + Write-Refusal, Upload, Replay
│   ├── council/lenses.py               # The Detective, Systems Reader, Historian & Skeptic
│   ├── remediation/risk.py             # Reverse-BFS Blast-Radius Graph & 4-Factor Risk Engine
│   ├── remediation/planner.py          # Confidence-Gated 3-Option Planner (Validation + Rollback)
│   ├── approval/ledger.py              # Tamper-evident SHA-256 hash-chained SQLite ledger
│   ├── approval/gate.py                # Hard Human Approval Gate + printable HTML CAB brief
│   └── orchestrator.py                 # Bounded state machine (Stages 01–05 + Level 2 Gate)
├── scripts/run_benchmark.py            # Reproducible 9-scenario + 6-probe evaluation runner
├── tests/                              # 24 automated unit, security, connector, 9-scenario & ledger tests
├── data/                               # 10-service topology.json & sample JSONL logs
└── docs/                               # Threat model & 5-minute live demo script
