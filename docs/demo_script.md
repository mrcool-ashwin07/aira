# AIRA V2 — 5-Minute Live Judging Demo Script (Level 1 + Level 2)

1. **0:00–0:45 · Launch & Offline Proof:** Start via `python start_aira.py` (or double-click `RUN_AIRA.bat`). Show the editorial dashboard matching `AIRA MANUAL.pptx`. Click **Step 3 · Run Write-Refusal Proof** in the sidebar to prove write calls are refused before a connector goes live.
2. **0:45–1:45 · Level 1 Investigation (`01 · Checkout Payment Auth Regression`):** Click **Run Read-Only Investigation**. Show Tab 1's 3-line Operator Brief (`checkout-service -> payment-adapter`, `EV-EVT-00009`, `EV-LOG-00120`, Index `~76–78 Likely`), toggle **Engineer View ↔ Ops Lead View**, and click **"Why not the database?"**.
3. **1:45–2:30 · 4-Lens Reasoning Council (Tab 2):** Show **The Detective**, **The Systems Reader**, **The Historian**, and **The Skeptic** side-by-side plus the deterministic state-machine planner trace.
4. **2:30–3:45 · Level 2 Remediation & Hard Human Approval Gate (Tab 3):**
   - Show the interactive **Blast-Radius Network Map** (`payment-adapter` -> `checkout-service` -> `api-gateway` -> `edge-ingress`).
   - Expand **OPT-A (Fast Mitigation)** to show manual steps, 4-Factor Risk Score, Pre-Flight & Post-Change Validation (soak time + abort triggers), and Rollback Plan written before the change.
   - Sign and click **Sign & Approve Manual Handoff** -> seals into the SHA-256 SQLite Ledger.
   - Click **Try Auto-Apply Fix (Proves Hard Stop)** -> triggers `ActuationDisabledError` proving ZERO changes apply even after human approval!
5. **3:45–4:30 · Adversarial Trap & Confidence-Gate Lock:** Switch sidebar to **`07 · [TRAP 1] Missing Logs (Log Backend 503)`** -> Run -> show `Inconclusive` (< 40) and Tab 3's **CONFIDENCE GATE LOCKED (Diagnostic-Only Mode)** where the Approve button is physically disabled.
6. **4:30–5:00 · 5-Layer Security, SHA-256 Ledger & 9-Scenario Arena (Tabs 5 & 6):** Click **Verify SHA-256 Ledger Integrity**, trigger a live security probe, and click **Run Full 9-Scenario Benchmark** to show `9/9 (100%)` accuracy, `3/3` traps locked, and `0` violations live.
