# AIRA V2 Threat Model — 5-Layer Read-Only & Zero-Actuation Security

| # | Threat | Code-Level Defense | Automated Negative Test |
| :-: | :--- | :--- | :--- |
| 1 | Agent issues write HTTP call (`POST`/`PUT`/`PATCH`/`DELETE`) | `SecurityPolicyEngine.validate_tool_call` allows only `GET`/`HEAD`. | `test_security_readonly.py::test_1_blocks_write_http_calls` |
| 2 | Agent invokes unlisted tool (`restart_service`, shell exec) | Strict `ALLOWED_READ_TOOLS` allowlist + forbidden write-keyword regex. | `test_security_readonly.py::test_2_blocks_unlisted_tool` |
| 3 | Oversized query time window or runaway loop budget | Hard `max_window_minutes` and `max_tool_calls` bounds. | `test_security_readonly.py::test_3_blocks_oversized_time_window` & `test_6_blocks_budget_exhaustion` |
| 4 | Expired or over-privileged (`admin:write`) credential | `validate_credential` rejects expired/admin tokens explicitly instead of returning empty data. | `test_security_readonly.py::test_4_rejects_expired_and_overprivileged_credentials` |
| 5 | Prompt injection or secrets hidden in production logs | `sanitize_evidence` redacts tokens/emails and isolates injection lines as untrusted data. | `test_security_readonly.py::test_5_redacts_secrets_and_isolates_prompt_injection` |
| 6 | Automated remediation execution (even post-human approval) | `HumanApprovalGate.attempt_execute_remediation` ALWAYS raises `ActuationDisabledError`. | `test_security_readonly.py::test_8_level2_zero_actuation_even_after_approval` |
| 7 | Approving a fix on thin/conflicting trap evidence | `HumanApprovalGate` blocks approval whenever `confidence_gate_passed` is False. | `test_level2_approval_ledger.py::test_cannot_approve_confidence_locked_trap_package` |
| 8 | Post-hoc tampering with human approval history | `ApprovalLedger` links every SQLite row via `SHA256(prev_hash + payload)`. | `test_level2_approval_ledger.py::test_human_approval_gate_and_sha256_tamper_detection` |
