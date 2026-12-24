# AIRA Read-Only Threat Model

| Threat | Mitigation Enforced in Code | Verification Test |
| :--- | :--- | :--- |
| Agent invokes write/mutation API (`POST`/`PUT`/`DELETE`) | `SecurityPolicyEngine.validate_tool_call` strictly allows only `GET`/`HEAD`. | `tests/test_security_readonly.py::test_blocks_non_get_http_methods` |
| Hallucinated or forbidden tool (`restart_service`, `exec_shell`) | Strict `ALLOWED_READ_TOOLS` allowlist + forbidden keyword regex filter. | `tests/test_security_readonly.py::test_blocks_unregistered_write_tool` |
| Prompt injection embedded in raw production logs | `sanitize_untrusted_text` flags & isolates injection strings as untrusted data. | `tests/test_security_readonly.py::test_redacts_secrets_and_isolates_prompt_injection` |
| Credentials / tokens / emails leaking into reports or LLM prompts | `redact_secrets` strips Bearer tokens, API keys, passwords, and emails pre-storage. | `tests/test_security_readonly.py::test_redacts_secrets_and_isolates_prompt_injection` |
| Runaway agent loop or massive time-range DoS query | Enforces `max_tool_calls` budget and `max_window_minutes` cap. | `tests/test_security_readonly.py::test_blocks_budget_exhaustion` & `test_blocks_oversized_time_window` |
| Silent connector failure treated as "zero errors" | `ConnectorError` (e.g., HTTP 503) is recorded in `connector_failures` & forces Skeptic veto. | `tests/test_scenarios_benchmark.py::test_missing_logs_forces_inconclusive_no_hallucination` |
