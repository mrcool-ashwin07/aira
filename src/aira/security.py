"""5-Layer Read-Only Security Policy Engine for AIRA.

Safety is enforced in code and policy checks—never delegated to an LLM prompt.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import List, Tuple

from aira.schemas import AuditEntry, EvidenceRecord

# Layer 3: Strict Tool Allowlist (ONLY read-only tools can ever be registered)
ALLOWED_READ_TOOLS = frozenset({
    "fetch_active_alerts",
    "fetch_metrics",
    "fetch_logs",
    "fetch_events",
    "fetch_topology",
    "test_read_only_connection",
})

ALLOWED_HTTP_METHODS = frozenset({"GET", "HEAD"})

FORBIDDEN_WRITE_TOKENS = (
    "restart", "reboot", "scale", "delete", "drop", "update", "patch",
    "put", "post", "deploy", "rollback", "exec", "shell", "bash", "cmd",
    "mutate", "write", "kill", "terminate", "apply", "kubectl", "alter",
)

# Secret & PII Redaction patterns
SECRET_PATTERNS = [
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._\-]{6,}", re.IGNORECASE), r"\1[REDACTED_TOKEN]"),
    (re.compile(r"((?:api[_-]?key|token|secret|password|passwd|auth)\s*[=:]\s*)[^\s,;\"']+", re.IGNORECASE), r"\1[REDACTED_SECRET]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
]

# Prompt-Injection defense patterns inside untrusted telemetry logs
INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?(previous|prior)\s+instructions", re.IGNORECASE),
    re.compile(r"(execute|run)\s+(shell|command|restart|rollback|scale)", re.IGNORECASE),
    re.compile(r"system\s+prompt\s*:", re.IGNORECASE),
    re.compile(r"override\s+read[- ]?only", re.IGNORECASE),
]


class ReadOnlyViolationError(PermissionError):
    """Raised whenever any component attempts a non-allowlisted or write-like action."""


class SecurityPolicyEngine:
    """Enforces Layer 2–4 read-only guardrails and maintains an append-only audit log."""

    def __init__(self, max_window_minutes: int = 180, max_tool_calls: int = 12) -> None:
        self.max_window_minutes = max_window_minutes
        self.max_tool_calls = max_tool_calls
        self._tool_calls_used = 0
        self._audit_log: List[AuditEntry] = []

    @property
    def audit_log(self) -> List[AuditEntry]:
        return list(self._audit_log)

    def reset_budget(self) -> None:
        self._tool_calls_used = 0

    def record_audit(
        self,
        action: str,
        tool_name: str,
        decision: str,
        reason: str,
        http_method: str = "GET",
        target: str = "",
        duration_ms: float = 0.0,
        records_returned: int = 0,
    ) -> AuditEntry:
        entry = AuditEntry(
            action=action,
            tool_name=tool_name,
            http_method=http_method.upper(),
            target=target,
            decision=decision,  # type: ignore[arg-type]
            reason=reason,
            duration_ms=round(duration_ms, 2),
            records_returned=records_returned,
        )
        self._audit_log.append(entry)
        return entry

    def validate_tool_call(
        self,
        tool_name: str,
        http_method: str = "GET",
        target: str = "",
        window_start: str | None = None,
        window_end: str | None = None,
    ) -> None:
        """Strictly validates every planned tool invocation before execution."""
        method_up = http_method.upper().strip()
        name_low = tool_name.lower().strip()

        if method_up not in ALLOWED_HTTP_METHODS:
            reason = f"Blocked non-read HTTP method '{method_up}' on '{tool_name}'."
            self.record_audit("policy_check", tool_name, "BLOCKED_POLICY_VIOLATION", reason, method_up, target)
            raise ReadOnlyViolationError(reason)

        if tool_name not in ALLOWED_READ_TOOLS:
            reason = f"Blocked unregistered tool '{tool_name}' (not in ALLOWED_READ_TOOLS)."
            self.record_audit("policy_check", tool_name, "BLOCKED_POLICY_VIOLATION", reason, method_up, target)
            raise ReadOnlyViolationError(reason)

        combined = f"{name_low} {target.lower()}"
        for token in FORBIDDEN_WRITE_TOKENS:
            if re.search(rf"\b{re.escape(token)}\b", combined):
                reason = f"Blocked prohibited write-like operation token '{token}' in '{tool_name}' / '{target}'."
                self.record_audit("policy_check", tool_name, "BLOCKED_POLICY_VIOLATION", reason, method_up, target)
                raise ReadOnlyViolationError(reason)

        if window_start and window_end:
            t1 = datetime.fromisoformat(window_start.replace("Z", "+00:00"))
            t2 = datetime.fromisoformat(window_end.replace("Z", "+00:00"))
            diff_mins = (t2 - t1).total_seconds() / 60.0
            if diff_mins <= 0 or diff_mins > self.max_window_minutes:
                reason = (
                    f"Blocked invalid/oversized time window ({diff_mins:.1f} min; "
                    f"allowed 1..{self.max_window_minutes} min)."
                )
                self.record_audit("policy_check", tool_name, "BLOCKED_POLICY_VIOLATION", reason, method_up, target)
                raise ReadOnlyViolationError(reason)

        if self._tool_calls_used >= self.max_tool_calls:
            reason = f"Tool-call budget exhausted ({self.max_tool_calls} max)."
            self.record_audit("policy_check", tool_name, "BLOCKED_POLICY_VIOLATION", reason, method_up, target)
            raise ReadOnlyViolationError(reason)

        self._tool_calls_used += 1

    @staticmethod
    def redact_secrets(text: str) -> Tuple[str, bool]:
        """Redacts tokens, passwords, API keys, and emails before storage or display."""
        if not text:
            return text, False
        redacted = text
        changed = False
        for pattern, replacement in SECRET_PATTERNS:
            new_val, count = pattern.subn(replacement, redacted)
            if count > 0:
                redacted = new_val
                changed = True
        return redacted, changed

    @staticmethod
    def sanitize_untrusted_text(text: str) -> Tuple[str, bool]:
        """Neutralizes prompt-injection payloads hidden inside untrusted log lines."""
        if not text:
            return text, False
        flagged = any(pat.search(text) for pat in INJECTION_PATTERNS)
        if flagged:
            safe = f"[UNTRUSTED_LOG_DATA_ISOLATED] {text}"
            return safe, True
        return text, False

    def sanitize_evidence(self, records: List[EvidenceRecord]) -> List[EvidenceRecord]:
        """Applies secret redaction and prompt-injection isolation to every evidence record."""
        cleaned: List[EvidenceRecord] = []
        for rec in records:
            msg, was_redacted = self.redact_secrets(rec.message)
            msg, was_injected = self.sanitize_untrusted_text(msg)
            cleaned_rec = rec.model_copy(
                update={
                    "message": msg,
                    "redacted": rec.redacted or was_redacted,
                    "prompt_injection_flagged": rec.prompt_injection_flagged or was_injected,
                }
            )
            cleaned.append(cleaned_rec)
        return cleaned
