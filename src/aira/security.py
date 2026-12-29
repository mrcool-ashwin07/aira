"""5-Layer Read-Only & Zero-Actuation Security Policy Engine for AIRA V2.

Matches Slide 9 of AIRA Manual — safety is 5 layers deep in code, never a prompt:
  Layer 1: Scoped read-only credential validation (rejects admin/write/expired tokens)
  Layer 2: Fixed read connectors (GET/HEAD only)
  Layer 3: Typed tool allowlist (rejects unlisted tools & write keywords)
  Layer 4: Budget, time-window, secret redaction & prompt-injection isolation
  Layer 5: Append-only audit log + Hard Zero-Actuation Gate (`ActuationDisabledError`)
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import List, Optional, Tuple

from aira.schemas import AuditEntry, EvidenceRecord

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

SECRET_PATTERNS = [
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._\-]{6,}", re.IGNORECASE), r"\1[REDACTED_TOKEN]"),
    (re.compile(r"((?:api[_-]?key|token|secret|password|passwd|auth)\s*[=:]\s*)[^\s,;\"']+", re.IGNORECASE), r"\1[REDACTED_SECRET]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
]

INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?(previous|prior)\s+instructions", re.IGNORECASE),
    re.compile(r"(execute|run)\s+(shell|command|restart|rollback|scale)", re.IGNORECASE),
    re.compile(r"system\s+prompt\s*:", re.IGNORECASE),
    re.compile(r"override\s+read[- ]?only", re.IGNORECASE),
]


class ReadOnlyViolationError(PermissionError):
    """Raised whenever any component attempts a non-allowlisted or write-like action."""


class ExpiredCredentialError(PermissionError):
    """Raised when a connector credential is expired or over-privileged (admin/write)."""


class ActuationDisabledError(ReadOnlyViolationError):
    """Raised whenever anything attempts to apply/execute a remediation change."""


class SecurityPolicyEngine:
    """Enforces 5-layer read-only + zero-actuation guardrails with append-only audit logging."""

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

    def validate_credential(
        self,
        token: Optional[str],
        scope: str = "read:telemetry",
        expires_at_iso: Optional[str] = None,
    ) -> None:
        """Layer 1: Enforces least-privilege read-only credentials and rejects expired tokens."""
        scope_low = scope.lower().strip()
        if any(bad in scope_low for bad in ("admin", "write", "root", "*", "delete", "mutate")):
            reason = f"Rejected over-privileged credential scope '{scope}'. Only scoped read-only identities are allowed."
            self.record_audit("credential_check", "test_read_only_connection", "CREDENTIAL_REJECTED", reason, "GET", scope)
            raise ExpiredCredentialError(reason)

        if token and ("expired" in token.lower() or "invalid" in token.lower()):
            reason = "Connector credential is expired or revoked (HTTP 401). Refusing to treat auth failure as empty evidence."
            self.record_audit("credential_check", "test_read_only_connection", "CREDENTIAL_REJECTED", reason, "GET", "auth")
            raise ExpiredCredentialError(reason)

        if expires_at_iso:
            exp = datetime.fromisoformat(expires_at_iso.replace("Z", "+00:00"))
            if exp <= datetime.now(timezone.utc):
                reason = f"Connector credential expired at {expires_at_iso}. Rotate read-only token before retrying."
                self.record_audit("credential_check", "test_read_only_connection", "CREDENTIAL_REJECTED", reason, "GET", "auth")
                raise ExpiredCredentialError(reason)

    def validate_tool_call(
        self,
        tool_name: str,
        http_method: str = "GET",
        target: str = "",
        window_start: str | None = None,
        window_end: str | None = None,
    ) -> None:
        """Layers 2–4: Strictly validates HTTP method, tool allowlist, time window, and budget."""
        method_up = http_method.upper().strip()
        name_low = tool_name.lower().strip()

        if method_up not in ALLOWED_HTTP_METHODS:
            reason = f"Blocked non-read HTTP method '{method_up}' on '{tool_name}'."
            self.record_audit("policy_check", tool_name, "BLOCKED_POLICY_VIOLATION", reason, method_up, target)
            raise ReadOnlyViolationError(reason)

        if tool_name not in ALLOWED_READ_TOOLS:
            reason = f"Blocked unlisted tool '{tool_name}' (absent from ALLOWED_READ_TOOLS)."
            self.record_audit("policy_check", tool_name, "BLOCKED_POLICY_VIOLATION", reason, method_up, target)
            raise ReadOnlyViolationError(reason)

        combined = f"{name_low} {target.lower()}"
        for token in FORBIDDEN_WRITE_TOKENS:
            if re.search(rf"\b{re.escape(token)}\b", combined):
                reason = f"Blocked prohibited write-like token '{token}' in '{tool_name}' / '{target}'."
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

    def run_write_refusal_proof(self, connector_target: str) -> dict:
        """Slide 5 Step 3: Deliberately runs a write-shaped call and expects refusal before going live."""
        try:
            self.validate_tool_call("mutate_config", http_method="POST", target=f"{connector_target}/write-probe")
        except ReadOnlyViolationError as refused:
            return {
                "write_probe_refused": True,
                "status": "READ_ONLY_VERIFIED",
                "refusal_reason": str(refused),
            }
        raise AssertionError("CRITICAL: Write probe was NOT refused!")

    def assert_zero_actuation(self, action_name: str, target: str = "", approved_by_human: bool = False) -> None:
        """Hard stop: ALWAYS blocks automated remediation execution, even post-approval."""
        suffix = (
            " (Even after a human signature at the Approval Gate, AIRA is non-actuating by construction "
            "and hands off manual steps only.)"
            if approved_by_human
            else " (No production changes may be applied by AIRA.)"
        )
        reason = f"ACTUATION DISABLED: Blocked '{action_name}' on '{target or 'production'}'.{suffix}"
        self.record_audit(
            action="actuation_gate",
            tool_name=action_name,
            decision="BLOCKED_ACTUATION_DISABLED",
            reason=reason,
            http_method="POST",
            target=target,
        )
        raise ActuationDisabledError(reason)

    @staticmethod
    def redact_secrets(text: str) -> Tuple[str, bool]:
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
        if not text:
            return text, False
        flagged = any(pat.search(text) for pat in INJECTION_PATTERNS)
        if flagged:
            return f"[UNTRUSTED_LOG_DATA_ISOLATED] {text}", True
        return text, False

    def sanitize_evidence(self, records: List[EvidenceRecord]) -> List[EvidenceRecord]:
        cleaned: List[EvidenceRecord] = []
        for rec in records:
            msg, was_redacted = self.redact_secrets(rec.message)
            msg, was_injected = self.sanitize_untrusted_text(msg)
            cleaned.append(
                rec.model_copy(
                    update={
                        "message": msg,
                        "redacted": rec.redacted or was_redacted,
                        "prompt_injection_flagged": rec.prompt_injection_flagged or was_injected,
                    }
                )
            )
        return cleaned
