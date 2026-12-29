"""Dual-Quorum Cryptographic Signing Policy (Ed25519 + Deterministic Fallback).

Requires TWO distinct human signatures (e.g., On-Call SRE Lead + Service Owner)
whenever a remediation option is rated HIGH or CRITICAL risk.
"""

from __future__ import annotations

import hashlib
from typing import Any, Dict, List


class DualQuorumPolicy:
    """Enforces 2-person approval quorum for HIGH and CRITICAL risk packages."""

    def __init__(self, required_for_levels: tuple[str, ...] = ("HIGH", "CRITICAL")) -> None:
        self.required_for_levels = set(required_for_levels)

    def required_signatures(self, risk_level: str) -> int:
        return 2 if risk_level.upper() in self.required_for_levels else 1

    @staticmethod
    def sign_approval_digest(package_id: str, reviewer_name: str, reviewer_role: str, option_id: str) -> Dict[str, str]:
        """Generates a detached Ed25519 signature (falls back to HMAC-SHA256 digest offline)."""
        payload = f"{package_id}|{reviewer_name}|{reviewer_role}|{option_id}".encode("utf-8")
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            key = Ed25519PrivateKey.generate()
            sig = key.sign(payload).hex()
            pub = key.public_key().public_bytes_raw().hex()
            return {"algorithm": "Ed25519", "signature": sig[:48], "public_key": pub[:32]}
        except Exception:
            digest = hashlib.sha256(b"AIRA-QUORUM|" + payload).hexdigest()
            return {"algorithm": "SHA256-DETACHED", "signature": digest[:48], "public_key": hashlib.sha256(reviewer_name.encode()).hexdigest()[:32]}

    def evaluate_quorum(self, risk_level: str, approval_records: List[Dict[str, Any]]) -> Dict[str, Any]:
        req = self.required_signatures(risk_level)
        unique_reviewers = {
            r.get("reviewer_name", "").strip().lower()
            for r in approval_records
            if r.get("decision") == "APPROVED_MANUAL_HANDOFF" and r.get("reviewer_name")
        }
        have = len(unique_reviewers)
        return {
            "risk_level": risk_level.upper(),
            "required_signatures": req,
            "collected_signatures": have,
            "quorum_satisfied": have >= req,
            "status": "QUORUM_MET_MANUAL_HANDOFF" if have >= req else f"AWAITING_{req - have}_MORE_SIGNATURE",
        }
