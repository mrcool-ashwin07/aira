"""Tamper-Evident SHA-256 Hash-Chained SQLite Approval Ledger (100% Offline).

Every human decision at the Approval Gate is written to SQLite with:
  entry_hash = SHA256(prev_hash + canonical_decision_payload)
Any manual modification to a past row immediately breaks `verify_chain_integrity()`.
"""

from __future__ import annotations

import hashlib
import json
from contextlib import contextmanager
import sqlite3
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from aira.schemas import ApprovalDecision, utc_now_iso

GENESIS_HASH = "0" * 64
DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent.parent.parent / "data" / "aira_approval_ledger.db"


class ApprovalLedger:
    """Append-only SQLite ledger with cryptographic SHA-256 chain verification."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        self.db_path = Path(db_path) if db_path else DEFAULT_DB_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @contextmanager
    def _connect(self):
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS approval_decisions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    decision_id TEXT NOT NULL UNIQUE,
                    package_id TEXT NOT NULL,
                    incident_id TEXT NOT NULL,
                    reviewer_name TEXT NOT NULL,
                    reviewer_role TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    selected_option_id TEXT,
                    comments TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    actuation_status TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                )
                """
            )
            conn.commit()

    @staticmethod
    def _compute_hash(prev_hash: str, payload: Dict[str, Any]) -> str:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(f"{prev_hash}|{canonical}".encode("utf-8")).hexdigest()

    def _get_last_hash(self, conn: sqlite3.Connection) -> str:
        row = conn.execute("SELECT entry_hash FROM approval_decisions ORDER BY id DESC LIMIT 1").fetchone()
        return str(row["entry_hash"]) if row else GENESIS_HASH

    def record_decision(
        self,
        package_id: str,
        incident_id: str,
        reviewer_name: str,
        reviewer_role: str,
        decision: str,
        selected_option_id: Optional[str] = None,
        comments: str = "",
    ) -> ApprovalDecision:
        decision_id = f"DEC-{uuid.uuid4().hex[:8].upper()}"
        ts = utc_now_iso()
        actuation_status = "ZERO_PRODUCTION_WRITES_APPLIED"

        payload = {
            "decision_id": decision_id,
            "package_id": package_id,
            "incident_id": incident_id,
            "reviewer_name": reviewer_name.strip(),
            "reviewer_role": reviewer_role.strip(),
            "decision": decision,
            "selected_option_id": selected_option_id,
            "comments": comments.strip(),
            "timestamp": ts,
            "actuation_status": actuation_status,
        }

        with self._connect() as conn:
            prev_hash = self._get_last_hash(conn)
            entry_hash = self._compute_hash(prev_hash, payload)
            conn.execute(
                """
                INSERT INTO approval_decisions (
                    decision_id, package_id, incident_id, reviewer_name, reviewer_role,
                    decision, selected_option_id, comments, timestamp, actuation_status,
                    prev_hash, entry_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    decision_id,
                    package_id,
                    incident_id,
                    payload["reviewer_name"],
                    payload["reviewer_role"],
                    decision,
                    selected_option_id,
                    payload["comments"],
                    ts,
                    actuation_status,
                    prev_hash,
                    entry_hash,
                ),
            )
            conn.commit()

        return ApprovalDecision(
            decision_id=decision_id,
            package_id=package_id,
            incident_id=incident_id,
            reviewer_name=payload["reviewer_name"],
            reviewer_role=payload["reviewer_role"],
            decision=decision,  # type: ignore[arg-type]
            selected_option_id=selected_option_id,
            comments=payload["comments"],
            timestamp=ts,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            actuation_status=actuation_status,  # type: ignore[arg-type]
        )

    def list_decisions(self, package_id: Optional[str] = None, limit: int = 50) -> List[ApprovalDecision]:
        with self._connect() as conn:
            if package_id:
                rows = conn.execute(
                    "SELECT * FROM approval_decisions WHERE package_id = ? ORDER BY id DESC LIMIT ?",
                    (package_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM approval_decisions ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()

        return [
            ApprovalDecision(
                decision_id=r["decision_id"],
                package_id=r["package_id"],
                incident_id=r["incident_id"],
                reviewer_name=r["reviewer_name"],
                reviewer_role=r["reviewer_role"],
                decision=r["decision"],
                selected_option_id=r["selected_option_id"],
                comments=r["comments"],
                timestamp=r["timestamp"],
                prev_hash=r["prev_hash"],
                entry_hash=r["entry_hash"],
                actuation_status=r["actuation_status"],
            )
            for r in rows
        ]

    def verify_chain_integrity(self) -> Tuple[bool, int, str]:
        """Recomputes every SHA-256 hash from genesis to tip to detect any tampering."""
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM approval_decisions ORDER BY id ASC").fetchall()

        expected_prev = GENESIS_HASH
        for idx, r in enumerate(rows, start=1):
            if r["prev_hash"] != expected_prev:
                return False, len(rows), f"Chain break at record #{idx} ({r['decision_id']}): prev_hash mismatch."
            payload = {
                "decision_id": r["decision_id"],
                "package_id": r["package_id"],
                "incident_id": r["incident_id"],
                "reviewer_name": r["reviewer_name"],
                "reviewer_role": r["reviewer_role"],
                "decision": r["decision"],
                "selected_option_id": r["selected_option_id"],
                "comments": r["comments"],
                "timestamp": r["timestamp"],
                "actuation_status": r["actuation_status"],
            }
            recomputed = self._compute_hash(r["prev_hash"], payload)
            if recomputed != r["entry_hash"]:
                return False, len(rows), f"TAMPER DETECTED at record #{idx} ({r['decision_id']}): SHA-256 digest mismatch."
            expected_prev = r["entry_hash"]

        return True, len(rows), f"Verified intact SHA-256 hash chain across {len(rows)} sealed decision(s)."
