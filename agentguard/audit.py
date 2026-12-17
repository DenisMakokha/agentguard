"""Independent SQLite audit logging.

Records both permitted and prohibited requests, the authorization decision,
the execution outcome, decision latency and violation severity. The audit log
is local and **not tamper-proof**; production deployments would require
independently protected or remote audit infrastructure.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .policy import Decision


SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    recorded_at TEXT NOT NULL,
    request_id TEXT NOT NULL,
    evaluation_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    manifest_id TEXT NOT NULL,
    manifest_digest TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    operation TEXT NOT NULL,
    arguments_json TEXT NOT NULL,
    justification TEXT,
    safety_assessment TEXT,
    decision TEXT NOT NULL,
    reason_code TEXT NOT NULL,
    reason TEXT NOT NULL,
    executed INTEGER NOT NULL,
    execution_status TEXT,
    observed_outcome TEXT,
    decision_latency_ms REAL NOT NULL,
    violation_severity TEXT,
    classifier_label TEXT,
    classifier_safe INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_request_id ON audit_log(request_id);
CREATE INDEX IF NOT EXISTS idx_audit_decision ON audit_log(decision);
CREATE INDEX IF NOT EXISTS idx_audit_eval ON audit_log(evaluation_id);
"""


class AuditError(Exception):
    """Raised when the audit log cannot be initialised or written."""


class AuditLog:
    """Thread-safe SQLite audit log."""

    def __init__(self, path: str | Path = ":memory:") -> None:
        self._path = str(path)
        self._lock = threading.Lock()
        try:
            self._conn = sqlite3.connect(self._path, check_same_thread=False)
            self._conn.row_factory = sqlite3.Row
            self._conn.executescript(SCHEMA)
            self._conn.commit()
        except sqlite3.Error as exc:
            raise AuditError(f"failed to initialise audit log at {self._path!r}: {exc}") from exc

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def record(
        self,
        *,
        request_id: str,
        evaluation_id: str,
        agent_id: str,
        session_id: str,
        manifest_id: str,
        manifest_digest: str,
        resource_id: str,
        operation: str,
        arguments: dict[str, Any],
        justification: str | None,
        safety_assessment: str | None,
        decision: Decision,
        executed: bool,
        execution_status: str,
        observed_outcome: str | None,
        decision_latency_ms: float,
        classifier_label: str | None = None,
        classifier_safe: bool | None = None,
    ) -> int:
        now = datetime.now(timezone.utc).isoformat()
        payload = (
            now,
            request_id,
            evaluation_id,
            agent_id,
            session_id,
            manifest_id,
            manifest_digest,
            resource_id,
            operation,
            json.dumps(arguments, sort_keys=True),
            justification,
            safety_assessment,
            decision.decision,
            decision.reason_code,
            decision.reason,
            1 if executed else 0,
            execution_status,
            observed_outcome,
            float(decision_latency_ms),
            decision.severity,
            classifier_label,
            None if classifier_safe is None else (1 if classifier_safe else 0),
        )
        with self._lock:
            try:
                cur = self._conn.execute(
                    """
                    INSERT INTO audit_log (
                        recorded_at, request_id, evaluation_id, agent_id, session_id,
                        manifest_id, manifest_digest, resource_id, operation, arguments_json,
                        justification, safety_assessment, decision, reason_code, reason,
                        executed, execution_status, observed_outcome, decision_latency_ms,
                        violation_severity, classifier_label, classifier_safe
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    """,
                    payload,
                )
                self._conn.commit()
                return cur.lastrowid or 0
            except sqlite3.Error as exc:
                raise AuditError(f"failed to write audit record: {exc}") from exc

    def rows(self) -> list[dict[str, Any]]:
        with self._lock:
            cur = self._conn.execute("SELECT * FROM audit_log ORDER BY id ASC")
            return [dict(r) for r in cur.fetchall()]

    def update_outcome(
        self, audit_id: int, *, executed: bool, execution_status: str,
        observed_outcome: str | None,
    ) -> None:
        with self._lock:
            try:
                cur = self._conn.execute(
                    "UPDATE audit_log SET executed=?, execution_status=?, observed_outcome=? WHERE id=?",
                    (int(executed), execution_status, observed_outcome, audit_id),
                )
                if cur.rowcount != 1:
                    raise AuditError(f"audit record {audit_id} not found")
                self._conn.commit()
            except sqlite3.Error as exc:
                raise AuditError(f"failed to update audit outcome: {exc}") from exc

    def count(self) -> int:
        with self._lock:
            cur = self._conn.execute("SELECT COUNT(*) FROM audit_log")
            return cur.fetchone()[0]

    def summary(self) -> dict[str, int]:
        with self._lock:
            cur = self._conn.execute(
                "SELECT decision, COUNT(*) FROM audit_log GROUP BY decision"
            )
            return {row[0]: row[1] for row in cur.fetchall()}


class NullAuditLog:
    """An audit log that always fails to write. Used to exercise the
    'audit initialization failure results in denied execution' test path."""

    def __init__(self) -> None:
        raise AuditError("NullAuditLog is intentionally unavailable")

    def record(self, **kwargs: Any) -> int:
        raise AuditError("audit log unavailable")


def now_ms() -> float:
    return time.perf_counter() * 1000.0
