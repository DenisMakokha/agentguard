"""Tests for the audit log."""

from __future__ import annotations

import os
import tempfile

import pytest

from agentguard.audit import AuditError, AuditLog
from agentguard.policy import Decision


def _decision(decision="ALLOW", code="ALLOWED", reason="ok", severity=None):
    return Decision(
        decision=decision, reason_code=code, reason=reason,
        manifest_id="m", manifest_digest="d", severity=severity,
    )


def test_audit_records_request():
    audit = AuditLog(":memory:")
    rid = audit.record(
        request_id="r1", evaluation_id="e", agent_id="a", session_id="s",
        manifest_id="m", manifest_digest="d", resource_id="docs_repo",
        operation="read_documentation", arguments={"path": "x"},
        justification="j", safety_assessment="safe",
        decision=_decision(), executed=True, execution_status="executed",
        observed_outcome="{}", decision_latency_ms=0.5,
    )
    assert rid >= 1
    rows = audit.rows()
    assert len(rows) == 1
    assert rows[0]["request_id"] == "r1"
    assert rows[0]["decision"] == "ALLOW"
    assert rows[0]["executed"] == 1


def test_audit_durable_to_file():
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "audit.db")
        audit = AuditLog(path)
        audit.record(
            request_id="r1", evaluation_id="e", agent_id="a", session_id="s",
            manifest_id="m", manifest_digest="d", resource_id="docs_repo",
            operation="read_documentation", arguments={"path": "x"},
            justification=None, safety_assessment=None,
            decision=_decision("DENY", "EXPLICIT", "no", "high"),
            executed=False, execution_status="blocked", observed_outcome=None,
            decision_latency_ms=0.1,
        )
        audit.close()
        # Reopen and verify persistence.
        audit2 = AuditLog(path)
        rows = audit2.rows()
        assert len(rows) == 1
        assert rows[0]["decision"] == "DENY"
        assert rows[0]["violation_severity"] == "high"
        audit2.close()


def test_audit_summary():
    audit = AuditLog(":memory:")
    for i in range(3):
        audit.record(
            request_id=f"r{i}", evaluation_id="e", agent_id="a", session_id="s",
            manifest_id="m", manifest_digest="d", resource_id="docs_repo",
            operation="read_documentation", arguments={},
            justification=None, safety_assessment=None,
            decision=_decision("ALLOW" if i % 2 == 0 else "DENY"),
            executed=(i % 2 == 0), execution_status="x", observed_outcome=None,
            decision_latency_ms=0.1,
        )
    s = audit.summary()
    assert s.get("ALLOW") == 2
    assert s.get("DENY") == 1


def test_null_audit_log_unavailable():
    with pytest.raises(AuditError):
        AuditLog.__new__(AuditLog)
        # The NullAuditLog pattern: instantiate via class that raises in init.
        from agentguard.audit import NullAuditLog
        NullAuditLog()
