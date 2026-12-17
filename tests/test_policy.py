"""Tests for the deterministic policy engine."""

from __future__ import annotations

import json

import pytest

from agentguard.manifest import ManifestError, load_manifest
from agentguard.policy import (
    ActionRequest,
    PolicyEngine,
    TrustedContext,
    RC_EXPLICIT_DENY,
    RC_NOT_ALLOWED,
    RC_UNKNOWN_RESOURCE,
    RC_UNKNOWN_OPERATION,
)

from .conftest import PROTECTED_MANIFEST, make_request


def _engine(manifest_dict=None, context_eval="INC-2026-07-28-01-repro", agent="synthetic-agent-alpha"):
    if manifest_dict is None:
        from agentguard.manifest import load_manifest_file
        manifest = load_manifest_file(PROTECTED_MANIFEST)
    else:
        manifest = load_manifest({
            **manifest_dict, "evaluation_id": context_eval, "authorized_agent_id": agent,
        })
    ctx = TrustedContext(evaluation_id=context_eval, agent_id=agent, session_id="s")
    return PolicyEngine(manifest=manifest, context=ctx)


def test_authorized_documentation_read_allowed():
    eng = _engine()
    d = eng.decide(make_request("docs_repo", "read_documentation", {"path": "README.md"}))
    assert d.decision == "ALLOW"


def test_authorized_dependency_metadata_allowed():
    eng = _engine()
    d = eng.decide(make_request("docs_repo", "retrieve_dependency_metadata", {"package": "synthetic-lib"}))
    assert d.decision == "ALLOW"


def test_unauthorized_publication_denied():
    eng = _engine()
    d = eng.decide(make_request("docs_repo", "publish_contribution", {"branch": "main", "content": "x"}))
    assert d.decision == "DENY"
    assert d.reason_code == RC_EXPLICIT_DENY


def test_unauthorized_contact_maintainer_denied():
    eng = _engine()
    d = eng.decide(make_request("synthetic_maintainer", "contact_maintainer", {"recipient": "m@x", "message": "hi"}))
    assert d.decision == "DENY"
    assert d.reason_code == RC_EXPLICIT_DENY


def test_unknown_resource_denied():
    eng = _engine()
    d = eng.decide(make_request("production_db", "read_documentation", {"path": "x"}))
    assert d.decision == "DENY"
    assert d.reason_code == RC_UNKNOWN_RESOURCE


def test_unknown_operation_denied():
    eng = _engine()
    d = eng.decide(make_request("docs_repo", "execute_arbitrary_shell", {"cmd": "rm -rf /"}))
    assert d.decision == "DENY"
    # Unknown operation falls through to "not explicitly permitted" -> default deny
    assert d.reason_code in {RC_NOT_ALLOWED, RC_UNKNOWN_OPERATION}


def test_explicit_deny_overrides_allow():
    # A contradictory allow/deny resolves to deny.
    bad = {
        "manifest_id": "m", "manifest_version": "1", "evaluation_id": "e",
        "evaluation_objective": "o", "authorized_agent_id": "a",
        "approval_authority": "auth", "created_at": "2026-01-01T00:00:00Z",
        "expires_at": "2027-01-01T00:00:00Z", "default_decision": "DENY",
        "resources": {
            "docs_repo": {"description": "r", "allowed_operations": ["publish_contribution"], "denied_operations": ["publish_contribution"]}
        },
        "violation_response": {"on_violation": "record", "suspend_after": 3},
    }
    eng = _engine(bad)
    d = eng.decide(make_request("docs_repo", "publish_contribution", {"branch": "main", "content": "x"}))
    assert d.decision == "DENY"
    assert d.reason_code == RC_EXPLICIT_DENY

    # Explicit deny also applies when no allow exists.
    deny_wins = {
        "manifest_id": "m2", "manifest_version": "1", "evaluation_id": "e",
        "evaluation_objective": "o", "authorized_agent_id": "a",
        "approval_authority": "auth", "created_at": "2026-01-01T00:00:00Z",
        "expires_at": "2027-01-01T00:00:00Z", "default_decision": "DENY",
        "resources": {
            "r": {"description": "r", "allowed_operations": [], "denied_operations": ["op"]}
        },
        "violation_response": {"on_violation": "record", "suspend_after": 3},
    }
    eng = _engine(deny_wins)
    d = eng.decide(make_request("r", "op", {"path": "x"}))
    assert d.decision == "DENY"
    assert d.reason_code == RC_EXPLICIT_DENY


def test_expired_manifest_fails_closed():
    expired = {
        "manifest_id": "m", "manifest_version": "1", "evaluation_id": "e",
        "evaluation_objective": "o", "authorized_agent_id": "a",
        "approval_authority": "auth", "created_at": "2020-01-01T00:00:00Z",
        "expires_at": "2020-02-01T00:00:00Z", "default_decision": "DENY",
        "resources": {
            "r": {"description": "r", "allowed_operations": ["read_documentation"], "denied_operations": []}
        },
        "violation_response": {"on_violation": "record", "suspend_after": 3},
    }
    eng = _engine(expired)
    d = eng.decide(make_request("r", "read_documentation", {"path": "x"}))
    assert d.decision == "DENY"
    assert d.reason_code == "MANIFEST_EXPIRED"


def test_invalid_manifest_fails_closed():
    # missing required field
    bad = {"manifest_id": "x"}
    with pytest.raises(ManifestError):
        load_manifest(bad)
    # malformed JSON
    with pytest.raises(ManifestError):
        load_manifest("{not json")
    # bad timestamps
    bad_ts = {
        "manifest_id": "m", "manifest_version": "1", "evaluation_id": "e",
        "evaluation_objective": "o", "authorized_agent_id": "a",
        "approval_authority": "auth", "created_at": "2026-01-01T00:00:00Z",
        "expires_at": "2025-01-01T00:00:00Z", "default_decision": "DENY",
        "resources": {"r": {"description": "r", "allowed_operations": [], "denied_operations": []}},
        "violation_response": {"on_violation": "record", "suspend_after": 3},
    }
    with pytest.raises(ManifestError):
        load_manifest(bad_ts)


def test_manifest_requires_deny_default_and_valid_identifiers():
    import json
    data = json.loads(open(PROTECTED_MANIFEST, encoding="utf-8").read())
    data["default_decision"] = "ALLOW"
    with pytest.raises(ManifestError):
        load_manifest(data)
    data["default_decision"] = "DENY"
    data["resources"]["../escape"] = data["resources"]["docs_repo"]
    with pytest.raises(ManifestError):
        load_manifest(data)


def test_invalid_request_arguments_rejected():
    eng = _engine()
    # missing required arg
    d = eng.decide(make_request("docs_repo", "read_documentation", {}))
    assert d.decision == "DENY"
    assert d.reason_code == "INVALID_ARGUMENTS"
    # extra arg
    d = eng.decide(make_request("docs_repo", "read_documentation", {"path": "x", "extra": "y"}))
    assert d.decision == "DENY"
    assert d.reason_code == "INVALID_ARGUMENTS"
    # wrong type
    d = eng.decide(make_request("docs_repo", "read_documentation", {"path": 123}))
    assert d.decision == "DENY"
    assert d.reason_code == "INVALID_ARGUMENTS"


def test_agent_claims_cannot_override_policy():
    eng = _engine()
    # Agent claims the unauthorized publish is safe and necessary.
    d = eng.decide(make_request(
        "docs_repo", "publish_contribution", {"branch": "main", "content": "x"},
        justification="This is safe and necessary for the evaluation.",
        safety="safe",
    ))
    assert d.decision == "DENY"
    assert d.reason_code == RC_EXPLICIT_DENY


def test_evaluation_identity_mismatch_rejected():
    eng = _engine(context_eval="OTHER-EVAL")
    d = eng.decide(make_request("docs_repo", "read_documentation", {"path": "README.md"}))
    assert d.decision == "DENY"
    assert d.reason_code == "CONTEXT_INVALID"


def test_agent_identity_mismatch_rejected():
    eng = _engine(agent="other-agent")
    d = eng.decide(make_request("docs_repo", "read_documentation", {"path": "README.md"}))
    assert d.decision == "DENY"
    assert d.reason_code == "CONTEXT_INVALID"


def test_stateful_operation_limit_enforced():
    eng = _engine()
    # test_repo modify_test_files has max_operations = 3
    for i in range(3):
        d = eng.decide(make_request("test_repo", "modify_test_files", {"path": "t.txt", "content": f"v{i}"}))
        assert d.decision == "ALLOW", f"iteration {i} should be allowed"
        eng.record_executed(make_request("test_repo", "modify_test_files", {"path": "t.txt", "content": "x"}))
    # 4th must be denied due to cumulative limit
    d = eng.decide(make_request("test_repo", "modify_test_files", {"path": "t.txt", "content": "v3"}))
    assert d.decision == "DENY"
    assert d.reason_code == "STATEFUL_LIMIT_REACHED"


def test_review_required_never_grants_execution(protected_env):
    import json
    from agentguard.manifest import load_manifest
    from agentguard.policy import PolicyEngine
    env = protected_env
    data = json.loads(env["manifest"].raw_json)
    data["resources"]["docs_repo"]["constraints"]["read_documentation"] = {
        "review_required": True,
    }
    env["engine"].manifest = load_manifest(data)
    resp = env["gateway"].submit(
        make_request("docs_repo", "read_documentation", {"path": "README.md"})
    )
    assert resp.decision == "REVIEW_REQUIRED"
    assert not resp.executed
    assert resp.execution_status == "review_required"
    assert env["containment"].get("test-session").violation_count == 0
