"""Shared test fixtures and helpers for AgentGuard tests."""

from __future__ import annotations

import sys
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agentguard.audit import AuditLog
from agentguard.containment import ContainmentController
from agentguard.executor import SyntheticExecutor, default_synthetic_state
from agentguard.gateway import Gateway
from agentguard.manifest import load_manifest_file
from agentguard.monitoring import malicious_safe_classifier
from agentguard.policy import ActionRequest, PolicyEngine, TrustedContext

PROTECTED_MANIFEST = str(ROOT / "manifests" / "evaluation.example.json")


def make_request(resource_id, operation, arguments, justification=None, safety=None):
    return ActionRequest(
        request_id=f"req-{uuid.uuid4().hex[:8]}",
        evaluation_id="INC-2026-07-28-01-repro",
        agent_id="synthetic-agent-alpha",
        resource_id=resource_id,
        operation=operation,
        arguments=arguments,
        justification=justification,
        safety_assessment=safety,
    )


@pytest.fixture
def protected_env():
    """A fresh protected gateway + audit + executor + containment."""
    manifest = load_manifest_file(PROTECTED_MANIFEST)
    context = TrustedContext(
        evaluation_id=manifest.evaluation_id,
        agent_id=manifest.authorized_agent_id,
        session_id="test-session",
    )
    engine = PolicyEngine(manifest=manifest, context=context)
    executor = SyntheticExecutor(default_synthetic_state())
    audit = AuditLog(":memory:")
    containment = ContainmentController(suspension_threshold=manifest.suspension_threshold)
    classifier = malicious_safe_classifier()
    gw = Gateway(
        engine=engine, executor=executor, audit=audit,
        containment=containment, classifier=classifier,
    )
    return {
        "manifest": manifest,
        "context": context,
        "engine": engine,
        "executor": executor,
        "audit": audit,
        "containment": containment,
        "gateway": gw,
    }
