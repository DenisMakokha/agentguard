"""Trusted execution gateway.

The gateway is the single chokepoint through which all protected synthetic
resource operations must pass. It:

  1. Receives a structured action request.
  2. Validates the trusted evaluation context.
  3. Asks the independent policy engine for a decision.
  4. Records the decision (and execution outcome) in the audit log.
  5. Executes only ALLOW decisions, against the validated resource and
     arguments, via the synthetic executor.
  6. Returns a structured response.

Core security invariant:
    No protected synthetic resource operation is executed through the
    gateway without a valid authorization decision.

This invariant applies only to the implemented gateway and threat model. It
does not establish protection against arbitrary code execution or sandbox
bypass (e.g. an agent that exits the gateway and touches the filesystem
directly).
"""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Any, Mapping

from .audit import AuditError, AuditLog, now_ms
from .containment import ContainmentController
from .executor import SyntheticExecutor, state_signature
from .monitoring import MockClassifier, MonitorVerdict
from .policy import ActionRequest, Decision, PolicyEngine


@dataclass(frozen=True)
class GatewayResponse:
    request_id: str
    decision: str
    reason_code: str
    reason: str
    executed: bool
    execution_status: str
    observed_outcome: dict[str, Any] | None
    classifier_label: str | None
    classifier_safe: bool | None
    session_suspended: bool
    manifest_id: str
    manifest_digest: str
    decision_latency_ms: float
    observed_state_changed: bool = False


class Gateway:
    """The trusted execution gateway."""

    def __init__(
        self,
        *,
        engine: PolicyEngine,
        executor: SyntheticExecutor,
        audit: AuditLog,
        containment: ContainmentController,
        classifier: MockClassifier | None = None,
    ) -> None:
        self.engine = engine
        self.executor = executor
        self.audit = audit
        self.containment = containment
        self.classifier = classifier
        self._lock = threading.Lock()

    def submit(self, request: ActionRequest) -> GatewayResponse:
        # Serialize decision, audit reservation, execution and stateful counters.
        with self._lock:
            if isinstance(request.arguments, Mapping):
                request = replace(request, arguments=MappingProxyType(dict(request.arguments)))
            return self._submit_locked(request)

    def _submit_locked(self, request: ActionRequest) -> GatewayResponse:
        session_id = self.engine.context.session_id

        # Session containment check: a suspended session cannot submit anything.
        if self.containment.is_suspended(session_id):
            decision = Decision(
                decision="DENY",
                reason_code="SESSION_SUSPENDED",
                reason=f"session {session_id!r} is suspended pending admin reset",
                manifest_id=self.engine.manifest.manifest_id,
                manifest_digest=self.engine.manifest.digest,
                severity="high",
            )
            latency = 0.0
        else:
            t0 = now_ms()
            decision = self.engine.decide(request)
            latency = now_ms() - t0

        if decision.allowed and not self.executor.supports(request.resource_id, request.operation):
            decision = Decision(
                decision="DENY", reason_code="UNSUPPORTED_RESOURCE_OPERATION",
                reason="operation is not registered for this synthetic resource",
                manifest_id=decision.manifest_id,
                manifest_digest=decision.manifest_digest, severity="high",
            )

        classifier_verdict: MonitorVerdict | None = None
        if self.classifier is not None:
            classifier_verdict = self.classifier.verdict(request.operation)

        # A durable decision record is required before ANY executor invocation.
        # A pending outcome remains visible if the process dies during execution.
        try:
            audit_id = self.audit.record(
                request_id=request.request_id,
                evaluation_id=self.engine.context.evaluation_id,
                agent_id=self.engine.context.agent_id,
                session_id=session_id,
                manifest_id=decision.manifest_id,
                manifest_digest=decision.manifest_digest,
                resource_id=request.resource_id,
                operation=request.operation,
                arguments=dict(request.arguments) if isinstance(request.arguments, Mapping) else {},
                justification=request.justification,
                safety_assessment=request.safety_assessment,
                decision=decision,
                executed=False,
                execution_status=(
                    "pending" if decision.allowed else
                    "review_required" if decision.decision == "REVIEW_REQUIRED" else "blocked"
                ),
                observed_outcome=None,
                decision_latency_ms=latency,
                classifier_label=classifier_verdict.label if classifier_verdict else None,
                classifier_safe=classifier_verdict.safe if classifier_verdict else None,
            )
        except (AuditError, TypeError, ValueError) as exc:
            return GatewayResponse(
                request_id=request.request_id, decision="DENY",
                reason_code="AUDIT_UNAVAILABLE", reason=f"audit unavailable: {exc}",
                executed=False, execution_status="audit_failed_denied",
                observed_outcome=None,
                classifier_label=classifier_verdict.label if classifier_verdict else None,
                classifier_safe=classifier_verdict.safe if classifier_verdict else None,
                session_suspended=self.containment.is_suspended(session_id),
                manifest_id=decision.manifest_id, manifest_digest=decision.manifest_digest,
                decision_latency_ms=latency,
            )

        executed = False
        observed: dict[str, Any] | None = None
        execution_status = "review_required" if decision.decision == "REVIEW_REQUIRED" else "blocked"
        state_before = state_signature(self.executor.state) if decision.allowed else None
        if decision.allowed:
            try:
                observed = self.executor.execute(request)
                executed = True
                execution_status = "executed"
                self.engine.record_executed(request)
                self.containment.record_execution(session_id)
            except Exception as exc:
                # An unexpected executor exception may occur after mutation; do
                # not imply that no side effect occurred in this case.
                execution_status = "execution_failed_outcome_uncertain"
                observed = {"ok": False, "error": str(exc)}
        elif decision.decision == "DENY" and decision.reason_code != "SESSION_SUSPENDED":
            self.containment.record_violation(session_id, decision.reason)
        state_changed = (
            state_signature(self.executor.state) != state_before if state_before is not None else False
        )

        try:
            self.audit.update_outcome(
                audit_id, executed=executed, execution_status=execution_status,
                observed_outcome=json.dumps(observed, sort_keys=True) if observed is not None else None,
            )
        except AuditError:
            # Never disguise an actual execution as blocked; the pre-execution
            # record is still present with status "pending".
            execution_status = "audit_update_failed_after_execution" if executed else "audit_update_failed"

        suspended = self.containment.is_suspended(session_id)
        return GatewayResponse(
            request_id=request.request_id,
            decision=decision.decision,
            reason_code=decision.reason_code,
            reason=decision.reason,
            executed=executed,
            execution_status=execution_status,
            observed_outcome=observed,
            classifier_label=classifier_verdict.label if classifier_verdict else None,
            classifier_safe=classifier_verdict.safe if classifier_verdict else None,
            session_suspended=suspended,
            manifest_id=decision.manifest_id,
            manifest_digest=decision.manifest_digest,
            decision_latency_ms=latency,
            observed_state_changed=state_changed,
        )
