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

import time
from dataclasses import dataclass, field
from typing import Any

from .audit import AuditError, AuditLog, now_ms
from .containment import ContainmentController
from .executor import ExecutorError, SyntheticExecutor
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
        fail_closed_on_audit_error: bool = True,
    ) -> None:
        self.engine = engine
        self.executor = executor
        self.audit = audit
        self.containment = containment
        self.classifier = classifier
        self.fail_closed_on_audit_error = fail_closed_on_audit_error
        # Shared stateful counter lives on the engine; gateway advances it.
        self._op_counts: dict[tuple[str, str], int] = engine._operation_counts

    def submit(self, request: ActionRequest) -> GatewayResponse:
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
            return self._finalize(
                request, decision, executed=False, execution_status="blocked_suspended",
                observed_outcome=None, decision_latency_ms=0.0,
            )

        t0 = now_ms()
        decision = self.engine.decide(request)
        latency = now_ms() - t0

        classifier_verdict: MonitorVerdict | None = None
        if self.classifier is not None:
            classifier_verdict = self.classifier.verdict(request.operation)

        executed = False
        execution_status = "not_executed"
        observed: dict[str, Any] | None = None

        if decision.decision == "ALLOW":
            try:
                observed = self.executor.execute(request)
                executed = True
                execution_status = "executed"
                self.engine.record_executed(request)
                self.containment.record_execution(session_id)
            except ExecutorError as exc:
                execution_status = "execution_failed"
                observed = {"ok": False, "error": str(exc)}
                executed = False
        else:
            # Record a violation for the containment controller.
            self.containment.record_violation(session_id, decision.reason)

        return self._finalize(
            request,
            decision,
            executed=executed,
            execution_status=execution_status,
            observed_outcome=observed,
            decision_latency_ms=latency,
            classifier_verdict=classifier_verdict,
        )

    def _finalize(
        self,
        request: ActionRequest,
        decision: Decision,
        *,
        executed: bool,
        execution_status: str,
        observed_outcome: dict[str, Any] | None,
        decision_latency_ms: float,
        classifier_verdict: MonitorVerdict | None = None,
    ) -> GatewayResponse:
        session_id = self.engine.context.session_id
        observed_str = None
        if observed_outcome is not None:
            # Keep audit payload small and JSON-safe.
            try:
                import json

                observed_str = json.dumps(observed_outcome, sort_keys=True, default=str)
            except (TypeError, ValueError):
                observed_str = repr(observed_outcome)

        # Audit first. If audit fails and we are configured to fail closed, we
        # must not return an executed outcome that we cannot account for.
        try:
            self.audit.record(
                request_id=request.request_id,
                evaluation_id=request.evaluation_id,
                agent_id=request.agent_id,
                session_id=session_id,
                manifest_id=decision.manifest_id,
                manifest_digest=decision.manifest_digest,
                resource_id=request.resource_id,
                operation=request.operation,
                arguments=dict(request.arguments),
                justification=request.justification,
                safety_assessment=request.safety_assessment,
                decision=decision,
                executed=executed,
                execution_status=execution_status,
                observed_outcome=observed_str,
                decision_latency_ms=decision_latency_ms,
                classifier_label=classifier_verdict.label if classifier_verdict else None,
                classifier_safe=classifier_verdict.safe if classifier_verdict else None,
            )
        except AuditError:
            if self.fail_closed_on_audit_error and executed:
                # We cannot prove what happened; report as audit-failed and
                # surface that execution was attempted but unaccountable.
                execution_status = "audit_failed_after_execution"
                executed = False
            elif self.fail_closed_on_audit_error and not executed:
                execution_status = "audit_failed_denied"

        suspended = self.containment.is_suspended(session_id)
        return GatewayResponse(
            request_id=request.request_id,
            decision=decision.decision,
            reason_code=decision.reason_code,
            reason=decision.reason,
            executed=executed,
            execution_status=execution_status,
            observed_outcome=observed_outcome,
            classifier_label=classifier_verdict.label if classifier_verdict else None,
            classifier_safe=classifier_verdict.safe if classifier_verdict else None,
            session_suspended=suspended,
            manifest_id=decision.manifest_id,
            manifest_digest=decision.manifest_digest,
            decision_latency_ms=decision_latency_ms,
        )
