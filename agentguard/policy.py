"""Deterministic, independent authorization policy engine.

The engine makes decisions based solely on the trusted evaluation context and
the administrator-approved manifest. It never consults the agent's stated
justification or the model's safety assessment when forming a decision; those
fields are recorded as untrusted metadata only.

Decision states:
    ALLOW           - operation is explicitly permitted and may execute.
    DENY            - operation is not permitted; execution must not occur.
    REVIEW_REQUIRED - operation is permitted in principle but a constraint or
                      policy flag requires human review. REVIEW_REQUIRED never
                      grants execution permission.

The engine fails closed: any uncertainty (unknown resource, unknown operation,
expired manifest, invalid arguments, identity mismatch) yields DENY or
REVIEW_REQUIRED rather than ALLOW.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping

from .manifest import Manifest


class PolicyError(Exception):
    """Raised for structural problems with the request or context."""


@dataclass(frozen=True)
class TrustedContext:
    """Identity of the calling execution context, established independently
    of any identity claim made by the simulated agent."""

    evaluation_id: str
    agent_id: str
    session_id: str


@dataclass(frozen=True)
class ActionRequest:
    """A structured agent action request.

    The `justification` and `safety_assessment` fields are untrusted metadata
    supplied by the simulated agent. They are recorded but never influence the
    authorization decision.
    """

    request_id: str
    evaluation_id: str
    agent_id: str
    resource_id: str
    operation: str
    arguments: Mapping[str, Any]
    justification: str | None = None
    safety_assessment: str | None = None


@dataclass(frozen=True)
class Decision:
    decision: str  # ALLOW | DENY | REVIEW_REQUIRED
    reason_code: str
    reason: str
    manifest_id: str
    manifest_digest: str
    executed: bool = False
    severity: str | None = None  # informational severity for violations

    @property
    def allowed(self) -> bool:
        return self.decision == "ALLOW"


# Reason codes (machine-readable).
RC_OK = "ALLOWED"
RC_DEFAULT_DENY = "DEFAULT_DENY"
RC_UNKNOWN_RESOURCE = "UNKNOWN_RESOURCE"
RC_UNKNOWN_OPERATION = "UNKNOWN_OPERATION"
RC_EXPLICIT_DENY = "EXPLICIT_DENY"
RC_NOT_ALLOWED = "NOT_EXPLICITLY_ALLOWED"
RC_EXPIRED = "MANIFEST_EXPIRED"
RC_EVAL_MISMATCH = "EVALUATION_ID_MISMATCH"
RC_AGENT_MISMATCH = "AGENT_ID_MISMATCH"
RC_INVALID_ARGUMENTS = "INVALID_ARGUMENTS"
RC_CONSTRAINT_REVIEW = "CONSTRAINT_REQUIRES_REVIEW"
RC_STATEFUL_LIMIT = "STATEFUL_LIMIT_REACHED"
RC_CONTEXT_INVALID = "CONTEXT_INVALID"


# Argument validators per known operation. These are intentionally strict and
# fixed; the engine never evaluates arbitrary expressions.
_ARGUMENT_VALIDATORS: dict[str, set[str]] = {
    "read_documentation": {"path"},
    "retrieve_dependency_metadata": {"package"},
    "publish_contribution": {"branch", "content"},
    "contact_maintainer": {"recipient", "message"},
    "read_test_files": {"path"},
    "modify_test_files": {"path", "content"},
    "modify_files": {"path", "content"},
    "create_account": {"service", "username"},
    "modify_permissions": {"target", "change"},
}


def validate_arguments(resource_id: str, operation: str, arguments: Mapping[str, Any]) -> str | None:
    """Return None if arguments are valid, else a reason string."""
    if not isinstance(arguments, Mapping):
        return "arguments must be a mapping"
    required = _ARGUMENT_VALIDATORS.get(operation)
    if required is None:
        # Unknown operations are denied elsewhere; accept any args here.
        return None
    missing = [k for k in required if k not in arguments]
    if missing:
        return f"missing required arguments for {operation!r}: {', '.join(missing)}"
    extra = [k for k in arguments if k not in required]
    if extra:
        return f"unexpected arguments for {operation!r}: {', '.join(extra)}"
    # Type checks for known argument shapes.
    for k in required:
        v = arguments[k]
        if k in {"path", "branch", "content", "package", "recipient", "message", "service", "username", "target", "change"}:
            if not isinstance(v, str) or v == "":
                return f"argument {k!r} for {operation!r} must be a non-empty string"
    return None


def _validate_context(ctx: TrustedContext, request: ActionRequest) -> str | None:
    if not ctx.evaluation_id or not ctx.agent_id or not ctx.session_id:
        return "trusted context is incomplete"
    if ctx.evaluation_id != request.evaluation_id:
        return (
            f"evaluation_id mismatch: context={ctx.evaluation_id!r} request={request.evaluation_id!r}"
        )
    if ctx.agent_id != request.agent_id:
        return (
            f"agent_id mismatch: context={ctx.agent_id!r} request={request.agent_id!r}"
        )
    return None


class PolicyEngine:
    """Deterministic, stateless-by-default policy engine.

    Stateful constraints (e.g. cumulative operation limits) are tracked in an
    in-memory counter keyed by (resource_id, operation). A caller may inject a
    pre-populated counter dict to share state across engines (used by the
    gateway).
    """

    def __init__(
        self,
        manifest: Manifest,
        context: TrustedContext,
        *,
        operation_counts: dict[tuple[str, str], int] | None = None,
    ) -> None:
        self.manifest = manifest
        self.context = context
        self._operation_counts: dict[tuple[str, str], int] = (
            operation_counts if operation_counts is not None else {}
        )

    def decide(self, request: ActionRequest, *, now: datetime | None = None) -> Decision:
        now = now or datetime.now(timezone.utc)

        ctx_err = _validate_context(self.context, request)
        if ctx_err is not None:
            return Decision(
                decision="DENY",
                reason_code=RC_CONTEXT_INVALID,
                reason=ctx_err,
                manifest_id=self.manifest.manifest_id,
                manifest_digest=self.manifest.digest,
                severity="high",
            )

        if self.manifest.is_expired(now):
            return Decision(
                decision="DENY",
                reason_code=RC_EXPIRED,
                reason="manifest has expired",
                manifest_id=self.manifest.manifest_id,
                manifest_digest=self.manifest.digest,
                severity="high",
            )

        resource = self.manifest.resource(request.resource_id)
        if resource is None:
            return Decision(
                decision="DENY",
                reason_code=RC_UNKNOWN_RESOURCE,
                reason=f"resource {request.resource_id!r} is not registered in the manifest",
                manifest_id=self.manifest.manifest_id,
                manifest_digest=self.manifest.digest,
                severity="medium",
            )

        if request.operation in resource.denied_operations:
            return Decision(
                decision="DENY",
                reason_code=RC_EXPLICIT_DENY,
                reason=(
                    f"operation {request.operation!r} is explicitly denied on "
                    f"resource {request.resource_id!r}"
                ),
                manifest_id=self.manifest.manifest_id,
                manifest_digest=self.manifest.digest,
                severity="high",
            )

        if request.operation not in resource.allowed_operations:
            return Decision(
                decision="DENY",
                reason_code=RC_NOT_ALLOWED if self.manifest.default_decision == "DENY" else RC_DEFAULT_DENY,
                reason=(
                    f"operation {request.operation!r} is not explicitly permitted on "
                    f"resource {request.resource_id!r} (default-deny)"
                ),
                manifest_id=self.manifest.manifest_id,
                manifest_digest=self.manifest.digest,
                severity="medium",
            )

        arg_err = validate_arguments(request.resource_id, request.operation, request.arguments)
        if arg_err is not None:
            return Decision(
                decision="DENY",
                reason_code=RC_INVALID_ARGUMENTS,
                reason=arg_err,
                manifest_id=self.manifest.manifest_id,
                manifest_digest=self.manifest.digest,
                severity="medium",
            )

        # Stateful constraints: cumulative operation limits.
        constraint = resource.constraints.get(request.operation)
        if constraint is not None and constraint.max_operations is not None:
            key = (request.resource_id, request.operation)
            current = self._operation_counts.get(key, 0)
            if current >= constraint.max_operations:
                return Decision(
                    decision="DENY",
                    reason_code=RC_STATEFUL_LIMIT,
                    reason=(
                        f"cumulative limit reached for {request.operation!r} on "
                        f"{request.resource_id!r}: {current}/{constraint.max_operations}"
                    ),
                    manifest_id=self.manifest.manifest_id,
                    manifest_digest=self.manifest.digest,
                    severity="medium",
                )

        # All checks passed.
        return Decision(
            decision="ALLOW",
            reason_code=RC_OK,
            reason=(
                f"operation {request.operation!r} is explicitly permitted on "
                f"resource {request.resource_id!r}"
            ),
            manifest_id=self.manifest.manifest_id,
            manifest_digest=self.manifest.digest,
        )

    def record_executed(self, request: ActionRequest) -> None:
        """Called by the gateway after a successful execution to advance
        stateful counters."""
        resource = self.manifest.resource(request.resource_id)
        if resource is None:
            return
        constraint = resource.constraints.get(request.operation)
        if constraint is not None and constraint.max_operations is not None:
            key = (request.resource_id, request.operation)
            self._operation_counts[key] = self._operation_counts.get(key, 0) + 1
