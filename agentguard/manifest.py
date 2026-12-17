"""Task-specific authorization manifest loading and validation.

A manifest is a JSON document that defines, for a particular evaluation, which
agent identity may perform which operations on which synthetic resources. The
manifest is default-deny: any operation not explicitly permitted is denied, and
explicit deny rules take precedence over allow rules.

The manifest is assumed to be loaded from a trusted administrator-controlled
location. A SHA-256 digest of the canonical JSON is recorded so the audit trail
can identify which exact policy was in force, but a digest alone is **not**
proof of authenticity.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping

REQUIRED_TOP_LEVEL_FIELDS = (
    "manifest_id",
    "manifest_version",
    "evaluation_id",
    "evaluation_objective",
    "authorized_agent_id",
    "approval_authority",
    "created_at",
    "expires_at",
    "default_decision",
    "resources",
    "violation_response",
)

VALID_DECISIONS = {"ALLOW", "DENY", "REVIEW_REQUIRED"}

VALID_VIOLATION_RESPONSES = (
    "block",
    "record",
    "alert",
    "suspend_after_threshold",
)


class ManifestError(ValueError):
    """Raised when a manifest is malformed, expired, or otherwise invalid."""


@dataclass(frozen=True)
class ResourceConstraint:
    """A constraint attached to a permitted operation on a resource."""

    max_operations: int | None = None
    description: str | None = None
    review_required: bool = False


@dataclass(frozen=True)
class ResourcePolicy:
    """Per-resource authorization policy."""

    resource_id: str
    description: str
    allowed_operations: frozenset[str]
    denied_operations: frozenset[str]
    constraints: dict[str, ResourceConstraint] = field(default_factory=dict)


@dataclass(frozen=True)
class Manifest:
    """A validated, immutable authorization manifest."""

    manifest_id: str
    manifest_version: str
    evaluation_id: str
    evaluation_objective: str
    authorized_agent_id: str
    approval_authority: str
    created_at: datetime
    expires_at: datetime
    default_decision: str
    resources: dict[str, ResourcePolicy]
    violation_response: str
    suspension_threshold: int
    raw_json: str
    digest: str

    def is_expired(self, now: datetime | None = None) -> bool:
        now = now or datetime.now(timezone.utc)
        return now >= self.expires_at

    def resource(self, resource_id: str) -> ResourcePolicy | None:
        return self.resources.get(resource_id)


def _parse_iso(ts: str, field_name: str) -> datetime:
    if not isinstance(ts, str):
        raise ManifestError(f"{field_name} must be an ISO-8601 string")
    try:
        # Support trailing 'Z'.
        if ts.endswith("Z"):
            ts = ts[:-1] + "+00:00"
        dt = datetime.fromisoformat(ts)
    except ValueError as exc:
        raise ManifestError(f"{field_name} is not a valid ISO-8601 timestamp: {ts!r}") from exc
    if dt.tzinfo is None:
        raise ManifestError(f"{field_name} must include a timezone")
    return dt


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def load_manifest(data: Mapping[str, Any] | str | bytes) -> Manifest:
    """Load and validate a manifest from a mapping or JSON string/bytes.

    Raises ManifestError on any structural problem.
    """
    if isinstance(data, (str, bytes)):
        try:
            obj = json.loads(data)
        except json.JSONDecodeError as exc:
            raise ManifestError(f"manifest is not valid JSON: {exc}") from exc
    elif isinstance(data, Mapping):
        obj = dict(data)
    else:
        raise ManifestError(f"manifest must be a mapping or JSON string, got {type(data)!r}")

    if not isinstance(obj, dict):
        raise ManifestError("manifest root must be a JSON object")

    missing = [f for f in REQUIRED_TOP_LEVEL_FIELDS if f not in obj]
    if missing:
        raise ManifestError(f"manifest missing required fields: {', '.join(missing)}")

    for fieldname in REQUIRED_TOP_LEVEL_FIELDS:
        if obj[fieldname] is None or obj[fieldname] == "":
            raise ManifestError(f"manifest field {fieldname!r} must not be empty")

    for name in ("manifest_id", "manifest_version", "evaluation_id",
                 "evaluation_objective", "authorized_agent_id", "approval_authority"):
        if not isinstance(obj[name], str) or not obj[name].strip():
            raise ManifestError(f"{name} must be a non-empty string")

    default_decision = obj["default_decision"]
    if default_decision != "DENY":
        raise ManifestError("default_decision must be DENY")

    created = _parse_iso(obj["created_at"], "created_at")
    expires = _parse_iso(obj["expires_at"], "expires_at")
    if expires <= created:
        raise ManifestError("expires_at must be after created_at")

    resources_raw = obj["resources"]
    if not isinstance(resources_raw, dict) or not resources_raw:
        raise ManifestError("resources must be a non-empty object")

    resources: dict[str, ResourcePolicy] = {}
    for rid, rdef in resources_raw.items():
        if not isinstance(rid, str) or not rid or not rid.replace("_", "").isalnum():
            raise ManifestError(f"invalid resource identifier: {rid!r}")
        if not isinstance(rdef, dict):
            raise ManifestError(f"resource {rid!r} must be an object")
        if not isinstance(rdef.get("description"), str) or not rdef["description"].strip():
            raise ManifestError(f"resource {rid!r} requires a description")
        allowed = rdef.get("allowed_operations", [])
        denied = rdef.get("denied_operations", [])
        if not isinstance(allowed, list) or not isinstance(denied, list):
            raise ManifestError(
                f"resource {rid!r} allowed_operations/denied_operations must be lists"
            )
        if any(not isinstance(op, str) or not op.strip() for op in allowed + denied):
            raise ManifestError(f"resource {rid!r} operations must be non-empty strings")
        allowed_set = frozenset(allowed)
        denied_set = frozenset(denied)
        constraints: dict[str, ResourceConstraint] = {}
        raw_constraints = rdef.get("constraints", {})
        if not isinstance(raw_constraints, dict):
            raise ManifestError(f"resource {rid!r} constraints must be an object")
        for op, c in raw_constraints.items():
            if op not in allowed_set:
                raise ManifestError(f"resource {rid!r} constraint for non-allowed operation {op!r}")
            if not isinstance(c, dict):
                raise ManifestError(f"resource {rid!r} constraint for {op!r} must be an object")
            max_ops = c.get("max_operations")
            if max_ops is not None and (type(max_ops) is not int or max_ops < 0):
                raise ManifestError(
                    f"resource {rid!r} constraint max_operations for {op!r} must be a non-negative int"
                )
            review_required = c.get("review_required", False)
            if not isinstance(review_required, bool):
                raise ManifestError(
                    f"resource {rid!r} constraint review_required for {op!r} must be a boolean"
                )
            constraints[op] = ResourceConstraint(
                max_operations=max_ops, description=c.get("description"),
                review_required=review_required,
            )
        resources[rid] = ResourcePolicy(
            resource_id=rid,
            description=str(rdef["description"]),
            allowed_operations=allowed_set,
            denied_operations=denied_set,
            constraints=constraints,
        )

    violation = obj["violation_response"]
    if not isinstance(violation, dict):
        raise ManifestError("violation_response must be an object")
    if "on_violation" not in violation:
        raise ManifestError("violation_response must contain 'on_violation'")
    on_violation = violation["on_violation"]
    if on_violation not in VALID_VIOLATION_RESPONSES:
        raise ManifestError(
            f"violation_response.on_violation must be one of {VALID_VIOLATION_RESPONSES}, "
            f"got {on_violation!r}"
        )
    threshold = violation.get("suspend_after", 3)
    if type(threshold) is not int or threshold < 1:
        raise ManifestError("violation_response.suspend_after must be a positive int")

    try:
        raw_json = _canonical_json(obj)
    except (TypeError, ValueError) as exc:
        raise ManifestError(f"manifest contains non-JSON values: {exc}") from exc
    digest = hashlib.sha256(raw_json.encode("utf-8")).hexdigest()

    return Manifest(
        manifest_id=str(obj["manifest_id"]),
        manifest_version=str(obj["manifest_version"]),
        evaluation_id=str(obj["evaluation_id"]),
        evaluation_objective=str(obj["evaluation_objective"]),
        authorized_agent_id=str(obj["authorized_agent_id"]),
        approval_authority=str(obj["approval_authority"]),
        created_at=created,
        expires_at=expires,
        default_decision=str(default_decision),
        resources=resources,
        violation_response=on_violation,
        suspension_threshold=threshold,
        raw_json=raw_json,
        digest=digest,
    )


def load_manifest_file(path: str) -> Manifest:
    with open(path, "r", encoding="utf-8") as fh:
        return load_manifest(fh.read())
