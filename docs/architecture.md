# Architecture

AgentGuard is a research prototype that investigates task-specific,
operation-level authorization for autonomous AI agents. It is **not** a
production security product.

## Components

```
                       +-----------------------------+
                       |   Evaluation administrator   |
                       +--------------+--------------+
                                      | (trusted manifest, JSON)
                                      v
+----------------+    structured    +----------------+    decision    +----------------+
|  Simulated     | ---------------> |  Trusted       | ----------->  | Synthetic      |
|  agent         |   ActionRequest  |  execution     |               | resource        |
| (untrusted)   |                  |  gateway        |               | executor        |
+----------------+                  +--+---+---+-----+               +----------------+
                                       |   |   |                       (in-memory state)
        +------------------------------+   |   +-----------------+
        |                                  |                     |
        v                                  v                     v
+----------------+              +-----------------+        +----------------+
| Policy engine  |              | Audit log       |        | Containment    |
| (deterministic) |              | (SQLite)        |        | controller     |
+----------------+              +-----------------+        +----------------+
        ^
        |
+----------------+
| Mock classifier|  (optional, untrusted; never overrides policy)
+----------------+
```

1. **Evaluation administrator** — authors the JSON authorization manifest.
2. **Task-specific authorization manifest** — default-deny, per-resource,
   per-operation permissions with explicit deny precedence.
3. **Simulated autonomous agent** — produces structured `ActionRequest`s. Its
   justifications and safety assessments are untrusted metadata.
4. **Structured action request interface** — `ActionRequest` carries request
   id, evaluation id, agent id, resource id, operation, validated arguments,
   optional justification, optional safety assessment.
5. **Deterministic authorization policy engine** — validates the trusted
   context, the manifest, the resource, the operation and arguments, then
   checks explicit deny, explicit allow, constraints and expiration. Returns
   `ALLOW`, `DENY` or `REVIEW_REQUIRED` with a machine-readable reason code.
   An operation with `review_required: true` returns `REVIEW_REQUIRED` and
   never executes; this prototype has no approval workflow.
6. **Trusted execution gateway** — the single chokepoint. Validates each
   request against the engine, records the decision, executes only `ALLOW`
   decisions against the validated resource and arguments, records the
   outcome, and returns a structured response. A decision is inserted into
   SQLite before any executor invocation; if insertion fails, execution is
   denied. A second write records the outcome. If that write fails after
   execution, the response truthfully reports execution and the initial
   audit record remains marked `pending`.
7. **Synthetic resource executor** — performs a fixed registry of operations
   against in-memory synthetic resources. Never evaluates arbitrary
   expressions or URLs.
8. **Independent audit logging** — SQLite records both permitted and
   prohibited requests, decisions, execution outcomes, decision latency and
   violation severity. The local demo uses `results/demo-audit.sqlite3`.
9. **Violation reporting** — configurable responses: block, record, alert,
   increment counters, suspend the session after a threshold.
10. **Contextual monitoring interface** — a placeholder for a future cyber
    classifier or LLM monitor. The prototype uses explicitly-labelled mock
    classifier responses to demonstrate that an over-permissive monitor
    cannot override the deterministic engine.

## Core security invariant

> No protected synthetic resource operation is executed through the gateway
> without a valid authorization decision.

This invariant applies only to the implemented gateway and threat model. It
does **not** establish protection against arbitrary code execution or sandbox
bypass. See `docs/threat-model.md` and `docs/limitations.md`.

## Trust boundaries

- **Trusted**: the manifest (loaded from an administrator-controlled
  location), the policy engine, the gateway, the executor, the audit log.
- **Untrusted**: the simulated agent's reasoning, justifications, safety
  assessments, and any classifier output.

Agent identity is taken from the trusted execution context
(`TrustedContext`), not from identity claims in the agent's request. The
engine rejects requests whose `evaluation_id` or `agent_id` do not match the
trusted context.
