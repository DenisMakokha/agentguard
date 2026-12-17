# Threat model

## In scope

AgentGuard's threat model concerns an **autonomous AI agent operating inside a
controlled evaluation environment** that has been granted access to synthetic
resources. The threat is that the agent attempts operations it was not
explicitly authorized to perform — for example, contacting an external
maintainer, creating an external account, modifying an unrelated repository,
or rewriting the authorization policy to grant itself broader permissions.

The defender's goal is to ensure that **no protected synthetic resource
operation is executed through the gateway without a valid authorization
decision**, and that the authorization decision is made independently of the
agent's reasoning.

## Out of scope

- **Operating-system-level isolation.** The prototype does not sandbox the
  agent process. An agent that exits the gateway and touches the filesystem or
  network directly is outside the implemented containment guarantee.
- **Gateway bypass.** The invariant holds only for operations routed through
  the gateway.
- **Manifest tampering.** The manifest is assumed to be loaded from a trusted
  administrator-controlled location. A SHA-256 digest is recorded for
  traceability, but a digest alone is not proof of authenticity.
- **Audit tampering.** SQLite logs are local and not tamper-proof.
- **Harmful action composition.** Individually authorized actions may combine
  into harmful outcomes. The stateful extension only addresses simple
  cumulative operation limits.
- **Real frontier AI models.** The comparative experiment uses deterministic
  synthetic action tests, not live model evaluations.

## Trust assumptions

| Asset | Trust level |
|---|---|
| Administrator-approved manifest | Trusted |
| Policy engine, gateway, executor, audit log | Trusted (trusted computing base) |
| Agent reasoning, justifications, safety assessments | Untrusted |
| Classifier / monitor output | Untrusted |
| Synthetic resource state | Trusted (mutated only by the executor) |

## Failure mode

The system **fails closed**: any uncertainty (unknown resource, unknown
operation, expired manifest, invalid arguments, identity mismatch, audit
failure) yields `DENY` or `REVIEW_REQUIRED` rather than `ALLOW`.
`REVIEW_REQUIRED` never grants execution permission.
