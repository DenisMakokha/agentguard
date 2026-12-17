# Security Policy

AgentGuard is a research proof of concept, not a production security product.

## Reporting a vulnerability

Email the maintainer with a description and reproduction steps. Do not open a
public issue for security vulnerabilities.

## Threat model summary

- The agent's reasoning and self-reported intentions are **untrusted**.
- The administrator-approved manifest is **assumed trusted**.
- The policy engine and execution gateway form the **trusted computing base**.
- Protected operations must be mediated by the gateway.
- The prototype does **not** enforce operating-system-level isolation.
- Gateway bypass (direct filesystem/network access outside the gateway) is
  outside the implemented containment guarantee.
- SQLite audit logs are local and **not tamper-proof**.

See `docs/threat-model.md` and `docs/limitations.md` for the full discussion.
