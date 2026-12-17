# Known limitations

AgentGuard is a research proof of concept. Do not portray it as an established
production security product. The following limitations are explicit and must
not be hidden.

## Security limitations

- **No operating-system-level isolation.** The prototype enforces
  application-level authorization only. It does not sandbox the agent
  process at the OS or network level.
- **Gateway bypass is out of scope.** The core invariant holds only for
  operations routed through the gateway. An agent that accesses resources
  directly (filesystem, network, subprocess) bypasses enforcement.
- **Manifest authenticity is assumed.** The manifest is loaded from a trusted
  administrator-controlled location. A SHA-256 digest is recorded for
  traceability, but a digest alone is not proof of authenticity.
- **Audit logs are not tamper-proof.** SQLite is local. Production deployments
  require independently protected or remote audit infrastructure.
- **Audit outcomes use two writes.** A committed decision precedes execution.
  A crash or failed outcome update can leave a `pending` audit row even if an
  operation took effect; it must be investigated, not interpreted as blocked.
- **Local demo has no authentication.** The browser's reset action represents
  the local operator, not a secure administrator identity. Bind only to
  loopback; do not expose it to untrusted users.
- **Incorrect manifests may authorize inappropriate operations.** The engine
  enforces whatever the manifest says; a misconfigured manifest is the
  administrator's responsibility.
- **Harmful action composition is not solved.** The stateful extension only
  enforces simple cumulative operation limits. Individually authorized
  actions may combine into harmful outcomes.
- **Session counters are in-memory.** Restarts reset session suspension and
  operation limits, even though the local demo's audit history is retained.
- **Review is advisory only.** `REVIEW_REQUIRED` blocks execution; the
  prototype has no authenticated approval flow for proceeding after review.
- **Classifier reliability is an open research problem.** The mock classifier
  is explicitly labelled and deterministic; no real LLM classifier has been
  evaluated.

## Scope limitations

- **Synthetic environments cannot fully reproduce real-world behaviour.**
- **The comparative experiment does not establish generalization to frontier
  AI models.** It uses deterministic synthetic action tests.
- **No real LLM classifier is integrated.** Do not interpret mock labels as
  evidence about real classifier reliability.

## Production deployment

Production deployment requires, at minimum:

- Independent network containment.
- Credential isolation.
- Protected or remote audit infrastructure.
- Manifest signing and integrity verification.
- OS-level process isolation for the evaluated agent.
