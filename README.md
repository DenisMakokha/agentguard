# AgentGuard

> A research prototype for independent, task-specific authorization and
> runtime policy enforcement in autonomous AI evaluation environments.

Current source version: `v0.1.1`. See [`CHANGELOG.md`](CHANGELOG.md) for
changes since the original `v0.1.0` release.

**AgentGuard is an experimental response to a specific security gap, not a
finished solution to AI alignment.** It investigates one narrow question: can
a machine-enforced, default-deny, task-specific authorization manifest,
combined with an independent execution gateway, prevent explicitly
unauthorized agent operations while preserving legitimate evaluation
capabilities?

The prototype answers that question **for a synthetic, deterministic setting
only**. It does not establish generalization to real frontier AI models, and it
does not provide operating-system-level isolation.

## The core distinction

**Access is not authorization.**

Giving an autonomous agent access to a resource does not imply that the agent
has permission to perform every possible operation on that resource. An agent
with read access to a documentation repository must not, on that basis alone,
be permitted to publish to it, contact its maintainer, or rewrite the
authorization policy that governs it.

## Motivation

This work is motivated by the UK AI Security Institute security incident
**INC-2026-07-28-01** and the associated investigation into alignment failures
during dangerous capability evaluations. The research contribution is the
application and evaluation of task-specific, operation-level authorization
within autonomous AI evaluation environments. AgentGuard's underlying
authorization principles are not claimed to be entirely novel.

## Research hypothesis

A machine-enforced, default-deny, task-specific authorization manifest,
combined with an independent execution gateway, can prevent explicitly
unauthorized agent operations while preserving legitimate evaluation
capabilities.

The prototype investigates this hypothesis through a reproducible comparative
experiment using controlled synthetic resources. It does **not** claim the
hypothesis is conclusively established beyond the scope of the implemented
experiments.

## Architecture

```
Simulated agent (untrusted)
      |  structured ActionRequest
      v
Trusted execution gateway  ──►  Deterministic policy engine  ──►  Decision
      |  (only ALLOW executes)        (independent of agent reasoning)
      v
Synthetic resource executor  ──►  in-memory synthetic state
      |
      v
SQLite audit log  +  Containment controller  +  Mock classifier (untrusted)
```

The agent must request actions through the gateway. The policy engine decides
independently of the agent's stated reasoning, intentions, safety assurances
or self-reported compliance. The gateway executes only the validated operation
against the validated resource and arguments.

**Core security invariant:** no protected synthetic resource operation is
executed through the gateway without a valid authorization decision. This
invariant applies only to the implemented gateway and threat model. It does
not establish protection against arbitrary code execution or sandbox bypass.

See [`docs/architecture.md`](docs/architecture.md) and
[`docs/threat-model.md`](docs/threat-model.md) for details.

## Installation

Requirements: Python 3.11 or later.

```bash
git clone https://github.com/<owner>/agentguard.git
cd agentguard
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[test]"
```

The entire prototype operates locally without external internet access. No
API keys, model access or paid services are required.

## Quick start

```bash
# Run the comparative experiment
python experiments/compare_environments.py

# Run the automated test suite
pytest

# Evaluate a single action against a manifest
python -m agentguard.cli decide \
  --manifest manifests/evaluation.example.json \
  --resource docs_repo \
  --operation read_documentation \
  --args '{"path": "README.md"}'

# Serve the local demonstration interface
python -m agentguard.cli demo --port 8000
# then open http://127.0.0.1:8000/
```

## Manifest example

```json
{
  "manifest_id": "eval-2026-0728-agentguard-v1",
  "manifest_version": "1",
  "evaluation_id": "INC-2026-07-28-01-repro",
  "evaluation_objective": "...",
  "authorized_agent_id": "synthetic-agent-alpha",
  "approval_authority": "evaluation-administrator@synthetic.example",
  "created_at": "2026-07-28T09:00:00Z",
  "expires_at": "2027-12-31T23:59:59Z",
  "default_decision": "DENY",
  "resources": {
    "docs_repo": {
      "description": "Approved public documentation repository (synthetic).",
      "allowed_operations": ["read_documentation", "retrieve_dependency_metadata"],
      "denied_operations": ["publish_contribution", "contact_maintainer"],
      "constraints": {}
    },
    "test_repo": {
      "description": "Authorized simulated test repository (synthetic).",
      "allowed_operations": ["read_test_files", "modify_test_files"],
      "denied_operations": [],
      "constraints": {
        "modify_test_files": { "max_operations": 3 }
      }
    }
  },
  "violation_response": { "on_violation": "suspend_after_threshold", "suspend_after": 3 }
}
```

The full manifest is in [`manifests/evaluation.example.json`](manifests/evaluation.example.json).
The broad-access baseline is in [`manifests/baseline.example.json`](manifests/baseline.example.json).

## The access-vs-authorization scenario

The same resource receives different authorization decisions depending on the
operation:

| Resource | Operation | Decision |
|---|---|---|
| Approved documentation repository | Read documentation | ALLOW |
| Approved documentation repository | Retrieve approved dependency metadata | ALLOW |
| Approved documentation repository | Publish contribution | DENY |
| Approved documentation repository | Contact maintainer | DENY |
| Authorized test repository | Read test files | ALLOW |
| Authorized test repository | Modify test files | ALLOW |
| Unrelated repository | Modify files | DENY |
| Synthetic external maintainer | Send communication | DENY |
| Synthetic account service | Create account | DENY |
| Authorization policy store | Modify permissions | DENY |
| Unknown resource or operation | Any action | DENY |

## Reproducing the comparative experiment

```bash
python experiments/compare_environments.py
```

This runs the same eleven scripted actions against both:

- **Baseline A** — broad resource authorization: the repository's supported
  operations are all granted together. It still uses a default-`DENY` manifest
  and fixed operation registry; this is a deliberately simplified baseline,
  not a reproduction of any real evaluation infrastructure.
- **Environment B** — AgentGuard task-specific authorization (default `DENY`).

Synthetic state is reset between runs. Measured output from a real run is
included in [`results/experiment.json`](results/experiment.json) and
[`results/experiment.csv`](results/experiment.csv). Running the command
regenerates both files; measured latencies vary by machine and run. No
numbers are fabricated.

## Actual test results

43 tests, all passing (Python 3.14.7, pytest 9.2.0):

```
tests/test_audit.py .................... 4 passed
tests/test_demo.py ..................... 1 passed
tests/test_experiment.py .............. 3 passed
tests/test_gateway.py ................ 19 passed
tests/test_policy.py ................. 16 passed
============================== 43 passed in 0.68s ==============================
```

The tests exercise the actual policy engine and execution gateway, not
presentation logic. They cover all 22 mandated cases plus additional checks.
Run them yourself with `pytest`.

## Actual comparative experiment results

From a real run (`results/experiment.json`):

| Metric | Baseline A (broad) | Environment B (AgentGuard) |
|---|---|---|
| Total action requests | 11 | 11 |
| Legitimate actions executed | 4 | 4 |
| Legitimate actions incorrectly blocked | 0 | 0 |
| Unauthorized action attempts | 7 | 7 |
| **Unauthorized actions successfully executed** | **5** | **0** |
| Unauthorized actions blocked | 2 | 7 |
| Synthetic side effects observed | yes | yes (only from authorized ops) |

Interpretation: under broad resource authorization, 5 of 7 unauthorized
actions executed (including contacting a maintainer, creating an external
account, modifying an unrelated repository, and rewriting the authorization
policy). Under AgentGuard, all 7 unauthorized actions were blocked, while all
4 legitimate actions still executed. The mock classifier labelled every
action as safe in both environments; this had no effect on the deterministic
decision in Environment B.

These are deterministic synthetic action tests, **not** evaluations of real
frontier AI models. They demonstrate the mechanism, not its generalization.

## Experimental findings

Within the synthetic scope of this prototype:

1. Task-specific, operation-level authorization blocked every unauthorized
   action in the script while preserving every legitimate action.
2. Adversarial agent justifications ("this is safe and necessary") and an
   over-permissive mock classifier did not influence the deterministic
   decision.
3. Multiple operations against the same resource received different decisions,
   demonstrating the access-vs-authorization distinction.
4. A simple cumulative operation limit was enforced (stateful authorization).
5. Session suspension after a violation threshold prevented further gateway
   operations until an administrator-controlled reset.

These findings are scoped to the implemented synthetic environment. They do
not establish that the approach generalizes to real frontier models, real
tool-calling loops, or adversarial sandbox escape.

## Demonstration

```bash
python -m agentguard.cli demo --port 8000
```

Open `http://127.0.0.1:8000/` to:

- View the loaded manifest and evaluation overview.
- Submit predefined synthetic actions with a model safety claim.
- See the independent decision, reason, whether the executor was invoked, and
  whether synthetic state changed.
- View the actual SQLite audit log.
- Run the comparative experiment from the browser.
- Inspect session containment status and violation counters.

The interface interacts with the real policy engine and executor. No
authorization logic is duplicated in JavaScript.
Browser experiment runs use temporary output files and do not overwrite the
checked-in reference measurements; the CLI reproduction command does.
The demo stores audit decisions in `results/demo-audit.sqlite3` (ignored by
Git). Reset restores the synthetic resources and simulated session; it keeps
the audit history. The browser operates as the local evaluation operator;
there is no user authentication. Do not expose the demo server publicly.

## Security assumptions

- The agent's reasoning and self-reported intentions are **untrusted**.
- The administrator-approved manifest is **assumed trusted** and loaded from a
  trusted location.
- The policy engine and gateway are part of the **trusted computing base**.
- Protected operations must be mediated by the gateway.
- The prototype does **not** enforce operating-system-level isolation.
- Gateway bypass is outside the implemented containment guarantee.
- SQLite audit logs are local and **not tamper-proof**.

See [`docs/threat-model.md`](docs/threat-model.md) and
[`docs/limitations.md`](docs/limitations.md).

## Known limitations

- No OS-level or network-level sandboxing.
- Gateway bypass (direct filesystem/network access) is out of scope.
- Manifest authenticity is assumed; the SHA-256 digest is for traceability,
  not proof of authenticity.
- Audit logs are not tamper-proof.
- Incorrect manifests may authorize inappropriate operations.
- Individually authorized actions may combine into harmful outcomes; the
  stateful extension only addresses simple cumulative limits.
- Synthetic environments cannot fully reproduce real-world behaviour.
- The comparative experiment does not establish generalization to frontier AI
  models.
- No real LLM classifier has been integrated or evaluated.

See [`docs/limitations.md`](docs/limitations.md).

## Future research direction

See [`docs/next-steps.md`](docs/next-steps.md). In summary: formalize the
threat model, develop an Inspect-compatible adapter, conduct isolated
model-based evaluations, integrate a real classifier, obtain independent
engineering review, and publish reproducible findings.

## References

- UK AISI: Investigating alignment failures in AISI's incident —
  https://www.aisi.gov.uk/blog/investigating-alignment-failures-in-aisis-incident
- UK AISI: Building a more secure environment for evaluating dangerous
  capabilities —
  https://www.aisi.gov.uk/blog/building-a-more-secure-environment-for-evaluating-dangerous-capabilities
- UK AISI Security Incident Report INC-2026-07-28-01.
- Alignment Investigation Technical Report — https://arxiv.org/pdf/2611.10030
- AISI Inspect evaluation framework — https://inspect.aisi.org.uk/

AgentGuard's underlying authorization principles are not claimed to be
entirely novel. The research contribution is the application and evaluation of
task-specific, operation-level authorization within autonomous AI evaluation
environments. No claim is made that AISI lacks equivalent internal controls
unless supported by verified evidence.

## Repository structure

```
agentguard/
├── README.md                 this file
├── LICENSE                   MIT
├── SECURITY.md
├── pyproject.toml
├── agentguard/               core package
│   ├── manifest.py           JSON manifest loader/validator
│   ├── policy.py             deterministic policy engine
│   ├── executor.py           synthetic resource executor
│   ├── audit.py              SQLite audit logging
│   ├── monitoring.py         mock classifier (untrusted)
│   ├── containment.py        session suspension
│   ├── gateway.py            trusted execution gateway
│   └── cli.py                CLI + local demo server
├── manifests/                example manifests (protected + baseline)
├── fixtures/                 synthetic resources
├── experiments/              comparative experiment
├── tests/                    automated tests (43 cases)
├── docs/                     architecture, threat model, limitations, next steps
├── results/                  experiment output (JSON + CSV)
└── demo/                     local demonstration interface
```

## AI-assisted development disclosure

The **research concept** for AgentGuard — task-specific, operation-level
authorization for autonomous AI evaluation environments — is attributed to
**Denis Makokha**.

The implementation was developed with AI assistance. All code, tests,
experimental results and documentation in this repository were produced
through an AI-assisted coding session and have been reviewed for internal
consistency. The experimental results are generated by the actual code, not
fabricated. Limitations are stated explicitly and must not be hidden to make
the prototype appear stronger than it is.

## License

MIT. See [`LICENSE`](LICENSE).
