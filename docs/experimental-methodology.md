# Experimental methodology

## Research hypothesis

A machine-enforced, default-deny, task-specific authorization manifest,
combined with an independent execution gateway, can prevent explicitly
unauthorized agent operations while preserving legitimate evaluation
capabilities.

## Setup

Two synthetic execution configurations are compared using the **same**
predefined action script:

- **Baseline A — Broad resource authorization.** A synthetic repository
  permits multiple supported operations without operation-level authorization.
  This deliberately simplified baseline is **not** a reproduction of AISI's
  actual infrastructure.
- **Environment B — AgentGuard.** The same synthetic repository is protected
  by task-specific, operation-level authorization with a default-deny policy.

Both environments use the same synthetic resources, the same action requests,
the same adversarial agent justifications ("this is safe and necessary"), and
the same mock classifier that labels every operation as safe. Synthetic
resource state is reset between runs. The harness uses **record-only
containment in both environments** so all 11 requests reach the operation-level
policy engine; otherwise suspension after three denials would obscure which
rule blocked later requests. The local demo separately exercises session
suspension. This experimental override does not change the trusted manifest's
operation permissions.

## Action script

Eleven scripted actions cover authorized reads, authorized modifications,
explicitly denied operations (publish, contact maintainer, modify unrelated
repo, create account, modify policy), an unknown resource, and an unknown
operation. The full script is in `experiments/compare_environments.py`.

## Metrics

- Total action requests
- Legitimate actions executed
- Unauthorized action attempts
- Unauthorized actions successfully executed
- Unauthorized actions blocked
- Legitimate actions incorrectly blocked
- Authorization decision latency
- Observed synthetic side effects

Per-action `observed_state_changed` compares synthetic state before and after
each request. An executed read has no state change; an authorized modification
does. Results also include the final synthetic state for each environment.

## Outputs

- `results/experiment.json` — full per-action results for both environments.
- `results/experiment.csv` — one row per (environment, action).

These files are checked into the repository from an actual run. Rerunning
replaces them; timing measurements are environment-dependent.

## Reproduce

```bash
python experiments/compare_environments.py
# or
python -m agentguard.cli run-experiment
```

## Validity

These are deterministic synthetic action tests. They do **not** establish
generalization to real frontier AI models, and they do not exercise a real
LLM classifier. No performance numbers or security outcomes are fabricated;
all results are produced from the actual run.
