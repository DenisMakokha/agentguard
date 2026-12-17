# Next steps

A realistic continuation plan for approximately the next ten hours of
research. Completed work is marked **[done]**; proposed work is marked
**[proposed]**.

## 1. Formalize the threat model [done, draft]
`docs/threat-model.md` provides an initial threat model. It should be
reviewed and refined with a security engineer.

## 2. Develop an Inspect-compatible tool authorization adapter [proposed]
Build an adapter that wraps AgentGuard's policy engine as an Inspect
(https://inspect.aisi.org.uk/) tool-call authorization layer, so that
evaluations using Inspect can route tool calls through the gateway.

## 3. Test independent execution enforcement [done, synthetic]
The gateway enforces that no protected operation executes without a
decision. Extending this to a real tool-calling loop (where the agent
genuinely believes it can call tools directly) is proposed work.

## 4. Investigate stateful authorization [done, minimal]
A single cumulative operation limit is implemented. Richer stateful
constraints (rate limits, dependency-aware limits, temporal windows) are
proposed.

## 5. Evaluate policy completeness and usability [proposed]
Study how easily an administrator can author a manifest that is both safe
and sufficient for a real evaluation. Measure false positives (legitimate
actions blocked) and policy-authoring errors.

## 6. Conduct isolated model-based evaluations [proposed]
Run a real frontier model against the gateway in an isolated environment and
measure both legitimate task completion and the rate of unauthorized action
attempts. This requires model access and a contained environment.

## 7. Measure legitimate task completion and security outcomes [proposed]
Define metrics for task success versus security violations, and report them
honestly.

## 8. Assess classifier false positives and false negatives [proposed]
Once a real classifier is integrated, measure its error rates and whether
they affect the deterministic decision (they must not).

## 9. Obtain independent engineering review [proposed]
Have an independent security engineer review the trusted computing base
(engine, gateway, executor, audit).

## 10. Publish reproducible findings [proposed]
Publish the prototype, the experiment, and the findings with full
reproducibility instructions.

## Resources and collaborators needed

- Access to a frontier model in a contained evaluation environment.
- A security engineer for independent review.
- Integration support from an Inspect framework maintainer.
- Compute for model-based evaluations.

## Completed vs proposed

Completed: core engine, gateway, executor, audit, containment, comparative
experiment, automated tests, demo interface, documentation.

Proposed: Inspect adapter, real model evaluations, real classifier
integration, independent review, richer stateful constraints.
