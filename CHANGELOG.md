# Changelog

## v0.1.1

- Write an audit decision before invoking the synthetic executor; fail closed
  if the decision cannot be recorded, and report uncertain outcomes honestly.
- Tighten manifest, request, argument, and resource-operation validation.
- Persist the local demo's SQLite audit history and add HTTP integration tests.
- Publish measured JSON/CSV results. Run the comparison with record-only
  containment so every operation-level decision is observed.
- Keep browser-triggered experiments from overwriting reference measurements.

This remains an application-level synthetic research prototype, not an OS or
network sandbox or an evaluated control for frontier AI models. See
[`docs/limitations.md`](docs/limitations.md).

## v0.1.0

- Initial research prototype with task-specific policy enforcement, synthetic
  resources, comparative experiment, tests, and local demonstration interface.
