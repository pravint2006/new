# Planner sprint handoff

- Added PlannerAgent.propose(finding, target, inventory, now=None), resolving
  vendor evidence, building an eligible plan, and requiring exact selector
  confirmation. Defaults to the existing deterministic builder; the existing
  Selector supports deterministic operation without a model endpoint.
- Passed 10 unit tests covering valid/deferred planning, executable extensions,
  resolver/builder/selector mutation isolation, failure propagation and the real
  default builder with deterministic selection. Ruff passed for owned files.
- Defensive copies isolate caller inputs and the immutable comparison baseline.
  A changed builder evidence object or selected plan is rejected.
- No controller wiring, queueing, installation, network calls or live changes.
  Reviewer must independently check proposal semantics; role separation is not
  process isolation. Existing APT builder still requires local dpkg.
- No contract changes required.
