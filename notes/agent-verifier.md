# Sprint Agent 3 — Verifier handoff

Changed: Added VerifierAgent as a read-only role. It requires a successful,
healthy, no-reboot exact-version result, absence of the exact finding in the
fresh Wazuh set, newer fresh endpoint inventory with matching target/platform
and package version, and an exact True Wazuh package-transition confirmation.
Malformed evidence fails closed; operational adapter errors propagate so the
controller can account for them and leave the job open. Input copies prevent
adapter mutations from changing caller-owned target/job evidence.

Verified: 11 targeted unit tests and Ruff on owned Python files pass. Tests cover
healthy transition, unchanged inputs, wrong host/platform/version, stale/future
inventory, missing evidence, unhealthy/reboot results, still-present findings,
strict confirmation booleans, malformed inputs and source errors.

Risks: The coordinator must supply `present` only after a fresh complete source
query; an empty set alone cannot prove source completeness. This role checks
reported application health, not independently executing health commands. OS
support and enrollment remain unchanged. No endpoint packages were installed.

Full-suite observation: First run (161 tests) hit an unrelated existing endpoint
helper BrokenPipeError race in test_peer_uid_and_operations_are_restricted;
no verifier code is on that path. Rerun result recorded below.
Rerun: The same unrelated endpoint helper test failed again; 160 tests passed.
The coordinator should investigate the existing helper error normalization
before claiming the integrated full suite passes.
