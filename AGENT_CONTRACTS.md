# Three-stage remediation workflow

Additive Python 3.12 standard-library implementation. Existing models, policy,
APT executor, SQLite job lifecycle and public APIs remain authoritative. These
are bounded agent roles, deterministic by default; the existing optional model
can only confirm the planner's validated proposal. No new model credentials,
OS support, server enrollment, live installs, or auto-remediation enablement.

## Interfaces

- `remediator.agents.planner.PlannerAgent(resolver, selector, builder=None)`:
  `propose(finding, target, inventory, now=None) -> Plan | None`.
  Resolve vendor evidence, build with existing build_plan (or injected builder),
  invoke selector on defensive copies, reject any change to the original plan.
  No enqueue/install. Missing inventory/evidence/fix returns None.
- `remediator.agents.reviewer.ReviewerAgent()`:
  `review(plan, finding, target, inventory, now=None) -> Plan`.
  Independently validate models, core policy, original finding identities,
  fresh inventory/source identity and repository candidate via existing planner.
  Reject mutated/stale/mismatched plans with ValueError. Compare independently
  built semantic plan fields; UUID and generation timestamps may differ.
  Return a defensive copy; no AI, enqueue, install or changed plan.
- `remediator.agents.verifier.VerifierAgent(store, wazuh)`:
  `verify(job, target, present, now) -> bool`.
  present is set[(target_id,cve,package)] from a fresh complete Wazuh query.
  Preserve Controller._verify requirements: successful healthy no-reboot result,
  exact version, finding absent, newer fresh matching endpoint inventory,
  exact package state, and Wazuh.confirm_package(...) is True. No state writes.

Coordinator owns remediator/agents/__init__.py and controller integration,
PLAN.md, DECISIONS.md, AGENT_CONTRACTS.md, README/docs integration and end-to-end
tests. Preserve _build_plan wrapper and _verify for existing integrations/tests.
Reviewer runs after planning before Store.enqueue, for manual and automatic jobs.
Each stage is a role boundary, not an isolated security sandbox.

## Parallel sprint ownership and done checks

1. Planner: only remediator/agents/planner.py, tests/test_agent_planner.py,
   notes/agent-planner.md. Done: no-plan, valid plan, mutation rejection, mocks.
2. Reviewer: only remediator/agents/reviewer.py, tests/test_agent_reviewer.py,
   notes/agent-reviewer.md. Done: valid match accepted; wrong identities,
   stale inventory, disallowed origins/candidates and altered plans rejected.
3. Verifier: only remediator/agents/verifier.py, tests/test_agent_verifier.py,
   notes/agent-verifier.md. Done: healthy verified transition accepted; stale,
   missing, unhealthy, reboot and still-vulnerable outcomes remain unverified.

Each works in its assigned worktree, commits only owned files, reports tests and
risks. No changes to this contract or others' modules. Log contract issues in
owned handoff note. Coordinator integrates and runs full suite and Ruff before
pushing main. Existing production targets and execution configuration untouched.
