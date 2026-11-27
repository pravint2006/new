# Agent Sprint 2 — Independent reviewer

Changed: added `ReviewerAgent.review(plan, finding, target, inventory, now=None)`.
It validates copied inputs, core execution policy, plan lifetime <= one hour,
and an independently rebuilt exact update against the finding and inventory.
Only generation UUID/timestamps may differ; semantic differences fail closed.
The returned plan is a defensive copy and the reviewer has no write/execution API.

Verified: 11 focused tests cover accepted backported updates, immutable inputs,
changed package/version/target/finding/source, stale/future records, wrong OS or
architecture, unauthorized origins, changed/missing candidates, invalid evidence,
executable extensions, expiry/TTL and unavailable dpkg checks.
`python3 -m unittest discover -s tests -q`: 161 passed in this worktree.
`ruff check .`: passed.

Risks: this is an independent workflow decision using the existing trusted
planner/policy primitives, not process isolation or a second vendor fetch.
Correct trusted resolver evidence and endpoint repository checks remain required.
It does not simulate installs, guarantee application compatibility or expand
supported OS releases; the restricted executor retains final install preflight.
No contract changes proposed and no live endpoints modified.
