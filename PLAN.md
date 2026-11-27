# Automatic vulnerability remediation

Build an automatic loop from Wazuh findings through vendor-backed remediation,
restricted execution, service health checks, and fresh vulnerability verification.
Support deployment on premises and in any cloud. Persist outcomes and exceptions.
Eligible jobs run under a configured policy without approval for each patch.

## Architecture decision

Approved design: Python 3.12, SQLite single-controller storage, outbound HTTPS
connectors, and a restricted local patch executor. CONTRACTS.md fixes interfaces
before the five implementation branches start. Ubuntu/Debian is the initial
implementation assumption because the latest OS selection is a placeholder.

## Delivery rules

- Exactly five subagents, one role and one sprint each. Reuse the same sprint
  subagent for corrections. Build independently against CONTRACTS.md in branches sprint-1 through sprint-5.
  The coordinator owns PLAN.md, DECISIONS.md, CONTRACTS.md, and .gitignore.
  Tool capacity permits three active subagents alongside the coordinator.
  Start the remaining two as slots become available in the same execution.
- Each subagent owns the modules and tests it introduces. Request corrections
  from the owner instead of editing its files. No additional subagents.
- Each sprint ends with a summary of changes, verification, and remaining risks
  and a commit on its worktree branch. Merge branches in numeric order.
  Run the full suite and lint, review for secrets, then push main once everything
  passes. This supersedes the original per-sprint push instruction.
- Keep live infrastructure mutation outside development verification. Use
  controlled integration environments for actual installation tests.
- Log small reversible decisions in DECISIONS.md. Present major architecture,
  persistent model, dependency, and destructive change choices to the user.

## Sprint 1 — Core and trust boundaries

Owner is subagent 1, architect and core implementer.

Review the empty repository and propose the runtime architecture, dependencies,
and minimal persistent job model. After approval, implement validated finding,
target, remediation-plan, policy, and job-state contracts. Define adapter
interfaces, establish packaging, and implement persistence and duplicate-job
protection within the approved model.

Done when core tests demonstrate invalid input rejection, legal job transitions,
duplicate protection, and persistence across a restart. Package import and lint
checks pass. The chosen architecture is recorded with its limitations.

## Sprint 2 — Wazuh ingestion and vendor patch matching

Owner is subagent 2, integrations implementer.

Implement authenticated, certificate-verified Wazuh inventory ingestion with
pagination and target mapping. Resolve findings against authoritative vendor
evidence and repository candidates, including operating system release,
architecture, package revision, and supported version comparisons. Define the
supported operating system matrix explicitly and use structured unsupported or
no-fix results for uncovered combinations.

Done when fixtures show correct matching, backported-fix handling, rejection of
ambiguous targets and mismatched advisories, pagination, and stale inventory
handling. Full tests and lint pass.

## Sprint 3 — Restricted execution and automatic workflow

Owner is subagent 3, execution and orchestration implementer.

Implement the approved server access transport and local execution boundary.
Validate jobs against policy and trusted package sources. Drive eligible jobs
through preflight, installation, permitted restart, health checks, and refreshed
Wazuh verification. Handle timeouts, retries, concurrency, and recovery using
explicit supported procedures.

Done when an integration test drives a finding through a simulated endpoint to
verified remediation, a failed health check stops rollout, duplicate delivery
does not repeat installation, and failed or unsupported recovery is accurately
recorded. Full tests and lint pass.

## Sprint 4 — AI remediation selection and adversarial review

Owner is subagent 4, AI integration and security verification implementer.

Integrate one AI agent that selects structured supported remediation procedures
from evidence. Require deterministic checks before execution. Test hostile
finding content, command injection, unauthorized targets, forged or expired
jobs, mismatched fixed versions, model failures, and privilege boundaries.
Request owner fixes for defects in earlier modules.

Done when structured AI proposals are accepted only with matching trusted
evidence and policy, model credentials are external, and adverse integration
tests prove failures cannot become successful repair records. Full tests and
lint pass. Record which execution paths have real install verification.

## Sprint 5 — Operator entry point and reproducible delivery

Owner is subagent 5, delivery and documentation implementer.

Provide runnable entry points and configuration examples for ingestion,
automatic execution, verification, and job inspection. Document connector
enrollment or remote access setup, restricted privileges, credentials,
maintenance policy, recovery limits, and the supported OS/application matrix.
Add reproducible validation commands and CI using the chosen toolchain.

Done when a fresh checkout installs successfully and the documented example
completes the entire remediation loop against a controlled test endpoint.
Full tests, lint, configuration checks, and secret review pass. Document actual
live-environment verification and the credentials still needed for deployment.

## Status

All five sprint subagents completed and committed their owned modules. Branches
were merged into main in order 1 through 5. Three subagents ran concurrently
within the available tool capacity, with the remaining roles starting as slots
opened. Every branch passed its own test and lint checks before handoff.

## Final verification

- 149 tests pass on the consolidated implementation, including adversarial inputs,
  transactional deduplication, concurrent leases, crash/replay recovery,
  authenticated transport, patch matching, and post-install verification.
- Ruff E4/E7/E9/F, Python compilation, shell syntax, example configuration,
  Git whitespace checks, and tracked-file secret checks pass.
- The controlled HTTPS demo reaches succeeded with exactly one simulated
  installation, tolerates a silent TLS client, and leaves host packages intact.
- A clean virtual environment installs the package and runs its CLI and demo
  from outside the checkout.
- Live read-only Canonical OSV and Debian tracker queries succeeded. A read-only
  Ubuntu 24.04 package metadata check confirmed installed/candidate versions,
  source package mapping, and Ubuntu repository Origin parsing.
- CONTRACTS.md remains byte-for-byte unchanged from branch creation. Additive
  integration decisions are documented in DECISIONS.md and sprint handoffs.

## Environment validation still required

The initial adapters cover Ubuntu 22.04/24.04 and Debian 11/12/13, selected because
the supplied OS list was a placeholder. Other operating systems need adapters.
Actual Wazuh credentials, a configured model, and a disposable patch endpoint
were not supplied. Live Wazuh synchronization, model inference, package installs,
and service restarts therefore remain unverified. The current pilot stops on
reboot requirements, dependency-changing upgrades, and failures requiring a
specific recovery procedure. It is a tested implementation for pilot deployment.

## Application consolidation

The shared remediator command now starts the demo, controller, connector, local
helper, and job inspection. Source execution through python -m remediator and
installation as a console command use the same launcher. scripts/build.py emits
a single-file dist/remediator.pyz distribution containing application code.
Tests require the actual merged modules and execute both source and archive
entry points. Clean, fully merged temporary worktrees were removed after
verification, with all five sprint branches and handoffs preserved in Git.

## Operator web dashboard

The controller now serves six responsive views covering overview, findings,
assets, remediation history, activity, and read-only settings. An authenticated
operator can inspect a finding and queue it through the existing patch workflow,
including selecting several findings together. A distinct operator token is
required for live data and actions. Source failures retain cached findings with
an explicit warning and disable preflight eligibility.

Validation includes 128 Python tests, browser checks at desktop and 390px mobile
widths, severity filtering, search, CSV export, drawer keyboard handling, a
single simulated repair reaching verified, two queued fixes reaching verified,
operator login and memory-only credentials, and escaped untrusted descriptions.
Both wheel and single-file archive serve the UI outside the checkout. CI also
checks JavaScript syntax. Live Wazuh and actual server repair validation remain
as documented in the environment-validation section.

## Durable real-data inventory

SQLite now persists complete Wazuh finding and observed-asset snapshots alongside
existing jobs and events. Existing databases are upgraded with additive tables.
Source fingerprints isolate connection scopes. Failures and restarts retain the
last complete inventory with a freshness warning. Missing records resolve only
on a complete successful scan, independently of remediation success.

The existing local Wazuh indexer was connected using a dedicated inventory-reader
identity and verified HTTPS. The collector imported 7,434 real findings across
three observed systems. Runtime database, credentials, and source-specific
configuration are kept in ignored private storage. The local dashboard now serves
those records in live mode. Observed systems are not automatically enrolled for
patch execution.

Validation includes 149 tests, a legacy-database upgrade, atomic rollback during
snapshot failure, restart recovery, source isolation, credential permissions,
read-only discovery, and reduced rewrites for unchanged data. Live browser checks
confirmed the stored finding count, observed-system filtering, monitoring-only
fix blocking, six UI pages, and a 390px mobile layout. SQLite integrity_check
returned ok. Source security administration access was denied to the reader.

## Parallel agent workflow sprints

Shared interfaces: AGENT_CONTRACTS.md. Run the following three independent
sprints concurrently, then integrate in order and run the complete suite.

| Sprint | Owner | Work | Done check |
| --- | --- | --- | --- |
| Agent 1 | Planner | Resolve evidence, propose immutable validated patch | Unit tests cover valid, deferred and mutated proposals |
| Agent 2 | Reviewer | Independent deterministic review before enqueue | Unit tests reject stale, mismatched and unauthorized proposals |
| Agent 3 | Verifier | Independently corroborate installed version and health | Unit tests require endpoint plus Wazuh evidence |

Coordinator wires all three into manual/automatic controller paths, tests
integration and documents capability limits. No live patches or newly enrolled
servers as part of this change.


Agent workflow integration completed: all three role branches merged in order.
Controller manual and automatic paths now require planner then reviewer before
queueing, and delegate post-install checks to verifier. Integration checks cover
rejected reviews, cross-role mutation, inventory changes during planning, and
fresh Wazuh corroboration. Live systems remain monitoring-only.
