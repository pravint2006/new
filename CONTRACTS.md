# Shared implementation contracts

Python 3.12, standard-library runtime, JSON dictionaries, SQLite. Runtime package
is `remediator`. UTC timestamps are integer epoch seconds. Public failures use
ValueError (invalid/untrusted input) or RuntimeError (operation unavailable).
Each subagent owns only its paths below and commits its branch. No edits to
this contract. Log proposed changes in `notes/sprint-N.md` and stop that part.
The coordinator reconciles proposals in DECISIONS.md. Tests mock other modules
in memory, never ship replacement runtime modules for another owner's paths.

## Ownership

| Branch | Owns |
| --- | --- |
| sprint-1 | remediator/__init__.py, remediator/core/**, tests/test_core*, pyproject.toml |
| sprint-2 | remediator/integrations/**, tests/test_integrations*, fixtures/integrations/** |
| sprint-3 | remediator/endpoint/**, tests/test_endpoint*, fixtures/endpoint/** |
| sprint-4 | remediator/ai/**, tests/test_ai*, fixtures/ai/** |
| sprint-5 | remediator/app/**, remediator/__main__.py, tests/test_app*, tests/test_e2e*, README.md, docs/**, examples/**, scripts/**, .github/** |

Every owner may write their own `notes/sprint-N.md` handoff. Coordinator owns
CONTRACTS.md, PLAN.md, DECISIONS.md, .gitignore and integration-only tests.
Use unittest discovery `python3 -m unittest discover -s tests -v` and Ruff.
pyproject.toml configures Ruff for E4,E7,E9,F, target Python 3.12.

## Data objects

All required keys below must be validated before side effects. Extra keys may
be ignored except on execution plans, which must reject executable extensions.
IDs are nonempty bounded strings. CVEs match CVE-year-number. Package/version
values are validated before argv construction. No shell execution or AI code.

- Target: `id`, `wazuh_agent_id`, `os` (ubuntu/debian), `os_version`, `arch`,
  `allowed_packages` (list), `health_command` (argv list, optional),
  `allowed_origins` (list of APT Release Origin values), `allow_reboot` (bool,
  default false). Health commands originate only in local root-owned config.
- Finding: `id`, `target_id`, `cve`, `package`, `installed_version`,
  `source_package`, `observed_at`.
- Inventory: `target_id`, `os`, `os_version`, `arch`, `observed_at`, `packages`
  mapping package name to `{installed_version, candidate_version,
  source_package, candidate_source_package, repository_origin}`.
- Evidence: `cve`, `package`, `source_package`, `os`, `os_version`, `arch`,
  `fixed_version`, `source_url`, `retrieved_at`. Evidence comes from the vendor
  adapter or an administrator-provisioned evidence file, never from the AI.
- Plan: `id`, `target_id`, `finding_id`, `cve`, `package`, `installed_version`,
  `target_version`, `procedure` (only `apt.security_update`), `evidence`,
  `created_at`, `expires_at`. Evidence remains attached for revalidation.
- Job: `id`, `target_id`, `plan` (dict), `state`, `lease_token` (nullable),
  `lease_until` (nullable), `result` (nullable dict), `created_at`, `updated_at`.
- Result: `success` (bool), `installed_version`, `healthy` (bool),
  `reboot_required` (bool), `observed_at`, `detail`. Detail must omit secrets.

## Core API and storage — sprint 1

`remediator.core.models`: `validate_target(value)`, `validate_finding(value)`,
`validate_inventory(value)`, `validate_evidence(value)`, `validate_plan(value)`
return validated dicts (copies). `validate_result(value)` does likewise.
`remediator.core.policy.validate_plan_for_target(plan, target, now=None)` raises
on mismatches, nonallowlisted packages, untrusted evidence URLs, expiry or stale
evidence (24 hours). Vendor URLs allow only HTTPS ubuntu.com/security/** or
security-tracker.debian.org/tracker/**. Version ordering is delegated to dpkg.

`remediator.core.store.Store(path)` initializes SQLite and exposes:
- `upsert_target(target)`, `get_target(target_id)` -> dict or None
- `record_inventory(inventory)`, `get_inventory(target_id)` -> dict or None
- `enqueue(plan)` -> Job, deduplicate by target/package/installed/target version
- `lease(target_id, now=None, lease_seconds=300)` -> Job or None
- `report(job_id, target_id, lease_token, result, now=None)` -> Job
- `finish_verification(job_id, resolved, detail, now=None)` -> Job
- `get_job(job_id)` -> Job or None, `list_jobs(state=None)` -> list[Job]
- `close()`

Tables: targets(id PK, data JSON), inventories(target_id PK, data JSON),
jobs(id PK, target_id, dedupe_key UNIQUE, plan JSON, state, lease_token,
lease_until, result JSON, created_at, updated_at),
events(id INTEGER PK, job_id, state, detail, created_at).
States pending -> leased -> verifying -> succeeded. Failure is failed.
Expired leases become reconciliation_required and cannot be silently reissued.
Report validates identity/token/lease, success+healthy required for verifying.
Verification alone can enter succeeded. failed/reconciliation_required blocks
further leases fleet-wide until operator investigates (fail closed pilot).
Transactions enforce per-host single active job and dedupe across connections.

## Integrations API — sprint 2

`remediator.integrations.wazuh.WazuhClient(url, username, password, ca_file=None,
timeout=15)`: `findings(targets)` -> list[Finding]. HTTPS and verified certs,
read-only index queries with pagination. Unknown/ambiguous agent IDs rejected.
Document exact mapping and freshness semantics of Wazuh state data.

`remediator.integrations.vendor.VendorResolver(evidence_file=None, timeout=15)`:
`resolve(finding, target)` -> Evidence or None. Implement real Debian tracker
lookup and/or Ubuntu vendor feed where practical, plus explicit administrator
evidence-file mode. Record source and distinguish source/binary package names.
No fix or unsupported combination returns None. Never invent a fixed version.

`remediator.integrations.planner.build_plan(finding, target, inventory, evidence,
now=None)` -> Plan or None. Match all identities and versions, require fresh
inventory/evidence <=24h and candidate >= vendor fix, candidate > installed.
Use `dpkg --compare-versions` with argv and checked return codes; central worker
requires dpkg available for APT comparisons. A current host must still match the
finding installed version. Generate UUID id, one-hour plan TTL.

## Endpoint API — sprint 3

`remediator.endpoint.executor.AptExecutor(target, runner=None)`:
`inventory()` -> Inventory, `execute(plan)` -> Result. runner defaults to
subprocess.run with shell=False, timeout, bounded output, fixed binary paths
and sanitized environment. Tests inject runner. Verify local OS/architecture,
current installed/candidate version and repository Origin immediately before
install. APT metadata must be refreshed before candidate resolution. Check
authentication stays enabled and preflight proposed package actions. For a
restricted pilot reject additional/removal/downgrade actions. Update exact
package/version. Health command comes only from trusted local target config.
No generic shell, package-manager flag injection, or arbitrary restart commands.
Failing preflight returns unsuccessful Result. No universal rollback claim.

`remediator.endpoint.connector.Connector(url, target, token, executor,
ca_file=None, timeout=30)`: `run_once()` -> dict. Inventory POST /v1/poll,
execute returned job locally, POST /v1/result with job_id/lease_token/result.
Persist completed jobs and pending reports to local SQLite before acknowledging
so duplicate deliveries and report failures do not repeat installation. Configure
via optional `state_path` constructor keyword (default runtime/connector.db).
HTTPS only, verify server certificate, token only in Authorization header.

## AI API — sprint 4

`remediator.ai.selector.Selector(url=None, model=None, token=None, timeout=15)`:
`select(finding, evidence, plan)` -> Plan. With URL use Ollama /api/chat JSON,
structured response only `{procedure, package, target_version}`. Validate exact
match to input validated plan. No tools/shell instructions from model. URL
allows HTTP only on loopback. Without URL use deterministic approved procedure
selection; document that mode has no model call. Errors fail closed.
`remediator.ai.selector.validate_proposal(proposal, plan)` -> Plan or ValueError.

## App, transport, config — sprint 5

`remediator.app.controller.Controller(config, store, wazuh, resolver, selector)`:
`tick(now=None)` -> dict counts. Read findings once, plan against registered
fresh inventory and evidence, select and enqueue. For verifying jobs require
newer inventory and a successful fresh Wazuh query showing CVE/package absent
for the target. Never close from missing/stale query data or disconnect alone.

`remediator.app.server.make_server(config, store)` -> HTTPServer. HTTPS in
production, per-node bearer tokens from environment variable names, constant
time checks, body size cap and no arbitrary paths. POST /v1/poll accepts
`{target_id, inventory}` and returns `{job: Job|null}`. POST /v1/result accepts
`{target_id, job_id, lease_token, result}` and returns `{job: Job}`. Match
authenticated target to body identity. Poll must match configured target.
Testing may use loopback HTTP only via explicit test flag in config.

Config is JSON with `database`, `listen` {host,port,cert_file,key_file}, `wazuh`
{url,username_env,password_env,ca_file?}, `ai` {url?,model?,token_env?},
`evidence_file` optional, `targets` list of Target plus `token_env`.
Endpoint JSON includes controller_url, target, token_env, ca_file?, state_path.
`remediator.app.config.load_config(path)` -> dict, secrets loaded via env by
callers. No committed secrets. Config validation must reject unsafe defaults.

CLI: `python -m remediator --config FILE {serve,tick,jobs}` and
`python -m remediator --config FILE connector [--once]`. serve runs polling
controller tick in a background loop and accepts connectors. Document worker
and endpoint service privileges. Support a complete simulated demo without
root, network, secrets, or changes to host packages. Do not fake a real repair.
