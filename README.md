# Automatic Wazuh remediation

This project reads Wazuh vulnerability inventory, matches vendor fixes to each
server, and automatically delivers eligible package updates through outbound
HTTPS connectors. A restricted local helper runs the update, configured service
restarts, and runtime health checks. The controller records success after fresh
endpoint inventory and Wazuh package evidence confirm the repair.

Python 3.12 and SQLite provide a single-controller pilot that can run on premises
or in any cloud. Each endpoint has its own credential and local package policy.
One job runs across the fleet at a time. Eligible jobs run without per-patch
approval. An AI model can select the validated update procedure through Ollama.
With `ai: {}`, procedure selection is deterministic and makes no model call.

## SQLite inventory and real Wazuh data

SQLite stores the source inventory as well as remediation jobs and audit events.
Successful Wazuh syncs atomically update active findings and observed assets.
Findings remain available after an application restart or a source outage. The
UI shows saved inventory with a warning until a fresh sync succeeds. A complete
successful scan can resolve disappeared findings in source history. Remediation
success still requires its separate endpoint and Wazuh verification checks.

To discover all systems in Wazuh, enable `wazuh.discover_assets`. Observation-only
operation accepts an empty `targets` list with automatic remediation disabled.

```json
{
  "wazuh": {
    "url": "https://your-indexer:9200",
    "username_env": "WAZUH_USERNAME",
    "password_env": "WAZUH_PASSWORD",
    "ca_file": "/etc/remediator/indexer-ca.pem",
    "discover_assets": true
  },
  "targets": [],
  "automatic_remediation": false
}
```

Combine those fields with the database, listener, and dashboard settings from
`examples/controller.json`. Windows, Kali, and other observed systems can appear
without being enrolled for patch execution. Execution eligibility continues to
require an explicit supported target policy and authenticated endpoint connector.

Credentials can come from the service environment or an optional owner-private
JSON file referenced by `credentials_file`. Its keys must be environment variable
names already declared in configuration. The file must have mode 0600 and remain
outside version control. Environment values take precedence. Configuration paths
resolve beside the controller JSON file.

Run the real controller with its configured data source.

```sh
python3 -m remediator --config /path/to/controller.json serve
```

The `ui-demo` command continues to use explicitly simulated data. Live controller
mode reads its Wazuh source and persisted SQLite inventory.

## Web dashboard

The application includes a responsive security workspace with overview,
searchable vulnerabilities, server assets, remediation history, activity, and
configuration views. Open a finding to review its package, server, candidate
version, and validation steps. Choose **Fix vulnerability** to queue the real
policy-checked remediation workflow. Eligible findings can also be selected
and queued together. Installation and Wazuh verification appear as separate
job stages.

Explore a local workspace with sample findings and simulated fixes.

```sh
python3 -m remediator ui-demo
```

Open `http://127.0.0.1:8765`. The demo stores its state in a temporary directory
and uses the actual controller, job store, policy checks, and verification flow
with simulated external systems. The single-file bundle supports the same command.

```sh
python3 dist/remediator.pyz ui-demo
```

For live operation, the dashboard is served at `/` by the controller's existing
HTTPS service. Add a dedicated operator credential through
`dashboard.token_env` and set that environment variable in the controller's
protected service environment. Sign in through the dashboard. Connector tokens
cannot grant operator access. Browser credentials stay in the current tab's
memory and are requested again after a reload.

The supplied controller example sets `automatic_remediation` to `false` for
click-to-fix operation. Set it to `true` to keep automatic patching enabled
alongside the dashboard. Existing configurations default to automatic operation.
Settings display the configured policies. Changes are made in protected JSON
configuration and applied on service restart.

## Run the controlled demonstration

On a Linux host with Python 3.12, `dpkg`, and `openssl` available, run from the
checkout directory.

```sh
python3 -m remediator demo
```

The demonstration uses the real planner, SQLite store, TLS server, connector,
verification controller, and vendor evidence-file reader. External Wazuh and
endpoint behavior are simulated. It creates a temporary certificate and database,
uses loopback HTTPS, and verifies exactly one simulated repair. Host packages
and services are untouched. It needs no external network, root, or credentials.

## Run as a single file

Build the complete application into one executable Python archive.

```sh
python3 scripts/build.py
python3 dist/remediator.pyz demo
```

Copy `dist/remediator.pyz` to a server and use its shared commands. Python 3.12
and the OS tools listed in the deployment guide are required on that server.
Supply each role's configuration and secrets externally.

```sh
python3 /opt/remediator/remediator.pyz serve --config /etc/remediator/controller.json
python3 /opt/remediator/remediator.pyz connector --config /etc/remediator/endpoint.json
```

The archive contains application code and dashboard assets. All roles, including `helper`,
are available through this file. The installed package offers the same commands.

## Install and verify

Create a virtual environment with Python 3.12. On systems missing venv support,
install the OS package providing it or use `uv venv`.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install '.[dev]'
python -m unittest discover -s tests -v
ruff check .
remediator demo
```

The runtime has no third-party Python dependencies. Ruff is a development tool.
The installed `remediator` command works from any directory. From a source
checkout, use `python3 -m remediator` with the same arguments.
CI runs the tests, lint, demonstration, and installed entry-point check.

## Configure automatic operation

Start from the files in `examples/` and follow [deployment instructions](docs/DEPLOYMENT.md).
They contain environment variable names for secrets. Set the Wazuh indexer URL,
CA certificate, read-only credentials, server-to-agent mapping, and a unique
32-character-or-longer token for each endpoint. The controller and matching
connector use the same per-endpoint token.

On the controller, run with an appropriately protected configuration file.

```sh
remediator --config /etc/remediator/controller.json serve
```

`serve` accepts connectors over TLS and runs the planning and verification loop.
For a single controller cycle or local job inspection, use these commands.

```sh
remediator --config /etc/remediator/controller.json tick
remediator --config /etc/remediator/controller.json jobs
```

The endpoint connector runs as an unprivileged service and contacts the local
root helper over a Unix socket.

```sh
remediator --config /etc/remediator/endpoint.json connector
```

`connector --once` runs a single durable cycle. Relative file paths resolve
beside their configuration file. Set absolute production database paths in
service deployments. Job inspection omits lease tokens.

## One application command

All roles use the same installed command and package.

| Command | Purpose |
| --- | --- |
| `remediator ui-demo` | Open the interactive local dashboard with simulated repairs |
| `remediator demo` | Exercise a complete simulated repair over HTTPS |
| `remediator serve --config FILE` | Run automatic planning, dispatch, and verification |
| `remediator connector --config FILE` | Connect one managed server to the controller |
| `remediator helper --config FILE --socket PATH --uid UID --gid GID` | Run the restricted local patch service |
| `remediator tick --config FILE` | Run one controller cycle |
| `remediator jobs --config FILE` | Inspect recorded outcomes |

The controller and connector run under dedicated service identities. The helper
runs with the local privileges needed for package installation and service
restarts. The supplied service units use this shared entry point.

The package follows the repair flow through these modules.

```text
remediator/
  app/            command, configuration, controller, and HTTPS service
  integrations/   Wazuh ingestion, vendor evidence, and patch planning
  agents/         planner, independent reviewer, and post-install verifier
  ai/             validated procedure selection
  core/           models, policy, and SQLite job history
  endpoint/       outbound connector and restricted local executor
```

The test suite imports these production modules directly and always runs the
integrated repair test. Sprint handoffs are retained in `notes/` as project history.

## Current support and verification

| Capability | Implemented behavior |
| --- | --- |
| Ubuntu 22.04 and 24.04 | Canonical OSV fixed-version matching and restricted APT execution |
| Debian 11, 12, and 13 | Release-specific Debian tracker matching and restricted APT execution |
| Other operating systems | Require another vendor and execution adapter |
| Package dependencies | Pilot accepts one existing package update with no additional package actions |
| Restarted services | Local root-owned allowlist plus `needrestart` checks |
| Reboot-required updates | Recorded as a failure requiring reconciliation |
| Recovery | Interrupted work is preserved for reconciliation, and further dispatch stops |
| AI | Optional Ollama structured-proposal selection with exact-plan validation |

The initial OS scope was selected because the supplied OS list remained a
placeholder. Python 3.12 must be available independently of the OS's default
Python version. This version implements the interfaces and controlled tests.
Live Wazuh connectivity, model inference, service restarts, and package installation
on your servers require environment validation before production rollout.

A job passes through `pending`, `leased`, `verifying`, and `succeeded`.
Failed health/runtime checks, unsupported reboot requirements, and interrupted
leases halt further fleet dispatch. Package downgrade is not assumed to be a
safe recovery procedure. [Deployment and recovery details](docs/DEPLOYMENT.md)

Wazuh's indexed package inventory lacks a mapped scan timestamp in current
field documentation. Verification therefore also checks an exact old-to-new
package version transition. An absent finding alone cannot close a repair.
[Wazuh inventory fields](https://documentation.wazuh.com/current/user-manual/capabilities/system-inventory/available-inventory-fields.html)

The Ubuntu resolver uses Canonical's supported OSV format. Debian comparisons
use `dpkg` so distribution package revisions and backported fixes are handled.
[Ubuntu OSV format](https://documentation.ubuntu.com/security/security-updates/osv/)

The five sprint modules and ownership are recorded in `PLAN.md` and
`CONTRACTS.md`. Integration decisions are recorded in `DECISIONS.md`.


## Three-agent patch workflow

Manual fixes and automatic jobs use the same three bounded Python roles:

1. **Planner** matches vendor evidence and the endpoint's repository candidate,
   then proposes an exact approved update. The existing optional Ollama selector
   can confirm that proposal; without model configuration no AI call is made.
2. **Reviewer** independently rechecks the finding, current endpoint inventory,
   trusted evidence, version ordering and package policy before a job is queued.
   A rejected review prevents enqueueing; it cannot override or rewrite a plan.
3. **Verifier** requires a healthy successful result, newer endpoint inventory,
   exact installed version, absence of the finding in a fresh complete Wazuh
   snapshot, and corroboration of the Wazuh package version transition.

The restricted local executor performs installation and its dependency dry run;
none of the three roles can generate arbitrary commands or grant permissions.
These roles run within the controller process, not separate security sandboxes.
Verification runs only after installation reports success. Plans/reviews for a
single job run in order even though their implementation sprints ran in parallel.

This update adds independent review; it does not enroll discovered servers,
add OS support, enable automatic patching, or prove application compatibility.
Unsupported/discovered hosts stay monitoring-only. A real staging patch and
application-specific health checks remain required before live automation.

### OpenRouter for planner tests

The planner supports an optional OpenRouter backend with the free NVIDIA
Nemotron 3.5 Super VL model. Add this to a controller configuration used for
testing:

```json
"ai": {
  "provider": "openrouter",
  "model": "nvidia/nemotron-3.5-super-vl:free",
  "token_env": "OPENROUTER_API_KEY"
}
```

Set `OPENROUTER_API_KEY` in the controller environment or its existing private
credentials file. The adapter requests strict JSON from OpenRouter's fixed
HTTPS endpoint and accepts only the original selection. Use synthetic or
sanitized findings because the request sends the CVE, package, and version
fields to the hosted model. A failed model response prevents queueing that
proposal. Existing Ollama configurations still work.

### NVIDIA NIM for planner tests

Use a private NVIDIA API key in the controller environment or its credentials
file. Configure hosted NVIDIA NIM under the controller's `ai` key:

```json
"ai": {
  "provider": "nvidia",
  "token_env": "NVIDIA_API_KEY"
}
```

The default model is `nvidia/nemotron-3.5-super-vl-120b-a12b`. Test on sanitized
findings. The hosted request contains the CVE, package, and versions. A model
error blocks that proposal, and model output must match the exact plan.

### LiteLLM for planner tests

Set a private `LITELLM_API_KEY` in the controller environment or credentials
file, and set the controller's `ai` configuration:

```json
"ai": {
  "provider": "litellm",
  "url": "https://your-litellm-host.example/v1",
  "model": "gpt-5-mini-ai",
  "token_env": "LITELLM_API_KEY"
}
```

The proxy must support strict JSON schemas on Chat Completions. The planner
sends a CVE, package, and version tuple and accepts only the exact proposed
selection. Use a proxy approved to receive those fields.
