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

## Run the controlled demonstration

On a Linux host with Python 3.12, `dpkg`, and `openssl` available, run from the
checkout directory.

```sh
python3 -m remediator.app.demo
```

The demonstration uses the real planner, SQLite store, TLS server, connector,
verification controller, and vendor evidence-file reader. External Wazuh and
endpoint behavior are simulated. It creates a temporary certificate and database,
uses loopback HTTPS, and verifies exactly one simulated repair. Host packages
and services are untouched. It needs no external network, root, or credentials.

## Install and verify

Create a virtual environment with Python 3.12. On systems missing venv support,
install the OS package providing it or use `uv venv`.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install '.[dev]'
python -m unittest discover -s tests -v
ruff check .
python -m remediator.app.demo
```

The runtime has no third-party Python dependencies. Ruff is a development tool.
The installed command works from other directories through `python -m remediator`.
CI runs the tests, lint, demonstration, and installed entry-point check.

## Configure automatic operation

Start from the files in `examples/` and follow [deployment instructions](docs/DEPLOYMENT.md).
They contain environment variable names for secrets. Set the Wazuh indexer URL,
CA certificate, read-only credentials, server-to-agent mapping, and a unique
32-character-or-longer token for each endpoint. The controller and matching
connector use the same per-endpoint token.

On the controller, run with an appropriately protected configuration file.

```sh
python -m remediator --config /etc/remediator/controller.json serve
```

`serve` accepts connectors over TLS and runs the planning and verification loop.
For a single controller cycle or local job inspection, use these commands.

```sh
python -m remediator --config /etc/remediator/controller.json tick
python -m remediator --config /etc/remediator/controller.json jobs
```

The endpoint connector runs as an unprivileged service and contacts the local
root helper over a Unix socket.

```sh
python -m remediator --config /etc/remediator/endpoint.json connector
```

`connector --once` runs a single durable cycle. Relative file paths resolve
beside their configuration file. Set absolute production database paths in
service deployments. Job inspection omits lease tokens.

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
