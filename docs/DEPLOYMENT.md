# Deployment and operation

## Controller preparation

Install Python 3.12 and the project in a protected installation directory.
The controller needs `dpkg` for Debian package version comparisons, TLS access
to your Wazuh indexer, and HTTPS access to Canonical and Debian vendor metadata.
SQLite supports one controller process. Keep the database, WAL, and SHM files
on a private local filesystem, with a protected parent directory. Back up the
database using SQLite's supported backup tools while it is active.

Create a dedicated controller service identity and a private writable state
directory, such as `/var/lib/remediator-controller`. Install Python code under
`/opt/remediator/venv`, owned by root and unwritable by service identities.
Copy the controller JSON example to `/etc/remediator/controller.json`, protect
it from modification by endpoint identities, and set `database` to
`/var/lib/remediator-controller/controller.db`.

Provision a valid controller TLS certificate and private key for its hostname.
The certificate must cover the hostname used by connectors. Allow inbound
controller HTTPS from managed endpoints. The endpoint connection uses a distinct
bearer token per server over verified TLS. There is no inbound server shell
connection requirement.

Keep Wazuh credentials in `/etc/remediator/controller.env`, root-owned with mode
0600. Use the environment variable names referenced in the JSON config. Give the
Wazuh identity read-only access to vulnerability and package inventory indices.
Add each endpoint's token under its own environment variable name. Do not
reuse tokens between servers or place credentials in URLs.

Install `examples/remediator-controller.service` after adapting its paths.
The controller identity needs read access to its TLS key and configuration and
write access to its state directory. `serve` runs a controller tick every
`tick_interval` seconds while accepting connector requests.

## Endpoint preparation

Supported endpoints need Python 3.12, APT/dpkg, systemd, and `needrestart`.
Install `needrestart` through your organization's package-management process.
APT sources must be managed by the administrator, authenticated, and configured
for the host release. The helper rejects globally disabled authentication and
per-repository `trusted=yes`. The APT Release Origin must match local policy.
Vendor subscription packages still need the corresponding repository entitlement.

Create an unprivileged `remediator-connector` identity and private
`/var/lib/remediator-connector` directory. Install the application in a root-owned
Python environment. The connector identity must have no permission to modify
that environment, helper configuration, health executable, or package sources.

Copy `examples/helper.json` to `/etc/remediator/helper.json`, owned by root
with mode 0600. Every parent directory must also be root-owned and unwritable
by group or others. The file's target is the helper's independent local policy.
Adapt these fields for the actual host.

- Set `id`, Wazuh agent ID, OS release, and Debian architecture (`amd64`, for example).
- List each permitted package and expected APT Origin.
- Set `health_command` to an absolute root-owned executable in protected directories.
  It must check the affected application and exit zero only when healthy.
- List permitted systemd service units in `restart_services` when the package
  affects a running service. The helper chooses operations only from local policy.
- Keep `allow_reboot` false for this pilot. Automatic reboot is currently unsupported.

Copy `examples/endpoint.json` to `/etc/remediator/endpoint.json` and use the same
identity and package policy as the controller/helper. Set `state_path` to
`/var/lib/remediator-connector/connector.db`. Set the controller URL and trusted
CA path. Provision only this endpoint's token in root-owned mode0600
`/etc/remediator/connector.env`. Systemd reads it before dropping privileges.

Prepare `/etc/remediator/helper.env` with the numeric `CONNECTOR_UID` and
`CONNECTOR_GID` obtained from the dedicated service identity. Install the example
helper and connector unit files. The helper's command is equivalent to this
invocation, using the actual numeric values.

```sh
/opt/remediator/venv/bin/python -m remediator.endpoint.helper \
  --config /etc/remediator/helper.json \
  --socket /run/remediator/helper.sock \
  --uid CONNECTOR_UID --gid CONNECTOR_GID
```

The helper runs as root and accepts only bounded inventory/update operations
from the configured local peer UID. It creates a root-owned socket with the
connector's group and restrictive permissions. Its privileged access is needed
for package installation and configured service restart. The connector sends
no generic command to the helper. Start the helper before the connector.
The helper unit owns its systemd runtime directory so normal service stops clean
up the socket before restart. A stale socket outside that lifecycle requires
inspection before removal and service restart.

## Automatic repair behavior

The connector publishes fresh inventory. The controller maps each Wazuh finding
to the target, resolves a vendor fixed version, checks the repository candidate,
and enqueues a validated exact-version update. It dispatches one fleet canary
at a time. The connector journals delivery before invoking the helper and journals
the result before reporting it. Lost report responses are retried without
repeating installation. A crash during execution enters reconciliation.

The helper refreshes APT metadata, checks identity/origin/source package,
checks current version, simulates the update, and rejects extra packages,
removals, or downgrades. It checks health before and after, restarts only allowed
local service units, and checks `needrestart` state. Pending kernel, microcode,
session, container, or reboot requirements can block a verified repair.

A reported installation enters `verifying`. The controller requires a newer
connector inventory showing the exact installed version, a complete fresh
Wazuh query with the finding absent, and an exact package inventory transition.
The Wazuh package query must match the configured agent and package uniquely.
Missing evidence keeps the job open. `verification_timeout` defaults to 86400
seconds and eventually records failure and halts dispatch.

## AI configuration

An empty `ai` object selects the approved procedure deterministically. To use
an actual model, configure an existing Ollama-compatible service.

```json
{"ai": {"url": "http://127.0.0.1:11434", "model": "YOUR_INSTALLED_MODEL"}}
```

Use HTTPS for remote model services and an optional `token_env` reference for
authentication. The selector requests structured procedure/package/version
fields and rejects any deviation from the independently built plan. Model
errors defer that finding. No model-supplied command is executed.
[Ollama chat API](https://docs.ollama.com/api/chat)

## Recovery and verification limits

Failed jobs and expired leases stop fleet dispatch. Inspect endpoint package
state, service health, connector journal, and controller events before recovering.
This version intentionally has no generic fleet-reset command. Preserve evidence
and choose a tested recovery procedure appropriate to the application. Taking
an old package version from a cache does not establish safe application recovery.
Do not delete the database or connector journal to force retries.

Use the controlled demo and full suite before connecting a pilot endpoint.
Current tests exercise protocol boundaries, durable records, matching, and
simulated command results. Live installation, package signatures/repository
availability, Wazuh schema compatibility, inference, and service-specific health
checks still need to be validated in your environment. Begin with one disposable
non-production endpoint and an actual affected package with an available fix.

## Optional external services

SMTP and external database credentials are optional. Job history lives in local
SQLite. This implementation performs remediation without notification delivery.
An MCP server is optional because all runtime integrations use direct APIs.
