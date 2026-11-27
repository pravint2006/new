# Sprint 3 handoff

## Built

- `AptExecutor` refreshes APT metadata, checks local platform and signed repository
  policy, matches package/source/version/architecture/Release Origin, simulates
  the exact package update, and rejects extra upgrades, new dependencies,
  removals, and downgrades. Commands use fixed argv, sanitized environment,
  bounded output, per-command timeouts, and a 720-second aggregate limit.
- Local application health is required before and after installation. The
  `needrestart` prerequisite checks kernel, microcode, services, user sessions,
  and containers. Root-configured `restart_services` are the only services
  automatically restarted. Remaining stale runtime or reboot requirements
  produce unsuccessful results and require reconciliation.
- Outbound HTTPS connector validates certificates, disables redirects, uses
  per-node Authorization headers, and persists execution/report state in a
  mode-0600 SQLite journal before side effects. A process lock prevents
  overlapping cycles. Lost report responses replay stored results, duplicate
  jobs reuse results, changed job content is rejected, and interrupted execution
  becomes a failed reconciliation report without reinstalling.
- Unix helper separates the unprivileged network process from root execution.
  Linux peer credentials restrict callers to root and the configured connector
  UID. Root-owned configuration and its parent directories define local policy.
  Only inventory and execute operations exist; messages are bounded. The
  socket is root:connector-group mode 0660 in a root-owned dedicated directory.

## Approved contract extension

The coordinator approved additive `Target.restart_services` as a list of safe
`.service` unit names, default empty. This is local policy only. Plans cannot
supply restart commands. Helper support adds `HelperClient(socket_path,
timeout=900)` and root CLI `python -m remediator.endpoint.helper --config FILE
--socket PATH --uid UID --gid GID`. Helper config is `{ "target": Target }`.
Application connector config uses `helper_socket` to instantiate the proxy.
CONTRACTS.md remains unchanged as instructed.

## Verified

- 25 standalone unittest cases pass without modifying host packages/services.
- Ruff E4/E7/E9/F passes using `uv tool run ruff check --select E4,E7,E9,F
  remediator/endpoint tests/test_endpoint.py`.
- Tests cover exact installation argv, changed candidates, additional dependency
  and removal rejection, repository origin matching, authentication bypass,
  local identity mismatches, runtime restart allowlists, unknown kernel state,
  bounded output/time, expired leases, replay/restart journal recovery, reused
  job content, HTTPS-only transport, secret placement, local peer authorization,
  writable-config rejection, and helper message limits.
- Coordinator independently assembled these modules with real core and
  integrations validators and reported all 75 tests passing before merge.

## Risks and explicit limits

No real host package installation, reboot, or restart was performed. A controlled
Ubuntu/Debian target with authenticated APT sources and `needrestart` must validate
actual installation and service recovery before production rollout. Kernel
reboots, container/user-session repairs, dependency-changing upgrades, and
universal package rollback are outside this executor's automatic procedures.
A pending reboot or stale runtime outside policy fails closed. APT maintainer
scripts execute vendor-trusted code with root privileges. The worker requires
normal writable local state while helper code/configuration must be installed
root-owned; never run the root helper from a connector-writable checkout.

Expired controller leases can reject a pending report, requiring investigation.
The application should use a 1200-second lease for the 720-second executor and
900-second helper client. The optional `allow_reboot` flag does not implement a
reboot procedure. The executor serializes helper requests and preflights APT,
but administrators should avoid concurrent external package maintenance during
an automated update.
