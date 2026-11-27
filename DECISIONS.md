# Decisions

- User approved Python, SQLite, outbound connectors, and restricted execution.
- User superseded sequential sprints with independent worktrees and one final
  integration gate. Available tool capacity allows three subagents at a time.
- Use Ubuntu/Debian as the initial execution adapter because the OS selection
  remains a placeholder. Other platforms return explicit unsupported outcomes.
- Use Python standard-library runtime and unittest to minimize installation
  dependencies. Ruff is a development-only lint tool.
- Use integer UTC epoch seconds in persisted JSON and SQLite for unambiguous
  freshness and lease checks.
- Package updates may require service restart or reboot. Automatically execute
  only configured permitted actions. Failed updates enter recovery-required
  states because package downgrade is not a universal safe rollback.
- AI uses an optional configurable Ollama HTTP adapter and selects only validated
  procedure identifiers. Vendor evidence and local checks authorize execution.
- Existing sprint_1 agent is reused for branch sprint-1 so the project uses
  exactly five subagents in total.
- Ignore local credentials, private keys, runtime databases, and build outputs
  before introducing application files to keep generated and secret data out of Git.
- Keep the implementation cloud independent because targets include on-premises
  servers and multiple cloud providers.
- Track live installation verification separately from simulated tests so the
  delivered support matrix reflects evidence.
- Keep connector networking unprivileged and run APT behind a local Unix-socket
  helper with root-owned configuration and peer-identity checks.
- Add optional Wazuh confirm_package verification because disappearance of a
  finding alone cannot prove the endpoint inventory synchronized after repair.
  Current indexed Wazuh package inventory has no mapped scan_time. An exact
  old-to-new package version transition can corroborate synchronization when
  the controller supplies both versions; otherwise require a real timestamp.
- Make additive helper_socket config and confirm_package APIs integration
  extensions recorded here. CONTRACTS.md stays frozen after branch launch.
- Use uv to install development-only Ruff because system Python lacks pip and
  ensurepip. Runtime and unit tests still use Python's standard library.
- Use an explicit 1200-second app lease to cover bounded package refresh,
  preflight, installation and health checks. Store's public default remains 300.
- The APT pilot records reboot-required and recovery-required outcomes explicitly.
  Automatic reboot scheduling and application-specific recovery need additional
  procedures and are not claimed as implemented by a package update alone.
- Serialize the pilot fleet to one leased or verifying job at a time so the
  first failed canary prevents subsequent endpoints from receiving jobs.
- Add local-only restart_services policy and a fixed systemctl restart operation.
  Require needrestart runtime checks for real repair execution so a replaced
  library still loaded by a running service cannot be declared repaired.
- Bound app verification waiting to 24 hours by default. Timeout records failure
  and keeps fleet dispatch halted instead of implying a successful repair.
- Defer TLS handshakes to bounded request threads with socket timeouts so a
  silent TLS client cannot block the controller's accepting thread.
- Redact lease credentials from CLI output and ignore SQLite WAL/SHM sidecars
  as well as the primary databases to protect runtime state from commits.

- User requested post-sprint consolidation. Publish one remediator command for
  demo, controller, connector, helper, and inspection, sharing the existing runtime.
- Remove temporary sprint test fallbacks and integration skips so the merged
  application must be present for its tests to pass.
- Retire only clean, fully merged sprint worktrees. Preserve sprint branches and
  committed handoffs so their work remains recoverable in the single main checkout.
- Deliver a self-contained Python zipapp as dist/remediator.pyz so the user can
  copy and run one application file with the existing role and privilege model.
  The archive includes only Python application sources and uses no new runtime dependency.
