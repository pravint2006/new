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

- Integrate a buildless HTML/CSS/JavaScript dashboard into the existing Python
  HTTPS controller so UI actions reuse the established remediation boundaries.
- Use a dedicated operator bearer token, held in tab memory, separate from node
  credentials. The pilot has one operator identity and no multi-user role model.
- Add manual mode as an optional boolean. Preserve automatic operation for
  existing configurations and make the UI example explicitly click-to-fix.
- Display detected Debian packages beyond the patch allowlist while retaining
  allowlist enforcement in planning and local execution.
- Keep dashboard snapshots in controller memory and reuse existing SQLite job
  and event tables. Expose credential-free read models through the UI API.
- Package static assets in both the wheel and the one-file Python archive.
- Provide an isolated loopback ui-demo with real workflow state and simulated
  external systems to make the full UI usable before live credentials exist.
- Use Node only in CI to syntax-check the browser script. The application and
  its static frontend require no Node installation or third-party Python runtime.
- Use full-width dashboard content with 32px desktop padding to avoid centered
  side gaps on wide displays and zoomed-out browser windows.

- Persist complete Wazuh snapshots in additive SQLite inventory tables, retaining
  source failures, first-seen history, and resolved records across restarts.
- Keep observed assets independent of approved execution targets so unsupported
  operating systems and arbitrary application names can be displayed safely.
- Key stored snapshots by indexer URL, discovery mode, and configured agent mapping
  to prevent unrelated cached inventories appearing after connection changes.
- Serialize source syncs and commit each complete snapshot in one transaction;
  normalize malformed-source and SQLite errors so collection remains retryable.
- Provision a dedicated inventory-reader identity for the existing local Wazuh
  source. Its Wazuh state-index grants are read-only. Preserve existing platform
  role mappings and keep administrator credentials outside the application.
- Store local reader and operator credentials in an ignored owner-private runtime
  file. Load only configured secret names, with environment overrides preserved.
- Run the local real-data dashboard on loopback with observation-only discovery.
  Existing monitored systems remain unenrolled for patch execution.
- Avoid rewriting unchanged source payloads. Derive active observation freshness
  from the successful source generation and fetch long descriptions on demand.

- Reduce table descriptions to 120 characters; keep complete text in the authenticated detail endpoint to cut initial inventory transfer.
- Authenticate conditional dashboard requests before returning an ETag match; retain data only in tab memory and discard validators on lock.
- Show connecting feedback, disable duplicate refreshes, and bound browser requests to 30 seconds so slow connections have visible progress and retry.

- Open vulnerability browsing with agent cards and scoped counts; preserve an explicit all-findings view, clear selections when switching agents, and offer 10/25/50/100 rows per page.

- Implement planner/reviewer/verifier as bounded Python agent roles with deterministic safety gates and the existing optional planner selector; this adds independent review without introducing model-generated execution.
- Run the three isolated module sprints concurrently, then integrate and test them before pushing; keep existing OS/enrollment and execution permissions unchanged.
