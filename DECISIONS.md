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
