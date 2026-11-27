# Sprint 1 handoff

Implemented strict JSON contract validation, vendor URL and package-version
policy, SQLite targets/inventory/jobs/events storage, atomic duplicate protection,
constant-time lease token checks, and durable reconciliation for expired jobs.
Installation results enter verification only after exact version, health, and
no-pending-reboot checks. Fresh Wazuh verification is the controller's duty.

The pilot runs one leased or verifying job across the entire fleet at a time.
SQLite immediate transactions serialize dispatch across connections. Failed or
reconciliation-required jobs stop new dispatch until operator investigation.
Repeated identical reports are idempotent, including retries after lease expiry
once the first result has already been accepted.

Models copy input objects, accept missing repository candidates as null inventory
fields, and reject executable plan extensions. Target optional configuration
fields are retained for owning modules to validate. dpkg performs real Debian
package version ordering. No third-party runtime dependencies were introduced.

New database directories use mode 0700 and database files use mode 0600. Existing
parent directory permissions are left to deployment ownership. Deploy under a
protected service-owned directory so SQLite WAL and SHM files remain protected.
Do not store bearer credentials inside target JSON. Database paths cannot be
symbolic links.

Verified 26 core unittest checks, including cross-connection enqueue and lease
races, two-target fleet dispatch, persistence, expiry reconciliation, stale
inventory rejection, identity/token mismatch, injection inputs, trusted vendor
URLs, backport revision ordering, failure halts, and separate final verification.
Ruff configured for E4/E7/E9/F, Python 3.12. Packaging uses setuptools as a build
dependency and Ruff only as a development dependency.

Risks and limits remain explicit. The schema has no automatic fleet-halt reset
API. A failed job requires operator investigation before dispatch is restored.
Reboot-required outcomes stop in failed state until a supported reboot/recovery
flow exists. Runtime tests do not install packages or prove live-host remediation.
The database is single-controller state, not an HA distributed queue. No schema
migration is currently necessary for this fresh implementation.
