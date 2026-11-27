# Sprint 2 handoff

Owned integration modules implement Wazuh scroll snapshots, Debian vendor fixes,
administrator-provisioned vendor evidence, and exact APT version planning.

## Approved additive contract extension

The coordinator approved `WazuhClient.confirm_package(target, package,
installed_version, since=None, previous_version=None) -> bool`. Current Wazuh
package index mappings mark scan_time as unavailable. When genuine collection
scan timestamps exist they must be newer than installation. Otherwise a complete
fresh successful exact-package query showing the new version, distinct from the
provided previous installed version, corroborates synchronization. Missing,
ambiguous, or unchanged package states return false. This is version-transition
corroboration, not an indexed scan timestamp. The controller supplies the plan's
old version and the installation result's observed time and new version.

`Finding.observed_at` is query acquisition time. `vulnerability.detected_at` is
first detection time and must not be treated as the most recent scan. Fresh
connector inventory independently checks current installed software before
planning. Successful vulnerability disappearance alone cannot prove a repair.

## Support and risks

- Debian 11/12/13 source-package tracker lookups are automatic. The feed's
  resolved release-specific fixed version is required. Ignored, open, missing,
  or fixed_version=0 entries do not produce a repair plan.
- Ubuntu 22.04/24.04 resolves per-CVE Canonical OSV data automatically, matching
  ecosystem, source package, binary name and fixed binary version. Complex
  reintroduced ranges or ambiguous fixes return no plan. Administrator Evidence
  JSON remains an explicit provisioning mode, preserving original timestamps.
- Source package mapping requires Wazuh package.source or a binary/source name
  match. Missing mapping can safely block a plan for split binary packages.
- Evidence files are trusted administrator configuration and must be protected
  from writes by endpoint users and AI processes.
- Native dpkg comparisons are required on the central worker. No lexical
  comparison is used for Debian epoch/revision/backport semantics.
- Live Wazuh credentials and a disposable test host were not supplied. Tests use
  controlled HTTP and package fixtures. No live package installs were performed.

## Primary sources consulted

- https://documentation.wazuh.com/current/user-manual/capabilities/vulnerability-detection/how-it-works.html
- https://documentation.wazuh.com/current/user-manual/capabilities/system-inventory/available-inventory-fields.html
- https://security-team.debian.org/security_tracker.html
- https://security-tracker.debian.org/tracker/data/json

- https://documentation.ubuntu.com/security/security-updates/osv/

## Verification

24 standalone unittest cases pass, Ruff E4/E7/E9/F passes, git diff --check passes.
Live read-only HTTPS smoke lookups also succeeded against Canonical OSV for
CVE-2025-6491/php8.3-cli/Ubuntu24.04 (fixed 8.3.6-0ubuntu0.24.04.5) and the Debian
tracker for CVE-2024-5535/libssl3/Debian12 (fixed 3.0.15-1~deb12u1). Those are
feed compatibility checks, not installation or live Wazuh verification.
