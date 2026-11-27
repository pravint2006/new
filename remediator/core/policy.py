"""Deterministic authorization of a patch plan for a configured target."""

import subprocess
import time
from urllib.parse import urlsplit

from remediator.core.models import validate_plan, validate_target


MAX_EVIDENCE_AGE = 24 * 60 * 60


def _version_matches(left, operator, right):
    try:
        result = subprocess.run(
            ["/usr/bin/dpkg", "--compare-versions", left, operator, right],
            shell=False, check=False, capture_output=True, timeout=10,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise RuntimeError("dpkg version comparison is unavailable") from error
    if result.returncode not in (0, 1):
        raise ValueError("Invalid Debian package version")
    return result.returncode == 0


def validate_plan_for_target(plan, target, now=None):
    plan = validate_plan(plan)
    target = validate_target(target)
    now = int(time.time()) if now is None else now
    if type(now) is not int or now < 0:
        raise ValueError("Invalid policy timestamp")
    if plan["target_id"] != target["id"]:
        raise ValueError("Plan target mismatch")
    if plan["package"] not in target["allowed_packages"]:
        raise ValueError("Package is outside target policy")
    if plan["created_at"] > now or plan["expires_at"] <= now:
        raise ValueError("Plan is expired or created in the future")
    evidence = plan["evidence"]
    for name in ("cve", "package"):
        if evidence[name] != plan[name]:
            raise ValueError(f"Evidence {name} mismatch")
    for name in ("os", "os_version", "arch"):
        if evidence[name] != target[name]:
            raise ValueError(f"Evidence {name} mismatch")
    age = now - evidence["retrieved_at"]
    if age < 0 or age > MAX_EVIDENCE_AGE:
        raise ValueError("Evidence is stale or from the future")
    try:
        url = urlsplit(evidence["source_url"])
        valid_host = {
            "ubuntu": ("ubuntu.com", "/security/"),
            "debian": ("security-tracker.debian.org", "/tracker/"),
        }[target["os"]]
        valid_url = (
            url.scheme == "https" and url.hostname == valid_host[0]
            and url.path.startswith(valid_host[1])
            and url.username is None and url.password is None
            and url.port in (None, 443) and not url.query and not url.fragment
        )
    except ValueError as error:
        raise ValueError("Invalid evidence URL") from error
    if not valid_url:
        raise ValueError("Evidence URL is outside trusted vendor paths")
    if not _version_matches(plan["target_version"], "ge", evidence["fixed_version"]):
        raise ValueError("Target version does not contain the vendor fix")
    if not _version_matches(plan["target_version"], "gt", plan["installed_version"]):
        raise ValueError("Target version must upgrade the installed package")
