"""Build exact APT updates only when all independent inputs agree."""

import subprocess
import time
import uuid

from ._common import cve, fresh, package, trusted_source, version


def compare_versions(left, operator, right):
    """Use Debian epoch/revision semantics, including backported fixes."""
    version(left)
    version(right)
    if operator not in {"lt", "le", "eq", "ge", "gt"}:
        raise ValueError("invalid version comparison")
    try:
        result = subprocess.run(
            ["/usr/bin/dpkg", "--compare-versions", left, operator, right],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=5, check=False,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError("dpkg version comparison unavailable") from exc
    if result.returncode not in (0, 1):
        raise RuntimeError("dpkg rejected version comparison")
    return result.returncode == 0


def build_plan(finding, target, inventory, evidence, now=None):
    """Return an eligible exact-version plan, or None when evidence is insufficient."""
    now = int(time.time()) if now is None else now
    if evidence is None or inventory is None:
        return None
    try:
        cve(finding["cve"])
        name = package(finding["package"])
        source = package(finding["source_package"])
        installed = version(finding["installed_version"])
        if target["os"] not in {"ubuntu", "debian"}:
            return None
        if finding["target_id"] != target["id"] or inventory["target_id"] != target["id"]:
            return None
        if name not in target["allowed_packages"]:
            return None
        for key in ("os", "os_version", "arch"):
            if target[key] != inventory[key] or target[key] != evidence[key]:
                return None
        if evidence["cve"] != finding["cve"] or evidence["package"] != name:
            return None
        if evidence["source_package"] != source:
            return None
        trusted_source(evidence["source_url"], target["os"])
        if not all(fresh(stamp, now) for stamp in (
                finding["observed_at"], inventory["observed_at"], evidence["retrieved_at"])):
            return None
        state = inventory["packages"][name]
        if (state["installed_version"] != installed or state["source_package"] != source
                or state["candidate_source_package"] != source
                or state["repository_origin"] not in target["allowed_origins"]):
            return None
        candidate = version(state["candidate_version"])
        fixed = version(evidence["fixed_version"])
        if not compare_versions(installed, "lt", fixed):
            return None
        if not compare_versions(candidate, "ge", fixed) or not compare_versions(candidate, "gt", installed):
            return None
        if not isinstance(finding["id"], str) or not finding["id"]:
            return None
    except (KeyError, TypeError, ValueError):
        return None
    return {
        "id": str(uuid.uuid4()), "target_id": target["id"], "finding_id": finding["id"],
        "cve": finding["cve"], "package": name, "installed_version": installed,
        "target_version": candidate, "procedure": "apt.security_update",
        "evidence": dict(evidence), "created_at": now, "expires_at": now + 3600,
    }
