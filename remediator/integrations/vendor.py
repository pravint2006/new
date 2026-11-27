"""Vendor fixed-version evidence, with an explicit trusted-file provisioning mode."""

import json
import time
from pathlib import Path

from ._common import cve, opener, package, request_json, trusted_source, version

DEBIAN_FEED = "https://security-tracker.debian.org/tracker/data/json"
UBUNTU_RELEASES = {"22.04": "Ubuntu:22.04:LTS", "24.04": "Ubuntu:24.04:LTS"}
DEBIAN_RELEASES = {"11": "bullseye", "12": "bookworm", "13": "trixie"}


class VendorResolver:
    """Resolve Debian source-package fixes or administrator-provisioned evidence.

    An evidence file is a JSON list of Evidence objects, or {"evidence": [...]};
    its timestamps are preserved. It is a trusted administrator input and must
    be protected against writes by endpoint users and model processes.
    """

    def __init__(self, evidence_file=None, timeout=15):
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        self.evidence_file = evidence_file
        self.timeout = timeout
        self._opener = opener()
        self._cache = None
        self._cache_time = 0

    def resolve(self, finding, target):
        try:
            cve(finding["cve"])
            package(finding["package"])
            package(finding["source_package"])
            if finding["target_id"] != target["id"]:
                return None
            if target["os"] not in {"ubuntu", "debian"}:
                return None
        except (KeyError, TypeError, ValueError):
            return None
        if self.evidence_file is not None:
            return self._from_file(finding, target)
        if target["os"] == "ubuntu":
            return self._from_ubuntu_osv(finding, target)
        release = DEBIAN_RELEASES.get(target.get("os_version"))
        if release is None:
            return None
        now = int(time.time())
        if self._cache is None or now - self._cache_time >= 3600:
            self._cache = request_json(
                self._opener, DEBIAN_FEED, timeout=self.timeout, max_bytes=100 * 1024 * 1024,
            )
            self._cache_time = now
        try:
            entry = self._cache[finding["source_package"]][finding["cve"]]["releases"][release]
            fixed = entry.get("fixed_version")
            if entry.get("status") != "resolved" or not fixed or fixed == "0":
                return None
            version(fixed)
        except (KeyError, TypeError, ValueError):
            return None
        return {
            "cve": finding["cve"], "package": finding["package"],
            "source_package": finding["source_package"], "os": target["os"],
            "os_version": target["os_version"], "arch": target["arch"],
            "fixed_version": fixed,
            "source_url": "https://security-tracker.debian.org/tracker/" + finding["cve"],
            "retrieved_at": self._cache_time,
        }

    def _from_ubuntu_osv(self, finding, target):
        ecosystem = UBUNTU_RELEASES.get(target.get("os_version"))
        if ecosystem is None:
            return None
        identifier = finding["cve"]
        year = identifier.split("-")[1]
        url = ("https://raw.githubusercontent.com/canonical/ubuntu-security-notices/"
               "main/osv/cve/" + year + "/UBUNTU-" + identifier + ".json")
        data = request_json(self._opener, url, timeout=self.timeout)
        if data.get("id") != "UBUNTU-" + identifier or data.get("withdrawn"):
            return None
        if identifier not in data.get("upstream", []) + data.get("aliases", []):
            return None
        matches = []
        for affected in data.get("affected", []):
            if not isinstance(affected, dict):
                raise ValueError("malformed Ubuntu affected package")
            info = affected.get("package", {})
            if (info.get("ecosystem") != ecosystem
                    or info.get("name") != finding["source_package"]):
                continue
            ranges = affected.get("ranges", [])
            # Complex/reintroduced ranges require a dedicated implementation.
            if len(ranges) != 1 or ranges[0].get("type") != "ECOSYSTEM":
                continue
            events = ranges[0].get("events", [])
            if len(events) != 2 or set(events[0]) != {"introduced"} or set(events[1]) != {"fixed"}:
                continue
            source_fixed = version(events[1]["fixed"])
            introduced = events[0]["introduced"]
            if introduced != "0":
                from .planner import compare_versions
                if not compare_versions(finding["installed_version"], "ge", version(introduced)):
                    continue
            binaries = affected.get("ecosystem_specific", {}).get("binaries", [])
            for binary in binaries:
                if binary.get("binary_name") == finding["package"].split(":")[0]:
                    binary_fixed = version(binary.get("binary_version"))
                    # Ubuntu CVE records expose binary versions for the fixed
                    # source upload. Require exact association to this event.
                    if binary_fixed != source_fixed:
                        continue
                    matches.append(binary_fixed)
        if len(matches) != 1:
            return None
        return {
            "cve": identifier, "package": finding["package"],
            "source_package": finding["source_package"], "os": target["os"],
            "os_version": target["os_version"], "arch": target["arch"],
            "fixed_version": matches[0],
            "source_url": "https://ubuntu.com/security/" + identifier,
            "retrieved_at": int(time.time()),
        }

    def _from_file(self, finding, target):
        try:
            path = Path(self.evidence_file)
            if path.stat().st_size > 16 * 1024 * 1024:
                raise RuntimeError("evidence file exceeds size limit")
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise RuntimeError("cannot read provisioned evidence file") from exc
        entries = data.get("evidence") if isinstance(data, dict) else data
        if not isinstance(entries, list):
            raise ValueError("evidence file must contain a list")
        matches = []
        for entry in entries:
            if not isinstance(entry, dict):
                raise ValueError("invalid provisioned evidence entry")
            expected = {key: finding[key] for key in ("cve", "package", "source_package")}
            expected.update({key: target[key] for key in ("os", "os_version", "arch")})
            if any(entry.get(key) != value for key, value in expected.items()):
                continue
            version(entry.get("fixed_version"))
            trusted_source(entry.get("source_url", ""), target["os"])
            stamp = entry.get("retrieved_at")
            if not isinstance(stamp, int) or isinstance(stamp, bool) or stamp < 0:
                raise ValueError("invalid provisioned evidence timestamp")
            matches.append(dict(entry))
        if len(matches) > 1:
            raise ValueError("ambiguous provisioned evidence")
        return matches[0] if matches else None
