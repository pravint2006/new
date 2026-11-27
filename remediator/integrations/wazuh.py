"""Read complete Wazuh state snapshots without trusting detection age as scan age."""

import base64
import hashlib
import json
import time
import urllib.parse

from ._common import cve, epoch, opener, package, request_json, source_name, version


class WazuhClient:
    """Verified HTTPS client for the Wazuh indexer, requiring read-only roles.

    observed_at is acquisition time, not vulnerability.detected_at. A connector
    inventory independently proves installed-version freshness. confirm_package
    checks post-install package synchronization before success is recorded.
    """

    def __init__(self, url, username, password, ca_file=None, timeout=15):
        parsed = urllib.parse.urlsplit(url)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username
                or parsed.password or parsed.query or parsed.fragment):
            raise ValueError("Wazuh indexer URL must be HTTPS without embedded credentials")
        if not isinstance(username, str) or not username or ":" in username:
            raise ValueError("invalid Wazuh username")
        if not isinstance(password, str) or not password or timeout <= 0:
            raise ValueError("Wazuh credential and positive timeout required")
        self.url = url.rstrip("/")
        self.timeout = timeout
        credentials = base64.b64encode((username + ":" + password).encode()).decode("ascii")
        self._headers = {"Authorization": "Basic " + credentials}
        self._opener = opener(ca_file)

    def _request(self, path, body, method="POST"):
        return request_json(
            self._opener, self.url + path, timeout=self.timeout,
            body=body, headers=self._headers, method=method,
        )

    def _snapshot(self, index, query):
        """Scroll a stable snapshot and reject partial shards or truncated totals."""
        response = self._request(
            "/" + index + "/_search?scroll=1m",
            {"size": 1000, "query": query, "sort": ["_doc"], "track_total_hits": True},
        )
        hits = []
        scroll_id = None
        total = None
        try:
            while True:
                if response.get("timed_out") or response.get("_shards", {}).get("failed", 0):
                    raise RuntimeError("Wazuh snapshot is incomplete")
                scroll_id = response.get("_scroll_id", scroll_id)
                block = response.get("hits")
                if not isinstance(block, dict) or not isinstance(block.get("hits"), list):
                    raise RuntimeError("Wazuh returned malformed hits")
                count = block.get("total")
                if total is None:
                    if isinstance(count, dict) and count.get("relation") == "eq":
                        count = count.get("value")
                    if not isinstance(count, int) or isinstance(count, bool) or count < 0:
                        raise RuntimeError("Wazuh total must be exact")
                    total = count
                page = block["hits"]
                hits.extend(page)
                if len(hits) > total:
                    raise RuntimeError("Wazuh returned inconsistent totals")
                if len(hits) == total:
                    return hits
                if not page or not isinstance(scroll_id, str) or not scroll_id:
                    raise RuntimeError("Wazuh snapshot was truncated")
                response = self._request("/_search/scroll", {"scroll": "1m", "scroll_id": scroll_id})
        finally:
            if scroll_id:
                try:
                    self._request("/_search/scroll", {"scroll_id": [scroll_id]}, method="DELETE")
                except RuntimeError:
                    # Scroll expiry is bounded and cleanup must not mask query errors.
                    pass

    def findings(self, targets):
        mapping = {}
        target_ids = set()
        for target in targets:
            agent_id = target.get("wazuh_agent_id")
            target_id = target.get("id")
            if (not isinstance(agent_id, str) or not agent_id
                    or not isinstance(target_id, str) or not target_id
                    or agent_id in mapping or target_id in target_ids):
                raise ValueError("target to Wazuh agent mapping must be unique")
            mapping[agent_id] = target
            target_ids.add(target_id)
        if not mapping:
            return []
        hits = self._snapshot("wazuh-states-vulnerabilities-*", {
            "bool": {"filter": [{"terms": {"agent.id": list(mapping)}}]},
        })
        now = int(time.time())
        result = {}
        for hit in hits:
            try:
                source = hit["_source"]
                agent = source["agent"]["id"]
                if agent not in mapping:
                    raise ValueError("unknown Wazuh agent in findings")
                target = mapping[agent]
                package_data = source["package"]
                vuln = source["vulnerability"]
                if str(vuln.get("status", "active")).lower() in {"solved", "resolved"}:
                    continue
                name = package(package_data["name"])
                installed = version(package_data["version"])
                identifier = cve(vuln["id"])
                if package_data.get("type", "deb") != "deb":
                    continue
                host_os = source.get("host", {}).get("os", {})
                # Architecture strings may differ between Wazuh and dpkg. APT
                # inventory and vendor matching validate the exact local arch.
                if host_os.get("type") and host_os["type"] not in {"linux", "ubuntu", "debian", "kali"}:
                    continue
                source_package = source_name(package_data.get("source"), name.split(":")[0])
                key = (target["id"], identifier, name, installed)
                stable_id = hashlib.sha256(json.dumps(key).encode()).hexdigest()
                result[key] = {
                    "id": stable_id, "target_id": target["id"], "cve": identifier,
                    "package": name, "installed_version": installed,
                    "source_package": source_package, "observed_at": now,
                    "severity": str(vuln.get("severity", "Unknown"))[:32],
                    "description": str(vuln.get("description", ""))[:4000],
                }
            except (KeyError, TypeError) as exc:
                raise ValueError("malformed Wazuh vulnerability record") from exc
        return list(result.values())

    def inventory_snapshot(self, targets):
        """Read all observed systems and software, with execution policy kept separate."""
        mapping = {target["wazuh_agent_id"]: target["id"] for target in targets}
        if len(mapping) != len(targets) or len(set(mapping.values())) != len(targets):
            raise ValueError("Configured agent mappings must be unique")
        registered_ids = set(mapping.values())

        def identity(agent):
            agent_id = agent.get("id")
            if not isinstance(agent_id, str) or not agent_id or len(agent_id) > 128:
                raise ValueError("Observed system has no valid Wazuh agent ID")
            target_id = mapping.get(agent_id)
            if target_id is None:
                target_id = "observed-" + hashlib.sha256(agent_id.encode()).hexdigest()[:24]
                if target_id in registered_ids:
                    raise ValueError("Discovered and configured asset identities collide")
            return agent_id, target_id

        # Neither a missing inventory index nor a partial query is an empty scan.
        systems = self._snapshot("wazuh-states-inventory-system-*", {"match_all": {}})
        vulnerability_hits = self._snapshot("wazuh-states-vulnerabilities-*", {"match_all": {}})
        now = int(time.time())
        assets = {}
        for hit in systems:
            source = hit["_source"]
            agent = source["agent"]
            agent_id, target_id = identity(agent)
            host = source.get("host", {})
            operating_system = host.get("os", {})
            asset = {"id": target_id, "agent_id": agent_id,
                     "display_name": str(agent.get("name") or host.get("hostname") or agent_id),
                     "os": str(operating_system.get("platform") or operating_system.get("name") or "Unknown"),
                     "os_version": str(operating_system.get("version") or "Unknown"),
                     "arch": str(host.get("architecture") or "Unknown")}
            if target_id in assets and assets[target_id] != asset:
                raise ValueError("System inventory has ambiguous agent identities")
            assets[target_id] = asset
        findings = {}
        for hit in vulnerability_hits:
            source = hit["_source"]
            agent = source["agent"]
            agent_id, target_id = identity(agent)
            data = source["package"]
            vulnerability = source["vulnerability"]
            if str(vulnerability.get("status", "active")).lower() in {"solved", "resolved"}:
                continue
            identifier = cve(vulnerability["id"])
            name = data["name"]
            installed = data["version"]
            architecture = str(data.get("architecture") or "Unknown")
            if not isinstance(name, str) or not isinstance(installed, str):
                raise ValueError("Invalid observed package identity")
            package_type = str(data.get("type") or "Unknown")
            source_package = source_name(data.get("source"), name.split(":")[0]) if package_type == "deb" else name
            if target_id not in assets:
                operating_system = source.get("host", {}).get("os", {})
                assets[target_id] = {"id": target_id, "agent_id": agent_id,
                                     "display_name": str(agent.get("name") or agent_id),
                                     "os": str(operating_system.get("platform") or operating_system.get("name") or "Unknown"),
                                     "os_version": str(operating_system.get("version") or "Unknown"), "arch": architecture}
            key = (agent_id, identifier, name, installed, architecture)
            finding_id = hashlib.sha256(json.dumps(key).encode()).hexdigest()
            findings[finding_id] = {"id": finding_id, "target_id": target_id, "cve": identifier,
                                    "package": name, "installed_version": installed, "source_package": source_package,
                                    "observed_at": now, "package_type": package_type, "package_arch": architecture,
                                    "severity": str(vulnerability.get("severity") or "Unknown")[:32],
                                    "description": str(vulnerability.get("description") or "")[:16000]}
        return {"findings": list(findings.values()), "assets": list(assets.values())}

    def confirm_package(self, target, package_name, installed_version, since=None, previous_version=None):
        """Corroborate the repaired version in the actual Wazuh package state.

        The indexer does not universally expose Syscollector scan_time. When a
        scan timestamp is absent, a changed exact version corroborates an
        old-to-new transition. Query time alone never supplies scan freshness.
        """
        name = package(package_name)
        installed = version(installed_version)
        if previous_version is not None:
            version(previous_version)
        if since is not None:
            since = epoch(since)
        if name not in target.get("allowed_packages", []):
            return False
        agent_id = target.get("wazuh_agent_id")
        if not isinstance(agent_id, str) or not agent_id:
            raise ValueError("Wazuh agent ID required")
        hits = self._snapshot("wazuh-states-inventory-packages-*", {
            "bool": {"filter": [
                {"term": {"agent.id": agent_id}}, {"term": {"package.name": name}},
            ]},
        })
        if len(hits) != 1:
            return False
        source = hits[0].get("_source", {})
        if (source.get("agent", {}).get("id") != agent_id
                or source.get("package", {}).get("name") != name
                or source.get("package", {}).get("version") != installed):
            return False
        if since is None:
            return True
        # Only actual collection timestamps count. @timestamp may be ingestion
        # time, so it is deliberately not accepted as scan evidence.
        observed = source.get("scan", {}).get("time")
        if observed is None:
            observed = source.get("syscollector", {}).get("scan_time")
        if observed is not None:
            try:
                return since < epoch(observed) <= int(time.time())
            except ValueError:
                return False
        return previous_version is not None and previous_version != installed
