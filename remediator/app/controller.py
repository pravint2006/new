"""Automatic planning and independent post-installation verification."""

import hashlib
import json
import sqlite3
import threading
import time


def _build_plan(*args, **kwargs):
    from remediator.integrations.planner import build_plan
    return build_plan(*args, **kwargs)


class Controller:
    def __init__(self, config, store, wazuh, resolver, selector):
        self.config = config
        self.store = store
        self.wazuh = wazuh
        self.resolver = resolver
        self.selector = selector
        self.stop_event = None
        self._sync_lock = threading.Lock()
        self._source_verified = False
        self._sync_error = None
        self.targets = {target["id"]: target for target in config["targets"]}
        identity = {"url": config.get("wazuh", {}).get("url", "local-source"),
                    "discovery": config.get("wazuh", {}).get("discover_assets", False),
                    "targets": sorted((target["id"], target["wazuh_agent_id"]) for target in self.targets.values())}
        self.source_fingerprint = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
        for target in self.targets.values():
            self.store.upsert_target(target)

    def tick(self, now=None):
        now = int(time.time()) if now is None else now
        if type(now) is not int or now < 0:
            raise ValueError("Invalid controller timestamp")
        # A failed/partial query aborts the tick, including all verification.
        findings = self.refresh_findings()
        counts = {"findings": len(findings), "enqueued": 0, "verified": 0, "deferred": 0, "errors": 0, "failed": 0}
        present = {(item["target_id"], item["cve"], item["package"]) for item in findings}
        for job in self.store.list_jobs(state="verifying"):
            if self.stop_event is not None and self.stop_event.is_set():
                break
            target = self.targets.get(job["target_id"])
            if target is None:
                continue
            try:
                result = job.get("result")
                if result and now - result["observed_at"] > self.config.get("verification_timeout", 86400):
                    self.store.finish_verification(job["id"], False, "Wazuh and endpoint synchronization exceeded verification timeout", now=now)
                    counts["failed"] += 1
                    continue
                if self._verify(job, target, present, now):
                    self.store.finish_verification(job["id"], True, "Fresh endpoint inventory and Wazuh package transition confirm remediation", now=now)
                    counts["verified"] += 1
            except (ValueError, RuntimeError, OSError):
                counts["errors"] += 1
        if not self.config.get("automatic_remediation", True):
            return counts
        known = {job["id"] for job in self.store.list_jobs()}
        for finding in findings:
            if self.stop_event is not None and self.stop_event.is_set():
                break
            target = self.targets.get(finding.get("target_id"))
            if target is None:
                if self.config.get("wazuh", {}).get("discover_assets", False):
                    counts["deferred"] += 1
                    continue
                raise ValueError("Wazuh returned an unmapped target")
            try:
                job = self._enqueue_finding(finding, now=now)
                if job is None:
                    counts["deferred"] += 1
                    continue
                if job["id"] not in known:
                    counts["enqueued"] += 1
                    known.add(job["id"])
            except (ValueError, RuntimeError, OSError):
                counts["errors"] += 1
        return counts

    def refresh_findings(self):
        with self._sync_lock:
            try:
                targets = list(self.targets.values())
                if self.config.get("wazuh", {}).get("discover_assets", False):
                    snapshot = self.wazuh.inventory_snapshot(targets)
                    findings, assets = snapshot["findings"], snapshot["assets"]
                else:
                    findings = self.wazuh.findings(targets)
                    assets = [{"id": target["id"], "agent_id": target["wazuh_agent_id"],
                               "display_name": target["id"], "os": target["os"],
                               "os_version": target["os_version"], "arch": target["arch"]} for target in targets]
                if not isinstance(findings, list) or not isinstance(assets, list):
                    raise RuntimeError("Wazuh did not return a complete source snapshot")
                self.store.save_source_snapshot(self.source_fingerprint, findings, assets)
            except (ValueError, KeyError, TypeError, RuntimeError, OSError, sqlite3.Error) as error:
                self._source_verified = False
                self._sync_error = "Inventory synchronization failed. Showing the last saved SQLite snapshot."
                try:
                    self.store.record_source_failure(self.source_fingerprint, self._sync_error)
                except sqlite3.Error:
                    # Keep a runtime warning if the disk cannot record a failure.
                    pass
                if isinstance(error, (KeyError, TypeError, sqlite3.Error)):
                    raise RuntimeError("Unable to persist a complete Wazuh inventory") from error
                raise
            self._source_verified = True
            self._sync_error = None
            return findings

    def findings_snapshot(self):
        snapshot = self.store.source_snapshot(self.source_fingerprint)
        snapshot["error"] = self._sync_error or snapshot["error"]
        if not self._source_verified and snapshot["last_sync"] and not snapshot["error"]:
            snapshot["error"] = "Showing saved inventory. Awaiting a fresh Wazuh synchronization."
        if snapshot["last_sync"] and time.time() - snapshot["last_sync"] > max(120, self.config.get("tick_interval", 30) * 3):
            snapshot["error"] = snapshot["error"] or "Wazuh synchronization is overdue. Showing saved inventory."
        return snapshot

    def _enqueue_finding(self, finding, now=None):
        target = self.targets.get(finding.get("target_id"))
        if target is None:
            raise ValueError("Finding does not map to a configured server")
        if finding.get("package") not in target["allowed_packages"]:
            return None
        inventory = self.store.get_inventory(target["id"])
        if inventory is None:
            return None
        evidence = self.resolver.resolve(finding, target)
        plan = _build_plan(finding, target, inventory, evidence, now=now)
        if plan is None:
            return None
        selected = self.selector.select(finding, evidence, plan)
        if selected != plan:
            raise ValueError("Selector changed the independently validated plan")
        return self.store.enqueue(selected)

    def remediate(self, finding_id):
        if not isinstance(finding_id, str) or not 0 < len(finding_id) <= 128:
            raise ValueError("Invalid finding identifier")
        # A click always rechecks current Wazuh findings and the full policy.
        findings = self.refresh_findings()
        finding = next((item for item in findings if item["id"] == finding_id), None)
        if finding is None:
            raise ValueError("This finding is no longer active. Refresh the vulnerability list.")
        if any(job["state"] in {"failed", "reconciliation_required"} for job in self.store.list_jobs()):
            raise ValueError("Fleet dispatch is paused after a failed job. Review remediation history.")
        job = self._enqueue_finding(finding)
        if job is None:
            raise ValueError("An approved vendor fix and fresh matching repository candidate are required.")
        return job

    def _verify(self, job, target, present, now):
        result, plan = job.get("result"), job["plan"]
        if not result or not result.get("success") or not result.get("healthy") or result.get("reboot_required"):
            return False
        if result.get("installed_version") != plan["target_version"]:
            return False
        identity = (target["id"], plan["cve"], plan["package"])
        if identity in present:
            return False
        inventory = self.store.get_inventory(target["id"])
        if not inventory:
            return False
        stamp = inventory["observed_at"]
        if stamp <= result["observed_at"] or stamp > now or now - stamp > 86400:
            return False
        if any(inventory.get(key) != target[key] for key in ("os", "os_version", "arch")):
            return False
        package = inventory["packages"].get(plan["package"], {})
        if package.get("installed_version") != plan["target_version"]:
            return False
        return self.wazuh.confirm_package(
            target, plan["package"], result["installed_version"],
            since=result["observed_at"], previous_version=plan["installed_version"],
        ) is True
