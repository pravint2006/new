"""Automatic planning and independent post-installation verification."""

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
        self.targets = {target["id"]: target for target in config["targets"]}
        for target in self.targets.values():
            self.store.upsert_target(target)

    def tick(self, now=None):
        now = int(time.time()) if now is None else now
        if type(now) is not int or now < 0:
            raise ValueError("Invalid controller timestamp")
        # A failed/partial query aborts the tick, including all verification.
        findings = self.wazuh.findings(list(self.targets.values()))
        if not isinstance(findings, list):
            raise RuntimeError("Wazuh did not return a complete finding list")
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
        known = {job["id"] for job in self.store.list_jobs()}
        for finding in findings:
            if self.stop_event is not None and self.stop_event.is_set():
                break
            target = self.targets.get(finding.get("target_id"))
            if target is None:
                raise ValueError("Wazuh returned an unmapped target")
            try:
                evidence = self.resolver.resolve(finding, target)
                inventory = self.store.get_inventory(target["id"])
                plan = _build_plan(finding, target, inventory, evidence, now=now)
                if plan is None:
                    counts["deferred"] += 1
                    continue
                selected = self.selector.select(finding, evidence, plan)
                if selected != plan:
                    raise ValueError("Selector changed the independently validated plan")
                job = self.store.enqueue(selected)
                if job["id"] not in known:
                    counts["enqueued"] += 1
                    known.add(job["id"])
            except (ValueError, RuntimeError, OSError):
                counts["errors"] += 1
        return counts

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
