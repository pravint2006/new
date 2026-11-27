"""Read models for the operator dashboard, excluding execution credentials."""

import time


def public_job(job):
    plan = job["plan"]
    return {"id": job["id"], "target_id": job["target_id"], "finding_id": plan["finding_id"],
            "cve": plan["cve"], "package": plan["package"], "from_version": plan["installed_version"],
            "to_version": plan["target_version"], "state": job["state"],
            "created_at": job["created_at"], "updated_at": job["updated_at"],
            "result": job.get("result")}


def snapshot(config, store, controller):
    now = int(time.time())
    source = controller.findings_snapshot()
    jobs = store.list_jobs()
    latest_jobs = {}
    for job in jobs:
        key = (job["target_id"], job["plan"]["package"])
        if key not in latest_jobs or job["updated_at"] >= latest_jobs[key]["updated_at"]:
            latest_jobs[key] = job
    halted = any(job["state"] in {"failed", "reconciliation_required"} for job in jobs)
    assets = []
    findings = []
    for target in config["targets"]:
        inventory = store.get_inventory(target["id"])
        seen = inventory["observed_at"] if inventory else None
        target_findings = [item for item in source["findings"] if item["target_id"] == target["id"]]
        assets.append({"id": target["id"], "os": target["os"], "os_version": target["os_version"],
                       "arch": target["arch"], "last_seen": seen, "online": seen is not None and 0 <= now - seen < 180,
                       "vulnerabilities": len(target_findings), "allowed_packages": target["allowed_packages"],
                       "allowed_origins": target["allowed_origins"]})
        for finding in target_findings:
            package = (inventory or {}).get("packages", {}).get(finding["package"], {})
            allowed = finding["package"] in target["allowed_packages"]
            fresh = seen is not None and 0 <= now - seen <= 86400
            job = latest_jobs.get((target["id"], finding["package"]))
            active = job is not None and job["state"] in {"pending", "leased", "verifying"}
            reason = "Vendor and repository checks run before dispatch."
            if not allowed:
                reason = "This package is outside the server's patch policy."
            elif not fresh or not package:
                reason = "Waiting for fresh package inventory from this server."
            elif source["error"]:
                reason = "The Wazuh source must reconnect before a fix can be queued."
            elif halted:
                reason = "Fleet dispatch is paused after a failed job."
            elif active:
                reason = "A remediation job is already in progress for this package."
            findings.append({**finding, "severity": finding.get("severity", "Unknown").title(),
                             "candidate_version": package.get("candidate_version"),
                             "repository_origin": package.get("repository_origin"),
                             "os": target["os"], "os_version": target["os_version"],
                             "can_fix": bool(allowed and fresh and package and not halted and not active and not source["error"]),
                             "reason": reason, "job_state": job["state"] if job else None,
                             "job_id": job["id"] if job else None})
    severity_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Unknown": 4}
    findings.sort(key=lambda item: (severity_order.get(item["severity"], 4), item["cve"], item["target_id"]))
    return {"demo": bool(config.get("dashboard", {}).get("demo", False)),
            "automatic": config.get("automatic_remediation", True), "halted": halted,
            "sync": {"last_success": source["last_sync"], "error": source["error"]},
            "findings": findings, "assets": assets, "jobs": [public_job(job) for job in reversed(jobs)],
            "activity": store.list_events(),
            "settings": {"model": config.get("ai", {}).get("model"),
                         "selection": "AI assisted" if config.get("ai", {}).get("url") else "Policy based",
                         "tick_interval": config.get("tick_interval", 30),
                         "lease_seconds": config.get("lease_seconds", 1200),
                         "verification_timeout": config.get("verification_timeout", 86400)}}
