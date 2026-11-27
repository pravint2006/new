from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import stat
import tempfile
import time
import unittest

from remediator.core.models import (
    validate_evidence, validate_finding, validate_inventory, validate_plan,
    validate_result, validate_target,
)
from remediator.core.policy import validate_plan_for_target
from remediator.core.store import Store


def target(identifier="host-a", agent="001"):
    return {
        "id": identifier, "wazuh_agent_id": agent, "os": "ubuntu",
        "os_version": "24.04", "arch": "amd64", "allowed_packages": ["openssl"],
        "allowed_origins": ["Ubuntu"], "health_command": ["/usr/bin/true"],
    }


def evidence(now):
    return {
        "cve": "CVE-2025-12345", "package": "openssl", "source_package": "openssl",
        "os": "ubuntu", "os_version": "24.04", "arch": "amd64",
        "fixed_version": "3.0.2-0ubuntu1.19",
        "source_url": "https://ubuntu.com/security/CVE-2025-12345", "retrieved_at": now,
    }


def plan(now, identifier="plan-a", host="host-a", installed="3.0.2-0ubuntu1.18"):
    return {
        "id": identifier, "target_id": host, "finding_id": "finding-a",
        "cve": "CVE-2025-12345", "package": "openssl", "installed_version": installed,
        "target_version": "3.0.2-0ubuntu1.19", "procedure": "apt.security_update",
        "evidence": evidence(now), "created_at": now, "expires_at": now + 3600,
    }


def inventory(now):
    return {
        "target_id": "host-a", "os": "ubuntu", "os_version": "24.04", "arch": "amd64",
        "observed_at": now,
        "packages": {"openssl": {
            "installed_version": "3.0.2-0ubuntu1.18",
            "candidate_version": "3.0.2-0ubuntu1.19", "source_package": "openssl",
            "candidate_source_package": "openssl", "repository_origin": "Ubuntu",
        }},
    }


def result(now, **changes):
    data = {
        "success": True, "installed_version": "3.0.2-0ubuntu1.19", "healthy": True,
        "reboot_required": False, "observed_at": now, "detail": "Package verified locally",
    }
    data.update(changes)
    return data


class ModelTests(unittest.TestCase):
    def setUp(self):
        self.now = int(time.time())

    def test_validated_objects_are_deep_copies(self):
        source = plan(self.now)
        validated = validate_plan(source)
        validated["evidence"]["fixed_version"] = "999"
        self.assertEqual(source["evidence"]["fixed_version"], "3.0.2-0ubuntu1.19")
        self.assertFalse(validate_target(target())["allow_reboot"])

    def test_injection_missing_fields_and_wrong_types(self):
        changes = [
            ("package", "--allow-unauthenticated"), ("target_version", "1;id"),
            ("created_at", True), ("target_id", "host\nother"), ("cve", "anything"),
            ("procedure", "shell"),
        ]
        for field, value in changes:
            with self.subTest(field=field), self.assertRaises(ValueError):
                candidate = plan(self.now)
                candidate[field] = value
                validate_plan(candidate)
        for key in plan(self.now):
            candidate = plan(self.now)
            del candidate[key]
            with self.subTest(missing=key), self.assertRaises(ValueError):
                validate_plan(candidate)

    def test_executable_extensions_rejected(self):
        for key in ("command", "restart", "environment"):
            candidate = plan(self.now)
            candidate[key] = "id"
            with self.assertRaises(ValueError):
                validate_plan(candidate)
        candidate = plan(self.now)
        candidate["evidence"]["command"] = "id"
        with self.assertRaises(ValueError):
            validate_plan(candidate)

    def test_finding_and_platform_validation(self):
        finding = {
            "id": "finding-a", "target_id": "host-a", "cve": "CVE-2025-12345",
            "package": "openssl", "source_package": "openssl",
            "installed_version": "1:3.0.2-0ubuntu1.18", "observed_at": self.now,
        }
        self.assertEqual(validate_finding(finding), finding)
        invalid_target = target()
        invalid_target["os"] = "windows"
        with self.assertRaises(ValueError):
            validate_target(invalid_target)
        invalid_target = target()
        invalid_target["health_command"] = ["true"]
        with self.assertRaises(ValueError):
            validate_target(invalid_target)

    def test_inventory_without_candidate_is_representable(self):
        item = inventory(self.now)
        item["packages"]["openssl"].update(
            candidate_version=None, candidate_source_package=None, repository_origin=None,
        )
        self.assertEqual(validate_inventory(item), item)

    def test_evidence_and_result_validate_boolean_and_timestamps(self):
        self.assertEqual(validate_evidence(evidence(self.now)), evidence(self.now))
        with self.assertRaises(ValueError):
            validate_result(result(self.now, success=1))
        with self.assertRaises(ValueError):
            validate_result(result(self.now, installed_version=""))


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.now = int(time.time())

    def test_debian_backport_revision_is_a_valid_fix(self):
        validate_plan_for_target(plan(self.now), target(), now=self.now)

    def test_evidence_identity_and_platform_must_match(self):
        for key, value in (
            ("cve", "CVE-2025-99999"), ("package", "curl"), ("os", "debian"),
            ("os_version", "22.04"), ("arch", "arm64"),
        ):
            with self.subTest(key=key), self.assertRaises(ValueError):
                candidate = plan(self.now)
                candidate["evidence"][key] = value
                validate_plan_for_target(candidate, target(), now=self.now)

    def test_vendor_origin_cannot_be_spoofed(self):
        urls = [
            "http://ubuntu.com/security/CVE-2025-12345",
            "https://ubuntu.com.evil.test/security/CVE-2025-12345",
            "https://ubuntu.com@evil.test/security/CVE-2025-12345",
            "https://ubuntu.com:8443/security/CVE-2025-12345",
            "https://ubuntu.com/download/file", "https://ubuntu.com/security/?url=evil",
            "https://security-tracker.debian.org/tracker/CVE-2025-12345",
        ]
        for url in urls:
            with self.subTest(url=url), self.assertRaises(ValueError):
                candidate = plan(self.now)
                candidate["evidence"]["source_url"] = url
                validate_plan_for_target(candidate, target(), now=self.now)

    def test_expired_future_and_stale_plans(self):
        for alteration in ("expired", "future", "stale"):
            candidate = plan(self.now)
            if alteration == "expired":
                candidate["created_at"] -= 3600
                candidate["expires_at"] = self.now
            elif alteration == "future":
                candidate["created_at"] += 1
            else:
                candidate["evidence"]["retrieved_at"] -= 86401
            with self.subTest(alteration=alteration), self.assertRaises(ValueError):
                validate_plan_for_target(candidate, target(), now=self.now)

    def test_version_must_upgrade_and_contain_fix(self):
        for version in ("3.0.2-0ubuntu1.18", "3.0.2-0ubuntu1.17"):
            candidate = plan(self.now)
            candidate["target_version"] = version
            with self.assertRaises(ValueError):
                validate_plan_for_target(candidate, target(), now=self.now)
        with self.assertRaises(ValueError):
            validate_plan_for_target(plan(self.now), target("other"), now=self.now)


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.now = int(time.time())
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "state.db"
        self.store = Store(self.path)
        self.addCleanup(self.store.close)
        self.store.upsert_target(target())
        self.store.upsert_target(target("host-b", "002"))

    def test_job_persists_across_connections(self):
        job = self.store.enqueue(plan(self.now))
        other = Store(self.path)
        self.addCleanup(other.close)
        self.assertEqual(other.get_job(job["id"]), job)
        self.assertIsNone(other.get_job("missing"))
        self.assertEqual(other.get_target("host-a")["id"], "host-a")

    def test_dedupe_across_connections_and_plan_ids(self):
        other = Store(self.path)
        self.addCleanup(other.close)
        with ThreadPoolExecutor(2) as executor:
            futures = [executor.submit(store.enqueue, plan(self.now, identifier=f"plan-{index}"))
                       for index, store in enumerate((self.store, other))]
        jobs = [future.result() for future in futures]
        self.assertEqual(jobs[0]["id"], jobs[1]["id"])
        self.assertEqual(len(self.store.list_jobs()), 1)

    def test_single_host_lease_across_connections(self):
        self.store.enqueue(plan(self.now))
        self.store.enqueue(plan(self.now, "plan-b", installed="3.0.2-0ubuntu1.17"))
        other = Store(self.path)
        self.addCleanup(other.close)
        with ThreadPoolExecutor(2) as executor:
            futures = [executor.submit(store.lease, "host-a", now=self.now)
                       for store in (self.store, other)]
        self.assertEqual(sum(future.result() is not None for future in futures), 1)
        self.assertEqual(len(self.store.list_jobs("leased")), 1)

    def test_only_one_canary_runs_across_fleet_and_connections(self):
        self.store.enqueue(plan(self.now))
        self.store.enqueue(plan(self.now, "plan-b", host="host-b"))
        other = Store(self.path)
        self.addCleanup(other.close)
        with ThreadPoolExecutor(2) as executor:
            futures = [
                executor.submit(self.store.lease, "host-a", now=self.now),
                executor.submit(other.lease, "host-b", now=self.now),
            ]
        self.assertEqual(sum(future.result() is not None for future in futures), 1)
        self.assertEqual(len(self.store.list_jobs("leased")), 1)

    def test_database_file_is_private(self):
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)

    def test_result_identity_token_and_time_checked(self):
        self.store.enqueue(plan(self.now))
        job = self.store.lease("host-a", now=self.now)
        for target_id, token, outcome in (
            ("host-b", job["lease_token"], result(self.now)),
            ("host-a", "wrong", result(self.now)),
            ("host-a", job["lease_token"], result(self.now - 1)),
            ("host-a", job["lease_token"], result(self.now + 1)),
        ):
            with self.assertRaises(ValueError):
                self.store.report(job["id"], target_id, token, outcome, now=self.now)
        self.assertEqual(self.store.get_job(job["id"])["state"], "leased")

    def test_install_and_health_are_followed_by_separate_verification(self):
        enqueued = self.store.enqueue(plan(self.now))
        with self.assertRaises(ValueError):
            self.store.finish_verification(enqueued["id"], True, "too early", now=self.now)
        job = self.store.lease("host-a", now=self.now)
        reported = self.store.report(
            job["id"], "host-a", job["lease_token"], result(self.now), now=self.now,
        )
        self.assertEqual(reported["state"], "verifying")
        self.assertIsNone(self.store.lease("host-a", now=self.now))
        completed = self.store.finish_verification(
            job["id"], True, "Fresh inventory and Wazuh confirmed", now=self.now + 1,
        )
        self.assertEqual(completed["state"], "succeeded")
        self.assertEqual(self.store.enqueue(plan(self.now, "new-plan"))["id"], job["id"])

    def test_duplicate_reports_are_idempotent_and_changed_reports_rejected(self):
        self.store.enqueue(plan(self.now))
        job = self.store.lease("host-a", now=self.now)
        first = self.store.report(
            job["id"], "host-a", job["lease_token"], result(self.now), now=self.now,
        )
        repeat = self.store.report(
            job["id"], "host-a", job["lease_token"], result(self.now), now=self.now + 1000,
        )
        self.assertEqual(first, repeat)
        with self.assertRaises(ValueError):
            self.store.report(
                job["id"], "host-a", job["lease_token"], result(self.now, healthy=False),
                now=self.now,
            )

    def test_failed_health_or_wrong_version_halts_entire_fleet(self):
        self.store.enqueue(plan(self.now))
        self.store.enqueue(plan(self.now, "plan-b", host="host-b"))
        job = self.store.lease("host-a", now=self.now)
        reported = self.store.report(
            job["id"], "host-a", job["lease_token"], result(self.now, healthy=False),
            now=self.now,
        )
        self.assertEqual(reported["state"], "failed")
        self.assertIsNone(self.store.lease("host-b", now=self.now))

    def test_reboot_pending_cannot_finish_successfully(self):
        self.store.enqueue(plan(self.now))
        job = self.store.lease("host-a", now=self.now)
        reported = self.store.report(
            job["id"], "host-a", job["lease_token"], result(self.now, reboot_required=True),
            now=self.now,
        )
        self.assertEqual(reported["state"], "failed")

    def test_expired_lease_persists_reconciliation_and_halts_fleet(self):
        self.store.enqueue(plan(self.now))
        self.store.enqueue(plan(self.now, "plan-b", host="host-b"))
        job = self.store.lease("host-a", now=self.now, lease_seconds=1)
        self.assertIsNone(self.store.lease("host-b", now=self.now + 1))
        self.assertEqual(self.store.get_job(job["id"])["state"], "reconciliation_required")
        self.assertIsNone(self.store.lease("host-a", now=self.now + 1))

    def test_expired_report_persists_reconciliation_even_when_rejected(self):
        self.store.enqueue(plan(self.now))
        job = self.store.lease("host-a", now=self.now, lease_seconds=1)
        with self.assertRaises(ValueError):
            self.store.report(
                job["id"], "host-a", job["lease_token"], result(self.now + 1),
                now=self.now + 1,
            )
        self.assertEqual(self.store.get_job(job["id"])["state"], "reconciliation_required")

    def test_policy_changed_before_lease_halts_dispatch(self):
        job = self.store.enqueue(plan(self.now))
        changed = target()
        changed["allowed_packages"] = ["curl"]
        self.store.upsert_target(changed)
        self.assertIsNone(self.store.lease("host-a", now=self.now))
        self.assertEqual(self.store.get_job(job["id"])["state"], "failed")

    def test_inventory_and_agent_identity_cannot_be_reassigned(self):
        self.store.record_inventory(inventory(self.now))
        with self.assertRaises(ValueError):
            self.store.record_inventory(inventory(self.now - 1))
        mismatched = inventory(self.now)
        mismatched["arch"] = "arm64"
        with self.assertRaises(ValueError):
            self.store.record_inventory(mismatched)
        with self.assertRaises(ValueError):
            self.store.upsert_target(target("host-c", "001"))
        self.assertEqual(self.store.get_inventory("host-a"), inventory(self.now))

    def test_failed_verification_halts_fleet(self):
        self.store.enqueue(plan(self.now))
        self.store.enqueue(plan(self.now, "plan-b", host="host-b"))
        job = self.store.lease("host-a", now=self.now)
        self.store.report(job["id"], "host-a", job["lease_token"], result(self.now), now=self.now)
        failed = self.store.finish_verification(job["id"], False, "CVE still active", now=self.now)
        self.assertEqual(failed["state"], "failed")
        self.assertIsNone(self.store.lease("host-b", now=self.now))


if __name__ == "__main__":
    unittest.main()
