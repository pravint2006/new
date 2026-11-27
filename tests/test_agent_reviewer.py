"""Independent reviewer rejects proposals that disagree with observed facts."""

from copy import deepcopy
import unittest
from unittest.mock import patch

from remediator.agents.reviewer import ReviewerAgent
from remediator.integrations.planner import build_plan


NOW = 1800000000


def inputs():
    target = {"id": "node-a", "wazuh_agent_id": "001", "os": "ubuntu",
              "os_version": "24.04", "arch": "amd64", "allowed_packages": ["libssl3"],
              "allowed_origins": ["Ubuntu"], "allow_reboot": False}
    finding = {"id": "finding-a", "target_id": "node-a", "cve": "CVE-2024-12345",
               "package": "libssl3", "source_package": "openssl",
               "installed_version": "3.0.0-1", "observed_at": NOW}
    inventory = {"target_id": "node-a", "os": "ubuntu", "os_version": "24.04", "arch": "amd64",
                 "observed_at": NOW, "packages": {"libssl3": {
                     "installed_version": "3.0.0-1", "candidate_version": "3.0.0-1ubuntu1.2",
                     "source_package": "openssl", "candidate_source_package": "openssl",
                     "repository_origin": "Ubuntu"}}}
    evidence = {"cve": finding["cve"], "package": finding["package"], "source_package": "openssl",
                "os": "ubuntu", "os_version": "24.04", "arch": "amd64",
                "fixed_version": "3.0.0-1ubuntu1.1",
                "source_url": "https://ubuntu.com/security/CVE-2024-12345", "retrieved_at": NOW}
    plan = build_plan(finding, target, inventory, evidence, now=NOW)
    return plan, finding, target, inventory


class ReviewerAgentTests(unittest.TestCase):
    def setUp(self):
        self.plan, self.finding, self.target, self.inventory = inputs()
        self.reviewer = ReviewerAgent()

    def review(self, now=NOW):
        return self.reviewer.review(self.plan, self.finding, self.target, self.inventory, now=now)

    def test_valid_backported_update_returns_independent_copy_without_mutation(self):
        before = deepcopy((self.plan, self.finding, self.target, self.inventory))
        approved = self.review()
        self.assertEqual(approved, self.plan)
        self.assertIsNot(approved, self.plan)
        approved["evidence"]["fixed_version"] = "9.0"
        self.assertEqual((self.plan, self.finding, self.target, self.inventory), before)

    def test_unique_plan_id_and_earlier_generation_are_preserved(self):
        self.plan["id"] = "original-plan"
        self.plan["created_at"] -= 10
        self.plan["expires_at"] -= 10
        self.assertEqual(self.review(), self.plan)

    def test_plan_identity_or_candidate_tampering_is_rejected(self):
        for field, value in (("target_id", "node-b"), ("finding_id", "finding-b"),
                             ("cve", "CVE-2024-99999"), ("package", "openssl"),
                             ("installed_version", "2.0"), ("target_version", "9.9"),
                             ("procedure", "shell.run")):
            with self.subTest(field=field):
                plan = deepcopy(self.plan)
                plan[field] = value
                with self.assertRaises(ValueError):
                    self.reviewer.review(plan, self.finding, self.target, self.inventory, now=NOW)

    def test_finding_identity_and_source_must_agree(self):
        for field, value in (("id", "other-finding"), ("target_id", "other-node"),
                             ("source_package", "other-source"), ("installed_version", "2.0")):
            with self.subTest(field=field):
                finding = {**self.finding, field: value}
                with self.assertRaises(ValueError):
                    self.reviewer.review(self.plan, finding, self.target, self.inventory, now=NOW)

    def test_wrong_platform_and_missing_inventory_rejected(self):
        for field, value in (("target_id", "node-b"), ("os", "debian"),
                             ("os_version", "22.04"), ("arch", "arm64")):
            with self.subTest(field=field):
                inventory = {**self.inventory, field: value}
                with self.assertRaises(ValueError):
                    self.reviewer.review(self.plan, self.finding, self.target, inventory, now=NOW)
        with self.assertRaises(ValueError):
            self.reviewer.review(self.plan, self.finding, self.target, None, now=NOW)

    def test_stale_and_future_inputs_rejected(self):
        for name in ("finding", "inventory", "evidence"):
            for stamp in (NOW - 86401, NOW + 1):
                with self.subTest(name=name, stamp=stamp):
                    plan, finding, target, inventory = inputs()
                    data = {"finding": finding, "inventory": inventory, "evidence": plan["evidence"]}[name]
                    data["retrieved_at" if name == "evidence" else "observed_at"] = stamp
                    with self.assertRaises(ValueError):
                        self.reviewer.review(plan, finding, target, inventory, now=NOW)

    def test_unapproved_repository_and_missing_or_changed_candidate_rejected(self):
        changes = (("repository_origin", "Untrusted"), ("candidate_version", None),
                   ("candidate_version", "3.0.0-1"), ("candidate_version", "9.9"),
                   ("installed_version", "2.0"), ("source_package", "other-source"),
                   ("candidate_source_package", "other-source"))
        for key, value in changes:
            with self.subTest(key=key, value=value):
                inventory = deepcopy(self.inventory)
                inventory["packages"]["libssl3"][key] = value
                with self.assertRaises(ValueError):
                    self.reviewer.review(self.plan, self.finding, self.target, inventory, now=NOW)
        self.target["allowed_packages"] = ["curl"]
        with self.assertRaises(ValueError):
            self.review()

    def test_untrusted_or_mismatched_evidence_is_rejected(self):
        for field, value in (("source_url", "https://attacker.example/fix"),
                             ("source_package", "other-source"), ("arch", "arm64"),
                             ("fixed_version", "9.9")):
            with self.subTest(field=field):
                plan = deepcopy(self.plan)
                plan["evidence"][field] = value
                with self.assertRaises(ValueError):
                    self.reviewer.review(plan, self.finding, self.target, self.inventory, now=NOW)

    def test_executable_extensions_rejected_at_any_plan_level(self):
        for nested in (False, True):
            plan = deepcopy(self.plan)
            (plan["evidence"] if nested else plan)["command"] = "run arbitrary shell"
            with self.assertRaises(ValueError):
                self.reviewer.review(plan, self.finding, self.target, self.inventory, now=NOW)

    def test_expired_future_created_and_excess_lifetime_rejected(self):
        for updates in ({"expires_at": NOW}, {"created_at": NOW + 1},
                        {"expires_at": NOW + 3601}):
            with self.subTest(updates=updates):
                plan = {**self.plan, **updates}
                with self.assertRaises(ValueError):
                    self.reviewer.review(plan, self.finding, self.target, self.inventory, now=NOW)

    def test_invalid_clock_and_unavailable_version_checker_fail_closed(self):
        for now in (-1, True, "1800000000"):
            with self.subTest(now=now), self.assertRaises(ValueError):
                self.review(now=now)
        with patch("remediator.core.policy._version_matches", side_effect=RuntimeError("unavailable")):
            with self.assertRaises(RuntimeError):
                self.review()


if __name__ == "__main__":
    unittest.main()
