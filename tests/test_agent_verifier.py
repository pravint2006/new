"""Independent verification never treats installation success as remediation."""

from copy import deepcopy
import unittest
from unittest.mock import Mock

from remediator.agents.verifier import VerifierAgent


class VerifierAgentTests(unittest.TestCase):
    def setUp(self):
        self.now = 100000
        self.target = {"id": "host", "os": "ubuntu", "os_version": "24.04", "arch": "amd64"}
        self.job = {
            "id": "job", "target_id": "host", "state": "verifying",
            "plan": {"target_id": "host", "cve": "CVE-2026-12345", "package": "curl",
                     "installed_version": "1.0", "target_version": "1.1"},
            "result": {"success": True, "healthy": True, "reboot_required": False,
                       "installed_version": "1.1", "observed_at": self.now - 20},
        }
        self.inventory = {**self.target, "target_id": "host", "observed_at": self.now - 10,
                          "packages": {"curl": {"installed_version": "1.1"}}}
        self.store = Mock(spec=["get_inventory"])
        self.store.get_inventory.return_value = self.inventory
        self.wazuh = Mock(spec=["confirm_package"])
        self.wazuh.confirm_package.return_value = True
        self.agent = VerifierAgent(self.store, self.wazuh)

    def verify(self):
        return self.agent.verify(self.job, self.target, set(), self.now)

    def test_complete_transition_accepted_without_mutating_inputs(self):
        before = deepcopy((self.job, self.target, self.inventory))
        self.assertTrue(self.verify())
        self.wazuh.confirm_package.assert_called_once_with(
            self.target, "curl", "1.1", since=self.now - 20, previous_version="1.0")
        self.assertEqual(before, (self.job, self.target, self.inventory))

    def test_still_present_finding_blocks_verification_before_adapter_call(self):
        self.assertFalse(self.agent.verify(
            self.job, self.target, {("host", "CVE-2026-12345", "curl")}, self.now))
        self.store.get_inventory.assert_not_called()
        self.wazuh.confirm_package.assert_not_called()

    def test_unrelated_finding_does_not_block_exact_transition(self):
        self.assertTrue(self.agent.verify(
            self.job, self.target, {("other", "CVE-2026-12345", "curl")}, self.now))

    def test_missing_failed_unhealthy_reboot_and_wrong_result_version_rejected(self):
        original = deepcopy(self.job["result"])
        for result in (None, {}, {**original, "success": False}, {**original, "healthy": False},
                       {**original, "reboot_required": True}, {**original, "installed_version": "1.0"},
                       {**original, "success": "true"}, {**original, "reboot_required": None}):
            with self.subTest(result=result):
                self.job["result"] = result
                self.assertFalse(self.verify())
        self.wazuh.confirm_package.assert_not_called()

    def test_missing_stale_future_and_not_newer_inventory_rejected(self):
        for inventory in (None, {}, {**self.inventory, "observed_at": self.now - 20},
                          {**self.inventory, "observed_at": self.now - 21},
                          {**self.inventory, "observed_at": self.now + 1},
                          {**self.inventory, "observed_at": 0},
                          {**self.inventory, "observed_at": "99990"}):
            with self.subTest(inventory=inventory):
                self.store.get_inventory.return_value = inventory
                self.assertFalse(self.verify())
        self.wazuh.confirm_package.assert_not_called()

    def test_stale_inventory_even_when_newer_than_result_rejected(self):
        self.job["result"]["observed_at"] = 1
        self.inventory["observed_at"] = 2
        self.assertFalse(self.verify())

    def test_inventory_identity_arch_and_version_must_match(self):
        for key, value in (("target_id", "other"), ("os", "debian"),
                           ("os_version", "22.04"), ("arch", "arm64"),
                           ("packages", {}), ("packages", {"curl": {"installed_version": "1.0"}})):
            with self.subTest(key=key):
                self.store.get_inventory.return_value = {**self.inventory, key: value}
                self.assertFalse(self.verify())
        self.wazuh.confirm_package.assert_not_called()

    def test_cross_target_job_or_plan_cannot_verify(self):
        for location in (self.job, self.job["plan"]):
            location["target_id"] = "other"
            self.assertFalse(self.verify())
            location["target_id"] = "host"
        self.wazuh.confirm_package.assert_not_called()

    def test_confirm_package_requires_exact_true(self):
        for confirmation in (False, None, 1, "true", {"success": True}):
            with self.subTest(confirmation=confirmation):
                self.wazuh.confirm_package.return_value = confirmation
                self.assertFalse(self.verify())

    def test_malformed_evidence_and_timestamps_fail_closed(self):
        for value in (None, {}, [], {**self.job, "plan": None}, {**self.job, "result": []}):
            with self.subTest(value=value):
                self.assertFalse(self.agent.verify(value, self.target, set(), self.now))
        for stamp in (None, True, "100000", -1):
            self.assertFalse(self.agent.verify(self.job, self.target, set(), stamp))
        for stamp in (True, "99980", -1, self.now + 1):
            self.job["result"]["observed_at"] = stamp
            self.assertFalse(self.verify())
        self.assertFalse(self.agent.verify(self.job, self.target, None, self.now))

    def test_source_failure_propagates_and_cannot_be_success(self):
        self.wazuh.confirm_package.side_effect = RuntimeError("Source unavailable")
        with self.assertRaisesRegex(RuntimeError, "Source unavailable"):
            self.verify()


if __name__ == "__main__":
    unittest.main()
