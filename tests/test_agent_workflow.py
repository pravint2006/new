"""Exercise role sequencing and fail-closed boundaries with the real SQLite store."""

from copy import deepcopy
import time
import unittest
from unittest.mock import Mock, patch

from remediator.ai.selector import Selector
from remediator.app.controller import Controller
from remediator.core.store import Store


class AgentWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.now = int(time.time())
        self.target = {"id": "test-server", "wazuh_agent_id": "001", "os": "ubuntu",
                       "os_version": "24.04", "arch": "amd64", "allowed_packages": ["curl"],
                       "allowed_origins": ["Ubuntu"], "allow_reboot": False}
        self.finding = {"id": "test-finding", "target_id": "test-server", "cve": "CVE-2026-12345",
                        "package": "curl", "source_package": "curl", "installed_version": "1.0",
                        "observed_at": self.now}
        self.evidence = {"cve": self.finding["cve"], "package": "curl", "source_package": "curl",
                         "os": "ubuntu", "os_version": "24.04", "arch": "amd64", "fixed_version": "1.1",
                         "source_url": "https://ubuntu.com/security/CVE-2026-12345", "retrieved_at": self.now}
        self.inventory = {"target_id": "test-server", "os": "ubuntu", "os_version": "24.04", "arch": "amd64",
                          "observed_at": self.now, "packages": {"curl": {"installed_version": "1.0",
                          "candidate_version": "1.1", "source_package": "curl", "candidate_source_package": "curl",
                          "repository_origin": "Ubuntu"}}}
        self.store = Store(":memory:")
        self.addCleanup(self.store.close)
        self.source = Mock()
        self.source.findings.return_value = [deepcopy(self.finding)]
        self.source.confirm_package.return_value = True
        self.resolver = Mock()
        self.resolver.resolve.return_value = deepcopy(self.evidence)
        self.controller = Controller({"targets": [self.target]}, self.store, self.source, self.resolver, Selector())
        self.store.record_inventory(self.inventory)

    def test_manual_fix_must_pass_review_before_enqueue(self):
        with patch.object(self.controller.reviewer, "review", wraps=self.controller.reviewer.review) as review:
            job = self.controller.remediate(self.finding["id"])
        review.assert_called_once()
        self.assertEqual(job["state"], "pending")
        self.assertEqual(job["plan"], review.call_args.args[0])

    def test_review_rejection_prevents_both_manual_and_automatic_enqueue(self):
        with patch.object(self.controller.reviewer, "review", side_effect=ValueError("Review rejected")):
            with self.assertRaisesRegex(ValueError, "Review rejected"):
                self.controller.remediate(self.finding["id"])
            counts = self.controller.tick(now=self.now)
        self.assertEqual(counts["errors"], 1)
        self.assertEqual(counts["enqueued"], 0)
        self.assertEqual(self.store.list_jobs(), [])

    def test_reviewer_cannot_mutate_the_planners_baseline_in_place(self):
        def change_proposal(plan, *_args, **_kwargs):
            plan["target_version"] = "9.9"
            return plan

        with patch.object(self.controller.reviewer, "review", side_effect=change_proposal):
            counts = self.controller.tick(now=self.now)
        self.assertEqual(counts["errors"], 1)
        self.assertEqual(self.store.list_jobs(), [])

    def test_reviewer_observes_inventory_changed_while_planner_was_running(self):
        def change_inventory(_finding, _evidence, plan):
            changed = deepcopy(self.inventory)
            changed["packages"]["curl"]["repository_origin"] = "Unapproved"
            self.store.record_inventory(changed)
            return deepcopy(plan)

        with patch.object(self.controller.selector, "select", side_effect=change_inventory):
            counts = self.controller.tick(now=self.now)
        self.assertEqual(counts["errors"], 1)
        self.assertEqual(self.store.list_jobs(), [])

    def test_full_automatic_workflow_requires_verifier_and_fresh_source(self):
        counts = self.controller.tick(now=self.now)
        self.assertEqual(counts["enqueued"], 1)
        job = self.store.lease(self.target["id"], now=self.now)
        self.store.report(job["id"], self.target["id"], job["lease_token"], {
            "success": True, "healthy": True, "reboot_required": False, "installed_version": "1.1",
            "observed_at": self.now, "detail": "SIMULATED update only",
        }, now=self.now)
        updated = deepcopy(self.inventory)
        updated["observed_at"] = self.now + 1
        updated["packages"]["curl"]["installed_version"] = "1.1"
        self.store.record_inventory(updated)
        self.source.findings.return_value = []
        self.source.confirm_package.return_value = False
        self.assertEqual(self.controller.tick(now=self.now + 2)["verified"], 0)
        self.assertEqual(self.store.get_job(job["id"])["state"], "verifying")
        self.source.findings.side_effect = RuntimeError("Source unavailable")
        with self.assertRaises(RuntimeError):
            self.controller.tick(now=self.now + 2)
        self.assertEqual(self.store.get_job(job["id"])["state"], "verifying")
        self.source.findings.side_effect = None
        self.source.confirm_package.return_value = True
        with patch.object(self.controller.verifier, "verify", wraps=self.controller.verifier.verify) as verify:
            self.assertEqual(self.controller.tick(now=self.now + 2)["verified"], 1)
        verify.assert_called_once()
        self.assertEqual(self.store.get_job(job["id"])["state"], "succeeded")
