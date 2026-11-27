"""Planner component boundaries and mutation resistance, without live services."""

from copy import deepcopy
import unittest
from unittest.mock import Mock

from remediator.agents.planner import PlannerAgent
from remediator.ai.selector import Selector


class PlannerAgentTests(unittest.TestCase):
    def setUp(self):
        self.now = 1700000000
        self.finding = {"id": "finding-a", "target_id": "server-a", "cve": "CVE-2025-12345",
                        "package": "curl", "source_package": "curl", "installed_version": "1.0",
                        "observed_at": self.now}
        self.target = {"id": "server-a", "wazuh_agent_id": "001", "os": "ubuntu",
                       "os_version": "24.04", "arch": "amd64", "allowed_packages": ["curl"],
                       "allowed_origins": ["Ubuntu"]}
        self.inventory = {"target_id": "server-a", "os": "ubuntu", "os_version": "24.04",
                          "arch": "amd64", "observed_at": self.now, "packages": {"curl": {
                              "installed_version": "1.0", "candidate_version": "1.2",
                              "source_package": "curl", "candidate_source_package": "curl",
                              "repository_origin": "Ubuntu"}}}
        self.evidence = {"cve": self.finding["cve"], "package": "curl", "source_package": "curl",
                         "os": "ubuntu", "os_version": "24.04", "arch": "amd64",
                         "fixed_version": "1.1", "retrieved_at": self.now,
                         "source_url": "https://ubuntu.com/security/CVE-2025-12345"}
        self.plan = {"id": "plan-a", "target_id": "server-a", "finding_id": "finding-a",
                     "cve": self.finding["cve"], "package": "curl", "installed_version": "1.0",
                     "target_version": "1.2", "procedure": "apt.security_update",
                     "evidence": deepcopy(self.evidence), "created_at": self.now,
                     "expires_at": self.now + 3600}
        self.resolver = Mock()
        self.resolver.resolve.return_value = self.evidence
        self.selector = Mock()
        self.selector.select.side_effect = lambda finding, evidence, plan: plan
        self.builder = Mock(return_value=self.plan)
        self.agent = PlannerAgent(self.resolver, self.selector, self.builder)

    def propose(self):
        return self.agent.propose(self.finding, self.target, self.inventory, now=self.now)

    def test_valid_proposal_is_copied_and_timestamp_is_forwarded(self):
        result = self.propose()
        self.assertEqual(result, self.plan)
        self.assertIsNot(result, self.plan)
        self.assertEqual(self.builder.call_args.kwargs, {"now": self.now})
        result["evidence"]["fixed_version"] = "9.9"
        self.assertEqual(self.evidence["fixed_version"], "1.1")

    def test_missing_inventory_does_not_resolve_or_select(self):
        self.assertIsNone(self.agent.propose(self.finding, self.target, None))
        self.resolver.resolve.assert_not_called()
        self.builder.assert_not_called()
        self.selector.select.assert_not_called()

    def test_missing_fix_does_not_build_or_select(self):
        self.resolver.resolve.return_value = None
        self.assertIsNone(self.propose())
        self.builder.assert_not_called()
        self.selector.select.assert_not_called()

    def test_ineligible_candidate_does_not_select(self):
        self.builder.return_value = None
        self.assertIsNone(self.propose())
        self.selector.select.assert_not_called()

    def test_mutating_selector_cannot_change_comparison_baseline(self):
        original = deepcopy((self.finding, self.target, self.inventory, self.evidence, self.plan))

        def mutate(finding, evidence, plan):
            finding["package"] = "nginx"
            evidence["fixed_version"] = "9.9"
            plan["target_version"] = "9.9"
            return plan

        self.selector.select.side_effect = mutate
        with self.assertRaisesRegex(ValueError, "Selector changed"):
            self.propose()
        self.assertEqual((self.finding, self.target, self.inventory, self.evidence, self.plan), original)

    def test_resolver_and_builder_mutation_does_not_contaminate_next_stage(self):
        original = deepcopy((self.finding, self.target, self.inventory, self.evidence))

        def resolve(finding, target):
            finding["package"] = "nginx"
            target["allowed_packages"].clear()
            return self.evidence

        def build(finding, target, inventory, evidence, now=None):
            self.assertEqual((finding, target, inventory, evidence), original)
            finding["package"] = "nginx"
            target["allowed_packages"].clear()
            inventory["packages"].clear()
            evidence["fixed_version"] = "9.9"
            return self.plan

        self.resolver.resolve.side_effect = resolve
        self.builder.side_effect = build
        self.assertEqual(self.propose(), self.plan)
        self.assertEqual(self.selector.select.call_args.args[0], self.finding)
        self.assertEqual(self.selector.select.call_args.args[1], self.evidence)
        self.assertEqual((self.finding, self.target, self.inventory, self.evidence), original)

    def test_changed_builder_evidence_is_rejected_before_selector(self):
        self.builder.return_value = deepcopy(self.plan)
        self.builder.return_value["evidence"]["fixed_version"] = "9.9"
        with self.assertRaisesRegex(ValueError, "resolved vendor evidence"):
            self.propose()
        self.selector.select.assert_not_called()

    def test_executable_extension_is_rejected(self):
        self.builder.return_value = {**self.plan, "command": ["sh", "-c", "untrusted"]}
        with self.assertRaises(ValueError):
            self.propose()
        self.selector.select.assert_not_called()

    def test_component_failure_propagates_without_fallback(self):
        self.selector.select.side_effect = RuntimeError("Selection unavailable")
        with self.assertRaisesRegex(RuntimeError, "Selection unavailable"):
            self.propose()

    def test_default_builder_and_deterministic_selector_produce_exact_candidate(self):
        agent = PlannerAgent(self.resolver, Selector())
        result = agent.propose(self.finding, self.target, self.inventory, now=self.now)
        self.assertEqual(result["target_version"], "1.2")
        self.assertEqual(result["procedure"], "apt.security_update")
        self.assertEqual(result["evidence"], self.evidence)


if __name__ == "__main__":
    unittest.main()
