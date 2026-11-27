"""Integration boundary tests using controlled vendor/indexer responses."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from remediator.integrations._common import NoRedirect, request_json
from remediator.integrations.planner import build_plan, compare_versions
from remediator.integrations.vendor import VendorResolver
from remediator.integrations.wazuh import WazuhClient

NOW = 1800000000


def objects():
    target = {"id": "server-a", "wazuh_agent_id": "001", "os": "ubuntu",
              "os_version": "24.04", "arch": "amd64", "allowed_packages": ["libssl3"],
              "allowed_origins": ["Ubuntu"], "allow_reboot": False}
    finding = {"id": "finding-a", "target_id": "server-a", "cve": "CVE-2024-12345",
               "package": "libssl3", "source_package": "openssl", "installed_version": "3.0.0-1",
               "observed_at": NOW}
    evidence = {"cve": finding["cve"], "package": "libssl3", "source_package": "openssl",
                "os": "ubuntu", "os_version": "24.04", "arch": "amd64", "fixed_version": "3.0.0-1ubuntu1.1",
                "source_url": "https://ubuntu.com/security/CVE-2024-12345", "retrieved_at": NOW}
    inventory = {"target_id": "server-a", "os": "ubuntu", "os_version": "24.04", "arch": "amd64",
                 "observed_at": NOW, "packages": {"libssl3": {"installed_version": "3.0.0-1",
                 "candidate_version": "3.0.0-1ubuntu1.2", "source_package": "openssl",
                 "candidate_source_package": "openssl", "repository_origin": "Ubuntu"}}}
    return target, finding, evidence, inventory


class PlannerTests(unittest.TestCase):
    def setUp(self):
        self.target, self.finding, self.evidence, self.inventory = objects()

    def plan(self):
        return build_plan(self.finding, self.target, self.inventory, self.evidence, now=NOW)

    def test_exact_backported_plan(self):
        plan = self.plan()
        self.assertEqual(plan["target_version"], "3.0.0-1ubuntu1.2")
        self.assertEqual(plan["expires_at"], NOW + 3600)
        self.assertEqual(plan["procedure"], "apt.security_update")

    def test_debian_comparison_epochs_revisions(self):
        self.assertTrue(compare_versions("1:1.0-1", "gt", "2.0-9"))
        self.assertTrue(compare_versions("1.0-1ubuntu1.10", "gt", "1.0-1ubuntu1.9"))
        self.assertTrue(compare_versions("1.0~rc1-1", "lt", "1.0-1"))

    def test_mismatched_identity_or_advisory_rejected(self):
        for location, key, value in [
            ("finding", "target_id", "other"), ("inventory", "target_id", "other"),
            ("evidence", "arch", "arm64"), ("evidence", "os_version", "22.04"),
            ("evidence", "source_package", "curl"), ("evidence", "cve", "CVE-2024-99999"),
            ("evidence", "package", "openssl"), ("evidence", "os", "debian"),
        ]:
            with self.subTest(key=key, value=value):
                self.setUp()
                getattr(self, location)[key] = value
                self.assertIsNone(self.plan())

    def test_stale_or_future_data_rejected(self):
        for location, key in [("finding", "observed_at"), ("inventory", "observed_at"), ("evidence", "retrieved_at")]:
            for stamp in [NOW - 86401, NOW + 1, True]:
                self.setUp()
                getattr(self, location)[key] = stamp
                self.assertIsNone(self.plan())

    def test_repository_source_and_current_version_rechecked(self):
        for key, value in [("repository_origin", "Other"), ("candidate_source_package", "other"),
                           ("source_package", "other"), ("installed_version", "3.0.1-1"),
                           ("candidate_version", None), ("candidate_version", "3.0.0-1")]:
            self.setUp()
            self.inventory["packages"]["libssl3"][key] = value
            self.assertIsNone(self.plan())

    def test_already_fixed_or_below_fix_rejected(self):
        self.evidence["fixed_version"] = "3.0.0-1"
        self.assertIsNone(self.plan())
        self.evidence["fixed_version"] = "9.0.0-1"
        self.assertIsNone(self.plan())

    def test_untrusted_source_url_rejected(self):
        for url in ["http://ubuntu.com/security/CVE-2024-12345", "https://ubuntu.com.evil/security/x",
                    "https://ubuntu.com:444/security/x", "https://u:p@ubuntu.com/security/x"]:
            self.evidence["source_url"] = url
            self.assertIsNone(self.plan())

    def test_bad_package_no_command_execution(self):
        self.finding["package"] = "--help"
        with patch("remediator.integrations.planner.subprocess.run") as run:
            self.assertIsNone(self.plan())
            run.assert_not_called()

    def test_dpkg_failure_is_not_false_match(self):
        with patch("remediator.integrations.planner.subprocess.run", return_value=Mock(returncode=2)):
            with self.assertRaises(RuntimeError):
                self.plan()
        with patch("remediator.integrations.planner.subprocess.run", side_effect=subprocess.TimeoutExpired("dpkg", 5)):
            with self.assertRaises(RuntimeError):
                self.plan()


class WazuhTests(unittest.TestCase):
    def setUp(self):
        self.client = WazuhClient("https://indexer.example:9200", "reader", "test-password")
        self.target = objects()[0]

    def hit(self, agent="001"):
        return {"_id": "doc", "_source": {"agent": {"id": agent}, "package": {
            "name": "libssl3", "version": "3.0.0-1", "type": "deb", "source": "openssl (3.0.0-1)"},
            "vulnerability": {"id": "CVE-2024-12345", "detected_at": "2020-01-01T00:00:00Z"}}}

    def page(self, hits, total, scroll="scroll-id"):
        return {"hits": {"total": {"value": total, "relation": "eq"}, "hits": hits},
                "_scroll_id": scroll, "timed_out": False, "_shards": {"failed": 0}}

    def test_pagination_and_detection_time_is_not_scan_time(self):
        second = self.hit()
        second["_source"]["vulnerability"]["id"] = "CVE-2024-54321"
        self.client._request = Mock(side_effect=[self.page([self.hit()], 2), self.page([second], 2), {}])
        with patch("remediator.integrations.wazuh.time.time", return_value=NOW):
            findings = self.client.findings([self.target])
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0]["observed_at"], NOW)
        self.assertEqual(findings[0]["source_package"], "openssl")
        self.assertEqual(self.client._request.call_args_list[-1].kwargs, {"method": "DELETE"})

    def test_duplicate_findings_deduplicated(self):
        self.client._request = Mock(side_effect=[self.page([self.hit(), self.hit()], 2), {}])
        self.assertEqual(len(self.client.findings([self.target])), 1)

    def test_read_inventory_includes_packages_outside_patch_allowlist(self):
        target = dict(self.target, allowed_packages=["curl"])
        hit = self.hit()
        hit["_source"]["vulnerability"].update(severity="Critical", description="Vendor advisory description")
        self.client._request = Mock(side_effect=[self.page([hit], 1), {}])
        findings = self.client.findings([target])
        self.assertEqual(findings[0]["package"], "libssl3")
        self.assertEqual(findings[0]["severity"], "Critical")
        self.assertEqual(findings[0]["description"], "Vendor advisory description")

    def test_unknown_and_ambiguous_targets_rejected(self):
        self.client._request = Mock(side_effect=[self.page([self.hit("999")], 1), {}])
        with self.assertRaises(ValueError):
            self.client.findings([self.target])
        with self.assertRaises(ValueError):
            self.client.findings([self.target, dict(self.target, id="other")])

    def test_partial_and_truncated_snapshots_fail_closed(self):
        for response in [dict(self.page([], 1), timed_out=True),
                         dict(self.page([], 1), _shards={"failed": 1}), self.page([], 1),
                         {"hits": {"total": {"value": 1, "relation": "gte"}, "hits": []}}]:
            self.client._request = Mock(side_effect=[response, {}])
            with self.assertRaises(RuntimeError):
                self.client.findings([self.target])

    def test_https_and_external_credentials_required(self):
        for url in ["http://indexer", "https://user:pass@indexer", "https://indexer/#x"]:
            with self.assertRaises(ValueError):
                WazuhClient(url, "reader", "secret")

    def test_post_install_confirmation_requires_package_transition(self):
        source = {"agent": {"id": "001"}, "package": {"name": "libssl3", "version": "3.0.0-2"}}
        self.client._snapshot = Mock(return_value=[{"_source": source}])
        self.assertFalse(self.client.confirm_package(self.target, "libssl3", "3.0.0-2", since=NOW))
        self.assertTrue(self.client.confirm_package(self.target, "libssl3", "3.0.0-2", since=NOW, previous_version="3.0.0-1"))
        self.assertFalse(self.client.confirm_package(self.target, "libssl3", "3.0.0-2", since=NOW, previous_version="3.0.0-2"))
        source["agent"]["id"] = "999"
        self.assertFalse(self.client.confirm_package(self.target, "libssl3", "3.0.0-2", since=NOW, previous_version="3.0.0-1"))

    def test_explicit_scan_timestamp_must_be_newer(self):
        source = {"agent": {"id": "001"}, "package": {"name": "libssl3", "version": "3.0.0-2"}, "scan": {"time": NOW - 1}}
        self.client._snapshot = Mock(return_value=[{"_source": source}])
        self.assertFalse(self.client.confirm_package(self.target, "libssl3", "3.0.0-2", since=NOW, previous_version="3.0.0-1"))
        source["scan"]["time"] = NOW + 1
        with patch("remediator.integrations.wazuh.time.time", return_value=NOW + 2):
            self.assertTrue(self.client.confirm_package(self.target, "libssl3", "3.0.0-2", since=NOW))


class VendorTests(unittest.TestCase):
    def setUp(self):
        self.target, self.finding, self.evidence, self.inventory = objects()

    def test_file_preserves_evidence_time_and_exact_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "advisories.json"
            path.write_text(json.dumps([self.evidence]))
            resolver = VendorResolver(path)
            self.assertEqual(resolver.resolve(self.finding, self.target), self.evidence)
            self.target["os_version"] = "22.04"
            self.assertIsNone(resolver.resolve(self.finding, self.target))

    def test_ambiguous_file_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "advisories.json"
            path.write_text(json.dumps([self.evidence, self.evidence]))
            with self.assertRaises(ValueError):
                VendorResolver(path).resolve(self.finding, self.target)

    def test_debian_release_specific_resolved_fix(self):
        self.target.update(os="debian", os_version="12")
        data = {"openssl": {self.finding["cve"]: {"releases": {"bookworm": {
            "status": "resolved", "fixed_version": "3.0.0-1+deb12u1"}}}}}
        with patch("remediator.integrations.vendor.request_json", return_value=data):
            evidence = VendorResolver().resolve(self.finding, self.target)
        self.assertEqual(evidence["fixed_version"], "3.0.0-1+deb12u1")
        self.assertEqual(evidence["os"], "debian")

    def test_debian_unfixed_and_not_affected_do_not_invent_fix(self):
        self.target.update(os="debian", os_version="12")
        for status, fixed in [("open", ""), ("resolved", "0"), ("undetermined", "3.0.0-2")]:
            data = {"openssl": {self.finding["cve"]: {"releases": {"bookworm": {
                "status": status, "fixed_version": fixed}}}}}
            with patch("remediator.integrations.vendor.request_json", return_value=data):
                self.assertIsNone(VendorResolver().resolve(self.finding, self.target))

    def ubuntu(self):
        return {"id": "UBUNTU-" + self.finding["cve"], "upstream": [self.finding["cve"]],
                "affected": [{"package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "openssl"},
                              "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.0-2"}]}],
                              "ecosystem_specific": {"binaries": [{"binary_name": "libssl3", "binary_version": "3.0.0-2"}]}}]}

    def test_ubuntu_canonical_osv_exact_binary_mapping(self):
        with patch("remediator.integrations.vendor.request_json", return_value=self.ubuntu()) as request:
            evidence = VendorResolver().resolve(self.finding, self.target)
        self.assertEqual(evidence["fixed_version"], "3.0.0-2")
        self.assertIn("canonical/ubuntu-security-notices/main/osv/cve/2024/UBUNTU-CVE-2024-12345.json", request.call_args.args[1])

    def test_ubuntu_wrong_ecosystem_source_binary_and_unfixed(self):
        for field in ["ecosystem", "source", "binary", "range", "withdrawn"]:
            data = self.ubuntu()
            affected = data["affected"][0]
            if field == "ecosystem":
                affected["package"]["ecosystem"] = "Ubuntu:Pro:24.04:LTS"
            if field == "source":
                affected["package"]["name"] = "curl"
            if field == "binary":
                affected["ecosystem_specific"]["binaries"][0]["binary_name"] = "openssl"
            if field == "range":
                affected["ranges"][0]["events"].pop()
            if field == "withdrawn":
                data["withdrawn"] = "2025-01-01T00:00:00Z"
            with patch("remediator.integrations.vendor.request_json", return_value=data):
                self.assertIsNone(VendorResolver().resolve(self.finding, self.target))


class TransportTests(unittest.TestCase):
    def test_redirects_refused(self):
        with self.assertRaises(RuntimeError):
            NoRedirect().redirect_request(None, None, 302, "", {}, "https://elsewhere")

    def test_oversize_json_rejected(self):
        response = Mock(status=200)
        response.read.return_value = b"{} "
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        client = Mock()
        client.open.return_value = response
        with self.assertRaises(RuntimeError):
            request_json(client, "https://vendor", timeout=1, max_bytes=2)


if __name__ == "__main__":
    unittest.main()
