"""Operator authentication, manual remediation, and dashboard data boundaries."""

from copy import deepcopy
import http.client
import json
import os
import threading
import time
import unittest
from unittest.mock import Mock, patch

from remediator.ai.selector import Selector
from remediator.app.controller import Controller
from remediator.app.dashboard import snapshot
from remediator.app.dashboard_demo import demo_workspace
from remediator.app.server import make_server
from remediator.core.store import Store


class DashboardTests(unittest.TestCase):
    def setUp(self):
        now = int(time.time())
        self.target = {"id": "server-a", "wazuh_agent_id": "001", "os": "ubuntu", "os_version": "24.04",
                       "arch": "amd64", "allowed_packages": ["curl"], "allowed_origins": ["Ubuntu"],
                       "token_env": "TEST_DASHBOARD_NODE"}
        self.config = {"targets": [self.target], "test_http": True, "listen": {"host": "127.0.0.1", "port": 0},
                       "automatic_remediation": False, "dashboard": {"token_env": "TEST_DASHBOARD_OPERATOR"}}
        self.finding = {"id": "finding-1", "target_id": "server-a", "cve": "CVE-2025-12345", "package": "curl",
                        "source_package": "curl", "installed_version": "1.0", "observed_at": now, "severity": "High"}
        self.source = Mock()
        self.source.findings.return_value = [self.finding]
        self.source.confirm_package.return_value = False
        self.resolver = Mock()
        self.resolver.resolve.return_value = {"cve": self.finding["cve"], "package": "curl", "source_package": "curl",
                                              "os": "ubuntu", "os_version": "24.04", "arch": "amd64", "fixed_version": "1.1",
                                              "source_url": "https://ubuntu.com/security/CVE-2025-12345", "retrieved_at": now}
        self.store = Store(":memory:")
        self.controller = Controller(self.config, self.store, self.source, self.resolver, Selector())
        self.store.record_inventory({"target_id": "server-a", "os": "ubuntu", "os_version": "24.04", "arch": "amd64",
                                     "observed_at": now, "packages": {"curl": {"installed_version": "1.0", "candidate_version": "1.1",
                                     "source_package": "curl", "candidate_source_package": "curl", "repository_origin": "Ubuntu"}}})
        self.controller.tick()
        self.env = patch.dict(os.environ, {"TEST_DASHBOARD_NODE": "N" * 40, "TEST_DASHBOARD_OPERATOR": "O" * 40})
        self.env.start()
        self.server = make_server(self.config, self.store, controller=self.controller)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01})
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.env.stop()
        self.store.close()

    def request(self, path, body=None, token="O" * 40):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = "Bearer " + token
        connection.request("POST" if body is not None else "GET", path,
                           body=json.dumps(body) if body is not None else None, headers=headers)
        response = connection.getresponse()
        raw = response.read()
        result = json.loads(raw) if response.getheader("Content-Type") == "application/json" else raw
        status = response.status
        connection.close()
        return status, result

    def test_static_application_is_available_and_api_requires_operator(self):
        self.assertEqual(self.request("/", token=None)[0], 200)
        self.assertEqual(self.request("/app.css", token=None)[0], 200)
        self.assertEqual(self.request("/app.js", token=None)[0], 200)
        self.assertEqual(self.request("/api/dashboard", token=None)[0], 401)
        self.assertEqual(self.request("/api/dashboard", token="N" * 40)[0], 401)

    def test_snapshot_has_real_findings_and_excludes_credentials(self):
        status, body = self.request("/api/dashboard")
        self.assertEqual(status, 200)
        self.assertEqual(body["findings"][0]["cve"], self.finding["cve"])
        self.assertTrue(body["findings"][0]["can_fix"])
        self.assertEqual(body["assets"][0]["id"], "server-a")
        serialized = json.dumps(body)
        for forbidden in ("lease_token", "token_env", "TEST_DASHBOARD_OPERATOR", "O" * 40):
            self.assertNotIn(forbidden, serialized)
        self.assertEqual(self.store.list_jobs(), [])

    def test_click_queues_a_real_validated_job_with_idempotency(self):
        first_status, first = self.request("/api/remediate", {"finding_id": "finding-1"})
        second_status, second = self.request("/api/remediate", {"finding_id": "finding-1"})
        self.assertEqual((first_status, second_status), (202, 202))
        self.assertEqual(first["job"]["id"], second["job"]["id"])
        self.assertEqual(first["job"]["state"], "pending")
        self.assertEqual(len(self.store.list_jobs()), 1)
        self.assertNotIn("lease_token", first["job"])
        self.assertEqual(self.request("/api/dashboard")[1]["activity"][0]["state"], "pending")

    def test_node_identity_cannot_start_operator_jobs(self):
        self.assertEqual(self.request("/api/remediate", {"finding_id": "finding-1"}, token="N" * 40)[0], 401)
        self.assertEqual(self.store.list_jobs(), [])

    def test_forged_plan_or_target_is_rejected(self):
        self.assertEqual(self.request("/api/remediate", {"finding_id": "finding-1", "target_id": "server-b"})[0], 409)
        self.assertEqual(self.store.list_jobs(), [])

    def test_removed_or_unapproved_findings_cannot_queue(self):
        self.source.findings.return_value = []
        self.assertEqual(self.request("/api/remediate", {"finding_id": "finding-1"})[0], 409)
        unapproved = {**self.finding, "package": "nginx", "source_package": "nginx"}
        self.source.findings.return_value = [unapproved]
        self.assertEqual(self.request("/api/remediate", {"finding_id": "finding-1"})[0], 409)
        self.assertEqual(self.store.list_jobs(), [])

    def test_integration_failure_cannot_be_reported_as_queued(self):
        self.resolver.resolve.side_effect = RuntimeError("PRIVATE_INTEGRATION_DETAIL")
        status, body = self.request("/api/remediate", {"finding_id": "finding-1"})
        self.assertEqual(status, 503)
        self.assertNotIn("PRIVATE_INTEGRATION_DETAIL", json.dumps(body))
        self.assertEqual(self.store.list_jobs(), [])

    def test_manual_mode_syncs_without_automatic_enqueue(self):
        self.controller.tick()
        self.assertTrue(self.controller.findings_snapshot()["last_sync"])
        self.assertEqual(self.store.list_jobs(), [])

    def test_failed_sync_retains_findings_with_explicit_stale_status(self):
        self.source.findings.side_effect = RuntimeError("offline")
        with self.assertRaises(RuntimeError):
            self.controller.tick()
        body = self.request("/api/dashboard")[1]
        self.assertEqual(len(body["findings"]), 1)
        self.assertTrue(body["sync"]["error"])
        self.assertFalse(body["findings"][0]["can_fix"])

    def test_operator_and_connector_credentials_must_be_distinct(self):
        with patch.dict(os.environ, {"TEST_DASHBOARD_OPERATOR": "N" * 40}), self.assertRaises(ValueError):
            make_server(self.config, self.store, controller=self.controller)

    def test_demo_auth_bypass_cannot_be_enabled_on_live_listener(self):
        config = deepcopy(self.config)
        config["test_http"] = False
        config["dashboard"] = {"demo": True}
        with self.assertRaises(ValueError):
            make_server(config, self.store, controller=self.controller)

    def test_snapshot_marks_nonallowlisted_package_for_review(self):
        self.source.findings.return_value = [{**self.finding, "package": "nginx"}]
        self.controller.refresh_findings()
        data = snapshot(self.config, self.store, self.controller)
        self.assertFalse(data["findings"][0]["can_fix"])
        self.assertIn("outside", data["findings"][0]["reason"])

    def test_conditional_dashboard_requires_auth_and_changes_with_inventory(self):
        def get(token, etag=None):
            connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
            headers = {"Authorization": "Bearer " + token}
            if etag:
                headers["If-None-Match"] = etag
            connection.request("GET", "/api/dashboard", headers=headers)
            response = connection.getresponse()
            result = response.status, response.getheader("ETag"), response.read()
            connection.close()
            return result

        status, etag, body = get("O" * 40)
        self.assertEqual(status, 200)
        self.assertTrue(etag)
        self.assertTrue(body)
        self.assertEqual(get("O" * 40, etag), (304, etag, b""))
        self.assertEqual(get("incorrect", etag)[0], 401)
        self.source.findings.return_value = []
        self.controller.refresh_findings()
        changed_status, changed_etag, changed_body = get("O" * 40, etag)
        self.assertEqual(changed_status, 200)
        self.assertNotEqual(changed_etag, etag)
        self.assertEqual(json.loads(changed_body)["findings"], [])

    def test_summary_limits_description_and_detail_reads_the_full_sqlite_record(self):
        self.source.findings.return_value = [{**self.finding, "description": "A" * 2000}]
        self.controller.refresh_findings()
        summary = self.request("/api/dashboard")[1]["findings"][0]
        self.assertEqual(len(summary["description"]), 120)
        status, detail = self.request("/api/findings/finding-1")
        self.assertEqual(status, 200)
        self.assertEqual(len(detail["finding"]["description"]), 2000)
        self.assertEqual(self.request("/api/findings/finding-1", token=None)[0], 401)
        self.source.findings.return_value = []
        self.controller.refresh_findings()
        self.assertEqual(self.request("/api/findings/finding-1")[0], 404)


class DashboardDemoTests(unittest.TestCase):
    def test_demo_click_progresses_through_real_store_and_verification(self):
        with demo_workspace(port=0) as (_, controller, store):
            findings = controller.findings_snapshot()["findings"]
            self.assertEqual(len(findings), 12)
            job = controller.remediate(findings[0]["id"])
            deadline = time.monotonic() + 12
            while store.get_job(job["id"])["state"] != "succeeded":
                if time.monotonic() > deadline:
                    self.fail("Demo did not complete simulated repair verification")
                time.sleep(0.1)
            self.assertEqual(len(controller.findings_snapshot()["findings"]), 11)
            self.assertEqual(store.list_events()[0]["state"], "succeeded")


if __name__ == "__main__":
    unittest.main()
