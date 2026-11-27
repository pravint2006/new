"""Standalone app tests use scoped contract doubles for other owners' modules."""

from copy import deepcopy
import http.client
import json
import io
import sys
from types import SimpleNamespace
import os
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

from remediator.app.config import load_config, validate_config
from remediator.app.controller import Controller
from remediator.app.server import make_server


def target():
    return {"id": "server-a", "wazuh_agent_id": "001", "os": "ubuntu", "os_version": "24.04", "arch": "amd64",
            "allowed_packages": ["openssl"], "allowed_origins": ["Ubuntu"], "allow_reboot": False,
            "token_env": "TEST_TOKEN_A"}


def config():
    return {"database": ":memory:", "targets": [target()], "test_http": True,
            "listen": {"host": "127.0.0.1", "port": 0},
            "wazuh": {"url": "https://wazuh.example", "username_env": "WAZUH_USERNAME", "password_env": "WAZUH_PASSWORD"}}


class ConfigTests(unittest.TestCase):
    def validate(self, value):
        with patch("remediator.app.config._target", side_effect=deepcopy):
            return validate_config(value)

    def test_defaults(self):
        self.assertEqual(self.validate(config())["lease_seconds"], 1200)

    def test_duplicate_mapping_rejected(self):
        value = config()
        value["targets"].append(target())
        with self.assertRaises(ValueError):
            self.validate(value)

    def test_public_http_and_missing_tls_rejected(self):
        value = config()
        value["listen"]["host"] = "0.0.0.0"
        with self.assertRaises(ValueError):
            self.validate(value)
        value = config()
        value.pop("test_http")
        with self.assertRaises(ValueError):
            self.validate(value)

    def test_url_credentials_and_bad_lease_rejected(self):
        for update in ({"url": "https://admin:password@wazuh.example"}, {"url": "http://wazuh.example"}):
            value = config()
            value["wazuh"].update(update)
            with self.assertRaises(ValueError):
                self.validate(value)
        value = config()
        value["lease_seconds"] = True
        with self.assertRaises(ValueError):
            self.validate(value)

    def test_relative_paths_resolve_beside_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "controller.json")
            value = config()
            value["database"] = "state/controller.db"
            with open(path, "w") as stream:
                json.dump(value, stream)
            with patch("remediator.app.config._target", side_effect=deepcopy):
                self.assertEqual(load_config(path)["database"], os.path.join(directory, "state/controller.db"))


class ControllerTests(unittest.TestCase):
    def setUp(self):
        self.now = int(time.time())
        self.store = Mock()
        self.store.list_jobs.return_value = []
        self.wazuh = Mock()
        self.wazuh.findings.return_value = []
        self.controller = Controller(config(), self.store, self.wazuh, Mock(), Mock())
        self.plan = {"target_id": "server-a", "cve": "CVE-2026-12345", "package": "openssl",
                     "installed_version": "1.0", "target_version": "1.1"}
        self.job = {"id": "job-1", "target_id": "server-a", "state": "verifying", "plan": self.plan,
                    "result": {"success": True, "healthy": True, "reboot_required": False,
                               "installed_version": "1.1", "observed_at": self.now - 10}}
        self.inventory = {"target_id": "server-a", "os": "ubuntu", "os_version": "24.04", "arch": "amd64",
                          "observed_at": self.now - 5, "packages": {"openssl": {"installed_version": "1.1"}}}
        self.store.get_inventory.return_value = self.inventory
        self.wazuh.confirm_package.return_value = True

    def test_requires_wazuh_package_transition(self):
        self.assertTrue(self.controller._verify(self.job, target(), set(), self.now))
        self.wazuh.confirm_package.assert_called_once_with(target(), "openssl", "1.1", since=self.now - 10, previous_version="1.0")
        self.wazuh.confirm_package.return_value = False
        self.assertFalse(self.controller._verify(self.job, target(), set(), self.now))

    def test_stale_future_missing_and_unhealthy_cannot_verify(self):
        for stamp in (self.now - 11, self.now + 1, self.now - 90000):
            self.inventory["observed_at"] = stamp
            self.assertFalse(self.controller._verify(self.job, target(), set(), self.now))
        self.inventory["observed_at"] = self.now - 5
        self.job["result"]["healthy"] = False
        self.assertFalse(self.controller._verify(self.job, target(), set(), self.now))

    def test_existing_finding_prevents_verification(self):
        present = {("server-a", "CVE-2026-12345", "openssl")}
        self.assertFalse(self.controller._verify(self.job, target(), present, self.now))
        self.wazuh.confirm_package.assert_not_called()

    def test_verification_timeout_records_failure(self):
        self.store.list_jobs.side_effect = lambda state=None: [self.job]
        self.controller.config["verification_timeout"] = 30
        self.job["result"]["observed_at"] = self.now - 31
        counts = self.controller.tick(now=self.now)
        self.assertEqual(counts["failed"], 1)
        self.store.finish_verification.assert_called_once_with(
            "job-1", False, "Wazuh and endpoint synchronization exceeded verification timeout", now=self.now)

    def test_query_failure_cannot_close_jobs(self):
        self.wazuh.findings.side_effect = RuntimeError("unavailable")
        with self.assertRaises(RuntimeError):
            self.controller.tick()
        self.store.finish_verification.assert_not_called()

    def test_selector_cannot_replace_plan(self):
        finding = {"target_id": "server-a", "cve": "CVE-2026-12345", "package": "openssl"}
        self.wazuh.findings.return_value = [finding]
        self.controller.selector.select.return_value = {**self.plan, "target_version": "9.9"}
        with patch("remediator.app.controller._build_plan", return_value=self.plan):
            counts = self.controller.tick()
        self.assertEqual(counts["errors"], 1)
        self.store.enqueue.assert_not_called()


class ServerTests(unittest.TestCase):
    def setUp(self):
        self.store = Mock()
        self.store.lease.return_value = None
        self.environment = patch.dict(os.environ, {"TEST_TOKEN_A": "A" * 40})
        self.environment.start()
        self.server = make_server(config(), self.store)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.environment.stop()

    def post(self, body, token="A" * 40, path="/v1/poll", headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
        values = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
        values.update(headers or {})
        connection.request("POST", path, body=json.dumps(body), headers=values)
        response = connection.getresponse()
        status, result = response.status, json.loads(response.read())
        connection.close()
        return status, result

    def poll(self):
        return {"target_id": "server-a", "inventory": {"target_id": "server-a", "observed_at": int(time.time())}}

    def test_authorized_inventory_uses_bounded_lease(self):
        self.assertEqual(self.post(self.poll()), (200, {"job": None}))
        self.store.lease.assert_called_once()
        self.assertEqual(self.store.lease.call_args.kwargs["lease_seconds"], 1200)

    def test_wrong_credential_and_target_rejected(self):
        self.assertEqual(self.post(self.poll(), token="wrong")[0], 401)
        body = self.poll()
        body["target_id"] = "server-b"
        self.assertEqual(self.post(body)[0], 403)
        self.store.record_inventory.assert_not_called()

    def test_future_inventory_and_unknown_fields_rejected(self):
        body = self.poll()
        body["inventory"]["observed_at"] += 100
        self.assertEqual(self.post(body)[0], 400)
        body = self.poll()
        body["command"] = "sh"
        self.assertEqual(self.post(body)[0], 400)

    def test_unknown_path_and_oversized_body_rejected(self):
        self.assertEqual(self.post(self.poll(), path="/admin")[0], 404)
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
        connection.putrequest("POST", "/v1/poll")
        connection.putheader("Authorization", "Bearer " + "A" * 40)
        connection.putheader("Content-Length", str(1024 * 1024 + 1))
        connection.endheaders()
        response = connection.getresponse()
        self.assertEqual(response.status, 413)
        response.read()
        connection.close()

    def test_unique_and_sufficient_credentials_required(self):
        with patch.dict(os.environ, {"TEST_TOKEN_A": "short"}):
            with self.assertRaises(ValueError):
                make_server(config(), self.store)


class CliTests(unittest.TestCase):
    def test_connector_output_omits_lease_token(self):
        from remediator.app.cli import main
        connector = Mock()
        connector.run_once.return_value = {"job": {"id": "job-1", "state": "verifying", "lease_token": "PRIVATE_LEASE_VALUE"}}
        modules = {
            "remediator.endpoint.connector": SimpleNamespace(Connector=Mock(return_value=connector)),
            "remediator.endpoint.helper": SimpleNamespace(HelperClient=Mock()),
        }
        endpoint = {"controller_url": "https://controller.example", "target": target(), "token_env": "TEST_TOKEN_A",
                    "helper_socket": "/run/remediator/helper.sock", "state_path": "unused.db"}
        output = io.StringIO()
        with patch.dict(sys.modules, modules), patch.dict(os.environ, {"TEST_TOKEN_A": "A" * 40}), patch(
                "remediator.app.cli.load_config", return_value=endpoint), patch("sys.stdout", output):
            self.assertEqual(main(["--config", "unused", "connector", "--once"]), 0)
        self.assertIn("job-1", output.getvalue())
        self.assertNotIn("PRIVATE_LEASE_VALUE", output.getvalue())
        self.assertNotIn("lease_token", output.getvalue())
        connector.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
