"""Endpoint tests inject command and network implementations, never patch the host."""

import copy
import importlib
import io
import json
import os
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

# Standalone sprint testing uses only in-memory contract doubles. On integration
# the actual core package is imported and all endpoint tests use its validators.
try:
    importlib.import_module("remediator.core.models")
except ModuleNotFoundError:
    models = types.ModuleType("remediator.core.models")
    for name in ("validate_target", "validate_inventory", "validate_result"):
        setattr(models, name, copy.deepcopy)
    policy = types.ModuleType("remediator.core.policy")

    def validate_plan_for_target(plan, target, now=None):
        if not isinstance(plan, dict) or plan.get("target_id") != target["id"]:
            raise ValueError("invalid plan")
        if plan.get("procedure") != "apt.security_update" or plan.get("package") not in target["allowed_packages"]:
            raise ValueError("invalid operation")
        return None

    policy.validate_plan_for_target = validate_plan_for_target
    sys.modules["remediator.core"] = types.ModuleType("remediator.core")
    sys.modules["remediator.core.models"] = models
    sys.modules["remediator.core.policy"] = policy

from remediator.endpoint.connector import Connector
from remediator.endpoint.executor import AptExecutor, _bounded_run
from remediator.endpoint.helper import HelperClient, _Handler, _read, _trusted_file


def fixture():
    now = int(time.time())
    target = {"id": "server-a", "wazuh_agent_id": "001", "os": "ubuntu", "os_version": "24.04",
              "arch": "amd64", "allowed_packages": ["openssl"], "allowed_origins": ["Ubuntu"],
              "allow_reboot": False, "health_command": ["/usr/bin/true"],
              "restart_services": ["example.service"]}
    evidence = {"cve": "CVE-2025-12345", "package": "openssl", "source_package": "openssl",
                "os": "ubuntu", "os_version": "24.04", "arch": "amd64", "fixed_version": "1.1",
                "source_url": "https://ubuntu.com/security/CVE-2025-12345", "retrieved_at": now}
    plan = {"id": "job-1", "target_id": target["id"], "finding_id": "finding-1",
            "cve": evidence["cve"], "package": "openssl", "installed_version": "1.0",
            "target_version": "1.1", "procedure": "apt.security_update", "evidence": evidence,
            "created_at": now, "expires_at": now + 3600}
    inventory = {"target_id": target["id"], "os": "ubuntu", "os_version": "24.04", "arch": "amd64",
                 "observed_at": now, "packages": {"openssl": {"installed_version": "1.0",
                     "candidate_version": "1.1", "source_package": "openssl",
                     "candidate_source_package": "openssl", "repository_origin": "Ubuntu"}}}
    return target, plan, inventory


class ExecutorTests(unittest.TestCase):
    def setUp(self):
        self.target, self.plan, self.inventory = fixture()
        self.commands = []

        def runner(argv, **kwargs):
            self.commands.append((argv, kwargs))
            output = ""
            if "--simulate" in argv:
                output = "Inst openssl [1.0] (1.1 Ubuntu:24.04 amd64)\nConf openssl (1.1 Ubuntu)\n"
            elif argv[0] == "/usr/bin/dpkg-query":
                output = "1.1"
            elif argv[0] == "/usr/sbin/needrestart":
                output = "NEEDRESTART-VER: 3.6\nNEEDRESTART-KSTA: 1\n"
            return subprocess.CompletedProcess(argv, 0, output, "")

        self.runner = runner
        self.executor = AptExecutor(self.target, runner=runner)
        self.executor.inventory = Mock(return_value=self.inventory)
        self.executor._local_identity = Mock()
        self.executor._authentication = Mock()
        self.executor._package = Mock(side_effect=lambda package: self.inventory["packages"][package])

    @patch("remediator.endpoint.executor.Path.exists", return_value=False)
    def test_installs_exact_version_and_checks_health(self, _exists):
        result = self.executor.execute(self.plan)
        self.assertTrue(result["success"])
        self.assertTrue(result["healthy"])
        installs = [command for command, _ in self.commands if command[0] == "/usr/bin/apt-get" and "install" in command and "--simulate" not in command]
        self.assertEqual(len(installs), 1)
        self.assertEqual(installs[0][-1], "openssl=1.1")
        self.assertIn("--no-remove", installs[0])
        self.assertTrue(all(kwargs["shell"] is False for _, kwargs in self.commands))
        self.assertTrue(all(kwargs["env"]["DEBIAN_FRONTEND"] == "noninteractive" for _, kwargs in self.commands))

    @patch("remediator.endpoint.executor.Path.exists", return_value=False)
    def test_candidate_change_prevents_install(self, _exists):
        self.inventory["packages"]["openssl"]["candidate_version"] = "1.2"
        result = self.executor.execute(self.plan)
        self.assertFalse(result["success"])
        self.assertEqual(result["installed_version"], "1.0")
        self.assertFalse(any("install" in command for command, _ in self.commands))

    def test_remote_arbitrary_procedure_is_rejected(self):
        self.plan["procedure"] = "shell"
        with self.assertRaises(ValueError):
            self.executor.execute(self.plan)
        self.assertEqual(self.commands, [])

    def test_preflight_rejects_dependencies_and_removals(self):
        for output in ("Inst libssl [1.0] (1.1 Ubuntu)", "Remv openssl [1.0]", "Inst openssl (1.1 Ubuntu)"):
            with self.subTest(output=output):
                self.executor.runner = lambda argv, **kwargs: subprocess.CompletedProcess(argv, 0, output, "")
                with self.assertRaises(ValueError):
                    self.executor._preflight("openssl", "1.1")

    def test_repository_origin_must_be_unambiguous_and_allowed(self):
        package = "openssl:\n  Candidate: 1.1\n  Version table:\n     1.1 500\n        500 https://archive.ubuntu.com/ubuntu noble/main amd64 Packages\n *** 1.0 100\n        100 /var/lib/dpkg/status\n"
        global_policy = "500 https://archive.ubuntu.com/ubuntu noble/main amd64 Packages\n release v=24.04,o=Ubuntu,a=noble,n=noble,l=Ubuntu,c=main,b=amd64\n origin archive.ubuntu.com\n"
        self.assertEqual(self.executor._origin(package, global_policy, "1.1"), "Ubuntu")
        with self.assertRaises(ValueError):
            self.executor._origin(package, global_policy.replace("o=Ubuntu", "o=Untrusted"), "1.1")
        with self.assertRaises(ValueError):
            self.executor._origin(package, "", "1.1")

    def test_stale_runtime_outside_policy_fails(self):
        output = "NEEDRESTART-KSTA: 1\nNEEDRESTART-SVC: database.service\n"
        self.executor.runner = lambda argv, **kwargs: subprocess.CompletedProcess(argv, 0, output, "")
        with self.assertRaises(ValueError):
            self.executor._verify_runtime(restart=True)

    def test_restart_only_local_allowlisted_service_and_recheck(self):
        calls = []
        outputs = iter(["NEEDRESTART-KSTA: 1\nNEEDRESTART-SVC: example.service\n", "NEEDRESTART-KSTA: 1\n"])

        def runner(argv, **kwargs):
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, next(outputs) if "needrestart" in argv[0] else "", "")

        self.executor.runner = runner
        self.executor._verify_runtime(restart=True)
        self.assertIn(["/usr/bin/systemctl", "--no-ask-password", "restart", "example.service"], calls)

    def test_unsafe_restart_unit_rejected(self):
        self.target["restart_services"] = ["--all"]
        with self.assertRaises(ValueError):
            AptExecutor(self.target, runner=self.runner)

    def test_missing_or_pending_kernel_runtime_is_rejected(self):
        for output in ("", "NEEDRESTART-KSTA: 2\n", "NEEDRESTART-KSTA: 1\nNEEDRESTART-SESS: user @ 1\n"):
            self.executor.runner = lambda argv, **kwargs: subprocess.CompletedProcess(argv, 0, output, "")
            with self.assertRaises(ValueError):
                self.executor._runtime_state()

    def test_authentication_bypass_in_apt_config_is_rejected(self):
        self.executor = AptExecutor(self.target, runner=lambda argv, **kwargs:
            subprocess.CompletedProcess(argv, 0, 'Acquire::AllowInsecureRepositories "true";\n', ""))
        with self.assertRaises(ValueError):
            self.executor._authentication()

    def test_inventory_rejects_different_local_identity(self):
        executor = AptExecutor(self.target, runner=self.runner)
        with patch("remediator.endpoint.executor.Path.read_text", return_value='ID=debian\nVERSION_ID="12"\n'):
            with self.assertRaises(ValueError):
                executor._local_identity()

    def test_aggregate_operation_deadline_is_enforced(self):
        self.executor._deadline = time.monotonic() - 1
        with self.assertRaises(RuntimeError):
            self.executor._run(["/usr/bin/true"])

    def test_bounded_runner_limits_output(self):
        with patch("remediator.endpoint.executor.MAX_OUTPUT", 64):
            with self.assertRaises(RuntimeError):
                _bounded_run([sys.executable, "-c", "print('a'*1000)"], timeout=5)

    def test_bounded_runner_enforces_timeout(self):
        with self.assertRaises(RuntimeError):
            _bounded_run([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.05)


class ConnectorTests(unittest.TestCase):
    def setUp(self):
        self.target, self.plan, self.inventory = fixture()
        self.directory = tempfile.TemporaryDirectory()
        self.state = str(Path(self.directory.name) / "connector.db")
        self.executor = Mock()
        self.executor.inventory.return_value = self.inventory
        self.executor.execute.return_value = {"success": True, "installed_version": "1.1", "healthy": True,
                                              "reboot_required": False, "observed_at": int(time.time()), "detail": "test"}
        self.job = {"id": self.plan["id"], "target_id": self.target["id"], "plan": self.plan,
                    "state": "leased", "lease_token": "lease-token", "lease_until": int(time.time()) + 300}
        self.connector = Connector("https://controller.example", self.target, "example-token-at-least-16",
                                   self.executor, state_path=self.state)

    def tearDown(self):
        self.connector.close()
        self.directory.cleanup()

    def test_plaintext_controller_is_rejected(self):
        with self.assertRaises(ValueError):
            Connector("http://controller.example", self.target, "example-token-at-least-16", self.executor)

    def test_report_failure_retries_report_without_reinstall(self):
        self.connector._post = Mock(side_effect=[{"job": self.job}, RuntimeError("offline")])
        with self.assertRaises(RuntimeError):
            self.connector.run_once()
        self.executor.execute.assert_called_once()
        self.connector.close()
        self.connector = Connector("https://controller.example", self.target, "example-token-at-least-16",
                                   self.executor, state_path=self.state)
        self.connector._post = Mock(return_value={"job": self.job})
        self.connector.run_once()
        self.executor.execute.assert_called_once()
        self.assertEqual(self.connector._post.call_args[0][0], "/v1/result")

    def test_duplicate_delivery_reuses_persisted_result(self):
        self.connector._post = Mock(side_effect=[{"job": self.job}, {"job": self.job}, {"job": self.job}, {"job": self.job}])
        self.connector.run_once()
        self.connector.run_once()
        self.executor.execute.assert_called_once()

    def test_crash_marker_reports_reconciliation(self):
        with self.connector.database:
            self.connector.database.execute("INSERT INTO deliveries VALUES (?, ?, ?, ?, 'executing', NULL, ?)",
                                            ("job-1", "server-a", "digest", "lease", "1.0"))
        self.connector._post = Mock(return_value={"job": self.job})
        self.connector.run_once()
        self.executor.execute.assert_not_called()
        result = self.connector._post.call_args[0][1]["result"]
        self.assertFalse(result["success"])
        self.assertIn("reconciliation", result["detail"])

    def test_changed_content_with_reused_job_id_is_rejected(self):
        self.connector._post = Mock(side_effect=[{"job": self.job}, {"job": self.job}])
        self.connector.run_once()
        self.job["plan"]["expires_at"] += 1
        self.connector._post = Mock(return_value={"job": self.job})
        with self.assertRaises(ValueError):
            self.connector.run_once()
        self.executor.execute.assert_called_once()

    def test_expired_lease_is_rejected(self):
        self.job["lease_until"] = int(time.time()) - 1
        self.connector._post = Mock(return_value={"job": self.job})
        with self.assertRaises(ValueError):
            self.connector.run_once()
        self.executor.execute.assert_not_called()

    def test_wrong_target_is_rejected(self):
        self.job["target_id"] = "server-b"
        self.connector._post = Mock(return_value={"job": self.job})
        with self.assertRaises(ValueError):
            self.connector.run_once()
        self.executor.execute.assert_not_called()

    def test_tokens_are_only_in_authorization_header(self):
        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, limit):
                return b'{"job":null}'

        self.connector.opener = Mock()
        self.connector.opener.open.return_value = Response()
        self.connector._post("/v1/poll", {"target_id": "server-a"})
        request = self.connector.opener.open.call_args[0][0]
        self.assertEqual(request.get_header("Authorization"), "Bearer example-token-at-least-16")
        self.assertNotIn(b"example-token", request.data)
        self.assertEqual(os.stat(self.state).st_mode & 0o777, 0o600)


class HelperTests(unittest.TestCase):
    def test_message_limit_and_unknown_types(self):
        for value in (b"[]\n", b"{}", b"x" * (1024 * 1024 + 1)):
            with self.assertRaises((ValueError, json.JSONDecodeError)):
                _read(io.BytesIO(value))

    def test_writable_config_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text("{}")
            path.chmod(0o666)
            with self.assertRaises(ValueError):
                _trusted_file(path)

    def test_peer_uid_and_operations_are_restricted(self):
        with tempfile.TemporaryDirectory() as directory:
            socket_path = str(Path(directory) / "helper.sock")
            server = socketserver.UnixStreamServer(socket_path, _Handler)
            server.allowed_uid = os.getuid()
            server.executor = Mock()
            server.executor.inventory.return_value = {"target_id": "server-a"}
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                client = HelperClient(socket_path)
                self.assertEqual(client.inventory(), {"target_id": "server-a"})
                with self.assertRaises(RuntimeError):
                    client._call({"operation": "shell", "argv": ["id"]})
                # Emulate a peer outside the root/connector identities.
                with patch("remediator.endpoint.helper.struct.unpack", return_value=(42, 999999, 999999)):
                    with self.assertRaises(RuntimeError):
                        client.inventory()
                server.executor.inventory.assert_called_once()
            finally:
                server.shutdown()
                server.server_close()
                thread.join()


if __name__ == "__main__":
    unittest.main()
