"""All application roles share the same launcher and error handling."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
import unittest
from unittest.mock import Mock, patch

from remediator.app.cli import main
from remediator.endpoint import helper


class UnifiedCommandTests(unittest.TestCase):
    def test_demo_runs_without_loading_external_configuration(self):
        outcome = {"mode": "simulation", "state": "succeeded"}
        output = io.StringIO()
        with patch("remediator.app.demo.run_demo", return_value=outcome), patch(
                "remediator.app.cli.load_config") as load, redirect_stdout(output):
            self.assertEqual(main(["demo"]), 0)
        load.assert_not_called()
        self.assertEqual(json.loads(output.getvalue()), outcome)

    def test_config_is_supported_before_and_after_role(self):
        for arguments in (["--config", "controller.json", "jobs"],
                          ["jobs", "--config", "controller.json"]):
            with self.subTest(arguments=arguments):
                store = Mock()
                store.list_jobs.return_value = []
                with patch("remediator.app.cli.load_config", return_value={"database": ":memory:"}) as load, patch(
                        "remediator.core.store.Store", return_value=store), redirect_stdout(io.StringIO()):
                    self.assertEqual(main(arguments), 0)
                load.assert_called_once_with("controller.json")
                store.close.assert_called_once()

    def test_configured_roles_require_a_config_path(self):
        for role in ("serve", "tick", "jobs", "connector"):
            with self.subTest(role=role), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
                main([role])
            self.assertEqual(raised.exception.code, 2)

    def test_helper_delegates_to_the_restricted_local_service(self):
        with patch("remediator.endpoint.helper.run_helper") as run, patch(
                "remediator.app.cli.load_config") as load:
            result = main(["helper", "--config", "/etc/remediator/helper.json",
                           "--socket", "/run/remediator/helper.sock", "--uid", "1001", "--gid", "1002"])
        self.assertEqual(result, 0)
        load.assert_not_called()
        run.assert_called_once_with("/etc/remediator/helper.json", "/run/remediator/helper.sock", 1001, 1002)

    def test_helper_failure_uses_shared_secret_free_error_handling(self):
        output = io.StringIO()
        with patch("remediator.endpoint.helper.run_helper", side_effect=ValueError("PRIVATE_ERROR_DETAIL")), redirect_stderr(output):
            result = main(["--config", "helper.json", "helper", "--socket", "/run/remediator/helper.sock",
                           "--uid", "1001", "--gid", "1001"])
        self.assertEqual(result, 1)
        self.assertNotIn("PRIVATE_ERROR_DETAIL", output.getvalue())

    def test_original_helper_launcher_uses_the_same_service(self):
        with patch("remediator.endpoint.helper.run_helper") as run:
            helper.main(["--config", "helper.json", "--socket", "/run/remediator/helper.sock",
                         "--uid", "1001", "--gid", "1001"])
        run.assert_called_once_with("helper.json", "/run/remediator/helper.sock", 1001, 1001)


if __name__ == "__main__":
    unittest.main()
