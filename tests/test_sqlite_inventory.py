"""Durable real-source inventories, safe discovery, and credential loading."""

from copy import deepcopy
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from remediator.ai.selector import Selector
from remediator.app.config import load_credentials, validate_config
from remediator.app.controller import Controller
from remediator.core.store import Store
from remediator.integrations.wazuh import WazuhClient


def asset(identifier="observed-a", platform="windows"):
    return {"id": identifier, "agent_id": "003", "display_name": "workstation-01", "os": platform,
            "os_version": "Windows 11", "arch": "x86_64"}


def finding(identifier="finding-a", target="observed-a"):
    return {"id": identifier, "target_id": target, "cve": "CVE-2025-12345",
            "package": "Microsoft Application (x64)", "source_package": "Microsoft Application (x64)",
            "installed_version": "23H2", "observed_at": int(time.time()),
            "package_type": "win", "severity": "High", "description": "A real-source description"}


def profile():
    return {"id": "host-a", "wazuh_agent_id": "001", "os": "ubuntu", "os_version": "24.04",
            "arch": "amd64", "allowed_packages": ["curl"], "allowed_origins": ["Ubuntu"], "token_env": "NODE_TOKEN"}


def config():
    return {"database": ":memory:", "targets": [], "automatic_remediation": False,
            "wazuh": {"url": "https://indexer.example:9200", "discover_assets": True,
                      "username_env": "TEST_READER", "password_env": "TEST_READER_PASSWORD"},
            "dashboard": {"token_env": "TEST_OPERATOR"}, "test_http": True,
            "listen": {"host": "127.0.0.1", "port": 0}}


class SourceStoreTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.path = Path(self.directory.name) / "inventory.db"
        self.store = Store(self.path)
        self.now = int(time.time())
        self.store.save_source_snapshot("source-a", [finding()], [asset()], self.now)

    def tearDown(self):
        self.store.close()
        self.directory.cleanup()

    def test_inventory_and_metadata_survive_reopening(self):
        self.store.close()
        self.store = Store(self.path)
        snapshot = self.store.source_snapshot("source-a")
        self.assertEqual(snapshot["findings"][0]["package"], "Microsoft Application (x64)")
        self.assertEqual(snapshot["assets"][0]["display_name"], "workstation-01")
        self.assertEqual(snapshot["last_sync"], self.now)
        self.assertIsNone(self.store.get_target("observed-a"))
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_failed_sync_preserves_inventory_and_original_success_time(self):
        self.store.record_source_failure("source-a", "Source unavailable", self.now + 1)
        snapshot = self.store.source_snapshot("source-a")
        self.assertEqual(len(snapshot["findings"]), 1)
        self.assertEqual(snapshot["last_sync"], self.now)
        self.assertEqual(snapshot["last_attempt"], self.now + 1)
        self.assertEqual(snapshot["error"], "Source unavailable")

    def test_invalid_snapshot_cannot_clear_existing_findings(self):
        for records in ([{}], [finding(target="unknown")], [finding(), finding()]):
            with self.subTest(records=records), self.assertRaises(ValueError):
                self.store.save_source_snapshot("source-a", records, [asset()], self.now + 1)
        self.assertEqual(len(self.store.source_snapshot("source-a")["findings"]), 1)

    def test_sql_failure_rolls_back_asset_replacement_and_resolution(self):
        with sqlite3.connect(self.path) as connection:
            connection.execute("CREATE TRIGGER reject_bad BEFORE INSERT ON findings WHEN NEW.id='bad' "
                               "BEGIN SELECT RAISE(ABORT,'injected failure'); END")
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.save_source_snapshot("source-a", [finding("bad", "new-asset")], [asset("new-asset")], self.now + 1)
        snapshot = self.store.source_snapshot("source-a")
        self.assertEqual(snapshot["assets"][0]["id"], "observed-a")
        self.assertEqual(snapshot["findings"][0]["id"], "finding-a")
        self.assertEqual(snapshot["last_sync"], self.now)

    def test_complete_empty_scan_preserves_resolved_history(self):
        self.store.save_source_snapshot("source-a", [], [], self.now + 1)
        self.assertEqual(self.store.source_snapshot("source-a")["findings"], [])
        with sqlite3.connect(self.path) as connection:
            row = connection.execute("SELECT first_seen,resolved_at FROM findings WHERE id='finding-a'").fetchone()
        self.assertEqual(row, (self.now, self.now + 1))
        self.assertEqual(self.store.list_jobs(), [])

    def test_reappearing_finding_preserves_first_seen_without_duplicates(self):
        self.store.save_source_snapshot("source-a", [], [], self.now + 1)
        self.store.save_source_snapshot("source-a", [finding()], [asset()], self.now + 2)
        with sqlite3.connect(self.path) as connection:
            rows = connection.execute("SELECT first_seen,last_seen,resolved_at FROM findings").fetchall()
        self.assertEqual(rows, [(self.now, self.now + 2, None)])

    def test_unchanged_records_do_not_rewrite_payloads_and_keep_fresh_read_time(self):
        previous_changes = self.store._connection.total_changes
        self.store.save_source_snapshot("source-a", [finding()], [asset()], self.now + 1)
        self.assertLessEqual(self.store._connection.total_changes - previous_changes, 3)
        self.assertEqual(self.store.source_snapshot("source-a")["findings"][0]["observed_at"], self.now + 1)

    def test_source_fingerprints_isolate_different_connections(self):
        self.assertEqual(self.store.source_snapshot("different-source")["findings"], [])
        with self.assertRaises(ValueError):
            self.store.save_source_snapshot("source-a", [], [], self.now - 1)
        self.assertEqual(len(self.store.source_snapshot("source-a")["findings"]), 1)

    def test_asset_snapshot_drops_execution_and_credential_fields(self):
        data = {**asset(), "token_env": "SECRET_REFERENCE", "health_command": ["/bin/sh"]}
        self.store.save_source_snapshot("source-a", [finding()], [data], self.now)
        snapshot = self.store.source_snapshot("source-a")
        self.assertNotIn("token_env", snapshot["assets"][0])
        self.assertNotIn("health_command", snapshot["assets"][0])

    def test_existing_database_is_upgraded_without_losing_targets(self):
        legacy = Path(self.directory.name) / "legacy.db"
        with sqlite3.connect(legacy) as connection:
            connection.execute("CREATE TABLE targets(id TEXT PRIMARY KEY,data TEXT NOT NULL)")
            connection.execute("INSERT INTO targets VALUES(?,?)", ("host-a", json.dumps(profile())))
        upgraded = Store(legacy)
        try:
            self.assertEqual(upgraded.get_target("host-a"), profile())
            self.assertEqual(upgraded.source_snapshot("source-a")["findings"], [])
        finally:
            upgraded.close()


class DiscoveryTests(unittest.TestCase):
    def test_automatic_mode_defers_observed_unenrolled_servers(self):
        store = Store(":memory:")
        source = Mock()
        source.inventory_snapshot.return_value = {"findings": [finding()], "assets": [asset()]}
        resolver = Mock()
        configured = {**config(), "targets": [profile()], "automatic_remediation": True}
        controller = Controller(configured, store, source, resolver, Selector())
        try:
            counts = controller.tick()
            self.assertEqual(counts["deferred"], 1)
            self.assertEqual(counts["enqueued"], 0)
            resolver.resolve.assert_not_called()
        finally:
            store.close()

    def test_unapproved_packages_are_deferred_before_vendor_requests(self):
        store = Store(":memory:")
        source = Mock()
        resolver = Mock()
        configured = {**config(), "targets": [profile()]}
        controller = Controller(configured, store, source, resolver, Selector())
        try:
            self.assertIsNone(controller._enqueue_finding(finding(target="host-a")))
            resolver.resolve.assert_not_called()
        finally:
            store.close()

    def test_database_write_failure_keeps_cached_data_and_recovers_next_sync(self):
        store = Store(":memory:")
        source = Mock()
        source.inventory_snapshot.return_value = {"findings": [finding()], "assets": [asset()]}
        controller = Controller(config(), store, source, Mock(), Selector())
        try:
            controller.tick()
            with patch.object(store, "save_source_snapshot", side_effect=sqlite3.OperationalError("disk busy")):
                with self.assertRaises(RuntimeError):
                    controller.tick()
            self.assertEqual(len(controller.findings_snapshot()["findings"]), 1)
            self.assertTrue(controller.findings_snapshot()["error"])
            controller.tick()
            self.assertIsNone(controller.findings_snapshot()["error"])
        finally:
            store.close()

    def test_malformed_partial_source_is_retryable_and_keeps_last_snapshot(self):
        store = Store(":memory:")
        source = Mock()
        source.inventory_snapshot.return_value = {"findings": [finding()], "assets": [asset()]}
        controller = Controller(config(), store, source, Mock(), Selector())
        try:
            controller.tick()
            source.inventory_snapshot.return_value = {"findings": []}
            with self.assertRaises(RuntimeError):
                controller.tick()
            self.assertEqual(len(controller.findings_snapshot()["findings"]), 1)
        finally:
            store.close()

    def test_windows_and_debian_packages_are_observed_without_enrollment(self):
        client = WazuhClient("https://indexer.example:9200", "reader", "password")
        systems = [{"_source": {"agent": {"id": "003", "name": "windows-workstation"},
                               "host": {"architecture": "x86_64", "os": {"platform": "windows", "version": "11"}}}}]
        hits = [{"_source": {"agent": {"id": "003"}, "package": {"name": "Microsoft Application (x64)", "version": "23H2", "type": "win"},
                            "vulnerability": {"id": "CVE-2025-12345", "severity": "High"}}}]
        client._snapshot = Mock(side_effect=[systems, hits])
        data = client.inventory_snapshot([])
        self.assertEqual(data["assets"][0]["os"], "windows")
        self.assertEqual(data["findings"][0]["package"], "Microsoft Application (x64)")
        self.assertEqual(data["findings"][0]["target_id"], data["assets"][0]["id"])
        self.assertEqual(client._snapshot.call_args_list[0].args[1], {"match_all": {}})

    def test_controller_restores_saved_findings_and_requires_fresh_source(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "controller.db"
            source = Mock()
            source.inventory_snapshot.return_value = {"findings": [finding()], "assets": [asset()]}
            store = Store(path)
            first = Controller(config(), store, source, Mock(), Selector())
            first.tick()
            store.close()
            restored_store = Store(path)
            try:
                restored = Controller(config(), restored_store, source, Mock(), Selector())
                self.assertEqual(len(restored.findings_snapshot()["findings"]), 1)
                self.assertIn("Awaiting", restored.findings_snapshot()["error"])
                source.inventory_snapshot.side_effect = RuntimeError("connection failed")
                with self.assertRaises(RuntimeError):
                    restored.refresh_findings()
                self.assertEqual(len(restored.findings_snapshot()["findings"]), 1)
                self.assertTrue(restored.findings_snapshot()["error"])
                with self.assertRaises(RuntimeError):
                    restored.remediate("finding-a")
                self.assertEqual(restored_store.list_jobs(), [])
            finally:
                restored_store.close()

    def test_config_allows_empty_target_list_only_for_manual_discovery(self):
        self.assertEqual(validate_config(config())["targets"], [])
        for change in ({"automatic_remediation": True}, {"wazuh": {**config()["wazuh"], "discover_assets": False}}):
            candidate = deepcopy(config())
            candidate.update(change)
            with self.assertRaises(ValueError):
                validate_config(candidate)


class CredentialFileTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.path = Path(self.directory.name) / "credentials.json"
        self.path.write_text(json.dumps({"TEST_READER_PASSWORD": "private-test-value"}))
        self.path.chmod(0o600)
        self.config = {**config(), "credentials_file": str(self.path)}

    def tearDown(self):
        self.directory.cleanup()

    def test_loads_only_declared_names_and_preserves_environment_overrides(self):
        with patch.dict(os.environ, {}, clear=True):
            load_credentials(self.config)
            self.assertEqual(os.environ["TEST_READER_PASSWORD"], "private-test-value")
        with patch.dict(os.environ, {"TEST_READER_PASSWORD": "environment-value"}):
            load_credentials(self.config)
            self.assertEqual(os.environ["TEST_READER_PASSWORD"], "environment-value")

    def test_world_readable_secret_file_is_rejected(self):
        self.path.chmod(0o644)
        with self.assertRaises(ValueError):
            load_credentials(self.config)

    def test_unconfigured_environment_variables_are_rejected(self):
        self.path.write_text(json.dumps({"PATH": "/untrusted"}))
        with self.assertRaises(ValueError):
            load_credentials(self.config)


if __name__ == "__main__":
    unittest.main()
