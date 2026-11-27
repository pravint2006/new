"""The one-file distribution must run the integrated application independently."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import urllib.request
import zipfile


class BundleTests(unittest.TestCase):
    def test_bundle_contains_application_sources_and_runs_outside_checkout(self):
        repository = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as directory:
            bundle = Path(directory) / "remediator.pyz"
            subprocess.run(
                [sys.executable, str(repository / "scripts" / "build.py"), "--output", str(bundle)],
                cwd=directory, check=True, capture_output=True, text=True, timeout=30,
            )
            with zipfile.ZipFile(bundle) as archive:
                entries = [entry.filename for entry in archive.infolist() if not entry.is_dir()]
                self.assertIn("remediator/core/store.py", entries)
                self.assertIn("remediator/endpoint/helper.py", entries)
                self.assertIn("remediator/integrations/wazuh.py", entries)
                self.assertIn("remediator/app/web/index.html", entries)
                self.assertIn("remediator/app/web/app.js", entries)
                self.assertTrue(all(name.endswith(".py") or name.startswith("remediator/app/web/") for name in entries))
                self.assertTrue(all(name == "__main__.py" or name.startswith("remediator/") for name in entries))
            completed = subprocess.run(
                [sys.executable, str(bundle), "demo"], cwd=directory,
                check=True, capture_output=True, text=True, timeout=30,
            )
            outcome = json.loads(completed.stdout)
            self.assertEqual(outcome["state"], "succeeded")
            self.assertEqual(outcome["installations"], 1)
            self.assertFalse(outcome["host_packages_changed"])
            failed = subprocess.run(
                [sys.executable, str(bundle), "jobs", "--config", "missing.json"],
                cwd=directory, capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(failed.returncode, 1)
            preview = subprocess.Popen(
                [sys.executable, str(bundle), "ui-demo", "--port", "0"],
                cwd=directory, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                address = preview.stdout.readline().strip().split()[-1]
                with urllib.request.urlopen(address, timeout=10) as response:
                    self.assertIn(b"Remediator", response.read())
                with urllib.request.urlopen(address + "/app.js", timeout=10) as response:
                    self.assertIn(b"/api/remediate", response.read())
                with urllib.request.urlopen(address + "/api/dashboard", timeout=10) as response:
                    self.assertEqual(len(json.load(response)["findings"]), 12)
            finally:
                preview.terminate()
                preview.communicate(timeout=10)


if __name__ == "__main__":
    unittest.main()
