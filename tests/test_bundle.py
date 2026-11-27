"""The one-file distribution must run the integrated application independently."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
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
                self.assertTrue(all(name.endswith(".py") for name in entries))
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


if __name__ == "__main__":
    unittest.main()
