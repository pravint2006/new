"""Exercise the complete application through its shared command."""

import json
import subprocess
import sys
import unittest



class EndToEndTests(unittest.TestCase):
    def test_real_tls_connector_and_controller_verify_one_simulated_repair(self):
        completed = subprocess.run(
            [sys.executable, "-m", "remediator", "demo"],
            check=True, capture_output=True, text=True, timeout=30,
        )
        result = json.loads(completed.stdout)
        self.assertEqual(result["state"], "succeeded")
        self.assertEqual(result["installations"], 1)
        self.assertEqual(result["transport"], "verified HTTPS")
        self.assertFalse(result["host_packages_changed"])
        self.assertTrue(result["stalled_tls_client_tolerated"])


if __name__ == "__main__":
    unittest.main()
