"""The integration demonstration uses actual production modules after assembly."""

import importlib.util
import unittest


def assembled():
    try:
        return all(importlib.util.find_spec(name) is not None for name in (
            "remediator.core.store", "remediator.endpoint.connector", "remediator.ai.selector", "remediator.integrations.vendor"))
    except ModuleNotFoundError:
        return False


class EndToEndTests(unittest.TestCase):
    @unittest.skipUnless(assembled(), "Requires assembled sprint modules")
    def test_real_tls_connector_and_controller_verify_one_simulated_repair(self):
        from remediator.app.demo import run_demo
        result = run_demo()
        self.assertEqual(result["state"], "succeeded")
        self.assertEqual(result["installations"], 1)
        self.assertEqual(result["transport"], "verified HTTPS")
        self.assertFalse(result["host_packages_changed"])
        self.assertTrue(result["stalled_tls_client_tolerated"])


if __name__ == "__main__":
    unittest.main()
