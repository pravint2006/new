"""Controlled simulation exercising the real controller, TLS server, and connector."""

from copy import deepcopy
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import threading
import time
from unittest.mock import patch


class SimulatedEndpoint:
    """External endpoint double. This deliberately never invokes APT."""

    def __init__(self, target):
        self.target = target
        self.version = "1.0-0ubuntu1"
        self.installations = 0

    def inventory(self):
        return {
            "target_id": self.target["id"], "os": "ubuntu", "os_version": "24.04", "arch": "amd64",
            "observed_at": int(time.time()), "packages": {"demo-package": {
                "installed_version": self.version, "candidate_version": "1.1-0ubuntu1",
                "source_package": "demo-package", "candidate_source_package": "demo-package", "repository_origin": "Ubuntu",
            }},
        }

    def execute(self, plan):
        self.installations += 1
        self.version = plan["target_version"]
        return {"success": True, "healthy": True, "reboot_required": False,
                "installed_version": self.version, "observed_at": int(time.time()),
                "detail": "SIMULATED package replacement and health check"}


class SimulatedWazuh:
    """External Wazuh double with a version transition after simulated repair."""

    def __init__(self, endpoint, finding):
        self.endpoint = endpoint
        self.finding = finding

    def findings(self, targets):
        if self.endpoint.installations:
            return []
        finding = deepcopy(self.finding)
        finding["observed_at"] = int(time.time())
        return [finding]

    def confirm_package(self, target, package_name, installed_version, since=None, previous_version=None):
        return (target["id"] == self.endpoint.target["id"] and package_name == "demo-package"
                and installed_version == self.endpoint.version and previous_version != installed_version
                and self.endpoint.installations == 1)


def run_demo():
    from remediator.ai.selector import Selector
    from remediator.core.store import Store
    from remediator.endpoint.connector import Connector
    from remediator.integrations.vendor import VendorResolver
    from .controller import Controller
    from .server import make_server

    target = {"id": "demo-server", "wazuh_agent_id": "001", "os": "ubuntu", "os_version": "24.04", "arch": "amd64",
              "allowed_packages": ["demo-package"], "allowed_origins": ["Ubuntu"], "allow_reboot": False,
              "health_command": ["/usr/bin/true"], "token_env": "REMEDIATOR_DEMO_TOKEN"}
    now = int(time.time())
    finding = {"id": "demo-finding", "target_id": target["id"], "cve": "CVE-2026-12345", "package": "demo-package",
               "source_package": "demo-package", "installed_version": "1.0-0ubuntu1", "observed_at": now}
    evidence = {"cve": finding["cve"], "package": finding["package"], "source_package": finding["source_package"],
                "os": "ubuntu", "os_version": "24.04", "arch": "amd64", "fixed_version": "1.1-0ubuntu1",
                "source_url": "https://ubuntu.com/security/CVE-2026-12345", "retrieved_at": now}
    with tempfile.TemporaryDirectory(prefix="remediator-demo-") as directory:
        path = Path(directory)
        cert, key = path / "cert.pem", path / "key.pem"
        try:
            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-keyout", str(key), "-out", str(cert), "-subj", "/CN=localhost",
                "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
            ], check=True, capture_output=True, timeout=30)
        except (OSError, subprocess.SubprocessError) as exc:
            raise RuntimeError("Demo needs openssl to generate a temporary TLS certificate") from exc
        os.chmod(key, 0o600)
        evidence_path = path / "evidence.json"
        evidence_path.write_text(json.dumps([evidence]))
        config = {"database": str(path / "controller.db"), "targets": [target], "lease_seconds": 1200,
                  "listen": {"host": "127.0.0.1", "port": 0, "cert_file": str(cert), "key_file": str(key)}}
        store = Store(config["database"])
        endpoint = SimulatedEndpoint(target)
        controller = Controller(config, store, SimulatedWazuh(endpoint, finding), VendorResolver(evidence_file=evidence_path), Selector())
        with patch.dict(os.environ, {target["token_env"]: secrets.token_urlsafe(32)}):
            server = make_server(config, store)
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            thread.start()
            stalled = socket.create_connection(("127.0.0.1", server.server_port), timeout=3)
            connector = Connector(f"https://localhost:{server.server_port}", target, os.environ[target["token_env"]], endpoint,
                                  ca_file=str(cert), state_path=str(path / "connector.db"))
            try:
                connector.run_once()  # Publish inventory before planning.
                planned = controller.tick()
                connector.run_once()  # Claim, simulate repair, and report.
                job = store.list_jobs()[0]
                if job["state"] != "verifying":
                    raise RuntimeError("Demo failed to reach post-install verification")
                # Require a genuinely newer inventory timestamp.
                deadline = time.monotonic() + 2
                while int(time.time()) <= job["result"]["observed_at"]:
                    if time.monotonic() > deadline:
                        raise RuntimeError("Clock did not advance for demo verification")
                    time.sleep(0.05)
                connector.run_once()
                verified = controller.tick()
                connector.run_once()
                final = store.list_jobs()[0]
                if final["state"] != "succeeded" or endpoint.installations != 1:
                    raise RuntimeError("Demo did not verify exactly one simulated installation")
                return {"mode": "simulation", "transport": "verified HTTPS", "state": final["state"],
                        "installations": endpoint.installations, "planned": planned["enqueued"],
                        "verified": verified["verified"], "host_packages_changed": False, "stalled_tls_client_tolerated": True}
            finally:
                stalled.close()
                connector.close()
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)
                store.close()


def main():
    print(json.dumps(run_demo(), indent=2))


if __name__ == "__main__":
    main()
