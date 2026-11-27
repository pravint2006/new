"""An isolated local workspace with simulated findings and execution."""

from contextlib import contextmanager
import os
import secrets
import tempfile
import threading
import time
from unittest.mock import patch

from remediator.ai.selector import Selector
from remediator.core.store import Store
from .controller import Controller
from .server import make_server


SAMPLES = [
    ("web-prod-01", "openssl", "CVE-2024-5535", "Critical", "OpenSSL cryptographic library vulnerability"),
    ("api-prod-02", "curl", "CVE-2023-38545", "Critical", "SOCKS5 heap buffer overflow in curl"),
    ("web-prod-01", "nginx", "CVE-2024-7347", "High", "Memory handling vulnerability in the web server"),
    ("db-prod-01", "libssl3", "CVE-2024-2511", "High", "TLS session resource handling vulnerability"),
    ("api-prod-02", "python3", "CVE-2023-24329", "High", "URL parsing security boundary weakness"),
    ("web-prod-01", "openssh-server", "CVE-2024-6387", "High", "Signal handler race condition in OpenSSH"),
    ("db-prod-01", "libc6", "CVE-2023-4911", "High", "Dynamic loader environment parsing vulnerability"),
    ("api-prod-02", "git", "CVE-2024-32002", "Medium", "Repository clone and submodule handling vulnerability"),
    ("web-prod-01", "libxml2", "CVE-2024-25062", "Medium", "XML parser memory handling vulnerability"),
    ("db-prod-01", "zlib1g", "CVE-2023-45853", "Medium", "Compression library input validation vulnerability"),
    ("api-prod-02", "wget", "CVE-2024-38428", "Low", "URL handling weakness in the download client"),
    ("db-prod-01", "tar", "CVE-2023-39804", "Low", "Archive metadata handling vulnerability"),
]


class DemoSource:
    def __init__(self):
        self.versions = {(host, package): "1.0-0ubuntu1" for host, package, *_ in SAMPLES}

    def findings(self, targets):
        now = int(time.time())
        return [{"id": f"demo-{index}", "target_id": host, "package": package,
                 "source_package": package, "cve": cve, "severity": severity,
                 "description": f"{description}. Demonstration record with simulated package versions.",
                 "installed_version": self.versions[host, package], "observed_at": now}
                for index, (host, package, cve, severity, description) in enumerate(SAMPLES)
                if self.versions[host, package] == "1.0-0ubuntu1"]

    def confirm_package(self, target, package, installed_version, since=None, previous_version=None):
        return self.versions[target["id"], package] == installed_version and previous_version != installed_version

    def inventory(self, target):
        return {"target_id": target["id"], "os": target["os"], "os_version": target["os_version"],
                "arch": target["arch"], "observed_at": int(time.time()),
                "packages": {package: {"installed_version": self.versions[target["id"], package],
                                       "candidate_version": "1.1-0ubuntu1", "source_package": package,
                                       "candidate_source_package": package, "repository_origin": "Ubuntu"}
                             for package in target["allowed_packages"]}}


class DemoResolver:
    def resolve(self, finding, target):
        return {"cve": finding["cve"], "package": finding["package"], "source_package": finding["source_package"],
                "os": target["os"], "os_version": target["os_version"], "arch": target["arch"],
                "fixed_version": "1.1-0ubuntu1", "retrieved_at": int(time.time()),
                "source_url": f"https://ubuntu.com/security/{finding['cve']}"}


@contextmanager
def demo_workspace(port=8765):
    """Provide a complete local application without accessing managed servers."""
    targets = [{"id": host, "wazuh_agent_id": f"00{index + 1}", "os": "ubuntu", "os_version": "24.04",
                "arch": "amd64", "allowed_packages": [package for name, package, *_ in SAMPLES if name == host],
                "allowed_origins": ["Ubuntu"], "health_command": ["/usr/bin/true"],
                "allow_reboot": False, "token_env": f"REMEDIATOR_DEMO_NODE_{index}"}
               for index, host in enumerate(dict.fromkeys(row[0] for row in SAMPLES))]
    config = {"listen": {"host": "127.0.0.1", "port": port}, "test_http": True,
              "automatic_remediation": False, "dashboard": {"demo": True}, "targets": targets,
              "ai": {}, "tick_interval": 1, "lease_seconds": 1200, "verification_timeout": 86400}
    with tempfile.TemporaryDirectory(prefix="remediator-dashboard-") as directory:
        store = Store(f"{directory}/demo.db")
        source = DemoSource()
        controller = Controller(config, store, source, DemoResolver(), Selector())
        for target in targets:
            store.record_inventory(source.inventory(target))
        controller.tick()
        credentials = {target["token_env"]: secrets.token_urlsafe(32) for target in targets}
        with patch.dict(os.environ, credentials):
            server = make_server(config, store, controller=controller)
        stopped = threading.Event()

        def simulate():
            while not stopped.wait(1):
                try:
                    for target in targets:
                        store.record_inventory(source.inventory(target))
                    controller.tick()
                    for job in store.list_jobs(state="leased"):
                        if int(time.time()) - job["updated_at"] >= 2:
                            plan = job["plan"]
                            source.versions[job["target_id"], plan["package"]] = plan["target_version"]
                            result = {"success": True, "healthy": True, "reboot_required": False,
                                      "installed_version": plan["target_version"], "observed_at": int(time.time()),
                                      "detail": "Simulated package update and runtime checks completed."}
                            store.report(job["id"], job["target_id"], job["lease_token"], result)
                    for target in targets:
                        store.lease(target["id"], lease_seconds=1200)
                except (ValueError, RuntimeError, OSError):
                    # Failed simulation remains visible in the actual job history.
                    continue

        worker = threading.Thread(target=simulate, daemon=True)
        worker.start()
        try:
            yield server, controller, store
        finally:
            stopped.set()
            worker.join()
            server.server_close()
            store.close()


def serve_demo(port=8765):
    with demo_workspace(port) as (server, _, _):
        print(f"Demo dashboard http://127.0.0.1:{server.server_port}", flush=True)
        print("Sample findings and simulated repairs. Managed servers are untouched.", flush=True)
        server.serve_forever(poll_interval=0.25)
