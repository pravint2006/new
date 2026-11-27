"""Command line entry points for controller and unprivileged connector."""

import argparse
import json
import sys
import threading
import time

from .config import environment, load_config


def _controller(config, store):
    from remediator.ai.selector import Selector
    from remediator.integrations.vendor import VendorResolver
    from remediator.integrations.wazuh import WazuhClient
    from .controller import Controller
    wazuh = config["wazuh"]
    ai = config.get("ai", {})
    return Controller(
        config, store,
        WazuhClient(wazuh["url"], environment(wazuh["username_env"]), environment(wazuh["password_env"]), ca_file=wazuh.get("ca_file")),
        VendorResolver(evidence_file=config.get("evidence_file")),
        Selector(url=ai.get("url"), model=ai.get("model"), token=environment(ai["token_env"]) if ai.get("token_env") else None),
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description="Automatic vendor-backed vulnerability remediation")
    parser.add_argument("--config", required=True)
    subparsers = parser.add_subparsers(dest="command", required=True)
    for command in ("serve", "tick", "jobs"):
        subparsers.add_parser(command)
    connector_parser = subparsers.add_parser("connector")
    connector_parser.add_argument("--once", action="store_true")
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config)
        if args.command == "connector":
            if "controller_url" not in config:
                raise ValueError("Connector command requires endpoint configuration")
            from remediator.endpoint.connector import Connector
            from remediator.endpoint.helper import HelperClient
            connector = Connector(
                config["controller_url"], config["target"], environment(config["token_env"], minimum=32),
                HelperClient(config["helper_socket"]), ca_file=config.get("ca_file"), state_path=config["state_path"],
            )
            try:
                while True:
                    try:
                        outcome = connector.run_once()
                        job = outcome.get("job")
                        summary = {"job_id": job.get("id"), "state": job.get("state")} if isinstance(job, dict) else {"state": "idle"}
                        print(json.dumps(summary))
                    except (ValueError, RuntimeError, OSError):
                        if args.once:
                            raise
                        print("Connector cycle failed; durable job state retained", file=sys.stderr)
                    if args.once:
                        break
                    time.sleep(config["poll_interval"])
            finally:
                connector.close()
            return 0
        if "controller_url" in config:
            raise ValueError("Controller command requires controller configuration")
        from remediator.core.store import Store
        store = Store(config["database"])
        try:
            if args.command == "jobs":
                jobs = store.list_jobs()
                for job in jobs:
                    job.pop("lease_token", None)
                print(json.dumps(jobs, indent=2))
                return 0
            controller = _controller(config, store)
            if args.command == "tick":
                print(json.dumps(controller.tick()))
                return 0
            from .server import make_server
            server = make_server(config, store)
            stopped = threading.Event()

            def work():
                while not stopped.is_set():
                    try:
                        controller.tick()
                    except (ValueError, RuntimeError, OSError):
                        print("Controller cycle failed; verification deferred", file=sys.stderr)
                    stopped.wait(config["tick_interval"])

            controller.stop_event = stopped
            worker = threading.Thread(target=work, daemon=True)
            worker.start()
            try:
                server.serve_forever(poll_interval=0.25)
            finally:
                stopped.set()
                worker.join()
                server.server_close()
            return 0
        finally:
            store.close()
    except KeyboardInterrupt:
        return 130
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"Remediation command failed ({type(exc).__name__}); check configuration and job history", file=sys.stderr)
        return 1
