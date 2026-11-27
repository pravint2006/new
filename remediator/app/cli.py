"""One application command for the controller, connector, helper, and demo."""

import argparse
import json
import sys
import threading
import time

from .config import environment, load_config, load_credentials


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
        Selector(
            url=ai.get("url"), model=ai.get("model"), provider=ai.get("provider", "ollama"),
            token=environment(ai["token_env"]) if ai.get("token_env") else None,
        ),
    )


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="remediator", description="Automatic vendor-backed vulnerability remediation",
    )
    parser.add_argument("--config", help="Path to the role's JSON configuration")
    subparsers = parser.add_subparsers(dest="command", required=True)
    descriptions = {
        "serve": "Run the controller and HTTPS service",
        "tick": "Run one planning and verification cycle",
        "jobs": "Inspect persisted remediation jobs",
    }
    role_parsers = [
        subparsers.add_parser(command, help=description)
        for command, description in descriptions.items()
    ]
    connector_parser = subparsers.add_parser("connector", help="Run a server's outbound connector")
    connector_parser.add_argument("--once", action="store_true")
    helper_parser = subparsers.add_parser("helper", help="Run the restricted local patch service")
    helper_parser.add_argument("--socket", required=True)
    helper_parser.add_argument("--uid", required=True, type=int)
    helper_parser.add_argument("--gid", required=True, type=int)
    subparsers.add_parser("demo", help="Run a complete simulated repair over local HTTPS")
    ui_parser = subparsers.add_parser("ui-demo", help="Explore the interactive dashboard with simulated fixes")
    ui_parser.add_argument("--port", type=int, default=8765)
    for role_parser in [*role_parsers, connector_parser, helper_parser]:
        role_parser.add_argument("--config", default=argparse.SUPPRESS, help="Path to the role's JSON configuration")
    args = parser.parse_args(argv)
    if args.command not in {"demo", "ui-demo"} and not args.config:
        parser.error(f"{args.command} requires --config FILE")
    if args.command in {"demo", "ui-demo"} and args.config:
        parser.error("demo uses its own temporary configuration")
    try:
        if args.command == "ui-demo":
            from .dashboard_demo import serve_demo
            if not 0 <= args.port <= 65535:
                raise ValueError("Invalid preview port")
            serve_demo(args.port)
            return 0
        if args.command == "demo":
            from .demo import run_demo
            print(json.dumps(run_demo(), indent=2))
            return 0
        if args.command == "helper":
            from remediator.endpoint.helper import run_helper
            run_helper(args.config, args.socket, args.uid, args.gid)
            return 0
        config = load_config(args.config)
        if args.command != "jobs":
            load_credentials(config)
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
            server = make_server(config, store, controller=controller)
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
