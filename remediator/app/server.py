"""Bounded per-endpoint authenticated HTTP transport."""

import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import ssl
import time
import threading

from .config import environment

MAX_BODY = 1024 * 1024


def make_server(config, store):
    targets = {target["id"]: target for target in config["targets"]}
    tokens = {name: environment(target["token_env"], minimum=32) for name, target in targets.items()}
    if len(set(tokens.values())) != len(tokens):
        raise ValueError("Each target requires a unique bearer credential")
    for target in targets.values():
        store.upsert_target(target)
    listen = config["listen"]
    test_http = config.get("test_http", False)
    if test_http and listen["host"] not in {"localhost", "127.0.0.1"}:
        raise ValueError("Test HTTP requires IPv4 loopback")
    if not test_http and not (listen.get("cert_file") and listen.get("key_file")):
        raise ValueError("TLS certificate and key are required")

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def setup(self):
            super().setup()
            self.connection.settimeout(15)

        def handle(self):
            try:
                super().handle()
            except OSError:
                # Malformed/stalled TLS clients fail only their own request.
                self.close_connection = True

        def log_message(self, *_args):
            # Authorization headers, endpoint results, and paths stay out of logs.
            return

        def reply(self, status, body):
            raw = json.dumps(body, allow_nan=False).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)
            self.close_connection = True

        def do_POST(self):
            if self.path not in {"/v1/poll", "/v1/result"}:
                self.reply(404, {"error": "Unknown endpoint"})
                return
            authorization = self.headers.get_all("Authorization", [])
            if len(authorization) != 1 or not authorization[0].startswith("Bearer "):
                self.reply(401, {"error": "Authentication required"})
                return
            supplied = authorization[0][7:]
            authenticated = None
            for target_id, expected in tokens.items():
                if hmac.compare_digest(supplied.encode(), expected.encode()):
                    authenticated = target_id
            if authenticated is None:
                self.reply(401, {"error": "Invalid credential"})
                return
            lengths = self.headers.get_all("Content-Length", [])
            if self.headers.get("Transfer-Encoding") or len(lengths) != 1:
                self.reply(400, {"error": "A bounded content length is required"})
                return
            try:
                length = int(lengths[0])
                if not 0 < length <= MAX_BODY:
                    self.reply(413, {"error": "Request exceeds limit"})
                    return
                raw = self.rfile.read(length)
                if len(raw) != length:
                    raise ValueError("Incomplete body")
                body = json.loads(raw)
                if not isinstance(body, dict):
                    raise ValueError("Expected object")
                if body.get("target_id") != authenticated:
                    self.reply(403, {"error": "Target identity mismatch"})
                    return
                now = int(time.time())
                if self.path == "/v1/poll":
                    if set(body) != {"target_id", "inventory"}:
                        raise ValueError("Unexpected poll fields")
                    inventory = body["inventory"]
                    if not isinstance(inventory, dict) or inventory.get("target_id") != authenticated:
                        raise ValueError("Inventory identity mismatch")
                    stamp = inventory.get("observed_at")
                    if type(stamp) is not int or stamp > now or now - stamp > 86400:
                        raise ValueError("Inventory is stale or future dated")
                    store.record_inventory(inventory)
                    job = store.lease(authenticated, now=now, lease_seconds=config.get("lease_seconds", 1200))
                else:
                    if set(body) != {"target_id", "job_id", "lease_token", "result"}:
                        raise ValueError("Unexpected result fields")
                    job = store.report(body["job_id"], authenticated, body["lease_token"], body["result"], now=now)
                self.reply(200, {"job": job})
            except (ValueError, KeyError, TypeError, UnicodeError):
                self.reply(400, {"error": "Invalid request or execution state"})
            except (RuntimeError, OSError):
                self.reply(503, {"error": "Operation unavailable"})

    context = None
    if not test_http:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(listen["cert_file"], listen["key_file"])

    class Server(ThreadingHTTPServer):
        daemon_threads = False
        request_queue_size = 32

        def __init__(self, *args):
            self.capacity = threading.BoundedSemaphore(32)
            super().__init__(*args)

        def get_request(self):
            connection, address = self.socket.accept()
            connection.settimeout(15)
            if context is not None:
                try:
                    # Handshake occurs on the request thread's first read, so
                    # a stalled client cannot block the accepting thread.
                    connection = context.wrap_socket(connection, server_side=True, do_handshake_on_connect=False)
                except BaseException:
                    connection.close()
                    raise
            return connection, address

        def process_request(self, request, client_address):
            if not self.capacity.acquire(blocking=False):
                self.shutdown_request(request)
                return
            try:
                super().process_request(request, client_address)
            except BaseException:
                self.capacity.release()
                raise

        def process_request_thread(self, request, client_address):
            try:
                super().process_request_thread(request, client_address)
            finally:
                self.capacity.release()

    return Server((listen["host"], listen["port"]), Handler)
