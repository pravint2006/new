"""Bounded per-endpoint authenticated HTTP transport."""

import hashlib
import hmac
import gzip
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
import json
import ssl
import sqlite3
import time
import threading

from .config import environment
from .dashboard import public_job, snapshot

MAX_BODY = 1024 * 1024


def make_server(config, store, controller=None):
    targets = {target["id"]: target for target in config["targets"]}
    tokens = {name: environment(target["token_env"], minimum=32) for name, target in targets.items()}
    if len(set(tokens.values())) != len(tokens):
        raise ValueError("Each target requires a unique bearer credential")
    for target in targets.values():
        store.upsert_target(target)
    listen = config["listen"]
    test_http = config.get("test_http", False)
    dashboard = config.get("dashboard", {})
    demo_ui = bool(dashboard.get("demo", False))
    if demo_ui and not (test_http and listen["host"] == "127.0.0.1"):
        raise ValueError("Dashboard demo requires an isolated loopback test server")
    dashboard_token = environment(dashboard["token_env"], minimum=32) if dashboard.get("token_env") else None
    if dashboard_token is not None and dashboard_token in tokens.values():
        raise ValueError("Dashboard access requires a separate operator credential")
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

        def reply(self, status, body, content_type="application/json", conditional=False):
            raw = body if isinstance(body, bytes) else json.dumps(body, allow_nan=False, separators=(",", ":")).encode()
            etag = '"' + hashlib.sha256(raw).hexdigest() + '"' if conditional else None
            if etag and self.headers.get("If-None-Match") == etag:
                self.send_response(304)
                self.send_header("ETag", etag)
                self.send_header("Cache-Control", "private, no-cache")
                self.send_header("Connection", "close")
                self.end_headers()
                self.close_connection = True
                return
            compressed = len(raw) > 4096 and "gzip" in self.headers.get("Accept-Encoding", "")
            if compressed:
                raw = gzip.compress(raw, compresslevel=6, mtime=0)
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Vary", "Accept-Encoding")
            if compressed:
                self.send_header("Content-Encoding", "gzip")
            if etag:
                self.send_header("ETag", etag)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)
            self.close_connection = True

        def dashboard_access(self):
            if controller is None:
                self.reply(503, {"error": "Dashboard controller is unavailable."})
                return False
            if demo_ui:
                return True
            if dashboard_token is None:
                self.reply(503, {"error": "Configure dashboard.token_env with a dedicated operator credential to enable the dashboard."})
                return False
            authorization = self.headers.get_all("Authorization", [])
            if len(authorization) != 1 or not hmac.compare_digest(
                    authorization[0].encode(), ("Bearer " + dashboard_token).encode()):
                self.reply(401, {"error": "Enter your dashboard access token to connect."})
                return False
            return True

        def do_GET(self):
            assets = {"/": ("index.html", "text/html; charset=utf-8"),
                      "/app.css": ("app.css", "text/css; charset=utf-8"),
                      "/app.js": ("app.js", "application/javascript; charset=utf-8")}
            if self.path in assets:
                name, content_type = assets[self.path]
                self.reply(200, files("remediator.app").joinpath("web", name).read_bytes(), content_type)
                return
            if self.path == "/api/dashboard":
                if self.dashboard_access():
                    try:
                        self.reply(200, snapshot(config, store, controller), conditional=True)
                    except sqlite3.Error:
                        self.reply(503, {"error": "SQLite inventory is temporarily unavailable."})
                return
            if self.path.startswith("/api/findings/"):
                if not self.dashboard_access():
                    return
                try:
                    finding = store.get_observed_finding(controller.source_fingerprint, self.path[len("/api/findings/"):])
                    if finding is None:
                        self.reply(404, {"error": "Finding is no longer active."})
                    else:
                        self.reply(200, {"finding": finding})
                except ValueError:
                    self.reply(400, {"error": "Invalid finding identifier."})
                except sqlite3.Error:
                    self.reply(503, {"error": "SQLite inventory is temporarily unavailable."})
                return
            self.reply(404, {"error": "Unknown endpoint"})

        def do_POST(self):
            if self.path == "/api/remediate":
                if not self.dashboard_access():
                    return
                try:
                    body = self.read_body()
                    if set(body) != {"finding_id"}:
                        raise ValueError("Select one vulnerability to remediate.")
                    job = controller.remediate(body["finding_id"])
                    self.reply(202, {"job": public_job(job)})
                except (ValueError, TypeError, KeyError, UnicodeError):
                    self.reply(409, {"error": "Fix could not be queued. Refresh the finding and check package policy, fresh inventory, vendor fixes, and fleet status."})
                except (RuntimeError, OSError):
                    self.reply(503, {"error": "A required integration is unavailable. The fix has not been queued."})
                return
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

        def read_body(self):
            lengths = self.headers.get_all("Content-Length", [])
            if self.headers.get("Transfer-Encoding") or len(lengths) != 1:
                raise ValueError("A bounded content length is required")
            length = int(lengths[0])
            if not 0 < length <= MAX_BODY:
                raise ValueError("Request exceeds limit")
            raw = self.rfile.read(length)
            if len(raw) != length:
                raise ValueError("Incomplete request")
            body = json.loads(raw)
            if not isinstance(body, dict):
                raise ValueError("Expected a JSON object")
            return body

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
