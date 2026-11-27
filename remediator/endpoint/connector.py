"""Unprivileged HTTPS connector with a durable execution/report journal."""

import fcntl
import hashlib
import json
import os
import re
import sqlite3
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from remediator.core.models import validate_inventory, validate_result, validate_target
from remediator.core.policy import validate_plan_for_target

MAX_BODY = 1024 * 1024


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise RuntimeError("controller redirects are forbidden")


class Connector:
    def __init__(self, url, target, token, executor, ca_file=None, timeout=30,
                 state_path="runtime/connector.db"):
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("controller must use HTTPS without URL credentials")
        if not isinstance(token, str) or len(token) < 16 or any(char.isspace() for char in token):
            raise ValueError("connector token must have at least 16 non-whitespace characters")
        self.url = url.rstrip("/")
        self.target = validate_target(target)
        self.token = token
        self.executor = executor
        self.timeout = timeout
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=ca_file)), _NoRedirect())
        path = Path(state_path)
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if path.is_symlink():
            raise ValueError("connector state path cannot be a symlink")
        self.lock_path = str(path) + ".lock"
        self.database = sqlite3.connect(path, timeout=15)
        os.chmod(path, 0o600)
        self.database.row_factory = sqlite3.Row
        self.database.execute("PRAGMA synchronous=FULL")
        self.database.execute("""CREATE TABLE IF NOT EXISTS deliveries (
            job_id TEXT PRIMARY KEY, target_id TEXT NOT NULL, plan_hash TEXT NOT NULL,
            lease_token TEXT NOT NULL, state TEXT NOT NULL, result TEXT,
            installed_version TEXT NOT NULL)""")
        self.database.commit()

    def close(self):
        self.database.close()

    def _post(self, path, payload):
        data = json.dumps(payload, allow_nan=False).encode()
        if len(data) > MAX_BODY:
            raise ValueError("connector request exceeds size limit")
        request = urllib.request.Request(self.url + path, data=data, method="POST",
                                         headers={"Authorization": "Bearer " + self.token,
                                                  "Content-Type": "application/json"})
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                body = response.read(MAX_BODY + 1)
                if len(body) > MAX_BODY:
                    raise RuntimeError("controller response exceeds size limit")
                result = json.loads(body)
                if not isinstance(result, dict):
                    raise RuntimeError("controller response must be an object")
                return result
        except (urllib.error.URLError, json.JSONDecodeError, UnicodeError) as exc:
            raise RuntimeError("controller request failed") from exc

    def _pending(self):
        return self.database.execute("SELECT * FROM deliveries WHERE state != 'reported' ORDER BY rowid LIMIT 1").fetchone()

    def _report(self, row):
        result = json.loads(row["result"])
        response = self._post("/v1/result", {"target_id": self.target["id"],
                                             "job_id": row["job_id"],
                                             "lease_token": row["lease_token"], "result": result})
        returned = response.get("job")
        if not isinstance(returned, dict) or returned.get("id") != row["job_id"] or returned.get("target_id") != self.target["id"]:
            raise RuntimeError("controller acknowledged a different job")
        with self.database:
            self.database.execute("UPDATE deliveries SET state='reported' WHERE job_id=?", (row["job_id"],))
        return response

    def run_once(self):
        descriptor = os.open(self.lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise RuntimeError("another connector cycle is already running") from exc
            return self._run_once()
        finally:
            os.close(descriptor)

    def _run_once(self):
        pending = self._pending()
        if pending is not None:
            if pending["state"] == "executing":
                # Crash ambiguity must never cause a blind package-install retry.
                result = {"success": False, "installed_version": pending["installed_version"],
                          "healthy": False, "reboot_required": False,
                          "observed_at": int(time.time()),
                          "detail": "interrupted execution requires local reconciliation"}
                with self.database:
                    self.database.execute("UPDATE deliveries SET state='pending_report', result=? WHERE job_id=?",
                                          (json.dumps(result), pending["job_id"]))
                pending = self._pending()
            return self._report(pending)
        inventory = validate_inventory(self.executor.inventory())
        if inventory["target_id"] != self.target["id"]:
            raise ValueError("local inventory target mismatch")
        response = self._post("/v1/poll", {"target_id": self.target["id"], "inventory": inventory})
        job = response.get("job")
        if job is None:
            return {"job": None}
        if not isinstance(job, dict) or job.get("target_id") != self.target["id"]:
            raise ValueError("controller returned the wrong target")
        plan = job.get("plan")
        validate_plan_for_target(plan, self.target)
        job_id = job.get("id")
        if (not isinstance(job_id, str)
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", job_id)
                or job.get("state") != "leased"):
            raise ValueError("invalid job identity or state")
        lease_token = job.get("lease_token")
        if not isinstance(lease_token, str) or not lease_token or len(lease_token) > 1024:
            raise ValueError("job lease token is invalid")
        if not isinstance(job.get("lease_until"), int) or job["lease_until"] <= int(time.time()):
            raise ValueError("job lease expired")
        digest = hashlib.sha256(json.dumps(plan, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        row = self.database.execute("SELECT * FROM deliveries WHERE job_id=?", (job["id"],)).fetchone()
        if row:
            if row["target_id"] != self.target["id"] or row["plan_hash"] != digest:
                raise ValueError("job ID was reused with different content")
            # Same job is replayed with a renewed token after a lost response.
            with self.database:
                self.database.execute("UPDATE deliveries SET lease_token=?, state='pending_report' WHERE job_id=?",
                                      (lease_token, job["id"]))
            return self._report(self._pending())
        with self.database:
            self.database.execute("INSERT INTO deliveries VALUES (?, ?, ?, ?, 'executing', NULL, ?)",
                                  (job["id"], self.target["id"], digest, lease_token, plan["installed_version"]))
        try:
            result = validate_result(self.executor.execute(plan))
        except Exception:
            result = {"success": False, "installed_version": plan["installed_version"],
                      "healthy": False, "reboot_required": False,
                      "observed_at": int(time.time()), "detail": "local execution failed; reconciliation required"}
        with self.database:
            self.database.execute("UPDATE deliveries SET state='pending_report', result=? WHERE job_id=?",
                                  (json.dumps(result), job["id"]))
        return self._report(self._pending())
