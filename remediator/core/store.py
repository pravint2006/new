"""Transactional job persistence and fail-closed dispatch for one controller."""

from contextlib import contextmanager
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import sqlite3
import threading
import time
import uuid

from remediator.core.models import (
    validate_inventory, validate_plan, validate_result, validate_target,
)
from remediator.core.policy import validate_plan_for_target


def _now(value):
    value = int(time.time()) if value is None else value
    if type(value) is not int or value < 0:
        raise ValueError("Invalid timestamp")
    return value


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


class Store:
    def __init__(self, path):
        path = str(path)
        if path != ":memory:":
            location = Path(path)
            if location.is_symlink():
                raise ValueError("Database path cannot be a symbolic link")
            location.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._connection = sqlite3.connect(
            path, timeout=30, isolation_level=None, check_same_thread=False,
        )
        self._connection.row_factory = sqlite3.Row
        if path != ":memory:":
            location.chmod(0o600)
        self._connection.execute("PRAGMA foreign_keys = ON")
        self._connection.execute("PRAGMA journal_mode = WAL")
        self._connection.execute("PRAGMA synchronous = FULL")
        self._connection.executescript("""
            CREATE TABLE IF NOT EXISTS targets (
                id TEXT PRIMARY KEY, data TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS inventories (
                target_id TEXT PRIMARY KEY REFERENCES targets(id),
                data TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS jobs (
                id TEXT PRIMARY KEY,
                target_id TEXT NOT NULL REFERENCES targets(id),
                dedupe_key TEXT NOT NULL UNIQUE,
                plan TEXT NOT NULL,
                state TEXT NOT NULL CHECK(state IN (
                    'pending', 'leased', 'verifying', 'succeeded',
                    'failed', 'reconciliation_required'
                )),
                lease_token TEXT,
                lease_until INTEGER,
                result TEXT,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY,
                job_id TEXT NOT NULL REFERENCES jobs(id),
                state TEXT NOT NULL,
                detail TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS jobs_state_target
                ON jobs(state, target_id, created_at);
            CREATE UNIQUE INDEX IF NOT EXISTS jobs_one_active_per_target
                ON jobs(target_id) WHERE state IN ('leased', 'verifying');
        """)

    @contextmanager
    def _transaction(self):
        with self._lock:
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                yield
            except BaseException:
                self._connection.rollback()
                raise
            else:
                self._connection.commit()

    def _event(self, job_id, state, detail, now):
        self._connection.execute(
            "INSERT INTO events(job_id,state,detail,created_at) VALUES(?,?,?,?)",
            (job_id, state, detail, now),
        )

    def _job(self, row):
        if row is None:
            return None
        data = dict(row)
        data.pop("dedupe_key", None)
        data["plan"] = json.loads(data["plan"])
        data["result"] = json.loads(data["result"]) if data["result"] else None
        return data

    def _get_job(self, job_id):
        return self._job(self._connection.execute(
            "SELECT * FROM jobs WHERE id=?", (job_id,),
        ).fetchone())

    def _get_target(self, target_id):
        row = self._connection.execute(
            "SELECT data FROM targets WHERE id=?", (target_id,),
        ).fetchone()
        return json.loads(row["data"]) if row else None

    def upsert_target(self, target):
        target = validate_target(target)
        with self._transaction():
            rows = self._connection.execute("SELECT id,data FROM targets").fetchall()
            for row in rows:
                existing = json.loads(row["data"])
                if (row["id"] != target["id"]
                        and existing["wazuh_agent_id"] == target["wazuh_agent_id"]):
                    raise ValueError("Wazuh agent is already mapped to another target")
            self._connection.execute(
                "INSERT INTO targets(id,data) VALUES(?,?) "
                "ON CONFLICT(id) DO UPDATE SET data=excluded.data",
                (target["id"], _json(target)),
            )

    def get_target(self, target_id):
        with self._lock:
            return self._get_target(target_id)

    def record_inventory(self, inventory):
        inventory = validate_inventory(inventory)
        with self._transaction():
            target = self._get_target(inventory["target_id"])
            if target is None:
                raise ValueError("Inventory target is not registered")
            if any(inventory[key] != target[key] for key in ("os", "os_version", "arch")):
                raise ValueError("Inventory platform does not match registered target")
            row = self._connection.execute(
                "SELECT data FROM inventories WHERE target_id=?", (target["id"],),
            ).fetchone()
            if row and json.loads(row["data"])["observed_at"] > inventory["observed_at"]:
                raise ValueError("Inventory is older than the persisted inventory")
            self._connection.execute(
                "INSERT INTO inventories(target_id,data) VALUES(?,?) "
                "ON CONFLICT(target_id) DO UPDATE SET data=excluded.data",
                (target["id"], _json(inventory)),
            )

    def get_inventory(self, target_id):
        with self._lock:
            row = self._connection.execute(
                "SELECT data FROM inventories WHERE target_id=?", (target_id,),
            ).fetchone()
            return json.loads(row["data"]) if row else None

    def enqueue(self, plan):
        plan = validate_plan(plan)
        now = _now(None)
        key_data = [plan[key] for key in (
            "target_id", "package", "installed_version", "target_version",
        )]
        dedupe_key = hashlib.sha256(_json(key_data).encode()).hexdigest()
        with self._transaction():
            target = self._get_target(plan["target_id"])
            if target is None:
                raise ValueError("Plan target is not registered")
            validate_plan_for_target(plan, target, now=now)
            existing = self._connection.execute(
                "SELECT * FROM jobs WHERE dedupe_key=?", (dedupe_key,),
            ).fetchone()
            if existing:
                return self._job(existing)
            job_id = str(uuid.uuid4())
            self._connection.execute(
                "INSERT INTO jobs(id,target_id,dedupe_key,plan,state,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?)",
                (job_id, target["id"], dedupe_key, _json(plan), "pending", now, now),
            )
            self._event(job_id, "pending", "Validated remediation enqueued", now)
            return self._get_job(job_id)

    def _expire_leases(self, now):
        rows = self._connection.execute(
            "SELECT id FROM jobs WHERE state='leased' AND lease_until<=?", (now,),
        ).fetchall()
        for row in rows:
            self._connection.execute(
                "UPDATE jobs SET state='reconciliation_required',updated_at=? WHERE id=?",
                (now, row["id"]),
            )
            self._event(
                row["id"], "reconciliation_required",
                "Lease expired; inspect endpoint outcome before dispatch resumes", now,
            )

    def lease(self, target_id, now=None, lease_seconds=300):
        now = _now(now)
        if type(lease_seconds) is not int or not 1 <= lease_seconds <= 3600:
            raise ValueError("Lease duration must be between 1 and 3600 seconds")
        with self._transaction():
            target = self._get_target(target_id)
            if target is None:
                raise ValueError("Lease target is not registered")
            self._expire_leases(now)
            halted = self._connection.execute(
                "SELECT 1 FROM jobs WHERE state IN ('failed','reconciliation_required') LIMIT 1",
            ).fetchone()
            active = self._connection.execute(
                "SELECT 1 FROM jobs WHERE state IN ('leased','verifying') LIMIT 1",
            ).fetchone()
            if halted or active:
                return None
            row = self._connection.execute(
                "SELECT * FROM jobs WHERE target_id=? AND state='pending' "
                "ORDER BY created_at,id LIMIT 1", (target_id,),
            ).fetchone()
            if row is None:
                return None
            job = self._job(row)
            try:
                validate_plan_for_target(job["plan"], target, now=now)
            except (ValueError, RuntimeError):
                self._connection.execute(
                    "UPDATE jobs SET state='failed',updated_at=? WHERE id=?", (now, job["id"]),
                )
                self._event(job["id"], "failed", "Plan no longer passes target policy", now)
                return None
            token = secrets.token_urlsafe(32)
            self._connection.execute(
                "UPDATE jobs SET state='leased',lease_token=?,lease_until=?,updated_at=? WHERE id=?",
                (token, now + lease_seconds, now, job["id"]),
            )
            self._event(job["id"], "leased", "Authenticated endpoint claimed job", now)
            return self._get_job(job["id"])

    def report(self, job_id, target_id, lease_token, result, now=None):
        result = validate_result(result)
        now = _now(now)
        if not isinstance(lease_token, str) or not lease_token:
            raise ValueError("Invalid lease identity")
        with self._transaction():
            job = self._get_job(job_id)
            if job is None or job["target_id"] != target_id:
                raise ValueError("Job does not belong to this target")
            if not hmac.compare_digest(job["lease_token"] or "", lease_token):
                raise ValueError("Invalid lease identity")
            if job["state"] in ("verifying", "succeeded", "failed"):
                if job["result"] == result:
                    return job
                raise ValueError("A different result is already recorded")
            if job["state"] != "leased":
                raise ValueError("Job has no active lease")
            if job["lease_until"] <= now:
                self._expire_leases(now)
                # Commit the reconciliation state even though this report is
                # rejected. Raising inside the transaction would roll it back.
                expired = True
            else:
                expired = False
                if result["observed_at"] > now or result["observed_at"] < job["updated_at"]:
                    raise ValueError("Result timestamp does not match this execution")
                verified_install = (
                    result["success"] and result["healthy"]
                    and not result["reboot_required"]
                    and result["installed_version"] == job["plan"]["target_version"]
                )
                state = "verifying" if verified_install else "failed"
                self._connection.execute(
                    "UPDATE jobs SET state=?,result=?,updated_at=? WHERE id=?",
                    (state, _json(result), now, job_id),
                )
                self._event(job_id, state, result["detail"], now)
                outcome = self._get_job(job_id)
        if expired:
            raise ValueError("Lease expired; reconciliation is required")
        return outcome

    def finish_verification(self, job_id, resolved, detail, now=None):
        now = _now(now)
        if type(resolved) is not bool or not isinstance(detail, str) or len(detail) > 8192:
            raise ValueError("Invalid verification outcome")
        with self._transaction():
            job = self._get_job(job_id)
            if job is None or job["state"] != "verifying":
                raise ValueError("Only a verifying job can finish verification")
            if now < job["updated_at"]:
                raise ValueError("Verification predates installation")
            state = "succeeded" if resolved else "failed"
            self._connection.execute(
                "UPDATE jobs SET state=?,updated_at=? WHERE id=?", (state, now, job_id),
            )
            self._event(job_id, state, detail, now)
            return self._get_job(job_id)

    def get_job(self, job_id):
        with self._lock:
            return self._get_job(job_id)

    def list_jobs(self, state=None):
        with self._lock:
            if state is None:
                rows = self._connection.execute("SELECT * FROM jobs ORDER BY created_at,id").fetchall()
            else:
                rows = self._connection.execute(
                    "SELECT * FROM jobs WHERE state=? ORDER BY created_at,id", (state,),
                ).fetchall()
            return [self._job(row) for row in rows]

    def list_events(self, limit=100):
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("Invalid event limit")
        with self._lock:
            rows = self._connection.execute(
                "SELECT events.id,events.job_id,jobs.target_id,events.state,"
                "events.detail,events.created_at FROM events JOIN jobs ON jobs.id=events.job_id "
                "ORDER BY events.id DESC LIMIT ?", (limit,),
            ).fetchall()
            return [dict(row) for row in rows]

    def close(self):
        with self._lock:
            self._connection.close()
