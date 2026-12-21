"""Distributed fuzzing coordinator and worker for AIFuzz.

This module implements a self-contained, stdlib-only distributed fuzzing
fabric:

* :class:`Coordinator` - a ``ThreadingHTTPServer`` + SQLite job/worker
  scheduler with a content-addressed blob store (:mod:`aifuzz.corpus_store`).
  It is started with :meth:`Coordinator.start` (or used as a context manager)
  and exposes versioned JSON endpoints under ``/api/v1``.
* :class:`Worker` - registers with a coordinator, heartbeats, leases jobs,
  runs them with an injected ``job_runner(job, workdir) -> dict`` (the default
  runner invokes ``python -m aifuzz.campaign``), uploads resulting corpus and
  crash artifact files, and reports completion/failure.

Job queue states are ``queued -> leased -> done/failed``. Leases expire after
``lease_sec`` (heartbeats carrying ``current_job`` renew the lease). Expired or
worker-reported failed attempts are requeued up to ``max_retries`` times
(``max_retries=0`` means one attempt, no retries) before becoming terminal
``failed``. All state is persisted in SQLite so the coordinator can be
restarted on the same workdir without losing jobs, workers or blobs.

Authentication uses the ``X-AIFuzz-Token`` request header compared with
``hmac.compare_digest``. If ``token=None`` is passed to :class:`Coordinator`, a
random token is generated and exposed as ``coordinator.token``; every
``/api/...`` route requires the token, while ``GET /health`` is public.

HTTP API (all routes require ``X-AIFuzz-Token`` except ``GET /health``):

* ``GET /health`` - public liveness probe.
* ``GET /api/v1/health``, ``GET /api/v1/status`` - status snapshot with
  workers, jobs by state, corpus/artifact/PoC counts and bytes, per-target
  crash/artifact counts, and recent jobs.
* ``GET /api/v1/metrics[?format=prometheus]`` - JSON counters or Prometheus
  text exposition (``Accept: text/plain`` also selects Prometheus).
* ``POST /api/v1/workers/register`` - register/upsert a worker.
* ``POST /api/v1/workers/<worker_id>/heartbeat`` - update ``last_seen`` and
  ``status``; a heartbeat carrying the active ``current_job`` renews its lease.
* ``GET /api/v1/workers`` - list registered workers.
* ``POST /api/v1/jobs`` - enqueue a job
  (``target``, optional ``engines``, ``duration_sec``, optional ``params``).
* ``GET /api/v1/jobs[?state=&target=&limit=]``, ``GET /api/v1/jobs/<job_id>``
  - inspect jobs.
* ``POST /api/v1/jobs/lease`` - lease the next job for ``worker_id`` (``204``
  with an empty body when no job is queued).
* ``POST /api/v1/jobs/<job_id>/complete`` - idempotently complete a job with
  ``stats`` and ``corpus_digests`` / ``artifact_digests`` / ``poc_digests``.
* ``POST /api/v1/jobs/<job_id>/fail`` - idempotently report failure; the job
  is requeued while attempts remain, otherwise it becomes terminal ``failed``.
* ``POST /api/v1/blobs?target=&kind=&source=`` - upload raw bytes
  (``Content-Type: application/octet-stream``); returns ``201`` for a new
  metadata link, ``200`` for a deduplicated link, and ``413`` when the body
  exceeds ``max_body_bytes``.
* ``GET /api/v1/blobs[?target=&kind=]`` - list blob metadata.
* ``GET /api/v1/blobs/<sha256>`` - download raw blob bytes.
* ``GET /api/v1/targets`` - list known targets.
* ``GET /api/v1/targets/<target>/corpus[?kind=&limit=]`` - list corpus (or
  artifact/PoC) metadata for a target.
* ``GET /api/v1/targets/<target>/corpus/export[?kind=&format=zip|json&limit=]``
  - export matching blobs as a deterministic ZIP (default) or JSON manifest.
"""
from __future__ import annotations

import hashlib
import hmac
import io
import json
import logging
import math
import os
import re
import secrets
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import zipfile
from contextlib import contextmanager
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib import error as urlerror
from urllib import parse as urlparse
from urllib import request as urlrequest

from .corpus_store import (
    MAX_SOURCE_LEN,
    BlobNotFoundError,
    BlobTooLargeError,
    CorpusStore,
    CorpusStoreError,
    InvalidDigestError,
    InvalidKindError,
    InvalidTargetError,
    validate_digest,
    validate_kind,
    validate_source,
    validate_target,
)

LOGGER = logging.getLogger("aifuzz.distributed")
ROOT = Path(__file__).resolve().parents[1]

API_PREFIX = "/api/v1"
IDENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
ENGINE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")
MAX_ENGINES = 16
MAX_DURATION_SEC = 30.0 * 24.0 * 3600.0
MAX_PARAMS_BYTES = 64 * 1024
MAX_INFO_BYTES = 16 * 1024
MAX_RECENT_JOBS = 20
DEFAULT_LIST_JOBS_LIMIT = 50
MAX_LIST_JOBS_LIMIT = 1000
MAX_DIGEST_LIST = 10000
MAX_ERROR_LEN = 4000
MAX_STATS_BYTES = 256 * 1024
WORKER_STATUSES = ("idle", "busy", "stopping", "error")
JOB_STATES = ("queued", "leased", "done", "failed")
COUNTER_NAMES = (
    "jobs_enqueued_total",
    "jobs_leased_total",
    "jobs_completed_total",
    "jobs_failed_total",
    "jobs_retried_total",
    "leases_expired_total",
    "worker_registrations_total",
    "worker_heartbeats_total",
    "blob_uploads_total",
    "blob_dedup_total",
    "blob_bytes_received_total",
    "blob_bytes_stored_total",
)


class CoordinatorAPIError(Exception):
    """HTTP-mapped error raised by coordinator request handlers."""

    def __init__(self, status, message, headers=None):
        super().__init__(message)
        self.status = int(status)
        self.message = str(message)
        self.headers = dict(headers or {})


class CoordinatorClientError(Exception):
    """Error raised by :class:`Worker` when talking to a coordinator."""

    def __init__(self, status, message, body=None):
        self.status = int(status or 0)
        self.message = str(message)
        self.body = body
        text = "HTTP %d: %s" % (self.status, self.message) if self.status else self.message
        super().__init__(text)


def _now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def _epoch_to_iso(epoch):
    return datetime.fromtimestamp(float(epoch), timezone.utc).isoformat(timespec="microseconds")


def _iso_to_epoch(text):
    try:
        return datetime.fromisoformat(str(text)).timestamp()
    except (TypeError, ValueError, OverflowError):
        return 0.0


def _format_number(value):
    text = ("%.6f" % float(value)).rstrip("0").rstrip(".")
    return text or "0"


def _is_safe_identifier(value):
    return (isinstance(value, str) and IDENT_RE.fullmatch(value) is not None
            and ".." not in value)


def _require_identifier(value, what):
    if not _is_safe_identifier(value):
        raise CoordinatorAPIError(400, "invalid %s" % what)
    return value


def _require_dict(payload):
    if not isinstance(payload, dict):
        raise CoordinatorAPIError(400, "JSON object expected")
    return payload


def _connect_sqlite(path):
    db = sqlite3.connect(str(path), check_same_thread=False, timeout=30.0,
                         isolation_level=None)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=FULL")
    db.execute("PRAGMA busy_timeout=30000")
    return db


def _kind_stats(kinds, kind):
    entry = kinds.get(kind, {"count": 0, "bytes": 0})
    return {"count": int(entry.get("count", 0)),
            "bytes": int(entry.get("bytes", 0))}


class _CoordinatorHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class Coordinator:
    """HTTP coordinator with SQLite-backed job queue and blob store."""

    def __init__(self, workdir, token=None, host="127.0.0.1", port=0,
                 max_body_bytes=8 * 1024 * 1024, lease_sec=300, max_retries=3):
        if token is None:
            token = secrets.token_urlsafe(32)
        if not isinstance(token, str) or not token:
            raise ValueError("token must be a non-empty string or None")
        if not isinstance(host, str) or not host.strip():
            raise ValueError("host must be a non-empty string")
        if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
            raise ValueError("port must be an integer in [0, 65535]")
        if (isinstance(max_body_bytes, bool) or not isinstance(max_body_bytes, int)
                or max_body_bytes < 1):
            raise ValueError("max_body_bytes must be a positive integer")
        if (isinstance(lease_sec, bool) or not isinstance(lease_sec, (int, float))
                or not math.isfinite(float(lease_sec)) or float(lease_sec) <= 0):
            raise ValueError("lease_sec must be a positive finite number")
        if (isinstance(max_retries, bool) or not isinstance(max_retries, int)
                or max_retries < 0):
            raise ValueError("max_retries must be a non-negative integer")
        if not workdir or not isinstance(workdir, (str, os.PathLike)):
            raise ValueError("workdir must be a filesystem path")

        self.workdir = Path(workdir)
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.token = token
        self.host = host
        self.port = int(port)
        self.max_body_bytes = int(max_body_bytes)
        self.lease_sec = float(lease_sec)
        self.max_retries = int(max_retries)

        self._lock = threading.RLock()
        self._lifecycle_lock = threading.Lock()
        self._closed = False
        self._started = False
        self._stopped = False
        self._thread = None
        self._httpd = None
        self._db = None

        self.store = CorpusStore(self.workdir / "store",
                                 max_blob_bytes=self.max_body_bytes)
        try:
            self._db_path = self.workdir / "coordinator.sqlite3"
            self._db = _connect_sqlite(self._db_path)
            self._init_schema()
            with self._lock:
                with self._tx():
                    self._reclaim_expired_locked(time.time())
            self._httpd = _CoordinatorHTTPServer((host, port), _CoordinatorHandler)
            self._httpd.coordinator = self
            self.port = int(self._httpd.server_address[1])
            connect_host = host
            if connect_host in ("0.0.0.0", "::", ""):
                connect_host = "127.0.0.1"
            if ":" in connect_host and not connect_host.startswith("["):
                connect_host = "[%s]" % connect_host
            self.url = "http://%s:%d" % (connect_host, self.port)
        except BaseException:
            if self._httpd is not None:
                try:
                    self._httpd.server_close()
                except Exception:
                    pass
            if self._db is not None:
                try:
                    self._db.close()
                except sqlite3.Error:
                    pass
            self.store.close()
            raise

    # ------------------------------------------------------------------
    # Database setup and transactions
    # ------------------------------------------------------------------
    def _init_schema(self):
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS workers ("
            "worker_id TEXT PRIMARY KEY, "
            "status TEXT NOT NULL, "
            "hostname TEXT NOT NULL DEFAULT '', "
            "pid INTEGER, "
            "info_json TEXT NOT NULL DEFAULT '{}', "
            "registered_at TEXT NOT NULL, "
            "last_seen TEXT NOT NULL, "
            "current_job TEXT)"
        )
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS jobs ("
            "seq INTEGER PRIMARY KEY AUTOINCREMENT, "
            "job_id TEXT NOT NULL UNIQUE, "
            "target TEXT NOT NULL, "
            "engines_json TEXT NOT NULL, "
            "duration_sec REAL NOT NULL, "
            "params_json TEXT NOT NULL, "
            "state TEXT NOT NULL, "
            "attempts INTEGER NOT NULL DEFAULT 0, "
            "worker_id TEXT, "
            "lease_expires_at REAL, "
            "created_at TEXT NOT NULL, "
            "updated_at TEXT NOT NULL, "
            "started_at TEXT, "
            "finished_at TEXT, "
            "error TEXT, "
            "result_json TEXT)"
        )
        self._db.execute(
            "CREATE INDEX IF NOT EXISTS idx_jobs_state_seq ON jobs(state, seq)"
        )
        self._db.execute(
            "CREATE INDEX IF NOT EXISTS idx_jobs_worker ON jobs(worker_id, state)"
        )
        self._db.execute(
            "CREATE INDEX IF NOT EXISTS idx_jobs_target ON jobs(target, state)"
        )
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS counters ("
            "name TEXT PRIMARY KEY, "
            "value INTEGER NOT NULL)"
        )
        for name in COUNTER_NAMES:
            self._db.execute(
                "INSERT OR IGNORE INTO counters(name, value) VALUES (?, 0)",
                (name,),
            )

    @contextmanager
    def _tx(self):
        self._db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            try:
                self._db.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        else:
            self._db.execute("COMMIT")

    def _check_open_locked(self):
        if self._closed:
            raise CoordinatorAPIError(503, "coordinator is shutting down")

    def _incr_locked(self, name, delta=1):
        row = self._db.execute(
            "SELECT value FROM counters WHERE name = ?", (name,)
        ).fetchone()
        if row is None:
            self._db.execute(
                "INSERT INTO counters(name, value) VALUES (?, ?)",
                (name, int(delta)),
            )
        else:
            self._db.execute(
                "UPDATE counters SET value = ? WHERE name = ?",
                (int(row["value"]) + int(delta), name),
            )

    def _get_counters_locked(self):
        rows = self._db.execute(
            "SELECT name, value FROM counters ORDER BY name ASC"
        ).fetchall()
        return {row["name"]: int(row["value"]) for row in rows}

    def _reclaim_expired_locked(self, now_epoch):
        now_iso = _epoch_to_iso(now_epoch)
        rows = self._db.execute(
            "SELECT job_id, attempts, worker_id FROM jobs "
            "WHERE state = 'leased' AND lease_expires_at IS NOT NULL "
            "AND lease_expires_at <= ?",
            (now_epoch,),
        ).fetchall()
        for row in rows:
            job_id = row["job_id"]
            attempts = int(row["attempts"])
            old_worker = row["worker_id"]
            if old_worker:
                self._db.execute(
                    "UPDATE workers SET current_job = NULL, "
                    "status = CASE WHEN status = 'stopping' THEN status ELSE 'idle' END "
                    "WHERE worker_id = ? AND current_job = ?",
                    (old_worker, job_id),
                )
            self._incr_locked("leases_expired_total")
            if attempts <= self.max_retries:
                self._db.execute(
                    "UPDATE jobs SET state = 'queued', worker_id = NULL, "
                    "lease_expires_at = NULL, updated_at = ?, error = ? "
                    "WHERE job_id = ? AND state = 'leased'",
                    (now_iso, "lease expired", job_id),
                )
                self._incr_locked("jobs_retried_total")
            else:
                self._db.execute(
                    "UPDATE jobs SET state = 'failed', lease_expires_at = NULL, "
                    "updated_at = ?, finished_at = ?, error = ? "
                    "WHERE job_id = ? AND state = 'leased'",
                    (now_iso, now_iso, "lease expired after max retries", job_id),
                )
                self._incr_locked("jobs_failed_total")

    # ------------------------------------------------------------------
    # Serialisation helpers
    # ------------------------------------------------------------------
    def _job_to_dict(self, row, include_result=True):
        result = None
        if include_result and row["result_json"]:
            try:
                result = json.loads(row["result_json"])
            except ValueError:
                result = None
        lease_epoch = row["lease_expires_at"]
        return {
            "job_id": row["job_id"],
            "target": row["target"],
            "engines": json.loads(row["engines_json"] or "[]"),
            "duration_sec": float(row["duration_sec"]),
            "params": json.loads(row["params_json"] or "{}"),
            "state": row["state"],
            "attempts": int(row["attempts"]),
            "max_retries": self.max_retries,
            "worker_id": row["worker_id"],
            "lease_expires_at": (_epoch_to_iso(lease_epoch)
                                 if lease_epoch is not None else None),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "started_at": row["started_at"],
            "finished_at": row["finished_at"],
            "error": row["error"],
            "result": result,
        }

    def _lease_payload(self, row):
        data = self._job_to_dict(row)
        data["attempt"] = int(row["attempts"])
        data["lease_sec"] = self.lease_sec
        return data

    def _require_job_locked(self, job_id):
        row = self._db.execute(
            "SELECT * FROM jobs WHERE job_id = ?", (job_id,)
        ).fetchone()
        if row is None:
            raise CoordinatorAPIError(404, "unknown job")
        return row

    # ------------------------------------------------------------------
    # Authentication and lifecycle
    # ------------------------------------------------------------------
    def authenticate(self, provided):
        """Validate ``X-AIFuzz-Token`` using a constant-time comparison."""
        if not isinstance(provided, str):
            raise CoordinatorAPIError(401, "unauthorized",
                                      headers={"WWW-Authenticate": "AIFuzz-Token"})
        if not hmac.compare_digest(provided.encode("utf-8"),
                                   self.token.encode("utf-8")):
            raise CoordinatorAPIError(401, "unauthorized",
                                      headers={"WWW-Authenticate": "AIFuzz-Token"})

    def start(self):
        """Start serving in a background daemon thread (idempotent)."""
        with self._lifecycle_lock:
            if self._stopped or self._closed:
                raise CoordinatorAPIError(503, "coordinator is stopped")
            if self._started:
                return self
            self._started = True
            self._thread = threading.Thread(
                target=self._serve_loop, name="aifuzz-coordinator", daemon=True)
            self._thread.start()
        return self

    def _serve_loop(self):
        try:
            self._httpd.serve_forever(poll_interval=0.05)
        except Exception:  # pragma: no cover - defensive server loop guard
            LOGGER.exception("coordinator server loop failed")

    def serve_forever(self):
        """Start the server thread and block until :meth:`stop` is called."""
        self.start()
        thread = self._thread
        if thread is not None:
            thread.join()

    def stop(self):
        """Gracefully stop the HTTP server and close SQLite/store handles."""
        with self._lifecycle_lock:
            if self._stopped:
                return
            self._stopped = True
            started = self._started
            thread = self._thread
        if started and self._httpd is not None:
            try:
                self._httpd.shutdown()
            except Exception:
                pass
        if self._httpd is not None:
            try:
                self._httpd.server_close()
            except Exception:
                pass
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=5.0)
        with self._lock:
            if self._closed:
                return
            self._closed = True
            if self._db is not None:
                try:
                    self._db.close()
                except sqlite3.Error:
                    pass
            self.store.close()

    @property
    def is_running(self):
        return self._started and not self._stopped

    def __enter__(self):
        return self.start()

    def __exit__(self, exc_type, exc, tb):
        self.stop()
        return False

    # ------------------------------------------------------------------
    # Worker registration and heartbeats
    # ------------------------------------------------------------------
    def register_worker(self, payload):
        _require_dict(payload)
        worker_id = payload.get("worker_id")
        if worker_id is None:
            worker_id = "worker-" + uuid.uuid4().hex[:12]
        _require_identifier(worker_id, "worker_id")
        hostname = payload.get("hostname", "")
        if hostname is None:
            hostname = ""
        if not isinstance(hostname, str):
            raise CoordinatorAPIError(400, "hostname must be a string")
        hostname = hostname[:255]
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in hostname):
            raise CoordinatorAPIError(400, "hostname contains control characters")
        pid = payload.get("pid")
        if pid is not None and (isinstance(pid, bool) or not isinstance(pid, int)
                                or pid < 0):
            raise CoordinatorAPIError(400, "pid must be a non-negative integer")
        info = payload.get("info", {})
        if info is None:
            info = {}
        if not isinstance(info, dict):
            raise CoordinatorAPIError(400, "info must be an object")
        try:
            info_json = json.dumps(info, sort_keys=True, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise CoordinatorAPIError(400, "info must be JSON-serializable") from exc
        if len(info_json.encode("utf-8")) > MAX_INFO_BYTES:
            raise CoordinatorAPIError(400, "info is too large")
        status = payload.get("status", "idle")
        if status is None:
            status = "idle"
        if status not in WORKER_STATUSES:
            raise CoordinatorAPIError(400, "invalid worker status")
        now = _now_iso()
        with self._lock:
            self._check_open_locked()
            with self._tx():
                existing = self._db.execute(
                    "SELECT registered_at FROM workers WHERE worker_id = ?",
                    (worker_id,),
                ).fetchone()
                if existing is None:
                    self._db.execute(
                        "INSERT INTO workers(worker_id, status, hostname, pid, "
                        "info_json, registered_at, last_seen, current_job) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, NULL)",
                        (worker_id, status, hostname, pid, info_json, now, now),
                    )
                else:
                    self._db.execute(
                        "UPDATE workers SET status = ?, hostname = ?, pid = ?, "
                        "info_json = ?, last_seen = ?, current_job = NULL "
                        "WHERE worker_id = ?",
                        (status, hostname, pid, info_json, now, worker_id),
                    )
                self._incr_locked("worker_registrations_total")
            return {
                "worker_id": worker_id,
                "status": status,
                "new": existing is None,
                "registered_at": (existing["registered_at"]
                                  if existing is not None else now),
                "last_seen": now,
                "lease_sec": self.lease_sec,
                "max_body_bytes": self.max_body_bytes,
                "max_retries": self.max_retries,
            }

    def heartbeat_worker(self, worker_id, payload):
        _require_identifier(worker_id, "worker_id")
        _require_dict(payload)
        status_present = "status" in payload
        status = payload.get("status")
        if status_present and status not in WORKER_STATUSES:
            raise CoordinatorAPIError(400, "invalid worker status")
        current_present = "current_job" in payload
        current_job = payload.get("current_job")
        if current_job is not None:
            _require_identifier(current_job, "job_id")
        now_epoch = time.time()
        now = _epoch_to_iso(now_epoch)
        with self._lock:
            self._check_open_locked()
            with self._tx():
                self._reclaim_expired_locked(now_epoch)
                row = self._db.execute(
                    "SELECT * FROM workers WHERE worker_id = ?", (worker_id,)
                ).fetchone()
                if row is None:
                    raise CoordinatorAPIError(404, "unknown worker")
                new_status = status if status_present else row["status"]
                new_current = current_job if current_present else row["current_job"]
                lease_extended = False
                if new_current is not None:
                    cur = self._db.execute(
                        "UPDATE jobs SET lease_expires_at = ?, updated_at = ? "
                        "WHERE job_id = ? AND worker_id = ? AND state = 'leased' "
                        "AND lease_expires_at IS NOT NULL AND lease_expires_at > ?",
                        (now_epoch + self.lease_sec, now, new_current, worker_id,
                         now_epoch),
                    )
                    if cur.rowcount == 1:
                        lease_extended = True
                    else:
                        new_current = None
                        if new_status == "busy":
                            new_status = "idle"
                elif current_present and new_status == "busy":
                    new_status = "idle"
                self._db.execute(
                    "UPDATE workers SET status = ?, current_job = ?, last_seen = ? "
                    "WHERE worker_id = ?",
                    (new_status, new_current, now, worker_id),
                )
                self._incr_locked("worker_heartbeats_total")
            return {
                "worker_id": worker_id,
                "status": new_status,
                "current_job": new_current,
                "last_seen": now,
                "lease_extended": lease_extended,
                "lease_sec": self.lease_sec,
            }

    def _workers_locked(self, now_epoch):
        rows = self._db.execute(
            "SELECT * FROM workers ORDER BY worker_id ASC"
        ).fetchall()
        online_window = max(30.0, self.lease_sec * 2.0)
        workers = []
        online = 0
        by_status = {}
        for row in rows:
            last_epoch = _iso_to_epoch(row["last_seen"])
            is_online = last_epoch > 0 and (now_epoch - last_epoch) <= online_window
            if is_online:
                online += 1
            by_status[row["status"]] = by_status.get(row["status"], 0) + 1
            try:
                info = json.loads(row["info_json"]) if row["info_json"] else {}
            except ValueError:
                info = {}
            workers.append({
                "worker_id": row["worker_id"],
                "status": row["status"],
                "online": is_online,
                "hostname": row["hostname"],
                "pid": row["pid"],
                "current_job": row["current_job"],
                "registered_at": row["registered_at"],
                "last_seen": row["last_seen"],
                "info": info,
            })
        return workers, online, by_status

    def list_workers(self):
        now_epoch = time.time()
        with self._lock:
            self._check_open_locked()
            with self._tx():
                self._reclaim_expired_locked(now_epoch)
                workers, online, by_status = self._workers_locked(now_epoch)
            return {
                "workers": workers,
                "count": len(workers),
                "online": online,
                "by_status": by_status,
            }

    # ------------------------------------------------------------------
    # Job queue
    # ------------------------------------------------------------------
    def _normalize_engines(self, raw):
        if raw is None:
            return []
        if isinstance(raw, str):
            items = [part.strip() for part in raw.split(",") if part.strip()]
        elif isinstance(raw, list):
            items = []
            for item in raw:
                if not isinstance(item, str) or not item.strip():
                    raise CoordinatorAPIError(400, "engines must be non-empty strings")
                items.append(item.strip())
        else:
            raise CoordinatorAPIError(400, "engines must be a list or comma-separated string")
        if len(items) > MAX_ENGINES:
            raise CoordinatorAPIError(400, "too many engines")
        out = []
        for engine in items:
            if not ENGINE_RE.fullmatch(engine) or ".." in engine:
                raise CoordinatorAPIError(400, "invalid engine name")
            if engine not in out:
                out.append(engine)
        return out

    def enqueue_job(self, payload):
        _require_dict(payload)
        try:
            target = validate_target(payload.get("target"))
        except InvalidTargetError as exc:
            raise CoordinatorAPIError(400, "invalid target") from exc
        engines = self._normalize_engines(payload.get("engines", []))
        duration_raw = payload.get("duration_sec")
        if (isinstance(duration_raw, bool)
                or not isinstance(duration_raw, (int, float))):
            raise CoordinatorAPIError(400, "duration_sec must be a number")
        duration_sec = float(duration_raw)
        if (not math.isfinite(duration_sec) or duration_sec <= 0
                or duration_sec > MAX_DURATION_SEC):
            raise CoordinatorAPIError(400, "duration_sec must be positive and finite")
        params = payload.get("params", {})
        if params is None:
            params = {}
        if not isinstance(params, dict):
            raise CoordinatorAPIError(400, "params must be an object")
        try:
            params_json = json.dumps(params, sort_keys=True, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise CoordinatorAPIError(400, "params must be JSON-serializable") from exc
        if len(params_json.encode("utf-8")) > MAX_PARAMS_BYTES:
            raise CoordinatorAPIError(400, "params is too large")
        engines_json = json.dumps(engines)
        job_id = "job-" + uuid.uuid4().hex
        with self._lock:
            self._check_open_locked()
            with self._tx():
                now = _now_iso()
                self._db.execute(
                    "INSERT INTO jobs(job_id, target, engines_json, duration_sec, "
                    "params_json, state, attempts, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, 'queued', 0, ?, ?)",
                    (job_id, target, engines_json, duration_sec, params_json, now, now),
                )
                self._incr_locked("jobs_enqueued_total")
                row = self._require_job_locked(job_id)
                return self._job_to_dict(row)

    def get_job(self, job_id):
        _require_identifier(job_id, "job_id")
        now_epoch = time.time()
        with self._lock:
            self._check_open_locked()
            with self._tx():
                self._reclaim_expired_locked(now_epoch)
                row = self._require_job_locked(job_id)
                return self._job_to_dict(row)

    def list_jobs(self, state=None, target=None, limit=DEFAULT_LIST_JOBS_LIMIT):
        if state is not None and state not in JOB_STATES:
            raise CoordinatorAPIError(400, "invalid job state")
        if target is not None:
            try:
                validate_target(target)
            except InvalidTargetError as exc:
                raise CoordinatorAPIError(400, "invalid target") from exc
        if (isinstance(limit, bool) or not isinstance(limit, int)
                or limit < 1 or limit > MAX_LIST_JOBS_LIMIT):
            raise CoordinatorAPIError(400, "limit must be between 1 and %d"
                                      % MAX_LIST_JOBS_LIMIT)
        now_epoch = time.time()
        with self._lock:
            self._check_open_locked()
            with self._tx():
                self._reclaim_expired_locked(now_epoch)
                clauses = []
                params = []
                if state is not None:
                    clauses.append("state = ?")
                    params.append(state)
                if target is not None:
                    clauses.append("target = ?")
                    params.append(target)
                sql = "SELECT * FROM jobs"
                if clauses:
                    sql += " WHERE " + " AND ".join(clauses)
                sql += " ORDER BY seq DESC LIMIT ?"
                params.append(limit)
                rows = self._db.execute(sql, params).fetchall()
                return [self._job_to_dict(row, include_result=False) for row in rows]

    def lease_job(self, worker_id):
        _require_identifier(worker_id, "worker_id")
        now_epoch = time.time()
        with self._lock:
            self._check_open_locked()
            with self._tx():
                self._reclaim_expired_locked(now_epoch)
                worker = self._db.execute(
                    "SELECT * FROM workers WHERE worker_id = ?", (worker_id,)
                ).fetchone()
                if worker is None:
                    raise CoordinatorAPIError(404, "unknown worker")
                now = _epoch_to_iso(now_epoch)
                active = self._db.execute(
                    "SELECT * FROM jobs WHERE state = 'leased' AND worker_id = ? "
                    "ORDER BY seq ASC LIMIT 1",
                    (worker_id,),
                ).fetchone()
                if active is not None:
                    self._db.execute(
                        "UPDATE workers SET last_seen = ?, status = 'busy', "
                        "current_job = ? WHERE worker_id = ?",
                        (now, active["job_id"], worker_id),
                    )
                    return self._lease_payload(active)
                row = self._db.execute(
                    "SELECT * FROM jobs WHERE state = 'queued' "
                    "ORDER BY seq ASC LIMIT 1"
                ).fetchone()
                if row is None:
                    new_status = ("stopping" if worker["status"] == "stopping"
                                  else "idle")
                    self._db.execute(
                        "UPDATE workers SET last_seen = ?, current_job = NULL, "
                        "status = ? WHERE worker_id = ?",
                        (now, new_status, worker_id),
                    )
                    return None
                new_attempts = int(row["attempts"]) + 1
                lease_expires = now_epoch + self.lease_sec
                cur = self._db.execute(
                    "UPDATE jobs SET state = 'leased', attempts = ?, worker_id = ?, "
                    "lease_expires_at = ?, started_at = COALESCE(started_at, ?), "
                    "updated_at = ? WHERE job_id = ? AND state = 'queued'",
                    (new_attempts, worker_id, lease_expires,
                     now, now, row["job_id"]),
                )
                if cur.rowcount != 1:
                    raise CoordinatorAPIError(500, "job lease race")
                self._db.execute(
                    "UPDATE workers SET last_seen = ?, status = 'busy', "
                    "current_job = ? WHERE worker_id = ?",
                    (now, row["job_id"], worker_id),
                )
                self._incr_locked("jobs_leased_total")
                leased = self._require_job_locked(row["job_id"])
                return self._lease_payload(leased)

    def _parse_optional_attempt(self, payload):
        if "attempt" not in payload or payload.get("attempt") is None:
            return None
        value = payload.get("attempt")
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise CoordinatorAPIError(400, "attempt must be a positive integer")
        return value

    def _parse_stats(self, payload):
        stats = payload.get("stats", {})
        if stats is None:
            stats = {}
        if not isinstance(stats, dict):
            raise CoordinatorAPIError(400, "stats must be an object")
        try:
            encoded = json.dumps(stats, sort_keys=True, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise CoordinatorAPIError(400, "stats must be JSON-serializable") from exc
        if len(encoded.encode("utf-8")) > MAX_STATS_BYTES:
            raise CoordinatorAPIError(400, "stats is too large")
        return stats

    def _parse_digest_list(self, payload, field, require_content):
        raw = payload.get(field, [])
        if raw is None:
            return []
        if not isinstance(raw, list):
            raise CoordinatorAPIError(400, "%s must be a list" % field)
        if len(raw) > MAX_DIGEST_LIST:
            raise CoordinatorAPIError(400, "%s has too many entries" % field)
        out = []
        seen = set()
        for item in raw:
            try:
                digest = validate_digest(item)
            except InvalidDigestError as exc:
                raise CoordinatorAPIError(400, "invalid digest in %s" % field) from exc
            if digest in seen:
                continue
            if require_content and not self.store.has_content(digest):
                raise CoordinatorAPIError(400, "unknown digest in %s: %s"
                                          % (field, digest))
            seen.add(digest)
            out.append(digest)
        return out

    def complete_job(self, job_id, payload):
        _require_identifier(job_id, "job_id")
        _require_dict(payload)
        worker_id = _require_identifier(payload.get("worker_id"), "worker_id")
        attempt = self._parse_optional_attempt(payload)
        stats = self._parse_stats(payload)
        now_epoch = time.time()
        now = _epoch_to_iso(now_epoch)
        with self._lock:
            self._check_open_locked()
            with self._tx():
                self._reclaim_expired_locked(now_epoch)
                row = self._require_job_locked(job_id)
                state = row["state"]
                if state == "done":
                    return self._job_to_dict(row)
                if state != "leased":
                    raise CoordinatorAPIError(409, "job is not leased (state=%s)" % state)
                if row["worker_id"] != worker_id:
                    raise CoordinatorAPIError(409, "job is leased to another worker")
                if attempt is not None and attempt != int(row["attempts"]):
                    raise CoordinatorAPIError(409, "stale lease attempt")
                corpus_digests = self._parse_digest_list(
                    payload, "corpus_digests", require_content=True)
                artifact_digests = self._parse_digest_list(
                    payload, "artifact_digests", require_content=True)
                poc_digests = self._parse_digest_list(
                    payload, "poc_digests", require_content=True)
                result = {
                    "stats": stats,
                    "corpus_digests": corpus_digests,
                    "artifact_digests": artifact_digests,
                    "poc_digests": poc_digests,
                    "worker_id": worker_id,
                    "attempt": int(row["attempts"]),
                    "completed_at": now,
                }
                result_json = json.dumps(result, sort_keys=True, allow_nan=False)
                cur = self._db.execute(
                    "UPDATE jobs SET state = 'done', lease_expires_at = NULL, "
                    "updated_at = ?, finished_at = ?, error = NULL, result_json = ? "
                    "WHERE job_id = ? AND state = 'leased' AND worker_id = ? "
                    "AND attempts = ?",
                    (now, now, result_json, job_id, worker_id,
                     int(row["attempts"])),
                )
                if cur.rowcount != 1:
                    raise CoordinatorAPIError(409, "job lease changed")
                self._db.execute(
                    "UPDATE workers SET current_job = NULL, "
                    "status = CASE WHEN status = 'stopping' THEN status ELSE 'idle' END, "
                    "last_seen = ? WHERE worker_id = ?",
                    (now, worker_id),
                )
                self._incr_locked("jobs_completed_total")
                return self._job_to_dict(self._require_job_locked(job_id))

    def fail_job(self, job_id, payload):
        _require_identifier(job_id, "job_id")
        _require_dict(payload)
        worker_id = _require_identifier(payload.get("worker_id"), "worker_id")
        attempt = self._parse_optional_attempt(payload)
        error = payload.get("error", "job failed")
        if error is None:
            error = "job failed"
        if not isinstance(error, str):
            raise CoordinatorAPIError(400, "error must be a string")
        error = error.replace("\x00", "")[:MAX_ERROR_LEN] or "job failed"
        stats = self._parse_stats(payload)
        now_epoch = time.time()
        now = _epoch_to_iso(now_epoch)
        with self._lock:
            self._check_open_locked()
            with self._tx():
                self._reclaim_expired_locked(now_epoch)
                row = self._require_job_locked(job_id)
                state = row["state"]
                if state == "failed":
                    data = self._job_to_dict(row)
                    data["will_retry"] = False
                    return data
                if state != "leased":
                    raise CoordinatorAPIError(409, "job is not leased (state=%s)" % state)
                if row["worker_id"] != worker_id:
                    raise CoordinatorAPIError(409, "job is leased to another worker")
                if attempt is not None and attempt != int(row["attempts"]):
                    raise CoordinatorAPIError(409, "stale lease attempt")
                corpus_digests = self._parse_digest_list(
                    payload, "corpus_digests", require_content=False)
                artifact_digests = self._parse_digest_list(
                    payload, "artifact_digests", require_content=False)
                poc_digests = self._parse_digest_list(
                    payload, "poc_digests", require_content=False)
                attempts = int(row["attempts"])
                if attempts <= self.max_retries:
                    self._db.execute(
                        "UPDATE jobs SET state = 'queued', worker_id = NULL, "
                        "lease_expires_at = NULL, updated_at = ?, error = ?, "
                        "result_json = NULL WHERE job_id = ?",
                        (now, error, job_id),
                    )
                    self._db.execute(
                        "UPDATE workers SET current_job = NULL, "
                        "status = CASE WHEN status = 'stopping' THEN status ELSE 'idle' END, "
                        "last_seen = ? WHERE worker_id = ?",
                        (now, worker_id),
                    )
                    self._incr_locked("jobs_retried_total")
                    will_retry = True
                else:
                    result = {
                        "stats": stats,
                        "corpus_digests": corpus_digests,
                        "artifact_digests": artifact_digests,
                        "poc_digests": poc_digests,
                        "worker_id": worker_id,
                        "attempt": attempts,
                        "failed_at": now,
                        "error": error,
                    }
                    result_json = json.dumps(result, sort_keys=True, allow_nan=False)
                    self._db.execute(
                        "UPDATE jobs SET state = 'failed', lease_expires_at = NULL, "
                        "updated_at = ?, finished_at = ?, error = ?, result_json = ? "
                        "WHERE job_id = ?",
                        (now, now, error, result_json, job_id),
                    )
                    self._db.execute(
                        "UPDATE workers SET current_job = NULL, "
                        "status = CASE WHEN status = 'stopping' THEN status ELSE 'idle' END, "
                        "last_seen = ? WHERE worker_id = ?",
                        (now, worker_id),
                    )
                    self._incr_locked("jobs_failed_total")
                    will_retry = False
                data = self._job_to_dict(self._require_job_locked(job_id))
                data["will_retry"] = will_retry
                return data

    # ------------------------------------------------------------------
    # Blob and corpus endpoints
    # ------------------------------------------------------------------
    def upload_blob(self, target, kind, source, data):
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise CoordinatorAPIError(400, "blob body must be bytes")
        with self._lock:
            self._check_open_locked()
            try:
                info = self.store.put_bytes_detailed(
                    data, target, kind=kind, source=source)
            except BlobTooLargeError as exc:
                raise CoordinatorAPIError(413, str(exc)) from exc
            except (CorpusStoreError, ValueError, TypeError) as exc:
                raise CoordinatorAPIError(400, str(exc)) from exc
            with self._tx():
                self._incr_locked("blob_uploads_total")
                self._incr_locked("blob_bytes_received_total", info["size"])
                if info["new_content"]:
                    self._incr_locked("blob_bytes_stored_total", info["size"])
                if not info["new_link"]:
                    self._incr_locked("blob_dedup_total")
            return info

    def get_blob(self, digest):
        with self._lock:
            self._check_open_locked()
            try:
                return self.store.get_bytes(digest)
            except InvalidDigestError as exc:
                raise CoordinatorAPIError(400, str(exc)) from exc
            except BlobNotFoundError as exc:
                raise CoordinatorAPIError(404, "blob not found") from exc
            except CorpusStoreError as exc:
                raise CoordinatorAPIError(500, str(exc)) from exc

    def list_blobs(self, target=None, kind=None):
        with self._lock:
            self._check_open_locked()
            try:
                return self.store.list_blobs(target=target, kind=kind)
            except (InvalidTargetError, InvalidKindError) as exc:
                raise CoordinatorAPIError(400, str(exc)) from exc
            except CorpusStoreError as exc:
                raise CoordinatorAPIError(500, str(exc)) from exc

    def list_corpus(self, target, kind="corpus", limit=None):
        if limit is not None and (isinstance(limit, bool)
                                  or not isinstance(limit, int) or limit < 0):
            raise CoordinatorAPIError(400, "limit must be a non-negative integer")
        with self._lock:
            self._check_open_locked()
            try:
                blobs = self.store.list_blobs(target=target, kind=kind)
            except (InvalidTargetError, InvalidKindError) as exc:
                raise CoordinatorAPIError(400, str(exc)) from exc
            except CorpusStoreError as exc:
                raise CoordinatorAPIError(500, str(exc)) from exc
            if limit is not None:
                blobs = blobs[:limit]
            return blobs

    def export_corpus_manifest(self, target, kind="corpus", limit=None):
        blobs = self.list_corpus(target, kind=kind, limit=limit)
        return {
            "target": target,
            "kind": kind,
            "count": len(blobs),
            "blobs": [dict(meta, url="/api/v1/blobs/%s" % meta["sha256"])
                      for meta in blobs],
        }

    def export_corpus_zip(self, target, kind="corpus", limit=None):
        with self._lock:
            self._check_open_locked()
            blobs = self.list_corpus(target, kind=kind, limit=limit)
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for meta in blobs:
                    try:
                        data = self.store.get_bytes(meta["sha256"])
                    except BlobNotFoundError as exc:
                        raise CoordinatorAPIError(500, "missing corpus blob") from exc
                    except CorpusStoreError as exc:
                        raise CoordinatorAPIError(500, str(exc)) from exc
                    info = zipfile.ZipInfo(filename=meta["sha256"],
                                           date_time=(1980, 1, 1, 0, 0, 0))
                    info.compress_type = zipfile.ZIP_DEFLATED
                    info.external_attr = 0o644 << 16
                    zf.writestr(info, data)
            return buf.getvalue(), len(blobs)

    def list_targets(self):
        now_epoch = time.time()
        with self._lock:
            self._check_open_locked()
            with self._tx():
                self._reclaim_expired_locked(now_epoch)
                targets = set(self.store.stats()["by_target"].keys())
                for row in self._db.execute("SELECT DISTINCT target FROM jobs"):
                    targets.add(row["target"])
                return sorted(targets)

    # ------------------------------------------------------------------
    # Status, metrics and Prometheus exposition
    # ------------------------------------------------------------------
    def _snapshot_locked(self, now_epoch):
        workers, workers_online, workers_by_status = self._workers_locked(now_epoch)
        jobs_by_state = {state: 0 for state in JOB_STATES}
        for row in self._db.execute(
                "SELECT state, COUNT(*) AS n FROM jobs GROUP BY state"):
            if row["state"] in jobs_by_state:
                jobs_by_state[row["state"]] = int(row["n"])
        jobs_total = sum(jobs_by_state.values())
        jobs_retried = int(self._db.execute(
            "SELECT COALESCE(SUM(CASE WHEN attempts > 1 THEN attempts - 1 ELSE 0 END), 0) "
            "AS n FROM jobs"
        ).fetchone()["n"])
        target_jobs = {}
        for row in self._db.execute(
                "SELECT target, state, COUNT(*) AS n FROM jobs GROUP BY target, state"):
            entry = target_jobs.setdefault(row["target"],
                                           {state: 0 for state in JOB_STATES})
            if row["state"] in entry:
                entry[row["state"]] = int(row["n"])
        store_stats = self.store.stats()
        by_kind = store_stats["by_kind"]

        def kind_stats(kind):
            entry = by_kind.get(kind, {"count": 0, "bytes": 0})
            return {"count": int(entry["count"]), "bytes": int(entry["bytes"])}

        corpus = kind_stats("corpus")
        artifacts = kind_stats("artifact")
        pocs = kind_stats("poc")
        store_targets = store_stats["by_target"]
        targets = {}
        for target in sorted(set(store_targets.keys()) | set(target_jobs.keys())):
            t_kinds = store_targets.get(target, {}).get("kinds", {})
            t_corpus = _kind_stats(t_kinds, "corpus")
            t_artifacts = _kind_stats(t_kinds, "artifact")
            t_pocs = _kind_stats(t_kinds, "poc")
            tj = target_jobs.get(target, {state: 0 for state in JOB_STATES})
            jobs_dict = {state: int(tj.get(state, 0)) for state in JOB_STATES}
            jobs_dict["total"] = sum(jobs_dict.values())
            targets[target] = {
                "corpus": t_corpus,
                "artifacts": t_artifacts,
                "crashes": dict(t_artifacts),
                "pocs": t_pocs,
                "jobs": jobs_dict,
            }
        recent_rows = self._db.execute(
            "SELECT * FROM jobs ORDER BY seq DESC LIMIT ?", (MAX_RECENT_JOBS,)
        ).fetchall()
        return {
            "service": "aifuzz-coordinator",
            "api_version": "v1",
            "time": _epoch_to_iso(now_epoch),
            "workers": workers,
            "workers_count": len(workers),
            "workers_online": workers_online,
            "workers_by_status": workers_by_status,
            "jobs_by_state": jobs_by_state,
            "jobs_total": jobs_total,
            "jobs_retried": jobs_retried,
            "corpus": corpus,
            "artifacts": artifacts,
            "crashes": dict(artifacts),
            "pocs": pocs,
            "targets": targets,
            "recent_jobs": [self._job_to_dict(row, include_result=False) for row in recent_rows],
            "store": store_stats,
        }

    def get_status(self):
        now_epoch = time.time()
        with self._lock:
            self._check_open_locked()
            with self._tx():
                self._reclaim_expired_locked(now_epoch)
                return self._snapshot_locked(now_epoch)

    def get_metrics(self):
        now_epoch = time.time()
        with self._lock:
            self._check_open_locked()
            with self._tx():
                self._reclaim_expired_locked(now_epoch)
                snapshot = self._snapshot_locked(now_epoch)
                snapshot["counters"] = self._get_counters_locked()
                return snapshot

    def get_prometheus(self):
        return format_prometheus(self.get_metrics())


def _prom_escape(value):
    return (str(value).replace("\\", "\\\\")
            .replace('"', '\\"').replace("\n", "\\n"))


def _prom_value(value):
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return repr(value)
    return str(value)


def format_prometheus(metrics):
    """Render coordinator metrics as Prometheus text exposition format."""
    families = []

    def add(name, help_text, type_, samples):
        families.append((name, help_text, type_, samples))

    add("aifuzz_workers", "Number of registered workers.", "gauge",
        [("", metrics["workers_count"])])
    add("aifuzz_workers_online", "Number of workers seen within the liveness window.",
        "gauge", [("", metrics["workers_online"])])
    add("aifuzz_jobs", "Jobs by state.", "gauge",
        [('{state="%s"}' % _prom_escape(state),
          metrics["jobs_by_state"].get(state, 0)) for state in JOB_STATES])
    add("aifuzz_workers_by_status", "Workers by status.", "gauge",
        [('{status="%s"}' % _prom_escape(status),
          metrics["workers_by_status"][status])
         for status in sorted(metrics["workers_by_status"])])
    add("aifuzz_corpus_blobs", "Corpus metadata entries.", "gauge",
        [("", metrics["corpus"]["count"])])
    add("aifuzz_corpus_bytes", "Sum of corpus blob sizes.", "gauge",
        [("", metrics["corpus"]["bytes"])])
    add("aifuzz_artifact_blobs", "Artifact metadata entries.", "gauge",
        [("", metrics["artifacts"]["count"])])
    add("aifuzz_artifact_bytes", "Sum of artifact blob sizes.", "gauge",
        [("", metrics["artifacts"]["bytes"])])
    add("aifuzz_poc_blobs", "PoC metadata entries.", "gauge",
        [("", metrics["pocs"]["count"])])
    add("aifuzz_poc_bytes", "Sum of PoC blob sizes.", "gauge",
        [("", metrics["pocs"]["bytes"])])
    add("aifuzz_crashes", "Crash artifacts (alias of artifacts).", "gauge",
        [("", metrics["crashes"]["count"])])
    add("aifuzz_crash_bytes", "Crash artifact bytes (alias of artifacts).", "gauge",
        [("", metrics["crashes"]["bytes"])])
    targets = sorted(metrics["targets"].keys())
    add("aifuzz_target_corpus_blobs", "Corpus metadata entries per target.",
        "gauge", [('{target="%s"}' % _prom_escape(t),
                   metrics["targets"][t]["corpus"]["count"]) for t in targets])
    add("aifuzz_target_corpus_bytes", "Corpus bytes per target.", "gauge",
        [('{target="%s"}' % _prom_escape(t),
          metrics["targets"][t]["corpus"]["bytes"]) for t in targets])
    add("aifuzz_target_artifact_blobs", "Artifact metadata entries per target.",
        "gauge", [('{target="%s"}' % _prom_escape(t),
                   metrics["targets"][t]["artifacts"]["count"]) for t in targets])
    add("aifuzz_target_artifact_bytes", "Artifact bytes per target.", "gauge",
        [('{target="%s"}' % _prom_escape(t),
          metrics["targets"][t]["artifacts"]["bytes"]) for t in targets])
    add("aifuzz_target_crashes", "Crash artifacts per target.", "gauge",
        [('{target="%s"}' % _prom_escape(t),
          metrics["targets"][t]["crashes"]["count"]) for t in targets])
    add("aifuzz_target_poc_blobs", "PoC metadata entries per target.", "gauge",
        [('{target="%s"}' % _prom_escape(t),
          metrics["targets"][t]["pocs"]["count"]) for t in targets])
    add("aifuzz_target_jobs", "Jobs per target and state.", "gauge",
        [('{target="%s",state="%s"}' % (_prom_escape(t), state),
          metrics["targets"][t]["jobs"][state])
         for t in targets for state in JOB_STATES])
    for name in sorted(metrics.get("counters", {})):
        add("aifuzz_" + name, "Persistent coordinator counter %s." % name,
            "counter", [("", metrics["counters"][name])])
    lines = []
    for name, help_text, type_, samples in families:
        lines.append("# HELP %s %s" % (name, help_text))
        lines.append("# TYPE %s %s" % (name, type_))
        for labels, value in samples:
            lines.append("%s%s %s" % (name, labels, _prom_value(value)))
    return "\n".join(lines) + "\n"


# ----------------------------------------------------------------------
# HTTP handler
# ----------------------------------------------------------------------
def _query_one(query, name, default=None):
    values = query.get(name)
    if values is None:
        return default
    if len(values) != 1:
        raise CoordinatorAPIError(400, "duplicate query parameter: %s" % name)
    return values[0]


def _parse_query_int(value, name, default=None, minimum=0, maximum=None):
    if value is None or value == "":
        return default
    if not isinstance(value, str) or not value.isdigit():
        raise CoordinatorAPIError(400, "query parameter %s must be an integer" % name)
    parsed = int(value)
    if parsed < minimum or (maximum is not None and parsed > maximum):
        raise CoordinatorAPIError(400, "query parameter %s is out of range" % name)
    return parsed


def _reject_json_constant(value):
    raise ValueError("invalid JSON constant: %s" % value)


class _CoordinatorHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "AIFuzzCoordinator/1"
    timeout = 15

    def log_message(self, fmt, *args):  # silence default stderr access logs
        return

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def do_PUT(self):
        self._method_not_allowed()

    def do_DELETE(self):
        self._method_not_allowed()

    def do_PATCH(self):
        self._method_not_allowed()

    def do_OPTIONS(self):
        self._method_not_allowed()

    def _method_not_allowed(self):
        self.close_connection = True
        self._send_json(405, {"error": "method not allowed"},
                        extra_headers={"Allow": "GET, POST"})

    # -- request/response helpers --------------------------------------
    def _read_body(self):
        transfer = self.headers.get("Transfer-Encoding")
        if transfer and transfer.strip().lower() != "identity":
            raise CoordinatorAPIError(400, "unsupported Transfer-Encoding")
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            return b""
        try:
            length = int(raw_length)
        except (TypeError, ValueError) as exc:
            raise CoordinatorAPIError(400, "invalid Content-Length") from exc
        if length < 0:
            raise CoordinatorAPIError(400, "invalid Content-Length")
        if length > self.server.coordinator.max_body_bytes:
            self.close_connection = True
            raise CoordinatorAPIError(413, "request body exceeds max_body_bytes")
        if length == 0:
            return b""
        data = self.rfile.read(length)
        if len(data) != length:
            raise CoordinatorAPIError(400, "incomplete request body")
        return data

    def _read_json(self, allow_empty=False):
        body = self._read_body()
        if not body:
            if allow_empty:
                return {}
            raise CoordinatorAPIError(400, "empty request body")
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CoordinatorAPIError(400, "request body must be UTF-8") from exc
        try:
            obj = json.loads(text, parse_constant=_reject_json_constant)
        except (ValueError, TypeError) as exc:
            raise CoordinatorAPIError(400, "invalid JSON: %s" % exc) from exc
        if not isinstance(obj, dict):
            raise CoordinatorAPIError(400, "JSON object expected")
        return obj

    def _send_common_headers(self):
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")

    def _send_json(self, status, obj, extra_headers=None):
        body = json.dumps(obj, sort_keys=True, ensure_ascii=False,
                          allow_nan=False).encode("utf-8")
        self.send_response(int(status))
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._send_common_headers()
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_bytes(self, status, data, content_type, extra_headers=None):
        self.send_response(int(status))
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self._send_common_headers()
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _send_empty(self, status):
        self.send_response(int(status))
        self._send_common_headers()
        self.end_headers()

    # -- routing -------------------------------------------------------
    def _dispatch(self, method):
        self.close_connection = True
        coord = self.server.coordinator
        try:
            parsed = urlparse.urlsplit(self.path)
            raw_path = parsed.path or "/"
            if len(raw_path) > 1 and raw_path.endswith("/"):
                raw_path = raw_path.rstrip("/")
            if raw_path == "/health":
                if method != "GET":
                    raise CoordinatorAPIError(405, "method not allowed",
                                              headers={"Allow": "GET"})
                self._send_json(200, {
                    "status": "ok",
                    "service": "aifuzz-coordinator",
                    "api_version": "v1",
                    "time": _now_iso(),
                })
                return
            if not raw_path.startswith("/api"):
                raise CoordinatorAPIError(404, "not found")
            coord.authenticate(self.headers.get("X-AIFuzz-Token"))
            if not (raw_path == API_PREFIX or raw_path.startswith(API_PREFIX + "/")):
                raise CoordinatorAPIError(404, "not found")
            segments = [urlparse.unquote(seg) for seg in raw_path.split("/") if seg]
            parts = segments[2:]
            query = urlparse.parse_qs(parsed.query, keep_blank_values=True)
            self._route(method, parts, query, coord)
        except CoordinatorAPIError as exc:
            self._safe_send_error(exc.status, exc.message, exc.headers)
        except CorpusStoreError as exc:
            if isinstance(exc, BlobTooLargeError):
                self._safe_send_error(413, str(exc))
            elif isinstance(exc, (InvalidDigestError, InvalidKindError,
                                  InvalidTargetError)):
                self._safe_send_error(400, str(exc))
            elif isinstance(exc, BlobNotFoundError):
                self._safe_send_error(404, "blob not found")
            else:
                self._safe_send_error(500, "store error")
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            return
        except Exception:
            LOGGER.exception("unhandled coordinator error for %s %s",
                             method, self.path)
            self._safe_send_error(500, "internal server error")

    def _safe_send_error(self, status, message, headers=None):
        try:
            self._send_json(status, {"error": message}, extra_headers=headers)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            pass

    def _route(self, method, parts, query, coord):
        if method == "GET":
            if parts == ["health"]:
                self._send_json(200, {
                    "status": "ok",
                    "service": "aifuzz-coordinator",
                    "api_version": "v1",
                    "time": _now_iso(),
                })
                return
            if parts == ["status"]:
                self._send_json(200, coord.get_status())
                return
            if parts == ["metrics"]:
                fmt = _query_one(query, "format", None)
                if fmt is None:
                    accept = (self.headers.get("Accept") or "").lower()
                    if "text/plain" in accept and "application/json" not in accept:
                        fmt = "prometheus"
                    else:
                        fmt = "json"
                fmt = fmt.lower()
                if fmt in ("prometheus", "text", "prom"):
                    text = coord.get_prometheus()
                    self._send_bytes(200, text.encode("utf-8"),
                                     "text/plain; version=0.0.4; charset=utf-8")
                elif fmt == "json":
                    self._send_json(200, coord.get_metrics())
                else:
                    raise CoordinatorAPIError(400, "unknown metrics format")
                return
            if parts == ["workers"]:
                self._send_json(200, coord.list_workers())
                return
            if parts == ["jobs"]:
                state = _query_one(query, "state", None)
                target = _query_one(query, "target", None)
                limit = _parse_query_int(
                    _query_one(query, "limit", None), "limit",
                    default=DEFAULT_LIST_JOBS_LIMIT, minimum=1,
                    maximum=MAX_LIST_JOBS_LIMIT)
                jobs = coord.list_jobs(state=state, target=target, limit=limit)
                self._send_json(200, {"jobs": jobs, "count": len(jobs)})
                return
            if len(parts) == 2 and parts[0] == "jobs":
                self._send_json(200, coord.get_job(parts[1]))
                return
            if parts == ["blobs"]:
                target = _query_one(query, "target", None)
                kind = _query_one(query, "kind", None)
                blobs = coord.list_blobs(target=target, kind=kind)
                self._send_json(200, {"blobs": blobs, "count": len(blobs)})
                return
            if len(parts) == 2 and parts[0] == "blobs":
                digest = parts[1]
                data = coord.get_blob(digest)
                self._send_bytes(200, data, "application/octet-stream",
                                 extra_headers={
                                     "X-AIFuzz-Digest": digest,
                                     "Content-Disposition":
                                         'attachment; filename="%s"' % digest,
                                 })
                return
            if parts == ["targets"]:
                self._send_json(200, {"targets": coord.list_targets()})
                return
            if len(parts) == 3 and parts[0] == "targets" and parts[2] == "corpus":
                target = parts[1]
                kind = _query_one(query, "kind", "corpus")
                limit = _parse_query_int(_query_one(query, "limit", None),
                                         "limit", default=None, minimum=0)
                blobs = coord.list_corpus(target, kind=kind, limit=limit)
                self._send_json(200, {
                    "target": target,
                    "kind": kind,
                    "count": len(blobs),
                    "blobs": blobs,
                })
                return
            if (len(parts) == 4 and parts[0] == "targets"
                    and parts[2] == "corpus" and parts[3] == "export"):
                target = parts[1]
                kind = _query_one(query, "kind", "corpus")
                fmt = _query_one(query, "format", "zip").lower()
                limit = _parse_query_int(_query_one(query, "limit", None),
                                         "limit", default=None, minimum=0)
                if fmt == "json":
                    self._send_json(
                        200, coord.export_corpus_manifest(target, kind, limit))
                elif fmt == "zip":
                    data, count = coord.export_corpus_zip(target, kind, limit)
                    self._send_bytes(
                        200, data, "application/zip",
                        extra_headers={
                            "Content-Disposition":
                                'attachment; filename="aifuzz-%s-%s.zip"'
                                % (target, kind),
                            "X-AIFuzz-Count": str(count),
                        })
                else:
                    raise CoordinatorAPIError(400, "unknown export format")
                return
            raise CoordinatorAPIError(404, "not found")

        if method == "POST":
            if parts == ["workers", "register"]:
                body = self._read_json()
                self._send_json(200, coord.register_worker(body))
                return
            if (len(parts) == 3 and parts[0] == "workers"
                    and parts[2] == "heartbeat"):
                body = self._read_json(allow_empty=True)
                self._send_json(200, coord.heartbeat_worker(parts[1], body))
                return
            if parts == ["jobs"]:
                body = self._read_json()
                job = coord.enqueue_job(body)
                self._send_json(201, job,
                                extra_headers={"Location": "/api/v1/jobs/%s"
                                                             % job["job_id"]})
                return
            if parts == ["jobs", "lease"]:
                body = self._read_json()
                job = coord.lease_job(body.get("worker_id"))
                if job is None:
                    self._send_empty(204)
                else:
                    self._send_json(200, job)
                return
            if (len(parts) == 3 and parts[0] == "jobs"
                    and parts[2] == "complete"):
                body = self._read_json()
                self._send_json(200, coord.complete_job(parts[1], body))
                return
            if (len(parts) == 3 and parts[0] == "jobs"
                    and parts[2] == "fail"):
                body = self._read_json()
                self._send_json(200, coord.fail_job(parts[1], body))
                return
            if parts == ["blobs"]:
                target = _query_one(query, "target", None)
                if target is None:
                    raise CoordinatorAPIError(400, "target query parameter is required")
                kind = _query_one(query, "kind", "corpus")
                source = _query_one(query, "source", "")
                try:
                    validate_target(target)
                    validate_kind(kind)
                    validate_source(source)
                except (CorpusStoreError, ValueError) as exc:
                    raise CoordinatorAPIError(400, str(exc)) from exc
                body = self._read_body()
                info = coord.upload_blob(target, kind, source, body)
                self._send_json(201 if info["new_link"] else 200, info)
                return
            raise CoordinatorAPIError(404, "not found")

        raise CoordinatorAPIError(405, "method not allowed",
                                  headers={"Allow": "GET, POST"})


# ----------------------------------------------------------------------
# Worker
# ----------------------------------------------------------------------
def _campaign_env():
    env = dict(os.environ)
    # Never expose coordinator credentials to campaign/target subprocesses.
    env.pop("AIFUZZ_COORDINATOR_TOKEN", None)
    env.pop("AIFUZZ_TOKEN", None)
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = str(ROOT) + (os.pathsep + existing if existing else "")
    return env


def build_campaign_command(job, workdir):
    """Build the ``python -m aifuzz.campaign`` command for a job.

    ``duration_sec`` is converted to minutes (clamped to at least one second
    because the campaign CLI interprets whole seconds). Returns
    ``(argv, report_path)``.
    """
    if not isinstance(job, dict):
        raise ValueError("job must be an object")
    try:
        target = validate_target(job.get("target"))
    except InvalidTargetError as exc:
        raise ValueError("invalid job target") from exc
    duration_raw = job.get("duration_sec")
    if (isinstance(duration_raw, bool)
            or not isinstance(duration_raw, (int, float))
            or not math.isfinite(float(duration_raw))
            or float(duration_raw) <= 0):
        raise ValueError("invalid job duration_sec")
    minutes = max(float(duration_raw) / 60.0, 1.0 / 60.0)
    engines = job.get("engines") or []
    if isinstance(engines, str):
        engines = [item.strip() for item in engines.split(",") if item.strip()]
    if not isinstance(engines, list):
        raise ValueError("invalid job engines")
    normalized_engines = []
    for engine in engines:
        if (not isinstance(engine, str) or not ENGINE_RE.fullmatch(engine)
                or ".." in engine):
            raise ValueError("invalid engine name")
        normalized_engines.append(engine)
    params = job.get("params") or {}
    if not isinstance(params, dict):
        raise ValueError("invalid job params")
    workdir = Path(workdir)
    report_path = workdir / "campaign_report.json"
    cmd = [
        sys.executable, "-m", "aifuzz.campaign",
        "--target", target,
        "--duration", _format_number(minutes),
        "--workdir", str(workdir),
        "--json", str(report_path),
    ]
    if normalized_engines:
        cmd += ["--engines", ",".join(normalized_engines)]
    if params.get("fresh"):
        cmd.append("--fresh")
    cov_sample = params.get("cov_sample")
    if cov_sample is not None:
        if (isinstance(cov_sample, bool)
                or not isinstance(cov_sample, (int, float))
                or not math.isfinite(float(cov_sample))
                or float(cov_sample) <= 0):
            raise ValueError("invalid cov_sample parameter")
        cmd += ["--cov-sample", _format_number(cov_sample)]
    return cmd, report_path


def _is_within(path, root):
    try:
        Path(path).resolve().relative_to(Path(root).resolve())
        return True
    except (OSError, ValueError):
        return False


def _load_campaign_report(workdir, target, report_path):
    candidates = [Path(report_path), Path(workdir) / target / "last_report.json"]
    for candidate in candidates:
        if candidate.is_file():
            try:
                report = json.loads(candidate.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise RuntimeError("invalid campaign report: %s" % exc) from exc
            if not isinstance(report, dict):
                raise RuntimeError("campaign report must be a JSON object")
            return report
    raise RuntimeError("campaign report not found")


def _extract_campaign_outputs(job, workdir, report, exit_code):
    workdir = Path(workdir)
    camp = report.get("campaign") if isinstance(report.get("campaign"), dict) else {}
    corp = report.get("corpus") if isinstance(report.get("corpus"), dict) else {}
    final_cov = (report.get("final_coverage")
                 if isinstance(report.get("final_coverage"), dict) else {})
    all_functions = (final_cov.get("all_functions")
                     if isinstance(final_cov.get("all_functions"), dict) else {})
    stats = {
        "exit_code": int(exit_code),
        "target": job.get("target"),
        "run_id": camp.get("run_id"),
        "duration_min": camp.get("duration_min"),
        "elapsed_sec": camp.get("elapsed_sec"),
        "engines": camp.get("engines") or [],
        "corpus_initial": corp.get("initial_files"),
        "corpus_final": corp.get("final_files"),
        "corpus_minimized": corp.get("minimized_files"),
        "unique_bugs": len(report.get("unique_bugs") or []),
        "crash_count": len(report.get("crashes") or []),
        "coverage_pct_final": all_functions.get("pct"),
        "functions_reached_final": all_functions.get("reached"),
    }
    artifact_paths = []
    corpus_paths = []
    seen = set()

    def add_path(path, bucket):
        p = Path(path)
        if p.is_symlink() or not p.is_file() or not _is_within(p, workdir):
            return
        try:
            key = str(p.resolve())
        except OSError:
            return
        if key in seen:
            return
        seen.add(key)
        bucket.append(p)

    for entry in report.get("crashes") or []:
        if isinstance(entry, dict) and entry.get("artifact"):
            add_path(entry["artifact"], artifact_paths)
    campaign_dir = report.get("campaign_dir")
    if campaign_dir:
        cd = Path(campaign_dir)
        if not cd.is_absolute():
            cd = workdir / cd
        if _is_within(cd, workdir) and cd.is_dir():
            crashes_root = cd / "crashes"
            if crashes_root.is_dir():
                for p in sorted(crashes_root.rglob("*")):
                    if (p.is_file() and not p.is_symlink()
                            and p.name.lower() != "readme.txt"):
                        add_path(p, artifact_paths)
            afl_out = cd / "afl_out"
            if afl_out.is_dir():
                for p in sorted(afl_out.rglob("*")):
                    if (p.is_file() and not p.is_symlink()
                            and p.name.startswith("id:")
                            and any(part.lower() == "crashes" for part in p.parts)):
                        add_path(p, artifact_paths)
            for sub in ("corpus_min", "corpus"):
                directory = cd / sub
                if directory.is_dir():
                    for p in sorted(directory.rglob("*")):
                        if p.is_file() and not p.is_symlink():
                            add_path(p, corpus_paths)
    latest = workdir / str(job.get("target")) / "latest_corpus"
    if latest.is_dir():
        for p in sorted(latest.rglob("*")):
            if p.is_file() and not p.is_symlink():
                add_path(p, corpus_paths)
    return stats, corpus_paths, artifact_paths


def default_job_runner(job, workdir):
    """Run one campaign slice in a subprocess and return stats + file lists.

    The returned dict has ``stats`` (from the campaign report),
    ``corpus_files``, ``artifact_files`` and ``poc_files`` (absolute paths
    inside ``workdir``). The :class:`Worker` uploads those files and reports
    completion.
    """
    workdir = Path(workdir).resolve()
    workdir.mkdir(parents=True, exist_ok=True)
    cmd, report_path = build_campaign_command(job, workdir)
    duration_sec = float(job["duration_sec"])
    timeout = max(60.0, duration_sec + 1800.0)
    try:
        proc = subprocess.run(
            cmd, cwd=str(ROOT), env=_campaign_env(), capture_output=True,
            text=True, errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("campaign timed out after %.0fs" % timeout) from exc
    except OSError as exc:
        raise RuntimeError("failed to start campaign: %s" % exc) from exc
    if proc.returncode != 0:
        tail = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip()[-1500:]
        raise RuntimeError("campaign exited with code %d: %s"
                           % (proc.returncode, tail))
    report = _load_campaign_report(workdir, job["target"], report_path)
    stats, corpus_files, artifact_files = _extract_campaign_outputs(
        job, workdir, report, proc.returncode)
    return {
        "stats": stats,
        "corpus_files": [str(p) for p in corpus_files],
        "artifact_files": [str(p) for p in artifact_files],
        "poc_files": [],
    }


class Worker:
    """Distributed fuzzing worker that leases and executes coordinator jobs."""

    def __init__(self, coordinator_url, token, worker_id=None, workdir=None,
                 job_runner=None, poll_interval=1.0):
        if not isinstance(coordinator_url, str) or not coordinator_url.strip():
            raise ValueError("coordinator_url must be a non-empty string")
        parsed = urlparse.urlsplit(coordinator_url.strip())
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError("coordinator_url must be an http(s) URL")
        self.coordinator_url = coordinator_url.strip().rstrip("/")
        if not isinstance(token, str) or not token:
            raise ValueError("token must be a non-empty string")
        self.token = token
        if worker_id is None:
            worker_id = "worker-" + uuid.uuid4().hex[:12]
        if not _is_safe_identifier(worker_id):
            raise ValueError("invalid worker_id")
        self.worker_id = worker_id
        if (isinstance(poll_interval, bool)
                or not isinstance(poll_interval, (int, float))
                or not math.isfinite(float(poll_interval))
                or float(poll_interval) <= 0):
            raise ValueError("poll_interval must be a positive finite number")
        self.poll_interval = float(poll_interval)
        if workdir is None:
            self.workdir = Path(tempfile.mkdtemp(prefix="aifuzz-worker-")).resolve()
            self._owns_workdir = True
        else:
            if not isinstance(workdir, (str, os.PathLike)):
                raise ValueError("workdir must be a filesystem path")
            self.workdir = Path(workdir).resolve()
            self.workdir.mkdir(parents=True, exist_ok=True)
            self._owns_workdir = False
        if job_runner is not None and not callable(job_runner):
            raise TypeError("job_runner must be callable")
        self.job_runner = job_runner if job_runner is not None else default_job_runner
        self._opener = urlrequest.build_opener(urlrequest.ProxyHandler({}))
        self.timeout = 30.0
        self.lease_sec = 300.0
        self.max_body_bytes = 8 * 1024 * 1024
        self._registered = False
        self._closed = False
        self._state_lock = threading.Lock()
        self._status = "idle"
        self._current_job = None
        self._heartbeat_stop = threading.Event()
        self._heartbeat_thread = None
        self._last_error = None
        self._last_heartbeat = None

    # -- HTTP client ---------------------------------------------------
    def _raw_request(self, method, path, data=None, content_type=None):
        headers = {
            "X-AIFuzz-Token": self.token,
            "Accept": "application/json, application/octet-stream",
        }
        if content_type:
            headers["Content-Type"] = content_type
        req = urlrequest.Request(self.coordinator_url + path, data=data,
                                 method=method, headers=headers)
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                return resp.status, resp.read(), resp.headers
        except urlerror.HTTPError as exc:
            try:
                raw = exc.read()
            except Exception:
                raw = b""
            message = "HTTP %d" % exc.code
            try:
                obj = json.loads(raw.decode("utf-8"))
                if isinstance(obj, dict) and isinstance(obj.get("error"), str):
                    message = obj["error"]
            except (UnicodeDecodeError, ValueError):
                if raw:
                    message = raw[:200].decode("utf-8", "replace")
            raise CoordinatorClientError(exc.code, message, raw) from None
        except (urlerror.URLError, OSError) as exc:
            raise CoordinatorClientError(0, "connection error: %s" % exc) from exc

    def _json_request(self, method, path, payload=None, allow_empty=False):
        data = None
        content_type = None
        if payload is not None:
            try:
                data = json.dumps(payload, sort_keys=True, allow_nan=False).encode("utf-8")
            except (TypeError, ValueError) as exc:
                raise ValueError("request payload is not JSON serializable") from exc
            content_type = "application/json"
        status, raw, _headers = self._raw_request(
            method, path, data=data, content_type=content_type)
        if status == 204:
            return None
        if not raw:
            if allow_empty:
                return None
            raise CoordinatorClientError(status, "empty response body")
        try:
            obj = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise CoordinatorClientError(status, "invalid JSON response") from exc
        return obj

    # -- registration and heartbeat ------------------------------------
    def register(self, force=False):
        if self._closed:
            raise RuntimeError("worker is closed")
        if self._registered and not force:
            return {"worker_id": self.worker_id, "lease_sec": self.lease_sec}
        payload = {
            "worker_id": self.worker_id,
            "hostname": socket.gethostname(),
            "pid": os.getpid(),
            "status": "idle",
            "info": {"python": sys.version.split()[0], "platform": sys.platform},
        }
        resp = self._json_request("POST", "/api/v1/workers/register", payload)
        if not isinstance(resp, dict) or not isinstance(resp.get("worker_id"), str):
            raise CoordinatorClientError(0, "invalid registration response")
        self.worker_id = resp["worker_id"]
        self.lease_sec = float(resp.get("lease_sec", self.lease_sec))
        self.max_body_bytes = int(resp.get("max_body_bytes", self.max_body_bytes))
        with self._state_lock:
            self._registered = True
            self._status = "idle"
            self._current_job = None
        self._start_heartbeat_thread()
        return resp

    def _ensure_registered(self):
        if not self._registered:
            self.register()

    def _start_heartbeat_thread(self):
        with self._state_lock:
            if self._heartbeat_stop.is_set():
                return
            if self._heartbeat_thread is not None and self._heartbeat_thread.is_alive():
                return
            thread = threading.Thread(
                target=self._heartbeat_loop, name="aifuzz-worker-heartbeat", daemon=True)
            self._heartbeat_thread = thread
            thread.start()

    def _heartbeat_loop(self):
        while not self._heartbeat_stop.is_set():
            interval = max(0.1, min(self.lease_sec / 3.0, 15.0))
            if self._heartbeat_stop.wait(interval):
                break
            try:
                self.heartbeat()
            except Exception as exc:  # keep heartbeating; run_once handles lease
                with self._state_lock:
                    self._last_error = "heartbeat: %s" % exc

    def heartbeat(self):
        with self._state_lock:
            status = self._status
            current_job = self._current_job
        resp = self._json_request(
            "POST",
            "/api/v1/workers/%s/heartbeat" % urlparse.quote(self.worker_id, safe=""),
            {"status": status, "current_job": current_job},
        )
        self._last_heartbeat = time.time()
        return resp

    # -- blob helpers --------------------------------------------------
    def upload_blob(self, target, kind, source, data):
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("data must be bytes-like")
        data = bytes(data)
        query = urlparse.urlencode({"target": target, "kind": kind, "source": source})
        status, raw, _headers = self._raw_request(
            "POST", "/api/v1/blobs?" + query, data=data,
            content_type="application/octet-stream")
        try:
            obj = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise CoordinatorClientError(status, "invalid JSON response") from exc
        if not isinstance(obj, dict):
            raise CoordinatorClientError(status, "unexpected blob response")
        return obj

    def download_blob(self, digest):
        _status, raw, _headers = self._raw_request(
            "GET", "/api/v1/blobs/%s" % urlparse.quote(str(digest), safe=""))
        return raw

    # -- job execution -------------------------------------------------
    def _resolve_result_paths(self, job_dir, result, keys):
        root = Path(job_dir).resolve()
        paths = []
        for key in keys:
            if key not in result:
                continue
            value = result.get(key)
            if value is None:
                continue
            if isinstance(value, (str, os.PathLike)):
                value = [value]
            if not isinstance(value, (list, tuple)):
                raise ValueError("%s must be a list of file paths" % key)
            for item in value:
                if not isinstance(item, (str, os.PathLike)):
                    raise ValueError("%s contains a non-path entry" % key)
                p = Path(item)
                if not p.is_absolute():
                    p = Path(job_dir) / p
                if p.is_symlink():
                    continue
                try:
                    resolved = p.resolve()
                except OSError:
                    continue
                try:
                    resolved.relative_to(root)
                except ValueError as exc:
                    raise ValueError(
                        "runner returned a path outside the job workdir") from exc
                if resolved.is_file():
                    paths.append(resolved)
        return paths

    def _scan_job_dir(self, job_dir):
        root = Path(job_dir).resolve()
        out = {"corpus": [], "artifact": [], "poc": []}
        if not Path(job_dir).is_dir():
            return out
        for p in sorted(Path(job_dir).rglob("*")):
            try:
                if p.is_symlink() or not p.is_file():
                    continue
                resolved = p.resolve()
                rel = resolved.relative_to(root)
            except (OSError, ValueError):
                continue
            parts = [part.lower() for part in rel.parts]
            dirs = parts[:-1]
            name = parts[-1]
            if (any(part in ("crash", "crashes", "artifact", "artifacts")
                    for part in dirs)
                    or "crash" in name or name.startswith("artifact")
                    or name.startswith("id:")):
                out["artifact"].append(p)
            elif (any(part in ("poc", "pocs") for part in dirs)
                  or name.startswith("poc")):
                out["poc"].append(p)
            elif (any(part in ("corpus", "corpora", "seeds", "seed", "queue")
                      for part in dirs)
                  or "corpus" in name or "seed" in name):
                out["corpus"].append(p)
            else:
                out["corpus"].append(p)
        return out

    def _upload_job_files(self, job, job_dir, files):
        target = job["target"]
        root = Path(job_dir).resolve()
        uploaded = {"corpus": [], "artifact": [], "poc": []}
        seen_digests = {"corpus": set(), "artifact": set(), "poc": set()}
        uploaded_count = 0
        skipped = 0
        max_bytes = self.max_body_bytes
        for kind in ("corpus", "artifact", "poc"):
            for path in files.get(kind, []):
                try:
                    if path.is_symlink() or not path.is_file():
                        continue
                    resolved = path.resolve()
                    try:
                        rel = resolved.relative_to(root).as_posix()
                    except ValueError:
                        continue
                    size = resolved.stat().st_size
                    if size > max_bytes:
                        skipped += 1
                        continue
                    data = resolved.read_bytes()
                except FileNotFoundError:
                    continue
                except OSError as exc:
                    raise RuntimeError("cannot read job output %s: %s"
                                       % (path, exc)) from exc
                if len(data) > max_bytes:
                    skipped += 1
                    continue
                digest = hashlib.sha256(data).hexdigest()
                if digest in seen_digests[kind]:
                    continue
                source = rel[:MAX_SOURCE_LEN]
                info = self.upload_blob(target, kind, source, data)
                if info.get("sha256") != digest:
                    raise RuntimeError("coordinator returned unexpected digest")
                seen_digests[kind].add(digest)
                uploaded[kind].append(digest)
                uploaded_count += 1
        return uploaded, uploaded_count, skipped

    def _process_result(self, job, job_dir, result):
        explicit_keys = ("corpus_files", "artifact_files", "poc_files",
                         "corpus", "artifacts", "pocs")
        explicit = any(key in result for key in explicit_keys)
        if "stats" in result:
            stats_value = result.get("stats")
            if not isinstance(stats_value, dict):
                raise ValueError("job_runner 'stats' must be an object")
            stats = dict(stats_value)
        else:
            stats = {key: value for key, value in result.items()
                     if key not in explicit_keys}
        if explicit:
            files = {
                "corpus": self._resolve_result_paths(
                    job_dir, result, ("corpus_files", "corpus")),
                "artifact": self._resolve_result_paths(
                    job_dir, result, ("artifact_files", "artifacts")),
                "poc": self._resolve_result_paths(
                    job_dir, result, ("poc_files", "pocs")),
            }
        else:
            files = self._scan_job_dir(job_dir)
        uploaded, uploaded_count, skipped = self._upload_job_files(
            job, job_dir, files)
        stats["worker_uploaded_files"] = uploaded_count
        if skipped:
            stats["worker_skipped_oversized_files"] = skipped
        return stats, uploaded

    def _report_failure(self, job, attempt, error):
        payload = {
            "worker_id": self.worker_id,
            "attempt": attempt,
            "error": str(error),
        }
        with self._state_lock:
            self._last_error = "job %s failed: %s" % (job.get("job_id"), error)
        return self._json_request(
            "POST",
            "/api/v1/jobs/%s/fail" % urlparse.quote(job["job_id"], safe=""),
            payload,
        )

    def run_once(self):
        """Lease and execute at most one job.

        Returns ``None`` when no job is available, otherwise the coordinator's
        job object after completion or failure reporting (including
        ``will_retry`` for failed attempts).
        """
        if self._closed:
            raise RuntimeError("worker is closed")
        self._ensure_registered()
        with self._state_lock:
            self._status = "idle"
            self._current_job = None
        try:
            job = self._json_request(
                "POST", "/api/v1/jobs/lease", {"worker_id": self.worker_id})
        except CoordinatorClientError as exc:
            if exc.status == 404:
                self.register(force=True)
                job = self._json_request(
                    "POST", "/api/v1/jobs/lease", {"worker_id": self.worker_id})
            else:
                raise
        if job is None:
            return None
        if not isinstance(job, dict):
            raise CoordinatorClientError(0, "invalid lease response")
        job_id = job.get("job_id")
        if not _is_safe_identifier(job_id):
            raise CoordinatorClientError(0, "invalid job_id in lease response")
        try:
            validate_target(job.get("target"))
        except InvalidTargetError as exc:
            raise CoordinatorClientError(0, "invalid target in lease response") from exc
        attempt = job.get("attempt", job.get("attempts"))
        if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 1:
            raise CoordinatorClientError(0, "invalid attempt in lease response")
        job_root = (self.workdir / "jobs").resolve()
        job_dir = (job_root / ("%s-attempt-%s" % (job_id, attempt))).resolve()
        try:
            job_dir.relative_to(job_root)
        except ValueError as exc:
            raise CoordinatorClientError(0, "lease job path escapes worker workdir") from exc
        with self._state_lock:
            self._status = "busy"
            self._current_job = job_id
        try:
            try:
                self.heartbeat()
            except Exception:
                pass
            job_dir.mkdir(parents=True, exist_ok=True)
            try:
                result = self.job_runner(job, job_dir)
            except Exception as exc:
                return self._report_failure(
                    job, attempt, "job_runner failed: %s" % exc)
            if not isinstance(result, dict):
                return self._report_failure(
                    job, attempt,
                    "job_runner must return a dict, got %s" % type(result).__name__)
            try:
                stats, uploaded = self._process_result(job, job_dir, result)
            except Exception as exc:
                return self._report_failure(
                    job, attempt, "artifact processing failed: %s" % exc)
            payload = {
                "worker_id": self.worker_id,
                "attempt": attempt,
                "stats": stats,
                "corpus_digests": uploaded["corpus"],
                "artifact_digests": uploaded["artifact"],
                "poc_digests": uploaded["poc"],
            }
            return self._json_request(
                "POST",
                "/api/v1/jobs/%s/complete" % urlparse.quote(job_id, safe=""),
                payload,
            )
        finally:
            with self._state_lock:
                self._status = "idle"
                self._current_job = None

    def run_forever(self, max_jobs=None, stop_event=None):
        """Process jobs until stopped or ``max_jobs`` attempts were run.

        Returns the number of leased job attempts processed. Exceptions from
        polling/leasing are caught, recorded in ``_last_error`` and retried
        after ``poll_interval``.
        """
        if self._closed:
            raise RuntimeError("worker is closed")
        if max_jobs is not None and (isinstance(max_jobs, bool)
                                     or not isinstance(max_jobs, int)
                                     or max_jobs < 0):
            raise ValueError("max_jobs must be a non-negative integer or None")
        self._ensure_registered()
        if max_jobs == 0:
            return 0
        processed = 0
        while not self._closed:
            if stop_event is not None and stop_event.is_set():
                break
            if max_jobs is not None and processed >= max_jobs:
                break
            try:
                result = self.run_once()
            except Exception as exc:
                with self._state_lock:
                    self._last_error = "run_once: %s" % exc
                result = None
            if result is not None:
                processed += 1
                continue
            wait_event = stop_event if stop_event is not None else self._heartbeat_stop
            if wait_event.wait(self.poll_interval):
                break
        return processed

    def close(self):
        """Stop heartbeats, send a final ``stopping`` heartbeat, clean up."""
        with self._state_lock:
            if self._closed:
                return
            self._closed = True
            self._status = "stopping"
            self._current_job = None
            registered = self._registered
        if registered:
            try:
                self.heartbeat()
            except Exception:
                pass
        self._heartbeat_stop.set()
        thread = self._heartbeat_thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=2.0)
        if self._owns_workdir:
            shutil.rmtree(self.workdir, ignore_errors=True)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False
