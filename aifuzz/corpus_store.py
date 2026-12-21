"""Content-addressed corpus, artifact and PoC store for AIFuzz.

Blobs are addressed by the lowercase hex SHA-256 of their content and stored
under ``<root>/blobs/<first two hex chars>/<sha256>``. Metadata lives in a
SQLite database at ``<root>/metadata.sqlite3``. Identical content is stored
once on disk; per-target/per-kind metadata rows (``corpus``, ``artifact``,
``poc``) are deduplicated independently so the same bytes can be linked to
more than one target or kind without duplicating the blob.

All writes are atomic (temporary file + ``os.replace``), unsafe target names
and digests are rejected, and a configurable ``max_blob_bytes`` cap is
enforced before any content is persisted. The store is safe to use from
``ThreadingHTTPServer`` worker threads: a re-entrant lock serialises access
to the single SQLite connection (opened with ``check_same_thread=False``).
"""
from __future__ import annotations

import hashlib
import os
import re
import sqlite3
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path

VALID_KINDS = ("corpus", "artifact", "poc")
DEFAULT_MAX_BLOB_BYTES = 8 * 1024 * 1024
MAX_SOURCE_LEN = 1024
TARGET_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")


class CorpusStoreError(Exception):
    """Base error for the content-addressed store."""


class InvalidTargetError(CorpusStoreError, ValueError):
    """Raised when a target name is empty, malformed or path-like."""


class InvalidKindError(CorpusStoreError, ValueError):
    """Raised when a blob kind is not one of :data:`VALID_KINDS`."""


class InvalidDigestError(CorpusStoreError, ValueError):
    """Raised when a digest is not a lowercase 64-character SHA-256 hex."""


class BlobTooLargeError(CorpusStoreError, ValueError):
    """Raised when content exceeds ``max_blob_bytes``."""


class BlobNotFoundError(CorpusStoreError, KeyError):
    """Raised when no stored content exists for a digest."""


def _now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def validate_target(target):
    """Validate a target name against the safe identifier regex.

    Unknown targets are allowed (the store is target-agnostic), but names
    that could be used for path traversal or injection are rejected.
    """
    if (not isinstance(target, str) or not TARGET_NAME_RE.fullmatch(target)
            or ".." in target):
        raise InvalidTargetError("invalid target name")
    return target


def validate_kind(kind):
    """Validate a blob kind (``corpus``, ``artifact`` or ``poc``)."""
    if not isinstance(kind, str) or kind not in VALID_KINDS:
        raise InvalidKindError("invalid blob kind")
    return kind


def validate_digest(digest):
    """Validate a lowercase hex SHA-256 digest."""
    if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest):
        raise InvalidDigestError("invalid sha256 digest")
    return digest


def validate_source(source):
    """Validate optional free-form provenance metadata for a blob link."""
    if source is None:
        return ""
    if not isinstance(source, str):
        raise CorpusStoreError("source metadata must be a string")
    if len(source) > MAX_SOURCE_LEN:
        raise CorpusStoreError("source metadata is too long")
    if "\x00" in source or any(ord(ch) < 32 or ord(ch) == 127 for ch in source):
        raise CorpusStoreError("source metadata contains control characters")
    return source


def _atomic_write_bytes(dest, data):
    """Write ``data`` to ``dest`` atomically using a sibling temp file."""
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".aifuzz-tmp-", dir=str(dest.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, dest)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


class CorpusStore:
    """Thread-safe content-addressed blob store with SQLite metadata."""

    def __init__(self, root, max_blob_bytes=DEFAULT_MAX_BLOB_BYTES):
        if (isinstance(max_blob_bytes, bool) or not isinstance(max_blob_bytes, int)
                or max_blob_bytes < 0):
            raise ValueError("max_blob_bytes must be a non-negative integer")
        if not root or not isinstance(root, (str, os.PathLike)):
            raise ValueError("root must be a filesystem path")
        self.root = Path(root)
        self.max_blob_bytes = max_blob_bytes
        self._lock = threading.RLock()
        self._closed = False
        self.root.mkdir(parents=True, exist_ok=True)
        self._blobs_dir = self.root / "blobs"
        self._blobs_dir.mkdir(parents=True, exist_ok=True)
        self._db_path = self.root / "metadata.sqlite3"
        self._db = sqlite3.connect(str(self._db_path), check_same_thread=False,
                                   timeout=30.0)
        self._db.row_factory = sqlite3.Row
        try:
            with self._lock:
                self._db.execute("PRAGMA journal_mode=WAL")
                self._db.execute("PRAGMA synchronous=FULL")
                self._db.execute("PRAGMA foreign_keys=ON")
                self._db.execute("PRAGMA busy_timeout=30000")
                self._init_schema()
        except BaseException:
            self._db.close()
            raise

    def _init_schema(self):
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS content ("
            "sha256 TEXT PRIMARY KEY, "
            "size INTEGER NOT NULL, "
            "first_seen TEXT NOT NULL)"
        )
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS blobs ("
            "sha256 TEXT NOT NULL, "
            "target TEXT NOT NULL, "
            "kind TEXT NOT NULL, "
            "source TEXT NOT NULL DEFAULT '', "
            "size INTEGER NOT NULL, "
            "first_seen TEXT NOT NULL, "
            "PRIMARY KEY (sha256, target, kind), "
            "FOREIGN KEY (sha256) REFERENCES content(sha256))"
        )
        self._db.execute(
            "CREATE INDEX IF NOT EXISTS idx_blobs_target_kind "
            "ON blobs(target, kind)"
        )
        self._db.commit()

    def _check_open_locked(self):
        if self._closed:
            raise CorpusStoreError("corpus store is closed")

    def _blob_path(self, digest):
        return self._blobs_dir / digest[:2] / digest

    def _write_blob_file_locked(self, digest, data):
        dest = self._blob_path(digest)
        try:
            if dest.is_file() and dest.stat().st_size == len(data):
                # Verify stored bytes match the content address; repair corruption.
                if hashlib.sha256(dest.read_bytes()).hexdigest() == digest:
                    return
        except OSError:
            pass
        _atomic_write_bytes(dest, data)

    def _put_bytes_locked(self, data, target, kind, source):
        validate_target(target)
        validate_kind(kind)
        source = validate_source(source)
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("data must be bytes-like")
        data = bytes(data)
        if len(data) > self.max_blob_bytes:
            raise BlobTooLargeError(
                "blob size %d exceeds max_blob_bytes %d"
                % (len(data), self.max_blob_bytes))
        digest = hashlib.sha256(data).hexdigest()
        now = _now_iso()
        self._write_blob_file_locked(digest, data)
        with self._db:
            cur_content = self._db.execute(
                "INSERT OR IGNORE INTO content(sha256, size, first_seen) "
                "VALUES (?, ?, ?)",
                (digest, len(data), now),
            )
            cur_link = self._db.execute(
                "INSERT OR IGNORE INTO blobs"
                "(sha256, target, kind, source, size, first_seen) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (digest, target, kind, source, len(data), now),
            )
            new_content = cur_content.rowcount == 1
            new_link = cur_link.rowcount == 1
        return {
            "sha256": digest,
            "size": len(data),
            "target": target,
            "kind": kind,
            "source": source,
            "new_content": new_content,
            "new_link": new_link,
            "deduped": not new_link,
        }

    def put_bytes_detailed(self, data, target, kind="corpus", source=""):
        """Store ``data`` and return digest plus dedup/creation flags."""
        with self._lock:
            self._check_open_locked()
            return self._put_bytes_locked(data, target, kind, source)

    def put_bytes(self, data, target, kind="corpus", source=""):
        """Store ``data`` and return its SHA-256 hex digest."""
        return self.put_bytes_detailed(data, target, kind=kind, source=source)["sha256"]

    def put_file(self, path, target, kind="corpus", source=""):
        """Read a regular file (bounded by ``max_blob_bytes``) and store it."""
        validate_target(target)
        validate_kind(kind)
        validate_source(source)
        src = Path(path)
        try:
            if not src.is_file():
                raise CorpusStoreError("not a regular file: %s" % src)
            size = src.stat().st_size
        except OSError as exc:
            raise CorpusStoreError("cannot read file: %s" % exc) from exc
        if size > self.max_blob_bytes:
            raise BlobTooLargeError(
                "file size %d exceeds max_blob_bytes %d"
                % (size, self.max_blob_bytes))
        try:
            with open(src, "rb") as fh:
                data = fh.read(self.max_blob_bytes + 1)
        except OSError as exc:
            raise CorpusStoreError("cannot read file: %s" % exc) from exc
        if len(data) > self.max_blob_bytes:
            raise BlobTooLargeError(
                "file exceeds max_blob_bytes %d" % self.max_blob_bytes)
        return self.put_bytes(data, target, kind=kind, source=source)

    def _get_bytes_locked(self, digest):
        validate_digest(digest)
        row = self._db.execute(
            "SELECT size FROM content WHERE sha256 = ?", (digest,)
        ).fetchone()
        if row is None:
            raise BlobNotFoundError("blob not found: %s" % digest)
        path = self._blob_path(digest)
        try:
            data = path.read_bytes()
        except OSError as exc:
            raise BlobNotFoundError("blob content missing: %s" % digest) from exc
        if len(data) != row["size"] or hashlib.sha256(data).hexdigest() != digest:
            raise CorpusStoreError("blob integrity check failed: %s" % digest)
        return data

    def get_bytes(self, digest):
        """Return the stored bytes for ``digest`` or raise ``BlobNotFoundError``."""
        with self._lock:
            self._check_open_locked()
            return self._get_bytes_locked(digest)

    def has_content(self, digest):
        """Return True if content for a valid digest exists on disk."""
        with self._lock:
            self._check_open_locked()
            validate_digest(digest)
            row = self._db.execute(
                "SELECT 1 FROM content WHERE sha256 = ?", (digest,)
            ).fetchone()
            return bool(row) and self._blob_path(digest).is_file()

    def list_blobs(self, target=None, kind=None):
        """List metadata rows deterministically, optionally filtered."""
        with self._lock:
            self._check_open_locked()
            clauses = []
            params = []
            if target is not None:
                validate_target(target)
                clauses.append("target = ?")
                params.append(target)
            if kind is not None:
                validate_kind(kind)
                clauses.append("kind = ?")
                params.append(kind)
            sql = ("SELECT sha256, target, kind, source, size, first_seen "
                   "FROM blobs")
            if clauses:
                sql += " WHERE " + " AND ".join(clauses)
            sql += " ORDER BY first_seen ASC, sha256 ASC, target ASC, kind ASC"
            rows = self._db.execute(sql, params).fetchall()
            return [{
                "sha256": row["sha256"],
                "target": row["target"],
                "kind": row["kind"],
                "source": row["source"],
                "size": row["size"],
                "first_seen": row["first_seen"],
            } for row in rows]

    def export_dir(self, target, out_dir, kind="corpus", limit=None):
        """Export matching blobs into ``out_dir`` named by SHA-256.

        Returns the list of written file paths in deterministic metadata
        order. Existing files with the same digest are atomically replaced.
        """
        validate_target(target)
        validate_kind(kind)
        if limit is not None and (isinstance(limit, bool)
                                  or not isinstance(limit, int) or limit < 0):
            raise ValueError("limit must be a non-negative integer or None")
        out = Path(out_dir)
        with self._lock:
            self._check_open_locked()
            rows = self.list_blobs(target=target, kind=kind)
            if limit is not None:
                rows = rows[:limit]
            try:
                out.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                raise CorpusStoreError("cannot create export dir: %s" % exc) from exc
            if not out.is_dir():
                raise CorpusStoreError("export path is not a directory: %s" % out)
            written = []
            for meta in rows:
                data = self._get_bytes_locked(meta["sha256"])
                dest = out / meta["sha256"]
                _atomic_write_bytes(dest, data)
                written.append(str(dest))
            return written

    def stats(self):
        """Return aggregate store counts and byte sizes.

        ``by_kind`` counts metadata links and their summed blob sizes; the
        top-level ``unique_*`` values count content stored once on disk.
        """
        with self._lock:
            self._check_open_locked()
            content = self._db.execute(
                "SELECT COUNT(*) AS n, COALESCE(SUM(size), 0) AS b FROM content"
            ).fetchone()
            links = self._db.execute(
                "SELECT COUNT(*) AS n, COALESCE(SUM(size), 0) AS b FROM blobs"
            ).fetchone()
            by_kind = {kind: {"count": 0, "bytes": 0} for kind in VALID_KINDS}
            for row in self._db.execute(
                    "SELECT kind, COUNT(*) AS n, COALESCE(SUM(size), 0) AS b "
                    "FROM blobs GROUP BY kind"):
                if row["kind"] in by_kind:
                    by_kind[row["kind"]] = {"count": row["n"], "bytes": row["b"]}
            by_target = {}
            for row in self._db.execute(
                    "SELECT target, kind, COUNT(*) AS n, "
                    "COALESCE(SUM(size), 0) AS b FROM blobs "
                    "GROUP BY target, kind ORDER BY target, kind"):
                entry = by_target.setdefault(row["target"], {
                    "count": 0,
                    "bytes": 0,
                    "kinds": {kind: {"count": 0, "bytes": 0}
                              for kind in VALID_KINDS},
                })
                entry["kinds"][row["kind"]] = {
                    "count": row["n"], "bytes": row["b"],
                }
                entry["count"] += row["n"]
                entry["bytes"] += row["b"]
            return {
                "unique_blobs": content["n"],
                "unique_bytes": content["b"],
                "total_entries": links["n"],
                "total_entry_bytes": links["b"],
                "by_kind": by_kind,
                "by_target": by_target,
            }

    def close(self):
        """Close the metadata database; idempotent."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            try:
                self._db.close()
            except sqlite3.Error:
                pass

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False
