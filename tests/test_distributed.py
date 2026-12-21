"""Tests for the content-addressed store and distributed coordinator/worker."""
from __future__ import annotations

import contextlib
import hashlib
import http.client
import io
import json
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aifuzz import corpus_store as cs  # noqa: E402
from aifuzz import distributed as dist  # noqa: E402

_UNSET = object()


class HttpClient:
    """Tiny stdlib HTTP client that returns (status, body, headers)."""

    def __init__(self, base_url, token=None):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def request(self, method, path, token=_UNSET, json_body=None, data=None,
                headers=None, content_type=None):
        if token is _UNSET:
            token = self.token
        hdrs = dict(headers or {})
        if token is not None:
            hdrs["X-AIFuzz-Token"] = token
        if json_body is not None:
            data = json.dumps(json_body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        elif content_type:
            hdrs["Content-Type"] = content_type
        req = urllib.request.Request(self.base_url + path, data=data,
                                     method=method, headers=hdrs)
        for attempt in range(2):
            try:
                with self._opener.open(req, timeout=10) as resp:
                    return resp.status, resp.read(), resp.headers
            except urllib.error.HTTPError as exc:
                return exc.code, exc.read(), exc.headers
            except (ConnectionAbortedError, ConnectionResetError, http.client.RemoteDisconnected):
                if attempt:
                    raise


def get_json(client, path, token=_UNSET):
    status, body, headers = client.request("GET", path, token=token)
    payload = json.loads(body.decode("utf-8")) if body else None
    return status, payload, headers


def post_json(client, path, payload, token=_UNSET):
    status, body, headers = client.request(
        "POST", path, token=token, json_body=payload)
    parsed = json.loads(body.decode("utf-8")) if body else None
    return status, parsed, headers


def upload_blob(client, target, kind, source, data, token=_UNSET):
    query = urllib.parse.urlencode({"target": target, "kind": kind, "source": source})
    status, body, _headers = client.request(
        "POST", "/api/v1/blobs?" + query, token=token, data=data,
        content_type="application/octet-stream")
    parsed = json.loads(body.decode("utf-8")) if body else None
    return status, parsed


@contextlib.contextmanager
def running_coordinator(workdir, **kwargs):
    kwargs.setdefault("token", "test-token")
    coord = dist.Coordinator(str(workdir), **kwargs)
    coord.start()
    try:
        yield coord
    finally:
        coord.stop()


def test_health_and_token_auth(tmp_path):
    with running_coordinator(tmp_path / "coord", token="secret") as coord:
        client = HttpClient(coord.url)
        assert coord.port > 0
        assert coord.url.startswith("http://127.0.0.1:")
        status, body, _headers = client.request("GET", "/health", token=None)
        assert status == 200
        assert json.loads(body.decode("utf-8"))["status"] == "ok"
        for method, path, payload in (
            ("GET", "/api/v1/status", None),
            ("GET", "/api/v1/health", None),
            ("GET", "/api/v1/blobs", None),
            ("POST", "/api/v1/jobs", {"target": "demo", "duration_sec": 1}),
        ):
            status, _body, _headers = client.request(
                method, path, token=None, json_body=payload)
            assert status == 401, (method, path, status)
            status, _body, _headers = client.request(
                method, path, token="wrong", json_body=payload)
            assert status == 401, (method, path, status)
        status, status_body, _headers = get_json(client, "/api/v1/status", token="secret")
        assert status == 200 and "jobs_by_state" in status_body
        status, health_body, _headers = get_json(client, "/api/v1/health", token="secret")
        assert status == 200 and health_body["status"] == "ok"

    # token=None auto-generates a random token and still enforces auth
    coord2 = dist.Coordinator(str(tmp_path / "auto"))
    assert isinstance(coord2.token, str) and len(coord2.token) >= 16
    try:
        coord2.start()
        client2 = HttpClient(coord2.url)
        status, _body, _headers = client2.request("GET", "/api/v1/status", token=None)
        assert status == 401
        status, body, _headers = get_json(client2, "/api/v1/status", token=coord2.token)
        assert status == 200
    finally:
        coord2.stop()


def test_enqueue_lease_complete_idempotent_and_status_metrics(tmp_path):
    with running_coordinator(tmp_path / "coord", token="tok", lease_sec=60,
                             max_retries=2) as coord:
        client = HttpClient(coord.url, token="tok")
        status, reg, _headers = post_json(
            client, "/api/v1/workers/register",
            {"worker_id": "w1", "hostname": "host", "pid": 123, "info": {"v": 1}})
        assert status == 200 and reg["worker_id"] == "w1" and reg["lease_sec"] == 60
        status, hb, _headers = post_json(
            client, "/api/v1/workers/w1/heartbeat", {"status": "idle"})
        assert status == 200 and hb["status"] == "idle"

        status, job, headers = post_json(
            client, "/api/v1/jobs",
            {"target": "unknown_target", "engines": ["libfuzzer", "aflplusplus"],
             "duration_sec": 30, "params": {"fresh": True}})
        assert status == 201
        assert job["state"] == "queued" and job["attempts"] == 0
        assert job["engines"] == ["libfuzzer", "aflplusplus"]
        assert job["params"] == {"fresh": True}
        job_id = job["job_id"]
        assert headers.get("Location") == "/api/v1/jobs/" + job_id

        status, _body, _headers = post_json(
            client, "/api/v1/jobs/lease", {"worker_id": "ghost"})
        assert status == 404

        status, leased, _headers = post_json(
            client, "/api/v1/jobs/lease", {"worker_id": "w1"})
        assert status == 200
        assert leased["job_id"] == job_id and leased["state"] == "leased"
        assert leased["attempt"] == 1 and leased["attempts"] == 1
        assert leased["lease_expires_at"]

        # Re-leasing by the same worker returns the same active job unchanged.
        status, again, _headers = post_json(
            client, "/api/v1/jobs/lease", {"worker_id": "w1"})
        assert status == 200 and again["job_id"] == job_id and again["attempt"] == 1

        complete_payload = {
            "worker_id": "w1", "attempt": 1,
            "stats": {"execs": 123, "crashes": 0},
            "corpus_digests": [], "artifact_digests": [],
        }
        status, done, _headers = post_json(
            client, "/api/v1/jobs/%s/complete" % job_id, complete_payload)
        assert status == 200 and done["state"] == "done"
        assert done["result"]["stats"]["execs"] == 123
        assert done["result"]["worker_id"] == "w1" and done["finished_at"]

        # Idempotent repeated completion.
        status, done2, _headers = post_json(
            client, "/api/v1/jobs/%s/complete" % job_id, complete_payload)
        assert status == 200 and done2["state"] == "done"
        assert done2["finished_at"] == done["finished_at"]

        # Conflicting fail after done is rejected.
        status, _body, _headers = post_json(
            client, "/api/v1/jobs/%s/fail" % job_id,
            {"worker_id": "w1", "attempt": 1, "error": "late"})
        assert status == 409

        status, body, _headers = client.request(
            "POST", "/api/v1/jobs/lease", json_body={"worker_id": "w1"})
        assert status == 204 and body == b""

        status, fetched, _headers = get_json(client, "/api/v1/jobs/" + job_id)
        assert status == 200 and fetched["state"] == "done"
        status, listed, _headers = get_json(
            client, "/api/v1/jobs?state=done&target=unknown_target")
        assert status == 200 and listed["count"] == 1
        assert listed["jobs"][0]["job_id"] == job_id
        status, workers, _headers = get_json(client, "/api/v1/workers")
        assert status == 200 and workers["count"] == 1
        assert workers["workers"][0]["status"] == "idle"
        assert workers["workers"][0]["online"] is True

        status, st, _headers = get_json(client, "/api/v1/status")
        assert status == 200
        assert st["jobs_by_state"] == {"queued": 0, "leased": 0, "done": 1, "failed": 0}
        assert st["jobs_total"] == 1
        assert st["workers_count"] == 1 and st["workers"][0]["worker_id"] == "w1"
        assert st["recent_jobs"] and st["recent_jobs"][0]["job_id"] == job_id
        assert st["corpus"] == {"count": 0, "bytes": 0}
        assert st["artifacts"] == {"count": 0, "bytes": 0}
        assert st["targets"]["unknown_target"]["jobs"]["done"] == 1

        status, metrics, _headers = get_json(client, "/api/v1/metrics")
        assert status == 200
        assert metrics["jobs_by_state"]["done"] == 1
        assert metrics["counters"]["jobs_enqueued_total"] == 1
        assert metrics["counters"]["jobs_completed_total"] == 1
        assert metrics["counters"]["jobs_leased_total"] == 1
        assert metrics["counters"]["worker_registrations_total"] == 1
        assert metrics["counters"]["worker_heartbeats_total"] >= 1
        assert metrics["recent_jobs"][0]["job_id"] == job_id

        status, raw, headers = client.request("GET", "/api/v1/metrics?format=prometheus")
        assert status == 200
        assert "text/plain" in headers.get("Content-Type", "")
        text = raw.decode("utf-8")
        assert 'aifuzz_jobs{state="done"} 1' in text
        assert 'aifuzz_target_jobs{target="unknown_target",state="done"} 1' in text
        assert "aifuzz_jobs_enqueued_total 1" in text
        assert "# TYPE aifuzz_jobs gauge" in text


def test_lease_expiry_requeue_and_stale_completion_rejected(tmp_path):
    with running_coordinator(tmp_path / "coord", token="tok", lease_sec=0.25,
                             max_retries=1) as coord:
        client = HttpClient(coord.url, token="tok")
        for worker_id in ("w1", "w2"):
            status, _body, _headers = post_json(
                client, "/api/v1/workers/register", {"worker_id": worker_id})
            assert status == 200
        status, job, _headers = post_json(
            client, "/api/v1/jobs", {"target": "demo", "duration_sec": 10})
        assert status == 201
        job_id = job["job_id"]
        status, first, _headers = post_json(
            client, "/api/v1/jobs/lease", {"worker_id": "w1"})
        assert status == 200 and first["attempt"] == 1

        time.sleep(0.35)
        status, second, _headers = post_json(
            client, "/api/v1/jobs/lease", {"worker_id": "w2"})
        assert status == 200
        assert second["job_id"] == job_id and second["attempt"] == 2
        assert second["error"] == "lease expired"

        # Stale completion from the expired worker is rejected.
        status, _body, _headers = post_json(
            client, "/api/v1/jobs/%s/complete" % job_id,
            {"worker_id": "w1", "attempt": 1})
        assert status == 409
        status, _body, _headers = post_json(
            client, "/api/v1/jobs/%s/complete" % job_id,
            {"worker_id": "w2", "attempt": 1})
        assert status == 409

        time.sleep(0.35)
        status, _body, _headers = client.request(
            "POST", "/api/v1/jobs/lease", json_body={"worker_id": "w1"})
        assert status == 204
        status, failed, _headers = get_json(client, "/api/v1/jobs/" + job_id)
        assert status == 200 and failed["state"] == "failed"
        assert failed["attempts"] == 2 and "lease expired" in failed["error"]
        status, metrics, _headers = get_json(client, "/api/v1/metrics")
        assert metrics["counters"]["leases_expired_total"] == 2
        assert metrics["counters"]["jobs_retried_total"] == 1
        assert metrics["counters"]["jobs_failed_total"] == 1


def test_worker_reported_fail_retries_until_terminal(tmp_path):
    with running_coordinator(tmp_path / "coord", token="tok", lease_sec=60,
                             max_retries=2) as coord:
        client = HttpClient(coord.url, token="tok")
        status, _body, _headers = post_json(
            client, "/api/v1/workers/register", {"worker_id": "w1"})
        assert status == 200
        status, job, _headers = post_json(
            client, "/api/v1/jobs", {"target": "demo", "duration_sec": 5})
        assert status == 201
        job_id = job["job_id"]
        for attempt in (1, 2):
            status, leased, _headers = post_json(
                client, "/api/v1/jobs/lease", {"worker_id": "w1"})
            assert status == 200 and leased["job_id"] == job_id
            assert leased["attempt"] == attempt
            status, failed, _headers = post_json(
                client, "/api/v1/jobs/%s/fail" % job_id,
                {"worker_id": "w1", "attempt": attempt,
                 "error": "boom %d" % attempt, "stats": {"partial": attempt}})
            assert status == 200 and failed["state"] == "queued"
            assert failed["will_retry"] is True
            assert failed["error"] == "boom %d" % attempt
        status, leased, _headers = post_json(
            client, "/api/v1/jobs/lease", {"worker_id": "w1"})
        assert status == 200 and leased["attempt"] == 3
        status, failed, _headers = post_json(
            client, "/api/v1/jobs/%s/fail" % job_id,
            {"worker_id": "w1", "attempt": 3, "error": "final boom"})
        assert status == 200 and failed["state"] == "failed"
        assert failed["will_retry"] is False and failed["error"] == "final boom"
        assert failed["result"]["error"] == "final boom"
        assert failed["result"]["stats"] == {}
        # Idempotent repeat fail.
        status, again, _headers = post_json(
            client, "/api/v1/jobs/%s/fail" % job_id,
            {"worker_id": "w1", "attempt": 3, "error": "final boom"})
        assert status == 200 and again["state"] == "failed"
        assert again["will_retry"] is False
        # Complete after terminal failure is rejected.
        status, _body, _headers = post_json(
            client, "/api/v1/jobs/%s/complete" % job_id,
            {"worker_id": "w1", "attempt": 3})
        assert status == 409


def test_heartbeat_renews_lease_for_current_job(tmp_path):
    with running_coordinator(tmp_path / "coord", token="tok", lease_sec=60,
                             max_retries=1) as coord:
        client = HttpClient(coord.url, token="tok")
        for worker_id in ("w1", "w2"):
            status, _body, _headers = post_json(
                client, "/api/v1/workers/register", {"worker_id": worker_id})
            assert status == 200
        status, job, _headers = post_json(
            client, "/api/v1/jobs", {"target": "demo", "duration_sec": 5})
        assert status == 201
        job_id = job["job_id"]
        status, leased, _headers = post_json(
            client, "/api/v1/jobs/lease", {"worker_id": "w1"})
        assert status == 200 and leased["attempt"] == 1
        first_expiry = datetime.fromisoformat(leased["lease_expires_at"]).timestamp()
        time.sleep(0.02)
        status, hb, _headers = post_json(
            client, "/api/v1/workers/w1/heartbeat",
            {"status": "busy", "current_job": job_id})
        assert status == 200 and hb["lease_extended"] is True
        assert hb["current_job"] == job_id
        status, fetched, _headers = get_json(client, "/api/v1/jobs/" + job_id)
        renewed_expiry = datetime.fromisoformat(fetched["lease_expires_at"]).timestamp()
        assert renewed_expiry > first_expiry
        # Another worker cannot lease the active job.
        status, _body, _headers = client.request(
            "POST", "/api/v1/jobs/lease", json_body={"worker_id": "w2"})
        assert status == 204
        # Heartbeat with a non-active job clears current_job and reports not extended.
        status, stale_hb, _headers = post_json(
            client, "/api/v1/workers/w1/heartbeat",
            {"status": "busy", "current_job": "job-" + "0" * 32})
        assert status == 200 and stale_hb["lease_extended"] is False
        assert stale_hb["current_job"] is None and stale_hb["status"] == "idle"
        status, done, _headers = post_json(
            client, "/api/v1/jobs/%s/complete" % job_id,
            {"worker_id": "w1", "attempt": 1})
        assert status == 200 and done["state"] == "done"


def test_persistence_across_coordinator_restart(tmp_path):
    workdir = tmp_path / "persist"
    token = "persist-token"
    coord = dist.Coordinator(str(workdir), token=token, lease_sec=60, max_retries=2)
    coord.start()
    try:
        client = HttpClient(coord.url, token=token)
        status, _body, _headers = post_json(
            client, "/api/v1/workers/register", {"worker_id": "w1"})
        assert status == 200
        data = b"persisted corpus bytes"
        digest = hashlib.sha256(data).hexdigest()
        status, info = upload_blob(client, "demo", "corpus", "seed.bin", data)
        assert status == 201 and info["sha256"] == digest
        status, job, _headers = post_json(
            client, "/api/v1/jobs",
            {"target": "demo", "duration_sec": 15, "engines": ["libfuzzer"]})
        assert status == 201
        job_id = job["job_id"]
        status, leased, _headers = post_json(
            client, "/api/v1/jobs/lease", {"worker_id": "w1"})
        assert status == 200 and leased["job_id"] == job_id
        status, done, _headers = post_json(
            client, "/api/v1/jobs/%s/complete" % job_id,
            {"worker_id": "w1", "attempt": 1, "stats": {"execs": 7},
             "corpus_digests": [digest]})
        assert status == 200 and done["state"] == "done"
        status, job2, _headers = post_json(
            client, "/api/v1/jobs", {"target": "demo2", "duration_sec": 5})
        assert status == 201
        job2_id = job2["job_id"]
    finally:
        coord.stop()

    with running_coordinator(workdir, token=token, lease_sec=60, max_retries=2) as coord2:
        client2 = HttpClient(coord2.url, token=token)
        status, st, _headers = get_json(client2, "/api/v1/status")
        assert status == 200
        assert st["jobs_by_state"]["done"] == 1 and st["jobs_by_state"]["queued"] == 1
        assert st["corpus"] == {"count": 1, "bytes": len(data)}
        assert st["workers_count"] == 1 and st["workers"][0]["worker_id"] == "w1"
        status, fetched, _headers = get_json(client2, "/api/v1/jobs/" + job_id)
        assert status == 200 and fetched["state"] == "done"
        assert fetched["result"]["stats"]["execs"] == 7
        status, raw, headers = client2.request("GET", "/api/v1/blobs/" + digest)
        assert status == 200 and raw == data
        assert headers.get("X-AIFuzz-Digest") == digest
        status, corpus, _headers = get_json(client2, "/api/v1/targets/demo/corpus")
        assert status == 200 and corpus["count"] == 1
        assert corpus["blobs"][0]["sha256"] == digest
        status, _reg, _headers = post_json(
            client2, "/api/v1/workers/register", {"worker_id": "w2"})
        assert status == 200
        status, leased, _headers = post_json(
            client2, "/api/v1/jobs/lease", {"worker_id": "w2"})
        assert status == 200 and leased["job_id"] == job2_id
        assert leased["attempt"] == 1


def test_blob_dedup_download_export_and_rejections(tmp_path):
    with running_coordinator(tmp_path / "coord", token="tok",
                             max_body_bytes=128) as coord:
        client = HttpClient(coord.url, token="tok")
        data = b"hello corpus world"
        digest = hashlib.sha256(data).hexdigest()
        status, info1 = upload_blob(client, "demo", "corpus", "seeds/a.bin", data)
        assert status == 201 and info1["sha256"] == digest
        assert info1["new_content"] is True and info1["new_link"] is True
        assert info1["deduped"] is False

        status, info2 = upload_blob(client, "demo", "corpus", "seeds/b.bin", data)
        assert status == 200 and info2["sha256"] == digest
        assert info2["new_content"] is False and info2["new_link"] is False
        assert info2["deduped"] is True
        status, listed, _headers = get_json(client, "/api/v1/targets/demo/corpus")
        assert status == 200 and listed["count"] == 1
        meta = listed["blobs"][0]
        assert meta["sha256"] == digest and meta["source"] == "seeds/a.bin"
        assert meta["size"] == len(data) and meta["first_seen"]

        status, info3 = upload_blob(client, "other", "artifact", "crash.bin", data)
        assert status == 201 and info3["sha256"] == digest
        assert info3["new_content"] is False and info3["new_link"] is True

        crash = b"crash-bytes"
        crash_digest = hashlib.sha256(crash).hexdigest()
        status, info4 = upload_blob(client, "demo", "artifact", "crashes/c1", crash)
        assert status == 201 and info4["sha256"] == crash_digest

        poc = b"poc-bytes"
        status, info5 = upload_blob(client, "demo", "poc", "poc/exploit", poc)
        assert status == 201 and info5["kind"] == "poc"

        status, all_blobs, _headers = get_json(client, "/api/v1/blobs")
        assert status == 200 and all_blobs["count"] == 4
        status, demo_art, _headers = get_json(
            client, "/api/v1/blobs?target=demo&kind=artifact")
        assert status == 200 and demo_art["count"] == 1
        assert demo_art["blobs"][0]["sha256"] == crash_digest

        status, raw, headers = client.request("GET", "/api/v1/blobs/" + digest)
        assert status == 200 and raw == data
        assert headers.get("Content-Type") == "application/octet-stream"
        assert headers.get("X-AIFuzz-Digest") == digest
        status, _body, _headers = client.request("GET", "/api/v1/blobs/" + "0" * 64)
        assert status == 404
        for bad in ("abc", "A" * 64, "g" * 64, "0" * 63, "0" * 65):
            status, _body, _headers = client.request("GET", "/api/v1/blobs/" + bad)
            assert status == 400, bad

        for target in ("../evil", "a/b", "a\\b", ".", "..", "", "ok..bad",
                       "x" * 129):
            status, _body = upload_blob(client, target, "corpus", "s", b"x")
            assert status == 400, target
        status, _body = upload_blob(client, "demo", "evil", "s", b"x")
        assert status == 400
        status, _body = upload_blob(client, "demo", "corpus", "bad\nsource", b"x")
        assert status == 400
        status, _body = upload_blob(client, "demo", "corpus", "s", b"x" * 129)
        assert status == 413
        status, info_cap = upload_blob(client, "demo", "corpus", "cap.bin", b"z" * 128)
        assert status == 201 and info_cap["size"] == 128
        status, _body = upload_blob(client, "demo", "corpus", "big.bin", b"z" * 129)
        assert status == 413

        # Oversize JSON body, malformed JSON and invalid job fields.
        status, _body, _headers = post_json(
            client, "/api/v1/jobs",
            {"target": "demo", "duration_sec": 1, "params": {"pad": "x" * 200}})
        assert status == 413
        status, _body, _headers = client.request(
            "POST", "/api/v1/jobs", data=b"{not json",
            content_type="application/json")
        assert status == 400
        for payload in (
            {"target": "../bad", "duration_sec": 1},
            {"target": "demo", "duration_sec": 0},
            {"target": "demo", "duration_sec": True},
            {"target": "demo", "duration_sec": 1, "engines": ["../x"]},
            {"target": "demo", "duration_sec": 1, "params": []},
        ):
            status, _body, _headers = post_json(client, "/api/v1/jobs", payload)
            assert status == 400, payload

        status, corpus, _headers = get_json(client, "/api/v1/targets/demo/corpus")
        assert status == 200 and corpus["count"] == 2
        status, limited, _headers = get_json(
            client, "/api/v1/targets/demo/corpus?limit=1")
        assert status == 200 and limited["count"] == 1
        status, manifest, _headers = get_json(
            client, "/api/v1/targets/demo/corpus/export?format=json")
        assert status == 200 and manifest["count"] == 2
        assert all(b["url"].startswith("/api/v1/blobs/") for b in manifest["blobs"])
        status, raw_zip, headers = client.request(
            "GET", "/api/v1/targets/demo/corpus/export")
        assert status == 200 and headers.get("Content-Type") == "application/zip"
        assert headers.get("X-AIFuzz-Count") == "2"
        with zipfile.ZipFile(io.BytesIO(raw_zip)) as zf:
            names = zf.namelist()
            assert len(names) == 2 and digest in names
            assert hashlib.sha256(zf.read(digest)).hexdigest() == digest
        status, _raw_zip1, headers = client.request(
            "GET", "/api/v1/targets/demo/corpus/export?limit=1")
        assert status == 200 and headers.get("X-AIFuzz-Count") == "1"
        status, _body, _headers = client.request(
            "GET", "/api/v1/targets/..%2Fevil/corpus")
        assert status == 400
        status, _body, _headers = client.request(
            "GET", "/api/v1/targets/demo/corpus?kind=evil")
        assert status == 400


def test_corpus_store_direct_api(tmp_path):
    store = cs.CorpusStore(tmp_path / "store", max_blob_bytes=16)
    try:
        d1 = store.put_bytes(b"abc", "demo", kind="corpus", source="seed")
        assert d1 == hashlib.sha256(b"abc").hexdigest()
        d2 = store.put_bytes(b"abc", "demo", kind="corpus", source="other")
        assert d2 == d1
        d3 = store.put_bytes(b"abc", "other", kind="artifact", source="crash")
        assert d3 == d1
        input_file = tmp_path / "input.bin"
        input_file.write_bytes(b"file-bytes")
        d4 = store.put_file(input_file, "demo", kind="corpus", source="input.bin")
        assert d4 == hashlib.sha256(b"file-bytes").hexdigest()
        assert store.get_bytes(d1) == b"abc"

        blobs = store.list_blobs(target="demo", kind="corpus")
        assert [b["sha256"] for b in blobs] == [d1, d4]
        assert blobs[0]["source"] == "seed" and blobs[0]["size"] == 3
        assert blobs[0]["first_seen"]
        assert len(store.list_blobs()) == 3

        stats = store.stats()
        assert stats["unique_blobs"] == 2 and stats["unique_bytes"] == 13
        assert stats["total_entries"] == 3 and stats["total_entry_bytes"] == 16
        assert stats["by_kind"]["corpus"] == {"count": 2, "bytes": 13}
        assert stats["by_kind"]["artifact"] == {"count": 1, "bytes": 3}
        assert stats["by_kind"]["poc"] == {"count": 0, "bytes": 0}
        assert stats["by_target"]["demo"]["count"] == 2
        assert stats["by_target"]["demo"]["bytes"] == 13
        assert stats["by_target"]["other"]["kinds"]["artifact"]["count"] == 1

        out = tmp_path / "export"
        written = store.export_dir("demo", out, kind="corpus")
        assert len(written) == 2
        assert sorted(Path(p).name for p in written) == sorted([d1, d4])
        assert (out / d1).read_bytes() == b"abc"
        out_one = tmp_path / "export1"
        assert len(store.export_dir("demo", out_one, kind="corpus", limit=1)) == 1

        with pytest.raises(cs.BlobTooLargeError):
            store.put_bytes(b"x" * 17, "demo")
        big_file = tmp_path / "big.bin"
        big_file.write_bytes(b"y" * 17)
        with pytest.raises(cs.BlobTooLargeError):
            store.put_file(big_file, "demo")
        for bad in ("../x", "a/b", "a\\b", ".", "..", "", "ok..bad", "x" * 129):
            with pytest.raises(cs.InvalidTargetError):
                store.put_bytes(b"x", bad)
        with pytest.raises(cs.InvalidKindError):
            store.put_bytes(b"x", "demo", kind="nope")
        with pytest.raises(cs.InvalidDigestError):
            store.get_bytes("not-a-digest")
        with pytest.raises(cs.BlobNotFoundError):
            store.get_bytes("0" * 64)
        with pytest.raises(ValueError):
            store.export_dir("demo", tmp_path / "x", limit=-1)
        with pytest.raises(cs.CorpusStoreError):
            store.list_blobs(kind="nope")

        info = store.put_bytes_detailed(b"abc", "demo", kind="corpus")
        assert info["deduped"] is True and info["new_content"] is False
        assert info["new_link"] is False
        info_new = store.put_bytes_detailed(b"new", "demo", kind="corpus")
        assert info_new["deduped"] is False and info_new["new_content"] is True
        assert info_new["new_link"] is True
    finally:
        store.close()
    with pytest.raises(cs.CorpusStoreError):
        store.get_bytes(d1)


def test_concurrent_leases_no_double_lease(tmp_path):
    with running_coordinator(tmp_path / "coord", token="tok", lease_sec=60,
                             max_retries=2) as coord:
        client = HttpClient(coord.url, token="tok")
        worker_ids = ["w%d" % i for i in range(4)]
        for worker_id in worker_ids:
            status, _body, _headers = post_json(
                client, "/api/v1/workers/register", {"worker_id": worker_id})
            assert status == 200
        job_ids = []
        for index in range(4):
            status, job, _headers = post_json(
                client, "/api/v1/jobs",
                {"target": "demo", "duration_sec": 1 + index})
            assert status == 201
            job_ids.append(job["job_id"])

        barrier = threading.Barrier(len(worker_ids))
        results = {}
        errors = []

        def lease_one(worker_id):
            worker_client = HttpClient(coord.url, token="tok")
            try:
                barrier.wait(timeout=5)
                status, body, _headers = worker_client.request(
                    "POST", "/api/v1/jobs/lease",
                    json_body={"worker_id": worker_id})
                if status != 200:
                    errors.append((worker_id, status, body))
                    return
                results[worker_id] = json.loads(body.decode("utf-8"))["job_id"]
            except Exception as exc:  # noqa: BLE001
                errors.append((worker_id, repr(exc)))

        threads = [threading.Thread(target=lease_one, args=(worker_id,))
                   for worker_id in worker_ids]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
        assert not errors, errors
        assert sorted(results.values()) == sorted(job_ids)
        assert len(set(results.values())) == len(job_ids)

        # Each worker still owns its distinct lease; no job was double-leased.
        for worker_id, job_id in results.items():
            status, body, _headers = client.request(
                "POST", "/api/v1/jobs/lease", json_body={"worker_id": worker_id})
            if status == 200:
                assert json.loads(body.decode("utf-8"))["job_id"] == job_id
            else:
                assert status == 204
        for worker_id, job_id in results.items():
            status, done, _headers = post_json(
                client, "/api/v1/jobs/%s/complete" % job_id,
                {"worker_id": worker_id, "attempt": 1})
            assert status == 200 and done["state"] == "done"
        status, st, _headers = get_json(client, "/api/v1/status")
        assert st["jobs_by_state"] == {"queued": 0, "leased": 0, "done": 4, "failed": 0}


def test_worker_run_once_fake_runner_uploads_and_completes(tmp_path):
    with running_coordinator(tmp_path / "coord", token="tok", lease_sec=60,
                             max_retries=2) as coord:
        client = HttpClient(coord.url, token="tok")
        status, job, _headers = post_json(
            client, "/api/v1/jobs",
            {"target": "demo", "engines": ["libfuzzer"], "duration_sec": 90,
             "params": {"fresh": True}})
        assert status == 201
        job_id = job["job_id"]
        calls = []

        def fake_runner(job_arg, workdir):
            calls.append((job_arg, Path(workdir)))
            workdir = Path(workdir)
            (workdir / "corpus").mkdir(parents=True, exist_ok=True)
            (workdir / "crashes").mkdir(parents=True, exist_ok=True)
            (workdir / "corpus" / "seed-1").write_bytes(b"seed-one")
            (workdir / "corpus" / "seed-dup").write_bytes(b"seed-one")
            (workdir / "crashes" / "crash-1").write_bytes(b"crash-one")
            return {"execs": 42, "crashes": 1, "coverage": 0.5}

        worker_dir = tmp_path / "worker"
        worker = dist.Worker(coord.url, "tok", worker_id="w-test",
                             workdir=worker_dir, job_runner=fake_runner,
                             poll_interval=0.05)
        try:
            result = worker.run_once()
            assert result is not None and result["job_id"] == job_id
            assert result["state"] == "done"
            result_stats = result["result"]["stats"]
            assert result_stats["execs"] == 42 and result_stats["crashes"] == 1
            assert result_stats["worker_uploaded_files"] == 2
            assert len(calls) == 1 and calls[0][0]["job_id"] == job_id
            assert calls[0][0]["duration_sec"] == 90.0
            assert calls[0][1] == worker_dir.resolve() / "jobs" / (job_id + "-attempt-1")
            corpus_digests = result["result"]["corpus_digests"]
            artifact_digests = result["result"]["artifact_digests"]
            assert corpus_digests == [hashlib.sha256(b"seed-one").hexdigest()]
            assert artifact_digests == [hashlib.sha256(b"crash-one").hexdigest()]
            assert result["result"]["poc_digests"] == []

            status, corpus, _headers = get_json(client, "/api/v1/targets/demo/corpus")
            assert status == 200 and corpus["count"] == 1
            assert corpus["blobs"][0]["sha256"] == corpus_digests[0]
            assert corpus["blobs"][0]["source"].endswith("corpus/seed-1")
            status, artifacts, _headers = get_json(
                client, "/api/v1/blobs?target=demo&kind=artifact")
            assert status == 200 and artifacts["count"] == 1
            assert artifacts["blobs"][0]["sha256"] == artifact_digests[0]
            assert "crash-1" in artifacts["blobs"][0]["source"]
            assert worker.download_blob(corpus_digests[0]) == b"seed-one"
            assert worker.download_blob(artifact_digests[0]) == b"crash-one"

            status, st, _headers = get_json(client, "/api/v1/status")
            assert st["jobs_by_state"]["done"] == 1
            assert st["corpus"] == {"count": 1, "bytes": len(b"seed-one")}
            assert st["artifacts"] == {"count": 1, "bytes": len(b"crash-one")}
            assert st["crashes"] == st["artifacts"]
            assert st["targets"]["demo"]["corpus"]["count"] == 1
            assert st["targets"]["demo"]["crashes"]["count"] == 1
            assert st["workers"][0]["worker_id"] == "w-test"
            assert st["workers"][0]["status"] == "idle"
            assert st["recent_jobs"][0]["job_id"] == job_id
            status, metrics, _headers = get_json(client, "/api/v1/metrics")
            assert metrics["counters"]["jobs_completed_total"] == 1
            assert metrics["counters"]["blob_uploads_total"] == 2
            assert metrics["counters"]["blob_dedup_total"] == 0
            assert metrics["corpus"]["count"] == 1 and metrics["artifacts"]["count"] == 1
            assert worker.run_once() is None
        finally:
            worker.close()
        assert worker._heartbeat_thread is None or not worker._heartbeat_thread.is_alive()


def test_worker_failure_retries_then_succeeds_and_run_forever(tmp_path):
    with running_coordinator(tmp_path / "coord", token="tok", lease_sec=60,
                             max_retries=1) as coord:
        client = HttpClient(coord.url, token="tok")
        status, job, _headers = post_json(
            client, "/api/v1/jobs", {"target": "demo", "duration_sec": 5})
        assert status == 201
        job_id = job["job_id"]
        attempts = {"n": 0}

        def flaky_runner(job_arg, workdir):
            attempts["n"] += 1
            if attempts["n"] == 1:
                raise RuntimeError("boom")
            (Path(workdir) / "corpus.bin").write_bytes(b"recovered-seed")
            return {"stats": {"execs": 5}}

        worker = dist.Worker(coord.url, "tok", worker_id="w-flaky",
                             workdir=tmp_path / "w", job_runner=flaky_runner,
                             poll_interval=0.05)
        try:
            first = worker.run_once()
            assert first is not None and first["job_id"] == job_id
            assert first["state"] == "queued" and first["will_retry"] is True
            assert "boom" in first["error"] and first["attempts"] == 1
            status, st, _headers = get_json(client, "/api/v1/status")
            assert st["jobs_by_state"]["queued"] == 1
            assert st["workers"][0]["status"] == "idle"

            processed = worker.run_forever(max_jobs=1)
            assert processed == 1
            status, done, _headers = get_json(client, "/api/v1/jobs/" + job_id)
            assert done["state"] == "done" and done["attempts"] == 2
            assert done["error"] is None
            assert done["result"]["stats"]["execs"] == 5
            assert done["result"]["corpus_digests"] == [
                hashlib.sha256(b"recovered-seed").hexdigest()]
            assert attempts["n"] == 2
            stop = threading.Event()
            stop.set()
            assert worker.run_forever(max_jobs=5, stop_event=stop) == 0
        finally:
            worker.close()


def test_worker_auto_workdir_cleanup_and_campaign_command(tmp_path):
    with running_coordinator(tmp_path / "coord", token="tok") as coord:
        worker = dist.Worker(coord.url, "tok", worker_id="w-temp",
                             poll_interval=0.05)
        temp_dir = worker.workdir
        assert temp_dir.is_dir()
        worker.close()
        assert not temp_dir.exists()
        with pytest.raises(ValueError):
            dist.Worker(coord.url, "tok", worker_id="../bad")
        with pytest.raises(ValueError):
            dist.Worker("not-a-url", "tok")
        with pytest.raises(ValueError):
            dist.Worker(coord.url, "")

    job = {"target": "demo", "duration_sec": 90,
           "engines": ["libfuzzer", "aflplusplus"],
           "params": {"fresh": True, "cov_sample": 2.5}}
    cmd, report_path = dist.build_campaign_command(job, tmp_path / "work")
    assert cmd[:3] == [sys.executable, "-m", "aifuzz.campaign"]
    assert cmd[cmd.index("--target") + 1] == "demo"
    assert cmd[cmd.index("--duration") + 1] == "1.5"
    assert cmd[cmd.index("--engines") + 1] == "libfuzzer,aflplusplus"
    assert "--fresh" in cmd
    assert cmd[cmd.index("--cov-sample") + 1] == "2.5"
    assert report_path == tmp_path / "work" / "campaign_report.json"
    cmd_tiny, _ = dist.build_campaign_command(
        {"target": "demo", "duration_sec": 0.1}, tmp_path / "work")
    assert float(cmd_tiny[cmd_tiny.index("--duration") + 1]) == pytest.approx(
        1.0 / 60.0, abs=1e-6)


def test_default_job_runner_reports_campaign_failure_without_clang(tmp_path):
    job = {"target": "definitely_missing_target_xyz", "duration_sec": 1,
           "engines": ["libfuzzer"], "params": {}}
    with pytest.raises(RuntimeError) as excinfo:
        dist.default_job_runner(job, tmp_path / "job")
    message = str(excinfo.value)
    assert "campaign exited with code" in message or "target not found" in message


def test_graceful_stop_and_closed_coordinator(tmp_path):
    coord = dist.Coordinator(str(tmp_path / "coord"), token="tok")
    coord.start()
    assert coord.is_running
    client = HttpClient(coord.url, token="tok")
    status, _body, _headers = get_json(client, "/api/v1/status")
    assert status == 200
    coord.stop()
    assert not coord.is_running
    coord.stop()
    with pytest.raises((urllib.error.URLError, ConnectionError, OSError)):
        client.request("GET", "/health", token=None)
    with pytest.raises(dist.CoordinatorAPIError) as excinfo:
        coord.get_status()
    assert excinfo.value.status == 503
    with dist.Coordinator(str(tmp_path / "coord2"), token="tok") as coord2:
        assert coord2.is_running
        status, _body, _headers = get_json(
            HttpClient(coord2.url, token="tok"), "/health", token=None)
        assert status == 200
    assert not coord2.is_running
