import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aifuzz import sarif  # noqa: E402


def _triage_report():
    return {
        "schema": "aifuzz.triage.v1",
        "aifuzz_version": "0.2.0",
        "target": "kv_config",
        "generated": "2026-12-20T00:00:00Z",
        "summary": {"artifacts_scanned": 2, "unique_bugs": 2},
        "bugs": [
            {
                "artifact": "/tmp/crashes/id-000001",
                "artifact_count": 2,
                "class": "asan-heap-buffer-overflow",
                "frames": ["fill_buffer fuzz_target.c:42", "apply_setting fuzz_target.c:65"],
                "stack_hash": "stackhash001",
                "dedup_key": "dedupkey001",
                "deterministic": True,
                "scope": {"ok": True, "verdict": "in_scope", "reason": "root frame in scope"},
                "root_cause": {
                    "function": "fill_buffer", "file": "fuzz_target.c", "line": 42,
                    "source_line": {"file": "fuzz_target.c", "line": 42, "text": "buf[i] = 1;"},
                },
                "severity_guess": {"severity": "high", "rationale": "memory write corruption"},
                "duplicate_of": None,
                "regression_of": None,
            },
            {
                "artifact": "/tmp/crashes/id-000002",
                "artifact_count": 1,
                "class": "asan-stack-overflow",
                "frames": ["recurse parser.c:9"],
                "stack_hash": "stackhash002",
                "dedup_key": "dedupkey002",
                "deterministic": True,
                "scope": {"ok": False, "verdict": "out_of_scope", "reason": "harness frame"},
                "root_cause": {"function": "recurse", "file": "parser.c", "line": 9},
                "severity_guess": {"severity": "medium", "rationale": "stack exhaustion"},
                "duplicate_of": {"id": "KNOWN-1"},
                "regression_of": None,
            },
        ],
    }


def _regression_report():
    return {
        "schema": "aifuzz.regression.v1",
        "aifuzz_version": "0.2.0",
        "target": "kv_config",
        "generated": "2026-12-20T00:00:00Z",
        "corpus_files": 4,
        "clean": 3,
        "crashes": [
            {
                "dedup_key": "regdedup001",
                "class": "asan-use-after-free",
                "stack_hash": "regstack001",
                "artifact": "/tmp/corpus/id-000010",
                "sha256": "a" * 64,
                "frames": ["use_value fuzz_target.c:88", "main fuzz_target.c:120"],
                "artifact_count": 1,
            }
        ],
        "unique_crashes": 1,
        "ok": False,
    }


def _verification_report(verified=True):
    return {
        "schema": "aifuzz.verification.v1",
        "aifuzz_version": "0.2.0",
        "generated": "2026-12-20T00:00:00Z",
        "verdict_id": "abc123",
        "claim": {"path": "/tmp/claim.json", "sha256": "b" * 64,
                  "data": {"type": "crash", "target": "kv_config",
                           "artifact": "/tmp/artifact.bin"}},
        "status": "verified" if verified else "rejected",
        "verified": verified,
        "verification_level": "L4" if verified else "L0",
        "level_name": "triaged" if verified else "unverified",
        "summary": ("verified asan-heap-buffer-overflow crash stackhash001 in kv_config"
                    if verified else "rejected: artifact does not reproduce a crash"),
        "observed": {
            "class": "asan-heap-buffer-overflow",
            "frames": ["fill_buffer fuzz_target.c:42"],
            "stack_hash": "stackhash001",
            "dedup_key": "dedupkey001",
            "deterministic": True,
            "sanitizer": "address",
            "scope": {"ok": True, "verdict": "in_scope"},
            "root_cause": {"function": "fill_buffer", "file": "fuzz_target.c", "line": 42,
                           "source_line": {"file": "fuzz_target.c", "line": 42, "text": "buf[i] = 1;"}},
            "severity_guess": {"severity": "high", "rationale": "memory write corruption"},
            "cross_check": {"attempted": True, "ok": True, "engine": "aflplusplus"},
        },
        "artifacts": {
            "original": {"path": "/tmp/artifact.bin", "sha256": "c" * 64, "size": 12},
            "verified": {"path": "/tmp/minimized.bin", "sha256": "d" * 64, "size": 4},
        },
    }


def _bisect_report(first_bad="0123456789abcdef0123456789abcdef01234567"):
    return {
        "schema": "aifuzz.bisect.v1",
        "aifuzz_version": "0.2.0",
        "target": "kv_config",
        "repo": "/tmp/repo",
        "artifact": "/tmp/crash.bin",
        "good": "1111111111111111111111111111111111111111",
        "bad": "2222222222222222222222222222222222222222",
        "generated": "2026-12-20T00:00:00Z",
        "ok": bool(first_bad),
        "first_bad": first_bad,
        "first_bad_info": (first_bad + "\nDev\ndate\nbreak parser") if first_bad else None,
        "error": None if first_bad else "bisect inconclusive",
    }


def _assert_sarif_shape(doc):
    assert set(doc) == {"$schema", "version", "runs"}
    assert doc["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert doc["version"] == "2.1.0"
    assert len(doc["runs"]) == 1
    run = doc["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "AIFuzz"
    assert driver["version"] == "0.2.0"
    assert isinstance(driver["rules"], list)
    assert isinstance(run["results"], list)
    assert isinstance(run["properties"], dict)
    for result in run["results"]:
        assert result["level"] in ("error", "warning", "note", "none")
        assert result["message"]["text"]
        assert result["locations"]
        loc = result["locations"][0]["physicalLocation"]
        assert "uri" in loc["artifactLocation"]
        assert result["ruleId"] in {r["id"] for r in driver["rules"]}


def test_triage_sarif():
    doc = sarif.to_sarif(_triage_report())
    _assert_sarif_shape(doc)
    run = doc["runs"][0]
    results = run["results"]
    assert len(results) == 2
    assert [r["ruleId"] for r in results] == [
        "asan-heap-buffer-overflow", "asan-stack-overflow"]
    assert [r["id"] for r in run["tool"]["driver"]["rules"]] == [
        "asan-heap-buffer-overflow", "asan-stack-overflow"]
    for rule in run["tool"]["driver"]["rules"]:
        assert rule["shortDescription"]["text"]

    first, second = results
    assert first["level"] == "error"
    assert first["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == \
        "/tmp/crashes/id-000001"
    assert first["locations"][0]["physicalLocation"]["region"]["startLine"] == 42
    assert first["partialFingerprints"] == {
        "aifuzzStackHash/v1": "stackhash001",
        "aifuzzDedupKey/v1": "dedupkey001",
    }
    assert first["properties"]["status"] == "new"
    assert first["properties"]["scope"] == "in_scope"
    assert first["properties"]["severity"] == "high"
    assert first["properties"]["artifact_count"] == 2

    assert second["level"] == "warning"
    assert second["locations"][0]["physicalLocation"]["region"]["startLine"] == 9
    assert second["properties"]["status"] == "duplicate"
    assert second["properties"]["scope"] == "out_of_scope"
    assert run["properties"]["schema"] == "aifuzz.triage.v1"
    assert run["properties"]["target"] == "kv_config"


def test_triage_empty_bugs_has_zero_results():
    rep = _triage_report()
    rep["bugs"] = []
    doc = sarif.to_sarif(rep)
    _assert_sarif_shape(doc)
    assert doc["runs"][0]["results"] == []
    assert doc["runs"][0]["tool"]["driver"]["rules"] == []


def test_regression_sarif():
    doc = sarif.to_sarif(_regression_report())
    _assert_sarif_shape(doc)
    results = doc["runs"][0]["results"]
    assert len(results) == 1
    r = results[0]
    assert r["ruleId"] == "asan-use-after-free"
    assert r["level"] == "warning"
    assert r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == \
        "/tmp/corpus/id-000010"
    assert r["locations"][0]["physicalLocation"]["region"]["startLine"] == 88
    assert r["partialFingerprints"] == {
        "aifuzzStackHash/v1": "regstack001",
        "aifuzzDedupKey/v1": "regdedup001",
    }
    assert r["properties"]["status"] == "regression"
    assert r["properties"]["artifact_count"] == 1

    rep = _regression_report()
    rep["crashes"] = []
    doc = sarif.to_sarif(rep)
    _assert_sarif_shape(doc)
    assert doc["runs"][0]["results"] == []


def test_verification_sarif_verified_and_rejected():
    doc = sarif.to_sarif(_verification_report(verified=True))
    _assert_sarif_shape(doc)
    results = doc["runs"][0]["results"]
    assert len(results) == 1
    r = results[0]
    assert r["ruleId"] == "aifuzz-verification"
    assert r["level"] == "error"
    assert "verified" in r["message"]["text"]
    assert r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == \
        "/tmp/minimized.bin"
    assert r["locations"][0]["physicalLocation"]["region"]["startLine"] == 42
    assert r["partialFingerprints"] == {
        "aifuzzStackHash/v1": "stackhash001",
        "aifuzzDedupKey/v1": "dedupkey001",
    }
    assert r["properties"]["status"] == "verified"
    assert r["properties"]["verification_level"] == "L4"
    assert r["properties"]["engine"] == "aflplusplus"

    rejected = _verification_report(verified=False)
    rejected["artifacts"] = {}
    doc = sarif.to_sarif(rejected)
    _assert_sarif_shape(doc)
    r = doc["runs"][0]["results"][0]
    assert r["ruleId"] == "aifuzz-verification"
    assert r["level"] == "warning"
    # Falls back to the claim's artifact path when verdict artifacts are absent.
    assert r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == \
        "/tmp/artifact.bin"


def test_bisect_sarif():
    rep = _bisect_report()
    doc = sarif.to_sarif(rep)
    _assert_sarif_shape(doc)
    results = doc["runs"][0]["results"]
    assert len(results) == 1
    r = results[0]
    assert r["ruleId"] == "aifuzz-bisect"
    assert r["level"] == "error"
    assert rep["first_bad"] in r["message"]["text"]
    assert r["properties"]["first_bad"] == rep["first_bad"]
    assert r["properties"]["status"] == "found"
    assert r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == \
        "/tmp/crash.bin"
    assert "partialFingerprints" not in r

    inconclusive = _bisect_report(first_bad=None)
    doc = sarif.to_sarif(inconclusive)
    _assert_sarif_shape(doc)
    r = doc["runs"][0]["results"][0]
    assert r["ruleId"] == "aifuzz-bisect"
    assert r["level"] == "warning"
    assert r["properties"].get("first_bad") is None
    assert "inconclusive" in r["message"]["text"]


def test_sarif_region_columns_and_uri_normalization():
    doc = sarif.to_sarif(_triage_report())
    region = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]
    assert region["startColumn"] == 1 and region["endColumn"] == 2
    assert region["endColumn"] > region["startColumn"]
    assert sarif._artifact_uri("C:\\repo\\src\\a.c") == "file:///C:/repo/src/a.c"
    assert sarif._artifact_uri("") == "aifuzz://unknown"
    assert sarif._artifact_uri("/tmp/a b.c") == "/tmp/a%20b.c"
    loc = sarif._location("C:\\repo\\src\\a.c", 7)[0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "file:///C:/repo/src/a.c"


def test_validator_and_campaign_reports_to_sarif():
    validator_report = {
        "schema_version": "1.0",
        "generated": "2026-12-20T00:00:00Z",
        "summary": {"pass": 1, "fail": 1, "skip": 0, "exit_code": 1},
        "targets": [
            {"name": "good", "path": "/tmp/good", "status": "pass",
             "results": [{"engine": "libfuzzer", "sanitizer": "address",
                          "status": "pass", "reason": ""}]},
            {"name": "bad", "path": "/tmp/bad", "status": "fail",
             "results": [{"engine": "libfuzzer", "sanitizer": "address",
                          "status": "fail", "reason": "smoke failed"}]},
        ],
    }
    doc = sarif.to_sarif(validator_report)
    _assert_sarif_shape(doc)
    run = doc["runs"][0]
    assert run["properties"]["schema"] == sarif.VALIDATOR_SCHEMA
    assert [r["ruleId"] for r in run["results"]] == ["aifuzz-validator", "aifuzz-validator"]
    assert [r["level"] for r in run["results"]] == ["note", "error"]
    assert "smoke failed" in run["results"][1]["message"]["text"]

    campaign_report = {
        "campaign": {"target": "kv_config", "run_id": "r1", "duration_min": 5},
        "unique_bugs": [{
            "class": "asan-heap-buffer-overflow", "artifact": "/tmp/crash",
            "stack_hash": "stack1", "dedup_key": "dedup1", "engine": "libfuzzer",
            "artifact_count": 2, "top_frames": ["fill_buffer fuzz_target.c:42"],
        }],
    }
    doc2 = sarif.to_sarif(campaign_report)
    _assert_sarif_shape(doc2)
    r2 = doc2["runs"][0]["results"][0]
    assert r2["ruleId"] == "asan-heap-buffer-overflow"
    assert r2["level"] == "error"
    assert r2["locations"][0]["physicalLocation"]["region"]["startLine"] == 42
    assert doc2["runs"][0]["properties"]["schema"] == sarif.CAMPAIGN_SCHEMA
    assert doc2["runs"][0]["properties"]["target"] == "kv_config"


def test_invalid_schema_and_non_dict_raise_value_error():
    with pytest.raises(ValueError):
        sarif.to_sarif({"schema": "aifuzz.unknown.v9"})
    with pytest.raises(ValueError):
        sarif.to_sarif({})
    with pytest.raises(ValueError):
        sarif.to_sarif(["not", "a", "dict"])
    with pytest.raises(ValueError):
        sarif.to_sarif(None)


def test_render_sarif_is_deterministic_json():
    rep = _triage_report()
    first = sarif.render_sarif(rep)
    second = sarif.render_sarif(rep)
    assert first == second
    parsed = json.loads(first)
    assert parsed == sarif.to_sarif(rep)
    assert "\n  " in first  # pretty-printed with indent=2
