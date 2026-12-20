"""SARIF 2.1.0 export for AIFuzz triage, regression, verification and bisect reports.

The exporter is a pure function over report dictionaries: it never reads files,
runs commands, or mutates its input. Output ordering follows report ordering, so
serializing the same report twice yields identical JSON.
"""
from __future__ import annotations

import json
import re
from urllib.parse import quote

from . import scope as scope_mod

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

TRIAGE_SCHEMA = "aifuzz.triage.v1"
REGRESSION_SCHEMA = "aifuzz.regression.v1"
VERIFICATION_SCHEMA = "aifuzz.verification.v1"
BISECT_SCHEMA = "aifuzz.bisect.v1"
VALIDATOR_SCHEMA = "aifuzz.validator.v1"
CAMPAIGN_SCHEMA = "aifuzz.campaign.v1"

SUPPORTED_SCHEMAS = {
    TRIAGE_SCHEMA,
    REGRESSION_SCHEMA,
    VERIFICATION_SCHEMA,
    BISECT_SCHEMA,
    VALIDATOR_SCHEMA,
    CAMPAIGN_SCHEMA,
}

_VERIFICATION_RULE = "aifuzz-verification"
_BISECT_RULE = "aifuzz-bisect"
_VALIDATOR_RULE = "aifuzz-validator"
_LINE_RE = re.compile(r":(\d+)\b")
_UNKNOWN_URI = "aifuzz://unknown"


def _positive_int(value):
    if isinstance(value, bool) or value is None:
        return None
    try:
        n = int(value)
    except (TypeError, ValueError):
        return None
    return n if n > 0 else None


def _frame_line(frame):
    if not frame:
        return None
    try:
        parsed = scope_mod.parse_frame(frame)
    except Exception:  # noqa: BLE001 - defensive against odd frame strings
        parsed = {}
    line = _positive_int(parsed.get("line"))
    if line:
        return line
    m = _LINE_RE.search(str(frame))
    return _positive_int(m.group(1)) if m else None


def _first_frame_line(frames):
    for frame in frames or []:
        line = _frame_line(frame)
        if line:
            return line
    return None


def _root_cause_line(root_cause):
    if not isinstance(root_cause, dict):
        return None
    line = _positive_int(root_cause.get("line"))
    if line:
        return line
    src = root_cause.get("source_line")
    if isinstance(src, dict):
        return _positive_int(src.get("line"))
    return None


def _artifact_uri(artifact):
    """Normalize an artifact path into a non-empty SARIF URI reference.

    POSIX absolute paths are already valid path-absolute URI references and are
    kept (percent-encoded where needed). Windows drive paths become file:///C:/...
    Relative paths are normalized to forward slashes. Missing artifacts map to a
    synthetic aifuzz://unknown URI so locations remain valid.
    """
    s = str(artifact or "").strip()
    if not s:
        return _UNKNOWN_URI
    s = s.replace("\\", "/")
    if "://" in s:
        return s
    if re.match(r"^[A-Za-z]:/", s):
        return "file:///" + quote(s, safe="/:")
    if s.startswith("/"):
        return quote(s, safe="/:")
    return quote(s, safe="/:@!$&'()*+,;=-._~")


def _location(artifact, start_line=None):
    physical = {"artifactLocation": {"uri": _artifact_uri(artifact)}}
    if start_line:
        line = max(1, int(start_line))
        # SARIF 2.1.0 requires endColumn > startColumn when both are on the same
        # line; crash frames only carry line numbers, so use a 1-char region.
        physical["region"] = {"startLine": line, "endLine": line,
                              "startColumn": 1, "endColumn": 2}
    return [{"physicalLocation": physical}]


def _fingerprints(stack_hash=None, dedup_key=None):
    out = {}
    if isinstance(stack_hash, str) and stack_hash:
        out["aifuzzStackHash/v1"] = stack_hash
    if isinstance(dedup_key, str) and dedup_key:
        out["aifuzzDedupKey/v1"] = dedup_key
    return out


def _compact(mapping):
    return {k: v for k, v in mapping.items() if v is not None}


def _result(rule_id, level, message, locations, fingerprints=None, properties=None):
    result = {
        "ruleId": rule_id,
        "level": level,
        "message": {"text": message},
        "locations": locations,
    }
    if fingerprints:
        result["partialFingerprints"] = fingerprints
    if properties:
        result["properties"] = _compact(properties)
    return result


def _known_id(value):
    if isinstance(value, dict):
        return value.get("id")
    return value


def _triage_results(report):
    target = report.get("target") or ""
    results = []
    for bug in report.get("bugs") or []:
        if not isinstance(bug, dict):
            continue
        cls = str(bug.get("class") or "unknown")
        scope = bug.get("scope") if isinstance(bug.get("scope"), dict) else {}
        scope_ok = bool(scope.get("ok")) if "ok" in scope else None
        scope_verdict = scope.get("verdict") or ("in_scope" if scope_ok else None)
        dup = bug.get("duplicate_of")
        reg = bug.get("regression_of")
        sev_guess = bug.get("severity_guess")
        sev = sev_guess.get("severity") if isinstance(sev_guess, dict) else None

        if dup or reg:
            level = "warning"
        elif scope_ok is True:
            level = "error"
        elif scope_ok is False:
            level = "warning"
        elif str(sev or "").lower() == "high":
            level = "error"
        else:
            level = "warning"

        if dup:
            status = "duplicate"
        elif reg:
            status = "regression"
        else:
            status = "new"

        parts = [cls]
        if target:
            parts.append("in %s" % target)
        if scope_verdict:
            parts.append("scope=%s" % scope_verdict)
        if sev:
            parts.append("severity=%s" % sev)
        if bug.get("artifact_count") is not None:
            parts.append("artifacts=%s" % bug.get("artifact_count"))
        if dup:
            parts.append("duplicate_of=%s" % _known_id(dup))
        if reg:
            parts.append("regression_of=%s" % _known_id(reg))
        message = "; ".join(parts)

        root_cause = bug.get("root_cause") if isinstance(bug.get("root_cause"), dict) else {}
        start_line = (_root_cause_line(root_cause)
                      or _first_frame_line(bug.get("frames")))
        artifact = bug.get("artifact") or ""
        props = {
            "schema": TRIAGE_SCHEMA,
            "status": status,
            "scope": scope_verdict,
            "in_scope": scope_ok,
            "severity": sev,
            "class": cls,
            "engine": "libfuzzer",
            "artifact_count": bug.get("artifact_count"),
            "deterministic": bug.get("deterministic"),
            "target": target or None,
            "dedup_key": bug.get("dedup_key"),
        }
        results.append(_result(
            cls, level, message, _location(artifact, start_line),
            _fingerprints(bug.get("stack_hash"), bug.get("dedup_key")), props))
    return results


def _regression_results(report):
    target = report.get("target") or ""
    results = []
    for crash in report.get("crashes") or []:
        if not isinstance(crash, dict):
            continue
        cls = str(crash.get("class") or "unknown")
        parts = ["regression:", cls]
        if target:
            parts.append("in %s" % target)
        if crash.get("artifact_count") is not None:
            parts.append("artifacts=%s" % crash.get("artifact_count"))
        message = " ".join(parts)
        start_line = _first_frame_line(crash.get("frames"))
        artifact = crash.get("artifact") or ""
        props = {
            "schema": REGRESSION_SCHEMA,
            "status": "regression",
            "class": cls,
            "artifact_count": crash.get("artifact_count"),
            "target": target or None,
            "dedup_key": crash.get("dedup_key"),
        }
        results.append(_result(
            cls, "warning", message, _location(artifact, start_line),
            _fingerprints(crash.get("stack_hash"), crash.get("dedup_key")), props))
    return results


def _verdict_artifact(report):
    artifacts = report.get("artifacts") if isinstance(report.get("artifacts"), dict) else {}
    for key in ("verified", "original"):
        entry = artifacts.get(key)
        if isinstance(entry, dict) and entry.get("path"):
            return entry["path"]
    claim = report.get("claim") if isinstance(report.get("claim"), dict) else {}
    data = claim.get("data") if isinstance(claim.get("data"), dict) else {}
    return data.get("artifact") or ""


def _verdict_target(report):
    claim = report.get("claim") if isinstance(report.get("claim"), dict) else {}
    data = claim.get("data") if isinstance(claim.get("data"), dict) else {}
    if data.get("target"):
        return data.get("target")
    prov = report.get("provenance") if isinstance(report.get("provenance"), dict) else {}
    tgt = prov.get("target") if isinstance(prov.get("target"), dict) else {}
    return tgt.get("name")


def _verification_results(report):
    status = report.get("status") or "error"
    verified = bool(report.get("verified")) or status == "verified"
    level = "error" if verified else "warning"
    message = report.get("summary") or ("verification %s" % status)
    observed = report.get("observed") if isinstance(report.get("observed"), dict) else {}
    root_cause = observed.get("root_cause") if isinstance(observed.get("root_cause"), dict) else {}
    start_line = (_root_cause_line(root_cause)
                  or _first_frame_line(observed.get("frames")))
    scope = observed.get("scope") if isinstance(observed.get("scope"), dict) else {}
    sev_guess = observed.get("severity_guess")
    sev = sev_guess.get("severity") if isinstance(sev_guess, dict) else None
    cross = observed.get("cross_check") if isinstance(observed.get("cross_check"), dict) else {}
    claim = report.get("claim") if isinstance(report.get("claim"), dict) else {}
    data = claim.get("data") if isinstance(claim.get("data"), dict) else {}
    props = {
        "schema": VERIFICATION_SCHEMA,
        "status": status,
        "verified": verified,
        "verification_level": report.get("verification_level"),
        "level_name": report.get("level_name"),
        "claim_type": data.get("type"),
        "class": observed.get("class"),
        "deterministic": observed.get("deterministic"),
        "scope": scope.get("verdict"),
        "severity": sev,
        "sanitizer": observed.get("sanitizer"),
        "engine": cross.get("engine"),
        "target": _verdict_target(report),
        "dedup_key": observed.get("dedup_key"),
    }
    return [_result(
        _VERIFICATION_RULE, level, message,
        _location(_verdict_artifact(report), start_line),
        _fingerprints(observed.get("stack_hash"), observed.get("dedup_key")), props)]


def _bisect_results(report):
    target = report.get("target") or ""
    first_bad = report.get("first_bad")
    ok = bool(report.get("ok")) or bool(first_bad)
    level = "error" if first_bad else "warning"
    if first_bad:
        message = "first bad commit %s for %s" % (first_bad, target or "target")
    else:
        message = "bisect inconclusive for %s" % (target or "target")
        if report.get("error"):
            message += ": %s" % report.get("error")
    props = {
        "schema": BISECT_SCHEMA,
        "status": "found" if first_bad else "inconclusive",
        "ok": ok,
        "first_bad": first_bad,
        "first_bad_info": report.get("first_bad_info"),
        "good": report.get("good"),
        "bad": report.get("bad"),
        "target": target or None,
        "repo": report.get("repo"),
        "artifact": report.get("artifact"),
        "error": report.get("error"),
    }
    return [_result(
        _BISECT_RULE, level, message,
        _location(report.get("artifact") or ""),
        _fingerprints(report.get("stack_hash"), report.get("dedup_key")), props)]


def _validator_results(report):
    results = []
    for target in report.get("targets") or []:
        if not isinstance(target, dict):
            continue
        name = str(target.get("name") or "unknown")
        rows = target.get("results")
        if not isinstance(rows, list) or not rows:
            rows = [{"engine": None, "sanitizer": None,
                     "status": target.get("status"), "reason": target.get("reason")}]
        for row in rows:
            if not isinstance(row, dict):
                continue
            status = str(row.get("status") or target.get("status") or "unknown")
            level = {"fail": "error", "skip": "warning",
                     "pass": "note"}.get(status.lower(), "warning")
            engine = row.get("engine")
            sanitizer = row.get("sanitizer")
            msg = "validator target=%s" % name
            if engine:
                msg += " engine=%s" % engine
            if sanitizer:
                msg += " sanitizer=%s" % sanitizer
            msg += " status=%s" % status
            reason = row.get("reason") or target.get("reason")
            if reason:
                msg += ": %s" % reason
            props = {
                "schema": VALIDATOR_SCHEMA,
                "target": name,
                "status": status,
                "engine": engine,
                "sanitizer": sanitizer,
                "coverage": row.get("coverage") or target.get("coverage"),
            }
            results.append(_result(
                _VALIDATOR_RULE, level, msg,
                _location(target.get("path") or target.get("target_dir") or ""),
                None, props))
    return results


def _campaign_results(report):
    campaign = report.get("campaign") if isinstance(report.get("campaign"), dict) else {}
    target = campaign.get("target") or report.get("target") or ""
    results = []
    for bug in report.get("unique_bugs") or []:
        if not isinstance(bug, dict):
            continue
        cls = str(bug.get("class") or "unknown")
        parts = [cls]
        if target:
            parts.append("in %s" % target)
        if bug.get("engine"):
            parts.append("engine=%s" % bug.get("engine"))
        if bug.get("artifact_count") is not None:
            parts.append("artifacts=%s" % bug.get("artifact_count"))
        props = {
            "schema": CAMPAIGN_SCHEMA,
            "target": target or None,
            "status": "new",
            "class": cls,
            "engine": bug.get("engine"),
            "artifact_count": bug.get("artifact_count"),
            "dedup_key": bug.get("dedup_key"),
        }
        results.append(_result(
            cls, "error", "; ".join(parts),
            _location(bug.get("artifact") or "", _first_frame_line(bug.get("top_frames"))),
            _fingerprints(bug.get("stack_hash"), bug.get("dedup_key")), props))
    return results


def _run_properties(report, schema):
    props = {"schema": schema}
    target = report.get("target")
    if not target and schema == VERIFICATION_SCHEMA:
        target = _verdict_target(report)
    if target:
        props["target"] = target
    if report.get("generated"):
        props["generated"] = report.get("generated")
    if schema == TRIAGE_SCHEMA and isinstance(report.get("summary"), dict):
        props["summary"] = report.get("summary")
    elif schema == REGRESSION_SCHEMA:
        props.update(_compact({
            "ok": report.get("ok"),
            "clean": report.get("clean"),
            "unique_crashes": report.get("unique_crashes"),
            "corpus_files": report.get("corpus_files"),
            "truncated": report.get("truncated"),
        }))
    elif schema == VERIFICATION_SCHEMA:
        props.update(_compact({
            "status": report.get("status"),
            "verified": report.get("verified"),
            "verification_level": report.get("verification_level"),
        }))
    elif schema == BISECT_SCHEMA:
        props.update(_compact({
            "ok": report.get("ok"),
            "first_bad": report.get("first_bad"),
        }))
    elif schema == VALIDATOR_SCHEMA:
        if isinstance(report.get("summary"), dict):
            props["summary"] = report.get("summary")
        if report.get("run_id"):
            props["run_id"] = report.get("run_id")
    elif schema == CAMPAIGN_SCHEMA:
        campaign = report.get("campaign") if isinstance(report.get("campaign"), dict) else {}
        if campaign.get("target") and not props.get("target"):
            props["target"] = campaign.get("target")
        if campaign.get("run_id"):
            props["run_id"] = campaign.get("run_id")
        if campaign.get("duration_min") is not None:
            props["duration_min"] = campaign.get("duration_min")
    return _compact(props)


def _rule_description(rule_id):
    if rule_id == _VERIFICATION_RULE:
        return "AIFuzz independent verification verdict"
    if rule_id == _BISECT_RULE:
        return "AIFuzz regression bisect result"
    if rule_id == _VALIDATOR_RULE:
        return "AIFuzz harness validator lane result"
    return "AIFuzz crash class: %s" % rule_id


def _resolve_schema(report):
    schema = report.get("schema")
    if schema in SUPPORTED_SCHEMAS:
        return schema
    if schema is None and isinstance(report.get("targets"), list):
        return VALIDATOR_SCHEMA
    if schema is None and isinstance(report.get("campaign"), dict):
        return CAMPAIGN_SCHEMA
    return schema


def to_sarif(report):
    """Convert an AIFuzz report dict into a SARIF 2.1.0 document.

    Supports triage, regression, verification, bisect, validator and campaign
    reports. Raises ValueError for non-dict input or an unsupported schema.
    """
    if not isinstance(report, dict):
        raise ValueError("report must be a dict, got %s" % type(report).__name__)
    schema = _resolve_schema(report)
    if schema not in SUPPORTED_SCHEMAS:
        raise ValueError("unsupported report schema: %r" % (schema,))

    if schema == TRIAGE_SCHEMA:
        results = _triage_results(report)
    elif schema == REGRESSION_SCHEMA:
        results = _regression_results(report)
    elif schema == VERIFICATION_SCHEMA:
        results = _verification_results(report)
    elif schema == VALIDATOR_SCHEMA:
        results = _validator_results(report)
    elif schema == CAMPAIGN_SCHEMA:
        results = _campaign_results(report)
    else:
        results = _bisect_results(report)

    rule_ids = sorted({r["ruleId"] for r in results})
    rules = [{"id": rid, "shortDescription": {"text": _rule_description(rid)}}
             for rid in rule_ids]
    version = report.get("aifuzz_version") or "0.2.0"
    run = {
        "tool": {"driver": {"name": "AIFuzz", "version": str(version), "rules": rules}},
        "results": results,
        "properties": _run_properties(report, schema),
    }
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [run],
    }


def render_sarif(report):
    """Render a report as pretty-printed SARIF 2.1.0 JSON."""
    return json.dumps(to_sarif(report), indent=2)
