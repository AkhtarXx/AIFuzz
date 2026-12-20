"""AIFuzz MCP server (stdio, JSON-RPC 2.0, newline-delimited).

Exposes the agent harness as tools so any MCP-capable coding agent can:
  * ask where to look / where not to look (scope map)
  * validate a harness with the full gate suite
  * submit a bug/coverage claim for independent verification
  * triage crash artifacts
  * read the latest validator report

stdout is protocol-only; all logging goes to stderr.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from . import __version__
from . import scope as scope_mod
from . import triage as triage_mod
from . import validator as hc
from . import verify as verify_mod
from .common import ROOT, find_target_dir, list_target_dirs, load_yaml_file

PROTOCOL_VERSION = "2025-06-18"

INSTRUCTIONS = (
    "AIFuzz is a verification-first fuzzing harness. Workflow: (1) call aifuzz_scope or "
    "aifuzz_agent_guidance to learn where to look and where NOT to look; (2) only claim bugs "
    "in in-scope functions; (3) submit every crash finding as an aifuzz.claim.v1 object via "
    "aifuzz_verify_claim and only report findings whose verdict status is 'verified'. "
    "The verifier rebuilds from source, replays deterministically, minimizes, cross-checks "
    "with an independent engine build, scope-checks frames and dedupes known bugs. "
    "Self-reported evidence without a verified verdict must not be treated as a finding."
)

TOOLS = [
    {
        "name": "aifuzz_list_targets",
        "description": "List fuzz targets in the AIFuzz repo with engines, sanitizers, and expected_crash flag.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "aifuzz_scope",
        "description": "Return the scope map for a target: ranked unreached in-scope functions (where to look), already covered functions, out-of-scope rules with reasons (where NOT to look), entry points and oracles.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "refresh": {"type": "boolean", "description": "recompute coverage-backed scope map"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200},
            },
            "required": ["target"],
            "additionalProperties": False,
        },
    },
    {
        "name": "aifuzz_agent_guidance",
        "description": "Compact prompt-ready guidance for an AI agent: where to look, where not to look, oracles, and the claim/verification contract.",
        "inputSchema": {
            "type": "object",
            "properties": {"target": {"type": "string"}},
            "required": ["target"],
            "additionalProperties": False,
        },
    },
    {
        "name": "aifuzz_scope_check",
        "description": "Check whether crash stack frames belong to in-scope code for a target.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "frames": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["target", "frames"],
            "additionalProperties": False,
        },
    },
    {
        "name": "aifuzz_verify_claim",
        "description": "Independently verify an aifuzz.claim.v1 crash or coverage claim. Returns a verdict with status verified|rejected|out_of_scope|duplicate|error and verification level L0-L4.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "claim": {"type": "object", "description": "aifuzz.claim.v1 claim object"},
                "claim_path": {"type": "string", "description": "path to a claim JSON file (alternative to claim)"},
                "replays": {"type": "integer", "minimum": 3, "maximum": 25,
                            "description": "replay count; policy minimum is 3 (default 5)"},
                "workdir": {"type": "string"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "aifuzz_triage",
        "description": "Triage crash artifacts for a target: replay, classify, minimize, dedupe by stack hash, scope-check and report.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "artifacts_dir": {"type": "string"},
                "minimize": {"type": "boolean"},
                "max_artifacts": {"type": "integer", "minimum": 1, "maximum": 500},
                "sanitizer": {"enum": ["auto", "address", "undefined", "python"]},
            },
            "required": ["target", "artifacts_dir"],
            "additionalProperties": False,
        },
    },
    {
        "name": "aifuzz_validate",
        "description": "Run the full AIFuzz validator (build, smoke, speed, stability, crash-hunt, lint, coverage) on a target and return the summary. May take minutes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "engines": {"type": "array", "items": {"type": "string"}},
                "sanitizers": {"type": "array", "items": {"type": "string"}},
                "crash_timeout": {"type": "integer", "minimum": 1, "maximum": 3600},
                "smoke_box": {"type": "integer", "minimum": 1, "maximum": 3600},
                "skip_crash_hunt": {"type": "boolean"},
            },
            "required": ["target"],
            "additionalProperties": False,
        },
    },
    {
        "name": "aifuzz_last_report",
        "description": "Return the summary of the latest validator report at ~/.aifuzz/work/report.json.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
]


def _log(msg):
    sys.stderr.write("[aifuzz-mcp] %s\n" % msg)
    sys.stderr.flush()


def _target_summary(target_dir):
    try:
        m = hc.load_manifest(target_dir)
    except Exception as e:  # noqa: BLE001
        return {"name": target_dir.name, "path": str(target_dir), "error": str(e)}
    fuzz = m.get("fuzz", {})
    return {
        "name": m["name"], "path": str(target_dir), "description": m.get("description", ""),
        "language": m.get("language"), "engines": m.get("engines", []),
        "sanitizers": m.get("sanitizers", []),
        "expected_crash": bool(fuzz.get("expected_crash", False)),
        "tags": m.get("tags", []),
        "has_scope": (target_dir / scope_mod.SCOPE_FILE).is_file(),
    }


def tool_list_targets(args):
    return {"targets": [_target_summary(d) for d in list_target_dirs()]}


def tool_scope(args):
    smap, _ = scope_mod.generate_scope_map(
        args["target"], refresh=bool(args.get("refresh", False)),
        limit=args.get("limit"))
    return smap


def tool_agent_guidance(args):
    smap, _ = scope_mod.generate_scope_map(args["target"], limit=15)
    guidance = scope_mod.render_scope_prompt(smap, max_items=15)
    claim_contract = (
        "\nCLAIM CONTRACT (aifuzz.claim.v1):\n"
        '{"schema":"aifuzz.claim.v1","type":"crash","target":"<name>",'
        '"artifact":"<path>","artifact_sha256":"<optional>",'
        '"claimed_class":"asan-...","claimed_stack_hash":"<optional>",'
        '"claimed_frames":["<top frame>"]}\n'
        "Submit claims to aifuzz_verify_claim. Only status=verified counts as a finding. "
        "Out-of-scope, duplicate, non-deterministic, OOM/timeout/leak artifacts are rejected."
    )
    return {"target": smap.get("target"), "guidance": guidance + claim_contract,
            "summary": smap.get("summary"), "look_here": smap.get("look_here", [])[:15],
            "do_not_look": smap.get("do_not_look", [])}


def tool_scope_check(args):
    return scope_mod.scope_check_target(args["target"], args.get("frames") or [])


def tool_verify_claim(args):
    opts = verify_mod.VerifyOptions(
        workdir=args.get("workdir"),
        replays=max(verify_mod.MIN_REPLAYS, int(args.get("replays", 5))),
    )
    if args.get("claim_path"):
        path = Path(args["claim_path"])
        if not path.is_absolute():
            path = Path.cwd() / path
        return verify_mod.verify_claim_file(path, opts)
    if isinstance(args.get("claim"), dict):
        return verify_mod.verify_claim_data(args["claim"], base_dir=os.getcwd(), opts=opts)
    raise ValueError("either claim or claim_path is required")


def tool_triage(args):
    rep = triage_mod.triage_artifacts(
        args["target"], [args["artifacts_dir"]],
        minimize=bool(args.get("minimize", True)),
        max_artifacts=int(args.get("max_artifacts", 50)),
        sanitizer=args.get("sanitizer", "auto"))
    return rep


def tool_validate(args):
    target_dir = find_target_dir(args["target"])
    if target_dir is None:
        raise ValueError("target not found: %s" % args["target"])
    work = Path.home() / ".aifuzz" / "mcp-validate"
    work.mkdir(parents=True, exist_ok=True)
    report_path = work / ("%s-report.json" % args["target"])
    cmd = [sys.executable, "-m", "aifuzz", "check", "--target", args["target"],
           "--workdir", str(work), "--json", str(report_path)]
    if args.get("engines"):
        cmd += ["--engines", ",".join(args["engines"])]
    if args.get("sanitizers"):
        cmd += ["--sanitizers", ",".join(args["sanitizers"])]
    if args.get("crash_timeout") is not None:
        cmd += ["--crash-timeout", str(int(args["crash_timeout"]))]
    if args.get("smoke_box") is not None:
        cmd += ["--smoke-box", str(int(args["smoke_box"]))]
    if args.get("skip_crash_hunt"):
        cmd += ["--skip-crash-hunt"]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    r = subprocess.run(cmd, cwd=str(ROOT), env=env, capture_output=True, text=True,
                       timeout=3600)
    out = {"exit_code": r.returncode, "report_path": str(report_path)}
    if report_path.is_file():
        rep = json.loads(report_path.read_text(encoding="utf-8"))
        out["summary"] = rep.get("summary")
        out["targets"] = [{"name": t.get("name"), "status": t.get("status"),
                           "reason": t.get("reason"),
                           "coverage": t.get("coverage"),
                           "results": [{"engine": x.get("engine"),
                                        "sanitizer": x.get("sanitizer"),
                                        "status": x.get("status"),
                                        "reason": x.get("reason"),
                                        "gates": {k: {kk: vv for kk, vv in v.items()
                                                      if kk in ("ok", "found", "exec_per_sec",
                                                                "unique_bugs", "crash_class")}
                                                  for k, v in (x.get("gates") or {}).items()
                                                  if isinstance(v, dict)}}
                                       for x in t.get("results", [])]}
                          for t in rep.get("targets", [])]
    else:
        out["stderr_tail"] = (r.stderr or "")[-1000:]
        out["stdout_tail"] = (r.stdout or "")[-1000:]
    return out


def tool_last_report(args):
    p = Path.home() / ".aifuzz" / "work" / "report.json"
    if not p.is_file():
        return {"error": "no validator report found at %s" % p}
    rep = json.loads(p.read_text(encoding="utf-8"))
    return {"path": str(p), "run_id": rep.get("run_id"), "generated": rep.get("generated"),
            "summary": rep.get("summary"), "engines_available": rep.get("engines_available"),
            "targets": [{"name": t.get("name"), "status": t.get("status"),
                         "coverage": t.get("coverage"),
                         "results": [{"engine": r.get("engine"), "sanitizer": r.get("sanitizer"),
                                      "status": r.get("status"), "reason": r.get("reason")}
                                     for r in t.get("results", [])]}
                        for t in rep.get("targets", [])]}


TOOL_HANDLERS = {
    "aifuzz_list_targets": tool_list_targets,
    "aifuzz_scope": tool_scope,
    "aifuzz_agent_guidance": tool_agent_guidance,
    "aifuzz_scope_check": tool_scope_check,
    "aifuzz_verify_claim": tool_verify_claim,
    "aifuzz_triage": tool_triage,
    "aifuzz_validate": tool_validate,
    "aifuzz_last_report": tool_last_report,
}


def _tool_result(text, is_error=False):
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


def handle_message(msg):
    """Handle one JSON-RPC message; return a response dict or None for notifications."""
    if not isinstance(msg, dict):
        return {"jsonrpc": "2.0", "id": None,
                "error": {"code": -32600, "message": "invalid request"}}
    method = msg.get("method")
    mid = msg.get("id")
    if not isinstance(method, str):
        return {"jsonrpc": "2.0", "id": mid if mid is not None else None,
                "error": {"code": -32600, "message": "invalid request: method must be a string"}}
    params = msg.get("params")
    if params is None:
        params = {}
    if not isinstance(params, dict):
        return {"jsonrpc": "2.0", "id": mid,
                "error": {"code": -32602, "message": "invalid params: must be an object"}}
    if method == "initialize":
        result = {
            "protocolVersion": params.get("protocolVersion") or PROTOCOL_VERSION,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "aifuzz", "version": __version__},
            "instructions": INSTRUCTIONS,
        }
        return {"jsonrpc": "2.0", "id": mid, "result": result}
    if method == "notifications/initialized" or (mid is None and method):
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": mid, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments")
        if args is None:
            args = {}
        if not isinstance(args, dict):
            return {"jsonrpc": "2.0", "id": mid,
                    "error": {"code": -32602, "message": "invalid params: arguments must be an object"}}
        handler = TOOL_HANDLERS.get(name)
        if handler is None:
            return {"jsonrpc": "2.0", "id": mid,
                    "error": {"code": -32602, "message": "unknown tool: %s" % name}}
        try:
            result = handler(args)
            text = json.dumps(result, default=str)
            return {"jsonrpc": "2.0", "id": mid,
                    "result": _tool_result(text, is_error=False)}
        except Exception as e:  # noqa: BLE001 — report tool errors, keep server alive
            _log("tool %s failed: %s" % (name, e))
            return {"jsonrpc": "2.0", "id": mid,
                    "result": _tool_result(json.dumps({"error": str(e)}), is_error=True)}
    if mid is None:
        return None
    return {"jsonrpc": "2.0", "id": mid,
            "error": {"code": -32601, "message": "method not found: %s" % method}}


def serve(stdin=None, stdout=None):
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    _log("server started (version %s)" % __version__)
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        mid = None
        try:
            msg = json.loads(line)
        except ValueError as e:
            resp = {"jsonrpc": "2.0", "id": None,
                    "error": {"code": -32700, "message": "parse error: %s" % e}}
        else:
            if isinstance(msg, dict):
                mid = msg.get("id")
            try:
                resp = handle_message(msg)
            except Exception as e:  # noqa: BLE001 — never let one message kill the server
                _log("internal error: %s" % e)
                resp = {"jsonrpc": "2.0", "id": mid,
                        "error": {"code": -32603, "message": "internal error: %s" % e}}
        if resp is not None:
            stdout.write(json.dumps(resp, default=str) + "\n")
            stdout.flush()
    return 0


def main():
    try:
        return serve()
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
