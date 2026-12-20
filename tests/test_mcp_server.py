import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aifuzz import mcp_server as mcp  # noqa: E402


def _call(method, params=None, mid=1):
    return mcp.handle_message({"jsonrpc": "2.0", "id": mid, "method": method,
                               "params": params or {}})


def test_mcp_initialize_and_tools_list():
    resp = _call("initialize", {"protocolVersion": "2025-06-18"})
    assert resp["result"]["protocolVersion"] == "2025-06-18"
    assert resp["result"]["serverInfo"]["name"] == "aifuzz"
    assert "scope" in resp["result"]["instructions"].lower()
    resp = _call("tools/list", mid=2)
    names = {t["name"] for t in resp["result"]["tools"]}
    assert {"aifuzz_scope", "aifuzz_verify_claim", "aifuzz_triage",
            "aifuzz_validate", "aifuzz_agent_guidance", "aifuzz_list_targets"} <= names
    assert mcp.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert _call("ping", mid=3)["result"] == {}


def test_mcp_unknown_method_and_tool():
    resp = _call("nope/method")
    assert resp["error"]["code"] == -32601
    resp = _call("tools/call", {"name": "no_such_tool", "arguments": {}})
    assert resp["error"]["code"] == -32602


def test_mcp_tool_call_list_targets_and_scope_check():
    resp = _call("tools/call", {"name": "aifuzz_list_targets", "arguments": {}})
    assert resp["result"]["isError"] is False
    data = json.loads(resp["result"]["content"][0]["text"])
    names = {t["name"] for t in data["targets"]}
    assert {"kv_config", "libpng_decode", "semver"} <= names
    resp = _call("tools/call", {"name": "aifuzz_scope_check", "arguments": {
        "target": "libpng_decode", "frames": ["png_read_row pngread.c:42"]}})
    data = json.loads(resp["result"]["content"][0]["text"])
    assert data["ok"] is True and data["verdict"] == "in_scope"
    resp = _call("tools/call", {"name": "aifuzz_scope_check", "arguments": {
        "target": "libpng_decode", "frames": ["png_set_foo pngset.c:9"]}})
    data = json.loads(resp["result"]["content"][0]["text"])
    assert data["ok"] is False and data["verdict"] == "out_of_scope"


def test_mcp_tool_error_is_reported_not_fatal():
    resp = _call("tools/call", {"name": "aifuzz_verify_claim", "arguments": {}})
    assert resp["result"]["isError"] is True
    data = json.loads(resp["result"]["content"][0]["text"])
    assert "error" in data


def test_mcp_malformed_params_do_not_crash():
    resp = mcp.handle_message({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": "oops"})
    assert resp["error"]["code"] == -32602
    resp = mcp.handle_message({"jsonrpc": "2.0", "id": 10, "method": "tools/call",
                               "params": {"name": "aifuzz_list_targets", "arguments": ["x"]}})
    assert resp["error"]["code"] == -32602
    resp = mcp.handle_message({"jsonrpc": "2.0", "id": 11, "method": 5})
    assert resp["error"]["code"] == -32600


def test_mcp_serve_survives_malformed_message():
    import io
    lines = [
        "{not json",
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": "oops"}),
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
    ]
    out = io.StringIO()
    rc = mcp.serve(stdin=io.StringIO("\n".join(lines) + "\n"), stdout=out)
    assert rc == 0
    resps = [json.loads(x) for x in out.getvalue().splitlines() if x.strip()]
    assert resps[0]["error"]["code"] == -32700
    assert resps[1]["error"]["code"] == -32602
    assert resps[2]["result"] == {} and resps[2]["id"] == 2


def test_mcp_stdio_roundtrip():
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    p = subprocess.Popen([sys.executable, "-m", "aifuzz.mcp_server"], cwd=str(ROOT), env=env,
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         text=True, encoding="utf-8")
    msgs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "aifuzz_list_targets", "arguments": {}}},
    ]
    out, err = p.communicate("\n".join(json.dumps(m) for m in msgs) + "\n", timeout=60)
    assert p.returncode == 0, err
    lines = [json.loads(x) for x in out.splitlines() if x.strip()]
    assert [x["id"] for x in lines] == [1, 2, 3]
    assert lines[0]["result"]["serverInfo"]["name"] == "aifuzz"
    assert len(lines[1]["result"]["tools"]) >= 6
    assert json.loads(lines[2]["result"]["content"][0]["text"])["targets"]
    assert "[aifuzz-mcp]" in err
