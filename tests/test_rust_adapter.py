import hashlib
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aifuzz import rust_adapter as ra  # noqa: E402
from aifuzz import scope as scope_mod  # noqa: E402
from aifuzz import validator as vf  # noqa: E402

EXAMPLE_DIR = ROOT / "examples" / "rust" / "rust_demo"

VALID_TARGET = """#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = data;
});
"""


def base_manifest(**overrides):
    m = {
        "name": "rust_demo",
        "description": "rust demo target",
        "language": "rust",
        "sources": ["fuzz_target.rs"],
        "fuzz": {"max_len": 64, "timeout_sec": 10, "expected_crash": True},
        "engines": ["libfuzzer"],
        "sanitizers": ["address"],
    }
    m.update(overrides)
    return m


def snapshot_tree(path):
    path = Path(path)
    out = {}
    for p in sorted(path.rglob("*")):
        rel = p.relative_to(path).as_posix()
        if p.is_file():
            out[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
        elif p.is_dir():
            out[rel + "/"] = "dir"
    return out


def make_target(tmp_path, manifest=None, src_text=VALID_TARGET):
    manifest = manifest or base_manifest()
    target = tmp_path / "rust_demo"
    target.mkdir(parents=True, exist_ok=True)
    (target / "fuzz_target.rs").write_text(src_text, encoding="utf-8")
    return target, manifest


def fake_toolchain(prefix=("cargo", "+nightly"), available=True, detail="fake cargo-fuzz"):
    return {
        "available": available,
        "backend": "cargo-fuzz" if available else None,
        "detail": detail,
        "cargo": {"available": True, "path": "/usr/bin/cargo", "version": "cargo 1.80.0-nightly"},
        "rustup": {"available": True, "path": "/usr/bin/rustup", "version": "rustup 1.27.0"},
        "cargo_fuzz": {"available": True, "path": None, "version": "cargo-fuzz 0.12.0"},
        "nightly": {"available": True, "toolchain": "nightly-x86_64-unknown-linux-gnu",
                    "version": "cargo 1.80.0-nightly"},
        "cargo_prefix": list(prefix),
    }


# ---------------------------------------------------------------------------
# Manifest validation
# ---------------------------------------------------------------------------

def test_validate_rust_manifest_valid_and_normalized_defaults():
    m = base_manifest(build={"cargo_deps": ["serde", 'regex = "1"',
                                            'foo = { version = "1", features = ["derive"] }']})
    assert ra.validate_rust_manifest(m) == []
    # Validator load_manifest may normalize these defaults before calling us.
    normalized = base_manifest(
        build={"cflags": [], "ldflags": [], "cargo_deps": []},
        fuzz={"max_len": 64, "timeout_sec": 10, "expected_crash": True,
              "custom_mutator": False, "target_functions": [],
              "require_checked_returns": [], "require_input_derived": False},
    )
    assert ra.validate_rust_manifest(normalized) == []
    assert ra.validate_rust_manifest(base_manifest(sources=["nested/fuzz_target.rs"])) == []


def test_validate_rust_manifest_root_and_language():
    assert ra.validate_rust_manifest(["not", "a", "dict"])
    errs = ra.validate_rust_manifest(base_manifest(language="c"))
    assert any("language must be 'rust'" in e for e in errs)
    errs = ra.validate_rust_manifest({"language": "python"})
    assert any("language must be 'rust'" in e for e in errs)


@pytest.mark.parametrize("sources", [
    [],
    "fuzz_target.rs",
    ["a.rs", "b.rs"],
    ["fuzz_target.py"],
    ["../escape.rs"],
    ["/abs/fuzz_target.rs"],
    ["C:\\fuzz_target.rs"],
    ["sub\\..\\escape.rs"],
    ["bad\x00.rs"],
    [""],
])
def test_validate_rust_manifest_sources(sources):
    errs = ra.validate_rust_manifest(base_manifest(sources=sources))
    assert errs, sources
    assert any("sources" in e or ".rs" in e or "exactly one" in e for e in errs)


@pytest.mark.parametrize("engines", [
    ["aflplusplus"],
    ["honggfuzz"],
    ["libfuzzer", "aflplusplus"],
    [],
    "libfuzzer",
    None,
])
def test_validate_rust_manifest_engines(engines):
    errs = ra.validate_rust_manifest(base_manifest(engines=engines))
    assert any("engines: [libfuzzer]" in e for e in errs)


@pytest.mark.parametrize("sanitizers", [
    ["undefined"],
    ["python"],
    ["address", "undefined"],
    [],
    "address",
    None,
])
def test_validate_rust_manifest_sanitizers(sanitizers):
    errs = ra.validate_rust_manifest(base_manifest(sanitizers=sanitizers))
    assert any("sanitizers: [address]" in e for e in errs)


def test_validate_rust_manifest_build_rules():
    for key in ("cflags", "ldflags"):
        errs = ra.validate_rust_manifest(base_manifest(build={key: ["-O2"]}))
        assert any("must not set build.cflags/build.ldflags" in e for e in errs)
    errs = ra.validate_rust_manifest(base_manifest(build={"cflags": "nope"}))
    assert any("build.cflags must be a list of strings" in e for e in errs)
    errs = ra.validate_rust_manifest(base_manifest(build={"unknown": []}))
    assert any("unknown build key" in e for e in errs)
    errs = ra.validate_rust_manifest(base_manifest(build={"cargo_deps": "serde"}))
    assert any("build.cargo_deps must be a list of strings" in e for e in errs)
    errs = ra.validate_rust_manifest(base_manifest(build={"cargo_deps": [123]}))
    assert any("build.cargo_deps must be a list of strings" in e for e in errs)
    for bad in ['serde = "1"\n[build-dependencies]', "[dependencies]", "foo bar", "",
                'serde = "1"\r\nx']:
        errs = ra.validate_rust_manifest(base_manifest(build={"cargo_deps": [bad]}))
        assert any("build.cargo_deps entry" in e for e in errs), bad


def test_validate_rust_manifest_forbids_c_only_gates_and_custom_mutator():
    errs = ra.validate_rust_manifest(base_manifest(
        fuzz={"custom_mutator": True}))
    assert any("custom_mutator" in e for e in errs)
    errs = ra.validate_rust_manifest(base_manifest(
        fuzz={"target_functions": ["decode"]}))
    assert any("target_functions/coverage gates" in e for e in errs)
    errs = ra.validate_rust_manifest(base_manifest(
        fuzz={"require_checked_returns": ["decode"]}))
    assert any("semantic C-AST gates" in e for e in errs)
    errs = ra.validate_rust_manifest(base_manifest(
        fuzz={"require_input_derived": True}))
    assert any("semantic C-AST gates" in e for e in errs)
    errs = ra.validate_rust_manifest(base_manifest(fuzz={"custom_mutator": "yes"}))
    assert any("must be a boolean" in e for e in errs)
    errs = ra.validate_rust_manifest(base_manifest(fuzz={"require_input_derived": "yes"}))
    assert any("must be a boolean" in e for e in errs)
    errs = ra.validate_rust_manifest(base_manifest(fuzz="bad"))
    assert any("fuzz must be a mapping" in e for e in errs)


# ---------------------------------------------------------------------------
# Lint
# ---------------------------------------------------------------------------

def test_lint_rust_target_clean_and_comment_string_aware(tmp_path):
    src = """#![no_main]
use libfuzzer_sys::fuzz_target;

// std::process::exit(1); std::fs::read("x"); rand::thread_rng();
/* nested /* std::process::Command */ Instant::now(); */
const A: &str = "std::process::exit(1); std::time::SystemTime::now()";
const B: &str = r#"std::fs::read("x")"#;
const C: char = '"';
fn borrow<'a>(x: &'a [u8]) -> &'a [u8] { x }
fn use_unsafe(p: *mut u8) { unsafe { *p = 1; } }

fuzz_target!(|data: &[u8]| {
    let _ = borrow(data);
    let _ = (A, B, C);
    let mut x = 0u8;
    use_unsafe(&mut x);
});
"""
    target, manifest = make_target(tmp_path, src_text=src)
    assert ra.lint_rust_target(target, manifest) == []
    assert ra.rust_lint_findings(target, manifest) == []


def test_lint_rust_target_accepts_no_mangle_entry_points(tmp_path):
    src = """#![no_main]
#[no_mangle]
pub extern "C" fn LLVMFuzzerTestOneInput(data: *const u8, size: usize) -> i32 {
    let _ = (data, size);
    0
}
"""
    target, manifest = make_target(tmp_path, src_text=src)
    assert ra.lint_rust_target(target, manifest) == []

    src2 = """#![no_main]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn LLVMFuzzerTestOneInput(data: *const u8, size: usize) -> i32 {
    let _ = (data, size);
    0
}
"""
    (target / "fuzz_target.rs").write_text(src2, encoding="utf-8")
    assert ra.lint_rust_target(target, manifest) == []


def test_lint_rust_target_requires_entry_point(tmp_path):
    target, manifest = make_target(
        tmp_path, src_text="fn helper(data: &[u8]) { let _ = data; }\n")
    findings = ra.lint_rust_target(target, manifest)
    assert len(findings) == 1
    f = findings[0]
    assert set(f) == {"severity", "file", "line", "message"}
    assert f["severity"] == "error" and f["file"] == "fuzz_target.rs" and f["line"] == 0
    assert "missing fuzz target entry point" in f["message"]


@pytest.mark.parametrize("imports,body,severity,message_substr", [
    ("", "std::process::exit(1);", "error", "process::exit()/abort()"),
    ("", "std::process::abort();", "error", "process::exit()/abort()"),
    ("use std::process::exit;", "exit(1);", "error", "process::exit()/abort()"),
    ("use std::process::abort as die;", "die();", "error", "process::exit()/abort()"),
    ("use std::process::Command;", 'let _ = Command::new("sh");', "error", "Command"),
    ("", 'let _ = std::process::Command::new("sh");', "error", "Command"),
    ("use std::time::Instant;", "let _ = Instant::now();", "error", "Instant/SystemTime"),
    ("use std::time::SystemTime;", "let _ = SystemTime::now();", "error", "Instant/SystemTime"),
    ("", "let _ = std::time::Instant::now();", "error", "Instant/SystemTime"),
    ("", "let _ = std::time::SystemTime::now();", "error", "Instant/SystemTime"),
    ("use rand::thread_rng;", "let _ = thread_rng();", "error", "thread_rng"),
    ("", "let _ = rand::thread_rng();", "error", "thread_rng"),
    ("", "let _ = rand::random::<u32>();", "error", "thread_rng"),
    ("use std::fs::File;", 'let _ = File::open("x");', "warn", "file I/O"),
    ("", 'let _ = std::fs::read("x");', "warn", "file I/O"),
    ("use std::net::TcpStream;", 'let _ = TcpStream::connect("x");', "error", "network I/O"),
    ("", 'let _ = std::net::TcpStream::connect("x");', "error", "network I/O"),
    ("", 'let _ = std::env::var("X");', "warn", "getenv"),
    ("", 'println!("hi");', "warn", "printing"),
])
def test_lint_rust_target_forbidden_constructs(tmp_path, imports, body, severity, message_substr):
    src = """#![no_main]
use libfuzzer_sys::fuzz_target;
%s

fuzz_target!(|data: &[u8]| {
    let _ = data;
    %s
});
""" % (imports, body)
    target, manifest = make_target(tmp_path, src_text=src)
    findings = ra.lint_rust_target(target, manifest)
    assert findings, src
    for f in findings:
        assert set(f) == {"severity", "file", "line", "message"}
        assert f["file"] == "fuzz_target.rs"
        assert f["line"] > 0
    assert any(f["severity"] == severity and message_substr in f["message"]
               for f in findings), findings


def test_lint_rust_target_grouped_use_imports(tmp_path):
    src = """#![no_main]
use libfuzzer_sys::fuzz_target;
use std::process::{self, exit, abort as die};
use std::time::{Instant, SystemTime};
use rand::{thread_rng, random};
use std::fs::{self, File};

fuzz_target!(|data: &[u8]| {
    let _ = data;
    process::exit(1);
    exit(2);
    die();
    let _ = Instant::now();
    let _ = SystemTime::now();
    let _ = thread_rng();
    let _ = random::<u32>();
    let _ = fs::read("x");
    let _ = File::open("x");
});
"""
    target, manifest = make_target(tmp_path, src_text=src)
    findings = ra.lint_rust_target(target, manifest)
    messages = [f["message"] for f in findings]
    assert any("process::exit()/abort()" in m for m in messages)
    assert any("Instant/SystemTime" in m for m in messages)
    assert any("thread_rng()/rand::random" in m for m in messages)
    assert any("file I/O" in m for m in messages)
    assert not any(f["severity"] == "error" and "file I/O" in f["message"]
                   for f in findings)


def test_lint_rust_target_unsafe_allowed_and_missing_source(tmp_path):
    src = """#![no_main]
use libfuzzer_sys::fuzz_target;
fn raw(p: *mut u8) { unsafe { *p = 7; } }
fuzz_target!(|data: &[u8]| { let mut b = [0u8; 4]; raw(b.as_mut_ptr()); let _ = data; });
"""
    target, manifest = make_target(tmp_path, src_text=src)
    assert ra.lint_rust_target(target, manifest) == []
    manifest2 = base_manifest(sources=["missing.rs"])
    findings = ra.lint_rust_target(target, manifest2)
    assert any(f["severity"] == "error" and "source file missing" in f["message"]
               for f in findings)
    manifest3 = base_manifest(sources=["../escape.rs"])
    findings = ra.lint_rust_target(target, manifest3)
    assert any("relative" in f["message"] for f in findings)


# ---------------------------------------------------------------------------
# Toolchain detection (monkeypatched; no real cargo required)
# ---------------------------------------------------------------------------

def _install_fake_toolchain(monkeypatch, which_map, run_map):
    monkeypatch.setattr(ra.shutil, "which", lambda name: which_map.get(name))
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(list(cmd))
        key = tuple(cmd)
        if key not in run_map:
            return subprocess.CompletedProcess(cmd, 1, "", "unexpected command: %r" % (cmd,))
        rc, out, err = run_map[key]
        return subprocess.CompletedProcess(cmd, rc, out, err)

    monkeypatch.setattr(ra.subprocess, "run", fake_run)
    return calls


def test_detect_rust_toolchain_all_available(monkeypatch):
    which = {"cargo": "/usr/bin/cargo", "rustup": "/usr/bin/rustup", "cargo-fuzz": None}
    run_map = {
        ("/usr/bin/cargo", "--version"): (0, "cargo 1.80.0-nightly (abc 2024-01-01)\n", ""),
        ("/usr/bin/rustup", "--version"): (0, "rustup 1.27.0 (abc)\n", ""),
        ("/usr/bin/cargo", "fuzz", "--version"): (0, "cargo-fuzz 0.12.0\n", ""),
        ("/usr/bin/rustup", "toolchain", "list"):
            (0, "stable-x86_64-unknown-linux-gnu\n"
                "nightly-x86_64-unknown-linux-gnu (default)\n", ""),
        ("/usr/bin/cargo", "+nightly", "--version"):
            (0, "cargo 1.82.0-nightly (def 2024-07-01)\n", ""),
    }
    _install_fake_toolchain(monkeypatch, which, run_map)
    info = ra.detect_rust_toolchain()
    assert info["available"] is True
    assert info["backend"] == "cargo-fuzz"
    assert "cargo-fuzz" in info["detail"]
    assert info["cargo_prefix"] == ["cargo", "+nightly"]
    assert info["cargo"]["available"] and "1.80.0-nightly" in info["cargo"]["version"]
    assert info["rustup"]["available"] and "rustup" in info["rustup"]["version"]
    assert info["cargo_fuzz"]["available"] and "cargo-fuzz" in info["cargo_fuzz"]["version"]
    assert info["nightly"]["available"] is True
    assert info["nightly"]["toolchain"].startswith("nightly")


def test_detect_rust_toolchain_missing_cargo_fuzz(monkeypatch):
    which = {"cargo": "/usr/bin/cargo", "rustup": "/usr/bin/rustup", "cargo-fuzz": None}
    run_map = {
        ("/usr/bin/cargo", "--version"): (0, "cargo 1.80.0-nightly\n", ""),
        ("/usr/bin/rustup", "--version"): (0, "rustup 1.27.0\n", ""),
        ("/usr/bin/cargo", "fuzz", "--version"):
            (101, "", "error: no such command: `fuzz`\n"),
        ("/usr/bin/rustup", "toolchain", "list"): (0, "nightly-x86_64-unknown-linux-gnu\n", ""),
        ("/usr/bin/cargo", "+nightly", "--version"): (0, "cargo 1.82.0-nightly\n", ""),
    }
    _install_fake_toolchain(monkeypatch, which, run_map)
    info = ra.detect_rust_toolchain()
    assert info["available"] is False
    assert info["backend"] is None
    assert "cargo-fuzz" in info["detail"]
    assert info["cargo_fuzz"]["available"] is False


def test_detect_rust_toolchain_missing_nightly(monkeypatch):
    which = {"cargo": "/usr/bin/cargo", "rustup": "/usr/bin/rustup", "cargo-fuzz": None}
    run_map = {
        ("/usr/bin/cargo", "--version"): (0, "cargo 1.80.0\n", ""),
        ("/usr/bin/rustup", "--version"): (0, "rustup 1.27.0\n", ""),
        ("/usr/bin/cargo", "fuzz", "--version"): (0, "cargo-fuzz 0.12.0\n", ""),
        ("/usr/bin/rustup", "toolchain", "list"):
            (0, "stable-x86_64-unknown-linux-gnu (default)\n", ""),
    }
    _install_fake_toolchain(monkeypatch, which, run_map)
    info = ra.detect_rust_toolchain()
    assert info["available"] is False
    assert info["backend"] is None
    assert "nightly" in info["detail"]
    assert info["cargo_prefix"] == ["cargo"]


def test_detect_rust_toolchain_missing_cargo(monkeypatch):
    calls = _install_fake_toolchain(monkeypatch, {}, {})
    info = ra.detect_rust_toolchain()
    assert info["available"] is False
    assert "cargo not found" in info["detail"]
    assert calls == []


def test_detect_rust_toolchain_cargo_nightly_without_rustup(monkeypatch):
    which = {"cargo": "/opt/cargo/bin/cargo", "rustup": None, "cargo-fuzz": None}
    run_map = {
        ("/opt/cargo/bin/cargo", "--version"): (0, "cargo 1.82.0-nightly (abc)\n", ""),
        ("/opt/cargo/bin/cargo", "fuzz", "--version"): (0, "cargo-fuzz 0.12.0\n", ""),
    }
    _install_fake_toolchain(monkeypatch, which, run_map)
    info = ra.detect_rust_toolchain()
    assert info["available"] is True
    assert info["backend"] == "cargo-fuzz"
    assert info["cargo_prefix"] == ["cargo"]
    assert info["nightly"]["available"] is True


def test_detect_rust_toolchain_handles_subprocess_errors(monkeypatch):
    monkeypatch.setattr(ra.shutil, "which",
                        lambda name: "/usr/bin/cargo" if name == "cargo" else None)

    def boom(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, 1)

    monkeypatch.setattr(ra.subprocess, "run", boom)
    info = ra.detect_rust_toolchain(timeout=1)
    assert info["available"] is False
    assert info["cargo"]["available"] is True


# ---------------------------------------------------------------------------
# Build (monkeypatched subprocess; no real cargo required)
# ---------------------------------------------------------------------------

def test_build_rust_target_nightly_success_and_target_untouched(tmp_path, monkeypatch):
    target, manifest = make_target(tmp_path)
    manifest["build"] = {"cargo_deps": [
        "serde",
        'regex = "1"',
        'foo = { version = "1", features = ["derive"] }',
        'libfuzzer-sys = "0.4"',
        "serde",
    ]}
    before = snapshot_tree(target)
    monkeypatch.setattr(ra, "detect_rust_toolchain",
                        lambda timeout=15: fake_toolchain(["cargo", "+nightly"]))
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append((list(cmd), kwargs))
        build_dir = Path(kwargs["cwd"])
        out = build_dir / "fuzz" / "target" / "x86_64-unknown-linux-gnu" / "release" / "rust_demo"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(b"fake-libfuzzer-binary")
        return subprocess.CompletedProcess(cmd, 0, "Finished release profile", "")

    monkeypatch.setattr(ra.subprocess, "run", fake_run)
    build_dir = tmp_path / "build"
    binary, err = ra.build_rust_target(target, manifest, "libfuzzer", "address",
                                       build_dir, engines={"libfuzzer": {}}, timeout=123)
    assert err is None
    assert binary == build_dir / "fuzz" / "target" / "x86_64-unknown-linux-gnu" / "release" / "rust_demo"
    assert binary.is_file()
    assert len(calls) == 1
    cmd, kwargs = calls[0]
    assert cmd == ["cargo", "+nightly", "fuzz", "build", "--sanitizer", "address", "rust_demo"]
    assert kwargs["cwd"] == str(build_dir)
    assert kwargs["timeout"] == 123
    assert kwargs["capture_output"] is True and kwargs["text"] is True

    root_toml = (build_dir / "Cargo.toml").read_text(encoding="utf-8")
    assert "[package]" in root_toml and "[workspace]" in root_toml
    assert "aifuzz_rust_demo_harness" in root_toml
    assert (build_dir / "src" / "lib.rs").is_file()
    fuzz_toml = (build_dir / "fuzz" / "Cargo.toml").read_text(encoding="utf-8")
    assert 'libfuzzer-sys = "0.4"' in fuzz_toml
    assert fuzz_toml.count("libfuzzer-sys") == 1
    assert "cargo-fuzz = true" in fuzz_toml
    assert 'name = "rust_demo"' in fuzz_toml
    assert 'path = "fuzz_targets/rust_demo.rs"' in fuzz_toml
    assert "serde = \"*\"" in fuzz_toml and fuzz_toml.count("serde =") == 1
    assert 'regex = "1"' in fuzz_toml
    assert 'foo = { version = "1", features = ["derive"] }' in fuzz_toml
    copied = build_dir / "fuzz" / "fuzz_targets" / "rust_demo.rs"
    assert copied.read_bytes() == (target / "fuzz_target.rs").read_bytes()
    assert snapshot_tree(target) == before


def test_build_rust_target_cargo_fuzz_without_nightly_flag(tmp_path, monkeypatch):
    target, manifest = make_target(tmp_path)
    monkeypatch.setattr(ra, "detect_rust_toolchain",
                        lambda timeout=15: fake_toolchain(["cargo"]))
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(list(cmd))
        build_dir = Path(kwargs["cwd"])
        out = build_dir / "fuzz" / "target" / "release" / "rust_demo"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(b"bin")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(ra.subprocess, "run", fake_run)
    build_dir = tmp_path / "build"
    binary, err = ra.build_rust_target(target, manifest, "libfuzzer", "address", build_dir)
    assert err is None and binary == build_dir / "fuzz" / "target" / "release" / "rust_demo"
    assert calls == [["cargo", "fuzz", "build", "--sanitizer", "address", "rust_demo"]]


def test_build_rust_target_sanitizes_name_and_exe_binary(tmp_path, monkeypatch):
    target, manifest = make_target(tmp_path)
    manifest["name"] = "rust-demo.v2"
    monkeypatch.setattr(ra, "detect_rust_toolchain",
                        lambda timeout=15: fake_toolchain(["cargo", "+nightly"]))
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(list(cmd))
        build_dir = Path(kwargs["cwd"])
        out = build_dir / "fuzz" / "target" / "x86_64-pc-windows-msvc" / "release" / "rust_demo_v2.exe"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(b"bin")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(ra.subprocess, "run", fake_run)
    build_dir = tmp_path / "build"
    binary, err = ra.build_rust_target(target, manifest, "libfuzzer", "address", build_dir)
    assert err is None
    assert binary is not None and binary.name == "rust_demo_v2.exe"
    assert calls[0][-1] == "rust_demo_v2"
    assert (build_dir / "fuzz" / "fuzz_targets" / "rust_demo_v2.rs").is_file()


def test_build_rust_target_rejects_engine_sanitizer_and_bad_manifest(tmp_path, monkeypatch):
    target, manifest = make_target(tmp_path)
    called = []
    monkeypatch.setattr(ra, "detect_rust_toolchain",
                        lambda timeout=15: called.append(1) or fake_toolchain())
    b = tmp_path / "build"
    binary, err = ra.build_rust_target(target, manifest, "aflplusplus", "address", b)
    assert binary is None and "libfuzzer" in err
    binary, err = ra.build_rust_target(target, manifest, "libfuzzer", "undefined", b)
    assert binary is None and "address sanitizer" in err
    binary, err = ra.build_rust_target(target, base_manifest(language="c"),
                                       "libfuzzer", "address", b)
    assert binary is None and "language must be 'rust'" in err
    binary, err = ra.build_rust_target(target, base_manifest(sources=["../x.rs"]),
                                       "libfuzzer", "address", b)
    assert binary is None and "exactly one relative .rs source" in err
    binary, err = ra.build_rust_target(target, base_manifest(sources=["missing.rs"]),
                                       "libfuzzer", "address", b)
    assert binary is None and "source file missing" in err
    binary, err = ra.build_rust_target(target, base_manifest(
        build={"cargo_deps": ['serde = "1"\n[build-dependencies]']}),
        "libfuzzer", "address", b)
    assert binary is None and "unsafe cargo dependency spec" in err
    assert called == []


def test_build_rust_target_missing_toolchain_and_build_failure(tmp_path, monkeypatch):
    target, manifest = make_target(tmp_path)
    before = snapshot_tree(target)
    monkeypatch.setattr(ra, "detect_rust_toolchain",
                        lambda timeout=15: fake_toolchain(available=False,
                                                          detail="cargo-fuzz not available"))
    called = []
    monkeypatch.setattr(ra.subprocess, "run", lambda *a, **k: called.append(1))
    binary, err = ra.build_rust_target(target, manifest, "libfuzzer", "address",
                                       tmp_path / "build")
    assert binary is None and "cargo-fuzz" in err and called == []
    assert snapshot_tree(target) == before

    monkeypatch.setattr(ra, "detect_rust_toolchain", lambda timeout=15: fake_toolchain())
    monkeypatch.setattr(ra.subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(
        cmd, 101, "", "error[E0433]: failed to resolve\n"))
    binary, err = ra.build_rust_target(target, manifest, "libfuzzer", "address",
                                       tmp_path / "build2")
    assert binary is None
    assert "cargo fuzz build failed" in err and "E0433" in err
    assert snapshot_tree(target) == before


def test_build_rust_target_timeout_and_missing_binary(tmp_path, monkeypatch):
    target, manifest = make_target(tmp_path)
    before = snapshot_tree(target)
    monkeypatch.setattr(ra, "detect_rust_toolchain", lambda timeout=15: fake_toolchain())

    def timeout_run(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout", 1),
                                        output=b"partial out", stderr=b"partial err")

    monkeypatch.setattr(ra.subprocess, "run", timeout_run)
    binary, err = ra.build_rust_target(target, manifest, "libfuzzer", "address",
                                       tmp_path / "build", timeout=5)
    assert binary is None and "timed out after 5s" in err and "partial err" in err
    assert snapshot_tree(target) == before

    monkeypatch.setattr(ra.subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(
        cmd, 0, "ok", ""))
    binary, err = ra.build_rust_target(target, manifest, "libfuzzer", "address",
                                       tmp_path / "build3")
    assert binary is None and "binary was not found" in err

    def os_error_run(cmd, **kwargs):
        raise OSError("cargo disappeared")

    monkeypatch.setattr(ra.subprocess, "run", os_error_run)
    binary, err = ra.build_rust_target(target, manifest, "libfuzzer", "address",
                                       tmp_path / "build4")
    assert binary is None and "failed to run cargo fuzz build" in err


# ---------------------------------------------------------------------------
# Crash classification compatibility + example + integration
# ---------------------------------------------------------------------------

def test_rust_asan_output_classifies_with_existing_validator():
    out = """INFO: Running with entropic power schedule (0x2, 100).
==4242==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000018 at pc 0x55aa
WRITE of size 1 at 0x602000000018 thread T0
    #0 0x55aa1234 in rust_demo::process_input::h1234abcd fuzz_target.rs:22:9
    #1 0x55aa5678 in rust_demo::fuzz_target::h5678 fuzz_target.rs:28:5
SUMMARY: AddressSanitizer: heap-buffer-overflow fuzz_target.rs:22:9 in rust_demo::process_input
"""
    cls, frames = vf.classify_crash_output(out)
    assert cls == "asan-heap-buffer-overflow"
    assert frames and "process_input" in frames[0]


def test_rust_panic_output_needs_optional_class_and_is_detected():
    out = """thread 'main' panicked at fuzz_target.rs:12:5:
index out of bounds: the len is 8 but the index is 8
ERROR: libFuzzer: deadly signal
"""
    assert ra.is_rust_panic_output(out) is True
    assert ra.is_rust_panic_output("plain asan report") is False
    # Existing classifier maps panic+abort to "signal"; main can check
    # is_rust_panic_output first to emit a distinct "rust-panic" class.
    cls, _frames = vf.classify_crash_output(out)
    assert cls == "signal"


def test_example_rust_demo_manifest_scope_and_lint():
    manifest = yaml.safe_load((EXAMPLE_DIR / "manifest.yaml").read_text(encoding="utf-8"))
    assert manifest["name"] == "rust_demo"
    assert manifest["language"] == "rust"
    assert manifest["sources"] == ["fuzz_target.rs"]
    assert manifest["engines"] == ["libfuzzer"]
    assert manifest["sanitizers"] == ["address"]
    assert manifest["fuzz"]["expected_crash"] is True
    assert ra.validate_rust_manifest(manifest) == []
    assert ra.lint_rust_target(EXAMPLE_DIR, manifest) == []
    scope = yaml.safe_load((EXAMPLE_DIR / "scope.yaml").read_text(encoding="utf-8"))
    assert scope_mod.validate_scope(scope, manifest) == []
    assert (EXAMPLE_DIR / manifest["fuzz"]["dict"]).is_file()
    assert (EXAMPLE_DIR / manifest["fuzz"]["seeds"]).is_dir()
    # Not under default validator target roots until wired/installed.
    assert EXAMPLE_DIR.relative_to(ROOT).as_posix() == "examples/rust/rust_demo"


def test_validator_integration_notes_mention_wiring():
    notes = ra.validator_integration_notes()
    text = "\n".join(notes)
    for needle in ("validate_rust_manifest", "lint_rust_target", "build_rust_target",
                   "detect_rust_toolchain", "rust-panic"):
        assert needle in text


def test_integration_rust_demo_build_and_asan_crash(tmp_path):
    info = ra.detect_rust_toolchain()
    if not info.get("available"):
        pytest.skip("cargo-fuzz/nightly toolchain unavailable: %s" % info.get("detail"))
    manifest = yaml.safe_load((EXAMPLE_DIR / "manifest.yaml").read_text(encoding="utf-8"))
    binary, err = ra.build_rust_target(EXAMPLE_DIR, manifest, "libfuzzer", "address",
                                       tmp_path / "build")
    assert err is None and binary is not None and Path(binary).is_file()
    crash_input = tmp_path / "boom.bin"
    crash_input.write_bytes(b"BOOM")
    r = subprocess.run([str(binary), str(crash_input)], capture_output=True, text=True,
                       timeout=120)
    out = r.stdout + r.stderr
    assert r.returncode != 0
    cls, frames = vf.classify_crash_output(out)
    assert cls.startswith("asan-"), out[-2000:]
    assert frames
