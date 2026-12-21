"""Rust/cargo-fuzz language adapter for AIFuzz.

This module is intentionally self-contained so the main validator/verify/triage
wiring can be added separately without touching shared files first.

Public API
----------
validate_rust_manifest(manifest) -> list[str]
    Validate the Rust-specific manifest contract: ``language: rust``, exactly
    one relative ``.rs`` source, ``engines: [libfuzzer]``,
    ``sanitizers: [address]``, no ``build.cflags``/``build.ldflags``, optional
    ``build.cargo_deps`` (list of strings), and no C/C++-only coverage gates or
    custom mutator.

lint_rust_target(target_dir, manifest) -> list[dict]
    Heuristic static lint for a cargo-fuzz target. Returns findings shaped like
    the validator's C/Python lint: ``{severity, file, line, message}``.
    Rust comments and string/raw-string/char literals are blanked (preserving
    offsets and newlines) before regex scanning, and simple ``use`` imports are
    resolved to catch bare aliases such as ``use std::process::exit; exit(1)``.
    This is a lexical heuristic, not a full Rust parser; macro expansions and
    re-exports are not followed. ``unsafe`` is allowed (fuzz targets often need
    it); panics are not linted because the bug itself may panic and libFuzzer
    turns that into a crash artifact.

detect_rust_toolchain() -> dict
    Probe ``cargo``, ``rustup``, ``cargo fuzz`` and the nightly toolchain.

build_rust_target(target_dir, manifest, engine, sanitizer, build_dir,
                  engines=None, timeout=600) -> (Path | None, str | None)
    Generate a deterministic cargo-fuzz project inside ``build_dir`` (copying
    the single source into ``fuzz/fuzz_targets/<target>.rs``; ``target_dir`` is
    never modified), then run
    ``cargo +nightly fuzz build --sanitizer address <target>`` (or
    ``cargo fuzz build ...`` when the default cargo is nightly / no rustup) and
    return the built libFuzzer-compatible binary path.

Crash classification note
-------------------------
Rust targets built with ``--sanitizer address`` emit standard AddressSanitizer
reports (``ERROR: AddressSanitizer: heap-buffer-overflow ...`` with
``#N 0x... in <frame>`` lines), so ``validator.classify_crash_output`` already
returns ``asan-heap-buffer-overflow`` / ``asan-*`` and extracts top frames. A
plain Rust panic (e.g. ``unwrap`` or slice indexing without ASan involvement)
prints ``thread '...' panicked at ...`` and aborts; libFuzzer reports
``ERROR: libFuzzer: deadly signal``, which the existing classifier maps to
``signal``. If the main wiring wants a distinct ``rust-panic`` class, inspect
the output for ``RUST_PANIC_MARKERS`` / ``is_rust_panic_output`` *before*
calling ``classify_crash_output``.

Validator integration (for main; this module does not edit validator.py)
------------------------------------------------------------------------
See ``validator_integration_notes()`` for the concrete wiring checklist.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

RUST_LANGUAGE = "rust"
RUST_ENGINES = ["libfuzzer"]
RUST_SANITIZERS = ["address"]
RUST_BUILD_KEYS = {"cflags", "ldflags", "cargo_deps"}
RUST_TARGET_SUFFIX = ".rs"

RUST_PANIC_MARKERS = (
    "panicked at",
    "thread 'main' panicked",
    "thread 'fuzz' panicked",
)
_RUST_PANIC_RE = re.compile(r"thread '[^']*' panicked at|panicked at ['\w]")

_CARGO_CRATE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")
_CARGO_DEP_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*\s*=\s*\S.*$")
_CARGO_DEP_NAME_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_-]*)")


def is_rust_panic_output(text):
    """Return True when text looks like a Rust panic report (heuristic)."""
    if not isinstance(text, str):
        return False
    return bool(_RUST_PANIC_RE.search(text)) or any(m in text for m in RUST_PANIC_MARKERS)


def _safe_relative_path(value):
    """True if value is a non-empty relative path without traversal."""
    if not isinstance(value, str) or not value.strip():
        return False
    if "\x00" in value:
        return False
    if value.startswith("/") or value.startswith("\\"):
        return False
    if re.match(r"^[A-Za-z]:", value):
        return False
    parts = re.split(r"[\\/]", value)
    if any(part == ".." for part in parts):
        return False
    try:
        if Path(value).is_absolute():
            return False
    except (OSError, ValueError):
        return False
    return True


def _valid_cargo_dep_spec(spec):
    """Validate a single-line cargo dependency entry from build.cargo_deps.

    Accepted forms:
      * bare crate name: ``serde`` (rendered as ``serde = "*"``)
      * single-line dependency spec: ``serde = "1.0"`` or
        ``serde = { version = "1", features = ["derive"] }``

    Newlines/control characters are rejected so an entry cannot inject a new
    Cargo.toml section or key.
    """
    if not isinstance(spec, str):
        return False
    if not spec.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in spec):
        return False
    s = spec.strip()
    if _CARGO_CRATE_RE.match(s):
        return True
    if re.search(r"\b(?:path|git|registry|branch|tag|rev)\s*=", s):
        return False
    return bool(_CARGO_DEP_RE.match(s))


def validate_rust_manifest(manifest):
    """Return a list of human-readable Rust manifest validation errors.

    Focuses on the Rust adapter contract so it can be called standalone or
    appended to ``validator.validate_manifest`` when ``language == "rust"``.
    Generic fields (name/description/tags/fuzz numeric bounds) remain the
    validator's responsibility; normalized defaults such as empty
    ``build.cflags``/``build.ldflags`` lists are tolerated.
    """
    errors = []
    if not isinstance(manifest, dict):
        return ["manifest root must be a mapping"]
    if manifest.get("language") != RUST_LANGUAGE:
        errors.append("language must be 'rust'")

    srcs = manifest.get("sources")
    if not isinstance(srcs, list) or not srcs or not all(
            isinstance(s, str) and s.strip() for s in srcs):
        errors.append("sources must be a non-empty list of file names")
    else:
        if len(srcs) != 1:
            errors.append("rust targets require exactly one .rs source file (got %d: %s)"
                          % (len(srcs), ", ".join(srcs)))
        elif not srcs[0].strip().endswith(RUST_TARGET_SUFFIX):
            errors.append("rust targets require exactly one .rs source file (got: %s)"
                          % srcs[0])
        for s in srcs:
            if not _safe_relative_path(s):
                errors.append("sources entries must be relative paths inside the target dir: %s"
                              % s)

    engines = manifest.get("engines")
    if not isinstance(engines, list) or engines != RUST_ENGINES:
        errors.append("rust targets require engines: [libfuzzer] (cargo-fuzz/libFuzzer runtime)")

    sanitizers = manifest.get("sanitizers")
    if not isinstance(sanitizers, list) or sanitizers != RUST_SANITIZERS:
        errors.append("rust targets require sanitizers: [address] "
                      "(only the cargo-fuzz address sanitizer is supported)")

    build = manifest.get("build", {})
    if build is None:
        build = {}
    if not isinstance(build, dict):
        errors.append("build must be a mapping")
    else:
        unknown = sorted(set(build) - RUST_BUILD_KEYS)
        if unknown:
            errors.append("unknown build key(s) for rust: %s (allowed: cargo_deps; "
                          "cflags/ldflags must be empty)" % ", ".join(map(str, unknown)))
        for key in ("cflags", "ldflags"):
            if key not in build:
                continue
            v = build.get(key)
            if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
                errors.append("build.%s must be a list of strings" % key)
            elif v:
                errors.append("rust targets must not set build.cflags/build.ldflags")
        if "cargo_deps" in build:
            deps = build.get("cargo_deps")
            if not isinstance(deps, list) or not all(isinstance(x, str) for x in deps):
                errors.append("build.cargo_deps must be a list of strings")
            else:
                for dep in deps:
                    if not _valid_cargo_dep_spec(dep):
                        errors.append(
                            "build.cargo_deps entry must be a single-line Cargo dependency "
                            "spec (e.g. 'serde = \"1\"') or a crate name: %r" % (dep,))

    fuzz = manifest.get("fuzz", {})
    if fuzz is None:
        fuzz = {}
    if not isinstance(fuzz, dict):
        errors.append("fuzz must be a mapping")
    else:
        if "custom_mutator" in fuzz:
            if not isinstance(fuzz["custom_mutator"], bool):
                errors.append("fuzz.custom_mutator must be a boolean")
            elif fuzz["custom_mutator"]:
                errors.append("custom_mutator is not supported for rust targets")
        if "target_functions" in fuzz:
            tf = fuzz["target_functions"]
            if not isinstance(tf, list):
                errors.append("fuzz.target_functions must be a list of strings")
            elif tf:
                errors.append("target_functions/coverage gates are not supported for "
                              "rust targets (C/C++ only)")
        if "require_checked_returns" in fuzz:
            rcr = fuzz["require_checked_returns"]
            if not isinstance(rcr, list):
                errors.append("fuzz.require_checked_returns must be a list of strings")
            elif rcr:
                errors.append("semantic C-AST gates are not supported for rust targets")
        if "require_input_derived" in fuzz:
            rid = fuzz["require_input_derived"]
            if not isinstance(rid, bool):
                errors.append("fuzz.require_input_derived must be a boolean")
            elif rid:
                errors.append("semantic C-AST gates are not supported for rust targets")
    return errors


# ---------------------------------------------------------------------------
# Rust lexical stripping + lint
# ---------------------------------------------------------------------------

def _blank_rust_comments_strings(text):
    """Blank Rust comments and string/raw-string/char literal contents.

    Returns a same-length string with newlines preserved so line numbers stay
    accurate. Handles ``//``, nested ``/* ... */``, normal/byte/C strings,
    ``r#"..."#`` style raw strings (including ``br``/``cr`` prefixes), char
    literals (distinguishing lifetimes like ``'a`` from ``'x'``). This is a
    documented heuristic; it does not tokenize macros or full Rust grammar.
    """
    out = list(text)
    n = len(text)

    def blank(a, b):
        for k in range(a, min(b, n)):
            if out[k] != "\n":
                out[k] = " "

    def ident_char(ch):
        return ch.isalnum() or ch == "_"

    def raw_string_start(i):
        j = i
        if text[j] in "bc":
            if j > 0 and ident_char(text[j - 1]):
                return None
            j += 1
            if j >= n or text[j] != "r":
                return None
        elif text[j] == "r":
            if j > 0 and ident_char(text[j - 1]):
                return None
        else:
            return None
        j += 1
        hashes = 0
        while j < n and text[j] == "#":
            hashes += 1
            j += 1
        if j < n and text[j] == '"':
            return j, hashes
        return None

    i = 0
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            j = i + 2
            while j < n and text[j] != "\n":
                j += 1
            blank(i, j)
            i = j
            continue
        if c == "/" and nxt == "*":
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if text[j] == "/" and j + 1 < n and text[j + 1] == "*":
                    depth += 1
                    j += 2
                elif text[j] == "*" and j + 1 < n and text[j + 1] == "/":
                    depth -= 1
                    j += 2
                else:
                    j += 1
            blank(i, j)
            i = j
            continue
        raw = raw_string_start(i)
        if raw is not None:
            qpos, hashes = raw
            term = '"' + "#" * hashes
            end = text.find(term, qpos + 1)
            stop = n if end == -1 else end + len(term)
            blank(i, stop)
            i = stop
            continue
        qpos = None
        if c == '"':
            qpos = i
        elif c in ("b", "c") and nxt == '"' and (i == 0 or not ident_char(text[i - 1])):
            qpos = i + 1
        if qpos is not None:
            j = qpos + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == '"':
                    j += 1
                    break
                j += 1
            j = min(j, n)
            blank(i, j)
            i = j
            continue
        if c == "'":
            j = i + 1
            if j < n:
                if text[j] == "\\":
                    k = j + 2
                    if j + 1 < n and text[j + 1] == "u" and j + 2 < n and text[j + 2] == "{":
                        k = j + 3
                        while k < n and text[k] != "}":
                            k += 1
                        if k < n:
                            k += 1
                    elif j + 1 < n and text[j + 1] == "x":
                        k = j + 4
                    while k < n and text[k] != "'" and k - i < 16:
                        k += 1
                    if k < n and text[k] == "'":
                        blank(i, k + 1)
                        i = k + 1
                        continue
                elif j + 1 < n and text[j + 1] == "'" and text[j] != "\n":
                    blank(i, j + 2)
                    i = j + 2
                    continue
            i += 1
            continue
        i += 1
    return "".join(out)


def _split_top_level_commas(text):
    parts = []
    depth = 0
    start = 0
    for idx, ch in enumerate(text):
        if ch in "{([":
            depth += 1
        elif ch in "})]":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            parts.append(text[start:idx])
            start = idx + 1
    parts.append(text[start:])
    return [p.strip() for p in parts if p.strip()]


def _expand_use_tree(tree):
    """Expand a Rust use tree into [(canonical_path, alias), ...]."""
    tree = tree.strip().lstrip(":")
    if not tree:
        return []
    if tree.endswith("}") and "{" in tree:
        idx = tree.find("{")
        prefix = tree[:idx].strip().rstrip(":")
        inner = tree[idx + 1:tree.rfind("}")]
        out = []
        for part in _split_top_level_commas(inner):
            for full, alias in _expand_use_tree(part):
                if full == "self" or full.endswith("::self"):
                    full_path = prefix
                    alias_name = alias if alias != "self" else prefix.split("::")[-1]
                else:
                    full_path = (prefix + "::" + full) if prefix else full
                    alias_name = alias if alias != full.split("::")[-1] else full_path.split("::")[-1]
                if full_path:
                    out.append((full_path, alias_name))
        return out
    alias = None
    if " as " in tree:
        tree, alias = tree.split(" as ", 1)
        tree = tree.strip()
        alias = alias.strip()
    if tree == "*" or tree.endswith("::*"):
        return []
    if alias is None:
        alias = tree.split("::")[-1]
    return [(tree, alias)] if tree else []


def _parse_use_aliases(code):
    aliases = {}
    for m in re.finditer(r"\buse\s+([^;]+);", code, re.S):
        for full, alias in _expand_use_tree(m.group(1)):
            if alias and alias not in ("self", "_"):
                aliases[alias] = full
    return aliases


def _parse_use_wildcards(code):
    """Return module prefixes imported with ``use path::*;``."""
    prefixes = []
    for m in re.finditer(
            r"\buse\s+((?:::)?[A-Za-z_][A-Za-z0-9_]*(?:\s*::\s*[A-Za-z_][A-Za-z0-9_]*)*)"
            r"\s*::\s*\*\s*;", code, re.S):
        prefix = re.sub(r"\s+", "", m.group(1)).lstrip(":")
        if prefix and prefix not in prefixes:
            prefixes.append(prefix)
    return prefixes


def _blank_use_statements(code):
    out = list(code)
    for m in re.finditer(r"\buse\s+[^;]+;", code, re.S):
        for k in range(m.start(), m.end()):
            if out[k] != "\n":
                out[k] = " "
    return "".join(out)


_RUST_QUALIFIED_RULES = [
    ("error",
     re.compile(r"(?<![\w:])(?:std\s*::\s*)?process\s*::\s*(?:exit|abort)\s*\("),
     "process::exit()/abort() breaks the fuzz loop"),
    ("error",
     re.compile(r"(?<![\w:])(?:std\s*::\s*)?process\s*::\s*Command\b"),
     "std::process::Command is forbidden in targets"),
    ("error",
     re.compile(r"(?<![\w:])(?:std\s*::\s*)?time\s*::\s*(?:Instant|SystemTime)\b"),
     "std::time::Instant/SystemTime breaks determinism"),
    ("error",
     re.compile(r"\b(?:SystemTime|Instant)\s*::\s*now\s*\("),
     "std::time::Instant/SystemTime breaks determinism"),
    ("error",
     re.compile(r"\brand\s*::\s*(?:thread_rng|random)\b|\bthread_rng\s*\("),
     "thread_rng()/rand::random breaks determinism"),
    ("warn",
     re.compile(r"(?<![\w:])(?:std\s*::\s*)?fs\s*::"),
     "file I/O slows fuzzing"),
    ("error",
     re.compile(r"(?<![\w:])(?:std\s*::\s*)?net\s*::"),
     "network I/O is forbidden in targets"),
    ("warn",
     re.compile(r"(?<![\w:])(?:std\s*::\s*)?env\s*::\s*(?:var|vars|var_os|set_var|remove_var)\b"),
     "getenv() can break determinism"),
    ("warn",
     re.compile(r"\b(?:println|eprintln|print|dbg)\s*!"),
     "printing slows fuzzing"),
    ("warn",
     re.compile(r"(?<![\w:])thread\s*::\s*spawn\b"),
     "threads must be joined before return"),
]

# Note: comments/strings are blanked before this regex runs, so the "C" ABI
# string literal becomes whitespace; accept both extern "C" and the blanked form.
_LLVMFUZZER_ENTRY_RE = re.compile(
    r"#\s*\[\s*(?:unsafe\s*\(\s*)?no_mangle(?:\s*\))?\s*\]"
    r"(?:\s|#\s*\[[^\]]*\])*"
    r"(?:pub\s+)?(?:unsafe\s+)?extern\s+(?:\"C\"\s+)?fn\s+LLVMFuzzerTestOneInput\b",
    re.S)
_FUZZ_TARGET_MACRO_RE = re.compile(r"\bfuzz_target\s*!")


def _line_of(text, pos):
    return text.count("\n", 0, pos) + 1


def _bare_import_rules(aliases):
    """Build regex rules for bare identifiers imported via ``use``."""
    rules = []
    for alias, canonical in aliases.items():
        esc = re.escape(alias)
        if canonical in ("std::process::exit", "std::process::abort"):
            rules.append(("error", re.compile(r"\b%s\s*\(" % esc),
                          "process::exit()/abort() breaks the fuzz loop"))
        elif canonical == "std::process::Command":
            rules.append(("error", re.compile(r"\b%s\b" % esc),
                          "std::process::Command is forbidden in targets"))
        elif canonical in ("std::time::Instant", "std::time::SystemTime"):
            rules.append(("error", re.compile(r"\b%s\b" % esc),
                          "std::time::Instant/SystemTime breaks determinism"))
        elif canonical in ("rand::thread_rng", "rand::random"):
            rules.append(("error", re.compile(r"\b%s\s*\(" % esc),
                          "thread_rng()/rand::random breaks determinism"))
        elif canonical == "std::fs":
            rules.append(("warn", re.compile(r"\b%s\s*::" % esc),
                          "file I/O slows fuzzing"))
        elif canonical.startswith("std::fs::"):
            rules.append(("warn", re.compile(r"\b%s\b" % esc),
                          "file I/O slows fuzzing"))
        elif canonical == "std::net":
            rules.append(("error", re.compile(r"\b%s\s*::" % esc),
                          "network I/O is forbidden in targets"))
        elif canonical.startswith("std::net::"):
            rules.append(("error", re.compile(r"\b%s\b" % esc),
                          "network I/O is forbidden in targets"))
        elif canonical == "std::env":
            rules.append(("warn",
                          re.compile(r"\b%s\s*::\s*(?:var|vars|var_os|set_var|remove_var)\b" % esc),
                          "getenv() can break determinism"))
        elif canonical in ("std::env::var", "std::env::vars", "std::env::var_os",
                           "std::env::set_var", "std::env::remove_var"):
            rules.append(("warn", re.compile(r"\b%s\b" % esc),
                          "getenv() can break determinism"))
        elif canonical == "std::process":
            rules.append(("error",
                          re.compile(r"\b%s\s*::\s*(?:exit|abort)\s*\(" % esc),
                          "process::exit()/abort() breaks the fuzz loop"))
            rules.append(("error", re.compile(r"\b%s\s*::\s*Command\b" % esc),
                          "std::process::Command is forbidden in targets"))
        elif canonical == "std::time":
            rules.append(("error",
                          re.compile(r"\b%s\s*::\s*(?:Instant|SystemTime)\b" % esc),
                          "std::time::Instant/SystemTime breaks determinism"))
        elif canonical == "std::fs":
            rules.append(("warn", re.compile(r"\b%s\s*::" % esc),
                          "file I/O slows fuzzing"))
        elif canonical == "std::net":
            rules.append(("error", re.compile(r"\b%s\s*::" % esc),
                          "network I/O is forbidden in targets"))
        elif canonical == "std::env":
            rules.append(("warn",
                          re.compile(r"\b%s\s*::\s*(?:var|vars|var_os|set_var|remove_var)\b" % esc),
                          "getenv() can break determinism"))
        elif canonical == "rand":
            rules.append(("error",
                          re.compile(r"\b%s\s*::\s*(?:thread_rng|random)\b" % esc),
                          "thread_rng()/rand::random breaks determinism"))
    return rules


def _wildcard_rules(prefixes):
    """Rules for wildcard-imported items (best-effort, fail-closed lexical)."""
    rules = []
    for prefix in prefixes:
        if prefix == "std::process":
            rules.append(("error", re.compile(r"(?<![\w:])(?:exit|abort)\s*\("),
                          "process::exit()/abort() breaks the fuzz loop"))
            rules.append(("error", re.compile(r"(?<![\w:])Command\b"),
                          "std::process::Command is forbidden in targets"))
        elif prefix == "std::time":
            rules.append(("error",
                          re.compile(r"(?<![\w:])(?:Instant|SystemTime)\b"),
                          "std::time::Instant/SystemTime breaks determinism"))
        elif prefix == "std::net":
            rules.append(("error", re.compile(r"(?<![\w:])net\s*::|\bTcpStream\b|\bUdpSocket\b"),
                          "network I/O is forbidden in targets"))
        elif prefix == "std::fs":
            rules.append(("warn", re.compile(r"(?<![\w:])(?:File|read_to_string|write)\b"),
                          "file I/O slows fuzzing"))
        elif prefix == "rand":
            rules.append(("error", re.compile(r"(?<![\w:])(?:thread_rng|random)\s*\("),
                          "thread_rng()/rand::random breaks determinism"))
    return rules


def lint_rust_target(target_dir, manifest):
    """Lint a Rust cargo-fuzz target; return validator-shaped findings.

    Findings are ``{"severity": "error"|"warn", "file": src, "line": int,
    "message": str}``. Entry-point requirement: a ``fuzz_target!(...)`` macro
    invocation or ``#[no_mangle] pub extern "C" fn LLVMFuzzerTestOneInput``
    (``#[unsafe(no_mangle)]`` is also accepted). Forbidden constructs:
    ``process::exit``/``abort``, ``std::process::Command``, time
    (``Instant``/``SystemTime``), random (``rand::thread_rng``/``rand::random``),
    network I/O (error); file I/O (``std::fs``), env reads, printing and thread
    spawn are warnings, mirroring the C/Python lint severities. ``unsafe`` and
    panics are allowed. Comments/strings are blanked before scanning (lexical
    heuristic, not a parser).
    """
    findings = []
    target_dir = Path(target_dir)
    sources = manifest.get("sources") if isinstance(manifest, dict) else None
    if not isinstance(sources, list) or not sources:
        return [{"severity": "error", "file": "manifest.yaml", "line": 0,
                 "message": "missing rust source entry in manifest"}]
    entry_seen = False
    for src in sources:
        if not isinstance(src, str) or not _safe_relative_path(src):
            findings.append({"severity": "error", "file": str(src), "line": 0,
                             "message": "source path must be relative inside the target dir"})
            continue
        path = target_dir / src
        if not path.is_file():
            findings.append({"severity": "error", "file": src, "line": 0,
                             "message": "source file missing"})
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        stripped = _blank_rust_comments_strings(text)
        if _FUZZ_TARGET_MACRO_RE.search(stripped) or _LLVMFUZZER_ENTRY_RE.search(stripped):
            entry_seen = True
        aliases = _parse_use_aliases(stripped)
        wildcards = _parse_use_wildcards(stripped)
        body = _blank_use_statements(stripped)
        rules = (list(_RUST_QUALIFIED_RULES) + _bare_import_rules(aliases)
                 + _wildcard_rules(wildcards))
        file_findings = []
        seen = set()
        for sev, rx, msg in rules:
            for m in rx.finditer(body):
                line = _line_of(body, m.start())
                key = (sev, line, msg)
                if key in seen:
                    continue
                seen.add(key)
                file_findings.append({"severity": sev, "file": src, "line": line,
                                      "message": msg})
        file_findings.sort(key=lambda f: (f["line"], f["severity"], f["message"]))
        findings.extend(file_findings)
    if not entry_seen:
        first = str(sources[0]) if isinstance(sources[0], str) else "manifest.yaml"
        findings.append({
            "severity": "error", "file": first, "line": 0,
            "message": ("missing fuzz target entry point: use libfuzzer_sys::fuzz_target! "
                        "(|data: &[u8]| ...) or #[no_mangle] pub extern \"C\" fn "
                        "LLVMFuzzerTestOneInput"),
        })
    return findings


def rust_lint_findings(target_dir, manifest):
    """Alias for :func:`lint_rust_target` with a validator-oriented name."""
    return lint_rust_target(target_dir, manifest)


# ---------------------------------------------------------------------------
# Toolchain detection
# ---------------------------------------------------------------------------

def _run_capture(cmd, timeout=15):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None, ""
    except (OSError, ValueError):
        return None, ""
    out = r.stdout or ""
    if r.stderr:
        out = (out + "\n" + r.stderr) if out else r.stderr
    return r.returncode, out


def _first_nonempty_line(text):
    for line in (text or "").splitlines():
        if line.strip():
            return line.strip()[:200]
    return None


def detect_rust_toolchain(timeout=15):
    """Probe cargo, rustup, cargo-fuzz and nightly availability.

    Returns a dict with top-level ``available`` (cargo-fuzz build is usable),
    ``backend`` ("cargo-fuzz" or None), ``detail`` (human summary), plus
    per-component details and ``cargo_prefix`` (``["cargo", "+nightly"]`` or
    ``["cargo"]``) for build_rust_target.
    """
    cargo_path = shutil.which("cargo")
    rustup_path = shutil.which("rustup")
    cargo_fuzz_path = shutil.which("cargo-fuzz")

    cargo = {"available": bool(cargo_path), "path": cargo_path, "version": None}
    if cargo_path:
        rc, out = _run_capture([cargo_path, "--version"], timeout=timeout)
        if rc == 0:
            cargo["version"] = _first_nonempty_line(out)

    rustup = {"available": bool(rustup_path), "path": rustup_path, "version": None}
    if rustup_path:
        rc, out = _run_capture([rustup_path, "--version"], timeout=timeout)
        if rc == 0:
            rustup["version"] = _first_nonempty_line(out)

    cargo_fuzz = {"available": False, "path": cargo_fuzz_path, "version": None}
    cargo_fuzz_probe_error = None
    if cargo_path:
        rc, out = _run_capture([cargo_path, "fuzz", "--version"], timeout=timeout)
        if rc == 0:
            cargo_fuzz["available"] = True
            cargo_fuzz["version"] = _first_nonempty_line(out)
        else:
            cargo_fuzz_probe_error = _first_nonempty_line(out)
    else:
        cargo_fuzz_probe_error = "cargo not found"

    nightly = {"available": False, "toolchain": None, "version": None}
    if rustup["available"]:
        rc, out = _run_capture([rustup_path, "toolchain", "list"], timeout=timeout)
        if rc == 0:
            for line in out.splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("info:"):
                    continue
                name = stripped.split()[0]
                if name.startswith("nightly"):
                    nightly["toolchain"] = name
                    break
        if nightly["toolchain"]:
            if cargo_path:
                rc, out = _run_capture([cargo_path, "+nightly", "--version"], timeout=timeout)
                if rc == 0:
                    nightly["available"] = True
                    nightly["version"] = _first_nonempty_line(out)
            if not nightly["available"]:
                # rustup knows the toolchain name; keep it usable even if the
                # version probe failed for an unusual shim setup.
                nightly["available"] = True
    elif cargo["available"] and cargo["version"] and "nightly" in cargo["version"]:
        nightly["available"] = True
        nightly["toolchain"] = "default"
        nightly["version"] = cargo["version"]

    use_nightly_flag = bool(rustup["available"] and nightly["available"])
    if use_nightly_flag:
        cargo_prefix = ["cargo", "+nightly"]
    elif cargo["available"] and nightly["available"]:
        cargo_prefix = ["cargo"]
    else:
        cargo_prefix = ["cargo"]

    available = bool(cargo["available"] and cargo_fuzz["available"] and nightly["available"])
    if available:
        backend = "cargo-fuzz"
        parts = []
        if cargo_fuzz["version"]:
            parts.append(cargo_fuzz["version"])
        if cargo["version"]:
            parts.append(cargo["version"])
        if nightly["toolchain"]:
            parts.append("toolchain=%s" % nightly["toolchain"])
        detail = "cargo-fuzz available (%s)" % ("; ".join(parts) or "cargo fuzz --version ok")
    else:
        backend = None
        missing = []
        if not cargo["available"]:
            missing.append("cargo not found (install rustup: https://rustup.rs)")
        if not cargo_fuzz["available"]:
            reason = " (probe: %s)" % cargo_fuzz_probe_error if cargo_fuzz_probe_error else ""
            missing.append("cargo-fuzz not available%s; install with: cargo install cargo-fuzz" % reason)
        if not nightly["available"]:
            missing.append("rust nightly toolchain not installed; install with: "
                           "rustup toolchain install nightly")
        detail = "; ".join(missing) or "rust cargo-fuzz toolchain unavailable"

    return {
        "available": available,
        "backend": backend,
        "detail": detail,
        "cargo": cargo,
        "rustup": rustup,
        "cargo_fuzz": cargo_fuzz,
        "nightly": nightly,
        "cargo_prefix": cargo_prefix,
    }


# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------

def rust_target_name(name):
    """Derive a deterministic, path-safe cargo-fuzz target name from manifest name."""
    raw = name if isinstance(name, str) else "fuzz_target"
    safe = re.sub(r"[^A-Za-z0-9_]", "_", raw.strip())
    safe = re.sub(r"_+", "_", safe).strip("_")
    if not safe:
        safe = "fuzz_target"
    if safe[0].isdigit():
        safe = "fuzz_" + safe
    return safe[:64]


def _cargo_dep_name(spec):
    m = _CARGO_DEP_NAME_RE.match(spec.strip())
    return m.group(1) if m else None


def _render_cargo_deps(cargo_deps):
    """Render dependency lines, always including libfuzzer-sys = "0.4"."""
    lines = []
    seen = set()
    for spec in cargo_deps or []:
        if not _valid_cargo_dep_spec(spec):
            raise ValueError("unsafe cargo dependency spec: %r" % (spec,))
        s = spec.strip()
        name = _cargo_dep_name(s)
        if not name or name in seen:
            continue
        seen.add(name)
        if name == "libfuzzer-sys":
            # Keep the canonical libFuzzer runtime dependency; ignore a duplicate
            # declaration so Cargo.toml never has duplicate keys.
            continue
        if "=" in s:
            lines.append(s)
        else:
            lines.append('%s = "*"' % s)
    return ['libfuzzer-sys = "0.4"'] + lines


def _cargo_toml_root(target_name):
    pkg = "aifuzz_%s_harness" % target_name
    return (
        "# Generated by AIFuzz rust_adapter; deterministic cargo project root.\n"
        "[package]\n"
        'name = "%s"\n'
        'version = "0.0.0"\n'
        'edition = "2021"\n'
        "publish = false\n"
        "\n"
        "[workspace]\n"
        "\n"
        "[lib]\n"
        'path = "src/lib.rs"\n' % pkg
    )


def _cargo_toml_fuzz(target_name, dep_lines):
    pkg = "aifuzz_%s_fuzz" % target_name
    deps = "\n".join(dep_lines)
    return (
        "# Generated by AIFuzz rust_adapter for cargo-fuzz.\n"
        "[package]\n"
        'name = "%s"\n'
        'version = "0.0.0"\n'
        "publish = false\n"
        'edition = "2021"\n'
        "\n"
        "[package.metadata]\n"
        "cargo-fuzz = true\n"
        "\n"
        "# Keep the fuzz crate its own workspace so cargo-fuzz builds into\n"
        "# fuzz/target/<triple>/release/<target> and never mutates target_dir.\n"
        "[workspace]\n"
        "\n"
        "[dependencies]\n"
        "%s\n"
        "\n"
        "[[bin]]\n"
        'name = "%s"\n'
        'path = "fuzz_targets/%s.rs"\n'
        "test = false\n"
        "doc = false\n"
        "bench = false\n" % (pkg, deps, target_name, target_name)
    )


def _find_rust_binary(build_dir, target_name):
    build_dir = Path(build_dir)
    suffixes = ["", ".exe"]
    patterns = [
        "fuzz/target/*/release/%s%s",
        "fuzz/target/release/%s%s",
        "target/*/release/%s%s",
        "target/release/%s%s",
    ]
    for pat in patterns:
        for suf in suffixes:
            matches = sorted(build_dir.glob(pat % (target_name, suf)))
            files = [p for p in matches if p.is_file()]
            if files:
                return files[0]
    return None


def build_rust_target(target_dir, manifest, engine, sanitizer, build_dir,
                      engines=None, timeout=600):
    """Build a Rust cargo-fuzz target into ``build_dir``.

    Generates a deterministic Cargo project inside ``build_dir``:
      * ``Cargo.toml`` + ``src/lib.rs`` (root harness package)
      * ``fuzz/Cargo.toml`` (standalone workspace, libfuzzer-sys = "0.4",
        optional dependencies from ``manifest.build.cargo_deps``, one ``[[bin]]``)
      * ``fuzz/fuzz_targets/<target>.rs`` copied from the manifest source

    ``target_dir`` is only read, never modified. Runs
    ``cargo +nightly fuzz build --sanitizer address <target>`` when rustup
    nightly is present, otherwise ``cargo fuzz build --sanitizer address
    <target>`` (when the active cargo is nightly). Returns
    ``(binary_path, None)`` on success or ``(None, error_message)`` on failure.
    The built binary is a standard libFuzzer executable, so existing
    validator/verify/triage libFuzzer flags and ``classify_crash_output`` work.
    ``engines`` is accepted for validator call-site symmetry; the Rust
    toolchain is probed via :func:`detect_rust_toolchain`.
    """
    if engine != "libfuzzer":
        return None, "rust targets support only the libfuzzer engine (cargo-fuzz)"
    if sanitizer != "address":
        return None, "rust targets support only the address sanitizer (cargo-fuzz --sanitizer address)"
    if not isinstance(manifest, dict):
        return None, "manifest must be a mapping"
    if manifest.get("language") != RUST_LANGUAGE:
        return None, "manifest language must be 'rust'"
    sources = manifest.get("sources")
    if (not isinstance(sources, list) or len(sources) != 1
            or not isinstance(sources[0], str)
            or not sources[0].strip().endswith(RUST_TARGET_SUFFIX)
            or not _safe_relative_path(sources[0])):
        return None, "rust targets require exactly one relative .rs source file"
    src_path = Path(target_dir) / sources[0]
    if not src_path.is_file():
        return None, "source file missing: %s" % sources[0]

    build = manifest.get("build") or {}
    if not isinstance(build, dict):
        return None, "build must be a mapping"
    cargo_deps = build.get("cargo_deps") or []
    if not isinstance(cargo_deps, list) or not all(isinstance(d, str) for d in cargo_deps):
        return None, "build.cargo_deps must be a list of strings"
    try:
        dep_lines = _render_cargo_deps(cargo_deps)
    except ValueError as e:
        return None, str(e)

    toolchain = detect_rust_toolchain()
    if not toolchain.get("available"):
        return None, ("cargo-fuzz toolchain is required for rust targets: %s"
                      % (toolchain.get("detail") or "unavailable"))

    target_name = rust_target_name(manifest.get("name"))
    build_dir = Path(build_dir)
    build_dir.mkdir(parents=True, exist_ok=True)
    (build_dir / "src").mkdir(parents=True, exist_ok=True)
    (build_dir / "src" / "lib.rs").write_text("// AIFuzz rust_adapter harness root.\n",
                                             encoding="utf-8")
    (build_dir / "Cargo.toml").write_text(_cargo_toml_root(target_name), encoding="utf-8")
    fuzz_dir = build_dir / "fuzz"
    targets_dir = fuzz_dir / "fuzz_targets"
    targets_dir.mkdir(parents=True, exist_ok=True)
    (fuzz_dir / "Cargo.toml").write_text(_cargo_toml_fuzz(target_name, dep_lines),
                                         encoding="utf-8")
    # Copy source bytes only; target_dir stays untouched.
    (targets_dir / ("%s.rs" % target_name)).write_bytes(src_path.read_bytes())

    prefix = toolchain.get("cargo_prefix")
    if not prefix:
        nightly_info = toolchain.get("nightly")
        nightly_ok = (nightly_info.get("available") if isinstance(nightly_info, dict)
                      else bool(nightly_info))
        prefix = ["cargo", "+nightly"] if nightly_ok else ["cargo"]
    cmd = list(prefix) + ["fuzz", "build", "--sanitizer", "address", target_name]
    try:
        r = subprocess.run(cmd, cwd=str(build_dir), capture_output=True, text=True,
                           timeout=timeout)
    except subprocess.TimeoutExpired as e:
        out = ""
        for part in (e.stdout, e.stderr):
            if isinstance(part, bytes):
                out += part.decode("utf-8", "replace")
            elif isinstance(part, str):
                out += part
        tail = ("\n" + out[-2000:]) if out else ""
        return None, "cargo fuzz build timed out after %ss%s" % (timeout, tail)
    except OSError as e:
        return None, "failed to run cargo fuzz build: %s" % e
    if r.returncode != 0:
        out = ((r.stderr or "") + (("\n" + r.stdout) if r.stdout else "")).strip()
        return None, ("cargo fuzz build failed (exit %s): %s"
                      % (r.returncode, out[-4000:]))
    binary = _find_rust_binary(build_dir, target_name)
    if binary is None:
        return None, ("cargo fuzz build succeeded but binary was not found under %s "
                      "(expected fuzz/target/*/release/%s)" % (build_dir, target_name))
    return binary, None


def validator_integration_notes():
    """Summary of how the Rust adapter is wired into the AIFuzz pipeline."""
    return [
        "validator: language 'rust', build.cargo_deps, validate_rust_manifest, "
        "lint_rust_target, build_rust_target and coverage-skip are wired; "
        "doctor reports detect_rust_toolchain() availability.",
        "validator.build_target routes rust/libfuzzer builds to build_rust_target "
        "(returns (binary, err)); cargo-fuzz output is a libFuzzer binary.",
        "validator.build_coverage_binary reports coverage skipped for rust; "
        "target_functions/semantic gates are rejected by validate_rust_manifest.",
        "scope.py skips Rust std/core/alloc and cargo registry frames and maps the "
        "cargo-fuzz copied source path back to the manifest source for scope checks.",
        "verify/triage: ASan paths work unchanged; AFL++ cross-check is skipped for "
        "rust (maximum verified level L2 unless a non-AFL++ cross-check is added); "
        "plain panics may be distinguished with is_rust_panic_output as rust-panic.",
        "CI/Colab: run scripts/setup_rust.sh (rustup nightly + cargo-fuzz, idempotent) "
        "before validating examples/rust/rust_demo; set AIFUZZ_TARGETS_DIRS=examples/rust "
        "for non-check commands.",
    ]
