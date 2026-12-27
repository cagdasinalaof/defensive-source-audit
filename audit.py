"""Offline, explicit-file defensive source audit; no external dependencies."""
from __future__ import annotations

import argparse
import ast
import json
import os
import re
import stat
import sys
import tomllib
import unicodedata
from pathlib import PurePosixPath
from typing import Any

VERSION = "0.4.1"
MAX_FILE = 512 * 1024
MAX_TOTAL = 4 * 1024 * 1024
MAX_FILES = 100
MAX_FINDINGS = 1000
MAX_INVENTORY = 2000
MAX_AST_NODES = 50000
MAX_LINE = 8192
MAX_SELECTION_FILE = 32768
MAX_COMPARISON_REPORT = 2 * 1024 * 1024
SOURCE_SUFFIXES = {".py", ".js", ".mjs", ".ts", ".tsx", ".jsx", ".json",
                   ".toml", ".txt", ".md", ".yaml", ".yml", ".css", ".html"}
DENIED_PARTS = {".git", ".ssh", ".aws", ".env", "secrets", "credentials",
                "private", "node_modules", "__pycache__", "venv", "data",
                "backups", "uploads", "sessions", "logs"}
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,59}$")
REQ = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]{0,59})(?:\[[A-Za-z0-9,._-]+\])?\s*(.*)$")
PY_RELEASE = r"[0-9]{1,16}(?:\.[0-9]{1,16}){0,4}"
PY_VERSION = re.compile(PY_RELEASE + r"(?:(?:a|b|rc)[0-9]{1,12})?(?:\.post[0-9]{1,12})?(?:\.dev[0-9]{1,12})?(?:\+[A-Za-z0-9]{1,12}(?:[._-][A-Za-z0-9]{1,12}){0,5})?", re.IGNORECASE)
PY_WILDCARD = re.compile(PY_RELEASE + r"\.\*")
EXACT_JS = re.compile(r"^\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]{1,24})?$")
PLACEHOLDERS = {"example", "placeholder", "changeme", "dummy", "test",
                "your_api_key", "your_token", "your_password", "not-a-secret",
                "none", "null", "redacted"}
# Original, intentionally coarse indicators, not an upstream detector/rule copy.
# Separate bounded key recognition from value recognition. This prevents a
# non-credential annotation from consuming a later credential default.
LITERAL_KEY = r"(?<![A-Za-z0-9_-])[\"']?(?:--)?([A-Za-z_][A-Za-z0-9_-]{0,79})[\"']?"
KEY_CANDIDATE = re.compile(LITERAL_KEY)
ASSIGN_VALUE = re.compile(
    r"[ \t]{0,64}(?::[ \t]{0,32}[A-Za-z_][A-Za-z0-9_. |]{0,63}(?:\[[A-Za-z0-9_., |\[\]]{1,63}\])?[ \t]{0,32}=|[:=])"
    r"[ \t]{0,64}([\"'])([^\"'\r\n]{8,512})\1")
YAML_PLAIN = re.compile(
    r"^[ \t]{0,64}" + LITERAL_KEY + r"[ \t]{0,32}:[ \t]{1,32}([A-Za-z0-9_./+~-]{8,512})(?:[ \t]{0,32}(?:#.*)?$)")
FLAG_PLAIN = re.compile(
    r"(?<![A-Za-z0-9_-])--([A-Za-z_][A-Za-z0-9_-]{0,79})[ \t]{0,16}=[ \t]{0,16}([A-Za-z0-9_./+~-]{8,512})(?=$|[ \t\"'])")
# Explicit credential-name families only; generic "key"/"token" suffixes
# would match unrelated metadata. Exact generic names are separately listed.
CREDENTIAL_SUFFIXES = ("apikey", "apitoken", "apisecret", "accesstoken", "secretkey",
                       "secretaccesskey", "accesskeyid", "password", "passwd",
                       "clientsecret", "authtoken", "privatekey", "refreshtoken",
                       "bearertoken", "consumersecret", "signingkey", "dbpass", "databasepass",
                       "slacktoken", "jwtsecret", "appsecret", "secretkeybase")
CREDENTIAL_EXACT = {"token", "secret", "passphrase", "accesskey"}
# Only whole-variable references are suppressible. A string containing a
# literal suffix/default/expression is not silently treated as a reference.
PURE_REFERENCE = re.compile(
    r"(?:\$[A-Za-z_][A-Za-z0-9_]{0,79}|\$\{[A-Za-z_][A-Za-z0-9_]{0,79}\}|"
    r"\$\{\{[ \t]{0,8}(?:secrets|env)\.[A-Za-z_][A-Za-z0-9_]{0,79}[ \t]{0,8}\}\})")
PLAIN_CONFIG = re.compile(
    r"^[ \t]{0,64}(?:(export|ENV|ARG)[ \t]{1,32})?([A-Za-z_][A-Za-z0-9_]{0,79})"
    r"[ \t]{0,16}=[ \t]{0,16}([A-Za-z0-9_./+~-]{8,512})(?:[ \t]{0,32}(?:#.*)?$)")
COMPOSE_ENV = re.compile(
    r"^[ \t]{0,64}-[ \t]{1,32}([\"']?)([A-Za-z_][A-Za-z0-9_]{0,79})="
    r"([A-Za-z0-9_./+~-]{8,512})\1(?:[ \t]{0,32}(?:#.*)?$)")
UNSUPPORTED_MANIFESTS = {"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml",
                         "pnpm-lock.yml", "uv.lock", "poetry.lock", "pdm.lock",
                         "pipfile.lock", "pipfile", "yarn.lock", "requirements.lock",
                         "setup.cfg", "environment.yml", "environment.yaml", "conda-lock.yml", "conda-lock.yaml"}
PRIVATE_KEY = re.compile(r"-----BEGIN (?:[A-Z0-9 ]{0,40} )?PRIVATE KEY-----")
TOKEN_SHAPE = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{25,}|"
                         r"sk-[A-Za-z0-9_-]{24,}|hf_[A-Za-z0-9]{20,})\b")
BEARER = re.compile(r"(?i)\bBearer[ \t]{1,64}[A-Za-z0-9._~-]{24,}\b")
CASE_CONTRACT = {
    "guest_to_private_route": {401, 403},
    "member_to_admin_route": {401, 403},
    "member_to_other_owner": {401, 403, 404},
    "expired_session": {401, 403},
    "logged_out_session": {401, 403},
    "permitted_owner": {200, 204},
    "quota_exhausted": {429},
}

class ScopeError(Exception):
    """Public, fixed reason only; never include an untrusted filename/content."""


class SelectionError(ScopeError):
    def __init__(self, line: int, detail: str):
        super().__init__("invalid_selection_file")
        self.line = line
        self.detail = detail

def excluded_component(part: str) -> bool:
    low = part.lower()
    return (part.startswith(".") or low in DENIED_PARTS or
            any(word in low for word in ("credential", "secret", "privatekey", "private_key")))

def unsupported_manifest(base: str) -> bool:
    return (base in UNSUPPORTED_MANIFESTS or
            base.startswith("constraints") and base.endswith((".txt", ".in", ".lock")) or
            base.startswith("requirements") and base.endswith((".in", ".lock")))

def requirement_manifest(name: str) -> bool:
    parts = PurePosixPath(name.lower()).parts
    base = parts[-1]
    return base.endswith(".txt") and (
        base.startswith("requirements") or
        re.search(r"(?:^|[-_.])requirements(?:[-_.]|$)", base) is not None or
        "requirements" in parts[:-1])


def checked_parts(name: str) -> tuple[str, ...]:
    if not isinstance(name, str) or not name or len(name) > 180 or "\\" in name:
        raise ScopeError("unsafe_path")
    # Reject literal components before normalisation, including "." and "//".
    p = name.split("/")
    if any(not part or part in {".", ".."} for part in p):
        raise ScopeError("unsafe_path")
    for part in p:
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,80}", part):
            raise ScopeError("unsafe_path")
        if excluded_component(part):
            raise ScopeError("excluded_path")
    final = PurePosixPath(name)
    if unsupported_manifest(final.name.lower()) or (
            ("requirements" in tuple(x.lower() for x in p[:-1]) or
             re.search(r"(?:^|[-_.])requirements(?:[-_.]|$)", final.name.lower()))
            and final.suffix.lower() in {".in", ".lock"}):
        raise ScopeError("unsupported_manifest_type")
    if final.suffix.lower() not in SOURCE_SUFFIXES:
        raise ScopeError("unsupported_file_type")
    return tuple(p)

def open_root(path: str) -> int:
    """Open explicit root components with no-follow directory handles."""
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        raise ScopeError("secure_file_open_unavailable")
    if not isinstance(path, str) or not path or "\0" in path:
        raise ScopeError("root_unavailable")
    parts = path.split("/")
    if ".." in parts:
        raise ScopeError("unsafe_root")
    try:
        ancestors = [] if path.startswith("/") else os.getcwd().split("/")
        if any(excluded_component(part) for part in [*ancestors, *parts] if part not in {"", "."}):
            raise ScopeError("excluded_root")
    except OSError:
        raise ScopeError("root_unavailable") from None
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = None
    try:
        fd = os.open("/" if path.startswith("/") else ".", flags)
        for part in parts:
            if part in {"", "."}:
                continue
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except OSError:
        if fd is not None:
            os.close(fd)
        raise ScopeError("root_unavailable") from None

def read_file(rootfd: int, name: str, remaining: int, *, report_input: bool = False) -> bytes:
    parts = checked_parts(name)
    fds: list[int] = []
    parent = rootfd
    try:
        for part in parts[:-1]:
            parent = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            fds.append(parent)
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        fds.append(fd)
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ScopeError("not_single_regular_file")
        # A separate bounded cap applies only to explicit local JSON report reads.
        limit = min(remaining, MAX_COMPARISON_REPORT if report_input and name.lower().endswith(".json") else MAX_FILE)
        size_reason = "comparison_report_size_limit" if report_input else "size_limit"
        if before.st_size > limit:
            raise ScopeError(size_reason)
        data = bytearray()
        while len(data) <= limit:
            chunk = os.read(fd, min(65536, limit + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        after = os.fstat(fd)
        if len(data) > limit:
            raise ScopeError(size_reason)
        if (not stat.S_ISREG(after.st_mode) or after.st_nlink != 1 or
                (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                or len(data) != before.st_size):
            raise ScopeError("file_changed_during_read")
        return bytes(data)
    except ScopeError:
        raise
    except OSError:
        raise ScopeError("file_unavailable_or_link") from None
    finally:
        for fd in reversed(fds):
            os.close(fd)

def decode(data: bytes) -> str:
    if b"\0" in data:
        raise ScopeError("binary_file")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ScopeError("non_utf8_file") from None

def placeholder(value: str) -> bool:
    cleaned = value.lower().strip()
    return (cleaned in PLACEHOLDERS or cleaned.startswith(("example_", "dummy_", "fixture_"))
            or PURE_REFERENCE.fullmatch(value.strip()) is not None)

def credential_named(key: str) -> bool:
    normalized = re.sub(r"[_-]", "", key).casefold()
    return normalized in CREDENTIAL_EXACT or normalized.endswith(CREDENTIAL_SUFFIXES)

def named_literal_findings(line: str, yaml: bool, stats: dict | None, plain_config: bool = False) -> bool:
    found = False
    def consider(value: str) -> None:
        nonlocal found
        if placeholder(value):
            if stats is not None:
                stats["placeholder_literal_suppressed"] += 1
        else:
            found = True
    # Non-credential tokens never advance past a later candidate key.
    for key in KEY_CANDIDATE.finditer(line):
        if credential_named(key.group(1)):
            value = ASSIGN_VALUE.match(line, key.end())
            if value:
                consider(value.group(2))
    # A bare unquoted assignment is ambiguous in programming source. Only
    # explicitly selected .txt files opt into that form; prefixed export/ENV/ARG
    # forms are additionally recognised in existing eligible text inputs.
    config = PLAIN_CONFIG.match(line)
    if config and (plain_config or config.group(1)) and credential_named(config.group(2)):
        consider(config.group(3))
    # Simple unquoted shell-style configuration literals, never evaluate them.
    for match in FLAG_PLAIN.finditer(line):
        if credential_named(match.group(1)):
            consider(match.group(2))
    if yaml:
        match = YAML_PLAIN.match(line)
        if match and credential_named(match.group(1)):
            consider(match.group(2))
        env = COMPOSE_ENV.match(line)
        if env and credential_named(env.group(2)):
            consider(env.group(3))
    return found

def indicators(content: str, file_index: int, limit: int | None = None, *,
               yaml: bool = False, stats: dict | None = None, plain_config: bool = False) -> list[dict[str, Any]]:
    output: list[dict[str, Any]] = []
    limit = MAX_FINDINGS if limit is None else limit
    for line_no, line in enumerate(content.split("\n"), 1):
        line = line.removesuffix("\r")
        if len(line) > MAX_LINE:
            continue  # Audit marks the file incomplete; never scan oversized lines.
        # Only code indicating a probable literal secret; no captured value is retained.
        types = set()
        if PRIVATE_KEY.search(line):
            types.add("private_key_marker")
        if TOKEN_SHAPE.search(line):
            types.add("token_shape")
        if BEARER.search(line):
            types.add("literal_bearer_shape")
        if named_literal_findings(line, yaml, stats, plain_config):
            types.add("credential_named_literal")
        for rule in sorted(types):
            output.append({"file_index": file_index, "line": line_no,
                           "indicator": rule, "classification": "potential",
                           "value": "[REDACTED]"})
            if len(output) > limit:
                return output  # At most cap + 1, enough to signal truncation.
    return output

def python_static_review(content: str, file_index: int, limit: int | None = None) -> list[dict[str, Any]]:
    """Bounded syntax-tree review, without executing source or resolving imports.

    Rules identify review candidates only, not confirmed vulnerabilities. Literal
    qualified names are used; aliases, shadowing and dynamic calls are not
    resolved. Source fragments and argument values are never returned.
    """
    try:
        tree = ast.parse(content, filename="<source>", mode="exec")
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        raise ScopeError("python_syntax_review_unavailable") from None
    out: list[dict[str, Any]] = []
    limit = MAX_FINDINGS if limit is None else limit
    def name(node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            return node.value.id + "." + node.attr
        return ""
    def keyword(node: ast.Call, target: str, literal: bool) -> bool:
        return any(k.arg == target and isinstance(k.value, ast.Constant)
                   and k.value.value is literal for k in node.keywords)
    def record(node: ast.AST, rule: str, severity: str) -> None:
        if len(out) > limit:
            return
        out.append({"file_index": file_index, "line": node.lineno,
                    "rule": rule, "severity": severity, "classification": "potential",
                    "value": "[REDACTED]"})
    for count, node in enumerate(ast.walk(tree), 1):
        if count > MAX_AST_NODES:
            raise ScopeError("python_syntax_node_limit")
        if isinstance(node, ast.Call):
            called = name(node.func)
            if called in {"eval", "exec", "builtins.eval", "builtins.exec"}:
                record(node, "dynamic_execution_call", "high")
            elif called in {"pickle.load", "pickle.loads", "dill.load", "dill.loads",
                            "marshal.load", "marshal.loads", "joblib.load"}:
                record(node, "deserialisation_requires_review", "high")
            elif called in {"subprocess.run", "subprocess.Popen", "subprocess.call",
                            "subprocess.check_call", "subprocess.check_output"} and keyword(node, "shell", True):
                record(node, "subprocess_shell_enabled", "high")
            elif called == "os.system":
                record(node, "shell_execution_call", "high")
            elif called in {"requests.get", "requests.post", "requests.put",
                            "requests.patch", "requests.delete", "requests.request",
                            "httpx.get", "httpx.post", "httpx.Client", "httpx.AsyncClient"} and keyword(node, "verify", False):
                record(node, "tls_verification_disabled", "high")
        elif isinstance(node, ast.ExceptHandler):
            broad = node.type is None or name(node.type) in {"Exception", "BaseException"}
            if broad and node.body and all(isinstance(x, ast.Pass) for x in node.body):
                record(node, "silent_broad_exception", "medium")
    return sorted(out, key=lambda x: (x["line"], x["rule"]))

def strict_json(content: str) -> Any:
    def pairs(items):
        out = {}
        for key, val in items:
            if key in out:
                raise ScopeError("duplicate_json_keys")
            out[key] = val
        return out
    def bad_constant(_):
        raise ScopeError("nonstandard_json_number")
    try:
        return json.loads(content, object_pairs_hook=pairs, parse_constant=bad_constant)
    except (ValueError, RecursionError):
        raise ScopeError("invalid_manifest") from None

def package_name(name: str, *, npm: bool = False) -> str:
    if not isinstance(name, str):
        raise ScopeError("invalid_package_name")
    pieces = name[1:].split("/") if npm and name.startswith("@") else [name]
    if len(pieces) > (2 if npm else 1) or not all(NAME.fullmatch(p) for p in pieces):
        raise ScopeError("invalid_package_name")
    if TOKEN_SHAPE.search(name) or BEARER.search(name):
        raise ScopeError("credential_like_package_name")
    return name

def parse_req(raw: str, index: int, section: str) -> dict[str, Any] | None:
    if len(raw) > MAX_LINE:
        raise ScopeError("unsupported_requirement")
    value = raw.strip()
    if not value or value.startswith("#"):
        return None
    if (value.startswith(("-", "@")) or "://" in value or "\\" in value
            or value.startswith((".", "/")) or "@" in value):
        raise ScopeError("unsupported_requirement_source")
    match = REQ.fullmatch(value)
    if not match:
        raise ScopeError("unsupported_requirement")
    name = package_name(match.group(1))
    rest = match.group(2).strip()
    # Strict, intentionally limited grammar: simple numeric comparison clauses,
    # comma joined; no markers, direct references, hashes, or path expressions.
    clauses = []
    if rest:
        for raw_clause in rest.split(","):
            match_clause = re.fullmatch(r"(==|!=|~=|<=|>=|<|>)[ \t]*([^ \t]+)", raw_clause.strip())
            if match_clause is None:
                raise ScopeError("unsupported_requirement")
            operator, version = match_clause.groups()
            valid = len(version) <= 64 and (
                PY_VERSION.fullmatch(version) is not None or
                (operator in {"==", "!="} and PY_WILDCARD.fullmatch(version) is not None))
            # Compatible-release specifiers need at least two release components.
            # Local segments are supported only for equality/exclusion.
            if (not valid or (operator == "~=" and not re.match(r"[0-9]+\.[0-9]+", version))
                    or ("+" in version and operator not in {"==", "!="})):
                raise ScopeError("unsupported_requirement")
            clauses.append((operator, version))
    exact = (len(clauses) == 1 and clauses[0][0] == "==" and
             PY_VERSION.fullmatch(clauses[0][1]) is not None)
    # Report the dependency name and pin status; never output arbitrary constraint text.
    return {"file_index": index, "ecosystem": "python", "section": section,
            "name": name, "exact_pin": bool(exact)}

def inventory(name: str, content: str, index: int, limit: int | None = None) -> tuple[list[dict], int, bool]:
    base = PurePosixPath(name).name.lower()
    items: list[dict] = []
    limit = MAX_INVENTORY if limit is None else limit
    def keep(item: dict) -> None:
        if len(items) <= limit:
            items.append(item)
    rejected = 0
    is_manifest = (base == "package.json" or base == "pyproject.toml"
                   or requirement_manifest(name))
    if not is_manifest:
        return items, rejected, False
    def req_list(entries, section, *, structured=False):
        nonlocal rejected
        if not isinstance(entries, list):
            rejected += 1
            return
        for raw in entries:
            try:
                if not isinstance(raw, str):
                    raise ScopeError("invalid_requirement")
                item = parse_req(raw, index, section)
                if item is not None:
                    keep(item)
                elif structured:
                    # An empty or comment-only string is not a structured dependency.
                    rejected += 1
            except ScopeError:
                rejected += 1
    if requirement_manifest(name):
        req_list(content.split("\n"), "requirements")
    elif base == "package.json":
        doc = strict_json(content)
        if not isinstance(doc, dict):
            raise ScopeError("invalid_manifest")
        rejected += sum(field in doc for field in ("overrides", "resolutions", "workspaces", "bundledDependencies", "bundleDependencies"))
        # pnpm's top-level config may include resolution overrides.
        rejected += int("pnpm" in doc)
        for field in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            entries = doc.get(field, {})
            if not isinstance(entries, dict):
                rejected += 1
                continue
            for key in sorted(entries):
                value = entries[key]
                try:
                    key = package_name(key, npm=True)
                    if not isinstance(value, str):
                        raise ScopeError("invalid_dependency")
                    # No URLs, local paths, execution or registry requests.
                    allowed = r"(?:[~^<>=]?[0-9xX*][A-Za-z0-9.*+-]{0,63}|latest|next|beta|alpha)(?:[ \t]+(?:[~^<>=]?[0-9][A-Za-z0-9.*+-]{0,63}|\|\|))*"
                    if len(value) > MAX_LINE or not re.fullmatch(allowed, value.strip()):
                        raise ScopeError("unsupported_dependency_source")
                    keep({"file_index": index, "ecosystem": "javascript",
                                  "section": field, "name": key,
                                  "exact_pin": bool(EXACT_JS.fullmatch(value.strip()))})
                except ScopeError:
                    rejected += 1
    else:
        try:
            doc = tomllib.loads(content)
        except (ValueError, RecursionError):
            raise ScopeError("invalid_manifest") from None
        project = doc.get("project", {})
        if not isinstance(project, dict):
            raise ScopeError("invalid_project_table")
        req_list(project.get("dependencies", []), "dependencies", structured=True)
        extras = project.get("optional-dependencies", {})
        if not isinstance(extras, dict):
            rejected += 1
        else:
            # Extras keys may be arbitrary labels; not included in reports.
            for key in sorted(extras):
                req_list(extras[key], "optional-dependencies", structured=True)
        build = doc.get("build-system", {})
        if isinstance(build, dict):
            req_list(build.get("requires", []), "build-requires", structured=True)
        else:
            rejected += 1
        tool = doc.get("tool", {})
        dynamic = project.get("dynamic", [])
        if "dependency-groups" in doc:
            rejected += 1
        if not isinstance(tool, dict) or any(k in tool for k in ("poetry", "pdm", "uv", "hatch")):
            rejected += 1  # not silently treat non-PEP-621 manifests as complete
        if not isinstance(dynamic, list) or any(x in ("dependencies", "optional-dependencies") for x in dynamic):
            rejected += 1
    return items, rejected, True

def validate_report_semantics(report: object) -> None:
    """Validate status/coverage/count relationships; never echo report data.

    Structural schema and detailed input type validation are separate concerns.
    Callers consuming untrusted reports must also validate their fixed fields.
    """
    def require(ok: bool) -> None:
        if not ok:
            raise ScopeError("invalid_report_semantics")
    def uint(value, maximum: int | None = None) -> bool:
        return type(value) is int and 0 <= value and (maximum is None or value <= maximum)
    require(isinstance(report, dict))
    warnings = report.get("warnings")
    status = report.get("status")
    require(isinstance(warnings, list) and status in ("incomplete", "review_required", "no_indicator_within_scope"))
    if "file_count" not in report:
        require(status == "incomplete" and warnings == [{"reason": "internal_error"}])
        return
    count = report.get("file_count")
    scanned = report.get("scanned_files")
    python = report.get("python_files_reviewed")
    manifests = report.get("manifests_scanned")
    require(uint(count) and uint(scanned, count) and uint(python, scanned) and uint(manifests, scanned))
    findings = report.get("indicators")
    static = report.get("python_static_findings")
    inventory_items = report.get("dependency_inventory")
    for rows, cap in ((findings, MAX_FINDINGS), (static, MAX_FINDINGS), (inventory_items, MAX_INVENTORY),
                      (warnings, None)):
        require(isinstance(rows, list) and (cap is None or len(rows) <= cap))
        for row in rows:
            require(isinstance(row, dict))
            if rows is warnings and "file_index" not in row:
                continue
            require(uint(row.get("file_index"), count) and row["file_index"] >= 1)
    expected = "incomplete" if warnings else "review_required" if findings or static else "no_indicator_within_scope"
    require(status == expected)
    if not warnings:
        require(1 <= count <= MAX_FILES and scanned == count)


def audit(root: str, files: list[str]) -> dict:
    report = {"schema": "defensive-source-audit/1", "tool_version": VERSION,
              "scope": "explicit-local-source-files-only", "file_count": len(files),
              "scanned_files": 0, "warnings": [], "indicators": [],
              "suppression_counts": {"placeholder_literal_suppressed": 0},
              "python_static_findings": [], "python_files_reviewed": 0,
              "dependency_inventory": [], "manifests_scanned": 0,
              "network_calls": 0, "source_modified": False,
              "limitations": ["heuristic potential indicators, not proven leaks",
                              "inventory only; no CVE or transitive dependency resolution",
                              "syntax-only Python rules; not dataflow or full vulnerability analysis",
                              "network_calls and source_modified are design invariants, not measured telemetry",
                              "not a penetration test or security guarantee"]}
    if not files or len(files) > MAX_FILES or len(set(files)) != len(files):
        report["warnings"].append({"reason": "invalid_file_list"})
    else:
        try:
            rfd = open_root(root)
        except ScopeError as e:
            report["warnings"].append({"reason": e.args[0]})
        else:
            remaining = MAX_TOTAL
            try:
                for i, name in enumerate(files, 1):
                    try:
                        data = read_file(rfd, name, remaining)
                        remaining -= len(data)
                        content = decode(data)
                        report["scanned_files"] += 1
                        if any(len(line.removesuffix("\r")) > MAX_LINE for line in content.split("\n")):
                            report["warnings"].append({"file_index": i, "reason": "line_length_limit"})
                        room = max(0, MAX_FINDINGS - len(report["indicators"]))
                        found = indicators(content, i, room, yaml=PurePosixPath(name).suffix.lower() in {".yaml", ".yml"}, stats=report["suppression_counts"], plain_config=PurePosixPath(name).suffix.lower() == ".txt")
                        report["indicators"].extend(found[:room])
                        if len(found) > room:
                            report["warnings"].append({"file_index": i, "reason": "indicator_output_limit"})
                        if PurePosixPath(name).suffix.lower() == ".py":
                            try:
                                room = max(0, MAX_FINDINGS - len(report["python_static_findings"]))
                                candidates = python_static_review(content, i, room)
                                report["python_files_reviewed"] += 1
                                report["python_static_findings"].extend(candidates[:room])
                                if len(candidates) > room:
                                    report["warnings"].append({"file_index": i, "reason": "python_static_output_limit"})
                            except ScopeError as e:
                                report["warnings"].append({"file_index": i, "reason": e.args[0]})
                        room = max(0, MAX_INVENTORY - len(report["dependency_inventory"]))
                        items, denied, yes = inventory(name, content, i, room)
                        report["dependency_inventory"].extend(items[:room])
                        if len(items) > room:
                            report["warnings"].append({"file_index": i, "reason": "inventory_output_limit"})
                        if yes:
                            report["manifests_scanned"] += 1
                        if denied:
                            report["warnings"].append({"file_index": i,
                                "reason": "manifest_unresolved_entries", "count": denied})
                    except ScopeError as e:
                        report["warnings"].append({"file_index": i, "reason": e.args[0]})
            finally:
                os.close(rfd)
    report["status"] = ("incomplete" if report["warnings"] else
                        "review_required" if report["indicators"] or report["python_static_findings"] else "no_indicator_within_scope")
    validate_report_semantics(report)
    return report

def spreadsheet_safe(value: Any) -> Any:
    """Presentation-only neutralization; keep an original machine-readable record separately."""
    if not isinstance(value, str):
        return value
    normalized = unicodedata.normalize("NFKC", value)
    i = 0
    while i < len(normalized) and (normalized[i].isspace() or
                                   unicodedata.category(normalized[i]) in {"Cc", "Cf"}):
        i += 1
    probe = normalized[i:]
    if len(probe) > 1 and probe[0] in "=+-@":
        return "'" + value
    if probe == "=" or probe == "+" or probe == "@":
        return "'" + value
    return value

def fixture_contract(observations: dict[str, int]) -> dict:
    """Check recorded synthetic outcomes, never send requests or authenticate."""
    if not isinstance(observations, dict) or set(observations) != set(CASE_CONTRACT):
        return {"status": "incomplete", "passed": 0, "total": len(CASE_CONTRACT)}
    failures = [case for case, allowed in CASE_CONTRACT.items()
                if type(observations[case]) is not int or observations[case] not in allowed]
    return {"status": "failed" if failures else "passed",
            "passed": len(CASE_CONTRACT)-len(failures), "total": len(CASE_CONTRACT),
            "failed_scenarios": failures, "scope": "offline-synthetic-observations-only"}

def load_selection(root: str, selection: str) -> list[str]:
    """Read an explicitly selected UTF-8 list of local relative source files.

    No recursive includes, glob expansion, URL input, command execution,
    or paths outside the existing authorised root.
    """
    if PurePosixPath(selection).suffix.lower() != ".txt":
        raise ScopeError("invalid_selection_file")
    rfd = open_root(root)
    try:
        content = decode(read_file(rfd, selection, MAX_SELECTION_FILE))
    finally:
        os.close(rfd)
    names: list[str] = []
    seen = set()
    for line_no, raw in enumerate(content.split("\n"), 1):
        line=raw.removesuffix("\r").strip()
        if not line or line.startswith("#"):
            continue
        try:
            checked_parts(line)
        except ScopeError as exc:
            raise SelectionError(line_no, exc.args[0]) from None
        if len(names) >= MAX_FILES:
            raise SelectionError(line_no, "selection_count_limit")
        if line in seen or line == selection:
            raise SelectionError(line_no, "duplicate_or_self_reference")
        seen.add(line)
        names.append(line)
    if not names:
        raise ScopeError("invalid_selection_file")
    return names

def render_report(report: dict[str, Any], fmt: str) -> str:
    """Render trusted, locally generated report only, never original source."""
    if fmt == "json":
        return json.dumps(report, ensure_ascii=False, indent=2)
    if fmt not in {"text", "markdown"}:
        raise ValueError("unsupported output format")
    markdown = fmt == "markdown"
    def heading(label: str, top: bool = False) -> str:
        return (("# " if top else "## ") + label) if markdown else label.upper()
    def bullet(line: str) -> str:
        return ("- " if markdown else "  ") + line
    def literal(value: str) -> str:
        # Inputs here are fixed rule/reason IDs or validated package identifiers.
        return "`" + value + "`" if markdown else value
    status = report["status"]
    label = {"no_indicator_within_scope":"No indicator within scope",
             "review_required":"Review required",
             "incomplete":"Incomplete — do not treat as a pass"}[status]
    out=[heading(f"Defensive Source Audit {report['tool_version']}", True), "",
         f"Status: {label}"]
    if "file_count" in report:
        out.extend(["",heading("Coverage"),
                    bullet(f"Files scanned: {report['scanned_files']} / {report['file_count']}"),
                    bullet(f"Python files reviewed: {report['python_files_reviewed']}"),
                    bullet(f"Manifest files inventoried: {report['manifests_scanned']}"),
                    bullet(f"Potential credential indicators: {len(report['indicators'])}"),
                    bullet(f"Potential Python syntax findings: {len(report['python_static_findings'])}"),
                    bullet(f"Dependency inventory entries: {len(report['dependency_inventory'])}"),
                    bullet(f"Recognised placeholder literals suppressed: {report['suppression_counts']['placeholder_literal_suppressed']}")])
        out.extend(["", heading("Potential findings")])
        if not report["indicators"] and not report["python_static_findings"]:
            out.append(bullet("No emitted findings within the reviewed scope."))
        for row in report["indicators"]:
            out.append(bullet(f"File {row['file_index']}, line {row['line']}: {literal(row['indicator'])} — potential, value {literal('[REDACTED]')}"))
        for row in report["python_static_findings"]:
            out.append(bullet(f"File {row['file_index']}, line {row['line']}: {literal(row['rule'])} — potential {row['severity']}, value {literal('[REDACTED]')}"))
        out.extend(["", heading("Dependency inventory")])
        if not report["dependency_inventory"]:
            out.append(bullet("No emitted dependency entries."))
        for row in report["dependency_inventory"]:
            pin="exact pin" if row["exact_pin"] else "not exact-pinned"
            out.append(bullet(f"File {row['file_index']}: {literal(row['ecosystem'])} / {literal(row['section'])} / {literal(row['name'])} — {pin}"))
    out.extend(["", heading("Warnings")])
    if not report["warnings"]:
        out.append(bullet("No emitted warnings."))
    for row in report["warnings"]:
        where=f"File {row['file_index']}: " if "file_index" in row else ""
        count=f" (count {row['count']})" if "count" in row else ""
        detail=(f" (selection line {row['selection_line']}: {literal(row['detail'])})"
                if "selection_line" in row else
                f" ({literal(row['detail'])})" if "detail" in row else "")
        out.append(bullet(where+literal(row["reason"])+count+detail))
    out.extend(["",heading("Limits and privacy"),
                bullet("Only explicit local source selections. No paths or matched values in this report."),
                bullet("A clean result is not a security guarantee. Keep package metadata private until reviewed."),
                bullet("No network calls or source modifications by design; not measured system telemetry.")])
    for line in report.get("limitations", []):
        out.append(bullet(line))
    return "\n".join(out)

def main() -> int:
    class SafeParser(argparse.ArgumentParser):
        def error(self, message):
            self.exit(3, "Invalid arguments; use --help.\n")
    parser = SafeParser(description="Read-only, offline defensive source audit")
    parser.add_argument("--version", action="version", version=VERSION)
    parser.add_argument("--root", required=True, help="Local authorised project root")
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument("--file", action="append", help="Relative source file (repeatable)")
    selection.add_argument("--file-list", help="Explicit local UTF-8 .txt list, one relative file per line")
    parser.add_argument("--format", choices=("json", "text", "markdown"), default="json",
                        help="Output format (default JSON)")
    args = parser.parse_args()
    try:
        if args.file_list is not None:
            try:
                names = load_selection(args.root, args.file_list)
                report = audit(args.root, names)
            except SelectionError as exc:
                report = audit(args.root, [])
                report["warnings"] = [{"reason": "invalid_selection_file", "selection_line": exc.line, "detail": exc.detail}]
            except ScopeError as exc:
                report = audit(args.root, [])
                report["warnings"] = [{"reason": "invalid_selection_file", "detail": exc.args[0]}]
        else:
            report = audit(args.root, args.file)
    except Exception:
        # Report a fixed diagnostic only: exceptions can contain sensitive input.
        report = {"schema": "defensive-source-audit/1", "tool_version": VERSION,
                  "status": "incomplete", "warnings": [{"reason": "internal_error"}]}
    try:
        validate_report_semantics(report)
    except ScopeError:
        report = {"schema": "defensive-source-audit/1", "tool_version": VERSION,
                  "status": "incomplete", "warnings": [{"reason": "internal_error"}]}
    try:
        print(render_report(report, args.format), flush=True)
    except (OSError, UnicodeError):
        # A partial output is never a successful report.
        try:
            print("Report output unavailable.", file=sys.stderr)
        except OSError:
            pass
        return 3
    if "file_count" not in report:
        return 3
    return {"incomplete": 2, "review_required": 1, "no_indicator_within_scope": 0}[report["status"]]

if __name__ == "__main__":
    sys.exit(main())
