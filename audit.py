"""Offline, explicit-file defensive source audit; no external dependencies."""
from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
import tomllib
import unicodedata
from pathlib import PurePosixPath
from typing import Any

VERSION = "0.1.0"
MAX_FILE = 512 * 1024
MAX_TOTAL = 4 * 1024 * 1024
MAX_FILES = 100
MAX_FINDINGS = 1000
MAX_INVENTORY = 2000
SOURCE_SUFFIXES = {".py", ".js", ".mjs", ".ts", ".tsx", ".jsx", ".json",
                   ".toml", ".txt", ".md", ".yaml", ".yml", ".css", ".html"}
DENIED_PARTS = {".git", ".ssh", ".aws", ".env", "secrets", "credentials",
                "private", "node_modules", "__pycache__", "venv", "data",
                "backups", "uploads", "sessions", "logs"}
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,59}$")
REQ = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]{0,59})(?:\[[A-Za-z0-9,._-]+\])?\s*(.*)$")
EXACT_PY = re.compile(r"^==\s*\d+(?:\.\d+){1,4}(?:[A-Za-z0-9.-]{0,12})?$")
EXACT_JS = re.compile(r"^\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]{1,24})?$")
PLACEHOLDERS = {"example", "placeholder", "changeme", "dummy", "test",
                "your_api_key", "your_token", "your_password", "not-a-secret",
                "none", "null", "redacted"}
# Original, intentionally coarse indicators, not an upstream detector/rule copy.
ASSIGN = re.compile(
    r"""(?ix)(?:^|[^A-Za-z0-9_])["']?(?:api[_-]?key|access[_-]?token|"""
    r"""secret[_-]?key|password|client[_-]?secret|auth[_-]?token)["']?"""
    r"""\s*[:=]\s*(["'])([^"'\r\n]{8,512})\1"""
)
PRIVATE_KEY = re.compile(r"-----BEGIN (?:[A-Z0-9 ]{0,40} )?PRIVATE KEY-----")
TOKEN_SHAPE = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{25,}|"
                         r"sk-[A-Za-z0-9_-]{24,}|hf_[A-Za-z0-9]{20,})\b")
BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~-]{24,}\b")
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

def checked_parts(name: str) -> tuple[str, ...]:
    if not isinstance(name, str) or not name or len(name) > 180 or "\\" in name:
        raise ScopeError("unsafe_path")
    # Reject literal components before normalisation, including "." and "//".
    p = name.split("/")
    if any(not part or part in {".", ".."} for part in p):
        raise ScopeError("unsafe_path")
    for part in p:
        low = part.lower()
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,80}", part):
            raise ScopeError("unsafe_path")
        if part.startswith(".") or low in DENIED_PARTS or low.startswith(".env"):
            raise ScopeError("excluded_path")
        if any(word in low for word in ("credential", "secret", "privatekey", "private_key")):
            raise ScopeError("excluded_path")
    final = PurePosixPath(name)
    if final.suffix.lower() not in SOURCE_SUFFIXES:
        raise ScopeError("unsupported_file_type")
    return tuple(p)

def open_root(path: str) -> int:
    # POSIX descriptor-relative traversal avoids symlink and FIFO races.
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        raise ScopeError("secure_file_open_unavailable")
    try:
        return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        raise ScopeError("root_unavailable") from None

def read_file(rootfd: int, name: str, remaining: int) -> bytes:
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
        limit = min(remaining, MAX_FILE)
        if before.st_size > limit:
            raise ScopeError("size_limit")
        data = bytearray()
        while len(data) <= limit:
            chunk = os.read(fd, min(65536, limit + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        after = os.fstat(fd)
        if len(data) > limit:
            raise ScopeError("size_limit")
        if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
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
    return cleaned in PLACEHOLDERS or cleaned.startswith(("example_", "dummy_", "fixture_"))

def indicators(content: str, file_index: int) -> list[dict[str, Any]]:
    output: list[dict[str, Any]] = []
    for line_no, line in enumerate(content.splitlines(), 1):
        # Only code indicating a probable literal secret; no captured value is retained.
        types = set()
        if PRIVATE_KEY.search(line):
            types.add("private_key_marker")
        if TOKEN_SHAPE.search(line):
            types.add("token_shape")
        if BEARER.search(line):
            types.add("literal_bearer_shape")
        if any(not placeholder(m.group(2)) for m in ASSIGN.finditer(line)):
            types.add("credential_named_literal")
        for rule in sorted(types):
            output.append({"file_index": file_index, "line": line_no,
                           "indicator": rule, "classification": "potential",
                           "value": "[REDACTED]"})
    return output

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
    if rest and rest[0] not in "<>=!~;":
        raise ScopeError("unsupported_requirement")
    # Report the dependency name and pin status; never output arbitrary constraint text.
    return {"file_index": index, "ecosystem": "python", "section": section,
            "name": name, "exact_pin": bool(EXACT_PY.fullmatch(rest))}

def inventory(name: str, content: str, index: int) -> tuple[list[dict], int, bool]:
    base = PurePosixPath(name).name.lower()
    items: list[dict] = []
    rejected = 0
    is_manifest = (base == "package.json" or base == "pyproject.toml"
                   or (base.startswith("requirements") and base.endswith(".txt")))
    if not is_manifest:
        return items, rejected, False
    def req_list(entries, section):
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
                    items.append(item)
            except ScopeError:
                rejected += 1
    if base.startswith("requirements"):
        req_list(content.splitlines(), "requirements")
    elif base == "package.json":
        doc = strict_json(content)
        if not isinstance(doc, dict):
            raise ScopeError("invalid_manifest")
        for field in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            entries = doc.get(field, {})
            if not isinstance(entries, dict):
                rejected += 1
                continue
            for key, value in entries.items():
                try:
                    key = package_name(key, npm=True)
                    if not isinstance(value, str):
                        raise ScopeError("invalid_dependency")
                    # No URLs, local paths, execution or registry requests.
                    if "://" in value or value.startswith(("git", "file:", "workspace:", "link:")):
                        raise ScopeError("unsupported_dependency_source")
                    items.append({"file_index": index, "ecosystem": "javascript",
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
        req_list(project.get("dependencies", []), "dependencies")
        extras = project.get("optional-dependencies", {})
        if not isinstance(extras, dict):
            rejected += 1
        else:
            # Extras keys may be arbitrary labels; not included in reports.
            for entries in extras.values():
                req_list(entries, "optional-dependencies")
        build = doc.get("build-system", {})
        if isinstance(build, dict):
            req_list(build.get("requires", []), "build-requires")
        else:
            rejected += 1
        tool = doc.get("tool", {})
        dynamic = project.get("dynamic", [])
        if not isinstance(tool, dict) or "poetry" in tool or "pdm" in tool:
            rejected += 1  # not silently treat non-PEP-621 manifests as complete
        if not isinstance(dynamic, list) or "dependencies" in dynamic:
            rejected += 1
    return items, rejected, True

def audit(root: str, files: list[str]) -> dict:
    report = {"schema": "defensive-source-audit/1", "tool_version": VERSION,
              "scope": "explicit-local-source-files-only", "file_count": len(files),
              "scanned_files": 0, "warnings": [], "indicators": [],
              "dependency_inventory": [], "manifests_scanned": 0,
              "network_calls": 0, "source_modified": False,
              "limitations": ["heuristic potential indicators, not proven leaks",
                              "inventory only; no CVE or transitive dependency resolution",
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
                        found = indicators(content, i)
                        room = max(0, MAX_FINDINGS - len(report["indicators"]))
                        report["indicators"].extend(found[:room])
                        if len(found) > room:
                            report["warnings"].append({"file_index": i, "reason": "indicator_output_limit"})
                        items, denied, yes = inventory(name, content, i)
                        room = max(0, MAX_INVENTORY - len(report["dependency_inventory"]))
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
                        "review_required" if report["indicators"] else "no_indicator_within_scope")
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

def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only, offline defensive source audit")
    parser.add_argument("--root", required=True, help="Local authorised project root")
    parser.add_argument("--file", action="append", required=True, help="Relative source file (repeatable)")
    args = parser.parse_args()
    report = audit(args.root, args.file)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return {"incomplete": 2, "review_required": 1, "no_indicator_within_scope": 0}[report["status"]]

if __name__ == "__main__":
    sys.exit(main())
