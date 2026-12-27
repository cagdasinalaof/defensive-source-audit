"""Compare aggregate counts in two explicitly selected local audit reports."""
from __future__ import annotations

import argparse
from collections import Counter
import json
import os
import sys

import audit

GUIDANCE = {
    "private_key_marker": "Confirm whether private key material is present. Remove it from source, and rotate a real exposed key.",
    "token_shape": "Confirm whether this indicator is a real token. Move real credentials into managed secret storage and rotate exposed tokens.",
    "literal_bearer_shape": "Review how authentication values enter source. Rotate any real exposed bearer credential.",
    "credential_named_literal": "Review the literal; use managed secret storage for real credentials, not hardcoded values.",
    "dynamic_execution_call": "Avoid evaluating untrusted input as code; use a narrow parser or explicit dispatch instead.",
    "deserialisation_requires_review": "Use a data-only format for untrusted inputs and validate the resulting structure.",
    "subprocess_shell_enabled": "Prefer a fixed executable with separated arguments and validate allowed inputs.",
    "shell_execution_call": "Review whether a direct library API can replace shell execution.",
    "tls_verification_disabled": "Enable certificate verification and configure the appropriate trust store.",
    "silent_broad_exception": "Handle expected exceptions explicitly; retain safe diagnostic information.",
}
CREDENTIAL = frozenset(list(GUIDANCE)[:4])
STATIC = frozenset(list(GUIDANCE)[4:])
COVERAGE = ("file_count", "scanned_files", "python_files_reviewed", "manifests_scanned")
FULL_KEYS = frozenset(("schema", "tool_version", "scope", *COVERAGE, "warnings",
                      "indicators", "suppression_counts", "python_static_findings",
                      "dependency_inventory", "network_calls", "source_modified",
                      "limitations", "status"))
SECTIONS = {"python": {"requirements", "dependencies", "optional-dependencies", "build-requires"},
            "javascript": {"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"}}


def require(ok: bool) -> None:
    if not ok:
        raise audit.ScopeError("invalid_report")


def uint(value, maximum: int, minimum: int = 0) -> bool:
    return type(value) is int and minimum <= value <= maximum


def report_counts(doc: object) -> tuple:
    """Validate known complete report shape; never reflect input strings."""
    require(isinstance(doc, dict) and set(doc) == FULL_KEYS)
    require(doc["schema"] == "defensive-source-audit/1" and
            doc["scope"] == "explicit-local-source-files-only")
    version = doc["tool_version"]
    require(version in ("0.3.0", "0.4.0", "0.4.1"))
    require(doc["status"] in ("review_required", "no_indicator_within_scope") and doc["warnings"] == [])
    audit.validate_report_semantics(doc)
    require(all(uint(doc[k], audit.MAX_FILES) for k in COVERAGE))
    count = doc["file_count"]
    require(count > 0 and doc["scanned_files"] == count and
            doc["python_files_reviewed"] <= count and doc["manifests_scanned"] <= count)
    require(type(doc["network_calls"]) is int and doc["network_calls"] == 0 and doc["source_modified"] is False)
    require(isinstance(doc["limitations"], list) and len(doc["limitations"]) <= 20 and
            all(isinstance(v, str) and len(v) <= 300 for v in doc["limitations"]))
    sc = doc["suppression_counts"]
    require(isinstance(sc, dict) and set(sc) == {"placeholder_literal_suppressed"} and
            uint(sc["placeholder_literal_suppressed"], audit.MAX_TOTAL))
    result = Counter()
    for key, category, valid in (("indicators", "indicator", CREDENTIAL),
                                 ("python_static_findings", "rule", STATIC)):
        rows = doc[key]
        require(isinstance(rows, list) and len(rows) <= audit.MAX_FINDINGS)
        for row in rows:
            expected = {"file_index", "line", "classification", "value", category}
            if key == "python_static_findings":
                expected.add("severity")
            require(isinstance(row, dict) and set(row) == expected and
                    uint(row["file_index"], count, 1) and uint(row["line"], audit.MAX_FILE, 1) and
                    row["classification"] == "potential" and row["value"] == "[REDACTED]")
            require(isinstance(row[category], str) and row[category] in valid)
            if category == "rule":
                require(row["severity"] in ("high", "medium"))
            result[row[category]] += 1
    require(bool(result) == (doc["status"] == "review_required"))
    rows = doc["dependency_inventory"]
    require(isinstance(rows, list) and len(rows) <= audit.MAX_INVENTORY)
    pins = Counter()
    for row in rows:
        require(isinstance(row, dict) and set(row) == {"file_index", "ecosystem", "section", "name", "exact_pin"} and
                uint(row["file_index"], count, 1) and type(row["exact_pin"]) is bool)
        require(isinstance(row["ecosystem"], str) and row["ecosystem"] in SECTIONS and
                isinstance(row["section"], str) and row["section"] in SECTIONS[row["ecosystem"]])
        audit.package_name(row["name"], npm=row["ecosystem"] == "javascript")
        pins["exact_pin" if row["exact_pin"] else "not_exact_pin"] += 1
    return version, tuple(doc[k] for k in COVERAGE), result, pins


def compare(before: object, after: object, *, same_ordered_scope: bool) -> dict:
    if not same_ordered_scope:
        raise audit.ScopeError("scope_attestation_required")
    a_version, a_coverage, a_counts, a_pins = report_counts(before)
    b_version, b_coverage, b_counts, b_pins = report_counts(after)
    if a_version != b_version or a_coverage != b_coverage:
        raise audit.ScopeError("not_comparable")
    def delta(a, b):
        return {"before": a, "after": b, "delta": b-a}
    return {"schema": "defensive-source-audit/comparison/1",
            "status": "aggregate_comparison_only",
            "same_ordered_scope": "operator_attested_not_verified",
            "coverage": dict(zip(COVERAGE, a_coverage)),
            "potential_indicators": [{**delta(a_counts[r], b_counts[r]), "rule": r,
                                       "guidance": GUIDANCE[r]} for r in sorted(GUIDANCE)
                                      if a_counts[r] or b_counts[r]],
            "dependency_pin_counts": {k: delta(a_pins[k], b_pins[k]) for k in ("exact_pin", "not_exact_pin")},
            "limitations": ["Counts are not finding identities or remediation proof.",
                            "Matching coverage and operator attestation do not prove matching input files.",
                            "No paths, matched values, package names or versions are emitted.",
                            "No network requests or source execution."]}


def main() -> int:
    class SafeParser(argparse.ArgumentParser):
        def error(self, message):
            self.exit(3, "Invalid arguments; use --help.\n")
    parser = SafeParser(description=__doc__)
    parser.add_argument("--root", required=True, help="Local authorised report folder")
    parser.add_argument("--before", required=True, help="Relative JSON report filename")
    parser.add_argument("--after", required=True, help="Relative JSON report filename")
    parser.add_argument("--same-ordered-scope", action="store_true",
                        help="Attest that both runs selected identical ordered local filenames")
    args = parser.parse_args()
    fd = None
    try:
        if not args.same_ordered_scope:
            raise audit.ScopeError("scope_attestation_required")
        require(args.before != args.after and args.before.lower().endswith(".json") and args.after.lower().endswith(".json"))
        fd = audit.open_root(args.root)
        docs = [audit.strict_json(audit.decode(audit.read_file(fd, name, audit.MAX_COMPARISON_REPORT, report_input=True)))
                for name in (args.before, args.after)]
        result = compare(*docs, same_ordered_scope=True)
    except audit.ScopeError as exc:
        reason = exc.args[0] if exc.args[0] in {"scope_attestation_required", "not_comparable", "comparison_report_size_limit"} else "invalid_or_unavailable_report"
        print(json.dumps({"status": "not_comparable", "reason": reason}, indent=2))
        return 2
    except Exception:
        print(json.dumps({"status": "not_comparable", "reason": "internal_error"}, indent=2))
        return 3
    finally:
        if fd is not None:
            os.close(fd)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
