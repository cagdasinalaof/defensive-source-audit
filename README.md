<p align="center"><img src="banner.svg" alt="Defensive Source Audit, local source review, redacted evidence and repeatable tests" width="100%"></p>

# Defensive Source Audit

<p align="center">
  <a href="https://github.com/cagdasinalaof/defensive-source-audit/actions/workflows/ci.yml"><img src="https://github.com/cagdasinalaof/defensive-source-audit/actions/workflows/ci.yml/badge.svg" alt="Offline unit tests"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-b08c54" alt="MIT licence"></a>
  <img src="https://img.shields.io/badge/Python-3.11%2B-3d7d91" alt="Python 3.11 or newer">
  <img src="https://img.shields.io/badge/runtime-local%20only-132e44" alt="Local-only runtime">
</p>

**A focused, original, standard-library-only toolkit for authorised local source review.** It converts a carefully selected set of source files into a redacted, machine-readable review report without contacting the network or modifying the inspected source.

[Quick start](#quick-start) · [Live test evidence](#verified-test-evidence) · [Capabilities](#capabilities-and-boundaries) · [Architecture](#architecture) · [Citation](CITATION.cff)

## Why this project exists

Security review should make evidence visible to the owner without creating a new path for sensitive data to escape. This project starts with small, auditable building blocks: scope enforcement, potential secret detection, Python syntax-only review, dependency pin inventory and synthetic policy fixtures. Its deliberately narrow design makes it useful as an independent component of a broader defensive workflow.

It is **not** an autonomous penetration tester, vulnerability scanner, live authentication tester or security certification. A clean report is never proof that software is secure.

## Architecture

<img src="architecture.svg" width="100%" alt="Explicit local files, guarded read-only access, independent checks, then redacted JSON evidence">

## Capabilities and boundaries

| Area | Implemented now | Deliberate boundary |
|---|---|---|
| Source scope | Explicit relative files under an authorised local root; descriptor-based POSIX reads; rejects links, hidden/private paths, invalid text and oversized files | No recursive discovery, URLs or remote scanners |
| Potential secrets | Heuristic indicators for credential-like names, prefixes/camelCase, common quoted assignments, annotations, dict/JS forms, limited YAML literals, dash-prefixed configuration literals, common explicit credential-name families (including Slack token, JWT/app secret and secret-key-base names), limited Compose-style YAML environment-list literals, bounded plain assignments in explicitly selected .txt configuration and prefixed export/ENV/ARG forms in eligible text, selected token shapes and private-key header markers; numbered file and LF line; matched values redacted | Whole-variable references are suppressed; ambiguous identifiers and secret-store names may remain manual review. No new shell/Dockerfile or sensitive-file scope. False positives and false negatives are expected; no history, encoded secret or complete secret-detection coverage; not a verified leak |
| Python syntax review | Literal dynamic-execution, deserialisation, enabled-shell, disabled-TLS and silent broad-exception patterns | Syntax only; no alias resolution, imports, data flow, execution or proof of exploitability |
| Dependency inventory | Simple requirements files, PEP 621 pyproject.toml and package.json; exact pin status | No package installation, vulnerability feed, transitive resolution or auto-remediation |
| Data handling | Offline spreadsheet-cell escaping helper | Does not read or modify production spreadsheets |
| Authorisation | Recorded synthetic policy outcomes checked against a fixed contract | Does not authenticate to services, touch sessions or run a live access-control test |
| Reporting | Deterministic JSON, text and Markdown reports with status, coverage, potential findings, warnings and limitations | Not a security guarantee; no raw matches or source paths |
| Report comparison | Local complete JSON report pairs, aggregate rule/pin counts, fixed remediation guidance | Requires matching version, coverage and reviewer-attested exact ordered selection; not an individual finding tracker |

## Quick start

On Linux/POSIX with Python 3.11 or newer, from the project directory (macOS requires a permitted source directory, not its default /private-backed temporary root. v0.4.0 was tested on macOS 15 ARM64/Python 3.13; Intel macOS and Windows remain untested):

```bash
python audit.py --root /path/to/your/authorised/source --file app.py --file requirements.txt
```

Only the explicit files are read. Standard-library-only runtime; no package installation required. Run `python audit.py --version` to identify the software version. Output on stdout deliberately omits filesystem paths. Files are numbered in effective audit order: for a list file, blank lines and full-line comments do not consume a file index; the first selected source is File 1. Exit status **0** = no indicator within scope, **1** = review required, **2** = incomplete/blocked (including findings plus incomplete review), **3** = invalid invocation or unexpected internal error. Help/version exit 0. Keep reports private until reviewed.

Use `--format text` for a terminal-readable summary or `--format markdown` for a reusable report. JSON is still the default. Both human-readable formats use the same findings and exit status as JSON. They display dependency names (which may reveal project metadata), not versions or raw source values.

An explicitly chosen list file can replace repeated `--file` options. It must be a local UTF-8 .txt within the authorised root, up to 32 KiB and 100 entries, one relative file per LF line (CRLF accepted), blank lines and full-line # comments ignored. No glob, remote URL, recursive includes, duplicates or self-reference. Invalid list fails closed before any listed source is scanned; fixed reason codes identify the anonymous LF line of an invalid entry, if available, without echoing it. A file-level read/encoding failure instead reports a fixed detail code; the list file is read locally, not itself analysed. CLI output never echoes listed paths. Example: `python audit.py --root . --file-list SELF-AUDIT-FILES.txt --format markdown`. Do not save reports over the inspected source files.

## Compare two local review reports

For two complete JSON reports generated by the same supported audit version (0.3.0, 0.4.0 or 0.4.1), use the independent companion script:

```bash
python compare_reports.py --root /path/to/authorised/reports --before before.json --after after.json --same-ordered-scope
```

Only attest the scope when you personally verified that both runs used the **identical ordered list of source file names**. The command requires this explicit attestation and identical file, Python and manifest coverage; files are not identified by paths or source hashes in the reports, so identical coverage is not independent proof of scope. The root and file names are local, bounded and checked with the same no-follow read policy (maximum 2 MiB per explicit local JSON report; ordinary source input remains capped at 512 KiB per file). It rejects incomplete reports, unsupported/different versions, invalid fields and unknown rules. It does not re-audit either source or connect to the network.

Output contains aggregate before/after counts, deltas and fixed defensive remediation guidance for known potential rules. Dependency inventory is summarised only by pin status, without names or versions. Fewer indicators do **not** establish that individual findings were resolved; review the underlying evidence and run your normal regression tests. Exit 0 means a comparison was generated, not a security pass; 2 means non-comparable or invalid/unavailable report; 3 means invalid invocation or internal error.

## Reproduce the reviewed release package

The deterministic custom release archive is separate from GitHub-generated source archives. From the reviewed tagged source, create an existing output directory outside the source tree, then run:

```bash
python build_release.py --root . --output-dir /path/to/existing/output
```

The standard-library script uses a fixed reviewed member allowlist, sorted paths, a fixed ZIP timestamp and file mode, and no compression. It reads only allowlisted regular files, refuses links and existing output names, and writes the versioned ZIP plus `SHA256SUMS`. Repeat in a second empty output directory and compare SHA-256 to confirm reproducibility. The checksum establishes artifact identity, not authorship or security; no signing service is included. Read and approve the package contents before distributing. A failed build may leave a partial new output; do not distribute it.

## Review scope and resource bounds

The root must be a trusted local directory selected by the reviewer. Explicit absolute root components are opened from the filesystem root with no-follow directory handles; relative roots begin from the trusted current working directory. Root components containing parent traversal or symlinks are rejected. The same excluded-name policy applies to explicit root components and to the trusted current working directory ancestors when a relative root is supplied; hidden directories and sensitive categories (including credentials, logs, data and backups) are deliberately refused. Each selected descendant uses the same POSIX descriptor-relative no-follow traversal. A selected file must be a single, regular file. Before and after each read, device, inode, size, modification/change timestamps and link status must match; a mismatch is incomplete, not success. This is not a sandbox for hostile filesystem owners or a system-wide file monitor.

| Limit | Behaviour |
|---|---|
| 100 explicit files | Invalid or duplicate selection fails closed |
| 32 KiB separate explicit list file | Same no-follow file checks; invalid, duplicate, too many or unsupported entries reject the entire list |
| 512 KiB per ordinary source file, 4 MiB total | Oversized source files are refused |
| 2 MiB per explicit comparison JSON report | Distinct bounded local reader; oversized reports are refused with the fixed comparison_report_size_limit reason, and the ordinary source cap is unchanged |
| 8,192 Unicode characters per line | Oversized lines are skipped by secret heuristics and marked incomplete; manifest entries are rejected |
| 1,000 potential secret indicators and 1,000 Python findings | Collection retains no more than remaining capacity + one sentinel item per input; truncated report is incomplete |
| 2,000 inventory entries | Same cap+one allocation rule; truncation is incomplete |
| 50,000 AST nodes reviewed per Python file | Syntax/size/node limits mark the review incomplete; the parser itself operates on bounded file input |
| Credential values and source snippets | Never intentionally included in reports; review package names before sharing |

## Supported manifest grammar

This tool intentionally supports only a subset of manifest formats. An unresolved item is not reported as a successful complete review.

| Manifest | Supported inventory | Not supported |
|---|---|---|
| requirements*.txt, *-requirements.txt, requirements/*.txt | Package names, optional simple extras, bounded supported numeric release versions (including a single release component), common canonical a/b/rc, .post, .dev and equality local-version segments, equality/exclusion wildcards, simple comparisons joined by commas; blank lines and full-line comments | Environment markers, inline comments, direct/URL/path references, pip flags, recursively included files, hashes, arbitrary equality (===), epochs and other unsupported version syntax |
| pyproject.toml | PEP 621 project dependencies, optional dependencies, build-system requirements with the same restricted requirement grammar | Dynamic dependencies, dependency-groups, Poetry/PDM/uv/Hatch-specific definitions, dependency resolution. Empty or comment-only entries in structured arrays are unresolved; an empty dependency array is valid. |
| package.json | dependencies, devDependencies, optionalDependencies, peerDependencies; simple versions, basic single-prefix ranges and limited tags (latest/next/beta/alpha), whitespace-separated terms | npm aliases, URL/git/path/workspace references, overrides, resolutions, workspaces, bundle/pnpm configuration, arbitrary tags and unsupported range syntax |

Explicitly selected common lockfiles, constraints files, requirements input files, setup.cfg and environment manifests are refused as unsupported_manifest_type. Local setup.py is source-reviewed only, never executed or treated as a dependency manifest. Hashes and resolved lockfile information are not supported: an exact pin does not imply a verified content hash. Only the package name, ecosystem, section, file index and exact-pin boolean are emitted. No version strings, arbitrary constraints, URL or source paths are emitted. Package names are public-facing metadata when safe to share; they may still disclose private project details. This tool does not establish whether a pin is secure, whether an entry is installed, or which transitive versions resolve.

## Report schema and ordering

The JSON format is identified by `schema: defensive-source-audit/1` and `tool_version`. The top-level report contains:

- Scope, file count, scanned file count and manifest/Python files reviewed.
- One-based file index for findings, warnings and inventory in the order files were explicitly supplied; no file path in JSON. LF defines line numbering (CRLF is accepted). Secret findings contain line, indicator, classification and redacted value. Python syntax findings contain line, rule, heuristic severity, classification and redacted value.
- Inventory in fixed manifest-section order, with stable sorting of npm dependency keys and optional dependency groups; secret findings use sorted rule order on each line. Python findings are sorted by line and rule. No clock or random field is included; identical files, input order, software and settings produce byte-identical JSON.
- Status, warnings, limitations and a count of recognised placeholder literals suppressed by the heuristic; this count relates only to processed lines, never includes original values or hashes. `network_calls: 0` and `source_modified: false` describe design invariants of the tool, not measured system telemetry. Unit tests check selected behaviours, not every possible environment.

| Warning category | Representative codes |
|---|---|
| File scope or stability | invalid_file_list, invalid_selection_file, unsafe_path, unsafe_root, excluded_root, excluded_path, unsupported_file_type, unsupported_manifest_type, root_unavailable, secure_file_open_unavailable, not_single_regular_file, size_limit, file_unavailable_or_link, file_changed_during_read |
| Content decoding | binary_file, non_utf8_file, line_length_limit |
| Collection / Python syntax | indicator_output_limit, python_static_output_limit, inventory_output_limit, python_syntax_node_limit, python_syntax_review_unavailable |
| Internal CLI error | internal_error (fixed minimal JSON diagnostic; no exception text) |
| Manifest parsing | duplicate_json_keys, invalid_manifest, nonstandard_json_number, invalid_project_table, manifest_unresolved_entries |

Unsupported individual manifest entries are counted under manifest_unresolved_entries, without exposing the rejected values. An incomplete report can include partial findings; it must not be treated as a pass.

The [JSON Schema](report.schema.json) checks structure, redaction fields and consistent status/warning/finding combinations; it cannot prove source selection or compare cross-field numeric coverage. A shared runtime semantic validator checks those relationships for generated and compared reports; the comparison also validates fixed fields, complete scope and operator attestation. This does not certify security conclusions. An [actual synthetic output](SYNTHETIC-REPORT.json) is checked against a reproducible fixture in the test suite.

## Verified test evidence

v0.4.0 passed the corrected macOS 15 ARM64/Python 3.13 CI after its initial synthetic temporary-directory fixture issue was repaired without weakening production exclusions. [Verified main CI](https://github.com/cagdasinalaof/defensive-source-audit/actions/runs/52106992563) shows all four jobs succeeded; macOS Intel and Windows were not tested. Standard public runner pricing is documented in [GitHub's runner reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners). The subsequent [v0.4.1 release](https://github.com/cagdasinalaof/defensive-source-audit/releases/tag/v0.4.1) passed its own [four-job main CI run](https://github.com/cagdasinalaof/defensive-source-audit/actions/runs/52110571006), including Linux Python 3.11/3.12/3.13 and macOS 15 ARM64/Python 3.13. Intel macOS and Windows remain untested.

- **v0.4.1: 90 isolated unit tests** passed locally (82 retained, 8 additional); all four jobs in the linked v0.4.1 main CI run succeeded. The release remains an early-stage defensive utility, not a certification.
- **v0.4.0: 4 successful GitHub Actions jobs** on Linux Python 3.11/3.12/3.13 and macOS 15 ARM64/Python 3.13 in the [verified main CI run](https://github.com/cagdasinalaof/defensive-source-audit/actions/runs/52106992563).
- **v0.3.0: 3 successful GitHub Actions matrix jobs** on Python 3.11, 3.12 and 3.13 in the [verified main CI run](https://github.com/cagdasinalaof/defensive-source-audit/actions/runs/52099624424).
- **v0.2.1: 3 successful GitHub Actions matrix jobs** on Python 3.11, 3.12 and 3.13 in the [verified maintenance main CI run](https://github.com/cagdasinalaof/defensive-source-audit/actions/runs/52098585857).
- **v0.2.0: 3 successful GitHub Actions matrix jobs** on Python 3.11, 3.12 and 3.13 in the [verified main CI run](https://github.com/cagdasinalaof/defensive-source-audit/actions/runs/52096939635).
- **v0.1.0: 3 successful GitHub Actions matrix jobs** on Python 3.11, 3.12 and 3.13 in the [first published CI run](https://github.com/cagdasinalaof/defensive-source-audit/actions/runs/52093139879). The current workflow badge links to GitHub’s latest test runs; the initial workflow ran successfully with a Node runtime deprecation notice from its pinned official actions.
- Tested: scope rejection, link/file safety, redaction, direct dependency inventory, malformed input, bounded output, spreadsheet helper, recorded permission fixtures, forbidden network primitives, Python pattern detection and redaction, syntax and AST bounds, safe literal options and exception-handling fixtures, bounded output allocation, long lines, file identity change, unsupported grammar, deterministic repeated output, additional credential syntax, suppression, lockfiles, root path validation, LF numbering, CLI statuses, golden output, typed-parameter recall and unrelated-default controls, dash-prefixed literals, root-deny consistency, unsupported manifest filenames and Hatch configuration; bounded file-list handling, redacted deterministic text/Markdown rendering and reproducible self-audit.

Run the tests yourself:

```bash
PYTHONDONTWRITEBYTECODE=1 python -m unittest -v
```

These tests are synthetic and local. No production system, model service or external target is tested by this workflow.

### Actual synthetic demonstration

A temporary test directory contained a fictional app.py with one deliberately artificial credential-like string (not a real secret) and a dynamic-execution syntax example; requirements.txt contained one invented exact-pinned dependency. The inspected source was never imported or executed. The CLI was executed against those two explicit files. It returned exit status 1, with the following actual output:

```json
{
  "schema": "defensive-source-audit/1",
  "tool_version": "0.4.1",
  "scope": "explicit-local-source-files-only",
  "file_count": 2,
  "scanned_files": 2,
  "warnings": [],
  "indicators": [
    {
      "file_index": 1,
      "line": 1,
      "indicator": "credential_named_literal",
      "classification": "potential",
      "value": "[REDACTED]"
    }
  ],
  "suppression_counts": {
    "placeholder_literal_suppressed": 0
  },
  "python_static_findings": [
    {
      "file_index": 1,
      "line": 2,
      "rule": "dynamic_execution_call",
      "severity": "high",
      "classification": "potential",
      "value": "[REDACTED]"
    }
  ],
  "python_files_reviewed": 1,
  "dependency_inventory": [
    {
      "file_index": 2,
      "ecosystem": "python",
      "section": "requirements",
      "name": "example-package",
      "exact_pin": true
    }
  ],
  "manifests_scanned": 1,
  "network_calls": 0,
  "source_modified": false,
  "limitations": [
    "heuristic potential indicators, not proven leaks",
    "inventory only; no CVE or transitive dependency resolution",
    "syntax-only Python rules; not dataflow or full vulnerability analysis",
    "network_calls and source_modified are design invariants, not measured telemetry",
    "not a penetration test or security guarantee"
  ],
  "status": "review_required"
}
```

The value is redacted. The report shows its own scope, limitations, two scanned files, with the tool’s local-only/read-only design invariants displayed. Package details in this example are fictional; no packages were installed.

### Reproducible report and self-audit examples

The same two fictional inputs produce the [JSON](SYNTHETIC-REPORT.json), [plain text](SYNTHETIC-REPORT.txt) and [Markdown](SYNTHETIC-REPORT.md) sample outputs. They are generated by the CLI, not invented metrics. The unit tests check the exact sample documents.

To review the toolkit’s own intentionally selected **public** source files:

```bash
python audit.py --root . --file-list SELF-AUDIT-FILES.txt --format markdown
```

The exact [self-audit file selection](SELF-AUDIT-FILES.txt) and [machine-readable result](SELF-AUDIT-REPORT.json) / [human-readable result](SELF-AUDIT-REPORT.md) are included for reproducibility. Actual local self-audit: twelve selected public files read, six Python files reviewed, eleven potential credential indicators (all manually traced to deliberately artificial fixture literals or the empty private-key marker in the two test files), no emitted warnings, no emitted Python syntax findings, and zero inventoried manifests because the selection contains none. Exit status was 1 (review required). Do not interpret these observations as absence of real vulnerability. This self-audit intentionally includes test source containing artificial credential examples and other syntax review fixtures; a finding is expected. It is not a claim that the toolkit is free of vulnerabilities, nor a complete audit of the repository or its execution environment. No actual credentials, private records or network targets were involved. The generated self-audit reports are not recursively included in the review.

## Design decisions and upstream reference review

These projects inspired the selection of defensive categories only; **no third-party code, detector rules, datasets, test payload collections or dependencies were copied into this project.**

| Upstream | Licence verified in GitHub metadata | Relevant reviewed manifest | Decision |
|---|---|---|---|
| [Gitleaks](https://github.com/gitleaks/gitleaks) | MIT | go.mod, Go and transitive dependencies | Optional mature secret detector in approved future workflow; do not copy findings containing values. Use pinning and redaction. |
| [pip-audit](https://github.com/pypa/pip-audit) | Apache-2.0 | pyproject.toml, advisory and package tooling | Optional approved dependency-vulnerability audit, pinned, no auto-fix by default. This original toolkit only inventories manifests offline. |
| [PyRIT](https://github.com/microsoft/PyRIT) | MIT | pyproject.toml includes third-party Apache/MIT notices and many integrations | Use architectural concepts (bounded evaluation fixtures and provenance), not attack generators or provider integration. |
| [Promptfoo](https://github.com/promptfoo/promptfoo) | MIT | package.json (72 dependencies at review) | Consider isolated synthetic test cases; do not install/execute without release and supply-chain review. |
| [ZAP](https://github.com/zaproxy/zaproxy) | Apache-2.0 | build.gradle.kts | Optional passive baseline only, on an explicitly authorised isolated test instance. No active scans or arbitrary target inputs. |

Metadata/manifests checked 27 December 2026. Repository-wide supply-chain safety or absence of vulnerabilities was not established. If a later release integrates another project, pin a reviewed release and digest, retain its licence/notices, audit resolved dependencies and document attribution. Upstream references do not imply affiliation or endorsement.

## Release, attribution and contribution

Original code by **Çağdaş İNAL**, under [MIT licence](LICENSE). Version 0.4.1 improves manifest grammar, semantic consistency and comparison input limits, building on the local aggregate comparison companion with fixed defensive remediation guidance, building on the human-readable reporting and bounded explicit file-list selector, preserving v0.2.1 maintenance fixes and the same narrow local-only scope. Independent AI-assisted design/source reviews from Gemini and Claude informed the stricter bounds, reporting, manifest handling and documentation; neither reviewer executed the test suite. The local tests and linked CI runs supply separate test evidence. The [security policy](SECURITY.md) explains responsible private reporting. The [citation file](CITATION.cff) enables standard software citation without inventing a DOI.

Use only on source you are authorised to review. [Contribution guidance](CONTRIBUTING.md) explains the scope. Contributions that improve offline data handling, clear diagnostics, tests and documentation are welcome. SARIF, CVE database integration, platform expansion and deeper semantic analysis are not implemented. Do not submit suspected secret values or private project data in public issues.
