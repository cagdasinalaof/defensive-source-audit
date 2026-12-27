# Defensive Source Audit — v0.1.0

Original, small, offline source-review utility for authorised local source projects. It does **not** request a URL, perform a network scan, authenticate against an application, install dependencies, read databases, retrieve credentials, or attack anything. It is not a replacement for a real security assessment.

## What it does

- Inspects only explicitly listed local UTF-8 source files.
- Reports potential hardcoded-secret indicators by file index, line and rule, **never by value**. This is heuristic, not full secret detection.
- Inventories direct dependencies in simple requirements files, PEP 621 pyproject.toml and package.json; notes exact pin status. Unsupported or unresolved entries cause a non-success result. No CVE database, transitive resolution or registry access.
- Includes independent helpers and offline synthetic fixtures for spreadsheet-shaped data and recorded authorisation outcomes. These do not claim any production application was tested.

## Use

On Linux/POSIX with Python 3.11 or newer, from this project directory:

    python audit.py --root /path/to/your/authorised/source --file app.py --file requirements.txt

Output is a JSON report on stdout. Files are numbered from 1 in the order listed; the report intentionally omits filesystem paths. Exit status: 0 = no indicator within the specified scope, 1 = manual review required, 2 = incomplete/blocked. A clean report is not a guarantee. Disable shell output sharing if you redirect the report into a private file.

Run the isolated tests:

    PYTHONDONTWRITEBYTECODE=1 python -m unittest -v

The tool refuses links, special files, non-UTF-8 files, hidden/private paths, unsupported types, oversized or mutable files during reads. It accepts only explicit files: there is no recursive discovery. It is designed for a trusted local checkout; do not select directories or files you are not authorised to inspect.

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

## Release status

Version 0.1.0 is the initial release candidate, pending publication and CI verification. The original source code is provided under the MIT licence (see LICENSE). The included tests exercise local, synthetic fixtures only, not production applications. The GitHub workflow uses a standard Linux runner and pinned official GitHub Actions to run the unit tests without installing project dependencies or contacting target systems. It does not run external security scanners. Do not treat a successful test run as a complete security assessment.
