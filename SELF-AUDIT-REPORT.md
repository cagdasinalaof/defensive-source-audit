# Defensive Source Audit 0.4.1

Status: Review required

## Coverage
- Files scanned: 12 / 12
- Python files reviewed: 6
- Manifest files inventoried: 0
- Potential credential indicators: 11
- Potential Python syntax findings: 0
- Dependency inventory entries: 0
- Recognised placeholder literals suppressed: 2

## Potential findings
- File 2, line 47: `private_key_marker` — potential, value `[REDACTED]`
- File 2, line 256: `credential_named_literal` — potential, value `[REDACTED]`
- File 2, line 257: `credential_named_literal` — potential, value `[REDACTED]`
- File 2, line 298: `credential_named_literal` — potential, value `[REDACTED]`
- File 2, line 306: `credential_named_literal` — potential, value `[REDACTED]`
- File 2, line 337: `credential_named_literal` — potential, value `[REDACTED]`
- File 2, line 424: `credential_named_literal` — potential, value `[REDACTED]`
- File 2, line 476: `credential_named_literal` — potential, value `[REDACTED]`
- File 2, line 600: `credential_named_literal` — potential, value `[REDACTED]`
- File 10, line 19: `credential_named_literal` — potential, value `[REDACTED]`
- File 10, line 106: `credential_named_literal` — potential, value `[REDACTED]`

## Dependency inventory
- No emitted dependency entries.

## Warnings
- No emitted warnings.

## Limits and privacy
- Only explicit local source selections. No paths or matched values in this report.
- A clean result is not a security guarantee. Keep package metadata private until reviewed.
- No network calls or source modifications by design; not measured system telemetry.
- heuristic potential indicators, not proven leaks
- inventory only; no CVE or transitive dependency resolution
- syntax-only Python rules; not dataflow or full vulnerability analysis
- network_calls and source_modified are design invariants, not measured telemetry
- not a penetration test or security guarantee
