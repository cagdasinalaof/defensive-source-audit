# Security and scope

Version 0.2.1 is the supported maintenance release; v0.2.0 and v0.1.0 are historical. There is no production-service security guarantee or external target functionality.

Use only on source you are authorised to review. The tool has no network target interface and does not retrieve credentials, access databases or inspect user sessions. Explicitly selected source files may contain credential-like values; these are read locally and matched values are never intentionally returned. Reports intentionally redact values and omit paths. A potential indicator needs confidential owner review; never post a suspected secret in public issues. False positives and false negatives are expected; the lack of an indicator is not evidence of absence of a vulnerability.

Use the repository’s private vulnerability reporting facility when available. If it is not enabled, ask the maintainer for a private reporting channel without disclosing vulnerability details publicly. Do not submit private files, credentials or personal data to public reports.
