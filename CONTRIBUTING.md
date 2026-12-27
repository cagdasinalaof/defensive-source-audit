# Contributing

Use only authorised local source and synthetic, disposable fixtures. Never commit real credentials, private files, identifiable user data, production logs or secret-bearing reports. Do not include vulnerability proof-of-exploit payloads, remote target scanning, network execution or credential collection.

Keep code standard-library-only, preserve the read-only scope and redacted output, and add deterministic tests for changes. Use Linux/POSIX and Python 3.11+. Run `PYTHONDONTWRITEBYTECODE=1 python -m unittest -v`; explain actual results and limitations in pull requests. A passing test is not a complete security assessment.

Report sensitive vulnerabilities privately, following SECURITY.md. Public issues must not contain secret values or private data. The upstream projects referenced in README are independent and no affiliation or endorsement is implied.
