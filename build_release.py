"""Build a deterministic ZIP of explicitly listed, reviewed public release files."""
from __future__ import annotations

import argparse
import hashlib
import io
import os
import re
import stat
import sys
import zipfile

import audit

# No discovery, globs or user-supplied archive member names. Review this list
# and the contents at each release before distributing the resulting package.
RELEASE_FILES = tuple(sorted((
    ".github/workflows/ci.yml", "CHANGELOG.md", "CITATION.cff", "CONTRIBUTING.md",
    "LICENSE", "README.md", "SECURITY.md", "SELF-AUDIT-FILES.txt",
    "SELF-AUDIT-REPORT.json", "SELF-AUDIT-REPORT.md", "SYNTHETIC-REPORT.json",
    "SYNTHETIC-REPORT.md", "SYNTHETIC-REPORT.txt", "architecture.svg", "audit.py",
    "banner.svg", "compare_reports.py", "report.schema.json", "test_audit.py",
    "test_compare_reports.py", "build_release.py", "test_build_release.py",
)))


def read_reviewed(rootfd: int, member: str) -> bytes:
    """Read fixed allowlisted regular files, including the public CI manifest."""
    if member not in RELEASE_FILES:
        raise audit.ScopeError("release_member_not_allowed")
    fds = []
    directory = rootfd
    try:
        parts = member.split("/")
        for part in parts[:-1]:
            directory = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            fds.append(directory)
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        fds.append(fd)
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > audit.MAX_FILE:
            raise audit.ScopeError("invalid_release_member")
        data = bytearray()
        while len(data) <= audit.MAX_FILE:
            block = os.read(fd, min(65536, audit.MAX_FILE + 1 - len(data)))
            if not block:
                break
            data.extend(block)
        after = os.fstat(fd)
        identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_nlink)
        if not stat.S_ISREG(after.st_mode) or identity(before) != identity(after) or len(data) != before.st_size:
            raise audit.ScopeError("invalid_release_member")
        return bytes(data)
    finally:
        for fd in reversed(fds):
            os.close(fd)


def archive(root: str) -> bytes:
    rootfd = audit.open_root(root)
    buffer = io.BytesIO()
    try:
        with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as bundle:
            total = 0
            for member in RELEASE_FILES:
                data = read_reviewed(rootfd, member)
                total += len(data)
                if total > audit.MAX_TOTAL:
                    raise audit.ScopeError("release_size_limit")
                # Stable order, timestamp, mode and no compression/runtime-dependent deflate output.
                info = zipfile.ZipInfo("defensive-source-audit/" + member, date_time=(1980, 1, 1, 0, 0, 0))
                info.create_system = 3
                info.external_attr = (stat.S_IFREG | 0o644) << 16
                info.compress_type = zipfile.ZIP_STORED
                bundle.writestr(info, data)
    finally:
        os.close(rootfd)
    return buffer.getvalue()


def main() -> int:
    class SafeParser(argparse.ArgumentParser):
        def error(self, message):
            self.exit(3, "Invalid arguments; use --help.\n")
    parser = SafeParser(description=__doc__)
    parser.add_argument("--root", required=True, help="Reviewed public source directory")
    parser.add_argument("--output-dir", required=True, help="Existing local output directory; files must not exist")
    args = parser.parse_args()
    outfd = None
    try:
        if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", audit.VERSION):
            raise audit.ScopeError("invalid_version")
        data = archive(args.root)
        filename = "defensive-source-audit-" + audit.VERSION + ".zip"
        digest = hashlib.sha256(data).hexdigest()
        outfd = audit.open_root(args.output_dir)
        for name in (filename, "SHA256SUMS"):
            try:
                os.stat(name, dir_fd=outfd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            raise audit.ScopeError("output_already_exists")
        for name, payload in ((filename, data), ("SHA256SUMS", (digest + "  " + filename + "\n").encode("ascii"))):
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644, dir_fd=outfd)
            with os.fdopen(fd, "wb") as out:
                out.write(payload)
        print("Created reviewed-file ZIP and SHA256SUMS. SHA-256: " + digest)
        return 0
    except (audit.ScopeError, OSError):
        # Never overwrite existing output. A partial new output can remain if
        # the disk becomes unavailable; do not treat an error as a valid release.
        print("Release build incomplete; review output directory before retrying.", file=sys.stderr)
        return 2
    finally:
        if outfd is not None:
            os.close(outfd)


if __name__ == "__main__":
    sys.exit(main())
