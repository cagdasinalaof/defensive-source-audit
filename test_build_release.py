import hashlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

import audit
import build_release


class ReleaseBuildTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent, prefix='audit-fixture-')
        self.root = Path(self.tmp.name).resolve()
        for member in build_release.RELEASE_FILES:
            p = self.root / member
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("synthetic file: " + member + "\n", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_exact_members_and_determinism(self):
        (self.root / "not-reviewed.txt").write_text("unreviewed placeholder")
        first = build_release.archive(str(self.root))
        os.utime(self.root / "README.md", (1, 1))
        os.chmod(self.root / "README.md", 0o600)
        second = build_release.archive(str(self.root))
        self.assertEqual(first, second)
        with zipfile.ZipFile(io.BytesIO(first)) as archive:
            self.assertEqual(archive.namelist(), ["defensive-source-audit/" + p for p in build_release.RELEASE_FILES])
            self.assertTrue(all(i.date_time == (1980, 1, 1, 0, 0, 0) for i in archive.infolist()))

    def test_link_refusal(self):
        target = self.root / "README.md"
        target.unlink()
        target.symlink_to(self.root / "audit.py")
        with self.assertRaises((audit.ScopeError, OSError)):
            build_release.archive(str(self.root))

    def test_missing_member(self):
        (self.root / "README.md").unlink()
        with self.assertRaises((audit.ScopeError, OSError)):
            build_release.archive(str(self.root))

    def test_cli_digest_and_no_overwrite(self):
        out = self.root / "out"
        out.mkdir()
        cmd = [sys.executable, str(Path(build_release.__file__)), "--root", str(self.root),
               "--output-dir", str(out)]
        first = subprocess.run(cmd, capture_output=True)
        self.assertEqual(first.returncode, 0)
        zip_path = out / ("defensive-source-audit-" + audit.VERSION + ".zip")
        original = zip_path.read_bytes()
        digest = hashlib.sha256(original).hexdigest()
        self.assertEqual((out / "SHA256SUMS").read_text(), digest + "  " + zip_path.name + "\n")
        second = subprocess.run(cmd, capture_output=True)
        self.assertEqual(second.returncode, 2)
        self.assertEqual(zip_path.read_bytes(), original)
        self.assertNotIn(str(self.root), second.stderr.decode())
