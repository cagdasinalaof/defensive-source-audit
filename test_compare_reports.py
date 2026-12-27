import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import audit
import compare_reports


class CompareReportsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent, prefix='audit-fixture-')
        self.root = Path(self.tmp.name).resolve()
        self.file = self.root / "sample.py"
        self.manifest = self.root / "requirements.txt"
        self.file.write_text("password = 'artificial-fixture-only-890'\n", encoding="utf-8")
        self.manifest.write_text("sample-library==1.2.3\n", encoding="utf-8")
        self.before = audit.audit(str(self.root), ["sample.py", "requirements.txt"])
        self.file.write_text("print('ordinary sample')\n", encoding="utf-8")
        self.manifest.write_text("sample-library>=1.2.3\n", encoding="utf-8")
        self.after = audit.audit(str(self.root), ["sample.py", "requirements.txt"])

    def tearDown(self):
        self.tmp.cleanup()

    def compare(self, a=None, b=None, attest=True):
        return compare_reports.compare(self.before if a is None else a,
                                       self.after if b is None else b,
                                       same_ordered_scope=attest)

    def test_delta_and_remediation(self):
        report = self.compare()
        self.assertEqual(report["same_ordered_scope"], "operator_attested_not_verified")
        row = report["potential_indicators"][0]
        self.assertEqual(row["rule"], "credential_named_literal")
        self.assertEqual((row["before"], row["after"], row["delta"]), (1, 0, -1))
        self.assertTrue(row["guidance"])
        self.assertEqual(report["dependency_pin_counts"]["exact_pin"]["delta"], -1)
        encoded = json.dumps(report)
        for forbidden in ("artificial-fixture-only-890", "sample-library", "sample.py", "1.2.3"):
            self.assertNotIn(forbidden, encoded)

    def test_attestation_required(self):
        with self.assertRaisesRegex(audit.ScopeError, "scope_attestation_required"):
            self.compare(attest=False)

    def test_mismatched_version(self):
        b = copy.deepcopy(self.after)
        b["tool_version"] = "0.3.0"
        with self.assertRaisesRegex(audit.ScopeError, "not_comparable"):
            self.compare(b=b)

    def test_incomplete_and_missing_keys(self):
        for b in ({"status": "incomplete"}, {**self.after, "status": "incomplete"}):
            with self.assertRaises(audit.ScopeError):
                self.compare(b=b)

    def test_mismatched_coverage(self):
        b = audit.audit(str(self.root), ["sample.py"])
        with self.assertRaisesRegex(audit.ScopeError, "not_comparable"):
            self.compare(b=b)

    def test_invalid_types_and_redaction(self):
        for change in ({"file_count": True}, {"network_calls": False},
                       {"indicators": [{"value": "unredacted"}]}):
            with self.assertRaises(audit.ScopeError):
                self.compare(a={**self.before, **change})

    def test_unknown_rule_and_bad_index(self):
        for patch in ({"indicator": "untrusted-label"}, {"file_index": 0}):
            a = copy.deepcopy(self.before)
            a["indicators"][0].update(patch)
            with self.assertRaises(audit.ScopeError):
                self.compare(a=a)

    def test_cli_aggregate_no_raw_input(self):
        for name, doc in (("before.json", self.before), ("after.json", self.after)):
            (self.root / name).write_text(json.dumps(doc), encoding="utf-8")
        cmd = [sys.executable, str(Path(compare_reports.__file__)), "--root", str(self.root),
               "--before", "before.json", "--after", "after.json", "--same-ordered-scope"]
        first = subprocess.run(cmd, capture_output=True, check=True)
        second = subprocess.run(cmd, capture_output=True, check=True)
        self.assertEqual(first.stdout, second.stdout)
        self.assertEqual(json.loads(first.stdout), self.compare())
        self.assertNotIn(str(self.root), first.stdout.decode())
        bad = subprocess.run(cmd[:-1], capture_output=True)
        self.assertEqual(bad.returncode, 2)
        self.assertNotIn(str(self.root), bad.stdout.decode())

    def test_cli_refuses_duplicate_keys_and_traversal(self):
        (self.root / "before.json").write_text('{"tool_version":"0.3.0","tool_version":"0.2.1"}')
        (self.root / "after.json").write_text(json.dumps(self.after))
        for before in ("before.json", "../before.json"):
            result = subprocess.run([sys.executable, str(Path(compare_reports.__file__)),
               "--root", str(self.root), "--before", before, "--after", "after.json",
               "--same-ordered-scope"], capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertNotIn(before.encode(), result.stdout)


    def test_maximum_valid_report_is_comparable(self):
        # Generate real capped-size report using only artificial source and names.
        self.file.write_text('password = "artificial-fixture-value"\neval(value)\n' * audit.MAX_FINDINGS)
        scope = "scope" + "a"*55
        deps = {"@" + scope + "/" + ("p" + str(i).zfill(4) + "b"*55): "1.2.3"
                for i in range(audit.MAX_INVENTORY)}
        (self.root/"package.json").write_text(json.dumps({"dependencies":deps},indent=2))
        report = audit.audit(str(self.root),["sample.py","package.json"])
        self.assertEqual(report["status"],"review_required")
        self.assertEqual(len(report["indicators"]),audit.MAX_FINDINGS)
        self.assertEqual(len(report["python_static_findings"]),audit.MAX_FINDINGS)
        self.assertEqual(len(report["dependency_inventory"]),audit.MAX_INVENTORY)
        raw = audit.render_report(report,"json")+"\n"
        self.assertGreater(len(raw.encode()),audit.MAX_FILE)
        self.assertLess(len(raw.encode()),audit.MAX_COMPARISON_REPORT)
        for name in ("before.json","after.json"):
            (self.root/name).write_text(raw)
        cmd=[sys.executable,str(Path(compare_reports.__file__)),"--root",str(self.root),
             "--before","before.json","--after","after.json","--same-ordered-scope"]
        result=subprocess.run(cmd,capture_output=True,check=True)
        self.assertNotIn(scope,result.stdout.decode())
        ordinary=audit.audit(str(self.root),["before.json"])
        self.assertEqual(ordinary["warnings"][0]["reason"],"size_limit")

    def test_oversized_report_refused(self):
        (self.root/"before.json").write_bytes(b" "*(audit.MAX_COMPARISON_REPORT+1))
        (self.root/"after.json").write_text(json.dumps(self.after))
        cmd=[sys.executable,str(Path(compare_reports.__file__)),"--root",str(self.root),
             "--before","before.json","--after","after.json","--same-ordered-scope"]
        result=subprocess.run(cmd,capture_output=True)
        self.assertEqual(result.returncode,2)
        self.assertEqual(json.loads(result.stdout)["reason"],"comparison_report_size_limit")
