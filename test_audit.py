import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import audit

class AuditTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
    def tearDown(self):
        self.tmp.cleanup()
    def file(self, name, text):
        p = self.root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        return p
    def run_files(self, *files):
        return audit.audit(str(self.root), list(files))
    def test_clean_and_read_only(self):
        f = self.file("app.py", "print('Hello')\n")
        before = f.read_bytes()
        r = self.run_files("app.py")
        self.assertEqual(r["status"], "no_indicator_within_scope")
        self.assertEqual(before, f.read_bytes())
        self.assertEqual(r["network_calls"], 0)
    def test_redaction_and_line(self):
        dummy = "sk-" + "A"*40
        self.file("app.py", "hello = 1\napi_key = '"+dummy+"'\n")
        r = self.run_files("app.py")
        self.assertEqual(r["status"], "review_required")
        self.assertNotIn(dummy, json.dumps(r))
        self.assertTrue(all(row["line"] == 2 for row in r["indicators"]))
        self.assertTrue(all(row["value"] == "[REDACTED]" for row in r["indicators"]))
    def test_non_vendor_literal_redacted(self):
        dummy = "fake" + "x"*20
        self.file("app.js", 'password="'+dummy+'";')
        r = self.run_files("app.js")
        self.assertEqual(r["indicators"][0]["indicator"], "credential_named_literal")
        self.assertNotIn(dummy, json.dumps(r))
    def test_environment_reference_not_literal(self):
        self.file("app.py", 'api_key = os.environ["API_KEY"]\npassword = "placeholder"\n')
        self.assertFalse(self.run_files("app.py")["indicators"])
    def test_key_marker(self):
        self.file("app.txt", "-----BEGIN PRIVATE KEY-----")
        self.assertEqual(self.run_files("app.txt")["indicators"][0]["indicator"],"private_key_marker")
    def test_paths_blocked(self):
        for path in ("../outside.txt","/tmp/x.txt","a//b.py","a/./b.py",".env","private/x.py","secret.txt","dump.db"):
            with self.subTest(path=path):
                r = self.run_files(path)
                self.assertEqual(r["status"], "incomplete")
                self.assertEqual(r["scanned_files"],0)
                self.assertNotIn(path,json.dumps(r))
    def test_symlink_file(self):
        self.file("target.py", "thing=1")
        (self.root/"link.py").symlink_to(self.root/"target.py")
        self.assertEqual(self.run_files("link.py")["status"],"incomplete")
    def test_symlink_directory(self):
        self.file("target/app.py", "thing=1")
        (self.root/"link").symlink_to(self.root/"target", target_is_directory=True)
        self.assertEqual(self.run_files("link/app.py")["scanned_files"],0)
    def test_hardlink_rejected(self):
        p = self.file("a.py", "thing=1")
        os.link(p,self.root/"b.py")
        self.assertEqual(self.run_files("a.py")["scanned_files"],0)
    def test_size_binary_and_duplicate(self):
        (self.root/"huge.py").write_bytes(b"x"*(audit.MAX_FILE+1))
        (self.root/"binary.py").write_bytes(b"\x00")
        self.assertEqual(self.run_files("huge.py","binary.py")["scanned_files"],0)
        self.assertEqual(self.run_files("huge.py","huge.py")["status"],"incomplete")
    def test_py_inventory(self):
        self.file("requirements.txt","sample==1.2.3\nother>=2\n")
        r = self.run_files("requirements.txt")
        self.assertEqual(r["manifests_scanned"],1)
        self.assertEqual([x["exact_pin"] for x in r["dependency_inventory"]],[True,False])
    def test_manifest_secrets_not_reported(self):
        self.file("requirements.txt","example @ https://my-secret-example.invalid/token\n")
        r = self.run_files("requirements.txt")
        self.assertEqual(r["status"],"incomplete")
        self.assertNotIn("my-secret-example",json.dumps(r))
    def test_npm_inventory(self):
        self.file("package.json", '{"dependencies":{"@sample/lib":"1.2.3","other":"^4.0.0"}}')
        r = self.run_files("package.json")
        self.assertEqual(r["status"],"no_indicator_within_scope")
        self.assertEqual([x["exact_pin"] for x in r["dependency_inventory"]],[True,False])
    def test_duplicate_json_fail_closed(self):
        self.file("package.json",'{"dependencies":{},"dependencies":{}}')
        self.assertEqual(self.run_files("package.json")["status"],"incomplete")
    def test_toml_inventory(self):
        self.file("pyproject.toml",'[project]\ndependencies=["sample==1.2.3"]\n[build-system]\nrequires=["build>=1"]\n')
        r = self.run_files("pyproject.toml")
        self.assertEqual(len(r["dependency_inventory"]),2)
    def test_malformed_dynamic_and_tool(self):
        self.file("pyproject.toml",'tool=3\n[project]\ndynamic=3\n')
        self.assertEqual(self.run_files("pyproject.toml")["status"],"incomplete")
    def test_output_cap_fail_closed(self):
        tok = "sk-" + "A"*40
        self.file("app.py", ("token="+tok+"\n")*4)
        with mock.patch.object(audit,"MAX_FINDINGS",2):
            r=self.run_files("app.py")
        self.assertEqual(r["status"],"incomplete")
        self.assertEqual(len(r["indicators"]),2)
        self.assertNotIn(tok,json.dumps(r))
    def test_no_network_primitive_called(self):
        self.file("app.py", "x = 3")
        with mock.patch("socket.socket", side_effect=AssertionError("network forbidden")):
            self.assertEqual(self.run_files("app.py")["status"],"no_indicator_within_scope")
    def test_csv_formula_cells(self):
        for raw in ("=1+1"," +1","-2","\t@name","\u200b=2","＝1"):
            self.assertEqual(audit.spreadsheet_safe(raw),"'"+raw)
        for raw in ("ordinary","-",23,-5,None):
            self.assertEqual(audit.spreadsheet_safe(raw),raw)
    def test_fixture_contract(self):
        observed = {k: min(v) for k,v in audit.CASE_CONTRACT.items()}
        self.assertEqual(audit.fixture_contract(observed)["status"],"passed")
        observed["member_to_admin_route"] = 200
        self.assertEqual(audit.fixture_contract(observed)["status"],"failed")
        del observed["member_to_admin_route"]
        self.assertEqual(audit.fixture_contract(observed)["status"],"incomplete")

if __name__ == "__main__":
    unittest.main()
