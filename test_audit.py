import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import audit

class AuditTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent, prefix='audit-fixture-')
        self.root = Path(self.tmp.name).resolve()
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

    def test_python_syntax_only_review(self):
        # Synthetic source is parsed as syntax only; none of it is executed.
        self.file("app.py", """import pickle, subprocess, requests, os
eval(value)
exec(value)
pickle.loads(value)
subprocess.run(value, shell=True)
os.system(value)
requests.get(value, verify=False)
try:
    pass
except Exception:
    pass
""")
        report = self.run_files("app.py")
        self.assertEqual(report["status"], "review_required")
        self.assertEqual(report["python_files_reviewed"], 1)
        self.assertEqual([x["rule"] for x in report["python_static_findings"]],
                         ["dynamic_execution_call", "dynamic_execution_call",
                          "deserialisation_requires_review", "subprocess_shell_enabled",
                          "shell_execution_call", "tls_verification_disabled",
                          "silent_broad_exception"])
        self.assertTrue(all(x["value"]=="[REDACTED]" for x in report["python_static_findings"]))
        self.assertEqual(report["network_calls"], 0)
    def test_python_no_eval_of_inspected_source(self):
        self.file("app.py", "raise RuntimeError('synthetic never executed')")
        self.assertEqual(self.run_files("app.py")["status"],"no_indicator_within_scope")
    def test_python_literal_security_options(self):
        self.file("app.py", "subprocess.run(value, shell=False)\nrequests.get(value, verify=True)\n")
        self.assertEqual(self.run_files("app.py")["python_static_findings"], [])
    def test_python_syntax_error_redacted(self):
        self.file("app.py", "unclosed_token (")
        r=self.run_files("app.py")
        self.assertEqual(r["status"],"incomplete")
        self.assertNotIn("unclosed_token",json.dumps(r))
        self.assertEqual(r["warnings"][0]["reason"],"python_syntax_review_unavailable")
    def test_python_ast_node_limit(self):
        self.file("app.py","n = 1")
        with mock.patch.object(audit,"MAX_AST_NODES",2):
            self.assertEqual(self.run_files("app.py")["status"],"incomplete")
    def test_python_result_cap(self):
        self.file("app.py","eval(value)\n"*3)
        with mock.patch.object(audit,"MAX_FINDINGS",2):
            r=self.run_files("app.py")
            self.assertEqual(r["status"],"incomplete")
            self.assertEqual(len(r["python_static_findings"]),2)
    def test_python_static_report_omits_values(self):
        self.file("app.py","eval('synthetic-unique-example')\n")
        r=self.run_files("app.py")
        self.assertNotIn("synthetic-unique-example",json.dumps(r))
        self.assertEqual(r["python_static_findings"][0]["line"],1)
    def test_python_specific_exception_not_flagged(self):
        self.file("app.py","try:\n    pass\nexcept ValueError:\n    pass\n")
        self.assertEqual(self.run_files("app.py")["python_static_findings"],[])

    def test_long_line_marks_incomplete_without_regex(self):
        # Large artificial line, never interpreted as a command or input payload.
        self.file("huge.txt", "x" * (audit.MAX_LINE + 1) + "\n")
        r = self.run_files("huge.txt")
        self.assertEqual(r["status"], "incomplete")
        self.assertEqual(r["warnings"], [{"file_index": 1, "reason": "line_length_limit"}])
        self.assertEqual(r["indicators"], [])

    def test_bounded_collections_cap_plus_one(self):
        fake = "sk-" + "F" * 40
        self.assertEqual(len(audit.indicators((fake+"\n")*20, 1, 2)), 3)
        self.assertEqual(len(audit.python_static_review("eval(value)\n"*20, 1, 2)), 3)
        items, rejected, yes = audit.inventory("requirements.txt", "sample==1.2.3\n"*20, 1, 2)
        self.assertEqual(len(items), 3)
        self.assertEqual(rejected, 0)
        self.assertTrue(yes)

    def test_inventory_global_cap(self):
        self.file("requirements.txt", "sample==1.2.3\n"*20)
        with mock.patch.object(audit, "MAX_INVENTORY", 2):
            r = self.run_files("requirements.txt")
            self.assertEqual(len(r["dependency_inventory"]), 2)
            self.assertEqual(r["status"], "incomplete")
            self.assertIn("inventory_output_limit", [x["reason"] for x in r["warnings"]])

    def test_fstat_identity_change_fails_closed(self):
        f = self.file("app.py", "value=1")
        original = audit.os.fstat
        for attr in ("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns","st_nlink"):
            count = 0
            def changed(fd):
                nonlocal count
                val = original(fd)
                count += 1
                if count == 2:
                    values = {k: getattr(val, k) for k in
                              ("st_mode","st_nlink","st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns")}
                    values[attr] += 1
                    from types import SimpleNamespace
                    return SimpleNamespace(**values)
                return val
            with self.subTest(attr=attr), mock.patch.object(audit.os, "fstat", side_effect=changed):
                r = self.run_files("app.py")
                self.assertEqual(r["status"], "incomplete")
                self.assertEqual(r["warnings"][0]["reason"], "file_changed_during_read")

    def test_unsupported_manifest_syntax_not_reported_as_complete(self):
        self.file("requirements.txt", "sample==1.2.3; marker\n")
        self.file("package.json", '{"dependencies":{"sample":"local/path"}}')
        r = self.run_files("requirements.txt","package.json")
        self.assertEqual(r["status"], "incomplete")
        self.assertFalse(r["dependency_inventory"])
        self.assertNotIn("local/path", json.dumps(r))

    def test_deterministic_repeat_and_sorted_npm(self):
        self.file("package.json", '{"dependencies":{"z":"1.2.3","a":"^2.0.0"}}')
        one = self.run_files("package.json")
        two = self.run_files("package.json")
        self.assertEqual(json.dumps(one), json.dumps(two))
        self.assertEqual([x["name"] for x in one["dependency_inventory"]], ["a","z"])
        self.assertNotIn("1.2.3", json.dumps(one))

    def test_root_final_symlink_rejected(self):
        self.file("real/app.py","x=1")
        (self.root/"linked-root").symlink_to(self.root/"real", target_is_directory=True)
        self.assertEqual(audit.audit(str(self.root/"linked-root"), ["app.py"])["status"],"incomplete")

    def test_version_flag(self):
        import contextlib
        from io import StringIO
        capture = StringIO()
        with mock.patch("sys.argv", ["audit.py", "--version"]), contextlib.redirect_stdout(capture):
            with self.assertRaises(SystemExit) as ctx:
                audit.main()
        self.assertEqual(ctx.exception.code, 0)
        self.assertEqual(capture.getvalue().strip(), audit.VERSION)

    def test_named_credential_syntax_varieties(self):
        self.file("example.py", 'DB_PASSWORD = "illustrative-placeholder-string"\napiKey: str = "illustrative-placeholder-string"\nrecord = {"clientSecret": "illustrative-placeholder-string"}\n')
        self.file("example.js", 'const config = { authToken: "illustrative-placeholder-string" };\n')
        self.file("example.yaml", 'servicePassword: illustrative-placeholder-string\n')
        r = self.run_files("example.py", "example.js", "example.yaml")
        self.assertEqual([(x["file_index"], x["line"]) for x in r["indicators"]], [(1,1),(1,2),(1,3),(2,1),(3,1)])
        self.assertNotIn("illustrative-placeholder-string", json.dumps(r))

    def test_named_literal_negatives_and_suppression(self):
        self.file("example.py", 'ordinary = "normal unremarkable text"\napiKey = "placeholder"\nDB_PASSWORD = os.environ["PASSWORD"]\npublicKey = "public-information"\n')
        self.file("example.yaml", 'apiKey: dummy_example_value\nservicePassword: ${PASSWORD}\n')
        r = self.run_files("example.py","example.yaml")
        self.assertFalse(r["indicators"])
        self.assertEqual(r["suppression_counts"]["placeholder_literal_suppressed"],2)

    def test_manifest_sections_not_silently_ignored(self):
        self.file("pyproject.toml", '[project]\ndependencies=["sample==1.2.3"]\n[dependency-groups]\ndev=["devlib"]\n[tool.uv]\npackage=false\n')
        self.file("package.json", '{"dependencies":{"sample":"1.2.3"},"overrides":{"sample":"2.1.0"},"workspaces":["local"]}')
        r=self.run_files("pyproject.toml","package.json")
        self.assertEqual(r["status"],"incomplete")
        self.assertEqual(len(r["dependency_inventory"]),2)
        self.assertEqual([x["count"] for x in r["warnings"]], [2,2])
        self.assertNotIn("devlib",json.dumps(r))

    def test_unsupported_lockfile_explicit_warning(self):
        self.file("package-lock.json", "{}")
        self.file("pnpm-lock.yaml", "dummy-lock")
        self.file("uv.lock", "dummy-lock")
        r=self.run_files("package-lock.json","pnpm-lock.yaml","uv.lock")
        self.assertEqual(r["status"],"incomplete")
        self.assertEqual([x["reason"] for x in r["warnings"]],["unsupported_manifest_type"]*3)

    def test_root_ancestor_symlink_and_parent_rejected(self):
        self.file("real/desc/app.py", "x = 1")
        (self.root/"linked").symlink_to(self.root/"real", target_is_directory=True)
        r=audit.audit(str(self.root/"linked"/"desc"),["app.py"])
        self.assertEqual(r["status"],"incomplete")
        self.assertEqual(r["warnings"][0]["reason"],"root_unavailable")
        r=audit.audit(str(self.root/"real")+"/../real/desc",["app.py"])
        self.assertEqual(r["warnings"][0]["reason"],"unsafe_root")
        self.assertEqual(audit.audit(str(self.root/"real"/"desc"),["app.py"])["status"],"no_indicator_within_scope")

    def test_lf_line_numbers_crlf(self):
        self.file("example.txt", 'ordinary text\r\npassword="illustrative-placeholder-string"\r\n')
        r=self.run_files("example.txt")
        self.assertEqual(r["indicators"][0]["line"],2)

    def test_cli_statuses_and_redacted_internal_error(self):
        import contextlib
        from io import StringIO
        self.file("clean.py", "x=1")
        self.file("finding.py", 'password="illustrative-placeholder-string"')
        def invoke(names):
            out=StringIO()
            argv=["audit.py","--root",str(self.root)]
            for n in names: argv.extend(["--file",n])
            with mock.patch("sys.argv",argv), contextlib.redirect_stdout(out):
                status=audit.main()
            return status, json.loads(out.getvalue())
        self.assertEqual(invoke(["clean.py"])[0],0)
        self.assertEqual(invoke(["finding.py"])[0],1)
        self.assertEqual(invoke(["missing.py"])[0],2)
        status,r=invoke(["finding.py","missing.py"])
        self.assertEqual(status,2)
        self.assertTrue(r["indicators"])
        with mock.patch.object(audit,"audit",side_effect=RuntimeError("synthetic-private-detail")):
            status, r=invoke(["clean.py"])
            self.assertEqual(status,3)
            self.assertEqual(r["warnings"],[{"reason":"internal_error"}])
            self.assertNotIn("synthetic-private-detail",json.dumps(r))

    def test_cli_usage_error_is_fixed_and_redacted(self):
        import contextlib
        from io import StringIO
        out = StringIO()
        with mock.patch("sys.argv", ["audit.py","--invalid-private-argument"]), contextlib.redirect_stderr(out):
            with self.assertRaises(SystemExit) as ctx:
                audit.main()
        self.assertEqual(ctx.exception.code,3)
        self.assertNotIn("invalid-private-argument",out.getvalue())

    def test_golden_synthetic_report(self):
        self.file("app.py", 'password = "illustrative-fixture-only"\neval(value)\n')
        self.file("requirements.txt", "example-package==1.2.3\n")
        actual = self.run_files("app.py", "requirements.txt")
        fixture = Path(__file__).with_name("SYNTHETIC-REPORT.json").read_text(encoding="utf-8")
        self.assertEqual(json.dumps(actual, ensure_ascii=False, indent=2)+"\n", fixture)

    def test_credential_after_unrelated_typed_parameter(self):
        value = "illustrative-fixture-only"
        source = f"def f(name: str, api_key = '{value}'): pass"
        self.file("case.py", source)
        r = self.run_files("case.py")
        self.assertEqual(r["indicators"][0]["indicator"],"credential_named_literal")
        self.assertNotIn(value,json.dumps(r))

    def test_credential_annotation_does_not_claim_unrelated_default(self):
        source = "def f(api_key: str, note = 'ordinary-fictional-value'): pass"
        self.file("case.py",source)
        self.assertFalse(self.run_files("case.py")["indicators"])

    def test_dash_prefixed_configuration_literals(self):
        value = "illustrative-fixture-only"
        self.file("case.txt", f"--api-key='{value}'\n--client-secret={value}\n--public-key={value}\n")
        r=self.run_files("case.txt")
        self.assertEqual([x["line"] for x in r["indicators"]],[1,2])
        self.assertNotIn(value,json.dumps(r))

    def test_dash_prefixed_placeholders_and_variables(self):
        self.file("case.txt","--api-key=placeholder\n--client-secret=$ENVIRONMENT\n--public-key=ordinary-fictional-value\n")
        r=self.run_files("case.txt")
        self.assertFalse(r["indicators"])
        self.assertEqual(r["suppression_counts"]["placeholder_literal_suppressed"],1)

    def test_explicit_root_denied_components(self):
        self.file(".git/allowed.py","x=1")
        self.file("credentials/nested/allowed.py","x=1")
        for root in (self.root/".git",self.root/"credentials"/"nested"):
            r=audit.audit(str(root),["allowed.py"])
            self.assertEqual(r["warnings"][0]["reason"],"excluded_root")
            self.assertEqual(r["scanned_files"],0)
            self.assertNotIn(str(root),json.dumps(r))

    def test_unsupported_inventory_filenames(self):
        for name in ("constraints.txt","requirements-dev.in","setup.cfg","environment.yml"):
            self.file(name,"fictional-content")
            r=self.run_files(name)
            self.assertEqual(r["warnings"][0]["reason"],"unsupported_manifest_type")
            self.assertEqual(r["scanned_files"],0)

    def test_hatch_dependency_inventory_incomplete(self):
        self.file("pyproject.toml",'[project]\ndependencies=["sample==1.2.3"]\n[tool.hatch.envs.default]\ndependencies=["fictional-tool"]\n')
        r=self.run_files("pyproject.toml")
        self.assertEqual(r["status"],"incomplete")
        self.assertEqual(r["warnings"][0]["reason"],"manifest_unresolved_entries")
        self.assertNotIn("fictional-tool",json.dumps(r))
        self.assertEqual(len(r["dependency_inventory"]),1)

    def test_selection_file_matches_explicit_list(self):
        self.file("app.py", "x=1")
        self.file("requirements.txt", "example-package==1.2.3")
        self.file("selection.txt", "# selected source files\r\napp.py\r\n\nrequirements.txt\n")
        names = audit.load_selection(str(self.root), "selection.txt")
        self.assertEqual(names, ["app.py", "requirements.txt"])
        self.assertEqual(self.run_files(*names),self.run_files("app.py","requirements.txt"))

    def test_selection_file_invalid_paths_do_not_echo(self):
        for line in ("../private.txt","https://fiction.invalid/x.py","*.py",".env","app.py\napp.py","selection.txt"):
            self.file("selection.txt", line)
            with self.assertRaises(audit.ScopeError):
                audit.load_selection(str(self.root), "selection.txt")

    def test_selection_file_symlink_size_and_encoding(self):
        p=self.file("actual.txt","app.py")
        (self.root/"selection.txt").symlink_to(p)
        with self.assertRaises(audit.ScopeError):
            audit.load_selection(str(self.root),"selection.txt")
        (self.root/"large.txt").write_bytes(b"x"*(audit.MAX_SELECTION_FILE+1))
        (self.root/"invalid.txt").write_bytes(b"\xff")
        for name in ("large.txt","invalid.txt"):
            with self.assertRaises(audit.ScopeError):
                audit.load_selection(str(self.root),name)

    def test_selection_file_count_limit(self):
        self.file("selection.txt","\n".join(f"file{i}.py" for i in range(audit.MAX_FILES+1)))
        with self.assertRaises(audit.ScopeError):
            audit.load_selection(str(self.root),"selection.txt")

    def test_human_reports_redacted_and_deterministic(self):
        self.file("app.py",'password="illustrative-fixture-only"\neval(value)\n')
        self.file("requirements.txt","example-package==1.2.3")
        r=self.run_files("app.py","requirements.txt")
        for fmt in ("text","markdown"):
            output=audit.render_report(r,fmt)
            self.assertEqual(output,audit.render_report(r,fmt))
            self.assertIn("Review required",output)
            self.assertIn("[REDACTED]",output)
            self.assertIn("example-package",output)
            for text in ("illustrative-fixture-only","1.2.3",str(self.root),"app.py","requirements.txt"):
                self.assertNotIn(text,output)

    def test_cli_selection_and_output_formats(self):
        import contextlib
        from io import StringIO
        self.file("app.py","x=1")
        self.file("selection.txt","app.py")
        for fmt in ("json","text","markdown"):
            capture=StringIO()
            argv=["audit.py","--root",str(self.root),"--file-list","selection.txt","--format",fmt]
            with mock.patch("sys.argv",argv),contextlib.redirect_stdout(capture):
                self.assertEqual(audit.main(),0)
            self.assertNotIn("app.py",capture.getvalue())
            if fmt=="json":
                self.assertEqual(json.loads(capture.getvalue())["status"],"no_indicator_within_scope")
            else:
                self.assertIn("No indicator within scope",capture.getvalue())

    def test_cli_invalid_selection_is_incomplete_and_redacted(self):
        import contextlib
        from io import StringIO
        self.file("selection.txt","../fictional-private.py")
        capture=StringIO()
        argv=["audit.py","--root",str(self.root),"--file-list","selection.txt"]
        with mock.patch("sys.argv",argv),contextlib.redirect_stdout(capture):
            self.assertEqual(audit.main(),2)
        result=json.loads(capture.getvalue())
        self.assertEqual(result["warnings"],[{"reason":"invalid_selection_file","selection_line":1,"detail":"unsafe_path"}])
        self.assertEqual(result["scanned_files"],0)
        self.assertNotIn("fictional-private.py",capture.getvalue())

    def test_cli_selection_mutual_exclusion(self):
        import contextlib
        from io import StringIO
        capture=StringIO()
        argv=["audit.py","--root",str(self.root),"--file-list","selection.txt","--file","app.py"]
        with mock.patch("sys.argv",argv),contextlib.redirect_stderr(capture),self.assertRaises(SystemExit) as ctx:
            audit.main()
        self.assertEqual(ctx.exception.code,3)
        self.assertNotIn("selection.txt",capture.getvalue())

    def test_golden_human_reports(self):
        self.file("app.py", 'password = "illustrative-fixture-only"\neval(value)\n')
        self.file("requirements.txt","example-package==1.2.3\n")
        r=self.run_files("app.py","requirements.txt")
        for fmt, name in (("text","SYNTHETIC-REPORT.txt"),("markdown","SYNTHETIC-REPORT.md")):
            self.assertEqual(audit.render_report(r,fmt)+"\n", Path(__file__).with_name(name).read_text(encoding="utf-8"))

    def test_file_list_no_network_and_read_only(self):
        source=self.file("app.py","x=1")
        listing=self.file("selection.txt","app.py")
        before=(source.read_bytes(),listing.read_bytes())
        with mock.patch("socket.socket",side_effect=AssertionError("network forbidden")):
            names=audit.load_selection(str(self.root),"selection.txt")
            self.assertEqual(self.run_files(*names)["status"],"no_indicator_within_scope")
        self.assertEqual(before,(source.read_bytes(),listing.read_bytes()))

    def test_common_credential_name_variants_redacted(self):
        fake = "artificial-literal-890"
        names = ("API_TOKEN", "AWS_SECRET_ACCESS_KEY", "db_pass", "apiSecret",
                 "access_key_id", "consumer_secret", "token", "passphrase")
        for name in names:
            with self.subTest(name=name):
                found = audit.indicators(f'{name} = "{fake}"',1)
                self.assertEqual([r["indicator"] for r in found],["credential_named_literal"])
                self.assertNotIn(fake,json.dumps(found))

    def test_credential_variants_negative_controls(self):
        for name in ("monkey", "token_count", "design_key", "page_token",
                     "keyword", "secret_label", "count", "password_length"):
            self.assertFalse(audit.indicators(f'{name} = "ordinary-fictional-value"',1))

    def test_compose_environment_list_literals_and_negatives(self):
        for line in ("  - API_TOKEN=artificial-literal-890", '  - "AWS_SECRET_ACCESS_KEY=artificial-literal-890"'):
            found=audit.indicators(line,1,yaml=True)
            self.assertEqual(len(found),1)
            self.assertNotIn("artificial-literal-890",json.dumps(found))
        for line in ("  - API_TOKEN=${FROM_ENV}", "  - API_TOKEN", "  - page_token=ordinary-fictional-value",
                     "  - API_TOKEN=fixture_demo"):
            self.assertFalse(audit.indicators(line,1,yaml=True))
        self.assertFalse(audit.indicators("  - API_TOKEN=artificial-literal-890",1,yaml=False))

    def test_requirement_filename_and_directory_variants(self):
        for name in ("dev-requirements.txt", "requirements/base.txt", "requirements/prod.txt"):
            self.file(name,"example-package==1.2.3\n")
            r=self.run_files(name)
            self.assertEqual(r["manifests_scanned"],1)
            self.assertEqual(len(r["dependency_inventory"]),1)
            self.assertFalse(r["warnings"])
        self.file("requirements/base.in","example-package==1.2.3")
        self.assertEqual(self.run_files("requirements/base.in")["status"],"incomplete")

    def test_file_list_diagnostic_line_and_encoding(self):
        import contextlib
        from io import StringIO
        for blob, expected in ((b"# comment\n\n../fictional-private.py",{"selection_line":3,"detail":"unsafe_path"}),
                               (b"\xff",{"detail":"non_utf8_file"})):
            (self.root/"selection.txt").write_bytes(blob)
            capture=StringIO()
            argv=["audit.py","--root",str(self.root),"--file-list","selection.txt"]
            with mock.patch("sys.argv",argv),contextlib.redirect_stdout(capture):
                self.assertEqual(audit.main(),2)
            warning=json.loads(capture.getvalue())["warnings"][0]
            self.assertEqual(warning,{"reason":"invalid_selection_file",**expected})
            self.assertNotIn("fictional-private.py",capture.getvalue())

    def test_report_output_failure_is_not_success(self):
        import contextlib
        from io import StringIO
        self.file("app.py","print('synthetic')")
        argv=["audit.py","--root",str(self.root),"--file","app.py"]
        with mock.patch("sys.argv",argv), mock.patch("builtins.print",side_effect=OSError("private-path-error")):
            self.assertEqual(audit.main(),3)

    def test_structured_empty_dependencies_not_silent(self):
        self.file("pyproject.toml", '[project]\ndependencies=["", "# not a requirement", "sample-lib==1"]\n[project.optional-dependencies]\nextra=[" "]\n[build-system]\nrequires=["# invalid"]\n')
        r=self.run_files("pyproject.toml")
        self.assertEqual(r["status"],"incomplete")
        self.assertEqual(r["warnings"],[{"file_index":1,"reason":"manifest_unresolved_entries","count":4}])
        self.assertEqual(len(r["dependency_inventory"]),1)
        self.file("pyproject.toml", "[project]\ndependencies=[]\n")
        self.assertEqual(self.run_files("pyproject.toml")["status"],"no_indicator_within_scope")

    def test_requirement_pin_supported_subset_precise(self):
        for spec in ("==1", "==1.2.3", "==1.2.3+local", "==1.2rc1", "==1.2.post1", "==1.2.dev1"):
            with self.subTest(spec=spec):
                self.assertTrue(audit.parse_req("sample-lib"+spec,1,"requirements")["exact_pin"])
        for spec in ("==1.*", ">=1,<2", "~=1.2", "!=1.2+local"):
            self.assertFalse(audit.parse_req("sample-lib"+spec,1,"requirements")["exact_pin"])
        for spec in ("==1..2", "===1", "~=1", ">1.2+local", ">=1.*", "==1!2.0"):
            with self.assertRaises(audit.ScopeError):
                audit.parse_req("sample-lib"+spec,1,"requirements")
        self.file("requirements.txt","sample-lib==1\nother-lib==1..2\n")
        r=self.run_files("requirements.txt")
        self.assertEqual(r["status"],"incomplete")
        self.assertTrue(r["dependency_inventory"][0]["exact_pin"])
        self.assertNotIn("1..2",json.dumps(r))

    def test_report_semantic_contradictions(self):
        self.file("app.py","x = 1")
        r=self.run_files("app.py")
        audit.validate_report_semantics(r)
        for patch in ({"status":"review_required"},{"status":"incomplete"},
                      {"scanned_files":0},{"python_files_reviewed":2},
                      {"warnings":[{"reason":"unsafe_path"}]},
                      {"dependency_inventory":[{"file_index":2}]}):
            with self.subTest(patch=patch),self.assertRaises(audit.ScopeError):
                audit.validate_report_semantics({**r,**patch})

    def test_additional_reviewed_credential_families(self):
        value="artificial-fixture-literal-890"
        for key in ("SLACK_TOKEN","JWT_SECRET","APP_SECRET","SECRET_KEY_BASE"):
            rows=audit.indicators(f'{key} = "{value}"',1)
            self.assertEqual(len(rows),1)
            self.assertNotIn(value,json.dumps(rows))
        for key in ("slack_token_count","jwt_secret_name","app_secret_label","secret_key_base_length"):
            self.assertFalse(audit.indicators(f'{key} = "{value}"',1))

    def test_pure_reference_suppression_not_literal_default(self):
        stats={"placeholder_literal_suppressed":0}
        for value in ("${{ secrets.X }}", "${{ env.FAKE_NAME }}", "${EXAMPLE_VAR_LONG}", "$EXAMPLE_VAR_LONG"):
            rows=audit.indicators(f'token: "{value}"',1,yaml=True,stats=stats)
            self.assertFalse(rows)
        self.assertEqual(stats["placeholder_literal_suppressed"],4)
        for value in ("${EXAMPLE_VAR_LONG:-fictional-default}", "${{ secrets.X }}-suffix","my-secret-name"):
            self.assertTrue(audit.indicators(f'secret: "{value}"',1,yaml=True))
        self.assertTrue(audit.indicators('AWS_ACCESS_KEY_ID = "artificial-id-only"',1))

    def test_unquoted_configuration_context_and_selection_policy(self):
        value="artificial-fixture-literal-890"
        self.file("example-config.txt",f"API_TOKEN={value}\nexport JWT_SECRET={value}\nENV APP_SECRET={value}\nARG SECRET_KEY_BASE={value}\n")
        r=self.run_files("example-config.txt")
        self.assertEqual(len(r["indicators"]),4)
        self.assertNotIn(value,json.dumps(r))
        self.file("application.py","JWT_SECRET=variable_name")
        self.assertFalse(self.run_files("application.py")["indicators"])
        self.file("example-config.txt","API_TOKEN=fixture_demo\nAPP_SECRET=${EXAMPLE_VAR}\npage_token=ordinary-fictional-value")
        self.assertFalse(self.run_files("example-config.txt")["indicators"])
        self.file("Dockerfile",f"ENV APP_SECRET={value}")
        self.assertEqual(self.run_files("Dockerfile")["status"],"incomplete")
        self.file("file.sh",f"export JWT_SECRET={value}")
        self.assertEqual(self.run_files("file.sh")["status"],"incomplete")

    def test_published_source_self_audit_reproducible(self):
        root=str(Path(__file__).resolve().parent)
        names=audit.load_selection(root,"SELF-AUDIT-FILES.txt")
        actual=audit.audit(root,names)
        fixture=Path(__file__).with_name("SELF-AUDIT-REPORT.json").read_text(encoding="utf-8")
        self.assertEqual(audit.render_report(actual,"json")+"\n",fixture)

if __name__ == "__main__":
    unittest.main()
