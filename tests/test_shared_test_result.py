import json
import hashlib
import os
import subprocess
import tempfile
import textwrap
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from shared_test_result import summarize_junit, phase_receipt

class SharedTestResultTests(unittest.TestCase):
    def test_current_checks_use_native_receipts_without_report_uploads(self):
        workflows = Path(__file__).resolve().parents[1] / ".github/workflows"
        for name in ("runner-selftest-current", "core-agent-current-verify"):
            text = (workflows / (name+".yml")).read_text(encoding="utf-8")
            self.assertNotIn("upload-artifact", text)
            self.assertIn("emit_phase_receipt(", text)
            self.assertNotIn("continue-on-error", text)
        self.assertIn('VF_TREE_SHA="$tree"', text)
        self.assertIn("python scripts/verify.py >/dev/null 2>&1", text)
        self.assertIn("Cleanup transient private source and controls\n        if: always()", text)

    def test_public_projection_rejects_conflicts_and_never_echoes_private_fields(self):
        controls = Path(__file__).resolve().parents[1]
        workflow = (controls / ".github/workflows/core-agent-current-verify.yml").read_text(encoding="utf-8")
        code = textwrap.dedent(workflow.split("python - <<'PY'\n",1)[1].split("\n          PY",1)[0])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report = root/"source/.evidence/verification.json"
            report.parent.mkdir(parents=True)
            (root/"controls").mkdir()
            for mode in ("ok","bad-digest","wrong-head","failed-process","failed-test","empty","missing"):
                with self.subTest(mode=mode):
                    detail = dict(schema="core-agent-evidence/v1", status="PASS", runner="PRIVATE_VALUE",
                                  git_sha=("d" if mode=="wrong-head" else "a")*40,
                                  checks=[dict(exit_code=0), dict(exit_code=int(mode=="failed-test"),
                                  stdout="PRIVATE_VALUE\nCORE_AGENT_TEST_COMPLETED=1;TESTS_RUN=1\n")])
                    if mode=="empty":
                        detail["checks"][-1]["stdout"]=""
                    digest = hashlib.sha256(json.dumps(detail,sort_keys=True).encode()).hexdigest()
                    report.write_text(json.dumps(dict(detail,sha256="bad" if mode=="bad-digest" else digest)))
                    if mode=="missing":
                        report.unlink()
                    process = subprocess.run([sys.executable,"-B","-c",code],cwd=root/"controls",
                        env={**os.environ,"PYTHONPATH":str(controls),"GITHUB_SHA":"b"*40,"GITHUB_RUN_ID":"123",
                             "VF_SOURCE_SHA":"a"*40,"GITHUB_STEP_SUMMARY":str(root/"summary"),
                             "MACHINE_OUTCOME":"failure" if mode=="failed-process" else "success"},
                        capture_output=True, text=True, timeout=20)
                    self.assertEqual(process.returncode==0, mode=="ok",process.stderr)
                    self.assertIn('"outcome":"'+("PASS" if mode=="ok" else "FAIL")+'"', process.stdout)
                    self.assertNotIn("PRIVATE_VALUE", process.stdout+process.stderr+(root/"summary").read_text())

    def test_phpunit_named_assertion_without_values(self):
        raw = b'<testsuite><testcase classname="Tests\\Feature\\AuthTest" name="test_login"><failure message="Expected response status 200 but received 403">token=SECRET</failure></testcase></testsuite>'
        result = summarize_junit(raw, known_names=frozenset({"test_login"}))
        self.assertEqual(result["failed"], 1)
        self.assertEqual(result["failures"], [{"test":"test_login","kind":"failure","assertion":"ASSERT_HTTP_STATUS"}])
        self.assertNotIn("SECRET", json.dumps(result))
        self.assertNotIn("403", json.dumps(result))

    def test_unknown_parameter_and_private_detail_never_echo(self):
        raw = b'<testsuites><testsuite><testcase name="customer_secret"><error message="Connection refused at https://private.example/key">PRIVATE</error></testcase></testsuite></testsuites>'
        r = summarize_junit(raw)
        self.assertTrue(r["failures"][0]["test"].startswith("case-"))
        self.assertEqual(r["failures"][0]["assertion"], "DB_CONNECTION")
        for s in ("customer_secret","private.example","PRIVATE"):
            self.assertNotIn(s, json.dumps(r))

    def test_reject_xml_entities_and_wrong_root(self):
        for raw in (b'<!DOCTYPE x [<!ENTITY s "private">]><testsuite/>', b'<x/>', b'<testsuite>', b'\xff'):
            self.assertEqual(summarize_junit(raw)["status"], "REPORT_INVALID")

    def test_pass_and_skipped_are_observations_only(self):
        r = summarize_junit(b'<testsuite><testcase name="a"/><testcase name="b"><skipped/></testcase></testsuite>')
        self.assertEqual((r["status"], r["cases"], r["skipped"], r["failed"]), ("REPORT_OBSERVED",2,1,0))
        self.assertEqual(summarize_junit(b'<testsuite/>')["status"], "REPORT_EMPTY")

    def test_vitest_playwright_style_cdata_and_reviewed_title(self):
        raw = b'<testsuites><testsuite><testcase name="suite &gt; shows the review list"><failure><![CDATA[expected source to contain PRIVATE_VALUE]]></failure></testcase></testsuite></testsuites>'
        r = summarize_junit(raw, known_names=frozenset({"shows the review list"}))
        self.assertEqual(r["failures"][0], {"test":"shows the review list","kind":"failure","assertion":"ASSERT_CONTAINS"})
        self.assertNotIn("PRIVATE_VALUE", json.dumps(r))

    def test_parameterized_private_label_is_not_emitted(self):
        raw = b'<testsuite><testcase name="test_login with data set private-value"><failure/></testcase></testsuite>'
        r = summarize_junit(raw, known_names=frozenset({"test_login"}))
        self.assertEqual(r["failures"][0]["test"], "test_login")
        self.assertNotIn("private-value", json.dumps(r))

    def test_bounded_failures(self):
        r = summarize_junit(b'<testsuite>' + b'<testcase name="x"><failure/></testcase>' * 50 + b'</testsuite>')
        self.assertEqual((r["failed"],len(r["failures"]),r["omitted_failures"]),(50,40,10))

    def test_phase_receipt_exact_identity_and_fail_closed(self):
        base=dict(lane="reviewed-upgrade",phase="remote",outcome="FAIL",reason="V520_HTTP_NATIVE_INSTALL_FAILED",
                  run="123",control="a"*40,identity={"source":"b"*40,"tree":"c"*40})
        r=phase_receipt(**base)
        self.assertEqual(r["identity"],base["identity"])
        self.assertEqual(r["outcome"],"FAIL")
        for patch in ({"reason":"private/path/token"},{"identity":{"token":"d"*40}},
                      {"identity":{"source":"not-a-commit"}},{"outcome":"PASS"},
                      {"control":"a"*8},{"phase":"remote\nprivate"}):
            with self.assertRaises(ValueError): phase_receipt(**{**base,**patch})

if __name__ == "__main__":
    unittest.main()
