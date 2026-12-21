import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from shared_test_execution import discover_stack, run_trusted_phase

class SharedExecutionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}

    def run_phase(self, source, **kwargs):
        return run_trusted_phase([sys.executable, "-c", source],
                                 cwd=self.root, env=self.env,
                                 phase="synthetic", timeout=kwargs.pop("timeout", 5), **kwargs)

    def test_real_process_and_explicit_environment(self):
        r = self.run_phase("import os; assert 'GITHUB_TOKEN' not in os.environ; print('raw-private')")
        self.assertTrue(r.ok)
        self.assertIn(b"raw-private", r.private_output)
        self.assertNotIn("raw-private", json.dumps(r.receipt()))

    def test_failure_classification_not_raw_output(self):
        r = self.run_phase("import sys; print('Permission denied: private-file'); sys.exit(7)")
        self.assertFalse(r.ok)
        self.assertEqual((r.exit_code, r.reason), (7, "PERMISSION_DENIED"))
        self.assertNotIn("private-file", json.dumps(r.receipt()))

    def test_actual_junit_failure(self):
        p = self.root / "report.xml"
        r = self.run_phase("from pathlib import Path; import sys; Path('report.xml').write_text('<testsuite><testcase name=\"test_login\"><failure message=\"expected response status 200\"/></testcase></testsuite>'); sys.exit(1)",
                           junit=p, known_names=frozenset({"test_login"}))
        self.assertEqual(r.reason, "REPORTED_TEST_FAILURE")
        self.assertEqual(r.report["failures"][0]["test"], "test_login")

    def test_zero_exit_with_failed_or_missing_report_is_not_pass(self):
        p = self.root / "report.xml"
        r = self.run_phase("pass", junit=p)
        self.assertFalse(r.ok)
        self.assertEqual(r.reason, "REPORT_INCONSISTENT_OR_MISSING")
        r = self.run_phase("from pathlib import Path; Path('report.xml').write_text('<testsuite><testcase name=\"test_a\"><failure/></testcase></testsuite>')", junit=p)
        self.assertFalse(r.ok)
        self.assertEqual(r.reason, "REPORT_INCONSISTENT_OR_MISSING")

    def test_timeout_is_not_test_pass(self):
        r = self.run_phase("import time; time.sleep(30)", timeout=1)
        self.assertFalse(r.ok)
        self.assertEqual(r.reason, "PROCESS_TIMEOUT")

    def test_recursive_bootstrap_is_nonretryable_and_stops_phase(self):
        from unittest.mock import patch
        with patch("shared_test_execution._pnpm_bootstrap_recursion", return_value=True):
            r = self.run_phase("import time; time.sleep(30)", timeout=5)
        self.assertFalse(r.ok)
        self.assertEqual(r.reason, "PNPM_BOOTSTRAP_RECURSION")

    def test_bounded_child_group_is_stopped_on_timeout(self):
        code = ("import subprocess,sys,time,pathlib; "
                "p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(20)']); "
                "pathlib.Path('child.pid').write_text(str(p.pid)); "
                "time.sleep(20)")
        r = self.run_phase(code, timeout=2)
        self.assertFalse(r.ok)
        self.assertEqual(r.reason, "PROCESS_TIMEOUT")
        pid = int((self.root / "child.pid").read_text())
        statfile = Path(f"/proc/{pid}/stat")
        if statfile.exists():
            self.assertIn(statfile.read_text().rsplit(")", 1)[1].split()[0], {"Z", "X"})

    def test_stale_or_symlink_report_denied(self):
        p = self.root / "report.xml"
        p.write_text("<testsuite/>")
        with self.assertRaisesRegex(ValueError, "REPORT_ALREADY_EXISTS"):
            self.run_phase("pass", junit=p)
        p.unlink()
        p.symlink_to(self.root / "absent")
        with self.assertRaisesRegex(ValueError, "REPORT_ALREADY_EXISTS"):
            self.run_phase("pass", junit=p)

    def test_missing_executable(self):
        r = run_trusted_phase([str(self.root / "absent")], cwd=self.root,
                              env=self.env, phase="synthetic", timeout=2)
        self.assertEqual(r.reason, "EXECUTABLE_MISSING")
        self.assertFalse(r.ok)

    def test_stack_detection_is_only_advisory(self):
        (self.root / "composer.json").write_text('{"require":{"laravel/framework":"*"},"require-dev":{"phpunit/phpunit":"*"}}')
        (self.root / "package.json").write_text('{"devDependencies":{"vue":"*","vitest":"*","@playwright/test":"*","vite":"*"}}')
        (self.root / "Dockerfile").touch()
        (self.root / "tests").mkdir()
        (self.root / "tests/test_a.py").touch()
        (self.root / "bin").mkdir()
        (self.root / "bin/check.sh").touch()
        self.assertEqual(set(discover_stack(self.root)), {"php","composer","laravel","phpunit","node","vue","vitest","vite","playwright","docker","python","shell"})
        self.assertNotIn("mysql", discover_stack(self.root))

class PythonBrowserProfileTests(unittest.TestCase):
    def test_exact_hashes_and_isolated_commands(self):
        from unittest import mock
        import shared_test_execution as e
        with tempfile.TemporaryDirectory() as d:
            work=Path(d)/"work"; work.mkdir(mode=0o700)
            cache=Path(d)/"browser"; cache.mkdir(mode=0o700)
            wheel=Path(d)/"pip"; wheel.mkdir(mode=0o700)
            with mock.patch.object(e.sys,"version_info",(3,12)), mock.patch.object(e.platform,"machine",return_value="x86_64"), mock.patch.object(e,"_browser_cache_directory",side_effect=lambda p,**kw:str(p)), mock.patch.object(e,"run_trusted_phase",return_value=e.PhaseResult("synthetic",0,"EXIT_ZERO",b"private")) as run:
                result=e.prepare_python_browser(work,{"PLAYWRIGHT_BROWSERS_PATH":str(cache),"TOKEN":"secret","PYTHONPATH":"bad"},pip_cache=wheel)
                self.assertEqual(result,str(work/"venv/bin/python"))
                self.assertEqual(run.call_count,4)
                argv=run.call_args_list[1].args[0]
                for flag in ("--require-hashes","--only-binary=:all:","--no-deps","--isolated","--cache-dir","--retries"):
                    self.assertIn(flag,argv)
                self.assertIn("playwright==1.65.2 --hash=sha256:",(work/"browser-requirements.txt").read_text())
                self.assertIn("greenlet==3.5.6 --hash=sha256:",(work/"browser-requirements.txt").read_text())
                for call in run.call_args_list:
                    self.assertNotIn("TOKEN",call.kwargs["env"])
                    self.assertNotIn("PYTHONPATH",call.kwargs["env"])
                    self.assertEqual(call.kwargs["env"]["PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD"],"1")
                launch=run.call_args_list[-1].args[0][-1]
                self.assertIn("p.chromium.launch()",launch)
                self.assertEqual(launch,e.BROWSER_LAUNCH_CODE)
                # Compile exactly the argument passed to the isolated interpreter.
                compile(launch,"<browser-launch>","exec")
                self.assertNotIn(r"\n",launch)

    def test_launch_failure_diagnostic_is_fixed_and_redacted(self):
        from shared_test_execution import browser_launch_diagnostic
        for raw, code in (
            (b"SyntaxError: private=SECRET", "PYTHON_SYNTAX"),
            (b"Executable doesn't exist at /private/SECRET", "CACHE_REVISION_OR_EXECUTABLE_MISSING"),
            (b"error while loading shared libraries: SECRET", "HOST_LIBRARIES"),
            (b"Permission denied: SECRET", "EXECUTION_PERMISSION"),
            (b"private=SECRET", "UNCLASSIFIED"),
        ):
            self.assertEqual(browser_launch_diagnostic(raw),code)

    def test_missing_browser_cache_fails_before_install(self):
        from unittest import mock
        import shared_test_execution as e
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.object(e.sys,"version_info",(3,12)), mock.patch.object(e.platform,"machine",return_value="x86_64"), mock.patch.object(e,"run_trusted_phase") as run:
                with self.assertRaisesRegex(ValueError,"BROWSER_CACHE_UNAVAILABLE"):
                    e.prepare_python_browser(Path(d),{})
                run.assert_not_called()

    def test_failed_install_cannot_claim_launch(self):
        from unittest import mock
        import shared_test_execution as e
        with tempfile.TemporaryDirectory() as d:
            work=Path(d)/"work"; work.mkdir(mode=0o700)
            with mock.patch.object(e.sys,"version_info",(3,12)), mock.patch.object(e.platform,"machine",return_value="x86_64"), mock.patch.object(e,"_browser_cache_directory",return_value="/fixture/cache"), mock.patch.object(e,"run_trusted_phase",side_effect=[e.PhaseResult("venv",0,"EXIT_ZERO",b""),e.PhaseResult("install",1,"PERMISSION_DENIED",b"secret")]) as run:
                with self.assertRaisesRegex(ValueError,"BROWSER_RUNTIME_BROWSER_DEPENDENCIES"):
                    e.prepare_python_browser(work,{"PLAYWRIGHT_BROWSERS_PATH":"/fixture/cache"})
                self.assertEqual(run.call_count,2)

if __name__ == "__main__":
    unittest.main()
