import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from shared_test_execution import discover_stack, run_trusted_phase
from shared_test_execution import cached_wordpress_core, extract_wordpress_core, trusted_service
import hashlib
import io
import stat
import zipfile
from unittest.mock import patch

@unittest.skipUnless(sys.platform == "linux", "Linux flock")
class HeavyLockTests(unittest.TestCase):
    def setUp(self):
        import shared_test_lock as lock
        from contextlib import ExitStack
        self.lock = lock
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.queue = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.tickets = self.queue / "tickets"
        for folder in (self.tickets, self.queue / "locks"):
            folder.mkdir(mode=0o700)
        self.host = self.queue / "host.lock"
        self.host.touch(mode=0o600)
        stack.enter_context(patch.dict(os.environ, GITHUB_RUN_ID="901", GITHUB_EVENT_NAME="push"))
        stack.enter_context(patch.object(lock, "GLOBAL", self.host))
        stack.enter_context(patch.object(lock, "QUEUE", self.queue))
        stack.enter_context(patch.object(lock, "_resources"))
        self.capacity = stack.enter_context(patch.object(lock, "_capacity"))

    def attempt(self, path):
        with path.open() as f:
            self.lock.fcntl.flock(f, self.lock.fcntl.LOCK_EX | self.lock.fcntl.LOCK_NB)

    def test_real_contention_and_release_after_exception(self):
        for num in "123":
            component = "S01-C0" + num
            project = self.queue / "locks" / ("project-" + component + ".lock")
            with self.assertRaisesRegex(RuntimeError, "cleanup"):
                with self.lock.heavy_lock(component):
                    self.assertEqual(list(self.tickets.iterdir()), [])
                    for path in (self.host, project):
                        with self.assertRaises(BlockingIOError):
                            self.attempt(path)
                    raise RuntimeError("cleanup")
            self.attempt(self.host)
            self.attempt(project)
        self.assertEqual(self.capacity.call_count, 3)

    def test_wait_for_older_peer_then_refuse_bad_capacity(self):
        peer = self.tickets / "a.json"
        peer.touch(mode=0o600)
        peer.write_text('{"resources":["heavy"]}')
        def advance(_):
            self.attempt(self.host)
            self.assertEqual(json.loads((self.tickets / "app102-901.json").read_text()),
                             {"resources": ["heavy", "project-S01-C02"]})
            peer.unlink()
        self.capacity.side_effect = ValueError("RESOURCE_CAPACITY")
        with patch.object(self.lock.time, "sleep", side_effect=advance) as wait:
            with self.assertRaisesRegex(ValueError, "RESOURCE_CAPACITY"):
                with self.lock.heavy_lock("S01-C02"):
                    self.fail()
            wait.assert_called_once_with(1)
        self.assertEqual(list(self.tickets.iterdir()), [])
        self.attempt(self.host)

    def test_existing_host_holder_outlives_legacy_wait_and_same_ticket_resumes(self):
        import fcntl
        for component, elapsed in (("P01", 490), ("P02", 520), ("S01-C01", 910)):
            with self.subTest(component=component), self.host.open("rb") as holder:
                fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
                now = [0]
                tickets = []
                def advance(delay):
                    self.assertEqual(delay, 1)
                    ticket, = self.tickets.iterdir()
                    tickets.append((ticket.name, ticket.stat().st_ino))
                    self.attempt(self.queue / "locks" / ("project-" + component + ".lock"))
                    if now[0] >= elapsed:
                        fcntl.flock(holder, fcntl.LOCK_UN)
                    now[0] += elapsed
                entry = self.lock.native_heavy_lock if component.startswith("P") else self.lock.heavy_lock
                with patch.object(self.lock.time, "monotonic", side_effect=lambda: now[0]), \
                        patch.object(self.lock.time, "sleep", side_effect=advance), \
                        patch.object(self.lock.os, "geteuid", return_value=self.queue.stat().st_uid):
                    with entry(component):
                        self.assertEqual(len(tickets), 2)
                        self.assertEqual(len(set(tickets)), 1)
                        self.assertFalse(list(self.tickets.iterdir()))
                        with self.assertRaises(BlockingIOError):
                            self.attempt(self.host)
                self.attempt(self.host)

    def test_bounded_even_under_permanent_contention_and_orphan_is_preserved(self):
        import fcntl
        peer = self.tickets / "a.json"
        peer.touch(mode=0o600)
        peer.write_text('{"resources":["heavy"]}')
        for busy, reason in ((True, "JOB_BUDGET"), (False, "IDLE")):
            now = [0]
            with self.host.open("rb") as holder:
                if busy:
                    fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with patch.object(self.lock.time, "monotonic", side_effect=lambda: now[0]), \
                        patch.object(self.lock.time, "sleep", side_effect=lambda _: now.__setitem__(0, now[0]+901)):
                    with self.assertRaisesRegex(ValueError, "RESOURCE_WAIT_TIMEOUT:" + reason):
                        with self.lock.heavy_lock("S01-C01"):
                            self.fail()
            self.assertEqual(list(self.tickets.iterdir()), [peer])
        self.capacity.assert_not_called()

    def test_duplicate_never_runs_or_inherits_success_and_fresh_request_is_independent(self):
        event = self.queue / "event"
        def submit(body, second):
            event.write_text(json.dumps({"issue": {"number": 1}, "comment": {
                "body": body, "created_at": f"2026-01-01T00:00:{second:02d}Z"}}))
        with patch.dict(os.environ, GITHUB_EVENT_NAME="issue_comment", GITHUB_EVENT_PATH=str(event),
                        GITHUB_SHA="a"*40, GITHUB_REPOSITORY_ID="123"), \
                patch.object(self.lock.time, "time", return_value=1767225610):
            submit("exact private profile A", 0)
            with self.assertRaisesRegex(RuntimeError, "original"):
                with self.lock.heavy_lock("S01-C01"):
                    raise RuntimeError("original")
            os.environ["GITHUB_RUN_ID"] = "902"
            submit("independent profile B", 1)
            with self.lock.heavy_lock("S01-C01"):
                pass
            submit("exact private profile A", 5)
            os.environ["GITHUB_RUN_ID"] = "903"
            with self.assertRaisesRegex(ValueError, "VF_NATIVE_DUPLICATE ORIGINAL_RUN=901"):
                with self.lock.heavy_lock("S01-C01"):
                    self.fail()
            self.assertEqual(self.capacity.call_count, 2)
            with patch.dict(os.environ, GITHUB_SHA="b"*40):
                with self.lock.heavy_lock("S01-C01"):
                    pass
            os.environ["GITHUB_RUN_ID"] = "904"
            submit("exact private profile A", 11)
            with self.lock.heavy_lock("S01-C01"):
                pass
        self.assertEqual(self.capacity.call_count, 4)
        receipt, = (self.queue / "locks").glob("*.recent")
        self.assertNotIn("profile", receipt.read_text())
        self.assertEqual(stat.S_IMODE(receipt.stat().st_mode), 0o600)
        self.assertEqual(list(self.tickets.iterdir()), [])

    def test_queued_duplicate_rechecks_after_first_cleanup(self):
        request = ("f"*64, 1)
        receipt = self.queue / "locks/project-S01-C01.recent"
        with self.host.open("rb") as first:
            self.lock.fcntl.flock(first, self.lock.fcntl.LOCK_EX)
            def finish(_):
                self.lock._remember(receipt, request, "123")
                first.close()
            with patch.object(self.lock, "_request", return_value=request), \
                    patch.object(self.lock.time, "sleep", side_effect=finish):
                with self.assertRaisesRegex(ValueError, "ORIGINAL_RUN=123"):
                    with self.lock.heavy_lock("S01-C01"):
                        self.fail()
        self.capacity.assert_not_called()
        self.assertFalse(list(self.tickets.iterdir()))
        self.attempt(self.host)

    def test_refuse_corrupt_receipt_and_preserve_foreign_ticket(self):
        ticket = self.tickets / "app101-901.json"
        ticket.write_text("foreign")
        with self.assertRaisesRegex(ValueError, "QUEUE_TICKET_EXISTS"):
            with self.lock.heavy_lock("S01-C01"):
                self.fail()
        self.assertEqual(ticket.read_text(), "foreign")
        ticket.unlink()
        receipt = self.queue / "locks/project-S01-C01.recent"
        receipt.symlink_to(self.host)
        with patch.object(self.lock, "_request", return_value=("a"*64, 1)):
            with self.assertRaises(OSError):
                with self.lock.heavy_lock("S01-C01"):
                    self.fail()
        self.assertFalse(list(self.tickets.iterdir()))
        self.capacity.assert_not_called()

    def test_departed_peer_and_invalid_peer_have_distinct_outcomes(self):
        peer = self.tickets / "a.json"
        peer.touch(mode=0o600)
        peer.write_text('{"resources":false}')
        with self.assertRaisesRegex(ValueError, "QUEUE_FORMAT"):
            with self.lock.heavy_lock("S01-C01"):
                self.fail()
        original = os.open
        def acquired(path, *args, **kwargs):
            fd = original(path, *args, **kwargs)
            if path == peer:
                peer.unlink()
            return fd
        with patch.object(self.lock.os, "open", side_effect=acquired):
            with self.lock.heavy_lock("S01-C01"):
                self.assertFalse(list(self.tickets.iterdir()))

    def test_bad_lock_and_unknown_project(self):
        self.host.chmod(0o644)
        for component, reason in (("S01-C04", "LOCK_PROJECT"), ("S01-C01", "LOCK_IDENTITY")):
            with self.assertRaisesRegex(ValueError, reason):
                with self.lock.heavy_lock(component):
                    self.fail()
        self.assertEqual(list(self.tickets.iterdir()), [])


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

    def test_trusted_service_reuses_process_cleanup_on_exception(self):
        with self.assertRaisesRegex(RuntimeError, "consumer failed"):
            with trusted_service([sys.executable, "-c", "import time; time.sleep(60)"],
                                 self.env, self.root, self.root / "service.log") as proc:
                self.assertIsNone(proc.poll())
                raise RuntimeError("consumer failed")
        self.assertIsNotNone(proc.poll())
        with self.assertRaises(FileNotFoundError):
            with trusted_service(["/not-a-real-executable"], self.env, self.root,
                                 self.root / "missing.log"):
                self.fail("unexpected service")

    def wp_zip(self, extra=None):
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as z:
            z.writestr("wordpress/wp-load.php", "<?php // fixture")
            z.writestr("wordpress/wp-includes/version.php", "<?php // fixture")
            if extra is not None:
                z.writestr(extra, "untrusted")
        return out.getvalue()

    def wp_pins(self, raw):
        return patch.multiple("shared_test_execution",
                              _WP_CORE_SHA1=hashlib.sha1(raw).hexdigest(),
                              _WP_CORE_MD5=hashlib.md5(raw).hexdigest())

    def test_wordpress_cache_and_extraction_consumer_contract(self):
        # Use a synthetic archive and a private temporary tree. No real
        # download, WP install or existing consumer cache is touched.
        raw = self.wp_zip()
        home = self.root / "home"
        cache = home / ".wp-cli/cache/core/wordpress-7.1.5-en_US.zip"
        cache.parent.mkdir(parents=True)
        cache.write_bytes(raw)
        archive = self.root / "core.zip"
        # The CI temp root is under sticky /tmp, which the real cache
        # authority rejects. Mock only its directory metadata for this fixture.
        original_lstat = Path.lstat
        def fixture_lstat(path):
            st = original_lstat(path)
            if path == Path("/tmp"):
                return type("Dir", (), {"st_mode": stat.S_IFDIR | 0o755,
                                       "st_uid": 0})()
            return st
        with self.wp_pins(raw), patch.object(Path, "lstat", fixture_lstat):
            for consumer in ("APP101", "APP102"):
                copy = self.root / (consumer + ".zip")
                dest = self.root / consumer
                dest.mkdir()
                self.assertEqual(cached_wordpress_core(home, copy),
                                 (len(raw), hashlib.sha256(raw).hexdigest()))
                extract_wordpress_core(copy, dest)
                self.assertEqual((dest / "wp-load.php").read_bytes(), b"<?php // fixture")
                self.assertEqual(cache.read_bytes(), raw)
                with self.assertRaises(FileExistsError):
                    cached_wordpress_core(home, copy)
            cache.chmod(0o666)
            with self.assertRaisesRegex(ValueError, "WP_CORE_ARCHIVE_SCOPE"):
                cached_wordpress_core(home, archive)
            cache.chmod(0o600)
            alternate = cache.with_name("alternate.zip")
            cache.rename(alternate)
            cache.symlink_to(alternate)
            with self.assertRaises(OSError):
                cached_wordpress_core(home, archive)
            cache.unlink()
            alternate.rename(cache)
            cache.write_bytes(raw + b"changed")
            with self.assertRaisesRegex(ValueError, "WP_CORE_ARCHIVE_DIGEST"):
                cached_wordpress_core(home, archive)
            self.assertFalse(archive.exists())
            cache.unlink()
            with self.assertRaisesRegex(ValueError, "WP_CORE_CACHE_MISS"):
                cached_wordpress_core(home, archive)
        self.assertFalse(archive.exists())

    def test_wordpress_zip_scope_and_destination_fail_closed(self):
        for n, extra in enumerate(("wordpress/../escape", "wordpress/wp-load.php/",
                                   "outside/file", "wordpress/back\\\\slash")):
            raw = self.wp_zip(extra)
            archive = self.root / (str(n) + ".zip")
            archive.write_bytes(raw)
            dest = self.root / ("target" + str(n))
            dest.mkdir()
            with self.wp_pins(raw), self.assertRaisesRegex(ValueError, "WP_CORE_ZIP_SCOPE"):
                extract_wordpress_core(archive, dest)
            self.assertEqual(list(dest.iterdir()), [])
        archive = self.root / "clean.zip"
        raw = self.wp_zip()
        archive.write_bytes(raw)
        (dest / "existing").write_text("preserve")
        with self.wp_pins(raw), self.assertRaisesRegex(ValueError, "WP_CORE_DESTINATION"):
            extract_wordpress_core(archive, dest)
        self.assertEqual((dest / "existing").read_text(), "preserve")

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

    def test_all_skipped_junit_is_not_pass_but_executed_cases_are(self):
        fixtures = (
            ("<testcase name='a'><skipped/></testcase>", 1, 1, "REPORT_ALL_SKIPPED"),
            ("<testcase name='a'/><testcase name='b'><skipped/></testcase>", 2, 1, "EXIT_ZERO"),
            ("<testcase name='a'/>", 1, 0, "EXIT_ZERO"),
        )
        for index, (cases, total, skipped, expected) in enumerate(fixtures):
            with self.subTest(index=index):
                path = self.root / f"report-{index}.xml"
                xml = "<testsuite>" + cases + "</testsuite>"
                r = self.run_phase(
                    f"from pathlib import Path; Path({path.name!r}).write_text({xml!r})",
                    junit=path,
                )
                self.assertEqual(r.exit_code, 0)
                self.assertEqual(r.reason, expected)
                self.assertEqual(r.ok, expected == "EXIT_ZERO")
                self.assertEqual((r.report["status"], r.report["cases"],
                                  r.report["skipped"], r.report["failed"]),
                                 ("REPORT_OBSERVED", total, skipped, 0))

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
