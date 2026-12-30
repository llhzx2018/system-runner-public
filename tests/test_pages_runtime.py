import unittest
from pathlib import Path
import yaml
from scripts.check_pages_preflight import StrictLoader
from scripts.pages_runtime import require_branch, unique_run, verify_canonical, require_d01_exact, D01_EXACT, valid_probe_run
from scripts.pages_contract import parse_probe, parse_direct_static_request, parse_deploy_request
from scripts.check_pages_preflight import inspect_workflow


class PagesRuntimeTest(unittest.TestCase):
    def test_hourly_output_names_and_existing_denials(self):
        import os
        import tempfile
        from unittest.mock import patch
        from scripts.pages_runtime import put_output
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "output"
            with patch.dict(os.environ, {"GITHUB_OUTPUT": str(output)}):
                put_output("target", "W01_APP")
                put_output("project_sha256", "a" * 64)
                put_output("sha256", "b" * 64)
                expected = "target=W01_APP\nproject_sha256=" + "a" * 64 + "\nsha256=" + "b" * 64 + "\n"
                self.assertEqual(output.read_text(), expected)
                for key, value in (("other1", "x"), ("sha256_extra", "x"),
                                   ("SHA256", "x"), ("bad-key", "x"),
                                   ("bad=key", "x"), ("bad\nkey", "x"),
                                   ("", "x"), ("sha256", "x\ninjected=y"),
                                   ("project_sha256", "x\ninjected=y"),
                                   ("target", "x\ninjected=y")):
                    with self.subTest(key=key, value=value):
                        with self.assertRaisesRegex(ValueError, "OUTPUT_SHAPE"):
                            put_output(key, value)
                        self.assertEqual(output.read_text(), expected)

    def test_d01_module_import_is_not_cli_and_inventory_is_checked(self):
        import tempfile
        from scripts.pages_runtime import verify_d01_public_files
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            verifier = root / "verifyPagesAccess.mjs"
            site = root / "site"
            site.mkdir()
            verifier.write_text("""
if (process.argv[1]?.endsWith('verifyPagesAccess.mjs')) process.exitCode = 2;
export function publicFiles(site) {
  if (process.env.CLOUDFLARE_API_TOKEN || process.env.GH_TOKEN) throw Error('bad environment');
  if (!site.endsWith('/site')) throw Error('bad argument');
  return ['index.html'];
}
""")
            verify_d01_public_files(verifier, site, {"index.html": b"ok"})
            with self.assertRaisesRegex(ValueError, "D01_OWNING_PUBLIC_FILES_INVENTORY"):
                verify_d01_public_files(verifier, site, {"robots.txt": b"wrong"})
            verifier.write_text("export function publicFiles() { throw Error('unexpected public file'); }")
            with self.assertRaisesRegex(ValueError, "D01_OWNING_PUBLIC_FILES_FAILED"):
                verify_d01_public_files(verifier, site, {"index.html": b"ok"})


    def test_required_branch_protection(self):
        sha = "a"*40
        branch = {"protected": True, "commit": {"sha": sha}, "protection": {"enabled": True,
                  "required_status_checks": {"enforcement_level": "everyone",
                    "contexts": ["S03 Pages Security Required"],
                    "checks": [{"context": "S03 Pages Security Required", "app_id": 15368}]}}}
        require_branch(branch, sha)
        with self.assertRaises(ValueError):
            require_branch(branch, "b"*40)
        branch["protection"]["required_status_checks"]["checks"][0]["app_id"] = 1
        with self.assertRaises(ValueError):
            require_branch(branch, sha)

    def test_single_comment_run(self):
        run = {"display_title": "VF-S03-PAGES-V1 comment-123", "id": 456,
               "event": "issue_comment", "run_attempt": 1}
        unique_run({"total_count": 1, "workflow_runs": [run]}, 456, 123)
        for rows in ([], [run, {**run, "id": 457}], [{**run, "run_attempt": 2}]):
            with self.assertRaises(ValueError):
                unique_run({"total_count": len(rows), "workflow_runs": rows}, 456, 123)

    def test_canonical_source(self):
        sha = "a"*40
        p = {"canonical_deployment": {"id": "fixture-123", "environment": "production",
             "latest_stage": {"status": "success"}, "is_skipped": False,
             "deployment_trigger": {"type": "ad_hoc", "metadata": {"commit_hash": sha, "branch": "main"}}}}
        self.assertEqual(verify_canonical(p, sha), "fixture-123")
        with self.assertRaises(ValueError):
            verify_canonical(p, "b"*40)
        p["canonical_deployment"]["environment"] = "preview"
        with self.assertRaises(ValueError):
            verify_canonical(p, sha)


    def test_retired_legacy_workflows_cannot_attach_production_environment(self):
        root = Path(__file__).resolve().parents[1]/".github/workflows"
        for name in ("pages-owner-deploy.yml","pages-readonly-probe.yml"):
            p=root/name
            data=yaml.load(p.read_text(),Loader=StrictLoader)
            self.assertEqual(set(data["on"] if isinstance(data["on"],dict) else [data["on"]]),{"workflow_dispatch"})
            self.assertEqual(set(data["jobs"]),{"retired"})
            self.assertNotIn("environment",data["jobs"]["retired"])
            self.assertNotIn("secrets.",p.read_text())
            self.assertNotIn("wrangler",p.read_text().lower())
            self.assertIn("exit 1",p.read_text())
            self.assertEqual(inspect_workflow(p)["failures"],[])

    def test_d01_alternative_cannot_escape_exact_adopted_case(self):
        require_d01_exact(dict(D01_EXACT))
        for key, value in D01_EXACT.items():
            with self.subTest(key=key), self.assertRaises(ValueError):
                require_d01_exact({**D01_EXACT, key: str(value) + "changed"})
        with self.assertRaises(ValueError):
            require_d01_exact({})


    def test_readonly_exact_target_and_successful_main_run(self):
        sha = "e" * 40
        with self.assertRaisesRegex(ValueError,"DEV01_PUBLIC_PAGES_RETIRED"):
            parse_probe("VF-S03-PAGES-READONLY-V1 TARGET=D01 CONTROL=" + sha)
        q = parse_probe("VF-S03-PAGES-READONLY-V1 TARGET=W01 CONTROL=" + sha)
        self.assertEqual(q["target"], "W01")
        with self.assertRaises(ValueError):
            parse_probe("VF-S03-PAGES-READONLY-V1 TARGET=W01_DEV CONTROL=" + sha)
        with self.assertRaises(ValueError):
            parse_probe("VF-S03-PAGES-READONLY-V1 TARGET=W01 CONTROL=" + sha + " ACTION=deploy")
        run = {"head_sha": sha, "event": "issue_comment", "status": "completed", "conclusion": "success",
               "run_attempt": 1, "actor": {"id": 211045687}, "triggering_actor": {"id": 211045687},
               "display_title": "VF-S03-PAGES-READONLY-V1 W01 comment-1"}
        self.assertTrue(valid_probe_run(run, q))
        for patch in ({"head_sha": "f"*40}, {"conclusion": "failure"}, {"run_attempt": 2},
                      {"display_title": "VF-S03-PAGES-READONLY-V1 D01 comment-1"}):
            self.assertFalse(valid_probe_run({**run, **patch}, q))

    def test_direct_static_request_has_no_release_prerequisite(self):
        body=("VF-S03-PAGES-V1 TARGET=W01_DEV ACTION=deploy VERSION=0.1.5 "
              "SOURCE="+"a"*40+" TREE="+"b"*40+" BYTES=1347492 SHA256="+"c"*64+
              " HOLD="+"d"*40+" GOV="+"e"*40+" OWNING="+"f"*40+
              " CONTROL="+"1"*40+" PROJECT_SHA256="+"2"*64)
        q=parse_direct_static_request(body)
        self.assertEqual(q["delivery_mode"],"retained-static")
        self.assertEqual(q["pages_project"],"vf-dev")
        self.assertEqual(q["asset_name"],"vf-dev-site-dev-v0.1.5.zip")
        self.assertNotIn("release",q)
        self.assertNotIn("asset",q)
        self.assertNotIn("pr",q)
        with self.assertRaises(ValueError):
            parse_deploy_request(body)
        with self.assertRaises(ValueError):
            parse_direct_static_request(body.replace("TARGET=W01_DEV", "TARGET=W01_UNKNOWN"))
        for changed in (body.replace(" TARGET=W01_DEV "," TARGET=W01 "),
                        body+" RELEASE=1", body.replace(" BYTES=1347492 "," BYTES=0 ")):
            with self.assertRaises(ValueError):
                parse_direct_static_request(changed)

    def test_dedicated_workflow_tampering_is_denied(self):
        import tempfile
        original = Path(__file__).resolve().parents[1] / ".github/workflows/pages-readonly-probe.yml"
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / original.name
            path.write_bytes(original.read_bytes() + b"\n# unreviewed modification\n")
            self.assertIn("DEDICATED_WORKFLOW_BLOB_DRIFT", inspect_workflow(path)["failures"])


class Web01RenameIdentityTest(unittest.TestCase):
    def test_canonical_repository_old_and_new_exact_id(self):
        from unittest.mock import patch, call
        from scripts.pages_runtime import canonical_repository
        for name in ("llhzx2018/site-products", "llhzx2018/site-web"):
            row = dict(id=1482052934, full_name=name, private=True, default_branch="main")
            with patch("scripts.pages_runtime.gh", side_effect=[row,row]) as gh:
                self.assertEqual(canonical_repository("llhzx2018/site-products"),name)
                self.assertEqual(gh.call_args_list,[call("repositories/1482052934"),call("repos/"+name)])
            with patch("scripts.pages_runtime.gh", side_effect=[row,{**row,"full_name":"llhzx2018/other"}]):
                with self.assertRaises(ValueError): canonical_repository("llhzx2018/site-products")

    def test_identity_denial_no_fallback(self):
        from unittest.mock import patch
        from scripts.pages_runtime import canonical_repository
        row = dict(id=1482052934, full_name="llhzx2018/site-web", private=True, default_branch="main")
        for bad in ({"id":1},{"full_name":"other/site-web"},{"full_name":"llhzx2018/other"},
                    {"private":False},{"default_branch":"dev"}):
            with patch("scripts.pages_runtime.gh", return_value={**row,**bad}) as gh:
                with self.assertRaises(ValueError): canonical_repository("llhzx2018/site-products")
                self.assertEqual(gh.call_count,1)
        with patch("scripts.pages_runtime.gh", side_effect=ValueError("GITHUB_READ_FAILED")) as gh:
            with self.assertRaises(ValueError): canonical_repository("llhzx2018/site-products")
            self.assertEqual(gh.call_count,1)
        with patch("scripts.pages_runtime.gh") as gh:
            with self.assertRaises(ValueError): canonical_repository("other/site-web")
            gh.assert_not_called()

class Web01ExecutionTest(unittest.TestCase):
    def test_legacy_writer_stops_on_any_app_cutover_authority(self):
        from scripts.pages_runtime import require_legacy_w01_writer
        require_legacy_w01_writer(["S03_WEB01_WRITER_ACTIVE=dev", "", ""])
        for index in range(3):
            docs = ["", "", ""]
            docs[index] = "S03_WEB01_WRITER_ACTIVE=app"
            with self.assertRaisesRegex(ValueError, "WEB01_APP_WRITER_CUTOVER"):
                require_legacy_w01_writer(docs)

    def test_retained_static_mutable_route_denied_before_provider_read(self):
        from unittest.mock import patch
        from scripts import pages_runtime as r
        q={"target":"W01_DEV","delivery_mode":"retained-static"}
        with patch.object(r,"check_handoff",return_value=(q,Path("/nonexistent"))), \
             patch.object(r,"_read_project") as provider:
            with self.assertRaisesRegex(ValueError,"DIRECT_STATIC_FIXED_ADMISSION_REQUIRED"):
                r.deploy()
            provider.assert_not_called()

    def test_wrong_provider_or_rollback_baseline_denied_before_upload(self):
        from unittest.mock import patch
        from scripts import pages_runtime as r
        q={"target":"W01_DEV","pages_project":"vf-dev","source":"a"*40,
           "action":"rollback","from_source":"b"*40,"from_deployment":"fixture-123",
           "to_deployment":"fixture-456","project_sha256":"c"*64,
           "fixed_kind":"deploy","fixed_comment":123}
        project={"id":"fixture-project","canonical_deployment":{}}
        with patch.object(r,"check_handoff",return_value=(q,Path("/nonexistent"))), \
             patch.object(r,"_read_project",return_value=project), \
             patch.object(r,"deployment_inventory"),patch.object(r,"command") as call:
            with self.assertRaisesRegex(ValueError,"WEB01_PROVIDER_PROJECT_DRIFT"): r.deploy()
            call.assert_not_called()
            q["project_sha256"]=r.project_identity(project)
            with self.assertRaises(ValueError): r.deploy()
            call.assert_not_called()


class RetainedBlobReadTest(unittest.TestCase):
    def test_small_file_and_large_blob_are_exact_and_single_route(self):
        import base64
        import hashlib
        from unittest.mock import patch, call
        from scripts import pages_runtime as r
        repo = "repos/llhzx2018/site-web"
        path = "fixture.zip"
        ref = "a" * 40
        api = repo + "/contents/" + path + "?ref=" + ref
        for raw in (b"", b"small", b"PK" + b"x" * 1347490):
            sha = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
            payload = dict(sha=sha, size=len(raw), encoding="base64",
                           content=base64.encodebytes(raw).decode("ascii"))
            large = len(raw) > 1048576
            meta = {**payload, "type": "file"}
            if large:
                meta.update(encoding="none", content="")
            with self.subTest(size=len(raw)), patch.object(r, "repo_path", return_value=repo), \
                 patch.object(r, "gh", side_effect=[meta, payload] if large else [meta]) as gh:
                self.assertEqual(r.raw_file("llhzx2018/site-web", path, ref), raw)
                expected = [call(api)]
                if large:
                    expected.append(call(repo + "/git/blobs/" + sha, label="GITHUB_BLOB_READ"))
                self.assertEqual(gh.call_args_list, expected)

    def test_blob_failure_never_retries_or_changes_route(self):
        from unittest.mock import patch
        from scripts import pages_runtime as r
        meta = dict(type="file", sha="b"*40, size=1347492, encoding="none", content="")
        with patch.object(r, "repo_path", return_value="repos/llhzx2018/site-web"), \
             patch.object(r, "gh", side_effect=[meta, ValueError("GITHUB_BLOB_READ_FAILED")]) as gh:
            with self.assertRaisesRegex(ValueError, "GITHUB_BLOB_READ_FAILED"):
                r.raw_file("llhzx2018/site-web", "fixture.zip", "a"*40)
            self.assertEqual(gh.call_count, 2)
        with patch.object(r, "repo_path", return_value="repos/llhzx2018/site-web"), \
             patch.object(r, "gh", side_effect=ValueError("GITHUB_READ_FAILED")) as gh:
            with self.assertRaisesRegex(ValueError, "GITHUB_READ_FAILED"):
                r.raw_file("llhzx2018/site-web", "fixture.zip", "a"*40)
            self.assertEqual(gh.call_count, 1)

    def test_invalid_blob_size_encoding_and_identity_are_denied(self):
        import base64
        import hashlib
        from unittest.mock import patch
        from scripts import pages_runtime as r
        raw = b"x" * 1347492
        sha = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        meta = dict(type="file", sha=sha, size=len(raw), encoding="none", content="")
        good = dict(sha=sha, size=len(raw), encoding="base64",
                    content=base64.b64encode(raw).decode())
        for change, error in (
            ({"sha": "b"*40}, "REPOSITORY_FILE_BLOB_METADATA"),
            ({"size": len(raw)+1}, "REPOSITORY_FILE_BLOB_METADATA"),
            ({"encoding": "none"}, "REPOSITORY_FILE_ENCODING"),
            ({"content": "@@@"}, "REPOSITORY_FILE_ENCODING"),
            ({"content": "eA=="}, "REPOSITORY_FILE_SIZE"),
            ({"content": base64.b64encode(b"y"*len(raw)).decode()}, "REPOSITORY_FILE_BLOB"),
        ):
            with self.subTest(error=error), patch.object(r, "repo_path", return_value="repos/llhzx2018/site-web"), \
                 patch.object(r, "gh", side_effect=[meta, {**good, **change}]) as gh:
                with self.assertRaisesRegex(ValueError, error):
                    r.raw_file("llhzx2018/site-web", "fixture.zip", "a"*40)
                self.assertEqual(gh.call_count, 2)

    def test_command_diagnostics_are_bounded_and_fail_closed(self):
        import contextlib
        import io
        import subprocess
        from unittest.mock import patch
        from scripts import pages_runtime as r
        for stderr, status, kind in (
            (b"gh: forbidden (HTTP 403) private-response", "403", "HTTP_RESPONSE"),
            (b"HTTP/2 404 private-response", "404", "HTTP_RESPONSE"),
            (b"dial tcp: i/o timeout private-response", "UNKNOWN", "TRANSPORT"),
            (b"unknown flag: private-response", "UNKNOWN", "CLI_ARGUMENT"),
            (b"private-response", "UNKNOWN", "UNCLASSIFIED"),
        ):
            with self.subTest(kind=kind), patch.object(r.subprocess, "run",
                  return_value=subprocess.CompletedProcess([], 1, b"private-body", stderr)) as run:
                out = io.StringIO()
                with contextlib.redirect_stdout(out), self.assertRaisesRegex(ValueError, "GITHUB_BLOB_READ_FAILED"):
                    r.command("GITHUB_BLOB_READ", ["gh", "api", "fixture"])
                self.assertEqual(out.getvalue(), "GITHUB_BLOB_READ_DENIED;HTTP="+status+
                                 ";KIND="+kind+";EXIT=1\n")
                self.assertEqual(run.call_count, 1)


class Web01BrowserReceiptTest(unittest.TestCase):
    def test_exact_receipt_and_reviewed_dev_progress(self):
        from scripts.pages_runtime import require_web01_browser_receipt
        for host in ("vf-dev.pages.dev", "dev.lanlihong.com"):
            receipt = ("WEB01_ONLINE_BROWSER=PASS;SITE=dev;HOST="+host+
                       ";VIEWPORTS=390,768,1440").encode()
            progress = [
                ("WEB01_DEV014_FIVE_DUTIES_REAL_BROWSER=PASS;WIDTH="+str(width)+
                 ";AREAS=2;VIEWS=10;THEMES=2;REAL_MODULES=12;EXPERIENCES=11").encode()
                for width in (390,768,1440)]
            current = [line.replace(b"REAL_MODULES=12", b"REAL_MODULES=13") for line in progress]
            for lines in ([receipt], progress+[receipt], current+[receipt]):
                require_web01_browser_receipt(b"\n".join(lines)+b"\n", "dev", host)
            for lines in (progress, progress[:2]+[receipt], progress[::-1]+[receipt],
                          current[:2]+progress[2:]+[receipt],
                          [line.replace(b"REAL_MODULES=13", b"REAL_MODULES=14") for line in current]+[receipt],
                          progress+[receipt,receipt], [b"unknown",receipt],
                          progress+[receipt.replace(host.encode(),b"wrong.example")],
                          [receipt.replace(b"390,768,1440",b"390,1440")]):
                with self.subTest(host=host, lines=lines), self.assertRaisesRegex(
                        ValueError, "WEB01_ONLINE_BROWSER_PROOF"):
                    require_web01_browser_receipt(b"\n".join(lines), "dev", host)
            app = b"WEB01_ONLINE_BROWSER=PASS;SITE=app;HOST=vf-app.pages.dev;VIEWPORTS=390,768,1440"
            require_web01_browser_receipt(app, "app", "vf-app.pages.dev")
            with self.assertRaisesRegex(ValueError, "WEB01_ONLINE_BROWSER_PROOF"):
                require_web01_browser_receipt(b"\n".join(progress+[app]), "app", "vf-app.pages.dev")

class Web01AnalyticsCompatibilityTest(unittest.TestCase):
    def test_separate_analytics_receipt_and_legacy_output(self):
        from scripts.pages_runtime import require_web01_browser_receipt
        from unittest.mock import patch
        host = "dev.lanlihong.com"
        final = ("WEB01_ONLINE_BROWSER=PASS;SITE=dev;HOST="+host+
                 ";VIEWPORTS=390,768,1440").encode()
        details = (b"WEB01_READBACK_SECURITY=PASS;PRODUCT_FUNCTION=PASS;ANALYTICS_RUNTIME=BLOCKED_BY_CSP;CONTENT=VERIFIED_ADDITION;EXPECTED_BYTES=511;ACTUAL_BYTES=878;EXPECTED_SHA256="
                   + b"a"*64 + b";ACTUAL_SHA256=" + b"b"*64)
        with patch("builtins.print") as out:
            require_web01_browser_receipt(details+b"\n"+final, "dev", host)
            out.assert_called_once()
        for bad in (details.replace(b"878",b"511"), details.replace(b"b"*64,b"a"*64),
                    details.replace(b"BLOCKED_BY_CSP",b"RUNNING"),
                    details.replace(b"PRODUCT_FUNCTION=PASS",b"PRODUCT_FUNCTION=FAIL")):
            with self.assertRaisesRegex(ValueError,"WEB01_ANALYTICS_RECEIPT"):
                require_web01_browser_receipt(bad+b"\n"+final, "dev", host)
        native="vf-dev.pages.dev"
        with self.assertRaisesRegex(ValueError,"WEB01_ANALYTICS_RECEIPT"):
            require_web01_browser_receipt(details+b"\n"+final.replace(host.encode(),native.encode()),"dev",native)

    def test_public_exact_beacon_regressions(self):
        import subprocess
        root = Path(__file__).resolve().parents[1]
        result = subprocess.run(['node', '--test', 'tests/test_pages_analytics.mjs'], cwd=root,
                                capture_output=True, text=True, timeout=45)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


class PublicFileMismatchDiagnosticsTest(unittest.TestCase):
    def test_exact_gate_and_complete_public_response_digest(self):
        from io import BytesIO
        from hashlib import sha256
        from unittest.mock import patch
        from scripts.pages_runtime import require_public_response
        url = "https://vf-dev.pages.dev/release.json"
        class Response(BytesIO):
            status = 200
            headers = {"CF-Cache-Status": "HIT", "Age": "7"}
            def geturl(self):
                return url
        expected, actual = b"expected", b"actual much longer"
        with patch("builtins.print") as output:
            require_public_response(Response(expected), url, "release.json", expected)
            output.assert_not_called()
        with patch("builtins.print") as output, self.assertRaisesRegex(ValueError, "^PUBLIC_FILE_BYTES$"):
            require_public_response(Response(actual), url, "release.json", expected)
        line = output.call_args.args[0]
        for part in ("FILE=release.json", "HTTP=200", "EXPECTED_BYTES=8",
                     "ACTUAL_BYTES="+str(len(actual)), "EXPECTED_SHA256="+sha256(expected).hexdigest(),
                     "ACTUAL_SHA256="+sha256(actual).hexdigest(), "CF_CACHE=HIT", "AGE=7"):
            self.assertIn(part, line)
        self.assertNotIn(actual.decode(), line)
        response = Response(expected)
        response.status = 206
        with patch("builtins.print"), self.assertRaisesRegex(ValueError, "^PUBLIC_FILE_BYTES$"):
            require_public_response(response, url, "release.json", expected)
