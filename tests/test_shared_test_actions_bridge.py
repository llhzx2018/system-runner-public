import hashlib
import sys
import unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
from shared_test_actions_bridge import GithubActionsBridge, GithubApiHTTPS, InvalidTask, REVIEWED_WORKFLOW_BLOB

class Fake:
    def __init__(self):
        self.actor="llhzx2018";self.blob="b"*40;self.posts=[];self.runs=[]
    def __call__(self,method,path,payload=None):
        if path=="/user":return {"login":self.actor}
        if path=="/repos/llhzx2018/core-free-runner-public":return {"id":1334918847,"full_name":"llhzx2018/core-free-runner-public","default_branch":"main","private":False}
        if "/contents/" in path:return {"sha":self.blob}
        if method=="POST":self.posts.append((path,payload));return {}
        if path.endswith("/runs?event=workflow_dispatch&per_page=100"):return {"workflow_runs":self.runs}
        if path.endswith("/jobs?per_page=100"):
            return {"jobs":[{"id":456,"name":"public-safe","status":"completed",
                    "conclusion":"success","runner_id":789,"steps":[
                        {"name":"Fail closed on unauthorized actor or input","conclusion":"success"},
                        {"name":"Exact private source transient checkout","conclusion":"success"},
                        {"name":"Verify exact SHA and run public-safe check","conclusion":"success"},
                        {"name":"Remove temporary private checkout","conclusion":"success"}]}]}
        if "/actions/runs/" in path:
            return {"id":123,"event":"workflow_dispatch","status":"completed",
                    "conclusion":"success","head_branch":"main",
                    "display_title":"VF Shared task-actions-0001 "+"a"*40+" git-integrity",
                    "actor":{"login":"llhzx2018"},
                    "triggering_actor":{"login":"llhzx2018"}}
        raise AssertionError("UNEXPECTED_MOCK_API_ROUTE")

def lease(privacy="PUBLIC_SAFE",profile="light"):
    j={"schema":"vf-shared-test-job/v1","task_id":"task-actions-0001","project":"P08",
       "source":{"repo":"llhzx2018/vf-adops","sha":"a"*40,"tree_sha":None},
       "test_id":"git-integrity","kind":"unit","privacy":privacy,"profile":profile,
       "timeout_seconds":90,"submitted_at":1,"allow_public_ephemeral":False}
    return {"task_id":j["task_id"],"lane":"PUBLIC_HOSTED",
            "lease_token":"private-leased-capability","job":j}

class BridgeTest(unittest.TestCase):
    def test_reviewed_native_projects_reach_only_their_exact_compare(self):
        from unittest.mock import MagicMock
        from native_control_review import PROFILES, S01, UPDATES, failure_code
        from shared_test_router import NATIVE_REPOS
        from shared_test_comment_request import PROJECT_REPOS
        self.assertEqual(set(NATIVE_REPOS.values()), set(PROFILES) | set(S01) | {UPDATES})
        api = GithubApiHTTPS("synthetic")
        api.opener = MagicMock()
        response = api.opener.open.return_value.__enter__.return_value
        response.status, response.read.return_value = 200, b'{"status":"ahead"}'
        for project, repo in NATIVE_REPOS.items():
            self.assertEqual(PROJECT_REPOS[project], {repo})
            path = f"/repos/llhzx2018/{repo}/compare/" + "a"*40 + "..." + "b"*40 + "?per_page=1"
            self.assertEqual(api("GET", path), {"status": "ahead"})
            api.opener.reset_mock()
            for method, candidate, body in (
                    ("POST", path, None), ("GET", path, {}),
                    ("GET", path.replace("llhzx2018", "other"), None),
                    ("GET", path.replace(repo, repo+"-copy"), None),
                    ("GET", path.replace("...", "/../"), None),
                    ("GET", path.replace("a"*40, "main"), None),
                    ("GET", path+"&page=2", None)):
                with self.assertRaises(InvalidTask) as error:
                    api(method, candidate, body)
                self.assertEqual(failure_code(error.exception), "CONTROL_LOCAL_ENDPOINT_SCOPE")
            api.opener.open.assert_not_called()

    def test_owning_compare_exact_get_only(self):
        from unittest.mock import MagicMock
        api = GithubApiHTTPS("synthetic-token")
        api.opener = MagicMock()
        response = api.opener.open.return_value.__enter__.return_value
        response.status = 200
        response.read.return_value = b'{"status":"ahead"}'
        path = "/repos/llhzx2018/app-cloud/compare/" + "a"*40 + "..." + "b"*40 + "?per_page=1"
        self.assertEqual(api("GET", path), {"status":"ahead"})
        self.assertEqual(api.opener.open.call_args.args[0].full_url, "https://api.github.com"+path)
        self.assertEqual(api.opener.open.call_args.args[0].get_method(), "GET")
        p08 = path.replace("app-cloud", "app-adops")
        self.assertEqual(api("GET", p08), {"status":"ahead"})
        self.assertEqual(api.opener.open.call_args.args[0].full_url, "https://api.github.com"+p08)
        self.assertEqual(api.opener.open.call_args.args[0].get_method(), "GET")
        app102 = path.replace("app-cloud", "app-wp-ops")
        self.assertEqual(api("GET", app102), {"status":"ahead"})
        self.assertEqual(api.opener.open.call_args.args[0].full_url, "https://api.github.com"+app102)
        self.assertEqual(api.opener.open.call_args.args[0].get_method(), "GET")
        app101 = path.replace("app-cloud", "app-wp-theme")
        self.assertEqual(api("GET", app101), {"status":"ahead"})
        self.assertEqual(api.opener.open.call_args.args[0].full_url, "https://api.github.com"+app101)
        self.assertEqual(api.opener.open.call_args.args[0].get_method(), "GET")
        api.opener.reset_mock()
        for method, candidate, payload in (
            ("POST", app101, None), ("GET", app101, {}),
            ("GET", app101.replace("...", "/../"), None),
            ("GET", app101.replace("app-wp-theme", "vf-tools-theme"), None),
            ("GET", app101.replace("?per_page=1", "?per_page=100"), None),
            ("POST", app102, None), ("GET", app102, {}),
            ("GET", app102.replace("...", "/../"), None),
            ("GET", app102.replace("app-wp-ops", "vf-tools-ops"), None),
            ("GET", app102.replace("?per_page=1", "?per_page=100"), None),
            ("POST", p08, None), ("GET", p08, {}),
            ("GET", p08.replace("...", "/../"), None),
            ("GET", p08.replace("app-adops", "vf-adops"), None),
            ("POST", path, None), ("GET", path, {}),
            ("GET", path.replace("app-cloud", "app-other"), None),
            ("GET", path.replace("?per_page=1", "?per_page=100"), None),
            ("GET", path + "&page=2", None),
            ("GET", path.replace("a"*40, "main"), None),
            ("GET", path.replace("...", "/../"), None),
            ("GET", "/repos/llhzx2018/app-cloud/../secrets", None),
        ):
            with self.subTest(method=method, candidate=candidate):
                with self.assertRaisesRegex(InvalidTask, "GITHUB_API_ENDPOINT_UNSAFE"):
                    api(method, candidate, payload)
        api.opener.open.assert_not_called()

    def setUp(self):
        self.api=Fake();self.bridge=GithubActionsBridge(self.api,expected_workflow_blob="b"*40)
    def test_same_public_id_rename_and_fail_closed(self):
        base = self.api
        class Renamed:
            def __init__(self, patch=None, old_error="UNTRUSTED_GITHUB_REDIRECT"):
                self.patch = patch or {}
                self.old_error = old_error
            def __call__(self, method, path, payload=None):
                if path == "/repos/llhzx2018/core-free-runner-public":
                    raise InvalidTask(self.old_error)
                if path == "/repos/llhzx2018/system-runner-public":
                    return dict({"id":1334918847,"full_name":"llhzx2018/system-runner-public",
                                 "default_branch":"main","private":False}, **self.patch)
                return base(method, path, payload)
        bridge = GithubActionsBridge(Renamed(), expected_workflow_blob="b"*40)
        bridge.dispatch(lease())
        self.assertTrue(base.posts[-1][0].startswith("/repos/llhzx2018/system-runner-public/"))
        base.posts.clear()
        for patch in ({"id":1}, {"private":True}, {"full_name":"llhzx2018/other"}, {"default_branch":"dev"}):
            with self.assertRaisesRegex(InvalidTask,"INVALID_PUBLIC_REPOSITORY"):
                GithubActionsBridge(Renamed(patch),expected_workflow_blob="b"*40).dispatch(lease())
        with self.assertRaisesRegex(InvalidTask,"GITHUB_API_HTTP_403"):
            GithubActionsBridge(Renamed(old_error="GITHUB_API_HTTP_403"),expected_workflow_blob="b"*40).dispatch(lease())
        self.assertEqual(base.posts, [])

    def test_dispatch_and_no_fake_run(self):
        r=self.bridge.dispatch(lease())
        self.assertEqual(r["state"],"DISPATCH_ACCEPTED")
        self.assertIsNone(r["run_id"]);self.assertFalse(r["machine_pass"])
        path,payload=self.api.posts[0]
        self.assertTrue(path.endswith("/shared-test-on-demand.yml/dispatches"))
        self.assertEqual(payload["ref"],"main")
        self.assertNotIn("private-leased-capability",str(payload))
    def test_owner_workflow_and_private_fail_closed(self):
        self.api.actor="untrusted"
        with self.assertRaisesRegex(InvalidTask,"UNAUTHORIZED_GITHUB_ACTOR"):self.bridge.dispatch(lease())
        self.api.actor="llhzx2018";self.api.blob="c"*40
        with self.assertRaisesRegex(InvalidTask,"WORKFLOW_NOT_REVIEWED_ON_MAIN"):self.bridge.dispatch(lease())
        self.api.blob="b"*40
        for p,prof in (("PRIVATE_EVIDENCE","light"),("PUBLIC_SAFE","heavy")):
            with self.assertRaises(InvalidTask):self.bridge.dispatch(lease(p,prof))
        self.assertEqual(self.api.posts,[])
    def test_unique_run_matching_and_rerun_actor(self):
        run={"id":123,"display_title":"VF Shared task-actions-0001 "+"a"*40+" git-integrity","event":"workflow_dispatch",
             "head_branch":"main","actor":{"login":"llhzx2018"},
             "triggering_actor":{"login":"llhzx2018"},"created_at":"2026-11-24T14:00:00Z"}
        self.api.runs=[run]
        self.assertEqual(self.bridge.correlate(lease(),sent_after_iso="2026-11-24T13:59:59Z")["run_id"],123)
        self.api.runs=[run,dict(run,id=124)]
        with self.assertRaisesRegex(InvalidTask,"RUN_CORRELATION_NOT_UNIQUE"):
            self.bridge.correlate(lease(),sent_after_iso="2026-11-24T13:59:59Z")
        self.api.runs=[dict(run,triggering_actor={"login":"other"})]
        with self.assertRaises(InvalidTask):
            self.bridge.correlate(lease(),sent_after_iso="2026-11-24T13:59:59Z")
    def test_cancel_requires_exact_owner_run_and_job_not_arbitrary_run_id(self):
        request=lease()["job"]
        self.assertFalse(self.bridge.inspect_run(123)["machine_pass"])
        self.assertTrue(self.bridge.inspect_run(123)["job_readback_required"])
        # Mock Run already terminal: do not send redundant cancel POST.
        r=self.bridge.cancel_run(123,request)
        self.assertEqual(r["state"],"ALREADY_TERMINAL")
        self.assertFalse(r["cancel_posted"])
        self.assertEqual(self.api.posts,[])
        # An arbitrary Run ID in the same repo cannot cancel other work.
        with self.assertRaisesRegex(InvalidTask,"RUN_IDENTITY_READBACK_MISMATCH"):
            self.bridge.cancel_run(999,request)
        mismatched=lease()["job"]
        mismatched["source"]["sha"]="c"*40
        with self.assertRaisesRegex(InvalidTask,"RUN_IDENTITY_READBACK_MISMATCH"):
            self.bridge.cancel_run(123,mismatched)
        with self.assertRaisesRegex(InvalidTask,"CANCEL_LANE_NOT_AUTHORIZED"):
            self.bridge.cancel_run(123,lease("PRIVATE_EVIDENCE")["job"])
        self.assertEqual(self.api.posts,[])
    def test_exact_job_identity_steps_and_runner_are_required_for_pass(self):
        evidence=self.bridge.inspect_bound_run(123,lease()["job"])
        self.assertTrue(evidence["remote_terminal"])
        self.assertTrue(evidence["exact_steps_verified"])
        self.assertTrue(evidence["machine_pass"])
        self.assertEqual(evidence["job_id"],456)
        original=self.api.__call__
        def no_runner(method,path,payload=None):
            result=original(method,path,payload)
            if path.endswith("/jobs?per_page=100"):
                result["jobs"][0]["runner_id"]=None
            return result
        self.api.__call__=no_runner  # Python special method lookup uses class
        class NoRunner:
            def __call__(self2,method,path,payload=None): return no_runner(method,path,payload)
        b=GithubActionsBridge(NoRunner(),expected_workflow_blob="b"*40)
        self.assertFalse(b.inspect_bound_run(123,lease()["job"])["machine_pass"])

    def test_p07_requires_same_id_step_for_verified_receipt(self):
        request = lease()["job"]
        request["project"] = "P07"
        request["source"]["repo"] = "llhzx2018/app-server-ops"
        self.assertFalse(self.bridge.inspect_bound_run(123, request)["machine_pass"])
        base = self.api
        class WithIdentity:
            def __init__(self, status):
                self.status = status
            def __call__(self, method, path, payload=None):
                result = base(method, path, payload)
                if path.endswith("/jobs?per_page=100"):
                    result["jobs"][0]["steps"].append({
                        "name": "Verify same-ID P07 private repository before checkout",
                        "conclusion": self.status,
                    })
                return result
        for status in ("success", "failure", "skipped"):
            with self.subTest(status=status):
                bridge = GithubActionsBridge(WithIdentity(status), expected_workflow_blob="b"*40)
                self.assertEqual(bridge.inspect_bound_run(123, request)["machine_pass"], status=="success")

    def test_wrong_task_sha_or_actor_never_correlates(self):
        mismatch=lease()
        mismatch["job"]["source"]["sha"]="c"*40
        with self.assertRaisesRegex(InvalidTask,"RUN_IDENTITY_READBACK_MISMATCH"):
            self.bridge.inspect_bound_run(123,mismatch["job"])

    def test_reviewed_workflow_is_exact_candidate_git_blob(self):
        path=ROOT/".github/workflows/shared-test-on-demand.yml"
        raw=path.read_bytes()
        digest=hashlib.sha1(("blob "+str(len(raw))).encode()+bytes([0])+raw).hexdigest()
        self.assertEqual(REVIEWED_WORKFLOW_BLOB,digest)

    def test_secret_endpoint_and_workflow_identity(self):
        with self.assertRaises(InvalidTask):GithubApiHTTPS(token="")
        cli=GithubApiHTTPS(token="synthetic")
        for bad in ("http://evil.test","/../secrets"):
            with self.assertRaisesRegex(InvalidTask,"GITHUB_API_ENDPOINT_UNSAFE"):cli("GET",bad)
        flow=(ROOT/".github/workflows/shared-test-on-demand.yml").read_text()
        self.assertIn("run-name: VF Shared ",flow)
        self.assertIn("format('comment-{0}', github.event.comment.id)",flow)
        self.assertIn("inputs.task_id",flow)
        self.assertIn("inputs.source_sha",flow)
        self.assertIn("inputs.test_id",flow)
        self.assertIn("  issue_comment:",flow)
        self.assertIn("github.event.issue.number == 4475",flow)
        self.assertIn("format('comment-{0}', github.event.comment.id) || inputs.project",flow)
        self.assertIn("cancel-in-progress: false",flow)

if __name__=="__main__":unittest.main()
