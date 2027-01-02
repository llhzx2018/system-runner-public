import copy
import datetime as dt
import io
import json
from pathlib import Path
import tempfile
import unittest
import zipfile
from unittest.mock import patch

from scripts import shared_private_publisher as p

H = "a" * 40
DATA = b"synthetic-retained-original"


def req(project="APP101", version="1.2.3"):
    return dict(action="issue", project=project, version=version, source=H,
                tree="b"*40, hold="c"*40, hold_tree="d"*40, gov="e"*40,
                owning="f"*40, control="1"*40,
                assets=[dict(path="private-hold/"+n, blob=p.blob(DATA),
                             bytes=len(DATA), sha256=p.sha(DATA))
                        for n in sorted(p.names(project, version))],
                proofs=[dict(repo="SYS03", run=1, job=2, head=H, attempt=1, step="actual test")])


def parse(q):
    return p.validate(p.PREFIX + json.dumps(q))


class PrivateRequestTests(unittest.TestCase):
    def setUp(self):
        self.q = req("APP03")
        self.ticket = {k:self.q[k] for k in ("action","control","project")}
        self.ticket["private_ticket"] = "9"*32
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        owner = {"id":p.OID,"login":p.OWNER}
        repo, rid, _, _ = p.profile("APP03")
        rr = dict(id=rid,full_name=repo,private=True,default_branch="main")
        self.pr = dict(number=42,merged=True,state="closed",merge_commit_sha=H,
                       base=dict(ref="main",repo=rr),head=dict(sha="c"*40,repo=rr),
                       user=owner,merged_by=owner)
        self.event = dict(created_at=now)
        self.row = dict(id=9,user=owner,author_association="OWNER",created_at=now,updated_at=now,
                        issue_url="https://api.github.com/repos/"+repo+"/issues/42",
                        body="VF-S03-PRIVATE-V1 "+"9"*32+"\n"+p.PREFIX+json.dumps(self.q))
        self.rows = [self.row]
        self.routes = {"":rr,"/git/ref/heads/main":{"object":{"sha":H}},
                       "/commits/"+H+"/pulls?per_page=100":[self.pr],"/pulls/42":self.pr,
                       "/issues/42/comments?per_page=100":self.rows,"/issues/comments/9":self.row}
        self.repo = repo

    def call(self, path):
        self.assertTrue(path.startswith("repos/"+self.repo))
        return self.routes[path.removeprefix("repos/"+self.repo)]

    def test_app02_patch_uses_current_private_merge_and_joint_scope_only(self):
        from scripts import private_joint_release as joint
        self.repo, rid, _, _ = p.profile("APP02")
        self.routes[""].update(full_name=self.repo, id=rid)
        self.row["issue_url"] = "https://api.github.com/repos/"+self.repo+"/issues/42"
        self.pr["head"]["sha"] = "8"*40
        q = req("APP02", "2.5.173")
        q.update(source=self.pr["head"]["sha"], integrated_source=H, integrated_tree=q["tree"])
        q["proofs"][0].update(repo="OWNING", head=q["source"])
        ticket = dict(self.ticket, project="APP02")
        def read(request):
            self.row["body"] = "VF-S03-PRIVATE-V1 "+ticket["private_ticket"]+"\n"+p.PREFIX+json.dumps(request)
            public = p.public_input(p.PREFIX+json.dumps(dict(ticket, action=request["action"])))
            return p.private_request(self, public, self.event)["request"]
        self.assertEqual(joint.proof_route(read(q), private=True), "joint-scope")
        self.assertEqual(read(dict(q, action="verify", proofs=[]))["action"], "verify")
        with self.assertRaisesRegex(ValueError, "PRIVATE_REQUIRED"):
            parse(q)
        with self.assertRaisesRegex(ValueError, "PRIVATE_TICKET"):
            read(dict(q, action="resume"))
        with self.assertRaisesRegex(ValueError, "PRIVATE_BINDING"):
            read(dict(q, integrated_tree="9"*40))
        with patch.dict(self.pr["head"], sha="3"*40), self.assertRaisesRegex(ValueError, "PRIVATE_BINDING"):
            read(q)
        with patch.dict(q["proofs"][0], head="4"*40), self.assertRaisesRegex(ValueError, "ACCEPTANCE_HEAD"):
            read(q)
        with patch.dict(q["proofs"][0], repo="SYS03", step=p.PUBLISHER_VERIFY_STEP), self.assertRaisesRegex(ValueError, "ACCEPTANCE_REQUIRED"):
            read(q)
        old = req("APP02", "2.5.132")
        with self.assertRaisesRegex(ValueError, "PRIVATE_BINDING"):
            read(dict(old, source=q["source"], integrated_source=H, integrated_tree=old["tree"]))

    def test_review_probe_only_reads_registered_endpoints(self):
        repo="repos/"+self.repo
        self.routes[""]["permissions"]={"push":True}
        self.routes["/pulls?state=closed&per_page=1"]=[self.pr]
        self.routes["/pulls/42/files?per_page=1"]=[]
        with patch.object(self,"call",wraps=self.call) as calls:
            p.app03_review_probe(self)
            self.assertEqual([c.args for c in calls.call_args_list],
                             [(repo+v,) for v in ("","/pulls?state=closed&per_page=1",
                              "/pulls/42","/pulls/42/files?per_page=1")])
        with patch.dict(self.pr,number="../elsewhere"), self.assertRaises(ValueError):
            p.app03_review_probe(self)
        with patch.object(self,"call",side_effect=[self.routes[""],ValueError("API_HTTP_403")]) as calls, \
                self.assertRaisesRegex(ValueError,"API_HTTP_403"):
            p.app03_review_probe(self)
        self.assertEqual(calls.call_count,2)

    def test_writer_probe_no_private_pr_or_mutation(self):
        self.routes[""]["permissions"]={"push":True}
        self.routes["/git/commits/"+H]={"sha":H}
        self.routes["/releases?per_page=1"]=[]
        def live(path):
            if path=="repos/"+p.REPO+"/issues/comments?per_page=1":
                return []
            if path=="repos/"+p.REPO+"/actions/runs?per_page=1":
                return {"workflow_runs":[]}
            self.assertNotIn("/pulls",path)
            return self.call(path)
        with patch.object(p.ReadOnly,"call",side_effect=live) as calls:
            p.app03_writer_probe(p.ReadOnly())
            self.assertEqual(calls.call_count,6)

    def test_bound_request_only(self):
        ticket = p.public_input(p.PREFIX+json.dumps(self.ticket))
        self.assertEqual(p.private_request(self,ticket,self.event)["request"],self.q)
        for change in (dict(action="delete"),dict(private_ticket="not-opaque"),
                       dict(project="APP01"),dict(source=H),dict(url="https://example.invalid")):
            with self.assertRaises(ValueError):
                p.public_input(p.PREFIX+json.dumps({**ticket,**change}))
        for row,change in ((self.row,dict(updated_at="edited")),(self.pr,dict(merged=False)),
                           (self.row,dict(author_association="NONE")),(self.pr,dict(merged_by={})),
                           (self.ticket,dict(action="verify")),(self.ticket,dict(control="0"*40)),
                           (self.row,dict(issue_url="https://example.invalid")),
                           (self.row,dict(body=self.row["body"].replace(H,"0"*40)))):
            with patch.dict(row,change), self.assertRaises(ValueError):
                p.private_request(self,self.ticket,self.event)
        self.rows.append(self.row)
        with self.assertRaisesRegex(ValueError,"PRIVATE_UNIQUE"):
            p.private_request(self,self.ticket,self.event)

    def _wordpress_private_normal_merge_ticket_only(self, project, version, product_step, previous):
        q=req(project,version)
        q.update(action="verify",source="c"*40,hold="7"*40,integrated_source=H,integrated_tree=q["tree"],
                 proofs=[dict(repo="OWNING",run=10,job=11,head="8"*40,attempt=1,step=product_step),
                         dict(repo="OWNING",run=10,job=12,head="8"*40,attempt=1,step=p.APP102_RETAIN_STEP)])
        ticket={k:q[k] for k in ("action","control","project")}
        ticket["private_ticket"]="9"*32
        repo,rid,_,_=p.profile(project)
        self.repo=repo
        rr=dict(id=rid,full_name=repo,private=True,default_branch="main")
        self.pr["base"]["repo"]=rr
        self.pr["head"]["repo"]=rr
        self.routes[""]=rr
        self.row["issue_url"]="https://api.github.com/repos/"+repo+"/issues/42"
        self.row["body"]="VF-S03-PRIVATE-V1 "+"9"*32+"\n"+p.PREFIX+json.dumps(q)
        self.assertEqual(p.public_input(p.PREFIX+json.dumps(ticket)),ticket)
        self.assertEqual(p.private_request(self,ticket,self.event)["request"],q)
        with self.assertRaisesRegex(ValueError,"PRIVATE_TICKET"):
            p.public_input(p.PREFIX+json.dumps(dict(ticket,action="resume")))
        for bad in (dict(q,source="9"*40),dict(q,integrated_tree="3"*40),
                    dict(q,integrated_source="9"*40),dict(q,version=previous)):
            with patch.dict(self.row,body="VF-S03-PRIVATE-V1 "+"9"*32+"\n"+p.PREFIX+json.dumps(bad)), self.assertRaises(ValueError):
                p.private_request(self,ticket,self.event)

    def test_app102_private_normal_merge_ticket_only(self):
        self._wordpress_private_normal_merge_ticket_only("APP102", "1.21.1200", p.APP102_PRODUCT_STEP, "1.21.1121")

    def test_app103_private_normal_merge_ticket_only(self):
        self._wordpress_private_normal_merge_ticket_only("APP103", "1.25.107", p.APP103_PRODUCT_STEP, "1.25.106")

    def test_app103_future_versions_require_private_normal_merge(self):
        q = req("APP103", "1.25.107")
        # Preserve the previously supported generic exact-main schema. Its
        # separate authorization is not granted by this structural parse.
        self.assertEqual(parse(q), q)
        q.update(action="verify", integrated_source="2"*40, integrated_tree=q["tree"],
                 proofs=[dict(repo="OWNING",run=10,job=11,head="8"*40,attempt=1,step=p.APP103_PRODUCT_STEP),
                         dict(repo="OWNING",run=10,job=12,head="8"*40,attempt=1,step=p.APP102_RETAIN_STEP)])
        with self.assertRaisesRegex(ValueError, "APP103_PRIVATE_REQUIRED"):
            parse(q)
        with self.assertRaisesRegex(ValueError, "APP103_NORMAL_MERGE_REQUIRED"):
            p.validate(p.PREFIX+json.dumps(dict(q,version="1.26.0",assets=req("APP103","1.26.0")["assets"])), private=True)
        for change in (dict(head="9"*40),dict(run=99),dict(job=11),dict(attempt=2),dict(step=p.APP102_PRODUCT_STEP)):
            bad=copy.deepcopy(q)
            bad["proofs"][0 if "step" in change else 1].update(change)
            reason = "DUPLICATE_PROOF" if "job" in change else "APP103_OWNING_PROOFS"
            with self.assertRaisesRegex(ValueError,reason):
                p.validate(p.PREFIX+json.dumps(bad),private=True)

    def test_recheck_binds_private_approval_and_blocks_drift(self):
        self.event["id"]=12
        resolved=p.private_request(self,self.ticket,self.event)
        with tempfile.TemporaryDirectory() as td, patch.dict(p.os.environ,{
                "RUNNER_TEMP":td,"GITHUB_RUN_ID":"777","GITHUB_OUTPUT":str(Path(td)/"output")}), \
                patch.object(p,"live_admit"), patch.object(p,"stage") as stage, \
                patch.object(p,"write_private",side_effect=lambda path,data:path.write_bytes(data)), \
                patch.object(p,"private_request",side_effect=[resolved,dict(resolved,comment=42),resolved]), \
                patch.object(p,"staged"), patch.object(p,"gov_owning"), patch.object(p,"publish") as publish:
            def run(phase):
                p.execute_phase(phase,self.ticket,self.event,42)
            run("admit")
            run("verify")
            root=Path(td)/"vf-shared-publisher-777"
            self.assertEqual(json.loads((root/"admitted.json").read_bytes())["request"],self.ticket)
            self.assertEqual(stage.call_args.args[1],self.q)
            with self.assertRaisesRegex(ValueError,"PRIVATE_DRIFT"):
                run("authority-recheck")
            self.assertFalse((root/"authority.json").exists())
            with self.assertRaises(ValueError):
                run("issue")
            publish.assert_not_called()
            run("authority-recheck")
            run("recheck")
            run("issue")
            self.assertEqual(publish.call_args.args[1],self.q)

    def test_private_logs_are_status_only(self):
        import contextlib
        def simulate(*args):
            print("private-path")
            print("private-details",file=p.sys.stderr)
            raise ValueError("SENSITIVE_SYNTHETIC_DETAILS")
        stream=io.StringIO()
        with tempfile.TemporaryDirectory() as td:
            event=Path(td)/"event.json"
            event.write_text("{}")
            with patch.dict(p.os.environ,{"GITHUB_EVENT_PATH":str(event)}), \
                    patch.object(p,"context",return_value=(self.ticket,self.event,1)), \
                    patch.object(p,"execute_phase",side_effect=simulate), \
                    patch.object(p.os,"umask"), contextlib.redirect_stdout(stream), \
                    contextlib.redirect_stderr(stream), self.assertRaisesRegex(ValueError,"^PRIVATE_PHASE_FAILED$"):
                p.cli("verify")
        self.assertEqual(stream.getvalue(),"")


class RequestTests(unittest.TestCase):
    def test_profiles_are_version_independent(self):
        for project in p.PROFILES:
            if project == "SYS02":
                continue  # covered by private module tests below
            for version in ("0.1.0", "12.34.567"):
                self.assertEqual(parse(req(project, version))["version"], version)

    def test_sys02_private_module_only(self):
        q = req("SYS02")
        q["action"] = "verify"
        q["consumer_source"], q["consumer_tree"] = "2"*40, "3"*40
        q["assets"][0]["path"] = "release-hold/vf-update-core-php-v1.2.3.zip"
        q["proofs"] = [dict(repo="APP08", run=1, job=2, head=H, attempt=1, step=p.SYS02_CONSUMER_STEP)]
        parse_private = lambda x: p.validate(p.PREFIX + json.dumps(x), private=True)
        self.assertEqual(parse_private(q), q)
        self.assertEqual(p.release_tag(q), "update-core-php-v1.2.3")
        self.assertEqual(p.release_tag(req()), "v1.2.3")
        with self.assertRaises(ValueError):
            parse(q)
        for change in (dict(proofs=[]), dict(consumer_tree="invalid"), dict(action="issue"),
                       dict(assets=[dict(q["assets"][0], path="private-hold/vf-update-core-php-v1.2.3.zip")]),
                       dict(assets=[dict(q["assets"][0], path="release-hold/VF_Doc_V1.2.3_FULL.zip")])):
            with self.assertRaises(ValueError):
                parse_private(dict(q, **change))
        issue = dict(q, action="issue", proofs=q["proofs"] + [
            dict(repo="SYS03", run=3, job=4, head=q["control"], attempt=1, step=p.PUBLISHER_VERIFY_STEP)])
        self.assertEqual(parse_private(issue), issue)
        with self.assertRaises(ValueError):
            parse_private(dict(issue, proofs=issue["proofs"][:-1]))
        ticket = dict(project="SYS02", action="verify", control=q["control"], private_ticket="9"*32)
        self.assertEqual(p.public_input(p.PREFIX+json.dumps(ticket)), ticket)

    def test_sys02_strict_draft_resume(self):
        old = req("SYS02")
        old.update(consumer_source="2"*40, consumer_tree="3"*40)
        old["assets"][0]["path"] = "release-hold/" + p.file_name(old["assets"][0])
        old["proofs"] = [dict(repo="APP08", run=1, job=2, head=H, attempt=1, step=p.SYS02_CONSUMER_STEP),
                         dict(repo="SYS03", run=3, job=4, head=old["control"], attempt=1, step=p.PUBLISHER_VERIFY_STEP)]
        q = dict(copy.deepcopy(old), action="resume", control="0"*40, resume_release_id=812,
                 resume_issue=dict(run=80, job=81, head=old["control"]))
        self.assertEqual(p.validate(p.PREFIX+json.dumps(q), private=True), q)
        self.assertTrue(p.private_draft_recovery(q))
        with self.assertRaises(ValueError):
            p.public_input(p.PREFIX+json.dumps(q))
        for bad in (dict(resume_release_id=0), dict(resume_issue=dict(run=80,job=81,head=q["control"])),
                    dict(resume_issue=dict(run=80,job=81)), dict(action="issue"),
                    dict(integrated_source="4"*40), dict(proofs=q["proofs"][:-1])):
            with self.assertRaises(ValueError):
                p.validate(p.PREFIX+json.dumps(dict(q,**bad)), private=True)
        missing = dict(q)
        missing.pop("resume_issue")
        with self.assertRaises(ValueError):
            p.validate(p.PREFIX+json.dumps(missing), private=True)
        with patch.dict(q["proofs"][-1],head=q["control"]),self.assertRaisesRegex(ValueError,"SYS02_PRIOR_VERIFY"):
            p.validate(p.PREFIX+json.dumps(q),private=True)
        # Exercise the shared writer's strict inventory and existing-draft path.
        with tempfile.TemporaryDirectory() as d, patch.object(p,"main_identity"), \
             patch.object(p,"write_private",side_effect=lambda path,raw:path.write_bytes(raw)):
            root=Path(d); PublishTests.setup_stage(self,root,q); api=Fake(q)
            PublishTests.setup_resume_draft(self,api,q)
            api.rel["author"]=dict(login=p.OWNER,id=p.OID)
            api.empty_release_inventory_reads=2
            with self.assertRaisesRegex(ValueError,"RESUME_RELEASE_UNIQUENESS"):
                p.resume_publish(api,q,root)
            self.assertEqual(api.mutations,[])
            with patch.dict(api.rel,body="altered"),self.assertRaisesRegex(ValueError,"RESUME_RELEASE_CONTENT"):
                p.resume_publish(api,q,root)
            self.assertEqual(api.mutations,[])
            p.resume_publish(api,q,root)
            self.assertNotIn(("POST","/releases"),api.mutations)
            self.assertEqual(sum(x[0]=="UPLOAD" for x in api.mutations),1)
            self.assertFalse(api.rel["draft"])
            self.assertEqual(api.rel["id"],812)
            self.assertEqual(api.rel["tag_name"],"update-core-php-v1.2.3")
            p.readback(api,q,root)

    def test_sys02_consumer_log_layout(self):
        stamp = b"2026-01-01T00:00:00.000Z "
        marker = b"P12_LIVE_ORIGINAL_FULL=PASS"
        data = (stamp + marker + b"\n" +
                b"native-heavy\tSynthetic step\t" + stamp + marker + b"\n" +
                b"other-job\tSynthetic step\t" + stamp + marker + b"\n" +
                stamp + b"echo " + marker + b"\n")
        self.assertEqual(p.sys02_consumer_lines(data).count(marker.decode()), 2)
        with self.assertRaisesRegex(ValueError, "SYS02_CONSUMER_LOG"):
            p.sys02_consumer_lines(b"")

    def test_sys02_exact_transport_and_legacy_profiles(self):
        q = dict(version="1.3.0", source="b"*40, tree="d"*40, consumer_source=H, consumer_tree="e"*40)
        proof = dict(head=H, run=23, job=45)
        actor = dict(id=p.OID, login=p.OWNER)
        run = dict(event="issue_comment", head_branch="main", head_sha=H,
                   path=".github/workflows/vf-native-heavy.yml", actor=actor, triggering_actor=actor)
        job = dict(name="native-heavy", steps=[dict(name=x, conclusion="success") for x in (
            "Trusted Owner event and exact request identity", "Verify live same-repository Owner PR identity",
            "Exact native Git checkout (no external Action download)", p.SYS02_CONSUMER_STEP,
            "Always erase only admitted checkout", "Exact native Git checkout of trusted specialist control")])
        names = ("GitHubClient.php", "RepositoryIdentity.php", "UpdateCore.php", "UpgradeConfirmation.php")
        own = {name: str(i+1)*40 for i, name in enumerate(names)}
        files = {"vendor/"+n: ("blob", "100644", own[n], 123) for n in names[:2]}
        common = ["VF_NATIVE_SOURCE="+H, "VF_NATIVE_TREE="+q["consumer_tree"],
                  "P12_LIVE_ORIGINAL_FULL=PASS", "P12_LIVE_ORIGINAL_INSTALL=PASS",
                  "P12_LIVE_READ_AUTH_AND_SENTINEL=PASS", "P12_LIVE_OFFICIAL_ASSET_AND_ROLLBACK=PASS",
                  "P12_LIVE_BROWSER_CLICK_AND_REFRESH=PASS", "P12_LIVE_SAME_VERSION_NO_REPEAT=PASS",
                  "P12_LIVE_DATA_BACKUP_AND_PERSISTED_RECEIPT=PASS", "VF_NATIVE_WORKSPACE_CLEANUP=PASS"]
        modern = common + ["P12_LIVE_EXACT_TRANSPORT_OVERLAY=PASS",
                           "P12_SYS02_MODULE="+":".join((q["version"], q["source"], q["tree"])),
                           "P12_SYS02_TRANSPORT_BLOBS="+" ".join(own[n] for n in names[:2]),
                           "P12_SYS02_ISSUED_PREDECESSOR_LIVE_CONSUMER=PASS"]
        old = common + ["P12_LIVE_EXACT_CONFIRMATION_OVERLAY=PASS",
                        "P12_SYS02_130_ISSUED_PREDECESSOR_LIVE_CONSUMER=PASS"]

        def attempt(lines, inventory=files, candidate=q):
            log = "".join("2026-01-01T00:00:00.000Z "+x+"\n" for x in lines).encode()
            def entry(api, repo, tree, path, **kw):
                self.assertEqual(tree, q["tree"])
                return {"sha": own[path.split("/")[-1]]}
            with patch.object(p, "scope", return_value="consumer"), \
                 patch.object(p, "commit_tree", return_value={"parents":[{},{}]}), \
                 patch.object(p, "tree_inventory", return_value=inventory), \
                 patch.object(p, "tree_entry", side_effect=entry), \
                 patch.object(p, "exact_history_log", return_value=log):
                p.sys02_consumer_proof(None, candidate, "owning", proof, run, job)

        attempt(modern)
        for marker in modern:
            with self.subTest(marker=marker), self.assertRaises(ValueError):
                attempt([x for x in modern if x != marker])
        for bad in (dict(version="1.3.1"), dict(source="c"*40), dict(consumer_source="c"*40)):
            with self.assertRaises(ValueError):
                attempt(modern, candidate={**q, **bad})
        for logs in (old, modern+[modern[-2]], modern+["P12_SYS02_MODULE=other"], ["18 tests passed"]):
            with self.assertRaises(ValueError):
                attempt(logs)
        for bad in ({"vendor/Extra.php": ("blob","100644",H,9)},
                    {"vendor/GitHubClient.php": ("blob","100644",H,9)},
                    {"vendor/RepositoryIdentity.php": ("blob","120000",own[names[1]],9)}):
            with self.assertRaises(ValueError):
                attempt(modern, {**files, **bad})
        four = {"vendor/"+n: ("blob","100644",own[n],123) for n in names}
        attempt(old, four)
        with self.assertRaises(ValueError):
            attempt(modern, four)
        job["steps"].pop()
        with self.assertRaises(ValueError):
            attempt(modern)

    def test_sys02_exact_history_reader_no_fallback(self):
        repo = p.profile("APP08")[0]
        with patch.dict(p.os.environ, {"GH_TOKEN": "synthetic-token"}), patch.object(p.subprocess, "run") as call:
            call.return_value = p.subprocess.CompletedProcess([], 0, b"synthetic output", b"")
            self.assertEqual(p.exact_history_log(repo, 1, 2), b"synthetic output")
            self.assertEqual(call.call_count, 1)
            self.assertEqual(call.call_args.args[0],
                             ["gh", "run", "view", "1", "--repo", repo, "--attempt", "1", "--job", "2", "--log"])
            self.assertEqual(call.call_args.kwargs["env"]["GH_TOKEN"], "synthetic-token")
            call.reset_mock()
            call.return_value = p.subprocess.CompletedProcess([], 1, b"", b"HTTP 403")
            with self.assertRaises(ValueError):
                p.exact_history_log(repo, 1, 2)
            self.assertEqual(call.call_count, 1)

    def test_sys02_registry_uses_infrastructure_identity(self):
        repo, rid, _, _ = p.profile("SYS02")
        row = dict(repository_id=rid, repository=repo, estate_role="INFRASTRUCTURE",
                   visibility="private", expected_default_branch="main", lifecycle="ACTIVE",
                   route_status="CURRENT_ROUTE", source_class="VF_OWNED")
        p.registry_scope({"repositories":[row]}, "SYS02")
        for change in (dict(estate_role="PRODUCT"), dict(repository_id=1), dict(repository="wrong"),
                       dict(visibility="public"), dict(lifecycle="RETIRED")):
            with self.assertRaises(ValueError):
                p.registry_scope({"repositories":[dict(row, **change)]}, "SYS02")

    def test_reject_unapproved_targets(self):
        for project in ("APP04", "APP05", "WEB01", "P03", "SYS02", "llhzx2018/other"):
            q=req(); q["project"]=project
            with self.assertRaises(ValueError):
                parse(q)

    def test_strict_request_fields_and_duplicate_keys(self):
        for field in ("source","hold_tree","gov","owning","proofs","assets"):
            q=req(); del q[field]
            with self.assertRaises(ValueError):
                parse(q)
        q=req(); q["owner_authorized"]=True
        with self.assertRaises(ValueError):
            parse(q)
        with self.assertRaises(ValueError):
            p.validate(p.PREFIX+'{"action":"issue","action":"issue"}')

    def test_exact_asset_inventory_paths_and_hashes(self):
        for field,value in (
            ("path","../release.zip"),("path","private-hold/native-pass.log"),
            ("path","private-hold/../RELEASE_PROVENANCE.json"),
            ("path","https://example.com/asset"),("bytes",True),
            ("bytes",p.MAX_FILE+1),("blob","a"*39),("sha256","f"*63)):
            q=req(); q["assets"][0][field]=value
            with self.subTest(field=field,value=value), self.assertRaises(ValueError):
                parse(q)
        q=req(); q["assets"].pop()
        with self.assertRaises(ValueError):
            parse(q)
        q=req(); q["assets"].append(q["assets"][0])
        with self.assertRaises(ValueError):
            parse(q)

    def test_verify_only_is_read_only_and_needs_no_product_proof(self):
        q = req()
        q["action"] = "verify"
        q["proofs"] = []
        self.assertEqual(parse(q), q)
        q = req()
        q["proofs"] = []
        with self.assertRaisesRegex(ValueError, "PROOF_COUNT"):
            parse(q)
        q = req()
        q["integrated_source"] = "2"*40
        with self.assertRaisesRegex(ValueError, "REQUEST_FIELDS"):
            parse(q)

    def test_probe_is_distinct_and_read_only(self):
        q=dict(action="probe",projects=["APP07","APP101","DEV02"],gov=H,control=H)
        self.assertEqual(parse(q),q)
        for change in (dict(projects=["APP04"]),dict(projects=["APP07","APP07"]),dict(assets=[])):
            with self.assertRaises(ValueError):
                parse(dict(q,**change))
        with self.assertRaisesRegex(ValueError,"READ_ONLY_OPERATION"):
            p.ReadOnly().call("repos/fixture",method="POST",data={})
        with self.assertRaisesRegex(ValueError,"READ_ONLY_OPERATION"):
            p.ReadOnly().upload("fixture",1,"a",DATA)

    def test_owner_gate_and_replay(self):
        stamp=dt.datetime.now(dt.timezone.utc).isoformat()
        c=dict(id=1,user=dict(id=p.OID,login=p.OWNER),author_association="OWNER",
               body=p.PREFIX+json.dumps(req()),created_at=stamp,updated_at=stamp)
        event=dict(action="created",repository=dict(id=p.RID,full_name=p.REPO),
                   sender=c["user"],comment=c,issue=dict(number=1,title=p.ANCHOR,
                   state="closed",pull_request={"url":"x"}))
        env=dict(GITHUB_REPOSITORY=p.REPO,GITHUB_REPOSITORY_ID=str(p.RID),
                 GITHUB_EVENT_NAME="issue_comment",GITHUB_ACTOR=p.OWNER,
                 GITHUB_ACTOR_ID=str(p.OID),GITHUB_TRIGGERING_ACTOR=p.OWNER,
                 GITHUB_REF="refs/heads/main",GITHUB_RUN_ATTEMPT="1",
                 GITHUB_WORKFLOW_REF=p.REPO+"/.github/workflows/"+p.WORKFLOW+"@refs/heads/main",
                 GITHUB_SHA="1"*40,GITHUB_WORKFLOW_SHA="1"*40)
        self.assertEqual(p.context(event,env)[0],req())
        for k,v in (("GITHUB_RUN_ATTEMPT","2"),("GITHUB_REF","refs/heads/other"),
                    ("GITHUB_ACTOR_ID","999"),("GITHUB_WORKFLOW_SHA","f"*40)):
            with self.assertRaises(ValueError):
                p.context(event,dict(env,**{k:v}))
        for k,v in (("updated_at","changed"),("author_association","MEMBER"),
                    ("user",dict(id=2,login=p.OWNER))):
            bad=copy.deepcopy(event); bad["comment"][k]=v
            with self.assertRaises(ValueError):
                p.context(bad,env)
        bad=copy.deepcopy(event); bad["action"]="edited"
        with self.assertRaises(ValueError):
            p.context(bad,env)
        old=(dt.datetime.now(dt.timezone.utc)-dt.timedelta(hours=2)).isoformat()
        bad=copy.deepcopy(event);bad["comment"].update(created_at=old,updated_at=old)
        with self.assertRaisesRegex(ValueError,"STALE_GO"):
            p.context(bad,env)

    def test_registry_scope_is_not_just_repository_name(self):
        repo,rid,proto,_=p.profile("APP101")
        row=dict(repository=repo,repository_id=rid,project_id=proto,visibility="private",
                 expected_default_branch="main",lifecycle="ACTIVE",route_status="CURRENT_ROUTE",
                 source_class="VF_OWNED")
        p.registry_scope({"repositories":[row]},"APP101")
        for k,v in (("repository_id",rid+1),("visibility","public"),("lifecycle","HISTORICAL"),
                    ("repository","llhzx2018/other"),("project_id","P01")):
            with self.assertRaises(ValueError):
                p.registry_scope({"repositories":[dict(row,**{k:v})]},"APP101")



class ApiDenialDiagnosticsTests(unittest.TestCase):
    def run_api(self, response, stdout, stderr=b"", binary=False, **kw):
        completed = p.subprocess.CompletedProcess(["gh"], response, stdout, stderr)
        with patch.dict(p.os.environ, {"GH_TOKEN": "synthetic-secret", "HOME": "/tmp", "PATH": "/usr/bin"}), \
             patch.object(p.subprocess, "run", return_value=completed) as invoke, \
             patch("builtins.print") as printer:
            try:
                result = p.API().call("repos/llhzx2018/app-cloud/releases",
                                      method="POST" if response else "GET",
                                      binary=binary, **kw)
                return result, invoke, printer
            except ValueError as error:
                return error, invoke, printer

    def test_failed_draft_release_has_safe_endpoint_reason_and_headers(self):
        response = (b"HTTP/2.0 403 Forbidden\r\n"
                    b"x-github-request-id: AB:12:CD\r\n"
                    b"x-accepted-github-permissions: contents=write\r\n"
                    b"x-ratelimit-remaining: 4981\r\n"
                    b"retry-after: 15\r\n\r\n"
                    b'{"message":"private-api-body-with-secret"}')
        error, invoke, printer = self.run_api(
            1, response, b"gh: Resource not accessible by personal access token (HTTP 403)\n"
            b"Authorization: Bearer synthetic-secret")
        self.assertEqual(str(error), "API_HTTP_403")
        self.assertIn("--include", invoke.call_args.args[0])
        payload = " ".join(str(c) for c in printer.call_args_list)
        for entry in ("METHOD=POST", "ENDPOINT=repos/llhzx2018/app-cloud/releases",
                      "HTTP=403", "REASON=PAT_PERMISSION_DENIED", "REQUEST_ID=AB:12:CD",
                      "ACCEPTED_PERMISSIONS=contents=write", "RATE_REMAINING=4981",
                      "RETRY_AFTER=15"):
            self.assertIn(entry, payload)
        for forbidden in ("synthetic-secret", "private-api-body-with-secret", "Authorization"):
            self.assertNotIn(forbidden, payload)

    def test_unknown_403_and_untrusted_header_are_redacted(self):
        response = (b"HTTP/2 403 Forbidden\n"
                    b"x-accepted-github-permissions: secret_or_private_value\n"
                    b"x-github-request-id: secret=value\n\n"
                    b'{"message":"private repo metadata"}')
        error, _, printer = self.run_api(1, response, b"gh: private repo metadata (HTTP 403)")
        self.assertEqual(str(error), "API_HTTP_403")
        output = " ".join(str(c) for c in printer.call_args_list)
        self.assertIn("REASON=UNCLASSIFIED", output)
        self.assertIn("REQUEST_ID=UNAVAILABLE", output)
        self.assertIn("ACCEPTED_PERMISSIONS=UNAVAILABLE", output)
        self.assertNotIn("private repo metadata", output)
        self.assertNotIn("secret_or_private_value", output)

    def test_known_github_message_is_classified_only_from_bounded_body(self):
        response = (b"HTTP/2.0 403 Forbidden\r\n"
                    b"x-github-request-id: DE:45\r\n\r\n"
                    b'{"message":"Resource not accessible by personal access token",'
                    b'"secret":"private-response-token"}')
        error, _, printer = self.run_api(1, response, b"gh: HTTP 403")
        self.assertEqual(str(error), "API_HTTP_403")
        output = " ".join(str(c) for c in printer.call_args_list)
        self.assertIn("REASON=PAT_PERMISSION_DENIED", output)
        self.assertNotIn("private-response-token", output)

    def test_denial_reason_distinguishes_security_policy_limits_and_unknown(self):
        for message, reason in (
                ("Resource not accessible by integration", "INTEGRATION_PERMISSION_DENIED"),
                ("Your account has been suspended.", "PLATFORM_SECURITY_DENIED"),
                ("Resource protected by organization SAML enforcement.", "SSO_AUTHORIZATION_REQUIRED"),
                ("You have exceeded a secondary rate limit.", "SECONDARY_RATE_LIMIT"),
                ("API rate limit exceeded for private-identifier.", "PRIMARY_RATE_LIMIT"),
                ("Forbidden", "UNCLASSIFIED")):
            with self.subTest(message=message):
                body = json.dumps({"message": message, "unrelated":
                    "Resource not accessible by personal access token"}).encode()
                self.assertEqual(p.api_denial_reason(b"", body), reason)
        self.assertEqual(p.api_denial_reason(
            b"gh: Resource not accessible by personal access token (HTTP 403)",
            b'{"message":"Your account is suspended."}'), "UNCLASSIFIED")
        self.assertEqual(p.api_denial_reason(
            b"warning: resource not accessible by personal access token", b"{}"), "UNCLASSIFIED")
        self.assertEqual(p.api_denial_reason(
            b"HTTP 403: Resource not accessible by personal access token"), "PAT_PERMISSION_DENIED")

    def test_permission_alternatives_are_preserved_without_receipt_injection(self):
        response = (b"HTTP/2 403 Forbidden\r\n"
                    b"x-accepted-github-permissions: pull_requests=read,contents=read; issues=read,contents=read\r\n\r\n"
                    b'{"message":"Forbidden"}')
        error, invoke, printer = self.run_api(1, response, b"gh: HTTP 404")
        self.assertEqual(str(error), "API_HTTP_403")
        self.assertEqual(invoke.call_count, 1)
        output = " ".join(str(c) for c in printer.call_args_list)
        self.assertIn("ACCEPTED_PERMISSIONS=pull_requests=read,contents=read| issues=read,contents=read", output)
        self.assertIn("REASON=UNCLASSIFIED", output)
        self.assertEqual(p.api_permissions_header({
            b"x-accepted-github-permissions": b"contents=read;SECRET=private"}), "UNAVAILABLE")

    def test_private_phase_keeps_only_transport_constructed_denial_receipt(self):
        q = dict(action="resume", project="APP07", private_ticket="9"*32, control=H)
        response = (b"HTTP/2 403 Forbidden\r\n"
                    b"x-accepted-github-permissions: contents=write\r\n"
                    b"x-github-request-id: AB:CD:12\r\n\r\n"
                    b'{"message":"Resource not accessible by personal access token",'
                    b'"private":"private-payload"}')
        completed = p.subprocess.CompletedProcess(["gh"], 1, response, b"gh: HTTP 403")
        def denied(*args):
            print("SHARED_PUBLISHER_API_DENIAL=untrusted-private-output")
            p.publisher_operation("DRAFT_DIRECT", p.API().call,
                                  "repos/llhzx2018/app-start-new/releases/123456789?private=value")
        stream = io.StringIO()
        with patch.dict(p.os.environ, {"GH_TOKEN": "synthetic-secret", "GITHUB_EVENT_PATH": "event.json"}), \
             patch.object(p.Path, "read_bytes", return_value=b"{}"), \
             patch.object(p, "context", return_value=(q, {}, 1)), \
             patch.object(p, "execute_phase", side_effect=denied), \
             patch.object(p.subprocess, "run", return_value=completed) as invoke, \
             patch.object(p.os, "umask"), p.contextlib.redirect_stdout(stream), \
             p.contextlib.redirect_stderr(stream), \
             self.assertRaisesRegex(ValueError, "^PUBLISHER_DRAFT_DIRECT_API_HTTP_403$"):
            p.cli("resume")
        output = stream.getvalue()
        self.assertEqual(output.count("SHARED_PUBLISHER_API_DENIAL="), 1)
        self.assertIn("REASON=PAT_PERMISSION_DENIED", output)
        self.assertIn("ACCEPTED_PERMISSIONS=contents=write", output)
        self.assertIn("ENDPOINT=repos/llhzx2018/app-start-new/releases/:redacted", output)
        for forbidden in ("untrusted-private-output", "123456789", "private=value",
                          "private-payload", "synthetic-secret"):
            self.assertNotIn(forbidden, output)
        self.assertEqual(invoke.call_count, 1)
        self.assertIsNone(p.PRIVATE_DENIAL_RECEIPTS.get())

    def test_upload_denial_preserves_safe_evidence_without_retry(self):
        error = p.urllib.error.HTTPError("https://uploads.github.com/private?asset=secret", 403, "Forbidden",
            {"X-Accepted-GitHub-Permissions": "contents=write"},
            io.BytesIO(b'{"message":"Your account has been suspended.","private":"private-body"}'))
        with patch.dict(p.os.environ, {"GH_TOKEN": "synthetic-secret"}), \
             patch.object(p.urllib.request, "build_opener") as opener, patch("builtins.print") as printer:
            opener.return_value.open.side_effect = error
            with self.assertRaisesRegex(ValueError, "^UPLOAD_HTTP_403$"):
                p.API().upload("llhzx2018/app-start-new", 123456789, "private-asset", b"private-zip")
        self.assertEqual(opener.return_value.open.call_count, 1)
        output = " ".join(str(c) for c in printer.call_args_list)
        self.assertIn("REASON=PLATFORM_SECURITY_DENIED", output)
        self.assertIn("ACCEPTED_PERMISSIONS=contents=write", output)
        for forbidden in ("private-asset", "private-body", "private-zip", "123456789", "synthetic-secret"):
            self.assertNotIn(forbidden, output)

    def test_success_body_and_binary_are_unchanged(self):
        obj, invoke, printer = self.run_api(
            0, b'HTTP/2.0 200 OK\r\nx-github-request-id: ABCD\r\n\r\n{"ok":true}')
        self.assertEqual(obj, {"ok": True})
        self.assertFalse(printer.called)
        self.assertIn("--include", invoke.call_args.args[0])
        data, _, _ = self.run_api(0, b"HTTP/2.0 200 OK\r\n\r\n\x00\xff", binary=True)
        self.assertEqual(data, b"\x00\xff")

    def test_job_log_uses_documented_accept_without_changing_raw_bytes(self):
        raw = b"2026-12-22T00:00:00Z MACHINE=PASS\n"
        completed = p.subprocess.CompletedProcess(["gh"], 0, b"HTTP/2 200 OK\r\n\r\n" + raw, b"")
        with patch.dict(p.os.environ, {"GH_TOKEN": "synthetic-secret"}), \
             patch.object(p.subprocess, "run", return_value=completed) as invoke:
            self.assertEqual(p.ReadOnly().call("repos/llhzx2018/dev-ui/actions/jobs/123/logs", binary=True), raw)
            self.assertEqual(invoke.call_count, 1)
            args = invoke.call_args.args[0]
            self.assertIn("Accept: application/vnd.github+json", args)
            self.assertNotIn("Accept: application/octet-stream", args)
            self.assertEqual(invoke.call_args.kwargs["env"]["GH_TOKEN"], "synthetic-secret")

    def test_release_asset_still_uses_octet_stream(self):
        raw = b"\x00\xff"
        completed = p.subprocess.CompletedProcess(["gh"], 0, b"HTTP/2 200 OK\r\n\r\n" + raw, b"")
        with patch.dict(p.os.environ, {"GH_TOKEN": "synthetic-secret"}), \
             patch.object(p.subprocess, "run", return_value=completed) as invoke:
            self.assertEqual(p.ReadOnly().call("repos/llhzx2018/dev-ui/releases/assets/123", binary=True), raw)
            self.assertIn("Accept: application/octet-stream", invoke.call_args.args[0])

    def test_job_log_media_error_and_permission_denial_fail_closed(self):
        for status, reason in ((415, "API_HTTP_415_JOB_LOG_MEDIA"), (403, "API_HTTP_403"),
                               (401, "API_HTTP_401")):
            completed = p.subprocess.CompletedProcess(["gh"], 1,
                ("HTTP/2 " + str(status) + " Error\r\n\r\n").encode() + b'{"message":"private-response"}',
                ("gh: HTTP " + str(status)).encode())
            with self.subTest(status=status), patch.dict(p.os.environ, {"GH_TOKEN": "synthetic-secret"}), \
                 patch.object(p.subprocess, "run", return_value=completed) as invoke, patch("builtins.print"), \
                 self.assertRaisesRegex(ValueError, "^" + reason + "$"):
                p.ReadOnly().call("repos/llhzx2018/dev-ui/actions/jobs/123/logs", binary=True)
            self.assertEqual(invoke.call_count, 1)

    def test_verified_job_history_uses_existing_exact_attempt_reader(self):
        raw = b"v085-retain\tUNKNOWN STEP\t2026-12-22T00:00:00Z MACHINE=PASS\n"
        with patch.dict(p.os.environ, {"GH_TOKEN": "synthetic", "GH_DEBUG": "secret"}, clear=True), \
             patch.object(p.subprocess, "run") as invoke:
            invoke.return_value = p.subprocess.CompletedProcess([], 0, raw, b"")
            result = p.ReadOnly().call("repos/llhzx2018/dev-ui/actions/jobs/123/logs",
                                       binary=True, history_run=456)
            self.assertEqual(result, raw)
            self.assertEqual(invoke.call_args.args[0], ["gh", "run", "view", "456", "--repo",
                "llhzx2018/dev-ui", "--attempt", "1", "--job", "123", "--log"])
            self.assertEqual(invoke.call_args.kwargs["env"]["GH_TOKEN"], "synthetic")
            self.assertNotIn("GH_DEBUG", invoke.call_args.kwargs["env"])
            self.assertEqual(invoke.call_count, 1)

    def test_exact_history_nonzero_and_empty_never_accept_partial_output(self):
        path = "repos/llhzx2018/dev-ui/actions/jobs/123/logs"
        for rc, out, err, reason in (
            (1, b"MACHINE=PASS", b"HTTP 200: invalid response", "API_CLI_HTTP_2XX_NONZERO"),
            (1, b"MACHINE=PASS", b"HTTP 302: redirect failed", "API_CLI_HTTP_REDIRECT_NONZERO"),
            (1, b"MACHINE=PASS", b"HTTP 403: forbidden", "API_HTTP_403"),
            (1, b"MACHINE=PASS", b"unknown failure", "DEV01_HISTORY_LOG_UNCLASSIFIED"),
            (0, b"", b"", "DEV01_HISTORY_LOG_SIZE")):
            with self.subTest(reason=reason), patch.dict(p.os.environ, {"GH_TOKEN": "synthetic"}), \
                 patch.object(p.subprocess, "run", return_value=p.subprocess.CompletedProcess([], rc, out, err)) as invoke, \
                 self.assertRaisesRegex(ValueError, "^" + reason + "$"):
                p.ReadOnly().call(path, binary=True, history_run=456)
            self.assertEqual(invoke.call_count, 1)

    def test_history_reader_scope_and_api_http_success_nonzero(self):
        with patch.object(p.subprocess, "run") as invoke:
            for path in ("repos/llhzx2018/dev-ui/releases/assets/123",
                         "repos/llhzx2018/app-cloud/actions/jobs/123/logs"):
                with self.assertRaisesRegex(ValueError, "DEV01_HISTORY_SCOPE"):
                    p.ReadOnly().call(path, binary=True, history_run=456)
            self.assertFalse(invoke.called)
        for status, reason in ((200, "API_CLI_HTTP_2XX_NONZERO"),
                               (302, "API_CLI_HTTP_REDIRECT_NONZERO")):
            error, invoke, _ = self.run_api(1, ("HTTP/2 " + str(status) + " Response\r\n\r\n{}").encode())
            self.assertEqual(str(error), reason)
            self.assertEqual(invoke.call_count, 1)

    def test_not_found_missing_preserves_read_only_behavior(self):
        completed = p.subprocess.CompletedProcess(
            ["gh"], 1, b"HTTP/1.1 404 Not Found\r\n\r\n{}",
            b"gh: HTTP 404")
        with patch.dict(p.os.environ, {"GH_TOKEN": "synthetic-secret"}), \
             patch.object(p.subprocess, "run", return_value=completed), \
             patch("builtins.print") as printer:
            self.assertIsNone(p.API().call("repos/llhzx2018/app-cloud/git/ref/tags/v2.8.15",
                                           missing=True))
            self.assertFalse(printer.called)

    def test_response_status_cannot_be_overridden_by_cli_success(self):
        path = "repos/llhzx2018/app-start-new/releases/123"
        for code in (301, 401, 403, 404, 429, 500):
            for binary in (False, True):
                frame = ("HTTP/2 " + str(code) + " Response\r\n\r\n").encode() + b'{"private":"not-a-success"}'
                completed = p.subprocess.CompletedProcess([], 0, frame, b"")
                with self.subTest(code=code, binary=binary), \
                     patch.dict(p.os.environ, {"GH_TOKEN": "synthetic-only"}), \
                     patch.object(p.subprocess, "run", return_value=completed) as invoke, \
                     patch("builtins.print") as printer, \
                     self.assertRaisesRegex(ValueError, "^API_HTTP_" + str(code) + "$"):
                    p.ReadOnly().call(path, binary=binary, missing=True)
                self.assertEqual(invoke.call_count, 1)
                self.assertIn("HTTP_SOURCE=RESPONSE_FRAME", str(printer.call_args_list))
                self.assertNotIn("not-a-success", str(printer.call_args_list))
                self.assertNotIn("/123", str(printer.call_args_list))

    def test_unframed_cli_404_is_not_missing_object_proof(self):
        completed = p.subprocess.CompletedProcess([], 1, b"", b"gh: HTTP 404")
        with patch.dict(p.os.environ, {"GH_TOKEN": "synthetic-only"}), \
             patch.object(p.subprocess, "run", return_value=completed) as invoke, \
             patch("builtins.print") as printer, \
             self.assertRaisesRegex(ValueError, "^API_HTTP_404$"):
            p.ReadOnly().call("repos/llhzx2018/app-start-new/git/ref/tags/synthetic",
                              missing=True)
        self.assertEqual(invoke.call_count, 1)
        self.assertIn("HTTP_SOURCE=CLI_REPORTED", str(printer.call_args_list))

    def test_denial_reason_matches_response_status_and_readonly_never_mutates(self):
        frame = b'HTTP/2 403 Forbidden\r\n\r\n{"message":"Forbidden"}'
        completed = p.subprocess.CompletedProcess([], 1, frame,
            b"gh: Bad credentials (HTTP 401)\nHTTP 401: Bad credentials")
        with patch.dict(p.os.environ, {"GH_TOKEN": "synthetic-only"}), \
             patch.object(p.subprocess, "run", return_value=completed) as invoke, \
             patch("builtins.print") as printer:
            reader = p.ReadOnly()
            for method in ("POST", "PATCH", "PUT", "DELETE"):
                with self.assertRaisesRegex(ValueError, "READ_ONLY_OPERATION"):
                    reader.call("repos/llhzx2018/app-start-new/releases/123", method=method)
            with self.assertRaisesRegex(ValueError, "READ_ONLY_OPERATION"):
                reader.call("repos/llhzx2018/app-start-new/releases/123", data={})
            with self.assertRaisesRegex(ValueError, "READ_ONLY_OPERATION"):
                reader.upload("synthetic", 123, "synthetic", b"")
            self.assertFalse(invoke.called)
            with self.assertRaisesRegex(ValueError, "^PUBLISHER_DRAFT_DIRECT_API_HTTP_403$"):
                p.publisher_operation("DRAFT_DIRECT", reader.call,
                                      "repos/llhzx2018/app-start-new/releases/123")
            self.assertEqual(invoke.call_count, 1)
            self.assertIn("HTTP_SOURCE=RESPONSE_FRAME", str(printer.call_args_list))
            self.assertIn("REASON=UNCLASSIFIED", str(printer.call_args_list))
            self.assertNotIn("INVALID_CREDENTIAL", str(printer.call_args_list))
        self.assertEqual(p.api_denial_reason(b"HTTP 403: Resource not accessible by integration",
                                             status="403"), "INTEGRATION_PERMISSION_DENIED")

    def test_endpoint_diagnostic_never_prints_request_queries_or_private_paths(self):
        self.assertEqual(p.api_denial_endpoint(
            "repos/llhzx2018/app-cloud/releases?token=private-value"),
            "repos/llhzx2018/app-cloud/releases")
        self.assertEqual(p.api_denial_endpoint(
            "repos/llhzx2018/app-cloud/contents/secret/prod.json?ref=private"),
            "repos/llhzx2018/app-cloud/:redacted")
        self.assertEqual(p.api_denial_endpoint("https://evil.invalid/private?token=secret"),
                         "REDACTED")



class BlobTests(unittest.TestCase):
    def test_exact_git_blob_and_wrong_identity(self):
        q=req(); a=q["assets"][0]
        class API:
            mode="100644"
            def call(self,path,**kw):
                if path.endswith("/git/trees/"+q["hold_tree"]):
                    return dict(sha=q["hold_tree"],truncated=False,tree=[
                        dict(path="private-hold",sha="2"*40,type="tree",mode="040000")])
                if path.endswith("/git/trees/"+"2"*40):
                    return dict(sha="2"*40,truncated=False,tree=[
                        dict(path=p.file_name(a),sha=a["blob"],type="blob",mode=self.mode,size=len(DATA))])
                return dict(sha=a["blob"],size=len(DATA),encoding="base64",
                            content=p.base64.b64encode(DATA).decode())
        api=API()
        self.assertEqual(p.read_blob(api,"llhzx2018/app-wp-theme",q["hold_tree"],a),DATA)
        for k,v in (("sha256","a"*64),("blob","b"*40),("bytes",len(DATA)+1)):
            with self.assertRaises(ValueError):
                p.read_blob(api,"llhzx2018/app-wp-theme",q["hold_tree"],dict(a,**{k:v}))
        api.mode="120000"
        with self.assertRaisesRegex(ValueError,"REGULAR_GIT_FILE"):
            p.read_blob(api,"llhzx2018/app-wp-theme",q["hold_tree"],a)
        with patch.object(p,"tree_entry",return_value=dict(sha=a["blob"],size=len(DATA))), \
             patch.object(api,"call",return_value=dict(sha=a["blob"],size=len(DATA),encoding="base64",
                     content=p.base64.b64encode(b"X"*len(DATA)).decode())):
            with self.assertRaisesRegex(ValueError,"GIT_BLOB_BYTES"):
                p.read_blob(api,"llhzx2018/app-wp-theme",q["hold_tree"],a)


class IntegrationAPI:
    def __init__(self, q):
        self.q = q
        self.main = q.get("integrated_source", q["source"])
        self.status = "ahead"
        self.merge_base = q["source"]
        self.ahead_by = 1
        self.behind_by = 0
        self.truncated = False
        self.before = [
            dict(path="VERSION", sha="4"*40, type="blob", mode="100644", size=7),
            dict(path="src/VERSION.txt", sha="5"*40, type="blob", mode="100644", size=7),
            dict(path="docs/authority/CURRENT.md", sha="6"*40, type="blob", mode="100644", size=20),
            dict(path="src/app.php", sha="7"*40, type="blob", mode="100644", size=100),
        ]
        self.after = self.before + [dict(path=".github/workflows/vf-native-update.yml",
            sha="8"*40, type="blob", mode="100644", size=100)]

    def call(self, path, **kw):
        if path.endswith("/git/ref/heads/main"):
            return dict(object=dict(sha=self.main))
        if "/git/commits/" in path:
            commit = path.rsplit("/", 1)[1]
            if commit == self.q["source"]:
                return dict(sha=commit, tree=dict(sha=self.q["tree"]))
            if commit == self.q.get("integrated_source", self.q["source"]):
                return dict(sha=commit, tree=dict(sha=self.q.get("integrated_tree", self.q["tree"])))
            raise AssertionError(commit)
        if "/compare/" in path:
            return dict(status=self.status, ahead_by=self.ahead_by, behind_by=self.behind_by,
                        merge_base_commit=dict(sha=self.merge_base), too_large=False)
        if "/git/trees/" in path:
            tree = path.split("/git/trees/", 1)[1].split("?", 1)[0]
            if tree == self.q["tree"]:
                return dict(sha=tree, truncated=self.truncated, tree=self.before)
            if tree == self.q.get("integrated_tree", self.q["tree"]):
                return dict(sha=tree, truncated=self.truncated, tree=self.after)
            raise AssertionError(tree)
        raise AssertionError(path)





class App101ExactReleaseTests(unittest.TestCase):
    def request(self,action="verify"):
        q=req("APP101","1.35.231")
        q.update(p.APP101_RELEASE,action=action)
        q["assets"]=[dict(path="release-inputs/v1.35.231/"+n,bytes=v[0],sha256=v[1],blob=v[2])
                     for n,v in p.APP101_RELEASE_ASSETS.items()]
        q["proofs"]=copy.deepcopy(list(p.APP101_RELEASE_PROOFS))
        if action=="issue":
            q["proofs"].append(dict(repo="SYS03",run=31,job=32,head=q["control"],attempt=1,
                                    step="Read-only verify approved Private originals and owning identity"))
        return q

    def test_exact_private_identity_and_proof_binding(self):
        for action in ("verify","issue"):
            q=self.request(action)
            self.assertEqual(p.validate(p.PREFIX+json.dumps(q),private=True),q)
            with self.assertRaisesRegex(ValueError,"APP101_PRIVATE_REQUIRED"):
                parse(q)
            ticket=dict(project="APP101",action=action,control=q["control"],private_ticket="9"*32)
            self.assertEqual(p.public_input(p.PREFIX+json.dumps(ticket)),ticket)
            with self.assertRaisesRegex(ValueError,"PRIVATE_TICKET"):
                p.public_input(p.PREFIX+json.dumps(dict(ticket,action="resume")))
            for key in ("source","tree","integrated_source","integrated_tree","hold","hold_tree"):
                with self.assertRaises(ValueError):
                    p.validate(p.PREFIX+json.dumps(dict(q,**{key:"9"*40})),private=True)
            for change in (dict(run=99),dict(job=99),dict(head="9"*40),dict(attempt=2),dict(step="wrong")):
                bad=copy.deepcopy(q); bad["proofs"][0].update(change)
                with self.assertRaises(ValueError):
                    p.validate(p.PREFIX+json.dumps(bad),private=True)
            bad=copy.deepcopy(q); bad["assets"][0]["sha256"]="9"*64
            with self.assertRaisesRegex(ValueError,"APP101_ORIGINAL_IDENTITY"):
                p.validate(p.PREFIX+json.dumps(bad),private=True)
        q=self.request("issue");q["proofs"].pop()
        with self.assertRaisesRegex(ValueError,"APP101_VERIFICATION"):
            p.validate(p.PREFIX+json.dumps(q),private=True)

    def test_exact_two_control_files_and_normal_merge(self):
        q=self.request()
        old={"VERSION":("blob","100644","a"*40,8),
             "src/functions.php":("blob","100644","b"*40,100),
             p.APP101_RELEASE_FLOW:("blob","100644","13d86a07c76cd573b56ecb48a3bf6ee71612c08d",100)}
        new={**old,p.APP101_RELEASE_FLOW:("blob","100644","e70948f165e6e0e7cb73a98d1e475a6104556279",110),
             p.APP101_RELEASE_FIXTURE:("blob","100644","1101d4fd76f9a0e4012871a1f4a8316a2559da0a",100)}
        integrated={"parents":[{"sha":p.APP101_PARENT},{"sha":q["source"]}]}
        api=IntegrationAPI(q);repo=p.profile("APP101")[0]
        with patch.object(p,"commit_tree"),patch.object(p,"tree_inventory",side_effect=[old,new,new]):
            p.app101_main_identity(api,repo,q,integrated)
        for bad in (dict(new,**{"src/functions.php":("blob","100644","f"*40,100)}),
                    dict(new,**{p.APP101_RELEASE_FIXTURE:("blob","100755","1101d4fd76f9a0e4012871a1f4a8316a2559da0a",100)})):
            with patch.object(p,"commit_tree"),patch.object(p,"tree_inventory",side_effect=[old,bad,new]),self.assertRaisesRegex(ValueError,"APP101_CONTROL_DIFF"):
                p.app101_main_identity(api,repo,q,integrated)
        with self.assertRaisesRegex(ValueError,"APP101_PRODUCT_PARENTS"):
            p.app101_main_identity(api,repo,q,{"parents":integrated["parents"][::-1]})
        api.behind_by=1
        with patch.object(p,"commit_tree"),self.assertRaisesRegex(ValueError,"ORIGINAL_SOURCE_NOT_MERGED"):
            p.app101_main_identity(api,repo,q,integrated)


class Dev03PrivateIntegrationTests(unittest.TestCase):
    def request(self, action="verify"):
        q = req("DEV03","1.2.3")
        q.update(action=action, integrated_source="2"*40, integrated_tree="3"*40)
        q["proofs"] = [
            dict(repo="OWNING",run=10,job=11,attempt=1,head="7"*40,step=p.DEV03_PRODUCT_STEP),
            dict(repo="OWNING",run=20,job=21,attempt=1,head="8"*40,step=p.DEV03_RETAIN_STEP)]
        if action=="issue":
            q["proofs"].append(dict(repo="SYS03",run=30,job=31,attempt=1,head=q["control"],
                step="Read-only verify approved Private originals and owning identity"))
        return q

    def test_ticket_and_proofs_fail_closed(self):
        for action in ("verify","issue"):
            q=self.request(action)
            body=p.PREFIX+json.dumps(q)
            self.assertEqual(p.validate(body,private=True),q)
            with self.assertRaisesRegex(ValueError,"DEV03_PRIVATE_REQUIRED"):
                p.public_input(body)
            ticket=dict(project="DEV03",action=action,control=q["control"],private_ticket="9"*32)
            self.assertEqual(p.public_input(p.PREFIX+json.dumps(ticket)),ticket)
            for bad in (dict(action="delete"),dict(source=q["source"]),dict(private_ticket="x")):
                with self.assertRaises(ValueError):
                    p.public_input(p.PREFIX+json.dumps({**ticket,**bad}))
            for bad in (dict(run=10),dict(attempt=2),dict(step="other"),dict(job=11)):
                with patch.dict(q["proofs"][1],bad),self.assertRaises(ValueError):
                    p.validate(p.PREFIX+json.dumps(q),private=True)
        q=self.request("issue")
        q["proofs"].pop()
        with self.assertRaisesRegex(ValueError,"DEV03_VERIFICATION"):
            p.validate(p.PREFIX+json.dumps(q),private=True)


    def history_fixture(self, run, control, prefix=b"publish\tUNKNOWN STEP\t", writer_contract=False):
        phases=("admit","verify","authority-recheck","recheck","issue")
        lines=[]
        for phase in phases:
            issue=phase=="issue"
            if phase == "verify" and writer_contract:
                lines.append(p.DRAFT_WRITER_CONTRACT)
            lines.append(b"SHARED_PUBLISHER_STOP=DRAFT_UNIQUENESS" if issue else
                         ("SHARED_PUBLISHER_PRIVATE_PHASE=PASS;PHASE="+phase).encode())
            lines.append(b"VF_PHASE_RECEIPT="+json.dumps(dict(control=control,identity={},lane="shared-publisher",
                          outcome="FAIL" if issue else "PASS",phase=phase,
                          reason="DRAFT_UNIQUENESS" if issue else "COMPLETED",run=str(run))).encode())
        lines.extend([b"\x1b[36;1mecho SHARED_PUBLISHER_PRIVATE_CLEANUP=PASS\x1b[0m",
                      b"SHARED_PUBLISHER_PRIVATE_CLEANUP=PASS"])
        return b"\n".join(prefix+b"2026-01-01T00:00:00."+("%07d"%i).encode()+b"Z "+v for i,v in enumerate(lines))

    def test_resume_private_schema_and_prior_issue_binding(self):
        old=self.request("issue")
        q=dict(old,action="resume",control="0"*40,resume_release_id=51,
               resume_issue=dict(run=70,job=71,head=old["control"]))
        self.assertEqual(p.validate(p.PREFIX+json.dumps(q),private=True),q)
        with self.assertRaises(ValueError):
            p.public_input(p.PREFIX+json.dumps(q))
        ticket=dict(project="DEV03",action="resume",control=q["control"],private_ticket="9"*32)
        self.assertEqual(p.public_input(p.PREFIX+json.dumps(ticket)),ticket)
        for change in (dict(resume_release_id=0),dict(resume_issue={"run":70}),
                       dict(resume_issue=dict(run=70,job=71,head=q["control"]))):
            with self.assertRaises(ValueError):
                p.validate(p.PREFIX+json.dumps({**q,**change}),private=True)
        owner=dict(id=p.OID,login=p.OWNER)
        steps=[dict(name=n,conclusion="success") for n in (
            "Bind fresh exact Owner request and reviewed protected main",
            "Read-only verify approved Private originals and owning identity",
            "Recheck live GOV and owning identity before issuance",
            "Recheck live Owner GO and trusted main immediately before write",
            "Always clean exact run-owned private staging")]
        steps.extend([dict(name="Existing isolated Publisher for exact approved original bytes",conclusion="failure"),
                      dict(name="Independently re-download all official remote assets read-only",conclusion="skipped")])
        run=dict(id=70,repository=dict(id=p.RID),head_sha=old["control"],head_branch="main",
                 path=".github/workflows/"+p.WORKFLOW,event="issue_comment",run_attempt=1,
                 status="completed",conclusion="failure",actor=owner,triggering_actor=owner,
                 display_title="VF Shared Publisher comment-99")
        ticket=dict(project="DEV03",action="issue",control=old["control"],private_ticket="8"*32)
        row=dict(id=99,user=owner,author_association="OWNER",created_at="2026-01-01T00:00:00Z",
                 updated_at="2026-01-01T00:00:00Z",body=p.PREFIX+json.dumps(ticket))
        logs=self.history_fixture(70,old["control"])
        def read(api,repo,path="",**kw):
            if path=="/actions/runs/70": return run
            if path=="/issues/comments/99": return row
            if path.startswith("/compare/"): return dict(status="ahead",behind_by=0,merge_base_commit=dict(sha=old["control"]))
            if path.endswith("/jobs?per_page=100"): return dict(total_count=1,jobs=[dict(id=71,run_id=70,name="publish",conclusion="failure",steps=steps)])
            raise AssertionError(path)
        with patch.object(p,"get",side_effect=read),patch.object(p,"dev03_history_log",side_effect=lambda *args:logs),patch.object(p,"private_request",return_value={"request":old}),patch.object(p,"dev01_prior_verify") as verify:
            self.assertIs(p.dev03_resume_prior_issue(object(),q), False)
            verify.assert_called_once_with(unittest.mock.ANY,old,project="DEV03")
            old_logs = logs
            logs = self.history_fixture(70,old["control"],writer_contract=True)
            self.assertIs(p.dev03_resume_prior_issue(object(),q), True)
            with patch.dict(run,conclusion="success"),self.assertRaisesRegex(ValueError,"DEV03_RESUME_RUN"):
                p.dev03_resume_prior_issue(object(),q)
            with patch.dict(old,hold="0"*40),self.assertRaisesRegex(ValueError,"DEV03_RESUME_IDENTITY"):
                p.dev03_resume_prior_issue(object(),q)
            with patch.dict(steps[-2],conclusion="success"),self.assertRaisesRegex(ValueError,"DEV03_RESUME_JOB"):
                p.dev03_resume_prior_issue(object(),q)
            logs=logs.replace(b"DRAFT_UNIQUENESS",b"API_HTTP_403")
            with self.assertRaisesRegex(ValueError,"DEV03_HISTORY_MARKER"):
                p.dev03_resume_prior_issue(object(),q)
            logs=old_logs+b"\npublish\tUNKNOWN STEP\t2026-01-01T00:00:01Z "+p.DRAFT_WRITER_CONTRACT
            with self.assertRaisesRegex(ValueError,"DEV03_HISTORY_ORDER"):
                p.dev03_resume_prior_issue(object(),q)


    def test_exact_history_cli_and_denial(self):
        with patch.dict(p.os.environ,{"GH_TOKEN":"synthetic","GH_DEBUG":"secret","GH_FORCE_TTY":"yes"},clear=True),patch.object(p.subprocess,"run") as run:
            run.return_value=p.subprocess.CompletedProcess([],0,b"log",b"")
            self.assertEqual(p.dev03_history_log(70,71),b"log")
            self.assertEqual(run.call_args.args[0],["gh","run","view","70","--repo",p.REPO,"--attempt","1","--job","71","--log"])
            self.assertEqual(run.call_args.kwargs["env"]["GH_TOKEN"],"synthetic")
            self.assertNotIn("GH_DEBUG",run.call_args.kwargs["env"])
            self.assertNotIn("GH_FORCE_TTY",run.call_args.kwargs["env"])
            for stderr,reason in ((b"HTTP 403: private response", "API_HTTP_403"),(b"unknown failure","DEV03_HISTORY_LOG_UNCLASSIFIED")):
                run.reset_mock()
                run.return_value=p.subprocess.CompletedProcess([],1,b"",stderr)
                with self.assertRaisesRegex(ValueError,"^"+reason+"$"):
                    p.dev03_history_log(70,71)
                self.assertEqual(run.call_count,1)

    def test_history_exact_markers_and_order(self):
        control="a"*40
        raw=self.history_fixture(70,control)
        lines=["SHARED_PUBLISHER_PRIVATE_PHASE=PASS;PHASE="+v for v in ("admit","verify","authority-recheck","recheck")]
        lines+=["SHARED_PUBLISHER_STOP=DRAFT_UNIQUENESS","SHARED_PUBLISHER_PRIVATE_CLEANUP=PASS"]
        for prefix in (b"",b"publish\tUNKNOWN STEP\t",b"publish\tRead-only verify approved Private originals and owning identity\t"):
            self.assertEqual(p.dev03_history_lines(self.history_fixture(70,control,prefix),70,control),lines)
        self.assertEqual(p.dev03_history_lines(b"\n".join(reversed(raw.splitlines())),70,control),lines)
        decorated=raw.replace(b"Z SHARED_",b"Z \x1b[32mSHARED_").replace(b"PASS\n",b"PASS\x1b[0m\n")
        self.assertEqual(p.dev03_history_lines(decorated,70,control),lines)
        caret=raw.replace(b"\x1b[36;1mecho SHARED_PUBLISHER_PRIVATE_CLEANUP=PASS\x1b[0m",
                          b"^[[36;1mecho SHARED_PUBLISHER_PRIVATE_CLEANUP=PASS^[[0m")
        self.assertNotEqual(caret,raw)
        self.assertEqual(p.dev03_history_lines(caret,70,control),lines)
        for bad_caret in (b"\n".join(caret.splitlines()[:-1]),
                          caret.replace(b"^[[36;1mecho ",b"^[[36;1mprintf "),
                          caret.replace(b"PASS^[[0m",b"PASS^[[1m"),
                          caret+b"\n"+caret.splitlines()[-2]):
            with self.assertRaisesRegex(ValueError,"DEV03_HISTORY_"):
                p.dev03_history_lines(bad_caret,70,control)
        for bad in (b"",raw+b"\n"+raw,raw.replace(b"publish\t",b"other\t"),
                    raw.replace(b"STOP=",b"STOP=wrong"),raw.replace(b"DRAFT_UNIQUENESS",b"API_HTTP_403"),
                    raw.replace(b"SHARED_PUBLISHER_STOP=",b"echo SHARED_PUBLISHER_STOP="),
                    b"\n".join(raw.splitlines()[:-1]),
                    raw.replace(b'"run": "70"',b'"run": "71"'),
                    raw.replace(control.encode(),b"b"*40),raw.replace(b'"outcome": "FAIL"',b'"outcome": "PASS"')):
            with self.assertRaisesRegex(ValueError,"DEV03_HISTORY_"):
                p.dev03_history_lines(bad,70,control)

    def test_history_marker_shape_is_finite_and_never_weakens_gate(self):
        import contextlib
        import io
        control = "a"*40
        raw = self.history_fixture(70,control)
        old = b"\x1b[36;1mecho SHARED_PUBLISHER_PRIVATE_CLEANUP=PASS\x1b[0m"
        fixed = b"echo SHARED_PUBLISHER_PRIVATE_CLEANUP=PASS"
        for wrapper, suffix, label in (
            (b"\\x1b[36;1m",b"\\x1b[0m","HEX_ESCAPE"),
            (b"\\u001b[36;1m",b"\\u001b[0m","UNICODE_ESCAPE"),
            (b"\\033[36;1m",b"\\033[0m","OCTAL_ESCAPE"),
            ("\u241b[36;1m".encode(),"\u241b[0m".encode(),"CONTROL_PICTURE"),
            (b"private-untrusted-input",b"secret-untrusted-tail","OTHER")):
            out=io.StringIO()
            with contextlib.redirect_stdout(out), self.assertRaisesRegex(ValueError,"^DEV03_HISTORY_MARKER_BODY$"):
                p.dev03_history_lines(raw.replace(old,wrapper+fixed+suffix),70,control)
            self.assertEqual(out.getvalue().strip(),
                "SHARED_PUBLISHER_HISTORY_MARKER_SHAPE=CLEANUP_ECHO;PREFIX="+label+";SUFFIX="+label)
        self.assertEqual(p.dev03_history_marker_shape(b"private-value SHARED_PUBLISHER_STOP=unknown"),
                         "STOP;POSITION=EMBEDDED")
        out=io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(len(p.dev03_history_lines(raw,70,control)),6)
        self.assertEqual(out.getvalue(),"")

    def test_resume_readonly_preflight_and_safe_diagnostics(self):
        old=self.request("issue")
        q=dict(old,action="verify",control="0"*40,resume_release_id=51,
               resume_issue=dict(run=70,job=71,head=old["control"]))
        self.assertEqual(p.validate(p.PREFIX+json.dumps(q),private=True),q)
        with self.assertRaises(ValueError):
            p.public_input(p.PREFIX+json.dumps(q))
        def fail():
            raise KeyError("PRIVATE_PATH_MUST_NOT_APPEAR")
        with self.assertRaisesRegex(ValueError,"^DEV03_RESUME_READ_HISTORY_LOG_SCHEMA$"):
            p.dev03_resume_read("HISTORY_LOG",fail)
        def deny():
            raise ValueError("API_HTTP_403")
        with self.assertRaisesRegex(ValueError,"^PUBLISHER_DRAFT_API_HTTP_403$"):
            p.dev03_resume_read("DRAFT",deny)
        def nested():
            return p.dev03_resume_read("HISTORY_LOG",fail)
        with self.assertRaisesRegex(ValueError,"^DEV03_RESUME_READ_HISTORY_LOG_SCHEMA$"):
            p.dev03_resume_read("PRIOR_ISSUE",nested)

    def test_resume_requires_visible_unique_owner_draft(self):
        q=self.request("issue")
        q.update(action="resume",resume_release_id=51)
        draft=dict(id=51,tag_name="v"+q["version"],target_commitish=q["source"],draft=True,
                   prerelease=False,author=dict(id=p.OID,login=p.OWNER),name="DEV03 v"+q["version"],
                   body=p.release_notes(q),assets=[])
        def read(api,repo,path="",**kw):
            if path.startswith("/releases/"): return draft
            if path.startswith("/git/ref/tags/"): return None
            raise AssertionError(path)
        with patch.object(p,"staged"),patch.object(p,"scope",return_value=p.profile("DEV03")[0]),patch.object(p,"main_identity"),patch.object(p,"commit_tree"),patch.object(p,"get",side_effect=read),patch.object(p,"release_inventory",return_value=[copy.deepcopy(draft)]) as inv:
            self.assertTrue(p.resume_marker(object(),q,Path("."))["draft"])
            for bad in ([],[draft,draft],[dict(draft,id=52)],[dict(draft,author={})],[dict(draft,body="wrong")]):
                inv.return_value=bad
                with self.assertRaises(ValueError):
                    p.resume_marker(object(),q,Path("."))

    def test_product_parent_and_only_reviewed_parent_workflow(self):
        q=self.request()
        repo=p.profile("DEV03")[0]
        parent="8"*40
        prior_tree="9"*40
        class API(IntegrationAPI):
            def __init__(self,q):
                super().__init__(q)
                self.before.append(dict(path=p.DEV03_WORKFLOW,sha="6"*40,type="blob",mode="100644",size=100))
                self.after=copy.deepcopy(self.before)
                self.after[-1]["sha"]="7"*40
                self.parent_rows=copy.deepcopy(self.after)
                self.parents=[dict(sha=parent),dict(sha=q["source"])]
            def call(self,path,**kw):
                if path.endswith("/git/commits/"+parent):
                    return dict(sha=parent,tree=dict(sha=prior_tree))
                if path.endswith("/compare/"+"7"*40+"..."+parent):
                    return dict(status="ahead",behind_by=0,merge_base_commit=dict(sha="7"*40))
                if path.endswith("/git/trees/"+prior_tree+"?recursive=1"):
                    return dict(sha=prior_tree,truncated=False,tree=self.parent_rows)
                row=super().call(path,**kw)
                if path.endswith("/git/commits/"+q["integrated_source"]):
                    row["parents"]=self.parents
                return row
        with patch.object(p,"text_at",return_value=("1.2.2",H)):
            p.main_identity(API(q),repo,q)
            for field,value in (("status","diverged"),("truncated",True),("main","0"*40),
                                ("parents",[dict(sha="1"*40),dict(sha=q["source"])])):
                api=API(q)
                setattr(api,field,value)
                with self.subTest(field=field),self.assertRaises(ValueError):
                    p.main_identity(api,repo,q)
            for index in (0,2,3):
                api=API(q)
                api.after[index]["sha"]="0"*40
                with self.assertRaisesRegex(ValueError,"DEV03_CONTROL_DIFF"):
                    p.main_identity(api,repo,q)
            api=API(q);api.parent_rows[-1]["sha"]="0"*40
            with self.assertRaisesRegex(ValueError,"DEV03_CONTROL_BLOB"):
                p.main_identity(api,repo,q)
            api=API(q);api.after[-1]["mode"]="100755"
            with self.assertRaisesRegex(ValueError,"DEV03_CONTROL_BLOB"):
                p.main_identity(api,repo,q)
        with patch.object(p,"text_at",return_value=(q["version"],H)),self.assertRaisesRegex(ValueError,"DEV03_PREVIOUS_VERSION"):
            p.main_identity(API(q),repo,q)

    def test_original_provenance_and_sums(self):
        q=self.request()
        specs=p.assets(q)
        receipt=dict(source_sha=q["source"],tree_sha=q["tree"],version=q["version"],
                     assets=[dict(filename=n,bytes=a["bytes"],sha256=a["sha256"])
                             for n,a in specs.items() if n.endswith(".zip")])
        sums=("\n".join(a["sha256"]+"  "+n for n,a in specs.items() if n!="SHA256SUMS")+"\n").encode()
        p.dev03_originals(q,receipt,sums)
        for field in ("source_sha","tree_sha","version","assets"):
            with patch.dict(receipt,{field:None}),self.assertRaises(ValueError):
                p.dev03_originals(q,receipt,sums)
        with self.assertRaises(ValueError):
            p.dev03_originals(q,receipt,sums+b"extra\n")


class IntegratedIdentityTests(unittest.TestCase):
    def dual(self):
        q = req("APP01")
        q["integrated_source"] = "2"*40
        q["integrated_tree"] = "3"*40
        return q

    def test_exact_main_default_remains_unchanged(self):
        q = req("APP01")
        api = IntegrationAPI(q)
        p.main_identity(api, p.profile("APP01")[0], q)

    def test_approved_merged_original_source_accepts_only_workflow_addition(self):
        q = self.dual()
        api = IntegrationAPI(q)
        p.main_identity(api, p.profile("APP01")[0], q)

    def test_app01_normal_merge_identical_tree(self):
        q = self.dual()
        q["integrated_tree"] = q["tree"]
        api = IntegrationAPI(q)
        api.after = copy.deepcopy(api.before)
        p.main_identity(api, p.profile("APP01")[0], q)
        for field, value, reason in (
            ("status", "diverged", "ORIGINAL_SOURCE_NOT_MERGED"),
            ("merge_base", "9"*40, "ORIGINAL_SOURCE_NOT_MERGED"),
            ("truncated", True, "INTEGRATION_DIFF_TRUNCATED"),
            ("main", "9"*40, "MAIN_DRIFT"),
        ):
            bad = IntegrationAPI(q)
            setattr(bad, field, value)
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, reason):
                p.main_identity(bad, p.profile("APP01")[0], q)

    def test_app03_future_patch_private_same_tree_and_exact_parent_only(self):
        q=req("APP03","2.8.16")
        repo=p.profile("APP03")[0]
        parent="8"*40
        q.update(integrated_source="2"*40,integrated_tree=q["tree"])
        q["proofs"][0]["step"]="Read-only verify approved Private originals and owning identity"
        for i,step in enumerate(("Existing FIFO and exact APP03 update acceptance",
                                "Retain only independently qualified originals via SYS03 common module")):
            q["proofs"].append(dict(repo="OWNING",run=10,job=20+i,attempt=1,head=parent,step=step))
        def validate_private(x):
            return p.validate(p.PREFIX+json.dumps(x),private=True)
        self.assertEqual(validate_private(q),q)
        self.assertEqual(validate_private(dict(q,action="resume",resume_release_id=82))["action"],"resume")
        with self.assertRaisesRegex(ValueError,"APP03_PRIVATE_REQUIRED"):
            parse(q)
        for change in (dict(run=12),dict(head="f"*40),dict(attempt=2),dict(step="other")):
            with patch.dict(q["proofs"][-1],change), self.assertRaisesRegex(ValueError,"APP03_OWNING_PROOFS"):
                validate_private(q)
        with self.assertRaisesRegex(ValueError,"APP03_VERIFICATION"):
            validate_private(dict(q,proofs=q["proofs"][1:]))
        parents=[dict(sha=parent),dict(sha=q["source"])]
        class Merged(IntegrationAPI):
            def call(self,path,**kw):
                if path.endswith("/git/commits/"+parent):
                    return dict(sha=parent,tree=dict(sha="9"*40))
                result=super().call(path,**kw)
                if path.endswith("/git/commits/"+self.q["integrated_source"]):
                    result["parents"]=parents
                return result
        api=Merged(q)
        with patch.object(p,"text_at",return_value=("2.8.15",H)):
            p.main_identity(api,repo,q)
            for change in (dict(version="2.8.15"),dict(version="2.9.0"),dict(integrated_tree="9"*40)):
                with self.assertRaisesRegex(ValueError,"INTEGRATION_MODE_NOT_ADOPTED"):
                    changed=dict(q,**change)
                    p.main_identity(Merged(changed),repo,changed)
            with patch.dict(parents[1],sha="0"*40), self.assertRaisesRegex(ValueError,"APP03_PRODUCT_PARENTS"):
                p.main_identity(api,repo,q)
            with patch.object(p,"tree_inventory",side_effect=[{},{"other":1}]), \
                    self.assertRaisesRegex(ValueError,"INTEGRATION_IDENTICAL_TREE_INVENTORY"):
                p.main_identity(api,repo,q)
            api.status="diverged"
            with self.assertRaisesRegex(ValueError,"ORIGINAL_SOURCE_NOT_MERGED"):
                p.main_identity(api,repo,q)
        with patch.object(p,"text_at",return_value=("2.8.14",H)), self.assertRaisesRegex(ValueError,"APP03_PREVIOUS_VERSION"):
            p.main_identity(api,repo,q)
        receipt=dict(source=q["source"],tree=q["tree"],version=q["version"],migration="NONE",
                     provider_authority="READ_ONLY_FIRST",historical_http_atomic=True,authorization_http=True,
                     history_reconciled=True,rollback=True,preissue_online_fixture=True,full=p.sha(DATA),update=p.sha(DATA))
        p.app03_originals(q,receipt)
        for field in receipt:
            with patch.dict(receipt,{field:None}),self.assertRaisesRegex(ValueError,"APP03_ORIGINALS"):
                p.app03_originals(q,receipt)

    def test_app01_empty_diff_distinct_tree_rejected(self):
        q = self.dual()
        api = IntegrationAPI(q)
        api.after = copy.deepcopy(api.before)
        with self.assertRaisesRegex(ValueError, "INTEGRATION_DIFF_NOT_WHITELISTED"):
            p.main_identity(api, p.profile("APP01")[0], q)

    def test_unmerged_and_diverged_sources_are_rejected(self):
        q = self.dual()
        api = IntegrationAPI(q)
        api.status = "diverged"
        with self.assertRaisesRegex(ValueError, "ORIGINAL_SOURCE_NOT_MERGED"):
            p.main_identity(api, p.profile("APP01")[0], q)
        api.status = "ahead"
        api.merge_base = "9"*40
        with self.assertRaisesRegex(ValueError, "ORIGINAL_SOURCE_NOT_MERGED"):
            p.main_identity(api, p.profile("APP01")[0], q)

    def test_product_source_diff_is_rejected(self):
        q = self.dual()
        api = IntegrationAPI(q)
        api.after = [dict(x) for x in api.after]
        row = next(x for x in api.after if x["path"] == "src/app.php")
        row["sha"] = "9"*40
        with self.assertRaisesRegex(ValueError, "INTEGRATION_DIFF_NOT_WHITELISTED"):
            p.main_identity(api, p.profile("APP01")[0], q)

    def test_version_and_authority_drift_are_rejected(self):
        q = self.dual()
        for path, reason in (("VERSION", "INTEGRATION_VERSION_DRIFT"),
                             ("docs/authority/CURRENT.md", "INTEGRATION_AUTHORITY_DRIFT")):
            api = IntegrationAPI(q)
            api.after = [dict(x) for x in api.after]
            next(x for x in api.after if x["path"] == path)["sha"] = "9"*40
            with self.assertRaisesRegex(ValueError, reason):
                p.main_identity(api, p.profile("APP01")[0], q)

    def test_diff_truncation_and_main_drift_fail_closed(self):
        q = self.dual()
        api = IntegrationAPI(q)
        api.truncated = True
        with self.assertRaisesRegex(ValueError, "INTEGRATION_DIFF_TRUNCATED"):
            p.main_identity(api, p.profile("APP01")[0], q)
        api = IntegrationAPI(q)
        api.main = "9"*40
        with self.assertRaisesRegex(ValueError, "MAIN_DRIFT"):
            p.main_identity(api, p.profile("APP01")[0], q)

    def test_unlisted_extra_diff_is_rejected(self):
        q = self.dual()
        api = IntegrationAPI(q)
        api.after.append(dict(path="tests/new_test.py", sha="9"*40, type="blob",
                              mode="100644", size=10))
        with self.assertRaisesRegex(ValueError, "INTEGRATION_DIFF_NOT_WHITELISTED"):
            p.main_identity(api, p.profile("APP01")[0], q)

    def app06_dual(self):
        q = req("APP06", "0.1.20")
        q.update(source=p.APP06_SOURCE, tree=p.APP06_TREE,
                 integrated_source="2"*40, integrated_tree=p.APP06_INTEGRATED_TREE)
        api=IntegrationAPI(q)
        api.after=copy.deepcopy(api.before)
        for path,(before,after) in p.APP06_CONTROL_DIFF.items():
            if before is not None:
                api.before.append(dict(path=path,type=before[0],mode=before[1],sha=before[2],size=before[3]))
            api.after.append(dict(path=path,type=after[0],mode=after[1],sha=after[2],size=after[3]))
        return q,api

    def test_app06_exact_final_candidate_control_diff(self):
        q,api=self.app06_dual()
        p.main_identity(api,p.profile("APP06")[0],q)
        for field,value,reason in (("status","diverged","ORIGINAL_SOURCE_NOT_MERGED"),
                ("behind_by",1,"ORIGINAL_SOURCE_NOT_MERGED"),
                ("truncated",True,"INTEGRATION_DIFF_TRUNCATED"),
                ("main","9"*40,"MAIN_DRIFT")):
            q,api=self.app06_dual()
            setattr(api,field,value)
            with self.subTest(field=field),self.assertRaisesRegex(ValueError,reason):
                p.main_identity(api,p.profile("APP06")[0],q)
        for path in p.APP06_CONTROL_DIFF:
            for field,value in (("sha","9"*40),("mode","100755"),("size",1)):
                q,api=self.app06_dual()
                row=next(x for x in api.after if x["path"]==path)
                row[field]=value
                with self.subTest(path=path,field=field),self.assertRaisesRegex(ValueError,"APP06_REVIEWED_CONTROL_DRIFT"):
                    p.main_identity(api,p.profile("APP06")[0],q)
        q,api=self.app06_dual()
        next(x for x in api.after if x["path"]=="src/app.php")["sha"]="9"*40
        with self.assertRaisesRegex(ValueError,"INTEGRATION_DIFF_NOT_WHITELISTED"):
            p.main_identity(api,p.profile("APP06")[0],q)
        q,api=self.app06_dual()
        q["version"]="0.1.21"
        with self.assertRaisesRegex(ValueError,"INTEGRATION_MODE_NOT_ADOPTED"):
            p.main_identity(api,p.profile("APP06")[0],q)

    def test_app06_future_regular_merge_uses_exact_identical_tree_only(self):
        # This is ordinary Publisher integration identity, NOT a product upgrade
        # or an authorization for any already consumed v0.1.20 request.
        repo = p.profile("APP06")[0]
        for version in ("0.1.21", "0.1.22", "0.2.0", "1.0.0"):
            q = req("APP06", version)
            q.update(integrated_source="2"*40, integrated_tree=q["tree"])
            api = IntegrationAPI(q)
            api.after = copy.deepcopy(api.before)
            with self.subTest(version=version):
                p.main_identity(api, repo, q)
                for field, value, reason in (
                    ("status", "diverged", "ORIGINAL_SOURCE_NOT_MERGED"),
                    ("behind_by", 1, "ORIGINAL_SOURCE_NOT_MERGED"),
                    ("merge_base", "9"*40, "ORIGINAL_SOURCE_NOT_MERGED"),
                    ("truncated", True, "INTEGRATION_DIFF_TRUNCATED"),
                    ("main", "9"*40, "MAIN_DRIFT"),
                ):
                    bad = IntegrationAPI(q)
                    bad.after = copy.deepcopy(bad.before)
                    setattr(bad, field, value)
                    with self.subTest(field=field), self.assertRaisesRegex(ValueError, reason):
                        p.main_identity(bad, repo, q)

        # The new ordinary rule must never re-admit v0.1.20, even when a
        # synthetic merge commit points at the exact original Tree.
        for version in ("0.1.19", "0.1.20"):
            q = req("APP06", version)
            q.update(integrated_source="2"*40, integrated_tree=q["tree"])
            api = IntegrationAPI(q)
            with self.subTest(frozen=version), self.assertRaisesRegex(
                    ValueError, "INTEGRATION_MODE_NOT_ADOPTED"):
                p.main_identity(api, repo, q)

        q = req("APP06", "0.1.21")
        q.update(integrated_source="2"*40, integrated_tree="3"*40)
        with self.assertRaisesRegex(ValueError, "INTEGRATION_MODE_NOT_ADOPTED"):
            p.main_identity(IntegrationAPI(q), repo, q)

        q["integrated_tree"] = q["tree"]
        q["reviewed_control"] = {"unexpected": "request"}
        with self.assertRaisesRegex(ValueError, "INTEGRATION_MODE_NOT_ADOPTED"):
            p.main_identity(IntegrationAPI(q), repo, q)

        # Git tree inventory inconsistency, even with the same tree SHA, is
        # rejected rather than letting any runtime/version blob drift.
        q.pop("reviewed_control")
        first = {"VERSION": ("blob", "100644", "a"*40, 7)}
        second = {"VERSION": ("blob", "100644", "b"*40, 7)}
        with patch.object(p, "tree_inventory", side_effect=[first, second]):
            with self.assertRaisesRegex(ValueError, "INTEGRATION_IDENTICAL_TREE_INVENTORY"):
                p.main_identity(IntegrationAPI(q), repo, q)

    def _wordpress_future_normal_merge_same_tree(self, project, versions, product_step, previous):
        repo = p.profile(project)[0]
        class Merged(IntegrationAPI):
            def __init__(self, q):
                super().__init__(q)
                self.parents = [{"sha":"8"*40}, {"sha":q["source"]}]
                self.after = copy.deepcopy(self.before)
            def call(self, path, **kw):
                row = super().call(path, **kw)
                if path.endswith("/git/commits/" + self.q["integrated_source"]):
                    row["parents"] = self.parents
                return row
        for version in versions:
            q = req(project, version)
            q.update(action="verify", integrated_source="2"*40, integrated_tree=q["tree"],
                     proofs=[dict(repo="OWNING",run=10,job=11,head="8"*40,attempt=1,step=product_step),
                             dict(repo="OWNING",run=10,job=12,head="8"*40,attempt=1,step=p.APP102_RETAIN_STEP)])
            self.assertEqual(p.validate(p.PREFIX+json.dumps(q), private=True), q)
            with self.assertRaisesRegex(ValueError, project+"_PRIVATE_REQUIRED"):
                parse(q)
            p.main_identity(Merged(q), repo, q)
            for field, value, reason in (
                ("status", "diverged", "ORIGINAL_SOURCE_NOT_MERGED"),
                ("behind_by", 1, "ORIGINAL_SOURCE_NOT_MERGED"),
                ("merge_base", "9"*40, "ORIGINAL_SOURCE_NOT_MERGED"),
                ("truncated", True, "INTEGRATION_DIFF_TRUNCATED"),
                ("main", "9"*40, "MAIN_DRIFT"),
                ("parents", [{"sha":"8"*40}, {"sha":"9"*40}], project+"_PRODUCT_PARENTS"),
                ("parents", [{"sha":"9"*40}, {"sha":q["source"]}], project+"_PRODUCT_PARENTS"),
                ("parents", [{"sha":q["source"]}], project+"_PRODUCT_PARENTS"),
                ("parents", [{"sha":q["source"]}, {"sha":"8"*40}], project+"_PRODUCT_PARENTS"),
            ):
                api = Merged(q)
                setattr(api, field, value)
                with self.subTest(version=version,field=field), self.assertRaisesRegex(ValueError,reason):
                    p.main_identity(api,repo,q)
        for bad, other in ((dict(q,integrated_tree="3"*40),repo),
                           (dict(q,version=previous),repo),
                           (dict(q,action="resume"),repo),
                           (dict(q,reviewed_control={"unexpected":"request"}),repo),
                           (q,"llhzx2018/other")):
            with self.assertRaisesRegex(ValueError,"INTEGRATION_MODE_NOT_ADOPTED"):
                p.main_identity(Merged(bad),other,bad)
        for change in (dict(head="9"*40),dict(run=99),dict(job=11),dict(attempt=2),dict(step="other")):
            bad=copy.deepcopy(q)
            bad["proofs"][1].update(change)
            with self.assertRaisesRegex(ValueError,project+"_OWNING_PROOFS"):
                p.main_identity(Merged(bad),repo,bad)
        with patch.object(p,"tree_inventory",side_effect=[
                {"VERSION":("blob","100644","a"*40,7)},
                {"VERSION":("blob","100644","b"*40,7)}]):
            with self.assertRaisesRegex(ValueError,"INTEGRATION_IDENTICAL_TREE_INVENTORY"):
                p.main_identity(Merged(q),repo,q)

    def test_app102_future_normal_merge_same_tree(self):
        self._wordpress_future_normal_merge_same_tree("APP102", ("1.21.1122", "1.21.1200", "2.0.0"), p.APP102_PRODUCT_STEP, "1.21.1121")

    def test_app103_future_normal_merge_same_tree(self):
        self._wordpress_future_normal_merge_same_tree("APP103", ("1.25.107", "1.25.999"), p.APP103_PRODUCT_STEP, "1.25.106")

    def test_dev02_regular_merge_preserves_exact_original_and_tree(self):
        repo = p.profile("DEV02")[0]
        class Merged(IntegrationAPI):
            def __init__(self, q):
                super().__init__(q)
                self.parents = [{"sha":"8"*40}, {"sha":q["source"]}]
                self.after = copy.deepcopy(self.before)
            def call(self, path, **kw):
                row = super().call(path, **kw)
                if path.endswith("/git/commits/" + self.q["integrated_source"]):
                    row["parents"] = self.parents
                return row
        for version in ("0.1.1", "0.1.2", "1.0.0"):
            q = req("DEV02", version)
            q.update(integrated_source="2"*40, integrated_tree=q["tree"])
            self.assertEqual(parse(q), q)
            p.main_identity(Merged(q), repo, q)
            for field, value, reason in (
                ("status", "diverged", "ORIGINAL_SOURCE_NOT_MERGED"),
                ("behind_by", 1, "ORIGINAL_SOURCE_NOT_MERGED"),
                ("merge_base", "9"*40, "ORIGINAL_SOURCE_NOT_MERGED"),
                ("truncated", True, "INTEGRATION_DIFF_TRUNCATED"),
                ("main", "9"*40, "MAIN_DRIFT"),
                ("parents", [{"sha":"8"*40}, {"sha":"9"*40}], "DEV02_PRODUCT_PARENTS"),
                ("parents", [{"sha":q["source"]}], "DEV02_PRODUCT_PARENTS"),
            ):
                api = Merged(q)
                setattr(api, field, value)
                with self.subTest(version=version, field=field), self.assertRaisesRegex(ValueError, reason):
                    p.main_identity(api, repo, q)
        with self.assertRaisesRegex(ValueError, "INTEGRATION_MODE_NOT_ADOPTED"):
            p.main_identity(Merged(q), "llhzx2018/other", q)
        different = dict(q, integrated_tree="3"*40)
        with self.assertRaisesRegex(ValueError, "INTEGRATION_MODE_NOT_ADOPTED"):
            p.main_identity(Merged(different), repo, different)
        historical = dict(q, version="0.1.0")
        with self.assertRaisesRegex(ValueError, "INTEGRATION_MODE_NOT_ADOPTED"):
            p.main_identity(Merged(historical), repo, historical)
        review = dict(q, reviewed_control={"unexpected":"request"})
        with self.assertRaisesRegex(ValueError, "INTEGRATION_MODE_NOT_ADOPTED"):
            p.main_identity(Merged(review), repo, review)
        first = {"VERSION": ("blob", "100644", "a"*40, 7)}
        second = {"VERSION": ("blob", "100644", "b"*40, 7)}
        with patch.object(p, "tree_inventory", side_effect=[first, second]):
            with self.assertRaisesRegex(ValueError, "INTEGRATION_IDENTICAL_TREE_INVENTORY"):
                p.main_identity(Merged(q), repo, q)

    def dev01_dual(self):
        q = req("DEV01", "0.8.5")
        q.update(source=p.DEV01_V085_SOURCE, tree=p.DEV01_V085_TREE,
                 integrated_source=p.DEV01_V085_CONTROL, integrated_tree=p.DEV01_V085_CONTROL_TREE)
        api = IntegrationAPI(q)
        api.after = copy.deepcopy(api.before)
        for path, (before, after) in p.DEV01_V085_CONTROL_DIFF.items():
            api.before.append(dict(path=path, type=before[0], mode=before[1], sha=before[2], size=before[3]))
            api.after.append(dict(path=path, type=after[0], mode=after[1], sha=after[2], size=after[3]))
        return q, api

    def test_dev01_frozen_release_exact_control_transition(self):
        q, api = self.dev01_dual()
        self.assertEqual(parse(q)["source"], p.DEV01_V085_SOURCE)
        p.main_identity(api, p.profile("DEV01")[0], q)

    def test_dev01_control_transition_rejects_identity_drift(self):
        for field, value in (("version", "0.8.6"), ("source", "9"*40), ("tree", "9"*40),
                             ("integrated_source", "9"*40), ("integrated_tree", "9"*40)):
            q, _ = self.dev01_dual()
            q[field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "INTEGRATION_MODE_NOT_ADOPTED"):
                p.main_identity(IntegrationAPI(q), p.profile("DEV01")[0], q)

    def test_dev01_control_transition_rejects_blob_and_scope_drift(self):
        for path in p.DEV01_V085_CONTROL_DIFF:
            for side in ("before", "after"):
                for field, value in (("sha", "9"*40), ("size", 1), ("mode", "100755")):
                    q, api = self.dev01_dual()
                    row = next(x for x in getattr(api, side) if x["path"] == path)
                    row[field] = value
                    with self.subTest(path=path, side=side, field=field), self.assertRaisesRegex(ValueError, "DEV01_REVIEWED_CONTROL_DRIFT"):
                        p.main_identity(api, p.profile("DEV01")[0], q)
        for path, reason in (("src/app.php", "INTEGRATION_DIFF_NOT_WHITELISTED"),
                             ("VERSION", "INTEGRATION_VERSION_DRIFT"),
                             ("docs/authority/CURRENT.md", "INTEGRATION_AUTHORITY_DRIFT")):
            q, api = self.dev01_dual()
            next(x for x in api.after if x["path"] == path)["sha"] = "9"*40
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, reason):
                p.main_identity(api, p.profile("DEV01")[0], q)
        q, api = self.dev01_dual()
        api.after.append(dict(path="scripts/unreviewed.py", type="blob", mode="100644", sha="9"*40, size=2))
        with self.assertRaisesRegex(ValueError, "INTEGRATION_DIFF_NOT_WHITELISTED"):
            p.main_identity(api, p.profile("DEV01")[0], q)

    def test_dev01_control_transition_requires_live_ancestry_and_full_inventory(self):
        for field, value, reason in (("status", "diverged", "ORIGINAL_SOURCE_NOT_MERGED"),
                                    ("merge_base", "9"*40, "ORIGINAL_SOURCE_NOT_MERGED"),
                                    ("behind_by", 1, "ORIGINAL_SOURCE_NOT_MERGED"),
                                    ("truncated", True, "INTEGRATION_DIFF_TRUNCATED"),
                                    ("main", "9"*40, "MAIN_DRIFT")):
            q, api = self.dev01_dual()
            setattr(api, field, value)
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, reason):
                p.main_identity(api, p.profile("DEV01")[0], q)

    def app08_dual(self):
        q = req("APP08", "0.1.5")
        q.update(source="75bf6dc2738a96bcdbc8e01b639a5445d4a72845",
                 tree="1b473da38b7b034fdc69058de30744c8a9f734aa",
                 integrated_source="d067084071a123a5d176a5e5b66417af6ab9d9bc",
                 integrated_tree="a6476c1ee219e15716c5811d1fadd85f298b6a6b")
        api = IntegrationAPI(q)
        rows = [
            (".github/workflows/vf-native-heavy.yml", "b5ef5d5432c4616c30f5cf501e957965cd283ca8", 126337, "66537655b06eb483ad6c27aa1855008c13ecd35a", 205010),
            ("scripts/p12-v014-atomic-from-full.py", "3f6be2a2754c747ac9b550290b8921c1a15c4fff", 7075, "d0963500b08617d862fb40f1130f7def68da881f", 8255),
            ("scripts/p12-v014-old-client-fixture.php", "3ec12777796cb85d8fd26a91aa6c478e117a9deb", 8574, "5e5fc307354e57ba8b918a0a4665f11c2d151dd7", 9856),
        ]
        api.after = [dict(x) for x in api.before]
        for path, before, bs, after, ass in rows:
            api.before.append(dict(path=path, type="blob", mode="100644", sha=before, size=bs))
            api.after.append(dict(path=path, type="blob", mode="100644", sha=after, size=ass))
        return q, api

    def test_app08_exact_three_control_replacements(self):
        q, api = self.app08_dual()
        p.main_identity(api, p.profile("APP08")[0], q)

    def test_app08_rejects_every_control_blob_size_mode_drift(self):
        for index in (-1, -2, -3):
            for side in ("before", "after"):
                for field, value in (("sha", "9"*40), ("size", 1), ("mode", "100755")):
                    with self.subTest(index=index, side=side, field=field):
                        q, api = self.app08_dual()
                        getattr(api, side)[index][field] = value
                        with self.assertRaisesRegex(ValueError, "APP08_REVIEWED_CONTROL_DRIFT"):
                            p.main_identity(api, p.profile("APP08")[0], q)

    def test_app08_rejects_control_addition_deletion_and_product_drift(self):
        for side in ("before", "after"):
            q, api = self.app08_dual()
            getattr(api, side).pop()
            with self.assertRaisesRegex(ValueError, "APP08_REVIEWED_CONTROL_DRIFT"):
                p.main_identity(api, p.profile("APP08")[0], q)
        for path, reason in (("src/app.php", "INTEGRATION_DIFF_NOT_WHITELISTED"),
                             ("VERSION", "INTEGRATION_VERSION_DRIFT"),
                             ("docs/authority/CURRENT.md", "INTEGRATION_AUTHORITY_DRIFT")):
            q, api = self.app08_dual()
            next(x for x in api.after if x["path"] == path)["sha"] = "9"*40
            with self.assertRaisesRegex(ValueError, reason):
                p.main_identity(api, p.profile("APP08")[0], q)
        q, api = self.app08_dual()
        api.after.append(dict(path="scripts/unreviewed.py", type="blob", mode="100644", sha="9"*40, size=2))
        with self.assertRaisesRegex(ValueError, "INTEGRATION_DIFF_NOT_WHITELISTED"):
            p.main_identity(api, p.profile("APP08")[0], q)

    def test_app08_identity_scope_and_existing_gates(self):
        for field, value in (("version", "0.1.6"), ("source", "9"*40), ("tree", "9"*40),
                             ("integrated_source", "9"*40), ("integrated_tree", "9"*40)):
            q, _ = self.app08_dual()
            q[field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "INTEGRATION_MODE_NOT_ADOPTED"):
                p.main_identity(IntegrationAPI(q), p.profile("APP08")[0], q)
        for field, value, reason in (
            ("status", "diverged", "ORIGINAL_SOURCE_NOT_MERGED"),
            ("merge_base", "9"*40, "ORIGINAL_SOURCE_NOT_MERGED"),
            ("behind_by", 1, "ORIGINAL_SOURCE_NOT_MERGED"),
            ("truncated", True, "INTEGRATION_DIFF_TRUNCATED"),
            ("main", "9"*40, "MAIN_DRIFT"),
        ):
            q, api = self.app08_dual()
            setattr(api, field, value)
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, reason):
                p.main_identity(api, p.profile("APP08")[0], q)
        q, api = self.app08_dual()
        with self.assertRaisesRegex(ValueError, "INTEGRATION_MODE_NOT_ADOPTED"):
            p.main_identity(api, p.profile("APP101")[0], q)

    def app02_dual(self):
        q = req("APP02", "2.5.132")
        q["integrated_source"] = "2"*40
        q["integrated_tree"] = "3"*40
        api = IntegrationAPI(q)
        path = ".github/workflows/maintenance-reverify.yml"
        before = dict(path=path, type="blob", mode="100644",
                      sha="ebe92c92d8f30ffcf378a603d89a1c6a91ca9627", size=1666)
        after = dict(path=path, type="blob", mode="100644",
                     sha="faf34c12a9c9582ae56313966614e29e824a5761", size=71953)
        api.after = api.before + [after]
        api.before = api.before + [before]
        return q, api

    def test_app02_ordinary_patch_does_not_require_historical_workflow_replacement(self):
        repo = p.profile("APP02")[0]
        parent = "8"*40
        class Merged(IntegrationAPI):
            def call(self, path, **kw):
                if path.endswith("/git/commits/"+parent):
                    return dict(sha=parent, tree=dict(sha="9"*40))
                row = super().call(path, **kw)
                if path.endswith("/git/commits/"+self.q["integrated_source"]):
                    row["parents"] = [dict(sha=k) for k in parents]
                return row
        for patch_number in (133, 865):
            q = req("APP02", "2.5."+str(patch_number))
            q.update(integrated_source="2"*40, integrated_tree=q["tree"])
            parents = [parent, q["source"]]
            api = Merged(q)
            with patch.object(p, "text_at", return_value=("2.5."+str(patch_number-1), H)) as version:
                p.main_identity(api, repo, q)
                version.assert_called_once_with(api, repo, "9"*40, "VERSION")
                for key, value, reason in (("main", H, "MAIN_DRIFT"), ("truncated", True, "TRUNCATED"),
                                           ("merge_base", parent, "NOT_MERGED")):
                    bad = Merged(q)
                    setattr(bad, key, value)
                    with self.assertRaisesRegex(ValueError, reason):
                        p.main_identity(bad, repo, q)
            with patch.object(p, "text_at", return_value=("2.5.131", H)), self.assertRaisesRegex(ValueError, "PREVIOUS_VERSION"):
                p.main_identity(api, repo, q)
            for parents in ([parent], [q["source"], parent], [parent, H, H], [parent, "7"*40]):
                with self.assertRaisesRegex(ValueError, "PRODUCT_PARENTS"):
                    p.main_identity(api, repo, q)
        for version in ("2.5.132", "2.6.133"):
            old = dict(q, version=version)
            with self.assertRaisesRegex(ValueError, "NOT_WHITELISTED"):
                p.main_identity(Merged(old), repo, old)

    def test_app02_reviewed_workflow_exact_replacement(self):
        q, api = self.app02_dual()
        p.main_identity(api, p.profile("APP02")[0], q)

    def test_app02_rejects_unreviewed_before_or_after_identity(self):
        for side, field, value in (
            ("before", "sha", "a"*40), ("after", "sha", "b"*40),
            ("before", "size", 1667), ("after", "size", 71954),
            ("before", "mode", "100755"), ("after", "mode", "120000"),
        ):
            with self.subTest(side=side, field=field):
                q, api = self.app02_dual()
                getattr(api, side)[-1][field] = value
                with self.assertRaisesRegex(ValueError, "APP02_REVIEWED_WORKFLOW_DRIFT"):
                    p.main_identity(api, p.profile("APP02")[0], q)

    def test_app02_rejects_addition_deletion_extra_workflow_and_product_drift(self):
        for change, reason in (
            ("addition", "APP02_REVIEWED_WORKFLOW_DRIFT"),
            ("deletion", "APP02_REVIEWED_WORKFLOW_DRIFT"),
            ("other_workflow", "INTEGRATION_DIFF_NOT_WHITELISTED"),
            ("product", "INTEGRATION_DIFF_NOT_WHITELISTED"),
            ("version", "INTEGRATION_VERSION_DRIFT"),
            ("authority", "INTEGRATION_AUTHORITY_DRIFT"),
        ):
            with self.subTest(change=change):
                q, api = self.app02_dual()
                if change == "addition":
                    api.before.pop()
                elif change == "deletion":
                    api.after.pop()
                elif change == "other_workflow":
                    api.after.append(dict(path=".github/workflows/other.yml", type="blob",
                                          mode="100644", sha="9"*40, size=1))
                else:
                    path = {"product":"src/app.php", "version":"VERSION",
                            "authority":"docs/authority/CURRENT.md"}[change]
                    api.after = [dict(x) for x in api.after]
                    next(x for x in api.after if x["path"] == path)["sha"] = "9"*40
                with self.assertRaisesRegex(ValueError, reason):
                    p.main_identity(api, p.profile("APP02")[0], q)

    def test_app02_ancestry_inventory_and_main_checks_still_required(self):
        for field, value, reason in (
            ("status", "diverged", "ORIGINAL_SOURCE_NOT_MERGED"),
            ("merge_base", "9"*40, "ORIGINAL_SOURCE_NOT_MERGED"),
            ("behind_by", 1, "ORIGINAL_SOURCE_NOT_MERGED"),
            ("truncated", True, "INTEGRATION_DIFF_TRUNCATED"),
            ("main", "9"*40, "MAIN_DRIFT"),
        ):
            with self.subTest(field=field):
                q, api = self.app02_dual()
                setattr(api, field, value)
                with self.assertRaisesRegex(ValueError, reason):
                    p.main_identity(api, p.profile("APP02")[0], q)

    def test_app02_exact_main_and_other_project_boundary_unchanged(self):
        q = req("APP02", "2.5.132")
        p.main_identity(IntegrationAPI(q), p.profile("APP02")[0], q)
        q, api = self.app02_dual()
        with self.assertRaisesRegex(ValueError, "INTEGRATION_MODE_NOT_ADOPTED"):
            p.main_identity(api, p.profile("APP01")[0], q)
        q["project"] = "APP101"
        with self.assertRaisesRegex(ValueError, "INTEGRATION_MODE_NOT_ADOPTED"):
            p.main_identity(api, p.profile("APP101")[0], q)

    def app03_dual(self):
        q = req("APP03", "2.8.14")
        q["source"] = "54a55d76881fd20b211eb847340733cf5487b84d"
        q["tree"] = "25aff07923ba0d80651c93a38a736ba945d09e66"
        q["integrated_source"] = "2"*40
        q["integrated_tree"] = "3"*40
        api = IntegrationAPI(q)
        path = ".github/workflows/ci.yml"
        before = dict(path=path, type="blob", mode="100644",
                      sha="b3a58d108f7c507e0ff75b3bd31933d5190d45f3", size=13918)
        after = dict(path=path, type="blob", mode="100644",
                     sha="fa58ce5a29e435dc70ae72783b8a1f7738773fcb", size=107942)
        arch_before = dict(path=".github/checks/code_architecture.json", type="blob", mode="100644",
                           sha="7b59323279c02e8bf94801bba78dcbd39cfaeef7", size=3013)
        arch_after = dict(path=arch_before["path"], type="blob", mode="100644",
                          sha="ad263b8387297ab69015459110f30cfd07077334", size=3014)
        api.after = api.before + [arch_after, after]
        api.before = api.before + [arch_before, before]
        return q, api

    def test_app03_exact_reviewed_replacement(self):
        q, api = self.app03_dual()
        p.main_identity(api, p.profile("APP03")[0], q)

    def test_app03_rejects_unreviewed_product_and_control_identity(self):
        for side, field, value, reason in (
            ("before", "sha", "a"*40, "APP03_REVIEWED_WORKFLOW_DRIFT"),
            ("after", "sha", "b"*40, "APP03_REVIEWED_WORKFLOW_DRIFT"),
            ("before", "size", 13919, "APP03_REVIEWED_WORKFLOW_DRIFT"),
            ("after", "size", 107943, "APP03_REVIEWED_WORKFLOW_DRIFT"),
            ("before", "mode", "100755", "APP03_REVIEWED_WORKFLOW_DRIFT"),
            ("after", "mode", "120000", "APP03_REVIEWED_WORKFLOW_DRIFT"),
        ):
            with self.subTest(side=side, field=field):
                q, api = self.app03_dual()
                getattr(api, side)[-1][field] = value
                with self.assertRaisesRegex(ValueError, reason):
                    p.main_identity(api, p.profile("APP03")[0], q)
        for field, value in (("version","2.8.15"),("source","a"*40),("tree","b"*40)):
            q, _ = self.app03_dual()
            q[field] = value
            api = IntegrationAPI(q)
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "INTEGRATION_MODE_NOT_ADOPTED"):
                p.main_identity(api, p.profile("APP03")[0], q)
        q, api = self.app03_dual()
        with self.assertRaisesRegex(ValueError, "INTEGRATION_MODE_NOT_ADOPTED"):
            p.main_identity(api, p.profile("APP02")[0], q)

    def test_app03_exact_architecture_manifest_required(self):
        for side, field, value in (
            ("before", "sha", "a"*40), ("after", "sha", "b"*40),
            ("before", "size", 3014), ("after", "size", 3015),
            ("before", "mode", "100755"), ("after", "mode", "120000"),
        ):
            with self.subTest(side=side, field=field):
                q, api = self.app03_dual()
                getattr(api, side)[-2][field] = value
                with self.assertRaisesRegex(ValueError, "APP03_REVIEWED_ARCH_DRIFT"):
                    p.main_identity(api, p.profile("APP03")[0], q)
        for change, reason in (("addition", "APP03_REVIEWED_ARCH_DRIFT"),
                               ("deletion", "APP03_REVIEWED_ARCH_DRIFT"),
                               ("unchanged", "INTEGRATION_DIFF_NOT_WHITELISTED")):
            with self.subTest(change=change):
                q, api = self.app03_dual()
                if change == "addition":
                    api.before.pop(-2)
                elif change == "deletion":
                    api.after.pop(-2)
                else:
                    api.after[-2] = dict(api.before[-2])
                with self.assertRaisesRegex(ValueError, reason):
                    p.main_identity(api, p.profile("APP03")[0], q)

    def test_app03_no_addition_deletion_or_other_diff(self):
        for change, reason in (
            ("addition", "APP03_REVIEWED_WORKFLOW_DRIFT"),
            ("deletion", "APP03_REVIEWED_WORKFLOW_DRIFT"),
            ("other_workflow", "INTEGRATION_DIFF_NOT_WHITELISTED"),
            ("product", "INTEGRATION_DIFF_NOT_WHITELISTED"),
            ("version", "INTEGRATION_VERSION_DRIFT"),
            ("authority", "INTEGRATION_AUTHORITY_DRIFT"),
        ):
            with self.subTest(change=change):
                q, api = self.app03_dual()
                if change == "addition":
                    api.before.pop()
                elif change == "deletion":
                    api.after.pop()
                elif change == "other_workflow":
                    api.after.append(dict(path=".github/workflows/other.yml", type="blob",
                                          mode="100644", sha="9"*40, size=1))
                else:
                    path = {"product":"src/app.php", "version":"VERSION",
                            "authority":"docs/authority/CURRENT.md"}[change]
                    api.after = [dict(x) for x in api.after]
                    next(x for x in api.after if x["path"] == path)["sha"] = "9"*40
                with self.assertRaisesRegex(ValueError, reason):
                    p.main_identity(api, p.profile("APP03")[0], q)

    def test_app03_ancestry_inventory_and_main_checks_preserved(self):
        for field, value, reason in (
            ("status", "diverged", "ORIGINAL_SOURCE_NOT_MERGED"),
            ("merge_base", "9"*40, "ORIGINAL_SOURCE_NOT_MERGED"),
            ("behind_by", 1, "ORIGINAL_SOURCE_NOT_MERGED"),
            ("truncated", True, "INTEGRATION_DIFF_TRUNCATED"),
            ("main", "9"*40, "MAIN_DRIFT"),
        ):
            with self.subTest(field=field):
                q, api = self.app03_dual()
                setattr(api, field, value)
                with self.assertRaisesRegex(ValueError, reason):
                    p.main_identity(api, p.profile("APP03")[0], q)
        q = req("APP03", "2.8.14")
        p.main_identity(IntegrationAPI(q), p.profile("APP03")[0], q)

    def test_original_package_blob_tampering_is_rejected(self):
        q = req("APP01")
        asset = q["assets"][0]
        class TamperedBlob:
            def call(self, path, **kw):
                if path.endswith("/git/trees/" + q["hold_tree"]):
                    return dict(sha=q["hold_tree"], truncated=False, tree=[
                        dict(path="private-hold", sha="2"*40, type="tree", mode="040000")])
                if path.endswith("/git/trees/" + "2"*40):
                    return dict(sha="2"*40, truncated=False, tree=[dict(
                        path=p.file_name(asset), sha=asset["blob"], type="blob", mode="100644", size=asset["bytes"])])
                return dict(sha=asset["blob"], size=asset["bytes"], encoding="base64",
                            content=p.base64.b64encode(b"X"*asset["bytes"]).decode())
        with self.assertRaisesRegex(ValueError, "GIT_BLOB_BYTES"):
            p.read_blob(TamperedBlob(), p.profile("APP01")[0], q["hold_tree"], asset)


class Fake:
    def __init__(self,q):
        self.q=q
        self.tag=None
        self.rel=None
        self.mutations=[]
        self.payload={}
        self.fail_upload=False
        self.empty_release_inventory_reads=0
        self.release_id=q.get("resume_release_id",42)

    def call(self,path,method="GET",data=None,missing=False,binary=False):
        repo=p.profile(self.q["project"])[0]
        prefix="repos/"+repo
        assert path.startswith(prefix)
        part=path[len(prefix):]
        if method!="GET":
            self.mutations.append((method,part))
        if part=="":
            return dict(id=p.profile(self.q["project"])[1],full_name=repo,private=True,
                        default_branch="main",permissions={"push":True})
        if part=="/git/ref/heads/main":
            return dict(object=dict(sha=self.q.get("integrated_source", self.q["source"])))
        if part.startswith("/git/commits/"):
            commit = part.rsplit("/", 1)[1]
            if commit == self.q["source"]:
                return dict(sha=commit,tree=dict(sha=self.q["tree"]))
            if commit == self.q.get("integrated_source", self.q["source"]):
                return dict(sha=commit,tree=dict(sha=self.q.get("integrated_tree", self.q["tree"])))
            raise AssertionError(commit)
        if part.startswith("/compare/"):
            return dict(status="ahead", ahead_by=1, behind_by=0,
                        merge_base_commit=dict(sha=self.q["source"]), too_large=False)
        if "/git/trees/" in part and "?recursive=1" in part:
            tree = part.split("/git/trees/", 1)[1].split("?", 1)[0]
            before = [
                dict(path="VERSION", sha="4"*40, type="blob", mode="100644", size=7),
                dict(path="src/VERSION.txt", sha="5"*40, type="blob", mode="100644", size=7),
                dict(path="docs/authority/CURRENT.md", sha="6"*40, type="blob", mode="100644", size=20),
                dict(path="src/app.php", sha="7"*40, type="blob", mode="100644", size=100),
            ]
            after = before + [dict(path=".github/workflows/vf-native-update.yml",
                sha="8"*40, type="blob", mode="100644", size=100)]
            entries = before if tree == self.q["tree"] else after
            return dict(sha=tree, truncated=False, tree=entries)
        if part.startswith("/git/matching-refs/tags/"):
            return ([{"ref":"refs/tags/"+p.release_tag(self.q),**self.tag}]
                    if self.tag is not None else [])
        if part.startswith("/git/ref/tags/"):
            return self.tag
        if part=="/git/refs" and method=="POST":
            self.tag=dict(object=dict(type="commit",sha=data["sha"]))
            return self.tag
        if part.startswith("/releases?"):
            if self.empty_release_inventory_reads:
                self.empty_release_inventory_reads -= 1
                return []
            return [copy.deepcopy(self.rel)] if self.rel else []
        if part=="/releases" and method=="POST":
            self.rel=dict(id=self.release_id,tag_name=data["tag_name"],target_commitish=data["target_commitish"],
                          name=data.get("name",""),body=data.get("body",""),draft=True,
                          prerelease=False,assets=[])
            self.empty_release_inventory_reads=1
            return copy.deepcopy(self.rel)
        if part=="/releases/"+str(self.release_id) and method=="PATCH":
            self.rel["draft"]=False
            if "body" in data:
                self.rel["body"]=data["body"]
            return copy.deepcopy(self.rel)
        if part=="/releases/"+str(self.release_id) or part.startswith("/releases/tags/"):
            return copy.deepcopy(self.rel)
        if part.startswith("/releases/assets/"):
            return self.payload[int(part.rsplit("/",1)[1])]
        raise AssertionError(part)

    def upload(self,repo,rid,name,raw):
        self.mutations.append(("UPLOAD",name))
        if self.fail_upload:
            raise ValueError("UPLOAD_HTTP_403")
        aid=len(self.payload)+100
        self.payload[aid]=raw
        a=dict(id=aid,name=name,state="uploaded",size=len(raw),digest="sha256:"+p.sha(raw))
        self.rel["assets"].append(a)
        return a


class ReviewedApp03ControlTests(unittest.TestCase):
    def test_resume_private_only_requires_exact_review_and_verify(self):
        q,_,_,_,_=self.fixture()
        q.update(action="resume",resume_release_id=812)
        with self.assertRaisesRegex(ValueError,"RESUME_VERIFICATION"):
            p.validate(p.PREFIX+json.dumps(q),private=True)
        q["proofs"].append(dict(repo="SYS03",run=23,job=24,head=H,attempt=1,
                               step="Read-only verify approved Private originals and owning identity"))
        self.assertEqual(p.validate(p.PREFIX+json.dumps(q),private=True),q)
        with self.assertRaises(ValueError):
            p.public_input(p.PREFIX+json.dumps(q))
        for change in (dict(resume_release_id=True),dict(project="APP01"),dict(reviewed_control={}),
                       dict(action="issue"),dict(resume_release_id=0)):
            with self.assertRaises(ValueError):
                p.validate(p.PREFIX+json.dumps(dict(q,**change)),private=True)

    def fixture(self):
        q = req("APP03", "9.8.7")
        q.update(integrated_source="2"*40, integrated_tree="3"*40)
        r = dict(pr=88, source="8"*40, tree="9"*40, merge="0"*40, run=12, job=13)
        proof = dict(repo="SYS03", run=12, job=13, head="1"*40, attempt=1, step=p.APP03_CONTROL_STEP)
        q.update(reviewed_control=r, proofs=[proof])
        repo, rid, _, _ = p.profile("APP03")
        base, bt = "4"*40, "5"*40
        owner = dict(id=p.OID,login=p.OWNER)
        rr = dict(id=rid, full_name=repo, private=True)
        path = ".github/workflows/ci.yml"
        newpath = ".github/checks/p04_native_hold.py"
        def entry(path, digest, size=100, mode="100644"):
            return dict(path=path,sha=digest,type="blob",mode=mode,size=size)
        b = [entry("VERSION","6"*40),entry("src/app.php","7"*40),entry(path,"a"*40)]
        original = [b[0],entry("src/app.php","b"*40),b[2]]
        ctl = b[:2]+[entry(path,"c"*40),entry(newpath,"d"*40)]
        integrated = original[:2]+ctl[2:]
        def commit(head, tree, parents=()):
            return dict(sha=head,tree=dict(sha=tree),parents=[dict(sha=x) for x in parents])
        def inventory(tree, entries):
            return dict(sha=tree,truncated=False,tree=entries)
        def compare(ancestor,status="ahead"):
            return dict(status=status,behind_by=0,ahead_by=1,merge_base_commit=dict(sha=ancestor))
        prefix = "repos/"+repo
        public = "repos/"+p.REPO
        comment_id=1234
        jobsteps = ["Admit exact Owner comment (no command or secret in request)",
                    "Verify exact APP03 control PR before checkout","Exact private source transient checkout",
                    p.APP03_CONTROL_STEP,"Remove temporary private checkout"]
        rows={
            prefix+"/git/ref/heads/main":dict(object=dict(sha=q["integrated_source"])),
            prefix+"/git/commits/"+q["source"]:commit(q["source"],q["tree"]),
            prefix+"/git/commits/"+q["integrated_source"]:commit(q["integrated_source"],q["integrated_tree"],[r["merge"],q["source"]]),
            prefix+"/git/commits/"+base:commit(base,bt),
            prefix+"/git/commits/"+r["source"]:commit(r["source"],r["tree"]),
            prefix+"/git/commits/"+r["merge"]:commit(r["merge"],r["tree"],[base,r["source"]]),
            prefix+"/compare/"+q["source"]+"..."+q["integrated_source"]:compare(q["source"]),
            prefix+"/compare/"+base+"..."+q["source"]:compare(base),
            prefix+"/compare/"+base+"..."+r["source"]:compare(base),
            prefix+"/git/trees/"+bt+"?recursive=1":inventory(bt,b),
            prefix+"/git/trees/"+q["tree"]+"?recursive=1":inventory(q["tree"],original),
            prefix+"/git/trees/"+q["integrated_tree"]+"?recursive=1":inventory(q["integrated_tree"],integrated),
            prefix+"/git/trees/"+r["tree"]+"?recursive=1":inventory(r["tree"],ctl),
            prefix+"/pulls/88":dict(number=88,state="closed",merged=True,user=owner,merged_by=owner,
                 head=dict(sha=r["source"],repo=rr),base=dict(ref="main",repo=rr),
                 merge_commit_sha=r["merge"],changed_files=2),
            prefix+"/pulls/88/files?per_page=100":[dict(filename=path,status="modified",sha="c"*40),
                 dict(filename=newpath,status="added",sha="d"*40)],
            public+"/actions/runs/12":dict(id=12,repository=dict(id=p.RID),head_sha=proof["head"],head_branch="main",
                 path=".github/workflows/shared-test-on-demand.yml",event="issue_comment",run_attempt=1,
                 status="completed",conclusion="success",actor=owner,triggering_actor=owner,
                 display_title="VF Shared comment-1234  ",created_at="2026-12-15T08:02:00Z"),
            public+"/compare/"+proof["head"]+"..."+q["control"]:compare(proof["head"],"identical"),
            public+"/issues/comments/1234":dict(id=comment_id,user=owner,author_association="OWNER",
                 created_at="2026-12-15T08:00:00Z",updated_at="2026-12-15T08:00:00Z",
                 issue_url="https://api.github.com/repos/"+p.REPO+"/issues/4475",
                 body="VFTEST_REQUEST_V1\n"+json.dumps(dict(project="P04",test_id=p.APP03_CONTROL_TEST,kind="lint",
                     privacy="PUBLIC_SAFE",profile="light",allow_public_ephemeral=False,
                     source=dict(repo=repo,sha=r["source"],tree_sha=r["tree"])))),
            public+"/actions/runs/12/attempts/1/jobs?per_page=100":dict(total_count=1,jobs=[
                dict(id=13,run_id=12,name="public-safe",conclusion="success",
                     steps=[dict(name=x,conclusion="success") for x in jobsteps])]),
        }
        class API:
            def call(self,path,**kw):
                if kw.get("method","GET") != "GET":
                    raise AssertionError("write not permitted")
                return rows[path]
        return q,API(),rows,prefix,public

    def test_split_review_keeps_git_and_proofs_live(self):
        q,api,rows,a,b=self.fixture()
        repo=p.profile("APP03")[0]
        rows[a+"/pulls/88"]["body"]="private-body"
        rows[a+"/pulls/88/files?per_page=100"][0]["patch"]="private-source"
        reader=p.App03MergeEvidence(api)
        p.main_identity(reader,repo,q)
        encoded=json.dumps(reader.records)
        self.assertNotIn("private-body",encoded)
        self.assertNotIn("private-source",encoded)
        with self.assertRaisesRegex(ValueError,"PRIVATE_REVIEW_OPERATION"):
            reader.call(a+"/pulls/88",method="POST")
        with self.assertRaisesRegex(ValueError,"READ_ONLY_OPERATION"):
            reader.upload()
        rows[a+"/pulls/88"]["changed_files"]=3
        with self.assertRaisesRegex(ValueError,"PRIVATE_REVIEW_DRIFT"):
            reader.call(a+"/pulls/88")
        del rows[a+"/pulls/88"],rows[a+"/pulls/88/files?per_page=100"]
        writer=p.App03MergeEvidence(api,json.loads(encoded))
        p.main_identity(writer,repo,q)
        with self.assertRaisesRegex(ValueError,"PRIVATE_REVIEW_RECORD"):
            writer.call(a+"/pulls/999")
        with patch.dict(rows[a+"/git/ref/heads/main"]["object"],sha=H), self.assertRaisesRegex(ValueError,"MAIN_DRIFT"):
            p.main_identity(writer,repo,q)
        with patch.dict(rows[b+"/issues/comments/1234"],updated_at="edited"), self.assertRaisesRegex(ValueError,"REVIEWED_CONTROL_COMMENT"):
            p.main_identity(writer,repo,q)
        writer.records["/pulls/88"]["merged"]=False
        with self.assertRaisesRegex(ValueError,"REVIEWED_CONTROL_PR"):
            p.main_identity(writer,repo,q)

    def test_reviewed_control_version_independent(self):
        q,api,_,_,_=self.fixture()
        self.assertEqual(parse(q),q)
        p.main_identity(api,p.profile("APP03")[0],q)
        q["version"]="2.8.15"
        q["assets"]=req("APP03","2.8.15")["assets"]
        self.assertEqual(parse(q),q)
        p.main_identity(api,p.profile("APP03")[0],q)

    def test_review_requires_exact_control_and_successful_review(self):
        for change,reason in (
            ("unmerged","REVIEWED_CONTROL_PR"),("wrong_head","REVIEWED_CONTROL_PR"),
            ("not_normal_merge","REVIEWED_CONTROL_NORMAL_MERGE"),("wrong_product_merge","REVIEWED_CONTROL_PRODUCT_MERGE"),
            ("product_drift","REVIEWED_CONTROL_DIFF"),("unreviewed_path","REVIEWED_CONTROL_DIFF"),
            ("control_blob","REVIEWED_CONTROL_BLOB"),("file_list","REVIEWED_CONTROL_PR_FILES"),
            ("bad_run","REVIEWED_CONTROL_RUN"),("edited_comment","REVIEWED_CONTROL_COMMENT"),
            ("wrong_source","REVIEWED_CONTROL_TEST_IDENTITY"),("zero_steps","REVIEWED_CONTROL_JOB"),
            ("cleanup_fail","REVIEWED_CONTROL_JOB"),("main_drift","MAIN_DRIFT"),
            ("bad_ancestry","ORIGINAL_SOURCE_NOT_MERGED"),("truncated","INTEGRATION_DIFF_TRUNCATED"),
        ):
            q,api,rows,a,b=self.fixture()
            r=q["reviewed_control"]
            pr=rows[a+"/pulls/88"]
            final=rows[a+"/git/trees/"+q["integrated_tree"]+"?recursive=1"]
            if change=="unmerged":pr["merged"]=False
            elif change=="wrong_head":pr["head"]["sha"]="e"*40
            elif change=="not_normal_merge":rows[a+"/git/commits/"+r["merge"]]["parents"].pop()
            elif change=="wrong_product_merge":rows[a+"/git/commits/"+q["integrated_source"]]["parents"].reverse()
            elif change=="product_drift":final["tree"][1]=dict(final["tree"][1],sha="e"*40)
            elif change=="unreviewed_path":final["tree"].append(dict(path=".github/workflows/other.yml",sha="e"*40,type="blob",mode="100644",size=1))
            elif change=="control_blob":final["tree"][-1]=dict(final["tree"][-1],sha="e"*40)
            elif change=="file_list":rows[a+"/pulls/88/files?per_page=100"].pop()
            elif change=="bad_run":rows[b+"/actions/runs/12"]["conclusion"]="failure"
            elif change=="edited_comment":rows[b+"/issues/comments/1234"]["updated_at"]="edited"
            elif change=="wrong_source":
                c=rows[b+"/issues/comments/1234"]
                c["body"]=c["body"].replace(r["source"],"e"*40)
            elif change=="zero_steps":rows[b+"/actions/runs/12/attempts/1/jobs?per_page=100"]["jobs"][0]["steps"]=[]
            elif change=="cleanup_fail":rows[b+"/actions/runs/12/attempts/1/jobs?per_page=100"]["jobs"][0]["steps"][-1]["conclusion"]="failure"
            elif change=="main_drift":rows[a+"/git/ref/heads/main"]["object"]["sha"]="e"*40
            elif change=="bad_ancestry":rows[a+"/compare/"+q["source"]+"..."+q["integrated_source"]]["status"]="diverged"
            elif change=="truncated":final["truncated"]=True
            with self.subTest(change=change),self.assertRaisesRegex(ValueError,reason):
                p.main_identity(api,p.profile("APP03")[0],q)

    def test_review_request_cannot_expand_scope(self):
        q,_,_,_,_=self.fixture()
        for change in (dict(project="APP02"),dict(proofs=[]),dict(reviewed_control={}),
                       dict(integrated_source=q["source"]),dict(action="resume")):
            with self.subTest(change=change),self.assertRaises(ValueError):
                parse(dict(q,**change))


    def test_app03_multiple_reviewed_control_merges(self):
        q,api,rows,a,b=self.fixture()
        first=copy.deepcopy(q["reviewed_control"])
        r=dict(pr=91,source="e"*40,tree="f"*40,merge="c"*40,run=22,job=23)
        q["reviewed_control"]=r
        proof=dict(q["proofs"][0],run=22,job=23)
        q["proofs"].append(proof)
        base="4"*40
        rows[a+"/git/commits/"+q["integrated_source"]]["parents"]=[dict(sha=r["merge"]),dict(sha=q["source"])]
        def commit(head,tree,parents=()):
            return dict(sha=head,tree=dict(sha=tree),parents=[dict(sha=x) for x in parents])
        rows[a+"/git/commits/"+r["source"]]=commit(r["source"],r["tree"])
        rows[a+"/git/commits/"+r["merge"]]=commit(r["merge"],r["tree"],[first["merge"],r["source"]])
        rows[a+"/compare/"+first["merge"]+"..."+q["source"]]=dict(status="diverged",behind_by=2,ahead_by=1,merge_base_commit=dict(sha=base))
        rows[a+"/compare/"+first["merge"]+"..."+r["source"]]=dict(status="ahead",behind_by=0,merge_base_commit=dict(sha=first["merge"]))
        inv=copy.deepcopy(rows[a+"/git/trees/"+first["tree"]+"?recursive=1"])
        inv["sha"]=r["tree"]
        inv["tree"][-1]["sha"]="e"*40
        rows[a+"/git/trees/"+r["tree"]+"?recursive=1"]=inv
        final=rows[a+"/git/trees/"+q["integrated_tree"]+"?recursive=1"]["tree"]
        final[-1]=dict(final[-1],sha="e"*40)
        pr=copy.deepcopy(rows[a+"/pulls/88"]);pr.update(number=91,merge_commit_sha=r["merge"],changed_files=1)
        pr["head"]["sha"]=r["source"]
        rows[a+"/pulls/91"]=pr
        rows[a+"/pulls/91/files?per_page=100"]=[dict(filename=inv["tree"][-1]["path"],status="modified",sha="e"*40)]
        rows[a+"/commits/"+first["merge"]+"/pulls?per_page=100"]=[dict(number=88,merge_commit_sha=first["merge"],state="closed",merged_at="2026-12-15T08:03:00Z")]
        run=copy.deepcopy(rows[b+"/actions/runs/12"]);run.update(id=22,display_title="VF Shared comment-2234")
        rows[b+"/actions/runs/22"]=run
        comment=copy.deepcopy(rows[b+"/issues/comments/1234"]);comment["id"]=2234
        comment["body"]=comment["body"].replace(first["source"],r["source"]).replace(first["tree"],r["tree"])
        rows[b+"/issues/comments/2234"]=comment
        jobs=copy.deepcopy(rows[b+"/actions/runs/12/attempts/1/jobs?per_page=100"])
        jobs["jobs"][0].update(id=23,run_id=22)
        rows[b+"/actions/runs/22/attempts/1/jobs?per_page=100"]=jobs
        self.assertEqual(parse(q),q)
        p.main_identity(api,p.profile("APP03")[0],q)
        reader=p.App03MergeEvidence(api)
        p.main_identity(reader,p.profile("APP03")[0],q)
        with patch.dict(rows,{k:None for k in rows if "/pulls" in k}):
            writer=p.App03MergeEvidence(api,copy.deepcopy(reader.records))
            p.main_identity(writer,p.profile("APP03")[0],q)
            writer.records["/pulls/88/files?per_page=100"][0]["sha"]="0"*40
            with self.assertRaisesRegex(ValueError,"REVIEWED_CONTROL_PR_BLOB"):
                p.main_identity(writer,p.profile("APP03")[0],q)
        # Missing proof for any actual reviewed normal merge fails closed.
        q["proofs"].pop(0)
        with self.assertRaisesRegex(ValueError,"REVIEWED_CONTROL_PROOF_REQUIRED"):
            p.main_identity(api,p.profile("APP03")[0],q)
        q["proofs"].insert(0,dict(proof,run=12,job=13))
        # Intermediate product mutation is forbidden even when reverted.
        middle=rows[a+"/git/trees/"+first["tree"]+"?recursive=1"]
        middle["tree"][1]=dict(middle["tree"][1],sha="1"*40)
        with self.assertRaisesRegex(ValueError,"REVIEWED_CONTROL_DIFF"):
            p.main_identity(api,p.profile("APP03")[0],q)


class Dev01ReviewedControlTests(unittest.TestCase):
    def fixture(self, count=3):
        q = req("DEV01", "0.8.5")
        q.update(source=p.DEV01_V085_SOURCE, tree=p.DEV01_V085_TREE)
        api = IntegrationAPI(q)
        for path, (original, _) in p.DEV01_V085_CONTROL_DIFF.items():
            api.before.append(dict(path=path, type=original[0], mode=original[1], sha=original[2], size=original[3]))
        repo, rid, _, _ = p.profile("DEV01")
        who = dict(login=p.OWNER, id=p.OID)
        scope = dict(id=rid, full_name=repo, private=True)
        sha = lambda n: format(n, "040x")
        previous, prior_tree, inventory = q["source"], q["tree"], copy.deepcopy(api.before)
        extra, history = {}, []
        for i in range(count):
            head, merge, tree = sha(100+i*3), sha(101+i*3), sha(102+i*3)
            number = 170+i*7
            current = copy.deepcopy(inventory)
            paths = list(p.DEV01_V085_CONTROL_DIFF)
            changed = paths if i == 0 else [paths[i % len(paths)]]
            rows = []
            for path in changed:
                row = next(z for z in current if z["path"] == path)
                row.update(sha=sha(500+i*3+paths.index(path)), size=125+i)
                rows.append(dict(filename=path, status="modified", sha=row["sha"]))
            extra.update({
                "/pulls/"+str(number): dict(number=number, state="closed", merged=True, user=who, merged_by=who,
                    head=dict(sha=head, repo=scope), base=dict(ref="main", repo=scope),
                    merge_commit_sha=merge, changed_files=len(changed)),
                "/pulls/"+str(number)+"/files?per_page=100": rows,
                "/commits/"+merge+"/pulls?per_page=100": [dict(number=number, state="closed", merged_at="2026-12-15T12:00:00Z", merge_commit_sha=merge)],
                "/git/commits/"+head: dict(sha=head, tree=dict(sha=tree)),
                "/git/commits/"+merge: dict(sha=merge, tree=dict(sha=tree), parents=[dict(sha=previous),dict(sha=head)]),
                "/compare/"+previous+"..."+head: dict(status="ahead", behind_by=0, merge_base_commit=dict(sha=previous)),
                "/git/trees/"+tree+"?recursive=1": dict(sha=tree, truncated=False, tree=current),
            })
            history.append((number, head, merge, tree, previous))
            previous, prior_tree, inventory = merge, tree, current
        q.update(integrated_source=previous, integrated_tree=prior_tree)
        api.main=q["integrated_source"]
        api.after=inventory
        api.merge_base=q["source"]
        number,head,merge,tree,_=history[-1]
        r = dict(pr=number, source=head, tree=tree, merge=merge, run=12, job=13)
        q["reviewed_control"] = r
        steps = [("v085-hold-preflight", "DEV01 bounded preflight"),
                 ("v085-package", "DEV01 bounded package"),("v085-retain", "DEV01 bounded retain")]
        q["proofs"] = [dict(repo="OWNING",run=12,job=13+i,head=merge,attempt=1,step=step)
                       for i,(_,step) in enumerate(steps)]
        jobs=[]
        for i,(name,step) in enumerate(steps):
            names=[step,"Erase only owned private control checkout"]
            if name=="v085-package": names.append("Erase exact source after failed admission")
            jobs.append(dict(id=13+i,name=name,run_id=12,conclusion="success",steps=[dict(name=x,conclusion="success") for x in names]))
        extra.update({
            "/actions/runs/12": dict(id=12,repository=dict(id=rid),head_sha=merge,head_branch="main",
               path=".github/workflows/shared-admission.yml",event="issue_comment",run_attempt=1,status="completed",
               conclusion="success",actor=who,triggering_actor=who),
            "/actions/runs/12/attempts/1/jobs?per_page=100": dict(total_count=3,jobs=jobs),
        })
        original_call=api.call
        def call(path,**kw):
            suffix=path.removeprefix("repos/"+repo)
            if suffix in extra: return extra[suffix]
            return original_call(path,**kw)
        api.call=call
        return q,api,extra,history

    def recovery_fixture(self, count=3, old_offset=2):
        q,api,extra,history=self.fixture(count)
        r=q["reviewed_control"]
        old_head,old_tree=history[-old_offset][2:4]
        r.update(job=14,original=dict(run=31,head=old_head,preflight_job=32,package_job=33))
        q["action"]="verify"
        q["proofs"]=q["proofs"][1:]
        for a in q["assets"]:
            a["path"]="release-inputs/v0.8.5/"+p.file_name(a)
        current=extra["/actions/runs/12/attempts/1/jobs?per_page=100"]
        for j in current["jobs"]:
            j.update(status="completed",runner_name="VF-P09-HyperV")
        current["jobs"][0].update(conclusion="skipped",runner_name=None,steps=[])
        prior=copy.deepcopy(extra["/actions/runs/12"])
        prior.update(id=31,head_sha=old_head,conclusion="failure")
        extra["/actions/runs/31"]=prior
        old_jobs=copy.deepcopy(current)
        for j in old_jobs["jobs"]: j["run_id"]=31
        old_jobs["jobs"][0].update(id=32,conclusion="success",runner_name="VF-P09-HyperV",
            steps=[dict(name=x,conclusion="success") for x in ("DEV01 bounded preflight","Erase only owned private control checkout")])
        old_jobs["jobs"][1].update(id=33,conclusion="failure")
        old_jobs["jobs"][1]["steps"][0]["conclusion"]="failure"
        old_jobs["jobs"][2].update(id=34,conclusion="skipped",runner_name=None,steps=[])
        extra["/actions/runs/31/attempts/1/jobs?per_page=100"]=old_jobs
        ident=lambda head,tree:"DEV01_RELEASE_SOURCE="+q["source"]+";TREE="+q["tree"]+";CONTROL="+head+";CONTROL_TREE="+tree
        def log(*lines):
            return "".join("2026-12-19T00:00:00.000Z "+line+"\n" for line in lines).encode()
        old_id=ident(old_head,old_tree)
        new_id=ident(r["merge"],r["tree"])
        cleanup="DEV01_V085_CONTROL_CLEANUP=PASS"
        extra["/actions/jobs/32/logs"]=log(old_id,cleanup,"DEV01_V085_HOLD_PREFLIGHT=PASS","DEV01_V085_PREFLIGHT=PASS")
        extra["/actions/jobs/33/logs"]=log(old_id,cleanup,
            *("DEV01_RELEASE_"+phase+"=PASS" for phase in ("BUILD","STAGE","SERIALIZE","IDENTITY","EXTRACT","BROWSER_TOOLS")),
            "DEV01_V085_BLOCKED=PHASE_EXACT_PACKAGE_BROWSER;CLASS=Blocked")
        ledger={n:{k:a[k] for k in ("bytes","sha256","blob")} for n,a in p.assets(q).items()
                if n!="STATIC_BROWSER_PROOF.json"}
        before=dict(run="12",original_run="31",source=q["source"],tree=q["tree"],control=r["merge"],control_tree=r["tree"],assets=ledger)
        extra["/actions/jobs/14/logs"]=log(new_id,cleanup,"DEV01_RECOVERY_ORIGINALS=PASS;ASSETS=7;NO_REBUILD",
            "DEV01_RELEASE_EXTRACT=PASS","DEV01_RELEASE_EXACT_PACKAGE_BROWSER=PASS",
            "DEV01_V085_ORIGINAL_SPOOL=PASS;ASSETS=8;NO_REBUILD","DEV01_V085_SOURCE_CLEANUP=PASS",
            "DEV01_V085_RECOVER=PASS","DEV01_RECOVERY_ORIGINAL_LEDGER="+json.dumps(before))
        repo,rid,_,_=p.profile("DEV01")
        retained=dict(repository=repo,repository_id=rid,ref="refs/heads/private-hold/dev01-v0.8.5",
            source=q["source"],tree=q["tree"],hold=q["hold"],hold_tree=q["hold_tree"],
            assets=sorted(q["assets"],key=lambda a:a["path"]))
        extra["/actions/jobs/15/logs"]=log(new_id,cleanup,"DEV01_V085_SPOOL_CLEANUP=PASS",
            "DEV01_V085_RECOVER-RETAIN=PASS","DEV01_V085_PRIVATE_HOLD_REMOTE_BYTES=PASS;"+json.dumps(retained))
        extra["/git/commits/"+q["hold"]]=dict(sha=q["hold"],tree=dict(sha=q["hold_tree"]),parents=[dict(sha=q["source"])])
        extra["/git/ref/heads/private-hold/dev01-v0.8.5"]=dict(ref="refs/heads/private-hold/dev01-v0.8.5",object=dict(type="commit",sha=q["hold"]))
        return q,api,extra,history

    def test_recovered_dev01_only_private_with_actual_split_proof(self):
        q,api,extra,_=self.recovery_fixture()
        with self.assertRaisesRegex(ValueError,"DEV01_RECOVERY_PRIVATE_REQUIRED"): parse(q)
        self.assertEqual(p.validate(p.PREFIX+json.dumps(q),private=True),q)
        with patch.object(api,"call",wraps=api.call) as calls:
            p.main_identity(api,p.profile("DEV01")[0],q)
            p.proof_refs(api,q,p.profile("DEV01")[0])
            p.main_identity(api,p.profile("DEV01")[0],q)
            logs=[c for c in calls.call_args_list if "/logs" in c.args[0]]
            self.assertEqual(len(logs),4)
        q["action"]="issue"
        with self.assertRaisesRegex(ValueError,"DEV01_RECOVERY_VERIFY_REQUIRED"):
            p.validate(p.PREFIX+json.dumps(q),private=True)

    def test_recovered_dev01_fails_closed_on_wrong_run_job_and_original_bytes(self):
        for case in ("wrong_actor","wrong_runner","old_success","preflight_failed","wrong_old_head",
                     "retain_failed","old_build_missing","new_build","wrong_ledger","wrong_hold",
                     "missing_browser","wrong_hold_parent","wrong_hold_ref","truncated"):
            q,api,extra,history=self.recovery_fixture()
            old=extra["/actions/runs/31"]
            old_jobs=extra["/actions/runs/31/attempts/1/jobs?per_page=100"]
            if case=="wrong_actor": old["actor"]={}
            elif case=="wrong_runner": old_jobs["jobs"][1]["runner_name"]="other"
            elif case=="old_success": old["conclusion"]="success"
            elif case=="preflight_failed": old_jobs["jobs"][0]["conclusion"]="failure"
            elif case=="wrong_old_head": q["reviewed_control"]["original"]["head"]="9"*40
            elif case=="retain_failed": extra["/actions/runs/12/attempts/1/jobs?per_page=100"]["jobs"][2]["conclusion"]="failure"
            elif case=="old_build_missing": extra["/actions/jobs/33/logs"]=extra["/actions/jobs/33/logs"].replace(b"DEV01_RELEASE_BUILD=PASS",b"NOT_PROVEN")
            elif case=="new_build": extra["/actions/jobs/14/logs"]+=b"2026-12-19T00:00:00Z DEV01_RELEASE_BUILD=PASS\n"
            elif case=="wrong_ledger": extra["/actions/jobs/14/logs"]=extra["/actions/jobs/14/logs"].replace(b'"original_run": "31"',b'"original_run": "99"')
            elif case=="wrong_hold": extra["/actions/jobs/15/logs"]=extra["/actions/jobs/15/logs"].replace(q["hold"].encode(),b"9"*40)
            elif case=="missing_browser": extra["/actions/jobs/14/logs"]=extra["/actions/jobs/14/logs"].replace(b"DEV01_RELEASE_EXACT_PACKAGE_BROWSER=PASS",b"NOT_PROVEN")
            elif case=="wrong_hold_parent": extra["/git/commits/"+q["hold"]]["parents"]=[]
            elif case=="wrong_hold_ref": extra["/git/ref/heads/private-hold/dev01-v0.8.5"]["object"]["sha"]="9"*40
            elif case=="truncated": old_jobs["total_count"]=101
            with self.subTest(case=case),self.assertRaises(ValueError):
                p.main_identity(api,p.profile("DEV01")[0],q)

    def separate_retention_fixture(self):
        q, api, extra, history = self.recovery_fixture(count=4, old_offset=4)
        r = q["reviewed_control"]
        package_head, package_tree = history[-3][2:4]
        readback_head, readback_tree = history[-2][2:4]
        r.update(job=15, retention_recovery=dict(package_run=41, package_job=42, package_head=package_head,
                                                failed_retain_job=43, readback_run=51, readback_job=52,
                                                readback_head=readback_head))
        q["proofs"] = [dict(repo="OWNING", run=51, job=52, head=readback_head, attempt=1, step="DEV01 bounded retain"),
                       dict(repo="OWNING", run=12, job=15, head=r["merge"], attempt=1, step="DEV01 bounded retain")]
        current = extra["/actions/runs/12/attempts/1/jobs?per_page=100"]
        package = copy.deepcopy(current)
        for job in package["jobs"]:
            job["run_id"] = 41
        package["jobs"][1].update(id=42)
        package["jobs"][2].update(id=43, conclusion="failure")
        package["jobs"][2]["steps"][0]["conclusion"] = "failure"
        extra["/actions/runs/41"] = dict(extra["/actions/runs/12"], id=41, head_sha=package_head, conclusion="failure")
        extra["/actions/runs/41/attempts/1/jobs?per_page=100"] = package
        current["jobs"][1].update(conclusion="skipped", runner_name=None, steps=[])
        readback = copy.deepcopy(current)
        for job in readback["jobs"]:
            job["run_id"] = 51
        readback["jobs"][2].update(id=52)
        extra["/actions/runs/51"] = dict(extra["/actions/runs/12"], id=51, head_sha=readback_head)
        extra["/actions/runs/51/attempts/1/jobs?per_page=100"] = readback
        ident = lambda head, tree: "DEV01_RELEASE_SOURCE=" + q["source"] + ";TREE=" + q["tree"] + ";CONTROL=" + head + ";CONTROL_TREE=" + tree
        def log(*lines):
            return "".join("2026-12-19T00:00:00.000Z " + line + "\n" for line in lines).encode()
        cleanup = "DEV01_V085_CONTROL_CLEANUP=PASS"
        full = {n: {k: a[k] for k in ("bytes", "sha256", "blob")} for n, a in p.assets(q).items()}
        before = dict(run="41", original_run="31", source=q["source"], tree=q["tree"], control=package_head,
                      control_tree=package_tree, assets={n: v for n, v in full.items() if n != "STATIC_BROWSER_PROOF.json"})
        ledger = "DEV01_HOLD_READBACK_ORIGINAL_LEDGER=" + json.dumps(dict(run="41", source=q["source"], tree=q["tree"], assets=full))
        extra["/actions/jobs/42/logs"] = log(ident(package_head, package_tree), cleanup,
            "DEV01_RECOVERY_ORIGINALS=PASS;ASSETS=7;NO_REBUILD", "DEV01_RELEASE_EXTRACT=PASS", "DEV01_RELEASE_EXACT_PACKAGE_BROWSER=PASS",
            "DEV01_V085_ORIGINAL_SPOOL=PASS;ASSETS=8;NO_REBUILD", "DEV01_V085_SOURCE_CLEANUP=PASS", "DEV01_V085_RECOVER=PASS",
            "DEV01_RECOVERY_ORIGINAL_LEDGER=" + json.dumps(before))
        extra["/actions/jobs/43/logs"] = log(ident(package_head, package_tree), cleanup, "DEV01_V085_BLOCKED=HOLD_GIT_PUSH;CLASS=ValueError")
        extra["/actions/jobs/52/logs"] = log(ident(readback_head, readback_tree), cleanup, ledger,
            "DEV01_HOLD_ROUTE_QUALIFICATION=PASS;DRY_RUN_ONLY;PRIOR_PUSH_CAUSE=NOT_PROVEN;NO_WRITE;ORIGINAL_SPOOL_PRESERVED",
            "DEV01_V085_HOLD_READBACK=PASS")
        repo, rid, _, _ = p.profile("DEV01")
        retained = dict(repository=repo, repository_id=rid, ref="refs/heads/private-hold/dev01-v0.8.5", source=q["source"], tree=q["tree"],
                        hold=q["hold"], hold_tree=q["hold_tree"], assets=sorted(q["assets"], key=lambda a: a["path"]))
        extra["/actions/jobs/15/logs"] = log(ident(r["merge"], r["tree"]), cleanup, ledger,
            "DEV01_HOLD_PROXY_INHERITANCE=PASS;APPROVED_PUBLIC_MODULE;NO_CONFIG_CHANGE", "DEV01_V085_HOLD_WRITE=PASS;ORIGINAL_SPOOL_PRESERVED",
            "DEV01_V085_HOLD_READBACK=PASS", "DEV01_V085_PRIVATE_HOLD_REMOTE_BYTES=PASS;" + json.dumps(retained))
        return q, api, extra, history

    def test_separate_dev01_retention_preserves_all_actual_phases(self):
        q, api, _, _ = self.separate_retention_fixture()
        with self.assertRaisesRegex(ValueError, "DEV01_RECOVERY_PRIVATE_REQUIRED"):
            parse(q)
        self.assertEqual(p.validate(p.PREFIX + json.dumps(q), private=True), q)
        with patch.object(api, "call", wraps=api.call) as calls:
            p.main_identity(api, p.profile("DEV01")[0], q)
            p.proof_refs(api, q, p.profile("DEV01")[0])
            p.main_identity(api, p.profile("DEV01")[0], q)
            self.assertEqual(len([c for c in calls.call_args_list if "/logs" in c.args[0]]), 6)
        q["action"] = "issue"
        with self.assertRaisesRegex(ValueError, "DEV01_RECOVERY_VERIFY_REQUIRED"):
            p.validate(p.PREFIX + json.dumps(q), private=True)

    def test_separate_dev01_cli_display_prefix_does_not_replace_proof(self):
        q, api, extra, _ = self.separate_retention_fixture()
        names = {"32": "v085-hold-preflight", "33": "v085-package", "42": "v085-package",
                 "43": "v085-retain", "52": "v085-retain", "15": "v085-retain"}
        for job, name in names.items():
            key = "/actions/jobs/" + job + "/logs"
            extra[key] = b"".join((name + "\tUNKNOWN STEP\t").encode() + line
                                  for line in extra[key].splitlines(keepends=True))
        with patch.object(api, "call", wraps=api.call) as calls:
            p.main_identity(api, p.profile("DEV01")[0], q)
            p.main_identity(api, p.profile("DEV01")[0], q)
            actual = {int(c.args[0].split("/")[-2]): c.kwargs["history_run"]
                      for c in calls.call_args_list if "/logs" in c.args[0]}
            self.assertEqual(actual, {32: 31, 33: 31, 42: 41, 43: 41, 52: 51, 15: 12})
        # A successful transport or shell echo is not a successful proof.
        q, api, extra, _ = self.separate_retention_fixture()
        key = "/actions/jobs/15/logs"
        extra[key] = extra[key].replace(b"DEV01_V085_HOLD_WRITE=PASS", b"echo DEV01_V085_HOLD_WRITE=PASS")
        with self.assertRaises(ValueError):
            p.main_identity(api, p.profile("DEV01")[0], q)

    def test_shared_dev01_draft_history_and_schema(self):
        q, _, _, _ = self.separate_retention_fixture()
        old_control = q["control"]
        q["action"] = "issue"
        q["proofs"].append(dict(repo="SYS03", run=70, job=71, head=old_control, attempt=1,
            step="Read-only verify approved Private originals and owning identity"))
        old = copy.deepcopy(q)
        q.update(action="resume", control="0"*40, resume_release_id=812,
                 resume_issue=dict(run=80, job=81, head=old_control))
        self.assertEqual(p.validate(p.PREFIX + json.dumps(q), private=True), q)
        with self.assertRaises(ValueError):
            p.public_input(p.PREFIX + json.dumps(q))
        ticket = dict(project="DEV01", action="resume", control=q["control"], private_ticket="9"*32)
        self.assertEqual(p.public_input(p.PREFIX + json.dumps(ticket)), ticket)
        for bad in (dict(resume_release_id=0), dict(resume_issue=dict(run=80, job=81, head=q["control"]))):
            with self.assertRaises(ValueError):
                p.validate(p.PREFIX + json.dumps({**q, **bad}), private=True)
        with patch.dict(q["proofs"][-1], head=q["control"]), self.assertRaises(ValueError):
            p.validate(p.PREFIX + json.dumps(q), private=True)
        owner = dict(id=p.OID, login=p.OWNER)
        steps = [dict(name=n, conclusion="success") for n in (
            "Bind fresh exact Owner request and reviewed protected main",
            "Read-only verify approved Private originals and owning identity",
            "Recheck live GOV and owning identity before issuance",
            "Recheck live Owner GO and trusted main immediately before write",
            "Always clean exact run-owned private staging")]
        steps.extend([dict(name="Existing isolated Publisher for exact approved original bytes", conclusion="failure"),
                      dict(name="Independently re-download all official remote assets read-only", conclusion="skipped")])
        run = dict(id=80, repository=dict(id=p.RID), head_sha=old_control, head_branch="main",
                   path=".github/workflows/"+p.WORKFLOW, event="issue_comment", run_attempt=1,
                   status="completed", conclusion="failure", actor=owner, triggering_actor=owner,
                   display_title="VF Shared Publisher comment-99")
        row = dict(id=99, user=owner, author_association="OWNER", created_at="2026-01-01T00:00:00Z",
                   updated_at="2026-01-01T00:00:00Z", body=p.PREFIX+json.dumps(
                       dict(ticket, action="issue", control=old_control)))
        logs = Dev03PrivateIntegrationTests.history_fixture(self, 80, old_control)
        def read(api, repo, path="", **kw):
            if path == "/actions/runs/80": return run
            if path == "/issues/comments/99": return row
            if path.startswith("/compare/"): return dict(status="ahead", behind_by=0, merge_base_commit=dict(sha=old_control))
            if path.endswith("/jobs?per_page=100"): return dict(total_count=1, jobs=[
                dict(id=81, run_id=80, name="publish", conclusion="failure", steps=steps)])
            raise AssertionError(path)
        with patch.object(p,"get",side_effect=read), patch.object(p,"dev03_history_log",side_effect=lambda *args:logs), \
             patch.object(p,"private_request",return_value={"request":old}), patch.object(p,"dev01_prior_verify") as verify:
            p.private_resume_prior_issue(object(), q)
            verify.assert_called_once_with(unittest.mock.ANY, old, project="DEV01")
            with patch.dict(old, hold="f"*40), self.assertRaisesRegex(ValueError,"DEV03_RESUME_IDENTITY"):
                p.private_resume_prior_issue(object(),q)
            logs = logs.replace(b"DRAFT_UNIQUENESS",b"API_HTTP_403")
            with self.assertRaisesRegex(ValueError,"DEV03_HISTORY_"):
                p.private_resume_prior_issue(object(),q)

    def test_shared_strict_draft_inventory_for_both_profiles(self):
        q, _, _, _ = self.separate_retention_fixture()
        other = Dev03PrivateIntegrationTests.request(self, "issue")
        for request in (q, other):
            tag = "v" + request["version"]
            repo = p.profile(request["project"])[0]
            draft = dict(id=812, tag_name=tag, target_commitish=request["source"], draft=True, prerelease=False,
                         author=dict(id=p.OID,login=p.OWNER), name=request["project"]+" "+tag,
                         body=p.release_notes(request), assets=[])
            with patch.object(p,"get",return_value=draft), patch.object(p,"release_inventory",return_value=[copy.deepcopy(draft)]) as inv:
                p.sole_draft(object(),repo,tag,812,request["source"],request=request)
                for rows in ([], [draft,draft], [dict(draft,id=813)], [dict(draft,author={})], [dict(draft,body="wrong")]):
                    inv.return_value = rows
                    with self.assertRaises(ValueError):
                        p.sole_draft(object(),repo,tag,812,request["source"],request=request)
                with self.assertRaises(ValueError):
                    p.sole_draft(object(),repo,tag,812,request["source"],allow_unlisted=True,request=request)

    def test_separate_dev01_retention_rejects_unproved_recovery(self):
        for case in ("duplicate_run", "duplicate_job", "wrong_history", "package_run_success", "failed_retain_success",
                     "package_skipped", "readback_failed", "readback_package_ran", "missing_failed_push", "dry_run_missing",
                     "dry_run_mutated", "readback_ledger_drift", "write_ledger_drift", "missing_proxy", "missing_write", "new_build",
                     "missing_remote_receipt", "wrong_hold", "proof_drift", "extra_owning_proof"):
            q, api, extra, history = self.separate_retention_fixture()
            z = q["reviewed_control"]["retention_recovery"]
            if case == "duplicate_run": z["readback_run"] = z["package_run"]
            elif case == "duplicate_job": z["readback_job"] = z["failed_retain_job"]
            elif case == "wrong_history": z["readback_head"], z["package_head"] = z["package_head"], z["readback_head"]
            elif case == "package_run_success": extra["/actions/runs/41"]["conclusion"] = "success"
            elif case == "failed_retain_success": extra["/actions/runs/41/attempts/1/jobs?per_page=100"]["jobs"][2]["conclusion"] = "success"
            elif case == "package_skipped": extra["/actions/runs/41/attempts/1/jobs?per_page=100"]["jobs"][1]["conclusion"] = "skipped"
            elif case == "readback_failed": extra["/actions/runs/51"]["conclusion"] = "failure"
            elif case == "readback_package_ran": extra["/actions/runs/51/attempts/1/jobs?per_page=100"]["jobs"][1]["conclusion"] = "success"
            elif case == "missing_failed_push": extra["/actions/jobs/43/logs"] = extra["/actions/jobs/43/logs"].replace(b"HOLD_GIT_PUSH", b"OTHER")
            elif case == "dry_run_missing": extra["/actions/jobs/52/logs"] = extra["/actions/jobs/52/logs"].replace(b"DRY_RUN_ONLY", b"OTHER")
            elif case == "dry_run_mutated": extra["/actions/jobs/52/logs"] += b"2026-12-19T00:00:00Z DEV01_V085_HOLD_WRITE=PASS\n"
            elif case == "readback_ledger_drift": extra["/actions/jobs/52/logs"] = extra["/actions/jobs/52/logs"].replace(b'"run": "41"', b'"run": "99"')
            elif case == "write_ledger_drift": extra["/actions/jobs/15/logs"] = extra["/actions/jobs/15/logs"].replace(b'"run": "41"', b'"run": "99"')
            elif case == "missing_proxy": extra["/actions/jobs/15/logs"] = extra["/actions/jobs/15/logs"].replace(b"DEV01_HOLD_PROXY_INHERITANCE=PASS", b"NOT_PROVEN")
            elif case == "missing_write": extra["/actions/jobs/15/logs"] = extra["/actions/jobs/15/logs"].replace(b"DEV01_V085_HOLD_WRITE=PASS", b"NOT_PROVEN")
            elif case == "new_build": extra["/actions/jobs/15/logs"] += b"2026-12-19T00:00:00Z DEV01_RELEASE_BUILD=PASS\n"
            elif case == "missing_remote_receipt": extra["/actions/jobs/15/logs"] = extra["/actions/jobs/15/logs"].replace(b"DEV01_V085_PRIVATE_HOLD_REMOTE_BYTES=PASS;", b"NOT_PROVEN;")
            elif case == "wrong_hold": extra["/actions/jobs/15/logs"] = extra["/actions/jobs/15/logs"].replace(q["hold"].encode(), b"9"*40)
            elif case == "proof_drift": q["proofs"][0]["job"] = 99
            elif case == "extra_owning_proof": q["proofs"].append(dict(q["proofs"][0], job=99))
            with self.subTest(case=case), self.assertRaises(ValueError):
                p.validate(p.PREFIX + json.dumps(q), private=True)
                p.main_identity(api, p.profile("DEV01")[0], q)

    def test_recovered_dev01_private_verify_is_exact_before_issue(self):
        q,api,extra,_=self.recovery_fixture()
        repo,rid,_,_=p.profile("DEV01")
        r=q["reviewed_control"]
        who={"id":p.OID,"login":p.OWNER}
        verified=copy.deepcopy(q)
        # Historical verify-only requests remain immutable evidence even
        # beyond the fresh GO window; they do not themselves permit issuance.
        now="2026-12-19T00:30:00Z"
        verify_ticket=dict(action="verify",project="DEV01",control=q["control"],private_ticket="7"*32)
        comment=dict(id=99,user=who,author_association="OWNER",created_at=now,updated_at=now,
                     body=p.PREFIX+json.dumps(verify_ticket))
        private=dict(id=100,user=who,author_association="OWNER",
                     created_at="2026-12-19T00:20:00Z",updated_at="2026-12-19T00:20:00Z",
                     issue_url="https://api.github.com/repos/"+repo+"/issues/"+str(r["pr"]),
                     body="VF-S03-PRIVATE-V1 "+"7"*32+"\n"+p.PREFIX+json.dumps(verified))
        rr=dict(id=rid,full_name=repo,private=True,default_branch="main")
        public_run=dict(id=50,repository=dict(id=p.RID),head_sha=q["control"],head_branch="main",
                        path=".github/workflows/"+p.WORKFLOW,event="issue_comment",run_attempt=1,
                        status="completed",conclusion="success",actor=who,triggering_actor=who,
                        display_title="VF Shared Publisher comment-99")
        route="repos/"+repo
        public="repos/"+p.REPO
        get_rows={
            route:rr,route+"/git/ref/heads/main":dict(object=dict(sha=r["merge"])),
            route+"/commits/"+r["merge"]+"/pulls?per_page=100":[dict(
                number=r["pr"],merge_commit_sha=r["merge"],state="closed",base=dict(ref="main"),user=who)],
            route+"/pulls/"+str(r["pr"]):dict(number=r["pr"],merged=True,merge_commit_sha=r["merge"],
                merged_by=who,user=who,head=dict(sha=r["source"],repo=rr),base=dict(ref="main",repo=rr)),
            route+"/issues/"+str(r["pr"])+"/comments?per_page=100":[private],
            route+"/issues/comments/100":private,
            public+"/actions/runs/50":public_run,public+"/issues/comments/99":comment,
        }
        class Fake:
            def call(self,path,**kw): return get_rows[path]
        proof=dict(repo="SYS03",run=50,job=51,head=q["control"],attempt=1,
                   step="Read-only verify approved Private originals and owning identity")
        issue=dict(q,action="issue",proofs=q["proofs"]+[proof])
        self.assertEqual(p.validate(p.PREFIX+json.dumps(issue),private=True),issue)
        p.dev01_prior_verify(Fake(),issue)
        for change in ("wrong_run","different_assets","edited_ticket","not_verify","wrong_project","wrong_pr"):
            with self.subTest(change=change):
                before=copy.deepcopy(get_rows)
                if change=="wrong_run": get_rows[public+"/actions/runs/50"]["run_attempt"]=2
                elif change=="different_assets":
                    wrong=copy.deepcopy(verified);wrong["assets"][0]["sha256"]="0"*64
                    get_rows[route+"/issues/comments/100"]["body"]="VF-S03-PRIVATE-V1 "+"7"*32+"\n"+p.PREFIX+json.dumps(wrong)
                elif change=="edited_ticket": get_rows[public+"/issues/comments/99"]["updated_at"]="edited"
                elif change=="not_verify": get_rows[public+"/issues/comments/99"]["body"]=p.PREFIX+json.dumps(dict(verify_ticket,action="issue"))
                elif change=="wrong_project": get_rows[public+"/issues/comments/99"]["body"]=p.PREFIX+json.dumps(dict(verify_ticket,project="APP03"))
                elif change=="wrong_pr": get_rows[route+"/pulls/"+str(r["pr"])]["head"]["sha"]="9"*40
                with self.assertRaises(ValueError): p.dev01_prior_verify(Fake(),issue)
                get_rows.clear();get_rows.update(before)

    def test_recovered_dev01_browser_report_keeps_five_exact_combinations(self):
        q,_,_,_=self.recovery_fixture()
        proof=[dict(engine=e,width=w,home_status=200,refresh_status=304,page_errors=0,
                    external_requests=0,overflow=False,prototypes=7,webkit_resize_observer_notification_count=0)
               for e,w in (("chromium",390),("chromium",768),("chromium",1440),("firefox",1440),("webkit",1440))]
        report=dict(schema="vf.ui.static-package-browser-proof/2",origin="http://ui.lanlihong.com:4174",
                    version="0.8.5",proof=proof)
        p.dev01_recovered_browser_report(q,report)
        for change in (dict(width=1280),dict(page_errors=1),dict(external_requests=1),dict(overflow=True),
                       dict(prototypes=6),dict(webkit_resize_observer_notification_count=1),dict(width=True)):
            bad=copy.deepcopy(report);bad["proof"][0].update(change)
            with self.subTest(change=change),self.assertRaisesRegex(ValueError,"DEV01_RECOVERY_BROWSER_REPORT"):
                p.dev01_recovered_browser_report(q,bad)
        with self.assertRaises(ValueError):
            p.dev01_recovered_browser_report(q,dict(report,proof=proof[:4]))


    def test_post_release_reviewed_control(self):
        for count in (1,2,3,5):
            q,api,_,_=self.fixture(count)
            with self.subTest(count=count):
                self.assertEqual(parse(q),q)
                p.main_identity(api,p.profile("DEV01")[0],q)

    def test_owning_history_uses_same_complete_diff_gate(self):
        q,api,x,h=self.fixture()
        repo=p.profile("DEV01")[0]
        original=p.tree_inventory(api,repo,q["tree"])
        integrated=p.tree_inventory(api,repo,q["integrated_tree"])
        def check():
            p.reviewed_control_history(api,repo,q["source"],q["tree"],q["integrated_source"],q["integrated_tree"],
                 q["reviewed_control"]["pr"],original,integrated,check_pr_files=False)
        check()
        x["/git/trees/"+h[0][3]+"?recursive=1"]["tree"].append(
            dict(path="src/hidden.php",type="blob",mode="100644",sha="9"*40,size=1))
        with self.assertRaisesRegex(ValueError,"REVIEWED_CONTROL_DIFF"): check()

    def test_requires_original_scope_and_exact_control_request(self):
        for change in (dict(version="0.8.6"),dict(source="9"*40),dict(tree="9"*40),
                       dict(integrated_source="9"*40),dict(integrated_tree="9"*40),
                       dict(proofs=[]),dict(action="resume"),dict(project="APP02")):
            q,_,_,_=self.fixture()
            with self.subTest(change=change),self.assertRaises(ValueError): parse(dict(q,**change))

    def test_rejects_control_drift_and_failed_or_missing_machine_proof(self):
        for change,reason in (
            ("unmerged","REVIEWED_CONTROL_PR"),("wrong_parent","REVIEWED_CONTROL_PR"),
            ("wrong_source","REVIEWED_CONTROL_PR"),("unreviewed_file","REVIEWED_CONTROL_DIFF"),
            ("product_drift","REVIEWED_CONTROL_DIFF"),("before_drift","REVIEWED_CONTROL_BLOB"),
            ("wrong_file","REVIEWED_CONTROL_PR_BLOB"),("failed_run","REVIEWED_CONTROL_RUN"),
            ("wrong_run_head","REVIEWED_CONTROL_RUN"),("missing_job","REVIEWED_CONTROL_JOB"),
            ("zero_steps","REVIEWED_CONTROL_JOB"),("cleanup_fail","REVIEWED_CONTROL_JOB"),
            ("wrong_proof","REVIEWED_CONTROL_PROOF_REQUIRED"),("main_drift","MAIN_DRIFT"),
            ("truncated","INTEGRATION_DIFF_TRUNCATED"),("version_drift","INTEGRATION_VERSION_DRIFT"),
            ("hidden_intermediate_drift","REVIEWED_CONTROL_DIFF"),("missing_association","REVIEWED_CONTROL_PR"),
            ("wrong_merger","REVIEWED_CONTROL_PR"),("direct_commit","REVIEWED_CONTROL_NORMAL_MERGE"),
            ("diverged_head","REVIEWED_CONTROL_BASE_ANCESTRY"),("mode_drift","REVIEWED_CONTROL_BLOB"),
            ("incomplete_files","REVIEWED_CONTROL_PR_FILES"),("ambiguous_association","REVIEWED_CONTROL_PR"),
            ("intermediate_truncated","INTEGRATION_DIFF_TRUNCATED"),
        ):
            q,api,x,h=self.fixture()
            r=q["reviewed_control"]
            number,head,merge,tree,parent=h[-1]
            pr=x["/pulls/"+str(number)]
            final=x["/git/trees/"+tree+"?recursive=1"]
            middle=x["/git/trees/"+h[0][3]+"?recursive=1"]
            assoc=x["/commits/"+h[0][2]+"/pulls?per_page=100"]
            jobs=x["/actions/runs/12/attempts/1/jobs?per_page=100"]["jobs"]
            if change=="unmerged": pr["merged"]=False
            elif change=="wrong_parent": x["/git/commits/"+merge]["parents"].reverse()
            elif change=="wrong_source": pr["head"]["sha"]="9"*40
            elif change=="unreviewed_file": api.after.append(dict(path="scripts/other.py",type="blob",mode="100644",sha="9"*40,size=1))
            elif change=="product_drift": next(z for z in api.after if z["path"]=="src/app.php")["sha"]="9"*40
            elif change=="before_drift": api.before[-1]["sha"]="9"*40
            elif change=="wrong_file": x["/pulls/"+str(number)+"/files?per_page=100"][0]["sha"]="9"*40
            elif change=="failed_run": x["/actions/runs/12"]["conclusion"]="failure"
            elif change=="wrong_run_head": x["/actions/runs/12"]["head_sha"]="9"*40
            elif change=="missing_job":
                jobs.pop(); x["/actions/runs/12/attempts/1/jobs?per_page=100"]["total_count"]=2
            elif change=="zero_steps": jobs[1]["steps"]=[]
            elif change=="cleanup_fail": jobs[2]["steps"][-1]["conclusion"]="failure"
            elif change=="wrong_proof": q["proofs"].pop()
            elif change=="main_drift": api.main="9"*40
            elif change=="truncated": final["truncated"]=True
            elif change=="version_drift": next(z for z in api.after if z["path"]=="VERSION")["sha"]="9"*40
            elif change=="hidden_intermediate_drift": next(z for z in middle["tree"] if z["path"]=="src/app.php")["sha"]="9"*40
            elif change=="missing_association": assoc.clear()
            elif change=="wrong_merger": x["/pulls/"+str(h[0][0])]["merged_by"]={"id":1,"login":"other"}
            elif change=="direct_commit": x["/git/commits/"+h[0][2]]["parents"].pop()
            elif change=="diverged_head": x["/compare/"+parent+"..."+head]["status"]="diverged"
            elif change=="mode_drift": next(z for z in api.after if z["path"] in p.DEV01_V085_CONTROL_DIFF)["mode"]="100755"
            elif change=="incomplete_files": x["/pulls/"+str(number)+"/files?per_page=100"].pop()
            elif change=="ambiguous_association": assoc.append(dict(assoc[0],number=999))
            elif change=="intermediate_truncated": middle["truncated"]=True
            with self.subTest(change=change),self.assertRaisesRegex(ValueError,reason):
                p.main_identity(api,p.profile("DEV01")[0],q)


class PublishTests(unittest.TestCase):
    def setup_stage(self,root,q):
        p.write_private(root/"verified.json",json.dumps(q).encode())
        for a in q["assets"]:
            p.write_private(root/p.file_name(a),DATA)

    def test_full_draft_tag_upload_publish_and_independent_readback(self):
        for project in ("APP101","APP07","DEV02"):
            q=req(project)
            with tempfile.TemporaryDirectory() as d:
                root=Path(d); self.setup_stage(root,q); api=Fake(q)
                p.publish(api,q,root)
                self.assertEqual(api.mutations[0],("POST","/releases"))
                self.assertEqual(api.mutations[-1],("PATCH","/releases/42"))
                n=len(api.mutations)
                p.readback(api,q,root)
                self.assertEqual(len(api.mutations),n)
                with self.assertRaisesRegex(ValueError,"TAG_RELEASE_EXISTS"):
                    p.publish(api,q,root)
                self.assertEqual(len(api.mutations),n)

    def test_dual_identity_publishes_original_source_not_integrated_main(self):
        q = req("APP01")
        q["integrated_source"] = "2"*40
        q["integrated_tree"] = "3"*40
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            self.setup_stage(root, q)
            api = Fake(q)
            p.publish(api, q, root)
            self.assertEqual(api.tag["object"]["sha"], q["source"])
            self.assertEqual(api.rel["target_commitish"], q["source"])
            self.assertIn("Integrated Main Source: " + q["integrated_source"], api.rel["body"])
            self.assertIn("Integrated Main Tree: " + q["integrated_tree"], api.rel["body"])

    def test_failed_upload_never_publishes_or_retries(self):
        q=req()
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); self.setup_stage(root,q); api=Fake(q); api.fail_upload=True
            with self.assertRaisesRegex(ValueError,"UPLOAD_HTTP_403"):
                p.publish(api,q,root)
            self.assertTrue(api.rel["draft"])
            self.assertEqual(sum(x[0]=="UPLOAD" for x in api.mutations),1)
            self.assertFalse(any(x[0]=="PATCH" for x in api.mutations))
            self.assertFalse((root/"issued.json").exists())

    def test_mutated_local_or_remote_bytes_denied(self):
        q=req()
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); self.setup_stage(root,q); api=Fake(q)
            name=p.file_name(q["assets"][0])
            (root/name).write_bytes(b"tampered")
            with self.assertRaises(ValueError):
                p.publish(api,q,root)
            self.assertEqual(api.mutations,[])
            (root/name).write_bytes(DATA)
            p.publish(api,q,root)
            aid=next(iter(api.payload))
            api.payload[aid]=b"tampered"
            with self.assertRaisesRegex(ValueError,"ASSET_BYTES"):
                p.readback(api,q,root)

    def test_existing_draft_and_tag_are_not_replaced(self):
        q=req()
        for existing in ("tag","draft"):
            with tempfile.TemporaryDirectory() as d:
                root=Path(d);self.setup_stage(root,q);api=Fake(q)
                if existing=="tag":
                    api.tag=dict(object=dict(type="commit",sha=q["source"]))
                else:
                    api.rel=dict(id=42,tag_name="v"+q["version"],draft=True)
                with self.assertRaises(ValueError):
                    p.publish(api,q,root)
                self.assertEqual(api.mutations,[])

    def test_scope_and_metadata_deny(self):
        q=req(); a=q["assets"][0]
        for row in (dict(id=1,name=p.file_name(a),state="uploaded",size=a["bytes"],
                         digest="sha256:"+"0"*64),
                    dict(id=1,name="different",state="uploaded",size=a["bytes"],
                         digest="sha256:"+a["sha256"])):
            with self.assertRaises(ValueError):
                p.asset_receipt(row,p.file_name(a),a)
        api=Fake(q)
        with patch.object(api,"call",return_value=dict(id=1,private=True)):
            with self.assertRaisesRegex(ValueError,"PRIVATE_REPOSITORY_IDENTITY"):
                p.scope(api,q["project"],write=True)

    def setup_resume_draft(self,api,q,existing=(),published=False,tag=False):
        api.rel=dict(id=q["resume_release_id"],tag_name=p.release_tag(q),
                     target_commitish=q["source"],name=q["project"]+" "+p.release_tag(q),
                     body=p.release_notes(q),draft=not published,prerelease=False,assets=[])
        for index,name in enumerate(existing,100):
            spec=p.assets(q)[name]
            api.payload[index]=DATA
            api.rel["assets"].append(dict(id=index,name=name,state="uploaded",
                size=spec["bytes"],digest="sha256:"+spec["sha256"]))
        if tag:
            api.tag=dict(object=dict(type="commit",sha=q["source"]))

    def resume_request(self):
        q=req("APP07","0.1.5")
        q["action"]="resume"
        q["resume_release_id"]=480987570
        return q

    def test_resume_request_is_narrowly_bound_to_approved_draft(self):
        q=self.resume_request()
        self.assertEqual(p.validate(p.PREFIX+json.dumps(q)),q)
        for key,value in (("resume_release_id",480987571),("project","APP101"),
                          ("version","0.1.4")):
            bad=dict(q);bad[key]=value
            with self.assertRaises(ValueError):
                p.validate(p.PREFIX+json.dumps(bad))
        bad=dict(q);bad.pop("resume_release_id")
        with self.assertRaises(ValueError):
            p.validate(p.PREFIX+json.dumps(bad))

    def test_app08_exact_main_resume_requires_prior_verification(self):
        q=dict(req("APP08","0.1.6"),action="resume",resume_release_id=812)
        with self.assertRaisesRegex(ValueError,"RESUME_VERIFICATION"):
            parse(q)
        q["proofs"].append(dict(repo="SYS03",run=3,job=4,head=H,attempt=1,
            step="Read-only verify approved Private originals and owning identity"))
        self.assertEqual(parse(q),q)
        future=dict(q,version="0.1.7",assets=req("APP08","0.1.7")["assets"])
        self.assertEqual(parse(future),future)
        for bad in (dict(q,resume_release_id=0),dict(q,version="0.1.5"),
                    dict(q,action="issue"),dict(q,integrated_source="9"*40,integrated_tree="8"*40)):
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                parse(bad)

    def test_app08_resume_requires_visible_owner_draft_and_existing_tag(self):
        q=dict(req("APP08","0.1.6"),action="resume",resume_release_id=812)
        q["proofs"].append(dict(repo="SYS03",run=3,job=4,head=H,attempt=1,
            step="Read-only verify approved Private originals and owning identity"))
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);self.setup_stage(root,q);api=Fake(q)
            self.setup_resume_draft(api,q)
            with self.assertRaisesRegex(ValueError,"RESUME_RELEASE_UNIQUENESS"):
                p.resume_publish(api,q,root)
            api.rel["author"]=dict(login=p.OWNER,id=p.OID)
            with self.assertRaisesRegex(ValueError,"APP08_RESUME_EXISTING_TAG"):
                p.resume_publish(api,q,root)
            api.tag=dict(object=dict(type="commit",sha="0"*40))
            with self.assertRaisesRegex(ValueError,"TAG_IDENTITY"):
                p.resume_publish(api,q,root)
            api.tag=dict(object=dict(type="commit",sha=q["source"]))
            with patch.dict(api.rel,body="altered"),self.assertRaisesRegex(ValueError,"RESUME_RELEASE_CONTENT"):
                p.resume_publish(api,q,root)
            api.empty_release_inventory_reads=2
            with self.assertRaisesRegex(ValueError,"RESUME_RELEASE_UNIQUENESS"):
                p.resume_publish(api,q,root)
            self.assertEqual(api.mutations,[])
            p.resume_publish(api,q,root)
            self.assertNotIn(("POST","/releases"),api.mutations)
            self.assertNotIn(("POST","/git/refs"),api.mutations)
            self.assertEqual(sum(x[0]=="UPLOAD" for x in api.mutations),7)
            self.assertEqual(api.rel["id"],812)
            self.assertFalse(api.rel["draft"])
            p.readback(api,q,root)

    def app08_pretag_fixture(self, prospective=False):
        old=req("APP08","0.1.9" if prospective else "0.1.8")
        prior=old["control"]
        old["proofs"]=[dict(repo="OWNING",run=11,job=12,head=H,attempt=1,step="actual product"),
                       dict(repo="SYS03",run=21,job=22,head=prior,attempt=1,
                            step="Read-only verify approved Private originals and owning identity")]
        q=dict(copy.deepcopy(old),action="resume",control=prior if prospective else "2"*40,resume_release_id=812,
               resume_issue=dict(run=31,job=32,head=prior))
        identity={k:q[k] for k in ("source","tree","hold","hold_tree")}
        records=[]
        reason=p.DRAFT_CREATE_VISIBILITY_PENDING if prospective else "DRAFT_UNIQUENESS"
        for phase in ("admit","verify","authority-recheck","recheck","issue"):
            if phase=="issue":
                records+=["SHARED_PUBLISHER_DRAFT=812","SHARED_PUBLISHER_STOP="+reason]
            else:
                if prospective and phase=="verify":
                    records.append(p.DRAFT_WRITER_CONTRACT.decode("ascii"))
                records.append("SHARED_PUBLISHER_PHASE=PASS;PHASE="+phase)
            records.append("VF_PHASE_RECEIPT="+json.dumps(dict(control=prior,identity=identity,
                lane="shared-publisher",outcome="FAIL" if phase=="issue" else "PASS",
                phase=phase,reason=reason if phase=="issue" else "COMPLETED",run="31")))
        records+=["\x1b[36;1mecho SHARED_PUBLISHER_PRIVATE_CLEANUP=PASS\x1b[0m",
                  "SHARED_PUBLISHER_PRIVATE_CLEANUP=PASS"]
        raw="\n".join("2026-01-01T00:00:%02d.000Z "%i+x for i,x in enumerate(records)).encode()
        return q,old,raw,identity

    def test_app08_pretag_requires_distinct_control_exact_original_proof(self):
        q,old,raw,identity=self.app08_pretag_fixture()
        self.assertEqual(parse(q),q)
        for bad in (dict(q,control=old["control"]),dict(q,version="0.1.7"),
                    dict(q,resume_issue={"run":31,"job":32}),dict(q,resume_release_id=0),
                    dict(q,action="issue"),dict(q,proofs=q["proofs"][:1])):
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                parse(bad)
        p.dev03_history_lines(raw,31,old["control"],identity=identity,draft_id=812)
        for changed in (raw.replace(b"DRAFT=812",b"DRAFT=813"),raw.replace(b"DRAFT_UNIQUENESS",b"API_HTTP_403"),
                        raw.replace(b"DRAFT_UNIQUENESS",b"DRAFT_CREATE_VISIBILITY_PENDING"),
                        raw.replace(b"SHARED_PUBLISHER_DRAFT=812",b"SHARED_PUBLISHER_UPLOADED_ASSET_ID=812"),
                        raw.replace(b"SHARED_PUBLISHER_DRAFT=812",b"SHARED_PUBLISHER_API_DENIAL=HTTP=403"),
                        b"\n".join(raw.splitlines()[:-1]),raw+b"\n"+raw):
            with self.assertRaises(ValueError):
                p.dev03_history_lines(changed,31,old["control"],identity=identity,draft_id=812)
        with self.assertRaises(ValueError):
            p.dev03_history_lines(raw,31,old["control"],identity={**identity,"hold":"f"*40},draft_id=812)
        verify={**old,"action":"verify","proofs":old["proofs"][:1]}
        relation=dict(status="ahead",behind_by=0,merge_base_commit=dict(sha=old["control"]))
        with patch.object(p,"get",return_value=relation),patch.object(p,"exact_history_log",return_value=raw), \
             patch.object(p,"app08_ordinary_history_request",side_effect=[old,verify]) as history:
            p.app08_pretag_origin(object(),q)
            self.assertEqual(history.call_count,2)
        with patch.object(p,"get",return_value=relation), \
             patch.object(p,"app08_ordinary_history_request",return_value=dict(old,hold="f"*40)), \
             patch.object(p,"exact_history_log") as logs,self.assertRaisesRegex(ValueError,"APP08_PRETAG_HISTORY_IDENTITY"):
            p.app08_pretag_origin(object(),q)
        logs.assert_not_called()

    def test_app08_pretag_history_owner_and_exact_job(self):
        q,old,raw,identity=self.app08_pretag_fixture()
        owner=dict(id=p.OID,login=p.OWNER)
        r=q["resume_issue"]
        run=dict(id=r["run"],repository=dict(id=p.RID),head_sha=r["head"],head_branch="main",
                 path=".github/workflows/"+p.WORKFLOW,event="issue_comment",run_attempt=1,
                 status="completed",conclusion="failure",actor=owner,triggering_actor=owner,
                 display_title="VF Shared Publisher comment-99")
        row=dict(id=99,user=owner,author_association="OWNER",created_at="same",updated_at="same",
                 issue_url="https://api.github.com/repos/"+p.REPO+"/issues/55",body=p.PREFIX+json.dumps(old))
        pr=dict(merged=True,title=p.ANCHOR,user=owner,base=dict(ref="main",repo=dict(id=p.RID)),head=dict(repo=dict(id=p.RID)))
        steps=[dict(name=n,conclusion="success") for n in (
            "Bind fresh exact Owner request and reviewed protected main",
            "Read-only verify approved Private originals and owning identity",
            "Recheck live GOV and owning identity before issuance",
            "Recheck live Owner GO and trusted main immediately before write",
            "Always clean exact run-owned private staging")]
        steps += [dict(name="Existing isolated Publisher for exact approved original bytes",conclusion="failure"),
                  dict(name="Resume only the exact Owner-authorized pre-existing Draft",conclusion="skipped"),
                  dict(name="Independently re-download all official remote assets read-only",conclusion="skipped")]
        jobs=dict(total_count=1,jobs=[dict(id=r["job"],run_id=r["run"],name="publish",conclusion="failure",steps=steps)])
        table={"/actions/runs/31":run,"/issues/comments/99":row,"/pulls/55":pr,
               "/actions/runs/31/attempts/1/jobs?per_page=100":jobs}
        with patch.object(p,"get",side_effect=lambda api,repo,path:table[path]):
            self.assertEqual(p.app08_ordinary_history_request(object(),r,"issue"),old)
            for obj,key,value in ((run,"run_attempt",2),(row,"updated_at","changed"),
                                  (pr,"merged",False),(jobs,"total_count",2),(steps[4],"conclusion","failure"),
                                  (jobs["jobs"][0],"id",999)):
                with patch.dict(obj,{key:value}),self.assertRaises(ValueError):
                    p.app08_ordinary_history_request(object(),r,"issue")

    def test_app08_pretag_only_empty_unique_original_draft(self):
        q,old,raw,identity=self.app08_pretag_fixture()
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);self.setup_stage(root,q);api=Fake(q)
            self.setup_resume_draft(api,q)
            api.rel["author"]=dict(login=p.OWNER,id=p.OID)
            with self.assertRaises(ValueError):
                p.resume_publish(api,q,root)
            p.write_private(root/"app08-pretag-origin.json",json.dumps(q).encode())
            with patch.dict(api.rel,body="changed"),self.assertRaisesRegex(ValueError,"RESUME_RELEASE_CONTENT"):
                p.resume_publish(api,q,root)
            api.empty_release_inventory_reads=2
            with self.assertRaisesRegex(ValueError,"RESUME_RELEASE_UNIQUENESS"):
                p.resume_publish(api,q,root)
            api.tag=dict(object=dict(type="commit",sha=q["source"]))
            with self.assertRaisesRegex(ValueError,"APP08_PRETAG_STATE"):
                p.resume_publish(api,q,root)
            api.tag=None
            original=api.call
            def inconsistent(path,**kw):
                if "/git/matching-refs/tags/" in path:
                    return [dict(ref="refs/tags/"+p.release_tag(q))]
                return original(path,**kw)
            with patch.object(api,"call",side_effect=inconsistent),self.assertRaisesRegex(ValueError,"APP08_PRETAG_TAG_INVENTORY"):
                p.resume_publish(api,q,root)
            self.assertEqual(api.mutations,[])
            p.resume_publish(api,q,root)
            self.assertEqual(api.mutations.count(("POST","/git/refs")),1)
            self.assertNotIn(("POST","/releases"),api.mutations)
            self.assertEqual(sum(x[0]=="UPLOAD" for x in api.mutations),7)
            self.assertEqual(api.rel["id"],812)
            self.assertFalse(api.rel["draft"])
            p.readback(api,q,root)

    def test_app08_future_role_history_is_exact_and_never_reclassifies_403(self):
        q,old,raw,identity=self.app08_pretag_fixture(prospective=True)
        self.assertEqual(parse(q),q)
        self.assertTrue(p.app08_future_ordinary(q))
        self.assertFalse(p.app08_future_ordinary(dict(q,version="0.1.8")))
        self.assertFalse(p.app08_future_ordinary(dict(q,integrated_source=q["source"])))
        with self.assertRaises(ValueError):
            p.dev03_history_lines(raw,31,old["control"],identity=identity,draft_id=812)
        lines=p.dev03_history_lines(raw,31,old["control"],identity=identity,draft_id=812,
                                   allow_ordinary_writer=True)
        self.assertIn(p.DRAFT_WRITER_CONTRACT.decode("ascii"),lines)
        for changed in (raw.replace(p.DRAFT_WRITER_CONTRACT,b"UNKNOWN"),
                        raw.replace(b"DRAFT_CREATE_VISIBILITY_PENDING",b"API_HTTP_403"),
                        raw.replace(b"DRAFT_CREATE_VISIBILITY_PENDING",b"DRAFT_UNIQUENESS"),
                        raw.replace(b"DRAFT=812",b"DRAFT=813"),raw+b"\n"+raw):
            with self.assertRaises(ValueError):
                p.dev03_history_lines(changed,31,old["control"],identity=identity,draft_id=812,
                                      allow_ordinary_writer=True)

    def test_dev02_resume_requires_explicit_draft_and_verified_originals(self):
        q=dict(req("DEV02","0.1.2"),action="resume",resume_release_id=812)
        with self.assertRaisesRegex(ValueError,"RESUME_VERIFICATION"):
            parse(q)
        q["proofs"].append(dict(repo="SYS03",run=3,job=4,head=H,attempt=1,
            step="Read-only verify approved Private originals and owning identity"))
        self.assertEqual(parse(q),q)
        for key,value in (("resume_release_id",0),("resume_release_id",True),
                          ("project","APP101"),("action","issue")):
            with self.subTest(key=key,value=value),self.assertRaises(ValueError):
                parse(dict(q,**{key:value}))
        bad=dict(q);bad.pop("resume_release_id")
        with self.assertRaises(ValueError): parse(bad)

    def test_dev02_resume_existing_owner_draft_without_new_release(self):
        q=dict(req("DEV02","0.1.2"),action="resume",resume_release_id=812)
        q["proofs"].append(dict(repo="SYS03",run=3,job=4,head=H,attempt=1,
            step="Read-only verify approved Private originals and owning identity"))
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);self.setup_stage(root,q);api=Fake(q)
            self.setup_resume_draft(api,q)
            with self.assertRaisesRegex(ValueError,"RESUME_RELEASE_UNIQUENESS"):
                p.resume_publish(api,q,root)
            api.rel["author"]=dict(login=p.OWNER,id=p.OID)
            api.empty_release_inventory_reads=2
            with self.assertRaisesRegex(ValueError,"RESUME_RELEASE_UNIQUENESS"):
                p.resume_publish(api,q,root)
            with patch.dict(api.rel,body="altered"),self.assertRaisesRegex(ValueError,"RESUME_RELEASE_CONTENT"):
                p.resume_publish(api,q,root)
            self.assertEqual(api.mutations,[])
            p.resume_publish(api,q,root)
            self.assertNotIn(("POST","/releases"),api.mutations)
            self.assertEqual(sum(x[0]=="UPLOAD" for x in api.mutations),2)
            self.assertFalse(api.rel["draft"])
            self.assertEqual(api.rel["id"],812)
            p.readback(api,q,root)

    def test_dev02_resume_rejects_missing_duplicate_or_conflicting_inventory(self):
        q=dict(req("DEV02","0.1.2"),action="resume",resume_release_id=812)
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);self.setup_stage(root,q);api=Fake(q)
            self.setup_resume_draft(api,q)
            api.rel["author"]=dict(login=p.OWNER,id=p.OID)
            call=api.call
            for rows in ([api.rel,dict(api.rel,id=813)],[dict(api.rel,id=813)],[]):
                def conflicting(path,*args,**kw):
                    if "/releases?" in path: return rows
                    return call(path,*args,**kw)
                with self.subTest(rows=len(rows)),patch.object(api,"call",side_effect=conflicting),self.assertRaises(ValueError):
                    p.resume_publish(api,q,root)
            self.assertEqual(api.mutations,[])

    def test_resume_reuses_same_phase_identity_without_skipping_push_or_final_gate(self):
        q = self.resume_request()
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            self.setup_stage(root, q)
            api = Fake(q)
            self.setup_resume_draft(api, q)
            with patch.object(p, "scope", wraps=p.scope) as scope, \
                 patch.object(p, "main_identity", wraps=p.main_identity) as identity, \
                 patch.object(p, "commit_tree", wraps=p.commit_tree) as commits, \
                 patch.object(p, "staged", wraps=p.staged) as stage:
                p.resume_publish(api, q, root)
                scope.assert_called_once_with(api, q["project"], write=True)
                self.assertEqual(identity.call_count, 2)
                self.assertEqual(commits.call_count, 2)
                self.assertEqual(stage.call_count, 1)
            self.assertFalse(api.rel["draft"])
            p.readback(api, q, root)

    def test_resume_refused_push_scope_never_reads_draft_or_mutates(self):
        q = self.resume_request()
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            self.setup_stage(root, q)
            api = Fake(q)
            self.setup_resume_draft(api, q)
            with patch.object(p, "scope", side_effect=ValueError("PUBLISHER_SCOPE")) as scope, \
                 patch.object(p, "release_inventory") as inventory, \
                 self.assertRaisesRegex(ValueError, "PUBLISHER_SCOPE"):
                p.resume_publish(api, q, root)
            scope.assert_called_once_with(api, q["project"], write=True)
            inventory.assert_not_called()
            self.assertEqual(api.mutations, [])

    def test_resume_existing_empty_draft_without_creating_second_release(self):
        q=self.resume_request()
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);self.setup_stage(root,q);api=Fake(q)
            self.setup_resume_draft(api,q)
            marker=p.resume_marker(api,q,root)
            self.assertEqual(marker["release_id"],480987570)
            p.resume_publish(api,q,root)
            self.assertEqual(sum(x==("POST","/releases") for x in api.mutations),0)
            self.assertEqual(sum(x==("POST","/git/refs") for x in api.mutations),1)
            self.assertEqual(sum(x[0]=="UPLOAD" for x in api.mutations),4)
            self.assertEqual(api.rel["id"],480987570)
            self.assertFalse(api.rel["draft"])
            p.readback(api,q,root)

    def test_app03_resume_checks_author_and_never_recreates_missing_draft(self):
        q=dict(req("APP03"),action="resume",resume_release_id=812)
        with tempfile.TemporaryDirectory() as d, patch.object(p,"write_private",side_effect=lambda path,raw:path.write_bytes(raw)):
            root=Path(d);self.setup_stage(root,q);api=Fake(q)
            self.setup_resume_draft(api,q)
            with self.assertRaisesRegex(ValueError,"RESUME_RELEASE_UNIQUENESS"):
                p.resume_publish(api,q,root)
            api.rel["author"]=dict(login=p.OWNER,id=p.OID)
            api.empty_release_inventory_reads=2
            with self.assertRaisesRegex(ValueError,"RESUME_RELEASE_UNIQUENESS"):
                p.resume_publish(api,q,root)
            with patch.dict(api.rel,body="altered"), self.assertRaisesRegex(ValueError,"RESUME_RELEASE_CONTENT"):
                p.resume_publish(api,q,root)
            self.assertEqual(api.mutations,[])
            p.resume_publish(api,q,root)
            self.assertNotIn(("POST","/releases"),api.mutations)
            self.assertEqual(sum(x[0]=="UPLOAD" for x in api.mutations),4)
            p.readback(api,q,root)

    def test_delayed_app03_listing_still_requires_unique_draft(self):
        q=dict(req("APP03"),action="resume",resume_release_id=812)
        api=Fake(q);self.setup_resume_draft(api,q)
        with patch.object(p.time,"sleep") as delay:
            api.empty_release_inventory_reads=3
            args=(api,p.profile("APP03")[0],"v"+q["version"],812,q["source"])
            p.sole_draft(*args)
            self.assertEqual(delay.call_count,2)
            api.empty_release_inventory_reads=9
            with self.assertRaisesRegex(ValueError,"DRAFT_UNIQUENESS"):
                p.sole_draft(*args)
            self.assertEqual(api.mutations,[])

    def test_resume_partial_draft_keeps_verified_assets_and_uploads_only_missing(self):
        q=self.resume_request()
        first=sorted(p.assets(q))[0]
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);self.setup_stage(root,q);api=Fake(q)
            self.setup_resume_draft(api,q,existing=(first,),tag=True)
            marker=p.resume_marker(api,q,root)
            self.assertEqual(marker["release_id"],480987570)
            p.resume_publish(api,q,root)
            self.assertEqual(sum(x[0]=="UPLOAD" for x in api.mutations),3)
            self.assertEqual([x["name"] for x in api.rel["assets"]].count(first),1)
            self.assertFalse(api.rel["draft"])
            p.readback(api,q,root)

    def test_resume_already_published_release_is_read_only(self):
        q=self.resume_request()
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);self.setup_stage(root,q);api=Fake(q)
            self.setup_resume_draft(api,q,existing=sorted(p.assets(q)),published=True,tag=True)
            marker=p.resume_marker(api,q,root)
            self.assertEqual(marker["release_id"],480987570)
            p.resume_publish(api,q,root)
            self.assertEqual(api.mutations,[])
            p.readback(api,q,root)
            self.assertEqual(api.mutations,[])

    def test_resume_rejects_wrong_release_identity_or_tampered_existing_asset(self):
        q=self.resume_request()
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);self.setup_stage(root,q);api=Fake(q)
            self.setup_resume_draft(api,q)
            api.rel["target_commitish"]="f"*40
            with self.assertRaisesRegex(ValueError,"RELEASE_IDENTITY"):
                p.resume_marker(api,q,root)
            self.assertEqual(api.mutations,[])
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);self.setup_stage(root,q);api=Fake(q)
            first=sorted(p.assets(q))[0]
            self.setup_resume_draft(api,q,existing=(first,),tag=True)
            aid=api.rel["assets"][0]["id"]
            api.payload[aid]=b"tampered"
            with self.assertRaisesRegex(ValueError,"ASSET_BYTES"):
                p.resume_marker(api,q,root)
            self.assertEqual(api.mutations,[])

    def test_resume_uses_exact_release_id_when_authenticated_list_hides_draft(self):
        q=self.resume_request()
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);self.setup_stage(root,q);api=Fake(q)
            self.setup_resume_draft(api,q)
            api.empty_release_inventory_reads=4
            marker=p.resume_marker(api,q,root)
            self.assertEqual(marker["release_id"],480987570)
            self.assertEqual(marker["assets"],{})
            p.resume_publish(api,q,root)
            self.assertEqual(sum(x==("POST","/releases") for x in api.mutations),0)
            self.assertEqual(sum(x[0]=="UPLOAD" for x in api.mutations),4)
            self.assertFalse(api.rel["draft"])
            p.readback(api,q,root)

    def test_sole_draft_unlisted_fallback_is_explicitly_opt_in(self):
        q=req("APP07","0.1.5")
        api=Fake(q)
        api.rel=dict(id=42,tag_name="v0.1.5",target_commitish=q["source"],
                     draft=True,prerelease=False,assets=[])
        api.empty_release_inventory_reads=2
        with self.assertRaisesRegex(ValueError,"DRAFT_UNIQUENESS"):
            p.sole_draft(api,p.profile("APP07")[0],"v0.1.5",42,q["source"])
        api.empty_release_inventory_reads=2
        p.sole_draft(api,p.profile("APP07")[0],"v0.1.5",42,q["source"],allow_unlisted=True)

    def test_proof_job_is_not_zero_steps_or_wrong_run(self):
        q=req()
        class Evidence:
            def __init__(self):
                self.steps=[{"name":"actual test","conclusion":"success"}]
            def call(self,path,**kw):
                if "/attempts/" in path:
                    return dict(total_count=1,jobs=[dict(id=2,run_id=1,conclusion="success",steps=self.steps)])
                return dict(id=1,repository={"id":p.RID},head_sha=H,run_attempt=1,status="completed",conclusion="success")
        api=Evidence()
        p.proof_refs(api,q,p.profile("APP101")[0])
        api.steps=[]
        with self.assertRaisesRegex(ValueError,"PROOF_JOB"):
            p.proof_refs(api,q,p.profile("APP101")[0])



class ShardTree:
    def __init__(self, inventory, blobs):
        self.inventory = inventory
        self.blobs = blobs

    def call(self, path, **kwargs):
        if "/git/trees/" in path and "?recursive=1" in path:
            tree = path.split("/git/trees/", 1)[1].split("?", 1)[0]
            return dict(sha=tree, truncated=False, tree=[
                dict(path=name, type=row[0], mode=row[1], sha=row[2], size=row[3])
                for name, row in sorted(self.inventory.items())
            ])
        if "/git/blobs/" in path:
            digest = path.rsplit("/", 1)[1]
            raw = self.blobs[digest]
            return dict(sha=digest, size=len(raw), encoding="base64",
                        content=p.base64.b64encode(raw).decode("ascii"))
        raise AssertionError(path)


def segmented_fixture(expected, encoded_source=None, project="APP01", version="2.47.519", asset_path=None):
    encoded_source = expected if encoded_source is None else encoded_source
    q = dict(project=project, version=version)
    asset_path = asset_path or "private-hold/VF_Start_V2.47.519_UPDATE.zip"
    a = dict(path=asset_path, blob=p.blob(expected), bytes=len(expected), sha256=p.sha(expected))
    shard_dir = asset_path[:-4] + ".base64"
    manifest_path = shard_dir + "/manifest.json"
    encoded = p.base64.b64encode(encoded_source).decode("ascii")
    lines = [encoded[i:i + 128] for i in range(0, len(encoded), 128)]
    inventory, blobs, chunks = {}, {}, []
    for offset in range(0, len(lines), 1000):
        index = offset // 1000 + 1
        part_lines = lines[offset:offset + 1000]
        text = "\n".join(part_lines)
        raw = text.encode("ascii")
        digest = p.blob(raw)
        path = shard_dir + "/part-" + str(index).zfill(4) + ".txt"
        chunks.append(dict(index=index, path=path, blob=digest, bytes=len(raw),
                           lines=len(part_lines), chars=sum(len(line) for line in part_lines)))
        inventory[path] = ("blob", "100644", digest, len(raw))
        blobs[digest] = raw
    manifest = dict(
        schema=p.APP01_UPDATE_MANIFEST_SCHEMA, project=q["project"], version=q["version"],
        asset_path=asset_path, encoding="base64", line_length=128, lines_per_chunk=1000,
        total_base64_chars=len(encoded), total_lines=len(lines), chunk_count=len(chunks),
        original_bytes=len(expected), original_sha256=p.sha(expected),
        original_git_blob_sha=p.blob(expected), chunks=chunks,
    )
    manifest_raw = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    manifest_blob = p.blob(manifest_raw)
    inventory[manifest_path] = ("blob", "100644", manifest_blob, len(manifest_raw))
    blobs[manifest_blob] = manifest_raw
    pointer = dict(
        schema=p.APP01_UPDATE_POINTER_SCHEMA, project=q["project"], version=q["version"],
        asset_path=asset_path, manifest=manifest_path, manifest_blob=manifest_blob,
        manifest_bytes=len(manifest_raw), manifest_sha256=p.sha(manifest_raw),
        encoding="base64", line_length=128, chunk_count=len(chunks),
        original_bytes=len(expected), original_sha256=p.sha(expected),
        original_git_blob_sha=p.blob(expected),
    )
    pointer_raw = json.dumps(pointer, sort_keys=True, separators=(",", ":")).encode("utf-8")
    pointer_blob = p.blob(pointer_raw)
    inventory[asset_path] = ("blob", "100644", pointer_blob, len(pointer_raw))
    blobs[pointer_blob] = pointer_raw
    return q, a, ShardTree(inventory, blobs), manifest_path, manifest


def rewrite_segment_manifest(api, q, a, manifest_path, manifest):
    manifest_raw = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    manifest_blob = p.blob(manifest_raw)
    api.inventory[manifest_path] = ("blob", "100644", manifest_blob, len(manifest_raw))
    api.blobs[manifest_blob] = manifest_raw
    pointer = dict(
        schema=p.APP01_UPDATE_POINTER_SCHEMA, project=q["project"], version=q["version"],
        asset_path=a["path"], manifest=manifest_path, manifest_blob=manifest_blob,
        manifest_bytes=len(manifest_raw), manifest_sha256=p.sha(manifest_raw),
        encoding="base64", line_length=128, chunk_count=manifest["chunk_count"],
        original_bytes=a["bytes"], original_sha256=a["sha256"],
        original_git_blob_sha=a["blob"],
    )
    pointer_raw = json.dumps(pointer, sort_keys=True, separators=(",", ":")).encode("utf-8")
    pointer_blob = p.blob(pointer_raw)
    api.inventory[a["path"]] = ("blob", "100644", pointer_blob, len(pointer_raw))
    api.blobs[pointer_blob] = pointer_raw


class SegmentedUpdateTests(unittest.TestCase):
    @staticmethod
    def valid_zip():
        payload = bytes((i * 31) % 256 for i in range(96000))
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr("payload.bin", payload)
        return buf.getvalue()

    def test_reassembles_ordered_original_and_checks_zip(self):
        original = self.valid_zip()
        q, a, api, _, manifest = segmented_fixture(original)
        self.assertGreater(len(manifest["chunks"]), 1)
        result = p.read_blob(api, "llhzx2018/app-start", "d" * 40, a, q)
        self.assertEqual(result, original)

    def test_missing_shard_is_rejected(self):
        original = self.valid_zip()
        q, a, api, _, manifest = segmented_fixture(original)
        api.inventory.pop(manifest["chunks"][0]["path"])
        with self.assertRaisesRegex(ValueError, "UPDATE_SHARD_BLOB_IDENTITY"):
            p.read_blob(api, "llhzx2018/app-start", "d" * 40, a, q)

    def test_duplicate_chunk_and_wrong_order_are_rejected(self):
        original = self.valid_zip()
        q, a, api, manifest_path, manifest = segmented_fixture(original)
        duplicate = copy.deepcopy(manifest)
        duplicate["chunks"][1] = copy.deepcopy(duplicate["chunks"][0])
        rewrite_segment_manifest(api, q, a, manifest_path, duplicate)
        with self.assertRaisesRegex(ValueError, "UPDATE_SHARD_ORDER"):
            p.read_blob(api, "llhzx2018/app-start", "d" * 40, a, q)

        q, a, api, manifest_path, manifest = segmented_fixture(original)
        reordered = copy.deepcopy(manifest)
        reordered["chunks"].reverse()
        rewrite_segment_manifest(api, q, a, manifest_path, reordered)
        with self.assertRaisesRegex(ValueError, "UPDATE_SHARD_ORDER"):
            p.read_blob(api, "llhzx2018/app-start", "d" * 40, a, q)

    def test_changed_shard_bytes_are_rejected(self):
        original = self.valid_zip()
        q, a, api, _, manifest = segmented_fixture(original)
        first = manifest["chunks"][0]
        api.blobs[first["blob"]] = b"X" + api.blobs[first["blob"]][1:]
        with self.assertRaisesRegex(ValueError, "GIT_BLOB_BYTES"):
            p.read_blob(api, "llhzx2018/app-start", "d" * 40, a, q)

    def test_reassembled_sha256_and_original_git_blob_must_match(self):
        original = self.valid_zip()
        altered = original[:-1] + bytes([original[-1] ^ 1])
        q, a, api, _, _ = segmented_fixture(original, encoded_source=altered)
        with self.assertRaisesRegex(ValueError, "ORIGINAL_SHA256"):
            p.read_blob(api, "llhzx2018/app-start", "d" * 40, a, q)

    def test_invalid_zip_is_rejected_after_byte_identity(self):
        invalid = b"not-a-zip-archive" * 20
        q, a, api, _, _ = segmented_fixture(invalid)
        with self.assertRaisesRegex(ValueError, "UPDATE_ZIP_INTEGRITY"):
            p.read_blob(api, "llhzx2018/app-start", "d" * 40, a, q)

    def test_final_128_char_line_with_single_padding_is_accepted_before_zip_check(self):
        invalid = bytes(range(95))
        encoded = p.base64.b64encode(invalid).decode("ascii")
        self.assertEqual(len(encoded), 128)
        self.assertTrue(encoded.endswith("="))
        q, a, api, _, _ = segmented_fixture(invalid)
        with self.assertRaisesRegex(ValueError, "UPDATE_ZIP_INTEGRITY"):
            p.read_blob(api, "llhzx2018/app-start", "d" * 40, a, q)

    def test_shared_zip_profiles_use_same_exact_original_reader(self):
        original = self.valid_zip()
        for project in ("APP01", "APP02", "APP03", "APP06", "APP08"):
            version = "7.8.9"
            for name in sorted(p.names(project, version)):
                if not name.endswith(".zip"):
                    continue
                for parent in ("private-hold", "release-inputs/v" + version):
                    path = parent + "/" + name
                    q, a, api, manifest_path, manifest = segmented_fixture(
                        original, project=project, version=version, asset_path=path)
                    repo = p.profile(project)[0]
                    with self.subTest(project=project, name=name, parent=parent):
                        # Encoder produces the identical reviewed format, with
                        # no remote API call, credential, or implicit proof.
                        prepared = p.prepare_segmented_zip(repo, a, q, original)
                        self.assertEqual(prepared, {path: api.blobs[row[2]]
                                                    for path, row in api.inventory.items()})
                        with self.assertRaisesRegex(ValueError, "SEGMENT_ORIGINAL_IDENTITY"):
                            p.prepare_segmented_zip(repo, a, q, original+b"x")
                        with self.assertRaisesRegex(ValueError, "UPDATE_SHARD_SCOPE"):
                            p.prepare_segmented_zip("llhzx2018/other", a, q, original)
                        # The normal per-directory Git lookup returns the
                        # pointer entry; the full inventory is fetched only
                        # for segmented reconstruction.
                        row = api.inventory[path]
                        direct = dict(type=row[0], mode=row[1], sha=row[2], size=row[3])
                        with patch.object(p, "tree_entry", return_value=direct):
                            self.assertEqual(p.read_blob(api, repo, "d"*40, a, q), original)
                            self.assertFalse(p.segmented_zip_scope("llhzx2018/other", a, q))
                            self.assertFalse(p.segmented_zip_scope(repo, dict(a, path="private-hold/unknown.zip"), q))
                            self.assertFalse(p.segmented_zip_scope(repo, dict(a, path="other/"+name), q))
                        bad = dict(manifest, project="APP101")
                        rewrite_segment_manifest(api, q, a, manifest_path, bad)
                        with self.assertRaisesRegex(ValueError, "UPDATE_SHARD_MANIFEST_IDENTITY"):
                            p.read_base64_shards(api, repo, api.inventory, a, q)

    def test_existing_raw_app01_update_blob_remains_supported(self):
        original = self.valid_zip()
        q, a, api, _, _ = segmented_fixture(original)
        raw_blob = p.blob(original)
        api.inventory[a["path"]] = ("blob", "100644", raw_blob, len(original))
        api.blobs[raw_blob] = original
        result = p.read_blob(api, "llhzx2018/app-start", "d" * 40, a, q)
        self.assertEqual(result, original)



class App06HoldTests(unittest.TestCase):

    def test_app06_reviewed_history_only_existing_control_paths(self):
        repo, rid, _, _ = p.profile("APP06")
        who = dict(login=p.OWNER, id=p.OID)
        scope = dict(id=rid, full_name=repo, private=True)
        base, head, merge, tree = ("1"*40, "2"*40, "3"*40, "4"*40)
        path = ".github/workflows/vf-native-heavy.yml"
        before = {path: ("blob", "100644", "5"*40, 10)}
        after = {path: ("blob", "100644", "6"*40, 20)}
        pr = dict(number=999, state="closed", merged=True, user=who, merged_by=who,
                  head=dict(sha=head, repo=scope), base=dict(ref="main", repo=scope),
                  merge_commit_sha=merge, changed_files=1)
        rows = {
            "/git/commits/"+merge: dict(sha=merge, tree=dict(sha=tree),
                                         parents=[dict(sha=base),dict(sha=head)]),
            "/git/commits/"+head: dict(sha=head,tree=dict(sha=tree)),
            "/git/commits/"+base: dict(sha=base,tree=dict(sha=p.APP06_CONTROL_TREE)),
            "/pulls/999": pr,
            "/pulls/999/files?per_page=100": [dict(filename=path,status="modified",sha="6"*40)],
            "/compare/"+base+"..."+head: dict(status="ahead",behind_by=0,merge_base_commit=dict(sha=base)),
        }
        def get(_api, actual_repo, suffix, **kwargs):
            self.assertEqual(actual_repo, repo)
            return rows[suffix]
        with patch.object(p, "get", side_effect=get):
            proof = p.reviewed_control_history(object(),repo,base,p.APP06_CONTROL_TREE,merge,tree,
                                               999,before,after)
            self.assertEqual(proof,[dict(pr=999,source=head,tree=tree,merge=merge)])
            for bad in (dict(after, **{"src/app.php":("blob","100644","7"*40,1)}),
                        {path:("blob","100755","6"*40,20)}, {}):
                with self.assertRaises(ValueError):
                    p.reviewed_control_history(object(),repo,base,p.APP06_CONTROL_TREE,merge,tree,
                                               999,before,bad)
            pr["merged"]=False
            with self.assertRaisesRegex(ValueError,"REVIEWED_CONTROL_PR"):
                p.reviewed_control_history(object(),repo,base,p.APP06_CONTROL_TREE,merge,tree,
                                           999,before,after)

    def test_app06_integrated_review_retains_exact_product_and_original_pins(self):
        q, api = IntegratedIdentityTests().app06_dual()
        q["integrated_tree"] = "9"*40
        parent = "a"*40
        control_tree = "b"*40
        before = {k:v[1] for k,v in p.APP06_CONTROL_DIFF.items()}
        legacy = copy.deepcopy(api.after)
        after = copy.deepcopy(before)
        for path in p.APP06_REVIEWED_CONTROL_FILES:
            after[path] = ("blob","100644","c"*40,100)
            row = next(x for x in api.after if x["path"] == path)
            row.update(sha="c"*40,size=100)
        original_call = api.call
        def call(path,**kw):
            if path.endswith("/git/commits/"+parent):
                return dict(sha=parent,tree=dict(sha=control_tree))
            if path.endswith("/git/trees/"+p.APP06_INTEGRATED_TREE+"?recursive=1"):
                return dict(sha=p.APP06_INTEGRATED_TREE,truncated=False,tree=legacy)
            row=original_call(path,**kw)
            if path.endswith("/git/commits/"+q["integrated_source"]):
                row["parents"]=[dict(sha=parent),dict(sha=q["source"])]
            return row
        api.call=call
        with patch.object(p,"app06_reviewed_control_inventory",return_value=(before,after)) as review:
            p.main_identity(api,p.profile("APP06")[0],q)
            review.assert_called_once_with(api,p.profile("APP06")[0],parent,control_tree)
            next(x for x in api.after if x["path"] in p.APP06_REVIEWED_CONTROL_FILES)["sha"]="d"*40
            with self.assertRaisesRegex(ValueError,"APP06_REVIEWED_CONTROL_DRIFT"):
                p.main_identity(api,p.profile("APP06")[0],q)
        with patch.object(p,"app06_reviewed_control_inventory",side_effect=ValueError("APP06_REVIEWED_CONTROL_PROOF_REQUIRED")):
            with self.assertRaisesRegex(ValueError,"APP06_REVIEWED_CONTROL_PROOF_REQUIRED"):
                p.main_identity(api,p.profile("APP06")[0],q)

    def request(self):
        return dict(action="preserve", project="APP06", version="0.1.20",
                    source=p.APP06_SOURCE, tree=p.APP06_TREE, gov=H, owning=p.APP06_OWNING,
                    control=H, run=123, job=456, stage=H, bytes=100, sha256="a"*64)

    def test_app06_overlapping_control_merge_preserves_product_side_bytes(self):
        original = b"header\nold product\nunchanged 1\nunchanged 2\nunchanged 3\nold control\nend\n"
        legacy = original.replace(b"old product",b"reviewed product")
        after = original.replace(b"old control",b"reviewed control")
        expected = legacy.replace(b"old control",b"reviewed control")
        entries = {p.blob(raw):raw for raw in (original,legacy,after,expected)}
        def entry(raw):
            return ("blob","100644",p.blob(raw),len(raw))
        def read(_api,_repo,row):
            return entries[row["sha"]]
        with patch.object(p,"blob_data",side_effect=read):
            p.app06_control_merge_bytes(object(),p.profile("APP06")[0],
                                       entry(legacy),entry(original),entry(after),entry(expected))
            with self.assertRaisesRegex(ValueError,"APP06_REVIEWED_CONTROL_MERGE_BYTES"):
                p.app06_control_merge_bytes(object(),p.profile("APP06")[0],
                                           entry(legacy),entry(original),entry(after),entry(after))
            conflict = original.replace(b"old product",b"conflicting control")
            entries[p.blob(conflict)]=conflict
            with self.assertRaisesRegex(ValueError,"APP06_REVIEWED_CONTROL_MERGE_BYTES"):
                p.app06_control_merge_bytes(object(),p.profile("APP06")[0],
                                           entry(legacy),entry(original),entry(conflict),entry(conflict))

    def test_app06_split_control_witness_requires_real_single_retest_and_cleanup(self):
        repo=p.profile("APP06")[0]
        source,tree="1"*40,"2"*40
        who=dict(login=p.OWNER,id=p.OID)
        rows={}
        common=["Set up job","Checkout accepted public control only",
                "Reuse merged exact Owner PR metadata gate","Exact private source transient checkout",
                "Remove temporary private checkout and metadata","Post Exact private source transient checkout",
                "Post Checkout accepted public control only","Complete job"]
        cases=[
            (49783239815,153371621843,"18aae377be281ed87299ad956998528bfee5a8c0","failure",
             "Diagnose only failed negative suite with fixed redacted assertion evidence",[
                 "P08_EXACT_OWNER_PR=PASS","P08_FOUNDATION_REUSED=YES","P08_PHP85_EXECUTABLE=ABSENT",
                 "P08_NEGATIVE_TEST_COUNT=72","P08_NEGATIVE_FAILURE_COUNT=1","P08_RECOVERY_GUARD=PASS",
                 "P08_ASSERTION=FAIL;ID=d657bdac8529d1a698547b0c6039ba5fce8d265157cbf55fa8d4b734dc6131aa;FILE=test_native_heavy_workflow.py;LINE=1296;CODE=REAL_PHP85_REQUIRED",
                 "P08_DIAGNOSTIC_CLEANUP=PASS"]),
            (49784981167,153377572876,"c3f04c6aba4557a2c1274ac5a407a2afc1f3523d","success",
             "Retest only the original PHP85 assertion in a disposable genuine CLI runtime",[
                 "P08_EXACT_OWNER_PR=PASS","P08_PHP85_TOOLCHAIN=PASS;CLASS=EXIT_ZERO",
                 "P08_REAL_PHP_VERSION_ID=80513","P08_ORIGINAL_PHP85_ASSERTION=PASS",
                 "P08_ONLY_FAILED_TEST_RETESTED=PASS","P08_DIAGNOSTIC_CLEANUP=PASS",
                 "P08_UNCHANGED_SOURCE=PASS;EXACT_SOURCE="+source+";TREE="+tree]),
        ]
        for run,job,head,outcome,step,lines in cases:
            path="/actions/runs/"+str(run)
            rows[(p.REPO,path)]=dict(id=run,repository=dict(id=p.RID),head_repository=dict(id=p.RID),
               head_sha=head,event="pull_request",path=".github/workflows/runner-selftest-current.yml",
               workflow_id=336688641,run_attempt=1,status="completed",conclusion=outcome,actor=who,triggering_actor=who)
            rows[(p.REPO,path+"/attempts/1/jobs?per_page=100")]=dict(total_count=2,jobs=[
               dict(id=job,run_id=run,name="app06-exact-negative-diagnostic",conclusion=outcome,labels=["ubuntu-24.04"],
                    steps=[dict(name=k,conclusion="success") for k in common]+[dict(name=step,conclusion=outcome)]),
               dict(id=job+1,name="selftest",conclusion="skipped",steps=[])])
            rows[(p.REPO,"/actions/jobs/"+str(job)+"/logs")]=self.logs(lines)
        for commit in ("d125f31580b15a0426819c1384952cf300d5a9bc",source):
            rows[(repo,"/git/commits/"+commit)]=dict(sha=commit,tree=dict(sha=tree))
        def get(_api,r,path,**kwargs):
            return rows[(r,path)]
        with patch.object(p,"get",side_effect=get):
            self.assertEqual(p.app06_reviewed_control_witness(object(),repo),(source,tree))
            key=(p.REPO,"/actions/jobs/153377572876/logs")
            correct=rows[key]
            for marker in (b"P08_REAL_PHP_VERSION_ID=80513",b"P08_DIAGNOSTIC_CLEANUP=PASS",
                           b"P08_ONLY_FAILED_TEST_RETESTED=PASS"):
                rows[key]=correct.replace(marker,b"REMOVED")
                with self.assertRaisesRegex(ValueError,"APP06_REVIEWED_CONTROL_RETEST"):
                    p.app06_reviewed_control_witness(object(),repo)
            rows[key]=correct
            rows[(repo,"/git/commits/d125f31580b15a0426819c1384952cf300d5a9bc")]["tree"]["sha"]="f"*40
            with self.assertRaisesRegex(ValueError,"GIT_COMMIT_TREE"):
                p.app06_reviewed_control_witness(object(),repo)

    def test_exact_preserve_only_not_generic_write(self):
        q=self.request()
        self.assertEqual(parse(q), q)
        for changes in (dict(action="hold-preflight"), dict(project="APP08"),
                        dict(version="0.1.21"), dict(source=H), dict(tree=H),
                        dict(owning=H), dict(run=True), dict(bytes=p.APP06_LIMIT+1),
                        dict(stage="bad"), dict(ref="main")):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                parse(dict(q, **changes))
        old=dict(q, project="APP07", version="0.1.5", source=H, tree=H, owning=H)
        self.assertEqual(parse(old), old)
        self.assertEqual(parse(dict(old, action="hold-preflight"))["action"], "hold-preflight")
        with self.assertRaises(ValueError):
            parse(dict(old, version="0.1.6"))

    def proof_lines(self):
        return ["VF_NATIVE_SOURCE="+p.APP06_SOURCE, "VF_NATIVE_TREE="+p.APP06_TREE,
                "P08_V020_LOCAL_ORIGINAL_PAIR_RETAINED=PASS;RUN=123;NO_REBUILD",
                "P08_V020_PRIVATE_WORK_CLEANUP=PASS", "P08_V020_NATIVE_HTTP_AND_RECOVERY=PASS",
                "P08_V020_FPM_HTTP_THREE_DB_AND_RECOVERY=PASS", "VF_NATIVE_WORKSPACE_CLEANUP=PASS",
                "P08_V020_STATUS_UNIT=PASS", "P08_V020_HTTP_TASK_SYNC=PASS",
                "P08_V020_RECOVERY_PREREQUISITE=PASS;RUN="+str(p.APP06_RECOVERY_RUN),
                "P08_V020_HANDOFF=PASS;RUN=123;BYTES=100;SHA256="+"a"*64] + [
                "P08_V020_"+engine+"_"+mode+"=PASS" for engine in ("SQLITE","MYSQL","MARIADB")
                for mode in ("NORMAL","FAULT","KILL")] + [
                "P08_V020_RETAINED_ASSET=PASS;NAME="+n+";BYTES=123;SHA256="+"b"*64
                for n in sorted(p.APP06_PACKAGES)]

    def logs(self, rows):
        return "".join("2026-12-15T04:00:00.000Z "+x+"\n" for x in rows).encode()

    def test_exact_machine_and_quota_only_classification(self):
        q=self.request(); rows=self.proof_lines()
        self.assertEqual(p.app06_log_proof(self.logs(rows), q, "success"),
                         {n: {"bytes": 123, "sha256": "b"*64} for n in p.APP06_PACKAGES})
        recovery="P08_V020_RECOVERY_PREREQUISITE=PASS;RUN="+str(p.APP06_RECOVERY_RUN)
        for marker in ("P08_V020_STATUS_UNIT=PASS", "P08_V020_HTTP_TASK_SYNC=PASS", recovery):
            for invalid in ([row for row in rows if row != marker], rows+[marker]):
                with self.assertRaisesRegex(ValueError,"APP06_HOLD_MACHINE_MARKERS"):
                    p.app06_log_proof(self.logs(invalid),q,"success")
        for invalid in (rows+[recovery.replace(str(p.APP06_RECOVERY_RUN), "1")],
                        [recovery.replace(str(p.APP06_RECOVERY_RUN), "1") if row==recovery else row for row in rows]):
            with self.assertRaisesRegex(ValueError,"APP06_HOLD_MACHINE_MARKERS"):
                p.app06_log_proof(self.logs(invalid),q,"success")
        handoff=next(row for row in rows if row.startswith("P08_V020_HANDOFF="))
        for invalid in ([row for row in rows if row!=handoff], rows+[handoff],
                        [row.replace(";RUN=123;",";RUN=124;") if row==handoff else row for row in rows],
                        [row.replace(";BYTES=100;",";BYTES=101;") if row==handoff else row for row in rows],
                        [row.replace("a"*64,"f"*64) if row==handoff else row for row in rows]):
            with self.assertRaisesRegex(ValueError,"APP06_HOLD_ENVELOPE_WITNESS"):
                p.app06_log_proof(self.logs(invalid),q,"success")
        quota="##[error]Failed to CreateArtifact: Artifact storage quota has been hit. Unable to upload any new artifacts."
        p.app06_log_proof(self.logs(rows+[quota]), q, "failure")
        for bad, outcome in ((rows[1:], "success"), (rows+["VF_NATIVE_TREE="+H], "success"),
                             (rows[:-1], "success"), (rows[:-2], "success"),
                             (rows+[rows[-1]], "success"),
                             (rows[:-1]+[rows[-1].replace(";BYTES=123;",";BYTES=0;")], "success"),
                             (rows, "failure"),
                             (rows+[quota,"##[error]403 permission denied"], "failure"),
                             (rows+["##[error]generic failure"], "failure"),
                             (rows+[quota], "success")):
            with self.assertRaises(ValueError):
                p.app06_log_proof(self.logs(bad), q, outcome)

    def test_exact_continuation_reuses_original_proofs_without_artifact(self):
        q=self.request()
        rows=[x for x in self.proof_lines() if not x.startswith("P08_V020_RETAINED_ASSET=")
              and x!="P08_V020_STATUS_UNIT=PASS"]
        chain=[
            "P08_V020_STATUS_UNIT_REUSED=PASS;RUN="+str(p.APP06_BUILD_RUN),
            "P08_V020_RESUME_ADMISSION=PASS;RUN="+str(p.APP06_BUILD_RUN),
            "P08_V020_CONTINUATION_ADMISSION=PASS;RUN="+str(p.APP06_CONTINUATION_RUN),
            "P08_V020_RESUME_NO_PACKAGE_REBUILD=PASS;RUN="+str(p.APP06_BUILD_RUN),
            "P08_V020_RESUME_FINAL_ORIGINAL_BYTES=PASS;RUN="+str(p.APP06_BUILD_RUN),
            "P08_V020_ISOLATED_RUNTIME_PROBE=PASS","P08_V020_REAL_FPM_SAPI=PASS;PHP=80513"]
        rows+=chain+["P08_V020_RETAINED_ASSET=PASS;NAME="+n+";BYTES="+str(x["bytes"])+";SHA256="+x["sha256"]
                     for n,x in sorted(p.APP06_ORIGINAL_BYTES.items())]
        self.assertEqual(p.app06_log_proof(self.logs(rows),q,"success",continuation=True),p.APP06_ORIGINAL_BYTES)
        for marker in chain:
            for invalid in ([x for x in rows if x!=marker],rows+[marker]):
                with self.assertRaises(ValueError):
                    p.app06_log_proof(self.logs(invalid),q,"success",continuation=True)
        for invalid in (rows+["P08_V020_STATUS_UNIT=PASS"],
                        [x.replace(";BYTES=8759587;",";BYTES=8759588;") for x in rows],
                        rows+["##[error]Failed to CreateArtifact: Artifact storage quota has been hit."]):
            with self.assertRaises(ValueError):
                p.app06_log_proof(self.logs(invalid),q,"success",continuation=True)
        with self.assertRaises(ValueError):
            p.app06_log_proof(self.logs(rows),q,"failure",continuation=True)

    def originals(self, q):
        files={}
        for n in p.APP06_PACKAGES:
            full=n.endswith("_FULL.zip")
            m=dict(project_id="P08",repository="llhzx2018/vf-adops",target_version="0.1.20")
            if full:
                m.update(type="CLEAN_FULL_ONLY",source_sha=p.APP06_SOURCE,data_included=False,owner_setup_completed=False)
            else:
                m.update(type="P08_ATOMIC_CODE_ONLY_V1",source_version="0.1.19",source_sha=p.APP06_PREDECESSOR,
                         source_full_manifest_sha256=p.APP06_ISSUED_MANIFEST,target_sha=p.APP06_SOURCE,schema_changes=False)
            buf=io.BytesIO()
            with zipfile.ZipFile(buf,"w") as z:
                z.writestr("FULL_MANIFEST.json" if full else "ATOMIC_MANIFEST.json",json.dumps(m))
                z.writestr("VERSION","0.1.20\n")
            files[n]=buf.getvalue()
        a={n:dict(bytes=len(v),sha256=p.sha(v)) for n,v in files.items()}
        files["package-receipt.json"]=json.dumps(dict(source=p.APP06_SOURCE,tree=p.APP06_TREE,version="0.1.20",
            issued_full_sha256=p.APP06_ISSUED_FULL,issued_manifest_sha256=p.APP06_ISSUED_MANIFEST,assets=a)).encode()
        files["machine-receipt.json"]=json.dumps(dict(repository=p.profile("APP06")[0],
            repository_id=p.profile("APP06")[1],run_id=str(q["run"]),source=p.APP06_SOURCE,tree=p.APP06_TREE,
            version="0.1.20",assets=a,status="HTTP_AND_RECOVERY_PASS")).encode()
        return files

    def test_original_pair_and_metadata_are_bound(self):
        q=self.request(); original=self.originals(q)
        out=p.app06_release_members(q,original)
        self.assertEqual(set(out),p.names("APP06","0.1.20"))
        for n in p.APP06_PACKAGES:
            self.assertEqual(out[n],original[n])
        self.assertFalse(p.load(out["RELEASE_PROVENANCE.json"])["formal_release"])
        for key in ("status","run_id","source","repository_id"):
            bad=dict(original); receipt=p.load(bad["machine-receipt.json"]);receipt[key]="wrong"
            bad["machine-receipt.json"]=json.dumps(receipt).encode()
            with self.assertRaises(ValueError):
                p.app06_release_members(q,bad)
        bad=dict(original);bad[next(iter(p.APP06_PACKAGES))]+=b"modified"
        with self.assertRaisesRegex(ValueError,"APP06_HOLD_PACKAGE_RECEIPT"):
            p.app06_release_members(q,bad)
        bad=dict(original);bad["extra"]=b"bad"
        with self.assertRaises(ValueError):
            p.app06_release_members(q,bad)

    def test_stage_and_writer_have_no_unqualified_fallback(self):
        q=self.request()
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            with patch.object(p,"app06_authority",return_value=p.profile("APP06")[0]), \
                 patch.object(p,"app06_run_proof",side_effect=ValueError("APP06_HOLD_JOB")), \
                 patch.object(p,"app06_stage_ref") as stage:
                with self.assertRaisesRegex(ValueError,"APP06_HOLD_JOB"):
                    p.app06_stage_hold(object(),q,root)
                stage.assert_not_called()
                self.assertEqual(list(root.iterdir()),[])
            original=self.originals(q)
            buf=io.BytesIO()
            with zipfile.ZipFile(buf,"w") as z:
                for name, raw in original.items():
                    z.writestr(name,raw)
            envelope=buf.getvalue()
            q=dict(q,bytes=len(envelope),sha256=p.sha(envelope))
            with patch.object(p,"app06_authority",return_value=p.profile("APP06")[0]), \
                 patch.object(p,"app06_run_proof",return_value={n: {"bytes":1,"sha256":"0"*64} for n in p.APP06_PACKAGES}), \
                 patch.object(p,"app06_stage_ref",return_value={"sha":H,"size":len(envelope)}), \
                 patch.object(p,"blob_data",return_value=envelope):
                with self.assertRaisesRegex(ValueError,"APP06_HOLD_ORIGINAL_BYTE_WITNESS_MISMATCH"):
                    p.app06_stage_hold(object(),q,root)
                self.assertEqual(list(root.iterdir()),[])
            with patch.object(p,"app06_staged_originals",side_effect=ValueError("APP06_HOLD_STAGED_BYTES")), \
                 patch.object(p,"app06_authority") as authority:
                with self.assertRaises(ValueError):
                    p.app06_hold_write(object(),q,root)
                authority.assert_not_called()

class PublisherStageSeparationTests(unittest.TestCase):
    """Synthetic bytes and fake API only. No real repository or credential."""
    def test_original_staging_has_no_draft_read(self):
        for project in ("DEV01", "DEV02", "DEV03"):
            q = req(project)
            reader = object()
            repo = p.profile(project)[0]
            with self.subTest(project=project), tempfile.TemporaryDirectory() as td, \
                 patch.object(p, "read_blob", side_effect=lambda *a, **kw: b"{}"), \
                 patch.object(p, "dev03_originals"), \
                 patch.object(p, "dev01_recovered_browser_report"), \
                 patch.object(p, "main_is"), patch.object(p, "main_identity"), \
                 patch.object(p, "get", side_effect=AssertionError("unexpected remote request")) as get, \
                 patch.object(p, "inspect_existing_draft") as draft:
                root = Path(td)
                p.stage_originals(reader, q, root, repo, project != "DEV02")
                self.assertFalse((root / "verified.json").exists())
                draft.assert_not_called()
                get.assert_not_called()

    def test_recovery_mandatory_draft_gate_uses_same_reader_and_stops_once(self):
        for project in ("DEV01", "DEV03"):
            q = dict(req(project), action="verify", resume_release_id=42,
                     resume_issue={"run": 1, "job": 2, "head": H})
            reader = object()
            order = []
            def originals(*args):
                order.append("originals")
                self.assertIs(args[0], reader)
            def denied(*args):
                order.append("draft")
                self.assertIs(args[0], reader)
                raise ValueError("API_HTTP_403")
            with self.subTest(project=project), tempfile.TemporaryDirectory() as td, \
                 patch.object(p, "private_draft_recovery", return_value=True), \
                 patch.object(p, "gov_owning", return_value=p.profile(project)[0]), \
                 patch.object(p, "proof_refs"), patch.object(p, "private_resume_prior_issue"), \
                 patch.object(p, "stage_originals", side_effect=originals), \
                 patch.object(p, "staged_original_bytes"), \
                 patch.object(p, "inspect_existing_draft", side_effect=denied) as draft, \
                 patch.object(p, "absent") as absent, patch.object(p, "publish") as publish:
                root = Path(td)
                with self.assertRaisesRegex(ValueError, "^PUBLISHER_DRAFT_API_HTTP_403$"):
                    p.stage(reader, q, root)
                self.assertFalse((root / "verified.json").exists())
                with self.assertRaisesRegex(ValueError, "^STAGED_FILE$"):
                    p.staged(q, root)
            self.assertEqual(order, ["originals", "draft"])
            draft.assert_called_once()
            absent.assert_not_called()
            publish.assert_not_called()

    def test_completed_marker_is_sealed_only_after_required_draft_inspection(self):
        q = dict(req("DEV03"), action="verify", resume_release_id=42,
                 resume_issue={"run": 1, "job": 2, "head": H})
        reader = object()
        with tempfile.TemporaryDirectory() as td, \
             patch.object(p, "private_draft_recovery", return_value=True), \
             patch.object(p, "gov_owning", return_value=p.profile("DEV03")[0]), \
             patch.object(p, "proof_refs"), patch.object(p, "private_resume_prior_issue"), \
             patch.object(p, "stage_originals"), patch.object(p, "staged_original_bytes"):
            root = Path(td)
            def inspect(api, request, path):
                self.assertIs(api, reader)
                self.assertEqual(request, q)
                self.assertFalse((path / "verified.json").exists())
            with patch.object(p, "inspect_existing_draft", side_effect=inspect) as draft:
                p.stage(reader, q, root)
            draft.assert_called_once_with(reader, q, root)
            self.assertEqual(p.load((root / "verified.json").read_bytes()), q)
            p.staged(q, root)

    def test_legacy_draft_resume_handoff_across_existing_phases(self):
        # Upstream lawful recovery is a test precondition, NOT a Publisher
        # authorization mechanism. All history, request IDs and bytes here
        # are synthetic. No real API, subprocess, credential or denied run.
        old = Dev03PrivateIntegrationTests.request(self, "issue")
        q = dict(copy.deepcopy(old), action="resume", control="0"*40,
                 resume_release_id=42, resume_issue=dict(run=70, job=71, head=old["control"]))
        self.assertEqual(p.validate(p.PREFIX+json.dumps(q), private=True), q)
        history = Dev03PrivateIntegrationTests.history_fixture(self, 70, old["control"])
        self.assertNotIn(p.DRAFT_WRITER_CONTRACT, history)
        self.assertNotIn(p.DRAFT_WRITER_CONTRACT.decode(), p.dev03_history_lines(history, 70, old["control"]))
        owner = dict(id=p.OID, login=p.OWNER)
        steps = [dict(name=n, conclusion="success") for n in (
            "Bind fresh exact Owner request and reviewed protected main",
            p.PUBLISHER_VERIFY_STEP,
            "Recheck live GOV and owning identity before issuance",
            "Recheck live Owner GO and trusted main immediately before write",
            "Always clean exact run-owned private staging")]
        steps.extend([dict(name="Existing isolated Publisher for exact approved original bytes", conclusion="failure"),
                      dict(name="Independently re-download all official remote assets read-only", conclusion="skipped")])
        ticket = dict(project=q["project"], action="resume", control=q["control"], private_ticket="9"*32)
        prior_ticket = dict(project=q["project"], action="issue", control=old["control"], private_ticket="8"*32)
        comment = dict(id=100)
        prior_comment = dict(id=99, user=owner, author_association="OWNER",
                             created_at="2026-01-01T00:00:00Z", updated_at="2026-01-01T00:00:00Z",
                             body=p.PREFIX+json.dumps(prior_ticket))
        routes = {
            "/actions/runs/70": dict(id=70, repository=dict(id=p.RID), head_sha=old["control"],
                head_branch="main", path=".github/workflows/"+p.WORKFLOW, event="issue_comment",
                run_attempt=1, status="completed", conclusion="failure", actor=owner,
                triggering_actor=owner, display_title="VF Shared Publisher comment-99"),
            "/issues/comments/99": prior_comment,
            "/compare/"+old["control"]+"..."+q["control"]: dict(too_large=False, status="ahead",
                behind_by=0, merge_base_commit=dict(sha=old["control"])),
            "/actions/runs/70/attempts/1/jobs?per_page=100": dict(total_count=1, jobs=[
                dict(id=71, run_id=70, name="publish", conclusion="failure", steps=steps)]),
        }
        repo = p.profile(q["project"])[0]
        for drift in (False, True):
            with self.subTest(drift=drift), tempfile.TemporaryDirectory() as td:
                root = Path(td)/"vf-shared-publisher-90"
                api = Fake(q)
                names = sorted(p.assets(q))
                PublishTests.setup_resume_draft(self, api, q, existing=names[:1], tag=True)
                api.rel["author"] = owner
                reads = []
                class Reader:
                    def call(inner, path, **kw):
                        self.assertEqual(kw.get("method", "GET"), "GET")
                        reads.append(path)
                        if path.startswith("repos/"+p.REPO+"/"):
                            return copy.deepcopy(routes[path.removeprefix("repos/"+p.REPO)])
                        self.assertTrue(path.startswith("repos/"+repo))
                        result = api.call(path, **kw)
                        if path == "repos/"+repo:
                            result["permissions"] = {"push": False}
                        return result
                reader = Reader()
                admission = object()
                resolved = {"comment": 101, "created": "2026-01-01T00:00:00Z", "request": q}
                def resolve(client, request, event, *, historical=False):
                    self.assertIs(client, reader)
                    if historical:
                        self.assertEqual(request, prior_ticket)
                        self.assertEqual(event, prior_comment)
                        return {"request": old}
                    self.assertEqual(request, ticket)
                    self.assertEqual(event, comment)
                    return copy.deepcopy(resolved)
                def originals(client, request, path, target, recovery):
                    self.assertIs(client, reader)
                    self.assertEqual((request, path, target, recovery), (q, root, repo, True))
                    for name in names:
                        p.write_private(path/name, DATA)
                with patch.dict(p.os.environ, {"GITHUB_RUN_ID": "90", "RUNNER_TEMP": td,
                                                "GITHUB_OUTPUT": str(Path(td)/"output")}, clear=True), \
                     patch.object(p.subprocess, "run", side_effect=AssertionError("offline only")), \
                     patch.object(p, "API", return_value=admission) as factory, \
                     patch.object(p, "ReadOnly", return_value=reader), \
                     patch.object(p, "live_admit") as admit, \
                     patch.object(p, "private_request", side_effect=resolve), \
                     patch.object(p, "gov_owning", return_value=repo), \
                     patch.object(p, "proof_refs"), patch.object(p, "main_identity"), \
                     patch.object(p, "dev01_prior_verify") as prior_verify, \
                     patch.object(p, "dev03_history_log", return_value=history) as old_history, \
                     patch.object(p, "stage_originals", side_effect=originals):
                    p.execute_phase("admit", ticket, comment, 1)
                    factory.return_value = reader
                    p.execute_phase("verify", ticket, comment, 1)
                    old_history.assert_called_once_with(70, 71)
                    prior_verify.assert_called_once_with(reader, old, project=q["project"])
                    self.assertIn("repos/"+repo+"/releases/42", reads)
                    self.assertTrue(any(x.startswith("repos/"+repo+"/releases?") for x in reads))
                    self.assertEqual(p.load((root/"verified.json").read_bytes()), q)
                    self.assertEqual(api.mutations, [])
                    self.assertFalse((root/"issued.json").exists())
                    if drift:
                        resolved["request"] = dict(q, hold="6"*40)
                        with self.assertRaisesRegex(ValueError, "PRIVATE_DRIFT"):
                            p.execute_phase("authority-recheck", ticket, comment, 1)
                        self.assertFalse((root/"authority.json").exists())
                        self.assertFalse((root/"authorized.json").exists())
                        factory.return_value = api
                        with self.assertRaisesRegex(ValueError, "STAGED_FILE"):
                            p.execute_phase("resume", ticket, comment, 1)
                        self.assertFalse((root/"issued.json").exists())
                        self.assertEqual(api.mutations, [])
                        continue
                    p.execute_phase("authority-recheck", ticket, comment, 1)
                    factory.return_value = admission
                    p.execute_phase("recheck", ticket, comment, 1)
                    self.assertEqual(admit.call_count, 2)
                    self.assertEqual(api.mutations, [])
                    factory.return_value = api
                    p.execute_phase("resume", ticket, comment, 1)
                    self.assertEqual(api.mutations, [("UPLOAD", n) for n in names[1:]] + [("PATCH", "/releases/42")])
                    self.assertFalse(api.rel["draft"])
                    self.assertEqual(api.rel["id"], q["resume_release_id"])
                    self.assertEqual(p.load((root/"issued.json").read_bytes())["release"], q["resume_release_id"])
                    before = len(reads)
                    mutations = list(api.mutations)
                    factory.return_value = reader
                    p.execute_phase("readback", ticket, comment, 1)
                    self.assertEqual(api.mutations, mutations)
                    self.assertEqual(sum(x.startswith("repos/"+repo+"/releases/assets/") for x in reads[before:]), len(names))
                    self.assertEqual(set(p.load((root/"issued.json").read_bytes())["assets"]), set(names))
                    self.assertEqual(api.payload[100], DATA)

    def test_prospective_read_verifies_originals_without_draft_operation(self):
        q = dict(req("DEV03"), action="resume", resume_release_id=42,
                 resume_issue={"run": 1, "job": 2, "head": H})
        reader = object()
        with tempfile.TemporaryDirectory() as td, \
             patch.object(p, "private_draft_recovery", return_value=True), \
             patch.object(p, "gov_owning", return_value=p.profile("DEV03")[0]), \
             patch.object(p, "proof_refs"), \
             patch.object(p, "private_resume_prior_issue", return_value=True), \
             patch.object(p, "stage_originals") as originals, \
             patch.object(p, "staged_original_bytes") as integrity:
            root = Path(td)
            with patch.object(p, "inspect_existing_draft") as draft:
                p.stage(reader, q, root)
                draft.assert_not_called()
            originals.assert_called_once()
            integrity.assert_called_once_with(q, root)
            self.assertEqual(p.load((root / "verified.json").read_bytes()), q)
            # The writer remains independently blocked without its own push scope.
            with patch.object(p, "scope", side_effect=ValueError("PUBLISHER_SCOPE")), \
                 patch.object(p, "get") as remote, self.assertRaisesRegex(ValueError,"PUBLISHER_SCOPE"):
                p.resume_publish(object(), q, root)
            remote.assert_not_called()
            self.assertFalse((root / "issued.json").exists())

    def test_draft_direct_and_inventory_denial_are_distinct_no_retry(self):
        q = dict(req("DEV02", "0.1.2"), action="resume", resume_release_id=42)
        draft = dict(id=42, tag_name="v"+q["version"], target_commitish=q["source"],
                     draft=True, prerelease=False, author=dict(id=p.OID, login=p.OWNER),
                     name="DEV02 v"+q["version"], body=p.release_notes(q), assets=[])
        with patch.object(p, "staged"), patch.object(p, "scope", return_value=p.profile("DEV02")[0]), \
             patch.object(p, "main_identity"), patch.object(p, "get", side_effect=ValueError("API_HTTP_403")) as direct, \
             patch.object(p, "release_inventory") as inventory:
            with self.assertRaisesRegex(ValueError, "^PUBLISHER_DRAFT_DIRECT_API_HTTP_403$"):
                p.resume_marker(object(), q, Path("."))
            direct.assert_called_once()
            inventory.assert_not_called()
            direct.side_effect = None
            direct.return_value = draft
            inventory.side_effect = ValueError("API_HTTP_403")
            with self.assertRaisesRegex(ValueError, "^PUBLISHER_DRAFT_LIST_API_HTTP_403$"):
                p.resume_marker(object(), q, Path("."))
            inventory.assert_called_once()

    def test_private_cli_keeps_only_fixed_operation_category(self):
        import contextlib
        q = dict(action="verify", project="DEV01", private_ticket="9"*32, control=H)
        for reason, expected in (
                ("PUBLISHER_DRAFT_LIST_API_HTTP_403", "PUBLISHER_DRAFT_LIST_API_HTTP_403"),
                ("PUBLISHER_PRIVATE_PAYLOAD_API_HTTP_403", "PRIVATE_PHASE_FAILED")):
            stream = io.StringIO()
            def denied(*args):
                print("synthetic-private-detail")
                raise ValueError(reason)
            with tempfile.TemporaryDirectory() as td, \
                 patch.dict(p.os.environ, {"GITHUB_EVENT_PATH": str(Path(td) / "event.json")}), \
                 patch.object(p.Path, "read_bytes", return_value=b"{}"), \
                 patch.object(p, "context", return_value=(q, {}, 1)), \
                 patch.object(p, "execute_phase", side_effect=denied), \
                 patch.object(p.os, "umask"), contextlib.redirect_stdout(stream), \
                 contextlib.redirect_stderr(stream), self.assertRaisesRegex(ValueError, "^"+expected+"$"):
                p.cli("verify")
            self.assertEqual(stream.getvalue(), "")



class CommonIssuedMetadataTests(unittest.TestCase):
    def fixture(self, project):
        from scripts import issued_channel_evidence as e
        path, package, wp=e.ROUTES[project]
        repo,rid,protocol,_=p.profile(project)
        ch,cid=(repo,rid) if project=="APP07" else p.profile("SYS02")[:2]
        version="2.3.4"; source="a"*40; tree="b"*40
        m=dict(schema_version="wp-component-1.0" if wp else "1.0",
               project_id="S01" if wp else {"APP07":"P01_STARTNEW","APP08":"VF-DOC"}.get(project,protocol),
               component_id=protocol if wp else "APP",enabled=True,identity_mode="permanent-v1",
               repository=repo,repository_id=rid,channel_repository_id=cid,
               backup_required=True,rollback_supported=True,target_version=version,from_versions=["2.3.3"],
               schema_from="same",schema_to="same",release_tag="v"+version,release_id=1,
               asset_name=package.format(v=version),asset_id=10,asset_bytes=1234,asset_sha256="c"*64,
               release_product_commit=source,release_product_tree=tree,released_at="2026-01-01T00:00:00Z")
        if wp:
            m.update(component_type=wp[0],package_slug=wp[1],runtime_contract="VF_WP_COMPONENT_RUNTIME_AUTHORITY_V1",
                     runtime_files=1,runtime_fingerprint="d"*64)
        else:
            m["update_type"]="ATOMIC"
        if project=="APP06":
            m.update(production_auto_apply=False,project_slug="vf-adops",channel="stable",signature_required=False,
                     target_sha=source,source_sha="e"*40,source_full_manifest_sha256="f"*64,
                     full_asset_name="VF_AdOps_V"+version+"_FULL.zip",full_asset_id=11,
                     full_asset_bytes=4321,full_asset_sha256="1"*64)
        if project=="APP07":
            m.update(production_auto_apply=False,project_key="P01_STARTNEW",artifact_type="vf-startnew-atomic-v1",
                     version=version,supported_from=["2.3.3"],source_sha=source,from_source_sha="e"*40,
                     release_asset=m["asset_name"],release_asset_id=10,release_asset_bytes=1234,
                     release_asset_sha256="c"*64,repository="llhzx2018/vf-startnew")
        rows=[dict(name=n,id=i,state="uploaded",size=123,digest="sha256:"+"2"*64)
              for i,n in enumerate(sorted(p.names(project,version)),100)]
        next(x for x in rows if x["name"]==m["asset_name"]).update(id=10,size=1234,digest="sha256:"+"c"*64)
        if project=="APP06":
            next(x for x in rows if x["name"]==m["full_asset_name"]).update(id=11,size=4321,digest="sha256:"+"1"*64)
        rel=dict(id=1,tag_name="v"+version,target_commitish=source,draft=False,prerelease=False,
                 published_at=m["released_at"],assets=rows)
        return [project,path,m,dict(id=rid,full_name=repo,private=True,default_branch="main"),
                dict(id=cid,full_name=ch,private=True,default_branch="main"),rel,
                dict(ref="refs/tags/v"+version,object=dict(type="commit",sha=source)),
                dict(sha=source,tree=dict(sha=tree))]

    def test_all_adopted_software_profiles_metadata_only(self):
        from scripts import issued_channel_evidence as e
        self.assertEqual(len(e.ROUTES),9)
        for project in e.ROUTES:
            args=self.fixture(project)
            receipt=e.issued_metadata(*args)
            self.assertEqual(receipt["observation"],"METADATA_MATCH")
            self.assertEqual(receipt["client_consumption"],"NOT_PROVEN")
            self.assertEqual(receipt["authorization"],"NOT_GRANTED")
            self.assertEqual(receipt["asset_id"],10)

    def test_common_identity_and_policy_mutations(self):
        from scripts import issued_channel_evidence as e
        for project in e.ROUTES:
            args=self.fixture(project)
            for field,value in (("project_id","other"),("component_id","other"),("repository_id",True),
                                ("channel_repository_id",9),("identity_mode","legacy"),("backup_required",False),
                                ("rollback_supported",False),("enabled",1),("schema_to","migration"),
                                ("from_versions",["2.3.4"]),("from_versions",[]),("release_id",True),
                                ("asset_id",True),("asset_bytes",0),("asset_sha256","invalid"),
                                ("asset_name","wrong.zip"),("release_product_tree","e"*40)):
                bad=copy.deepcopy(args);bad[2][field]=value
                with self.assertRaises(ValueError,msg=(project,field)):
                    e.issued_metadata(*bad)
            for i,field,value in ((1,None,"projects/other.json"),(3,"private",False),(4,"id",4),
                                  (5,"draft",True),(5,"prerelease",True),(5,"id",False),
                                  (5,"published_at","wrong"),(6,"ref","refs/tags/v9.0.0"),
                                  (7,"sha","e"*40)):
                bad=copy.deepcopy(args)
                if field is None:bad[i]=value
                else:bad[i][field]=value
                with self.assertRaises(ValueError,msg=(project,i,field)):
                    e.issued_metadata(*bad)
            for change in ("missing","duplicate","wrong_digest","wrong_size","duplicate_id","boolean_size"):
                bad=copy.deepcopy(args);rows=bad[5]["assets"];asset=next(x for x in rows if x["id"]==10)
                if change=="missing":rows.pop()
                elif change=="duplicate":rows.append(rows[0])
                elif change=="wrong_digest":asset["digest"]="sha256:"+"0"*64
                elif change=="wrong_size":asset["size"]=1235
                elif change=="duplicate_id":next(x for x in rows if x is not asset)["id"]=10
                else:asset["size"]=True
                with self.assertRaises(ValueError,msg=(project,change)):
                    e.issued_metadata(*bad)

    def test_owning_protocol_differences_are_not_interchangeable(self):
        from scripts import issued_channel_evidence as e
        for project,field,value in (("APP101","package_slug","vf-ops"),("APP102","runtime_files",True),
                                    ("APP103","runtime_fingerprint","x"),("APP06","full_asset_id",10),
                                    ("APP06","production_auto_apply",True),("APP07","release_asset_bytes",1235),
                                    ("APP07","supported_from",["2.3.2"]),("APP07","production_auto_apply",True)):
            args=self.fixture(project);args[2][field]=value
            with self.assertRaises(ValueError,msg=(project,field)):
                e.issued_metadata(*args)
        with self.assertRaises(ValueError):
            e.issued_metadata("DEV01",None,None,None,None,None,None,None)



class CurrentIssuedReadbackTests(CommonIssuedMetadataTests):
    def test_readback_is_read_only_and_rechecks_after_bytes(self):
        from scripts import issued_channel_evidence as e
        for project in e.ROUTES:
            args=self.fixture(project)
            _,path,m,product,ch,release,tag,commit=args
            raw=json.dumps(m); pin=p.blob(raw.encode()); head="e"*40; tree="f"*40
            class Reader:
                def call(self, route, **kw):
                    self.calls.append((route,kw))
                    if route=="repos/"+product["full_name"]:return product
                    if route=="repos/"+ch["full_name"]:return ch
                    if route=="repos/"+ch["full_name"]+"/git/ref/heads/main":
                        return dict(object=dict(sha=head))
                    if route=="repos/"+ch["full_name"]+"/git/commits/"+head:
                        return dict(sha=head,tree=dict(sha=tree))
                    if route=="repos/"+product["full_name"]+"/git/ref/tags/"+m["release_tag"]:return tag
                    if route=="repos/"+product["full_name"]+"/releases/tags/"+m["release_tag"]:return release
                    if route=="repos/"+product["full_name"]+"/git/commits/"+m["release_product_commit"]:return commit
                    raise AssertionError("unapproved read")
            api=Reader();api.calls=[]
            # Official downloads can increment mutable statistics; compare
            # only the stable asset identity while rejecting altered bytes.
            live_release=copy.deepcopy(release)
            original_call=api.call
            def live_call(route,**kw):
                result=original_call(route,**kw)
                if result is release and len([r for r,k in api.calls if r==route])>1:
                    return live_release
                return result
            api.call=live_call
            for row in live_release["assets"]:row["download_count"]=123
            with patch.object(p,"registry_scope"),patch.object(p,"text_at",return_value=(raw,pin)) as text_at, \
                 patch.object(p,"remote_bytes",return_value=b"fixture") as download:
                got=e.current_issued_readback(api,project,{})
                self.assertEqual(got["observation"],"OFFICIAL_PACKAGE_BYTES_MATCH")
                self.assertEqual(got["client_consumption"],"NOT_PROVEN")
                self.assertEqual(got["authorization"],"NOT_GRANTED")
                text_at.assert_called_once_with(api,ch["full_name"],tree,path)
                download.assert_called_once()
                self.assertEqual(download.call_args.args[:3],(api,product["full_name"],m["asset_id"]))
                self.assertEqual(api.calls[-1],("repos/"+ch["full_name"]+"/git/ref/heads/main",{}))
                with patch.object(p,"main_is",side_effect=ValueError("MAIN_DRIFT")),self.assertRaisesRegex(ValueError,"MAIN_DRIFT"):
                    e.current_issued_readback(api,project,{})
                with patch.object(p,"remote_bytes",side_effect=ValueError("ASSET_BYTES")),self.assertRaisesRegex(ValueError,"ASSET_BYTES"):
                    e.current_issued_readback(api,project,{})

    def test_new_action_cannot_admit_issue_or_arbitrary_targets(self):
        q=dict(action="issued-readback",projects=["APP102","APP103"],gov="a"*40,control="b"*40)
        self.assertEqual(parse(q),q)
        for change in (dict(projects=["DEV01"]),dict(projects=["SYS02"]),dict(projects=["APP102","APP102"]),
                       dict(projects=[]),dict(projects=[[]]),dict(projects=["../x"]),dict(action="issue"),
                       dict(write=True),dict(private_ticket="9"*32),dict(source="a"*40)):
            with self.assertRaises(ValueError):
                parse(dict(q,**change))
        import yaml
        root=Path(__file__).resolve().parents[1]
        steps=yaml.safe_load((root/".github/workflows/shared-private-publisher.yml").read_text())["jobs"]["publish"]["steps"]
        step=next(s for s in steps if s.get("run")=="python3 -B -m scripts.shared_private_publisher issued-readback")
        self.assertEqual(step["if"],"steps.admission.outputs.mode == 'issued-readback'")
        self.assertEqual(step["env"],{"GH_TOKEN":"${{ secrets.VF_PRIVATE_READ_TOKEN }}"})
        for s in steps:
            if "VF_RELEASE_WRITE_TOKEN" in str(s.get("env",{})):
                self.assertNotIn("issued-readback",s.get("if",""))
                self.assertTrue(s.get("if"))

if __name__ == "__main__":
    unittest.main()


class App07ControlledPublisherTests(unittest.TestCase):
    def test_history_stage_reuses_only_immutable_tree_metadata(self):
        q = self.request("issue")
        q.update(action="resume", resume_release_id=812,
                 resume_issue=dict(run=80, job=81, head=q["control"]), control="0"*40)
        repo = p.profile("APP07")[0]
        payloads = {n: ("synthetic-original-" + n).encode()
                    for n in p.names("APP07", q["version"]) if n.endswith(".zip")}
        receipt = dict(status="QUALIFIED_ORIGINAL_PREPUBLICATION_NOT_ISSUED",
                       project="P01_STARTNEW", canonical_project="APP07",
                       source_sha=q["source"], tree_sha=q["tree"], version=q["version"],
                       run=p.app07_owning_proofs(q)[0]["run"], full_install_3db=True,
                       legacy_transaction_success_and_rollback=False,
                       local_candidate_transaction_success_and_rollback=True,
                       permanent_remote_apply="SEPARATE_REQUIRED", formal_release=False,
                       production_authorized=False, migration_authorized=False,
                       from_version="0.1.5", from_source_sha="9"*40,
                       assets={n: dict(bytes=len(b), sha256=p.sha(b))
                               for n, b in payloads.items()})
        payloads["SHA256SUMS"] = "".join(p.sha(b) + "  " + n + "\n"
                                        for n, b in sorted(payloads.items())).encode()
        payloads["RELEASE_PROVENANCE.json"] = json.dumps(receipt).encode()
        q["assets"] = [dict(path="private-hold/"+n, blob=p.blob(b),
                            bytes=len(b), sha256=p.sha(b))
                       for n, b in sorted(payloads.items())]
        p.validate(p.PREFIX + json.dumps(q), private=True)
        folder = "7"*40
        entries = [dict(path=n, sha=p.blob(b), type="blob", mode="100644", size=len(b))
                   for n, b in sorted(payloads.items())]
        blobs = {p.blob(b): b for b in payloads.values()}
        paths = ["/git/trees/"+q["hold_tree"], "/git/trees/"+folder]
        calls = []
        def read(path, **kw):
            self.assertEqual(kw, {})
            self.assertTrue(path.startswith("repos/"+repo))
            route = path.removeprefix("repos/"+repo)
            calls.append(route)
            if route == paths[0]:
                return dict(sha=q["hold_tree"], truncated=False, tree=[
                    dict(path="private-hold", sha=folder, type="tree", mode="040000")])
            if route == paths[1]:
                return dict(sha=folder, truncated=False, tree=copy.deepcopy(entries))
            if route.startswith("/git/blobs/"):
                digest = route.rsplit("/", 1)[1]
                raw = blobs[digest]
                return dict(sha=digest, size=len(raw), encoding="base64",
                            content=p.base64.b64encode(raw).decode())
            raise AssertionError(route)
        class Reader:
            def call(self, path, **kw):
                return read(path, **kw)
        reader = Reader()
        with patch.object(p, "main_is") as gov, patch.object(p, "main_identity") as main:
            with tempfile.TemporaryDirectory() as d:
                root = Path(d)
                p.stage_originals(reader, q, root, repo, True)
                self.assertEqual(calls, paths + ["/git/blobs/"+a["blob"] for a in q["assets"]])
                self.assertEqual({n: (root/n).read_bytes() for n in payloads}, payloads)
                p.staged_original_bytes(q, root)
                gov.assert_called_once_with(reader, p.GOV, q["gov"])
                main.assert_called_once_with(reader, repo, q)
            # New call must observe a fresh tree, and cached directory metadata
            # must never turn an invalid second path into an accepted original.
            calls.clear()
            with patch.dict(entries[1], mode="120000"), tempfile.TemporaryDirectory() as d:
                with self.assertRaisesRegex(ValueError, "DEV03_RESUME_READ_ORIGINAL_ASSERTION"):
                    p.stage_originals(reader, q, Path(d), repo, True)
                self.assertEqual(calls, paths + ["/git/blobs/"+q["assets"][0]["blob"]])
                self.assertEqual(gov.call_count, 1)
                self.assertEqual(main.call_count, 1)

    def test_controlled_draft_resume_requires_exact_prior_issue_and_verify(self):
        old=self.request("issue")
        prior=old["control"]
        q=dict(copy.deepcopy(old),action="resume",control="0"*40,resume_release_id=812,
               resume_issue=dict(run=80,job=81,head=prior))
        self.assertEqual(p.validate(p.PREFIX+json.dumps(q),private=True),q)
        self.assertTrue(p.private_draft_recovery(q))
        with self.assertRaises(ValueError):
            p.public_input(p.PREFIX+json.dumps(q))
        for change in (dict(resume_release_id=0),dict(resume_issue=dict(run=80,job=81,head=q["control"])),
                       dict(resume_issue=dict(run=80,job=81))):
            with self.assertRaises(ValueError):
                p.validate(p.PREFIX+json.dumps({**q,**change}),private=True)
        missing=dict(q);missing.pop("resume_issue")
        with self.assertRaises(ValueError):
            p.validate(p.PREFIX+json.dumps(missing),private=True)
        with patch.dict(q["proofs"][-1],head=q["control"]),self.assertRaisesRegex(ValueError,"APP07_VERIFICATION"):
            p.validate(p.PREFIX+json.dumps(q),private=True)
        owner=dict(id=p.OID,login=p.OWNER)
        steps=[dict(name=n,conclusion="success") for n in (
            "Bind fresh exact Owner request and reviewed protected main",
            "Read-only verify approved Private originals and owning identity",
            "Recheck live GOV and owning identity before issuance",
            "Recheck live Owner GO and trusted main immediately before write",
            "Always clean exact run-owned private staging")]
        steps.extend([dict(name="Existing isolated Publisher for exact approved original bytes",conclusion="failure"),
                      dict(name="Independently re-download all official remote assets read-only",conclusion="skipped")])
        run=dict(id=80,repository=dict(id=p.RID),head_sha=prior,head_branch="main",
                 path=".github/workflows/"+p.WORKFLOW,event="issue_comment",run_attempt=1,
                 status="completed",conclusion="failure",actor=owner,triggering_actor=owner,
                 display_title="VF Shared Publisher comment-99")
        ticket=dict(project="APP07",action="issue",control=prior,private_ticket="8"*32)
        row=dict(id=99,user=owner,author_association="OWNER",created_at="2026-01-01T00:00:00Z",
                 updated_at="2026-01-01T00:00:00Z",body=p.PREFIX+json.dumps(ticket))
        logs=Dev03PrivateIntegrationTests.history_fixture(self,80,prior)
        def read(api,repo,path="",**kw):
            if path=="/actions/runs/80": return run
            if path=="/issues/comments/99": return row
            if path.startswith("/compare/"): return dict(status="ahead",behind_by=0,merge_base_commit=dict(sha=prior))
            if path.endswith("/jobs?per_page=100"): return dict(total_count=1,jobs=[dict(id=81,run_id=80,name="publish",conclusion="failure",steps=steps)])
            raise AssertionError(path)
        with patch.object(p,"get",side_effect=read),patch.object(p,"dev03_history_log",side_effect=lambda *args:logs), \
             patch.object(p,"private_request",return_value={"request":old}),patch.object(p,"dev01_prior_verify") as verify:
            p.private_resume_prior_issue(object(),q)
            verify.assert_called_once_with(unittest.mock.ANY,old,project="APP07")
            with patch.dict(old,hold="f"*40),self.assertRaisesRegex(ValueError,"DEV03_RESUME_IDENTITY"):
                p.private_resume_prior_issue(object(),q)
            logs=logs.replace(b"DRAFT_UNIQUENESS",b"API_HTTP_403")
            with self.assertRaisesRegex(ValueError,"DEV03_HISTORY_"):
                p.private_resume_prior_issue(object(),q)

    def test_app08_future_fresh_draft_visibility_keeps_shared_gate(self):
        self.test_fresh_draft_visibility_wait_is_bounded_and_never_weakens_uniqueness(req("APP08","0.1.9"))

    def test_fresh_draft_visibility_wait_is_bounded_and_never_weakens_uniqueness(self,q=None):
        q=self.request("issue") if q is None else q
        repo=p.profile(q["project"])[0]
        tag="v"+q["version"]
        draft=dict(id=812,tag_name=tag,target_commitish=q["source"],draft=True,prerelease=False,
                   author=dict(id=p.OID,login=p.OWNER),name=q["project"]+" "+tag,
                   body=p.release_notes(q),assets=[])
        def read(api,r,path,**kw):
            self.assertEqual(r,repo)
            if path=="/releases/812": return copy.deepcopy(draft)
            if path=="/git/ref/tags/"+tag:
                self.assertTrue(kw.get("missing"))
                return None
            raise AssertionError(path)
        with patch.object(p,"get",side_effect=read) as direct, \
             patch.object(p,"release_inventory",side_effect=[[],[draft]]) as inv, \
             patch.object(p.time,"sleep") as delay:
            p.sole_draft(object(),repo,tag,812,q["source"],request=q,fresh_create=True)
            self.assertEqual(inv.call_count,2)
            delay.assert_called_once_with(p.DRAFT_CREATE_VISIBILITY_DELAY)
            direct.assert_called_once()
        with patch.object(p,"get",side_effect=read) as direct, \
             patch.object(p,"release_inventory",side_effect=[[],[]]) as inv, \
             patch.object(p.time,"sleep") as delay:
            with self.assertRaisesRegex(ValueError,"^"+p.DRAFT_CREATE_VISIBILITY_PENDING+"$"):
                p.sole_draft(object(),repo,tag,812,q["source"],request=q,fresh_create=True)
            self.assertEqual(inv.call_count,2)
            self.assertEqual(direct.call_count,3)
            delay.assert_called_once_with(p.DRAFT_CREATE_VISIBILITY_DELAY)
        for inventory in ([draft,draft],[dict(draft,id=813)],[dict(draft,author={})],
                          [dict(draft,body="altered")],ValueError("API_HTTP_403")):
            with self.subTest(inventory=inventory),patch.object(p,"get",side_effect=read), \
                 patch.object(p,"release_inventory",side_effect=[inventory]) as inv, \
                 patch.object(p.time,"sleep") as delay:
                with self.assertRaises(ValueError) as error:
                    p.sole_draft(object(),repo,tag,812,q["source"],request=q,fresh_create=True)
                self.assertNotEqual(str(error.exception),p.DRAFT_CREATE_VISIBILITY_PENDING)
                inv.assert_called_once()
                delay.assert_not_called()
        # The final check / existing-Draft path cannot generate a prospective
        # visibility witness, regardless of a later read becoming visible.
        with patch.object(p,"get",side_effect=read), \
             patch.object(p,"release_inventory",return_value=[]) as inv, \
             patch.object(p.time,"sleep") as delay:
            with self.assertRaisesRegex(ValueError,"^DRAFT_UNIQUENESS$"):
                p.sole_draft(object(),repo,tag,812,q["source"],request=q)
            self.assertEqual(inv.call_count,2)
            delay.assert_not_called()
        for changed in (dict(draft,assets=[{}]),dict(draft,body="changed"),dict(draft,id=813)):
            with patch.object(p,"get",side_effect=[draft,changed]), \
                 patch.object(p,"release_inventory",return_value=[]),patch.object(p.time,"sleep"):
                with self.assertRaises(ValueError) as error:
                    p.sole_draft(object(),repo,tag,812,q["source"],request=q,fresh_create=True)
                self.assertNotEqual(str(error.exception),p.DRAFT_CREATE_VISIBILITY_PENDING)
        with patch.object(p,"get",side_effect=[draft,draft,{"object":{"sha":q["source"]}}]), \
             patch.object(p,"release_inventory",return_value=[]),patch.object(p.time,"sleep"):
            with self.assertRaisesRegex(ValueError,"^TAG_RELEASE_EXISTS$"):
                p.sole_draft(object(),repo,tag,812,q["source"],request=q,fresh_create=True)

    def test_same_control_resume_requires_prospective_machine_visibility_reason(self):
        old=self.request("issue")
        prior=old["control"]
        q=dict(copy.deepcopy(old),action="resume",resume_release_id=812,
               resume_issue=dict(run=80,job=81,head=prior))
        self.assertEqual(p.validate(p.PREFIX+json.dumps(q),private=True),q)
        owner=dict(id=p.OID,login=p.OWNER)
        steps=[dict(name=n,conclusion="success") for n in (
            "Bind fresh exact Owner request and reviewed protected main",
            "Read-only verify approved Private originals and owning identity",
            "Recheck live GOV and owning identity before issuance",
            "Recheck live Owner GO and trusted main immediately before write",
            "Always clean exact run-owned private staging")]
        steps.extend([dict(name="Existing isolated Publisher for exact approved original bytes",conclusion="failure"),
                      dict(name="Independently re-download all official remote assets read-only",conclusion="skipped")])
        run=dict(id=80,repository=dict(id=p.RID),head_sha=prior,head_branch="main",
                 path=".github/workflows/"+p.WORKFLOW,event="issue_comment",run_attempt=1,
                 status="completed",conclusion="failure",actor=owner,triggering_actor=owner,
                 display_title="VF Shared Publisher comment-99")
        ticket=dict(project="APP07",action="issue",control=prior,private_ticket="8"*32)
        row=dict(id=99,user=owner,author_association="OWNER",created_at="2026-01-01T00:00:00Z",
                 updated_at="2026-01-01T00:00:00Z",body=p.PREFIX+json.dumps(ticket))
        legacy=Dev03PrivateIntegrationTests.history_fixture(self,80,prior,writer_contract=True)
        pending=legacy.replace(b"DRAFT_UNIQUENESS",p.DRAFT_CREATE_VISIBILITY_PENDING.encode())
        logs=legacy
        def read(api,repo,path="",**kw):
            if path=="/actions/runs/80": return run
            if path=="/issues/comments/99": return row
            if path.endswith("/jobs?per_page=100"): return dict(total_count=1,jobs=[dict(id=81,run_id=80,name="publish",conclusion="failure",steps=steps)])
            raise AssertionError(path)
        with patch.object(p,"get",side_effect=read),patch.object(p,"dev03_history_log",side_effect=lambda *args:logs), \
             patch.object(p,"private_request",return_value={"request":old}),patch.object(p,"dev01_prior_verify") as verify:
            with self.assertRaisesRegex(ValueError,"^DEV03_RESUME_CONTROL$"):
                p.private_resume_prior_issue(object(),q)
            verify.assert_not_called()
            logs=pending
            self.assertTrue(p.private_resume_prior_issue(object(),q))
            verify.assert_called_once_with(unittest.mock.ANY,old,project="APP07")
            for bad in (pending.replace(p.DRAFT_WRITER_CONTRACT,b""),
                        pending.replace(p.DRAFT_CREATE_VISIBILITY_PENDING.encode(),b"API_HTTP_403"),
                        pending.replace(b'"reason": "'+p.DRAFT_CREATE_VISIBILITY_PENDING.encode()+b'"',b'"reason": "DRAFT_UNIQUENESS"')):
                logs=bad
                with self.assertRaisesRegex(ValueError,"DEV03_HISTORY_"):
                    p.private_resume_prior_issue(object(),q)
            logs=pending
            with patch.dict(old,hold="f"*40),self.assertRaisesRegex(ValueError,"DEV03_RESUME_IDENTITY"):
                p.private_resume_prior_issue(object(),q)

    def test_controlled_draft_resume_strict_inventory_and_no_new_release(self):
        q=self.request("issue")
        q.update(action="resume",resume_release_id=812,resume_issue=dict(run=80,job=81,head=q["control"]),control="0"*40)
        # The normal writer uses the same verified byte-transfer routine.
        # Isolate the already-tested reviewed Git identity in this test.
        with tempfile.TemporaryDirectory() as d,patch.object(p,"main_identity"), \
             patch.object(p,"write_private",side_effect=lambda path,raw:path.write_bytes(raw)):
            root=Path(d);PublishTests.setup_stage(self,root,q);api=Fake(q)
            PublishTests.setup_resume_draft(self,api,q)
            api.rel["author"]=dict(login=p.OWNER,id=p.OID)
            api.empty_release_inventory_reads=2
            with self.assertRaisesRegex(ValueError,"RESUME_RELEASE_UNIQUENESS"):
                p.resume_publish(api,q,root)
            self.assertEqual(api.mutations,[])
            with patch.dict(api.rel,body="altered"),self.assertRaisesRegex(ValueError,"RESUME_RELEASE_CONTENT"):
                p.resume_publish(api,q,root)
            self.assertEqual(api.mutations,[])
            p.resume_publish(api,q,root)
            self.assertNotIn(("POST","/releases"),api.mutations)
            self.assertEqual(sum(x[0]=="UPLOAD" for x in api.mutations),4)
            self.assertFalse(api.rel["draft"])
            self.assertEqual(api.rel["id"],812)
            p.readback(api,q,root)

    def test_app07_exact_history_reader_no_fallback(self):
        repo = p.profile("APP07")[0]
        with patch.dict(p.os.environ, {"GH_TOKEN": "synthetic-token"}), patch.object(p.subprocess, "run") as call:
            call.return_value = p.subprocess.CompletedProcess([], 0, b"synthetic output", b"")
            self.assertEqual(p.exact_history_log(repo, 1, 2), b"synthetic output")
            self.assertEqual(call.call_count, 1)
            self.assertEqual(call.call_args.args[0],
                             ["gh", "run", "view", "1", "--repo", repo, "--attempt", "1", "--job", "2", "--log"])
            self.assertEqual(call.call_args.kwargs["env"]["GH_TOKEN"], "synthetic-token")
            call.reset_mock()
            call.return_value = p.subprocess.CompletedProcess([], 1, b"", b"HTTP 403")
            with self.assertRaises(ValueError):
                p.exact_history_log(repo, 1, 2)
            self.assertEqual(call.call_count, 1)

    def request(self, action="verify"):
        q = req("APP07", "0.1.6")
        q.update(action=action, integrated_source="2"*40, integrated_tree="3"*40)
        q["proofs"] = [dict(repo="OWNING", run=10, job=i, head=q["integrated_source"],
                            attempt=1, step=step) for i,step in
                       ((11,p.APP07_PRODUCT_STEP),(12,p.APP07_RETAIN_STEP))]
        if action=="issue":
            q["proofs"].append(dict(repo="SYS03",run=20,job=21,head=q["control"],attempt=1,
                                    step="Read-only verify approved Private originals and owning identity"))
        return q

    def test_private_only_and_exact_two_jobs(self):
        for action in ("verify","issue"):
            q=self.request(action)
            self.assertEqual(p.validate(p.PREFIX+json.dumps(q),private=True),q)
            with self.assertRaisesRegex(ValueError,"APP07_PRIVATE_REQUIRED"):
                p.public_input(p.PREFIX+json.dumps(q))
            ticket=dict(project="APP07",action=action,control=q["control"],private_ticket="9"*32)
            self.assertEqual(p.public_input(p.PREFIX+json.dumps(ticket)),ticket)
            for bad in (dict(run=99),dict(head="8"*40),dict(attempt=2),dict(step="other")):
                with patch.dict(q["proofs"][1],bad),self.assertRaises(ValueError):
                    p.validate(p.PREFIX+json.dumps(q),private=True)
        q=self.request("issue");q["proofs"].pop()
        with self.assertRaisesRegex(ValueError,"APP07_VERIFICATION"):
            p.validate(p.PREFIX+json.dumps(q),private=True)

    def test_prospective_exact_main_keeps_private_same_run_proofs(self):
        q = self.request()
        q.update(version="0.1.8", integrated_source=q["source"], integrated_tree=q["tree"])
        q["assets"] = [dict(path="private-hold/"+n, blob=p.blob(DATA),
                            bytes=len(DATA), sha256=p.sha(DATA))
                       for n in sorted(p.names("APP07", q["version"]))]
        for proof in q["proofs"]:
            proof["head"] = q["source"]
        self.assertEqual(p.validate(p.PREFIX+json.dumps(q),private=True),q)
        with self.assertRaisesRegex(ValueError,"INTEGRATED_IDENTITY"):
            p.validate(p.PREFIX+json.dumps(q))
        for bad in (dict(run=99),dict(head="8"*40),dict(attempt=2)):
            with patch.dict(q["proofs"][0],bad),self.assertRaises(ValueError):
                p.validate(p.PREFIX+json.dumps(q),private=True)
        q["version"]="0.1.7"
        with self.assertRaisesRegex(ValueError,"INTEGRATED_IDENTITY"):
            p.validate(p.PREFIX+json.dumps(q),private=True)

    def test_exact_main_structured_normal_merge_and_tree(self):
        q = self.request()
        q.update(version="0.1.8", integrated_source=q["source"], integrated_tree=q["tree"])
        for proof in q["proofs"]:
            proof["head"] = q["source"]
        repo,rid,_,_=p.profile("APP07")
        parent="7"*40
        head="8"*40
        owner=dict(id=p.OID,login=p.OWNER)
        rr=dict(id=rid,full_name=repo,private=True)
        pr=dict(number=42,state="closed",merged=True,merge_commit_sha=q["source"],
                user=owner,merged_by=owner,base=dict(ref="main",repo=rr),
                head=dict(sha=head,repo=rr))
        merged=dict(sha=q["source"],tree=dict(sha=q["tree"]),
                    parents=[dict(sha=parent),dict(sha=head)])
        def read(api, repository, path):
            self.assertEqual(repository,repo)
            return {"/pulls/42":pr,
                    "/git/commits/"+parent:dict(sha=parent,tree=dict(sha="6"*40))}[path]
        with patch.object(p,"reviewed_control_pr_number",return_value=42), \
             patch.object(p,"get",side_effect=read), \
             patch.object(p,"commit_tree") as check, \
             patch.object(p,"text_at",return_value=("0.1.7","5"*40)):
            p.app07_exact_main_identity(object(),repo,q,merged)
            self.assertEqual(check.call_args.args[2:],(head,q["tree"]))
            for drift in (dict(merged=False),dict(merge_commit_sha="9"*40),
                          dict(head=dict(sha="9"*40,repo=rr)),dict(base=dict(ref="other",repo=rr))):
                with patch.dict(pr,drift),self.assertRaisesRegex(ValueError,"APP07_EXACT_MAIN_PR"):
                    p.app07_exact_main_identity(object(),repo,q,merged)
            with patch.dict(merged,parents=[dict(sha=parent)]),self.assertRaisesRegex(ValueError,"APP07_EXACT_MAIN_PARENTS"):
                p.app07_exact_main_identity(object(),repo,q,merged)
            check.side_effect=ValueError("GIT_COMMIT_TREE")
            with self.assertRaisesRegex(ValueError,"GIT_COMMIT_TREE"):
                p.app07_exact_main_identity(object(),repo,q,merged)

    def test_original_receipt_binds_exact_candidate_and_local_gate(self):
        q=self.request()
        specs=p.assets(q)
        names=sorted(n for n in specs if n.endswith(".zip"))
        receipt=dict(status="QUALIFIED_ORIGINAL_PREPUBLICATION_NOT_ISSUED",
                     project="P01_STARTNEW",canonical_project="APP07",source_sha=q["source"],
                     tree_sha=q["tree"],version=q["version"],run=10,full_install_3db=True,
                     legacy_transaction_success_and_rollback=False,
                     local_candidate_transaction_success_and_rollback=True,
                     permanent_remote_apply="SEPARATE_REQUIRED",formal_release=False,
                     production_authorized=False,migration_authorized=False,
                     from_version="0.1.5",from_source_sha="9"*40,
                     assets={n:{k:specs[n][k] for k in ("bytes","sha256")} for n in names})
        sums="".join(specs[n]["sha256"]+"  "+n+"\n" for n in names).encode()
        p.app07_originals(q,receipt,sums)
        for bad in (dict(run=11),dict(formal_release=True),dict(full_install_3db=False),
                    dict(permanent_remote_apply="PASS"),dict(from_version="0.1.6")):
            with patch.dict(receipt,bad),self.assertRaisesRegex(ValueError,"APP07_ORIGINAL_PROVENANCE"):
                p.app07_originals(q,receipt,sums)
        with self.assertRaisesRegex(ValueError,"APP07_ORIGINAL_SUMS"):
            p.app07_originals(q,receipt,b"incorrect")

    def test_reviewed_control_locator_ignores_titles_and_rejects_ambiguity(self):
        repo = p.profile("APP07")[0]
        merge = "a" * 40
        other = "b" * 40
        route = "repos/" + repo + "/commits/" + merge + "/pulls?per_page=100"
        class Reader:
            def __init__(self, rows):
                self.rows = rows
                self.calls = []
            def call(self, path, **kw):
                self.calls.append((path, kw))
                return self.rows
        row = dict(number=185, state="closed", merged_at="2026-01-01T00:00:00Z",
                   merge_commit_sha=merge)
        for fields in ({}, {"title":"arbitrary edited title"},
                       {"title":"Merge pull request #999 from example/other"},
                       {"message":"Merge #999: misleading title"}):
            reader=Reader([dict(row, **fields), dict(row, number=186, merge_commit_sha=other)])
            self.assertEqual(p.reviewed_control_pr_number(reader, repo, merge),185)
            self.assertEqual(reader.calls,[(route,{})])
        for rows in ([], [dict(row, number=0)], [dict(row, number=True)],
                     [dict(row, state="open")], [dict(row, merged_at=None)],
                     [dict(row, merge_commit_sha=other)], [row,dict(row,number=186)],
                     [row, row], [row]*100, {"items":[row]}, [None]):
            with self.subTest(rows=rows), self.assertRaisesRegex(ValueError,"REVIEWED_CONTROL_PR"):
                p.reviewed_control_pr_number(Reader(rows), repo, merge)
        reader=Reader([row])
        with self.assertRaisesRegex(ValueError,"REVIEWED_CONTROL_PR"):
            p.reviewed_control_pr_number(reader,repo,"main")
        self.assertEqual(reader.calls,[])

    def test_reviewed_history_restored_mode_and_no_product_drift(self):
        q=self.request()
        api=IntegrationAPI(q)
        repo,rid,_,_=p.profile("APP07")
        owner=dict(id=p.OID,login=p.OWNER)
        scope=dict(id=rid,full_name=repo,private=True)
        paths=sorted(p.APP07_CONTROL_FILES)
        for i,path in enumerate(paths):
            api.before.append(dict(path=path,type="blob",mode="100755" if path.startswith("scripts/") else "100644",
                                   sha=format(500+i,"040x"),size=100))
        original=copy.deepcopy(api.before)
        extra={}
        previous=q["source"]
        previous_tree=q["tree"]
        current=copy.deepcopy(original)
        harness=next(x for x in current if x["path"].startswith("scripts/"))
        for i,mode in enumerate(("100644","100755")):
            head,merge,tree=[format(600+i*3+j,"040x") for j in range(3)]
            number=30+i*7
            harness.update(mode=mode,sha=format(700,"040x"))
            extra.update({
                "/git/commits/"+head:dict(sha=head,tree=dict(sha=tree)),
                "/git/commits/"+merge:dict(sha=merge,tree=dict(sha=tree),parents=[dict(sha=previous),dict(sha=head)]),
                "/compare/"+previous+"..."+head:dict(status="ahead",behind_by=0,merge_base_commit=dict(sha=previous)),
                "/commits/"+merge+"/pulls?per_page=100":[dict(number=number,state="closed",merged_at="2026-01-01T00:00:00Z",merge_commit_sha=merge)],
                "/pulls/"+str(number):dict(number=number,state="closed",merged=True,user=owner,merged_by=owner,
                    head=dict(sha=head,repo=scope),base=dict(ref="main",repo=scope),merge_commit_sha=merge,changed_files=1),
                "/pulls/"+str(number)+"/files?per_page=100":[dict(filename=harness["path"],status="modified",sha=harness["sha"] if i==0 else None)],
                "/git/trees/"+tree+"?recursive=1":dict(sha=tree,truncated=False,tree=copy.deepcopy(current)),
            })
            if i==0: middle=tree
            previous,previous_tree=merge,tree
        q.update(integrated_source=previous,integrated_tree=previous_tree)
        for proof in q["proofs"]: proof["head"]=previous
        api.main=previous;api.after=copy.deepcopy(current)
        def call(path,**kw):
            route=path.removeprefix("repos/"+repo)
            return extra[route] if route in extra else api.call(path,**kw)
        class Reader:
            def call(self,path,**kw): return call(path,**kw)
        reader=p.App03MergeEvidence(Reader(),project="APP07")
        p.main_identity(reader,repo,q)
        writer=p.App03MergeEvidence(Reader(),copy.deepcopy(reader.records),project="APP07")
        p.main_identity(writer,repo,q)
        # Both actual merge records may have arbitrary or absent messages.
        # The owning reader can consume the same complete history function,
        # while the Publisher continues to require its independent files proof.
        extra["/git/commits/"+previous]["message"]="not a PR title"
        original_inventory=p.tree_inventory(Reader(),repo,q["tree"])
        integrated_inventory=p.tree_inventory(Reader(),repo,q["integrated_tree"])
        args=(Reader(),repo,q["source"],q["tree"],q["integrated_source"],q["integrated_tree"])
        discovered=p.reviewed_control_history(*args,None,original_inventory,integrated_inventory)
        pinned=p.reviewed_control_history(*args,37,original_inventory,integrated_inventory)
        self.assertEqual(discovered,pinned)
        self.assertEqual([x["pr"] for x in discovered],[37,30])
        last=extra["/pulls/37"]
        for drift in ({"merged":False},{"merge_commit_sha":"9"*40},
                      {"head":dict(sha="9"*40,repo=scope)},
                      {"base":dict(ref="main",repo=dict(scope,id=rid+1))},
                      {"merged_by":dict(owner,id=p.OID+1)}):
            with patch.dict(last,drift), self.assertRaisesRegex(ValueError,"REVIEWED_CONTROL_PR"):
                p.reviewed_control_history(*args,None,original_inventory,integrated_inventory)
        with self.assertRaisesRegex(ValueError,"REVIEWED_CONTROL_PR"):
            p.reviewed_control_history(*args,None,original_inventory,integrated_inventory,latest_head="9"*40)

        # Actual PR-files shape for a pure mode change: explicit null SHA.
        # Deny null for content changes, an incorrect hash, missing SHA, or
        # a mode change that also changes the blob.
        first_row=extra["/pulls/30/files?per_page=100"][0]
        last_row=extra["/pulls/37/files?per_page=100"][0]
        with patch.dict(first_row,{"sha":None}),self.assertRaisesRegex(ValueError,"REVIEWED_CONTROL_PR_BLOB"):
            p.main_identity(Reader(),repo,q)
        with patch.dict(last_row,{"sha":"9"*40}),self.assertRaisesRegex(ValueError,"REVIEWED_CONTROL_PR_BLOB"):
            p.main_identity(Reader(),repo,q)
        with patch.dict(last_row,clear=False):
            del last_row["sha"]
            with self.assertRaisesRegex(ValueError,"REVIEWED_CONTROL_PR_BLOB"):
                p.main_identity(Reader(),repo,q)
        middle_rows=extra["/git/trees/"+middle+"?recursive=1"]["tree"]
        middle_rows[0]=dict(middle_rows[0],sha="9"*40)
        with self.assertRaisesRegex(ValueError,"REVIEWED_CONTROL_DIFF"):
            p.main_identity(Reader(),repo,q)


    def test_recovery_only_accepts_exact_cancelled_zero_step_and_original_byte_witness(self):
        q=self.request()
        q["proofs"][0]["head"]="8"*40
        q["proofs"][1]["run"]=20
        product,retain=p.app07_owning_proofs(q)
        self.assertEqual(p.validate(p.PREFIX+json.dumps(q),private=True),q)
        with self.assertRaisesRegex(ValueError,"APP07_PRIVATE_REQUIRED"):
            p.public_input(p.PREFIX+json.dumps(q))
        old=[dict(id=product["job"],name="native-heavy"),
             dict(id=13,name="retained-stable-originals",status="completed",conclusion="cancelled",
                  runner_id=0,runner_name="",steps=[],labels=["self-hosted","Linux","X64","vf-p01"])]
        new=[dict(id=22,name="native-heavy",status="completed",conclusion="skipped",runner_id=0,runner_name="",steps=[]),
             dict(id=retain["job"],name="retained-stable-originals")]
        repo,rid,_,_=p.profile("APP07")
        remote={**{k:q[k] for k in ("source","tree","hold","hold_tree","assets")},
                "repository":repo,"repository_id":rid,"ref":"refs/heads/private-hold/app07-v"+q["version"]}
        def logs(row,origin=13):
            lines=["VF_STABLE_HOLD_RECOVERY_ORIGIN=PASS;RUN=10;JOB=11;OLD_HOLD_JOB="+str(origin),
                   "VF_STABLE_HOLD=PASS;ORIGIN_JOB=11",
                   "VF_STABLE_REMOTE_ORIGINALS="+json.dumps(row)]
            return ("\n".join("2026-01-01T00:00:00.000Z "+line for line in lines)+"\n").encode()
        p.app07_recovery_witness(q,old,new,logs(remote))
        cli=b"".join(b"retained-stable-originals\tRetain originals\t"+line+b"\n"
                     for line in logs(remote).splitlines())
        p.app07_recovery_witness(q,old,new,cli)
        with self.assertRaisesRegex(ValueError,"APP07_RECOVERY_LOG"):
            p.app07_recovery_witness(q,old,new,cli.replace(b"retained-stable-originals\t",b"native-heavy\t"))
        for drift in ({"runner_id":1},{"steps":[{}]},{"conclusion":"success"},{"labels":["vf-p01"]}):
            with patch.dict(old[1],drift),self.assertRaisesRegex(ValueError,"APP07_RECOVERY_ZERO_STEP"):
                p.app07_recovery_witness(q,old,new,logs(remote))
        with patch.dict(new[0],{"conclusion":"success"}),self.assertRaisesRegex(ValueError,"APP07_RECOVERY_ZERO_STEP"):
            p.app07_recovery_witness(q,old,new,logs(remote))
        with self.assertRaisesRegex(ValueError,"APP07_RECOVERY_LOG"):
            p.app07_recovery_witness(q,old,new,logs(remote,14))
        with self.assertRaisesRegex(ValueError,"APP07_RECOVERY_BYTES"):
            p.app07_recovery_witness(q,old,new,logs(dict(remote,hold="7"*40)))
        with self.assertRaisesRegex(ValueError,"APP07_RECOVERY_BYTES"):
            p.app07_recovery_witness(q,old,new,logs(dict(remote,assets=[])))
        # Receipt origin must remain product Run even if request order changes.
        q["proofs"].reverse()
        self.assertEqual(p.app07_owning_proofs(q)[0]["run"],10)


    def test_exact_missing_ref_origin_is_original_normal_merge(self):
        q=self.request()
        q.update({"project":"APP07","version":"0.1.7","source":"e6a00e6dd8b9d9ea7979983d169bc650daa47799",
                  "tree":"8a6ebd29db0ba2d2a6b908fec282595a86fca84c",
                  "integrated_source":"40bf4419226689713518916d4d7b44168359f691",
                  "integrated_tree":"65fe58bee1f7c535d0d9b66cdb4a7d615a689acc",
                  "hold":"9443726e21e8e1708840d0372e31f53243b24018",
                  "hold_tree":"ece12680757f21361cf19402442a42726ad22cd3"})
        product=dict(run=52146900109,job=161248550689,head=q["source"],attempt=1)
        retain=dict(run=52151043989,job=161261791750,head=q["integrated_source"],attempt=1)
        repo,rid,_,_=p.profile("APP07")
        parent="00f184f4ddf66b16dab5e9aca4ecbe5462d7b800"
        head="b99097a6eb5a132c0ca2874ba4016b1ec64ad6e9"
        owner=dict(id=p.OID,login=p.OWNER)
        scope=dict(id=rid,full_name=repo,private=True)
        pr=dict(number=184,state="closed",merged=True,merge_commit_sha=q["source"],
                user=owner,merged_by=owner,head=dict(sha=head,repo=scope),
                base=dict(ref="main",repo=scope),changed_files=1)
        source_commit=dict(sha=q["source"],tree=dict(sha=q["tree"]),parents=[dict(sha=parent),dict(sha=head)])
        history=[dict(merge=q["integrated_source"],tree=q["integrated_tree"])]
        def check():
            with patch.object(p,"reviewed_control_pr_number",return_value=184),patch.object(p,"get",return_value=pr),patch.object(p,"commit_tree") as verify:
                p.app07_original_release_origin(object(),repo,q,source_commit,history,product,retain)
                if p.app07_missing_ref_recovery(q,product,retain):
                    self.assertEqual(verify.call_args.args[1:],(repo,head,q["tree"]))
        check()
        for drift in (dict(merged=False),dict(number=185),dict(merge_commit_sha="9"*40),
                      dict(merged_by={"id":p.OID+1,"login":p.OWNER}),
                      dict(head=dict(sha="9"*40,repo=scope)),dict(changed_files=2),
                      dict(base=dict(ref="main",repo=dict(scope,id=rid+1)))):
            with patch.dict(pr,drift),self.assertRaisesRegex(ValueError,"APP07_RECOVERY_ORIGIN_HISTORY"):
                check()
        with patch.dict(source_commit,parents=[dict(sha=parent)]),self.assertRaisesRegex(ValueError,"APP07_RECOVERY_ORIGIN_HISTORY"):
            check()
        for drift in (dict(run=52146900110),dict(attempt=2),dict(head="9"*40)):
            with patch.dict(product,drift),self.assertRaisesRegex(ValueError,"APP07_RECOVERY_ORIGIN_HISTORY"):
                check()
        with patch.dict(q,hold="9"*40),self.assertRaisesRegex(ValueError,"APP07_RECOVERY_ORIGIN_HISTORY"):
            check()
        with patch.dict(product,head=q["integrated_source"]):
            check()
        # The exact historical retention remains the same after reviewed
        # control-only merges. A different or absent retention merge/tree
        # never qualifies, even when the current integrated main is valid.
        later="83df54fddc3f6496b3215136a3b73ec04700f4f1"
        later_tree="a320c3d1edd0ba1e6230038f91ecd8e1832854a5"
        with patch.dict(q,integrated_source=later,integrated_tree=later_tree):
            history.insert(0,dict(merge=later,tree=later_tree))
            check()
            with patch.dict(history[1],tree="9"*40),self.assertRaisesRegex(ValueError,"APP07_RECOVERY_ORIGIN_HISTORY"):
                check()
            anchor=history.pop()
            with self.assertRaisesRegex(ValueError,"APP07_RECOVERY_ORIGIN_HISTORY"):
                check()
            history.append(anchor)
            history.pop(0)
        with patch.dict(q,integrated_tree="9"*40),self.assertRaisesRegex(ValueError,"APP07_RECOVERY_ORIGIN_HISTORY"):
            check()

    def test_exact_missing_reserved_ref_origin_and_proof_refs(self):
        q=self.request()
        q.update({"project":"APP07","version":"0.1.7","source":"e6a00e6dd8b9d9ea7979983d169bc650daa47799","tree":"8a6ebd29db0ba2d2a6b908fec282595a86fca84c","integrated_source":"40bf4419226689713518916d4d7b44168359f691","integrated_tree":"65fe58bee1f7c535d0d9b66cdb4a7d615a689acc","hold":"9443726e21e8e1708840d0372e31f53243b24018","hold_tree":"ece12680757f21361cf19402442a42726ad22cd3"})
        q["assets"]=[dict(path="release-inputs/v0.1.7/"+name,blob=format(i+1,"040x"),
                          bytes=i+10,sha256=format(i+1,"064x"))
                     for i,name in enumerate(sorted(p.names("APP07","0.1.7")))]
        q["proofs"]=[dict(repo="OWNING",run=52146900109,job=161248550689,head=q["source"],attempt=1,step=p.APP07_PRODUCT_STEP),
                     dict(repo="OWNING",run=52151043989,job=161261791750,head=q["integrated_source"],attempt=1,step=p.APP07_RETAIN_STEP)]
        product,retain=p.app07_owning_proofs(q)
        self.assertTrue(p.app07_missing_ref_recovery(q,product,retain))
        def job(proof,jid,name,status,required=(),failed=()):
            return dict(id=jid,name=name,run_id=proof["run"],head_sha=proof["head"],status="completed",
                        conclusion=status,runner_name="VF-P01-HyperV" if status!="skipped" else None,
                        runner_id=21 if status!="skipped" else None,labels=["vf-p01"],
                        steps=[dict(name=x,conclusion="success") for x in required]+
                              [dict(name=x,conclusion="failure") for x in failed])
        common=("Reserve run-owned Hold workspace","Read pinned shared Hold transport","Clean only run-owned shared checkout")
        old=[job(product,product["job"],"native-heavy","success",(
            "Trusted exact native request and fresh workspace","Exact native Git checkout (no external Action download)",
            p.APP07_PRODUCT_STEP,"Retain qualified original spool for same-run private Hold","Always erase only admitted checkout")),
             job(product,161249917355,"retained-stable-originals","failure",common,(p.APP07_RETAIN_STEP,)),
             job(product,161249919972,"retained-development-experience","skipped")]
        new=[job(retain,retain["job"],"retained-stable-originals","success",common+(p.APP07_RETAIN_STEP,)),
             job(retain,161261793252,"native-heavy","skipped"),
             job(retain,161261793556,"retained-development-experience","skipped")]
        ledger={p.file_name(a):{k:a[k] for k in ("blob","bytes","sha256")} for a in q["assets"]}
        record=dict(project="APP07",version=q["version"],source=q["source"],tree=q["tree"],main=q["source"],
                    main_tree=q["tree"],pr=184,run_id=product["run"],assets=ledger)
        repo,rid,_,_=p.profile("APP07")
        remote=dict(repository=repo,repository_id=rid,ref="refs/heads/private-hold/app07-v0.1.7",
                    **{k:q[k] for k in ("source","tree","hold","hold_tree","assets")})
        def log(lines,name):
            return "".join(name+"\tstep\t2026-01-01T00:00:00.000Z "+v+"\n" for v in lines).encode()
        pl=log(["VF_NATIVE_SOURCE="+q["source"],"VF_NATIVE_TREE="+q["tree"],
                "P11_PREPUBLICATION_LOCAL_TRANSACTION=PASS;FROM=0.1.5;TO=0.1.7;REMOTE_APPLY_NOT_CLAIMED",
                "VF_STABLE_FINAL_ORIGINALS=PASS;VERSION=0.1.7","VF_STABLE_ORIGINAL_SPOOL=READY;NO_ARTIFACT_UPLOAD",
                "VF_NATIVE_WORKSPACE_CLEANUP=PASS"],"native-heavy")
        fl=log(["  VF_ACCEPTED_ORIGINALS: "+json.dumps(record),
                '  File "/synthetic/shared_private_hold.py", line 303, in retain',
                '  File "/synthetic/shared_private_hold.py", line 196, in check_reserved',
                '  File "/synthetic/shared_private_hold.py", line 188, in checked_ref',
                "urllib.error.HTTPError: HTTP Error 404: Not Found",
                "VF_STABLE_HOLD_WORKSPACE_CLEANUP=PASS"],"retained-stable-originals")
        rl=log(["VF_STABLE_HOLD_RECOVERY_ORIGIN=PASS;RUN=52146900109;JOB=161248550689;OLD_HOLD_JOB=161249917355",
                "VF_STABLE_MISSING_REF_RECOVERY_PREFLIGHT=PASS","VF_STABLE_HOLD=PASS;ORIGIN_JOB=161248550689",
                "VF_STABLE_REMOTE_ORIGINALS="+json.dumps(remote),"VF_STABLE_HOLD_WORKSPACE_CLEANUP=PASS"],"retained-stable-originals")
        def verify(product_raw=pl,failed_raw=fl,raw=rl):
            p.app07_recovery_witness(q,old,new,raw,product_raw=product_raw,failed_raw=failed_raw)
        verify()
        for wrong in (fl.replace(b"HTTP Error 404",b"HTTP Error 403"),
                      fl.replace(b"in checked_ref",b"in push"),
                      fl.replace(b'"pr": 184',b'"pr": 185'),
                      fl.replace(b'"bytes": 10',b'"bytes": 99'),
                      fl.replace(b"WORKSPACE_CLEANUP=PASS",b"WORKSPACE_CLEANUP=FAIL")):
            self.assertNotEqual(fl,wrong)
            with self.assertRaises(ValueError):verify(failed_raw=wrong)
        for wrong in (rl.replace(b"OLD_HOLD_JOB=161249917355",b"OLD_HOLD_JOB=161249917356"),
                      rl.replace(b"RECOVERY_PREFLIGHT=PASS",b"RECOVERY_PREFLIGHT=FAIL"),
                      rl.replace(b"WORKSPACE_CLEANUP=PASS",b"WORKSPACE_CLEANUP=FAIL"),
                      rl.replace(q["hold"].encode(),b"9"*40)):
            with self.assertRaises(ValueError):verify(raw=wrong)
        with self.assertRaises(ValueError):verify(product_raw=pl.replace(b"SPOOL=READY",b"SPOOL=FAIL"))
        for row,patch_ in ((old[0],dict(conclusion="failure")),(old[1],dict(runner_id=22)),
                           (old[1],dict(conclusion="cancelled")),(old[2],dict(conclusion="success")),
                           (new[1],dict(steps=[{}])),(new[0],dict(head_sha="9"*40))):
            with patch.dict(row,patch_),self.assertRaises(ValueError):verify()
        with patch.dict(q,source="9"*40),self.assertRaises(ValueError):verify()
        owner=dict(id=p.OID,login=p.OWNER)
        def read(api,repository,path):
            self.assertEqual(repository,repo)
            for proof,rows,outcome in ((product,old,"failure"),(retain,new,"success")):
                base="/actions/runs/"+str(proof["run"])
                if path==base:return dict(id=proof["run"],repository=dict(id=rid),head_sha=proof["head"],
                    run_attempt=1,status="completed",conclusion=outcome,event="issue_comment",head_branch="main",
                    path=".github/workflows/vf-native-heavy.yml",actor=owner,triggering_actor=owner)
                if path==base+"/attempts/1/jobs?per_page=100":return dict(total_count=len(rows),jobs=rows)
            raise AssertionError(path)
        history={(retain["run"],retain["job"]):rl,(product["run"],product["job"]):pl,(product["run"],161249917355):fl}
        with patch.object(p,"get",side_effect=read),patch.object(p,"exact_history_log",side_effect=lambda repo,run,job:history[(run,job)]) as reader:
            p.proof_refs(object(),q,repo)
            self.assertEqual(reader.call_count,3)
            with patch.dict(q,integrated_source="83df54fddc3f6496b3215136a3b73ec04700f4f1",
                            integrated_tree="a320c3d1edd0ba1e6230038f91ecd8e1832854a5"):
                self.assertEqual(p.app07_owning_proofs(q)[1]["head"],retain["head"])
                p.proof_refs(object(),q,repo)
                self.assertEqual(reader.call_count,6)
                with patch.dict(q,hold="9"*40),self.assertRaisesRegex(ValueError,"APP07_OWNING_PROOFS"):
                    p.app07_owning_proofs(q)
            with patch.dict(q,hold="9"*40),self.assertRaisesRegex(ValueError,"PROOF_RUN"):
                p.proof_refs(object(),q,repo)


class App08OriginalRecoveryTests(unittest.TestCase):
    def request(self, action="verify"):
        q=req("APP08","0.1.7")
        q.update(action=action, integrated_source="2"*40, integrated_tree="3"*40)
        q["reviewed_control"]=dict(pr=42,source="8"*40,tree=q["integrated_tree"],merge=q["integrated_source"],
                                   run=20,job=21,original_pr=41,failed_hold=12)
        q["assets"]=[dict(a,path="release-inputs/v0.1.7/"+p.file_name(a)) for a in q["assets"]]
        q["proofs"]=[dict(repo="OWNING",run=10,job=11,head=q["source"],attempt=1,step=p.APP08_RECOVERY_PRODUCT),
                     dict(repo="OWNING",run=20,job=21,head=q["source"],attempt=1,step=p.APP08_RECOVERY_CONTROL),
                     dict(repo="OWNING",run=30,job=31,head=q["integrated_source"],attempt=1,step=p.APP08_RECOVERY_RETAIN)]
        if action=="issue":
            q["proofs"].append(dict(repo="SYS03",run=40,job=41,head=q["control"],attempt=1,step="Read-only verify approved Private originals and owning identity"))
        return q

    def test_private_recovery_only_with_all_distinct_proofs_and_prior_verify(self):
        for action in ("verify","issue"):
            q=self.request(action)
            self.assertEqual(p.validate(p.PREFIX+json.dumps(q),private=True),q)
            with self.assertRaisesRegex(ValueError,"APP08_RECOVERY_PRIVATE_REQUIRED"):parse(q)
            ticket=dict(action=action,project="APP08",control=q["control"],private_ticket="9"*32)
            self.assertEqual(p.public_input(p.PREFIX+json.dumps(ticket)),ticket)
            with self.assertRaises(ValueError):p.public_input(p.PREFIX+json.dumps(dict(ticket,action="resume")))
            for kind in ("version","attempt","failed-job","control-head","retain-head","missing-proof","asset-path","resume"):
                bad=copy.deepcopy(q)
                if kind=="version":bad["version"]="0.1.8"
                elif kind=="attempt":bad["proofs"][0]["attempt"]=2
                elif kind=="failed-job":bad["reviewed_control"]["failed_hold"]=11
                elif kind=="control-head":bad["proofs"][1]["head"]="9"*40
                elif kind=="retain-head":bad["proofs"][2]["head"]=q["source"]
                elif kind=="missing-proof":bad["proofs"].pop()
                elif kind=="asset-path":bad["assets"][0]["path"]="private-hold/"+p.file_name(bad["assets"][0])
                elif kind=="resume":bad["action"]="resume"
                with self.subTest(kind=kind),self.assertRaises(ValueError):p.validate(p.PREFIX+json.dumps(bad),private=True)

    def test_recovery_log_and_job_witness_rejects_wrong_origin_bytes_and_write_failure(self):
        q=self.request()
        rr,product,control,retain=p.app08_recovery_request(q)
        def job(id,name,status,required=(),failure=None):
            return dict(id=id,name=name,status="completed",conclusion=status,runner_name="VF-P02-HyperV" if status!="skipped" else None,
                        steps=[dict(name=x,conclusion="success") for x in required]+([dict(name=failure,conclusion="failure")] if failure else []))
        common=("Reserve run-owned Hold workspace","Read pinned shared Hold transport","Clean only run-owned shared checkout")
        old=[job(11,"native-heavy","success",("Trusted Owner event and exact request identity","Verify live same-repository Owner PR identity",
                         "Exact native Git checkout (no external Action download)",p.APP08_RECOVERY_PRODUCT,"Always erase only admitted checkout")),
             job(12,"retained-maintenance-originals","failure",common,p.APP08_RECOVERY_RETAIN),
             job(13,"retained-v015-originals","skipped"),job(14,"retained-private-ux-evidence","skipped")]
        ctrl=[job(21,"bootstrap","success",("Trusted exact native request and fresh workspace",p.APP08_RECOVERY_CONTROL,"Always erase only admitted checkout"))]
        new=[job(31,p.APP08_RECOVERY_JOB,"success",common+(p.APP08_RECOVERY_RETAIN,)),
             job(32,"native-heavy","skipped"),job(33,"retained-v015-originals","skipped"),
             job(34,"retained-private-ux-evidence","skipped"),job(35,"retained-maintenance-originals","skipped")]
        ledger={p.file_name(a):{k:a[k] for k in ("bytes","sha256","blob")} for a in q["assets"]}
        receipt=dict(project="APP08",version=q["version"],source=q["source"],tree=q["tree"],run_id=10,pr=41,assets=ledger)
        remote=dict(source=q["source"],tree=q["tree"],hold=q["hold"],hold_tree=q["hold_tree"],repository=p.profile("APP08")[0],
                    repository_id=p.profile("APP08")[1],ref="refs/heads/private-hold/app08-v0.1.7",assets=sorted(q["assets"],key=lambda a:a["path"]))
        def log(rows,job_name=None):
            prefix=job_name+"\tstep\t" if job_name else ""
            return "".join(prefix+"2026-01-01T00:00:00.000Z "+x+"\n" for x in rows).encode()
        logs=[log(["P12_MAINTENANCE_ORIGINALS="+json.dumps(receipt),"P12_MAINTENANCE_PACKAGE_AND_UPGRADE=PASS","VF_NATIVE_WORKSPACE_CLEANUP=PASS"],"native-heavy"),
              log(['  File "/synthetic/shared_private_hold.py", line 303, in retain',
                   '  File "/synthetic/shared_private_hold.py", line 196, in check_reserved',
                   '  File "/synthetic/shared_private_hold.py", line 188, in checked_ref',
                   "urllib.error.HTTPError: HTTP Error 404: Not Found","P12_MAINTENANCE_HOLD_WORKSPACE_CLEANUP=PASS"],"retained-maintenance-originals"),
              log(["VF_NATIVE_SOURCE="+rr["source"],"VF_NATIVE_TREE="+rr["tree"],"VF_NATIVE_P02_PRODUCT_SOURCE_GUARDS=PASS","VF_NATIVE_LIGHT_WORKSPACE_CLEANUP=PASS"],"bootstrap"),
              log(["P12_V017_RECOVERY_SPOOL=PASS;ORIGIN=10;ASSETS=7","P12_V017_RECOVERY_PREFLIGHT=PASS","P12_V017_RECOVERY_HOLD=PASS;ORIGIN_JOB=11;FAILED_HOLD=12",
                   "P12_MAINTENANCE_REMOTE_ORIGINALS="+json.dumps(remote),"P12_MAINTENANCE_HOLD_WORKSPACE_CLEANUP=PASS"],p.APP08_RECOVERY_JOB)]
        p.app08_recovery_witness(q,old,ctrl,new,*logs)
        for index,from_,to in ((0,b'"run_id": 10',b'"run_id": 99'),(1,b"in checked_ref",b"in push"),
                               (1,b"HTTP Error 404",b"HTTP Error 403"),(2,b"GUARDS=PASS",b"GUARDS=FAIL"),
                               (3,b"FAILED_HOLD=12",b"FAILED_HOLD=13"),(3,b'"bytes": ',b'"unknown": '),
                               (3,b"P12_V017_RECOVERY_PREFLIGHT=PASS",b"\x1b[36;1mP12_V017_RECOVERY_PREFLIGHT=PASS")):
            wrong=list(logs);wrong[index]=wrong[index].replace(from_,to)
            self.assertNotEqual(wrong[index],logs[index])
            with self.subTest(index=index,from_=from_),self.assertRaises(ValueError):
                p.app08_recovery_witness(q,old,ctrl,new,*wrong)
        for rows,index,patch_ in ((old,0,dict(conclusion="failure")),(old,1,dict(conclusion="cancelled")),
                                 (new,1,dict(conclusion="success")),(ctrl,0,dict(runner_name="other"))):
            with patch.dict(rows[index],patch_),self.assertRaises(ValueError):p.app08_recovery_witness(q,old,ctrl,new,*logs)

    def test_exact_single_control_merge_and_frozen_product_inventory(self):
        q=self.request(); r=q["reviewed_control"]
        api=IntegrationAPI(q); repo,rid,_,_=p.profile("APP08")
        owner=dict(id=p.OID,login=p.OWNER);scope=dict(id=rid,full_name=repo,private=True)
        before=copy.deepcopy(api.before);after=copy.deepcopy(before)
        for i,n in enumerate(sorted(p.APP08_RECOVERY_FILES)):
            before.append(dict(path=n,type="blob",mode="100644",sha=format(100+i,"040x"),size=100))
            after.append(dict(path=n,type="blob",mode="100644",sha=format(200+i,"040x"),size=120))
        api.before,api.after=before,after
        pr=dict(number=42,state="closed",merged=True,merge_commit_sha=r["merge"],changed_files=2,user=owner,merged_by=owner,
                base=dict(ref="main",repo=scope),head=dict(sha=r["source"],repo=scope))
        original=dict(pr,number=41,merge_commit_sha=q["source"],head=dict(sha="9"*40,repo=scope))
        files=[dict(filename=row["path"],status="modified",sha=row["sha"]) for row in after if row["path"] in p.APP08_RECOVERY_FILES]
        merge=dict(sha=r["merge"],tree=dict(sha=r["tree"]),parents=[dict(sha=q["source"]),dict(sha=r["source"])])
        routes={"/git/commits/"+r["merge"]:merge,"/git/commits/"+r["source"]:dict(sha=r["source"],tree=dict(sha=r["tree"])),
                "/pulls/42":pr,"/pulls/41":original,"/pulls/42/files?per_page=100":files}
        class Reader:
            def call(self,path,**kw):
                route=path.removeprefix("repos/"+repo)
                return routes[route] if route in routes else api.call(path,**kw)
        reader=p.App03MergeEvidence(Reader(),project="APP08")
        p.main_identity(reader,repo,q)
        p.main_identity(p.App03MergeEvidence(Reader(),copy.deepcopy(reader.records),project="APP08"),repo,q)
        for path in ("VERSION","src/app.php","docs/authority/CURRENT.md",next(iter(p.APP08_RECOVERY_FILES))):
            row=next(x for x in after if x["path"]==path)
            with patch.dict(row,mode="100755"),self.assertRaises(ValueError):p.main_identity(Reader(),repo,q)
        with patch.dict(merge,parents=[dict(sha=r["source"])]),self.assertRaises(ValueError):p.main_identity(Reader(),repo,q)
        with patch.dict(original,merged=False),self.assertRaises(ValueError):p.main_identity(Reader(),repo,q)
        with patch.dict(pr,changed_files=1),self.assertRaises(ValueError):p.main_identity(Reader(),repo,q)


class PrivateJointReleaseTests(unittest.TestCase):
    def q(self,project):
        v={"APP101":"1.35.240","APP102":"1.21.1123","APP103":"1.25.108"}[project]
        q=req(project,v)
        q.update(integrated_source="2"*40,integrated_tree=q["tree"],
                 proofs=[dict(repo="OWNING",run=10,job=11,head="8"*40,attempt=1,
                              step=p.APP102_PRODUCT_STEP if project=="APP102" else p.APP103_PRODUCT_STEP),
                         dict(repo="OWNING",run=10,job=12,head="8"*40,attempt=1,step=p.APP102_RETAIN_STEP),
                         dict(repo="SYS03",run=13,job=14,head=q["control"],attempt=1,step=p.PUBLISHER_VERIFY_STEP)])
        if project=="APP101":
            q["proofs"][0]["step"]=p.APP101_PRODUCT_STEP
            q["proofs"][1]["step"]=p.APP101_RETAIN_STEP
            for a in q["assets"]:
                a["path"]="release-inputs/v"+v+"/"+a["path"].split("/")[-1]
        return q

    def test_ordinary_theme_private_only_and_predecessor(self):
        from scripts import private_joint_release as j
        q=self.q("APP101")
        self.assertEqual(p.validate(p.PREFIX+json.dumps(q),private=True),q)
        self.assertEqual(j.proof_route(q,private=True),"joint-channel")
        with self.assertRaises(ValueError): parse(q)
        for change in (dict(action="resume"), dict(version=p.APP101_RELEASE["version"]),
                       dict(integrated_tree="9"*40),dict(integrated_source=q["source"]),
                       dict(proofs=q["proofs"][:-1]),dict(proofs=q["proofs"][1:])):
            with self.assertRaises(ValueError):p.validate(p.PREFIX+json.dumps(dict(q,**change)),private=True)
        name=next(n for n in p.assets(q) if n.endswith(".zip"))
        a=p.assets(q)[name]
        receipt=dict(version=q["version"],source=q["source"],tree=q["tree"],issued=False,
                     provider_mode="SYNTHETIC_UNISSUED_TARGET",native_acceptance_run=10,
                     asset_name=name,asset_bytes=a["bytes"],asset_sha256=a["sha256"],
                     predecessor=dict(version="1.35.239",asset_id=20,release_id=30,bytes=12,sha256="a"*64))
        sums=(a["sha256"]+"  "+name+"\n").encode()
        p.app101_originals(q,receipt,sums)
        for change in (dict(native_acceptance_run=9),dict(source="0"*40),dict(asset_sha256="f"*64),
                       dict(predecessor=dict(receipt["predecessor"],version=q["version"]))):
            with self.assertRaises(ValueError):p.app101_originals(q,dict(receipt,**change),sums)

    def test_theme_version_only_inventory(self):
        q=self.q("APP101"); parent=p.wordpress_owning_parent(q)
        source=dict(parents=[dict(sha=parent)])
        before={name:("blob","100644","2"*40,9) for name in
                ("VERSION","CHANGELOG.md","src/style.css","src/inc/runtime-constants.php")}
        after={name:("blob","100644","3"*40,9) for name in before}
        with patch.object(p,"get",return_value=dict(sha=parent,tree=dict(sha="4"*40))), \
             patch.object(p,"tree_inventory",return_value=before), \
             patch.object(p,"text_at",side_effect=[("1.35.239",""),(q["version"],"")]):
            p.theme_patch_identity(None,"repo",q,source,parent,after)
            for bad in (dict(after,extra=before["VERSION"]),dict(after,VERSION=("blob","100755","3"*40,9)),before):
                with self.assertRaises(ValueError):p.theme_patch_identity(None,"repo",q,source,parent,bad)

    def test_theme_proof_logs_bind_native_and_hold(self):
        q=self.q("APP101");q["proofs"]=q["proofs"][:2];q["action"]="verify"
        repo,rid=p.profile("APP101")[:2];owner=dict(id=p.OID,login=p.OWNER)
        r=dict(id=10,repository=dict(id=rid),head_sha="8"*40,run_attempt=1,status="completed",
               conclusion="success",event="issue_comment",head_branch="main",actor=owner,triggering_actor=owner,
               path=p.APP101_RELEASE_FLOW)
        def job(n,name,steps):
            return dict(id=n,run_id=10,name=name,runner_name="VF-S01-C01-HyperV",conclusion="success",
                        steps=[dict(name=x,conclusion="success") for x in steps])
        jobs=[job(11,"native",["Admit exact same-repository Owner request",
              "Verify exact issued APP101 predecessor original",p.APP101_PRODUCT_STEP,"Always clean this admitted checkout"]),
              job(12,"retain-version-package",[p.APP101_RETAIN_STEP])]
        a=next(v for k,v in p.assets(q).items() if k.endswith(".zip"))
        stamp="2026-01-01T00:10:00Z "
        logs={"/actions/jobs/11/logs":(stamp+"APP101_VERSION_UPGRADE=PASS;SOURCE="+q["source"]+";TREE="+q["tree"]
              +";BYTES="+str(a["bytes"])+";SHA256="+a["sha256"]+";ISSUED=NO;PRODUCTION=NO").encode(),
              "/actions/jobs/12/logs":(stamp+"APP101_VERSION_HOLD=PASS;RUN=10;JOB=11;HOLD="+q["hold"]+
              ";TREE="+q["hold_tree"]+";FILES=3;ISSUED=NO").encode()}
        def get(api,repo,path,binary=False):
            if binary:return logs[path]
            if path=="/actions/runs/10":return r
            return dict(total_count=2,jobs=jobs)
        with patch.object(p,"get",side_effect=get):
            p.proof_refs(None,q,repo)
            for k in logs:
                with patch.dict(logs,{k:logs[k]+b"drift"}),self.assertRaises(ValueError):p.proof_refs(None,q,repo)

    def mark(self,q):
        return dict(run="20",comment=21,request=dict(action="issue",project=q["project"],
                    control=q["control"],private_ticket="9"*32),
                    private=dict(request=q,comment=22,created="2026-01-01T00:02:00Z"))

    def test_private_receipt_is_written_only_at_existing_publish_and_verified(self):
        from scripts import private_joint_release as j
        for project in j.PROFILES:
            q=self.q(project);mark=self.mark(q)
            self.assertEqual(p.validate(p.PREFIX+json.dumps(q),private=True),q)
            self.assertTrue(j.supported(q))
            b=j.binding_from_mark(q,mark)
            self.assertIsNone(j.binding_from_mark(q,dict(mark,request=q)))
            self.assertFalse(j.supported(dict(q,action="resume")))
            self.assertFalse(j.supported(dict(q,reviewed_control={})))
            self.assertFalse(j.supported(dict(q,integrated_tree="9"*40)))
            with self.assertRaises(ValueError):
                j.binding_from_mark(q,dict(mark,private=dict(request=q,comment=False)))
            with tempfile.TemporaryDirectory() as td,patch.object(p,"main_identity"),patch.object(p,"sole_draft"):
                root=Path(td);PublishTests().setup_stage(root,q);api=Fake(q)
                p.publish(api,q,root,joint_binding=b)
                issued=json.loads((root/"issued.json").read_text())
                self.assertEqual(j.parse_receipt(api.rel["body"]),dict(binding=b,**issued))
                self.assertEqual(api.mutations[-1],("PATCH","/releases/42"))
                n=len(api.mutations)
                p.readback(api,q,root,joint_binding=b)
                self.assertEqual(len(api.mutations),n)
                api.rel["body"]+="\nchanged"
                with self.assertRaisesRegex(ValueError,"PRIVATE_JOINT_RECEIPT"):
                    p.readback(api,q,root,joint_binding=b)
                self.assertEqual(len(api.mutations),n)

    def fixture(self,project):
        from scripts import private_joint_release as j
        from scripts import issued_channel_evidence as e
        q=self.q(project);mark=self.mark(q);b=j.binding_from_mark(q,mark)
        repo,rid,protocol,_=p.profile(project);ch,cid=p.profile("SYS02")[:2]
        rr=dict(id=rid,full_name=repo,private=True,default_branch="main")
        cc=dict(id=cid,full_name=ch,private=True,default_branch="main")
        owner=dict(id=p.OID,login=p.OWNER)
        def time(minute):return "2026-01-01T00:%02d:00Z"%minute
        def comment(n,r,pr,body,minute):
            return dict(id=n,user=owner,author_association="OWNER",body=body,created_at=time(minute),
                        updated_at=time(minute),issue_url="https://api.github.com/repos/"+r+"/issues/"+str(pr))
        path,package,wp=e.ROUTES[project];v=q["version"];prior=v.rsplit(".",1)[0]+"."+str(int(v.rsplit(".",1)[1])-1)
        specs=p.assets(q);ids={name:100+i for i,name in enumerate(sorted(specs))}
        target=package.format(v=v)
        m=dict(schema_version="wp-component-1.0",project_id="S01",component_id=protocol,
               enabled=True,identity_mode="permanent-v1",repository=repo,repository_id=rid,
               channel_repository_id=cid,backup_required=True,rollback_supported=True,
               target_version=v,from_versions=[prior],schema_from="same",schema_to="same",
               release_tag="v"+v,release_id=42,asset_name=target,asset_id=ids[target],
               asset_bytes=specs[target]["bytes"],asset_sha256=specs[target]["sha256"],
               release_product_commit=q["source"],release_product_tree=q["tree"],released_at=time(10),
               component_type=wp[0],package_slug=wp[1],runtime_contract="VF_WP_COMPONENT_RUNTIME_AUTHORITY_V1",
               runtime_files=1,runtime_fingerprint="d"*64)
        release=dict(id=42,tag_name="v"+v,target_commitish=q["source"],draft=False,prerelease=False,
                     author=owner,name=project+" v"+v,body=j.receipt_notes(q,b,42,ids),
                     created_at=time(6),published_at=time(10),updated_at=time(10),
                     assets=[dict(id=ids[n],name=n,size=a["bytes"],digest="sha256:"+a["sha256"],
                                  state="uploaded",created_at=time(7),updated_at=time(8)) for n,a in specs.items()])
        oldraw=json.dumps(dict(target_version=prior));raw=json.dumps(m);oldblob=p.blob(oldraw.encode());blob=p.blob(raw.encode())
        base,head,bt,ht="3"*40,"4"*40,"5"*40,"6"*40
        facts=dict(channel_pr=30,channel_base=base,channel_source=head,channel_tree=ht,manifest_blob=blob,
                   predecessor_blob=oldblob,product_source=q["source"],product_tree=q["tree"],version=v,
                   release_id=42,asset_id=ids[target],bytes=m["asset_bytes"],sha256=m["asset_sha256"])
        approval=dict(scopes=list(j.SCOPES),project=project,version=v,publisher_request_sha256=p.sha(j.canonical(q)),
                      predecessor_blob=oldblob,manifest_plan_sha256=j.manifest_plan(m),expires_at="2026-01-01T12:00:00Z")
        ticket=dict(mark["request"],action="joint-channel")
        go=comment(23,repo,41,j.GO+b["ticket"]+"\n"+json.dumps(approval),1)
        private=comment(22,repo,41,"VF-S03-PRIVATE-V1 "+b["ticket"]+"\n"+p.PREFIX+json.dumps(q),2)
        pub=comment(21,p.REPO,5008,p.PREFIX+json.dumps(mark["request"]),3)
        refs=dict(channel_pr=30,client_run=31,client_job=32,client_comment=33)
        client=comment(33,repo,41,"VFTEST-NATIVE-HEAVY-V1 SOURCE="+q["source"]+" TREE="+q["tree"]+
                       " TEST="+project.lower()+"-issued-channel",16)
        evidence=comment(34,repo,41,j.INPUT+b["ticket"]+"\n"+json.dumps(refs),25)
        event=comment(35,p.REPO,5008,p.PREFIX+json.dumps(ticket),26)
        def run(n,rid,head,workflow,minute,title="native"):
            return dict(id=n,repository=dict(id=rid),head_sha=head,head_branch="main",
                        path=".github/workflows/"+workflow,event="issue_comment",run_attempt=1,status="completed",
                        conclusion="success",actor=owner,triggering_actor=owner,display_title=title,created_at=time(minute))
        def job(n,run_id,name,steps,start,done):
            return dict(id=n,run_id=run_id,name=name,status="completed",conclusion="success",
                        started_at=time(start),completed_at=time(done),
                        steps=[dict(name=s,conclusion="success",number=i,started_at=time(a),completed_at=time(z))
                               for i,(s,a,z) in enumerate(steps,1)])
        pubjob=job(24,20,"publish",[(s,*times) for s,times in zip(j.PUBLISH_STEPS,
                   [(4,4),(4,5),(5,5),(5,5),(6,11),(11,13),(13,14)])],4,14)
        _,workflow,bind,test=j.PROFILES[project]
        nativejob=job(32,31,"native",[(s,18+i,19+i) for i,s in enumerate(
            ("Admit exact same-repository Owner request",
             "Verify exact issued APP101 predecessor original" if project=="APP101" else "Verify exact issued predecessor original",bind,test,
             "Always clean this admitted checkout"))],18,24)
        def log(lines):return "".join(time(13)+" "+x+"\n" for x in lines).encode()
        publog=log(["SHARED_PUBLISHER_PRIVATE_PHASE=PASS;PHASE="+phase for phase in
                    ("admit","verify","authority-recheck","recheck","issue","readback")]+
                   ["SHARED_PUBLISHER_PRIVATE_JOINT_RECEIPT=PASS","SHARED_PUBLISHER_PRIVATE_CLEANUP=PASS"])
        clientlog=log([project+"_ISSUED_CHANNEL_CONSUMPTION=PASS;"+json.dumps(facts),
                       project+"_ISSUED_INPUTS=PASS",project+"_NATIVE_CLEANUP=PASS"])
        def commit(s,t,parents=()):return dict(sha=s,tree=dict(sha=t),parents=[dict(sha=x) for x in parents])
        rows={
            (repo,""):rr,(ch,""):cc,(repo,"/git/ref/heads/main"):dict(object=dict(sha=q["integrated_source"])),
            (p.REPO,"/git/ref/heads/main"):dict(object=dict(sha=q["control"])),
            (ch,"/git/ref/heads/main"):dict(object=dict(sha=base)),
            (repo,"/issues/41/comments?per_page=100"):[go,private,client,evidence],
            (repo,"/issues/comments/23"):go,(repo,"/issues/comments/22"):private,
            (repo,"/issues/comments/33"):client,(repo,"/issues/comments/34"):evidence,
            (p.REPO,"/issues/comments/21"):pub,(p.REPO,"/issues/comments/35"):event,
            (repo,"/releases/tags/v"+v):release,
            (repo,"/git/ref/tags/v"+v):dict(ref="refs/tags/v"+v,object=dict(type="commit",sha=q["source"])),
            (repo,"/git/commits/"+q["source"]):commit(q["source"],q["tree"]),
            (ch,"/pulls/30"):dict(number=30,state="open",draft=True,user=owner,
                 base=dict(ref="main",sha=base,repo=cc),head=dict(sha=head,repo=cc)),
            (ch,"/git/commits/"+base):commit(base,bt),(ch,"/git/commits/"+head):commit(head,ht,[base]),
            (p.REPO,"/actions/runs/20"):run(20,p.RID,q["control"],p.WORKFLOW,4,"VF Shared Publisher comment-21"),
            (p.REPO,"/actions/runs/20/attempts/1/jobs?per_page=100"):dict(total_count=1,jobs=[pubjob]),
            (p.REPO,"/actions/jobs/24/logs"):publog,
            (repo,"/actions/runs/31"):run(31,rid,q["integrated_source"],workflow,17),
            (repo,"/actions/runs/31/attempts/1/jobs?per_page=100"):dict(total_count=1,jobs=[nativejob]),
            (repo,"/actions/jobs/32/logs"):clientlog,
        }
        legacy=("blob","100644","7"*40,20)
        inventories={bt:{path:("blob","100644",oldblob,len(oldraw)),path.replace("-PERMANENT",""):legacy},
                     ht:{path:("blob","100644",blob,len(raw)),path.replace("-PERMANENT",""):legacy}}
        return dict(q=q,ticket=ticket,event=event,repo=repo,ch=ch,rows=rows,release=release,go=go,
                    evidence=evidence,approval=approval,manifest=m,oldraw=oldraw,raw=raw,bt=bt,ht=ht,
                    path=path,inventories=inventories,pubjob=pubjob,nativejob=nativejob,mark=mark)

    def invoke(self,f):
        from scripts import private_joint_release as j
        def get(api,repo,path="",**kw):
            self.assertNotIn("method",kw)
            return copy.deepcopy(f["rows"][(repo,path)])
        def text_at(api,repo,tree,path):
            self.assertEqual((repo,path),(f["ch"],f["path"]))
            raw=f["oldraw"] if tree==f["bt"] else f["raw"]
            return raw,p.blob(raw.encode())
        with patch.object(p,"get",side_effect=get),patch.object(p,"reviewed_control_pr_number",return_value=41), \
             patch.object(p,"private_request",return_value=f["mark"]["private"]), \
             patch.object(p,"gov_registry",return_value={}),patch.object(p,"registry_scope"),patch.object(p,"gov_owning"), \
             patch.object(p,"tree_inventory",side_effect=lambda api,repo,tree:f["inventories"][tree]), \
             patch.object(p,"text_at",side_effect=text_at):
            return j.gate(None,f["ticket"],f["event"],now=j.stamp("2026-01-01T00:30:00Z"))

    def test_private_profiles_joint_end_to_end_and_fail_closed(self):
        from scripts import private_joint_release as j
        for project in j.PROFILES:
            self.assertIs(self.invoke(self.fixture(project)),True)
            for mutation in ("edited_go","expired","single_scope","cancel","no_receipt","replaced_release",
                             "late_asset","publisher_failed","missing_readback","missing_cleanup",
                             "client_failed","wrong_client_receipt","channel_not_draft","unrelated_diff","main_drift"):
                f=self.fixture(project);r=f["rows"];repo=f["repo"]
                if mutation=="edited_go": f["go"]["updated_at"]="2026-01-01T00:02:00Z"
                elif mutation in ("expired","single_scope"):
                    a=f["approval"]
                    if mutation=="expired":a["expires_at"]="2026-01-01T00:20:00Z"
                    else:a["scopes"]=["FORMAL_RELEASE_GO"]
                    f["go"]["body"]=j.GO+f["ticket"]["private_ticket"]+"\n"+json.dumps(a)
                elif mutation=="cancel":r[(repo,"/issues/41/comments?per_page=100")].append(
                    dict(user=dict(id=p.OID,login=p.OWNER),body=j.CANCEL+f["ticket"]["private_ticket"]))
                elif mutation=="no_receipt":f["release"]["body"]=p.release_notes(f["q"])
                elif mutation=="replaced_release":f["release"]["updated_at"]="2026-01-01T00:29:00Z"
                elif mutation=="late_asset":f["release"]["assets"][0]["created_at"]="2026-01-01T00:28:00Z"
                elif mutation=="publisher_failed":r[(p.REPO,"/actions/runs/20")]["conclusion"]="failure"
                elif mutation=="missing_readback":f["pubjob"]["steps"][5]["conclusion"]="skipped"
                elif mutation=="missing_cleanup":r[(p.REPO,"/actions/jobs/24/logs")]=r[(p.REPO,"/actions/jobs/24/logs")].replace(b"SHARED_PUBLISHER_PRIVATE_CLEANUP=PASS",b"missing")
                elif mutation=="client_failed":f["nativejob"]["conclusion"]="failure"
                elif mutation=="wrong_client_receipt":r[(repo,"/actions/jobs/32/logs")]=r[(repo,"/actions/jobs/32/logs")].replace(b'"channel_pr": 30',b'"channel_pr": 999')
                elif mutation=="channel_not_draft":r[(f["ch"],"/pulls/30")]["draft"]=False
                elif mutation=="unrelated_diff":f["inventories"][f["ht"]]["projects/unrelated.json"]=("blob","100644","9"*40,1)
                elif mutation=="main_drift":r[(f["ch"],"/git/ref/heads/main")]["object"]["sha"]="9"*40
                with self.subTest(project=project,mutation=mutation),self.assertRaises(ValueError):
                    self.invoke(f)

    def test_issue_chronology_uses_publication_not_source_commit_time(self):
        from scripts import private_joint_release as j
        def verify(f, now="2026-01-01T00:30:00Z"):
            with patch.object(p,"get",side_effect=lambda api,repo,path,**kw:
                              copy.deepcopy(f["rows"][repo,path])):
                return j.verify_publisher(
                    None,f["q"],f["release"],j.parse_receipt(f["release"]["body"]),
                    f["rows"][p.REPO,"/issues/comments/21"],
                    j.stamp(f["go"]["created_at"]),j.stamp(f["approval"]["expires_at"]),
                    j.stamp(now))

        # The exact qualified commit predates the Owner decision; assets and
        # publication are still within the trusted issuance job.
        f=self.fixture("APP102")
        f["release"]["created_at"]="2025-12-31T23:00:00Z"
        self.assertEqual(verify(f),j.stamp("2026-01-01T00:14:00Z"))
        self.assertIs(self.invoke(f),True)

        for case in ("before_issue","after_issue","post_publication_edit",
                     "future_commit","invalid_commit_time","asset_before_issue",
                     "asset_after_publish","expired","no_readback","replaced_asset"):
            with self.subTest(case=case):
                f=self.fixture("APP102")
                rel=f["release"]
                rel["created_at"]="2025-12-31T23:00:00Z"
                now="2026-01-01T00:30:00Z"
                reason="PRIVATE_JOINT_CHRONOLOGY"
                if case=="before_issue":
                    rel["published_at"]=rel["updated_at"]="2026-01-01T00:05:00Z"
                elif case=="after_issue":
                    rel["published_at"]=rel["updated_at"]="2026-01-01T00:12:00Z"
                elif case=="post_publication_edit":
                    rel["updated_at"]="2026-01-01T00:15:00Z"
                elif case=="future_commit":
                    rel["created_at"]="2026-01-01T00:11:00Z"
                elif case=="invalid_commit_time":
                    rel["created_at"]=None
                    reason="PRIVATE_JOINT_TIME"
                elif case=="asset_before_issue":
                    rel["assets"][0]["created_at"]="2026-01-01T00:05:00Z"
                    reason="PRIVATE_JOINT_ASSET_TIME"
                elif case=="asset_after_publish":
                    rel["assets"][0]["updated_at"]="2026-01-01T00:12:00Z"
                    reason="PRIVATE_JOINT_ASSET_TIME"
                elif case=="expired":
                    now=f["approval"]["expires_at"]
                elif case=="no_readback":
                    f["pubjob"]["steps"][5]["conclusion"]="skipped"
                    reason="PRIVATE_JOINT_STEP"
                elif case=="replaced_asset":
                    rel["assets"][0]["id"]=999
                    reason=None
                if reason is None:
                    with self.assertRaises(ValueError):verify(f,now)
                else:
                    with self.assertRaisesRegex(ValueError,reason):verify(f,now)

    def test_private_dispatch_is_status_only_and_writer_ineligible(self):
        import contextlib
        import yaml
        from scripts import private_joint_release as j
        ticket=dict(action="joint-channel",project="APP102",control=H,private_ticket="9"*32)
        self.assertEqual(p.public_input(p.PREFIX+json.dumps(ticket)),ticket)
        for project in j.PROFILES:
            request=dict(ticket,project=project)
            self.assertEqual(p.public_input(p.PREFIX+json.dumps(request)),request)
        for change in (dict(project="APP07"),dict(project="APP08"),dict(project="DEV01"),
                       dict(private_ticket="x"),dict(channel_pr=1),dict(action="resume")):
            with self.assertRaises(ValueError):p.public_input(p.PREFIX+json.dumps(dict(ticket,**change)))
        workflow=Path(__file__).resolve().parents[1]/".github/workflows/shared-private-publisher.yml"
        steps=yaml.safe_load(workflow.read_text())["jobs"]["publish"]["steps"]
        step=next(x for x in steps if x.get("run")=="python3 -B -m scripts.shared_private_publisher joint-channel")
        self.assertEqual(step["if"],"steps.admission.outputs.mode == 'joint-channel'")
        self.assertEqual(step["env"],{"GH_TOKEN":"${{ secrets.VF_PRIVATE_READ_TOKEN }}"})
        for x in steps:
            if "VF_RELEASE_WRITE_TOKEN" in str(x.get("env",{})):self.assertNotIn("joint-channel",x.get("if",""))
        stream=io.StringIO()
        def private_result(*args):
            print("PRIVATE_ASSET_ID_AND_DIGEST")
            return True
        with tempfile.TemporaryDirectory() as td,patch.dict(p.os.environ,{
                "GITHUB_EVENT_PATH":str(Path(td)/"event.json"),"RUNNER_TEMP":td,"GITHUB_RUN_ID":"90",
                "GITHUB_OUTPUT":str(Path(td)/"output")}),patch.object(p.Path,"read_bytes",return_value=b"{}"), \
                patch.object(p,"context",return_value=(ticket,dict(id=1),5008)), \
                patch.object(p,"execute_phase",side_effect=private_result),patch.object(p.os,"umask"), \
                contextlib.redirect_stdout(stream):
            p.cli("joint-channel")
        self.assertEqual(stream.getvalue().splitlines(),["SHARED_PUBLISHER_PRIVATE_JOINT_CHANNEL=PASS;WRITES=0",
                         "SHARED_PUBLISHER_PRIVATE_PHASE=PASS;PHASE=joint-channel"])


class SoftwareJointScopeTests(unittest.TestCase):
    """Synthetic HTTP responses, real parser, scope, metadata and job checks."""
    def fixture(self, project, *, exact_main=False):
        from scripts import private_joint_release as j
        f = PrivateJointReleaseTests().fixture("APP102")
        _, path, m, rr, cc, rel, tag, commit = CommonIssuedMetadataTests().fixture(project)
        repo, ch = rr["full_name"], cc["full_name"]
        q = req(project, m["target_version"])
        if exact_main:
            self.assertEqual(project, "APP07")
            m,rel,tag=json.loads(json.dumps([m,rel,tag]).replace("2.3.4","0.1.8").replace("2.3.3","0.1.7"))
            q=req(project,m["target_version"])
            proofs=App07ControlledPublisherTests().request("issue")["proofs"]
            for item in proofs:
                if item["repo"]=="OWNING": item["head"]=q["source"]
            q.update(integrated_source=q["source"],integrated_tree=q["tree"],proofs=proofs)
        rows = f["rows"]
        for k in list(rows):
            if k[0] != p.REPO:
                del rows[k]
        rows[repo,""] = rr
        rows[ch,""] = cc
        owner = f["go"]["user"]
        main, base = q["source"], q["source"] if ch == repo else "3"*40
        head = "4"*40
        bt, ht = (q["tree"] if ch == repo else f["bt"]), f["ht"]
        commit["parents"] = [dict(sha="8"*40),dict(sha="9"*40)]
        rows[repo,"/git/ref/heads/main"] = dict(object=dict(sha=main))
        rows[ch,"/git/ref/heads/main"] = dict(object=dict(sha=base))
        rows[ch,"/git/commits/"+base] = dict(sha=base,tree=dict(sha=bt))
        rows[ch,"/git/commits/"+head] = dict(sha=head,tree=dict(sha=ht),parents=[dict(sha=base)])
        rows[repo,"/git/commits/"+main] = commit
        rows[repo,"/pulls/41"] = dict(number=41,state="closed",merged=True,user=owner,merged_by=owner,
            merge_commit_sha=main,base=dict(ref="main",repo=rr),head=dict(sha="9"*40,repo=rr))
        rows[repo,"/commits/"+main+"/pulls?per_page=100"] = [
            dict(number=41,state="closed",user=owner,base=dict(ref="main"),merged_at="2025-12-31T00:00:00Z",merge_commit_sha=main)]
        rows[ch,"/pulls/30"] = dict(number=30,state="open",draft=True,user=owner,
            base=dict(ref="main",sha=base,repo=cc),head=dict(sha=head,repo=cc))
        pub = rows[p.REPO,"/issues/comments/21"]
        pub["body"] = p.PREFIX+json.dumps(q)
        rel.update({k:f["release"][k] for k in ("created_at","published_at","updated_at","author")})
        rel.update(name=project+" v"+q["version"],body=p.release_notes(q))
        m.update(released_at=rel["published_at"],asset_bytes=len(DATA),asset_sha256=p.sha(DATA))
        if project == "APP07":
            m.update(release_asset_bytes=len(DATA),release_asset_sha256=p.sha(DATA))
        if project == "APP06":
            m.update(full_asset_bytes=len(DATA),full_asset_sha256=p.sha(DATA))
        log = []
        for asset in rel["assets"]:
            asset.update(created_at=rel["created_at"],updated_at=rel["created_at"],
                         digest="sha256:"+p.sha(DATA),size=len(DATA))
            log.append("SHARED_PUBLISHER_REMOTE_ASSET=PASS;RELEASE=1;ASSET=%s;BYTES=%s;SHA256=%s" %
                       (asset["id"],len(DATA),p.sha(DATA)))
        log.extend(["SHARED_PUBLISHER_FORMAL_RELEASE=PASS;ASSETS="+str(len(log)),
                    "SHARED_PUBLISHER_PRIVATE_CLEANUP=PASS"])
        rows[p.REPO,"/actions/jobs/24/logs"] = "".join(
            "2026-01-01T00:13:00Z "+line+"\n" for line in log).encode()
        rows[repo,"/releases/tags/v"+q["version"]] = rel
        rows[repo,"/git/ref/tags/v"+q["version"]] = tag
        oldraw = json.dumps(dict(target_version=m["from_versions"][0]))
        raw = json.dumps(m)
        ticket = dict(f["ticket"],project=project,action="joint-scope")
        f["event"]["body"] = p.PREFIX+json.dumps(ticket)
        f["approval"].update(project=project,version=q["version"],predecessor_blob=p.blob(oldraw.encode()),
            manifest_plan_sha256=j.manifest_plan(m,project),publisher_request_sha256=p.sha(j.canonical(q)))
        refs = dict(channel_pr=30,channel_source=head,publisher_comment=21,publisher_run=20,publisher_job=24)
        records = []
        for row, prefix, value in [(f["go"],j.GO,f["approval"]),(f["evidence"],j.INPUT,refs)]:
            row.update(body=prefix+ticket["private_ticket"]+"\n"+json.dumps(value),
                       issue_url="https://api.github.com/repos/"+repo+"/issues/41")
            rows[repo,"/issues/comments/"+str(row["id"])] = row
            records.append(row)
        rows[repo,"/issues/41/comments?per_page=100"] = records
        inventories = {t:{path:("blob","100644",p.blob(v.encode()),len(v))}
                       for t,v in ((bt,oldraw),(ht,raw))}
        f.update(q=q,ticket=ticket,repo=repo,ch=ch,path=path,raw=raw,oldraw=oldraw,
                 bt=bt,ht=ht,inventories=inventories,release=rel,manifest=m)
        return f

    def invoke(self, f):
        from scripts import private_joint_release as j
        def get(api,repo,path="",**kw):
            self.assertNotIn("method",kw)
            return copy.deepcopy(f["rows"][repo,path])
        def read(api,repo,tree,path):
            self.assertEqual((repo,path),(f["ch"],f["path"]))
            raw=f["oldraw"] if tree==f["bt"] else f["raw"]
            return raw,p.blob(raw.encode())
        with patch.object(p,"get",side_effect=get), patch.object(p,"gov_registry",return_value={}), \
             patch.object(p,"registry_scope"), patch.object(p,"gov_owning"), \
             patch.object(p,"tree_inventory",side_effect=lambda api,r,t:f["inventories"][t]), \
             patch.object(p,"text_at",side_effect=read):
            return j.scope_gate(None,p.public_input(f["event"]["body"]),f["event"],
                                now=j.stamp("2026-01-01T00:30:00Z"))

    def test_atomic_staged_uses_shared_channel_pair_and_issued_predecessor(self):
        from scripts import atomic_issued_client as a
        for project in a.LAYOUT:
            f = self.fixture(project)
            repo, ch, rows = f["repo"], f["ch"], f["rows"]
            m = f["manifest"]
            if project == "APP06":
                m.update(schema_from="1.1", schema_to="1.1", minimum_php="8.4.1")
            if project == "APP02":
                m.update(schema_from="2401", schema_to="2401")
            old = json.loads(json.dumps(m).replace("2.3.3","2.3.2").replace("2.3.4","2.3.3"))
            old.update(release_product_commit="e"*40, release_product_tree="f"*40, release_id=2, asset_id=42)
            if project == "APP02":
                m["from_versions"].append("2.3.2")
            if project == "APP06":
                old.update(target_sha="e"*40, source_sha="7"*40, full_asset_id=43)
            if project == "APP07":
                old.update(source_sha="e"*40, from_source_sha="7"*40, release_asset_id=42)
            original = json.loads(json.dumps(f["release"]).replace("2.3.4","2.3.3"))
            original.update(id=2, target_commitish="e"*40)
            for item in original["assets"]:
                item["id"] += 32
            rows[repo,"/releases/tags/v2.3.3"] = original
            rows[repo,"/git/ref/tags/v2.3.3"] = dict(ref="refs/tags/v2.3.3",object=dict(type="commit",sha="e"*40))
            rows[repo,"/git/commits/"+"e"*40] = dict(sha="e"*40, tree=dict(sha="f"*40))
            pr = rows[ch,"/pulls/30"]
            q = dict(project=project, source=f["q"]["source"], tree=f["q"]["tree"], version=m["target_version"],
                     channel_base=pr["base"]["sha"], channel_source=pr["head"]["sha"], channel_tree=f["ht"])
            request = dict(remote=a.MODE,control="1"*40,gov="2"*40,owning="3"*40,candidate_pr=30,review=q)
            raw = {f["bt"]:json.dumps(old), f["ht"]:json.dumps(m)}
            def read(api,name,tree,path):
                if name == repo and path == "VERSION":
                    return q["version"], H
                if name == repo and path == "docs/authority/CURRENT.md":
                    return "", request["owning"]
                self.assertEqual((name,path),(ch,f["path"]))
                return raw[tree], p.blob(raw[tree].encode())
            def inventory(api,name,tree):
                return {f["path"]:("blob","100644",p.blob(raw[tree].encode()),len(raw[tree]))}
            with self.subTest(project=project), patch.object(p,"get",side_effect=lambda api,name,path="": rows[name,path]), \
                 patch.object(p,"gov_registry",return_value={}), patch.object(p,"registry_scope"), \
                 patch.object(p,"tree_inventory",side_effect=inventory), patch.object(p,"text_at",side_effect=read):
                result = a.inputs(None,request)
                self.assertEqual(result["baseline"],old)
                self.assertEqual(result["offer"],m)
                self.assertEqual(result["facts"]["manifest_blob"],p.blob(raw[f["ht"]].encode()))
                with patch.dict(q,channel_tree=f["bt"]), self.assertRaisesRegex(ValueError,"CHANNEL_DRIFT"):
                    a.inputs(None,request)
                with patch.dict(pr,draft=False), self.assertRaisesRegex(ValueError,"CHANNEL_PR"):
                    a.inputs(None,request)
                with patch.dict(original,draft=True), self.assertRaisesRegex(ValueError,"RELEASE_IDENTITY"):
                    a.inputs(None,request)
                if project == "APP02":
                    with self.assertRaisesRegex(ValueError,"LINEAGE"):
                        a.pairing(project,old,dict(m,from_versions=["2.3.3"]))
                if project in ("APP06","APP07"):
                    with self.assertRaisesRegex(ValueError,"ORIGIN"):
                        a.pairing(project,old,dict(m,source_sha=H,from_source_sha=H))

    def test_each_registered_channel_scope_is_never_client_evidence(self):
        from scripts.issued_channel_evidence import ROUTES
        for project in ROUTES:
            with self.subTest(project=project):
                self.assertEqual(self.invoke(self.fixture(project)), "SCOPE_ONLY")

    def test_scope_accepts_earlier_source_commit_without_granting_activation(self):
        from scripts.issued_channel_evidence import ROUTES
        for project in ROUTES:
            with self.subTest(project=project):
                f=self.fixture(project)
                f["release"]["created_at"]="2025-12-31T23:00:00Z"
                self.assertEqual(self.invoke(f),"SCOPE_ONLY")
        f=self.fixture("APP07",exact_main=True)
        f["release"]["created_at"]="2025-12-31T23:00:00Z"
        self.check_private_scope(f)

    def test_scope_rejects_wrong_or_missing_evidence(self):
        for case in ("changed_plan","late_go","revoked","cross_repo","wrong_job","extra_file",
                     "wrong_release","failed_cleanup","bad_bytes","recovery","branch_changed","tag"):
            with self.subTest(case=case):
                f=self.fixture("APP07")
                rows=f["rows"]; repo=f["repo"]
                if case=="changed_plan": f["go"]["body"]=f["go"]["body"].replace(f["approval"]["manifest_plan_sha256"],"0"*64)
                if case=="late_go": f["go"]["created_at"]=f["go"]["updated_at"]="2026-01-01T00:04:00Z"
                if case=="revoked": rows[repo,"/issues/41/comments?per_page=100"].append(
                    dict(user=f["go"]["user"],body="VF-S03-JOINT-CANCEL-V1 "+f["ticket"]["private_ticket"]))
                if case=="cross_repo": rows[repo,"/pulls/30"]["head"]["repo"]={"id":1}
                if case=="wrong_job": f["pubjob"]["id"]=25
                if case=="extra_file": f["inventories"][f["ht"]]["other"]=("blob","100644","9"*40,1)
                if case=="wrong_release": f["release"]["id"]=888
                if case=="failed_cleanup": f["pubjob"]["steps"][-1]["conclusion"]="skipped"
                if case=="bad_bytes": rows[p.REPO,"/actions/jobs/24/logs"]=b""
                if case=="recovery": rows[p.REPO,"/issues/comments/21"]["body"]=p.PREFIX+json.dumps(dict(f["q"],action="resume"))
                if case=="branch_changed": rows[repo,"/pulls/30"]["draft"]=False
                if case=="tag": rows[repo,"/git/ref/tags/v2.3.4"]["object"]["sha"]="0"*40
                with self.assertRaises(ValueError): self.invoke(f)

    def test_exact_project_assigned_fields_only(self):
        from scripts.private_joint_release import manifest_plan
        for project,field in (("APP06","full_asset_id"),("APP07","release_asset_id")):
            m=CommonIssuedMetadataTests().fixture(project)[2]
            self.assertEqual(manifest_plan(m,project),manifest_plan(dict(m,**{field:888}),project))
            self.assertNotEqual(manifest_plan(m,"APP01"),manifest_plan(dict(m,**{field:888}),"APP01"))
            self.assertNotEqual(manifest_plan(m,project),manifest_plan(dict(m,asset_bytes=99),project))
            f=self.fixture(project)
            bad=dict(f["manifest"],**{field:888})
            f["raw"]=json.dumps(bad)
            f["inventories"][f["ht"]][f["path"]]=("blob","100644",p.blob(f["raw"].encode()),len(f["raw"]))
            with self.assertRaises(ValueError):self.invoke(f)

    def test_scope_only_status_cannot_be_promoted(self):
        import contextlib, os
        f=self.fixture("APP101"); ticket=f["ticket"]
        with self.assertRaises(ValueError):p.public_input(p.PREFIX+json.dumps(dict(ticket,project="SYS02")))
        with self.assertRaises(ValueError):p.public_input(p.PREFIX+json.dumps(dict(ticket,client=True)))
        for outcome in ("SCOPE_ONLY",True):
            out=io.StringIO()
            with patch.object(p.os,"umask"),patch.object(p,"context",return_value=(ticket,{},5008)),patch.object(p,"execute_phase",return_value=outcome), \
                 patch.object(p,"load"),patch.object(Path,"read_bytes",return_value=b"{}"), \
                 patch.dict(os.environ,GITHUB_EVENT_PATH="event"),contextlib.redirect_stdout(out):
                if outcome is True:
                    with self.assertRaises(ValueError):p.cli("joint-channel")
                else:
                    p.cli("joint-channel")
                    self.assertIn("CLIENT=NOT_PROVEN;ACTIVATION=NOT_GRANTED;WRITES=0",out.getvalue())
            self.assertNotIn("PRIVATE_JOINT_CHANNEL=PASS",out.getvalue())

    def test_combined_proof_cannot_downgrade(self):
        from scripts import private_joint_release as j
        for project in j.PROFILES:
            q=PrivateJointReleaseTests().q(project)
            self.assertEqual(j.proof_route(q,private=True),"joint-channel")
            with self.assertRaises(ValueError):j.proof_route(q,private=False)
        q=req("APP08","0.1.8")
        self.assertEqual(j.proof_route(q,private=False),"app08-issued-staged")
        for mutation in (dict(action="resume"),dict(reviewed_control={}),dict(integrated_tree="9"*40)):
            with self.assertRaises(ValueError):j.proof_route(dict(q,**mutation),private=False)

    def test_retained_origins_bound_to_approved_predecessor(self):
        from scripts import private_joint_release as j
        for accepted in (True,False):
            f=self.fixture("APP01")
            before=json.dumps(dict(target_version="2.3.3",from_versions=["2.3.2"]))
            f["manifest"]["from_versions"].append("2.3.2" if accepted else "2.3.1")
            f["oldraw"],f["raw"]=before,json.dumps(f["manifest"])
            for tree,data in ((f["bt"],before),(f["ht"],f["raw"])):
                f["inventories"][tree][f["path"]]=("blob","100644",p.blob(data.encode()),len(data))
            f["approval"].update(predecessor_blob=p.blob(before.encode()),
                manifest_plan_sha256=j.manifest_plan(f["manifest"],"APP01"))
            f["go"]["body"]=j.GO+f["ticket"]["private_ticket"]+"\n"+json.dumps(f["approval"])
            if accepted:self.assertEqual(self.invoke(f),"SCOPE_ONLY")
            else:
                with self.assertRaises(ValueError):self.invoke(f)

    def test_app02_joint_plan_preserves_all_w2_sources_without_assigning_ids(self):
        from scripts import private_joint_release as j
        project = "APP02"
        q = req(project, "2.5.174")
        q.update(integrated_source="2"*40, integrated_tree=q["tree"])
        ticket = dict(action="issue", project=project, private_ticket="9"*32, control=q["control"])
        m = self.fixture(project)["manifest"]
        def manifest(v, sources):
            return dict(m, target_version=v, from_versions=sources, release_tag="v"+v,
                        schema_from="2401", schema_to="2401", asset_name="VF_Library_V"+v+"_UPDATE.zip")
        before = manifest("2.5.173", ["2.5.171", "2.5.172"])
        target = manifest(q["version"], before["from_versions"] + [before["target_version"]])
        plan = {k:v for k,v in target.items() if k not in j.assigned_fields(project)}
        def prepare(**changes):
            return j.prepare_scope(p.PREFIX+json.dumps(q), j.canonical(before), dict(plan, **changes),
                                   ticket_body=p.PREFIX+json.dumps(ticket))
        self.assertEqual(prepare()["route"], "joint-scope")
        for changes in (dict(from_versions=["2.5.173"]), dict(schema_from="2402", schema_to="2402"),
                        dict(from_versions=["2.5.170", "2.5.173"]), dict(asset_id=1)):
            with self.assertRaises(ValueError):
                prepare(**changes)

    def test_plan_before_ids_matches_actual_readback_for_every_route(self):
        from scripts import private_joint_release as j
        for project in j.ROUTES:
            with self.subTest(project=project):
                f=self.fixture(project)
                m=f["manifest"]
                before=dict(m,target_version="2.3.3",from_versions=["2.3.2"],release_tag="v2.3.3")
                for k in ("asset_name","full_asset_name","release_asset"):
                    if k in before:before[k]=before[k].replace("2.3.4","2.3.3")
                if project=="APP07":before.update(version="2.3.3",supported_from=["2.3.2"])
                if project=="APP08":
                    f["q"]=req(project,"0.1.8")
                    m=json.loads(json.dumps(m).replace("2.3.4","0.1.8").replace("2.3.3","0.1.7"))
                    before=json.loads(json.dumps(before).replace("2.3.3","0.1.7").replace("2.3.2","0.1.6"))
                if project in j.PROFILES:
                    f=PrivateJointReleaseTests().fixture(project)
                    m=f["manifest"]
                    previous=m["from_versions"][0]
                    before=dict(m,target_version=previous,from_versions=[previous.rsplit(".",1)[0]+".1"],
                                release_tag="v"+previous,asset_name=m["asset_name"].replace(m["target_version"],previous))
                old=j.canonical(before)
                raw=p.PREFIX+json.dumps(f["q"],ensure_ascii=False,indent=2)
                opaque=p.PREFIX+json.dumps(f["mark"]["request"]) if project in j.PROFILES else None
                plan={k:v for k,v in m.items() if k not in j.assigned_fields(project)}
                out=j.prepare_scope(raw,old,plan,ticket_body=opaque)
                actual=out["decision_inputs"]
                self.assertEqual(actual["predecessor_blob"],p.blob(old))
                self.assertEqual(actual["manifest_plan_sha256"],j.manifest_plan(m,project))
                self.assertNotIn("scopes",actual)
                self.assertNotIn("expires_at",actual)
                self.assertEqual(out["path"],f["path"])
                mode="app08-issued-staged" if project=="APP08" else "joint-channel" if opaque else "joint-scope"
                self.assertEqual(out["route"],mode)
                expected=raw.encode() if project=="APP08" else j.canonical(f["q"])
                self.assertEqual(actual["publisher_request_sha256"],p.sha(expected))
                for changed in (dict(plan,asset_bytes=888),dict(plan,asset_id=8),
                                dict(plan,repository_id=5),dict(plan,release_product_tree="0"*40)):
                    with self.assertRaises(ValueError):
                        j.prepare_scope(raw,old,changed,ticket_body=opaque)
                if opaque:
                    with self.assertRaises(ValueError):
                        j.prepare_scope(raw,old,plan,ticket_body=opaque.replace("issue","verify"))

    def test_private_scope_uses_resolved_issue_and_cannot_skip_cleanup(self):
        for f in (self.fixture("APP03"),self.fixture("APP07",exact_main=True)):
            with self.subTest(project=f["q"]["project"]):
                self.check_private_scope(f)

    def check_private_scope(self,f):
        rows=f["rows"]; repo=f["repo"]
        public=rows[p.REPO,"/issues/comments/21"]
        resolved=public["body"]
        public["body"]=p.PREFIX+json.dumps(dict(f["ticket"],action="issue"))
        private=dict(f["go"],id=22,body="VF-S03-PRIVATE-V1 "+f["ticket"]["private_ticket"]+"\n"+resolved,
                     created_at="2026-01-01T00:02:00Z",updated_at="2026-01-01T00:02:00Z")
        rows[repo,"/issues/41/comments?per_page=100"].append(private)
        rows[repo,"/issues/comments/22"]=private
        lines=["SHARED_PUBLISHER_PRIVATE_PHASE=PASS;PHASE="+x for x in
               ("admit","verify","authority-recheck","recheck","issue","readback")]
        path=(p.REPO,"/actions/jobs/24/logs")
        def log(items):
            return "".join("2026-01-01T00:13:00Z "+x+"\n" for x in items).encode()
        rows[path]=log(lines+["SHARED_PUBLISHER_PRIVATE_CLEANUP=PASS"])
        self.assertEqual(self.invoke(f),"SCOPE_ONLY")
        rows[path]=log(lines)
        with self.assertRaisesRegex(ValueError,"PRIVATE_JOINT_PUBLISHER_EVIDENCE"):self.invoke(f)


class App102OriginalRecoveryWitnessTests(unittest.TestCase):
    def fixture(self):
        owner = {"id":p.OID,"login":p.OWNER}
        repo,rid,_,_ = p.profile("APP102")
        source,tree,base,digest = "a"*40,"b"*40,"c"*40,"d"*64
        run = dict(id=10,repository={"id":rid},head_sha=base,head_branch="main",
                   path=p.APP102_ORIGINAL_RECOVERY_FLOW,event="issue_comment",
                   run_attempt=1,status="completed",conclusion="failure",
                   actor=owner,triggering_actor=owner)
        def job(name,jid,outcome,success,failure=None):
            steps=[dict(name=n,conclusion="success") for n in success]
            if failure: steps.append(dict(name=failure,conclusion="failure"))
            return dict(name=name,id=jid,run_id=10,status="completed",conclusion=outcome,
                        runner_name="VF-S01-C02-HyperV",steps=steps)
        jobs={"total_count":3,"jobs":[
            job("native",11,"success",("Admit exact same-repository Owner request",
                 "Verify exact issued predecessor original","Build exact version and run native WordPress upgrade",
                 "Always clean this admitted checkout")),
            job("retain",12,"failure",("Reserve run-owned Hold workspace","Read pinned shared Hold transport",
                 "Prepare existing or verified public GitHub CLI","Clean only retention control workspace"),
                 "Retain qualified originals and verify remote bytes"),
            dict(name="joint-business",id=13,run_id=10,status="completed",conclusion="skipped",steps=[])]}
        def log(lines): return "".join("2026-01-01T00:00:00Z "+x+"\n" for x in lines).encode()
        native=log(["APP102_TESTED_ORIGINALS_LOCAL=RETAINED",
            "APP102_VERSION_UPGRADE=PASS;SOURCE="+source+";TREE="+tree+
            ";VERSION=1.21.1123;PACKAGE_SHA256="+digest+";PROVIDER=SYNTHETIC_UNISSUED_TARGET",
            "APP102_ORIGINAL_SPOOL=READY","APP102_NATIVE_CLEANUP=PASS"])
        failed=log(["SHARED_PUBLISHER_API_DENIAL=METHOD=GET;ENDPOINT=repos/"+repo+
            "/:redacted;HTTP=404;HTTP_SOURCE=RESPONSE_FRAME;REASON=UNCLASSIFIED;REQUEST_ID=fixture",
            '  File "/fixture/scripts/shared_private_hold.py", line 305, in retain',
            '  File "/fixture/scripts/shared_private_hold.py", line 198, in check_reserved',
            '  File "/fixture/scripts/shared_private_hold.py", line 190, in checked_ref',
            '    row = p.get(api, repo, "/git/ref/" + ref.removeprefix("refs/"))',
            "ValueError: API_HTTP_404","APP102_HOLD_WORKSPACE_CLEANUP=PASS"])
        return dict(source=source,tree=tree,version="1.21.1123",base=base,run_id=10,
                    native_id=11,failed_id=12,digest=digest,run=run,jobs=jobs,
                    native_raw=native,failed_raw=failed)

    def test_original_only_accepts_exact_old_native_and_prewrite_failure(self):
        f=self.fixture()
        r=p.app102_original_recovery_witness(**f)
        self.assertEqual(r["package_sha256"],f["digest"])
        self.assertEqual(r["failed_hold_job"],12)
        self.assertNotIn("permission",r)

    def test_rejects_wrong_version_identity_and_attempt(self):
        for key,value in (("version","1.21.1124"),("source","e"*40),("tree","f"*40),
                          ("base","1"*40),("digest","2"*64),("native_id",12)):
            f=self.fixture(); f[key]=value
            with self.subTest(key=key), self.assertRaises(ValueError):
                p.app102_original_recovery_witness(**f)
        for key,value in (("run_attempt",2),("conclusion","success"),("event","push"),
                          ("head_branch","other"),("actor",{})):
            f=self.fixture();f["run"][key]=value
            with self.subTest(key=key), self.assertRaises(ValueError):
                p.app102_original_recovery_witness(**f)

    def test_rejects_unrelated_or_failed_native_and_missing_cleanup(self):
        for index,key,value in ((0,"conclusion","failure"),(0,"runner_name","wrong"),
                                (1,"conclusion","success"),(2,"conclusion","success")):
            f=self.fixture(); f["jobs"]["jobs"][index][key]=value
            with self.subTest(index=index,key=key),self.assertRaises(ValueError):
                p.app102_original_recovery_witness(**f)
        for old,new in ((b"APP102_ORIGINAL_SPOOL=READY",b"APP102_ORIGINAL_SPOOL=UNKNOWN"),
                        (b"APP102_NATIVE_CLEANUP=PASS",b"APP102_NATIVE_CLEANUP=FAIL")):
            f=self.fixture();f["native_raw"]=f["native_raw"].replace(old,new)
            with self.assertRaises(ValueError): p.app102_original_recovery_witness(**f)

    def test_rejects_generic_404_denial_push_wrong_frame_and_success_marker(self):
        for old,new in ((b"HTTP=404",b"HTTP=403"),(b"HTTP_SOURCE=RESPONSE_FRAME",b"HTTP_SOURCE=CLI_REPORTED"),
                        (b"line 190, in checked_ref",b"line 190, in push"),
                        (b'row = p.get(api, repo, "/git/ref/"',b'row = p.get(api, repo, "/releases/"'),
                        (b"APP102_HOLD_WORKSPACE_CLEANUP=PASS",b"APP102_HOLD_WORKSPACE_CLEANUP=FAIL"),
                        (b"ValueError: API_HTTP_404",b"ValueError: HOLD_GIT_PUSH")):
            f=self.fixture(); f["failed_raw"]=f["failed_raw"].replace(old,new)
            with self.subTest(old=old),self.assertRaises(ValueError):
                p.app102_original_recovery_witness(**f)
        f=self.fixture();f["failed_raw"]+=b"2026-01-01T00:00:00Z APP102_ORIGINAL_HOLD=PASS\n"
        with self.assertRaises(ValueError): p.app102_original_recovery_witness(**f)

    def test_origin_reads_only_exact_old_jobs_and_does_not_fallback(self):
        f=self.fixture()
        repo,rid,_,_=p.profile("APP102")
        routes={"":dict(id=rid,full_name=repo,private=True,default_branch="main"),
                "/git/commits/"+f["source"]:dict(sha=f["source"],tree={"sha":f["tree"]}),
                "/actions/runs/10":f["run"],"/actions/runs/10/attempts/1/jobs?per_page=100":f["jobs"]}
        calls=[]
        class Reader:
            def call(self,path,**kw):
                assert path.startswith("repos/"+repo)
                tail=path[len("repos/"+repo):];calls.append((tail,kw))
                assert not kw
                return routes[tail]
        args={k:v for k,v in f.items() if k not in ("run","jobs","native_raw","failed_raw")}
        with patch.object(p,"exact_history_log",side_effect=[f["native_raw"],f["failed_raw"]]) as reader:
            self.assertEqual(p.app102_original_recovery_origin(Reader(),**args)["run"],10)
            self.assertEqual([v.args for v in reader.call_args_list],[(repo,10,11),(repo,10,12)])
        self.assertEqual([x[0] for x in calls],list(routes))
        with patch.object(p,"exact_history_log",side_effect=ValueError("API_HTTP_403")) as reader:
            with self.assertRaisesRegex(ValueError,"API_HTTP_403"): p.app102_original_recovery_origin(Reader(),**args)
            reader.assert_called_once_with(repo,10,11)
        calls.clear();routes["/actions/runs/10/attempts/1/jobs?per_page=100"]["jobs"][0]["id"]=99
        with patch.object(p,"exact_history_log") as reader:
            with self.assertRaises(ValueError): p.app102_original_recovery_origin(Reader(),**args)
            reader.assert_not_called()


class App102PublisherRecoveryTests(unittest.TestCase):
    def fixture(self):
        q=req("APP102","1.21.1123")
        q.update(action="verify",integrated_source="2"*40,integrated_tree="3"*40,
                 reviewed_control=dict(pr=4,source="4"*40,tree="5"*40,merge="6"*40,
                                       run=20,job=21,original_pr=3,failed_hold=12))
        q["assets"]=[dict(a,path="release-inputs/v"+q["version"]+"/"+p.file_name(a)) for a in q["assets"]]
        q["proofs"]=[dict(repo="OWNING",run=10,job=11,head="7"*40,attempt=1,step=p.APP102_PRODUCT_STEP),
                     dict(repo="OWNING",run=30,job=31,head="6"*40,attempt=1,step=p.APP102_RETAIN_STEP),
                     dict(repo="SYS03",run=20,job=21,head="8"*40,attempt=1,step=p.APP102_RECOVERY_REVIEW_STEP)]
        return q

    def test_separate_private_profile_and_prior_verify_required(self):
        q=self.fixture()
        self.assertEqual(p.validate(p.PREFIX+json.dumps(q),private=True),q)
        self.assertFalse(p.wordpress_regular(q))
        with self.assertRaisesRegex(ValueError,"PRIVATE_REQUIRED"):p.validate(p.PREFIX+json.dumps(q))
        for field,value in (("version","1.21.1124"),("action","resume"),("project","APP103")):
            with self.assertRaises(ValueError):p.validate(p.PREFIX+json.dumps(dict(q,**{field:value})),private=True)
        q["action"]="issue"
        with self.assertRaisesRegex(ValueError,"APP102_RECOVERY_PROOFS"):p.validate(p.PREFIX+json.dumps(q),private=True)
        q["proofs"].append(dict(repo="SYS03",run=40,job=41,head=q["control"],attempt=1,step=p.PUBLISHER_VERIFY_STEP))
        self.assertEqual(p.validate(p.PREFIX+json.dumps(q),private=True),q)
        from scripts import private_joint_release
        with self.assertRaisesRegex(ValueError,"PRIVATE_JOINT_PROFILE"):private_joint_release.proof_route(q,private=True)

    def test_recovery_review_uses_formal_management_id_and_exact_proof(self):
        q=self.fixture();r,_,_,proof=p.app102_recovery_request(q)
        repo=p.profile("APP102")[0];owner={"id":p.OID,"login":p.OWNER}
        request=dict(project="APP102",test_id="native-control-review",kind="lint",
                     privacy="PUBLIC_SAFE",profile="light",allow_public_ephemeral=False,
                     source=dict(repo=repo,sha=r["source"],tree_sha=r["tree"]))
        stamp="2026-01-01T00:00:00Z"
        run=dict(id=proof["run"],repository={"id":p.RID},head_sha=proof["head"],
                 head_branch="main",path=".github/workflows/shared-test-on-demand.yml",
                 event="issue_comment",run_attempt=1,status="completed",conclusion="success",
                 actor=owner,triggering_actor=owner,display_title="VF Shared comment-23  ",
                 created_at=stamp)
        comment=dict(id=23,user=owner,author_association="OWNER",created_at=stamp,
                     updated_at=stamp,issue_url="https://api.github.com/repos/"+p.REPO+"/issues/4475")
        steps=("Admit exact Owner comment (no command or secret in request)",
               "Verify exact native control PR before checkout","Exact private source transient checkout",
               p.APP102_RECOVERY_REVIEW_STEP,"Remove temporary private checkout")
        job=dict(id=proof["job"],run_id=proof["run"],name="public-safe",status="completed",
                 conclusion="success",steps=[dict(name=n,conclusion="success") for n in steps])
        routes={"/actions/runs/"+str(proof["run"]):run,
                "/compare/"+proof["head"]+"..."+q["control"]:
                    dict(status="ahead",behind_by=0,merge_base_commit={"sha":proof["head"]}),
                "/issues/comments/23":comment,
                "/actions/runs/"+str(proof["run"])+"/attempts/1/jobs?per_page=100":
                    dict(total_count=1,jobs=[job])}
        def read(api,rr,path="",**kw):
            self.assertEqual(rr,p.REPO);self.assertFalse(kw);return routes[path]
        def bind(row):
            comment["body"]="VFTEST_REQUEST_V1\n"+json.dumps(row)
        raw=b"2026-01-01T00:00:00Z APP102_ORIGINAL_RECOVERY_CONTROL_SCOPE=PASS\n"
        with patch.object(p,"get",side_effect=read),patch.object(p,"exact_history_log",return_value=raw) as logs:
            bind(request)
            p.app102_recovery_review(None,repo,q,r,proof)
            logs.assert_called_once_with(p.REPO,proof["run"],proof["job"])
            for invalid in (dict(request,project="S01-C02"),dict(request,project="APP103"),
                            dict(request,source=dict(request["source"],tree_sha="0"*40)),
                            dict(request,allow_public_ephemeral=True)):
                logs.reset_mock();bind(invalid)
                with self.assertRaisesRegex(ValueError,"APP102_RECOVERY_REVIEW"):
                    p.app102_recovery_review(None,repo,q,r,proof)
                logs.assert_not_called()
            bind(request);job["steps"][-1]["conclusion"]="failure"
            with self.assertRaisesRegex(ValueError,"APP102_RECOVERY_REVIEW"):
                p.app102_recovery_review(None,repo,q,r,proof)
            logs.assert_not_called()

    def test_proof_dispatch_does_not_relabel_failed_run(self):
        q=self.fixture()
        with patch.object(p,"app102_recovery_proofs") as proof,patch.object(p,"get") as get:
            p.proof_refs(None,q,p.profile("APP102")[0])
            proof.assert_called_once_with(None,q,p.profile("APP102")[0])
            get.assert_not_called()

    def test_recovered_hold_binds_origin_new_run_and_all_remote_bytes(self):
        q=self.fixture();r,product,retain,_=p.app102_recovery_request(q)
        repo,rid,_,_=p.profile("APP102");owner={"id":p.OID,"login":p.OWNER}
        origin=dict(source=q["source"],tree=q["tree"],version=q["version"],main=product["head"],
                    run=product["run"],native_job=product["job"],failed_hold_job=r["failed_hold"],
                    package_sha256=p.assets(q)["vf-tools-ops_V"+q["version"]+".zip"]["sha256"])
        run=dict(id=retain["run"],repository={"id":rid},head_sha=r["merge"],head_branch="main",
                 path=p.APP102_ORIGINAL_RECOVERY_FLOW,event="issue_comment",run_attempt=1,
                 status="completed",conclusion="success",actor=owner,triggering_actor=owner)
        jobs={"total_count":4,"jobs":[dict(name=n,id=100+i,run_id=retain["run"],status="completed",
              conclusion="skipped",steps=[]) for i,n in enumerate(("native","retain","joint-business"))]}
        jobs["jobs"].append(dict(name=p.APP102_RECOVERY_RETAIN_JOB,id=retain["job"],run_id=retain["run"],
             status="completed",conclusion="success",runner_name="VF-S01-C02-HyperV",
             steps=[dict(name=n,conclusion="success") for n in ("Reserve run-owned Hold workspace",
                   "Read pinned shared Hold transport","Prepare existing or verified public GitHub CLI",
                   p.APP102_RETAIN_STEP,"Clean only retention control workspace")]))
        remote=dict(repository=repo,repository_id=rid,ref="refs/heads/private-hold/app102-v"+q["version"],
                    source=q["source"],tree=q["tree"],hold=q["hold"],hold_tree=q["hold_tree"],
                    assets=sorted(q["assets"],key=lambda a:a["path"]))
        def log(rows):return "".join("2026-01-01T00:00:00Z "+s+"\n" for s in rows).encode()
        lines=["APP102_ORIGINAL_RECOVERY_ORIGIN=PASS;RUN=10;JOB=11;FAILED_HOLD=12",
               "APP102_ORIGINAL_RECOVERY_SPOOL=PASS;ORIGIN=10;ASSETS=3",
               "APP102_REMOTE_ORIGINALS="+json.dumps(remote),"APP102_ORIGINAL_HOLD=PASS",
               "APP102_HOLD_WORKSPACE_CLEANUP=PASS"]
        p.app102_recovered_hold_witness(q,origin,run,jobs,log(lines))
        for idx in range(len(lines)):
            with self.assertRaises(ValueError):p.app102_recovered_hold_witness(q,origin,run,jobs,log(lines[:idx]+lines[idx+1:]))
        for key,value in (("run_attempt",2),("head_sha","9"*40),("conclusion","failure")):
            with self.assertRaises(ValueError):p.app102_recovered_hold_witness(q,origin,dict(run,**{key:value}),jobs,log(lines))
        with self.assertRaises(ValueError):p.app102_recovered_hold_witness(q,dict(origin,failed_hold_job=13),run,jobs,log(lines))
        bad=copy.deepcopy(jobs);bad["jobs"][0]["conclusion"]="success"
        with self.assertRaises(ValueError):p.app102_recovered_hold_witness(q,origin,run,bad,log(lines))
        bad=copy.deepcopy(remote);bad["assets"][0]["bytes"]+=1
        bad_lines=list(lines);bad_lines[2]="APP102_REMOTE_ORIGINALS="+json.dumps(bad)
        with self.assertRaises(ValueError):p.app102_recovered_hold_witness(q,origin,run,jobs,log(bad_lines))

    def test_provenance_binds_old_run(self):
        q=self.fixture();name="vf-tools-ops_V"+q["version"]+".zip";spec=p.assets(q)[name]
        receipt=dict(version=q["version"],source=q["source"],tree=q["tree"],native_acceptance_run=10,
                     issued=False,provider_mode="SYNTHETIC_UNISSUED_TARGET",asset_name=name,
                     asset_bytes=spec["bytes"],asset_sha256=spec["sha256"],root_contract="PASS_SINGLE_VF_OPS_ROOT",
                     predecessor=dict(version="1.21.1122",release_id=1,asset_id=2,bytes=3,source="9"*40,sha256="a"*64))
        sums=(spec["sha256"]+"  "+name+"\n").encode()
        p.app102_recovery_originals(q,receipt,sums)
        for key,value in (("native_acceptance_run",30),("issued",True),("asset_bytes",99),("source","0"*40)):
            with self.assertRaises(ValueError):p.app102_recovery_originals(q,dict(receipt,**{key:value}),sums)
        with self.assertRaises(ValueError):p.app102_recovery_originals(q,receipt,b"bad")

    def test_no_main_drift_or_unrelated_control_diff(self):
        q=self.fixture()
        with patch.object(p,"main_is",side_effect=ValueError("MAIN_DRIFT")):
            with self.assertRaisesRegex(ValueError,"MAIN_DRIFT"):p.main_identity(None,p.profile("APP102")[0],q)
        with self.assertRaisesRegex(ValueError,"APP102_RECOVERY_CONTROL_DIFF"):
            p.app102_recovery_identity(None,p.profile("APP102")[0],q,{}, {},["VERSION"])


    def test_exact_normal_product_and_control_merge_identity(self):
        q=self.fixture()
        r,product,_,_=p.app102_recovery_request(q)
        repo,rid,_,_=p.profile("APP102");owner={"id":p.OID,"login":p.OWNER}
        flow=p.APP102_ORIGINAL_RECOVERY_FLOW;old=("blob","100644","0"*40,20);new=("blob","100644","9"*40,30)
        base_tree="b"*39+"1";product_file="plugin.php"
        original={flow:old,product_file:("blob","100644","1"*40,12)}
        integrated=dict(original,**{flow:new})
        before={flow:old,product_file:("blob","100644","2"*40,13)}
        after=dict(before,**{flow:new})
        same=dict(id=rid,full_name=repo,private=True)
        def pr(number,merge,head):
            return dict(number=number,state="closed",merged=True,merge_commit_sha=merge,user=owner,
                        merged_by=owner,base=dict(ref="main",repo=same),head=dict(sha=head,repo=same),changed_files=1)
        def commit(sha,tree,parents=()):
            return dict(sha=sha,tree={"sha":tree},parents=[{"sha":v} for v in parents])
        routes={"/pulls/4":pr(4,r["merge"],r["source"]),
                "/pulls/3":pr(3,q["integrated_source"],q["source"]),
                "/git/commits/"+r["source"]:commit(r["source"],r["tree"]),
                "/git/commits/"+r["merge"]:commit(r["merge"],r["tree"],(product["head"],r["source"])),
                "/git/commits/"+product["head"]:commit(product["head"],base_tree),
                "/git/commits/"+q["integrated_source"]:commit(q["integrated_source"],q["integrated_tree"],(r["merge"],q["source"])),
                "/pulls/4/files?per_page=100":[dict(filename=flow,status="modified",sha=new[2])]}
        for h in (r["source"],q["source"]):
            routes["/compare/"+product["head"]+"..."+h]=dict(status="ahead",behind_by=0,merge_base_commit={"sha":product["head"]})
        trees={base_tree:before,r["tree"]:after}
        def get(api,rr,path="",**kw):
            self.assertEqual(rr,repo);self.assertFalse(kw);return routes[path]
        with patch.object(p,"get",side_effect=get),patch.object(p,"tree_inventory",side_effect=lambda api,rr,tree:trees[tree]),patch.object(p,"main_is") as main:
            p.app102_recovery_identity(None,repo,q,original,integrated,[flow])
            main.assert_called_once_with(None,repo,q["integrated_source"])
            routes["/pulls/4/files?per_page=100"][0]["sha"]="8"*40
            with self.assertRaisesRegex(ValueError,"APP102_RECOVERY_CONTROL_DIFF"):
                p.app102_recovery_identity(None,repo,q,original,integrated,[flow])
            routes["/pulls/4/files?per_page=100"][0]["sha"]=new[2]
            routes["/git/commits/"+q["integrated_source"]]["parents"]=[{"sha":q["source"]},{"sha":r["merge"]}]
            with self.assertRaisesRegex(ValueError,"APP102_RECOVERY_PRODUCT_MERGE"):
                p.app102_recovery_identity(None,repo,q,original,integrated,[flow])


class App102ExactAttemptReaderTests(unittest.TestCase):
    def test_existing_exact_reader_and_fail_closed(self):
        import subprocess
        repo=p.profile("APP102")[0]
        expected=["gh","run","view","10","--repo",repo,"--attempt","1","--job","11","--log"]
        with patch.dict(p.os.environ,{"GH_TOKEN":"synthetic-test-token"},clear=True), patch.object(p.subprocess,"run") as run:
            run.return_value=subprocess.CompletedProcess(expected,0,b"synthetic log",b"")
            self.assertEqual(p.exact_history_log(repo,10,11),b"synthetic log")
            self.assertEqual(run.call_args.args[0],expected)
            self.assertEqual(run.call_args.kwargs["env"]["GH_TOKEN"],"synthetic-test-token")
            for code,reason in (("200","API_CLI_HTTP_2XX_NONZERO"),("403","API_HTTP_403"),("404","API_HTTP_404")):
                run.reset_mock()
                run.return_value=subprocess.CompletedProcess(expected,1,b"partial",b"error")
                with patch.object(p.pages,"command_failure",return_value=(code,"UNCLASSIFIED")), patch.object(p,"api_denial_receipt"):
                    with self.assertRaisesRegex(ValueError,reason):p.exact_history_log(repo,10,11)
                run.assert_called_once()
            run.reset_mock()
            with self.assertRaisesRegex(ValueError,"HISTORY_SCOPE"):p.exact_history_log("unregistered/repo",10,11)
            run.assert_not_called()

    def test_recovery_retention_uses_bound_run_and_no_rest_log_fallback(self):
        q=App102PublisherRecoveryTests().fixture()
        r,product,retain,review=p.app102_recovery_request(q)
        repo,rid,_,_=p.profile("APP102")
        run=dict(id=retain["run"],repository={"id":rid},head_sha=retain["head"],run_attempt=1)
        rows=[dict(id=retain["job"],run_id=retain["run"],name=p.APP102_RECOVERY_RETAIN_JOB),
              dict(id=1),dict(id=2),dict(id=3)]
        def read(api,rr,path="",**kw):
            self.assertEqual(rr,repo);self.assertFalse(kw)
            if path=="/actions/runs/"+str(retain["run"]):return run
            if path=="/actions/runs/"+str(retain["run"])+"/attempts/1/jobs?per_page=100":return {"total_count":4,"jobs":rows}
            raise AssertionError(path)
        with patch.object(p,"app102_original_recovery_origin",return_value={"origin":True}),patch.object(p,"app102_recovery_review"),patch.object(p,"get",side_effect=read),patch.object(p,"exact_history_log",return_value=b"raw") as reader,patch.object(p,"app102_recovered_hold_witness") as witness:
            p.app102_recovery_proofs(None,q,repo)
            reader.assert_called_once_with(repo,retain["run"],retain["job"])
            witness.assert_called_once()
            reader.reset_mock();rows[0]["id"]=999
            with self.assertRaisesRegex(ValueError,"APP102_RECOVERY_RETAIN"):p.app102_recovery_proofs(None,q,repo)
            reader.assert_not_called()


class FrozenDevelopmentHistoryTests(unittest.TestCase):
    def fixture(self):
        q=req("DEV03","0.1.2")
        q.update(action="verify",integrated_source="2"*40,integrated_tree="3"*40,
                 resume_release_id=99,resume_issue=dict(run=20,job=21,head="4"*40),
                 frozen_history=dict(live_source="5"*40,live_tree="6"*40,old_gov="7"*40,
                                     origin_pr=9,merges=[17,16,18,19],resume_comment=42))
        q["proofs"]=[dict(repo="OWNING",run=10,job=11,head="8"*40,attempt=1,step=p.DEV03_PRODUCT_STEP),
                     dict(repo="OWNING",run=12,job=13,head="9"*40,attempt=1,step=p.DEV03_RETAIN_STEP),
                     dict(repo="SYS03",run=18,job=19,head="4"*40,attempt=1,step=p.PUBLISHER_VERIFY_STEP)]
        return q

    def test_only_frozen_existing_draft_private_profile(self):
        q=self.fixture()
        self.assertEqual(p.validate(p.PREFIX+json.dumps(q),private=True),q)
        with self.assertRaisesRegex(ValueError,"FROZEN_DEV_HISTORY_PRIVATE"):
            p.validate(p.PREFIX+json.dumps(q))
        for key,value in (("version","0.1.3"),("project","APP08"),("action","issue")):
            with self.assertRaises(ValueError):p.validate(p.PREFIX+json.dumps(dict(q,**{key:value})),private=True)
        for key,value in (("origin_pr",10),("merges",[16,17,18,19]),("live_source",q["integrated_source"]),
                          ("live_tree",q["integrated_tree"]),("resume_comment",0)):
            bad=copy.deepcopy(q);bad["frozen_history"][key]=value
            with self.assertRaises(ValueError):p.validate(p.PREFIX+json.dumps(bad),private=True)
        ordinary={k:v for k,v in q.items() if k!="frozen_history"}
        self.assertFalse(p.frozen_dev_history(ordinary))
        with patch.object(p,"main_is",side_effect=ValueError("MAIN_DRIFT")):
            with self.assertRaisesRegex(ValueError,"MAIN_DRIFT"):p.main_identity(None,p.profile("DEV03")[0],ordinary)

    def test_exact_first_parent_history_and_disjoint_divergent_merge(self):
        q=self.fixture();h=q["frozen_history"];repo,rid,_,_=p.profile("DEV03")
        owner={"id":p.OID,"login":p.OWNER};same=dict(id=rid,full_name=repo,private=True)
        def ident(i):return ("%040x"%i)
        paths=[".github/workflows/asset-checks.yml","tooling/package.py","tooling/select_module.py","tooling/materialize.py"]
        def ent(i):return ("blob","100644",ident(i),20)
        old={path:ent(i+100) for i,path in enumerate(paths)}
        routes={};trees={q["integrated_tree"]:old};cursor=q["integrated_source"];before=old
        def commit(sha,tree,parents=()):
            return dict(sha=sha,tree={"sha":tree},parents=[{"sha":v} for v in parents])
        routes[(repo,"/git/commits/"+cursor)]=commit(cursor,q["integrated_tree"])
        for i,(number,path) in enumerate(zip(h["merges"],paths)):
            head=ident(200+i);merge=h["live_source"] if i==3 else ident(300+i)
            mt=h["live_tree"] if i==3 else ident(400+i);ht=ident(500+i)
            # #16's candidate forked before #17; only the disjoint path changed.
            common=q["integrated_source"] if i==1 else cursor
            ancestor=old if i==1 else before
            proposed=dict(ancestor,**{path:ent(600+i)});after=dict(before,**{path:ent(600+i)})
            trees[ht]=proposed;trees[mt]=after
            routes[(repo,"/pulls/"+str(number))]=dict(number=number,state="closed",merged=True,
                merge_commit_sha=merge,user=owner,merged_by=owner,base=dict(ref="main",repo=same),
                head=dict(sha=head,repo=same),changed_files=1)
            routes[(repo,"/git/commits/"+merge)]=commit(merge,mt,(cursor,head))
            routes[(repo,"/git/commits/"+head)]=commit(head,ht,(common,))
            routes[(repo,"/compare/"+cursor+"..."+head)]=dict(status="diverged" if i==1 else "ahead",
                ahead_by=1,behind_by=2 if i==1 else 0,merge_base_commit={"sha":common})
            routes[(repo,"/pulls/"+str(number)+"/files?per_page=100")]=[dict(filename=path,status="modified",sha=after[path][2])]
            cursor,before=merge,after
        routes[(p.GOV,"/compare/"+h["old_gov"]+"..."+q["gov"])]=dict(status="ahead",behind_by=0,merge_base_commit={"sha":h["old_gov"]})
        def get(api,rr,path="",**kw):return routes[(rr,path)]
        def text_at(api,rr,tree,path):return (q["version"],"x") if path=="VERSION" else ("authority",q["owning"])
        with patch.object(p,"get",side_effect=get),patch.object(p,"tree_inventory",side_effect=lambda api,rr,tree:trees[tree]),patch.object(p,"main_is") as main,patch.object(p,"text_at",side_effect=text_at):
            p.frozen_dev_main_history(None,repo,q)
            main.assert_any_call(None,repo,h["live_source"])
            row=routes[(repo,"/pulls/16/files?per_page=100")][0];sha=row["sha"];row["sha"]="0"*40
            with self.assertRaisesRegex(ValueError,"FROZEN_DEV_HISTORY_DIFF"):p.frozen_dev_main_history(None,repo,q)
            row["sha"]=sha
            trees[h["live_tree"]]["VERSION"]=ent(999)
            with self.assertRaisesRegex(ValueError,"FROZEN_DEV_HISTORY_DIFF"):p.frozen_dev_main_history(None,repo,q)
            del trees[h["live_tree"]]["VERSION"]
            with patch.object(p,"text_at",return_value=("wrong","wrong")):
                with self.assertRaisesRegex(ValueError,"FROZEN_DEV_HISTORY_AUTHORITY"):p.frozen_dev_main_history(None,repo,q)

    def test_dev01_exact_development_suffix_keeps_original_history_and_rejects_drift(self):
        q, _, _, _ = Dev01ReviewedControlTests().separate_retention_fixture()
        q.update(action="verify", resume_release_id=99,
                 resume_issue=dict(run=20,job=21,head="4"*40),
                 frozen_history=dict(live_source="5"*40,live_tree="6"*40,old_gov="7"*40,
                                     origin_pr=107,merges=[108,109],resume_comment=42))
        q["reviewed_control"]["pr"]=107
        q["reviewed_control"]["merge"]=q["integrated_source"]
        for numbers in ([108,109],[108,109,111],[108,109,111,110]):
            q["frozen_history"]["merges"]=numbers
            self.assertEqual(p.frozen_dev_history_request(q)["merges"],numbers)
        for numbers in ([108,109,110],[108,109,110,111],[108,109,112],
                        [108,109,111,110,83],[108,109,111,111]):
            q["frozen_history"]["merges"]=numbers
            with self.assertRaisesRegex(ValueError,"FROZEN_DEV_HISTORY_REQUEST"):
                p.frozen_dev_history_request(q)
        with self.assertRaisesRegex(ValueError,"FROZEN_DEV_HISTORY_REQUEST"):
            p.frozen_dev_history_sequence("DEV03",[17,16,18,19,111])
        allowed=p.FROZEN_DEV_HISTORY["DEV01"][3]
        for number,pin in p.DEV01_FROZEN_DEVELOPMENT_SUFFIX.items():
            head,tree,pins=pin
            base=p.DEV01_FROZEN_DEVELOPMENT_BASE
            paths=set(pins)
            before={path:("blob","100644",old_blob,20) for path,(old_blob,_) in pins.items()}
            after={path:("blob","100644",new_blob,30) for path,(_,new_blob) in pins.items()}
            args=["DEV01",number,head,tree,base,paths,before,after,allowed]
            p.frozen_dev_history_step(*args)
            for index,value in ((2,"0"*40),(3,"0"*40),(4,"0"*40),(5,paths|{"VERSION"})):
                bad=args.copy();bad[index]=value
                with self.assertRaisesRegex(ValueError,"FROZEN_DEV_HISTORY_DIFF"):
                    p.frozen_dev_history_step(*bad)
            for path in paths:
                for index,value in ((5,paths-{path}),
                                    (6,dict(before,**{path:("blob","100644","0"*40,20)})),
                                    (7,dict(after,**{path:("blob","100644","0"*40,30)}))):
                    bad=args.copy();bad[index]=value
                    with self.assertRaisesRegex(ValueError,"FROZEN_DEV_HISTORY_DIFF"):
                        p.frozen_dev_history_step(*bad)
            with self.assertRaisesRegex(ValueError,"FROZEN_DEV_HISTORY_DIFF"):
                p.frozen_dev_history_step("DEV01",109,head,tree,base,paths,before,after,allowed)
            if number==110:
                bad=args.copy()
                bad[2]="8f70418560af7beaa6a62d23aeeae9a838c2e0f4"
                bad[3]="e5639ac02eba011af9545b27ee910f8d86427e52"
                with self.assertRaisesRegex(ValueError,"FROZEN_DEV_HISTORY_DIFF"):
                    p.frozen_dev_history_step(*bad)

    def test_original_resume_record_preserves_existing_draft_id_and_bytes(self):
        q=self.fixture();h=q["frozen_history"];repo=p.profile("DEV03")[0]
        previous={k:v for k,v in q.items() if k!="frozen_history"}
        previous.update(action="resume",gov=h["old_gov"],control="8"*40)
        owner={"id":p.OID,"login":p.OWNER}
        c=dict(id=h["resume_comment"],user=owner,author_association="OWNER",
               issue_url="https://api.github.com/repos/"+repo+"/issues/9",
               created_at="2026-01-02T00:00:00Z",updated_at="2026-01-02T00:00:00Z")
        def body(x):return "VF-S03-PRIVATE-V1 "+"9"*32+"\n"+p.PREFIX+json.dumps(x)
        c["body"]=body(previous)
        def get(api,rr,path="",**kw):
            if rr==repo:return c
            return dict(status="ahead",behind_by=0,merge_base_commit={"sha":previous["control"]})
        issue={"created_at":"2026-01-01T00:00:00Z"}
        with patch.object(p,"get",side_effect=get):
            p.frozen_dev_old_resume(None,q,issue)
            for k,v in (("resume_release_id",98),("hold","0"*40),("integrated_tree","0"*40)):
                c["body"]=body(dict(previous,**{k:v}))
                with self.assertRaisesRegex(ValueError,"FROZEN_DEV_HISTORY_DRAFT"):p.frozen_dev_old_resume(None,q,issue)
            c["body"]=body(previous);c["updated_at"]="2026-01-03T00:00:00Z"
            with self.assertRaisesRegex(ValueError,"FROZEN_DEV_HISTORY_DRAFT"):p.frozen_dev_old_resume(None,q,issue)
