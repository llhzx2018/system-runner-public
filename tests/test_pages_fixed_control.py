import unittest
from datetime import datetime,timezone,timedelta
from pathlib import Path
from scripts.pages_fixed_control import *
from scripts.check_pages_preflight import inspect_workflow, StrictLoader
import yaml
SHA="a"*40
NOW=datetime(2026,12,7,8,0,tzinfo=timezone.utc)
def comment():
    stamp=(NOW-timedelta(seconds=1)).isoformat()
    return {"id":123,"body":f"{PREFIX} ADMIT TARGET=W01 GOV={SHA} OWNING={SHA} CONTROL={SHA}",
            "user":{"login":OWNER,"id":OWNER_ID},"author_association":"OWNER",
            "issue_url":"https://api.github.com/"+BASE+"/issues/4764","created_at":stamp,"updated_at":stamp}
def rule():
    return {"name":RULESET,"target":"tag","source_type":"Repository","source":REPO,
            "enforcement":"active","bypass_actors":[],"conditions":{"ref_name":{"include":[REF],"exclude":[]}},
            "rules":[{"type":k} for k in ("creation","update","deletion")]}
class FixedControlTest(unittest.TestCase):
    def test_live_owner_binding_and_stale_revoked(self):
        self.assertEqual(fresh(comment(),NOW)[0],"admit")
        for patch in ({"user":{"login":OWNER,"id":1}},{"updated_at":NOW.isoformat()},
                      {"issue_url":"https://api.github.com/"+BASE+"/issues/1"},{"author_association":"MEMBER"}):
            with self.subTest(patch=patch),self.assertRaises(ValueError):
                fresh({**comment(),**patch},NOW)
        for sec in (-1,3601):
            c=comment();c["created_at"]=c["updated_at"]=(NOW-timedelta(seconds=sec)).isoformat()
            with self.assertRaises(ValueError):fresh(c,NOW)
        for tail in (" "," REF=main"," EXTRA=x"):
            with self.assertRaises(ValueError):parse(comment()["body"]+tail)
    def test_retired_d01_main_router_is_fail_closed(self):
        for mode in ("ADMIT", "PROBE", "SYNC"):
            body=f"{PREFIX} {mode} TARGET=D01 GOV={SHA} OWNING={SHA} CONTROL={LEGACY_SOURCE}"
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError,"DEV01_PUBLIC_PAGES_RETIRED"):
                parse(body)
        with self.assertRaisesRegex(ValueError,"DEV01_PUBLIC_PAGES_RETIRED"):
            selected_tag({"target":"D01","control":LEGACY_SOURCE})
        with self.assertRaisesRegex(ValueError,"DEV01_PUBLIC_PAGES_RETIRED"):
            parse(f"{PREFIX} TARGET=D01 ACTION=deploy VERSION=0.8.4 SOURCE={SHA} TREE={SHA} RELEASE=123 ASSET=456 BYTES=789 SHA256="+
                  "b"*64+f" PR=67 GOV={SHA} OWNING={SHA} CONTROL={LEGACY_SOURCE} PROBE=12")

    def test_new_fixed_ingress(self):
        for target in ("W01_APP", "W01_DEV"):
            body = (f"{PREFIX} TARGET={target} ACTION=deploy VERSION=0.1.0 SOURCE={SHA} TREE={SHA}"
                    " RELEASE=123 ASSET=456 BYTES=789 SHA256="+"b"*64+
                    f" PR=27 GOV={SHA} OWNING={SHA} CONTROL={SHA} PROJECT_SHA256="+"c"*64+" PROBE=12")
            mode,q = parse(body)
            self.assertEqual(mode,"deploy")
            self.assertEqual(q["target"], target)
            self.assertEqual(selected_tag(q), TAG)
            with self.assertRaises(ValueError): selected_tag({**q,"control":LEGACY_SOURCE})
            with self.assertRaises(ValueError): parse(body.replace("ACTION=deploy","ACTION=rollback"))
            rollback=body.replace("ACTION=deploy","ACTION=rollback").replace(" PROBE=12"," FROM_DEPLOYMENT=fixture-123 FROM_SOURCE="+"d"*40+" TO_DEPLOYMENT=fixture-456 PROBE=12")
            self.assertEqual(parse(rollback)[1]["to_deployment"],"fixture-456")
            with self.assertRaises(ValueError): parse(rollback.replace("FROM_SOURCE="+"d"*40,"FROM_SOURCE="+SHA))
            self.assertEqual(parse(f"{PREFIX} PROBE TARGET={target} GOV={SHA} OWNING={SHA} CONTROL={SHA}")[1]["target"],target)
            sync=f"{PREFIX} SYNC TARGET={target} GOV={SHA} OWNING={SHA} CONTROL={SHA}"
            if target=="W01_DEV":
                with self.assertRaises(ValueError): parse(sync)
            else:
                self.assertEqual(parse(sync)[0],"sync")

    def test_retained_static_on_shared_protected_main(self):
        probe=f"{PREFIX} STATIC-PROBE TARGET=W01_DEV GOV={SHA} OWNING={SHA} CONTROL={SHA}"
        mode,p=parse(probe)
        self.assertEqual(mode,"probe")
        self.assertEqual(selected_tag(p),DIRECT_BRANCH)
        body=(f"{PREFIX} TARGET=W01_DEV ACTION=deploy VERSION=0.1.5 SOURCE={SHA} TREE={SHA}"
              " BYTES=1347492 SHA256="+"b"*64+f" HOLD={SHA} GOV={SHA} OWNING={SHA} CONTROL={SHA}"
              " PROJECT_SHA256="+"c"*64+" PROBE=12")
        mode,q=parse(body)
        self.assertEqual(mode,"deploy")
        self.assertEqual(selected_tag(q),DIRECT_BRANCH)
        self.assertNotIn("release",q)
        self.assertEqual(q["delivery_mode"],p["delivery_mode"])
        self.assertEqual(parse(probe.replace("W01_DEV","W01_APP"))[1]["target"],"W01_APP")
        self.assertEqual(parse(body.replace("W01_DEV","W01_APP"))[1]["target"],"W01_APP")
        for invalid in (probe.replace("W01_DEV","W01_UNKNOWN"),body.replace("W01_DEV","W01_UNKNOWN"),
                        body.replace("ACTION=deploy","ACTION=rollback")):
            with self.assertRaises(ValueError):parse(invalid)
        for old in (LEGACY_SOURCE,PREVIOUS_SOURCE,V4_SOURCE,V5_SOURCE):
            with self.assertRaises(ValueError):selected_tag({**q,"control":old})
        with self.assertRaises(ValueError):stable_ruleset(rule(),DIRECT_BRANCH)
        q.update(fixed_kind="deploy",fixed_tree="d"*40)
        self.assertEqual(runtime.web01_fixed_marker(q),"S03_PAGES_SHARED_MAIN=YES")
        with self.assertRaises(ValueError):runtime.web01_fixed_marker({**q,"fixed_kind":"sync"})

    def test_shared_main_requires_live_exact_protected_source_and_security_job(self):
        from unittest.mock import patch
        branch={"protected":True,"commit":{"sha":SHA},"protection":{"enabled":True,
                "required_status_checks":{"enforcement_level":"everyone","contexts":[runtime.SECURITY_CHECK],
                "checks":[{"context":runtime.SECURITY_CHECK,"app_id":15368}]}}}
        commit={"sha":SHA,"tree":{"sha":"b"*40}}
        run={"id":123,"head_sha":SHA,"head_branch":"main","event":"push",
             "status":"completed","conclusion":"success","repository":{"id":REPO_ID},"run_attempt":1}
        inventory={"total_count":1,"workflow_runs":[run]}
        job={"jobs":[{"name":runtime.SECURITY_CHECK,"conclusion":"success","steps":[
             {"name":"Check Pages reserved environment and entire workflow estate","conclusion":"success"}]}]}
        with patch.object(runtime,"gh",side_effect=[branch,commit,inventory,job]):
            self.assertEqual(shared_control_identity(SHA),"b"*40)
        for bad in ({**branch,"protected":False},{**branch,"commit":{"sha":"c"*40}}):
            with patch.object(runtime,"gh",return_value=bad),self.assertRaises(ValueError):
                shared_control_identity(SHA)
        for bad in ({**run,"conclusion":"failure"},{**run,"head_branch":"other"},{**run,"head_sha":"c"*40}):
            with patch.object(runtime,"gh",side_effect=[branch,commit,{"total_count":1,"workflow_runs":[bad]}]),self.assertRaises(ValueError):
                shared_control_identity(SHA)
        with patch.object(runtime,"gh",side_effect=[branch,commit,inventory,{"jobs":[]}]),self.assertRaises(ValueError):
            shared_control_identity(SHA)

    def test_third_and_fourth_configured_sites_share_the_same_route(self):
        import json, tempfile, hashlib, zipfile
        from unittest.mock import patch
        from contextlib import ExitStack
        from scripts import pages_contract as contract, pages_fixed_control as control, pages_release_admission as admission, pages_readonly_target as readonly
        raw=json.loads((Path(__file__).resolve().parents[1]/"ops/pages/targets.json").read_text())
        # Synthetic targets ONLY; never written into the live registry or Provider.
        for sid in ("docs-test","status-test"):
            row={**raw["sites"][1],"target":"SITE_"+sid.replace("-","_").upper(),
                 "site_id":sid,"pages_project":"vf-"+sid,"custom_domain":sid+".example.com",
                 "source_dir":"sites/"+sid+"/source","profile":"static"}
            raw["sites"].append(row)
        registry=contract.load_site_config(json.dumps(raw))
        bindings=contract.site_bindings(registry)
        self.assertEqual(len(registry),4)
        with ExitStack() as stack:
            stack.enter_context(patch.object(contract,"SITE_CONFIG",registry))
            for m in (contract,control,admission,readonly,runtime):
                stack.enter_context(patch.object(m,"WEB01_SITES",bindings))
            stack.enter_context(patch.object(readonly,"TARGETS",{**readonly.TARGETS,**{k:v[1] for k,v in bindings.items()}}))
            for target in ("W01_APP","W01_DEV","SITE_DOCS_TEST","SITE_STATUS_TEST"):
                probe=parse(f"{PREFIX} STATIC-PROBE TARGET={target} GOV={SHA} OWNING={SHA} CONTROL={SHA}")[1]
                self.assertEqual(selected_tag(probe),DIRECT_BRANCH)
                self.assertEqual(probe["pages_project"],registry[target]["pages_project"])
            for target in ("SITE_DOCS_TEST","SITE_STATUS_TEST"):
                q=contract.web01_site_binding(target,"0.1.0")
                q.update(version="0.1.0",source=SHA,tree="b"*40,delivery_mode="retained-static",hold="c"*40)
                files={"index.html":b'<meta name="robots" content="noindex">public site',
                       "robots.txt":b"User-agent: *\nDisallow: /",
                       "_headers":b"Content-Security-Policy: default-src 'self'\nX-Content-Type-Options: nosniff\nX-Robots-Tag: noindex",
                       "release.json":json.dumps({"site_id":q["site_id"],"version":q["version"],"status":"formal-eligible"}).encode()}
                with tempfile.TemporaryDirectory() as tmp:
                    archive=Path(tmp)/"site.zip"
                    with zipfile.ZipFile(archive,"w") as z:
                        for n,data in files.items():z.writestr(n,data)
                    q.update(bytes=str(archive.stat().st_size),sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),version="0.1.0")
                    self.assertEqual(admission.checked_site(q,archive),files)
                    other="SITE_STATUS_TEST" if target=="SITE_DOCS_TEST" else "SITE_DOCS_TEST"
                    crossed={**q,**contract.web01_site_binding(other,"0.1.0")}
                    with self.assertRaises(ValueError):admission.checked_site(crossed,archive)
                    self.assertFalse(admission.allowed_path(target,"../secret.txt"))
                    self.assertFalse(admission.allowed_path(target,"assets/private-key.json"))
            for value in ("D01","W01","UNREGISTERED"):
                with self.assertRaises(ValueError):parse(f"{PREFIX} STATIC-PROBE TARGET={value} GOV={SHA} OWNING={SHA} CONTROL={SHA}")
        for change in ({"pages_project":"vf-app"},{"custom_domain":"dev.lanlihong.com"},{"repository_id":1},{"source_dir":"../private"},{"pages_project":"vf-ui"}):
            bad=json.loads(json.dumps(raw))
            bad["sites"][-1].update(change)
            with self.assertRaises(ValueError):contract.load_site_config(json.dumps(bad))

    def test_tag_rules(self):
        stable_ruleset(rule())
        for patch in ({"enforcement":"disabled"},{"bypass_actors":[{"actor_id":1}]},
                      {"conditions":{"ref_name":{"include":["refs/tags/*"],"exclude":[]}}},
                      {"rules":[{"type":"creation"}]}):
            with self.assertRaises(ValueError):stable_ruleset({**rule(),**patch})
    def test_rename_candidate_does_not_replace_protected_v2(self):
        for target in ("W01",):
            self.assertEqual(selected_tag({"target":target,"control":LEGACY_SOURCE}), LEGACY_TAG)
        self.assertEqual(selected_tag({"target":"W01","control":PREVIOUS_SOURCE}), PREVIOUS_TAG)
        for target in ("W01_APP","W01_DEV"):
            self.assertEqual(selected_tag({"target":target,"control":PREVIOUS_SOURCE}), PREVIOUS_TAG)
            self.assertEqual(selected_tag({"target":target,"control":SHA}), TAG)
        with self.assertRaises(ValueError): selected_tag({"target":"W01","control":SHA})
        with self.assertRaises(ValueError): control_identity(SHA, PREVIOUS_TAG)
        with self.assertRaises(ValueError): control_identity(PREVIOUS_SOURCE, TAG)
        for q in ({"target":"D01","control":SHA}, {"target":"unknown","control":LEGACY_SOURCE},
                  {"target":"W01","control":"main"}):
            with self.assertRaises(ValueError): selected_tag(q)
        legacy={**rule(),"name":LEGACY_RULESET,
                "conditions":{"ref_name":{"include":["refs/tags/"+LEGACY_TAG],"exclude":[]}}}
        stable_ruleset(legacy, LEGACY_TAG)
        with self.assertRaises(ValueError): stable_ruleset(legacy, TAG)
        with self.assertRaises(ValueError): stable_ruleset(rule(), LEGACY_TAG)
        with self.assertRaises(ValueError): control_identity(SHA, LEGACY_TAG)
        with self.assertRaises(ValueError): control_identity(SHA, "main")
    def test_v5_candidate_preserves_exact_v4_binding(self):
        for target in ("W01_APP", "W01_DEV"):
            self.assertEqual(selected_tag({"target":target,"control":V4_SOURCE}), V4_TAG)
        for target in ("W01", "D01"):
            with self.assertRaises(ValueError): selected_tag({"target":target,"control":V4_SOURCE})
        with self.assertRaisesRegex(ValueError,"FIXED_V4_SOURCE"): control_identity(SHA,V4_TAG)
        with self.assertRaisesRegex(ValueError,"FIXED_CONTROL_VERSION"): control_identity(V4_SOURCE,TAG)
        v4_rule = {**rule(), "name":V4_RULESET,
                   "conditions":{"ref_name":{"include":["refs/tags/"+V4_TAG],"exclude":[]}}}
        stable_ruleset(v4_rule,V4_TAG)
        with self.assertRaises(ValueError): stable_ruleset(v4_rule,TAG)
        with self.assertRaises(ValueError): stable_ruleset(rule(),V4_TAG)

    def test_distinct_router_head_and_replay(self):
        title=router_title(123)
        row={"id":5,"head_sha":"c"*40,"repository":{"id":REPO_ID},"head_branch":"main",
             "event":"issue_comment","display_title":title,"run_attempt":1,
             "actor":{"login":OWNER,"id":OWNER_ID},"triggering_actor":{"login":OWNER,"id":OWNER_ID},
             "path":".github/workflows/"+WORKFLOW}
        run_identity(row,5,"issue_comment","main",title,OWNER,OWNER_ID)
        unique({"total_count":1,"workflow_runs":[row]},5,title)
        for patch in ({"run_attempt":2},{"head_branch":TAG},{"actor":{"id":1}},{"display_title":"wrong"}):
            with self.assertRaises(ValueError):run_identity({**row,**patch},5,"issue_comment","main",title,OWNER,OWNER_ID)
        for rows in ([],[row,{**row,"id":6}],[{**row,"run_attempt":2}]):
            with self.assertRaises(ValueError):unique({"total_count":len(rows),"workflow_runs":rows},5,title)
    def test_prewrite_authority_receipt_fail_closed(self):
        require_fresh_receipt("1000",1000)
        require_fresh_receipt("1000",1600)
        for stamp,now in ((None,1000),("",1000),("1000",1601),("1000",999),("1e3",1000)):
            with self.subTest(stamp=stamp,now=now),self.assertRaises(ValueError):
                require_fresh_receipt(stamp,now)
    def test_queue_cancellation_narrow_scope(self):
        c=comment()
        c["body"]="VF-S03-PAGES-READONLY-V1 TARGET=W01 CONTROL="+SHA
        row={"id":5,"repository":{"id":REPO_ID},"event":"issue_comment","head_branch":"main",
             "run_attempt":1,"actor":c["user"],"triggering_actor":c["user"],"head_sha":SHA,
             "path":LEGACY_PROBE,"display_title":"VF-S03-PAGES-READONLY-V1 W01 comment-123","status":"waiting"}
        j={"name":"S03 Cloudflare GET-only","status":"waiting","steps":[]}
        self.assertTrue(queue_candidate(row,[j],c,"b"*40,NOW))
        self.assertFalse(queue_candidate(row,[j],c,SHA,NOW))
        for patch in ({"status":"in_progress"},{"path":LEGACY_DEPLOY},{"run_attempt":2},{"head_branch":TAG}):
            self.assertFalse(queue_candidate({**row,**patch},[j],c,"b"*40,NOW))
        self.assertFalse(queue_candidate(row,[{**j,"steps":[{"name":"started"}]}],c,"b"*40,NOW))
        other={**row,"path":LEGACY_DEPLOY,"display_title":"VF-S03-PAGES-V1 comment-123","status":"pending"}
        self.assertTrue(queue_candidate(other,[],c,SHA,NOW))
        self.assertFalse(queue_candidate(other,[j],c,SHA,NOW))
        self.assertFalse(queue_candidate(other,[],{**c,"body":"VF-S03-PAGES-V1 TARGET=D01"},SHA,NOW))
    def test_actual_workflow_isolation(self):
        p=Path(__file__).resolve().parents[1]/".github/workflows"/WORKFLOW
        data=yaml.load(p.read_text(),Loader=StrictLoader)
        self.assertEqual(set(data["on"]),{"issue_comment","workflow_dispatch"})
        self.assertNotIn("schedule",data["on"])
        self.assertNotIn("hourly-router",data["jobs"])
        self.assertNotIn("schedule-route",p.read_text())
        self.assertIn("s03-pages-nonwriting-",data["concurrency"]["group"])
        self.assertIn("s03-pages-readonly",data["concurrency"]["group"])
        self.assertIn("s03-pages-production",data["concurrency"]["group"])
        self.assertEqual(data["concurrency"]["cancel-in-progress"],"false")
        self.assertEqual(inspect_workflow(p)["failures"],[])
        for name,job in data["jobs"].items():
            raw=str(job)
            if name in ("deploy","readonly","hourly-read","hourly-apply"):
                self.assertEqual(job["environment"],"cloudflare-pages-production")
                self.assertIn(REF,job["if"])
                self.assertNotIn("VF_PRIVATE_READ_TOKEN",raw)
            else:
                self.assertNotIn("environment",job)
                self.assertNotIn("CLOUDFLARE_",raw)
            self.assertNotIn("contents: write",raw)
        self.assertEqual(data["jobs"]["router"]["permissions"]["actions"],"write")
        self.assertNotIn("secrets.",str(data["jobs"]["router"]))
        self.assertEqual(data["jobs"]["prepare"]["needs"],"admission")
        self.assertEqual(data["jobs"]["readonly"]["needs"],"admission")
        for name in ("deploy","hourly-apply"):
            self.assertIn("write-authority",data["jobs"][name]["needs"])
            self.assertIn("AUTHORITY_CHECKED_AT",str(data["jobs"][name]))
        self.assertNotIn("environment",data["jobs"]["write-authority"])
        # Explicit status checks defeat transitive implicit success() skips;
        # cancellation and every selected prerequisite must still fail closed.
        for name in ("deploy", "public-readback", "hourly-apply"):
            job=data["jobs"][name]
            self.assertIn("!cancelled()",job["if"])
            for dep in job["needs"]:
                self.assertIn("needs."+dep+".result == 'success'",job["if"])
        final=data["jobs"]["execution-result"]
        self.assertIn("!cancelled()",final["if"])
        self.assertEqual(set(final["needs"]),{"admission","readonly","prepare","write-authority","deploy","public-readback","hourly-read","hourly-prepare","hourly-apply"})
        self.assertNotIn("secrets.",str(final))

    def test_app_manual_entry_scope_and_live_authority(self):
        from scripts.pages_app_manual import validate_manual_inputs, manual_authority, marker, child_title
        args={"comment_id":"0","router_run":"123","kind":"sync","target":"W01_APP"}
        self.assertEqual(validate_manual_inputs(args),123)
        for invalid in ({"target":"W01_DEV"},{"target":"W01"},{"kind":"deploy"},{"comment_id":"123"},{"router_run":"0"},{"extra":"x"}):
            with self.subTest(invalid=invalid),self.assertRaises(ValueError):
                validate_manual_inputs({**args,**invalid})
        q={"target":"W01_APP","fixed_manual":123,"control":V5_SOURCE,"manual_control":"b"*40,"manual_tree":"c"*40}
        policy=marker(q)+"\nS03_WEB01_APP_MANUAL_ACTIVE=YES\n"
        manual_authority(q,policy,policy,policy)
        for invalid in ("",policy.replace("YES","NO"),policy+marker(q),policy.replace("b"*40,"d"*40)):
            with self.assertRaises(ValueError):
                manual_authority(q,policy,policy,invalid)
        with self.assertRaises(ValueError):
            manual_authority({**q,"target":"W01_DEV"},policy,policy,policy)
        self.assertEqual(child_title(123),PREFIX+" sync W01_APP manual-123")
        root=Path(__file__).resolve().parents[1]/".github/workflows"
        entry=yaml.load((root/MANUAL_WORKFLOW).read_text(),Loader=StrictLoader)
        self.assertEqual(set(entry["on"]),{"workflow_dispatch"})
        self.assertEqual(entry["on"]["workflow_dispatch"],"")
        job=entry["jobs"]["owner-route"]
        for guard in ("refs/heads/main","211045687","github.run_attempt == 1","github.triggering_actor == 'llhzx2018'"):
            self.assertIn(guard,job["if"])
        self.assertNotIn("environment",job)
        self.assertNotIn("secrets.",str(job))
        data=yaml.load((root/WORKFLOW).read_text(),Loader=StrictLoader)
        self.assertIn(MANUAL_REF,data["concurrency"]["group"])
        self.assertIn(DIRECT_REF,data["concurrency"]["group"])
        for name in ("readonly","prepare","write-authority","deploy","public-readback","execution-result"):
            self.assertIn(DIRECT_REF,data["jobs"][name]["if"])
            self.assertIn("inputs.comment_id != '0'",data["jobs"][name]["if"])
        for name in ("hourly-read","hourly-prepare","hourly-apply"):
            self.assertIn("(github.ref == '"+MANUAL_REF+"' || github.ref == '"+DIRECT_REF+"') && inputs.kind == 'sync' && inputs.target == 'W01_APP' && inputs.comment_id == '0'",data["jobs"][name]["if"])
        for name in ("hourly-read","hourly-prepare","write-authority","hourly-apply","execution-result"):
            self.assertIn(MANUAL_REF,data["jobs"][name]["if"])
        for name in ("deploy","prepare","readonly","public-readback"):
            self.assertNotIn(MANUAL_REF,data["jobs"][name]["if"])

    def test_manual_router_identity_and_writer_inventory(self):
        from unittest.mock import patch
        from scripts.pages_app_manual import router_record, TITLE
        owner_row={"login":OWNER,"id":OWNER_ID}
        row={"id":123,"repository":{"id":REPO_ID},"event":"workflow_dispatch","head_branch":"main",
             "run_attempt":1,"actor":owner_row,"triggering_actor":owner_row,
             "head_sha":SHA,"path":".github/workflows/"+MANUAL_WORKFLOW,
             "display_title":TITLE,"status":"completed","conclusion":"success","created_at":NOW.isoformat()}
        with patch.object(runtime,"gh",return_value=row):
            self.assertEqual(router_record(123,NOW)[0],row)
        for invalid in ({"actor":{"login":OWNER,"id":1}},{"triggering_actor":{"login":"other","id":1}},
                        {"run_attempt":2},{"head_branch":MANUAL_TAG},{"path":".github/workflows/"+WORKFLOW},
                        {"event":"schedule"},{"conclusion":"cancelled"},
                        {"created_at":(NOW-timedelta(seconds=3601)).isoformat()}):
            with patch.object(runtime,"gh",return_value={**row,**invalid}),self.assertRaises(ValueError):
                router_record(123,NOW)
        def inventory_for(workflow, value):
            return {value["id"]: {**value, "workflow_id": WRITER_WORKFLOWS[workflow]}}
        with patch("scripts.pages_fixed_control.writer_inventory",return_value=inventory_for(MANUAL_WORKFLOW,row)):
            no_active_writer(manual_router_id=123)
            with self.assertRaisesRegex(ValueError,"PRODUCTION_WRITER_BUSY"):
                no_active_writer()
            with self.assertRaisesRegex(ValueError,"PRODUCTION_WRITER_BUSY"):
                no_active_writer(manual_router_id=124)
        with patch("scripts.pages_fixed_control.writer_inventory",return_value=inventory_for(WORKFLOW,{**row,"event":"schedule"})):
            with self.assertRaisesRegex(ValueError,"PRODUCTION_WRITER_BUSY"):
                no_active_writer(manual_router_id=123)
        child={**row,"head_branch":MANUAL_TAG,"display_title":PREFIX+" sync W01_APP manual-123"}
        with patch("scripts.pages_fixed_control.writer_inventory",return_value=inventory_for(WORKFLOW,child)):
            with self.assertRaisesRegex(ValueError,"PRODUCTION_WRITER_BUSY"):
                no_active_writer()

class WriterInventoryTests(unittest.TestCase):
    @staticmethod
    def row(rid, state="queued", workflow=WORKFLOW):
        owner_row={"login":OWNER,"id":OWNER_ID}
        wid=WRITER_WORKFLOWS.get(workflow,999)
        return {"id":rid,"repository":{"id":REPO_ID},"workflow_id":wid,
                "path":".github/workflows/"+workflow,"status":state,
                "event":"workflow_dispatch","head_branch":"main","head_sha":SHA,
                "display_title":PREFIX+" deploy W01_DEV comment-123",
                "actor":owner_row,"triggering_actor":owner_row}

    @staticmethod
    def page(rows,total=None,link=""):
        return {"total_count":len(rows) if total is None else total,
                "workflow_runs":rows},link

    @staticmethod
    def next_link(state="queued",page=2):
        return '<https://api.github.com/'+BASE+'/actions/workflows/'+str(WRITER_WORKFLOWS[WORKFLOW])+'/runs?status='+state+'&per_page=100&page='+str(page)+'>; rel="next"'

    def test_empty_inventory_uses_only_three_workflows_and_all_five_states(self):
        from unittest.mock import patch
        from urllib.parse import parse_qs,urlsplit
        with patch("scripts.pages_fixed_control.writer_get",return_value=self.page([])) as get:
            no_active_writer()
        self.assertEqual(get.call_count,30)
        urls=[urlsplit(x.args[0]) for x in get.call_args_list]
        queries=[parse_qs(u.query) for u in urls]
        self.assertEqual([q["status"][0] for q in queries],list(WRITER_STATES)*6)
        self.assertEqual([u.path for u in urls],
                         [BASE+"/actions/workflows/"+str(wid)+"/runs"
                          for wid in WRITER_WORKFLOWS.values() for _ in WRITER_STATES]*2)
        self.assertTrue(all(q["page"]==["1"] for q in queries))

    def test_paginated_rows_and_busy_writer_on_second_page(self):
        from unittest.mock import patch
        from urllib.parse import parse_qs,urlsplit
        other=[{**self.row(i),"event":"push","display_title":"nonwriter"} for i in range(1,101)]
        writer=self.row(101)
        def get(path):
            u=urlsplit(path)
            q=parse_qs(u.query)
            if q["status"]!=["queued"] or not u.path.endswith("/"+str(WRITER_WORKFLOWS[WORKFLOW])+"/runs"): return self.page([])
            return self.page(other,101,self.next_link()) if q["page"]==["1"] else self.page([writer],101)
        with patch("scripts.pages_fixed_control.writer_get",side_effect=get) as read:
            with self.assertRaisesRegex(ValueError,"PRODUCTION_WRITER_BUSY"):
                no_active_writer()
        self.assertEqual(read.call_count,32)

    def test_short_page_follows_only_exact_next_link_and_requires_total(self):
        from unittest.mock import patch
        a,b=self.row(1),self.row(2)
        with patch("scripts.pages_fixed_control.writer_get",side_effect=[
                self.page([a],2,self.next_link()),self.page([b],2)]) as read:
            self.assertEqual(writer_rows("queued",WORKFLOW),{1:a,2:b})
            self.assertEqual(read.call_count,2)
        for link in (self.next_link().replace("api.github.com","example.org"),
                     self.next_link(state="waiting"),
                     self.next_link(page=3),
                     self.next_link().replace(str(WRITER_WORKFLOWS[WORKFLOW]),"1")):
            with patch("scripts.pages_fixed_control.writer_get",return_value=self.page([a],2,link)) as read:
                with self.assertRaisesRegex(ValueError,"WRITER_INVENTORY_LINK_SCOPE"):
                    writer_rows("queued",WORKFLOW)
                read.assert_called_once()
        with patch("scripts.pages_fixed_control.writer_get",return_value=self.page([a],2)):
            with self.assertRaisesRegex(ValueError,"WRITER_INVENTORY_COUNT"):
                writer_rows("queued",WORKFLOW)
        with patch("scripts.pages_fixed_control.writer_get",return_value=self.page([a],1,self.next_link())):
            with self.assertRaisesRegex(ValueError,"WRITER_INVENTORY_COUNT"):
                writer_rows("queued",WORKFLOW)

    def test_inventory_malformed_short_duplicate_wrong_identity_or_cap(self):
        from unittest.mock import patch
        bad=[(self.page([],1),"COUNT"),
             (self.page([self.row(1),self.row(1)]),"DUPLICATE"),
             (self.page([{**self.row(1),"repository":{"id":1}}]),"IDENTITY"),
             (self.page([{**self.row(1),"path":".github/workflows/other.yml"}]),"WORKFLOW"),
             (self.page([{**self.row(1),"status":"waiting"}]),"STATE_CHANGED"),
             (self.page([],1000),"FORMAT_OR_CAP"),
             (({"total_count":False,"workflow_runs":[]},""),"FORMAT_OR_CAP"),
             (({"total_count":0,"workflow_runs":None},""),"FORMAT_OR_CAP")]
        for response,code in bad:
            with self.subTest(code=code),patch("scripts.pages_fixed_control.writer_get",return_value=response):
                with self.assertRaisesRegex(ValueError,"WRITER_INVENTORY_"+code):
                    writer_rows("queued",WORKFLOW)

    def test_second_page_count_changes_or_repeats_id(self):
        from unittest.mock import patch
        first=[self.row(i) for i in range(1,101)]
        for second,code in ((self.page([self.row(101)],102),"STATE_CHANGED"),
                            (self.page([self.row(1)],101),"DUPLICATE"),
                            (self.page([],101),"COUNT")):
            with patch("scripts.pages_fixed_control.writer_get",side_effect=[self.page(first,101,self.next_link()),second]):
                with self.assertRaisesRegex(ValueError,"WRITER_INVENTORY_"+code):
                    writer_rows("queued",WORKFLOW)

    def test_changes_between_scans_and_cross_state_duplicates(self):
        from unittest.mock import patch
        with patch("scripts.pages_fixed_control.writer_snapshot",side_effect=[{}, {1:self.row(1)}]):
            with self.assertRaisesRegex(ValueError,"WRITER_INVENTORY_STATE_CHANGED"):
                no_active_writer()
        with patch("scripts.pages_fixed_control.writer_rows",return_value={1:self.row(1)}):
            with self.assertRaisesRegex(ValueError,"WRITER_INVENTORY_STATE_CHANGED"):
                writer_snapshot()

    def test_unrelated_workflow_or_wrong_scoped_row_is_rejected(self):
        from unittest.mock import patch
        with patch("scripts.pages_fixed_control.writer_get") as get:
            with self.assertRaisesRegex(ValueError,"WRITER_INVENTORY_SCOPE"):
                writer_rows("queued","other.yml")
            get.assert_not_called()
        for row in (self.row(1,workflow="other.yml"),self.row(1,workflow=MANUAL_WORKFLOW)):
            with patch("scripts.pages_fixed_control.writer_get",return_value=self.page([row])):
                with self.assertRaisesRegex(ValueError,"WRITER_INVENTORY_WORKFLOW"):
                    writer_rows("queued",WORKFLOW)

    def test_actual_legacy_comment_writer_remains_busy(self):
        from unittest.mock import patch
        row={**self.row(1,workflow="pages-owner-deploy.yml"),"event":"issue_comment",
             "display_title":"VF-S03-PAGES-V1 comment-123"}
        with patch("scripts.pages_fixed_control.writer_inventory",return_value={1:row}), \
             patch.object(runtime,"gh",return_value={"body":"VF-S03-PAGES-V1 approved request"}):
            with self.assertRaisesRegex(ValueError,"PRODUCTION_WRITER_BUSY"):
                no_active_writer()

    def test_network_timeout_retry_once_90_seconds(self):
        from unittest.mock import patch
        from subprocess import CompletedProcess
        bad=CompletedProcess([],1,b"",b"Get request: i/o timeout")
        good=CompletedProcess([],0,b'HTTP/2.0 200 OK\r\nContent-Type: application/json\r\n\r\n{"total_count":0,"workflow_runs":[]}',b"")
        with patch("scripts.pages_fixed_control.subprocess.run",side_effect=[bad,good]) as run, \
             patch("scripts.pages_fixed_control.time.sleep") as sleep:
            self.assertEqual(writer_get("fixed-test-path"),self.page([]))
            self.assertEqual(run.call_count,2)
            sleep.assert_called_once_with(90)
        with patch("scripts.pages_fixed_control.subprocess.run",return_value=bad) as run, \
             patch("scripts.pages_fixed_control.time.sleep") as sleep:
            with self.assertRaisesRegex(ValueError,"WRITER_INVENTORY_NETWORK_TIMEOUT"):
                writer_get("fixed-test-path")
            self.assertEqual(run.call_count,2)
            sleep.assert_called_once_with(90)

    def test_http_security_unknown_or_tls_not_retried(self):
        from unittest.mock import patch
        from subprocess import CompletedProcess
        for msg in (b"HTTP 403",b"HTTP 401",b"HTTP 429",b"TLS handshake timeout",
                    b"unknown failure",b"connection refused"):
            with self.subTest(msg=msg), \
                 patch("scripts.pages_fixed_control.subprocess.run",return_value=CompletedProcess([],1,b"",msg)) as run, \
                 patch("scripts.pages_fixed_control.time.sleep") as sleep:
                with self.assertRaisesRegex(ValueError,"WRITER_INVENTORY_READ_FAILED"):
                    writer_get("fixed-test-path")
                run.assert_called_once()
                sleep.assert_not_called()

    def test_cli_timeout_and_invalid_json_fail_closed(self):
        from unittest.mock import patch
        from subprocess import CompletedProcess,TimeoutExpired
        for failure,code in ((TimeoutExpired(["gh"],45),"CLI_TIMEOUT"),(OSError(),"CLI_START")):
            with patch("scripts.pages_fixed_control.subprocess.run",side_effect=failure) as run:
                with self.assertRaisesRegex(ValueError,"WRITER_INVENTORY_"+code):
                    writer_get("fixed-test-path")
                run.assert_called_once()
        with patch("scripts.pages_fixed_control.subprocess.run",return_value=CompletedProcess([],0,b"not-json",b"")):
            with self.assertRaisesRegex(ValueError,"WRITER_INVENTORY_RESPONSE"):
                writer_get("fixed-test-path")

    def test_readonly_comparison_requires_exact_stable_scoped_snapshots(self):
        from unittest.mock import patch
        row={1:self.row(1)}
        with patch("scripts.pages_fixed_control.writer_snapshot",side_effect=[row,row]) as scan:
            writer_readonly_compare()
            self.assertEqual(scan.call_count,2)
        with patch("scripts.pages_fixed_control.writer_snapshot",side_effect=[{},row]):
            with self.assertRaisesRegex(ValueError,"WRITER_INVENTORY_STATE_CHANGED"):
                writer_readonly_compare()


class SharedManualTests(unittest.TestCase):
    def test_stable_shared_manual_authority(self):
        from scripts.pages_app_manual import manual_authority
        q={"shared_manual":True,"target":"W01_APP","fixed_manual":1,"control":"a"*40,"fixed_tree":"b"*40}
        doc="S03_PAGES_SHARED_MAIN=YES\nS03_WEB01_APP_SHARED_MANUAL=YES\nS03_WEB01_APP_MANUAL_ACTIVE=YES\n"
        manual_authority(q,doc,doc,doc)
        for bad in (doc.replace("S03_WEB01_APP_SHARED_MANUAL=YES",""),doc.replace("S03_PAGES_SHARED_MAIN=YES","")):
            with self.assertRaises(ValueError): manual_authority(q,doc,doc,bad)
    def test_retained_app_template_explicit_only(self):
        from scripts.pages_fixed_hourly import retained_template
        q={"shared_manual":True,"target":"W01_APP"}
        source="a"*40
        doc="S03_WEB01_APP_RETAINED_TEMPLATE="+":".join((source,"b"*40,"c"*40,"1.2.3","10","d"*64))
        self.assertEqual(retained_template(q,source,doc,doc)["hold"],"c"*40)
        self.assertIsNone(retained_template(q,source,"",""))
        for a,b in ((doc,""),(doc,doc+"\nS03_WEB01_APP_DEPLOYED_TEMPLATE=x"),(doc.replace(source,"e"*40),doc.replace(source,"e"*40))):
            with self.assertRaises(ValueError): retained_template(q,source,a,b)
        with self.assertRaises(ValueError): retained_template({"target":"W01_APP"},source,doc,doc)


class IndependentCanonicalProofDiagnosticsTest(unittest.TestCase):
    def test_exact_markers_and_fail_closed_diagnostics(self):
        from scripts.pages_independent_readback import verify_canonical_log
        deployment = "11111111-2222-3333-4444-555555555555"
        group = b"##[group]Run python3 -B -m scripts.pages_fixed_control deploy"
        marker = b"PROVIDER_CANONICAL_SOURCE=PASS;DEPLOYMENT=" + deployment.encode() + b";NATIVE_HOSTS=11"
        bodies = [group, b"##[endgroup]", b"ACTUAL_HANDOFF_BYTES=PASS;FILES=157",
                  b"PROVIDER_WRITE_ATTEMPTED=YES", marker, b"##[group]Run cleanup"]
        def fixture(rows, label=b"Exact approved Direct Upload and canonical Provider readback"):
            return b"\n".join(b"deploy\t"+label+b"\t2026-12-26T09:02:%02d.1234567Z "%i+body
                              for i,body in enumerate(rows))
        verify_canonical_log(fixture(bodies), deployment)
        verify_canonical_log(fixture(bodies, b"UNKNOWN STEP"), deployment)
        # Actual GitHub CLI step logs can carry UTF-8 BOM at the start of
        # the timestamp field. Accept that one serialization byte prefix
        # without changing the required job, step, markers or order.
        from unittest.mock import patch
        bom = b"\xef\xbb\xbf"
        raw = fixture(bodies)
        with patch("builtins.print") as output:
            verify_canonical_log(raw.replace(b"\t2026-", b"\t"+bom+b"2026-", 1), deployment)
            output.assert_called_once_with("READBACK_CANONICAL_LOG_FORMAT=CLI_UTF8_BOM")
        cases = [
            (raw.replace(b"\t2026-", b"\t"+bom+bom+b"2026-", 1), "UNPARSED_MARKER"),
            (raw.replace(b" "+group, b" "+bom+group, 1), "COMMAND_GROUP_COUNT"),
            (raw.replace(b"deploy\t", b"other\t", 1), "UNPARSED_MARKER"),
            (fixture(bodies)+b"\n"+marker, "UNPARSED_MARKER"),
            (fixture(bodies[1:]), "COMMAND_GROUP_COUNT"),
            (fixture(bodies[:4]+bodies[5:]), "SUCCESS_MARKER_COUNT"),
            (fixture(bodies[:-1]), "NEXT_GROUP"),
            (fixture([*bodies[:4], bodies[-1], marker]), "GROUP_BOUNDARY"),
            (fixture(bodies, b"Other step"), "STEP_LABEL"),
            (fixture([*bodies[:4], marker.replace(b"NATIVE_HOSTS=11", b"NATIVE_HOSTS=0"), bodies[-1]]),
             "DEPLOYMENT_MARKER"),
            (fixture([bodies[0], *bodies[2:]]), "ENDGROUP_COUNT"),
            (fixture([*bodies[:2], *bodies[3:]]), "REHASH_COUNT"),
            (fixture([*bodies[:3], *bodies[4:]]), "WRITE_COUNT"),
            (fixture([bodies[0], bodies[1], bodies[3], bodies[2], *bodies[4:]]), "MARKER_ORDER"),
            (fixture(bodies).replace(b"T09:02:03.", b"T09:02:01."), "TIMESTAMP_ORDER"),
        ]
        for raw, code in cases:
            with self.subTest(code=code), self.assertRaisesRegex(ValueError, "^READBACK_CANONICAL_PROOF_"+code+"$"):
                verify_canonical_log(raw, deployment)
