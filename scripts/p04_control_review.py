"""Read-only exact APP03 owning control PR review, not a product test or writer."""
import ast
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from unittest import mock
import zipfile

REPO = "llhzx2018/app-cloud"
RID = 1332742228
GOV = "llhzx2018/gov-doc"
GOV_ID = 1334777792
OID = 211045687
OWNER = "llhzx2018"
SHA = r"[0-9a-f]{40}"
FLOW = ".github/workflows/ci.yml"


def need(ok, code):
    if not ok:
        raise ValueError(code)


def metadata(api, source, tree, *, profile=None):
    # Reuse the current Publisher's exact owning control path and complete
    # Git inventory rules; no request-supplied paths or executable commands.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from scripts import shared_private_publisher as p
    class Read:
        def call(self, path, method="GET", **kw):
            need(method == "GET" and not kw, "CONTROL_READ_ONLY")
            return api("GET", "/" + path)
    r = Read()
    repo_name, repo_id, allowed = profile or (REPO, RID, p.APP03_CONTROL_FILES)
    root = "/repos/" + repo_name
    def get(path):
        return api("GET", root + path)
    def same(x):
        return (x.get("id"), x.get("full_name"), x.get("private")) == (repo_id, repo_name, True)
    need(re.fullmatch(SHA, source) and re.fullmatch(SHA, tree), "CONTROL_SOURCE")
    repo = get("")
    need(same(repo) and repo.get("default_branch") == "main", "CONTROL_REPO")
    base = get("/git/ref/heads/main").get("object", {}).get("sha")
    need(isinstance(base, str) and re.fullmatch(SHA, base) and base != source, "CONTROL_MAIN")
    pulls = get("/commits/" + source + "/pulls?per_page=100")
    need(isinstance(pulls, list) and len(pulls) < 100, "CONTROL_PR_LOOKUP")
    candidates = [x for x in pulls if x.get("state") == "open" and x.get("head",{}).get("sha") == source
                  and x.get("base",{}).get("ref") == "main"]
    need(len(candidates) == 1 and type(candidates[0].get("number")) is int and candidates[0]["number"] > 0, "CONTROL_PR_UNIQUE")
    n = candidates[0]["number"]
    pr = get("/pulls/" + str(n))
    need(pr.get("number") == n and pr.get("state") == "open" and
         pr.get("user",{}).get("id") == OID and pr.get("user",{}).get("login") == OWNER and
         pr.get("head",{}).get("sha") == source and pr.get("base",{}).get("sha") == base and
         pr.get("base",{}).get("ref") == "main" and same(pr["head"]["repo"]) and same(pr["base"]["repo"]),
         "CONTROL_EXACT_PR")
    p.commit_tree(r, repo_name, source, tree)
    relation = get("/compare/" + base + "..." + source + "?per_page=1")
    need(relation.get("status") == "ahead" and relation.get("behind_by") == 0 and
         relation.get("merge_base_commit",{}).get("sha") == base and relation.get("too_large") is not True,
         "CONTROL_ANCESTRY")
    b = get("/git/commits/" + base)
    need(b.get("sha") == base and re.fullmatch(SHA, b.get("tree",{}).get("sha","")), "CONTROL_BASE_TREE")
    old = p.tree_inventory(r, repo_name, b["tree"]["sha"])
    new = p.tree_inventory(r, repo_name, tree)
    delta = {x for x in set(old)|set(new) if old.get(x) != new.get(x)}
    need(bool(delta) and delta <= allowed, "CONTROL_ONLY_DIFF")
    files = get("/pulls/" + str(n) + "/files?per_page=100")
    need(isinstance(files,list) and len(files) == pr.get("changed_files") == len(delta) and
         {x.get("filename") for x in files} == delta, "CONTROL_PR_DIFF")
    for row in files:
        path = row["filename"]
        a,z = old.get(path),new.get(path)
        need(z is not None and z[:2] == ("blob","100644") and 0 < z[3] <= 2*1024*1024 and
             (a is None or a[:2] == ("blob","100644")) and row.get("sha") == z[2] and
             row.get("status") == ("added" if a is None else "modified"), "CONTROL_REGULAR_BLOB")
    gr = api("GET", "/repos/" + GOV)
    need((gr.get("id"),gr.get("full_name"),gr.get("private"),gr.get("default_branch")) ==
         (GOV_ID,GOV,True,"main"), "CONTROL_GOV_REPO")
    gov = api("GET", "/repos/" + GOV + "/git/ref/heads/main").get("object",{}).get("sha")
    need(isinstance(gov,str) and re.fullmatch(SHA,gov), "CONTROL_GOV_MAIN")
    result = dict(base=base,head=source,tree=tree,gov_main=gov,paths=sorted(delta),pr=n)
    if profile is not None:
        # Keep only the fields verified against BOTH trees. No patches or URLs.
        result["verified_files"] = [{k: row[k] for k in ("filename", "status", "sha")}
                                    for row in files]
    return result


def review_file():
    return Path(os.environ["RUNNER_TEMP"])/"vf-p04-control-review.json"


def _hosted_opt_in(old, new):
    """Allow one narrowing of hosted events only. Derive the whole target from trusted main."""
    expected = copy.deepcopy(old)
    events = expected.get(True, expected.get("on"))
    if not isinstance(events, dict) or set(events) != {"push", "pull_request", "issue_comment"}:
        return False
    if events["pull_request"] is not None or events["issue_comment"] != {"types": ["created"]}:
        return False
    push = events.pop("push")
    if not isinstance(push, dict) or set(push) != {"branches"} or not isinstance(push["branches"], list):
        return False
    branches = push["branches"]
    if not branches or any(b not in ("main", "develop") for b in branches):
        return False
    events.update(pull_request={"types": ["labeled"]}, workflow_dispatch=None)
    refs = " || ".join(f"github.ref == 'refs/heads/{b}'" for b in ("main", "develop") if b in branches)
    owner_gate = " && ".join(("github.event.repository.private", f"github.actor == '{OWNER}'",
                              f"github.triggering_actor == '{OWNER}'", "github.run_attempt == 1"))
    pr = " && ".join(("github.event_name == 'pull_request'", "github.event.label.name == 'vf-hosted-ci'",
                      "github.event.pull_request.head.repo.full_name == github.repository"))
    guard = f"{owner_gate} && (({pr}) || (github.event_name == 'workflow_dispatch' && ({refs})))"
    changed = 0
    for job in expected["jobs"].values():
        if job.get("runs-on") != "ubuntu-24.04":
            continue
        prior = job.get("if", "")
        if prior == "github.event_name != 'issue_comment'":
            job["if"] = guard
        elif re.fullmatch(r"github\.event_name == 'pull_request' && contains\(github\.head_ref, '[a-zA-Z0-9._-]+'\)", prior):
            job["if"] = guard + " && " + prior
        else:
            return False
        changed += 1
    # Compare types as well as values (e.g. YAML false and integer zero).
    return (changed > 0 and expected.keys() == new.keys() and
            all(json.dumps(expected[k], sort_keys=True) == json.dumps(new[k], sort_keys=True)
                for k in expected))


def _workflow_text(root, revision, env):
    # A final newline can belong to a YAML block scalar. Read both revisions
    # from Git, without the trimming used for command output and object IDs.
    return subprocess.check_output(
        ["git", "-C", str(root), "cat-file", "blob", revision + ":" + FLOW],
        env=env, stderr=subprocess.DEVNULL, timeout=30,
    ).decode("utf-8")


def check_workflow(old_text, new_text, env, root):
    import yaml
    try:
        old, new = yaml.safe_load(old_text), yaml.safe_load(new_text)
    except Exception:
        raise ValueError("CONTROL_YAML_PARSE") from None
    need(set(old["jobs"]) == set(new["jobs"]), "CONTROL_WORKFLOW_SURFACE")
    if old.get(True, old.get("on")) != new.get(True, new.get("on")):
        need(_hosted_opt_in(old, new), "CONTROL_WORKFLOW_SURFACE")
    j = new["jobs"]
    pre, native, write = (j[x] for x in ("p04-retain-preflight","native-p04-update-contract","p04-retain-write"))
    need(all(x["runs-on"] == ["vf-p04"] for x in (pre,native,write)), "CONTROL_WORKFLOW_RUNNER")
    need(pre["permissions"] == write["permissions"] == {"contents":"write","pull-requests":"read"} and
         native["permissions"] == {"contents":"read","pull-requests":"read"}, "CONTROL_WRITE_ISOLATION")
    need(native["needs"] == "p04-retain-preflight" and
         set(write["needs"]) == {"p04-retain-preflight","native-p04-update-contract"} and
         all("needs."+x+".result == 'success'" in write["if"] for x in write["needs"]), "CONTROL_REQUIRED_PHASES")
    for job,mode in ((pre,"preflight"),(write,"write")):
        gate = job["if"]
        for term in ("github.event_name == 'issue_comment'","github.repository_id == '1332742228'",
                     "github.actor == 'llhzx2018'","github.triggering_actor == 'llhzx2018'",
                     "github.event.sender.id == 211045687","github.event.comment.author_association == 'OWNER'",
                     "github.run_attempt == 1","github.ref == 'refs/heads/main'",
                     "github.event.action == 'created'","TEST=p04-historical-transition"):
            need(term in gate, "CONTROL_WRITE_EVENT")
        checkouts = [s for s in job["steps"] if "uses" in s]
        need(len(checkouts)==1 and checkouts[0]["with"]["ref"] == "$"+"{{ github.sha }}" and
             checkouts[0]["with"]["persist-credentials"] is False, "CONTROL_TRUSTED_CHECKOUT")
        h = [s for s in job["steps"] if s.get("id")=="hold"]
        need(len(h)==1 and h[0]["env"].get("VF_HOLD_MODE")==mode and
             h[0]["env"].get("VF_HOLD_TOKEN")=="$"+"{{ github.token }}" and
             'test "$(git -C "$control" rev-parse HEAD)" = "$GITHUB_SHA"' in h[0]["run"] and
             'python3 -I -B "$control/.github/checks/p04_native_hold.py"' in h[0]["run"],
             "CONTROL_TRUSTED_HOLD")
        need(any(s.get("if")=="always()" and "P04_CONTROL_CLEANUP=PASS" in s.get("run","")
                 for s in job["steps"]), "CONTROL_ALWAYS_CLEANUP")
    need(set(pre["outputs"])=={"source","tree","previous","version","ancestor"}, "CONTROL_PREFLIGHT_OUTPUTS")
    phases=[s for s in native["steps"] if s.get("name")=="Existing FIFO and exact APP03 update acceptance"]
    need(len(phases)==1 and all("TOKEN" not in key and "SECRET" not in key for key in phases[0].get("env",{}))
         and 'engine.run_trusted_phase(args,cwd=root,env=env' in phases[0]["run"] and
         'env={"PATH":"/usr/local/bin:/usr/bin:/bin","HOME":tmp,"TMPDIR":tmp,"LANG":"C.UTF-8"}' in phases[0]["run"] and
         "P04_HISTORICAL_HTTP_ATOMIC_GATE=PASS" in phases[0]["run"], "CONTROL_CANDIDATE_CREDENTIAL_BOUNDARY")
    need(all(s.get("with",{}).get("persist-credentials") is False for s in native["steps"] if
             str(s.get("uses","")).startswith("actions/checkout@")), "CONTROL_NO_PERSISTED_CREDENTIAL")
    count = 0
    # Actual changed job shell blocks and their Python here-doc bodies are
    # parsed, never executed with a production event or credential.
    for name in ("p04-retain-preflight","native-p04-update-contract","p04-retain-write","repository-health"):
        for step in j[name]["steps"]:
            text = step.get("run")
            if not isinstance(text,str):
                continue
            text = re.sub(r"\$\{\{.*?\}\}", "VF_FIXTURE", text, flags=re.S)
            result = subprocess.run(["bash","-n"],input=text.encode(),cwd=root,env=env,capture_output=True,timeout=10)
            need(result.returncode==0,"CONTROL_SHELL_SYNTAX")
            lines = text.splitlines()
            for i,line in enumerate(lines):
                m=re.search(r"\bpython3\b.*<<['\"]?(PY[A-Z0-9_]*)['\"]?\s*$",line)
                if not m:
                    continue
                delimiter=m.group(1)
                try:
                    end=lines.index(delimiter,i+1)
                except ValueError:
                    raise ValueError("CONTROL_HEREDOC_END") from None
                try:
                    compile("\n".join(lines[i+1:end]),"<control-python>","exec")
                except (SyntaxError,ValueError):
                    raise ValueError("CONTROL_INLINE_PYTHON_SYNTAX") from None
                count+=1
    need(count>=6,"CONTROL_INLINE_PYTHON_COVERAGE")


def load_candidate(root, name):
    path=root/".github/checks"/(name+".py")
    need(path.is_file() and not path.is_symlink(),"CONTROL_MODULE_PATH")
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def fixture_checks(root):
    """New wrapper/receipt/phase tests, not the previously accepted 24."""
    for name in ("p04_native_hold","test_p04_native_hold","p04_native_fixture","p04_native_successor"):
        path=root/".github/checks"/(name+".py")
        compile(path.read_text(encoding="utf-8"),"<control-module>","exec")
    m=load_candidate(root,"p04_native_hold")
    h=load_candidate(root,"p04_native_successor")
    with tempfile.TemporaryDirectory(prefix="vf-p04-control-fixture-") as td:
        work=Path(td)
        # Read the exact public common implementation via the owning pinned
        # loader (only public code, no credential). Exercise the real pure
        # byte-ledger API but no remote Git or private API calls.
        common,p=m.load_common(work)
        source,tree,main="a"*40,"b"*40,"c"*40
        version="9.8.7";prior="9.8.6";spool=work/"spool"
        admission=dict(source=source,tree=tree,main=main,ancestor=main,previous=prior,version=version,pr=88,spool=spool)
        ref=common.identity("APP03",version,source,tree)[2]
        class Fake:
            def __init__(self):
                self.reserved=None
                self.posts=[]
            def get(self,path="",**kw):
                if kw.get("method")=="POST":
                    need(path=="/git/refs" and kw["data"]=={"ref":ref,"sha":source},"FIXTURE_WRITE_SCOPE")
                    self.posts.append(path);self.reserved={"object":{"sha":source}}
                    return self.reserved
                need(path=="/git/ref/"+ref.removeprefix("refs/"),"FIXTURE_READ_SCOPE")
                return self.reserved
        api=Fake()
        output=work/"output"
        def preflight(*args,**kw):
            need(api.reserved is not None and kw["source"]==source and kw["tree"]==tree and kw["main"]==main
                 and not spool.exists(),"FIXTURE_PREFLIGHT_ORDER")
            kw["revalidate_admission"]()
        def retain(*args,**kw):
            kw["revalidate_admission"]()
            _,specs=common.original_members(kw["project"],kw["version"],kw["source"],kw["tree"],kw["originals"],kw["receipt"])
            return dict(hold="d"*40,hold_tree="e"*40,assets=specs)
        def execute(mode, bad=None):
            with mock.patch.dict(os.environ,{"VF_HOLD_TOKEN":"synthetic-fixture","VF_HOLD_MODE":mode,
                    "GITHUB_WORKSPACE":str(work),"GITHUB_OUTPUT":str(output)},clear=True), \
                 mock.patch.object(m,"API",return_value=api),mock.patch.object(m,"admit",return_value=admission), \
                 mock.patch.object(m,"load_common",return_value=(common,p)), \
                 mock.patch.object(common,"preflight",side_effect=preflight) as pf, \
                 mock.patch.object(common,"retain",side_effect=retain) as rt,contextlib.redirect_stdout(io.StringIO()):
                if bad is None:m.main()
                else:
                    try:m.main()
                    except (ValueError,RuntimeError) as e:need(bad in str(e),"FIXTURE_EXPECTED_FAILURE")
                    else:raise ValueError("FIXTURE_FALSE_PASS")
                return pf.call_count,rt.call_count
        need(execute("preflight")== (1,0) and len(api.posts)==1 and not spool.exists() and
             "source="+source in output.read_text(),"FIXTURE_PREFLIGHT")
        need(execute("preflight","HOLD_ALREADY_RESERVED_NO_REBUILD")== (0,0) and len(api.posts)==1,"FIXTURE_NO_REPEAT")
        def package():
            stream=io.BytesIO()
            with zipfile.ZipFile(stream,"w") as z:z.writestr("fixture.txt","synthetic only")
            return stream.getvalue()
        def spool_files(reject=None):
            spool.mkdir(mode=0o700);out=spool/"originals";out.mkdir(mode=0o700)
            full,update="VF_Infra_V"+version+"_FULL.zip","VF_Infra_V"+version+"_UPDATE.zip"
            raw={full:package(),update:package()}
            raw["SHA256SUMS"]="".join(p.sha(raw[n])+"  "+n+"\n" for n in (full,update)).encode()
            raw["RELEASE_PROVENANCE.json"]=json.dumps(dict(source=source,tree=tree,version=version,
                historical_http_atomic=True,permanent_remote_online_apply="NOT_PROVEN",provider_authority="READ_ONLY_FIRST",
                migration="NONE",authorization_http=True,history_reconciled=True,rollback=reject!="proof",preissue_online_fixture=True)).encode()
            ledger={n:dict(bytes=len(v),sha256=p.sha(v),blob=p.blob(v)) for n,v in raw.items()}
            for n,v in raw.items():(out/n).write_bytes(v)
            build={n:ledger[n] for n in (full,update)}
            if reject=="build":build[full]=dict(build[full],sha256="0"*64)
            (spool/"build-receipt.json").write_text(json.dumps(dict(source=source,tree=tree,files=build)))
            (spool/"transition-receipt.json").write_text(json.dumps(dict(source=source,tree=tree,files=ledger)))
            if reject=="bytes":(out/update).write_bytes(raw[update]+b"tampered")
        import shutil
        for kind,reason in (("proof","SUCCESSOR_RUNTIME_PROOF_REQUIRED"),("build","BUILD_BYTES_DRIFT"),("bytes","SHA256SUMS")):
            spool_files(kind)
            need(execute("write",reason)==(0,0) and spool.exists(),"FIXTURE_REJECT_RETAINS")
            shutil.rmtree(spool)
        spool_files()
        need(execute("write")== (0,1) and not spool.exists() and len(api.posts)==1,"FIXTURE_RETAIN_CLEANUP")
        # Verify the actual successor wrapper's manual upload and handoff
        # assertion with synthetic bytes. No PHP app or actual build runs.
        path=work/"VF_Infra_V9.8.7_UPDATE.zip";path.write_bytes(package())
        site=work/"site";site.mkdir()
        with mock.patch.object(h,"upload",return_value=(302,{"Location":"repair-v"+version+".php"},b"")) as up, \
             mock.patch.object(h,"prepare_repair",return_value="synthetic-csrf") as prep, \
             mock.patch.object(h,"apply",return_value=(200,{},"升级完成".encode())) as apply, \
             mock.patch.object(h,"manifest") as manifest:
            h.manual(object(),"http://127.0.0.1",site,path,version)
            need(up.call_args.args[-1]==h.sha(path.read_bytes()) and prep.call_args.args[-1]==version and
                 apply.call_args.args[-2:]==(version,"synthetic-csrf") and manifest.call_args.args==(site,version),"FIXTURE_MANUAL_HANDOFF")
            apply.return_value=(200,{},b"not success")
            try:h.manual(object(),"http://127.0.0.1",site,path,version)
            except h.GateError as e:need(str(e)=="HTTP_ATOMIC_APPLY","FIXTURE_MANUAL_DENIAL")
            else:raise ValueError("FIXTURE_MANUAL_FALSE_PASS")
        # Control-only synthetic responses exercise the real successor
        # assertions, including the corrupt-asset refusal and rollback
        # fault cleanup. They are not a product HTTP or browser PASS.
        repair="repair-v"+version+".php"
        with zipfile.ZipFile(path,"w") as z:z.writestr(repair,"synthetic repair")
        full=work/"fixture-full.zip"
        with zipfile.ZipFile(full,"w") as z:z.writestr("release-manifest.json",json.dumps({"files":[{"path":"new.php"}]}))
        js_tree=ast.parse((root/".github/checks/p04_native_successor.py").read_text())
        browser_fn=next(n for n in js_tree.body if isinstance(n,ast.FunctionDef) and n.name=="browser")
        js=next(n.value.value for n in browser_fn.body if isinstance(n,ast.Assign) and
                any(isinstance(x,ast.Name) and x.id=="js" for x in n.targets) and isinstance(n.value,ast.Constant))
        node=subprocess.run(["node","--input-type=module","--check"],input=js.encode(),capture_output=True,timeout=15)
        need(node.returncode==0,"FIXTURE_BROWSER_JS_SYNTAX")
        def online_case(case, bad=None):
            fs={"state":{"corrupt":False}};state={"version":prior,"rows":[]}
            repair_path=site/repair
            def call(op,base,action,data,csrf):
                need(csrf=="synthetic-csrf","FIXTURE_CSRF_BINDING")
                if action=="update_check":
                    status="up_to_date" if state["version"]==version else "update_available"
                    return 200,{"update":{"status":status,"latest_version":version,"can_update":status=="update_available"}}
                need(action=="update_prepare","FIXTURE_NATIVE_ACTION")
                if fs["state"]["corrupt"]:
                    return (200,{"ok":True}) if bad=="corrupt" else (400,{"ok":False})
                repair_path.write_bytes(b"synthetic repair")
                return 200,{"ok":True,"prepared":{"from_version":prior,"to_version":version,"handoff_url":repair,
                    "handoff_field":"vf_online_handoff","handoff_token":"f"*64,"recovery_backup_id":1}}
            def apply(op,base,target,csrf):
                need(target==version and csrf=="synthetic-csrf","FIXTURE_APPLY_BINDING")
                if case=="rollback":
                    need((site/"new.php").is_dir(),"FIXTURE_ROLLBACK_FAULT")
                    result="rolled_back";message="升级失败，已自动回滚"
                else:
                    result="success";message="升级完成";state["version"]=version
                repair_path.unlink()
                state["rows"]=[dict(from_version=prior,to_version=version,update_package_sha256=h.sha(path.read_bytes()),
                                    result="failed" if bad=="history" else result)]
                return 200,{},message.encode()
            with mock.patch.multiple(h,PREVIOUS=prior,TARGET=version), \
                 mock.patch.object(h,"api_post",side_effect=call), \
                 mock.patch.object(h,"info",side_effect=lambda *_:dict(csrf="synthetic-csrf",version=state["version"])), \
                 mock.patch.object(h,"req",return_value=(200,{},b"handoff")) as handoff, \
                 mock.patch.object(h,"csrf",return_value="synthetic-csrf"), \
                 mock.patch.object(h,"dbcheck",return_value=1),mock.patch.object(h,"manifest") as manifest, \
                 mock.patch.object(h,"clean") as clean,mock.patch.object(h,"history",side_effect=lambda *_:state["rows"]), \
                 mock.patch.object(h,"apply",side_effect=apply):
                if bad is None:
                    h.online(site,"http://127.0.0.1",object(),fs,path,full,"fixture",case)
                    expected=prior if case=="rollback" else version
                    need(manifest.call_args.args==(site,expected) and clean.call_count==1 and
                         handoff.call_args.args[-1]=={"vf_online_handoff":"f"*64},"FIXTURE_NATIVE_RESULT")
                else:
                    try:h.online(site,"http://127.0.0.1",object(),fs,path,full,"fixture",case)
                    except h.GateError as e:need(str(e)==("CORRUPT_ASSET_REJECT" if bad=="corrupt" else "ONLINE_HISTORY"),"FIXTURE_NATIVE_DENIAL")
                    else:raise ValueError("FIXTURE_NATIVE_FALSE_PASS")
            need(not (site/"new.php").exists() and not repair_path.exists() and not fs["state"]["corrupt"],"FIXTURE_NATIVE_CLEANUP")
        online_case("success")
        online_case("rollback")
        online_case("success","corrupt")
        online_case("success","history")
    print("P04_CONTROL_WRAPPER_RECEIPTS=PASS")
    print("P04_CONTROL_SUCCESSOR_HANDOFF_FIXTURE=PASS")
    print("P04_CONTROL_ONLINE_ASSERTION_FIXTURES=PASS")


def review():
    from shared_test_execution import run_trusted_phase
    meta=json.loads(review_file().read_text(encoding="utf-8"))
    root=Path.cwd();gov=root.parent/"transient-gov-source"
    need(set(meta)=={"base","head","tree","gov_main","paths","pr"} and
         all(re.fullmatch(SHA,meta[k]) for k in ("base","head","tree","gov_main")) and
         root.is_dir() and not root.is_symlink() and gov.is_dir() and not gov.is_symlink(),"CONTROL_METADATA")
    with tempfile.TemporaryDirectory(prefix="vf-p04-control-",dir=os.environ["RUNNER_TEMP"]) as tmp:
        env={"PATH":os.environ.get("PATH",os.defpath),"HOME":tmp,"TMPDIR":tmp,"LANG":"C.UTF-8",
             "PYTHONDONTWRITEBYTECODE":"1","GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null","GIT_TERMINAL_PROMPT":"0"}
        def git(where,*args):
            return subprocess.check_output(["git","-C",str(where),*args],env=env,stderr=subprocess.DEVNULL,timeout=30).decode().strip()
        def clean(where):
            return not git(where,"status","--porcelain","--untracked-files=all")
        need(git(root,"rev-parse","HEAD")==meta["head"] and git(root,"rev-parse","HEAD^{tree}")==meta["tree"] and
             git(root,"rev-parse","refs/remotes/origin/main")==meta["base"] and git(root,"merge-base",meta["base"],meta["head"])==meta["base"] and
             git(root,"remote","get-url","origin") in {"https://github.com/"+REPO,"https://github.com/"+REPO+".git"} and
             git(gov,"rev-parse","HEAD")==meta["gov_main"] and git(gov,"remote","get-url","origin") in {"https://github.com/"+GOV,"https://github.com/"+GOV+".git"}
             and clean(root) and clean(gov),"CONTROL_EXACT_CHECKOUT")
        need(sorted(git(root,"diff","--name-only",meta["base"],meta["head"]).splitlines())==meta["paths"],"CONTROL_EXACT_DIFF")
        check_workflow(_workflow_text(root, meta["base"], env),
                       _workflow_text(root, meta["head"], env), env, root)
        print("P04_CONTROL_WORKFLOW_AND_INLINE_SYNTAX=PASS",flush=True)
        cmds=[
            ("P04_CONTROL_ARCHITECTURE_ACTUAL_DIFF",["python3","-B",".github/checks/architecture_gate.py","--manifest",str(root/".github/checks/code_architecture.json"),"--gov-root",str(gov),"--git-root",str(root),"--base-sha",meta["base"],"--head-sha",meta["head"]],["PROJECT_ARCHITECTURE=STRUCTURAL_PASS;"]),
            ("P04_CONTROL_NEW_FIXTURES",["python3","-I","-B",str(Path(__file__).resolve()),"--fixtures",str(root)],["P04_CONTROL_WRAPPER_RECEIPTS=PASS","P04_CONTROL_SUCCESSOR_HANDOFF_FIXTURE=PASS","P04_CONTROL_ONLINE_ASSERTION_FIXTURES=PASS"]),
        ]
        # The existing owning guard module covers the changed cache/API
        # surface. Run it only on actual affected control changes, without
        # credentials, in the same existing trusted phase/cleanup path.
        if {".github/checks/p04_native_hold.py", ".github/checks/test_p04_native_hold.py"} & set(meta["paths"]):
            cmds.insert(1, ("P04_CONTROL_AFFECTED_HOLD_GUARDS",
                ["python3","-I","-B","-m","unittest","discover","-s",".github/checks",
                 "-p","test_p04_native_hold.py","-q"], ["Ran ","OK"]))
        for phase,argv,markers in cmds:
            result=run_trusted_phase(argv,cwd=root,env=env,phase=phase,timeout=300)
            if not result.ok or not all(any(line.startswith(x.encode()) for line in result.private_output.splitlines()) for x in markers):
                # Only fixed known failure markers, never raw private output.
                if phase == "P04_CONTROL_NEW_FIXTURES":
                    for line in result.private_output.splitlines():
                        if line in {b"P04_CONTROL_FIXTURE_BLOCKER="+k.encode() for k in (
                            "CACHE_DIRECTORY_UNSAFE", "CACHE_LOCK_UNSAFE", "CACHE_BOOTSTRAP_UNSAFE",
                            "CACHE_BOOTSTRAP_IDENTITY", "CACHE_IDENTITY_MISMATCH", "CACHE_FILE_UNSAFE",
                            "CACHE_PIN_INVALID", "DOWNLOAD_IDENTITY_MISMATCH", "PINNED_PUBLIC_MODULE",
                            "CACHE_RECEIPT", "CACHE_MEMBER_INVENTORY", "LOCK_PARENT", "FIXTURE_PREFLIGHT_ORDER",
                            "FIXTURE_PREFLIGHT", "FIXTURE_NO_REPEAT", "FIXTURE_EXPECTED_FAILURE",
                            "FIXTURE_FALSE_PASS", "FIXTURE_RETAIN_CLEANUP", "FIXTURE_REJECT_RETAINS",
                            "FIXTURE_WRITE_SCOPE", "FIXTURE_READ_SCOPE", "UNCLASSIFIED", "OSERROR", "IMPORTERROR")}:
                            print(line.decode("ascii"),flush=True)
                print(phase+"=FAIL;REASON="+result.reason,flush=True)
                raise ValueError("CONTROL_REVIEW_FAILED")
            print(phase+"=PASS",flush=True)
        need(clean(root) and clean(gov),"CONTROL_DIRTY_CHECKOUT")
        print("P04_CONTROL_EXACT_SOURCE="+meta["head"]+";TREE="+meta["tree"]+";BASE="+meta["base"],flush=True)
    print("P04_CONTROL_REVIEW=PASS;PRODUCT_HTTP=NOT_PROVEN;HOLD_WRITE=NO",flush=True)


if __name__=="__main__":
    try:
        need(len(sys.argv)==3 and sys.argv[1]=="--fixtures","CONTROL_ARGS")
        fixture_checks(Path(sys.argv[2]))
    except Exception as exc:
        # Fixed diagnostic categories only; never print a traceback, URL,
        # file path, candidate text, credentials or arbitrary exception data.
        allowed = {
            "CACHE_DIRECTORY_UNSAFE", "CACHE_LOCK_UNSAFE", "CACHE_BOOTSTRAP_UNSAFE",
            "CACHE_BOOTSTRAP_IDENTITY", "CACHE_IDENTITY_MISMATCH", "CACHE_FILE_UNSAFE",
            "CACHE_PIN_INVALID", "DOWNLOAD_IDENTITY_MISMATCH", "PINNED_PUBLIC_MODULE",
            "CACHE_RECEIPT", "CACHE_MEMBER_INVENTORY", "LOCK_PARENT",
            "FIXTURE_PREFLIGHT_ORDER", "FIXTURE_PREFLIGHT", "FIXTURE_NO_REPEAT",
            "FIXTURE_EXPECTED_FAILURE", "FIXTURE_FALSE_PASS", "FIXTURE_RETAIN_CLEANUP",
            "FIXTURE_REJECT_RETAINS", "FIXTURE_WRITE_SCOPE", "FIXTURE_READ_SCOPE",
        }
        code = str(exc) if type(exc) in (ValueError, RuntimeError) and str(exc) in allowed else "UNCLASSIFIED"
        if isinstance(exc, OSError):
            code = "OSERROR"
        if isinstance(exc, ImportError):
            code = "IMPORTERROR"
        print("P04_CONTROL_FIXTURE_BLOCKER="+code,flush=True)
        print("P04_CONTROL_FIXTURE_FAILED",flush=True)
        raise SystemExit(1) from None
