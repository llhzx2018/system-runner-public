"""Independent exact native control review; no candidate workflow execution."""
import ast
import hashlib
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path
from p04_control_review import metadata as control_metadata, need, GOV, OID, OWNER

# These two reviewed control candidates are the only initial admitted scopes.
PROFILES = {
    "dev-wordpress": (1486357369, ".github/workflows/asset-checks.yml", "native", "vf-d03", "dev03-native-ui", 10,
        "1aa18be7e135f81b786544d83f9a3c16165b4ff2", "b5bf4b3d208e14b541b9b7c90166c444fc7b0db4",
        "8b66f2eca83b8df4ef93cd247cd8f220f6fba3e0"),
    "site-web": (1482052934, ".github/workflows/dev015-readonly-admission.yml", "dev-ui-native", "vf-p10", "web01-dev-browser", 63,
        "9a066ea47d0054eb60b5335a8c163b5a577e9c29", "8e14914af015e36dd5c8f3150e9ca4a2c6b742f8",
        "e42c6ec4aae17b9eb61871adef5bf9f43d897944"),
}

def reviewed_blob(api, meta, path):
    """Bind a normal source-review record to the live private PR delta.

    A COMMENT is source review evidence, never a GitHub approval or machine PASS.
    No candidate file can attest to itself; use the authenticated PR review API.
    """
    root="/repos/llhzx2018/site-web/pulls/"+str(meta["pr"])
    files=api("GET",root+"/files?per_page=100")
    need(isinstance(files,list) and len(files)==1 and files[0].get("filename")==path
         and files[0].get("status")=="modified","CONTROL_DIFF")
    blob=files[0].get("sha","")
    need(isinstance(blob,str) and re.fullmatch(r"[0-9a-f]{40}",blob),"CONTROL_REGULAR_BLOB")
    marker=("VF-NATIVE-CONTROL-SOURCE-REVIEW-V1 BASE="+meta["base"]+
            " SOURCE="+meta["head"]+" TREE="+meta["tree"]+" BLOB="+blob)
    reviews=api("GET",root+"/reviews?per_page=100")
    need(isinstance(reviews,list) and len(reviews)<100,"CONTROL_REVIEW_INVENTORY")
    matches=[r for r in reviews if r.get("state")=="COMMENTED"
             and r.get("commit_id")==meta["head"]
             and r.get("user",{}).get("id")==OID and r.get("user",{}).get("login")==OWNER
             and r.get("author_association")=="OWNER" and r.get("submitted_at")
             and isinstance(r.get("body"),str) and r["body"].splitlines()[:1]==[marker]]
    need(len(matches)==1,"CONTROL_SOURCE_REVIEW")
    return blob


def metadata(api, repo, source, tree):
    need(repo in PROFILES, "CONTROL_PROFILE")
    rid, path, _, _, _, pr, frozen, exact_tree, _ = PROFILES[repo]
    historical=(source,tree)==(frozen,exact_tree)
    # Preserve DEV03 and historical WEB01; a successor binds reviewed bytes.
    need(historical or repo=="site-web","CONTROL_FROZEN_IDENTITY")
    meta=control_metadata(api,source,tree,profile=("llhzx2018/"+repo,rid,{path}))
    need(meta["paths"]==[path] and (not historical or meta["pr"]==pr),"CONTROL_DIFF")
    if not historical:
        meta=dict(meta,reviewed_blob=reviewed_blob(api,meta,path))
    return dict(meta,repo=repo)

def review_file():
    return Path(os.environ["RUNNER_TEMP"])/"vf-native-control-review.json"

def syntax_blocks(job, root, env):
    parsed = []
    for step in job["steps"]:
        code = step.get("run")
        if not isinstance(code, str):
            continue
        shell = re.sub(r"\$\{\{.*?\}\}", "VF_FIXTURE", code, flags=re.S)
        result = subprocess.run(["bash","-n"], input=shell.encode(), cwd=root, env=env,
                                capture_output=True, timeout=10)
        need(result.returncode == 0, "CONTROL_SHELL_SYNTAX")
        lines = shell.splitlines()
        for n,line in enumerate(lines):
            match = re.search(r"\bpython3\b.*<<['\"]?(PY[A-Z0-9_]*)['\"]?\s*$",line)
            if match:
                end = lines.index(match[1], n+1)
                program = "\n".join(lines[n+1:end])
                compile(program,"<control-python>","exec")
                parsed.append(ast.parse(program))
    return parsed

def expected_checkouts(repo):
    need(repo in PROFILES, "CONTROL_PROFILE")
    prefix = ("vf-dev03-native-" if repo=="dev-wordpress" else "vf-web01-native-")+"$"+"{{ github.run_id }}"
    action = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
    def checkout(**values):
        return {"uses":action,"with":{"persist-credentials":False,**values}}
    own=checkout(ref="$"+"{{ steps.admit.outputs.source }}",path=prefix+"/source",
                 **{"fetch-depth":0,"lfs":False,"submodules":False})
    if repo=="dev-wordpress":
        dependency=checkout(repository="llhzx2018/gov-doc",ref="main",path=prefix+"/gov",
                            token="$"+"{{ secrets.VF_PRIVATE_READ_TOKEN }}",**{"fetch-depth":1})
    else:
        dependency=checkout(repository="llhzx2018/dev-ui",ref="20a21a283d5ebadb567261886b92f5d0cab0088e",
                            path=prefix+"/design",token="$"+"{{ secrets.VF_PRIVATE_READ_TOKEN }}",
                            **{"fetch-depth":1})
    public=checkout(repository="llhzx2018/system-runner-public",
                    ref="ed62edf7cc9ea245e1c0916f20c8cf5b0974b5c6",path=prefix+"/public",
                    **{"fetch-depth":1})
    return [own,dependency,public]

def check_phases(steps, repo):
    need(len(steps)==6 and steps[0].get("id")=="admit" and
         steps[0].get("env")=={"GH_TOKEN":"$"+"{{ github.token }}"} and
         steps[-1].get("if")=="always() && steps.admit.outputs.admitted == 'yes'" and
         "CLEANUP=PASS" in steps[-1]["run"],"CONTROL_PHASES")
    # The three already-reviewed pin-bound checkouts are necessary inputs,
    # not arbitrary actions. All other actions and added steps are refused.
    need(steps[1:4]==expected_checkouts(repo),"CONTROL_CHECKOUT_ACTIONS")
    need(all("uses" not in steps[n] and isinstance(steps[n].get("run"),str)
             and steps[n].get("shell")=="bash" for n in (0,4,5)), "CONTROL_NO_EXTERNAL_ACTION")
    prefix=("vf-dev03-native-" if repo=="dev-wordpress" else "vf-web01-native-")+"$"+"{{ github.run_id }}"
    runtime={"VF_SOURCE":"$"+"{{ steps.admit.outputs.source }}","VF_TREE":"$"+"{{ steps.admit.outputs.tree }}"}
    if repo=="site-web":
        runtime["VF_PRIVATE_READ_TOKEN"]="$"+"{{ secrets.VF_PRIVATE_READ_TOKEN }}"
    need(steps[4].get("working-directory")==prefix and steps[4].get("env")==runtime,
         "CONTROL_RUNTIME_INPUTS")

def check_successor_surface(old,new,name):
    """Only the existing read-only DEV job's reviewed build body and design
    pin may change. Other triggers, credential inputs, cleanup and writer jobs
    remain exact trusted-main values. Never execute candidate commands here.
    """
    import copy
    need(isinstance(old,dict) and isinstance(new,dict) and name in old["jobs"] and name in new["jobs"],
         "CONTROL_JOB_SCOPE")
    baseline=copy.deepcopy(old)
    candidate=copy.deepcopy(new)
    prior=baseline["jobs"][name]["steps"]
    after=candidate["jobs"][name]["steps"]
    need(len(prior)==len(after)==6,"CONTROL_PHASES")
    old_pin=prior[2]["with"]["ref"]
    pin=after[2]["with"]["ref"]
    exact=r"[0-9a-f]{40}"
    conditional=r"\$\{\{ steps\.admit\.outputs\.formal == 'yes' && '([0-9a-f]{40})' \|\| '([0-9a-f]{40})' \}\}"
    old_cond=re.fullmatch(conditional,old_pin) if isinstance(old_pin,str) else None
    next_cond=re.fullmatch(conditional,pin) if isinstance(pin,str) else None
    need(isinstance(pin,str) and (pin==old_pin or
         (old_cond is None and re.fullmatch(exact,pin)) or
         (next_cond is not None and next_cond[1]==(old_cond[1] if old_cond else old_pin))),
         "CONTROL_CHECKOUT_ACTIONS")
    need(prior[2]["with"].get("repository")=="llhzx2018/dev-ui" and
         prior[2]["with"].get("persist-credentials") is False,"CONTROL_CHECKOUT_ACTIONS")
    after[2]["with"]["ref"]=old_pin
    need(isinstance(after[4].get("run"),str),"CONTROL_PHASES")
    after[4]["run"]=prior[4]["run"]
    need(baseline==candidate,"CONTROL_PRESERVE_EXISTING")
    job=new["jobs"][name]
    need(not job.get("permissions") and not job.get("environment") and
         all("uses" not in job["steps"][n] and job["steps"][n].get("shell")=="bash" for n in (0,4,5)) and
         job["steps"][-1].get("if")=="always() && steps.admit.outputs.admitted == 'yes'" and
         "CLEANUP=PASS" in job["steps"][-1]["run"],"CONTROL_PHASES")


def check_workflow(old, new, repo, root, env, *, reviewed=None):
    import yaml
    rid, path, name, runner, test, _, _, _, blob = PROFILES[repo]
    # The already source-reviewed exact blob is mandatory. String checks
    # below are supplementary; they cannot admit a different program.
    need(hashlib.sha1(b"blob "+str(len(new)).encode()+b"\0"+new).hexdigest()==(reviewed if reviewed is not None else blob),
         "CONTROL_FROZEN_BLOB")
    try:
        old, new = yaml.safe_load(old), yaml.safe_load(new)
        need(new["permissions"] == {"contents":"read","pull-requests":"read"}, "CONTROL_READ_ONLY")
        need(new.get(True,new.get("on")) == {"issue_comment":{"types":["created"]}}, "CONTROL_TRIGGER")
        jobs = new["jobs"]
        if reviewed is not None:
            need(repo=="site-web","CONTROL_PROFILE")
            check_successor_surface(old,new,name)
        elif repo == "site-web":
            need(set(jobs) == {"exact-control", name} and jobs["exact-control"] == old["jobs"]["exact-control"],
                 "CONTROL_PRESERVE_EXISTING")
        else:
            need(set(jobs) == {name}, "CONTROL_JOB_SCOPE")
        job = jobs[name]
        need(job["runs-on"] == [runner] and job["timeout-minutes"] == 90 and
             not job.get("permissions") and not job.get("environment"), "CONTROL_RUNNER")
        for term in (str(rid), "llhzx2018/"+repo, "github.event.repository.private == true",
                     "github.ref == 'refs/heads/main'", "github.actor_id == '211045687'",
                     "github.triggering_actor == 'llhzx2018'", "github.event.sender.id == 211045687",
                     "github.event.comment.user.id == 211045687",
                     "github.event.comment.author_association == 'OWNER'", "github.event.issue.pull_request",
                     "github.run_attempt == 1", "VFTEST-NATIVE-HEAVY-V1 SOURCE=", " TEST="+test):
            need(term in job["if"], "CONTROL_OWNER_GATE")
        steps = job["steps"]
        if reviewed is None:
            check_phases(steps,repo)
        print("NATIVE_CONTROL_WORKFLOW_CONTRACT=PASS",flush=True)
        trees = syntax_blocks(job,root,env)
        need(len(trees) == 2, "CONTROL_PYTHON_COVERAGE")
        print("NATIVE_CONTROL_INLINE_SYNTAX=PASS",flush=True)
        fn = {x.name:x for x in trees[1].body if isinstance(x,ast.FunctionDef)}
        need({"heavy_lock","owned_dir","need","main"} <= set(fn), "CONTROL_LOCK_FUNCTIONS")
        lock = ast.unparse(fn["heavy_lock"])
        for term in ("/run/lock/vf-shared-native-tickets","/run/lock/vf-shared-heavy.lock",
                     "/proc/self/cgroup","/sys/fs/cgroup","O_NOFOLLOW","O_EXCL","LOCK_EX","LOCK_NB",
                     "LOCK_INODE","QUEUE_TICKET","RESOURCE_CAPACITY","RESOURCE_WAIT_TIMEOUT",
                     "ticket.unlink(missing_ok=True)"):
            need(term in lock,"CONTROL_LOCK_BOUNDARY")
        need(any(isinstance(x,ast.With) and any(isinstance(y.context_expr,ast.Call) and
             isinstance(y.context_expr.func,ast.Name) and y.context_expr.func.id=="heavy_lock"
             for y in x.items) for x in ast.walk(fn["main"])), "CONTROL_LOCK_COVERAGE")
    except (SyntaxError, yaml.YAMLError) as exc:
        raise ValueError("CONTROL_SYNTAX") from None

def review():
    meta=json.loads(review_file().read_text())
    repo=meta["repo"]; _,path,*_=PROFILES[repo]
    root=Path.cwd(); gov=root.parent/"transient-gov-source"
    with tempfile.TemporaryDirectory(prefix="vf-native-control-") as d:
        env={"PATH":"/usr/local/bin:/usr/bin:/bin","HOME":d,"TMPDIR":d,"LANG":"C.UTF-8",
             "GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null","GIT_TERMINAL_PROMPT":"0"}
        def git_bytes(where,*args):
            return subprocess.check_output(["git","-C",str(where),*args],env=env,
                                           stderr=subprocess.DEVNULL,timeout=30)
        def git(where,*args): return git_bytes(where,*args).decode().strip()
        def clean(where): return not git(where,"status","--porcelain","--untracked-files=all")
        reviewed=meta.get("reviewed_blob")
        need((meta["head"],meta["tree"])==PROFILES[repo][6:8] or
             (repo=="site-web" and isinstance(reviewed,str) and re.fullmatch(r"[0-9a-f]{40}",reviewed)),
             "CONTROL_FROZEN_IDENTITY")
        need(git(root,"rev-parse","HEAD")==meta["head"] and
             git(root,"rev-parse","HEAD^{tree}")==meta["tree"],"CONTROL_CHECKOUT_SOURCE")
        need(git(root,"rev-parse","refs/remotes/origin/main")==meta["base"] and
             git(root,"merge-base",meta["base"],meta["head"])==meta["base"],"CONTROL_CHECKOUT_BASE")
        need(git(root,"remote","get-url","origin") in {"https://github.com/llhzx2018/"+repo,
                                                       "https://github.com/llhzx2018/"+repo+".git"},"CONTROL_CHECKOUT_ORIGIN")
        need(git(gov,"rev-parse","HEAD")==meta["gov_main"] and
             git(gov,"remote","get-url","origin") in {"https://github.com/"+GOV,"https://github.com/"+GOV+".git"},
             "CONTROL_CHECKOUT_GOV")
        need(clean(root) and clean(gov),"CONTROL_DIRTY_CHECKOUT")
        print("NATIVE_CONTROL_EXACT_CHECKOUT=PASS",flush=True)
        need(git(root,"diff","--name-status","--no-renames",meta["base"],meta["head"])=="M\t"+path,
             "CONTROL_EXACT_DIFF")
        print("NATIVE_CONTROL_EXACT_DIFF=PASS",flush=True)
        check_workflow(git_bytes(root,"show",meta["base"]+":"+path),(root/path).read_bytes(),repo,root,env,reviewed=reviewed)
        need(clean(root) and clean(gov),"CONTROL_DIRTY_CHECKOUT")
        print("NATIVE_CONTROL_WORKFLOW_AND_INLINE_SYNTAX=PASS")
        print("NATIVE_CONTROL_EXACT_SOURCE="+meta["head"]+";TREE="+meta["tree"]+";BASE="+meta["base"])
    print("NATIVE_CONTROL_REVIEW=PASS;NATIVE_LOCK=NOT_PROVEN;PRODUCT=NOT_PROVEN")

def failure_code(exc):
    # Only trusted internal fixed categories. Never print a raw parser error,
    # subprocess stderr, candidate text, private path or credential.
    allowed = frozenset({
        "CONTROL_PROFILE","CONTROL_FROZEN_IDENTITY","CONTROL_DIFF","CONTROL_FROZEN_BLOB",
        "CONTROL_REVIEW_INVENTORY","CONTROL_SOURCE_REVIEW",
        "CONTROL_READ_ONLY","CONTROL_TRIGGER","CONTROL_PRESERVE_EXISTING","CONTROL_JOB_SCOPE",
        "CONTROL_RUNNER","CONTROL_OWNER_GATE","CONTROL_PHASES","CONTROL_NO_EXTERNAL_ACTION",
        "CONTROL_CHECKOUT_ACTIONS","CONTROL_RUNTIME_INPUTS",
        "CONTROL_SHELL_SYNTAX","CONTROL_PYTHON_COVERAGE","CONTROL_LOCK_FUNCTIONS",
        "CONTROL_LOCK_BOUNDARY","CONTROL_LOCK_COVERAGE","CONTROL_SYNTAX",
        "CONTROL_CHECKOUT_SOURCE","CONTROL_CHECKOUT_BASE","CONTROL_CHECKOUT_ORIGIN",
        "CONTROL_CHECKOUT_GOV","CONTROL_DIRTY_CHECKOUT","CONTROL_EXACT_DIFF",
        "CONTROL_REPO","CONTROL_MAIN","CONTROL_PR_LOOKUP","CONTROL_PR_UNIQUE","CONTROL_EXACT_PR",
        "CONTROL_ANCESTRY","CONTROL_BASE_TREE","CONTROL_ONLY_DIFF","CONTROL_PR_DIFF",
        "CONTROL_REGULAR_BLOB","CONTROL_GOV_REPO","CONTROL_GOV_MAIN","CONTROL_SOURCE",
        "GITHUB_ACTIONS_CREDENTIAL_NOT_INJECTED","UNTRUSTED_GITHUB_REDIRECT","GIT_COMMIT_TREE"
    })
    if type(exc) is ValueError and str(exc) in allowed:
        return str(exc)
    if isinstance(exc, subprocess.TimeoutExpired): return "CONTROL_PROCESS_TIMEOUT"
    if isinstance(exc, subprocess.CalledProcessError): return "CONTROL_PROCESS_EXIT"
    if isinstance(exc, ImportError): return "CONTROL_IMPORT"
    if isinstance(exc, OSError): return "CONTROL_OS"
    if isinstance(exc, KeyError): return "CONTROL_REQUIRED_FIELD"
    return "UNCLASSIFIED"
