"""Independent exact native control review; no candidate workflow execution."""
import ast
import hashlib
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path
from p04_control_review import metadata as control_metadata, need, GOV

# These two reviewed control candidates are the only initial admitted scopes.
PROFILES = {
    "dev-wordpress": (1486357369, ".github/workflows/asset-checks.yml", "native", "vf-d03", "dev03-native-ui", 10,
        "1aa18be7e135f81b786544d83f9a3c16165b4ff2", "b5bf4b3d208e14b541b9b7c90166c444fc7b0db4",
        "8b66f2eca83b8df4ef93cd247cd8f220f6fba3e0"),
    "site-web": (1482052934, ".github/workflows/dev015-readonly-admission.yml", "dev-ui-native", "vf-p10", "web01-dev-browser", 63,
        "9a066ea47d0054eb60b5335a8c163b5a577e9c29", "8e14914af015e36dd5c8f3150e9ca4a2c6b742f8",
        "e42c6ec4aae17b9eb61871adef5bf9f43d897944"),
}

def metadata(api, repo, source, tree):
    need(repo in PROFILES, "CONTROL_PROFILE")
    rid, path, _, _, _, pr, frozen, exact_tree, _ = PROFILES[repo]
    need((source, tree) == (frozen, exact_tree), "CONTROL_FROZEN_IDENTITY")
    meta = control_metadata(api, source, tree, profile=("llhzx2018/"+repo, rid, {path}))
    need(meta["paths"] == [path] and meta["pr"] == pr, "CONTROL_DIFF")
    return dict(meta, repo=repo)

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

def check_workflow(old, new, repo, root, env):
    import yaml
    rid, path, name, runner, test, _, _, _, blob = PROFILES[repo]
    # The already source-reviewed exact blob is mandatory. String checks
    # below are supplementary; they cannot admit a different program.
    need(hashlib.sha1(b"blob "+str(len(new)).encode()+b"\0"+new).hexdigest()==blob,
         "CONTROL_FROZEN_BLOB")
    try:
        old, new = yaml.safe_load(old), yaml.safe_load(new)
        need(new["permissions"] == {"contents":"read","pull-requests":"read"}, "CONTROL_READ_ONLY")
        need(new.get(True,new.get("on")) == {"issue_comment":{"types":["created"]}}, "CONTROL_TRIGGER")
        jobs = new["jobs"]
        if repo == "site-web":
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
        need(len(steps) == 3 and steps[0].get("id") == "admit" and
             steps[0].get("env") == {"GH_TOKEN":"$"+"{{ github.token }}"} and
             steps[-1].get("if") == "always() && steps.admit.outputs.admitted == 'yes'" and
             "CLEANUP=PASS" in steps[-1]["run"], "CONTROL_PHASES")
        need(all(not step.get("uses") for step in steps), "CONTROL_NO_EXTERNAL_ACTION")
        trees = syntax_blocks(job,root,env)
        need(len(trees) == 2, "CONTROL_PYTHON_COVERAGE")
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
        need((meta["head"],meta["tree"])==PROFILES[repo][6:8] and
             git(root,"rev-parse","HEAD")==meta["head"] and
             git(root,"rev-parse","HEAD^{tree}")==meta["tree"] and
             git(root,"rev-parse","refs/remotes/origin/main")==meta["base"] and
             git(root,"merge-base",meta["base"],meta["head"])==meta["base"] and
             git(root,"remote","get-url","origin") in {"https://github.com/llhzx2018/"+repo,
                                                       "https://github.com/llhzx2018/"+repo+".git"} and
             git(gov,"rev-parse","HEAD")==meta["gov_main"] and
             git(gov,"remote","get-url","origin") in {"https://github.com/"+GOV,"https://github.com/"+GOV+".git"} and
             clean(root) and clean(gov),"CONTROL_EXACT_CHECKOUT")
        need(git(root,"diff","--name-status","--no-renames",meta["base"],meta["head"])=="M\t"+path,
             "CONTROL_EXACT_DIFF")
        check_workflow(git_bytes(root,"show",meta["base"]+":"+path),(root/path).read_bytes(),repo,root,env)
        need(clean(root) and clean(gov),"CONTROL_DIRTY_CHECKOUT")
        print("NATIVE_CONTROL_WORKFLOW_AND_INLINE_SYNTAX=PASS")
        print("NATIVE_CONTROL_EXACT_SOURCE="+meta["head"]+";TREE="+meta["tree"]+";BASE="+meta["base"])
    print("NATIVE_CONTROL_REVIEW=PASS;NATIVE_LOCK=NOT_PROVEN;PRODUCT=NOT_PROVEN")
