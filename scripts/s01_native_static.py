"""Static checks for an explicitly authorized S01 PR on its own native runner."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parent))
from native_control_review import S01, APP101_FLOW, s01_static
from p04_control_review import OID, OWNER, need
from shared_test_execution import run_trusted_phase

REQUEST = r"VFTEST-NATIVE-HEAVY-V1 SOURCE=([a-f0-9]{40}) TREE=([a-f0-9]{40}) TEST=s01-static-source"


def identity(event, env, now):
    repository = event["repository"]
    name = repository["name"]
    rid, component, _, _ = S01[name]
    full = OWNER + "/" + name
    comment = event["comment"]
    issue = event["issue"]
    need((repository["id"], repository["full_name"], repository["private"],
          repository["default_branch"]) == (rid, full, True, "main") and
         env["GITHUB_REPOSITORY"] == full and env["GITHUB_REPOSITORY_ID"] == str(rid)
         and env["GITHUB_REF"] == "refs/heads/main" and env["GITHUB_EVENT_NAME"] == "issue_comment"
         and env["GITHUB_WORKFLOW_REF"] == full + "/" + APP101_FLOW + "@refs/heads/main"
         and env["GITHUB_RUN_ATTEMPT"] == "1" and env["RUNNER_NAME"] == "VF-"+component+"-HyperV",
         "STATIC_REPOSITORY")
    need(event["action"] == "created" and issue.get("pull_request")
         and type(issue["number"]) is int and issue["number"] > 0
         and env["GITHUB_ACTOR_ID"] == str(OID)
         and env["GITHUB_TRIGGERING_ACTOR"] == env["GITHUB_ACTOR"] == OWNER
         and event["sender"]["id"] == comment["user"]["id"] == OID
         and comment["author_association"] == "OWNER"
         and comment["created_at"] == comment["updated_at"], "STATIC_OWNER")
    created = datetime.fromisoformat(comment["created_at"].replace("Z", "+00:00"))
    match = re.fullmatch(REQUEST, comment["body"])
    need(match and 0 <= (now-created).total_seconds() <= 3600, "STATIC_REQUEST")
    return component, full, rid, issue["number"], *match.groups()


def authorize(pr, full, rid, source, main):
    def same(row):
        return (row["id"], row["full_name"], row["private"]) == (rid, full, True)
    need(same(pr["head"]["repo"]) and same(pr["base"]["repo"]) and pr["base"]["ref"] == "main"
         and pr["user"]["id"] == OID and pr["head"]["sha"] == source, "STATIC_PR")
    base = pr["base"]["sha"]
    if pr["state"] == "open":
        need(not pr["draft"] and base == main, "STATIC_BASE")
    else:
        need(pr["state"] == "closed" and pr["merged"] is True and pr["merged_by"]["id"] == OID
             and pr["merge_commit_sha"] == main, "STATIC_MERGE")
    need(re.fullmatch("[a-f0-9]{40}", base), "STATIC_BASE")
    return base


def admit():
    from shared_test_lock import _resources
    env = os.environ
    event = json.loads(Path(env["GITHUB_EVENT_PATH"]).read_bytes())
    component, full, rid, number, source, tree = identity(event, env, datetime.now(timezone.utc))
    _resources(component)
    need(env.get("VF_GOV_READY") == "true", "STATIC_READ_CONFIG")
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args):
            return None
    def get(path):
        req = urllib.request.Request("https://api.github.com/repos/" + full + path,
                                     headers={"Authorization": "Bearer " + env["GH_TOKEN"]})
        with urllib.request.build_opener(NoRedirect()).open(req, timeout=25) as response:
            raw = response.read(4194305)
            need(response.status == 200 and len(raw) <= 4194304, "STATIC_RESPONSE")
            return json.loads(raw)
    main = env["GITHUB_SHA"]
    need(get("/git/ref/heads/main")["object"]["sha"] == main, "STATIC_LIVE")
    pr = get("/pulls/" + str(number))
    need(pr["number"] == number, "STATIC_PR")
    base = authorize(pr, full, rid, source, main)
    need(get("/git/commits/"+source)["tree"]["sha"] == tree, "STATIC_TREE")
    work = workspace()
    work.mkdir(mode=0o700)
    with open(env["GITHUB_OUTPUT"], "a") as f:
        f.write(f"source={source}\ntree={tree}\nbase={base}\nmerged={int(pr['merged'])}\nadmitted=yes\n")


def workspace():
    run = os.environ["GITHUB_RUN_ID"]
    need(re.fullmatch("[1-9][0-9]*", run), "STATIC_RUN")
    return Path(os.environ["GITHUB_WORKSPACE"]) / ("vf-s01-static-" + run)


def verify(work, env, component):
    root, gov = work / "source", work / "gov"
    head, tree, base = (os.environ[k] for k in ("SOURCE", "TREE", "BASE"))
    def git(*args):
        return subprocess.check_output(["git", "--no-replace-objects", "-C", str(root), *args],
                                       env=env, stderr=subprocess.DEVNULL, timeout=30).decode().strip()
    def rev(ref):
        return git("rev-parse", ref)
    main = os.environ["GITHUB_SHA"]
    need(git("remote", "get-url", "origin").removesuffix(".git") == "https://github.com/" + os.environ["GITHUB_REPOSITORY"], "STATIC_ORIGIN")
    need(rev("HEAD") == head and rev("HEAD^{tree}") == tree and rev("origin/main") == main
         and not git("status", "--porcelain", "--untracked-files=all"), "STATIC_CHECKOUT")
    if os.environ["MERGED"] == "1":
        need(rev(main+"^{tree}") == tree and rev(main+"^2") == head, "STATIC_MERGED_TREE")
        base = rev(main+"^1")
    else:
        need(base == main, "STATIC_BASE")
    need(git("merge-base", base, head) == base and base != head, "STATIC_ANCESTRY")
    meta = dict(head=head, base=base, routing=True)
    need(not any(os.environ.get(k) for k in ("GH_TOKEN", "GITHUB_TOKEN", "VF_PRIVATE_READ_TOKEN")), "STATIC_CREDENTIAL")
    s01_static(root, gov, env, meta, component)

    def check(label, *argv):
        result = run_trusted_phase(list(argv), cwd=root, env=env, phase="static-"+label, timeout=600)
        if not result.ok:
            print("S01_STATIC_FAILED=" + label + ":" + result.reason, flush=True)
            raise ValueError("STATIC_TEST")
        print("S01_" + label.upper().replace("-", "_") + "=PASS", flush=True)

    def tests(label, folder, pattern):
        need((root / folder / pattern).is_file(), "STATIC_FIXTURE")
        check(label, "python3", "-B", "-m", "unittest", "discover", "-s", str(folder), "-p", pattern)

    tests("bridge", ".github/checks", "test_gov_doc_ci.py")
    tests("architecture", gov/"governance/agent", "test_code_architecture_lint.py")
    check("syntax", "python3", "-m", "py_compile", "scripts/check_s01_static_modernization.py", "tests/unit/test_s01_static_modernization.py")
    tests("denials", "tests/unit", "test_s01_static_modernization.py")
    tmp = Path(env["TMPDIR"])
    php = "php"
    stage = root
    if component == "S01-C01":
        php = shutil.which("php8.4", path=env["PATH"]) or php
        check("php-platform", php, "-r", 'exit(PHP_MAJOR_VERSION==8 && PHP_MINOR_VERSION==4 && extension_loaded("curl") && extension_loaded("zip") ? 0 : 1);')
        check("bulk", php, "tests/private-asset-bulk-bridge-contract.php")
        check("theme", "python3", "scripts/build_theme_candidate.py", "--output", str(tmp/"theme.zip"))
    if component == "S01-C03":
        tests("materialization", "tests/wp-update", "test_dev03_materialization.py")
        stage = tmp/"stage"
        (stage/"tests").mkdir(parents=True)
        shutil.copytree(root/"src/includes/update", stage/"src/includes/update")
        shutil.copyfile(root/"tests/permanent-update-identity-contract.php", stage/"tests/permanent-update-identity-contract.php")
        check("materialize", "python3", "scripts/materialize_update_module.py", "--out", str(stage/"src/includes/update/d03"))
        check("plugin", "python3", "scripts/build_plugin_candidate.py", "--output", str(tmp/"plugin.zip"))
    if component != "S01-C02":
        dirs = [root/"vendor/dev03", root/"src/inc/update"] if component=="S01-C01" else [stage/"src/includes/update"]
        need(all(path.is_dir() for path in dirs), "STATIC_LINT_PATH")
        files = sorted(str(file) for path in dirs for file in path.rglob("*.php"))
        need(files, "STATIC_LINT_FILES")
        for file in files:
            subprocess.run([php, "-l", file], cwd=root, env=env, capture_output=True, timeout=30, check=True)
        print("S01_PHP_LINT=PASS", flush=True)
    check("identity", php, str(stage/"tests/permanent-update-identity-contract.php"))
    if (root/"package.json").exists():
        check("node", "node", "-e", "if(process.versions.node.split('.')[0] !== '22')process.exit(1)")
        check("install", "npm", "ci", "--no-audit", "--no-fund")
        check("types", "npm", "run", "typecheck")
        check("build", "npm", "run", "build")
    need(rev("HEAD") == head and rev("HEAD^{tree}") == tree, "STATIC_CHECKOUT")
    print(f"S01_STATIC_SOURCE=PASS;SOURCE={head};TREE={tree};BASE={base}", flush=True)


def run():
    from shared_test_lock import heavy_lock
    work = workspace()
    component, *_ = identity(json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes()),
                             os.environ, datetime.now(timezone.utc))
    def stop(*args):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, stop)
    with heavy_lock(component):
        try:
            with tempfile.TemporaryDirectory(dir=work) as tmp:
                env = dict(PATH=os.environ["PATH"], HOME=tmp, TMPDIR=tmp, CI="true", LANG="C.UTF-8",
                           PYTHONPYCACHEPREFIX=tmp, PYTHONDONTWRITEBYTECODE="1", GIT_TERMINAL_PROMPT="0",
                           GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1")
                verify(work, env, component)
        finally:
            shutil.rmtree(work)


if __name__ == "__main__":
    os.umask(0o077)
    try:
        {"admit": admit, "run": run}[sys.argv[1]]()
    except Exception as error:
        reason = str(error) if type(error) is ValueError and re.fullmatch(r"(STATIC|CONTROL)_[A-Z0-9_]+", str(error)) else type(error).__name__
        sys.exit("S01_STATIC_DENIED=" + reason)
