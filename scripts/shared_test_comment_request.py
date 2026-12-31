#!/usr/bin/env python3
"""Review-only Owner PR-comment intake for the existing Public Hosted test workflow.

No scheduler, credential, shell from input, persistent queue, or extra Runner.
Only the designated merged Public PR #4475 comment thread is eligible.
"""
from __future__ import annotations

import errno
import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import time
import sys
import urllib.request
from pathlib import Path

from shared_test_router import InvalidTask, NATIVE_REPOS, route, validate
from shared_test_result import emit_review_failure

OWNER = "llhzx2018"
CONTROL_PR = 4475
PREFIX = "VFTEST_REQUEST_V1\n"
MAX_BODY_BYTES = 3000
TEST_IDS = {"git-integrity", "python-syntax", "gov-source-review", "dev02-asset-review", "dev02-architecture-review", "p04-source-structure", "p04-control-review", "dev01-page-review", "p08-stack-contract", "native-control-review"}
PROJECT_REPOS = {
    "P11": {"vf-startnew"},
    "P12": {"vf-doc"},
    "P07": {"vf-server-ops", "app-server-ops"},
    "P08": {"vf-adops", "app-adops"},
    "S01": {"vf-tools-theme", "vf-tools-ops", "vf-tools-m3u8"},
    "GOV01": {"gov-doc"},
    "DEV02": {"dev-web"},
    "DEV01": {"dev-ui"},
    "P04": {"app-cloud"},
    **{project: {repo} for project, repo in NATIVE_REPOS.items()},
}


def verify_p07_repository(repo: str, token: str, *, opener=None) -> None:
    """Bind both approved names to the same existing private repository before checkout."""
    if repo not in PROJECT_REPOS["P07"] or not token:
        raise InvalidTask("P07_REPOSITORY_IDENTITY")
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None
    opener = opener if opener is not None else urllib.request.build_opener(NoRedirect())
    name = "llhzx2018/" + repo
    req = urllib.request.Request(
        "https://api.github.com/repos/" + name,
        headers={"Authorization": "Bearer " + token,
                 "Accept": "application/vnd.github+json",
                 "User-Agent": "VF-Public-Repository-Identity"},
    )
    try:
        with opener.open(req, timeout=20) as response:
            if response.status != 200:
                raise InvalidTask("P07_REPOSITORY_IDENTITY")
            data = response.read(65537)
        if len(data) > 65536:
            raise InvalidTask("P07_REPOSITORY_IDENTITY")
        meta = json.loads(data)
        if (not isinstance(meta, dict) or meta.get("id") != 1358100899
                or meta.get("full_name") != name or meta.get("private") is not True
                or meta.get("default_branch") != "main"):
            raise InvalidTask("P07_REPOSITORY_IDENTITY")
    except (ValueError, OSError, TypeError) as exc:
        raise InvalidTask("P07_REPOSITORY_IDENTITY") from None


def parse_owner_comment(event: dict, *, actor: str, triggering_actor: str) -> dict:
    if not isinstance(event, dict) or event.get("action") != "created":
        raise InvalidTask("COMMENT_EVENT_NOT_CREATED")
    issue, comment = event.get("issue"), event.get("comment")
    if not isinstance(issue, dict) or not isinstance(comment, dict):
        raise InvalidTask("COMMENT_IDENTITY_MISSING")
    if (type(issue.get("number")) is not int or issue["number"] != CONTROL_PR
            or not isinstance(issue.get("pull_request"), dict)):
        raise InvalidTask("NOT_APPROVED_CONTROL_PR")
    if (actor != OWNER or triggering_actor != OWNER
            or not isinstance(comment.get("user"), dict)
            or comment["user"].get("login") != OWNER
            or type(comment.get("id")) is not int or comment["id"] <= 0):
        raise InvalidTask("COMMENT_OWNER_NOT_VERIFIED")
    body = comment.get("body")
    if (not isinstance(body, str) or len(body.encode("utf-8")) > MAX_BODY_BYTES
            or not body.startswith(PREFIX)):
        raise InvalidTask("INVALID_REQUEST_BODY")
    try:
        request = json.loads(body[len(PREFIX):])
    except (ValueError, UnicodeError) as exc:
        raise InvalidTask("INVALID_REQUEST_JSON") from exc
    job = validate(request)
    if (job["project"] == "P04" or job["test_id"] in {"p08-stack-contract", "native-control-review"}) and (comment.get("author_association") != "OWNER" or
            comment.get("created_at") != comment.get("updated_at") or not comment.get("created_at") or
            comment.get("user", {}).get("id") != 211045687 or
            event.get("sender", {}).get("id") != 211045687):
        raise InvalidTask("P04_OWNER_COMMENT_IDENTITY" if job["project"] == "P04" else "P08_OWNER_COMMENT_IDENTITY")
    repo = job["source"]["repo"].split("/", 1)[-1]
    if repo not in PROJECT_REPOS[job["project"]]:
        raise InvalidTask("PROJECT_REPO_MISMATCH")
    page_review = job["project"] == "DEV01" and job["test_id"] == "dev01-page-review"
    if (job["privacy"] != "PUBLIC_SAFE"
            or job["profile"] != ("normal" if page_review else "light")
            or job["allow_public_ephemeral"] is not False
            or job["kind"] not in ({"build"} if page_review else {"lint", "unit"})
            or job["test_id"] not in TEST_IDS or route(job) != "PUBLIC_HOSTED"):
        raise InvalidTask("PUBLIC_SAFE_ONLY")
    if job["source"]["tree_sha"] is None:
        raise InvalidTask("EXACT_TREE_REQUIRED")
    return {
        "project": job["project"], "repo": repo, "source_sha": job["source"]["sha"],
        "tree_sha": job["source"]["tree_sha"], "test_id": job["test_id"],
        "task_id": job["task_id"], "comment_id": str(comment["id"]),
    }


GOV_REPO = "llhzx2018/gov-doc"
GOV_REPO_ID = 1334777792
GOV_WORKFLOW = ".github/workflows/public-authority-delivery-contract.yml"
GOV_CHECKS = {"governance/public-authority/tools/global_closure_lint.py",
              "governance/public-authority/tools/current_dependency_lint.py"}
GOV_SHA = re.compile(r"[0-9a-f]{40}\Z")


def gov_review_metadata(api, sha: str, tree: str) -> dict:
    """Read the exact open Owner PR and current main with existing read-only access."""
    return _owner_pr_metadata(api, sha, tree, repo_name=GOV_REPO, repo_id=GOV_REPO_ID, prefix="GOV")


def _owner_pr_metadata(api, sha: str, tree: str, *, repo_name: str, repo_id: int, prefix: str) -> dict:
    """Only invoked by fixed trusted repository profiles, never a request-supplied repo."""

    if not GOV_SHA.fullmatch(sha) or not GOV_SHA.fullmatch(tree):
        raise InvalidTask(prefix + "_SOURCE_IDENTITY")
    root = "/repos/" + repo_name
    repo = api("GET", root)
    if (repo.get("id") != repo_id or repo.get("full_name") != repo_name
            or repo.get("private") is not True or repo.get("default_branch") != "main"):
        raise InvalidTask(prefix + "_REPOSITORY_IDENTITY")
    main = api("GET", root + "/git/ref/heads/main").get("object", {}).get("sha")
    if not isinstance(main, str) or not GOV_SHA.fullmatch(main) or main == sha:
        raise InvalidTask(prefix + "_MAIN_IDENTITY")
    matches = api("GET", root + "/commits/" + sha + "/pulls?per_page=100")
    if not isinstance(matches, list):
        raise InvalidTask(prefix + "_PR_LOOKUP")
    candidates = [p for p in matches if p.get("state") == "open"
                  and p.get("head", {}).get("sha") == sha
                  and p.get("base", {}).get("ref") == "main"]
    if len(candidates) != 1 or type(candidates[0].get("number")) is not int:
        raise InvalidTask(prefix + "_PR_NOT_UNIQUE")
    number = candidates[0]["number"]
    pr = api("GET", root + "/pulls/" + str(number))
    head, base = pr.get("head", {}), pr.get("base", {})
    body = pr.get("body")
    if (number <= 0 or pr.get("number") != number or pr.get("state") != "open"
            or pr.get("user", {}).get("login") != OWNER
            or head.get("sha") != sha or head.get("repo", {}).get("id") != repo_id
            or base.get("sha") != main or base.get("ref") != "main"
            or base.get("repo", {}).get("id") != repo_id
            or not isinstance(body, str) or len(body.encode("utf-8")) > 65536):
        raise InvalidTask(prefix + "_PR_IDENTITY")
    return {"base": main, "head": sha, "tree": tree, "body": body}


def gov_source_commands(workflow: str, base: str, head: str) -> list[list[str]]:
    """Reuse native source commands, never execute a shell or a request-supplied command."""
    commands = []
    for line in workflow.splitlines():
        if not re.match(r"^\s*run:", line):
            continue
        if not line.startswith("        run: "):
            raise InvalidTask("GOV_UNSUPPORTED_RUN_FORM")
        args = shlex.split(line.removeprefix("        run: "))
        if args[:2] != ["python3", "-B"]:
            raise InvalidTask("GOV_UNSUPPORTED_COMMAND")
        tail = args[2:]
        if len(tail) == 8 and tail[:3] == ["-m", "unittest", "discover"]:
            if (tail[3] != "-s" or tail[4] not in {"governance/agent", "governance/catalog/tools",
                    "governance/public-authority/tools", "governance/public-authority/tests"}
                    or tail[5] != "-p" or not re.fullmatch(r"test_[a-z0-9_]+\.py", tail[6])
                    or tail[7] != "-v"):
                raise InvalidTask("GOV_UNSUPPORTED_UNIT_COMMAND")
        elif tail and re.fullmatch(r"governance/(agent|catalog/tools|public-authority/tools)/[a-z0-9_]+\.py", tail[0]):
            if tail[1:] == ["--git-base", "$BASE_SHA", "--git-head", "$HEAD_SHA"] and tail[0] in GOV_CHECKS:
                args = args[:3] + ["--git-base", base, "--git-head", head]
            elif tail[1:] and not (tail[0].endswith("/global_closure_lint.py")
                                   and tail[1:] == ["--resolve-trigger", "bootstrap"]):
                raise InvalidTask("GOV_UNSUPPORTED_SCRIPT_ARGS")
        else:
            raise InvalidTask("GOV_UNSUPPORTED_COMMAND")
        if args not in commands:
            commands.append(args)
    if not commands:
        raise InvalidTask("GOV_NO_NATIVE_COMMANDS")
    return commands


def gov_review_file() -> Path:
    return Path(os.environ["RUNNER_TEMP"]) / "vf-gov-source-review.json"


class CheckFailure(InvalidTask):
    """Preserve the existing lane blocker and the failed check's bounded evidence."""
    def __init__(self, code, *, step=None, result=None, reason="SOURCE_CHECK_FAILED"):
        super().__init__(code)
        self.step = step
        self.reason = reason
        if result is not None:
            if result.ok:
                self.reason = "EXPECTED_PROOF_MISSING"
            else:
                self.reason = {
                    "PROCESS_TIMEOUT": "CHECK_TIMEOUT",
                    "EXECUTABLE_MISSING": "DEPENDENCY_MISSING",
                    "PROCESS_START_FAILED": "REVIEW_UNCLASSIFIED",
                    "NETWORK_DNS": "NETWORK_HINT",
                    "NETWORK_TIMEOUT": "NETWORK_HINT",
                    "PERMISSION_DENIED": "ACCESS_HINT",
                    "MISSING_DEPENDENCY": "DEPENDENCY_HINT",
                    "OUTPUT_LIMIT": "OUTPUT_LIMIT",
                    "PROCESS_GROUP_REMAINS": "CHECK_CLEANUP",
                }.get(result.reason, self.reason)


def run_gov_review() -> None:
    """Execute exact native source checks; raw private stdout/stderr never leave the job."""
    meta = json.loads(gov_review_file().read_text(encoding="utf-8"))
    base, head, tree = (meta[key] for key in ("base", "head", "tree"))
    if not all(isinstance(x, str) and GOV_SHA.fullmatch(x) for x in (base, head, tree)):
        raise InvalidTask("GOV_SOURCE_IDENTITY")
    def git(*args):
        return subprocess.check_output(["git", *args], stderr=subprocess.DEVNULL,
                                       text=True, timeout=30).strip()
    if (git("rev-parse", "HEAD") != head or git("rev-parse", "HEAD^{tree}") != tree
            or git("rev-parse", "refs/remotes/origin/main") != base
            or git("merge-base", base, head) != base):
        raise InvalidTask("GOV_CHECKOUT_IDENTITY")
    old = gov_source_commands(git("show", base + ":" + GOV_WORKFLOW), base, head)
    new = gov_source_commands(git("show", head + ":" + GOV_WORKFLOW), base, head)
    commands = old + [cmd for cmd in new if cmd not in old]
    env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR") if k in os.environ}
    for i, command in enumerate(commands, 1):
        step_env = dict(env)
        if "--git-base" in command:
            step_env["PR_BODY"] = meta["body"]
        try:
            result = subprocess.run(command, env=step_env, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=180)
        except subprocess.TimeoutExpired:
            raise CheckFailure("GOV_NATIVE_SOURCE_CHECK_TIMEOUT", step=i, reason="CHECK_TIMEOUT") from None
        print("GOV_NATIVE_SOURCE_STEP_" + str(i) + ("=PASS" if result.returncode == 0 else "=FAIL"), flush=True)
        if result.returncode:
            raise CheckFailure("GOV_NATIVE_SOURCE_CHECK_FAILED", step=i)
    print("GOV_NATIVE_SOURCE_CHECKS=PASS COUNT=" + str(len(commands)))
    print("GOV_EXACT_BASE=" + base)
    print("GOV_EXACT_HEAD=" + head)
    print("GOV_EXACT_TREE=" + tree)


DEV02_REPO = "llhzx2018/dev-web"
DEV02_REPO_ID = 1486356994
DEV02_ASSET_SOURCE = re.compile(r"src/(?:Storage|Security|Observability)/[A-Z][A-Za-z0-9]*\.php\Z")
DEV02_ASSET_FILES = {
    "docs/architecture/modules.json", "docs/assets/CATALOG.md",
    "docs/authority/RPD.md", "docs/authority/ACCEPTANCE_MATRIX.md",
    "tests/fixtures/modules-with-second.json",
    "tests/integration/exact_git_consumer.py",
    "tests/python/test_asset_pack.py", "tests/private_file_store.php",
}


def dev02_review_metadata(api, sha: str, tree: str) -> dict:
    meta = _owner_pr_metadata(api, sha, tree, repo_name=DEV02_REPO,
                              repo_id=DEV02_REPO_ID, prefix="DEV02")
    actual = api("GET", "/repos/" + DEV02_REPO + "/git/commits/" + sha)
    if actual.get("sha") != sha or actual.get("tree", {}).get("sha") != tree:
        raise InvalidTask("DEV02_SOURCE_TREE_IDENTITY")
    return {key: meta[key] for key in ("base", "head", "tree")}


def dev02_asset_changes(raw: bytes) -> list[str]:
    """Only portable source/selection tests. No updater, dependencies, workflows, or deletion."""
    fields = raw.split(b"\0")
    if not fields or fields.pop() != b"" or not fields or len(fields) % 2 or len(fields) > 128:
        raise InvalidTask("DEV02_ASSET_DIFF_FORMAT")
    paths = []
    for status, encoded in zip(fields[::2], fields[1::2]):
        path = encoded.decode("ascii")
        if status not in {b"A", b"M"} or not (path in DEV02_ASSET_FILES or DEV02_ASSET_SOURCE.fullmatch(path)):
            raise InvalidTask("DEV02_ASSET_DIFF_SCOPE")
        paths.append(path)
    if len(paths) != len(set(paths)) or not any(DEV02_ASSET_SOURCE.fullmatch(p) for p in paths):
        raise InvalidTask("DEV02_ASSET_SOURCE_REQUIRED")
    return paths


def dev02_review_file() -> Path:
    return Path(os.environ["RUNNER_TEMP"]) / "vf-dev02-asset-review.json"


def run_dev02_review(*, architecture_only: bool = False) -> None:
    """Reuse actual owning selection/consumer commands with only synthetic file inputs."""
    from shared_test_execution import run_trusted_phase

    meta = json.loads(dev02_review_file().read_text(encoding="utf-8"))
    base, head, tree = (meta[key] for key in ("base", "head", "tree"))
    expected = {"base", "head", "tree", "gov_main"} if architecture_only else {"base", "head", "tree"}
    if set(meta) != expected or not all(
            isinstance(x, str) and GOV_SHA.fullmatch(x) for x in (base, head, tree)):
        raise InvalidTask("DEV02_SOURCE_IDENTITY")
    root = Path.cwd()
    with tempfile.TemporaryDirectory(prefix="vf-dev02-asset-", dir=os.environ["RUNNER_TEMP"]) as tmp:
        env = {"PATH": os.defpath + ":/usr/local/bin", "HOME": tmp, "TMPDIR": tmp,
               "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1",
               "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
               "GIT_TERMINAL_PROMPT": "0"}

        def git(*args):
            return subprocess.check_output(["git", *args], cwd=root, env=env,
                                           stderr=subprocess.DEVNULL, timeout=30)

        def clean():
            return not git("status", "--porcelain", "--untracked-files=normal").strip()

        if (git("rev-parse", "HEAD").decode().strip() != head
                or git("rev-parse", "HEAD^{tree}").decode().strip() != tree
                or git("rev-parse", "refs/remotes/origin/main").decode().strip() != base
                or git("merge-base", base, head).decode().strip() != base or not clean()):
            raise InvalidTask("DEV02_CHECKOUT_IDENTITY")
        paths = dev02_asset_changes(git("diff", "--name-status", "--no-renames",
                                        "--no-ext-diff", "-z", base, head, "--"))
        for path in paths:
            record = git("ls-tree", "-z", head, "--", path)
            if (not record.startswith((b"100644 blob ", b"100755 blob "))
                    or record.count(b"\0") != 1):
                raise InvalidTask("DEV02_ASSET_REGULAR_FILE_REQUIRED")

        if architecture_only:
            gov = root.parent / "transient-gov-source"
            if not gov.is_dir() or gov.is_symlink() or not GOV_SHA.fullmatch(meta["gov_main"]):
                raise InvalidTask("DEV02_GOV_AUTHORITY_IDENTITY")
            def gov_git(*args):
                return subprocess.check_output(["git", "-C", str(gov), *args], env=env,
                                               stderr=subprocess.DEVNULL, timeout=30).decode().strip()
            if (gov_git("rev-parse", "HEAD") != meta["gov_main"]
                    or gov_git("remote", "get-url", "origin") not in
                    {"https://github.com/" + GOV_REPO, "https://github.com/" + GOV_REPO + ".git"}
                    or gov_git("status", "--porcelain", "--untracked-files=all")):
                raise InvalidTask("DEV02_GOV_AUTHORITY_IDENTITY")
            commands = dev02_architecture_commands(gov, base, head)
            for phase, argv in commands:
                result = run_trusted_phase(argv, cwd=root, env=env, phase=phase, timeout=180)
                print("DEV02_" + phase.upper().replace("-", "_") + ("=PASS" if result.ok else "=FAIL"), flush=True)
                if not result.ok:
                    raise CheckFailure("DEV02_ARCHITECTURE_TEST_FAILED", result=result)
            if not clean() or gov_git("status", "--porcelain", "--untracked-files=all"):
                raise InvalidTask("DEV02_ARCHITECTURE_DIRTY_CHECKOUT")
            print("DEV02_GOV_MAIN=" + meta["gov_main"])
            print("DEV02_EXACT_BASE=" + base)
            print("DEV02_EXACT_HEAD=" + head)
            print("DEV02_EXACT_TREE=" + tree)
            print("DEV02_ARCHITECTURE_CHECKS=PASS COUNT=" + str(len(commands)))
        else:
            run_dev02_asset_commands(root, env, paths, head, clean)
            print("DEV02_EXACT_BASE=" + base)
            print("DEV02_EXACT_TREE=" + tree)
    print("DEV02_TEST_WORKSPACE_CLEANUP=PASS")


def dev02_architecture_commands(gov: Path, base: str, head: str) -> list[tuple[str, list[str]]]:
    scripts = gov / "governance/agent"
    return [
        ("project-evolvability", ["python3", "-B", str(scripts / "project_evolvability_gate.py"), "--project-root", "."]),
        ("module-boundary", ["python3", "-B", str(scripts / "module_boundary_lint.py"), "--manifest", "docs/architecture/modules.json"]),
        ("code-architecture", ["python3", "-B", str(scripts / "code_architecture_lint.py"), "--manifest",
                               "docs/architecture/architecture.json", "--git-root", ".", "--base-sha", base, "--head-sha", head]),
    ]


def run_dev02_asset_commands(root, env, paths, head, clean):
    from shared_test_execution import run_trusted_phase
    commands = [("php-lint", ["php", "-l", path]) for path in paths if path.endswith(".php")]
    commands += [
        ("module-canary", ["php", "tests/evolution/test_second_module.php"]),
        ("package-tests", ["python3", "-B", "-m", "unittest", "discover", "-s",
                           "tests/python", "-p", "test_asset_pack.py", "-v"]),
        ("exact-consumer", ["python3", "-B", "tests/integration/exact_git_consumer.py"]),
    ]
    for number, (phase, argv) in enumerate(commands, 1):
        result = run_trusted_phase(argv, cwd=root, env=env, phase=phase, timeout=180)
        if not result.ok:
            print("DEV02_ASSET_STEP_" + str(number) + "=FAIL", flush=True)
            raise CheckFailure("DEV02_ASSET_TEST_FAILED", step=number, result=result)
        if phase == "exact-consumer":
            proof = json.loads(result.private_output)
            expected_modules = {"Storage": "STO01", "Security": "SEC01", "Observability": "OBS01"}
            required = {expected_modules[p.split("/")[1]] for p in paths if DEV02_ASSET_SOURCE.fullmatch(p)}
            if not isinstance(proof, dict):
                raise InvalidTask("DEV02_CONSUMER_IDENTITY")
            modules, digests = proof.get("modules"), proof.get("sha256")
            if (proof.get("status") != "EXACT_GIT_INDEPENDENT_CONSUMER_PASS"
                    or proof.get("commit") != head or proof.get("source_copied") is not True
                    or proof.get("remote_runtime_required") is not False
                    or not isinstance(modules, list) or not all(isinstance(m, str) for m in modules)
                    or len(modules) != len(set(modules)) or not required <= set(modules)
                    or not isinstance(digests, list) or len(digests) != len(modules)
                    or not all(isinstance(d, str) and re.fullmatch(r"[0-9a-f]{64}", d) for d in digests)):
                raise InvalidTask("DEV02_CONSUMER_IDENTITY")
            if "STO01" in required:
                count = proof.get("storage_assertions")
                if type(count) is not int or not 1 <= count <= 1000:
                    raise InvalidTask("DEV02_STORAGE_ASSERTIONS_MISSING")
                print("DEV02_STORAGE_ASSERTIONS=" + str(count))
        print("DEV02_ASSET_STEP_" + str(number) + "=PASS", flush=True)
    if not clean():
        raise InvalidTask("DEV02_ASSET_TEST_DIRTY_CHECKOUT")
    print("DEV02_ASSET_CONSUMER=PASS COUNT=" + str(len(commands)))
    print("DEV02_EXACT_HEAD=" + head)



P04_REPO = "llhzx2018/app-cloud"
P04_ID = 1332742228
P04_SOURCE = "54a55d76881fd20b211eb847340733cf5487b84d"
P04_TREE = "25aff07923ba0d80651c93a38a736ba945d09e66"
P04_BASE = "86e3dd2e4725cc125085f3d49327ad62e8588fe5"
P04_MAIN = "993c631545f609cee80efec9af2bcf8e692f1b49"
P04_GOV = "2e20ab58897a054430e5a24ef06617dc526dd093"
P04_MANIFEST = ".github/checks/code_architecture.json"


def exact_product_review_metadata(api, sha, tree, repo_name, repo_id, prefix):
    """Fixed product profiles only; validate the complete live Owner PR before checkout."""
    root = "/repos/" + repo_name
    def same(repo):
        return (repo.get("id"), repo.get("full_name"), repo.get("private")) == (repo_id, repo_name, True)
    repo = api("GET", root)
    if not same(repo) or repo.get("default_branch") != "main":
        raise InvalidTask(prefix + "_REPOSITORY")
    main = api("GET", root + "/git/ref/heads/main").get("object", {}).get("sha")
    if not all(isinstance(x, str) and GOV_SHA.fullmatch(x) for x in (main, sha, tree)) or main == sha:
        raise InvalidTask(prefix + "_IDENTITY")
    pulls = api("GET", root + "/commits/" + sha + "/pulls?per_page=100")
    if not isinstance(pulls, list) or len(pulls) >= 100:
        raise InvalidTask(prefix + "_PR_LOOKUP")
    matches = [x for x in pulls if x.get("state") == "open" and x.get("head", {}).get("sha") == sha
               and x.get("base", {}).get("ref") == "main"]
    if len(matches) != 1 or type(matches[0].get("number")) is not int or matches[0]["number"] <= 0:
        raise InvalidTask(prefix + "_PR_UNIQUE")
    number = matches[0]["number"]
    pr = api("GET", root + "/pulls/" + str(number))
    head, base = pr.get("head", {}), pr.get("base", {})
    if (pr.get("number") != number or pr.get("state") != "open"
            or pr.get("user", {}).get("login") != OWNER or pr.get("user", {}).get("id") != 211045687
            or head.get("sha") != sha or base.get("sha") != main or base.get("ref") != "main"
            or not same(head.get("repo", {})) or not same(base.get("repo", {}))):
        raise InvalidTask(prefix + "_EXACT_PR")
    commit = api("GET", root + "/git/commits/" + sha)
    if commit.get("sha") != sha or commit.get("tree", {}).get("sha") != tree:
        raise InvalidTask(prefix + "_SOURCE_TREE")
    relation = api("GET", root + "/compare/" + main + "..." + sha + "?per_page=1")
    ancestor = relation.get("merge_base_commit", {}).get("sha")
    if (relation.get("status") not in {"ahead", "diverged"} or relation.get("too_large") is True
            or not isinstance(ancestor, str) or not GOV_SHA.fullmatch(ancestor) or ancestor == sha):
        raise InvalidTask(prefix + "_ANCESTRY")
    return dict(base=ancestor, head=sha, tree=tree, main=main)


def p04_structure_metadata(api, sha, tree):
    if (sha, tree) == (P04_SOURCE, P04_TREE):
        return p04_historical_structure_metadata(api, sha, tree)
    meta = exact_product_review_metadata(api, sha, tree, P04_REPO, P04_ID, "P04")
    gr = api("GET", "/repos/" + GOV_REPO)
    if (gr.get("id"), gr.get("full_name"), gr.get("private"), gr.get("default_branch")) != (GOV_REPO_ID, GOV_REPO, True, "main"):
        raise InvalidTask("P04_GOV_REPOSITORY")
    gov = api("GET", "/repos/" + GOV_REPO + "/git/ref/heads/main").get("object", {}).get("sha")
    if not isinstance(gov, str) or not GOV_SHA.fullmatch(gov):
        raise InvalidTask("P04_GOV_MAIN")
    meta["gov_main"] = gov
    return meta


def p04_historical_structure_metadata(api, sha, tree):
    if (sha, tree) != (P04_SOURCE, P04_TREE):
        raise InvalidTask("P04_FROZEN_IDENTITY")
    root = "/repos/" + P04_REPO
    repo = api("GET", root)
    if (repo.get("id"), repo.get("full_name"), repo.get("private"), repo.get("default_branch")) != (P04_ID, P04_REPO, True, "main"):
        raise InvalidTask("P04_REPOSITORY")
    pr = api("GET", root + "/pulls/83")
    head, base = pr.get("head", {}), pr.get("base", {})
    if (pr.get("number") != 83 or pr.get("state") != "open"
            or pr.get("user", {}).get("login") != OWNER
            or head.get("sha") != sha or base.get("ref") != "main"
            or any(x.get("repo", {}).get("id") != P04_ID or x.get("repo", {}).get("full_name") != P04_REPO
                   or x.get("repo", {}).get("private") is not True for x in (head, base))):
        raise InvalidTask("P04_EXACT_PR")
    if api("GET", root + "/git/ref/heads/main").get("object", {}).get("sha") != P04_MAIN:
        raise InvalidTask("P04_MAIN_DRIFT")
    if api("GET", root + "/git/commits/" + sha).get("tree", {}).get("sha") != tree:
        raise InvalidTask("P04_TREE")
    gr = api("GET", "/repos/" + GOV_REPO)
    if (gr.get("id"), gr.get("full_name"), gr.get("private"), gr.get("default_branch")) != (GOV_REPO_ID, GOV_REPO, True, "main"):
        raise InvalidTask("P04_GOV_REPOSITORY")
    if api("GET", "/repos/" + GOV_REPO + "/git/ref/heads/main").get("object", {}).get("sha") != P04_GOV:
        raise InvalidTask("P04_GOV_DRIFT")
    return dict(base=P04_BASE, head=sha, tree=tree, main=P04_MAIN, gov_main=P04_GOV)


def p04_review_file():
    return Path(os.environ["RUNNER_TEMP"]) / "vf-p04-source-structure.json"


def validate_p04_product_diff(raw: str) -> None:
    """Check a no-renames Git raw diff, including both file modes for release metadata."""
    fields = raw.split("\0")
    if len(fields) < 3 or len(fields) % 2 != 1 or fields[-1]:
        raise InvalidTask("P04_PRODUCT_DIFF_SCOPE")
    release_docs = {"CHANGELOG.md", "docs/operations/package/RELEASE_NOTES.md"}
    changes = dict(zip(fields[1::2], fields[:-1:2], strict=True))
    metadata = release_docs.intersection(changes)
    if metadata:
        for path in metadata | {"VERSION"}:
            if not re.fullmatch(r":100644 100644 [0-9a-f]+ [0-9a-f]+ M", changes.get(path, "")):
                raise InvalidTask("P04_RELEASE_METADATA_SCOPE")
    for path in changes.keys() - metadata:
        if path != "VERSION" and not path.startswith(("public/", "src/", "scripts/", "tests/unit/")):
            raise InvalidTask("P04_PRODUCT_DIFF_SCOPE")


def run_p04_structure():
    from shared_test_execution import run_trusted_phase
    meta = json.loads(p04_review_file().read_text(encoding="utf-8"))
    if set(meta) != {"base", "head", "tree", "main", "gov_main"} or not all(
            isinstance(x, str) and GOV_SHA.fullmatch(x) for x in meta.values()):
        raise InvalidTask("P04_METADATA")
    base, head, tree, main, gov_main = (meta[k] for k in ("base", "head", "tree", "main", "gov_main"))
    historical = (head, tree) == (P04_SOURCE, P04_TREE)
    if historical and meta != dict(base=P04_BASE, head=P04_SOURCE, tree=P04_TREE, main=P04_MAIN, gov_main=P04_GOV):
        raise InvalidTask("P04_METADATA")
    root = Path.cwd()
    gov = root.parent / "transient-gov-source"
    if not gov.is_dir() or gov.is_symlink() or root.is_symlink():
        raise InvalidTask("P04_GOV_CHECKOUT")
    with tempfile.TemporaryDirectory(prefix="vf-p04-structure-", dir=os.environ["RUNNER_TEMP"]) as tmp:
        env = {"PATH": os.defpath + ":/usr/local/bin", "HOME": tmp, "TMPDIR": tmp,
               "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1",
               "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
               "GIT_TERMINAL_PROMPT": "0"}
        def git(where, *args):
            return subprocess.check_output(["git", "-C", str(where), *args], env=env,
                                           stderr=subprocess.DEVNULL, timeout=30).decode().strip()
        def clean(where):
            return not git(where, "status", "--porcelain", "--untracked-files=all")
        if (git(root, "rev-parse", "HEAD") != head or git(root, "rev-parse", "HEAD^{tree}") != tree
                or git(root, "rev-parse", "refs/remotes/origin/main") != main
                or git(root, "merge-base", main, head) != base
                or git(root, "remote", "get-url", "origin") not in
                    {"https://github.com/" + P04_REPO, "https://github.com/" + P04_REPO + ".git"}
                or git(gov, "rev-parse", "HEAD") != gov_main
                or git(gov, "remote", "get-url", "origin") not in
                    {"https://github.com/" + GOV_REPO, "https://github.com/" + GOV_REPO + ".git"}
                or not clean(root) or not clean(gov)):
            raise InvalidTask("P04_CHECKOUT_IDENTITY")
        old = json.loads((root / P04_MANIFEST).read_text(encoding="utf-8"))
        live = json.loads(git(root, "show", main + ":" + P04_MANIFEST))
        if historical:
            if old["gov_manifest"]["repository"] != "llhzx2018/vf-infra":
                raise InvalidTask("P04_LEGACY_MANIFEST")
            old["gov_manifest"]["repository"] = P04_REPO
        else:
            # Product-only diff: no changes to trusted architecture/authority/dependency gates.
            validate_p04_product_diff(git(root, "diff", "--raw", "-z", "--no-renames", base, head, "--"))
            for path in (".github/checks", "scripts/repository-health-gate.py", "scripts/check-migrations.py",
                         "scripts/check_p04_control_plane_contract.py", "tests/unit/test_p04_control_plane_contract.py"):
                if git(root, "diff", "--name-only", base, head, "--", path):
                    raise InvalidTask("P04_TEST_GATE_CHANGED")
            if old["gov_manifest"]["repository"] != P04_REPO:
                raise InvalidTask("P04_CANONICAL_MANIFEST")
        if old != live:
            raise InvalidTask("P04_MANIFEST_DRIFT")
        manifest = Path(tmp) / "architecture.json"
        manifest.write_text(json.dumps(live), encoding="utf-8")
        commands = [
            ("P04_ARCHITECTURE_FIXTURES", ["python3", "-B", "-m", "unittest", "discover", "-s", ".github/checks", "-p", "test_architecture_gate.py", "-v"], None),
            ("P04_GOV_ARCHITECTURE_FIXTURES", ["python3", "-B", "-m", "unittest", "discover", "-s", str(gov / "governance/agent"), "-p", "test_code_architecture_lint.py", "-q"], None),
            ("P04_ARCHITECTURE_ACTUAL_DIFF", ["python3", "-B", ".github/checks/architecture_gate.py", "--manifest", str(manifest), "--gov-root", str(gov), "--git-root", str(root), "--base-sha", base, "--head-sha", head], ("PROJECT_ARCHITECTURE=STRUCTURAL_PASS;GOV_SHA=" + gov_main + ";PRODUCT_SHA=" + head + ";").encode()),
            ("P04_REPOSITORY_HEALTH", ["python3", "-B", "scripts/repository-health-gate.py"], b"REPOSITORY_HEALTH_GATE_PASS"),
            ("P04_SCHEMA_FIXTURE", ["python3", "-B", "scripts/check-migrations.py"], b"MIGRATION_001_014_PASS"),
            ("P04_CONTROL_PLANE_NEGATIVE_FIXTURES", ["python3", "-B", "-m", "unittest", "discover", "-s", "tests/unit", "-p", "test_p04_control_plane_contract.py"], None),
        ]
        for name, argv, marker in commands:
            result = run_trusted_phase(argv, cwd=root, env=env, phase=name, timeout=180)
            if not result.ok or (marker is not None and not any(line.startswith(marker) for line in result.private_output.splitlines())):
                if name == "P04_ARCHITECTURE_ACTUAL_DIFF":
                    for line in result.private_output.splitlines():
                        match = re.match(rb"PROJECT_ARCHITECTURE=BLOCKED:([A-Z0-9_]+)", line)
                        if match:
                            print("P04_ARCHITECTURE_DENIED=" + match.group(1).decode("ascii"), flush=True)
                print(name + "=FAIL", flush=True)
                raise CheckFailure("P04_STRUCTURE_TEST_FAILED", result=result)
            print(name + "=PASS", flush=True)
        if not clean(root) or not clean(gov):
            raise InvalidTask("P04_DIRTY_CHECKOUT")
        print("P04_ARCHITECTURE_EXACT_SOURCE=" + head + ";BASE=" + base + ";GOV=" + gov_main, flush=True)
        print("P04_SOURCE_STRUCTURE_ONLY=PASS", flush=True)
    print("P04_TEST_WORKSPACE_CLEANUP=PASS", flush=True)



DEV01_REPO = "llhzx2018/dev-ui"
DEV01_REPO_ID = 1480367609
DEV01_PAGE_FILES = {
    "scripts/installRegistry.mjs", "scripts/verifyConsumer.mjs", "tests/consumer.test.mjs",
    "src/components/VfDataTable.vue", "src/components/VfAppShell.vue",
    "src/patterns/BackupRestorePattern.vue", "src/patterns/InstallUpdatePattern.vue",
    "src/templates/DataManagementTemplate.vue", "src/templates/SettingsTemplate.vue",
    "src/templates/SystemMaintenanceTemplate.vue",
}


def dev01_page_changes(raw: bytes) -> list[str]:
    fields = raw.split(b"\0")
    if not fields or fields.pop() != b"" or not fields or len(fields) % 2 or len(fields) > 40:
        raise InvalidTask("DEV01_PAGE_DIFF_FORMAT")
    paths = []
    for status, encoded in zip(fields[::2], fields[1::2]):
        path = encoded.decode("ascii")
        if status != b"M" or path not in DEV01_PAGE_FILES:
            raise InvalidTask("DEV01_PAGE_DIFF_SCOPE")
        paths.append(path)
    if len(set(paths)) != len(paths) or not any(p.startswith("src/") for p in paths):
        raise InvalidTask("DEV01_PAGE_SOURCE_REQUIRED")
    return paths


def dev01_review_file() -> Path:
    return Path(os.environ["RUNNER_TEMP"]) / "vf-dev01-page-review.json"


def dev01_review_metadata(api, head: str, tree: str) -> dict:
    meta = _owner_pr_metadata(api, head, tree, repo_name=DEV01_REPO, repo_id=DEV01_REPO_ID, prefix="DEV01")
    commit = api("GET", "/repos/" + DEV01_REPO + "/git/commits/" + head)
    repo = api("GET", "/repos/" + GOV_REPO)
    main = api("GET", "/repos/" + GOV_REPO + "/git/ref/heads/main").get("object", {}).get("sha")
    if (commit.get("sha") != head or commit.get("tree", {}).get("sha") != tree
            or repo.get("id") != GOV_REPO_ID or repo.get("full_name") != GOV_REPO
            or repo.get("private") is not True or repo.get("default_branch") != "main"
            or not isinstance(main, str) or not GOV_SHA.fullmatch(main)):
        raise InvalidTask("DEV01_SOURCE_OR_GOV_IDENTITY")
    return {"base": meta["base"], "head": head, "tree": tree, "gov_main": main}


def run_dev01_page_review() -> None:
    from shared_test_execution import run_trusted_phase

    meta = json.loads(dev01_review_file().read_text(encoding="utf-8"))
    if set(meta) != {"base", "head", "tree", "gov_main"} or not all(
            isinstance(x, str) and GOV_SHA.fullmatch(x) for x in meta.values()):
        raise InvalidTask("DEV01_SOURCE_IDENTITY")
    root = Path.cwd()
    base, head, tree = (meta[x] for x in ("base", "head", "tree"))
    gov = root.parent / "transient-gov-source"
    node, npm = shutil.which("node"), shutil.which("npm")
    if not node or not npm:
        raise InvalidTask("DEV01_NODE_MISSING")
    with tempfile.TemporaryDirectory(prefix="vf-dev01-page-", dir=os.environ["RUNNER_TEMP"]) as tmp:
        env = {"PATH": str(Path(node).parent) + ":" + str(Path(npm).parent) + ":" + os.defpath + ":/usr/local/bin",
               "HOME": tmp, "TMPDIR": tmp, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
               "PYTHONDONTWRITEBYTECODE": "1", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
               "GIT_TERMINAL_PROMPT": "0", "npm_config_cache": tmp + "/npm",
               "npm_config_fetch_retries": "1", "npm_config_registry": "https://registry.npmjs.org/",
               "PLAYWRIGHT_BROWSERS_PATH": tmp + "/browsers", "CI": "true"}

        def git(*args, directory=root):
            return subprocess.check_output(["git", *args], cwd=directory, env=env,
                                           stderr=subprocess.DEVNULL, timeout=30)
        def clean(directory=root):
            return not git("status", "--porcelain", "--untracked-files=normal", directory=directory).strip()
        if (git("rev-parse", "HEAD").decode().strip() != head
                or git("rev-parse", "HEAD^{tree}").decode().strip() != tree
                or git("rev-parse", "refs/remotes/origin/main").decode().strip() != base
                or git("merge-base", base, head).decode().strip() != base or not clean()):
            raise InvalidTask("DEV01_CHECKOUT_IDENTITY")
        paths = dev01_page_changes(git("diff", "--name-status", "--no-renames", "--no-ext-diff", "-z", base, head, "--"))
        for path in paths:
            for commit in (base, head):
                record = git("ls-tree", "-z", commit, "--", path)
                if not record.startswith(b"100644 blob ") or record.count(b"\0") != 1:
                    raise InvalidTask("DEV01_PAGE_REGULAR_FILE_REQUIRED")
        if (not gov.is_dir() or gov.is_symlink() or not clean(gov)
                or git("rev-parse", "HEAD", directory=gov).decode().strip() != meta["gov_main"]
                or git("remote", "get-url", "origin", directory=gov).decode().strip() not in
                {"https://github.com/" + GOV_REPO, "https://github.com/" + GOV_REPO + ".git"}):
            raise InvalidTask("DEV01_GOV_AUTHORITY_IDENTITY")
        # Candidate diff excludes dependency declarations/lock, workflow, and
        # release controls. Use fixed commands and a credential-free process.
        phases = [(phase, argv, 90) for phase, argv in dev02_architecture_commands(gov, base, head)]
        phases += [
            ("node-version", [node, "--version"], 15),
            ("locked-dependencies", [npm, "ci", "--ignore-scripts", "--no-audit", "--no-fund"], 240),
            ("registry-consumer-tests", [node, "--test", "tests/consumer.test.mjs", "tests/registry.test.mjs"], 90),
            ("typed-build", [npm, "run", "build"], 240),
            ("chromium", [node, "node_modules/@playwright/test/cli.js", "install", "chromium"], 120),
            ("page-consumer-browser", [node, "scripts/verifyConsumer.mjs", "--admin-pages-only", "--admin-pages-browser"], 240),
        ]
        deadline = time.monotonic() + 1050
        for phase, argv, timeout in phases:
            remaining = int(deadline - time.monotonic())
            if remaining < 1:
                raise InvalidTask("DEV01_TOTAL_TIMEOUT")
            result = run_trusted_phase(argv, cwd=root, env=env, phase=phase, timeout=min(timeout, remaining))
            marker = "DEV01_" + phase.upper().replace("-", "_")
            if not result.ok:
                print(marker + "=FAIL;CLASS=" + result.reason, flush=True)
                raise CheckFailure("DEV01_PAGE_TEST_FAILED", result=result)
            if phase == "node-version":
                ver = re.fullmatch(rb"v(\d+)\.(\d+)\.\d+\s*", result.private_output)
                if not ver or not ((int(ver[1]) == 20 and int(ver[2]) >= 19)
                                  or (int(ver[1]), int(ver[2])) >= (22, 12)):
                    raise InvalidTask("DEV01_NODE_VERSION")
            if phase == "page-consumer-browser":
                output = result.private_output.decode("utf-8")
                builds = [x for x in output.splitlines() if x.startswith("ADMIN_PAGE_SELECTIVE_CONSUMER_BUILD_PASS ")]
                if (len(builds) != 1 or not re.fullmatch(
                        r"ADMIN_PAGE_SELECTIVE_CONSUMER_BUILD_PASS assets=[1-9]\d* files=[1-9]\d* packages=[1-9]\d* source=" + head,
                        builds[0]) or output.splitlines().count(
                        "ADMIN_PAGE_INDEPENDENT_BROWSER_HOST_EVENTS=PASS widths=390,768,1440; actual product runtime=NOT_VERIFIED") != 1):
                    raise InvalidTask("DEV01_PAGE_CONSUMER_EVIDENCE")
                print(builds[0], flush=True)
                print("DEV01_INDEPENDENT_PAGE_BROWSER=PASS widths=390,768,1440")
            print(marker + "=PASS", flush=True)
        if not clean() or not clean(gov):
            raise InvalidTask("DEV01_DIRTY_CHECKOUT")
        print("DEV01_EXACT_BASE=" + base)
        print("DEV01_EXACT_HEAD=" + head)
        print("DEV01_EXACT_TREE=" + tree)
    print("DEV01_TEST_WORKSPACE_CLEANUP=PASS")


P08_REPO = "llhzx2018/app-adops"
P08_ID = 1452541191
P08_CONTROL_FILES = {".github/checks/p08_v020_bootstrap_acceptance.py",
                     ".github/workflows/vf-native-heavy.yml", "tests/test_native_heavy_workflow.py"}


def p08_review_file():
    return Path(os.environ["RUNNER_TEMP"]) / "vf-p08-stack-contract.json"


def p08_control_metadata(api, sha, tree):
    meta = exact_product_review_metadata(api, sha, tree, P08_REPO, P08_ID, "P08")
    if meta["base"] != meta["main"]:
        raise InvalidTask("P08_CONTROL_MAIN_DRIFT")
    return meta


def run_p08_stack_contract():
    from shared_test_execution import run_trusted_phase
    meta = json.loads(p08_review_file().read_text(encoding="utf-8"))
    if (set(meta) != {"base", "head", "tree", "main"} or meta["base"] != meta["main"]
            or not all(isinstance(x, str) and GOV_SHA.fullmatch(x) for x in meta.values())):
        raise InvalidTask("P08_METADATA")
    base, head, tree = (meta[k] for k in ("base", "head", "tree"))
    root = Path.cwd()
    with tempfile.TemporaryDirectory(prefix="vf-p08-review-", dir=os.environ["RUNNER_TEMP"]) as tmp:
        env = {"PATH": os.defpath + ":/usr/local/bin", "HOME": tmp, "TMPDIR": tmp,
               "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1",
               "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0"}
        def git(*args):
            return subprocess.check_output(["git", *args], cwd=root, env=env, stderr=subprocess.DEVNULL, timeout=30)
        def val(*args):
            return git(*args).decode().strip()
        if (root.is_symlink() or val("rev-parse", "HEAD") != head or val("rev-parse", "HEAD^{tree}") != tree
                or val("rev-parse", "refs/remotes/origin/main") != base or val("merge-base", base, head) != base
                or val("remote", "get-url", "origin") not in {"https://github.com/" + P08_REPO, "https://github.com/" + P08_REPO + ".git"}
                or val("status", "--porcelain", "--untracked-files=all")):
            raise InvalidTask("P08_CHECKOUT_IDENTITY")
        fields = git("diff", "--name-status", "--no-renames", "--no-ext-diff", "-z", base, head, "--").split(b"\0")
        if not fields or fields.pop() != b"" or not fields or len(fields) % 2:
            raise InvalidTask("P08_CONTROL_DIFF_FORMAT")
        seen = set()
        for status, raw in zip(fields[::2], fields[1::2]):
            path = raw.decode("ascii")
            if path not in P08_CONTROL_FILES or path in seen or status not in {b"M", b"A"}:
                raise InvalidTask("P08_CONTROL_DIFF_SCOPE")
            seen.add(path)
            for commit in (head,) if status == b"A" else (base, head):
                record = git("ls-tree", "-z", commit, "--", path)
                if not record.startswith(b"100644 blob ") or record.count(b"\0") != 1:
                    raise InvalidTask("P08_CONTROL_REGULAR_FILE")
        phases = [
            ("stack-foundation", ["python3", "-B", "scripts/check_stack_contract.py", "--phase", "foundation"], b"P08_STACK_FOUNDATION=SOURCE_CHECK_PASS"),
            ("stack-negative", ["python3", "-B", "-m", "unittest", "-v", "tests.test_stack_contract"], b"OK"),
        ]
        for name, argv, marker in phases:
            result = run_trusted_phase(argv, cwd=root, env=env, phase=name, timeout=180)
            if not result.ok or not any(line.startswith(marker) for line in result.private_output.splitlines()):
                print("P08_" + name.upper().replace("-", "_") + "=FAIL", flush=True)
                raise CheckFailure("P08_CONTROL_TEST_FAILED", result=result)
            if name == "stack-negative" and not any(
                    line.startswith(b"test_v020_new_hold_request_preserves_one_attempt_and_requires_terminal_input_failure ")
                    and line.endswith(b" ... ok") for line in result.private_output.splitlines()):
                raise InvalidTask("P08_RECOVERY_GUARD_EVIDENCE")
            print("P08_" + name.upper().replace("-", "_") + "=PASS", flush=True)
        if val("status", "--porcelain", "--untracked-files=all"):
            raise InvalidTask("P08_DIRTY_CHECKOUT")
        print("P08_EXACT_SOURCE=" + head + ";TREE=" + tree + ";BASE=" + base)
    print("P08_CONTROL_STACK_ONLY=PASS")



def _failure_reason(exc, phase):
    if phase == "review" and type(exc) is ValueError and str(exc) == "CONTROL_WORKFLOW_SURFACE":
        return "CONTROL_WORKFLOW_SURFACE"
    if isinstance(exc, CheckFailure):
        return exc.reason
    if isinstance(exc, SyntaxError):
        return "PYTHON_SYNTAX_ERROR"
    if isinstance(exc, subprocess.TimeoutExpired):
        return "CHECK_TIMEOUT"
    if isinstance(exc, OSError) and exc.errno in {errno.ENOSPC, errno.EDQUOT}:
        return "LOCAL_STORAGE_FULL"
    if isinstance(exc, PermissionError):
        return "LOCAL_ACCESS_DENIED"
    if isinstance(exc, ImportError):
        return "DEPENDENCY_MISSING"
    if isinstance(exc, InvalidTask):
        code = str(exc)
        if code == "GITHUB_API_TRANSPORT_UNAVAILABLE":
            return "API_TRANSPORT"
        if code == "GITHUB_API_HTTP_403":
            return "API_HTTP_403_UNCLASSIFIED"
        if code in {"GITHUB_API_HTTP_401", "GITHUB_API_HTTP_404", "GITHUB_API_HTTP_429"}:
            return code.removeprefix("GITHUB_")
        if re.fullmatch(r"GITHUB_API_HTTP_5[0-9]{2}", code):
            return "API_HTTP_5XX"
        if code.endswith(("_IDENTITY", "_EXACT_PR", "_PR_NOT_UNIQUE", "_MAIN_DRIFT")):
            return "IDENTITY_NOT_VERIFIED"
        if code == "DEV01_TOTAL_TIMEOUT":
            return "CHECK_TIMEOUT"
        if phase == "admission":
            return "ADMISSION_DENIED"
    if phase == "invocation":
        return "INVALID_INVOCATION"
    return "REVIEW_UNCLASSIFIED"


def _report_failure(args, exc):
    # Intake and each later check run in separate processes. A failed review
    # cannot revoke a previously admitted comment, even for workflow_dispatch.
    if not args:
        phase = "admission"
        print("VFTEST_OWNER_COMMENT_ADMISSION=BLOCKED")
    elif len(args) != 1 or str(exc) == "INVALID_ARGS":
        phase = "invocation"
    elif args[0].startswith("--verify-"):
        phase = "verification"
    else:
        phase = "review"
    reason = _failure_reason(exc, phase)
    try:
        emit_review_failure(phase, reason, exc.step if isinstance(exc, CheckFailure) else None)
    except (KeyError, ValueError, OSError):
        # A missing or malformed Actions context must not mask the original exit.
        print("VF_PHASE_RECEIPT_UNAVAILABLE", flush=True)


def main() -> int:
    try:
        if sys.argv[1:] == ["--verify-native-control"]:
            from native_control_review import metadata, review_file
            from shared_test_actions_bridge import GithubApiHTTPS
            meta = metadata(GithubApiHTTPS(token=os.environ.get("VF_PRIVATE_READ_TOKEN", "")),
                            os.environ["VF_REPO"], os.environ["VF_SHA"], os.environ["VF_TREE"])
            with review_file().open("x", encoding="utf-8") as f:
                json.dump(meta, f)
            print("NATIVE_CONTROL_EXACT_OWNER_PR=PASS")
            return 0
        if sys.argv[1:] == ["--run-native-control"]:
            from native_control_review import review
            review()
            return 0
        if sys.argv[1:] == ["--verify-p08-control"]:
            from shared_test_actions_bridge import GithubApiHTTPS
            meta = p08_control_metadata(GithubApiHTTPS(token=os.environ.get("VF_PRIVATE_READ_TOKEN", "")), os.environ["VF_SHA"], os.environ["VF_TREE"])
            with p08_review_file().open("x", encoding="utf-8") as f:
                json.dump(meta, f)
            print("P08_EXACT_OWNER_PR=PASS")
            return 0
        if sys.argv[1:] == ["--run-p08-stack-contract"]:
            run_p08_stack_contract()
            return 0
        if sys.argv[1:] == ["--verify-dev01-pr"]:
            from shared_test_actions_bridge import GithubApiHTTPS
            meta = dev01_review_metadata(GithubApiHTTPS(token=os.environ.get("VF_PRIVATE_READ_TOKEN")),
                                         os.environ["VF_SHA"], os.environ["VF_TREE"])
            with dev01_review_file().open("x", encoding="utf-8") as f:
                json.dump(meta, f)
            print("DEV01_EXACT_OWNER_PR=PASS")
            return 0
        if sys.argv[1:] == ["--run-dev01-review"]:
            run_dev01_page_review()
            return 0
        if sys.argv[1:] == ["--verify-p04-control"]:
            from shared_test_actions_bridge import GithubApiHTTPS
            from p04_control_review import metadata, review_file
            meta = metadata(GithubApiHTTPS(token=os.environ.get("VF_PRIVATE_READ_TOKEN", "")), os.environ["VF_SHA"], os.environ["VF_TREE"])
            with review_file().open("x", encoding="utf-8") as f:
                json.dump(meta, f)
            print("P04_CONTROL_EXACT_OWNER_PR=PASS")
            return 0
        if sys.argv[1:] == ["--run-p04-control"]:
            from p04_control_review import review
            review()
            return 0
        if sys.argv[1:] == ["--verify-p04-structure"]:
            from shared_test_actions_bridge import GithubApiHTTPS
            meta = p04_structure_metadata(GithubApiHTTPS(token=os.environ.get("VF_PRIVATE_READ_TOKEN", "")), os.environ["VF_SHA"], os.environ["VF_TREE"])
            with p04_review_file().open("x", encoding="utf-8") as f:
                json.dump(meta, f)
            print("P04_EXACT_OWNER_PR=PASS")
            return 0
        if sys.argv[1:] == ["--run-p04-structure"]:
            run_p04_structure()
            return 0
        if sys.argv[1:] == ["--verify-dev02-pr"]:
            from shared_test_actions_bridge import GithubApiHTTPS
            api = GithubApiHTTPS(token=os.environ.get("VF_PRIVATE_READ_TOKEN"))
            meta = dev02_review_metadata(api, os.environ["VF_SHA"], os.environ["VF_TREE"])
            if os.environ.get("VF_TEST") == "dev02-architecture-review":
                repo = api("GET", "/repos/" + GOV_REPO)
                if (repo.get("id") != GOV_REPO_ID or repo.get("full_name") != GOV_REPO
                        or repo.get("private") is not True or repo.get("default_branch") != "main"):
                    raise InvalidTask("DEV02_GOV_AUTHORITY_IDENTITY")
                main = api("GET", "/repos/" + GOV_REPO + "/git/ref/heads/main").get("object", {}).get("sha")
                if not isinstance(main, str) or not GOV_SHA.fullmatch(main):
                    raise InvalidTask("DEV02_GOV_AUTHORITY_IDENTITY")
                meta["gov_main"] = main
            with dev02_review_file().open("x", encoding="utf-8") as f:
                json.dump(meta, f)
            print("DEV02_EXACT_OWNER_PR=PASS")
            return 0
        if sys.argv[1:] == ["--run-dev02-architecture-review"]:
            run_dev02_review(architecture_only=True)
            return 0
        if sys.argv[1:] == ["--run-dev02-review"]:
            run_dev02_review()
            return 0
        if sys.argv[1:] == ["--verify-gov-pr"]:
            from shared_test_actions_bridge import GithubApiHTTPS
            meta = gov_review_metadata(GithubApiHTTPS(token=os.environ.get("VF_PRIVATE_READ_TOKEN")),
                                       os.environ["VF_SHA"], os.environ["VF_TREE"])
            with gov_review_file().open("x", encoding="utf-8") as f:
                json.dump(meta, f)
            print("GOV_EXACT_OWNER_PR=PASS")
            return 0
        if sys.argv[1:] == ["--run-gov-review"]:
            run_gov_review()
            return 0
        if sys.argv[1:] == ["--verify-p07-repository"]:
            verify_p07_repository(os.environ.get("VF_REPO", ""), os.environ.get("VF_PRIVATE_READ_TOKEN", ""))
            print("P07_CANONICAL_PRIVATE_REPOSITORY=PASS")
            return 0
        if sys.argv[1:]:
            raise InvalidTask("INVALID_ARGS")
        if os.environ.get("GITHUB_EVENT_NAME") != "issue_comment":
            raise InvalidTask("NOT_COMMENT_EVENT")
        event_file = Path(os.environ["GITHUB_EVENT_PATH"])
        if event_file.is_symlink() or not event_file.is_file() or event_file.stat().st_size > 100_000:
            raise InvalidTask("UNTRUSTED_EVENT_FILE")
        values = parse_owner_comment(
            json.loads(event_file.read_text(encoding="utf-8")),
            actor=os.environ.get("GITHUB_ACTOR", ""),
            triggering_actor=os.environ.get("GITHUB_TRIGGERING_ACTOR", ""),
        )
        output_file = Path(os.environ["GITHUB_OUTPUT"])
        with output_file.open("a", encoding="utf-8") as f:
            for key, value in values.items():
                f.write(key + "=" + value + "\n")
        print("VFTEST_OWNER_COMMENT_ADMISSION=PASS")
        print("VFTEST_COMMENT_ID=" + values["comment_id"])
        return 0
    except SyntaxError as exc:
        # A traceback can include the private source line. The imported
        # reviewer itself may have failed to load, so do not import it again.
        if sys.argv[1:] in (["--verify-native-control"], ["--run-native-control"]):
            print("NATIVE_CONTROL_BLOCKER=CONTROL_SYNTAX")
        _report_failure(sys.argv[1:], exc)
        return 2
    except (InvalidTask, KeyError, TypeError, ValueError, OSError, ImportError, subprocess.SubprocessError) as exc:
        if sys.argv[1:] in (["--verify-native-control"], ["--run-native-control"]):
            from native_control_review import failure_code
            print("NATIVE_CONTROL_BLOCKER=" + failure_code(exc))
        # Only fixed internal identifiers are printed for the control-review lane.
        if sys.argv[1:] in (["--verify-p08-control"], ["--run-p08-stack-contract"]):
            code = str(exc)
            if re.fullmatch(r"(?:P08_[A-Z0-9_]{1,64}|GITHUB_API_[A-Z0-9_]{1,64}|GITHUB_ACTIONS_CREDENTIAL_NOT_INJECTED|UNTRUSTED_GITHUB_REDIRECT)", code):
                print("P08_CONTROL_BLOCKER=" + code)
            else:
                print("P08_CONTROL_BLOCKER=UNCLASSIFIED")
        if sys.argv[1:] in (["--verify-p04-control"], ["--run-p04-control"]):
            code = str(exc)
            if re.fullmatch(r"(?:CONTROL_[A-Z0-9_]{1,64}|GITHUB_API_[A-Z0-9_]{1,64}|GITHUB_ACTIONS_CREDENTIAL_NOT_INJECTED|UNTRUSTED_GITHUB_REDIRECT|INTEGRATION_[A-Z0-9_]{1,64}|GIT_COMMIT_TREE)", code):
                print("P04_CONTROL_BLOCKER=" + code)
            else:
                print("P04_CONTROL_BLOCKER=UNCLASSIFIED")
        if sys.argv[1:] == ["--run-p04-structure"] and isinstance(exc, InvalidTask):
            if str(exc) in {"P04_PRODUCT_DIFF_SCOPE", "P04_RELEASE_METADATA_SCOPE", "P04_TEST_GATE_CHANGED",
                            "P04_MANIFEST_DRIFT", "P04_CHECKOUT_IDENTITY", "P04_STRUCTURE_TEST_FAILED"}:
                print("P04_STRUCTURE_BLOCKER=" + str(exc))
        _report_failure(sys.argv[1:], exc)
        return 2


if __name__ == "__main__":
    sys.exit(main())
