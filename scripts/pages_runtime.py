#!/usr/bin/env python3
"""S03 locked production candidate: exact request, private preparation, public data handoff.
No provider credential is used except in the explicitly invoked provider subcommand.
"""
from __future__ import annotations

import base64
import hashlib
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import urlencode, quote
from urllib.request import Request, build_opener

from scripts.pages_contract import REPO, REPO_ID, OWNER, OWNER_ID, TARGETS, W01_NAMES, WEB01_SITES, SITE_CONFIG, site_config, web01_site_binding, verified_repository, require, validate_event, parse_probe, parse_deploy_request
from scripts.pages_release_admission import (checked_site, digest, handoff_manifest,
                                             verify_handoff, verify_release, verify_release_metadata, verify_web01_build_manifest, verify_web01_original_sidecars)
from scripts.pages_readonly_target import _read_project, deployment_inventory, NoRedirect, project_identity

ROOT = Path(os.environ.get("RUNNER_TEMP", "/tmp")) / "s03-pages-run"
WORKFLOW = "pages-owner-deploy.yml"
PROBE_WORKFLOW = "pages-readonly-probe.yml"
CONTROL_PR = 4764
SECURITY_CHECK = "S03 Pages Security Required"
GOV = "llhzx2018/gov-doc"
REPO_ROOT = Path(__file__).resolve().parents[1]
WRANGLER = REPO_ROOT / "ops/pages/wrangler/node_modules/.bin/wrangler"


def deny(code):
    raise ValueError(code)


def command_failure(stderr):
    """Classify only explicit evidence, never emit captured subprocess output."""
    match = re.search(rb"\bHTTP(?:/\d+(?:\.\d+)?)?\s+([1-5]\d{2})\b", stderr)
    if match:
        status = match.group(1).decode("ascii")
        return status, "HTTP_RESPONSE"
    if re.search(rb"(?i)\b(?:no such host|temporary failure in name resolution|"
                 rb"could not resolve host|connection reset by peer|connection refused|"
                 rb"i/o timeout|TLS handshake timeout|network is unreachable)\b", stderr):
        return "UNKNOWN", "TRANSPORT"
    if re.search(rb"(?i)\b(?:unknown flag|unknown command|invalid argument)\b", stderr):
        return "UNKNOWN", "CLI_ARGUMENT"
    return "UNKNOWN", "UNCLASSIFIED"


def command(label, args, cwd=None, env=None):
    try:
        p = subprocess.run(args, cwd=cwd, env=env, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, check=False)
    except OSError:
        print(label + "_DENIED;HTTP=UNKNOWN;KIND=PROCESS_START")
        deny(label + "_FAILED")
    if p.returncode:
        # No raw commands, private responses, product logs or provider output.
        status, kind = command_failure(p.stderr)
        print(label + "_DENIED;HTTP=" + status + ";KIND=" + kind +
              ";EXIT=" + str(p.returncode))
        deny(label + "_FAILED")
    return p.stdout


def gh(path, *, label="GITHUB_READ"):
    env={k:v for k,v in os.environ.items() if k not in ("CLOUDFLARE_ACCOUNT_ID","CLOUDFLARE_API_TOKEN")}
    return json.loads(command(label, ["gh", "api", path],env=env))


def canonical_repository(repo):
    if repo in W01_NAMES:
        # Identity discovery is a single predetermined lookup, not fallback on
        # an authorization denial. Subsequent resource reads use only its result.
        row = gh("repositories/" + str(TARGETS["W01"][1]))
        name = verified_repository("W01", row)
        require(verified_repository("W01", gh("repos/" + name)) == name,
                "OWNING_CANONICAL_NAME_DRIFT")
        return name
    registered = [t for t,row in SITE_CONFIG.items() if row["repository"] == repo]
    if registered:
        target = registered[0]
        name = verified_repository(target, gh("repositories/" + str(site_config(target)["repository_id"])))
        require(verified_repository(target, gh("repos/" + name)) == name, "OWNING_CANONICAL_NAME_DRIFT")
        return name
    require(repo in {REPO, GOV, TARGETS["D01"][0]}, "FIXED_REPO")
    return repo


def repo_path(repo):
    return "repos/" + canonical_repository(repo)


def current(repo):
    return gh(repo_path(repo) + "/git/ref/heads/main")["object"]["sha"]


def raw_file(repo, path, ref):
    base = repo_path(repo)
    api = base + "/contents/" + quote(path, safe="/") + "?ref=" + ref
    data = gh(api)
    require(data.get("type") == "file" and isinstance(data.get("sha"), str)
            and re.fullmatch(r"[a-f0-9]{40}", data["sha"])
            and type(data.get("size")) is int and data["size"] >= 0, "REPOSITORY_FILE")
    sha, size = data["sha"], data["size"]
    if data.get("encoding") == "none" and data.get("content") == "":
        # Contents metadata omits inline bytes for large files. Select the
        # documented Git blob representation BEFORE making a binary request,
        # not as a retry/fallback after a rejected request. Same repository,
        # same Contents-read credential and exact metadata-bound object only.
        require(1048576 < size <= 100 * 1024 * 1024, "REPOSITORY_FILE_SIZE")
        payload = gh(base + "/git/blobs/" + sha, label="GITHUB_BLOB_READ")
        require(payload.get("sha") == sha and type(payload.get("size")) is int
                and payload["size"] == size, "REPOSITORY_FILE_BLOB_METADATA")
    else:
        payload = data
    require(payload.get("encoding") == "base64"
            and isinstance(payload.get("content"), str), "REPOSITORY_FILE_ENCODING")
    try:
        raw = base64.b64decode("".join(payload["content"].splitlines()), validate=True)
    except (ValueError, TypeError):
        deny("REPOSITORY_FILE_ENCODING")
    require(len(raw) == size, "REPOSITORY_FILE_SIZE")
    blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
    require(sha == blob, "REPOSITORY_FILE_BLOB")
    return raw


def text_file(repo, path, ref):
    return raw_file(repo, path, ref).decode("utf-8")


def put_output(key, value):
    # The hourly contract has exactly two digit-bearing output names.
    require((re.fullmatch(r"[a-z_]+", key) or key in ("project_sha256", "sha256"))
            and "\n" not in str(value), "OUTPUT_SHAPE")
    with open(os.environ["GITHUB_OUTPUT"], "a") as stream:
        stream.write(key + "=" + str(value) + "\n")


def require_branch(branch, sha):
    protection = branch.get("protection") or {}
    checks = protection.get("required_status_checks") or {}
    require(branch.get("protected") is True and protection.get("enabled") is True
            and branch.get("commit", {}).get("sha") == sha
            and checks.get("enforcement_level") == "everyone"
            and SECURITY_CHECK in checks.get("contexts", [])
            and any(x.get("context") == SECURITY_CHECK and x.get("app_id") == 15368
                    for x in checks.get("checks", [])), "REQUIRED_BRANCH_PROTECTION")


def unique_run(runs, run_id, comment_id, title_prefix="VF-S03-PAGES-V1"):
    title = title_prefix + " comment-" + str(comment_id)
    require(runs.get("total_count", 101) <= 100, "RUN_INVENTORY_INCOMPLETE")
    matched = [r for r in runs.get("workflow_runs", []) if r.get("display_title") == title]
    require(len(matched) == 1 and matched[0].get("id") == run_id
            and matched[0].get("run_attempt") == 1 and matched[0].get("event") == "issue_comment",
            "SINGLE_COMMENT_RUN")


def trusted_context(workflow):
    e = os.environ
    event = json.loads(Path(e["GITHUB_EVENT_PATH"]).read_text())
    sha = e["GITHUB_SHA"]
    require(e.get("GITHUB_WORKFLOW_REF") == REPO + "/.github/workflows/" + workflow + "@refs/heads/main"
            and e.get("GITHUB_WORKFLOW_SHA") == sha, "TRUSTED_WORKFLOW")
    branch = gh(repo_path(REPO) + "/branches/main")
    require_branch(branch, sha)
    require(command("LOCAL_CONTROL", ["git", "rev-parse", "HEAD"]).decode().strip() == sha,
            "CONTROL_CHECKOUT")
    pr = gh(repo_path(REPO) + "/pulls/" + str(CONTROL_PR))
    merged = pr.get("merge_commit_sha")
    require(pr.get("merged") is True and pr.get("base", {}).get("ref") == "main"
            and pr["base"].get("repo", {}).get("id") == REPO_ID
            and isinstance(merged, str) and re.fullmatch(r"[a-f0-9]{40}", merged), "CONTROL_ADOPTION")
    require_ancestor(REPO, merged, sha)
    for path in ("docs/authority/CURRENT.md", "docs/authority/ACCEPTANCE_MATRIX.md"):
        require("S03_PAGES_EXECUTION_ADOPTED=YES" in
                (REPO_ROOT / path).read_text().splitlines(), "S03_ADOPTION_NOT_EFFECTIVE")
    comment = event.get("comment", {})
    require(type(comment.get("id")) is int and comment["id"] > 0, "COMMENT_ID")
    live = gh(repo_path(REPO) + "/issues/comments/" + str(comment["id"]))
    ctx = {"repository": e.get("GITHUB_REPOSITORY"), "repository_id": int(e["GITHUB_REPOSITORY_ID"]),
           "event_name": e.get("GITHUB_EVENT_NAME"), "ref": e.get("GITHUB_REF"),
           "run_attempt": int(e["GITHUB_RUN_ATTEMPT"]), "actor": e.get("GITHUB_ACTOR"),
           "triggering_actor": e.get("GITHUB_TRIGGERING_ACTOR"),
           "sha": sha, "live_main": branch["commit"]["sha"]}
    return event, live, ctx


def check_single_comment(event, workflow, prefix):
    comment = event["comment"]
    query = urlencode({"event": "issue_comment", "created": ">=" + comment["created_at"], "per_page": 100})
    runs = gh(repo_path(REPO) + "/actions/workflows/" + workflow + "/runs?" + query)
    unique_run(runs, int(os.environ["GITHUB_RUN_ID"]), comment["id"], prefix)


def probe_intake():
    event, live, ctx = trusted_context(PROBE_WORKFLOW)
    q = validate_event(event, ctx, live, datetime.now(timezone.utc), CONTROL_PR, parser=parse_probe)
    check_single_comment(event, PROBE_WORKFLOW, "VF-S03-PAGES-READONLY-V1 " + q["target"])
    put_output("target", q["target"])
    print("OWNER_EXACT_READONLY_MAIN=PASS;PROVIDER_WRITE=NO")


def valid_probe_run(run, q):
    return (run.get("head_sha") == q["control"] and run.get("event") == "issue_comment"
            and run.get("status") == "completed" and run.get("conclusion") == "success"
            and run.get("run_attempt") == 1 and run.get("actor", {}).get("id") == OWNER_ID
            and run.get("triggering_actor", {}).get("id") == OWNER_ID
            and re.fullmatch("VF-S03-PAGES-READONLY-V1 " + q["target"] + r" comment-[1-9][0-9]*",
                             run.get("display_title", "")) is not None)


def require_probe(q):
    base = repo_path(REPO)
    query = urlencode({"event": "issue_comment", "status": "success", "head_sha": q["control"], "per_page": 100})
    runs = gh(base + "/actions/workflows/" + PROBE_WORKFLOW + "/runs?" + query)
    require(runs.get("total_count", 101) <= 100, "PROBE_INVENTORY_INCOMPLETE")
    for run in runs.get("workflow_runs", []):
        if not valid_probe_run(run, q):
            continue
        run_id = run.get("id")
        require(type(run_id) is int and run_id > 0, "PROBE_RUN_ID")
        jobs = gh(base + "/actions/runs/" + str(run_id) + "/attempts/1/jobs")
        matched = [j for j in jobs.get("jobs", []) if j.get("name") == "S03 Cloudflare GET-only"
                   and j.get("conclusion") == "success"]
        if len(matched) != 1:
            continue
        steps = matched[0].get("steps", [])
        if all(any(s.get("name") == name and s.get("conclusion") == "success" for s in steps)
               for name in ("Verify fresh exact Owner main read-only authorization",
                            "Only GET fixed Cloudflare project")):
            print("EXACT_MAIN_PROVIDER_READONLY_PROBE=PASS;RUN=" + str(run_id))
            return
    deny("EXACT_MAIN_PROVIDER_READONLY_PROBE_REQUIRED")


def intake():
    event, live, ctx = trusted_context(WORKFLOW)
    q = validate_event(event, ctx, live, datetime.now(timezone.utc), CONTROL_PR,
                       parser=parse_deploy_request)
    if q["target"] == "D01":
        require_d01_exact(q)
    check_single_comment(event, WORKFLOW, "VF-S03-PAGES-V1")
    require_probe(q)
    ROOT.mkdir(mode=0o700, parents=False, exist_ok=True)
    path = ROOT / "request.json"
    if path.exists():
        require(json.loads(path.read_text()) == q, "REQUEST_DRIFT")
    else:
        path.write_text(json.dumps(q, sort_keys=True))
        path.chmod(0o600)
    for key in ("target", "repository", "source", "tree", "owning"):
        put_output(key, q[key])
    put_output("checkout_ref", q["owning"] if q.get("delivery_mode") == "retained-static" else q["source"])
    print("FRESH_EXACT_OWNER_SINGLE_RUN=PASS")


def request():
    return json.loads((ROOT / "request.json").read_text())


D01_EXACT = {
    "target": "D01", "repository": "llhzx2018/dev-ui", "version": "0.8.4",
    "source": "06bc93750e8e593f5545c822bd2b98a150bd7a65",
    "tree": "ff7f107739430c557ece48fb27d76126ee6c4013",
    "release": "471795722", "asset": "843790773", "bytes": "809986",
    "sha256": "68ec78a20bbadfbbdf965e0ea4f841f99f00c90eea94c1ba9877a7bedec4254c", "pr": "67",
}
D01_ENTRY = "docs/authority/D01_S03_PAGES_ENTRY_V1.json"
D01_ENTRY_BLOB = "89ecc8943e985c90cf5ae613e0e4decd457b8762"
D01_VERIFIER = "scripts/checkS03PagesEntry.mjs"
D01_VERIFIER_BLOB = "7eda36905cbd4f217241d2d4470c52c49359f506"
D01_ADOPTION = "8582660a62ce2cdb5f19c2ad71415d439814eb2d"
GOV_ADOPTION = "36612680c670429c42fb31f540d8e62b33e648cd"
D01_REVIEWED = "ae00b76d5fb3855ed13558c0ad539ab9b4a78661"


def require_d01_exact(q):
    require(all(q.get(k) == v for k, v in D01_EXACT.items()), "D01_EXACT_ADOPTED_CASE_ONLY")


def require_ancestor(repo, ancestor, descendant):
    compare = gh(repo_path(repo) + "/compare/" + ancestor + "..." + descendant)
    require(compare.get("status") in ("ahead", "identical") and
            compare.get("merge_base_commit", {}).get("sha") == ancestor, "REVIEWED_AUTHORITY_ANCESTOR")
    return compare


def pinned_file(repo, path, ref, expected_blob):
    obj = gh(repo_path(repo) + "/contents/" + quote(path, safe="/") + "?ref=" + ref)
    require(obj.get("type") == "file" and obj.get("encoding") == "base64"
            and obj.get("sha") == expected_blob, "OWNING_REVIEWED_BLOB")
    data = base64.b64decode(obj["content"])
    require(hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
            == expected_blob, "OWNING_ACTUAL_BLOB_BYTES")
    return data


def verify_d01_adopted_case(q, release):
    # The owning project has formally adopted this exact alternative *identity*
    # proof in merged #68/#69. The prior PR API 403 remains a denial, never retried.
    # It is not a generic fallback, a fabricated PR response, or a privilege change.
    require_d01_exact(q)
    repo = q["repository"]
    base = repo_path(repo)
    require(current(GOV) == q["gov"] and current(repo) == q["owning"], "LIVE_AUTHORITY_DRIFT")
    require_ancestor(GOV, GOV_ADOPTION, q["gov"])
    require_ancestor(repo, D01_ADOPTION, q["owning"])
    for path in ("docs/authority/CURRENT.md", "docs/authority/ACCEPTANCE_MATRIX.md"):
        require("S03_PAGES_EXECUTION_ADOPTED=YES" in text_file(repo, path, q["owning"]).splitlines(),
                "D01_OWNING_MARKER")
    metadata = gh(base)
    tag = gh(base + "/git/ref/tags/v" + q["version"])
    source = gh(base + "/git/commits/" + q["source"])
    reviewed = gh(base + "/git/commits/" + D01_REVIEWED)
    compare = require_ancestor(repo, q["source"], q["owning"])
    name = verify_release_metadata(q, metadata, tag, source, release)
    proof = ROOT / "owning-entry"
    proof.mkdir(mode=0o700, parents=True, exist_ok=False)
    entry = proof / "entry.json"
    verifier = proof / "checkS03PagesEntry.mjs"
    witness = proof / "witness.json"
    entry.write_bytes(pinned_file(repo, D01_ENTRY, q["owning"], D01_ENTRY_BLOB))
    verifier.write_bytes(pinned_file(repo, D01_VERIFIER, q["owning"], D01_VERIFIER_BLOB))
    witness.write_text(json.dumps(dict(repo=metadata, tag=tag, source=source,
                                     reviewed=reviewed, compare=compare, release=release)))
    for path in (entry, verifier, witness):
        path.chmod(0o600)
    env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "TMPDIR") if k in os.environ}
    result = command("D01_OWNING_EXACT_MERGE_GRAPH", ["node", str(verifier), str(entry), str(witness)],
                     cwd=proof, env=env)
    require(result.strip() == b"D01_S03_EXACT_SOURCE_RELEASE_AND_MERGE_GRAPH=PASS;PR_API=DENIED_403;PROVIDER_WRITE=NO",
            "OWNING_VERIFIER_RECEIPT")
    require(current(GOV) == q["gov"] and current(repo) == q["owning"], "AUTHORITY_ADVANCED")
    print("D01_EXACT_OWNING_GRAPH=PASS;PR_API=DENIED_403;PROVIDER_WRITE=NO")
    return name


def prove_d01_identity():
    # Deliberately no Owner request, private package download, public artifact,
    # production environment or provider action. Test only newly wired exact gate.
    q = {**D01_EXACT, "gov": current(GOV), "owning": current(D01_EXACT["repository"])}
    release = gh(repo_path(q["repository"]) + "/releases/tags/v0.8.4")
    verify_d01_adopted_case(q, release)


def web01_fixed_marker(q):
    if q.get("shared_manual") is True:
        require(q.get("target")=="W01_APP" and q.get("fixed_kind")=="sync","SHARED_MANUAL_MODE")
        return "S03_PAGES_SHARED_MAIN=YES"
    require(q.get("fixed_kind") in ("probe","deploy","sync"), "WEB01_FIXED_MODE")
    if q.get("delivery_mode") == "retained-static":
        require(q.get("target") in WEB01_SITES and q["fixed_kind"] in ("probe","deploy"),
                "WEB01_DIRECT_STATIC_MODE")
        return "S03_PAGES_SHARED_MAIN=YES"
    else:
        prefix = "S03_FIXED_PAGES_CONTROL="
    return prefix + q["control"] + ":" + q["fixed_tree"]


def recheck_web01_adoption(q):
    require(q.get("target") in WEB01_SITES, "WEB01_SITE_MODE")
    marker = "S03_WEB01_SITE_ADOPTED=" + q["site_id"] + ":" + q["pages_project"]
    gov = text_file(GOV, site_config(q["target"])["gov_policy"], q["gov"])
    owning = text_file(q["repository"], "docs/authority/CURRENT.md", q["owning"])
    acceptance = text_file(q["repository"], "docs/authority/ACCEPTANCE_MATRIX.md", q["owning"])
    documents = (gov, owning, acceptance)
    require(all(marker in doc.splitlines() for doc in documents), "WEB01_SITE_ADOPTION_REQUIRED")
    direct = q.get("delivery_mode") == "retained-static" or q.get("shared_manual") is True
    control_marker = web01_fixed_marker(q)
    prefix = control_marker.split("=",1)[0] + "="
    require(all([line for line in doc.splitlines() if line.startswith(prefix)]
                == [control_marker] for doc in documents), "WEB01_EXCLUSIVE_FIXED_CONTROL")
    if direct:
        if site_config(q["target"])["profile"] == "catalog":
            require(all("S03_WEB01_APP_SHARED_MANUAL=YES" in doc.splitlines() for doc in documents),
                    "APP_RETAINED_SYNC_NOT_ADOPTED")
        template_writer = "S03_WEB01_TEMPLATE_WRITER=" + q["site_id"] + ":shared-main"
        require(all(template_writer in doc.splitlines() for doc in documents),"SHARED_TEMPLATE_WRITER_NOT_ADOPTED")
        if site_config(q["target"])["profile"] != "catalog":
            require(all("S03_WEB01_WRITER_ACTIVE="+q["site_id"] not in doc.splitlines() for doc in documents),
                    "LEGACY_SITE_WRITER_NOT_RETIRED")
    if q["fixed_kind"] in ("deploy","sync"):
        identity = "S03_WEB01_PROJECT=" + q["site_id"] + ":" + q["project_sha256"]
        writer = ("S03_WEB01_TEMPLATE_WRITER=" + q["site_id"] + ":shared-main" if direct else
                  "S03_WEB01_WRITER_ACTIVE=" + q["site_id"])
        require(all(identity in doc.splitlines() and writer in doc.splitlines() for doc in documents),
                "WEB01_PROVIDER_AND_WRITER_ADOPTION")
        rows = [line for line in owning.splitlines() if re.fullmatch(r"S03_WEB01_ONLINE_VERIFIER=[a-f0-9]{40}", line)]
        require(len(rows) == 1 and rows[0] in gov.splitlines() and rows[0] in acceptance.splitlines(),
                "WEB01_ONLINE_VERIFIER_ADOPTION")
        pinned_file(q["repository"], site_config(q["target"])["verifier"], q["owning"], rows[0].split("=")[1])
        if q["target"] == "W01_APP":
            from scripts.pages_fixed_control import LEGACY_SOURCE
            require(not any(line.startswith("S03_FIXED_PAGES_CONTROL="+LEGACY_SOURCE+":")
                            for doc in documents for line in doc.splitlines()), "WEB01_LEGACY_CONTROL_STILL_ADOPTED")


def require_legacy_w01_writer(documents):
    # Once any live authority starts the App cutover, old mutable W01 entrypoints
    # stop before obtaining deployment bytes. The historical fixed tag stays frozen.
    require(not any("S03_WEB01_WRITER_ACTIVE=app" in doc.splitlines() for doc in documents),
            "WEB01_APP_WRITER_CUTOVER")


def recheck_authority():
    q = request()
    repo = q["repository"]
    base = repo_path(repo)
    require(current(GOV) == q["gov"] and current(repo) == q["owning"], "LIVE_AUTHORITY_DRIFT")
    root = text_file(GOV, "CURRENT.md", q["gov"])
    require("D01/W01 长期受控 S03 Pages 执行路径" in root, "GOV_PAGES_NOT_EFFECTIVE")
    policy = site_config(q["target"])["gov_policy"] if q["target"] in WEB01_SITES else ("projects/current/P09_VF_UI/02_CURRENT.md" if q["target"] == "D01" else "projects/current/P10_VF_App/02_CURRENT.md")
    gov_policy = text_file(GOV, policy, q["gov"])
    require(("S03_PAGES_SHARED_MAIN=YES" in gov_policy.splitlines()) if q.get("delivery_mode")=="retained-static" else ("S03 controlled Pages" in gov_policy), "GOV_PROJECT_PAGES")
    owning_documents = [text_file(repo, path, q["owning"]) for path in
                        ("docs/authority/CURRENT.md", "docs/authority/ACCEPTANCE_MATRIX.md")]
    for document in owning_documents:
        require("S03_PAGES_EXECUTION_ADOPTED=YES" in document.splitlines(), "OWNING_PAGES_NOT_EFFECTIVE")
    if q["target"] == "W01":
        require_legacy_w01_writer([gov_policy, *owning_documents])
    if q["target"] == "W01" or q["target"] in WEB01_SITES:
        if q["target"] in WEB01_SITES:
            recheck_web01_adoption(q)
        require("S03_PAGES_WRITER_ACTIVE=YES" in
                text_file(repo, "docs/authority/CURRENT.md", q["owning"]).splitlines(), "W01_WRITER_NOT_SWITCHED")
        native = site_config(q["target"])["native_workflow"] if q["target"] in WEB01_SITES else "sync.yml"
        if native is not None:
            require(gh(base + "/actions/workflows/" + native).get("state") == "disabled_manually",
                    "W01_NATIVE_WRITER_NOT_DISABLED")
            for status in ("queued", "in_progress", "waiting", "pending", "requested"):
                require(gh(base + "/actions/workflows/" + native + "/runs?" +
                           urlencode({"status": status, "per_page": 1})).get("total_count") == 0,
                        "W01_NATIVE_WRITER_ACTIVE")
    require(current(GOV) == q["gov"] and current(repo) == q["owning"], "AUTHORITY_ADVANCED")
    print("LIVE_EXACT_GOV_AND_OWNING=PASS")


def retained_original(q,private):
    """Exact retained original, used by deploy and already-canonical APP sync."""
    repo=q["repository"]
    base=repo_path(repo)
    require(q.get("delivery_mode")=="retained-static" and q["target"] in WEB01_SITES,
            "RETAINED_MODE")
    require_ancestor(repo,q["source"],q["owning"])
    source = gh(base + "/git/commits/" + q["source"])
    require(source.get("sha") == q["source"] and source.get("tree", {}).get("sha") == q["tree"],
            "DIRECT_STATIC_SOURCE_TREE")
    hold = gh(base + "/commits/" + q["hold"])
    parents = hold.get("parents") or []
    require(hold.get("sha") == q["hold"] and len(parents) == 1
            and parents[0].get("sha") == q["source"], "DIRECT_STATIC_HOLD_PARENT")
    directory = site_config(q["target"])["hold_prefix"] + "_" + q["site_id"].upper() + "_" + q["version"].replace(".", "") + "_ORIGINALS"
    names = {q["asset_name"], "RELEASE_PROVENANCE.json", "SHA256SUMS", "site-manifest.json"}
    for name in names:
        data = raw_file(repo, directory + "/" + name, q["hold"])
        (private / name).write_bytes(data)
        (private / name).chmod(0o600)
    archive = private / q["asset_name"]
    require(archive.stat().st_size == int(q["bytes"])
            and digest(archive.read_bytes()) == q["sha256"], "DIRECT_STATIC_ORIGINAL_BYTES")
    provenance = json.loads((private / "RELEASE_PROVENANCE.json").read_text())
    require(provenance.get("schema") == "vf.web.formal-source/1"
            and provenance.get("status") == "formal-eligible-not-issued"
            and provenance.get("release_id") is None and provenance.get("asset_id") is None
            and all(provenance.get(k) == v for k, v in {
                "site_id": q["site_id"], "repository_id": q["repository_id"],
                "source": q["source"], "tree": q["tree"], "version": q["version"],
                "asset_name": q["asset_name"], "asset_bytes": int(q["bytes"]),
                "asset_sha256": q["sha256"], "pages_project": q["pages_project"]}.items()),
            "DIRECT_STATIC_PROVENANCE")


def prepare_download():
    recheck_authority()
    q = request()
    repo = q["repository"]
    base = repo_path(repo)
    cmp = gh(base + "/compare/" + q["source"] + "..." + q["owning"])
    require(cmp.get("status") in ("ahead", "identical") and
            cmp.get("merge_base_commit", {}).get("sha") == q["source"], "SOURCE_NOT_MAIN_ANCESTOR")
    private = ROOT / "release"
    private.mkdir(mode=0o700)

    if q.get("delivery_mode") == "retained-static":
        require(q["target"] in WEB01_SITES and q["action"] == "deploy", "DIRECT_STATIC_MODE")
        retained_original(q,private)
        (ROOT / "release-name").write_text(q["asset_name"])
        print("RETAINED_STATIC_ORIGINAL_BYTES=PASS")
    else:
        tag = web01_site_binding(q["target"], q["version"])["tag"] if q["target"] in WEB01_SITES else "v" + q["version"]
        release = gh(base + "/releases/tags/" + tag)
        if q["target"] == "D01" and (not q.get("fixed_kind") or all(q.get(k) == v for k,v in D01_EXACT.items())):
            name = verify_d01_adopted_case(q, release)
        else:
            name = verify_release(q, gh(base), gh(base + "/git/ref/tags/" + tag),
                                  gh(base + "/git/commits/" + q["source"]), release,
                                  gh(base + "/pulls/" + q["pr"]))
        names = {name, "RELEASE_PROVENANCE.json", "SHA256SUMS"}
        if q["target"] == "D01":
            names.add("vf-ui-registry-v" + q["version"] + ".zip")
        if q["target"] in WEB01_SITES:
            names.add("site-manifest.json")
        args = ["gh", "release", "download", tag, "--repo", base.removeprefix("repos/"), "--dir", str(private)]
        for n in sorted(names):
            args.extend(["--pattern", n])
        command("ORIGINAL_DOWNLOAD", args)
        require({p.name for p in private.iterdir()} == names, "PRIVATE_ASSET_INVENTORY")
        for n in names:
            rows = [a for a in release["assets"] if a.get("name") == n and a.get("state") == "uploaded"]
            data = (private / n).read_bytes()
            require(len(rows) == 1 and rows[0].get("size") == len(data)
                    and rows[0].get("digest") == "sha256:" + digest(data), "REMOTE_ASSET_BYTES")
        (ROOT / "release-metadata.json").write_text(json.dumps(release))
        (ROOT / "release-name").write_text(name)
        print("FORMAL_RELEASE_AND_ORIGINAL_REMOTE_BYTES=PASS")
    require(current(GOV) == q["gov"] and current(repo) == q["owning"], "AUTHORITY_ADVANCED")


def write_files(root, files):
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    for n, data in files.items():
        path = root / n
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as f:
            f.write(data)


def verify_d01_public_files(verifier, site, files):
    # node -e has no script filename. Supply a fixed adapter argv[1] so that
    # the issued module's CLI guard cannot mistake import for direct execution.
    js = r'''
import {pathToFileURL} from "node:url";
try {
  const m = await import(pathToFileURL(process.argv[2]));
  console.log(JSON.stringify(m.publicFiles(process.argv[3])));
} catch (e) {
  const codes = new Map([
    ["public site symlink rejected", "SYMLINK"],
    ["unexpected public directory", "DIRECTORY"],
    ["unexpected public file", "PATH"],
    ["potential credential in approved public file", "CREDENTIAL"],
    ["incomplete compiled public site", "INVENTORY"]
  ]);
  console.error(codes.get(e?.message) || "MODULE_OR_IO");
  process.exitCode = 1;
}
'''
    env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "TMPDIR") if k in os.environ}
    proc = subprocess.run(["node", "--input-type=module", "-e", js, "--",
                           "vf-public-files-adapter", str(verifier), str(site)],
                          env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if proc.returncode:
        allowed = {b"SYMLINK", b"DIRECTORY", b"PATH", b"CREDENTIAL", b"INVENTORY", b"MODULE_OR_IO"}
        code = proc.stderr.strip()
        print("D01_OWNING_PUBLIC_FILES_DENIED:" + (code.decode() if code in allowed else "UNCLASSIFIED_EXIT"))
        deny("D01_OWNING_PUBLIC_FILES_FAILED")
    try:
        actual = json.loads(proc.stdout)
    except (ValueError, UnicodeError):
        deny("D01_OWNING_PUBLIC_FILES_OUTPUT")
    require(isinstance(actual, list) and all(isinstance(n, str) for n in actual)
            and actual == sorted(files), "D01_OWNING_PUBLIC_FILES_INVENTORY")
    print("D01_OWNING_PUBLIC_FILES=PASS;FILES=" + str(len(actual)))


def verify_web01_owning_receipt(q, source, receipt):
    # Owning schema + its reviewed build registry must agree with the
    # independent trusted target map. No credentials in this process.
    env = {k:os.environ[k] for k in ("PATH","HOME","LANG","TMPDIR") if k in os.environ}
    code = ("import json,sys;sys.path.insert(0,'scripts');from site_policy import site_by_id;"
            "from site_lifecycle import validate_receipt;s=site_by_id(sys.argv[1]);"
            "assert s['pages_project']==sys.argv[2] and s['tag_prefix']==sys.argv[1]+'-v';"
            "assert s['sync_policy']==sys.argv[3];validate_receipt(s,json.load(open(sys.argv[4])));"
            "assert s['source_dir']==sys.argv[5] and s['custom_domain']==sys.argv[6];"
            "print('WEB01_OWNING_CONTRACT=PASS')")
    row = site_config(q["target"])
    result = command("WEB01_OWNING_CONTRACT",[sys.executable,"-B","-c",code,q["site_id"],q["pages_project"],
                     row["sync_policy"] if q.get("delivery_mode")=="retained-static" else ("hourly-reviewed-catalog" if q["site_id"]=="app" else "release-only"),str(receipt),row["source_dir"],row["custom_domain"]],cwd=source,env=env)
    require(result.strip()==b"WEB01_OWNING_CONTRACT=PASS","WEB01_OWNING_RECEIPT_PROOF")


def prepare_stage(source):
    q = request()
    head = command("SOURCE_HEAD", ["git", "-C", str(source), "rev-parse", "HEAD"]).decode().strip()
    if q.get("delivery_mode") == "retained-static":
        require(head == q["owning"], "OWNING_CURRENT_IDENTITY")
    else:
        require(head == q["source"]
                and command("SOURCE_TREE", ["git", "-C", str(source), "rev-parse", "HEAD^{tree}"]).decode().strip() == q["tree"],
                "OWNING_SOURCE_IDENTITY")
    archive = ROOT / "release" / (ROOT / "release-name").read_text()
    files = checked_site(q, archive)
    if q["target"] == "D01":
        owning_site = ROOT / "owning-site"
        command("D01_OWNING_BUNDLE", [sys.executable, "-B", str(source / "scripts/verifyPagesBundle.py"),
                "--release-dir", str(ROOT / "release"), "--site-dir", str(owning_site), "--version", q["version"],
                "--source-commit", q["source"], "--source-tree", q["tree"]])
        verify_d01_public_files(source / "scripts/verifyPagesAccess.mjs", owning_site, files)
        require({p.relative_to(owning_site).as_posix(): p.read_bytes()
                 for p in owning_site.rglob("*") if p.is_file()} == files, "D01_OWNING_BYTES")
    elif q["target"] in WEB01_SITES:
        private = ROOT / "release"
        runtime_receipt = verify_web01_original_sidecars(q, files, private)
        receipt_path = ROOT / "web01-runtime-receipt.json"
        with receipt_path.open("x") as stream:
            json.dump(runtime_receipt, stream, sort_keys=True)
        receipt_path.chmod(0o600)
        verify_web01_owning_receipt(q,source,receipt_path)
        if q["target"] == "W01_APP":
            env = {k:os.environ[k] for k in ("PATH","HOME","LANG","TMPDIR") if k in os.environ}
            command("WEB01_APP_PUBLIC_PROJECTION", [sys.executable,"-B","-c",
                "import json,sys,zipfile;sys.path.insert(0,'src/sync');from projection_policy import validate;validate(json.loads(zipfile.ZipFile(sys.argv[1]).read('catalog.json')))",str(archive)],
                cwd=source,env=env)
    else:
        command("W01_ISSUED_TEMPLATE", [sys.executable, "-B", "src/sync/issued_template.py",
                str(ROOT / "release-metadata.json"), str(archive)], cwd=source)
        provenance = json.loads((ROOT / "release/RELEASE_PROVENANCE.json").read_text())
        require(all(provenance.get(k) == v for k, v in
                    {"source": q["source"], "tree": q["tree"], "version": q["version"],
                     "bytes": int(q["bytes"]), "sha256": q["sha256"]}.items()), "W01_PROVENANCE")
        command("W01_PUBLIC_PROJECTION", [sys.executable, "-B", "-c",
                "import json,sys,zipfile;sys.path.insert(0,'src/sync');from projection_policy import validate;validate(json.loads(zipfile.ZipFile(sys.argv[1]).read('catalog.json')))", str(archive)],
                cwd=source)
    handoff = ROOT / "handoff"
    write_files(handoff / "site", files)
    manifest = handoff_manifest(q, files)
    raw = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    (handoff / "manifest.json").write_bytes(raw)
    manifest_sha = digest(raw)
    verify_handoff(q, handoff / "site", manifest, manifest_sha)
    put_output("manifest_sha", manifest_sha)
    print("OWNING_PUBLIC_DATA_HANDOFF_READY=PASS")


def check_handoff():
    q = request()
    handoff = ROOT / "handoff"
    require(set(p.name for p in handoff.iterdir()) == {"site", "manifest.json"}, "HANDOFF_INVENTORY")
    m = handoff / "manifest.json"
    require(m.is_file() and not m.is_symlink(), "HANDOFF_MANIFEST_FILE")
    count = verify_handoff(q, handoff / "site", json.loads(m.read_bytes()), os.environ["EXPECTED_MANIFEST"])
    print("ACTUAL_HANDOFF_BYTES=PASS;FILES=" + str(count))
    return q, handoff / "site"


def canonical(p):
    d = p.get("canonical_deployment") or {}
    meta = (d.get("deployment_trigger") or {}).get("metadata") or {}
    return d, meta


def verify_canonical(p, source):
    d, meta = canonical(p)
    require(d.get("environment") == "production" and (d.get("latest_stage") or {}).get("status") == "success"
            and d.get("is_skipped") is False and (d.get("deployment_trigger") or {}).get("type") == "ad_hoc"
            and meta.get("branch") == "main" and meta.get("commit_hash") == source,
            "PROVIDER_CANONICAL_SOURCE")
    deployment = d.get("id")
    require(isinstance(deployment, str) and re.fullmatch(r"[a-zA-Z0-9-]{1,80}", deployment), "DEPLOYMENT_ID")
    return deployment


def deploy(before_write=None):
    q, site = check_handoff()
    if q.get("delivery_mode") == "retained-static":
        require(q.get("target") in WEB01_SITES and q.get("fixed_kind") == "deploy"
                and before_write is not None, "DIRECT_STATIC_FIXED_ADMISSION_REQUIRED")
    account, token = os.environ.get("CLOUDFLARE_ACCOUNT_ID"), os.environ.get("CLOUDFLARE_API_TOKEN")
    target = q["target"]
    p = _read_project(target, account, token)
    marker = None
    if q.get("fixed_kind"):
        require(q["fixed_kind"] == "deploy" and type(q.get("fixed_comment")) is int and q["fixed_comment"] > 0, "FIXED_PROVIDER_REQUEST")
        marker = "VF-S03-FIXED-OWNER-" + str(q["fixed_comment"])
    deployment_inventory(target, account, token, allow_empty=True, reject_marker=marker)
    _, old = canonical(p)
    if target in WEB01_SITES:
        require(project_identity(p) == q["project_sha256"], "WEB01_PROVIDER_PROJECT_DRIFT")
        require(q["pages_project"] == WEB01_SITES[target][1], "WEB01_PROVIDER_TARGET")
        if q["action"] == "rollback":
            require(verify_canonical(p,q["from_source"]) == q["from_deployment"], "WEB01_ROLLBACK_BASELINE_CHANGED")
            deployment_inventory(target,account,token,expected_id=q["to_deployment"],
                                 expected_source=q["source"],reject_marker=marker)
        else:
            require(q["action"] == "deploy", "WEB01_UNKNOWN_ACTION")
    require(old.get("commit_hash") != q["source"], "ALREADY_CANONICAL")
    require(WRANGLER.is_file(), "LOCKED_WRANGLER_MISSING")
    work = ROOT / "provider-work"
    work.mkdir(mode=0o700)
    env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "TMPDIR") if k in os.environ}
    env.update({"CLOUDFLARE_ACCOUNT_ID": account, "CLOUDFLARE_API_TOKEN": token,
                "CI": "true", "WRANGLER_SEND_METRICS": "false"})
    if marker is not None:
        require(before_write is not None, "FIXED_FINAL_REQUEST_CHECK_REQUIRED")
        before_write()
    print("PROVIDER_WRITE_ATTEMPTED=YES", flush=True)
    try:
        command("WRANGLER_UPLOAD", [str(WRANGLER), "pages", "deploy", str(site),
                "--project-name=" + q["pages_project"], "--branch=main",
                "--commit-hash=" + q["source"], "--commit-message=" + (marker or "VF verified official static release")],
                cwd=work, env=env)
    except Exception:
        print("PROVIDER_WRITE_OUTCOME=UNKNOWN;NO_AUTOMATIC_RETRY_OR_ROLLBACK")
        try:
            observed = _read_project(target, account, token)
            _, metadata = canonical(observed)
            actual = metadata.get("commit_hash")
            print("PROVIDER_AFTER_FAILURE_SOURCE=" + (actual if isinstance(actual, str) and re.fullmatch(r"[a-f0-9]{40}", actual) else "UNKNOWN"))
        except Exception:
            print("PROVIDER_AFTER_FAILURE_SOURCE=NOT_PROVEN")
        raise
    print("PROVIDER_UPLOAD_RETURNED=SUCCESS")
    observed = _read_project(target, account, token)
    _, metadata = canonical(observed)
    actual = metadata.get("commit_hash")
    print("PROVIDER_AFTER_UPLOAD_SOURCE=" + (actual if isinstance(actual, str) and re.fullmatch(r"[a-f0-9]{40}", actual) else "UNKNOWN"))
    if target in WEB01_SITES:
        require(project_identity(observed) == q["project_sha256"], "WEB01_PROVIDER_PROJECT_DRIFT")
    deployment = verify_canonical(observed, q["source"])
    if marker is not None:
        require(metadata.get("commit_message") == marker, "PROVIDER_OWNER_MARKER_READBACK")
    hosts = deployment_inventory(target, account, token, expected_id=deployment)
    print("PROVIDER_CANONICAL_SOURCE=PASS;DEPLOYMENT=" + deployment + ";NATIVE_HOSTS=" + str(hosts))


def require_public_response(response, url, name, expected):
    """Keep the exact byte gate; emit only bounded public-file diagnostics."""
    status = response.status
    same_url = response.geturl() == url
    actual = response.read(len(expected) + 1)
    if status == 200 and same_url and actual == expected:
        return
    # Only on a failed comparison, finish the same response within the
    # existing retained bundle size bound. Never hash a truncated body as
    # if it were complete, print response text, or issue a second request.
    limit = 50_000_000
    actual_size, actual_sha = "UNKNOWN", "UNKNOWN"
    try:
        if len(actual) <= limit:
            actual += response.read(limit + 1 - len(actual))
            if len(actual) <= limit:
                actual_size, actual_sha = str(len(actual)), digest(actual)
    except (OSError, ValueError):
        pass
    cache = response.headers.get("CF-Cache-Status", "").upper()
    if cache not in ("HIT", "MISS", "BYPASS", "EXPIRED", "STALE", "DYNAMIC", "REVALIDATED", "UPDATING"):
        cache = "UNKNOWN"
    age = response.headers.get("Age", "")
    if not re.fullmatch(r"[0-9]{1,10}", age):
        age = "UNKNOWN"
    encoding = response.headers.get("Content-Encoding", "identity").lower()
    if encoding not in ("identity", "gzip", "br", "deflate", "zstd"):
        encoding = "UNKNOWN"
    print("PUBLIC_FILE_MISMATCH;FILE=" + quote(name, safe="/") +
          ";HTTP=" + str(status) + ";URL_EXACT=" + ("YES" if same_url else "NO") +
          ";EXPECTED_BYTES=" + str(len(expected)) + ";ACTUAL_BYTES=" + actual_size +
          ";EXPECTED_SHA256=" + digest(expected) + ";ACTUAL_SHA256=" + actual_sha +
          ";CF_CACHE=" + cache + ";AGE=" + age + ";ENCODING=" + encoding)
    deny("PUBLIC_FILE_BYTES")


def public_bytes():
    q, site = check_handoff()
    host = q["pages_project"] + ".pages.dev"
    transport = build_opener(NoRedirect())
    count = 0
    for p in sorted(site.rglob("*")):
        if not p.is_file():
            continue
        name = p.relative_to(site).as_posix()
        if name == "_headers" and (q["target"] == "W01" or q["target"] in WEB01_SITES):
            continue
        expected = p.read_bytes()
        url = "https://" + host + "/" + ("" if name == "index.html" else quote(name, safe="/"))
        with transport.open(Request(url, headers={"User-Agent": "VF-S03-Pages-Readback/1",
                            "Cache-Control": "no-cache"}), timeout=25) as response:
            require_public_response(response, url, name, expected)
            if name == "index.html":
                require(response.headers.get("X-Content-Type-Options", "").lower() == "nosniff", "PUBLIC_NOSNIFF")
                if q["target"] == "W01" or q["target"] in WEB01_SITES:
                    require("noindex" in response.headers.get("X-Robots-Tag", "").lower()
                            and "default-src 'self'" in response.headers.get("Content-Security-Policy", ""),
                            "W01_PUBLIC_SECURITY_HEADERS")
                else:
                    require(b"noindex" in expected.lower(), "D01_PUBLIC_NOINDEX")
        count += 1
    if q["target"] == "D01" and q["source"] == D01_EXACT["source"]:
        require(count == 148, "D01_EXACT_148_FILES")
    print("ANONYMOUS_HTTPS_EXACT_BYTES=PASS;FILES=" + str(count))


def require_web01_browser_receipt(result, site_id, host):
    """Consume the exact final receipt; tolerate only the reviewed Dev helper's
    three deterministic legacy progress records, never arbitrary stdout.
    The caller must already have required a successful verifier process exit.
    """
    expected = ("WEB01_ONLINE_BROWSER=PASS;SITE=" + site_id +
                ";HOST=" + host + ";VIEWPORTS=390,768,1440").encode()
    lines = result.strip().splitlines()
    # The exact adopted owning verifier emits a bounded public-only receipt.
    # Old verifiers can only pass exact bytes; no broad arbitrary stdout.
    details = None
    if len(lines) >= 2 and lines[-2].startswith(b"WEB01_READBACK_SECURITY="):
        details = lines.pop(-2)
        prefix = rb"WEB01_READBACK_SECURITY=PASS;PRODUCT_FUNCTION=PASS;ANALYTICS_RUNTIME="
        exact = re.fullmatch(prefix + rb"NOT_PRESENT;CONTENT=EXACT", details)
        blocked = re.fullmatch(prefix + rb"BLOCKED_BY_CSP;CONTENT=VERIFIED_ADDITION;EXPECTED_BYTES=([1-9][0-9]{0,7});ACTUAL_BYTES=([1-9][0-9]{0,7});EXPECTED_SHA256=([a-f0-9]{64});ACTUAL_SHA256=([a-f0-9]{64})", details)
        require(bool(exact) or (bool(blocked) and not host.endswith(".pages.dev")
                and 0 < int(blocked[2])-int(blocked[1]) <= 2048
                and blocked[3] != blocked[4]), "WEB01_ANALYTICS_RECEIPT")
    # Two exact reviewed owning progress formats: historical 12 modules
    # and v0.1.8 with the additional STO01 module (13). Never accept mixed
    # counts, unknown lines, or a missing final host/viewport receipt.
    reviewed_progress = [
        [("WEB01_DEV014_FIVE_DUTIES_REAL_BROWSER=PASS;WIDTH=" + str(width) +
          ";AREAS=2;VIEWS=10;THEMES=2;REAL_MODULES=" + str(modules) + ";EXPERIENCES=11").encode()
         for width in (390, 768, 1440)]
        for modules in (12, 13)
    ]
    require(lines == [expected] or
            (site_id == "dev" and any(lines == progress + [expected] for progress in reviewed_progress)),
            "WEB01_ONLINE_BROWSER_PROOF")
    if details is not None:
        print("WEB01_BROWSER_HOST="+host+";"+details.decode("ascii"))


def browser_readback(source):
    q, site = check_handoff()
    expected = q["source"] if q["target"] == "D01" else q["owning"]
    require(command("BROWSER_SOURCE", ["git", "-C", str(source), "rev-parse", "HEAD"]).decode().strip()
            == expected, "BROWSER_OWNING_IDENTITY")
    env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "TMPDIR") if k in os.environ}
    env["CI"] = "true"
    host = q["pages_project"] + ".pages.dev"
    if q["target"] == "D01":
        require(command("BROWSER_TREE", ["git", "-C", str(source), "rev-parse", "HEAD^{tree}"]).decode().strip()
                == q["tree"], "BROWSER_ISSUED_TREE")
        command("D01_BROWSER_DEPS", ["npm", "ci", "--no-audit", "--no-fund"], cwd=source, env=env)
        command("D01_CHROMIUM", ["npx", "--no-install", "playwright", "install", "--with-deps", "chromium"],
                cwd=source, env=env)
        env.update({"P09_LIVE_SITE": "https://" + host, "P09_VERIFIED_SITE_DIR": str(site),
                    "P09_ISSUED_REGISTRY": str(source / "registry.json")})
        command("D01_OWNING_LIVE_BROWSER", ["node", "scripts/verifyCuratedStaticSite.mjs"], cwd=source, env=env)
    elif q["target"] in WEB01_SITES:
        env["VF_WEB01_READBACK_HELPER"] = str(REPO_ROOT / "scripts/pages_web01_readback.mjs")
        command("WEB01_BROWSER_DEPS",["npm","ci","--ignore-scripts","--no-audit","--no-fund"],cwd=source,env=env)
        command("WEB01_CHROMIUM",["npx","--no-install","playwright","install","--with-deps","chromium"],cwd=source,env=env)
        hosts=[host]
        if q.get("delivery_mode")=="retained-static":
            hosts.append(site_config(q["target"])["custom_domain"])
        for checked_host in hosts:
            result = command("WEB01_ONLINE_BROWSER",["node",site_config(q["target"])["verifier"],q["site_id"],str(site),"--online","https://"+checked_host],cwd=source,env=env)
            require_web01_browser_receipt(result, q["site_id"], checked_host)
    else:
        command("W01_BROWSER_DEPS", ["npm", "install", "--no-save", "--package-lock=false",
                "--no-audit", "--no-fund", "playwright@1.65.1"], cwd=source, env=env)
        command("W01_CHROMIUM", ["npx", "--no-install", "playwright", "install", "--with-deps", "chromium"],
                cwd=source, env=env)
        env.update({"P10_PAGES_HOST": host, "NODE_PATH": str(source / "node_modules")})
        command("W01_OWNING_LIVE_BROWSER", ["node", ".github/scripts/p10-pages-smoke.cjs", "online"],
                cwd=source, env=env)
    print("OWNING_ONLINE_BROWSER=PASS")



if __name__ == "__main__":
    try:
        action = sys.argv[1]
        handlers = {"intake": intake, "probe-intake": probe_intake, "download": prepare_download,
                    "recheck-authority": recheck_authority, "prove-d01-identity": prove_d01_identity,
                    "stage": lambda: prepare_stage(Path(sys.argv[2]).resolve(strict=True)),
                    "handoff": check_handoff, "deploy": deploy, "public-bytes": public_bytes,
                    "browser": lambda: browser_readback(Path(sys.argv[2]).resolve(strict=True))}
        require(action in handlers, "BAD_RUNTIME_ACTION")
        handlers[action]()
    except Exception as error:
        # Never print raw exception data, request, account, token, private source or response.
        print("PAGES_RUNTIME_DENIED:" + type(error).__name__)
        sys.exit(1)
