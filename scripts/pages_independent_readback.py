"""Independent retained Pages readback. No deployment, provider credential,
arbitrary command or private artifact publication. Reuse the exact reviewed
owning browser and previously authorized public handoff, not the old request
as a new write authorization.
"""
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import zipfile
from scripts import pages_fixed_control as fixed
from scripts import pages_runtime as runtime
from scripts.pages_contract import (REPO, REPO_ID, OWNER, OWNER_ID, WEB01_SITES,
                                   require, owner, validate_event, verified_repository, site_config)

BASE = "repos/" + REPO
PREFIX = "VF-S03-PAGES-READBACK-V1"
HEX = r"[a-f0-9]{40}"
NUM = r"[1-9][0-9]{0,19}"
DIGEST = r"[a-f0-9]{64}"
ROOT = runtime.ROOT
VERIFIER = "tests/multisite.browser.mjs"
HELPER_PATHS = frozenset(("scripts/pages_runtime.py", "scripts/pages_web01_readback.mjs",
                          "tests/test_pages_analytics.mjs", "tests/test_pages_runtime.py"))


def parse(body):
    m = re.fullmatch(rf"{PREFIX} RUN=({NUM}) ARTIFACT=({NUM}) ARCHIVE_SHA256=({DIGEST})"
                     rf" DEPLOYMENT=([a-zA-Z0-9-]{{8,80}}) GOV=({HEX}) OWNING_BASE=({HEX})"
                     rf" OWNING=({HEX}) OWNING_TREE=({HEX}) VERIFIER=({HEX})"
                     rf" HELPER=({HEX}) HELPER_TREE=({HEX}) HELPER_PR=(0|{NUM})"
                     rf" PROOF=({NUM}) CONTROL=({HEX})", body) if isinstance(body,str) else None
    require(m is not None,"READBACK_REQUEST")
    return dict(zip(("run","artifact","archive_sha256","deployment","gov","owning_base",
                     "owning","owning_tree","verifier","helper","helper_tree","helper_pr",
                     "proof","control"),m.groups()))


def commit(repo, source, tree):
    row=runtime.gh("repos/"+repo+"/git/commits/"+source)
    require(row.get("sha")==source and row.get("tree",{}).get("sha")==tree,"READBACK_TREE")


def jobs(run):
    row=runtime.gh(BASE+"/actions/runs/"+str(run)+"/attempts/1/jobs?per_page=100")
    require(type(row.get("total_count")) is int and
            row["total_count"]==len(row.get("jobs",[]))<=100,"READBACK_JOBS")
    return row["jobs"]


def successful_job(rows, name, step):
    found=[j for j in rows if j.get("name")==name]
    require(len(found)==1 and found[0].get("conclusion")=="success" and
            any(s.get("name")==step and s.get("conclusion")=="success"
                for s in found[0].get("steps",[])),"READBACK_PRIOR_STEP")
    return found[0]


def verify_canonical_log(raw, deployment):
    # Actual gh run view output (50824172612) labels the historical
    # provider step UNKNOWN STEP. Bind the proof to its exact command
    # group and ordered output instead of trusting the presentation label.
    # previous() independently binds the successful named job/step metadata.
    step = b"Exact approved Direct Upload and canonical Provider readback"
    labels = (step, b"UNKNOWN STEP")
    command_group = b"##[group]Run python3 -B -m scripts.pages_fixed_control deploy"
    marker = b"PROVIDER_CANONICAL_SOURCE=PASS;DEPLOYMENT="
    expected = marker + deployment.encode("ascii") + b";NATIVE_HOSTS="
    records = []
    bom_proof_lines = 0
    # The GitHub CLI prefixes each step-log line with job and step names.
    # A UTF-8 BOM may precede the first timestamp of a step log. Normalize
    # only that exact serialization position; no generic whitespace/ANSI
    # stripping, arbitrary job label, or unparsed marker is allowed.
    # Reject an unparsed occurrence of the canonical success marker, including
    # command echoes and other jobs. Never choose just one matching deployment.
    for line in raw.splitlines():
        m = re.fullmatch(rb"deploy\t([^\t]+)\t(?:\xef\xbb\xbf)?"
                         rb"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z) (.*)", line)
        if m is None:
            require(marker not in line and command_group not in line,
                    "READBACK_CANONICAL_PROOF_UNPARSED_MARKER")
            continue
        if line.split(b"\t", 2)[2].startswith(b"\xef\xbb\xbf") and (
                m[3] == command_group or marker in m[3]):
            bom_proof_lines += 1
        records.append(m.groups())
    starts = [i for i, (_, _, body) in enumerate(records) if body == command_group]
    proofs = [i for i, (_, _, body) in enumerate(records) if marker in body]
    require(len(starts) == 1, "READBACK_CANONICAL_PROOF_COMMAND_GROUP_COUNT")
    require(len(proofs) == 1, "READBACK_CANONICAL_PROOF_SUCCESS_MARKER_COUNT")
    start, proof = starts[0], proofs[0]
    end = next((i for i in range(start + 1, len(records))
                if records[i][2].startswith(b"##[group]")), None)
    require(end is not None, "READBACK_CANONICAL_PROOF_NEXT_GROUP")
    require(start < proof < end, "READBACK_CANONICAL_PROOF_GROUP_BOUNDARY")
    require(all(label in labels for label, _, _ in records[start:proof+1]),
            "READBACK_CANONICAL_PROOF_STEP_LABEL")
    require(re.fullmatch(re.escape(expected) + rb"[1-9][0-9]*", records[proof][2]),
            "READBACK_CANONICAL_PROOF_DEPLOYMENT_MARKER")
    # GitHub's group encloses command setup; actual stdout follows endgroup.
    # Require the exact rehash and write-attempt records before canonical
    # success, all within the same command's output and before the next group.
    body = [row[2] for row in records[start+1:proof]]
    closed = [i for i,v in enumerate(body) if v == b"##[endgroup]"]
    rehashed = [i for i,v in enumerate(body) if re.fullmatch(
        rb"ACTUAL_HANDOFF_BYTES=PASS;FILES=[1-9][0-9]*", v)]
    written = [i for i,v in enumerate(body) if v == b"PROVIDER_WRITE_ATTEMPTED=YES"]
    require(len(closed) == 1, "READBACK_CANONICAL_PROOF_ENDGROUP_COUNT")
    require(len(rehashed) == 1, "READBACK_CANONICAL_PROOF_REHASH_COUNT")
    require(len(written) == 1, "READBACK_CANONICAL_PROOF_WRITE_COUNT")
    require(closed[0] < rehashed[0] < written[0], "READBACK_CANONICAL_PROOF_MARKER_ORDER")
    try:
        stamps = [datetime.fromisoformat(row[1].decode("ascii").replace("Z","+00:00"))
                  for row in records[start:proof+1]]
    except (ValueError, UnicodeError):
        raise ValueError("READBACK_CANONICAL_PROOF_TIMESTAMP_FORMAT") from None
    require(all(a <= b for a,b in zip(stamps, stamps[1:])),
            "READBACK_CANONICAL_PROOF_TIMESTAMP_ORDER")
    print("READBACK_CANONICAL_LOG_FORMAT=" +
          ("CLI_UTF8_BOM" if bom_proof_lines else "CLI_TIMESTAMP"))


def prior_log(rid, dep, deployment):
    # Select the documented job-log reader before any request. Same repository,
    # same Actions read credential, exact historical successful attempt/job.
    # No fallback or retry on a failed read, no raw output or credential logs.
    require(type(dep.get("id")) is int and dep["id"]>0,"READBACK_PRIOR_JOB_ID")
    env={k:v for k,v in os.environ.items() if k not in
         ("CLOUDFLARE_ACCOUNT_ID","CLOUDFLARE_API_TOKEN","GH_DEBUG","GH_FORCE_TTY")}
    env.update(GH_PROMPT_DISABLED="1",NO_COLOR="1")
    raw=runtime.command("READBACK_PRIOR_LOG",["gh","run","view",str(rid),
                        "--repo",REPO,"--attempt","1","--job",str(dep["id"]),"--log"],env=env)
    verify_canonical_log(raw, deployment)
    print("READBACK_PRIOR_CANONICAL_LOG=PASS;RUN="+str(rid)+";JOB="+str(dep["id"]))


def previous(req):
    rid=int(req["run"])
    run=runtime.gh(BASE+"/actions/runs/"+str(rid))
    m=re.fullmatch(fixed.PREFIX+r" deploy ([A-Z][A-Z0-9_]{2,39}) comment-("+NUM+r")",
                   run.get("display_title",""))
    require(m is not None and m[1] in WEB01_SITES and run.get("status")=="completed",
            "READBACK_PRIOR_RUN")
    fixed.run_identity(run,rid,"workflow_dispatch","main",run["display_title"],
                       fixed.BOT,fixed.BOT_ID,run["head_sha"])
    c=runtime.gh(BASE+"/issues/comments/"+m[2])
    require(c.get("id")==int(m[2]) and owner(c.get("user")) and
            c.get("author_association")=="OWNER" and c.get("created_at")==c.get("updated_at")
            and c.get("issue_url")=="https://api.github.com/"+BASE+"/issues/"+str(fixed.PR),
            "READBACK_PRIOR_COMMENT")
    kind,q=fixed.parse(c.get("body"))
    require(kind=="deploy" and q.get("delivery_mode")=="retained-static"
            and q["target"]==m[1] and q["control"]==run["head_sha"],"READBACK_PRIOR_REQUEST")
    rows=jobs(rid)
    successful_job(rows,"prepare","Clear private sources, original ZIPs and temporary evidence")
    dep=successful_job(rows,"deploy","Exact approved Direct Upload and canonical Provider readback")
    prior_log(rid,dep,req["deployment"])
    return q


def check_helper(req):
    commit(REPO,req["helper"],req["helper_tree"])
    run=runtime.gh(BASE+"/actions/runs/"+req["proof"])
    require(run.get("id")==int(req["proof"]) and run.get("head_sha")==req["helper"]
            and run.get("repository",{}).get("id")==REPO_ID
            and run.get("path","").split("@")[0]==".github/workflows/pages-security-gate.yml"
            and run.get("status")=="completed" and run.get("conclusion")=="success"
            and run.get("run_attempt")==1,"READBACK_HELPER_PROOF")
    successful_job(jobs(req["proof"]),runtime.SECURITY_CHECK,
                   "Check Pages reserved environment and entire workflow estate")
    if req["helper_pr"]=="0":
        require(req["helper"]==req["control"] and run.get("event")=="push","READBACK_HELPER_MAIN")
    else:
        pr=runtime.gh(BASE+"/pulls/"+req["helper_pr"])
        require(run.get("event")=="pull_request" and pr.get("state")=="open"
                and not pr.get("draft") and owner(pr.get("user"))
                and pr.get("head",{}).get("sha")==req["helper"]
                and pr.get("head",{}).get("repo",{}).get("id")==REPO_ID
                and pr.get("base",{}).get("repo",{}).get("id")==REPO_ID
                and pr.get("base",{}).get("ref")=="main","READBACK_HELPER_PR")
        cmp=runtime.gh(BASE+"/compare/"+req["control"]+"..."+req["helper"])
        files=cmp.get("files")
        require(isinstance(files,list) and 0<len(files)<=len(HELPER_PATHS)
                and all(f.get("filename") in HELPER_PATHS and f.get("status") in ("added","modified")
                        for f in files),"READBACK_HELPER_DIFF")


def stage(q,req):
    row=runtime.gh(BASE+"/actions/runs/"+req["run"]+"/artifacts?per_page=100")
    require(type(row.get("total_count")) is int and
            row["total_count"]==len(row.get("artifacts",[]))<=100,"READBACK_ARTIFACT_INVENTORY")
    found=[a for a in row["artifacts"] if a.get("id")==int(req["artifact"])]
    require(len(found)==1,"READBACK_ARTIFACT")
    a=found[0]
    require(a.get("name")=="verified-public-pages-data-"+req["run"] and a.get("expired") is False
            and a.get("digest")=="sha256:"+req["archive_sha256"]
            and a.get("workflow_run",{}).get("id")==int(req["run"])
            and a.get("workflow_run",{}).get("head_sha")==q["control"]
            and a.get("workflow_run",{}).get("repository_id")==REPO_ID
            and type(a.get("size_in_bytes")) is int and 0<a["size_in_bytes"]<=50_000_000,
            "READBACK_ARTIFACT_IDENTITY")
    raw=runtime.command("READBACK_ARCHIVE",["gh","api","--method","GET",
                         BASE+"/actions/artifacts/"+req["artifact"]+"/zip"])
    require(len(raw)==a["size_in_bytes"] and hashlib.sha256(raw).hexdigest()==req["archive_sha256"],
            "READBACK_ARCHIVE_BYTES")
    ROOT.mkdir(mode=0o700)
    dest=ROOT/"handoff"
    dest.mkdir(mode=0o700)
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        entries=z.infolist()
        require(0<len(entries)<=5500 and len({x.filename for x in entries})==len(entries)
                and sum(x.file_size for x in entries)<=50_000_000,"READBACK_ARCHIVE_LIMIT")
        for x in entries:
            name=x.filename.rstrip("/")
            require(name and all(part not in ("",".","..") for part in name.split("/"))
                    and "\\" not in name and (name=="manifest.json" or name=="site" or name.startswith("site/"))
                    and stat.S_IFMT(x.external_attr>>16) in (0,stat.S_IFREG,stat.S_IFDIR),"READBACK_ARCHIVE_PATH")
            path=dest/name
            if x.is_dir():
                require(name!="manifest.json","READBACK_ARCHIVE_PATH")
                path.mkdir(parents=True,exist_ok=True)
            else:
                path.parent.mkdir(parents=True,exist_ok=True)
                with path.open("xb") as f:f.write(z.read(x))
    require(set(p.name for p in dest.iterdir())=={"site","manifest.json"},"READBACK_HANDOFF")
    manifest=json.loads((dest/"manifest.json").read_bytes())
    digest=runtime.digest(json.dumps(manifest,sort_keys=True,separators=(",",":")).encode())
    count=runtime.verify_handoff(q,dest/"site",manifest,digest)
    q["owning"]=req["owning"]
    (ROOT/"request.json").write_text(json.dumps(q))
    (ROOT/"readback.json").write_text(json.dumps(req))
    (ROOT/"manifest-sha").write_text(digest)
    print("READBACK_PRIOR_CANONICAL_AND_HANDOFF=PASS;FILES="+str(count))


def admit():
    e=fixed.context("issue_comment","refs/heads/main",OWNER)
    event=json.loads(Path(e["GITHUB_EVENT_PATH"]).read_text())
    comment=event.get("comment",{})
    require(type(comment.get("id")) is int and comment["id"]>0,"READBACK_COMMENT")
    live=runtime.gh(BASE+"/issues/comments/"+str(comment["id"]))
    branch=runtime.gh(BASE+"/branches/main")
    runtime.require_branch(branch,e["GITHUB_SHA"])
    req=validate_event(event,{"repository":REPO,"repository_id":REPO_ID,
                 "event_name":"issue_comment","ref":"refs/heads/main","run_attempt":1,
                 "actor":OWNER,"triggering_actor":OWNER,"sha":e["GITHUB_SHA"],
                 "live_main":branch["commit"]["sha"]},live,datetime.now(timezone.utc),fixed.PR,parser=parse)
    require(live.get("issue_url")=="https://api.github.com/"+BASE+"/issues/"+str(fixed.PR),
            "READBACK_COMMENT_PR")
    rid=int(e["GITHUB_RUN_ID"])
    title=fixed.router_title(comment["id"])
    fixed.run_identity(runtime.gh(BASE+"/actions/runs/"+str(rid)),rid,"issue_comment","main",
                       title,OWNER,OWNER_ID,e["GITHUB_SHA"])
    inv=fixed.inventory("issue_comment",comment["created_at"])
    require(inv.get("total_count")==len(inv.get("workflow_runs",[])),"READBACK_RUN_INVENTORY")
    fixed.unique(inv,rid,title)
    fixed.shared_control_identity(req["control"])
    check_helper(req)
    stage(previous(req),req)
    for k in ("owning","helper"):
        runtime.put_output(k,req[k])
    print("READBACK_OWNER_EXACT=PASS;PROVIDER_WRITE=NO")


def private_identity():
    req=json.loads((ROOT/"readback.json").read_text())
    q=json.loads((ROOT/"request.json").read_text())
    require(runtime.gh("repos/llhzx2018/gov-doc/branches/main")["commit"]["sha"]==req["gov"],
            "READBACK_GOV_DRIFT")
    rule=runtime.text_file("llhzx2018/gov-doc","projects/current/P10_VF_App/02_CURRENT.md",req["gov"])
    require("CSP_ENFORCED" in rule and "BLOCKED_BY_CSP" in rule
            and "S03_PAGES_SHARED_MAIN=YES" in rule,"READBACK_GOV_SCOPE")
    repo=q["repository"]
    require(verified_repository(q["target"],runtime.gh("repos/"+repo))==repo,
            "READBACK_OWNING_REPO")
    require(runtime.gh("repos/"+repo+"/branches/main")["commit"]["sha"]==req["owning_base"],
            "READBACK_OWNING_DRIFT")
    current=runtime.text_file(repo,"docs/authority/CURRENT.md",req["owning_base"])
    require("S03_PAGES_SHARED_MAIN=YES" in current,"READBACK_OWNING_ADOPTION")
    commit(repo,req["owning"],req["owning_tree"])
    cmp=runtime.gh("repos/"+repo+"/compare/"+req["owning_base"]+"..."+req["owning"])
    require(cmp.get("status") in ("ahead","identical") and
            cmp.get("merge_base_commit",{}).get("sha")==req["owning_base"]
            and isinstance(cmp.get("files"),list)
            and all(f.get("filename")==VERIFIER and f.get("status")=="modified" for f in cmp["files"]),
            "READBACK_OWNING_VERIFIER_ONLY")
    if req["owning"]!=req["owning_base"]:
        require(len(cmp["files"])==1,"READBACK_OWNING_VERIFIER_ONLY")
    else:
        require("S03_WEB01_ONLINE_VERIFIER="+req["verifier"] in current.splitlines(),"READBACK_ADOPTED_VERIFIER")
    runtime.pinned_file(repo,VERIFIER,req["owning"],req["verifier"])
    runtime.put_output("repository",repo)
    print("READBACK_PRIVATE_EXACT_VERIFIER=PASS")


def browser():
    req=json.loads((ROOT/"readback.json").read_text())
    q=json.loads((ROOT/"request.json").read_text())
    public=Path(".readback-public").resolve(strict=True)
    private=Path(".readback-owning").resolve(strict=True)
    env={k:os.environ[k] for k in ("PATH","HOME","LANG","TMPDIR","RUNNER_TEMP") if k in os.environ}
    env.update(CI="true",EXPECTED_MANIFEST=(ROOT/"manifest-sha").read_text(),
               GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL="/dev/null")
    for root,src,tree in ((public,req["helper"],req["helper_tree"]),
                          (private,req["owning"],req["owning_tree"])):
        def git(*args):
            return subprocess.check_output(["git","-C",str(root),*args],env=env,stderr=subprocess.DEVNULL).decode().strip()
        require(git("rev-parse","HEAD")==src and git("rev-parse","HEAD^{tree}")==tree
                and not git("status","--porcelain","--untracked-files=all"),"READBACK_CHECKOUT")
        if root==private:require(git("rev-parse","HEAD:"+VERIFIER)==req["verifier"],"READBACK_VERIFIER_BLOB")
    # Recheck the existing native-host byte gate before the owning browser.
    # This is the same strict read-only verifier as deployment, not another
    # write or a substitute for the exact dual-host browser receipts below.
    os.environ["EXPECTED_MANIFEST"]=env["EXPECTED_MANIFEST"]
    runtime.public_bytes()
    p=subprocess.run([sys.executable,"-B","-m","scripts.pages_runtime","browser",str(private)],
                     cwd=public,env=env,capture_output=True,timeout=1200)
    require(p.returncode==0,"READBACK_OWNING_BROWSER_FAILED")
    lines=p.stdout.decode("ascii").splitlines()
    hosts=(q["pages_project"]+".pages.dev",site_config(q["target"])["custom_domain"])
    require(lines[-1:]==["OWNING_ONLINE_BROWSER=PASS"] and len(lines)==4
            and re.fullmatch(r"ACTUAL_HANDOFF_BYTES=PASS;FILES=[1-9][0-9]*",lines[0]),
            "READBACK_RECEIPT")
    for host,line in zip(hosts,lines[1:3]):
        prefix="WEB01_BROWSER_HOST="+host+";WEB01_READBACK_SECURITY=PASS;PRODUCT_FUNCTION=PASS;ANALYTICS_RUNTIME="
        exact=prefix+"NOT_PRESENT;CONTENT=EXACT"
        added=re.fullmatch(re.escape(prefix)+r"BLOCKED_BY_CSP;CONTENT=VERIFIED_ADDITION;EXPECTED_BYTES=([1-9][0-9]*);ACTUAL_BYTES=([1-9][0-9]*);EXPECTED_SHA256=("+DIGEST+r");ACTUAL_SHA256=("+DIGEST+r")",line)
        require(line==exact or (not host.endswith(".pages.dev") and added
                and 0<int(added[2])-int(added[1])<=2048 and added[3]!=added[4]),"READBACK_HOST_PROOF")
        print(line)
    print("INDEPENDENT_ONLINE_READBACK=PASS;DEPLOYMENT="+req["deployment"]+
          ";VIEWPORTS=390,768,1440;PROVIDER_WRITE=NO;BUILD=NO")


if __name__=="__main__":
    try:
        require(len(sys.argv)==2 and sys.argv[1] in ("admit","private","browser"),"READBACK_ACTION")
        {"admit":admit,"private":private_identity,"browser":browser}[sys.argv[1]]()
    except Exception as exc:
        code=str(exc)
        print("READBACK_DENIED:"+(code if re.fullmatch(r"[A-Z0-9_]+",code) else type(exc).__name__))
        sys.exit(1)
