"""Fixed Pages control admission. Reuses existing release/staging/provider code.
Main routes public numeric identifiers only; the tag independently verifies live evidence.
No arbitrary refs, code, command or provider target. Adoption remains fail-closed.
"""
from datetime import datetime, timezone
import json
import os
import re
import sys
import subprocess
import time
from pathlib import Path
from urllib.parse import urlencode, urlsplit, parse_qs

from scripts import pages_runtime as runtime
from scripts.pages_contract import REPO, REPO_ID, OWNER, OWNER_ID, TARGETS, WEB01_SITES, owner, require, parse_request, parse_web01_fixed_request, parse_direct_static_request, web01_site_binding

TAG = "vf-pages-control-v5"
REF = "refs/tags/" + TAG
RULESET = "VF Pages production control lock v5"
V4_TAG = "vf-pages-control-v4"
V4_SOURCE = "ac6500c081b5f9e0764df6772452766e72873bc1"
V4_RULESET = "VF Pages production control lock v4"
PREVIOUS_TAG = "vf-pages-control-v3"
PREVIOUS_SOURCE = "fd6b6db00993ab596a42fe8a571b9bba1019fbb5"
PREVIOUS_RULESET = "VF Pages production control lock v3"
# Preserve the already protected v2 route. v3 is a separate WEB01 candidate,
# not a global cutover or a replacement of the historical control object.
LEGACY_TAG = "vf-pages-control-v2"
LEGACY_SOURCE = "2261ae09e61ab0cab5a47179674bdc1971ff4acc"
LEGACY_RULESET = "VF Pages production control lock v2"
V5_SOURCE = "904253491928586af9dc6b4fa7e06861fd65ab60"
MANUAL_TAG = "vf-pages-control-app-manual-v1"
MANUAL_REF = "refs/tags/" + MANUAL_TAG
MANUAL_RULESET = "VF Pages APP manual control lock v1"
MANUAL_WORKFLOW = "pages-app-sync.yml"
DIRECT_BRANCH = "main"
DIRECT_REF = "refs/heads/" + DIRECT_BRANCH
RULESETS = {TAG: RULESET, LEGACY_TAG: LEGACY_RULESET, PREVIOUS_TAG: PREVIOUS_RULESET, V4_TAG: V4_RULESET, MANUAL_TAG: MANUAL_RULESET}
WORKFLOW = "pages-fixed-control.yml"
PREFIX = "VF-S03-PAGES-FIXED-V1"
BOT, BOT_ID = "github-actions[bot]", 41898282
HEX = r"[0-9a-f]{40}"
PR = 4764
BASE = "repos/" + REPO

def parse(body):
    require(isinstance(body, str), "FIXED_REQUEST_SHAPE")
    if body.startswith(PREFIX + " TARGET="):
        match = re.fullmatch(r"(.+) PROBE=([1-9][0-9]{0,19})", body)
        require(match is not None, "FIXED_PROBE_RUN_REQUIRED")
        body = "VF-S03-PAGES-V1" + match[1][len(PREFIX):]
        if " HOLD=" in body:
            q = parse_direct_static_request(body)
        else:
            q = (parse_web01_fixed_request(body) if body.startswith(tuple("VF-S03-PAGES-V1 TARGET=" + t + " " for t in WEB01_SITES)) else parse_request(body))
        q["probe_run"] = int(match[2])
        return "deploy", q
    direct = re.fullmatch(rf"{PREFIX} STATIC-PROBE TARGET=([A-Z][A-Z0-9_]{{2,39}}) GOV=({HEX}) OWNING=({HEX}) CONTROL=({HEX})", body)
    if direct:
        b = web01_site_binding(direct[1], "0.0.0")
        q = dict(zip(("gov","owning","control"), direct.groups()[1:]))
        q.update({k:b[k] for k in ("target","site_id","repository","repository_id","pages_project")})
        q["delivery_mode"] = "retained-static"
        return "probe", q
    m = re.fullmatch(rf"{PREFIX} (ADMIT|PROBE|SYNC) TARGET=(D01|W01|W01_APP|W01_DEV) GOV=({HEX}) OWNING=({HEX}) CONTROL=({HEX})", body)
    require(m is not None, "FIXED_REQUEST")
    q = dict(zip(("target", "gov", "owning", "control"), m.groups()[1:]))
    require(q["target"] != "D01", "DEV01_PUBLIC_PAGES_RETIRED")
    if q["target"] in WEB01_SITES:
        b = web01_site_binding(q["target"], "0.0.0")
        q.update({k:b[k] for k in ("site_id","repository","repository_id","pages_project")})
    else:
        q.update(zip(("repository", "repository_id", "pages_project"), TARGETS[q["target"]]))
    require(m[1] != "SYNC" or q["target"] in ("W01","W01_APP"), "HOURLY_TARGET")
    return m[1].lower(), q

def fresh(comment, now):
    require(owner(comment.get("user")) and comment.get("author_association") == "OWNER", "OWNER_COMMENT")
    require(type(comment.get("id")) is int and comment["id"] > 0, "COMMENT_ID")
    require(comment.get("issue_url") == "https://api.github.com/" + BASE + "/issues/" + str(PR), "OWNER_REQUEST_PR")
    require(isinstance(comment.get("created_at"), str) and comment["created_at"] == comment.get("updated_at"), "EDITED_OR_REVOKED")
    try:
        age = (now - datetime.fromisoformat(comment["created_at"].replace("Z","+00:00"))).total_seconds()
    except (TypeError, ValueError, AttributeError):
        raise ValueError("STALE") from None
    require(0 <= age <= 3600, "STALE")
    return parse(comment.get("body"))

def selected_tag(q):
    require(q.get("target") != "D01", "DEV01_PUBLIC_PAGES_RETIRED")
    # Explicit exact control identity selects a single allowlisted version.
    # Never try the other tag after a failed permission or identity check.
    require((q.get("target") in TARGETS or q.get("target") in WEB01_SITES) and isinstance(q.get("control"), str)
            and re.fullmatch(HEX, q["control"]), "FIXED_CONTROL_SELECTION")
    if q.get("delivery_mode") == "retained-static":
        require(q["target"] in WEB01_SITES and q["control"] not in
                (LEGACY_SOURCE, PREVIOUS_SOURCE, V4_SOURCE, V5_SOURCE), "DIRECT_STATIC_CONTROL")
        return DIRECT_BRANCH
    if q["control"] == LEGACY_SOURCE:
        require(q["target"] in TARGETS, "LEGACY_CONTROL_TARGET")
        return LEGACY_TAG
    if q["control"] == PREVIOUS_SOURCE:
        require(q["target"] == "W01" or q["target"] in WEB01_SITES, "FIXED_CONTROL_TARGET")
        return PREVIOUS_TAG
    if q["control"] == V4_SOURCE:
        require(q["target"] in WEB01_SITES, "FIXED_CONTROL_TARGET")
        return V4_TAG
    require(q["target"] in WEB01_SITES, "FIXED_CONTROL_TARGET")
    return TAG


def stable_ruleset(rule, tag=TAG):
    require(tag in RULESETS, "FIXED_CONTROL_TAG")
    require(rule.get("name") == RULESETS[tag] and rule.get("target") == "tag" and
            rule.get("source_type") == "Repository" and rule.get("source") == REPO and
            rule.get("enforcement") == "active", "FIXED_RULESET")
    refs = rule.get("conditions", {}).get("ref_name", {})
    require(refs.get("include") == ["refs/tags/" + tag] and refs.get("exclude") == [], "FIXED_RULESET_SCOPE")
    require({"creation","update","deletion"} <= {x.get("type") for x in rule.get("rules",[])}, "FIXED_RULESET_INCOMPLETE")
    # Non-admin reads may omit bypass list. Independent Owner/API configuration
    # proof and effective provider Environment tag-only restriction are mandatory.
    if "bypass_actors" in rule:
        require(rule["bypass_actors"] == [], "FIXED_RULESET_BYPASS")

def control_identity(sha, tag=TAG):
    require(tag in RULESETS, "FIXED_CONTROL_TAG")
    if tag == LEGACY_TAG:
        require(sha == LEGACY_SOURCE, "FIXED_LEGACY_SOURCE")
    if tag == PREVIOUS_TAG:
        require(sha == PREVIOUS_SOURCE, "FIXED_PREVIOUS_SOURCE")
    if tag == V4_TAG:
        require(sha == V4_SOURCE, "FIXED_V4_SOURCE")
    if tag == TAG:
        require(sha not in (LEGACY_SOURCE, PREVIOUS_SOURCE, V4_SOURCE), "FIXED_CONTROL_VERSION")
    branch = runtime.gh(BASE + "/branches/main")
    head = branch.get("commit", {}).get("sha")
    require(isinstance(head,str) and re.fullmatch(HEX,head), "MAIN_IDENTITY")
    runtime.require_branch(branch, head)
    runtime.require_ancestor(REPO, sha, head)
    ref = runtime.gh(BASE + "/git/ref/tags/" + tag)
    require(ref.get("ref") == "refs/tags/" + tag and ref.get("object",{}).get("type") == "commit" and
            ref["object"].get("sha") == sha, "FIXED_TAG_SOURCE")
    commit = runtime.gh(BASE + "/git/commits/" + sha)
    tree = commit.get("tree",{}).get("sha")
    require(commit.get("sha") == sha and isinstance(tree,str) and re.fullmatch(HEX,tree), "FIXED_TAG_TREE")
    rows = runtime.gh(BASE + "/rulesets?per_page=100")
    require(isinstance(rows,list) and len(rows)<100, "RULESET_INVENTORY")
    matches = [x for x in rows if x.get("name")==RULESETS[tag]]
    require(len(matches)==1 and type(matches[0].get("id")) is int, "FIXED_RULESET_MISSING")
    stable_ruleset(runtime.gh(BASE + "/rulesets/" + str(matches[0]["id"])), tag)
    return tree

def shared_control_identity(sha):
    """A new explicit protected-main contract, never a fallback from a denied tag.
    Provider Environment must admit the exact main branch independently.
    Each request remains bound to the current, reviewed, immutable commit.
    """
    branch = runtime.gh(BASE + "/branches/main")
    runtime.require_branch(branch, sha)
    commit = runtime.gh(BASE + "/git/commits/" + sha)
    tree = commit.get("tree",{}).get("sha")
    require(commit.get("sha") == sha and isinstance(tree,str) and re.fullmatch(HEX,tree),
            "SHARED_CONTROL_TREE")
    rows = runtime.gh(BASE + "/actions/workflows/pages-security-gate.yml/runs?" +
                      urlencode({"head_sha":sha,"event":"push","per_page":100}))
    require(type(rows.get("total_count")) is int and rows["total_count"] == len(rows.get("workflow_runs",[])) <= 100,
            "SHARED_CONTROL_CHECK_INVENTORY")
    matches = [r for r in rows["workflow_runs"] if r.get("head_sha")==sha and
               r.get("head_branch")=="main" and r.get("event")=="push" and
               r.get("status")=="completed" and r.get("conclusion")=="success" and
               r.get("repository",{}).get("id")==REPO_ID and r.get("run_attempt")==1]
    require(len(matches)==1,"SHARED_CONTROL_MAIN_SECURITY_REQUIRED")
    jobs = runtime.gh(BASE + "/actions/runs/" + str(matches[0]["id"]) + "/attempts/1/jobs?per_page=100")
    require(any(j.get("name")==runtime.SECURITY_CHECK and j.get("conclusion")=="success" and
                any(x.get("name")=="Check Pages reserved environment and entire workflow estate" and
                    x.get("conclusion")=="success" for x in j.get("steps",[]))
                for j in jobs.get("jobs",[])), "SHARED_CONTROL_MAIN_SECURITY_JOB")
    return tree

def selected_identity(q):
    tag = selected_tag(q)
    if tag == DIRECT_BRANCH:
        return shared_control_identity(q["control"])
    return control_identity(q["control"], tag)


def run_title(kind, target, comment):
    return PREFIX + " " + kind + " " + target + " comment-" + str(comment)

def router_title(comment):
    return PREFIX + " router-" + str(comment)

def run_identity(run, run_id, event, ref, title, actor, actor_id, control=None, workflow=WORKFLOW):
    sha = run.get("head_sha")
    require(type(run_id) is int and run_id>0 and run.get("id")==run_id and
            run.get("repository",{}).get("id")==REPO_ID and run.get("event")==event and
            run.get("head_branch")==ref and run.get("display_title")==title and run.get("run_attempt")==1 and
            run.get("actor",{}).get("id")==actor_id and run.get("actor",{}).get("login")==actor and
            run.get("triggering_actor",{}).get("id")==actor_id and run.get("triggering_actor",{}).get("login")==actor and
            run.get("path","").split("@")[0]==".github/workflows/"+workflow and
            isinstance(sha,str) and re.fullmatch(HEX,sha) and (control is None or sha==control), "FIXED_RUN_IDENTITY")

def unique(rows, run_id, title):
    require(type(rows.get("total_count")) is int and rows["total_count"]<=100 and
            isinstance(rows.get("workflow_runs"),list), "FIXED_RUN_INVENTORY")
    matched = [x for x in rows["workflow_runs"] if x.get("display_title")==title]
    require(len(matched)==1 and matched[0].get("id")==run_id and matched[0].get("run_attempt")==1, "FIXED_REPLAY")

def inventory(event, stamp):
    return runtime.gh(BASE+"/actions/workflows/"+WORKFLOW+"/runs?"+
                      urlencode({"event":event,"created":">="+stamp,"per_page":100}))

def context(event, ref, actor, workflow=WORKFLOW):
    e = os.environ
    require(e.get("GITHUB_REPOSITORY")==REPO and e.get("GITHUB_REPOSITORY_ID")==str(REPO_ID) and
            e.get("GITHUB_EVENT_NAME")==event and e.get("GITHUB_REF")==ref and
            e.get("GITHUB_ACTOR")==actor and e.get("GITHUB_TRIGGERING_ACTOR")==actor and
            e.get("GITHUB_RUN_ATTEMPT")=="1" and
            e.get("GITHUB_WORKFLOW_REF")==REPO+"/.github/workflows/"+workflow+"@"+ref and
            e.get("GITHUB_WORKFLOW_SHA")==e.get("GITHUB_SHA"), "FIXED_CONTEXT")
    require(runtime.command("FIXED_LOCAL",["git","rev-parse","HEAD"]).decode().strip()==e["GITHUB_SHA"], "FIXED_LOCAL_SOURCE")
    return e

def live_comment(id):
    require(type(id) is int and id>0,"COMMENT_ID")
    c=runtime.gh(BASE+"/issues/comments/"+str(id))
    require(c.get("id")==id,"COMMENT_ID")
    kind,q=fresh(c,datetime.now(timezone.utc))
    return c,kind,q

def schedule_title(run):
    return PREFIX+" hourly-router-"+str(run)

def schedule_age(row,now):
    stamp=row.get("created_at")
    require(isinstance(stamp,str),"HOURLY_ROUTER_TIME")
    try:
        age=(now-datetime.fromisoformat(stamp.replace("Z","+00:00"))).total_seconds()
    except (ValueError,TypeError,AttributeError):
        raise ValueError("HOURLY_ROUTER_TIME") from None
    require(0<=age<=3600,"HOURLY_STALE")
    return stamp

def dispatch_native(args):
    p=__import__("subprocess").run(["gh","api","--method","POST",BASE+"/actions/workflows/"+WORKFLOW+"/dispatches","--input","-"],
                                  input=json.dumps(args).encode(),stdout=__import__("subprocess").PIPE,
                                  stderr=__import__("subprocess").PIPE,check=False)
    require(p.returncode==0,"FIXED_DISPATCH_DENIED")
    print("FIXED_NATIVE_DISPATCH=ACCEPTED;PROVIDER_WRITE=NO")

def scheduled_control(current):
    lines = current.splitlines()
    legacy = "S03_W01_HOURLY_ROUTER_ACTIVE=YES" in lines
    candidates = [line for line in lines if line.startswith("S03_WEB01_APP_HOURLY_CONTROL=")]
    require(len(candidates) <= 1 and not (legacy and candidates), "HOURLY_DOUBLE_WRITER")
    if candidates:
        sha = candidates[0].split("=",1)[1]
        require(re.fullmatch(HEX,sha) is not None and sha != LEGACY_SOURCE,"HOURLY_CONTROL_IDENTITY")
        return "W01_APP",sha
    return ("W01",LEGACY_SOURCE) if legacy else (None,None)


def schedule_route():
    e=context("schedule","refs/heads/main",OWNER)
    # No provider or private credential in the scheduler. Activation marker is
    # only a router hint; the immutable child rechecks private live authority.
    target, control = scheduled_control((runtime.REPO_ROOT/"docs/authority/CURRENT.md").read_text())
    if target is None:
        print("W01_HOURLY_ROUTER=INACTIVE")
        return
    event=json.loads(Path(e["GITHUB_EVENT_PATH"]).read_text())
    require(event.get("schedule")=="23 * * * *","HOURLY_CRON")
    run=int(e["GITHUB_RUN_ID"])
    row=runtime.gh(BASE+"/actions/runs/"+str(run))
    run_identity(row,run,"schedule","main",schedule_title(run),OWNER,OWNER_ID,e["GITHUB_SHA"])
    schedule_age(row,datetime.now(timezone.utc))
    tag = selected_tag({"target":target,"control":control})
    control_identity(control,tag)
    no_active_writer()
    dispatch_native({"ref":tag,"inputs":{"comment_id":"0","router_run":str(run),"kind":"sync","target":target}})

# Queue operations cannot access private or provider credentials.
LEGACY_PROBE = ".github/workflows/pages-readonly-probe.yml"
LEGACY_DEPLOY = ".github/workflows/pages-owner-deploy.yml"
FIXED_WORKFLOW = ".github/workflows/" + WORKFLOW
QUEUE_PREFIX = "VF-S03-PAGES-QUEUE-V1"

def queue_candidate(run, jobs, comment, main, now):
    # Only legacy GET-only waiting jobs which cannot pass exact-main admission,
    # or nonmatching queued legacy deployment events with no started jobs.
    if not (run.get("repository",{}).get("id")==REPO_ID and run.get("event")=="issue_comment"
            and run.get("head_branch")=="main" and run.get("run_attempt")==1
            and owner(run.get("actor")) and owner(run.get("triggering_actor"))
            and type(run.get("id")) is int and run["id"]>0):
        return False
    title=run.get("display_title","")
    path=run.get("path","").split("@")[0]
    if not (owner(comment.get("user")) and comment.get("author_association")=="OWNER"
            and comment.get("issue_url")=="https://api.github.com/"+BASE+"/issues/"+str(PR)
            and type(comment.get("id")) is int):
        return False
    if path==LEGACY_PROBE:
        m=re.fullmatch(r"VF-S03-PAGES-READONLY-V1 (D01|W01) comment-([1-9][0-9]*)",title)
        if not m or int(m[2])!=comment["id"] or run.get("status")!="waiting" or len(jobs)!=1:
            return False
        j=jobs[0]
        if j.get("name")!="S03 Cloudflare GET-only" or j.get("status")!="waiting" or j.get("steps"):
            return False
        try:
            q=runtime.parse_probe(comment["body"])
            age=(now-datetime.fromisoformat(comment["created_at"].replace("Z","+00:00"))).total_seconds()
        except (ValueError,TypeError,KeyError,AttributeError):
            return False
        return q["target"]==m[1] and q["control"]==run.get("head_sha") and (q["control"]!=main or age>3600 or comment.get("created_at")!=comment.get("updated_at"))
    if path==LEGACY_DEPLOY:
        return (title=="VF-S03-PAGES-V1 comment-"+str(comment["id"])
                and run.get("status") in ("queued","pending","requested") and not jobs
                and isinstance(comment.get("body"),str)
                and not comment["body"].startswith("VF-S03-PAGES-V1 "))
    return False

def queue_cleanup(id):
    e=context("issue_comment","refs/heads/main",OWNER)
    event=json.loads(Path(e["GITHUB_EVENT_PATH"]).read_text())
    issue,c=event.get("issue",{}),event.get("comment",{})
    require(event.get("action")=="created" and owner(event.get("sender")) and issue.get("number")==PR
            and issue.get("state")=="closed" and issue.get("pull_request"),"QUEUE_EVENT")
    live=runtime.gh(BASE+"/issues/comments/"+str(c.get("id")))
    require(owner(c.get("user")) and owner(live.get("user")) and live.get("author_association")=="OWNER"
            and live.get("issue_url")=="https://api.github.com/"+BASE+"/issues/"+str(PR)
            and all(c.get(k)==live.get(k) for k in ("id","body","created_at","updated_at"))
            and live.get("created_at")==live.get("updated_at") and
            live.get("body")==QUEUE_PREFIX+" CANCEL="+str(id)+" CONTROL="+e["GITHUB_SHA"],"QUEUE_OWNER")
    require(0<=(datetime.now(timezone.utc)-datetime.fromisoformat(live["created_at"].replace("Z","+00:00"))).total_seconds()<=3600,"QUEUE_STALE")
    branch=runtime.gh(BASE+"/branches/main")
    runtime.require_branch(branch,e["GITHUB_SHA"])
    row=runtime.gh(BASE+"/actions/runs/"+str(id))
    require(row.get("id")==id,"QUEUE_RUN_ID")
    m=re.search(r" comment-([1-9][0-9]*)$",row.get("display_title",""))
    require(m is not None,"QUEUE_TITLE")
    comment=runtime.gh(BASE+"/issues/comments/"+m[1])
    jobs=runtime.gh(BASE+"/actions/runs/"+str(id)+"/attempts/1/jobs?per_page=100")
    require(jobs.get("total_count")==len(jobs.get("jobs",[]))<=100,"QUEUE_JOB_INVENTORY")
    require(queue_candidate(row,jobs["jobs"],comment,e["GITHUB_SHA"],datetime.now(timezone.utc)),"QUEUE_NOT_SAFE_TO_CANCEL")
    again=runtime.gh(BASE+"/actions/runs/"+str(id))
    require(again==row,"QUEUE_STATE_CHANGED")
    runtime.command("QUEUE_CANCEL",["gh","api","--method","POST",BASE+"/actions/runs/"+str(id)+"/cancel"])
    print("QUEUE_EXACT_CANCEL_ACCEPTED;RUN="+str(id)+";PROVIDER_WRITE=NO")

# Fixed owning workflow identities; classify only complete repository inventories.
WRITER_WORKFLOWS = {"pages-owner-deploy.yml": 443746074,
                    WORKFLOW: 443863594, MANUAL_WORKFLOW: 448541745}
WRITER_STATES = ("queued", "pending", "requested", "waiting", "in_progress")


def writer_get(path):
    # Only the fixed GET inventory endpoints are constructed by writer_rows.
    # Existing CLI auth and proxy inheritance; no Provider credentials.
    env = {k: v for k, v in os.environ.items()
           if k not in ("CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_API_TOKEN")}
    for attempt in (1, 2):
        try:
            p = subprocess.run(["gh", "api", "--method", "GET", "--include", path],
                               env=env, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, timeout=45, check=False)
        except subprocess.TimeoutExpired:
            raise ValueError("WRITER_INVENTORY_CLI_TIMEOUT") from None
        except OSError:
            raise ValueError("WRITER_INVENTORY_CLI_START") from None
        if p.returncode == 0:
            try:
                headers, body = re.split(rb"\r?\n\r?\n", p.stdout, maxsplit=1)
                require(re.match(rb"HTTP/\S+\s+200(?:\s|$)", headers) is not None,
                        "WRITER_INVENTORY_HTTP")
                links = re.findall(rb"(?mi)^Link:[ \t]*([^\r\n]+)", headers)
                require(len(links) <= 1, "WRITER_INVENTORY_LINK")
                return json.loads(body), links[0].decode("ascii") if links else ""
            except (ValueError, UnicodeError):
                raise ValueError("WRITER_INVENTORY_RESPONSE") from None
        status, kind = runtime.command_failure(p.stderr)
        timed_out = (status == "UNKNOWN" and kind == "TRANSPORT"
                     and re.search(rb"(?i)\bi/o timeout\b", p.stderr)
                     and not re.search(rb"(?i)\b(?:TLS|certificate)\b", p.stderr))
        print("WRITER_READ_DENIED;HTTP=" + status + ";KIND=" +
              ("NETWORK_TIMEOUT" if timed_out else kind) +
              ";ATTEMPT=" + str(attempt), flush=True)
        if timed_out and attempt == 1:
            time.sleep(90)
            continue
        raise ValueError("WRITER_INVENTORY_NETWORK_TIMEOUT" if timed_out else
                         "WRITER_INVENTORY_READ_FAILED")


def writer_next(link, endpoint, state, page):
    if not link:
        return False
    relations = {}
    for item in link.split(","):
        m = re.fullmatch(r'\s*<([^<>\s]+)>;\s*rel="(next|prev|first|last)"\s*', item)
        require(m is not None and m[2] not in relations, "WRITER_INVENTORY_LINK")
        relations[m[2]] = m[1]
    if "next" not in relations:
        return False
    u = urlsplit(relations["next"])
    alternate = "/repositories/" + str(REPO_ID) + endpoint[len(BASE):]
    require(u.scheme == "https" and u.netloc == "api.github.com" and
            u.path in ("/" + endpoint, alternate) and not u.fragment and
            parse_qs(u.query, keep_blank_values=True) ==
            {"status": [state], "per_page": ["100"], "page": [str(page + 1)]},
            "WRITER_INVENTORY_LINK_SCOPE")
    return True


def writer_rows(state, workflow=None):
    require(state in WRITER_STATES and
            (workflow is None or workflow in WRITER_WORKFLOWS), "WRITER_INVENTORY_SCOPE")
    endpoint = BASE + "/actions/runs" if workflow is None else (
        BASE + "/actions/workflows/" + str(WRITER_WORKFLOWS[workflow]) + "/runs")
    total, found = None, {}
    # GitHub filters are capped at 1,000 results. Follow only validated next
    # links; a short page is not final unless the server says so and the
    # complete unique count matches. Never treat missing rows as inactivity.
    scope = "REPOSITORY" if workflow is None else workflow
    for page in range(1, 11):
        print("WRITER_INVENTORY_READ;SCOPE=" + scope + ";STATE=" + state +
              ";PAGE=" + str(page), flush=True)
        rows, link = writer_get(endpoint + "?" + urlencode(
            {"status": state, "per_page": 100, "page": page}))
        require(isinstance(rows, dict) and type(rows.get("total_count")) is int and
                0 <= rows["total_count"] < 1000 and
                isinstance(rows.get("workflow_runs"), list), "WRITER_INVENTORY_FORMAT_OR_CAP")
        if total is None:
            total = rows["total_count"]
        require(rows["total_count"] == total, "WRITER_INVENTORY_STATE_CHANGED")
        items = rows["workflow_runs"]
        next_page = writer_next(link, endpoint, state, page)
        print("WRITER_INVENTORY_PAGE;SCOPE=" + scope + ";STATE=" + state +
              ";PAGE=" + str(page) + ";TOTAL=" + str(total) + ";ROWS=" +
              str(len(items)) + ";NEXT=" + ("YES" if next_page else "NO"), flush=True)
        require(len(items) <= min(100, total - len(found)) and
                (not next_page or bool(items)), "WRITER_INVENTORY_COUNT")
        for row in items:
            require(isinstance(row, dict) and type(row.get("id")) is int and row["id"] > 0
                    and isinstance(row.get("repository"), dict) and
                    row["repository"].get("id") == REPO_ID and
                    type(row.get("workflow_id")) is int and row["workflow_id"] > 0 and
                    isinstance(row.get("path"), str) and bool(row["path"]),
                    "WRITER_INVENTORY_IDENTITY")
            require(row.get("status") == state, "WRITER_INVENTORY_STATE_CHANGED")
            require(row["id"] not in found, "WRITER_INVENTORY_DUPLICATE")
            path = row["path"].split("@", 1)[0]
            for name, wid in WRITER_WORKFLOWS.items():
                require((row["workflow_id"] == wid) ==
                        (path == ".github/workflows/" + name), "WRITER_INVENTORY_WORKFLOW")
            if workflow is not None:
                require(row["workflow_id"] == WRITER_WORKFLOWS[workflow],
                        "WRITER_INVENTORY_WORKFLOW")
            found[row["id"]] = row
        if not next_page:
            require(len(found) == total, "WRITER_INVENTORY_COUNT")
            return found
        require(len(found) < total, "WRITER_INVENTORY_COUNT")
    raise ValueError("WRITER_INVENTORY_PAGINATION")


def writer_snapshot(scoped=False):
    found = {}
    for state in WRITER_STATES:
        for workflow in (tuple(WRITER_WORKFLOWS) if scoped else (None,)):
            rows = writer_rows(state, workflow)
            require(not (found.keys() & rows.keys()), "WRITER_INVENTORY_STATE_CHANGED")
            found.update(rows)
    relevant = {rid: row for rid, row in found.items()
                if row["workflow_id"] in WRITER_WORKFLOWS.values()}
    for row in relevant.values():
        require(all(isinstance(row.get(k), str) and bool(row[k])
                    for k in ("event", "head_branch", "display_title")) and
                all(isinstance(row.get(k), dict) and
                    type(row[k].get("id")) is int and row[k]["id"] > 0 and
                    isinstance(row[k].get("login"), str) and bool(row[k]["login"])
                    for k in ("actor", "triggering_actor")), "WRITER_INVENTORY_IDENTITY")
    return relevant


def writer_inventory():
    # Two complete scans catch observable writer changes; production mutex and
    # all downstream authorization checks remain necessary (not atomic snapshots).
    before, after = writer_snapshot(), writer_snapshot()
    require(before == after, "WRITER_INVENTORY_STATE_CHANGED")
    print("WRITER_INVENTORY_COMPLETE;WRITERS=" + str(len(after)), flush=True)
    return after


def writer_readonly_compare():
    # Independent old workflow-scoped denominator, only for read-only acceptance.
    # Do not dispatch, cancel, or infer Provider write authorization.
    actual = writer_inventory()
    expected = writer_snapshot(scoped=True)
    require(actual == expected, "WRITER_INVENTORY_STATE_CHANGED")
    print("WRITER_INVENTORY_LIVE_COMPARE=PASS;PROVIDER_WRITE=NO", flush=True)


def no_active_writer(manual_router_id=None):
    # Keep the existing writer classification and serialized production entry.
    for row in writer_inventory().values():
        workflow = next(name for name, wid in WRITER_WORKFLOWS.items()
                        if wid == row["workflow_id"])
        if workflow==MANUAL_WORKFLOW:
            if (row.get("event")=="workflow_dispatch" and row.get("head_branch")=="main"
                    and owner(row.get("actor")) and owner(row.get("triggering_actor"))
                    and row.get("id")!=manual_router_id):
                raise ValueError("PRODUCTION_WRITER_BUSY")
        elif workflow==WORKFLOW:
            # Close the new ingress/old ingress dispatch race. The old
            # fixed router already checks active manual ingress above.
            if manual_router_id is not None and row.get("head_branch")=="main" and owner(row.get("actor")):
                if row.get("event")=="schedule":
                    raise ValueError("PRODUCTION_WRITER_BUSY")
                if row.get("event")=="issue_comment":
                    title=re.fullmatch(re.escape(PREFIX)+r" router-([1-9][0-9]*)",row.get("display_title",""))
                    if title:
                        comment=runtime.gh(BASE+"/issues/comments/"+title[1])
                        body=comment.get("body")
                        if (isinstance(body,str) and
                                body.startswith((PREFIX+" SYNC ",PREFIX+" TARGET="))):
                            raise ValueError("PRODUCTION_WRITER_BUSY")
            if row.get("event")=="workflow_dispatch" and re.fullmatch(PREFIX+r" (?:deploy [A-Z][A-Z0-9_]{1,39} comment-|sync (?:W01|W01_APP) (?:comment-|schedule-|manual-))[1-9][0-9]*",row.get("display_title","")):
                raise ValueError("PRODUCTION_WRITER_BUSY")
        elif row.get("event")=="issue_comment":
            title=re.fullmatch(r"VF-S03-PAGES-V1 comment-([1-9][0-9]*)",row.get("display_title",""))
            if title:
                c=runtime.gh(BASE+"/issues/comments/"+title[1])
                if isinstance(c.get("body"),str) and c["body"].startswith("VF-S03-PAGES-V1 "):
                    raise ValueError("PRODUCTION_WRITER_BUSY")

def route():
    e=context("issue_comment","refs/heads/main",OWNER)
    event=json.loads(Path(e["GITHUB_EVENT_PATH"]).read_text())
    issue=event.get("issue",{})
    require(event.get("action")=="created" and owner(event.get("sender")) and issue.get("number")==PR and
            issue.get("state")=="closed" and issue.get("pull_request"),"OWNER_EVENT")
    comment=event.get("comment",{})
    match=re.fullmatch(QUEUE_PREFIX+r" CANCEL=([1-9][0-9]{0,19}) CONTROL=("+HEX+r")",comment.get("body",""))
    if match:
        require(match[2]==e["GITHUB_SHA"],"QUEUE_CONTROL")
        queue_cleanup(int(match[1]))
        return
    c,kind,q=live_comment(comment.get("id"))
    require(owner(comment.get("user")) and all(c.get(k)==comment.get(k) for k in
            ("id","body","created_at","updated_at","author_association","issue_url")),"LIVE_OWNER_DRIFT")
    id=c["id"]; run=int(e["GITHUB_RUN_ID"])
    router=runtime.gh(BASE+"/actions/runs/"+str(run))
    run_identity(router,run,"issue_comment","main",router_title(id),OWNER,OWNER_ID,e["GITHUB_SHA"])
    unique(inventory("issue_comment",c["created_at"]),run,router_title(id))
    require(q.get("delivery_mode") == "retained-static" and kind in ("probe","deploy"),
            "HISTORICAL_COMMENT_DEPLOYMENT_RETIRED")
    tag = selected_tag(q)
    selected_identity(q)
    # Child validates the independent live comment, run identity and protected tag
    # itself. Neither router outputs nor uploaded scripts convey authorization.
    args={"ref":tag,"inputs":{"comment_id":str(id),"router_run":str(run),"kind":kind,"target":q["target"]}}
    if kind in ("deploy","sync"):
        no_active_writer()
    dispatch_native(args)

def child():
    if os.environ.get("GITHUB_REF")==MANUAL_REF:
        from scripts.pages_app_manual import manual_child
        return manual_child()
    ref = os.environ.get("GITHUB_REF")
    require(ref in (REF, DIRECT_REF), "FIXED_CHILD_REF")
    tag = DIRECT_BRANCH if ref == DIRECT_REF else TAG
    e=context("workflow_dispatch",ref,BOT)
    inputs=json.loads(Path(e["GITHUB_EVENT_PATH"]).read_text()).get("inputs",{})
    require(set(inputs)=={"comment_id","router_run","kind","target"} and
            isinstance(inputs["router_run"],str) and re.fullmatch(r"[1-9][0-9]{0,19}",inputs["router_run"]) and
            isinstance(inputs["comment_id"],str) and re.fullmatch(r"0|[1-9][0-9]{0,19}",inputs["comment_id"]),
            "FIXED_DISPATCH_INPUT")
    id,router_id=int(inputs["comment_id"]),int(inputs["router_run"])
    if tag == DIRECT_BRANCH and id==0:
        from scripts.pages_app_manual import manual_child
        return manual_child(shared=True)
    if tag == DIRECT_BRANCH:
        require(id > 0 and inputs["target"] in WEB01_SITES and inputs["kind"] in ("probe","deploy"),
                "DIRECT_STATIC_CHILD_SCOPE")
    if id==0:
        require(inputs["kind"]=="sync" and inputs["target"] in ("W01","W01_APP"),"HOURLY_INPUT")
        target=inputs["target"]
        q={"target":target,"control":e["GITHUB_SHA"],"fixed_schedule":router_id}
        if target=="W01_APP":
            b=web01_site_binding(target,"0.0.0")
            q.update({k:b[k] for k in ("site_id","repository","repository_id","pages_project")})
        else:
            q.update(zip(("repository","repository_id","pages_project"),TARGETS["W01"]))
        tree=control_identity(q["control"])
        require(runtime.command("FIXED_LOCAL_TREE",["git","rev-parse","HEAD^{tree}"]).decode().strip()==tree,"FIXED_LOCAL_TREE")
        router=runtime.gh(BASE+"/actions/runs/"+str(router_id))
        run_identity(router,router_id,"schedule","main",schedule_title(router_id),OWNER,OWNER_ID)
        runtime.require_ancestor(REPO,q["control"],router["head_sha"])
        if target == "W01_APP":
            require(scheduled_control(runtime.text_file(REPO,"docs/authority/CURRENT.md",router["head_sha"])) == (target,q["control"]), "HOURLY_ROUTER_AUTHORITY")
        stamp=schedule_age(router,datetime.now(timezone.utc))
        run=int(e["GITHUB_RUN_ID"]); title=PREFIX+" sync "+target+" schedule-"+str(router_id)
        run_identity(runtime.gh(BASE+"/actions/runs/"+str(run)),run,"workflow_dispatch",TAG,title,BOT,BOT_ID,q["control"])
        unique(inventory("workflow_dispatch",stamp),run,title)
        return "sync",q,tree,id
    c,kind,q=live_comment(id)
    require(kind==inputs["kind"] and q["target"]==inputs["target"] and q["control"]==e["GITHUB_SHA"],"FIXED_REQUEST_BINDING")
    require(selected_tag(q) == tag, "FIXED_CONTROL_TARGET")
    tree=selected_identity(q)
    require(runtime.command("FIXED_LOCAL_TREE",["git","rev-parse","HEAD^{tree}"]).decode().strip()==tree,"FIXED_LOCAL_TREE")
    router=runtime.gh(BASE+"/actions/runs/"+str(router_id))
    run_identity(router,router_id,"issue_comment","main",router_title(id),OWNER,OWNER_ID)
    if tag == DIRECT_BRANCH:
        require(router["head_sha"] == q["control"],"SHARED_ROUTER_EXACT_MAIN")
    else:
        runtime.require_ancestor(REPO,q["control"],router["head_sha"])
    unique(inventory("issue_comment",c["created_at"]),router_id,router_title(id))
    run=int(e["GITHUB_RUN_ID"]); title=run_title(kind,q["target"],id)
    run_identity(runtime.gh(BASE+"/actions/runs/"+str(run)),run,"workflow_dispatch",tag,title,BOT,BOT_ID,q["control"])
    unique(inventory("workflow_dispatch",c["created_at"]),run,title)
    latest,mode,new=live_comment(id)
    require((mode,new)==(kind,q) and all(latest.get(k)==c.get(k) for k in ("id","body","created_at","updated_at")),"LIVE_OWNER_REVOKED")
    return kind,q,tree,id

def require_probe(q):
    id=q.get("probe_run")
    require(type(id) is int and id>0,"FIXED_PROBE_RUN_ID")
    row=runtime.gh(BASE+"/actions/runs/"+str(id))
    m=re.fullmatch(PREFIX+" probe "+q["target"]+r" comment-([1-9][0-9]*)",row.get("display_title",""))
    require(m is not None and row.get("status")=="completed" and row.get("conclusion")=="success","FIXED_PROBE_RESULT")
    run_identity(row,id,"workflow_dispatch",selected_tag(q),row["display_title"],BOT,BOT_ID,q["control"])
    jobs=runtime.gh(BASE+"/actions/runs/"+str(id)+"/attempts/1/jobs?per_page=100")
    matched=[x for x in jobs.get("jobs",[]) if x.get("name")=="Fixed control provider GET-only" and x.get("conclusion")=="success"]
    require(len(matched)==1 and all(any(s.get("name")==n and s.get("conclusion")=="success" for s in matched[0].get("steps",[]))
                                for n in ("Recheck live fixed Owner request","Only GET fixed Pages project")),"FIXED_CONTROL_PROVIDER_GET_REQUIRED")
    if q["target"] in WEB01_SITES:
        _, mode, prior = live_comment(int(m[1]))
        require(mode == "probe" and all(prior.get(k) == q[k] for k in
                    ("target", "gov", "owning", "control", "pages_project"))
                and prior.get("delivery_mode") == q.get("delivery_mode"),
                "WEB01_PROBE_AUTHORITY")
    print("FIXED_CONTROL_PROVIDER_GET=PASS;RUN="+str(id))

def intake():
    kind,q,tree,id=child()
    if kind=="deploy":
        require_probe(q)
    q.update({"fixed_tree":tree,"fixed_comment":id,"fixed_kind":kind})
    runtime.ROOT.mkdir(mode=0o700,parents=False,exist_ok=True)
    path=runtime.ROOT/"request.json"
    if path.exists():
        require(json.loads(path.read_text())==q,"FIXED_REQUEST_DRIFT")
    else:
        path.write_text(json.dumps(q,sort_keys=True));path.chmod(0o600)
    for key in ("target","repository"):
        runtime.put_output(key,q[key])
    if kind=="deploy":
        for key in ("source","tree","owning"):
            runtime.put_output(key,q[key])
        runtime.put_output("checkout_ref",q["owning"] if q.get("delivery_mode")=="retained-static" else q["source"])
    print("FIXED_OWNER_ADMISSION=PASS;MODE="+kind.upper())

def private_authority():
    q=runtime.request()
    require(q.get("fixed_kind") in ("probe","deploy"),"PRIVATE_AUTHORITY_MODE")
    require(runtime.current(runtime.GOV)==q["gov"] and runtime.current(q["repository"])==q["owning"],"FIXED_AUTHORITY_DRIFT")
    marker=(runtime.web01_fixed_marker(q) if q["target"] in WEB01_SITES else
            "S03_FIXED_PAGES_CONTROL="+q["control"]+":"+q["fixed_tree"])
    policy=runtime.site_config(q["target"])["gov_policy"] if q["target"] in WEB01_SITES else ("projects/current/P09_VF_UI/02_CURRENT.md" if q["target"]=="D01" else "projects/current/P10_VF_App/02_CURRENT.md")
    require(marker in runtime.text_file(runtime.GOV,policy,q["gov"]).splitlines(),"FIXED_GOV_ADOPTION_REQUIRED")
    for path in ("docs/authority/CURRENT.md","docs/authority/ACCEPTANCE_MATRIX.md"):
        require(marker in runtime.text_file(q["repository"],path,q["owning"]).splitlines(),"FIXED_OWNING_ADOPTION_REQUIRED")
    require(runtime.current(runtime.GOV)==q["gov"] and runtime.current(q["repository"])==q["owning"],"FIXED_AUTHORITY_ADVANCED")
    if q["target"] in WEB01_SITES:
        runtime.recheck_web01_adoption(q)
    if q["fixed_kind"]=="deploy":
        runtime.recheck_authority()
    print("FIXED_LIVE_AUTHORITY=PASS")

def download():
    private_authority()
    runtime.prepare_download()
    runtime.put_output("repository", runtime.canonical_repository(runtime.request()["repository"]))

def receipt():
    q=runtime.request()
    if q["fixed_kind"]=="sync":
        from scripts.pages_fixed_hourly import authority
        authority()
    else:
        require(q["fixed_kind"]=="deploy","FIXED_WRITE_AUTHORITY_MODE")
        private_authority()
    runtime.put_output("checked_at",str(int(datetime.now(timezone.utc).timestamp())))

def require_fresh_receipt(stamp,now):
    require(isinstance(stamp,str) and re.fullmatch(r"[1-9][0-9]{0,11}",stamp) is not None and
            0<=now-int(stamp)<=600,"FIXED_WRITE_AUTHORITY_STALE")

def recheck_before_write():
    q=runtime.request()
    kind,new,tree,id=child()
    require({**new,"fixed_tree":tree,"fixed_comment":id,"fixed_kind":kind}==q,"FIXED_PREWRITE_REQUEST_DRIFT")
    require_fresh_receipt(os.environ.get("AUTHORITY_CHECKED_AT"),int(datetime.now(timezone.utc).timestamp()))
    print("FIXED_FINAL_LIVE_REQUEST_AND_AUTHORITY_RECEIPT=PASS")

def deploy():
    require(runtime.request().get("fixed_kind")=="deploy","FIXED_DEPLOY_MODE")
    runtime.deploy(before_write=recheck_before_write)

if __name__=="__main__":
    try:
        handlers={"route":route,"schedule-route":schedule_route,"intake":intake,"authority":private_authority,"receipt":receipt,"download":download,
                  "deploy":deploy,"stage":lambda:runtime.prepare_stage(Path(sys.argv[2]).resolve(strict=True)),
                  "handoff":runtime.check_handoff,"public-bytes":runtime.public_bytes,
                  "browser":lambda:runtime.browser_readback(Path(sys.argv[2]).resolve(strict=True))}
        require(len(sys.argv)>=2 and sys.argv[1] in handlers,"FIXED_ACTION")
        handlers[sys.argv[1]]()
    except Exception as exc:
        label=str(exc)
        print("FIXED_PAGES_DENIED:"+(label if re.fullmatch(r"[A-Z0-9_]+",label) else type(exc).__name__))
        sys.exit(1)
