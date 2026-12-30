"""Prospective conditional release scope and independent native channel proof.
No private data leaves the existing private phase, and no channel writer.
"""
import datetime as dt
import json

from scripts import shared_private_publisher as p
from scripts.issued_channel_evidence import ROUTES, channel_owner, issued_metadata, manifest_identity, version_tuple

PROFILES = {
    "APP101": (tuple(map(int, p.APP101_RELEASE["version"].split("."))), p.APP101_RELEASE_FLOW.split("/")[-1],
               "Verify unactivated permanent channel candidate", p.APP101_PRODUCT_STEP),
    "APP102": ((1,21,1122), "app102-native-acceptance.yml",
               "Bind issued ZIP and unactivated permanent channel",
               "Build exact version and run native WordPress upgrade"),
    "APP103": ((1,25,107), "s01-static-modernization-contract.yml",
               "Bind issued original and unactivated channel or derive exact metadata",
               "Exact source, existing shared package and isolated WordPress diagnostics"),
}
NOTE = "\n\nVF-S03-PRIVATE-ISSUED-V1\n"
GO = "VF-S03-JOINT-GO-V1 "
INPUT = "VF-S03-JOINT-CHANNEL-V1 "
CANCEL = "VF-S03-JOINT-CANCEL-V1 "
SCOPES = ["FORMAL_RELEASE_GO", "CHANNEL_ACTIVATION_GO_CONDITIONAL"]
PUBLISH_STEPS = (
    "Bind fresh exact Owner request and reviewed protected main",
    "Read-only verify approved Private originals and owning identity",
    "Recheck live GOV and owning identity before issuance",
    "Recheck live Owner GO and trusted main immediately before write",
    "Existing isolated Publisher for exact approved original bytes",
    "Independently re-download all official remote assets read-only",
    "Always clean exact run-owned private staging",
)


def canonical(v):
    return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode("utf-8")


def supported(q):
    return (q.get("project") in PROFILES and q.get("action")=="issue"
            and p.wordpress_regular(q) and q["integrated_tree"]==q["tree"]
            and version_tuple(q["version"])[:2]==PROFILES[q["project"]][0][:2]
            and version_tuple(q["version"])>PROFILES[q["project"]][0]
            and set(q)=={"action","project","version","source","tree","integrated_source",
                         "integrated_tree","hold","hold_tree","gov","owning","control","assets","proofs"})


def binding_from_mark(q,mark):
    ticket=mark.get("request",{})
    if not ("private_ticket" in ticket and supported(q)):
        return None
    r=mark.get("private",{})
    p.need(r.get("request")==q and p.pos(r.get("comment")) and p.pos(mark.get("comment"))
           and p.match(r"[1-9][0-9]*",mark.get("run"))
           and ticket=={"action":"issue","project":q["project"],"control":q["control"],
                        "private_ticket":ticket["private_ticket"]}
           and p.match(r"[0-9a-f]{32}",ticket["private_ticket"]),"PRIVATE_JOINT_BINDING")
    return dict(ticket=ticket["private_ticket"],run=int(mark["run"]),
                publisher_comment=mark["comment"],private_comment=r["comment"],request_sha256=request_digest(q))


def receipt_notes(q,binding,rid,ids):
    p.need(supported(q) and p.pos(rid) and set(ids)==p.names(q["project"],q["version"])
           and all(p.pos(v) for v in ids.values()) and len(set(ids.values()))==len(ids),"PRIVATE_JOINT_RECEIPT")
    return p.release_notes(q)+NOTE+canonical(dict(binding=binding,release=rid,assets=ids)).decode()


def parse_receipt(body):
    p.need(isinstance(body,str) and body.count(NOTE)==1 and len(body.encode())<=32768,"PRIVATE_JOINT_RECEIPT")
    r=p.load(body.split(NOTE)[1])
    p.need(isinstance(r,dict) and set(r)=={"binding","release","assets"} and isinstance(r["binding"],dict)
           and set(r["binding"])=={"ticket","run","publisher_comment","private_comment","request_sha256"}
           and all(p.pos(r["binding"][k]) for k in ("run","publisher_comment","private_comment"))
           and p.match(r"[0-9a-f]{32}",r["binding"]["ticket"]) and p.match(p.DIGEST,r["binding"]["request_sha256"])
           and p.pos(r["release"]) and isinstance(r["assets"],dict),"PRIVATE_JOINT_RECEIPT")
    return r


def stamp(v):
    p.need(p.match(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z",v),"PRIVATE_JOINT_TIME")
    return dt.datetime.fromisoformat(v.replace("Z","+00:00"))


def owner_comment(row,repo,pr,cid):
    p.need(isinstance(row,dict) and p.pos(cid) and row.get("id")==cid
           and p.owner(row.get("user",{})) and row.get("author_association")=="OWNER"
           and row.get("created_at")==row.get("updated_at")
           and row.get("issue_url")=="https://api.github.com/repos/"+repo+"/issues/"+str(pr)
           and isinstance(row.get("body"),str),"PRIVATE_JOINT_OWNER")
    return stamp(row["created_at"])


def comment_record(api,repo,pr,rows,prefix):
    found=[r for r in rows if str(r.get("body","")).startswith(prefix)]
    p.need(len(found)==1 and p.pos(found[0].get("id")),"PRIVATE_JOINT_RECORD")
    row=p.get(api,repo,"/issues/comments/"+str(found[0]["id"]))
    owner_comment(row,repo,pr,found[0]["id"])
    p.need(all(row.get(k)==found[0].get(k) for k in ("id","body","created_at","updated_at","issue_url","author_association"))
           and len(row["body"].encode())<=4096,"PRIVATE_JOINT_RECORD")
    return row,p.load(row["body"][len(prefix):])


def assigned_fields(project):
    # Only server-assigned fields. issued_metadata independently binds the
    # extra IDs to the real FULL asset and the local atomic alias respectively.
    assigned = {"release_id", "asset_id", "released_at"}
    if project == "APP06":
        assigned.add("full_asset_id")
    if project == "APP07":
        assigned.add("release_asset_id")
    return assigned


def manifest_plan(m, project=None):
    assigned = assigned_fields(project)
    return p.sha(canonical({k: v for k, v in m.items() if k not in assigned}))


def request_digest(q, *, exact_body=None):
    # The existing staged client commits to the unmodified issue comment.
    # The private protocol commits to resolved JSON, never the public ticket.
    if exact_body is not None:
        return p.sha(exact_body.encode("utf-8"))
    return p.sha(canonical(q))


def require_w2_origins(prev, m):
    p.need(set(m["from_versions"]) == set(prev["from_versions"]) | {prev["target_version"]}
           and prev["schema_from"] == m.get("schema_from") == "2401",
           "PRIVATE_JOINT_CHANNEL_LINEAGE")


def validate_lineage(prev, m, *, retained_origins, request):
    old = prev["target_version"]
    prior = version_tuple(old)
    target = version_tuple(m["target_version"])
    sources = m.get("from_versions")
    allowed = prev.get("from_versions", []) if retained_origins else []
    p.need(isinstance(sources, list) and isinstance(allowed, list)
           and 1 <= len(sources) <= 32 and len(set(sources)) == len(sources)
           and old in sources and all(x == old or x in allowed for x in sources)
           and all(version_tuple(x) < target for x in sources)
           and target[:2] == prior[:2] and target[2] == prior[2]+1,
           "PRIVATE_JOINT_CHANNEL_LINEAGE")
    if p.app02_adjacent_merge(request):
        # W2 patches support every existing origin plus the current version.
        # The private ticket cannot authorize dropping a source or migrating data.
        p.need(retained_origins, "PRIVATE_JOINT_CHANNEL_LINEAGE")
        require_w2_origins(prev, m)


def staged_client(project, version):
    # Existing issued-client compatibility boundary, shared with the native verifier.
    return (project == "APP08" and p.match(r"0\.1\.[1-9][0-9]{0,5}",version)
            and int(version.rsplit(".",1)[-1]) >= 8)


def proof_route(q, *, private):
    """Select before dispatch. Never downgrade an applicable combined proof."""
    p.need(q.get("project") in ROUTES and q.get("action") == "issue"
           and not ({"reviewed_control", "resume_release_id", "resume_issue"} & q.keys())
           and q.get("integrated_tree", q["tree"]) == q["tree"], "PRIVATE_JOINT_PROFILE")
    if supported(q):
        p.need(private, "PRIVATE_JOINT_BINDING")
        return "joint-channel"
    if staged_client(q["project"], q["version"]):
        p.need(not private and "integrated_source" not in q, "APP08_JOINT_NORMAL_ISSUE")
        return "app08-issued-staged"
    return "joint-scope"


def prepare_scope(request_body, predecessor, plan, *, ticket_body=None):
    """Pure private preparation. No GO, expiry, network, action or mutation."""
    private = ticket_body is not None
    p.need(isinstance(predecessor, bytes)
           and isinstance(plan, dict), "PRIVATE_JOINT_RECORD")
    q = p.validate(request_body, private=private)
    project = q.get("project")
    route = proof_route(q, private=private)
    if private:
        ticket = p.public_input(ticket_body)
        p.need("private_ticket" in ticket and all(ticket[k] == q[k] for k in
               ("project","control","action")), "PRIVATE_JOINT_BINDING")
    previous = p.load(predecessor)
    path = ROUTES[project][0]
    manifest_identity(project, path, previous)
    p.need(not (assigned_fields(project) & plan.keys())
           and manifest_identity(project, path, plan) == (q["source"], q["tree"], q["version"]),
           "PRIVATE_JOINT_SCOPE")
    specs = p.assets(q)
    prefixes = ("asset", "full_asset") if "full_asset_id" in assigned_fields(project) else ("asset",)
    for prefix in prefixes:
        spec = specs[plan[prefix+"_name"]]
        p.need(plan.get(prefix+"_bytes") == spec["bytes"]
               and plan.get(prefix+"_sha256") == spec["sha256"], "PRIVATE_JOINT_BINDING")
    validate_lineage(previous, plan, retained_origins=route == "joint-scope", request=q)
    return {"route": route, "channel_owner": channel_owner(project), "path": path,
            "decision_inputs": dict(project=project, version=q["version"],
                publisher_request_sha256=request_digest(q, exact_body=request_body if route == "app08-issued-staged" else None),
                predecessor_blob=p.blob(predecessor), manifest_plan_sha256=manifest_plan(plan, project))}


def conditional_scope(a, project, old, m, created, now, *, prefix="PRIVATE_JOINT"):
    """Scope only. Never infer client success, write access or a release GO."""
    p.need(project in ROUTES and isinstance(a, dict) and set(a) == {
        "scopes", "project", "version", "publisher_request_sha256",
        "predecessor_blob", "manifest_plan_sha256", "expires_at"}
        and a["scopes"] == SCOPES and a["project"] == project
        and a["version"] == m["target_version"]
        and p.match(p.DIGEST, a["publisher_request_sha256"])
        and a["predecessor_blob"] == old and p.match(p.HEX, old)
        and a["manifest_plan_sha256"] == manifest_plan(m, project), prefix+"_SCOPE")
    expires = stamp(a["expires_at"])
    p.need(created <= now < expires and expires-created <= dt.timedelta(hours=24),
           prefix+"_EXPIRED")
    return expires


def owner_scope(a,q,old,m,created,now):
    expires = conditional_scope(a, q["project"], old, m, created, now)
    p.need(a["version"] == q["version"] and a["publisher_request_sha256"] == request_digest(q),
           "PRIVATE_JOINT_SCOPE")
    return expires


def successful_job(api,repo,rid,run_id,name,head,workflow,required,job_id=None):
    p.need(p.pos(run_id),"PRIVATE_JOINT_RUN")
    r=p.get(api,repo,"/actions/runs/"+str(run_id))
    p.need(r.get("id")==run_id and r.get("repository",{}).get("id")==rid and r.get("head_sha")==head
           and r.get("head_branch")=="main" and r.get("path","").split("@")[0]==".github/workflows/"+workflow
           and r.get("event")=="issue_comment" and r.get("run_attempt")==1 and r.get("status")=="completed"
           and r.get("conclusion")=="success" and p.owner(r.get("actor",{}))
           and p.owner(r.get("triggering_actor",{})),"PRIVATE_JOINT_RUN")
    j=p.get(api,repo,"/actions/runs/"+str(run_id)+"/attempts/1/jobs?per_page=100")
    rows=j.get("jobs",[])
    p.need(j.get("total_count")==len(rows)<=100,"PRIVATE_JOINT_JOB")
    found=[x for x in rows if x.get("name")==name]
    p.need(len(found)==1 and p.pos(found[0].get("id")) and (job_id is None or found[0]["id"]==job_id)
           and found[0].get("run_id")==run_id and found[0].get("status")=="completed"
           and found[0].get("conclusion")=="success","PRIVATE_JOINT_JOB")
    job=found[0]; steps=[]
    for n in required:
        f=[x for x in job.get("steps",[]) if x.get("name")==n]
        p.need(len(f)==1 and f[0].get("conclusion")=="success" and p.pos(f[0].get("number")),"PRIVATE_JOINT_STEP")
        steps.append(f[0])
    p.need([s["number"] for s in steps]==sorted({s["number"] for s in steps}),"PRIVATE_JOINT_STEP")
    return r,job,steps


def logs(api,repo,job):
    return p.app06_job_lines(p.get(api,repo,"/actions/jobs/"+str(job["id"])+"/logs",binary=True))


def verify_publisher(api,q,rel,receipt,comment,approved,expires,now):
    b=receipt["binding"]
    p.need(supported(q) and b["request_sha256"]==request_digest(q)
           and rel.get("body")==receipt_notes(q,b,receipt["release"],receipt["assets"]),"PRIVATE_JOINT_RECEIPT")
    return issue_proof(api, q, rel, receipt, comment, approved, expires, now, private=True, bound=True)


def issue_proof(api, q, rel, receipt, comment, approved, expires, now, *, private, bound, job_id=None):
    b = receipt["binding"]
    p.release_identity(rel,p.release_tag(q),q["source"],False,receipt["release"])
    p.need(p.owner(rel.get("author",{})) and rel.get("name")==q["project"]+" "+p.release_tag(q),"PRIVATE_JOINT_RECEIPT")
    p.exact_assets(rel,p.assets(q),receipt["assets"])
    issued=owner_comment(comment,p.REPO,5008,b["publisher_comment"])
    r,j,steps=successful_job(api,p.REPO,p.RID,b["run"],"publish",q["control"],p.WORKFLOW,PUBLISH_STEPS,job_id)
    p.need(r.get("display_title")=="VF Shared Publisher comment-"+str(b["publisher_comment"]),"PRIVATE_JOINT_RUN")
    start,end=stamp(steps[4].get("started_at")),stamp(steps[4].get("completed_at"))
    rs,re=stamp(steps[5].get("started_at")),stamp(steps[5].get("completed_at"))
    pub=stamp(rel.get("published_at")); done=stamp(j["completed_at"])
    # GitHub REST Release.created_at is the source commit date, not the
    # draft creation or publication time. Only the trusted Publisher step,
    # publication time, original asset times and subsequent byte readback
    # establish issuance chronology. Keep metadata and drift checks intact.
    p.need(stamp(rel.get("created_at"))<=pub
           and approved<=issued<=stamp(r["created_at"])<=stamp(j["started_at"])<=start
           <=pub<=end<=rs<=re<=done<=now<expires
           and pub<re and rel.get("updated_at")==rel.get("published_at")
           and stamp(r["created_at"])-issued<=dt.timedelta(hours=1),"PRIVATE_JOINT_CHRONOLOGY")
    for a in rel["assets"]:
        p.need(start<=stamp(a.get("created_at"))<=stamp(a.get("updated_at"))<=pub,"PRIVATE_JOINT_ASSET_TIME")
    lines=logs(api,p.REPO,j)
    if not private:
        verify_public_bytes(lines, p.assets(q), receipt["release"], receipt["assets"])
        return done
    required=["SHARED_PUBLISHER_PRIVATE_PHASE=PASS;PHASE="+v for v in
              ("admit","verify","authority-recheck","recheck","issue","readback")]
    required.append("SHARED_PUBLISHER_PRIVATE_CLEANUP=PASS")
    if bound:
        required.append("SHARED_PUBLISHER_PRIVATE_JOINT_RECEIPT=PASS")
    p.need(all(lines.count(v)==1 for v in required)
           and not any(v.startswith("SHARED_PUBLISHER_STOP=") for v in lines),"PRIVATE_JOINT_PUBLISHER_EVIDENCE")
    return done


def verify_public_bytes(lines, specs, release, ids, reason="PRIVATE_JOINT_PUBLISHER_EVIDENCE"):
    expected = {"SHARED_PUBLISHER_REMOTE_ASSET=PASS;RELEASE="+str(release)+
                ";ASSET="+str(ids[name])+";BYTES="+str(spec["bytes"])+";SHA256="+spec["sha256"]
                for name, spec in specs.items()}
    observed = [line for line in lines if line.startswith("SHARED_PUBLISHER_REMOTE_ASSET=")]
    p.need(len(observed) == len(expected) == len(specs) and set(observed) == expected
           and lines.count("SHARED_PUBLISHER_FORMAL_RELEASE=PASS;ASSETS="+str(len(specs))) == 1
           and lines.count("SHARED_PUBLISHER_PRIVATE_CLEANUP=PASS") == 1
           and not any(v.startswith("SHARED_PUBLISHER_STOP=") for v in lines), reason)


def channel_candidate(api,q,number,rel,receipt,*,scope_only=False):
    oldblob,m,facts,_ = channel_pair(api,q,number,rel,receipt,scope_only=scope_only)
    return oldblob,m,facts


def channel_pair(api,q,number,rel,receipt,*,scope_only):
    """Share the exact single-file candidate checks with the issued client reader."""
    project=q["project"];repo=p.profile(project)[0];owner=channel_owner(project)
    ch=p.scope(api,owner);cid=p.profile(owner)[1]
    pr=p.get(api,ch,"/pulls/"+str(number))
    p.need(pr.get("number")==number and pr.get("state")=="open" and pr.get("draft") is True
           and p.owner(pr.get("user",{})) and pr["base"]["ref"]=="main"
           and all(pr[k]["repo"]["id"]==cid and pr[k]["repo"]["full_name"]==ch
                   and pr[k]["repo"]["private"] is True for k in ("base","head")),"PRIVATE_JOINT_CHANNEL_PR")
    base,head=pr["base"]["sha"],pr["head"]["sha"]
    p.need(p.match(p.HEX,base) and p.match(p.HEX,head) and base!=head,"PRIVATE_JOINT_CHANNEL_PR")
    p.main_is(api,ch,base)
    oldc=p.get(api,ch,"/git/commits/"+base);newc=p.get(api,ch,"/git/commits/"+head)
    bt,ht=oldc["tree"]["sha"],newc["tree"]["sha"]
    p.need(oldc.get("sha")==base and newc.get("sha")==head and all(p.match(p.HEX,x) for x in (bt,ht))
           and [x.get("sha") for x in newc.get("parents",[])]==[base],"PRIVATE_JOINT_CHANNEL_TREE")
    old,new=p.tree_inventory(api,ch,bt),p.tree_inventory(api,ch,ht);path=ROUTES[project][0]
    p.need(path in old and path in new and old[path][:2]==new[path][:2]==("blob","100644")
           and {k for k in old.keys()|new.keys() if old.get(k)!=new.get(k)}=={path},"PRIVATE_JOINT_CHANNEL_DIFF")
    raw,blob=p.text_at(api,ch,ht,path);oldraw,oldblob=p.text_at(api,ch,bt,path)
    p.need(blob==new[path][2]==p.blob(raw.encode()) and oldblob==old[path][2]==p.blob(oldraw.encode()),"PRIVATE_JOINT_CHANNEL_BLOB")
    m,prev=p.load(raw),p.load(oldraw)
    if p.app02_adjacent_merge(q):
        manifest_identity(project, path, prev)
    validate_lineage(prev, m, retained_origins=scope_only, request=q)
    p.need(m.get("target_version")==q["version"] and m.get("release_product_commit")==q["source"]
           and m.get("release_product_tree")==q["tree"] and m.get("release_id")==receipt["release"]
           and m.get("asset_id")==receipt["assets"].get(m.get("asset_name")),"PRIVATE_JOINT_CHANNEL_LINEAGE")
    tag=p.get(api,repo,"/git/ref/tags/"+p.release_tag(q));commit=p.commit_tree(api,repo,q["source"],q["tree"])
    issued_metadata(project,path,m,p.get(api,repo),p.get(api,ch),rel,tag,commit)
    facts=dict(channel_pr=number,channel_base=base,channel_source=head,channel_tree=ht,manifest_blob=blob,
               predecessor_blob=oldblob,product_source=q["source"],product_tree=q["tree"],version=q["version"],
               release_id=m["release_id"],asset_id=m["asset_id"],bytes=m["asset_bytes"],sha256=m["asset_sha256"])
    return oldblob,m,facts,prev


def verify_client(api,q,pr,refs,facts,published_done,expires,now):
    project=q["project"];repo,rid,_,_=p.profile(project);_,workflow,bind,test=PROFILES[project]
    c=p.get(api,repo,"/issues/comments/"+str(refs["client_comment"]))
    created=owner_comment(c,repo,pr,refs["client_comment"])
    p.need(c["body"]=="VFTEST-NATIVE-HEAVY-V1 SOURCE="+q["source"]+" TREE="+q["tree"]+
           " TEST="+project.lower()+"-issued-channel","PRIVATE_JOINT_CLIENT_REQUEST")
    r,j,_=successful_job(api,repo,rid,refs["client_run"],"native",q["integrated_source"],workflow,
          ("Admit exact same-repository Owner request",
           "Verify exact issued APP101 predecessor original" if project=="APP101" else "Verify exact issued predecessor original",
           bind,test,"Always clean this admitted checkout"),refs["client_job"])
    done=stamp(j["completed_at"])
    p.need(published_done<=created<=stamp(r["created_at"])<=stamp(j["started_at"])<=done<=now<expires
           and stamp(r["created_at"])-created<=dt.timedelta(hours=1),"PRIVATE_JOINT_CLIENT_TIME")
    lines=logs(api,repo,j);prefix=project+"_ISSUED_CHANNEL_CONSUMPTION=PASS;"
    found=[x[len(prefix):] for x in lines if x.startswith(prefix)]
    p.need(len(found)==1 and p.load(found[0])==facts and lines.count(project+"_ISSUED_INPUTS=PASS")==1
           and lines.count(project+"_NATIVE_CLEANUP=PASS")==1,"PRIVATE_JOINT_CLIENT_EVIDENCE")
    return done


def snapshot(rel):
    return ({k:rel.get(k) for k in ("id","body","created_at","updated_at","published_at","draft","tag_name","target_commitish","prerelease")},
            sorted((a["id"],a["name"],a["size"],a["digest"],a["state"],a["created_at"],a["updated_at"]) for a in rel["assets"]))


def gate(api,ticket,event,*,now=None):
    project=ticket["project"];correlation=ticket["private_ticket"]
    p.need(project in PROFILES and ticket["action"]=="joint-channel","PRIVATE_JOINT_PROFILE")
    live_clock=now is None;now=dt.datetime.now(dt.timezone.utc) if live_clock else now
    repo=p.scope(api,project);main=p.get(api,repo,"/git/ref/heads/main")["object"]["sha"]
    pr=p.reviewed_control_pr_number(api,repo,main)
    def comments():
        return active_records(api,repo,pr,correlation)
    rows=comments()
    go,a=comment_record(api,repo,pr,rows,GO+correlation+"\n")
    evidence,refs=comment_record(api,repo,pr,rows,INPUT+correlation+"\n")
    p.need(isinstance(refs,dict) and set(refs)=={"channel_pr","client_run","client_job","client_comment"}
           and all(p.pos(v) for v in refs.values()),"PRIVATE_JOINT_RECORD")
    p.need(isinstance(a,dict) and a.get("project")==project
           and version_tuple(a.get("version"))>PROFILES[project][0],"PRIVATE_JOINT_SCOPE")
    rel=p.get(api,repo,"/releases/tags/v"+a["version"]);receipt=parse_receipt(rel.get("body"));b=receipt["binding"]
    p.need(b["ticket"]==correlation,"PRIVATE_JOINT_BINDING")
    comment=p.get(api,p.REPO,"/issues/comments/"+str(b["publisher_comment"]))
    public=p.public_input(comment["body"])
    p.need(public==dict(ticket,action="issue"),"PRIVATE_JOINT_BINDING")
    resolved=p.private_request(api,public,comment,historical=True);q=resolved["request"]
    p.need(supported(q) and q["integrated_source"]==main and resolved["comment"]==b["private_comment"]
           and b==binding_from_mark(q,dict(run=str(b["run"]),comment=b["publisher_comment"],request=public,private=resolved)),
           "PRIVATE_JOINT_BINDING")
    registry=p.gov_registry(api,q["gov"])
    for k in {project,channel_owner(project)}:p.registry_scope(registry,k)
    p.gov_owning(api,q)
    old,m,facts=channel_candidate(api,q,refs["channel_pr"],rel,receipt)
    created=stamp(go["created_at"]);expires=owner_scope(a,q,old,m,created,now)
    p.need(created<=stamp(resolved["created"])<=stamp(comment["created_at"]),"PRIVATE_JOINT_OWNER_ORDER")
    done=verify_publisher(api,q,rel,receipt,comment,created,expires,now)
    client_done=verify_client(api,q,pr,refs,facts,done,expires,now)
    p.need(client_done<=stamp(evidence["created_at"])<=stamp(event["created_at"])<=now,"PRIVATE_JOINT_EVIDENCE_ORDER")
    rows=comments()
    p.need(comment_record(api,repo,pr,rows,GO+correlation+"\n")== (go,a)
           and comment_record(api,repo,pr,rows,INPUT+correlation+"\n")== (evidence,refs)
           and p.private_request(api,public,comment,historical=True)==resolved
           and p.get(api,p.REPO,"/issues/comments/"+str(b["publisher_comment"]))==comment,"PRIVATE_JOINT_DRIFT")
    final=p.get(api,repo,"/releases/tags/v"+q["version"])
    p.need(snapshot(final)==snapshot(rel)
           and channel_candidate(api,q,refs["channel_pr"],final,receipt)==(old,m,facts),"PRIVATE_JOINT_DRIFT")
    p.gov_registry(api,q["gov"]);p.main_is(api,repo,main);p.main_is(api,p.REPO,ticket["control"])
    live=p.get(api,p.REPO,"/issues/comments/"+str(event["id"]))
    owner_comment(live,p.REPO,5008,event["id"])
    p.need(all(live.get(k)==event.get(k) for k in ("id","body","created_at","updated_at","issue_url")),
           "PRIVATE_JOINT_DRIFT")
    p.need((dt.datetime.now(dt.timezone.utc) if live_clock else now)<expires,"PRIVATE_JOINT_EXPIRED")
    return True


def active_records(api, repo, pr, correlation):
    rows = p.get(api, repo, "/issues/"+str(pr)+"/comments?per_page=100")
    p.need(isinstance(rows, list) and len(rows) < 100 and not any(
        str(r.get("body", "")).startswith(CANCEL+correlation) and p.owner(r.get("user", {}))
        for r in rows), "PRIVATE_JOINT_CANCELLED")
    return rows


def ordinary_merge(api, project, repo, main, number):
    pr = p.get(api, repo, "/pulls/"+str(number))
    commit = p.get(api, repo, "/git/commits/"+main)
    parents = [i.get("sha") for i in commit.get("parents", [])]
    p.need(commit.get("sha") == main and len(parents) == 2
           and all(p.match(p.HEX, v) for v in parents) and len(set(parents+[main])) == 3
           and pr.get("number") == number and pr.get("state") == "closed"
           and pr.get("merged") is True and pr.get("merge_commit_sha") == main
           and p.owner(pr.get("user", {})) and p.owner(pr.get("merged_by", {}))
           and pr["base"]["ref"] == "main" and pr["head"]["sha"] == parents[1]
           and all(pr[k]["repo"]["id"] == p.profile(project)[1]
                   and pr[k]["repo"]["full_name"] == repo and pr[k]["repo"]["private"] is True
                   for k in ("head","base")), "PRIVATE_JOINT_BINDING")
    return parents[1]


def scope_gate(api, ticket, event, *, now=None):
    # A conditional decision can be checked for *any* registered software
    # channel. It never substitutes for the independent owning client proof.
    live = now is None
    if live:
        now = dt.datetime.now(dt.timezone.utc)
    project = ticket["project"]
    key = ticket["private_ticket"]
    p.need(ticket["action"] == "joint-scope" and project in ROUTES
           and p.public_input(event["body"]) == ticket, "PRIVATE_JOINT_PROFILE")
    repo = p.scope(api, project)
    main = p.get(api, repo, "/git/ref/heads/main")["object"]["sha"]
    pr = p.reviewed_control_pr_number(api, repo, main)
    source = ordinary_merge(api, project, repo, main, pr)

    def records():
        rows = active_records(api, repo, pr, key)
        return (comment_record(api, repo, pr, rows, GO+key+"\n"),
                comment_record(api, repo, pr, rows, INPUT+key+"\n"))

    (go, approval), (locator, refs) = records()
    required = {"publisher_comment","publisher_run","publisher_job","channel_pr"}
    p.need(isinstance(refs, dict) and set(refs) == required | {"channel_source"}
           and all(p.pos(refs[k]) for k in required) and p.match(p.HEX, refs["channel_source"]),
           "PRIVATE_JOINT_RECORD")
    path = "/issues/comments/"+str(refs["publisher_comment"])
    comment = p.get(api, p.REPO, path)
    issued = owner_comment(comment, p.REPO, 5008, refs["publisher_comment"])
    approved = stamp(go["created_at"])
    p.need(approved <= issued <= now and now-approved < dt.timedelta(hours=24),
           "PRIVATE_JOINT_OWNER_ORDER")
    request = p.public_input(comment["body"])
    private = "private_ticket" in request
    if private:
        p.need(request == dict(ticket, action="issue"), "PRIVATE_JOINT_BINDING")
        resolved = p.private_request(api, request, comment, historical=True)
        p.need(approved <= stamp(resolved["created"]) <= issued, "PRIVATE_JOINT_OWNER_ORDER")
        q = resolved["request"]
    else:
        q = request
    p.need(proof_route(q, private=private) == "joint-scope" and q["project"] == project
           and q["control"] == ticket["control"]
           and q.get("integrated_source", q["source"]) == main
           # The validated request may name the exact qualified merge itself.
           # gov_owning below rechecks its existing product-specific proof.
           and q["source"] in (source, main),
           "PRIVATE_JOINT_BINDING")
    registry = p.gov_registry(api, q["gov"])
    for k in {project, channel_owner(project)}:
        p.registry_scope(registry, k)
    p.gov_owning(api, q)
    tag_path = "/releases/tags/"+p.release_tag(q)
    rel = p.get(api, repo, tag_path)
    ids = {a["name"]: a["id"] for a in rel["assets"]}
    binding = dict(run=refs["publisher_run"], publisher_comment=refs["publisher_comment"])
    receipt = dict(binding=binding, release=rel["id"], assets=ids)
    old, m, facts = channel_candidate(api, q, refs["channel_pr"], rel, receipt, scope_only=True)
    p.need(facts["channel_source"] == refs["channel_source"], "PRIVATE_JOINT_CHANNEL_TREE")
    expires = owner_scope(approval, q, old, m, approved, now)
    p.need(rel.get("body") == p.release_notes(q), "PRIVATE_JOINT_RECEIPT")
    done = issue_proof(api, q, rel, receipt, comment, approved, expires, now,
                       private=private, bound=False, job_id=refs["publisher_job"])
    p.need(done <= stamp(locator["created_at"]) <= stamp(event["created_at"]) <= now,
           "PRIVATE_JOINT_EVIDENCE_ORDER")
    final = p.get(api, repo, tag_path)
    p.need(snapshot(final) == snapshot(rel)
           and channel_candidate(api, q, refs["channel_pr"], final, receipt, scope_only=True) == (old,m,facts)
           and p.get(api, p.REPO, path) == comment
           and (not private or p.private_request(api, request, comment, historical=True) == resolved),
           "PRIVATE_JOINT_DRIFT")
    p.gov_registry(api, q["gov"])
    p.main_is(api, repo, main)
    p.main_is(api, p.REPO, ticket["control"])
    current = p.get(api, p.REPO, "/issues/comments/"+str(event["id"]))
    owner_comment(current, p.REPO, 5008, event["id"])
    p.need(all(current.get(k) == event.get(k) for k in ("id","body","created_at","updated_at","issue_url"))
           and records() == ((go,approval),(locator,refs)), "PRIVATE_JOINT_DRIFT")
    p.need((dt.datetime.now(dt.timezone.utc) if live else now) < expires, "PRIVATE_JOINT_EXPIRED")
    return "SCOPE_ONLY"
