"""W01 hourly operations on the same fixed tag; no automatic version switch.
Provider GET, private projection, provider write and public readback are separate jobs.
"""
from datetime import datetime,timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from urllib.request import Request,build_opener
from urllib.parse import urlencode,quote

from scripts import pages_runtime as runtime
from scripts import pages_fixed_control as fixed
from scripts.pages_contract import require, web01_site_binding
from scripts.pages_release_admission import (checked_site,verify_release_metadata,verify_handoff,
    handoff_manifest,digest,w01_inventory,SECRET,verify_release,verify_web01_original_sidecars)
from scripts.pages_readonly_target import _read_project,deployment_inventory,NoRedirect,project_identity

W01="llhzx2018/site-products"
POLICY="projects/current/P10_VF_App/02_CURRENT.md"
ROOT=runtime.ROOT

def sync_request():
    q=runtime.request()
    require(q.get("fixed_kind")=="sync" and
            ((q.get("target")=="W01" and q.get("repository")==W01) or
             (q.get("target")=="W01_APP" and q.get("repository")=="llhzx2018/site-web" and
              q.get("pages_project")=="vf-app" and q.get("site_id")=="app")),"HOURLY_REQUEST")
    return q

def authority():
    q=sync_request()
    gov,owning=runtime.current(runtime.GOV),runtime.current(W01)
    for key,value in (("gov",gov),("owning",owning)):
        require(q.get(key,value)==value and os.environ.get("EXPECTED_"+key.upper(),value)==value,"HOURLY_AUTHORITY_DRIFT")
        q[key]=value
    marker=runtime.web01_fixed_marker(q) if q.get("shared_manual") else "S03_FIXED_PAGES_CONTROL="+q["control"]+":"+q["fixed_tree"]
    policy=runtime.text_file(runtime.GOV,POLICY,gov)
    require(marker in policy.splitlines() and "P10_AUTO_PAGES_AUTHORIZATION: ACTIVE" in policy.splitlines(),"HOURLY_GOV_AUTHORITY")
    for path in ("docs/authority/CURRENT.md","docs/authority/ACCEPTANCE_MATRIX.md"):
        require(marker in runtime.text_file(W01,path,owning).splitlines(),"HOURLY_OWNING_CONTROL")
    # Existing W01 owning authority must record one active writer and stop
    # every native deploy/sync job before this alternative can receive credentials.
    runtime.require_ancestor(runtime.GOV,runtime.GOV_ADOPTION,gov)
    base=runtime.repo_path(W01)
    current=runtime.text_file(W01,"docs/authority/CURRENT.md",owning)
    require("S03_PAGES_WRITER_ACTIVE=YES" in current.splitlines(),"HOURLY_WRITER_NOT_SWITCHED")
    require(runtime.gh(base+"/actions/workflows/sync.yml").get("state")=="disabled_manually","HOURLY_NATIVE_NOT_DISABLED")
    for status in ("queued","in_progress","waiting","pending","requested"):
        require(runtime.gh(base+"/actions/workflows/sync.yml/runs?"+urlencode({"status":status,"per_page":1})).get("total_count")==0,"HOURLY_NATIVE_ACTIVE")
    require(runtime.current(runtime.GOV)==gov and runtime.current(W01)==owning,"HOURLY_AUTHORITY_ADVANCED")
    if q["target"]=="W01_APP":
        rows=[line for line in current.splitlines() if re.fullmatch(r"S03_WEB01_PROJECT=app:[a-f0-9]{64}",line)]
        require(len(rows)==1 and rows[0] in policy.splitlines(),"HOURLY_APP_PROJECT_IDENTITY")
        q["project_sha256"]=rows[0].split(":")[1]
        require(os.environ.get("EXPECTED_PROJECT_SHA256",q["project_sha256"])==q["project_sha256"],"HOURLY_PROJECT_DRIFT")
        runtime.recheck_web01_adoption(q)
        if q.get("fixed_manual"):
            from scripts.pages_app_manual import manual_authority
            manual_authority(q, policy, current, runtime.text_file(W01,"docs/authority/ACCEPTANCE_MATRIX.md",owning))
        else:
            active="S03_WEB01_APP_HOURLY_ACTIVE=YES"
            require(active in current.splitlines() and active in policy.splitlines(),"HOURLY_APP_NOT_AUTHORIZED")
        runtime.put_output("project_sha256",q["project_sha256"])
    runtime.put_output("gov",gov);runtime.put_output("owning",owning)
    runtime.put_output("repository",runtime.canonical_repository(W01))
    print("W01_LIVE_AUTHORITY_AND_SINGLE_WRITER=PASS")
    return q,current,policy

def provider():
    account,token=os.environ.get("CLOUDFLARE_ACCOUNT_ID"),os.environ.get("CLOUDFLARE_API_TOKEN")
    target=sync_request()["target"]
    p=_read_project(target,account,token)
    if target=="W01_APP":
        require(project_identity(p)==os.environ.get("EXPECTED_PROJECT_SHA256"),"HOURLY_PROJECT_DRIFT")
    d,meta=runtime.canonical(p)
    source=meta.get("commit_hash")
    require(isinstance(source,str) and re.fullmatch(r"[0-9a-f]{40}",source),"HOURLY_CANONICAL_SOURCE")
    id=runtime.verify_canonical(p,source)
    deployment_inventory(target,account,token,expected_id=id)
    return source,id,account,token

def read_provider():
    sync_request()
    source,id,_,_=provider()
    runtime.put_output("source",source);runtime.put_output("deployment",id)
    print("W01_EXISTING_CANONICAL_GET=PASS;PROVIDER_WRITE=NO")

def web_file(name):
    url="https://vf-app.pages.dev/"+("" if name=="index.html" else quote(name,safe="/"))
    with build_opener(NoRedirect()).open(Request(url,headers={"User-Agent":"VF-S03-W01-Readback/1","Cache-Control":"no-cache"}),timeout=25) as resp:
        require(resp.status==200 and resp.geturl()==url,"HOURLY_PUBLIC_HTTPS")
        if name=="index.html":
            require("noindex" in resp.headers.get("X-Robots-Tag","").lower() and
                    "default-src 'self'" in resp.headers.get("Content-Security-Policy","") and
                    resp.headers.get("X-Content-Type-Options","").lower()=="nosniff","HOURLY_PUBLIC_HEADERS")
        data=resp.read(20_000_001)
    require(len(data)<=20_000_000,"HOURLY_PUBLIC_LIMIT")
    return data

def marker(q):
    prefix="S03_WEB01_APP_DEPLOYED_TEMPLATE=" if q.get("target")=="W01_APP" else "S03_W01_DEPLOYED_TEMPLATE="
    return prefix+":".join(q[k] for k in ("source","tree","release","asset","sha256"))

def approved_projection(current,policy,blobs):
    line="S03_W01_PROJECTION_BLOBS="+":".join(blobs)
    require(line in current.splitlines() and line in policy.splitlines(),"HOURLY_PROJECTION_REVIEW_REQUIRED")

def projection_blobs(source):
    # Exact reviewed owning adapter directory tree, not an unreviewed mutable
    # consumer. New projection logic needs owning/GOV review, not new tag.
    paths=("src/sync",)
    return [runtime.command("W01_PROJECTION_TREE",["git","-C",str(source),"rev-parse","HEAD:"+p]).decode().strip() for p in paths]

def retained_template(q,source,current,policy):
    prefix="S03_WEB01_APP_RETAINED_TEMPLATE="
    rows=[l for l in current.splitlines() if l.startswith(prefix)]
    other=[l for l in policy.splitlines() if l.startswith(prefix)]
    if not rows and not other:
        return None
    require(q.get("shared_manual") is True and q["target"]=="W01_APP" and
            len(rows)==1 and rows==other,"RETAINED_TEMPLATE_AUTHORITY")
    m=re.fullmatch(r"([0-9a-f]{40}):([0-9a-f]{40}):([0-9a-f]{40}):([0-9]+\.[0-9]+\.[0-9]+):([1-9][0-9]{0,19}):([0-9a-f]{64})",rows[0][len(prefix):])
    require(m is not None and m[1]==source,"RETAINED_TEMPLATE_CANONICAL_SOURCE")
    require(not any(l.startswith("S03_WEB01_APP_DEPLOYED_TEMPLATE=") for doc in (current,policy) for l in doc.splitlines()),
            "RETAINED_TEMPLATE_AMBIGUOUS")
    return dict(zip(("source","tree","hold","version","bytes","sha256"),m.groups()),delivery_mode="retained-static")

def prepare(source_root):
    q,current,policy=authority()
    source=os.environ["CANONICAL_SOURCE"]
    require(re.fullmatch(r"[0-9a-f]{40}",source) is not None,"HOURLY_SOURCE")
    require(runtime.command("W01_OWNING_HEAD",["git","-C",str(source_root),"rev-parse","HEAD"]).decode().strip()==q["owning"],"HOURLY_OWNING_CHECKOUT")
    approved_projection(current,policy,projection_blobs(source_root))
    base=runtime.repo_path(W01)
    runtime.require_ancestor(W01,source,q["owning"])
    retained=retained_template(q,source,current,policy)
    if retained is not None:
        q.update(retained)
        q.update(web01_site_binding(q["target"],q["version"]))
        private=ROOT/"issued";private.mkdir(mode=0o700)
        runtime.retained_original(q,private)
        files=checked_site(q,private/q["asset_name"])
        receipt=ROOT/"web01-runtime-receipt.json"
        receipt.write_text(json.dumps(verify_web01_original_sidecars(q,files,private),sort_keys=True))
        receipt.chmod(0o600)
        runtime.verify_web01_owning_receipt(q,source_root,receipt)
        env={k:os.environ[k] for k in ("PATH","HOME","LANG","TMPDIR") if k in os.environ}
    else:
        tags=runtime.command("W01_SOURCE_TAGS",["git","-C",str(source_root),"tag","--points-at",source]).decode().splitlines()
        new=q["target"]=="W01_APP"
        prefix="app-v" if new else "v"
        tags=[x for x in tags if re.fullmatch(prefix+r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)",x)]
        require(len(tags)==1,"HOURLY_UNIQUE_FORMAL_TAG")
        tag=tags[0];release=runtime.gh(base+"/releases/tags/"+tag)
        name="vf-app-site-"+tag+".zip"; assets=[x for x in release.get("assets",[]) if x.get("name")==name]
        require(len(assets)==1,"HOURLY_EXACT_SITE_ASSET")
        asset=assets[0];commit=runtime.gh(base+"/git/commits/"+source)
        q.update({"version":tag[len(prefix):],"source":source,"tree":commit["tree"]["sha"],"release":str(release["id"]),
                  "asset":str(asset["id"]),"bytes":str(asset["size"]),"sha256":str(asset["digest"])[7:]})
        require(marker(q) in current.splitlines() and marker(q) in policy.splitlines(),"HOURLY_PRIOR_FORMAL_ONLINE_PROOF_REQUIRED")
        if new:
            q.update(web01_site_binding(q["target"],q["version"]))
            rows=[line for line in current.splitlines() if re.fullmatch(r"S03_WEB01_APP_RELEASE_PR=[1-9][0-9]{0,9}",line)]
            require(len(rows)==1 and rows[0] in policy.splitlines(),"HOURLY_APP_FORMAL_PR")
            q["pr"]=rows[0].split("=")[1]
            verify_release(q,runtime.gh(base),runtime.gh(base+"/git/ref/tags/"+tag),commit,release,
                           runtime.gh(base+"/pulls/"+q["pr"]))
        else:
            verify_release_metadata(q,runtime.gh(base),runtime.gh(base+"/git/ref/tags/"+tag),commit,release)
            w01_inventory(q)
        private=ROOT/"issued";private.mkdir(mode=0o700)
        names={name,"RELEASE_PROVENANCE.json","SHA256SUMS"}
        if new: names.add("site-manifest.json")
        args=["gh","release","download",tag,"--repo",base.removeprefix("repos/"),"--dir",str(private)]
        for n in sorted(names):args.extend(["--pattern",n])
        runtime.command("W01_ORIGINAL_DOWNLOAD",args)
        require({x.name for x in private.iterdir()}==names,"HOURLY_ISSUED_ASSETS")
        for n in names:
            rows=[x for x in release["assets"] if x.get("name")==n and x.get("state")=="uploaded"]
            data=(private/n).read_bytes()
            require(len(rows)==1 and rows[0].get("size")==len(data) and rows[0].get("digest")=="sha256:"+digest(data),"HOURLY_ORIGINAL_BYTES")
        provenance=json.loads((private/"RELEASE_PROVENANCE.json").read_text())
        if not new:
            require(all(provenance.get(k)==v for k,v in {"source":source,"tree":q["tree"],"version":q["version"],
                     "asset":name,"bytes":int(q["bytes"]),"sha256":q["sha256"]}.items()),"HOURLY_PROVENANCE")
        issued_source=ROOT/"issued-source"
        runtime.command("W01_ISSUED_TREE",["git","-C",str(source_root),"worktree","add","--detach",str(issued_source),source])
        require(runtime.command("W01_ISSUED_TREE",["git","-C",str(issued_source),"rev-parse","HEAD^{tree}"]).decode().strip()==q["tree"],"HOURLY_SOURCE_TREE")
        metadata=ROOT/"release-metadata.json";metadata.write_text(json.dumps(release))
        env={k:os.environ[k] for k in ("PATH","HOME","LANG","TMPDIR") if k in os.environ}
        if not new:
            env["P10_ISSUED_SOURCE_ROOT"]=str(issued_source/"src/site")
            runtime.command("W01_OWNING_ISSUED_VERIFY",[sys.executable,"-B","src/sync/issued_template.py",str(metadata),str(private/name)],cwd=source_root,env=env)
        files=checked_site(q,private/name)
        if new:
            # Runtime API metadata stays outside the immutable four-asset directory.
            runtime_receipt = verify_web01_original_sidecars(q,files,private)
            receipt_path = ROOT / "web01-runtime-receipt.json"
            with receipt_path.open("x") as stream:
                json.dump(runtime_receipt,stream,sort_keys=True)
            receipt_path.chmod(0o600)
            runtime.verify_web01_owning_receipt(q,issued_source,receipt_path)
    for n,data in files.items():
        if n not in ("_headers","catalog.json"):
            require(web_file(n)==data,"HOURLY_ONLINE_TEMPLATE_DRIFT")
    old=web_file("catalog.json");baseline=ROOT/"last-catalog.json";baseline.write_bytes(old)
    issued_catalog=ROOT/"issued-catalog.json";issued_catalog.write_bytes(files["catalog.json"])
    validate=[sys.executable,"-B","-c","import json,sys;sys.path.insert(0,'src/sync');from projection_policy import validate;validate(json.load(open(sys.argv[1])))"]
    runtime.command("W01_LAST_CATALOG_POLICY",validate+[str(baseline)],cwd=source_root,env=env)
    env["VF_PRIVATE_READ_TOKEN"]=os.environ["GH_TOKEN"]
    runtime.command("W01_EXISTING_APPROVED_PROJECTION",[sys.executable,"-B","src/sync/release_catalog.py","--output",str(baseline),
                    "--issued-template-catalog",str(issued_catalog)],cwd=source_root,env=env)
    env.pop("VF_PRIVATE_READ_TOKEN")
    runtime.command("W01_FILTERED_CATALOG_POLICY",validate+[str(baseline)],cwd=source_root,env=env)
    files["catalog.json"]=baseline.read_bytes()
    require(len(files["catalog.json"])<=18_000_000 and not SECRET.search(files["catalog.json"]),"HOURLY_CATALOG_SAFE")
    handoff=ROOT/"handoff"
    runtime.write_files(handoff/"site",files)
    manifest=handoff_manifest(q,files)
    raw=json.dumps(manifest,sort_keys=True,separators=(",",":")).encode()
    (handoff/"manifest.json").write_bytes(raw)
    verify_handoff(q,handoff/"site",manifest,digest(raw))
    # Recheck authorities before any data leaves the private preparation job.
    authority()
    for k in ("version","source","tree","bytes","sha256"):
        runtime.put_output(k,q[k])
    retained=q.get("delivery_mode")=="retained-static"
    runtime.put_output("delivery_mode","retained-static" if retained else "release")
    for k in (("hold",) if retained else ("release","asset")):
        runtime.put_output(k,q[k])
    runtime.put_output("manifest_sha",digest(raw));runtime.put_output("old_catalog",digest(old))
    print("W01_APPROVED_PUBLIC_DATA_ONLY=PASS")

def load_stage():
    q=sync_request()
    for key in ("version","source","tree","bytes","sha256"):
        q[key]=os.environ[key.upper()]
    mode=os.environ.get("DELIVERY_MODE","release")
    require(mode in ("release","retained-static"),"SYNC_DELIVERY_MODE")
    if mode=="retained-static":
        require(q.get("shared_manual") is True and re.fullmatch(r"[0-9a-f]{40}",os.environ.get("HOLD","")),"SYNC_RETAINED_HOLD")
        q.update(delivery_mode=mode,hold=os.environ["HOLD"])
    else:
        for key in ("release","asset"):
            q[key]=os.environ[key.upper()]
            require(re.fullmatch(r"[1-9][0-9]{0,19}",q[key]),"SYNC_RELEASE_ID")
    require(re.fullmatch(r"[0-9a-f]{40}",q["source"]) and re.fullmatch(r"[0-9a-f]{40}",q["tree"]) and
            re.fullmatch(r"[0-9a-f]{64}",q["sha256"]) and re.fullmatch(r"[1-9][0-9]{0,19}",q["bytes"]),"HOURLY_PLAN")
    if q["target"]=="W01_APP": q.update(web01_site_binding(q["target"],q["version"]))
    handoff=ROOT/"handoff";require({p.name for p in handoff.iterdir()}=={"site","manifest.json"},"HOURLY_HANDOFF_INVENTORY")
    path=handoff/"manifest.json";require(path.is_file() and not path.is_symlink(),"HOURLY_MANIFEST")
    verify_handoff(q,handoff/"site",json.loads(path.read_bytes()),os.environ["EXPECTED_MANIFEST"])
    return q,handoff/"site"

def verify_files(site):
    for p in sorted(site.iterdir()):
        if p.name!="_headers":
            require(web_file(p.name)==p.read_bytes(),"HOURLY_PUBLIC_FILE_BYTES")
    print("W01_ANONYMOUS_EXACT_FILES=PASS")

def apply():
    q,site=load_stage()
    source,id,account,token=provider()
    require(source==q["source"] and id==os.environ["CANONICAL_DEPLOYMENT"],"HOURLY_CANONICAL_CHANGED")
    for p in site.iterdir():
        if p.name not in ("_headers","catalog.json"):
            require(web_file(p.name)==p.read_bytes(),"HOURLY_TEMPLATE_CHANGED")
    old=web_file("catalog.json")
    require(digest(old)==os.environ["OLD_CATALOG"],"HOURLY_CATALOG_CHANGED")
    if old==(site/"catalog.json").read_bytes():
        verify_files(site)
        print("W01_AUTO_SYNC=UNCHANGED_VERIFIED;PROVIDER_WRITE=NO")
        return
    ident=q.get("fixed_manual") or q.get("fixed_schedule") or q.get("fixed_comment")
    require(type(ident) is int and ident>0,"HOURLY_REQUEST_ID")
    marker=("VF-S03-APP-MANUAL-" if q.get("fixed_manual") else "VF-S03-HOURLY-"+("schedule-" if q.get("fixed_schedule") else "owner-"))+str(ident)
    deployment_inventory(q["target"],account,token,expected_id=id,reject_marker=marker)
    work=ROOT/"provider-work";work.mkdir(mode=0o700)
    env={k:os.environ[k] for k in ("PATH","HOME","LANG","TMPDIR") if k in os.environ}
    env.update({"CLOUDFLARE_ACCOUNT_ID":account,"CLOUDFLARE_API_TOKEN":token,"CI":"true","WRANGLER_SEND_METRICS":"false"})
    require(runtime.WRANGLER.is_file(),"HOURLY_LOCKED_WRANGLER")
    fixed.recheck_before_write()
    print("W01_PROVIDER_WRITE_ATTEMPTED=YES",flush=True)
    try:
        runtime.command("W01_CHANGED_ONLY_UPLOAD",[str(runtime.WRANGLER),"pages","deploy",str(site),
                        "--project-name=vf-app","--branch=main","--commit-hash="+source,"--commit-message="+marker],cwd=work,env=env)
    except Exception:
        print("W01_PROVIDER_WRITE_OUTCOME=UNKNOWN;NO_AUTOMATIC_RETRY_OR_ROLLBACK")
        try:
            actual,new_id,_,_=provider()
            print("W01_AFTER_FAILURE_SOURCE="+actual+";DEPLOYMENT="+new_id)
        except Exception:
            print("W01_AFTER_FAILURE_PROVIDER_STATE=NOT_PROVEN")
        raise
    p=_read_project(q["target"],account,token)
    if q["target"]=="W01_APP":
        require(project_identity(p)==os.environ.get("EXPECTED_PROJECT_SHA256"),"HOURLY_PROJECT_DRIFT")
    new=runtime.verify_canonical(p,source)
    require(new!=id and runtime.canonical(p)[1].get("commit_message")==marker,"HOURLY_PROVIDER_MARKER")
    deployment_inventory(q["target"],account,token,expected_id=new)
    verify_files(site)
    print("W01_AUTO_SYNC=UPDATED_VERIFIED")

if __name__=="__main__":
    try:
        handlers={"authority":authority,"read":read_provider,"prepare":lambda:prepare(Path(sys.argv[2]).resolve(strict=True)),"apply":apply}
        require(len(sys.argv)>=2 and sys.argv[1] in handlers,"HOURLY_ACTION")
        handlers[sys.argv[1]]()
    except Exception as exc:
        label=str(exc);print("W01_HOURLY_DENIED:"+(label if re.fullmatch(r"[A-Z0-9_]+",label) else type(exc).__name__))
        sys.exit(1)
