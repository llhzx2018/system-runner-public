#!/usr/bin/env python3
"""Existing P01 workflow's read-only candidate lane. No release/write operation."""
import base64
import datetime as dt
import hashlib
import tarfile
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from scripts import shared_private_publisher as shared
from scripts.issued_channel_evidence import release_assets
from scripts import pages_runtime as pages
from scripts.shared_test_result import emit_phase_receipt

ROOT = Path(__file__).resolve().parents[1]
BUILDER = ROOT / "scripts/p01-maintenance-release.py"
spec = importlib.util.spec_from_file_location("p01_maintenance", BUILDER)
build = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build)
ISSUE = 5009
PREFIX = "VF-P01-SELF-UPGRADE-V1 "
PRODUCT = "llhzx2018/app-start"
CONTROL = "llhzx2018/system-runner-public"
CANDIDATE = ROOT / "p01-reviewed-candidate"
HEX = r"[0-9a-f]{40}"

# Bounded historical-client profile for APP01 v2.47.516. This reuses the
# existing reviewed-self-upgrade entry; no caller-supplied command, repository,
# release, or asset identity is accepted.
P01_V516_BOOTSTRAP_PROFILE = {
    "candidate_pr": 1988,
    "source_version": "2.47.516",
    "target_version": "2.47.519",
    "full": {
        "id": 766156722,
        "name": "VF-Start-V2.47.516-FULL.zip",
        "bytes": 1874648,
        "sha256": "016edb85c7cfa48bf939d69fce1f0925f6f50647fded286a5b6df3789ca580ce",
    },
    "update": {
        "id": 766156724,
        "name": "VF_Start_V2.47.516_UPDATE.zip",
        "bytes": 4058614,
        "sha256": "962a3b084b5bf2294baa092bb1098b6ea8f52b999bf24dcb92a0064ddad325a8",
    },
    "source": "ab49e83c4715cc9246c4333679fc5388e554cc98",
    "source_tree": "20820cabb6c018e7e2f34bfa04dcc7e604835de3",
    "target_sha": "fe8d2567b0bfae188f46274582c988848ff8a144",
    "target_tree": "e5d85c880f2b7c4264d87a65d2e933843db64135",
    "bootstrap_script_blob": "a6282c94ac0e76f823521dfb5e7fc61ef4198dca",
    "payload_source": "74d6109d3466755dc823cabba03bde6a843dc400",
    "payload_tree": "53d23192249f898c5e07eaeb469028c8ac986f2f",
    "old_blobs": {
        "app/CoreUpdates/GitHubClient.php": "05b46fc81de2aaea2de5845703c9b44162f3924f",
        "app/CoreUpdates/GitHubMajorReleaseMethods.php": "578b7e2d06cffd4c3552cc11a8e6af74e32d19a9",
        "app/CoreUpdates/UpdateCore.php": "95cd243cd750321639272d20865e7552cb6b67f0",
    },
    "new_blobs": {
        "app/CoreUpdates/RepositoryIdentity.php": "07a30f845a70a53c1b1e9b19827f925392b6c542",
        "app/CoreUpdates/GitHubMajorReleaseMethods.php": "e477c9e94660bfba38e2412994e6275aaf27a061",
        "app/CoreUpdates/GitHubClient.php": "13c8f43f545561c9f7943d03da89d6e86caa200b",
    },
    "manifest_fixture_path": "tests/fixtures/v516/P01-516-518.json",
    "manifest_fixture_blob": "42148ce264423b235c33a5d69d56a9627844213a",
    "channel_repo_id": 1334867234,
    "product_repo_id": 1332761748,
    "active_manifest": {
        "current_version": "2.47.515",
        "target_version": "2.47.516",
        "from_versions": ["2.47.515"],
        "release_id": 450865608,
        "release_tag": "v2.47.516",
        "asset_name": "VF_Start_V2.47.516_UPDATE.zip",
        "asset_bytes": 4058614,
        "asset_sha256": "962a3b084b5bf2294baa092bb1098b6ea8f52b999bf24dcb92a0064ddad325a8",
        "update_type": "ATOMIC",
        "backup_required": True,
        "rollback_supported": True,
    },
    "v518": {
        "current_version": "2.47.516",
        "target_version": "2.47.518",
        "from_versions": ["2.47.516"],
        "release_id": 471118150,
        "release_tag": "v2.47.518",
        "asset_id": 840603822,
        "asset_name": "VF_Start_V2.47.518_UPDATE.zip",
        "asset_bytes": 4067215,
        "asset_sha256": "e704f767b855a0d5fd21516cc36329aa9b5eff4870c45f71b82930a43c4bbe14",
        "update_type": "ATOMIC",
        "backup_required": True,
        "rollback_supported": True,
    },
}


def legacy_bootstrap_profile(request, q):
    need(request.get("remote") == "legacy-bootstrap" and
         request.get("candidate_pr") == P01_V516_BOOTSTRAP_PROFILE["candidate_pr"],
         "LEGACY_BOOTSTRAP_SCOPE")
    need(build.is_v516_bootstrap_review(q), "LEGACY_BOOTSTRAP_REVIEW_IDENTITY")
    if "bootstrap_script_blob" in q:
        need(type(request.get("review_comment")) is int and request["review_comment"] > 0,
             "LEGACY_OWNING_REVIEW_REQUIRED")
        return dict(P01_V516_BOOTSTRAP_PROFILE, target_sha=q["target_sha"],
                    target_tree=q["target_tree"], bootstrap_script_blob=q["bootstrap_script_blob"])
    need("review_comment" not in request, "LEGACY_REVIEW_SCOPE")
    return P01_V516_BOOTSTRAP_PROFILE


def verify_legacy_owning_review(api, repo, request, q):
    # Independent live private PR record, in addition to the fresh public
    # Owner request. Never execute a command or choose a path from this record.
    if "bootstrap_script_blob" not in q:
        return
    comment = shared.get(api, repo, "/issues/comments/" + str(request["review_comment"]))
    reviewed = ("VF-APP01-LEGACY-BOOTSTRAP-REVIEW-V1 SOURCE=" + q["target_sha"] +
                " TREE=" + q["target_tree"] + " BLOB=" + q["bootstrap_script_blob"])
    need(shared.owner(comment.get("user", {})) and comment.get("author_association") == "OWNER" and
         comment.get("id") == request["review_comment"] and
         comment.get("issue_url") == "https://api.github.com/repos/" + repo + "/issues/" + str(request["candidate_pr"]) and
         isinstance(comment.get("created_at"), str) and comment["created_at"] == comment.get("updated_at") and
         isinstance(comment.get("body"), str) and len(comment["body"]) <= 30000 and
         comment["body"].splitlines().count(reviewed) == 1 and
         sum(line.startswith("VF-APP01-LEGACY-BOOTSTRAP-REVIEW-V1")
             for line in comment["body"].splitlines()) == 1,
         "LEGACY_OWNING_REVIEW_IDENTITY")
    anchor = build.P01_V516_BOOTSTRAP_REVIEW
    shared.commit_tree(api, repo, anchor["target_sha"], anchor["target_tree"])
    before = shared.tree_inventory(api, repo, anchor["target_tree"])
    after = shared.tree_inventory(api, repo, q["target_tree"])
    changes = {p for p in before.keys() | after.keys() if before.get(p) != after.get(p)}
    path = build.LEGACY_BOOTSTRAP_PATH
    need(changes <= {path} and before.get(path, ())[:3] ==
         ("blob", "100644", build.LEGACY_BOOTSTRAP_ANCHOR_BLOB) and
         after.get(path, ())[:3] == ("blob", "100644", q["bootstrap_script_blob"]),
         "LEGACY_EXACT_SCRIPT_DELTA")
    cmp = shared.get(api, repo, "/compare/" + anchor["target_sha"] + "..." + q["target_sha"])
    need(cmp.get("status") in ("identical", "ahead") and
         cmp.get("merge_base_commit", {}).get("sha") == anchor["target_sha"], "LEGACY_ANCHOR_ANCESTRY")
    print("P01_V516_LIVE_OWNING_REVIEW=PASS")


def need(ok, code):
    if not ok:
        raise ValueError(code)


def stage():
    run = os.environ["GITHUB_RUN_ID"]
    need(re.fullmatch(r"[1-9][0-9]*", run), "RUN_ID")
    return Path(os.environ["RUNNER_TEMP"]) / ("p01-reviewed-" + run)


def clean_env():
    return {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "TMPDIR") if k in os.environ}


def command(args, *, cwd=ROOT, env=None, timeout=120):
    r = subprocess.run(args, cwd=cwd, env=clean_env() if env is None else env,
                       capture_output=True, timeout=timeout)
    need(r.returncode == 0, "COMMAND_FAILED")
    return r.stdout


def local_git(root, *args):
    return command(["git", "-C", str(root), *args]).decode().strip()


# Already-issued channel preview: fixed official originals, fixed staged
# response identities, no package build and no credential-bearing app bootstrap.
ISSUED_CHANNEL = {
    "schema":"p01-issued-channel/v1",
    "target_sha":"8a2c724377d8755d7254b88fe17753dface713b6",
    "target_tree":"600f545a73b811564eaf206031859750bc38daf0",
    "stage2":"6949aedec711fbde3e5fc2daab7bdf61142887a4",
    "stage3":"0cea787ceb5746bd02132ec3f9eeff1e01bb6aef",
}
ISSUED_CHANNEL_REPO="llhzx2018/system-updates"
ISSUED_CHANNEL_MAIN="ab23d36ee6169e16a863f86588666e5592678c71"
ISSUED_STAGE2_TREE="ba358c24f4b6390ab9ff4a34555ce4722a4b5785"
ISSUED_STAGE3_TREE="615ccebbd70af5b1c0d503cfda17ae595a8a1a9c"
ISSUED_518={"source":"47fb49d6a5ee56126d1b371eb282c1c1274edc41",
    "tree":"a680d54940c79c43cda6bd374f89cfe0de0b2b94","release":471118150,
    "asset":{"id":840603818,"bytes":1877913,"sha256":"31465c42b06899304229a33438d644b6386874d9c6d28034148a0899b3dcd0b6"}}
ISSUED_519={"source":"0f017924aa85ad2b469681a5fbd53b87d342f01a",
    "tree":"74405d15a211389ab36f00783df2ca67e8125202","release":481429158,
    "asset":{"id":878999301,"bytes":4094111,"sha256":"a1144658444f46d4843b21e84e535e30a0398454766dbefb3f5f3370322e22df"}}
ISSUED_LEGACY_BLOB="b2aea9f38693848a2ed5983301c3c25ebbf81797"
ISSUED_PERMANENT_BLOB="5e4d22ee7a6d203b6e42526163d2938c0d8dfa5f"
ISSUED_TRANSPORT={
    "app/CoreUpdates/GitHubClient.php":"7b240d6450805966f7eb9e35a8f4a8778f36934a",
    "app/CoreUpdates/GitHubMajorReleaseMethods.php":"e477c9e94660bfba38e2412994e6275aaf27a061",
    "app/CoreUpdates/UpdateCore.php":"95cd243cd750321639272d20865e7552cb6b67f0",
}

def issued_request(req):
    need(set(req)=={"control","gov","owning","candidate_pr","remote","review"}
         and req["remote"]=="issued-channel" and req["candidate_pr"]==1988
         and req["review"]==ISSUED_CHANNEL,"ISSUED_CHANNEL_EXACT_PROFILE")
    return req["review"]

def issued_manifests(root):
    for name,blob in (("legacy.json",ISSUED_LEGACY_BLOB),("permanent.json",ISSUED_PERMANENT_BLOB)):
        raw=shared.local_file(root,name)
        need(build.git_blob(raw)==blob,"ISSUED_STAGED_MANIFEST_BLOB")
        m=shared.load(raw)
        expected={"schema_version":"1.0","project_id":"P01","component_id":"APP",
                  "enabled":True,"current_version":"2.47.518","target_version":"2.47.519",
                  "from_versions":["2.47.518"],"update_type":"ATOMIC","schema_from":"2026102201",
                  "schema_to":"2026102201","release_tag":"v2.47.519","release_id":481429158,
                  "asset_name":"VF_Start_V2.47.519_UPDATE.zip","asset_bytes":4094111,
                  "asset_sha256":ISSUED_519["asset"]["sha256"],"backup_required":True,"rollback_supported":True}
        if name=="legacy.json":
            expected.update(repository="llhzx2018/vf-start",product_identity=ISSUED_519["source"])
            need(not set(m)&{"identity_mode","repository_id","channel_repository_id","asset_id",
                             "release_product_commit","release_product_tree"},"ISSUED_LEGACY_MODE")
        else:
            expected.update(repository=PRODUCT,identity_mode="permanent-v1",repository_id=1332761748,
                            channel_repository_id=1334867234,asset_id=878999301,
                            release_product_commit=ISSUED_519["source"],release_product_tree=ISSUED_519["tree"])
        need(all(type(m.get(k)) is type(v) and m[k]==v for k,v in expected.items()),"ISSUED_MANIFEST_POLICY")

def issued_read(root,req):
    q=issued_request(req)
    api=shared.ReadOnly()
    shared.registry_scope(shared.gov_registry(api,req["gov"]),"APP01")
    repo=shared.scope(api,"APP01")
    shared.main_is(api,repo,q["target_sha"])
    shared.commit_tree(api,repo,q["target_sha"],q["target_tree"])
    pr=shared.get(api,repo,"/pulls/1988")
    need(pr.get("merged") is True and pr.get("merge_commit_sha")==q["target_sha"]
         and shared.owner(pr.get("user",{})) and pr["base"]["repo"]["id"]==pr["head"]["repo"]["id"]==1332761748
         and pr["base"]["ref"]=="main","ISSUED_OWNING_MERGE")
    need(shared.text_at(api,repo,q["target_tree"],"docs/authority/CURRENT.md")[1]==req["owning"],"ISSUED_OWNING_CURRENT")
    ch=ISSUED_CHANNEL_REPO
    c=shared.get(api,ch)
    need(c.get("id")==1334867234 and c.get("full_name")==ch and c.get("private") is True
         and c.get("default_branch")=="main","ISSUED_CHANNEL_SCOPE")
    shared.main_is(api,ch,ISSUED_CHANNEL_MAIN)
    pr=shared.get(api,ch,"/pulls/1001")
    need(pr.get("state")=="open" and pr.get("draft") is True and shared.owner(pr.get("user",{}))
         and pr["base"]["repo"]["id"]==pr["head"]["repo"]["id"]==1334867234
         and pr["base"]["ref"]=="main" and pr["base"]["sha"]==ISSUED_CHANNEL_MAIN
         and pr["head"]["sha"]==q["stage2"],"ISSUED_STAGE2_DRAFT")
    shared.commit_tree(api,ch,q["stage2"],ISSUED_STAGE2_TREE)
    third=shared.commit_tree(api,ch,q["stage3"],ISSUED_STAGE3_TREE)
    need([p["sha"] for p in third["parents"]]==[q["stage2"]] and
         shared.get(api,ch,"/git/ref/heads/release/a01-v247519-stage3-after-v518-transition")["object"]["sha"]==q["stage3"],
         "ISSUED_STAGE3_PARENT")
    a=shared.tree_inventory(api,ch,ISSUED_STAGE2_TREE)
    b=shared.tree_inventory(api,ch,ISSUED_STAGE3_TREE)
    need({k for k in set(a)|set(b) if a.get(k)!=b.get(k)}=={"projects/P01.json"},"ISSUED_STAGE3_DIFF")
    need(shared.text_at(api,ch,ISSUED_STAGE2_TREE,"projects/P01.json")[1]=="42148ce264423b235c33a5d69d56a9627844213a"
         and shared.text_at(api,ch,ISSUED_STAGE2_TREE,"projects/P01-PERMANENT.json")[1]==ISSUED_PERMANENT_BLOB,
         "ISSUED_STAGE2_PRESERVED")
    for path,name,blob in (("projects/P01.json","legacy.json",ISSUED_LEGACY_BLOB),
                           ("projects/P01-PERMANENT.json","permanent.json",ISSUED_PERMANENT_BLOB)):
        raw,actual=shared.text_at(api,ch,ISSUED_STAGE3_TREE,path)
        need(actual==blob,"ISSUED_CHANNEL_BLOB")
        shared.write_private(root/name,raw.encode())
    issued_manifests(root)
    for version,profile,name in (("2.47.518",ISSUED_518,"VF-Start-V2.47.518-FULL.zip"),
                                 ("2.47.519",ISSUED_519,"VF_Start_V2.47.519_UPDATE.zip")):
        shared.tag_identity(api,repo,"v"+version,profile["source"])
        shared.commit_tree(api,repo,profile["source"],profile["tree"])
        rel=shared.get(api,repo,"/releases/tags/v"+version)
        need(rel.get("id")==profile["release"] and rel.get("tag_name")=="v"+version and
             rel.get("draft") is False and rel.get("prerelease") is False,"ISSUED_RELEASE")
        rows=[r for r in rel.get("assets",[]) if r.get("name")==name]
        need(len(rows)==1,"ISSUED_ASSET_UNIQUE")
        spec=profile["asset"]
        shared.asset_receipt(rows[0],name,spec,spec["id"])
        if version=="2.47.518":
            shared.write_private(root/"source-full.zip",shared.remote_bytes(api,repo,spec["id"],spec))
    print("P01_ISSUED_CHANNEL_INPUTS=PASS;WRITES=0")

def issued_inspect(root,req):
    q=issued_request(req)
    need(local_git(CANDIDATE,"rev-parse","HEAD")==q["target_sha"] and
         local_git(CANDIDATE,"rev-parse","HEAD^{tree}")==q["target_tree"] and
         not local_git(CANDIDATE,"status","--porcelain"),"ISSUED_EXACT_CHECKOUT")
    issued_manifests(root)
    files=build.archive_files(build.checked_archive(root/"source-full.zip",ISSUED_518["asset"]))
    need(files.get("VERSION.txt",b"").strip()==b"2.47.518" and
         all(k in files and build.git_blob(files[k])==v for k,v in ISSUED_TRANSPORT.items()),"ISSUED_SOURCE_BLOBS")
    shared.write_private(root/"issued-inspected.json",json.dumps(q).encode())
    print("P01_ISSUED_SOURCE_ARCHIVE=PASS")

def issued_php(root,code,args,marker,credential=False,timeout=240):
    env=clean_env()
    if credential:
        # This is the only invocation that receives the existing read
        # credential; callsite loads only exact pinned transport classes.
        env["VF_PRIVATE_READ_TOKEN"]=os.environ["GH_TOKEN"]
    r=subprocess.run(["php","-d","display_errors=0","-d","log_errors=0","-r",code,*map(str,args)],
                     cwd=root,env=env,capture_output=True,timeout=timeout)
    lines=r.stdout.decode(errors="replace").splitlines()
    if r.returncode or marker not in lines:
        for line in lines:
            if re.fullmatch(r"P01_ISSUED_STOP=[A-Z0-9_]{1,90}",line):print(line,flush=True)
        raise ValueError("ISSUED_PHP_PHASE_FAILED")
    print(marker,flush=True)

def issued_prepare(root,req):
    import http.cookiejar,urllib.request,urllib.parse,time
    q=issued_request(req)
    need(shared.load(shared.local_file(root,"issued-inspected.json"))==q,"ISSUED_INSPECT_REQUIRED")
    issued_manifests(root)
    site=root/"issued-site"
    site.mkdir(mode=0o700)
    for name,raw in build.archive_files(build.checked_archive(root/"source-full.zip",ISSUED_518["asset"])).items():
        path=site/name
        path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
        shared.write_private(path,raw)
        path.chmod(0o644)
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    url="http://127.0.0.1:18512/setup.php"
    with (root/"issued-setup.log").open("wb") as log:
        proc=subprocess.Popen(["php","-S","127.0.0.1:18512","-t",str(site)],
                              cwd=site,env=clean_env(),stdout=log,stderr=log)
        try:
            for _ in range(40):
                need(proc.poll() is None,"ISSUED_SETUP_SERVER")
                try:
                    with opener.open(url,timeout=2) as r:html=r.read(2*1024*1024).decode()
                    break
                except OSError:time.sleep(.25)
            else:raise ValueError("ISSUED_SETUP_UNAVAILABLE")
            token=re.search(r'name="setup_csrf"\s+value="([^"]+)"',html)
            need(token is not None,"ISSUED_SETUP_CSRF")
            body=urllib.parse.urlencode({"setup_csrf":token[1],"site_title":"Issued channel isolated test",
                   "admin_password":"ReleaseGate!18512","admin_password_confirm":"ReleaseGate!18512"}).encode()
            with opener.open(url,data=body,timeout=60) as r:r.read(2*1024*1024)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:proc.wait(timeout=5)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()
    need(b"VERIFY_PASS=YES" in command(["php",str(site/"cli/verify.php")],cwd=site,timeout=90).splitlines(),
         "ISSUED_INSTALL_VERIFY")
    issued_php(root,r'''
try {
require $argv[1]."/app/bootstrap.php";
$repo=new VfRepository(vf_db());
$cat=$repo->createCategory(["name"=>"Issued channel sentinel","description"=>"","icon"=>"","is_private"=>1,"sort_order"=>0]);
$link=$repo->saveLink(null,["surface"=>"start","category_id"=>$cat,"title"=>"Issued channel sentinel","url"=>"https://example.invalid/p01-issued-channel","description"=>"must survive","tags"=>["issued-channel"],"is_private"=>1,"is_pending"=>0]);
if((int)$link["id"]<1||!file_put_contents($argv[2],(string)$link["id"],LOCK_EX))throw new RuntimeException();
echo "P01_ISSUED_V518_REAL_INSTALL=PASS\n";
}catch(Throwable $e){echo "P01_ISSUED_STOP=INSTALL_OR_SENTINEL\n";exit(1);}
''',[site,root/"sentinel-id"],"P01_ISSUED_V518_REAL_INSTALL=PASS")
    shared.write_private(root/"issued-prepared.json",json.dumps(q).encode())

def issued_remote(root,req):
    q=issued_request(req)
    need(shared.load(shared.local_file(root,"issued-prepared.json"))==q,"ISSUED_PREPARE_REQUIRED")
    issued_manifests(root)
    site=root/"issued-site"
    for path,blob in ISSUED_TRANSPORT.items():
        need(build.git_blob(shared.local_file(site,path))==blob,"ISSUED_INSTALLED_TRANSPORT_DRIFT")
    need(shared.local_file(site,"VERSION.txt").strip()==b"2.47.518","ISSUED_INSTALLED_VERSION")
    api=shared.ReadOnly()
    shared.main_is(api,ISSUED_CHANNEL_REPO,ISSUED_CHANNEL_MAIN)
    shared.main_is(api,PRODUCT,q["target_sha"])
    issued_php(root,r'''
function ok($x,$c){if(!$x)throw new RuntimeException($c);}
try{
require $argv[1]."/app/CoreUpdates/GitHubClient.php";
require $argv[1]."/app/CoreUpdates/UpdateCore.php";
$m=json_decode(file_get_contents($argv[2]),true,512,JSON_THROW_ON_ERROR);
$c=new CoreUpdates\GitHubClient(getenv("VF_PRIVATE_READ_TOKEN"));
$core=new CoreUpdates\UpdateCore("P01","APP");
$live=$c->fetchProjectManifest("llhzx2018/core-updates","P01.json","main");
ok(($live["target_version"]??null)==="2.47.516"&&($live["from_versions"]??null)===["2.47.515"],"LIVE_LEGACY_DRIFT");
// The original client admits only main. Replay the exact staged response,
// not an alternate ref or an activated channel.
ok(($core->check("2.47.518","2026102201",$m)["status"]??null)==="AVAILABLE","LEGACY_OFFER");
foreach(["2.47.515","2.47.516","2.47.517"] as $v)
ok(($core->check($v,"2026102201",$m)["status"]??null)==="BLOCKED_SOURCE_VERSION","OLD_SOURCE");
ok(!file_exists($argv[3]),"DESTINATION_EXISTS");
$a=$c->downloadReleaseAsset($m["repository"],$m["release_tag"],$m["asset_name"],$argv[3]);
ok(($a["id"]??null)===878999301&&($a["size"]??null)===4094111&&($a["state"]??null)==="uploaded","ASSET_IDENTITY");
ok(($core->verifyPackage($argv[3],$m)["status"]??null)==="VERIFIED","ASSET_INTEGRITY");
echo "P01_ISSUED_V518_REAL_REMOTE_DOWNLOAD=PASS\n";
}catch(Throwable $e){$m=$e->getMessage();echo "P01_ISSUED_STOP=".(preg_match('/^[A-Z][A-Z0-9_]{1,89}$/D',$m)?$m:"REMOTE_CLIENT_FAILURE")."\n";exit(1);}
''',[site,root/"legacy.json",root/"issued-update.zip"],"P01_ISSUED_V518_REAL_REMOTE_DOWNLOAD=PASS",credential=True,timeout=300)
    build.checked_archive(root/"issued-update.zip",ISSUED_519["asset"])
    shared.write_private(root/"issued-remote.json",json.dumps(q).encode())

def issued_apply(root,req):
    q=issued_request(req)
    need(shared.load(shared.local_file(root,"issued-remote.json"))==q,"ISSUED_REMOTE_REQUIRED")
    issued_manifests(root)
    site=root/"issued-site"
    raw=build.checked_archive(root/"issued-update.zip",ISSUED_519["asset"])
    need(set(build.archive_files(raw))=={"repair-v2.47.519.php"},"ISSUED_ATOMIC_INVENTORY")
    # Only the staged response and original remotely downloaded ZIP are
    # replayed. Native prepare/install owns real backup and Atomic mutation.
    issued_php(root,r'''
function ok($x,$c){if(!$x)throw new RuntimeException($c);}
$phase="PREPARE_INPUT";
try{
require $argv[1]."/app/bootstrap.php";require_once $argv[1]."/app/UpdateManager.php";
$m=json_decode(file_get_contents($argv[2]),true,512,JSON_THROW_ON_ERROR);
$raw=file_get_contents($argv[3]);
ok(VF_VERSION==="2.47.518"&&strlen($raw)===4094111&&hash("sha256",$raw)===$m["asset_sha256"],"PREPARE_INPUT");
$u=new VfUpdateManager(vf_db(),[
"manifest_fetcher"=>function($r,$f,$ref)use($m){ok($r==="llhzx2018/core-updates"&&$f==="P01.json"&&$ref==="main","LEGACY_CHANNEL_ROUTE");return $m;},
"asset_downloader"=>function($offer,$dst)use($m,$raw){ok($offer===$m&&!file_exists($dst),"PREPARE_OFFER_DRIFT");ok(file_put_contents($dst,$raw,LOCK_EX)===strlen($raw)&&chmod($dst,0600),"STAGE_WRITE");return ["id"=>878999301,"size"=>strlen($raw)];}
]);
$phase="MANAGER_DISCOVERY";$c=$u->check();
ok(($c["ok"]??false)===true&&($c["available"]??false)===true&&($c["can_update"]??false)===true&&$c["latest_version"]==="2.47.519",$phase);
$phase="MANAGER_PREPARE";$p=$u->prepare();
ok(($p["ok"]??false)===true&&($p["from_version"]??null)==="2.47.518"&&($p["to_version"]??null)==="2.47.519",$phase);
$phase="MANAGER_INSTALL";$r=$u->install($p["operation_id"]);
ok(($r["ok"]??false)===true&&($r["updated"]??false)===true&&$r["to_version"]==="2.47.519",$phase);
echo "P01_ISSUED_V518_NATIVE_PREPARE_INSTALL=PASS\n";
}catch(Throwable $e){$m=$e->getMessage();echo "P01_ISSUED_STOP=".(preg_match('/^[A-Z][A-Z0-9_]{1,89}$/D',$m)?$m:$phase)."\n";exit(1);}
''',[site,root/"legacy.json",root/"issued-update.zip"],"P01_ISSUED_V518_NATIVE_PREPARE_INSTALL=PASS",timeout=480)
    need(shared.local_file(site,"VERSION.txt").strip()==b"2.47.519","ISSUED_TARGET_VERSION")
    need(b"VERIFY_PASS=YES" in command(["php",str(site/"cli/verify.php")],cwd=site,timeout=90).splitlines(),"ISSUED_TARGET_VERIFY")
    issued_php(root,r'''
function ok($x,$c){if(!$x)throw new RuntimeException($c);}
try{
require $argv[1]."/app/bootstrap.php";require_once $argv[1]."/app/UpdateManager.php";
$m=json_decode(file_get_contents($argv[2]),true,512,JSON_THROW_ON_ERROR);
ok(VF_VERSION==="2.47.519","TARGET_VERSION");$db=vf_db();
$s=$db->prepare("SELECT title,is_private FROM links WHERE id=?");
$s->execute([(int)trim(file_get_contents($argv[3]))]);$row=$s->fetch(PDO::FETCH_ASSOC);
ok($row&&$row["title"]==="Issued channel sentinel"&&(int)$row["is_private"]===1,"SENTINEL_PRESERVATION");
ok($db->query("PRAGMA integrity_check")->fetchColumn()==="ok"&&count($db->query("PRAGMA foreign_key_check")->fetchAll())===0,"DATABASE_INTEGRITY");
$core=new CoreUpdates\UpdateCore("P01","APP",1332761748,1334867234);
ok(($core->check("2.47.519","2026102201",$m)["status"]??null)==="UP_TO_DATE","PERMANENT_BASELINE");
$u=new VfUpdateManager($db,["manifest_fetcher"=>function($r,$f,$ref)use($m){ok($f==="P01-PERMANENT.json"&&$ref==="main","PERMANENT_CHANNEL_ROUTE");return $m;}]);
$c=$u->check();
ok(($c["ok"]??false)===true&&($c["available"]??true)===false&&($c["can_update"]??true)===false&&($c["notification_pending"]??true)===false&&($c["install_recovery"]["required"]??true)===false&&$c["latest_version"]==="2.47.519","PERMANENT_MANAGER_BASELINE");
echo "P01_ISSUED_V519_PERMANENT_SAME_VERSION=PASS\n";
}catch(Throwable $e){$m=$e->getMessage();echo "P01_ISSUED_STOP=".(preg_match('/^[A-Z][A-Z0-9_]{1,89}$/D',$m)?$m:"TARGET_MANAGER_FAILURE")."\n";exit(1);}
''',[site,root/"permanent.json",root/"sentinel-id"],"P01_ISSUED_V519_PERMANENT_SAME_VERSION=PASS")
    print("P01_ISSUED_CHANNEL_PREVIEW=PASS;STAGED_MANIFEST_REPLAY=YES;CHANNEL_WRITES=0")



# APP02 consumer of the same reviewed-self-upgrade lane. No build, apply,
# publisher, arbitrary source or extra credential-bearing product execution.
APP02_ISSUED_REVIEW={
    "schema":"app02-issued-channel/v1",
    "source":"3ec5068c7f52e73915ee2d4f72434731b27aa408",
    "tree":"e2e1375cb3580ab7dd3ad63f61a0036e4e73e017",
    "channel_source":"c307cdda4781224c88b08cd655e869e1d6eb2ca9",
    "channel_tree":"2085b2b09799183951ac438231da3650e2547859",
    "mirror_source":"88f16f220586f8fce68c4bb09d2ec8ec53000157",
    "mirror_tree":"1fbdc6021ef8423fab0855de3373fee37eea2173",
}
APP02_REPO="llhzx2018/app-library"
APP02_CHANNEL="llhzx2018/system-updates"
APP02_CHANNEL_BASE="1be3cf8fa4cbb5d5ed2da4d6b8999cc9e1d6a43f"
APP02_LEGACY_BLOB="f2a58b354a680976c9dfb89e7a35d2383a2f1c8c"
APP02_PERMANENT_BLOB="d2c5702142a67182826dbc4ae657b62c18d253eb"
APP02_OLD_BLOB="e191fb428c57cf1bfd1768db98853869cd23208d"
APP02_FULL={"id":747862273,"bytes":7389380,"sha256":"88dd21c77d7b1843fc756baa8d03ad4ad30b3b59e8ceb9414176428d7fb34307"}
APP02_UPDATE={"id":879923229,"bytes":8512974,"sha256":"bca9a0ef6108db1d8c629add6cf8bf62924281ad2dbdb19d88c5fc5c698f4af1"}
APP02_OLD_TRANSPORT={"GitHubClient.php":"1b695a293df491580fcaa0bf337f67d04378ae4b","UpdateCore.php":"77271cfc8ea0bbd79fe09c8bfcff95b77f6fd775","UpdateAdapter.php":"e10fd411a73d131362fa2f0e98261ae5b567a7de"}
APP02_NEW_TRANSPORT={"GitHubClient.php":"d68c767338417ab17e7868aba6f8d3f288ed11f7","UpdateCore.php":"cd112977a40e9996470755b58f1fbb4cbf13c9aa","UpdateAdapter.php":"94b97a018d4266bf568e3963c8cc412b1d37d1ac","RepositoryIdentity.php":"07a30f845a70a53c1b1e9b19827f925392b6c542"}

def app02_request(req):
    need(set(req)=={"control","gov","owning","candidate_pr","remote","review"} and
         req["remote"]=="app02-issued-channel" and req["candidate_pr"]==275 and
         req["review"]==APP02_ISSUED_REVIEW,"APP02_EXACT_PROFILE")
    return req["review"]

def app02_read(root,req):
    q=app02_request(req);api=shared.ReadOnly()
    shared.registry_scope(shared.gov_registry(api,req["gov"]),"APP02")
    repo=shared.scope(api,"APP02")
    shared.commit_tree(api,repo,q["source"],q["tree"])
    pr=shared.get(api,repo,"/pulls/275")
    need(pr.get("merged") is True and pr["head"]["sha"]==q["source"] and
         shared.owner(pr["user"]) and pr["head"]["repo"]["id"]==pr["base"]["repo"]["id"]==1332761996 and pr["base"]["ref"]=="main","APP02_MERGED_ORIGINAL")
    need(shared.text_at(api,repo,q["tree"],"docs/authority/CURRENT.md")[1]==req["owning"],"APP02_OWNING_CURRENT")
    ch=shared.get(api,APP02_CHANNEL)
    need(ch.get("id")==1334867234 and ch.get("full_name")==APP02_CHANNEL and ch.get("private") is True and ch.get("default_branch")=="main","APP02_CHANNEL_SCOPE")
    shared.main_is(api,APP02_CHANNEL,APP02_CHANNEL_BASE)
    for repository,number,rid,source,tree,paths in (
        (APP02_CHANNEL,1013,1334867234,q["channel_source"],q["channel_tree"],{"projects/P02.json","projects/P02-PERMANENT.json"}),
        (CONTROL,5032,shared.RID,q["mirror_source"],q["mirror_tree"],{"projects/P02.json"})):
        pr=shared.get(api,repository,"/pulls/"+str(number))
        need(pr["state"]=="open" and pr["draft"] is True and shared.owner(pr["user"]) and
             pr["head"]["sha"]==source and pr["head"]["repo"]["id"]==pr["base"]["repo"]["id"]==rid and pr["base"]["ref"]=="main","APP02_CHANNEL_DRAFT")
        shared.commit_tree(api,repository,source,tree)
        changes=shared.get(api,repository,"/pulls/"+str(number)+"/files?per_page=100")
        need(len(changes)==pr["changed_files"]==len(paths) and {x["filename"] for x in changes}==paths,"APP02_CHANNEL_DIFF")
    for path,name,pin in (("projects/P02.json","app02-legacy.json",APP02_LEGACY_BLOB),
                         ("projects/P02-PERMANENT.json","app02-permanent.json",APP02_PERMANENT_BLOB)):
        raw,actual=shared.text_at(api,APP02_CHANNEL,q["channel_tree"],path)
        need(actual==pin and build.git_blob(raw.encode())==pin,"APP02_CHANNEL_BLOB")
        shared.write_private(root/name,raw.encode())
    need(shared.text_at(api,CONTROL,q["mirror_tree"],"projects/P02.json")[1]==APP02_LEGACY_BLOB,"APP02_MIRROR_BLOB")
    for version,source,tree,release,name,spec in (
        ("2.5.131","f5dd7782e6fcae14a6ca04b8a263e1bee09f74e7","db05dd28e9068996d2f6e779a613338ee1281611",445383229,"VF_Library_V2.5.131_FULL.zip",APP02_FULL),
        ("2.5.132",q["source"],q["tree"],481721274,"VF_Library_V2.5.132_UPDATE.zip",APP02_UPDATE)):
        shared.tag_identity(api,repo,"v"+version,source)
        if version=="2.5.131":shared.commit_tree(api,repo,source,tree)
        rel=shared.get(api,repo,"/releases/"+str(release))
        need(rel["id"]==release and rel["tag_name"]=="v"+version and rel["draft"] is False and rel["prerelease"] is False,"APP02_ISSUED_RELEASE")
        rows=[x for x in rel["assets"] if x["name"]==name]
        need(len(rows)==1,"APP02_ISSUED_ASSET")
        shared.asset_receipt(rows[0],name,spec,spec["id"])
        if version=="2.5.131":
            shared.write_private(root/"app02-full.zip",shared.remote_bytes(api,repo,spec["id"],spec))
    print("APP02_ISSUED_CHANNEL_INPUTS=PASS;WRITES=0",flush=True)

def app02_extract(root,archive,spec,version,prefix,pins):
    import zipfile,stat
    raw=build.checked_archive(root/archive,spec)
    import io
    dest=root/version;dest.mkdir(mode=0o700)
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        names=z.infolist()
        need(0<len(names)<=40000,"APP02_ARCHIVE_INVENTORY")
        for name,pin in pins.items():
            path=prefix+"app/CoreUpdates/"+name
            rows=[i for i in names if i.filename==path]
            need(len(rows)==1,"APP02_ARCHIVE_MEMBER")
            i=rows[0]
            need(not i.is_dir() and not i.flag_bits&1 and stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG) and 0<i.file_size<1024*1024,"APP02_ARCHIVE_FILE")
            data=z.read(i)
            need(len(data)==i.file_size and build.git_blob(data)==pin,"APP02_ISSUED_TRANSPORT_DRIFT")
            shared.write_private(dest/name,data)
    print("APP02_ISSUED_"+version+"_TRANSPORT=PASS",flush=True)

def app02_inspect(root,req):
    app02_request(req)
    for name,pin in (("app02-legacy.json",APP02_LEGACY_BLOB),("app02-permanent.json",APP02_PERMANENT_BLOB)):
        need(build.git_blob(shared.local_file(root,name))==pin,"APP02_STAGED_MANIFEST")
    app02_extract(root,"app02-full.zip",APP02_FULL,"131","",APP02_OLD_TRANSPORT)
    shared.write_private(root/"app02-inspected.json",json.dumps(req).encode())

def app02_remote(root,req):
    app02_request(req)
    need(shared.load(shared.local_file(root,"app02-inspected.json"))==req,"APP02_INSPECT_REQUIRED")
    for name,pin in APP02_OLD_TRANSPORT.items():
        need(build.git_blob(shared.local_file(root/"131",name))==pin,"APP02_TRANSPORT_DRIFT")
    issued_php(root,r'''
function ok($v,$s){if(!$v)throw new RuntimeException($s);}
$phase="INIT";
try{
ok(function_exists("curl_init"),"APP02_PHP_CURL_MISSING");
require $argv[1]."/UpdateAdapter.php";require $argv[1]."/GitHubClient.php";require $argv[1]."/UpdateCore.php";
$m=json_decode(file_get_contents($argv[2]),true,512,JSON_THROW_ON_ERROR);
$phase="LIVE_LEGACY";$anon=new CoreUpdates\GitHubClient("");
$live=$anon->fetchProjectManifest("llhzx2018/core-free-runner-public","P02.json","main");
ok($live["target_version"]==="2.5.131"&&$live["from_versions"]===["2.5.130"],"APP02_LIVE_LEGACY_DRIFT");
$phase="STAGED_LEGACY";$stage=$anon->fetchProjectManifest("llhzx2018/core-free-runner-public","P02.json","88f16f220586f8fce68c4bb09d2ec8ec53000157");
ok($stage===$m&&$m["repository"]==="llhzx2018/vf-library"&&$m["from_versions"]===["2.5.131"]&&$m["target_version"]==="2.5.132"&&!isset($m["identity_mode"]),"APP02_LEGACY_STAGED");
$phase="LEGACY_CONTRACT";$core=new CoreUpdates\UpdateCore("P02","APP");
ok($core->check("2.5.131","2401",$m)["status"]==="AVAILABLE","APP02_LEGACY_AVAILABLE");
ok($core->check("2.5.130","2401",$m)["status"]==="BLOCKED_SOURCE_VERSION","APP02_LEGACY_OLD_SOURCE");
ok($core->check("2.5.131","2400",$m)["status"]==="BLOCKED_SCHEMA","APP02_LEGACY_SCHEMA");
$phase="LEGACY_AUTH";ok(is_string(getenv("VF_PRIVATE_READ_TOKEN"))&&getenv("VF_PRIVATE_READ_TOKEN")!=="","APP02_PRIVATE_READ_MISSING");$c=new CoreUpdates\GitHubClient(getenv("VF_PRIVATE_READ_TOKEN"));
$phase="LEGACY_DOWNLOAD";$a=$c->downloadReleaseAsset($m["repository"],$m["release_tag"],$m["asset_name"],$argv[3]);
$phase="LEGACY_BYTES";ok($a["id"]===879923229&&$a["size"]===8512974&&$a["state"]==="uploaded","APP02_LEGACY_ASSET");
ok($core->verifyPackage($argv[3],$m)["status"]==="VERIFIED","APP02_LEGACY_BYTES");
echo "APP02_ISSUED_LEGACY_NATIVE_REMOTE_DOWNLOAD=PASS\n";
}catch(Throwable $e){
$m=$e->getMessage();$reason="UNKNOWN";
if(preg_match('/^[A-Z0-9_]{1,60}$/D',$m))$reason=$m;
elseif(preg_match('/HTTP ([0-9]{1,3})/',$m,$a))$reason="HTTP_".$a[1];
elseif(str_contains($m,"授权已失效"))$reason="HTTP_401";
elseif(str_contains($m,"授权权限不足"))$reason="HTTP_403";
elseif(str_contains($m,"Could not resolve"))$reason="DNS";
elseif(str_contains($m,"timed out"))$reason="TIMEOUT";
elseif(str_contains($m,"SSL certificate"))$reason="TLS_CERT";
elseif(str_contains($m,"cURL"))$reason="CURL_INIT";
elseif(str_contains($m,"Asset 不存在"))$reason="ASSET_MISSING";
elseif(str_contains($m,"Tag 与更新清单不一致"))$reason="TAG_MISMATCH";
elseif(str_contains($m,"Draft"))$reason="RELEASE_DRAFT";
elseif(str_contains($m,"预发布"))$reason="RELEASE_PRERELEASE";
elseif(str_contains($m,"无法读取 GitHub Release Asset 列表"))$reason="RELEASE_FORMAT";
elseif(str_contains($m,"非法项目清单文件名"))$reason="MANIFEST_FILENAME";
elseif(str_contains($m,"更新清单不是有效"))$reason="MANIFEST_FORMAT";
elseif(str_contains($m,"staging"))$reason="STAGING_DIRECTORY";
elseif(str_contains($m,"无法创建下载文件"))$reason="STAGING_FILE";
elseif($e instanceof JsonException)$reason="JSON_DECODE";
elseif($e instanceof TypeError)$reason="TYPE_ERROR";
elseif($e instanceof Error)$reason=str_contains($m,"undefined function")?"UNDEFINED_FUNCTION":"PHP_ERROR";
echo "P01_ISSUED_STOP=APP02_".$phase."_".$reason."\n";exit(1);}
''',[root/"131",root/"app02-legacy.json",root/"app02-update.zip"],"APP02_ISSUED_LEGACY_NATIVE_REMOTE_DOWNLOAD=PASS",credential=True,timeout=300)
    # The new client comes from the exact UPDATE just downloaded by the
    # historical client, not another blob fetch or a re-created package.
    app02_extract(root,"app02-update.zip",APP02_UPDATE,"132","payload/",APP02_NEW_TRANSPORT)
    issued_php(root,r'''
function ok($v,$s){if(!$v)throw new RuntimeException($s);}
try{
require $argv[1]."/UpdateAdapter.php";require $argv[1]."/GitHubClient.php";require $argv[1]."/UpdateCore.php";
$m=json_decode(file_get_contents($argv[2]),true,512,JSON_THROW_ON_ERROR);
$c=CoreUpdates\GitHubClient::forPermanent(getenv("VF_PRIVATE_READ_TOKEN"),1334867234,1332761996);
$a=$c->resolveRepository(1334867234,"llhzx2018/system-updates",true,"main");
$b=$c->resolveRepository(1332761996,"llhzx2018/app-library",true,"main");
ok($a["id"]===1334867234&&$b["id"]===1332761996,"APP02_PERMANENT_IDS");
$core=new CoreUpdates\UpdateCore("P02","APP",1332761996,1334867234);
ok($m["release_id"]===481721274&&$m["asset_id"]===879923229&&$m["release_product_commit"]==="3ec5068c7f52e73915ee2d4f72434731b27aa408"&&$m["release_product_tree"]==="e2e1375cb3580ab7dd3ad63f61a0036e4e73e017","APP02_PERMANENT_RELEASE");
ok($core->check("2.5.131","2401",$m)["status"]==="AVAILABLE","APP02_PERMANENT_AVAILABLE");
ok($core->check("2.5.132","2401",$m)["status"]==="UP_TO_DATE","APP02_PERMANENT_NO_REPEAT");
ok($core->verifyPackage($argv[3],$m)["status"]==="VERIFIED","APP02_PERMANENT_BYTES");
$bad=$m;$bad["repository_id"]=1332761748;
ok($core->check("2.5.131","2401",$bad)["status"]==="BLOCKED_IDENTITY","APP02_PERMANENT_WRONG_ID");
$bad=$m;unset($bad["identity_mode"]);
ok($core->check("2.5.131","2401",$bad)["status"]==="BLOCKED_IDENTITY","APP02_PERMANENT_DOWNGRADE");
echo "APP02_ISSUED_PERMANENT_STAGED_NATIVE_IDENTITY=PASS\n";
}catch(Throwable $e){$m=$e->getMessage();echo "P01_ISSUED_STOP=".(preg_match('/^[A-Z0-9_]{1,90}$/D',$m)?$m:"APP02_PERMANENT_REMOTE_FAILURE")."\n";exit(1);}
''',[root/"132",root/"app02-permanent.json",root/"app02-update.zip"],"APP02_ISSUED_PERMANENT_STAGED_NATIVE_IDENTITY=PASS",credential=True,timeout=180)
    print("APP02_ISSUED_CHANNEL_PREVIEW=PASS;MAIN_CHANNEL_UNCHANGED",flush=True)


# APP01 permanent-channel preview: exact v519 issued transport and v520
# official UPDATE. Only the single staged manifest GET is redirected to its
# immutable Draft commit inside this isolated witness; all other reads and
# the unmodified client identity, download and provenance checks stay real.
V520_CHANNEL = {
    "schema": "p01-v520-permanent-channel/v1",
    "source": "1cd1229765a3965d9578e2fd8b991c650b555a07",
    "tree": "c8876c2a1a5472ac330edc3ebbbeb69b1c23cfb8",
    "integrated_source": "a801a6e6293187e33e1a45c42d72c894bf33cd21",
    "channel_source": "d3e15901ebca8351db47329a69de5d341f416cbd",
    "channel_tree": "f5cb0975ad578d3607ba54b5b8cdae950e403e79",
}
V520_CHANNEL_BASE = "b53bfc0da9b4b8f0f50423e197ae50d1df5fb032"
V520_CHANNEL_BLOB = "60e2dee77896e7a69fdedc16e6f150c4708f1d9c"
V519_FULL = {"id":878999226,"bytes":1892346,
             "sha256":"57948799941daf04c9fc7e2bba204801638b2149ae5cee72816b0b7439f6f676"}
V520_UPDATE = {"id":880420388,"bytes":4096266,
               "sha256":"3bf86c023a55d92591c98890b5eefb236d85744d829db2dd45b29af5b4399149"}
V519_PERMANENT_TRANSPORT = {
    "PermanentGitHubClient.php":"b7f4450dfd00eeb519b9691fd77a400e5fa3524d",
    "PermanentGitHubTransport.php":"cb5664e51e8a6cdadcf9803572b98b086556de2f",
    "RepositoryIdentity.php":"07a30f845a70a53c1b1e9b19827f925392b6c542",
    "UpdateCore.php":"0225bc8ca6b0869c49f859641e3265eb1d553cd7",
    "UpdateAdapter.php":"94b97a018d4266bf568e3963c8cc412b1d37d1ac",
}

V520_HTTP = {**V520_CHANNEL, "schema":"p01-v520-native-http/v1"}
V520_HISTORY_FPM = {**V520_CHANNEL, "schema":"p01-v520-history-fpm/v1"}
V518_UPDATE = {"id":840603822,"bytes":4067215,"sha256":"e704f767b855a0d5fd21516cc36329aa9b5eff4870c45f71b82930a43c4bbe14"}
V520_CHANNEL_MERGED = "c2672a032d3cb42bb10f08720fa801e430c01349"
# A targeted negative continuation, not a re-run of the two existing PASSes.
V520_DRIFT = {**V520_CHANNEL, "schema":"p01-v520-drift-diagnostic/v1"}
V520_LOCK = {**V520_CHANNEL, "schema":"p01-v520-lock-contention/v1"}
V520_DIAGNOSTIC_SOURCE = "e534a2892987ae4b3052dcf4a28654ae79dd6ee7"
V520_DIAGNOSTIC_TREE = "57368bd5e2bac9423cac0ee6b8d5f1fd690b282d"
V520_DIAGNOSTIC_FILES = {
    "app/UpdateFailureMethods.php":"dd9f2720211ffa6a8c7db96f604125159384ef11",
    "app/UpdateManager.php":"bd8beca7b55fa50e088c0857477731f7701fa041",
    "assets/update-core.js":"93282e0495d3be1c36a7b5f7372e18f216f1fa9d",
}

def v520_request(req):
    need(set(req)=={"control","gov","owning","candidate_pr","remote","review"}
         and req["remote"]=="app01-v520-channel" and req["candidate_pr"]==1989
         and req["review"] in (V520_CHANNEL,V520_HTTP,V520_HISTORY_FPM,V520_DRIFT,V520_LOCK),"V520_EXACT_PROFILE")
    return req["review"]

def v520_channel_inputs(api, req):
    q=v520_request(req)
    shared.registry_scope(shared.gov_registry(api,req["gov"]),"APP01")
    repo=shared.scope(api,"APP01")
    shared.main_identity(api,repo,{"project":"APP01","source":q["source"],"tree":q["tree"],
        "integrated_source":q["integrated_source"],"integrated_tree":q["tree"]})
    pr=shared.get(api,repo,"/pulls/1989")
    need(pr.get("merged") is True and pr.get("merge_commit_sha")==q["integrated_source"]
         and pr["head"]["sha"]==q["source"] and shared.owner(pr.get("user",{}))
         and pr["base"]["repo"]["id"]==pr["head"]["repo"]["id"]==1332761748
         and pr["base"]["ref"]=="main","V520_OWNING_MERGE")
    need(shared.text_at(api,repo,q["tree"],"docs/authority/CURRENT.md")[1]==req["owning"]
         and shared.text_at(api,repo,q["tree"],"VERSION")[0].strip()=="2.47.520","V520_OWNING_CURRENT")
    ch=ISSUED_CHANNEL_REPO
    c=shared.get(api,ch)
    need(c.get("id")==1334867234 and c.get("full_name")==ch and c.get("private") is True
         and c.get("default_branch")=="main","V520_CHANNEL_SCOPE")
    pr=shared.get(api,ch,"/pulls/1014")
    if q in (V520_HTTP,V520_HISTORY_FPM,V520_DRIFT,V520_LOCK):
        shared.main_is(api,ch,V520_CHANNEL_MERGED)
        merged=shared.commit_tree(api,ch,V520_CHANNEL_MERGED,q["channel_tree"])
        need(pr.get("merged") is True and pr.get("merge_commit_sha")==V520_CHANNEL_MERGED
             and [p["sha"] for p in merged["parents"]]==[V520_CHANNEL_BASE,q["channel_source"]],
             "V520_LIVE_CHANNEL_MERGE")
    else:
        shared.main_is(api,ch,V520_CHANNEL_BASE)
        need(pr.get("state")=="open" and pr.get("draft") is True and pr["base"]["sha"]==V520_CHANNEL_BASE,
             "V520_CHANNEL_DRAFT")
    need(shared.owner(pr.get("user",{})) and pr["base"]["repo"]["id"]==pr["head"]["repo"]["id"]==1334867234
         and pr["base"]["ref"]=="main" and pr["head"]["sha"]==q["channel_source"],"V520_CHANNEL_PR")
    b=shared.commit_tree(api,ch,q["channel_source"],q["channel_tree"])
    need([p["sha"] for p in b["parents"]]==[V520_CHANNEL_BASE],"V520_CHANNEL_PARENT")
    base=shared.get(api,ch,"/git/commits/"+V520_CHANNEL_BASE)["tree"]["sha"]
    a=shared.tree_inventory(api,ch,base)
    b=shared.tree_inventory(api,ch,q["channel_tree"])
    need({k for k in set(a)|set(b) if a.get(k)!=b.get(k)}=={"projects/P01-PERMANENT.json"},
         "V520_CHANNEL_DIFF")
    need(shared.text_at(api,ch,base,"projects/P01-PERMANENT.json")[1]==ISSUED_PERMANENT_BLOB
         and shared.text_at(api,ch,q["channel_tree"],"projects/P01.json")[1]==ISSUED_LEGACY_BLOB,
         "V520_CHANNEL_PRESERVE")
    raw,actual=shared.text_at(api,ch,q["channel_tree"],"projects/P01-PERMANENT.json")
    need(actual==V520_CHANNEL_BLOB and build.git_blob(raw.encode())==actual,"V520_CHANNEL_BLOB")
    m=shared.load(raw)
    expected={"schema_version":"1.0","project_id":"P01","component_id":"APP","enabled":True,
        "current_version":"2.47.519","target_version":"2.47.520","from_versions":["2.47.519"],
        "update_type":"ATOMIC","schema_from":"2026102201","schema_to":"2026102201",
        "repository":PRODUCT,"release_tag":"v2.47.520","release_id":481889905,
        "asset_id":880420388,"release_product_commit":q["source"],"release_product_tree":q["tree"],
        "asset_name":"VF_Start_V2.47.520_UPDATE.zip","asset_bytes":4096266,
        "asset_sha256":V520_UPDATE["sha256"],"identity_mode":"permanent-v1",
        "channel_repository_id":1334867234,"repository_id":1332761748,
        "backup_required":True,"rollback_supported":True}
    need(all(type(m.get(k)) is type(v) and m[k]==v for k,v in expected.items()),"V520_MANIFEST_POLICY")
    return raw

def v520_read(root,req):
    api=shared.ReadOnly()
    raw=v520_channel_inputs(api,req)
    shared.write_private(root/"v520-channel.json",raw.encode())
    for version,source,tree,rid,name,spec in (
        ("2.47.519",ISSUED_519["source"],ISSUED_519["tree"],481429158,"VF-Start-V2.47.519-FULL.zip",V519_FULL),
        ("2.47.520",V520_CHANNEL["source"],V520_CHANNEL["tree"],481889905,"VF_Start_V2.47.520_UPDATE.zip",V520_UPDATE)):
        shared.tag_identity(api,PRODUCT,"v"+version,source)
        shared.commit_tree(api,PRODUCT,source,tree)
        rel=shared.get(api,PRODUCT,"/releases/tags/v"+version)
        need(rel.get("id")==rid and rel.get("tag_name")=="v"+version
             and rel.get("draft") is False and rel.get("prerelease") is False,"V520_RELEASE")
        rows=[r for r in rel.get("assets",[]) if r.get("name")==name]
        need(len(rows)==1,"V520_ASSET_UNIQUE")
        shared.asset_receipt(rows[0],name,spec,spec["id"])
        if version=="2.47.519":
            shared.write_private(root/"source-full.zip",shared.remote_bytes(api,PRODUCT,spec["id"],spec))
    if v520_request(req)==V520_HISTORY_FPM:
        for version,source,tree,rid,name,spec,dest in (
            ("2.47.516",P01_V516_BOOTSTRAP_PROFILE["source"],P01_V516_BOOTSTRAP_PROFILE["source_tree"],450865608,"VF-Start-V2.47.516-FULL.zip",P01_V516_BOOTSTRAP_PROFILE["full"],"history-full.zip"),
            ("2.47.518",ISSUED_518["source"],ISSUED_518["tree"],471118150,"VF_Start_V2.47.518_UPDATE.zip",V518_UPDATE,"history-518.zip"),
            ("2.47.519",ISSUED_519["source"],ISSUED_519["tree"],481429158,"VF_Start_V2.47.519_UPDATE.zip",ISSUED_519["asset"],"history-519.zip")):
            shared.tag_identity(api,PRODUCT,"v"+version,source)
            shared.commit_tree(api,PRODUCT,source,tree)
            rel=shared.get(api,PRODUCT,"/releases/tags/v"+version)
            need(rel.get("id")==rid and rel.get("tag_name")=="v"+version and rel.get("draft") is False and rel.get("prerelease") is False,"V520_HISTORY_RELEASE")
            rows=[r for r in rel.get("assets",[]) if r.get("name")==name]
            need(len(rows)==1,"V520_HISTORY_ASSET")
            shared.asset_receipt(rows[0],name,spec,spec["id"])
            shared.write_private(root/dest,shared.remote_bytes(api,PRODUCT,spec["id"],spec))
        print("P01_V520_HISTORICAL_ORIGINALS=PASS")
    if v520_request(req)==V520_DRIFT:
        pr=shared.get(api,PRODUCT,"/pulls/1990")
        need(pr.get("state")=="open" and pr.get("draft") is True
             and pr["head"]["sha"]==V520_DIAGNOSTIC_SOURCE
             and pr["base"]["sha"]==V520_CHANNEL["integrated_source"]
             and pr["base"]["repo"]["id"]==pr["head"]["repo"]["id"]==1332761748
             and pr["base"]["ref"]=="main" and shared.owner(pr.get("user",{})),
             "V520_DIAGNOSTIC_EXACT_PR")
        shared.commit_tree(api,PRODUCT,V520_DIAGNOSTIC_SOURCE,V520_DIAGNOSTIC_TREE)
        diagnostic=root/"diagnostic"
        diagnostic.mkdir(mode=0o700)
        for path,blob in V520_DIAGNOSTIC_FILES.items():
            raw,actual=shared.text_at(api,PRODUCT,V520_DIAGNOSTIC_TREE,"src/"+path)
            need(actual==blob and build.git_blob(raw.encode())==blob,"V520_DIAGNOSTIC_BLOB")
            shared.write_private(diagnostic/Path(path).name,raw.encode())
        print("P01_V520_DIAGNOSTIC_CANDIDATE_READ=PASS")
    print("P01_V520_EXACT_CHANNEL_AND_RELEASE_INPUTS=PASS;WRITES=0")

def v520_inspect(root,req):
    v520_request(req)
    need(build.git_blob(shared.local_file(root,"v520-channel.json"))==V520_CHANNEL_BLOB,"V520_CHANNEL_BLOB")
    files=build.archive_files(build.checked_archive(root/"source-full.zip",V519_FULL))
    need(files.get("VERSION.txt",b"").strip()==b"2.47.519","V519_FULL_VERSION")
    transport=root/"v519-transport"
    transport.mkdir(mode=0o700)
    for name,blob in V519_PERMANENT_TRANSPORT.items():
        raw=files.get("app/CoreUpdates/"+name)
        need(raw is not None and build.git_blob(raw)==blob,"V519_TRANSPORT_BLOB")
        shared.write_private(transport/name,raw)
    shared.write_private(root/"v520-inspected.json",json.dumps(req).encode())
    print("P01_V519_ISSUED_PERMANENT_TRANSPORT=PASS")


def v520_http_failure(message):
    # No raw exception, private path, configuration, credential or log leaves
    # the runner. Classify only fixed, reviewed error families.
    if "Source verification failed:" in message:
        return "SOURCE_DIGEST_OR_FILE_MISMATCH"
    if "Target verification failed:" in message:
        return "TARGET_DIGEST_OR_FILE_MISMATCH"
    if "rollback verification failed" in message.lower():
        return "ROLLBACK_VERIFICATION_FAILED"
    if "Injected failure after source apply" in message:
        return "INJECTED_AFTER_APPLY"
    if "维护锁" in message or "maintenance lock" in message.lower():
        return "MAINTENANCE_LOCK"
    if "database is locked" in message.lower() or "database table is locked" in message.lower():
        return "SQLITE_LOCK"
    if "Database verification failed" in message:
        return "DATABASE_VERIFICATION"
    if "Atomic transaction journal" in message or "Atomic recovery" in message:
        return "ATOMIC_TRANSACTION_STATE"
    if any(x in message for x in ("Cannot create Atomic","Atomic rename failed","Short Atomic write","Atomic flush failed","Permission denied")):
        return "FILESYSTEM_WRITE"
    if "Undefined constant" in message or "Call to undefined function" in message or "Class " in message and "not found" in message:
        return "HTTP_RUNTIME_SYMBOL"
    if "Installed runtime pointer" in message or "Installed database/config missing" in message:
        return "RUNTIME_POINTER"
    if "Standalone CLI history mode refused" in message:
        return "CLI_MODE_BOUNDARY"
    return "UNCLASSIFIED_PRIVATE_EXCEPTION"

def write_v521_candidate_transport(root,receipt):
    # Before issuance no real GitHub Release or asset ID exists. This is an
    # explicitly isolated transport fixture ONLY: authentic original runtime,
    # exact candidate ZIP and all native client admission methods execute,
    # but it cannot attest real remote GitHub bookability/authorization.
    # No actual token enters this worker; no fallback network route.
    need(receipt["version"]=="2.47.521" and receipt["supported_from"]==["2.47.519","2.47.520"]
         and receipt["target_sha"]==build.P01_V521_REVIEW["target_sha"]
         and receipt["target_tree"]==build.P01_V521_REVIEW["target_tree"],"V521_FIXTURE_IDENTITY")
    fixture=root/"v521-local-provider"
    fixture.mkdir(mode=0o700)
    asset=root/"built"/receipt["update_name"]
    need(build.sha(shared.local_file(asset.parent,asset.name))==receipt["update_sha256"]
         and asset.stat().st_size==receipt["update_bytes"],"V521_FIXTURE_ASSET")
    manifest={"schema_version":"1.0","project_id":"P01","component_id":"APP","enabled":True,
        "current_version":"2.47.520","target_version":"2.47.521","update_type":"ATOMIC",
        "from_versions":["2.47.519","2.47.520"],"schema_from":receipt["schema"],"schema_to":receipt["schema"],
        "repository":"llhzx2018/app-start","release_tag":"v2.47.521","release_id":1,"asset_id":2,
        "release_product_commit":receipt["target_sha"],"release_product_tree":receipt["target_tree"],
        "asset_name":receipt["update_name"],"asset_bytes":receipt["update_bytes"],"asset_sha256":receipt["update_sha256"],
        "identity_mode":"permanent-v1","channel_repository_id":1334867234,"repository_id":1332761748,
        "backup_required":True,"rollback_supported":True,"released_at":"2026-12-15T00:00:00Z",
        "minimum_php":"8.0.0","notes":"ISOLATED PRE-RELEASE TRANSPORT FIXTURE; NOT AN ISSUED RELEASE"}
    channel={"id":1334867234,"full_name":"llhzx2018/system-updates","private":True,"default_branch":"main"}
    product={"id":1332761748,"full_name":"llhzx2018/app-start","private":True,"default_branch":"main"}
    base="/repositories/1332761748"
    routes={"/repositories/1334867234":channel,"/repos/llhzx2018/system-updates":channel,
            "/repositories/1334867234/contents/projects/P01-PERMANENT.json?ref=main":manifest,
            base:product,"/repos/llhzx2018/app-start":product,
            base+"/releases/tags/v2.47.521":{"id":1,"tag_name":"v2.47.521","draft":False,"prerelease":False,
                "assets":[{"id":2,"name":manifest["asset_name"],"state":"uploaded","size":manifest["asset_bytes"],
                           "digest":"sha256:"+manifest["asset_sha256"]}]},
            base+"/git/ref/tags/v2.47.521":{"ref":"refs/tags/v2.47.521","object":{"type":"commit","sha":receipt["target_sha"]}},
            base+"/git/commits/"+receipt["target_sha"]:{"sha":receipt["target_sha"],"tree":{"sha":receipt["target_tree"]}}}
    shared.write_private(fixture/"routes.json",json.dumps(routes).encode())
    shared.write_private(fixture/"asset.path",str(asset).encode())
    php=r'''<?php
declare(strict_types=1);
namespace CoreUpdates;
final class CandidateFixtureHandle {
    public array $options=[];
    public function __construct(public string $path){}
}
function curl_init($url=null) {
    if(!is_string($url)||!str_starts_with($url,'https://api.github.com/'))throw new \RuntimeException('FIXTURE_NO_NETWORK');
    return new CandidateFixtureHandle(substr($url,strlen('https://api.github.com')));
}
function curl_setopt_array($handle,array $options) {
    if(($options[CURLOPT_FOLLOWLOCATION]??null)!==false||($options[CURLOPT_SSL_VERIFYPEER]??null)!==true
        ||($options[CURLOPT_SSL_VERIFYHOST]??null)!==2||($options[CURLOPT_PROTOCOLS]??null)!==CURLPROTO_HTTPS
        ||!in_array('Authorization: Bearer vf-v521-isolated-fixture-not-a-secret',$options[CURLOPT_HTTPHEADER]??[],true))
        throw new \RuntimeException('FIXTURE_TRANSPORT_POLICY');
    $handle->options=$options;return true;
}
function curl_exec($handle) {
    $routes=json_decode(file_get_contents(__DIR__.'/routes.json'),true,64,JSON_THROW_ON_ERROR);
    if($handle->path==='/repositories/1332761748/releases/assets/2'){
        $data=file_get_contents(file_get_contents(__DIR__.'/asset.path'));
    }elseif(isset($routes[$handle->path])){
        $data=json_encode($routes[$handle->path],JSON_THROW_ON_ERROR|JSON_UNESCAPED_SLASHES);
    }else throw new \RuntimeException('FIXTURE_UNEXPECTED_ROUTE');
    $callback=$handle->options[CURLOPT_WRITEFUNCTION]??null;
    if(!is_callable($callback)||!is_string($data))throw new \RuntimeException('FIXTURE_STREAM_REQUIRED');
    for($off=0;$off<strlen($data);$off+=65536){
        $chunk=substr($data,$off,65536);if($callback($handle,$chunk)!==strlen($chunk))return false;
    }
    // The original update_install owns its authenticated PHP session here.
    // Allow the independent real FPM request to take global SH before we
    // return the verified bytes; the driver observes its actual kernel lock.
    if($handle->path==='/repositories/1332761748/releases/assets/2'
       &&($_GET['action']??'')==='update_install'&&is_file(__DIR__.'/coordinate')){
        file_put_contents(__DIR__.'/install-ready',(string)getmypid(),LOCK_EX);
        $until=hrtime(true)+10000000000;
        while(!is_file(__DIR__.'/install-continue')){
            if(hrtime(true)>=$until)throw new \RuntimeException('FIXTURE_CONCURRENT_REQUEST_NOT_OBSERVED');
            usleep(20000);
        }
    }
    return true;
}
function curl_getinfo($handle,$field){if($field!==CURLINFO_RESPONSE_CODE)throw new \RuntimeException('FIXTURE_INFO');return 200;}
function curl_close($handle):void{}
if(($_GET['action']??'')==='job_auto_pulse'&&is_file(__DIR__.'/coordinate'))
    file_put_contents(__DIR__.'/pulse-pid',(string)getmypid(),LOCK_EX);
'''
    shared.write_private(fixture/"provider.php",php.encode())
    print("P01_V521_PRE_RELEASE_LOCAL_TRANSPORT=FIXTURE_ONLY;REMOTE_RELEASE_PROOF=NOT_RUN",flush=True)
    return fixture


def v521_http_accept(root,req,receipt):
    fixture=write_v521_candidate_transport(root,receipt)
    for source in ("2.47.519","2.47.520"):
        # Each source is independently installed from its issued FULL; no
        # fabricated source runtime. Every case applies the same original ZIP.
        v520_http_case(root,req,candidate=(source,"timeout" if source.endswith("519") else "rollback",receipt,fixture))
        v520_http_case(root,req,candidate=(source,"concurrent",receipt,fixture))
    print("P01_V521_DUAL_SOURCE_NATIVE_FPM=PASS;TRANSPORT=PRE_RELEASE_FIXTURE;REMOTE_RELEASE_PROOF=NOT_RUN",flush=True)


def v520_http_case(root,req,inject=False,candidate=None):
    import http.cookiejar,urllib.request,urllib.parse,urllib.error,time,sqlite3,contextlib,stat
    if candidate is None:
        q=v520_request(req)
        need(q in (V520_HTTP,V520_HISTORY_FPM,V520_DRIFT,V520_LOCK),"V520_HTTP_SCOPE")
        historical=q==V520_HISTORY_FPM
        drift_test=q==V520_DRIFT
        lock_test=q==V520_LOCK
        need(not (historical or drift_test or lock_test) or not inject,"V520_HISTORY_NO_DUPLICATE_FAULT")
        suffix="lock" if lock_test else ("drift" if drift_test else ("history-fpm" if historical else ("rollback" if inject else "normal")))
        original=build.archive_files(build.checked_archive(root/"history-full.zip",P01_V516_BOOTSTRAP_PROFILE["full"])) if historical else build.archive_files(build.checked_archive(root/"source-full.zip",V519_FULL))
    else:
        need(build.is_v521_review(req["review"]) and req["remote"]=="none","V521_NATIVE_SCOPE")
        source,scenario,receipt,fixture=candidate
        need(source in ("2.47.519","2.47.520") and scenario in ("timeout","rollback","concurrent"),"V521_NATIVE_CASE")
        historical=drift_test=lock_test=False
        suffix="v521-"+source+"-"+scenario
        profile=build.P01_V521_OLDER if source.endswith("519") else build.P01_V521_REVIEW
        folder=root/("older-originals" if source.endswith("519") else "originals")
        original=build.archive_files(build.checked_archive(folder/("VF-Start-V"+source+"-FULL.zip"),profile["full"]))
    site=root/("http-"+suffix)
    site.mkdir(mode=0o700)
    for name,raw in original.items():
        path=site/name
        path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
        shared.write_private(path,raw)
        path.chmod(0o640)
    need(all(build.git_blob(shared.local_file(site,k))==build.git_blob(v) for k,v in original.items()),
         "V520_HTTP_ORIGINAL_DRIFT")
    sessions=root/("sessions-"+suffix)
    sessions.mkdir(mode=0o700)
    url="http://127.0.0.1:18512"
    class LocalOnly(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,req,fp,code,msg,headers,newurl):
            u=urllib.parse.urlsplit(newurl)
            need(u.scheme=="http" and u.netloc=="127.0.0.1:18512","V520_HTTP_REDIRECT")
            return super().redirect_request(req,fp,code,msg,headers,newurl)
    jar=http.cookiejar.CookieJar()
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),LocalOnly(),
             urllib.request.HTTPCookieProcessor(jar))
    def request(path,data=None,csrf=None):
        headers={"Accept":"application/json"} if path.startswith("/api.php") else {}
        if csrf is not None:
            headers["X-CSRF-Token"]=csrf
        if isinstance(data,dict):
            data=json.dumps(data).encode()
            headers["Content-Type"]="application/json"
        r=urllib.request.Request(url+path,data=data,headers=headers)
        try:
            with opener.open(r,timeout=480) as resp:
                return resp.status,resp.read(4*1024*1024)
        except urllib.error.HTTPError as e:
            return e.code,e.read(4*1024*1024)
    def api(action,data=None,csrf=None):
        code,body=request("/api.php?action="+action,data,csrf)
        try: parsed=shared.load(body)
        except Exception: parsed={}
        need(isinstance(parsed,dict),"V520_HTTP_RESPONSE")
        return code,parsed
    def require_api(action,data=None,csrf=None):
        code,obj=api(action,data,csrf)
        if code!=200 or obj.get("ok") is not True:
            print("P01_V520_HTTP_PHASE="+action.upper()+";STATUS="+str(code),flush=True)
            raise ValueError("V520_HTTP_"+action.upper())
        return obj
    @contextlib.contextmanager
    def server(auth=False):
        env=clean_env()
        if auth:
            # Only the exact issued runtime in this disposable, loopback-only
            # instance receives the registered read-only capability; no token
            # is placed in argv, HTTP requests, disk or exported evidence.
            env["VF_PRIVATE_READ_TOKEN"]=os.environ["GH_TOKEN"]
            if inject:
                env["VF_ATOMIC_TEST_FAIL_AFTER_APPLY"]="1"
        with (root/("http-"+suffix+".log")).open("ab") as log:
            proc=subprocess.Popen(["php","-d","display_errors=0","-d","log_errors=1",
                   "-d","session.save_path="+str(sessions),"-S","127.0.0.1:18512","-t",str(site)],
                   cwd=site,env=env,stdout=log,stderr=log)
            try:
                for _ in range(60):
                    need(proc.poll() is None,"V520_HTTP_SERVER_EXIT")
                    try:
                        request("/setup.php" if not auth else "/api.php?action=health")
                        break
                    except OSError:time.sleep(.25)
                else:raise ValueError("V520_HTTP_SERVER_START")
                yield
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:proc.wait(timeout=8)
                    except subprocess.TimeoutExpired:proc.kill();proc.wait()
    @contextlib.contextmanager
    def fpm_server(auth=False):
        import shutil
        need(os.geteuid()!=0,"V520_FPM_NONROOT")
        php_ver=command(["php","-r","echo PHP_MAJOR_VERSION,'.',PHP_MINOR_VERSION;"]).decode()
        need(re.fullmatch(r"[0-9]+\.[0-9]+",php_ver),"V520_FPM_VERSION")
        fpm=shutil.which("php-fpm"+php_ver) or "/usr/sbin/php-fpm"+php_ver
        nginx=shutil.which("nginx") or "/usr/sbin/nginx"
        need(Path(fpm).is_file() and Path(nginx).is_file(),"V520_FPM_RUNTIME")
        work=root/"fpm"
        work.mkdir(mode=0o700,exist_ok=True)
        sock=work/"php.sock"
        if sock.exists():sock.unlink()
        for p in ("client-body","fastcgi-temp"):
            (work/p).mkdir(mode=0o700,exist_ok=True)
        fc=work/"php-fpm.conf"
        nc=work/"nginx.conf"
        # Non-root, disposable loopback-only workers. Only exact original
        # product execution receives Private Read; the web server never does.
        fc.write_text("[global]\ndaemonize = no\nerror_log = "+str(work/"php-fpm.log")+
          "\npid = "+str(work/"php-fpm.pid")+"\n[isolated]\nlisten = "+str(sock)+
          "\nlisten.mode = 0600\npm = static\npm.max_children = 2\nclear_env = yes\n"+
          "security.limit_extensions = .php\nrequest_terminate_timeout = 480s\n"+
          "php_admin_flag[display_errors] = off\nphp_admin_flag[log_errors] = on\n"+
          "php_admin_value[session.save_path] = "+str(sessions)+"\n"+
          ("env[VF_PRIVATE_READ_TOKEN] = $VF_PRIVATE_READ_TOKEN\n" if auth else "")+
          ("php_admin_value[auto_prepend_file] = "+str(fixture/"provider.php")+"\n" if auth and candidate else "")+
          ("env[VF_ATOMIC_TEST_FAIL_AFTER_APPLY] = 1\n" if auth and candidate and scenario=="rollback" else ""))
        nc.write_text("worker_processes 1;\npid "+str(work/"nginx.pid")+";\n"+
          "error_log "+str(work/"nginx.log")+";\nevents { worker_connections 32; }\n"+
          "http { access_log off; client_body_temp_path "+str(work/"client-body")+"; fastcgi_temp_path "+str(work/"fastcgi-temp")+";"+
          " server { listen 127.0.0.1:18512; server_name 127.0.0.1; root "+str(site)+";"+
          " location = / { return 302 /index.php; }"+
          " location ~ ^/(setup|api|index)\\.php$ { include /etc/nginx/fastcgi_params;"+
          " fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;"+
          " fastcgi_pass unix:"+str(sock)+"; fastcgi_read_timeout 480s; }"+
          " location / { return 404; } } }\n")
        fc.chmod(0o600);nc.chmod(0o600)
        env=clean_env()
        if auth:env["VF_PRIVATE_READ_TOKEN"]="vf-v521-isolated-fixture-not-a-secret" if candidate else os.environ["GH_TOKEN"]
        with (work/"process.log").open("ab") as log:
            procs=[]
            try:
                procs.append(subprocess.Popen([fpm,"-F","-y",str(fc)],env=env,cwd=site,stdout=log,stderr=log))
                for _ in range(60):
                    need(procs[0].poll() is None,"V520_FPM_EXIT")
                    if sock.exists():break
                    time.sleep(.25)
                else:raise ValueError("V520_FPM_SOCKET")
                procs.append(subprocess.Popen([nginx,"-c",str(nc),"-p",str(work),"-g","daemon off;"],env=clean_env(),cwd=site,stdout=log,stderr=log))
                for _ in range(60):
                    need(all(p.poll() is None for p in procs),"V520_FPM_WEB_EXIT")
                    try:
                        code,_=request("/setup.php" if not auth else "/api.php?action=health")
                        if code==200:break
                    except OSError:pass
                    time.sleep(.25)
                else:raise ValueError("V520_FPM_WEB_START")
                yield
            finally:
                for p in reversed(procs):
                    if p.poll() is None:p.terminate()
                    try:p.wait(timeout=10)
                    except subprocess.TimeoutExpired:p.kill();p.wait()

    pw="ReleaseGate!18512"
    run_server=fpm_server if historical or lock_test or candidate else server
    with run_server():
        code,html=request("/setup.php")
        token=re.search(rb'name="setup_csrf"\s+value="([^"]+)"',html)
        need(code==200 and token is not None,"V520_HTTP_SETUP_CSRF")
        body=urllib.parse.urlencode({"setup_csrf":token[1].decode(),"site_title":"HTTP isolated witness",
              "admin_password":pw,"admin_password_confirm":pw}).encode()
        code,_=request("/setup.php",body)
        need(code==200,"V520_HTTP_SETUP")
    need(b"VERIFY_PASS=YES" in command(["php",str(site/"cli/verify.php")],cwd=site,timeout=90).splitlines(),
         "V520_HTTP_INITIAL_VERIFY")
    issued_php(root,r'''
try{
require $argv[1]."/app/bootstrap.php";
$r=new VfRepository(vf_db());
$c=$r->createCategory(["name"=>"HTTP isolated sentinel","description"=>"","icon"=>"","is_private"=>1,"sort_order"=>0]);
$l=$r->saveLink(null,["surface"=>"start","category_id"=>$c,"title"=>"HTTP isolated sentinel","url"=>"https://example.invalid/v520-http","description"=>"must survive","tags"=>["http-witness"],"is_private"=>1,"is_pending"=>0]);
if((int)$l["id"]<1||!file_put_contents($argv[2],(string)$l["id"],LOCK_EX))throw new RuntimeException();
echo "P01_V520_HTTP_SENTINEL=PASS\n";
}catch(Throwable $e){echo "P01_ISSUED_STOP=V520_HTTP_SENTINEL\n";exit(1);}
''',[site,root/("sentinel-"+suffix)],"P01_V520_HTTP_SENTINEL=PASS")
    if historical:
        # Recreate the actual predecessor's earlier offline history only as
        # fixture preparation; the v519->v520 acceptance is exclusively HTTP.
        for ver,spec,archive in (("2.47.518",V518_UPDATE,"history-518.zip"),("2.47.519",ISSUED_519["asset"],"history-519.zip")):
            files=build.archive_files(build.checked_archive(root/archive,spec))
            name="repair-v"+ver+".php"
            need(set(files)=={name},"V520_HISTORY_UPDATE_INVENTORY")
            repair=site/name
            shared.write_private(repair,files[name])
            try:
                before=shared.load(command(["php",str(repair),"--verify-source="+str(site)],cwd=site,timeout=120))
                need(before.get("ok") is True,"V520_HISTORY_SOURCE")
                receipt=shared.load(command(["php",str(repair),"--run="+str(site)],cwd=site,timeout=240))
                need(receipt.get("ok") is True and (site/"VERSION.txt").read_text().strip()==ver,"V520_HISTORY_PREDECESSOR")
                after=shared.load(command(["php",str(repair),"--verify-target="+str(site)],cwd=site,timeout=120))
                need(after.get("ok") is True,"V520_HISTORY_TARGET")
            finally:repair.unlink(missing_ok=True)
        need(b"VERIFY_PASS=YES" in command(["php",str(site/"cli/verify.php")],cwd=site,timeout=90).splitlines(),"V520_HISTORY_FINAL_VERIFY")
        print("P01_V520_ACTUAL_HISTORICAL_PREDECESSOR=PASS;SOURCE=V516_TO_V518_TO_V519",flush=True)
    data_dirs=list(site.glob(".vfnav-data-*"))
    need(len(data_dirs)==1 and data_dirs[0].is_dir() and not data_dirs[0].is_symlink(),"V520_HTTP_DATA_SCOPE")
    private=data_dirs[0]
    dbs=list(private.glob("nav-*.sqlite"))
    cfgs=list(private.glob("config-*.json"))
    need(len(dbs)==len(cfgs)==1 and not dbs[0].is_symlink() and not cfgs[0].is_symlink(),"V520_HTTP_RUNTIME_SCOPE")
    sentinel=int((root/("sentinel-"+suffix)).read_text())
    def business():
        with sqlite3.connect(dbs[0]) as db:
            row=db.execute("SELECT title,is_private FROM links WHERE id=?",(sentinel,)).fetchone()
            return (row==("HTTP isolated sentinel",1) and db.execute("PRAGMA integrity_check").fetchone()==("ok",)
                    and db.execute("PRAGMA foreign_key_check").fetchall()==[])
    need(business(),"V520_HTTP_INITIAL_DATA")
    cfg_before=cfgs[0].read_bytes()
    if candidate:
        v521_run_native_case(root,site,private,dbs[0],cfgs[0],business,cfg_before,candidate,
                             run_server,require_api,api,jar,url,pw)
        return
    # Real, separate HTTP requests, identical to the native one-click JS chain.
    with run_server(auth=True):
        login=require_api("login",{"password":pw})
        csrf=login.get("csrf")
        need(isinstance(csrf,str) and csrf!="","V520_HTTP_LOGIN_CSRF")
        if historical:
            baseline=require_api("system_baseline_report")
            env_rows=baseline.get("environment",{}).get("rows",[])
            need(any(x.get("name")=="PHP SAPI" and x.get("value")=="fpm-fcgi" for x in env_rows),"V520_FPM_SAPI")
            print("P01_V520_ACTUAL_FPM=PASS",flush=True)
        require_api("update_check",{},csrf)
        before=require_api("update_status")["status"]
        need(before["current_version"]=="2.47.519" and before["latest_version"]=="2.47.520"
             and before["can_update"] is True and before["credential_configured"] is True,
             "V520_HTTP_DISCOVERY")
        print("P01_V520_HTTP_DISCOVERY=PASS;CASE="+suffix.upper(),flush=True)
        prep=require_api("update_prepare",{},csrf)["result"]
        op=prep.get("operation_id")
        need(isinstance(op,str) and re.fullmatch(r"[0-9]{14}-[a-f0-9]{16}",op)
             and prep.get("update_package_sha256")==V520_UPDATE["sha256"]
             and prep.get("update_package_bytes")==V520_UPDATE["bytes"]
             and all(prep.get("checks",{}).get(k)=="pass" for k in
                     ("manifest_identity","release_tag","release_asset","bytes","sha256","atomic_self_test","recovery_point")),
             "V520_HTTP_PREPARED_IDENTITY")
        journal=private/"updates"/"journals"/(op+".json")
        j=shared.load(shared.local_file(journal.parent,journal.name))
        need(j.get("result")=="prepared" and j.get("recovery_key"),"V520_HTTP_JOURNAL_PREPARED")
        stage_dir=private/"updates"/"staging"/op
        raw=build.checked_archive(stage_dir/"VF_Start_V2.47.520_UPDATE.zip",V520_UPDATE)
        files=build.archive_files(raw)
        need(set(files)=={"repair-v2.47.520.php"},"V520_HTTP_UPDATE_INVENTORY")
        repair=files["repair-v2.47.520.php"]
        match=re.search(rb"private const SOURCE_MANIFEST='([A-Za-z0-9+/=]+)';",repair)
        need(match is not None,"V520_HTTP_SOURCE_MANIFEST")
        expected=shared.load(base64.b64decode(match[1],validate=True))
        need(isinstance(expected,dict) and bool(expected),"V520_HTTP_SOURCE_MANIFEST")
        # The targeted fault is one static asset in this disposable source
        # instance. No executable PHP, identity check or official ZIP is changed.
        drift_path="assets/update-core.js"
        if drift_test:
            need(drift_path in expected and hashlib.sha256((site/drift_path).read_bytes()).hexdigest()==expected[drift_path],
                 "V520_DRIFT_ORIGINAL")
            with (site/drift_path).open("ab") as f:f.write(b"\n/* isolated source drift witness */\n")
        # Existing package source verification is observed, never bypassed.
        missing=drift=unwritable=0
        for path,sha in expected.items():
            need(build.safe_rel(path)==path and re.fullmatch(r"[a-f0-9]{64}",sha),"V520_HTTP_SOURCE_PATH")
            f=site/path
            if not f.is_file() or f.is_symlink():missing+=1
            elif hashlib.sha256(f.read_bytes()).hexdigest()!=sha:drift+=1
            if not os.access(f.parent,os.W_OK):unwritable+=1
        print("P01_V520_HTTP_PREFLIGHT=OBSERVED;MISSING=%d;DRIFT=%d;UNWRITABLE_PARENTS=%d"%(missing,drift,unwritable),flush=True)
        if drift_test:
            need((missing,drift,unwritable)==(0,1,0),"V520_DRIFT_PRECONDITION")
        print("P01_V520_HTTP_PREPARE=PASS;BYTES="+str(V520_UPDATE["bytes"])+";SHA256="+V520_UPDATE["sha256"],flush=True)
        if lock_test:
            # Same issued Barrier, separate non-root process, no credential,
            # same root and real flock. Only in the disposable test instance.
            import select
            lock_php=r'''
define("VF_ROOT",$argv[1]);
require VF_ROOT."/app/Platform/Barrier.php";
$lease=VfMaintenanceBarrier::globalShared();
echo "LOCK_READY\n";flush();
fgets(STDIN);
$lease->release();
'''
            holder=subprocess.Popen(["php","-r",lock_php,str(site)],cwd=site,
                                    env=clean_env(),stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
            try:
                need(bool(select.select([holder.stdout],[],[],10)[0]) and
                     holder.stdout.readline()==b"LOCK_READY\n" and holder.poll() is None,
                     "V520_LOCK_HOLDER_NOT_READY")
                status,result=api("update_install",{"operation_id":op},csrf)
                need(holder.poll() is None,"V520_LOCK_HOLDER_EXITED_EARLY")
            finally:
                if holder.stdin:holder.stdin.close()
                try:holder.wait(timeout=8)
                except subprocess.TimeoutExpired:holder.kill();holder.wait()
                if holder.stdout:holder.stdout.close()
            need(holder.returncode==0,"V520_LOCK_NORMAL_RELEASE")
        else:
            status,result=api("update_install",{"operation_id":op},csrf)
        after_j=shared.load(shared.local_file(journal.parent,journal.name))
        actual=(site/"VERSION.txt").read_text().strip()
        saved=business()
        atomic_pending=(private/"updates"/"p01-atomic-transaction.json").exists()
        after_code,after=api("update_status")
        rows=after.get("status",{}).get("history",[])
        matches=[row for row in rows if row.get("operation_id")==op]
        print("P01_V520_HTTP_INSTALL=OBSERVED;HTTP=%d;VERSION=%s;DATA=%s;ATOMIC_PENDING=%s;HISTORY_ROWS=%d"%
             (status,actual if actual in ("2.47.519","2.47.520") else "UNKNOWN","PASS" if saved else "FAIL",
              "YES" if atomic_pending else "NO",len(matches)),flush=True)
        if result.get("ok") is not True:
            code=v520_http_failure(str(after_j.get("error","")))
            print("P01_V520_HTTP_BOTTOM_CAUSE="+code,flush=True)
            restored=(actual=="2.47.519" and saved and cfgs[0].read_bytes()==cfg_before
                      and not atomic_pending and all((site/k).is_file() and not (site/k).is_symlink()
                         and hashlib.sha256((site/k).read_bytes()).hexdigest()==v for k,v in expected.items()))
            print("P01_V520_HTTP_ROLLBACK="+("PASS" if restored else "NOT_PROVEN"),flush=True)
            if drift_test:
                need(status==409 and code=="SOURCE_DIGEST_OR_FILE_MISMATCH" and not restored
                     and actual=="2.47.519" and saved and not atomic_pending
                     and cfgs[0].read_bytes()==cfg_before and after_j.get("result")=="failed_rolled_back"
                     and all((site/k).is_file() and not (site/k).is_symlink()
                         and hashlib.sha256((site/k).read_bytes()).hexdigest()==v for k,v in expected.items() if k!=drift_path),
                     "V520_DRIFT_SAFE_REFUSAL")
                need(after_code==200 and len(matches)==1 and matches[0].get("result")=="failed_rolled_back",
                     "V520_DRIFT_LEGACY_HISTORY")
                print("P01_V520_DRIFT_LEGACY_FALSE_RECOVERY_LABEL=OBSERVED",flush=True)
            elif lock_test:
                need(status==409 and code=="MAINTENANCE_LOCK"
                     and "Atomic 维护锁等待超时" in str(after_j.get("error",""))
                     and restored and after_j.get("result")=="failed_rolled_back",
                     "V520_LOCK_TIMEOUT_SAFE_REFUSAL")
                need(after_code==200 and len(matches)==1 and matches[0].get("result")=="failed_rolled_back",
                     "V520_LOCK_FAILURE_HISTORY")
                failed_op=op
                print("P01_V520_LOCK_EXACT_TIMEOUT_AND_SOURCE_INTACT=PASS",flush=True)
                # No automatic retry in product. The test driver exercises a
                # separate explicit Owner action after ordinary lock release.
                require_api("update_check",{},csrf)
                ready=require_api("update_status")["status"]
                need(ready["current_version"]=="2.47.519" and ready["can_update"] is True
                     and ready["install_recovery"]["required"] is False,"V520_LOCK_RETRY_READY")
                prep=require_api("update_prepare",{},csrf)["result"]
                op=prep.get("operation_id")
                need(isinstance(op,str) and re.fullmatch(r"[0-9]{14}-[a-f0-9]{16}",op)
                     and op!=failed_op and prep.get("update_package_sha256")==V520_UPDATE["sha256"]
                     and prep.get("update_package_bytes")==V520_UPDATE["bytes"]
                     and all(prep.get("checks",{}).get(k)=="pass" for k in
                         ("manifest_identity","release_tag","release_asset","bytes","sha256","atomic_self_test","recovery_point")),
                     "V520_LOCK_FRESH_PREPARE")
                journal=private/"updates"/"journals"/(op+".json")
                status,result=api("update_install",{"operation_id":op},csrf)
                after_j=shared.load(shared.local_file(journal.parent,journal.name))
                actual=(site/"VERSION.txt").read_text().strip()
                saved=business()
                atomic_pending=(private/"updates"/"p01-atomic-transaction.json").exists()
            elif inject:
                need(code=="INJECTED_AFTER_APPLY" and restored and after_j.get("result")=="failed_rolled_back",
                     "V520_HTTP_INJECTED_RECOVERY")
                need(after_code==200 and len(matches)==1 and matches[0].get("result")=="failed_rolled_back",
                     "V520_HTTP_FAILURE_HISTORY")
                print("P01_V520_HTTP_FAILURE_ROLLBACK_HISTORY=PASS",flush=True)
                return
            elif not drift_test:
                raise ValueError("V520_HTTP_NATIVE_INSTALL_FAILED")
        if drift_test:
            need(result.get("ok") is not True,"V520_DRIFT_MUST_REFUSE")
        else:
            if lock_test:need("failed_op" in locals(),"V520_LOCK_TIMEOUT_NOT_OBSERVED")
            need(not inject and status==200 and actual=="2.47.520" and saved and not atomic_pending
                 and after_j.get("result")=="success" and result.get("result",{}).get("updated") is True,
                 "V520_HTTP_INSTALL_RESULT")
            require_api("update_check",{},csrf)
            current=require_api("update_status")["status"]
            rows=[x for x in current.get("history",[]) if x.get("operation_id")==op]
            need(current["current_version"]=="2.47.520" and current["latest_version"]=="2.47.520"
                 and current["available"] is False and current["can_update"] is False
                 and current["notification_pending"] is False and current["credential_configured"] is True
                 and current["install_recovery"]["required"] is False and len(rows)==1
                 and rows[0].get("result")=="success","V520_HTTP_POST_UPDATE_HISTORY")
            if lock_test:
                failed=[x for x in current.get("history",[]) if x.get("operation_id")==failed_op]
                need(len(failed)==1 and failed[0].get("result")=="failed_rolled_back","V520_LOCK_HISTORY_PRESERVED")
                print("P01_V520_LOCK_FRESH_OWNER_HTTP_RETRY=PASS;SAPI=FPM_FCGI;DATA=PASS;NO_REPEAT=PASS",flush=True)
    if drift_test:
        # Original authenticated HTTP worker is stopped. Reproduce a missing
        # history row only in the disposable DB, then run the exact candidate's
        # diagnostic readback without Private Read or a product upgrade claim.
        with sqlite3.connect(dbs[0]) as db:
            need(db.execute("DELETE FROM update_history WHERE operation_id=?",(op,)).rowcount==1,
                 "V520_DIAGNOSTIC_HISTORY_FIXTURE")
        for path,blob in V520_DIAGNOSTIC_FILES.items():
            raw=shared.local_file(root/"diagnostic",Path(path).name)
            need(build.git_blob(raw)==blob,"V520_DIAGNOSTIC_DRIFT")
            (site/path).write_bytes(raw)
        with run_server(auth=False):
            login=require_api("login",{"password":pw})
            need(isinstance(login.get("csrf"),str),"V520_DIAGNOSTIC_LOGIN")
            fresh=require_api("update_status")["status"]
            rows=[x for x in fresh.get("history",[]) if x.get("operation_id")==op]
            need(len(rows)==1 and rows[0]["result"]=="failed_rolled_back"
                 and rows[0]["failure_reason"]=="已安装源文件完整性不匹配"
                 and rows[0]["recovery_state"]=="unverified"
                 and "error" not in rows[0] and "atomic_stderr" not in rows[0],
                 "V520_DIAGNOSTIC_HISTORY_READBACK")
            again=require_api("update_status")["status"]
            need(len([x for x in again.get("history",[]) if x.get("operation_id")==op])==1
                 and business(),"V520_DIAGNOSTIC_IDEMPOTENCY")
        print("P01_V520_DIAGNOSTIC_HTTP_HISTORY=PASS;CANDIDATE_SOURCE="+V520_DIAGNOSTIC_SOURCE+";CANDIDATE_TREE="+V520_DIAGNOSTIC_TREE,flush=True)
        print("P01_V520_DRIFT_NEGATIVE=PASS;SITE_CAUSE=NOT_PROVEN;CANDIDATE_UPGRADE=NOT_RUN",flush=True)
        return
    print("P01_V520_HTTP_NATIVE_INSTALL_AND_DATA_HISTORY=PASS;SAPI="+("FPM_FCGI" if historical or lock_test else "CLI_SERVER"),flush=True)

def v521_run_native_case(root,site,private,db,config,business,cfg_before,candidate,
                         run_server,require_api,api,jar,url,pw):
    import concurrent.futures,fcntl,sqlite3,time,urllib.request,urllib.error
    source,scenario,receipt,fixture=candidate
    for n in ("coordinate","install-ready","pulse-pid","install-continue"):
        (fixture/n).unlink(missing_ok=True)
    spec={"bytes":receipt["update_bytes"],"sha256":receipt["update_sha256"]}
    raw=build.checked_archive(root/"built"/receipt["update_name"],spec)
    repair=build.archive_files(raw)["repair-v2.47.521.php"].decode()
    expected=build.decode_private(repair,"SOURCE_MANIFEST") if source.endswith("520") else build.decode_private(repair,"SOURCE_PROFILES")[source]
    target=build.decode_private(repair,"TARGET_MANIFEST")
    def files_match(ledger):
        return all((site/k).is_file() and not (site/k).is_symlink()
                   and hashlib.sha256((site/k).read_bytes()).hexdigest()==v for k,v in ledger.items())
    def wait_for(fn,seconds,code):
        deadline=time.monotonic()+seconds
        while time.monotonic()<deadline:
            if fn():return
            time.sleep(.025)
        raise ValueError(code)
    lock_dir=Path("/tmp")/("vf-start-locks-"+hashlib.sha256(str(site).encode()).hexdigest()[:20])
    # FPM/CLI use their actual global flock. Inspect kernel read lock owners
    # only for this disposable site's inode, never system/user secrets.
    def owns_read(pid):
        lock=lock_dir/"global.lock"
        if not lock.exists():return False
        st=lock.stat()
        for line in Path("/proc/locks").read_text().splitlines():
            col=line.split()
            if len(col)>=8 and col[1:4]==["FLOCK","ADVISORY","READ"] and col[4]==str(pid):
                try:
                    major,minor,ino=col[5].split(":")
                    if (int(major,16),int(minor,16),int(ino))==(os.major(st.st_dev),os.minor(st.st_dev),st.st_ino):return True
                except ValueError:pass
        return False
    def intent_held():
        path=lock_dir/"upgrade-intent.lock"
        if not path.is_file():return False
        with path.open("rb") as f:
            try:fcntl.flock(f,fcntl.LOCK_SH|fcntl.LOCK_NB)
            except BlockingIOError:return True
            fcntl.flock(f,fcntl.LOCK_UN);return False
    with run_server(auth=True):
        csrf=require_api("login",{"password":pw})["csrf"]
        baseline=require_api("system_baseline_report")
        need(any(x.get("name")=="PHP SAPI" and x.get("value")=="fpm-fcgi"
                 for x in baseline["environment"]["rows"]),"V521_FPM_SAPI")
        require_api("update_check",{},csrf)
        before=require_api("update_status")["status"]
        need(before["current_version"]==source and before["latest_version"]=="2.47.521"
             and before["can_update"] is True,"V521_DIRECT_SOURCE_DISCOVERY")
        prep=require_api("update_prepare",{},csrf)["result"];op=prep["operation_id"]
        need(re.fullmatch(r"[0-9]{14}-[a-f0-9]{16}",op)
             and prep["update_package_sha256"]==spec["sha256"] and prep["update_package_bytes"]==spec["bytes"]
             and all(prep["checks"].get(k)=="pass" for k in ("manifest_identity","release_tag","release_asset","bytes","sha256","atomic_self_test","recovery_point")),
             "V521_NATIVE_PREPARED_IDENTITY")
        journal=private/"updates"/"journals"/(op+".json")
        need(shared.load(shared.local_file(journal.parent,journal.name))["result"]=="prepared"
             and files_match(expected),"V521_EXACT_SOURCE_PREPARE")
        holder=None;release=root/("worker-release-"+source+"-"+scenario)
        worker_ready=root/("worker-ready-"+source+"-"+scenario)
        if scenario in ("concurrent","timeout"):
            # Execute the actual issued Worker and an actual integrity job.
            # Its shutdown hook extends the lifetime of its existing SH lease
            # in this private test only, making long-running contention
            # deterministic without modifying installed runtime or flock.
            job=require_api("job_enqueue",{"job_type":"integrity","scope":"all","priority":1},csrf)["job"]
            job_id=int(job["id"])
            worker_hook=root/("worker-hook-"+source+"-"+scenario+".php")
            hook=r'''<?php
register_shutdown_function(static function(){
    $lease=$GLOBALS['vf_request_global_barrier']??null;
    if(!$lease instanceof VfBarrierLease){exit(71);}
    file_put_contents($argv[1],(string)getmypid(),LOCK_EX);
    $until=hrtime(true)+90000000000;
    while(!is_file($argv[2])){
        if(hrtime(true)>=$until)exit(72);
        usleep(20000);
    }
});
'''
            # PHP closure uses the real CLI's global argv, not product input.
            hook=hook.replace('$lease=$GLOBALS','global $argv;\n    $lease=$GLOBALS',1)
            shared.write_private(worker_hook,hook.encode())
            holder=subprocess.Popen(["php","-d","auto_prepend_file="+str(worker_hook),
                       str(site/"cli/worker.php"),str(worker_ready),str(release)],
                       cwd=site,env=clean_env(),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        try:
            if holder:
                wait_for(lambda:worker_ready.is_file() and holder.poll() is None,35,"V521_REAL_WORKER_NOT_READY")
                need(int(worker_ready.read_text())==holder.pid and owns_read(holder.pid),"V521_REAL_WORKER_SH_NOT_OBSERVED")
                with sqlite3.connect(db) as conn:
                    job_state=conn.execute("SELECT state FROM background_jobs WHERE id=?",(job_id,)).fetchone()
                    need(job_state==("completed",),"V521_REAL_WORKER_JOB_NOT_COMPLETED")
                print("P01_V521_REAL_WORKER_SHARED_LEASE=PASS;SOURCE="+source+";CASE="+scenario,flush=True)
            if scenario=="concurrent":
                (fixture/"coordinate").touch()
                # Two genuine PHP-FPM requests with the same authenticated
                # session; the second takes global SH before waiting on PHP
                # session. The package must release its own session to drain.
                def pulse():
                    cookie="; ".join(c.name+"="+c.value for c in jar)
                    opn=urllib.request.build_opener(urllib.request.ProxyHandler({}))
                    request=urllib.request.Request(url+"/api.php?action=job_auto_pulse",data=b"{}",
                        headers={"Cookie":cookie,"X-CSRF-Token":csrf,"Content-Type":"application/json"})
                    with opn.open(request,timeout=80) as response:return shared.load(response.read(1024*1024))
                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    install=pool.submit(api,"update_install",{"operation_id":op},csrf)
                    try:
                        wait_for(lambda:(fixture/"install-ready").is_file(),10,"V521_INSTALL_SESSION_NOT_OBSERVED")
                        other=pool.submit(pulse)
                        wait_for(lambda:(fixture/"pulse-pid").is_file(),5,"V521_CONCURRENT_FPM_NOT_STARTED")
                        pid=int((fixture/"pulse-pid").read_text())
                        need(pid!=int((fixture/"install-ready").read_text()),"V521_DISTINCT_FPM_WORKER")
                        wait_for(lambda:owns_read(pid),5,"V521_CONCURRENT_HTTP_SH_NOT_OBSERVED")
                        (fixture/"install-continue").touch()
                        wait_for(intent_held,10,"V521_INTENT_NOT_OBSERVED")
                        # Keep actual Worker SH beyond former 1.5s deadline.
                        time.sleep(3)
                        need(holder.poll() is None and not install.done(),"V521_UPGRADE_WAIT_NOT_OBSERVED")
                        release.touch()
                        status,result=install.result(timeout=80)
                        need(other.result(timeout=15).get("ok") is True,"V521_SESSION_PEER_DRAIN")
                        print("P01_V521_ACTUAL_SESSION_AND_WORKER_DRAIN=PASS;SOURCE="+source,flush=True)
                    finally:
                        (fixture/"install-continue").touch();release.touch()
            else:
                status,result=api("update_install",{"operation_id":op},csrf)
                if holder:need(holder.poll() is None,"V521_TIMEOUT_HOLDER_EXITED_EARLY")
        finally:
            if holder:
                release.touch()
                try:worker_stdout=holder.communicate(timeout=8)[0]
                except subprocess.TimeoutExpired:holder.kill();holder.communicate();raise ValueError("V521_WORKER_CLEANUP")
                need(holder.returncode==0 and b"WORKER_HANDLED=" in worker_stdout,"V521_REAL_WORKER_EXIT")
            for n in ("coordinate","install-ready","pulse-pid","install-continue"):(fixture/n).unlink(missing_ok=True)
        row=shared.load(shared.local_file(journal.parent,journal.name))
        pending=(private/"updates"/"p01-atomic-transaction.json").exists()
        if scenario!="concurrent":
            cause="Atomic 维护锁等待超时" if scenario=="timeout" else "Injected failure after source apply"
            need(status==409 and result.get("ok") is not True and cause in str(row.get("error",""))
                 and row.get("result")=="failed_rolled_back" and (site/"VERSION.txt").read_text().strip()==source
                 and not pending and files_match(expected) and config.read_bytes()==cfg_before and business(),
                 "V521_NATIVE_FAILURE_RECOVERY")
            print("P01_V521_NATIVE_"+scenario.upper()+"_SAFE=PASS;SOURCE="+source,flush=True)
            return
        need(status==200 and result.get("ok") is True and result["result"]["updated"] is True
             and row["result"]=="success" and (site/"VERSION.txt").read_text().strip()=="2.47.521"
             and not pending and files_match(target) and business(),"V521_NATIVE_CONCURRENT_APPLY")
        require_api("update_check",{},csrf)
        now=require_api("update_status")["status"]
        matches=[x for x in now["history"] if x.get("operation_id")==op]
        need(now["current_version"]=="2.47.521" and now["latest_version"]=="2.47.521"
             and now["available"] is False and now["can_update"] is False and now["notification_pending"] is False
             and now["install_recovery"]["required"] is False and len(matches)==1 and matches[0]["result"]=="success",
             "V521_NATIVE_HISTORY_AND_NO_REPEAT")
        # The actual target runtime defers new background work during an
        # intent lease and resumes when the lease is normally released.
        intent=lock_dir/"upgrade-intent.lock"
        need(intent.is_file(),"V521_INTENT_INODE")
        with intent.open("rb") as f:
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
            try:
                deferred=command(["php",str(site/"cli/worker.php")],cwd=site,timeout=15)
                need(b"WORKER_DEFERRED=UPGRADE" in deferred,"V521_TARGET_WORKER_DEFERRAL")
                pulse=require_api("job_auto_pulse",{},csrf)["pulse"]
                need(pulse.get("reason")=="upgrade_pending","V521_TARGET_PULSE_DEFERRAL")
            finally:fcntl.flock(f,fcntl.LOCK_UN)
        need(b"WORKER_HANDLED=" in command(["php",str(site/"cli/worker.php")],cwd=site,timeout=90),"V521_TARGET_WORKER_RESUME")
        print("P01_V521_NATIVE_CONCURRENT_APPLY_AND_HISTORY=PASS;SOURCE="+source+";SAPI=FPM_FCGI",flush=True)


def v520_http(root,req):
    need(shared.load(shared.local_file(root,"v520-inspected.json"))==req,"V520_HTTP_INSPECT_REQUIRED")
    need(v520_channel_inputs(shared.ReadOnly(),req).encode()==shared.local_file(root,"v520-channel.json"),
         "V520_HTTP_CHANNEL_DRIFT")
    v520_http_case(root,req)
    if v520_request(req) in (V520_DRIFT,V520_LOCK):
        return
    if v520_request(req)!=V520_HISTORY_FPM:
        v520_http_case(root,req,inject=True)
    print("P01_V520_HTTP_NATIVE_COMPLETE=PASS;CHANNEL_WRITES=0;PRODUCTION_WRITES=0",flush=True)


def v520_remote(root,req):
    if v520_request(req) in (V520_HTTP,V520_HISTORY_FPM,V520_DRIFT,V520_LOCK):
        return v520_http(root,req)
    v520_request(req)
    need(shared.load(shared.local_file(root,"v520-inspected.json"))==req,"V520_INSPECT_REQUIRED")
    for name,blob in V519_PERMANENT_TRANSPORT.items():
        need(build.git_blob(shared.local_file(root/"v519-transport",name))==blob,"V519_TRANSPORT_DRIFT")
    need(v520_channel_inputs(shared.ReadOnly(),req).encode()==shared.local_file(root,"v520-channel.json"),
         "V520_CHANNEL_DRIFT")
    issued_php(root,r'''
namespace CoreUpdates {
    // Test-only routing: one exact manifest GET to an immutable Draft commit.
    // No mocked response, no changed product code, no forged client state.
    function curl_init($url=null) {
        if (($GLOBALS["vf_v520_preview"]??false) &&
            $url==="https://api.github.com/repositories/1334867234/contents/projects/P01-PERMANENT.json?ref=main") {
            $GLOBALS["vf_v520_replays"]++;
            if($GLOBALS["vf_v520_replays"]!==1)throw new \RuntimeException("V520_REPLAY_COUNT");
            $url="https://api.github.com/repositories/1334867234/contents/projects/P01-PERMANENT.json?ref=d3e15901ebca8351db47329a69de5d341f416cbd";
        }
        return \curl_init($url);
    }
}
namespace {
function ok($v,$s){if(!$v)throw new \RuntimeException($s);}
function denied($f,$code){try{$f();}catch(\RuntimeException $e){ok($e->getMessage()===$code,"V520_UNEXPECTED_DENIAL");return;}throw new \RuntimeException("V520_EXPECTED_DENIAL");}
try{
require $argv[1]."/PermanentGitHubClient.php";
require $argv[1]."/UpdateCore.php";
$m=json_decode(file_get_contents($argv[2]),true,512,JSON_THROW_ON_ERROR);
$token=getenv("VF_PRIVATE_READ_TOKEN");ok(is_string($token)&&$token!=="","V520_READ_TOKEN");
$ch=1334867234;$prod=1332761748;$repo="llhzx2018/app-start";$channel="llhzx2018/system-updates";
$live=CoreUpdates\PermanentGitHubClient::forPermanent($token,$ch,$prod);
$baseline=$live->fetchProjectManifest($channel,"P01-PERMANENT.json","main");
ok($baseline["target_version"]==="2.47.519"&&$baseline["asset_id"]===878999301,"V520_LIVE_BASELINE");
denied(fn()=>$live->downloadManifestAsset($m,$prod,$repo,$argv[3]),"VERIFIED_CHANNEL_MANIFEST_REQUIRED");
$client=CoreUpdates\PermanentGitHubClient::forPermanent($token,$ch,$prod);
$GLOBALS["vf_v520_preview"]=true;$GLOBALS["vf_v520_replays"]=0;
try{$offer=$client->fetchProjectManifest($channel,"P01-PERMANENT.json","main");}
finally{$GLOBALS["vf_v520_preview"]=false;}
ok($GLOBALS["vf_v520_replays"]===1&&$offer===$m,"V520_EXACT_STAGED_RESPONSE");
$core=new CoreUpdates\UpdateCore("P01","APP",$prod,$ch);
ok($core->check("2.47.519","2026102201",$offer)["status"]==="AVAILABLE","V520_AVAILABLE");
foreach(["2.47.515","2.47.516","2.47.517","2.47.518"] as $v)
    ok($core->check($v,"2026102201",$offer)["status"]==="BLOCKED_SOURCE_VERSION","V520_OLD_SOURCE");
ok($core->check("2.47.519","2026102200",$offer)["status"]==="BLOCKED_SCHEMA","V520_SCHEMA");
ok($core->check("2.47.520","2026102201",$offer)["status"]==="UP_TO_DATE","V520_NO_REPEAT");
$bad=$offer;$bad["repository_id"]=1332761996;
ok($core->check("2.47.519","2026102201",$bad)["status"]==="BLOCKED_IDENTITY","V520_WRONG_ID");
$bad=$offer;unset($bad["identity_mode"]);
ok($core->check("2.47.519","2026102201",$bad)["status"]==="BLOCKED_IDENTITY","V520_DOWNGRADE");
$asset=$client->downloadManifestAsset($offer,$prod,$repo,$argv[3]);
ok($asset["id"]===880420388&&$asset["size"]===4096266&&$asset["state"]==="uploaded","V520_ASSET");
$client->assertVerifiedDownload($offer,$argv[3],$ch,$prod);
ok($core->verifyPackage($argv[3],$offer)["status"]==="VERIFIED","V520_BYTES");
$bad=$offer;$bad["asset_sha256"]=str_repeat("0",64);
denied(fn()=>$client->assertVerifiedDownload($bad,$argv[3],$ch,$prod),"VERIFIED_RELEASE_DOWNLOAD_REQUIRED");
$fresh=CoreUpdates\PermanentGitHubClient::forPermanent($token,$ch,$prod);
denied(fn()=>$fresh->assertVerifiedDownload($offer,$argv[3],$ch,$prod),"VERIFIED_RELEASE_DOWNLOAD_REQUIRED");
ok($fresh->fetchProjectManifest($channel,"P01-PERMANENT.json","main")===$baseline,"V520_LIVE_CHANNEL_CHANGED");
echo "P01_V519_STAGED_PERMANENT_SAME_CLIENT_REMOTE_BYTES=PASS\n";
}catch(\Throwable $e){$m=$e->getMessage();echo "P01_ISSUED_STOP=".(preg_match('/^[A-Z0-9_]{1,90}$/D',$m)?$m:"V520_REMOTE_FAILURE")."\n";exit(1);}
}
''',[root/"v519-transport",root/"v520-channel.json",root/"v520-update.zip"],
        "P01_V519_STAGED_PERMANENT_SAME_CLIENT_REMOTE_BYTES=PASS",credential=True,timeout=300)
    raw=build.checked_archive(root/"v520-update.zip",V520_UPDATE)
    need(set(build.archive_files(raw))=={"repair-v2.47.520.php"},"V520_UPDATE_INVENTORY")
    need(v520_channel_inputs(shared.ReadOnly(),req).encode()==shared.local_file(root,"v520-channel.json"),
         "V520_CHANNEL_DRIFT")
    print("P01_V520_CHANNEL_PREVIEW=PASS;STAGED_REF_ONLY=YES;CHANNEL_WRITES=0;PRODUCT_APPLY=NOT_RUN")



# Exact post-issue counterpart of the existing v520 read-only preview.
V521_CHANNEL = {
    "schema":"p01-v521-permanent-channel/v1",
    "source":"2d06301c38477f1929c8b7dcc2c787ad42e0079d",
    "tree":"7015edcbf2e4927874e8a04a01a54fd37adbeab0",
    "integrated_source":"2a6a7ef2bc933afdc44a921c21b42626cc63217d",
    "channel_source":"08702f875cad6a428dc28c771f400025489efe0d",
    "channel_tree":"8351c8b2641b0c9fb2bf8d081a668d3417d11325",
}
V521_CHANNEL_BASE = "c2672a032d3cb42bb10f08720fa801e430c01349"
V521_CHANNEL_BLOB = "14acd632ccf5c6bf82b766de47f052272a866040"
V520_FULL = {"id":880420323,"bytes":1892929,"sha256":"24480bdc54ef2790ddebbc64735d5740f2ad1423ba306a7f91f6b09c38867f47"}
V521_UPDATE = {"id":882770338,"bytes":4136285,"sha256":"4eeb5227c15e867566e039b7aa0a422657f05d0f3b92b3cc39b2d40bd17ad77d"}
V521_SOURCES = (
    ("2.47.519",ISSUED_519["source"],ISSUED_519["tree"],481429158,V519_FULL),
    ("2.47.520",V520_CHANNEL["source"],V520_CHANNEL["tree"],481889905,V520_FULL),
)

def v521_request(req):
    need(set(req)=={"control","gov","owning","candidate_pr","remote","review"}
         and req["remote"]=="app01-v521-channel" and req["candidate_pr"]==1990
         and req["review"]==V521_CHANNEL,"V521_EXACT_PROFILE")
    return req["review"]

def v521_channel_inputs(api,req):
    q=v521_request(req)
    shared.registry_scope(shared.gov_registry(api,req["gov"]),"APP01")
    repo=shared.scope(api,"APP01")
    shared.main_identity(api,repo,{"project":"APP01","source":q["source"],"tree":q["tree"],
        "integrated_source":q["integrated_source"],"integrated_tree":q["tree"]})
    pr=shared.get(api,repo,"/pulls/1990")
    need(pr.get("merged") is True and pr.get("merge_commit_sha")==q["integrated_source"]
         and pr["head"]["sha"]==q["source"] and shared.owner(pr.get("user",{}))
         and pr["base"]["repo"]["id"]==pr["head"]["repo"]["id"]==1332761748
         and pr["base"]["ref"]=="main","V521_OWNING_MERGE")
    need(shared.text_at(api,repo,q["tree"],"docs/authority/CURRENT.md")[1]==req["owning"]
         and shared.text_at(api,repo,q["tree"],"VERSION")[0].strip()=="2.47.521","V521_OWNING_CURRENT")
    ch=ISSUED_CHANNEL_REPO
    c=shared.get(api,ch)
    need(c.get("id")==1334867234 and c.get("full_name")==ch and c.get("private") is True
         and c.get("default_branch")=="main","V521_CHANNEL_SCOPE")
    shared.main_is(api,ch,V521_CHANNEL_BASE)
    pr=shared.get(api,ch,"/pulls/1016")
    need(pr.get("state")=="open" and pr.get("draft") is True
         and pr["base"]["sha"]==V521_CHANNEL_BASE and shared.owner(pr.get("user",{}))
         and pr["base"]["repo"]["id"]==pr["head"]["repo"]["id"]==1334867234
         and pr["base"]["ref"]=="main" and pr["head"]["sha"]==q["channel_source"],"V521_CHANNEL_DRAFT")
    commit=shared.commit_tree(api,ch,q["channel_source"],q["channel_tree"])
    need([p["sha"] for p in commit["parents"]]==[V521_CHANNEL_BASE],"V521_CHANNEL_PARENT")
    base=shared.get(api,ch,"/git/commits/"+V521_CHANNEL_BASE)["tree"]["sha"]
    a=shared.tree_inventory(api,ch,base)
    b=shared.tree_inventory(api,ch,q["channel_tree"])
    need({k for k in set(a)|set(b) if a.get(k)!=b.get(k)}=={"projects/P01-PERMANENT.json"},"V521_CHANNEL_DIFF")
    need(shared.text_at(api,ch,base,"projects/P01-PERMANENT.json")[1]==V520_CHANNEL_BLOB
         and shared.text_at(api,ch,q["channel_tree"],"projects/P01.json")[1]==ISSUED_LEGACY_BLOB,"V521_CHANNEL_PRESERVE")
    raw,actual=shared.text_at(api,ch,q["channel_tree"],"projects/P01-PERMANENT.json")
    need(actual==V521_CHANNEL_BLOB and build.git_blob(raw.encode())==actual,"V521_CHANNEL_BLOB")
    m=shared.load(raw)
    expected={"schema_version":"1.0","project_id":"P01","component_id":"APP","enabled":True,
        "current_version":"2.47.520","target_version":"2.47.521","from_versions":["2.47.519","2.47.520"],
        "update_type":"ATOMIC","schema_from":"2026102201","schema_to":"2026102201",
        "repository":PRODUCT,"release_tag":"v2.47.521","release_id":482562424,
        "asset_id":882770338,"release_product_commit":q["source"],"release_product_tree":q["tree"],
        "asset_name":"VF_Start_V2.47.521_UPDATE.zip","asset_bytes":4136285,
        "asset_sha256":V521_UPDATE["sha256"],"identity_mode":"permanent-v1",
        "channel_repository_id":1334867234,"repository_id":1332761748,
        "backup_required":True,"rollback_supported":True}
    need(all(type(m.get(k)) is type(v) and m[k]==v for k,v in expected.items()),"V521_MANIFEST_POLICY")
    return raw

def v521_read(root,req):
    api=shared.ReadOnly()
    raw=v521_channel_inputs(api,req)
    shared.write_private(root/"v521-channel.json",raw.encode())
    q=v521_request(req)
    for version,source,tree,rid,name,spec,download in (
        *((v,s,t,r,"VF-Start-V"+v+"-FULL.zip",a,True) for v,s,t,r,a in V521_SOURCES),
        ("2.47.521",q["source"],q["tree"],482562424,"VF_Start_V2.47.521_UPDATE.zip",V521_UPDATE,False)):
        shared.tag_identity(api,PRODUCT,"v"+version,source)
        shared.commit_tree(api,PRODUCT,source,tree)
        rel=shared.get(api,PRODUCT,"/releases/tags/v"+version)
        need(rel.get("id")==rid and rel.get("tag_name")=="v"+version
             and rel.get("draft") is False and rel.get("prerelease") is False,"V521_RELEASE")
        rows=[r for r in rel.get("assets",[]) if r.get("name")==name]
        need(len(rows)==1,"V521_ASSET_UNIQUE")
        shared.asset_receipt(rows[0],name,spec,spec["id"])
        if download:
            shared.write_private(root/(version+"-full.zip"),shared.remote_bytes(api,PRODUCT,spec["id"],spec))
    print("P01_V521_EXACT_CHANNEL_AND_RELEASE_INPUTS=PASS;WRITES=0")

def v521_inspect(root,req):
    v521_request(req)
    need(build.git_blob(shared.local_file(root,"v521-channel.json"))==V521_CHANNEL_BLOB,"V521_CHANNEL_BLOB")
    for version,_,_,_,spec in V521_SOURCES:
        files=build.archive_files(build.checked_archive(root/(version+"-full.zip"),spec))
        need(files.get("VERSION.txt",b"").strip()==version.encode(),"V521_SOURCE_FULL_VERSION")
        transport=root/(version+"-transport")
        transport.mkdir(mode=0o700)
        for name,blob in V519_PERMANENT_TRANSPORT.items():
            raw=files.get("app/CoreUpdates/"+name)
            need(raw is not None and build.git_blob(raw)==blob,"V521_TRANSPORT_BLOB")
            shared.write_private(transport/name,raw)
    shared.write_private(root/"v521-inspected.json",json.dumps(req).encode())
    print("P01_V521_BOTH_ISSUED_TRANSPORTS=PASS")

def v521_remote(root,req):
    v521_request(req)
    need(shared.load(shared.local_file(root,"v521-inspected.json"))==req,"V521_INSPECT_REQUIRED")
    for version,_,_,_,_ in V521_SOURCES:
        transport=root/(version+"-transport")
        for name,blob in V519_PERMANENT_TRANSPORT.items():
            need(build.git_blob(shared.local_file(transport,name))==blob,"V521_TRANSPORT_DRIFT")
        need(v521_channel_inputs(shared.ReadOnly(),req).encode()==shared.local_file(root,"v521-channel.json"),"V521_CHANNEL_DRIFT")
        update=root/(version+"-v521-update.zip")
        issued_php(root,r'''
namespace CoreUpdates {
        // Test-only routing: one exact manifest GET to an immutable Draft commit.
        // No mocked response, no changed product code, no forged client state.
        function curl_init($url=null) {
            if (($GLOBALS["vf_v521_preview"]??false) &&
                $url==="https://api.github.com/repositories/1334867234/contents/projects/P01-PERMANENT.json?ref=main") {
                $GLOBALS["vf_v521_replays"]++;
                if($GLOBALS["vf_v521_replays"]!==1)throw new \RuntimeException("V521_REPLAY_COUNT");
                $url="https://api.github.com/repositories/1334867234/contents/projects/P01-PERMANENT.json?ref=08702f875cad6a428dc28c771f400025489efe0d";
            }
            return \curl_init($url);
        }
}
namespace {
function ok($v,$s){if(!$v)throw new \RuntimeException($s);}
function denied($f,$code){try{$f();}catch(\RuntimeException $e){ok($e->getMessage()===$code,"V521_UNEXPECTED_DENIAL");return;}throw new \RuntimeException("V521_EXPECTED_DENIAL");}
try{
require $argv[1]."/PermanentGitHubClient.php";
require $argv[1]."/UpdateCore.php";
$m=json_decode(file_get_contents($argv[2]),true,512,JSON_THROW_ON_ERROR);
$token=getenv("VF_PRIVATE_READ_TOKEN");ok(is_string($token)&&$token!=="","V521_READ_TOKEN");
$ch=1334867234;$prod=1332761748;$repo="llhzx2018/app-start";$channel="llhzx2018/system-updates";
$live=CoreUpdates\PermanentGitHubClient::forPermanent($token,$ch,$prod);
$baseline=$live->fetchProjectManifest($channel,"P01-PERMANENT.json","main");
ok($baseline["target_version"]==="2.47.520"&&$baseline["asset_id"]===880420388,"V521_LIVE_BASELINE");
denied(fn()=>$live->downloadManifestAsset($m,$prod,$repo,$argv[3]),"VERIFIED_CHANNEL_MANIFEST_REQUIRED");
$client=CoreUpdates\PermanentGitHubClient::forPermanent($token,$ch,$prod);
$GLOBALS["vf_v521_preview"]=true;$GLOBALS["vf_v521_replays"]=0;
try{$offer=$client->fetchProjectManifest($channel,"P01-PERMANENT.json","main");}
finally{$GLOBALS["vf_v521_preview"]=false;}
ok($GLOBALS["vf_v521_replays"]===1&&$offer===$m,"V521_EXACT_STAGED_RESPONSE");
$core=new CoreUpdates\UpdateCore("P01","APP",$prod,$ch);
ok($core->check($argv[4],"2026102201",$offer)["status"]==="AVAILABLE","V521_AVAILABLE");
foreach(["2.47.515","2.47.516","2.47.517","2.47.518"] as $v)
        ok($core->check($v,"2026102201",$offer)["status"]==="BLOCKED_SOURCE_VERSION","V521_OLD_SOURCE");
ok($core->check($argv[4],"2026102200",$offer)["status"]==="BLOCKED_SCHEMA","V521_SCHEMA");
ok($core->check("2.47.521","2026102201",$offer)["status"]==="UP_TO_DATE","V521_NO_REPEAT");
$bad=$offer;$bad["repository_id"]=1332761996;
ok($core->check($argv[4],"2026102201",$bad)["status"]==="BLOCKED_IDENTITY","V521_WRONG_ID");
$bad=$offer;unset($bad["identity_mode"]);
ok($core->check($argv[4],"2026102201",$bad)["status"]==="BLOCKED_IDENTITY","V521_DOWNGRADE");
$asset=$client->downloadManifestAsset($offer,$prod,$repo,$argv[3]);
ok($asset["id"]===882770338&&$asset["size"]===4136285&&$asset["state"]==="uploaded","V521_ASSET");
$client->assertVerifiedDownload($offer,$argv[3],$ch,$prod);
ok($core->verifyPackage($argv[3],$offer)["status"]==="VERIFIED","V521_BYTES");
$bad=$offer;$bad["asset_sha256"]=str_repeat("0",64);
denied(fn()=>$client->assertVerifiedDownload($bad,$argv[3],$ch,$prod),"VERIFIED_RELEASE_DOWNLOAD_REQUIRED");
$fresh=CoreUpdates\PermanentGitHubClient::forPermanent($token,$ch,$prod);
denied(fn()=>$fresh->assertVerifiedDownload($offer,$argv[3],$ch,$prod),"VERIFIED_RELEASE_DOWNLOAD_REQUIRED");
ok($fresh->fetchProjectManifest($channel,"P01-PERMANENT.json","main")===$baseline,"V521_LIVE_CHANNEL_CHANGED");
echo "P01_V521_STAGED_PERMANENT_SAME_CLIENT_REMOTE_BYTES=PASS\n";
}catch(\Throwable $e){$m=$e->getMessage();echo "P01_ISSUED_STOP=".(preg_match('/^[A-Z0-9_]{1,90}$/D',$m)?$m:"V521_REMOTE_FAILURE")."\n";exit(1);}
}
''',[transport,root/"v521-channel.json",update,version],
            "P01_V521_STAGED_PERMANENT_SAME_CLIENT_REMOTE_BYTES=PASS",credential=True,timeout=300)
        raw=build.checked_archive(update,V521_UPDATE)
        need(set(build.archive_files(raw))=={"repair-v2.47.521.php"},"V521_UPDATE_INVENTORY")
        print("P01_V521_REMOTE_SOURCE="+version+";RESULT=PASS")
    need(v521_channel_inputs(shared.ReadOnly(),req).encode()==shared.local_file(root,"v521-channel.json"),"V521_CHANNEL_DRIFT")
    print("P01_V521_DUAL_CHANNEL_PREVIEW=PASS;STAGED_REF_ONLY=YES;CHANNEL_WRITES=0;PRODUCT_APPLY=NOT_RUN")



# APP08 v0.1.4 -> already-issued v0.1.5: independent read-only transport
# qualification, NOT the earlier v0.1.3 Bootstrap/HTTP deployment operation.
APP08_V015_CHANNEL = {
    "source": "75bf6dc2738a96bcdbc8e01b639a5445d4a72845",
    "tree": "1b473da38b7b034fdc69058de30744c8a9f734aa",
    "integrated_source": "d067084071a123a5d176a5e5b66417af6ab9d9bc",
    "integrated_tree": "a6476c1ee219e15716c5811d1fadd85f298b6a6b",
    "channel_source": "d5898bfe3f51aace31df4c20ccd9a4f5ebb5ebab",
    "channel_tree": "198e993c554acb1367cb54006ede8b6d5bfd6f60",
}
APP08_CHANNEL_BASE = "904b348e65dec6b9838791a88946eee1361ed383"
APP08_CHANNEL_BLOB = "5e84789c2f6967856551cc5be0fd74015d0f8b99"
APP08_LEGACY_BLOB = "5f6420d0b7ece6b42586e06a5292d939a3292b94"
APP08_V014_SOURCE = "8edaa5414c5e8d110a0ebaa28020bf31e5277c17"
APP08_V014_TREE = "5cfc096d7fae886ba90d0cc93625a76cace1c661"
APP08_V014_FULL = {"id":880549020,"bytes":8300648,"sha256":"91a8f9b0bb7fc4b7ad26303ad6ed64b0fc7f53adfcacf3ef357174101fe7a0ac"}
APP08_V015_ATOMIC = {"id":883823842,"bytes":40088,"sha256":"8922b03cb9b506cc133560201001b32285f33fcf2236969bcd067778b4fab1cb"}
APP08_V014_TRANSPORT = {
    "app/Update/OfficialUpdateClient.php":"0f854a1c3000fac0494d84384021eaa4d29b57d1",
    "app/Update/OfficialUpdateIdentity.php":"a54f04d462df62601201987ef1a528ed89da84e4",
    "vendor/GitHubClient.php":"d68c767338417ab17e7868aba6f8d3f288ed11f7",
    "vendor/RepositoryIdentity.php":"07a30f845a70a53c1b1e9b19827f925392b6c542",
}

# Reuse the same reviewed read-only lane and identical four transport blobs.
APP08_V016_CHANNEL = {
    "source": "009b1157423cc8be1d434dc369c9c20bfd1cadb2",
    "tree": "3e4d0f328582c79692a2683a0bdf33f25b5d3c1e",
    "integrated_source": "009b1157423cc8be1d434dc369c9c20bfd1cadb2",
    "integrated_tree": "3e4d0f328582c79692a2683a0bdf33f25b5d3c1e",
    "channel_source": "080a9a51b1dbe2a227dd77543d97e066564167ae",
    "channel_tree": "e88b8e0e37bbffc4121a3d1698260f76dc9c06aa",
}
APP08_V016_CHANNEL_BASE = "d1cef4fc1faa0c7f6d81ccc4bc270cb6c2f00a4a"
APP08_V016_CHANNEL_BLOB = "4fcb0fc7408985c0beaee17ebe519529861d0257"
APP08_V015_FULL = {"id":883823617,"bytes":8306312,"sha256":"82a3347dab9b04353d5bf8e8e11d5e201f1e6e01f870e67f8b7187054398adc6"}
APP08_V016_ATOMIC = {"id":922869630,"bytes":135677,"sha256":"aeb6164830ed335fc7ba2d989c602dad3b070d87ef6c98af6444d1d5e186924d"}
# Exact released v0.1.7; one reviewed original-retention control merge.
APP08_V017_CHANNEL = {
    "source": "060476c0dd77fe800072a447c1ae725f751083aa",
    "tree": "a817cfd6e42e952aad84d6c9501c9b5166930e02",
    "integrated_source": "307dab9530ab15548cba88b24e557fcd52c6eef4",
    "integrated_tree": "18ec5e4347f0a2edd5de71e4d674ea8c1c7cd1e9",
    "channel_source": "c589b339ca13e5e4734a94b50cc6031b4927d507",
    "channel_tree": "1237da7fbb9615b3cbe9fce25e5f74f584a3c931",
}
APP08_V017_CHANNEL_BASE = "ac9d9b3634c42c042b5fcb3cb2f66337568ada6e"
APP08_V017_CHANNEL_BLOB = "11cd47bfce48d4d652db63d21235d3590045a181"
APP08_V016_FULL = {"id":922869368,"bytes":8306888,"sha256":"b4bbfae2dee23cf200cd5ea667b5dcfc777ca87b3060050303ed0a445e94f140"}
APP08_V017_ATOMIC = {"id":953747373,"bytes":221429,"sha256":"9067f131479c2d3d36fdcdabc379579bdf84879e0e98a876a63c9a1a46b422af"}
APP08_REMOTE_PROFILES = {
    "app08-v017-channel": (276, APP08_V017_CHANNEL),
    "app08-v017-live": (276, APP08_V017_CHANNEL),
    "app08-v015-channel": (208, APP08_V015_CHANNEL),
    "app08-v016-channel": (226, APP08_V016_CHANNEL),
    "app08-v016-live": (226, APP08_V016_CHANNEL),
}

APP08_REGULAR_MODES = frozenset({"app08-issued-staged", "app08-issued-live"})
APP08_REGULAR_REVIEW_KEYS = frozenset({
    "source", "tree", "integrated_source", "integrated_tree", "channel_source", "channel_tree"
})
APP08_PERMANENT_PATH = "projects/VF-DOC-PERMANENT.json"


def app08_mode(remote):
    return isinstance(remote, str) and (remote in APP08_REMOTE_PROFILES or remote in APP08_REGULAR_MODES)


def app08_profile(req, root=None):
    app08_request(req)
    if req["remote"] in APP08_REGULAR_MODES:
        need(root is not None, "APP08_REGULAR_PROFILE_REQUIRED")
        saved = shared.load(shared.local_file(root, "app08-regular-profile.json"))
        need(saved.get("request") == req and isinstance(saved.get("profile"), dict),
             "APP08_REGULAR_PROFILE_DRIFT")
        return saved["profile"]
    if req["remote"]=="app08-v015-channel":
        return dict(old="0.1.4",new="0.1.5",old_source=APP08_V014_SOURCE,
            old_tree=APP08_V014_TREE,old_release=481933851,full=APP08_V014_FULL,
            atomic=APP08_V015_ATOMIC,release=482810441,channel_pr=1018,
            base=APP08_CHANNEL_BASE,channel_blob=APP08_CHANNEL_BLOB,live=False)
    if req["remote"] in ("app08-v017-channel","app08-v017-live"):
        return dict(old="0.1.6",new="0.1.7",old_source=APP08_V016_CHANNEL["source"],
            old_tree=APP08_V016_CHANNEL["tree"],old_release=493218914,full=APP08_V016_FULL,
            atomic=APP08_V017_ATOMIC,release=499866625,channel_pr=1032,
            base=APP08_V017_CHANNEL_BASE,channel_blob=APP08_V017_CHANNEL_BLOB,
            live=req["remote"]=="app08-v017-live")
    return dict(old="0.1.5",new="0.1.6",old_source=APP08_V015_CHANNEL["source"],
        old_tree=APP08_V015_CHANNEL["tree"],old_release=482810441,full=APP08_V015_FULL,
        atomic=APP08_V016_ATOMIC,release=493218914,channel_pr=1025,
        base=APP08_V016_CHANNEL_BASE,channel_blob=APP08_V016_CHANNEL_BLOB,
        live=req["remote"]=="app08-v016-live")

def app08_request(req):
    if isinstance(req, dict) and req.get("remote") in tuple(APP08_REGULAR_MODES):
        q = req.get("review")
        need(set(req) == {"control", "gov", "owning", "candidate_pr", "remote", "review"}
             and all(shared.match(HEX, req[k]) for k in ("control", "gov", "owning"))
             and shared.pos(req["candidate_pr"]) and isinstance(q, dict)
             and set(q) in (APP08_REGULAR_REVIEW_KEYS | {"channel_pr"},
                            APP08_REGULAR_REVIEW_KEYS | {"channel_pr","joint"})
             and shared.pos(q["channel_pr"]) and all(shared.match(HEX, q[k]) for k in APP08_REGULAR_REVIEW_KEYS)
             and q["source"] == q["integrated_source"] and q["tree"] == q["integrated_tree"],
             "APP08_REGULAR_REQUEST")
        if "joint" in q:
            j=q["joint"]
            need(req["remote"]=="app08-issued-staged" and isinstance(j,dict)
                 and set(j)=={"owner_comment","publisher_comment","publisher_run","publisher_job"}
                 and all(shared.pos(v) for v in j.values()), "APP08_JOINT_REQUEST")
        return q
    need(set(req)=={"control","gov","owning","candidate_pr","remote","review"}
         and isinstance(req.get("remote"),str) and req["remote"] in APP08_REMOTE_PROFILES
         and (req["candidate_pr"],req["review"])==APP08_REMOTE_PROFILES[req["remote"]],
         "APP08_EXACT_READ_PROFILE")
    return req["review"]


def app08_regular_asset(spec):
    need(isinstance(spec, dict) and set(spec) == {"id", "bytes", "sha256"}
         and shared.pos(spec["id"]) and shared.pos(spec["bytes"]) and spec["bytes"] <= 64*1024*1024
         and shared.match(r"[a-f0-9]{64}", spec["sha256"]), "APP08_REGULAR_ASSET")
    return spec


def app08_regular_manifest(raw, repo):
    m = shared.load(raw)
    need(isinstance(m, dict), "APP08_REGULAR_MANIFEST")
    fixed = {"schema_version":"1.0", "project_id":"VF-DOC", "component_id":"APP",
             "enabled":True, "update_type":"ATOMIC", "schema_from":"schema-neutral",
             "schema_to":"schema-neutral", "repository":repo, "backup_required":True,
             "rollback_supported":True, "identity_mode":"permanent-v1",
             "channel_repository_id":1334867234, "repository_id":1467167002}
    need(set(m) <= set(fixed) | {"current_version","target_version","from_versions","release_tag",
             "release_id","asset_id","asset_name","asset_bytes","asset_sha256",
             "release_product_commit","release_product_tree","released_at","notes"}
         and all(type(m.get(k)) is type(v) and m[k] == v for k,v in fixed.items())
         and all(isinstance(m[k],str) for k in ("released_at","notes") if k in m),
         "APP08_REGULAR_MANIFEST")
    old,new = m.get("current_version"),m.get("target_version")
    need(all(shared.match(r"0\.1\.(?:0|[1-9][0-9]{0,5})", x) for x in (old,new))
         and int(new.split(".")[-1]) == int(old.split(".")[-1])+1
         and m.get("from_versions") == [old] and m.get("release_tag") == "v"+new
         and m.get("asset_name") == "vf-doc-"+new+"-atomic.zip"
         and shared.pos(m.get("release_id"))
         and all(shared.match(HEX,m.get(k)) for k in ("release_product_commit","release_product_tree")),
         "APP08_REGULAR_MANIFEST")
    app08_regular_asset(dict(id=m.get("asset_id"),bytes=m.get("asset_bytes"),sha256=m.get("asset_sha256")))
    return m


def app08_regular_release(api, repo, m):
    version = m["target_version"]
    shared.tag_identity(api, repo, m["release_tag"], m["release_product_commit"])
    shared.commit_tree(api, repo, m["release_product_commit"], m["release_product_tree"])
    rel = shared.get(api, repo, "/releases/tags/v"+version)
    shared.release_identity(rel, "v"+version, m["release_product_commit"], False, m["release_id"])
    assets = release_assets("APP08",version,rel)
    atomic = app08_regular_asset(dict(id=m["asset_id"],bytes=m["asset_bytes"],sha256=m["asset_sha256"]))
    shared.asset_receipt(assets[m["asset_name"]],m["asset_name"],atomic,atomic["id"])
    full_name = "VF_Doc_V"+version+"_FULL.zip"
    f = assets[full_name]
    digest = f.get("digest")
    need(isinstance(digest,str) and digest.startswith("sha256:"), "APP08_REGULAR_ASSET")
    full = app08_regular_asset(dict(id=f.get("id"),bytes=f.get("size"),sha256=digest[7:]))
    shared.asset_receipt(f,full_name,full,full["id"])
    return full,atomic


JOINT_PREFIX = "VF-APP08-JOINT-GO-V1 "
JOINT_SCOPES = ["FORMAL_RELEASE_GO", "CHANNEL_ACTIVATION_GO_CONDITIONAL"]
JOINT_PUBLISHER_STEPS = (
    "Bind fresh exact Owner request and reviewed protected main",
    "Read-only verify approved Private originals and owning identity",
    "Recheck live GOV and owning identity before issuance",
    "Recheck live Owner GO and trusted main immediately before write",
    "Existing isolated Publisher for exact approved original bytes",
    "Independently re-download all official remote assets read-only",
    "Always clean exact run-owned private staging",
)


def joint_time(value):
    need(isinstance(value,str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z",value),
         "APP08_JOINT_TIME")
    return dt.datetime.fromisoformat(value.replace("Z","+00:00"))


def joint_owner_comment(row, identifier, repo, pr):
    need(isinstance(row,dict) and row.get("id")==identifier and shared.owner(row.get("user",{}))
         and row.get("author_association")=="OWNER" and row.get("created_at")==row.get("updated_at")
         and row.get("issue_url")=="https://api.github.com/repos/"+repo+"/issues/"+str(pr)
         and isinstance(row.get("body"),str), "APP08_JOINT_OWNER")
    return joint_time(row.get("created_at"))


def joint_manifest_plan(m):
    """Only server-assigned values are excluded from the preapproved plan."""
    return shared.sha(json.dumps({k:v for k,v in m.items() if k not in
                      ("release_id","asset_id","released_at")},sort_keys=True,separators=(",",":"),
                      ensure_ascii=False).encode("utf-8"))


def app08_joint_gate(api, req, old_blob, m, *, now=None):
    """Conditional channel scope only; never a release, merge or production writer.

    The existing ordinary Publisher still requires its own exact Owner GO.
    This verifies the same preapproved release request, real completed
    Publisher readback, exact candidate plan and still-live Owner condition.
    The existing issued-client checks must separately succeed afterwards.
    """
    q=app08_request(req); j=q["joint"]
    repo=shared.profile("APP08")[0]
    owner=shared.get(api,repo,"/issues/comments/"+str(j["owner_comment"]))
    created=joint_owner_comment(owner,j["owner_comment"],repo,req["candidate_pr"])
    need(owner["body"].startswith(JOINT_PREFIX) and len(owner["body"])<=4096,"APP08_JOINT_OWNER")
    approval=shared.load(owner["body"][len(JOINT_PREFIX):])
    need(isinstance(approval,dict) and set(approval)=={"scopes","project","version",
         "publisher_request_sha256","predecessor_blob","manifest_plan_sha256","expires_at"}
         and approval["scopes"]==JOINT_SCOPES and approval["project"]=="APP08"
         and approval["version"]==m["target_version"]
         and approval["predecessor_blob"]==old_blob
         and approval["manifest_plan_sha256"]==joint_manifest_plan(m)
         and shared.match(shared.DIGEST,approval["publisher_request_sha256"]), "APP08_JOINT_SCOPE")
    expires=joint_time(approval["expires_at"])
    now=dt.datetime.now(dt.timezone.utc) if now is None else now
    need(created<=now<expires and dt.timedelta(0)<expires-created<=dt.timedelta(hours=24),
         "APP08_JOINT_EXPIRED")
    comment=shared.get(api,CONTROL,"/issues/comments/"+str(j["publisher_comment"]))
    # Anchor is the existing merged Publisher PR #5008, never a new issue.
    issued_at=joint_owner_comment(comment,j["publisher_comment"],CONTROL,5008)
    need(created<=issued_at<expires and
         shared.sha(comment["body"].encode("utf-8"))==approval["publisher_request_sha256"],
         "APP08_JOINT_PUBLISHER_BINDING")
    release_request=shared.validate(comment["body"])
    need(set(release_request)=={"action","project","version","source","tree","hold","hold_tree",
         "gov","owning","control","assets","proofs"}
         and release_request["action"]=="issue" and release_request["project"]=="APP08"
         and release_request["version"]==m["target_version"]
         and all(release_request[k]==q[k] for k in ("source","tree"))
         and all(release_request[k]==req[k] for k in ("gov","owning","control")),
         "APP08_JOINT_NORMAL_ISSUE")
    run=shared.get(api,CONTROL,"/actions/runs/"+str(j["publisher_run"]))
    need(run.get("id")==j["publisher_run"] and run.get("repository",{}).get("id")==shared.RID
         and run.get("head_sha")==release_request["control"] and run.get("head_branch")=="main"
         and run.get("path","").split("@")[0]==".github/workflows/"+shared.WORKFLOW
         and run.get("display_title")=="VF Shared Publisher comment-"+str(j["publisher_comment"])
         and run.get("event")=="issue_comment" and run.get("run_attempt")==1
         and run.get("status")=="completed" and run.get("conclusion")=="success"
         and shared.owner(run.get("actor",{})) and shared.owner(run.get("triggering_actor",{})),
         "APP08_JOINT_PUBLISHER_RUN")
    jobs=shared.get(api,CONTROL,"/actions/runs/"+str(j["publisher_run"])+"/attempts/1/jobs?per_page=100")
    rows=jobs.get("jobs",[])
    need(jobs.get("total_count")==len(rows)==1 and rows[0].get("id")==j["publisher_job"]
         and rows[0].get("run_id")==j["publisher_run"] and rows[0].get("name")=="publish"
         and rows[0].get("status")=="completed" and rows[0].get("conclusion")=="success",
         "APP08_JOINT_PUBLISHER_JOB")
    steps=rows[0].get("steps",[])
    positions=[]
    for step in JOINT_PUBLISHER_STEPS:
        found=[x for x in steps if x.get("name")==step]
        need(len(found)==1 and found[0].get("conclusion")=="success"
             and shared.pos(found[0].get("number")),"APP08_JOINT_PUBLISHER_STEP")
        positions.append(found[0]["number"])
    need(positions==sorted(set(positions)),"APP08_JOINT_PUBLISHER_STEP")
    run_created=joint_time(run.get("created_at"))
    started=joint_time(rows[0].get("started_at"))
    completed=joint_time(rows[0].get("completed_at"))
    need(issued_at<=run_created<=started<=completed<=now
         and run_created-issued_at<=dt.timedelta(hours=1),"APP08_JOINT_PUBLISHER_TIME")
    # Require the exact issued object, all approved original metadata, not
    # merely a successful job or a caller-supplied release receipt.
    release=shared.get(api,repo,"/releases/tags/"+m["release_tag"])
    shared.release_identity(release,m["release_tag"],q["source"],False,m["release_id"])
    published=joint_time(release.get("published_at"))
    need(started<=published<=completed<expires
         and m.get("released_at")==release["published_at"],"APP08_JOINT_PUBLISHED")
    assets=release_assets("APP08",m["target_version"],release)
    specs=shared.assets(release_request)
    shared.exact_assets(release,specs,{name:row["id"] for name,row in assets.items()})
    # IDs and publication time are not known when the Owner approves. Bind
    # their actual values to the original successful Publisher job, not just
    # whatever same-tag release currently happens to be visible.
    log=shared.get(api,CONTROL,"/actions/jobs/"+str(j["publisher_job"])+"/logs",binary=True)
    lines=shared.app06_job_lines(log)
    expected={"SHARED_PUBLISHER_REMOTE_ASSET=PASS;RELEASE="+str(release["id"])+
              ";ASSET="+str(assets[name]["id"])+";BYTES="+str(a["bytes"])+";SHA256="+a["sha256"]
              for name,a in specs.items()}
    observed=[line for line in lines if line.startswith("SHARED_PUBLISHER_REMOTE_ASSET=")]
    need(len(observed)==len(expected)==len(specs) and set(observed)==expected
         and lines.count("SHARED_PUBLISHER_FORMAL_RELEASE=PASS;ASSETS="+str(len(specs)))==1
         and lines.count("SHARED_PUBLISHER_PRIVATE_CLEANUP=PASS")==1,"APP08_JOINT_PUBLISHER_RECEIPT")
    atomic=specs[m["asset_name"]]
    need(atomic["bytes"]==m["asset_bytes"] and atomic["sha256"]==m["asset_sha256"]
         and assets[m["asset_name"]]["id"]==m["asset_id"],"APP08_JOINT_ORIGINAL")
    return dict(owner_comment=j["owner_comment"],publisher_comment=j["publisher_comment"],
                publisher_run=j["publisher_run"],publisher_job=j["publisher_job"],
                expires_at=approval["expires_at"],predecessor_blob=old_blob,
                plan=approval["manifest_plan_sha256"],authorization="CONDITIONAL_ONLY")


def app08_regular_inputs(api,req):
    """Ordinary adjacent 0.1 patches only; never historical or recovery admission."""
    q = app08_request(req)
    registry = shared.gov_registry(api,req["gov"])
    for project in ("APP08","SYS02"):
        shared.registry_scope(registry,project)
    repo = shared.scope(api,"APP08")
    ch = shared.scope(api,"SYS02")
    shared.main_is(api,repo,q["source"])
    source = shared.commit_tree(api,repo,q["source"],q["tree"])
    pr = shared.get(api,repo,"/pulls/"+str(req["candidate_pr"]))
    parents = [r.get("sha") for r in source.get("parents",[])]
    need(len(parents)==2 and len(set(parents+[q["source"]]))==3
         and all(shared.match(HEX,x) for x in parents)
         and shared.reviewed_control_pr_number(api,repo,q["source"])==req["candidate_pr"]
         and pr.get("number")==req["candidate_pr"] and pr.get("state")=="closed" and pr.get("merged") is True
         and pr.get("merge_commit_sha")==q["source"] and shared.owner(pr.get("user",{}))
         and shared.owner(pr.get("merged_by",{})) and pr["base"]["ref"]=="main"
         and pr["head"]["sha"]==parents[1] and all(
             pr[k]["repo"]["id"]==1467167002 and pr[k]["repo"]["full_name"]==repo
             and pr[k]["repo"]["private"] is True for k in ("head","base")),
         "APP08_REGULAR_PRODUCT_MERGE")
    need(shared.text_at(api,repo,q["tree"],"docs/authority/CURRENT.md")[1]==req["owning"],
         "APP08_OWNING_CURRENT")
    channel = shared.get(api,ch,"/pulls/"+str(q["channel_pr"]))
    candidate = shared.commit_tree(api,ch,q["channel_source"],q["channel_tree"])
    parents = [r.get("sha") for r in candidate.get("parents",[])]
    need(len(parents)==1 and shared.match(HEX,parents[0]) and parents[0]!=q["channel_source"]
         and channel.get("number")==q["channel_pr"] and shared.owner(channel.get("user",{}))
         and channel["head"]["sha"]==q["channel_source"] and channel["base"]["ref"]=="main"
         and all(channel[k]["repo"]["id"]==1334867234 and channel[k]["repo"]["full_name"]==ch
                 and channel[k]["repo"]["private"] is True for k in ("head","base")),
         "APP08_REGULAR_CHANNEL_PR")
    base = parents[0]
    live = req["remote"]=="app08-issued-live"
    if live:
        merge = channel.get("merge_commit_sha")
        need(channel.get("state")=="closed" and channel.get("merged") is True
             and shared.owner(channel.get("merged_by",{})) and shared.match(HEX,merge)
             and shared.reviewed_control_pr_number(api,ch,merge)==q["channel_pr"],
             "APP08_REGULAR_CHANNEL_MERGE")
        merged = shared.commit_tree(api,ch,merge,q["channel_tree"])
        need([x.get("sha") for x in merged["parents"]]==[base,q["channel_source"]],
             "APP08_REGULAR_CHANNEL_MERGE")
        shared.main_is(api,ch,merge)
    else:
        need(channel.get("state")=="open" and channel.get("draft") is True
             and channel["base"]["sha"]==base, "APP08_REGULAR_CHANNEL_DRAFT")
        shared.main_is(api,ch,base)
    base_row = shared.get(api,ch,"/git/commits/"+base)
    base_tree = base_row.get("tree",{}).get("sha")
    need(base_row.get("sha")==base and shared.match(HEX,base_tree),"APP08_REGULAR_CHANNEL_BASE")
    before,after = shared.tree_inventory(api,ch,base_tree),shared.tree_inventory(api,ch,q["channel_tree"])
    path = APP08_PERMANENT_PATH
    need(path in before and path in after and before[path][:2]==after[path][:2]==("blob","100644")
         and {k for k in before.keys()|after.keys() if before.get(k)!=after.get(k)}=={path}
         and before.get("projects/VF-DOC.json")==after.get("projects/VF-DOC.json")
         and before.get("projects/VF-DOC.json",())[:3]==("blob","100644",APP08_LEGACY_BLOB),
         "APP08_REGULAR_CHANNEL_DIFF")
    old_raw,old_pin = shared.text_at(api,ch,base_tree,path)
    raw,pin = shared.text_at(api,ch,q["channel_tree"],path)
    need(old_pin==before[path][2]==build.git_blob(old_raw.encode())
         and pin==after[path][2]==build.git_blob(raw.encode()),"APP08_REGULAR_CHANNEL_BLOB")
    old_m,m = app08_regular_manifest(old_raw,repo),app08_regular_manifest(raw,repo)
    old,new = m["current_version"],m["target_version"]
    need(int(new.split(".")[-1])>=8 and old_m["target_version"]==old
         and old_m["release_id"]!=m["release_id"] and old_m["asset_id"]!=m["asset_id"]
         and old_m["release_product_commit"]!=q["source"]
         and m["release_product_commit"]==q["source"] and m["release_product_tree"]==q["tree"]
         and shared.text_at(api,repo,q["tree"],"VERSION")[0].strip()==new
         and shared.text_at(api,repo,old_m["release_product_tree"],"VERSION")[0].strip()==old,
         "APP08_REGULAR_VERSION_LINEAGE")
    full,_ = app08_regular_release(api,repo,old_m)
    _,atomic = app08_regular_release(api,repo,m)
    profile=dict(old=old,new=new,old_source=old_m["release_product_commit"],
        old_tree=old_m["release_product_tree"],old_release=old_m["release_id"],
        full=full,atomic=atomic,release=m["release_id"],channel_pr=q["channel_pr"],
        base=base,channel_blob=pin,live=live)
    if "joint" in q:
        profile["joint"]=app08_joint_gate(api,req,old_pin,m)
    return raw,profile


def app08_channel_inputs(api,req,profile=None):
    q=app08_request(req)
    if req["remote"] in APP08_REGULAR_MODES:
        raw,p = app08_regular_inputs(api,req)
        need(p==profile,"APP08_REGULAR_PROFILE_DRIFT")
        return raw
    p=app08_profile(req)
    shared.registry_scope(shared.gov_registry(api,req["gov"]),"APP08")
    repo=shared.scope(api,"APP08")
    identity={k:q[k] for k in ("source","tree","integrated_source","integrated_tree")}
    if p["new"]=="0.1.7":
        shared.main_is(api,repo,q["integrated_source"])
        shared.commit_tree(api,repo,q["source"],q["tree"])
        shared.commit_tree(api,repo,q["integrated_source"],q["integrated_tree"])
        original=shared.tree_inventory(api,repo,q["tree"])
        integrated=shared.tree_inventory(api,repo,q["integrated_tree"])
        need(set(original)==set(integrated) and
             {n for n in original if original[n]!=integrated[n]}==shared.APP08_RECOVERY_FILES,
             "APP08_V017_CONTROL_DIFF")
        history=shared.reviewed_control_history(api,repo,q["source"],q["tree"],
            q["integrated_source"],q["integrated_tree"],276,original,integrated,
            latest_head="9cfc6d860a45d7be4684b9eee6cdcafeb63b04d9")
        need(history==[dict(pr=276,source="9cfc6d860a45d7be4684b9eee6cdcafeb63b04d9",
                          tree=q["integrated_tree"],merge=q["integrated_source"])],
             "APP08_V017_CONTROL_HISTORY")
        release_pr=shared.get(api,repo,"/pulls/269")
        need(release_pr.get("merged") is True and release_pr.get("merge_commit_sha")==q["source"]
             and shared.owner(release_pr.get("user",{})) and shared.owner(release_pr.get("merged_by",{}))
             and release_pr["base"]["ref"]=="main"
             and all(release_pr[k]["repo"]["id"]==1467167002 and release_pr[k]["repo"]["private"] is True for k in ("head","base")),
             "APP08_V017_RELEASE_MERGE")
    else:
        shared.main_identity(api,repo,dict(identity,project="APP08",version=p["new"]))
        pr=shared.get(api,repo,"/pulls/"+str(req["candidate_pr"]))
        parents=shared.get(api,repo,"/git/commits/"+q["source"])["parents"] if p["new"]=="0.1.6" else []
        need(pr.get("merged") is True and pr.get("merge_commit_sha")==q["integrated_source"]
             and (pr["head"]["sha"]==q["source"] if p["new"]=="0.1.5" else
                  len(parents)==2 and parents[1]["sha"]==pr["head"]["sha"])
             and shared.owner(pr.get("user",{})) and shared.owner(pr.get("merged_by",{}))
             and pr["head"]["repo"]["id"]==pr["base"]["repo"]["id"]==1467167002
             and pr["base"]["ref"]=="main","APP08_EXACT_MERGE")
    need(shared.text_at(api,repo,q["tree"],"VERSION")[0].strip()==p["new"]
         and shared.text_at(api,repo,q["tree"],"docs/authority/CURRENT.md")[1]==req["owning"],
         "APP08_OWNING_CURRENT")
    ch="llhzx2018/system-updates"
    c=shared.get(api,ch)
    need(c.get("id")==1334867234 and c.get("full_name")==ch and c.get("private") is True
         and c.get("default_branch")=="main","APP08_CHANNEL_SCOPE")
    pr=shared.get(api,ch,"/pulls/"+str(p["channel_pr"]))
    need(shared.owner(pr.get("user",{})) and pr["head"]["repo"]["id"]==pr["base"]["repo"]["id"]==1334867234
         and pr["base"]["ref"]=="main" and pr["head"]["sha"]==q["channel_source"],"APP08_CHANNEL_PR")
    row=shared.commit_tree(api,ch,q["channel_source"],q["channel_tree"])
    need([v["sha"] for v in row["parents"]]==[p["base"]],"APP08_CHANNEL_PARENT")
    if p["live"]:
        need(pr.get("state")=="closed" and pr.get("merged") is True
             and shared.owner(pr.get("merged_by",{})),"APP08_CHANNEL_MERGE")
        merged=shared.commit_tree(api,ch,pr["merge_commit_sha"],q["channel_tree"])
        need([v["sha"] for v in merged["parents"]]==[p["base"],q["channel_source"]],"APP08_CHANNEL_MERGE_PARENTS")
        shared.main_is(api,ch,pr["merge_commit_sha"])
    else:
        shared.main_is(api,ch,p["base"])
        need(pr.get("state")=="open" and pr.get("draft") is True
             and pr["base"]["sha"]==p["base"],"APP08_CHANNEL_DRAFT")
    base=shared.get(api,ch,"/git/commits/"+p["base"])["tree"]["sha"]
    old=shared.tree_inventory(api,ch,base); new=shared.tree_inventory(api,ch,q["channel_tree"])
    path="projects/VF-DOC-PERMANENT.json"
    need((path not in old if p["new"]=="0.1.5" else
          shared.text_at(api,ch,base,path)[1]==(APP08_V016_CHANNEL_BLOB if p["new"]=="0.1.7" else APP08_CHANNEL_BLOB))
         and {k for k in set(old)|set(new) if old.get(k)!=new.get(k)}=={path}
         and new[path][:2]==("blob","100644"),"APP08_CHANNEL_DIFF")
    need(shared.text_at(api,ch,base,"projects/VF-DOC.json")[1]==APP08_LEGACY_BLOB
         and shared.text_at(api,ch,q["channel_tree"],"projects/VF-DOC.json")[1]==APP08_LEGACY_BLOB,
         "APP08_LEGACY_PRESERVE")
    raw,pin=shared.text_at(api,ch,q["channel_tree"],path)
    need(pin==p["channel_blob"] and build.git_blob(raw.encode())==pin,"APP08_CHANNEL_BLOB")
    expected={"schema_version":"1.0","project_id":"VF-DOC","component_id":"APP","enabled":True,
        "current_version":p["old"],"target_version":p["new"],"from_versions":[p["old"]],
        "update_type":"ATOMIC","schema_from":"schema-neutral","schema_to":"schema-neutral",
        "repository":repo,"release_tag":"v"+p["new"],"release_id":p["release"],
        "asset_id":p["atomic"]["id"],"asset_name":"vf-doc-"+p["new"]+"-atomic.zip","asset_bytes":p["atomic"]["bytes"],
        "asset_sha256":p["atomic"]["sha256"],"identity_mode":"permanent-v1",
        "channel_repository_id":1334867234,"repository_id":1467167002,
        "release_product_commit":q["source"],"release_product_tree":q["tree"],
        "backup_required":True,"rollback_supported":True}
    m=shared.load(raw)
    need(all(type(m.get(k)) is type(v) and m[k]==v for k,v in expected.items()),"APP08_CHANNEL_POLICY")
    return raw

def app08_read(root,req):
    q=app08_request(req); api=shared.ReadOnly()
    if req["remote"] in APP08_REGULAR_MODES:
        raw,p=app08_regular_inputs(api,req)
        shared.write_private(root/"app08-regular-profile.json",json.dumps({"request":req,"profile":p},sort_keys=True).encode())
    else:
        p=app08_profile(req)
        raw=app08_channel_inputs(api,req)
    shared.write_private(root/"app08-channel.json",raw.encode())
    repo=shared.scope(api,"APP08")
    for version,source,tree,rid,name,spec in (
        (p["old"],p["old_source"],p["old_tree"],p["old_release"],"VF_Doc_V"+p["old"]+"_FULL.zip",p["full"]),
        (p["new"],q["source"],q["tree"],p["release"],"vf-doc-"+p["new"]+"-atomic.zip",p["atomic"])):
        shared.tag_identity(api,repo,"v"+version,source)
        shared.commit_tree(api,repo,source,tree)
        rel=shared.get(api,repo,"/releases/tags/v"+version)
        need(rel.get("id")==rid and rel.get("tag_name")=="v"+version
             and rel.get("draft") is False and rel.get("prerelease") is False,"APP08_ISSUED_RELEASE")
        rows=[r for r in rel.get("assets",[]) if r.get("name")==name]
        need(len(rows)==1,"APP08_ASSET_UNIQUE")
        shared.asset_receipt(rows[0],name,spec,spec["id"])
        if version==p["old"]:
            shared.write_private(root/"app08-full.zip",shared.remote_bytes(api,repo,spec["id"],spec))
    print("APP08_ISSUED_CHANNEL_INPUTS=PASS;WRITES=0",flush=True)

def app08_extract(root,req):
    import io,zipfile,stat
    p=app08_profile(req,root)
    raw=build.checked_archive(root/"app08-full.zip",p["full"])
    transport=root/"app08-transport"; transport.mkdir(mode=0o700)
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos=z.infolist()
        need(0<len(infos)<=40000,"APP08_FULL_INVENTORY")
        for path,pin in {"VERSION":None,**APP08_V014_TRANSPORT}.items():
            members=[v for v in infos if v.filename==path]
            need(len(members)==1,"APP08_FULL_MEMBER")
            item=members[0]
            need(not item.is_dir() and not item.flag_bits&1
                 and stat.S_IFMT(item.external_attr>>16) in (0,stat.S_IFREG)
                 and 0<item.file_size<=1024*1024,"APP08_FULL_MEMBER_TYPE")
            data=z.read(item)
            need(len(data)==item.file_size and (data.strip()==p["old"].encode() if pin is None else
                 build.git_blob(data)==pin),"APP08_ISSUED_TRANSPORT_DRIFT")
            if pin is not None:
                dest=transport/path; dest.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
                shared.write_private(dest,data)
    print("APP08_V"+p["old"].replace(".","")+"_ISSUED_TRANSPORT=PASS",flush=True)

def app08_inspect(root,req):
    p=app08_profile(req,root)
    need(build.git_blob(shared.local_file(root,"app08-channel.json"))==p["channel_blob"],"APP08_CHANNEL_BLOB")
    app08_extract(root,req)
    shared.write_private(root/"app08-inspected.json",json.dumps(req).encode())

def app08_remote(root,req):
    import zipfile
    q=app08_request(req); p=app08_profile(req,root)
    need(shared.load(shared.local_file(root,"app08-inspected.json"))==req,"APP08_INSPECT_REQUIRED")
    transport=root/"app08-transport"
    for path,pin in APP08_V014_TRANSPORT.items():
        need(build.git_blob(shared.local_file(transport,path))==pin,"APP08_TRANSPORT_DRIFT")
    api=shared.ReadOnly()
    need(app08_channel_inputs(api,req,p).encode()==shared.local_file(root,"app08-channel.json"),"APP08_CHANNEL_DRIFT")
    # Only the exact issued transport and four pinned regular files execute
    # with the already registered read-only token. No Laravel application,
    # install, apply, shell command from a caller, or historical bootstrap.
    download=root/"storage/app/private/atomic-downloads"
    download.mkdir(parents=True,mode=0o700)
    issued_php(root,r'''
namespace CoreUpdates {
    function curl_init($url=null) {
        if (($GLOBALS["vf_app08_preview"]??false) &&
            $url==="https://api.github.com/repositories/1334867234/contents/projects/VF-DOC-PERMANENT.json?ref=main") {
            if (++$GLOBALS["vf_app08_replays"]!==1) throw new \RuntimeException("APP08_REPLAY_COUNT");
            $url="https://api.github.com/repositories/1334867234/contents/projects/VF-DOC-PERMANENT.json?ref=".$GLOBALS["vf_app08_ref"];
        }
        return \curl_init($url);
    }
}
namespace {
function ok($v,$code){if(!$v)throw new \RuntimeException($code);}
function denied($f,$code){try{$f();}catch(\RuntimeException $e){return;}throw new \RuntimeException($code);}
function storage_path($rel=""){return $GLOBALS["vf_app08_root"]."/storage".($rel===""?"":"/".$rel);}
function preview($client,$token,$version) {
    $GLOBALS["vf_app08_preview"]=true;$GLOBALS["vf_app08_replays"]=0;
    try{$r=$client->check($token,$version);}
    finally{$GLOBALS["vf_app08_preview"]=false;}
    ok($GLOBALS["vf_app08_replays"]===1,"APP08_REPLAY_COUNT");
    return $r;
}
try {
    $GLOBALS["vf_app08_root"]=$argv[1];
    $GLOBALS["vf_app08_ref"]=$argv[4];$live=$argv[5]==="live";
    require $argv[2]."/app/Update/OfficialUpdateIdentity.php";
    require $argv[2]."/app/Update/OfficialUpdateClient.php";
    $m=json_decode(file_get_contents($argv[3]),true,512,JSON_THROW_ON_ERROR);
    $token=getenv("VF_PRIVATE_READ_TOKEN");ok(is_string($token)&&$token!=="","APP08_READ_TOKEN");
    $i=new App\Update\OfficialUpdateIdentity();
    $c=new App\Update\OfficialUpdateClient($i);
    $old=$m["current_version"];$new=$m["target_version"];
    $baseline=function()use($i,$token,$old){
        $value=(new App\Update\OfficialUpdateClient($i))->check($token,$old);
        ok($old==="0.1.4"?$value===null:(is_array($value)&&($value["status"]??null)==="UP_TO_DATE"),"APP08_LIVE_CHANNEL_DRIFT");
    };
    if(!$live)$baseline();
    $offer=$live?$c->check($token,$old):preview($c,$token,$old);
    ok(is_array($offer)&&$offer["identity_mode"]==="permanent-v1"&&$offer["repository_id"]===1467167002
       &&$offer["channel_repository_id"]===1334867234&&$offer["current_version"]===$old
       &&$offer["target_version"]===$new&&$offer["release_id"]===$m["release_id"]&&$offer["asset_id"]===$m["asset_id"]
       &&$offer["release_product_commit"]===$m["release_product_commit"]&&$offer["release_product_tree"]===$m["release_product_tree"]
       &&$offer["bytes"]===$m["asset_bytes"]&&$offer["sha256"]===$m["asset_sha256"]&&$offer["asset_name"]===$m["asset_name"],"APP08_AVAILABLE");
    $unsupported=["0.1.3","0.1.2","0.1.4","0.1.5","0.1.6","99.0.0"];
    if(version_compare($new,"0.1.8",">=")) {
        $unsupported[]="0.1.7";
        $unsupported[]="0.1.".((int)substr($old,4)-1);
        // An already installed target must yield UP_TO_DATE, tested below.
        $unsupported=array_diff($unsupported,[$new]);
    }
    foreach(array_diff(array_unique($unsupported),[$old]) as $v)denied(fn()=>$i->validateOffer($m,$v),"APP08_UNSUPPORTED_SOURCE");
    foreach(["repository_id"=>1332761996,"channel_repository_id"=>1,"schema_to"=>"wrong",
             "from_versions"=>["0.1.3"],"backup_required"=>false,"rollback_supported"=>false] as $k=>$v) {
        $bad=$m;$bad[$k]=$v;denied(fn()=>$i->validateOffer($bad,$old),"APP08_INVALID_OFFER");
    }
    $bad=$m;unset($bad["identity_mode"]);denied(fn()=>$i->validateOffer($bad,$old),"APP08_DOWNGRADE");
    $fresh=new App\Update\OfficialUpdateClient($i);
    denied(fn()=>$fresh->download($token,$offer),"APP08_FRESH_INSTANCE");
    $bad=$offer;$bad["sha256"]=str_repeat("0",64);
    denied(fn()=>$c->download($token,$bad),"APP08_MUTATED_OFFER");
    $path=$c->download($token,$offer);
    ok(is_file($path)&&filesize($path)===$m["asset_bytes"]&&hash_file("sha256",$path)===$m["asset_sha256"],"APP08_REMOTE_BYTES");
    denied(fn()=>$c->download($token,$offer),"APP08_REPLAY_DOWNLOAD");
    $latestClient=new App\Update\OfficialUpdateClient($i);
    $latest=$live?$latestClient->check($token,$new):preview($latestClient,$token,$new);
    ok($latest["status"]==="UP_TO_DATE","APP08_NO_REPEAT");
    if(!$live)$baseline();
    echo "APP08_PERMANENT_SAME_CLIENT_REMOTE_BYTES=PASS\n";
}catch(\Throwable $e){$m=$e->getMessage();echo "P01_ISSUED_STOP=".(preg_match('/^APP08_[A-Z0-9_]{1,80}$/D',$m)?$m:"APP08_REMOTE_FAILURE")."\n";exit(1);}
}
''',[root,transport,root/"app08-channel.json",q["channel_source"],"live" if p["live"] else "staged"],"APP08_PERMANENT_SAME_CLIENT_REMOTE_BYTES=PASS",credential=True,timeout=300)
    files=list(download.iterdir())
    need(len(files)==1 and files[0].is_file() and not files[0].is_symlink(),"APP08_DOWNLOAD_INVENTORY")
    raw=build.checked_archive(files[0],p["atomic"])
    with zipfile.ZipFile(files[0]) as z:
        need(z.testzip() is None,"APP08_ATOMIC_ZIP")
        m=shared.load(z.read("atomic-manifest.json"))
        need(m.get("source_version")==p["old"] and m.get("target_version")==p["new"]
             and m.get("project")=="VF-DOC","APP08_ATOMIC_MANIFEST")
    need(app08_channel_inputs(shared.ReadOnly(),req,p).encode()==shared.local_file(root,"app08-channel.json"),"APP08_CHANNEL_DRIFT")
    marker="LIVE_CHANNEL=PASS;STAGED_REF_ONLY=NO" if p["live"] else "STAGED_CHANNEL=PASS;STAGED_REF_ONLY=YES"
    print("APP08_V"+p["new"].replace(".","")+"_"+marker+";CHANNEL_WRITES=0;PRODUCT_APPLY=NOT_RUN",flush=True)
    if "joint" in q:
        need(p.get("joint",{}).get("authorization")=="CONDITIONAL_ONLY","APP08_JOINT_SCOPE")
        print("APP08_JOINT_CONDITIONAL_SCOPE_AND_CLIENT=PASS;MERGE=NOT_RUN;CLEANUP_REQUIRED=YES",flush=True)


APP03_V2814_CHANNEL = {
    "source":"54a55d76881fd20b211eb847340733cf5487b84d",
    "tree":"25aff07923ba0d80651c93a38a736ba945d09e66",
    "integrated_source":"4a7c67bfc9de73ab61bb7c0d5db212cf4e97a48b",
    "integrated_tree":"10e9768142ce091d43ac259c697d0b2c19f0dc32",
    "channel_source":"5e916890b32e0ac3a9b3ad6a8bbf30dfdc63518a",
    "channel_tree":"4821759db3166f30bc17619f44242082dc357f23",
}
APP03_CHANNEL_BASE="904b348e65dec6b9838791a88946eee1361ed383"
APP03_CHANNEL_LIVE="5f079c0ca0e2597611e57f97b45293212a718927"
APP03_CHANNEL_LIVE_TREE="198e993c554acb1367cb54006ede8b6d5bfd6f60"
APP03_OTHER_PROJECT="projects/VF-DOC-PERMANENT.json"
APP03_OTHER_BLOB="5e84789c2f6967856551cc5be0fd74015d0f8b99"
APP03_CHANNEL_BLOB="f446c97c3790f19bacb161bf209b7debf287f47d"
APP03_LEGACY_BLOB="6943d873d0ef512ad208944c38975dcfdb810809"
APP03_CHANNEL="llhzx2018/system-updates"
APP03_REPO="llhzx2018/app-cloud"
APP03_UPDATE={"id":883843069,"bytes":1376333,"sha256":"299847dc37a5f6f48bacb75ab50346527ee90c3a32345b9112b8766bffab51f6"}
APP03_FULLS={
    "2.8.12":("9bf4500c2dea214386bc2a6dd81893cafed0947c","d74cf7b76f0e4941bbe09cd839dbf9d70a72b516",379896011,{"id":538235898,"bytes":624374,"sha256":"a8144f46c78fea31e3c2508a1e34f2d122835e4fcf66a63d50ac95f861500634"}),
    "2.8.13":("00540ccf2ac2f3bf5d62b0dc2f91f6200246efff","3bc62842482f5b423cdb3aaca51436f397e8e428",471253847,{"id":841245334,"bytes":624960,"sha256":"597f2f90b17ad4f135540873dc535f206cda01e4049686724d5c8f77123c761d"}),
    "2.8.14":(APP03_V2814_CHANNEL["source"],APP03_V2814_CHANNEL["tree"],482815618,{"id":883843011,"bytes":643943,"sha256":"82c4d8858c37bae7cecc1415ce34ba2f07e0e41bd79894999f654cbf39a22f74"}),
}
APP03_OLD_COMMON={
    "app/Core/Update/UpdateContract.php":"f26eedfe2486469e49362e68cb69c9c0f8beffb7",
    "app/Core/Update/UpdateSourceInterface.php":"26ff33b838e3cdae7da912dc53c9c1c39534addd",
    "app/Core/Update/UpdateTransportInterface.php":"5e122b5f5faf0d850e124484b5b8ee55f81b4fe0",
}
APP03_TRANSPORT={
    "2.8.12":dict(APP03_OLD_COMMON,**{"app/Core/Update/UpdateRepositoryClient.php":"d306d2310eba2184e79c9512888b445ce1ac5f62"}),
    "2.8.13":dict(APP03_OLD_COMMON,**{"app/Core/Update/UpdateRepositoryClient.php":"fe818ef609b461d06d6facaaac8dad0f4c58de95"}),
    "2.8.14":{
        "app/Core/Update/UpdateSourceInterface.php":APP03_OLD_COMMON["app/Core/Update/UpdateSourceInterface.php"],
        "app/Core/Update/UpdateTransportInterface.php":APP03_OLD_COMMON["app/Core/Update/UpdateTransportInterface.php"],
        "app/Core/Update/UpdateContract.php":"561e252d313cf4a8dbe04afa2232e267560efb5a",
        "app/Core/Update/UpdateCoreDependency.php":"4bd0a82a05b990535d0727dd4d5ff5e02c721616",
        "app/Core/Update/PermanentUpdateRepositoryClient.php":"64ccc82a60fe08bdd296fc34bfb719c644aa9223",
        "app/CoreUpdates/GitHubClient.php":"d68c767338417ab17e7868aba6f8d3f288ed11f7",
        "app/CoreUpdates/RepositoryIdentity.php":"07a30f845a70a53c1b1e9b19827f925392b6c542",
        "app/CoreUpdates/UpdateAdapter.php":"94b97a018d4266bf568e3963c8cc412b1d37d1ac",
        "app/CoreUpdates/UpdateCore.php":"cd112977a40e9996470755b58f1fbb4cbf13c9aa",
    },
}
APP03_AUDIT_FILES={
    "scripts/check_manifest_contract.py":"bbc4dcb38c5fae9889e32d1f151633438f485159",
    "schemas/update-manifest-v1.schema.json":"e9a251db1cd631ca561b4ce9c3e158d151b01716",
    "schemas/wp-component-1.0.schema.json":"299743ea46dab0d98ee57c850f9662de446bb0e8",
}

def app03_request(req):
    need(set(req)=={"control","gov","owning","candidate_pr","remote","review"}
         and req["remote"]=="app03-v2814-channel" and req["candidate_pr"]==83
         and req["review"]==APP03_V2814_CHANNEL,"APP03_EXACT_READ_PROFILE")
    return req["review"]


def app03_live_delta(old,live):
    need({k for k in set(old)|set(live) if old.get(k)!=live.get(k)}=={APP03_OTHER_PROJECT}
         and APP03_OTHER_PROJECT not in old
         and live.get(APP03_OTHER_PROJECT)==("blob","100644",APP03_OTHER_BLOB,1123),
         "APP03_LIVE_UNRELATED_CHANNEL_DELTA")


def app03_channel_inputs(api,req):
    q=app03_request(req)
    shared.registry_scope(shared.gov_registry(api,req["gov"]),"APP03")
    repo=shared.scope(api,"APP03")
    shared.main_identity(api,repo,dict(q,project="APP03",version="2.8.14"))
    pr=shared.get(api,repo,"/pulls/83")
    need(pr.get("merged") is True and pr.get("merge_commit_sha")==q["integrated_source"]
         and pr["head"]["sha"]==q["source"] and shared.owner(pr.get("user",{}))
         and pr["head"]["repo"]["id"]==pr["base"]["repo"]["id"]==1332742228
         and pr["base"]["ref"]=="main","APP03_EXACT_MERGE")
    need(shared.text_at(api,repo,q["tree"],"VERSION")[0].strip()=="2.8.14"
         and shared.text_at(api,repo,q["tree"],"docs/authority/CURRENT.md")[1]==req["owning"],
         "APP03_OWNING_CURRENT")
    ch=APP03_CHANNEL
    c=shared.get(api,ch)
    need(c.get("id")==1334867234 and c.get("full_name")==ch and c.get("private") is True
         and c.get("default_branch")=="main","APP03_CHANNEL_SCOPE")
    shared.main_is(api,ch,APP03_CHANNEL_LIVE)
    shared.commit_tree(api,ch,APP03_CHANNEL_LIVE,APP03_CHANNEL_LIVE_TREE)
    pr=shared.get(api,ch,"/pulls/1019")
    need(pr.get("state")=="open" and pr.get("draft") is True
         and pr["base"]["sha"]==APP03_CHANNEL_BASE and shared.owner(pr.get("user",{}))
         and pr["head"]["repo"]["id"]==pr["base"]["repo"]["id"]==1334867234
         and pr["base"]["ref"]=="main" and pr["head"]["sha"]==q["channel_source"],"APP03_CHANNEL_DRAFT")
    row=shared.commit_tree(api,ch,q["channel_source"],q["channel_tree"])
    need([v["sha"] for v in row["parents"]]==[APP03_CHANNEL_BASE],"APP03_CHANNEL_PARENT")
    base=shared.get(api,ch,"/git/commits/"+APP03_CHANNEL_BASE)["tree"]["sha"]
    old=shared.tree_inventory(api,ch,base); new=shared.tree_inventory(api,ch,q["channel_tree"])
    live=shared.tree_inventory(api,ch,APP03_CHANNEL_LIVE_TREE)
    app03_live_delta(old,live)
    path="projects/P04-PERMANENT.json"
    need(path not in old and {k for k in set(old)|set(new) if old.get(k)!=new.get(k)}=={path},
         "APP03_CHANNEL_DIFF")
    need(shared.text_at(api,ch,base,"projects/P04.json")[1]==APP03_LEGACY_BLOB
         and shared.text_at(api,ch,q["channel_tree"],"projects/P04.json")[1]==APP03_LEGACY_BLOB,
         "APP03_LEGACY_PRESERVE")
    raw,pin=shared.text_at(api,ch,q["channel_tree"],path)
    need(pin==APP03_CHANNEL_BLOB and build.git_blob(raw.encode())==pin,"APP03_CHANNEL_BLOB")
    expected={"schema_version":"1.0","project_id":"P04","component_id":"APP","enabled":True,
        "target_version":"2.8.14","from_versions":["2.8.12","2.8.13"],
        "update_type":"ATOMIC","schema_from":"14","schema_to":"14","minimum_php":"8.1.0",
        "repository":repo,"release_tag":"v2.8.14","release_id":482815618,
        "asset_id":883843069,"asset_name":"VF_Infra_V2.8.14_UPDATE.zip","asset_bytes":1376333,
        "asset_sha256":APP03_UPDATE["sha256"],"identity_mode":"permanent-v1",
        "channel_repository_id":1334867234,"repository_id":1332742228,
        "release_product_commit":q["source"],"release_product_tree":q["tree"],
        "backup_required":True,"rollback_supported":True}
    m=shared.load(raw)
    need(all(type(m.get(k)) is type(v) and m[k]==v for k,v in expected.items()),"APP03_CHANNEL_POLICY")
    return raw,new


def app03_read(root,req):
    q=app03_request(req);api=shared.ReadOnly()
    raw,inventory=app03_channel_inputs(api,req)
    shared.write_private(root/"app03-channel.json",raw.encode())
    # Exact existing SYS02 checker and complete candidate JSON inventory.
    audit=root/"app03-contract";audit.mkdir(mode=0o700)
    paths=set(APP03_AUDIT_FILES)|{p for p in inventory if re.fullmatch(r"projects/[A-Za-z0-9_-]+\.json",p)}
    need(3<len(paths)<100,"APP03_AUDIT_INVENTORY")
    for path in sorted(paths):
        text,pin=shared.text_at(api,APP03_CHANNEL,q["channel_tree"],path)
        data=text.encode()
        need(len(data)<262144 and build.git_blob(data)==pin
             and (path not in APP03_AUDIT_FILES or pin==APP03_AUDIT_FILES[path]),"APP03_AUDIT_BLOB")
        dest=audit/path;dest.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        shared.write_private(dest,data)
    for version,(source,tree,rid,spec) in APP03_FULLS.items():
        shared.tag_identity(api,APP03_REPO,"v"+version,source)
        shared.commit_tree(api,APP03_REPO,source,tree)
        rel=shared.get(api,APP03_REPO,"/releases/"+str(rid))
        need(rel.get("id")==rid and rel.get("tag_name")=="v"+version
             and rel.get("draft") is False and rel.get("prerelease") is False,"APP03_ISSUED_RELEASE")
        name="VF_Infra_V"+version+"_FULL.zip"
        rows=[a for a in rel.get("assets",[]) if a.get("name")==name]
        need(len(rows)==1,"APP03_FULL_UNIQUE")
        shared.asset_receipt(rows[0],name,spec,spec["id"])
        if version=="2.8.14":
            rows=[a for a in rel.get("assets",[]) if a.get("name")=="VF_Infra_V2.8.14_UPDATE.zip"]
            need(len(rows)==1,"APP03_UPDATE_UNIQUE")
            shared.asset_receipt(rows[0],"VF_Infra_V2.8.14_UPDATE.zip",APP03_UPDATE,APP03_UPDATE["id"])
        shared.write_private(root/(version+"-full.zip"),shared.remote_bytes(api,APP03_REPO,spec["id"],spec))
    print("APP03_EXACT_CHANNEL_AND_RELEASE_INPUTS=PASS;WRITES=0",flush=True)


def app03_inspect(root,req):
    app03_request(req)
    audit=root/"app03-contract"
    for path,pin in APP03_AUDIT_FILES.items():
        need(build.git_blob((audit/path).read_bytes())==pin,"APP03_AUDIT_DRIFT")
    need(build.git_blob(shared.local_file(root,"app03-channel.json"))==APP03_CHANNEL_BLOB,"APP03_CHANNEL_BLOB")
    need(build.git_blob((audit/"projects/P04-PERMANENT.json").read_bytes())==APP03_CHANNEL_BLOB
         and build.git_blob((audit/"projects/P04.json").read_bytes())==APP03_LEGACY_BLOB,"APP03_AUDIT_CHANNEL")
    result=subprocess.run([sys.executable,"-B",str(audit/"scripts/check_manifest_contract.py")],
        cwd=audit,env=clean_env(),capture_output=True,timeout=60)
    need(result.returncode==0 and shared.load(result.stdout).get("status")=="PASS","APP03_SYS02_MANIFEST_AUDIT")
    print("APP03_SYS02_MANIFEST_AUDIT=PASS",flush=True)
    for version,(_,_,_,spec) in APP03_FULLS.items():
        files=build.archive_files(build.checked_archive(root/(version+"-full.zip"),spec))
        need(files.get("VERSION.txt",b"").strip()==version.encode(),"APP03_FULL_VERSION")
        transport=root/(version+"-transport");transport.mkdir(mode=0o700)
        for path,pin in APP03_TRANSPORT[version].items():
            raw=files.get(path)
            need(raw is not None and build.git_blob(raw)==pin,"APP03_TRANSPORT_BLOB")
            dest=transport/path;dest.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            shared.write_private(dest,raw)
    shared.write_private(root/"app03-inspected.json",json.dumps(req).encode())
    print("APP03_ISSUED_THREE_TRANSPORTS=PASS",flush=True)


def app03_remote(root,req):
    app03_request(req)
    need(shared.load(shared.local_file(root,"app03-inspected.json"))==req,"APP03_INSPECT_REQUIRED")
    need(app03_channel_inputs(shared.ReadOnly(),req)[0].encode()==shared.local_file(root,"app03-channel.json"),"APP03_CHANNEL_DRIFT")
    for version,pins in APP03_TRANSPORT.items():
        for path,pin in pins.items():
            need(build.git_blob((root/(version+"-transport")/path).read_bytes())==pin,"APP03_TRANSPORT_DRIFT")
    # Old clients remain unchanged. Probe their real legacy channel and exact
    # issued release route without changing the channel or accepting an unknown redirect.
    for version in ("2.8.12","2.8.13"):
        issued_php(root,r'''
function ok($v,$s){if(!$v)throw new RuntimeException($s);}
try{
$dir=$argv[1]."/app/Core/Update/";
foreach(["UpdateSourceInterface.php","UpdateTransportInterface.php","UpdateContract.php","UpdateRepositoryClient.php"] as $f)require $dir.$f;
$c=new VFInfra\Core\Update\UpdateRepositoryClient();
try{$m=$c->fetchProjectManifest()["manifest"];ok($m["target_version"]==="2.8.12","APP03_LEGACY_CHANNEL_CHANGED");
echo "APP03_OLD_CHANNEL=HISTORICAL_ONLY\n";}
catch(RuntimeException $e){ok(in_array($e->getMessage(),["GitHub Update Metadata 返回 HTTP 301。","GitHub Update Metadata 返回 HTTP 308。","GitHub Update Metadata 返回 HTTP 404。","GitHub Update 仓库身份不匹配。"],true),"APP03_LEGACY_CHANNEL_UNEXPECTED");echo "APP03_OLD_CHANNEL=SAFE_ROUTE_REFUSAL\n";}
try{$asset=$c->resolveReleaseAsset("llhzx2018/vf-infra","v2.8.14","VF_Infra_V2.8.14_UPDATE.zip");ok($asset["id"]===883843069&&$asset["size"]===1376333,"APP03_LEGACY_ASSET_MISMATCH");echo "APP03_OLD_ASSET=METADATA_ONLY\n";}
catch(RuntimeException $e){ok(in_array($e->getMessage(),["GitHub Update Metadata 返回 HTTP 301。","GitHub Update Metadata 返回 HTTP 308。","GitHub Update Metadata 返回 HTTP 404。","GitHub Update 仓库身份不匹配。"],true),"APP03_LEGACY_ROUTE_UNEXPECTED");echo "APP03_OLD_ASSET=SAFE_ROUTE_REFUSAL\n";}
echo "APP03_HISTORICAL_CLIENT_NO_NORMAL_OFFER=PASS\n";
}catch(Throwable $e){$m=$e->getMessage();echo "P01_ISSUED_STOP=".(preg_match('/^[A-Z0-9_]{1,90}$/D',$m)?$m:"APP03_HISTORICAL_REMOTE_FAILURE")."\n";exit(1);}
''',[root/(version+"-transport")],"APP03_HISTORICAL_CLIENT_NO_NORMAL_OFFER=PASS",credential=True,timeout=120)
        print("APP03_LEGACY_SOURCE="+version+";NO_NORMAL_OFFER=PASS",flush=True)
    # Real issued 2.8.14 wrapper and pinned dependency. One immutable draft GET
    # is the only test routing adjustment; all numeric IDs and asset reads are live.
    issued_php(root,r'''
namespace CoreUpdates {
function curl_init($url=null) {
    if($url==="https://api.github.com/repositories/1334867234/contents/projects/P04-PERMANENT.json?ref=main"){
        $GLOBALS["app03_preview_count"]++;
        if($GLOBALS["app03_preview_count"]!==1)throw new \RuntimeException("APP03_PREVIEW_COUNT");
        $url="https://api.github.com/repositories/1334867234/contents/projects/P04-PERMANENT.json?ref=5e916890b32e0ac3a9b3ad6a8bbf30dfdc63518a";
    }
    return \curl_init($url);
}}
namespace {
function ok($v,$s){if(!$v)throw new \RuntimeException($s);}
function denied($f){try{$f();}catch(\RuntimeException $e){return;}throw new \RuntimeException("APP03_EXPECTED_DENIAL");}
try{
$dir=$argv[1]."/app/Core/Update/";
foreach(["UpdateSourceInterface.php","UpdateTransportInterface.php","UpdateContract.php","UpdateCoreDependency.php","PermanentUpdateRepositoryClient.php"] as $f)require $dir.$f;
$m=json_decode(file_get_contents($argv[2]),true,512,JSON_THROW_ON_ERROR);
$dest=$argv[3];$GLOBALS["app03_preview_count"]=0;
$fresh=new VFInfra\Core\Update\PermanentUpdateRepositoryClient();
denied(fn()=>$fresh->resolveReleaseAsset($m["repository"],$m["release_tag"],$m["asset_name"]));
$c=new VFInfra\Core\Update\PermanentUpdateRepositoryClient();
$offer=$c->fetchProjectManifest()["manifest"];
ok($GLOBALS["app03_preview_count"]===1&&$offer===$m,"APP03_EXACT_STAGED_RESPONSE");
$core=VFInfra\Core\Update\UpdateCoreDependency::core();
foreach(["2.8.12","2.8.13"] as $v)ok($core->check($v,"14",$offer)["status"]==="AVAILABLE","APP03_SOURCE_ALLOWLIST");
ok($core->check("2.8.11","14",$offer)["status"]==="BLOCKED_SOURCE_VERSION","APP03_OLD_SOURCE");
ok($core->check("2.8.13","13",$offer)["status"]==="BLOCKED_SCHEMA","APP03_SCHEMA");
ok($core->check("2.8.14","14",$offer)["status"]==="UP_TO_DATE","APP03_NO_REPEAT");
$bad=$offer;$bad["repository_id"]=1332761996;
ok($core->check("2.8.13","14",$bad)["status"]==="BLOCKED_IDENTITY","APP03_WRONG_ID");
$bad=$offer;unset($bad["identity_mode"]);
ok($core->check("2.8.13","14",$bad)["status"]==="BLOCKED_IDENTITY","APP03_DOWNGRADE");
$a=$c->resolveReleaseAsset($offer["repository"],$offer["release_tag"],$offer["asset_name"]);
ok($a["id"]===883843069&&$a["size"]===1376333&&$a["release_verified"]===false,"APP03_ASSET_OFFER");
denied(fn()=>$fresh->download($a["url"],$dest,1376333,$offer["asset_sha256"]));
denied(fn()=>$c->download($a["url"],$dest,1376333,str_repeat("0",64)));
ok(!file_exists($dest),"APP03_BAD_DOWNLOAD_CREATED_FILE");
$r=$c->download($a["url"],$dest,1376333,$offer["asset_sha256"]);
ok($r["bytes"]===1376333&&$r["sha256"]===$offer["asset_sha256"]&&hash_file("sha256",$dest)===$offer["asset_sha256"],"APP03_REMOTE_BYTES");
denied(fn()=>$c->download($a["url"],$dest,1376333,$offer["asset_sha256"]));
echo "APP03_ISSUED_PERMANENT_SAME_CLIENT_REMOTE_BYTES=PASS\n";
}catch(\Throwable $e){$m=$e->getMessage();echo "P01_ISSUED_STOP=".(preg_match('/^[A-Z0-9_]{1,90}$/D',$m)?$m:"APP03_PERMANENT_REMOTE_FAILURE")."\n";exit(1);}
}
''',[root/"2.8.14-transport",root/"app03-channel.json",root/"app03-update.zip"],
        "APP03_ISSUED_PERMANENT_SAME_CLIENT_REMOTE_BYTES=PASS",credential=True,timeout=300)
    raw=build.checked_archive(root/"app03-update.zip",APP03_UPDATE)
    files=build.archive_files(raw)
    need(set(files)=={"repair-v2.8.14.php"},"APP03_UPDATE_INVENTORY")
    repair=root/"repair-v2.8.14.php";shared.write_private(repair,files[repair.name])
    need(app03_channel_inputs(shared.ReadOnly(),req)[0].encode()==shared.local_file(root,"app03-channel.json"),"APP03_CHANNEL_DRIFT")
    # Credential-free official repair self-test. Never fake an authenticated CLI apply.
    result=subprocess.run(["php",str(repair),"--self-test"],cwd=root,env=clean_env(),capture_output=True,timeout=90)
    need(result.returncode==0 and b"ATOMIC_SELF_TEST_PASS target=2.8.14 schema=14" in result.stdout,"APP03_ORIGINAL_REPAIR_SELFTEST")
    print("APP03_ORIGINAL_REPAIR_SELFTEST=PASS;MANUAL_AUTHENTICATED_ATOMIC_REQUIRED",flush=True)
    print("APP03_CHANNEL_PREVIEW=PASS;STAGED_REF_ONLY=YES;CHANNEL_WRITES=0;PRODUCT_APPLY=NOT_RUN",flush=True)


# Exact already-issued v2814 native HTTP discovery, after authorized channel activation.
APP03_LIVE_HTTP=dict(APP03_V2814_CHANNEL,
    channel_source="e2325491dbe42627a40ca173f722843dc4bb5673",
    channel_tree="4f08768cdd269a80557b52ded9c662dd80e532cb")

def app03_live_request(req):
    need(set(req)=={"control","gov","owning","candidate_pr","remote","review"}
         and req["remote"]=="app03-v2814-live-http" and req["candidate_pr"]==83
         and req["review"]==APP03_LIVE_HTTP,"APP03_EXACT_LIVE_HTTP_PROFILE")
    return req["review"]

def app03_live_inputs(api,req):
    q=app03_live_request(req)
    shared.registry_scope(shared.gov_registry(api,req["gov"]),"APP03")
    repo=shared.scope(api,"APP03")
    shared.main_identity(api,repo,dict(q,project="APP03",version="2.8.14"))
    pr=shared.get(api,repo,"/pulls/83")
    need(pr.get("merged") is True and pr.get("merge_commit_sha")==q["integrated_source"]
         and pr["head"]["sha"]==q["source"] and shared.owner(pr.get("user",{}))
         and pr["head"]["repo"]["id"]==pr["base"]["repo"]["id"]==1332742228,
         "APP03_LIVE_EXACT_MERGE")
    need(shared.text_at(api,repo,q["tree"],"docs/authority/CURRENT.md")[1]==req["owning"],
         "APP03_LIVE_OWNING")
    ch=shared.get(api,APP03_CHANNEL)
    need(ch.get("id")==1334867234 and ch.get("full_name")==APP03_CHANNEL
         and ch.get("private") is True and ch.get("default_branch")=="main","APP03_LIVE_CHANNEL_SCOPE")
    shared.main_is(api,APP03_CHANNEL,q["channel_source"])
    shared.commit_tree(api,APP03_CHANNEL,q["channel_source"],q["channel_tree"])
    pr=shared.get(api,APP03_CHANNEL,"/pulls/1019")
    need(pr.get("merged") is True and pr.get("merge_commit_sha")==q["channel_source"]
         and pr["head"]["sha"]==APP03_V2814_CHANNEL["channel_source"]
         and pr["head"]["repo"]["id"]==pr["base"]["repo"]["id"]==1334867234
         and shared.owner(pr.get("user",{})),"APP03_LIVE_ACTIVATED_PR")
    raw,pin=shared.text_at(api,APP03_CHANNEL,q["channel_tree"],"projects/P04-PERMANENT.json")
    need(pin==APP03_CHANNEL_BLOB and build.git_blob(raw.encode())==pin
         and shared.text_at(api,APP03_CHANNEL,q["channel_tree"],"projects/P04.json")[1]==APP03_LEGACY_BLOB,
         "APP03_LIVE_CHANNEL_BLOB")
    shared.tag_identity(api,repo,"v2.8.14",q["source"])
    shared.commit_tree(api,repo,q["source"],q["tree"])
    rel=shared.get(api,repo,"/releases/482815618")
    need(rel.get("id")==482815618 and rel.get("tag_name")=="v2.8.14"
         and rel.get("draft") is False and rel.get("prerelease") is False,"APP03_LIVE_RELEASE")
    spec=APP03_FULLS["2.8.14"][3]
    for name,s in (("VF_Infra_V2.8.14_FULL.zip",spec),("VF_Infra_V2.8.14_UPDATE.zip",APP03_UPDATE)):
        rows=[r for r in rel["assets"] if r.get("name")==name]
        need(len(rows)==1,"APP03_LIVE_ASSET_UNIQUE")
        shared.asset_receipt(rows[0],name,s,s["id"])
    return raw

def app03_live_read(root,req):
    api=shared.ReadOnly()
    raw=app03_live_inputs(api,req)
    shared.write_private(root/"app03-live-channel.json",raw.encode())
    spec=APP03_FULLS["2.8.14"][3]
    shared.write_private(root/"app03-live-full.zip",shared.remote_bytes(api,APP03_REPO,spec["id"],spec))
    print("APP03_LIVE_HTTP_EXACT_INPUTS=PASS;WRITES=0",flush=True)

def app03_live_inspect(root,req):
    app03_live_request(req)
    need(build.git_blob(shared.local_file(root,"app03-live-channel.json"))==APP03_CHANNEL_BLOB,"APP03_LIVE_CHANNEL_PIN")
    files=build.archive_files(build.checked_archive(root/"app03-live-full.zip",APP03_FULLS["2.8.14"][3]))
    need(files.get("VERSION.txt",b"").strip()==b"2.8.14","APP03_LIVE_FULL_VERSION")
    manifest=shared.load(files["release-manifest.json"])
    rows=manifest["files"]
    need(manifest["version"]=="2.8.14" and int(manifest["target_schema"])==14
         and manifest["file_count"]==len(rows) and len({r["path"] for r in rows})==len(rows)
         and set(files)=={r["path"] for r in rows}|{"release-manifest.json"},"APP03_LIVE_FULL_INVENTORY")
    for row in rows:
        raw=files[row["path"]]
        need(len(raw)==row["size"] and hashlib.sha256(raw).hexdigest()==row["sha256"],"APP03_LIVE_FULL_MEMBER")
    for path,pin in APP03_TRANSPORT["2.8.14"].items():
        need(build.git_blob(files[path])==pin,"APP03_LIVE_TRANSPORT_PIN")
    work=root/"app03-live-http";work.mkdir(mode=0o700);site=work/"site";site.mkdir(mode=0o700)
    for path,raw in files.items():
        dest=site/path;dest.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        shared.write_private(dest,raw);dest.chmod(0o640)
    shared.write_private(root/"app03-live-inspected.json",json.dumps(req).encode())
    print("APP03_LIVE_HTTP_UNMODIFIED_FULL=PASS",flush=True)

def app03_live_http(root,req):
    import contextlib,html,http.cookiejar,socket,sqlite3,time,urllib.error,urllib.parse,urllib.request
    app03_live_request(req)
    need(shared.load(shared.local_file(root,"app03-live-inspected.json"))==req,"APP03_LIVE_INSPECT_REQUIRED")
    need(app03_live_inputs(shared.ReadOnly(),req).encode()==shared.local_file(root,"app03-live-channel.json"),"APP03_LIVE_CHANNEL_DRIFT")
    files=build.archive_files(build.checked_archive(root/"app03-live-full.zip",APP03_FULLS["2.8.14"][3]))
    work=root/"app03-live-http";site=work/"site"
    need(all((site/k).is_file() and not (site/k).is_symlink() and (site/k).read_bytes()==v for k,v in files.items()),"APP03_LIVE_RUNTIME_DRIFT")
    sessions=work/"sessions";sessions.mkdir(mode=0o700)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1",0));port=probe.getsockname()[1]
    base="http://127.0.0.1:"+str(port)
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args,**kwargs):return None
    op=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    def request(path,form=None,raw=None,headers=None):
        need(path.startswith("/") and not path.startswith("//"),"APP03_LIVE_HTTP_PATH")
        h={"Origin":base,"Sec-Fetch-Site":"same-origin"}
        if headers:h.update(headers)
        if form is not None:raw=urllib.parse.urlencode(form).encode();h["Content-Type"]="application/x-www-form-urlencoded"
        req=urllib.request.Request(base+path,data=raw,headers=h)
        try:
            with op.open(req,timeout=120) as r:return r.status,r.read(8*1024*1024)
        except urllib.error.HTTPError as r:return r.code,r.read(8*1024*1024)
    def csrf(body):
        m=re.search(rb'name="csrf"\s+value="([^"]+)"',body);need(m is not None,"APP03_LIVE_CSRF")
        return html.unescape(m[1].decode())
    @contextlib.contextmanager
    def fpm_server(auth):
        need(os.geteuid()!=0,"APP03_LIVE_NONROOT")
        php_ver=command(["php","-r","echo PHP_MAJOR_VERSION,'.',PHP_MINOR_VERSION;"]).decode()
        need(re.fullmatch(r"[0-9]+\.[0-9]+",php_ver),"APP03_LIVE_PHP_VERSION")
        fpm=shutil.which("php-fpm"+php_ver) or "/usr/sbin/php-fpm"+php_ver
        nginx=shutil.which("nginx") or "/usr/sbin/nginx"
        need(Path(fpm).is_file() and Path(nginx).is_file(),"APP03_LIVE_FPM_RUNTIME")
        server=work/"fpm";server.mkdir(mode=0o700,exist_ok=True)
        sock=server/"php.sock"
        if sock.exists():sock.unlink()
        for name in ("client-body","fastcgi-temp"):(server/name).mkdir(mode=0o700,exist_ok=True)
        fc=server/"php-fpm.conf";nc=server/"nginx.conf"
        fc.write_text("[global]\ndaemonize = no\nerror_log = "+str(server/"php-fpm.log")+
          "\npid = "+str(server/"php-fpm.pid")+"\n[isolated]\nlisten = "+str(sock)+
          "\nlisten.mode = 0600\npm = static\npm.max_children = 2\nclear_env = yes\n"
          "security.limit_extensions = .php\nrequest_terminate_timeout = 150s\n"
          "php_admin_flag[display_errors] = off\nphp_admin_flag[log_errors] = on\n"
          "php_admin_value[session.save_path] = "+str(sessions)+"\n"+
          ("env[VF_PRIVATE_READ_TOKEN] = $VF_PRIVATE_READ_TOKEN\n" if auth else ""))
        nc.write_text("worker_processes 1;\npid "+str(server/"nginx.pid")+";\nerror_log "+str(server/"nginx.log")+
          ";\nevents { worker_connections 32; }\nhttp { access_log off; client_body_temp_path "+str(server/"client-body")+
          "; fastcgi_temp_path "+str(server/"fastcgi-temp")+"; server { listen 127.0.0.1:"+str(port)+
          "; server_name 127.0.0.1; root "+str(site)+
          "; location ~ ^/(setup|login|index|api|system-info)\.php$ { include /etc/nginx/fastcgi_params;"
          " fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name; fastcgi_pass unix:"+str(sock)+
          "; fastcgi_read_timeout 150s; } location / { return 404; } } }\n")
        fc.chmod(0o600);nc.chmod(0o600);env=clean_env()
        if auth:env["VF_PRIVATE_READ_TOKEN"]=os.environ["GH_TOKEN"]
        with (server/"process.log").open("ab") as log:
            procs=[]
            try:
                procs.append(subprocess.Popen([fpm,"-F","-y",str(fc)],env=env,cwd=site,stdout=log,stderr=log))
                for _ in range(80):
                    need(procs[0].poll() is None,"APP03_LIVE_FPM_EXIT")
                    if sock.exists():break
                    time.sleep(.15)
                else:raise ValueError("APP03_LIVE_FPM_SOCKET")
                procs.append(subprocess.Popen([nginx,"-c",str(nc),"-p",str(server),"-g","daemon off;"],env=clean_env(),cwd=site,stdout=log,stderr=log))
                for _ in range(80):
                    need(all(p.poll() is None for p in procs),"APP03_LIVE_NGINX_EXIT")
                    try:
                        if request("/setup.php")[0] in (200,302,303):break
                    except OSError:pass
                    time.sleep(.15)
                else:raise ValueError("APP03_LIVE_HTTP_START")
                yield
            finally:
                for p in reversed(procs):
                    if p.poll() is None:p.terminate()
                    try:p.wait(timeout=10)
                    except subprocess.TimeoutExpired:p.kill();p.wait()
    password="APP03-Synthetic-Http-Witness!2026"
    marker="APP03 original HTTP witness"
    def login():
        status,body=request("/login.php");need(status==200,"APP03_LIVE_LOGIN_GET")
        status,_=request("/login.php",{"csrf":csrf(body),"password":password,"return":"index.php"})
        need(status in (302,303),"APP03_LIVE_LOGIN_POST")
        status,body=request("/api.php?action=bootstrap")
        obj=shared.load(body);need(status==200 and obj.get("ok") is True and obj.get("version")=="2.8.14","APP03_LIVE_BOOTSTRAP")
        return obj["csrf"]
    def check(csrf_value):
        status,body=request("/api.php?action=update_check",raw=b'{"automatic":false}',headers={"Content-Type":"application/json","X-CSRF-Token":csrf_value})
        obj=shared.load(body);need(status==200 and obj.get("ok") is True,"APP03_LIVE_UPDATE_HTTP")
        return obj["update"]
    db=work/".vfinfra-data/database/vf-domain.sqlite"
    def log_category():
        need(db.is_file() and not db.is_symlink(),"APP03_LIVE_DB")
        with contextlib.closing(sqlite3.connect(db.as_uri()+"?mode=ro",uri=True)) as p:
            row=p.execute("SELECT details_json FROM security_logs WHERE event_type='update_check' AND success=0 ORDER BY id DESC LIMIT 1").fetchone()
            need(row is not None,"APP03_LIVE_FAILURE_LOG")
            reason=shared.load(row[0]).get("reason","")
            codes={"统一私有读取凭据未配置。":"AUTH_MISSING","REPOSITORY_ID_LOOKUP_FAILED":"REPO_ACCESS_UNVERIFIED",
                   "正式更新仓库 API 读取失败。":"NETWORK_TLS","REPOSITORY_CANONICAL_DRIFT":"IDENTITY_DRIFT",
                   "正式公共更新模块缺失。":"MODULE_MISSING","正式公共更新模块不完整。":"MODULE_INCOMPLETE"}
            if reason in codes:return codes[reason]
            if re.fullmatch(r"REPOSITORY_RESOURCE_READ_FAILED: HTTP [1-5][0-9]{2}",reason):return "HTTP_"+reason[-3:]
            return "OTHER_REDACTED"
    with fpm_server(False):
        status,body=request("/setup.php");need(status==200,"APP03_LIVE_SETUP_GET")
        status,_=request("/setup.php",{"csrf":csrf(body),"site_name":marker,"password":password,"password_confirm":password})
        need(status in (302,303),"APP03_LIVE_SETUP_POST")
        x=login()
        status,body=request("/api.php?action=project_save",raw=json.dumps({"name":marker,"description":"synthetic"}).encode(),headers={"Content-Type":"application/json","X-CSRF-Token":x})
        need(status==200 and shared.load(body).get("ok") is True,"APP03_LIVE_SENTINEL")
        denied=check(x)
        need(denied.get("status")=="check_failed" and denied.get("can_update") is False and log_category()=="AUTH_MISSING","APP03_LIVE_NO_AUTH_FAIL_CLOSED")
        print("APP03_V2814_NATIVE_HTTP_WITHOUT_AUTH=EXPECTED_CHECK_FAILED;REASON=AUTH_MISSING",flush=True)
    cfg=site/"config.php";cfg_before=cfg.read_bytes()
    need(all((site/k).read_bytes()==v for k,v in files.items()),"APP03_LIVE_INSTALLED_SOURCE_DRIFT")
    with fpm_server(True):
        x=login();state=check(x)
        if state.get("status")=="check_failed":
            print("APP03_V2814_NATIVE_HTTP_FAILURE="+log_category(),flush=True)
            raise ValueError("APP03_LIVE_AUTHENTICATED_DISCOVERY_FAILED")
        need(state.get("status")=="up_to_date" and state.get("current_version")==state.get("latest_version")=="2.8.14"
             and state.get("identity_mode")=="permanent-v1" and state.get("channel_repository_id")==1334867234
             and state.get("repository_id")==1332742228 and state.get("asset_id")==883843069
             and state.get("release_id")==482815618 and state.get("can_update") is False,
             "APP03_LIVE_DISCOVERY_IDENTITY")
        print("APP03_V2814_NATIVE_HTTP_LIVE_DISCOVERY=PASS;SAME_VERSION_NO_REPEAT=PASS",flush=True)
    with contextlib.closing(sqlite3.connect(db.as_uri()+"?mode=ro",uri=True)) as p:
        need(p.execute("PRAGMA integrity_check").fetchone()==("ok",) and not p.execute("PRAGMA foreign_key_check").fetchall()
             and p.execute("SELECT value FROM settings WHERE key='installed_version'").fetchone()==("2.8.14",)
             and p.execute("SELECT COUNT(*) FROM projects WHERE name=?",(marker,)).fetchone()==(1,)
             and p.execute("SELECT COUNT(*) FROM update_history").fetchone()==(0,),"APP03_LIVE_DATA_PRESERVED")
    need(cfg.read_bytes()==cfg_before and app03_live_inputs(shared.ReadOnly(),req).encode()==shared.local_file(root,"app03-live-channel.json"),
         "APP03_LIVE_CONFIG_OR_CHANNEL_DRIFT")
    print("APP03_V2814_ORIGINAL_FPM_HTTP=PASS;LIVE_MAIN=YES;PRODUCT_APPLY=NOT_RUN;DATA_CONFIG_PRESERVED=YES",flush=True)

def reviewed_build_required(remote):
    """Classify only existing admitted modes; unknown modes never get a checkout."""
    if isinstance(remote, str):
        if remote in ("none", "legacy", "permanent", "legacy-bootstrap", "issued-channel"):
            return True
        if app08_mode(remote) or remote in (
                "app02-issued-channel", "app01-v520-channel", "app01-v521-channel",
                "app03-v2814-channel", "app03-v2814-live-http"):
            return False
    raise ValueError("REQUEST_SCOPE")


def write_reviewed_admission(root, request, source, *, history_fpm=False):
    """Emit trusted routing only after the caller's exact request checks."""
    build_required = reviewed_build_required(request["remote"])
    need(isinstance(source, str) and re.fullmatch(HEX, source), "EXACT_CONTROL_REQUEST")
    shared.write_private(root/"request.json", json.dumps(request).encode())
    with open(os.environ["GITHUB_OUTPUT"], "a") as f:
        f.write("source="+source+"\nremote="+request["remote"]+"\n")
        f.write("build_required="+("yes" if build_required else "no")+"\n")
        if history_fpm:
            f.write("history_fpm=yes\n")


def admit():
    e=shared.load(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
    need(e.get("repository",{}).get("id")==shared.RID and
         e.get("repository",{}).get("full_name")==CONTROL and
         shared.owner(e.get("sender",{})) and
         os.environ.get("GITHUB_ACTOR_ID")==str(shared.OID) and
         os.environ.get("GITHUB_TRIGGERING_ACTOR")==shared.OWNER and
         os.environ.get("GITHUB_RUN_ATTEMPT")=="1", "OWNER_RUNTIME")
    need(os.environ.get("GITHUB_EVENT_NAME")=="issue_comment" and
         e.get("action")=="created" and e["issue"]["number"]==ISSUE and
         not e["issue"].get("pull_request") and
         os.environ.get("GITHUB_REF")=="refs/heads/main" and
         os.environ.get("GITHUB_WORKFLOW_REF")==CONTROL+"/.github/workflows/p01-maintenance-release.yml@refs/heads/main",
         "TRUSTED_MAIN_EVENT")
    c=e["comment"]
    shared.fresh(c)
    need(c["body"].startswith(PREFIX) and len(c["body"])<=20000,"REQUEST")
    request=shared.load(c["body"][len(PREFIX):])
    need(isinstance(request,dict) and set(request) in ({"control","gov","owning","candidate_pr","remote","review"},
                                 {"control","gov","owning","candidate_pr","remote","review","recipient_der"},
                                 {"control","gov","owning","candidate_pr","remote","review","review_comment"}) and
         request["control"]==os.environ.get("GITHUB_SHA")==os.environ.get("GITHUB_WORKFLOW_SHA") and
         all(isinstance(request[k],str) and re.fullmatch(HEX,request[k]) for k in ("control","gov","owning")),
         "EXACT_CONTROL_REQUEST")
    api=shared.ReadOnly()
    pages.require_branch(shared.get(api,CONTROL,"/branches/main"),request["control"])
    need(local_git(ROOT,"rev-parse","HEAD")==request["control"],"CONTROL_CHECKOUT")
    live=shared.get(api,CONTROL,"/issues/comments/"+str(c["id"]))
    shared.fresh(live)
    need(all(live.get(k)==c.get(k) for k in ("id","body","created_at","updated_at","issue_url")) and
         live.get("issue_url")=="https://api.github.com/repos/"+CONTROL+"/issues/"+str(ISSUE),
         "LIVE_OWNER_REQUEST")
    runs=shared.get(api,CONTROL,"/actions/workflows/pages-security-gate.yml/runs?head_sha="+request["control"]+"&event=push&per_page=100")
    valid=[r for r in runs.get("workflow_runs",[]) if r.get("head_sha")==request["control"] and
           r.get("head_branch")=="main" and r.get("event")=="push" and r.get("conclusion")=="success" and r.get("run_attempt")==1]
    need(len(valid)==1,"MAIN_SECURITY_REQUIRED")
    jobs=shared.get(api,CONTROL,"/actions/runs/"+str(valid[0]["id"])+"/jobs?per_page=100")
    need(any(j.get("name")==pages.SECURITY_CHECK and j.get("conclusion")=="success" and j.get("steps")
             for j in jobs.get("jobs",[])), "MAIN_SECURITY_JOB")
    need(type(request.get("candidate_pr")) is int and request["candidate_pr"]>0, "REQUEST_SCOPE")
    reviewed_build_required(request.get("remote"))
    root=stage()
    root.mkdir(mode=0o700,exist_ok=False)
    shared.write_private(root/"review.json",json.dumps(request["review"]).encode())
    if request["remote"]=="app03-v2814-live-http":
        q=app03_live_request(request)
        write_reviewed_admission(root, request, q["integrated_source"], history_fpm=True)
        print("APP03_LIVE_REVIEWED_REQUEST=PASS")
        return
    if request["remote"]=="app03-v2814-channel":
        q=app03_request(request)
        write_reviewed_admission(root, request, q["integrated_source"])
        print("APP03_REVIEWED_REQUEST=PASS")
        return
    if app08_mode(request["remote"]):
        q=app08_request(request)
        write_reviewed_admission(root, request, q["integrated_source"])
        print("APP08_REVIEWED_REQUEST=PASS")
        return
    if request["remote"]=="app01-v521-channel":
        q=v521_request(request)
        write_reviewed_admission(root, request, q["integrated_source"])
        print("P01_V521_REVIEWED_REQUEST=PASS")
        return
    if request["remote"]=="app01-v520-channel":
        q=v520_request(request)
        write_reviewed_admission(root, request, q["integrated_source"], history_fpm=q==V520_HISTORY_FPM)
        print("P01_V520_REVIEWED_REQUEST=PASS")
        return
    if request["remote"]=="app02-issued-channel":
        q=app02_request(request)
        write_reviewed_admission(root, request, q["source"])
        print("APP02_REVIEWED_REQUEST=PASS")
        return
    if request["remote"]=="issued-channel":
        q=issued_request(request)
        write_reviewed_admission(root, request, q["target_sha"])
        print("P01_REVIEWED_REQUEST=PASS")
        return
    q=build.reviewed_inputs(root/"review.json")
    if build.is_v521_review(q):need(request["remote"]=="none" and request["candidate_pr"]==1990,"V521_PRE_RELEASE_NO_CREDENTIAL_SCOPE")
    need(build.is_v516_bootstrap_review(q)==(request["remote"]=="legacy-bootstrap"),
         "LEGACY_PROFILE_MODE_BINDING")
    if request["remote"] == "legacy-bootstrap":
        legacy_bootstrap_profile(request,q)
        need("recipient_der" not in request,"LEGACY_NO_HANDOFF_RECIPIENT")
    elif q["version"] != q["source_version"]:
        need("review_comment" not in request, "REVIEW_COMMENT_SCOPE")
        write_recipient(request.get("recipient_der"),root)
    else:
        need("recipient_der" not in request and "review_comment" not in request,"INSPECT_ONLY_NO_HANDOFF")
    write_reviewed_admission(root, request, q["target_sha"], history_fpm=build.is_v521_review(q))
    print("P01_REVIEWED_REQUEST=PASS")


def read_inputs():
    root=stage()
    req=shared.load((root/"request.json").read_bytes())
    if req["remote"]=="app03-v2814-live-http":
        return app03_live_read(root,req)
    if req["remote"]=="app03-v2814-channel":
        return app03_read(root,req)
    if app08_mode(req["remote"]):
        return app08_read(root,req)
    if req["remote"]=="app01-v521-channel":
        return v521_read(root,req)
    if req["remote"]=="app01-v520-channel":
        return v520_read(root,req)
    if req["remote"]=="app02-issued-channel":
        return app02_read(root,req)
    if req["remote"]=="issued-channel":
        return issued_read(root,req)
    q=build.reviewed_inputs(root/"review.json")
    api=shared.ReadOnly()
    shared.registry_scope(shared.gov_registry(api,req["gov"]),"APP01")
    repo=shared.scope(api,"APP01")
    pr=shared.get(api,repo,"/pulls/"+str(req["candidate_pr"]))
    need(pr["base"]["repo"]["id"]==1332761748 and pr["head"]["repo"]["id"]==1332761748 and
         pr["base"]["ref"]=="main" and shared.owner(pr.get("user",{})) and
         ((pr.get("state")=="open" and pr["head"]["sha"]==q["target_sha"]) or
          (pr.get("merged") is True and pr.get("merge_commit_sha")==q["target_sha"])),
         "OWNING_EXACT_PR")
    if req["remote"] == "legacy-bootstrap":
        legacy_bootstrap_profile(req,q)
        need(pr.get("state")=="open" and pr.get("draft") is True and
             pr["head"]["sha"]==q["target_sha"],"LEGACY_PR_MUST_REMAIN_DRAFT")
    shared.commit_tree(api,repo,q["target_sha"],q["target_tree"])
    need(shared.text_at(api,repo,q["target_tree"],"docs/authority/CURRENT.md")[1]==req["owning"],"OWNING_CURRENT")
    if req["remote"] == "legacy-bootstrap":
        verify_legacy_owning_review(api, repo, req, q)
    print("P01_LIVE_GOV_AND_OWNING=PASS")
    build.download_reviewed_predecessor(q,root/"originals")
    if build.is_v521_review(q):build.download_reviewed_predecessor(build.P01_V521_OLDER,root/"older-originals")


def print_installed_delta_receipt(stdout, q):
    # Only exact reviewed historical input, strictly structured numeric
    # ordinals and already-public labels. Never forward raw builder output.
    if not build.is_v516_bootstrap_review(q):
        return
    prefix = "P01_REVIEWED_INSTALLED_DELTA="
    rows = [line[len(prefix):] for line in stdout.decode(errors="replace").splitlines()
            if line.startswith(prefix)]
    if len(rows) != 1 or len(rows[0]) > 150000:
        return
    try:
        d = shared.load(rows[0].encode())
        counts = {"expected", "actual", "tracked_count", "installed_count"}
        if set(d) != counts | {"unexpected", "missing"} or any(
                type(d[k]) is not int or not 0 <= d[k] <= 20000 for k in counts):
            return
        public = set(q["changes"]) | set(build.VERSION_PATHS) | {
            "", "release-manifest.json", "FULL-PACKAGE-NOTES.txt"
        }
        for field, kind in (("unexpected", "extra"), ("missing", "missing")):
            if not isinstance(d[field], list) or len(d[field]) > 20000:
                return
            for r in d[field]:
                if (set(r) != {"kind", "tracked_index", "installed_index", "path",
                               "old_relation", "target_present", "git_changed"}
                        or r["kind"] != kind or r["path"] not in public
                        or r["old_relation"] not in ("missing", "untracked", "matches_git", "differs_git")
                        or any(type(r[k]) is not bool for k in ("target_present", "git_changed"))
                        or type(r["tracked_index"]) is not int
                        or not -1 <= r["tracked_index"] < d["tracked_count"]
                        or type(r["installed_index"]) is not int
                        or not -1 <= r["installed_index"] < d["installed_count"]):
                    return
        if d["actual"] - d["expected"] != len(d["unexpected"]) - len(d["missing"]):
            return
        print(prefix + json.dumps(d, separators=(",", ":")), flush=True)
    except (TypeError, ValueError, KeyError, AttributeError):
        return


def run_build(q, candidate, out, inspect=False):
    root=stage()
    review=root/("inspect-review.json" if inspect else "build-review.json")
    shared.write_private(review,json.dumps(q).encode())
    originals=root/"originals"
    src=q["source_version"]
    cmd=[sys.executable,str(BUILDER),"--candidate",str(candidate/"src"),
         "--baseline-full",str(originals/("VF-Start-V"+src+"-FULL.zip")),
         "--baseline-repair",str(originals/("VF_Start_V"+src+"_UPDATE.zip")),
         "--out",str(out),"--version",q["version"],"--source-version",src,
         "--target-sha",q["target_sha"],"--target-tree",q["target_tree"],
         "--updater-review",str(review)]
    if inspect:
        cmd.append("--inspect-only")
    result=subprocess.run(cmd,capture_output=True,env=clean_env(),timeout=180)
    if result.returncode:
        print_installed_delta_receipt(result.stdout, q)
        # Print only known builder guard codes; never product source or raw output.
        err=result.stderr.decode(errors="replace").strip().splitlines()
        last=err[-1] if err else ""
        if re.fullmatch(r"[a-zA-Z0-9 /_-]{1,120}",last) and any(last.startswith(x) for x in
                ("reviewed ","historical ","baseline ","candidate ","unsafe ","self-upgrade ","protected ","maintenance ")):
            print("P01_BUILDER_STOP="+last,flush=True)
        raise ValueError("P01_REVIEWED_BUILDER_FAILED")
    need(b"P01_REVIEWED_UPDATER_INPUTS=PASS;MACHINE_ACCEPTANCE=NOT_RUN" in result.stdout,"BUILDER_RECEIPT")
    if inspect and build.is_v516_bootstrap_review(q):
        for marker in ("P01_V516_EXACT_HISTORICAL_OMISSION=PASS",
                       "P01_V516_HISTORICAL_MANIFEST_LINEAGE=PASS"):
            if marker.encode() in result.stdout.splitlines():
                print(marker, flush=True)
    print("P01_REVIEWED_UPDATER_INPUTS=PASS;MACHINE_ACCEPTANCE=NOT_RUN",flush=True)


def inspect():
    root=stage()
    req=shared.load((root/"request.json").read_bytes())
    if req["remote"]=="app03-v2814-live-http":
        return app03_live_inspect(root,req)
    if req["remote"]=="app03-v2814-channel":
        return app03_inspect(root,req)
    if app08_mode(req["remote"]):
        return app08_inspect(root,req)
    if req["remote"]=="app01-v521-channel":
        return v521_inspect(root,req)
    if req["remote"]=="app01-v520-channel":
        return v520_inspect(root,req)
    if req["remote"]=="app02-issued-channel":
        return app02_inspect(root,req)
    if req["remote"]=="issued-channel":
        return issued_inspect(root,req)
    q=build.reviewed_inputs(root/"review.json")
    need(local_git(CANDIDATE,"rev-parse","HEAD")==q["target_sha"] and
         local_git(CANDIDATE,"rev-parse","HEAD^{tree}")==q["target_tree"],"EXACT_CANDIDATE")
    run_build(q,CANDIDATE,root/"never-created",inspect=True)
    need(not (root/"never-created").exists(),"INSPECT_WRITES")
    shared.write_private(root/"inspected.json",json.dumps(q).encode())
    print("P01_EXACT_REVIEWED_RUNTIME_DELTA=PASS")


def inspected():
    root=stage()
    q=build.reviewed_inputs(root/"review.json")
    need(shared.load((root/"inspected.json").read_bytes())==q and
         local_git(CANDIDATE,"rev-parse","HEAD")==q["target_sha"] and
         local_git(CANDIDATE,"rev-parse","HEAD^{tree}")==q["target_tree"] and
         not local_git(CANDIDATE,"status","--porcelain"),"REVIEWED_SOURCE_ADMISSION")
    # No credential-bearing product execution before exact tracked runtime
    # verification, including the complete reviewed updater blob delta.
    current=build.collect(CANDIDATE/"src")
    tracked=build.git_files(CANDIDATE,q["target_sha"])
    need(set(current)==set(tracked) and all(build.git_blob(v)==tracked[k] for k,v in current.items()),
         "REVIEWED_RUNTIME_DRIFT")
    return q


def prove():
    root=stage()
    req=shared.load((root/"request.json").read_bytes())
    if req["remote"]=="issued-channel":
        return issued_prepare(root,req)
    q=inspected()
    if req["remote"]=="legacy-bootstrap":
        legacy_bootstrap_profile(req,q)
        legacy_gate("prepare",req,q)
        return
    if q["version"]==q["source_version"]:
        print("P01_BUILD_DEFERRED=VERSION_NOT_ADVANCED")
        return
    if build.is_v520_history_review(q):
        for argv, marker in (
            (["php","-l","src/app/UpdateManager.php"],"No syntax errors detected"),
            (["php","tests/unit/p01_update_ssh_history_contract.php"],"P01_STANDALONE_ATOMIC_HISTORY_CONTRACT=PASS"),
            (["node","tests/unit/update_release_notes_progressive_native.cjs"],"P01_UPDATE_HISTORY_NO_EMPTY_COLUMN_NATIVE=PASS"),
        ):
            result=command(argv,cwd=CANDIDATE,timeout=90)
            need(marker.encode() in result,"P01_V520_SCOPED_TEST")
        print("P01_V520_SCOPED_UNIT_AND_UI=PASS")
    if build.is_v521_review(q):
        for argv,marker in ((["php","tests/unit/p01_update_interrupted_install_fail_closed.php"],"P01_MAINTENANCE_INTENT_AND_FAILURE_CLASSIFICATION=PASS"),(["node","tests/unit/p01_ia6_update_oneclick_modal_return_native.cjs"],"P01_HTTP_FAILURE_HISTORY_REFRESH=PASS")):
            need(marker.encode() in command(argv,cwd=CANDIDATE,timeout=90),"P01_V521_SCOPED_UNIT")
        print("P01_V521_SCOPED_UNIT=PASS")
    target=CANDIDATE
    out=root/"built"
    run_build(q,target,out)
    env=clean_env()
    env.update(ART=str(out),REL=str(root/"originals"),VERSION=q["version"],SOURCE=q["source_version"],
               MODE="reviewed-updater-self-upgrade",TARGET_SHA=q["target_sha"])
    result=subprocess.run(["bash",str(ROOT/"scripts/p01-maintenance-artifact-gate.sh")],
                          env=env,cwd=ROOT,capture_output=True,timeout=600)
    output=result.stdout.decode(errors="replace").splitlines()+result.stderr.decode(errors="replace").splitlines()
    markers={l for l in output if re.fullmatch(r"P01_[A-Z0-9_]+=PASS",l)}
    for line in sorted(markers):
        print(line,flush=True)
    for line in output:
        if re.fullmatch(r"P01_GATE_FAIL_LINE=[0-9]+",line):
            print(line,flush=True)
    required={"P01_CLEAN_FULL_INSTALL=PASS","P01_ATOMIC_UPGRADE_AND_IDEMPOTENCY=PASS",
              "P01_ATOMIC_ROLLBACK=PASS","P01_SELF_UPGRADE_AUTH_AND_PRIVATE_DATA=PASS",
              "P01_SELF_UPGRADE_RECOVERY_POINT=PASS","P01_SELF_UPGRADE_INTERRUPTED_RECOVERY=PASS"}
    if build.is_v520_history_review(q):
        required |= {"P01_V520_SSH_HISTORY_IDEMPOTENT=PASS","P01_V520_SSH_HISTORY_ROLLBACK=PASS","P01_V520_SSH_HISTORY_INTERRUPTED_RECOVERY=PASS","P01_V520_SSH_HISTORY_WRITE_FAILURE_ROLLBACK=PASS"}
    need(result.returncode==0 and required<=markers,"P01_REAL_ATOMIC_GATE")
    if build.is_v521_review(q):
        v521_http_accept(root,req,shared.load((out/"P01_MAINTENANCE_ARTIFACT_RECEIPT.json").read_bytes()))
        markers.add("P01_V521_DUAL_SOURCE_NATIVE_FPM=PASS")
    need(local_git(CANDIDATE,"rev-parse","HEAD")==req["review"]["target_sha"] and
         not local_git(CANDIDATE,"status","--porcelain"),"PRODUCT_SOURCE_CHANGED")
    receipt=shared.load((out/"P01_MAINTENANCE_ARTIFACT_RECEIPT.json").read_bytes())
    print("P01_SELF_UPGRADE_TRANSACTION_PROOF=PASS;FIXTURE=NO")
    for name in ("full","update"):
        print("P01_TEST_ARTIFACT=PASS;KIND="+name.upper()+";BYTES="+str(receipt[name+"_bytes"])+";SHA256="+receipt[name+"_sha256"])
    # Preserve the original tested files, never rebuild or mutate a ZIP.
    shared.write_private(root/"passed.json",json.dumps({
        "request":req,"receipt":receipt,"markers":sorted(markers),
        "run":os.environ["GITHUB_RUN_ID"],"control":req["control"]},sort_keys=True).encode())
    with open(os.environ["GITHUB_OUTPUT"],"a") as f:
        f.write("handoff=yes\n")
    print("P01_TEST_ARTIFACTS_READY_FOR_ENCRYPTED_HANDOFF=PASS;FORMAL_RELEASE_ELIGIBLE=NO")


def write_recipient(encoded, root):
    # This is a public certificate, not a secret or a new repository credential.
    need(isinstance(encoded,str) and 500<=len(encoded)<=4096 and
         re.fullmatch(r"[A-Za-z0-9+/]+={0,2}",encoded),"HANDOFF_RECIPIENT_FORMAT")
    der=base64.b64decode(encoded,validate=True)
    need(base64.b64encode(der).decode()==encoded,"HANDOFF_RECIPIENT_ENCODING")
    cert=root/"recipient.der"
    shared.write_private(cert,der)
    # Parse bounded X.509 only, require a live RSA public certificate.
    pem=command(["openssl","x509","-inform","DER","-in",str(cert),"-outform","PEM"])
    need(pem.startswith(b"-----BEGIN CERTIFICATE-----\n") and
         pem.count(b"-----BEGIN CERTIFICATE-----")==1,"HANDOFF_RECIPIENT_CERT")
    # Canonical DER prevents a trailing second object or hidden key material.
    shared.write_private(root/"recipient.pem",pem)
    need(command(["openssl","x509","-in",str(root/"recipient.pem"),"-outform","DER"])==der,
         "HANDOFF_RECIPIENT_CANONICAL")
    command(["openssl","x509","-in",str(root/"recipient.pem"),"-checkend","3600","-noout"])
    pub=command(["openssl","x509","-in",str(root/"recipient.pem"),"-pubkey","-noout"])
    shared.write_private(root/"recipient.pub",pub)
    detail=command(["openssl","pkey","-pubin","-in",str(root/"recipient.pub"),"-text","-noout"])
    need(re.search(rb"Public-Key: \((3072|4096) bit\)",detail) is not None and
         b"Modulus:" in detail and b"Exponent:" in detail,"HANDOFF_RECIPIENT_RSA")
    print("P01_HANDOFF_RECIPIENT_SHA256="+hashlib.sha256(der).hexdigest(),flush=True)


def encrypt_originals(root, version, receipt, proof):
    built=root/"built"
    expected={"VF-Start-V"+version+"-FULL.zip","VF_Start_V"+version+"_UPDATE.zip",
              "P01_MAINTENANCE_ARTIFACT_RECEIPT.json"}
    need(built.is_dir() and not built.is_symlink() and
         {p.name for p in built.iterdir()}==expected,"HANDOFF_ORIGINAL_INVENTORY")
    need(receipt["full_name"]=="VF-Start-V"+version+"-FULL.zip" and
         receipt["update_name"]=="VF_Start_V"+version+"_UPDATE.zip","HANDOFF_ORIGINAL_NAMES")
    for kind in ("full","update"):
        p=built/receipt[kind+"_name"]
        raw=shared.local_file(built,p.name)
        need(len(raw)==receipt[kind+"_bytes"] and
             hashlib.sha256(raw).hexdigest()==receipt[kind+"_sha256"],"HANDOFF_TESTED_BYTES")
    tar=root/"originals.tar"
    ciphertext=root/"originals.tar.cms"
    need(not tar.exists() and not ciphertext.exists(),"HANDOFF_ALREADY_EXISTS")
    with tarfile.open(tar,"x",format=tarfile.PAX_FORMAT) as archive:
        for name in sorted(expected):
            raw=shared.local_file(built,name)
            info=tarfile.TarInfo(name);info.size=len(raw);info.mode=0o600
            archive.addfile(info,__import__("io").BytesIO(raw))
        data=json.dumps(proof,sort_keys=True).encode()
        info=tarfile.TarInfo("P01_ACTUAL_MACHINE_PROOF.json");info.size=len(data);info.mode=0o600
        archive.addfile(info,__import__("io").BytesIO(data))
    command(["openssl","cms","-encrypt","-binary","-aes-256-cbc","-in",str(tar),
             "-out",str(ciphertext),"-outform","DER",str(root/"recipient.pem")],timeout=120)
    raw=shared.local_file(root,ciphertext.name)
    need(len(raw)>1024,"HANDOFF_CIPHERTEXT")
    print("P01_HANDOFF_PLAINTEXT_TAR_SHA256="+hashlib.sha256(tar.read_bytes()).hexdigest(),flush=True)
    print("P01_HANDOFF_CIPHERTEXT_SHA256="+hashlib.sha256(raw).hexdigest(),flush=True)
    tar.unlink()
    print("P01_CIPHERTEXT_ONLY_HANDOFF=PASS",flush=True)


def retain():
    root=stage()
    q=inspected()
    req=shared.load((root/"request.json").read_bytes())
    proof=shared.load((root/"passed.json").read_bytes())
    receipt=shared.load((root/"built/P01_MAINTENANCE_ARTIFACT_RECEIPT.json").read_bytes())
    need(proof["request"]==req and proof["receipt"]==receipt and
         proof["run"]==os.environ["GITHUB_RUN_ID"] and proof["control"]==req["control"] and
         receipt["version"]==q["version"] and receipt["target_sha"]==q["target_sha"] and
         receipt["target_tree"]==q["target_tree"] and q["version"]!=q["source_version"] and
         receipt["release_authorized"] is False,"HANDOFF_EXACT_PROOF")
    need(hashlib.sha256((root/"recipient.der").read_bytes()).digest()==
         hashlib.sha256(base64.b64decode(req["recipient_der"],validate=True)).digest(),
         "HANDOFF_RECIPIENT_DRIFT")
    need(command(["openssl","x509","-in",str(root/"recipient.pem"),"-outform","DER"])==
         (root/"recipient.der").read_bytes(),"HANDOFF_RECIPIENT_PEM_DRIFT")
    encrypt_originals(root,q["version"],receipt,proof)


LOCAL_MARKERS={
    "P01_V516_FULL_BYTES=PASS","P01_V516_FULL_INSTALL=PASS",
    "P01_V516_BOOTSTRAP_SELF_TEST=PASS","P01_V516_BOOTSTRAP_APPLY=PASS",
    "P01_V516_PROTECTED_BACKUP=PASS","P01_V516_BOOTSTRAP_DATA_RETENTION=PASS",
    "P01_V516_BOOTSTRAP_ROLLBACK=PASS","P01_V516_INTERRUPTED_APPLY=PASS",
    "P01_V516_INTERRUPTED_RECOVERY=PASS","P01_V516_RECOVERY_DATA_RETENTION=PASS",
}
REMOTE_MARKERS={
    "P01_V516_LIVE_MAIN_MANIFEST=PASS","P01_V516_STAGE2_MANIFEST=PASS",
    "P01_V516_UPDATECORE_OFFER=PASS","P01_V516_V518_ASSET_IDENTITY=PASS",
    "P01_V516_V518_ASSET_INTEGRITY=PASS","P01_V516_TAMPERED_ASSET_REJECTED=PASS",
}
APPLY_MARKERS={
    "P01_V516_V518_ATOMIC_ROLLBACK=PASS","P01_V516_V518_ATOMIC_APPLY=PASS",
    "P01_V516_V518_DATA_RETENTION=PASS","P01_V516_OFFICIAL_ASSET_CLEANUP=PASS",
    "P01_V516_BOOTSTRAP_ACCEPTANCE=PASS",
}


def require_legacy_markers(result,required):
    output=result.stdout.decode(errors="replace").splitlines()+result.stderr.decode(errors="replace").splitlines()
    markers={line for line in output if re.fullmatch(r"P01_V516_[A-Z0-9_]+=PASS",line)}
    for line in sorted(markers):
        print(line,flush=True)
    for line in output:
        if re.fullmatch(r"P01_V516_(?:STOP|FAIL_PHASE|REMOTE_STOP)=[A-Z0-9_:-]{1,100}",line) or re.fullmatch(r"P01_V516_REPOSITORY_ID_BOOTSTRAP=BLOCKED:[A-Z0-9_]{1,100}",line):
            print(line,flush=True)
    need(result.returncode==0 and required<=markers,"P01_V516_BOOTSTRAP_MACHINE_GATE")


def legacy_gate(phase,req,q):
    root=stage()
    profile=legacy_bootstrap_profile(req,q)
    profile_file=root/"legacy-bootstrap-profile.json"
    if phase=="prepare":
        shared.write_private(profile_file,json.dumps(profile,sort_keys=True).encode())
    else:
        need(phase=="apply" and shared.load((root/"legacy-remote.json").read_bytes())==q and
             shared.load(profile_file.read_bytes())==profile,"LEGACY_REMOTE_PROOF_REQUIRED")
    env=clean_env()
    env.update(VF_TEST_PROFILE_FILE=str(profile_file),VF_TEST_CANDIDATE=str(CANDIDATE),
               VF_TEST_REL=str(root/"originals"),VF_TEST_SOURCE_VERSION=q["source_version"],
               VF_TEST_STAGE=str(root))
    result=subprocess.run(["bash",str(ROOT/"scripts/p01-v516-bootstrap-gate.sh"),phase],
                          env=env,cwd=ROOT,capture_output=True,timeout=600)
    require_legacy_markers(result,LOCAL_MARKERS if phase=="prepare" else APPLY_MARKERS)
    need(local_git(CANDIDATE,"rev-parse","HEAD")==q["target_sha"] and
         local_git(CANDIDATE,"rev-parse","HEAD^{tree}")==q["target_tree"] and
         not local_git(CANDIDATE,"status","--porcelain"),"PRODUCT_SOURCE_CHANGED")
    if phase=="prepare":
        shared.write_private(root/"legacy-prepared.json",json.dumps(q).encode())
    else:
        print("P01_V516_BOOTSTRAP_MACHINE_GATE=PASS",flush=True)


def legacy_apply():
    root=stage()
    req=shared.load((root/"request.json").read_bytes())
    if req["remote"]=="issued-channel":
        return issued_apply(root,req)
    legacy_gate("apply",req,inspected())


def remote():
    root=stage()
    req=shared.load((root/"request.json").read_bytes())
    if req["remote"]=="app03-v2814-live-http":
        return app03_live_http(root,req)
    if req["remote"]=="app03-v2814-channel":
        return app03_remote(root,req)
    if app08_mode(req["remote"]):
        return app08_remote(root,req)
    if req["remote"]=="app01-v521-channel":
        return v521_remote(root,req)
    if req["remote"]=="app01-v520-channel":
        return v520_remote(root,req)
    if req["remote"]=="app02-issued-channel":
        return app02_remote(root,req)
    if req["remote"]=="issued-channel":
        return issued_remote(root,req)
    q=inspected()
    need(req["remote"] in ("legacy","permanent","legacy-bootstrap"),"REMOTE_MODE")
    env=clean_env()
    api=shared.ReadOnly()
    ch=shared.get(api,"llhzx2018/system-updates")
    need(ch.get("id")==1334867234 and ch.get("private") is True and
         ch.get("default_branch")=="main","SYS02_READ_SCOPE")
    product=shared.get(api,PRODUCT)
    need(product.get("id")==1332761748 and product.get("private") is True and
         product.get("default_branch")=="main","APP01_READ_SCOPE")
    print("P01_SYS02_REGISTERED_READ_SCOPE=PASS")
    print("P01_APP01_REGISTERED_READ_SCOPE=PASS")
    if req["remote"]=="legacy-bootstrap":
        profile=legacy_bootstrap_profile(req,q)
        need(shared.load((root/"legacy-prepared.json").read_bytes())==q,"LEGACY_LOCAL_PREPARE_REQUIRED")
        profile_file=root/"legacy-bootstrap-profile.json"
        need(profile_file.is_file() and not profile_file.is_symlink() and
             shared.load(profile_file.read_bytes())==profile,"LEGACY_PROFILE_DRIFT")
        build.verify_legacy_bootstrap_revision(CANDIDATE, q, True)
        site=root/"legacy-gate"/"success-site"
        # Only the already-installed reviewed transport receives the existing
        # read credential. Installation, bootstrap, recovery and repair never do.
        for relative, blob in {**profile["new_blobs"],
                                "app/CoreUpdates/UpdateCore.php":profile["old_blobs"]["app/CoreUpdates/UpdateCore.php"]}.items():
            p=site/relative
            need(p.is_file() and not p.is_symlink() and
                 build.git_blob(p.read_bytes())==blob,"LEGACY_INSTALLED_TRANSPORT_DRIFT")
        env["VF_PRIVATE_READ_TOKEN"]=os.environ["GH_TOKEN"]
        env["VF_TEST_STAGE"]=str(root)
        result=subprocess.run(["php",str(ROOT/"scripts/p01-v516-legacy-client-read.php"),
                               str(site),str(CANDIDATE),str(root/"legacy-bootstrap-profile.json")],
                              env=env,cwd=ROOT,capture_output=True,timeout=300)
        require_legacy_markers(result,REMOTE_MARKERS)
        shared.write_private(root/"legacy-remote.json",json.dumps(q).encode())
        return
    env["VF_PRIVATE_READ_TOKEN"]=os.environ["GH_TOKEN"]
    env["VF_TEST_STAGE"]=str(root)
    env["VF_TEST_MODE"]=req["remote"]
    # Same fixed owning native remote probe; do not substitute a fabricated
    # permanent offer or switch transport after a refused operation.
    program=r'''require "src/app/CoreUpdates/PermanentGitHubClient.php";
require "src/app/CoreUpdates/UpdateCore.php";
try {
$t=getenv("VF_PRIVATE_READ_TOKEN"); $stage=getenv("VF_TEST_STAGE");
$legacy=getenv("VF_TEST_MODE")==="legacy";
$ch=1334867234; $prod=1332761748;
$client=$legacy ? new CoreUpdates\PermanentGitHubClient($t) : CoreUpdates\PermanentGitHubClient::forPermanent($t,$ch,$prod);
$m=$legacy ? $client->fetchProjectManifest("llhzx2018/system-updates","P01.json","main",$ch,null,true) : $client->fetchProjectManifest("llhzx2018/system-updates","P01-PERMANENT.json","main");
if(($m["project_id"]??null)!=="P01"||($m["component_id"]??null)!=="APP"||($m["update_type"]??null)!=="ATOMIC"||($m["backup_required"]??null)!==true||($m["rollback_supported"]??null)!==true)exit(9);
$core=$legacy ? new CoreUpdates\UpdateCore("P01","APP") : new CoreUpdates\UpdateCore("P01","APP",$prod,$ch);
$core->validateManifest($m);
if($m["asset_bytes"]>67108864||basename($m["asset_name"])!==$m["asset_name"])exit(10);
$path=$stage."/".$m["asset_name"];
$client->downloadManifestAsset($m,$prod,"llhzx2018/app-start",$path,true,"main",$legacy?null:$ch,$legacy);
if(($core->verifyPackage($path,$m)["status"]??null)!=="VERIFIED")exit(11);
if(!$legacy)$client->assertVerifiedDownload($m,$path,$ch,$prod);
if(!unlink($path))exit(12);
echo $legacy?"P01_LEGACY_CHANNEL_REMOTE_BYTES=PASS\n":"P01_PERMANENT_CHANNEL_SAME_CLIENT_REMOTE_BYTES=PASS\n";
} catch (Throwable $e) {
$msg=$e->getMessage();
echo "P01_REMOTE_CLIENT_STOP=".(preg_match('/^[A-Z][A-Z0-9_]{2,95}$/D',$msg)?$msg:(preg_match('/\bHTTP[ =:]*(401|403|404|429|5[0-9]{2})\b/i',$msg,$a)?("HTTP_".$a[1]):"UNCLASSIFIED"))."\n";
exit(1);
}'''
    result=subprocess.run(["php","-r",program],cwd=CANDIDATE,env=env,capture_output=True,timeout=300)
    expected=b"P01_LEGACY_CHANNEL_REMOTE_BYTES=PASS" if req["remote"]=="legacy" else b"P01_PERMANENT_CHANNEL_SAME_CLIENT_REMOTE_BYTES=PASS"
    if result.returncode or result.stdout.strip()!=expected:
        for line in result.stdout.decode(errors="replace").splitlines():
            if re.fullmatch(r"P01_REMOTE_CLIENT_STOP=[A-Z0-9_]{1,96}",line): print(line,flush=True)
        raise ValueError("P01_ACTUAL_REMOTE_CLIENT_FAILED")
    print(expected.decode(),flush=True)


def reviewed_phase_identity():
    path=stage()/"request.json"
    if not path.is_file():return {}
    req=shared.load(shared.local_file(path.parent,path.name))
    q=req["review"]
    if app08_mode(req["remote"]):
        q = app08_request(req)
        return {k:q[k] for k in ("source","tree","integrated_source","integrated_tree","channel_source","channel_tree")}
    if req["remote"] in ("app03-v2814-channel","app03-v2814-live-http"):
        return {k:q[k] for k in ("source","tree","integrated_source","integrated_tree","channel_source","channel_tree")}
    if req["remote"]=="app01-v521-channel":
        return {k:q[k] for k in ("source","tree","integrated_source","channel_source","channel_tree")}
    if req["remote"]=="app01-v520-channel":
        identity={k:q[k] for k in ("source","tree","integrated_source","channel_source","channel_tree")}
        if q==V520_DRIFT:
            identity.update(diagnostic_source=V520_DIAGNOSTIC_SOURCE,diagnostic_tree=V520_DIAGNOSTIC_TREE)
        return identity
    if isinstance(q,dict) and "target_sha" in q and "target_tree" in q:
        return {"source":q["target_sha"],"tree":q["target_tree"]}
    return {}

if __name__=="__main__":
    os.umask(0o077)
    phase=sys.argv[1]
    try:
        {"admit":admit,"read-inputs":read_inputs,"inspect":inspect,"prove":prove,"retain":retain,"remote":remote,"legacy-apply":legacy_apply}[phase]()
    except (Exception,SystemExit) as exc:
        code=str(exc)
        code=code if re.fullmatch(r"[A-Z0-9_]{1,100}",code) else "CONTROL_FAILURE"
        print("P01_REVIEWED_STOP="+code)
        try:emit_phase_receipt("reviewed-upgrade",phase,"FAIL",code,reviewed_phase_identity())
        except Exception:print("VF_PHASE_RECEIPT_UNAVAILABLE",flush=True)
        raise SystemExit(1)
    else:
        try:emit_phase_receipt("reviewed-upgrade",phase,"PASS","COMPLETED",reviewed_phase_identity())
        except Exception:print("VF_PHASE_RECEIPT_UNAVAILABLE",flush=True)
