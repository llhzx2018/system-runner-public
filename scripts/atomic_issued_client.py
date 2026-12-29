"""Read-only issued transport check for ordinary staged Atomic channels.

Uses the existing reviewed job. candidate_pr is the channel PR. The only
credentialed input from an official predecessor FULL is a reviewed transport.
Product policies run separately without credentials. No install, activation or GO.
"""
import io
import stat
import zipfile
from pathlib import Path

from scripts import shared_private_publisher as p
from scripts import issued_channel_evidence as evidence
from scripts import private_joint_release as joint

MODE = "atomic-issued-staged"
# Packaging differences, not version/PR/asset tables.
LAYOUT = {
    "APP01": ("VERSION.txt", "app/CoreUpdates/"),
    "APP02": ("VERSION.txt", "app/CoreUpdates/"),
    "APP03": ("VERSION.txt", "app/CoreUpdates/"),
    "APP06": ("VERSION", "vendor/vf-update-core/src/"),
    "APP07": ("VERSION", "app/Shared/S02/"),
}
COMMON = {
    "UpdateAdapter.php": "8bd1bb565722916c064dc3ac86f6ae115b979309c50150ac526b379b7b5cb0e5",
    "RepositoryIdentity.php": "fcf1e9a3e728c4f1e9dd6cc8d6caf6ab94b30cb4df4bfd3e459f53a990cdfe53",
}
SYS02 = {
    **COMMON,
    "GitHubClient.php": "d51d1f2bde5142cdd7b01e1276b76a9303ae6fa0287e9efd980023a13053db4c",
    "UpdateCore.php": "5a3a04626cfb3d397a38850e025cdb43510a745807e9d849ce987b301692c239",
}
COMPAT = {
    **COMMON,
    "PermanentGitHubClient.php": "e63e774da6b5d7cc85a765c30dd9efc46462635d312ed3850290dd36788f2903",
    "PermanentGitHubTransport.php": "ab29ac38004b0d898b0f424d4d010bb48ccb1048564773e8a2508ba5c1c29c72",
    "UpdateCore.php": "e34d47f3e607d2f2a26026f945246473b449fd5f5d315b5377aff75b835bfcbd",
}


POLICIES = {
    "APP06": {"src/Upgrade/PermanentOwnerUpdate.php":
              "79c72bfff91ef1760b68a2ee9b4c9db8cd8144f261b398767b498b99308f6a79"},
    "APP07": {
        "config/vf-updates.php": "5d87d7436641c07fcc94a918f3adcfed57f10d94de4010a50fa502650cfa79b7",
        "app/Support/PermanentUpdateSource.php": "b46ca4397fe0863099e28986fae4efe76ef2ae255a53d798bfc17de9324d37d3",
        "app/Support/ReleaseSourcePolicy.php": "772d5c7f4685ee0d7f37b877f8d090289273d155c48cba00d8832e2a3f4ee51e",
        "app/Support/UpdateReleaseCredentialVerifier.php": "53b11f2ec00db53e4dea25442c4330266551e197c3a13452007de1726d70032e",
    },
}


def request(req):
    q = req.get("review")
    hashes = {"source", "tree", "channel_base", "channel_source", "channel_tree"}
    p.need(set(req) == {"remote", "control", "gov", "owning", "candidate_pr", "review"}
           and req["remote"] == MODE and p.pos(req["candidate_pr"])
           and all(p.match(p.HEX, req[k]) for k in ("control", "gov", "owning"))
           and isinstance(q, dict) and set(q) == hashes | {"project", "version"}
           and isinstance(q["project"], str) and q["project"] in LAYOUT
           and all(p.match(p.HEX, q[k]) for k in hashes)
           and q["channel_base"] != q["channel_source"]
           and p.match(evidence.VERSION, q["version"]), "ATOMIC_CLIENT_REQUEST")
    return q


def pairing(project, prev, m):
    path = evidence.ROUTES[project][0]
    evidence.manifest_identity(project, path, prev)
    # channel_pair has already checked the target and issued inventory.
    old = prev["target_version"]
    p.need(prev["schema_to"] == m["schema_from"] and old in m["from_versions"],
           "ATOMIC_CLIENT_SCHEMA_OR_ORIGIN")
    if project == "APP02":
        joint.require_w2_origins(prev, m)
    if project in ("APP06", "APP07"):
        key = "source_sha" if project == "APP06" else "from_source_sha"
        p.need(m["from_versions"] == [old] and m[key] == prev["release_product_commit"],
               "ATOMIC_CLIENT_ORIGIN")
    if project == "APP06":
        p.need(m["schema_from"] == "1.1" and m.get("minimum_php") == "8.4.1", "ATOMIC_CLIENT_ADOPS")
    if project == "APP07":
        p.need(m["repository"] == prev["repository"], "ATOMIC_CLIENT_LOCAL_POLICY")


def inputs(api, req):
    q = request(req)
    project = q["project"]
    registry = p.gov_registry(api, req["gov"])
    for name in {project, evidence.channel_owner(project)}:
        p.registry_scope(registry, name)
    repo = p.scope(api, project)
    rel = p.get(api, repo, "/releases/tags/" + p.release_tag(q))
    receipt = dict(release=rel["id"], assets={r["name"]:r["id"] for r in rel["assets"]})
    _, m, facts, prev = joint.channel_pair(api, q, req["candidate_pr"], rel, receipt, scope_only=True)
    p.need(all(facts[k] == q[k] for k in ("channel_base", "channel_source", "channel_tree")),
           "ATOMIC_CLIENT_CHANNEL_DRIFT")
    p.need(p.text_at(api, repo, q["tree"], "docs/authority/CURRENT.md")[1] == req["owning"]
           and p.text_at(api, repo, q["tree"], "VERSION")[0].strip() == q["version"],
           "ATOMIC_CLIENT_OWNING")
    pairing(project, prev, m)
    ch = p.profile(evidence.channel_owner(project))[0]
    tag = prev["release_tag"]
    old = p.get(api, repo, "/releases/tags/" + tag)
    path = evidence.ROUTES[project][0]
    evidence.issued_metadata(project, path, prev, p.get(api, repo), p.get(api, ch), old,
        p.get(api, repo, "/git/ref/tags/" + tag),
        p.commit_tree(api, repo, prev["release_product_commit"], prev["release_product_tree"]))
    full, = [a for a in old["assets"] if a["name"].lower().endswith(".zip") and "full" in a["name"].lower()]
    p.need(max(full["size"], facts["bytes"]) <= p.MAX_FILE, "ATOMIC_CLIENT_SIZE")
    return dict(request=req, facts=facts, baseline=prev, offer=m,
                full=dict(id=full["id"], bytes=full["size"], sha256=full["digest"][7:]))


def read(root, req):
    api = p.ReadOnly()
    data = inputs(api, req)
    spec = data["full"]
    repo = p.profile(req["review"]["project"])[0]
    p.write_private(root/"issued-full.zip", p.remote_bytes(api, repo, spec["id"], spec))
    p.write_private(root/"client.json", joint.canonical(data))


def pins(project):
    core = COMPAT if project == "APP01" else SYS02
    return {**{LAYOUT[project][1]+name: pin for name,pin in core.items()}, **POLICIES.get(project, {})}


def extract(raw, project, version):
    stamp = LAYOUT[project][0]
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        items = z.infolist()
        p.need(0 < len(items) <= 50000, "ATOMIC_CLIENT_ARCHIVE")
        def member(path):
            rows = [x for x in items if x.filename.casefold() == path.casefold()]
            p.need(len(rows) == 1 and rows[0].orig_filename == path, "ATOMIC_CLIENT_MEMBER")
            entry = rows[0]
            p.need(not entry.is_dir() and not entry.flag_bits & 1 and 0 < entry.file_size <= 1024*1024
                   and stat.S_IFMT(entry.external_attr >> 16) in (0, stat.S_IFREG), "ATOMIC_CLIENT_FILE")
            return z.read(entry)
        p.need(member(stamp).strip() == version.encode("ascii"), "ATOMIC_CLIENT_VERSION")
        files = {k: member(k) for k in pins(project)}
        p.need(all(p.sha(files[k]) == v for k,v in pins(project).items()), "ATOMIC_CLIENT_PIN")
        return files


def inspect(root, req):
    q = request(req)
    data = p.load(p.local_file(root, "client.json"))
    p.need(data["request"] == req, "ATOMIC_CLIENT_REQUEST_DRIFT")
    raw = p.local_file(root, "issued-full.zip")
    p.check_bytes(raw, data["full"])
    files = extract(raw, q["project"], data["baseline"]["target_version"])
    dest = root/"issued-core"
    dest.mkdir(mode=0o700)
    for name, body in files.items():
        (dest/name).parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        p.write_private(dest/name, body)
    p.write_private(root/"checked-client.json", joint.canonical(data))


POLICY = r'''
if (getenv("VF_PRIVATE_READ_TOKEN") !== false || getenv("GH_TOKEN") !== false) exit(2);
function config($key){return $GLOBALS["cfg"][substr($key,11)] ?? null;}
$dir=$argv[1];
$data=json_decode(file_get_contents($argv[2]),true,64,JSON_THROW_ON_ERROR);
$m=$data["offer"];
if ($data["request"]["review"]["project"]==="APP07") {
    require $dir."/app/Support/UpdateReleaseCredentialVerifier.php";
    require $dir."/app/Support/ReleaseSourcePolicy.php";
    require $dir."/app/Support/PermanentUpdateSource.php";
    $cfg=require $dir."/config/vf-updates.php";
    if (!\App\Support\PermanentUpdateSource::pinsConfigured()
        || !(new \App\Support\ReleaseSourcePolicy)->accepts($m)) exit(3);
    \App\Support\PermanentUpdateSource::requireOffer($m);
    $bad=$m;
    $bad["supported_from"]=[];
    try { \App\Support\PermanentUpdateSource::requireOffer($bad); exit(4); }
    catch (\RuntimeException $expected) {}
} else {
    require $dir."/src/Upgrade/PermanentOwnerUpdate.php";
    \VF\AdOps\Upgrade\PermanentOwnerUpdate::assertPolicy($m);
    $bad=$m;
    $bad["production_auto_apply"]=true;
    try { \VF\AdOps\Upgrade\PermanentOwnerUpdate::assertPolicy($bad); exit(4); }
    catch (\RuntimeException $expected) {}
}
echo "ATOMIC_ISSUED_POLICY=PASS\n";
'''


def remote(root, req, run_php):
    q = request(req)
    project = q["project"]
    api = p.ReadOnly()
    data = inputs(api, req)
    raw = joint.canonical(data)
    p.need(raw == p.local_file(root, "checked-client.json") == p.local_file(root, "client.json"),
           "ATOMIC_CLIENT_INPUT_DRIFT")
    dest = root/"issued-core"
    p.need(dest.is_dir() and not dest.is_symlink() and not any(x.is_symlink() for x in dest.rglob("*"))
           and {x.relative_to(dest).as_posix() for x in dest.rglob("*") if not x.is_dir()} == set(pins(project))
           and all(p.sha(p.local_file(dest,k)) == v for k,v in pins(project).items()), "ATOMIC_CLIENT_PIN")
    if project in POLICIES:
        run_php(root, POLICY, [dest, root/"client.json"], "ATOMIC_ISSUED_POLICY=PASS")
    code = Path(__file__).with_name("atomic_issued_client.php").read_text(encoding="utf8")
    repo, rid = p.profile(project)[:2]
    ch, cid = p.profile(evidence.channel_owner(project))[:2]
    run_php(root, code.removeprefix("<?php"), [dest/LAYOUT[project][1], root/"client.json", root/"update.zip",
        ch, cid, repo, rid, evidence.ROUTES[project][0]], "ATOMIC_ISSUED_TRANSPORT=PASS", credential=True)
    p.check_bytes(p.local_file(root, "update.zip"), data["facts"])
    p.need(raw == joint.canonical(inputs(api, req)), "ATOMIC_CLIENT_FINAL_DRIFT")
    print("ATOMIC_ISSUED_CLIENT=PASS;FACTS="+p.sha(joint.canonical(data["facts"]))+";BINDING="+p.sha(raw)+
          ";SCOPE=IMMEDIATE_PREDECESSOR;APPLY=NOT_RUN;CHANNEL_WRITES=0;GO=NO", flush=True)
