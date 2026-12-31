"""Common private retained-original release transport; no product build or update."""
import base64
import contextlib
from contextvars import ContextVar
import datetime as dt
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

from scripts import pages_runtime as pages

REPO = "llhzx2018/system-runner-public"
GOV = "llhzx2018/gov-doc"
RID = 1334918847
OWNER, OID = "llhzx2018", 211045687
WORKFLOW = "shared-private-publisher.yml"
ANCHOR = "SYS03: shared retained-original Publisher"
PREFIX = "VF-S03-RELEASE-V1 "
REGISTRY = "governance/authority/VF_GIT_REPOSITORY_REGISTRY_V1.0.json"
HEX = r"[0-9a-f]{40}"
DIGEST = r"[0-9a-f]{64}"
MAX_FILE = 100 * 1024 * 1024
MAX_TOTAL = 512 * 1024 * 1024
# Reviewed permission/asset profiles, independently verified against GOV registry.
# No sealed/retired project, CLI public distribution, SYS02 channel or Pages.
# SYS02 admits only the independent PHP module; never channel publication.
PROFILES = {
    "APP01": ("app-start", 1332761748, "P01", ("VF-Start-V{v}-FULL.zip", "VF_Start_V{v}_UPDATE.zip")),
    "APP02": ("app-library", 1332761996, "P02", ("repair-v{v}.php", "SHA256SUMS.txt", "VF_Library_V{v}_ATOMIC.zip", "VF_Library_V{v}_FULL.zip", "VF_Library_V{v}_RELEASE_MANIFEST.json", "VF_Library_V{v}_RELEASE_NOTES.md", "VF_Library_V{v}_SOURCE.zip", "VF_Library_V{v}_UPDATE.zip")),
    "APP03": ("app-cloud", 1332742228, "P04", ("RELEASE_PROVENANCE.json", "SHA256SUMS", "VF_Infra_V{v}_FULL.zip", "VF_Infra_V{v}_UPDATE.zip")),
    "APP06": ("app-adops", 1452541191, "P08", ("RELEASE_NOTES.md", "RELEASE_PROVENANCE.json", "SHA256SUMS", "VF_AdOps_V{v}_FULL.zip", "VF_AdOps_V{v}_UPDATE.zip")),
    "APP07": ("app-start-new", 1467167617, "P11", ("vf-startnew-full-v{v}.zip", "vf-startnew-atomic-v{v}.zip", "SHA256SUMS", "RELEASE_PROVENANCE.json")),
    "APP08": ("app-doc", 1467167002, "P12", ("CHANGELOG.md", "machine-receipt.json", "provenance.json", "RELEASE_NOTES.md", "SHA256SUMS.txt", "vf-doc-{v}-atomic.zip", "VF_Doc_V{v}_FULL.zip")),
    "APP101": ("app-wp-theme", 1332775599, "S01-C01", ("vf-tools-theme_V{v}.zip", "RELEASE_PROVENANCE.json", "SHA256SUMS")),
    "APP102": ("app-wp-ops", 1332776051, "S01-C02", ("vf-tools-ops_V{v}.zip", "RELEASE_PROVENANCE.json", "SHA256SUMS")),
    "APP103": ("app-wp-m3u8", 1332775875, "S01-C03", ("vf-tools-m3u8_V{v}.zip", "RELEASE_PROVENANCE.json", "SHA256SUMS")),
    "DEV01": ("dev-ui", 1480367609, "P09", ("RELEASE_PROVENANCE.json", "SHA256SUMS", "STATIC_BROWSER_PROOF.json", "vf-ui-registry-v{v}.zip", "vf-ui-site-v{v}.zip", "VF-UI-v{v}-Pages-Owner.md", "VF-UI-v{v}-Registry-AI.md", "VF-UI-v{v}-Usage-ZH.md")),
    "DEV02": ("dev-web", 1486356994, "D02", ("dev-web-starter-v{v}.tar.gz", "dev-web-assets-v{v}.zip")),
    "SYS02": ("system-updates", 1334867234, "SYS02", ("vf-update-core-php-v{v}.zip",)),
    "DEV03": ("dev-wordpress", 1486357369, "D03", ("RELEASE_PROVENANCE.json", "SHA256SUMS", "vf-demo-alpha-v{v}.zip", "vf-demo-beta-v{v}.zip", "vf-demo-theme-v{v}.zip", "vf-dev03-modules-v{v}.zip", "vf-dev03-starters-v{v}.zip")),
}

# A separate identity mode is opt-in. Unlisted projects remain exact-main only.
INTEGRATION_DIFF_ALLOWLIST = {
    "APP01": frozenset({".github/workflows/vf-native-update.yml"}),
}
# APP02 adopted its existing maintenance workflow, not a new file.  Admit
# only the exact reviewed before/after regular Git blobs from APP02 #276/#277/#278/#279/#280/#281.
# This is a closed transition, not a general workflow-modification whitelist.
APP02_REVIEWED_WORKFLOW = ".github/workflows/maintenance-reverify.yml"
APP02_WORKFLOW_BEFORE = ("blob", "100644", "ebe92c92d8f30ffcf378a603d89a1c6a91ca9627", 1666)
APP02_WORKFLOW_AFTER = ("blob", "100644", "faf34c12a9c9582ae56313966614e29e824a5761", 71953)
# APP03 v2.8.14: exact reviewed #84/#85/#86 control replacements only.
APP03_REVIEWED_WORKFLOW = ".github/workflows/ci.yml"
APP03_WORKFLOW_BEFORE = ("blob", "100644", "b3a58d108f7c507e0ff75b3bd31933d5190d45f3", 13918)
APP03_WORKFLOW_AFTER = ("blob", "100644", "fa58ce5a29e435dc70ae72783b8a1f7738773fcb", 107942)
APP03_REVIEWED_ARCH = ".github/checks/code_architecture.json"
APP03_ARCH_BEFORE = ("blob", "100644", "7b59323279c02e8bf94801bba78dcbd39cfaeef7", 3013)
APP03_ARCH_AFTER = ("blob", "100644", "ad263b8387297ab69015459110f30cfd07077334", 3014)
APP03_REVIEWED_SOURCE = "54a55d76881fd20b211eb847340733cf5487b84d"
APP03_REVIEWED_TREE = "25aff07923ba0d80651c93a38a736ba945d09e66"
# Successor control-only review profile. Fixed owning paths, never a caller
# supplied allowlist. The exact merged PR, original/control trees and an
# independent read-only review run bind every actual replacement/addition.
APP03_CONTROL_FILES = frozenset({
    ".github/workflows/ci.yml",
    ".github/checks/p04_native_hold.py",
    ".github/checks/test_p04_native_hold.py",
    ".github/checks/p04_native_fixture.py",
    ".github/checks/p04_native_successor.py",
})
APP03_CONTROL_TEST = "p04-control-review"
APP03_CONTROL_STEP = "Verify exact SHA and run public-safe check"
INTEGRATION_PROTECTED_PATHS = frozenset({"VERSION", "src/VERSION.txt"})
INTEGRATION_PROTECTED_PREFIXES = ("docs/authority/",)
# APP08 v0.1.5: only the exact normal #208 merge and reviewed test-control replacements.
APP08_V015_SOURCE = "75bf6dc2738a96bcdbc8e01b639a5445d4a72845"
APP08_V015_TREE = "1b473da38b7b034fdc69058de30744c8a9f734aa"
APP08_V015_MAIN = "d067084071a123a5d176a5e5b66417af6ab9d9bc"
APP08_V015_MAIN_TREE = "a6476c1ee219e15716c5811d1fadd85f298b6a6b"
APP08_V015_CONTROL_DIFF = {
    ".github/workflows/vf-native-heavy.yml": (
        ("blob", "100644", "b5ef5d5432c4616c30f5cf501e957965cd283ca8", 126337),
        ("blob", "100644", "66537655b06eb483ad6c27aa1855008c13ecd35a", 205010)),
    "scripts/p12-v014-atomic-from-full.py": (
        ("blob", "100644", "3f6be2a2754c747ac9b550290b8921c1a15c4fff", 7075),
        ("blob", "100644", "d0963500b08617d862fb40f1130f7def68da881f", 8255)),
    "scripts/p12-v014-old-client-fixture.php": (
        ("blob", "100644", "3ec12777796cb85d8fd26a91aa6c478e117a9deb", 8574),
        ("blob", "100644", "5e5fc307354e57ba8b918a0a4665f11c2d151dd7", 9856)),
}

# DEV01 v0.8.5: exact #82 reviewed control merge; original release/hold stays frozen.
DEV01_V085_SOURCE = "a37512079a826468a5f68e25fc3605fb97cfaae6"
DEV01_V085_TREE = "68a1dca20c15b77c91201e18a204314b1dedd129"
DEV01_V085_CONTROL = "41ff8956c8783712a24740aedaf8910d1bd69550"
DEV01_V085_CONTROL_TREE = "5899c712f6b455c66d0f27379775ff31098c7c81"
DEV01_V085_CONTROL_DIFF = {
    ".github/workflows/shared-admission.yml": (
        ("blob", "100644", "db9ac53dc08e4d67c48889f46423afd43e49d514", 11765),
        ("blob", "100644", "8cdc114393210f570ad06fe157f123b339532684", 13842)),
    "scripts/nativeReleaseAdmission.py": (
        ("blob", "100644", "f14162522e6dc7b835f1b5a44ca3ed7da7743a52", 32802),
        ("blob", "100644", "3d593bcf9d922af7fd82012e652c1f26698d3d3d", 39111)),
}

APP01_UPDATE_POINTER_SCHEMA = "vf.shared-publisher.base64-shards-pointer.v1"
APP01_UPDATE_MANIFEST_SCHEMA = "vf.shared-publisher.base64-shards.v1"
APP01_UPDATE_LINE_LENGTH = 128
APP01_UPDATE_LINES_PER_CHUNK = 1000
APP01_UPDATE_MAX_CHUNKS = 256


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def match(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def pos(value):
    return type(value) is int and value > 0


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def unique_pairs(pairs):
    out = {}
    for k, v in pairs:
        need(k not in out, "DUPLICATE_KEY")
        out[k] = v
    return out


def load(raw):
    return json.loads(raw, object_pairs_hook=unique_pairs)


def profile(project):
    need(isinstance(project, str) and project in PROFILES, "TARGET_NOT_ADOPTED")
    name, rid, protocol, patterns = PROFILES[project]
    return "llhzx2018/" + name, rid, protocol, patterns


def names(project, version):
    return {x.format(v=version) for x in profile(project)[3]}


def release_tag(q):
    return ("update-core-php-v" if q["project"] == "SYS02" else "v") + q["version"]


def sys02_module(q):
    return q.get("project") == "SYS02"


SYS02_CONSUMER_STEP = "Existing FIFO physical lock capacity and real isolated DB"
PUBLISHER_VERIFY_STEP = "Read-only verify approved Private originals and owning identity"


def sys02_proofs(q):
    consumer = [x for x in q["proofs"] if x["repo"] == "APP08"]
    verify = [x for x in q["proofs"] if x["repo"] == "SYS03"]
    need(len(consumer) == 1 and consumer[0]["attempt"] == 1 and
         consumer[0]["step"] == SYS02_CONSUMER_STEP, "SYS02_CONSUMER_PROOF")
    history = "resume_issue" in q
    expected_head = q["resume_issue"]["head"] if history else q["control"]
    need((q["action"] == "verify" and not history and len(q["proofs"]) == 1) or
         ((q["action"] == "issue" or history) and len(q["proofs"]) == 2 and len(verify) == 1 and
          verify[0]["attempt"] == 1 and verify[0]["head"] == expected_head and
          verify[0]["step"] == PUBLISHER_VERIFY_STEP), "SYS02_PRIOR_VERIFY")
    return consumer[0]


def file_name(a):
    return a["path"].rsplit("/", 1)[-1]


def assets(q):
    return {file_name(a): a for a in q["assets"]}


def app02_adjacent_merge(q):
    """The ordinary W2 series, distinct from the frozen workflow restoration."""
    v = q.get("version")
    return (q.get("project") == "APP02" and match(r"2\.5\.[1-9][0-9]{0,7}", v)
            and int(v.rsplit(".", 1)[1]) > 132 and q.get("action") in ("verify", "issue")
            and "reviewed_control" not in q and match(HEX, q.get("integrated_source"))
            and q["integrated_source"] != q.get("source") and q.get("integrated_tree") == q.get("tree"))


def app03_adjacent_merge(q):
    v = q.get("version")
    return (q.get("project") == "APP03" and match(r"2\.8\.[1-9][0-9]{0,8}", v)
            and int(v.split(".")[-1]) > 15 and "reviewed_control" not in q
            and match(HEX, q.get("integrated_source")) and q.get("integrated_source") != q.get("source")
            and q.get("integrated_tree") == q.get("tree"))


def app03_owning_parent(q):
    steps = ("Existing FIFO and exact APP03 update acceptance",
             "Retain only independently qualified originals via SYS03 common module")
    found = [x for x in q["proofs"] if x["repo"] == "OWNING" and x["step"] in steps]
    need(len(found) == 2 and {x["step"] for x in found} == set(steps) and
         len({(x["run"], x["head"]) for x in found}) == 1 and
         len({x["job"] for x in found}) == 2 and all(x["attempt"] == 1 for x in found),
         "APP03_OWNING_PROOFS")
    return found[0]["head"]


APP07_CONTROL_FILES = frozenset({
    ".github/workflows/vf-native-heavy.yml",
    "scripts/verify_v014_atomic_qualification.py",
    "tests/test_native_acceptance_control.py",
})
APP07_PRODUCT_STEP = "Existing FIFO physical lock capacity and real isolated DB"
APP07_RETAIN_STEP = "Retain accepted original bytes and verify remote readback"


def app07_controlled(q):
    v = q.get("version")
    return (q.get("project") == "APP07" and match(r"0\.1\.[1-9][0-9]{0,8}", v)
            and int(v.split(".")[-1]) >= 6 and "integrated_source" in q
            and "reviewed_control" not in q and q.get("action") in ("verify", "issue", "resume"))


def app07_exact_main(q):
    # Prospective exact merged-main qualification, no artificial control merge.
    # Historical profiles retain their existing distinct-control contracts.
    return (app07_controlled(q) and int(q["version"].split(".")[-1]) >= 8
            and q.get("integrated_source") == q.get("source")
            and q.get("integrated_tree") == q.get("tree"))


def app07_owning_proofs(q):
    refs = [x for x in q["proofs"] if x["repo"] == "OWNING"]
    need(len(refs) == 2 and {x["step"] for x in refs} == {APP07_PRODUCT_STEP, APP07_RETAIN_STEP}
         and len({x["job"] for x in refs}) == 2 and all(x["attempt"] == 1 for x in refs),
         "APP07_OWNING_PROOFS")
    product = next(x for x in refs if x["step"] == APP07_PRODUCT_STEP)
    retain = next(x for x in refs if x["step"] == APP07_RETAIN_STEP)
    # Historical retention head remains immutable for the independently
    # proved missing-ref recovery; main_identity must verify the full current
    # control history including that exact historical merge and tree.
    need((retain["head"] == q["integrated_source"] or app07_missing_ref_recovery(q, product, retain))
         and (product["run"] == retain["run"]) == (product["head"] == retain["head"])
         and (product["run"] == retain["run"] or product["run"] < retain["run"]),
         "APP07_OWNING_PROOFS")
    if app07_exact_main(q):
        need(product["head"] == retain["head"] == q["source"]
             and product["run"] == retain["run"], "APP07_EXACT_MAIN_PROOFS")
    verify = [x for x in q["proofs"] if x["repo"] == "SYS03" and x["attempt"] == 1
              and x["head"] == (q["resume_issue"]["head"] if "resume_issue" in q else q["control"])
              and x["step"] == "Read-only verify approved Private originals and owning identity"]
    need((q["action"] == "verify" and "resume_issue" not in q and len(q["proofs"]) == 2)
         or ((q["action"] == "issue" or "resume_issue" in q) and len(q["proofs"]) == 3 and len(verify) == 1),
         "APP07_VERIFICATION")
    return [product, retain]


APP102_PRODUCT_STEP = "Build exact version and run native WordPress upgrade"
APP102_RETAIN_STEP = "Retain qualified originals and verify remote bytes"
APP103_PRODUCT_STEP = "Exact source, existing shared package and isolated WordPress diagnostics"



# APP101's first private normal-merge theme release after the independently
# reviewed #449 control addition. This exact two-file transition is not an
# arbitrary workflow allowlist and does not authorize future or historical releases.
APP101_RELEASE = {
    "project":"APP101", "version":"1.35.231",
    "source":"8e770d74214d17d905a1dc6e2feb1100d6fd465c",
    "tree":"2205b033c1c5fa238a996c7e600410798a74c28e",
    "integrated_source":"ad5241da0325edb8fe2caaaceeb92e941ac6f563",
    "integrated_tree":"17a52e607e47fc2851fe38596a9b9d91db3487d6",
    "hold":"c0867c5db511e3344435864d2f5b7f1c13838eeb",
    "hold_tree":"ca60e52a5f4b72149391b4e6caa64b686bb81d15",
}
APP101_PARENT = "81748c76785d262a01c3c02275b35427d9345265"
APP101_CONTROL_TREE = "48491a78078b252278bc3c39d7a6a4017de5e8b9"
APP101_RELEASE_FLOW = ".github/workflows/s01-static-modernization-contract.yml"
APP101_RELEASE_FIXTURE = "tests/app101-release-upgrade.php"
APP101_PRODUCT_STEP = "Exact source, locked build where applicable, isolated WordPress install and CLI checks"
APP101_RETAIN_STEP = "Preserve exact version originals using reviewed public Hold"
APP101_RELEASE_PROOFS = (
    dict(repo="OWNING",run=52132689099,job=161203013248,head=APP101_PARENT,attempt=1,step=APP101_PRODUCT_STEP),
    dict(repo="OWNING",run=52132689099,job=161203467828,head=APP101_PARENT,attempt=1,step=APP101_RETAIN_STEP),
    dict(repo="SYS03",run=52132419993,job=161202153004,head="3b6acfe5e1fe490c787e486cec7e74a49676f2ec",attempt=1,step="Verify exact SHA and run public-safe check"),
)
APP101_RELEASE_ASSETS = {
    "vf-tools-theme_V1.35.231.zip":(2058282,"e6ddc7b6dd3e27ee4cefb0a63ed861ffa87703cbeb5d51ec68bfa2c7cb1e35c7","e8f961cf3b5213fd5863fa7a724dbf9fd45f72af"),
    "RELEASE_PROVENANCE.json":(615,"7668cc00addb04e9fcbbe12a336be6578dabb0289da200b8733ba1524b87b36d","ff31a52a3c4896b2e89be54fac63d874ffbd1027"),
    "SHA256SUMS":(95,"9b0bf6f702f9e27dd8b849f94c0640af4f21b4d07697e9c1178acd46c7d78757","d07fd4be4c4e803a26638d2832770653939917f5"),
}


def app101_release_transition(q):
    return (all(q.get(k)==v for k,v in APP101_RELEASE.items())
            and q.get("action") in ("verify","issue") and "reviewed_control" not in q)


def theme_patch(q):
    # Keep the first exceptional control merge on its exact historical route.
    return (q.get("project") == "APP101" and "integrated_source" in q
            and q["integrated_source"] != q.get("source") and q.get("integrated_tree") == q.get("tree")
            and q.get("action") in ("verify", "issue") and "reviewed_control" not in q
            and match(r"1\.35\.[1-9][0-9]{0,7}", q.get("version"))
            and int(q["version"].split(".")[-1]) > int(APP101_RELEASE["version"].split(".")[-1]))


def theme_prior(q):
    series, patch = q["version"].rsplit(".", 1)
    return series+"."+str(int(patch)-1)


def theme_patch_identity(api, repo, q, source, parent, current):
    need([x.get("sha") for x in source["parents"]] == [parent], "APP101_PRODUCT_PARENTS")
    previous = get(api, repo, "/git/commits/"+parent)
    need(previous["sha"] == parent and match(HEX, previous["tree"]["sha"]), "APP101_PRODUCT_PARENTS")
    base = previous["tree"]["sha"]
    old = tree_inventory(api, repo, base)
    paths = {"VERSION", "CHANGELOG.md", "src/style.css", "src/inc/runtime-constants.php"}
    need({k for k in old.keys() | current.keys() if old.get(k) != current.get(k)} == paths and
         all(old.get(k, ())[:2] == current.get(k, ())[:2] == ("blob","100644") for k in paths),
         "APP101_CONTROL_DIFF")
    need(text_at(api, repo, base, "VERSION")[0].strip() == theme_prior(q) and
         text_at(api, repo, q["tree"], "VERSION")[0].strip() == q["version"], "APP101_RELEASE_IDENTITY")


def app101_release_proofs(q):
    if theme_patch(q):
        wordpress_owning_parent(q)
        extra = [v for v in q["proofs"] if v["repo"] != "OWNING"]
        need((q["action"] == "verify" and not extra) or
             (q["action"] == "issue" and len(extra) == 1 and extra[0]["repo"] == "SYS03"
              and extra[0]["head"] == q["control"] and extra[0]["attempt"] == 1
              and extra[0]["step"] == PUBLISHER_VERIFY_STEP), "APP101_VERIFICATION")
        need(all(a["path"] == "release-inputs/v"+q["version"]+"/"+name
                 for name,a in assets(q).items()), "APP101_ORIGINAL_IDENTITY")
        return
    need(app101_release_transition(q),"APP101_RELEASE_IDENTITY")
    rows=q["proofs"]
    need(all(rows.count(v)==1 for v in APP101_RELEASE_PROOFS),"APP101_OWNING_PROOFS")
    extra=[v for v in rows if v not in APP101_RELEASE_PROOFS]
    need((q["action"]=="verify" and not extra) or
         (q["action"]=="issue" and len(extra)==1 and extra[0]["repo"]=="SYS03"
          and extra[0]["head"]==q["control"] and extra[0]["attempt"]==1
          and extra[0]["step"]=="Read-only verify approved Private originals and owning identity"),
         "APP101_VERIFICATION")
    specs=assets(q)
    need(set(specs)==set(APP101_RELEASE_ASSETS) and all(
        specs[n]==dict(path="release-inputs/v1.35.231/"+n,bytes=v[0],sha256=v[1],blob=v[2])
        for n,v in APP101_RELEASE_ASSETS.items()),"APP101_ORIGINAL_IDENTITY")


def app101_main_identity(api,repo,q,integrated):
    app101_release_proofs(q)
    need(repo==profile("APP101")[0] and [x.get("sha") for x in integrated.get("parents",[])]
         ==[APP101_PARENT,q["source"]],"APP101_PRODUCT_PARENTS")
    commit_tree(api,repo,APP101_PARENT,APP101_CONTROL_TREE)
    cmp=get(api,repo,"/compare/"+q["source"]+"..."+q["integrated_source"])
    need(cmp.get("too_large") is not True and cmp.get("status")=="ahead" and
         cmp.get("behind_by")==0 and cmp.get("merge_base_commit",{}).get("sha")==q["source"],
         "ORIGINAL_SOURCE_NOT_MERGED")
    original=tree_inventory(api,repo,q["tree"])
    final=tree_inventory(api,repo,q["integrated_tree"])
    parent=tree_inventory(api,repo,APP101_CONTROL_TREE)
    changed={k for k in set(original)|set(final) if original.get(k)!=final.get(k)}
    need(changed=={APP101_RELEASE_FLOW,APP101_RELEASE_FIXTURE} and
         APP101_RELEASE_FIXTURE not in original and
         original.get(APP101_RELEASE_FLOW,())[:3]==("blob","100644","13d86a07c76cd573b56ecb48a3bf6ee71612c08d") and
         final.get(APP101_RELEASE_FLOW,())[:3]==("blob","100644","e70948f165e6e0e7cb73a98d1e475a6104556279") and
         final.get(APP101_RELEASE_FIXTURE,())[:3]==("blob","100644","1101d4fd76f9a0e4012871a1f4a8316a2559da0a") and
         all(final[k]==parent.get(k) for k in changed),"APP101_CONTROL_DIFF")


def app101_originals(q,receipt,sums):
    app101_release_proofs(q)
    name="vf-tools-theme_V"+q["version"]+".zip"
    spec=assets(q)[name]
    if theme_patch(q):
        prior = receipt.get("predecessor")
        run = next(x["run"] for x in q["proofs"] if x["repo"] == "OWNING")
        need(isinstance(prior,dict) and prior.get("version")==theme_prior(q)
             and all(pos(prior.get(k)) for k in ("asset_id","release_id","bytes"))
             and match(DIGEST,prior.get("sha256")), "APP101_ORIGINAL_PROVENANCE")
    else:
        run = APP101_RELEASE_PROOFS[0]["run"]
        prior = {"version":"1.35.230","release_id":477998014,"asset_id":864825065,"bytes":2053226,
                 "sha256":"ec0342eae2be21f6383ecfc88d36186dc3695f048f48869412905f924e58d1b7"}
    need(all(receipt.get(k)==q[k] for k in ("version","source","tree")) and
         receipt.get("issued") is False and receipt.get("provider_mode")=="SYNTHETIC_UNISSUED_TARGET" and
         receipt.get("native_acceptance_run")==run and
         receipt.get("asset_name")==name and receipt.get("asset_bytes")==spec["bytes"] and
         receipt.get("asset_sha256")==spec["sha256"] and receipt.get("predecessor")==prior,
         "APP101_ORIGINAL_PROVENANCE")
    need(sums==(spec["sha256"]+"  "+name+"\n").encode("ascii"),"APP101_ORIGINAL_SUMS")


def app101_delivery_structure(api,q,root,repo):
    # Reuse the already reviewed isolated read-only Git transport. Do not
    # execute product code or rebuild. The real retained ZIP is the input to
    # the existing GOV delivery structural gate.
    import tempfile
    from scripts.shared_private_hold import Git
    app101_release_proofs(q)
    need(repo==profile("APP101")[0],"APP101_RELEASE_IDENTITY")
    main_is(api,GOV,q["gov"])
    token=os.environ.get("GH_TOKEN","")
    need(bool(token),"APP101_STRUCTURE_READ")
    with tempfile.TemporaryDirectory(prefix="app101-delivery-",dir=root) as tmp:
        work=Path(tmp)
        git=Git(work,token)
        source_bare=work/"product.git"
        gov_bare=work/"gov.git"
        product=work/"product"
        gov=work/"gov"
        need(git.fetch(source_bare,"https://github.com/"+repo+".git",q["source"])==q["source"] and
             git.run(source_bare,["rev-parse",q["source"]+"^{tree}"]).decode().strip()==q["tree"],
             "APP101_STRUCTURE_SOURCE")
        need(git.fetch(gov_bare,"https://github.com/"+GOV+".git",q["gov"])==q["gov"],
             "APP101_STRUCTURE_GOV")
        git.run(source_bare,["worktree","add","--detach",str(product),q["source"]])
        git.run(gov_bare,["worktree","add","--detach",str(gov),q["gov"]])
        script=gov/"governance/public-authority/tools/task_delivery_contract_lint.py"
        router=gov/"governance/public-authority/VF_PUBLIC_AUTHORITY_APPLICABILITY_ROUTER_V1.0.json"
        need(script.is_file() and not script.is_symlink() and router.is_file() and not router.is_symlink() and
             blob(script.read_bytes())=="9caeae90f77b7b54ed9d2ab07a398c84113048e7" and
             blob(router.read_bytes())=="7b307976ddb9850432a1cf045783e7d277831be7",
             "APP101_STRUCTURE_GOV")
        name="vf-tools-theme_V"+q["version"]+".zip"
        receipt={"schema":"vf.public-authority.task-delivery-check.v1","project":"S01-C01","source":q["source"],
                 "project_authority":{"agents":"AGENTS.md","current":"docs/authority/CURRENT.md",
                     "acceptance":"docs/authority/ACCEPTANCE_MATRIX.md","applicability":"docs/authority/PUBLIC_AUTHORITY_APPLICABILITY.md"},
                 "acceptance_markers":["原生保存、认证、nonce、升级回退及跨owner保护保持","真实 WordPress、独立静态制品"],
                 "required_domains":["INSTALL","UPGRADE","SECURITY","TESTING","DATA_SCHEMA","API_PROVIDER","SEO","OBSERVABILITY","GIT","UA_UI"],
                 "task_capabilities":["full_package","clean_install","update","existing_install_transition","rollback","backup","restore","persistent_user_data","credentials","external_api","candidate","release","source_change","merge","release_source","release_visibility","upgrade_visibility","admin_surface"],
                 "delivery":{"profile":"web_full_zip","entrypoint":"vf-tools-theme/style.css","requires_git":False,
                             "requires_manual_source_copy":False,"artifact":name,"sha256":assets(q)[name]["sha256"]}}
        scope={"category":"N_A","scope_source":q["source"],"scope_tree":q["tree"],
               "scope_ref":("Exact version-only diff from "+wordpress_owning_parent(q) if theme_patch(q) else
                            "#448 exact version-only diff from 526da136fbfbde6a826f24706bcf0034bb93ad28"),
               "reason":"Only version metadata changes; existing independently machine-accepted product scopes remain unchanged."}
        write_private(work/"delivery.json",json.dumps(receipt).encode())
        write_private(work/"scope.json",json.dumps(scope).encode())
        env={"PATH":"/usr/local/bin:/usr/bin:/bin","HOME":str(work),"TMPDIR":str(work),
             "LANG":"C.UTF-8","PYTHONDONTWRITEBYTECODE":"1","GIT_CONFIG_NOSYSTEM":"1",
             "GIT_CONFIG_GLOBAL":"/dev/null","GIT_TERMINAL_PROMPT":"0"}
        result=subprocess.run([sys.executable,"-I","-B",str(script),"--phase","delivery",
             "--receipt",str(work/"delivery.json"),"--project-root",str(product),"--artifact-root",str(root),
             "--public-router",str(router),"--ux-baseline",str(work/"scope.json"),"--owner-ux-status","PENDING"],
             cwd=work,env=env,capture_output=True,timeout=120)
        need(result.returncode==0 and b"CONTRACT_CHECK=STRUCTURAL_PASS" in result.stdout.splitlines()
             and ("EXACT_SOURCE="+q["source"]).encode() in result.stdout.splitlines() and
             ("ARTIFACT_SHA256="+assets(q)[name]["sha256"]).encode() in result.stdout.splitlines(),
             "APP101_DELIVERY_STRUCTURE")
        # Full product and governance worktrees are private transient data.
    need(not work.exists(),"APP101_STRUCTURE_CLEANUP")
    print("APP101_RETAINED_DELIVERY_STRUCTURE=PASS",flush=True)


def app103_successor(q):
    v = q.get("version")
    return (q.get("project") == "APP103"
            and match(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", v)
            and tuple(map(int, v.split("."))) > (1, 25, 106))


def wordpress_regular(q):
    # Existing private normal-merge profile, with each owning native entry's
    # admitted version range. Historical releases and resume remain separate.
    v = q.get("version")
    app102 = (q.get("project") == "APP102"
              and match(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", v)
              and tuple(map(int, v.split("."))) > (1, 21, 1121))
    app103 = app103_successor(q) and match(r"1\.25\.[1-9][0-9]{0,7}", v)
    return ((app102 or app103 or theme_patch(q))
            and "integrated_source" in q and "reviewed_control" not in q
            and q.get("action") in ("verify", "issue"))


def wordpress_owning_parent(q):
    refs = [v for v in q["proofs"] if v["repo"] == "OWNING"]
    product_step = APP103_PRODUCT_STEP if q["project"] == "APP103" else APP102_PRODUCT_STEP
    steps = {APP101_PRODUCT_STEP, APP101_RETAIN_STEP} if theme_patch(q) else {product_step, APP102_RETAIN_STEP}
    need(len(refs) == 2 and {v["step"] for v in refs} == steps and
         len({v["job"] for v in refs}) == 2 and
         len({v["run"] for v in refs}) == len({v["head"] for v in refs}) == 1 and
         all(v["attempt"] == 1 for v in refs), q["project"] + "_OWNING_PROOFS")
    return refs[0]["head"]


def dev03_dual(q):
    return (q.get("project") == "DEV03" and "integrated_source" in q
            and "reviewed_control" not in q and
            q.get("action") in ("verify", "issue", "resume"))


DEV03_WORKFLOW = ".github/workflows/asset-checks.yml"
DEV03_PRODUCT_STEP = "Exact source, package, isolated WordPress install and browser"
DEV03_RETAIN_STEP = "Retain exact DEV03 originals and separate private visual evidence"


def private_draft_profile(q):
    # Reuse existing admitted release profiles, not a per-version Draft ID.
    # Other profiles retain their existing independently reviewed routes.
    return dev01_split_recovery(q) or dev03_dual(q) or app07_controlled(q) or sys02_module(q)


def private_draft_recovery(q):
    return private_draft_profile(q) and "resume_issue" in q


def dev03_proofs(q):
    owning = [v for v in q["proofs"] if v["repo"] == "OWNING"]
    need(len(owning) == 2 and {v["step"] for v in owning} ==
         {DEV03_PRODUCT_STEP, DEV03_RETAIN_STEP} and
         all(v["attempt"] == 1 for v in owning) and
         len({v["run"] for v in owning}) == len({v["job"] for v in owning}) == 2,
         "DEV03_OWNING_PROOFS")
    verify = [v for v in q["proofs"] if v["repo"] == "SYS03" and v["attempt"] == 1
              and v["head"] == (q["resume_issue"]["head"] if "resume_issue" in q else q["control"]) and
              v["step"] == "Read-only verify approved Private originals and owning identity"]
    need((q["action"] == "verify" and "resume_issue" not in q and len(q["proofs"]) == 2) or
         ((q["action"] in ("issue", "resume") or "resume_issue" in q) and len(q["proofs"]) == 3 and len(verify) == 1),
         "DEV03_VERIFICATION")
    return tuple(next(v for v in owning if v["step"] == step)
                 for step in (DEV03_PRODUCT_STEP, DEV03_RETAIN_STEP))


def validate(body, *, private=False):
    need(isinstance(body, str) and body.startswith(PREFIX) and len(body) <= 20000, "REQUEST")
    q = load(body[len(PREFIX):])
    need(isinstance(q, dict), "REQUEST_OBJECT")
    if q.get("action") == "issued-readback":
        from scripts.issued_channel_evidence import ROUTES
        need(not private and set(q) == {"action", "projects", "gov", "control"}
             and all(match(HEX, q[k]) for k in ("gov", "control"))
             and isinstance(q["projects"], list) and 1 <= len(q["projects"]) <= len(ROUTES)
             and all(isinstance(x, str) and x in ROUTES for x in q["projects"])
             and len(set(q["projects"])) == len(q["projects"]), "ISSUED_READBACK_REQUEST")
        return q
    if q.get("action") == "probe":
        need(set(q) == {"action", "projects", "gov", "control"} and
             match(HEX, q["gov"]) and match(HEX, q["control"]) and
             isinstance(q["projects"], list) and 1 <= len(q["projects"]) <= len(PROFILES),
             "PROBE_FIELDS")
        for project in q["projects"]:
            profile(project)
        need(len(set(q["projects"])) == len(q["projects"]), "PROBE_DUPLICATE")
        return q
    if q.get("action") in ("hold-preflight", "preserve") and q.get("project") == "APP06":
        app06_hold_request(q)
        return q
    if q.get("action") in ("hold-preflight", "preserve"):
        need(set(q) == {"action", "project", "version", "source", "tree", "gov",
                       "owning", "control", "run", "job", "stage", "bytes", "sha256"} and
             q["project"] == "APP07" and q["version"] == "0.1.5" and
             all(match(HEX, q[k]) for k in ("source", "tree", "gov", "owning", "control", "stage")) and
             match(DIGEST, q["sha256"]) and all(pos(q[k]) for k in ("run", "job", "bytes")) and
             q["bytes"] <= 25 * 1024 * 1024, "APP07_HOLD_REQUEST")
        return q
    fields = {"action", "project", "version", "source", "tree",
              "hold", "hold_tree", "gov", "owning", "control", "assets", "proofs"}
    dual_fields = fields | {"integrated_source", "integrated_tree"}
    reviewed_fields = dual_fields | {"reviewed_control"}
    resume_fields = fields | {"resume_release_id"}
    private_resume = (private and (set(q) == reviewed_fields | {"resume_release_id"} or
                      (set(q) == dual_fields | {"resume_release_id"} and app03_adjacent_merge(q)))
                      and q.get("project") == "APP03" and q.get("action") == "resume"
                      and pos(q.get("resume_release_id")))
    module_fields = fields | {"consumer_source", "consumer_tree"}
    history_fields = (module_fields if sys02_module(q) else
                      reviewed_fields if dev01_split_recovery(q) else dual_fields)
    history_resume = (private and private_draft_profile(q)
                      and set(q) == history_fields | {"resume_release_id", "resume_issue"}
                      and q.get("action") in ("verify", "resume")
                      and pos(q.get("resume_release_id")))
    if history_resume:
        r = q["resume_issue"]
        need(isinstance(r, dict) and set(r) == {"run", "job", "head"}
             and pos(r["run"]) and pos(r["job"]) and match(HEX, r["head"]), "DEV03_RESUME_FIELDS")
        # Equality is only a request shape. The exact prior issue machine
        # proof below must independently admit a same-control continuation.
    if sys02_module(q):
        need(private and (history_resume or (set(q) == module_fields and q.get("action") in ("verify", "issue"))) and
             all(match(HEX, q[k]) for k in ("consumer_source", "consumer_tree")), "SYS02_PRIVATE_MODULE")
    else:
        need(private_resume or history_resume or set(q) in (fields, dual_fields, reviewed_fields, resume_fields), "REQUEST_FIELDS")
    if private_resume or history_resume:
        need(any(isinstance(v, dict) and v.get("repo") == "SYS03" and v.get("attempt") == 1 and
                 v.get("step") == "Read-only verify approved Private originals and owning identity"
                 for v in q["proofs"]), "RESUME_VERIFICATION")
    elif set(q) == resume_fields:
        # DEV02 and subsequent exact-main APP08 maintenance releases may
        # finish only a named existing Owner draft; never replace a release.
        dev02_resume = q.get("project") == "DEV02" and pos(q.get("resume_release_id"))
        app08_resume = (q.get("project") == "APP08" and pos(q.get("resume_release_id"))
                        and match(r"0\.1\.[1-9][0-9]*", q.get("version"))
                        and int(q["version"].split(".")[-1]) >= 6)
        app07_resume = (q.get("project") == "APP07" and q.get("version") == "0.1.5"
                        and type(q.get("resume_release_id")) is int
                        and q["resume_release_id"] == 480987570)
        need(q.get("action") == "resume" and (dev02_resume or app07_resume or app08_resume), "RESUME_SCOPE")
    else:
        need(q["action"] != "resume", "RESUME_ID_REQUIRED")
    need(q["action"] in ("issue", "verify", "resume"), "ACTION")
    if private_resume or (history_resume and not sys02_module(q)) or set(q) in (dual_fields, reviewed_fields):
        need(all(match(HEX, q[k]) for k in ("integrated_source", "integrated_tree")) and
             (q["integrated_source"] != q["source"] or q["integrated_tree"] != q["tree"]
              or (private and app07_exact_main(q))),
             "INTEGRATED_IDENTITY")
    profile(q["project"])
    need(match(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", q["version"]) and len(q["version"]) <= 32, "VERSION")
    need(all(match(HEX, q[k]) for k in ("source", "tree", "hold", "hold_tree", "gov", "owning", "control")) and q["source"] != q["hold"], "IDENTITY")
    need(isinstance(q["assets"], list) and 1 <= len(q["assets"]) <= 20, "ASSET_COUNT")
    seen, total = set(), 0
    for a in q["assets"]:
        need(isinstance(a, dict) and set(a) == {"path", "blob", "bytes", "sha256"}, "ASSET_FIELDS")
        path = a["path"]
        need(isinstance(path, str) and len(path) <= 180 and
             all(match(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", part) for part in path.split("/")), "ASSET_PATH")
        parent, sep, name = path.rpartition("/")
        allowed_parents = ("release-hold",) if sys02_module(q) else ("private-hold", "release-inputs/v" + q["version"])
        need(sep and parent in allowed_parents, "HOLD_DIRECTORY")
        need(name in names(q["project"], q["version"]) and name not in seen, "ASSET_PROFILE")
        need(match(HEX, a["blob"]) and match(DIGEST, a["sha256"]) and pos(a["bytes"]) and a["bytes"] <= MAX_FILE, "ASSET_IDENTITY")
        seen.add(name)
        total += a["bytes"]
    need(seen == names(q["project"], q["version"]) and total <= MAX_TOTAL, "COMPLETE_ASSETS")
    minimum_proofs = 1 if q["action"] in ("issue", "resume") else 0
    need(isinstance(q["proofs"], list) and minimum_proofs <= len(q["proofs"]) <= 12, "PROOF_COUNT")
    seen = set()
    for p in q["proofs"]:
        need(isinstance(p, dict) and set(p) == {"repo", "run", "job", "head", "attempt", "step"}, "PROOF_FIELDS")
        proof_repos = ("SYS03", "APP08") if sys02_module(q) else ("SYS03", "OWNING")
        need(p["repo"] in proof_repos and all(pos(p[k]) for k in ("run", "job", "attempt")) and
             match(HEX, p["head"]) and isinstance(p["step"], str) and 1 <= len(p["step"]) <= 200 and "\n" not in p["step"], "PROOF_IDENTITY")
        key = (p["repo"], p["run"], p["job"])
        need(key not in seen, "DUPLICATE_PROOF")
        seen.add(key)
    if q["project"] in ("DEV02", "APP08") and q["action"] == "resume":
        need(any(x["repo"] == "SYS03" and x["attempt"] == 1 and
                 x["step"] == "Read-only verify approved Private originals and owning identity"
                 for x in q["proofs"]), "RESUME_VERIFICATION")
    if sys02_module(q):
        sys02_proofs(q)
    if "reviewed_control" in q:
        reviewed_control_request(q)
        if app08_recovery(q):
            need(private, "APP08_RECOVERY_PRIVATE_REQUIRED")
        if dev01_split_recovery(q):
            need(private, "DEV01_RECOVERY_PRIVATE_REQUIRED")
            refs=[p for p in q["proofs"] if p["repo"]=="SYS03" and p["attempt"]==1 and
                  p["step"]=="Read-only verify approved Private originals and owning identity"]
            need((q["action"]=="verify" and not history_resume and not refs)
                 or ((q["action"]=="issue" or history_resume) and len(refs)==1
                     and refs[0]["head"]==(q["resume_issue"]["head"] if history_resume else q["control"])),
                 "DEV01_RECOVERY_VERIFY_REQUIRED")
    if q["project"]=="APP101" and "integrated_source" in q:
        need(private,"APP101_PRIVATE_REQUIRED")
        app101_release_proofs(q)
    if q["project"] == "APP103" and "integrated_source" in q:
        need(wordpress_regular(q), "APP103_NORMAL_MERGE_REQUIRED")
    if wordpress_regular(q):
        need(private, q["project"] + "_PRIVATE_REQUIRED")
        wordpress_owning_parent(q)
    if app07_controlled(q):
        need(private, "APP07_PRIVATE_REQUIRED")
        app07_owning_proofs(q)
    if dev03_dual(q):
        need(private, "DEV03_PRIVATE_REQUIRED")
        need(tuple(map(int, q["version"].split("."))) > (0, 1, 1), "DEV03_VERSION")
        dev03_proofs(q)
    if app02_adjacent_merge(q):
        need(private, "APP02_PRIVATE_REQUIRED")
        # The ordinary issue job already verifies the exact originals before any write.
        # That step alone cannot substitute for the Owner-selected machine evidence.
        need(all(v["head"] in (q["source"], q["integrated_source"])
                 for v in q["proofs"] if v["repo"] == "OWNING"), "APP02_ACCEPTANCE_HEAD")
        need(q["action"] == "verify" or any(v["step"] != PUBLISHER_VERIFY_STEP
             for v in q["proofs"]), "APP02_ACCEPTANCE_REQUIRED")
    if app03_adjacent_merge(q):
        need(private, "APP03_PRIVATE_REQUIRED")
        app03_owning_parent(q)
        need(q["action"] == "verify" or any(x["repo"] == "SYS03" and x["attempt"] == 1 and
             x["step"] == "Read-only verify approved Private originals and owning identity"
             for x in q["proofs"]), "APP03_VERIFICATION")
    return q


# APP08 v0.1.7: a new, independently admitted original-only retention after
# a missing reservation stopped the original writer before any push.
# Private request supplies all identities; this is not failed-Run success.
APP08_RECOVERY_FILES = frozenset({
    ".github/workflows/vf-native-heavy.yml",
    "tests/guards/test_source_contract.py",
})
APP08_RECOVERY_PRODUCT = "Existing FIFO physical lock capacity and real isolated DB"
APP08_RECOVERY_CONTROL = "Existing FIFO light admission and canonical product admission"
APP08_RECOVERY_RETAIN = "Retain accepted original bytes and verify remote readback"
APP08_RECOVERY_JOB = "retained-v017-recovered-originals"
APP08_RECOVERY_WORKFLOW = ".github/workflows/vf-native-heavy.yml"


def app08_recovery(q):
    return q.get("project") == "APP08" and "reviewed_control" in q


def app08_recovery_request(q):
    r = q.get("reviewed_control")
    need(q.get("version") == "0.1.7" and q.get("action") in ("verify", "issue")
         and isinstance(r, dict) and set(r) == {"pr", "source", "tree", "merge", "run", "job", "original_pr", "failed_hold"}
         and all(pos(r[k]) for k in ("pr", "run", "job", "original_pr", "failed_hold"))
         and r["pr"] != r["original_pr"]
         and all(match(HEX, r[k]) for k in ("source", "tree", "merge"))
         and r["merge"] == q.get("integrated_source") and r["tree"] == q.get("integrated_tree")
         and len({q["source"], r["source"], r["merge"]}) == 3 and q["tree"] != r["tree"],
         "APP08_RECOVERY_REQUEST")
    owning = [x for x in q["proofs"] if x["repo"] == "OWNING"]
    need(len(owning) == 3 and {x["step"] for x in owning} ==
         {APP08_RECOVERY_PRODUCT, APP08_RECOVERY_CONTROL, APP08_RECOVERY_RETAIN}
         and all(x["attempt"] == 1 for x in owning) and len({x["run"] for x in owning}) == 3
         and len({r["failed_hold"], *(x["job"] for x in owning)}) == 4, "APP08_RECOVERY_PROOFS")
    product, control, retain = (next(x for x in owning if x["step"] == s)
                                 for s in (APP08_RECOVERY_PRODUCT, APP08_RECOVERY_CONTROL, APP08_RECOVERY_RETAIN))
    need(product["head"] == control["head"] == q["source"] and retain["head"] == r["merge"]
         and control["run"] == r["run"] and control["job"] == r["job"]
         and product["run"] < control["run"] < retain["run"], "APP08_RECOVERY_PROOFS")
    verify = [x for x in q["proofs"] if x["repo"] == "SYS03" and x["attempt"] == 1
              and x["head"] == q["control"] and x["step"] == "Read-only verify approved Private originals and owning identity"]
    need((q["action"] == "verify" and len(q["proofs"]) == 3)
         or (q["action"] == "issue" and len(q["proofs"]) == 4 and len(verify) == 1),
         "APP08_RECOVERY_VERIFY")
    need(all(x["path"] == "release-inputs/v"+q["version"]+"/"+file_name(x) for x in q["assets"]),
         "APP08_RECOVERY_ASSET_SCOPE")
    return r, product, control, retain


def app08_recovery_identity(api, repo, q, original, integrated, changed):
    r, _, _, _ = app08_recovery_request(q)
    need(repo == profile("APP08")[0] and set(changed) == APP08_RECOVERY_FILES
         and set(original) == set(integrated)
         and all(original[n][:2] == integrated[n][:2] == ("blob", "100644") for n in changed),
         "APP08_RECOVERY_CONTROL_DIFF")
    history = reviewed_control_history(api, repo, q["source"], q["tree"], r["merge"], r["tree"],
                                       r["pr"], original, integrated, latest_head=r["source"])
    need(history == [dict(pr=r["pr"], source=r["source"], tree=r["tree"], merge=r["merge"])],
         "APP08_RECOVERY_CONTROL_HISTORY")
    pr = get(api, repo, "/pulls/"+str(r["original_pr"]))
    need(pr.get("number") == r["original_pr"] and pr.get("merged") is True and pr.get("state") == "closed"
         and pr.get("merge_commit_sha") == q["source"] and owner(pr.get("user", {}))
         and owner(pr.get("merged_by", {})) and pr.get("base", {}).get("ref") == "main"
         and all(pr.get(k, {}).get("repo", {}).get("id") == profile("APP08")[1]
                 and pr[k]["repo"].get("private") is True for k in ("head", "base")),
         "APP08_RECOVERY_ORIGINAL_PR")


def app08_log_lines(raw, job):
    need(type(raw) is bytes and 0 < len(raw) <= 64*1024*1024, "APP08_RECOVERY_LOG")
    lines = []
    for line in raw.decode("utf-8", errors="replace").splitlines():
        m = re.fullmatch(r"(?:"+re.escape(job)+r"\t[^\t]+\t)?\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z (.*)", line)
        # Script echoes use ANSI SGR; only actual uncolored emitted records
        # or actual traceback frames count. Never emit raw private logs.
        if m and "\x1b" not in m.group(1):
            lines.append(m.group(1))
    return lines



# APP102 v1.21.1123: shared read-only evidence for the original-only
# retention continuation. This proves the old native outcome and the exact
# pre-write failure, not current admission, spool availability or a release.
# Both the owning retention job and Publisher may consume the same witness.
APP102_ORIGINAL_RECOVERY_VERSION = "1.21.1123"
APP102_ORIGINAL_RECOVERY_FLOW = ".github/workflows/app102-native-acceptance.yml"


def app102_original_recovery_witness(*, source, tree, version, base, run_id,
                                    native_id, failed_id, digest, run, jobs,
                                    native_raw, failed_raw):
    reason = "APP102_ORIGINAL_RECOVERY"
    need(version == APP102_ORIGINAL_RECOVERY_VERSION and
         all(match(HEX, v) for v in (source, tree, base)) and
         match(DIGEST, digest) and all(pos(v) for v in (run_id, native_id, failed_id)) and
         native_id != failed_id, reason + "_IDENTITY")
    repo, rid, _, _ = profile("APP102")
    need(run.get("id") == run_id and run.get("repository", {}).get("id") == rid and
         run.get("head_sha") == base and run.get("head_branch") == "main" and
         run.get("path", "").split("@")[0] == APP102_ORIGINAL_RECOVERY_FLOW and
         run.get("event") == "issue_comment" and run.get("run_attempt") == 1 and
         run.get("status") == "completed" and run.get("conclusion") == "failure" and
         owner(run.get("actor", {})) and owner(run.get("triggering_actor", {})),
         reason + "_RUN")
    rows = jobs.get("jobs", [])
    need(jobs.get("total_count") == len(rows) == 3 and
         {j.get("name") for j in rows} == {"native", "retain", "joint-business"} and
         all(j.get("run_id") == run_id and j.get("status") == "completed" for j in rows),
         reason + "_JOBS")
    def job(name, jid, outcome, required, failure=None):
        found = [j for j in rows if j.get("name") == name and j.get("id") == jid]
        need(len(found) == 1 and found[0].get("conclusion") == outcome and
             found[0].get("runner_name") == "VF-S01-C02-HyperV", reason + "_JOBS")
        steps = found[0].get("steps", [])
        # Checkout names can repeat; required named stages must not.
        need(all(sum(s.get("name") == n and s.get("conclusion") == "success"
                     for s in steps) == 1 for n in required) and
             [s.get("name") for s in steps if s.get("conclusion") not in
              ("success", "skipped")] == ([] if failure is None else [failure]) and
             (failure is None or sum(s.get("name") == failure and
              s.get("conclusion") == "failure" for s in steps) == 1),
             reason + "_STEPS")
    job("native", native_id, "success", ("Admit exact same-repository Owner request",
        "Verify exact issued predecessor original",
        "Build exact version and run native WordPress upgrade",
        "Always clean this admitted checkout"))
    job("retain", failed_id, "failure", ("Reserve run-owned Hold workspace",
        "Read pinned shared Hold transport", "Prepare existing or verified public GitHub CLI",
        "Clean only retention control workspace"),
        "Retain qualified originals and verify remote bytes")
    skipped = next(j for j in rows if j.get("name") == "joint-business")
    need(skipped.get("conclusion") == "skipped" and not skipped.get("runner_name")
         and not skipped.get("runner_id") and not skipped.get("steps"), reason + "_JOBS")
    native = app08_log_lines(native_raw, "native")
    marker = ("APP102_VERSION_UPGRADE=PASS;SOURCE="+source+";TREE="+tree+
              ";VERSION="+version+";PACKAGE_SHA256="+digest+
              ";PROVIDER=SYNTHETIC_UNISSUED_TARGET")
    need([x for x in native if x.startswith("APP102_VERSION_UPGRADE=")] == [marker] and
         all(native.count(x) == 1 for x in ("APP102_TESTED_ORIGINALS_LOCAL=RETAINED",
             "APP102_ORIGINAL_SPOOL=READY", "APP102_NATIVE_CLEANUP=PASS")) and
         native.index("APP102_TESTED_ORIGINALS_LOCAL=RETAINED") < native.index(marker) <
         native.index("APP102_ORIGINAL_SPOOL=READY") < native.index("APP102_NATIVE_CLEANUP=PASS"),
         reason + "_NATIVE")
    failed = app08_log_lines(failed_raw, "retain")
    # Actual historical transport emitted a framed 404 and the original
    # hold call stack; do not infer a missing ref from an arbitrary 404.
    denials = [x for x in failed if x.startswith("SHARED_PUBLISHER_API_DENIAL=")]
    prefix = ("SHARED_PUBLISHER_API_DENIAL=METHOD=GET;ENDPOINT=repos/"+repo+
              "/:redacted;HTTP=404;HTTP_SOURCE=RESPONSE_FRAME;REASON=UNCLASSIFIED;")
    need(len(denials) == 1 and denials[0].startswith(prefix), reason + "_PREWRITE")
    frames = [(i, re.search(r'/scripts/shared_private_hold[.]py", line ([0-9]+), in (retain|check_reserved|checked_ref)q, old_jobs, control_jobs, new_jobs, product_raw, failed_raw, control_raw, retain_raw):
    r, product, control, retain = app08_recovery_request(q)
    def exact_job(rows, name, jid, conclusion, required):
        found = [j for j in rows if j.get("id") == jid and j.get("name") == name
                 and j.get("status") == "completed" and j.get("conclusion") == conclusion
                 and j.get("runner_name") == "VF-P02-HyperV"]
        need(len(found) == 1, "APP08_RECOVERY_JOBS")
        steps = {x["name"]:x["conclusion"] for x in found[0].get("steps", [])}
        need(all(steps.get(n) == "success" for n in required), "APP08_RECOVERY_STEPS")
        need({n for n,c in steps.items() if c in ("failure","cancelled","timed_out")} ==
             ({APP08_RECOVERY_RETAIN} if conclusion == "failure" else set()),
             "APP08_RECOVERY_STEPS")
        return steps
    def skipped(rows, used, names):
        rest = [j for j in rows if j.get("id") not in used]
        need(len(rest) == len(names) and {j.get("name") for j in rest} == set(names)
             and all(j.get("status") == "completed" and j.get("conclusion") == "skipped"
                     and not j.get("runner_name") and not j.get("runner_id") and not j.get("steps") for j in rest),
             "APP08_RECOVERY_JOBS")
    need(len(old_jobs) == 4 and len(control_jobs) == 1 and len(new_jobs) == 5, "APP08_RECOVERY_JOBS")
    exact_job(old_jobs,"native-heavy",product["job"],"success",(
        "Trusted Owner event and exact request identity","Verify live same-repository Owner PR identity",
        "Exact native Git checkout (no external Action download)",APP08_RECOVERY_PRODUCT,"Always erase only admitted checkout"))
    failed_steps=exact_job(old_jobs,"retained-maintenance-originals",r["failed_hold"],"failure",(
        "Reserve run-owned Hold workspace","Read pinned shared Hold transport","Clean only run-owned shared checkout"))
    need(failed_steps.get(APP08_RECOVERY_RETAIN) == "failure", "APP08_RECOVERY_STEPS")
    skipped(old_jobs,{product["job"],r["failed_hold"]},("retained-v015-originals","retained-private-ux-evidence"))
    exact_job(control_jobs,"bootstrap",control["job"],"success",(
        "Trusted exact native request and fresh workspace",APP08_RECOVERY_CONTROL,"Always erase only admitted checkout"))
    exact_job(new_jobs,APP08_RECOVERY_JOB,retain["job"],"success",(
        "Reserve run-owned Hold workspace","Read pinned shared Hold transport",APP08_RECOVERY_RETAIN,"Clean only run-owned shared checkout"))
    skipped(new_jobs,{retain["job"]},("native-heavy","retained-v015-originals","retained-private-ux-evidence","retained-maintenance-originals"))
    ledger={file_name(a):{k:a[k] for k in ("bytes","sha256","blob")} for a in q["assets"]}
    pl=app08_log_lines(product_raw,"native-heavy")
    observed=[load(x.split("=",1)[1]) for x in pl if x.startswith("P12_MAINTENANCE_ORIGINALS=")]
    need(observed == [dict(project="APP08",version=q["version"],source=q["source"],tree=q["tree"],
                           run_id=product["run"],pr=r["original_pr"],assets=ledger)]
         and pl.count("P12_MAINTENANCE_PACKAGE_AND_UPGRADE=PASS")==1
         and pl.count("VF_NATIVE_WORKSPACE_CLEANUP=PASS")==1, "APP08_RECOVERY_ORIGINAL_LEDGER")
    fl=app08_log_lines(failed_raw,"retained-maintenance-originals")
    # The one earlier failure was before the writer's push, in the existing
    # reserved-ref check. A generic HTTP 404 or a failed push is insufficient.
    trace=[(i,re.search(r'shared_private_hold[.]py", line [0-9]+, in (retain|check_reserved|checked_ref)$',v))
           for i,v in enumerate(fl)]
    seq=[(i,m.group(1)) for i,m in trace if m]
    http=[i for i,v in enumerate(fl) if v=="urllib.error.HTTPError: HTTP Error 404: Not Found"]
    need(any(a<b<c<d for a,x in seq for b,y in seq for c,z in seq for d in http
             if (x,y,z)==("retain","check_reserved","checked_ref"))
         and fl.count("P12_MAINTENANCE_HOLD_WORKSPACE_CLEANUP=PASS")==1
         and not any(v.startswith(("P12_MAINTENANCE_HOLD=PASS","P12_MAINTENANCE_REMOTE_ORIGINALS=")) for v in fl),
         "APP08_RECOVERY_MISSING_REF")
    cl=app08_log_lines(control_raw,"bootstrap")
    need(all(cl.count(x)==1 for x in ("VF_NATIVE_SOURCE="+r["source"],"VF_NATIVE_TREE="+r["tree"],
             "VF_NATIVE_P02_PRODUCT_SOURCE_GUARDS=PASS","VF_NATIVE_LIGHT_WORKSPACE_CLEANUP=PASS")),
         "APP08_RECOVERY_CONTROL_PROOF")
    rl=app08_log_lines(retain_raw,APP08_RECOVERY_JOB)
    expected=("P12_V017_RECOVERY_SPOOL=PASS;ORIGIN="+str(product["run"])+";ASSETS=7",
              "P12_V017_RECOVERY_PREFLIGHT=PASS",
              "P12_V017_RECOVERY_HOLD=PASS;ORIGIN_JOB="+str(product["job"])+";FAILED_HOLD="+str(r["failed_hold"]),
              "P12_MAINTENANCE_HOLD_WORKSPACE_CLEANUP=PASS")
    need(all(rl.count(x)==1 for x in expected), "APP08_RECOVERY_RETAIN_PROOF")
    remote=[load(x.split("=",1)[1]) for x in rl if x.startswith("P12_MAINTENANCE_REMOTE_ORIGINALS=")]
    need(remote == [dict(source=q["source"],tree=q["tree"],hold=q["hold"],hold_tree=q["hold_tree"],
                         repository=profile("APP08")[0],repository_id=profile("APP08")[1],
                         ref="refs/heads/private-hold/app08-v"+q["version"],assets=sorted(q["assets"],key=lambda a:a["path"]))],
         "APP08_RECOVERY_REMOTE_ORIGINALS")


def app08_recovery_originals(q, machine, provenance, sums):
    _, product, _, _ = app08_recovery_request(q)
    zip_specs={file_name(a):{k:a[k] for k in ("blob","bytes","sha256")}
               for a in q["assets"] if file_name(a).endswith(".zip")}
    identity=dict(project="APP08",version=q["version"],source=q["source"],tree=q["tree"],run_id=product["run"])
    phases=["P12_MAINTENANCE_"+v for v in ("FULL_BUILD","ATOMIC_BUILD","OLD_INSTALL","SEED","VERIFY_OLD",
              "FAIL_ROLLBACK","VERIFY_OLD","UPGRADE","VERIFY_NEW","UPGRADED_LOGIN","NEW_INSTALL")]
    need(isinstance(machine,dict) and all(machine.get(k)==v for k,v in identity.items())
         and machine.get("schema")=="vf.app08.maintenance.machine/1" and machine.get("status")=="PASS"
         and machine.get("phases")==phases and machine.get("assets")==zip_specs
         and isinstance(machine.get("predecessor"),dict) and machine["predecessor"].get("old_version")=="0.1.6"
         and all(pos(machine["predecessor"].get(k)) for k in ("old_release","old_asset","old_bytes"))
         and match(DIGEST,machine["predecessor"].get("old_sha")) and match(HEX,machine["predecessor"].get("old_source")),
         "APP08_RECOVERY_MACHINE_RECEIPT")
    need(provenance==dict(**identity,schema="vf.app08.release.provenance/1",formal_release=False,migration="NONE",originals=zip_specs),
         "APP08_RECOVERY_PROVENANCE")
    need(sums=="".join(a["sha256"]+"  "+n+"\n" for n,a in sorted(zip_specs.items())).encode(),
         "APP08_RECOVERY_SUMS")


def reviewed_control_request(q):
    if app08_recovery(q):
        return app08_recovery_request(q)
    if q.get("project") == "DEV01":
        return dev01_reviewed_control_request(q)
    r = q.get("reviewed_control")
    need(q.get("project") == "APP03" and (q.get("action") in ("verify", "issue") or
         (q.get("action") == "resume" and pos(q.get("resume_release_id")))) and
         isinstance(r, dict) and set(r) == {"pr", "source", "tree", "merge", "run", "job"} and
         all(pos(r[k]) for k in ("pr", "run", "job")) and
         all(match(HEX, r[k]) for k in ("source", "tree", "merge")) and
         all(match(HEX, q.get(k)) for k in ("integrated_source", "integrated_tree")) and
         len({r["source"], r["merge"], q["source"], q["integrated_source"]}) == 4,
         "REVIEWED_CONTROL_REQUEST")
    proofs = [p for p in q.get("proofs", []) if p.get("repo") == "SYS03" and
              p.get("run") == r["run"] and p.get("job") == r["job"] and
              p.get("attempt") == 1 and p.get("step") == APP03_CONTROL_STEP]
    need(len(proofs) == 1, "REVIEWED_CONTROL_PROOF_REQUIRED")
    return r, proofs[0]


def dev01_split_recovery(q):
    r = q.get("reviewed_control")
    return q.get("project") == "DEV01" and isinstance(r, dict) and "original" in r


def dev01_reviewed_control_request(q):
    """Post-product normal control merge using the existing reviewed-control request."""
    r = q.get("reviewed_control")
    fields = {"pr", "source", "tree", "merge", "run", "job"}
    if dev01_split_recovery(q): fields.add("original")
    if dev01_separate_retention(q): fields.add("retention_recovery")
    need(q.get("project") == "DEV01" and (q.get("action") in ("verify", "issue")
         or (q.get("action") == "resume" and private_draft_recovery(q)))
         and q.get("source") == DEV01_V085_SOURCE and q.get("tree") == DEV01_V085_TREE
         and q.get("version") == "0.8.5"
         and isinstance(r, dict) and set(r) == fields
         and all(pos(r[k]) for k in ("pr", "run", "job"))
         and all(match(HEX, r[k]) for k in ("source", "tree", "merge"))
         and r["merge"] == q.get("integrated_source") and r["tree"] == q.get("integrated_tree")
         and len({q["source"], r["source"], r["merge"]}) == 3,
         "REVIEWED_CONTROL_REQUEST")
    if dev01_split_recovery(q):
        old = r["original"]
        need(isinstance(old, dict) and set(old) == {"run","head","preflight_job","package_job"}
             and all(pos(old[k]) for k in ("run","preflight_job","package_job"))
             and match(HEX,old["head"]) and old["head"] not in (q["source"],r["merge"])
             and old["run"] != r["run"] and len({old["preflight_job"],old["package_job"],r["job"]})==3,
             "DEV01_RECOVERY_ORIGIN")
        if dev01_separate_retention(q):
            dev01_separate_retention_refs(q, r, old)
    proofs = [p for p in q.get("proofs", []) if p.get("repo") == "OWNING"
              and p.get("run") == r["run"] and p.get("job") == r["job"]
              and p.get("head") == r["merge"] and p.get("attempt") == 1
              and p.get("step") == ("DEV01 bounded retain" if dev01_separate_retention(q) else
                                     "DEV01 bounded package" if dev01_split_recovery(q) else "DEV01 bounded preflight")]
    need(len(proofs) == 1, "REVIEWED_CONTROL_PROOF_REQUIRED")
    return r, proofs[0]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None



def api_response_frame(raw):
    """Split gh api --include headers from bytes without logging response bodies."""
    headers, status, cursor = {}, "UNKNOWN", 0
    for _ in range(4):  # bounded interim HTTP responses
        if not raw[cursor:].startswith(b"HTTP/"):
            break
        chunk = raw[cursor:cursor + 32768]
        endings = [(chunk.find(sep), sep) for sep in (b"\r\n\r\n", b"\n\n")]
        endings = [(at, sep) for at, sep in endings if at >= 0]
        need(bool(endings), "API_HEADER_FRAME")
        at, sep = min(endings, key=lambda item: item[0])
        lines = chunk[:at].splitlines()
        head = re.fullmatch(rb"HTTP/[0-9.]+ ([1-5][0-9]{2})(?: [ -~]{0,96})?", lines[0])
        need(head is not None, "API_STATUS_LINE")
        status = head.group(1).decode("ascii")
        headers = {}
        for line in lines[1:]:
            key, delim, value = line.partition(b":")
            if delim:
                headers[key.strip().lower()] = value.strip()
        cursor += at + len(sep)
    return status, headers, raw[cursor:]


def api_denial_endpoint(path):
    """Only predetermined repository and endpoint shapes; no query/private IDs."""
    route = path.partition("?")[0]
    registered = {REPO, GOV} | {"llhzx2018/" + row[0] for row in PROFILES.values()}
    for repo in registered:
        prefix = "repos/" + repo
        if route != prefix and not route.startswith(prefix + "/"):
            continue
        suffix = route[len(prefix):]
        if suffix in ("", "/releases", "/git/refs", "/git/ref/heads/main", "/branches/main"):
            return prefix + suffix
        for shape, template in (
                (r"/releases/[0-9]+", "/releases/:redacted"),
                (r"/releases/[0-9]+/assets", "/releases/:redacted/assets"),
                (r"/releases/assets/[0-9]+", "/releases/assets/:redacted"),
                (r"/releases/tags/[A-Za-z0-9_.-]+", "/releases/tags/:redacted"),
                (r"/git/ref/tags/[A-Za-z0-9_.-]+", "/git/ref/tags/:redacted"),
                (r"/git/commits/[0-9a-f]{40}", "/git/commits/:redacted"),
                (r"/actions/jobs/[0-9]+/logs", "/actions/jobs/:redacted/logs")):
            if re.fullmatch(shape, suffix):
                return prefix + template
        return prefix + "/:redacted"
    return "REDACTED"


def api_denial_reason(stderr, body=b"", *, status=None):
    """Use only reported error messages, never arbitrary response fields."""
    messages = []
    if len(body) <= 8192:
        try:
            obj = load(body)
            if isinstance(obj, dict) and isinstance(obj.get("message"), str):
                messages.append(obj["message"].lower())
        except (ValueError, UnicodeError):
            pass
    # gh emits the GitHub message on a single prefixed error line. Ignore
    # unrelated captured stderr such as warnings or request data.
    for pattern, status_first in (
            (rb"^gh: ([^\r\n]{1,2048}) \(HTTP ([1-5][0-9]{2})\)\r?$", False),
            (rb"^(?:gh: )?HTTP ([1-5][0-9]{2}): ([^\r\n]{1,2048})\r?$", True)):
        for first, second in re.findall(pattern, stderr[:8192], re.MULTILINE):
            reported, msg = (first, second) if status_first else (second, first)
            if status is None or reported.decode("ascii") == status:
                messages.append(msg.decode("utf-8", errors="replace").lower())
    reasons = set()
    for phrase, reason in (
        ("resource not accessible by personal access token", "PAT_PERMISSION_DENIED"),
        ("resource not accessible by integration", "INTEGRATION_PERMISSION_DENIED"),
        ("workflow scope", "WORKFLOW_SCOPE_REQUIRED"),
        ("secondary rate limit", "SECONDARY_RATE_LIMIT"),
        ("abuse detection", "SECONDARY_RATE_LIMIT"),
        ("api rate limit exceeded", "PRIMARY_RATE_LIMIT"),
        ("saml enforcement", "SSO_AUTHORIZATION_REQUIRED"),
        ("must have admin rights", "ADMIN_PERMISSION_REQUIRED"),
        ("repository rule", "REPOSITORY_RULE_DENIED"),
        ("bad credentials", "INVALID_CREDENTIAL"),
        ("your account is suspended", "PLATFORM_SECURITY_DENIED"),
        ("your account has been suspended", "PLATFORM_SECURITY_DENIED"),
        ("your account has been flagged", "PLATFORM_SECURITY_DENIED"),
    ):
        if any(phrase in msg for msg in messages):
            reasons.add(reason)
    if not reasons and any("rate limit exceeded" in msg for msg in messages):
        reasons.add("RATE_LIMIT")
    # An ambiguous or generic denial must stay unknown. These categories
    # describe the failed operation and do not confer recovery eligibility.
    return next(iter(reasons)) if len(reasons) == 1 else "UNCLASSIFIED"


def api_safe_header(headers, key, pattern):
    value = headers.get(key.encode("ascii"), b"")
    return value.decode("ascii") if re.fullmatch(pattern, value) else "UNAVAILABLE"


def api_permissions_header(headers):
    permission = rb"(?:contents|workflows|actions|metadata|administration|issues|pull_requests|checks|deployments|statuses|packages|pages)=(?:read|write)"
    value = api_safe_header(headers, "x-accepted-github-permissions",
                            permission + rb"(?:[,;] ?" + permission + rb"){0,24}")
    # GitHub separates alternative permission sets with a semicolon. Keep
    # that distinction without injecting the receipt's field separator.
    return value.replace(";", "|")


PRIVATE_DENIAL_RECEIPTS = ContextVar("private_denial_receipts", default=None)


def api_denial_receipt(method, path, code, stderr, headers, body=b"", *, status_source="CLI_REPORTED"):
    """Public-safe metadata only: no token, request/response body, URL query or ZIP."""
    safe_method = method if method in ("GET", "POST", "PATCH", "PUT", "DELETE") else "OTHER"
    fields = (
        ("METHOD", safe_method),
        ("ENDPOINT", api_denial_endpoint(path)),
        ("HTTP", code if re.fullmatch(r"[1-5][0-9]{2}", code) else "UNKNOWN"),
        ("HTTP_SOURCE", status_source if status_source in ("RESPONSE_FRAME", "HTTP_RESPONSE", "CLI_REPORTED") else "UNKNOWN"),
        ("REASON", api_denial_reason(stderr, body, status=code)),
        ("REQUEST_ID", api_safe_header(headers, "x-github-request-id", rb"[A-Za-z0-9:-]{1,90}")),
        ("ACCEPTED_PERMISSIONS", api_permissions_header(headers)),
        ("RATE_REMAINING", api_safe_header(headers, "x-ratelimit-remaining", rb"[0-9]{1,12}")),
        ("RATE_RESET", api_safe_header(headers, "x-ratelimit-reset", rb"[0-9]{1,16}")),
        ("RETRY_AFTER", api_safe_header(headers, "retry-after", rb"[0-9]{1,10}")),
    )
    receipt = "SHARED_PUBLISHER_API_DENIAL=" + ";".join(key + "=" + val for key, val in fields)
    private_receipts = PRIVATE_DENIAL_RECEIPTS.get()
    if private_receipts is None:
        print(receipt, flush=True)
    else:
        private_receipts.append(receipt)


class API:
    def call(self, path, method="GET", data=None, missing=False, binary=False, history_run=None):
        if history_run is not None:
            # Choose the existing exact-attempt CLI reader before any request.
            # The caller has checked live Run/Job/attempt ownership and outcome.
            repo = profile("DEV01")[0]
            match_job = re.fullmatch(re.escape("repos/" + repo) + r"/actions/jobs/([1-9][0-9]*)/logs", path)
            need(method == "GET" and data is None and binary and not missing and
                 pos(history_run) and match_job is not None, "DEV01_HISTORY_SCOPE")
            return exact_history_log(repo, history_run, int(match_job[1]))
        args = ["gh", "api", "--hostname", "github.com", path, "-X", method, "--include"]
        # Job-log downloads return text via a redirect; their API media
        # type is JSON, unlike release-asset downloads. Keep the byte
        # response independent of the negotiated REST representation.
        job_log = (binary and method == "GET" and data is None and
                   re.fullmatch(r"repos/llhzx2018/[^/]+/actions/jobs/[1-9][0-9]*/logs", path) is not None)
        if binary:
            args += ["-H", "Accept: application/vnd.github+json" if job_log else
                     "Accept: application/octet-stream"]
        if data is not None:
            args += ["--input", "-"]
        env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "TMPDIR", "GH_TOKEN") if k in os.environ}
        env.update(GH_PROMPT_DISABLED="1", GH_HOST="github.com")
        need(bool(env.get("GH_TOKEN")), "CREDENTIAL_MISSING")
        p = subprocess.run(args, input=None if data is None else json.dumps(data).encode(),
                           env=env, capture_output=True, timeout=180)
        frame_code, headers, body = api_response_frame(p.stdout)
        # A successful CLI exit cannot override an explicit non-success
        # HTTP frame. Only a framed 404 may satisfy a missing-object read;
        # an unframed CLI message is not proof of absence.
        framed_failure = frame_code != "UNKNOWN" and not re.fullmatch(r"2[0-9]{2}", frame_code)
        if p.returncode or framed_failure:
            code, _ = pages.command_failure(p.stderr)
            if frame_code != "UNKNOWN":
                code = frame_code
            if missing and method == "GET" and frame_code == "404" and p.returncode:
                return None
            api_denial_receipt(method, path, code, p.stderr, headers, body,
                               status_source="RESPONSE_FRAME" if frame_code != "UNKNOWN" else "CLI_REPORTED")
            if re.fullmatch(r"2[0-9]{2}", code):
                raise ValueError("API_CLI_HTTP_2XX_NONZERO")
            if re.fullmatch(r"3[0-9]{2}", code):
                if p.returncode:
                    raise ValueError("API_CLI_HTTP_REDIRECT_NONZERO")
                raise ValueError("API_HTTP_" + code)
            if code == "415" and job_log:
                # A fixed category is safe even in private-ticket output.
                # Do not retry, switch transport, or expose raw response data.
                raise ValueError("API_HTTP_415_JOB_LOG_MEDIA")
            raise ValueError("API_HTTP_" + code)
        return body if binary else load(body)

    def upload(self, repo, rid, name, raw):
        need(pos(rid), "RELEASE_ID")
        url = "https://uploads.github.com/repos/" + repo + "/releases/" + str(rid) + "/assets?name=" + urllib.parse.quote(name, safe="")
        req = urllib.request.Request(url, data=raw, method="POST", headers={
            "Authorization": "Bearer " + os.environ["GH_TOKEN"], "Accept": "application/vnd.github+json",
            "Content-Type": "application/octet-stream", "X-GitHub-Api-Version": "2022-11-28"})
        try:
            with urllib.request.build_opener(NoRedirect()).open(req, timeout=180) as r:
                return load(r.read(1024 * 1024))
        except urllib.error.HTTPError as e:
            # Capture only this response. Never retry an upload to diagnose
            # a denial, and never print its URL, asset name or body.
            headers = {k.lower().encode("ascii"): v.encode("ascii", errors="replace")
                       for k, v in (e.headers.items() if e.headers else ())}
            try:
                body = e.read(8193)
            except OSError:
                body = b""
            finally:
                e.close()
            api_denial_receipt("POST", "repos/" + repo + "/releases/" + str(rid) + "/assets",
                               str(e.code), b"", headers, body, status_source="HTTP_RESPONSE")
            raise ValueError("UPLOAD_HTTP_" + str(e.code)) from None


class ReadOnly(API):
    """Probe and historical witness cannot perform a mutation, even with
    the existing Publisher token used only for GET permission metadata."""
    def call(self, path, method="GET", data=None, **kw):
        need(method == "GET" and data is None, "READ_ONLY_OPERATION")
        return super().call(path, method, data, **kw)

    def upload(self, *args):
        raise ValueError("READ_ONLY_OPERATION")


def get(api, repo, path="", **kw):
    return api.call("repos/" + repo + path, **kw)


def scope(api, project, write=False):
    repo, rid, _, _ = profile(project)
    r = get(api, repo)
    need(r.get("id") == rid and r.get("full_name") == repo and r.get("private") is True and r.get("default_branch") == "main", "PRIVATE_REPOSITORY_IDENTITY")
    if write:
        need(r.get("permissions", {}).get("push") is True, "PUBLISHER_SCOPE")
    return repo


def commit_tree(api, repo, commit, tree):
    row = get(api, repo, "/git/commits/" + commit)
    need(row.get("sha") == commit and row.get("tree", {}).get("sha") == tree, "GIT_COMMIT_TREE")
    return row


def main_is(api, repo, source):
    need(get(api, repo, "/git/ref/heads/main").get("object", {}).get("sha") == source, "MAIN_DRIFT")


def tree_inventory(api, repo, tree):
    row = get(api, repo, "/git/trees/" + tree + "?recursive=1")
    need(row.get("sha") == tree and row.get("truncated") is False and
         isinstance(row.get("tree"), list), "INTEGRATION_DIFF_TRUNCATED")
    seen, files = set(), {}
    for entry in row["tree"]:
        path = entry.get("path")
        need(isinstance(path, str) and path and not path.startswith("/") and "\\" not in path and
             all(part not in ("", ".", "..") for part in path.split("/")), "INTEGRATION_TREE_PATH")
        need(path not in seen, "INTEGRATION_TREE_DUPLICATE")
        seen.add(path)
        kind, mode, digest = entry.get("type"), entry.get("mode"), entry.get("sha")
        need(match(HEX, digest), "INTEGRATION_TREE_SHA")
        if kind == "tree":
            need(mode == "040000", "INTEGRATION_TREE_MODE")
            continue
        if kind == "blob":
            need(mode in ("100644", "100755", "120000") and
                 type(entry.get("size")) is int and entry["size"] >= 0, "INTEGRATION_TREE_BLOB")
            files[path] = (kind, mode, digest, entry["size"])
        elif kind == "commit":
            need(mode == "160000", "INTEGRATION_TREE_SUBMODULE")
            files[path] = (kind, mode, digest, None)
        else:
            raise ValueError("INTEGRATION_TREE_TYPE")
    return files


def app03_control_proof(api, repo, q, r, proof):
    """Bind the actual independent shared review job to its unedited Owner
    request and exact owning control source. No user-provided result marker."""
    run = get(api, REPO, "/actions/runs/" + str(proof["run"]))
    need(run.get("id") == proof["run"] and run.get("repository", {}).get("id") == RID and
         run.get("head_sha") == proof["head"] and run.get("head_branch") == "main" and
         run.get("path") == ".github/workflows/shared-test-on-demand.yml" and
         run.get("event") == "issue_comment" and run.get("run_attempt") == 1 and
         run.get("status") == "completed" and run.get("conclusion") == "success" and
         owner(run.get("actor", {})) and owner(run.get("triggering_actor", {})),
         "REVIEWED_CONTROL_RUN")
    cmp = get(api, REPO, "/compare/" + proof["head"] + "..." + q["control"])
    need(cmp.get("too_large") is not True and cmp.get("status") in ("ahead", "identical") and
         cmp.get("behind_by") == 0 and cmp.get("merge_base_commit", {}).get("sha") == proof["head"],
         "REVIEWED_CONTROL_RUN_ANCESTRY")
    title = re.fullmatch(r"VF Shared comment-([1-9][0-9]*)\s*", str(run.get("display_title", "")))
    need(title is not None, "REVIEWED_CONTROL_COMMENT_RUN")
    cid = int(title.group(1))
    c = get(api, REPO, "/issues/comments/" + str(cid))
    need(c.get("id") == cid and owner(c.get("user", {})) and c.get("author_association") == "OWNER" and
         isinstance(c.get("created_at"), str) and c["created_at"] == c.get("updated_at") and
         c.get("issue_url") == "https://api.github.com/repos/" + REPO + "/issues/4475" and
         c["created_at"] <= str(run.get("created_at", "")), "REVIEWED_CONTROL_COMMENT")
    body = c.get("body")
    prefix = "VFTEST_REQUEST_V1\n"
    need(isinstance(body, str) and body.startswith(prefix) and len(body.encode()) <= 3000,
         "REVIEWED_CONTROL_TEST_REQUEST")
    request = load(body[len(prefix):])
    need(isinstance(request, dict) and request.get("project") == "P04" and
         request.get("test_id") == APP03_CONTROL_TEST and request.get("kind") == "lint" and
         request.get("privacy") == "PUBLIC_SAFE" and request.get("profile") == "light" and
         request.get("allow_public_ephemeral") is False, "REVIEWED_CONTROL_TEST_IDENTITY")
    src = request.get("source")
    need(isinstance(src, dict) and set(src) == {"repo", "sha", "tree_sha"} and
         src["repo"] == repo and match(HEX, src["sha"]) and match(HEX, src["tree_sha"]) and
         (r is None or (src["sha"], src["tree_sha"]) == (r["source"], r["tree"])),
         "REVIEWED_CONTROL_TEST_IDENTITY")
    jobs = get(api, REPO, "/actions/runs/" + str(proof["run"]) + "/attempts/1/jobs?per_page=100")
    rows = jobs.get("jobs", [])
    need(jobs.get("total_count", 101) == len(rows) <= 100, "REVIEWED_CONTROL_JOB_INVENTORY")
    found = [j for j in rows if j.get("id") == proof["job"]]
    steps = {"Admit exact Owner comment (no command or secret in request)",
             "Verify exact APP03 control PR before checkout",
             "Exact private source transient checkout", APP03_CONTROL_STEP,
             "Remove temporary private checkout"}
    need(len(found) == 1 and found[0].get("run_id") == proof["run"] and
         found[0].get("name") == "public-safe" and found[0].get("conclusion") == "success" and
         steps <= {step.get("name") for step in found[0].get("steps", [])
                   if step.get("conclusion") == "success"}, "REVIEWED_CONTROL_JOB")
    return src["sha"], src["tree_sha"]


def app03_control_identity(api, repo, q, original, integrated, changed):
    r, proof = reviewed_control_request(q)
    need(repo == profile("APP03")[0], "REVIEWED_CONTROL_SCOPE")
    pr = get(api, repo, "/pulls/" + str(r["pr"]))
    def same(side):
        rr = pr.get(side, {}).get("repo", {})
        return rr.get("id") == profile("APP03")[1] and rr.get("full_name") == repo and rr.get("private") is True
    need(pr.get("number") == r["pr"] and pr.get("state") == "closed" and
         pr.get("merged") is True and owner(pr.get("user", {})) and
         owner(pr.get("merged_by", {})) and same("head") and same("base") and
         pr.get("head", {}).get("sha") == r["source"] and pr.get("base", {}).get("ref") == "main" and
         pr.get("merge_commit_sha") == r["merge"], "REVIEWED_CONTROL_PR")
    commit_tree(api, repo, r["source"], r["tree"])
    merge = commit_tree(api, repo, r["merge"], r["tree"])
    parents = merge.get("parents", [])
    need(len(parents) == 2 and parents[1].get("sha") == r["source"] and
         match(HEX, parents[0].get("sha")), "REVIEWED_CONTROL_NORMAL_MERGE")
    base = parents[0]["sha"]
    combined = commit_tree(api, repo, q["integrated_source"], q["integrated_tree"])
    need([p.get("sha") for p in combined.get("parents", [])] == [r["merge"], q["source"]],
         "REVIEWED_CONTROL_PRODUCT_MERGE")
    product_relation = get(api, repo, "/compare/" + base + "..." + q["source"])
    if product_relation.get("status") == "diverged":
        app03_control_chain(api, repo, q, r, proof, product_relation, original, integrated, changed)
        return
    for head in (r["source"], q["source"]):
        relation = product_relation if head == q["source"] else get(api, repo, "/compare/" + base + "..." + head)
        need(relation.get("too_large") is not True and relation.get("status") == "ahead" and
             relation.get("behind_by") == 0 and relation.get("merge_base_commit", {}).get("sha") == base,
             "REVIEWED_CONTROL_BASE_ANCESTRY")
    b = get(api, repo, "/git/commits/" + base)
    bt = b.get("tree", {}).get("sha")
    need(b.get("sha") == base and match(HEX, bt), "REVIEWED_CONTROL_BASE")
    before = tree_inventory(api, repo, bt)
    control = tree_inventory(api, repo, r["tree"])
    delta = {k for k in set(before) | set(control) if before.get(k) != control.get(k)}
    need(bool(delta) and delta == set(changed) and delta <= APP03_CONTROL_FILES,
         "REVIEWED_CONTROL_DIFF")
    rows = get(api, repo, "/pulls/" + str(r["pr"]) + "/files?per_page=100")
    need(isinstance(rows, list) and len(rows) == pr.get("changed_files") == len(delta) and
         {x.get("filename") for x in rows} == delta, "REVIEWED_CONTROL_PR_FILES")
    for path in delta:
        a, z = before.get(path), control.get(path)
        need(z is not None and z[0:2] == ("blob", "100644") and 0 < z[3] <= 2*1024*1024 and
             (a is None or (a[0:2] == ("blob", "100644") and 0 < a[3] <= 2*1024*1024)) and
             original.get(path) == a and integrated.get(path) == z, "REVIEWED_CONTROL_BLOB")
        row = next(x for x in rows if x.get("filename") == path)
        need(row.get("status") == ("added" if a is None else "modified") and row.get("sha") == z[2],
             "REVIEWED_CONTROL_PR_BLOB")
    app03_control_proof(api, repo, q, r, proof)
    main_is(api, repo, q["integrated_source"])



def app03_control_chain(api, repo, q, r, proof, relation, original, integrated, changed):
    """Same complete normal-merge history gate as DEV01, with APP03's
    existing pre-product control profile and independent proof per merge."""
    base = relation.get("merge_base_commit", {}).get("sha")
    need(relation.get("too_large") is not True and match(HEX, base) and
         type(relation.get("behind_by")) is int and relation["behind_by"] > 0 and
         type(relation.get("ahead_by")) is int and relation["ahead_by"] > 0,
         "REVIEWED_CONTROL_BASE_ANCESTRY")
    ancestry = get(api, repo, "/compare/" + base + "..." + q["source"])
    need(ancestry.get("too_large") is not True and ancestry.get("status") == "ahead" and
         ancestry.get("behind_by") == 0 and ancestry.get("merge_base_commit", {}).get("sha") == base,
         "REVIEWED_CONTROL_BASE_ANCESTRY")
    b = get(api, repo, "/git/commits/" + base)
    bt = b.get("tree", {}).get("sha")
    need(b.get("sha") == base and match(HEX, bt), "REVIEWED_CONTROL_BASE")
    before = tree_inventory(api, repo, bt)
    control = tree_inventory(api, repo, r["tree"])
    delta = {k for k in set(before) | set(control) if before.get(k) != control.get(k)}
    need(bool(delta) and delta == set(changed) and delta <= APP03_CONTROL_FILES,
         "REVIEWED_CONTROL_DIFF")
    need(all(original.get(k) == before.get(k) and integrated.get(k) == control.get(k) for k in delta),
         "REVIEWED_CONTROL_BLOB")
    # Product branch cannot introduce control edits even if a later merge
    # happens to undo them.
    need(all(original.get(k) == before.get(k) for k in APP03_CONTROL_FILES), "REVIEWED_CONTROL_BLOB")
    history = reviewed_control_history(api, repo, base, bt, r["merge"], r["tree"],
                                       r["pr"], before, control, latest_head=r["source"])
    expected = {(x["source"], x["tree"]) for x in history}
    refs = [v for v in q["proofs"] if v["repo"] == "SYS03" and
            v["step"] == APP03_CONTROL_STEP and v["attempt"] == 1]
    need(len(expected) == len(history) == len(refs), "REVIEWED_CONTROL_PROOF_REQUIRED")
    witnessed = set()
    for v in refs:
        identity = app03_control_proof(api, repo, q, r if v == proof else None, v)
        need(identity in expected and identity not in witnessed, "REVIEWED_CONTROL_TEST_IDENTITY")
        witnessed.add(identity)
    need(witnessed == expected, "REVIEWED_CONTROL_PROOF_REQUIRED")
    main_is(api, repo, q["integrated_source"])


def reviewed_control_pr_number(api, repo, merge):
    """Locate an exact merged PR with GitHub's structured commit association.

    This is a locator only, never authorization or merge proof. The caller
    must still verify live PR identity, parents, tree, scope and evidence.
    No fallback to a mutable title, message, branch label or log.
    """
    need(match(HEX, merge), "REVIEWED_CONTROL_PR")
    associated = get(api, repo, "/commits/" + merge + "/pulls?per_page=100")
    need(isinstance(associated, list) and len(associated) < 100
         and all(isinstance(row, dict) for row in associated),
         "REVIEWED_CONTROL_PR_INVENTORY")
    matches = [row for row in associated if row.get("merge_commit_sha") == merge
               and row.get("state") == "closed" and row.get("merged_at")]
    need(len(matches) == 1 and pos(matches[0].get("number")), "REVIEWED_CONTROL_PR")
    return matches[0]["number"]


def reviewed_control_history(api, repo, source, tree, integrated_source, integrated_tree,
                             latest_pr, original, integrated, latest_head=None, check_pr_files=True):
    """Verify the complete reviewed control-only first-parent history.

    DEV01 uses this same policy in its owning admission and Publisher.
    The immutable release identity and allowed regular control paths are
    the boundary, not the number or SHA of subsequent control merges.
    Only Publisher needs the additional independent PR-files API witness;
    owning admission compares the entire exact local Git inventories.
    APP07 can omit latest_pr: the same structured lookup then locates every
    control merge, including the first, without relying on commit messages.
    Other profiles still require their existing explicit latest_pr binding.
    """
    app03 = repo == profile("APP03")[0]
    dev01 = repo == profile("DEV01")[0] and source == DEV01_V085_SOURCE and tree == DEV01_V085_TREE
    app06 = repo == profile("APP06")[0] and tree == APP06_CONTROL_TREE
    app07 = repo == profile("APP07")[0]
    app08 = repo == profile("APP08")[0]
    need((app03 or dev01 or app06 or app07 or app08) and match(HEX, source) and match(HEX, tree) and
         match(HEX, integrated_source) and match(HEX, integrated_tree) and integrated_source != source
         and (pos(latest_pr) or (app07 and latest_pr is None)), "REVIEWED_CONTROL_SCOPE")
    allowed = (APP03_CONTROL_FILES if app03 else APP06_REVIEWED_CONTROL_FILES if app06
               else APP07_CONTROL_FILES if app07 else APP08_RECOVERY_FILES if app08 else set(DEV01_V085_CONTROL_DIFF))
    rid = profile("APP03" if app03 else "APP06" if app06 else "APP07" if app07 else "APP08" if app08 else "DEV01")[1]
    if app07:
        need(all(path in original and path in integrated and original[path][:2] == integrated[path][:2]
                 and original[path][0] == "blob" for path in allowed), "APP07_CONTROL_MODE")
    if dev01:
        need(all(original.get(path) == pair[0] for path, pair in DEV01_V085_CONTROL_DIFF.items()),
             "REVIEWED_CONTROL_BLOB")
    def delta(a, z):
        changed = {k for k in set(a) | set(z) if a.get(k) != z.get(k)}
        need(bool(changed) and changed <= allowed, "REVIEWED_CONTROL_DIFF")
        for path in changed:
            entries = (a.get(path), z.get(path))
            if app03 and entries[0] is None:
                entries = entries[1:]
            for entry in entries:
                modes = ("100644", "100755") if app07 and path == "scripts/verify_v014_atomic_qualification.py" else ("100644",)
                need(entry is not None and entry[0] == "blob" and entry[1] in modes
                     and type(entry[3]) is int and 0 < entry[3] <= 2*1024*1024,
                     "REVIEWED_CONTROL_BLOB")
        return changed

    delta(original, integrated)
    cursor, current_tree, current = integrated_source, integrated_tree, integrated
    seen, numbers, history = set(), set(), []
    first = True
    while cursor != source:
        # A capacity bound, not a required number of merges. Fail closed on
        # missing history, unexpected direct commits, cycles or excessive work.
        need(cursor not in seen and len(seen) < 64, "REVIEWED_CONTROL_HISTORY")
        seen.add(cursor)
        merge = commit_tree(api, repo, cursor, current_tree)
        parents = [x.get("sha") for x in merge.get("parents", [])]
        need(len(parents) == 2 and len(set(parents + [cursor])) == 3
             and all(match(HEX, x) for x in parents), "REVIEWED_CONTROL_NORMAL_MERGE")
        parent, head = parents
        if first:
            need(latest_head is None or latest_head == head, "REVIEWED_CONTROL_PR")
        number = (latest_pr if first and latest_pr is not None
                  else reviewed_control_pr_number(api, repo, cursor))
        need(number not in numbers, "REVIEWED_CONTROL_HISTORY")
        numbers.add(number)
        pr = get(api, repo, "/pulls/" + str(number))
        def same(side):
            rr = pr.get(side, {}).get("repo", {})
            return rr.get("id") == rid and rr.get("full_name") == repo and rr.get("private") is True
        need(pr.get("number") == number and pr.get("state") == "closed" and pr.get("merged") is True
             and owner(pr.get("user", {})) and owner(pr.get("merged_by", {}))
             and same("head") and same("base") and pr.get("head", {}).get("sha") == head
             and pr.get("base", {}).get("ref") == "main" and pr.get("merge_commit_sha") == cursor,
             "REVIEWED_CONTROL_PR")
        commit_tree(api, repo, head, current_tree)
        relation = get(api, repo, "/compare/" + parent + "..." + head)
        need(relation.get("too_large") is not True and relation.get("status") == "ahead"
             and relation.get("behind_by") == 0 and relation.get("merge_base_commit", {}).get("sha") == parent,
             "REVIEWED_CONTROL_BASE_ANCESTRY")
        parent_commit = get(api, repo, "/git/commits/" + parent)
        parent_tree = parent_commit.get("tree", {}).get("sha")
        need(parent_commit.get("sha") == parent and match(HEX, parent_tree), "GIT_COMMIT_TREE")
        if parent == source:
            need(parent_tree == tree, "GIT_COMMIT_TREE")
            before = original
        else:
            before = tree_inventory(api, repo, parent_tree)
        changed = delta(before, current)
        need(type(pr.get("changed_files")) is int and pr["changed_files"] == len(changed),
             "REVIEWED_CONTROL_PR_FILES")
        if check_pr_files:
            rows = get(api, repo, "/pulls/" + str(number) + "/files?per_page=100")
            need(isinstance(rows, list) and len(rows) == len(changed)
                 and {x.get("filename") for x in rows} == changed, "REVIEWED_CONTROL_PR_FILES")
            for row in rows:
                path = row["filename"]
                status = "added" if path not in before else "modified"
                # GitHub PR-files can report a null SHA for a pure mode change.
                # Only the already-reviewed APP07 executable harness may use
                # this representation. Both exact Git inventories must prove
                # the same regular blob and size, with only executable mode
                # changed. All other entries retain the exact PR SHA gate.
                mode_only = (app07 and path == "scripts/verify_v014_atomic_qualification.py"
                             and path in before and status == "modified"
                             and before[path][0] == current[path][0] == "blob"
                             and {before[path][1], current[path][1]} == {"100644", "100755"}
                             and before[path][2:] == current[path][2:]
                             and "sha" in row and row["sha"] is None)
                need(row.get("status") == status and
                     (row.get("sha") == current[path][2] or mode_only),
                     "REVIEWED_CONTROL_PR_BLOB")
        history.append(dict(pr=number, source=head, tree=current_tree, merge=cursor))
        cursor, current_tree, current, first = parent, parent_tree, before, False
    return history


def dev01_recovery_job_inventory(api, repo, run_id, head, conclusion):
    r = get(api,repo,"/actions/runs/"+str(run_id))
    need(r.get("id")==run_id and r.get("repository",{}).get("id")==profile("DEV01")[1]
         and r.get("head_sha")==head and r.get("head_branch")=="main"
         and r.get("path","").split("@")[0]==".github/workflows/shared-admission.yml"
         and r.get("event")=="issue_comment" and r.get("run_attempt")==1
         and r.get("status")=="completed" and r.get("conclusion")==conclusion
         and owner(r.get("actor",{})) and owner(r.get("triggering_actor",{})), "DEV01_RECOVERY_RUN")
    jobs = get(api,repo,"/actions/runs/"+str(run_id)+"/attempts/1/jobs?per_page=100")
    found = jobs.get("jobs",[])
    need(jobs.get("total_count",101)==len(found)<=100,"DEV01_RECOVERY_JOB_INVENTORY")
    return found


def dev01_recovery_job(jobs, run_id, name, job_id, conclusion, checks):
    matches=[j for j in jobs if j.get("name")==name]
    need(len(matches)==1,"DEV01_RECOVERY_JOB")
    j=matches[0]
    need(j.get("run_id")==run_id and j.get("status")=="completed" and j.get("conclusion")==conclusion
         and (job_id is None or j.get("id")==job_id)
         and (conclusion=="skipped" or j.get("runner_name")=="VF-P09-HyperV")
         and all(len([s for s in j.get("steps",[]) if s.get("name")==step and s.get("conclusion")==result])==1
                 for step,result in checks),"DEV01_RECOVERY_JOB")
    return j


def dev01_recovery_markers(raw, identity, required, forbidden=()):
    # Reuse the existing bounded timestamped job-log parser. Raw private log
    # lines never leave this read/verification function or the private ticket.
    need(type(raw) is bytes and 0 < len(raw) <= 64 * 1024 * 1024, "DEV01_HISTORY_LOG_SIZE")
    # gh run view may prefix the original timestamped lines with presentation
    # job/step names. The selected exact job is verified separately by API.
    # Strip only the supported display prefix; do not turn shell echoes into proofs.
    lines = []
    for line in raw.decode("utf-8", errors="replace").splitlines():
        m = re.fullmatch(r"(?:(?:v085-hold-preflight|v085-package|v085-retain|UNKNOWN JOB)\t[^\t]+\t)?"
                         r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z (.*)", line)
        if m:
            lines.append(re.sub(r"\x1b\[[0-9;]+m", "", m[1]))
    identities=[x for x in lines if x.startswith("DEV01_RELEASE_SOURCE=")]
    need(bool(identities) and all(x==identity for x in identities)
         and set(required)<=set(lines)
         and not any(line.startswith(prefix) for line in lines for prefix in forbidden),
         "DEV01_RECOVERY_LOG_PROOF")
    return lines


def dev01_recovery_json(lines,prefix):
    rows=[x[len(prefix):] for x in lines if x.startswith(prefix)]
    need(len(rows)==1 and len(rows[0])<=65536,"DEV01_RECOVERY_LOG_RECEIPT")
    result=load(rows[0])
    need(isinstance(result,dict),"DEV01_RECOVERY_LOG_RECEIPT")
    return result


def dev01_separate_retention(q):
    return dev01_split_recovery(q) and "retention_recovery" in q["reviewed_control"]


def dev01_separate_retention_refs(q, r, old):
    z = r["retention_recovery"]
    need(isinstance(z, dict) and set(z) == {"package_run", "package_job", "package_head", "failed_retain_job",
                                          "readback_run", "readback_job", "readback_head"}
         and all(pos(z[k]) for k in ("package_run", "package_job", "failed_retain_job", "readback_run", "readback_job"))
         and all(match(HEX, z[k]) for k in ("package_head", "readback_head"))
         and len({q["source"], old["head"], z["package_head"], z["readback_head"], r["merge"]}) == 5
         and len({old["run"], z["package_run"], z["readback_run"], r["run"]}) == 4
         and len({old["preflight_job"], old["package_job"], z["package_job"], z["failed_retain_job"],
                  z["readback_job"], r["job"]}) == 6, "DEV01_RECOVERY_ORIGIN")
    return z


def dev01_separate_retention_jobs(api, repo, q, r, history, cleanup, erase):
    z = dev01_separate_retention_refs(q, r, r["original"])
    heads = {x["merge"]: (i, x["tree"]) for i, x in enumerate(history)}
    sequence = (r["merge"], z["readback_head"], z["package_head"], r["original"]["head"])
    need(all(h in heads for h in sequence), "DEV01_RECOVERY_HISTORY")
    order = [heads[h][0] for h in sequence]
    need(order[0] == 0 and all(a < b for a, b in zip(order, order[1:])), "DEV01_RECOVERY_HISTORY")
    package = dict(run=z["package_run"], job=z["package_job"], merge=z["package_head"], tree=heads[z["package_head"]][1])
    readback = dict(run=z["readback_run"], job=z["readback_job"], merge=z["readback_head"], tree=heads[z["readback_head"]][1])
    package_jobs = dev01_recovery_job_inventory(api, repo, package["run"], package["merge"], "failure")
    dev01_recovery_job(package_jobs, package["run"], "v085-hold-preflight", None, "skipped", ())
    dev01_recovery_job(package_jobs, package["run"], "v085-package", package["job"], "success",
                       (("DEV01 bounded package", "success"), erase, cleanup))
    failed = dev01_recovery_job(package_jobs, package["run"], "v085-retain", z["failed_retain_job"], "failure",
                               (("DEV01 bounded retain", "failure"), cleanup))
    for ref in (readback, r):
        jobs = dev01_recovery_job_inventory(api, repo, ref["run"], ref["merge"], "success")
        dev01_recovery_job(jobs, ref["run"], "v085-hold-preflight", None, "skipped", ())
        dev01_recovery_job(jobs, ref["run"], "v085-package", None, "skipped", ())
        keep = dev01_recovery_job(jobs, ref["run"], "v085-retain", ref["job"], "success",
                                  (("DEV01 bounded retain", "success"), cleanup))
    expected = {(ref["run"], ref["job"], ref["merge"], 1, "DEV01 bounded retain") for ref in (readback, r)}
    actual = {(p["run"], p["job"], p["head"], p["attempt"], p["step"]) for p in q["proofs"] if p["repo"] == "OWNING"}
    need(actual == expected, "DEV01_RECOVERY_PROOFS")
    return package, readback, failed, keep


def dev01_separate_retention_logs(q, r, package, readback, failed, keep, logs, identity, common):
    no_product = ("DEV01_RELEASE_BUILD=", "DEV01_RELEASE_STAGE=", "DEV01_RELEASE_SERIALIZE=",
                  "DEV01_RELEASE_EXACT_PACKAGE_BROWSER=", "DEV01_V085_BLOCKED=")
    dev01_recovery_markers(logs(failed["id"]), identity(package["merge"], package["tree"]),
        common + ("DEV01_V085_BLOCKED=HOLD_GIT_PUSH;CLASS=ValueError",),
        ("DEV01_V085_PRIVATE_HOLD_REMOTE_BYTES=PASS", "DEV01_V085_HOLD_WRITE=PASS"))
    qualified = dev01_recovery_markers(logs(readback["job"]), identity(readback["merge"], readback["tree"]),
        common + ("DEV01_HOLD_ROUTE_QUALIFICATION=PASS;DRY_RUN_ONLY;PRIOR_PUSH_CAUSE=NOT_PROVEN;NO_WRITE;ORIGINAL_SPOOL_PRESERVED",
                  "DEV01_V085_HOLD_READBACK=PASS"),
        no_product + ("DEV01_V085_PRIVATE_HOLD_REMOTE_BYTES=PASS", "DEV01_V085_HOLD_WRITE="))
    retained = dev01_recovery_markers(logs(keep["id"]), identity(r["merge"], r["tree"]),
        common + ("DEV01_HOLD_PROXY_INHERITANCE=PASS;APPROVED_PUBLIC_MODULE;NO_CONFIG_CHANGE",
                  "DEV01_V085_HOLD_WRITE=PASS;ORIGINAL_SPOOL_PRESERVED", "DEV01_V085_HOLD_READBACK=PASS"),
        no_product + ("DEV01_HOLD_ROUTE_QUALIFICATION=",))
    ledger = {n: {k: a[k] for k in ("bytes", "sha256", "blob")} for n, a in assets(q).items()}
    expected = {"run": str(package["run"]), "source": q["source"], "tree": q["tree"], "assets": ledger}
    for lines in (qualified, retained):
        need(dev01_recovery_json(lines, "DEV01_HOLD_READBACK_ORIGINAL_LEDGER=") == expected,
             "DEV01_RECOVERY_ORIGINAL_LEDGER")
    return retained



def dev01_recovered_control(api,repo,q,r,history):
    old=r["original"]
    earlier=[x for x in history if x["merge"]==old["head"]]
    need(len(earlier)==1,"DEV01_RECOVERY_HISTORY")
    old_tree=earlier[0]["tree"]
    cleanup=("Erase only owned private control checkout","success")
    erase=("Erase exact source after failed admission","success")
    old_jobs=dev01_recovery_job_inventory(api,repo,old["run"],old["head"],"failure")
    dev01_recovery_job(old_jobs,old["run"],"v085-hold-preflight",old["preflight_job"],"success",
                       (("DEV01 bounded preflight","success"),cleanup))
    dev01_recovery_job(old_jobs,old["run"],"v085-package",old["package_job"],"failure",
                       (("DEV01 bounded package","failure"),erase,cleanup))
    dev01_recovery_job(old_jobs,old["run"],"v085-retain",None,"skipped",())
    separate = dev01_separate_retention(q)
    if separate:
        package, readback, failed, keep = dev01_separate_retention_jobs(api, repo, q, r, history, cleanup, erase)
    else:
        package = r
        jobs=dev01_recovery_job_inventory(api,repo,r["run"],r["merge"],"success")
        dev01_recovery_job(jobs,r["run"],"v085-hold-preflight",None,"skipped",())
        dev01_recovery_job(jobs,r["run"],"v085-package",r["job"],"success",
                           (("DEV01 bounded package","success"),erase,cleanup))
        keep=dev01_recovery_job(jobs,r["run"],"v085-retain",None,"success",
                                (("DEV01 bounded retain","success"),cleanup))
        required_proofs={(r["job"],"DEV01 bounded package"),(keep["id"],"DEV01 bounded retain")}
        actual_proofs={(x["job"],x["step"]) for x in q["proofs"] if x["repo"]=="OWNING"
                       and x["run"]==r["run"] and x["head"]==r["merge"] and x["attempt"]==1}
        need(required_proofs==actual_proofs and len({r["job"],keep["id"],old["package_job"],old["preflight_job"]})==4,
             "DEV01_RECOVERY_PROOFS")
    def identity(head,tree):
        return "DEV01_RELEASE_SOURCE="+q["source"]+";TREE="+q["tree"]+";CONTROL="+head+";CONTROL_TREE="+tree
    # Completed, exact-attempt job logs are immutable within this process.
    # Recheck the live run metadata above on every admission; avoid fetching
    # the same bounded raw log twice during one verified read phase.
    log_cache=getattr(api,"_dev01_exact_job_logs",None)
    if log_cache is None:
        log_cache={}
        api._dev01_exact_job_logs=log_cache
    job_runs = {old["preflight_job"]: old["run"], old["package_job"]: old["run"],
                package["job"]: package["run"], keep["id"]: r["run"]}
    if separate:
        job_runs.update({failed["id"]: package["run"], readback["job"]: readback["run"]})
    need(len(job_runs) == (6 if separate else 4), "DEV01_RECOVERY_PROOFS")
    def logs(job):
        need(job in job_runs, "DEV01_RECOVERY_JOB")
        run = job_runs[job]
        key=(repo,run,job)
        if key not in log_cache:
            log_cache[key]=get(api,repo,"/actions/jobs/"+str(job)+"/logs",binary=True,history_run=run)
        return log_cache[key]
    common=("DEV01_V085_CONTROL_CLEANUP=PASS",)
    dev01_recovery_markers(logs(old["preflight_job"]),identity(old["head"],old_tree),
        common+("DEV01_V085_HOLD_PREFLIGHT=PASS","DEV01_V085_PREFLIGHT=PASS"))
    dev01_recovery_markers(logs(old["package_job"]),identity(old["head"],old_tree),
        common+tuple("DEV01_RELEASE_"+phase+"=PASS" for phase in
                     ("BUILD","STAGE","SERIALIZE","IDENTITY","EXTRACT","BROWSER_TOOLS"))+
        ("DEV01_V085_BLOCKED=PHASE_EXACT_PACKAGE_BROWSER;CLASS=Blocked",),
        ("DEV01_V085_ORIGINAL_SPOOL=PASS","DEV01_V085_PRIVATE_HOLD_REMOTE_BYTES=PASS"))
    recovered=dev01_recovery_markers(logs(package["job"]),identity(package["merge"],package["tree"]),
        common+("DEV01_RECOVERY_ORIGINALS=PASS;ASSETS=7;NO_REBUILD",
                "DEV01_RELEASE_EXTRACT=PASS","DEV01_RELEASE_EXACT_PACKAGE_BROWSER=PASS",
                "DEV01_V085_ORIGINAL_SPOOL=PASS;ASSETS=8;NO_REBUILD",
                "DEV01_V085_SOURCE_CLEANUP=PASS","DEV01_V085_RECOVER=PASS"),
        ("DEV01_RELEASE_BUILD=","DEV01_RELEASE_STAGE=","DEV01_RELEASE_SERIALIZE=",
         "DEV01_V085_BLOCKED="))
    specs=assets(q)
    ledger={n:{k:a[k] for k in ("bytes","sha256","blob")} for n,a in specs.items()
            if n!="STATIC_BROWSER_PROOF.json"}
    need(dev01_recovery_json(recovered,"DEV01_RECOVERY_ORIGINAL_LEDGER=")=={
        "run":str(package["run"]),"original_run":str(old["run"]),"source":q["source"],"tree":q["tree"],
        "control":package["merge"],"control_tree":package["tree"],"assets":ledger}, "DEV01_RECOVERY_ORIGINAL_LEDGER")
    if separate:
        retained = dev01_separate_retention_logs(q, r, package, readback, failed, keep, logs, identity, common)
    else:
        retained=dev01_recovery_markers(logs(keep["id"]),identity(r["merge"],r["tree"]),
            common+("DEV01_V085_SPOOL_CLEANUP=PASS","DEV01_V085_RECOVER-RETAIN=PASS"))
    need(dev01_recovery_json(retained,"DEV01_V085_PRIVATE_HOLD_REMOTE_BYTES=PASS;")=={
        "repository":repo,"repository_id":profile("DEV01")[1],
        "ref":"refs/heads/private-hold/dev01-v0.8.5","source":q["source"],"tree":q["tree"],
        "hold":q["hold"],"hold_tree":q["hold_tree"],
        "assets":sorted(q["assets"],key=lambda a:a["path"])}, "DEV01_RECOVERY_HOLD_RECEIPT")
    hold=commit_tree(api,repo,q["hold"],q["hold_tree"])
    need([x.get("sha") for x in hold.get("parents",[])]==[q["source"]], "DEV01_RECOVERY_HOLD_PARENT")
    ref=get(api,repo,"/git/ref/heads/private-hold/dev01-v0.8.5")
    need(ref.get("ref")=="refs/heads/private-hold/dev01-v0.8.5" and
         ref.get("object",{}).get("type")=="commit" and ref["object"].get("sha")==q["hold"],
         "DEV01_RECOVERY_HOLD_REF")


def dev01_control_identity(api, repo, q, original, integrated, changed):
    r, proof = reviewed_control_request(q)
    history=reviewed_control_history(api, repo, q["source"], q["tree"], r["merge"], r["tree"],
                             r["pr"], original, integrated, latest_head=r["source"])
    if dev01_split_recovery(q):
        dev01_recovered_control(api,repo,q,r,history)
        main_is(api,repo,q["integrated_source"])
        return

    # Existing owning entry provides independent preflight, package and retain
    # proofs on the actual adopted control. No status marker or failed run is
    # accepted. The ordinary Publisher still verifies every original byte.
    run = get(api, repo, "/actions/runs/" + str(r["run"]))
    need(run.get("id") == r["run"] and run.get("repository", {}).get("id") == profile("DEV01")[1]
         and run.get("head_sha") == r["merge"] and run.get("head_branch") == "main"
         and run.get("path", "").split("@")[0] == ".github/workflows/shared-admission.yml"
         and run.get("event") == "issue_comment" and run.get("run_attempt") == 1
         and run.get("status") == "completed" and run.get("conclusion") == "success"
         and owner(run.get("actor", {})) and owner(run.get("triggering_actor", {})), "REVIEWED_CONTROL_RUN")
    jobs = get(api, repo, "/actions/runs/" + str(r["run"]) + "/attempts/1/jobs?per_page=100")
    found = jobs.get("jobs", [])
    need(jobs.get("total_count", 101) == len(found) <= 100, "REVIEWED_CONTROL_JOB_INVENTORY")
    phases = {
        "v085-hold-preflight": ("DEV01 bounded preflight",),
        "v085-package": ("DEV01 bounded package", "Erase exact source after failed admission"),
        "v085-retain": ("DEV01 bounded retain",),
    }
    for name, steps in phases.items():
        candidates = [j for j in found if j.get("name") == name]
        need(len(candidates) == 1, "REVIEWED_CONTROL_JOB")
        job = candidates[0]
        actual_steps = {s.get("name") for s in job.get("steps", []) if s.get("conclusion") == "success"}
        need(job.get("run_id") == r["run"] and job.get("conclusion") == "success"
             and set(steps) | {"Erase only owned private control checkout"} <= actual_steps,
             "REVIEWED_CONTROL_JOB")
        cited = [p for p in q["proofs"] if p.get("repo") == "OWNING" and p.get("run") == r["run"]
                 and p.get("job") == job.get("id") and p.get("head") == r["merge"]
                 and p.get("attempt") == 1 and p.get("step") == steps[0]]
        need(len(cited) == 1 and (name != "v085-hold-preflight" or job.get("id") == proof["job"]),
             "REVIEWED_CONTROL_PROOF_REQUIRED")
    main_is(api, repo, q["integrated_source"])


def app07_original_release_origin(api, repo, q, source_commit, history, product, retain):
    if not app07_missing_ref_recovery(q, product, retain):
        need(product["head"] in {row["merge"] for row in history}, "APP07_RECOVERY_ORIGIN_HISTORY")
        return
    # The qualified original normal merge is the excluded lower bound of
    # reviewed_control_history. Independently bind that exact original PR.
    retained_merges = [row for row in history if row.get("merge") == retain["head"]]
    need(len(retained_merges) == 1
         and retained_merges[0].get("tree") == "65fe58bee1f7c535d0d9b66cdb4a7d615a689acc",
         "APP07_RECOVERY_ORIGIN_HISTORY")
    number = reviewed_control_pr_number(api, repo, q["source"])
    pr = get(api, repo, "/pulls/" + str(number))
    parents = [v.get("sha") for v in source_commit.get("parents", [])]
    rid = profile("APP07")[1]
    need(number == 184 and pr.get("number") == number and pr.get("state") == "closed"
         and pr.get("merged") is True and pr.get("merge_commit_sha") == q["source"]
         and owner(pr.get("user", {})) and owner(pr.get("merged_by", {}))
         and pr.get("base", {}).get("ref") == "main"
         and all(pr.get(side, {}).get("repo", {}).get("id") == rid
                 and pr[side]["repo"].get("full_name") == repo
                 and pr[side]["repo"].get("private") is True for side in ("head","base"))
         and parents == ["00f184f4ddf66b16dab5e9aca4ecbe5462d7b800",
                         "b99097a6eb5a132c0ca2874ba4016b1ec64ad6e9"]
         and pr.get("head", {}).get("sha") == parents[1]
         and pr.get("changed_files") == 1
         and product["head"] == q["source"], "APP07_RECOVERY_ORIGIN_HISTORY")
    commit_tree(api, repo, parents[1], q["tree"])


def app07_exact_main_identity(api, repo, q, merged):
    need(app07_exact_main(q) and repo == profile("APP07")[0],
         "APP07_EXACT_MAIN_SCOPE")
    app07_owning_proofs(q)
    parents = [v.get("sha") for v in merged.get("parents", [])]
    need(len(parents) == 2 and len(set(parents + [q["source"]])) == 3
         and all(match(HEX, x) for x in parents), "APP07_EXACT_MAIN_PARENTS")
    parent, head = parents
    number = reviewed_control_pr_number(api, repo, q["source"])
    pr = get(api, repo, "/pulls/" + str(number))
    rid = profile("APP07")[1]
    need(pr.get("number") == number and pr.get("state") == "closed"
         and pr.get("merged") is True and pr.get("merge_commit_sha") == q["source"]
         and owner(pr.get("user", {})) and owner(pr.get("merged_by", {}))
         and pr.get("base", {}).get("ref") == "main"
         and pr.get("head", {}).get("sha") == head
         and all(pr.get(side, {}).get("repo", {}).get("id") == rid
                 and pr[side]["repo"].get("full_name") == repo
                 and pr[side]["repo"].get("private") is True for side in ("head", "base")),
         "APP07_EXACT_MAIN_PR")
    commit_tree(api, repo, head, q["tree"])
    previous = get(api, repo, "/git/commits/" + parent)
    need(previous.get("sha") == parent and match(HEX, previous.get("tree", {}).get("sha")),
         "APP07_EXACT_MAIN_PREDECESSOR")
    prior = text_at(api, repo, previous["tree"]["sha"], "VERSION")[0].strip()
    need(match(r"0\.1\.[0-9]{1,9}", prior)
         and tuple(map(int, prior.split("."))) < tuple(map(int, q["version"].split("."))),
         "APP07_EXACT_MAIN_PREDECESSOR")


def main_identity(api, repo, q):
    integrated_source = q.get("integrated_source", q["source"])
    integrated_tree = q.get("integrated_tree", q["tree"])
    main_is(api, repo, integrated_source)
    source_commit = commit_tree(api, repo, q["source"], q["tree"])
    integrated_commit = (source_commit if integrated_source == q["source"] and integrated_tree == q["tree"]
                         else commit_tree(api, repo, integrated_source, integrated_tree))
    if q["project"]=="APP101" and "integrated_source" in q and not theme_patch(q):
        need(app101_release_transition(q),"INTEGRATION_MODE_NOT_ADOPTED")
        app101_main_identity(api,repo,q,integrated_commit)
        return
    if integrated_source == q["source"]:
        need("reviewed_control" not in q and integrated_tree == q["tree"], "INTEGRATED_TREE_MISMATCH")
        if app07_exact_main(q):
            app07_exact_main_identity(api, repo, q, source_commit)
        return

    app08_transition = (q["project"] == "APP08" and repo == profile("APP08")[0]
                        and q["version"] == "0.1.5" and q["source"] == APP08_V015_SOURCE
                        and q["tree"] == APP08_V015_TREE and integrated_source == APP08_V015_MAIN
                        and integrated_tree == APP08_V015_MAIN_TREE)
    app02_transition = q["project"] == "APP02" and repo == profile("APP02")[0]
    app03_transition = (q["project"] == "APP03" and repo == profile("APP03")[0]
                        and q["version"] == "2.8.14" and q["source"] == APP03_REVIEWED_SOURCE
                        and q["tree"] == APP03_REVIEWED_TREE)
    allowed = (frozenset({APP02_REVIEWED_WORKFLOW}) if app02_transition else
               frozenset({APP03_REVIEWED_WORKFLOW, APP03_REVIEWED_ARCH}) if app03_transition else
               INTEGRATION_DIFF_ALLOWLIST.get(q["project"], frozenset()))
    if app08_transition:
        allowed = frozenset(APP08_V015_CONTROL_DIFF)
    app06_transition = (q["project"] == "APP06" and repo == profile("APP06")[0]
                        and q["version"] == "0.1.20" and q["source"] == APP06_SOURCE
                        and q["tree"] == APP06_TREE)
    if app06_transition:
        allowed = frozenset(APP06_CONTROL_DIFF)
    dev01_transition = (q["project"] == "DEV01" and repo == profile("DEV01")[0]
                        and q["version"] == "0.8.5" and q["source"] == DEV01_V085_SOURCE
                        and q["tree"] == DEV01_V085_TREE and integrated_source == DEV01_V085_CONTROL
                        and integrated_tree == DEV01_V085_CONTROL_TREE)
    if dev01_transition:
        allowed = frozenset(DEV01_V085_CONTROL_DIFF)
    reviewed = "reviewed_control" in q
    # Future APP06 regular releases use the ordinary source-ancestor and
    # identical-tree contract. The frozen v0.1.20 control/history case remains
    # exclusively on its existing strict route; no new v020 recovery eligibility.
    app06_regular_same_tree = (
        q["project"] == "APP06" and repo == profile("APP06")[0]
        and tuple(map(int, q["version"].split("."))) > (0, 1, 20)
        and integrated_tree == q["tree"] and not reviewed)
    # DEV02 independent assets: the ordinary normal merge must retain the
    # exact tested tree. Historical v0.1.0 and all remote Apply admission
    # remain unchanged; this grants only integration identity, not proof or GO.
    dev02_regular_same_tree = (
        q["project"] == "DEV02" and repo == profile("DEV02")[0]
        and tuple(map(int, q["version"].split("."))) > (0, 1, 0)
        and integrated_tree == q["tree"] and not reviewed)
    if dev02_regular_same_tree:
        parents = [x.get("sha") for x in integrated_commit.get("parents", [])]
        need(len(parents) == 2 and parents[1] == q["source"]
             and match(HEX, parents[0]) and parents[0] not in (q["source"], integrated_source),
             "DEV02_PRODUCT_PARENTS")
    wordpress_same_tree = (wordpress_regular(q) and repo == profile(q["project"])[0]
                           and integrated_tree == q["tree"])
    if wordpress_same_tree:
        parent = wordpress_owning_parent(q)
        need(parent not in (q["source"], integrated_source) and
             [v.get("sha") for v in integrated_commit.get("parents", [])] ==
             [parent, q["source"]], q["project"] + "_PRODUCT_PARENTS")
    app02_regular = app02_transition and app02_adjacent_merge(q)
    if app02_regular:
        parents = [x.get("sha") for x in integrated_commit.get("parents", [])]
        need(len(parents) == 2 and parents[1] == q["source"] and match(HEX, parents[0])
             and parents[0] not in (q["source"], integrated_source), "APP02_PRODUCT_PARENTS")
        previous = get(api, repo, "/git/commits/" + parents[0])
        need(previous.get("sha") == parents[0] and match(HEX, previous.get("tree", {}).get("sha"))
             and text_at(api, repo, previous["tree"]["sha"], "VERSION")[0].strip()
             == "2.5." + str(int(q["version"].rsplit(".", 1)[1]) - 1), "APP02_PREVIOUS_VERSION")
    app03_regular = repo == profile("APP03")[0] and app03_adjacent_merge(q)
    if app03_regular:
        parent = app03_owning_parent(q)
        need(parent not in (q["source"], integrated_source) and
             [x["sha"] for x in integrated_commit.get("parents", [])] == [parent, q["source"]],
             "APP03_PRODUCT_PARENTS")
        previous = get(api, repo, "/git/commits/" + parent)
        need(previous.get("sha") == parent and match(HEX, previous.get("tree", {}).get("sha")) and
             text_at(api, repo, previous["tree"]["sha"], "VERSION")[0].strip() ==
             "2.8." + str(int(q["version"].split(".")[-1]) - 1), "APP03_PREVIOUS_VERSION")
    dev03_regular = repo == profile("DEV03")[0] and dev03_dual(q) and tuple(map(int, q["version"].split("."))) > (0, 1, 1)
    if dev03_regular:
        product, retain = dev03_proofs(q)
        parent = retain["head"]
        need(parent not in (q["source"], integrated_source) and
             [x["sha"] for x in integrated_commit.get("parents", [])] == [parent, q["source"]],
             "DEV03_PRODUCT_PARENTS")
        previous = get(api, repo, "/git/commits/" + parent)
        need(previous.get("sha") == parent and match(HEX, previous.get("tree", {}).get("sha")), "GIT_COMMIT_TREE")
        prior = text_at(api, repo, previous["tree"]["sha"], "VERSION")[0].strip()
        need(match(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", prior)
             and tuple(map(int, prior.split("."))) < tuple(map(int, q["version"].split("."))),
             "DEV03_PREVIOUS_VERSION")
        if product["head"] != parent:
            relation = get(api, repo, "/compare/" + product["head"] + "..." + parent)
            need(relation.get("too_large") is not True and relation.get("status") == "ahead"
                 and relation.get("behind_by") == 0 and relation.get("merge_base_commit", {}).get("sha") == product["head"],
                 "DEV03_CONTROL_ANCESTRY")
    app07_regular = app07_controlled(q) and repo == profile("APP07")[0]
    need(bool(allowed) or app06_regular_same_tree or app03_regular or dev02_regular_same_tree or dev03_regular or app07_regular or wordpress_same_tree or
         (reviewed and q["project"] in ("APP03", "DEV01", "APP08") and repo == profile(q["project"])[0]),
         "INTEGRATION_MODE_NOT_ADOPTED")
    comparison = get(api, repo, "/compare/" + q["source"] + "..." + integrated_source)
    need(comparison.get("too_large") is not True, "INTEGRATION_DIFF_TRUNCATED")
    need(comparison.get("status") == "ahead" and comparison.get("behind_by") == 0 and
         type(comparison.get("ahead_by")) is int and comparison["ahead_by"] >= 1 and
         comparison.get("merge_base_commit", {}).get("sha") == q["source"],
         "ORIGINAL_SOURCE_NOT_MERGED")

    original = tree_inventory(api, repo, q["tree"])
    integrated = tree_inventory(api, repo, integrated_tree)
    if theme_patch(q):
        need(wordpress_same_tree, "APP101_RELEASE_IDENTITY")
        theme_patch_identity(api, repo, q, source_commit, wordpress_owning_parent(q), original)
    changed = sorted(path for path in set(original) | set(integrated)
                     if original.get(path) != integrated.get(path))
    # Normal merges still require exact live main, tested source ancestry,
    # non-truncated complete tree inventory and zero changed blobs.
    # This is integration identity only, NEVER machine/hold/release admission.
    if ((q["project"] == "APP01" and repo == profile("APP01")[0] and integrated_tree == q["tree"])
            or app02_regular or app06_regular_same_tree or app03_regular or dev02_regular_same_tree or wordpress_same_tree):
        need(not changed, "INTEGRATION_IDENTICAL_TREE_INVENTORY")
        return
    if dev03_regular:
        # All product and authority blobs stay identical. The single existing
        # workflow may differ only by the actual first-parent owning control.
        need(set(changed) <= {DEV03_WORKFLOW}, "DEV03_CONTROL_DIFF")
        before, after = original.get(DEV03_WORKFLOW), integrated.get(DEV03_WORKFLOW)
        parent_files = tree_inventory(api, repo, previous["tree"]["sha"])
        need(all(v is not None and v[:2] == ("blob", "100644") and
                 type(v[3]) is int and 0 < v[3] <= 2*1024*1024 for v in (before, after))
             and after == parent_files.get(DEV03_WORKFLOW), "DEV03_CONTROL_BLOB")
        return
    if any(path in INTEGRATION_PROTECTED_PATHS for path in changed):
        raise ValueError("INTEGRATION_VERSION_DRIFT")
    if any(path.startswith(INTEGRATION_PROTECTED_PREFIXES) for path in changed):
        raise ValueError("INTEGRATION_AUTHORITY_DRIFT")
    if app07_regular:
        need(bool(changed) and set(changed) <= APP07_CONTROL_FILES, "REVIEWED_CONTROL_DIFF")
        history = reviewed_control_history(api, repo, q["source"], q["tree"], integrated_source, integrated_tree,
                                           None, original, integrated)
        product, retain = app07_owning_proofs(q)
        app07_original_release_origin(api, repo, q, source_commit, history, product, retain)
        return
    if reviewed:
        if app08_recovery(q):
            app08_recovery_identity(api, repo, q, original, integrated, changed)
        elif q["project"] == "DEV01":
            dev01_control_identity(api, repo, q, original, integrated, changed)
        else:
            app03_control_identity(api, repo, q, original, integrated, changed)
        return
    if app03_transition:
        need(set(changed) == allowed, "INTEGRATION_DIFF_NOT_WHITELISTED")
        need(original.get(APP03_REVIEWED_WORKFLOW) == APP03_WORKFLOW_BEFORE and
             integrated.get(APP03_REVIEWED_WORKFLOW) == APP03_WORKFLOW_AFTER,
             "APP03_REVIEWED_WORKFLOW_DRIFT")
        need(original.get(APP03_REVIEWED_ARCH) == APP03_ARCH_BEFORE and
             integrated.get(APP03_REVIEWED_ARCH) == APP03_ARCH_AFTER,
             "APP03_REVIEWED_ARCH_DRIFT")
        return
    if app06_transition:
        need(set(changed) == allowed, "INTEGRATION_DIFF_NOT_WHITELISTED")
        if integrated_tree == APP06_INTEGRATED_TREE:
            for path, (before, after) in APP06_CONTROL_DIFF.items():
                need(original.get(path) == before and integrated.get(path) == after,
                     "APP06_REVIEWED_CONTROL_DRIFT")
        else:
            app06_integrated_review(api, repo, q, original, integrated)
        return
    if dev01_transition:
        need(set(changed) == allowed, "INTEGRATION_DIFF_NOT_WHITELISTED")
        for path, (before, after) in DEV01_V085_CONTROL_DIFF.items():
            need(original.get(path) == before and integrated.get(path) == after,
                 "DEV01_REVIEWED_CONTROL_DRIFT")
        return
    if app08_transition:
        need(set(changed) == allowed, "INTEGRATION_DIFF_NOT_WHITELISTED")
        for path, (before, after) in APP08_V015_CONTROL_DIFF.items():
            need(original.get(path) == before and integrated.get(path) == after,
                 "APP08_REVIEWED_CONTROL_DRIFT")
        return
    need(len(changed) == 1 and changed[0] in allowed, "INTEGRATION_DIFF_NOT_WHITELISTED")
    path = changed[0]
    entry = integrated.get(path)
    if app02_transition:
        need(original.get(path) == APP02_WORKFLOW_BEFORE and
             entry == APP02_WORKFLOW_AFTER, "APP02_REVIEWED_WORKFLOW_DRIFT")
    else:
        need(original.get(path) is None and entry is not None and entry[0] == "blob" and
             entry[1] == "100644" and entry[3] <= 2 * 1024 * 1024,
             "INTEGRATION_DIFF_NOT_ADDITION")


def tree_entry(api, repo, tree, path, *, tree_cache=None):
    parts = path.split("/")
    for i, part in enumerate(parts):
        key = (repo, tree)
        if tree_cache is not None and key in tree_cache:
            row = tree_cache[key]
        else:
            row = get(api, repo, "/git/trees/" + tree)
            need(row.get("sha") == tree and row.get("truncated") is False, "TREE_INVENTORY")
            if tree_cache is not None:
                tree_cache[key] = row
        # Validate each path independently, even when the immutable tree is reused.
        entries = [x for x in row["tree"] if x.get("path") == part]
        need(len(entries) == 1 and match(HEX, entries[0].get("sha")), "TREE_PATH")
        x = entries[0]
        if i < len(parts) - 1:
            need(x.get("type") == "tree" and x.get("mode") == "040000", "TREE_DIRECTORY")
            tree = x["sha"]
        else:
            need(x.get("type") == "blob" and x.get("mode") in ("100644", "100755") and
                 type(x.get("size")) is int and 0 <= x["size"] <= MAX_FILE, "REGULAR_GIT_FILE")
            return x
    raise ValueError("EMPTY_PATH")


def blob_data(api, repo, row):
    b = get(api, repo, "/git/blobs/" + row["sha"])
    need(b.get("sha") == row["sha"] and b.get("size") == row["size"] and b.get("encoding") == "base64" and
         isinstance(b.get("content"), str), "BLOB_METADATA")
    raw = base64.b64decode("".join(b["content"].splitlines()), validate=True)
    need(len(raw) == row["size"] and blob(raw) == row["sha"], "GIT_BLOB_BYTES")
    return raw


def segmented_zip_scope(repo, a, q):
    # Existing approved release assets only. No arbitrary repository, name,
    # directory, executable, or new product permission is introduced.
    if q is None or q.get("project") not in PROFILES:
        return False
    path = a["path"]
    parent, sep, name = path.rpartition("/")
    return (repo == profile(q["project"])[0] and bool(sep) and
            parent in ("private-hold", "release-inputs/v" + q["version"]) and
            name.endswith(".zip") and name in names(q["project"], q["version"]))


def prepare_segmented_zip(repo, a, q, raw):
    """Pure transport encoder for an already-tested original, never a writer.

    Product native jobs can reuse this exact format in their own private hold.
    The caller's original receipt and owning acceptance remain mandatory;
    this helper neither grants write access nor declares a product PASS.
    """
    need(segmented_zip_scope(repo, a, q), "UPDATE_SHARD_SCOPE")
    need(isinstance(raw, bytes) and pos(a["bytes"]) and a["bytes"] <= MAX_FILE
         and len(raw) == a["bytes"] and sha(raw) == a["sha256"] and blob(raw) == a["blob"],
         "SEGMENT_ORIGINAL_IDENTITY")
    encoded_length = 4 * ((len(raw) + 2) // 3)
    total_lines = (encoded_length + APP01_UPDATE_LINE_LENGTH - 1) // APP01_UPDATE_LINE_LENGTH
    count = (total_lines + APP01_UPDATE_LINES_PER_CHUNK - 1) // APP01_UPDATE_LINES_PER_CHUNK
    need(1 <= count <= APP01_UPDATE_MAX_CHUNKS, "UPDATE_SHARD_CHUNK_LIMIT")
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            need(archive.testzip() is None, "UPDATE_ZIP_INTEGRITY")
    except (zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError):
        raise ValueError("UPDATE_ZIP_INTEGRITY") from None
    path = a["path"]
    directory = path[:-4] + ".base64"
    manifest_path = directory + "/manifest.json"
    encoded = base64.b64encode(raw).decode("ascii")
    lines = [encoded[i:i + APP01_UPDATE_LINE_LENGTH]
             for i in range(0, len(encoded), APP01_UPDATE_LINE_LENGTH)]
    members, chunks = {}, []
    for index in range(count):
        part = lines[index * APP01_UPDATE_LINES_PER_CHUNK:(index + 1) * APP01_UPDATE_LINES_PER_CHUNK]
        body = "\n".join(part).encode("ascii")
        name = directory + "/part-" + str(index + 1).zfill(4) + ".txt"
        members[name] = body
        chunks.append(dict(index=index + 1, path=name, blob=blob(body), bytes=len(body),
                           lines=len(part), chars=sum(map(len, part))))
    identity = dict(project=q["project"], version=q["version"], asset_path=path,
                    encoding="base64", line_length=APP01_UPDATE_LINE_LENGTH, chunk_count=count,
                    original_bytes=a["bytes"], original_sha256=a["sha256"], original_git_blob_sha=a["blob"])
    manifest = dict(identity, schema=APP01_UPDATE_MANIFEST_SCHEMA, lines_per_chunk=APP01_UPDATE_LINES_PER_CHUNK,
                    total_base64_chars=encoded_length, total_lines=total_lines, chunks=chunks)
    body = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    need(len(body) <= 256 * 1024, "UPDATE_SHARD_MANIFEST_LIMIT")
    members[manifest_path] = body
    pointer = dict(identity, schema=APP01_UPDATE_POINTER_SCHEMA, manifest=manifest_path,
                   manifest_blob=blob(body), manifest_bytes=len(body), manifest_sha256=sha(body))
    members[path] = json.dumps(pointer, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return members


def read_base64_shards(api, repo, inventory, a, q, emit=False):
    need(segmented_zip_scope(repo, a, q), "UPDATE_SHARD_SCOPE")
    asset_path = a["path"]
    shard_dir = asset_path[:-4] + ".base64"
    manifest_path = shard_dir + "/manifest.json"

    pointer_row = inventory.get(asset_path)
    need(pointer_row is not None and pointer_row[0] == "blob" and
         pointer_row[1] == "100644" and pointer_row[3] <= 4096,
         "UPDATE_SHARD_POINTER")
    pointer_raw = blob_data(api, repo, {"sha": pointer_row[2], "size": pointer_row[3]})
    try:
        pointer = load(pointer_raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, TypeError):
        raise ValueError("UPDATE_SHARD_POINTER_FORMAT") from None
    pointer_fields = {
        "schema", "project", "version", "asset_path", "manifest",
        "manifest_blob", "manifest_bytes", "manifest_sha256", "encoding",
        "line_length", "chunk_count", "original_bytes", "original_sha256",
        "original_git_blob_sha",
    }
    need(isinstance(pointer, dict) and set(pointer) == pointer_fields,
         "UPDATE_SHARD_POINTER_FIELDS")
    need(pointer["schema"] == APP01_UPDATE_POINTER_SCHEMA and
         pointer["project"] == q["project"] and pointer["version"] == q["version"] and
         pointer["asset_path"] == asset_path and pointer["manifest"] == manifest_path and
         pointer["encoding"] == "base64" and
         pointer["line_length"] == APP01_UPDATE_LINE_LENGTH and
         pointer["original_bytes"] == a["bytes"] and
         pointer["original_sha256"] == a["sha256"] and
         pointer["original_git_blob_sha"] == a["blob"] and
         match(HEX, pointer["manifest_blob"]) and
         match(DIGEST, pointer["manifest_sha256"]) and
         type(pointer["manifest_bytes"]) is int and 0 < pointer["manifest_bytes"] <= 256 * 1024 and
         type(pointer["chunk_count"]) is int and
         1 <= pointer["chunk_count"] <= APP01_UPDATE_MAX_CHUNKS,
         "UPDATE_SHARD_POINTER_IDENTITY")

    manifest_row = inventory.get(manifest_path)
    need(manifest_row is not None and manifest_row[0] == "blob" and
         manifest_row[1] == "100644" and
         manifest_row[2] == pointer["manifest_blob"] and
         manifest_row[3] == pointer["manifest_bytes"],
         "UPDATE_SHARD_MANIFEST_BLOB")
    manifest_raw = blob_data(api, repo, {"sha": manifest_row[2], "size": manifest_row[3]})
    need(sha(manifest_raw) == pointer["manifest_sha256"], "UPDATE_SHARD_MANIFEST_SHA256")
    try:
        manifest = load(manifest_raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, TypeError):
        raise ValueError("UPDATE_SHARD_MANIFEST_FORMAT") from None
    manifest_fields = {
        "schema", "project", "version", "asset_path", "encoding",
        "line_length", "lines_per_chunk", "total_base64_chars", "total_lines",
        "chunk_count", "original_bytes", "original_sha256",
        "original_git_blob_sha", "chunks",
    }
    need(isinstance(manifest, dict) and set(manifest) == manifest_fields,
         "UPDATE_SHARD_MANIFEST_FIELDS")
    need(manifest["schema"] == APP01_UPDATE_MANIFEST_SCHEMA and
         manifest["project"] == q["project"] and manifest["version"] == q["version"] and
         manifest["asset_path"] == asset_path and manifest["encoding"] == "base64" and
         manifest["line_length"] == APP01_UPDATE_LINE_LENGTH and
         manifest["lines_per_chunk"] == APP01_UPDATE_LINES_PER_CHUNK and
         manifest["chunk_count"] == pointer["chunk_count"] and
         manifest["original_bytes"] == a["bytes"] and
         manifest["original_sha256"] == a["sha256"] and
         manifest["original_git_blob_sha"] == a["blob"],
         "UPDATE_SHARD_MANIFEST_IDENTITY")

    total_lines = manifest["total_lines"]
    total_chars = manifest["total_base64_chars"]
    chunks = manifest["chunks"]
    need(type(total_lines) is int and total_lines > 0 and
         type(total_chars) is int and total_chars == 4 * ((a["bytes"] + 2) // 3) and
         isinstance(chunks, list) and len(chunks) == pointer["chunk_count"] and
         total_lines == (total_chars + APP01_UPDATE_LINE_LENGTH - 1) // APP01_UPDATE_LINE_LENGTH and
         pointer["chunk_count"] == (total_lines + APP01_UPDATE_LINES_PER_CHUNK - 1) // APP01_UPDATE_LINES_PER_CHUNK,
         "UPDATE_SHARD_TOTALS")

    expected_paths = set()
    encoded_lines = []
    seen_lines = 0
    seen_chars = 0
    for index, item in enumerate(chunks, 1):
        need(isinstance(item, dict) and
             set(item) == {"index", "path", "blob", "bytes", "lines", "chars"},
             "UPDATE_SHARD_ENTRY_FIELDS")
        expected_path = shard_dir + "/part-" + str(index).zfill(4) + ".txt"
        need(type(item["index"]) is int and item["index"] == index and
             item["path"] == expected_path,
             "UPDATE_SHARD_ORDER")
        need(match(HEX, item["blob"]) and
             type(item["bytes"]) is int and item["bytes"] > 0 and
             type(item["lines"]) is int and type(item["chars"]) is int,
             "UPDATE_SHARD_ENTRY_IDENTITY")
        expected_lines = min(APP01_UPDATE_LINES_PER_CHUNK, total_lines - seen_lines)
        need(item["lines"] == expected_lines and
             item["bytes"] == item["chars"] + item["lines"] - 1 and
             (item["lines"] - 1) * APP01_UPDATE_LINE_LENGTH < item["chars"] <=
             item["lines"] * APP01_UPDATE_LINE_LENGTH,
             "UPDATE_SHARD_ENTRY_SIZE")
        row = inventory.get(expected_path)
        need(row is not None and row == ("blob", "100644", item["blob"], item["bytes"]),
             "UPDATE_SHARD_BLOB_IDENTITY")
        raw_chunk = blob_data(api, repo, {"sha": row[2], "size": row[3]})
        try:
            chunk_text = raw_chunk.decode("ascii")
        except UnicodeDecodeError:
            raise ValueError("UPDATE_SHARD_ASCII") from None
        need("\r" not in chunk_text and not chunk_text.endswith("\n") and
             len(chunk_text) == item["bytes"] and len(raw_chunk) == item["bytes"],
             "UPDATE_SHARD_TEXT_SIZE")
        lines = chunk_text.split("\n")
        need(len(lines) == item["lines"] and
             sum(len(line) for line in lines) == item["chars"],
             "UPDATE_SHARD_LINE_COUNT")
        for offset, line in enumerate(lines):
            global_line = seen_lines + offset
            if global_line < total_lines - 1:
                need(len(line) == APP01_UPDATE_LINE_LENGTH and
                     match(r"[A-Za-z0-9+/]{128}", line),
                     "UPDATE_SHARD_LINE_FORMAT")
            else:
                need(1 <= len(line) <= APP01_UPDATE_LINE_LENGTH and
                     (match(r"[A-Za-z0-9+/]{1,128}", line) or
                      match(r"[A-Za-z0-9+/]{1,127}={1,2}", line)),
                     "UPDATE_SHARD_FINAL_LINE_FORMAT")
        encoded_lines.extend(lines)
        seen_lines += len(lines)
        seen_chars += item["chars"]
        expected_paths.add(expected_path)

    present_paths = {path for path in inventory
                     if path.startswith(shard_dir + "/") and path != manifest_path}
    need(present_paths == expected_paths, "UPDATE_SHARD_INVENTORY")
    need(seen_lines == total_lines and seen_chars == total_chars,
         "UPDATE_SHARD_TOTALS")
    encoded = "".join(encoded_lines)
    need(len(encoded) == total_chars, "UPDATE_SHARD_BASE64_LENGTH")
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (ValueError, TypeError):
        raise ValueError("UPDATE_SHARD_BASE64_DECODE") from None
    need(len(raw) == a["bytes"], "ORIGINAL_BYTES")
    need(sha(raw) == a["sha256"], "ORIGINAL_SHA256")
    need(blob(raw) == a["blob"], "ORIGINAL_GIT_BLOB")
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            need(archive.testzip() is None, "UPDATE_ZIP_INTEGRITY")
    except (zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError):
        raise ValueError("UPDATE_ZIP_INTEGRITY") from None
    if emit:
        # Keep the original APP01 evidence labels for the existing consumer.
        legacy = q["project"] == "APP01" and asset_path == "private-hold/VF_Start_V" + q["version"] + "_UPDATE.zip"
        label = "UPDATE" if legacy else "ASSET"
        print("SHARED_PUBLISHER_" + label + "_REASSEMBLED=PASS;STORAGE=SEGMENTED_BASE64;CHUNKS=" +
              str(len(chunks)) + ";BYTES=" + str(len(raw)) + ";SHA256=" + sha(raw) +
              ";GIT_BLOB=" + blob(raw), flush=True)
        print("SHARED_PUBLISHER_" + label + "_ZIP_INTEGRITY=PASS", flush=True)
    return raw


def read_blob(api, repo, tree, a, q=None, emit=False, *, tree_cache=None):
    # Preserve the original APP01 tree/inventory checks. Other direct Git
    # blobs keep the existing hierarchical lookup and regular-file check.
    legacy = (q is not None and q.get("project") == "APP01" and
              a["path"] == "private-hold/VF_Start_V" + q["version"] + "_UPDATE.zip")
    if legacy:
        inventory = tree_inventory(api, repo, tree)
        entry = inventory.get(a["path"])
        need(entry is not None and entry[0] == "blob" and entry[1] == "100644",
             "ORIGINAL_TREE_ENTRY")
        if entry[2] == a["blob"] and entry[3] == a["bytes"]:
            raw = blob_data(api, repo, {"sha": entry[2], "size": entry[3]})
            need(sha(raw) == a["sha256"], "ORIGINAL_SHA256")
            return raw
        return read_base64_shards(api, repo, inventory, a, q, emit)
    row = (tree_entry(api, repo, tree, a["path"], tree_cache=tree_cache)
           if tree_cache is not None else tree_entry(api, repo, tree, a["path"]))
    if (row["sha"] != a["blob"] or row["size"] != a["bytes"]) and segmented_zip_scope(repo, a, q):
        inventory = tree_inventory(api, repo, tree)
        need(inventory.get(a["path"]) == ("blob", row["mode"], row["sha"], row["size"]),
             "ORIGINAL_TREE_ENTRY")
        return read_base64_shards(api, repo, inventory, a, q, emit)
    need(row["sha"] == a["blob"] and row["size"] == a["bytes"], "ORIGINAL_TREE_ENTRY")
    raw = blob_data(api, repo, row)
    need(sha(raw) == a["sha256"], "ORIGINAL_SHA256")
    return raw


def text_at(api, repo, tree, path):
    row = tree_entry(api, repo, tree, path)
    need(row["size"] <= 2 * 1024 * 1024, "AUTHORITY_SIZE")
    return blob_data(api, repo, row).decode("utf-8"), row["sha"]


def gov_registry(api, gov):
    main_is(api, GOV, gov)
    g = get(api, GOV, "/git/commits/" + gov)
    need(g.get("sha") == gov and match(HEX, g.get("tree", {}).get("sha")), "GOV_COMMIT")
    gt = g["tree"]["sha"]
    current, _ = text_at(api, GOV, gt, "CURRENT.md")
    need("skill-release" in current and "Formal Release" in current, "GOV_CURRENT")
    registry = load(text_at(api, GOV, gt, REGISTRY)[0])
    need(registry.get("schema") == "vf.git-repository-registry.v1", "GOV_REGISTRY_SCHEMA")
    return registry


def registry_scope(registry, project):
    repo, rid, protocol, _ = profile(project)
    rows = [r for r in registry["repositories"] if r.get("repository_id") == rid]
    role = {"estate_role": "INFRASTRUCTURE"} if project == "SYS02" else {"project_id": protocol}
    need(len(rows) == 1 and all(rows[0].get(k) == v for k,v in {
         "repository": repo, "visibility": "private", **role,
         "expected_default_branch": "main", "lifecycle": "ACTIVE",
         "route_status": "CURRENT_ROUTE", "source_class": "VF_OWNED"}.items()), "GOV_SCOPE")


def gov_owning(api, q):
    registry_scope(gov_registry(api, q["gov"]), q["project"])
    repo = scope(api, q["project"])
    main_identity(api, repo, q)
    version_path = "update-core/php/VERSION" if sys02_module(q) else "VERSION"
    need(text_at(api, repo, q["tree"], version_path)[0].strip() == q["version"], "OWNING_VERSION")
    need(text_at(api, repo, q["tree"], "docs/authority/CURRENT.md")[1] == q["owning"], "OWNING_CURRENT")
    hold = commit_tree(api, repo, q["hold"], q["hold_tree"])
    cmp = get(api, repo, "/compare/" + q["source"] + "..." + q["hold"])
    need(cmp.get("status") == "ahead" and cmp.get("merge_base_commit", {}).get("sha") == q["source"], "HOLD_SOURCE_ANCESTRY")
    if sys02_module(q):
        need([p.get("sha") for p in hold.get("parents", [])] == [q["source"]], "SYS02_HOLD_PARENT")
        ref = get(api, repo, "/git/ref/heads/hold/update-core-php-v" + q["version"] + "-" + q["source"][:7])
        need(ref.get("object", {}).get("sha") == q["hold"], "SYS02_HOLD_REF")
        original = tree_inventory(api, repo, q["tree"])
        retained = tree_inventory(api, repo, q["hold_tree"])
        expected = {x["path"] for x in q["assets"]} | {"release-hold/MODULE_CANDIDATE.json", "release-hold/SHA256SUMS"}
        need(not (set(original) & expected) and set(retained) == set(original) | expected and
             all(retained[k] == v for k,v in original.items()) and
             all(retained[k][:2] == ("blob", "100644") for k in expected), "SYS02_HOLD_DIFF")
    if app08_recovery(q):
        need([p.get("sha") for p in hold.get("parents", [])] == [q["source"]], "APP08_RECOVERY_HOLD_PARENT")
        ref=get(api,repo,"/git/ref/heads/private-hold/app08-v"+q["version"])
        need(ref.get("ref")=="refs/heads/private-hold/app08-v"+q["version"] and ref.get("object",{}).get("sha")==q["hold"],"APP08_RECOVERY_HOLD_REF")
    if app07_controlled(q):
        need([p.get("sha") for p in hold.get("parents", [])] == [q["source"]], "APP07_HOLD_PARENT")
        ref = get(api, repo, "/git/ref/heads/private-hold/app07-v" + q["version"])
        need(ref.get("object", {}).get("sha") == q["hold"], "APP07_HOLD_REF")
    if app101_release_transition(q) or theme_patch(q):
        need([p.get("sha") for p in hold.get("parents",[])]==[q["source"]],"APP101_HOLD_PARENT")
        ref=get(api,repo,"/git/ref/heads/private-hold/app101-v"+q["version"])
        need(ref.get("object",{}).get("sha")==q["hold"],"APP101_HOLD_REF")
    if dev03_dual(q):
        need([p.get("sha") for p in hold.get("parents", [])] == [q["source"]], "DEV03_HOLD_PARENT")
        ref = get(api, repo, "/git/ref/heads/private-hold/dev03-v" + q["version"])
        need(ref.get("object", {}).get("sha") == q["hold"], "DEV03_HOLD_REF")
    return repo


def app07_missing_ref_recovery(q, product, retain):
    """Exact proven pre-push missing-reservation origin, not a generic failed Run."""
    identity = {"project":"APP07","version":"0.1.7","source":"e6a00e6dd8b9d9ea7979983d169bc650daa47799","tree":"8a6ebd29db0ba2d2a6b908fec282595a86fca84c","hold":"9443726e21e8e1708840d0372e31f53243b24018","hold_tree":"ece12680757f21361cf19402442a42726ad22cd3"}
    return (all(q.get(k) == v for k, v in identity.items())
            and product["run"] == 52146900109 and product["job"] == 161248550689
            and product["head"] == q["source"] and product["attempt"] == 1
            and retain["run"] == 52151043989 and retain["job"] == 161261791750
            and retain["head"] == "40bf4419226689713518916d4d7b44168359f691" and retain["attempt"] == 1
            and match(HEX, q.get("integrated_source")) and match(HEX, q.get("integrated_tree"))
            and (q["integrated_source"] != retain["head"]
                 or q["integrated_tree"] == "65fe58bee1f7c535d0d9b66cdb4a7d615a689acc"))


def app07_missing_ref_origin(q, old_jobs, new_jobs, product, retain, product_raw, failed_raw, raw):
    def job(rows, jid, name, proof, conclusion, required, failures=()):
        found = [j for j in rows if j.get("id") == jid and j.get("name") == name
                 and j.get("run_id") == proof["run"] and j.get("head_sha") == proof["head"]
                 and j.get("status") == "completed" and j.get("conclusion") == conclusion
                 and j.get("runner_id") == 21 and j.get("runner_name") == "VF-P01-HyperV"
                 and j.get("labels") == ["vf-p01"]]
        need(len(found) == 1, "APP07_MISSING_REF_JOBS")
        rows = found[0].get("steps", [])
        steps = {s["name"]: s["conclusion"] for s in rows}
        need(len(rows) == len(steps) and all(steps.get(n) == "success" for n in required)
             and all(c in ("success", "skipped", "failure") for c in steps.values())
             and {n for n,c in steps.items() if c == "failure"} == set(failures),
             "APP07_MISSING_REF_STEPS")

    def skipped(rows, proof, inventory):
        for jid,name in inventory:
            found = [j for j in rows if j.get("id") == jid and j.get("name") == name
                     and j.get("run_id") == proof["run"] and j.get("head_sha") == proof["head"]
                     and j.get("status") == "completed" and j.get("conclusion") == "skipped"
                     and not j.get("runner_id") and not j.get("runner_name") and not j.get("steps")]
            need(len(found) == 1, "APP07_MISSING_REF_JOBS")

    need(len(old_jobs) == len(new_jobs) == 3, "APP07_MISSING_REF_JOBS")
    job(old_jobs, product["job"], "native-heavy", product, "success", (
        "Trusted exact native request and fresh workspace",
        "Exact native Git checkout (no external Action download)", APP07_PRODUCT_STEP,
        "Retain qualified original spool for same-run private Hold", "Always erase only admitted checkout"))
    common = ("Reserve run-owned Hold workspace", "Read pinned shared Hold transport",
              "Clean only run-owned shared checkout")
    job(old_jobs, 161249917355, "retained-stable-originals", product, "failure",
        common, (APP07_RETAIN_STEP,))
    job(new_jobs, retain["job"], "retained-stable-originals", retain, "success",
        common + (APP07_RETAIN_STEP,))
    skipped(old_jobs, product, ((161249919972,"retained-development-experience"),))
    skipped(new_jobs, retain, ((161261793252,"native-heavy"),
                               (161261793556,"retained-development-experience")))
    # Reuse existing strict timestamped, uncolored log parsing.
    pl = app08_log_lines(product_raw, "native-heavy")
    need(all(pl.count(x) == 1 for x in ("VF_NATIVE_SOURCE="+q["source"], "VF_NATIVE_TREE="+q["tree"],
        "P11_PREPUBLICATION_LOCAL_TRANSACTION=PASS;FROM=0.1.5;TO=0.1.7;REMOTE_APPLY_NOT_CLAIMED",
        "VF_STABLE_FINAL_ORIGINALS=PASS;VERSION=0.1.7",
        "VF_STABLE_ORIGINAL_SPOOL=READY;NO_ARTIFACT_UPLOAD", "VF_NATIVE_WORKSPACE_CLEANUP=PASS")),
        "APP07_MISSING_REF_PRODUCT_LOG")
    fl = app08_log_lines(failed_raw, "retained-stable-originals")
    ledgers = [load(v.strip().removeprefix("VF_ACCEPTED_ORIGINALS: ")) for v in fl
               if v.strip().startswith("VF_ACCEPTED_ORIGINALS: ")]
    ledger = {file_name(a):{k:a[k] for k in ("bytes","sha256","blob")} for a in q["assets"]}
    need(ledgers == [dict(project="APP07",version=q["version"],source=q["source"],tree=q["tree"],
                         main=q["source"],main_tree=q["tree"],pr=184,run_id=product["run"],assets=ledger)],
         "APP07_MISSING_REF_LEDGER")
    seq = [(i,m.group(1)) for i,v in enumerate(fl)
           if (m:=re.search(r'shared_private_hold[.]py", line [0-9]+, in (retain|check_reserved|checked_ref)$',v))]
    http = [i for i,v in enumerate(fl) if v=="urllib.error.HTTPError: HTTP Error 404: Not Found"]
    need(any(a<b<c<d for a,x in seq for b,y in seq for c,z in seq for d in http
             if (x,y,z)==("retain","check_reserved","checked_ref"))
         and all(v=="urllib.error.HTTPError: HTTP Error 404: Not Found" for v in fl
                 if v.startswith("urllib.error.HTTPError:"))
         and fl.count("VF_STABLE_HOLD_WORKSPACE_CLEANUP=PASS")==1
         and not any(v.startswith(("VF_STABLE_HOLD=PASS","VF_STABLE_REMOTE_ORIGINALS=")) for v in fl),
         "APP07_MISSING_REF_FAILURE_LOG")
    lines = app08_log_lines(raw, "retained-stable-originals")
    need(all(lines.count(x)==1 for x in ("VF_STABLE_MISSING_REF_RECOVERY_PREFLIGHT=PASS",
             "VF_STABLE_HOLD_WORKSPACE_CLEANUP=PASS")), "APP07_MISSING_REF_RETAIN_LOG")
    return 161249917355, lines


def app07_recovery_witness(q, old_jobs, new_jobs, raw, *, product_raw=None, failed_raw=None):
    product, retain = app07_owning_proofs(q)
    need(product["run"] != retain["run"], "APP07_RECOVERY_SCOPE")
    if app07_missing_ref_recovery(q, product, retain):
        old_id, lines = app07_missing_ref_origin(q, old_jobs, new_jobs, product, retain, product_raw, failed_raw, raw)
    else:
        need(product_raw is None and failed_raw is None, "APP07_RECOVERY_SCOPE")
        old = [j for j in old_jobs if j.get("name") == "retained-stable-originals"
               and j.get("status") == "completed" and j.get("conclusion") == "cancelled"
               and not j.get("runner_id") and not j.get("runner_name") and not j.get("steps")
               and set(j.get("labels", [])) == {"self-hosted", "Linux", "X64", "vf-p01"}]
        skipped = [j for j in new_jobs if j.get("name") == "native-heavy"
                   and j.get("status") == "completed" and j.get("conclusion") == "skipped"
                   and not j.get("runner_id") and not j.get("runner_name") and not j.get("steps")]
        need(len(old_jobs) == len(new_jobs) == 2 and len(old) == len(skipped) == 1
             and pos(old[0].get("id")) and old[0]["id"] not in (product["job"], retain["job"]),
             "APP07_RECOVERY_ZERO_STEP")
        # Use only timestamped records from the already-bound retention job.
        # gh run view can add job/step display labels; never count script echoes.
        need(type(raw) is bytes and 0 < len(raw) <= 64 * 1024 * 1024, "APP07_HISTORY_LOG_SIZE")
        lines = []
        for line in raw.decode("utf-8", errors="replace").splitlines():
            m = re.fullmatch(r"(?:retained-stable-originals\t[^\t]+\t)?\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z (.*)", line)
            if m:
                lines.append(re.sub(r"\x1b\[[0-9;]+m", "", m.group(1)).strip(" \t"))
        old_id = old[0]["id"]
    origin = "VF_STABLE_HOLD_RECOVERY_ORIGIN=PASS;RUN=" + str(product["run"]) + ";JOB=" + str(product["job"]) + ";OLD_HOLD_JOB=" + str(old_id)
    passed = "VF_STABLE_HOLD=PASS;ORIGIN_JOB=" + str(product["job"])
    witnesses = [x.removeprefix("VF_STABLE_REMOTE_ORIGINALS=") for x in lines if x.startswith("VF_STABLE_REMOTE_ORIGINALS=")]
    need(lines.count(origin) == lines.count(passed) == len(witnesses) == 1, "APP07_RECOVERY_LOG")
    row = load(witnesses[0])
    repo, rid, _, _ = profile("APP07")
    need(isinstance(row, dict) and row.get("repository") == repo and row.get("repository_id") == rid
         and row.get("ref") == "refs/heads/private-hold/app07-v" + q["version"]
         and all(row.get(k) == q[k] for k in ("source", "tree", "hold", "hold_tree"))
         and isinstance(row.get("assets"), list) and len(row["assets"]) == len(q["assets"])
         and {file_name(a): a for a in row["assets"]} == assets(q), "APP07_RECOVERY_BYTES")


def sys02_consumer_lines(raw):
    # GitHub CLI can prepend job/step display labels to timestamped records.
    need(type(raw) is bytes and 0 < len(raw) <= 64 * 1024 * 1024, "SYS02_CONSUMER_LOG")
    lines = []
    for line in raw.decode("utf-8", errors="replace").splitlines():
        m = re.fullmatch(r"(?:native-heavy\t[^\t]+\t)?\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z (.*)", line)
        if m:
            lines.append(re.sub(r"\x1b\[[0-9;]+m", "", m.group(1)).strip(" \t"))
    return lines


def sys02_consumer_proof(api, q, repo, proof, run, job):
    consumer_repo = scope(api, "APP08")
    need(run.get("event") == "issue_comment" and run.get("head_branch") == "main" and
         run.get("path", "").split("@")[0] == ".github/workflows/vf-native-heavy.yml" and
         owner(run.get("actor", {})) and owner(run.get("triggering_actor", {})) and
         job.get("name") == "native-heavy" and all(
             any(x.get("name") == step and x.get("conclusion") == "success" for x in job.get("steps", []))
             for step in ("Trusted Owner event and exact request identity",
                          "Verify live same-repository Owner PR identity",
                          "Exact native Git checkout (no external Action download)",
                          SYS02_CONSUMER_STEP, "Always erase only admitted checkout")),
         "SYS02_CONSUMER_PROOF")
    origin = commit_tree(api, consumer_repo, q["consumer_source"], q["consumer_tree"])
    inventory = tree_inventory(api, consumer_repo, q["consumer_tree"])
    transport = ("GitHubClient.php", "RepositoryIdentity.php")
    legacy = transport + ("UpdateCore.php", "UpgradeConfirmation.php")
    tracked = {k for k in inventory if k.startswith("vendor/")}
    modern = tracked == {"vendor/" + name for name in transport}
    need(modern or tracked == {"vendor/" + name for name in legacy}, "SYS02_CONSUMER_BYTES")
    if modern:
        # The issued browser exercise is trusted only on the exact merged control.
        need(proof["head"] == run.get("head_sha") == q["consumer_source"]
             and len(origin.get("parents", [])) == 2 and
             any(x.get("name") == "Exact native Git checkout of trusted specialist control"
                 and x.get("conclusion") == "success" for x in job["steps"]), "SYS02_CONSUMER_PROOF")
    blobs = []
    cache = {}
    for name in (transport if modern else legacy):
        owning = tree_entry(api, repo, q["tree"], "update-core/php/src/" + name, tree_cache=cache)
        consumer = inventory["vendor/" + name]
        need(consumer[:2] == ("blob", "100644") and consumer[3] > 0
             and owning["sha"] == consumer[2], "SYS02_CONSUMER_BYTES")
        blobs.append(consumer[2])
    # Select the existing exact-attempt reader before the request; never fallback.
    raw = exact_history_log(consumer_repo, proof["run"], proof["job"])
    lines = sys02_consumer_lines(raw)
    markers = ("VF_NATIVE_SOURCE=" + q["consumer_source"], "VF_NATIVE_TREE=" + q["consumer_tree"],
               "P12_LIVE_ORIGINAL_FULL=PASS", "P12_LIVE_ORIGINAL_INSTALL=PASS",
               ("P12_LIVE_EXACT_TRANSPORT_OVERLAY=PASS" if modern else "P12_LIVE_EXACT_CONFIRMATION_OVERLAY=PASS"),
               "P12_LIVE_READ_AUTH_AND_SENTINEL=PASS",
               "P12_LIVE_OFFICIAL_ASSET_AND_ROLLBACK=PASS", "P12_LIVE_BROWSER_CLICK_AND_REFRESH=PASS",
               "P12_LIVE_SAME_VERSION_NO_REPEAT=PASS", "P12_LIVE_DATA_BACKUP_AND_PERSISTED_RECEIPT=PASS",
               "VF_NATIVE_WORKSPACE_CLEANUP=PASS")
    if modern:
        # The two runtime class blobs must match BOTH trees. The owning module
        # version and complete ZIP contents are still checked independently.
        identity = "P12_SYS02_MODULE=" + ":".join((q["version"], q["source"], q["tree"]))
        need([x for x in lines if x.startswith("P12_SYS02_MODULE=")] == [identity],
             "SYS02_CONSUMER_LOG")
        binding = "P12_SYS02_TRANSPORT_BLOBS=" + " ".join(blobs)
        need([x for x in lines if x.startswith("P12_SYS02_TRANSPORT_BLOBS=")] == [binding],
             "SYS02_CONSUMER_LOG")
        markers += ("P12_SYS02_ISSUED_PREDECESSOR_LIVE_CONSUMER=PASS",)
    else:
        markers += ("P12_SYS02_" + q["version"].replace(".", "") + "_ISSUED_PREDECESSOR_LIVE_CONSUMER=PASS",)
    need(all(lines.count(x) == 1 for x in markers), "SYS02_CONSUMER_LOG")


def proof_refs(api, q, repo):
    app07 = app07_owning_proofs(q) if app07_controlled(q) else None
    split = app07 is not None and app07[0]["run"] != app07[1]["run"]
    missing_ref = split and app07_missing_ref_recovery(q, *app07)
    app07_jobs = {}
    app08 = app08_recovery_request(q) if app08_recovery(q) else None
    app08_jobs = {}
    # The exact Owner GO independently approves semantic applicability and
    # source/asset relation; generic transport checks the actual cited jobs,
    # never claims that arbitrary success replaces owning product acceptance.
    for p in q["proofs"]:
        if sys02_module(q) and p["repo"] == "APP08":
            rrepo, rid = profile("APP08")[:2]
        else:
            rrepo, rid = (REPO, RID) if p["repo"] == "SYS03" else (repo, profile(q["project"])[1])
        r = get(api, rrepo, "/actions/runs/" + str(p["run"]))
        j = get(api, rrepo, "/actions/runs/" + str(p["run"]) + "/attempts/" + str(p["attempt"]) + "/jobs?per_page=100")
        expected_outcome = ("failure" if app08 and p == app08[1] else
                            ("failure" if missing_ref else "cancelled") if split and p == app07[0] else "success")
        need(r.get("id") == p["run"] and r.get("repository", {}).get("id") == rid and r.get("head_sha") == p["head"] and
             r.get("run_attempt") == p["attempt"] and r.get("status") == "completed" and r.get("conclusion") == expected_outcome and
             j.get("total_count", 101) == len(j.get("jobs", [])) <= 100, "PROOF_RUN")
        found = [x for x in j["jobs"] if x.get("id") == p["job"]]
        need(len(found) == 1 and found[0].get("run_id") == p["run"] and found[0].get("conclusion") == "success" and
             any(x.get("name") == p["step"] and x.get("conclusion") == "success" for x in found[0].get("steps", [])), "PROOF_JOB")
        if app08 and p["repo"]=="OWNING":
            workflow=".github/workflows/ci.yml" if p==app08[2] else APP08_RECOVERY_WORKFLOW
            need(r.get("event")=="issue_comment" and r.get("head_branch")=="main"
                 and r.get("path","").split("@")[0]==workflow and owner(r.get("actor",{}))
                 and owner(r.get("triggering_actor",{})), "APP08_RECOVERY_RUN")
            app08_jobs[p["step"]]=j["jobs"]
        if sys02_module(q) and p["repo"] == "APP08":
            sys02_consumer_proof(api, q, repo, p, r, found[0])
        if app07 is not None and p["repo"] == "OWNING":
            retain = p["step"] == APP07_RETAIN_STEP
            job = found[0]
            if split:
                app07_jobs[p["step"]] = j["jobs"]
                if retain:
                    need(job.get("labels") == ["vf-p01"], "APP07_RECOVERY_ROUTING")
            checks = (("Reserve run-owned Hold workspace", "Read pinned shared Hold transport",
                       APP07_RETAIN_STEP, "Clean only run-owned shared checkout") if retain else
                      ("Trusted exact native request and fresh workspace",
                       "Exact native Git checkout (no external Action download)",
                       APP07_PRODUCT_STEP, "Retain qualified original spool for same-run private Hold",
                       "Always erase only admitted checkout"))
            need(r.get("event") == "issue_comment" and r.get("head_branch") == "main"
                 and r.get("path", "").split("@")[0] == ".github/workflows/vf-native-heavy.yml"
                 and owner(r.get("actor", {})) and owner(r.get("triggering_actor", {}))
                 and job.get("name") == ("retained-stable-originals" if retain else "native-heavy")
                 and job.get("runner_name") == "VF-P01-HyperV"
                 and all(any(s.get("name") == name and s.get("conclusion") == "success"
                             for s in job.get("steps", [])) for name in checks), "APP07_MACHINE_PROOF")
        if (app101_release_transition(q) or theme_patch(q)) and p["repo"]=="OWNING":
            retain=p["step"]==APP101_RETAIN_STEP
            job=found[0]
            steps=(APP101_RETAIN_STEP,) if retain else (
                "Admit exact same-repository Owner request","Verify exact issued APP101 predecessor original",
                APP101_PRODUCT_STEP,"Always clean this admitted checkout")
            need(r.get("event")=="issue_comment" and r.get("head_branch")=="main" and
                 r.get("path","").split("@")[0]==APP101_RELEASE_FLOW and
                 owner(r.get("actor",{})) and owner(r.get("triggering_actor",{})) and
                 job.get("name")==("retain-version-package" if retain else "native") and
                 job.get("runner_name")=="VF-S01-C01-HyperV" and all(
                     any(x.get("name")==step and x.get("conclusion")=="success" for x in job.get("steps",[]))
                     for step in steps),"APP101_MACHINE_PROOF")
            if theme_patch(q):
                raw = get(api, repo, "/actions/jobs/"+str(job["id"])+"/logs", binary=True)
                spec = assets(q)["vf-tools-theme_V"+q["version"]+".zip"]
                if retain:
                    product = next(v for v in q["proofs"] if v["step"] == APP101_PRODUCT_STEP)
                    marker = ("APP101_VERSION_HOLD=PASS;RUN="+str(p["run"])+";JOB="+str(product["job"])
                              +";HOLD="+q["hold"]+";TREE="+q["hold_tree"]+";FILES=3;ISSUED=NO")
                else:
                    marker = ("APP101_VERSION_UPGRADE=PASS;SOURCE="+q["source"]+";TREE="+q["tree"]
                              +";BYTES="+str(spec["bytes"])+";SHA256="+spec["sha256"]+";ISSUED=NO;PRODUCTION=NO")
                need(app06_job_lines(raw).count(marker)==1, "APP101_MACHINE_PROOF")
        if dev03_dual(q) and p["repo"] == "OWNING":
            retain = p["step"] == DEV03_RETAIN_STEP
            job = found[0]
            need(r.get("event") == "issue_comment" and r.get("head_branch") == "main"
                 and r.get("path", "").split("@")[0] == DEV03_WORKFLOW
                 and owner(r.get("actor", {})) and owner(r.get("triggering_actor", {}))
                 and job.get("name") == ("retain" if retain else "native")
                 and any(t.get("name") == ("Clean only retention control workspace" if retain else
                     "Always clean this admitted checkout") and t.get("conclusion") == "success"
                     for t in job.get("steps", [])), "DEV03_MACHINE_PROOF")
    if app08:
        reviewed,product,control,retain=app08
        app08_recovery_witness(q,app08_jobs[APP08_RECOVERY_PRODUCT],app08_jobs[APP08_RECOVERY_CONTROL],app08_jobs[APP08_RECOVERY_RETAIN],
            exact_history_log(repo,product["run"],product["job"]),exact_history_log(repo,product["run"],reviewed["failed_hold"]),
            exact_history_log(repo,control["run"],control["job"]),exact_history_log(repo,retain["run"],retain["job"]))
    if split:
        # Same existing read-only exact-attempt path as SYS02/DEV01.
        # Select before a request, never fallback or change credentials.
        raw = exact_history_log(repo, app07[1]["run"], app07[1]["job"])
        if missing_ref:
            product_raw = exact_history_log(repo, app07[0]["run"], app07[0]["job"])
            failed_raw = exact_history_log(repo, app07[0]["run"], 161249917355)
            app07_recovery_witness(q, app07_jobs[APP07_PRODUCT_STEP], app07_jobs[APP07_RETAIN_STEP], raw,
                                   product_raw=product_raw, failed_raw=failed_raw)
        else:
            app07_recovery_witness(q, app07_jobs[APP07_PRODUCT_STEP], app07_jobs[APP07_RETAIN_STEP], raw)


def owner(row):
    return row.get("id") == OID and row.get("login") == OWNER


def fresh(c):
    need(owner(c.get("user", {})) and c.get("author_association") == "OWNER" and
         isinstance(c.get("created_at"), str) and c.get("created_at") == c.get("updated_at"), "UNEDITED_OWNER_GO")
    age = (dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(c["created_at"].replace("Z", "+00:00"))).total_seconds()
    need(0 <= age <= 3600, "STALE_GO")


class App03MergeEvidence:
    """Read merged PR metadata in the authorized read phase of this run.

    Only the three private PR routes used by reviewed_control are eligible.
    The writer still reads live Git objects, main, public proofs and releases.
    It reruns the complete identity algorithm and cannot supply new PR data.
    """
    prefix = "repos/" + profile("APP03")[0]
    routes = (r"/pulls/[1-9][0-9]*(?:/files\?per_page=100)?",
              r"/commits/[0-9a-f]{40}/pulls\?per_page=100")

    def __init__(self, api, records=None, *, project="APP03"):
        need(project in ("APP03","DEV01","APP07","APP08"),"PRIVATE_REVIEW_SCOPE")
        self.prefix = "repos/" + profile(project)[0]
        self.api = api
        self.collect = records is None
        self.records = {} if self.collect else records
        need(isinstance(self.records, dict), "PRIVATE_REVIEW_RECORD")

    @staticmethod
    def project(route, row):
        if route.startswith("/commits/"):
            return [{k: r[k] for k in ("number", "state", "merged_at", "merge_commit_sha")} for r in row]
        if "/files?" in route:
            return [{k: r[k] for k in ("filename", "status", "sha")} for r in row]
        need(row["merged"] is True and row["state"] == "closed", "REVIEWED_CONTROL_PR")
        pr = {k: row[k] for k in ("number", "state", "merged", "merge_commit_sha", "changed_files")}
        for field in ("user", "merged_by"):
            pr[field] = {k: row[field][k] for k in ("id", "login")}
        for side, key in (("base", "ref"), ("head", "sha")):
            repo = {k: row[side]["repo"][k] for k in ("id", "full_name", "private")}
            pr[side] = {key: row[side][key], "repo": repo}
        return pr

    def call(self, path, **kw):
        route = path[len(self.prefix):] if path.startswith(self.prefix + "/") else ""
        if not any(match(pattern, route) for pattern in self.routes):
            return self.api.call(path, **kw)
        need(not kw, "PRIVATE_REVIEW_OPERATION")
        if self.collect:
            row = self.project(route, self.api.call(path))
            need(self.records.setdefault(route, row) == row, "PRIVATE_REVIEW_DRIFT")
        need(route in self.records, "PRIVATE_REVIEW_RECORD")
        return self.records[route]

    def upload(self, *args):
        need(not self.collect, "READ_ONLY_OPERATION")
        return self.api.upload(*args)


def app03_review_probe(api):
    """Exercise the PR read required by reviewed_control, without any write."""
    repo = scope(api, "APP03")
    print("SHARED_PUBLISHER_PROBE=REVIEWED_CONTROL_PR_GET", flush=True)
    rows = get(api, repo, "/pulls?state=closed&per_page=1")
    need(isinstance(rows, list) and len(rows) == 1 and pos(rows[0].get("number")),
         "REVIEWED_CONTROL_INVENTORY")
    path = "/pulls/" + str(rows[0]["number"])
    pr = get(api, repo, path)
    need(pr.get("number") == rows[0]["number"] and pr.get("state") == "closed" and
         pr["base"]["repo"]["id"] == profile("APP03")[1], "REVIEWED_CONTROL_PR")
    need(isinstance(get(api, repo, path + "/files?per_page=1"), list), "REVIEWED_CONTROL_PR_FILES")
    print("SHARED_PUBLISHER_REVIEWED_CONTROL_PR_GET=PASS", flush=True)


def app03_writer_probe(api):
    """Check the writer's remaining live reads without testing a mutation."""
    repo = scope(api, "APP03", write=True)
    main = get(api, repo, "/git/ref/heads/main")["object"]["sha"]
    need(match(HEX, main), "PRIVATE_MAIN")
    need(get(api, repo, "/git/commits/" + main)["sha"] == main, "GIT_COMMIT_TREE")
    need(isinstance(get(api, repo, "/releases?per_page=1"), list), "RELEASE_INVENTORY")
    need(isinstance(get(api, REPO, "/issues/comments?per_page=1"), list), "REVIEWED_CONTROL_COMMENT")
    need(isinstance(get(api, REPO, "/actions/runs?per_page=1")["workflow_runs"], list), "REVIEWED_CONTROL_RUN")
    print("SHARED_PUBLISHER_WRITER_LIVE_GET=PASS", flush=True)


def public_input(body):
    """A random correlation ID is independent of all private release data."""
    need(isinstance(body, str) and body.startswith(PREFIX) and len(body) <= 20000, "REQUEST")
    ticket = load(body[len(PREFIX):])
    if not isinstance(ticket, dict) or "private_ticket" not in ticket:
        return validate(body)
    if ticket.get("action") in ("joint-channel", "joint-scope"):
        from scripts.private_joint_release import PROFILES as native
        from scripts.issued_channel_evidence import ROUTES
        allowed = native if ticket["action"] == "joint-channel" else ROUTES
        need(set(ticket) == {"action","project","private_ticket","control"}
             and isinstance(ticket.get("project"),str) and ticket["project"] in allowed
             and match(HEX,ticket.get("control")) and match(r"[0-9a-f]{32}",ticket.get("private_ticket")),
             "PRIVATE_TICKET")
        return ticket
    need(set(ticket) == {"action", "project", "private_ticket", "control"} and
         ticket["project"] in ("APP02", "APP03", "DEV01", "DEV03", "APP07", "APP08", "SYS02", "APP101", "APP102", "APP103")
         and ticket["action"] in ("verify", "issue", "resume")
         and (ticket["project"] not in ("APP02", "APP08", "APP101", "APP102", "APP103") or ticket["action"] in ("verify", "issue")) and
         match(HEX, ticket["control"]) and match(r"[a-f0-9]{32}", ticket["private_ticket"]),
         "PRIVATE_TICKET")
    return ticket


def private_request(api, ticket, event, *, historical=False):
    """Resolve only an unedited owner request on the private main merge PR."""
    repo = scope(api, ticket["project"])
    main = get(api, repo, "/git/ref/heads/main")["object"]["sha"]
    need(match(HEX, main), "PRIVATE_MAIN")
    prs = get(api, repo, "/commits/" + main + "/pulls?per_page=100")
    need(isinstance(prs, list) and len(prs) < 100, "PRIVATE_PRS")
    matches = [r for r in prs if r.get("merge_commit_sha") == main and r.get("state") == "closed"
               and r.get("base", {}).get("ref") == "main" and owner(r.get("user", {}))]
    need(len(matches) == 1 and pos(matches[0]["number"]), "PRIVATE_MERGE")
    number = str(matches[0]["number"])
    pr = get(api, repo, "/pulls/" + number)
    need(pr.get("merged") is True and pr["merge_commit_sha"] == main and
         owner(pr["merged_by"]) and owner(pr["user"]) and pr["base"]["ref"] == "main" and
         all(pr[side]["repo"]["id"] == profile(ticket["project"])[1] and
             pr[side]["repo"]["private"] is True for side in ("head", "base")), "PRIVATE_MERGE")
    anchor = "/issues/" + number
    rows = get(api, repo, anchor + "/comments?per_page=100")
    need(isinstance(rows, list) and len(rows) < 100, "PRIVATE_COMMENTS")
    prefix = "VF-S03-PRIVATE-V1 " + ticket["private_ticket"] + "\n"
    found = [row for row in rows if str(row.get("body", "")).startswith(prefix)]
    need(len(found) == 1 and pos(found[0]["id"]), "PRIVATE_UNIQUE")
    row = get(api, repo, "/issues/comments/" + str(found[0]["id"]))
    if historical:
        need(owner(row.get("user",{})) and row.get("author_association")=="OWNER" and
             isinstance(row.get("created_at"),str) and row["created_at"]==row.get("updated_at"),
             "PRIVATE_OWNER")
        age=(dt.datetime.fromisoformat(event["created_at"].replace("Z","+00:00"))-
             dt.datetime.fromisoformat(row["created_at"].replace("Z","+00:00"))).total_seconds()
        need(0<=age<=3600,"PRIVATE_OWNER")
    else:
        fresh(row)
    need(row["id"] == found[0]["id"] and row["body"] == found[0]["body"] and
         row["issue_url"] == "https://api.github.com/repos/" + repo + anchor and
         row["created_at"] <= event["created_at"], "PRIVATE_OWNER")
    q = validate(row["body"][len(prefix):], private=True)
    binding = (q["source"] == main if ticket["project"]=="SYS02" else
               q["source"]==pr["head"]["sha"] and ((number=="448" and app101_release_transition(q)) or
               (theme_patch(q) and pr["head"]["ref"]=="release/"+q["version"]+"-candidate"))
               if ticket["project"]=="APP101" else
               q["source"] == pr["head"]["sha"] and wordpress_regular(q) and q["integrated_tree"] == q["tree"] if ticket["project"] in ("APP102","APP103") else
               q["source"] == pr["head"]["sha"] and dev03_dual(q) if ticket["project"]=="DEV03" else
               app02_adjacent_merge(q) and q["source"]==pr["head"]["sha"] if ticket["project"]=="APP02" else
               q["source"] in (main,pr["head"]["sha"]) if ticket["project"]=="APP03" else
               app07_controlled(q) if ticket["project"]=="APP07" else
               app08_recovery(q) and q["reviewed_control"]["pr"]==pr["number"] and q["reviewed_control"]["source"]==pr["head"]["sha"] if ticket["project"]=="APP08" else
               dev01_split_recovery(q) and q["reviewed_control"]["pr"]==pr["number"] and
               q["reviewed_control"]["source"]==pr["head"]["sha"])
    need(all(q[k] == ticket[k] for k in ("project", "control", "action")) and
         q.get("integrated_source", q["source"]) == main and binding, "PRIVATE_BINDING")
    return {"comment": row["id"], "created": row["created_at"], "request": q}


def context(e, env):
    c, i = e.get("comment", {}), e.get("issue", {})
    need(e.get("action") == "created" and e.get("repository", {}).get("id") == RID and
         e.get("repository", {}).get("full_name") == REPO and owner(e.get("sender", {})) and
         i.get("pull_request") and i.get("state") == "closed" and i.get("title") == ANCHOR and
         pos(i.get("number")) and pos(c.get("id")), "OWNER_EVENT")
    need(all(env.get(k) == v for k,v in {"GITHUB_REPOSITORY": REPO, "GITHUB_REPOSITORY_ID": str(RID),
         "GITHUB_EVENT_NAME": "issue_comment", "GITHUB_ACTOR": OWNER, "GITHUB_ACTOR_ID": str(OID),
         "GITHUB_TRIGGERING_ACTOR": OWNER, "GITHUB_REF": "refs/heads/main", "GITHUB_RUN_ATTEMPT": "1",
         "GITHUB_WORKFLOW_REF": REPO + "/.github/workflows/" + WORKFLOW + "@refs/heads/main"}.items()), "TRUSTED_MAIN")
    q = public_input(c.get("body"))
    need(env.get("GITHUB_SHA") == env.get("GITHUB_WORKFLOW_SHA") == q["control"], "CONTROL")
    fresh(c)
    return q, c, i["number"]


def live_admit(api, q, c, number):
    pages.require_branch(get(api, REPO, "/branches/main"), q["control"])
    need(subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip() == q["control"], "CONTROL_CHECKOUT")
    pr = get(api, REPO, "/pulls/" + str(number))
    need(pr.get("merged") is True and pr.get("title") == ANCHOR and owner(pr.get("user", {})) and
         pr.get("base", {}).get("ref") == "main" and pr["base"]["repo"]["id"] == RID and
         pr["head"]["repo"]["id"] == RID and match(HEX, pr.get("merge_commit_sha")), "CONTROL_ADOPTION")
    changes = get(api, REPO, "/pulls/" + str(number) + "/files?per_page=100")
    need(len(changes) == pr.get("changed_files") <= 100 and {".github/workflows/" + WORKFLOW,
         "scripts/shared_private_publisher.py"} <= {x.get("filename") for x in changes}, "ADOPTED_FILES")
    cmp = get(api, REPO, "/compare/" + pr["merge_commit_sha"] + "..." + q["control"])
    need(cmp.get("status") in ("identical", "ahead") and cmp.get("merge_base_commit", {}).get("sha") == pr["merge_commit_sha"], "CONTROL_ANCESTRY")
    latest = get(api, REPO, "/issues/comments/" + str(c["id"]))
    fresh(latest)
    need(all(latest.get(k) == c.get(k) for k in ("id", "body", "created_at", "updated_at", "issue_url", "author_association")) and
         latest.get("issue_url") == "https://api.github.com/repos/" + REPO + "/issues/" + str(number), "LIVE_GO")
    rows = get(api, REPO, "/actions/workflows/pages-security-gate.yml/runs?head_sha=" + q["control"] + "&event=push&per_page=100")
    need(rows.get("total_count") == len(rows.get("workflow_runs", [])) <= 100, "MAIN_CHECK_INVENTORY")
    matches = [r for r in rows["workflow_runs"] if r.get("head_sha") == q["control"] and r.get("head_branch") == "main" and
               r.get("event") == "push" and r.get("repository", {}).get("id") == RID and r.get("status") == "completed" and
               r.get("conclusion") == "success" and r.get("run_attempt") == 1]
    need(len(matches) == 1, "MAIN_SECURITY_REQUIRED")
    j = get(api, REPO, "/actions/runs/" + str(matches[0]["id"]) + "/attempts/1/jobs?per_page=100")
    need(any(x.get("name") == pages.SECURITY_CHECK and x.get("conclusion") == "success" and
         any(t.get("name") == "Check Pages reserved environment and entire workflow estate" and t.get("conclusion") == "success" for t in x.get("steps", []))
         for x in j.get("jobs", [])), "MAIN_SECURITY_JOB")
    rid = int(os.environ["GITHUB_RUN_ID"])
    run = get(api, REPO, "/actions/runs/" + str(rid))
    title = "VF Shared Publisher comment-" + str(c["id"])
    need(run.get("id") == rid and run.get("repository", {}).get("id") == RID and run.get("event") == "issue_comment" and
         run.get("head_branch") == "main" and run.get("head_sha") == q["control"] and run.get("run_attempt") == 1 and
         run.get("display_title") == title and owner(run.get("actor", {})) and owner(run.get("triggering_actor", {})) and
         run.get("path", "").split("@")[0] == ".github/workflows/" + WORKFLOW, "RUN_IDENTITY")
    inv = get(api, REPO, "/actions/workflows/" + WORKFLOW + "/runs?" +
              urllib.parse.urlencode({"event": "issue_comment", "created": ">=" + c["created_at"], "per_page": 100}))
    need(inv.get("total_count") == len(inv.get("workflow_runs", [])) <= 100 and
         [x.get("id") for x in inv["workflow_runs"] if x.get("display_title") == title] == [rid], "SINGLE_GO_RUN")


def release_inventory(api, repo, tag):
    matches = []
    for page in range(1, 51):
        rows = get(api, repo, "/releases?per_page=100&page=" + str(page))
        need(isinstance(rows, list) and len(rows) <= 100, "RELEASE_INVENTORY")
        matches.extend(r for r in rows if r.get("tag_name") == tag)
        if len(rows) < 100:
            return matches
    raise ValueError("RELEASE_INVENTORY_LIMIT")


def absent(api, repo, tag):
    # The read phase can reject visible conflicts, but cannot certify Draft
    # absence. The writer repeats this complete inventory after push admission.
    need(get(api, repo, "/git/ref/tags/" + tag, missing=True) is None and
         get(api, repo, "/releases/tags/" + tag, missing=True) is None, "TAG_RELEASE_EXISTS")
    need(not release_inventory(api, repo, tag), "EXISTING_RELEASE_OR_DRAFT")


# Fixed public-safe operation categories. Never include endpoint paths,
# response bodies, headers, credentials, release IDs or private request data.
PUBLISHER_HTTP_STAGES = frozenset({
    "PRIVATE_REQUEST", "VERIFY", "OWNING", "PROOFS", "PRIOR_ISSUE",
    "HISTORY_LOG", "HISTORY_PARSE", "PRIOR_VERIFY", "ORIGINAL", "DRAFT",
    "FINAL_GOV", "FINAL_MAIN", "DRAFT_SCOPE", "DRAFT_MAIN", "DRAFT_DIRECT",
    "DRAFT_LIST", "DRAFT_ASSET", "DRAFT_TAG", "AUTHORITY_RECHECK",
    "ISSUE", "RESUME", "READBACK", "DRAFT_CREATE", "TAG_CREATE",
    "UPLOAD", "PUBLISH",
})


def publisher_http_reason(reason):
    m = re.fullmatch(r"PUBLISHER_([A-Z_]+)_(?:API|UPLOAD)_HTTP_(?:[1-5][0-9]{2}|UNKNOWN)", reason)
    return m is not None and m[1] in PUBLISHER_HTTP_STAGES


def publisher_operation(label, operation, *args, **kwargs):
    """Name an existing failed operation without retry or credential substitution."""
    need(label in PUBLISHER_HTTP_STAGES, "PUBLISHER_HTTP_STAGE")
    try:
        return operation(*args, **kwargs)
    except ValueError as exc:
        reason = str(exc)
        if re.fullmatch(r"(?:API|UPLOAD)_HTTP_(?:[1-5][0-9]{2}|UNKNOWN)", reason):
            raise ValueError("PUBLISHER_" + label + "_" + reason) from None
        raise


# A fresh Draft's direct record can precede its complete list visibility.
# Only two successful inventory observations, with one bounded delay.
DRAFT_CREATE_VISIBILITY_PENDING = "DRAFT_CREATE_VISIBILITY_PENDING"
DRAFT_CREATE_VISIBILITY_DELAY = 10


def checked_release_inventory(api, repo, q, rel, reason, *, fresh_create=False):
    # A direct ID alone cannot prove unique ownership. Keep the complete
    # paginated inventory gate, exact author, body, source and draft state.
    tag = release_tag(q)
    rid = rel["id"]
    need(owner(rel.get("author", {})), reason)
    need(rel.get("name") == q["project"] + " " + tag and
         rel.get("body") == release_notes(q), "RESUME_RELEASE_CONTENT")
    need(not fresh_create or (q["action"] == "issue" and private_draft_profile(q)
                              and rel["draft"] is True and rel.get("assets") == []), reason)
    matches = publisher_operation("DRAFT_LIST", release_inventory, api, repo, tag)
    if not matches:
        if fresh_create:
            # Not a transport retry: the complete API read succeeded, but
            # returned no matching tag. Never wait/retry after a conflict,
            # HTTP refusal, malformed response or incomplete inventory.
            time.sleep(DRAFT_CREATE_VISIBILITY_DELAY)
        matches = publisher_operation("DRAFT_LIST", release_inventory, api, repo, tag)
    if not matches and fresh_create:
        # Prospectively classify only the exact post-create, pre-tag state.
        # Revalidate the direct identity after the delay; no missing object,
        # existing tag/asset, altered notes or other denial can qualify.
        current = publisher_operation("DRAFT_DIRECT", get, api, repo, "/releases/" + str(rid))
        release_identity(current, tag, q["source"], True, rid)
        need(owner(current.get("author", {})) and current.get("name") == rel["name"]
             and current.get("body") == rel["body"] and current.get("assets") == [], reason)
        need(publisher_operation("DRAFT_TAG", get, api, repo, "/git/ref/tags/" + tag,
                                 missing=True) is None, "TAG_RELEASE_EXISTS")
        raise ValueError(DRAFT_CREATE_VISIBILITY_PENDING)
    need(len(matches) == 1 and matches[0].get("id") == rid, reason)
    release_identity(matches[0], tag, q["source"], rel["draft"], rid)
    need(owner(matches[0].get("author", {})) and
         matches[0].get("name") == rel["name"] and matches[0].get("body") == rel["body"],
         "RESUME_RELEASE_CONTENT")
    return matches[0]


def sole_draft(api, repo, tag, rid, source, allow_unlisted=False, request=None, *, fresh_create=False):
    direct = publisher_operation("DRAFT_DIRECT", get, api, repo, "/releases/" + str(rid))
    release_identity(direct, tag, source, True, rid)
    if request is not None and (private_draft_profile(request) or sys02_module(request) or
            (request["project"] == "APP08" and request["action"] == "resume")):
        need(not allow_unlisted, "DRAFT_UNIQUENESS")
        checked_release_inventory(api, repo, request, direct, "DRAFT_UNIQUENESS",
                                  fresh_create=fresh_create)
        return
    matches = publisher_operation("DRAFT_LIST", release_inventory, api, repo, tag)
    if not matches:
        # A just-created draft may not be exposed by the authenticated list view.
        matches = publisher_operation("DRAFT_LIST", release_inventory, api, repo, tag)
    if not matches and repo == profile("APP03")[0]:
        for delay in (5, 10, 20):
            time.sleep(delay)
            matches = publisher_operation("DRAFT_LIST", release_inventory, api, repo, tag)
            if matches:
                break
    if matches:
        need(len(matches) == 1 and matches[0].get("id") == rid and
             matches[0].get("draft") is True, "DRAFT_UNIQUENESS")
    else:
        need(allow_unlisted, "DRAFT_UNIQUENESS")
        print("SHARED_PUBLISHER_DRAFT_INVENTORY=NOT_VISIBLE;EXACT_RELEASE_ID=" +
              str(rid), flush=True)


def check_bytes(raw, a):
    need(len(raw) == a["bytes"] and sha(raw) == a["sha256"], "ASSET_BYTES")


def asset_receipt(a, name, spec, aid=None):
    need(a.get("name") == name and pos(a.get("id")) and (aid is None or a["id"] == aid) and
         a.get("state") == "uploaded" and a.get("size") == spec["bytes"] and
         a.get("digest") == "sha256:" + spec["sha256"], "REMOTE_ASSET_METADATA")
    return a["id"]


def release_identity(rel, tag, source, draft, rid=None):
    need(pos(rel.get("id")) and (rid is None or rel["id"] == rid) and rel.get("tag_name") == tag and
         rel.get("target_commitish") == source and rel.get("draft") is draft and rel.get("prerelease") is False, "RELEASE_IDENTITY")


def tag_identity(api, repo, tag, source):
    t = get(api, repo, "/git/ref/tags/" + tag)
    need(t.get("object", {}).get("type") == "commit" and t["object"].get("sha") == source, "TAG_IDENTITY")


def exact_assets(rel, specs, ids):
    rows = rel.get("assets", [])
    need(len(rows) == len(specs) == len(ids) and {x.get("name") for x in rows} == set(specs) == set(ids) and len(set(ids.values())) == len(ids), "EXACT_ASSET_SET")
    for a in rows:
        name = a["name"]
        asset_receipt(a, name, specs[name], ids[name])


def remote_bytes(api, repo, aid, spec):
    b = get(api, repo, "/releases/assets/" + str(aid), binary=True)
    check_bytes(b, spec)
    return b


def write_private(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(raw)


def local_file(root, name):
    p = root / name
    need(p.is_file() and not p.is_symlink() and p.stat().st_nlink == 1, "STAGED_FILE")
    return p.read_bytes()


def release_notes(q):
    tag = release_tag(q)
    integrated_source = q.get("integrated_source", q["source"])
    integrated_tree = q.get("integrated_tree", q["tree"])
    specs = assets(q)
    return (q["project"] + " " + tag + "\n\nSource: " + q["source"] + "\nTree: " + q["tree"] +
            "\nIntegrated Main Source: " + integrated_source + "\nIntegrated Main Tree: " + integrated_tree +
            "\nPrivate Hold: " + q["hold"] + "\n\n" +
            "\n".join(n + "  " + str(a["bytes"]) + " bytes  " + a["sha256"] for n,a in sorted(specs.items())) +
            "\n\nReviewed originals. Distribution and Production remain separate.")


def resume_marker(api, q, root, *, write=False):
    """Require completed verification before admission to the Draft lifecycle."""
    staged(q, root)
    return inspect_existing_draft(api, q, root, write=write)


def inspect_existing_draft(api, q, root, *, write=False):
    """Check the existing Draft; callers must first validate the staged bytes."""
    repo = publisher_operation("DRAFT_SCOPE", scope, api, q["project"], write=write)
    publisher_operation("DRAFT_MAIN", main_identity, api, repo, q)
    tag = release_tag(q)
    rid = q["resume_release_id"]
    rel = publisher_operation("DRAFT_DIRECT", get, api, repo, "/releases/" + str(rid))
    draft = rel.get("draft")
    need(type(draft) is bool, "RESUME_RELEASE_STATE")
    release_identity(rel, tag, q["source"], draft, rid)
    if private_draft_profile(q) or q["project"] in ("APP03", "DEV02", "DEV03", "APP08"):
        checked_release_inventory(api, repo, q, rel, "RESUME_RELEASE_UNIQUENESS")
    else:
        # Preserve the separately approved legacy APP07 compatibility case.
        matches = publisher_operation("DRAFT_LIST", release_inventory, api, repo, tag)
        if not matches:
            matches = publisher_operation("DRAFT_LIST", release_inventory, api, repo, tag)
        if matches:
            need(len(matches) == 1 and matches[0].get("id") == rid,
                 "RESUME_RELEASE_UNIQUENESS")
        else:
            print("SHARED_PUBLISHER_RESUME_INVENTORY=NOT_VISIBLE;EXACT_RELEASE_ID=" +
                  str(rid), flush=True)
    need(rel.get("name") == q["project"] + " " + tag and
         rel.get("body") == release_notes(q), "RESUME_RELEASE_CONTENT")
    specs = assets(q)
    rows = rel.get("assets", [])
    need(isinstance(rows, list) and len(rows) <= len(specs), "RESUME_ASSET_COUNT")
    ids = {}
    for row in rows:
        name = row.get("name")
        need(name in specs and name not in ids, "RESUME_ASSET_INVENTORY")
        aid = asset_receipt(row, name, specs[name])
        need(aid not in ids.values(), "RESUME_ASSET_ID")
        raw = publisher_operation("DRAFT_ASSET", remote_bytes, api, repo, aid, specs[name])
        need(raw == local_file(root, name), "RESUME_EXISTING_ASSET_BYTES")
        ids[name] = aid
    tag_ref = publisher_operation("DRAFT_TAG", get, api, repo, "/git/ref/tags/" + tag, missing=True)
    if q["project"] == "APP08":
        # Resume only after independently observing the already-created tag.
        # A missing/invisible tag is a terminal stop, not creation authority.
        need(tag_ref is not None, "APP08_RESUME_EXISTING_TAG")
    if tag_ref is not None:
        publisher_operation("DRAFT_TAG", tag_identity, api, repo, tag, q["source"])
    if draft:
        need(tag_ref is not None or not ids, "RESUME_TAG_REQUIRED_FOR_ASSETS")
    else:
        need(set(ids) == set(specs) and tag_ref is not None, "RESUME_PUBLISHED_INCOMPLETE")
    return {"request": q, "release_id": rid, "draft": draft,
            "tag_present": tag_ref is not None, "assets": ids}


def resume_publish(api, q, root):
    # One full live admission in this phase, including push scope.
    # The separate read-only verification and pre-publish checks stay intact.
    current = resume_marker(api, q, root, write=True)
    repo = profile(q["project"])[0]
    tag = release_tag(q)
    rid = q["resume_release_id"]
    specs = assets(q)
    if not current["draft"]:
        write_private(root / "issued.json", json.dumps(
            {"release": rid, "assets": current["assets"]}, sort_keys=True).encode())
        print("SHARED_PUBLISHER_RESUME=ALREADY_PUBLISHED;RELEASE=" + str(rid), flush=True)
        return
    tag_ref = get(api, repo, "/git/ref/tags/" + tag, missing=True)
    if tag_ref is None:
        need(q["project"] != "APP08", "APP08_RESUME_EXISTING_TAG")
        created = publisher_operation("TAG_CREATE", get, api, repo, "/git/refs", method="POST",
                      data={"ref": "refs/tags/" + tag, "sha": q["source"]})
        need(created.get("object", {}).get("type") == "commit" and
             created.get("object", {}).get("sha") == q["source"], "RESUME_TAG_CREATE")
    else:
        tag_identity(api, repo, tag, q["source"])
    tag_identity(api, repo, tag, q["source"])
    ids = dict(current["assets"])
    for name, spec in sorted(specs.items()):
        if name in ids:
            print("SHARED_PUBLISHER_RESUME_ASSET=RETAINED;NAME=" + name +
                  ";ASSET=" + str(ids[name]), flush=True)
            continue
        raw = local_file(root, name)
        check_bytes(raw, spec)
        ids[name] = asset_receipt(publisher_operation("UPLOAD", api.upload, repo, rid, name, raw), name, spec)
        print("SHARED_PUBLISHER_UPLOADED_ASSET_ID=" + str(ids[name]), flush=True)
    draft = get(api, repo, "/releases/" + str(rid))
    release_identity(draft, tag, q["source"], True, rid)
    need(draft.get("name") == q["project"] + " " + tag and
         draft.get("body") == release_notes(q), "RESUME_RELEASE_CONTENT")
    exact_assets(draft, specs, ids)
    tag_identity(api, repo, tag, q["source"])
    main_identity(api, repo, q)
    sole_draft(api, repo, tag, rid, q["source"],
                allow_unlisted=(q["project"] == "APP07" and q["version"] == "0.1.5"), request=q)
    final = publisher_operation("PUBLISH", get, api, repo, "/releases/" + str(rid), method="PATCH",
                data={"draft": False, "make_latest": "true", "target_commitish": q["source"]})
    release_identity(final, tag, q["source"], False, rid)
    exact_assets(final, specs, ids)
    write_private(root / "issued.json", json.dumps(
        {"release": rid, "assets": ids}, sort_keys=True).encode())
    print("SHARED_PUBLISHER_RELEASE=" + str(rid), flush=True)


def dev01_prior_verify(api,q, *, project="DEV01"):
    need(project in ("DEV01", "DEV03", "APP07", "APP08", "SYS02", "APP101") and q["project"] == project, "PRIVATE_VERIFY_PROJECT")
    refs=[p for p in q["proofs"] if p["repo"]=="SYS03" and p["attempt"]==1 and
          p["step"]=="Read-only verify approved Private originals and owning identity"]
    need(len(refs)==1,"DEV01_RECOVERY_VERIFY_REQUIRED")
    proof=refs[0]
    run=get(api,REPO,"/actions/runs/"+str(proof["run"]))
    need(run.get("id")==proof["run"] and run.get("repository",{}).get("id")==RID
         and run.get("head_sha")==proof["head"]==q["control"] and run.get("head_branch")=="main"
         and run.get("path","").split("@")[0]==".github/workflows/"+WORKFLOW
         and run.get("event")=="issue_comment" and run.get("run_attempt")==1
         and run.get("status")=="completed" and run.get("conclusion")=="success"
         and owner(run.get("actor",{})) and owner(run.get("triggering_actor",{})), "DEV01_RECOVERY_VERIFY_RUN")
    title=re.fullmatch(r"VF Shared Publisher comment-([1-9][0-9]*)",str(run.get("display_title","")))
    need(title is not None,"DEV01_RECOVERY_VERIFY_RUN")
    comment=get(api,REPO,"/issues/comments/"+title[1])
    need(str(comment.get("id"))==title[1] and owner(comment.get("user",{})) and
         comment.get("author_association")=="OWNER" and isinstance(comment.get("created_at"),str)
         and comment["created_at"]==comment.get("updated_at"), "DEV01_RECOVERY_VERIFY_RUN")
    ticket=public_input(comment.get("body"))
    need("private_ticket" in ticket and ticket["action"]=="verify" and ticket["project"]==project
         and ticket["control"]==q["control"],"DEV01_RECOVERY_VERIFY_RUN")
    prior=private_request(api,ticket,comment,historical=True)["request"]
    need(prior=={**q,"action":"verify","proofs":[p for p in q["proofs"] if p!=proof]},
         "DEV01_RECOVERY_VERIFY_IDENTITY")


def dev01_recovered_browser_report(q, report):
    need(isinstance(report,dict) and report.get("schema")=="vf.ui.static-package-browser-proof/2" and
         report.get("origin")=="http://ui.lanlihong.com:4174" and
         report.get("version")==q["version"] and isinstance(report.get("proof"),list)
         and len(report["proof"])==5,"DEV01_RECOVERY_BROWSER_REPORT")
    expected={("chromium",390),("chromium",768),("chromium",1440),("firefox",1440),("webkit",1440)}
    seen=set()
    for row in report["proof"]:
        need(isinstance(row,dict) and all(type(row.get(k)) is int for k in ("width","home_status",
             "refresh_status","page_errors","external_requests","prototypes","webkit_resize_observer_notification_count"))
             and isinstance(row.get("engine"),str),"DEV01_RECOVERY_BROWSER_REPORT")
        key=(row["engine"],row["width"])
        need(key in expected and key not in seen and row.get("home_status")==200 and
             row.get("refresh_status") in (200,304) and row.get("page_errors")==0 and
             row.get("external_requests")==0 and row.get("overflow") is False and
             row.get("prototypes")==7 and (
                 row.get("webkit_resize_observer_notification_count")==0 or
                 (q["version"]=="0.8.5" and key==("webkit",1440) and
                  row.get("webkit_resize_observer_notification_count")==1 and
                  row.get("webkit_layout_stability_checked") is True)),
             "DEV01_RECOVERY_BROWSER_REPORT")
        seen.add(key)
    need(seen==expected,"DEV01_RECOVERY_BROWSER_REPORT")


def dev03_resume_read(label, operation, *args, **kwargs):
    # Fixed diagnostic categories only, without printing private data or exception text.
    try:
        return publisher_operation(label, operation, *args, **kwargs)
    except Exception as exc:
        reason = str(exc) if isinstance(exc, ValueError) else ""
        if (reason.startswith("DEV03_") and reason in DEV03_RESUME_REASONS
                or re.fullmatch(r"DEV03_RESUME_READ_(?:OWNING|PROOFS|PRIOR_ISSUE|HISTORY_LOG|HISTORY_PARSE|PRIOR_VERIFY|ORIGINAL|DRAFT)_(?:API_FRAME|SCHEMA|TIMEOUT|ASSERTION|UNKNOWN)",reason)
                or reason in {"DEV03_HISTORY_LOG_TRANSPORT", "DEV03_HISTORY_LOG_CLI_ARGUMENT",
                              "DEV03_HISTORY_LOG_UNCLASSIFIED"}
                or publisher_http_reason(reason)):
            raise ValueError(reason) from None
        category = ("API_FRAME" if reason in ("API_HEADER_FRAME","API_STATUS_LINE") else
                    "SCHEMA" if isinstance(exc,(KeyError,TypeError,AttributeError,IndexError)) else
                    "TIMEOUT" if isinstance(exc,subprocess.TimeoutExpired) else
                    "ASSERTION" if isinstance(exc,ValueError) else "UNKNOWN")
        raise ValueError("DEV03_RESUME_READ_"+label+"_"+category) from None


DEV03_RESUME_REASONS = {
    "DEV03_RESUME_FIELDS", "DEV03_RESUME_RUN", "DEV03_RESUME_OWNER",
    "DEV03_RESUME_IDENTITY", "DEV03_RESUME_CONTROL", "DEV03_RESUME_JOB",
    "DEV03_RESUME_FAILURE", "DEV03_HISTORY_FORMAT", "DEV03_HISTORY_ORDER",
    "DEV03_HISTORY_RECEIPT", "DEV03_HISTORY_MARKER", "DEV03_HISTORY_INCOMPLETE", "DEV03_HISTORY_MARKER_BODY", "DEV03_HISTORY_MARKER_DUPLICATE",
                 "DEV03_HISTORY_MARKER_SEQUENCE", "DEV03_HISTORY_MARKER_RECEIPT_ORDER",
    "DEV03_OWNING_PROOFS", "DEV03_VERIFICATION",
    "DEV03_PRODUCT_PARENTS", "DEV03_PREVIOUS_VERSION", "DEV03_CONTROL_ANCESTRY",
    "DEV03_CONTROL_DIFF", "DEV03_CONTROL_BLOB", "DEV03_HOLD_PARENT", "DEV03_HOLD_REF",
    "DEV03_MACHINE_PROOF", "DEV03_ORIGINAL_PROVENANCE", "DEV03_ORIGINAL_SUMS"}


def exact_history_log(repo, run, job):
    # Reuse the reviewed exact-attempt job-log reader. No direct REST log
    # fallback, no credential switch, no second request on any error.
    need(repo in (REPO, profile("DEV01")[0], profile("APP08")[0], profile("APP07")[0])
         and pos(run) and pos(job), "DEV01_HISTORY_SCOPE")
    prefix = ("APP07" if repo == profile("APP07")[0] else
              "SYS02" if repo == profile("APP08")[0] else ("DEV03" if repo == REPO else "DEV01"))
    env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "TMPDIR", "GH_TOKEN") if k in os.environ}
    env.update(GH_PROMPT_DISABLED="1", GH_HOST="github.com", NO_COLOR="1")
    need(bool(env.get("GH_TOKEN")), "CREDENTIAL_MISSING")
    result = subprocess.run(["gh", "run", "view", str(run), "--repo", repo,
                             "--attempt", "1", "--job", str(job), "--log"],
                            env=env, capture_output=True, timeout=180)
    if result.returncode:
        status, kind = pages.command_failure(result.stderr)
        if re.fullmatch(r"[45][0-9]{2}", status):
            api_denial_receipt("GET", "repos/" + repo + "/actions/jobs/" + str(job) + "/logs",
                               status, result.stderr, {})
        if re.fullmatch(r"2[0-9]{2}", status):
            raise ValueError("API_CLI_HTTP_2XX_NONZERO")
        if re.fullmatch(r"3[0-9]{2}", status):
            raise ValueError("API_CLI_HTTP_REDIRECT_NONZERO")
        if status != "UNKNOWN":
            raise ValueError("API_HTTP_" + status)
        raise ValueError(prefix + "_HISTORY_LOG_" + kind)
    need(type(result.stdout) is bytes and 0 < len(result.stdout) <= 64 * 1024 * 1024,
         prefix + "_HISTORY_LOG_SIZE")
    return result.stdout


def dev03_history_log(run, job):
    return exact_history_log(REPO, run, job)

# Only a future original issue's own successful machine verify phase may
# establish this contract. Neither a new request nor a new control SHA can
# retroactively change the contract of an already stopped historical issue.
DRAFT_WRITER_CONTRACT = b"SHARED_PUBLISHER_DRAFT_ROLE=WRITER_V1"


def dev03_history_lines(raw, run, control):
    # Bind actual timestamped output to the exact selected job and its
    # machine receipts. CLI presentation labels can be wrong (see the
    # existing independent Pages readback); they are not proof of a step.
    need(type(raw) is bytes and 0 < len(raw) <= 64*1024*1024, "DEV03_HISTORY_FORMAT")
    phases = ("admit", "verify", "authority-recheck", "recheck", "issue")
    expected = [("SHARED_PUBLISHER_PRIVATE_PHASE=PASS;PHASE="+phase).encode()
                for phase in phases[:-1]]
    # Legacy histories retain the exact old reason. A future pending
    # visibility outcome must be emitted by the original issue itself.
    expected += [b"SHARED_PUBLISHER_STOP=DRAFT_UNIQUENESS", b"SHARED_PUBLISHER_PRIVATE_CLEANUP=PASS"]
    markers = (b"SHARED_PUBLISHER_STOP=", b"SHARED_PUBLISHER_PRIVATE_PHASE=PASS;",
               b"SHARED_PUBLISHER_PRIVATE_CLEANUP=PASS", b"VF_PHASE_RECEIPT=",
               b"SHARED_PUBLISHER_DRAFT_ROLE=")
    records = []
    layout = None
    for line in raw.splitlines():
        if not any(marker in line for marker in markers):
            continue
        match_row = re.fullmatch(rb"(?:(publish)\t[^\t]+\t)?"
                                 rb"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z) (.*)", line)
        need(match_row is not None, "DEV03_HISTORY_FORMAT")
        prefix, stamp, body = match_row.groups()
        kind = bool(prefix)
        need(layout is None or layout == kind, "DEV03_HISTORY_FORMAT")
        layout = kind
        # ANSI SGR and surrounding whitespace are display-only. Preserve
        # exact marker and receipt content, and use original timestamp order.
        body = re.sub(rb"\x1b\[[0-9;]+m", b"", body).strip(b" \t")
        try:
            dt.datetime.fromisoformat(stamp.decode("ascii").replace("Z","+00:00"))
        except (ValueError, UnicodeError):
            raise ValueError("DEV03_HISTORY_FORMAT") from None
        base, _, frac = stamp[:-1].partition(b".")
        need(len(frac)<=9, "DEV03_HISTORY_FORMAT")
        records.append((base+frac.ljust(9,b"0"), body))
    records.sort(key=lambda v:v[0])
    pending_stop = b"SHARED_PUBLISHER_STOP=" + DRAFT_CREATE_VISIBILITY_PENDING.encode("ascii")
    pending = any(body == pending_stop for _, body in records)
    failure_reason = DRAFT_CREATE_VISIBILITY_PENDING if pending else "DRAFT_UNIQUENESS"
    if pending:
        expected[-2] = pending_stop
    rows, receipts, echo_count = [], [], 0
    writer_contract = False
    for _, body in records:
        if body.startswith(b"SHARED_PUBLISHER_DRAFT_ROLE="):
            need(body == DRAFT_WRITER_CONTRACT and not writer_contract and
                 rows == expected[:1] and receipts == ["admit"], "DEV03_HISTORY_ORDER")
            writer_contract = True
            continue
        # The log CLI can render ESC as literal caret notation. Accept only
        # the exact observed setup echo, never as a successful cleanup record.
        if body in (b"echo SHARED_PUBLISHER_PRIVATE_CLEANUP=PASS",
                    b"^[[36;1mecho SHARED_PUBLISHER_PRIVATE_CLEANUP=PASS^[[0m"):
            echo_count += 1
            need(echo_count==1 and rows==expected[:-1] and len(receipts)==5, "DEV03_HISTORY_ORDER")
            continue
        if body.startswith(b"VF_PHASE_RECEIPT="):
            need(len(receipts) < len(phases) and len(rows) == len(receipts)+1,
                 "DEV03_HISTORY_ORDER")
            phase = phases[len(receipts)]
            try:
                receipt = load(body[len(b"VF_PHASE_RECEIPT="):])
            except (ValueError, UnicodeError, TypeError):
                raise ValueError("DEV03_HISTORY_RECEIPT") from None
            need(receipt == {"control":control, "identity":{}, "lane":"shared-publisher",
                             "outcome":"FAIL" if phase=="issue" else "PASS", "phase":phase,
                             "reason":failure_reason if phase=="issue" else "COMPLETED",
                             "run":str(run)}, "DEV03_HISTORY_RECEIPT")
            receipts.append(phase)
        else:
            need(body in expected, "DEV03_HISTORY_MARKER_BODY")
            need(body not in rows, "DEV03_HISTORY_MARKER_DUPLICATE")
            need(len(rows)<len(expected) and body==expected[len(rows)], "DEV03_HISTORY_MARKER_SEQUENCE")
            need(len(rows)==len(receipts), "DEV03_HISTORY_MARKER_RECEIPT_ORDER")
            rows.append(body)
    need(rows == expected and receipts == list(phases) and (not pending or writer_contract),
         "DEV03_HISTORY_INCOMPLETE")
    return [v.decode("ascii") for v in rows + ([DRAFT_WRITER_CONTRACT] if writer_contract else [])]


def private_resume_prior_issue(api, q):
    """Shared proof of failed exact private issuance, never a fresh draft."""
    need(private_draft_recovery(q), "DEV03_RESUME_FIELDS")
    r = q["resume_issue"]
    run = get(api, REPO, "/actions/runs/" + str(r["run"]))
    need(run.get("id") == r["run"] and run.get("repository", {}).get("id") == RID
         and run.get("head_sha") == r["head"] and run.get("head_branch") == "main"
         and run.get("path", "").split("@")[0] == ".github/workflows/" + WORKFLOW
         and run.get("event") == "issue_comment" and run.get("run_attempt") == 1
         and run.get("status") == "completed" and run.get("conclusion") == "failure"
         and owner(run.get("actor", {})) and owner(run.get("triggering_actor", {})), "DEV03_RESUME_RUN")
    title = re.fullmatch(r"VF Shared Publisher comment-([1-9][0-9]*)", str(run.get("display_title", "")))
    need(title is not None, "DEV03_RESUME_RUN")
    comment = get(api, REPO, "/issues/comments/" + title[1])
    need(str(comment.get("id")) == title[1] and owner(comment.get("user", {}))
         and comment.get("author_association") == "OWNER"
         and comment.get("created_at") == comment.get("updated_at")
         and isinstance(comment.get("created_at"), str), "DEV03_RESUME_OWNER")
    ticket = public_input(comment.get("body"))
    need(ticket.get("project") == q["project"] and ticket.get("action") == "issue"
         and ticket.get("control") == r["head"] and "private_ticket" in ticket, "DEV03_RESUME_OWNER")
    previous = private_request(api, ticket, comment, historical=True)["request"]
    expected = {k:v for k,v in q.items() if k not in ("resume_issue", "resume_release_id")}
    expected.update(action="issue", control=r["head"])
    need(previous == expected, "DEV03_RESUME_IDENTITY")
    same_control = r["head"] == q["control"]
    if not same_control:
        relation = get(api, REPO, "/compare/" + r["head"] + "..." + q["control"])
        need(relation.get("too_large") is not True and relation.get("status") == "ahead"
             and relation.get("behind_by") == 0 and relation.get("merge_base_commit", {}).get("sha") == r["head"],
             "DEV03_RESUME_CONTROL")
    jobs = get(api, REPO, "/actions/runs/" + str(r["run"]) + "/attempts/1/jobs?per_page=100")
    need(jobs.get("total_count") == len(jobs.get("jobs", [])) <= 100, "DEV03_RESUME_JOB")
    found = [j for j in jobs["jobs"] if j.get("id") == r["job"] and j.get("run_id") == r["run"]]
    need(len(found) == 1 and found[0].get("conclusion") == "failure"
         and found[0].get("name") == "publish", "DEV03_RESUME_JOB")
    steps = {t["name"]:t.get("conclusion") for t in found[0]["steps"]}
    need(all(steps.get(n) == "success" for n in (
         "Bind fresh exact Owner request and reviewed protected main",
         "Read-only verify approved Private originals and owning identity",
         "Recheck live GOV and owning identity before issuance",
         "Recheck live Owner GO and trusted main immediately before write",
         "Always clean exact run-owned private staging"))
         and steps.get("Existing isolated Publisher for exact approved original bytes") == "failure"
         and steps.get("Independently re-download all official remote assets read-only") == "skipped",
         "DEV03_RESUME_JOB")
    raw = dev03_resume_read("HISTORY_LOG", dev03_history_log, r["run"], r["job"])
    lines = dev03_resume_read("HISTORY_PARSE", dev03_history_lines, raw, r["run"], r["head"])
    stops = [v for v in lines if v.startswith("SHARED_PUBLISHER_STOP=")]
    pending = stops == ["SHARED_PUBLISHER_STOP=" + DRAFT_CREATE_VISIBILITY_PENDING]
    writer_contract = DRAFT_WRITER_CONTRACT.decode("ascii") in lines
    need((pending or stops == ["SHARED_PUBLISHER_STOP=DRAFT_UNIQUENESS"])
         and all(lines.count("SHARED_PUBLISHER_PRIVATE_PHASE=PASS;PHASE=" + phase) == 1
                 for phase in ("admit", "verify", "authority-recheck", "recheck"))
         and lines.count("SHARED_PUBLISHER_PRIVATE_CLEANUP=PASS") == 1, "DEV03_RESUME_FAILURE")
    # A new commit is not proof of permission recovery. Keep the historical
    # distinct-control requirement for ambiguous failures; only a prospective
    # machine-proved visibility-pending outcome may omit it. This does not
    # certify the Draft or bypass the fresh live writer inventory gate.
    need(not same_control or (pending and writer_contract), "DEV03_RESUME_CONTROL")
    dev03_resume_read("PRIOR_VERIFY", dev01_prior_verify, api, previous, project=q["project"])
    return writer_contract


# Retain the existing test/caller name; both profiles use the same algorithm.
dev03_resume_prior_issue = private_resume_prior_issue


def sys02_archive(api, q, root, repo):
    spec = next(iter(assets(q).values()))
    raw = local_file(root, file_name(spec))
    candidate = load(text_at(api, repo, q["hold_tree"], "release-hold/MODULE_CANDIDATE.json")[0])
    need(all(candidate.get(k) == q[k] for k in ("version", "source", "tree")) and
         candidate.get("repository_id") == profile("SYS02")[1] and
         candidate.get("module") == "vf-update-core-php" and
         candidate.get("asset") == file_name(spec) and
         candidate.get("bytes") == spec["bytes"] and candidate.get("sha256") == spec["sha256"] and
         candidate.get("status") == "PRE_RELEASE_PRIVATE_HOLD", "SYS02_MODULE_CANDIDATE")
    sums = text_at(api, repo, q["hold_tree"], "release-hold/SHA256SUMS")[0]
    need(sums == spec["sha256"] + "  " + file_name(spec) + "\n", "SYS02_MODULE_SUMS")
    inventory = tree_inventory(api, repo, q["tree"])
    expected = {"README.md": "update-core/php/README.md", "VERSION": "update-core/php/VERSION",
                "UPDATE_PROTOCOL_V1.md": "docs/UPDATE_PROTOCOL_V1.md",
                "schemas/update-manifest-v1.schema.json": "schemas/update-manifest-v1.schema.json",
                "schemas/wp-component-1.0.schema.json": "schemas/wp-component-1.0.schema.json"}
    expected.update({k.removeprefix("update-core/php/"): k for k,v in inventory.items()
                     if k.startswith("update-core/php/src/") and v[:2] == ("blob", "100644")})
    need(len(expected) <= 64 and all(k in expected for k in ("src/UpdateCore.php", "src/UpgradeConfirmation.php")), "SYS02_MODULE_FILES")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        infos = archive.infolist()
        need(len(infos) == len(expected) + 1 and {x.filename for x in infos} == set(expected) | {"MODULE_MANIFEST.json"}
             and sum(x.file_size for x in infos) <= MAX_TOTAL and all(
                 not x.is_dir() and x.file_size <= MAX_FILE and not x.flag_bits & 1 and
                 ((x.external_attr >> 16) & 0o170000) in (0, 0o100000) for x in infos), "SYS02_MODULE_FILES")
        manifest = load(archive.read("MODULE_MANIFEST.json"))
        need(manifest.get("module") == "vf-update-core-php" and
             manifest.get("repository_id") == profile("SYS02")[1] and
             all(manifest.get(k) == q[k] for k in ("version", "source", "tree")) and
             isinstance(manifest.get("files"), list) and len(manifest["files"]) == len(expected), "SYS02_MODULE_MANIFEST")
        rows = {x.get("path"): x for x in manifest["files"]}
        need(set(rows) == set(expected), "SYS02_MODULE_MANIFEST")
        for name, source in expected.items():
            b = archive.read(name)
            entry = inventory[source]
            need(entry[:2] == ("blob", "100644") and rows[name] == {
                "path": name, "source_path": source, "git_blob": entry[2], "bytes": len(b), "sha256": sha(b)}
                 and len(b) == entry[3] and blob(b) == entry[2], "SYS02_MODULE_SOURCE_BYTES")


def stage_originals(api, q, root, repo, recovery):
    """Stage retained bytes only; never read a Draft or receive another credential."""
    # APP07 exact-history recovery reads four paths in the same immutable
    # retained tree. Reuse only successful tree metadata inside this call
    # and reader; no cache of blobs, refs, permissions, Drafts or proof results.
    # A new phase or invocation always starts with fresh remote reads.
    tree_args = {"tree_cache": {}} if recovery and app07_controlled(q) else {}
    for name, a in assets(q).items():
        raw = (dev03_resume_read("ORIGINAL", read_blob, api, repo, q["hold_tree"], a, q, emit=True, **tree_args)
               if recovery else read_blob(api, repo, q["hold_tree"], a, q, emit=True))
        write_private(root / name, raw)
    if app101_release_transition(q) or theme_patch(q):
        app101_originals(q,load(local_file(root,"RELEASE_PROVENANCE.json")),local_file(root,"SHA256SUMS"))
        app101_delivery_structure(api,q,root,repo)
    if sys02_module(q):
        sys02_archive(api, q, root, repo)
    if dev03_dual(q):
        dev03_originals(q, load(local_file(root, "RELEASE_PROVENANCE.json")),
                        local_file(root, "SHA256SUMS"))
    if app03_adjacent_merge(q):
        app03_originals(q, load(local_file(root, "RELEASE_PROVENANCE.json")))
    if app08_recovery(q):
        app08_recovery_originals(q,load(local_file(root,"machine-receipt.json")),load(local_file(root,"provenance.json")),local_file(root,"SHA256SUMS.txt"))
    if app07_controlled(q):
        app07_originals(q, load(local_file(root, "RELEASE_PROVENANCE.json")), local_file(root, "SHA256SUMS"))
    if dev01_split_recovery(q):
        dev01_recovered_browser_report(q,load(local_file(root,"STATIC_BROWSER_PROOF.json")))
    publisher_operation("FINAL_GOV", main_is, api, GOV, q["gov"])
    publisher_operation("FINAL_MAIN", main_identity, api, repo, q)


def stage(api, q, root):
    recovery = private_draft_recovery(q)
    repo = dev03_resume_read("OWNING", gov_owning, api, q) if recovery else gov_owning(api, q)
    if q["proofs"]:
        if recovery:
            dev03_resume_read("PROOFS", proof_refs, api, q, repo)
        else:
            proof_refs(api, q, repo)
    if (app101_release_transition(q) or theme_patch(q)) and q["action"]=="issue":
        dev01_prior_verify(api,q,project="APP101")
    if dev01_split_recovery(q) and q["action"]=="issue":
        dev01_prior_verify(api,q)
    if dev03_dual(q) and q["action"]=="issue":
        dev01_prior_verify(api,q,project="DEV03")
    if app07_controlled(q) and q["action"]=="issue":
        dev01_prior_verify(api,q,project="APP07")
    if app08_recovery(q) and q["action"]=="issue":
        dev01_prior_verify(api,q,project="APP08")
    if sys02_module(q) and q["action"]=="issue":
        dev01_prior_verify(api,q,project="SYS02")
    writer_contract = False
    if recovery:
        writer_contract = dev03_resume_read("PRIOR_ISSUE", private_resume_prior_issue, api, q) is True
    if q["action"] != "resume" and not recovery:
        absent(api, repo, release_tag(q))
    stage_originals(api, q, root, repo, recovery)
    # Only the exact prior issue's machine-bound prospective contract may
    # reserve Draft inspection for the already authorized writer. Legacy
    # requests keep their mandatory read-side check and original API binding.
    # No denied operation is retried or moved; no failure enables this branch.
    staged_original_bytes(q, root)
    if recovery and not writer_contract:
        dev03_resume_read("DRAFT", inspect_existing_draft, api, q, root)
    # Seal all applicable READ verification. For the prospective contract this
    # is not a Draft qualification: resume_publish must still check scope,
    # exact Draft, unique inventory, tag and every existing asset before writes.
    write_private(root / "verified.json", json.dumps(q, sort_keys=True).encode())
    print("SHARED_PUBLISHER_ORIGINALS=PASS;ASSETS=" + str(len(q["assets"])))


def dev03_originals(q, receipt, sums):
    specs = assets(q)
    zipped = {n for n in specs if n.endswith(".zip")}
    rows = receipt.get("assets")
    need(all(receipt.get(k) == q[v] for k,v in (("source_sha","source"),
         ("tree_sha","tree"), ("version","version"))) and isinstance(rows, list)
         and len(rows) == len(zipped) and {v.get("filename") for v in rows} == zipped
         and all(v.get("bytes") == specs[v["filename"]]["bytes"] and
                 v.get("sha256") == specs[v["filename"]]["sha256"] for v in rows),
         "DEV03_ORIGINAL_PROVENANCE")
    lines = sums.decode("ascii").splitlines()
    need(len(lines) == len(specs)-1 and set(lines) ==
         {a["sha256"]+"  "+n for n,a in specs.items() if n != "SHA256SUMS"},
         "DEV03_ORIGINAL_SUMS")


def app07_originals(q, receipt, sums):
    specs = assets(q)
    packages = {name for name in specs if name.endswith(".zip")}
    prior = receipt.get("from_version")
    expected = {"status": "QUALIFIED_ORIGINAL_PREPUBLICATION_NOT_ISSUED",
                "project": "P01_STARTNEW", "canonical_project": "APP07",
                "source_sha": q["source"], "tree_sha": q["tree"], "version": q["version"],
                "run": app07_owning_proofs(q)[0]["run"], "full_install_3db": True,
                "legacy_transaction_success_and_rollback": False,
                "local_candidate_transaction_success_and_rollback": True,
                "permanent_remote_apply": "SEPARATE_REQUIRED", "formal_release": False,
                "production_authorized": False, "migration_authorized": False}
    need(all(type(receipt.get(k)) is type(v) and receipt[k] == v for k, v in expected.items())
         and match(r"0\.1\.[0-9]{1,9}", prior)
         and tuple(map(int, prior.split("."))) < tuple(map(int, q["version"].split(".")))
         and match(HEX, receipt.get("from_source_sha"))
         and receipt.get("assets") == {n: {k: specs[n][k] for k in ("bytes", "sha256")} for n in packages},
         "APP07_ORIGINAL_PROVENANCE")
    need(sums == "".join(specs[n]["sha256"] + "  " + n + "\n" for n in sorted(packages)).encode("ascii"),
         "APP07_ORIGINAL_SUMS")


def app03_originals(q, receipt):
    specs = assets(q)
    need(all(receipt.get(k) == q[k] for k in ("source", "tree", "version")) and
         receipt.get("migration") == "NONE" and receipt.get("provider_authority") == "READ_ONLY_FIRST" and
         all(receipt.get(k) is True for k in ("historical_http_atomic", "authorization_http",
             "history_reconciled", "rollback", "preissue_online_fixture")) and
         all(receipt.get(k.lower()) == specs["VF_Infra_V"+q["version"]+"_"+k+".zip"]["sha256"]
             for k in ("FULL", "UPDATE")), "APP03_ORIGINALS")


def staged(q, root):
    need(load(local_file(root, "verified.json")) == q, "VERIFIED_MARKER")
    staged_original_bytes(q, root)


def staged_original_bytes(q, root):
    for name, a in assets(q).items():
        raw = local_file(root, name)
        check_bytes(raw, a)
        need(blob(raw) == a["blob"], "STAGED_BLOB")


def publish(api, q, root, *, joint_binding=None):
    staged(q, root)
    repo = scope(api, q["project"], write=True)
    main_identity(api, repo, q)
    tag = release_tag(q)
    absent(api, repo, tag)
    specs = assets(q)
    notes = release_notes(q)
    rel = publisher_operation("DRAFT_CREATE", get, api, repo, "/releases", method="POST", data={"tag_name": tag, "target_commitish": q["source"],
          "name": q["project"] + " " + tag, "body": notes, "draft": True, "prerelease": False, "make_latest": "true"})
    release_identity(rel, tag, q["source"], True)
    rid = rel["id"]
    print("SHARED_PUBLISHER_DRAFT=" + str(rid), flush=True)
    sole_draft(api, repo, tag, rid, q["source"],
                allow_unlisted=(q["project"] == "APP07" and q["version"] == "0.1.5"), request=q,
                fresh_create=private_draft_profile(q))
    if get(api, repo, "/git/ref/tags/" + tag, missing=True) is None:
        publisher_operation("TAG_CREATE", get, api, repo, "/git/refs", method="POST", data={"ref": "refs/tags/" + tag, "sha": q["source"]})
    tag_identity(api, repo, tag, q["source"])
    ids = {}
    for name, a in sorted(specs.items()):
        raw = local_file(root, name)
        check_bytes(raw, a)
        ids[name] = asset_receipt(publisher_operation("UPLOAD", api.upload, repo, rid, name, raw), name, a)
        print("SHARED_PUBLISHER_UPLOADED_ASSET_ID=" + str(ids[name]), flush=True)
    draft = get(api, repo, "/releases/" + str(rid))
    release_identity(draft, tag, q["source"], True, rid)
    exact_assets(draft, specs, ids)
    tag_identity(api, repo, tag, q["source"])
    main_identity(api, repo, q)
    sole_draft(api, repo, tag, rid, q["source"],
                allow_unlisted=(q["project"] == "APP07" and q["version"] == "0.1.5"), request=q)
    final_data={"draft": False, "make_latest": "true", "target_commitish": q["source"]}
    if joint_binding is not None:
        from scripts.private_joint_release import receipt_notes
        final_data["body"]=receipt_notes(q,joint_binding,rid,ids)
    final = publisher_operation("PUBLISH", get, api, repo, "/releases/" + str(rid), method="PATCH",
                data=final_data)
    release_identity(final, tag, q["source"], False, rid)
    exact_assets(final, specs, ids)
    if joint_binding is not None:
        need(final.get("body")==final_data["body"],"PRIVATE_JOINT_RECEIPT")
    write_private(root / "issued.json", json.dumps({"release": rid, "assets": ids}).encode())
    print("SHARED_PUBLISHER_RELEASE=" + str(rid), flush=True)


def readback(api, q, root, *, joint_binding=None):
    staged(q, root)
    repo = scope(api, q["project"])
    tag = release_tag(q)
    receipt = load(local_file(root, "issued.json"))
    need(set(receipt) == {"release", "assets"}, "ISSUED_RECEIPT")
    tag_identity(api, repo, tag, q["source"])
    commit_tree(api, repo, q["source"], q["tree"])
    rel = get(api, repo, "/releases/tags/" + tag)
    release_identity(rel, tag, q["source"], False, receipt["release"])
    specs, ids = assets(q), receipt["assets"]
    exact_assets(rel, specs, ids)
    if joint_binding is not None:
        from scripts.private_joint_release import receipt_notes
        expected=receipt_notes(q,joint_binding,receipt["release"],ids)
        need(rel.get("body")==expected,"PRIVATE_JOINT_RECEIPT")
    for name, a in sorted(specs.items()):
        b = remote_bytes(api, repo, ids[name], a)
        need(b == local_file(root, name), "REMOTE_ORIGINAL_BYTES")
        print("SHARED_PUBLISHER_REMOTE_ASSET=PASS;RELEASE=" + str(rel["id"]) +
              ";ASSET=" + str(ids[name]) + ";BYTES=" + str(len(b)) + ";SHA256=" + a["sha256"])
    if joint_binding is not None:
        final=get(api,repo,"/releases/tags/"+tag)
        release_identity(final,tag,q["source"],False,receipt["release"])
        exact_assets(final,specs,ids)
        need(final.get("body")==expected and all(final.get(k)==rel.get(k) for k in
             ("created_at","updated_at","published_at")),"PRIVATE_JOINT_RECEIPT")
    print("SHARED_PUBLISHER_FORMAL_RELEASE=PASS;ASSETS=" + str(len(specs)))


APP07_WORKFLOW = ".github/workflows/vf-native-heavy.yml"
APP07_HOLD_REF = "app07-v0.1.5-final-artifact-hold"
APP07_ARCHIVE_LIMIT = 64 * 1024 * 1024


def app07_authority(api, q, write=False):
    if not write:
        registry_scope(gov_registry(api, q["gov"]), "APP07")
    repo = scope(api, "APP07", write=write)
    main_is(api, repo, q["source"])
    commit_tree(api, repo, q["source"], q["tree"])
    need(text_at(api, repo, q["tree"], "VERSION")[0].strip() == "0.1.5" and
         text_at(api, repo, q["tree"], "docs/authority/CURRENT.md")[1] == q["owning"],
         "APP07_HOLD_IDENTITY")
    return repo


def app07_run_handoff(api, q, repo):
    probe = q["action"] == "hold-preflight"
    if probe:
        need(q["run"] == 49125269523 and q["job"] == 151115476185, "APP07_HOLD_PROBE_IDENTITY")
    run_path = "/actions/runs/" + str(q["run"])
    run = get(api, repo, run_path)
    need(run.get("id") == q["run"] and run.get("repository", {}).get("id") == profile("APP07")[1]
         and run.get("head_branch") == "main" and run.get("workflow_id") == 431068394
         and run.get("status") == "completed" and run.get("run_attempt") == 1
         and run.get("event") == "issue_comment" and run.get("path", "").split("@")[0] == APP07_WORKFLOW
         and owner(run.get("actor", {})) and owner(run.get("triggering_actor", {})), "APP07_HOLD_RUN")
    if probe:
        need(run.get("conclusion") == "failure"
             and run.get("head_sha") == "639b83a6a2782daeb959aa497b27e0ba9d56b051",
             "APP07_HOLD_PROBE_RUN")
        required = {"Bind private transport preflight to exact main", "Remove synthetic local staging"}
    else:
        need(run.get("conclusion") == "success" and run.get("head_sha") == q["source"],
             "APP07_HOLD_QUALIFICATION")
        required = {"Hand qualified originals to private SYS03 Git staging", "Always erase only admitted checkout"}
    jobs = get(api, repo, run_path + "/attempts/1/jobs?per_page=100")
    need(jobs.get("total_count") == len(jobs.get("jobs", [])) <= 100, "APP07_HOLD_JOBS")
    job = next((item for item in jobs["jobs"] if item.get("id") == q["job"]), {})
    need(job.get("run_id") == q["run"] and job.get("runner_name") == "VF-P01-HyperV"
         and job.get("conclusion") == run.get("conclusion")
         and required <= {s["name"] for s in job.get("steps", []) if s.get("conclusion") == "success"},
         "APP07_HOLD_JOB")
    branch = (("app07-v015-sys03-synthetic-handoff-" if probe else "app07-v015-sys03-stage-") +
              str(q["run"]))
    path = "APP07-HANDOFF-PREFLIGHT.bin" if probe else "APP07-ORIGINAL-HANDOFF.zip"
    head = get(api, repo, "/git/ref/heads/" + branch)
    need(head.get("ref") == "refs/heads/" + branch and head.get("object", {}).get("sha") == q["stage"],
         "APP07_HOLD_STAGING_REF")
    staged = get(api, repo, "/git/commits/" + q["stage"])
    parent = run["head_sha"]
    tree = staged.get("tree", {}).get("sha")
    need(staged.get("sha") == q["stage"] and [p.get("sha") for p in staged.get("parents", [])] == [parent]
         and match(HEX, tree), "APP07_HOLD_STAGING_COMMIT")
    diff = get(api, repo, "/compare/" + parent + "..." + q["stage"])
    need(diff.get("status") == "ahead" and diff.get("merge_base_commit", {}).get("sha") == parent
         and [(item.get("filename"), item.get("status")) for item in diff.get("files", [])] ==
         [(path, "added")], "APP07_HOLD_STAGING_DIFF")
    entry = tree_entry(api, repo, tree, path)
    need(entry.get("size") == q["bytes"], "APP07_HOLD_STAGING_LENGTH")
    raw = blob_data(api, repo, entry)
    need(sha(raw) == q["sha256"], "APP07_HOLD_STAGING_SHA256")
    return raw


def app07_archive_members(raw, expected):
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        files = archive.infolist()
        need(len(files) == len(expected) and {item.filename for item in files} == expected
             and all(0 < item.file_size <= APP07_ARCHIVE_LIMIT and
                     (item.external_attr >> 28) in (0, 8) for item in files)
             and sum(item.file_size for item in files) <= APP07_ARCHIVE_LIMIT, "APP07_HOLD_ARCHIVE_MEMBERS")
        return {name: archive.read(name) for name in sorted(expected)}


def app07_verify_originals(q, members):
    packages = {"vf-startnew-full-v0.1.5.zip", "vf-startnew-atomic-v0.1.5.zip"}
    proof = load(members["RELEASE_PROVENANCE.json"])
    expected = {
        "status": "QUALIFIED_ORIGINAL_PREPUBLICATION_NOT_ISSUED", "project": "P01_STARTNEW",
        "canonical_project": "APP07", "source_sha": q["source"], "tree_sha": q["tree"],
        "version": "0.1.5", "run": q["run"], "full_install_3db": True,
        "legacy_transaction_success_and_rollback": True, "permanent_remote_apply": "SEPARATE_REQUIRED",
        "from_version": "0.1.4", "formal_release": False, "production_authorized": False,
        "migration_authorized": False,
    }
    need(all(type(proof.get(key)) is type(value) and proof[key] == value for key, value in expected.items())
         and match(HEX, proof.get("from_source_sha"))
         and proof.get("assets") == {name: {"bytes": len(members[name]), "sha256": sha(members[name])}
                                     for name in packages}, "APP07_HOLD_PROVENANCE")
    need(members["SHA256SUMS"] == "".join(sha(members[name]) + "  " + name + "\n"
                                        for name in sorted(packages)).encode(), "APP07_HOLD_SHA256SUMS")
    for name in packages:
        with zipfile.ZipFile(io.BytesIO(members[name])) as archive:
            need(archive.testzip() is None, "APP07_HOLD_INNER_ARCHIVE")


def app07_stage_hold(api, q, root):
    repo = app07_authority(api, q)
    raw = app07_run_handoff(api, q, repo)
    if q["action"] == "hold-preflight":
        need(len(raw) == 12 * 1024 * 1024, "APP07_HOLD_SYNTHETIC_BYTES")
        members = {"APP07-HANDOFF-PREFLIGHT.bin": raw}
    else:
        members = app07_archive_members(raw, names("APP07", q["version"]))
        app07_verify_originals(q, members)
        for name, data in members.items():
            write_private(root / name, data)
    write_private(root / "transport.json", json.dumps({
        "request": q, "handoff_sha256": sha(raw),
        "members": {name: {"bytes": len(data), "sha256": sha(data), "blob": blob(data)}
                    for name, data in members.items()},
    }).encode())
    print("SHARED_PUBLISHER_APP07_TRANSPORT=PASS;STAGE=" + q["stage"] + ";SHA256=" + sha(raw))


def app07_transport(q, root):
    mark = load(local_file(root, "transport.json"))
    need(mark.get("request") == q and mark.get("handoff_sha256") == q["sha256"],
         "APP07_HOLD_TRANSPORT_MARKER")
    return mark


def app07_staged_originals(q, root):
    mark = app07_transport(q, root)
    members = {name: local_file(root, name) for name in names("APP07", q["version"])}
    need(mark.get("members") == {name: {"bytes": len(data), "sha256": sha(data), "blob": blob(data)}
                                 for name, data in members.items()}, "APP07_HOLD_STAGED_BYTES")
    app07_verify_originals(q, members)
    return members


def app07_hold_write(api, q, root):
    members = app07_staged_originals(q, root)
    repo = app07_authority(api, q, write=True)
    ref = "/git/ref/heads/" + APP07_HOLD_REF
    existing = get(api, repo, ref, missing=True)
    if existing is None:
        entries = []
        for name, data in sorted(members.items()):
            created = get(api, repo, "/git/blobs", method="POST",
                          data={"content": base64.b64encode(data).decode("ascii"), "encoding": "base64"})
            need(created.get("sha") == blob(data), "APP07_HOLD_CREATED_BLOB")
            entries.append({"path": "release-inputs/v0.1.5/" + name, "mode": "100644",
                            "type": "blob", "sha": blob(data)})
        tree = get(api, repo, "/git/trees", method="POST", data={"base_tree": q["tree"], "tree": entries})
        need(match(HEX, tree.get("sha")), "APP07_HOLD_CREATED_TREE")
        created = get(api, repo, "/git/commits", method="POST", data={
            "message": "hold: preserve APP07 v0.1.5 exact qualified originals from stage " + q["stage"],
            "tree": tree["sha"], "parents": [q["source"]],
        })
        hold = created.get("sha")
        need(match(HEX, hold), "APP07_HOLD_CREATED_COMMIT")
        main_is(api, repo, q["source"])
        remote = get(api, repo, "/git/refs", method="POST",
                     data={"ref": "refs/heads/" + APP07_HOLD_REF, "sha": hold})
        need(remote.get("object", {}).get("sha") == hold, "APP07_HOLD_CREATED_REF")
    else:
        hold = existing.get("object", {}).get("sha")
        need(match(HEX, hold), "APP07_HOLD_EXISTING_REF")
    write_private(root / "hold.json", json.dumps({"request": q, "hold": hold}).encode())


def app07_hold_readback(api, q, root):
    members = app07_staged_originals(q, root)
    repo = app07_authority(api, q)
    marker = load(local_file(root, "hold.json"))
    need(marker.get("request") == q and match(HEX, marker.get("hold")), "APP07_HOLD_MARKER")
    hold = marker["hold"]
    remote = get(api, repo, "/git/ref/heads/" + APP07_HOLD_REF)
    commit = get(api, repo, "/git/commits/" + hold)
    tree = commit.get("tree", {}).get("sha")
    need(remote.get("ref") == "refs/heads/" + APP07_HOLD_REF and
         remote.get("object", {}).get("sha") == hold and commit.get("sha") == hold and
         [parent.get("sha") for parent in commit.get("parents", [])] == [q["source"]] and
         match(HEX, tree), "APP07_HOLD_REMOTE_COMMIT")
    diff = get(api, repo, "/compare/" + q["source"] + "..." + hold)
    need(diff.get("status") == "ahead" and diff.get("merge_base_commit", {}).get("sha") == q["source"]
         and len(diff.get("files", [])) == len(members) and
         {(item.get("filename"), item.get("status")) for item in diff["files"]} ==
         {("release-inputs/v0.1.5/" + name, "added") for name in members}, "APP07_HOLD_REMOTE_DIFF")
    for name, data in sorted(members.items()):
        spec = {"path": "release-inputs/v0.1.5/" + name, "bytes": len(data),
                "sha256": sha(data), "blob": blob(data)}
        need(read_blob(api, repo, tree, spec) == data, "APP07_HOLD_REMOTE_BYTES")
        print("VF_STABLE_PRIVATE_ASSET=PASS;NAME=" + name + ";BLOB=" + spec["blob"] +
              ";BYTES=" + str(spec["bytes"]) + ";SHA256=" + spec["sha256"], flush=True)
    print("VF_STABLE_PRIVATE_HOLD=PASS;COMMIT=" + hold + ";TREE=" + tree, flush=True)



# APP06 v020: one closed product/source/control scope, no general write profile.
APP06_ORIGINAL_SOURCE = "222e6fbb1acbad0be5980fb2795e459974ef4c88"
APP06_PREVIOUS_CONTROL = "79791e48b9eda69800157852d0955986de9f6b3c"
APP06_SOURCE = "184a835d7f14a9ace01fb3d1cfe7a8199805d3ca"
APP06_TREE = "56c4aa4640ba35f2d50b02ea7c4f4d7a57f5495d"
APP06_V020_STATUS_CONTROL = "5a6eb5f54a7195575e131b2cf400c0898068f5ef"
APP06_RECOVERY_CONTROL = "09b8c16158882dff0aa7277f9656f7dc4708c729"
APP06_RESUME_CONTROL = "896d500a33ccb5579e61855144179deffd25bfa6"
APP06_CONTROL = "319213e7e8e3b77a66c9b31ab82b16112b6c9c58"
APP06_CONTROL_TREE = "7b3cb247f139265cbca9481569ea78aec0e1bdf6"
APP06_INTEGRATED_TREE = "916a0ec6c44703c6c14240b1c41f3aec2bb2341f"
APP06_RECOVERY_RUN = 49519064635
APP06_BUILD_RUN = 49520393334
APP06_CONTINUATION_RUN = 49523409340
APP06_ORIGINAL_BYTES = {
    "VF_AdOps_V0.1.20_FULL.zip": {"bytes": 8759587, "sha256": "5eb29620d749cfaee57931deff1e68129f4e7bb97d28878f537a6b6f6d2b5e6a"},
    "VF_AdOps_V0.1.20_UPDATE.zip": {"bytes": 8723108, "sha256": "e088e07de1c0c9d91bd627b1e777c9f00bc93e0e841367a51169df7f7ad61876"},
}
# Only this exact v020 candidate and the nine reviewed non-runtime control changes.
# The integrated main commit must independently prove the original source ancestry.
APP06_CONTROL_DIFF = {
    ".github/checks/code_architecture.json": (("blob", "100644", "56c02a106cebc48564683e6cf4e9bd3aae7a4bf1", 5861),
        ("blob", "100644", "a3ac062e1dda9ce664446f211a0e2f310fbc22b9", 5862)),
    ".github/checks/p08_v020_bootstrap_acceptance.py": (None,
        ("blob", "100644", "3b38eedd90f22eb9e2280fdca1bbfd6b141e7d25", 15504)),
    ".github/checks/p08_v020_fpm.py": (None,
        ("blob", "100644", "060277091a294dc2714d1ed2ae1124c134f53b93", 8840)),
    ".github/checks/p08_v020_http_acceptance.py": (None,
        ("blob", "100644", "3e5ce89c6ce199668c3242c5a25a00c8f0a92afc", 32083)),
    ".github/workflows/vf-native-heavy.yml": (("blob", "100644", "62f59b2ec73beff7f3f85eb720fa988771967ced", 236486),
        ("blob", "100644", "c1efb8958f9a1a9739469423b93e940e13b3d86b", 281290)),
    ".github/workflows/vf-native-light.yml": (("blob", "100644", "c6486eda241771ae6f3ee817808953e3682630a9", 21910),
        ("blob", "100644", "af163a7d766d50c889138d938fd6308729099c74", 22772)),
    "tests/fixtures/p08-v018-build-atomic.py.txt": (None,
        ("blob", "100644", "e29dfb4f4169231cf8f40caa4dfcefbef2c90a9a", 11810)),
    "tests/test_native_heavy_workflow.py": (("blob", "100644", "b1554b894e26c35abde17e2c95f88769d22d3123", 101031),
        ("blob", "100644", "1c3ab5197497591154ae6b108c24aa5a1342d4e4", 124572)),
    "tests/test_v020_acceptance_inputs.py": (None,
        ("blob", "100644", "8ea59d51079a4555a3a7911123093f4c5843a3a3", 5924)),
}
APP06_OWNING = "5dda66b28babd31436b06d0e4a1bc287c0a34782"
APP06_HEAVY_BLOB = "c1efb8958f9a1a9739469423b93e940e13b3d86b"
APP06_REVIEWED_CONTROL_FILES = frozenset({
    ".github/checks/p08_v020_bootstrap_acceptance.py",
    ".github/workflows/vf-native-heavy.yml",
    "tests/test_native_heavy_workflow.py",
})
APP06_HOLD_REF = "private-hold/app06-v0.1.20"
APP06_ENVELOPE = "APP06-ORIGINAL-HANDOFF.zip"
APP06_LIMIT = 25 * 1024 * 1024
APP06_PREDECESSOR = "adedf9b67b76add98dee39b66879f12b245e10bd"
APP06_ISSUED_FULL = "1f8bbee2421723e4e8e88a970e22b2e727a82ff07950de80c5e6eacf0304da17"
APP06_ISSUED_MANIFEST = "13e93fb193e263d92ca5457018d90f5741c572ea1faa92aa3da25f45041b23cf"
APP06_PACKAGES = frozenset({"VF_AdOps_V0.1.20_FULL.zip", "VF_AdOps_V0.1.20_UPDATE.zip"})
APP06_RECEIPTS = frozenset({"package-receipt.json", "machine-receipt.json"})
APP06_ARTIFACT_STEP = "Preserve private clean FULL and synthetic UI evidence before existing cleanup"
APP06_REQUIRED_STEPS = frozenset({
    "Trusted Owner event and exact request identity",
    "Verify live same-repository Owner PR identity",
    "Create only admitted run-owned workspace",
    "Exact native Git checkout (no external Action download)",
    "Recover exact issued v0.1.19 FULL for v0.1.20 Bootstrap acceptance",
    "Existing FIFO physical lock capacity and real isolated DB",
    "Always erase only admitted checkout",
})


def app06_hold_request(q):
    need(set(q) == {"action", "project", "version", "source", "tree", "gov",
                    "owning", "control", "run", "job", "stage", "bytes", "sha256"} and
         (q["action"], q["project"], q["version"], q["source"], q["tree"], q["owning"]) ==
         ("preserve", "APP06", "0.1.20", APP06_SOURCE, APP06_TREE, APP06_OWNING) and
         all(match(HEX, q[k]) for k in ("gov", "control", "stage")) and
         all(pos(q[k]) for k in ("run", "job", "bytes")) and
         q["bytes"] <= APP06_LIMIT and match(DIGEST, q["sha256"]), "APP06_HOLD_REQUEST")


def app06_ancestor(api, repo, original, descendant):
    row = get(api, repo, "/compare/" + original + "..." + descendant)
    need(row.get("status") in ("identical", "ahead") and row.get("behind_by") == 0 and
         row.get("merge_base_commit", {}).get("sha") == original,
         "APP06_HOLD_ANCESTRY")


def app06_authority(api, q, write=False):
    app06_hold_request(q)
    if not write:
        registry_scope(gov_registry(api, q["gov"]), "APP06")
    repo = scope(api, "APP06", write=write)
    commit_tree(api, repo, APP06_SOURCE, APP06_TREE)
    commit_tree(api, repo, APP06_CONTROL, APP06_CONTROL_TREE)
    need(text_at(api, repo, APP06_TREE, "VERSION")[0].strip() == "0.1.20" and
         text_at(api, repo, APP06_TREE, "docs/authority/CURRENT.md")[1] == APP06_OWNING,
         "APP06_HOLD_IDENTITY")
    app06_ancestor(api, repo, APP06_ORIGINAL_SOURCE, APP06_SOURCE)
    app06_ancestor(api, repo, APP06_PREVIOUS_CONTROL, APP06_V020_STATUS_CONTROL)
    app06_ancestor(api, repo, APP06_V020_STATUS_CONTROL, APP06_RECOVERY_CONTROL)
    app06_ancestor(api, repo, APP06_RECOVERY_CONTROL, APP06_RESUME_CONTROL)
    app06_ancestor(api, repo, APP06_RESUME_CONTROL, APP06_CONTROL)
    for number, source in ((256, APP06_SOURCE), (258, APP06_PREVIOUS_CONTROL),
                           (262, APP06_V020_STATUS_CONTROL), (263, APP06_RECOVERY_CONTROL),
                           (264, APP06_RESUME_CONTROL), (265, APP06_CONTROL)):
        pr = get(api, repo, "/pulls/" + str(number))
        need(pr.get("number") == number and owner(pr.get("user", {})) and
             pr.get("head", {}).get("sha") == source and pr.get("base", {}).get("ref") == "main" and
             all(pr.get(k, {}).get("repo", {}).get("id") == profile("APP06")[1] and
                 pr.get(k, {}).get("repo", {}).get("full_name") == repo for k in ("head", "base")),
             "APP06_HOLD_PR")
        if number in (258, 262, 263, 264, 265):
            need(pr.get("state") == "closed" and pr.get("merged") is True and
                 match(HEX, pr.get("merge_commit_sha")), "APP06_HOLD_CONTROL_NOT_ADOPTED")
        else:
            need(pr.get("state") == "open" or
                 (pr.get("state") == "closed" and pr.get("merged") is True), "APP06_HOLD_PRODUCT_PR")
    main = get(api, repo, "/git/ref/heads/main").get("object", {}).get("sha")
    need(match(HEX, main), "APP06_HOLD_MAIN")
    app06_ancestor(api, repo, APP06_CONTROL, main)
    return repo


def app06_job_lines(raw):
    need(type(raw) is bytes and 0 < len(raw) <= 64 * 1024 * 1024, "APP06_HOLD_LOG_SIZE")
    lines = []
    for line in raw.decode("utf-8", errors="replace").splitlines():
        m = re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z (.*)", line)
        if m:
            lines.append(m.group(1))
    return lines


def app06_log_proof(raw, q, outcome, *, continuation=False):
    lines = app06_job_lines(raw)
    required = {"VF_NATIVE_SOURCE=" + APP06_SOURCE, "VF_NATIVE_TREE=" + APP06_TREE,
                "P08_V020_LOCAL_ORIGINAL_PAIR_RETAINED=PASS;RUN=" + str(q["run"]) + ";NO_REBUILD",
                "P08_V020_PRIVATE_WORK_CLEANUP=PASS", "P08_V020_NATIVE_HTTP_AND_RECOVERY=PASS",
                "P08_V020_FPM_HTTP_THREE_DB_AND_RECOVERY=PASS", "VF_NATIVE_WORKSPACE_CLEANUP=PASS"}
    recovery = "P08_V020_RECOVERY_PREREQUISITE=PASS;RUN=" + str(APP06_RECOVERY_RUN)
    unit = ("P08_V020_STATUS_UNIT_REUSED=PASS;RUN=" + str(APP06_BUILD_RUN) if continuation else "P08_V020_STATUS_UNIT=PASS")
    required |= {unit, "P08_V020_HTTP_TASK_SYNC=PASS", recovery}
    if continuation:
        chain = {"P08_V020_RESUME_ADMISSION=PASS;RUN=" + str(APP06_BUILD_RUN),
                 "P08_V020_CONTINUATION_ADMISSION=PASS;RUN=" + str(APP06_CONTINUATION_RUN),
                 "P08_V020_RESUME_NO_PACKAGE_REBUILD=PASS;RUN=" + str(APP06_BUILD_RUN),
                 "P08_V020_RESUME_FINAL_ORIGINAL_BYTES=PASS;RUN=" + str(APP06_BUILD_RUN),
                 "P08_V020_ISOLATED_RUNTIME_PROBE=PASS", "P08_V020_REAL_FPM_SAPI=PASS;PHP=80513"}
        required |= chain
        need(outcome == "success" and all(lines.count(marker) == 1 for marker in chain)
             and [x for x in lines if x.startswith("P08_V020_STATUS_UNIT")] == [unit],
             "APP06_HOLD_CONTINUATION_MARKERS")
    required |= {"P08_V020_" + engine + "_" + mode + "=PASS"
                 for engine in ("SQLITE", "MYSQL", "MARIADB") for mode in ("NORMAL", "FAULT", "KILL")}
    need(required <= set(lines) and
         all(lines.count(marker) == 1 for marker in (unit, "P08_V020_HTTP_TASK_SYNC=PASS", recovery)) and
         [x for x in lines if x.startswith("P08_V020_RECOVERY_PREREQUISITE=")] == [recovery] and
         [x for x in lines if x.startswith("VF_NATIVE_SOURCE=")] == ["VF_NATIVE_SOURCE=" + APP06_SOURCE] and
         [x for x in lines if x.startswith("VF_NATIVE_TREE=")] == ["VF_NATIVE_TREE=" + APP06_TREE],
         "APP06_HOLD_MACHINE_MARKERS")
    errors = [x for x in lines if x.startswith("##[error]")]
    quota = "##[error]Failed to CreateArtifact: Artifact storage quota has been hit."
    if outcome == "failure":
        need(any(x.startswith(quota) for x in errors) and
             all(x.startswith(quota) or x == "##[error]Process completed with exit code 1." for x in errors),
             "APP06_HOLD_NOT_PROVEN_QUOTA_ONLY")
    else:
        need(outcome == "success" and not errors, "APP06_HOLD_MACHINE_OUTCOME")
    # The retained machine receipt is not an independent attestation if it
    # arrives in the same caller-supplied envelope as the package bytes.
    # Require an exact byte ledger emitted by the trusted machine run.
    # The reviewed owning workflow emits the original byte ledger and the
    # exact qualified envelope digest; missing or duplicate evidence fails closed.
    originals = {}
    prefix = "P08_V020_RETAINED_ASSET="
    for line in lines:
        if not line.startswith(prefix):
            continue
        row = re.fullmatch(r"P08_V020_RETAINED_ASSET=PASS;NAME=(VF_AdOps_V0\.1\.20_(?:FULL|UPDATE)\.zip);BYTES=([1-9][0-9]*);SHA256=([a-f0-9]{64})", line)
        need(row is not None, "APP06_HOLD_BYTE_WITNESS_FORMAT")
        name, size, digest = row.groups()
        need(name not in originals and int(size) <= APP06_LIMIT, "APP06_HOLD_BYTE_WITNESS_IDENTITY")
        originals[name] = {"bytes": int(size), "sha256": digest}
    need(set(originals) == APP06_PACKAGES, "APP06_HOLD_ORIGINAL_BYTE_WITNESS_REQUIRED")
    if continuation:
        need(originals == APP06_ORIGINAL_BYTES, "APP06_HOLD_FROZEN_ORIGINAL_BYTES")
    envelope = "P08_V020_HANDOFF=PASS;RUN=" + str(q["run"]) + ";BYTES=" + str(q["bytes"]) + ";SHA256=" + q["sha256"]
    need([line for line in lines if line.startswith("P08_V020_HANDOFF=")] == [envelope],
         "APP06_HOLD_ENVELOPE_WITNESS")
    return originals


def app06_prior_run_proof(api, repo):
    # The failed original-build and first continuation are evidence only for
    # the successful steps, never a substitute for the final HTTP run.
    histories = (
        (APP06_BUILD_RUN, 152458054560, "b9bdfc50faf7eaba5e0cb445b884abaa0c5785f6", "failure",
         {"P08_V020_STATUS_UNIT=PASS",
          "P08_V020_LOCAL_ORIGINAL_PAIR_RETAINED=PASS;RUN=" + str(APP06_BUILD_RUN) + ";NO_REBUILD",
          "P08_V020_ACCEPTANCE_BLOCKED=P08_V020_HTTP_MATCHED_HOST_FPM_CLI_NOT_AVAILABLE"}),
        (APP06_CONTINUATION_RUN, 152468583531, "8864363c6971845581b44e2348582a9b53f1f917", "skipped",
         {"P08_V020_RESUME_ADMISSION=PASS;RUN=" + str(APP06_BUILD_RUN),
          "P08_V020_ACCEPTANCE_BLOCKED=P08_V020_HTTP_PHP_EXTENSIONS"} |
         {"P08_V020_RESUME_ORIGINAL=PASS;RUN=" + str(APP06_BUILD_RUN) + ";NAME=" + n +
          ";BYTES=" + str(row["bytes"]) + ";SHA256=" + row["sha256"] for n, row in APP06_ORIGINAL_BYTES.items()}),
    )
    for rid, jid, head, artifact, markers in histories:
        path = "/actions/runs/" + str(rid)
        run = get(api, repo, path)
        need(run.get("id") == rid and run.get("head_sha") == head and
             run.get("repository", {}).get("id") == profile("APP06")[1] and
             run.get("head_repository", {}).get("id") == profile("APP06")[1] and
             run.get("workflow_id") == 431068735 and run.get("head_branch") == "main" and
             run.get("event") == "issue_comment" and run.get("run_attempt") == 1 and
             run.get("path", "").split("@")[0] == APP07_WORKFLOW and
             run.get("status") == "completed" and run.get("conclusion") == "failure" and
             owner(run.get("actor", {})) and owner(run.get("triggering_actor", {})), "APP06_PRIOR_RUN")
        jobs = get(api, repo, path + "/attempts/1/jobs?per_page=100")
        need(jobs.get("total_count") == len(jobs.get("jobs", [])) == 1, "APP06_PRIOR_JOB_COUNT")
        job = jobs["jobs"][0]
        rows = job.get("steps", [])
        steps = {s.get("name"): s.get("conclusion") for s in rows}
        need(job.get("id") == jid and job.get("run_id") == rid and job.get("runner_name") == "VF-P08-HyperV" and
             job.get("conclusion") == "failure" and len(rows) == len(steps) and
             all(steps.get(x) == "success" for x in APP06_REQUIRED_STEPS if x != "Existing FIFO physical lock capacity and real isolated DB") and
             steps.get("Existing FIFO physical lock capacity and real isolated DB") == "failure" and
             steps.get(APP06_ARTIFACT_STEP) == artifact, "APP06_PRIOR_JOB")
        lines = app06_job_lines(get(api, repo, "/actions/jobs/" + str(jid) + "/logs", binary=True))
        required = markers | {"VF_NATIVE_SOURCE=" + APP06_SOURCE, "VF_NATIVE_TREE=" + APP06_TREE,
                              "P08_V020_PRIVATE_WORK_CLEANUP=PASS", "VF_NATIVE_WORKSPACE_CLEANUP=PASS"}
        need(all(lines.count(marker) == 1 for marker in required), "APP06_PRIOR_MARKERS")



def app06_reviewed_control_witness(api, repo):
    """Historical split control proof: 71 unchanged tests plus the one real
    PHP 8.5.13 retest. Neither a failed run alone nor a caller marker is proof.
    This is only the already-reviewed v020 control transition, not a Hosted
    product/hold admission or a general exception for failed jobs.
    """
    common = {"Set up job", "Checkout accepted public control only",
              "Reuse merged exact Owner PR metadata gate",
              "Exact private source transient checkout",
              "Remove temporary private checkout and metadata",
              "Post Exact private source transient checkout",
              "Post Checkout accepted public control only", "Complete job"}
    evidence = (
        (49783239815, 153371621843, "18aae377be281ed87299ad956998528bfee5a8c0",
         "failure", "Diagnose only failed negative suite with fixed redacted assertion evidence"),
        (49784981167, 153377572876, "c3f04c6aba4557a2c1274ac5a407a2afc1f3523d",
         "success", "Retest only the original PHP85 assertion in a disposable genuine CLI runtime"),
    )
    outputs = []
    for run_id, job_id, head, outcome, step in evidence:
        path = "/actions/runs/" + str(run_id)
        run = get(api, REPO, path)
        need(run.get("id") == run_id and run.get("repository", {}).get("id") == RID
             and run.get("head_repository", {}).get("id") == RID
             and run.get("head_sha") == head and run.get("event") == "pull_request"
             and run.get("path") == ".github/workflows/runner-selftest-current.yml"
             and run.get("workflow_id") == 336688641 and run.get("run_attempt") == 1
             and run.get("status") == "completed" and run.get("conclusion") == outcome
             and owner(run.get("actor", {})) and owner(run.get("triggering_actor", {})),
             "APP06_REVIEWED_CONTROL_RUN")
        jobs = get(api, REPO, path + "/attempts/1/jobs?per_page=100")
        rows = jobs.get("jobs", [])
        found = [j for j in rows if j.get("id") == job_id]
        need(jobs.get("total_count") == len(rows) == 2 and len(found) == 1,
             "APP06_REVIEWED_CONTROL_JOB")
        job = found[0]
        steps = job.get("steps", [])
        status = {s.get("name"): s.get("conclusion") for s in steps}
        need(job.get("run_id") == run_id and job.get("name") == "app06-exact-negative-diagnostic"
             and job.get("conclusion") == outcome and job.get("labels") == ["ubuntu-24.04"]
             and len(steps) == len(status) and set(status) == common | {step}
             and all(status.get(k) == "success" for k in common) and status.get(step) == outcome,
             "APP06_REVIEWED_CONTROL_JOB")
        outputs.append(app06_job_lines(get(api, REPO, "/actions/jobs/" + str(job_id) + "/logs", binary=True)))
    diagnostic, retest = outputs
    required = {
        "P08_EXACT_OWNER_PR=PASS", "P08_FOUNDATION_REUSED=YES",
        "P08_PHP85_EXECUTABLE=ABSENT", "P08_NEGATIVE_TEST_COUNT=72",
        "P08_NEGATIVE_FAILURE_COUNT=1", "P08_RECOVERY_GUARD=PASS",
        "P08_ASSERTION=FAIL;ID=d657bdac8529d1a698547b0c6039ba5fce8d265157cbf55fa8d4b734dc6131aa;FILE=test_native_heavy_workflow.py;LINE=1296;CODE=REAL_PHP85_REQUIRED",
        "P08_DIAGNOSTIC_CLEANUP=PASS",
    }
    need(all(diagnostic.count(x) == 1 for x in required)
         and len([x for x in diagnostic if x.startswith("P08_ASSERTION=")]) == 1,
         "APP06_REVIEWED_CONTROL_DIAGNOSTIC")
    required = {"P08_EXACT_OWNER_PR=PASS", "P08_PHP85_TOOLCHAIN=PASS;CLASS=EXIT_ZERO",
                "P08_REAL_PHP_VERSION_ID=80513", "P08_ORIGINAL_PHP85_ASSERTION=PASS",
                "P08_ONLY_FAILED_TEST_RETESTED=PASS", "P08_DIAGNOSTIC_CLEANUP=PASS"}
    matches = [re.fullmatch(r"P08_UNCHANGED_SOURCE=PASS;EXACT_SOURCE=([a-f0-9]{40});TREE=([a-f0-9]{40})", x)
               for x in retest if x.startswith("P08_UNCHANGED_SOURCE=")]
    need(all(retest.count(x) == 1 for x in required) and len(matches) == 1 and matches[0]
         and not any(x.startswith("##[error]") for x in retest), "APP06_REVIEWED_CONTROL_RETEST")
    source, tree = matches[0].groups()
    # The first reviewed diagnostic used the earlier source with identical
    # bytes. Bind BOTH actual commits; never infer equality from test names.
    commit_tree(api, repo, "d125f31580b15a0426819c1384952cf300d5a9bc", tree)
    commit_tree(api, repo, source, tree)
    return source, tree


def app06_reviewed_control_inventory(api, repo, head, tree):
    need(repo == profile("APP06")[0], "APP06_REVIEWED_CONTROL_SCOPE")
    prior = get(api, repo, "/pulls/265")
    base = prior.get("merge_commit_sha")
    need(prior.get("number") == 265 and prior.get("state") == "closed" and prior.get("merged") is True
         and owner(prior.get("user", {})) and owner(prior.get("merged_by", {}))
         and prior.get("head", {}).get("sha") == APP06_CONTROL
         and prior.get("base", {}).get("ref") == "main" and match(HEX, base)
         and all(prior.get(side, {}).get("repo", {}).get("id") == profile("APP06")[1]
                 and prior[side]["repo"].get("full_name") == repo
                 and prior[side]["repo"].get("private") is True for side in ("head", "base")),
         "APP06_REVIEWED_CONTROL_BASE")
    old_merge = commit_tree(api, repo, base, APP06_CONTROL_TREE)
    parents = old_merge.get("parents", [])
    need(len(parents) == 2 and parents[1].get("sha") == APP06_CONTROL, "APP06_REVIEWED_CONTROL_BASE")
    before = tree_inventory(api, repo, APP06_CONTROL_TREE)
    after = tree_inventory(api, repo, tree)
    associated = get(api, repo, "/commits/" + head + "/pulls?per_page=100")
    need(isinstance(associated, list) and len(associated) < 100, "REVIEWED_CONTROL_PR_INVENTORY")
    latest = [x for x in associated if x.get("merge_commit_sha") == head
              and x.get("state") == "closed" and x.get("merged_at")]
    need(len(latest) == 1 and pos(latest[0].get("number")), "REVIEWED_CONTROL_PR")
    history = reviewed_control_history(api, repo, base, APP06_CONTROL_TREE, head, tree,
                                       latest[0]["number"], before, after)
    witness = app06_reviewed_control_witness(api, repo)
    identities = [(x["source"], x["tree"]) for x in history]
    need(len(identities) == len(set(identities)) and set(identities) == {witness},
         "APP06_REVIEWED_CONTROL_PROOF_REQUIRED")
    return before, after


def app06_integrated_review(api, repo, q, original, integrated):
    combined = commit_tree(api, repo, q["integrated_source"], q["integrated_tree"])
    parents = [x.get("sha") for x in combined.get("parents", [])]
    need(len(parents) == 2 and parents[1] == q["source"] and match(HEX, parents[0]),
         "REVIEWED_CONTROL_PRODUCT_MERGE")
    control = get(api, repo, "/git/commits/" + parents[0])
    tree = control.get("tree", {}).get("sha")
    need(control.get("sha") == parents[0] and match(HEX, tree), "GIT_COMMIT_TREE")
    before, after = app06_reviewed_control_inventory(api, repo, parents[0], tree)
    # The previous approved integration already contains both branches'
    # test edits. Its exact tree and before/after pins are still mandatory.
    legacy = tree_inventory(api, repo, APP06_INTEGRATED_TREE)
    delta = lambda a, z: {k for k in set(a) | set(z) if a.get(k) != z.get(k)}
    need(delta(original, legacy) == set(APP06_CONTROL_DIFF), "APP06_REVIEWED_CONTROL_DRIFT")
    for path, (old, reviewed) in APP06_CONTROL_DIFF.items():
        need(original.get(path) == old and legacy.get(path) == reviewed, "APP06_REVIEWED_CONTROL_DRIFT")
    reviewed_delta = delta(before, after)
    need(reviewed_delta <= APP06_REVIEWED_CONTROL_FILES
         and delta(legacy, integrated) == reviewed_delta, "APP06_REVIEWED_CONTROL_DRIFT")
    for path in reviewed_delta:
        if legacy.get(path) == before.get(path):
            need(integrated.get(path) == after.get(path), "APP06_REVIEWED_CONTROL_DRIFT")
        else:
            # Read-only deterministic three-way text merge. Do not replace
            # the independently reviewed product-side changes, and do not
            # trust an unreviewed merge resolution or a new fixed blob pin.
            app06_control_merge_bytes(api, repo, legacy.get(path), before.get(path),
                                      after.get(path), integrated.get(path))
    main_is(api, repo, q["integrated_source"])


def app06_control_merge_bytes(api, repo, legacy, before, after, integrated):
    import tempfile
    def raw(entry):
        need(entry is not None and entry[:2] == ("blob", "100644")
             and match(HEX, entry[2]) and type(entry[3]) is int and 0 < entry[3] <= 2*1024*1024,
             "APP06_REVIEWED_CONTROL_BLOB")
        return blob_data(api, repo, {"sha": entry[2], "size": entry[3]})
    current, base, incoming, expected = (raw(x) for x in (legacy, before, after, integrated))
    with tempfile.TemporaryDirectory(prefix="vf-reviewed-control-") as temp:
        folder = Path(temp)
        files = [folder / name for name in ("integrated-before", "control-before", "control-after")]
        for file, data in zip(files, (current, base, incoming)):
            write_private(file, data)
        result = subprocess.run(["/usr/bin/git", "--no-replace-objects", "merge-file", "-p", "--",
                                 *map(str, files)], cwd=folder, capture_output=True, timeout=30,
                                env={"PATH": "/usr/bin:/bin", "HOME": temp, "LANG": "C.UTF-8",
                                     "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
                                     "GIT_TERMINAL_PROMPT": "0"})
        need(result.returncode == 0 and result.stdout == expected,
             "APP06_REVIEWED_CONTROL_MERGE_BYTES")


def app06_run_proof(api, q, repo):
    path = "/actions/runs/" + str(q["run"])
    run = get(api, repo, path)
    outcome = run.get("conclusion")
    head = run.get("head_sha")
    need(run.get("id") == q["run"] and run.get("repository", {}).get("id") == profile("APP06")[1] and
         run.get("head_branch") == "main" and run.get("workflow_id") == 431068735 and
         run.get("status") == "completed" and run.get("run_attempt") == 1 and
         outcome == "success" and run.get("event") == "issue_comment" and
         run.get("head_repository", {}).get("id") == profile("APP06")[1] and
         run.get("path", "").split("@")[0] == APP07_WORKFLOW and match(HEX, head) and
         owner(run.get("actor", {})) and owner(run.get("triggering_actor", {})), "APP06_HOLD_RUN")
    app06_ancestor(api, repo, APP06_CONTROL, head)
    main = get(api, repo, "/git/ref/heads/main").get("object", {}).get("sha")
    need(match(HEX, main), "APP06_HOLD_MAIN")
    app06_ancestor(api, repo, head, main)
    commit = get(api, repo, "/git/commits/" + head)
    tree = commit.get("tree", {}).get("sha")
    need(commit.get("sha") == head and match(HEX, tree), "APP06_HOLD_CONTROL_DRIFT")
    if tree == APP06_CONTROL_TREE:
        need(tree_entry(api, repo, tree, APP07_WORKFLOW).get("sha") == APP06_HEAVY_BLOB,
             "APP06_HOLD_CONTROL_DRIFT")
    else:
        app06_reviewed_control_inventory(api, repo, head, tree)
    jobs = get(api, repo, path + "/attempts/1/jobs?per_page=100")
    need(jobs.get("total_count") == len(jobs.get("jobs", [])) == 1, "APP06_HOLD_JOB_INVENTORY")
    job = jobs["jobs"][0]
    steps = job.get("steps", [])
    status = {s.get("name"): s.get("conclusion") for s in steps}
    need(job.get("id") == q["job"] and job.get("run_id") == q["run"] and
         job.get("runner_name") == "VF-P08-HyperV" and job.get("conclusion") == outcome and
         len(status) == len(steps) and all(status.get(x) == "success" for x in APP06_REQUIRED_STEPS),
         "APP06_HOLD_JOB")
    need(status.get(APP06_ARTIFACT_STEP) == "skipped" and
         all(v in ("success", "skipped") for v in status.values()), "APP06_HOLD_ARTIFACT_ONLY")
    app06_prior_run_proof(api, repo)
    return app06_log_proof(get(api, repo, "/actions/jobs/" + str(q["job"]) + "/logs", binary=True), q, outcome, continuation=True)


def app06_stage_ref(api, q, repo):
    branch = "app06-v020-sys03-stage-" + str(q["run"])
    ref = get(api, repo, "/git/ref/heads/" + branch)
    need(ref.get("ref") == "refs/heads/" + branch and ref.get("object", {}).get("sha") == q["stage"],
         "APP06_HOLD_STAGE_REF")
    commit = get(api, repo, "/git/commits/" + q["stage"])
    tree = commit.get("tree", {}).get("sha")
    need(commit.get("sha") == q["stage"] and match(HEX, tree) and
         [p.get("sha") for p in commit.get("parents", [])] == [APP06_SOURCE], "APP06_HOLD_STAGE_PARENT")
    before = tree_inventory(api, repo, APP06_TREE)
    after = tree_inventory(api, repo, tree)
    changed = {k for k in before.keys() | after.keys() if before.get(k) != after.get(k)}
    entry = after.get(APP06_ENVELOPE)
    need(changed == {APP06_ENVELOPE} and APP06_ENVELOPE not in before and entry is not None and
         entry[:2] == ("blob", "100644") and entry[3] == q["bytes"], "APP06_HOLD_STAGE_DIFF")
    return {"sha": entry[2], "size": entry[3]}


def app06_release_members(q, original):
    need(set(original) == APP06_PACKAGES | APP06_RECEIPTS, "APP06_HOLD_MEMBERS")
    for name in APP06_RECEIPTS:
        need(0 < len(original[name]) <= 65536, "APP06_HOLD_RECEIPT_SIZE")
    package = load(original["package-receipt.json"])
    hashes = {name: {"bytes": len(original[name]), "sha256": sha(original[name])}
              for name in APP06_PACKAGES}
    need(package == {"source": APP06_SOURCE, "tree": APP06_TREE, "version": "0.1.20",
                     "issued_full_sha256": APP06_ISSUED_FULL, "issued_manifest_sha256": APP06_ISSUED_MANIFEST,
                     "assets": hashes}, "APP06_HOLD_PACKAGE_RECEIPT")
    machine = load(original["machine-receipt.json"])
    need(machine == {"repository": profile("APP06")[0], "repository_id": profile("APP06")[1],
                     "run_id": str(q["run"]), "source": APP06_SOURCE, "tree": APP06_TREE,
                     "version": "0.1.20", "assets": hashes, "status": "HTTP_AND_RECOVERY_PASS"},
         "APP06_HOLD_MACHINE_RECEIPT")
    for name in APP06_PACKAGES:
        with zipfile.ZipFile(io.BytesIO(original[name])) as archive:
            entries = archive.infolist()
            need(0 < len(entries) <= 25001 and len({x.filename for x in entries}) == len(entries) and
                 sum(x.file_size for x in entries) <= MAX_TOTAL and all(
                     not x.is_dir() and not (x.flag_bits & 1) and (x.external_attr >> 28) in (0, 8) and
                     "\\" not in x.filename and all(k not in ("", ".", "..") for k in x.filename.split("/"))
                     for x in entries) and archive.testzip() is None, "APP06_HOLD_INNER_ZIP")
            full = name.endswith("_FULL.zip")
            manifest_name = "FULL_MANIFEST.json" if full else "ATOMIC_MANIFEST.json"
            need(manifest_name in archive.namelist() and archive.getinfo(manifest_name).file_size <= 2 * 1024 * 1024,
                 "APP06_HOLD_MANIFEST")
            m = load(archive.read(manifest_name))
            need(m.get("project_id") == "P08" and m.get("repository") == "llhzx2018/vf-adops" and
                 m.get("target_version") == "0.1.20", "APP06_HOLD_MANIFEST")
            if full:
                need(m.get("type") == "CLEAN_FULL_ONLY" and m.get("source_sha") == APP06_SOURCE and
                     m.get("data_included") is False and m.get("owner_setup_completed") is False,
                     "APP06_HOLD_FULL")
            else:
                need(m.get("type") == "P08_ATOMIC_CODE_ONLY_V1" and m.get("source_version") == "0.1.19" and
                     m.get("source_sha") == APP06_PREDECESSOR and m.get("source_full_manifest_sha256") == APP06_ISSUED_MANIFEST and
                     m.get("target_sha") == APP06_SOURCE and m.get("schema_changes") is False,
                     "APP06_HOLD_UPDATE")
    members = {name: original[name] for name in APP06_PACKAGES}
    members["RELEASE_PROVENANCE.json"] = (json.dumps({
        "status": "QUALIFIED_ORIGINAL_PREPUBLICATION_NOT_ISSUED",
        "canonical_project": "APP06", "project": "P08", "source_sha": APP06_SOURCE,
        "tree_sha": APP06_TREE, "version": "0.1.20", "run": q["run"], "job": q["job"],
        "stage": q["stage"], "package_receipt": package, "machine_receipt": machine,
        "assets": hashes, "formal_release": False, "production_authorized": False,
    }, sort_keys=True) + "\n").encode()
    members["SHA256SUMS"] = "".join(hashes[n]["sha256"] + "  " + n + "\n" for n in sorted(hashes)).encode()
    members["RELEASE_NOTES.md"] = ("# VF AdOps v0.1.20\n\n"
        "Permanent repository identity transition; retained original FULL and UPDATE from the qualified "
        "v0.1.19 Bootstrap and isolated HTTP three-database recovery acceptance.\n\n"
        "Prepublication originals only. Formal Release, channel activation and Production are separate.\n").encode()
    need(set(members) == names("APP06", "0.1.20"), "APP06_HOLD_RELEASE_MEMBERS")
    return members


def app06_stage_hold(api, q, root):
    repo = app06_authority(api, q)
    witness = app06_run_proof(api, q, repo)
    raw = blob_data(api, repo, app06_stage_ref(api, q, repo))
    need(len(raw) == q["bytes"] and sha(raw) == q["sha256"], "APP06_HOLD_STAGE_BYTES")
    original = app07_archive_members(raw, APP06_PACKAGES | APP06_RECEIPTS)
    need(witness == {n: {"bytes": len(original[n]), "sha256": sha(original[n])} for n in APP06_PACKAGES},
         "APP06_HOLD_ORIGINAL_BYTE_WITNESS_MISMATCH")
    members = app06_release_members(q, original)
    for name, data in {**members, **{n: original[n] for n in APP06_RECEIPTS}}.items():
        write_private(root / name, data)
    write_private(root / "transport.json", json.dumps({"request": q, "witness": witness,
        "members": {n: {"bytes": len(v), "sha256": sha(v), "blob": blob(v)}
                    for n, v in members.items()}}, sort_keys=True).encode())
    print("SHARED_PUBLISHER_APP06_TRANSPORT=PASS;STAGE=" + q["stage"])


def app06_staged_originals(q, root):
    members = app06_release_members(q, {n: local_file(root, n) for n in APP06_PACKAGES | APP06_RECEIPTS})
    mark = load(local_file(root, "transport.json"))
    witness = {n: {"bytes": len(members[n]), "sha256": sha(members[n])} for n in APP06_PACKAGES}
    need(mark == {"request": q, "witness": witness,
                  "members": {n: {"bytes": len(v), "sha256": sha(v), "blob": blob(v)}
                              for n, v in members.items()}} and
         all(local_file(root, n) == v for n, v in members.items()), "APP06_HOLD_STAGED_BYTES")
    return members


def app06_hold_write(api, q, root):
    members = app06_staged_originals(q, root)
    repo = app06_authority(api, q, write=True)
    witness = app06_run_proof(ReadOnly(), q, repo)
    need(witness == {n: {"bytes": len(members[n]), "sha256": sha(members[n])} for n in APP06_PACKAGES},
         "APP06_HOLD_ORIGINAL_BYTE_WITNESS_MISMATCH")
    app06_stage_ref(api, q, repo)
    # Consume #5052 inside the existing admitted Publisher writer. No new
    # credential or candidate execution, no Artifact, no writes to main.
    from scripts import shared_private_hold as common
    need(common.identity("APP06", "0.1.20", APP06_SOURCE, APP06_TREE) ==
         (repo, profile("APP06")[1], "refs/heads/" + APP06_HOLD_REF), "APP06_COMMON_HOLD_SCOPE")
    main = get(api, repo, "/git/ref/heads/main").get("object", {}).get("sha")
    need(match(HEX, main), "APP06_HOLD_MAIN")
    receipt = {n: {"bytes": len(raw), "sha256": sha(raw), "blob": blob(raw)} for n, raw in members.items()}
    ref = "/git/ref/heads/" + APP06_HOLD_REF
    def revalidate():
        app06_authority(ReadOnly(), q, write=True)
        main_is(ReadOnly(), repo, main)
        app06_stage_ref(ReadOnly(), q, repo)
        need(app06_run_proof(ReadOnly(), q, repo) == witness, "APP06_COMMON_HOLD_PROOF_DRIFT")
    revalidate()
    existing = get(api, repo, ref, missing=True)
    if existing is None:
        created = get(api, repo, "/git/refs", method="POST",
                      data={"ref": "refs/heads/" + APP06_HOLD_REF, "sha": APP06_SOURCE})
        need(created.get("ref") == "refs/heads/" + APP06_HOLD_REF and
             created.get("object", {}).get("sha") == APP06_SOURCE, "APP06_COMMON_HOLD_RESERVATION")
        existing = get(api, repo, ref)
    need(existing.get("ref") == "refs/heads/" + APP06_HOLD_REF and
         existing.get("object", {}).get("type") == "commit", "APP06_COMMON_HOLD_REF")
    hold = existing["object"]["sha"]
    need(match(HEX, hold), "APP06_HOLD_EXISTING_REF")
    if hold == APP06_SOURCE:
        result = common.retain(ReadOnly(), os.environ["GH_TOKEN"], root,
            project="APP06", version="0.1.20", source=APP06_SOURCE, tree=APP06_TREE,
            main=main, originals=members, receipt=receipt, revalidate_admission=revalidate)
        need(result.get("ref") == "refs/heads/" + APP06_HOLD_REF and
             result.get("source") == APP06_SOURCE and result.get("tree") == APP06_TREE and
             match(HEX, result.get("hold")) and match(HEX, result.get("hold_tree")), "APP06_COMMON_HOLD_RESULT")
        hold = result["hold"]
        print("SHARED_PUBLISHER_APP06_COMMON_HOLD=PASS;COMMIT=" + hold, flush=True)
    # Existing non-source refs are not overwritten. The independent readback
    # must prove exact parent, complete member set and every original byte.
    write_private(root / "hold.json", json.dumps({"request": q, "hold": hold}).encode())

def app06_hold_readback(api, q, root):
    members = app06_staged_originals(q, root)
    repo = app06_authority(api, q)
    marker = load(local_file(root, "hold.json"))
    hold = marker.get("hold")
    need(marker.get("request") == q and match(HEX, hold), "APP06_HOLD_MARKER")
    ref = get(api, repo, "/git/ref/heads/" + APP06_HOLD_REF)
    commit = get(api, repo, "/git/commits/" + hold)
    tree = commit.get("tree", {}).get("sha")
    need(ref.get("ref") == "refs/heads/" + APP06_HOLD_REF and ref.get("object", {}).get("sha") == hold and
         commit.get("sha") == hold and match(HEX, tree) and
         [p.get("sha") for p in commit.get("parents", [])] == [APP06_SOURCE], "APP06_HOLD_REMOTE_COMMIT")
    old, new = tree_inventory(api, repo, APP06_TREE), tree_inventory(api, repo, tree)
    from scripts import shared_private_hold as common
    receipt = {n: {"bytes": len(raw), "sha256": sha(raw), "blob": blob(raw)} for n, raw in members.items()}
    encoded, _ = common.original_members("APP06", "0.1.20", APP06_SOURCE, APP06_TREE, members, receipt)
    paths = set(encoded)
    need({k for k in old.keys() | new.keys() if old.get(k) != new.get(k)} == paths and not paths.intersection(old)
         and all(new.get(path) == ("blob", "100644", blob(raw), len(raw)) for path, raw in encoded.items()),
         "APP06_HOLD_REMOTE_DIFF")
    for n, data in sorted(members.items()):
        spec = {"path": "release-inputs/v0.1.20/" + n, "bytes": len(data), "sha256": sha(data), "blob": blob(data)}
        need(read_blob(api, repo, tree, spec, {"project": "APP06", "version": "0.1.20"}) == data, "APP06_HOLD_REMOTE_BYTES")
        print("SHARED_PUBLISHER_APP06_HOLD_ASSET=PASS;NAME=" + n + ";BLOB=" + spec["blob"] +
              ";BYTES=" + str(spec["bytes"]) + ";SHA256=" + spec["sha256"])
    print("SHARED_PUBLISHER_APP06_HOLD=PASS;COMMIT=" + hold + ";TREE=" + tree)


def cli(phase):
    os.umask(0o077)
    q, c, number = context(load(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes()), os.environ)
    if "private_ticket" not in q:
        return execute_phase(phase, q, c, number)
    # No private path, hash, proof, release ID or exception detail in public logs.
    receipts = []
    receipt_scope = PRIVATE_DENIAL_RECEIPTS.set(receipts)
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            outcome=execute_phase(phase, q, c, number)
    except Exception as exc:
        # The private phase suppresses all ordinary output. Only receipts
        # constructed by the API transport can cross that boundary.
        for receipt in receipts:
            print(receipt, flush=True)
        reason = str(exc) if isinstance(exc, ValueError) else ""
        safe = {"PRIVATE_JOINT_BINDING","PRIVATE_JOINT_RECEIPT","PRIVATE_JOINT_TIME",
                "PRIVATE_JOINT_OWNER","PRIVATE_JOINT_RECORD","PRIVATE_JOINT_SCOPE","PRIVATE_JOINT_EXPIRED",
                "PRIVATE_JOINT_RUN","PRIVATE_JOINT_JOB","PRIVATE_JOINT_STEP","PRIVATE_JOINT_CHRONOLOGY",
                "PRIVATE_JOINT_ASSET_TIME","PRIVATE_JOINT_PUBLISHER_EVIDENCE","PRIVATE_JOINT_CHANNEL_PR",
                "PRIVATE_JOINT_CHANNEL_TREE","PRIVATE_JOINT_CHANNEL_DIFF","PRIVATE_JOINT_CHANNEL_BLOB",
                "PRIVATE_JOINT_CHANNEL_LINEAGE","PRIVATE_JOINT_CLIENT_REQUEST","PRIVATE_JOINT_CLIENT_TIME",
                "PRIVATE_JOINT_CLIENT_EVIDENCE","PRIVATE_JOINT_PROFILE","PRIVATE_JOINT_CANCELLED",
                "PRIVATE_JOINT_OWNER_ORDER","PRIVATE_JOINT_EVIDENCE_ORDER","PRIVATE_JOINT_DRIFT","PRIVATE_JOINT_PHASE",
                "PRIVATE_MAIN", "PRIVATE_PRS", "PRIVATE_MERGE", "PRIVATE_COMMENTS",
                "PRIVATE_UNIQUE", "PRIVATE_OWNER", "PRIVATE_BINDING", "PRIVATE_DRIFT",
                "APP08_RECOVERY_REQUEST", "APP08_RECOVERY_PROOFS", "APP08_RECOVERY_VERIFY",
                "APP08_RECOVERY_CONTROL_DIFF", "APP08_RECOVERY_CONTROL_HISTORY", "APP08_RECOVERY_ORIGINAL_PR",
                "APP08_RECOVERY_JOBS", "APP08_RECOVERY_STEPS", "APP08_RECOVERY_RUN", "APP08_RECOVERY_LOG",
                "APP08_RECOVERY_ORIGINAL_LEDGER", "APP08_RECOVERY_MISSING_REF", "APP08_RECOVERY_CONTROL_PROOF",
                "APP08_RECOVERY_RETAIN_PROOF", "APP08_RECOVERY_REMOTE_ORIGINALS", "APP08_RECOVERY_HOLD_REF",
                "APP08_RECOVERY_HOLD_PARENT", "APP08_RECOVERY_MACHINE_RECEIPT", "APP08_RECOVERY_PROVENANCE", "APP08_RECOVERY_SUMS",
                "PROOF_JOB", "PROOF_RUN", "CONTROL_ANCESTRY", "SINGLE_GO_RUN",
                "REVIEWED_CONTROL_PR", "REVIEWED_CONTROL_JOB", "REVIEWED_CONTROL_DIFF",
                "REVIEWED_CONTROL_TEST_IDENTITY", "REVIEWED_CONTROL_PROOF_REQUIRED",
                "API_HTTP_401", "API_HTTP_403", "API_HTTP_404", "API_HTTP_UNKNOWN",
                "MAIN_DRIFT", "GOV_CURRENT", "OWNING_CURRENT", "FINAL_ADMISSION",
                "STALE_GO", "UNEDITED_OWNER_GO", "PUBLISHER_SCOPE", "RUN_IDENTITY",
                "MAIN_SECURITY_REQUIRED", "MAIN_SECURITY_JOB", "CONTROL_CHECKOUT",
                "REVIEWED_CONTROL_RUN", "REVIEWED_CONTROL_RUN_ANCESTRY", "REVIEWED_CONTROL_HISTORY",
                "REVIEWED_CONTROL_BLOB", "REVIEWED_CONTROL_BASE_ANCESTRY", "REVIEWED_CONTROL_COMMENT",
                "REVIEWED_CONTROL_PR_BLOB", "REVIEWED_CONTROL_PR_FILES",
                "REVIEWED_CONTROL_NORMAL_MERGE", "REVIEWED_CONTROL_PR_INVENTORY",
                "HOLD_SOURCE_ANCESTRY", "ORIGINAL_TREE_ENTRY", "ORIGINAL_SHA256",
                "EXISTING_RELEASE_OR_DRAFT", "TAG_RELEASE_EXISTS", "DRAFT_UNIQUENESS",
                DRAFT_CREATE_VISIBILITY_PENDING,
                "API_HTTP_422", "API_HTTP_429", "API_HTTP_502", "API_HTTP_503", "API_HTTP_504",
                "PRIVATE_REVIEW_DRIFT", "PRIVATE_REVIEW_RECORD", "PRIVATE_REVIEW_OPERATION",
                "RESUME_RELEASE_UNIQUENESS", "RESUME_RELEASE_CONTENT", "RESUME_ASSET_INVENTORY",
                "RESUME_TAG_CREATE", "RESUME_EXISTING_ASSET_BYTES", "RELEASE_IDENTITY",
                "REMOTE_ASSET_METADATA", "TAG_IDENTITY", "REMOTE_ORIGINAL_BYTES",
                "DEV01_RECOVERY_RUN", "DEV01_RECOVERY_JOB_INVENTORY", "DEV01_RECOVERY_JOB",
                "DEV01_RECOVERY_HISTORY", "DEV01_RECOVERY_PROOFS", "DEV01_RECOVERY_LOG_PROOF",
                "DEV01_RECOVERY_LOG_RECEIPT", "DEV01_RECOVERY_ORIGINAL_LEDGER",
                "DEV01_RECOVERY_HOLD_RECEIPT", "DEV01_RECOVERY_HOLD_PARENT", "DEV01_RECOVERY_HOLD_REF",
                "DEV01_RECOVERY_VERIFY_REQUIRED", "DEV01_RECOVERY_VERIFY_RUN",
                "DEV01_RECOVERY_VERIFY_IDENTITY", "DEV01_RECOVERY_BROWSER_REPORT",
                "APP101_PRIVATE_REQUIRED","APP101_RELEASE_IDENTITY","APP101_OWNING_PROOFS","APP101_VERIFICATION",
                "APP101_ORIGINAL_IDENTITY","APP101_PRODUCT_PARENTS","APP101_CONTROL_DIFF","APP101_HOLD_PARENT",
                "APP101_HOLD_REF","APP101_MACHINE_PROOF","APP101_ORIGINAL_PROVENANCE","APP101_ORIGINAL_SUMS",
                "APP101_STRUCTURE_READ","APP101_STRUCTURE_SOURCE","APP101_STRUCTURE_GOV","APP101_DELIVERY_STRUCTURE","APP101_STRUCTURE_CLEANUP",
                "APP102_PRIVATE_REQUIRED", "APP102_OWNING_PROOFS", "APP102_PRODUCT_PARENTS",
                "APP103_NORMAL_MERGE_REQUIRED", "APP103_PRIVATE_REQUIRED", "APP103_OWNING_PROOFS", "APP103_PRODUCT_PARENTS",
                "INTEGRATION_MODE_NOT_ADOPTED", "INTEGRATION_IDENTICAL_TREE_INVENTORY",
                "ORIGINAL_SOURCE_NOT_MERGED", "INTEGRATION_DIFF_TRUNCATED",
                "APP07_PRIVATE_REQUIRED", "APP07_OWNING_PROOFS", "APP07_VERIFICATION",
                "APP07_CONTROL_MODE", "APP07_HOLD_PARENT", "APP07_HOLD_REF", "APP07_MACHINE_PROOF",
                "APP07_ORIGINAL_PROVENANCE", "APP07_ORIGINAL_SUMS",
                "APP07_RECOVERY_ORIGIN_HISTORY", "APP07_RECOVERY_SCOPE", "APP07_RECOVERY_ZERO_STEP",
                "APP07_RECOVERY_LOG", "APP07_RECOVERY_BYTES", "APP07_RECOVERY_ROUTING",
                "APP07_MISSING_REF_JOBS", "APP07_MISSING_REF_STEPS", "APP07_MISSING_REF_PRODUCT_LOG",
                "APP07_MISSING_REF_LEDGER", "APP07_MISSING_REF_FAILURE_LOG", "APP07_MISSING_REF_RETAIN_LOG",
                "APP07_HISTORY_LOG_SIZE", "APP07_HISTORY_LOG_TRANSPORT",
                "APP07_HISTORY_LOG_CLI_ARGUMENT", "APP07_HISTORY_LOG_UNCLASSIFIED",
                "DEV03_PRIVATE_REQUIRED", "DEV03_VERSION", "DEV03_OWNING_PROOFS",
                "DEV03_VERIFICATION", "DEV03_PRODUCT_PARENTS", "DEV03_PREVIOUS_VERSION",
                "DEV03_CONTROL_ANCESTRY", "DEV03_CONTROL_DIFF", "DEV03_CONTROL_BLOB",
                "DEV03_HOLD_PARENT", "DEV03_HOLD_REF", "DEV03_MACHINE_PROOF",
                "DEV03_ORIGINAL_PROVENANCE", "DEV03_ORIGINAL_SUMS", "PRIVATE_VERIFY_PROJECT",
                "DEV03_RESUME_FIELDS", "DEV03_RESUME_RUN", "DEV03_RESUME_OWNER",
                "DEV03_RESUME_IDENTITY", "DEV03_RESUME_CONTROL", "DEV03_RESUME_JOB", "DEV03_RESUME_FAILURE"}
        safe |= {"DEV03_RESUME_READ_"+stage+"_"+category
                 for stage in ("OWNING","PROOFS","PRIOR_ISSUE","HISTORY_LOG","HISTORY_PARSE","PRIOR_VERIFY","ORIGINAL","DRAFT")
                 for category in ("API_FRAME","SCHEMA","TIMEOUT","ASSERTION","UNKNOWN") }
        safe |= {"API_HTTP_415_JOB_LOG_MEDIA", "API_CLI_HTTP_2XX_NONZERO", "API_CLI_HTTP_REDIRECT_NONZERO",
                 "DEV01_HISTORY_SCOPE", "DEV01_HISTORY_LOG_SIZE", "DEV01_HISTORY_LOG_TRANSPORT",
                 "DEV01_HISTORY_LOG_CLI_ARGUMENT", "DEV01_HISTORY_LOG_UNCLASSIFIED"}
        safe |= {"SYS02_PRIVATE_MODULE", "SYS02_CONSUMER_PROOF", "SYS02_PRIOR_VERIFY",
                 "SYS02_HOLD_PARENT", "SYS02_HOLD_REF", "SYS02_HOLD_DIFF",
                 "SYS02_CONSUMER_BYTES", "SYS02_CONSUMER_LOG", "SYS02_MODULE_CANDIDATE",
                 "SYS02_MODULE_SUMS", "SYS02_MODULE_FILES", "SYS02_MODULE_MANIFEST", "SYS02_MODULE_SOURCE_BYTES",
                 "OWNING_VERSION", "GOV_SCOPE"}
        safe |= {"DEV03_HISTORY_LOG_TRANSPORT", "DEV03_HISTORY_LOG_CLI_ARGUMENT", "DEV03_HISTORY_LOG_UNCLASSIFIED",
                 "DEV03_HISTORY_FORMAT", "DEV03_HISTORY_ORDER", "DEV03_HISTORY_RECEIPT",
                 "DEV03_HISTORY_MARKER", "DEV03_HISTORY_INCOMPLETE", "DEV03_HISTORY_MARKER_BODY", "DEV03_HISTORY_MARKER_DUPLICATE",
                 "DEV03_HISTORY_MARKER_SEQUENCE", "DEV03_HISTORY_MARKER_RECEIPT_ORDER"}
        raise ValueError(reason if reason in safe or publisher_http_reason(reason) or re.fullmatch(r"API_HTTP_[1-5][0-9]{2}",reason) else "PRIVATE_PHASE_FAILED") from None
    finally:
        PRIVATE_DENIAL_RECEIPTS.reset(receipt_scope)
    # Emit a public-safe capability witness only for a newly executed,
    # successfully verified original issue. No old resume can acquire it.
    if phase == "verify" and q["action"] == "issue":
        print(DRAFT_WRITER_CONTRACT.decode("ascii"), flush=True)
    if phase=="readback" and outcome is True:
        print("SHARED_PUBLISHER_PRIVATE_JOINT_RECEIPT=PASS",flush=True)
    if phase=="joint-channel" and q["action"]=="joint-scope":
        need(outcome=="SCOPE_ONLY","PRIVATE_JOINT_SCOPE")
        print("SHARED_PUBLISHER_CONDITIONAL_SCOPE=PASS;CLIENT=NOT_PROVEN;ACTIVATION=NOT_GRANTED;WRITES=0",flush=True)
    elif phase=="joint-channel" and outcome is True:
        print("SHARED_PUBLISHER_PRIVATE_JOINT_CHANNEL=PASS;WRITES=0",flush=True)
    print("SHARED_PUBLISHER_PRIVATE_PHASE=PASS;PHASE=" + phase)


def execute_phase(phase, q, c, number):
    api = API()
    run = os.environ["GITHUB_RUN_ID"]
    need(match(r"[1-9][0-9]*", run), "RUN_ID")
    root = Path(os.environ["RUNNER_TEMP"]) / ("vf-shared-publisher-" + run)
    mark = {"run": run, "comment": c["id"], "request": q}
    if phase == "admit":
        live_admit(api, q, c, number)
        root.mkdir(mode=0o700, exist_ok=False)
        write_private(root / "admitted.json", json.dumps(mark).encode())
        with open(os.environ["GITHUB_OUTPUT"], "a") as f:
            # Both proof levels run in the existing read-only step, never a writer.
            mode = "joint-channel" if q["action"] == "joint-scope" else q["action"]
            f.write("mode=" + mode + "\n")
    else:
        need(root.is_dir() and not root.is_symlink() and load(local_file(root, "admitted.json")) == mark, "ADMISSION_MARKER")
        if q["action"]=="joint-scope":
            need(phase=="joint-channel","PRIVATE_JOINT_PHASE")
            from scripts.private_joint_release import scope_gate
            return scope_gate(ReadOnly(),q,c)
        if q["action"]=="joint-channel":
            need(phase=="joint-channel","PRIVATE_JOINT_PHASE")
            from scripts.private_joint_release import gate
            return gate(ReadOnly(),q,c)
        if "private_ticket" in q:
            ticket = q
            need(phase == "verify" or (ticket["action"] in ("issue", "resume") and
                 phase in ("authority-recheck", "recheck", ticket["action"], "readback")), "PRIVATE_PHASE")
            if phase == "verify":
                resolved = publisher_operation("PRIVATE_REQUEST", private_request, ReadOnly(), ticket, c)
                write_private(root / "private-request.json", json.dumps(resolved).encode())
            else:
                resolved = load(local_file(root, "private-request.json"))
                if phase == "authority-recheck":
                    need(resolved == publisher_operation("PRIVATE_REQUEST", private_request, ReadOnly(), ticket, c), "PRIVATE_DRIFT")
            q = resolved["request"]
            need(all(ticket[k] == q[k] for k in ("action", "project", "control")), "PRIVATE_BINDING")
            mark = {**mark, "private": resolved}
        if q["action"] == "issued-readback":
            need(phase == "issued-readback", "ISSUED_READBACK_PHASE")
            from scripts.issued_channel_evidence import current_issued_readback
            readonly = ReadOnly()
            registry = gov_registry(readonly, q["gov"])
            for project in q["projects"]:
                current_issued_readback(readonly, project, registry)
                print("VF_ISSUED_READBACK=PASS;PROJECT=" + project +
                      ";SCOPE=OFFICIAL_PACKAGE_BYTES;CLIENT=NOT_PROVEN;AUTHORIZATION=NOT_GRANTED", flush=True)
            gov_registry(readonly, q["gov"])
            print("VF_ISSUED_READBACK_COMPLETE=PASS;MUTATIONS=0", flush=True)
            return
        if q["action"] == "probe":
            readonly = ReadOnly()
            if phase == "probe-read":
                registry = gov_registry(readonly, q["gov"])
                for project in q["projects"]:
                    registry_scope(registry, project)
                    scope(readonly, project)
                    print("SHARED_PUBLISHER_PRIVATE_READ_SCOPE=PASS;PROJECT=" + project)
                if q["projects"] == ["APP03"]:
                    app03_review_probe(readonly)
                write_private(root / "probe.json", json.dumps(q).encode())
            elif phase == "probe-write-scope":
                need(load(local_file(root, "probe.json")) == q, "PROBE_MARKER")
                for project in q["projects"]:
                    scope(readonly, project, write=True)
                    print("SHARED_PUBLISHER_EXISTING_WRITE_SCOPE=PASS;PROJECT=" + project)
                if q["projects"] == ["APP03"]:
                    app03_writer_probe(readonly)
                print("SHARED_PUBLISHER_SCOPE_PROBE=PASS;MUTATIONS=0")
            else:
                raise ValueError("PROBE_PHASE")
            return
        if q["action"] == "preserve" and q["project"] == "APP06":
            if phase == "hold-stage":
                app06_stage_hold(ReadOnly(), q, root)
            elif phase == "hold-recheck":
                live_admit(ReadOnly(), q, c, number)
                app06_staged_originals(q, root)
                write_private(root / "hold-authorized.json", json.dumps(mark).encode())
            elif phase == "hold-write":
                need(load(local_file(root, "hold-authorized.json")) == mark, "APP06_HOLD_FINAL_ADMISSION")
                app06_hold_write(api, q, root)
            elif phase == "hold-readback":
                app06_hold_readback(ReadOnly(), q, root)
            else:
                raise ValueError("APP06_HOLD_PHASE")
            print("SHARED_PUBLISHER_PHASE=PASS;PHASE=" + phase)
            return
        if q["action"] in ("hold-preflight", "preserve"):
            if phase == "hold-stage":
                app07_stage_hold(ReadOnly(), q, root)
            elif phase == "hold-probe" and q["action"] == "hold-preflight":
                app07_transport(q, root)
                readonly = ReadOnly()
                repo = app07_authority(readonly, q, write=True)
                need(get(readonly, repo, "/git/ref/heads/" + APP07_HOLD_REF, missing=True) is None,
                     "APP07_HOLD_ALREADY_EXISTS")
                print("SHARED_PUBLISHER_APP07_HOLD_PREFLIGHT=PASS;MUTATIONS=0")
            elif phase == "hold-recheck" and q["action"] == "preserve":
                live_admit(ReadOnly(), q, c, number)
                app07_staged_originals(q, root)
                write_private(root / "hold-authorized.json", json.dumps(mark).encode())
            elif phase == "hold-write" and q["action"] == "preserve":
                need(load(local_file(root, "hold-authorized.json")) == mark, "APP07_HOLD_FINAL_ADMISSION")
                app07_hold_write(api, q, root)
            elif phase == "hold-readback" and q["action"] == "preserve":
                app07_hold_readback(ReadOnly(), q, root)
            else:
                raise ValueError("APP07_HOLD_PHASE")
            print("SHARED_PUBLISHER_PHASE=PASS;PHASE=" + phase)
            return
        split_review = "private" in mark and (q["project"] == "APP03" and "reviewed_control" in q or dev01_split_recovery(q) or app07_controlled(q) or app08_recovery(q))
        if split_review and phase in ("recheck", "issue", "resume"):
            raw = local_file(root, "merged-control.json")
            mark["merge_evidence"] = sha(raw)
            if phase in ("issue", "resume"):
                api = App03MergeEvidence(api, load(raw), project=q["project"])
        if phase == "verify":
            publisher_operation("VERIFY", stage, api, q, root)
        elif phase == "authority-recheck":
            if split_review:
                api = App03MergeEvidence(ReadOnly(), project=q["project"])
            publisher_operation("AUTHORITY_RECHECK", gov_owning, api, q)
            staged(q, root)
            if split_review:
                need(api.records, "PRIVATE_REVIEW_RECORD")
                raw = json.dumps(api.records, sort_keys=True).encode()
                write_private(root / "merged-control.json", raw)
                mark["merge_evidence"] = sha(raw)
            write_private(root / "authority.json", json.dumps(mark).encode())
        elif phase == "recheck":
            need(load(local_file(root, "authority.json")) == mark, "AUTHORITY_RECHECK")
            live_admit(api, q, c, number)
            staged(q, root)
            write_private(root / "authorized.json", json.dumps(mark).encode())
        elif phase == "issue":
            need(load(local_file(root, "authority.json")) == mark and
                 load(local_file(root, "authorized.json")) == mark, "FINAL_ADMISSION")
            from scripts.private_joint_release import binding_from_mark
            binding=binding_from_mark(q,mark)
            if binding is None:
                publisher_operation("ISSUE", publish, api, q, root)
            else:
                publisher_operation("ISSUE", publish, api, q, root,joint_binding=binding)
        elif phase == "resume":
            need(load(local_file(root, "authority.json")) == mark and
                 load(local_file(root, "authorized.json")) == mark, "FINAL_ADMISSION")
            publisher_operation("RESUME", resume_publish, api, q, root)
        elif phase == "readback":
            from scripts.private_joint_release import binding_from_mark
            binding=binding_from_mark(q,mark)
            if binding is None:
                publisher_operation("READBACK", readback, api, q, root)
            else:
                publisher_operation("READBACK", readback, api, q, root,joint_binding=binding)
                return True
        else:
            raise ValueError("PHASE")
    print("SHARED_PUBLISHER_PHASE=PASS;PHASE=" + phase)


def publisher_phase_receipt(phase, outcome, reason):
    from scripts.shared_test_result import emit_phase_receipt
    run=os.environ["GITHUB_RUN_ID"]
    root=Path(os.environ["RUNNER_TEMP"])/("vf-shared-publisher-"+run)
    identity={}
    if match(r"[1-9][0-9]*",run) and (root/"admitted.json").is_file():
        q=load(local_file(root,"admitted.json"))["request"]
        identity={k:q[k] for k in ("source","tree","integrated_source","integrated_tree","hold","hold_tree") if k in q}
    emit_phase_receipt("shared-publisher",phase,outcome,reason,identity)

if __name__ == "__main__":
    try:
        need(len(sys.argv) == 2, "PHASE")
        cli(sys.argv[1])
    except Exception as e:
        reason = str(e) if isinstance(e, ValueError) else type(e).__name__
        print("SHARED_PUBLISHER_STOP=" + (reason if match(r"[A-Za-z0-9_]{1,100}", reason) else "CONTROL_FAILURE"))
        try:publisher_phase_receipt(sys.argv[1],"FAIL",reason if match(r"[A-Z0-9_]{1,100}",reason) else "CONTROL_FAILURE")
        except Exception:print("VF_PHASE_RECEIPT_UNAVAILABLE",flush=True)
        sys.exit(1)
    else:
        try:publisher_phase_receipt(sys.argv[1],"PASS","COMPLETED")
        except Exception:print("VF_PHASE_RECEIPT_UNAVAILABLE",flush=True)
, x))
              for i, x in enumerate(failed)]
    # Pin the exact previously used Hold transport frames. A push failure,
    # authorization denial or changed helper is not this historical witness.
    seq = [(i, m.group(1), m.group(2)) for i, m in frames if m]
    terminal = [i for i, x in enumerate(failed) if x == "ValueError: API_HTTP_404"]
    need(any(failed.index(denials[0]) < a < b < c < d
             for a, la, x in seq for b, lb, y in seq for c, lc, z in seq for d in terminal
             if (la, x, lb, y, lc, z) == ("305","retain","198","check_reserved","190","checked_ref"))
         and any(x.strip() == 'row = p.get(api, repo, "/git/ref/" + ref.removeprefix("refs/"))' for x in failed)
         and failed.count("APP102_HOLD_WORKSPACE_CLEANUP=PASS") == 1
         and terminal and max(terminal) < failed.index("APP102_HOLD_WORKSPACE_CLEANUP=PASS")
         and not any(x.startswith(("APP102_REMOTE_ORIGINALS=", "APP102_ORIGINAL_HOLD=",
                                     "ValueError: HOLD_GIT_", "ValueError: API_HTTP_403"))
                     for x in failed), reason + "_PREWRITE")
    return {"source": source, "tree": tree, "version": version, "main": base,
            "run": run_id, "native_job": native_id, "failed_hold_job": failed_id,
            "package_sha256": digest}


def app102_original_recovery_origin(api, *, source, tree, version, base, run_id,
                                   native_id, failed_id, digest):
    """Read old exact-attempt proof once, without fallback or any write.

    Caller still MUST verify the current Owner event, reviewed control and
    live product PR/ref, separately validate the original spool byte ledger,
    and admit the existing Hold writer exactly once. This helper neither
    opens a release path nor changes ordinary Publisher MAIN_DRIFT.
    """
    need(version == APP102_ORIGINAL_RECOVERY_VERSION and
         all(match(HEX, v) for v in (source, tree, base)) and
         match(DIGEST, digest) and all(pos(v) for v in (run_id, native_id, failed_id))
         and native_id != failed_id, "APP102_ORIGINAL_RECOVERY_IDENTITY")
    repo = scope(api, "APP102")
    commit_tree(api, repo, source, tree)
    run = get(api, repo, "/actions/runs/" + str(run_id))
    jobs = get(api, repo, "/actions/runs/" + str(run_id) + "/attempts/1/jobs?per_page=100")
    # Never select logs outside the exact returned job inventory.
    need(run.get("id") == run_id and run.get("repository", {}).get("id") == profile("APP102")[1]
         and run.get("head_sha") == base and run.get("run_attempt") == 1 and
         jobs.get("total_count") == len(jobs.get("jobs", [])) == 3 and
         all(sum(j.get("id") == jid and j.get("run_id") == run_id
                 for j in jobs["jobs"]) == 1 for jid in (native_id, failed_id)),
         "APP102_ORIGINAL_RECOVERY_JOBS")
    native_raw = get(api, repo, "/actions/jobs/" + str(native_id) + "/logs", binary=True)
    failed_raw = get(api, repo, "/actions/jobs/" + str(failed_id) + "/logs", binary=True)
    return app102_original_recovery_witness(source=source, tree=tree, version=version,
        base=base, run_id=run_id, native_id=native_id, failed_id=failed_id, digest=digest,
        run=run, jobs=jobs, native_raw=native_raw, failed_raw=failed_raw)


def app08_recovery_witness(q, old_jobs, control_jobs, new_jobs, product_raw, failed_raw, control_raw, retain_raw):
    r, product, control, retain = app08_recovery_request(q)
    def exact_job(rows, name, jid, conclusion, required):
        found = [j for j in rows if j.get("id") == jid and j.get("name") == name
                 and j.get("status") == "completed" and j.get("conclusion") == conclusion
                 and j.get("runner_name") == "VF-P02-HyperV"]
        need(len(found) == 1, "APP08_RECOVERY_JOBS")
        steps = {x["name"]:x["conclusion"] for x in found[0].get("steps", [])}
        need(all(steps.get(n) == "success" for n in required), "APP08_RECOVERY_STEPS")
        need({n for n,c in steps.items() if c in ("failure","cancelled","timed_out")} ==
             ({APP08_RECOVERY_RETAIN} if conclusion == "failure" else set()),
             "APP08_RECOVERY_STEPS")
        return steps
    def skipped(rows, used, names):
        rest = [j for j in rows if j.get("id") not in used]
        need(len(rest) == len(names) and {j.get("name") for j in rest} == set(names)
             and all(j.get("status") == "completed" and j.get("conclusion") == "skipped"
                     and not j.get("runner_name") and not j.get("runner_id") and not j.get("steps") for j in rest),
             "APP08_RECOVERY_JOBS")
    need(len(old_jobs) == 4 and len(control_jobs) == 1 and len(new_jobs) == 5, "APP08_RECOVERY_JOBS")
    exact_job(old_jobs,"native-heavy",product["job"],"success",(
        "Trusted Owner event and exact request identity","Verify live same-repository Owner PR identity",
        "Exact native Git checkout (no external Action download)",APP08_RECOVERY_PRODUCT,"Always erase only admitted checkout"))
    failed_steps=exact_job(old_jobs,"retained-maintenance-originals",r["failed_hold"],"failure",(
        "Reserve run-owned Hold workspace","Read pinned shared Hold transport","Clean only run-owned shared checkout"))
    need(failed_steps.get(APP08_RECOVERY_RETAIN) == "failure", "APP08_RECOVERY_STEPS")
    skipped(old_jobs,{product["job"],r["failed_hold"]},("retained-v015-originals","retained-private-ux-evidence"))
    exact_job(control_jobs,"bootstrap",control["job"],"success",(
        "Trusted exact native request and fresh workspace",APP08_RECOVERY_CONTROL,"Always erase only admitted checkout"))
    exact_job(new_jobs,APP08_RECOVERY_JOB,retain["job"],"success",(
        "Reserve run-owned Hold workspace","Read pinned shared Hold transport",APP08_RECOVERY_RETAIN,"Clean only run-owned shared checkout"))
    skipped(new_jobs,{retain["job"]},("native-heavy","retained-v015-originals","retained-private-ux-evidence","retained-maintenance-originals"))
    ledger={file_name(a):{k:a[k] for k in ("bytes","sha256","blob")} for a in q["assets"]}
    pl=app08_log_lines(product_raw,"native-heavy")
    observed=[load(x.split("=",1)[1]) for x in pl if x.startswith("P12_MAINTENANCE_ORIGINALS=")]
    need(observed == [dict(project="APP08",version=q["version"],source=q["source"],tree=q["tree"],
                           run_id=product["run"],pr=r["original_pr"],assets=ledger)]
         and pl.count("P12_MAINTENANCE_PACKAGE_AND_UPGRADE=PASS")==1
         and pl.count("VF_NATIVE_WORKSPACE_CLEANUP=PASS")==1, "APP08_RECOVERY_ORIGINAL_LEDGER")
    fl=app08_log_lines(failed_raw,"retained-maintenance-originals")
    # The one earlier failure was before the writer's push, in the existing
    # reserved-ref check. A generic HTTP 404 or a failed push is insufficient.
    trace=[(i,re.search(r'shared_private_hold[.]py", line [0-9]+, in (retain|check_reserved|checked_ref)$',v))
           for i,v in enumerate(fl)]
    seq=[(i,m.group(1)) for i,m in trace if m]
    http=[i for i,v in enumerate(fl) if v=="urllib.error.HTTPError: HTTP Error 404: Not Found"]
    need(any(a<b<c<d for a,x in seq for b,y in seq for c,z in seq for d in http
             if (x,y,z)==("retain","check_reserved","checked_ref"))
         and fl.count("P12_MAINTENANCE_HOLD_WORKSPACE_CLEANUP=PASS")==1
         and not any(v.startswith(("P12_MAINTENANCE_HOLD=PASS","P12_MAINTENANCE_REMOTE_ORIGINALS=")) for v in fl),
         "APP08_RECOVERY_MISSING_REF")
    cl=app08_log_lines(control_raw,"bootstrap")
    need(all(cl.count(x)==1 for x in ("VF_NATIVE_SOURCE="+r["source"],"VF_NATIVE_TREE="+r["tree"],
             "VF_NATIVE_P02_PRODUCT_SOURCE_GUARDS=PASS","VF_NATIVE_LIGHT_WORKSPACE_CLEANUP=PASS")),
         "APP08_RECOVERY_CONTROL_PROOF")
    rl=app08_log_lines(retain_raw,APP08_RECOVERY_JOB)
    expected=("P12_V017_RECOVERY_SPOOL=PASS;ORIGIN="+str(product["run"])+";ASSETS=7",
              "P12_V017_RECOVERY_PREFLIGHT=PASS",
              "P12_V017_RECOVERY_HOLD=PASS;ORIGIN_JOB="+str(product["job"])+";FAILED_HOLD="+str(r["failed_hold"]),
              "P12_MAINTENANCE_HOLD_WORKSPACE_CLEANUP=PASS")
    need(all(rl.count(x)==1 for x in expected), "APP08_RECOVERY_RETAIN_PROOF")
    remote=[load(x.split("=",1)[1]) for x in rl if x.startswith("P12_MAINTENANCE_REMOTE_ORIGINALS=")]
    need(remote == [dict(source=q["source"],tree=q["tree"],hold=q["hold"],hold_tree=q["hold_tree"],
                         repository=profile("APP08")[0],repository_id=profile("APP08")[1],
                         ref="refs/heads/private-hold/app08-v"+q["version"],assets=sorted(q["assets"],key=lambda a:a["path"]))],
         "APP08_RECOVERY_REMOTE_ORIGINALS")


def app08_recovery_originals(q, machine, provenance, sums):
    _, product, _, _ = app08_recovery_request(q)
    zip_specs={file_name(a):{k:a[k] for k in ("blob","bytes","sha256")}
               for a in q["assets"] if file_name(a).endswith(".zip")}
    identity=dict(project="APP08",version=q["version"],source=q["source"],tree=q["tree"],run_id=product["run"])
    phases=["P12_MAINTENANCE_"+v for v in ("FULL_BUILD","ATOMIC_BUILD","OLD_INSTALL","SEED","VERIFY_OLD",
              "FAIL_ROLLBACK","VERIFY_OLD","UPGRADE","VERIFY_NEW","UPGRADED_LOGIN","NEW_INSTALL")]
    need(isinstance(machine,dict) and all(machine.get(k)==v for k,v in identity.items())
         and machine.get("schema")=="vf.app08.maintenance.machine/1" and machine.get("status")=="PASS"
         and machine.get("phases")==phases and machine.get("assets")==zip_specs
         and isinstance(machine.get("predecessor"),dict) and machine["predecessor"].get("old_version")=="0.1.6"
         and all(pos(machine["predecessor"].get(k)) for k in ("old_release","old_asset","old_bytes"))
         and match(DIGEST,machine["predecessor"].get("old_sha")) and match(HEX,machine["predecessor"].get("old_source")),
         "APP08_RECOVERY_MACHINE_RECEIPT")
    need(provenance==dict(**identity,schema="vf.app08.release.provenance/1",formal_release=False,migration="NONE",originals=zip_specs),
         "APP08_RECOVERY_PROVENANCE")
    need(sums=="".join(a["sha256"]+"  "+n+"\n" for n,a in sorted(zip_specs.items())).encode(),
         "APP08_RECOVERY_SUMS")


def reviewed_control_request(q):
    if app08_recovery(q):
        return app08_recovery_request(q)
    if q.get("project") == "DEV01":
        return dev01_reviewed_control_request(q)
    r = q.get("reviewed_control")
    need(q.get("project") == "APP03" and (q.get("action") in ("verify", "issue") or
         (q.get("action") == "resume" and pos(q.get("resume_release_id")))) and
         isinstance(r, dict) and set(r) == {"pr", "source", "tree", "merge", "run", "job"} and
         all(pos(r[k]) for k in ("pr", "run", "job")) and
         all(match(HEX, r[k]) for k in ("source", "tree", "merge")) and
         all(match(HEX, q.get(k)) for k in ("integrated_source", "integrated_tree")) and
         len({r["source"], r["merge"], q["source"], q["integrated_source"]}) == 4,
         "REVIEWED_CONTROL_REQUEST")
    proofs = [p for p in q.get("proofs", []) if p.get("repo") == "SYS03" and
              p.get("run") == r["run"] and p.get("job") == r["job"] and
              p.get("attempt") == 1 and p.get("step") == APP03_CONTROL_STEP]
    need(len(proofs) == 1, "REVIEWED_CONTROL_PROOF_REQUIRED")
    return r, proofs[0]


def dev01_split_recovery(q):
    r = q.get("reviewed_control")
    return q.get("project") == "DEV01" and isinstance(r, dict) and "original" in r


def dev01_reviewed_control_request(q):
    """Post-product normal control merge using the existing reviewed-control request."""
    r = q.get("reviewed_control")
    fields = {"pr", "source", "tree", "merge", "run", "job"}
    if dev01_split_recovery(q): fields.add("original")
    if dev01_separate_retention(q): fields.add("retention_recovery")
    need(q.get("project") == "DEV01" and (q.get("action") in ("verify", "issue")
         or (q.get("action") == "resume" and private_draft_recovery(q)))
         and q.get("source") == DEV01_V085_SOURCE and q.get("tree") == DEV01_V085_TREE
         and q.get("version") == "0.8.5"
         and isinstance(r, dict) and set(r) == fields
         and all(pos(r[k]) for k in ("pr", "run", "job"))
         and all(match(HEX, r[k]) for k in ("source", "tree", "merge"))
         and r["merge"] == q.get("integrated_source") and r["tree"] == q.get("integrated_tree")
         and len({q["source"], r["source"], r["merge"]}) == 3,
         "REVIEWED_CONTROL_REQUEST")
    if dev01_split_recovery(q):
        old = r["original"]
        need(isinstance(old, dict) and set(old) == {"run","head","preflight_job","package_job"}
             and all(pos(old[k]) for k in ("run","preflight_job","package_job"))
             and match(HEX,old["head"]) and old["head"] not in (q["source"],r["merge"])
             and old["run"] != r["run"] and len({old["preflight_job"],old["package_job"],r["job"]})==3,
             "DEV01_RECOVERY_ORIGIN")
        if dev01_separate_retention(q):
            dev01_separate_retention_refs(q, r, old)
    proofs = [p for p in q.get("proofs", []) if p.get("repo") == "OWNING"
              and p.get("run") == r["run"] and p.get("job") == r["job"]
              and p.get("head") == r["merge"] and p.get("attempt") == 1
              and p.get("step") == ("DEV01 bounded retain" if dev01_separate_retention(q) else
                                     "DEV01 bounded package" if dev01_split_recovery(q) else "DEV01 bounded preflight")]
    need(len(proofs) == 1, "REVIEWED_CONTROL_PROOF_REQUIRED")
    return r, proofs[0]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None



def api_response_frame(raw):
    """Split gh api --include headers from bytes without logging response bodies."""
    headers, status, cursor = {}, "UNKNOWN", 0
    for _ in range(4):  # bounded interim HTTP responses
        if not raw[cursor:].startswith(b"HTTP/"):
            break
        chunk = raw[cursor:cursor + 32768]
        endings = [(chunk.find(sep), sep) for sep in (b"\r\n\r\n", b"\n\n")]
        endings = [(at, sep) for at, sep in endings if at >= 0]
        need(bool(endings), "API_HEADER_FRAME")
        at, sep = min(endings, key=lambda item: item[0])
        lines = chunk[:at].splitlines()
        head = re.fullmatch(rb"HTTP/[0-9.]+ ([1-5][0-9]{2})(?: [ -~]{0,96})?", lines[0])
        need(head is not None, "API_STATUS_LINE")
        status = head.group(1).decode("ascii")
        headers = {}
        for line in lines[1:]:
            key, delim, value = line.partition(b":")
            if delim:
                headers[key.strip().lower()] = value.strip()
        cursor += at + len(sep)
    return status, headers, raw[cursor:]


def api_denial_endpoint(path):
    """Only predetermined repository and endpoint shapes; no query/private IDs."""
    route = path.partition("?")[0]
    registered = {REPO, GOV} | {"llhzx2018/" + row[0] for row in PROFILES.values()}
    for repo in registered:
        prefix = "repos/" + repo
        if route != prefix and not route.startswith(prefix + "/"):
            continue
        suffix = route[len(prefix):]
        if suffix in ("", "/releases", "/git/refs", "/git/ref/heads/main", "/branches/main"):
            return prefix + suffix
        for shape, template in (
                (r"/releases/[0-9]+", "/releases/:redacted"),
                (r"/releases/[0-9]+/assets", "/releases/:redacted/assets"),
                (r"/releases/assets/[0-9]+", "/releases/assets/:redacted"),
                (r"/releases/tags/[A-Za-z0-9_.-]+", "/releases/tags/:redacted"),
                (r"/git/ref/tags/[A-Za-z0-9_.-]+", "/git/ref/tags/:redacted"),
                (r"/git/commits/[0-9a-f]{40}", "/git/commits/:redacted"),
                (r"/actions/jobs/[0-9]+/logs", "/actions/jobs/:redacted/logs")):
            if re.fullmatch(shape, suffix):
                return prefix + template
        return prefix + "/:redacted"
    return "REDACTED"


def api_denial_reason(stderr, body=b"", *, status=None):
    """Use only reported error messages, never arbitrary response fields."""
    messages = []
    if len(body) <= 8192:
        try:
            obj = load(body)
            if isinstance(obj, dict) and isinstance(obj.get("message"), str):
                messages.append(obj["message"].lower())
        except (ValueError, UnicodeError):
            pass
    # gh emits the GitHub message on a single prefixed error line. Ignore
    # unrelated captured stderr such as warnings or request data.
    for pattern, status_first in (
            (rb"^gh: ([^\r\n]{1,2048}) \(HTTP ([1-5][0-9]{2})\)\r?$", False),
            (rb"^(?:gh: )?HTTP ([1-5][0-9]{2}): ([^\r\n]{1,2048})\r?$", True)):
        for first, second in re.findall(pattern, stderr[:8192], re.MULTILINE):
            reported, msg = (first, second) if status_first else (second, first)
            if status is None or reported.decode("ascii") == status:
                messages.append(msg.decode("utf-8", errors="replace").lower())
    reasons = set()
    for phrase, reason in (
        ("resource not accessible by personal access token", "PAT_PERMISSION_DENIED"),
        ("resource not accessible by integration", "INTEGRATION_PERMISSION_DENIED"),
        ("workflow scope", "WORKFLOW_SCOPE_REQUIRED"),
        ("secondary rate limit", "SECONDARY_RATE_LIMIT"),
        ("abuse detection", "SECONDARY_RATE_LIMIT"),
        ("api rate limit exceeded", "PRIMARY_RATE_LIMIT"),
        ("saml enforcement", "SSO_AUTHORIZATION_REQUIRED"),
        ("must have admin rights", "ADMIN_PERMISSION_REQUIRED"),
        ("repository rule", "REPOSITORY_RULE_DENIED"),
        ("bad credentials", "INVALID_CREDENTIAL"),
        ("your account is suspended", "PLATFORM_SECURITY_DENIED"),
        ("your account has been suspended", "PLATFORM_SECURITY_DENIED"),
        ("your account has been flagged", "PLATFORM_SECURITY_DENIED"),
    ):
        if any(phrase in msg for msg in messages):
            reasons.add(reason)
    if not reasons and any("rate limit exceeded" in msg for msg in messages):
        reasons.add("RATE_LIMIT")
    # An ambiguous or generic denial must stay unknown. These categories
    # describe the failed operation and do not confer recovery eligibility.
    return next(iter(reasons)) if len(reasons) == 1 else "UNCLASSIFIED"


def api_safe_header(headers, key, pattern):
    value = headers.get(key.encode("ascii"), b"")
    return value.decode("ascii") if re.fullmatch(pattern, value) else "UNAVAILABLE"


def api_permissions_header(headers):
    permission = rb"(?:contents|workflows|actions|metadata|administration|issues|pull_requests|checks|deployments|statuses|packages|pages)=(?:read|write)"
    value = api_safe_header(headers, "x-accepted-github-permissions",
                            permission + rb"(?:[,;] ?" + permission + rb"){0,24}")
    # GitHub separates alternative permission sets with a semicolon. Keep
    # that distinction without injecting the receipt's field separator.
    return value.replace(";", "|")


PRIVATE_DENIAL_RECEIPTS = ContextVar("private_denial_receipts", default=None)


def api_denial_receipt(method, path, code, stderr, headers, body=b"", *, status_source="CLI_REPORTED"):
    """Public-safe metadata only: no token, request/response body, URL query or ZIP."""
    safe_method = method if method in ("GET", "POST", "PATCH", "PUT", "DELETE") else "OTHER"
    fields = (
        ("METHOD", safe_method),
        ("ENDPOINT", api_denial_endpoint(path)),
        ("HTTP", code if re.fullmatch(r"[1-5][0-9]{2}", code) else "UNKNOWN"),
        ("HTTP_SOURCE", status_source if status_source in ("RESPONSE_FRAME", "HTTP_RESPONSE", "CLI_REPORTED") else "UNKNOWN"),
        ("REASON", api_denial_reason(stderr, body, status=code)),
        ("REQUEST_ID", api_safe_header(headers, "x-github-request-id", rb"[A-Za-z0-9:-]{1,90}")),
        ("ACCEPTED_PERMISSIONS", api_permissions_header(headers)),
        ("RATE_REMAINING", api_safe_header(headers, "x-ratelimit-remaining", rb"[0-9]{1,12}")),
        ("RATE_RESET", api_safe_header(headers, "x-ratelimit-reset", rb"[0-9]{1,16}")),
        ("RETRY_AFTER", api_safe_header(headers, "retry-after", rb"[0-9]{1,10}")),
    )
    receipt = "SHARED_PUBLISHER_API_DENIAL=" + ";".join(key + "=" + val for key, val in fields)
    private_receipts = PRIVATE_DENIAL_RECEIPTS.get()
    if private_receipts is None:
        print(receipt, flush=True)
    else:
        private_receipts.append(receipt)


class API:
    def call(self, path, method="GET", data=None, missing=False, binary=False, history_run=None):
        if history_run is not None:
            # Choose the existing exact-attempt CLI reader before any request.
            # The caller has checked live Run/Job/attempt ownership and outcome.
            repo = profile("DEV01")[0]
            match_job = re.fullmatch(re.escape("repos/" + repo) + r"/actions/jobs/([1-9][0-9]*)/logs", path)
            need(method == "GET" and data is None and binary and not missing and
                 pos(history_run) and match_job is not None, "DEV01_HISTORY_SCOPE")
            return exact_history_log(repo, history_run, int(match_job[1]))
        args = ["gh", "api", "--hostname", "github.com", path, "-X", method, "--include"]
        # Job-log downloads return text via a redirect; their API media
        # type is JSON, unlike release-asset downloads. Keep the byte
        # response independent of the negotiated REST representation.
        job_log = (binary and method == "GET" and data is None and
                   re.fullmatch(r"repos/llhzx2018/[^/]+/actions/jobs/[1-9][0-9]*/logs", path) is not None)
        if binary:
            args += ["-H", "Accept: application/vnd.github+json" if job_log else
                     "Accept: application/octet-stream"]
        if data is not None:
            args += ["--input", "-"]
        env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "TMPDIR", "GH_TOKEN") if k in os.environ}
        env.update(GH_PROMPT_DISABLED="1", GH_HOST="github.com")
        need(bool(env.get("GH_TOKEN")), "CREDENTIAL_MISSING")
        p = subprocess.run(args, input=None if data is None else json.dumps(data).encode(),
                           env=env, capture_output=True, timeout=180)
        frame_code, headers, body = api_response_frame(p.stdout)
        # A successful CLI exit cannot override an explicit non-success
        # HTTP frame. Only a framed 404 may satisfy a missing-object read;
        # an unframed CLI message is not proof of absence.
        framed_failure = frame_code != "UNKNOWN" and not re.fullmatch(r"2[0-9]{2}", frame_code)
        if p.returncode or framed_failure:
            code, _ = pages.command_failure(p.stderr)
            if frame_code != "UNKNOWN":
                code = frame_code
            if missing and method == "GET" and frame_code == "404" and p.returncode:
                return None
            api_denial_receipt(method, path, code, p.stderr, headers, body,
                               status_source="RESPONSE_FRAME" if frame_code != "UNKNOWN" else "CLI_REPORTED")
            if re.fullmatch(r"2[0-9]{2}", code):
                raise ValueError("API_CLI_HTTP_2XX_NONZERO")
            if re.fullmatch(r"3[0-9]{2}", code):
                if p.returncode:
                    raise ValueError("API_CLI_HTTP_REDIRECT_NONZERO")
                raise ValueError("API_HTTP_" + code)
            if code == "415" and job_log:
                # A fixed category is safe even in private-ticket output.
                # Do not retry, switch transport, or expose raw response data.
                raise ValueError("API_HTTP_415_JOB_LOG_MEDIA")
            raise ValueError("API_HTTP_" + code)
        return body if binary else load(body)

    def upload(self, repo, rid, name, raw):
        need(pos(rid), "RELEASE_ID")
        url = "https://uploads.github.com/repos/" + repo + "/releases/" + str(rid) + "/assets?name=" + urllib.parse.quote(name, safe="")
        req = urllib.request.Request(url, data=raw, method="POST", headers={
            "Authorization": "Bearer " + os.environ["GH_TOKEN"], "Accept": "application/vnd.github+json",
            "Content-Type": "application/octet-stream", "X-GitHub-Api-Version": "2022-11-28"})
        try:
            with urllib.request.build_opener(NoRedirect()).open(req, timeout=180) as r:
                return load(r.read(1024 * 1024))
        except urllib.error.HTTPError as e:
            # Capture only this response. Never retry an upload to diagnose
            # a denial, and never print its URL, asset name or body.
            headers = {k.lower().encode("ascii"): v.encode("ascii", errors="replace")
                       for k, v in (e.headers.items() if e.headers else ())}
            try:
                body = e.read(8193)
            except OSError:
                body = b""
            finally:
                e.close()
            api_denial_receipt("POST", "repos/" + repo + "/releases/" + str(rid) + "/assets",
                               str(e.code), b"", headers, body, status_source="HTTP_RESPONSE")
            raise ValueError("UPLOAD_HTTP_" + str(e.code)) from None


class ReadOnly(API):
    """Probe and historical witness cannot perform a mutation, even with
    the existing Publisher token used only for GET permission metadata."""
    def call(self, path, method="GET", data=None, **kw):
        need(method == "GET" and data is None, "READ_ONLY_OPERATION")
        return super().call(path, method, data, **kw)

    def upload(self, *args):
        raise ValueError("READ_ONLY_OPERATION")


def get(api, repo, path="", **kw):
    return api.call("repos/" + repo + path, **kw)


def scope(api, project, write=False):
    repo, rid, _, _ = profile(project)
    r = get(api, repo)
    need(r.get("id") == rid and r.get("full_name") == repo and r.get("private") is True and r.get("default_branch") == "main", "PRIVATE_REPOSITORY_IDENTITY")
    if write:
        need(r.get("permissions", {}).get("push") is True, "PUBLISHER_SCOPE")
    return repo


def commit_tree(api, repo, commit, tree):
    row = get(api, repo, "/git/commits/" + commit)
    need(row.get("sha") == commit and row.get("tree", {}).get("sha") == tree, "GIT_COMMIT_TREE")
    return row


def main_is(api, repo, source):
    need(get(api, repo, "/git/ref/heads/main").get("object", {}).get("sha") == source, "MAIN_DRIFT")


def tree_inventory(api, repo, tree):
    row = get(api, repo, "/git/trees/" + tree + "?recursive=1")
    need(row.get("sha") == tree and row.get("truncated") is False and
         isinstance(row.get("tree"), list), "INTEGRATION_DIFF_TRUNCATED")
    seen, files = set(), {}
    for entry in row["tree"]:
        path = entry.get("path")
        need(isinstance(path, str) and path and not path.startswith("/") and "\\" not in path and
             all(part not in ("", ".", "..") for part in path.split("/")), "INTEGRATION_TREE_PATH")
        need(path not in seen, "INTEGRATION_TREE_DUPLICATE")
        seen.add(path)
        kind, mode, digest = entry.get("type"), entry.get("mode"), entry.get("sha")
        need(match(HEX, digest), "INTEGRATION_TREE_SHA")
        if kind == "tree":
            need(mode == "040000", "INTEGRATION_TREE_MODE")
            continue
        if kind == "blob":
            need(mode in ("100644", "100755", "120000") and
                 type(entry.get("size")) is int and entry["size"] >= 0, "INTEGRATION_TREE_BLOB")
            files[path] = (kind, mode, digest, entry["size"])
        elif kind == "commit":
            need(mode == "160000", "INTEGRATION_TREE_SUBMODULE")
            files[path] = (kind, mode, digest, None)
        else:
            raise ValueError("INTEGRATION_TREE_TYPE")
    return files


def app03_control_proof(api, repo, q, r, proof):
    """Bind the actual independent shared review job to its unedited Owner
    request and exact owning control source. No user-provided result marker."""
    run = get(api, REPO, "/actions/runs/" + str(proof["run"]))
    need(run.get("id") == proof["run"] and run.get("repository", {}).get("id") == RID and
         run.get("head_sha") == proof["head"] and run.get("head_branch") == "main" and
         run.get("path") == ".github/workflows/shared-test-on-demand.yml" and
         run.get("event") == "issue_comment" and run.get("run_attempt") == 1 and
         run.get("status") == "completed" and run.get("conclusion") == "success" and
         owner(run.get("actor", {})) and owner(run.get("triggering_actor", {})),
         "REVIEWED_CONTROL_RUN")
    cmp = get(api, REPO, "/compare/" + proof["head"] + "..." + q["control"])
    need(cmp.get("too_large") is not True and cmp.get("status") in ("ahead", "identical") and
         cmp.get("behind_by") == 0 and cmp.get("merge_base_commit", {}).get("sha") == proof["head"],
         "REVIEWED_CONTROL_RUN_ANCESTRY")
    title = re.fullmatch(r"VF Shared comment-([1-9][0-9]*)\s*", str(run.get("display_title", "")))
    need(title is not None, "REVIEWED_CONTROL_COMMENT_RUN")
    cid = int(title.group(1))
    c = get(api, REPO, "/issues/comments/" + str(cid))
    need(c.get("id") == cid and owner(c.get("user", {})) and c.get("author_association") == "OWNER" and
         isinstance(c.get("created_at"), str) and c["created_at"] == c.get("updated_at") and
         c.get("issue_url") == "https://api.github.com/repos/" + REPO + "/issues/4475" and
         c["created_at"] <= str(run.get("created_at", "")), "REVIEWED_CONTROL_COMMENT")
    body = c.get("body")
    prefix = "VFTEST_REQUEST_V1\n"
    need(isinstance(body, str) and body.startswith(prefix) and len(body.encode()) <= 3000,
         "REVIEWED_CONTROL_TEST_REQUEST")
    request = load(body[len(prefix):])
    need(isinstance(request, dict) and request.get("project") == "P04" and
         request.get("test_id") == APP03_CONTROL_TEST and request.get("kind") == "lint" and
         request.get("privacy") == "PUBLIC_SAFE" and request.get("profile") == "light" and
         request.get("allow_public_ephemeral") is False, "REVIEWED_CONTROL_TEST_IDENTITY")
    src = request.get("source")
    need(isinstance(src, dict) and set(src) == {"repo", "sha", "tree_sha"} and
         src["repo"] == repo and match(HEX, src["sha"]) and match(HEX, src["tree_sha"]) and
         (r is None or (src["sha"], src["tree_sha"]) == (r["source"], r["tree"])),
         "REVIEWED_CONTROL_TEST_IDENTITY")
    jobs = get(api, REPO, "/actions/runs/" + str(proof["run"]) + "/attempts/1/jobs?per_page=100")
    rows = jobs.get("jobs", [])
    need(jobs.get("total_count", 101) == len(rows) <= 100, "REVIEWED_CONTROL_JOB_INVENTORY")
    found = [j for j in rows if j.get("id") == proof["job"]]
    steps = {"Admit exact Owner comment (no command or secret in request)",
             "Verify exact APP03 control PR before checkout",
             "Exact private source transient checkout", APP03_CONTROL_STEP,
             "Remove temporary private checkout"}
    need(len(found) == 1 and found[0].get("run_id") == proof["run"] and
         found[0].get("name") == "public-safe" and found[0].get("conclusion") == "success" and
         steps <= {step.get("name") for step in found[0].get("steps", [])
                   if step.get("conclusion") == "success"}, "REVIEWED_CONTROL_JOB")
    return src["sha"], src["tree_sha"]


def app03_control_identity(api, repo, q, original, integrated, changed):
    r, proof = reviewed_control_request(q)
    need(repo == profile("APP03")[0], "REVIEWED_CONTROL_SCOPE")
    pr = get(api, repo, "/pulls/" + str(r["pr"]))
    def same(side):
        rr = pr.get(side, {}).get("repo", {})
        return rr.get("id") == profile("APP03")[1] and rr.get("full_name") == repo and rr.get("private") is True
    need(pr.get("number") == r["pr"] and pr.get("state") == "closed" and
         pr.get("merged") is True and owner(pr.get("user", {})) and
         owner(pr.get("merged_by", {})) and same("head") and same("base") and
         pr.get("head", {}).get("sha") == r["source"] and pr.get("base", {}).get("ref") == "main" and
         pr.get("merge_commit_sha") == r["merge"], "REVIEWED_CONTROL_PR")
    commit_tree(api, repo, r["source"], r["tree"])
    merge = commit_tree(api, repo, r["merge"], r["tree"])
    parents = merge.get("parents", [])
    need(len(parents) == 2 and parents[1].get("sha") == r["source"] and
         match(HEX, parents[0].get("sha")), "REVIEWED_CONTROL_NORMAL_MERGE")
    base = parents[0]["sha"]
    combined = commit_tree(api, repo, q["integrated_source"], q["integrated_tree"])
    need([p.get("sha") for p in combined.get("parents", [])] == [r["merge"], q["source"]],
         "REVIEWED_CONTROL_PRODUCT_MERGE")
    product_relation = get(api, repo, "/compare/" + base + "..." + q["source"])
    if product_relation.get("status") == "diverged":
        app03_control_chain(api, repo, q, r, proof, product_relation, original, integrated, changed)
        return
    for head in (r["source"], q["source"]):
        relation = product_relation if head == q["source"] else get(api, repo, "/compare/" + base + "..." + head)
        need(relation.get("too_large") is not True and relation.get("status") == "ahead" and
             relation.get("behind_by") == 0 and relation.get("merge_base_commit", {}).get("sha") == base,
             "REVIEWED_CONTROL_BASE_ANCESTRY")
    b = get(api, repo, "/git/commits/" + base)
    bt = b.get("tree", {}).get("sha")
    need(b.get("sha") == base and match(HEX, bt), "REVIEWED_CONTROL_BASE")
    before = tree_inventory(api, repo, bt)
    control = tree_inventory(api, repo, r["tree"])
    delta = {k for k in set(before) | set(control) if before.get(k) != control.get(k)}
    need(bool(delta) and delta == set(changed) and delta <= APP03_CONTROL_FILES,
         "REVIEWED_CONTROL_DIFF")
    rows = get(api, repo, "/pulls/" + str(r["pr"]) + "/files?per_page=100")
    need(isinstance(rows, list) and len(rows) == pr.get("changed_files") == len(delta) and
         {x.get("filename") for x in rows} == delta, "REVIEWED_CONTROL_PR_FILES")
    for path in delta:
        a, z = before.get(path), control.get(path)
        need(z is not None and z[0:2] == ("blob", "100644") and 0 < z[3] <= 2*1024*1024 and
             (a is None or (a[0:2] == ("blob", "100644") and 0 < a[3] <= 2*1024*1024)) and
             original.get(path) == a and integrated.get(path) == z, "REVIEWED_CONTROL_BLOB")
        row = next(x for x in rows if x.get("filename") == path)
        need(row.get("status") == ("added" if a is None else "modified") and row.get("sha") == z[2],
             "REVIEWED_CONTROL_PR_BLOB")
    app03_control_proof(api, repo, q, r, proof)
    main_is(api, repo, q["integrated_source"])



def app03_control_chain(api, repo, q, r, proof, relation, original, integrated, changed):
    """Same complete normal-merge history gate as DEV01, with APP03's
    existing pre-product control profile and independent proof per merge."""
    base = relation.get("merge_base_commit", {}).get("sha")
    need(relation.get("too_large") is not True and match(HEX, base) and
         type(relation.get("behind_by")) is int and relation["behind_by"] > 0 and
         type(relation.get("ahead_by")) is int and relation["ahead_by"] > 0,
         "REVIEWED_CONTROL_BASE_ANCESTRY")
    ancestry = get(api, repo, "/compare/" + base + "..." + q["source"])
    need(ancestry.get("too_large") is not True and ancestry.get("status") == "ahead" and
         ancestry.get("behind_by") == 0 and ancestry.get("merge_base_commit", {}).get("sha") == base,
         "REVIEWED_CONTROL_BASE_ANCESTRY")
    b = get(api, repo, "/git/commits/" + base)
    bt = b.get("tree", {}).get("sha")
    need(b.get("sha") == base and match(HEX, bt), "REVIEWED_CONTROL_BASE")
    before = tree_inventory(api, repo, bt)
    control = tree_inventory(api, repo, r["tree"])
    delta = {k for k in set(before) | set(control) if before.get(k) != control.get(k)}
    need(bool(delta) and delta == set(changed) and delta <= APP03_CONTROL_FILES,
         "REVIEWED_CONTROL_DIFF")
    need(all(original.get(k) == before.get(k) and integrated.get(k) == control.get(k) for k in delta),
         "REVIEWED_CONTROL_BLOB")
    # Product branch cannot introduce control edits even if a later merge
    # happens to undo them.
    need(all(original.get(k) == before.get(k) for k in APP03_CONTROL_FILES), "REVIEWED_CONTROL_BLOB")
    history = reviewed_control_history(api, repo, base, bt, r["merge"], r["tree"],
                                       r["pr"], before, control, latest_head=r["source"])
    expected = {(x["source"], x["tree"]) for x in history}
    refs = [v for v in q["proofs"] if v["repo"] == "SYS03" and
            v["step"] == APP03_CONTROL_STEP and v["attempt"] == 1]
    need(len(expected) == len(history) == len(refs), "REVIEWED_CONTROL_PROOF_REQUIRED")
    witnessed = set()
    for v in refs:
        identity = app03_control_proof(api, repo, q, r if v == proof else None, v)
        need(identity in expected and identity not in witnessed, "REVIEWED_CONTROL_TEST_IDENTITY")
        witnessed.add(identity)
    need(witnessed == expected, "REVIEWED_CONTROL_PROOF_REQUIRED")
    main_is(api, repo, q["integrated_source"])


def reviewed_control_pr_number(api, repo, merge):
    """Locate an exact merged PR with GitHub's structured commit association.

    This is a locator only, never authorization or merge proof. The caller
    must still verify live PR identity, parents, tree, scope and evidence.
    No fallback to a mutable title, message, branch label or log.
    """
    need(match(HEX, merge), "REVIEWED_CONTROL_PR")
    associated = get(api, repo, "/commits/" + merge + "/pulls?per_page=100")
    need(isinstance(associated, list) and len(associated) < 100
         and all(isinstance(row, dict) for row in associated),
         "REVIEWED_CONTROL_PR_INVENTORY")
    matches = [row for row in associated if row.get("merge_commit_sha") == merge
               and row.get("state") == "closed" and row.get("merged_at")]
    need(len(matches) == 1 and pos(matches[0].get("number")), "REVIEWED_CONTROL_PR")
    return matches[0]["number"]


def reviewed_control_history(api, repo, source, tree, integrated_source, integrated_tree,
                             latest_pr, original, integrated, latest_head=None, check_pr_files=True):
    """Verify the complete reviewed control-only first-parent history.

    DEV01 uses this same policy in its owning admission and Publisher.
    The immutable release identity and allowed regular control paths are
    the boundary, not the number or SHA of subsequent control merges.
    Only Publisher needs the additional independent PR-files API witness;
    owning admission compares the entire exact local Git inventories.
    APP07 can omit latest_pr: the same structured lookup then locates every
    control merge, including the first, without relying on commit messages.
    Other profiles still require their existing explicit latest_pr binding.
    """
    app03 = repo == profile("APP03")[0]
    dev01 = repo == profile("DEV01")[0] and source == DEV01_V085_SOURCE and tree == DEV01_V085_TREE
    app06 = repo == profile("APP06")[0] and tree == APP06_CONTROL_TREE
    app07 = repo == profile("APP07")[0]
    app08 = repo == profile("APP08")[0]
    need((app03 or dev01 or app06 or app07 or app08) and match(HEX, source) and match(HEX, tree) and
         match(HEX, integrated_source) and match(HEX, integrated_tree) and integrated_source != source
         and (pos(latest_pr) or (app07 and latest_pr is None)), "REVIEWED_CONTROL_SCOPE")
    allowed = (APP03_CONTROL_FILES if app03 else APP06_REVIEWED_CONTROL_FILES if app06
               else APP07_CONTROL_FILES if app07 else APP08_RECOVERY_FILES if app08 else set(DEV01_V085_CONTROL_DIFF))
    rid = profile("APP03" if app03 else "APP06" if app06 else "APP07" if app07 else "APP08" if app08 else "DEV01")[1]
    if app07:
        need(all(path in original and path in integrated and original[path][:2] == integrated[path][:2]
                 and original[path][0] == "blob" for path in allowed), "APP07_CONTROL_MODE")
    if dev01:
        need(all(original.get(path) == pair[0] for path, pair in DEV01_V085_CONTROL_DIFF.items()),
             "REVIEWED_CONTROL_BLOB")
    def delta(a, z):
        changed = {k for k in set(a) | set(z) if a.get(k) != z.get(k)}
        need(bool(changed) and changed <= allowed, "REVIEWED_CONTROL_DIFF")
        for path in changed:
            entries = (a.get(path), z.get(path))
            if app03 and entries[0] is None:
                entries = entries[1:]
            for entry in entries:
                modes = ("100644", "100755") if app07 and path == "scripts/verify_v014_atomic_qualification.py" else ("100644",)
                need(entry is not None and entry[0] == "blob" and entry[1] in modes
                     and type(entry[3]) is int and 0 < entry[3] <= 2*1024*1024,
                     "REVIEWED_CONTROL_BLOB")
        return changed

    delta(original, integrated)
    cursor, current_tree, current = integrated_source, integrated_tree, integrated
    seen, numbers, history = set(), set(), []
    first = True
    while cursor != source:
        # A capacity bound, not a required number of merges. Fail closed on
        # missing history, unexpected direct commits, cycles or excessive work.
        need(cursor not in seen and len(seen) < 64, "REVIEWED_CONTROL_HISTORY")
        seen.add(cursor)
        merge = commit_tree(api, repo, cursor, current_tree)
        parents = [x.get("sha") for x in merge.get("parents", [])]
        need(len(parents) == 2 and len(set(parents + [cursor])) == 3
             and all(match(HEX, x) for x in parents), "REVIEWED_CONTROL_NORMAL_MERGE")
        parent, head = parents
        if first:
            need(latest_head is None or latest_head == head, "REVIEWED_CONTROL_PR")
        number = (latest_pr if first and latest_pr is not None
                  else reviewed_control_pr_number(api, repo, cursor))
        need(number not in numbers, "REVIEWED_CONTROL_HISTORY")
        numbers.add(number)
        pr = get(api, repo, "/pulls/" + str(number))
        def same(side):
            rr = pr.get(side, {}).get("repo", {})
            return rr.get("id") == rid and rr.get("full_name") == repo and rr.get("private") is True
        need(pr.get("number") == number and pr.get("state") == "closed" and pr.get("merged") is True
             and owner(pr.get("user", {})) and owner(pr.get("merged_by", {}))
             and same("head") and same("base") and pr.get("head", {}).get("sha") == head
             and pr.get("base", {}).get("ref") == "main" and pr.get("merge_commit_sha") == cursor,
             "REVIEWED_CONTROL_PR")
        commit_tree(api, repo, head, current_tree)
        relation = get(api, repo, "/compare/" + parent + "..." + head)
        need(relation.get("too_large") is not True and relation.get("status") == "ahead"
             and relation.get("behind_by") == 0 and relation.get("merge_base_commit", {}).get("sha") == parent,
             "REVIEWED_CONTROL_BASE_ANCESTRY")
        parent_commit = get(api, repo, "/git/commits/" + parent)
        parent_tree = parent_commit.get("tree", {}).get("sha")
        need(parent_commit.get("sha") == parent and match(HEX, parent_tree), "GIT_COMMIT_TREE")
        if parent == source:
            need(parent_tree == tree, "GIT_COMMIT_TREE")
            before = original
        else:
            before = tree_inventory(api, repo, parent_tree)
        changed = delta(before, current)
        need(type(pr.get("changed_files")) is int and pr["changed_files"] == len(changed),
             "REVIEWED_CONTROL_PR_FILES")
        if check_pr_files:
            rows = get(api, repo, "/pulls/" + str(number) + "/files?per_page=100")
            need(isinstance(rows, list) and len(rows) == len(changed)
                 and {x.get("filename") for x in rows} == changed, "REVIEWED_CONTROL_PR_FILES")
            for row in rows:
                path = row["filename"]
                status = "added" if path not in before else "modified"
                # GitHub PR-files can report a null SHA for a pure mode change.
                # Only the already-reviewed APP07 executable harness may use
                # this representation. Both exact Git inventories must prove
                # the same regular blob and size, with only executable mode
                # changed. All other entries retain the exact PR SHA gate.
                mode_only = (app07 and path == "scripts/verify_v014_atomic_qualification.py"
                             and path in before and status == "modified"
                             and before[path][0] == current[path][0] == "blob"
                             and {before[path][1], current[path][1]} == {"100644", "100755"}
                             and before[path][2:] == current[path][2:]
                             and "sha" in row and row["sha"] is None)
                need(row.get("status") == status and
                     (row.get("sha") == current[path][2] or mode_only),
                     "REVIEWED_CONTROL_PR_BLOB")
        history.append(dict(pr=number, source=head, tree=current_tree, merge=cursor))
        cursor, current_tree, current, first = parent, parent_tree, before, False
    return history


def dev01_recovery_job_inventory(api, repo, run_id, head, conclusion):
    r = get(api,repo,"/actions/runs/"+str(run_id))
    need(r.get("id")==run_id and r.get("repository",{}).get("id")==profile("DEV01")[1]
         and r.get("head_sha")==head and r.get("head_branch")=="main"
         and r.get("path","").split("@")[0]==".github/workflows/shared-admission.yml"
         and r.get("event")=="issue_comment" and r.get("run_attempt")==1
         and r.get("status")=="completed" and r.get("conclusion")==conclusion
         and owner(r.get("actor",{})) and owner(r.get("triggering_actor",{})), "DEV01_RECOVERY_RUN")
    jobs = get(api,repo,"/actions/runs/"+str(run_id)+"/attempts/1/jobs?per_page=100")
    found = jobs.get("jobs",[])
    need(jobs.get("total_count",101)==len(found)<=100,"DEV01_RECOVERY_JOB_INVENTORY")
    return found


def dev01_recovery_job(jobs, run_id, name, job_id, conclusion, checks):
    matches=[j for j in jobs if j.get("name")==name]
    need(len(matches)==1,"DEV01_RECOVERY_JOB")
    j=matches[0]
    need(j.get("run_id")==run_id and j.get("status")=="completed" and j.get("conclusion")==conclusion
         and (job_id is None or j.get("id")==job_id)
         and (conclusion=="skipped" or j.get("runner_name")=="VF-P09-HyperV")
         and all(len([s for s in j.get("steps",[]) if s.get("name")==step and s.get("conclusion")==result])==1
                 for step,result in checks),"DEV01_RECOVERY_JOB")
    return j


def dev01_recovery_markers(raw, identity, required, forbidden=()):
    # Reuse the existing bounded timestamped job-log parser. Raw private log
    # lines never leave this read/verification function or the private ticket.
    need(type(raw) is bytes and 0 < len(raw) <= 64 * 1024 * 1024, "DEV01_HISTORY_LOG_SIZE")
    # gh run view may prefix the original timestamped lines with presentation
    # job/step names. The selected exact job is verified separately by API.
    # Strip only the supported display prefix; do not turn shell echoes into proofs.
    lines = []
    for line in raw.decode("utf-8", errors="replace").splitlines():
        m = re.fullmatch(r"(?:(?:v085-hold-preflight|v085-package|v085-retain|UNKNOWN JOB)\t[^\t]+\t)?"
                         r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z (.*)", line)
        if m:
            lines.append(re.sub(r"\x1b\[[0-9;]+m", "", m[1]))
    identities=[x for x in lines if x.startswith("DEV01_RELEASE_SOURCE=")]
    need(bool(identities) and all(x==identity for x in identities)
         and set(required)<=set(lines)
         and not any(line.startswith(prefix) for line in lines for prefix in forbidden),
         "DEV01_RECOVERY_LOG_PROOF")
    return lines


def dev01_recovery_json(lines,prefix):
    rows=[x[len(prefix):] for x in lines if x.startswith(prefix)]
    need(len(rows)==1 and len(rows[0])<=65536,"DEV01_RECOVERY_LOG_RECEIPT")
    result=load(rows[0])
    need(isinstance(result,dict),"DEV01_RECOVERY_LOG_RECEIPT")
    return result


def dev01_separate_retention(q):
    return dev01_split_recovery(q) and "retention_recovery" in q["reviewed_control"]


def dev01_separate_retention_refs(q, r, old):
    z = r["retention_recovery"]
    need(isinstance(z, dict) and set(z) == {"package_run", "package_job", "package_head", "failed_retain_job",
                                          "readback_run", "readback_job", "readback_head"}
         and all(pos(z[k]) for k in ("package_run", "package_job", "failed_retain_job", "readback_run", "readback_job"))
         and all(match(HEX, z[k]) for k in ("package_head", "readback_head"))
         and len({q["source"], old["head"], z["package_head"], z["readback_head"], r["merge"]}) == 5
         and len({old["run"], z["package_run"], z["readback_run"], r["run"]}) == 4
         and len({old["preflight_job"], old["package_job"], z["package_job"], z["failed_retain_job"],
                  z["readback_job"], r["job"]}) == 6, "DEV01_RECOVERY_ORIGIN")
    return z


def dev01_separate_retention_jobs(api, repo, q, r, history, cleanup, erase):
    z = dev01_separate_retention_refs(q, r, r["original"])
    heads = {x["merge"]: (i, x["tree"]) for i, x in enumerate(history)}
    sequence = (r["merge"], z["readback_head"], z["package_head"], r["original"]["head"])
    need(all(h in heads for h in sequence), "DEV01_RECOVERY_HISTORY")
    order = [heads[h][0] for h in sequence]
    need(order[0] == 0 and all(a < b for a, b in zip(order, order[1:])), "DEV01_RECOVERY_HISTORY")
    package = dict(run=z["package_run"], job=z["package_job"], merge=z["package_head"], tree=heads[z["package_head"]][1])
    readback = dict(run=z["readback_run"], job=z["readback_job"], merge=z["readback_head"], tree=heads[z["readback_head"]][1])
    package_jobs = dev01_recovery_job_inventory(api, repo, package["run"], package["merge"], "failure")
    dev01_recovery_job(package_jobs, package["run"], "v085-hold-preflight", None, "skipped", ())
    dev01_recovery_job(package_jobs, package["run"], "v085-package", package["job"], "success",
                       (("DEV01 bounded package", "success"), erase, cleanup))
    failed = dev01_recovery_job(package_jobs, package["run"], "v085-retain", z["failed_retain_job"], "failure",
                               (("DEV01 bounded retain", "failure"), cleanup))
    for ref in (readback, r):
        jobs = dev01_recovery_job_inventory(api, repo, ref["run"], ref["merge"], "success")
        dev01_recovery_job(jobs, ref["run"], "v085-hold-preflight", None, "skipped", ())
        dev01_recovery_job(jobs, ref["run"], "v085-package", None, "skipped", ())
        keep = dev01_recovery_job(jobs, ref["run"], "v085-retain", ref["job"], "success",
                                  (("DEV01 bounded retain", "success"), cleanup))
    expected = {(ref["run"], ref["job"], ref["merge"], 1, "DEV01 bounded retain") for ref in (readback, r)}
    actual = {(p["run"], p["job"], p["head"], p["attempt"], p["step"]) for p in q["proofs"] if p["repo"] == "OWNING"}
    need(actual == expected, "DEV01_RECOVERY_PROOFS")
    return package, readback, failed, keep


def dev01_separate_retention_logs(q, r, package, readback, failed, keep, logs, identity, common):
    no_product = ("DEV01_RELEASE_BUILD=", "DEV01_RELEASE_STAGE=", "DEV01_RELEASE_SERIALIZE=",
                  "DEV01_RELEASE_EXACT_PACKAGE_BROWSER=", "DEV01_V085_BLOCKED=")
    dev01_recovery_markers(logs(failed["id"]), identity(package["merge"], package["tree"]),
        common + ("DEV01_V085_BLOCKED=HOLD_GIT_PUSH;CLASS=ValueError",),
        ("DEV01_V085_PRIVATE_HOLD_REMOTE_BYTES=PASS", "DEV01_V085_HOLD_WRITE=PASS"))
    qualified = dev01_recovery_markers(logs(readback["job"]), identity(readback["merge"], readback["tree"]),
        common + ("DEV01_HOLD_ROUTE_QUALIFICATION=PASS;DRY_RUN_ONLY;PRIOR_PUSH_CAUSE=NOT_PROVEN;NO_WRITE;ORIGINAL_SPOOL_PRESERVED",
                  "DEV01_V085_HOLD_READBACK=PASS"),
        no_product + ("DEV01_V085_PRIVATE_HOLD_REMOTE_BYTES=PASS", "DEV01_V085_HOLD_WRITE="))
    retained = dev01_recovery_markers(logs(keep["id"]), identity(r["merge"], r["tree"]),
        common + ("DEV01_HOLD_PROXY_INHERITANCE=PASS;APPROVED_PUBLIC_MODULE;NO_CONFIG_CHANGE",
                  "DEV01_V085_HOLD_WRITE=PASS;ORIGINAL_SPOOL_PRESERVED", "DEV01_V085_HOLD_READBACK=PASS"),
        no_product + ("DEV01_HOLD_ROUTE_QUALIFICATION=",))
    ledger = {n: {k: a[k] for k in ("bytes", "sha256", "blob")} for n, a in assets(q).items()}
    expected = {"run": str(package["run"]), "source": q["source"], "tree": q["tree"], "assets": ledger}
    for lines in (qualified, retained):
        need(dev01_recovery_json(lines, "DEV01_HOLD_READBACK_ORIGINAL_LEDGER=") == expected,
             "DEV01_RECOVERY_ORIGINAL_LEDGER")
    return retained



def dev01_recovered_control(api,repo,q,r,history):
    old=r["original"]
    earlier=[x for x in history if x["merge"]==old["head"]]
    need(len(earlier)==1,"DEV01_RECOVERY_HISTORY")
    old_tree=earlier[0]["tree"]
    cleanup=("Erase only owned private control checkout","success")
    erase=("Erase exact source after failed admission","success")
    old_jobs=dev01_recovery_job_inventory(api,repo,old["run"],old["head"],"failure")
    dev01_recovery_job(old_jobs,old["run"],"v085-hold-preflight",old["preflight_job"],"success",
                       (("DEV01 bounded preflight","success"),cleanup))
    dev01_recovery_job(old_jobs,old["run"],"v085-package",old["package_job"],"failure",
                       (("DEV01 bounded package","failure"),erase,cleanup))
    dev01_recovery_job(old_jobs,old["run"],"v085-retain",None,"skipped",())
    separate = dev01_separate_retention(q)
    if separate:
        package, readback, failed, keep = dev01_separate_retention_jobs(api, repo, q, r, history, cleanup, erase)
    else:
        package = r
        jobs=dev01_recovery_job_inventory(api,repo,r["run"],r["merge"],"success")
        dev01_recovery_job(jobs,r["run"],"v085-hold-preflight",None,"skipped",())
        dev01_recovery_job(jobs,r["run"],"v085-package",r["job"],"success",
                           (("DEV01 bounded package","success"),erase,cleanup))
        keep=dev01_recovery_job(jobs,r["run"],"v085-retain",None,"success",
                                (("DEV01 bounded retain","success"),cleanup))
        required_proofs={(r["job"],"DEV01 bounded package"),(keep["id"],"DEV01 bounded retain")}
        actual_proofs={(x["job"],x["step"]) for x in q["proofs"] if x["repo"]=="OWNING"
                       and x["run"]==r["run"] and x["head"]==r["merge"] and x["attempt"]==1}
        need(required_proofs==actual_proofs and len({r["job"],keep["id"],old["package_job"],old["preflight_job"]})==4,
             "DEV01_RECOVERY_PROOFS")
    def identity(head,tree):
        return "DEV01_RELEASE_SOURCE="+q["source"]+";TREE="+q["tree"]+";CONTROL="+head+";CONTROL_TREE="+tree
    # Completed, exact-attempt job logs are immutable within this process.
    # Recheck the live run metadata above on every admission; avoid fetching
    # the same bounded raw log twice during one verified read phase.
    log_cache=getattr(api,"_dev01_exact_job_logs",None)
    if log_cache is None:
        log_cache={}
        api._dev01_exact_job_logs=log_cache
    job_runs = {old["preflight_job"]: old["run"], old["package_job"]: old["run"],
                package["job"]: package["run"], keep["id"]: r["run"]}
    if separate:
        job_runs.update({failed["id"]: package["run"], readback["job"]: readback["run"]})
    need(len(job_runs) == (6 if separate else 4), "DEV01_RECOVERY_PROOFS")
    def logs(job):
        need(job in job_runs, "DEV01_RECOVERY_JOB")
        run = job_runs[job]
        key=(repo,run,job)
        if key not in log_cache:
            log_cache[key]=get(api,repo,"/actions/jobs/"+str(job)+"/logs",binary=True,history_run=run)
        return log_cache[key]
    common=("DEV01_V085_CONTROL_CLEANUP=PASS",)
    dev01_recovery_markers(logs(old["preflight_job"]),identity(old["head"],old_tree),
        common+("DEV01_V085_HOLD_PREFLIGHT=PASS","DEV01_V085_PREFLIGHT=PASS"))
    dev01_recovery_markers(logs(old["package_job"]),identity(old["head"],old_tree),
        common+tuple("DEV01_RELEASE_"+phase+"=PASS" for phase in
                     ("BUILD","STAGE","SERIALIZE","IDENTITY","EXTRACT","BROWSER_TOOLS"))+
        ("DEV01_V085_BLOCKED=PHASE_EXACT_PACKAGE_BROWSER;CLASS=Blocked",),
        ("DEV01_V085_ORIGINAL_SPOOL=PASS","DEV01_V085_PRIVATE_HOLD_REMOTE_BYTES=PASS"))
    recovered=dev01_recovery_markers(logs(package["job"]),identity(package["merge"],package["tree"]),
        common+("DEV01_RECOVERY_ORIGINALS=PASS;ASSETS=7;NO_REBUILD",
                "DEV01_RELEASE_EXTRACT=PASS","DEV01_RELEASE_EXACT_PACKAGE_BROWSER=PASS",
                "DEV01_V085_ORIGINAL_SPOOL=PASS;ASSETS=8;NO_REBUILD",
                "DEV01_V085_SOURCE_CLEANUP=PASS","DEV01_V085_RECOVER=PASS"),
        ("DEV01_RELEASE_BUILD=","DEV01_RELEASE_STAGE=","DEV01_RELEASE_SERIALIZE=",
         "DEV01_V085_BLOCKED="))
    specs=assets(q)
    ledger={n:{k:a[k] for k in ("bytes","sha256","blob")} for n,a in specs.items()
            if n!="STATIC_BROWSER_PROOF.json"}
    need(dev01_recovery_json(recovered,"DEV01_RECOVERY_ORIGINAL_LEDGER=")=={
        "run":str(package["run"]),"original_run":str(old["run"]),"source":q["source"],"tree":q["tree"],
        "control":package["merge"],"control_tree":package["tree"],"assets":ledger}, "DEV01_RECOVERY_ORIGINAL_LEDGER")
    if separate:
        retained = dev01_separate_retention_logs(q, r, package, readback, failed, keep, logs, identity, common)
    else:
        retained=dev01_recovery_markers(logs(keep["id"]),identity(r["merge"],r["tree"]),
            common+("DEV01_V085_SPOOL_CLEANUP=PASS","DEV01_V085_RECOVER-RETAIN=PASS"))
    need(dev01_recovery_json(retained,"DEV01_V085_PRIVATE_HOLD_REMOTE_BYTES=PASS;")=={
        "repository":repo,"repository_id":profile("DEV01")[1],
        "ref":"refs/heads/private-hold/dev01-v0.8.5","source":q["source"],"tree":q["tree"],
        "hold":q["hold"],"hold_tree":q["hold_tree"],
        "assets":sorted(q["assets"],key=lambda a:a["path"])}, "DEV01_RECOVERY_HOLD_RECEIPT")
    hold=commit_tree(api,repo,q["hold"],q["hold_tree"])
    need([x.get("sha") for x in hold.get("parents",[])]==[q["source"]], "DEV01_RECOVERY_HOLD_PARENT")
    ref=get(api,repo,"/git/ref/heads/private-hold/dev01-v0.8.5")
    need(ref.get("ref")=="refs/heads/private-hold/dev01-v0.8.5" and
         ref.get("object",{}).get("type")=="commit" and ref["object"].get("sha")==q["hold"],
         "DEV01_RECOVERY_HOLD_REF")


def dev01_control_identity(api, repo, q, original, integrated, changed):
    r, proof = reviewed_control_request(q)
    history=reviewed_control_history(api, repo, q["source"], q["tree"], r["merge"], r["tree"],
                             r["pr"], original, integrated, latest_head=r["source"])
    if dev01_split_recovery(q):
        dev01_recovered_control(api,repo,q,r,history)
        main_is(api,repo,q["integrated_source"])
        return

    # Existing owning entry provides independent preflight, package and retain
    # proofs on the actual adopted control. No status marker or failed run is
    # accepted. The ordinary Publisher still verifies every original byte.
    run = get(api, repo, "/actions/runs/" + str(r["run"]))
    need(run.get("id") == r["run"] and run.get("repository", {}).get("id") == profile("DEV01")[1]
         and run.get("head_sha") == r["merge"] and run.get("head_branch") == "main"
         and run.get("path", "").split("@")[0] == ".github/workflows/shared-admission.yml"
         and run.get("event") == "issue_comment" and run.get("run_attempt") == 1
         and run.get("status") == "completed" and run.get("conclusion") == "success"
         and owner(run.get("actor", {})) and owner(run.get("triggering_actor", {})), "REVIEWED_CONTROL_RUN")
    jobs = get(api, repo, "/actions/runs/" + str(r["run"]) + "/attempts/1/jobs?per_page=100")
    found = jobs.get("jobs", [])
    need(jobs.get("total_count", 101) == len(found) <= 100, "REVIEWED_CONTROL_JOB_INVENTORY")
    phases = {
        "v085-hold-preflight": ("DEV01 bounded preflight",),
        "v085-package": ("DEV01 bounded package", "Erase exact source after failed admission"),
        "v085-retain": ("DEV01 bounded retain",),
    }
    for name, steps in phases.items():
        candidates = [j for j in found if j.get("name") == name]
        need(len(candidates) == 1, "REVIEWED_CONTROL_JOB")
        job = candidates[0]
        actual_steps = {s.get("name") for s in job.get("steps", []) if s.get("conclusion") == "success"}
        need(job.get("run_id") == r["run"] and job.get("conclusion") == "success"
             and set(steps) | {"Erase only owned private control checkout"} <= actual_steps,
             "REVIEWED_CONTROL_JOB")
        cited = [p for p in q["proofs"] if p.get("repo") == "OWNING" and p.get("run") == r["run"]
                 and p.get("job") == job.get("id") and p.get("head") == r["merge"]
                 and p.get("attempt") == 1 and p.get("step") == steps[0]]
        need(len(cited) == 1 and (name != "v085-hold-preflight" or job.get("id") == proof["job"]),
             "REVIEWED_CONTROL_PROOF_REQUIRED")
    main_is(api, repo, q["integrated_source"])


def app07_original_release_origin(api, repo, q, source_commit, history, product, retain):
    if not app07_missing_ref_recovery(q, product, retain):
        need(product["head"] in {row["merge"] for row in history}, "APP07_RECOVERY_ORIGIN_HISTORY")
        return
    # The qualified original normal merge is the excluded lower bound of
    # reviewed_control_history. Independently bind that exact original PR.
    retained_merges = [row for row in history if row.get("merge") == retain["head"]]
    need(len(retained_merges) == 1
         and retained_merges[0].get("tree") == "65fe58bee1f7c535d0d9b66cdb4a7d615a689acc",
         "APP07_RECOVERY_ORIGIN_HISTORY")
    number = reviewed_control_pr_number(api, repo, q["source"])
    pr = get(api, repo, "/pulls/" + str(number))
    parents = [v.get("sha") for v in source_commit.get("parents", [])]
    rid = profile("APP07")[1]
    need(number == 184 and pr.get("number") == number and pr.get("state") == "closed"
         and pr.get("merged") is True and pr.get("merge_commit_sha") == q["source"]
         and owner(pr.get("user", {})) and owner(pr.get("merged_by", {}))
         and pr.get("base", {}).get("ref") == "main"
         and all(pr.get(side, {}).get("repo", {}).get("id") == rid
                 and pr[side]["repo"].get("full_name") == repo
                 and pr[side]["repo"].get("private") is True for side in ("head","base"))
         and parents == ["00f184f4ddf66b16dab5e9aca4ecbe5462d7b800",
                         "b99097a6eb5a132c0ca2874ba4016b1ec64ad6e9"]
         and pr.get("head", {}).get("sha") == parents[1]
         and pr.get("changed_files") == 1
         and product["head"] == q["source"], "APP07_RECOVERY_ORIGIN_HISTORY")
    commit_tree(api, repo, parents[1], q["tree"])


def app07_exact_main_identity(api, repo, q, merged):
    need(app07_exact_main(q) and repo == profile("APP07")[0],
         "APP07_EXACT_MAIN_SCOPE")
    app07_owning_proofs(q)
    parents = [v.get("sha") for v in merged.get("parents", [])]
    need(len(parents) == 2 and len(set(parents + [q["source"]])) == 3
         and all(match(HEX, x) for x in parents), "APP07_EXACT_MAIN_PARENTS")
    parent, head = parents
    number = reviewed_control_pr_number(api, repo, q["source"])
    pr = get(api, repo, "/pulls/" + str(number))
    rid = profile("APP07")[1]
    need(pr.get("number") == number and pr.get("state") == "closed"
         and pr.get("merged") is True and pr.get("merge_commit_sha") == q["source"]
         and owner(pr.get("user", {})) and owner(pr.get("merged_by", {}))
         and pr.get("base", {}).get("ref") == "main"
         and pr.get("head", {}).get("sha") == head
         and all(pr.get(side, {}).get("repo", {}).get("id") == rid
                 and pr[side]["repo"].get("full_name") == repo
                 and pr[side]["repo"].get("private") is True for side in ("head", "base")),
         "APP07_EXACT_MAIN_PR")
    commit_tree(api, repo, head, q["tree"])
    previous = get(api, repo, "/git/commits/" + parent)
    need(previous.get("sha") == parent and match(HEX, previous.get("tree", {}).get("sha")),
         "APP07_EXACT_MAIN_PREDECESSOR")
    prior = text_at(api, repo, previous["tree"]["sha"], "VERSION")[0].strip()
    need(match(r"0\.1\.[0-9]{1,9}", prior)
         and tuple(map(int, prior.split("."))) < tuple(map(int, q["version"].split("."))),
         "APP07_EXACT_MAIN_PREDECESSOR")


def main_identity(api, repo, q):
    integrated_source = q.get("integrated_source", q["source"])
    integrated_tree = q.get("integrated_tree", q["tree"])
    main_is(api, repo, integrated_source)
    source_commit = commit_tree(api, repo, q["source"], q["tree"])
    integrated_commit = (source_commit if integrated_source == q["source"] and integrated_tree == q["tree"]
                         else commit_tree(api, repo, integrated_source, integrated_tree))
    if q["project"]=="APP101" and "integrated_source" in q and not theme_patch(q):
        need(app101_release_transition(q),"INTEGRATION_MODE_NOT_ADOPTED")
        app101_main_identity(api,repo,q,integrated_commit)
        return
    if integrated_source == q["source"]:
        need("reviewed_control" not in q and integrated_tree == q["tree"], "INTEGRATED_TREE_MISMATCH")
        if app07_exact_main(q):
            app07_exact_main_identity(api, repo, q, source_commit)
        return

    app08_transition = (q["project"] == "APP08" and repo == profile("APP08")[0]
                        and q["version"] == "0.1.5" and q["source"] == APP08_V015_SOURCE
                        and q["tree"] == APP08_V015_TREE and integrated_source == APP08_V015_MAIN
                        and integrated_tree == APP08_V015_MAIN_TREE)
    app02_transition = q["project"] == "APP02" and repo == profile("APP02")[0]
    app03_transition = (q["project"] == "APP03" and repo == profile("APP03")[0]
                        and q["version"] == "2.8.14" and q["source"] == APP03_REVIEWED_SOURCE
                        and q["tree"] == APP03_REVIEWED_TREE)
    allowed = (frozenset({APP02_REVIEWED_WORKFLOW}) if app02_transition else
               frozenset({APP03_REVIEWED_WORKFLOW, APP03_REVIEWED_ARCH}) if app03_transition else
               INTEGRATION_DIFF_ALLOWLIST.get(q["project"], frozenset()))
    if app08_transition:
        allowed = frozenset(APP08_V015_CONTROL_DIFF)
    app06_transition = (q["project"] == "APP06" and repo == profile("APP06")[0]
                        and q["version"] == "0.1.20" and q["source"] == APP06_SOURCE
                        and q["tree"] == APP06_TREE)
    if app06_transition:
        allowed = frozenset(APP06_CONTROL_DIFF)
    dev01_transition = (q["project"] == "DEV01" and repo == profile("DEV01")[0]
                        and q["version"] == "0.8.5" and q["source"] == DEV01_V085_SOURCE
                        and q["tree"] == DEV01_V085_TREE and integrated_source == DEV01_V085_CONTROL
                        and integrated_tree == DEV01_V085_CONTROL_TREE)
    if dev01_transition:
        allowed = frozenset(DEV01_V085_CONTROL_DIFF)
    reviewed = "reviewed_control" in q
    # Future APP06 regular releases use the ordinary source-ancestor and
    # identical-tree contract. The frozen v0.1.20 control/history case remains
    # exclusively on its existing strict route; no new v020 recovery eligibility.
    app06_regular_same_tree = (
        q["project"] == "APP06" and repo == profile("APP06")[0]
        and tuple(map(int, q["version"].split("."))) > (0, 1, 20)
        and integrated_tree == q["tree"] and not reviewed)
    # DEV02 independent assets: the ordinary normal merge must retain the
    # exact tested tree. Historical v0.1.0 and all remote Apply admission
    # remain unchanged; this grants only integration identity, not proof or GO.
    dev02_regular_same_tree = (
        q["project"] == "DEV02" and repo == profile("DEV02")[0]
        and tuple(map(int, q["version"].split("."))) > (0, 1, 0)
        and integrated_tree == q["tree"] and not reviewed)
    if dev02_regular_same_tree:
        parents = [x.get("sha") for x in integrated_commit.get("parents", [])]
        need(len(parents) == 2 and parents[1] == q["source"]
             and match(HEX, parents[0]) and parents[0] not in (q["source"], integrated_source),
             "DEV02_PRODUCT_PARENTS")
    wordpress_same_tree = (wordpress_regular(q) and repo == profile(q["project"])[0]
                           and integrated_tree == q["tree"])
    if wordpress_same_tree:
        parent = wordpress_owning_parent(q)
        need(parent not in (q["source"], integrated_source) and
             [v.get("sha") for v in integrated_commit.get("parents", [])] ==
             [parent, q["source"]], q["project"] + "_PRODUCT_PARENTS")
    app02_regular = app02_transition and app02_adjacent_merge(q)
    if app02_regular:
        parents = [x.get("sha") for x in integrated_commit.get("parents", [])]
        need(len(parents) == 2 and parents[1] == q["source"] and match(HEX, parents[0])
             and parents[0] not in (q["source"], integrated_source), "APP02_PRODUCT_PARENTS")
        previous = get(api, repo, "/git/commits/" + parents[0])
        need(previous.get("sha") == parents[0] and match(HEX, previous.get("tree", {}).get("sha"))
             and text_at(api, repo, previous["tree"]["sha"], "VERSION")[0].strip()
             == "2.5." + str(int(q["version"].rsplit(".", 1)[1]) - 1), "APP02_PREVIOUS_VERSION")
    app03_regular = repo == profile("APP03")[0] and app03_adjacent_merge(q)
    if app03_regular:
        parent = app03_owning_parent(q)
        need(parent not in (q["source"], integrated_source) and
             [x["sha"] for x in integrated_commit.get("parents", [])] == [parent, q["source"]],
             "APP03_PRODUCT_PARENTS")
        previous = get(api, repo, "/git/commits/" + parent)
        need(previous.get("sha") == parent and match(HEX, previous.get("tree", {}).get("sha")) and
             text_at(api, repo, previous["tree"]["sha"], "VERSION")[0].strip() ==
             "2.8." + str(int(q["version"].split(".")[-1]) - 1), "APP03_PREVIOUS_VERSION")
    dev03_regular = repo == profile("DEV03")[0] and dev03_dual(q) and tuple(map(int, q["version"].split("."))) > (0, 1, 1)
    if dev03_regular:
        product, retain = dev03_proofs(q)
        parent = retain["head"]
        need(parent not in (q["source"], integrated_source) and
             [x["sha"] for x in integrated_commit.get("parents", [])] == [parent, q["source"]],
             "DEV03_PRODUCT_PARENTS")
        previous = get(api, repo, "/git/commits/" + parent)
        need(previous.get("sha") == parent and match(HEX, previous.get("tree", {}).get("sha")), "GIT_COMMIT_TREE")
        prior = text_at(api, repo, previous["tree"]["sha"], "VERSION")[0].strip()
        need(match(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", prior)
             and tuple(map(int, prior.split("."))) < tuple(map(int, q["version"].split("."))),
             "DEV03_PREVIOUS_VERSION")
        if product["head"] != parent:
            relation = get(api, repo, "/compare/" + product["head"] + "..." + parent)
            need(relation.get("too_large") is not True and relation.get("status") == "ahead"
                 and relation.get("behind_by") == 0 and relation.get("merge_base_commit", {}).get("sha") == product["head"],
                 "DEV03_CONTROL_ANCESTRY")
    app07_regular = app07_controlled(q) and repo == profile("APP07")[0]
    need(bool(allowed) or app06_regular_same_tree or app03_regular or dev02_regular_same_tree or dev03_regular or app07_regular or wordpress_same_tree or
         (reviewed and q["project"] in ("APP03", "DEV01", "APP08") and repo == profile(q["project"])[0]),
         "INTEGRATION_MODE_NOT_ADOPTED")
    comparison = get(api, repo, "/compare/" + q["source"] + "..." + integrated_source)
    need(comparison.get("too_large") is not True, "INTEGRATION_DIFF_TRUNCATED")
    need(comparison.get("status") == "ahead" and comparison.get("behind_by") == 0 and
         type(comparison.get("ahead_by")) is int and comparison["ahead_by"] >= 1 and
         comparison.get("merge_base_commit", {}).get("sha") == q["source"],
         "ORIGINAL_SOURCE_NOT_MERGED")

    original = tree_inventory(api, repo, q["tree"])
    integrated = tree_inventory(api, repo, integrated_tree)
    if theme_patch(q):
        need(wordpress_same_tree, "APP101_RELEASE_IDENTITY")
        theme_patch_identity(api, repo, q, source_commit, wordpress_owning_parent(q), original)
    changed = sorted(path for path in set(original) | set(integrated)
                     if original.get(path) != integrated.get(path))
    # Normal merges still require exact live main, tested source ancestry,
    # non-truncated complete tree inventory and zero changed blobs.
    # This is integration identity only, NEVER machine/hold/release admission.
    if ((q["project"] == "APP01" and repo == profile("APP01")[0] and integrated_tree == q["tree"])
            or app02_regular or app06_regular_same_tree or app03_regular or dev02_regular_same_tree or wordpress_same_tree):
        need(not changed, "INTEGRATION_IDENTICAL_TREE_INVENTORY")
        return
    if dev03_regular:
        # All product and authority blobs stay identical. The single existing
        # workflow may differ only by the actual first-parent owning control.
        need(set(changed) <= {DEV03_WORKFLOW}, "DEV03_CONTROL_DIFF")
        before, after = original.get(DEV03_WORKFLOW), integrated.get(DEV03_WORKFLOW)
        parent_files = tree_inventory(api, repo, previous["tree"]["sha"])
        need(all(v is not None and v[:2] == ("blob", "100644") and
                 type(v[3]) is int and 0 < v[3] <= 2*1024*1024 for v in (before, after))
             and after == parent_files.get(DEV03_WORKFLOW), "DEV03_CONTROL_BLOB")
        return
    if any(path in INTEGRATION_PROTECTED_PATHS for path in changed):
        raise ValueError("INTEGRATION_VERSION_DRIFT")
    if any(path.startswith(INTEGRATION_PROTECTED_PREFIXES) for path in changed):
        raise ValueError("INTEGRATION_AUTHORITY_DRIFT")
    if app07_regular:
        need(bool(changed) and set(changed) <= APP07_CONTROL_FILES, "REVIEWED_CONTROL_DIFF")
        history = reviewed_control_history(api, repo, q["source"], q["tree"], integrated_source, integrated_tree,
                                           None, original, integrated)
        product, retain = app07_owning_proofs(q)
        app07_original_release_origin(api, repo, q, source_commit, history, product, retain)
        return
    if reviewed:
        if app08_recovery(q):
            app08_recovery_identity(api, repo, q, original, integrated, changed)
        elif q["project"] == "DEV01":
            dev01_control_identity(api, repo, q, original, integrated, changed)
        else:
            app03_control_identity(api, repo, q, original, integrated, changed)
        return
    if app03_transition:
        need(set(changed) == allowed, "INTEGRATION_DIFF_NOT_WHITELISTED")
        need(original.get(APP03_REVIEWED_WORKFLOW) == APP03_WORKFLOW_BEFORE and
             integrated.get(APP03_REVIEWED_WORKFLOW) == APP03_WORKFLOW_AFTER,
             "APP03_REVIEWED_WORKFLOW_DRIFT")
        need(original.get(APP03_REVIEWED_ARCH) == APP03_ARCH_BEFORE and
             integrated.get(APP03_REVIEWED_ARCH) == APP03_ARCH_AFTER,
             "APP03_REVIEWED_ARCH_DRIFT")
        return
    if app06_transition:
        need(set(changed) == allowed, "INTEGRATION_DIFF_NOT_WHITELISTED")
        if integrated_tree == APP06_INTEGRATED_TREE:
            for path, (before, after) in APP06_CONTROL_DIFF.items():
                need(original.get(path) == before and integrated.get(path) == after,
                     "APP06_REVIEWED_CONTROL_DRIFT")
        else:
            app06_integrated_review(api, repo, q, original, integrated)
        return
    if dev01_transition:
        need(set(changed) == allowed, "INTEGRATION_DIFF_NOT_WHITELISTED")
        for path, (before, after) in DEV01_V085_CONTROL_DIFF.items():
            need(original.get(path) == before and integrated.get(path) == after,
                 "DEV01_REVIEWED_CONTROL_DRIFT")
        return
    if app08_transition:
        need(set(changed) == allowed, "INTEGRATION_DIFF_NOT_WHITELISTED")
        for path, (before, after) in APP08_V015_CONTROL_DIFF.items():
            need(original.get(path) == before and integrated.get(path) == after,
                 "APP08_REVIEWED_CONTROL_DRIFT")
        return
    need(len(changed) == 1 and changed[0] in allowed, "INTEGRATION_DIFF_NOT_WHITELISTED")
    path = changed[0]
    entry = integrated.get(path)
    if app02_transition:
        need(original.get(path) == APP02_WORKFLOW_BEFORE and
             entry == APP02_WORKFLOW_AFTER, "APP02_REVIEWED_WORKFLOW_DRIFT")
    else:
        need(original.get(path) is None and entry is not None and entry[0] == "blob" and
             entry[1] == "100644" and entry[3] <= 2 * 1024 * 1024,
             "INTEGRATION_DIFF_NOT_ADDITION")


def tree_entry(api, repo, tree, path, *, tree_cache=None):
    parts = path.split("/")
    for i, part in enumerate(parts):
        key = (repo, tree)
        if tree_cache is not None and key in tree_cache:
            row = tree_cache[key]
        else:
            row = get(api, repo, "/git/trees/" + tree)
            need(row.get("sha") == tree and row.get("truncated") is False, "TREE_INVENTORY")
            if tree_cache is not None:
                tree_cache[key] = row
        # Validate each path independently, even when the immutable tree is reused.
        entries = [x for x in row["tree"] if x.get("path") == part]
        need(len(entries) == 1 and match(HEX, entries[0].get("sha")), "TREE_PATH")
        x = entries[0]
        if i < len(parts) - 1:
            need(x.get("type") == "tree" and x.get("mode") == "040000", "TREE_DIRECTORY")
            tree = x["sha"]
        else:
            need(x.get("type") == "blob" and x.get("mode") in ("100644", "100755") and
                 type(x.get("size")) is int and 0 <= x["size"] <= MAX_FILE, "REGULAR_GIT_FILE")
            return x
    raise ValueError("EMPTY_PATH")


def blob_data(api, repo, row):
    b = get(api, repo, "/git/blobs/" + row["sha"])
    need(b.get("sha") == row["sha"] and b.get("size") == row["size"] and b.get("encoding") == "base64" and
         isinstance(b.get("content"), str), "BLOB_METADATA")
    raw = base64.b64decode("".join(b["content"].splitlines()), validate=True)
    need(len(raw) == row["size"] and blob(raw) == row["sha"], "GIT_BLOB_BYTES")
    return raw


def segmented_zip_scope(repo, a, q):
    # Existing approved release assets only. No arbitrary repository, name,
    # directory, executable, or new product permission is introduced.
    if q is None or q.get("project") not in PROFILES:
        return False
    path = a["path"]
    parent, sep, name = path.rpartition("/")
    return (repo == profile(q["project"])[0] and bool(sep) and
            parent in ("private-hold", "release-inputs/v" + q["version"]) and
            name.endswith(".zip") and name in names(q["project"], q["version"]))


def prepare_segmented_zip(repo, a, q, raw):
    """Pure transport encoder for an already-tested original, never a writer.

    Product native jobs can reuse this exact format in their own private hold.
    The caller's original receipt and owning acceptance remain mandatory;
    this helper neither grants write access nor declares a product PASS.
    """
    need(segmented_zip_scope(repo, a, q), "UPDATE_SHARD_SCOPE")
    need(isinstance(raw, bytes) and pos(a["bytes"]) and a["bytes"] <= MAX_FILE
         and len(raw) == a["bytes"] and sha(raw) == a["sha256"] and blob(raw) == a["blob"],
         "SEGMENT_ORIGINAL_IDENTITY")
    encoded_length = 4 * ((len(raw) + 2) // 3)
    total_lines = (encoded_length + APP01_UPDATE_LINE_LENGTH - 1) // APP01_UPDATE_LINE_LENGTH
    count = (total_lines + APP01_UPDATE_LINES_PER_CHUNK - 1) // APP01_UPDATE_LINES_PER_CHUNK
    need(1 <= count <= APP01_UPDATE_MAX_CHUNKS, "UPDATE_SHARD_CHUNK_LIMIT")
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            need(archive.testzip() is None, "UPDATE_ZIP_INTEGRITY")
    except (zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError):
        raise ValueError("UPDATE_ZIP_INTEGRITY") from None
    path = a["path"]
    directory = path[:-4] + ".base64"
    manifest_path = directory + "/manifest.json"
    encoded = base64.b64encode(raw).decode("ascii")
    lines = [encoded[i:i + APP01_UPDATE_LINE_LENGTH]
             for i in range(0, len(encoded), APP01_UPDATE_LINE_LENGTH)]
    members, chunks = {}, []
    for index in range(count):
        part = lines[index * APP01_UPDATE_LINES_PER_CHUNK:(index + 1) * APP01_UPDATE_LINES_PER_CHUNK]
        body = "\n".join(part).encode("ascii")
        name = directory + "/part-" + str(index + 1).zfill(4) + ".txt"
        members[name] = body
        chunks.append(dict(index=index + 1, path=name, blob=blob(body), bytes=len(body),
                           lines=len(part), chars=sum(map(len, part))))
    identity = dict(project=q["project"], version=q["version"], asset_path=path,
                    encoding="base64", line_length=APP01_UPDATE_LINE_LENGTH, chunk_count=count,
                    original_bytes=a["bytes"], original_sha256=a["sha256"], original_git_blob_sha=a["blob"])
    manifest = dict(identity, schema=APP01_UPDATE_MANIFEST_SCHEMA, lines_per_chunk=APP01_UPDATE_LINES_PER_CHUNK,
                    total_base64_chars=encoded_length, total_lines=total_lines, chunks=chunks)
    body = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    need(len(body) <= 256 * 1024, "UPDATE_SHARD_MANIFEST_LIMIT")
    members[manifest_path] = body
    pointer = dict(identity, schema=APP01_UPDATE_POINTER_SCHEMA, manifest=manifest_path,
                   manifest_blob=blob(body), manifest_bytes=len(body), manifest_sha256=sha(body))
    members[path] = json.dumps(pointer, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return members


def read_base64_shards(api, repo, inventory, a, q, emit=False):
    need(segmented_zip_scope(repo, a, q), "UPDATE_SHARD_SCOPE")
    asset_path = a["path"]
    shard_dir = asset_path[:-4] + ".base64"
    manifest_path = shard_dir + "/manifest.json"

    pointer_row = inventory.get(asset_path)
    need(pointer_row is not None and pointer_row[0] == "blob" and
         pointer_row[1] == "100644" and pointer_row[3] <= 4096,
         "UPDATE_SHARD_POINTER")
    pointer_raw = blob_data(api, repo, {"sha": pointer_row[2], "size": pointer_row[3]})
    try:
        pointer = load(pointer_raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, TypeError):
        raise ValueError("UPDATE_SHARD_POINTER_FORMAT") from None
    pointer_fields = {
        "schema", "project", "version", "asset_path", "manifest",
        "manifest_blob", "manifest_bytes", "manifest_sha256", "encoding",
        "line_length", "chunk_count", "original_bytes", "original_sha256",
        "original_git_blob_sha",
    }
    need(isinstance(pointer, dict) and set(pointer) == pointer_fields,
         "UPDATE_SHARD_POINTER_FIELDS")
    need(pointer["schema"] == APP01_UPDATE_POINTER_SCHEMA and
         pointer["project"] == q["project"] and pointer["version"] == q["version"] and
         pointer["asset_path"] == asset_path and pointer["manifest"] == manifest_path and
         pointer["encoding"] == "base64" and
         pointer["line_length"] == APP01_UPDATE_LINE_LENGTH and
         pointer["original_bytes"] == a["bytes"] and
         pointer["original_sha256"] == a["sha256"] and
         pointer["original_git_blob_sha"] == a["blob"] and
         match(HEX, pointer["manifest_blob"]) and
         match(DIGEST, pointer["manifest_sha256"]) and
         type(pointer["manifest_bytes"]) is int and 0 < pointer["manifest_bytes"] <= 256 * 1024 and
         type(pointer["chunk_count"]) is int and
         1 <= pointer["chunk_count"] <= APP01_UPDATE_MAX_CHUNKS,
         "UPDATE_SHARD_POINTER_IDENTITY")

    manifest_row = inventory.get(manifest_path)
    need(manifest_row is not None and manifest_row[0] == "blob" and
         manifest_row[1] == "100644" and
         manifest_row[2] == pointer["manifest_blob"] and
         manifest_row[3] == pointer["manifest_bytes"],
         "UPDATE_SHARD_MANIFEST_BLOB")
    manifest_raw = blob_data(api, repo, {"sha": manifest_row[2], "size": manifest_row[3]})
    need(sha(manifest_raw) == pointer["manifest_sha256"], "UPDATE_SHARD_MANIFEST_SHA256")
    try:
        manifest = load(manifest_raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, TypeError):
        raise ValueError("UPDATE_SHARD_MANIFEST_FORMAT") from None
    manifest_fields = {
        "schema", "project", "version", "asset_path", "encoding",
        "line_length", "lines_per_chunk", "total_base64_chars", "total_lines",
        "chunk_count", "original_bytes", "original_sha256",
        "original_git_blob_sha", "chunks",
    }
    need(isinstance(manifest, dict) and set(manifest) == manifest_fields,
         "UPDATE_SHARD_MANIFEST_FIELDS")
    need(manifest["schema"] == APP01_UPDATE_MANIFEST_SCHEMA and
         manifest["project"] == q["project"] and manifest["version"] == q["version"] and
         manifest["asset_path"] == asset_path and manifest["encoding"] == "base64" and
         manifest["line_length"] == APP01_UPDATE_LINE_LENGTH and
         manifest["lines_per_chunk"] == APP01_UPDATE_LINES_PER_CHUNK and
         manifest["chunk_count"] == pointer["chunk_count"] and
         manifest["original_bytes"] == a["bytes"] and
         manifest["original_sha256"] == a["sha256"] and
         manifest["original_git_blob_sha"] == a["blob"],
         "UPDATE_SHARD_MANIFEST_IDENTITY")

    total_lines = manifest["total_lines"]
    total_chars = manifest["total_base64_chars"]
    chunks = manifest["chunks"]
    need(type(total_lines) is int and total_lines > 0 and
         type(total_chars) is int and total_chars == 4 * ((a["bytes"] + 2) // 3) and
         isinstance(chunks, list) and len(chunks) == pointer["chunk_count"] and
         total_lines == (total_chars + APP01_UPDATE_LINE_LENGTH - 1) // APP01_UPDATE_LINE_LENGTH and
         pointer["chunk_count"] == (total_lines + APP01_UPDATE_LINES_PER_CHUNK - 1) // APP01_UPDATE_LINES_PER_CHUNK,
         "UPDATE_SHARD_TOTALS")

    expected_paths = set()
    encoded_lines = []
    seen_lines = 0
    seen_chars = 0
    for index, item in enumerate(chunks, 1):
        need(isinstance(item, dict) and
             set(item) == {"index", "path", "blob", "bytes", "lines", "chars"},
             "UPDATE_SHARD_ENTRY_FIELDS")
        expected_path = shard_dir + "/part-" + str(index).zfill(4) + ".txt"
        need(type(item["index"]) is int and item["index"] == index and
             item["path"] == expected_path,
             "UPDATE_SHARD_ORDER")
        need(match(HEX, item["blob"]) and
             type(item["bytes"]) is int and item["bytes"] > 0 and
             type(item["lines"]) is int and type(item["chars"]) is int,
             "UPDATE_SHARD_ENTRY_IDENTITY")
        expected_lines = min(APP01_UPDATE_LINES_PER_CHUNK, total_lines - seen_lines)
        need(item["lines"] == expected_lines and
             item["bytes"] == item["chars"] + item["lines"] - 1 and
             (item["lines"] - 1) * APP01_UPDATE_LINE_LENGTH < item["chars"] <=
             item["lines"] * APP01_UPDATE_LINE_LENGTH,
             "UPDATE_SHARD_ENTRY_SIZE")
        row = inventory.get(expected_path)
        need(row is not None and row == ("blob", "100644", item["blob"], item["bytes"]),
             "UPDATE_SHARD_BLOB_IDENTITY")
        raw_chunk = blob_data(api, repo, {"sha": row[2], "size": row[3]})
        try:
            chunk_text = raw_chunk.decode("ascii")
        except UnicodeDecodeError:
            raise ValueError("UPDATE_SHARD_ASCII") from None
        need("\r" not in chunk_text and not chunk_text.endswith("\n") and
             len(chunk_text) == item["bytes"] and len(raw_chunk) == item["bytes"],
             "UPDATE_SHARD_TEXT_SIZE")
        lines = chunk_text.split("\n")
        need(len(lines) == item["lines"] and
             sum(len(line) for line in lines) == item["chars"],
             "UPDATE_SHARD_LINE_COUNT")
        for offset, line in enumerate(lines):
            global_line = seen_lines + offset
            if global_line < total_lines - 1:
                need(len(line) == APP01_UPDATE_LINE_LENGTH and
                     match(r"[A-Za-z0-9+/]{128}", line),
                     "UPDATE_SHARD_LINE_FORMAT")
            else:
                need(1 <= len(line) <= APP01_UPDATE_LINE_LENGTH and
                     (match(r"[A-Za-z0-9+/]{1,128}", line) or
                      match(r"[A-Za-z0-9+/]{1,127}={1,2}", line)),
                     "UPDATE_SHARD_FINAL_LINE_FORMAT")
        encoded_lines.extend(lines)
        seen_lines += len(lines)
        seen_chars += item["chars"]
        expected_paths.add(expected_path)

    present_paths = {path for path in inventory
                     if path.startswith(shard_dir + "/") and path != manifest_path}
    need(present_paths == expected_paths, "UPDATE_SHARD_INVENTORY")
    need(seen_lines == total_lines and seen_chars == total_chars,
         "UPDATE_SHARD_TOTALS")
    encoded = "".join(encoded_lines)
    need(len(encoded) == total_chars, "UPDATE_SHARD_BASE64_LENGTH")
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (ValueError, TypeError):
        raise ValueError("UPDATE_SHARD_BASE64_DECODE") from None
    need(len(raw) == a["bytes"], "ORIGINAL_BYTES")
    need(sha(raw) == a["sha256"], "ORIGINAL_SHA256")
    need(blob(raw) == a["blob"], "ORIGINAL_GIT_BLOB")
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            need(archive.testzip() is None, "UPDATE_ZIP_INTEGRITY")
    except (zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError):
        raise ValueError("UPDATE_ZIP_INTEGRITY") from None
    if emit:
        # Keep the original APP01 evidence labels for the existing consumer.
        legacy = q["project"] == "APP01" and asset_path == "private-hold/VF_Start_V" + q["version"] + "_UPDATE.zip"
        label = "UPDATE" if legacy else "ASSET"
        print("SHARED_PUBLISHER_" + label + "_REASSEMBLED=PASS;STORAGE=SEGMENTED_BASE64;CHUNKS=" +
              str(len(chunks)) + ";BYTES=" + str(len(raw)) + ";SHA256=" + sha(raw) +
              ";GIT_BLOB=" + blob(raw), flush=True)
        print("SHARED_PUBLISHER_" + label + "_ZIP_INTEGRITY=PASS", flush=True)
    return raw


def read_blob(api, repo, tree, a, q=None, emit=False, *, tree_cache=None):
    # Preserve the original APP01 tree/inventory checks. Other direct Git
    # blobs keep the existing hierarchical lookup and regular-file check.
    legacy = (q is not None and q.get("project") == "APP01" and
              a["path"] == "private-hold/VF_Start_V" + q["version"] + "_UPDATE.zip")
    if legacy:
        inventory = tree_inventory(api, repo, tree)
        entry = inventory.get(a["path"])
        need(entry is not None and entry[0] == "blob" and entry[1] == "100644",
             "ORIGINAL_TREE_ENTRY")
        if entry[2] == a["blob"] and entry[3] == a["bytes"]:
            raw = blob_data(api, repo, {"sha": entry[2], "size": entry[3]})
            need(sha(raw) == a["sha256"], "ORIGINAL_SHA256")
            return raw
        return read_base64_shards(api, repo, inventory, a, q, emit)
    row = (tree_entry(api, repo, tree, a["path"], tree_cache=tree_cache)
           if tree_cache is not None else tree_entry(api, repo, tree, a["path"]))
    if (row["sha"] != a["blob"] or row["size"] != a["bytes"]) and segmented_zip_scope(repo, a, q):
        inventory = tree_inventory(api, repo, tree)
        need(inventory.get(a["path"]) == ("blob", row["mode"], row["sha"], row["size"]),
             "ORIGINAL_TREE_ENTRY")
        return read_base64_shards(api, repo, inventory, a, q, emit)
    need(row["sha"] == a["blob"] and row["size"] == a["bytes"], "ORIGINAL_TREE_ENTRY")
    raw = blob_data(api, repo, row)
    need(sha(raw) == a["sha256"], "ORIGINAL_SHA256")
    return raw


def text_at(api, repo, tree, path):
    row = tree_entry(api, repo, tree, path)
    need(row["size"] <= 2 * 1024 * 1024, "AUTHORITY_SIZE")
    return blob_data(api, repo, row).decode("utf-8"), row["sha"]


def gov_registry(api, gov):
    main_is(api, GOV, gov)
    g = get(api, GOV, "/git/commits/" + gov)
    need(g.get("sha") == gov and match(HEX, g.get("tree", {}).get("sha")), "GOV_COMMIT")
    gt = g["tree"]["sha"]
    current, _ = text_at(api, GOV, gt, "CURRENT.md")
    need("skill-release" in current and "Formal Release" in current, "GOV_CURRENT")
    registry = load(text_at(api, GOV, gt, REGISTRY)[0])
    need(registry.get("schema") == "vf.git-repository-registry.v1", "GOV_REGISTRY_SCHEMA")
    return registry


def registry_scope(registry, project):
    repo, rid, protocol, _ = profile(project)
    rows = [r for r in registry["repositories"] if r.get("repository_id") == rid]
    role = {"estate_role": "INFRASTRUCTURE"} if project == "SYS02" else {"project_id": protocol}
    need(len(rows) == 1 and all(rows[0].get(k) == v for k,v in {
         "repository": repo, "visibility": "private", **role,
         "expected_default_branch": "main", "lifecycle": "ACTIVE",
         "route_status": "CURRENT_ROUTE", "source_class": "VF_OWNED"}.items()), "GOV_SCOPE")


def gov_owning(api, q):
    registry_scope(gov_registry(api, q["gov"]), q["project"])
    repo = scope(api, q["project"])
    main_identity(api, repo, q)
    version_path = "update-core/php/VERSION" if sys02_module(q) else "VERSION"
    need(text_at(api, repo, q["tree"], version_path)[0].strip() == q["version"], "OWNING_VERSION")
    need(text_at(api, repo, q["tree"], "docs/authority/CURRENT.md")[1] == q["owning"], "OWNING_CURRENT")
    hold = commit_tree(api, repo, q["hold"], q["hold_tree"])
    cmp = get(api, repo, "/compare/" + q["source"] + "..." + q["hold"])
    need(cmp.get("status") == "ahead" and cmp.get("merge_base_commit", {}).get("sha") == q["source"], "HOLD_SOURCE_ANCESTRY")
    if sys02_module(q):
        need([p.get("sha") for p in hold.get("parents", [])] == [q["source"]], "SYS02_HOLD_PARENT")
        ref = get(api, repo, "/git/ref/heads/hold/update-core-php-v" + q["version"] + "-" + q["source"][:7])
        need(ref.get("object", {}).get("sha") == q["hold"], "SYS02_HOLD_REF")
        original = tree_inventory(api, repo, q["tree"])
        retained = tree_inventory(api, repo, q["hold_tree"])
        expected = {x["path"] for x in q["assets"]} | {"release-hold/MODULE_CANDIDATE.json", "release-hold/SHA256SUMS"}
        need(not (set(original) & expected) and set(retained) == set(original) | expected and
             all(retained[k] == v for k,v in original.items()) and
             all(retained[k][:2] == ("blob", "100644") for k in expected), "SYS02_HOLD_DIFF")
    if app08_recovery(q):
        need([p.get("sha") for p in hold.get("parents", [])] == [q["source"]], "APP08_RECOVERY_HOLD_PARENT")
        ref=get(api,repo,"/git/ref/heads/private-hold/app08-v"+q["version"])
        need(ref.get("ref")=="refs/heads/private-hold/app08-v"+q["version"] and ref.get("object",{}).get("sha")==q["hold"],"APP08_RECOVERY_HOLD_REF")
    if app07_controlled(q):
        need([p.get("sha") for p in hold.get("parents", [])] == [q["source"]], "APP07_HOLD_PARENT")
        ref = get(api, repo, "/git/ref/heads/private-hold/app07-v" + q["version"])
        need(ref.get("object", {}).get("sha") == q["hold"], "APP07_HOLD_REF")
    if app101_release_transition(q) or theme_patch(q):
        need([p.get("sha") for p in hold.get("parents",[])]==[q["source"]],"APP101_HOLD_PARENT")
        ref=get(api,repo,"/git/ref/heads/private-hold/app101-v"+q["version"])
        need(ref.get("object",{}).get("sha")==q["hold"],"APP101_HOLD_REF")
    if dev03_dual(q):
        need([p.get("sha") for p in hold.get("parents", [])] == [q["source"]], "DEV03_HOLD_PARENT")
        ref = get(api, repo, "/git/ref/heads/private-hold/dev03-v" + q["version"])
        need(ref.get("object", {}).get("sha") == q["hold"], "DEV03_HOLD_REF")
    return repo


def app07_missing_ref_recovery(q, product, retain):
    """Exact proven pre-push missing-reservation origin, not a generic failed Run."""
    identity = {"project":"APP07","version":"0.1.7","source":"e6a00e6dd8b9d9ea7979983d169bc650daa47799","tree":"8a6ebd29db0ba2d2a6b908fec282595a86fca84c","hold":"9443726e21e8e1708840d0372e31f53243b24018","hold_tree":"ece12680757f21361cf19402442a42726ad22cd3"}
    return (all(q.get(k) == v for k, v in identity.items())
            and product["run"] == 52146900109 and product["job"] == 161248550689
            and product["head"] == q["source"] and product["attempt"] == 1
            and retain["run"] == 52151043989 and retain["job"] == 161261791750
            and retain["head"] == "40bf4419226689713518916d4d7b44168359f691" and retain["attempt"] == 1
            and match(HEX, q.get("integrated_source")) and match(HEX, q.get("integrated_tree"))
            and (q["integrated_source"] != retain["head"]
                 or q["integrated_tree"] == "65fe58bee1f7c535d0d9b66cdb4a7d615a689acc"))


def app07_missing_ref_origin(q, old_jobs, new_jobs, product, retain, product_raw, failed_raw, raw):
    def job(rows, jid, name, proof, conclusion, required, failures=()):
        found = [j for j in rows if j.get("id") == jid and j.get("name") == name
                 and j.get("run_id") == proof["run"] and j.get("head_sha") == proof["head"]
                 and j.get("status") == "completed" and j.get("conclusion") == conclusion
                 and j.get("runner_id") == 21 and j.get("runner_name") == "VF-P01-HyperV"
                 and j.get("labels") == ["vf-p01"]]
        need(len(found) == 1, "APP07_MISSING_REF_JOBS")
        rows = found[0].get("steps", [])
        steps = {s["name"]: s["conclusion"] for s in rows}
        need(len(rows) == len(steps) and all(steps.get(n) == "success" for n in required)
             and all(c in ("success", "skipped", "failure") for c in steps.values())
             and {n for n,c in steps.items() if c == "failure"} == set(failures),
             "APP07_MISSING_REF_STEPS")

    def skipped(rows, proof, inventory):
        for jid,name in inventory:
            found = [j for j in rows if j.get("id") == jid and j.get("name") == name
                     and j.get("run_id") == proof["run"] and j.get("head_sha") == proof["head"]
                     and j.get("status") == "completed" and j.get("conclusion") == "skipped"
                     and not j.get("runner_id") and not j.get("runner_name") and not j.get("steps")]
            need(len(found) == 1, "APP07_MISSING_REF_JOBS")

    need(len(old_jobs) == len(new_jobs) == 3, "APP07_MISSING_REF_JOBS")
    job(old_jobs, product["job"], "native-heavy", product, "success", (
        "Trusted exact native request and fresh workspace",
        "Exact native Git checkout (no external Action download)", APP07_PRODUCT_STEP,
        "Retain qualified original spool for same-run private Hold", "Always erase only admitted checkout"))
    common = ("Reserve run-owned Hold workspace", "Read pinned shared Hold transport",
              "Clean only run-owned shared checkout")
    job(old_jobs, 161249917355, "retained-stable-originals", product, "failure",
        common, (APP07_RETAIN_STEP,))
    job(new_jobs, retain["job"], "retained-stable-originals", retain, "success",
        common + (APP07_RETAIN_STEP,))
    skipped(old_jobs, product, ((161249919972,"retained-development-experience"),))
    skipped(new_jobs, retain, ((161261793252,"native-heavy"),
                               (161261793556,"retained-development-experience")))
    # Reuse existing strict timestamped, uncolored log parsing.
    pl = app08_log_lines(product_raw, "native-heavy")
    need(all(pl.count(x) == 1 for x in ("VF_NATIVE_SOURCE="+q["source"], "VF_NATIVE_TREE="+q["tree"],
        "P11_PREPUBLICATION_LOCAL_TRANSACTION=PASS;FROM=0.1.5;TO=0.1.7;REMOTE_APPLY_NOT_CLAIMED",
        "VF_STABLE_FINAL_ORIGINALS=PASS;VERSION=0.1.7",
        "VF_STABLE_ORIGINAL_SPOOL=READY;NO_ARTIFACT_UPLOAD", "VF_NATIVE_WORKSPACE_CLEANUP=PASS")),
        "APP07_MISSING_REF_PRODUCT_LOG")
    fl = app08_log_lines(failed_raw, "retained-stable-originals")
    ledgers = [load(v.strip().removeprefix("VF_ACCEPTED_ORIGINALS: ")) for v in fl
               if v.strip().startswith("VF_ACCEPTED_ORIGINALS: ")]
    ledger = {file_name(a):{k:a[k] for k in ("bytes","sha256","blob")} for a in q["assets"]}
    need(ledgers == [dict(project="APP07",version=q["version"],source=q["source"],tree=q["tree"],
                         main=q["source"],main_tree=q["tree"],pr=184,run_id=product["run"],assets=ledger)],
         "APP07_MISSING_REF_LEDGER")
    seq = [(i,m.group(1)) for i,v in enumerate(fl)
           if (m:=re.search(r'shared_private_hold[.]py", line [0-9]+, in (retain|check_reserved|checked_ref)$',v))]
    http = [i for i,v in enumerate(fl) if v=="urllib.error.HTTPError: HTTP Error 404: Not Found"]
    need(any(a<b<c<d for a,x in seq for b,y in seq for c,z in seq for d in http
             if (x,y,z)==("retain","check_reserved","checked_ref"))
         and all(v=="urllib.error.HTTPError: HTTP Error 404: Not Found" for v in fl
                 if v.startswith("urllib.error.HTTPError:"))
         and fl.count("VF_STABLE_HOLD_WORKSPACE_CLEANUP=PASS")==1
         and not any(v.startswith(("VF_STABLE_HOLD=PASS","VF_STABLE_REMOTE_ORIGINALS=")) for v in fl),
         "APP07_MISSING_REF_FAILURE_LOG")
    lines = app08_log_lines(raw, "retained-stable-originals")
    need(all(lines.count(x)==1 for x in ("VF_STABLE_MISSING_REF_RECOVERY_PREFLIGHT=PASS",
             "VF_STABLE_HOLD_WORKSPACE_CLEANUP=PASS")), "APP07_MISSING_REF_RETAIN_LOG")
    return 161249917355, lines


def app07_recovery_witness(q, old_jobs, new_jobs, raw, *, product_raw=None, failed_raw=None):
    product, retain = app07_owning_proofs(q)
    need(product["run"] != retain["run"], "APP07_RECOVERY_SCOPE")
    if app07_missing_ref_recovery(q, product, retain):
        old_id, lines = app07_missing_ref_origin(q, old_jobs, new_jobs, product, retain, product_raw, failed_raw, raw)
    else:
        need(product_raw is None and failed_raw is None, "APP07_RECOVERY_SCOPE")
        old = [j for j in old_jobs if j.get("name") == "retained-stable-originals"
               and j.get("status") == "completed" and j.get("conclusion") == "cancelled"
               and not j.get("runner_id") and not j.get("runner_name") and not j.get("steps")
               and set(j.get("labels", [])) == {"self-hosted", "Linux", "X64", "vf-p01"}]
        skipped = [j for j in new_jobs if j.get("name") == "native-heavy"
                   and j.get("status") == "completed" and j.get("conclusion") == "skipped"
                   and not j.get("runner_id") and not j.get("runner_name") and not j.get("steps")]
        need(len(old_jobs) == len(new_jobs) == 2 and len(old) == len(skipped) == 1
             and pos(old[0].get("id")) and old[0]["id"] not in (product["job"], retain["job"]),
             "APP07_RECOVERY_ZERO_STEP")
        # Use only timestamped records from the already-bound retention job.
        # gh run view can add job/step display labels; never count script echoes.
        need(type(raw) is bytes and 0 < len(raw) <= 64 * 1024 * 1024, "APP07_HISTORY_LOG_SIZE")
        lines = []
        for line in raw.decode("utf-8", errors="replace").splitlines():
            m = re.fullmatch(r"(?:retained-stable-originals\t[^\t]+\t)?\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z (.*)", line)
            if m:
                lines.append(re.sub(r"\x1b\[[0-9;]+m", "", m.group(1)).strip(" \t"))
        old_id = old[0]["id"]
    origin = "VF_STABLE_HOLD_RECOVERY_ORIGIN=PASS;RUN=" + str(product["run"]) + ";JOB=" + str(product["job"]) + ";OLD_HOLD_JOB=" + str(old_id)
    passed = "VF_STABLE_HOLD=PASS;ORIGIN_JOB=" + str(product["job"])
    witnesses = [x.removeprefix("VF_STABLE_REMOTE_ORIGINALS=") for x in lines if x.startswith("VF_STABLE_REMOTE_ORIGINALS=")]
    need(lines.count(origin) == lines.count(passed) == len(witnesses) == 1, "APP07_RECOVERY_LOG")
    row = load(witnesses[0])
    repo, rid, _, _ = profile("APP07")
    need(isinstance(row, dict) and row.get("repository") == repo and row.get("repository_id") == rid
         and row.get("ref") == "refs/heads/private-hold/app07-v" + q["version"]
         and all(row.get(k) == q[k] for k in ("source", "tree", "hold", "hold_tree"))
         and isinstance(row.get("assets"), list) and len(row["assets"]) == len(q["assets"])
         and {file_name(a): a for a in row["assets"]} == assets(q), "APP07_RECOVERY_BYTES")


def sys02_consumer_lines(raw):
    # GitHub CLI can prepend job/step display labels to timestamped records.
    need(type(raw) is bytes and 0 < len(raw) <= 64 * 1024 * 1024, "SYS02_CONSUMER_LOG")
    lines = []
    for line in raw.decode("utf-8", errors="replace").splitlines():
        m = re.fullmatch(r"(?:native-heavy\t[^\t]+\t)?\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z (.*)", line)
        if m:
            lines.append(re.sub(r"\x1b\[[0-9;]+m", "", m.group(1)).strip(" \t"))
    return lines


def sys02_consumer_proof(api, q, repo, proof, run, job):
    consumer_repo = scope(api, "APP08")
    need(run.get("event") == "issue_comment" and run.get("head_branch") == "main" and
         run.get("path", "").split("@")[0] == ".github/workflows/vf-native-heavy.yml" and
         owner(run.get("actor", {})) and owner(run.get("triggering_actor", {})) and
         job.get("name") == "native-heavy" and all(
             any(x.get("name") == step and x.get("conclusion") == "success" for x in job.get("steps", []))
             for step in ("Trusted Owner event and exact request identity",
                          "Verify live same-repository Owner PR identity",
                          "Exact native Git checkout (no external Action download)",
                          SYS02_CONSUMER_STEP, "Always erase only admitted checkout")),
         "SYS02_CONSUMER_PROOF")
    origin = commit_tree(api, consumer_repo, q["consumer_source"], q["consumer_tree"])
    inventory = tree_inventory(api, consumer_repo, q["consumer_tree"])
    transport = ("GitHubClient.php", "RepositoryIdentity.php")
    legacy = transport + ("UpdateCore.php", "UpgradeConfirmation.php")
    tracked = {k for k in inventory if k.startswith("vendor/")}
    modern = tracked == {"vendor/" + name for name in transport}
    need(modern or tracked == {"vendor/" + name for name in legacy}, "SYS02_CONSUMER_BYTES")
    if modern:
        # The issued browser exercise is trusted only on the exact merged control.
        need(proof["head"] == run.get("head_sha") == q["consumer_source"]
             and len(origin.get("parents", [])) == 2 and
             any(x.get("name") == "Exact native Git checkout of trusted specialist control"
                 and x.get("conclusion") == "success" for x in job["steps"]), "SYS02_CONSUMER_PROOF")
    blobs = []
    cache = {}
    for name in (transport if modern else legacy):
        owning = tree_entry(api, repo, q["tree"], "update-core/php/src/" + name, tree_cache=cache)
        consumer = inventory["vendor/" + name]
        need(consumer[:2] == ("blob", "100644") and consumer[3] > 0
             and owning["sha"] == consumer[2], "SYS02_CONSUMER_BYTES")
        blobs.append(consumer[2])
    # Select the existing exact-attempt reader before the request; never fallback.
    raw = exact_history_log(consumer_repo, proof["run"], proof["job"])
    lines = sys02_consumer_lines(raw)
    markers = ("VF_NATIVE_SOURCE=" + q["consumer_source"], "VF_NATIVE_TREE=" + q["consumer_tree"],
               "P12_LIVE_ORIGINAL_FULL=PASS", "P12_LIVE_ORIGINAL_INSTALL=PASS",
               ("P12_LIVE_EXACT_TRANSPORT_OVERLAY=PASS" if modern else "P12_LIVE_EXACT_CONFIRMATION_OVERLAY=PASS"),
               "P12_LIVE_READ_AUTH_AND_SENTINEL=PASS",
               "P12_LIVE_OFFICIAL_ASSET_AND_ROLLBACK=PASS", "P12_LIVE_BROWSER_CLICK_AND_REFRESH=PASS",
               "P12_LIVE_SAME_VERSION_NO_REPEAT=PASS", "P12_LIVE_DATA_BACKUP_AND_PERSISTED_RECEIPT=PASS",
               "VF_NATIVE_WORKSPACE_CLEANUP=PASS")
    if modern:
        # The two runtime class blobs must match BOTH trees. The owning module
        # version and complete ZIP contents are still checked independently.
        identity = "P12_SYS02_MODULE=" + ":".join((q["version"], q["source"], q["tree"]))
        need([x for x in lines if x.startswith("P12_SYS02_MODULE=")] == [identity],
             "SYS02_CONSUMER_LOG")
        binding = "P12_SYS02_TRANSPORT_BLOBS=" + " ".join(blobs)
        need([x for x in lines if x.startswith("P12_SYS02_TRANSPORT_BLOBS=")] == [binding],
             "SYS02_CONSUMER_LOG")
        markers += ("P12_SYS02_ISSUED_PREDECESSOR_LIVE_CONSUMER=PASS",)
    else:
        markers += ("P12_SYS02_" + q["version"].replace(".", "") + "_ISSUED_PREDECESSOR_LIVE_CONSUMER=PASS",)
    need(all(lines.count(x) == 1 for x in markers), "SYS02_CONSUMER_LOG")


def proof_refs(api, q, repo):
    app07 = app07_owning_proofs(q) if app07_controlled(q) else None
    split = app07 is not None and app07[0]["run"] != app07[1]["run"]
    missing_ref = split and app07_missing_ref_recovery(q, *app07)
    app07_jobs = {}
    app08 = app08_recovery_request(q) if app08_recovery(q) else None
    app08_jobs = {}
    # The exact Owner GO independently approves semantic applicability and
    # source/asset relation; generic transport checks the actual cited jobs,
    # never claims that arbitrary success replaces owning product acceptance.
    for p in q["proofs"]:
        if sys02_module(q) and p["repo"] == "APP08":
            rrepo, rid = profile("APP08")[:2]
        else:
            rrepo, rid = (REPO, RID) if p["repo"] == "SYS03" else (repo, profile(q["project"])[1])
        r = get(api, rrepo, "/actions/runs/" + str(p["run"]))
        j = get(api, rrepo, "/actions/runs/" + str(p["run"]) + "/attempts/" + str(p["attempt"]) + "/jobs?per_page=100")
        expected_outcome = ("failure" if app08 and p == app08[1] else
                            ("failure" if missing_ref else "cancelled") if split and p == app07[0] else "success")
        need(r.get("id") == p["run"] and r.get("repository", {}).get("id") == rid and r.get("head_sha") == p["head"] and
             r.get("run_attempt") == p["attempt"] and r.get("status") == "completed" and r.get("conclusion") == expected_outcome and
             j.get("total_count", 101) == len(j.get("jobs", [])) <= 100, "PROOF_RUN")
        found = [x for x in j["jobs"] if x.get("id") == p["job"]]
        need(len(found) == 1 and found[0].get("run_id") == p["run"] and found[0].get("conclusion") == "success" and
             any(x.get("name") == p["step"] and x.get("conclusion") == "success" for x in found[0].get("steps", [])), "PROOF_JOB")
        if app08 and p["repo"]=="OWNING":
            workflow=".github/workflows/ci.yml" if p==app08[2] else APP08_RECOVERY_WORKFLOW
            need(r.get("event")=="issue_comment" and r.get("head_branch")=="main"
                 and r.get("path","").split("@")[0]==workflow and owner(r.get("actor",{}))
                 and owner(r.get("triggering_actor",{})), "APP08_RECOVERY_RUN")
            app08_jobs[p["step"]]=j["jobs"]
        if sys02_module(q) and p["repo"] == "APP08":
            sys02_consumer_proof(api, q, repo, p, r, found[0])
        if app07 is not None and p["repo"] == "OWNING":
            retain = p["step"] == APP07_RETAIN_STEP
            job = found[0]
            if split:
                app07_jobs[p["step"]] = j["jobs"]
                if retain:
                    need(job.get("labels") == ["vf-p01"], "APP07_RECOVERY_ROUTING")
            checks = (("Reserve run-owned Hold workspace", "Read pinned shared Hold transport",
                       APP07_RETAIN_STEP, "Clean only run-owned shared checkout") if retain else
                      ("Trusted exact native request and fresh workspace",
                       "Exact native Git checkout (no external Action download)",
                       APP07_PRODUCT_STEP, "Retain qualified original spool for same-run private Hold",
                       "Always erase only admitted checkout"))
            need(r.get("event") == "issue_comment" and r.get("head_branch") == "main"
                 and r.get("path", "").split("@")[0] == ".github/workflows/vf-native-heavy.yml"
                 and owner(r.get("actor", {})) and owner(r.get("triggering_actor", {}))
                 and job.get("name") == ("retained-stable-originals" if retain else "native-heavy")
                 and job.get("runner_name") == "VF-P01-HyperV"
                 and all(any(s.get("name") == name and s.get("conclusion") == "success"
                             for s in job.get("steps", [])) for name in checks), "APP07_MACHINE_PROOF")
        if (app101_release_transition(q) or theme_patch(q)) and p["repo"]=="OWNING":
            retain=p["step"]==APP101_RETAIN_STEP
            job=found[0]
            steps=(APP101_RETAIN_STEP,) if retain else (
                "Admit exact same-repository Owner request","Verify exact issued APP101 predecessor original",
                APP101_PRODUCT_STEP,"Always clean this admitted checkout")
            need(r.get("event")=="issue_comment" and r.get("head_branch")=="main" and
                 r.get("path","").split("@")[0]==APP101_RELEASE_FLOW and
                 owner(r.get("actor",{})) and owner(r.get("triggering_actor",{})) and
                 job.get("name")==("retain-version-package" if retain else "native") and
                 job.get("runner_name")=="VF-S01-C01-HyperV" and all(
                     any(x.get("name")==step and x.get("conclusion")=="success" for x in job.get("steps",[]))
                     for step in steps),"APP101_MACHINE_PROOF")
            if theme_patch(q):
                raw = get(api, repo, "/actions/jobs/"+str(job["id"])+"/logs", binary=True)
                spec = assets(q)["vf-tools-theme_V"+q["version"]+".zip"]
                if retain:
                    product = next(v for v in q["proofs"] if v["step"] == APP101_PRODUCT_STEP)
                    marker = ("APP101_VERSION_HOLD=PASS;RUN="+str(p["run"])+";JOB="+str(product["job"])
                              +";HOLD="+q["hold"]+";TREE="+q["hold_tree"]+";FILES=3;ISSUED=NO")
                else:
                    marker = ("APP101_VERSION_UPGRADE=PASS;SOURCE="+q["source"]+";TREE="+q["tree"]
                              +";BYTES="+str(spec["bytes"])+";SHA256="+spec["sha256"]+";ISSUED=NO;PRODUCTION=NO")
                need(app06_job_lines(raw).count(marker)==1, "APP101_MACHINE_PROOF")
        if dev03_dual(q) and p["repo"] == "OWNING":
            retain = p["step"] == DEV03_RETAIN_STEP
            job = found[0]
            need(r.get("event") == "issue_comment" and r.get("head_branch") == "main"
                 and r.get("path", "").split("@")[0] == DEV03_WORKFLOW
                 and owner(r.get("actor", {})) and owner(r.get("triggering_actor", {}))
                 and job.get("name") == ("retain" if retain else "native")
                 and any(t.get("name") == ("Clean only retention control workspace" if retain else
                     "Always clean this admitted checkout") and t.get("conclusion") == "success"
                     for t in job.get("steps", [])), "DEV03_MACHINE_PROOF")
    if app08:
        reviewed,product,control,retain=app08
        app08_recovery_witness(q,app08_jobs[APP08_RECOVERY_PRODUCT],app08_jobs[APP08_RECOVERY_CONTROL],app08_jobs[APP08_RECOVERY_RETAIN],
            exact_history_log(repo,product["run"],product["job"]),exact_history_log(repo,product["run"],reviewed["failed_hold"]),
            exact_history_log(repo,control["run"],control["job"]),exact_history_log(repo,retain["run"],retain["job"]))
    if split:
        # Same existing read-only exact-attempt path as SYS02/DEV01.
        # Select before a request, never fallback or change credentials.
        raw = exact_history_log(repo, app07[1]["run"], app07[1]["job"])
        if missing_ref:
            product_raw = exact_history_log(repo, app07[0]["run"], app07[0]["job"])
            failed_raw = exact_history_log(repo, app07[0]["run"], 161249917355)
            app07_recovery_witness(q, app07_jobs[APP07_PRODUCT_STEP], app07_jobs[APP07_RETAIN_STEP], raw,
                                   product_raw=product_raw, failed_raw=failed_raw)
        else:
            app07_recovery_witness(q, app07_jobs[APP07_PRODUCT_STEP], app07_jobs[APP07_RETAIN_STEP], raw)


def owner(row):
    return row.get("id") == OID and row.get("login") == OWNER


def fresh(c):
    need(owner(c.get("user", {})) and c.get("author_association") == "OWNER" and
         isinstance(c.get("created_at"), str) and c.get("created_at") == c.get("updated_at"), "UNEDITED_OWNER_GO")
    age = (dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(c["created_at"].replace("Z", "+00:00"))).total_seconds()
    need(0 <= age <= 3600, "STALE_GO")


class App03MergeEvidence:
    """Read merged PR metadata in the authorized read phase of this run.

    Only the three private PR routes used by reviewed_control are eligible.
    The writer still reads live Git objects, main, public proofs and releases.
    It reruns the complete identity algorithm and cannot supply new PR data.
    """
    prefix = "repos/" + profile("APP03")[0]
    routes = (r"/pulls/[1-9][0-9]*(?:/files\?per_page=100)?",
              r"/commits/[0-9a-f]{40}/pulls\?per_page=100")

    def __init__(self, api, records=None, *, project="APP03"):
        need(project in ("APP03","DEV01","APP07","APP08"),"PRIVATE_REVIEW_SCOPE")
        self.prefix = "repos/" + profile(project)[0]
        self.api = api
        self.collect = records is None
        self.records = {} if self.collect else records
        need(isinstance(self.records, dict), "PRIVATE_REVIEW_RECORD")

    @staticmethod
    def project(route, row):
        if route.startswith("/commits/"):
            return [{k: r[k] for k in ("number", "state", "merged_at", "merge_commit_sha")} for r in row]
        if "/files?" in route:
            return [{k: r[k] for k in ("filename", "status", "sha")} for r in row]
        need(row["merged"] is True and row["state"] == "closed", "REVIEWED_CONTROL_PR")
        pr = {k: row[k] for k in ("number", "state", "merged", "merge_commit_sha", "changed_files")}
        for field in ("user", "merged_by"):
            pr[field] = {k: row[field][k] for k in ("id", "login")}
        for side, key in (("base", "ref"), ("head", "sha")):
            repo = {k: row[side]["repo"][k] for k in ("id", "full_name", "private")}
            pr[side] = {key: row[side][key], "repo": repo}
        return pr

    def call(self, path, **kw):
        route = path[len(self.prefix):] if path.startswith(self.prefix + "/") else ""
        if not any(match(pattern, route) for pattern in self.routes):
            return self.api.call(path, **kw)
        need(not kw, "PRIVATE_REVIEW_OPERATION")
        if self.collect:
            row = self.project(route, self.api.call(path))
            need(self.records.setdefault(route, row) == row, "PRIVATE_REVIEW_DRIFT")
        need(route in self.records, "PRIVATE_REVIEW_RECORD")
        return self.records[route]

    def upload(self, *args):
        need(not self.collect, "READ_ONLY_OPERATION")
        return self.api.upload(*args)


def app03_review_probe(api):
    """Exercise the PR read required by reviewed_control, without any write."""
    repo = scope(api, "APP03")
    print("SHARED_PUBLISHER_PROBE=REVIEWED_CONTROL_PR_GET", flush=True)
    rows = get(api, repo, "/pulls?state=closed&per_page=1")
    need(isinstance(rows, list) and len(rows) == 1 and pos(rows[0].get("number")),
         "REVIEWED_CONTROL_INVENTORY")
    path = "/pulls/" + str(rows[0]["number"])
    pr = get(api, repo, path)
    need(pr.get("number") == rows[0]["number"] and pr.get("state") == "closed" and
         pr["base"]["repo"]["id"] == profile("APP03")[1], "REVIEWED_CONTROL_PR")
    need(isinstance(get(api, repo, path + "/files?per_page=1"), list), "REVIEWED_CONTROL_PR_FILES")
    print("SHARED_PUBLISHER_REVIEWED_CONTROL_PR_GET=PASS", flush=True)


def app03_writer_probe(api):
    """Check the writer's remaining live reads without testing a mutation."""
    repo = scope(api, "APP03", write=True)
    main = get(api, repo, "/git/ref/heads/main")["object"]["sha"]
    need(match(HEX, main), "PRIVATE_MAIN")
    need(get(api, repo, "/git/commits/" + main)["sha"] == main, "GIT_COMMIT_TREE")
    need(isinstance(get(api, repo, "/releases?per_page=1"), list), "RELEASE_INVENTORY")
    need(isinstance(get(api, REPO, "/issues/comments?per_page=1"), list), "REVIEWED_CONTROL_COMMENT")
    need(isinstance(get(api, REPO, "/actions/runs?per_page=1")["workflow_runs"], list), "REVIEWED_CONTROL_RUN")
    print("SHARED_PUBLISHER_WRITER_LIVE_GET=PASS", flush=True)


def public_input(body):
    """A random correlation ID is independent of all private release data."""
    need(isinstance(body, str) and body.startswith(PREFIX) and len(body) <= 20000, "REQUEST")
    ticket = load(body[len(PREFIX):])
    if not isinstance(ticket, dict) or "private_ticket" not in ticket:
        return validate(body)
    if ticket.get("action") in ("joint-channel", "joint-scope"):
        from scripts.private_joint_release import PROFILES as native
        from scripts.issued_channel_evidence import ROUTES
        allowed = native if ticket["action"] == "joint-channel" else ROUTES
        need(set(ticket) == {"action","project","private_ticket","control"}
             and isinstance(ticket.get("project"),str) and ticket["project"] in allowed
             and match(HEX,ticket.get("control")) and match(r"[0-9a-f]{32}",ticket.get("private_ticket")),
             "PRIVATE_TICKET")
        return ticket
    need(set(ticket) == {"action", "project", "private_ticket", "control"} and
         ticket["project"] in ("APP02", "APP03", "DEV01", "DEV03", "APP07", "APP08", "SYS02", "APP101", "APP102", "APP103")
         and ticket["action"] in ("verify", "issue", "resume")
         and (ticket["project"] not in ("APP02", "APP08", "APP101", "APP102", "APP103") or ticket["action"] in ("verify", "issue")) and
         match(HEX, ticket["control"]) and match(r"[a-f0-9]{32}", ticket["private_ticket"]),
         "PRIVATE_TICKET")
    return ticket


def private_request(api, ticket, event, *, historical=False):
    """Resolve only an unedited owner request on the private main merge PR."""
    repo = scope(api, ticket["project"])
    main = get(api, repo, "/git/ref/heads/main")["object"]["sha"]
    need(match(HEX, main), "PRIVATE_MAIN")
    prs = get(api, repo, "/commits/" + main + "/pulls?per_page=100")
    need(isinstance(prs, list) and len(prs) < 100, "PRIVATE_PRS")
    matches = [r for r in prs if r.get("merge_commit_sha") == main and r.get("state") == "closed"
               and r.get("base", {}).get("ref") == "main" and owner(r.get("user", {}))]
    need(len(matches) == 1 and pos(matches[0]["number"]), "PRIVATE_MERGE")
    number = str(matches[0]["number"])
    pr = get(api, repo, "/pulls/" + number)
    need(pr.get("merged") is True and pr["merge_commit_sha"] == main and
         owner(pr["merged_by"]) and owner(pr["user"]) and pr["base"]["ref"] == "main" and
         all(pr[side]["repo"]["id"] == profile(ticket["project"])[1] and
             pr[side]["repo"]["private"] is True for side in ("head", "base")), "PRIVATE_MERGE")
    anchor = "/issues/" + number
    rows = get(api, repo, anchor + "/comments?per_page=100")
    need(isinstance(rows, list) and len(rows) < 100, "PRIVATE_COMMENTS")
    prefix = "VF-S03-PRIVATE-V1 " + ticket["private_ticket"] + "\n"
    found = [row for row in rows if str(row.get("body", "")).startswith(prefix)]
    need(len(found) == 1 and pos(found[0]["id"]), "PRIVATE_UNIQUE")
    row = get(api, repo, "/issues/comments/" + str(found[0]["id"]))
    if historical:
        need(owner(row.get("user",{})) and row.get("author_association")=="OWNER" and
             isinstance(row.get("created_at"),str) and row["created_at"]==row.get("updated_at"),
             "PRIVATE_OWNER")
        age=(dt.datetime.fromisoformat(event["created_at"].replace("Z","+00:00"))-
             dt.datetime.fromisoformat(row["created_at"].replace("Z","+00:00"))).total_seconds()
        need(0<=age<=3600,"PRIVATE_OWNER")
    else:
        fresh(row)
    need(row["id"] == found[0]["id"] and row["body"] == found[0]["body"] and
         row["issue_url"] == "https://api.github.com/repos/" + repo + anchor and
         row["created_at"] <= event["created_at"], "PRIVATE_OWNER")
    q = validate(row["body"][len(prefix):], private=True)
    binding = (q["source"] == main if ticket["project"]=="SYS02" else
               q["source"]==pr["head"]["sha"] and ((number=="448" and app101_release_transition(q)) or
               (theme_patch(q) and pr["head"]["ref"]=="release/"+q["version"]+"-candidate"))
               if ticket["project"]=="APP101" else
               q["source"] == pr["head"]["sha"] and wordpress_regular(q) and q["integrated_tree"] == q["tree"] if ticket["project"] in ("APP102","APP103") else
               q["source"] == pr["head"]["sha"] and dev03_dual(q) if ticket["project"]=="DEV03" else
               app02_adjacent_merge(q) and q["source"]==pr["head"]["sha"] if ticket["project"]=="APP02" else
               q["source"] in (main,pr["head"]["sha"]) if ticket["project"]=="APP03" else
               app07_controlled(q) if ticket["project"]=="APP07" else
               app08_recovery(q) and q["reviewed_control"]["pr"]==pr["number"] and q["reviewed_control"]["source"]==pr["head"]["sha"] if ticket["project"]=="APP08" else
               dev01_split_recovery(q) and q["reviewed_control"]["pr"]==pr["number"] and
               q["reviewed_control"]["source"]==pr["head"]["sha"])
    need(all(q[k] == ticket[k] for k in ("project", "control", "action")) and
         q.get("integrated_source", q["source"]) == main and binding, "PRIVATE_BINDING")
    return {"comment": row["id"], "created": row["created_at"], "request": q}


def context(e, env):
    c, i = e.get("comment", {}), e.get("issue", {})
    need(e.get("action") == "created" and e.get("repository", {}).get("id") == RID and
         e.get("repository", {}).get("full_name") == REPO and owner(e.get("sender", {})) and
         i.get("pull_request") and i.get("state") == "closed" and i.get("title") == ANCHOR and
         pos(i.get("number")) and pos(c.get("id")), "OWNER_EVENT")
    need(all(env.get(k) == v for k,v in {"GITHUB_REPOSITORY": REPO, "GITHUB_REPOSITORY_ID": str(RID),
         "GITHUB_EVENT_NAME": "issue_comment", "GITHUB_ACTOR": OWNER, "GITHUB_ACTOR_ID": str(OID),
         "GITHUB_TRIGGERING_ACTOR": OWNER, "GITHUB_REF": "refs/heads/main", "GITHUB_RUN_ATTEMPT": "1",
         "GITHUB_WORKFLOW_REF": REPO + "/.github/workflows/" + WORKFLOW + "@refs/heads/main"}.items()), "TRUSTED_MAIN")
    q = public_input(c.get("body"))
    need(env.get("GITHUB_SHA") == env.get("GITHUB_WORKFLOW_SHA") == q["control"], "CONTROL")
    fresh(c)
    return q, c, i["number"]


def live_admit(api, q, c, number):
    pages.require_branch(get(api, REPO, "/branches/main"), q["control"])
    need(subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip() == q["control"], "CONTROL_CHECKOUT")
    pr = get(api, REPO, "/pulls/" + str(number))
    need(pr.get("merged") is True and pr.get("title") == ANCHOR and owner(pr.get("user", {})) and
         pr.get("base", {}).get("ref") == "main" and pr["base"]["repo"]["id"] == RID and
         pr["head"]["repo"]["id"] == RID and match(HEX, pr.get("merge_commit_sha")), "CONTROL_ADOPTION")
    changes = get(api, REPO, "/pulls/" + str(number) + "/files?per_page=100")
    need(len(changes) == pr.get("changed_files") <= 100 and {".github/workflows/" + WORKFLOW,
         "scripts/shared_private_publisher.py"} <= {x.get("filename") for x in changes}, "ADOPTED_FILES")
    cmp = get(api, REPO, "/compare/" + pr["merge_commit_sha"] + "..." + q["control"])
    need(cmp.get("status") in ("identical", "ahead") and cmp.get("merge_base_commit", {}).get("sha") == pr["merge_commit_sha"], "CONTROL_ANCESTRY")
    latest = get(api, REPO, "/issues/comments/" + str(c["id"]))
    fresh(latest)
    need(all(latest.get(k) == c.get(k) for k in ("id", "body", "created_at", "updated_at", "issue_url", "author_association")) and
         latest.get("issue_url") == "https://api.github.com/repos/" + REPO + "/issues/" + str(number), "LIVE_GO")
    rows = get(api, REPO, "/actions/workflows/pages-security-gate.yml/runs?head_sha=" + q["control"] + "&event=push&per_page=100")
    need(rows.get("total_count") == len(rows.get("workflow_runs", [])) <= 100, "MAIN_CHECK_INVENTORY")
    matches = [r for r in rows["workflow_runs"] if r.get("head_sha") == q["control"] and r.get("head_branch") == "main" and
               r.get("event") == "push" and r.get("repository", {}).get("id") == RID and r.get("status") == "completed" and
               r.get("conclusion") == "success" and r.get("run_attempt") == 1]
    need(len(matches) == 1, "MAIN_SECURITY_REQUIRED")
    j = get(api, REPO, "/actions/runs/" + str(matches[0]["id"]) + "/attempts/1/jobs?per_page=100")
    need(any(x.get("name") == pages.SECURITY_CHECK and x.get("conclusion") == "success" and
         any(t.get("name") == "Check Pages reserved environment and entire workflow estate" and t.get("conclusion") == "success" for t in x.get("steps", []))
         for x in j.get("jobs", [])), "MAIN_SECURITY_JOB")
    rid = int(os.environ["GITHUB_RUN_ID"])
    run = get(api, REPO, "/actions/runs/" + str(rid))
    title = "VF Shared Publisher comment-" + str(c["id"])
    need(run.get("id") == rid and run.get("repository", {}).get("id") == RID and run.get("event") == "issue_comment" and
         run.get("head_branch") == "main" and run.get("head_sha") == q["control"] and run.get("run_attempt") == 1 and
         run.get("display_title") == title and owner(run.get("actor", {})) and owner(run.get("triggering_actor", {})) and
         run.get("path", "").split("@")[0] == ".github/workflows/" + WORKFLOW, "RUN_IDENTITY")
    inv = get(api, REPO, "/actions/workflows/" + WORKFLOW + "/runs?" +
              urllib.parse.urlencode({"event": "issue_comment", "created": ">=" + c["created_at"], "per_page": 100}))
    need(inv.get("total_count") == len(inv.get("workflow_runs", [])) <= 100 and
         [x.get("id") for x in inv["workflow_runs"] if x.get("display_title") == title] == [rid], "SINGLE_GO_RUN")


def release_inventory(api, repo, tag):
    matches = []
    for page in range(1, 51):
        rows = get(api, repo, "/releases?per_page=100&page=" + str(page))
        need(isinstance(rows, list) and len(rows) <= 100, "RELEASE_INVENTORY")
        matches.extend(r for r in rows if r.get("tag_name") == tag)
        if len(rows) < 100:
            return matches
    raise ValueError("RELEASE_INVENTORY_LIMIT")


def absent(api, repo, tag):
    # The read phase can reject visible conflicts, but cannot certify Draft
    # absence. The writer repeats this complete inventory after push admission.
    need(get(api, repo, "/git/ref/tags/" + tag, missing=True) is None and
         get(api, repo, "/releases/tags/" + tag, missing=True) is None, "TAG_RELEASE_EXISTS")
    need(not release_inventory(api, repo, tag), "EXISTING_RELEASE_OR_DRAFT")


# Fixed public-safe operation categories. Never include endpoint paths,
# response bodies, headers, credentials, release IDs or private request data.
PUBLISHER_HTTP_STAGES = frozenset({
    "PRIVATE_REQUEST", "VERIFY", "OWNING", "PROOFS", "PRIOR_ISSUE",
    "HISTORY_LOG", "HISTORY_PARSE", "PRIOR_VERIFY", "ORIGINAL", "DRAFT",
    "FINAL_GOV", "FINAL_MAIN", "DRAFT_SCOPE", "DRAFT_MAIN", "DRAFT_DIRECT",
    "DRAFT_LIST", "DRAFT_ASSET", "DRAFT_TAG", "AUTHORITY_RECHECK",
    "ISSUE", "RESUME", "READBACK", "DRAFT_CREATE", "TAG_CREATE",
    "UPLOAD", "PUBLISH",
})


def publisher_http_reason(reason):
    m = re.fullmatch(r"PUBLISHER_([A-Z_]+)_(?:API|UPLOAD)_HTTP_(?:[1-5][0-9]{2}|UNKNOWN)", reason)
    return m is not None and m[1] in PUBLISHER_HTTP_STAGES


def publisher_operation(label, operation, *args, **kwargs):
    """Name an existing failed operation without retry or credential substitution."""
    need(label in PUBLISHER_HTTP_STAGES, "PUBLISHER_HTTP_STAGE")
    try:
        return operation(*args, **kwargs)
    except ValueError as exc:
        reason = str(exc)
        if re.fullmatch(r"(?:API|UPLOAD)_HTTP_(?:[1-5][0-9]{2}|UNKNOWN)", reason):
            raise ValueError("PUBLISHER_" + label + "_" + reason) from None
        raise


# A fresh Draft's direct record can precede its complete list visibility.
# Only two successful inventory observations, with one bounded delay.
DRAFT_CREATE_VISIBILITY_PENDING = "DRAFT_CREATE_VISIBILITY_PENDING"
DRAFT_CREATE_VISIBILITY_DELAY = 10


def checked_release_inventory(api, repo, q, rel, reason, *, fresh_create=False):
    # A direct ID alone cannot prove unique ownership. Keep the complete
    # paginated inventory gate, exact author, body, source and draft state.
    tag = release_tag(q)
    rid = rel["id"]
    need(owner(rel.get("author", {})), reason)
    need(rel.get("name") == q["project"] + " " + tag and
         rel.get("body") == release_notes(q), "RESUME_RELEASE_CONTENT")
    need(not fresh_create or (q["action"] == "issue" and private_draft_profile(q)
                              and rel["draft"] is True and rel.get("assets") == []), reason)
    matches = publisher_operation("DRAFT_LIST", release_inventory, api, repo, tag)
    if not matches:
        if fresh_create:
            # Not a transport retry: the complete API read succeeded, but
            # returned no matching tag. Never wait/retry after a conflict,
            # HTTP refusal, malformed response or incomplete inventory.
            time.sleep(DRAFT_CREATE_VISIBILITY_DELAY)
        matches = publisher_operation("DRAFT_LIST", release_inventory, api, repo, tag)
    if not matches and fresh_create:
        # Prospectively classify only the exact post-create, pre-tag state.
        # Revalidate the direct identity after the delay; no missing object,
        # existing tag/asset, altered notes or other denial can qualify.
        current = publisher_operation("DRAFT_DIRECT", get, api, repo, "/releases/" + str(rid))
        release_identity(current, tag, q["source"], True, rid)
        need(owner(current.get("author", {})) and current.get("name") == rel["name"]
             and current.get("body") == rel["body"] and current.get("assets") == [], reason)
        need(publisher_operation("DRAFT_TAG", get, api, repo, "/git/ref/tags/" + tag,
                                 missing=True) is None, "TAG_RELEASE_EXISTS")
        raise ValueError(DRAFT_CREATE_VISIBILITY_PENDING)
    need(len(matches) == 1 and matches[0].get("id") == rid, reason)
    release_identity(matches[0], tag, q["source"], rel["draft"], rid)
    need(owner(matches[0].get("author", {})) and
         matches[0].get("name") == rel["name"] and matches[0].get("body") == rel["body"],
         "RESUME_RELEASE_CONTENT")
    return matches[0]


def sole_draft(api, repo, tag, rid, source, allow_unlisted=False, request=None, *, fresh_create=False):
    direct = publisher_operation("DRAFT_DIRECT", get, api, repo, "/releases/" + str(rid))
    release_identity(direct, tag, source, True, rid)
    if request is not None and (private_draft_profile(request) or sys02_module(request) or
            (request["project"] == "APP08" and request["action"] == "resume")):
        need(not allow_unlisted, "DRAFT_UNIQUENESS")
        checked_release_inventory(api, repo, request, direct, "DRAFT_UNIQUENESS",
                                  fresh_create=fresh_create)
        return
    matches = publisher_operation("DRAFT_LIST", release_inventory, api, repo, tag)
    if not matches:
        # A just-created draft may not be exposed by the authenticated list view.
        matches = publisher_operation("DRAFT_LIST", release_inventory, api, repo, tag)
    if not matches and repo == profile("APP03")[0]:
        for delay in (5, 10, 20):
            time.sleep(delay)
            matches = publisher_operation("DRAFT_LIST", release_inventory, api, repo, tag)
            if matches:
                break
    if matches:
        need(len(matches) == 1 and matches[0].get("id") == rid and
             matches[0].get("draft") is True, "DRAFT_UNIQUENESS")
    else:
        need(allow_unlisted, "DRAFT_UNIQUENESS")
        print("SHARED_PUBLISHER_DRAFT_INVENTORY=NOT_VISIBLE;EXACT_RELEASE_ID=" +
              str(rid), flush=True)


def check_bytes(raw, a):
    need(len(raw) == a["bytes"] and sha(raw) == a["sha256"], "ASSET_BYTES")


def asset_receipt(a, name, spec, aid=None):
    need(a.get("name") == name and pos(a.get("id")) and (aid is None or a["id"] == aid) and
         a.get("state") == "uploaded" and a.get("size") == spec["bytes"] and
         a.get("digest") == "sha256:" + spec["sha256"], "REMOTE_ASSET_METADATA")
    return a["id"]


def release_identity(rel, tag, source, draft, rid=None):
    need(pos(rel.get("id")) and (rid is None or rel["id"] == rid) and rel.get("tag_name") == tag and
         rel.get("target_commitish") == source and rel.get("draft") is draft and rel.get("prerelease") is False, "RELEASE_IDENTITY")


def tag_identity(api, repo, tag, source):
    t = get(api, repo, "/git/ref/tags/" + tag)
    need(t.get("object", {}).get("type") == "commit" and t["object"].get("sha") == source, "TAG_IDENTITY")


def exact_assets(rel, specs, ids):
    rows = rel.get("assets", [])
    need(len(rows) == len(specs) == len(ids) and {x.get("name") for x in rows} == set(specs) == set(ids) and len(set(ids.values())) == len(ids), "EXACT_ASSET_SET")
    for a in rows:
        name = a["name"]
        asset_receipt(a, name, specs[name], ids[name])


def remote_bytes(api, repo, aid, spec):
    b = get(api, repo, "/releases/assets/" + str(aid), binary=True)
    check_bytes(b, spec)
    return b


def write_private(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(raw)


def local_file(root, name):
    p = root / name
    need(p.is_file() and not p.is_symlink() and p.stat().st_nlink == 1, "STAGED_FILE")
    return p.read_bytes()


def release_notes(q):
    tag = release_tag(q)
    integrated_source = q.get("integrated_source", q["source"])
    integrated_tree = q.get("integrated_tree", q["tree"])
    specs = assets(q)
    return (q["project"] + " " + tag + "\n\nSource: " + q["source"] + "\nTree: " + q["tree"] +
            "\nIntegrated Main Source: " + integrated_source + "\nIntegrated Main Tree: " + integrated_tree +
            "\nPrivate Hold: " + q["hold"] + "\n\n" +
            "\n".join(n + "  " + str(a["bytes"]) + " bytes  " + a["sha256"] for n,a in sorted(specs.items())) +
            "\n\nReviewed originals. Distribution and Production remain separate.")


def resume_marker(api, q, root, *, write=False):
    """Require completed verification before admission to the Draft lifecycle."""
    staged(q, root)
    return inspect_existing_draft(api, q, root, write=write)


def inspect_existing_draft(api, q, root, *, write=False):
    """Check the existing Draft; callers must first validate the staged bytes."""
    repo = publisher_operation("DRAFT_SCOPE", scope, api, q["project"], write=write)
    publisher_operation("DRAFT_MAIN", main_identity, api, repo, q)
    tag = release_tag(q)
    rid = q["resume_release_id"]
    rel = publisher_operation("DRAFT_DIRECT", get, api, repo, "/releases/" + str(rid))
    draft = rel.get("draft")
    need(type(draft) is bool, "RESUME_RELEASE_STATE")
    release_identity(rel, tag, q["source"], draft, rid)
    if private_draft_profile(q) or q["project"] in ("APP03", "DEV02", "DEV03", "APP08"):
        checked_release_inventory(api, repo, q, rel, "RESUME_RELEASE_UNIQUENESS")
    else:
        # Preserve the separately approved legacy APP07 compatibility case.
        matches = publisher_operation("DRAFT_LIST", release_inventory, api, repo, tag)
        if not matches:
            matches = publisher_operation("DRAFT_LIST", release_inventory, api, repo, tag)
        if matches:
            need(len(matches) == 1 and matches[0].get("id") == rid,
                 "RESUME_RELEASE_UNIQUENESS")
        else:
            print("SHARED_PUBLISHER_RESUME_INVENTORY=NOT_VISIBLE;EXACT_RELEASE_ID=" +
                  str(rid), flush=True)
    need(rel.get("name") == q["project"] + " " + tag and
         rel.get("body") == release_notes(q), "RESUME_RELEASE_CONTENT")
    specs = assets(q)
    rows = rel.get("assets", [])
    need(isinstance(rows, list) and len(rows) <= len(specs), "RESUME_ASSET_COUNT")
    ids = {}
    for row in rows:
        name = row.get("name")
        need(name in specs and name not in ids, "RESUME_ASSET_INVENTORY")
        aid = asset_receipt(row, name, specs[name])
        need(aid not in ids.values(), "RESUME_ASSET_ID")
        raw = publisher_operation("DRAFT_ASSET", remote_bytes, api, repo, aid, specs[name])
        need(raw == local_file(root, name), "RESUME_EXISTING_ASSET_BYTES")
        ids[name] = aid
    tag_ref = publisher_operation("DRAFT_TAG", get, api, repo, "/git/ref/tags/" + tag, missing=True)
    if q["project"] == "APP08":
        # Resume only after independently observing the already-created tag.
        # A missing/invisible tag is a terminal stop, not creation authority.
        need(tag_ref is not None, "APP08_RESUME_EXISTING_TAG")
    if tag_ref is not None:
        publisher_operation("DRAFT_TAG", tag_identity, api, repo, tag, q["source"])
    if draft:
        need(tag_ref is not None or not ids, "RESUME_TAG_REQUIRED_FOR_ASSETS")
    else:
        need(set(ids) == set(specs) and tag_ref is not None, "RESUME_PUBLISHED_INCOMPLETE")
    return {"request": q, "release_id": rid, "draft": draft,
            "tag_present": tag_ref is not None, "assets": ids}


def resume_publish(api, q, root):
    # One full live admission in this phase, including push scope.
    # The separate read-only verification and pre-publish checks stay intact.
    current = resume_marker(api, q, root, write=True)
    repo = profile(q["project"])[0]
    tag = release_tag(q)
    rid = q["resume_release_id"]
    specs = assets(q)
    if not current["draft"]:
        write_private(root / "issued.json", json.dumps(
            {"release": rid, "assets": current["assets"]}, sort_keys=True).encode())
        print("SHARED_PUBLISHER_RESUME=ALREADY_PUBLISHED;RELEASE=" + str(rid), flush=True)
        return
    tag_ref = get(api, repo, "/git/ref/tags/" + tag, missing=True)
    if tag_ref is None:
        need(q["project"] != "APP08", "APP08_RESUME_EXISTING_TAG")
        created = publisher_operation("TAG_CREATE", get, api, repo, "/git/refs", method="POST",
                      data={"ref": "refs/tags/" + tag, "sha": q["source"]})
        need(created.get("object", {}).get("type") == "commit" and
             created.get("object", {}).get("sha") == q["source"], "RESUME_TAG_CREATE")
    else:
        tag_identity(api, repo, tag, q["source"])
    tag_identity(api, repo, tag, q["source"])
    ids = dict(current["assets"])
    for name, spec in sorted(specs.items()):
        if name in ids:
            print("SHARED_PUBLISHER_RESUME_ASSET=RETAINED;NAME=" + name +
                  ";ASSET=" + str(ids[name]), flush=True)
            continue
        raw = local_file(root, name)
        check_bytes(raw, spec)
        ids[name] = asset_receipt(publisher_operation("UPLOAD", api.upload, repo, rid, name, raw), name, spec)
        print("SHARED_PUBLISHER_UPLOADED_ASSET_ID=" + str(ids[name]), flush=True)
    draft = get(api, repo, "/releases/" + str(rid))
    release_identity(draft, tag, q["source"], True, rid)
    need(draft.get("name") == q["project"] + " " + tag and
         draft.get("body") == release_notes(q), "RESUME_RELEASE_CONTENT")
    exact_assets(draft, specs, ids)
    tag_identity(api, repo, tag, q["source"])
    main_identity(api, repo, q)
    sole_draft(api, repo, tag, rid, q["source"],
                allow_unlisted=(q["project"] == "APP07" and q["version"] == "0.1.5"), request=q)
    final = publisher_operation("PUBLISH", get, api, repo, "/releases/" + str(rid), method="PATCH",
                data={"draft": False, "make_latest": "true", "target_commitish": q["source"]})
    release_identity(final, tag, q["source"], False, rid)
    exact_assets(final, specs, ids)
    write_private(root / "issued.json", json.dumps(
        {"release": rid, "assets": ids}, sort_keys=True).encode())
    print("SHARED_PUBLISHER_RELEASE=" + str(rid), flush=True)


def dev01_prior_verify(api,q, *, project="DEV01"):
    need(project in ("DEV01", "DEV03", "APP07", "APP08", "SYS02", "APP101") and q["project"] == project, "PRIVATE_VERIFY_PROJECT")
    refs=[p for p in q["proofs"] if p["repo"]=="SYS03" and p["attempt"]==1 and
          p["step"]=="Read-only verify approved Private originals and owning identity"]
    need(len(refs)==1,"DEV01_RECOVERY_VERIFY_REQUIRED")
    proof=refs[0]
    run=get(api,REPO,"/actions/runs/"+str(proof["run"]))
    need(run.get("id")==proof["run"] and run.get("repository",{}).get("id")==RID
         and run.get("head_sha")==proof["head"]==q["control"] and run.get("head_branch")=="main"
         and run.get("path","").split("@")[0]==".github/workflows/"+WORKFLOW
         and run.get("event")=="issue_comment" and run.get("run_attempt")==1
         and run.get("status")=="completed" and run.get("conclusion")=="success"
         and owner(run.get("actor",{})) and owner(run.get("triggering_actor",{})), "DEV01_RECOVERY_VERIFY_RUN")
    title=re.fullmatch(r"VF Shared Publisher comment-([1-9][0-9]*)",str(run.get("display_title","")))
    need(title is not None,"DEV01_RECOVERY_VERIFY_RUN")
    comment=get(api,REPO,"/issues/comments/"+title[1])
    need(str(comment.get("id"))==title[1] and owner(comment.get("user",{})) and
         comment.get("author_association")=="OWNER" and isinstance(comment.get("created_at"),str)
         and comment["created_at"]==comment.get("updated_at"), "DEV01_RECOVERY_VERIFY_RUN")
    ticket=public_input(comment.get("body"))
    need("private_ticket" in ticket and ticket["action"]=="verify" and ticket["project"]==project
         and ticket["control"]==q["control"],"DEV01_RECOVERY_VERIFY_RUN")
    prior=private_request(api,ticket,comment,historical=True)["request"]
    need(prior=={**q,"action":"verify","proofs":[p for p in q["proofs"] if p!=proof]},
         "DEV01_RECOVERY_VERIFY_IDENTITY")


def dev01_recovered_browser_report(q, report):
    need(isinstance(report,dict) and report.get("schema")=="vf.ui.static-package-browser-proof/2" and
         report.get("origin")=="http://ui.lanlihong.com:4174" and
         report.get("version")==q["version"] and isinstance(report.get("proof"),list)
         and len(report["proof"])==5,"DEV01_RECOVERY_BROWSER_REPORT")
    expected={("chromium",390),("chromium",768),("chromium",1440),("firefox",1440),("webkit",1440)}
    seen=set()
    for row in report["proof"]:
        need(isinstance(row,dict) and all(type(row.get(k)) is int for k in ("width","home_status",
             "refresh_status","page_errors","external_requests","prototypes","webkit_resize_observer_notification_count"))
             and isinstance(row.get("engine"),str),"DEV01_RECOVERY_BROWSER_REPORT")
        key=(row["engine"],row["width"])
        need(key in expected and key not in seen and row.get("home_status")==200 and
             row.get("refresh_status") in (200,304) and row.get("page_errors")==0 and
             row.get("external_requests")==0 and row.get("overflow") is False and
             row.get("prototypes")==7 and (
                 row.get("webkit_resize_observer_notification_count")==0 or
                 (q["version"]=="0.8.5" and key==("webkit",1440) and
                  row.get("webkit_resize_observer_notification_count")==1 and
                  row.get("webkit_layout_stability_checked") is True)),
             "DEV01_RECOVERY_BROWSER_REPORT")
        seen.add(key)
    need(seen==expected,"DEV01_RECOVERY_BROWSER_REPORT")


def dev03_resume_read(label, operation, *args, **kwargs):
    # Fixed diagnostic categories only, without printing private data or exception text.
    try:
        return publisher_operation(label, operation, *args, **kwargs)
    except Exception as exc:
        reason = str(exc) if isinstance(exc, ValueError) else ""
        if (reason.startswith("DEV03_") and reason in DEV03_RESUME_REASONS
                or re.fullmatch(r"DEV03_RESUME_READ_(?:OWNING|PROOFS|PRIOR_ISSUE|HISTORY_LOG|HISTORY_PARSE|PRIOR_VERIFY|ORIGINAL|DRAFT)_(?:API_FRAME|SCHEMA|TIMEOUT|ASSERTION|UNKNOWN)",reason)
                or reason in {"DEV03_HISTORY_LOG_TRANSPORT", "DEV03_HISTORY_LOG_CLI_ARGUMENT",
                              "DEV03_HISTORY_LOG_UNCLASSIFIED"}
                or publisher_http_reason(reason)):
            raise ValueError(reason) from None
        category = ("API_FRAME" if reason in ("API_HEADER_FRAME","API_STATUS_LINE") else
                    "SCHEMA" if isinstance(exc,(KeyError,TypeError,AttributeError,IndexError)) else
                    "TIMEOUT" if isinstance(exc,subprocess.TimeoutExpired) else
                    "ASSERTION" if isinstance(exc,ValueError) else "UNKNOWN")
        raise ValueError("DEV03_RESUME_READ_"+label+"_"+category) from None


DEV03_RESUME_REASONS = {
    "DEV03_RESUME_FIELDS", "DEV03_RESUME_RUN", "DEV03_RESUME_OWNER",
    "DEV03_RESUME_IDENTITY", "DEV03_RESUME_CONTROL", "DEV03_RESUME_JOB",
    "DEV03_RESUME_FAILURE", "DEV03_HISTORY_FORMAT", "DEV03_HISTORY_ORDER",
    "DEV03_HISTORY_RECEIPT", "DEV03_HISTORY_MARKER", "DEV03_HISTORY_INCOMPLETE", "DEV03_HISTORY_MARKER_BODY", "DEV03_HISTORY_MARKER_DUPLICATE",
                 "DEV03_HISTORY_MARKER_SEQUENCE", "DEV03_HISTORY_MARKER_RECEIPT_ORDER",
    "DEV03_OWNING_PROOFS", "DEV03_VERIFICATION",
    "DEV03_PRODUCT_PARENTS", "DEV03_PREVIOUS_VERSION", "DEV03_CONTROL_ANCESTRY",
    "DEV03_CONTROL_DIFF", "DEV03_CONTROL_BLOB", "DEV03_HOLD_PARENT", "DEV03_HOLD_REF",
    "DEV03_MACHINE_PROOF", "DEV03_ORIGINAL_PROVENANCE", "DEV03_ORIGINAL_SUMS"}


def exact_history_log(repo, run, job):
    # Reuse the reviewed exact-attempt job-log reader. No direct REST log
    # fallback, no credential switch, no second request on any error.
    need(repo in (REPO, profile("DEV01")[0], profile("APP08")[0], profile("APP07")[0])
         and pos(run) and pos(job), "DEV01_HISTORY_SCOPE")
    prefix = ("APP07" if repo == profile("APP07")[0] else
              "SYS02" if repo == profile("APP08")[0] else ("DEV03" if repo == REPO else "DEV01"))
    env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "TMPDIR", "GH_TOKEN") if k in os.environ}
    env.update(GH_PROMPT_DISABLED="1", GH_HOST="github.com", NO_COLOR="1")
    need(bool(env.get("GH_TOKEN")), "CREDENTIAL_MISSING")
    result = subprocess.run(["gh", "run", "view", str(run), "--repo", repo,
                             "--attempt", "1", "--job", str(job), "--log"],
                            env=env, capture_output=True, timeout=180)
    if result.returncode:
        status, kind = pages.command_failure(result.stderr)
        if re.fullmatch(r"[45][0-9]{2}", status):
            api_denial_receipt("GET", "repos/" + repo + "/actions/jobs/" + str(job) + "/logs",
                               status, result.stderr, {})
        if re.fullmatch(r"2[0-9]{2}", status):
            raise ValueError("API_CLI_HTTP_2XX_NONZERO")
        if re.fullmatch(r"3[0-9]{2}", status):
            raise ValueError("API_CLI_HTTP_REDIRECT_NONZERO")
        if status != "UNKNOWN":
            raise ValueError("API_HTTP_" + status)
        raise ValueError(prefix + "_HISTORY_LOG_" + kind)
    need(type(result.stdout) is bytes and 0 < len(result.stdout) <= 64 * 1024 * 1024,
         prefix + "_HISTORY_LOG_SIZE")
    return result.stdout


def dev03_history_log(run, job):
    return exact_history_log(REPO, run, job)

# Only a future original issue's own successful machine verify phase may
# establish this contract. Neither a new request nor a new control SHA can
# retroactively change the contract of an already stopped historical issue.
DRAFT_WRITER_CONTRACT = b"SHARED_PUBLISHER_DRAFT_ROLE=WRITER_V1"


def dev03_history_lines(raw, run, control):
    # Bind actual timestamped output to the exact selected job and its
    # machine receipts. CLI presentation labels can be wrong (see the
    # existing independent Pages readback); they are not proof of a step.
    need(type(raw) is bytes and 0 < len(raw) <= 64*1024*1024, "DEV03_HISTORY_FORMAT")
    phases = ("admit", "verify", "authority-recheck", "recheck", "issue")
    expected = [("SHARED_PUBLISHER_PRIVATE_PHASE=PASS;PHASE="+phase).encode()
                for phase in phases[:-1]]
    # Legacy histories retain the exact old reason. A future pending
    # visibility outcome must be emitted by the original issue itself.
    expected += [b"SHARED_PUBLISHER_STOP=DRAFT_UNIQUENESS", b"SHARED_PUBLISHER_PRIVATE_CLEANUP=PASS"]
    markers = (b"SHARED_PUBLISHER_STOP=", b"SHARED_PUBLISHER_PRIVATE_PHASE=PASS;",
               b"SHARED_PUBLISHER_PRIVATE_CLEANUP=PASS", b"VF_PHASE_RECEIPT=",
               b"SHARED_PUBLISHER_DRAFT_ROLE=")
    records = []
    layout = None
    for line in raw.splitlines():
        if not any(marker in line for marker in markers):
            continue
        match_row = re.fullmatch(rb"(?:(publish)\t[^\t]+\t)?"
                                 rb"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z) (.*)", line)
        need(match_row is not None, "DEV03_HISTORY_FORMAT")
        prefix, stamp, body = match_row.groups()
        kind = bool(prefix)
        need(layout is None or layout == kind, "DEV03_HISTORY_FORMAT")
        layout = kind
        # ANSI SGR and surrounding whitespace are display-only. Preserve
        # exact marker and receipt content, and use original timestamp order.
        body = re.sub(rb"\x1b\[[0-9;]+m", b"", body).strip(b" \t")
        try:
            dt.datetime.fromisoformat(stamp.decode("ascii").replace("Z","+00:00"))
        except (ValueError, UnicodeError):
            raise ValueError("DEV03_HISTORY_FORMAT") from None
        base, _, frac = stamp[:-1].partition(b".")
        need(len(frac)<=9, "DEV03_HISTORY_FORMAT")
        records.append((base+frac.ljust(9,b"0"), body))
    records.sort(key=lambda v:v[0])
    pending_stop = b"SHARED_PUBLISHER_STOP=" + DRAFT_CREATE_VISIBILITY_PENDING.encode("ascii")
    pending = any(body == pending_stop for _, body in records)
    failure_reason = DRAFT_CREATE_VISIBILITY_PENDING if pending else "DRAFT_UNIQUENESS"
    if pending:
        expected[-2] = pending_stop
    rows, receipts, echo_count = [], [], 0
    writer_contract = False
    for _, body in records:
        if body.startswith(b"SHARED_PUBLISHER_DRAFT_ROLE="):
            need(body == DRAFT_WRITER_CONTRACT and not writer_contract and
                 rows == expected[:1] and receipts == ["admit"], "DEV03_HISTORY_ORDER")
            writer_contract = True
            continue
        # The log CLI can render ESC as literal caret notation. Accept only
        # the exact observed setup echo, never as a successful cleanup record.
        if body in (b"echo SHARED_PUBLISHER_PRIVATE_CLEANUP=PASS",
                    b"^[[36;1mecho SHARED_PUBLISHER_PRIVATE_CLEANUP=PASS^[[0m"):
            echo_count += 1
            need(echo_count==1 and rows==expected[:-1] and len(receipts)==5, "DEV03_HISTORY_ORDER")
            continue
        if body.startswith(b"VF_PHASE_RECEIPT="):
            need(len(receipts) < len(phases) and len(rows) == len(receipts)+1,
                 "DEV03_HISTORY_ORDER")
            phase = phases[len(receipts)]
            try:
                receipt = load(body[len(b"VF_PHASE_RECEIPT="):])
            except (ValueError, UnicodeError, TypeError):
                raise ValueError("DEV03_HISTORY_RECEIPT") from None
            need(receipt == {"control":control, "identity":{}, "lane":"shared-publisher",
                             "outcome":"FAIL" if phase=="issue" else "PASS", "phase":phase,
                             "reason":failure_reason if phase=="issue" else "COMPLETED",
                             "run":str(run)}, "DEV03_HISTORY_RECEIPT")
            receipts.append(phase)
        else:
            need(body in expected, "DEV03_HISTORY_MARKER_BODY")
            need(body not in rows, "DEV03_HISTORY_MARKER_DUPLICATE")
            need(len(rows)<len(expected) and body==expected[len(rows)], "DEV03_HISTORY_MARKER_SEQUENCE")
            need(len(rows)==len(receipts), "DEV03_HISTORY_MARKER_RECEIPT_ORDER")
            rows.append(body)
    need(rows == expected and receipts == list(phases) and (not pending or writer_contract),
         "DEV03_HISTORY_INCOMPLETE")
    return [v.decode("ascii") for v in rows + ([DRAFT_WRITER_CONTRACT] if writer_contract else [])]


def private_resume_prior_issue(api, q):
    """Shared proof of failed exact private issuance, never a fresh draft."""
    need(private_draft_recovery(q), "DEV03_RESUME_FIELDS")
    r = q["resume_issue"]
    run = get(api, REPO, "/actions/runs/" + str(r["run"]))
    need(run.get("id") == r["run"] and run.get("repository", {}).get("id") == RID
         and run.get("head_sha") == r["head"] and run.get("head_branch") == "main"
         and run.get("path", "").split("@")[0] == ".github/workflows/" + WORKFLOW
         and run.get("event") == "issue_comment" and run.get("run_attempt") == 1
         and run.get("status") == "completed" and run.get("conclusion") == "failure"
         and owner(run.get("actor", {})) and owner(run.get("triggering_actor", {})), "DEV03_RESUME_RUN")
    title = re.fullmatch(r"VF Shared Publisher comment-([1-9][0-9]*)", str(run.get("display_title", "")))
    need(title is not None, "DEV03_RESUME_RUN")
    comment = get(api, REPO, "/issues/comments/" + title[1])
    need(str(comment.get("id")) == title[1] and owner(comment.get("user", {}))
         and comment.get("author_association") == "OWNER"
         and comment.get("created_at") == comment.get("updated_at")
         and isinstance(comment.get("created_at"), str), "DEV03_RESUME_OWNER")
    ticket = public_input(comment.get("body"))
    need(ticket.get("project") == q["project"] and ticket.get("action") == "issue"
         and ticket.get("control") == r["head"] and "private_ticket" in ticket, "DEV03_RESUME_OWNER")
    previous = private_request(api, ticket, comment, historical=True)["request"]
    expected = {k:v for k,v in q.items() if k not in ("resume_issue", "resume_release_id")}
    expected.update(action="issue", control=r["head"])
    need(previous == expected, "DEV03_RESUME_IDENTITY")
    same_control = r["head"] == q["control"]
    if not same_control:
        relation = get(api, REPO, "/compare/" + r["head"] + "..." + q["control"])
        need(relation.get("too_large") is not True and relation.get("status") == "ahead"
             and relation.get("behind_by") == 0 and relation.get("merge_base_commit", {}).get("sha") == r["head"],
             "DEV03_RESUME_CONTROL")
    jobs = get(api, REPO, "/actions/runs/" + str(r["run"]) + "/attempts/1/jobs?per_page=100")
    need(jobs.get("total_count") == len(jobs.get("jobs", [])) <= 100, "DEV03_RESUME_JOB")
    found = [j for j in jobs["jobs"] if j.get("id") == r["job"] and j.get("run_id") == r["run"]]
    need(len(found) == 1 and found[0].get("conclusion") == "failure"
         and found[0].get("name") == "publish", "DEV03_RESUME_JOB")
    steps = {t["name"]:t.get("conclusion") for t in found[0]["steps"]}
    need(all(steps.get(n) == "success" for n in (
         "Bind fresh exact Owner request and reviewed protected main",
         "Read-only verify approved Private originals and owning identity",
         "Recheck live GOV and owning identity before issuance",
         "Recheck live Owner GO and trusted main immediately before write",
         "Always clean exact run-owned private staging"))
         and steps.get("Existing isolated Publisher for exact approved original bytes") == "failure"
         and steps.get("Independently re-download all official remote assets read-only") == "skipped",
         "DEV03_RESUME_JOB")
    raw = dev03_resume_read("HISTORY_LOG", dev03_history_log, r["run"], r["job"])
    lines = dev03_resume_read("HISTORY_PARSE", dev03_history_lines, raw, r["run"], r["head"])
    stops = [v for v in lines if v.startswith("SHARED_PUBLISHER_STOP=")]
    pending = stops == ["SHARED_PUBLISHER_STOP=" + DRAFT_CREATE_VISIBILITY_PENDING]
    writer_contract = DRAFT_WRITER_CONTRACT.decode("ascii") in lines
    need((pending or stops == ["SHARED_PUBLISHER_STOP=DRAFT_UNIQUENESS"])
         and all(lines.count("SHARED_PUBLISHER_PRIVATE_PHASE=PASS;PHASE=" + phase) == 1
                 for phase in ("admit", "verify", "authority-recheck", "recheck"))
         and lines.count("SHARED_PUBLISHER_PRIVATE_CLEANUP=PASS") == 1, "DEV03_RESUME_FAILURE")
    # A new commit is not proof of permission recovery. Keep the historical
    # distinct-control requirement for ambiguous failures; only a prospective
    # machine-proved visibility-pending outcome may omit it. This does not
    # certify the Draft or bypass the fresh live writer inventory gate.
    need(not same_control or (pending and writer_contract), "DEV03_RESUME_CONTROL")
    dev03_resume_read("PRIOR_VERIFY", dev01_prior_verify, api, previous, project=q["project"])
    return writer_contract


# Retain the existing test/caller name; both profiles use the same algorithm.
dev03_resume_prior_issue = private_resume_prior_issue


def sys02_archive(api, q, root, repo):
    spec = next(iter(assets(q).values()))
    raw = local_file(root, file_name(spec))
    candidate = load(text_at(api, repo, q["hold_tree"], "release-hold/MODULE_CANDIDATE.json")[0])
    need(all(candidate.get(k) == q[k] for k in ("version", "source", "tree")) and
         candidate.get("repository_id") == profile("SYS02")[1] and
         candidate.get("module") == "vf-update-core-php" and
         candidate.get("asset") == file_name(spec) and
         candidate.get("bytes") == spec["bytes"] and candidate.get("sha256") == spec["sha256"] and
         candidate.get("status") == "PRE_RELEASE_PRIVATE_HOLD", "SYS02_MODULE_CANDIDATE")
    sums = text_at(api, repo, q["hold_tree"], "release-hold/SHA256SUMS")[0]
    need(sums == spec["sha256"] + "  " + file_name(spec) + "\n", "SYS02_MODULE_SUMS")
    inventory = tree_inventory(api, repo, q["tree"])
    expected = {"README.md": "update-core/php/README.md", "VERSION": "update-core/php/VERSION",
                "UPDATE_PROTOCOL_V1.md": "docs/UPDATE_PROTOCOL_V1.md",
                "schemas/update-manifest-v1.schema.json": "schemas/update-manifest-v1.schema.json",
                "schemas/wp-component-1.0.schema.json": "schemas/wp-component-1.0.schema.json"}
    expected.update({k.removeprefix("update-core/php/"): k for k,v in inventory.items()
                     if k.startswith("update-core/php/src/") and v[:2] == ("blob", "100644")})
    need(len(expected) <= 64 and all(k in expected for k in ("src/UpdateCore.php", "src/UpgradeConfirmation.php")), "SYS02_MODULE_FILES")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        infos = archive.infolist()
        need(len(infos) == len(expected) + 1 and {x.filename for x in infos} == set(expected) | {"MODULE_MANIFEST.json"}
             and sum(x.file_size for x in infos) <= MAX_TOTAL and all(
                 not x.is_dir() and x.file_size <= MAX_FILE and not x.flag_bits & 1 and
                 ((x.external_attr >> 16) & 0o170000) in (0, 0o100000) for x in infos), "SYS02_MODULE_FILES")
        manifest = load(archive.read("MODULE_MANIFEST.json"))
        need(manifest.get("module") == "vf-update-core-php" and
             manifest.get("repository_id") == profile("SYS02")[1] and
             all(manifest.get(k) == q[k] for k in ("version", "source", "tree")) and
             isinstance(manifest.get("files"), list) and len(manifest["files"]) == len(expected), "SYS02_MODULE_MANIFEST")
        rows = {x.get("path"): x for x in manifest["files"]}
        need(set(rows) == set(expected), "SYS02_MODULE_MANIFEST")
        for name, source in expected.items():
            b = archive.read(name)
            entry = inventory[source]
            need(entry[:2] == ("blob", "100644") and rows[name] == {
                "path": name, "source_path": source, "git_blob": entry[2], "bytes": len(b), "sha256": sha(b)}
                 and len(b) == entry[3] and blob(b) == entry[2], "SYS02_MODULE_SOURCE_BYTES")


def stage_originals(api, q, root, repo, recovery):
    """Stage retained bytes only; never read a Draft or receive another credential."""
    # APP07 exact-history recovery reads four paths in the same immutable
    # retained tree. Reuse only successful tree metadata inside this call
    # and reader; no cache of blobs, refs, permissions, Drafts or proof results.
    # A new phase or invocation always starts with fresh remote reads.
    tree_args = {"tree_cache": {}} if recovery and app07_controlled(q) else {}
    for name, a in assets(q).items():
        raw = (dev03_resume_read("ORIGINAL", read_blob, api, repo, q["hold_tree"], a, q, emit=True, **tree_args)
               if recovery else read_blob(api, repo, q["hold_tree"], a, q, emit=True))
        write_private(root / name, raw)
    if app101_release_transition(q) or theme_patch(q):
        app101_originals(q,load(local_file(root,"RELEASE_PROVENANCE.json")),local_file(root,"SHA256SUMS"))
        app101_delivery_structure(api,q,root,repo)
    if sys02_module(q):
        sys02_archive(api, q, root, repo)
    if dev03_dual(q):
        dev03_originals(q, load(local_file(root, "RELEASE_PROVENANCE.json")),
                        local_file(root, "SHA256SUMS"))
    if app03_adjacent_merge(q):
        app03_originals(q, load(local_file(root, "RELEASE_PROVENANCE.json")))
    if app08_recovery(q):
        app08_recovery_originals(q,load(local_file(root,"machine-receipt.json")),load(local_file(root,"provenance.json")),local_file(root,"SHA256SUMS.txt"))
    if app07_controlled(q):
        app07_originals(q, load(local_file(root, "RELEASE_PROVENANCE.json")), local_file(root, "SHA256SUMS"))
    if dev01_split_recovery(q):
        dev01_recovered_browser_report(q,load(local_file(root,"STATIC_BROWSER_PROOF.json")))
    publisher_operation("FINAL_GOV", main_is, api, GOV, q["gov"])
    publisher_operation("FINAL_MAIN", main_identity, api, repo, q)


def stage(api, q, root):
    recovery = private_draft_recovery(q)
    repo = dev03_resume_read("OWNING", gov_owning, api, q) if recovery else gov_owning(api, q)
    if q["proofs"]:
        if recovery:
            dev03_resume_read("PROOFS", proof_refs, api, q, repo)
        else:
            proof_refs(api, q, repo)
    if (app101_release_transition(q) or theme_patch(q)) and q["action"]=="issue":
        dev01_prior_verify(api,q,project="APP101")
    if dev01_split_recovery(q) and q["action"]=="issue":
        dev01_prior_verify(api,q)
    if dev03_dual(q) and q["action"]=="issue":
        dev01_prior_verify(api,q,project="DEV03")
    if app07_controlled(q) and q["action"]=="issue":
        dev01_prior_verify(api,q,project="APP07")
    if app08_recovery(q) and q["action"]=="issue":
        dev01_prior_verify(api,q,project="APP08")
    if sys02_module(q) and q["action"]=="issue":
        dev01_prior_verify(api,q,project="SYS02")
    writer_contract = False
    if recovery:
        writer_contract = dev03_resume_read("PRIOR_ISSUE", private_resume_prior_issue, api, q) is True
    if q["action"] != "resume" and not recovery:
        absent(api, repo, release_tag(q))
    stage_originals(api, q, root, repo, recovery)
    # Only the exact prior issue's machine-bound prospective contract may
    # reserve Draft inspection for the already authorized writer. Legacy
    # requests keep their mandatory read-side check and original API binding.
    # No denied operation is retried or moved; no failure enables this branch.
    staged_original_bytes(q, root)
    if recovery and not writer_contract:
        dev03_resume_read("DRAFT", inspect_existing_draft, api, q, root)
    # Seal all applicable READ verification. For the prospective contract this
    # is not a Draft qualification: resume_publish must still check scope,
    # exact Draft, unique inventory, tag and every existing asset before writes.
    write_private(root / "verified.json", json.dumps(q, sort_keys=True).encode())
    print("SHARED_PUBLISHER_ORIGINALS=PASS;ASSETS=" + str(len(q["assets"])))


def dev03_originals(q, receipt, sums):
    specs = assets(q)
    zipped = {n for n in specs if n.endswith(".zip")}
    rows = receipt.get("assets")
    need(all(receipt.get(k) == q[v] for k,v in (("source_sha","source"),
         ("tree_sha","tree"), ("version","version"))) and isinstance(rows, list)
         and len(rows) == len(zipped) and {v.get("filename") for v in rows} == zipped
         and all(v.get("bytes") == specs[v["filename"]]["bytes"] and
                 v.get("sha256") == specs[v["filename"]]["sha256"] for v in rows),
         "DEV03_ORIGINAL_PROVENANCE")
    lines = sums.decode("ascii").splitlines()
    need(len(lines) == len(specs)-1 and set(lines) ==
         {a["sha256"]+"  "+n for n,a in specs.items() if n != "SHA256SUMS"},
         "DEV03_ORIGINAL_SUMS")


def app07_originals(q, receipt, sums):
    specs = assets(q)
    packages = {name for name in specs if name.endswith(".zip")}
    prior = receipt.get("from_version")
    expected = {"status": "QUALIFIED_ORIGINAL_PREPUBLICATION_NOT_ISSUED",
                "project": "P01_STARTNEW", "canonical_project": "APP07",
                "source_sha": q["source"], "tree_sha": q["tree"], "version": q["version"],
                "run": app07_owning_proofs(q)[0]["run"], "full_install_3db": True,
                "legacy_transaction_success_and_rollback": False,
                "local_candidate_transaction_success_and_rollback": True,
                "permanent_remote_apply": "SEPARATE_REQUIRED", "formal_release": False,
                "production_authorized": False, "migration_authorized": False}
    need(all(type(receipt.get(k)) is type(v) and receipt[k] == v for k, v in expected.items())
         and match(r"0\.1\.[0-9]{1,9}", prior)
         and tuple(map(int, prior.split("."))) < tuple(map(int, q["version"].split(".")))
         and match(HEX, receipt.get("from_source_sha"))
         and receipt.get("assets") == {n: {k: specs[n][k] for k in ("bytes", "sha256")} for n in packages},
         "APP07_ORIGINAL_PROVENANCE")
    need(sums == "".join(specs[n]["sha256"] + "  " + n + "\n" for n in sorted(packages)).encode("ascii"),
         "APP07_ORIGINAL_SUMS")


def app03_originals(q, receipt):
    specs = assets(q)
    need(all(receipt.get(k) == q[k] for k in ("source", "tree", "version")) and
         receipt.get("migration") == "NONE" and receipt.get("provider_authority") == "READ_ONLY_FIRST" and
         all(receipt.get(k) is True for k in ("historical_http_atomic", "authorization_http",
             "history_reconciled", "rollback", "preissue_online_fixture")) and
         all(receipt.get(k.lower()) == specs["VF_Infra_V"+q["version"]+"_"+k+".zip"]["sha256"]
             for k in ("FULL", "UPDATE")), "APP03_ORIGINALS")


def staged(q, root):
    need(load(local_file(root, "verified.json")) == q, "VERIFIED_MARKER")
    staged_original_bytes(q, root)


def staged_original_bytes(q, root):
    for name, a in assets(q).items():
        raw = local_file(root, name)
        check_bytes(raw, a)
        need(blob(raw) == a["blob"], "STAGED_BLOB")


def publish(api, q, root, *, joint_binding=None):
    staged(q, root)
    repo = scope(api, q["project"], write=True)
    main_identity(api, repo, q)
    tag = release_tag(q)
    absent(api, repo, tag)
    specs = assets(q)
    notes = release_notes(q)
    rel = publisher_operation("DRAFT_CREATE", get, api, repo, "/releases", method="POST", data={"tag_name": tag, "target_commitish": q["source"],
          "name": q["project"] + " " + tag, "body": notes, "draft": True, "prerelease": False, "make_latest": "true"})
    release_identity(rel, tag, q["source"], True)
    rid = rel["id"]
    print("SHARED_PUBLISHER_DRAFT=" + str(rid), flush=True)
    sole_draft(api, repo, tag, rid, q["source"],
                allow_unlisted=(q["project"] == "APP07" and q["version"] == "0.1.5"), request=q,
                fresh_create=private_draft_profile(q))
    if get(api, repo, "/git/ref/tags/" + tag, missing=True) is None:
        publisher_operation("TAG_CREATE", get, api, repo, "/git/refs", method="POST", data={"ref": "refs/tags/" + tag, "sha": q["source"]})
    tag_identity(api, repo, tag, q["source"])
    ids = {}
    for name, a in sorted(specs.items()):
        raw = local_file(root, name)
        check_bytes(raw, a)
        ids[name] = asset_receipt(publisher_operation("UPLOAD", api.upload, repo, rid, name, raw), name, a)
        print("SHARED_PUBLISHER_UPLOADED_ASSET_ID=" + str(ids[name]), flush=True)
    draft = get(api, repo, "/releases/" + str(rid))
    release_identity(draft, tag, q["source"], True, rid)
    exact_assets(draft, specs, ids)
    tag_identity(api, repo, tag, q["source"])
    main_identity(api, repo, q)
    sole_draft(api, repo, tag, rid, q["source"],
                allow_unlisted=(q["project"] == "APP07" and q["version"] == "0.1.5"), request=q)
    final_data={"draft": False, "make_latest": "true", "target_commitish": q["source"]}
    if joint_binding is not None:
        from scripts.private_joint_release import receipt_notes
        final_data["body"]=receipt_notes(q,joint_binding,rid,ids)
    final = publisher_operation("PUBLISH", get, api, repo, "/releases/" + str(rid), method="PATCH",
                data=final_data)
    release_identity(final, tag, q["source"], False, rid)
    exact_assets(final, specs, ids)
    if joint_binding is not None:
        need(final.get("body")==final_data["body"],"PRIVATE_JOINT_RECEIPT")
    write_private(root / "issued.json", json.dumps({"release": rid, "assets": ids}).encode())
    print("SHARED_PUBLISHER_RELEASE=" + str(rid), flush=True)


def readback(api, q, root, *, joint_binding=None):
    staged(q, root)
    repo = scope(api, q["project"])
    tag = release_tag(q)
    receipt = load(local_file(root, "issued.json"))
    need(set(receipt) == {"release", "assets"}, "ISSUED_RECEIPT")
    tag_identity(api, repo, tag, q["source"])
    commit_tree(api, repo, q["source"], q["tree"])
    rel = get(api, repo, "/releases/tags/" + tag)
    release_identity(rel, tag, q["source"], False, receipt["release"])
    specs, ids = assets(q), receipt["assets"]
    exact_assets(rel, specs, ids)
    if joint_binding is not None:
        from scripts.private_joint_release import receipt_notes
        expected=receipt_notes(q,joint_binding,receipt["release"],ids)
        need(rel.get("body")==expected,"PRIVATE_JOINT_RECEIPT")
    for name, a in sorted(specs.items()):
        b = remote_bytes(api, repo, ids[name], a)
        need(b == local_file(root, name), "REMOTE_ORIGINAL_BYTES")
        print("SHARED_PUBLISHER_REMOTE_ASSET=PASS;RELEASE=" + str(rel["id"]) +
              ";ASSET=" + str(ids[name]) + ";BYTES=" + str(len(b)) + ";SHA256=" + a["sha256"])
    if joint_binding is not None:
        final=get(api,repo,"/releases/tags/"+tag)
        release_identity(final,tag,q["source"],False,receipt["release"])
        exact_assets(final,specs,ids)
        need(final.get("body")==expected and all(final.get(k)==rel.get(k) for k in
             ("created_at","updated_at","published_at")),"PRIVATE_JOINT_RECEIPT")
    print("SHARED_PUBLISHER_FORMAL_RELEASE=PASS;ASSETS=" + str(len(specs)))


APP07_WORKFLOW = ".github/workflows/vf-native-heavy.yml"
APP07_HOLD_REF = "app07-v0.1.5-final-artifact-hold"
APP07_ARCHIVE_LIMIT = 64 * 1024 * 1024


def app07_authority(api, q, write=False):
    if not write:
        registry_scope(gov_registry(api, q["gov"]), "APP07")
    repo = scope(api, "APP07", write=write)
    main_is(api, repo, q["source"])
    commit_tree(api, repo, q["source"], q["tree"])
    need(text_at(api, repo, q["tree"], "VERSION")[0].strip() == "0.1.5" and
         text_at(api, repo, q["tree"], "docs/authority/CURRENT.md")[1] == q["owning"],
         "APP07_HOLD_IDENTITY")
    return repo


def app07_run_handoff(api, q, repo):
    probe = q["action"] == "hold-preflight"
    if probe:
        need(q["run"] == 49125269523 and q["job"] == 151115476185, "APP07_HOLD_PROBE_IDENTITY")
    run_path = "/actions/runs/" + str(q["run"])
    run = get(api, repo, run_path)
    need(run.get("id") == q["run"] and run.get("repository", {}).get("id") == profile("APP07")[1]
         and run.get("head_branch") == "main" and run.get("workflow_id") == 431068394
         and run.get("status") == "completed" and run.get("run_attempt") == 1
         and run.get("event") == "issue_comment" and run.get("path", "").split("@")[0] == APP07_WORKFLOW
         and owner(run.get("actor", {})) and owner(run.get("triggering_actor", {})), "APP07_HOLD_RUN")
    if probe:
        need(run.get("conclusion") == "failure"
             and run.get("head_sha") == "639b83a6a2782daeb959aa497b27e0ba9d56b051",
             "APP07_HOLD_PROBE_RUN")
        required = {"Bind private transport preflight to exact main", "Remove synthetic local staging"}
    else:
        need(run.get("conclusion") == "success" and run.get("head_sha") == q["source"],
             "APP07_HOLD_QUALIFICATION")
        required = {"Hand qualified originals to private SYS03 Git staging", "Always erase only admitted checkout"}
    jobs = get(api, repo, run_path + "/attempts/1/jobs?per_page=100")
    need(jobs.get("total_count") == len(jobs.get("jobs", [])) <= 100, "APP07_HOLD_JOBS")
    job = next((item for item in jobs["jobs"] if item.get("id") == q["job"]), {})
    need(job.get("run_id") == q["run"] and job.get("runner_name") == "VF-P01-HyperV"
         and job.get("conclusion") == run.get("conclusion")
         and required <= {s["name"] for s in job.get("steps", []) if s.get("conclusion") == "success"},
         "APP07_HOLD_JOB")
    branch = (("app07-v015-sys03-synthetic-handoff-" if probe else "app07-v015-sys03-stage-") +
              str(q["run"]))
    path = "APP07-HANDOFF-PREFLIGHT.bin" if probe else "APP07-ORIGINAL-HANDOFF.zip"
    head = get(api, repo, "/git/ref/heads/" + branch)
    need(head.get("ref") == "refs/heads/" + branch and head.get("object", {}).get("sha") == q["stage"],
         "APP07_HOLD_STAGING_REF")
    staged = get(api, repo, "/git/commits/" + q["stage"])
    parent = run["head_sha"]
    tree = staged.get("tree", {}).get("sha")
    need(staged.get("sha") == q["stage"] and [p.get("sha") for p in staged.get("parents", [])] == [parent]
         and match(HEX, tree), "APP07_HOLD_STAGING_COMMIT")
    diff = get(api, repo, "/compare/" + parent + "..." + q["stage"])
    need(diff.get("status") == "ahead" and diff.get("merge_base_commit", {}).get("sha") == parent
         and [(item.get("filename"), item.get("status")) for item in diff.get("files", [])] ==
         [(path, "added")], "APP07_HOLD_STAGING_DIFF")
    entry = tree_entry(api, repo, tree, path)
    need(entry.get("size") == q["bytes"], "APP07_HOLD_STAGING_LENGTH")
    raw = blob_data(api, repo, entry)
    need(sha(raw) == q["sha256"], "APP07_HOLD_STAGING_SHA256")
    return raw


def app07_archive_members(raw, expected):
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        files = archive.infolist()
        need(len(files) == len(expected) and {item.filename for item in files} == expected
             and all(0 < item.file_size <= APP07_ARCHIVE_LIMIT and
                     (item.external_attr >> 28) in (0, 8) for item in files)
             and sum(item.file_size for item in files) <= APP07_ARCHIVE_LIMIT, "APP07_HOLD_ARCHIVE_MEMBERS")
        return {name: archive.read(name) for name in sorted(expected)}


def app07_verify_originals(q, members):
    packages = {"vf-startnew-full-v0.1.5.zip", "vf-startnew-atomic-v0.1.5.zip"}
    proof = load(members["RELEASE_PROVENANCE.json"])
    expected = {
        "status": "QUALIFIED_ORIGINAL_PREPUBLICATION_NOT_ISSUED", "project": "P01_STARTNEW",
        "canonical_project": "APP07", "source_sha": q["source"], "tree_sha": q["tree"],
        "version": "0.1.5", "run": q["run"], "full_install_3db": True,
        "legacy_transaction_success_and_rollback": True, "permanent_remote_apply": "SEPARATE_REQUIRED",
        "from_version": "0.1.4", "formal_release": False, "production_authorized": False,
        "migration_authorized": False,
    }
    need(all(type(proof.get(key)) is type(value) and proof[key] == value for key, value in expected.items())
         and match(HEX, proof.get("from_source_sha"))
         and proof.get("assets") == {name: {"bytes": len(members[name]), "sha256": sha(members[name])}
                                     for name in packages}, "APP07_HOLD_PROVENANCE")
    need(members["SHA256SUMS"] == "".join(sha(members[name]) + "  " + name + "\n"
                                        for name in sorted(packages)).encode(), "APP07_HOLD_SHA256SUMS")
    for name in packages:
        with zipfile.ZipFile(io.BytesIO(members[name])) as archive:
            need(archive.testzip() is None, "APP07_HOLD_INNER_ARCHIVE")


def app07_stage_hold(api, q, root):
    repo = app07_authority(api, q)
    raw = app07_run_handoff(api, q, repo)
    if q["action"] == "hold-preflight":
        need(len(raw) == 12 * 1024 * 1024, "APP07_HOLD_SYNTHETIC_BYTES")
        members = {"APP07-HANDOFF-PREFLIGHT.bin": raw}
    else:
        members = app07_archive_members(raw, names("APP07", q["version"]))
        app07_verify_originals(q, members)
        for name, data in members.items():
            write_private(root / name, data)
    write_private(root / "transport.json", json.dumps({
        "request": q, "handoff_sha256": sha(raw),
        "members": {name: {"bytes": len(data), "sha256": sha(data), "blob": blob(data)}
                    for name, data in members.items()},
    }).encode())
    print("SHARED_PUBLISHER_APP07_TRANSPORT=PASS;STAGE=" + q["stage"] + ";SHA256=" + sha(raw))


def app07_transport(q, root):
    mark = load(local_file(root, "transport.json"))
    need(mark.get("request") == q and mark.get("handoff_sha256") == q["sha256"],
         "APP07_HOLD_TRANSPORT_MARKER")
    return mark


def app07_staged_originals(q, root):
    mark = app07_transport(q, root)
    members = {name: local_file(root, name) for name in names("APP07", q["version"])}
    need(mark.get("members") == {name: {"bytes": len(data), "sha256": sha(data), "blob": blob(data)}
                                 for name, data in members.items()}, "APP07_HOLD_STAGED_BYTES")
    app07_verify_originals(q, members)
    return members


def app07_hold_write(api, q, root):
    members = app07_staged_originals(q, root)
    repo = app07_authority(api, q, write=True)
    ref = "/git/ref/heads/" + APP07_HOLD_REF
    existing = get(api, repo, ref, missing=True)
    if existing is None:
        entries = []
        for name, data in sorted(members.items()):
            created = get(api, repo, "/git/blobs", method="POST",
                          data={"content": base64.b64encode(data).decode("ascii"), "encoding": "base64"})
            need(created.get("sha") == blob(data), "APP07_HOLD_CREATED_BLOB")
            entries.append({"path": "release-inputs/v0.1.5/" + name, "mode": "100644",
                            "type": "blob", "sha": blob(data)})
        tree = get(api, repo, "/git/trees", method="POST", data={"base_tree": q["tree"], "tree": entries})
        need(match(HEX, tree.get("sha")), "APP07_HOLD_CREATED_TREE")
        created = get(api, repo, "/git/commits", method="POST", data={
            "message": "hold: preserve APP07 v0.1.5 exact qualified originals from stage " + q["stage"],
            "tree": tree["sha"], "parents": [q["source"]],
        })
        hold = created.get("sha")
        need(match(HEX, hold), "APP07_HOLD_CREATED_COMMIT")
        main_is(api, repo, q["source"])
        remote = get(api, repo, "/git/refs", method="POST",
                     data={"ref": "refs/heads/" + APP07_HOLD_REF, "sha": hold})
        need(remote.get("object", {}).get("sha") == hold, "APP07_HOLD_CREATED_REF")
    else:
        hold = existing.get("object", {}).get("sha")
        need(match(HEX, hold), "APP07_HOLD_EXISTING_REF")
    write_private(root / "hold.json", json.dumps({"request": q, "hold": hold}).encode())


def app07_hold_readback(api, q, root):
    members = app07_staged_originals(q, root)
    repo = app07_authority(api, q)
    marker = load(local_file(root, "hold.json"))
    need(marker.get("request") == q and match(HEX, marker.get("hold")), "APP07_HOLD_MARKER")
    hold = marker["hold"]
    remote = get(api, repo, "/git/ref/heads/" + APP07_HOLD_REF)
    commit = get(api, repo, "/git/commits/" + hold)
    tree = commit.get("tree", {}).get("sha")
    need(remote.get("ref") == "refs/heads/" + APP07_HOLD_REF and
         remote.get("object", {}).get("sha") == hold and commit.get("sha") == hold and
         [parent.get("sha") for parent in commit.get("parents", [])] == [q["source"]] and
         match(HEX, tree), "APP07_HOLD_REMOTE_COMMIT")
    diff = get(api, repo, "/compare/" + q["source"] + "..." + hold)
    need(diff.get("status") == "ahead" and diff.get("merge_base_commit", {}).get("sha") == q["source"]
         and len(diff.get("files", [])) == len(members) and
         {(item.get("filename"), item.get("status")) for item in diff["files"]} ==
         {("release-inputs/v0.1.5/" + name, "added") for name in members}, "APP07_HOLD_REMOTE_DIFF")
    for name, data in sorted(members.items()):
        spec = {"path": "release-inputs/v0.1.5/" + name, "bytes": len(data),
                "sha256": sha(data), "blob": blob(data)}
        need(read_blob(api, repo, tree, spec) == data, "APP07_HOLD_REMOTE_BYTES")
        print("VF_STABLE_PRIVATE_ASSET=PASS;NAME=" + name + ";BLOB=" + spec["blob"] +
              ";BYTES=" + str(spec["bytes"]) + ";SHA256=" + spec["sha256"], flush=True)
    print("VF_STABLE_PRIVATE_HOLD=PASS;COMMIT=" + hold + ";TREE=" + tree, flush=True)



# APP06 v020: one closed product/source/control scope, no general write profile.
APP06_ORIGINAL_SOURCE = "222e6fbb1acbad0be5980fb2795e459974ef4c88"
APP06_PREVIOUS_CONTROL = "79791e48b9eda69800157852d0955986de9f6b3c"
APP06_SOURCE = "184a835d7f14a9ace01fb3d1cfe7a8199805d3ca"
APP06_TREE = "56c4aa4640ba35f2d50b02ea7c4f4d7a57f5495d"
APP06_V020_STATUS_CONTROL = "5a6eb5f54a7195575e131b2cf400c0898068f5ef"
APP06_RECOVERY_CONTROL = "09b8c16158882dff0aa7277f9656f7dc4708c729"
APP06_RESUME_CONTROL = "896d500a33ccb5579e61855144179deffd25bfa6"
APP06_CONTROL = "319213e7e8e3b77a66c9b31ab82b16112b6c9c58"
APP06_CONTROL_TREE = "7b3cb247f139265cbca9481569ea78aec0e1bdf6"
APP06_INTEGRATED_TREE = "916a0ec6c44703c6c14240b1c41f3aec2bb2341f"
APP06_RECOVERY_RUN = 49519064635
APP06_BUILD_RUN = 49520393334
APP06_CONTINUATION_RUN = 49523409340
APP06_ORIGINAL_BYTES = {
    "VF_AdOps_V0.1.20_FULL.zip": {"bytes": 8759587, "sha256": "5eb29620d749cfaee57931deff1e68129f4e7bb97d28878f537a6b6f6d2b5e6a"},
    "VF_AdOps_V0.1.20_UPDATE.zip": {"bytes": 8723108, "sha256": "e088e07de1c0c9d91bd627b1e777c9f00bc93e0e841367a51169df7f7ad61876"},
}
# Only this exact v020 candidate and the nine reviewed non-runtime control changes.
# The integrated main commit must independently prove the original source ancestry.
APP06_CONTROL_DIFF = {
    ".github/checks/code_architecture.json": (("blob", "100644", "56c02a106cebc48564683e6cf4e9bd3aae7a4bf1", 5861),
        ("blob", "100644", "a3ac062e1dda9ce664446f211a0e2f310fbc22b9", 5862)),
    ".github/checks/p08_v020_bootstrap_acceptance.py": (None,
        ("blob", "100644", "3b38eedd90f22eb9e2280fdca1bbfd6b141e7d25", 15504)),
    ".github/checks/p08_v020_fpm.py": (None,
        ("blob", "100644", "060277091a294dc2714d1ed2ae1124c134f53b93", 8840)),
    ".github/checks/p08_v020_http_acceptance.py": (None,
        ("blob", "100644", "3e5ce89c6ce199668c3242c5a25a00c8f0a92afc", 32083)),
    ".github/workflows/vf-native-heavy.yml": (("blob", "100644", "62f59b2ec73beff7f3f85eb720fa988771967ced", 236486),
        ("blob", "100644", "c1efb8958f9a1a9739469423b93e940e13b3d86b", 281290)),
    ".github/workflows/vf-native-light.yml": (("blob", "100644", "c6486eda241771ae6f3ee817808953e3682630a9", 21910),
        ("blob", "100644", "af163a7d766d50c889138d938fd6308729099c74", 22772)),
    "tests/fixtures/p08-v018-build-atomic.py.txt": (None,
        ("blob", "100644", "e29dfb4f4169231cf8f40caa4dfcefbef2c90a9a", 11810)),
    "tests/test_native_heavy_workflow.py": (("blob", "100644", "b1554b894e26c35abde17e2c95f88769d22d3123", 101031),
        ("blob", "100644", "1c3ab5197497591154ae6b108c24aa5a1342d4e4", 124572)),
    "tests/test_v020_acceptance_inputs.py": (None,
        ("blob", "100644", "8ea59d51079a4555a3a7911123093f4c5843a3a3", 5924)),
}
APP06_OWNING = "5dda66b28babd31436b06d0e4a1bc287c0a34782"
APP06_HEAVY_BLOB = "c1efb8958f9a1a9739469423b93e940e13b3d86b"
APP06_REVIEWED_CONTROL_FILES = frozenset({
    ".github/checks/p08_v020_bootstrap_acceptance.py",
    ".github/workflows/vf-native-heavy.yml",
    "tests/test_native_heavy_workflow.py",
})
APP06_HOLD_REF = "private-hold/app06-v0.1.20"
APP06_ENVELOPE = "APP06-ORIGINAL-HANDOFF.zip"
APP06_LIMIT = 25 * 1024 * 1024
APP06_PREDECESSOR = "adedf9b67b76add98dee39b66879f12b245e10bd"
APP06_ISSUED_FULL = "1f8bbee2421723e4e8e88a970e22b2e727a82ff07950de80c5e6eacf0304da17"
APP06_ISSUED_MANIFEST = "13e93fb193e263d92ca5457018d90f5741c572ea1faa92aa3da25f45041b23cf"
APP06_PACKAGES = frozenset({"VF_AdOps_V0.1.20_FULL.zip", "VF_AdOps_V0.1.20_UPDATE.zip"})
APP06_RECEIPTS = frozenset({"package-receipt.json", "machine-receipt.json"})
APP06_ARTIFACT_STEP = "Preserve private clean FULL and synthetic UI evidence before existing cleanup"
APP06_REQUIRED_STEPS = frozenset({
    "Trusted Owner event and exact request identity",
    "Verify live same-repository Owner PR identity",
    "Create only admitted run-owned workspace",
    "Exact native Git checkout (no external Action download)",
    "Recover exact issued v0.1.19 FULL for v0.1.20 Bootstrap acceptance",
    "Existing FIFO physical lock capacity and real isolated DB",
    "Always erase only admitted checkout",
})


def app06_hold_request(q):
    need(set(q) == {"action", "project", "version", "source", "tree", "gov",
                    "owning", "control", "run", "job", "stage", "bytes", "sha256"} and
         (q["action"], q["project"], q["version"], q["source"], q["tree"], q["owning"]) ==
         ("preserve", "APP06", "0.1.20", APP06_SOURCE, APP06_TREE, APP06_OWNING) and
         all(match(HEX, q[k]) for k in ("gov", "control", "stage")) and
         all(pos(q[k]) for k in ("run", "job", "bytes")) and
         q["bytes"] <= APP06_LIMIT and match(DIGEST, q["sha256"]), "APP06_HOLD_REQUEST")


def app06_ancestor(api, repo, original, descendant):
    row = get(api, repo, "/compare/" + original + "..." + descendant)
    need(row.get("status") in ("identical", "ahead") and row.get("behind_by") == 0 and
         row.get("merge_base_commit", {}).get("sha") == original,
         "APP06_HOLD_ANCESTRY")


def app06_authority(api, q, write=False):
    app06_hold_request(q)
    if not write:
        registry_scope(gov_registry(api, q["gov"]), "APP06")
    repo = scope(api, "APP06", write=write)
    commit_tree(api, repo, APP06_SOURCE, APP06_TREE)
    commit_tree(api, repo, APP06_CONTROL, APP06_CONTROL_TREE)
    need(text_at(api, repo, APP06_TREE, "VERSION")[0].strip() == "0.1.20" and
         text_at(api, repo, APP06_TREE, "docs/authority/CURRENT.md")[1] == APP06_OWNING,
         "APP06_HOLD_IDENTITY")
    app06_ancestor(api, repo, APP06_ORIGINAL_SOURCE, APP06_SOURCE)
    app06_ancestor(api, repo, APP06_PREVIOUS_CONTROL, APP06_V020_STATUS_CONTROL)
    app06_ancestor(api, repo, APP06_V020_STATUS_CONTROL, APP06_RECOVERY_CONTROL)
    app06_ancestor(api, repo, APP06_RECOVERY_CONTROL, APP06_RESUME_CONTROL)
    app06_ancestor(api, repo, APP06_RESUME_CONTROL, APP06_CONTROL)
    for number, source in ((256, APP06_SOURCE), (258, APP06_PREVIOUS_CONTROL),
                           (262, APP06_V020_STATUS_CONTROL), (263, APP06_RECOVERY_CONTROL),
                           (264, APP06_RESUME_CONTROL), (265, APP06_CONTROL)):
        pr = get(api, repo, "/pulls/" + str(number))
        need(pr.get("number") == number and owner(pr.get("user", {})) and
             pr.get("head", {}).get("sha") == source and pr.get("base", {}).get("ref") == "main" and
             all(pr.get(k, {}).get("repo", {}).get("id") == profile("APP06")[1] and
                 pr.get(k, {}).get("repo", {}).get("full_name") == repo for k in ("head", "base")),
             "APP06_HOLD_PR")
        if number in (258, 262, 263, 264, 265):
            need(pr.get("state") == "closed" and pr.get("merged") is True and
                 match(HEX, pr.get("merge_commit_sha")), "APP06_HOLD_CONTROL_NOT_ADOPTED")
        else:
            need(pr.get("state") == "open" or
                 (pr.get("state") == "closed" and pr.get("merged") is True), "APP06_HOLD_PRODUCT_PR")
    main = get(api, repo, "/git/ref/heads/main").get("object", {}).get("sha")
    need(match(HEX, main), "APP06_HOLD_MAIN")
    app06_ancestor(api, repo, APP06_CONTROL, main)
    return repo


def app06_job_lines(raw):
    need(type(raw) is bytes and 0 < len(raw) <= 64 * 1024 * 1024, "APP06_HOLD_LOG_SIZE")
    lines = []
    for line in raw.decode("utf-8", errors="replace").splitlines():
        m = re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z (.*)", line)
        if m:
            lines.append(m.group(1))
    return lines


def app06_log_proof(raw, q, outcome, *, continuation=False):
    lines = app06_job_lines(raw)
    required = {"VF_NATIVE_SOURCE=" + APP06_SOURCE, "VF_NATIVE_TREE=" + APP06_TREE,
                "P08_V020_LOCAL_ORIGINAL_PAIR_RETAINED=PASS;RUN=" + str(q["run"]) + ";NO_REBUILD",
                "P08_V020_PRIVATE_WORK_CLEANUP=PASS", "P08_V020_NATIVE_HTTP_AND_RECOVERY=PASS",
                "P08_V020_FPM_HTTP_THREE_DB_AND_RECOVERY=PASS", "VF_NATIVE_WORKSPACE_CLEANUP=PASS"}
    recovery = "P08_V020_RECOVERY_PREREQUISITE=PASS;RUN=" + str(APP06_RECOVERY_RUN)
    unit = ("P08_V020_STATUS_UNIT_REUSED=PASS;RUN=" + str(APP06_BUILD_RUN) if continuation else "P08_V020_STATUS_UNIT=PASS")
    required |= {unit, "P08_V020_HTTP_TASK_SYNC=PASS", recovery}
    if continuation:
        chain = {"P08_V020_RESUME_ADMISSION=PASS;RUN=" + str(APP06_BUILD_RUN),
                 "P08_V020_CONTINUATION_ADMISSION=PASS;RUN=" + str(APP06_CONTINUATION_RUN),
                 "P08_V020_RESUME_NO_PACKAGE_REBUILD=PASS;RUN=" + str(APP06_BUILD_RUN),
                 "P08_V020_RESUME_FINAL_ORIGINAL_BYTES=PASS;RUN=" + str(APP06_BUILD_RUN),
                 "P08_V020_ISOLATED_RUNTIME_PROBE=PASS", "P08_V020_REAL_FPM_SAPI=PASS;PHP=80513"}
        required |= chain
        need(outcome == "success" and all(lines.count(marker) == 1 for marker in chain)
             and [x for x in lines if x.startswith("P08_V020_STATUS_UNIT")] == [unit],
             "APP06_HOLD_CONTINUATION_MARKERS")
    required |= {"P08_V020_" + engine + "_" + mode + "=PASS"
                 for engine in ("SQLITE", "MYSQL", "MARIADB") for mode in ("NORMAL", "FAULT", "KILL")}
    need(required <= set(lines) and
         all(lines.count(marker) == 1 for marker in (unit, "P08_V020_HTTP_TASK_SYNC=PASS", recovery)) and
         [x for x in lines if x.startswith("P08_V020_RECOVERY_PREREQUISITE=")] == [recovery] and
         [x for x in lines if x.startswith("VF_NATIVE_SOURCE=")] == ["VF_NATIVE_SOURCE=" + APP06_SOURCE] and
         [x for x in lines if x.startswith("VF_NATIVE_TREE=")] == ["VF_NATIVE_TREE=" + APP06_TREE],
         "APP06_HOLD_MACHINE_MARKERS")
    errors = [x for x in lines if x.startswith("##[error]")]
    quota = "##[error]Failed to CreateArtifact: Artifact storage quota has been hit."
    if outcome == "failure":
        need(any(x.startswith(quota) for x in errors) and
             all(x.startswith(quota) or x == "##[error]Process completed with exit code 1." for x in errors),
             "APP06_HOLD_NOT_PROVEN_QUOTA_ONLY")
    else:
        need(outcome == "success" and not errors, "APP06_HOLD_MACHINE_OUTCOME")
    # The retained machine receipt is not an independent attestation if it
    # arrives in the same caller-supplied envelope as the package bytes.
    # Require an exact byte ledger emitted by the trusted machine run.
    # The reviewed owning workflow emits the original byte ledger and the
    # exact qualified envelope digest; missing or duplicate evidence fails closed.
    originals = {}
    prefix = "P08_V020_RETAINED_ASSET="
    for line in lines:
        if not line.startswith(prefix):
            continue
        row = re.fullmatch(r"P08_V020_RETAINED_ASSET=PASS;NAME=(VF_AdOps_V0\.1\.20_(?:FULL|UPDATE)\.zip);BYTES=([1-9][0-9]*);SHA256=([a-f0-9]{64})", line)
        need(row is not None, "APP06_HOLD_BYTE_WITNESS_FORMAT")
        name, size, digest = row.groups()
        need(name not in originals and int(size) <= APP06_LIMIT, "APP06_HOLD_BYTE_WITNESS_IDENTITY")
        originals[name] = {"bytes": int(size), "sha256": digest}
    need(set(originals) == APP06_PACKAGES, "APP06_HOLD_ORIGINAL_BYTE_WITNESS_REQUIRED")
    if continuation:
        need(originals == APP06_ORIGINAL_BYTES, "APP06_HOLD_FROZEN_ORIGINAL_BYTES")
    envelope = "P08_V020_HANDOFF=PASS;RUN=" + str(q["run"]) + ";BYTES=" + str(q["bytes"]) + ";SHA256=" + q["sha256"]
    need([line for line in lines if line.startswith("P08_V020_HANDOFF=")] == [envelope],
         "APP06_HOLD_ENVELOPE_WITNESS")
    return originals


def app06_prior_run_proof(api, repo):
    # The failed original-build and first continuation are evidence only for
    # the successful steps, never a substitute for the final HTTP run.
    histories = (
        (APP06_BUILD_RUN, 152458054560, "b9bdfc50faf7eaba5e0cb445b884abaa0c5785f6", "failure",
         {"P08_V020_STATUS_UNIT=PASS",
          "P08_V020_LOCAL_ORIGINAL_PAIR_RETAINED=PASS;RUN=" + str(APP06_BUILD_RUN) + ";NO_REBUILD",
          "P08_V020_ACCEPTANCE_BLOCKED=P08_V020_HTTP_MATCHED_HOST_FPM_CLI_NOT_AVAILABLE"}),
        (APP06_CONTINUATION_RUN, 152468583531, "8864363c6971845581b44e2348582a9b53f1f917", "skipped",
         {"P08_V020_RESUME_ADMISSION=PASS;RUN=" + str(APP06_BUILD_RUN),
          "P08_V020_ACCEPTANCE_BLOCKED=P08_V020_HTTP_PHP_EXTENSIONS"} |
         {"P08_V020_RESUME_ORIGINAL=PASS;RUN=" + str(APP06_BUILD_RUN) + ";NAME=" + n +
          ";BYTES=" + str(row["bytes"]) + ";SHA256=" + row["sha256"] for n, row in APP06_ORIGINAL_BYTES.items()}),
    )
    for rid, jid, head, artifact, markers in histories:
        path = "/actions/runs/" + str(rid)
        run = get(api, repo, path)
        need(run.get("id") == rid and run.get("head_sha") == head and
             run.get("repository", {}).get("id") == profile("APP06")[1] and
             run.get("head_repository", {}).get("id") == profile("APP06")[1] and
             run.get("workflow_id") == 431068735 and run.get("head_branch") == "main" and
             run.get("event") == "issue_comment" and run.get("run_attempt") == 1 and
             run.get("path", "").split("@")[0] == APP07_WORKFLOW and
             run.get("status") == "completed" and run.get("conclusion") == "failure" and
             owner(run.get("actor", {})) and owner(run.get("triggering_actor", {})), "APP06_PRIOR_RUN")
        jobs = get(api, repo, path + "/attempts/1/jobs?per_page=100")
        need(jobs.get("total_count") == len(jobs.get("jobs", [])) == 1, "APP06_PRIOR_JOB_COUNT")
        job = jobs["jobs"][0]
        rows = job.get("steps", [])
        steps = {s.get("name"): s.get("conclusion") for s in rows}
        need(job.get("id") == jid and job.get("run_id") == rid and job.get("runner_name") == "VF-P08-HyperV" and
             job.get("conclusion") == "failure" and len(rows) == len(steps) and
             all(steps.get(x) == "success" for x in APP06_REQUIRED_STEPS if x != "Existing FIFO physical lock capacity and real isolated DB") and
             steps.get("Existing FIFO physical lock capacity and real isolated DB") == "failure" and
             steps.get(APP06_ARTIFACT_STEP) == artifact, "APP06_PRIOR_JOB")
        lines = app06_job_lines(get(api, repo, "/actions/jobs/" + str(jid) + "/logs", binary=True))
        required = markers | {"VF_NATIVE_SOURCE=" + APP06_SOURCE, "VF_NATIVE_TREE=" + APP06_TREE,
                              "P08_V020_PRIVATE_WORK_CLEANUP=PASS", "VF_NATIVE_WORKSPACE_CLEANUP=PASS"}
        need(all(lines.count(marker) == 1 for marker in required), "APP06_PRIOR_MARKERS")



def app06_reviewed_control_witness(api, repo):
    """Historical split control proof: 71 unchanged tests plus the one real
    PHP 8.5.13 retest. Neither a failed run alone nor a caller marker is proof.
    This is only the already-reviewed v020 control transition, not a Hosted
    product/hold admission or a general exception for failed jobs.
    """
    common = {"Set up job", "Checkout accepted public control only",
              "Reuse merged exact Owner PR metadata gate",
              "Exact private source transient checkout",
              "Remove temporary private checkout and metadata",
              "Post Exact private source transient checkout",
              "Post Checkout accepted public control only", "Complete job"}
    evidence = (
        (49783239815, 153371621843, "18aae377be281ed87299ad956998528bfee5a8c0",
         "failure", "Diagnose only failed negative suite with fixed redacted assertion evidence"),
        (49784981167, 153377572876, "c3f04c6aba4557a2c1274ac5a407a2afc1f3523d",
         "success", "Retest only the original PHP85 assertion in a disposable genuine CLI runtime"),
    )
    outputs = []
    for run_id, job_id, head, outcome, step in evidence:
        path = "/actions/runs/" + str(run_id)
        run = get(api, REPO, path)
        need(run.get("id") == run_id and run.get("repository", {}).get("id") == RID
             and run.get("head_repository", {}).get("id") == RID
             and run.get("head_sha") == head and run.get("event") == "pull_request"
             and run.get("path") == ".github/workflows/runner-selftest-current.yml"
             and run.get("workflow_id") == 336688641 and run.get("run_attempt") == 1
             and run.get("status") == "completed" and run.get("conclusion") == outcome
             and owner(run.get("actor", {})) and owner(run.get("triggering_actor", {})),
             "APP06_REVIEWED_CONTROL_RUN")
        jobs = get(api, REPO, path + "/attempts/1/jobs?per_page=100")
        rows = jobs.get("jobs", [])
        found = [j for j in rows if j.get("id") == job_id]
        need(jobs.get("total_count") == len(rows) == 2 and len(found) == 1,
             "APP06_REVIEWED_CONTROL_JOB")
        job = found[0]
        steps = job.get("steps", [])
        status = {s.get("name"): s.get("conclusion") for s in steps}
        need(job.get("run_id") == run_id and job.get("name") == "app06-exact-negative-diagnostic"
             and job.get("conclusion") == outcome and job.get("labels") == ["ubuntu-24.04"]
             and len(steps) == len(status) and set(status) == common | {step}
             and all(status.get(k) == "success" for k in common) and status.get(step) == outcome,
             "APP06_REVIEWED_CONTROL_JOB")
        outputs.append(app06_job_lines(get(api, REPO, "/actions/jobs/" + str(job_id) + "/logs", binary=True)))
    diagnostic, retest = outputs
    required = {
        "P08_EXACT_OWNER_PR=PASS", "P08_FOUNDATION_REUSED=YES",
        "P08_PHP85_EXECUTABLE=ABSENT", "P08_NEGATIVE_TEST_COUNT=72",
        "P08_NEGATIVE_FAILURE_COUNT=1", "P08_RECOVERY_GUARD=PASS",
        "P08_ASSERTION=FAIL;ID=d657bdac8529d1a698547b0c6039ba5fce8d265157cbf55fa8d4b734dc6131aa;FILE=test_native_heavy_workflow.py;LINE=1296;CODE=REAL_PHP85_REQUIRED",
        "P08_DIAGNOSTIC_CLEANUP=PASS",
    }
    need(all(diagnostic.count(x) == 1 for x in required)
         and len([x for x in diagnostic if x.startswith("P08_ASSERTION=")]) == 1,
         "APP06_REVIEWED_CONTROL_DIAGNOSTIC")
    required = {"P08_EXACT_OWNER_PR=PASS", "P08_PHP85_TOOLCHAIN=PASS;CLASS=EXIT_ZERO",
                "P08_REAL_PHP_VERSION_ID=80513", "P08_ORIGINAL_PHP85_ASSERTION=PASS",
                "P08_ONLY_FAILED_TEST_RETESTED=PASS", "P08_DIAGNOSTIC_CLEANUP=PASS"}
    matches = [re.fullmatch(r"P08_UNCHANGED_SOURCE=PASS;EXACT_SOURCE=([a-f0-9]{40});TREE=([a-f0-9]{40})", x)
               for x in retest if x.startswith("P08_UNCHANGED_SOURCE=")]
    need(all(retest.count(x) == 1 for x in required) and len(matches) == 1 and matches[0]
         and not any(x.startswith("##[error]") for x in retest), "APP06_REVIEWED_CONTROL_RETEST")
    source, tree = matches[0].groups()
    # The first reviewed diagnostic used the earlier source with identical
    # bytes. Bind BOTH actual commits; never infer equality from test names.
    commit_tree(api, repo, "d125f31580b15a0426819c1384952cf300d5a9bc", tree)
    commit_tree(api, repo, source, tree)
    return source, tree


def app06_reviewed_control_inventory(api, repo, head, tree):
    need(repo == profile("APP06")[0], "APP06_REVIEWED_CONTROL_SCOPE")
    prior = get(api, repo, "/pulls/265")
    base = prior.get("merge_commit_sha")
    need(prior.get("number") == 265 and prior.get("state") == "closed" and prior.get("merged") is True
         and owner(prior.get("user", {})) and owner(prior.get("merged_by", {}))
         and prior.get("head", {}).get("sha") == APP06_CONTROL
         and prior.get("base", {}).get("ref") == "main" and match(HEX, base)
         and all(prior.get(side, {}).get("repo", {}).get("id") == profile("APP06")[1]
                 and prior[side]["repo"].get("full_name") == repo
                 and prior[side]["repo"].get("private") is True for side in ("head", "base")),
         "APP06_REVIEWED_CONTROL_BASE")
    old_merge = commit_tree(api, repo, base, APP06_CONTROL_TREE)
    parents = old_merge.get("parents", [])
    need(len(parents) == 2 and parents[1].get("sha") == APP06_CONTROL, "APP06_REVIEWED_CONTROL_BASE")
    before = tree_inventory(api, repo, APP06_CONTROL_TREE)
    after = tree_inventory(api, repo, tree)
    associated = get(api, repo, "/commits/" + head + "/pulls?per_page=100")
    need(isinstance(associated, list) and len(associated) < 100, "REVIEWED_CONTROL_PR_INVENTORY")
    latest = [x for x in associated if x.get("merge_commit_sha") == head
              and x.get("state") == "closed" and x.get("merged_at")]
    need(len(latest) == 1 and pos(latest[0].get("number")), "REVIEWED_CONTROL_PR")
    history = reviewed_control_history(api, repo, base, APP06_CONTROL_TREE, head, tree,
                                       latest[0]["number"], before, after)
    witness = app06_reviewed_control_witness(api, repo)
    identities = [(x["source"], x["tree"]) for x in history]
    need(len(identities) == len(set(identities)) and set(identities) == {witness},
         "APP06_REVIEWED_CONTROL_PROOF_REQUIRED")
    return before, after


def app06_integrated_review(api, repo, q, original, integrated):
    combined = commit_tree(api, repo, q["integrated_source"], q["integrated_tree"])
    parents = [x.get("sha") for x in combined.get("parents", [])]
    need(len(parents) == 2 and parents[1] == q["source"] and match(HEX, parents[0]),
         "REVIEWED_CONTROL_PRODUCT_MERGE")
    control = get(api, repo, "/git/commits/" + parents[0])
    tree = control.get("tree", {}).get("sha")
    need(control.get("sha") == parents[0] and match(HEX, tree), "GIT_COMMIT_TREE")
    before, after = app06_reviewed_control_inventory(api, repo, parents[0], tree)
    # The previous approved integration already contains both branches'
    # test edits. Its exact tree and before/after pins are still mandatory.
    legacy = tree_inventory(api, repo, APP06_INTEGRATED_TREE)
    delta = lambda a, z: {k for k in set(a) | set(z) if a.get(k) != z.get(k)}
    need(delta(original, legacy) == set(APP06_CONTROL_DIFF), "APP06_REVIEWED_CONTROL_DRIFT")
    for path, (old, reviewed) in APP06_CONTROL_DIFF.items():
        need(original.get(path) == old and legacy.get(path) == reviewed, "APP06_REVIEWED_CONTROL_DRIFT")
    reviewed_delta = delta(before, after)
    need(reviewed_delta <= APP06_REVIEWED_CONTROL_FILES
         and delta(legacy, integrated) == reviewed_delta, "APP06_REVIEWED_CONTROL_DRIFT")
    for path in reviewed_delta:
        if legacy.get(path) == before.get(path):
            need(integrated.get(path) == after.get(path), "APP06_REVIEWED_CONTROL_DRIFT")
        else:
            # Read-only deterministic three-way text merge. Do not replace
            # the independently reviewed product-side changes, and do not
            # trust an unreviewed merge resolution or a new fixed blob pin.
            app06_control_merge_bytes(api, repo, legacy.get(path), before.get(path),
                                      after.get(path), integrated.get(path))
    main_is(api, repo, q["integrated_source"])


def app06_control_merge_bytes(api, repo, legacy, before, after, integrated):
    import tempfile
    def raw(entry):
        need(entry is not None and entry[:2] == ("blob", "100644")
             and match(HEX, entry[2]) and type(entry[3]) is int and 0 < entry[3] <= 2*1024*1024,
             "APP06_REVIEWED_CONTROL_BLOB")
        return blob_data(api, repo, {"sha": entry[2], "size": entry[3]})
    current, base, incoming, expected = (raw(x) for x in (legacy, before, after, integrated))
    with tempfile.TemporaryDirectory(prefix="vf-reviewed-control-") as temp:
        folder = Path(temp)
        files = [folder / name for name in ("integrated-before", "control-before", "control-after")]
        for file, data in zip(files, (current, base, incoming)):
            write_private(file, data)
        result = subprocess.run(["/usr/bin/git", "--no-replace-objects", "merge-file", "-p", "--",
                                 *map(str, files)], cwd=folder, capture_output=True, timeout=30,
                                env={"PATH": "/usr/bin:/bin", "HOME": temp, "LANG": "C.UTF-8",
                                     "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
                                     "GIT_TERMINAL_PROMPT": "0"})
        need(result.returncode == 0 and result.stdout == expected,
             "APP06_REVIEWED_CONTROL_MERGE_BYTES")


def app06_run_proof(api, q, repo):
    path = "/actions/runs/" + str(q["run"])
    run = get(api, repo, path)
    outcome = run.get("conclusion")
    head = run.get("head_sha")
    need(run.get("id") == q["run"] and run.get("repository", {}).get("id") == profile("APP06")[1] and
         run.get("head_branch") == "main" and run.get("workflow_id") == 431068735 and
         run.get("status") == "completed" and run.get("run_attempt") == 1 and
         outcome == "success" and run.get("event") == "issue_comment" and
         run.get("head_repository", {}).get("id") == profile("APP06")[1] and
         run.get("path", "").split("@")[0] == APP07_WORKFLOW and match(HEX, head) and
         owner(run.get("actor", {})) and owner(run.get("triggering_actor", {})), "APP06_HOLD_RUN")
    app06_ancestor(api, repo, APP06_CONTROL, head)
    main = get(api, repo, "/git/ref/heads/main").get("object", {}).get("sha")
    need(match(HEX, main), "APP06_HOLD_MAIN")
    app06_ancestor(api, repo, head, main)
    commit = get(api, repo, "/git/commits/" + head)
    tree = commit.get("tree", {}).get("sha")
    need(commit.get("sha") == head and match(HEX, tree), "APP06_HOLD_CONTROL_DRIFT")
    if tree == APP06_CONTROL_TREE:
        need(tree_entry(api, repo, tree, APP07_WORKFLOW).get("sha") == APP06_HEAVY_BLOB,
             "APP06_HOLD_CONTROL_DRIFT")
    else:
        app06_reviewed_control_inventory(api, repo, head, tree)
    jobs = get(api, repo, path + "/attempts/1/jobs?per_page=100")
    need(jobs.get("total_count") == len(jobs.get("jobs", [])) == 1, "APP06_HOLD_JOB_INVENTORY")
    job = jobs["jobs"][0]
    steps = job.get("steps", [])
    status = {s.get("name"): s.get("conclusion") for s in steps}
    need(job.get("id") == q["job"] and job.get("run_id") == q["run"] and
         job.get("runner_name") == "VF-P08-HyperV" and job.get("conclusion") == outcome and
         len(status) == len(steps) and all(status.get(x) == "success" for x in APP06_REQUIRED_STEPS),
         "APP06_HOLD_JOB")
    need(status.get(APP06_ARTIFACT_STEP) == "skipped" and
         all(v in ("success", "skipped") for v in status.values()), "APP06_HOLD_ARTIFACT_ONLY")
    app06_prior_run_proof(api, repo)
    return app06_log_proof(get(api, repo, "/actions/jobs/" + str(q["job"]) + "/logs", binary=True), q, outcome, continuation=True)


def app06_stage_ref(api, q, repo):
    branch = "app06-v020-sys03-stage-" + str(q["run"])
    ref = get(api, repo, "/git/ref/heads/" + branch)
    need(ref.get("ref") == "refs/heads/" + branch and ref.get("object", {}).get("sha") == q["stage"],
         "APP06_HOLD_STAGE_REF")
    commit = get(api, repo, "/git/commits/" + q["stage"])
    tree = commit.get("tree", {}).get("sha")
    need(commit.get("sha") == q["stage"] and match(HEX, tree) and
         [p.get("sha") for p in commit.get("parents", [])] == [APP06_SOURCE], "APP06_HOLD_STAGE_PARENT")
    before = tree_inventory(api, repo, APP06_TREE)
    after = tree_inventory(api, repo, tree)
    changed = {k for k in before.keys() | after.keys() if before.get(k) != after.get(k)}
    entry = after.get(APP06_ENVELOPE)
    need(changed == {APP06_ENVELOPE} and APP06_ENVELOPE not in before and entry is not None and
         entry[:2] == ("blob", "100644") and entry[3] == q["bytes"], "APP06_HOLD_STAGE_DIFF")
    return {"sha": entry[2], "size": entry[3]}


def app06_release_members(q, original):
    need(set(original) == APP06_PACKAGES | APP06_RECEIPTS, "APP06_HOLD_MEMBERS")
    for name in APP06_RECEIPTS:
        need(0 < len(original[name]) <= 65536, "APP06_HOLD_RECEIPT_SIZE")
    package = load(original["package-receipt.json"])
    hashes = {name: {"bytes": len(original[name]), "sha256": sha(original[name])}
              for name in APP06_PACKAGES}
    need(package == {"source": APP06_SOURCE, "tree": APP06_TREE, "version": "0.1.20",
                     "issued_full_sha256": APP06_ISSUED_FULL, "issued_manifest_sha256": APP06_ISSUED_MANIFEST,
                     "assets": hashes}, "APP06_HOLD_PACKAGE_RECEIPT")
    machine = load(original["machine-receipt.json"])
    need(machine == {"repository": profile("APP06")[0], "repository_id": profile("APP06")[1],
                     "run_id": str(q["run"]), "source": APP06_SOURCE, "tree": APP06_TREE,
                     "version": "0.1.20", "assets": hashes, "status": "HTTP_AND_RECOVERY_PASS"},
         "APP06_HOLD_MACHINE_RECEIPT")
    for name in APP06_PACKAGES:
        with zipfile.ZipFile(io.BytesIO(original[name])) as archive:
            entries = archive.infolist()
            need(0 < len(entries) <= 25001 and len({x.filename for x in entries}) == len(entries) and
                 sum(x.file_size for x in entries) <= MAX_TOTAL and all(
                     not x.is_dir() and not (x.flag_bits & 1) and (x.external_attr >> 28) in (0, 8) and
                     "\\" not in x.filename and all(k not in ("", ".", "..") for k in x.filename.split("/"))
                     for x in entries) and archive.testzip() is None, "APP06_HOLD_INNER_ZIP")
            full = name.endswith("_FULL.zip")
            manifest_name = "FULL_MANIFEST.json" if full else "ATOMIC_MANIFEST.json"
            need(manifest_name in archive.namelist() and archive.getinfo(manifest_name).file_size <= 2 * 1024 * 1024,
                 "APP06_HOLD_MANIFEST")
            m = load(archive.read(manifest_name))
            need(m.get("project_id") == "P08" and m.get("repository") == "llhzx2018/vf-adops" and
                 m.get("target_version") == "0.1.20", "APP06_HOLD_MANIFEST")
            if full:
                need(m.get("type") == "CLEAN_FULL_ONLY" and m.get("source_sha") == APP06_SOURCE and
                     m.get("data_included") is False and m.get("owner_setup_completed") is False,
                     "APP06_HOLD_FULL")
            else:
                need(m.get("type") == "P08_ATOMIC_CODE_ONLY_V1" and m.get("source_version") == "0.1.19" and
                     m.get("source_sha") == APP06_PREDECESSOR and m.get("source_full_manifest_sha256") == APP06_ISSUED_MANIFEST and
                     m.get("target_sha") == APP06_SOURCE and m.get("schema_changes") is False,
                     "APP06_HOLD_UPDATE")
    members = {name: original[name] for name in APP06_PACKAGES}
    members["RELEASE_PROVENANCE.json"] = (json.dumps({
        "status": "QUALIFIED_ORIGINAL_PREPUBLICATION_NOT_ISSUED",
        "canonical_project": "APP06", "project": "P08", "source_sha": APP06_SOURCE,
        "tree_sha": APP06_TREE, "version": "0.1.20", "run": q["run"], "job": q["job"],
        "stage": q["stage"], "package_receipt": package, "machine_receipt": machine,
        "assets": hashes, "formal_release": False, "production_authorized": False,
    }, sort_keys=True) + "\n").encode()
    members["SHA256SUMS"] = "".join(hashes[n]["sha256"] + "  " + n + "\n" for n in sorted(hashes)).encode()
    members["RELEASE_NOTES.md"] = ("# VF AdOps v0.1.20\n\n"
        "Permanent repository identity transition; retained original FULL and UPDATE from the qualified "
        "v0.1.19 Bootstrap and isolated HTTP three-database recovery acceptance.\n\n"
        "Prepublication originals only. Formal Release, channel activation and Production are separate.\n").encode()
    need(set(members) == names("APP06", "0.1.20"), "APP06_HOLD_RELEASE_MEMBERS")
    return members


def app06_stage_hold(api, q, root):
    repo = app06_authority(api, q)
    witness = app06_run_proof(api, q, repo)
    raw = blob_data(api, repo, app06_stage_ref(api, q, repo))
    need(len(raw) == q["bytes"] and sha(raw) == q["sha256"], "APP06_HOLD_STAGE_BYTES")
    original = app07_archive_members(raw, APP06_PACKAGES | APP06_RECEIPTS)
    need(witness == {n: {"bytes": len(original[n]), "sha256": sha(original[n])} for n in APP06_PACKAGES},
         "APP06_HOLD_ORIGINAL_BYTE_WITNESS_MISMATCH")
    members = app06_release_members(q, original)
    for name, data in {**members, **{n: original[n] for n in APP06_RECEIPTS}}.items():
        write_private(root / name, data)
    write_private(root / "transport.json", json.dumps({"request": q, "witness": witness,
        "members": {n: {"bytes": len(v), "sha256": sha(v), "blob": blob(v)}
                    for n, v in members.items()}}, sort_keys=True).encode())
    print("SHARED_PUBLISHER_APP06_TRANSPORT=PASS;STAGE=" + q["stage"])


def app06_staged_originals(q, root):
    members = app06_release_members(q, {n: local_file(root, n) for n in APP06_PACKAGES | APP06_RECEIPTS})
    mark = load(local_file(root, "transport.json"))
    witness = {n: {"bytes": len(members[n]), "sha256": sha(members[n])} for n in APP06_PACKAGES}
    need(mark == {"request": q, "witness": witness,
                  "members": {n: {"bytes": len(v), "sha256": sha(v), "blob": blob(v)}
                              for n, v in members.items()}} and
         all(local_file(root, n) == v for n, v in members.items()), "APP06_HOLD_STAGED_BYTES")
    return members


def app06_hold_write(api, q, root):
    members = app06_staged_originals(q, root)
    repo = app06_authority(api, q, write=True)
    witness = app06_run_proof(ReadOnly(), q, repo)
    need(witness == {n: {"bytes": len(members[n]), "sha256": sha(members[n])} for n in APP06_PACKAGES},
         "APP06_HOLD_ORIGINAL_BYTE_WITNESS_MISMATCH")
    app06_stage_ref(api, q, repo)
    # Consume #5052 inside the existing admitted Publisher writer. No new
    # credential or candidate execution, no Artifact, no writes to main.
    from scripts import shared_private_hold as common
    need(common.identity("APP06", "0.1.20", APP06_SOURCE, APP06_TREE) ==
         (repo, profile("APP06")[1], "refs/heads/" + APP06_HOLD_REF), "APP06_COMMON_HOLD_SCOPE")
    main = get(api, repo, "/git/ref/heads/main").get("object", {}).get("sha")
    need(match(HEX, main), "APP06_HOLD_MAIN")
    receipt = {n: {"bytes": len(raw), "sha256": sha(raw), "blob": blob(raw)} for n, raw in members.items()}
    ref = "/git/ref/heads/" + APP06_HOLD_REF
    def revalidate():
        app06_authority(ReadOnly(), q, write=True)
        main_is(ReadOnly(), repo, main)
        app06_stage_ref(ReadOnly(), q, repo)
        need(app06_run_proof(ReadOnly(), q, repo) == witness, "APP06_COMMON_HOLD_PROOF_DRIFT")
    revalidate()
    existing = get(api, repo, ref, missing=True)
    if existing is None:
        created = get(api, repo, "/git/refs", method="POST",
                      data={"ref": "refs/heads/" + APP06_HOLD_REF, "sha": APP06_SOURCE})
        need(created.get("ref") == "refs/heads/" + APP06_HOLD_REF and
             created.get("object", {}).get("sha") == APP06_SOURCE, "APP06_COMMON_HOLD_RESERVATION")
        existing = get(api, repo, ref)
    need(existing.get("ref") == "refs/heads/" + APP06_HOLD_REF and
         existing.get("object", {}).get("type") == "commit", "APP06_COMMON_HOLD_REF")
    hold = existing["object"]["sha"]
    need(match(HEX, hold), "APP06_HOLD_EXISTING_REF")
    if hold == APP06_SOURCE:
        result = common.retain(ReadOnly(), os.environ["GH_TOKEN"], root,
            project="APP06", version="0.1.20", source=APP06_SOURCE, tree=APP06_TREE,
            main=main, originals=members, receipt=receipt, revalidate_admission=revalidate)
        need(result.get("ref") == "refs/heads/" + APP06_HOLD_REF and
             result.get("source") == APP06_SOURCE and result.get("tree") == APP06_TREE and
             match(HEX, result.get("hold")) and match(HEX, result.get("hold_tree")), "APP06_COMMON_HOLD_RESULT")
        hold = result["hold"]
        print("SHARED_PUBLISHER_APP06_COMMON_HOLD=PASS;COMMIT=" + hold, flush=True)
    # Existing non-source refs are not overwritten. The independent readback
    # must prove exact parent, complete member set and every original byte.
    write_private(root / "hold.json", json.dumps({"request": q, "hold": hold}).encode())

def app06_hold_readback(api, q, root):
    members = app06_staged_originals(q, root)
    repo = app06_authority(api, q)
    marker = load(local_file(root, "hold.json"))
    hold = marker.get("hold")
    need(marker.get("request") == q and match(HEX, hold), "APP06_HOLD_MARKER")
    ref = get(api, repo, "/git/ref/heads/" + APP06_HOLD_REF)
    commit = get(api, repo, "/git/commits/" + hold)
    tree = commit.get("tree", {}).get("sha")
    need(ref.get("ref") == "refs/heads/" + APP06_HOLD_REF and ref.get("object", {}).get("sha") == hold and
         commit.get("sha") == hold and match(HEX, tree) and
         [p.get("sha") for p in commit.get("parents", [])] == [APP06_SOURCE], "APP06_HOLD_REMOTE_COMMIT")
    old, new = tree_inventory(api, repo, APP06_TREE), tree_inventory(api, repo, tree)
    from scripts import shared_private_hold as common
    receipt = {n: {"bytes": len(raw), "sha256": sha(raw), "blob": blob(raw)} for n, raw in members.items()}
    encoded, _ = common.original_members("APP06", "0.1.20", APP06_SOURCE, APP06_TREE, members, receipt)
    paths = set(encoded)
    need({k for k in old.keys() | new.keys() if old.get(k) != new.get(k)} == paths and not paths.intersection(old)
         and all(new.get(path) == ("blob", "100644", blob(raw), len(raw)) for path, raw in encoded.items()),
         "APP06_HOLD_REMOTE_DIFF")
    for n, data in sorted(members.items()):
        spec = {"path": "release-inputs/v0.1.20/" + n, "bytes": len(data), "sha256": sha(data), "blob": blob(data)}
        need(read_blob(api, repo, tree, spec, {"project": "APP06", "version": "0.1.20"}) == data, "APP06_HOLD_REMOTE_BYTES")
        print("SHARED_PUBLISHER_APP06_HOLD_ASSET=PASS;NAME=" + n + ";BLOB=" + spec["blob"] +
              ";BYTES=" + str(spec["bytes"]) + ";SHA256=" + spec["sha256"])
    print("SHARED_PUBLISHER_APP06_HOLD=PASS;COMMIT=" + hold + ";TREE=" + tree)


def cli(phase):
    os.umask(0o077)
    q, c, number = context(load(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes()), os.environ)
    if "private_ticket" not in q:
        return execute_phase(phase, q, c, number)
    # No private path, hash, proof, release ID or exception detail in public logs.
    receipts = []
    receipt_scope = PRIVATE_DENIAL_RECEIPTS.set(receipts)
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            outcome=execute_phase(phase, q, c, number)
    except Exception as exc:
        # The private phase suppresses all ordinary output. Only receipts
        # constructed by the API transport can cross that boundary.
        for receipt in receipts:
            print(receipt, flush=True)
        reason = str(exc) if isinstance(exc, ValueError) else ""
        safe = {"PRIVATE_JOINT_BINDING","PRIVATE_JOINT_RECEIPT","PRIVATE_JOINT_TIME",
                "PRIVATE_JOINT_OWNER","PRIVATE_JOINT_RECORD","PRIVATE_JOINT_SCOPE","PRIVATE_JOINT_EXPIRED",
                "PRIVATE_JOINT_RUN","PRIVATE_JOINT_JOB","PRIVATE_JOINT_STEP","PRIVATE_JOINT_CHRONOLOGY",
                "PRIVATE_JOINT_ASSET_TIME","PRIVATE_JOINT_PUBLISHER_EVIDENCE","PRIVATE_JOINT_CHANNEL_PR",
                "PRIVATE_JOINT_CHANNEL_TREE","PRIVATE_JOINT_CHANNEL_DIFF","PRIVATE_JOINT_CHANNEL_BLOB",
                "PRIVATE_JOINT_CHANNEL_LINEAGE","PRIVATE_JOINT_CLIENT_REQUEST","PRIVATE_JOINT_CLIENT_TIME",
                "PRIVATE_JOINT_CLIENT_EVIDENCE","PRIVATE_JOINT_PROFILE","PRIVATE_JOINT_CANCELLED",
                "PRIVATE_JOINT_OWNER_ORDER","PRIVATE_JOINT_EVIDENCE_ORDER","PRIVATE_JOINT_DRIFT","PRIVATE_JOINT_PHASE",
                "PRIVATE_MAIN", "PRIVATE_PRS", "PRIVATE_MERGE", "PRIVATE_COMMENTS",
                "PRIVATE_UNIQUE", "PRIVATE_OWNER", "PRIVATE_BINDING", "PRIVATE_DRIFT",
                "APP08_RECOVERY_REQUEST", "APP08_RECOVERY_PROOFS", "APP08_RECOVERY_VERIFY",
                "APP08_RECOVERY_CONTROL_DIFF", "APP08_RECOVERY_CONTROL_HISTORY", "APP08_RECOVERY_ORIGINAL_PR",
                "APP08_RECOVERY_JOBS", "APP08_RECOVERY_STEPS", "APP08_RECOVERY_RUN", "APP08_RECOVERY_LOG",
                "APP08_RECOVERY_ORIGINAL_LEDGER", "APP08_RECOVERY_MISSING_REF", "APP08_RECOVERY_CONTROL_PROOF",
                "APP08_RECOVERY_RETAIN_PROOF", "APP08_RECOVERY_REMOTE_ORIGINALS", "APP08_RECOVERY_HOLD_REF",
                "APP08_RECOVERY_HOLD_PARENT", "APP08_RECOVERY_MACHINE_RECEIPT", "APP08_RECOVERY_PROVENANCE", "APP08_RECOVERY_SUMS",
                "PROOF_JOB", "PROOF_RUN", "CONTROL_ANCESTRY", "SINGLE_GO_RUN",
                "REVIEWED_CONTROL_PR", "REVIEWED_CONTROL_JOB", "REVIEWED_CONTROL_DIFF",
                "REVIEWED_CONTROL_TEST_IDENTITY", "REVIEWED_CONTROL_PROOF_REQUIRED",
                "API_HTTP_401", "API_HTTP_403", "API_HTTP_404", "API_HTTP_UNKNOWN",
                "MAIN_DRIFT", "GOV_CURRENT", "OWNING_CURRENT", "FINAL_ADMISSION",
                "STALE_GO", "UNEDITED_OWNER_GO", "PUBLISHER_SCOPE", "RUN_IDENTITY",
                "MAIN_SECURITY_REQUIRED", "MAIN_SECURITY_JOB", "CONTROL_CHECKOUT",
                "REVIEWED_CONTROL_RUN", "REVIEWED_CONTROL_RUN_ANCESTRY", "REVIEWED_CONTROL_HISTORY",
                "REVIEWED_CONTROL_BLOB", "REVIEWED_CONTROL_BASE_ANCESTRY", "REVIEWED_CONTROL_COMMENT",
                "REVIEWED_CONTROL_PR_BLOB", "REVIEWED_CONTROL_PR_FILES",
                "REVIEWED_CONTROL_NORMAL_MERGE", "REVIEWED_CONTROL_PR_INVENTORY",
                "HOLD_SOURCE_ANCESTRY", "ORIGINAL_TREE_ENTRY", "ORIGINAL_SHA256",
                "EXISTING_RELEASE_OR_DRAFT", "TAG_RELEASE_EXISTS", "DRAFT_UNIQUENESS",
                DRAFT_CREATE_VISIBILITY_PENDING,
                "API_HTTP_422", "API_HTTP_429", "API_HTTP_502", "API_HTTP_503", "API_HTTP_504",
                "PRIVATE_REVIEW_DRIFT", "PRIVATE_REVIEW_RECORD", "PRIVATE_REVIEW_OPERATION",
                "RESUME_RELEASE_UNIQUENESS", "RESUME_RELEASE_CONTENT", "RESUME_ASSET_INVENTORY",
                "RESUME_TAG_CREATE", "RESUME_EXISTING_ASSET_BYTES", "RELEASE_IDENTITY",
                "REMOTE_ASSET_METADATA", "TAG_IDENTITY", "REMOTE_ORIGINAL_BYTES",
                "DEV01_RECOVERY_RUN", "DEV01_RECOVERY_JOB_INVENTORY", "DEV01_RECOVERY_JOB",
                "DEV01_RECOVERY_HISTORY", "DEV01_RECOVERY_PROOFS", "DEV01_RECOVERY_LOG_PROOF",
                "DEV01_RECOVERY_LOG_RECEIPT", "DEV01_RECOVERY_ORIGINAL_LEDGER",
                "DEV01_RECOVERY_HOLD_RECEIPT", "DEV01_RECOVERY_HOLD_PARENT", "DEV01_RECOVERY_HOLD_REF",
                "DEV01_RECOVERY_VERIFY_REQUIRED", "DEV01_RECOVERY_VERIFY_RUN",
                "DEV01_RECOVERY_VERIFY_IDENTITY", "DEV01_RECOVERY_BROWSER_REPORT",
                "APP101_PRIVATE_REQUIRED","APP101_RELEASE_IDENTITY","APP101_OWNING_PROOFS","APP101_VERIFICATION",
                "APP101_ORIGINAL_IDENTITY","APP101_PRODUCT_PARENTS","APP101_CONTROL_DIFF","APP101_HOLD_PARENT",
                "APP101_HOLD_REF","APP101_MACHINE_PROOF","APP101_ORIGINAL_PROVENANCE","APP101_ORIGINAL_SUMS",
                "APP101_STRUCTURE_READ","APP101_STRUCTURE_SOURCE","APP101_STRUCTURE_GOV","APP101_DELIVERY_STRUCTURE","APP101_STRUCTURE_CLEANUP",
                "APP102_PRIVATE_REQUIRED", "APP102_OWNING_PROOFS", "APP102_PRODUCT_PARENTS",
                "APP103_NORMAL_MERGE_REQUIRED", "APP103_PRIVATE_REQUIRED", "APP103_OWNING_PROOFS", "APP103_PRODUCT_PARENTS",
                "INTEGRATION_MODE_NOT_ADOPTED", "INTEGRATION_IDENTICAL_TREE_INVENTORY",
                "ORIGINAL_SOURCE_NOT_MERGED", "INTEGRATION_DIFF_TRUNCATED",
                "APP07_PRIVATE_REQUIRED", "APP07_OWNING_PROOFS", "APP07_VERIFICATION",
                "APP07_CONTROL_MODE", "APP07_HOLD_PARENT", "APP07_HOLD_REF", "APP07_MACHINE_PROOF",
                "APP07_ORIGINAL_PROVENANCE", "APP07_ORIGINAL_SUMS",
                "APP07_RECOVERY_ORIGIN_HISTORY", "APP07_RECOVERY_SCOPE", "APP07_RECOVERY_ZERO_STEP",
                "APP07_RECOVERY_LOG", "APP07_RECOVERY_BYTES", "APP07_RECOVERY_ROUTING",
                "APP07_MISSING_REF_JOBS", "APP07_MISSING_REF_STEPS", "APP07_MISSING_REF_PRODUCT_LOG",
                "APP07_MISSING_REF_LEDGER", "APP07_MISSING_REF_FAILURE_LOG", "APP07_MISSING_REF_RETAIN_LOG",
                "APP07_HISTORY_LOG_SIZE", "APP07_HISTORY_LOG_TRANSPORT",
                "APP07_HISTORY_LOG_CLI_ARGUMENT", "APP07_HISTORY_LOG_UNCLASSIFIED",
                "DEV03_PRIVATE_REQUIRED", "DEV03_VERSION", "DEV03_OWNING_PROOFS",
                "DEV03_VERIFICATION", "DEV03_PRODUCT_PARENTS", "DEV03_PREVIOUS_VERSION",
                "DEV03_CONTROL_ANCESTRY", "DEV03_CONTROL_DIFF", "DEV03_CONTROL_BLOB",
                "DEV03_HOLD_PARENT", "DEV03_HOLD_REF", "DEV03_MACHINE_PROOF",
                "DEV03_ORIGINAL_PROVENANCE", "DEV03_ORIGINAL_SUMS", "PRIVATE_VERIFY_PROJECT",
                "DEV03_RESUME_FIELDS", "DEV03_RESUME_RUN", "DEV03_RESUME_OWNER",
                "DEV03_RESUME_IDENTITY", "DEV03_RESUME_CONTROL", "DEV03_RESUME_JOB", "DEV03_RESUME_FAILURE"}
        safe |= {"DEV03_RESUME_READ_"+stage+"_"+category
                 for stage in ("OWNING","PROOFS","PRIOR_ISSUE","HISTORY_LOG","HISTORY_PARSE","PRIOR_VERIFY","ORIGINAL","DRAFT")
                 for category in ("API_FRAME","SCHEMA","TIMEOUT","ASSERTION","UNKNOWN") }
        safe |= {"API_HTTP_415_JOB_LOG_MEDIA", "API_CLI_HTTP_2XX_NONZERO", "API_CLI_HTTP_REDIRECT_NONZERO",
                 "DEV01_HISTORY_SCOPE", "DEV01_HISTORY_LOG_SIZE", "DEV01_HISTORY_LOG_TRANSPORT",
                 "DEV01_HISTORY_LOG_CLI_ARGUMENT", "DEV01_HISTORY_LOG_UNCLASSIFIED"}
        safe |= {"SYS02_PRIVATE_MODULE", "SYS02_CONSUMER_PROOF", "SYS02_PRIOR_VERIFY",
                 "SYS02_HOLD_PARENT", "SYS02_HOLD_REF", "SYS02_HOLD_DIFF",
                 "SYS02_CONSUMER_BYTES", "SYS02_CONSUMER_LOG", "SYS02_MODULE_CANDIDATE",
                 "SYS02_MODULE_SUMS", "SYS02_MODULE_FILES", "SYS02_MODULE_MANIFEST", "SYS02_MODULE_SOURCE_BYTES",
                 "OWNING_VERSION", "GOV_SCOPE"}
        safe |= {"DEV03_HISTORY_LOG_TRANSPORT", "DEV03_HISTORY_LOG_CLI_ARGUMENT", "DEV03_HISTORY_LOG_UNCLASSIFIED",
                 "DEV03_HISTORY_FORMAT", "DEV03_HISTORY_ORDER", "DEV03_HISTORY_RECEIPT",
                 "DEV03_HISTORY_MARKER", "DEV03_HISTORY_INCOMPLETE", "DEV03_HISTORY_MARKER_BODY", "DEV03_HISTORY_MARKER_DUPLICATE",
                 "DEV03_HISTORY_MARKER_SEQUENCE", "DEV03_HISTORY_MARKER_RECEIPT_ORDER"}
        raise ValueError(reason if reason in safe or publisher_http_reason(reason) or re.fullmatch(r"API_HTTP_[1-5][0-9]{2}",reason) else "PRIVATE_PHASE_FAILED") from None
    finally:
        PRIVATE_DENIAL_RECEIPTS.reset(receipt_scope)
    # Emit a public-safe capability witness only for a newly executed,
    # successfully verified original issue. No old resume can acquire it.
    if phase == "verify" and q["action"] == "issue":
        print(DRAFT_WRITER_CONTRACT.decode("ascii"), flush=True)
    if phase=="readback" and outcome is True:
        print("SHARED_PUBLISHER_PRIVATE_JOINT_RECEIPT=PASS",flush=True)
    if phase=="joint-channel" and q["action"]=="joint-scope":
        need(outcome=="SCOPE_ONLY","PRIVATE_JOINT_SCOPE")
        print("SHARED_PUBLISHER_CONDITIONAL_SCOPE=PASS;CLIENT=NOT_PROVEN;ACTIVATION=NOT_GRANTED;WRITES=0",flush=True)
    elif phase=="joint-channel" and outcome is True:
        print("SHARED_PUBLISHER_PRIVATE_JOINT_CHANNEL=PASS;WRITES=0",flush=True)
    print("SHARED_PUBLISHER_PRIVATE_PHASE=PASS;PHASE=" + phase)


def execute_phase(phase, q, c, number):
    api = API()
    run = os.environ["GITHUB_RUN_ID"]
    need(match(r"[1-9][0-9]*", run), "RUN_ID")
    root = Path(os.environ["RUNNER_TEMP"]) / ("vf-shared-publisher-" + run)
    mark = {"run": run, "comment": c["id"], "request": q}
    if phase == "admit":
        live_admit(api, q, c, number)
        root.mkdir(mode=0o700, exist_ok=False)
        write_private(root / "admitted.json", json.dumps(mark).encode())
        with open(os.environ["GITHUB_OUTPUT"], "a") as f:
            # Both proof levels run in the existing read-only step, never a writer.
            mode = "joint-channel" if q["action"] == "joint-scope" else q["action"]
            f.write("mode=" + mode + "\n")
    else:
        need(root.is_dir() and not root.is_symlink() and load(local_file(root, "admitted.json")) == mark, "ADMISSION_MARKER")
        if q["action"]=="joint-scope":
            need(phase=="joint-channel","PRIVATE_JOINT_PHASE")
            from scripts.private_joint_release import scope_gate
            return scope_gate(ReadOnly(),q,c)
        if q["action"]=="joint-channel":
            need(phase=="joint-channel","PRIVATE_JOINT_PHASE")
            from scripts.private_joint_release import gate
            return gate(ReadOnly(),q,c)
        if "private_ticket" in q:
            ticket = q
            need(phase == "verify" or (ticket["action"] in ("issue", "resume") and
                 phase in ("authority-recheck", "recheck", ticket["action"], "readback")), "PRIVATE_PHASE")
            if phase == "verify":
                resolved = publisher_operation("PRIVATE_REQUEST", private_request, ReadOnly(), ticket, c)
                write_private(root / "private-request.json", json.dumps(resolved).encode())
            else:
                resolved = load(local_file(root, "private-request.json"))
                if phase == "authority-recheck":
                    need(resolved == publisher_operation("PRIVATE_REQUEST", private_request, ReadOnly(), ticket, c), "PRIVATE_DRIFT")
            q = resolved["request"]
            need(all(ticket[k] == q[k] for k in ("action", "project", "control")), "PRIVATE_BINDING")
            mark = {**mark, "private": resolved}
        if q["action"] == "issued-readback":
            need(phase == "issued-readback", "ISSUED_READBACK_PHASE")
            from scripts.issued_channel_evidence import current_issued_readback
            readonly = ReadOnly()
            registry = gov_registry(readonly, q["gov"])
            for project in q["projects"]:
                current_issued_readback(readonly, project, registry)
                print("VF_ISSUED_READBACK=PASS;PROJECT=" + project +
                      ";SCOPE=OFFICIAL_PACKAGE_BYTES;CLIENT=NOT_PROVEN;AUTHORIZATION=NOT_GRANTED", flush=True)
            gov_registry(readonly, q["gov"])
            print("VF_ISSUED_READBACK_COMPLETE=PASS;MUTATIONS=0", flush=True)
            return
        if q["action"] == "probe":
            readonly = ReadOnly()
            if phase == "probe-read":
                registry = gov_registry(readonly, q["gov"])
                for project in q["projects"]:
                    registry_scope(registry, project)
                    scope(readonly, project)
                    print("SHARED_PUBLISHER_PRIVATE_READ_SCOPE=PASS;PROJECT=" + project)
                if q["projects"] == ["APP03"]:
                    app03_review_probe(readonly)
                write_private(root / "probe.json", json.dumps(q).encode())
            elif phase == "probe-write-scope":
                need(load(local_file(root, "probe.json")) == q, "PROBE_MARKER")
                for project in q["projects"]:
                    scope(readonly, project, write=True)
                    print("SHARED_PUBLISHER_EXISTING_WRITE_SCOPE=PASS;PROJECT=" + project)
                if q["projects"] == ["APP03"]:
                    app03_writer_probe(readonly)
                print("SHARED_PUBLISHER_SCOPE_PROBE=PASS;MUTATIONS=0")
            else:
                raise ValueError("PROBE_PHASE")
            return
        if q["action"] == "preserve" and q["project"] == "APP06":
            if phase == "hold-stage":
                app06_stage_hold(ReadOnly(), q, root)
            elif phase == "hold-recheck":
                live_admit(ReadOnly(), q, c, number)
                app06_staged_originals(q, root)
                write_private(root / "hold-authorized.json", json.dumps(mark).encode())
            elif phase == "hold-write":
                need(load(local_file(root, "hold-authorized.json")) == mark, "APP06_HOLD_FINAL_ADMISSION")
                app06_hold_write(api, q, root)
            elif phase == "hold-readback":
                app06_hold_readback(ReadOnly(), q, root)
            else:
                raise ValueError("APP06_HOLD_PHASE")
            print("SHARED_PUBLISHER_PHASE=PASS;PHASE=" + phase)
            return
        if q["action"] in ("hold-preflight", "preserve"):
            if phase == "hold-stage":
                app07_stage_hold(ReadOnly(), q, root)
            elif phase == "hold-probe" and q["action"] == "hold-preflight":
                app07_transport(q, root)
                readonly = ReadOnly()
                repo = app07_authority(readonly, q, write=True)
                need(get(readonly, repo, "/git/ref/heads/" + APP07_HOLD_REF, missing=True) is None,
                     "APP07_HOLD_ALREADY_EXISTS")
                print("SHARED_PUBLISHER_APP07_HOLD_PREFLIGHT=PASS;MUTATIONS=0")
            elif phase == "hold-recheck" and q["action"] == "preserve":
                live_admit(ReadOnly(), q, c, number)
                app07_staged_originals(q, root)
                write_private(root / "hold-authorized.json", json.dumps(mark).encode())
            elif phase == "hold-write" and q["action"] == "preserve":
                need(load(local_file(root, "hold-authorized.json")) == mark, "APP07_HOLD_FINAL_ADMISSION")
                app07_hold_write(api, q, root)
            elif phase == "hold-readback" and q["action"] == "preserve":
                app07_hold_readback(ReadOnly(), q, root)
            else:
                raise ValueError("APP07_HOLD_PHASE")
            print("SHARED_PUBLISHER_PHASE=PASS;PHASE=" + phase)
            return
        split_review = "private" in mark and (q["project"] == "APP03" and "reviewed_control" in q or dev01_split_recovery(q) or app07_controlled(q) or app08_recovery(q))
        if split_review and phase in ("recheck", "issue", "resume"):
            raw = local_file(root, "merged-control.json")
            mark["merge_evidence"] = sha(raw)
            if phase in ("issue", "resume"):
                api = App03MergeEvidence(api, load(raw), project=q["project"])
        if phase == "verify":
            publisher_operation("VERIFY", stage, api, q, root)
        elif phase == "authority-recheck":
            if split_review:
                api = App03MergeEvidence(ReadOnly(), project=q["project"])
            publisher_operation("AUTHORITY_RECHECK", gov_owning, api, q)
            staged(q, root)
            if split_review:
                need(api.records, "PRIVATE_REVIEW_RECORD")
                raw = json.dumps(api.records, sort_keys=True).encode()
                write_private(root / "merged-control.json", raw)
                mark["merge_evidence"] = sha(raw)
            write_private(root / "authority.json", json.dumps(mark).encode())
        elif phase == "recheck":
            need(load(local_file(root, "authority.json")) == mark, "AUTHORITY_RECHECK")
            live_admit(api, q, c, number)
            staged(q, root)
            write_private(root / "authorized.json", json.dumps(mark).encode())
        elif phase == "issue":
            need(load(local_file(root, "authority.json")) == mark and
                 load(local_file(root, "authorized.json")) == mark, "FINAL_ADMISSION")
            from scripts.private_joint_release import binding_from_mark
            binding=binding_from_mark(q,mark)
            if binding is None:
                publisher_operation("ISSUE", publish, api, q, root)
            else:
                publisher_operation("ISSUE", publish, api, q, root,joint_binding=binding)
        elif phase == "resume":
            need(load(local_file(root, "authority.json")) == mark and
                 load(local_file(root, "authorized.json")) == mark, "FINAL_ADMISSION")
            publisher_operation("RESUME", resume_publish, api, q, root)
        elif phase == "readback":
            from scripts.private_joint_release import binding_from_mark
            binding=binding_from_mark(q,mark)
            if binding is None:
                publisher_operation("READBACK", readback, api, q, root)
            else:
                publisher_operation("READBACK", readback, api, q, root,joint_binding=binding)
                return True
        else:
            raise ValueError("PHASE")
    print("SHARED_PUBLISHER_PHASE=PASS;PHASE=" + phase)


def publisher_phase_receipt(phase, outcome, reason):
    from scripts.shared_test_result import emit_phase_receipt
    run=os.environ["GITHUB_RUN_ID"]
    root=Path(os.environ["RUNNER_TEMP"])/("vf-shared-publisher-"+run)
    identity={}
    if match(r"[1-9][0-9]*",run) and (root/"admitted.json").is_file():
        q=load(local_file(root,"admitted.json"))["request"]
        identity={k:q[k] for k in ("source","tree","integrated_source","integrated_tree","hold","hold_tree") if k in q}
    emit_phase_receipt("shared-publisher",phase,outcome,reason,identity)

if __name__ == "__main__":
    try:
        need(len(sys.argv) == 2, "PHASE")
        cli(sys.argv[1])
    except Exception as e:
        reason = str(e) if isinstance(e, ValueError) else type(e).__name__
        print("SHARED_PUBLISHER_STOP=" + (reason if match(r"[A-Za-z0-9_]{1,100}", reason) else "CONTROL_FAILURE"))
        try:publisher_phase_receipt(sys.argv[1],"FAIL",reason if match(r"[A-Z0-9_]{1,100}",reason) else "CONTROL_FAILURE")
        except Exception:print("VF_PHASE_RECEIPT_UNAVAILABLE",flush=True)
        sys.exit(1)
    else:
        try:publisher_phase_receipt(sys.argv[1],"PASS","COMPLETED")
        except Exception:print("VF_PHASE_RECEIPT_UNAVAILABLE",flush=True)
