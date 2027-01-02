"""Independent exact native control review; no candidate workflow execution."""
import ast
import hashlib
import json
import inspect
import textwrap
import os
import re
import subprocess
import tempfile
from pathlib import Path
from p04_control_review import metadata as control_metadata, need, GOV, OID, OWNER

# Existing reviewed control scopes. APP102 binds two private reviewed blobs.
PROFILES = {
    "dev-wordpress": (1486357369, ".github/workflows/asset-checks.yml", "native", "vf-d03", "dev03-native-ui", 10,
        "1aa18be7e135f81b786544d83f9a3c16165b4ff2", "b5bf4b3d208e14b541b9b7c90166c444fc7b0db4",
        "8b66f2eca83b8df4ef93cd247cd8f220f6fba3e0"),
    "site-web": (1482052934, ".github/workflows/dev015-readonly-admission.yml", "dev-ui-native", "vf-p10", "web01-dev-browser", 63,
        "9a066ea47d0054eb60b5335a8c163b5a577e9c29", "8e14914af015e36dd5c8f3150e9ca4a2c6b742f8",
        "e42c6ec4aae17b9eb61871adef5bf9f43d897944"),
}

def reviewed_blob(api, meta, path):
    """Bind a normal source-review record to the live private PR delta.

    A COMMENT is source review evidence, never a GitHub approval or machine PASS.
    No candidate file can attest to itself; use the authenticated PR review API.
    """
    root="/repos/llhzx2018/site-web/pulls/"+str(meta["pr"])
    files=meta.get("verified_files")
    need(isinstance(files,list) and len(files)==1 and files[0].get("filename")==path
         and files[0].get("status")=="modified","CONTROL_DIFF")
    blob=files[0].get("sha","")
    need(isinstance(blob,str) and re.fullmatch(r"[0-9a-f]{40}",blob),"CONTROL_REGULAR_BLOB")
    marker=("VF-NATIVE-CONTROL-SOURCE-REVIEW-V1 BASE="+meta["base"]+
            " SOURCE="+meta["head"]+" TREE="+meta["tree"]+" BLOB="+blob)
    reviews=api("GET",root+"/reviews?per_page=100")
    need(isinstance(reviews,list) and len(reviews)<100,"CONTROL_REVIEW_INVENTORY")
    matches=[r for r in reviews if r.get("state")=="COMMENTED"
             and r.get("commit_id")==meta["head"]
             and r.get("user",{}).get("id")==OID and r.get("user",{}).get("login")==OWNER
             and r.get("author_association")=="OWNER" and r.get("submitted_at")
             and isinstance(r.get("body"),str) and r["body"].splitlines()[:1]==[marker]]
    need(len(matches)==1,"CONTROL_SOURCE_REVIEW")
    return blob


APP102_REPO = "app-wp-ops"
APP102_ID = 1332776051
APP102_FLOW = ".github/workflows/app102-native-acceptance.yml"
APP102_TEST = "tests/unit/test_s01_static_modernization.py"
APP102_PATHS = {APP102_FLOW, APP102_TEST}



# Exact #421 original-issued joint business proof. This is a one-candidate
# extension, not a generic cross-repository or arbitrary native test grant.
APP102_JOINT_IDENTITY = (
    "31193af9a5c7b66dfba5b94145ff3709ccc0b54f",
    "953b981322f0c701a9039656e6979878e767481b",
    "600f51b1daefb1661c4aca06ab60867c0a2cd578",
)
APP102_JOINT_PRIOR = "f2980764ce6d5ebb71e4459ffc910461b3a5c1db"
APP102_JOINT_BLOBS = {
    APP102_FLOW: "e297e21b35631488ca3ab4775086444197349f88",
    "tests/s01-joint-issued-acceptance.py": "08184684f0e6be40663769b81cdc24c3e74f166c",
    "tests/s01-joint-issued-fixture.php": "5fb9c812e04579ebaa9cb7450a6e33a52b7016bd",
    "tests/s01-joint-issued-inputs.py": "71ef0c397f46fdf7da28c780309dd5fa11f1a99f",
    "tests/s01-joint-issued-native.py": "5aad3d162450ae6747a2ef60afc61eda1389a0c5",
}
APP102_JOINT_DIFF = {p: "modified" if p == APP102_FLOW else "added" for p in APP102_JOINT_BLOBS}
APP102_JOINT_SUCCESSOR_IDENTITY = (
    "bc1fdfd689a0f9c09f110dacdeea51698c0bd09b",
    "a41e1425997d541d6748fceedefa3d8725c8b6a2",
    "bae61f35adbdad47c26779eeefdb0b285baef67c",
)
APP102_JOINT_NATIVE = "tests/s01-joint-issued-native.py"
APP102_JOINT_SUCCESSOR_BLOBS = {
    APP102_FLOW:"f7b2479bb1d0cce1866d781f4c005c17d9d5d074",
    APP102_JOINT_NATIVE:"262b63d3b1be5eb848fbbbb138fc0f0c298bd467",
}
APP102_JOINT_SUCCESSOR_DIFF = dict.fromkeys(APP102_JOINT_SUCCESSOR_BLOBS,"modified")
APP102_JOINT_FFMPEG_IDENTITY = (
    "9ae6b5e4f5f1ba6ff675b653e42eea713a255496",
    "2d6a39fef333f6545a0708663253ffbc03009f3e",
    "2967b7530a19daf0bc1ca658ee2c1ae9054c0484",
)
APP102_JOINT_FFMPEG_BLOBS = {
    APP102_FLOW:"8ab8989f1f7ebc97829c6201e7e2efca10656eb0",
    APP102_JOINT_NATIVE:"74030a07b0892dc45f8c00e01494810a16b2bc9d",
}
APP102_JOINT_FFMPEG_DIFF = dict.fromkeys(APP102_JOINT_FFMPEG_BLOBS,"modified")
APP102_JOINT_EXACT_DOWNLOAD_IDENTITY = (
    "33f88263c8de1b49156e40ffe44805ba9c1e4bab",
    "e206241b736d4e1d9a7a32eaa3238c25dc0e1824",
    "806672e484fe457001182a0a824b45b65c1433e6",
)
APP102_JOINT_EXACT_DOWNLOAD_BLOBS = {
    APP102_FLOW:"857b06c22584c41bd0a387f871f641f59405aad4",
    APP102_JOINT_NATIVE:"eee839b5ea10662f9e2c6c3426be41a3def6a8e4",
}
APP102_JOINT_EXACT_DOWNLOAD_DIFF = dict.fromkeys(APP102_JOINT_EXACT_DOWNLOAD_BLOBS,"modified")
APP102_JOINT_BROWSER_IDENTITY = (
    "83c4146e576f323ff69c82aeef36bbb0272f4bdf",
    "5afca932ed25a04f63c9fbf541f984398d869641",
    "33fdd85bd73529a1202c8c0d520c5b4219387d19",
)
APP102_JOINT_BROWSER_BLOBS = {
    APP102_FLOW:"10e07180903652d953efdaee1c82fdbe33beaeb9",
    APP102_JOINT_NATIVE:"2b99fb89695043d7afd61fd3fd09b041b41339bf",
}
APP102_JOINT_BROWSER_DIFF = dict.fromkeys(APP102_JOINT_BROWSER_BLOBS,"modified")
APP102_JOINT_FIXTURE_RECEIPT_IDENTITY = (
    "7df3995184a24b84eef1bdc974448c4590c44854",
    "34cc278c46097c9fae3194ba34ce4699555b1983",
    "9ce497b7d85c1ffb2e9d71797efd19ee3527905b",
)
APP102_JOINT_FIXTURE_RECEIPT_BLOBS = {
    APP102_FLOW:"72238378d5e683993d96b97718c1cdf3eb180aa1",
    APP102_JOINT_NATIVE:"9a5a3bb312c3d2c23980a2fd51073f7e46d5e47b",
}
APP102_JOINT_FIXTURE_RECEIPT_DIFF = dict.fromkeys(APP102_JOINT_FIXTURE_RECEIPT_BLOBS,"modified")
APP102_JOINT_RUNTIME_IDENTITY = (
    "986cb429e923dddc24b98bfabcd146ed62da4dba",
    "7492172bbf5456ab07cca95115c1476012b2d374",
    "f558a20197be49cae9497f6a377d7b2cea425f28",
)
APP102_JOINT_RUNTIME_BLOBS = {
    APP102_FLOW:"035250f1085ebdc3139a848df12da5801ff871a3",
    APP102_JOINT_NATIVE:"f2167054239b9dd50f01a309209b922284c05a35",
}
APP102_JOINT_RUNTIME_DIFF = dict.fromkeys(APP102_JOINT_RUNTIME_BLOBS,"modified")
APP102_JOINT_LICENSED_IDENTITY = (
    "ba679a24cfe069e448603f83d913d6d6a5b85122",
    "8fceada7f077212abf1aeec8574a27f3cf6d9897",
    "711e6f68d3471363350ca05d3b60adc2e4241c6b",
)
APP102_JOINT_LICENSED_BLOBS = {
    APP102_FLOW:"2d3ddf0c9278a47440e7ee2b83366151d015b4db",
    APP102_JOINT_NATIVE:"a6203f7812c815d78a1a1c6b40cb9e9e8f019eb0",
}
APP102_JOINT_LICENSED_DIFF = dict.fromkeys(APP102_JOINT_LICENSED_BLOBS,"modified")
APP102_JOINT_ISSUED_IDENTITY = (
    "53aae0dd03b94a87966316890bfbf8f43eb79d5d",
    "b227bb954f09cd5fe7dccf681be78e28dd7bf0e0",
    "68993085e3b4a08e1061e8dd0f04bd8d9932f719",
)
APP102_JOINT_ISSUED_BLOBS = {
    APP102_FLOW:"a2b8575f3173f8f4fe6517882bd1231e31da308d",
    APP102_JOINT_NATIVE:"d334b1f3b44b6ed80d89bda0053ba1e4f1ea502b",
}
APP102_JOINT_ISSUED_DIFF = dict.fromkeys(APP102_JOINT_ISSUED_BLOBS,"modified")
APP102_JOINT_INSTALL_IDENTITY = (
    "82476d0e663ee6a9bd378ef191803ca252d6bc78",
    "65eb0962d6fa4fcb4d5c752e4b20a0b3839f5d2a",
    "ded70347fc56ff44db0fdcc34ab78116851d2478",
)
APP102_JOINT_INSTALL_BLOBS = {
    APP102_FLOW:"1b7cf53465265d4646970e64ee467201e3a58ed1",
    APP102_JOINT_NATIVE:"b9678a861a399d13d84cb601f6f6d5c069a25541",
}
APP102_JOINT_INSTALL_DIFF = dict.fromkeys(APP102_JOINT_INSTALL_BLOBS,"modified")


APP102_JOINT_CACHE_IDENTITY = (
    "dd4cbbb5713232b5986556384fae5f5114fa2158",
    "b33d6418205923bf05a0119fce9a815db41ce424",
    "a2bcc04f25df373ede1f7a8bd77d353412d1b685",
)
APP102_JOINT_CACHE_BLOBS = {
    APP102_FLOW:"9ee41559e86488137d1eccc1fbc051856cd48da1",
    APP102_JOINT_NATIVE:"4e0a0008ce8d8424d16a460bdbca880ccb5cd740",
}
APP102_JOINT_CACHE_DIFF = dict.fromkeys(APP102_JOINT_CACHE_BLOBS,"modified")


APP102_JOINT_HANDOFF_IDENTITY = (
    "0f5c6eb06fde4911c197ab05f4e29a587e4e890c",
    "6800c490700d483efca10aa937d2f586df984452",
    "f5bab8b7f9418f0d48e839bf9ed3c09658b144a6",
)
APP102_JOINT_HANDOFF_INPUT = "tests/s01-joint-issued-inputs.py"
APP102_JOINT_HANDOFF_BLOBS = {
    APP102_FLOW:"3658ff08a457d2c641642c9a60e36f03c23f175a",
    APP102_JOINT_NATIVE:"c58e2ed35dd746e355d01f27486cd3d2ec32ccc9",
    APP102_JOINT_HANDOFF_INPUT:"b1032ee0763f21acf2d883d308f36a334775d854",
}
APP102_JOINT_HANDOFF_DIFF = dict.fromkeys(APP102_JOINT_HANDOFF_BLOBS,"modified")


APP102_JOINT_CONTEXT_IDENTITY = (
    "90d6433867191cd0df6962620863a08b75277a3f",
    "fdc4ef0b58ef70e3123f2669e7700fc980f767a1",
    "f81f1119e01a9d17aa8bcd7261fd9e6933cede1c",
)
APP102_JOINT_CONTEXT_BLOBS = {
    APP102_FLOW:"17e1a345ec0d0308d7919d15a1a16fc1f8930332",
    APP102_JOINT_NATIVE:"3aa3b656bd1840c1ca2ff18bb0cf4f06bf758795",
}
APP102_JOINT_CONTEXT_DIFF = dict.fromkeys(APP102_JOINT_CONTEXT_BLOBS,"modified")


APP102_JOINT_ACTIVATION_IDENTITY = (
    "b902c5411cf4c40bd6c7abed6a0dc35a543ce41c",
    "74930ddb5e08ddb403775182b129f78688ec8c85",
    "5fa161f366bf8d5cf6f538af46d332167b6d2e95",
)
APP102_JOINT_ACTIVATION_BLOBS = {
    APP102_FLOW:"eb309d2ffb4fc0d9a16dc29f0610404eb5c298bc",
    APP102_JOINT_NATIVE:"f3b6baa64a5f4bf65c67a2cd41bf6ddeed8672ca",
}
APP102_JOINT_ACTIVATION_DIFF = dict.fromkeys(APP102_JOINT_ACTIVATION_BLOBS,"modified")


APP102_JOINT_STATIC_IDENTITY = (
    "0e3339b3c30c17739bde389eeb50c6d63323d6a4",
    "b7789500004a82c81b2391a3970d4f920ef5ae32",
    "3baa2df695460586dbba67b36c176d937f09415b",
)
APP102_JOINT_STATIC_BLOBS = {
    APP102_FLOW:"9e44874478b313445aa1e2cef1b948a90173cf0c",
    APP102_JOINT_NATIVE:"93e4a6ede9abd122a28b991fe01b7aaad868b2f8",
}
APP102_JOINT_STATIC_DIFF = dict.fromkeys(APP102_JOINT_STATIC_BLOBS,"modified")


APP102_JOINT_CANDIDATE_IDENTITY = (
    "d09b70ea30fd6b5106080f2f0d2a6462267bab20",
    "9173ffa7049bbeebfe592c8def2945bb9acde34d",
    "302772eddfe12ac5142ae3248c4658a97a7a6008",
)
APP102_JOINT_CANDIDATE_FIXTURE = "tests/s01-joint-issued-fixture.php"
APP102_JOINT_CANDIDATE_BLOBS = {
    APP102_FLOW:"12e73a081b7d314451a2a14a664433944e3d5216",
    APP102_JOINT_NATIVE:"0c2bb267a7f1033ce3a5d9b790c098bb16994287",
    APP102_JOINT_CANDIDATE_FIXTURE:"c236fd8e9404d0f3769d9f5aad0b7242e53b55ee",
}
APP102_JOINT_CANDIDATE_DIFF = dict.fromkeys(APP102_JOINT_CANDIDATE_BLOBS,"modified")


APP102_JOINT_PATH_IDENTITY = (
    "5642930712977ee5b757677e9148c53acb015f30",
    "a43e7b1c9bde19ad5076f7896764940857f33b0f",
    "96d4f7003a009960835b97d16c8595b715172ff4",
)
APP102_JOINT_PATH_ACCEPTANCE = "tests/s01-joint-issued-acceptance.py"
APP102_JOINT_PATH_BLOBS = {
    APP102_FLOW:"2d93890b77da08944748b0e808781e35afd0434c",
    APP102_JOINT_NATIVE:"d891c7612f1b58f73a71f77e045d5db9223c0d2e",
    APP102_JOINT_CANDIDATE_FIXTURE:"4e9e2fcbccb3f01cd9453cc5c4c245860b1932f4",
    APP102_JOINT_PATH_ACCEPTANCE:"0a9299d60059075c67cb545548c77cef662a400c",
}
APP102_JOINT_PATH_DIFF = dict.fromkeys(APP102_JOINT_PATH_BLOBS,"modified")


APP102_JOINT_PROVIDER_IDENTITY = (
    "d29e3194a0d03095dca47a0387e2a6a1a264057e",
    "8ff3f6a7dbd887421c9d6f28fd6d6c290b600538",
    "b92bcf8b9e546f96f1f19daedc9c116f9e7eb9ca",
)
APP102_JOINT_PROVIDER_BLOBS = {
    APP102_FLOW:"93b02d50d040c323935c49fb4937e9b46eb8654e",
    APP102_JOINT_NATIVE:"6563bf27e35b0f2895445f02259d018207399535",
    APP102_JOINT_CANDIDATE_FIXTURE:"eb41eb5bf328a75167802567443a797915504330",
}
APP102_JOINT_PROVIDER_DIFF = dict.fromkeys(APP102_JOINT_PROVIDER_BLOBS,"modified")


def app102_joint_identity(meta, blobs):
    if (meta.get("base"),meta.get("head"),meta.get("tree")) == APP102_JOINT_PROVIDER_IDENTITY:
        need(meta.get("pr")==491 and set(meta.get("paths",()))==set(APP102_JOINT_PROVIDER_DIFF)
             and blobs==APP102_JOINT_PROVIDER_BLOBS,"CONTROL_FROZEN_IDENTITY")
        return APP102_JOINT_PROVIDER_DIFF
    if (meta.get("base"),meta.get("head"),meta.get("tree")) == APP102_JOINT_PATH_IDENTITY:
        need(meta.get("pr")==489 and set(meta.get("paths",()))==set(APP102_JOINT_PATH_DIFF)
             and blobs==APP102_JOINT_PATH_BLOBS,"CONTROL_FROZEN_IDENTITY")
        return APP102_JOINT_PATH_DIFF
    if (meta.get("base"),meta.get("head"),meta.get("tree")) == APP102_JOINT_CANDIDATE_IDENTITY:
        need(meta.get("pr")==488 and set(meta.get("paths",()))==set(APP102_JOINT_CANDIDATE_DIFF)
             and blobs==APP102_JOINT_CANDIDATE_BLOBS,"CONTROL_FROZEN_IDENTITY")
        return APP102_JOINT_CANDIDATE_DIFF
    if (meta.get("base"),meta.get("head"),meta.get("tree")) == APP102_JOINT_STATIC_IDENTITY:
        need(meta.get("pr")==487 and set(meta.get("paths",()))==set(APP102_JOINT_STATIC_DIFF)
             and blobs==APP102_JOINT_STATIC_BLOBS,"CONTROL_FROZEN_IDENTITY")
        return APP102_JOINT_STATIC_DIFF
    if (meta.get("base"),meta.get("head"),meta.get("tree")) == APP102_JOINT_ACTIVATION_IDENTITY:
        need(meta.get("pr")==486 and set(meta.get("paths",()))==set(APP102_JOINT_ACTIVATION_DIFF)
             and blobs==APP102_JOINT_ACTIVATION_BLOBS,"CONTROL_FROZEN_IDENTITY")
        return APP102_JOINT_ACTIVATION_DIFF
    if (meta.get("base"),meta.get("head"),meta.get("tree")) == APP102_JOINT_CONTEXT_IDENTITY:
        need(meta.get("pr")==485 and set(meta.get("paths",()))==set(APP102_JOINT_CONTEXT_DIFF)
             and blobs==APP102_JOINT_CONTEXT_BLOBS,"CONTROL_FROZEN_IDENTITY")
        return APP102_JOINT_CONTEXT_DIFF
    if (meta.get("base"),meta.get("head"),meta.get("tree")) == APP102_JOINT_HANDOFF_IDENTITY:
        need(meta.get("pr")==484 and set(meta.get("paths",()))==set(APP102_JOINT_HANDOFF_DIFF)
             and blobs==APP102_JOINT_HANDOFF_BLOBS,"CONTROL_FROZEN_IDENTITY")
        return APP102_JOINT_HANDOFF_DIFF
    if (meta.get("base"),meta.get("head"),meta.get("tree")) == APP102_JOINT_CACHE_IDENTITY:
        need(meta.get("pr")==483 and set(meta.get("paths",()))==set(APP102_JOINT_CACHE_DIFF)
             and blobs==APP102_JOINT_CACHE_BLOBS,"CONTROL_FROZEN_IDENTITY")
        return APP102_JOINT_CACHE_DIFF
    if (meta.get("base"),meta.get("head"),meta.get("tree")) == APP102_JOINT_INSTALL_IDENTITY:
        need(meta.get("pr")==482 and set(meta.get("paths",()))==set(APP102_JOINT_INSTALL_DIFF)
             and blobs==APP102_JOINT_INSTALL_BLOBS,"CONTROL_FROZEN_IDENTITY")
        return APP102_JOINT_INSTALL_DIFF
    if (meta.get("base"),meta.get("head"),meta.get("tree")) == APP102_JOINT_ISSUED_IDENTITY:
        need(meta.get("pr")==481 and set(meta.get("paths",()))==set(APP102_JOINT_ISSUED_DIFF)
             and blobs==APP102_JOINT_ISSUED_BLOBS,"CONTROL_FROZEN_IDENTITY")
        return APP102_JOINT_ISSUED_DIFF
    if (meta.get("base"),meta.get("head"),meta.get("tree")) == APP102_JOINT_LICENSED_IDENTITY:
        need(meta.get("pr")==480 and set(meta.get("paths",()))==set(APP102_JOINT_LICENSED_DIFF)
             and blobs==APP102_JOINT_LICENSED_BLOBS,"CONTROL_FROZEN_IDENTITY")
        return APP102_JOINT_LICENSED_DIFF
    if (meta.get("base"),meta.get("head"),meta.get("tree")) == APP102_JOINT_RUNTIME_IDENTITY:
        need(meta.get("pr")==479 and set(meta.get("paths",()))==set(APP102_JOINT_RUNTIME_DIFF)
             and blobs==APP102_JOINT_RUNTIME_BLOBS,"CONTROL_FROZEN_IDENTITY")
        return APP102_JOINT_RUNTIME_DIFF
    if (meta.get("base"),meta.get("head"),meta.get("tree")) == APP102_JOINT_FIXTURE_RECEIPT_IDENTITY:
        need(meta.get("pr")==478 and set(meta.get("paths",()))==set(APP102_JOINT_FIXTURE_RECEIPT_DIFF)
             and blobs==APP102_JOINT_FIXTURE_RECEIPT_BLOBS,"CONTROL_FROZEN_IDENTITY")
        return APP102_JOINT_FIXTURE_RECEIPT_DIFF
    if (meta.get("base"),meta.get("head"),meta.get("tree")) == APP102_JOINT_BROWSER_IDENTITY:
        need(meta.get("pr")==477 and set(meta.get("paths",()))==set(APP102_JOINT_BROWSER_DIFF)
             and blobs==APP102_JOINT_BROWSER_BLOBS,"CONTROL_FROZEN_IDENTITY")
        return APP102_JOINT_BROWSER_DIFF
    if (meta.get("base"),meta.get("head"),meta.get("tree")) == APP102_JOINT_EXACT_DOWNLOAD_IDENTITY:
        need(meta.get("pr")==476 and set(meta.get("paths",()))==set(APP102_JOINT_EXACT_DOWNLOAD_DIFF)
             and blobs==APP102_JOINT_EXACT_DOWNLOAD_BLOBS,"CONTROL_FROZEN_IDENTITY")
        return APP102_JOINT_EXACT_DOWNLOAD_DIFF
    if (meta.get("base"),meta.get("head"),meta.get("tree")) == APP102_JOINT_FFMPEG_IDENTITY:
        need(meta.get("pr")==475 and set(meta.get("paths",()))==set(APP102_JOINT_FFMPEG_DIFF)
             and blobs==APP102_JOINT_FFMPEG_BLOBS,"CONTROL_FROZEN_IDENTITY")
        return APP102_JOINT_FFMPEG_DIFF
    if (meta.get("base"),meta.get("head"),meta.get("tree")) == APP102_JOINT_SUCCESSOR_IDENTITY:
        need(meta.get("pr")==474 and set(meta.get("paths",()))==set(APP102_JOINT_SUCCESSOR_DIFF)
             and blobs==APP102_JOINT_SUCCESSOR_BLOBS,"CONTROL_FROZEN_IDENTITY")
        return APP102_JOINT_SUCCESSOR_DIFF
    need((meta.get("base"),meta.get("head"),meta.get("tree")) == APP102_JOINT_IDENTITY
         and meta.get("pr") == 473 and set(meta.get("paths",())) == set(APP102_JOINT_DIFF)
         and blobs == APP102_JOINT_BLOBS,"CONTROL_FROZEN_IDENTITY")
    return APP102_JOINT_DIFF


def app102_joint_surface(old, new):
    import yaml
    need(blob_id(old)==APP102_JOINT_PRIOR and blob_id(new)==APP102_JOINT_BLOBS[APP102_FLOW],
         "CONTROL_FROZEN_BLOB")
    before, after = yaml.safe_load(old), yaml.safe_load(new)
    need(set(before["jobs"])=={"native","retain"} and set(after["jobs"])=={"native","retain","joint-business"},
         "CONTROL_JOB_SCOPE")
    joint=after["jobs"].pop("joint-business")
    need(before==after and before["permissions"]=={"contents":"read","pull-requests":"read"},
         "CONTROL_PRESERVE_EXISTING")
    need(set(joint)=={"if","runs-on","timeout-minutes","steps"}
         and joint["runs-on"]==["vf-s01-c02"] and joint["timeout-minutes"]==90,
         "CONTROL_RUNNER")
    condition=joint["if"]
    for guard in ("github.repository_id == '1332776051'","github.repository == 'llhzx2018/app-wp-ops'",
                  "github.event.repository.private == true","github.ref == 'refs/heads/main'",
                  "github.actor_id == '211045687'","github.triggering_actor == 'llhzx2018'",
                  "github.event.sender.id == 211045687","github.event.comment.user.id == 211045687",
                  "github.event.comment.author_association == 'OWNER'","github.event.issue.pull_request",
                  "github.event.issue.number == 473","github.run_attempt == 1",
                  "startsWith(github.event.comment.body, 'VFTEST-NATIVE-HEAVY-V1 SOURCE=')",
                  "endsWith(github.event.comment.body, ' TEST=app102-issued-joint-business')"):
        need(guard in condition,"CONTROL_OWNER_GATE")
    need("||" not in condition,"CONTROL_OWNER_GATE")
    steps=joint["steps"]
    expr=lambda x: "$"+"{{ "+x+" }}"
    prefix="vf-app102-joint-"+expr("github.run_id")
    action="actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
    need(len(steps)==7 and steps[0].get("id")=="joint"
         and steps[0].get("env")=={"GH_TOKEN":expr("github.token")}
         and steps[1]=={"uses":action,"with":{"ref":expr("github.sha"),"path":prefix+"/source",
                       "fetch-depth":0,"persist-credentials":False,"lfs":False,"submodules":False}}
         and steps[2]=={"uses":action,"with":{"repository":"llhzx2018/system-runner-public",
                       "ref":"1e958f26a88e599d51bfaebc93ddb51d1771616e","path":prefix+"/public",
                       "fetch-depth":1,"persist-credentials":False}}
         and steps[3].get("env")=={"VF_TREE":expr("steps.joint.outputs.tree")}
         and steps[4].get("env")=={"GH_TOKEN":expr("github.token"),"VF_PRIVATE_READ_TOKEN":expr("secrets.VF_PRIVATE_READ_TOKEN")}
         and "env" not in steps[5] and "env" not in steps[6]
         and all("uses" not in steps[i] and steps[i].get("shell")=="bash" for i in (0,3,4,5,6))
         and all(steps[i].get("working-directory")==prefix for i in (3,4,5))
         and steps[6].get("if")=="always() && steps.joint.outputs.admitted == 'yes'"
         and "APP102_JOINT_WORKSPACE_CLEANUP=PASS" in steps[6]["run"],"CONTROL_PHASES")
    for path, digest in APP102_JOINT_BLOBS.items():
        if path != APP102_FLOW:
            need(digest+" "+path in steps[3]["run"],"CONTROL_FROZEN_BLOB")
    need('source/tests/s01-joint-issued-inputs.py "$PWD"' in steps[4]["run"]
         and 'source/tests/s01-joint-issued-native.py "$PWD"' in steps[5]["run"],"CONTROL_PHASES")
    return joint


def app102_joint_successor_surface(old,new):
    import yaml
    need(blob_id(old)==APP102_JOINT_BLOBS[APP102_FLOW] and
         blob_id(new)==APP102_JOINT_SUCCESSOR_BLOBS[APP102_FLOW],"CONTROL_FROZEN_BLOB")
    start=old.index(b"\n  joint-business:")
    body=old[start:]
    for a,b in ((b"github.event.issue.number == 473",b"github.event.issue.number == 474"),
                (b'event["issue"]["number"]==473',b'event["issue"]["number"]==474'),
                (b'"/pulls/473"',b'"/pulls/474"'),
                (b'"fix/s01-issued-joint-acceptance-421"',b'"fix/s01-joint-native-tool-path"'),
                (APP102_JOINT_BLOBS[APP102_JOINT_NATIVE].encode(),
                 APP102_JOINT_SUCCESSOR_BLOBS[APP102_JOINT_NATIVE].encode())):
        need(a in body,"CONTROL_FROZEN_BLOB")
        body=body.replace(a,b)
    need(new==old[:start]+body,"CONTROL_PRESERVE_EXISTING")
    before,after=yaml.safe_load(old),yaml.safe_load(new)
    before["jobs"].pop("joint-business")
    joint=after["jobs"].pop("joint-business")
    need(before==after,"CONTROL_PRESERVE_EXISTING")
    return joint


def app102_joint_ffmpeg_surface(old,new,pr=475):
    import yaml
    need(pr in (475,476,477,478,479,480,481,482,483,484,485,486,487,488,489,491),"CONTROL_FROZEN_IDENTITY")
    prior,current,prev_branch,next_branch = (
        (APP102_JOINT_PATH_BLOBS,APP102_JOINT_PROVIDER_BLOBS,
         b'"fix/s01-joint-required-path-readback"',b'"fix/s01-joint-provider-candidate-proof"')
        if pr==491 else
        (APP102_JOINT_CANDIDATE_BLOBS,APP102_JOINT_PATH_BLOBS,
         b'"fix/s01-joint-candidate-temp-scope"',b'"fix/s01-joint-required-path-readback"')
        if pr==489 else
        (APP102_JOINT_STATIC_BLOBS,APP102_JOINT_CANDIDATE_BLOBS,
         b'"fix/s01-joint-native-static-completion"',b'"fix/s01-joint-candidate-temp-scope"')
        if pr==488 else
        (APP102_JOINT_ACTIVATION_BLOBS,APP102_JOINT_STATIC_BLOBS,
         b'"fix/s01-joint-core-activation-readback"',b'"fix/s01-joint-native-static-completion"')
        if pr==487 else
        (APP102_JOINT_CONTEXT_BLOBS,APP102_JOINT_ACTIVATION_BLOBS,
         b'"fix/s01-joint-runtime-context-proof"',b'"fix/s01-joint-core-activation-readback"')
        if pr==486 else
        (APP102_JOINT_HANDOFF_BLOBS,APP102_JOINT_CONTEXT_BLOBS,
         b'"fix/s01-joint-verified-wheel-handoff"',b'"fix/s01-joint-runtime-context-proof"')
        if pr==485 else
        (APP102_JOINT_CACHE_BLOBS,APP102_JOINT_HANDOFF_BLOBS,
         b'"fix/s01-joint-cache-only-wheels"',b'"fix/s01-joint-verified-wheel-handoff"')
        if pr==484 else
        (APP102_JOINT_INSTALL_BLOBS,APP102_JOINT_CACHE_BLOBS,
         b'"fix/s01-joint-native-m3u8-exact-install"',b'"fix/s01-joint-cache-only-wheels"')
        if pr==483 else
        (APP102_JOINT_ISSUED_BLOBS,APP102_JOINT_INSTALL_BLOBS,
         b'"fix/s01-joint-native-issued-identity"',b'"fix/s01-joint-native-m3u8-exact-install"')
        if pr==482 else
        (APP102_JOINT_LICENSED_BLOBS,APP102_JOINT_ISSUED_BLOBS,
         b'"fix/s01-joint-licensed-pro-exact-member"',b'"fix/s01-joint-native-issued-identity"')
        if pr==481 else
        (APP102_JOINT_RUNTIME_BLOBS,APP102_JOINT_LICENSED_BLOBS,
         b'"fix/s01-joint-runtime-identity"',b'"fix/s01-joint-licensed-pro-exact-member"')
        if pr==480 else
        (APP102_JOINT_FIXTURE_RECEIPT_BLOBS,APP102_JOINT_RUNTIME_BLOBS,
         b'"fix/s01-joint-fixture-seed-receipt"',b'"fix/s01-joint-runtime-identity"')
        if pr==479 else
        (APP102_JOINT_BROWSER_BLOBS,APP102_JOINT_FIXTURE_RECEIPT_BLOBS,
         b'"fix/s01-joint-offline-browser-wheels"',b'"fix/s01-joint-fixture-seed-receipt"')
        if pr==478 else
        (APP102_JOINT_EXACT_DOWNLOAD_BLOBS,APP102_JOINT_BROWSER_BLOBS,
         b'"fix/s01-joint-ffmpeg-exact-download"',b'"fix/s01-joint-offline-browser-wheels"')
        if pr==477 else
        (APP102_JOINT_FFMPEG_BLOBS,APP102_JOINT_EXACT_DOWNLOAD_BLOBS,
         b'"fix/s01-joint-verified-ffmpeg"',b'"fix/s01-joint-ffmpeg-exact-download"')
        if pr==476 else
        (APP102_JOINT_SUCCESSOR_BLOBS,APP102_JOINT_FFMPEG_BLOBS,
         b'"fix/s01-joint-native-tool-path"',b'"fix/s01-joint-verified-ffmpeg"'))
    need(blob_id(old)==prior[APP102_FLOW] and blob_id(new)==current[APP102_FLOW],"CONTROL_FROZEN_BLOB")
    start=old.index(b"\n  joint-business:")
    body=old[start:]
    prev,next_id=str(489 if pr==491 else pr-1).encode(),str(pr).encode()
    for a,b,count in ((b"github.event.issue.number == "+prev,b"github.event.issue.number == "+next_id,1),
                      (b'event["issue"]["number"]=='+prev,b'event["issue"]["number"]=='+next_id,1),
                      (b'"/pulls/'+prev+b'"',b'"/pulls/'+next_id+b'"',2),
                      (prev_branch,next_branch,1),
                      (prior[APP102_JOINT_NATIVE].encode(),current[APP102_JOINT_NATIVE].encode(),1)):
        need(body.count(a)==count,"CONTROL_FROZEN_BLOB")
        body=body.replace(a,b)
    if pr==484:
        a=APP102_JOINT_BLOBS[APP102_JOINT_HANDOFF_INPUT].encode()
        b=APP102_JOINT_HANDOFF_BLOBS[APP102_JOINT_HANDOFF_INPUT].encode()
        need(body.count(a)==1,"CONTROL_FROZEN_BLOB")
        body=body.replace(a,b)
    if pr==488:
        a=APP102_JOINT_BLOBS[APP102_JOINT_CANDIDATE_FIXTURE].encode()
        b=APP102_JOINT_CANDIDATE_BLOBS[APP102_JOINT_CANDIDATE_FIXTURE].encode()
        need(body.count(a)==1,"CONTROL_FROZEN_BLOB")
        body=body.replace(a,b)
    if pr==491:
        a=APP102_JOINT_PATH_BLOBS[APP102_JOINT_CANDIDATE_FIXTURE].encode()
        b=APP102_JOINT_PROVIDER_BLOBS[APP102_JOINT_CANDIDATE_FIXTURE].encode()
        need(body.count(a)==1,"CONTROL_FROZEN_BLOB")
        body=body.replace(a,b)
    if pr==489:
        for path in (APP102_JOINT_CANDIDATE_FIXTURE,APP102_JOINT_PATH_ACCEPTANCE):
            a=(APP102_JOINT_CANDIDATE_BLOBS.get(path) or APP102_JOINT_BLOBS[path]).encode()
            b=APP102_JOINT_PATH_BLOBS[path].encode()
            need(body.count(a)==1,"CONTROL_FROZEN_BLOB")
            body=body.replace(a,b)
    need(new==old[:start]+body,"CONTROL_PRESERVE_EXISTING")
    before,after=yaml.safe_load(old),yaml.safe_load(new)
    before["jobs"].pop("joint-business")
    joint=after["jobs"].pop("joint-business")
    need(before==after,"CONTROL_PRESERVE_EXISTING")
    return joint


def app102_joint_review(root, gov, env, meta, git_bytes):
    delta=app102_joint_identity(meta,meta["reviewed_blobs"])
    successor=meta["pr"] in (474,475,476,477,478,479,480,481,482,483,484,485,486,487,488,489,491)
    for path,digest in meta["reviewed_blobs"].items():
        raw=(root/path).read_bytes()
        need(blob_id(raw)==digest and git_bytes(root,"ls-tree",meta["head"],"--",path).startswith(b"100644 blob "),
             "CONTROL_FROZEN_BLOB")
        if path.endswith(".py"):
            compile(raw,"<joint-control>","exec")
    before=git_bytes(root,"show",meta["base"]+":"+APP102_FLOW)
    after=(root/APP102_FLOW).read_bytes()
    if successor:
        # Prior reviewed fixture, original reader and business assertions remain exact.
        for path,digest in APP102_JOINT_BLOBS.items():
            if path not in delta:
                if meta["pr"] in (485,486,487,488,489,491) and path==APP102_JOINT_HANDOFF_INPUT:
                    digest=APP102_JOINT_HANDOFF_BLOBS[path]
                if meta["pr"]==491 and path==APP102_JOINT_PATH_ACCEPTANCE:
                    digest=APP102_JOINT_PATH_BLOBS[path]
                need(blob_id((root/path).read_bytes())==digest,"CONTROL_FROZEN_BLOB")
        prior=(APP102_JOINT_PATH_BLOBS if meta["pr"]==491 else
               APP102_JOINT_CANDIDATE_BLOBS if meta["pr"]==489 else
               APP102_JOINT_STATIC_BLOBS if meta["pr"]==488 else
               APP102_JOINT_ACTIVATION_BLOBS if meta["pr"]==487 else
               APP102_JOINT_CONTEXT_BLOBS if meta["pr"]==486 else
               APP102_JOINT_HANDOFF_BLOBS if meta["pr"]==485 else
               APP102_JOINT_CACHE_BLOBS if meta["pr"]==484 else
               APP102_JOINT_INSTALL_BLOBS if meta["pr"]==483 else
               APP102_JOINT_ISSUED_BLOBS if meta["pr"]==482 else
               APP102_JOINT_LICENSED_BLOBS if meta["pr"]==481 else
               APP102_JOINT_RUNTIME_BLOBS if meta["pr"]==480 else
               APP102_JOINT_FIXTURE_RECEIPT_BLOBS if meta["pr"]==479 else
               APP102_JOINT_BROWSER_BLOBS if meta["pr"]==478 else
               APP102_JOINT_EXACT_DOWNLOAD_BLOBS if meta["pr"]==477 else
               APP102_JOINT_FFMPEG_BLOBS if meta["pr"]==476 else
               APP102_JOINT_SUCCESSOR_BLOBS if meta["pr"]==475 else APP102_JOINT_BLOBS)
        need(blob_id(git_bytes(root,"show",meta["base"]+":"+APP102_JOINT_NATIVE))==
             prior[APP102_JOINT_NATIVE],"CONTROL_FROZEN_BLOB")
        if meta["pr"]==484:
            need(blob_id(git_bytes(root,"show",meta["base"]+":"+APP102_JOINT_HANDOFF_INPUT))==
                 APP102_JOINT_BLOBS[APP102_JOINT_HANDOFF_INPUT],"CONTROL_FROZEN_BLOB")
        if meta["pr"]==488:
            need(blob_id(git_bytes(root,"show",meta["base"]+":"+APP102_JOINT_CANDIDATE_FIXTURE))==
                 APP102_JOINT_BLOBS[APP102_JOINT_CANDIDATE_FIXTURE],"CONTROL_FROZEN_BLOB")
            result=subprocess.run(["php","-l",APP102_JOINT_CANDIDATE_FIXTURE],cwd=root,env=env,
                                  capture_output=True,timeout=15)
            need(result.returncode==0,"CONTROL_SYNTAX")
        if meta["pr"]==489:
            for path in (APP102_JOINT_CANDIDATE_FIXTURE,APP102_JOINT_PATH_ACCEPTANCE):
                need(blob_id(git_bytes(root,"show",meta["base"]+":"+path))==
                     (APP102_JOINT_CANDIDATE_BLOBS.get(path) or APP102_JOINT_BLOBS[path]),"CONTROL_FROZEN_BLOB")
            result=subprocess.run(["php","-l",APP102_JOINT_CANDIDATE_FIXTURE],cwd=root,env=env,
                                  capture_output=True,timeout=15)
            need(result.returncode==0,"CONTROL_SYNTAX")
        if meta["pr"]==491:
            for path in (APP102_JOINT_CANDIDATE_FIXTURE,APP102_JOINT_PATH_ACCEPTANCE):
                need(blob_id(git_bytes(root,"show",meta["base"]+":"+path))==
                     APP102_JOINT_PATH_BLOBS[path],"CONTROL_FROZEN_BLOB")
            repair="includes/cf-static-downloads/repair-parts/final-audit-records-parts/final-audit-helper-parts/01-url-and-entry-helpers.php"
            need(blob_id((root/repair).read_bytes())=="160d195cd118272d697cbec73b32387db54dcc69","CONTROL_FROZEN_BLOB")
            result=subprocess.run(["php","-l",APP102_JOINT_CANDIDATE_FIXTURE],cwd=root,env=env,
                                  capture_output=True,timeout=15)
            need(result.returncode==0,"CONTROL_SYNTAX")
        joint=app102_joint_ffmpeg_surface(before,after,meta["pr"]) if meta["pr"] in (475,476,477,478,479,480,481,482,483,484,485,486,487,488,489,491) else app102_joint_successor_surface(before,after)
    else:
        joint=app102_joint_surface(before,after)
        result=subprocess.run(["php","-l","tests/s01-joint-issued-fixture.php"],cwd=root,env=env,
                              capture_output=True,timeout=15)
        need(result.returncode==0,"CONTROL_SYNTAX")
    need(len(syntax_blocks(joint,root,env))==1,"CONTROL_PYTHON_COVERAGE")
    # Parse only: no candidate input reader, PHP fixture, browser, runtime
    # test or credential-bearing workflow command is executed by this review.
    print("APP102_JOINT_CONTROL_SURFACE=PASS",flush=True)
    s01_static(root,gov,env,meta,"S01-C02")

def app102_reviewed_blobs(api, meta):
    # Private Owner source review, not a candidate-supplied approval or PASS.
    root = "/repos/llhzx2018/" + APP102_REPO + "/pulls/" + str(meta["pr"])
    files = meta.get("verified_files")
    need(isinstance(files, list) and len(files) == 2 and
         {f.get("filename") for f in files} == APP102_PATHS and
         all(f.get("status") == "modified" and
             re.fullmatch(r"[0-9a-f]{40}", f.get("sha") or "") for f in files),
         "CONTROL_DIFF")
    blobs = {f["filename"]: f["sha"] for f in files}
    marker = ("VF-APP102-CONTROL-SOURCE-REVIEW-V1 BASE=" + meta["base"] +
              " SOURCE=" + meta["head"] + " TREE=" + meta["tree"] +
              " WORKFLOW=" + blobs[APP102_FLOW] + " TEST=" + blobs[APP102_TEST])
    reviews = api("GET", root + "/reviews?per_page=100")
    need(isinstance(reviews, list) and len(reviews) < 100, "CONTROL_REVIEW_INVENTORY")
    matches = [r for r in reviews if r.get("state") == "COMMENTED" and
               r.get("commit_id") == meta["head"] and
               r.get("user", {}).get("id") == OID and
               r.get("user", {}).get("login") == OWNER and
               r.get("author_association") == "OWNER" and r.get("submitted_at") and
               isinstance(r.get("body"), str) and r["body"].splitlines()[:1] == [marker]]
    need(len(matches) == 1, "CONTROL_SOURCE_REVIEW")
    return blobs



APP101_REPO = "app-wp-theme"
APP101_ID = 1332775599
APP101_FLOW = ".github/workflows/s01-static-modernization-contract.yml"
APP101_SEO = "tests/app101-seo-output.py"
APP101_SEO_TEST = "tests/test_seo_output.py"
APP101_SEARCH = "tests/app101-static-search-capture.py"
APP101_MOBILE = "tests/app101-mobile-theme-browser.py"
# Only the exact owning control PRs authorized for this maintenance. A new
# successor HEAD needs fresh live-base and authenticated private review evidence.
APP101_PROFILES = {
    420: {APP101_FLOW: "modified", APP101_SEO: "modified", APP101_SEO_TEST: "modified"},
    421: {APP101_FLOW: "modified", APP101_SEARCH: "added"},
    422: {APP101_FLOW: "modified", APP101_SEARCH: "modified"},
    423: {APP101_FLOW: "modified", APP101_MOBILE: "modified"},
    424: {APP101_FLOW: "modified"},
    425: {APP101_FLOW: "modified"},
    426: {APP101_FLOW: "modified", APP101_MOBILE: "modified"},
    427: {APP101_FLOW: "modified"},
    428: {APP101_FLOW: "modified", APP101_MOBILE: "modified"},
    429: {APP101_FLOW: "modified", APP101_MOBILE: "modified"},
    457: {APP101_FLOW: "modified", APP101_MOBILE: "modified"},
    458: {APP101_FLOW: "modified"},
    459: {APP101_FLOW: "modified", APP101_MOBILE: "modified"},
    460: {APP101_FLOW: "modified", APP101_MOBILE: "modified"},
    464: {APP101_FLOW: "modified", "tests/app101-static-measurement-native.py": "added"},
    465: {APP101_FLOW: "modified", "tests/app101-static-measurement-native.py": "modified"},
    466: {APP101_FLOW: "modified", "tests/app101-static-measurement-native.py": "modified"},
    467: {APP101_FLOW: "modified", "tests/app101-static-measurement-native.py": "modified"},
    468: {APP101_FLOW: "modified", "tests/app101-static-measurement-native.py": "modified"},
    469: {APP101_FLOW: "modified", "tests/app101-static-measurement-native.py": "modified"},
    470: {APP101_FLOW: "modified", "tests/app101-static-measurement-native.py": "modified"},
    471: {APP101_FLOW: "modified", "tests/app101-static-measurement-native.py": "modified"},
    472: {APP101_FLOW: "modified", "tests/app101-static-measurement-native.py": "modified"},
}
APP101_PATHS = set().union(*(set(v) for v in APP101_PROFILES.values()))



# Exact Owner-authorized four-file product proof adaptation, not a new generic
# execution profile. The source review must still be authenticated on its PR.
APP101_PROOF_IDENTITY = (
    "0917c7b44aeda21ba60202d87e2c6367e0db8617",
    "f3e6a077e5f407beb803717117ad1827b77fcc1f",
    "9625b14f23697e9107596ee98c70b98e529d8e53",
)
APP101_PROOF_BLOBS = {
    APP101_FLOW: "54c775249485a17b356f81ed6b3057eaeb27a58d",
    "tests/app101-maintenance-proof.py": "e90ad8a93cf20bb1838c133595afe87cf3f8f6a0",
    "tests/app101-maintenance-fixture.php": "c98d5d0044797e5c5381070ebd93fa955350cd16",
    "tests/unit/test_app101_maintenance_proof.py": "6cdd837a046deab52804a3fa3b7fa095e339099c",
}
APP101_PROOF_DIFF = {p: "modified" if p == APP101_FLOW else "added" for p in APP101_PROOF_BLOBS}
APP101_PRIOR_FLOW = "783399521d20a6a7a0ca0ef14f7d7eb5eb51b6cf"


def blob_id(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


# One exact diagnostic-only successor; no additional execution profile.
APP101_DIAGNOSTIC_IDENTITY = ("a12a52d42a9ce579dadebaf2dfee4b4dc782d51a", "dd0d9637f609f3240462cba571f27f9de00ebab5", "09a07ba741cd0fa2b597de9318aec5b485d3d43a")
APP101_DIAGNOSTIC_BLOBS = {
    APP101_FLOW: "ec8a842f575db3f3a5dbc897da701d2dd78e1c60",
    "tests/app101-maintenance-proof.py": "a93120f62b8e0bd5150525a6bfb6092d7c7926a1",
    "tests/unit/test_app101_maintenance_proof.py": "be952f7a1aee8fe1c0fcfdbe1bded333c57750a0",
}
APP101_DIAGNOSTIC_DIFF = dict.fromkeys(APP101_DIAGNOSTIC_BLOBS, "modified")


APP101_LOCAL_DENIAL_IDENTITY = ("1b6547a9e6f191054df12f0cbd2fec809264eae5", "f8daa905be8d66fb38d244b9d66bdb5ea4606381", "d141aa8c8352129f58636179ef33512995d0202b")
APP101_LOCAL_DENIAL_BLOBS = {
    APP101_FLOW: "8066a9463d19d9b01e78b86428f761254c753080",
    "tests/app101-maintenance-proof.py": "54a8f41f27700dfc2a49fe9e9493c27774470ae9",
    "tests/unit/test_app101_maintenance_proof.py": "0479a820fb1a80249789054a52ef22731ed46d9c",
}


APP101_COMPRESSION_IDENTITY = ("eabbd264e96203f2f868d9c43537f877fe5e0b47","bcdf1d72cc5af3776e9edeaad241e9e42042d99b","767055d3de96f29d85e4c5cd5d4e6155c3e1034f")
APP101_COMPRESSION_BLOBS = {
    APP101_FLOW: "71719dabcdeeddf47c4ef7c9e5648ffdbd17d42c",
    "tests/app101-maintenance-proof.py": "2d9058d88f2e9b021dbb56eb65a680792433fe32",
    "tests/unit/test_app101_maintenance_proof.py": "cfea81f65d0fefe44008785431772834d53f43ed",
}


def app101_compression_workflow(prior,current):
    need(blob_id(prior)==APP101_LOCAL_DENIAL_BLOBS[APP101_FLOW] and
         blob_id(current)==APP101_COMPRESSION_BLOBS[APP101_FLOW],"CONTROL_FROZEN_BLOB")
    old=APP101_LOCAL_DENIAL_BLOBS["tests/app101-maintenance-proof.py"].encode()
    new=APP101_COMPRESSION_BLOBS["tests/app101-maintenance-proof.py"].encode()
    need(prior.count(old)==1 and prior.replace(old,new,1)==current,"CONTROL_PRESERVE_EXISTING")


def app101_local_denial_workflow(prior, current):
    need(blob_id(prior) == "26c724bdcf5581cea8424dbbf67f19f6185d46a3" and
         blob_id(current) == APP101_LOCAL_DENIAL_BLOBS[APP101_FLOW],
         "CONTROL_FROZEN_BLOB")
    old = b"2ad9326915dce5534a703511c0d0af0a2f33b0e6"
    new = APP101_LOCAL_DENIAL_BLOBS["tests/app101-maintenance-proof.py"].encode()
    need(prior.count(old) == 1 and prior.replace(old,new,1) == current,
         "CONTROL_PRESERVE_EXISTING")


def app101_diagnostic_identity(meta, blobs):
    if (meta.get("head"), meta.get("tree")) == APP101_COMPRESSION_IDENTITY[1:]:
        need(meta.get("base")==APP101_COMPRESSION_IDENTITY[0] and meta.get("pr")==446
             and set(meta.get("paths",[]))==set(APP101_DIAGNOSTIC_DIFF)
             and blobs==APP101_COMPRESSION_BLOBS,"CONTROL_APP101_MAINTENANCE_SCOPE")
        return
    if (meta.get("head"), meta.get("tree")) == APP101_LOCAL_DENIAL_IDENTITY[1:]:
        need(meta.get("base") == APP101_LOCAL_DENIAL_IDENTITY[0] and meta.get("pr") == 445
             and set(meta.get("paths", [])) == set(APP101_DIAGNOSTIC_DIFF)
             and blobs == APP101_LOCAL_DENIAL_BLOBS, "CONTROL_APP101_MAINTENANCE_SCOPE")
        return
    need((meta.get("base"), meta.get("head"), meta.get("tree")) == APP101_DIAGNOSTIC_IDENTITY
         and set(meta.get("paths", [])) == set(APP101_DIAGNOSTIC_DIFF)
         and blobs == APP101_DIAGNOSTIC_BLOBS, "CONTROL_APP101_MAINTENANCE_SCOPE")


def app101_diagnostic_reviewed(api, meta):
    blobs = reviewed_files(api, meta, APP101_REPO, APP101_DIAGNOSTIC_DIFF, "APP101")
    app101_diagnostic_identity(meta, blobs)
    return blobs


def app101_diagnostic_review(root, gov, env, meta, git_bytes):
    import yaml
    app101_diagnostic_identity(meta, meta["reviewed_blobs"])
    prior = git_bytes(root, "show", meta["base"] + ":" + APP101_FLOW)
    if (meta["head"],meta["tree"]) in (APP101_LOCAL_DENIAL_IDENTITY[1:],APP101_COMPRESSION_IDENTITY[1:]):
        current = (root / APP101_FLOW).read_bytes()
        compression = (meta["head"],meta["tree"]) == APP101_COMPRESSION_IDENTITY[1:]
        (app101_compression_workflow if compression else app101_local_denial_workflow)(prior,current)
        expected = APP101_COMPRESSION_BLOBS if compression else APP101_LOCAL_DENIAL_BLOBS
        for path,blob in expected.items():
            raw = (root / path).read_bytes()
            need(blob_id(raw) == blob, "CONTROL_FROZEN_BLOB")
            if path.endswith(".py"): compile(raw,"<reviewed-local-denial-helper>","exec")
        new = yaml.safe_load(current)
        need(len(syntax_blocks(new["jobs"]["native"],root,env)) == 4 and
             len(syntax_blocks(new["jobs"]["retained-generated-search"],root,env)) == 1,
             "CONTROL_PYTHON_COVERAGE")
        print("APP101_LOCAL_DENIAL_CONTROL_SCOPE=PASS",flush=True)
        s01_static(root,gov,env,meta,"S01-C01")
        return
    need(blob_id(prior) == APP101_PROOF_BLOBS[APP101_FLOW], "CONTROL_APP101_MAINTENANCE_SCOPE")
    for path, blob in APP101_DIAGNOSTIC_BLOBS.items():
        raw = (root / path).read_bytes()
        need(blob_id(raw) == blob, "CONTROL_FROZEN_BLOB")
        if path.endswith(".py"):
            compile(raw, "<reviewed-diagnostic-helper>", "exec")
    old = yaml.safe_load(prior)
    new = yaml.safe_load((root / APP101_FLOW).read_bytes())
    a,b = old["jobs"]["native"],new["jobs"]["native"]
    need(len(a["steps"]) == len(b["steps"]), "CONTROL_PRESERVE_EXISTING")
    ix = [i for i,step in enumerate(a["steps"]) if step.get("id") == "native_proof"]
    need(len(ix) == 1 and b["steps"][ix[0]].get("id") == "native_proof", "CONTROL_PRESERVE_EXISTING")
    i = ix[0]
    need({k:v for k,v in a["steps"][i].items() if k != "run"} ==
         {k:v for k,v in b["steps"][i].items() if k != "run"}, "CONTROL_PRESERVE_EXISTING")
    need(len(syntax_blocks(b, root, env)) == 3, "CONTROL_PYTHON_COVERAGE")
    b["steps"][i] = a["steps"][i]
    need(old == new, "CONTROL_PRESERVE_EXISTING")
    print("APP101_NAVIGATION_DIAGNOSTIC_CONTROL_SCOPE=PASS", flush=True)
    s01_static(root, gov, env, meta, "S01-C01")


# Exact APP101 admin proof adaptation and its separately reviewed product.
APP101_ADMIN_CONTROL_IDENTITY = ("49c5c94a281e5abbbfd32b0ed6e39b3ce347cfb3", "c15221a87154348c866eb2f90af2b0b6a0bbae28", "ecb170ad3b78cfe0dee2e4dbdb27609f15bab11c")
APP101_ADMIN_PRODUCT_IDENTITY = ("49c5c94a281e5abbbfd32b0ed6e39b3ce347cfb3", "ae19e7ae82a77bbad257361923ba1dd8e6d71d36", "ea136d6cfa1223568169de8be94f503b212c77a8")
APP101_ADMIN_CONTROL_BLOBS = {
    ".github/workflows/s01-static-modernization-contract.yml": "07065ec66cd4d09549d28572b511e2db2b7dc773",
    "tests/app101-maintenance-fixture.php": "e67d5397e5a427251ab76c6335bd81d1db83c8a0",
    "tests/app101-maintenance-proof.py": "2ad9326915dce5534a703511c0d0af0a2f33b0e6",
    "tests/unit/test_app101_maintenance_proof.py": "4bc11628dcedf18d2ace008287e036a9b111ea2d",
}
APP101_ADMIN_PRODUCT_BLOBS = {
    "src/assets/css/admin/pages/workbench/admin-page-workbench.css": "0f33596993d3677f89e2406e8052c96f96fdaa45",
    "src/assets/css/admin/pages/workbench/vf-wordpress-components.css": "e03d9da60ef0e56ebbb4cd97134e447fa54af889",
    "src/assets/css/admin/pages/workbench/vf-wordpress-foundation.css": "f0205b442b70cd539c6316af0302decbde9e12ba",
    "src/assets/js/admin/admin-dashboard.js": "d982de02e7b0d56a7bd3ede3cdd010be03905e93",
    "src/inc/admin/admin-controller.php": "d7e2695da98bf1e7b2abc14de1a09156d434fc10",
    "src/inc/admin/views/tabs/overview.php": "1c1f170a54c6e08e57d252707698712582fe9f3b",
    "tests/workbench-dev01-native-feedback-contract.php": "f770e35b4195915bbc5e201ed56060c4e5a60311",
    "tests/workbench-dev01-native-feedback.cjs": "a05b1c0724f688db656a8a0875525d34ef55f283",
}
APP101_ADMIN_CONTROL_DIFF = dict.fromkeys(APP101_ADMIN_CONTROL_BLOBS, "modified")
APP101_ADMIN_PRODUCT_DIFF = {
    "src/assets/css/admin/pages/workbench/admin-page-workbench.css": "modified",
    "src/assets/css/admin/pages/workbench/vf-wordpress-components.css": "added",
    "src/assets/css/admin/pages/workbench/vf-wordpress-foundation.css": "added",
    "src/assets/js/admin/admin-dashboard.js": "modified",
    "src/inc/admin/admin-controller.php": "modified",
    "src/inc/admin/views/tabs/overview.php": "modified",
    "tests/workbench-dev01-native-feedback-contract.php": "added",
    "tests/workbench-dev01-native-feedback.cjs": "added",
}


# Exact fixture-only follow-up: load the owning WP-CLI capability map.
APP101_ADMIN_FIXTURE_IDENTITY = ("dca8b27e7dbada9f623b09915eb8d28d7e52ad14","932081f6b53af5ebae539be95584118e66a8cdba","eb538b14700a7744954bc6d3bc8eed3ed1a56c3b")
APP101_ADMIN_FIXTURE_BLOBS = {
    APP101_FLOW:"843b58b5c5e05487c65a8aedd66ffcdc08042036",
    "tests/app101-maintenance-fixture.php":"f6dff2d9c9be3160f1759f5416ac4bccac5c33dd",
}
APP101_ADMIN_FIXTURE_DIFF = dict.fromkeys(APP101_ADMIN_FIXTURE_BLOBS,"modified")


def app101_admin_fixture_surface(old_flow,new_flow,old_fixture,new_fixture):
    path="tests/app101-maintenance-fixture.php"
    code="CONTROL_APP101_MAINTENANCE_SCOPE"
    need(blob_id(old_flow)==APP101_ADMIN_CONTROL_BLOBS[APP101_FLOW] and
         blob_id(old_fixture)==APP101_ADMIN_CONTROL_BLOBS[path],code)
    old_pin=APP101_ADMIN_CONTROL_BLOBS[path].encode()
    new_pin=APP101_ADMIN_FIXTURE_BLOBS[path].encode()
    anchor=b"    $user = get_user_by('login', 'admin');"
    need(old_flow.count(old_pin)==1 and old_fixture.count(anchor)==1,code)
    need(new_flow==old_flow.replace(old_pin,new_pin,1) and
         new_fixture==old_fixture.replace(anchor,b"    vf_theme_bootstrap_require('v6/security-capabilities.php');\n"+anchor,1),code)
    need(blob_id(new_flow)==APP101_ADMIN_FIXTURE_BLOBS[APP101_FLOW] and
         blob_id(new_fixture)==APP101_ADMIN_FIXTURE_BLOBS[path],code)


# Exact isolated core compatibility follow-up; no change to request guard.
APP101_ADMIN_COMPAT_IDENTITY = ("6e5446df068d86f817e364111d83dcc56f640a17","a2b81323673cea8cace79fe61dc7011b65800950","d97b6fba0aa0e40eb317110ee75d799fa6875f77")
APP101_ADMIN_COMPAT_BLOBS = {
    APP101_FLOW:"40e16965e2996fc25a41cf909c5ff45cabb5a2de",
    "tests/app101-maintenance-fixture.php":"6e1d47d37c1ac11e55b70c7440b5e67bd7fa44ac",
}
APP101_ADMIN_COMPAT_DIFF = dict.fromkeys(APP101_ADMIN_COMPAT_BLOBS,"modified")
APP101_ADMIN_COMPAT_PREFS = b"    // Native 7.1.5 preference preload for the disposable administrator.\n    // A brand-new empty user otherwise triggers core preferences-persistence REST.\n    if (!defined('CONCATENATE_SCRIPTS') || CONCATENATE_SCRIPTS !== false) { throw new RuntimeException('ADMIN_FIXTURE_CORE_ASSETS'); }\n    global $wpdb;\n    $preferences_key = $wpdb->get_blog_prefix() . 'persisted_preferences';\n    $preferences = ['_modified'=>gmdate('c'),'core'=>['isPublishSidebarEnabled'=>true]];\n    if (metadata_exists('user',$user->ID,$preferences_key) ||\n        !add_user_meta($user->ID,$preferences_key,$preferences,true) ||\n        get_user_meta($user->ID,$preferences_key,true) !== $preferences) {\n        throw new RuntimeException('ADMIN_FIXTURE_PREFERENCES');\n    }\n"
APP101_ADMIN_COMPAT_COMMAND = b"                          if maintenance_mode==\"admin\":\n                              phase(\"app101-admin-unbundled-core-assets\",wp_cmd+[\"config\",\"set\",\"CONCATENATE_SCRIPTS\",\"false\",\"--raw\"],cwd=private)\n"
APP101_ADMIN_COMPAT_RUN = b"                          if maintenance_mode in (\"navigation\",\"reading\",\"admin\"):\n                              proof[\"run_wp\"]"


def app101_admin_compat_surface(old_flow,new_flow,old_fixture,new_fixture):
    path="tests/app101-maintenance-fixture.php"
    code="CONTROL_APP101_MAINTENANCE_SCOPE"
    need(blob_id(old_flow)==APP101_ADMIN_FIXTURE_BLOBS[APP101_FLOW] and
         blob_id(old_fixture)==APP101_ADMIN_FIXTURE_BLOBS[path],code)
    old_pin=APP101_ADMIN_FIXTURE_BLOBS[path].encode()
    new_pin=APP101_ADMIN_COMPAT_BLOBS[path].encode()
    anchor=b"    $expiration = time() + 1800;"
    need(old_flow.count(old_pin)==old_flow.count(APP101_ADMIN_COMPAT_RUN)==old_fixture.count(anchor)==1,code)
    need(new_flow==old_flow.replace(old_pin,new_pin,1).replace(APP101_ADMIN_COMPAT_RUN,APP101_ADMIN_COMPAT_COMMAND+APP101_ADMIN_COMPAT_RUN,1) and
         new_fixture==old_fixture.replace(anchor,APP101_ADMIN_COMPAT_PREFS+anchor,1),code)
    need(blob_id(new_flow)==APP101_ADMIN_COMPAT_BLOBS[APP101_FLOW] and
         blob_id(new_fixture)==APP101_ADMIN_COMPAT_BLOBS[path],code)


def app101_admin_scope(source, tree):
    if (source,tree)==APP101_ADMIN_COMPAT_IDENTITY[1:]:
        return APP101_ADMIN_COMPAT_IDENTITY,APP101_ADMIN_COMPAT_BLOBS,APP101_ADMIN_COMPAT_DIFF
    if (source,tree)==APP101_ADMIN_FIXTURE_IDENTITY[1:]:
        return APP101_ADMIN_FIXTURE_IDENTITY,APP101_ADMIN_FIXTURE_BLOBS,APP101_ADMIN_FIXTURE_DIFF
    if (source, tree) == APP101_ADMIN_CONTROL_IDENTITY[1:]:
        return APP101_ADMIN_CONTROL_IDENTITY, APP101_ADMIN_CONTROL_BLOBS, APP101_ADMIN_CONTROL_DIFF
    if (source, tree) == APP101_ADMIN_PRODUCT_IDENTITY[1:]:
        return APP101_ADMIN_PRODUCT_IDENTITY, APP101_ADMIN_PRODUCT_BLOBS, APP101_ADMIN_PRODUCT_DIFF
    raise ValueError("CONTROL_APP101_MAINTENANCE_SCOPE")


def app101_admin_identity(meta, blobs):
    ident, expected, delta = app101_admin_scope(meta.get("head"), meta.get("tree"))
    need(meta.get("base") == ident[0] and set(meta.get("paths", [])) == set(delta)
         and blobs == expected, "CONTROL_APP101_MAINTENANCE_SCOPE")
    return delta


def app101_admin_reviewed(api, meta):
    _, _, delta = app101_admin_scope(meta["head"], meta["tree"])
    blobs = reviewed_files(api, meta, APP101_REPO, delta, "APP101")
    app101_admin_identity(meta, blobs)
    return blobs


def app101_admin_surface(prior, current):
    import yaml
    need(blob_id(prior) == APP101_DIAGNOSTIC_BLOBS[APP101_FLOW] and
         blob_id(current) == APP101_ADMIN_CONTROL_BLOBS[APP101_FLOW],
         "CONTROL_FROZEN_BLOB")
    old,new = yaml.safe_load(prior),yaml.safe_load(current)
    a,b = old["jobs"]["native"],new["jobs"]["native"]
    need(len(a["steps"]) == len(b["steps"]), "CONTROL_PRESERVE_EXISTING")
    for step_id in ("admit","native_proof"):
        ix = [i for i, step in enumerate(a["steps"]) if step.get("id") == step_id]
        need(len(ix)==1, "CONTROL_PRESERVE_EXISTING")
        i=ix[0]
        need({k:v for k,v in a["steps"][i].items() if k!="run"} ==
             {k:v for k,v in b["steps"][i].items() if k!="run"}, "CONTROL_PRESERVE_EXISTING")
        b["steps"][i]=a["steps"][i]
    need(old == new, "CONTROL_PRESERVE_EXISTING")


def app101_admin_review(root, gov, env, meta, git_bytes):
    app101_admin_identity(meta, meta["reviewed_blobs"])
    for path, blob in meta["reviewed_blobs"].items():
        raw=(root/path).read_bytes()
        need(blob_id(raw)==blob,"CONTROL_FROZEN_BLOB")
        if path.endswith(".py"):
            compile(raw,"<reviewed-admin-helper>","exec")
    prior=git_bytes(root,"show",meta["base"]+":"+APP101_FLOW)
    current=(root/APP101_FLOW).read_bytes()
    if meta["head"]==APP101_ADMIN_CONTROL_IDENTITY[1]:
        import yaml
        app101_admin_surface(prior,current)
        need(len(syntax_blocks(yaml.safe_load(current)["jobs"]["native"],root,env))==3,"CONTROL_PYTHON_COVERAGE")
        print("APP101_ADMIN_CONTROL_SCOPE=PASS",flush=True)
    elif meta["head"]==APP101_ADMIN_FIXTURE_IDENTITY[1]:
        import yaml
        path="tests/app101-maintenance-fixture.php"
        app101_admin_fixture_surface(prior,current,git_bytes(root,"show",meta["base"]+":"+path),(root/path).read_bytes())
        need(len(syntax_blocks(yaml.safe_load(current)["jobs"]["native"],root,env))==3,"CONTROL_PYTHON_COVERAGE")
        print("APP101_ADMIN_FIXTURE_SCOPE=PASS",flush=True)
    elif meta["head"]==APP101_ADMIN_COMPAT_IDENTITY[1]:
        import yaml
        path="tests/app101-maintenance-fixture.php"
        app101_admin_compat_surface(prior,current,git_bytes(root,"show",meta["base"]+":"+path),(root/path).read_bytes())
        need(len(syntax_blocks(yaml.safe_load(current)["jobs"]["native"],root,env))==3,"CONTROL_PYTHON_COVERAGE")
        print("APP101_ADMIN_CORE_COMPAT_SCOPE=PASS",flush=True)
    else:
        need(prior==current and blob_id(prior)==APP101_DIAGNOSTIC_BLOBS[APP101_FLOW],"CONTROL_PRESERVE_EXISTING")
        print("APP101_ADMIN_PRODUCT_STATIC_SCOPE=PASS",flush=True)
    # All existing check programs are unchanged by exact inventory. No candidate
    # workflow, browser helper, PHP fixture or product code is executed here.
    s01_static(root,gov,env,meta,"S01-C01")


def app101_proof_identity(meta, blobs):
    need((meta.get("base"), meta.get("head"), meta.get("tree")) == APP101_PROOF_IDENTITY
         and set(meta.get("paths", [])) == set(APP101_PROOF_DIFF)
         and blobs == APP101_PROOF_BLOBS, "CONTROL_APP101_MAINTENANCE_SCOPE")


def app101_proof_reviewed(api, meta):
    blobs = reviewed_files(api, meta, APP101_REPO, APP101_PROOF_DIFF, "APP101")
    app101_proof_identity(meta, blobs)
    return blobs


def app101_product_proof_review(root, gov, env, meta, git_bytes):
    import yaml
    app101_proof_identity(meta, meta["reviewed_blobs"])
    prior = git_bytes(root, "show", meta["base"] + ":" + APP101_FLOW)
    need(blob_id(prior) == APP101_PRIOR_FLOW, "CONTROL_APP101_MAINTENANCE_SCOPE")
    for path, blob in APP101_PROOF_BLOBS.items():
        raw = (root / path).read_bytes()
        need(blob_id(raw) == blob, "CONTROL_FROZEN_BLOB")
        if path.endswith(".py"):
            compile(raw, "<reviewed-app101-helper>", "exec")
    old = yaml.safe_load(prior)
    new = yaml.safe_load((root / APP101_FLOW).read_bytes())
    # Exact bytes above bind the already source-reviewed changes. Independently
    # verify that all other jobs, repository triggers, permissions and native
    # credential-bearing/checkout steps are unchanged. Never run candidate code.
    need(set(old) == set(new) and set(old["jobs"]) == set(new["jobs"]), "CONTROL_PRESERVE_EXISTING")
    a, b = old["jobs"]["native"], new["jobs"]["native"]
    need({k:v for k,v in a.items() if k not in ("if","steps")} ==
         {k:v for k,v in b.items() if k not in ("if","steps")}, "CONTROL_PRESERVE_EXISTING")
    need(a["steps"][1:-2] == b["steps"][1:-3], "CONTROL_PRESERVE_EXISTING")
    need(len(syntax_blocks(b, root, env)) == 3, "CONTROL_PYTHON_COVERAGE")
    new["jobs"]["native"] = a
    need(old == new, "CONTROL_PRESERVE_EXISTING")
    print("APP101_PRODUCT_PROOF_CONTROL_SCOPE=PASS", flush=True)
    s01_static(root, gov, env, meta, "S01-C01")


def app101_search_handoff_surface(old, new):
    """One successor: substitute the exact #433 generated-asset product pin only."""
    code = "CONTROL_APP101_MAINTENANCE_SCOPE"
    need(blob_id(old) in (APP101_PROOF_BLOBS[APP101_FLOW], APP101_DIAGNOSTIC_BLOBS[APP101_FLOW], APP101_ADMIN_CONTROL_BLOBS[APP101_FLOW], APP101_ADMIN_FIXTURE_BLOBS[APP101_FLOW], APP101_ADMIN_COMPAT_BLOBS[APP101_FLOW], APP101_GENERATED_HOLD_BLOB), code)
    prior_source = "f2efdfccb0d71c59084a6d774a306bd728594541"
    prior_tree = "2759f509d30b5a0af090094802fa9d70427de8d3"
    old_a = f'              433:("{prior_source}","{prior_tree}","app101-search-build-output"),\n'
    old_r = (f'                  "{prior_source}":("{prior_tree}","app101-search-build-output",'
             '["frontend/public-static-search.ts","tests/public-static-search-browser.cjs"]),\n')
    text = new.decode("utf-8")
    hits = re.findall(r'^ {14}433:\("([0-9a-f]{40})","([0-9a-f]{40})","app101-static-search-browser"\),$', text, re.M)
    need(len(hits) == 1, code)
    source, tree = hits[0]
    need(source != tree and source.encode() not in old and tree.encode() not in old, code)
    new_a = f'              433:("{source}","{tree}","app101-static-search-browser"),\n'
    new_r = (f'                  "{source}":("{tree}","app101-static-search-browser",'
             '["frontend/public-static-search.ts","tests/public-static-search-browser.cjs","src/assets/js/modules/public-static-search.js"]),\n')
    need(old.count(old_a.encode()) == old.count(old_r.encode()) == 1, code)
    need(old.replace(old_a.encode(), new_a.encode(), 1).replace(old_r.encode(), new_r.encode(), 1) == new, code)



# #385 request-rejection diagnostic control only; no runtime or approval grant.
APP101_EMBED_RECEIPT_IDENTITY = (
    "980ffc2f3382ee6eb6e20dd10a38d9749e89a61b",
    "92b23beb2e2cc708fc5e95314a63a70f98859d2a",
    "d8bf5078ddc0608861d9cf6fd948937169b0af62",
)
APP101_EMBED_RECEIPT_BLOBS = {
    APP101_FLOW: "e374b3b9ba395c238461640fea8a2be4c72e5b1e",
    APP101_MOBILE: "18c87ad3023e7aea8942d3ef3128bc39efd176c0",
}
APP101_EMBED_RECEIPT_PRIOR = {
    APP101_FLOW: "0612baeacc9af5b9fdd99adefc63a2ef554947ad",
    APP101_MOBILE: "ff332ce816d4df9ea3fd91b207da5c761db703d1",
}


def app101_embed_receipt_identity(meta, blobs):
    need(meta.get("pr")==457 and
         (meta.get("base"),meta.get("head"),meta.get("tree"))==APP101_EMBED_RECEIPT_IDENTITY
         and set(meta.get("paths",()))==set(APP101_EMBED_RECEIPT_BLOBS)
         and blobs==APP101_EMBED_RECEIPT_BLOBS,"CONTROL_EMBED_RECEIPT_IDENTITY")


def app101_embed_receipt_surface(old_flow, new_flow, old_helper, new_helper):
    # Byte identities bind the exact reviewed additions. Reverse only the
    # known line spans; all guards and every other job must remain identical.
    need({APP101_FLOW:blob_id(old_flow),APP101_MOBILE:blob_id(old_helper)}==APP101_EMBED_RECEIPT_PRIOR
         and {APP101_FLOW:blob_id(new_flow),APP101_MOBILE:blob_id(new_helper)}==APP101_EMBED_RECEIPT_BLOBS,
         "CONTROL_FROZEN_BLOB")
    prior=APP101_EMBED_RECEIPT_PRIOR[APP101_MOBILE].encode()
    current=APP101_EMBED_RECEIPT_BLOBS[APP101_MOBILE].encode()
    lines=new_flow.splitlines(keepends=True)
    need(len(lines)==len(old_flow.splitlines(keepends=True))+3 and
         old_flow.count(prior)==1 and new_flow.count(current)==1,"CONTROL_EMBED_RECEIPT_SCOPE")
    del lines[871:874]
    need(b"".join(lines).replace(current,prior)==old_flow,"CONTROL_EMBED_RECEIPT_SCOPE")
    lines=new_helper.splitlines(keepends=True)
    need(len(lines)==len(old_helper.splitlines(keepends=True))+29 and
         lines[380].count(b"; rejected=[]")==1,"CONTROL_EMBED_RECEIPT_SCOPE")
    del lines[459:486]
    del lines[453:454]
    del lines[393:394]
    lines[380]=lines[380].replace(b"; rejected=[]",b"")
    need(b"".join(lines)==old_helper,"CONTROL_EMBED_RECEIPT_SCOPE")


def app101_embed_receipt_review(root, gov, env, meta, git_bytes):
    import yaml
    app101_embed_receipt_identity(meta,meta["reviewed_blobs"])
    base=meta["base"]
    old_flow,old_helper=(git_bytes(root,"show",base+":"+p) for p in (APP101_FLOW,APP101_MOBILE))
    new_flow,new_helper=((root/p).read_bytes() for p in (APP101_FLOW,APP101_MOBILE))
    for p in APP101_EMBED_RECEIPT_BLOBS:
        need(git_bytes(root,"ls-tree",meta["head"],"--",p).startswith(b"100644 blob "),
             "CONTROL_REGULAR_BLOB")
    app101_embed_receipt_surface(old_flow,new_flow,old_helper,new_helper)
    before,after=yaml.safe_load(old_flow),yaml.safe_load(new_flow)
    need(set(before["jobs"])==set(after["jobs"]),"CONTROL_JOB_SCOPE")
    old_trees=syntax_blocks(before["jobs"]["native"],root,env)
    new_trees=syntax_blocks(after["jobs"]["native"],root,env)
    need(len(old_trees)==len(new_trees) and bool(new_trees),"CONTROL_PYTHON_COVERAGE")
    compile(new_helper,"<embed-receipt-control>","exec")
    # Parse only, never import candidate code or perform native requests.
    print("APP101_EMBED_RECEIPT_CONTROL_SURFACE=PASS",flush=True)
    s01_static(root,gov,env,meta,"S01-C01")



# Exact successor admission review only. Does not replace the historic mobile
# profile or admit any further product source or execution.
APP101_RECONCILED_IDENTITY = (
    "e522c60aa1d759412cceaa3d3cd8e4899e9ec539",
    "532d589f0224f72b6e35bfedfe8ee97779bceb3b",
    "0f2a498311c342fd838487903d062a09849c00f8",
)
APP101_RECONCILED_BLOBS = {APP101_FLOW: "d0dbb0651b5b60587a8750ac2eebda7116a510cf"}
APP101_RECONCILED_PRIOR = "e374b3b9ba395c238461640fea8a2be4c72e5b1e"
APP101_RECONCILED_SPANS = ((157,157,157,159), (600,601,602,604),
                          (633,633,636,661), (655,656,683,685), (1094,1095,1123,1124))


def app101_reconciled_identity(meta, blobs):
    need(meta.get("pr")==458 and
         (meta.get("base"),meta.get("head"),meta.get("tree"))==APP101_RECONCILED_IDENTITY and
         set(meta.get("paths",()))=={APP101_FLOW} and blobs==APP101_RECONCILED_BLOBS,
         "CONTROL_RECONCILED_IDENTITY")


def app101_reconciled_surface(old, new):
    # Exact private blob identities plus byte-for-byte reconstruction. Only
    # public metadata and synthetic fixtures are stored in the public repo.
    need(blob_id(old)==APP101_RECONCILED_PRIOR and
         blob_id(new)==APP101_RECONCILED_BLOBS[APP101_FLOW],"CONTROL_FROZEN_BLOB")
    prior=old.splitlines(keepends=True)
    current=new.splitlines(keepends=True)
    need(len(current)==len(prior)+29,"CONTROL_RECONCILED_SCOPE")
    for lo,hi,start,end in reversed(APP101_RECONCILED_SPANS):
        current[start:end]=prior[lo:hi]
    need(b"".join(current)==old,"CONTROL_RECONCILED_SCOPE")


def app101_reconciled_review(root, gov, env, meta, git_bytes):
    import yaml
    app101_reconciled_identity(meta,meta["reviewed_blobs"])
    old=git_bytes(root,"show",meta["base"]+":"+APP101_FLOW)
    new=(root/APP101_FLOW).read_bytes()
    need(git_bytes(root,"ls-tree",meta["head"],"--",APP101_FLOW).startswith(b"100644 blob "),
         "CONTROL_REGULAR_BLOB")
    app101_reconciled_surface(old,new)
    before,after=yaml.safe_load(old),yaml.safe_load(new)
    need(set(before["jobs"])==set(after["jobs"]),"CONTROL_JOB_SCOPE")
    old_trees=syntax_blocks(before["jobs"]["native"],root,env)
    new_trees=syntax_blocks(after["jobs"]["native"],root,env)
    need(len(old_trees)==len(new_trees) and bool(new_trees),"CONTROL_PYTHON_COVERAGE")
    print("APP101_RECONCILED_CONTROL_SURFACE=PASS",flush=True)
    s01_static(root,gov,env,meta,"S01-C01")



# Exact #385 static-only successor; reuse the existing private review.
APP101_STATIC_RESUME_IDENTITY = (
    "49247161591a80c9ce7a218b5c0d938566422f6e",
    "0f1f04cff2e6ab3211080117ce1507ce0a992da5",
    "83caa7753f05cacac7681f020972cf54e8b7245e",
)
APP101_STATIC_RESUME_PRIOR = {
    APP101_FLOW:"d0dbb0651b5b60587a8750ac2eebda7116a510cf",
    APP101_MOBILE:"18c87ad3023e7aea8942d3ef3128bc39efd176c0",
}
APP101_STATIC_RESUME_BLOBS = {
    APP101_FLOW:"8584404ff7a3291efe24c0597734b3f93927ca44",
    APP101_MOBILE:"919932eb2bf7203ecf85ca7f03f317845f15c7c0",
}
APP101_STATIC_RESUME_SPANS = {
    APP101_FLOW: ((157,158,157,158),(602,603,602,604),(644,645,645,648),
        (648,649,651,652),(650,651,653,654),(653,654,656,671),(655,657,672,674),
        (658,660,675,677),(682,683,699,700),(1082,1082,1099,1100),
        (1146,1147,1164,1165),(1149,1149,1167,1168)),
    APP101_MOBILE: ((300,301,300,302),(486,487,487,488),(524,525,525,528),(532,533,535,540)),
}



# Exact Checker captured-subset correction; same review function and gates.
APP101_CHECKER_RESUME_IDENTITY = (
    "b23e8a813e99adae6f3e85704ba62ef1def76570",
    "2febb9dfcda82a92b819406d6087f254f23b2f89",
    "9a220ae5e14342353f2046fd94dc6152feee1ab3",
)
APP101_CHECKER_RESUME_PRIOR = {
    APP101_FLOW:"8584404ff7a3291efe24c0597734b3f93927ca44",
    APP101_MOBILE:"919932eb2bf7203ecf85ca7f03f317845f15c7c0",
}
APP101_CHECKER_RESUME_BLOBS = {
    APP101_FLOW:"d38876724a6d57645cdd434ad539508303ded22d",
    APP101_MOBILE:"6b2191798707326588d7787c05a86804c8b8dbf9",
}
APP101_CHECKER_RESUME_SPANS = {
    APP101_FLOW: ((669,669,669,673),(699,700,703,704),(896,897,900,901),
        (911,912,915,916),(1099,1100,1103,1104),(1167,1168,1171,1172)),
    APP101_MOBILE: ((302,302,302,309),(368,369,375,376),(370,371,377,378),
        (379,379,386,387),(518,519,526,528),(520,521,529,530),
        (537,538,546,548),(543,543,553,555)),
}


def app101_static_resume_identity(meta, blobs):
    pr=meta.get("pr")
    need(pr in (459,460),"CONTROL_STATIC_RESUME_IDENTITY")
    identity,expected=(APP101_CHECKER_RESUME_IDENTITY,APP101_CHECKER_RESUME_BLOBS) if pr==460 else (APP101_STATIC_RESUME_IDENTITY,APP101_STATIC_RESUME_BLOBS)
    need((meta.get("base"),meta.get("head"),meta.get("tree"))==identity and
         set(meta.get("paths",()))==set(expected) and
         blobs==expected,"CONTROL_STATIC_RESUME_IDENTITY")


def app101_static_resume_surface(path, old, new, pr=459):
    need(pr in (459,460),"CONTROL_STATIC_RESUME_IDENTITY")
    prior_blobs,blobs,spans,delta=(APP101_CHECKER_RESUME_PRIOR,APP101_CHECKER_RESUME_BLOBS,APP101_CHECKER_RESUME_SPANS,(4,12)) if pr==460 else (APP101_STATIC_RESUME_PRIOR,APP101_STATIC_RESUME_BLOBS,APP101_STATIC_RESUME_SPANS,(19,7))
    need(path in spans and blob_id(old)==prior_blobs[path] and
         blob_id(new)==blobs[path],"CONTROL_FROZEN_BLOB")
    prior,current=old.splitlines(keepends=True),new.splitlines(keepends=True)
    need(len(current)==len(prior)+delta[0 if path==APP101_FLOW else 1],"CONTROL_STATIC_RESUME_SCOPE")
    for lo,hi,start,end in reversed(spans[path]):
        current[start:end]=prior[lo:hi]
    need(b"".join(current)==old,"CONTROL_STATIC_RESUME_SCOPE")


def app101_static_resume_review(root, gov, env, meta, git_bytes):
    import yaml
    app101_static_resume_identity(meta,meta["reviewed_blobs"])
    before={}
    after={}
    for path in meta["reviewed_blobs"]:
        before[path]=git_bytes(root,"show",meta["base"]+":"+path)
        after[path]=(root/path).read_bytes()
        need(git_bytes(root,"ls-tree",meta["head"],"--",path).startswith(b"100644 blob "),
             "CONTROL_REGULAR_BLOB")
        app101_static_resume_surface(path,before[path],after[path],meta["pr"])
    old,new=yaml.safe_load(before[APP101_FLOW]),yaml.safe_load(after[APP101_FLOW])
    need(set(old["jobs"])==set(new["jobs"]),"CONTROL_JOB_SCOPE")
    old_trees=syntax_blocks(old["jobs"]["native"],root,env)
    new_trees=syntax_blocks(new["jobs"]["native"],root,env)
    need(len(old_trees)==len(new_trees) and bool(new_trees),"CONTROL_PYTHON_COVERAGE")
    compile(after[APP101_MOBILE],"<static-resume-control>","exec")
    print("APP101_STATIC_RESUME_CONTROL_SURFACE=PASS",flush=True)
    s01_static(root,gov,env,meta,"S01-C01")


APP101_MEASURE_IDENTITY = ("f9e2313a2232b92b567a6461ee162c0583923f29",
                           "49c0f946596e4d553502f0b5354054cb3451ff07",
                           "555a3a80c6c90e0583c6739d0511ef134fb8e4f6")
APP101_MEASURE_HELPER = "tests/app101-static-measurement-native.py"
APP101_MEASURE_BLOBS = {
    APP101_FLOW: "cde251510ee8cbfb514be743c327c1ff6a9b28d4",
    APP101_MEASURE_HELPER: "406e1a79439fa5ef23afe8e431ac06907827020e",
}
APP101_MEASURE_PRIOR = "d38876724a6d57645cdd434ad539508303ded22d"
APP101_MEASURE_SPANS = ((100,101,100,101),(132,133,132,133),(171,172,171,175),
    (336,336,339,352),(578,579,594,596),(606,607,623,624),(637,637,654,665),
    (704,705,732,733),(738,739,766,767),(1091,1091,1119,1120),(1146,1146,1175,1181))


APP101_INSTALL_READBACK_IDENTITY = ("54e59d277eecb48752ba3a866afa663d9876a316",
    "b64f78d01889c30a02c7238f8f97111c356d4d6a","c6b01de953370df80c9aefe52cc1598523ca6bf1")
APP101_INSTALL_READBACK_BLOBS = {
    APP101_FLOW:"9a21ecd70f18b7ce01ab785561f514d0c2129302",
    APP101_MEASURE_HELPER:"bfc04455f7361cb22567615d9a251f5408ec10c6",
}
APP101_INSTALL_READBACK_LINES = {APP101_FLOW:(1571,1575),APP101_MEASURE_HELPER:(379,440)}
APP101_INSTALL_READBACK_SPANS = {
    APP101_FLOW:((349,350,349,350),(657,657,657,660),(658,659,661,663),
                 (663,664,667,668),(1176,1177,1180,1181)),
    APP101_MEASURE_HELPER:((205,205,205,248),(246,246,289,297),(247,248,298,309)),
}


APP101_INSTALL_SLUG_IDENTITY = ("03bb821bb72f3a65893374d492fc641640a076e8",
    "2bc3adfce5eb20c46256b57e1418720e22485e86","c52d7c7c4a14fda5b43f0e283955ef26492bc1f0")
APP101_INSTALL_SLUG_BLOBS = {
    APP101_FLOW:"ca5b05d3b46ff5f908582498b3d3584db01245d2",
    APP101_MEASURE_HELPER:"da38d80cc6c287a9202b1303eab1fcb13c66f93f",
}
APP101_INSTALL_SLUG_LINES = {APP101_FLOW:(1575,1578),APP101_MEASURE_HELPER:(440,455)}
APP101_INSTALL_SLUG_SPANS = {
    APP101_FLOW:((349,350,349,350),(660,660,660,662),(661,662,663,665),
                 (667,668,670,671),(1180,1181,1183,1184)),
    APP101_MEASURE_HELPER:((297,298,297,313),(305,307,320,322),(308,309,323,324)),
}


APP101_ORIGINAL_COUNT_IDENTITY = ("9feb7c5648035a3a6e534931bad896e092dbfa79",
    "01dd61b6723e4882ba008e8f190d165631e2ee0a","830814b33a7cb54e1af737b29e89063facfde9b6")
APP101_ORIGINAL_COUNT_BLOBS = {
    APP101_FLOW:"1238612cfe887f11144f19f14d35c4c9d2368346",
    APP101_MEASURE_HELPER:"735efcb5538ea5a0b486b50ab6d0f06099f7f4f8",
}
APP101_ORIGINAL_COUNT_LINES = {APP101_FLOW:(1578,1581),APP101_MEASURE_HELPER:(455,462)}
APP101_ORIGINAL_COUNT_SPANS = {
    APP101_FLOW:((349,350,349,350),(662,662,662,664),(663,664,665,667),
                 (670,671,673,674),(1183,1184,1186,1187)),
    APP101_MEASURE_HELPER:((289,290,289,297),),
}


APP101_LICENSED_FIXTURE_IDENTITY = ("68f7f7d366e73cd24ec585cf49cf626c871b0feb",
    "4d62bdef1b7252812412cbec855b3f74dd2e6be1","7c534b78cdf7bc6eb94b0b898b998cd53187eb08")
APP101_LICENSED_FIXTURE_BLOBS = {
    APP101_FLOW:"7ba1b3b61a761e816fa1651291bac123a747dafa",
    APP101_MEASURE_HELPER:"79cd6b08bc32d385ed7d0a903aaf71de39a4e2a4",
}
APP101_LICENSED_FIXTURE_LINES = {APP101_FLOW:(1581,1584),APP101_MEASURE_HELPER:(462,665)}
APP101_LICENSED_FIXTURE_SPANS = {
    APP101_FLOW:((349,350,349,350),(664,664,664,666),(665,666,667,669),
                 (673,674,676,677),(1186,1187,1189,1190)),
    APP101_MEASURE_HELPER:((4,4,4,5),(11,11,12,13),(28,28,30,37),(59,60,68,69),
        (111,111,120,177),(112,113,178,184),(124,124,195,198),(128,129,202,203),
        (131,132,205,206),(133,134,207,208),(135,136,209,210),(144,144,218,219),
        (145,145,220,222),(151,154,228,230),(156,160,232,234),(162,162,236,239),
        (171,172,248,274),(259,259,361,366),(260,260,367,368),(263,264,371,372),
        (265,269,373,373),(270,276,374,390),(281,283,395,407),(332,332,456,457),
        (333,334,458,461),(399,399,526,541),(408,408,550,608),(454,456,654,659)),
}


APP101_LICENSE_ACTIVATION_IDENTITY = ("7b24db715a4eac1ae25a834fe767d00b5b8f33f9",
    "94e9d7fbb8133471c9560801f9964a403d02ce62","9fe71d07aa702bcbbeb3ebaf514ef1d9dfe28f5b")
APP101_LICENSE_ACTIVATION_BLOBS = {
    APP101_FLOW:"c2cb516324fe7636491716e1faf56903fc627622",
    APP101_MEASURE_HELPER:"dd1f320295ba5e1ed3879ebb1341a9a7c3acf045",
}
APP101_LICENSE_ACTIVATION_LINES = {APP101_FLOW:(1584,1587),APP101_MEASURE_HELPER:(665,672)}
APP101_LICENSE_ACTIVATION_SPANS = {
    APP101_FLOW:((349,350,349,350),(666,666,666,668),(667,668,669,671),
                 (676,677,679,680),(1189,1190,1192,1193)),
    APP101_MEASURE_HELPER:((372,373,372,380),(374,376,381,383),(381,382,388,389)),
}


APP101_COMPONENT_READBACK_IDENTITY = ("3850f413d8f7682fb5768ac598e9a3202e41cd8d",
    "91e2598cfeba31172081f301427066666ade67d2","40d58333d370dde7275ae30b31426a8d13b7f4bd")
APP101_COMPONENT_READBACK_BLOBS = {
    APP101_FLOW:"4981aa4aaf80fb2f213a60960bd1dc91a7ee92aa",
    APP101_MEASURE_HELPER:"78c4346afc13dc41a5ce3d269c32776bf67ea52c",
}
APP101_COMPONENT_READBACK_LINES = {APP101_FLOW:(1587,1590),APP101_MEASURE_HELPER:(672,741)}
APP101_COMPONENT_READBACK_SPANS = {
    APP101_FLOW:((349,350,349,350),(668,668,668,670),(669,670,671,673),
                 (679,680,682,683),(1192,1193,1195,1196)),
    APP101_MEASURE_HELPER:((215,224,215,247),(401,401,424,438),(409,412,446,450),(464,464,502,533)),
}


APP101_BROWSER_RECOVERY_IDENTITY = ("c2bb4636b7b117babff32a350b9808a5c5e7cf91",
    "75a7d6c5b7729954518db961e3f523b3eb364379","1cbe680e01385a1f22ea248ba2800d7714aa874e")
APP101_BROWSER_RECOVERY_BLOBS = {
    APP101_FLOW:"c75d96ce2e29941e9dcbdf347c2b0b573048b47f",
    APP101_MEASURE_HELPER:"b3c4e15a67b5e82c54797b08f6a48c31a8960f0e",
}
APP101_BROWSER_RECOVERY_LINES = {APP101_FLOW:(1590,1598),APP101_MEASURE_HELPER:(741,837)}
APP101_BROWSER_RECOVERY_SPANS = {
    APP101_FLOW:((349,350,349,350),(670,670,670,672),(671,672,673,675),(682,683,685,686),(1123,1124,1126,1132),(1195,1196,1203,1204)),
    APP101_MEASURE_HELPER:((49,49,49,145),),
}


APP101_WHEEL_HANDOFF_IDENTITY = ("075405a793a0a22d396e633f4b26e1e71b927b45",
    "608c676536d1386ec2ab5c7889458105834ddbbe","f046172067816b1129f7cb80e906ae335ca8ace6")
APP101_WHEEL_HANDOFF_BLOBS = {
    APP101_FLOW:"d8ea175983ab1b7acc573367d2ce780f4eb3cdc2",
    APP101_MEASURE_HELPER:"70867f1e61b0119f99bef5db82b25ff67bb7984c",
}
APP101_WHEEL_HANDOFF_LINES = {APP101_FLOW:(1598,1601),APP101_MEASURE_HELPER:(837,926)}
APP101_WHEEL_HANDOFF_SPANS = {
    APP101_FLOW:((349,350,349,350),(672,672,672,674),(673,674,675,677),(685,686,688,689),(1127,1128,1130,1131),(1203,1204,1206,1207)),
    APP101_MEASURE_HELPER:((7,7,7,8),(49,50,50,147),(66,72,163,164),(80,82,172,173),(84,91,175,176),(92,107,177,195),(171,171,259,260),(833,834,922,923)),
}


def app101_install_exact_scope(pr):
    need(pr in (465,466,467,468,469,470,471,472),"CONTROL_FROZEN_IDENTITY")
    if pr==472:
        return (APP101_WHEEL_HANDOFF_IDENTITY,APP101_BROWSER_RECOVERY_BLOBS,APP101_WHEEL_HANDOFF_BLOBS,
                APP101_WHEEL_HANDOFF_LINES,APP101_WHEEL_HANDOFF_SPANS)
    if pr==471:
        return (APP101_BROWSER_RECOVERY_IDENTITY,APP101_COMPONENT_READBACK_BLOBS,APP101_BROWSER_RECOVERY_BLOBS,
                APP101_BROWSER_RECOVERY_LINES,APP101_BROWSER_RECOVERY_SPANS)
    if pr==470:
        return (APP101_COMPONENT_READBACK_IDENTITY,APP101_LICENSE_ACTIVATION_BLOBS,APP101_COMPONENT_READBACK_BLOBS,
                APP101_COMPONENT_READBACK_LINES,APP101_COMPONENT_READBACK_SPANS)
    if pr==469:
        return (APP101_LICENSE_ACTIVATION_IDENTITY,APP101_LICENSED_FIXTURE_BLOBS,APP101_LICENSE_ACTIVATION_BLOBS,
                APP101_LICENSE_ACTIVATION_LINES,APP101_LICENSE_ACTIVATION_SPANS)
    if pr==468:
        return (APP101_LICENSED_FIXTURE_IDENTITY,APP101_ORIGINAL_COUNT_BLOBS,APP101_LICENSED_FIXTURE_BLOBS,
                APP101_LICENSED_FIXTURE_LINES,APP101_LICENSED_FIXTURE_SPANS)
    if pr==467:
        return (APP101_ORIGINAL_COUNT_IDENTITY,APP101_INSTALL_SLUG_BLOBS,APP101_ORIGINAL_COUNT_BLOBS,
                APP101_ORIGINAL_COUNT_LINES,APP101_ORIGINAL_COUNT_SPANS)
    if pr==466:
        return (APP101_INSTALL_SLUG_IDENTITY,APP101_INSTALL_READBACK_BLOBS,APP101_INSTALL_SLUG_BLOBS,
                APP101_INSTALL_SLUG_LINES,APP101_INSTALL_SLUG_SPANS)
    return (APP101_INSTALL_READBACK_IDENTITY,APP101_MEASURE_BLOBS,APP101_INSTALL_READBACK_BLOBS,
            APP101_INSTALL_READBACK_LINES,APP101_INSTALL_READBACK_SPANS)


def app101_install_readback_identity(meta, blobs):
    identity,_,expected,_,_=app101_install_exact_scope(meta.get("pr"))
    need((meta.get("base"),meta.get("head"),meta.get("tree"))==identity
         and set(meta.get("paths",()))==set(expected) and blobs==expected,
         "CONTROL_FROZEN_IDENTITY")


def app101_install_readback_surface(path, old, new, pr=465):
    _,previous,expected,lines,spans=app101_install_exact_scope(pr)
    need(path in spans and blob_id(old)==previous[path]
         and blob_id(new)==expected[path],"CONTROL_FROZEN_BLOB")
    prior,current=old.splitlines(keepends=True),new.splitlines(keepends=True)
    need((len(prior),len(current))==lines[path],"CONTROL_PRESERVE_EXISTING")
    for lo,hi,start,end in reversed(spans[path]):
        current[start:end]=prior[lo:hi]
    need(b"".join(current)==old,"CONTROL_PRESERVE_EXISTING")


def app101_install_readback_review(root, gov, env, meta, git_bytes):
    import yaml
    app101_install_readback_identity(meta,meta["reviewed_blobs"])
    prior,current={},{}
    for path in meta["reviewed_blobs"]:
        need(git_bytes(root,"ls-tree",meta["head"],"--",path).startswith(b"100644 blob "),
             "CONTROL_REGULAR_BLOB")
        prior[path]=git_bytes(root,"show",meta["base"]+":"+path)
        current[path]=(root/path).read_bytes()
        app101_install_readback_surface(path,prior[path],current[path],meta["pr"])
    a,b=yaml.safe_load(prior[APP101_FLOW]),yaml.safe_load(current[APP101_FLOW])
    need({k:v for k,v in a.items() if k!="jobs"}=={k:v for k,v in b.items() if k!="jobs"}
         and {k:v for k,v in a["jobs"].items() if k!="native"}=={k:v for k,v in b["jobs"].items() if k!="native"},
         "CONTROL_JOB_SCOPE")
    a,b=a["jobs"]["native"],b["jobs"]["native"]
    need({k:v for k,v in a.items() if k!="steps"}=={k:v for k,v in b.items() if k!="steps"}
         and len(a["steps"])==len(b["steps"]),"CONTROL_JOB_SCOPE")
    for old,new in zip(a["steps"],b["steps"]):
        if old.get("id")=="native_proof" or old.get("name")=="Read exact issued APP102 and APP103 inputs for measurement":
            need({k:v for k,v in old.items() if k!="run"}=={k:v for k,v in new.items() if k!="run"},
                 "CONTROL_PRESERVE_EXISTING")
        else:
            need(old==new,"CONTROL_PRESERVE_EXISTING")
    need(len(syntax_blocks(a,root,env))==len(syntax_blocks(b,root,env)),"CONTROL_PYTHON_COVERAGE")
    compile(current[APP101_MEASURE_HELPER],"<app101-install-readback-control>","exec")
    print({465:"APP101_INSTALL_READBACK_CONTROL_SURFACE=PASS",466:"APP101_INSTALL_SLUG_CONTROL_SURFACE=PASS",467:"APP101_ORIGINAL_COUNT_CONTROL_SURFACE=PASS",468:"APP101_LICENSED_FIXTURE_CONTROL_SURFACE=PASS",469:"APP101_LICENSE_ACTIVATION_CONTROL_SURFACE=PASS",470:"APP101_COMPONENT_READBACK_CONTROL_SURFACE=PASS",471:"APP101_BROWSER_RECOVERY_CONTROL_SURFACE=PASS",472:"APP101_WHEEL_HANDOFF_CONTROL_SURFACE=PASS"}[meta["pr"]],flush=True)
    s01_static(root,gov,env,meta,"S01-C01")


def app101_measure_identity(meta, blobs):
    need(meta.get("pr")==464 and (meta.get("base"),meta.get("head"),meta.get("tree"))==APP101_MEASURE_IDENTITY
         and set(meta.get("paths",()))==set(APP101_MEASURE_BLOBS) and blobs==APP101_MEASURE_BLOBS,
         "CONTROL_FROZEN_IDENTITY")


def app101_measure_surface(old, new):
    need(blob_id(old)==APP101_MEASURE_PRIOR and blob_id(new)==APP101_MEASURE_BLOBS[APP101_FLOW],
         "CONTROL_FROZEN_BLOB")
    prior,current=old.splitlines(keepends=True),new.splitlines(keepends=True)
    need(len(prior)==1536 and len(current)==1571,"CONTROL_PRESERVE_EXISTING")
    for lo,hi,start,end in reversed(APP101_MEASURE_SPANS):
        current[start:end]=prior[lo:hi]
    need(b"".join(current)==old,"CONTROL_PRESERVE_EXISTING")


def app101_measure_review(root, gov, env, meta, git_bytes):
    import yaml
    app101_measure_identity(meta,meta["reviewed_blobs"])
    old=git_bytes(root,"show",meta["base"]+":"+APP101_FLOW)
    new=(root/APP101_FLOW).read_bytes()
    helper=(root/APP101_MEASURE_HELPER).read_bytes()
    for path in APP101_MEASURE_BLOBS:
        need(git_bytes(root,"ls-tree",meta["head"],"--",path).startswith(b"100644 blob "),
             "CONTROL_REGULAR_BLOB")
    app101_measure_surface(old,new)
    need(blob_id(helper)==APP101_MEASURE_BLOBS[APP101_MEASURE_HELPER],"CONTROL_FROZEN_BLOB")
    before,after=yaml.safe_load(old),yaml.safe_load(new)
    need({k:v for k,v in before.items() if k!="jobs"}=={k:v for k,v in after.items() if k!="jobs"} and
         {k:v for k,v in before["jobs"].items() if k!="native"}=={k:v for k,v in after["jobs"].items() if k!="native"},
         "CONTROL_JOB_SCOPE")
    a,b=before["jobs"]["native"],after["jobs"]["native"]
    need({k:v for k,v in a.items() if k not in ("steps","if")}==
         {k:v for k,v in b.items() if k not in ("steps","if")},"CONTROL_PRESERVE_EXISTING")
    step_name="Read exact issued APP102 and APP103 inputs for measurement"
    added=[step for step in b["steps"] if step.get("name")==step_name]
    need(len(added)==1 and added[0].get("if")=="steps.admit.outputs.profile == 'app101-static-measurement'" and
         added[0].get("env")=={"GH_TOKEN":"${{ secrets.VF_PRIVATE_READ_TOKEN }}"},
         "CONTROL_RUNTIME_INPUTS")
    remaining=[step for step in b["steps"] if step.get("name")!=step_name]
    need(len(remaining)==len(a["steps"]),"CONTROL_PHASES")
    for prior,current in zip(a["steps"],remaining):
        if prior.get("id") in ("admit","native_proof"):
            need({k:v for k,v in prior.items() if k!="run"}=={k:v for k,v in current.items() if k!="run"},
                 "CONTROL_PRESERVE_EXISTING")
        else:
            need(prior==current,"CONTROL_PRESERVE_EXISTING")
    old_trees=syntax_blocks(a,root,env)
    new_trees=syntax_blocks(b,root,env)
    need(len(old_trees)==len(new_trees) and bool(new_trees),"CONTROL_PYTHON_COVERAGE")
    compile(helper,"<app101-measurement-control>","exec")
    print("APP101_MEASUREMENT_CONTROL_SURFACE=PASS",flush=True)
    s01_static(root,gov,env,meta,"S01-C01")


# APP103 #218: the exact #220 VOD proof adapter, not a general native profile.
APP103_VOD_REPO = "app-wp-m3u8"
APP103_VOD_IDENTITY = ("f6686c75b986966d21bd3d5afe62c9faf222c43d", "06195c01a714890f50a229397fbcde1c7ed33024", "ab15bdfd0c42c2d1d9c685e870eb7fc8ef4a1bab")
APP103_VOD_HELPER = "tests/native-app103-browser.py"
APP103_VOD_BLOBS = {APP101_FLOW: "865e0df5e788708197bdd0040007cef878ff1a8e", APP103_VOD_HELPER: "911ada25745bb6f24f65376f0453d1b915f63121"}
APP103_VOD_PRIOR = {APP101_FLOW: "95b2db1351918ddbf4f6cfc3b14a7765161aff8e", APP103_VOD_HELPER: "a7b2bc6e93df6452fad4341e79195a37abf9602c"}
APP103_VOD_SPANS = {APP101_FLOW: ((103,103,103,104),(145,146,146,147),(148,148,149,151),(420,421,423,425),(441,441,445,447),(460,460,466,471),(479,480,490,494),(494,494,508,533)), APP103_VOD_HELPER: ((125,125,125,259),(126,126,260,263))}
APP103_VOD_LINES = {APP101_FLOW: (846,885), APP103_VOD_HELPER: (139,276)}

# APP103 #221: exact browser-only successor; historical #220 remains unchanged.
APP103_VOD_BROWSER_IDENTITY = ("eeb65e2474382ad990b8249f5d8fed94bef1def2", "91a75a2cf575ab6dec40cc11fd9e06ff04c5234b", "e9e7256a301a1e332e6bf7c1fc875160d9afe920")
APP103_VOD_BROWSER_BLOBS = {APP101_FLOW: "d5c8039041267cdf2d76eec177933d9c1caa14c4"}
APP103_VOD_BROWSER_PRIOR = {APP101_FLOW: "865e0df5e788708197bdd0040007cef878ff1a8e"}
APP103_VOD_BROWSER_SPANS = {APP101_FLOW: ((505,505,505,533),(512,515,540,543),(524,524,552,553))}
APP103_VOD_BROWSER_LINES = {APP101_FLOW: (885,914)}

# Exact #222 fixture-only correction; no changes to historical admissions.
APP103_VOD_MEMORY_IDENTITY = ("da82b7d6e6605e1dcdafd2dca7173bdce9712d7d", "d5e6bc8971c0c02d449fc04a542576c4499e217f", "5c993e81d65c2688082c7a5542cfef6136763c02")
APP103_VOD_MEMORY_BLOBS = {APP101_FLOW: "be53a628ec4165f31a71032419c5d9c65b977ae6", APP103_VOD_HELPER: "5b8add532ec6e918d40c03ee91560f31c67162c7"}
APP103_VOD_MEMORY_PRIOR = {APP101_FLOW: "d5c8039041267cdf2d76eec177933d9c1caa14c4", APP103_VOD_HELPER: "911ada25745bb6f24f65376f0453d1b915f63121"}
APP103_VOD_MEMORY_SPANS = {APP101_FLOW: ((515,524,515,525),(552,553,553,554)), APP103_VOD_HELPER: ((136,136,136,139),(163,164,166,167),(166,168,169,171),(226,227,229,230),(229,230,232,233),(234,236,237,245),(237,238,246,247),(244,244,253,254))}
APP103_VOD_MEMORY_LINES = {APP101_FLOW: (914,915), APP103_VOD_HELPER: (276,286)}


def app103_vod_scope(source, tree):
    if (source,tree)==APP103_VOD_IDENTITY[1:]:
        return (220,APP103_VOD_IDENTITY,APP103_VOD_BLOBS,APP103_VOD_PRIOR,APP103_VOD_SPANS,APP103_VOD_LINES)
    if (source,tree)==APP103_VOD_BROWSER_IDENTITY[1:]:
        return (221,APP103_VOD_BROWSER_IDENTITY,APP103_VOD_BROWSER_BLOBS,APP103_VOD_BROWSER_PRIOR,APP103_VOD_BROWSER_SPANS,APP103_VOD_BROWSER_LINES)
    if (source,tree)==APP103_VOD_MEMORY_IDENTITY[1:]:
        return (222,APP103_VOD_MEMORY_IDENTITY,APP103_VOD_MEMORY_BLOBS,APP103_VOD_MEMORY_PRIOR,APP103_VOD_MEMORY_SPANS,APP103_VOD_MEMORY_LINES)
    need(False,"CONTROL_FROZEN_IDENTITY")


def app103_vod_identity(meta, blobs):
    scope=app103_vod_scope(meta.get("head"),meta.get("tree"))
    pr,identity,expected,_,_,_=scope
    need(meta.get("pr")==pr and (meta.get("base"),meta.get("head"),meta.get("tree"))==identity
         and set(meta.get("paths",()))==set(expected) and blobs==expected,
         "CONTROL_FROZEN_IDENTITY")
    return scope


def app103_vod_surface(path, old, new, scope=None):
    _,_,blobs,prior_blobs,spans,lines=scope if scope is not None else app103_vod_scope(*APP103_VOD_IDENTITY[1:])
    need(path in blobs and blob_id(old)==prior_blobs[path]
         and blob_id(new)==blobs[path],"CONTROL_FROZEN_BLOB")
    prior,current=old.splitlines(keepends=True),new.splitlines(keepends=True)
    need((len(prior),len(current))==lines[path],"CONTROL_PRESERVE_EXISTING")
    for lo,hi,start,end in reversed(spans[path]):
        current[start:end]=prior[lo:hi]
    need(b"".join(current)==old,"CONTROL_PRESERVE_EXISTING")


def app103_vod_review(root, gov, env, meta, git_bytes):
    import yaml
    scope=app103_vod_identity(meta,meta["reviewed_blobs"])
    browser_only=scope[0] in (221,222)
    data={}
    for path in scope[2]:
        for ref in (meta["base"],meta["head"]):
            need(git_bytes(root,"ls-tree",ref,"--",path).startswith(b"100644 blob "),
                 "CONTROL_REGULAR_BLOB")
        old=git_bytes(root,"show",meta["base"]+":"+path)
        new=(root/path).read_bytes()
        app103_vod_surface(path,old,new,scope)
        data[path]=(old,new)
    old,new=map(yaml.safe_load,data[APP101_FLOW])
    need({k:v for k,v in old.items() if k!="jobs"}=={k:v for k,v in new.items() if k!="jobs"}
         and {k:v for k,v in old["jobs"].items() if k!="native"}==
             {k:v for k,v in new["jobs"].items() if k!="native"},"CONTROL_JOB_SCOPE")
    a,b=old["jobs"]["native"],new["jobs"]["native"]
    need(a["permissions"]==b["permissions"]=={"contents":"read","pull-requests":"read"}
         and a["runs-on"]==b["runs-on"]==["vf-s01-c03"]
         and {k:v for k,v in a.items() if k not in ("steps","if")}==
             {k:v for k,v in b.items() if k not in ("steps","if")},"CONTROL_PRESERVE_EXISTING")
    if browser_only:
        need(a["if"]==b["if"],"CONTROL_PRESERVE_EXISTING")
    need(len(a["steps"])==len(b["steps"]),"CONTROL_PHASES")
    for prior,current in zip(a["steps"],b["steps"]):
        if (not browser_only and prior.get("id")=="admit") or prior.get("name")=="Exact source, existing shared package and isolated WordPress diagnostics":
            need({k:v for k,v in prior.items() if k!="run"}==
                 {k:v for k,v in current.items() if k!="run"},"CONTROL_PRESERVE_EXISTING")
        else:
            need(prior==current,"CONTROL_PRESERVE_EXISTING")
    old_trees=syntax_blocks(a,root,env)
    new_trees=syntax_blocks(b,root,env)
    need(len(old_trees)==len(new_trees) and bool(new_trees),"CONTROL_PYTHON_COVERAGE")
    if scope[0]==221:
        for ref in (meta["base"],meta["head"]):
            need(git_bytes(root,"ls-tree",ref,"--",APP103_VOD_HELPER).startswith(b"100644 blob "),"CONTROL_REGULAR_BLOB")
            helper=git_bytes(root,"show",ref+":"+APP103_VOD_HELPER)
            need(blob_id(helper)==APP103_VOD_BLOBS[APP103_VOD_HELPER],"CONTROL_FROZEN_BLOB")
            compile(helper,"<app103-vod-browser-only>","exec")
        need((root/APP103_VOD_HELPER).read_bytes()==helper,"CONTROL_FROZEN_BLOB")
    else:
        compile(data[APP103_VOD_HELPER][1],"<app103-vod-control>","exec")
    print("APP103_VOD_CONTROL_SURFACE=PASS",flush=True)
    s01_static(root,gov,env,meta,"S01-C03")


def app101_profile(pr):
    """Historical control exceptions stay exact. Other PRs get only locator maintenance."""
    need(type(pr) is int and pr > 0, "CONTROL_PROFILE")
    return APP101_PROFILES.get(pr, {APP101_FLOW: "modified", APP101_MOBILE: "modified"})


def check_app101_locators(old, new):
    """Compare the entire helper, masking only literal VF locators in browser tests."""
    def shape(raw):
        tree = ast.parse(raw)
        selectors = []
        for fn in tree.body:
            if not isinstance(fn, ast.FunctionDef) or fn.name not in {"check_browser", "provider_browser"}:
                continue
            for call in ast.walk(fn):
                if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                        and call.func.attr == "locator" and isinstance(call.func.value, ast.Name)
                        and call.func.value.id == "page" and len(call.args) == 1 and not call.keywords):
                    continue
                arg = call.args[0]
                if not (isinstance(arg, ast.Constant) and isinstance(arg.value, str)):
                    continue
                match = re.fullmatch(r"(\.vf-|\[data-vf-)([a-z0-9-]{1,100})(\]?)(:visible)?", arg.value)
                if match and (match[1] == "[data-vf-") == (match[3] == "]"):
                    selectors.append(arg.value)
                    # A tuple-valued Constant cannot collide with any parsed literal.
                    arg.value = (match[1], match[4])
        return ast.dump(tree), selectors

    before, old_selectors = shape(old)
    after, new_selectors = shape(new)
    need(before == after and old_selectors != new_selectors, "CONTROL_LOCATOR_SCOPE")


def app101_review_marker(meta, blobs, project="APP101"):
    return ("VF-" + project + "-CONTROL-SOURCE-REVIEW-V1 BASE=" + meta["base"] +
            " SOURCE=" + meta["head"] + " TREE=" + meta["tree"] +
            " BLOBS=" + ",".join(p + ":" + blobs[p] for p in sorted(blobs)))


def app101_reviewed_blobs(api, meta):
    blobs=reviewed_files(api, meta, APP101_REPO, app101_profile(meta["pr"]), "APP101")
    if meta["pr"]==457:
        app101_embed_receipt_identity(meta,blobs)
    if meta["pr"]==458:
        app101_reconciled_identity(meta,blobs)
    if meta["pr"] in (459,460):
        app101_static_resume_identity(meta,blobs)
    if meta["pr"]==464:
        app101_measure_identity(meta,blobs)
    if meta["pr"] in (465,466,467,468,469,470,471,472):
        app101_install_readback_identity(meta,blobs)
    return blobs


def reviewed_files(api, meta, repo, expected, project):
    need(set(meta["paths"]) == set(expected), "CONTROL_DIFF")
    root = "/repos/llhzx2018/" + repo + "/pulls/" + str(meta["pr"])
    files = meta.get("verified_files")
    need(isinstance(files, list) and len(files) == len(expected) and
         {f.get("filename") for f in files} == set(expected) and
         all(f.get("status") == expected[f["filename"]] and
             re.fullmatch(r"[0-9a-f]{40}", f.get("sha") or "") for f in files),
         "CONTROL_DIFF")
    blobs = {f["filename"]: f["sha"] for f in files}
    marker = app101_review_marker(meta, blobs, project)
    reviews = api("GET", root + "/reviews?per_page=100")
    need(isinstance(reviews, list) and len(reviews) < 100, "CONTROL_REVIEW_INVENTORY")
    matches = [r for r in reviews if r.get("state") == "COMMENTED" and
               r.get("commit_id") == meta["head"] and
               r.get("user", {}).get("id") == OID and
               r.get("user", {}).get("login") == OWNER and
               r.get("author_association") == "OWNER" and r.get("submitted_at") and
               isinstance(r.get("body"), str) and r["body"].splitlines()[:1] == [marker]]
    need(len(matches) == 1, "CONTROL_SOURCE_REVIEW")
    return blobs


def app101_surface(old, new, pr):
    """Parse only; preserve all jobs, triggers, permissions, checkout and cleanup."""
    import copy
    import yaml
    successor = pr not in APP101_PROFILES
    before, after = yaml.safe_load(old), yaml.safe_load(new)
    need(set(before["jobs"]) == set(after["jobs"]) == {"native", "static-source-contract"}
         and before["permissions"] == after["permissions"] == {"contents": "read"},
         "CONTROL_READ_ONLY")
    expected, candidate = copy.deepcopy(before), copy.deepcopy(after)
    prior, current = expected["jobs"]["native"], candidate["jobs"]["native"]
    need(prior["runs-on"] == current["runs-on"] == ["vf-s01-c01"] and
         prior["timeout-minutes"] == current["timeout-minutes"] == 90 and
         prior["permissions"] == current["permissions"] == {"contents":"read","pull-requests":"read"}
         and not current.get("environment"), "CONTROL_RUNNER")
    suffix = "endsWith(github.event.comment.body, ' TEST=app101-mobile-theme-browser')))"
    extension = suffix[:-1] + " || (github.event.issue.number == 378 && endsWith(github.event.comment.body, ' TEST=app101-static-search-browser')))"
    normalize = lambda x: " ".join(x.split())
    if pr == 421:
        need(prior["if"].count(suffix) == 1 and
             normalize(current["if"]) == normalize(prior["if"].replace(suffix, extension)),
             "CONTROL_OWNER_GATE")
        current["if"] = prior["if"]
    steps, next_steps = prior["steps"], current["steps"]
    if pr==429:
        need(len(steps)==len(next_steps)==6,"CONTROL_PHASES")
        old_run,new_run=steps[4]["run"],next_steps[4]["run"]
        replacements=(
            ("254c4bc4f8eac3dc3b18f6a2cd9bbb46d9dac9f8","ff332ce816d4df9ea3fd91b207da5c761db703d1"),
            ("and re.fullmatch(rb\"ValueError: PROVIDER_[A-Z_]+\",line) and line[12:].decode(\"ascii\") in allowed]","and (line[12:].decode(\"ascii\",errors=\"replace\") in allowed or re.fullmatch(rb\"ValueError: PROVIDER_BROWSER_RUNTIME_N[01]_H[01]_P[01]_J[01]_NET_(?:NONE|METHOD|ORIGIN|FAVICON|ROUTE|DEMO|JS|CSS|OTHER)_HTTP_(?:NONE|FAVICON|ROUTE|DEMO|JS|CSS|OTHER)_ERR_(?:NONE|TYPEERROR|REFERENCEERROR|SYNTAXERROR|RANGEERROR|OTHER)\",line))]"),
            ("368<=sites[-1]<=426","368<=sites[-1]<=457"),
        )
        for old_text,new_text in replacements:
            need(old_run.count(old_text)==1,"CONTROL_RUNTIME_ASSERTION_SCOPE")
            old_run=old_run.replace(old_text,new_text)
        need(old_run==new_run,"CONTROL_RUNTIME_ASSERTION_SCOPE")
        next_steps[4]["run"]=steps[4]["run"]
        need(expected==candidate,"CONTROL_PRESERVE_EXISTING")
        return before,after
    if pr==428:
        need(len(steps)==len(next_steps)==6,"CONTROL_PHASES")
        old_run,new_run=steps[4]["run"],next_steps[4]["run"]
        replacements=(
            ("9745bdcc99a3b6e46098386cbf7d574569f58e0c","254c4bc4f8eac3dc3b18f6a2cd9bbb46d9dac9f8"),
            ('for tool in ("player","checker","embed") for width in (390,768,1440)]',
             'for tool in (("embed",) if mode=="provider-live" else ("player","checker","embed")) for width in (390,768,1440)]'),
            ("331<=sites[-1]<=379","368<=sites[-1]<=426"),
        )
        for old_text,new_text in replacements:
            need(old_run.count(old_text)==1,"CONTROL_EMBED_FIXTURE_SCOPE")
            old_run=old_run.replace(old_text,new_text)
        need(old_run==new_run,"CONTROL_EMBED_FIXTURE_SCOPE")
        next_steps[4]["run"]=steps[4]["run"]
        need(expected==candidate,"CONTROL_PRESERVE_EXISTING")
        return before,after
    if pr==427:
        need(len(steps)==len(next_steps)==6,"CONTROL_PHASES")
        old_run,new_run=steps[4]["run"],next_steps[4]["run"]
        start='        if name in ("app101-provider-live","app101-provider-static") and not result.ok:\n'
        end='        need(result.ok,"PHASE_"+name)\n        return result\n'
        need(isinstance(old_run,str) and isinstance(new_run,str) and
             old_run.count(end)==1 and new_run.count(end)==1 and
             old_run.count(start)==0 and new_run.count(start)==1,
             "CONTROL_BROWSER_RECEIPT_SCOPE")
        first=new_run.index(start); last=new_run.index(end)
        need(first<last and new_run[:first]+new_run[last:]==old_run,
             "CONTROL_BROWSER_RECEIPT_SCOPE")
        next_steps[4]["run"]=old_run
        need(expected==candidate,"CONTROL_PRESERVE_EXISTING")
        return before,after
    if pr==426 or successor:
        need(len(steps)==len(next_steps)==6,"CONTROL_PHASES")
        pattern=r'(need\(rev\(root,main\+":tests/app101-mobile-theme-browser\.py"\)=="\s*)[0-9a-f]{40}("\s*,\s*"MOBILE_TEST_IDENTITY"\))'
        def normalized(step):
            need(isinstance(step.get("run"),str) and len(re.findall(pattern,step["run"]))==1,"CONTROL_MOBILE_HELPER_PIN")
            return re.sub(pattern,lambda m:m[1]+"PIN"+m[2],step["run"])
        need(normalized(steps[4])==normalized(next_steps[4]),"CONTROL_MOBILE_HELPER_PIN")
        next_steps[4]["run"]=steps[4]["run"]
        need(expected==candidate,"CONTROL_PRESERVE_EXISTING")
        return before,after
    if pr in (424,425):
        need(len(steps)==len(next_steps)==6 and
             steps[3]["name"]=="Read exact issued APP103 dependency with existing private read capability" and
             isinstance(next_steps[3].get("run"),str),"CONTROL_PHASES")
        next_steps[3]["run"]=steps[3]["run"]
        need(expected==candidate,"CONTROL_PRESERVE_EXISTING")
        return before,after
    if pr == 423:
        need(len(next_steps)==6,"CONTROL_PHASES")
        reader=next_steps.pop(3)
        need(set(reader)=={"name","if","env","working-directory","shell","run"} and
             reader["name"]=="Read exact issued APP103 dependency with existing private read capability" and
             reader["if"]=="steps.admit.outputs.profile == 'app101-mobile-theme-browser'" and
             reader["env"]=={"GH_TOKEN":"$"+"{{ secrets.VF_PRIVATE_READ_TOKEN }}"} and
             reader["working-directory"]=="vf-app101-native-"+"$"+"{{ github.run_id }}" and
             reader["shell"]=="bash" and isinstance(reader["run"],str),"CONTROL_RUNTIME_INPUTS")
    need(len(steps) == len(next_steps) == 5 and steps[0].get("id") == "admit" and
         steps[0].get("env") == {"GH_TOKEN": "$"+"{{ github.token }}"} and
         steps[-1].get("if") == "always() && steps.admit.outputs.admitted == 'yes'" and
         "APP101_NATIVE_CLEANUP=PASS" in steps[-1]["run"], "CONTROL_PHASES")
    for index in ((0,3) if pr in (421,422,423) else (3,)):
        need(isinstance(next_steps[index].get("run"), str) and
             next_steps[index].get("shell") == "bash", "CONTROL_PHASES")
        next_steps[index]["run"] = steps[index]["run"]
    need(expected == candidate, "CONTROL_PRESERVE_EXISTING")
    return before, after


def app101_review(root, gov, env, meta, git_bytes):
    if meta["pr"]==457:
        return app101_embed_receipt_review(root,gov,env,meta,git_bytes)
    if meta["pr"]==458:
        return app101_reconciled_review(root,gov,env,meta,git_bytes)
    if meta["pr"] in (459,460):
        return app101_static_resume_review(root,gov,env,meta,git_bytes)
    if meta["pr"]==464:
        return app101_measure_review(root,gov,env,meta,git_bytes)
    if meta["pr"] in (465,466,467,468,469,470,471,472):
        return app101_install_readback_review(root,gov,env,meta,git_bytes)
    blobs = meta.get("reviewed_blobs")
    expected = app101_profile(meta["pr"])
    successor = meta["pr"] not in APP101_PROFILES
    need(isinstance(blobs, dict) and
         set(blobs) == set(expected), "CONTROL_SOURCE_REVIEW")
    def checked(path):
        raw = (root / path).read_bytes()
        need(hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
             == blobs[path], "CONTROL_FROZEN_BLOB")
        return raw
    base = meta["base"]
    old_flow = git_bytes(root, "show", base + ":" + APP101_FLOW)
    before, after = app101_surface(old_flow, checked(APP101_FLOW), meta["pr"])
    old_trees = syntax_blocks(before["jobs"]["native"], root, env)
    new_trees = syntax_blocks(after["jobs"]["native"], root, env)
    count = (3,3) if successor or meta["pr"] in (424,425,426,427,428,429) else (2,3 if meta["pr"]==423 else 2)
    need((len(old_trees),len(new_trees))==count,"CONTROL_PYTHON_COVERAGE")
    if meta["pr"]==424:
        # Only fixed stage labels, stdlib error types and the error handler
        # may differ. Preserve every successful-path assertion and GET.
        dump=lambda nodes: [ast.dump(node) for node in nodes]
        need(dump([old_trees[0],old_trees[2]])==dump([new_trees[0],new_trees[2]]),
             "CONTROL_PRESERVE_EXISTING")
        old_body,new_body=old_trees[1].body,new_trees[1].body
        stages=("WORK_SCOPE","READER_IDENTITY","READER_IMPORT","ISOLATED_HOME",
                "REPOSITORY_READ","RELEASE_READ","ASSET_READ","ASSET_INTEGRITY","ASSET_LOCAL_READBACK")
        def is_stage(n):
            return isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name) and n.targets[0].id=="stage"
        def label(n):
            need(isinstance(n.value,ast.Constant) and n.value.value in stages,"CONTROL_STAGE_LABEL")
            return n.value.value
        filtered=[n for n in new_body if not is_stage(n)]
        need(len(old_body)==len(filtered)==4 and
             isinstance(old_body[-1],ast.Try) and isinstance(filtered[-1],ast.Try),
             "CONTROL_DIAGNOSTIC_SCOPE")
        need(isinstance(old_body[0],ast.Import) and isinstance(filtered[0],ast.Import) and
             {(x.name,x.asname) for x in filtered[0].names}==
             {(x.name,x.asname) for x in old_body[0].names}|{("json",None),("re",None)} and
             dump(old_body[1:3])==dump(filtered[1:3]),"CONTROL_DIAGNOSTIC_SCOPE")
        a,b=old_body[-1],filtered[-1]
        need(tuple(label(n) for n in new_body if is_stage(n))+
             tuple(label(n) for n in b.body if is_stage(n))==stages and
             dump(a.body)==dump([n for n in b.body if not is_stage(n)]) and
             dump(a.orelse)==dump(b.orelse) and dump(a.finalbody)==dump(b.finalbody) and
             len(a.handlers)==len(b.handlers)==1 and
             ast.dump(a.handlers[0].type)==ast.dump(b.handlers[0].type) and
             a.handlers[0].name==b.handlers[0].name,"CONTROL_DIAGNOSTIC_SCOPE")
        # The exact private review binds the fixed exception classifier.
        # Do not execute the candidate code, or add any runtime credentials.
    if meta["pr"]==425:
        # The old CLI failed before any HTTP response. This reviewed successor
        # selects the same native GET capability without the unavailable CLI.
        # Keep exact successful-path scope and original asset assertions.
        import copy
        dump=lambda nodes: [ast.dump(node) for node in nodes]
        need(dump([old_trees[0],old_trees[2]])==dump([new_trees[0],new_trees[2]]),
             "CONTROL_PRESERVE_EXISTING")
        old_body,new_body=old_trees[1].body,new_trees[1].body
        extra=[node for node in new_body if isinstance(node,ast.Import) and
               {x.name for x in node.names}=={"urllib.error","urllib.parse","urllib.request"} and
               all(x.asname is None for x in node.names)]
        rest=[node for node in new_body if node not in extra]
        need(len(extra)==1 and len(rest)==len(old_body) and
             dump(rest[:-1])==dump(old_body[:-1]) and
             isinstance(rest[-1],ast.Try) and isinstance(old_body[-1],ast.Try),
             "CONTROL_NATIVE_READ_SCOPE")
        a,b=old_body[-1],copy.deepcopy(rest[-1])
        classes=[node for node in b.body if isinstance(node,ast.ClassDef)]
        need(len(classes)==1 and classes[0].name=="NativeReadOnly" and
             dump(classes[0].bases)==dump([ast.Name(id="ReadOnly",ctx=ast.Load())]) and
             not classes[0].keywords and not classes[0].decorator_list and
             len(classes[0].body)==1 and isinstance(classes[0].body[0],ast.FunctionDef) and
             classes[0].body[0].name=="call","CONTROL_NATIVE_READ_SCOPE")
        b.body.remove(classes[0])
        imports=[node for node in b.body if isinstance(node,ast.ImportFrom) and
                 node.module=="scripts.shared_private_publisher"]
        need(len(imports)==1 and {(x.name,x.asname) for x in imports[0].names}==
             {(name,None) for name in ("ReadOnly","get","NoRedirect","api_denial_receipt","load")},
             "CONTROL_NATIVE_READ_SCOPE")
        imports[0].names=[ast.alias(name="ReadOnly"),ast.alias(name="get")]
        constructors=[node for node in b.body if isinstance(node,ast.Assign) and
                      len(node.targets)==1 and isinstance(node.targets[0],ast.Name) and
                      node.targets[0].id=="api"]
        need(len(constructors)==1 and isinstance(constructors[0].value,ast.Call) and
             isinstance(constructors[0].value.func,ast.Name) and
             constructors[0].value.func.id=="NativeReadOnly" and
             not constructors[0].value.args and not constructors[0].value.keywords,
             "CONTROL_NATIVE_READ_SCOPE")
        constructors[0].value.func.id="ReadOnly"
        need(dump(a.body)==dump(b.body) and dump(a.orelse)==dump(b.orelse) and
             dump(a.finalbody)==dump(b.finalbody) and len(a.handlers)==len(b.handlers)==1 and
             ast.dump(a.handlers[0].type)==ast.dump(b.handlers[0].type) and
             a.handlers[0].name==b.handlers[0].name,"CONTROL_NATIVE_READ_SCOPE")
        # The independently authenticated private review binds the exact
        # transport, bounded single storage redirect and error handling.
    if meta["pr"]==426 or successor:
        # Bind the one changed helper pin to the exact reviewed private blob.
        # Preserve all other workflow bytes and all other test functions.
        old_helper=git_bytes(root,"show",base+":"+APP101_MOBILE)
        old_blob=hashlib.sha1(b"blob "+str(len(old_helper)).encode()+b"\0"+old_helper).hexdigest().encode()
        need(old_flow.count(old_blob)==1 and
             checked(APP101_FLOW)==old_flow.replace(old_blob,blobs[APP101_MOBILE].encode()),
             "CONTROL_MOBILE_HELPER_PIN")
        if successor:
            check_app101_locators(old_helper, checked(APP101_MOBILE))
    if meta["pr"]==426:
        old=ast.parse(old_helper); new=ast.parse(checked(APP101_MOBILE))
        def provider(tree):
            nodes=[x for x in tree.body if isinstance(x,ast.FunctionDef) and x.name=="run_provider"]
            need(len(nodes)==1,"CONTROL_PROVIDER_FIXTURE")
            return nodes[0]
        def dump(nodes): return [ast.dump(x) for x in nodes]
        a,b=provider(old),provider(new)
        need(dump([x for x in old.body if x is not a])==dump([x for x in new.body if x is not b]) and
             ast.dump(a.args)==ast.dump(b.args),"CONTROL_PROVIDER_FIXTURE")
        def code_index(fn):
            rows=[i for i,x in enumerate(fn.body) if isinstance(x,ast.Assign) and
                  len(x.targets)==1 and isinstance(x.targets[0],ast.Name) and x.targets[0].id=="code"]
            need(bool(rows),"CONTROL_PROVIDER_FIXTURE")
            return rows[0]
        i,j=code_index(a),code_index(b)
        need(dump(a.body[:i])==dump(b.body[:j]) and
             dump(a.body[i+3:])==dump(b.body[j+6:]),"CONTROL_PROVIDER_FIXTURE")
    if meta["pr"]==427:
        # Exact source-reviewed receipt only. Do not generalize the new scope
        # to arbitrary failure handlers or execute candidate code.
        need((base,meta["head"],meta["tree"],blobs[APP101_FLOW])==
             ("0595c1d746d39847a3b2a64f656a0bc415659565",
              "ac262b4f4c2d02d190a715e40519ff826cf0e11a",
              "365fd5093d66b25ca6afcb525eac49b89a699189",
              "0ca9b4d359a69b28ef9f3591bbf6aec176c92045"),
             "CONTROL_BROWSER_RECEIPT_IDENTITY")
        need(ast.dump(old_trees[0])==ast.dump(new_trees[0]) and
             ast.dump(old_trees[1])==ast.dump(new_trees[1]),"CONTROL_PRESERVE_EXISTING")
    if meta["pr"]==428:
        # Bind only the reviewed helper and workflow, keep admission and
        # original asset transport byte-equivalent. Parse the helper only.
        need((base,meta["head"],meta["tree"],blobs[APP101_FLOW],blobs[APP101_MOBILE])==
             ("458e7cd84a91915053cd70566ba869038ffb4ab9",
              "911583d0b2de5b77299c2d064958ee56eeb41ada",
              "c33c5549bc619fc41c37995bde93e12106197d51",
              "3814b5674ddb1adc53294148c0da75ec5acc08bb",
              "254c4bc4f8eac3dc3b18f6a2cd9bbb46d9dac9f8"),
             "CONTROL_EMBED_FIXTURE_IDENTITY")
        need(ast.dump(old_trees[0])==ast.dump(new_trees[0]) and
             ast.dump(old_trees[1])==ast.dump(new_trees[1]),"CONTROL_PRESERVE_EXISTING")
        old_helper=ast.parse(git_bytes(root,"show",base+":"+APP101_MOBILE))
        new_helper=ast.parse(checked(APP101_MOBILE))
        changed={"provider_page","provider_capture","provider_request_allowed","provider_browser","run_provider"}
        extra={"provider_embed_request"}
        old_funcs={f.name:ast.dump(f) for f in old_helper.body if isinstance(f,ast.FunctionDef)}
        new_funcs={f.name:ast.dump(f) for f in new_helper.body if isinstance(f,ast.FunctionDef)}
        need(set(new_funcs)==set(old_funcs)|extra and all(old_funcs[k]==new_funcs[k] for k in old_funcs if k not in changed),
             "CONTROL_EMBED_FIXTURE_SCOPE")
    if meta["pr"]==429:
        need((base,meta["head"],meta["tree"],blobs[APP101_FLOW],blobs[APP101_MOBILE])==
             ("a63fc00d15a5322577b7ff92b89ccfb726dbdca7",
              "4c0df08b197075bc63d9a28e6bef7979f35d617b",
              "11d65d2910ba29b3aeb756551da8ddfcf05db6d7",
              "9d97974e61969d98fd91c3685e941f01270ce73f",
              "ff332ce816d4df9ea3fd91b207da5c761db703d1"),
             "CONTROL_RUNTIME_ASSERTION_IDENTITY")
        need(ast.dump(old_trees[0])==ast.dump(new_trees[0]) and
             ast.dump(old_trees[1])==ast.dump(new_trees[1]),"CONTROL_PRESERVE_EXISTING")
        a=ast.parse(git_bytes(root,"show",base+":"+APP101_MOBILE))
        b=ast.parse(checked(APP101_MOBILE))
        def outside_browser(tree):
            return [ast.dump(node) for node in tree.body
                    if not (isinstance(node,ast.FunctionDef) and node.name=="provider_browser")]
        need(outside_browser(a)==outside_browser(b),"CONTROL_RUNTIME_ASSERTION_SCOPE")
    if successor or meta["pr"] in (423,424,425,426,427,428,429):
        tree=new_trees[1]
        # Only the fixed reviewed public ReadOnly transport may read the
        # dependency. The private review binds every actual byte and exact
        # issued asset; never put that private content in Public evidence.
        imports=[n for n in ast.walk(tree) if isinstance(n,ast.ImportFrom) and n.module=="scripts.shared_private_publisher"]
        names={"ReadOnly","get"}|({"NoRedirect","api_denial_receipt","load"} if successor or meta["pr"] in (425,426,427,428,429) else set())
        need(len(imports)==1 and {n.name for n in imports[0].names}==names,"CONTROL_RUNTIME_INPUTS")
        calls=[n for n in ast.walk(tree) if isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id=="get"]
        def literal(v): return v.value if isinstance(v,ast.Constant) and isinstance(v.value,str) else ""
        def shape(n):
            return (len(n.args),literal(n.args[2]) if len(n.args)==3 else "",
                    [(k.arg,k.value.value if isinstance(k.value,ast.Constant) else None) for k in n.keywords])
        shapes=[shape(n) for n in calls]
        need(len(shapes)==3 and (2,"",[]) in shapes and
             sum(n==3 and re.fullmatch(r"/releases/[1-9][0-9]*",p) is not None and not kw for n,p,kw in shapes)==1 and
             sum(n==3 and re.fullmatch(r"/releases/assets/[1-9][0-9]*",p) is not None and kw==[("binary",True)] for n,p,kw in shapes)==1,
             "CONTROL_READ_ONLY")
        need(not any(isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr in {"upload","call"} for n in ast.walk(tree)),"CONTROL_READ_ONLY")
    def lock(trees):
        found = [ast.dump(f) for tree in trees for f in tree.body
                 if isinstance(f, ast.FunctionDef) and f.name == "heavy_lock"]
        need(len(found) == 1, "CONTROL_LOCK_FUNCTIONS")
        return found[0]
    need(lock(old_trees) == lock(new_trees), "CONTROL_LOCK_BOUNDARY")
    # Scope is independently byte-bound by private Owner review. Only parse
    # changed helpers, never import or execute them on this review runner.
    for path in expected:
        if path != APP101_FLOW:
            compile(checked(path), "<control-helper>", "exec")
    print("APP101_CONTROL_SURFACE=PASS", flush=True)
    s01_static(root, gov, env, meta, "S01-C01")


def s01_static(root, gov, env, meta, component):
    from shared_test_execution import run_trusted_phase
    base = meta["base"]
    # Existing owning checks remain byte-identical by full Git inventory.
    # Reuse fixed architecture and static source commands; no candidate
    # workflow execution, product installation, new dependencies or credentials.
    env = dict(env, PYTHONDONTWRITEBYTECODE="1", CI="true")
    phases = [
        ("gov-contract", ["python3", "-B", ".github/checks/check_gov_doc_ci.py",
          "--project-root", ".", "--gov-root", str(gov), "--project-id", component,
          "--profile", "wordpress_static", "--workflow", APP101_FLOW, "--require-git"]),
        ("actual-git-architecture", ["python3", "-B", ".github/checks/architecture_gate.py",
          "--manifest", ".github/checks/code_architecture.json", "--gov-root", str(gov),
          "--git-root", ".", "--base-sha", base, "--head-sha", meta["head"]]),
        ("static-source", ["python3", "-B", "scripts/check_s01_static_modernization.py",
          "--phase", "auto"]),
    ]
    if meta.get("routing"):
        phases.insert(0, ("architecture-fixtures", [
            "python3", "-B", "-m", "unittest", "discover", "-s", ".github/checks",
            "-p", "test_architecture_gate.py", "-q"]))
    label = "APP10" + component[-1]
    for phase, argv in phases:
        result = run_trusted_phase(argv, cwd=root, env=env, phase=label.lower()+"-"+phase, timeout=90)
        need(result.ok, "CONTROL_" + label + "_PHASE")
        print(label + "_" + phase.upper().replace("-", "_") + "=PASS", flush=True)


def metadata(api, repo, source, tree):
    meta = _review_metadata(api, repo, source, tree)
    meta.pop("verified_files", None)
    return meta


ROUTING = {"AGENTS.md", "VF_PROJECT.json", "docs/authority/CURRENT.md"}
S01 = {
    APP101_REPO: (APP101_ID, "S01-C01", APP101_FLOW, "previous,commit"),
    APP102_REPO: (APP102_ID, "S01-C02", APP102_FLOW, "source,main"),
    "app-wp-m3u8": (1332775875, "S01-C03", APP101_FLOW, "base,main"),
}


def product_delta(git, root, before, after, changes):
    """Exclude only modifications of existing non-runtime routing documents."""
    routing = {"AGENTS.md", "VF_PROJECT.json", "docs/authority/CURRENT.md"}
    return [(s, p) for s, p in changes if not (
        s == "M" and p in routing and all(
            git(root, "ls-tree", ref, "--", p).startswith(b"100644 blob ")
            for ref in (before, after)))]


def routing_flow(old, new, args):
    """Only the canonical metadata filter on the existing main-drift diff."""
    original = "diff(" + args + ")"
    guarded = "product_delta(git,root," + args + "," + original + ")"
    match = re.search(r"(?m)^( +)def product_delta\(", new)
    need(match and new.count(guarded) == old.count(original) == 1, "CONTROL_DRIFT_SCOPE")
    helper = textwrap.indent(inspect.getsource(product_delta), match[1])
    need(new.count(helper) == 1 and new.index(helper) < new.index(guarded)
         and new.replace(helper, "").replace(guarded, original) == old,
         "CONTROL_DRIFT_SCOPE")


def routing_review(root, gov, env, meta, git_bytes):
    import yaml
    _, component, flow, args = S01[meta["repo"]]
    for path, blob in meta["reviewed_blobs"].items():
        raw = (root / path).read_bytes()
        need(hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == blob,
             "CONTROL_FROZEN_BLOB")
        if path == flow:
            routing_flow(git_bytes(root, "show", meta["base"]+":"+flow).decode(), raw.decode(), args)
            syntax_blocks(yaml.safe_load(raw)["jobs"]["native"], root, env)
    project = json.loads((root/"VF_PROJECT.json").read_text())
    need(project.get("component_id") == component and project.get("repository") == "llhzx2018/"+meta["repo"]
         and project.get("working_branch") == "main"
         and all(project.get(k, "main") == "main" for k in ("integration_branch", "current_working_branch")),
         "CONTROL_ROUTING")
    print("S01_ROUTING_SURFACE=PASS", flush=True)
    s01_static(root, gov, env, meta, component)


UPDATES = "system-updates"
# Only these independently audited, stdlib-only test inputs may execute.
# Never import modules from the transient PR checkout.
MANIFEST_PROGRAMS = {
    "scripts/check_manifest_contract.py": "133665836ce451ff8e354b6ea70882ea379ce3287101b4ce0b6d0a8780142e83",
    "scripts/test_manifest_identity_contract.py": "bc4e54d0383c2a9b5901c0863e5d2f1f5074301c2b8b8fbcbbeb49f688ab16ea",
}


def manifest_review(root, env):
    with tempfile.TemporaryDirectory(dir=env["TMPDIR"]) as tmp:
        work = Path(tmp)
        for group in ("scripts", "schemas", "projects"):
            (work / group).mkdir()
        for path, digest in MANIFEST_PROGRAMS.items():
            raw = (root / path).read_bytes()
            need(hashlib.sha256(raw).hexdigest() == digest, "CONTROL_FROZEN_BLOB")
            (work / path).write_bytes(raw)
        for group in ("schemas", "projects"):
            for path in (root / group).glob("*.json"):
                need(path.is_file() and not path.is_symlink(), "CONTROL_REGULAR_BLOB")
                (work / group / path.name).write_bytes(path.read_bytes())
        def run(name):
            result = subprocess.run(["python3", "-B", "-E", "-s", "scripts/" + name],
                                    cwd=work, env=env, capture_output=True, timeout=45)
            need(result.returncode == 0, "CONTROL_MANIFEST")
            return result.stdout
        audit = json.loads(run("check_manifest_contract.py"))
        need(audit["status"] == "PASS" and audit["manifest_count"] > 0 and
             audit["manifest_count"] == len(list((work/"projects").glob("*.json"))) and
             b"PERMANENT_SCHEMA_MODE_REGRESSION=PASS" in run("test_manifest_identity_contract.py"),
             "CONTROL_MANIFEST")
        print("MANIFEST_INVENTORY_AND_IDENTITY=PASS", flush=True)


def channel_path(component):
    return f"tests/app10{component[-1]}-issued-channel-inputs.py"


def execution_scope(repo, paths):
    if repo == UPDATES:
        return paths == set(MANIFEST_PROGRAMS)
    _, component, flow, _ = S01[repo]
    return paths in ({APP101_FLOW}, {APP101_FLOW, flow}) or (
        repo == APP102_REPO and paths == {APP102_FLOW}) or (
        repo != APP101_REPO and paths == {channel_path(component)})


def app101_maintenance_surface(old, new, live_base):
    """Compare a bounded, independently reviewed maintenance cohort with trusted main.

    Only the fixed admission/dispatch adapter and its literal cohort records may
    differ. No candidate code, commands, review assertions or configuration are
    executed here. A later native request still needs its own exact admission.
    """
    code = "CONTROL_APP101_MAINTENANCE_SCOPE"
    def guard(ok):
        need(ok, code)
    def one(text, before, after):
        guard(text.count(before) == 1)
        return text.replace(before, after, 1)
    def normalize(raw):
        text = raw.decode("utf-8")
        def table(indent):
            pattern = rf"(?m)^ {{{indent}}}maintenance=(\{{\n(?:[^\n]+\n){{1,32}}? {{{indent}}}\}})\n"
            matches = list(re.finditer(pattern, text))
            guard(len(matches) == 1)
            match = matches[0]
            node = ast.parse(match[1], mode="eval").body
            guard(isinstance(node, ast.Dict) and len(node.keys) == len(node.values))
            keys = [ast.literal_eval(k) for k in node.keys]
            guard(all(type(k) in (int, str) for k in keys) and len(set(keys)) == len(keys))
            return match[0], ast.literal_eval(node)
        atext, admitted = table(10)
        rtext, runtime = table(14)
        sha = lambda x: isinstance(x, str) and re.fullmatch(r"[0-9a-f]{40}", x) is not None
        guard(0 < len(admitted) == len(runtime) <= 32)
        search_ids = []
        scopes = {
            "app101-native-install": ("src/inc/theme-", "src/inc/modules/", "src/template-parts/",
                "src/assets/css/public/", "src/assets/js/modules/", "tests/"),
            "app101-static-search-browser": ("frontend/", "src/assets/js/modules/", "tests/"),
        }
        templates = {"src/" + p + ".php" for p in
                     ("header", "footer", "front-page", "archive", "search", "single", "page", "index")}
        for number, row in admitted.items():
            guard(type(number) is int and number > 0 and number not in {378, 381, 385, *APP101_PROFILES})
            guard(type(row) is tuple and len(row) == 3)
            source, tree, profile = row
            guard(sha(source) and sha(tree) and source != tree and profile in scopes)
            record = runtime.get(source)
            guard(type(record) is tuple and len(record) == 3 and record[:2] == (tree, profile))
            paths = record[2]
            guard(type(paths) is list and 1 <= len(paths) <= 64 and all(type(p) is str for p in paths))
            guard(len(set(paths)) == len(paths))
            # Ordinary render/test files only; no executable control/authority,
            # dependency, credential or updater path in this maintenance cohort.
            guard(all(re.fullmatch(r"[A-Za-z0-9_-]+(?:/[A-Za-z0-9_.-]+)+\.(?:php|ts|js|cjs|css|py)", p)
                      and not any(part in (".", "..") or part.startswith(".") for part in p.split("/"))
                      and (p.startswith(scopes[profile]) or
                           (profile == "app101-native-install" and p in templates))
                      and not re.search(r"(?:^|[/_-])(?:update|updater|security|auth|credential|secret|publisher|release|production|install|restore|backup)(?:[/_.-]|$)", p, re.I)
                      for p in paths))
            guard(any(p.startswith("tests/") for p in paths) and any(not p.startswith("tests/") for p in paths))
            if profile == "app101-static-search-browser":
                search_ids.append(number)
        guard(set(runtime) == {row[0] for row in admitted.values()})
        # Do not normalize comments, extra shell lines or YAML out of the literal
        # record. The exact one-line-per-row representation is itself a guard.
        def compact(value):
            return json.dumps(value, ensure_ascii=True, separators=(",", ":"))
        want_a = "          maintenance={\n" + "".join(
            f'              {number}:({compact(source)},{compact(tree)},{compact(profile)}),\n'
            for number, (source, tree, profile) in admitted.items()) + "          }\n"
        want_r = "              maintenance={\n" + "".join(
            f'                  {compact(source)}:({compact(tree)},{compact(profile)},{compact(paths)}),\n'
            for source, (tree, profile, paths) in runtime.items()) + "              }\n"
        guard(atext == want_a and rtext == want_r)
        guard(len({row[1] for row in admitted.values()}) == len(admitted))
        # Restore only exact, fixed adapter text; unknown edits remain and fail
        # the final byte equality check, including shell and YAML decorations.
        if search_ids:
            numbers = [378] + sorted(search_ids)
            gate = " || ".join(f"github.event.issue.number == {n}" for n in numbers)
            text = one(text, "((" + gate + ") && endsWith(github.event.comment.body, ' TEST=app101-static-search-browser'))",
                       "(github.event.issue.number == 378 && endsWith(github.event.comment.body, ' TEST=app101-static-search-browser'))")
            text = one(text, "number in (" + ",".join(map(str, numbers)) + '),"SEARCH_SCOPE")', 'number==378,"SEARCH_SCOPE")')
        text = one(text,
            "          # Only the three exact Owner product candidates on the current cohort base.\n"
            "          # The older profile rules and historical pins above are not replaced.\n" + atext +
            '          if number in maintenance:\n'
            '              need(maintenance[number]==(source,tree,profile),"FROZEN_CANDIDATE")\n'
            '          else:\n'
            '              need(frozen.get(number)==(source,tree),"FROZEN_CANDIDATE")\n',
            '          need(frozen.get(number)==(source,tree),"FROZEN_CANDIDATE")\n')
        mode = '              search_mode=e["VF_PROFILE"]=="app101-static-search-browser"\n'
        text = one(text, rtext + '              fresh=maintenance.get(source)\n'
            '              need(fresh is None or (tree,e["VF_PROFILE"])==fresh[:2],"MAINTENANCE_IDENTITY")\n' + mode, mode)
        text = one(text, ' or (fresh is not None and fresh[1]=="app101-static-search-browser"),"SEARCH_SCOPE")', ',"SEARCH_SCOPE")')
        cohort = re.findall(r'(?m)^                  need\(base=="([0-9a-f]{40})","FROZEN_BASE"\)$', text)
        guard(len(cohort) == 1)
        cohort = cohort[0]
        prefix = ('              if fresh is not None:\n'
                  '                  # Exact new cohort: no unrelated product changes, no moving-base acceptance.\n'
                  f'                  need(base=="{cohort}","FROZEN_BASE")\n'
                  '                  need(sorted(diff(base,source))==sorted(("M",p) for p in fresh[2]),"MAINTENANCE_SCOPE")\n'
                  f'                  controls=[("M","{APP101_FLOW}")]\n'
                  '                  candidate_trees={commit:record[0] for commit,record in maintenance.items()}\n'
                  '                  verify_main_delta(git,diff,rev,need,root,work,env,base,source,main,base,controls,candidate_trees)\n'
                  '              else:\n')
        guard(text.count(prefix) == 1)
        start = text.index(prefix) + len(prefix)
        # The old baseline guard, historical candidate map and drift verification
        # must be identical after removing the single new branch's indentation.
        end_matches = list(re.finditer(r'(?m)^                  verify_main_delta\([^\n]+\)\n', text[start:]))
        guard(len(end_matches) == 1)
        end = start + end_matches[0].end()
        legacy = text[start:end]
        guard(all(line.startswith(" " * 18) for line in legacy.splitlines()))
        text = one(text, prefix + legacy, "\n".join(line[4:] for line in legacy.splitlines()) + "\n")
        pattern = r'(?m)^( +if source=="[0-9a-f]{40}") or \(fresh is not None and search_mode\):$(?=\n +(?:commands\+=\("node","npm"\)|phase\("app101-node-version",))'
        text, count = re.subn(pattern, r"\1:", text)
        guard(count == 2)
        # A newly admitted search source must run the existing six-case static
        # suite after the unchanged pinned build; it cannot inherit old PASSes.
        prefix = ('                              if fresh is not None:\n'
                  '                                  # New search source must earn its own build and six real\n'
                  '                                  # captured-static browser cases; no historical reuse receipt.\n'
                  '                                  search["run"](wp,private,env,phase,trusted_service,browser_python,root,mobile["ROUTER"])\n'
                  '                                  print("APP101_SEARCH_SOURCE="+source+";TREE="+tree+";BUILD=PASS;SIX_BROWSER_CASES=PASS;STATIC=CAPTURED_SUBSET;WP_HTTP_OFFLINE=PASS;CF_PAGES=NOT_RUN;RELEASE=NOT_RUN",flush=True)\n'
                  '                              else:\n')
        guard(text.count(prefix) == 1)
        start = text.index(prefix) + len(prefix)
        stop = '                              return\n'
        end = text.find(stop, start)
        guard(end > start)
        legacy = text[start:end]
        guard(len(legacy.splitlines()) == 2 and all(l.startswith(" " * 34) for l in legacy.splitlines()))
        text = one(text, prefix + legacy, "\n".join(l[4:] for l in legacy.splitlines()) + "\n")
        # Never re-admit any historical Source/Tree by a new PR number.
        historical = set(re.findall(r"\b[0-9a-f]{40}\b", text))
        guard(all(source not in historical and tree not in historical and source != cohort and tree != cohort
                  for source, tree, _ in admitted.values()))
        return text.encode("utf-8"), cohort
    try:
        baseline, cohort = normalize(new)
        if re.search(rb"(?m)^ {10}maintenance=\{", old):
            previous, previous_base = normalize(old)
            guard(baseline == previous and cohort in (previous_base, live_base))
        else:
            guard(baseline == old and cohort == live_base)
    except (SyntaxError, TypeError, ValueError, KeyError, UnicodeError, RecursionError, OverflowError) as exc:
        raise ValueError(code) from None


# Exact #443 development-evidence consumer review only. No generic writer admission.
APP101_GENERATED_HOLD_IDENTITY = (
    "227e17bc21002e32994ecf74db53aecb52427a25",
    "7130c2f8c74dfd99f8acfc87d52c2c64dcefbdbf",
    "3650c4731f81876ac325bd3f088458ad030b4e45",
)
APP101_GENERATED_HOLD_PRIOR = "40e16965e2996fc25a41cf909c5ff45cabb5a2de"
APP101_GENERATED_HOLD_BLOB = "6061b7faca358b56166306fad7456cc0b25f4b76"


def app101_generated_hold_surface(prior, current, meta):
    """Verify immutable reviewed bytes and privilege separation; never execute them."""
    import yaml
    from copy import deepcopy
    need((meta.get("base"), meta.get("head"), meta.get("tree")) ==
         APP101_GENERATED_HOLD_IDENTITY and meta.get("pr") == 443 and
         meta.get("paths") == [APP101_FLOW] and
         meta.get("reviewed_blobs") == {APP101_FLOW: APP101_GENERATED_HOLD_BLOB} and
         blob_id(prior) == APP101_GENERATED_HOLD_PRIOR and
         blob_id(current) == APP101_GENERATED_HOLD_BLOB,
         "CONTROL_APP101_MAINTENANCE_SCOPE")
    old, new = yaml.safe_load(prior), yaml.safe_load(current)
    need(set(new["jobs"]) == set(old["jobs"]) | {"retained-generated-search"},
         "CONTROL_JOB_SCOPE")
    restored = deepcopy(new)
    writer = restored["jobs"].pop("retained-generated-search")
    native = restored["jobs"]["native"]
    previous = old["jobs"]["native"]
    need(native.pop("outputs", None) ==
         {"generated_receipt": "${{ steps.generated_transport.outputs.receipt }}"} and
         len(native["steps"]) == len(previous["steps"]) and
         previous["steps"][-2].get("uses", "").startswith("actions/upload-artifact@") and
         native["steps"][-2].get("id") == "generated_transport" and
         "uses" not in native["steps"][-2] and
         "env" not in native["steps"][-2],
         "CONTROL_PRESERVE_EXISTING")
    native["steps"][-2] = previous["steps"][-2]
    need(restored == old and previous["permissions"] ==
         {"contents": "read", "pull-requests": "read"},
         "CONTROL_PRESERVE_EXISTING")
    need(writer["needs"] == "native" and writer["runs-on"] == ["vf-s01-c01"] and
         writer["permissions"] == {"contents": "write", "pull-requests": "read", "actions": "read"} and
         writer["timeout-minutes"] == 35 and len(writer["steps"]) == 1 and
         "uses" not in writer["steps"][0] and
         writer["steps"][0].get("env") == {
             "VF_REPO_TOKEN": "${{ github.token }}",
             "VF_GENERATED_RECEIPT": "${{ needs.native.outputs.generated_receipt }}"} and
         "needs.native.result == 'success'" in writer["if"] and
         "github.event.issue.number == 433" in writer["if"] and
         "github.event.repository.private == true" in writer["if"],
         "CONTROL_PRESERVE_EXISTING")
    return new["jobs"]["native"], writer


APP101_NAV_EMOJI_CONTROL = ("947396a5309ee783a8c399063d9b30964096f7a2","a6d6f426878071cce2e9b4ea95a04efc6579a631","90ecaf15169d471bf662901efdac3495bd6338d1")
APP101_NAV_EMOJI_WORKFLOW = "13d86a07c76cd573b56ecb48a3bf6ee71612c08d"
APP101_NAV_EMOJI_REPLACEMENTS = (
    (b"35dc798ed7d093549a4461c242354e08dfe421f7",b"5fe89b3a9c38eae543d9fb22bfcfcbf74cc12184"),
    (b"183a6fe261e51632af89772542cb3e0c7153c80f",b"8a94bed12ee1a28c2eb3de0cc417ab0e74dc475b"),
    (b'["src/inc/theme-navigation-render.php","tests/s01-pr-frontend-navigation-wordpress-smoke.php"]',
     b'["src/inc/theme-navigation-render.php","src/inc/enqueue.php","tests/s01-pr-frontend-navigation-wordpress-smoke.php"]'),
)


def app101_nav_emoji_surface(prior,current,meta):
    need((meta["base"],meta["head"],meta["tree"])==APP101_NAV_EMOJI_CONTROL and
         meta["pr"]==447 and meta["paths"]==[APP101_FLOW] and
         meta["reviewed_blobs"]=={APP101_FLOW:APP101_NAV_EMOJI_WORKFLOW},
         "CONTROL_FROZEN_IDENTITY")
    need(blob_id(prior)==APP101_COMPRESSION_BLOBS[APP101_FLOW] and
         blob_id(current)==APP101_NAV_EMOJI_WORKFLOW,"CONTROL_FROZEN_BLOB")
    expected=prior
    for old,new in APP101_NAV_EMOJI_REPLACEMENTS:
        need(expected.count(old)==2 and new not in expected,"CONTROL_PRESERVE_EXISTING")
        expected=expected.replace(old,new)
    need(expected==current,"CONTROL_PRESERVE_EXISTING")



# Exact APP101 release-proof consumer. No generic writer admission.
APP101_RELEASE_IDENTITY = ("526da136fbfbde6a826f24706bcf0034bb93ad28",
                           "72ba5af4e99e3bf7f2c0bbe7a4071adabaeb262d",
                           "48491a78078b252278bc3c39d7a6a4017de5e8b9")
APP101_RELEASE_FIXTURE = "tests/app101-release-upgrade.php"
APP101_RELEASE_BLOBS = {APP101_FLOW:"e70948f165e6e0e7cb73a98d1e475a6104556279",
                        APP101_RELEASE_FIXTURE:"1101d4fd76f9a0e4012871a1f4a8316a2559da0a"}
APP101_RELEASE_DIFF = {APP101_FLOW:"modified",APP101_RELEASE_FIXTURE:"added"}



# Exact successor of the accepted APP101 original release-proof entry.
APP101_ISSUED_IDENTITY = ("ad5241da0325edb8fe2caaaceeb92e941ac6f563",
                          "decfb6a7b0ca870f0cc537a8ae3d28634148b042",
                          "ae596781d9799bf3df84fd7f6068c7d4a9384d38")
APP101_ISSUED_INPUTS = "tests/app101-issued-channel-inputs.py"
APP101_ISSUED_FIXTURE = "tests/app101-issued-channel.php"
APP101_ISSUED_BLOBS = {APP101_FLOW:"9e9de500b835a0abf9da04b2b94a34379136ff7b",
                      APP101_ISSUED_INPUTS:"4f81c428e9177ac4043312edab995a68a4e0cad6",
                      APP101_ISSUED_FIXTURE:"189ecb4f988bd15bc028c48488fdd5e4dbf24fd5"}
APP101_ISSUED_DIFF = {APP101_FLOW:"modified",APP101_ISSUED_INPUTS:"added",APP101_ISSUED_FIXTURE:"added"}


def app101_issued_identity(meta, blobs):
    need((meta.get("base"),meta.get("head"),meta.get("tree"))==APP101_ISSUED_IDENTITY
         and meta.get("pr")==450 and set(meta.get("paths",[]))==set(APP101_ISSUED_DIFF)
         and blobs==APP101_ISSUED_BLOBS,"CONTROL_FROZEN_IDENTITY")


def app101_issued_surface(old,new):
    from copy import deepcopy
    candidate=deepcopy(new)
    before=old["jobs"]["native"]; native=candidate["jobs"]["native"]
    need(native["permissions"]==before["permissions"]=={"contents":"read","pull-requests":"read"}
         and native["runs-on"]==before["runs-on"]==["vf-s01-c01"],"CONTROL_READ_ONLY")
    condition="(github.event.issue.number == 448 && (endsWith(github.event.comment.body, ' TEST=app101-issued-metadata') || endsWith(github.event.comment.body, ' TEST=app101-issued-channel'))) || "
    need(native["if"].count(condition)==1 and native["if"].replace(condition,"")==before["if"],"CONTROL_OWNER_GATE")
    native["if"]=before["if"]
    def remove(name):
        found=[i for i,x in enumerate(native["steps"]) if x.get("name")==name]
        need(len(found)==1,"CONTROL_PHASES")
        return native["steps"].pop(found[0])
    reader=remove("Read exact issued APP101 target original and runtime metadata")
    channel=remove("Verify unactivated permanent channel candidate")
    expr="$"+"{{ "
    need(reader["env"]=={"GH_TOKEN":expr+"github.token }}"} and
         reader["if"]=="steps.admit.outputs.profile == 'app101-issued-metadata' || steps.admit.outputs.profile == 'app101-issued-channel'" and
         channel["env"]=={"VF_PRIVATE_READ_TOKEN":expr+"secrets.VF_PRIVATE_READ_TOKEN }}"} and
         channel["if"]=="steps.admit.outputs.profile == 'app101-issued-channel'" and
         all(x.get("working-directory")=="vf-app101-native-"+expr+"github.run_id }}" and "uses" not in x for x in (reader,channel)),"CONTROL_READ_ONLY")
    need(len(native["steps"])==len(before["steps"]),"CONTROL_PHASES")
    for i,step in enumerate(before["steps"]):
        actual=native["steps"][i]
        if step.get("id")=="admit":
            need({k:v for k,v in actual.items() if k!="run"}=={k:v for k,v in step.items() if k!="run"},"CONTROL_PRESERVE_EXISTING")
            native["steps"][i]=step
        elif step.get("name")=="Verify exact issued APP101 predecessor original":
            need(actual["if"]==step["if"]+" || steps.admit.outputs.profile == 'app101-issued-channel'" and
                 {k:v for k,v in actual.items() if k!="if"}=={k:v for k,v in step.items() if k!="if"},"CONTROL_PRESERVE_EXISTING")
            native["steps"][i]=step
        elif step.get("id")=="native_proof":
            need(actual.pop("if")=="steps.admit.outputs.profile != 'app101-issued-metadata'" and
                 actual["env"].pop("VF_PRIVATE_READ_TOKEN")==expr+"steps.admit.outputs.profile == 'app101-issued-channel' && secrets.VF_PRIVATE_READ_TOKEN || '' }}" and
                 {k:v for k,v in actual.items() if k!="run"}=={k:v for k,v in step.items() if k!="run"},"CONTROL_PRESERVE_EXISTING")
            native["steps"][i]=step
    # Includes both original writer jobs, all workflow triggers, existing checks and cleanup.
    need(candidate==old,"CONTROL_PRESERVE_EXISTING")


def app101_issued_review(root,gov,env,meta,git_bytes):
    import yaml
    app101_issued_identity(meta,meta["reviewed_blobs"])
    prior=git_bytes(root,"show",meta["base"]+":"+APP101_FLOW)
    need(blob_id(prior)==APP101_RELEASE_BLOBS[APP101_FLOW],"CONTROL_FROZEN_BLOB")
    for path,blob in APP101_ISSUED_BLOBS.items():
        raw=(root/path).read_bytes()
        need(blob_id(raw)==blob,"CONTROL_FROZEN_BLOB")
        if path.endswith(".py"): compile(raw,"<reviewed-issued-inputs>","exec")
    old,new=yaml.safe_load(prior),yaml.safe_load((root/APP101_FLOW).read_bytes())
    app101_issued_surface(old,new)
    need(len(syntax_blocks(new["jobs"]["native"],root,env))==6,"CONTROL_PYTHON_COVERAGE")
    result=subprocess.run(["php","-n","-l",APP101_ISSUED_FIXTURE],cwd=root,env=env,capture_output=True,timeout=15)
    need(result.returncode==0,"CONTROL_SYNTAX")
    print("APP101_ISSUED_CHANNEL_CONTROL_SCOPE=PASS",flush=True)
    s01_static(root,gov,env,meta,"S01-C01")



APP101_ISSUED_CANONICAL_IDENTITY = ("4830b0985fd8f2c27f3d6e2cf7d8e20e5804ae07","adb1cc7aced5f21d839ba4b92688a0f4070c3135","2d6b23bc03d0198b58f8fe57fb654f74853eb607")
APP101_ISSUED_CANONICAL_BLOBS = {APP101_FLOW:"b1f754d9bd32ca0f5e5ee2d28c7580585b588a05",APP101_ISSUED_FIXTURE:"2eb13e09e27e31c0369149109b2dc88a5692a512"}
APP101_ISSUED_CANONICAL_DIFF = dict.fromkeys(APP101_ISSUED_CANONICAL_BLOBS,"modified")


def app101_issued_canonical_identity(meta,blobs):
    need((meta.get("base"),meta.get("head"),meta.get("tree"))==APP101_ISSUED_CANONICAL_IDENTITY and
         meta.get("pr")==451 and set(meta.get("paths",[]))==set(APP101_ISSUED_CANONICAL_DIFF) and
         blobs==APP101_ISSUED_CANONICAL_BLOBS,"CONTROL_FROZEN_IDENTITY")


def app101_issued_canonical_surface(old_flow,new_flow,old_fixture,new_fixture):
    need(blob_id(old_flow)==APP101_ISSUED_BLOBS[APP101_FLOW] and
         blob_id(old_fixture)==APP101_ISSUED_BLOBS[APP101_ISSUED_FIXTURE],"CONTROL_FROZEN_BLOB")
    prior=APP101_ISSUED_BLOBS[APP101_ISSUED_FIXTURE].encode()
    successor=APP101_ISSUED_CANONICAL_BLOBS[APP101_ISSUED_FIXTURE].encode()
    anchor=b"        $allowed=['https://api.github.com/repositories/1334867234','https://api.github.com/repositories/1332775599',"
    addition=b"\n            'https://api.github.com/repos/llhzx2018/system-updates','https://api.github.com/repos/llhzx2018/app-wp-theme',"
    need(old_flow.count(prior)==old_fixture.count(anchor)==1 and
         new_flow==old_flow.replace(prior,successor,1) and
         new_fixture==old_fixture.replace(anchor,anchor+addition,1),"CONTROL_PRESERVE_EXISTING")
    need(blob_id(new_flow)==APP101_ISSUED_CANONICAL_BLOBS[APP101_FLOW] and
         blob_id(new_fixture)==APP101_ISSUED_CANONICAL_BLOBS[APP101_ISSUED_FIXTURE],"CONTROL_FROZEN_BLOB")


def app101_issued_canonical_review(root,gov,env,meta,git_bytes):
    import yaml
    app101_issued_canonical_identity(meta,meta["reviewed_blobs"])
    current=(root/APP101_FLOW).read_bytes()
    fixture=(root/APP101_ISSUED_FIXTURE).read_bytes()
    app101_issued_canonical_surface(git_bytes(root,"show",meta["base"]+":"+APP101_FLOW),current,
        git_bytes(root,"show",meta["base"]+":"+APP101_ISSUED_FIXTURE),fixture)
    need(len(syntax_blocks(yaml.safe_load(current)["jobs"]["native"],root,env))==6,"CONTROL_PYTHON_COVERAGE")
    result=subprocess.run(["php","-n","-l",APP101_ISSUED_FIXTURE],cwd=root,env=env,capture_output=True,timeout=15)
    need(result.returncode==0,"CONTROL_SYNTAX")
    print("APP101_ISSUED_CANONICAL_SCOPE=PASS",flush=True)
    s01_static(root,gov,env,meta,"S01-C01")


def app101_release_identity(meta, blobs):
    if meta.get("head")==APP101_ISSUED_CANONICAL_IDENTITY[1]:
        app101_issued_canonical_identity(meta,blobs)
        return
    if meta.get("head")==APP101_ISSUED_IDENTITY[1]:
        app101_issued_identity(meta,blobs)
        return
    need((meta.get("base"),meta.get("head"),meta.get("tree"))==APP101_RELEASE_IDENTITY
         and meta.get("pr")==449 and set(meta.get("paths",[]))==set(APP101_RELEASE_DIFF)
         and blobs==APP101_RELEASE_BLOBS,"CONTROL_FROZEN_IDENTITY")


def app101_release_reviewed(api, meta):
    blobs=reviewed_files(api,meta,APP101_REPO,APP101_RELEASE_DIFF,"APP101")
    app101_release_identity(meta,blobs)
    return blobs


def app101_release_surface(old,new):
    from copy import deepcopy
    candidate=deepcopy(new)
    need(set(candidate["jobs"])==set(old["jobs"])|{"retain-version-package"},"CONTROL_JOB_SCOPE")
    writer=candidate["jobs"].pop("retain-version-package")
    before=old["jobs"]["native"]
    native=candidate["jobs"]["native"]
    need(native["permissions"]==before["permissions"]=={"contents":"read","pull-requests":"read"}
         and native["runs-on"]==before["runs-on"]==["vf-s01-c01"],"CONTROL_READ_ONLY")
    condition="(github.event.issue.number == 448 && endsWith(github.event.comment.body, ' TEST=app101-version-package')) || "
    need(native["if"].count(condition)==1 and native["if"].replace(condition,"")==before["if"],"CONTROL_OWNER_GATE")
    native["if"]=before["if"]
    need(native["outputs"].pop("release_receipt",None)=="${{ steps.native_proof.outputs.release_receipt }}","CONTROL_RUNTIME_INPUTS")
    extra=[i for i,step in enumerate(native["steps"]) if step.get("name")=="Verify exact issued APP101 predecessor original"]
    need(len(extra)==1,"CONTROL_PHASES")
    predecessor=native["steps"].pop(extra[0])
    need(predecessor["if"]=="steps.admit.outputs.profile == 'app101-version-package'" and
         predecessor["env"]=={"GH_TOKEN":"${{ github.token }}"} and
         predecessor.get("working-directory")=="vf-app101-native-${{ github.run_id }}" and
         "uses" not in predecessor,"CONTROL_READ_ONLY")
    need(len(native["steps"])==len(before["steps"]),"CONTROL_PHASES")
    for step_id in ("admit","native_proof"):
        indices=[i for i,step in enumerate(before["steps"]) if step.get("id")==step_id]
        need(len(indices)==1,"CONTROL_PHASES")
        i=indices[0]
        need({k:v for k,v in native["steps"][i].items() if k!="run"}==
             {k:v for k,v in before["steps"][i].items() if k!="run"},"CONTROL_PRESERVE_EXISTING")
        native["steps"][i]=before["steps"][i]
    need(candidate==old,"CONTROL_PRESERVE_EXISTING")
    need(writer["needs"]=="native" and writer["runs-on"]==["vf-s01-c01"] and
         writer["permissions"]=={"contents":"write","pull-requests":"read","actions":"read"} and
         len(writer["steps"])==1 and "uses" not in writer["steps"][0] and
         writer["steps"][0].get("env")=={"VF_REPO_TOKEN":"${{ github.token }}",
              "VF_RELEASE_RECEIPT":"${{ needs.native.outputs.release_receipt }}"} and
         "needs.native.result == 'success'" in writer["if"] and
         "github.event.issue.number == 448" in writer["if"] and
         "github.event.repository.private == true" in writer["if"] and
         "TEST=app101-version-package" in writer["if"],"CONTROL_PRESERVE_EXISTING")


def app101_release_review(root,gov,env,meta,git_bytes):
    import yaml
    app101_release_identity(meta,meta["reviewed_blobs"])
    prior=git_bytes(root,"show",meta["base"]+":"+APP101_FLOW)
    need(blob_id(prior)=="13d86a07c76cd573b56ecb48a3bf6ee71612c08d","CONTROL_FROZEN_BLOB")
    for path,blob in APP101_RELEASE_BLOBS.items():
        need(blob_id((root/path).read_bytes())==blob,"CONTROL_FROZEN_BLOB")
    old,new=yaml.safe_load(prior),yaml.safe_load((root/APP101_FLOW).read_bytes())
    app101_release_surface(old,new)
    need(len(syntax_blocks(new["jobs"]["native"],root,env))==5 and
         len(syntax_blocks(new["jobs"]["retain-version-package"],root,env))==1,"CONTROL_PYTHON_COVERAGE")
    result=subprocess.run(["php","-n","-l",APP101_RELEASE_FIXTURE],cwd=root,env=env,capture_output=True,timeout=15)
    need(result.returncode==0,"CONTROL_SYNTAX")
    print("APP101_RELEASE_CONTROL_SCOPE=PASS",flush=True)
    s01_static(root,gov,env,meta,"S01-C01")


# The separately reviewed deployment does not move with unrelated public commits.
NATIVE_LOCK_DEPLOYMENT = ("41f067ec5f16ceda943a13ae69ee8c566c8b632e",
                          "7ca3df3ed63200369d9e8f62d1c4bb71e59dd773")


def app101_lock_update(prior, pin, blob):
    """Only the lock moves. Reader, provider and execution pins remain immutable."""
    boundary = "        id: native_proof\n"
    start = prior.rfind("      - name: ", 0, prior.find(boundary))
    old = ('              need(rev(public,"HEAD:scripts/shared_test_lock.py")=="'
           '7b93773d40bcd1561246e2892ea89ee236ff8a4e","LOCK_ENGINE")\n'
           '              sys.path.insert(0,str(public/"scripts"))\n'
           '              from shared_test_lock import heavy_lock\n')
    need(prior.count(boundary) == 1 and start >= 0 and prior.count(old) == 1
         and prior.count('with heavy_lock("S01-C01")') == 3
         and re.fullmatch("[a-f0-9]{40}", pin) and re.fullmatch("[a-f0-9]{40}", blob),
         "CONTROL_LOCK_BOUNDARY")
    checkout = (
        "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
        "        if: steps.admit.outputs.profile != 'app101-issued-metadata'\n"
        "        with:\n"
        "          repository: llhzx2018/system-runner-public\n"
        f"          ref: {pin}\n"
        "          path: vf-app101-native-${{ github.run_id }}/coordination\n"
        "          persist-credentials: false\n"
        "          fetch-depth: 1\n"
        "          sparse-checkout: scripts/shared_test_lock.py\n"
        "          sparse-checkout-cone-mode: false\n")
    guard = (
        '              pool=work/"coordination"\n'
        f'              need(rev(pool,"HEAD")=="{pin}" and\n'
        f'                   rev(pool,"HEAD:scripts/shared_test_lock.py")=="{blob}" and\n'
        '                   not git(pool,"status","--porcelain","--untracked-files=all"),"LOCK_ENGINE")\n'
        '              sys.path.insert(0,str(pool/"scripts"))\n'
        '              from shared_test_lock import heavy_lock\n'
        '              sys.path[0]=str(public/"scripts")\n')
    return (prior[:start] + checkout + prior[start:]).replace(old, guard)


def app102_current_pin_surface(prior, current, live_blob):
    """Only the two exact Current.md guards may follow verified live GOV main."""
    pattern = rb'need\(rev\(gov,"HEAD:CURRENT\.md"\)=="([0-9a-f]{40})","GOV_CURRENT"\)'
    matches = re.findall(pattern, prior)
    need(re.fullmatch(rb"[0-9a-f]{40}", live_blob) is not None and
         len(matches) == 2 and matches[0] == matches[1] and
         matches[0] != live_blob, "CONTROL_FROZEN_BLOB")
    expected = re.sub(pattern, lambda m: m[0].replace(m[1], live_blob), prior)
    need(current == expected, "CONTROL_PRESERVE_EXISTING")


APP102_RECOVERY_FLOW_BLOBS = (
    "f643c3789cb794eb188b58a2c754a708327787a4",
    "ec13650bf093f6a2444ec6e3131602ee211f6fbe",
)


def app102_original_recovery_surface(prior, current):
    """Frozen independently reviewed append-only private recovery job.

    Never expose or execute the private program in public. The exact blob
    pair binds the source-reviewed bytes, while the prefix and job checks
    retain every pre-existing native, retain and joint-business byte.
    """
    need((blob_id(prior), blob_id(current)) == APP102_RECOVERY_FLOW_BLOBS and
         current.startswith(prior) and
         current[len(prior):].startswith(b"\n  retain-recovered-originals:\n"),
         "CONTROL_PRESERVE_EXISTING")


def execution_review(root, gov, env, meta, git_bytes):
    import yaml
    repo = meta["repo"]
    for path, blob in meta["reviewed_blobs"].items():
        raw = (root / path).read_bytes()
        need(hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == blob,
             "CONTROL_FROZEN_BLOB")
        if path.endswith(".py"):
            compile(raw, "<reviewed-source>", "exec")
    if repo == UPDATES:
        manifest_review(root, env)
        return
    _, component, flow, _ = S01[repo]
    for path in meta["paths"]:
        prior = git_bytes(root, "show", meta["base"] + ":" + path).decode()
        current = (root / path).read_text()
        if path == channel_path(component):
            channel_surface(prior, current)
            print("CHANNEL_CONSUMER_SCOPE=PASS", flush=True)
            continue
        if repo == APP102_REPO and set(meta["paths"]) == {APP102_FLOW}:
            before = git_bytes(root, "show", meta["base"] + ":" + path)
            after = (root / path).read_bytes()
            need(all(git_bytes(root, "ls-tree", ref, "--", path).startswith(b"100644 blob ")
                     for ref in (meta["base"], meta["head"])), "CONTROL_FROZEN_BLOB")
            if blob_id(after) == APP102_RECOVERY_FLOW_BLOBS[1]:
                app102_original_recovery_surface(before, after)
                old_flow, new_flow = yaml.safe_load(before), yaml.safe_load(after)
                jobs = new_flow["jobs"]
                need(set(jobs) == {"native", "retain", "joint-business", "retain-recovered-originals"} and
                     {k:v for k,v in jobs.items() if k != "retain-recovered-originals"} == old_flow["jobs"] and
                     {k:v for k,v in new_flow.items() if k != "jobs"} ==
                     {k:v for k,v in old_flow.items() if k != "jobs"},
                     "CONTROL_PRESERVE_EXISTING")
                need(len(syntax_blocks(jobs["retain-recovered-originals"], root, env)) == 2,
                     "CONTROL_PYTHON_COVERAGE")
                print("APP102_ORIGINAL_RECOVERY_CONTROL_SCOPE=PASS", flush=True)
                continue
            live = git_bytes(gov, "rev-parse", "HEAD:CURRENT.md").strip()
            need(git_bytes(gov, "ls-tree", "HEAD", "--", "CURRENT.md").startswith(
                b"100644 blob " + live + b"\t"), "CONTROL_FROZEN_BLOB")
            app102_current_pin_surface(before, after, live)
            # A pin rotation cannot add, remove or edit a recovery job. Only
            # the separately reviewed append-only path above may introduce it.
            previous, candidate = yaml.safe_load(before), yaml.safe_load(after)
            jobs = candidate["jobs"]
            required = {"native", "retain", "joint-business"}
            need(set(jobs) in (required, required | {"retain-recovered-originals"}),
                 "CONTROL_PRESERVE_EXISTING")
            previous["jobs"]["native"] = jobs["native"]
            need(previous == candidate, "CONTROL_PRESERVE_EXISTING")
            need(len(syntax_blocks(jobs["native"], root, env)) >= 3, "CONTROL_PYTHON_COVERAGE")
            print("APP102_GOV_CURRENT_PIN_SCOPE=PASS", flush=True)
            continue
        old, new = yaml.safe_load(prior), yaml.safe_load(current)
        if (repo == APP101_REPO and meta["paths"] == [APP101_FLOW]
                and "sparse-checkout: scripts/shared_test_lock.py" in current
                and "sparse-checkout: scripts/shared_test_lock.py" not in prior):
            public = Path(__file__).resolve().parents[1]
            pin = git_bytes(public, "rev-parse", "HEAD").decode().strip()
            blob = git_bytes(public, "rev-parse", "HEAD:scripts/shared_test_lock.py").decode().strip()
            expected = app101_lock_update(prior, pin, blob)
            deployed_pin, deployed_blob = NATIVE_LOCK_DEPLOYMENT
            raw = (root / path).read_bytes()
            if raw != expected.encode() and blob == deployed_blob:
                expected = app101_lock_update(prior, deployed_pin, deployed_blob)
            need(raw == expected.encode(), "CONTROL_LOCK_BOUNDARY")
            need(len(syntax_blocks(new["jobs"]["native"], root, env)) >= 3, "CONTROL_PYTHON_COVERAGE")
            print("APP101_SHARED_LOCK_SCOPE=PASS", flush=True)
            continue
        if repo == APP101_REPO and (meta["head"],meta["tree"])==APP101_NAV_EMOJI_CONTROL[1:]:
            app101_nav_emoji_surface(git_bytes(root,"show",meta["base"]+":"+path),(root/path).read_bytes(),meta)
            need(len(syntax_blocks(new["jobs"]["native"],root,env))==4 and
                 len(syntax_blocks(new["jobs"]["retained-generated-search"],root,env))==1,
                 "CONTROL_PYTHON_COVERAGE")
            print("APP101_NAV_EMOJI_CONTROL_SCOPE=PASS",flush=True)
            continue
        if repo == APP101_REPO and (meta["head"], meta["tree"]) == APP101_GENERATED_HOLD_IDENTITY[1:]:
            native, writer = app101_generated_hold_surface(
                git_bytes(root, "show", meta["base"] + ":" + path),
                (root / path).read_bytes(), meta)
            need(len(syntax_blocks(native, root, env)) == 4 and
                 len(syntax_blocks(writer, root, env)) == 1, "CONTROL_PYTHON_COVERAGE")
            print("APP101_GENERATED_HOLD_CONTROL_SCOPE=PASS", flush=True)
            continue
        if path == APP101_FLOW and "native-static" in new["jobs"] and "native-static" not in old["jobs"]:
            need(meta["paths"] == [APP101_FLOW], "CONTROL_JOB_SCOPE")
            pin = git_bytes(Path(__file__).resolve().parents[1], "rev-parse", "HEAD").decode().strip()
            static_adoption(old, new, repo, pin)
            print("S01_NATIVE_STATIC_ADOPTION=PASS", flush=True)
            continue
        if (repo == APP101_REPO and set(meta["paths"]) == {APP101_FLOW}
                and meta["pr"] not in APP101_PROFILES
                and re.search(r"(?m)^ {10}maintenance=\{", current)):
            prior_bytes = git_bytes(root, "show", meta["base"] + ":" + path)
            if blob_id(prior_bytes) in (APP101_PROOF_BLOBS[APP101_FLOW], APP101_DIAGNOSTIC_BLOBS[APP101_FLOW], APP101_ADMIN_CONTROL_BLOBS[APP101_FLOW], APP101_ADMIN_FIXTURE_BLOBS[APP101_FLOW], APP101_ADMIN_COMPAT_BLOBS[APP101_FLOW], APP101_GENERATED_HOLD_BLOB):
                app101_search_handoff_surface(prior_bytes, (root / path).read_bytes())
            else:
                app101_maintenance_surface(prior_bytes, (root / path).read_bytes(), meta["base"])
            # The already adopted #443 adds only a sealed ledger block and its
            # separate private writer. The existing two-record handoff must
            # preserve both; do not compare against the retired three-block flow.
            retained_prior = blob_id(prior_bytes) == APP101_GENERATED_HOLD_BLOB
            need(len(syntax_blocks(new["jobs"]["native"], root, env)) ==
                 (4 if retained_prior else 3), "CONTROL_PYTHON_COVERAGE")
            if retained_prior:
                need(len(syntax_blocks(new["jobs"]["retained-generated-search"], root, env)) == 1,
                     "CONTROL_PYTHON_COVERAGE")
            print("APP101_MAINTENANCE_CONTROL_SCOPE=PASS", flush=True)
            continue
        if path == APP101_FLOW:
            static_surface(old, new)
        if path == flow:
            job = new["jobs"]["native"]
            syntax_blocks(job, root, env)
            lock_surface(old["jobs"]["native"], job, component)
            new["jobs"]["native"] = old["jobs"]["native"]
        need(old == new, "CONTROL_PRESERVE_EXISTING")
        print("S01_WORKFLOW_SCOPE=PASS", flush=True)
    s01_static(root, gov, env, meta, component)


def static_adoption(old, new, repo, pin):
    """Only add one immutable action. Preserve all existing triggers and jobs."""
    import yaml
    from copy import deepcopy
    rid, component, _, _ = S01[repo]
    expected = deepcopy(old)
    need("native-static" not in old["jobs"] and re.fullmatch("[a-f0-9]{40}", pin), "CONTROL_JOB_SCOPE")
    if repo == APP102_REPO:
        expected[True]["issue_comment"] = {"types": ["created"]}
        expected["jobs"]["static-source-contract"]["if"] = "github.event_name != 'issue_comment'"
    job = (Path(__file__).resolve().parents[1]/".github/actions/s01-static/job.yml").read_text()
    spec = job.replace("RID", str(rid)).replace("REPO", repo).replace("LABEL", "vf-"+component.lower()).replace("PIN", pin)
    expected["jobs"].update(yaml.safe_load(spec))
    need(expected == new, "CONTROL_PRESERVE_EXISTING")


def static_surface(old, new):
    # Only a post-merge duplicate for metadata, never PR eligibility.
    old[True]["push"]["paths-ignore"] = sorted(ROUTING)
    old["jobs"]["static-source-contract"]["concurrency"] = {
        "group": "s01-static-${{ github.event.pull_request.number || github.run_id }}",
        "cancel-in-progress": "${{ github.event_name == 'pull_request' }}",
    }


def lock_surface(old, new, component):
    # Require the same job, runner, steps, authorization, secrets and cleanups.
    # Check the dependency actually checked out by this trusted workflow.
    from copy import deepcopy
    expected = deepcopy(old)
    public = Path(__file__).resolve().parents[1]
    def rev(ref):
        return subprocess.check_output(["git", "-C", str(public), "rev-parse", ref],
                                       timeout=10, stderr=subprocess.DEVNULL).decode().strip()
    pin = rev("HEAD")
    checkouts = [s["with"] for s in expected["steps"]
                 if s.get("with", {}).get("repository") == "llhzx2018/system-runner-public"]
    need(len(checkouts) == 1, "CONTROL_CHECKOUT_ACTIONS")
    previous = checkouts[0]["ref"]
    checkouts[0]["ref"] = pin
    count = 0
    for step in expected["steps"]:
        code = step.get("run", "")
        if previous in code:
            code = code.replace(previous, pin)
            for name in ("shared_test_execution", "shared_private_publisher"):
                code = re.sub(r'(' + name + r'\.py"\)==")[a-f0-9]{40}',
                              lambda m: m[1] + rev("HEAD:scripts/" + name + ".py"), code)
        if "def heavy_lock():" in code:
            start = code.index("@contextmanager\ndef heavy_lock():")
            end = code.index("ticket.unlink(missing_ok=True)", start) + len("ticket.unlink(missing_ok=True)\n")
            code = (code[:start] + code[end:]).replace(", fcntl,", ",")
            code = code.replace("import ExitStack, contextmanager", "import contextmanager")
            anchor = 'sys.path.insert(0,str(public/"scripts"))'
            guard = 'need(rev(public,"HEAD:scripts/shared_test_lock.py")=="' + rev("HEAD:scripts/shared_test_lock.py") + '","LOCK_ENGINE")'
            code = re.sub(r"(?m)^( +)" + re.escape(anchor) + "$",
                          lambda m: m[1]+guard+"\n"+m[0]+"\n"+m[1]+"from shared_test_lock import heavy_lock", code)
            count += code.count("with heavy_lock()")
            code = code.replace("with heavy_lock()", f'with heavy_lock("{component}")')
        if code:
            step["run"] = code
    need(count == (2 if component == "S01-C02" else 1) and new == expected, "CONTROL_LOCK_BOUNDARY")


def channel_surface(prior, current):
    # The independent identity, schema, asset and authorization checks stay byte-identical.
    checker = re.search(r'\("scripts/check_manifest_contract.py","([a-f0-9]{40})","([a-f0-9]{40})"\)', current)
    need(checker is not None, "CONTROL_MANIFEST")
    expected = re.sub(r'\("scripts/check_manifest_contract.py","[a-f0-9]{40}"\)', checker[0], prior)
    expected = expected.replace("for rel,pin in", "for rel,ref,pin in").replace(
        'schema.json","', 'schema.json",base,"').replace("=file(rel,base)", "=file(rel,ref)")
    expected = expected.replace('contract.py")],capture_output', 'contract.py")],env={},capture_output')
    need(expected == current and expected != prior, "CONTROL_MANIFEST")


def _review_metadata(api, repo, source, tree):
    if repo == UPDATES:
        allowed = dict.fromkeys(MANIFEST_PROGRAMS, "modified")
        meta = control_metadata(api, source, tree, profile=("llhzx2018/"+repo, 1334867234, set(allowed)))
        blobs = reviewed_files(api, meta, repo, allowed, "SYS02")
        return dict(meta, repo=repo, reviewed_blobs=blobs, execution=True)
    if repo in S01:
        rid, component, flow, _ = S01[repo]
        if repo==APP103_VOD_REPO and (source,tree) in (APP103_VOD_IDENTITY[1:],APP103_VOD_BROWSER_IDENTITY[1:],APP103_VOD_MEMORY_IDENTITY[1:]):
            delta=dict.fromkeys(app103_vod_scope(source,tree)[2],"modified")
            meta=control_metadata(api,source,tree,profile=("llhzx2018/"+repo,rid,set(delta)))
            blobs=reviewed_files(api,meta,repo,delta,"APP103")
            app103_vod_identity(meta,blobs)
            return dict(meta,repo=repo,reviewed_blobs=blobs,vod_proof=True)
        if repo == APP101_REPO and (source,tree) in (APP101_ADMIN_CONTROL_IDENTITY[1:],APP101_ADMIN_PRODUCT_IDENTITY[1:],APP101_ADMIN_FIXTURE_IDENTITY[1:],APP101_ADMIN_COMPAT_IDENTITY[1:]):
            _,_,delta=app101_admin_scope(source,tree)
            meta=control_metadata(api,source,tree,profile=("llhzx2018/"+repo,rid,set(delta)))
            blobs=app101_admin_reviewed(api,meta)
            return dict(meta,repo=repo,reviewed_blobs=blobs,admin_proof=True)
        if repo == APP101_REPO and (source, tree) in (APP101_DIAGNOSTIC_IDENTITY[1:], APP101_LOCAL_DENIAL_IDENTITY[1:], APP101_COMPRESSION_IDENTITY[1:]):
            meta = control_metadata(api, source, tree,
                                    profile=("llhzx2018/"+repo, rid, set(APP101_DIAGNOSTIC_DIFF)))
            blobs = app101_diagnostic_reviewed(api, meta)
            return dict(meta, repo=repo, reviewed_blobs=blobs, navigation_diagnostic=True)
        if repo == APP101_REPO and (source,tree)==APP101_ISSUED_CANONICAL_IDENTITY[1:]:
            meta=control_metadata(api,source,tree,profile=("llhzx2018/"+repo,rid,set(APP101_ISSUED_CANONICAL_DIFF)))
            blobs=reviewed_files(api,meta,APP101_REPO,APP101_ISSUED_CANONICAL_DIFF,"APP101")
            app101_issued_canonical_identity(meta,blobs)
            return dict(meta,repo=repo,reviewed_blobs=blobs,release_proof=True)
        if repo == APP101_REPO and (source,tree)==APP101_ISSUED_IDENTITY[1:]:
            meta=control_metadata(api,source,tree,profile=("llhzx2018/"+repo,rid,set(APP101_ISSUED_DIFF)))
            blobs=reviewed_files(api,meta,APP101_REPO,APP101_ISSUED_DIFF,"APP101")
            app101_issued_identity(meta,blobs)
            return dict(meta,repo=repo,reviewed_blobs=blobs,release_proof=True)
        if repo == APP101_REPO and (source,tree)==APP101_RELEASE_IDENTITY[1:]:
            meta=control_metadata(api,source,tree,profile=("llhzx2018/"+repo,rid,set(APP101_RELEASE_DIFF)))
            blobs=app101_release_reviewed(api,meta)
            return dict(meta,repo=repo,reviewed_blobs=blobs,release_proof=True)
        if repo == APP101_REPO and (source, tree) == APP101_PROOF_IDENTITY[1:]:
            meta = control_metadata(api, source, tree,
                                    profile=("llhzx2018/"+repo, rid, set(APP101_PROOF_DIFF)))
            blobs = app101_proof_reviewed(api, meta)
            return dict(meta, repo=repo, reviewed_blobs=blobs, product_proof=True)
        if repo == APP102_REPO and (source,tree) in (APP102_JOINT_IDENTITY[1:],APP102_JOINT_SUCCESSOR_IDENTITY[1:],APP102_JOINT_FFMPEG_IDENTITY[1:],APP102_JOINT_EXACT_DOWNLOAD_IDENTITY[1:],APP102_JOINT_BROWSER_IDENTITY[1:],APP102_JOINT_FIXTURE_RECEIPT_IDENTITY[1:],APP102_JOINT_RUNTIME_IDENTITY[1:],APP102_JOINT_LICENSED_IDENTITY[1:],APP102_JOINT_ISSUED_IDENTITY[1:],APP102_JOINT_INSTALL_IDENTITY[1:],APP102_JOINT_CACHE_IDENTITY[1:],APP102_JOINT_HANDOFF_IDENTITY[1:],APP102_JOINT_CONTEXT_IDENTITY[1:],APP102_JOINT_ACTIVATION_IDENTITY[1:],APP102_JOINT_STATIC_IDENTITY[1:],APP102_JOINT_CANDIDATE_IDENTITY[1:],APP102_JOINT_PATH_IDENTITY[1:],APP102_JOINT_PROVIDER_IDENTITY[1:]):
            delta=(APP102_JOINT_PROVIDER_DIFF if (source,tree)==APP102_JOINT_PROVIDER_IDENTITY[1:] else
                   APP102_JOINT_PATH_DIFF if (source,tree)==APP102_JOINT_PATH_IDENTITY[1:] else
                   APP102_JOINT_CANDIDATE_DIFF if (source,tree)==APP102_JOINT_CANDIDATE_IDENTITY[1:] else
                   APP102_JOINT_STATIC_DIFF if (source,tree)==APP102_JOINT_STATIC_IDENTITY[1:] else
                   APP102_JOINT_ACTIVATION_DIFF if (source,tree)==APP102_JOINT_ACTIVATION_IDENTITY[1:] else
                   APP102_JOINT_CONTEXT_DIFF if (source,tree)==APP102_JOINT_CONTEXT_IDENTITY[1:] else
                   APP102_JOINT_HANDOFF_DIFF if (source,tree)==APP102_JOINT_HANDOFF_IDENTITY[1:] else
                   APP102_JOINT_CACHE_DIFF if (source,tree)==APP102_JOINT_CACHE_IDENTITY[1:] else
                   APP102_JOINT_INSTALL_DIFF if (source,tree)==APP102_JOINT_INSTALL_IDENTITY[1:] else
                   APP102_JOINT_ISSUED_DIFF if (source,tree)==APP102_JOINT_ISSUED_IDENTITY[1:] else
                   APP102_JOINT_LICENSED_DIFF if (source,tree)==APP102_JOINT_LICENSED_IDENTITY[1:] else
                   APP102_JOINT_RUNTIME_DIFF if (source,tree)==APP102_JOINT_RUNTIME_IDENTITY[1:] else
                   APP102_JOINT_FIXTURE_RECEIPT_DIFF if (source,tree)==APP102_JOINT_FIXTURE_RECEIPT_IDENTITY[1:] else
                   APP102_JOINT_BROWSER_DIFF if (source,tree)==APP102_JOINT_BROWSER_IDENTITY[1:] else
                   APP102_JOINT_EXACT_DOWNLOAD_DIFF if (source,tree)==APP102_JOINT_EXACT_DOWNLOAD_IDENTITY[1:] else
                   APP102_JOINT_FFMPEG_DIFF if (source,tree)==APP102_JOINT_FFMPEG_IDENTITY[1:] else
                   APP102_JOINT_SUCCESSOR_DIFF if (source,tree)==APP102_JOINT_SUCCESSOR_IDENTITY[1:] else APP102_JOINT_DIFF)
            meta=control_metadata(api,source,tree,profile=("llhzx2018/"+repo,rid,set(delta)))
            blobs=reviewed_files(api,meta,repo,delta,"APP102")
            app102_joint_identity(meta,blobs)
            return dict(meta,repo=repo,reviewed_blobs=blobs,joint_proof=True)
        allowed = APP101_PATHS if repo == APP101_REPO else APP102_PATHS if repo == APP102_REPO else set()
        allowed = allowed | {APP101_FLOW, channel_path(component)}
        meta = control_metadata(api, source, tree,
                                profile=("llhzx2018/"+repo, rid, allowed | ROUTING | {flow}))
        paths = set(meta["paths"])
        if (execution_scope(repo, paths) and meta.get("verified_files")
                and not (repo == APP101_REPO and meta["pr"] in APP101_PROFILES)):
            blobs = reviewed_files(api, meta, repo, dict.fromkeys(paths, "modified"), component)
            return dict(meta, repo=repo, reviewed_blobs=blobs, execution=True)
        if paths & ROUTING:
            need(paths <= ROUTING | {flow}, "CONTROL_DIFF")
            blobs = reviewed_files(api, meta, repo, dict.fromkeys(paths, "modified"), component)
            return dict(meta, repo=repo, reviewed_blobs=blobs, routing=True)
        if repo == APP101_REPO:
            return dict(meta, repo=repo, reviewed_blobs=app101_reviewed_blobs(api, meta))
        need(repo == APP102_REPO and paths == APP102_PATHS, "CONTROL_DIFF")
        return dict(meta, repo=repo, reviewed_blobs=app102_reviewed_blobs(api, meta))
    need(repo in PROFILES, "CONTROL_PROFILE")
    rid, path, _, _, _, pr, frozen, exact_tree, _ = PROFILES[repo]
    historical=(source,tree)==(frozen,exact_tree)
    # Preserve DEV03 and historical WEB01; a successor binds reviewed bytes.
    need(historical or repo=="site-web","CONTROL_FROZEN_IDENTITY")
    meta=control_metadata(api,source,tree,profile=("llhzx2018/"+repo,rid,{path}))
    need(meta["paths"]==[path] and (not historical or meta["pr"]==pr),"CONTROL_DIFF")
    if not historical:
        meta=dict(meta,reviewed_blob=reviewed_blob(api,meta,path))
    return dict(meta,repo=repo)

def review_file():
    return Path(os.environ["RUNNER_TEMP"])/"vf-native-control-review.json"

def syntax_blocks(job, root, env):
    parsed = []
    for step in job["steps"]:
        code = step.get("run")
        if not isinstance(code, str):
            continue
        shell = re.sub(r"\$\{\{.*?\}\}", "VF_FIXTURE", code, flags=re.S)
        result = subprocess.run(["bash","-n"], input=shell.encode(), cwd=root, env=env,
                                capture_output=True, timeout=10)
        need(result.returncode == 0, "CONTROL_SHELL_SYNTAX")
        lines = shell.splitlines()
        for n,line in enumerate(lines):
            match = re.search(r"\bpython3\b.*<<['\"]?(PY[A-Z0-9_]*)['\"]?\s*$",line)
            if match:
                end = lines.index(match[1], n+1)
                program = "\n".join(lines[n+1:end])
                compile(program,"<control-python>","exec")
                parsed.append(ast.parse(program))
    return parsed

def expected_checkouts(repo):
    need(repo in PROFILES, "CONTROL_PROFILE")
    prefix = ("vf-dev03-native-" if repo=="dev-wordpress" else "vf-web01-native-")+"$"+"{{ github.run_id }}"
    action = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
    def checkout(**values):
        return {"uses":action,"with":{"persist-credentials":False,**values}}
    own=checkout(ref="$"+"{{ steps.admit.outputs.source }}",path=prefix+"/source",
                 **{"fetch-depth":0,"lfs":False,"submodules":False})
    if repo=="dev-wordpress":
        dependency=checkout(repository="llhzx2018/gov-doc",ref="main",path=prefix+"/gov",
                            token="$"+"{{ secrets.VF_PRIVATE_READ_TOKEN }}",**{"fetch-depth":1})
    else:
        dependency=checkout(repository="llhzx2018/dev-ui",ref="20a21a283d5ebadb567261886b92f5d0cab0088e",
                            path=prefix+"/design",token="$"+"{{ secrets.VF_PRIVATE_READ_TOKEN }}",
                            **{"fetch-depth":1})
    public=checkout(repository="llhzx2018/system-runner-public",
                    ref="ed62edf7cc9ea245e1c0916f20c8cf5b0974b5c6",path=prefix+"/public",
                    **{"fetch-depth":1})
    return [own,dependency,public]

def check_phases(steps, repo):
    need(len(steps)==6 and steps[0].get("id")=="admit" and
         steps[0].get("env")=={"GH_TOKEN":"$"+"{{ github.token }}"} and
         steps[-1].get("if")=="always() && steps.admit.outputs.admitted == 'yes'" and
         "CLEANUP=PASS" in steps[-1]["run"],"CONTROL_PHASES")
    # The three already-reviewed pin-bound checkouts are necessary inputs,
    # not arbitrary actions. All other actions and added steps are refused.
    need(steps[1:4]==expected_checkouts(repo),"CONTROL_CHECKOUT_ACTIONS")
    need(all("uses" not in steps[n] and isinstance(steps[n].get("run"),str)
             and steps[n].get("shell")=="bash" for n in (0,4,5)), "CONTROL_NO_EXTERNAL_ACTION")
    prefix=("vf-dev03-native-" if repo=="dev-wordpress" else "vf-web01-native-")+"$"+"{{ github.run_id }}"
    runtime={"VF_SOURCE":"$"+"{{ steps.admit.outputs.source }}","VF_TREE":"$"+"{{ steps.admit.outputs.tree }}"}
    if repo=="site-web":
        runtime["VF_PRIVATE_READ_TOKEN"]="$"+"{{ secrets.VF_PRIVATE_READ_TOKEN }}"
    need(steps[4].get("working-directory")==prefix and steps[4].get("env")==runtime,
         "CONTROL_RUNTIME_INPUTS")

def check_successor_surface(old,new,name):
    """Only the existing read-only DEV job's reviewed build body and design
    pin may change. Other triggers, credential inputs, cleanup and writer jobs
    remain exact trusted-main values. Never execute candidate commands here.
    """
    import copy
    need(isinstance(old,dict) and isinstance(new,dict) and name in old["jobs"] and name in new["jobs"],
         "CONTROL_JOB_SCOPE")
    baseline=copy.deepcopy(old)
    candidate=copy.deepcopy(new)
    prior=baseline["jobs"][name]["steps"]
    after=candidate["jobs"][name]["steps"]
    need(len(prior)==len(after)==6,"CONTROL_PHASES")
    old_pin=prior[2]["with"]["ref"]
    pin=after[2]["with"]["ref"]
    exact=r"[0-9a-f]{40}"
    conditional=r"\$\{\{ steps\.admit\.outputs\.formal == 'yes' && '([0-9a-f]{40})' \|\| '([0-9a-f]{40})' \}\}"
    old_cond=re.fullmatch(conditional,old_pin) if isinstance(old_pin,str) else None
    next_cond=re.fullmatch(conditional,pin) if isinstance(pin,str) else None
    need(isinstance(pin,str) and (pin==old_pin or
         (old_cond is None and re.fullmatch(exact,pin)) or
         (next_cond is not None and next_cond[1]==(old_cond[1] if old_cond else old_pin))),
         "CONTROL_CHECKOUT_ACTIONS")
    need(prior[2]["with"].get("repository")=="llhzx2018/dev-ui" and
         prior[2]["with"].get("persist-credentials") is False,"CONTROL_CHECKOUT_ACTIONS")
    after[2]["with"]["ref"]=old_pin
    need(isinstance(after[4].get("run"),str),"CONTROL_PHASES")
    after[4]["run"]=prior[4]["run"]
    need(baseline==candidate,"CONTROL_PRESERVE_EXISTING")
    job=new["jobs"][name]
    need(not job.get("permissions") and not job.get("environment") and
         all("uses" not in job["steps"][n] and job["steps"][n].get("shell")=="bash" for n in (0,4,5)) and
         job["steps"][-1].get("if")=="always() && steps.admit.outputs.admitted == 'yes'" and
         "CLEANUP=PASS" in job["steps"][-1]["run"],"CONTROL_PHASES")


def check_workflow(old, new, repo, root, env, *, reviewed=None):
    import yaml
    rid, path, name, runner, test, _, _, _, blob = PROFILES[repo]
    # The already source-reviewed exact blob is mandatory. String checks
    # below are supplementary; they cannot admit a different program.
    need(hashlib.sha1(b"blob "+str(len(new)).encode()+b"\0"+new).hexdigest()==(reviewed if reviewed is not None else blob),
         "CONTROL_FROZEN_BLOB")
    try:
        old, new = yaml.safe_load(old), yaml.safe_load(new)
        need(new["permissions"] == {"contents":"read","pull-requests":"read"}, "CONTROL_READ_ONLY")
        need(new.get(True,new.get("on")) == {"issue_comment":{"types":["created"]}}, "CONTROL_TRIGGER")
        jobs = new["jobs"]
        if reviewed is not None:
            need(repo=="site-web","CONTROL_PROFILE")
            check_successor_surface(old,new,name)
        elif repo == "site-web":
            need(set(jobs) == {"exact-control", name} and jobs["exact-control"] == old["jobs"]["exact-control"],
                 "CONTROL_PRESERVE_EXISTING")
        else:
            need(set(jobs) == {name}, "CONTROL_JOB_SCOPE")
        job = jobs[name]
        need(job["runs-on"] == [runner] and job["timeout-minutes"] == 90 and
             not job.get("permissions") and not job.get("environment"), "CONTROL_RUNNER")
        for term in (str(rid), "llhzx2018/"+repo, "github.event.repository.private == true",
                     "github.ref == 'refs/heads/main'", "github.actor_id == '211045687'",
                     "github.triggering_actor == 'llhzx2018'", "github.event.sender.id == 211045687",
                     "github.event.comment.user.id == 211045687",
                     "github.event.comment.author_association == 'OWNER'", "github.event.issue.pull_request",
                     "github.run_attempt == 1", "VFTEST-NATIVE-HEAVY-V1 SOURCE=", " TEST="+test):
            need(term in job["if"], "CONTROL_OWNER_GATE")
        steps = job["steps"]
        if reviewed is None:
            check_phases(steps,repo)
        print("NATIVE_CONTROL_WORKFLOW_CONTRACT=PASS",flush=True)
        trees = syntax_blocks(job,root,env)
        need(len(trees) == 2, "CONTROL_PYTHON_COVERAGE")
        print("NATIVE_CONTROL_INLINE_SYNTAX=PASS",flush=True)
        fn = {x.name:x for x in trees[1].body if isinstance(x,ast.FunctionDef)}
        need({"heavy_lock","owned_dir","need","main"} <= set(fn), "CONTROL_LOCK_FUNCTIONS")
        lock = ast.unparse(fn["heavy_lock"])
        for term in ("/run/lock/vf-shared-native-tickets","/run/lock/vf-shared-heavy.lock",
                     "/proc/self/cgroup","/sys/fs/cgroup","O_NOFOLLOW","O_EXCL","LOCK_EX","LOCK_NB",
                     "LOCK_INODE","QUEUE_TICKET","RESOURCE_CAPACITY","RESOURCE_WAIT_TIMEOUT",
                     "ticket.unlink(missing_ok=True)"):
            need(term in lock,"CONTROL_LOCK_BOUNDARY")
        need(any(isinstance(x,ast.With) and any(isinstance(y.context_expr,ast.Call) and
             isinstance(y.context_expr.func,ast.Name) and y.context_expr.func.id=="heavy_lock"
             for y in x.items) for x in ast.walk(fn["main"])), "CONTROL_LOCK_COVERAGE")
    except (SyntaxError, yaml.YAMLError) as exc:
        raise ValueError("CONTROL_SYNTAX") from None

def shared_adapter(old, new):
    """Compare ASTs after moving existing helper definitions and removing the exec bridge."""
    def parse(shell):
        header, marker, rest = shell.partition("<<'PY'\n")
        program, end, trailer = rest.partition("\nPY\n")
        need(marker and end and "${{" not in program, "CONTROL_ADAPTER_SCOPE")
        return (header, trailer), ast.parse(program)
    prefix, trusted = parse(old)
    suffix, candidate = parse(new)
    need(prefix == suffix, "CONTROL_ADAPTER_SCOPE")
    main, = [f for f in trusted.body if isinstance(f, ast.FunctionDef) and f.name == "main"]
    def target(stmt):
        if isinstance(stmt, ast.Assign) and isinstance(stmt.targets[0], ast.Name):
            return stmt.targets[0].id
    helpers = [s for s in main.body if
               target(s) in {"wp_core_expected_size", "wp_core_expected_sha256"} or
               isinstance(s, ast.FunctionDef) and s.name in {"wp_core_archive", "wp_core_extract", "wp_core_verify"}]
    need(len(helpers) == 5, "CONTROL_ADAPTER_SCOPE")
    for stmt in helpers:
        main.body.remove(stmt)
    gate, = [s for s in main.body if isinstance(s, ast.If)
             and ast.dump(s.test) == ast.dump(ast.parse("mode == 'maintenance'", mode="eval").body)]
    position = main.body.index(gate)
    main.body[position:position] = helpers
    for node in ast.walk(gate):
        if isinstance(node, ast.Import):
            node.names = [alias for alias in node.names if alias.name != "textwrap"]
        if isinstance(node, ast.With) and any(target(s) == "workflow_text" for s in node.body):
            start = next(i for i, s in enumerate(node.body) if target(s) == "workflow_text")
            stop = next(i for i, s in enumerate(node.body) if target(s) == "wp_archive")
            need([target(s) for s in node.body[start:stop]] == ["workflow_text", "start", "end", "ns", None]
                 and isinstance(node.body[stop-1], ast.Expr)
                 and isinstance(node.body[stop-1].value, ast.Call)
                 and isinstance(node.body[stop-1].value.func, ast.Name)
                 and node.body[stop-1].value.func.id == "exec", "CONTROL_ADAPTER_SCOPE")
            del node.body[start:stop]
    for node in ast.walk(gate):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Subscript)
                and isinstance(node.func.value, ast.Name) and node.func.value.id == "ns"
                and isinstance(node.func.slice, ast.Constant)
                and node.func.slice.value in {"wp_core_archive", "wp_core_extract", "wp_core_verify"}):
            node.func = ast.Name(id=node.func.slice.value, ctx=ast.Load())
    need(not any(isinstance(n, ast.Name) and n.id == "exec" for n in ast.walk(candidate))
         and ast.dump(trusted) == ast.dump(candidate), "CONTROL_ADAPTER_SCOPE")


def app102_surface(old, new):
    """Preserve the actual parsed YAML surface, including shared aliases."""
    import copy
    import yaml
    before, after = yaml.safe_load(old), yaml.safe_load(new)
    need(set(before["jobs"]) == set(after["jobs"]) == {"native", "retain"} and
         before["jobs"]["retain"] == after["jobs"]["retain"], "CONTROL_PRESERVE_EXISTING")
    need(before["permissions"] == after["permissions"] ==
         {"contents": "read", "pull-requests": "read"} and
         before.get(True, before.get("on")) == after.get(True, after.get("on")) ==
         {"issue_comment": {"types": ["created"]}}, "CONTROL_READ_ONLY")
    expected, candidate = copy.deepcopy(before), copy.deepcopy(after)
    prior, current = expected["jobs"]["native"], candidate["jobs"]["native"]
    need(prior["runs-on"] == current["runs-on"] == ["vf-s01-c02"] and
         prior["timeout-minutes"] == current["timeout-minutes"] == 90 and
         not current.get("permissions") and not current.get("environment"), "CONTROL_RUNNER")
    if "TEST=app102-maintenance-review" in prior["if"]:
        # An existing maintenance entry must keep its complete admission and cleanup.
        step = current["steps"][8]
        shared_adapter(prior["steps"][8]["run"], step["run"])
        step["run"] = prior["steps"][8]["run"]
        need(expected == candidate, "CONTROL_PRESERVE_EXISTING")
        return before, after
    # Only append the maintenance test choice; all prior owner/ref guards survive.
    suffix = "endsWith(github.event.comment.body, ' TEST=app102-issued-channel'))"
    extension = suffix[:-1] + " ||\n endsWith(github.event.comment.body, ' TEST=app102-maintenance-review'))"
    normalize = lambda x: " ".join(x.split())
    need(prior["if"].count(suffix) == 1 and
         normalize(current["if"]) == normalize(prior["if"].replace(suffix, extension)),
         "CONTROL_OWNER_GATE")
    current["if"] = prior["if"]
    old_steps, new_steps = prior["steps"], current["steps"]
    need(len(old_steps) == len(new_steps) == 10, "CONTROL_PHASES")
    for index in (4, 5, 6):
        need("if" not in old_steps[index] and new_steps[index].pop("if", None) ==
             "steps.admit.outputs.mode != 'maintenance'", "CONTROL_PHASES")
    for index in (0, 8):
        need(isinstance(new_steps[index].get("run"), str) and
             new_steps[index].get("shell") == "bash", "CONTROL_PHASES")
        new_steps[index]["run"] = old_steps[index]["run"]
    need(expected == candidate, "CONTROL_PRESERVE_EXISTING")
    return before, after


def app102_review(root, gov, env, meta, git_bytes):
    import time
    import shutil
    from shared_test_execution import run_trusted_phase

    blobs = meta.get("reviewed_blobs")
    need(isinstance(blobs, dict) and set(blobs) == APP102_PATHS, "CONTROL_SOURCE_REVIEW")
    def checked(path):
        raw = (root / path).read_bytes()
        need(hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
             == blobs[path], "CONTROL_FROZEN_BLOB")
        return raw
    base = meta["base"]
    old_flow = git_bytes(root, "show", base + ":" + APP102_FLOW)
    new_flow = checked(APP102_FLOW)
    before, after = app102_surface(old_flow, new_flow)
    # Parse only: neither candidate workflow nor added control test runs here.
    old_trees = syntax_blocks(before["jobs"]["native"], root, env)
    new_trees = syntax_blocks(after["jobs"]["native"], root, env)
    need(len(old_trees) == len(new_trees) >= 2, "CONTROL_PYTHON_COVERAGE")
    def lock(trees):
        found = [ast.dump(f) for tree in trees for f in tree.body
                 if isinstance(f, ast.FunctionDef) and f.name == "heavy_lock"]
        need(len(found) == 1, "CONTROL_LOCK_FUNCTIONS")
        return found[0]
    need(lock(old_trees) == lock(new_trees), "CONTROL_LOCK_BOUNDARY")
    old_test = git_bytes(root, "show", base + ":" + APP102_TEST)
    new_test = checked(APP102_TEST)
    # Retain the original one-class addition and reviewed adapter-only maintenance.
    old_ast, new_ast = ast.parse(old_test), ast.parse(new_test)
    added = [x for x in new_ast.body if isinstance(x, ast.ClassDef) and
             x.name == "NativeMaintenanceAdmissionTests"]
    need(len(added) == 1, "CONTROL_APP102_TEST_SCOPE")
    if any(isinstance(n, ast.ClassDef) and n.name == added[0].name for n in old_ast.body):
        # Only the two corresponding test methods and a parse-only fixture may change.
        for tree in (old_ast, new_ast):
            for cls in tree.body:
                if isinstance(cls, ast.ClassDef) and cls.name in {
                        "NativeMaintenanceAdmissionTests", "ReleaseEngineeringTests"}:
                    for method in cls.body:
                        if isinstance(method, ast.FunctionDef) and method.name in {
                                "test_reviewed_scope_and_denials",
                                "test_native_wp_core_adapter_preserves_cache_identity_and_denials"}:
                            method.body = []
        new_ast.body = [n for n in new_ast.body if not (
            (isinstance(n, ast.FunctionDef) and n.name == "native_program") or
            (isinstance(n, ast.Import) and ast.dump(n) == ast.dump(ast.parse("import ast").body[0])))]
    else:
        new_ast.body.remove(added[0])
    need(ast.dump(old_ast) == ast.dump(new_ast), "CONTROL_APP102_TEST_SCOPE")
    print("APP102_CONTROL_SURFACE=PASS", flush=True)
    # Exact Git diff already excludes all executable application code, build
    # scripts, lockfile, architecture checkers and GOV authority. Use only
    # fixed owning commands, with scrubbed environment and no raw output.
    node, npm = shutil.which("node"), shutil.which("npm")
    need(bool(node and npm), "CONTROL_APP102_NODE")
    env = dict(env, PATH=str(Path(node).parent) + ":" + str(Path(npm).parent) + ":" + env["PATH"],
               PYTHONDONTWRITEBYTECODE="1", CI="true",
               npm_config_cache=env["HOME"] + "/npm",
               npm_config_registry="https://registry.npmjs.org/",
               npm_config_fetch_retries="1")
    # Execute the trusted base test bytes against the candidate tree. The
    # added candidate test class is never imported or executed here.
    fixture = ("import sys,unittest,subprocess;"
               "p='tests/unit/test_s01_static_modernization.py';"
               "raw=subprocess.check_output(['git','show',sys.argv[1]+':'+p],timeout=15);"
               "ns={'__name__':'app102_base_fixture','__file__':p};"
               "exec(compile(raw,p,'exec'),ns);"
               "s=unittest.defaultTestLoader.loadTestsFromTestCase(ns['StaticFirstContractTests']);"
               "sys.exit(not unittest.TextTestRunner().run(s).wasSuccessful())")
    phases = [
        ("gov-contract", ["python3", "-B", ".github/checks/check_gov_doc_ci.py",
          "--project-root", ".", "--gov-root", str(gov), "--project-id", "S01-C02",
          "--profile", "wordpress_static", "--workflow",
          ".github/workflows/s01-static-modernization-contract.yml", "--require-git"], 90),
        ("gov-architecture-fixtures", ["python3", "-B", "-m", "unittest", "discover",
          "-s", str(gov / "governance/agent"), "-p", "test_code_architecture_lint.py", "-q"], 90),
        ("actual-git-architecture", ["python3", "-B", ".github/checks/architecture_gate.py",
          "--manifest", ".github/checks/code_architecture.json", "--gov-root", str(gov),
          "--git-root", ".", "--base-sha", base, "--head-sha", meta["head"]], 90),
        ("static-source", ["python3", "-B", "scripts/check_s01_static_modernization.py",
          "--phase", "auto"], 90),
        ("static-fixtures", ["python3", "-B", "-c", fixture, base], 90),
        ("node-version", [node, "--version"], 15),
        ("locked-dependencies", [npm, "ci", "--ignore-scripts", "--no-audit", "--no-fund"], 180),
        ("typecheck", [npm, "run", "typecheck"], 90),
        ("build", [npm, "run", "build"], 90),
    ]
    deadline = time.monotonic() + 600
    for phase, argv, timeout in phases:
        remaining = int(deadline - time.monotonic())
        need(remaining > 0, "CONTROL_APP102_TIMEOUT")
        result = run_trusted_phase(argv, cwd=root, env=env, phase="app102-" + phase,
                                   timeout=min(timeout, remaining))
        if not result.ok:
            print("APP102_" + phase.upper().replace("-", "_") + "=FAIL", flush=True)
            raise ValueError("CONTROL_APP102_PHASE")
        if phase == "node-version":
            need(re.fullmatch(rb"v22\.\d+\.\d+\s*", result.private_output), "CONTROL_APP102_NODE")
        print("APP102_" + phase.upper().replace("-", "_") + "=PASS", flush=True)


def review():
    meta=json.loads(review_file().read_text())
    repo=meta["repo"]
    execution = meta.get("execution") is True
    product_proof = meta.get("product_proof") is True
    navigation_diagnostic = meta.get("navigation_diagnostic") is True
    admin_proof = meta.get("admin_proof") is True
    release_proof = meta.get("release_proof") is True
    joint_proof = meta.get("joint_proof") is True
    vod_proof = meta.get("vod_proof") is True
    path=S01[repo][2] if repo in S01 else None if repo == UPDATES else PROFILES[repo][1]
    routing = meta.get("routing") is True
    root=Path.cwd(); gov=root.parent/"transient-gov-source"
    with tempfile.TemporaryDirectory(prefix="vf-native-control-") as d:
        env={"PATH":"/usr/local/bin:/usr/bin:/bin","HOME":d,"TMPDIR":d,"LANG":"C.UTF-8",
             "GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null","GIT_TERMINAL_PROMPT":"0"}
        def git_bytes(where,*args):
            return subprocess.check_output(["git","-C",str(where),*args],env=env,
                                           stderr=subprocess.DEVNULL,timeout=30)
        def git(where,*args): return git_bytes(where,*args).decode().strip()
        def clean(where): return not git(where,"status","--porcelain","--untracked-files=all")
        reviewed=meta.get("reviewed_blob")
        if vod_proof:
            need(repo==APP103_VOD_REPO and not any((joint_proof,release_proof,admin_proof,navigation_diagnostic,product_proof,execution,routing)),"CONTROL_FROZEN_IDENTITY")
            app103_vod_identity(meta,meta["reviewed_blobs"])
        if joint_proof:
            need(repo==APP102_REPO and not any((release_proof,admin_proof,navigation_diagnostic,product_proof,execution,routing)),"CONTROL_FROZEN_IDENTITY")
            app102_joint_identity(meta,meta["reviewed_blobs"])
        if release_proof:
            need(repo==APP101_REPO and not execution and not routing and not admin_proof and not product_proof and not navigation_diagnostic,"CONTROL_FROZEN_IDENTITY")
            app101_release_identity(meta,meta["reviewed_blobs"])
        if admin_proof:
            need(repo==APP101_REPO and not execution and not routing and not product_proof and not navigation_diagnostic,"CONTROL_FROZEN_IDENTITY")
            app101_admin_identity(meta,meta["reviewed_blobs"])
        if navigation_diagnostic:
            need(repo == APP101_REPO and not execution and not routing and not product_proof, "CONTROL_FROZEN_IDENTITY")
            app101_diagnostic_identity(meta, meta["reviewed_blobs"])
        if product_proof:
            need(repo == APP101_REPO and not execution and not routing, "CONTROL_FROZEN_IDENTITY")
            app101_proof_identity(meta, meta["reviewed_blobs"])
        need(vod_proof or joint_proof or release_proof or admin_proof or navigation_diagnostic or product_proof or (execution and not routing and set(meta["reviewed_blobs"]) == set(meta["paths"])
              and execution_scope(repo, set(meta["paths"]))) or
             (routing and repo in S01 and set(meta["reviewed_blobs"]) == set(meta["paths"])
              and set(meta["paths"]) & ROUTING and set(meta["paths"]) <= ROUTING | {path}) or
             (repo==APP101_REPO and
              set(meta.get("reviewed_blobs",{}))==set(app101_profile(meta.get("pr")))) or
             (repo==APP102_REPO and set(meta.get("reviewed_blobs",{}))==APP102_PATHS) or
             (repo in PROFILES and ((meta["head"],meta["tree"])==PROFILES[repo][6:8] or
             (repo=="site-web" and isinstance(reviewed,str) and re.fullmatch(r"[0-9a-f]{40}",reviewed)))),
             "CONTROL_FROZEN_IDENTITY")
        need(git(root,"rev-parse","HEAD")==meta["head"] and
             git(root,"rev-parse","HEAD^{tree}")==meta["tree"],"CONTROL_CHECKOUT_SOURCE")
        need(git(root,"rev-parse","refs/remotes/origin/main")==meta["base"] and
             git(root,"merge-base",meta["base"],meta["head"])==meta["base"],"CONTROL_CHECKOUT_BASE")
        need(git(root,"remote","get-url","origin") in {"https://github.com/llhzx2018/"+repo,
                                                       "https://github.com/llhzx2018/"+repo+".git"},"CONTROL_CHECKOUT_ORIGIN")
        need(git(gov,"rev-parse","HEAD")==meta["gov_main"] and
             git(gov,"remote","get-url","origin") in {"https://github.com/"+GOV,"https://github.com/"+GOV+".git"},
             "CONTROL_CHECKOUT_GOV")
        need(clean(root) and clean(gov),"CONTROL_DIRTY_CHECKOUT")
        print("NATIVE_CONTROL_EXACT_CHECKOUT=PASS",flush=True)
        delta=git(root,"diff","--name-status","--no-renames",meta["base"],meta["head"])
        if vod_proof:
            expected={"M\t"+p for p in app103_vod_identity(meta,meta["reviewed_blobs"])[2]}
        elif joint_proof:
            expected={("A" if status=="added" else "M")+"\t"+p for p,status in app102_joint_identity(meta,meta["reviewed_blobs"]).items()}
        elif release_proof:
            delta_scope=APP101_ISSUED_CANONICAL_DIFF if meta["head"]==APP101_ISSUED_CANONICAL_IDENTITY[1] else APP101_ISSUED_DIFF if meta["head"]==APP101_ISSUED_IDENTITY[1] else APP101_RELEASE_DIFF
            expected={("A" if status=="added" else "M")+"\t"+p for p,status in delta_scope.items()}
        elif admin_proof:
            delta_scope=app101_admin_identity(meta,meta["reviewed_blobs"])
            expected={("A" if status=="added" else "M")+"\t"+p for p,status in delta_scope.items()}
        elif navigation_diagnostic:
            expected={"M\t"+p for p in APP101_DIAGNOSTIC_DIFF}
        elif product_proof:
            expected={("A" if status=="added" else "M")+"\t"+p for p,status in APP101_PROOF_DIFF.items()}
        elif routing or execution:
            expected={"M\t"+p for p in meta["reviewed_blobs"]}
        elif repo==APP101_REPO:
            expected={("A" if status=="added" else "M")+"\t"+p for p,status in app101_profile(meta["pr"]).items()}
        else:
            expected={"M\t"+p for p in APP102_PATHS} if repo==APP102_REPO else {"M\t"+path}
        need(set(delta.splitlines())==expected and len(delta.splitlines())==len(expected),
             "CONTROL_EXACT_DIFF")
        print("NATIVE_CONTROL_EXACT_DIFF=PASS",flush=True)
        if vod_proof:
            app103_vod_review(root,gov,env,meta,git_bytes)
        elif joint_proof:
            app102_joint_review(root,gov,env,meta,git_bytes)
        elif release_proof:
            if meta["head"]==APP101_ISSUED_CANONICAL_IDENTITY[1]:
                app101_issued_canonical_review(root,gov,env,meta,git_bytes)
            elif meta["head"]==APP101_ISSUED_IDENTITY[1]:
                app101_issued_review(root,gov,env,meta,git_bytes)
            else:
                app101_release_review(root,gov,env,meta,git_bytes)
        elif admin_proof:
            app101_admin_review(root,gov,env,meta,git_bytes)
        elif navigation_diagnostic:
            app101_diagnostic_review(root,gov,env,meta,git_bytes)
        elif product_proof:
            app101_product_proof_review(root,gov,env,meta,git_bytes)
        elif execution:
            execution_review(root,gov,env,meta,git_bytes)
        elif routing:
            routing_review(root,gov,env,meta,git_bytes)
        elif repo==APP101_REPO:
            app101_review(root,gov,env,meta,git_bytes)
        elif repo==APP102_REPO:
            app102_review(root,gov,env,meta,git_bytes)
        else:
            check_workflow(git_bytes(root,"show",meta["base"]+":"+path),(root/path).read_bytes(),repo,root,env,reviewed=reviewed)
        need(clean(root) and clean(gov),"CONTROL_DIRTY_CHECKOUT")
        print("NATIVE_CONTROL_WORKFLOW_AND_INLINE_SYNTAX=PASS")
        print("NATIVE_CONTROL_EXACT_SOURCE="+meta["head"]+";TREE="+meta["tree"]+";BASE="+meta["base"])
    print("NATIVE_CONTROL_REVIEW=PASS;NATIVE_LOCK=NOT_PROVEN;PRODUCT=NOT_PROVEN")

def failure_code(exc):
    # Only trusted internal fixed categories. Never print a raw parser error,
    # subprocess stderr, candidate text, private path or credential.
    allowed = frozenset({
        "CONTROL_PROFILE","CONTROL_FROZEN_IDENTITY","CONTROL_DIFF","CONTROL_FROZEN_BLOB",
        "CONTROL_LOCATOR_SCOPE","CONTROL_MOBILE_HELPER_PIN","CONTROL_APP101_MAINTENANCE_SCOPE",
        "CONTROL_DRIFT_SCOPE","CONTROL_ROUTING","CONTROL_APP103_PHASE","CONTROL_ADAPTER_SCOPE",
        "CONTROL_REVIEW_INVENTORY","CONTROL_SOURCE_REVIEW",
        "CONTROL_READ_ONLY","CONTROL_TRIGGER","CONTROL_PRESERVE_EXISTING","CONTROL_JOB_SCOPE",
        "CONTROL_RUNNER","CONTROL_OWNER_GATE","CONTROL_PHASES","CONTROL_NO_EXTERNAL_ACTION",
        "CONTROL_CHECKOUT_ACTIONS","CONTROL_RUNTIME_INPUTS",
        "CONTROL_SHELL_SYNTAX","CONTROL_PYTHON_COVERAGE","CONTROL_LOCK_FUNCTIONS",
        "CONTROL_LOCK_BOUNDARY","CONTROL_LOCK_COVERAGE","CONTROL_SYNTAX",
        "CONTROL_CHECKOUT_SOURCE","CONTROL_CHECKOUT_BASE","CONTROL_CHECKOUT_ORIGIN",
        "CONTROL_CHECKOUT_GOV","CONTROL_DIRTY_CHECKOUT","CONTROL_EXACT_DIFF",
        "CONTROL_APP102_TEST_SCOPE","CONTROL_APP102_NODE","CONTROL_APP102_TIMEOUT","CONTROL_APP102_PHASE","CONTROL_APP101_PHASE",
        "CONTROL_REPO","CONTROL_MAIN","CONTROL_PR_LOOKUP","CONTROL_PR_UNIQUE","CONTROL_EXACT_PR",
        "CONTROL_ANCESTRY","CONTROL_BASE_TREE","CONTROL_ONLY_DIFF","CONTROL_PR_DIFF",
        "CONTROL_REGULAR_BLOB","CONTROL_GOV_REPO","CONTROL_GOV_MAIN","CONTROL_SOURCE","CONTROL_MANIFEST","CONTROL_APP103_PHASE",
        "GITHUB_ACTIONS_CREDENTIAL_NOT_INJECTED","UNTRUSTED_GITHUB_REDIRECT","GIT_COMMIT_TREE"
    })
    from shared_test_router import InvalidTask
    if type(exc) is InvalidTask and str(exc) == "GITHUB_API_ENDPOINT_UNSAFE":
        return "CONTROL_LOCAL_ENDPOINT_SCOPE"
    if type(exc) is ValueError and str(exc) in allowed:
        return str(exc)
    if isinstance(exc, subprocess.TimeoutExpired): return "CONTROL_PROCESS_TIMEOUT"
    if isinstance(exc, subprocess.CalledProcessError): return "CONTROL_PROCESS_EXIT"
    if isinstance(exc, ImportError): return "CONTROL_IMPORT"
    if isinstance(exc, OSError): return "CONTROL_OS"
    if isinstance(exc, KeyError): return "CONTROL_REQUIRED_FIELD"
    return "UNCLASSIFIED"
