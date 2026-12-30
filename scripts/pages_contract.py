"""Pure exact Pages request contract; no YAML or provider dependency."""
from __future__ import annotations

import re
import json
from pathlib import Path
from datetime import datetime
from types import MappingProxyType

REPO = "llhzx2018/system-runner-public"
REPO_ID = 1334918847
OWNER = "llhzx2018"
OWNER_ID = 211045687
TARGETS = {
    "D01": ("llhzx2018/dev-ui", 1480367609, "vf-ui"),
    "W01": ("llhzx2018/site-products", 1482052934, "vf-app"),
}
# Stable logical request identity; only the live numeric repository lookup may
# select an allowed canonical checkout/API name. Never use rename as 403 fallback.
W01_NAMES = frozenset(("llhzx2018/site-products", "llhzx2018/site-web"))

# One reviewed static deployment registry. Target labels are identifiers,
# never arbitrary Provider URLs, repository names or credentials from requests.
def load_site_config(raw):
    def need(ok):
        if not ok:
            raise ValueError("PAGES_TARGET_REGISTRY")
    def pairs(items):
        result = {}
        for k, v in items:
            need(k not in result)
            result[k] = v
        return result
    data = json.loads(raw, object_pairs_hook=pairs)
    need(type(data) is dict and set(data) == {"schema","sites"}
         and data["schema"] == "vf.pages.targets/1" and type(data["sites"]) is list
         and 0 < len(data["sites"]) <= 100)
    result, ids, projects, domains, repos = {}, set(), set(), set(), {}
    fields = {"target","site_id","repository","repository_id","pages_project",
              "custom_domain","source_dir","sync_policy","profile","hold_prefix",
              "gov_policy","native_workflow","verifier"}
    def match(value, pattern):
        return isinstance(value,str) and re.fullmatch(pattern,value) is not None
    for row in data["sites"]:
        need(type(row) is dict and set(row) == fields)
        t, sid, project, domain = (row[k] for k in ("target","site_id","pages_project","custom_domain"))
        need(match(t,r"[A-Z][A-Z0-9_]{2,39}") and t not in result and t not in TARGETS
             and match(sid,r"[a-z][a-z0-9-]{0,23}") and sid not in ids
             and match(project,r"vf-[a-z][a-z0-9-]{0,30}") and project != "vf-ui" and project not in projects
             and match(domain,r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}")
             and not domain.endswith(".pages.dev") and domain != "ui.lanlihong.com" and domain not in domains)
        repo, rid = row["repository"], row["repository_id"]
        need(match(repo,r"llhzx2018/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}")
             and repo not in (REPO,"llhzx2018/gov-doc","llhzx2018/dev-ui")
             and type(rid) is int and rid > 0 and all((repo == k) == (rid == v) for k,v in repos.items()))
        need(match(row["source_dir"],r"sites/"+re.escape(sid)+r"/(?:source|portal)")
             and match(row["gov_policy"],r"projects/current/[A-Za-z0-9_]+/02_CURRENT\.md")
             and match(row["hold_prefix"],r"[A-Z][A-Z0-9]{1,15}")
             and match(row["verifier"],r"tests/[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*\.mjs")
             and (row["native_workflow"] is None or match(row["native_workflow"],r"[A-Za-z0-9_-]+\.yml"))
             and row["profile"] in ("catalog","compiled","static")
             and row["sync_policy"] in ("manual-reviewed-catalog","release-only")
             and (row["profile"] == "catalog") == (row["sync_policy"] == "manual-reviewed-catalog"))
        # APP's catalog is a product-specific producer, not the generic static uploader.
        need(row["profile"] != "catalog" or t == "W01_APP")
        ids.add(sid); projects.add(project); domains.add(domain); repos[repo] = rid
        result[t] = MappingProxyType(dict(row))
    return MappingProxyType(result)


SITE_CONFIG = load_site_config((Path(__file__).resolve().parents[1]/"ops/pages/targets.json").read_text(encoding="utf-8"))

def site_config(target):
    if target not in SITE_CONFIG:
        raise ValueError("UNREGISTERED_PAGES_TARGET")
    return SITE_CONFIG[target]

def site_bindings(registry):
    return MappingProxyType({key:(r["site_id"],r["pages_project"],r["site_id"]+"-v",
                                  r["sync_policy"]=="manual-reviewed-catalog")
                             for key,r in registry.items()})

WEB01_SITES = site_bindings(SITE_CONFIG)


def web01_site_binding(target, version):
    require(isinstance(target, str) and target in WEB01_SITES, "WEB01_SITE_TARGET")
    require(isinstance(version, str) and re.fullmatch(
        r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", version),
        "WEB01_FORMAL_VERSION")
    site, project, prefix, hourly = WEB01_SITES[target]
    row = site_config(target)
    tag = prefix + version
    return {"target": target, "site_id": site, "repository": row["repository"],
            "repository_id": row["repository_id"], "pages_project": project,
            "tag": tag, "asset_name": "vf-" + site + "-site-" + tag + ".zip",
            "hourly": hourly}


def verified_repository(target, metadata):
    if target in WEB01_SITES:
        row = site_config(target)
        expected, repository_id = row["repository"], row["repository_id"]
    else:
        require(target in TARGETS, "OWNING_TARGET")
        expected, repository_id, _ = TARGETS[target]
    names = W01_NAMES if target == "W01" else frozenset((expected,))
    require(isinstance(metadata, dict) and type(metadata.get("id")) is int
            and metadata["id"] == repository_id and metadata.get("full_name") in names
            and metadata.get("private") is True and metadata.get("default_branch") == "main",
            "OWNING_PRIVATE_IDENTITY")
    return metadata["full_name"]

HEX = r"[a-f0-9]{40}"
REQUEST = re.compile(
    rf"VF-S03-PAGES-V1 TARGET=(D01|W01) ACTION=(deploy|rollback)"
    rf" VERSION=((?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))"
    rf" SOURCE=({HEX}) TREE=({HEX}) RELEASE=([1-9][0-9]{{0,14}})"
    rf" ASSET=([1-9][0-9]{{0,14}}) BYTES=([1-9][0-9]{{0,8}})"
    rf" SHA256=([a-f0-9]{{64}}) PR=([1-9][0-9]{{0,9}})"
    rf" GOV=({HEX}) OWNING=({HEX}) CONTROL=({HEX})"
)
FIELDS = ("target", "action", "version", "source", "tree", "release", "asset",
          "bytes", "sha256", "pr", "gov", "owning", "control")

DIRECT_STATIC_REQUEST = re.compile(
    rf"VF-S03-PAGES-V1 TARGET=([A-Z][A-Z0-9_]{{2,39}}) ACTION=(deploy)"
    rf" VERSION=((?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))"
    rf" SOURCE=({HEX}) TREE=({HEX}) BYTES=([1-9][0-9]{{0,8}})"
    rf" SHA256=([a-f0-9]{{64}}) HOLD=({HEX}) GOV=({HEX}) OWNING=({HEX})"
    rf" CONTROL=({HEX}) PROJECT_SHA256=([a-f0-9]{{64}})"
)
DIRECT_STATIC_FIELDS = ("target","action","version","source","tree","bytes","sha256",
                        "hold","gov","owning","control","project_sha256")


def require(condition, label):
    if not condition:
        raise ValueError(label)


def owner(user):
    return isinstance(user, dict) and user.get("login") == OWNER and user.get("id") == OWNER_ID


def parse_request(body):
    match = REQUEST.fullmatch(body) if isinstance(body, str) else None
    require(match, "EXACT_REQUEST")
    result = dict(zip(FIELDS, match.groups()))
    # Owner 2026-12-08: DEV01 standalone public Pages write/rollback is retired.
    # Keep TARGETS["D01"] strictly as historical provider identity for prior evidence.
    require(result["target"] != "D01", "DEV01_PUBLIC_PAGES_RETIRED")
    result.update(zip(("repository", "repository_id", "pages_project"), TARGETS[result["target"]]))
    return result


def parse_direct_static_request(body):
    """Exact retained tested static artifact; no Tag/Release/Asset/PR prerequisite."""
    m = DIRECT_STATIC_REQUEST.fullmatch(body) if isinstance(body, str) else None
    require(m is not None, "DIRECT_STATIC_REQUEST")
    q = dict(zip(DIRECT_STATIC_FIELDS, m.groups()))
    q.update(web01_site_binding(q["target"], q["version"]))
    q["delivery_mode"] = "retained-static"
    require(int(q["bytes"]) < 50_000_000, "DIRECT_STATIC_BYTES")
    return q


def parse_deploy_request(body):
    # Mutable legacy main is not the fixed-tag production admission.
    return parse_request(body)


def parse_web01_fixed_request(body):
    """New site namespace is accepted only by the fixed-control router."""
    m = re.fullmatch(r"(VF-S03-PAGES-V1 TARGET=)(W01_APP|W01_DEV)( .+) PROJECT_SHA256=([a-f0-9]{64})(?: FROM_DEPLOYMENT=([a-zA-Z0-9-]{8,80}) FROM_SOURCE=([a-f0-9]{40}) TO_DEPLOYMENT=([a-zA-Z0-9-]{8,80}))?", body)
    require(m is not None, "WEB01_FIXED_REQUEST")
    q = parse_request(m[1] + "W01" + m[3])
    q.update(web01_site_binding(m[2], q["version"]))
    q["project_sha256"] = m[4]
    require((q["action"] == "rollback") == (m[5] is not None), "WEB01_ROLLBACK_BASELINE")
    if q["action"] == "rollback":
        require(m[6] != q["source"] and m[5] != m[7], "WEB01_ROLLBACK_DISTINCT")
        q.update(from_deployment=m[5], from_source=m[6], to_deployment=m[7])
    return q


def validate_event(event, context, live_comment, now, designated_pr, parser=parse_request):
    """Pure admission fixture; caller must independently obtain authoritative live data.
    A successful fixture is NOT deployment authority or proof of platform protection.
    """
    require(context.get("repository") == REPO and context.get("repository_id") == REPO_ID,
            "REPOSITORY")
    require(context.get("event_name") == "issue_comment" and
            context.get("ref") == "refs/heads/main" and context.get("run_attempt") == 1 and
            context.get("actor") == OWNER and context.get("triggering_actor") == OWNER,
            "OWNER_MAIN_SINGLE_ATTEMPT")
    require(owner(event.get("sender")) and event.get("action") == "created", "OWNER_EVENT")
    issue = event.get("issue", {})
    require(isinstance(designated_pr, int) and designated_pr > 0 and
            issue.get("number") == designated_pr and issue.get("pull_request") and
            issue.get("state") == "closed", "DESIGNATED_CONTROL_PR")
    comment = event.get("comment", {})
    require(owner(comment.get("user")) and comment.get("author_association") == "OWNER" and
            isinstance(comment.get("id"), int) and comment["id"] > 0 and
            comment.get("created_at") == comment.get("updated_at"), "OWNER_CREATED_COMMENT")
    require(owner(live_comment.get("user")) and live_comment.get("author_association") == "OWNER" and
            all(live_comment.get(k) == comment.get(k) for k in
                ("id", "body", "created_at", "updated_at")), "LIVE_COMMENT")
    try:
        created = datetime.fromisoformat(comment["created_at"].replace("Z", "+00:00"))
        age = (now - created).total_seconds()
    except (KeyError, TypeError, ValueError, AttributeError):
        raise ValueError("STALE") from None
    require(0 <= age <= 3600, "STALE")
    result = parser(comment.get("body"))
    require(context.get("sha") == result["control"] and
            context.get("live_main") == result["control"], "TRUSTED_EXACT_MAIN")
    return result



def parse_probe(body):
    match = re.fullmatch(r"VF-S03-PAGES-READONLY-V1 TARGET=(D01|W01) CONTROL=([a-f0-9]{40})", body) if isinstance(body, str) else None
    require(match, "EXACT_READONLY_REQUEST")
    require(match[1] != "D01", "DEV01_PUBLIC_PAGES_RETIRED")
    return {"target": match[1], "control": match[2]}
