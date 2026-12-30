"""Read-only common issued evidence. No credential, network or write authority.

Inputs must come from the existing independently admitted owning readers.
Metadata agreement is not actual download, client consumption or Owner GO.
"""
from scripts import shared_private_publisher as p

# Product differences only. Repository IDs and full asset sets are owned by
# Publisher.PROFILES; channel paths and package roles are not inferred from input.
ROUTES = {
    "APP01": ("projects/P01-PERMANENT.json", "VF_Start_V{v}_UPDATE.zip", None),
    "APP02": ("projects/P02-PERMANENT.json", "VF_Library_V{v}_UPDATE.zip", None),
    "APP03": ("projects/P04-PERMANENT.json", "VF_Infra_V{v}_UPDATE.zip", None),
    "APP06": ("projects/P08-ADOPS-PERMANENT.json", "VF_AdOps_V{v}_UPDATE.zip", None),
    "APP07": ("updates/channel.json", "vf-startnew-atomic-v{v}.zip", None),
    "APP08": ("projects/VF-DOC-PERMANENT.json", "vf-doc-{v}-atomic.zip", None),
    "APP101": ("projects/S01-C01-PERMANENT.json", "vf-tools-theme_V{v}.zip", ("THEME", "vf-tools-theme")),
    "APP102": ("projects/S01-C02-PERMANENT.json", "vf-tools-ops_V{v}.zip", ("PLUGIN", "vf-ops")),
    "APP103": ("projects/S01-C03-PERMANENT.json", "vf-tools-m3u8_V{v}.zip", ("PLUGIN", "vf-tool-m3u8")),
}
VERSION = r"(?:0|[1-9][0-9]{0,7})(?:\.(?:0|[1-9][0-9]{0,7})){2}"


def channel_owner(project):
    p.need(isinstance(project, str) and project in ROUTES, "ISSUED_PROFILE")
    return project if project == "APP07" else "SYS02"


def version_tuple(value):
    p.need(p.match(VERSION, value), "ISSUED_VERSION")
    return tuple(map(int, value.split(".")))


def release_assets(project, version, release):
    """Verify the entire already approved asset-name inventory, not just a hit."""
    p.need(project in ROUTES and isinstance(release, dict), "ISSUED_PROFILE")
    version_tuple(version)
    rows = release.get("assets")
    names = p.names(project, version)
    p.need(isinstance(rows, list) and len(rows) == len(names)
           and all(isinstance(x, dict) and isinstance(x.get("name"), str)
                   and p.pos(x.get("id")) and p.pos(x.get("size"))
                   and p.match(r"sha256:[0-9a-f]{64}", x.get("digest"))
                   and x.get("state") == "uploaded" for x in rows)
           and {x["name"] for x in rows} == names
           and len({x["id"] for x in rows}) == len(rows), "ISSUED_ASSET_INVENTORY")
    return {x["name"]: x for x in rows}


def manifest_asset(rows, manifest, prefix="asset"):
    name = manifest.get(prefix + "_name")
    p.need(isinstance(name, str) and name in rows, "ISSUED_ASSET_NAME")
    spec = {"id": manifest.get(prefix + "_id"), "bytes": manifest.get(prefix + "_bytes"),
            "sha256": manifest.get(prefix + "_sha256")}
    p.need(p.pos(spec["id"]) and p.pos(spec["bytes"]) and p.match(p.DIGEST, spec["sha256"]),
           "ISSUED_ASSET_SPEC")
    p.asset_receipt(rows[name], name, spec, spec["id"])
    return spec


def same_repo(row, name, rid):
    p.need(isinstance(row, dict) and type(row.get("id")) is int and row["id"] == rid
           and row.get("full_name") == name and row.get("private") is True
           and row.get("default_branch") == "main", "ISSUED_REPOSITORY")


def manifest_identity(project, path, manifest):
    """Shared pre-issue and post-issue facts. No provider IDs are invented."""
    p.need(project in ROUTES and isinstance(manifest, dict), "ISSUED_PROFILE")
    route, package, wp = ROUTES[project]
    repo, rid, protocol, _ = p.profile(project)
    cid = p.profile(channel_owner(project))[1]
    m = manifest
    project_id = "S01" if wp else {"APP07":"P01_STARTNEW", "APP08":"VF-DOC"}.get(project, protocol)
    component = protocol if wp else "APP"
    fixed = {"schema_version": "wp-component-1.0" if wp else "1.0",
             "project_id": project_id, "component_id": component, "enabled": True,
             "identity_mode": "permanent-v1", "repository_id": rid, "channel_repository_id": cid,
             "backup_required": True, "rollback_supported": True}
    p.need(path == route and all(type(m.get(k)) is type(v) and m[k] == v for k,v in fixed.items()),
           "ISSUED_MANIFEST_IDENTITY")
    # Manifest repository is a display locator, never the trusted routing key.
    # APP07's issued client still carries its historical protocol locator.
    locator = m.get("repository")
    p.need(locator == repo or (project == "APP07" and locator == "llhzx2018/vf-startnew"),
           "ISSUED_REPOSITORY_LOCATOR")
    version = m.get("target_version")
    target = version_tuple(version)
    sources = m.get("from_versions")
    p.need(isinstance(sources, list) and 1 <= len(sources) <= 32
           and all(version_tuple(s) < target for s in sources)
           and len(set(sources)) == len(sources)
           and ("current_version" not in m or m["current_version"] in sources),
           "ISSUED_SOURCE_VERSIONS")
    p.need(isinstance(m.get("schema_from"), str) and bool(m["schema_from"])
           and m.get("schema_to") == m["schema_from"], "ISSUED_SCHEMA_NEUTRAL")
    if wp:
        p.need((m.get("component_type"), m.get("package_slug")) == wp
               and m.get("runtime_contract") == "VF_WP_COMPONENT_RUNTIME_AUTHORITY_V1"
               and p.pos(m.get("runtime_files")) and p.match(p.DIGEST, m.get("runtime_fingerprint")),
               "ISSUED_WP_RUNTIME")
    else:
        p.need(m.get("update_type") == "ATOMIC", "ISSUED_ATOMIC")
    if project in ("APP06", "APP07"):
        p.need(m.get("production_auto_apply") is False, "ISSUED_PRODUCTION_BOUNDARY")
    if project == "APP06":
        p.need(m.get("project_slug") == "vf-adops" and m.get("channel") == "stable"
               and m.get("signature_required") is False
               and m.get("target_sha") == m.get("release_product_commit")
               and p.match(p.HEX, m.get("source_sha"))
               and m.get("source_sha") != m.get("target_sha")
               and p.match(p.DIGEST, m.get("source_full_manifest_sha256")), "ISSUED_ADOPS")
    if project == "APP07":
        p.need(m.get("project_key") == "P01_STARTNEW" and m.get("artifact_type") == "vf-startnew-atomic-v1"
               and m.get("version") == version and m.get("supported_from") == sources
               and m.get("source_sha") == m.get("release_product_commit")
               and p.match(p.HEX, m.get("from_source_sha"))
               and m.get("from_source_sha") != m.get("source_sha")
               and all(type(m.get(a)) is type(m.get(b)) and m.get(a) == m.get(b)
                       for a,b in (("release_asset","asset_name"),("release_asset_id","asset_id"),
                                   ("release_asset_bytes","asset_bytes"),("release_asset_sha256","asset_sha256"))),
               "ISSUED_STARTNEW")
    source, tree = m.get("release_product_commit"), m.get("release_product_tree")
    p.need(p.match(p.HEX, source) and p.match(p.HEX, tree)
           and m.get("release_tag") == "v"+version and m.get("asset_name") == package.format(v=version),
           "ISSUED_SOURCE_IDENTITY")
    if project == "APP06":
        p.need(m.get("full_asset_name") == "VF_AdOps_V"+version+"_FULL.zip", "ISSUED_ADOPS_FULL")
    return source, tree, version


def issued_metadata(project, path, manifest, product_repo, channel_repo, release, tag, commit):
    """Return bounded observed identity only; never call a writer or accept GO.

    The caller still validates canonical manifest bytes, actual Git channel
    state and complete candidate diff, owning schema/runtime, original bytes
    and actual installed-client positive/negative behavior in existing gates.
    """
    m = manifest
    source, tree, version = manifest_identity(project, path, m)
    repo, rid = p.profile(project)[:2]
    ch, cid = p.profile(channel_owner(project))[:2]
    same_repo(product_repo, repo, rid)
    same_repo(channel_repo, ch, cid)
    p.need(p.pos(m.get("release_id")), "ISSUED_SOURCE_IDENTITY")
    p.need(isinstance(tag, dict) and tag.get("ref") == "refs/tags/v"+version
           and isinstance(tag.get("object"), dict) and tag["object"].get("type") == "commit"
           and tag["object"].get("sha") == source and isinstance(commit, dict)
           and commit.get("sha") == source and isinstance(commit.get("tree"), dict)
           and commit["tree"].get("sha") == tree, "ISSUED_TAG_TREE")
    p.release_identity(release, "v"+version, source, False, m["release_id"])
    p.need(isinstance(m.get("released_at"), str) and bool(m["released_at"])
           and release.get("published_at") == m["released_at"], "ISSUED_PUBLISHED_AT")
    rows = release_assets(project, version, release)
    spec = manifest_asset(rows, m)
    if project == "APP06":
        full = manifest_asset(rows, m, "full_asset")
        p.need(full["id"] != spec["id"], "ISSUED_ADOPS_FULL")
    return {"project": project, "repository_id": rid, "channel_repository_id": cid,
            "version": version, "source": source, "tree": tree, "release_id": m["release_id"],
            "asset_id": spec["id"], "bytes": spec["bytes"], "sha256": spec["sha256"],
            "observation": "METADATA_MATCH", "client_consumption": "NOT_PROVEN",
            "authorization": "NOT_GRANTED"}


def current_issued_readback(api, project, registry):
    """Existing admitted reader only: exact current channel, official package bytes.

    No candidate preparation, extraction, runtime execution, release or channel
    writes. A historical release can be current even if product main advanced.
    """
    p.need(project in ROUTES, "ISSUED_PROFILE")
    p.registry_scope(registry, project)
    repo, rid, _, _ = p.profile(project)
    channel_project = channel_owner(project)
    p.registry_scope(registry, channel_project)
    ch, cid = p.profile(channel_project)[:2]
    product_repo, channel_repo = p.get(api, repo), p.get(api, ch)
    same_repo(product_repo, repo, rid)
    same_repo(channel_repo, ch, cid)
    main = p.get(api, ch, "/git/ref/heads/main").get("object", {}).get("sha")
    p.need(p.match(p.HEX, main), "ISSUED_CHANNEL_MAIN")
    channel_commit = p.get(api, ch, "/git/commits/" + main)
    tree = channel_commit.get("tree", {}).get("sha")
    p.need(channel_commit.get("sha") == main and p.match(p.HEX, tree), "ISSUED_CHANNEL_TREE")
    path = ROUTES[project][0]
    raw, pin = p.text_at(api, ch, tree, path)
    p.need(p.match(p.HEX, pin) and p.blob(raw.encode("utf-8")) == pin, "ISSUED_CHANNEL_BLOB")
    m = p.load(raw)
    p.need(isinstance(m, dict), "ISSUED_MANIFEST_IDENTITY")
    version_tuple(m.get("target_version"))
    tag_name = "v" + m["target_version"]
    source = m.get("release_product_commit")
    p.need(p.match(p.HEX, source), "ISSUED_SOURCE_IDENTITY")
    tag = p.get(api, repo, "/git/ref/tags/" + tag_name)
    release = p.get(api, repo, "/releases/tags/" + tag_name)
    commit = p.get(api, repo, "/git/commits/" + source)
    receipt = issued_metadata(project, path, m, product_repo, channel_repo, release, tag, commit)
    p.need(receipt["bytes"] <= p.MAX_FILE, "ISSUED_ASSET_LIMIT")
    p.remote_bytes(api, repo, receipt["asset_id"], receipt)
    # Recheck the same visible immutable identity and channel head after bytes.
    p.need(p.get(api, repo, "/git/ref/tags/" + tag_name) == tag, "ISSUED_TAG_DRIFT")
    final_release = p.get(api, repo, "/releases/tags/" + tag_name)
    def immutable_assets(rel):
        return {name: {k: row[k] for k in ("name", "id", "size", "digest", "state")}
                for name, row in release_assets(project, receipt["version"], rel).items()}
    p.need(issued_metadata(project, path, m, product_repo, channel_repo,
                          final_release, tag, commit) == receipt
           and immutable_assets(release) == immutable_assets(final_release), "ISSUED_RELEASE_DRIFT")
    p.main_is(api, ch, main)
    return dict(receipt, observation="OFFICIAL_PACKAGE_BYTES_MATCH")
