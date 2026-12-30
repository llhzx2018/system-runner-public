"""Pages formal-release admission, intentionally free of Cloudflare capability.

Only normal, merged-main formal releases are supported by this adapter.
Historical source-equivalence exceptions require separate owning adoption.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import stat
import zipfile

from scripts.pages_contract import TARGETS, WEB01_SITES, require, verified_repository, web01_site_binding, site_config

D01_ASSET = re.compile(r"assets/[A-Za-z0-9_.-]+\.(js|css|svg|png|jpe?g|ico|webp|woff2|gif)")
D01_ROOT = {"index.html", "release.json", "robots.txt"}
# W01's current issued template contract; future inventory changes require review.
W01_BASE = {"index.html", "style.css", "app.js", "catalog.js", "_headers", "robots.txt", "catalog.json"}
W01_FILES = W01_BASE | {"routes.js", "productPage.js"}
W01_V5 = W01_FILES | {"d01-portal.css", "d01-islands.js", "d01-islands.css", "vue-license.txt",
                      "applicationGuides.js", "serviceGuides.js", "wordpressGuides.js", "terminalGuides.js"}
W01_VERSIONED = {"0.3.0": W01_BASE, "0.4.0": W01_FILES, "0.5.0": W01_V5}

def w01_inventory(q):
    names=W01_VERSIONED.get(q.get("version"))
    require(names is not None, "W01_UNKNOWN_ISSUED_TEMPLATE")
    return names

SECRET = re.compile(rb"gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{50,}|"
                    rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|AKIA[A-Z0-9]{16}")
MAX_FILE = 25 * 1024 * 1024
MAX_TOTAL = 100 * 1024 * 1024


def verify_release_metadata(q, repo, tag, commit, release):
    """Independent byte-proof metadata only, not complete production admission."""
    version, source = q["version"], q["source"]
    verified_repository(q["target"], repo)
    if q["target"] in WEB01_SITES:
        binding = web01_site_binding(q["target"], version)
        require(all(q.get(k) == binding[k] for k in
                    ("site_id", "repository", "repository_id", "pages_project")),
                "WEB01_SITE_BINDING")
        require(re.fullmatch(r"[a-f0-9]{40}", source)
                and re.fullmatch(r"[a-f0-9]{40}", q["tree"])
                and re.fullmatch(r"[a-f0-9]{64}", q["sha256"])
                and all(re.fullmatch(r"[1-9][0-9]{0,14}", q[k])
                        for k in ("release", "asset", "bytes", "pr"))
                and int(q["bytes"]) < 50_000_000, "WEB01_RELEASE_INPUT")
        tag_name, name = binding["tag"], binding["asset_name"]
    else:
        tag_name = "v" + version
        name = ("vf-ui-site-v" if q["target"] == "D01" else "vf-app-site-v") + version + ".zip"
    # Lightweight tags only in this initial adapter; annotated tags fail closed.
    require(tag.get("ref") == "refs/tags/" + tag_name and tag.get("object", {}).get("type") == "commit"
            and tag["object"].get("sha") == source, "FORMAL_TAG_SOURCE")
    require(commit.get("sha") == source and commit.get("tree", {}).get("sha") == q["tree"],
            "FORMAL_SOURCE_TREE")
    require(release.get("id") == int(q["release"]) and release.get("tag_name") == tag_name
            and release.get("target_commitish") == source and release.get("draft") is False
            and release.get("prerelease") is False, "FORMAL_RELEASE")
    matches = [a for a in release.get("assets", []) if a.get("name") == name]
    require(len(matches) == 1, "UNIQUE_SITE_ASSET")
    asset = matches[0]
    require(asset.get("id") == int(q["asset"]) and asset.get("state") == "uploaded"
            and asset.get("size") == int(q["bytes"]) and asset.get("digest") == "sha256:" + q["sha256"],
            "EXACT_SITE_ASSET")
    return name


def verify_release(q, repo, tag, commit, release, pr):
    name = verify_release_metadata(q, repo, tag, commit, release)
    expected_id = (TARGETS["W01"][1] if q["target"] in WEB01_SITES
                   else TARGETS[q["target"]][1])
    source = q["source"]
    require(pr.get("number") == int(q["pr"]) and pr.get("merged") is True
            and pr.get("merge_commit_sha") == source and pr.get("base", {}).get("ref") == "main"
            and pr["base"].get("repo", {}).get("id") == expected_id, "MERGED_RELEASE_PR")
    return name


def digest(data):
    return hashlib.sha256(data).hexdigest()


def web01_receipt(q):
    """Exact WEB01 versioned static delivery identity."""
    b = web01_site_binding(q["target"], q["version"])
    common = {"site_id":b["site_id"],"repository_id":b["repository_id"],
              "source":q["source"],"tree":q["tree"],"version":q["version"],
              "asset_name":b["asset_name"],"asset_bytes":int(q["bytes"]),
              "asset_sha256":q["sha256"]}
    if q.get("delivery_mode") == "retained-static":
        return {"schema":"vf.web.retained-static/1", **common, "hold":q["hold"]}
    return {"schema":"vf.web.formal-release/1", **common, "tag":b["tag"],
            "release_id":int(q["release"]),"asset_id":int(q["asset"])}


def web01_inventory(q, files):
    require(0 < len(files) <= 5000 and {"index.html","robots.txt","_headers"} <= files.keys(),
            "WEB01_REQUIRED_STATIC")
    require(b"noindex" in files["index.html"].lower() and b"disallow: /" in files["robots.txt"].lower()
            and all(s in files["_headers"].lower() for s in (b"content-security-policy",b"x-content-type-options",b"noindex")),
            "WEB01_PUBLIC_SECURITY")
    if q["target"] == "W01_APP":
        require(files.keys() == W01_V5, "WEB01_APP_INVENTORY")
    else:
        require("release.json" in files and "catalog.json" not in files, "WEB01_STATIC_INVENTORY")
        if site_config(q["target"])["profile"] == "compiled":
            require(any(n.startswith("assets/") and n.endswith(".js") for n in files)
                    and any(n.startswith("assets/") and n.endswith(".css") for n in files), "WEB01_DEV_INVENTORY")
        identity = json.loads(files["release.json"])
        require(identity.get("site_id") == q["site_id"] and identity.get("version") == q["version"]
                and identity.get("status") == "formal-eligible", "WEB01_DEV_FORMAL_IDENTITY")


def verify_web01_build_manifest(q, files, receipt, manifest):
    runtime_receipt = web01_receipt(q)
    b = web01_site_binding(q["target"], q["version"])
    # Original package provenance is source-bound and intentionally has no
    # GitHub Release/Asset IDs. It can be deployed directly when exact bytes,
    # source/tree, retained hold and provider target are independently verified.
    original = {"schema":"vf.web.formal-source/1","site_id":b["site_id"],
                "repository_id":b["repository_id"],"source":q["source"],"tree":q["tree"],
                "version":q["version"],"tag":b["tag"],"release_id":None,"asset_id":None,
                "asset_name":b["asset_name"],"asset_bytes":int(q["bytes"]),
                "asset_sha256":q["sha256"],"status":"formal-eligible-not-issued",
                "repository":q["repository"],"pages_project":q["pages_project"],
                "publisher_action":"INDEPENDENT_EXACT_OWNER_GO_REQUIRED"}
    require(receipt == original or
            (q.get("delivery_mode") != "retained-static" and receipt == runtime_receipt),
            "WEB01_FORMAL_RECEIPT")
    expected = {"schema":"vf.web.candidate-public/1","site_id":q["site_id"],
                "version":q["version"],"status":"candidate","file_count":len(files),
                "bytes":int(q["bytes"]),"sha256":q["sha256"],
                "files":{n:{"bytes":len(data),"sha256":digest(data)} for n,data in sorted(files.items())}}
    require(manifest == expected, "WEB01_ORIGINAL_BUILD_MANIFEST")
    return runtime_receipt


def verify_web01_original_sidecars(q, files, private):
    """Check immutable four-file package and derive the runtime delivery receipt.
    Caller must first verify the exact source/tree, retained hold or formal
    Release identity, and actual archive bytes. This helper grants no authority.
    """
    private = Path(private)
    name = web01_site_binding(q["target"], q["version"])["asset_name"]
    names = {name, "site-manifest.json", "RELEASE_PROVENANCE.json"}
    require({p.name for p in private.iterdir()} == names | {"SHA256SUMS"},
            "WEB01_ORIGINAL_PACKAGE_INVENTORY")
    require(all((private / n).is_file() and not (private / n).is_symlink()
                for n in names | {"SHA256SUMS"}), "WEB01_ORIGINAL_PACKAGE_FILE")
    sums = (private / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    expected = {digest((private / n).read_bytes()) + "  " + n for n in names}
    require(len(sums) == len(names) and set(sums) == expected, "WEB01_ORIGINAL_CHECKSUMS")
    return verify_web01_build_manifest(q, files,
        json.loads((private / "RELEASE_PROVENANCE.json").read_text()),
        json.loads((private / "site-manifest.json").read_text()))


def allowed_path(target, name):
    if target == "D01":
        return name in D01_ROOT or D01_ASSET.fullmatch(name) is not None
    if target in ("W01","W01_APP"):
        return name in W01_V5
    if target in WEB01_SITES:
        if name in {"index.html","robots.txt","_headers","release.json"}:
            return True
        return re.fullmatch(r"assets/(?:[A-Za-z0-9_-]+/){0,2}[A-Za-z0-9_-][A-Za-z0-9_.-]*\.(?:js|css|svg|png|jpe?g|webp|gif|ico|woff2?|txt|json)", name) is not None and not re.search(r"registry|secret|credential|private|(?:^|/)\.", name, re.I)
    return False


def checked_site(q, archive):
    """Verify exact original ZIP and return in-memory static files only.
    This is an additional handoff guard, not a replacement for owning validation.
    Never expose the original private ZIP, registry or release provenance in artifacts.
    """
    path = Path(archive)
    require(path.is_file() and not path.is_symlink() and path.stat().st_size == int(q["bytes"])
            and path.stat().st_size <= MAX_TOTAL, "SITE_BYTES")
    require(digest(path.read_bytes()) == q["sha256"], "SITE_SHA256")
    files, total = {}, 0
    with zipfile.ZipFile(path) as z:
        for item in z.infolist():
            name = item.filename
            mode = stat.S_IFMT(item.external_attr >> 16)
            require(name == item.orig_filename and name not in files and not item.is_dir()
                    and mode in (0, stat.S_IFREG) and not (item.flag_bits & 1)
                    and allowed_path(q["target"], name)
                    and not re.search(r"registry|secret|credential|private[-_]key", name, re.I)
                    and not any(part in ("", ".", "..") for part in name.split("/"))
                    and not PurePosixPath(name).is_absolute(), "SITE_PUBLIC_PATH")
            total += item.file_size
            require(item.file_size <= MAX_FILE and total <= MAX_TOTAL, "SITE_SIZE_LIMIT")
            data = z.read(item)
            require(len(data) == item.file_size and not SECRET.search(data), "SITE_CONTENT_DENIED")
            files[name] = data
    if q["target"] == "D01":
        require(D01_ROOT <= files.keys() and any(n.endswith(".js") for n in files)
                and any(n.endswith(".css") for n in files), "SITE_INVENTORY")
        identity = json.loads(files["release.json"])
        require(all(identity.get(k) == v for k, v in {
            "version": q["version"], "tag": "v" + q["version"], "source_commit": q["source"],
            "source_tree": q["tree"], "distribution_status": "formal-eligible",
            "artifact_role": "compiled-static-showcase", "private_site": True,
        }.items()) and b"Disallow: /" in files["robots.txt"]
            and b"noindex" in files["index.html"] and b"nofollow" in files["index.html"],
            "D01_SITE_IDENTITY")
    elif q["target"] in WEB01_SITES:
        web01_inventory(q, files)
    else:
        require(files.keys() == w01_inventory(q), "W01_ISSUED_INVENTORY")
    return files


def handoff_manifest(q, files):
    require(files and all(allowed_path(q["target"], name) for name in files), "HANDOFF_PATH")
    if q["target"] == "W01":
        require(files.keys() == w01_inventory(q), "W01_HANDOFF_INVENTORY")
    extra = {}
    artifact = q.get("asset")
    if q["target"] in WEB01_SITES:
        web01_inventory(q, files)
        extra = {k:q[k] for k in ("site_id","pages_project","version")}
        if q.get("delivery_mode") == "retained-static":
            extra.update(delivery_mode="retained-static", hold=q["hold"],
                         asset_name=q["asset_name"])
            artifact = q["hold"]
        else:
            extra["release"] = q["release"]
    return {**extra, "target": q["target"], "source": q["source"], "tree": q["tree"],
            "asset": artifact, "site_sha256": q["sha256"],
            "files": {name: {"bytes": len(data), "sha256": digest(data)}
                      for name, data in sorted(files.items())}}


def verify_handoff(q, root, manifest, expected_digest):
    """Rehash actual staged files, never execute uploaded content."""
    root = Path(root)
    require(root.is_dir() and not root.is_symlink(), "HANDOFF_ROOT")
    require(digest(json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode())
            == expected_digest, "HANDOFF_MANIFEST_HASH")
    files, total = {}, 0
    for path in root.rglob("*"):
        name = path.relative_to(root).as_posix()
        require(not path.is_symlink(), "HANDOFF_SYMLINK")
        if path.is_dir():
            require((q["target"] == "D01" and name == "assets") or
                    (q["target"] in WEB01_SITES and q["target"] != "W01_APP" and re.fullmatch(r"assets(?:/[A-Za-z0-9_-]+){0,2}", name)),
                    "HANDOFF_DIRECTORY")
            continue
        require(path.is_file() and allowed_path(q["target"], name), "HANDOFF_PATH")
        size = path.stat().st_size
        total += size
        require(size <= MAX_FILE and total <= MAX_TOTAL, "HANDOFF_SIZE")
        data = path.read_bytes()
        require(not SECRET.search(data), "HANDOFF_CONTENT_DENIED")
        files[name] = data
    require(handoff_manifest(q, files) == manifest, "HANDOFF_BYTES")
    return len(files)
