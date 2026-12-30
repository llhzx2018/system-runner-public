"""Bounded development evidence over the existing private Hold Git transport."""
from pathlib import Path
import tempfile
from scripts.shared_private_hold import Git, private_parent
from scripts import shared_private_publisher as p

# Development evidence is deliberately separate from versioned release originals.
EVIDENCE_PROFILES = {"app08-ux": "APP08", "app101-generated-search": "APP101",
                     "app07-experience": "APP07", "app01-experience": "APP01",
                     "app02-experience": "APP02", "app08-experience": "APP08"}


def evidence_binding(profile, source, tree, run, job):
    p.need(isinstance(profile, str) and profile in EVIDENCE_PROFILES and
           p.match(p.HEX, source) and p.match(p.HEX, tree) and p.pos(run) and p.pos(job),
           "EVIDENCE_IDENTITY")
    project = EVIDENCE_PROFILES[profile]
    repo, rid = p.profile(project)[:2]
    return project, repo, rid, "refs/heads/private-evidence/" + profile + "-" + source, \
        "evidence-inputs/" + profile + "/" + str(run) + "/"


APP07_WORKSPACES = ("HOME", "START", "INBOX", "CHANNELS", "WATCH", "NEWS",
                    "MUSIC", "TOPICS", "COURSES", "PROJECTS", "TOOLS", "SOFTWARE")
APP07_WIDTHS = (390, 768, 1440)


def app07_inventory():
    pngs = {f"new-{name}_{w}_{state}.png": w
            for name in APP07_WORKSPACES for w in APP07_WIDTHS
            for state in ("default", "management")}
    pngs.update({f"new-SEARCH_{w}_default.png": w for w in APP07_WIDTHS})
    return pngs


def app07_receipt(raw, source, tree, ledger, pngs):
    # This is the existing #173 synthetic installed-product receipt. Complete
    # evidence is not a visual/behavior PASS: measured defects remain visible.
    m = p.load(raw)
    fields = {"schema", "side", "source", "tree", "productMain", "productMainTree",
              "searchSamples", "fixture", "fixture_seed_sha256", "viewportHeight", "widths",
              "samplesPerCase", "readyMetric", "sourceScope", "fullIdentity", "screenshots",
              "rows", "images", "browser", "node", "platform", "arch", "php",
              "sampleOrder", "pageErrors"}
    p.need(isinstance(m, dict) and set(m) == fields and
           m["schema"] == "vf-start-synthetic-independent-comparison-v1" and
           m["side"] == "new" and m["source"] == source and m["tree"] == tree and
           p.match(p.HEX, m["productMain"]) and p.match(p.HEX, m["productMainTree"]) and
           m["fixture"] == "P01PAIR-27-resources-3-tracks-3-news" and
           p.match(p.DIGEST, m["fixture_seed_sha256"]) and
           m["viewportHeight"] == 900 and m["widths"] == list(APP07_WIDTHS) and
           m["samplesPerCase"] == 3 and
           m["readyMetric"] == "local-navigation-to-visible-management-opener-and-fixture-content-two-animation-frames" and
           m["sourceScope"] == "CHECKOUT_AND_INSTALLED_FULL_MANIFEST_MATCH_ARCHIVE_PROOF_REQUIRED" and
           m["screenshots"] == "PRIVATE_LOCAL_ONLY_REMOTE_RETENTION_NOT_CLAIMED" and
           p.match(r"[0-9.]{1,40}", m["browser"]) and p.match(r"v[0-9.]{1,40}", m["node"]) and
           m["platform"] == "linux" and m["arch"] == "x64" and p.match(r"[0-9.]{1,40}", m["php"]) and
           m["sampleOrder"] == "three sequential full local navigations per case; no cold-cache equivalence claimed" and
           type(m["pageErrors"]) is int and 0 <= m["pageErrors"] <= 100000, "EVIDENCE_APP07_RECEIPT")
    full = m["fullIdentity"]
    p.need(isinstance(full, dict) and set(full) == {"source", "version", "profile", "manifestSha256"}
           and full["source"] == source and full["profile"] == "normal" and
           p.match(r"[0-9]+\.[0-9]+\.[0-9]+", full["version"]) and
           p.match(p.DIGEST, full["manifestSha256"]), "EVIDENCE_APP07_FULL")
    experience_rows_and_images(m, ledger, pngs, "EVIDENCE_APP07")

    def duration(value):
        return type(value) in (int, float) and 0 <= value <= 300000

    search = m["searchSamples"]
    p.need(isinstance(search, list) and len(search) == 9 and
           all(isinstance(s, dict) and set(s) == {"width", "index", "status", "readyMs", "resultCount", "fit"} and
               type(s["width"]) is int and s["width"] in APP07_WIDTHS and
               type(s["index"]) is int and s["index"] in (1, 2, 3) and
               s["status"] == "MEASURED" and duration(s["readyMs"]) and
               type(s["resultCount"]) is int and s["resultCount"] == 1 and
               type(s["fit"]) is bool for s in search) and
           {(s["width"], s["index"]) for s in search} == {(w, i) for w in APP07_WIDTHS for i in (1, 2, 3)},
           "EVIDENCE_APP07_SEARCH")


def app01_inventory():
    return {f"old-{name}_{w}_{state}.png": w
            for name in APP07_WORKSPACES for w in APP07_WIDTHS
            for state in ("default", "management")}


def experience_rows_and_images(m, ledger, pngs, prefix):
    """Common fixed-workspace, three-width sample and original image checks."""
    images = m["images"]
    p.need(isinstance(images, list) and len(images) == len(pngs) and
           all(isinstance(x, dict) and set(x) == {"name", "bytes", "sha256"} and
               isinstance(x["name"], str) and x["name"] in pngs and
               type(x["bytes"]) is int and x["bytes"] == ledger[x["name"]]["bytes"] and
               x["sha256"] == ledger[x["name"]]["sha256"] for x in images) and
           {x["name"] for x in images} == set(pngs), prefix + "_IMAGES")

    def duration(value):
        return type(value) in (int, float) and 0 <= value <= 300000

    tags = {f"{name}_{w}" for name in APP07_WORKSPACES for w in APP07_WIDTHS}
    rows = m["rows"]
    p.need(isinstance(rows, list) and len(rows) == 36 and
           all(isinstance(row, dict) and set(row) == {"tag", "samples", "status"} and
               isinstance(row["tag"], str) and row["tag"] in tags and row["status"] == "MEASURED" and
               isinstance(row["samples"], list) and len(row["samples"]) == 3 for row in rows) and
           {row["tag"] for row in rows} == tags, prefix + "_ROWS")
    for row in rows:
        for i, s in enumerate(row["samples"], 1):
            p.need(isinstance(s, dict) and set(s) == {"index", "readyMs", "visibleFixtureIds", "fit",
                   "openMs", "noIframe", "closeMethod", "closeMs", "samePage", "focusReturn",
                   "operationCount"} and type(s["index"]) is int and s["index"] == i and
                   all(duration(s[k]) for k in ("readyMs", "openMs", "closeMs")) and
                   isinstance(s["visibleFixtureIds"], list) and 1 <= len(s["visibleFixtureIds"]) <= 3 and
                   all(type(n) is int and n in (1, 2, 3) for n in s["visibleFixtureIds"]) and
                   len(set(s["visibleFixtureIds"])) == len(s["visibleFixtureIds"]) and
                   all(type(s[k]) is bool for k in ("fit", "noIframe", "samePage", "focusReturn")) and
                   s["closeMethod"] in ("BUTTON", "ESCAPE") and
                   type(s["operationCount"]) is int and s["operationCount"] == 2,
                   prefix + "_SAMPLE")


def app01_receipt(raw, source, tree, ledger, pngs):
    # Old side measures a disposable exact product tree, not an installed
    # APP07 FULL. Keep identities distinct and never relabel an old result.
    m = p.load(raw)
    fields = {"schema", "side", "source", "tree", "productMain", "productMainTree",
              "searchSamples", "fixture", "fixture_seed_sha256", "viewportHeight", "widths",
              "samplesPerCase", "readyMetric", "sourceScope", "fullIdentity", "screenshots",
              "rows", "images", "browser", "node", "platform", "arch", "php",
              "sampleOrder", "pageErrors", "testSource", "testTree"}
    p.need(isinstance(m, dict) and set(m) == fields and
           m["schema"] == "vf-start-synthetic-independent-comparison-v1" and
           m["side"] == "old" and m["testSource"] == source and m["testTree"] == tree and
           p.match(p.HEX, m["source"]) and p.match(p.HEX, m["tree"]) and
           m["source"] != source and m["tree"] != tree and
           m["productMain"] is None and m["productMainTree"] is None and
           m["fullIdentity"] is None and m["searchSamples"] == [] and
           m["fixture"] == "P01PAIR-27-resources-3-tracks-3-news" and
           p.match(p.DIGEST, m["fixture_seed_sha256"]) and
           m["viewportHeight"] == 900 and m["widths"] == list(APP07_WIDTHS) and
           m["samplesPerCase"] == 3 and
           m["readyMetric"] == "local-navigation-to-visible-management-opener-and-fixture-content-two-animation-frames" and
           m["sourceScope"] == "EXACT_DISPOSABLE_GIT_TREE" and
           m["screenshots"] == "PRIVATE_LOCAL_ONLY_REMOTE_RETENTION_NOT_CLAIMED" and
           p.match(r"[0-9.]{1,40}", m["browser"]) and p.match(r"v[0-9.]{1,40}", m["node"]) and
           m["platform"] == "linux" and m["arch"] == "x64" and p.match(r"[0-9.]{1,40}", m["php"]) and
           m["sampleOrder"] == "three sequential full local navigations per case; no cold-cache equivalence claimed" and
           type(m["pageErrors"]) is int and 0 <= m["pageErrors"] <= 100000, "EVIDENCE_APP01_RECEIPT")
    experience_rows_and_images(m, ledger, pngs, "EVIDENCE_APP01")


def doc_pair_inventory():
    return {f"{scene}-{width}.png": width
            for scene in ("list", "search", "reader", "editor")
            for width in (390, 768, 1440)}


def doc_pair_receipt(raw, profile, source, tree, run, ledger, pngs):
    """Only the bounded synthetic document comparison; never product parity."""
    m = p.load(raw)
    fields = {"schema", "side", "runtimeVersion", "browser", "php", "node",
              "fixtureSha256", "bodySha256", "notes", "engine", "source",
              "tree", "productSource", "productTree", "run", "rows", "captures"}
    old = profile == "app02-experience"
    widths = (390, 768, 1440)
    p.need(isinstance(m, dict) and set(m) == fields and
           m["schema"] == "vf-doc-library-pair/1" and
           m["side"] == ("APP02" if old else "APP08") and
           m["source"] == source and m["tree"] == tree and m["run"] == str(run) and
           p.match(p.HEX, m["productSource"]) and p.match(p.HEX, m["productTree"]) and
           m["productSource"] != source and m["productTree"] != tree and
           p.match(r"[0-9]+[.][0-9]+[.][0-9]+", m["runtimeVersion"]) and
           p.match(r"[0-9.]{1,40}", m["browser"]) and
           p.match(r"8[.]4[.][0-9]+", m["php"]) and
           p.match(r"v[0-9.]{1,40}", m["node"]) and
           p.match(p.DIGEST, m["fixtureSha256"]) and p.match(p.DIGEST, m["bodySha256"]) and
           type(m["notes"]) is int and m["notes"] == 24 and m["engine"] == "sqlite",
           "EVIDENCE_DOC_PAIR_IDENTITY")
    images = m["captures"]
    p.need(isinstance(images, list) and len(images) == len(pngs) and
           all(isinstance(row, dict) and set(row) == {"name", "scene", "width", "height", "overflow", "bytes", "sha256"}
               and isinstance(row["name"], str) and row["name"] in pngs
               and row["scene"] in ("list", "search", "reader", "editor")
               and type(row["width"]) is int and row["width"] == pngs[row["name"]]
               and row["name"] == f'{row["scene"]}-{row["width"]}.png'
               and type(row["height"]) is int and row["height"] == 900
               and type(row["overflow"]) is int and -100000 <= row["overflow"] <= 100000
               and type(row["bytes"]) is int and row["bytes"] == ledger[row["name"]]["bytes"]
               and row["sha256"] == ledger[row["name"]]["sha256"] for row in images)
           and {row["name"] for row in images} == set(pngs), "EVIDENCE_DOC_PAIR_IMAGES")
    rows = m["rows"]
    p.need(isinstance(rows, list) and 15 <= len(rows) <= 24 and
           all(isinstance(row, dict) and set(row) == {"width", "task", "sample", "ms", "actions", "route"}
               and type(row["width"]) is int and row["width"] in widths
               and row["task"] in ("search-title", "read-preview", "reader-find", "open-editor")
               and type(row["sample"]) is int and type(row["ms"]) is int and 0 <= row["ms"] <= 300000
               and type(row["actions"]) is int and 1 <= row["actions"] <= 2
               and row["route"] in (("vue", "classic", "classic-full-reader") if old else ("workspace",))
               for row in rows), "EVIDENCE_DOC_PAIR_ROWS")
    for w in widths:
        subset = [row for row in rows if row["width"] == w]
        search = [row for row in subset if row["task"] == "search-title"]
        read = [row for row in subset if row["task"] == "read-preview"]
        find = [row for row in subset if row["task"] == "reader-find"]
        edit = [row for row in subset if row["task"] == "open-editor"]
        p.need(len(search) == 3 and {row["sample"] for row in search} == {17, 18, 19}
               and len(read) == len(edit) == 1 and read[0]["sample"] == edit[0]["sample"] == 19
               and len({row["route"] for row in search}) == 1, "EVIDENCE_DOC_PAIR_CASES")
        route = search[0]["route"]
        expected_read = "classic-full-reader" if route == "classic" else route
        p.need(read[0]["route"] == expected_read and edit[0]["route"] == route
               and read[0]["actions"] == 1
               and all(row["actions"] == (1 if route == "classic" else 2) for row in search)
               and (edit[0]["actions"] == 1 if old else True), "EVIDENCE_DOC_PAIR_ROUTE")
        # A classic full-reader route has no equivalent in-dialog local-find.
        # Keep that actual limitation visible, never synthesize missing samples.
        p.need((not find if route == "classic" else
                len(find) == 3 and {row["sample"] for row in find} == {0, 1, 2}
                and all(row["route"] == route and row["actions"] == 1 for row in find)),
               "EVIDENCE_DOC_PAIR_FIND")


def evidence_members(profile, source, tree, run, job, originals, receipt):
    """Only fixed admitted data-only inventories; no arbitrary path or release asset."""
    import struct
    _, _, rid, _, _ = evidence_binding(profile, source, tree, run, job)
    widths = (390, 768, 1440)
    scenes = ("login", "reader", "editor", "attachment-picker", "search-results", "reader-find",
              "populated-list", "settings-account", "settings-updates")
    pngs = {f"{scene}-{w}.png": w for scene in scenes for w in widths}
    if profile in ("app07-experience", "app01-experience"):
        pngs = app07_inventory() if profile == "app07-experience" else app01_inventory()
        expected = set(pngs) | {"receipt.json"}
    elif profile in ("app02-experience", "app08-experience"):
        pngs = doc_pair_inventory()
        expected = set(pngs) | {"receipt.json"}
    else:
        expected = set(pngs) | {"measurements.json", "receipt.json"} if profile == "app08-ux" else {
            "public-static-search.js", "manifest.json"}
    p.need(isinstance(originals, dict) and set(originals) == expected and
           isinstance(receipt, dict) and set(receipt) == expected, "EVIDENCE_INVENTORY")
    p.need(all(isinstance(raw, bytes) and 0 < len(raw) <= (2 * 1024 * 1024 if name.endswith(".png")
           else 1024 * 1024 if name.endswith(".js") else
           256000 if profile in ("app07-experience", "app01-experience") else 65536) for name, raw in originals.items())
           and sum(map(len, originals.values())) <= 60_000_000, "EVIDENCE_SIZE")
    ledger = {name: {"bytes": len(raw), "sha256": p.sha(raw), "blob": p.blob(raw)}
              for name, raw in originals.items()}
    p.need(all(isinstance(receipt[name], dict) and type(receipt[name].get("bytes")) is int
               and receipt[name] == row for name, row in ledger.items()), "EVIDENCE_LEDGER")
    if profile in ("app08-ux", "app07-experience", "app01-experience", "app02-experience", "app08-experience"):
        for name, width in pngs.items():
            raw = originals[name]
            p.need(len(raw) >= 24 and raw[:8] == b"\x89PNG\r\n\x1a\n" and raw[12:16] == b"IHDR"
                   and struct.unpack(">II", raw[16:24]) == (width, 900), "EVIDENCE_PNG")
    if profile == "app07-experience":
        app07_receipt(originals["receipt.json"], source, tree, ledger, pngs)
    elif profile == "app01-experience":
        app01_receipt(originals["receipt.json"], source, tree, ledger, pngs)
    elif profile in ("app02-experience", "app08-experience"):
        doc_pair_receipt(originals["receipt.json"], profile, source, tree, run, ledger, pngs)
    elif profile == "app08-ux":
        m = p.load(originals["receipt.json"])
        captures = {name: {k: ledger[name][k] for k in ("bytes", "sha256")} for name in pngs}
        p.need(isinstance(m, dict) and set(m) == {"product_source", "product_tree", "test_source",
               "test_tree", "run", "complete", "captures"} and m["test_source"] == source
               and m["test_tree"] == tree and m["run"] == str(run) and m["complete"] is True
               and p.match(p.HEX, m["product_source"]) and p.match(p.HEX, m["product_tree"])
               and m["captures"] == captures, "EVIDENCE_VISUAL_RECEIPT")
        m = p.load(originals["measurements.json"])
        names = {"save-switch-reopen-reload", "list-copy", "open-copy", "attachment-reuse",
                 "attachment-25m-upload-download", "search-warm", "reader-find-warm"}
        p.need(isinstance(m, dict) and set(m) == {"source", "browser", "viewport_height", "workload",
               "cache", "milliseconds"} and m["source"] == source and p.match(r"[0-9.]{1,40}", m["browser"])
               and m["viewport_height"] == 900 and m["workload"] == "stage6-synthetic-workspace"
               and m["cache"] == "warm" and isinstance(m["milliseconds"], dict), "EVIDENCE_MEASUREMENT")
        ms = m["milliseconds"]
        p.need(set(ms) <= names and all(isinstance(v, list) and 1 <= len(v) <= 10 and
               all(type(n) is int and 0 <= n <= 300000 for n in v) for v in ms.values()) and
               all(len(ms.get(k, [])) == 10 for k in ("search-warm", "reader-find-warm")), "EVIDENCE_MEASUREMENT")
    else:
        m = p.load(originals["manifest.json"])
        inputs = {"package.json", "package-lock.json", "vite.config.mjs", "frontend/public-static-search.ts"}
        asset = ledger["public-static-search.js"]
        p.need(isinstance(m, dict) and set(m) == inputs | {"schema", "repository_id", "source", "tree",
               "path", "bytes", "sha256", "product"} and m["schema"] == "app101-generated-search/v1"
               and m["repository_id"] == rid and m["source"] == source and m["tree"] == tree
               and m["path"] == "src/assets/js/modules/public-static-search.js" and m["product"] == "NOT_PROVEN"
               and type(m["bytes"]) is int and m["bytes"] == asset["bytes"] and m["sha256"] == asset["sha256"]
               and all(p.match(r"[0-9a-f]{64}", m[k]) for k in inputs), "EVIDENCE_GENERATED_RECEIPT")
    return ledger


def retain_evidence(api, token, work_parent, *, profile, source, tree, main, run, job,
                    originals, receipt, revalidate_admission, readback_only=False):
    """WEB01-style append-only Git hold. Owning reviewed caller proves origin and privacy.

    No candidate execution or credential transfer. Caller reserves exact ref at source
    and retains sealed spool on failure. Explicit readback_only never writes or rebuilds.
    """
    p.need(callable(revalidate_admission) and isinstance(token, str) and bool(token)
           and type(readback_only) is bool and p.match(p.HEX, main), "EVIDENCE_ADMISSION")
    project, repo, rid, ref, prefix = evidence_binding(profile, source, tree, run, job)
    ledger = evidence_members(profile, source, tree, run, job, originals, receipt)
    remote = "https://github.com/" + repo + ".git"
    expected_diff = {"A\t" + prefix + name for name in originals}

    def check(expected=None):
        revalidate_admission()
        p.need(p.scope(api, project) == repo, "EVIDENCE_PRIVATE_SCOPE")
        p.commit_tree(api, repo, source, tree)
        p.main_is(api, repo, main)
        row = p.get(api, repo, "/git/ref/" + ref.removeprefix("refs/"))
        tip = row.get("object", {}).get("sha")
        p.need(row.get("ref") == ref and row.get("object", {}).get("type") == "commit"
               and p.match(p.HEX, tip) and (expected is None or tip == expected), "EVIDENCE_REF_DRIFT")
        return tip

    def verify(git, bare, hold):
        hold_tree = git.run(bare, ["rev-parse", hold + "^{tree}"]).decode().strip()
        p.need(p.match(p.HEX, hold_tree) and git.run(bare, ["show", "-s", "--format=%P", hold]).decode().strip() == source
               and git.run(bare, ["rev-parse", source + "^{tree}"]).decode().strip() == tree, "EVIDENCE_PARENT_TREE")
        diff = git.run(bare, ["diff-tree", "--no-commit-id", "--name-status", "-r", "--no-renames", tree, hold_tree]).decode().splitlines()
        p.need(len(diff) == len(expected_diff) and set(diff) == expected_diff, "EVIDENCE_DIFF")
        for name, raw in originals.items():
            path = prefix + name
            listing = git.run(bare, ["ls-tree", hold, "--", path]).decode().splitlines()
            p.need(listing == ["100644 blob " + ledger[name]["blob"] + "\t" + path]
                   and git.run(bare, ["show", hold + ":" + path]) == raw, "EVIDENCE_REMOTE_BYTES")
        return hold_tree

    tip = check(None if readback_only else source)
    p.need(not readback_only or tip != source, "EVIDENCE_NOT_RETAINED")
    with tempfile.TemporaryDirectory(prefix="vf-private-evidence-", dir=private_parent(work_parent)) as tmp:
        root = Path(tmp)
        git = Git(root, token)
        if readback_only:
            hold = tip
        else:
            bare = root / "hold.git"
            p.need(git.fetch(bare, remote, ref) == source and
                   git.run(bare, ["rev-parse", source + "^{tree}"]).decode().strip() == tree, "EVIDENCE_RESERVED")
            git.run(bare, ["read-tree", source])
            for name, raw in sorted(originals.items()):
                oid = git.run(bare, ["hash-object", "-w", "--stdin"], raw).decode().strip()
                p.need(oid == ledger[name]["blob"], "EVIDENCE_BLOB")
                git.run(bare, ["update-index", "--add", "--cacheinfo", "100644," + oid + "," + prefix + name])
            new_tree = git.run(bare, ["write-tree"]).decode().strip()
            hold = git.run(bare, ["commit-tree", new_tree, "-p", source, "-m", "Retain bounded private development evidence; not a release"]).decode().strip()
            p.need(p.match(p.HEX, hold) and verify(git, bare, hold) == new_tree, "EVIDENCE_LOCAL_VERIFY")
            check(source)
            git.run(bare, ["push", "--porcelain", remote, hold + ":" + ref], network=True, timeout=300)
        back = root / "readback.git"
        p.need(git.fetch(back, remote, ref, depth=2) == hold, "EVIDENCE_REMOTE_REF")
        hold_tree = verify(git, back, hold)
        check(hold)
    return {"repository": repo, "repository_id": rid, "ref": ref, "source": source, "tree": tree,
            "run": run, "job": job, "hold": hold, "hold_tree": hold_tree, "members": ledger,
            "readback_only": readback_only, "release": "NOT_PROVEN"}
