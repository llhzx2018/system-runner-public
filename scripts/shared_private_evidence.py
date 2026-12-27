"""Bounded development evidence over the existing private Hold Git transport."""
from pathlib import Path
import tempfile
from scripts.shared_private_hold import Git, private_parent
from scripts import shared_private_publisher as p

# Development evidence is deliberately separate from versioned release originals.
EVIDENCE_PROFILES = {"app08-ux": "APP08", "app101-generated-search": "APP101"}


def evidence_binding(profile, source, tree, run, job):
    p.need(isinstance(profile, str) and profile in EVIDENCE_PROFILES and
           p.match(p.HEX, source) and p.match(p.HEX, tree) and p.pos(run) and p.pos(job),
           "EVIDENCE_IDENTITY")
    project = EVIDENCE_PROFILES[profile]
    repo, rid = p.profile(project)[:2]
    return project, repo, rid, "refs/heads/private-evidence/" + profile + "-" + source, \
        "evidence-inputs/" + profile + "/" + str(run) + "/"


def evidence_members(profile, source, tree, run, job, originals, receipt):
    """Only the two admitted data-only inventories; no arbitrary path or release asset."""
    import struct
    _, _, rid, _, _ = evidence_binding(profile, source, tree, run, job)
    widths = (390, 768, 1440)
    scenes = ("login", "reader", "editor", "attachment-picker", "search-results", "reader-find",
              "populated-list", "settings-account", "settings-updates")
    pngs = {f"{scene}-{w}.png": w for scene in scenes for w in widths}
    expected = set(pngs) | {"measurements.json", "receipt.json"} if profile == "app08-ux" else {
        "public-static-search.js", "manifest.json"}
    p.need(isinstance(originals, dict) and set(originals) == expected and
           isinstance(receipt, dict) and set(receipt) == expected, "EVIDENCE_INVENTORY")
    p.need(all(isinstance(raw, bytes) and 0 < len(raw) <= (2 * 1024 * 1024 if name.endswith(".png")
           else 1024 * 1024 if name.endswith(".js") else 65536) for name, raw in originals.items())
           and sum(map(len, originals.values())) <= 60_000_000, "EVIDENCE_SIZE")
    ledger = {name: {"bytes": len(raw), "sha256": p.sha(raw), "blob": p.blob(raw)}
              for name, raw in originals.items()}
    p.need(all(isinstance(receipt[name], dict) and type(receipt[name].get("bytes")) is int
               and receipt[name] == row for name, row in ledger.items()), "EVIDENCE_LEDGER")
    if profile == "app08-ux":
        for name, width in pngs.items():
            raw = originals[name]
            p.need(len(raw) >= 24 and raw[:8] == b"\x89PNG\r\n\x1a\n" and raw[12:16] == b"IHDR"
                   and struct.unpack(">II", raw[16:24]) == (width, 900), "EVIDENCE_PNG")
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
