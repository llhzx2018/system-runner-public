"""Fixed historical read-only transport witnesses; never reissue assets."""
from scripts import shared_private_publisher as p

CASES = (
    ("APP101", "1.35.230", "fb8dd447437bdb6435fb30b9586549a7957eba83",
     "35d1d4ad0c85d18fcc181f8fa44aab3528ba6207", "69d1df2a46da415ab4797eb63d9c099b21510b6c",
     "5ab5d9dc3cdbf2646a082fdec4782fb8fac593e4", 477998014, "private-hold", (
       ("vf-tools-theme_V1.35.230.zip", "37626b880eef313219c89be55feca5c6c61bd01d", 2053226,
        "ec0342eae2be21f6383ecfc88d36186dc3695f048f48869412905f924e58d1b7"),
       ("RELEASE_PROVENANCE.json", "de25a487c0c855f0e92959fce3d0d39c949c2b9c", 1323,
        "bf2e0086664534009bbf0ea20d766b04188881cfbad52b72e5adb62d62c3895a"),
       ("SHA256SUMS", "d64bae1a7c62b36dc6a191329d1aa31e33deb237", 95,
        "1e0d09bb01e2c6e2fe07aa026fe15d3785c9a335b23cd7b39ec7dad1b540958c"))),
    ("APP07", "0.1.4", "5c348e3cbfcfd60af2dc9e4ba429fd6e9e450305",
     "202f4cda2bd0708066498cf114baa0e2105e4c2c", "c7e89e9b59a934c54d65fc65ee02471b4ac0b84c",
     "d309413919fc885be41022719cce838f23e70857", 474658216, "release-inputs/v0.1.4", (
       ("vf-startnew-full-v0.1.4.zip", "7f3482a634ae91dbdfe527da95a899bb67b18736", 9799607,
        "02ee4a965b1d4e36d10af6eb58b5d27d4c3268f813f55beaca0e9b276f623b5a"),
       ("vf-startnew-atomic-v0.1.4.zip", "cec4c7593b7a9b76dbc9c5a1c34643a24247fd84", 383043,
        "93b8c0076ff46df822b40d1d2668e4ac41d7a588b56e0ba71ffc58bcd11ac0ee"))),
    ("DEV02", "0.1.0", "65260ea3366a90923a08ec5d28e3946c150271c3",
     "e0af2e13a97009bae7a147c8c9fbccc0fdea93df", "f20870ee0b41068bc0a5065095e35c2dfe5b33b1",
     "a09e02057ff4922752e4a748787f6d5016d689ff", 471902655, "release-inputs/v0.1.0", (
       ("dev-web-starter-v0.1.0.tar.gz", "9b500865cae80ceccf9a7cb337ba3c7b0a36b0ff", 6810799,
        "41ad25abcca4af11344608df94b71317d6a8fb54f128bc44206de28911fbaec4"),
       ("dev-web-assets-v0.1.0.zip", "a035191a197599b79d44d63efec2a7b5782ecc95", 58185,
        "fdebab90493f262852a5adea6beca2697689ee11910edfed173e5f4ffd55faa2"))),
)


def main():
    api = p.ReadOnly()
    for project, version, source, tree, hold, hold_tree, rid, folder, files in CASES:
        repo = p.scope(api, project)
        p.commit_tree(api, repo, source, tree)
        p.commit_tree(api, repo, hold, hold_tree)
        p.tag_identity(api, repo, "v" + version, source)
        rel = p.get(api, repo, "/releases/tags/v" + version)
        # Historical releases may report a branch as target_commitish. The
        # exact actual tag/commit/tree, not that mutable string, binds history.
        p.need(rel.get("id") == rid and rel.get("tag_name") == "v" + version and
               rel.get("draft") is False and rel.get("prerelease") is False,
               "HISTORICAL_RELEASE_ID")
        for name, blob, size, digest in files:
            a = {"path": folder + "/" + name, "blob": blob, "bytes": size, "sha256": digest}
            raw = p.read_blob(api, repo, hold_tree, a)
            rows = [x for x in rel["assets"] if x.get("name") == name]
            p.need(len(rows) == 1, "HISTORICAL_ASSET")
            aid = p.asset_receipt(rows[0], name, a)
            p.need(p.remote_bytes(api, repo, aid, a) == raw, "HISTORICAL_REMOTE_BYTES")
            print("SHARED_PUBLISHER_HISTORICAL_ASSET=PASS;PROJECT=" + project +
                  ";RELEASE=" + str(rid) + ";ASSET=" + str(aid) +
                  ";BYTES=" + str(size) + ";SHA256=" + digest, flush=True)
        print("SHARED_PUBLISHER_HISTORICAL_PROFILE=PASS;PROJECT=" + project +
              ";ORIGINALS=" + str(len(files)), flush=True)
    print("SHARED_PUBLISHER_HISTORICAL_WITNESS=PASS;PROJECTS=3;ORIGINALS=7;WRITES=0")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        reason = str(e) if isinstance(e, ValueError) else type(e).__name__
        print("SHARED_PUBLISHER_HISTORICAL_STOP=" +
              (reason if p.match(r"[A-Za-z0-9_]{1,100}", reason) else "CONTROL_FAILURE"))
        raise SystemExit(1)
