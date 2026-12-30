import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

from scripts.pages_contract import parse_request, parse_probe, parse_direct_static_request, web01_site_binding
from scripts.pages_release_admission import (verify_release, checked_site,
    handoff_manifest, verify_handoff)


class PagesReleaseAdmissionTest(unittest.TestCase):
    def setUp(self):
        self.q = dict(target="D01", version="0.8.4", source="a"*40, tree="b"*40,
                      release="123", asset="456", bytes="789", sha256="c"*64, pr="67")
        self.repo = dict(id=1480367609, full_name="llhzx2018/dev-ui", private=True,
                         default_branch="main")
        self.tag = dict(ref="refs/tags/v0.8.4", object=dict(type="commit", sha=self.q["source"]))
        self.commit = dict(sha=self.q["source"], tree=dict(sha=self.q["tree"]))
        self.release = dict(id=123, tag_name="v0.8.4", target_commitish=self.q["source"],
                            draft=False, prerelease=False, assets=[dict(id=456, state="uploaded",
                            name="vf-ui-site-v0.8.4.zip", size=789, digest="sha256:"+"c"*64)])
        self.pr = dict(number=67, merged=True, merge_commit_sha=self.q["source"],
                       base=dict(ref="main", repo=dict(id=1480367609)))

    def identity(self, **patch):
        args = dict(repo=self.repo, tag=self.tag, commit=self.commit, release=self.release, pr=self.pr)
        args.update(patch)
        return verify_release(self.q, **args)

    def test_exact_formal_identity(self):
        self.assertEqual(self.identity(), "vf-ui-site-v0.8.4.zip")

    def test_wrong_identity(self):
        for key, patch in (("repo", {"id": 1}), ("repo", {"private": False}),
                           ("tag", {"object": {"type": "tag", "sha": "a"*40}}),
                           ("commit", {"tree": {"sha": "c"*40}}), ("release", {"draft": True}),
                           ("release", {"prerelease": True}), ("pr", {"merged": False}),
                           ("pr", {"merge_commit_sha": "c"*40})):
            with self.subTest(key=key, patch=patch), self.assertRaises(ValueError):
                self.identity(**{key: {**getattr(self, key), **patch}})

    def test_web01_rename_preserves_issued_identity_and_pr_gate(self):
        self.q["target"] = "W01"
        self.repo["id"] = 1482052934
        self.pr["base"]["repo"]["id"] = 1482052934
        self.release["assets"][0]["name"] = "vf-app-site-v0.8.4.zip"
        for name in ("llhzx2018/site-products", "llhzx2018/site-web"):
            self.repo["full_name"] = name
            self.assertEqual(self.identity(), "vf-app-site-v0.8.4.zip")
            with self.assertRaises(ValueError):
                self.identity(pr={**self.pr,"merged":False})
        with self.assertRaises(ValueError):
            self.identity(repo={**self.repo,"full_name":"other/site-web"})
        with self.assertRaises(ValueError):
            self.identity(repo={**self.repo,"id":1})

    def web01(self, target):
        binding = web01_site_binding(target, self.q["version"])
        self.q.update(binding)
        self.repo.update(id=1482052934, full_name="llhzx2018/site-web")
        self.pr["base"]["repo"]["id"] = 1482052934
        self.tag["ref"] = "refs/tags/" + binding["tag"]
        self.release["tag_name"] = binding["tag"]
        self.release["assets"][0]["name"] = binding["asset_name"]
        return binding

    def test_web01_independent_formal_sites(self):
        for target, site, project, hourly in (
                ("W01_APP", "app", "vf-app", True),
                ("W01_DEV", "dev", "vf-dev", False)):
            with self.subTest(target=target):
                b = self.web01(target)
                self.assertEqual(b["site_id"], site)
                self.assertEqual(b["pages_project"], project)
                self.assertIs(b["hourly"], hourly)
                self.assertEqual(self.identity(), "vf-" + site + "-site-" + site + "-v0.8.4.zip")
                for patch in ({"site_id": "other"}, {"pages_project": "vf-ui"},
                              {"repository_id": 1}, {"repository": "other/repo"},
                              {"version": "0.8.4-dev.1"}, {"sha256": "bad"},
                              {"bytes": "0"}):
                    original = self.q.copy()
                    self.q.update(patch)
                    try:
                        with self.assertRaises(ValueError):
                            self.identity()
                    finally:
                        self.q = original
                with self.assertRaises(ValueError):
                    self.identity(pr={**self.pr, "merged": False})

    def test_web01_cross_site_artifact_and_tag_rejected(self):
        for target, other in (("W01_APP", "dev"), ("W01_DEV", "app")):
            self.web01(target)
            wrong = copy.deepcopy(self.release)
            wrong["assets"][0]["name"] = "vf-" + other + "-site-" + other + "-v0.8.4.zip"
            with self.assertRaises(ValueError):
                self.identity(release=wrong)
            wrong = copy.deepcopy(self.release)
            wrong["tag_name"] = other + "-v0.8.4"
            with self.assertRaises(ValueError):
                self.identity(release=wrong)
            with self.assertRaises(ValueError):
                self.identity(tag={**self.tag, "ref": "refs/tags/" + other + "-v0.8.4"})
            with self.assertRaises(ValueError):
                self.identity(repo={**self.repo, "full_name": "llhzx2018/site-products"})

    def test_web01_new_targets_not_activated_in_legacy_release_request(self):
        for target in ("W01_APP", "W01_DEV"):
            self.web01(target)
            body = ("VF-S03-PAGES-V1 TARGET=" + target + " ACTION=deploy VERSION=0.8.4"
                    + " SOURCE=" + "a"*40 + " TREE=" + "b"*40
                    + " RELEASE=123 ASSET=456 BYTES=789 SHA256=" + "c"*64
                    + " PR=67 GOV=" + "a"*40 + " OWNING=" + "b"*40
                    + " CONTROL=" + "c"*40)
            with self.assertRaises(ValueError):
                parse_request(body)
            with self.assertRaises(ValueError):
                parse_probe("VF-S03-PAGES-READONLY-V1 TARGET=" + target + " CONTROL=" + "a"*40)
            with tempfile.TemporaryDirectory() as tmp:
                archive, q = self.archive(Path(tmp), {"index.html": b"fixture"})
                with self.assertRaises(ValueError):
                    checked_site(q, archive)

    def test_web01_original_manifest_and_cross_site_handoff(self):
        from scripts.pages_release_admission import W01_V5, web01_receipt, verify_web01_build_manifest, digest
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.web01("W01_APP")
            files={n:b"fixture" for n in W01_V5}
            files["index.html"]=b"noindex"
            files["robots.txt"]=b"Disallow: /"
            files["_headers"]=b"content-security-policy x-content-type-options noindex"
            archive,q=self.archive(root,files)
            self.assertEqual(checked_site(q,archive),files)
            receipt=web01_receipt(q)
            manifest={"schema":"vf.web.candidate-public/1","site_id":"app","version":q["version"],
                      "status":"candidate","file_count":len(files),"bytes":int(q["bytes"]),"sha256":q["sha256"],
                      "files":{n:{"bytes":len(data),"sha256":digest(data)} for n,data in files.items()}}
            self.assertEqual(verify_web01_build_manifest(q,files,receipt,manifest),receipt)
            provenance={**receipt,"schema":"vf.web.formal-source/1",
                        "status":"formal-eligible-not-issued","repository":q["repository"],
                        "pages_project":q["pages_project"],"release_id":None,"asset_id":None,
                        "publisher_action":"INDEPENDENT_EXACT_OWNER_GO_REQUIRED"}
            self.assertEqual(verify_web01_build_manifest(q,files,provenance,manifest),receipt)
            for key,wrong in (("release_id",123),("asset_id",456),("source","d"*40),
                              ("tree","d"*40),("repository","other/site-web"),
                              ("pages_project","vf-dev"),("site_id","dev"),
                              ("asset_sha256","d"*64),("publisher_action","APPROVED"),
                              ("schema","unknown"),("status","issued")):
                with self.subTest(key=key),self.assertRaises(ValueError):
                    verify_web01_build_manifest(q,files,{**provenance,key:wrong},manifest)
            with self.assertRaises(ValueError):
                verify_web01_build_manifest(q,files,{**provenance,"extra":True},manifest)
            from scripts.pages_release_admission import verify_web01_original_sidecars
            package=root/"original";package.mkdir()
            name=q["asset_name"]
            (package/name).write_bytes(archive.read_bytes())
            (package/"site-manifest.json").write_text(json.dumps(manifest))
            (package/"RELEASE_PROVENANCE.json").write_text(json.dumps(provenance))
            names=[name,"site-manifest.json","RELEASE_PROVENANCE.json"]
            original_sums="".join(digest((package/n).read_bytes())+"  "+n+"\n" for n in names)
            (package/"SHA256SUMS").write_text(original_sums)
            self.assertEqual(verify_web01_original_sidecars(q,files,package),receipt)
            (package/"SHA256SUMS").write_text(original_sums+original_sums.splitlines()[0]+"\n")
            with self.assertRaises(ValueError): verify_web01_original_sidecars(q,files,package)
            with self.assertRaises(ValueError): verify_web01_build_manifest(q,files,{**receipt,"site_id":"dev"},manifest)
            with self.assertRaises(ValueError): verify_web01_build_manifest(q,files,receipt,{**manifest,"file_count":1})
            stage=root/"static";stage.mkdir()
            for n,data in files.items(): (stage/n).write_bytes(data)
            handoff=handoff_manifest(q,files)
            sha=digest(json.dumps(handoff,sort_keys=True,separators=(",",":")).encode())
            self.assertEqual(verify_handoff(q,stage,handoff,sha),len(files))
            with self.assertRaises(ValueError): verify_handoff({**q,"release":"999"},stage,handoff,sha)
            with self.assertRaises(ValueError): checked_site({**q,"target":"W01_DEV"},archive)

    def test_web01_dev_retained_static_originals_and_handoff(self):
        from scripts.pages_release_admission import web01_receipt, verify_web01_build_manifest, verify_web01_original_sidecars, digest
        self.web01("W01_DEV")
        files={"index.html":b"noindex","robots.txt":b"Disallow: /",
               "_headers":b"content-security-policy x-content-type-options noindex",
               "release.json":json.dumps({"site_id":"dev","version":"0.8.4","status":"formal-eligible"}).encode(),
               "assets/app.js":b"fixture","assets/theme.css":b"fixture"}
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            archive,q=self.archive(root,files)
            q.update(delivery_mode="retained-static",hold="e"*40)
            receipt=web01_receipt(q)
            self.assertEqual(receipt["schema"],"vf.web.retained-static/1")
            self.assertEqual(receipt["hold"],"e"*40)
            provenance={"schema":"vf.web.formal-source/1","site_id":"dev",
                        "repository_id":1482052934,"source":q["source"],"tree":q["tree"],
                        "version":q["version"],"tag":"dev-v"+q["version"],
                        "release_id":None,"asset_id":None,"asset_name":q["asset_name"],
                        "asset_bytes":int(q["bytes"]),"asset_sha256":q["sha256"],
                        "status":"formal-eligible-not-issued","repository":q["repository"],
                        "pages_project":"vf-dev","publisher_action":"INDEPENDENT_EXACT_OWNER_GO_REQUIRED"}
            manifest={"schema":"vf.web.candidate-public/1","site_id":"dev","version":q["version"],
                      "status":"candidate","file_count":len(files),"bytes":int(q["bytes"]),
                      "sha256":q["sha256"],
                      "files":{n:{"bytes":len(data),"sha256":digest(data)} for n,data in files.items()}}
            self.assertEqual(verify_web01_build_manifest(q,files,provenance,manifest),receipt)
            package=root/"original";package.mkdir()
            (package/q["asset_name"]).write_bytes(archive.read_bytes())
            (package/"site-manifest.json").write_text(json.dumps(manifest))
            (package/"RELEASE_PROVENANCE.json").write_text(json.dumps(provenance))
            names=[q["asset_name"],"site-manifest.json","RELEASE_PROVENANCE.json"]
            (package/"SHA256SUMS").write_text("".join(digest((package/n).read_bytes())+"  "+n+"\n" for n in names))
            self.assertEqual(verify_web01_original_sidecars(q,files,package),receipt)
            stage=root/"static";stage.mkdir()
            for n,data in files.items():
                p=stage/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data)
            handoff=handoff_manifest(q,files)
            self.assertEqual(handoff["delivery_mode"],"retained-static")
            self.assertEqual(handoff["hold"],"e"*40)
            sha=digest(json.dumps(handoff,sort_keys=True,separators=(",",":")).encode())
            self.assertEqual(verify_handoff(q,stage,handoff,sha),len(files))

    def test_web01_dev_formal_identity_and_archive_isolation(self):
        self.web01("W01_DEV")
        files={"index.html":b"noindex","robots.txt":b"Disallow: /",
               "_headers":b"content-security-policy x-content-type-options noindex",
               "release.json":json.dumps({"site_id":"dev","version":"0.8.4","status":"formal-eligible"}).encode(),
               "assets/app.js":b"fixture","assets/theme.css":b"fixture"}
        with tempfile.TemporaryDirectory() as tmp:
            archive,q=self.archive(Path(tmp),files)
            self.assertEqual(checked_site(q,archive),files)
        for patch in ({"release.json":b'{"site_id":"dev","version":"0.8.4-dev.1","status":"development-candidate"}'},
                      {"assets/registry.json":b"fixture"},{"assets/app.js.map":b"fixture"},
                      {"catalog.json":b"fixture"},{"assets/../bad.js":b"fixture"}):
            with tempfile.TemporaryDirectory() as tmp:
                archive,q=self.archive(Path(tmp),{**files,**patch})
                with self.assertRaises(ValueError): checked_site(q,archive)

    def test_duplicate_or_wrong_asset(self):
        for patch in ({"id": 1}, {"size": 1}, {"digest": "sha256:"+"d"*64}, {"state": "new"}):
            r = copy.deepcopy(self.release)
            r["assets"][0].update(patch)
            with self.assertRaises(ValueError):
                self.identity(release=r)
        with self.assertRaises(ValueError):
            self.identity(release={**self.release, "assets": self.release["assets"] * 2})

    def site(self):
        return {"index.html": b"<meta content='noindex,nofollow'>",
                "robots.txt": b"Disallow: /",
                "release.json": json.dumps(dict(version=self.q["version"], tag="v"+self.q["version"],
                    source_commit=self.q["source"], source_tree=self.q["tree"],
                    distribution_status="formal-eligible", artifact_role="compiled-static-showcase",
                    private_site=True)).encode(),
                "assets/app.js": b"/* data fixture */", "assets/app.css": b"/* fixture */"}

    def archive(self, root, files):
        p = root / "site.zip"
        with zipfile.ZipFile(p, "w") as z:
            for name, data in files.items():
                z.writestr(name, data)
        q = {**self.q, "bytes": str(p.stat().st_size),
             "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
        return p, q

    def test_original_bytes_and_handoff(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive, q = self.archive(root, self.site())
            files = checked_site(q, archive)
            manifest = handoff_manifest(q, files)
            digest = hashlib.sha256(json.dumps(manifest, sort_keys=True,
                                               separators=(",", ":")).encode()).hexdigest()
            stage = root / "static"
            for name, content in files.items():
                p = stage / name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(content)
            self.assertEqual(verify_handoff(q, stage, manifest, digest), len(files))
            (stage / "assets/app.js").write_bytes(b"changed")
            with self.assertRaises(ValueError):
                verify_handoff(q, stage, manifest, digest)
            with self.assertRaises(ValueError):
                checked_site({**q, "sha256":"f"*64}, archive)

    def test_denied_zip_entries_and_content(self):
        for name, content in (("../outside", b"x"), ("registry/source.js", b"x"),
                              ("assets/app.js.map", b"x"), ("assets/private-key.js", b"x"),
                              ("assets/leak.js", b"-----BEGIN PRIVATE KEY-----")):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                archive, q = self.archive(Path(tmp), {**self.site(), name: content})
                with self.assertRaises(ValueError):
                    checked_site(q, archive)

    def test_w01_fixed_inventory(self):
        from scripts.pages_release_admission import W01_FILES
        with tempfile.TemporaryDirectory() as tmp:
            archive, q = self.archive(Path(tmp), {name: b"fixture" for name in W01_FILES})
            q["target"] = "W01"
            q["version"] = "0.4.0"
            self.assertEqual(set(checked_site(q, archive)), W01_FILES)
            with self.assertRaises(ValueError):
                checked_site({**q, "target": "D01"}, archive)


if __name__ == "__main__":
    unittest.main()
