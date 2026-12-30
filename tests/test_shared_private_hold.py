"""Public synthetic Git-only tests; no private repository or real credential."""
import io
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from scripts import shared_private_hold as h
from scripts import shared_private_publisher as p


def sample_zip():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("fixture.txt", b"synthetic qualified bytes")
    return buffer.getvalue()


class FetchFailureTests(unittest.TestCase):
    def test_inherit_only_safe_existing_proxy_fields(self):
        with tempfile.TemporaryDirectory() as root, patch.dict(h.os.environ,{
                "http_proxy":"http://127.0.0.1:7890","NO_PROXY":"localhost",
                "HTTPS_PROXY":"http://user:fixture@host","HTTP_PROXY":"bad\nvalue",
                "HOME":"/fixture","TOKEN":"fixture","GIT_CONFIG_GLOBAL":"/unsafe"},clear=True):
            git=h.Git(root,"synthetic")
            self.assertEqual(git.env["http_proxy"],"http://127.0.0.1:7890")
            self.assertEqual(git.env["NO_PROXY"],"localhost")
            for key in ("HTTPS_PROXY","HTTP_PROXY","TOKEN","VF_HOLD_TOKEN"):
                self.assertNotIn(key,git.env)
            self.assertEqual(git.env["GIT_CONFIG_GLOBAL"],"/dev/null")
            self.assertEqual(git.env["HOME"],str(Path(root)/"git-home"))


    def test_only_confirmed_transient_reads_retry_once(self):
        for operation, reason, calls in (
                ("fetch", b"connection reset by peer", 2),
                ("fetch", b"returned error: 503", 2),
                ("fetch", b"returned error: 403 connection timed out", 1),
                ("fetch", b"SSL certificate failure", 1),
                ("fetch", b"unexpected failure", 1),
                ("push", b"connection reset by peer", 1)):
            with tempfile.TemporaryDirectory() as root, patch.object(h.time,"sleep") as wait, \
                    patch.object(h.subprocess,"run") as run:
                run.return_value.returncode = 128
                run.return_value.stderr = reason + b" sensitive-fixture"
                with self.assertRaises(ValueError) as err:
                    h.Git(root,"fixture").run(None,[operation],network=True)
                self.assertNotIn("sensitive",str(err.exception))
                self.assertEqual(run.call_count, calls)
                self.assertEqual(wait.call_count, calls-1)
                if calls == 2:
                    wait.assert_called_once_with(90)
                    self.assertEqual(run.call_args_list[0],run.call_args_list[1])

    def test_fetch_can_recover_without_changing_command(self):
        with tempfile.TemporaryDirectory() as root, patch.object(h.time,"sleep"), \
                patch.object(h.subprocess,"run") as run:
            run.side_effect = [subprocess.CompletedProcess([],128,b"",b"Operation timed out"),
                               subprocess.CompletedProcess([],0,b"verified",b"")]
            self.assertEqual(h.Git(root,"fixture").run(None,["fetch"],network=True),b"verified")
            self.assertEqual(run.call_count,2)


class NativeHoldTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.git = h.Git(self.root, None)
        self.remote = self.root / "synthetic.git"
        self.git.run(None, ["init", "--bare", str(self.remote)])
        original = self.git.run(self.remote, ["hash-object", "-w", "--stdin"], b"fixture source").decode().strip()
        self.git.run(self.remote, ["update-index", "--add", "--cacheinfo", "100644," + original + ",source.txt"])
        self.tree = self.git.run(self.remote, ["write-tree"]).decode().strip()
        self.source = self.git.run(self.remote, ["commit-tree", self.tree, "-m", "synthetic source"]).decode().strip()
        self.git.run(self.remote, ["update-ref", "refs/heads/main", self.source])
        self.workspace = self.root / "work"
        self.workspace.mkdir(mode=0o700)
        self.calls = []
        self.admissions = 0

    def fixture(self, project="APP03", version="2.8.99"):
        self.project, self.version = project, version
        self.repo, self.rid, self.ref = h.identity(project, version, self.source, self.tree)
        self.git.run(self.remote, ["update-ref", self.ref, self.source])
        self.originals = {name: sample_zip() if name.endswith(".zip") else b"synthetic receipt"
                          for name in p.names(project, version)}
        self.receipt = {name: {"bytes": len(raw), "sha256": p.sha(raw), "blob": p.blob(raw)}
                        for name, raw in self.originals.items()}
        test = self

        class API:
            def call(self, path, **kw):
                test.assertFalse(kw)
                prefix = "repos/" + test.repo
                test.assertTrue(path.startswith(prefix))
                tail = path[len(prefix):]
                if tail == "":
                    return {"id": test.rid, "full_name": test.repo, "private": True, "default_branch": "main"}
                if tail == "/git/commits/" + test.source:
                    return {"sha": test.source, "tree": {"sha": test.tree}}
                if tail.startswith("/git/ref/heads/"):
                    ref = "refs/" + tail.removeprefix("/git/ref/")
                    return {"ref": ref, "object": {"type": "commit", "sha": test.tip(ref)}}
                raise AssertionError("unexpected API path")

        # The production URL must be derived from the existing profile. Only
        # this synthetic test adapter replaces that URL with a local Git repo.
        class LocalGit(h.Git):
            def run(self, repo, args, data=None, network=False, timeout=90):
                if not network:
                    return super().run(repo, args, data, network, timeout)
                test.assertIn(args[0], ("fetch", "push"))
                test.assertIn("https://github.com/" + test.repo + ".git", args)
                test.assertFalse(any("force" in item for item in args))
                test.calls.append(tuple(args))
                replaced = [test.remote.as_uri() if item == "https://github.com/" + test.repo + ".git" else item
                            for item in args]
                run = subprocess.run(["git", "-c", "protocol.file.allow=always",
                                      "--git-dir", str(repo)] + replaced, env=self.env,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
                if run.returncode:
                    raise ValueError("FIXTURE_GIT_FAILURE")
                return run.stdout

        self.api, self.local = API(), LocalGit

    def tip(self, ref=None):
        return self.git.run(self.remote, ["rev-parse", ref or self.ref]).decode().strip()

    def admitted(self):
        self.admissions += 1

    def kwargs(self):
        return dict(project=self.project, version=self.version, source=self.source, tree=self.tree,
                    main=self.source, revalidate_admission=self.admitted)

    def retain(self, **changes):
        return h.retain(self.api, "synthetic-not-a-secret", self.workspace,
                        **dict(self.kwargs(), originals=self.originals, receipt=self.receipt, **changes))

    def test_actual_git_preflight_push_fresh_fetch_across_products_and_versions(self):
        for project, version in (("APP03", "2.8.99"), ("APP06", "0.1.99"), ("APP101", "1.2.345")):
            with self.subTest(project=project, version=version):
                self.fixture(project, version)
                with patch.object(h, "Git", self.local):
                    pre = h.preflight(self.api, "synthetic-not-a-secret", self.workspace, **self.kwargs())
                    self.assertTrue(pre["dry_run"])
                    self.assertFalse(pre["originals_retained"])
                    self.assertEqual(self.tip(), self.source)
                    proof = self.retain()
                self.assertEqual(self.tip(), proof["hold"])
                self.assertEqual(self.tip("refs/heads/main"), self.source)
                self.assertEqual(proof["repository_id"], self.rid)
                self.assertEqual(len(proof["assets"]), len(self.originals))
                self.assertEqual(proof["tree"], self.tree)
                self.assertNotEqual(proof["hold_tree"], self.tree)
                self.assertEqual(list(self.workspace.iterdir()), [])
                self.assertTrue(any("--dry-run" in call for call in self.calls))

    def test_reject_wrong_receipt_inventory_version_and_unapproved_project(self):
        self.fixture()
        with self.assertRaisesRegex(ValueError, "HOLD_ORIGINAL_RECEIPT"):
            h.original_members(self.project, self.version, self.source, self.tree,
                               self.originals, {**self.receipt, next(iter(self.receipt)): {}})
        with self.assertRaisesRegex(ValueError, "HOLD_INVENTORY"):
            h.original_members(self.project, self.version, self.source, self.tree,
                               {**self.originals, "extra.zip": sample_zip()}, self.receipt)
        with self.assertRaisesRegex(ValueError, "HOLD_IDENTITY"):
            h.identity(self.project, "../main", self.source, self.tree)
        with self.assertRaisesRegex(ValueError, "TARGET_NOT_ADOPTED"):
            h.identity("SYS02", self.version, self.source, self.tree)
        self.assertEqual(self.tip(), self.source)

    def test_ref_already_retained_is_not_overwritten_or_rebuilt(self):
        self.fixture()
        with patch.object(h, "Git", self.local):
            first = self.retain()
            count = len(self.calls)
            with self.assertRaisesRegex(ValueError, "HOLD_RESERVED_REF"):
                self.retain()
        self.assertEqual(self.tip(), first["hold"])
        self.assertEqual(len(self.calls), count)

    def test_drift_before_push_preserves_original_ref_and_cleans_workspace(self):
        self.fixture()
        other = self.git.run(self.remote, ["commit-tree", self.tree, "-p", self.source,
                                           "-m", "synthetic concurrent main"]).decode().strip()
        def drift():
            self.admissions += 1
            if self.admissions == 2:
                self.git.run(self.remote, ["update-ref", "refs/heads/main", other])
        with patch.object(h, "Git", self.local):
            with self.assertRaisesRegex(ValueError, "MAIN_DRIFT"):
                self.retain(revalidate_admission=drift)
        self.assertEqual(self.tip(), self.source)
        self.assertFalse(any(call[0] == "push" for call in self.calls))
        self.assertEqual(list(self.workspace.iterdir()), [])

    def test_reject_remote_member_tamper_and_source_collision(self):
        self.fixture()
        members, specs = h.original_members(self.project, self.version, self.source, self.tree,
                                             self.originals, self.receipt)
        hold, ht = h.build_commit(self.git, self.remote, self.source, self.tree,
                                  members, self.project, self.version)
        h.verify_readback(self.git, self.remote, self.source, hold, ht, members, specs,
                          self.project, self.version, self.originals)
        bad = {**members, next(iter(members)): b"tampered"}
        with self.assertRaisesRegex(ValueError, "HOLD_REMOTE_MEMBER_BYTES"):
            h.verify_readback(self.git, self.remote, self.source, hold, ht, bad, specs,
                              self.project, self.version, self.originals)
        with self.assertRaisesRegex(ValueError, "HOLD_REMOTE_TREE"):
            h.verify_readback(self.git, self.remote, self.source, hold, self.tree, members, specs,
                              self.project, self.version, self.originals)
        with self.assertRaisesRegex(ValueError, "HOLD_DIFF"):
            h.build_commit(self.git, self.remote, hold, ht, members, self.project, self.version)

    def test_wrong_private_repo_id_and_unsafe_workspace_rejected_before_network(self):
        self.fixture()
        api = self.api
        repo = self.repo
        class WrongRepo:
            def call(self, path, **kw):
                row = api.call(path, **kw)
                return {**row, "id": row["id"] + 1} if path == "repos/" + repo else row
        with patch.object(h, "Git", self.local):
            with self.assertRaisesRegex(ValueError, "PRIVATE_REPOSITORY_IDENTITY"):
                h.retain(WrongRepo(), "synthetic-not-a-secret", self.workspace,
                         **self.kwargs(), originals=self.originals, receipt=self.receipt)
            self.workspace.chmod(0o755)
            with self.assertRaisesRegex(ValueError, "HOLD_WORKSPACE"):
                self.retain()
        self.assertEqual(self.calls, [])
        self.assertEqual(self.tip(), self.source)

    def test_write_failure_is_not_retried_or_claimed(self):
        self.fixture()
        local = self.local
        class Denied(local):
            def run(self, repo, args, data=None, network=False, timeout=90):
                if network and args[0] == "push":
                    raise ValueError("SYNTHETIC_WRITE_DENIED")
                return super().run(repo, args, data, network, timeout)
        with patch.object(h, "Git", Denied):
            with self.assertRaisesRegex(ValueError, "SYNTHETIC_WRITE_DENIED"):
                self.retain()
        self.assertEqual(self.tip(), self.source)
        self.assertEqual(list(self.workspace.iterdir()), [])


    def resume(self, **changes):
        return h.resume(self.api, "synthetic-read-only", self.workspace,
                        **(dict(self.kwargs(), originals=self.originals, receipt=self.receipt) | changes))

    def test_resume_after_successful_push_interrupted_readback(self):
        self.fixture()
        local = self.local

        class Interrupted(local):
            def fetch(self, bare, remote, ref, **kw):
                if bare.name == "readback.git":
                    raise TimeoutError("synthetic readback interruption")
                return super().fetch(bare, remote, ref, **kw)

        with patch.object(h, "Git", Interrupted):
            with self.assertRaises(TimeoutError):
                self.retain()
        hold = self.tip()
        self.assertNotEqual(hold, self.source)
        self.assertEqual(list(self.workspace.iterdir()), [])
        self.calls.clear()
        with patch.object(h, "Git", local), patch.object(h, "build_commit",
                                                        side_effect=AssertionError("no rebuild")):
            proof = self.resume()
        self.assertEqual(proof["hold"], hold)
        self.assertEqual(self.tip(), hold)
        self.assertEqual(self.tip("refs/heads/main"), self.source)
        self.assertEqual([x[0] for x in self.calls], ["fetch"])
        self.assertIn("--depth=2", self.calls[0])
        self.assertEqual(list(self.workspace.iterdir()), [])

    def test_resume_reserved_ref_never_writes(self):
        self.fixture()
        with patch.object(h, "Git", self.local):
            with self.assertRaisesRegex(ValueError, "HOLD_RESUME_NOT_RETAINED"):
                self.resume()
        self.assertEqual(self.calls, [])
        self.assertEqual(self.tip(), self.source)

    def test_resume_rejects_extra_path_or_wrong_mode_or_bytes(self):
        for fault in ("extra", "mode", "bytes"):
            with self.subTest(fault=fault):
                self.fixture()
                with patch.object(h, "Git", self.local):
                    proof = self.retain()
                self.git.run(self.remote, ["read-tree", proof["hold"]])
                members, _ = h.original_members(self.project, self.version, self.source,
                                                  self.tree, self.originals, self.receipt)
                path = sorted(members)[0]
                raw = members[path]
                if fault == "extra":
                    path += ".extra"
                if fault == "bytes":
                    raw += b"unexpected"
                blob = self.git.run(self.remote, ["hash-object", "-w", "--stdin"], raw).decode().strip()
                mode = "100755" if fault == "mode" else "100644"
                self.git.run(self.remote, ["update-index", "--add", "--cacheinfo",
                                          mode + "," + blob + "," + path])
                ht = self.git.run(self.remote, ["write-tree"]).decode().strip()
                bad = self.git.run(self.remote, ["commit-tree", ht, "-p", self.source,
                                                "-m", "synthetic wrong hold"]).decode().strip()
                self.git.run(self.remote, ["update-ref", self.ref, bad])
                self.calls.clear()
                with patch.object(h, "Git", self.local):
                    with self.assertRaisesRegex(ValueError, "HOLD_RESUME_DIFF"):
                        self.resume()
                self.assertEqual(self.tip(), bad)
                self.assertEqual([x[0] for x in self.calls], ["fetch"])

    def test_resume_rejects_wrong_parent(self):
        self.fixture()
        with patch.object(h, "Git", self.local):
            proof = self.retain()
        bad = self.git.run(self.remote, ["commit-tree", proof["hold_tree"], "-p", proof["hold"],
                                        "-m", "synthetic wrong parent"]).decode().strip()
        self.git.run(self.remote, ["update-ref", self.ref, bad])
        self.calls.clear()
        with patch.object(h, "Git", self.local):
            with self.assertRaisesRegex(ValueError, "HOLD_REMOTE_PARENT"):
                self.resume()
        self.assertEqual(self.tip(), bad)
        self.assertEqual([x[0] for x in self.calls], ["fetch"])

    def test_resume_revalidates_main_and_ref_after_readback(self):
        for fault in ("main", "hold"):
            with self.subTest(fault=fault):
                self.fixture()
                with patch.object(h, "Git", self.local):
                    self.retain()
                self.calls.clear()
                self.admissions = 0

                def drift():
                    self.admissions += 1
                    if self.admissions == 2:
                        ref = "refs/heads/main" if fault == "main" else self.ref
                        other = self.git.run(self.remote, ["commit-tree", self.tree, "-p",
                                                           self.source, "-m", fault]).decode().strip()
                        self.git.run(self.remote, ["update-ref", ref, other])

                with patch.object(h, "Git", self.local):
                    with self.assertRaisesRegex(ValueError, "MAIN_DRIFT|HOLD_REMOTE_DRIFT"):
                        self.resume(revalidate_admission=drift)
                self.assertEqual([x[0] for x in self.calls], ["fetch"])
                self.assertEqual(list(self.workspace.iterdir()), [])
                self.git.run(self.remote, ["update-ref", "refs/heads/main", self.source])

    def test_resume_rejects_unqualified_receipt_before_git(self):
        self.fixture()
        with patch.object(h, "Git", self.local):
            self.retain()
        self.calls.clear()
        with patch.object(h, "Git", self.local):
            with self.assertRaisesRegex(ValueError, "HOLD_ORIGINAL_RECEIPT"):
                self.resume(receipt={**self.receipt, next(iter(self.receipt)): {}})
        self.assertEqual(self.calls, [])


    def evidence_fixture(self, profile):
        import json
        import struct
        from scripts import shared_private_evidence as evidence
        self.fixture(evidence.EVIDENCE_PROFILES[profile], "1.0.0")
        self.evidence_profile = profile
        _, _, _, self.ref, _ = evidence.evidence_binding(profile, self.source, self.tree, 42, 77)
        self.git.run(self.remote, ["update-ref", self.ref, self.source])
        def encode(value):
            return json.dumps(value, sort_keys=True).encode()
        if profile == "app08-ux":
            scenes = ("login", "reader", "editor", "attachment-picker", "search-results",
                      "reader-find", "populated-list", "settings-account", "settings-updates")
            self.originals = {f"{s}-{w}.png": b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR" +
                              struct.pack(">II", w, 900) + b"synthetic header"
                              for s in scenes for w in (390, 768, 1440)}
            captures = {name: {"bytes": len(raw), "sha256": p.sha(raw)}
                        for name, raw in self.originals.items()}
            self.originals["receipt.json"] = encode(dict(product_source=self.source,
                product_tree=self.tree, test_source=self.source, test_tree=self.tree,
                run="42", complete=True, captures=captures))
            self.originals["measurements.json"] = encode(dict(source=self.source,
                browser="123.0", viewport_height=900, workload="stage6-synthetic-workspace",
                cache="warm", milliseconds={"search-warm": [1]*10, "reader-find-warm": [2]*10}))
        elif profile in ("app07-experience", "app01-experience"):
            pngs = evidence.app07_inventory() if profile == "app07-experience" else evidence.app01_inventory()
            self.originals = {name: b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR" +
                              struct.pack(">II", w, 900) + b"synthetic header"
                              for name, w in pngs.items()}
            images = [dict(name=name, bytes=len(raw), sha256=p.sha(raw))
                      for name, raw in self.originals.items()]
            rows = [dict(tag=f"{name}_{w}", status="MEASURED", samples=[
                dict(index=i, readyMs=1.2, visibleFixtureIds=[1], fit=False, openMs=2,
                     noIframe=True, closeMethod="BUTTON", closeMs=3, samePage=True,
                     focusReturn=False, operationCount=2) for i in (1, 2, 3)])
                for name in evidence.APP07_WORKSPACES for w in evidence.APP07_WIDTHS]
            search = [dict(width=w, index=i, status="MEASURED", readyMs=4.5, resultCount=1, fit=True)
                      for w in evidence.APP07_WIDTHS for i in (1, 2, 3)]
            self.originals["receipt.json"] = encode(dict(
                schema="vf-start-synthetic-independent-comparison-v1", side="new",
                source=self.source, tree=self.tree, productMain=self.source, productMainTree=self.tree,
                searchSamples=search, fixture="P01PAIR-27-resources-3-tracks-3-news",
                fixture_seed_sha256="a"*64, viewportHeight=900, widths=[390, 768, 1440], samplesPerCase=3,
                readyMetric="local-navigation-to-visible-management-opener-and-fixture-content-two-animation-frames",
                sourceScope="CHECKOUT_AND_INSTALLED_FULL_MANIFEST_MATCH_ARCHIVE_PROOF_REQUIRED",
                fullIdentity=dict(source=self.source, version="0.1.6", profile="normal", manifestSha256="b"*64),
                screenshots="PRIVATE_LOCAL_ONLY_REMOTE_RETENTION_NOT_CLAIMED",
                rows=rows, images=images, browser="123.0", node="v22.16.0", platform="linux",
                arch="x64", php="8.4.1",
                sampleOrder="three sequential full local navigations per case; no cold-cache equivalence claimed",
                pageErrors=1))
            if profile == "app01-experience":
                m = json.loads(self.originals["receipt.json"])
                m.update(side="old", source="1"*40, tree="2"*40, testSource=self.source,
                         testTree=self.tree, productMain=None, productMainTree=None,
                         fullIdentity=None, searchSamples=[], sourceScope="EXACT_DISPOSABLE_GIT_TREE")
                self.originals["receipt.json"] = encode(m)
        elif profile in ("app02-experience", "app08-experience"):
            pngs = evidence.doc_pair_inventory()
            self.originals = {name: b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR" +
                              struct.pack(">II", w, 900) + b"synthetic header"
                              for name, w in pngs.items()}
            captures = [dict(name=name, scene=name.rsplit("-", 1)[0], width=w, height=900,
                             overflow=0, bytes=len(self.originals[name]), sha256=p.sha(self.originals[name]))
                        for name, w in pngs.items()]
            old = profile == "app02-experience"
            route = "vue" if old else "workspace"
            rows = []
            for width in (390, 768, 1440):
                for task, samples, actions in (("search-title", (17,18,19), 2),
                    ("read-preview", (19,), 1), ("reader-find", (0,1,2), 1), ("open-editor", (19,), 1)):
                    rows.extend(dict(width=width, task=task, sample=i, ms=10, actions=actions,
                                     route=route) for i in samples)
            self.originals["receipt.json"] = encode(dict(schema="vf-doc-library-pair/1",
                side="APP02" if old else "APP08", runtimeVersion="1.0.0", browser="141.0.7390.37",
                php="8.4.28", node="v24.22.3", fixtureSha256="a"*64, bodySha256="b"*64,
                notes=24, engine="sqlite", source=self.source, tree=self.tree,
                productSource="1"*40, productTree="2"*40, run="42", rows=rows, captures=captures))
        else:
            raw = b"const synthetic = 42;"
            manifest = dict(schema="app101-generated-search/v1", repository_id=self.rid,
                source=self.source, tree=self.tree, path="src/assets/js/modules/public-static-search.js",
                bytes=len(raw), sha256=p.sha(raw), product="NOT_PROVEN")
            manifest.update({name: "a"*64 for name in ("package.json", "package-lock.json",
                "vite.config.mjs", "frontend/public-static-search.ts")})
            self.originals = {"public-static-search.js": raw, "manifest.json": encode(manifest)}
        self.receipt = {name: {"bytes": len(raw), "sha256": p.sha(raw), "blob": p.blob(raw)}
                        for name, raw in self.originals.items()}

    def retain_evidence(self, **changes):
        from scripts import shared_private_evidence as evidence
        kwargs = dict(profile=self.evidence_profile, source=self.source, tree=self.tree,
                      main=self.source, run=42, job=77, originals=self.originals,
                      receipt=self.receipt, revalidate_admission=self.admitted)
        kwargs.update(changes)
        with patch.object(evidence, "Git", self.local):
            return evidence.retain_evidence(self.api, "synthetic-not-a-secret", self.workspace, **kwargs)

    def test_development_evidence_actual_git_and_readback_only(self):
        for profile in ("app08-ux", "app101-generated-search", "app07-experience", "app01-experience", "app02-experience", "app08-experience"):
            with self.subTest(profile=profile):
                self.evidence_fixture(profile)
                proof = self.retain_evidence()
                self.assertEqual(self.tip(), proof["hold"])
                self.assertEqual(self.tip("refs/heads/main"), self.source)
                self.assertEqual(proof["members"], self.receipt)
                self.assertEqual(proof["release"], "NOT_PROVEN")
                pushes = sum(c[0] == "push" for c in self.calls)
                self.assertEqual(self.retain_evidence(readback_only=True)["hold"], proof["hold"])
                self.assertEqual(sum(c[0] == "push" for c in self.calls), pushes)
                with self.assertRaisesRegex(ValueError, "EVIDENCE_REF_DRIFT"):
                    self.retain_evidence()
                self.assertEqual(list(self.workspace.iterdir()), [])

    def test_doc_pair_rejects_wrong_side_incomplete_samples_and_original_drift(self):
        import json
        from scripts import shared_private_evidence as evidence
        for profile in ("app02-experience", "app08-experience"):
            for defect in ("side", "run", "missing-case", "duplicate-case", "image", "route", "find"):
                with self.subTest(profile=profile, defect=defect):
                    self.evidence_fixture(profile)
                    m = json.loads(self.originals["receipt.json"])
                    if defect == "side": m["side"] = "APP07"
                    elif defect == "run": m["run"] = "43"
                    elif defect == "missing-case": m["rows"].pop()
                    elif defect == "duplicate-case": m["rows"][1] = m["rows"][0]
                    elif defect == "image": m["captures"][0]["sha256"] = "0"*64
                    elif defect == "route": m["rows"][0]["route"] = "classic-full-reader"
                    elif defect == "find": m["rows"] = [x for x in m["rows"] if x["task"] != "reader-find"]
                    self.originals["receipt.json"] = json.dumps(m).encode()
                    raw = self.originals["receipt.json"]
                    self.receipt["receipt.json"] = dict(bytes=len(raw), sha256=p.sha(raw), blob=p.blob(raw))
                    with self.assertRaisesRegex(ValueError, "EVIDENCE_DOC_PAIR"):
                        evidence.evidence_members(profile, self.source, self.tree, 42, 77,
                                                  self.originals, self.receipt)

    def test_doc_pair_classic_distinguishes_full_reader_without_local_find(self):
        import json
        from scripts import shared_private_evidence as evidence
        self.evidence_fixture("app02-experience")
        m = json.loads(self.originals["receipt.json"])
        m["rows"] = [x for x in m["rows"] if x["task"] != "reader-find"]
        for row in m["rows"]:
            row["route"] = "classic-full-reader" if row["task"] == "read-preview" else "classic"
            row["actions"] = 1
        raw = json.dumps(m).encode()
        self.originals["receipt.json"] = raw
        self.receipt["receipt.json"] = dict(bytes=len(raw), sha256=p.sha(raw), blob=p.blob(raw))
        self.assertEqual(evidence.evidence_members("app02-experience", self.source, self.tree, 42, 77,
                                                   self.originals, self.receipt), self.receipt)

    def test_development_evidence_rejects_invalid_inventory_ledger_and_identity(self):
        import struct
        for fault, reason in (("extra", "EVIDENCE_INVENTORY"), ("ledger", "EVIDENCE_LEDGER"),
                              ("run", "EVIDENCE_VISUAL_RECEIPT"), ("dimensions", "EVIDENCE_PNG"),
                              ("reserved", "EVIDENCE_NOT_RETAINED")):
            with self.subTest(fault=fault):
                self.evidence_fixture("app08-ux")
                self.calls.clear()
                changes = {}
                if fault == "extra":
                    self.originals["unexpected.txt"] = b"synthetic"
                elif fault == "ledger":
                    self.receipt["reader-390.png"]["sha256"] = "0"*64
                elif fault == "run":
                    changes["run"] = 43
                elif fault == "dimensions":
                    name = "reader-390.png"
                    raw = self.originals[name][:16] + struct.pack(">II", 768, 900) + self.originals[name][24:]
                    self.originals[name] = raw
                    self.receipt[name] = {"bytes": len(raw), "sha256": p.sha(raw), "blob": p.blob(raw)}
                else:
                    changes["readback_only"] = True
                with self.assertRaisesRegex(ValueError, reason):
                    self.retain_evidence(**changes)
                self.assertEqual(self.calls, [])
                self.assertEqual(self.tip(), self.source)

    def test_app07_evidence_rejects_incomplete_or_unbound_receipt(self):
        import json
        for fault, code in (("missing", "EVIDENCE_INVENTORY"), ("source", "EVIDENCE_APP07_RECEIPT"),
                            ("duplicate-image", "EVIDENCE_APP07_IMAGES"), ("partial", "EVIDENCE_APP07_ROWS"),
                            ("duplicate-row", "EVIDENCE_APP07_ROWS"), ("timing", "EVIDENCE_APP07_SAMPLE"),
                            ("duplicate-search", "EVIDENCE_APP07_SEARCH"), ("old-side", "EVIDENCE_APP07_RECEIPT")):
            with self.subTest(fault=fault):
                self.evidence_fixture("app07-experience")
                self.calls.clear()
                m = json.loads(self.originals["receipt.json"])
                if fault == "missing":
                    self.originals.pop("new-HOME_390_default.png")
                    self.receipt.pop("new-HOME_390_default.png")
                elif fault == "source":
                    m["source"] = "0"*40
                elif fault == "duplicate-image":
                    m["images"][-1] = m["images"][0]
                elif fault == "partial":
                    m["rows"][0]["status"] = "NOT_PROVEN"
                elif fault == "duplicate-row":
                    m["rows"][-1] = m["rows"][0]
                elif fault == "timing":
                    m["rows"][0]["samples"][0]["readyMs"] = -1
                elif fault == "duplicate-search":
                    m["searchSamples"][-1] = m["searchSamples"][0]
                else:
                    m["side"] = "old"
                raw = json.dumps(m).encode()
                self.originals["receipt.json"] = raw
                self.receipt["receipt.json"] = dict(bytes=len(raw), sha256=p.sha(raw), blob=p.blob(raw))
                with self.assertRaisesRegex(ValueError, code):
                    self.retain_evidence()
                self.assertEqual(self.calls, [])
                self.assertEqual(self.tip(), self.source)

    def test_app01_experience_rejects_wrong_side_identity_inventory_and_partial_samples(self):
        import json
        for fault, code in (("side", "EVIDENCE_APP01_RECEIPT"), ("test-source", "EVIDENCE_APP01_RECEIPT"),
                            ("test-tree", "EVIDENCE_APP01_RECEIPT"), ("product", "EVIDENCE_APP01_RECEIPT"),
                            ("full", "EVIDENCE_APP01_RECEIPT"), ("search", "EVIDENCE_APP01_RECEIPT"),
                            ("missing", "EVIDENCE_INVENTORY"), ("duplicate", "EVIDENCE_APP01_IMAGES"),
                            ("partial", "EVIDENCE_APP01_ROWS"), ("timing", "EVIDENCE_APP01_SAMPLE")):
            with self.subTest(fault=fault):
                self.evidence_fixture("app01-experience")
                self.calls.clear()
                m = json.loads(self.originals["receipt.json"])
                if fault == "side": m["side"] = "new"
                elif fault == "test-source": m["testSource"] = "0"*40
                elif fault == "test-tree": m["testTree"] = "0"*40
                elif fault == "product": m["source"] = self.source
                elif fault == "full": m["fullIdentity"] = {}
                elif fault == "search": m["searchSamples"] = [{}]
                elif fault == "missing":
                    self.originals.pop("old-HOME_390_default.png")
                    self.receipt.pop("old-HOME_390_default.png")
                elif fault == "duplicate": m["images"][-1] = m["images"][0]
                elif fault == "partial": m["rows"][0]["status"] = "NOT_PROVEN"
                else: m["rows"][0]["samples"][0]["openMs"] = -1
                raw = json.dumps(m).encode()
                self.originals["receipt.json"] = raw
                self.receipt["receipt.json"] = dict(bytes=len(raw), sha256=p.sha(raw), blob=p.blob(raw))
                with self.assertRaisesRegex(ValueError, code):
                    self.retain_evidence()
                self.assertEqual(self.calls, [])
                self.assertEqual(self.tip(), self.source)

    def test_development_evidence_denied_write_is_not_retried(self):
        self.evidence_fixture("app101-generated-search")
        local, calls = self.local, self.calls
        class Denied(local):
            def run(self, repo, args, data=None, network=False, timeout=90):
                if network and args[0] == "push":
                    calls.append(tuple(args))
                    raise ValueError("FIXTURE_DENIED")
                return super().run(repo, args, data, network, timeout)
        self.local = Denied
        with self.assertRaisesRegex(ValueError, "FIXTURE_DENIED"):
            self.retain_evidence()
        self.assertEqual(sum(c[0] == "push" for c in calls), 1)
        self.assertEqual(self.tip(), self.source)
        self.assertEqual(list(self.workspace.iterdir()), [])



if __name__ == "__main__":
    unittest.main()
