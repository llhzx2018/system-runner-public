import copy
import contextlib
import errno
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from shared_test_comment_request import (OWNER, CONTROL_PR, PREFIX, parse_owner_comment,
    InvalidTask, verify_p07_repository, gov_review_metadata, gov_source_commands,
    dev02_review_metadata, dev02_asset_changes, run_dev02_review, dev02_architecture_commands)


def request():
    return {
        "schema": "vf-shared-test-job/v1", "task_id": "vf-p02-20261124-comment-01",
        "project": "P12",
        "source": {"repo": "llhzx2018/vf-doc", "sha": "a" * 40, "tree_sha": "b" * 40},
        "test_id": "git-integrity", "kind": "unit", "privacy": "PUBLIC_SAFE",
        "profile": "light", "timeout_seconds": 90, "submitted_at": 1,
        "allow_public_ephemeral": False,
    }


def event(job=None):
    return {
        "action": "created",
        "issue": {"number": CONTROL_PR, "pull_request": {"url": "PR_METADATA_ONLY"}},
        "comment": {"id": 771, "user": {"login": OWNER},
                    "body": PREFIX + json.dumps(job if job is not None else request())},
    }


def admit(e):
    return parse_owner_comment(e, actor=OWNER, triggering_actor=OWNER)


class TestOwnerCommentGateway(unittest.TestCase):
    def test_s01_lock_only_update_preserves_reader_and_rejects_extra_delta(self):
        from native_control_review import APP101_FLOW, APP101_REPO, app101_lock_update, blob_id, execution_review
        import tempfile
        from unittest.mock import patch
        pin, blob = "a"*40, "b"*40
        before = ('jobs:\n  native:\n    steps:\n'
                  '      - name: Run proof\n        id: native_proof\n        run: |\n'
                  '              need(rev(public,"HEAD:scripts/shared_test_lock.py")=="'
                  '7b93773d40bcd1561246e2892ea89ee236ff8a4e","LOCK_ENGINE")\n'
                  '              sys.path.insert(0,str(public/"scripts"))\n'
                  '              from shared_test_lock import heavy_lock\n'
                  + '              with heavy_lock("S01-C01"): pass\n'*3)
        expected = app101_lock_update(before, pin, blob)
        self.assertEqual(expected.count('with heavy_lock("S01-C01")'), 3)
        self.assertEqual(expected.count("persist-credentials: false"), 1)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work = root / APP101_FLOW
            work.parent.mkdir(parents=True)
            def git_bytes(_root, cmd, ref):
                if cmd == "show":
                    return before.encode()
                return (pin if ref == "HEAD" else blob).encode()
            def verify(text):
                work.write_bytes(text.encode())
                meta = dict(repo=APP101_REPO, reviewed_blobs={APP101_FLOW: blob_id(text.encode())},
                            paths=[APP101_FLOW], base="c"*40)
                with patch("native_control_review.syntax_blocks", return_value=[1, 2, 3, 4]), \
                        patch("native_control_review.s01_static") as static:
                    execution_review(root, root, {}, meta, git_bytes)
                    static.assert_called_once()
            verify(expected)
            # A different trusted HEAD with the same deployed lock is admissible.
            from native_control_review import NATIVE_LOCK_DEPLOYMENT
            deployed_pin, blob = NATIVE_LOCK_DEPLOYMENT
            deployed = app101_lock_update(before, deployed_pin, blob)
            verify(deployed)
            for bad in (deployed.replace(deployed_pin, "d"*40), deployed.replace(blob, "c"*40)):
                with self.assertRaisesRegex(ValueError, "CONTROL_LOCK_BOUNDARY"):
                    verify(bad)
            blob = "b"*40
            with self.assertRaisesRegex(ValueError, "CONTROL_LOCK_BOUNDARY"):
                verify(deployed)
            for bad in (expected.replace(pin, "c"*40), expected.replace(blob, "c"*40),
                        expected.replace("credentials: false", "credentials: true"),
                        expected.replace('S01-C01', 'S01-C02'), expected + "permissions: write-all\n"):
                with self.assertRaisesRegex(ValueError, "CONTROL_LOCK_BOUNDARY"):
                    verify(bad)
            with self.assertRaisesRegex(ValueError, "CONTROL_LOCK_BOUNDARY"):
                app101_lock_update(before.replace("native_proof", "unexpected"), pin, blob)

    def test_s01_routing_regular_files_only(self):
        import subprocess
        import tempfile
        from native_control_review import ROUTING, product_delta
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            def git(where, *args):
                return subprocess.check_output(["git", "-C", str(where), *args])
            git(root, "init", "-q")
            for path in ROUTING | {"src/index.php", "other/AGENTS.md", "VERSION"}:
                (root / path).parent.mkdir(parents=True, exist_ok=True)
                (root / path).write_text("original")
            git(root, "add", ".")
            base = git(root, "write-tree").decode().strip()
            for path in ROUTING | {"src/index.php", "other/AGENTS.md", "VERSION"}:
                (root / path).write_text("changed")
            git(root, "add", ".")
            tree = git(root, "write-tree").decode().strip()
            delta = [tuple(row.split("\t")) for row in git(
                root, "diff", "--no-renames", "--name-status", base, tree).decode().splitlines()]
            self.assertEqual(len(delta), 6)
            self.assertEqual(set(product_delta(git, root, base, tree, delta)),
                             {("M", "src/index.php"), ("M", "other/AGENTS.md"), ("M", "VERSION")})
            deny = [(status, "AGENTS.md") for status in ("A","D","T","R")]
            self.assertEqual(product_delta(git,root,base,tree,deny), deny)
            sha = git(root, "rev-parse", tree+":AGENTS.md").decode().strip()
            for mode in ("100755","120000"):
                git(root, "update-index", "--cacheinfo", mode+","+sha+",AGENTS.md")
                other = git(root, "write-tree").decode().strip()
                change = [("M","AGENTS.md")]
                for a,b in ((base,other),(other,base)):
                    self.assertEqual(product_delta(git,root,a,b,change), change)

    def test_separate_execution_surfaces(self):
        from native_control_review import (S01, UPDATES, APP101_FLOW, APP101_REPO,
            MANIFEST_PROGRAMS, channel_path, execution_scope, channel_surface, static_surface)
        self.assertTrue(execution_scope(UPDATES, set(MANIFEST_PROGRAMS)))
        self.assertFalse(execution_scope(UPDATES, set(MANIFEST_PROGRAMS) | {"projects/change.json"}))
        for repo, (_, component, flow, _) in S01.items():
            self.assertTrue(execution_scope(repo, {flow, APP101_FLOW}))
            self.assertFalse(execution_scope(repo, {flow, APP101_FLOW, "VERSION"}))
            self.assertEqual(execution_scope(repo, {channel_path(component)}), repo != APP101_REPO)
        old = {True: {"push": {"branches": ["main"]}, "pull_request": None},
               "jobs": {"static-source-contract": {}, "native": {"if": "original"}}}
        static_surface(old, None)
        self.assertIsNone(old[True]["pull_request"])
        self.assertEqual(old["jobs"]["native"], {"if": "original"})
        old = 'for rel,pin in (("scripts/check_manifest_contract.py","' + "a"*40 + '"),):\n    v=file(rel,base)'
        current = old.replace("rel,pin", "rel,ref,pin").replace("a"*40, "b"*40+'","'+"c"*40).replace("rel,base", "rel,ref")
        channel_surface(old, current)
        for bad in (current + "\npass", current.replace("rel,ref)", "rel,base)"),
                    current.replace("b"*40, "main")):
            with self.assertRaises(ValueError):
                channel_surface(old, bad)

    def test_s01_routing_exact_review_and_isolated_guard(self):
        import inspect, textwrap
        from unittest.mock import Mock, patch
        from native_control_review import (S01, ROUTING, metadata, product_delta, routing_flow,
                                           app101_review_marker, OID)
        for repo, (_,component,flow,args) in S01.items():
            paths = sorted(ROUTING | {flow})
            blobs = {p:str(i)*40 for i,p in enumerate(paths,1)}
            files = [dict(filename=p,status="modified",sha=b) for p,b in blobs.items()]
            meta = dict(base="a"*40, head="b"*40, tree="c"*40, pr=1, paths=paths, verified_files=files)
            marker = app101_review_marker(meta,blobs,component)
            row = dict(user=dict(id=OID,login=OWNER),submitted_at="fixture",state="COMMENTED",
                       author_association="OWNER",commit_id=meta["head"],body=marker)
            with patch("native_control_review.control_metadata",return_value=meta):
                api=Mock(return_value=[row])
                result = metadata(api,repo,meta["head"],meta["tree"])
                self.assertTrue(result["routing"])
                self.assertEqual(result["reviewed_blobs"],blobs)
                for bad in ([],[row,row],[dict(row,body=marker+"x")],[dict(row,commit_id=meta["base"])]):
                    with self.assertRaisesRegex(ValueError,"CONTROL_SOURCE_REVIEW"):
                        metadata(Mock(return_value=bad),repo,meta["head"],meta["tree"])
                meta["paths"]=paths+["src/index.php"]
                with self.assertRaisesRegex(ValueError,"CONTROL_DIFF"):
                    metadata(api,repo,meta["head"],meta["tree"])
            call = "diff("+args+")"
            old = "  records = "+call+"\n"
            new = textwrap.indent(inspect.getsource(product_delta),"  ")+old.replace(
                call,"product_delta(git,root,"+args+","+call+")")
            routing_flow(old,new,args)
            for bad in (new+"other()\n",new.replace("100644","120000"),
                        new.replace("VF_PROJECT.json","VERSION"),old):
                with self.assertRaisesRegex(ValueError,"CONTROL_DRIFT_SCOPE"):
                    routing_flow(old,bad,args)

    def test_app103_admission_reuses_existing_owner_lint_only(self):
        job=request()
        job.update(project="APP103", test_id="native-control-review", kind="lint")
        job["source"]["repo"]="llhzx2018/app-wp-m3u8"
        e=event(job)
        e["comment"].update(author_association="OWNER",created_at="t",updated_at="t")
        e["comment"]["user"]["id"]=211045687
        e["sender"]={"id":211045687}
        self.assertEqual(admit(e)["project"],"APP103")
        for key,value in (("test_id","python-syntax"),("project","APP101"),("kind","build")):
            with self.assertRaises(InvalidTask):
                admit(event(dict(job,**{key:value})))

    def test_shared_adapter_keeps_the_original_functions_and_all_guards(self):
        from native_control_review import shared_adapter
        header = "python3 - <<'PY'\ndef main():\n"
        helpers = ("    wp_core_expected_size = 1\n    wp_core_expected_sha256 = 'pin'\n"
                   "    def wp_core_archive(): return 1\n    def wp_core_extract(): pass\n"
                   "    def wp_core_verify(): pass\n")
        gate = "    if mode == 'maintenance':\n        with locked():\n            check_identity()\n"
        legacy = ("            workflow_text = data\n            start = 0\n            end = 1\n"
                  "            ns = {}\n            exec(fragment, ns)\n"
                  "            wp_archive = ns['wp_core_archive']()\n")
        old = header + gate + legacy + helpers + "PY\n"
        new = header + helpers + gate + "            wp_archive = wp_core_archive()\nPY\n"
        shared_adapter(old,new)
        for bad in (new.replace("pin","other"),new.replace("locked","unlocked"),
                    new.replace("check_identity()","pass"),new+"exit 0\n"):
            with self.assertRaisesRegex(ValueError, "CONTROL_ADAPTER_SCOPE"):
                shared_adapter(old,bad)

    def test_native_control_exact_checkout_phases_and_negatives(self):
        from native_control_review import expected_checkouts, check_phases
        for repo in ("dev-wordpress","site-web"):
            prefix=("vf-dev03-native-" if repo=="dev-wordpress" else "vf-web01-native-")+"$"+"{{ github.run_id }}"
            runtime={"VF_SOURCE":"$"+"{{ steps.admit.outputs.source }}","VF_TREE":"$"+"{{ steps.admit.outputs.tree }}"}
            if repo=="site-web":
                runtime["VF_PRIVATE_READ_TOKEN"]="$"+"{{ secrets.VF_PRIVATE_READ_TOKEN }}"
            steps=[{"id":"admit","env":{"GH_TOKEN":"$"+"{{ github.token }}"},"run":"true","shell":"bash"},
                   *expected_checkouts(repo),
                   {"run":"true","shell":"bash","env":runtime,"working-directory":prefix},
                   {"run":"echo CLEANUP=PASS","shell":"bash","if":"always() && steps.admit.outputs.admitted == 'yes'"}]
            check_phases(steps,repo)
            for idx,key,value in ((1,"persist-credentials",True),(1,"ref","main"),
                                  (2,"repository","llhzx2018/other"),(2,"token","arbitrary"),
                                  (3,"ref","main"),(3,"path","/outside")):
                bad=copy.deepcopy(steps);bad[idx]["with"][key]=value
                with self.assertRaisesRegex(ValueError,"CONTROL_CHECKOUT_ACTIONS"):
                    check_phases(bad,repo)
            bad=copy.deepcopy(steps);bad[2]["uses"]="actions/checkout@main"
            with self.assertRaisesRegex(ValueError,"CONTROL_CHECKOUT_ACTIONS"): check_phases(bad,repo)
            bad=copy.deepcopy(steps);bad[4]["env"]["TOKEN"]="not-approved"
            with self.assertRaisesRegex(ValueError,"CONTROL_RUNTIME_INPUTS"): check_phases(bad,repo)
            bad=copy.deepcopy(steps);bad[-1]["if"]="always()"
            with self.assertRaisesRegex(ValueError,"CONTROL_PHASES"): check_phases(bad,repo)
            with self.assertRaisesRegex(ValueError,"CONTROL_PHASES"):
                check_phases(steps+[{"uses":"anything"}],repo)

    def test_native_control_diagnostics_and_real_compilation(self):
        from native_control_review import failure_code, syntax_blocks
        import tempfile
        import subprocess
        self.assertEqual(failure_code(ValueError("CONTROL_CHECKOUT_BASE")),"CONTROL_CHECKOUT_BASE")
        self.assertEqual(failure_code(ValueError("credential SECRET")),"UNCLASSIFIED")
        self.assertEqual(failure_code(subprocess.CalledProcessError(1,["private"])),"CONTROL_PROCESS_EXIT")
        with tempfile.TemporaryDirectory() as d:
            env={"PATH":"/usr/local/bin:/usr/bin:/bin","HOME":d,"LANG":"C.UTF-8"}
            code="set -euo pipefail\npython3 -I -B - <<'PY'\nprint('fixture')\nPY\n"
            self.assertEqual(len(syntax_blocks({"steps":[{"run":code}]},Path(d),env)),1)
            bad=code.replace("print('fixture')","if")
            with self.assertRaises(SyntaxError):
                syntax_blocks({"steps":[{"run":bad}]},Path(d),env)

    def test_web01_native_successor_review_binding(self):
        from native_control_review import PROFILES, metadata
        from unittest.mock import Mock, patch
        rid,path,*_=PROFILES["site-web"]
        base,source,tree,blob=("a"*40,"b"*40,"c"*40,"d"*40)
        meta={"base":base,"head":source,"tree":tree,"paths":[path],"pr":88}
        marker=f"VF-NATIVE-CONTROL-SOURCE-REVIEW-V1 BASE={base} SOURCE={source} TREE={tree} BLOB={blob}"
        review={"state":"COMMENTED","commit_id":source,"user":{"id":211045687,"login":"llhzx2018"},
                "author_association":"OWNER","submitted_at":"fixture","body":marker+"\nsource reviewed"}
        files=[{"filename":path,"status":"modified","sha":blob}]
        def run(rows, file_rows=files):
            api=Mock(side_effect=[rows])
            with patch("native_control_review.control_metadata",return_value=dict(meta,verified_files=file_rows)):
                return metadata(api,"site-web",source,tree)
        self.assertEqual(run([review])["reviewed_blob"],blob)
        for bad in ([],[review,review],[dict(review,commit_id="e"*40)],
                    [dict(review,state="APPROVED")],[dict(review,author_association="MEMBER")],
                    [dict(review,body=marker.replace(blob,"e"*40))],
                    [dict(review,user={"id":1,"login":"llhzx2018"})]):
            with self.assertRaisesRegex(ValueError,"CONTROL_SOURCE_REVIEW"):
                run(bad)
        with self.assertRaisesRegex(ValueError,"CONTROL_DIFF"):
            run([review],[dict(files[0],status="added")])

    def test_web01_native_successor_preserves_trusted_surface(self):
        from native_control_review import check_successor_surface
        name="dev-ui-native"
        steps=[{"shell":"bash","run":"admit"},{"uses":"checkout"},
               {"with":{"ref":"a"*40,"repository":"llhzx2018/dev-ui","persist-credentials":False}},
               {"uses":"public"},{"shell":"bash","run":"old build","env":{"TOKEN":"existing"}},
               {"shell":"bash","run":"echo CLEANUP=PASS","if":"always() && steps.admit.outputs.admitted == 'yes'"}]
        old={"permissions":{"contents":"read"},"jobs":{name:{"steps":steps},"historical":{"permissions":{"contents":"write"}}}}
        good=copy.deepcopy(old)
        good["jobs"][name]["steps"][2]["with"]["ref"]="b"*40
        good["jobs"][name]["steps"][4]["run"]="new source-reviewed build"
        check_successor_surface(old,good,name)
        for mutate in (
            lambda x:x["jobs"]["historical"].update(permissions={"contents":"read"}),
            lambda x:x["jobs"][name].update(environment="production"),
            lambda x:x["jobs"][name]["steps"][4]["env"].update(TOKEN="another"),
            lambda x:x["jobs"][name]["steps"][0].update(run="new admission"),
            lambda x:x["jobs"][name]["steps"][5].update(run="new cleanup"),
            lambda x:x["jobs"][name]["steps"][2]["with"].update(ref="main"),
            lambda x:x["jobs"][name]["steps"][2]["with"].update(repository="another"),
            lambda x:x.update(permissions={"contents":"write"})):
            bad=copy.deepcopy(good);mutate(bad)
            with self.assertRaises(ValueError):check_successor_surface(old,bad,name)

    def test_app102_native_surface_keeps_retention_alias_and_owner_guards(self):
        import yaml
        from native_control_review import app102_surface
        job = {"if": "OWNER && (endsWith(github.event.comment.body, ' TEST=app102-issued-channel'))",
               "runs-on": ["vf-s01-c02"], "timeout-minutes": 90,
               "steps": [{"shell":"bash","run":"true"} for _ in range(10)]}
        old = {"on":{"issue_comment":{"types":["created"]}},
               "permissions":{"contents":"read","pull-requests":"read"},
               "jobs":{"native":job,"retain":{"steps":[job["steps"][5]]}}}
        # Independent retention step shares the script, not the mutable mapping.
        good = copy.deepcopy(old)
        native = good["jobs"]["native"]
        native["steps"][5] = copy.deepcopy(native["steps"][5])
        native["if"] = native["if"][:-1] + " || endsWith(github.event.comment.body, ' TEST=app102-maintenance-review'))"
        for index in (4,5,6):
            native["steps"][index]["if"] = "steps.admit.outputs.mode != 'maintenance'"
        native["steps"][0]["run"] = "reviewed admit"
        native["steps"][8]["run"] = "reviewed product"
        dump = lambda x: yaml.safe_dump(x).encode()
        app102_surface(dump(old),dump(good))
        for change in (
            lambda x:x["jobs"]["retain"]["steps"][0].update(
                {"if":"steps.admit.outputs.mode != 'maintenance'"}),
            lambda x:x["jobs"]["native"].update({"if":x["jobs"]["native"]["if"].replace("OWNER && ","")}),
            lambda x:x["jobs"]["native"]["steps"][4].update({"uses":"arbitrary"}),
            lambda x:x["jobs"]["native"]["steps"][9].update({"run":"no cleanup"}),
            lambda x:x["jobs"]["native"]["steps"][0].update({"env":{"TOKEN":"unexpected"}}),
            lambda x:x["permissions"].update({"contents":"write"})):
            bad=copy.deepcopy(good);change(bad)
            with self.assertRaises(ValueError): app102_surface(dump(old),dump(bad))

    def test_app102_native_control_private_review_and_route(self):
        from native_control_review import APP102_REPO, APP102_PATHS, APP102_FLOW, APP102_TEST, metadata
        from unittest.mock import Mock, patch
        base, source, tree, workflow, test = ("a"*40, "b"*40, "c"*40, "d"*40, "e"*40)
        job = request()
        job.update(project="APP102", test_id="native-control-review", kind="lint", timeout_seconds=600)
        job["source"].update(repo="llhzx2018/"+APP102_REPO, sha=source, tree_sha=tree)
        e = event(job)
        e["sender"] = {"id":211045687}
        e["comment"].update(author_association="OWNER",created_at="fixture",updated_at="fixture")
        e["comment"]["user"]["id"] = 211045687
        self.assertEqual(admit(e)["repo"], APP102_REPO)
        for change in ({"project":"S01"}, {"test_id":"git-integrity"}, {"kind":"build"},
                       {"privacy":"PRIVATE_EVIDENCE"}, {"timeout_seconds":601}):
            bad=copy.deepcopy(e);bad["comment"]["body"]=PREFIX+json.dumps(dict(job,**change))
            with self.assertRaises(InvalidTask): admit(bad)
        meta=dict(base=base,head=source,tree=tree,paths=sorted(APP102_PATHS),pr=12)
        files=[dict(filename=APP102_FLOW,status="modified",sha=workflow),
               dict(filename=APP102_TEST,status="modified",sha=test)]
        marker=(f"VF-APP102-CONTROL-SOURCE-REVIEW-V1 BASE={base} SOURCE={source} "
                f"TREE={tree} WORKFLOW={workflow} TEST={test}")
        review=dict(state="COMMENTED",commit_id=source,user=dict(id=211045687,login=OWNER),
                    author_association="OWNER",submitted_at="fixture",body=marker)
        with patch("native_control_review.control_metadata",return_value=dict(meta,verified_files=files)):
            self.assertEqual(metadata(Mock(return_value=[review]),APP102_REPO,source,tree)
                             ["reviewed_blobs"],{APP102_FLOW:workflow,APP102_TEST:test})
            for bad in ([],[review,review],[dict(review,commit_id=base)],
                        [dict(review,body=marker.replace(test,base))]):
                with self.assertRaisesRegex(ValueError,"CONTROL_SOURCE_REVIEW"):
                    metadata(Mock(return_value=bad),APP102_REPO,source,tree)
        with patch("native_control_review.control_metadata",return_value=dict(meta,verified_files=files[:1])):
            with self.assertRaisesRegex(ValueError,"CONTROL_DIFF"):
                metadata(Mock(),APP102_REPO,source,tree)

    def test_app101_native_control_review_scope(self):
        from native_control_review import APP101_REPO, APP101_PROFILES, app101_review_marker, metadata
        from unittest.mock import Mock, patch
        base, source, tree = ("a"*40, "b"*40, "c"*40)
        job = request()
        job.update(project="APP101", test_id="native-control-review", kind="lint", timeout_seconds=600)
        job["source"].update(repo="llhzx2018/"+APP101_REPO, sha=source, tree_sha=tree)
        e = event(job)
        e["sender"] = {"id":211045687}
        e["comment"].update(author_association="OWNER",created_at="fixture",updated_at="fixture")
        e["comment"]["user"]["id"] = 211045687
        self.assertEqual(admit(e)["repo"], APP101_REPO)
        for change in ({"project":"S01"}, {"test_id":"git-integrity"}, {"kind":"build"},
                       {"privacy":"PRIVATE_EVIDENCE"}, {"timeout_seconds":601}):
            bad=copy.deepcopy(e);bad["comment"]["body"]=PREFIX+json.dumps(dict(job,**change))
            with self.assertRaises(InvalidTask): admit(bad)
        for pr, paths in APP101_PROFILES.items():
            if pr in (457,458,459,460,464,465,466,467,468,469,470,471,472):
                continue  # exact frozen cases tested separately below
            blobs={p:format(i+10,"040x") for i,p in enumerate(sorted(paths))}
            meta=dict(base=base,head=source,tree=tree,paths=sorted(paths),pr=pr)
            files=[dict(filename=p,status=status,sha=blobs[p]) for p,status in paths.items()]
            marker=app101_review_marker(meta,blobs)
            review=dict(state="COMMENTED",commit_id=source,user=dict(id=211045687,login=OWNER),
                        author_association="OWNER",submitted_at="fixture",body=marker)
            with patch("native_control_review.control_metadata",return_value=dict(meta,verified_files=files)):
                self.assertEqual(metadata(Mock(return_value=[review]),APP101_REPO,source,tree)
                                 ["reviewed_blobs"],blobs)
                for bad in ([],[review,review],[dict(review,commit_id=base)],
                            [dict(review,body=marker.replace(tree,base))],
                            [dict(review,state="APPROVED")]):
                    with self.assertRaisesRegex(ValueError,"CONTROL_SOURCE_REVIEW"):
                        metadata(Mock(return_value=bad),APP101_REPO,source,tree)
            with patch("native_control_review.control_metadata",return_value=dict(meta,verified_files=files[:-1])):
                with self.assertRaisesRegex(ValueError,"CONTROL_DIFF"):
                    metadata(Mock(),APP101_REPO,source,tree)
            with patch("native_control_review.control_metadata",return_value=dict(meta,pr=999)):
                with self.assertRaisesRegex(ValueError,"CONTROL_DIFF"):
                    metadata(Mock(),APP101_REPO,source,tree)


    def test_app101_install_readback_exact_successor(self):
        from native_control_review import (APP101_REPO, APP101_FLOW, APP101_MEASURE_BLOBS,
            APP101_INSTALL_READBACK_IDENTITY, APP101_INSTALL_READBACK_BLOBS, APP101_INSTALL_READBACK_LINES,
            APP101_INSTALL_READBACK_SPANS, app101_install_readback_identity, app101_install_readback_surface,
            app101_review_marker, metadata, blob_id, OID)
        base,head,tree=APP101_INSTALL_READBACK_IDENTITY
        blobs=APP101_INSTALL_READBACK_BLOBS
        meta=dict(pr=465,base=base,head=head,tree=tree,paths=sorted(blobs))
        files=[dict(filename=p,status="modified",sha=b) for p,b in blobs.items()]
        review=dict(state="COMMENTED",commit_id=head,user=dict(id=OID,login=OWNER),
                    author_association="OWNER",submitted_at="fixture",body=app101_review_marker(meta,blobs))
        def run(m, rows=files, reviews=None):
            with patch("native_control_review.control_metadata",return_value=dict(m,verified_files=rows)):
                return metadata(lambda method,path: [review] if reviews is None else reviews,APP101_REPO,head,tree)
        self.assertEqual(run(meta)["reviewed_blobs"],blobs)
        for key in ("base","head","tree","pr"):
            with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_IDENTITY"):
                app101_install_readback_identity(dict(meta,**{key:0 if key=="pr" else "0"*40}),blobs)
        with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_IDENTITY"):
            app101_install_readback_identity(meta,dict(blobs,**{APP101_FLOW:"0"*40}))
        with self.assertRaisesRegex(ValueError,"CONTROL_SOURCE_REVIEW"):
            run(meta,reviews=[dict(review,state="APPROVED")])
        with self.assertRaisesRegex(ValueError,"CONTROL_DIFF"):
            run(meta,rows=files[:1])
        for path,spans in APP101_INSTALL_READBACK_SPANS.items():
            n,m=APP101_INSTALL_READBACK_LINES[path]
            before=[("old-%d\n"%i).encode() for i in range(n)]
            after=before[:]
            for lo,hi,start,end in reversed(spans):
                after[lo:hi]=[("new-%d-%d\n"%(lo,j)).encode() for j in range(end-start)]
            self.assertEqual(len(after),m)
            old,new=b"".join(before),b"".join(after)
            with patch("native_control_review.APP101_MEASURE_BLOBS",dict(APP101_MEASURE_BLOBS,**{path:blob_id(old)})), \
                 patch("native_control_review.APP101_INSTALL_READBACK_BLOBS",dict(blobs,**{path:blob_id(new)})):
                app101_install_readback_surface(path,old,new)
                with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_BLOB"):
                    app101_install_readback_surface(path,old,new+b"extra\n")
            bad=new.replace(b"old-0\n",b"tampered\n",1)
            with patch("native_control_review.APP101_MEASURE_BLOBS",dict(APP101_MEASURE_BLOBS,**{path:blob_id(old)})), \
                 patch("native_control_review.APP101_INSTALL_READBACK_BLOBS",dict(blobs,**{path:blob_id(bad)})):
                with self.assertRaisesRegex(ValueError,"CONTROL_PRESERVE_EXISTING"):
                    app101_install_readback_surface(path,old,bad)

    def test_app101_install_slug_exact_successor(self):
        from native_control_review import (APP101_REPO, APP101_FLOW, APP101_INSTALL_READBACK_BLOBS,
            APP101_INSTALL_SLUG_IDENTITY, APP101_INSTALL_SLUG_BLOBS, APP101_INSTALL_SLUG_LINES,
            APP101_INSTALL_SLUG_SPANS, app101_install_readback_identity, app101_install_readback_surface,
            app101_review_marker, metadata, blob_id, OID)
        base,head,tree=APP101_INSTALL_SLUG_IDENTITY
        blobs=APP101_INSTALL_SLUG_BLOBS
        meta=dict(pr=466,base=base,head=head,tree=tree,paths=sorted(blobs))
        files=[dict(filename=p,status="modified",sha=b) for p,b in blobs.items()]
        review=dict(state="COMMENTED",commit_id=head,user=dict(id=OID,login=OWNER),
                    author_association="OWNER",submitted_at="fixture",body=app101_review_marker(meta,blobs))
        def run(m, rows=files, reviews=None):
            with patch("native_control_review.control_metadata",return_value=dict(m,verified_files=rows)):
                return metadata(lambda method,path: [review] if reviews is None else reviews,APP101_REPO,head,tree)
        self.assertEqual(run(meta)["reviewed_blobs"],blobs)
        for key in ("base","head","tree","pr"):
            with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_IDENTITY"):
                app101_install_readback_identity(dict(meta,**{key:0 if key=="pr" else "0"*40}),blobs)
        with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_IDENTITY"):
            app101_install_readback_identity(meta,dict(blobs,**{APP101_FLOW:"0"*40}))
        with self.assertRaisesRegex(ValueError,"CONTROL_SOURCE_REVIEW"):
            run(meta,reviews=[dict(review,state="APPROVED")])
        with self.assertRaisesRegex(ValueError,"CONTROL_DIFF"):
            run(meta,rows=files[:1])
        for path,spans in APP101_INSTALL_SLUG_SPANS.items():
            n,m=APP101_INSTALL_SLUG_LINES[path]
            before=[("old-%d\n"%i).encode() for i in range(n)]
            after=before[:]
            for lo,hi,start,end in reversed(spans):
                after[lo:hi]=[("new-%d-%d\n"%(lo,j)).encode() for j in range(end-start)]
            self.assertEqual(len(after),m)
            old,new=b"".join(before),b"".join(after)
            with patch("native_control_review.APP101_INSTALL_READBACK_BLOBS",dict(APP101_INSTALL_READBACK_BLOBS,**{path:blob_id(old)})), \
                 patch("native_control_review.APP101_INSTALL_SLUG_BLOBS",dict(blobs,**{path:blob_id(new)})):
                app101_install_readback_surface(path,old,new,466)
                with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_BLOB"):
                    app101_install_readback_surface(path,old,new+b"extra\n",466)
            bad=new.replace(b"old-0\n",b"tampered\n",1)
            with patch("native_control_review.APP101_INSTALL_READBACK_BLOBS",dict(APP101_INSTALL_READBACK_BLOBS,**{path:blob_id(old)})), \
                 patch("native_control_review.APP101_INSTALL_SLUG_BLOBS",dict(blobs,**{path:blob_id(bad)})):
                with self.assertRaisesRegex(ValueError,"CONTROL_PRESERVE_EXISTING"):
                    app101_install_readback_surface(path,old,bad,466)

    def test_app101_original_count_exact_successor(self):
        from native_control_review import (APP101_REPO, APP101_FLOW, APP101_INSTALL_SLUG_BLOBS,
            APP101_ORIGINAL_COUNT_IDENTITY, APP101_ORIGINAL_COUNT_BLOBS, APP101_ORIGINAL_COUNT_LINES,
            APP101_ORIGINAL_COUNT_SPANS, app101_install_readback_identity, app101_install_readback_surface,
            app101_review_marker, metadata, blob_id, OID)
        base,head,tree=APP101_ORIGINAL_COUNT_IDENTITY
        blobs=APP101_ORIGINAL_COUNT_BLOBS
        meta=dict(pr=467,base=base,head=head,tree=tree,paths=sorted(blobs))
        files=[dict(filename=p,status="modified",sha=b) for p,b in blobs.items()]
        review=dict(state="COMMENTED",commit_id=head,user=dict(id=OID,login=OWNER),
                    author_association="OWNER",submitted_at="fixture",body=app101_review_marker(meta,blobs))
        def run(m, rows=files, reviews=None):
            with patch("native_control_review.control_metadata",return_value=dict(m,verified_files=rows)):
                return metadata(lambda method,path: [review] if reviews is None else reviews,APP101_REPO,head,tree)
        self.assertEqual(run(meta)["reviewed_blobs"],blobs)
        for key in ("base","head","tree","pr"):
            with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_IDENTITY"):
                app101_install_readback_identity(dict(meta,**{key:0 if key=="pr" else "0"*40}),blobs)
        with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_IDENTITY"):
            app101_install_readback_identity(meta,dict(blobs,**{APP101_FLOW:"0"*40}))
        with self.assertRaisesRegex(ValueError,"CONTROL_SOURCE_REVIEW"):
            run(meta,reviews=[dict(review,state="APPROVED")])
        with self.assertRaisesRegex(ValueError,"CONTROL_DIFF"):
            run(meta,rows=files[:1])
        for path,spans in APP101_ORIGINAL_COUNT_SPANS.items():
            n,m=APP101_ORIGINAL_COUNT_LINES[path]
            before=[("old-%d\n"%i).encode() for i in range(n)]
            after=before[:]
            for lo,hi,start,end in reversed(spans):
                after[lo:hi]=[("new-%d-%d\n"%(lo,j)).encode() for j in range(end-start)]
            self.assertEqual(len(after),m)
            old,new=b"".join(before),b"".join(after)
            with patch("native_control_review.APP101_INSTALL_SLUG_BLOBS",dict(APP101_INSTALL_SLUG_BLOBS,**{path:blob_id(old)})), \
                 patch("native_control_review.APP101_ORIGINAL_COUNT_BLOBS",dict(blobs,**{path:blob_id(new)})):
                app101_install_readback_surface(path,old,new,467)
                with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_BLOB"):
                    app101_install_readback_surface(path,old,new+b"extra\n",467)
            bad=new.replace(b"old-0\n",b"tampered\n",1)
            with patch("native_control_review.APP101_INSTALL_SLUG_BLOBS",dict(APP101_INSTALL_SLUG_BLOBS,**{path:blob_id(old)})), \
                 patch("native_control_review.APP101_ORIGINAL_COUNT_BLOBS",dict(blobs,**{path:blob_id(bad)})):
                with self.assertRaisesRegex(ValueError,"CONTROL_PRESERVE_EXISTING"):
                    app101_install_readback_surface(path,old,bad,467)

    def test_app101_licensed_fixture_exact_successor(self):
        from native_control_review import (APP101_REPO, APP101_FLOW, APP101_ORIGINAL_COUNT_BLOBS,
            APP101_LICENSED_FIXTURE_IDENTITY, APP101_LICENSED_FIXTURE_BLOBS, APP101_LICENSED_FIXTURE_LINES,
            APP101_LICENSED_FIXTURE_SPANS, app101_install_readback_identity, app101_install_readback_surface,
            app101_review_marker, metadata, blob_id, OID)
        base,head,tree=APP101_LICENSED_FIXTURE_IDENTITY
        blobs=APP101_LICENSED_FIXTURE_BLOBS
        meta=dict(pr=468,base=base,head=head,tree=tree,paths=sorted(blobs))
        files=[dict(filename=p,status="modified",sha=b) for p,b in blobs.items()]
        review=dict(state="COMMENTED",commit_id=head,user=dict(id=OID,login=OWNER),
                    author_association="OWNER",submitted_at="fixture",body=app101_review_marker(meta,blobs))
        def run(m, rows=files, reviews=None):
            with patch("native_control_review.control_metadata",return_value=dict(m,verified_files=rows)):
                return metadata(lambda method,path: [review] if reviews is None else reviews,APP101_REPO,head,tree)
        self.assertEqual(run(meta)["reviewed_blobs"],blobs)
        for key in ("base","head","tree","pr"):
            with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_IDENTITY"):
                app101_install_readback_identity(dict(meta,**{key:0 if key=="pr" else "0"*40}),blobs)
        with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_IDENTITY"):
            app101_install_readback_identity(meta,dict(blobs,**{APP101_FLOW:"0"*40}))
        with self.assertRaisesRegex(ValueError,"CONTROL_SOURCE_REVIEW"):
            run(meta,reviews=[dict(review,state="APPROVED")])
        with self.assertRaisesRegex(ValueError,"CONTROL_DIFF"):
            run(meta,rows=files[:1])
        for path,spans in APP101_LICENSED_FIXTURE_SPANS.items():
            n,m=APP101_LICENSED_FIXTURE_LINES[path]
            before=[("old-%d\n"%i).encode() for i in range(n)]
            after=before[:]
            for lo,hi,start,end in reversed(spans):
                after[lo:hi]=[("new-%d-%d\n"%(lo,j)).encode() for j in range(end-start)]
            self.assertEqual(len(after),m)
            old,new=b"".join(before),b"".join(after)
            with patch("native_control_review.APP101_ORIGINAL_COUNT_BLOBS",dict(APP101_ORIGINAL_COUNT_BLOBS,**{path:blob_id(old)})), \
                 patch("native_control_review.APP101_LICENSED_FIXTURE_BLOBS",dict(blobs,**{path:blob_id(new)})):
                app101_install_readback_surface(path,old,new,468)
                with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_BLOB"):
                    app101_install_readback_surface(path,old,new+b"extra\n",468)
            bad=new.replace(b"old-0\n",b"tampered\n",1)
            with patch("native_control_review.APP101_ORIGINAL_COUNT_BLOBS",dict(APP101_ORIGINAL_COUNT_BLOBS,**{path:blob_id(old)})), \
                 patch("native_control_review.APP101_LICENSED_FIXTURE_BLOBS",dict(blobs,**{path:blob_id(bad)})):
                with self.assertRaisesRegex(ValueError,"CONTROL_PRESERVE_EXISTING"):
                    app101_install_readback_surface(path,old,bad,468)

    def test_app101_license_activation_exact_successor(self):
        from native_control_review import (APP101_REPO, APP101_FLOW, APP101_LICENSED_FIXTURE_BLOBS,
            APP101_LICENSE_ACTIVATION_IDENTITY, APP101_LICENSE_ACTIVATION_BLOBS, APP101_LICENSE_ACTIVATION_LINES,
            APP101_LICENSE_ACTIVATION_SPANS, app101_install_readback_identity, app101_install_readback_surface,
            app101_review_marker, metadata, blob_id, OID)
        base,head,tree=APP101_LICENSE_ACTIVATION_IDENTITY
        blobs=APP101_LICENSE_ACTIVATION_BLOBS
        meta=dict(pr=469,base=base,head=head,tree=tree,paths=sorted(blobs))
        files=[dict(filename=p,status="modified",sha=b) for p,b in blobs.items()]
        review=dict(state="COMMENTED",commit_id=head,user=dict(id=OID,login=OWNER),
                    author_association="OWNER",submitted_at="fixture",body=app101_review_marker(meta,blobs))
        def run(m, rows=files, reviews=None):
            with patch("native_control_review.control_metadata",return_value=dict(m,verified_files=rows)):
                return metadata(lambda method,path: [review] if reviews is None else reviews,APP101_REPO,head,tree)
        self.assertEqual(run(meta)["reviewed_blobs"],blobs)
        for key in ("base","head","tree","pr"):
            with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_IDENTITY"):
                app101_install_readback_identity(dict(meta,**{key:0 if key=="pr" else "0"*40}),blobs)
        with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_IDENTITY"):
            app101_install_readback_identity(meta,dict(blobs,**{APP101_FLOW:"0"*40}))
        with self.assertRaisesRegex(ValueError,"CONTROL_SOURCE_REVIEW"):
            run(meta,reviews=[dict(review,state="APPROVED")])
        with self.assertRaisesRegex(ValueError,"CONTROL_DIFF"):
            run(meta,rows=files[:1])
        for path,spans in APP101_LICENSE_ACTIVATION_SPANS.items():
            n,m=APP101_LICENSE_ACTIVATION_LINES[path]
            before=[("old-%d\n"%i).encode() for i in range(n)]
            after=before[:]
            for lo,hi,start,end in reversed(spans):
                after[lo:hi]=[("new-%d-%d\n"%(lo,j)).encode() for j in range(end-start)]
            self.assertEqual(len(after),m)
            old,new=b"".join(before),b"".join(after)
            with patch("native_control_review.APP101_LICENSED_FIXTURE_BLOBS",dict(APP101_LICENSED_FIXTURE_BLOBS,**{path:blob_id(old)})), \
                 patch("native_control_review.APP101_LICENSE_ACTIVATION_BLOBS",dict(blobs,**{path:blob_id(new)})):
                app101_install_readback_surface(path,old,new,469)
                with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_BLOB"):
                    app101_install_readback_surface(path,old,new+b"extra\n",469)
            bad=new.replace(b"old-0\n",b"tampered\n",1)
            with patch("native_control_review.APP101_LICENSED_FIXTURE_BLOBS",dict(APP101_LICENSED_FIXTURE_BLOBS,**{path:blob_id(old)})), \
                 patch("native_control_review.APP101_LICENSE_ACTIVATION_BLOBS",dict(blobs,**{path:blob_id(bad)})):
                with self.assertRaisesRegex(ValueError,"CONTROL_PRESERVE_EXISTING"):
                    app101_install_readback_surface(path,old,bad,469)

    def test_app101_component_readback_exact_successor(self):
        from native_control_review import (APP101_REPO, APP101_FLOW, APP101_LICENSE_ACTIVATION_BLOBS,
            APP101_COMPONENT_READBACK_IDENTITY, APP101_COMPONENT_READBACK_BLOBS, APP101_COMPONENT_READBACK_LINES,
            APP101_COMPONENT_READBACK_SPANS, app101_install_readback_identity, app101_install_readback_surface,
            app101_review_marker, metadata, blob_id, OID)
        base,head,tree=APP101_COMPONENT_READBACK_IDENTITY
        blobs=APP101_COMPONENT_READBACK_BLOBS
        meta=dict(pr=470,base=base,head=head,tree=tree,paths=sorted(blobs))
        files=[dict(filename=p,status="modified",sha=b) for p,b in blobs.items()]
        review=dict(state="COMMENTED",commit_id=head,user=dict(id=OID,login=OWNER),
                    author_association="OWNER",submitted_at="fixture",body=app101_review_marker(meta,blobs))
        def run(m, rows=files, reviews=None):
            with patch("native_control_review.control_metadata",return_value=dict(m,verified_files=rows)):
                return metadata(lambda method,path: [review] if reviews is None else reviews,APP101_REPO,head,tree)
        self.assertEqual(run(meta)["reviewed_blobs"],blobs)
        for key in ("base","head","tree","pr"):
            with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_IDENTITY"):
                app101_install_readback_identity(dict(meta,**{key:0 if key=="pr" else "0"*40}),blobs)
        with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_IDENTITY"):
            app101_install_readback_identity(meta,dict(blobs,**{APP101_FLOW:"0"*40}))
        with self.assertRaisesRegex(ValueError,"CONTROL_SOURCE_REVIEW"):
            run(meta,reviews=[dict(review,state="APPROVED")])
        with self.assertRaisesRegex(ValueError,"CONTROL_DIFF"):
            run(meta,rows=files[:1])
        for path,spans in APP101_COMPONENT_READBACK_SPANS.items():
            n,m=APP101_COMPONENT_READBACK_LINES[path]
            before=[("old-%d\n"%i).encode() for i in range(n)]
            after=before[:]
            for lo,hi,start,end in reversed(spans):
                after[lo:hi]=[("new-%d-%d\n"%(lo,j)).encode() for j in range(end-start)]
            self.assertEqual(len(after),m)
            old,new=b"".join(before),b"".join(after)
            with patch("native_control_review.APP101_LICENSE_ACTIVATION_BLOBS",dict(APP101_LICENSE_ACTIVATION_BLOBS,**{path:blob_id(old)})), \
                 patch("native_control_review.APP101_COMPONENT_READBACK_BLOBS",dict(blobs,**{path:blob_id(new)})):
                app101_install_readback_surface(path,old,new,470)
                with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_BLOB"):
                    app101_install_readback_surface(path,old,new+b"extra\n",470)
            bad=new.replace(b"old-0\n",b"tampered\n",1)
            with patch("native_control_review.APP101_LICENSE_ACTIVATION_BLOBS",dict(APP101_LICENSE_ACTIVATION_BLOBS,**{path:blob_id(old)})), \
                 patch("native_control_review.APP101_COMPONENT_READBACK_BLOBS",dict(blobs,**{path:blob_id(bad)})):
                with self.assertRaisesRegex(ValueError,"CONTROL_PRESERVE_EXISTING"):
                    app101_install_readback_surface(path,old,bad,470)

    def test_app101_browser_recovery_exact_successor(self):
        self.check_app101_wheel_transition(471,"APP101_COMPONENT_READBACK_BLOBS","APP101_BROWSER_RECOVERY_BLOBS")

    def test_app101_wheel_handoff_exact_successor(self):
        self.check_app101_wheel_transition(472,"APP101_BROWSER_RECOVERY_BLOBS","APP101_WHEEL_HANDOFF_BLOBS")

    def check_app101_wheel_transition(self,pr,prior_key,current_key):
        from native_control_review import (APP101_REPO, APP101_FLOW, app101_install_exact_scope,
            app101_install_readback_identity, app101_install_readback_surface,
            app101_review_marker, metadata, blob_id, OID)
        (base,head,tree),previous,blobs,lines,changes=app101_install_exact_scope(pr)
        meta=dict(pr=pr,base=base,head=head,tree=tree,paths=sorted(blobs))
        files=[dict(filename=p,status="modified",sha=b) for p,b in blobs.items()]
        review=dict(state="COMMENTED",commit_id=head,user=dict(id=OID,login=OWNER),
                    author_association="OWNER",submitted_at="fixture",body=app101_review_marker(meta,blobs))
        def run(m, rows=files, reviews=None):
            with patch("native_control_review.control_metadata",return_value=dict(m,verified_files=rows)):
                return metadata(lambda method,path: [review] if reviews is None else reviews,APP101_REPO,head,tree)
        self.assertEqual(run(meta)["reviewed_blobs"],blobs)
        for key in ("base","head","tree","pr"):
            with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_IDENTITY"):
                app101_install_readback_identity(dict(meta,**{key:0 if key=="pr" else "0"*40}),blobs)
        with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_IDENTITY"):
            app101_install_readback_identity(meta,dict(blobs,**{APP101_FLOW:"0"*40}))
        with self.assertRaisesRegex(ValueError,"CONTROL_SOURCE_REVIEW"):
            run(meta,reviews=[dict(review,state="APPROVED")])
        with self.assertRaisesRegex(ValueError,"CONTROL_DIFF"):
            run(meta,rows=files[:1])
        for path,spans in changes.items():
            n,m=lines[path]
            before=[("old-%d\n"%i).encode() for i in range(n)]
            after=before[:]
            for lo,hi,start,end in reversed(spans):
                after[lo:hi]=[("new-%d-%d\n"%(lo,j)).encode() for j in range(end-start)]
            self.assertEqual(len(after),m)
            old,new=b"".join(before),b"".join(after)
            with patch("native_control_review."+prior_key,dict(previous,**{path:blob_id(old)})), \
                 patch("native_control_review."+current_key,dict(blobs,**{path:blob_id(new)})):
                app101_install_readback_surface(path,old,new,pr)
                with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_BLOB"):
                    app101_install_readback_surface(path,old,new+b"extra\n",pr)
            bad=new.replace(b"old-0\n",b"tampered\n",1)
            with patch("native_control_review."+prior_key,dict(previous,**{path:blob_id(old)})), \
                 patch("native_control_review."+current_key,dict(blobs,**{path:blob_id(bad)})):
                with self.assertRaisesRegex(ValueError,"CONTROL_PRESERVE_EXISTING"):
                    app101_install_readback_surface(path,old,bad,pr)

    def test_app101_measurement_exact_admission_and_reverse_spans(self):
        from native_control_review import (APP101_REPO, APP101_FLOW, APP101_MEASURE_IDENTITY,
            APP101_MEASURE_BLOBS, APP101_MEASURE_SPANS, APP101_PROFILES,
            app101_measure_identity, app101_measure_surface, app101_review_marker, metadata, blob_id, OID)
        base,head,tree=APP101_MEASURE_IDENTITY
        blobs=APP101_MEASURE_BLOBS
        meta=dict(pr=464,base=base,head=head,tree=tree,paths=sorted(blobs))
        files=[dict(filename=p,status=APP101_PROFILES[464][p],sha=b) for p,b in blobs.items()]
        review=dict(state="COMMENTED",commit_id=head,user=dict(id=OID,login=OWNER),
                    author_association="OWNER",submitted_at="fixture",body=app101_review_marker(meta,blobs))
        def run(m, rows=files, reviews=None):
            with patch("native_control_review.control_metadata",return_value=dict(m,verified_files=rows)):
                return metadata(lambda method,path: [review] if reviews is None else reviews,APP101_REPO,head,tree)
        self.assertEqual(run(meta)["reviewed_blobs"],blobs)
        for key in ("base","head","tree","pr"):
            with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_IDENTITY"):
                app101_measure_identity(dict(meta,**{key:0 if key=="pr" else "0"*40}),blobs)
        with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_IDENTITY"):
            app101_measure_identity(meta,dict(blobs,**{APP101_FLOW:"0"*40}))
        with self.assertRaisesRegex(ValueError,"CONTROL_SOURCE_REVIEW"):
            run(meta,reviews=[dict(review,state="APPROVED")])
        with self.assertRaisesRegex(ValueError,"CONTROL_DIFF"):
            run(meta,rows=files[:1])
        # Synthetic independent lines; no private workflow source in public test.
        prior=[("old-%d\n"%i).encode() for i in range(1536)]
        current=prior[:]
        for lo,hi,start,end in reversed(APP101_MEASURE_SPANS):
            current[lo:hi]=[("new-%d-%d\n"%(lo,j)).encode() for j in range(end-start)]
        old,new=b"".join(prior),b"".join(current)
        self.assertEqual(len(current),1571)
        with patch("native_control_review.APP101_MEASURE_PRIOR",blob_id(old)), \
             patch("native_control_review.APP101_MEASURE_BLOBS",dict(blobs,**{APP101_FLOW:blob_id(new)})):
            app101_measure_surface(old,new)
            with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_BLOB"):
                app101_measure_surface(old,new+b"extra\n")
        bad=new.replace(b"old-0\n",b"tampered\n",1)
        with patch("native_control_review.APP101_MEASURE_PRIOR",blob_id(old)), \
             patch("native_control_review.APP101_MEASURE_BLOBS",dict(blobs,**{APP101_FLOW:blob_id(bad)})):
            with self.assertRaisesRegex(ValueError,"CONTROL_PRESERVE_EXISTING"):
                app101_measure_surface(old,bad)

    def test_app103_vod_memory_fixture_exact_admission(self):
        from native_control_review import (APP103_VOD_REPO, APP103_VOD_MEMORY_IDENTITY,
            APP103_VOD_MEMORY_BLOBS, APP103_VOD_BROWSER_IDENTITY,
            app103_vod_identity, app103_vod_surface, app103_vod_scope,
            app101_review_marker, metadata, blob_id, OID)
        base,head,tree=APP103_VOD_MEMORY_IDENTITY
        blobs=APP103_VOD_MEMORY_BLOBS
        meta=dict(pr=222,base=base,head=head,tree=tree,paths=sorted(blobs))
        files=[dict(filename=p,status="modified",sha=b) for p,b in blobs.items()]
        review=dict(state="COMMENTED",commit_id=head,user=dict(id=OID,login=OWNER),
                    author_association="OWNER",submitted_at="fixture",body=app101_review_marker(meta,blobs,"APP103"))
        def run(m, rows=files, reviews=None):
            with patch("native_control_review.control_metadata",return_value=dict(m,verified_files=rows)):
                return metadata(lambda method,path: [review] if reviews is None else reviews,APP103_VOD_REPO,head,tree)
        self.assertTrue(run(meta)["vod_proof"])
        self.assertEqual(run(meta)["reviewed_blobs"],blobs)
        for key in ("base","head","tree","pr"):
            with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_IDENTITY"):
                app103_vod_identity(dict(meta,**{key:221 if key=="pr" else "0"*40}),blobs)
        with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_IDENTITY"):
            app103_vod_identity(meta,dict.fromkeys(blobs,"0"*40))
        with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_IDENTITY"):
            app103_vod_scope(APP103_VOD_BROWSER_IDENTITY[1],tree)
        for bad in ([],[review,review],[dict(review,state="APPROVED")],
                    [dict(review,author_association="MEMBER")]):
            with self.assertRaisesRegex(ValueError,"CONTROL_SOURCE_REVIEW"):
                run(meta,reviews=bad)
        for rows in (files[:1],files+[dict(filename="unrelated",status="modified",sha="1"*40)]):
            with self.assertRaisesRegex(ValueError,"CONTROL_DIFF"):
                run(meta,rows=rows)
        pr,identity,_,_,spans,lines=app103_vod_scope(head,tree)
        for path in blobs:
            n,m=lines[path]
            prior=[("old-%d\n"%i).encode() for i in range(n)]
            candidate=prior[:]
            for lo,hi,start,end in reversed(spans[path]):
                candidate[lo:hi]=[("new-%d-%d\n"%(lo,j)).encode() for j in range(end-start)]
            self.assertEqual(len(candidate),m)
            old,new=b"".join(prior),b"".join(candidate)
            scope=(pr,identity,{path:blob_id(new)},{path:blob_id(old)},spans,lines)
            app103_vod_surface(path,old,new,scope)
            with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_BLOB"):
                app103_vod_surface(path,old,new+b"extra\n",scope)
            bad=new.replace(b"old-0\n",b"tampered\n",1)
            with self.assertRaisesRegex(ValueError,"CONTROL_PRESERVE_EXISTING"):
                app103_vod_surface(path,old,bad,(pr,identity,{path:blob_id(bad)},{path:blob_id(old)},spans,lines))

    def test_app103_vod_browser_only_exact_admission(self):
        from native_control_review import (APP103_VOD_REPO, APP103_VOD_BROWSER_IDENTITY,
            APP103_VOD_BROWSER_BLOBS, APP103_VOD_IDENTITY, APP103_VOD_HELPER,
            app103_vod_identity, app103_vod_surface, app103_vod_scope,
            app101_review_marker, metadata, blob_id, OID)
        base,head,tree=APP103_VOD_BROWSER_IDENTITY
        blobs=APP103_VOD_BROWSER_BLOBS
        meta=dict(pr=221,base=base,head=head,tree=tree,paths=sorted(blobs))
        files=[dict(filename=p,status="modified",sha=b) for p,b in blobs.items()]
        review=dict(state="COMMENTED",commit_id=head,user=dict(id=OID,login=OWNER),
                    author_association="OWNER",submitted_at="fixture",body=app101_review_marker(meta,blobs,"APP103"))
        def run(m, rows=files, reviews=None):
            with patch("native_control_review.control_metadata",return_value=dict(m,verified_files=rows)):
                return metadata(lambda method,path: [review] if reviews is None else reviews,APP103_VOD_REPO,head,tree)
        self.assertTrue(run(meta)["vod_proof"])
        self.assertEqual(run(meta)["reviewed_blobs"],blobs)
        for key in ("base","head","tree","pr"):
            with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_IDENTITY"):
                app103_vod_identity(dict(meta,**{key:220 if key=="pr" else "0"*40}),blobs)
        with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_IDENTITY"):
            app103_vod_identity(meta,dict.fromkeys(blobs,"0"*40))
        with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_IDENTITY"):
            app103_vod_scope(APP103_VOD_IDENTITY[1],tree)
        for bad in ([],[review,review],[dict(review,state="APPROVED")],
                    [dict(review,author_association="MEMBER")]):
            with self.assertRaisesRegex(ValueError,"CONTROL_SOURCE_REVIEW"):
                run(meta,reviews=bad)
        for rows in ([],files+[dict(filename=APP103_VOD_HELPER,status="modified",sha="1"*40)],
                     [dict(files[0],status="added")]):
            with self.assertRaisesRegex(ValueError,"CONTROL_DIFF"):
                run(meta,rows=rows)
        pr,identity,_,_,spans,lines=app103_vod_scope(head,tree)
        path=next(iter(blobs))
        n,m=lines[path]
        prior=[("old-%d\n"%i).encode() for i in range(n)]
        candidate=prior[:]
        for lo,hi,start,end in reversed(spans[path]):
            candidate[lo:hi]=[("new-%d-%d\n"%(lo,j)).encode() for j in range(end-start)]
        self.assertEqual(len(candidate),m)
        old,new=b"".join(prior),b"".join(candidate)
        scope=(pr,identity,{path:blob_id(new)},{path:blob_id(old)},spans,lines)
        app103_vod_surface(path,old,new,scope)
        with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_BLOB"):
            app103_vod_surface(path,old,new+b"extra\n",scope)
        bad=new.replace(b"old-0\n",b"tampered\n",1)
        with self.assertRaisesRegex(ValueError,"CONTROL_PRESERVE_EXISTING"):
            app103_vod_surface(path,old,bad,(pr,identity,{path:blob_id(bad)},{path:blob_id(old)},spans,lines))

    def test_app103_vod_exact_admission_and_reverse_spans(self):
        from native_control_review import (APP103_VOD_REPO, APP103_VOD_IDENTITY, APP103_VOD_BLOBS,
            APP103_VOD_PRIOR, APP103_VOD_LINES, APP103_VOD_SPANS, app103_vod_identity,
            app103_vod_surface, app101_review_marker, metadata, blob_id, OID)
        base,head,tree=APP103_VOD_IDENTITY
        blobs=APP103_VOD_BLOBS
        meta=dict(pr=220,base=base,head=head,tree=tree,paths=sorted(blobs))
        files=[dict(filename=p,status="modified",sha=b) for p,b in blobs.items()]
        review=dict(state="COMMENTED",commit_id=head,user=dict(id=OID,login=OWNER),
                    author_association="OWNER",submitted_at="fixture",body=app101_review_marker(meta,blobs,"APP103"))
        def run(m, rows=files, reviews=None):
            with patch("native_control_review.control_metadata",return_value=dict(m,verified_files=rows)):
                return metadata(lambda method,path: [review] if reviews is None else reviews,APP103_VOD_REPO,head,tree)
        self.assertTrue(run(meta)["vod_proof"])
        self.assertEqual(run(meta)["reviewed_blobs"],blobs)
        for key in ("base","head","tree","pr"):
            with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_IDENTITY"):
                app103_vod_identity(dict(meta,**{key:0 if key=="pr" else "0"*40}),blobs)
        with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_IDENTITY"):
            app103_vod_identity(meta,dict.fromkeys(blobs,"0"*40))
        for bad in ([],[review,review],[dict(review,state="APPROVED")],
                    [dict(review,author_association="MEMBER")]):
            with self.assertRaisesRegex(ValueError,"CONTROL_SOURCE_REVIEW"):
                run(meta,reviews=bad)
        with self.assertRaisesRegex(ValueError,"CONTROL_DIFF"):
            run(meta,rows=files[:1])
        for path in blobs:
            with self.subTest(path=path):
                n,m=APP103_VOD_LINES[path]
                prior=[("old-%d\n"%i).encode() for i in range(n)]
                candidate=prior[:]
                for lo,hi,start,end in reversed(APP103_VOD_SPANS[path]):
                    candidate[lo:hi]=[("new-%d-%d\n"%(lo,j)).encode() for j in range(end-start)]
                self.assertEqual(len(candidate),m)
                old,new=b"".join(prior),b"".join(candidate)
                with patch("native_control_review.APP103_VOD_PRIOR",dict(APP103_VOD_PRIOR,**{path:blob_id(old)})), \
                     patch("native_control_review.APP103_VOD_BLOBS",dict(blobs,**{path:blob_id(new)})):
                    app103_vod_surface(path,old,new)
                    with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_BLOB"):
                        app103_vod_surface(path,old,new+b"extra\n")
                bad=new.replace(b"old-0\n",b"tampered\n",1)
                self.assertNotEqual(bad,new)
                with patch("native_control_review.APP103_VOD_PRIOR",dict(APP103_VOD_PRIOR,**{path:blob_id(old)})), \
                     patch("native_control_review.APP103_VOD_BLOBS",dict(blobs,**{path:blob_id(bad)})):
                    with self.assertRaisesRegex(ValueError,"CONTROL_PRESERVE_EXISTING"):
                        app103_vod_surface(path,old,bad)

    def test_app101_embed_receipt_exact_admission(self):
        from native_control_review import (APP101_REPO, APP101_EMBED_RECEIPT_IDENTITY,
            APP101_EMBED_RECEIPT_BLOBS, APP101_FLOW, app101_review_marker, metadata, OID)
        base,head,tree=APP101_EMBED_RECEIPT_IDENTITY
        blobs=APP101_EMBED_RECEIPT_BLOBS
        meta=dict(pr=457,base=base,head=head,tree=tree,paths=sorted(blobs))
        files=[dict(filename=p,status="modified",sha=b) for p,b in blobs.items()]
        review=dict(state="COMMENTED",commit_id=head,user=dict(id=OID,login=OWNER),
                    author_association="OWNER",submitted_at="fixture",body=app101_review_marker(meta,blobs))
        def run(m, rows=files, reviews=None):
            with patch("native_control_review.control_metadata",return_value=dict(m,verified_files=rows)):
                return metadata(lambda method,path: [review] if reviews is None else reviews,APP101_REPO,head,tree)
        self.assertEqual(run(meta)["reviewed_blobs"],blobs)
        for key in ("base","head","tree"):
            bad=dict(meta,**{key:"0"*40})
            r=dict(review,commit_id=bad["head"],body=app101_review_marker(bad,blobs))
            with self.assertRaisesRegex(ValueError,"CONTROL_EMBED_RECEIPT_IDENTITY"):
                run(bad,reviews=[r])
        changed=[dict(row,sha="0"*40) if row["filename"]==APP101_FLOW else row for row in files]
        changed_blobs={row["filename"]:row["sha"] for row in changed}
        with self.assertRaisesRegex(ValueError,"CONTROL_EMBED_RECEIPT_IDENTITY"):
            run(meta,rows=changed,reviews=[dict(review,body=app101_review_marker(meta,changed_blobs))])
        for bad_reviews in ([],[review,review],[dict(review,state="APPROVED")],
                            [dict(review,author_association="MEMBER")]):
            with self.assertRaisesRegex(ValueError,"CONTROL_SOURCE_REVIEW"):
                run(meta,reviews=bad_reviews)
        with self.assertRaisesRegex(ValueError,"CONTROL_DIFF"):
            run(meta,rows=files[:1])

    def test_app101_embed_receipt_byte_preservation(self):
        from native_control_review import (APP101_FLOW,APP101_MOBILE,blob_id,app101_embed_receipt_surface)
        # Public synthetic bytes mimic only the frozen line ranges, not private code.
        helper=[b"unchanged guard\n"]*512
        old_helper=b"".join(helper)
        helper[380]=b"unchanged guard; rejected=[]\n"
        helper.insert(393,b"diagnostic A\n")
        helper.insert(453,b"diagnostic B\n")
        helper[459:459]=[b"diagnostic function\n"]*27
        new_helper=b"".join(helper)
        flow=[b"unchanged workflow\n"]*1481
        flow[654]=blob_id(old_helper).encode()+b"\n"
        old_flow=b"".join(flow)
        flow[654]=blob_id(new_helper).encode()+b"\n"
        flow[871:871]=[b"diagnostic receipt\n"]*3
        new_flow=b"".join(flow)
        prior={APP101_FLOW:blob_id(old_flow),APP101_MOBILE:blob_id(old_helper)}
        def verify(f,h):
            current={APP101_FLOW:blob_id(f),APP101_MOBILE:blob_id(h)}
            with patch("native_control_review.APP101_EMBED_RECEIPT_PRIOR",prior), \
                 patch("native_control_review.APP101_EMBED_RECEIPT_BLOBS",current):
                app101_embed_receipt_surface(old_flow,f,old_helper,h)
        verify(new_flow,new_helper)
        for f,h in ((new_flow.replace(b"unchanged workflow",b"modified workflow",1),new_helper),
                    (new_flow,new_helper.replace(b"unchanged guard",b"modified guard",1)),
                    (new_flow+b"extra\n",new_helper),
                    (new_flow,new_helper+b"extra\n")):
            with self.assertRaisesRegex(ValueError,"CONTROL_EMBED_RECEIPT_SCOPE"):
                verify(f,h)


    def test_app101_reconciled_exact_admission(self):
        from native_control_review import (APP101_REPO, APP101_FLOW, APP101_RECONCILED_IDENTITY,
            APP101_RECONCILED_BLOBS, app101_review_marker, app101_reconciled_identity, metadata, OID)
        base,head,tree=APP101_RECONCILED_IDENTITY
        blobs=APP101_RECONCILED_BLOBS
        meta=dict(pr=458,base=base,head=head,tree=tree,paths=[APP101_FLOW])
        files=[dict(filename=p,status="modified",sha=b) for p,b in blobs.items()]
        review=dict(state="COMMENTED",commit_id=head,user=dict(id=OID,login=OWNER),
                    author_association="OWNER",submitted_at="fixture",body=app101_review_marker(meta,blobs))
        with patch("native_control_review.control_metadata",return_value=dict(meta,verified_files=files)):
            self.assertEqual(metadata(lambda method,path:[review],APP101_REPO,head,tree)["reviewed_blobs"],blobs)
            for bad in ([],[review,review],[dict(review,state="APPROVED")],
                        [dict(review,author_association="MEMBER")]):
                with self.assertRaisesRegex(ValueError,"CONTROL_SOURCE_REVIEW"):
                    metadata(lambda method,path:bad,APP101_REPO,head,tree)
        app101_reconciled_identity(meta,blobs)
        for key,val in (("base","0"*40),("head","0"*40),("tree","0"*40),("pr",459),("paths",[])):
            with self.assertRaisesRegex(ValueError,"CONTROL_RECONCILED_IDENTITY"):
                app101_reconciled_identity(dict(meta,**{key:val}),blobs)
        with self.assertRaisesRegex(ValueError,"CONTROL_RECONCILED_IDENTITY"):
            app101_reconciled_identity(meta,{APP101_FLOW:"0"*40})

    def test_app101_reconciled_byte_preservation(self):
        from native_control_review import (APP101_FLOW, APP101_RECONCILED_SPANS,
            app101_reconciled_surface, blob_id)
        prior=[("original %d\n"%i).encode() for i in range(1484)]
        current=prior[:]
        for lo,hi,start,end in reversed(APP101_RECONCILED_SPANS):
            current[lo:hi]=[b"synthetic reviewed admission\n"]*(end-start)
        old,new=b"".join(prior),b"".join(current)
        def verify(candidate):
            with patch("native_control_review.APP101_RECONCILED_PRIOR",blob_id(old)), patch(
                    "native_control_review.APP101_RECONCILED_BLOBS",{APP101_FLOW:blob_id(candidate)}):
                app101_reconciled_surface(old,candidate)
        verify(new)
        for bad in (new+b"unrelated\n",new.replace(b"original 0\n",b"other job\n",1),
                    new.replace(b"original 1483\n",b"changed cleanup\n",1)):
            with self.assertRaisesRegex(ValueError,"CONTROL_RECONCILED_SCOPE"):
                verify(bad)


    def test_app101_static_resume_exact_identity_and_review(self):
        from native_control_review import (APP101_REPO,APP101_FLOW,APP101_STATIC_RESUME_IDENTITY,
            APP101_STATIC_RESUME_BLOBS,app101_static_resume_identity,app101_review_marker,metadata,OID)
        base,head,tree=APP101_STATIC_RESUME_IDENTITY
        blobs=APP101_STATIC_RESUME_BLOBS
        meta=dict(pr=459,base=base,head=head,tree=tree,paths=sorted(blobs))
        files=[dict(filename=p,status="modified",sha=b) for p,b in blobs.items()]
        review=dict(state="COMMENTED",commit_id=head,user=dict(id=OID,login=OWNER),
                    author_association="OWNER",submitted_at="fixture",body=app101_review_marker(meta,blobs))
        with patch("native_control_review.control_metadata",return_value=dict(meta,verified_files=files)):
            self.assertEqual(metadata(lambda method,path:[review],APP101_REPO,head,tree)["reviewed_blobs"],blobs)
            for bad in ([],[review,review],[dict(review,state="APPROVED")],
                        [dict(review,author_association="MEMBER")]):
                with self.assertRaisesRegex(ValueError,"CONTROL_SOURCE_REVIEW"):
                    metadata(lambda method,path:bad,APP101_REPO,head,tree)
        for key,val in (("base","0"*40),("head","0"*40),("tree","0"*40),("pr",458),("paths",[APP101_FLOW])):
            with self.assertRaisesRegex(ValueError,"CONTROL_STATIC_RESUME_IDENTITY"):
                app101_static_resume_identity(dict(meta,**{key:val}),blobs)
        with self.assertRaisesRegex(ValueError,"CONTROL_STATIC_RESUME_IDENTITY"):
            app101_static_resume_identity(meta,dict(blobs,**{APP101_FLOW:"0"*40}))

    def test_app101_static_resume_byte_preservation(self):
        from native_control_review import (APP101_FLOW,APP101_MOBILE,APP101_STATIC_RESUME_SPANS,
            app101_static_resume_surface,blob_id)
        for path,size in ((APP101_FLOW,1513),(APP101_MOBILE,541)):
            prior=[("original %d\n"%i).encode() for i in range(size)]
            current=prior[:]
            for lo,hi,start,end in reversed(APP101_STATIC_RESUME_SPANS[path]):
                current[lo:hi]=[b"synthetic reviewed change\n"]*(end-start)
            old,new=b"".join(prior),b"".join(current)
            def verify(candidate):
                with patch("native_control_review.APP101_STATIC_RESUME_PRIOR",{path:blob_id(old)}), patch(
                        "native_control_review.APP101_STATIC_RESUME_BLOBS",{path:blob_id(candidate)}):
                    app101_static_resume_surface(path,old,candidate)
            verify(new)
            for bad in (new+b"extra\n",new.replace(b"original 0\n",b"other job\n",1),
                        new.replace(("original %d\n"%(size-1)).encode(),b"changed terminal\n",1)):
                with self.assertRaisesRegex(ValueError,"CONTROL_STATIC_RESUME_SCOPE"):
                    verify(bad)


    def test_app101_checker_resume_exact_pin_and_surface(self):
        from native_control_review import (APP101_REPO,APP101_FLOW,APP101_MOBILE,APP101_CHECKER_RESUME_IDENTITY,
            APP101_CHECKER_RESUME_BLOBS,APP101_CHECKER_RESUME_SPANS,app101_static_resume_identity,
            app101_static_resume_surface,app101_review_marker,metadata,blob_id,OID)
        base,head,tree=APP101_CHECKER_RESUME_IDENTITY
        blobs=APP101_CHECKER_RESUME_BLOBS
        meta=dict(pr=460,base=base,head=head,tree=tree,paths=sorted(blobs))
        files=[dict(filename=p,status="modified",sha=b) for p,b in blobs.items()]
        review=dict(state="COMMENTED",commit_id=head,user=dict(id=OID,login=OWNER),
                    author_association="OWNER",submitted_at="fixture",body=app101_review_marker(meta,blobs))
        with patch("native_control_review.control_metadata",return_value=dict(meta,verified_files=files)):
            self.assertEqual(metadata(lambda method,path:[review],APP101_REPO,head,tree)["reviewed_blobs"],blobs)
            with self.assertRaisesRegex(ValueError,"CONTROL_SOURCE_REVIEW"):
                metadata(lambda method,path:[],APP101_REPO,head,tree)
        for key,val in (("pr",459),("base","0"*40),("head","0"*40),("tree","0"*40),("paths",[APP101_FLOW])):
            with self.assertRaisesRegex(ValueError,"CONTROL_STATIC_RESUME_IDENTITY"):
                app101_static_resume_identity(dict(meta,**{key:val}),blobs)
        for path,size in ((APP101_FLOW,1532),(APP101_MOBILE,548)):
            prior=[("original %d\n"%i).encode() for i in range(size)]
            current=prior[:]
            for lo,hi,start,end in reversed(APP101_CHECKER_RESUME_SPANS[path]):
                current[lo:hi]=[b"synthetic reviewed change\n"]*(end-start)
            old,new=b"".join(prior),b"".join(current)
            def verify(candidate):
                with patch("native_control_review.APP101_CHECKER_RESUME_PRIOR",{path:blob_id(old)}), patch(
                        "native_control_review.APP101_CHECKER_RESUME_BLOBS",{path:blob_id(candidate)}):
                    app101_static_resume_surface(path,old,candidate,460)
            verify(new)
            for bad in (new+b"extra\n",new.replace(b"original 0\n",b"other job\n",1),
                        new.replace(("original %d\n"%(size-1)).encode(),b"changed terminal\n",1)):
                with self.assertRaisesRegex(ValueError,"CONTROL_STATIC_RESUME_SCOPE"):
                    verify(bad)

    def test_reviewed_locator_maintenance_uses_one_verified_inventory(self):
        from native_control_review import (APP101_REPO, APP101_ID, APP101_FLOW, APP101_MOBILE,
            app101_review_marker, metadata, GOV, OID)
        from p04_control_review import GOV_ID
        base, head, tree, bt, gov = (c*40 for c in "abcde")
        root="/repos/llhzx2018/"+APP101_REPO
        repo=dict(id=APP101_ID,full_name=root[7:],private=True,default_branch="main")
        blobs={APP101_FLOW:"1"*40, APP101_MOBILE:"2"*40}
        files=[dict(filename=p,status="modified",sha=b) for p,b in blobs.items()]
        inventory=[dict(path=p,sha=b,type="blob",mode="100644",size=123) for p,b in blobs.items()]
        owner=dict(id=OID,login=OWNER)
        marker=app101_review_marker(dict(base=base,head=head,tree=tree), blobs)
        review=dict(state="COMMENTED",commit_id=head,user=owner,author_association="OWNER",
                    submitted_at="fixture",body=marker)
        for number in (1001, 2002):
            path=root+"/pulls/"+str(number)
            pr=dict(number=number,state="open",head=dict(sha=head,repo=repo),
                    base=dict(sha=base,ref="main",repo=repo),user=owner,changed_files=2)
            data={root:repo,root+"/git/ref/heads/main":dict(object=dict(sha=base)),
                  root+"/commits/"+head+"/pulls?per_page=100":[pr],path:pr,
                  root+"/git/commits/"+head:dict(sha=head,tree=dict(sha=tree)),
                  root+"/git/commits/"+base:dict(sha=base,tree=dict(sha=bt)),
                  root+"/compare/"+base+"..."+head+"?per_page=1":dict(status="ahead",behind_by=0,merge_base_commit=dict(sha=base)),
                  root+"/git/trees/"+bt+"?recursive=1":dict(sha=bt,truncated=False,tree=[dict(x,sha="0"*40) for x in inventory]),
                  root+"/git/trees/"+tree+"?recursive=1":dict(sha=tree,truncated=False,tree=inventory),
                  path+"/files?per_page=100":files,path+"/reviews?per_page=100":[review],
                  "/repos/"+GOV:dict(id=GOV_ID,full_name=GOV,private=True,default_branch="main"),
                  "/repos/"+GOV+"/git/ref/heads/main":dict(object=dict(sha=gov))}
            calls=[]
            def fetch(method, route):
                self.assertEqual(method,"GET")
                calls.append(route)
                return data[route]
            result=metadata(fetch,APP101_REPO,head,tree)
            self.assertEqual(result["reviewed_blobs"],blobs)
            self.assertNotIn("verified_files",result)
            self.assertEqual(calls.count(path+"/files?per_page=100"),1)
            for bad in ([],[review,review],[dict(review,commit_id=base)],
                        [dict(review,body=marker.replace(blobs[APP101_FLOW],"9"*40))],
                        [dict(review,user=dict(id=1,login=OWNER))]):
                data[path+"/reviews?per_page=100"]=bad
                with self.assertRaisesRegex(ValueError,"CONTROL_SOURCE_REVIEW"):
                    metadata(fetch,APP101_REPO,head,tree)
            data[path+"/reviews?per_page=100"]=[review]
            data[path+"/files?per_page=100"]=[dict(files[0],sha="9"*40),files[1]]
            with self.assertRaisesRegex(ValueError,"CONTROL_REGULAR_BLOB"):
                metadata(fetch,APP101_REPO,head,tree)

    def test_app101_reviewed_locators_cannot_change_executable_behavior(self):
        from native_control_review import check_app101_locators
        old = ('def provider_browser(mode):\n'
               '    need(page.locator("[data-vf-a]:visible").count() == 1, "REQUIRED")\n'
               '    page.locator(".vf-original").wait_for(state="visible")\n')
        new = old.replace("data-vf-a", "data-vf-b").replace(".vf-original", ".vf-current")
        check_app101_locators(old,new)
        for bad in (old, new.replace(":visible",""),new.replace("== 1","== 0"),
                    new.replace("page.locator","other.locator"),new+"send()\n",
                    new.replace(".vf-current","*"),new.replace("visible","hidden"),
                    new.replace('".vf-current"', 'selector()'),new.replace("REQUIRED","OTHER"),
                    new.replace("need(","skip("),new.replace("data-vf-b", "data-vf-a] >> [data-vf-b")):
            with self.assertRaisesRegex(ValueError,"CONTROL_LOCATOR_SCOPE"):
                check_app101_locators(old,bad)

    def test_app101_native_surface_preserves_read_only_gates(self):
        import yaml
        from native_control_review import app101_surface
        owner = "OWNER && (OLD || (github.event.issue.number == 385 && endsWith(github.event.comment.body, ' TEST=app101-mobile-theme-browser')))"
        job = {"if": owner, "runs-on":["vf-s01-c01"], "timeout-minutes":90,
               "permissions":{"contents":"read","pull-requests":"read"},
               "steps":[{"id":"admit","env":{"GH_TOKEN":"$"+"{{ github.token }}"},"shell":"bash","run":"true"},
                        {"uses":"actions/checkout@fixture"},{"uses":"actions/checkout@fixture"},
                        {"shell":"bash","run":"true"},
                        {"if":"always() && steps.admit.outputs.admitted == 'yes'","shell":"bash","run":"echo APP101_NATIVE_CLEANUP=PASS"}]}
        old={"on":{"issue_comment":{"types":["created"]}},"permissions":{"contents":"read"},
             "jobs":{"native":job,"static-source-contract":{"steps":[{"run":"true"}]}}}
        dump=lambda x:yaml.safe_dump(x).encode()
        for pr in (420,421,422,423):
            good=copy.deepcopy(old);native=good["jobs"]["native"]
            native["steps"][3]["run"]="reviewed product"
            if pr==421:
                native["if"]=owner[:-1]+" || (github.event.issue.number == 378 && endsWith(github.event.comment.body, ' TEST=app101-static-search-browser')))"
                native["steps"][0]["run"]="reviewed admission"
            elif pr in (422,423):
                native["steps"][0]["run"]="reviewed integrated source identity"
            if pr==423:
                native["steps"].insert(3,{"name":"Read exact issued APP103 dependency with existing private read capability","if":"steps.admit.outputs.profile == 'app101-mobile-theme-browser'","env":{"GH_TOKEN":"$"+"{{ secrets.VF_PRIVATE_READ_TOKEN }}"},"working-directory":"vf-app101-native-"+"$"+"{{ github.run_id }}","shell":"bash","run":"reviewed read-only dependency"})
            app101_surface(dump(old),dump(good),pr)
            for mutation in (
                lambda x:x["jobs"]["native"].update({"if":x["jobs"]["native"]["if"].replace("OWNER && ","")}),
                lambda x:x["jobs"]["native"]["steps"][1].update({"uses":"arbitrary"}),
                lambda x:x["jobs"]["native"]["steps"][-1].update({"run":"no cleanup"}),
                lambda x:x["jobs"]["native"]["steps"][3].update({"env":{"TOKEN":"unexpected"}}),
                lambda x:x["jobs"]["static-source-contract"]["steps"][0].update({"run":"changed"}),
                lambda x:x["permissions"].update({"contents":"write"})):
                bad=copy.deepcopy(good);mutation(bad)
                with self.assertRaises(ValueError): app101_surface(dump(old),dump(bad),pr)

        # The successor is a diagnostics-only edit to the existing reader.
        prior=copy.deepcopy(old)
        prior["jobs"]["native"]["steps"].insert(3,{"name":"Read exact issued APP103 dependency with existing private read capability","if":"steps.admit.outputs.profile == 'app101-mobile-theme-browser'","env":{"GH_TOKEN":"$"+"{{ secrets.VF_PRIVATE_READ_TOKEN }}"},"working-directory":"vf-app101-native-"+"$"+"{{ github.run_id }}","shell":"bash","run":"reviewed read-only dependency"})
        good=copy.deepcopy(prior)
        good["jobs"]["native"]["steps"][3]["run"]="reviewed diagnostics-only change"
        for pr in (424,425): app101_surface(dump(prior),dump(good),pr)
        for mutation in (
            lambda x:x["jobs"]["native"]["steps"][0].update({"run":"changed admission"}),
            lambda x:x["jobs"]["native"]["steps"][3].update({"env":{"TOKEN":"unexpected"}}),
            lambda x:x["jobs"]["native"]["steps"][4].update({"run":"changed product"}),
            lambda x:x["jobs"]["native"]["steps"][-1].update({"run":"no cleanup"}),
            lambda x:x["permissions"].update({"contents":"write"})):
            bad=copy.deepcopy(good);mutation(bad)
            for pr in (424,425):
                with self.assertRaises(ValueError): app101_surface(dump(prior),dump(bad),pr)

        # A Provider fixture successor may update only the pinned helper.
        prior["jobs"]["native"]["steps"][4]["run"]='need(rev(root,main+":tests/app101-mobile-theme-browser.py")=="'+"a"*40+'","MOBILE_TEST_IDENTITY")'
        good=copy.deepcopy(prior)
        good["jobs"]["native"]["steps"][4]["run"]=prior["jobs"]["native"]["steps"][4]["run"].replace("a"*40,"b"*40)
        app101_surface(dump(prior),dump(good),426)
        for index in (0,3,5):
            bad=copy.deepcopy(good);bad["jobs"]["native"]["steps"][index]["run"]="changed"
            with self.assertRaises(ValueError): app101_surface(dump(prior),dump(bad),426)
        bad=copy.deepcopy(good);bad["jobs"]["native"]["steps"][4]["run"]+="\nchanged"
        with self.assertRaises(ValueError): app101_surface(dump(prior),dump(bad),426)

        # Exact receipt insertion preserves the existing hard failure.
        prior["jobs"]["native"]["steps"][4]["run"]='        need(result.ok,"PHASE_"+name)\n        return result\n'
        good=copy.deepcopy(prior)
        start='        if name in ("app101-provider-live","app101-provider-static") and not result.ok:\n'
        good["jobs"]["native"]["steps"][4]["run"]=start+"            print('fixed receipt')\n"+prior["jobs"]["native"]["steps"][4]["run"]
        app101_surface(dump(prior),dump(good),427)
        for index in (0,3,5):
            bad=copy.deepcopy(good);bad["jobs"]["native"]["steps"][index]["run"]="changed"
            with self.assertRaises(ValueError): app101_surface(dump(prior),dump(bad),427)
        bad=copy.deepcopy(good);bad["jobs"]["native"]["steps"][4]["run"]=bad["jobs"]["native"]["steps"][4]["run"].replace("need(result.ok","need(True")
        with self.assertRaises(ValueError): app101_surface(dump(prior),dump(bad),427)
        bad=copy.deepcopy(good);bad["jobs"]["native"]["steps"][4]["run"]+="changed\n"
        with self.assertRaises(ValueError): app101_surface(dump(prior),dump(bad),427)

        # The exact Embed fixture successor keeps all nonfixture controls.
        prior["jobs"]["native"]["steps"][4]["run"]='9745bdcc99a3b6e46098386cbf7d574569f58e0c\nfor tool in ("player","checker","embed") for width in (390,768,1440)]\n331<=sites[-1]<=379\n'
        good=copy.deepcopy(prior)
        good["jobs"]["native"]["steps"][4]["run"]=prior["jobs"]["native"]["steps"][4]["run"].replace("9745bdcc99a3b6e46098386cbf7d574569f58e0c","254c4bc4f8eac3dc3b18f6a2cd9bbb46d9dac9f8").replace('for tool in ("player","checker","embed") for width in (390,768,1440)]','for tool in (("embed",) if mode=="provider-live" else ("player","checker","embed")) for width in (390,768,1440)]').replace("331<=sites[-1]<=379","368<=sites[-1]<=426")
        app101_surface(dump(prior),dump(good),428)
        for index in (0,3,5):
            bad=copy.deepcopy(good);bad["jobs"]["native"]["steps"][index]["run"]="changed"
            with self.assertRaises(ValueError): app101_surface(dump(prior),dump(bad),428)
        bad=copy.deepcopy(good);bad["jobs"]["native"]["steps"][4]["run"]+="changed\n"
        with self.assertRaises(ValueError): app101_surface(dump(prior),dump(bad),428)

        # The exact assertion split preserves all workflow bytes except the reviewed replacements.
        old_clause="and re.fullmatch(rb\"ValueError: PROVIDER_[A-Z_]+\",line) and line[12:].decode(\"ascii\") in allowed]"
        new_clause="and (line[12:].decode(\"ascii\",errors=\"replace\") in allowed or re.fullmatch(rb\"ValueError: PROVIDER_BROWSER_RUNTIME_N[01]_H[01]_P[01]_J[01]_NET_(?:NONE|METHOD|ORIGIN|FAVICON|ROUTE|DEMO|JS|CSS|OTHER)_HTTP_(?:NONE|FAVICON|ROUTE|DEMO|JS|CSS|OTHER)_ERR_(?:NONE|TYPEERROR|REFERENCEERROR|SYNTAXERROR|RANGEERROR|OTHER)\",line))]"
        prior["jobs"]["native"]["steps"][4]["run"]="254c4bc4f8eac3dc3b18f6a2cd9bbb46d9dac9f8\n"+old_clause+"\n368<=sites[-1]<=426\n"
        good=copy.deepcopy(prior)
        good["jobs"]["native"]["steps"][4]["run"]=prior["jobs"]["native"]["steps"][4]["run"].replace("254c4bc4f8eac3dc3b18f6a2cd9bbb46d9dac9f8","ff332ce816d4df9ea3fd91b207da5c761db703d1").replace(old_clause,new_clause).replace("368<=sites[-1]<=426","368<=sites[-1]<=457")
        app101_surface(dump(prior),dump(good),429)
        for index in (0,3,5):
            bad=copy.deepcopy(good);bad["jobs"]["native"]["steps"][index]["run"]="changed"
            with self.assertRaises(ValueError): app101_surface(dump(prior),dump(bad),429)
        bad=copy.deepcopy(good);bad["jobs"]["native"]["steps"][4]["run"]+="changed\n"
        with self.assertRaises(ValueError): app101_surface(dump(prior),dump(bad),429)

    def test_native_control_fixed_profiles(self):
        from native_control_review import PROFILES, metadata
        from unittest.mock import Mock, patch
        for project,repo in (("DEV03","dev-wordpress"),("WEB01","site-web")):
            profile=PROFILES[repo]
            rid,path,_,_,_,pr,source,tree,_=profile
            job=request()
            job.update(project=project,test_id="native-control-review",kind="lint",timeout_seconds=600)
            job["source"].update(repo="llhzx2018/"+repo,sha=source,tree_sha=tree)
            e=event(job)
            e["sender"]={"id":211045687}
            e["comment"].update(author_association="OWNER",created_at="fixture",updated_at="fixture")
            e["comment"]["user"]["id"]=211045687
            self.assertEqual(admit(e)["repo"],repo)
            for change in ({"project":"P04"},{"test_id":"git-integrity"},{"kind":"build"},
                           {"privacy":"PRIVATE_EVIDENCE"},{"profile":"heavy"},{"timeout_seconds":601}):
                bad=copy.deepcopy(e);bad["comment"]["body"]=PREFIX+json.dumps(dict(job,**change))
                with self.assertRaises(InvalidTask): admit(bad)
            bad=copy.deepcopy(e);bad["comment"]["updated_at"]="edited"
            with self.assertRaises(InvalidTask): admit(bad)
            api=Mock()
            with patch("native_control_review.control_metadata",return_value={"paths":[path],"pr":pr}) as get:
                self.assertEqual(metadata(api,repo,source,tree)["repo"],repo)
                get.assert_called_once_with(api,source,tree,profile=("llhzx2018/"+repo,rid,{path}))
                if repo=="dev-wordpress":
                    with self.assertRaisesRegex(ValueError,"CONTROL_FROZEN_IDENTITY"):
                        metadata(api,repo,"a"*40,tree)
                get.return_value={"paths":[path,"VERSION"],"pr":pr}
                with self.assertRaisesRegex(ValueError,"CONTROL_DIFF"):
                    metadata(api,repo,source,tree)
        workflow=(Path(__file__).resolve().parents[1]/".github/workflows/shared-test-on-demand.yml").read_text()
        self.assertLess(workflow.index("--verify-native-control"),workflow.index("Exact private source transient checkout"))
        self.assertIn("native-control-review) python3 -B",workflow)
        self.assertIn("vf-native-control-review.json",workflow)



    def test_dev01_page_review_is_fixed_normal_synthetic_scope(self):
        from shared_test_comment_request import dev01_page_changes, dev01_review_metadata
        job = request()
        job.update(project="DEV01", test_id="dev01-page-review", kind="build",
                   profile="normal", timeout_seconds=1000)
        job["source"]["repo"] = "llhzx2018/dev-ui"
        self.assertEqual(admit(event(job))["test_id"], "dev01-page-review")
        for changes in ({"kind": "unit"}, {"privacy": "PRIVATE_EVIDENCE"}, {"profile": "heavy"},
                        {"profile": "light"}, {"test_id": "git-integrity"}, {"project": "DEV02"},
                        {"timeout_seconds": 1200}, {"allow_public_ephemeral": True}):
            with self.assertRaises(InvalidTask):
                admit(event(dict(job, **changes)))
        bad = copy.deepcopy(job)
        bad["source"]["repo"] = "llhzx2018/dev-wordpress"
        with self.assertRaises(InvalidTask):
            admit(event(bad))
        self.assertEqual(dev01_page_changes(b"M\0src/templates/SettingsTemplate.vue\0M\0scripts/verifyConsumer.mjs\0"),
                         ["src/templates/SettingsTemplate.vue", "scripts/verifyConsumer.mjs"])
        for raw in (b"A\0src/templates/SettingsTemplate.vue\0", b"D\0src/templates/SettingsTemplate.vue\0",
                    b"M\0package-lock.json\0", b"M\0.github/workflows/ci.yml\0",
                    b"M\0scripts/verifyConsumer.mjs\0", b"M\0src/prototypes/example.vue\0",
                    b"M\0src/templates/SettingsTemplate.vue\0M\0src/templates/SettingsTemplate.vue\0"):
            with self.assertRaises(InvalidTask):
                dev01_page_changes(raw)
        workflow = (Path(__file__).resolve().parents[1] / ".github/workflows/shared-test-on-demand.yml").read_text()
        self.assertLess(workflow.index("--verify-dev01-pr"), workflow.index("Exact private source transient checkout"))
        self.assertIn("dev01-page-review) python3 -B ../scripts/shared_test_comment_request.py --run-dev01-review", workflow)
        self.assertIn("vf-dev01-page-review.json", workflow)
    def test_valid_owner_comment_exact_source_and_safe_metadata(self):
        got = admit(event())
        self.assertEqual(got["repo"], "vf-doc")
        self.assertEqual(got["comment_id"], "771")
        self.assertEqual(got["source_sha"], "a" * 40)
        self.assertEqual(got["tree_sha"], "b" * 40)
        self.assertEqual(got["test_id"], "git-integrity")
        self.assertNotIn("command", got)

    def test_p04_release_metadata_requires_version_and_existing_regular_files(self):
        from shared_test_comment_request import validate_p04_product_diff

        def change(path, modes="100644 100644", status="M"):
            return f":{modes} 1111111 2222222 {status}\0{path}\0"

        version = change("VERSION")
        product = change("src/Update.php")
        notes = "docs/operations/package/RELEASE_NOTES.md"
        validate_p04_product_diff(product)
        validate_p04_product_diff(change("CHANGELOG.md") + version + change(notes) + product)
        for path in ("CHANGELOG.md", notes):
            for raw in (product + change(path), change("VERSION", "100644 000000", "D") + change(path),
                        version + change(path, "100644 120000", "T"),
                        version + change(path, "100644 100755"), version + change(path, "120000 100644", "T"),
                        version + change(path, "100644 000000", "D"), version + change(path, "000000 100644", "A")):
                with self.subTest(raw=raw), self.assertRaisesRegex(InvalidTask, "P04_RELEASE_METADATA_SCOPE"):
                    validate_p04_product_diff(raw)
        for raw in ("", product[:-1], version + change("docs/authority/CURRENT.md"),
                    version + change(notes + ".php"), version + change(".github/workflows/ci.yml")):
            with self.subTest(raw=raw), self.assertRaisesRegex(InvalidTask, "P04_PRODUCT_DIFF_SCOPE"):
                validate_p04_product_diff(raw)

    def test_workflow_reads_preserve_block_scalar_bytes_from_both_trees(self):
        from p04_control_review import FLOW, _workflow_text
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / FLOW
            path.parent.mkdir(parents=True)
            def git(*args):
                return subprocess.check_output(["git", "-C", tmp, *args], stderr=subprocess.PIPE)
            git("init", "-q")
            git("config", "core.autocrlf", "false")
            def snapshot(raw):
                path.write_bytes(raw)
                git("add", "--", FLOW)
                return git("write-tree").decode().strip()
            block = b"run: |\n  echo ok"
            first = snapshot(block + b"\n")
            second = snapshot(block)
            path.write_bytes(b"uncommitted")
            self.assertEqual(_workflow_text(root, first, os.environ), block.decode() + "\n")
            self.assertEqual(_workflow_text(root, second, os.environ), block.decode())

    def test_hosted_event_narrowing_is_not_general_workflow_authority(self):
        from p04_control_review import _hosted_opt_in
        old = {True: {"push": {"branches": ["main"]}, "pull_request": None,
                      "issue_comment": {"types": ["created"]}},
               "jobs": {"lint": {"runs-on": "ubuntu-24.04", "steps": [{"run": "true"}],
                                 "if": "github.event_name != 'issue_comment'"},
                        "native": {"runs-on": ["private"], "steps": []}}}
        new = copy.deepcopy(old)
        new[True] = {"pull_request": {"types": ["labeled"]}, "workflow_dispatch": None,
                     "issue_comment": {"types": ["created"]}}
        guard = ("github.event.repository.private && github.actor == 'llhzx2018' && "
                 "github.triggering_actor == 'llhzx2018' && github.run_attempt == 1 && "
                 "((github.event_name == 'pull_request' && github.event.label.name == 'vf-hosted-ci' && "
                 "github.event.pull_request.head.repo.full_name == github.repository) || "
                 "(github.event_name == 'workflow_dispatch' && (github.ref == 'refs/heads/main')))")
        new["jobs"]["lint"]["if"] = guard
        self.assertTrue(_hosted_opt_in(old, new))
        for edit in (
            lambda w: w[True].update(push={}),
            lambda w: w[True]["issue_comment"].update(types=["edited"]),
            lambda w: w[True]["pull_request"].update(types=["opened"]),
            lambda w: w.update(permissions={"contents": "write"}),
            lambda w: w["jobs"]["native"].update(steps=[{"run": "true"}]),
            lambda w: w["jobs"]["lint"].update(steps=[]),
            lambda w: w["jobs"]["lint"].update({"if": guard + " || true"}),
            lambda w: w["jobs"]["lint"].update({"runs-on": ["private"]}),
        ):
            bad = copy.deepcopy(new)
            edit(bad)
            self.assertFalse(_hosted_opt_in(old, bad))
        version = "github.event_name == 'pull_request' && contains(github.head_ref, 'demo')"
        old["jobs"]["lint"]["if"] = version
        self.assertFalse(_hosted_opt_in(old, new))
        new["jobs"]["lint"]["if"] += " && " + version
        self.assertTrue(_hosted_opt_in(old, new))

    def test_p04_frozen_structure_only(self):
        from shared_test_comment_request import P04_SOURCE, P04_TREE, P04_REPO
        j = request()
        j.update(project="P04", test_id="p04-source-structure", kind="lint")
        j["source"] = dict(repo=P04_REPO, sha=P04_SOURCE, tree_sha=P04_TREE)
        e = event(j)
        e["comment"].update(author_association="OWNER", created_at="2026-12-15T00:00:00Z", updated_at="2026-12-15T00:00:00Z")
        e["comment"]["user"]["id"] = 211045687
        e["sender"] = {"id":211045687}
        self.assertEqual(admit(e)["test_id"], "p04-source-structure")
        for field, value in (("project","DEV02"),("test_id","python-syntax"),("kind","unit"),("profile","heavy"),("privacy","PRIVATE_SOURCE")):
            bad = copy.deepcopy(e)
            bad["comment"]["body"] = PREFIX + json.dumps(dict(j, **{field:value}))
            with self.assertRaises(InvalidTask):
                admit(bad)
        for field, value in (("sha","invalid"),("tree_sha",None),("repo","llhzx2018/other")):
            bad = copy.deepcopy(e)
            q = copy.deepcopy(j)
            q["source"][field] = value
            bad["comment"]["body"] = PREFIX + json.dumps(q)
            with self.assertRaises(InvalidTask):
                admit(bad)
        for field, value in (("author_association","MEMBER"),("updated_at","edited")):
            bad = copy.deepcopy(e)
            bad["comment"][field] = value
            with self.assertRaises(InvalidTask):
                admit(bad)
        bad = copy.deepcopy(e)
        bad["sender"]["id"] = 1
        with self.assertRaises(InvalidTask):
            admit(bad)

    def test_app03_control_review_uses_existing_read_only_route(self):
        j=request()
        j.update(project="P04",test_id="p04-control-review",kind="lint",timeout_seconds=600)
        j["source"]=dict(repo="llhzx2018/app-cloud",sha="a"*40,tree_sha="b"*40)
        e=event(j)
        e["comment"].update(author_association="OWNER",created_at="2026-12-15T00:00:00Z",updated_at="2026-12-15T00:00:00Z")
        e["comment"]["user"]["id"]=211045687
        e["sender"]={"id":211045687}
        self.assertEqual(admit(e)["test_id"],"p04-control-review")
        for changes in (dict(profile="heavy"),dict(kind="build"),dict(privacy="PRIVATE_SOURCE"),
                        dict(timeout_seconds=601),dict(project="DEV02"),dict(allow_public_ephemeral=True)):
            bad=copy.deepcopy(e)
            bad["comment"]["body"]=PREFIX+json.dumps(dict(j,**changes))
            with self.assertRaises(InvalidTask):admit(bad)
        bad=copy.deepcopy(e);bad["comment"]["updated_at"]="edited"
        with self.assertRaises(InvalidTask):admit(bad)
        flow=(Path(__file__).resolve().parents[1]/".github/workflows/shared-test-on-demand.yml").read_text()
        self.assertLess(flow.index("--verify-p04-control"),flow.index("Exact private source transient checkout"))
        self.assertIn("p04-control-review) python3 -B ../scripts/shared_test_comment_request.py --run-p04-control",flow)
        self.assertIn("vf-p04-control-review.json",flow)
        self.assertIn("persist-credentials: false",flow)

    def test_app03_control_metadata_rejects_product_diff(self):
        from p04_control_review import metadata,REPO,RID,GOV,GOV_ID,OID
        source,tree,base,bt="a"*40,"b"*40,"c"*40,"d"*40
        root="/repos/"+REPO;g="/repos/"+GOV
        repo=dict(id=RID,full_name=REPO,private=True,default_branch="main")
        pr=dict(number=88,state="open",head=dict(sha=source,repo=repo),base=dict(sha=base,ref="main",repo=repo),
                user=dict(login=OWNER,id=OID),changed_files=1)
        path=".github/checks/p04_native_hold.py"
        blob=dict(path=path,sha="e"*40,type="blob",mode="100644",size=100)
        rows={root:repo,root+"/git/ref/heads/main":dict(object=dict(sha=base)),
              root+"/commits/"+source+"/pulls?per_page=100":[pr],root+"/pulls/88":pr,
              root+"/git/commits/"+source:dict(sha=source,tree=dict(sha=tree)),
              root+"/git/commits/"+base:dict(sha=base,tree=dict(sha=bt)),
              root+"/compare/"+base+"..."+source+"?per_page=1":dict(status="ahead",behind_by=0,merge_base_commit=dict(sha=base)),
              root+"/git/trees/"+bt+"?recursive=1":dict(sha=bt,truncated=False,tree=[]),
              root+"/git/trees/"+tree+"?recursive=1":dict(sha=tree,truncated=False,tree=[blob]),
              root+"/pulls/88/files?per_page=100":[dict(filename=path,status="added",sha=blob["sha"])],
              g:dict(id=GOV_ID,full_name=GOV,private=True,default_branch="main"),
              g+"/git/ref/heads/main":dict(object=dict(sha="f"*40))}
        def fetch(method,path):
            self.assertEqual(method,"GET")
            return rows[path]
        self.assertEqual(metadata(fetch,source,tree)["paths"],[path])
        for key,field,value in ((root+"/pulls/88","user",dict(login=OWNER,id=1)),
                                 (root+"/git/trees/"+tree+"?recursive=1","truncated",True),
                                 (root+"/git/trees/"+tree+"?recursive=1","tree",[dict(blob,path="VERSION")]),
                                 (root+"/git/trees/"+tree+"?recursive=1","tree",[dict(blob,mode="120000")])):
            original=rows[key][field]
            rows[key][field]=value
            try:
                with self.assertRaises(ValueError):metadata(fetch,source,tree)
            finally:rows[key][field]=original


    def test_dynamic_product_identity_and_p08_scope(self):
        from shared_test_comment_request import exact_product_review_metadata, p08_control_metadata, P08_REPO, P08_ID
        sha, tree, base = "a"*40, "b"*40, "c"*40
        repo = dict(id=P08_ID, full_name=P08_REPO, private=True, default_branch="main")
        root = "/repos/" + P08_REPO
        pr = dict(number=42, state="open", user=dict(login=OWNER,id=211045687),
                  head=dict(sha=sha,repo=repo),base=dict(sha=base,ref="main",repo=repo))
        responses = {root:repo, root+"/git/ref/heads/main":dict(object=dict(sha=base)),
                     root+"/commits/"+sha+"/pulls?per_page=100":[pr],root+"/pulls/42":pr,
                     root+"/git/commits/"+sha:dict(sha=sha,tree=dict(sha=tree)),
                     root+"/compare/"+base+"..."+sha+"?per_page=1":dict(status="ahead",merge_base_commit=dict(sha=base))}
        self.assertEqual(p08_control_metadata(lambda method,path:responses[path],sha,tree)["base"],base)
        for path,field,value in ((root,"id",1),(root+"/pulls/42","state","closed"),
                                 (root+"/pulls/42","user",dict(login=OWNER,id=1)),
                                 (root+"/git/commits/"+sha,"tree",dict(sha="f"*40)),
                                 (root+"/compare/"+base+"..."+sha+"?per_page=1","merge_base_commit",dict(sha="d"*40))):
            bad=copy.deepcopy(responses)
            bad[path][field]=value
            with self.assertRaises(InvalidTask):
                p08_control_metadata(lambda method,path:bad[path],sha,tree)
        j=request()
        j.update(project="P08",test_id="p08-stack-contract",kind="unit")
        j["source"]=dict(repo=P08_REPO,sha=sha,tree_sha=tree)
        e=event(j)
        e["comment"].update(author_association="OWNER",created_at="2026-12-16T00:00:00Z",updated_at="2026-12-16T00:00:00Z")
        e["comment"]["user"]["id"]=211045687
        e["sender"]={"id":211045687}
        self.assertEqual(admit(e)["repo"],"app-adops")
        for changed in (dict(test_id="python-syntax"),dict(privacy="PRIVATE_EVIDENCE"),dict(profile="heavy")):
            bad=copy.deepcopy(e)
            bad["comment"]["body"]=PREFIX+json.dumps(dict(j,**changed))
            with self.assertRaises(InvalidTask):
                admit(bad)

    def test_p04_structure_metadata_exact(self):
        from shared_test_comment_request import (p04_structure_metadata, P04_SOURCE, P04_TREE, P04_REPO,
            P04_ID, P04_MAIN, P04_GOV, GOV_REPO, GOV_REPO_ID, P04_BASE)
        root = "/repos/" + P04_REPO
        g = "/repos/" + GOV_REPO
        repo = dict(id=P04_ID, full_name=P04_REPO, private=True, default_branch="main")
        responses = {
            root: repo, root+"/pulls/83":dict(number=83,state="open",user=dict(login=OWNER),head=dict(sha=P04_SOURCE,repo=repo),base=dict(ref="main",repo=repo)),
            root+"/git/ref/heads/main":dict(object=dict(sha=P04_MAIN)), root+"/git/commits/"+P04_SOURCE:dict(tree=dict(sha=P04_TREE)),
            g:dict(id=GOV_REPO_ID,full_name=GOV_REPO,private=True,default_branch="main"),
            g+"/git/ref/heads/main":dict(object=dict(sha=P04_GOV)),
        }
        self.assertEqual(p04_structure_metadata(lambda method,path:responses[path],P04_SOURCE,P04_TREE)["base"], P04_BASE)
        for path, field, value in ((root,"private",False),(root+"/pulls/83","state","closed"),
                                  (g,"id",1),(g+"/git/ref/heads/main","object",dict(sha="a"*40)),
                                  (root+"/git/ref/heads/main","object",dict(sha="b"*40)),
                                  (root+"/git/commits/"+P04_SOURCE,"tree",dict(sha="c"*40))):
            bad = copy.deepcopy(responses)
            bad[path][field] = value
            with self.assertRaises(InvalidTask):
                p04_structure_metadata(lambda method,path:bad[path],P04_SOURCE,P04_TREE)

    def test_p07_rename_identity(self):
        from unittest.mock import MagicMock
        from urllib.error import HTTPError
        for repo in ("vf-server-ops", "app-server-ops"):
            job = request()
            job["project"] = "P07"
            job["source"]["repo"] = "llhzx2018/" + repo
            self.assertEqual(admit(event(job))["repo"], repo)
            opener = MagicMock()
            response = opener.open.return_value.__enter__.return_value
            response.status = 200
            valid = {"id": 1358100899, "full_name": "llhzx2018/" + repo,
                     "private": True, "default_branch": "main"}
            response.read.return_value = json.dumps(valid).encode()
            verify_p07_repository(repo, "synthetic-test-token", opener=opener)
            self.assertEqual(opener.open.call_args.args[0].full_url,
                             "https://api.github.com/repos/llhzx2018/" + repo)
            for invalid in (dict(valid, id=1), dict(valid, private=False),
                            dict(valid, full_name="llhzx2018/other"),
                            dict(valid, default_branch="other")):
                response.read.return_value = json.dumps(invalid).encode()
                with self.assertRaises(InvalidTask):
                    verify_p07_repository(repo, "synthetic-test-token", opener=opener)
            opener.open.side_effect = HTTPError("https://api.github.com", 301, "redirect", {}, None)
            with self.assertRaises(InvalidTask):
                verify_p07_repository(repo, "synthetic-test-token", opener=opener)
        with self.assertRaises(InvalidTask):
            verify_p07_repository("other", "synthetic-test-token", opener=MagicMock())
        with self.assertRaises(InvalidTask):
            verify_p07_repository("app-server-ops", "", opener=MagicMock())
        job["project"] = "P08"
        with self.assertRaises(InvalidTask):
            admit(event(job))
        workflow = (Path(__file__).resolve().parents[1] / ".github/workflows/shared-test-on-demand.yml").read_text()
        self.assertIn("P07:app-server-ops", workflow)
        self.assertIn("--verify-p07-repository", workflow)
        self.assertLess(workflow.index("--verify-p07-repository"), workflow.index("Exact private source transient checkout"))

    def test_gov_review_reuses_gateway_and_rejects_cross_project(self):
        j = request()
        j.update(project="GOV01", test_id="gov-source-review")
        j["source"]["repo"] = "llhzx2018/gov-doc"
        self.assertEqual(admit(event(j))["test_id"], "gov-source-review")
        for changes in ({"project": "P12"}, {"test_id": "python-syntax"},
                        {"profile": "heavy"}, {"privacy": "PRIVATE_EVIDENCE"}):
            bad = dict(j, **changes)
            with self.assertRaises(InvalidTask):
                admit(event(bad))
        for key, value in (("repo", "llhzx2018/vf-doc"), ("tree_sha", None)):
            bad = copy.deepcopy(j)
            bad["source"][key] = value
            with self.assertRaises(InvalidTask):
                admit(event(bad))

    def test_gov_exact_pr_and_native_command_guard(self):
        root = "/repos/llhzx2018/gov-doc"
        base, head, tree = "a"*40, "b"*40, "c"*40
        identity = {"id": 1334777792}
        pr = {"number": 9, "state": "open", "user": {"login": OWNER},
              "head": {"sha": head, "repo": identity},
              "base": {"ref": "main", "sha": base, "repo": identity}, "body": "test"}
        responses = {
            root: dict(identity, full_name="llhzx2018/gov-doc", private=True, default_branch="main"),
            root+"/git/ref/heads/main": {"object": {"sha": base}},
            root+"/commits/"+head+"/pulls?per_page=100": [pr],
            root+"/pulls/9": pr,
        }
        def api(method, path):
            self.assertEqual(method, "GET")
            return responses[path]
        self.assertEqual(gov_review_metadata(api, head, tree),
                         {"base": base, "head": head, "tree": tree, "body": "test"})
        for bad in (dict(pr, user={"login": "other"}), dict(pr, base=dict(pr["base"], sha=head)),
                    dict(pr, head=dict(pr["head"], repo={"id": 1})), dict(pr, state="closed")):
            responses[root+"/pulls/9"] = bad
            with self.assertRaises(InvalidTask):
                gov_review_metadata(api, head, tree)
        prefix = "        run: "
        valid = prefix+'python3 -B governance/public-authority/tools/global_closure_lint.py --git-base "$BASE_SHA" --git-head "$HEAD_SHA"'
        unit = prefix+"python3 -B -m unittest discover -s governance/agent -p 'test_repository_entry.py' -v"
        self.assertEqual(gov_source_commands(valid+"\n"+unit+"\n"+valid, base, head)[0][-4:],
                         ["--git-base", base, "--git-head", head])
        self.assertEqual(len(gov_source_commands(valid+"\n"+unit+"\n"+valid, base, head)), 2)
        for bad in ("bash -c echo", "python3 -B /tmp/a.py", "python3 -B governance/agent/a.py ; echo",
                    "python3 -B -m unittest discover -s /tmp -p 'test_a.py' -v", "|"):
            with self.assertRaises(InvalidTask):
                gov_source_commands(prefix+bad, base, head)

    def test_dev02_owner_comment_is_fixed_and_does_not_authorize_other_tests(self):
        job = request()
        job.update(project="DEV02", test_id="dev02-asset-review")
        job["source"]["repo"] = "llhzx2018/dev-web"
        self.assertEqual(admit(event(job))["test_id"], "dev02-asset-review")
        for changes in ({"project": "P12"}, {"test_id": "git-integrity"},
                        {"kind": "install_restore", "profile": "heavy"},
                        {"privacy": "PRIVATE_SOURCE", "allow_public_ephemeral": True},
                        {"privacy": "PRIVATE_EVIDENCE"}, {"profile": "normal"}):
            with self.assertRaises(InvalidTask):
                admit(event(dict(job, **changes)))
        for k, v in (("repo", "llhzx2018/dev-wordpress"), ("tree_sha", None)):
            bad = copy.deepcopy(job)
            bad["source"][k] = v
            with self.assertRaises(InvalidTask):
                admit(event(bad))
        flow = (Path(__file__).resolve().parents[1] / ".github/workflows/shared-test-on-demand.yml").read_text()
        self.assertIn('"$VF_PROJECT:$VF_REPO" == DEV02:dev-web', flow)
        self.assertIn('"$GITHUB_EVENT_NAME" == issue_comment', flow)
        self.assertNotIn("'dev02-asset-review'", next(x for x in flow.splitlines()
                         if "options:" in x and "git-integrity" in x))
        self.assertLess(flow.index("--verify-dev02-pr"), flow.index("Exact private source transient checkout"))
        self.assertIn("--run-dev02-review", flow)
        self.assertIn('"$RUNNER_TEMP/vf-dev02-asset-review.json"', flow)

    def test_dev02_architecture_only_route_keeps_prior_asset_profile(self):
        job = request()
        job.update(project="DEV02", test_id="dev02-architecture-review", kind="lint")
        job["source"]["repo"] = "llhzx2018/dev-web"
        self.assertEqual(admit(event(job))["test_id"], "dev02-architecture-review")
        for changes in ({"kind": "unit"}, {"project": "GOV01"}, {"privacy": "PRIVATE_EVIDENCE"},
                        {"profile": "heavy"}, {"test_id": "dev02-asset-review"}):
            with self.assertRaises(InvalidTask):
                admit(event(dict(job, **changes)))
        commands = dev02_architecture_commands(Path("/trusted/gov"), "a"*40, "b"*40)
        self.assertEqual([name for name, _ in commands],
                         ["project-evolvability", "module-boundary", "code-architecture"])
        self.assertEqual(commands[-1][1][-4:], ["--base-sha", "a"*40, "--head-sha", "b"*40])
        self.assertTrue(all(argv[:2] == ["python3", "-B"] for _, argv in commands))
        flow = (Path(__file__).resolve().parents[1] / ".github/workflows/shared-test-on-demand.yml").read_text()
        self.assertIn("--run-dev02-architecture-review", flow)
        self.assertIn("repository: llhzx2018/gov-doc", flow)
        self.assertIn("path: transient-gov-source", flow)
        self.assertIn("rm -rf -- transient-private-source transient-gov-source", flow)
        self.assertNotIn("'dev02-architecture-review'", next(x for x in flow.splitlines()
                         if "options:" in x and "git-integrity" in x))

    def test_dev02_exact_owner_pr_repo_and_tree(self):
        root = "/repos/llhzx2018/dev-web"
        base, head, tree = "a"*40, "b"*40, "c"*40
        identity = {"id": 1486356994}
        pr = {"number": 5, "state": "open", "user": {"login": OWNER},
              "head": {"sha": head, "repo": identity},
              "base": {"ref": "main", "sha": base, "repo": identity}, "body": "review"}
        responses = {
            root: dict(identity, full_name="llhzx2018/dev-web", private=True, default_branch="main"),
            root+"/git/ref/heads/main": {"object": {"sha": base}},
            root+"/commits/"+head+"/pulls?per_page=100": [pr],
            root+"/pulls/5": pr,
            root+"/git/commits/"+head: {"sha": head, "tree": {"sha": tree}},
        }
        def api(method, path):
            self.assertEqual(method, "GET")
            return responses[path]
        self.assertEqual(dev02_review_metadata(api, head, tree),
                         {"base": base, "head": head, "tree": tree})
        for bad in (dict(pr, user={"login": "other"}), dict(pr, base=dict(pr["base"], sha=head)),
                    dict(pr, head=dict(pr["head"], repo={"id": 1})), dict(pr, state="closed")):
            responses[root+"/pulls/5"] = bad
            with self.assertRaises(InvalidTask):
                dev02_review_metadata(api, head, tree)
        responses[root+"/pulls/5"] = pr
        with self.assertRaises(InvalidTask):
            dev02_review_metadata(api, head, "d"*40)
        responses[root] = dict(responses[root], id=1)
        with self.assertRaises(InvalidTask):
            dev02_review_metadata(api, head, tree)

    def test_dev02_scope_rejects_remote_apply_workflow_dependency_and_deletions(self):
        valid = b"A\0src/Storage/PrivateFileStore.php\0M\0tests/integration/exact_git_consumer.py\0"
        self.assertEqual(dev02_asset_changes(valid),
                         ["src/Storage/PrivateFileStore.php", "tests/integration/exact_git_consumer.py"])
        for forbidden in (
                b"M\0.github/workflows/asset-checks.yml\0",
                b"A\0src/Update/RemoteApply.php\0",
                b"A\0src/Backup/NewBackup.php\0",
                b"A\0tests/integration/shipping_remote_witness.py\0",
                b"M\0tooling/asset_pack.py\0", b"M\0composer.json\0",
                b"M\0VERSION\0", b"M\0AGENTS.md\0",
                b"T\0src/Storage/PrivateFileStore.php\0",
                b"D\0src/Storage/PrivateFileStore.php\0",
                b"A\0src/Storage/../Security/X.php\0"):
            with self.subTest(path=forbidden), self.assertRaises(InvalidTask):
                dev02_asset_changes(valid + forbidden)
        with self.assertRaises(InvalidTask):
            dev02_asset_changes(b"M\0docs/assets/CATALOG.md\0")

    def test_dev02_fixture_checks_real_git_diff_fixed_argv_and_no_inherited_secret(self):
        # Synthetic Git fixture + mocked phase result, not a private product proof.
        import contextlib
        import io
        import os
        import subprocess
        import tempfile
        from unittest.mock import patch
        from shared_test_execution import PhaseResult
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "checkout"
            runtime = Path(directory) / "runtime"
            root.mkdir()
            runtime.mkdir()
            def git(*args):
                return subprocess.check_output(["git", *args], cwd=root, stderr=subprocess.DEVNULL).decode().strip()
            git("init", "-q")
            git("config", "user.name", "Synthetic")
            git("config", "user.email", "synthetic@example.invalid")
            git("commit", "--allow-empty", "-qm", "base")
            base = git("rev-parse", "HEAD")
            git("update-ref", "refs/remotes/origin/main", base)
            path = root / "src/Storage/Synthetic.php"
            path.parent.mkdir(parents=True)
            path.write_text("<?php\n", encoding="utf-8")
            git("add", ".")
            git("commit", "-qm", "candidate")
            head, tree = git("rev-parse", "HEAD"), git("rev-parse", "HEAD^{tree}")
            meta = runtime / "vf-dev02-asset-review.json"
            meta.write_text(json.dumps(dict(base=base, head=head, tree=tree)), encoding="utf-8")
            calls = []
            proof = dict(status="EXACT_GIT_INDEPENDENT_CONSUMER_PASS", commit=head,
                         source_copied=True, remote_runtime_required=False, modules=["STO01"],
                         sha256=["a"*64], storage_assertions=1)
            def execute(argv, *, cwd, env, phase, timeout):
                self.assertEqual(cwd, root)
                self.assertNotIn("VF_PRIVATE_READ_TOKEN", env)
                self.assertNotIn("GITHUB_TOKEN", env)
                self.assertNotIn("GITHUB_ENV", env)
                self.assertNotIn("SSH_AUTH_SOCK", env)
                self.assertEqual(timeout, 180)
                self.assertTrue(Path(env["TMPDIR"]).is_relative_to(runtime))
                calls.append(argv)
                return PhaseResult(phase, 0, "EXIT_ZERO",
                                   json.dumps(proof).encode() if phase == "exact-consumer" else b"")
            old = Path.cwd()
            try:
                os.chdir(root)
                with patch.dict(os.environ, {"RUNNER_TEMP": str(runtime), "VF_PRIVATE_READ_TOKEN": "synthetic-sentinel"}), \
                     patch("shared_test_execution.run_trusted_phase", side_effect=execute), \
                     contextlib.redirect_stdout(io.StringIO()):
                    run_dev02_review()
                    self.assertEqual(calls, [
                        ["php", "-l", "src/Storage/Synthetic.php"],
                        ["php", "tests/evolution/test_second_module.php"],
                        ["python3", "-B", "-m", "unittest", "discover", "-s", "tests/python", "-p", "test_asset_pack.py", "-v"],
                        ["python3", "-B", "tests/integration/exact_git_consumer.py"],
                    ])
                    self.assertEqual(list(runtime.iterdir()), [meta])
                    proof["modules"] = ["SEC01"]
                    with self.assertRaisesRegex(InvalidTask, "DEV02_CONSUMER_IDENTITY"):
                        run_dev02_review()
                    self.assertEqual(list(runtime.iterdir()), [meta])
                    calls.clear()
                    path.write_text("<?php // uncommitted\n", encoding="utf-8")
                    with self.assertRaisesRegex(InvalidTask, "DEV02_CHECKOUT_IDENTITY"):
                        run_dev02_review()
                    self.assertEqual(calls, [])
            finally:
                os.chdir(old)

    def test_foreign_actor_and_rerun_actor_refused(self):
        with self.assertRaisesRegex(InvalidTask, "COMMENT_OWNER_NOT_VERIFIED"):
            parse_owner_comment(event(), actor="other", triggering_actor=OWNER)
        with self.assertRaisesRegex(InvalidTask, "COMMENT_OWNER_NOT_VERIFIED"):
            parse_owner_comment(event(), actor=OWNER, triggering_actor="other")
        v = event()
        v["comment"]["user"]["login"] = "other"
        with self.assertRaisesRegex(InvalidTask, "COMMENT_OWNER_NOT_VERIFIED"):
            admit(v)

    def test_wrong_issue_not_pr_and_edit_event_refused(self):
        v = event()
        v["issue"]["number"] = CONTROL_PR + 1
        with self.assertRaisesRegex(InvalidTask, "NOT_APPROVED_CONTROL_PR"):
            admit(v)
        v = event()
        v["issue"].pop("pull_request")
        with self.assertRaisesRegex(InvalidTask, "NOT_APPROVED_CONTROL_PR"):
            admit(v)
        v = event()
        v["action"] = "edited"
        with self.assertRaisesRegex(InvalidTask, "COMMENT_EVENT_NOT_CREATED"):
            admit(v)

    def test_private_heavy_ephemeral_and_restore_refused(self):
        for field, value in (("privacy", "PRIVATE_EVIDENCE"), ("privacy", "PRIVATE_SOURCE"),
                             ("profile", "heavy"), ("allow_public_ephemeral", True),
                             ("kind", "install_restore")):
            j = request()
            j[field] = value
            with self.subTest(field=field, value=value):
                with self.assertRaises(InvalidTask):
                    admit(event(j))

    def test_source_repo_spoof_and_unpinned_tree_refused(self):
        for repo in ("llhzx2018/vf-adops", "attacker/vf-doc"):
            j = request()
            j["source"]["repo"] = repo
            with self.assertRaises(InvalidTask):
                admit(event(j))
        j = request()
        j["source"]["tree_sha"] = None
        with self.assertRaisesRegex(InvalidTask, "EXACT_TREE_REQUIRED"):
            admit(event(j))

    def test_legacy_or_wrong_new_project_denied(self):
        for pid in ("P01", "P02", "P11"):
            j = request()
            j["project"] = pid
            with self.subTest(project=pid), self.assertRaises(InvalidTask):
                admit(event(j))
        j = request()
        j["project"] = "P11"
        j["source"]["repo"] = "llhzx2018/vf-startnew"
        self.assertEqual(admit(event(j))["project"], "P11")

    def test_shell_unknown_fields_and_unknown_test_refused(self):
        j = request()
        j["shell"] = "echo unsafe"
        with self.assertRaisesRegex(InvalidTask, "INVALID_FIELDS"):
            admit(event(j))
        j = request()
        j["test_id"] = "run-any-command"
        with self.assertRaisesRegex(InvalidTask, "PUBLIC_SAFE_ONLY"):
            admit(event(j))

    def test_invalid_json_prefix_length_and_replay_not_created_refused(self):
        v = event()
        v["comment"]["body"] = PREFIX + "not-json"
        with self.assertRaisesRegex(InvalidTask, "INVALID_REQUEST_JSON"):
            admit(v)
        v = event()
        v["comment"]["body"] = "unapproved " + v["comment"]["body"]
        with self.assertRaisesRegex(InvalidTask, "INVALID_REQUEST_BODY"):
            admit(v)
        v = event()
        v["comment"]["body"] += " " * 4000
        with self.assertRaisesRegex(InvalidTask, "INVALID_REQUEST_BODY"):
            admit(v)
        v = event()
        v["comment"]["id"] = 0
        with self.assertRaisesRegex(InvalidTask, "COMMENT_OWNER_NOT_VERIFIED"):
            admit(v)


# Synthetic fragments only: no private workflow bytes, actual candidate IDs,
# secrets or live repository content. Never executed as a workflow.
def app101_maintenance_fixture(base="a"*40, source="b"*40, tree="c"*40, pr=901):
    second, second_tree = "d"*40, "e"*40
    old = (
        'permissions: read\n'
        "      (github.event.issue.number == 378 && endsWith(github.event.comment.body, ' TEST=app101-static-search-browser'))\n"
        '          need(profile!=\'app101-static-search-browser\' or number==378,"SEARCH_SCOPE")\n'
        f'          frozen={{385:("{"1"*40}","{"2"*40}")}}\n'
        '          need(frozen.get(number)==(source,tree),"FROZEN_CANDIDATE")\n'
        '          need(pr["state"]=="open","PR")\n'
        '              search_mode=e["VF_PROFILE"]=="app101-static-search-browser"\n'
        f'              need(not search_mode or (source,tree)==("{"3"*40}","{"4"*40}"),"SEARCH_SCOPE")\n'
        '              need(base=="legacy","FROZEN_BASE")\n'
        '              audit_base=base\n'
        '              controls=[]\n'
        '              candidate_trees={}\n'
        '              verify_main_delta(git,diff,rev,need,root,work,env,audit_base,source,main,base,controls,candidate_trees)\n'
        '              with heavy_lock("S01-C01"):\n'
        f'                  if source=="{"5"*40}":\n'
        '                      commands+=("node","npm")\n'
        f'                  if source=="{"5"*40}":\n'
        '                      phase("app101-node-version",["node","-v"])\n'
        '                      phase("app101-generated-bytes",["git","diff","--exit-code"])\n'
        '                          if search_mode:\n'
        '                              search["run"](wp,private,env,phase,trusted_service,browser_python,root,mobile["ROUTER"],head_check=head_check)\n'
        '                              print("historical")\n'
        '                              return\n'
        '          echo APP101_NATIVE_CLEANUP=PASS\n'
    )
    new = old.replace("(github.event.issue.number == 378 && endsWith",
                      f"((github.event.issue.number == 378 || github.event.issue.number == {pr}) && endsWith")
    new = new.replace('number==378,"SEARCH_SCOPE")', f'number in (378,{pr}),"SEARCH_SCOPE")')
    new = new.replace('          need(frozen.get(number)==(source,tree),"FROZEN_CANDIDATE")\n',
        '          # Only the three exact Owner product candidates on the current cohort base.\n'
        '          # The older profile rules and historical pins above are not replaced.\n'
        '          maintenance={\n'
        f'              {pr}:("{source}","{tree}","app101-static-search-browser"),\n'
        f'              {pr+1}:("{second}","{second_tree}","app101-native-install"),\n'
        '          }\n'
        '          if number in maintenance:\n'
        '              need(maintenance[number]==(source,tree,profile),"FROZEN_CANDIDATE")\n'
        '          else:\n'
        '              need(frozen.get(number)==(source,tree),"FROZEN_CANDIDATE")\n')
    new = new.replace('              search_mode=',
        '              maintenance={\n'
        f'                  "{source}":("{tree}","app101-static-search-browser",["frontend/public-static-search.ts","tests/public-static-search-browser.cjs"]),\n'
        f'                  "{second}":("{second_tree}","app101-native-install",["src/inc/theme-native-toc.php","tests/reading-short-section-index.php"]),\n'
        '              }\n'
        '              fresh=maintenance.get(source)\n'
        '              need(fresh is None or (tree,e["VF_PROFILE"])==fresh[:2],"MAINTENANCE_IDENTITY")\n'
        '              search_mode=')
    new = new.replace(f'"{"4"*40}"),"SEARCH_SCOPE")', f'"{"4"*40}") or (fresh is not None and fresh[1]=="app101-static-search-browser"),"SEARCH_SCOPE")')
    start = new.index('              need(base=="legacy"')
    end = new.index('              with heavy_lock', start)
    legacy = new[start:end]
    new = new[:start] + (
        '              if fresh is not None:\n'
        '                  # Exact new cohort: no unrelated product changes, no moving-base acceptance.\n'
        f'                  need(base=="{base}","FROZEN_BASE")\n'
        '                  need(sorted(diff(base,source))==sorted(("M",p) for p in fresh[2]),"MAINTENANCE_SCOPE")\n'
        '                  controls=[("M",".github/workflows/s01-static-modernization-contract.yml")]\n'
        '                  candidate_trees={commit:record[0] for commit,record in maintenance.items()}\n'
        '                  verify_main_delta(git,diff,rev,need,root,work,env,base,source,main,base,controls,candidate_trees)\n'
        '              else:\n' + ''.join('    '+line+'\n' for line in legacy.splitlines())) + new[end:]
    new = new.replace(f'if source=="{"5"*40}":', f'if source=="{"5"*40}" or (fresh is not None and search_mode):')
    start = new.index('                              search["run"]')
    end = new.index('                              return', start)
    legacy = new[start:end]
    new = new[:start] + (
        '                              if fresh is not None:\n'
        '                                  # New search source must earn its own build and six real\n'
        '                                  # captured-static browser cases; no historical reuse receipt.\n'
        '                                  search["run"](wp,private,env,phase,trusted_service,browser_python,root,mobile["ROUTER"])\n'
        '                                  print("APP101_SEARCH_SOURCE="+source+";TREE="+tree+";BUILD=PASS;SIX_BROWSER_CASES=PASS;STATIC=CAPTURED_SUBSET;WP_HTTP_OFFLINE=PASS;CF_PAGES=NOT_RUN;RELEASE=NOT_RUN",flush=True)\n'
        '                              else:\n' + ''.join('    '+line+'\n' for line in legacy.splitlines())) + new[end:]
    return old.encode(), new.encode()


class TestApp101MaintenanceSurface(unittest.TestCase):
    def test_initial_and_successor_cohorts(self):
        from native_control_review import app101_maintenance_surface
        old, new = app101_maintenance_fixture()
        app101_maintenance_surface(old, new, "a"*40)
        _, successor = app101_maintenance_fixture(base="9"*40, source="6"*40, tree="7"*40, pr=1500)
        app101_maintenance_surface(new, successor, "9"*40)
        with self.assertRaises(ValueError):
            app101_maintenance_surface(new, successor.replace(b"permissions: read", b"permissions: write"), "9"*40)

    def test_maintenance_denials(self):
        from native_control_review import app101_maintenance_surface
        old, new = app101_maintenance_fixture()
        mutations = [
            ('permissions: read', 'permissions: write'),
            ('need(pr["state"]=="open","PR")', 'pass'),
            ('with heavy_lock("S01-C01"):', 'if True:'),
            ('echo APP101_NATIVE_CLEANUP=PASS', 'true'),
            ('["git","diff","--exit-code"]', '["git","status"]'),
            ('number in (378,901)', 'number in (378,901,385)'),
            ('github.event.issue.number == 901', 'github.event.issue.number == 385'),
            ('need(maintenance[number]==(source,tree,profile)', 'need(True'),
            ('need(fresh is None or (tree,e["VF_PROFILE"])==fresh[:2]', 'need(True'),
            ('"frontend/public-static-search.ts"', '".github/workflows/extra.yml"'),
            ('"frontend/public-static-search.ts"', '"frontend/../secret.js"'),
            ('"src/inc/theme-native-toc.php"', '"src/inc/update/identity.php"'),
            ('"tests/reading-short-section-index.php"', '"src/inc/theme-second.php"'),
            ('"'+"c"*40+'","app101-static-search-browser",[', '"'+"8"*40+'","app101-static-search-browser",['),
            ('BUILD=PASS;SIX_BROWSER_CASES=PASS', 'BUILD=REUSE_VERIFIED;SIX_BROWSER_CASES=PASS'),
            ('candidate_trees={commit:record[0] for commit,record in maintenance.items()}', 'candidate_trees={}'),
            ('"FROZEN_BASE")', '"FROZEN_BASE"); pass'),
            ('          maintenance={\n', '          maintenance={\n              # extra text\n'),
            ('"'+"b"*40+'":("'+"c"*40+'"', '"'+"1"*40+'":("'+"c"*40+'"'),
        ]
        for before, after in mutations:
            with self.subTest(mutation=before):
                bad = new.replace(before.encode(), after.encode(), 1)
                self.assertNotEqual(bad, new)
                with self.assertRaises(ValueError):
                    app101_maintenance_surface(old, bad, "a"*40)
        for pr in (378, 381, 385, 420, 429):
            with self.subTest(pr=pr), self.assertRaises(ValueError):
                app101_maintenance_surface(*app101_maintenance_fixture(pr=pr), "a"*40)
        with self.assertRaises(ValueError):
            app101_maintenance_surface(old, new, "0"*40)
        with self.assertRaises(ValueError):
            app101_maintenance_surface(*app101_maintenance_fixture(source="1"*40), "a"*40)



class TestApp101ProductProofScope(unittest.TestCase):
    def test_exact_four_file_owner_review_and_denials(self):
        from native_control_review import (APP101_PROOF_IDENTITY, APP101_PROOF_DIFF,
            APP101_PROOF_BLOBS, app101_proof_reviewed, app101_review_marker, OID, OWNER)
        base, head, tree = APP101_PROOF_IDENTITY
        meta = dict(base=base, head=head, tree=tree, pr=9999, paths=sorted(APP101_PROOF_DIFF),
                    verified_files=[dict(filename=p, status=status, sha=APP101_PROOF_BLOBS[p])
                                    for p,status in APP101_PROOF_DIFF.items()])
        review = dict(state="COMMENTED", commit_id=head, user=dict(id=OID, login=OWNER),
                      author_association="OWNER", submitted_at="fixture",
                      body=app101_review_marker(meta, APP101_PROOF_BLOBS))
        def accept(m, reviews):
            return app101_proof_reviewed(lambda method,path: reviews, m)
        self.assertEqual(accept(meta,[review]), APP101_PROOF_BLOBS)
        for key in ("base","head","tree"):
            bad=copy.deepcopy(meta);bad[key]="0"*40
            r=copy.deepcopy(review);r["commit_id"]=bad["head"];r["body"]=app101_review_marker(bad,APP101_PROOF_BLOBS)
            with self.subTest(key=key), self.assertRaises(ValueError):
                accept(bad,[r])
        bad=copy.deepcopy(meta);bad["verified_files"][0]["sha"]="0"*40
        blobs={row["filename"]:row["sha"] for row in bad["verified_files"]}
        r=copy.deepcopy(review);r["body"]=app101_review_marker(bad,blobs)
        with self.assertRaises(ValueError): accept(bad,[r])
        bad=copy.deepcopy(meta);bad["verified_files"][1]["status"]="modified"
        with self.assertRaises(ValueError): accept(bad,[review])
        bad=copy.deepcopy(meta);bad["paths"].append("tests/unreviewed.py")
        with self.assertRaises(ValueError): accept(bad,[review])
        for reviews in ([], [review,review], [dict(review,author_association="MEMBER")],
                        [dict(review,user={"id":0,"login":OWNER})], [dict(review,commit_id="0"*40)]):
            with self.assertRaises(ValueError): accept(meta,reviews)

    def test_exact_search_pin_only(self):
        from unittest.mock import patch
        from native_control_review import app101_search_handoff_surface, APP101_PROOF_BLOBS, APP101_FLOW
        a="f2efdfccb0d71c59084a6d774a306bd728594541"; b="2759f509d30b5a0af090094802fa9d70427de8d3"
        old=(f'              433:("{a}","{b}","app101-search-build-output"),\n'
             f'                  "{a}":("{b}","app101-search-build-output",["frontend/public-static-search.ts","tests/public-static-search-browser.cjs"]),\n'
             'permissions: read\nwith heavy_lock("S01-C01"):\n').encode()
        src="c"*40;tree="d"*40
        new=old.replace(a.encode(),src.encode()).replace(b.encode(),tree.encode()).replace(
            b"app101-search-build-output",b"app101-static-search-browser").replace(
            b'"tests/public-static-search-browser.cjs"]),',b'"tests/public-static-search-browser.cjs","src/assets/js/modules/public-static-search.js"]),')
        digest=__import__("hashlib").sha1(b"blob "+str(len(old)).encode()+b"\0"+old).hexdigest()
        with patch("native_control_review.APP101_GENERATED_HOLD_BLOB",digest):
            app101_search_handoff_surface(old,new)
            with self.assertRaises(ValueError):
                app101_search_handoff_surface(old,new+b"\npermissions: write\n")
        with patch.dict(APP101_PROOF_BLOBS,{APP101_FLOW:__import__("hashlib").sha1(b"blob "+str(len(old)).encode()+b"\0"+old).hexdigest()}):
            app101_search_handoff_surface(old,new)
            for bad in (old, new.replace(b"permissions: read",b"permissions: write"),
                        new.replace(b'with heavy_lock("S01-C01"):',b'if True:'),
                        new.replace(b"src/assets/js/modules/public-static-search.js",b"src/inc/update/identity.php"),
                        new.replace(src.encode(),a.encode()),new.replace(tree.encode(),src.encode()),
                        new.replace(b"433:",b"385:"),new.replace(b"app101-static-search-browser",b"app101-native-install")):
                with self.assertRaises(ValueError): app101_search_handoff_surface(old,bad)



class TestApp101NavigationDiagnosticScope(unittest.TestCase):
    def test_exact_diagnostic_owner_review(self):
        from native_control_review import (APP101_DIAGNOSTIC_IDENTITY, APP101_DIAGNOSTIC_DIFF,
            APP101_DIAGNOSTIC_BLOBS, app101_diagnostic_reviewed, app101_review_marker, OID, OWNER)
        base, head, tree = APP101_DIAGNOSTIC_IDENTITY
        meta = dict(base=base,head=head,tree=tree,pr=9999,paths=sorted(APP101_DIAGNOSTIC_DIFF),
                    verified_files=[dict(filename=p,status=status,sha=APP101_DIAGNOSTIC_BLOBS[p])
                                    for p,status in APP101_DIAGNOSTIC_DIFF.items()])
        review = dict(state="COMMENTED",commit_id=head,user=dict(id=OID,login=OWNER),
                      author_association="OWNER",submitted_at="fixture",
                      body=app101_review_marker(meta,APP101_DIAGNOSTIC_BLOBS))
        def accept(m, reviews):
            return app101_diagnostic_reviewed(lambda method,path:reviews,m)
        self.assertEqual(accept(meta,[review]),APP101_DIAGNOSTIC_BLOBS)
        for key in ("base","head","tree"):
            bad=copy.deepcopy(meta);bad[key]="0"*40
            r=copy.deepcopy(review);r["commit_id"]=bad["head"];r["body"]=app101_review_marker(bad,APP101_DIAGNOSTIC_BLOBS)
            with self.subTest(key=key), self.assertRaises(ValueError): accept(bad,[r])
        for index in range(len(meta["verified_files"])):
            bad=copy.deepcopy(meta);bad["verified_files"][index]["sha"]="0"*40
            r=copy.deepcopy(review);r["body"]=app101_review_marker(bad,{row["filename"]:row["sha"] for row in bad["verified_files"]})
            with self.assertRaises(ValueError): accept(bad,[r])
        bad=copy.deepcopy(meta);bad["verified_files"][0]["status"]="added"
        with self.assertRaises(ValueError): accept(bad,[review])
        bad=copy.deepcopy(meta);bad["paths"].append("tests/unreviewed.py")
        with self.assertRaises(ValueError): accept(bad,[review])
        for rs in ([],[review,review],[dict(review,author_association="MEMBER")],[dict(review,commit_id="0"*40)]):
            with self.assertRaises(ValueError): accept(meta,rs)


    def test_new_exact_local_denial_scope(self):
        from native_control_review import (APP101_LOCAL_DENIAL_IDENTITY, APP101_LOCAL_DENIAL_BLOBS,
            APP101_DIAGNOSTIC_DIFF, app101_diagnostic_reviewed, app101_review_marker, OID, OWNER)
        base,head,tree=APP101_LOCAL_DENIAL_IDENTITY
        meta=dict(base=base,head=head,tree=tree,pr=445,paths=sorted(APP101_DIAGNOSTIC_DIFF),
                  verified_files=[dict(filename=p,status="modified",sha=APP101_LOCAL_DENIAL_BLOBS[p])
                                  for p in sorted(APP101_DIAGNOSTIC_DIFF)])
        review=dict(state="COMMENTED",commit_id=head,user=dict(id=OID,login=OWNER),
                    author_association="OWNER",submitted_at="fixture",
                    body=app101_review_marker(meta,APP101_LOCAL_DENIAL_BLOBS))
        self.assertEqual(app101_diagnostic_reviewed(lambda method,path:[review],meta),APP101_LOCAL_DENIAL_BLOBS)
        for key in ("base","head","tree","pr"):
            with self.assertRaises(ValueError):
                app101_diagnostic_reviewed(lambda method,path:[review],{**meta,key:"0"*40})
        with self.assertRaises(ValueError):
            app101_diagnostic_reviewed(lambda method,path:[dict(review,author_association="MEMBER")],meta)


    def test_exact_isolated_compression_scope(self):
        from native_control_review import (APP101_COMPRESSION_IDENTITY, APP101_COMPRESSION_BLOBS,
            APP101_DIAGNOSTIC_DIFF, app101_diagnostic_reviewed, app101_review_marker, OID, OWNER)
        base,head,tree=APP101_COMPRESSION_IDENTITY
        meta=dict(base=base,head=head,tree=tree,pr=446,paths=sorted(APP101_DIAGNOSTIC_DIFF),
                  verified_files=[dict(filename=p,status="modified",sha=APP101_COMPRESSION_BLOBS[p])
                                  for p in sorted(APP101_DIAGNOSTIC_DIFF)])
        review=dict(state="COMMENTED",commit_id=head,user=dict(id=OID,login=OWNER),
                    author_association="OWNER",submitted_at="fixture",
                    body=app101_review_marker(meta,APP101_COMPRESSION_BLOBS))
        self.assertEqual(app101_diagnostic_reviewed(lambda method,path:[review],meta),APP101_COMPRESSION_BLOBS)
        for key in ("base","head","tree","pr"):
            with self.assertRaises(ValueError):
                app101_diagnostic_reviewed(lambda method,path:[review],{**meta,key:"0"*40})
        for field in ("filename","status","sha"):
            bad=copy.deepcopy(meta);bad["verified_files"][0][field]="invalid"
            with self.assertRaises(ValueError):
                app101_diagnostic_reviewed(lambda method,path:[review],bad)


    def test_exact_nav_emoji_pin_preserves_all_other_bytes(self):
        from unittest.mock import patch
        import native_control_review as n
        base,head,tree=n.APP101_NAV_EMOJI_CONTROL
        meta=dict(base=base,head=head,tree=tree,pr=447,paths=[n.APP101_FLOW],
                  reviewed_blobs={n.APP101_FLOW:n.APP101_NAV_EMOJI_WORKFLOW})
        old=b'\n'.join(a+b'\n'+a for a,b in n.APP101_NAV_EMOJI_REPLACEMENTS)
        new=old
        for a,b in n.APP101_NAV_EMOJI_REPLACEMENTS: new=new.replace(a,b)
        with patch.object(n,'blob_id',side_effect=lambda raw:
             n.APP101_COMPRESSION_BLOBS[n.APP101_FLOW] if raw==old else n.APP101_NAV_EMOJI_WORKFLOW):
            n.app101_nav_emoji_surface(old,new,meta)
            for k in ('base','head','tree','pr'):
                with self.assertRaises(ValueError):
                    n.app101_nav_emoji_surface(old,new,{**meta,k:'invalid'})
            with self.assertRaises(ValueError):
                n.app101_nav_emoji_surface(old,new+b'\npermissions: write-all',meta)



    def test_exact_app101_release_identity(self):
        import native_control_review as n
        base,head,tree=n.APP101_RELEASE_IDENTITY
        meta=dict(base=base,head=head,tree=tree,pr=449,paths=list(n.APP101_RELEASE_DIFF))
        n.app101_release_identity(meta,n.APP101_RELEASE_BLOBS)
        for key in ("base","head","tree","pr","paths"):
            with self.assertRaises(ValueError):
                n.app101_release_identity({**meta,key:"invalid"},n.APP101_RELEASE_BLOBS)
        for path in n.APP101_RELEASE_BLOBS:
            with self.assertRaises(ValueError):
                n.app101_release_identity(meta,{**n.APP101_RELEASE_BLOBS,path:"0"*40})
        with self.assertRaises(ValueError):
            n.app101_release_identity(meta,{**n.APP101_RELEASE_BLOBS,"new.py":"0"*40})



    def test_exact_app101_issued_channel_identity(self):
        import native_control_review as n
        base,head,tree=n.APP101_ISSUED_IDENTITY
        meta=dict(base=base,head=head,tree=tree,pr=450,paths=list(n.APP101_ISSUED_DIFF))
        n.app101_release_identity(meta,n.APP101_ISSUED_BLOBS)
        for key in ("base","head","tree","pr","paths"):
            with self.assertRaises(ValueError):
                n.app101_release_identity({**meta,key:"invalid"},n.APP101_ISSUED_BLOBS)
        for path in n.APP101_ISSUED_BLOBS:
            with self.assertRaises(ValueError):
                n.app101_release_identity(meta,{**n.APP101_ISSUED_BLOBS,path:"0"*40})
        with self.assertRaises(ValueError):
            n.app101_release_identity(meta,{**n.APP101_ISSUED_BLOBS,"new.py":"0"*40})



    def test_exact_app101_issued_canonical_scope(self):
        import native_control_review as n
        from unittest.mock import patch
        base,head,tree=n.APP101_ISSUED_CANONICAL_IDENTITY
        meta=dict(base=base,head=head,tree=tree,pr=451,paths=list(n.APP101_ISSUED_CANONICAL_DIFF))
        n.app101_release_identity(meta,n.APP101_ISSUED_CANONICAL_BLOBS)
        for key in ("base","head","tree","pr","paths"):
            with self.assertRaises(ValueError):
                n.app101_release_identity({**meta,key:"invalid"},n.APP101_ISSUED_CANONICAL_BLOBS)
        for path in n.APP101_ISSUED_CANONICAL_BLOBS:
            with self.assertRaises(ValueError):
                n.app101_release_identity(meta,{**n.APP101_ISSUED_CANONICAL_BLOBS,path:"0"*40})
        old_fixture=b"        $allowed=['https://api.github.com/repositories/1334867234','https://api.github.com/repositories/1332775599',"
        new_fixture=old_fixture+b"\n            'https://api.github.com/repos/llhzx2018/system-updates','https://api.github.com/repos/llhzx2018/app-wp-theme',"
        old_flow=b"pin="+n.blob_id(old_fixture).encode()
        new_flow=b"pin="+n.blob_id(new_fixture).encode()
        with patch.dict(n.APP101_ISSUED_BLOBS,{n.APP101_FLOW:n.blob_id(old_flow),n.APP101_ISSUED_FIXTURE:n.blob_id(old_fixture)}), patch.dict(n.APP101_ISSUED_CANONICAL_BLOBS,{n.APP101_FLOW:n.blob_id(new_flow),n.APP101_ISSUED_FIXTURE:n.blob_id(new_fixture)}):
            n.app101_issued_canonical_surface(old_flow,new_flow,old_fixture,new_fixture)
            for flow,fixture in ((old_flow,new_fixture),(new_flow,old_fixture),(new_flow,new_fixture+b"\nextra"),(new_flow+b"\nextra",new_fixture)):
                with self.assertRaises(ValueError):
                    n.app101_issued_canonical_surface(old_flow,flow,old_fixture,fixture)


class TestApp101AdminProofScope(unittest.TestCase):
    def test_exact_control_and_product_only(self):
        from native_control_review import (APP101_ADMIN_CONTROL_IDENTITY,APP101_ADMIN_PRODUCT_IDENTITY,APP101_ADMIN_FIXTURE_IDENTITY,APP101_ADMIN_COMPAT_IDENTITY,
            app101_admin_scope,app101_admin_reviewed,app101_review_marker,OID,OWNER)
        for identity in (APP101_ADMIN_CONTROL_IDENTITY,APP101_ADMIN_PRODUCT_IDENTITY,APP101_ADMIN_FIXTURE_IDENTITY,APP101_ADMIN_COMPAT_IDENTITY):
            base,head,tree=identity
            _,blobs,delta=app101_admin_scope(head,tree)
            meta=dict(base=base,head=head,tree=tree,pr=9999,paths=sorted(delta),
                      verified_files=[dict(filename=p,status=status,sha=blobs[p]) for p,status in delta.items()])
            review=dict(state="COMMENTED",commit_id=head,user=dict(id=OID,login=OWNER),
                        author_association="OWNER",submitted_at="fixture",body=app101_review_marker(meta,blobs))
            def check(m,rs): return app101_admin_reviewed(lambda method,path:rs,m)
            self.assertEqual(check(meta,[review]),blobs)
            for key in ("base","head","tree"):
                bad=copy.deepcopy(meta);bad[key]="0"*40
                r=copy.deepcopy(review);r["commit_id"]=bad["head"];r["body"]=app101_review_marker(bad,blobs)
                with self.subTest(key=key),self.assertRaises(ValueError): check(bad,[r])
            for path in delta:
                bad=copy.deepcopy(meta)
                row=next(x for x in bad["verified_files"] if x["filename"]==path)
                row["sha"]="0"*40
                r=copy.deepcopy(review);r["body"]=app101_review_marker(bad,{x["filename"]:x["sha"] for x in bad["verified_files"]})
                with self.assertRaises(ValueError): check(bad,[r])
            bad=copy.deepcopy(meta);bad["verified_files"][0]["status"]="removed"
            with self.assertRaises(ValueError): check(bad,[review])
            bad=copy.deepcopy(meta);bad["paths"].append("unreviewed.php")
            with self.assertRaises(ValueError): check(bad,[review])
            for rs in ([],[review,review],[dict(review,author_association="MEMBER")],[dict(review,commit_id="0"*40)]):
                with self.assertRaises(ValueError): check(meta,rs)

    def test_exact_fixture_change_only(self):
        from unittest.mock import patch
        from native_control_review import (APP101_ADMIN_CONTROL_BLOBS,APP101_ADMIN_FIXTURE_BLOBS,
            APP101_FLOW,app101_admin_fixture_surface,blob_id)
        path="tests/app101-maintenance-fixture.php"
        prior=b"    $user = get_user_by('login', 'admin');\n    if (!$user || !user_can($user, 'vf_manage_theme_profile')) { throw new RuntimeException('ADMIN_FIXTURE_CAPABILITY'); }\n"
        current=prior.replace(b"    $user =",b"    vf_theme_bootstrap_require('v6/security-capabilities.php');\n    $user =",1)
        old_flow=b"permissions: read\npin="+blob_id(prior).encode()
        new_flow=old_flow.replace(blob_id(prior).encode(),blob_id(current).encode(),1)
        with patch.dict(APP101_ADMIN_CONTROL_BLOBS,{path:blob_id(prior),APP101_FLOW:blob_id(old_flow)}), patch.dict(APP101_ADMIN_FIXTURE_BLOBS,{path:blob_id(current),APP101_FLOW:blob_id(new_flow)}):
            app101_admin_fixture_surface(old_flow,new_flow,prior,current)
            for flow,fixture in [(old_flow,current),(new_flow,prior),
                                 (new_flow.replace(b"read",b"write"),current),
                                 (new_flow,current.replace(b"user_can",b"true_or_bypass"))]:
                with self.assertRaises(ValueError):app101_admin_fixture_surface(old_flow,flow,prior,fixture)

    def test_exact_core_compat_change_only(self):
        from unittest.mock import patch
        from native_control_review import (APP101_ADMIN_FIXTURE_BLOBS,APP101_ADMIN_COMPAT_BLOBS,
            APP101_ADMIN_COMPAT_PREFS,APP101_ADMIN_COMPAT_COMMAND,APP101_ADMIN_COMPAT_RUN,
            APP101_FLOW,app101_admin_compat_surface,blob_id)
        path="tests/app101-maintenance-fixture.php"
        anchor=b"    $expiration = time() + 1800;"
        prior=b"    if (!user_can($user, 'vf_manage_theme_profile')) { throw new RuntimeException('ADMIN_FIXTURE_CAPABILITY'); }\n"+anchor+b"\n"
        current=prior.replace(anchor,APP101_ADMIN_COMPAT_PREFS+anchor,1)
        old_flow=b"permissions: read\npin="+blob_id(prior).encode()+b"\n"+APP101_ADMIN_COMPAT_RUN+b"\n"
        new_flow=old_flow.replace(blob_id(prior).encode(),blob_id(current).encode(),1).replace(APP101_ADMIN_COMPAT_RUN,APP101_ADMIN_COMPAT_COMMAND+APP101_ADMIN_COMPAT_RUN,1)
        with patch.dict(APP101_ADMIN_FIXTURE_BLOBS,{path:blob_id(prior),APP101_FLOW:blob_id(old_flow)}), patch.dict(APP101_ADMIN_COMPAT_BLOBS,{path:blob_id(current),APP101_FLOW:blob_id(new_flow)}):
            app101_admin_compat_surface(old_flow,new_flow,prior,current)
            for flow,fixture in [(old_flow,current),(new_flow,prior),
                                 (new_flow.replace(b"permissions: read",b"permissions: write"),current),
                                 (new_flow.replace(b'maintenance_mode=="admin"',b'True'),current),
                                 (new_flow,current.replace(b"user_can",b"true_or_bypass")),
                                 (new_flow,current.replace(b"add_user_meta",b"update_user_meta"))]:
                with self.assertRaises(ValueError):app101_admin_compat_surface(old_flow,flow,prior,fixture)

    def test_wrong_workflow_bytes_fail_closed(self):
        from native_control_review import app101_admin_surface
        with self.assertRaises(ValueError): app101_admin_surface(b"permissions: read",b"permissions: write")


class TestApp101GeneratedHoldScope(unittest.TestCase):
    def test_exact_identity_and_separate_job(self):
        import copy
        import yaml
        from unittest.mock import patch
        from native_control_review import (APP101_FLOW, APP101_GENERATED_HOLD_IDENTITY,
            app101_generated_hold_surface, blob_id)
        old = {"permissions": {"contents": "read"}, "jobs": {
            "static-source-contract": {"runs-on": "fixture"},
            "native": {"permissions": {"contents": "read", "pull-requests": "read"},
                "steps": [{"name": "origin", "run": "true"},
                    {"uses": "actions/upload-artifact@fixture"}, {"run": "cleanup"}]}}}
        new = copy.deepcopy(old)
        native = new["jobs"]["native"]
        native["outputs"] = {"generated_receipt": "${{ steps.generated_transport.outputs.receipt }}"}
        native["steps"][-2] = {"id": "generated_transport", "run": "seal"}
        new["jobs"]["retained-generated-search"] = {
            "needs": "native", "runs-on": ["vf-s01-c01"],
            "permissions": {"contents": "write", "pull-requests": "read", "actions": "read"},
            "timeout-minutes": 35,
            "if": "needs.native.result == 'success' && github.event.issue.number == 433 && github.event.repository.private == true",
            "steps": [{"env": {"VF_REPO_TOKEN": "${{ github.token }}",
                "VF_GENERATED_RECEIPT": "${{ needs.native.outputs.generated_receipt }}"}, "run": "retain"}]}
        def raw(v): return yaml.safe_dump(v, sort_keys=True).encode()
        prior, current = raw(old), raw(new)
        meta = dict(zip(("base", "head", "tree"), APP101_GENERATED_HOLD_IDENTITY),
                    pr=443, paths=[APP101_FLOW], reviewed_blobs={APP101_FLOW: blob_id(current)})
        with patch("native_control_review.APP101_GENERATED_HOLD_PRIOR", blob_id(prior)), patch(
                "native_control_review.APP101_GENERATED_HOLD_BLOB", blob_id(current)):
            app101_generated_hold_surface(prior, current, meta)
            for key in ("base", "head", "tree", "pr", "paths", "reviewed_blobs"):
                wrong = {**meta, key: "wrong"}
                with self.assertRaises(ValueError): app101_generated_hold_surface(prior, current, wrong)
            with self.assertRaises(ValueError): app101_generated_hold_surface(prior, current+b"\n", meta)
        # Even an independently pinned altered blob cannot broaden the existing native job.
        mutations = []
        bad = copy.deepcopy(new); bad["jobs"]["native"]["permissions"]["contents"]="write"; mutations.append(bad)
        bad = copy.deepcopy(new); bad["jobs"]["retained-generated-search"]["needs"]="other"; mutations.append(bad)
        bad = copy.deepcopy(new); bad["jobs"]["retained-generated-search"]["steps"][0]["env"]["OTHER"]="fixture"; mutations.append(bad)
        bad = copy.deepcopy(new); bad["jobs"]["native"]["steps"][-1]["run"]="skip cleanup"; mutations.append(bad)
        for bad in mutations:
            value = raw(bad); digest = blob_id(value)
            with patch("native_control_review.APP101_GENERATED_HOLD_PRIOR", blob_id(prior)), patch(
                    "native_control_review.APP101_GENERATED_HOLD_BLOB", digest):
                with self.assertRaises(ValueError): app101_generated_hold_surface(
                    prior, value, {**meta, "reviewed_blobs": {APP101_FLOW: digest}})


class TestReviewReceipts(unittest.TestCase):
    def invoke(self, *args, **extra):
        import shared_test_comment_request as entry
        env = {"GITHUB_RUN_ID": "71", "GITHUB_SHA": "b" * 40, **extra}
        output = io.StringIO()
        with patch.dict(os.environ, env, clear=True), patch.object(sys, "argv", ["entry", *args]), \
                contextlib.redirect_stdout(output):
            self.assertEqual(entry.main(), 2)
        log = output.getvalue()
        self.assertNotIn("PRIVATE_SENTINEL", log)
        self.assertEqual("VFTEST_OWNER_COMMENT_ADMISSION=BLOCKED" in log, not args)
        return log

    def receipt(self, *args, **extra):
        log = self.invoke(*args, **extra)
        rows = [json.loads(line.split("=", 1)[1]) for line in log.splitlines()
                if line.startswith("VF_PHASE_RECEIPT=")]
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual((row["lane"], row["run"], row["control"], row["identity"], row["outcome"]),
                         ("shared-test", "71", "b" * 40, {}, "FAIL"))
        return row

    def test_control_surface_receipt_is_exact_and_does_not_echo_details(self):
        with patch("p04_control_review.review", side_effect=ValueError("CONTROL_WORKFLOW_SURFACE")):
            row = self.receipt("--run-p04-control")
            self.assertEqual((row["reason"], row["next_action"]),
                             ("CONTROL_WORKFLOW_SURFACE", "COMPARE_WORKFLOW_REVISIONS_PRIVATELY"))
        with patch("p04_control_review.review", side_effect=ValueError("CONTROL_WORKFLOW_SURFACE: PRIVATE_SENTINEL")):
            self.assertEqual(self.receipt("--run-p04-control")["reason"], "REVIEW_UNCLASSIFIED")

    def test_admission_is_not_a_review(self):
        row = self.receipt(GITHUB_EVENT_NAME="push")
        self.assertEqual((row["phase"], row["reason"]), ("admission", "ADMISSION_DENIED"))
        self.assertEqual(self.receipt("--run-PRIVATE_SENTINEL")["phase"], "invocation")

    def test_verification_does_not_infer_a_ban_or_grant_retry(self):
        for code, expected in [("HTTP_401", "API_HTTP_401"), ("HTTP_403", "API_HTTP_403_UNCLASSIFIED"),
                               ("HTTP_404", "API_HTTP_404"), ("HTTP_429", "API_HTTP_429"),
                               ("HTTP_503", "API_HTTP_5XX"), ("TRANSPORT_UNAVAILABLE", "API_TRANSPORT"),
                               ("HTTP_403_PRIVATE_SENTINEL", "REVIEW_UNCLASSIFIED")]:
            with self.subTest(code=code), patch("shared_test_actions_bridge.GithubApiHTTPS",
                                                side_effect=InvalidTask("GITHUB_API_" + code)) as api:
                row = self.receipt("--verify-gov-pr")
                api.assert_called_once()
                self.assertEqual((row["phase"], row["reason"]), ("verification", expected))
                if code == "HTTP_403":
                    self.assertEqual(row["next_action"], "REVIEW_AUTHORIZED_RESPONSE_NO_REPLAY")

    def test_python_syntax_failure_is_private_even_during_import(self):
        scripts = Path(__file__).resolve().parents[1] / "scripts"
        with tempfile.TemporaryDirectory() as td:
            fixture = Path(td) / "native_control_review.py"
            summary = Path(td) / "summary"
            for arg, phase, program in (
                ("--run-native-control", "review",
                 """def review(): compile("PRIVATE_SENTINEL = '", "PRIVATE_SENTINEL.py", "exec")"""),
                ("--verify-native-control", "verification", "PRIVATE_SENTINEL = '"),
            ):
                with self.subTest(phase=phase):
                    fixture.write_text(program, encoding="utf-8")
                    summary.write_text("", encoding="utf-8")
                    result = subprocess.run(
                        [sys.executable, "-I", "-B", "-c",
                         "import sys; sys.path[:0] = ['.', sys.argv.pop(1)]; "
                         "import shared_test_comment_request as entry; sys.exit(entry.main())",
                         str(scripts), arg], cwd=td, text=True, capture_output=True, timeout=20,
                        env={**{k: os.environ[k] for k in ("PATH", "SYSTEMROOT") if k in os.environ},
                             "GITHUB_ACTIONS": "true", "GITHUB_RUN_ID": "71",
                             "GITHUB_SHA": "b" * 40, "GITHUB_STEP_SUMMARY": str(summary)})
                    self.assertEqual(result.returncode, 2)
                    self.assertEqual(result.stderr, "")
                    self.assertNotIn("PRIVATE_SENTINEL", result.stdout + summary.read_text(encoding="utf-8"))
                    self.assertNotIn("ADMISSION=", result.stdout)
                    self.assertIn("NATIVE_CONTROL_BLOCKER=CONTROL_SYNTAX", result.stdout)
                    rows = [json.loads(line.split("=", 1)[1]) for line in result.stdout.splitlines()
                            if line.startswith("VF_PHASE_RECEIPT=")]
                    self.assertEqual(len(rows), 1)
                    row = rows[0]
                    self.assertEqual((row["phase"], row["outcome"], row["reason"], row["next_action"]),
                                     (phase, "FAIL", "PYTHON_SYNTAX_ERROR", "INSPECT_PYTHON_SYNTAX_PRIVATELY"))
                    self.assertNotIn("failed_step", row)
                    self.assertIn("::error title=VF shared-test::phase=" + phase, result.stdout)
                    self.assertIn(row["reason"], summary.read_text(encoding="utf-8"))
                    print("SYNTHETIC_SYNTAX_SELFTEST=" + json.dumps(
                        {key: row[key] for key in ("phase", "reason", "next_action")}, sort_keys=True))

    def test_phase_errors_are_bounded_and_never_publish_inputs(self):
        from shared_test_comment_request import CheckFailure
        from shared_test_execution import PhaseResult
        for failure, reason in [
            (InvalidTask("GOV_CHECKOUT_IDENTITY"), "IDENTITY_NOT_VERIFIED"),
            (OSError(errno.ENOSPC, "PRIVATE_SENTINEL"), "LOCAL_STORAGE_FULL"),
            (PermissionError("PRIVATE_SENTINEL"), "LOCAL_ACCESS_DENIED"),
            (subprocess.TimeoutExpired("PRIVATE_SENTINEL", 1), "CHECK_TIMEOUT"),
            (CheckFailure("PRIVATE_SENTINEL", result=PhaseResult("test", 0, "EXIT_ZERO", b"")), "EXPECTED_PROOF_MISSING"),
            (CheckFailure("test", result=PhaseResult("test", 1, "NETWORK_DNS", b"PRIVATE_SENTINEL")), "NETWORK_HINT"),
            (CheckFailure("test", reason="PRIVATE_SENTINEL"), "REVIEW_UNCLASSIFIED"),
            (ValueError("PRIVATE_SENTINEL"), "REVIEW_UNCLASSIFIED"),
        ]:
            with self.subTest(reason=reason), patch("shared_test_comment_request.run_dev02_review",
                                                   side_effect=failure):
                row = self.receipt("--run-dev02-review")
                self.assertEqual((row["phase"], row["reason"]), ("review", reason))
                self.assertNotIn("failed_step", row)

    def test_missing_actions_context_and_unwritable_summary_keep_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIn("VF_PHASE_SUMMARY_UNAVAILABLE", self.invoke(GITHUB_STEP_SUMMARY=tmp))
            self.assertIn("VF_PHASE_RECEIPT_UNAVAILABLE", self.invoke(GITHUB_SHA="PRIVATE_SENTINEL"))
        with patch("shared_test_comment_request.run_gov_review",
                   side_effect=InvalidTask("PRIVATE_SENTINEL\n::notice::fake")):
            log = self.invoke("--run-gov-review", GITHUB_ACTIONS="true")
        self.assertNotIn("::notice::", log)
        self.assertIn("::error title=VF shared-test::phase=review reason=REVIEW_UNCLASSIFIED", log)

    def test_real_native_step_failure_is_not_owner_rejection(self):
        # Real temporary Git, pinned base/head/tree and child exit; no live request or private input.
        from shared_test_comment_request import GOV_WORKFLOW
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            def git(*args):
                return subprocess.check_output(["git", "-C", tmp, *args], text=True).strip()
            git("init", "-q")
            workflow = root / GOV_WORKFLOW
            workflow.parent.mkdir(parents=True)
            scripts = root / "governance/agent"
            scripts.mkdir(parents=True)
            workflow.write_text("jobs:\n  example:\n    runs-on: ubuntu-24.04\n    steps:\n" + "".join(
                f"      - name: {n}\n        run: python3 -B governance/agent/{n}.py\n"
                for n in ("first", "second", "third")), encoding="utf-8")
            (scripts / "first.py").write_text("print('PRIVATE_SENTINEL')\n")
            (scripts / "second.py").write_text("raise SystemExit('PRIVATE_SENTINEL')\n")
            (scripts / "third.py").write_text("open('ran-third', 'w').close()\n")
            git("add", ".")
            def commit():
                git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                    "-c", "commit.gpgsign=false", "commit", "--allow-empty", "-qm", "fixture")
                return git("rev-parse", "HEAD")
            base = commit()
            git("update-ref", "refs/remotes/origin/main", base)
            meta = dict(base=base, head=commit(), tree=git("rev-parse", "HEAD^{tree}"),
                        body="PRIVATE_SENTINEL")
            (root / "vf-gov-source-review.json").write_text(json.dumps(meta))
            summary = root / "summary"
            # Windows may only expose the current interpreter under python.exe.
            run = subprocess.run
            def child(argv, **kwargs):
                if argv[0] == "python3":
                    argv = [sys.executable, *argv[1:]]
                return run(argv, **kwargs)
            with contextlib.chdir(tmp), patch.object(subprocess, "run", child):
                row = self.receipt("--run-gov-review", RUNNER_TEMP=tmp, PATH=os.environ["PATH"],
                                   GITHUB_STEP_SUMMARY=str(summary))
            self.assertEqual((row["phase"], row["reason"], row["failed_step"], row["next_action"]),
                             ("review", "SOURCE_CHECK_FAILED", 2, "INSPECT_FAILED_CHECK_PRIVATELY"))
            self.assertFalse((root / "ran-third").exists())
            self.assertNotIn("PRIVATE_SENTINEL", summary.read_text())
            self.assertIn(json.dumps(row, sort_keys=True, separators=(",", ":")), summary.read_text())
            # A bounded demonstration for read-only clients. Never emit a live job receipt here.
            sample = json.dumps({k: row[k] for k in ("phase", "reason", "failed_step", "next_action")},
                                sort_keys=True)
            print("SYNTHETIC_REVIEW_SELFTEST=" + sample)
            if os.environ.get("GITHUB_ACTIONS") == "true":
                print("::notice title=VF synthetic review self-test::Fixture only " + sample, flush=True)


class App102JointControlTests(unittest.TestCase):
    def test_frozen_joint_metadata_and_review(self):
        from unittest.mock import Mock, patch
        from native_control_review import (APP102_REPO, APP102_JOINT_IDENTITY, APP102_JOINT_BLOBS,
            APP102_JOINT_DIFF, app101_review_marker, metadata)
        base,source,tree=APP102_JOINT_IDENTITY
        meta=dict(base=base,head=source,tree=tree,pr=473,paths=sorted(APP102_JOINT_DIFF))
        files=[dict(filename=p,status=APP102_JOINT_DIFF[p],sha=b) for p,b in APP102_JOINT_BLOBS.items()]
        review=dict(state="COMMENTED",commit_id=source,user=dict(id=211045687,login="llhzx2018"),
                    author_association="OWNER",submitted_at="fixture",
                    body=app101_review_marker(meta,APP102_JOINT_BLOBS,"APP102"))
        with patch("native_control_review.control_metadata",return_value=dict(meta,verified_files=files)):
            result=metadata(Mock(return_value=[review]),APP102_REPO,source,tree)
            self.assertTrue(result["joint_proof"])
            self.assertEqual(result["reviewed_blobs"],APP102_JOINT_BLOBS)
            for invalid in ([],[dict(review,state="APPROVED")],[dict(review,commit_id="0"*40)],[review,review]):
                with self.assertRaises(ValueError):
                    metadata(Mock(return_value=invalid),APP102_REPO,source,tree)
        for changed in (dict(meta,pr=474),dict(meta,base="0"*40),dict(meta,tree="0"*40)):
            with patch("native_control_review.control_metadata",return_value=dict(changed,verified_files=files)):
                with self.assertRaises(ValueError):
                    metadata(Mock(return_value=[review]),APP102_REPO,source,tree)
        with patch("native_control_review.control_metadata",return_value=dict(meta,verified_files=files[:-1])):
            with self.assertRaises(ValueError):
                metadata(Mock(return_value=[review]),APP102_REPO,source,tree)

    def test_joint_surface_preserves_prior_and_rejects_scope_drift(self):
        import yaml
        from unittest.mock import patch
        from native_control_review import (APP102_FLOW,APP102_JOINT_BLOBS,app102_joint_surface,blob_id)
        expr=lambda x:"$"+"{{ "+x+" }}"
        prefix="vf-app102-joint-"+expr("github.run_id")
        checkout="actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
        prior={"permissions":{"contents":"read","pull-requests":"read"},"jobs":{"native":{"sentinel":"native"},"retain":{"sentinel":"retain"}}}
        guards=("github.repository_id == '1332776051'","github.repository == 'llhzx2018/app-wp-ops'",
            "github.event.repository.private == true","github.ref == 'refs/heads/main'",
            "github.actor_id == '211045687'","github.triggering_actor == 'llhzx2018'",
            "github.event.sender.id == 211045687","github.event.comment.user.id == 211045687",
            "github.event.comment.author_association == 'OWNER'","github.event.issue.pull_request",
            "github.event.issue.number == 473","github.run_attempt == 1",
            "startsWith(github.event.comment.body, 'VFTEST-NATIVE-HEAVY-V1 SOURCE=')",
            "endsWith(github.event.comment.body, ' TEST=app102-issued-joint-business')")
        steps=[
            {"id":"joint","env":{"GH_TOKEN":expr("github.token")},"shell":"bash","run":"true"},
            {"uses":checkout,"with":{"ref":expr("github.sha"),"path":prefix+"/source","fetch-depth":0,"persist-credentials":False,"lfs":False,"submodules":False}},
            {"uses":checkout,"with":{"repository":"llhzx2018/system-runner-public","ref":"1e958f26a88e599d51bfaebc93ddb51d1771616e","path":prefix+"/public","fetch-depth":1,"persist-credentials":False}},
            {"env":{"VF_TREE":expr("steps.joint.outputs.tree")},"shell":"bash","working-directory":prefix,
             "run":"\n".join(b+" "+p for p,b in APP102_JOINT_BLOBS.items() if p!=APP102_FLOW)},
            {"env":{"GH_TOKEN":expr("github.token"),"VF_PRIVATE_READ_TOKEN":expr("secrets.VF_PRIVATE_READ_TOKEN")},"shell":"bash","working-directory":prefix,"run":'source/tests/s01-joint-issued-inputs.py "$PWD"'},
            {"shell":"bash","working-directory":prefix,"run":'source/tests/s01-joint-issued-native.py "$PWD"'},
            {"if":"always() && steps.joint.outputs.admitted == 'yes'","shell":"bash","run":"APP102_JOINT_WORKSPACE_CLEANUP=PASS"},
        ]
        good=copy.deepcopy(prior)
        good["jobs"]["joint-business"]={"if":" && ".join(guards),"runs-on":["vf-s01-c02"],"timeout-minutes":90,"steps":steps}
        raw=lambda x:yaml.safe_dump(x).encode()
        def checked(candidate):
            data=raw(candidate)
            with patch("native_control_review.APP102_JOINT_PRIOR",blob_id(raw(prior))),patch(
                    "native_control_review.APP102_JOINT_BLOBS",dict(APP102_JOINT_BLOBS,**{APP102_FLOW:blob_id(data)})):
                return app102_joint_surface(raw(prior),data)
        self.assertEqual(checked(good)["runs-on"],["vf-s01-c02"])
        mutations=[]
        bad=copy.deepcopy(good);bad["jobs"]["retain"]["sentinel"]="changed";mutations.append(bad)
        bad=copy.deepcopy(good);bad["jobs"]["joint-business"]["runs-on"]=["ubuntu-24.04"];mutations.append(bad)
        bad=copy.deepcopy(good);bad["jobs"]["joint-business"]["steps"][5]["env"]={"SECRET":"bad"};mutations.append(bad)
        bad=copy.deepcopy(good);bad["jobs"]["joint-business"]["steps"][1]["with"]["persist-credentials"]=True;mutations.append(bad)
        bad=copy.deepcopy(good);bad["jobs"]["joint-business"]["if"]+=" || true";mutations.append(bad)
        bad=copy.deepcopy(good);bad["jobs"]["joint-business"]["steps"][-1]["run"]="true";mutations.append(bad)
        for bad in mutations:
            with self.assertRaises(ValueError):
                checked(bad)


class App102JointSuccessorTests(unittest.TestCase):
    def test_exact_successor_identity_and_review(self):
        from unittest.mock import Mock,patch
        from native_control_review import (APP102_REPO,APP102_JOINT_SUCCESSOR_IDENTITY,APP102_JOINT_SUCCESSOR_BLOBS,
            APP102_JOINT_SUCCESSOR_DIFF,app101_review_marker,metadata)
        base,source,tree=APP102_JOINT_SUCCESSOR_IDENTITY
        meta=dict(base=base,head=source,tree=tree,pr=474,paths=sorted(APP102_JOINT_SUCCESSOR_DIFF))
        files=[dict(filename=p,status="modified",sha=b) for p,b in APP102_JOINT_SUCCESSOR_BLOBS.items()]
        review=dict(state="COMMENTED",commit_id=source,user=dict(id=211045687,login="llhzx2018"),
                    author_association="OWNER",submitted_at="fixture",body=app101_review_marker(meta,APP102_JOINT_SUCCESSOR_BLOBS,"APP102"))
        with patch("native_control_review.control_metadata",return_value=dict(meta,verified_files=files)):
            self.assertEqual(metadata(Mock(return_value=[review]),APP102_REPO,source,tree)["reviewed_blobs"],APP102_JOINT_SUCCESSOR_BLOBS)
        for changed in (dict(meta,pr=473),dict(meta,base="0"*40)):
            with patch("native_control_review.control_metadata",return_value=dict(changed,verified_files=files)):
                with self.assertRaises(ValueError):
                    metadata(Mock(return_value=[review]),APP102_REPO,source,tree)
    def test_successor_only_replaces_fixed_request_identity(self):
        from unittest.mock import patch
        from native_control_review import (APP102_FLOW,APP102_JOINT_BLOBS,APP102_JOINT_NATIVE,
            APP102_JOINT_SUCCESSOR_BLOBS,app102_joint_successor_surface,blob_id)
        old=(b"jobs:\n  native: {}\n  retain: {}\n  joint-business:\n    run: |\n"
             b"      github.event.issue.number == 473\n"
             b'      event["issue"]["number"]==473\n'
             b'      "/pulls/473"\n'
             b'      "fix/s01-issued-joint-acceptance-421"\n      '+APP102_JOINT_BLOBS[APP102_JOINT_NATIVE].encode()+b"\n")
        new=old.replace(b"github.event.issue.number == 473",b"github.event.issue.number == 474").replace(
            b'event["issue"]["number"]==473',b'event["issue"]["number"]==474').replace(
            b'"/pulls/473"',b'"/pulls/474"').replace(b'"fix/s01-issued-joint-acceptance-421"',b'"fix/s01-joint-native-tool-path"').replace(
            APP102_JOINT_BLOBS[APP102_JOINT_NATIVE].encode(),APP102_JOINT_SUCCESSOR_BLOBS[APP102_JOINT_NATIVE].encode())
        def checked(candidate):
            with patch("native_control_review.APP102_JOINT_BLOBS",dict(APP102_JOINT_BLOBS,**{APP102_FLOW:blob_id(old)})),patch(
                    "native_control_review.APP102_JOINT_SUCCESSOR_BLOBS",dict(APP102_JOINT_SUCCESSOR_BLOBS,**{APP102_FLOW:blob_id(candidate)})):
                return app102_joint_successor_surface(old,candidate)
        self.assertIn("474",checked(new)["run"])
        for bad in (new.replace(b"native: {}",b"native: {changed: true}"),new+b"\n",new.replace(b'"/pulls/474"',b'"/pulls/475"')):
            with self.assertRaises(ValueError):
                checked(bad)


class App102JointFFmpegTests(unittest.TestCase):
    def test_ffmpeg_successor_exact_identity_and_surface(self):
        from unittest.mock import patch,Mock
        from native_control_review import (APP102_REPO,APP102_FLOW,APP102_JOINT_NATIVE,
            APP102_JOINT_FFMPEG_IDENTITY,APP102_JOINT_FFMPEG_BLOBS,APP102_JOINT_FFMPEG_DIFF,
            APP102_JOINT_SUCCESSOR_BLOBS,app101_review_marker,metadata,app102_joint_ffmpeg_surface,blob_id)
        base,source,tree=APP102_JOINT_FFMPEG_IDENTITY
        meta=dict(base=base,head=source,tree=tree,pr=475,paths=sorted(APP102_JOINT_FFMPEG_DIFF))
        files=[dict(filename=p,status="modified",sha=b) for p,b in APP102_JOINT_FFMPEG_BLOBS.items()]
        review=dict(state="COMMENTED",commit_id=source,user=dict(id=211045687,login="llhzx2018"),
                    author_association="OWNER",submitted_at="fixture",body=app101_review_marker(meta,APP102_JOINT_FFMPEG_BLOBS,"APP102"))
        with patch("native_control_review.control_metadata",return_value=dict(meta,verified_files=files)):
            self.assertEqual(metadata(Mock(return_value=[review]),APP102_REPO,source,tree)["reviewed_blobs"],APP102_JOINT_FFMPEG_BLOBS)
        with patch("native_control_review.control_metadata",return_value=dict(meta,pr=474,verified_files=files)):
            with self.assertRaises(ValueError):
                metadata(Mock(return_value=[review]),APP102_REPO,source,tree)
        old=(b"jobs:\n  native: {}\n  retain: {}\n  joint-business:\n    run: |\n"
             b"      github.event.issue.number == 474\n"
             b'      event["issue"]["number"]==474\n'
             b'      "/pulls/474"\n      "/pulls/474"\n'
             b'      "fix/s01-joint-native-tool-path"\n      '+APP102_JOINT_SUCCESSOR_BLOBS[APP102_JOINT_NATIVE].encode()+b"\n")
        new=old.replace(b"github.event.issue.number == 474",b"github.event.issue.number == 475").replace(
            b'event["issue"]["number"]==474',b'event["issue"]["number"]==475').replace(
            b'"/pulls/474"',b'"/pulls/475"').replace(b'"fix/s01-joint-native-tool-path"',b'"fix/s01-joint-verified-ffmpeg"').replace(
            APP102_JOINT_SUCCESSOR_BLOBS[APP102_JOINT_NATIVE].encode(),APP102_JOINT_FFMPEG_BLOBS[APP102_JOINT_NATIVE].encode())
        def checked(candidate):
            with patch("native_control_review.APP102_JOINT_SUCCESSOR_BLOBS",dict(APP102_JOINT_SUCCESSOR_BLOBS,**{APP102_FLOW:blob_id(old)})),patch(
                    "native_control_review.APP102_JOINT_FFMPEG_BLOBS",dict(APP102_JOINT_FFMPEG_BLOBS,**{APP102_FLOW:blob_id(candidate)})):
                return app102_joint_ffmpeg_surface(old,candidate)
        self.assertIn("475",checked(new)["run"])
        for bad in (new.replace(b"native: {}",b"native: {changed: true}"),new+b"\n",new.replace(b'"/pulls/475"',b'"/pulls/476"')):
            with self.assertRaises(ValueError):
                checked(bad)


class App102JointExactDownloadTests(unittest.TestCase):
    def test_exact_download_successor_no_other_workflow_change(self):
        from unittest.mock import patch,Mock
        from native_control_review import (APP102_REPO,APP102_FLOW,APP102_JOINT_NATIVE,
            APP102_JOINT_EXACT_DOWNLOAD_IDENTITY,APP102_JOINT_EXACT_DOWNLOAD_BLOBS,APP102_JOINT_EXACT_DOWNLOAD_DIFF,
            APP102_JOINT_FFMPEG_BLOBS,app101_review_marker,metadata,app102_joint_ffmpeg_surface,blob_id)
        base,source,tree=APP102_JOINT_EXACT_DOWNLOAD_IDENTITY
        meta=dict(base=base,head=source,tree=tree,pr=476,paths=sorted(APP102_JOINT_EXACT_DOWNLOAD_DIFF))
        files=[dict(filename=p,status="modified",sha=b) for p,b in APP102_JOINT_EXACT_DOWNLOAD_BLOBS.items()]
        review=dict(state="COMMENTED",commit_id=source,user=dict(id=211045687,login="llhzx2018"),
                    author_association="OWNER",submitted_at="fixture",body=app101_review_marker(meta,APP102_JOINT_EXACT_DOWNLOAD_BLOBS,"APP102"))
        with patch("native_control_review.control_metadata",return_value=dict(meta,verified_files=files)):
            self.assertEqual(metadata(Mock(return_value=[review]),APP102_REPO,source,tree)["reviewed_blobs"],APP102_JOINT_EXACT_DOWNLOAD_BLOBS)
        with patch("native_control_review.control_metadata",return_value=dict(meta,pr=475,verified_files=files)):
            with self.assertRaises(ValueError):
                metadata(Mock(return_value=[review]),APP102_REPO,source,tree)
        old=(b"jobs:\n  native: {}\n  retain: {}\n  joint-business:\n    run: |\n"
             b"      github.event.issue.number == 475\n"
             b'      event["issue"]["number"]==475\n'
             b'      "/pulls/475"\n      "/pulls/475"\n'
             b'      "fix/s01-joint-verified-ffmpeg"\n      '+APP102_JOINT_FFMPEG_BLOBS[APP102_JOINT_NATIVE].encode()+b"\n")
        new=old.replace(b"github.event.issue.number == 475",b"github.event.issue.number == 476").replace(
            b'event["issue"]["number"]==475',b'event["issue"]["number"]==476').replace(
            b'"/pulls/475"',b'"/pulls/476"').replace(b'"fix/s01-joint-verified-ffmpeg"',b'"fix/s01-joint-ffmpeg-exact-download"').replace(
            APP102_JOINT_FFMPEG_BLOBS[APP102_JOINT_NATIVE].encode(),APP102_JOINT_EXACT_DOWNLOAD_BLOBS[APP102_JOINT_NATIVE].encode())
        def checked(candidate):
            with patch("native_control_review.APP102_JOINT_FFMPEG_BLOBS",dict(APP102_JOINT_FFMPEG_BLOBS,**{APP102_FLOW:blob_id(old)})),patch(
                    "native_control_review.APP102_JOINT_EXACT_DOWNLOAD_BLOBS",dict(APP102_JOINT_EXACT_DOWNLOAD_BLOBS,**{APP102_FLOW:blob_id(candidate)})):
                return app102_joint_ffmpeg_surface(old,candidate,476)
        self.assertIn("476",checked(new)["run"])
        for bad in (new.replace(b"native: {}",b"native: {changed: true}"),new+b"\n",new.replace(b'"/pulls/476"',b'"/pulls/477"')):
            with self.assertRaises(ValueError):
                checked(bad)


class App102JointBrowserDependencyTests(unittest.TestCase):
    def test_browser_dependency_successor_no_other_workflow_change(self):
        from unittest.mock import patch,Mock
        from native_control_review import (APP102_REPO,APP102_FLOW,APP102_JOINT_NATIVE,
            APP102_JOINT_BROWSER_IDENTITY,APP102_JOINT_BROWSER_BLOBS,APP102_JOINT_BROWSER_DIFF,
            APP102_JOINT_EXACT_DOWNLOAD_BLOBS,app101_review_marker,metadata,app102_joint_ffmpeg_surface,blob_id)
        base,source,tree=APP102_JOINT_BROWSER_IDENTITY
        meta=dict(base=base,head=source,tree=tree,pr=477,paths=sorted(APP102_JOINT_BROWSER_DIFF))
        files=[dict(filename=p,status="modified",sha=b) for p,b in APP102_JOINT_BROWSER_BLOBS.items()]
        review=dict(state="COMMENTED",commit_id=source,user=dict(id=211045687,login="llhzx2018"),
                    author_association="OWNER",submitted_at="fixture",body=app101_review_marker(meta,APP102_JOINT_BROWSER_BLOBS,"APP102"))
        with patch("native_control_review.control_metadata",return_value=dict(meta,verified_files=files)):
            self.assertEqual(metadata(Mock(return_value=[review]),APP102_REPO,source,tree)["reviewed_blobs"],APP102_JOINT_BROWSER_BLOBS)
        with patch("native_control_review.control_metadata",return_value=dict(meta,pr=476,verified_files=files)):
            with self.assertRaises(ValueError):
                metadata(Mock(return_value=[review]),APP102_REPO,source,tree)
        old=(b"jobs:\n  native: {}\n  retain: {}\n  joint-business:\n    run: |\n"
             b"      github.event.issue.number == 476\n"
             b'      event["issue"]["number"]==476\n'
             b'      "/pulls/476"\n      "/pulls/476"\n'
             b'      "fix/s01-joint-ffmpeg-exact-download"\n      '+APP102_JOINT_EXACT_DOWNLOAD_BLOBS[APP102_JOINT_NATIVE].encode()+b"\n")
        new=old.replace(b"github.event.issue.number == 476",b"github.event.issue.number == 477").replace(
            b'event["issue"]["number"]==476',b'event["issue"]["number"]==477').replace(
            b'"/pulls/476"',b'"/pulls/477"').replace(b'"fix/s01-joint-ffmpeg-exact-download"',b'"fix/s01-joint-offline-browser-wheels"').replace(
            APP102_JOINT_EXACT_DOWNLOAD_BLOBS[APP102_JOINT_NATIVE].encode(),APP102_JOINT_BROWSER_BLOBS[APP102_JOINT_NATIVE].encode())
        def checked(candidate):
            with patch("native_control_review.APP102_JOINT_EXACT_DOWNLOAD_BLOBS",dict(APP102_JOINT_EXACT_DOWNLOAD_BLOBS,**{APP102_FLOW:blob_id(old)})),patch(
                    "native_control_review.APP102_JOINT_BROWSER_BLOBS",dict(APP102_JOINT_BROWSER_BLOBS,**{APP102_FLOW:blob_id(candidate)})):
                return app102_joint_ffmpeg_surface(old,candidate,477)
        self.assertIn("477",checked(new)["run"])
        for bad in (new.replace(b"native: {}",b"native: {changed: true}"),new+b"\n",new.replace(b'"/pulls/477"',b'"/pulls/478"')):
            with self.assertRaises(ValueError):
                checked(bad)


class App102JointFixtureReceiptTests(unittest.TestCase):
    def test_fixture_receipt_successor_no_other_workflow_change(self):
        from unittest.mock import patch,Mock
        from native_control_review import (APP102_REPO,APP102_FLOW,APP102_JOINT_NATIVE,
            APP102_JOINT_FIXTURE_RECEIPT_IDENTITY,APP102_JOINT_FIXTURE_RECEIPT_BLOBS,APP102_JOINT_FIXTURE_RECEIPT_DIFF,
            APP102_JOINT_BROWSER_BLOBS,app101_review_marker,metadata,app102_joint_ffmpeg_surface,blob_id)
        base,source,tree=APP102_JOINT_FIXTURE_RECEIPT_IDENTITY
        meta=dict(base=base,head=source,tree=tree,pr=478,paths=sorted(APP102_JOINT_FIXTURE_RECEIPT_DIFF))
        files=[dict(filename=p,status="modified",sha=b) for p,b in APP102_JOINT_FIXTURE_RECEIPT_BLOBS.items()]
        review=dict(state="COMMENTED",commit_id=source,user=dict(id=211045687,login="llhzx2018"),
                    author_association="OWNER",submitted_at="fixture",body=app101_review_marker(meta,APP102_JOINT_FIXTURE_RECEIPT_BLOBS,"APP102"))
        with patch("native_control_review.control_metadata",return_value=dict(meta,verified_files=files)):
            self.assertEqual(metadata(Mock(return_value=[review]),APP102_REPO,source,tree)["reviewed_blobs"],APP102_JOINT_FIXTURE_RECEIPT_BLOBS)
        with patch("native_control_review.control_metadata",return_value=dict(meta,pr=477,verified_files=files)):
            with self.assertRaises(ValueError):
                metadata(Mock(return_value=[review]),APP102_REPO,source,tree)
        old=(b"jobs:\n  native: {}\n  retain: {}\n  joint-business:\n    run: |\n"
             b"      github.event.issue.number == 477\n"
             b'      event["issue"]["number"]==477\n'
             b'      "/pulls/477"\n      "/pulls/477"\n'
             b'      "fix/s01-joint-offline-browser-wheels"\n      '+APP102_JOINT_BROWSER_BLOBS[APP102_JOINT_NATIVE].encode()+b"\n")
        new=old.replace(b"github.event.issue.number == 477",b"github.event.issue.number == 478").replace(
            b'event["issue"]["number"]==477',b'event["issue"]["number"]==478').replace(
            b'"/pulls/477"',b'"/pulls/478"').replace(b'"fix/s01-joint-offline-browser-wheels"',b'"fix/s01-joint-fixture-seed-receipt"').replace(
            APP102_JOINT_BROWSER_BLOBS[APP102_JOINT_NATIVE].encode(),APP102_JOINT_FIXTURE_RECEIPT_BLOBS[APP102_JOINT_NATIVE].encode())
        def checked(candidate):
            with patch("native_control_review.APP102_JOINT_BROWSER_BLOBS",dict(APP102_JOINT_BROWSER_BLOBS,**{APP102_FLOW:blob_id(old)})),patch(
                    "native_control_review.APP102_JOINT_FIXTURE_RECEIPT_BLOBS",dict(APP102_JOINT_FIXTURE_RECEIPT_BLOBS,**{APP102_FLOW:blob_id(candidate)})):
                return app102_joint_ffmpeg_surface(old,candidate,478)
        self.assertIn("478",checked(new)["run"])
        for bad in (new.replace(b"native: {}",b"native: {changed: true}"),new+b"\n",new.replace(b'"/pulls/478"',b'"/pulls/479"')):
            with self.assertRaises(ValueError):
                checked(bad)


class App102JointRuntimeIdentityTests(unittest.TestCase):
    def test_runtime_identity_successor_no_other_workflow_change(self):
        from unittest.mock import patch,Mock
        from native_control_review import (APP102_REPO,APP102_FLOW,APP102_JOINT_NATIVE,
            APP102_JOINT_RUNTIME_IDENTITY,APP102_JOINT_RUNTIME_BLOBS,APP102_JOINT_RUNTIME_DIFF,
            APP102_JOINT_FIXTURE_RECEIPT_BLOBS,app101_review_marker,metadata,app102_joint_ffmpeg_surface,blob_id)
        base,source,tree=APP102_JOINT_RUNTIME_IDENTITY
        meta=dict(base=base,head=source,tree=tree,pr=479,paths=sorted(APP102_JOINT_RUNTIME_DIFF))
        files=[dict(filename=p,status="modified",sha=b) for p,b in APP102_JOINT_RUNTIME_BLOBS.items()]
        review=dict(state="COMMENTED",commit_id=source,user=dict(id=211045687,login="llhzx2018"),
                    author_association="OWNER",submitted_at="fixture",body=app101_review_marker(meta,APP102_JOINT_RUNTIME_BLOBS,"APP102"))
        with patch("native_control_review.control_metadata",return_value=dict(meta,verified_files=files)):
            self.assertEqual(metadata(Mock(return_value=[review]),APP102_REPO,source,tree)["reviewed_blobs"],APP102_JOINT_RUNTIME_BLOBS)
        with patch("native_control_review.control_metadata",return_value=dict(meta,pr=478,verified_files=files)):
            with self.assertRaises(ValueError):
                metadata(Mock(return_value=[review]),APP102_REPO,source,tree)
        old=(b"jobs:\n  native: {}\n  retain: {}\n  joint-business:\n    run: |\n"
             b"      github.event.issue.number == 478\n"
             b'      event["issue"]["number"]==478\n'
             b'      "/pulls/478"\n      "/pulls/478"\n'
             b'      "fix/s01-joint-fixture-seed-receipt"\n      '+APP102_JOINT_FIXTURE_RECEIPT_BLOBS[APP102_JOINT_NATIVE].encode()+b"\n")
        new=old.replace(b"github.event.issue.number == 478",b"github.event.issue.number == 479").replace(
            b'event["issue"]["number"]==478',b'event["issue"]["number"]==479').replace(
            b'"/pulls/478"',b'"/pulls/479"').replace(b'"fix/s01-joint-fixture-seed-receipt"',b'"fix/s01-joint-runtime-identity"').replace(
            APP102_JOINT_FIXTURE_RECEIPT_BLOBS[APP102_JOINT_NATIVE].encode(),APP102_JOINT_RUNTIME_BLOBS[APP102_JOINT_NATIVE].encode())
        def checked(candidate):
            with patch("native_control_review.APP102_JOINT_FIXTURE_RECEIPT_BLOBS",dict(APP102_JOINT_FIXTURE_RECEIPT_BLOBS,**{APP102_FLOW:blob_id(old)})),patch(
                    "native_control_review.APP102_JOINT_RUNTIME_BLOBS",dict(APP102_JOINT_RUNTIME_BLOBS,**{APP102_FLOW:blob_id(candidate)})):
                return app102_joint_ffmpeg_surface(old,candidate,479)
        self.assertIn("479",checked(new)["run"])
        for bad in (new.replace(b"native: {}",b"native: {changed: true}"),new+b"\n",new.replace(b'"/pulls/479"',b'"/pulls/480"')):
            with self.assertRaises(ValueError):
                checked(bad)


class App102JointLicensedFixtureTests(unittest.TestCase):
    def test_licensed_fixture_successor_no_other_workflow_change(self):
        from unittest.mock import patch,Mock
        from native_control_review import (APP102_REPO,APP102_FLOW,APP102_JOINT_NATIVE,
            APP102_JOINT_LICENSED_IDENTITY,APP102_JOINT_LICENSED_BLOBS,APP102_JOINT_LICENSED_DIFF,
            APP102_JOINT_RUNTIME_BLOBS,app101_review_marker,metadata,app102_joint_ffmpeg_surface,blob_id)
        base,source,tree=APP102_JOINT_LICENSED_IDENTITY
        meta=dict(base=base,head=source,tree=tree,pr=480,paths=sorted(APP102_JOINT_LICENSED_DIFF))
        files=[dict(filename=p,status="modified",sha=b) for p,b in APP102_JOINT_LICENSED_BLOBS.items()]
        review=dict(state="COMMENTED",commit_id=source,user=dict(id=211045687,login="llhzx2018"),
                    author_association="OWNER",submitted_at="fixture",body=app101_review_marker(meta,APP102_JOINT_LICENSED_BLOBS,"APP102"))
        with patch("native_control_review.control_metadata",return_value=dict(meta,verified_files=files)):
            self.assertEqual(metadata(Mock(return_value=[review]),APP102_REPO,source,tree)["reviewed_blobs"],APP102_JOINT_LICENSED_BLOBS)
        with patch("native_control_review.control_metadata",return_value=dict(meta,pr=479,verified_files=files)):
            with self.assertRaises(ValueError):
                metadata(Mock(return_value=[review]),APP102_REPO,source,tree)
        old=(b"jobs:\n  native: {}\n  retain: {}\n  joint-business:\n    run: |\n"
             b"      github.event.issue.number == 479\n"
             b'      event["issue"]["number"]==479\n'
             b'      "/pulls/479"\n      "/pulls/479"\n'
             b'      "fix/s01-joint-runtime-identity"\n      '+APP102_JOINT_RUNTIME_BLOBS[APP102_JOINT_NATIVE].encode()+b"\n")
        new=old.replace(b"github.event.issue.number == 479",b"github.event.issue.number == 480").replace(
            b'event["issue"]["number"]==479',b'event["issue"]["number"]==480').replace(
            b'"/pulls/479"',b'"/pulls/480"').replace(b'"fix/s01-joint-runtime-identity"',b'"fix/s01-joint-licensed-pro-exact-member"').replace(
            APP102_JOINT_RUNTIME_BLOBS[APP102_JOINT_NATIVE].encode(),APP102_JOINT_LICENSED_BLOBS[APP102_JOINT_NATIVE].encode())
        def checked(candidate):
            with patch("native_control_review.APP102_JOINT_RUNTIME_BLOBS",dict(APP102_JOINT_RUNTIME_BLOBS,**{APP102_FLOW:blob_id(old)})),patch(
                    "native_control_review.APP102_JOINT_LICENSED_BLOBS",dict(APP102_JOINT_LICENSED_BLOBS,**{APP102_FLOW:blob_id(candidate)})):
                return app102_joint_ffmpeg_surface(old,candidate,480)
        self.assertIn("480",checked(new)["run"])
        for bad in (new.replace(b"native: {}",b"native: {changed: true}"),new+b"\n",new.replace(b'"/pulls/480"',b'"/pulls/481"')):
            with self.assertRaises(ValueError):
                checked(bad)


class App102JointIssuedIdentityTests(unittest.TestCase):
    def test_issued_identity_successor_no_other_workflow_change(self):
        from unittest.mock import patch,Mock
        from native_control_review import (APP102_REPO,APP102_FLOW,APP102_JOINT_NATIVE,
            APP102_JOINT_ISSUED_IDENTITY,APP102_JOINT_ISSUED_BLOBS,APP102_JOINT_ISSUED_DIFF,
            APP102_JOINT_LICENSED_BLOBS,app101_review_marker,metadata,app102_joint_ffmpeg_surface,blob_id)
        base,source,tree=APP102_JOINT_ISSUED_IDENTITY
        meta=dict(base=base,head=source,tree=tree,pr=481,paths=sorted(APP102_JOINT_ISSUED_DIFF))
        files=[dict(filename=p,status="modified",sha=b) for p,b in APP102_JOINT_ISSUED_BLOBS.items()]
        review=dict(state="COMMENTED",commit_id=source,user=dict(id=211045687,login="llhzx2018"),
                    author_association="OWNER",submitted_at="fixture",body=app101_review_marker(meta,APP102_JOINT_ISSUED_BLOBS,"APP102"))
        with patch("native_control_review.control_metadata",return_value=dict(meta,verified_files=files)):
            self.assertEqual(metadata(Mock(return_value=[review]),APP102_REPO,source,tree)["reviewed_blobs"],APP102_JOINT_ISSUED_BLOBS)
        with patch("native_control_review.control_metadata",return_value=dict(meta,pr=480,verified_files=files)):
            with self.assertRaises(ValueError):
                metadata(Mock(return_value=[review]),APP102_REPO,source,tree)
        old=(b"jobs:\n  native: {}\n  retain: {}\n  joint-business:\n    run: |\n"
             b"      github.event.issue.number == 480\n"
             b'      event["issue"]["number"]==480\n'
             b'      "/pulls/480"\n      "/pulls/480"\n'
             b'      "fix/s01-joint-licensed-pro-exact-member"\n      '+APP102_JOINT_LICENSED_BLOBS[APP102_JOINT_NATIVE].encode()+b"\n")
        new=old.replace(b"github.event.issue.number == 480",b"github.event.issue.number == 481").replace(
            b'event["issue"]["number"]==480',b'event["issue"]["number"]==481').replace(
            b'"/pulls/480"',b'"/pulls/481"').replace(b'"fix/s01-joint-licensed-pro-exact-member"',b'"fix/s01-joint-native-issued-identity"').replace(
            APP102_JOINT_LICENSED_BLOBS[APP102_JOINT_NATIVE].encode(),APP102_JOINT_ISSUED_BLOBS[APP102_JOINT_NATIVE].encode())
        def checked(candidate):
            with patch("native_control_review.APP102_JOINT_LICENSED_BLOBS",dict(APP102_JOINT_LICENSED_BLOBS,**{APP102_FLOW:blob_id(old)})),patch(
                    "native_control_review.APP102_JOINT_ISSUED_BLOBS",dict(APP102_JOINT_ISSUED_BLOBS,**{APP102_FLOW:blob_id(candidate)})):
                return app102_joint_ffmpeg_surface(old,candidate,481)
        self.assertIn("481",checked(new)["run"])
        for bad in (new.replace(b"native: {}",b"native: {changed: true}"),new+b"\n",new.replace(b'"/pulls/481"',b'"/pulls/482"')):
            with self.assertRaises(ValueError):
                checked(bad)


class App102JointExactInstallTests(unittest.TestCase):
    def test_exact_install_successor_no_other_workflow_change(self):
        from unittest.mock import patch,Mock
        from native_control_review import (APP102_REPO,APP102_FLOW,APP102_JOINT_NATIVE,
            APP102_JOINT_INSTALL_IDENTITY,APP102_JOINT_INSTALL_BLOBS,APP102_JOINT_INSTALL_DIFF,
            APP102_JOINT_ISSUED_BLOBS,app101_review_marker,metadata,app102_joint_ffmpeg_surface,blob_id)
        base,source,tree=APP102_JOINT_INSTALL_IDENTITY
        meta=dict(base=base,head=source,tree=tree,pr=482,paths=sorted(APP102_JOINT_INSTALL_DIFF))
        files=[dict(filename=p,status="modified",sha=b) for p,b in APP102_JOINT_INSTALL_BLOBS.items()]
        review=dict(state="COMMENTED",commit_id=source,user=dict(id=211045687,login="llhzx2018"),
                    author_association="OWNER",submitted_at="fixture",body=app101_review_marker(meta,APP102_JOINT_INSTALL_BLOBS,"APP102"))
        with patch("native_control_review.control_metadata",return_value=dict(meta,verified_files=files)):
            self.assertEqual(metadata(Mock(return_value=[review]),APP102_REPO,source,tree)["reviewed_blobs"],APP102_JOINT_INSTALL_BLOBS)
        with patch("native_control_review.control_metadata",return_value=dict(meta,pr=481,verified_files=files)):
            with self.assertRaises(ValueError):
                metadata(Mock(return_value=[review]),APP102_REPO,source,tree)
        old=(b"jobs:\n  native: {}\n  retain: {}\n  joint-business:\n    run: |\n"
             b"      github.event.issue.number == 481\n"
             b'      event["issue"]["number"]==481\n'
             b'      "/pulls/481"\n      "/pulls/481"\n'
             b'      "fix/s01-joint-native-issued-identity"\n      '+APP102_JOINT_ISSUED_BLOBS[APP102_JOINT_NATIVE].encode()+b"\n")
        new=old.replace(b"github.event.issue.number == 481",b"github.event.issue.number == 482").replace(
            b'event["issue"]["number"]==481',b'event["issue"]["number"]==482').replace(
            b'"/pulls/481"',b'"/pulls/482"').replace(b'"fix/s01-joint-native-issued-identity"',b'"fix/s01-joint-native-m3u8-exact-install"').replace(
            APP102_JOINT_ISSUED_BLOBS[APP102_JOINT_NATIVE].encode(),APP102_JOINT_INSTALL_BLOBS[APP102_JOINT_NATIVE].encode())
        def checked(candidate):
            with patch("native_control_review.APP102_JOINT_ISSUED_BLOBS",dict(APP102_JOINT_ISSUED_BLOBS,**{APP102_FLOW:blob_id(old)})),patch(
                    "native_control_review.APP102_JOINT_INSTALL_BLOBS",dict(APP102_JOINT_INSTALL_BLOBS,**{APP102_FLOW:blob_id(candidate)})):
                return app102_joint_ffmpeg_surface(old,candidate,482)
        self.assertIn("482",checked(new)["run"])
        for bad in (new.replace(b"native: {}",b"native: {changed: true}"),new+b"\n",new.replace(b'"/pulls/482"',b'"/pulls/483"')):
            with self.assertRaises(ValueError):
                checked(bad)



class App102CurrentPinMaintenanceTests(unittest.TestCase):
    def test_pin_review_preserves_the_adopted_job_set(self):
        import native_control_review as review
        old, live = b"a" * 40, b"b" * 40
        guard = b'need(rev(gov,"HEAD:CURRENT.md")=="' + old + b'","GOV_CURRENT")'
        base = (b"jobs:\n  native:\n    steps:\n      - run: |\n          " + guard
                + b"\n          " + guard + b"\n  retain: {}\n  joint-business: {}\n")
        recovery = b"  retain-recovered-originals:\n    steps:\n      - run: echo preserved\n"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            flow = root / review.APP102_FLOW
            flow.parent.mkdir(parents=True)

            def check(before, after):
                def git_bytes(work, cmd, *args):
                    if cmd == "show":
                        return before
                    if cmd == "rev-parse":
                        return live
                    self.assertEqual(cmd, "ls-tree")
                    return b"100644 blob " + live + b"\tCURRENT.md\n"

                flow.write_bytes(after)
                meta = dict(repo=review.APP102_REPO, paths=[review.APP102_FLOW],
                            reviewed_blobs={review.APP102_FLOW: review.blob_id(after)},
                            base="c" * 40, head="d" * 40)
                with patch.object(review, "syntax_blocks", return_value=[None] * 3) as syntax, \
                        patch.object(review, "s01_static") as static:
                    review.execution_review(root, root, {}, meta, git_bytes)
                    syntax.assert_called_once()
                    static.assert_called_once()

            for before in (base, base + recovery):
                check(before, before.replace(old, live))
            prior = base + recovery
            expected = prior.replace(old, live)
            for after in (base.replace(old, live), expected + recovery,
                          expected.replace(b"echo preserved", b"echo changed"),
                          expected + b"  unrelated: {}\n", expected.replace(b"retain: {}", b"retain: {if: false}")):
                with self.assertRaises(ValueError):
                    check(prior, after)
            for bad in (prior + b"  unrelated: {}\n", prior.replace(b"  retain: {}\n", b""),
                        base.replace(guard, b"true", 1) + recovery.replace(b"echo preserved", guard)):
                with self.assertRaises(ValueError):
                    check(bad, bad.replace(old, live))

    def test_current_pin_only_and_fail_closed(self):
        from native_control_review import app102_current_pin_surface, execution_scope, APP102_REPO, APP102_FLOW
        old, live, wrong = b"a"*40, b"b"*40, b"c"*40
        guard = b'need(rev(gov,"HEAD:CURRENT.md")=="' + old + b'","GOV_CURRENT")'
        before = b"  " + guard + b"\n  immutable-check\n    " + guard + b"\n"
        expected = before.replace(old, live)
        self.assertTrue(execution_scope(APP102_REPO, {APP102_FLOW}))
        self.assertFalse(execution_scope(APP102_REPO, {APP102_FLOW, "VERSION"}))
        app102_current_pin_surface(before, expected, live)
        for invalid in (before, before.replace(old, live, 1),
                        before.replace(old, wrong), expected.replace(b"immutable-check", b"pass"),
                        expected.replace(b"==", b"!="), expected + b"extra\n"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                app102_current_pin_surface(before, invalid, live)
        for invalid_base in (before.replace(old, wrong, 1), before + guard, guard):
            with self.subTest(invalid_base=invalid_base), self.assertRaises(ValueError):
                app102_current_pin_surface(invalid_base, invalid_base.replace(old, live), live)
        with self.assertRaises(ValueError):
            app102_current_pin_surface(before, expected, b"not-an-oid")

class App102OriginalRecoveryControlTests(unittest.TestCase):
    def test_exact_append_only_and_no_other_changes(self):
        import native_control_review as review
        from unittest.mock import patch
        prior = b"jobs:\n  native: {}\n  retain: {}\n  joint-business: {}\n"
        candidate = prior + b"\n  retain-recovered-originals:\n    steps: []\n"
        with patch.object(review, "APP102_RECOVERY_FLOW_BLOBS",
                          (review.blob_id(prior), review.blob_id(candidate))):
            review.app102_original_recovery_surface(prior, candidate)
            for bad in (prior, candidate+b"extra\n",
                        candidate.replace(b"native: {}", b"native: {changed: true}"),
                        candidate.replace(b"retain-recovered-originals:", b"other:")):
                with self.assertRaises(ValueError):
                    review.app102_original_recovery_surface(prior, bad)
            with self.assertRaises(ValueError):
                review.app102_original_recovery_surface(prior+b"extra\n", candidate)


if __name__ == "__main__":
    unittest.main()
