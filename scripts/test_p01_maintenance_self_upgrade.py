#!/usr/bin/env python3
import importlib.util
import copy
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zipfile
from types import SimpleNamespace

P=Path(__file__).with_name("p01-maintenance-release.py")
spec=importlib.util.spec_from_file_location("p01_maintenance",P)
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
sys.path.insert(0,str(P.resolve().parents[1]))
PROOF=Path(__file__).with_name("p01-reviewed-upgrade-proof.py")
proof_spec=importlib.util.spec_from_file_location("p01_reviewed_proof",PROOF)
proof=importlib.util.module_from_spec(proof_spec)
proof_spec.loader.exec_module(proof)
H="a"*40
OLD=b"old"
NEW=b"new"
UP="app/UpdateManager.php"


def review():
    return dict(schema="p01-reviewed-updater-self-upgrade/v1",source_version="1.2.3",
                version="1.2.4",source=H,source_tree="b"*40,target_sha="c"*40,
                target_tree="d"*40,release_id=1,full=dict(id=2,bytes=100,sha256="e"*64),
                update=dict(id=3,bytes=101,sha256="f"*64),changes={UP:m.git_blob(NEW)})


def zipped(name, raw):
    out=io.BytesIO()
    with zipfile.ZipFile(out,"w") as z: z.writestr(name,raw)
    return out.getvalue()


class BuilderSafety(unittest.TestCase):
    def test_review_and_scope(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/"review.json";q=review()
            f.write_text(json.dumps(q));self.assertEqual(m.reviewed_inputs(f),q)
            for changes in ({"migrations/1.php":H},{"app/bootstrap.php":H},
                            {"app/AtomicRuntimeCache.php":H},{"app/CoreUpdates/GitHubMajorReleaseMethods.php":H},
                            {"../private/token":H},{UP:None},{UP:"bad"},{}):
                f.write_text(json.dumps(dict(q,changes=changes)))
                with self.assertRaises(SystemExit):m.reviewed_inputs(f)
            for field,value in (("source","bad"),("release_id",True),("full",dict(q["full"],bytes=True)),("target_sha",q["source"])):
                f.write_text(json.dumps(dict(q,**{field:value})))
                with self.assertRaises(SystemExit):m.reviewed_inputs(f)
            f.write_text('{"schema":"a","schema":"b"}')
            with self.assertRaises(SystemExit):m.reviewed_inputs(f)

    def test_exact_v516_bootstrap_review_profile(self):
        q=copy.deepcopy(m.P01_V516_BOOTSTRAP_REVIEW)
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/"review.json"
            f.write_text(json.dumps(q))
            self.assertEqual(m.reviewed_inputs(f),q)
            self.assertEqual(len(q["changes"]),9)
            self.assertNotIn("app/CoreUpdates/GitHubMajorReleaseMethods.php",m.SELF_UPGRADE_PATHS)
            for field,value in (
                ("source_version","2.47.515"),
                ("version","2.47.520"),
                ("source_tree","0"*40),
                ("target_sha","1"*40),
                ("target_tree","2"*40),
                ("release_id",1),
                ("full",dict(q["full"],sha256="0"*64)),
                ("update",dict(q["update"],bytes=1)),
            ):
                f.write_text(json.dumps(dict(q,**{field:value})))
                with self.assertRaises(SystemExit):
                    m.reviewed_inputs(f)
            for changes in (
                dict(q["changes"],**{"app/CoreUpdates/Unexpected.php":H}),
                {k:v for k,v in q["changes"].items() if k!="app/CoreUpdates/GitHubMajorReleaseMethods.php"},
                dict(q["changes"],**{"app/CoreUpdates/GitHubMajorReleaseMethods.php":H}),
            ):
                f.write_text(json.dumps(dict(q,changes=changes)))
                with self.assertRaises(SystemExit):
                    m.reviewed_inputs(f)

    def test_legacy_bootstrap_profile_is_bound_to_exact_draft_candidate(self):
        q=copy.deepcopy(m.P01_V516_BOOTSTRAP_REVIEW)
        request={"remote":"legacy-bootstrap","candidate_pr":1988}
        profile=proof.legacy_bootstrap_profile(request,q)
        self.assertEqual(profile["target_sha"],q["target_sha"])
        self.assertEqual(profile["v518"]["asset_id"],840603822)
        self.assertEqual(profile["active_manifest"]["target_version"],"2.47.516")
        for bad_request in (
            {"remote":"permanent","candidate_pr":1988},
            {"remote":"legacy-bootstrap","candidate_pr":1987},
        ):
            with self.assertRaisesRegex(ValueError,"LEGACY_BOOTSTRAP_SCOPE"):
                proof.legacy_bootstrap_profile(bad_request,q)
        changed=copy.deepcopy(q)
        changed["target_tree"]="f"*40
        with self.assertRaisesRegex(ValueError,"LEGACY_BOOTSTRAP_REVIEW_IDENTITY"):
            proof.legacy_bootstrap_profile(request,changed)

    def test_dynamic_bootstrap_review_only_allows_exact_three_identity_fields(self):
        q=copy.deepcopy(m.P01_V516_BOOTSTRAP_REVIEW)
        q.update(target_sha="1"*40,target_tree="2"*40,bootstrap_script_blob="3"*40)
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/"review.json";f.write_text(json.dumps(q))
            self.assertEqual(m.reviewed_inputs(f),q)
            profile=proof.legacy_bootstrap_profile(
                {"remote":"legacy-bootstrap","candidate_pr":1988,"review_comment":1},q)
            for field in ("target_sha","target_tree","bootstrap_script_blob"):
                self.assertEqual(profile[field],q[field])
            for request in (
                {"remote":"legacy-bootstrap","candidate_pr":1988},
                {"remote":"legacy-bootstrap","candidate_pr":1988,"review_comment":True},
                {"remote":"legacy-bootstrap","candidate_pr":1987,"review_comment":1},
            ):
                with self.assertRaises(ValueError):
                    proof.legacy_bootstrap_profile(request,q)
            for bad in (dict(q,bootstrap_script_blob="bad"),dict(q,version="2.47.520"),
                        dict(q,changes=dict(q["changes"],**{"app/Auth.php":H})),
                        dict(q,full=dict(q["full"],sha256="0"*64)),
                        {k:v for k,v in q.items() if k!="bootstrap_script_blob"}):
                f.write_text(json.dumps(bad))
                with self.assertRaises(SystemExit):m.reviewed_inputs(f)

    def test_dynamic_bootstrap_revision_uses_real_complete_git_diff(self):
        from unittest import mock
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            def run(*a):return subprocess.check_output(["git","-C",str(root),*a],stderr=subprocess.DEVNULL).decode().strip()
            run("init","-q");run("config","user.name","fixture");run("config","user.email","fixture@example.invalid")
            script=root/m.LEGACY_BOOTSTRAP_PATH;script.parent.mkdir()
            script.write_bytes(OLD);(root/"VERSION").write_text("2.47.519")
            run("add",".");run("commit","-qm","reviewed anchor")
            anchor=dict(m.P01_V516_BOOTSTRAP_REVIEW,target_sha=run("rev-parse","HEAD"),
                        target_tree=run("rev-parse","HEAD^{tree}"))
            script.write_bytes(NEW);run("add",".");run("commit","-qm","bootstrap only")
            q=dict(anchor,target_sha=run("rev-parse","HEAD"),target_tree=run("rev-parse","HEAD^{tree}"),
                   bootstrap_script_blob=m.git_blob(NEW))
            with mock.patch.object(m,"P01_V516_BOOTSTRAP_REVIEW",anchor),mock.patch.object(m,"LEGACY_BOOTSTRAP_ANCHOR_BLOB",m.git_blob(OLD)):
                m.verify_legacy_bootstrap_revision(root,q,True)
                with self.assertRaisesRegex(SystemExit,"inspection only"):
                    m.verify_legacy_bootstrap_revision(root,q,False)
                with self.assertRaisesRegex(SystemExit,"script blob mismatch"):
                    m.verify_legacy_bootstrap_revision(root,dict(q,bootstrap_script_blob=H),True)
                (root/"VERSION").write_text("2.47.520");run("add",".");run("commit","-qm","unapproved delta")
                extra=dict(q,target_sha=run("rev-parse","HEAD"),target_tree=run("rev-parse","HEAD^{tree}"))
                with self.assertRaisesRegex(SystemExit,"outside exact script scope"):
                    m.verify_legacy_bootstrap_revision(root,extra,True)

    def test_dynamic_bootstrap_owning_record_and_tree_cannot_be_substituted(self):
        from unittest import mock
        anchor=m.P01_V516_BOOTSTRAP_REVIEW
        q=dict(anchor,target_sha="1"*40,target_tree="2"*40,bootstrap_script_blob="3"*40)
        req={"candidate_pr":1988,"remote":"legacy-bootstrap","review_comment":17}
        repo=proof.PRODUCT
        p=proof.shared
        comment=dict(id=17,user=dict(id=p.OID,login=p.OWNER),author_association="OWNER",
                     issue_url="https://api.github.com/repos/"+repo+"/issues/1988",
                     created_at="stamp",updated_at="stamp",
                     body=("VF-APP01-LEGACY-BOOTSTRAP-REVIEW-V1 SOURCE="+q["target_sha"]+
                           " TREE="+q["target_tree"]+" BLOB="+q["bootstrap_script_blob"]))
        path=m.LEGACY_BOOTSTRAP_PATH
        before={path:("blob","100644",m.LEGACY_BOOTSTRAP_ANCHOR_BLOB,3)}
        after={path:("blob","100644",q["bootstrap_script_blob"],3)}
        comparison=dict(status="ahead",merge_base_commit={"sha":anchor["target_sha"]})
        def check(c,trees,cmp=comparison):
            with mock.patch.object(p,"get",side_effect=[c,cmp]),mock.patch.object(p,"commit_tree"),mock.patch.object(p,"tree_inventory",side_effect=trees):
                proof.verify_legacy_owning_review(None,repo,req,q)
        check(comment,[before,after])
        for bad in (dict(comment,updated_at="edited"),dict(comment,author_association="MEMBER"),
                    dict(comment,body=q["target_sha"]),
                    dict(comment,body="not approved "+comment["body"]),
                    dict(comment,body=comment["body"]+"\n"+comment["body"]),
                    dict(comment,issue_url=comment["issue_url"]+"1")):
            with self.assertRaisesRegex(ValueError,"OWNING_REVIEW_IDENTITY"):
                check(bad,[before,after])
        for bad in (dict(after,VERSION=("blob","100644",H,1)),
                    {path:("blob","120000",q["bootstrap_script_blob"],3)},
                    {path:("blob","100644",H,3)}):
            with self.assertRaisesRegex(ValueError,"EXACT_SCRIPT_DELTA"):
                check(comment,[before,bad])
        with self.assertRaisesRegex(ValueError,"ANCHOR_ANCESTRY"):
            check(comment,[before,after],dict(comparison,status="diverged"))

    def test_archive_and_digest(self):
        data=zipped("app/safe.php",b"ok")
        self.assertEqual(m.archive_files(data)["app/safe.php"],b"ok")
        for path in ("../escape","/absolute","app/.runtime.php","data/private/token",
                     "x.sqlite","a\\b","a//b","x/"):
            with self.subTest(path=path),self.assertRaises(SystemExit):
                m.archive_files(zipped(path,b"bad"))
        f=io.BytesIO()
        with zipfile.ZipFile(f,"w") as z:
            entry=zipfile.ZipInfo("link");entry.create_system=3;entry.external_attr=0o120777<<16
            z.writestr(entry,"target")
        with self.assertRaises(SystemExit):m.archive_files(f.getvalue())
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"original.zip";p.write_bytes(data);a=dict(bytes=len(data),sha256=m.sha(data))
            self.assertEqual(m.checked_archive(p,a),data)
            with self.assertRaises(SystemExit):m.checked_archive(p,dict(a,sha256="0"*64))

    def test_ordinary_refuses_new_updater_paths(self):
        for name in m.SELF_UPGRADE_PATHS | {"app/CoreUpdates/FutureTransport.php","app/AtomicRuntimeCache.php"}:
            self.assertEqual(m.ordinary_updater_changes({}, {name:NEW}),[name])
            self.assertEqual(m.ordinary_updater_changes({name:OLD},{name:NEW}),[name])
            self.assertEqual(m.ordinary_updater_changes({name:OLD},{}),[name])
        self.assertEqual(m.ordinary_updater_changes({"app/View.php":OLD},{"app/View.php":NEW}),[])

    def test_installed_delta(self):
        q=review()
        src={UP:OLD,"VERSION.txt":b"1.2.3","app/bootstrap.php":b"v1",
             "migrations/a.php":b"fixed","app/Auth.php":b"protected","release-manifest.json":b"generated"}
        dst=dict(src,**{UP:NEW,"VERSION.txt":b"1.2.4","app/bootstrap.php":b"v2","release-manifest.json":b"tracked"})
        blobs=lambda rows:{k:m.git_blob(v) for k,v in rows.items()}
        before,after=blobs(src),blobs(dst)
        m.validate_runtime_delta(q,src,dst,before,after)
        for name in ("migrations/a.php","app/Auth.php","app/AtomicRuntimeCache.php","app/CoreUpdates/Unexpected.php"):
            with self.assertRaises(SystemExit):m.validate_runtime_delta(q,src,dict(dst,**{name:b"unsafe"}),before,after)
        with self.assertRaises(SystemExit):m.validate_runtime_delta(q,src,dict(dst,**{UP:b"tampered"}),before,after)
        with self.assertRaises(SystemExit):m.validate_runtime_delta(q,dict(src,**{UP:b"tampered"}),dst,before,after)

    def test_historical_manifest_lineage_requires_all_exact_evidence(self):
        from unittest import mock
        import contextlib
        q=copy.deepcopy(m.P01_V516_BOOTSTRAP_REVIEW)
        prior="ddd9d5dd0325772e2741d7a9e498b043e964c310"
        tree="e61ab637c067a8d061d166371af94c46f4424b6b"
        ledger={"app/fixture.php":"f"*64}
        manifest=dict(source_commit=q["source"],source_tree=tree,
                      runtime_data_included=False,schema_version="schema",
                      source_version="2.47.515",version="2.47.516",
                      release_type="P01_PHP_MAJOR_BRIDGE",stage="OFFICIAL_ARTIFACT_CONTENT",
                      deployable=True,schema_change=False,schema_migrations=[],
                      bridge={"from_version":"2.47.515","bridge_version":"2.47.516",
                              "production_authorized":False},
                      runtime_files=ledger,runtime_hashed_file_count=1)
        replies=[prior.encode(),tree.encode(),prior.encode()]
        with mock.patch.object(m,"git",side_effect=replies) as git,contextlib.redirect_stdout(io.StringIO()) as out:
            m.reviewed_manifest_identity(q,True,manifest,"schema",ledger,Path("."))
            self.assertEqual(git.call_count,3)
            self.assertIn("P01_V516_HISTORICAL_MANIFEST_LINEAGE=PASS",out.getvalue())
        for key,value in (
            ("source_commit",H),("source_tree",H),("schema_version","wrong"),
            ("runtime_data_included",True),("source_version","2.47.514"),
            ("version","2.47.517"),("stage","unpublished"),("release_type","wrong"),
            ("deployable",False),("schema_change",True),("schema_migrations",["x"]),
            ("bridge",dict(manifest["bridge"],production_authorized=True)),
            ("runtime_files",{}),("runtime_hashed_file_count",2),
        ):
            with self.subTest(key=key),self.assertRaises(SystemExit):
                m.reviewed_manifest_identity(q,True,dict(manifest,**{key:value}),"schema",ledger,Path("."))
        with self.assertRaises(SystemExit):
            m.reviewed_manifest_identity(q,False,manifest,"schema",ledger,Path("."))
        with self.assertRaises(SystemExit):
            m.reviewed_manifest_identity(dict(q,target_sha=H),True,manifest,"schema",ledger,Path("."))
        for bad in ([H.encode()], [prior.encode(),H.encode()], [prior.encode(),tree.encode(),H.encode()]):
            with mock.patch.object(m,"git",side_effect=bad),self.assertRaises(SystemExit):
                m.reviewed_manifest_identity(q,True,manifest,"schema",ledger,Path("."))
        # Exact current-source tree path still requires the original identity.
        current=dict(manifest,source_tree=q["source_tree"])
        m.reviewed_manifest_identity(q,False,current,"schema",ledger,Path("."))
        with self.assertRaises(SystemExit):
            m.reviewed_manifest_identity(q,False,dict(current,source_commit=H),"schema",ledger,Path("."))

    def test_exact_legacy_inspect_projection_preserves_issued_absence_only(self):
        from unittest import mock
        import contextlib
        q=copy.deepcopy(m.P01_V516_BOOTSTRAP_REVIEW)
        pinned="d8774e60847bd87da77a6444a39353081ad5d8a4"
        names=[f"f{i:03d}" for i in range(494)]
        rel=names[74]
        before={k:H for k in names}
        before[rel]=pinned
        after=dict(before)
        original={"f001":OLD}
        candidate={"f001":OLD,rel:b"fixture-pinned","f002":NEW}
        real=m.git_blob
        with mock.patch.object(m,"git_blob",side_effect=lambda raw:pinned if raw==b"fixture-pinned" else real(raw)):
            with contextlib.redirect_stdout(io.StringIO()):
                out=m.legacy_inspect_projection(q,True,original,original,candidate,before,after)
            self.assertEqual(out,{"f001":OLD,"f002":NEW})
            self.assertIn(rel,candidate)
            self.assertNotIn(rel,original)
            self.assertIs(m.legacy_inspect_projection(q,False,original,original,candidate,before,after),candidate)
            other=dict(q,target_sha=H)
            self.assertIs(m.legacy_inspect_projection(other,True,original,original,candidate,before,after),candidate)
            for base,src,dst,old,new in (
                (dict(original,**{rel:OLD}),original,candidate,before,after),
                (original,dict(original,**{rel:OLD}),candidate,before,after),
                (original,original,dict(candidate,**{rel:b"tampered"}),before,after),
                (original,original,{k:v for k,v in candidate.items() if k!=rel},before,after),
                (original,original,candidate,dict(before,**{rel:H}),after),
                (original,original,candidate,before,dict(after,**{rel:H})),
                (original,original,candidate,dict(before,extra=H),after),
            ):
                with self.assertRaises(SystemExit):
                    m.legacy_inspect_projection(q,True,base,src,dst,old,new)
            # The unreviewed second difference remains present and the
            # original installed-delta gate still rejects it.
            with contextlib.redirect_stdout(io.StringIO()),self.assertRaisesRegex(SystemExit,"reviewed installed runtime delta mismatch"):
                m.validate_runtime_delta(q,original,out,before,after)

    def test_legacy_installed_delta_receipt_preserves_failure_and_privacy(self):
        import contextlib
        q=copy.deepcopy(m.P01_V516_BOOTSTRAP_REVIEW)
        source={"app/PrivateFixtureName.php":b"historical","FULL-PACKAGE-NOTES.txt":b"old"}
        target={"app/PrivateFixtureName.php":b"git","FULL-PACKAGE-NOTES.txt":b"new"}
        before={k:m.git_blob(v) for k,v in target.items()}
        after=dict(before)
        receipt=m.installed_delta_receipt(q,source,target,before,after)
        self.assertEqual(receipt["actual"],2)
        self.assertEqual(receipt["expected"],11)
        self.assertEqual(len(receipt["unexpected"]),2)
        self.assertEqual(len(receipt["missing"]),11)
        self.assertEqual(receipt["unexpected"][0]["path"],"FULL-PACKAGE-NOTES.txt")
        self.assertEqual(receipt["unexpected"][1]["path"],"")
        self.assertEqual(receipt["unexpected"][1]["old_relation"],"differs_git")
        self.assertFalse(receipt["unexpected"][1]["git_changed"])
        out=io.StringIO()
        with contextlib.redirect_stdout(out),self.assertRaisesRegex(SystemExit,"reviewed installed runtime delta mismatch"):
            m.validate_runtime_delta(q,source,target,before,after)
        self.assertNotIn("PrivateFixtureName",out.getvalue())
        filtered=io.StringIO()
        with contextlib.redirect_stdout(filtered):
            proof.print_installed_delta_receipt(out.getvalue().encode(),q)
        self.assertIn("P01_REVIEWED_INSTALLED_DELTA=",filtered.getvalue())
        self.assertNotIn("PrivateFixtureName",filtered.getvalue())
        bad=copy.deepcopy(receipt)
        bad["unexpected"][1]["path"]="app/PrivateFixtureName.php"
        filtered=io.StringIO()
        with contextlib.redirect_stdout(filtered):
            proof.print_installed_delta_receipt(("P01_REVIEWED_INSTALLED_DELTA="+json.dumps(bad)).encode(),q)
        self.assertEqual(filtered.getvalue(),"")

    def test_exact_git_source_and_same_version_denial(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            def run(*a):return subprocess.check_output(["git","-C",str(root),*a],stderr=subprocess.DEVNULL).decode().strip()
            run("init","-q");run("config","user.name","fixture");run("config","user.email","fixture@example.invalid")
            src=root/"src";(src/"app").mkdir(parents=True)
            (root/"VERSION").write_text("1.2.3\n");(src/"VERSION.txt").write_text("1.2.3\n")
            (src/"app/bootstrap.php").write_text("define('VF_VERSION', '1.2.3');\n");(src/UP).write_bytes(OLD)
            run("add",".");run("commit","-qm","source")
            q=review();q.update(source=run("rev-parse","HEAD"),source_tree=run("rev-parse","HEAD^{tree}"))
            (src/UP).write_bytes(NEW);run("add",".");run("commit","-qm","same-version transport")
            q.update(version="1.2.3",target_sha=run("rev-parse","HEAD"),target_tree=run("rev-parse","HEAD^{tree}"))
            args=SimpleNamespace(**{k:q[k] for k in ("version","source_version","target_sha","target_tree")},inspect_only=True)
            m.reviewed_source(args,q,src,m.collect(src));args.inspect_only=False
            with self.assertRaisesRegex(SystemExit,"distinct newer version"):m.reviewed_source(args,q,src,m.collect(src))
            (root/"VERSION").write_text("1.2.4\n");(src/"VERSION.txt").write_text("1.2.4\n")
            (src/"app/bootstrap.php").write_text("define('VF_VERSION', '1.2.4');\n")
            run("add",".");run("commit","-qm","versioned fixture")
            q.update(version="1.2.4",target_sha=run("rev-parse","HEAD"),target_tree=run("rev-parse","HEAD^{tree}"))
            args=SimpleNamespace(**{k:q[k] for k in ("version","source_version","target_sha","target_tree")},inspect_only=False)
            m.reviewed_source(args,q,src,m.collect(src));(src/"app/rogue.php").write_bytes(b"untracked")
            with self.assertRaises(SystemExit):m.reviewed_source(args,q,src,m.collect(src))


    def test_ciphertext_handoff_preserves_originals_and_denies_mutation(self):
        import base64,hashlib,tarfile
        sys.path.insert(0,str(P.resolve().parents[1]))
        from scripts import shared_private_publisher
        helper_spec=importlib.util.spec_from_file_location("p01_proof",P.with_name("p01-reviewed-upgrade-proof.py"))
        helper=importlib.util.module_from_spec(helper_spec);helper_spec.loader.exec_module(helper)
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            key=root/"test.key";cert=root/"test.pem"
            subprocess.run(["openssl","req","-x509","-newkey","rsa:3072","-nodes","-keyout",str(key),
                            "-out",str(cert),"-days","2","-subj","/CN=synthetic fixture"],check=True,capture_output=True)
            der=subprocess.check_output(["openssl","x509","-in",str(cert),"-outform","DER"])
            helper.write_recipient(base64.b64encode(der).decode(),root)
            built=root/"built";built.mkdir()
            receipt={"version":"1.2.4"}
            for kind,name,raw in (("full","VF-Start-V1.2.4-FULL.zip",b"fixture-full"),
                                  ("update","VF_Start_V1.2.4_UPDATE.zip",b"fixture-atomic")):
                (built/name).write_bytes(raw)
                receipt.update({kind+"_name":name,kind+"_bytes":len(raw),kind+"_sha256":hashlib.sha256(raw).hexdigest()})
            (built/"P01_MAINTENANCE_ARTIFACT_RECEIPT.json").write_text(json.dumps(receipt))
            proof={"receipt":receipt,"run":"synthetic"}
            extra=built/"unexpected";extra.write_bytes(b"no")
            with self.assertRaisesRegex(ValueError,"HANDOFF_ORIGINAL_INVENTORY"):
                helper.encrypt_originals(root,"1.2.4",receipt,proof)
            extra.unlink()
            full=built/receipt["full_name"];full.write_bytes(b"corrupted")
            with self.assertRaisesRegex(ValueError,"HANDOFF_TESTED_BYTES"):
                helper.encrypt_originals(root,"1.2.4",receipt,proof)
            full.write_bytes(b"fixture-full")
            helper.encrypt_originals(root,"1.2.4",receipt,proof)
            self.assertFalse((root/"originals.tar").exists())
            plain=subprocess.check_output(["openssl","cms","-decrypt","-binary","-inform","DER",
                         "-in",str(root/"originals.tar.cms"),"-recip",str(cert),"-inkey",str(key)])
            with tarfile.open(fileobj=io.BytesIO(plain),mode="r:") as z:
                self.assertEqual(set(z.getnames()),{receipt["full_name"],receipt["update_name"],
                                 "P01_MAINTENANCE_ARTIFACT_RECEIPT.json","P01_ACTUAL_MACHINE_PROOF.json"})
                self.assertEqual(z.extractfile(receipt["full_name"]).read(),b"fixture-full")
                self.assertEqual(z.extractfile(receipt["update_name"]).read(),b"fixture-atomic")


class IssuedChannelScope(unittest.TestCase):
    def test_exact_profile(self):
        q={"control":"a"*40,"gov":"b"*40,"owning":"c"*40,"candidate_pr":1988,
           "remote":"issued-channel","review":copy.deepcopy(proof.ISSUED_CHANNEL)}
        self.assertEqual(proof.issued_request(q),proof.ISSUED_CHANNEL)
        for k in q["review"]:
            bad=copy.deepcopy(q);bad["review"][k]="tampered"
            with self.assertRaises(Exception):proof.issued_request(bad)
        for bad in (dict(q,candidate_pr=1984),dict(q,remote="legacy"),
                    dict(q,recipient_der="bad"),dict(q,review_comment=1)):
            with self.assertRaises(Exception):proof.issued_request(bad)

    def test_manifest_blob_rejection(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            (root/"legacy.json").write_text("{}")
            (root/"permanent.json").write_text("{}")
            with self.assertRaises(Exception):proof.issued_manifests(root)


class V521Scope(unittest.TestCase):
    def test_exact_profile_and_whole_source_ledgers(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/"q.json";q=copy.deepcopy(m.P01_V521_REVIEW)
            f.write_text(json.dumps(q));self.assertEqual(m.reviewed_inputs(f),q)
            bad=copy.deepcopy(q);bad["changes"]["app/Platform/Barrier.php"]="a"*40
            f.write_text(json.dumps(bad))
            with self.assertRaises(SystemExit):m.reviewed_inputs(f)
        engine=Path(__file__).with_name("p01-build-release-v2.py")
        spec=importlib.util.spec_from_file_location("atomic_v521_test",engine)
        mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
        source={"VERSION.txt":b"2.47.520\n","asset.js":b"520"}
        older={"VERSION.txt":b"2.47.519\n","asset.js":b"519"}
        target={"VERSION.txt":b"2.47.521\n","asset.js":b"521"}
        profiles={"2.47.519":{k:mod.sha(v) for k,v in older.items()}}
        php=mod.build_repair(source,target,"",standalone_history=True,source_profiles=profiles)
        php=m.replace_public(php,"SOURCE_VERSION","2.47.520")
        php=m.replace_public(php,"TARGET_VERSION","2.47.521")
        php=m.replace_private(php,"SOURCE_ALTERNATES",{})
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);repair=root/"repair.php";repair.write_text(php)
            subprocess.run(["php","-l",str(repair)],check=True,capture_output=True)
            subprocess.run(["php",str(repair),"--self-test"],check=True,capture_output=True)
            for files in (source,older):
                for k,v in files.items():(root/k).write_bytes(v)
                subprocess.run(["php",str(repair),"--verify-source="+str(root)],check=True,capture_output=True)
            (root/"asset.js").write_bytes(source["asset.js"])
            self.assertNotEqual(subprocess.run(["php",str(repair),"--verify-source="+str(root)],capture_output=True).returncode,0)
        self.assertIn("session_write_close()",php)
        self.assertIn("upgrade-intent.lock",php)
        self.assertIn("globalExclusive(true)",php)


class V521IssuedChannelScope(unittest.TestCase):
    def test_exact_dual_source_review(self):
        q={"control":"a"*40,"gov":"b"*40,"owning":"c"*40,"candidate_pr":1990,
           "remote":"app01-v521-channel","review":copy.deepcopy(proof.V521_CHANNEL)}
        self.assertEqual(proof.v521_request(q),proof.V521_CHANNEL)
        self.assertEqual([r[0] for r in proof.V521_SOURCES],["2.47.519","2.47.520"])
        for key in proof.V521_CHANNEL:
            bad=copy.deepcopy(q);bad["review"][key]="0"*40
            with self.assertRaises(Exception):proof.v521_request(bad)
        for bad in (dict(q,candidate_pr=1989),dict(q,remote="app01-v520-channel"),dict(q,recipient_der="bad")):
            with self.assertRaises(Exception):proof.v521_request(bad)


class V520HistoryScope(unittest.TestCase):
    def test_lock_profile_is_exact(self):
        q={"control":"a"*40,"gov":"b"*40,"owning":"c"*40,"candidate_pr":1989,
           "remote":"app01-v520-channel","review":copy.deepcopy(proof.V520_LOCK)}
        self.assertEqual(proof.v520_request(q),proof.V520_LOCK)
        bad=copy.deepcopy(q);bad["review"]["channel_tree"]="0"*40
        with self.assertRaises(Exception):proof.v520_request(bad)
        with self.assertRaises(Exception):proof.v520_request(dict(q,recipient_der="bad"))

    def test_exact_review_no_general_ui_admission(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/"q.json"
            q=copy.deepcopy(m.P01_V520_HISTORY_REVIEW)
            f.write_text(json.dumps(q));self.assertEqual(m.reviewed_inputs(f),q)
            for key in ("target_sha","target_tree","source","source_tree","version","source_version"):
                bad=copy.deepcopy(q);bad[key]="0"*40 if "sha" in key or key in ("source","source_tree","target_tree") else "2.47.521"
                f.write_text(json.dumps(bad))
                with self.assertRaises(SystemExit):m.reviewed_inputs(f)
            bad=copy.deepcopy(q);bad["changes"]["assets/update-core.js"]="a"*40
            f.write_text(json.dumps(bad))
            with self.assertRaises(SystemExit):m.reviewed_inputs(f)

    def test_standalone_engine_opt_in_preserves_online_call(self):
        engine=Path(__file__).with_name("p01-build-release-v2.py")
        spec=importlib.util.spec_from_file_location("atomic_v520_test",engine)
        mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
        old=mod.build_repair({"VERSION.txt":b"old"},{"VERSION.txt":b"new"},"")
        new=mod.build_repair({"VERSION.txt":b"old"},{"VERSION.txt":b"new"},"",standalone_history=True)
        self.assertNotIn("recordStandaloneAtomicHistory",old)
        self.assertIn("run(string $root,bool $standaloneCli=false)",new)
        self.assertIn("VfAtomicPackage::run(substr($a,6),true)",new)
        self.assertIn("if($standaloneCli){require_once",new)
        self.assertLess(new.index("recordStandaloneAtomicHistory"),new.index("'phase'=>'commit_ready'"))



class App08IssuedChannelScope(unittest.TestCase):
    def test_exact_read_only_profile(self):
        q={"control":"a"*40,"gov":"b"*40,"owning":"c"*40,"candidate_pr":208,
           "remote":"app08-v015-channel","review":copy.deepcopy(proof.APP08_V015_CHANNEL)}
        self.assertEqual(proof.app08_request(q),proof.APP08_V015_CHANNEL)
        for key in q["review"]:
            bad=copy.deepcopy(q);bad["review"][key]="0"*40
            with self.assertRaisesRegex(ValueError,"APP08_EXACT_READ_PROFILE"):
                proof.app08_request(bad)
        for bad in (dict(q,candidate_pr=207),dict(q,remote="legacy-bootstrap"),
                    dict(q,recipient_der="bad"),dict(q,review_comment=1)):
            with self.assertRaisesRegex(ValueError,"APP08_EXACT_READ_PROFILE"):
                proof.app08_request(bad)

    def test_adjacent_issued_v016_staged_and_live_profiles(self):
        for mode in ("app08-v016-channel","app08-v016-live"):
            q={"control":"a"*40,"gov":"b"*40,"owning":"c"*40,"candidate_pr":226,
               "remote":mode,"review":copy.deepcopy(proof.APP08_V016_CHANNEL)}
            self.assertEqual(proof.app08_request(q),proof.APP08_V016_CHANNEL)
            profile=proof.app08_profile(q)
            self.assertEqual((profile["old"],profile["new"]),("0.1.5","0.1.6"))
            self.assertEqual(profile["live"],mode.endswith("-live"))
            self.assertEqual(profile["full"]["id"],883823617)
            self.assertEqual(profile["atomic"]["id"],922869630)
            for key in q["review"]:
                bad=copy.deepcopy(q);bad["review"][key]="0"*40
                with self.assertRaisesRegex(ValueError,"APP08_EXACT_READ_PROFILE"):
                    proof.app08_request(bad)
            for bad in (dict(q,candidate_pr=208),dict(q,remote="app08-v015-channel"),dict(q,recipient_der="bad")):
                with self.assertRaisesRegex(ValueError,"APP08_EXACT_READ_PROFILE"):
                    proof.app08_request(bad)

    def test_adjacent_issued_v017_staged_and_live_profiles(self):
        for mode in ("app08-v017-channel","app08-v017-live"):
            q={"control":"a"*40,"gov":"b"*40,"owning":"c"*40,"candidate_pr":276,
               "remote":mode,"review":copy.deepcopy(proof.APP08_V017_CHANNEL)}
            self.assertEqual(proof.app08_request(q),proof.APP08_V017_CHANNEL)
            profile=proof.app08_profile(q)
            self.assertEqual((profile["old"],profile["new"]),("0.1.6","0.1.7"))
            self.assertEqual(profile["live"],mode.endswith("-live"))
            self.assertEqual(profile["full"]["id"],922869368)
            self.assertEqual(profile["atomic"]["id"],953747373)
            self.assertEqual(profile["channel_pr"],1032)
            for key in q["review"]:
                bad=copy.deepcopy(q);bad["review"][key]="0"*40
                with self.assertRaisesRegex(ValueError,"APP08_EXACT_READ_PROFILE"):
                    proof.app08_request(bad)
            for bad in (dict(q,candidate_pr=269),dict(q,candidate_pr=226),dict(q,remote="app08-v016-channel"),dict(q,recipient_der="bad")):
                with self.assertRaisesRegex(ValueError,"APP08_EXACT_READ_PROFILE"):
                    proof.app08_request(bad)

    def test_only_pinned_issued_transport_and_no_bootstrap(self):
        self.assertEqual(set(proof.APP08_V014_TRANSPORT),{
            "app/Update/OfficialUpdateClient.php","app/Update/OfficialUpdateIdentity.php",
            "vendor/GitHubClient.php","vendor/RepositoryIdentity.php"})
        self.assertEqual(proof.APP08_V015_ATOMIC["id"],883823842)
        self.assertEqual(proof.APP08_V014_FULL["id"],880549020)
        source=PROOF.read_text()
        block=source.split("def app08_remote(root,req):",1)[1].split("def admit():",1)[0]
        self.assertNotIn("AtomicUpgradeService",block)
        self.assertNotIn("legacy_apply",block)
        self.assertIn("PRODUCT_APPLY=NOT_RUN",block)

class App03IssuedChannelScope(unittest.TestCase):
    def test_exact_profile(self):
        q={"control":"a"*40,"gov":"b"*40,"owning":"c"*40,"candidate_pr":83,
           "remote":"app03-v2814-channel","review":copy.deepcopy(proof.APP03_V2814_CHANNEL)}
        self.assertEqual(proof.app03_request(q),proof.APP03_V2814_CHANNEL)
        for key in q["review"]:
            bad=copy.deepcopy(q);bad["review"][key]="0"*40
            with self.assertRaisesRegex(ValueError,"APP03_EXACT_READ_PROFILE"):
                proof.app03_request(bad)
        for bad in (dict(q,candidate_pr=82),dict(q,remote="legacy-bootstrap"),dict(q,recipient_der="bad")):
            with self.assertRaisesRegex(ValueError,"APP03_EXACT_READ_PROFILE"):
                proof.app03_request(bad)

    def test_exact_unrelated_main_delta(self):
        old={"projects/P04.json":("blob","100644","a"*40,1)}
        live=dict(old)
        live[proof.APP03_OTHER_PROJECT]=("blob","100644",proof.APP03_OTHER_BLOB,1123)
        proof.app03_live_delta(old,live)
        for bad in (old,dict(live,**{"projects/P04.json":("blob","100644","b"*40,1)}),
                    dict(live,**{proof.APP03_OTHER_PROJECT:("blob","100644","c"*40,1123)})):
            with self.assertRaisesRegex(ValueError,"APP03_LIVE_UNRELATED_CHANNEL_DELTA"):
                proof.app03_live_delta(old,bad)

    def test_read_only_and_no_build(self):
        self.assertEqual(set(proof.APP03_FULLS),{"2.8.12","2.8.13","2.8.14"})
        self.assertEqual(proof.APP03_UPDATE["id"],883843069)
        block=PROOF.read_text().split("def app03_remote(root,req):",1)[1].split("def admit():",1)[0]
        self.assertIn("PRODUCT_APPLY=NOT_RUN",block)
        self.assertIn("--self-test",block)
        self.assertNotIn("legacy_apply(",block)
        self.assertNotIn("run_build(",block)

class App03LiveHttpScope(unittest.TestCase):
    def test_only_exact_activated_original(self):
        q={"control":"a"*40,"gov":"b"*40,"owning":"c"*40,"candidate_pr":83,
           "remote":"app03-v2814-live-http","review":copy.deepcopy(proof.APP03_LIVE_HTTP)}
        self.assertEqual(proof.app03_live_request(q),proof.APP03_LIVE_HTTP)
        for key in q["review"]:
            bad=copy.deepcopy(q);bad["review"][key]="0"*40
            with self.assertRaisesRegex(ValueError,"APP03_EXACT_LIVE_HTTP_PROFILE"):
                proof.app03_live_request(bad)
        for bad in (dict(q,candidate_pr=87),dict(q,remote="app03-v2814-channel"),dict(q,recipient_der="bad")):
            with self.assertRaisesRegex(ValueError,"APP03_EXACT_LIVE_HTTP_PROFILE"):
                proof.app03_live_request(bad)

class AtomicStagedClient(unittest.TestCase):
    def request(self,project="APP02"):
        return dict(control=H, gov="1"*40, owning="2"*40, remote=proof.atomic.MODE, candidate_pr=77,
                    review=dict(project=project, version="3.8.9", source="b"*40, tree="c"*40,
                                channel_base="d"*40, channel_source="e"*40, channel_tree="f"*40))

    def test_exact_read_only_route_no_extra_fields_or_checkout(self):
        a=proof.atomic
        self.assertFalse(proof.reviewed_build_required(a.MODE))
        for k in ("APP01","APP02","APP03","APP06","APP07"):
            req=self.request(k)
            self.assertEqual(a.request(req),req["review"])
            for field in req["review"]:
                bad=copy.deepcopy(req)
                del bad["review"][field]
                with self.assertRaises(ValueError):
                    a.request(bad)
        for changes in (dict(candidate_pr=True),dict(remote="legacy"),dict(recipient_der="no"),
                        dict(review=dict(req["review"],project="APP08")),
                        dict(review=dict(req["review"],channel_source="d"*40)),
                        dict(review=dict(req["review"],version="3.08.1")),
                        dict(review=dict(req["review"],command="shell"))):
            with self.assertRaises(ValueError):
                a.request(dict(req,**changes))

    def test_only_verified_members_extracted_no_build_no_untrusted_code(self):
        a=proof.atomic
        for k,(stamp,prefix) in a.LAYOUT.items():
            files={path:("fixture "+path).encode() for path in a.pins(k)}
            pins={path:proof.shared.sha(data) for path,data in files.items()}
            def archive(extra=None):
                buf=io.BytesIO()
                with zipfile.ZipFile(buf,"w") as z:
                    for path,raw in {**files,stamp:b"3.8.8","unused.php":b"untrusted",**(extra or {})}.items():
                        z.writestr(path,raw)
                return buf.getvalue()
            with mock.patch.object(a,"pins",return_value=pins):
                self.assertEqual(a.extract(archive(),k,"3.8.8"),files)
                for bad in ({stamp:b"3.8.7"},{prefix+"UpdateCore.php":b"tampered"},
                            {prefix+"updatecore.php":b"ambiguous"}):
                    with self.assertRaises(ValueError):
                        a.extract(archive(bad),k,"3.8.8")

    def test_app07_v019_reviewed_pin_scope(self):
        a=proof.atomic
        old=a.pins("APP07", "0.1.8")
        reviewed=a.pins("APP07", "0.1.9")
        self.assertEqual(set(reviewed), set(old))
        self.assertEqual(len(reviewed), 8)
        self.assertEqual({k for k in old if old[k]!=reviewed[k]}, set(a.APP07_V019_PINS))
        self.assertEqual(len(a.APP07_V019_PINS), 4)
        for version in ("0.1.7", "0.1.8", "0.1.10", "9.9.9", None):
            self.assertEqual(a.pins("APP07",version), old)
        for project in ("APP01","APP02","APP03","APP06"):
            self.assertEqual(a.pins(project,"0.1.9"), a.pins(project))
        self.assertEqual(a.pins("APP07","0.1.8"),old) # no mutation of common pins

    def test_app07_reviewed_source_must_match_before_archive_read(self):
        a=proof.atomic
        prev=dict(target_version="0.1.9",release_product_tree=H)
        fixtures={path:("reviewed "+path).encode() for path in a.pins("APP07","0.1.9")}
        pins={path:a.p.sha(raw) for path,raw in fixtures.items()}
        def read(api,repo,tree,path):
            self.assertEqual(tree,H)
            return fixtures[path].decode(),a.p.blob(fixtures[path])
        with mock.patch.object(a,"pins",return_value=pins) as selected, \
             mock.patch.object(a.p,"text_at",side_effect=read) as source:
            a.verify_reviewed_source(None,"owning", "APP07",prev)
            self.assertEqual(source.call_count,8)
            selected.assert_called_once_with("APP07","0.1.9")
            for project,version in (("APP06","0.1.9"),("APP07","0.1.8"),("APP07","0.1.10")):
                a.verify_reviewed_source(None,"owning",project,dict(prev,target_version=version))
            self.assertEqual(source.call_count,8)
            path=next(iter(fixtures))
            fixtures[path]=b"changed"
            with self.assertRaisesRegex(ValueError,"ATOMIC_CLIENT_SOURCE_PIN"):
                a.verify_reviewed_source(None,"owning","APP07",prev)
            source.side_effect=lambda api,repo,tree,path: (fixtures[path].decode(),"0"*40)
            with self.assertRaisesRegex(ValueError,"ATOMIC_CLIENT_SOURCE_PIN"):
                a.verify_reviewed_source(None,"owning","APP07",prev)

    def test_app07_archive_profile_has_no_old_pin_fallback(self):
        a=proof.atomic
        files={path:("reviewed "+path).encode() for path in a.pins("APP07","0.1.9")}
        pins={path:a.p.sha(raw) for path,raw in files.items()}
        def archive(version, replacement=None):
            buf=io.BytesIO()
            with zipfile.ZipFile(buf,"w") as z:
                for path,raw in {**files,"VERSION":version.encode(),**(replacement or {})}.items():
                    z.writestr(path,raw)
            return buf.getvalue()
        with mock.patch.object(a,"pins",return_value=pins) as selected:
            self.assertEqual(a.extract(archive("0.1.9"),"APP07","0.1.9"),files)
            selected.assert_called_once_with("APP07","0.1.9")
            for path in a.APP07_V019_PINS:
                with self.assertRaisesRegex(ValueError,"ATOMIC_CLIENT_PIN"):
                    a.extract(archive("0.1.9",{path:b"old or tampered"}),"APP07","0.1.9")
            with self.assertRaisesRegex(ValueError,"ATOMIC_CLIENT_VERSION"):
                a.extract(archive("0.1.8"),"APP07","0.1.9")

    def test_inspected_bytes_and_final_remote_drift(self):
        a=proof.atomic
        req=self.request("APP07")
        data=dict(request=req, baseline=dict(target_version="0.1.9"), facts=dict(bytes=2,sha256=proof.shared.sha(b"ab")))
        calls=[]
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            for name in ("client.json","checked-client.json"):
                (root/name).write_bytes(a.joint.canonical(data))
            folder=root/"issued-core";folder.mkdir()
            (folder/"fixture").write_bytes(b"client")
            def php(cwd,code,args,marker,credential=False):
                calls.append(credential)
                if credential:
                    (root/"update.zip").write_bytes(b"ab")
            with mock.patch.object(a.p,"ReadOnly"),mock.patch.object(a,"inputs",return_value=data) as read, \
                 mock.patch.object(a,"pins",return_value={"fixture":proof.shared.sha(b"client")}):
                (folder/"other").write_bytes(b"x")
                with self.assertRaisesRegex(ValueError,"CLIENT_PIN"):
                    a.remote(root,req,php)
                self.assertEqual(calls,[])
                (folder/"other").unlink()
                read.side_effect=[data,dict(data,drift=True)]
                with self.assertRaisesRegex(ValueError,"FINAL_DRIFT"):
                    a.remote(root,req,php)
                self.assertEqual(calls,[False,True])


class ReviewedAdmissionRouting(unittest.TestCase):
    def test_all_existing_modes_and_unknown_fail_closed(self):
        build_modes = {"none", "legacy", "permanent", "legacy-bootstrap", "issued-channel"}
        read_modes = {"app02-issued-channel", "app01-v520-channel", "app01-v521-channel",
                      "app03-v2814-channel", "app03-v2814-live-http",
                      "app08-v015-channel", "app08-v016-channel", "app08-v016-live",
                      "app08-v017-channel", "app08-v017-live"}
        self.assertEqual(set(proof.APP08_REMOTE_PROFILES),
                         {mode for mode in read_modes if mode.startswith("app08-")})
        for mode in ("app08-issued-staged","app08-issued-live"):
            self.assertIs(proof.reviewed_build_required(mode),False)
        for mode in build_modes:
            self.assertIs(proof.reviewed_build_required(mode), True)
        for mode in read_modes:
            self.assertIs(proof.reviewed_build_required(mode), False)
        for mode in (None, True, [], {}, "", "unknown", "app08-v018-channel", "legacy\nremote=none"):
            with self.assertRaisesRegex(ValueError, "REQUEST_SCOPE"):
                proof.reviewed_build_required(mode)

    def test_output_is_control_derived_not_request_supplied(self):
        from unittest import mock
        for mode, required in (("issued-channel", "yes"), ("app08-v017-live", "no"),
                               ("app03-v2814-live-http", "no"), ("legacy-bootstrap", "yes")):
            with tempfile.TemporaryDirectory() as d:
                root = Path(d)
                output = root/"output"
                with mock.patch.dict(proof.os.environ, {"GITHUB_OUTPUT": str(output)}):
                    proof.write_reviewed_admission(root, {"remote":mode}, H,
                                                   history_fpm=mode=="app03-v2814-live-http")
                self.assertEqual(json.loads((root/"request.json").read_text()), {"remote":mode})
                expected = ["source="+H, "remote="+mode, "build_required="+required]
                if mode=="app03-v2814-live-http":
                    expected.append("history_fpm=yes")
                self.assertEqual(output.read_text().splitlines(), expected)
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            with mock.patch.dict(proof.os.environ, {"GITHUB_OUTPUT": str(root/"output")}):
                for mode, source in (("unknown", H), ("legacy", "bad")):
                    with self.assertRaises(ValueError):
                        proof.write_reviewed_admission(root, {"remote":mode}, source)
                self.assertFalse((root/"request.json").exists())
                self.assertFalse((root/"output").exists())

    def test_existing_workflow_uses_one_positive_build_decision(self):
        flow=(PROOF.parents[1]/".github/workflows/p01-maintenance-release.yml").read_text()
        self.assertEqual(flow.count("if: steps.admit.outputs.build_required == 'yes'"), 2)
        self.assertIn("if: (steps.admit.outputs.remote == 'legacy-bootstrap' || steps.admit.outputs.remote == 'issued-channel')", flow)
        self.assertIn("steps.prove.outcome == 'success'", flow)

    def test_app08_receipt_binds_exact_product_and_channel(self):
        from unittest import mock
        for mode, (number, review) in proof.APP08_REMOTE_PROFILES.items():
            request={"control":H,"gov":"b"*40,"owning":"c"*40,"candidate_pr":number,
                     "remote":mode,"review":copy.deepcopy(review)}
            with tempfile.TemporaryDirectory() as d:
                root=Path(d)
                (root/"request.json").write_text(json.dumps(request))
                with mock.patch.object(proof, "stage", return_value=root):
                    self.assertEqual(proof.reviewed_phase_identity(), review)
                    request["review"]["channel_tree"]="0"*40
                    (root/"request.json").write_text(json.dumps(request))
                    with self.assertRaisesRegex(ValueError, "APP08_EXACT_READ_PROFILE"):
                        proof.reviewed_phase_identity()


class App08OrdinaryIssuedProfile(unittest.TestCase):
    def request(self,mode="app08-issued-staged"):
        return dict(control="a"*40,gov="b"*40,owning="c"*40,candidate_pr=12,remote=mode,
            review=dict(source="d"*40,tree="e"*40,integrated_source="d"*40,integrated_tree="e"*40,
                        channel_source="f"*40,channel_tree="1"*40,channel_pr=34))

    def manifest(self,old="0.1.7",new="0.1.8"):
        return dict(schema_version="1.0",project_id="VF-DOC",component_id="APP",enabled=True,
            current_version=old,target_version=new,from_versions=[old],update_type="ATOMIC",
            schema_from="schema-neutral",schema_to="schema-neutral",repository="llhzx2018/app-doc",
            release_tag="v"+new,release_id=100,asset_id=101,asset_name="vf-doc-"+new+"-atomic.zip",
            asset_bytes=12345,asset_sha256="2"*64,backup_required=True,rollback_supported=True,
            identity_mode="permanent-v1",channel_repository_id=1334867234,repository_id=1467167002,
            release_product_commit="d"*40,release_product_tree="e"*40)

    def test_stable_request_and_recovery_exclusion(self):
        for mode in ("app08-issued-staged","app08-issued-live"):
            req=self.request(mode)
            self.assertEqual(proof.app08_request(req),req["review"])
            for field,value in (("integrated_source","0"*40),("integrated_tree","0"*40),
                    ("channel_pr",True),("channel_source","../main"),("source","0"*40)):
                bad=copy.deepcopy(req);bad["review"][field]=value
                with self.assertRaisesRegex(ValueError,"APP08_REGULAR_REQUEST"):
                    proof.app08_request(bad)
            for bad in (dict(req,candidate_pr=True),dict(req,recipient_der="bad"),dict(req,review_comment=1)):
                with self.assertRaisesRegex(ValueError,"APP08_REGULAR_REQUEST"):
                    proof.app08_request(bad)
            with tempfile.TemporaryDirectory() as d:
                from unittest import mock
                root=Path(d);(root/"request.json").write_text(json.dumps(req))
                with mock.patch.object(proof,"stage",return_value=root):
                    self.assertEqual(proof.reviewed_phase_identity(),
                        {k:v for k,v in req["review"].items() if k!="channel_pr"})

    def test_manifest_identity_and_adjacent_version(self):
        m=self.manifest();repo=m["repository"]
        self.assertEqual(proof.app08_regular_manifest(json.dumps(m),repo),m)
        for field,value in (("target_version","0.1.9"),("current_version","0.1.6"),
                ("from_versions",["0.1.7","0.1.6"]),("schema_to","new"),("repository_id",1),
                ("channel_repository_id",1),("identity_mode","legacy"),("release_id",True),
                ("asset_id",False),("asset_bytes",64*1024*1024+1),("asset_sha256","bad"),
                ("backup_required",False),("rollback_supported",False),("release_tag","v0.1.9"),
                ("asset_name","other.zip"),("release_product_tree","bad")):
            with self.assertRaises(ValueError,msg=field):
                proof.app08_regular_manifest(json.dumps(dict(m,**{field:value})),repo)
        for key in ("identity_mode","asset_id","release_product_commit"):
            bad=dict(m);del bad[key]
            with self.assertRaises(ValueError):
                proof.app08_regular_manifest(json.dumps(bad),repo)

    def test_release_metadata_complete_and_bound(self):
        from unittest import mock
        m=self.manifest();repo=m["repository"];version=m["target_version"]
        rows=[]
        for n,name in enumerate(sorted(proof.shared.names("APP08",version)),200):
            rows.append(dict(name=name,id=n,state="uploaded",size=9876,digest="sha256:"+"3"*64))
        atomic=next(a for a in rows if a["name"]==m["asset_name"])
        atomic.update(id=m["asset_id"],size=m["asset_bytes"],digest="sha256:"+m["asset_sha256"])
        rel=dict(id=m["release_id"],tag_name=m["release_tag"],target_commitish=m["release_product_commit"],
                 draft=False,prerelease=False,assets=rows)
        with mock.patch.object(proof.shared,"tag_identity"),mock.patch.object(proof.shared,"commit_tree"), \
             mock.patch.object(proof.shared,"get",return_value=rel):
            full,spec=proof.app08_regular_release(None,repo,m)
            self.assertEqual(spec,dict(id=101,bytes=12345,sha256="2"*64))
            self.assertEqual(full["sha256"],"3"*64)
            for field,value in (("draft",True),("prerelease",True),("id",False),("target_commitish","0"*40),
                                ("assets",rows[:-1]),("assets",rows+[rows[0]])):
                bad=dict(rel,**{field:value})
                with mock.patch.object(proof.shared,"get",return_value=bad),self.assertRaises(ValueError):
                    proof.app08_regular_release(None,repo,m)
            for key in ("digest","size","id"):
                bad=copy.deepcopy(rel);row=next(x for x in bad["assets"] if x["name"]==m["asset_name"])
                row[key]="bad"
                with mock.patch.object(proof.shared,"get",return_value=bad),self.assertRaises(ValueError):
                    proof.app08_regular_release(None,repo,m)

    def test_regular_inputs_end_to_end_exact_manifest_and_merge(self):
        from unittest import mock
        req=self.request();q=req["review"];repo="llhzx2018/app-doc";ch="llhzx2018/system-updates"
        product_base="2"*40; product_head="3"*40; channel_base="4"*40; base_tree="5"*40; merged_channel="6"*40
        old_source="7"*40;old_tree="8"*40
        previous=self.manifest("0.1.6","0.1.7")
        previous.update(release_id=90,asset_id=91,release_product_commit=old_source,release_product_tree=old_tree)
        current=self.manifest()
        previous_raw=json.dumps(previous);current_raw=json.dumps(current)
        def entry(raw):
            return ("blob","100644",proof.build.git_blob(raw.encode()),len(raw.encode()))
        path=proof.APP08_PERMANENT_PATH
        legacy=("blob","100644",proof.APP08_LEGACY_BLOB,20)
        inventories={base_tree:{path:entry(previous_raw),"projects/VF-DOC.json":legacy},
                     q["channel_tree"]:{path:entry(current_raw),"projects/VF-DOC.json":legacy}}
        product_repo=dict(id=1467167002,full_name=repo,private=True)
        channel_repo=dict(id=1334867234,full_name=ch,private=True)
        person=dict(id=proof.shared.OWNER_ID if hasattr(proof.shared,"OWNER_ID") else 0)
        product=dict(number=12,state="closed",merged=True,merge_commit_sha=q["source"],
            user=person,merged_by=person,base=dict(ref="main",repo=product_repo),
            head=dict(sha=product_head,repo=product_repo))
        channel=dict(number=34,state="open",draft=True,user=person,
            base=dict(ref="main",sha=channel_base,repo=channel_repo),
            head=dict(sha=q["channel_source"],repo=channel_repo))
        def get(api,r,p):
            if r==repo and p=="/pulls/12":return product
            if r==ch and p=="/pulls/34":return channel
            if r==ch and p=="/git/commits/"+channel_base:return dict(sha=channel_base,tree=dict(sha=base_tree))
            raise AssertionError((r,p))
        def commit(api,r,s,tr):
            if (r,s,tr)==(repo,q["source"],q["tree"]):parents=[product_base,product_head]
            elif (r,s,tr)==(ch,q["channel_source"],q["channel_tree"]):parents=[channel_base]
            elif (r,s,tr)==(ch,merged_channel,q["channel_tree"]):parents=[channel_base,q["channel_source"]]
            else:raise AssertionError((r,s,tr))
            return dict(sha=s,tree=dict(sha=tr),parents=[dict(sha=x) for x in parents])
        def text_at(api,r,tr,p):
            if (r,tr,p)==(repo,q["tree"],"docs/authority/CURRENT.md"):return "",req["owning"]
            if (r,tr,p)==(repo,q["tree"],"VERSION"):return "0.1.8",""
            if (r,tr,p)==(repo,old_tree,"VERSION"):return "0.1.7",""
            if (r,tr,p)==(ch,base_tree,path):return previous_raw,entry(previous_raw)[2]
            if (r,tr,p)==(ch,q["channel_tree"],path):return current_raw,entry(current_raw)[2]
            raise AssertionError((r,tr,p))
        full=dict(id=92,bytes=10000,sha256="4"*64)
        atomic=dict(id=101,bytes=12345,sha256="2"*64)
        with mock.patch.multiple(proof.shared,gov_registry=mock.DEFAULT,registry_scope=mock.DEFAULT,
                scope=mock.DEFAULT,main_is=mock.DEFAULT,commit_tree=mock.DEFAULT,get=mock.DEFAULT,
                reviewed_control_pr_number=mock.DEFAULT,owner=mock.DEFAULT,tree_inventory=mock.DEFAULT,
                text_at=mock.DEFAULT) as methods, mock.patch.object(proof,"app08_regular_release") as release:
            methods["scope"].side_effect=lambda api,p:{"APP08":repo,"SYS02":ch}[p]
            methods["commit_tree"].side_effect=commit;methods["get"].side_effect=get
            methods["reviewed_control_pr_number"].side_effect=lambda api,r,s:12 if r==repo else 34
            methods["owner"].return_value=True;methods["tree_inventory"].side_effect=lambda api,r,tr:inventories[tr]
            methods["text_at"].side_effect=text_at
            release.side_effect=lambda api,r,m:(full,atomic)
            raw,profile=proof.app08_regular_inputs(None,req)
            self.assertEqual(raw,current_raw);self.assertEqual(profile["old"],"0.1.7")
            self.assertEqual(profile["full"],full);self.assertEqual(profile["atomic"],atomic)
            self.assertFalse(profile["live"]);methods["main_is"].assert_any_call(None,ch,channel_base)
            joint=copy.deepcopy(req);joint["review"]["joint"]=dict(owner_comment=1,publisher_comment=2,
                                                                    publisher_run=3,publisher_job=4)
            with mock.patch.object(proof,"app08_joint_gate",return_value={"authorization":"CONDITIONAL_ONLY"}) as gate:
                _,joint_profile=proof.app08_regular_inputs(None,joint)
                self.assertEqual(joint_profile["joint"],{"authorization":"CONDITIONAL_ONLY"})
                gate.assert_called_once_with(None,joint,entry(previous_raw)[2],current)
                gate.side_effect=ValueError("APP08_JOINT_EXPIRED")
                with self.assertRaisesRegex(ValueError,"APP08_JOINT_EXPIRED"):
                    proof.app08_regular_inputs(None,joint)
            channel.update(state="closed",draft=False,merged=True,merged_by=person,merge_commit_sha=merged_channel)
            live=dict(req,remote="app08-issued-live")
            self.assertTrue(proof.app08_regular_inputs(None,live)[1]["live"])
            methods["main_is"].assert_any_call(None,ch,merged_channel)
            inventories[q["channel_tree"]]["projects/other.json"]=legacy
            with self.assertRaisesRegex(ValueError,"APP08_REGULAR_CHANNEL_DIFF"):
                proof.app08_regular_inputs(None,live)
            del inventories[q["channel_tree"]]["projects/other.json"]
            product["head"]["sha"]="9"*40
            with self.assertRaisesRegex(ValueError,"APP08_REGULAR_PRODUCT_MERGE"):
                proof.app08_regular_inputs(None,live)
            product["head"]["sha"]=product_head
            channel["merged"]=False
            with self.assertRaisesRegex(ValueError,"APP08_REGULAR_CHANNEL_MERGE"):
                proof.app08_regular_inputs(None,live)

    def test_profile_is_private_exact_request_and_revalidated(self):
        from unittest import mock
        req=self.request();profile={"channel_blob":"1"*40}
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            with self.assertRaises(ValueError):
                proof.app08_profile(req,root)
            (root/"app08-regular-profile.json").write_text(json.dumps(dict(request=req,profile=profile)))
            self.assertEqual(proof.app08_profile(req,root),profile)
            with mock.patch.object(proof,"app08_regular_inputs",return_value=("raw",profile)):
                self.assertEqual(proof.app08_channel_inputs(None,req,profile),"raw")
                with self.assertRaisesRegex(ValueError,"APP08_REGULAR_PROFILE_DRIFT"):
                    proof.app08_channel_inputs(None,req,dict(channel_blob="2"*40))
            with self.assertRaisesRegex(ValueError,"APP08_REGULAR_PROFILE_DRIFT"):
                proof.app08_profile(self.request("app08-issued-live"),root)




class App08JointConditionalScope(unittest.TestCase):
    def fixture(self):
        req=dict(control="a"*40,gov="b"*40,owning="c"*40,candidate_pr=123,
                 remote="app08-issued-staged",review=dict(source="d"*40,tree="e"*40,
                 integrated_source="d"*40,integrated_tree="e"*40,channel_source="1"*40,
                 channel_tree="2"*40,channel_pr=456,joint=dict(owner_comment=10,
                 publisher_comment=11,publisher_run=12,publisher_job=13)))
        q=dict(action="issue",project="APP08",version="0.1.8",source="d"*40,tree="e"*40,
               hold="3"*40,hold_tree="4"*40,gov=req["gov"],owning=req["owning"],control=req["control"],
               assets=[dict(path="private-hold/"+n,blob="5"*40,bytes=100,sha256="6"*64)
                       for n in sorted(proof.shared.names("APP08","0.1.8"))],
               proofs=[dict(repo="OWNING",run=1,job=2,head="d"*40,attempt=1,step="actual proof")])
        body=proof.shared.PREFIX+json.dumps(q)
        m=dict(target_version="0.1.8",release_tag="v0.1.8",release_id=20,
               asset_name="vf-doc-0.1.8-atomic.zip",asset_id=21,asset_bytes=100,asset_sha256="6"*64,
               released_at="2026-01-01T00:20:00Z",from_versions=["0.1.7"])
        old="7"*40
        approval=dict(scopes=list(proof.JOINT_SCOPES),project="APP08",version="0.1.8",
                      publisher_request_sha256=proof.shared.sha(body.encode()),
                      predecessor_blob=old,manifest_plan_sha256=proof.joint_manifest_plan(m),
                      expires_at="2026-01-01T12:00:00Z")
        def comment(cid,repo,pr,stamp,body):
            return dict(id=cid,user=dict(id=proof.shared.OID,login=proof.shared.OWNER),
                        author_association="OWNER",created_at=stamp,updated_at=stamp,
                        issue_url="https://api.github.com/repos/"+repo+"/issues/"+str(pr),body=body)
        repo=proof.shared.profile("APP08")[0]
        owner=dict(id=proof.shared.OID,login=proof.shared.OWNER)
        assets=[dict(name=a["path"].split("/")[-1],id=30+i,state="uploaded",size=a["bytes"],
                     digest="sha256:"+a["sha256"]) for i,a in enumerate(q["assets"])]
        next(a for a in assets if a["name"]==m["asset_name"])["id"]=21
        rows={
            (repo,"/issues/comments/10"):comment(10,repo,123,"2026-01-01T00:00:00Z",proof.JOINT_PREFIX+json.dumps(approval)),
            (proof.CONTROL,"/issues/comments/11"):comment(11,proof.CONTROL,5008,"2026-01-01T00:05:00Z",body),
            (proof.CONTROL,"/actions/runs/12"):dict(id=12,repository=dict(id=proof.shared.RID),
                head_sha=q["control"],head_branch="main",path=".github/workflows/"+proof.shared.WORKFLOW,
                display_title="VF Shared Publisher comment-11",event="issue_comment",run_attempt=1,
                status="completed",conclusion="success",actor=owner,triggering_actor=owner,
                created_at="2026-01-01T00:06:00Z"),
            (proof.CONTROL,"/actions/runs/12/attempts/1/jobs?per_page=100"):dict(total_count=1,jobs=[
                dict(id=13,run_id=12,name="publish",status="completed",conclusion="success",
                     started_at="2026-01-01T00:07:00Z",completed_at="2026-01-01T00:22:00Z",
                     steps=[dict(name=n,conclusion="success",number=i) for i,n in enumerate(proof.JOINT_PUBLISHER_STEPS,1)])]),
            (repo,"/releases/tags/v0.1.8"):dict(id=20,tag_name="v0.1.8",target_commitish=q["source"],
                draft=False,prerelease=False,published_at=m["released_at"],assets=assets)}
        log=["SHARED_PUBLISHER_REMOTE_ASSET=PASS;RELEASE=20;ASSET="+str(a["id"])+
             ";BYTES="+str(a["size"])+";SHA256="+a["digest"][7:] for a in assets]
        log.extend(["SHARED_PUBLISHER_FORMAL_RELEASE=PASS;ASSETS="+str(len(assets)),
                    "SHARED_PUBLISHER_PRIVATE_CLEANUP=PASS"])
        rows[(proof.CONTROL,"/actions/jobs/13/logs")]="".join(
            "2026-01-01T00:21:00Z "+line+"\n" for line in log).encode()
        return req,old,m,rows,repo

    def invoke(self,req,old,m,rows,now="2026-01-01T01:00:00Z"):
        with mock.patch.object(proof.shared,"get",side_effect=lambda api,repo,path,**kw:rows[(repo,path)]):
            return proof.app08_joint_gate(None,req,old,m,now=proof.joint_time(now))

    def test_joint_scope_binds_two_explicit_grants_and_real_publisher(self):
        req,old,m,rows,repo=self.fixture()
        self.assertEqual(self.invoke(req,old,m,rows)["authorization"],"CONDITIONAL_ONLY")
        self.assertEqual(proof.app08_request(req),req["review"])
        with self.assertRaisesRegex(ValueError,"APP08_JOINT_REQUEST"):
            proof.app08_request(dict(req,remote="app08-issued-live"))
        with self.assertRaisesRegex(ValueError,"APP08_JOINT_EXPIRED"):
            self.invoke(req,old,m,rows,now="2026-01-01T12:00:00Z")
        for field,value in (("from_versions",["0.1.6"]),("asset_bytes",101),("asset_sha256","9"*64)):
            with self.assertRaisesRegex(ValueError,"APP08_JOINT_SCOPE"):
                self.invoke(req,old,dict(m,**{field:value}),rows)
        with self.assertRaisesRegex(ValueError,"APP08_JOINT_SCOPE"):
            self.invoke(req,"8"*40,m,rows)

    def test_no_implicit_owner_permission_and_no_future_evidence(self):
        req,old,m,rows,repo=self.fixture()
        owner_key=(repo,"/issues/comments/10"); pub_key=(proof.CONTROL,"/issues/comments/11")
        for key,field,value in ((owner_key,"updated_at","2026-01-01T00:01:00Z"),
                                (owner_key,"author_association","MEMBER"),
                                (pub_key,"issue_url","https://api.github.com/repos/"+proof.CONTROL+"/issues/1"),
                                (pub_key,"body",rows[pub_key]["body"]+" ")):
            bad=copy.deepcopy(rows);bad[key][field]=value
            with self.assertRaises(ValueError):self.invoke(req,old,m,bad)
        for change in (dict(scopes=["FORMAL_RELEASE_GO"]),dict(scopes=["CHANNEL_ACTIVATION_GO_CONDITIONAL"]),
                       dict(expires_at="2026-01-03T00:00:00Z"),dict(project="APP103")):
            bad=copy.deepcopy(rows);a=proof.shared.load(bad[owner_key]["body"][len(proof.JOINT_PREFIX):])
            a.update(change);bad[owner_key]["body"]=proof.JOINT_PREFIX+json.dumps(a)
            with self.assertRaises(ValueError):self.invoke(req,old,m,bad)
        run_key=(proof.CONTROL,"/actions/runs/12")
        for field,value in (("status","in_progress"),("conclusion","failure"),("run_attempt",2),
                            ("display_title","VF Shared Publisher comment-99"),("head_sha","0"*40)):
            bad=copy.deepcopy(rows);bad[run_key][field]=value
            with self.assertRaisesRegex(ValueError,"APP08_JOINT_PUBLISHER_RUN"):self.invoke(req,old,m,bad)
        for i in range(len(proof.JOINT_PUBLISHER_STEPS)):
            bad=copy.deepcopy(rows)
            bad[(proof.CONTROL,"/actions/runs/12/attempts/1/jobs?per_page=100")]["jobs"][0]["steps"][i]["conclusion"]="skipped"
            with self.assertRaisesRegex(ValueError,"APP08_JOINT_PUBLISHER_STEP"):self.invoke(req,old,m,bad)
        bad=copy.deepcopy(rows);bad[(repo,"/releases/tags/v0.1.8")]["assets"][0]["digest"]="sha256:"+"0"*64
        with self.assertRaises(ValueError):self.invoke(req,old,m,bad)
        # Same-tag replacement with different server-assigned ID must never
        # satisfy the historical Publisher receipt.
        bad=copy.deepcopy(rows);bad[(repo,"/releases/tags/v0.1.8")]["id"]=99
        with self.assertRaisesRegex(ValueError,"APP08_JOINT_PUBLISHER_RECEIPT"):
            self.invoke(req,old,dict(m,release_id=99),bad)
        bad=copy.deepcopy(rows);bad[(proof.CONTROL,"/actions/jobs/13/logs")]=b"2026-01-01T00:21:00Z fabricated success\n"
        with self.assertRaisesRegex(ValueError,"APP08_JOINT_PUBLISHER_RECEIPT"):
            self.invoke(req,old,m,bad)

if __name__=="__main__":unittest.main()
