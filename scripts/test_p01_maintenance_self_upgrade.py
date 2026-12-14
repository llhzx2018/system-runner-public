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


if __name__=="__main__":unittest.main()
