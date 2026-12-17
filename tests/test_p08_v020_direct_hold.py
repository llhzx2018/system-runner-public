"""Credential-free regressions for the exact APP06 direct-hold one-shot branch."""
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile
from io import BytesIO

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import p08_v020_direct_hold as gate
from p08_v020_hosted_batch import PACKAGES, SOURCE, TREE, REQUIRED


class DirectHoldTests(unittest.TestCase):
    def test_common_helper_pins_and_no_cms_in_direct_entry(self):
        self.assertEqual(gate.HOLD_BLOB, 'ed6f6d1577fa0714e5587cab3d3eb40da8c44e27')
        self.assertRegex(gate.PUBLISHER_BLOB, r'^[a-f0-9]{40}$')
        code = Path(gate.__file__).read_text()
        self.assertNotIn('cms -encrypt', code)
        self.assertNotIn('VF_CMS_PRIVATE_KEY', code)
        self.assertIn('hold.preflight(', code)
        self.assertIn('hold.retain(', code)

    def test_wrong_pinned_helper_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'scripts').mkdir()
            (root/'scripts/shared_private_hold.py').write_text('untrusted')
            (root/'scripts/shared_private_publisher.py').write_text('untrusted')
            with self.assertRaisesRegex(ValueError, 'DIRECT_TRUSTED_MODULE_BLOB'):
                gate.pinned_modules(root)

    def test_preflight_never_fakes_a_writer_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            spool = Path(tmp) / 'spool'; spool.mkdir(mode=0o700)
            work = spool/'work'; work.mkdir(mode=0o700)
            with patch.object(gate, 'paths', return_value=(Path(tmp), spool, None, None)), \
                 patch.object(gate, 'pinned_modules', return_value=(object(),object())), \
                 patch.object(gate, 'metadata_public', return_value=('test', '99999')), \
                 patch.object(gate, 'private_tokens', return_value=('read', 'write')), \
                 patch.object(gate, 'with_admission', side_effect=ValueError('HOLD_GIT_PUSH')):
                with self.assertRaisesRegex(ValueError, 'HOLD_GIT_PUSH'):
                    gate.preflight()
            self.assertFalse((spool/'hold-preflight.ok').exists())

    def test_preflight_marker_only_after_real_matching_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            spool = Path(tmp) / 'spool'; spool.mkdir(mode=0o700)
            (spool/'work').mkdir(mode=0o700)
            right = {'repository':gate.PRODUCT, 'ref':'refs/heads/private-hold/app06-v0.1.20',
                     'source':SOURCE,'tree':TREE,'dry_run':True,'originals_retained':False}
            with patch.object(gate, 'paths', return_value=(Path(tmp),spool,None,None)), \
                 patch.object(gate, 'pinned_modules', return_value=(object(),object())), \
                 patch.object(gate, 'metadata_public', return_value=('test','99999')), \
                 patch.object(gate, 'private_tokens', return_value=('read','write')), \
                 patch.object(gate, 'with_admission', return_value=dict(right,dry_run=False)):
                with self.assertRaisesRegex(ValueError,'DIRECT_HOLD_PREFLIGHT_RESULT'):
                    gate.preflight()
            self.assertFalse((spool/'hold-preflight.ok').exists())
            with patch.object(gate, 'paths', return_value=(Path(tmp),spool,None,None)), \
                 patch.object(gate, 'pinned_modules', return_value=(object(),object())), \
                 patch.object(gate, 'metadata_public', return_value=('test','99999')), \
                 patch.object(gate, 'private_tokens', return_value=('read','write')), \
                 patch.object(gate, 'with_admission', return_value=right):
                gate.preflight()
            self.assertEqual((spool/'hold-preflight.ok').read_bytes(),b'99999')

    def test_zip_identity_blocks_wrong_origin(self):
        def make_zip(manifest, filename):
            stream = BytesIO()
            with zipfile.ZipFile(stream, 'w') as archive:
                archive.writestr(filename, json.dumps(manifest))
            return stream.getvalue()
        body = {'project_id':'P08','repository':'llhzx2018/vf-adops',
                'target_version':'0.1.20','type':'P08_ATOMIC_CODE_ONLY_V1',
                'source_version':'0.1.19','source_sha':'a'*40,
                'source_full_manifest_sha256':gate.ISSUED_MANIFEST,
                'target_sha':SOURCE,'schema_changes':False}
        with self.assertRaisesRegex(ValueError,'DIRECT_UPDATE_CONTRACT'):
            gate.zip_manifest('VF_AdOps_V0.1.20_UPDATE.zip',
                              make_zip(body,'ATOMIC_MANIFEST.json'))
        body['source_sha']=gate.ISSUED_SOURCE
        gate.zip_manifest('VF_AdOps_V0.1.20_UPDATE.zip',
                          make_zip(body,'ATOMIC_MANIFEST.json'))
        with self.assertRaisesRegex(ValueError,'DIRECT_ZIP_INTEGRITY'):
            gate.zip_manifest('VF_AdOps_V0.1.20_UPDATE.zip',
                              make_zip(body,'../ATOMIC_MANIFEST.json'))

    def test_package_requires_same_run_preflight_acceptance_and_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            spool=Path(tmp); retained=spool/'originals'; retained.mkdir(mode=0o700)
            assets={}
            for name in PACKAGES:
                raw=name.encode()
                gate.write(retained/name,raw)
                assets[name]={'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
            package={'source':SOURCE,'tree':TREE,'version':'0.1.20',
                     'issued_full_sha256':gate.ISSUED_FULL,
                     'issued_manifest_sha256':gate.ISSUED_MANIFEST,'assets':assets}
            gate.write(retained/'package-receipt.json',json.dumps(package).encode())
            gate.write(spool/'accepted.json',json.dumps({
                'run':'99999','markers':sorted(REQUIRED),'assets':assets}).encode())
            gate.write(spool/'cleanup.ok',b'99999')
            with patch.object(gate,'zip_manifest'):
                with self.assertRaises(FileNotFoundError):
                    gate.package_members(type('P',(),{'names':lambda *_:set()})(),
                                         spool,'99999',123)
            gate.write(spool/'hold-preflight.ok',b'99999')
            class P:
                @staticmethod
                def names(*_): return set(PACKAGES)|{
                    'RELEASE_PROVENANCE.json','SHA256SUMS','RELEASE_NOTES.md'}
                @staticmethod
                def sha(raw): return hashlib.sha256(raw).hexdigest()
                @staticmethod
                def blob(raw): return 'a'*40
            with patch.object(gate,'zip_manifest'):
                originals, receipts=gate.package_members(P(),spool,'99999',123)
            self.assertEqual(set(originals),P.names())
            self.assertEqual({k:receipts[k]['sha256'] for k in PACKAGES},
                             {k:assets[k]['sha256'] for k in PACKAGES})
            self.assertEqual(json.loads(originals['RELEASE_PROVENANCE.json'])['job'],123)


if __name__ == '__main__':
    unittest.main()
