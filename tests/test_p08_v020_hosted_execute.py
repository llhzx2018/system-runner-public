"""Synthetic, credential-free focused tests for the one-off Hosted wrapper."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import p08_v020_hosted_execute as execute
import p08_v020_hosted_batch as gate


class HostedExecutionTests(unittest.TestCase):
    def test_missing_recipient_stops_before_private_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaisesRegex(ValueError, 'HOSTED_RECIPIENT_NOT_PROVISIONED'):
                execute.verify_recipient(root, root)

    def test_fixed_repository_identity(self):
        row = {'id': gate.PRODUCT_ID, 'full_name': gate.PRODUCT, 'private': True, 'default_branch': 'main'}
        self.assertTrue(execute.ident(row, gate.PRODUCT, gate.PRODUCT_ID, True))
        for change in ({'id': 1}, {'private': False}, {'full_name': 'other/repo'}, {'default_branch': 'other'}):
            self.assertFalse(execute.ident(dict(row, **change), gate.PRODUCT, gate.PRODUCT_ID, True))

    def test_checkout_credential_only_environment(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / 'checkout'
            with patch.object(execute, 'git') as git, patch.object(execute.subprocess, 'run') as run:
                execute.checkout_private(folder, gate.SOURCE, 'synthetic-test-only', execute.safe_env(folder), shallow=False)
            args, kw = run.call_args
            self.assertNotIn('synthetic-test-only', ' '.join(args[0]))
            self.assertIn(gate.SOURCE, args[0])
            self.assertEqual(kw['env']['GIT_CONFIG_KEY_0'], 'http.https://github.com/.extraheader')
            self.assertEqual(base64.b64decode(kw['env']['GIT_CONFIG_VALUE_0'].split()[-1]), b'x-access-token:synthetic-test-only')
            self.assertEqual(git.call_args.args[-2:], ('--detach', gate.SOURCE))

    def make_pair(self, retained):
        retained.mkdir(mode=0o700)
        assets = {}
        for name in gate.PACKAGES:
            raw = name.encode()
            execute.write(retained / name, raw)
            assets[name] = {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
        receipt = {'source': gate.SOURCE, 'tree': gate.TREE, 'version': '0.1.20',
                   'issued_full_sha256': gate.ISSUED_FULL, 'issued_manifest_sha256': gate.ISSUED_MANIFEST,
                   'assets': assets}
        execute.write(retained / 'package-receipt.json', json.dumps(receipt).encode())
        return assets

    def test_cms_roundtrip_qualified_and_unqualified(self):
        for accepted in (False, True):
            with self.subTest(accepted=accepted), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                public = root / 'public'; public.mkdir(mode=0o700)
                (public / 'scripts').mkdir(mode=0o700)
                spool = root / 'spool'; spool.mkdir(mode=0o700)
                key = root / 'synthetic-key.pem'
                cert = root / 'synthetic-cert.pem'
                subprocess.run(['/usr/bin/openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                                '-subj', '/CN=synthetic-test-only', '-days', '1',
                                '-keyout', str(key), '-out', str(cert)], check=True, capture_output=True)
                der = subprocess.check_output(['/usr/bin/openssl', 'x509', '-in', str(cert), '-outform', 'DER'])
                (public / execute.RECIPIENT).write_text(json.dumps({'schema': 'vf.cms-recipient/v1',
                    'project': 'APP06', 'sha256': hashlib.sha256(der).hexdigest(), 'der': base64.b64encode(der).decode()}))
                execute.verify_recipient(public, spool)
                assets = self.make_pair(spool / 'originals')
                if accepted:
                    execute.write(spool / 'accepted.json', json.dumps({'run': '99999',
                        'markers': sorted(gate.REQUIRED), 'assets': assets}).encode())
                    execute.write(spool / 'cleanup.ok', b'99999')
                output = root / 'output'
                with patch.dict(os.environ, {'GITHUB_RUN_ID': '99999', 'GITHUB_OUTPUT': str(output)}):
                    execute.seal(public, spool)
                cipher = spool / 'originals.zip.cms'
                plain = root / 'decrypted.zip'
                subprocess.run(['/usr/bin/openssl', 'cms', '-decrypt', '-binary', '-inform', 'DER',
                                '-in', str(cipher), '-recip', str(cert), '-inkey', str(key),
                                '-out', str(plain)], check=True, capture_output=True)
                self.assertFalse((spool / 'originals').exists())
                self.assertFalse((spool / 'APP06-ORIGINAL-HANDOFF.zip').exists())
                with zipfile.ZipFile(plain) as archive:
                    self.assertEqual(set(archive.namelist()), set(gate.PACKAGES) | {'machine-receipt.json', 'package-receipt.json'})
                    m = json.loads(archive.read('machine-receipt.json'))
                    self.assertEqual(m['status'], 'HTTP_AND_RECOVERY_PASS' if accepted else 'BUILT_NOT_ACCEPTED')
                    for name, item in assets.items():
                        self.assertEqual(hashlib.sha256(archive.read(name)).hexdigest(), item['sha256'])
                self.assertEqual(output.read_text(), 'handoff=yes\n')


if __name__ == '__main__': unittest.main()
