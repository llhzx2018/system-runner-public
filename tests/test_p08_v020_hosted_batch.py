import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from scripts import p08_v020_hosted_batch as gate


class HostedBatchTests(unittest.TestCase):
    def context(self):
        head = 'a' * 40
        path = '.github/workflows/runner-selftest-current.yml'
        env = {'GITHUB_REPOSITORY': gate.REPO, 'GITHUB_REPOSITORY_ID': gate.REPO_ID,
               'GITHUB_ACTOR': gate.OWNER, 'GITHUB_ACTOR_ID': gate.OWNER_ID,
               'GITHUB_TRIGGERING_ACTOR': gate.OWNER, 'GITHUB_EVENT_NAME': 'pull_request',
               'GITHUB_HEAD_REF': gate.BRANCH, 'GITHUB_BASE_REF': 'main',
               'GITHUB_RUN_ATTEMPT': '1', 'GITHUB_ACTIONS': 'true',
               'GITHUB_RUN_ID': '99999', 'RUNNER_ENVIRONMENT': 'github-hosted'}
        event = {'action':'synchronize','pull_request':{'number':5082,'state':'open','draft':False,
                 'user':{'login':gate.OWNER,'id':int(gate.OWNER_ID)},
                 'head':{'ref':gate.BRANCH,'sha':head,'repo':{'id':int(gate.REPO_ID)}},
                 'base':{'ref':'main','repo':{'id':int(gate.REPO_ID)}}}}
        return head, path, env, event

    def test_exact_dispatch(self):
        head, path, env, event = self.context()
        self.assertEqual(gate.dispatch_identity(env, head=head, workflow_path=path, event=event), '99999')

    def test_dispatch_negatives(self):
        head, path, env, event = self.context()
        for key, value in [('GITHUB_ACTOR', 'foreign'), ('GITHUB_TRIGGERING_ACTOR', 'foreign'),
                           ('GITHUB_ACTOR_ID', '0'), ('GITHUB_REPOSITORY_ID', '0'),
                           ('GITHUB_HEAD_REF', 'main'), ('GITHUB_EVENT_NAME', 'issue_comment'),
                           ('GITHUB_RUN_ATTEMPT', '2'), ('GITHUB_RUN_ID', '49520393334'),
                           ('RUNNER_ENVIRONMENT', 'self-hosted')]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                gate.dispatch_identity(dict(env, **{key: value}), head=head, workflow_path=path, event=event)
        bad = json.loads(json.dumps(event))
        bad['action'] = 'ready_for_review'
        with self.assertRaisesRegex(ValueError, 'HOSTED_READY_EVENT'):
            gate.dispatch_identity(env, head=head, workflow_path=path, event=bad)
        bad = json.loads(json.dumps(event))
        bad['pull_request']['head']['sha'] = 'b' * 40
        with self.assertRaisesRegex(ValueError, 'HOSTED_READY_EVENT'):
            gate.dispatch_identity(env, head=head, workflow_path=path, event=bad)

    def make_pair(self, work):
        assets = {}
        for name in gate.PACKAGES:
            raw = name.encode()
            p = work / name
            p.write_bytes(raw)
            p.chmod(0o600)
            assets[name] = {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
        receipt = {'source': gate.SOURCE, 'tree': gate.TREE, 'version': '0.1.20', 'issued_full_sha256': gate.ISSUED_FULL, 'issued_manifest_sha256': gate.ISSUED_MANIFEST, 'assets': assets}
        p = work / 'package-receipt.json'
        p.write_text(json.dumps(receipt)); p.chmod(0o600)
        return assets

    def test_metadata_only(self):
        calls = []
        read = gate.issued_metadata_reader(lambda repo, path: calls.append((repo, path)) or {'ok': True})
        for path in gate.ISSUED_METADATA_PATHS:
            self.assertEqual(read(path), {'ok': True})
        for path, binary in [('/releases/assets/825068897', True), ('/releases/assets/825068897', False), ('', True), ('https://example.com', False)]:
            with self.subTest(path=path, binary=binary), self.assertRaises(ValueError): read(path, binary)
        self.assertEqual(set(calls), {(gate.PRODUCT, path) for path in gate.ISSUED_METADATA_PATHS})

    def test_wrong_workflow_and_duplicate_receipt(self):
        head, path, env, event = self.context()
        with self.assertRaises(ValueError): gate.dispatch_identity(env, head=head, workflow_path='other.yml', event=event)
        with self.assertRaises(ValueError): gate.unique_object([('source', 'a'), ('source', 'b')])

    def test_real_byte_ledger_and_tamper(self):
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            assets = self.make_pair(work)
            self.assertEqual(gate.package_ledger(work), assets)
            (work / gate.PACKAGES[0]).write_bytes(b'tampered')
            with self.assertRaises(ValueError): gate.package_ledger(work)

    def test_symlink_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            self.make_pair(work)
            p = work / gate.PACKAGES[0]
            p.unlink(); p.symlink_to(work / gate.PACKAGES[1])
            with self.assertRaises(OSError): gate.package_ledger(work)

    def test_qualified_receipt_and_negatives(self):
        with tempfile.TemporaryDirectory() as temp:
            assets = self.make_pair(Path(temp))
            self.assertEqual(gate.qualified_receipt('99999', assets, gate.REQUIRED, phase_ok=True, cleanup_ok=True)['status'], 'HTTP_AND_RECOVERY_PASS')
            for run, markers, phase, cleanup in [('49520393334', gate.REQUIRED, True, True), ('99999', list(gate.REQUIRED)[1:], True, True), ('99999', gate.REQUIRED, False, True), ('99999', gate.REQUIRED, True, False)]:
                with self.subTest(run=run, phase=phase, cleanup=cleanup), self.assertRaises(ValueError):
                    gate.qualified_receipt(run, assets, markers, phase_ok=phase, cleanup_ok=cleanup)


if __name__ == '__main__': unittest.main()
