"""Synthetic, credential-free focused tests for the one-off Hosted wrapper."""
import base64
import hashlib
import inspect
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile
from contextlib import redirect_stdout
from io import StringIO
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import p08_v020_hosted_execute as execute
import p08_v020_hosted_batch as gate


class HostedExecutionTests(unittest.TestCase):
    def test_missing_recipient_stops_before_private_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaisesRegex(ValueError, 'HOSTED_RECIPIENT_NOT_PROVISIONED'):
                execute.verify_recipient(root, root)

    def test_exact_pr_ci_required(self):
        head = 'a' * 40
        workflow = 'pages-security-gate.yml'
        steps = ['Check Pages reserved environment and entire workflow estate']
        data = {
            '/actions/workflows/'+workflow+'/runs?head_sha='+head+'&event=pull_request&per_page=100': {
                'total_count': 1, 'workflow_runs': [
                    {'id':1,'head_sha':head,'event':'pull_request',
                     'status':'completed','conclusion':'success','run_attempt':1,
                     'repository':{'id':int(gate.REPO_ID)}}]},
            '/actions/runs/1/attempts/1/jobs?per_page=100': {
                'total_count':1,'jobs':[{'name':'S03 Pages Security Required',
                    'conclusion':'success','run_id':1,
                    'steps':[{'name':x,'conclusion':'success'} for x in steps]}]},
        }
        execute.require_pr_ci(data.__getitem__, head)
        data['/actions/runs/1/attempts/1/jobs?per_page=100']['jobs'][0]['steps'][0]['conclusion']='skipped'
        with self.assertRaisesRegex(ValueError,'HOSTED_PR_CI_STEPS'):
            execute.require_pr_ci(data.__getitem__, head)

    def test_exact_owner_approval_record(self):
        head = {'id':7810312564,'user':{'login':gate.OWNER,'id':int(gate.OWNER_ID)},
                'author_association':'OWNER',
                'issue_url':'https://api.github.com/repos/'+gate.REPO+'/issues/5085',
                'created_at':'2026-12-17T15:07:15Z',
                'updated_at':'2026-12-17T15:07:15Z',
                'body':('APP06 v0.1.20｜OWNER 新候选一次性制品批次恢复 GO，'
                        '批准新批次恢复申请 #7810073508；git push --dry-run；非强制 fast-forward；'
                        + gate.SOURCE + ' ' + gate.TREE)}
        execute.verify_owner_recovery_go(lambda path: head)
        head['updated_at'] = '2026-12-17T13:54:00Z'
        with self.assertRaisesRegex(ValueError, 'HOSTED_OWNER_RECOVERY_GO'):
            execute.verify_owner_recovery_go(lambda path: head)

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

    def test_safe_failure_classifier_never_forwards_raw_output(self):
        result = SimpleNamespace(ok=False, private_output=(
            b'P08_V020_FAILED_PHASE=INSTALL;EXIT=1\n'
            b'secret-raw-line-must-not-escape\n'
            b'P08_V020_FAILURE_OUTPUT_SHA256=' + b'a' * 64 + b'\n'
            b'P08_V020_FAILURE_CODE=P08_V020_HTTP_SITE_LAYOUT\n'))
        stream = StringIO()
        with patch.object(execute, 'run_trusted_phase', return_value=result), redirect_stdout(stream):
            with self.assertRaisesRegex(ValueError, 'HOSTED_PHASE_FPM_HTTP'):
                execute.cmd(['/bin/false'], Path('.'), {}, 'FPM_HTTP', safe_failure=True)
        out = stream.getvalue()
        self.assertIn('P08_V020_FAILED_PHASE=INSTALL;EXIT=1', out)
        self.assertIn('P08_V020_FAILURE_CODE=P08_V020_HTTP_SITE_LAYOUT', out)
        self.assertNotIn('secret-raw-line-must-not-escape', out)

    def test_reason_copy_fails_closed_for_unpinned_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'p08_v020_http_acceptance.py'
            path.write_text('untrusted diagnostic script')
            with self.assertRaisesRegex(ValueError, 'HOSTED_HTTP_DIAGNOSTIC_ORIGIN'):
                execute.http_reason_only_copy(path)

    def test_failure_reason_allowlist_is_bounded(self):
        result = SimpleNamespace(ok=False, private_output=(
            b'P08_V020_FAILED_PHASE=AFTER_SWAP_SIGKILL;EXIT=255\n'
            b'P08_V020_FAILURE_CODE=R131_REAL_CRASH_NONPRODUCTION_ONLY\n'
            b'private credential should not appear\n'))
        stream = StringIO()
        with patch.object(execute, 'run_trusted_phase', return_value=result), redirect_stdout(stream):
            with self.assertRaisesRegex(ValueError, 'HOSTED_PHASE_FPM_HTTP'):
                execute.cmd(['/bin/false'], Path('.'), {}, 'FPM_HTTP', safe_failure=True)
        self.assertIn('P08_V020_FAILURE_CODE=R131_REAL_CRASH_NONPRODUCTION_ONLY', stream.getvalue())
        self.assertNotIn('private credential', stream.getvalue())

    def test_exact_pinned_test_copy_adds_bounded_first_browser_failure_and_runtime_readback(self):
        import ast
        old = rb"codes = re.findall(r'\b(?:P08|R25|R43|R154|R155|RECOVERY)_[A-Z0-9_]{4,120}\b', raw)"
        docker_old = b"args=['/usr/bin/docker','run','--rm','--pull=never','--name',name,"
        failure_old = b"        print('P08_V020_FAILURE_OUTPUT_SHA256=' + hashlib.sha256(p.stdout).hexdigest(), flush=True)"
        browser_old = b"    body = body.replace('P08_FINAL_R107_', 'P08_V020_HTTP_')\n    path.write_text(body)"
        src = old + b'\n' + docker_old + b'\n' + failure_old + b'\n' + browser_old + b'\n' + b'import p08_v020_bootstrap_acceptance as inputs\n'
        digest = hashlib.sha1(b'blob ' + str(len(src)).encode() + b'\0' + src).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'p08_v020_http_acceptance.py'
            path.write_bytes(src)
            with patch.dict(execute.PINS, {execute.HTTP: digest}):
                derived = execute.http_reason_only_copy(path)
            raw = derived.read_bytes()
            self.assertEqual(path.read_bytes(), src)
            self.assertIn(b"'r107-final-owner-update|r107-v020-after-retire'", raw.replace(b'(?:', b"'").replace(b')\\.', b"'"))
            self.assertIn(b"P08_V020_BROWSER_FAILURE_LINE", raw)
            self.assertIn(b'import p08_v020_bootstrap_new_batch as inputs', raw)
            self.assertIn(b"POST_WORKER_READBACK_ANCHOR", raw)
            self.assertIn(b"state.intent_status!=='SUCCEEDED'", raw)
            self.assertIn(b"runtime.version==='0.1.20'", raw)
            self.assertIn(b"runtime.install_status==='INSTALLED_LOCAL_IDENTITY'", raw)
            self.assertIn(b"intervals:[8000],timeout:60000", raw)
            self.assertIn(b"page.reload()", raw)
            self.assertIn(b"code != 'P08_V020_HTTP_WORKER_SUCCEEDED'", raw)
            # The modified generated test must compile; no unconditional test skip.
            part = raw.split(b"    body = body.replace('P08_FINAL_R107_', 'P08_V020_HTTP_')",1)[1]
            code = "def synthetic():\n" + ("    body = body.replace('P08_FINAL_R107_', 'P08_V020_HTTP_')" + part.decode()).split(
                "    path.write_text(body)",1)[0] + "    path.write_text(body)\n"
            ast.parse(code)
            self.assertNotIn('test.skip',code)

    def test_new_adapter_derivative_is_two_constant_only_and_pinned(self):
        original = (
            b'RELEASE = 467154207\n'
            b'SOURCE = "adedf9b67b76add98dee39b66879f12b245e10bd"\n'
            b'MANIFEST = "13e93fb193e263d92ca5457018d90f5741c572ea1faa92aa3da25f45041b23cf"\n'
            b'CANDIDATE = "184a835d7f14a9ace01fb3d1cfe7a8199805d3ca"\n'
            b'CANDIDATE_TREE = "56c4aa4640ba35f2d50b02ea7c4f4d7a57f5495d"\n'
        )
        digest = hashlib.sha1(b'blob ' + str(len(original)).encode()
                              + b'\\0' + original).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / 'p08_v020_bootstrap_acceptance.py'
            source.write_bytes(original)
            with patch.object(execute,'ADAPTER_BLOB',digest):
                path = execute.new_batch_adapter_copy(source)
            self.assertEqual(source.read_bytes(),original)
            change = original.replace(
                b'CANDIDATE = "184a835d7f14a9ace01fb3d1cfe7a8199805d3ca"',
                ('CANDIDATE = "' + gate.SOURCE + '"').encode()).replace(
                b'CANDIDATE_TREE = "56c4aa4640ba35f2d50b02ea7c4f4d7a57f5495d"',
                ('CANDIDATE_TREE = "' + gate.TREE + '"').encode())
            self.assertEqual(path.read_bytes(),change)
            with patch.object(execute,'ADAPTER_BLOB',digest):
                with self.assertRaisesRegex(ValueError,'HOSTED_NEW_ADAPTER_EXISTS'):
                    execute.new_batch_adapter_copy(source)
            path.unlink()
            source.write_bytes(original + b'untrusted')
            with patch.object(execute,'ADAPTER_BLOB',digest):
                with self.assertRaisesRegex(ValueError,'HOSTED_NEW_ADAPTER_ORIGIN'):
                    execute.new_batch_adapter_copy(source)

    def test_browser0_readback_guard_is_not_worker_success_alone(self):
        source = inspect.getsource(execute.http_reason_only_copy)
        self.assertIn('state.intent_status',source)
        self.assertIn('runtime.version',source)
        self.assertIn('runtime.deployment_layout',source)
        self.assertIn("body.count(worker_anchor) == 1",source)
        self.assertNotIn("timeout:180000",source)

    def test_browser_error_line_is_numeric_and_never_exposes_private_trace(self):
        result = SimpleNamespace(ok=False, private_output=(
            b'P08_V020_FAILED_PHASE=FPM_BROWSER_1;EXIT=1\n'
            b'P08_V020_FAILURE_OUTPUT_SHA256=' + b'a' * 64 + b'\n'
            b'P08_V020_BROWSER_FAILURE_LINE=42\n'
            b'private Playwright trace and credential must remain suppressed\n'))
        stream = StringIO()
        with patch.object(execute, 'run_trusted_phase', return_value=result), redirect_stdout(stream):
            with self.assertRaisesRegex(ValueError, 'HOSTED_PHASE_FPM_HTTP'):
                execute.cmd(['/bin/false'], Path('.'), {}, 'FPM_HTTP', safe_failure=True)
        self.assertIn('P08_V020_BROWSER_FAILURE_LINE=42', stream.getvalue())
        self.assertNotIn('private Playwright', stream.getvalue())

    def test_private_failure_with_no_known_code_still_stops_and_only_shows_safe_receipt(self):
        result = SimpleNamespace(ok=False, private_output=(
            b'P08_V020_PHASE_DB_START=PASS\n'
            b'P08_V020_ACCEPTANCE_BLOCKED=P08_V020_HTTP_RECOVERY_PHASE\n'
            b'private credential NEVER log this\n'))
        stream = StringIO()
        with patch.object(execute, 'run_trusted_phase', return_value=result), redirect_stdout(stream):
            with self.assertRaisesRegex(ValueError, 'HOSTED_PHASE_FPM_HTTP'):
                execute.cmd(['/bin/false'], Path('.'), {}, 'FPM_HTTP', safe_failure=True)
        self.assertIn('P08_V020_ACCEPTANCE_BLOCKED=P08_V020_HTTP_RECOVERY_PHASE', stream.getvalue())
        self.assertNotIn('private credential', stream.getvalue())

    def test_probe_and_http_share_same_pid1_safe_wrapper(self):
        source = inspect.getsource(execute.acceptance)
        self.assertEqual(source.count('reason_reader = http_reason_only_copy(http)'), 1)
        self.assertLess(source.index('reason_reader = http_reason_only_copy(http)'),
                        source.index("'FPM_PROBE'"))
        self.assertEqual(source.count("cmd(py + [reason_reader, '--root', root, '--work', work, '--issued', issued,"), 2)

    def test_first_batch_original_identity_is_frozen(self):
        self.assertEqual(execute.FIRST_BATCH_RUN, '50036989243')
        self.assertEqual(execute.FIRST_BATCH_ASSETS, {
            'VF_AdOps_V0.1.20_FULL.zip': {'bytes': 8759544, 'sha256': '4414da97f9b5191aeed259b7aceae2cceca0f07bf3c833f65b99b7af5d19d40f'},
            'VF_AdOps_V0.1.20_UPDATE.zip': {'bytes': 8723070, 'sha256': '9768382e33cf67e8423921fe187549714b51bb1b09fc29b23fef1413b3422450'},
        })


if __name__ == '__main__': unittest.main()
