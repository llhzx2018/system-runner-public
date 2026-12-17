"""One-off APP06 Hosted orchestration; existing product controls stay private.

Public code contains only execution wiring and fixed identity metadata. It does
not grant release, write to a private repository, or use an old product cache.
"""
from __future__ import annotations
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import urllib.request
import zipfile

from p08_v020_hosted_batch import (
    ADAPTER, ADAPTER_BLOB, BRANCH, CONTROL, OWNER, OWNER_ID, PACKAGES,
    PRODUCT, PRODUCT_ID, REPO, REPO_ID, REQUIRED, SOURCE, TREE, WORKFLOW,
    consume_retained_full, dispatch_identity, need, package_ledger,
    qualified_receipt, unique_object,
)
from shared_test_execution import run_trusted_phase

PUBLIC_BASE = '00e1777a8c7440c5510fc6361017f5d7ac195587'
HOLD = '5f292b7b8661c11ece9f12ef113d5cc021d954ed'
HOLD_TREE = '56583a215b4c2eb5dc87e916c4fb956516e8fc99'
HTTP = '.github/checks/p08_v020_http_acceptance.py'
FPM = '.github/checks/p08_v020_fpm.py'
PINS = {ADAPTER: ADAPTER_BLOB, HTTP: '3e5ce89c6ce199668c3242c5a25a00c8f0a92afc',
        FPM: '060277091a294dc2714d1ed2ae1124c134f53b93'}
BOOTSTRAP = 'scripts/build_v019_bootstrap.py'
BOOTSTRAP_BLOB = '17660f903f30bdecefa440d646d10fdda23bb19d'
RECIPIENT = 'scripts/p08-v020-hosted-recipient.json'
ARTIFACT = 'app06-v020-hosted-originals-encrypted'
NODE_SHA = '4f2b175a6d53a5c617a80dba2676238a0688cef28c6da4eba35c7d844e66fcfb'
COMPOSER_SHA = '04f8b003da4e3a2459056591fbfebd02b4dc3e5adeb158616b90cf55a65113ec'
FIRST_BATCH_RUN = '50036989243'
FIRST_BATCH_ASSETS = {
    'VF_AdOps_V0.1.20_FULL.zip': {'bytes': 8759544, 'sha256': '4414da97f9b5191aeed259b7aceae2cceca0f07bf3c833f65b99b7af5d19d40f'},
    'VF_AdOps_V0.1.20_UPDATE.zip': {'bytes': 8723070, 'sha256': '9768382e33cf67e8423921fe187549714b51bb1b09fc29b23fef1413b3422450'},
}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def json_get(token, repo, path):
    need(repo in (REPO, PRODUCT) and isinstance(path, str) and
         (not path or path.startswith('/')) and '://' not in path and '\\' not in path,
         'HOSTED_API_SCOPE')
    # All callers use fixed paths or already validated numeric run IDs/40-hex SHA.
    req = urllib.request.Request('https://api.github.com/repos/' + repo + path,
        headers={'Authorization': 'Bearer ' + token, 'Accept': 'application/vnd.github+json',
                 'User-Agent': 'VF-P08-hosted-fixed-control'})
    with urllib.request.build_opener(NoRedirect()).open(req, timeout=90) as response:
        need(response.status == 200, 'HOSTED_API_STATUS')
        raw = response.read(2 * 1024 * 1024 + 1)
        need(len(raw) <= 2 * 1024 * 1024, 'HOSTED_API_SIZE')
        return json.loads(raw, object_pairs_hook=unique_object)


def ident(row, repo, rid, private):
    return (row.get('id') == int(rid) and row.get('full_name') == repo and
            row.get('private') is private and row.get('default_branch') == 'main')


def actor(row):
    return row.get('login') == OWNER and row.get('id') == int(OWNER_ID)


def safe_env(home):
    return {'PATH': '/usr/local/bin:/usr/bin:/bin', 'HOME': str(home),
            'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8', 'TMPDIR': str(home),
            'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null',
            'GIT_TERMINAL_PROMPT': '0', 'PYTHONDONTWRITEBYTECODE': '1'}


def private_dir(path):
    path = Path(path)
    st = path.lstat()
    need(path.is_absolute() and path.resolve(strict=True) == path and
         stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid() and
         stat.S_IMODE(st.st_mode) == 0o700, 'HOSTED_PRIVATE_DIRECTORY')
    return path


def write(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as out:
        out.write(raw)
        out.flush()
        os.fsync(out.fileno())


def cmd(argv, cwd, env, phase, timeout=120, markers=(), safe_failure=False):
    result = run_trusted_phase(list(map(str, argv)), cwd=cwd, env=env,
                               phase=phase, timeout=timeout)
    accepted = result.ok and set(markers) <= set(result.private_output.splitlines())
    if not accepted and safe_failure:
        # Reveal only the inner harness' fixed non-secret classification markers.
        # Never forward raw stdout/stderr or arbitrary exception text.
        raw = result.private_output.decode('utf-8', errors='replace')
        allowed = re.compile(r'(?:P08_V020_FAILED_PHASE=[A-Z0-9_]+;EXIT=-?[0-9]+|P08_V020_FAILURE_OUTPUT_SHA256=[a-f0-9]{64}|P08_V020_FAILURE_CODE=(?:P08|R25|R43|R66|R131|R154|R155|ATOMIC|RECOVERY)_[A-Z0-9_]{4,120}|P08_V020_BROWSER_FAILURE_LINE=[1-9][0-9]{0,2}|P08_V020_ACCEPTANCE_BLOCKED=(?:P08_V020_[A-Z0-9_]{4,120}|[A-Z]{4,36}))')
        safe = [line for line in raw.splitlines() if allowed.fullmatch(line)]
        need(len(safe) <= 5 and len(safe) == len(set(safe)), 'HOSTED_SAFE_FAILURE_CLASSIFICATION')
        phase_marker = re.compile(r'P08_V020_PHASE_[A-Z0-9_]{3,56}=PASS')
        witnessed = [line for line in raw.splitlines() if phase_marker.fullmatch(line)]
        print('P08_HOSTED_INNER_PHASE_COUNT=' + str(len(witnessed)) + ';COMPLETE=' +
              ('YES' if result.ok else 'NO') + ';REQUIRED=' +
              str(sum(marker in result.private_output.splitlines() for marker in markers)) +
              '/' + str(len(markers)), flush=True)
        if witnessed:
            print('P08_HOSTED_LAST_VERIFIED_PHASE=' + witnessed[-1], flush=True)
        for line in safe:
            print(line, flush=True)
        print('P08_HOSTED_SAFE_FAILURE_CLASSIFICATION=PASS;PHASE=' + phase, flush=True)
    need(accepted, 'HOSTED_PHASE_' + phase)
    return result.private_output



def http_reason_only_copy(http):
    """Copy fixed harness with strict Worker/UI readback and bounded safe failure evidence."""
    raw = http.read_bytes()
    digest = hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()
    need(digest == PINS[HTTP], 'HOSTED_HTTP_DIAGNOSTIC_ORIGIN')
    old = rb"codes = re.findall(r'\b(?:P08|R25|R43|R154|R155|RECOVERY)_[A-Z0-9_]{4,120}\b', raw)"
    new = rb"codes = [code for code in re.findall(r'\b(?:P08|R25|R43|R66|R131|R154|R155|ATOMIC|RECOVERY)_[A-Z0-9_]{4,120}\b', raw) if code != 'P08_V020_HTTP_WORKER_SUCCEEDED']"
    # Docker's namespaced PID 1 is special. Keep the original real
    # SIGKILL/rollback assertions, but run the PHP CLI as a child of Docker init.
    docker_old = b"args=['/usr/bin/docker','run','--rm','--pull=never','--name',name,"
    docker_new = b"args=['/usr/bin/docker','run','--rm','--init','--pull=never','--name',name,"
    failure_old = b"        print('P08_V020_FAILURE_OUTPUT_SHA256=' + hashlib.sha256(p.stdout).hexdigest(), flush=True)"
    failure_new = failure_old + b"\n        match = re.search(r'(?:r107-final-owner-update|r107-v020-after-retire)\.spec\.ts:([1-9][0-9]{0,2}):[0-9]{1,3}', raw)\n        if match: print('P08_V020_BROWSER_FAILURE_LINE=' + match.group(1), flush=True)"
    # The original pinned HTTP harness imports the original pinned adapter.
    # Only the two candidate constants may change in this derivative.
    imported = b"import p08_v020_bootstrap_acceptance as inputs"
    new_import = b"import p08_v020_bootstrap_new_batch as inputs"
    # A completed job journal is not yet an active-release readback. The
    # installed Vue updater already polls for runtime identity before reload.
    # Mirror that exact boundary, while retaining all existing UI/history/secret
    # assertions and the original total Playwright timeout.
    browser_old = b"    body = body.replace('P08_FINAL_R107_', 'P08_V020_HTTP_')\n    path.write_text(body)"
    browser_new = b"""    body = body.replace('P08_FINAL_R107_', 'P08_V020_HTTP_')
    worker_anchor = "  console.log('P08_V020_HTTP_WORKER_SUCCEEDED=PASS')\\n  await page.reload()"
    need(body.count(worker_anchor) == 1, 'POST_WORKER_READBACK_ANCHOR')
    worker_checked = """ + b"'''" + b"""  console.log('P08_V020_HTTP_WORKER_SUCCEEDED=PASS')
  await expect.poll(async()=>{
    const ticket=await page.request.get('/app/system/update/next/status',{failOnStatusCode:false,timeout:6000})
    if(ticket.status()!==200)return 'WAIT'
    const state=await ticket.json()
    if(state.status!=='SUCCEEDED'||state.intent_status!=='SUCCEEDED'||state.target_version!=='0.1.20')return 'WAIT'
    const active=await page.request.get('/app/system/update/status',{failOnStatusCode:false,timeout:6000})
    if(active.status()!==200)return 'WAIT'
    const runtime=await active.json()
    return runtime.version==='0.1.20'&&runtime.install_status==='INSTALLED_LOCAL_IDENTITY'
      &&runtime.deployment_layout==='VERSIONED'?'PASS':'WAIT'
  },{intervals:[8000],timeout:60000,message:'successful Worker must become active trusted v020 runtime'}).toBe('PASS')
  console.log('P08_V020_HTTP_ACTIVE_RUNTIME=PASS')
  await page.reload()""" + b"'''" + b"""
    body = body.replace(worker_anchor, worker_checked, 1)
    path.write_text(body)"""
    need(raw.count(old) == 1 and raw.count(docker_old) == 1
         and raw.count(failure_old) == 1 and raw.count(browser_old) == 1
         and raw.count(imported) == 1,
         'HOSTED_HTTP_DIAGNOSTIC_SCOPE')
    diagnostic = http.with_name('p08_v020_http_reason_only.py')
    need(not diagnostic.exists() and not diagnostic.is_symlink(), 'HOSTED_HTTP_DIAGNOSTIC_EXISTS')
    write(diagnostic, raw.replace(old, new).replace(docker_old, docker_new)
          .replace(failure_old, failure_new).replace(browser_old, browser_new)
          .replace(imported, new_import))
    return diagnostic

def new_batch_adapter_copy(source):
    """Only derive candidate constants from the exact issued-input adapter."""
    raw = source.read_bytes()
    need(hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()
         == ADAPTER_BLOB, 'HOSTED_NEW_ADAPTER_ORIGIN')
    before_sha = b'CANDIDATE = "184a835d7f14a9ace01fb3d1cfe7a8199805d3ca"'
    before_tree = b'CANDIDATE_TREE = "56c4aa4640ba35f2d50b02ea7c4f4d7a57f5495d"'
    need(raw.count(before_sha) == 1 and raw.count(before_tree) == 1,
         'HOSTED_NEW_ADAPTER_SCOPE')
    derived = source.with_name('p08_v020_bootstrap_new_batch.py')
    need(not derived.exists() and not derived.is_symlink(),
         'HOSTED_NEW_ADAPTER_EXISTS')
    write(derived, raw.replace(before_sha, ('CANDIDATE = "' + SOURCE + '"').encode())
          .replace(before_tree, ('CANDIDATE_TREE = "' + TREE + '"').encode()))
    return derived


def git(folder, env, *args):
    return cmd(['/usr/bin/git', '--no-replace-objects', '-c', 'core.hooksPath=/dev/null',
                '-C', folder, *args], folder, env, 'GIT', 120).decode().strip()


def paths():
    env = os.environ
    rid = env.get('GITHUB_RUN_ID', '')
    need(re.fullmatch(r'[1-9][0-9]*', rid) is not None and os.geteuid() != 0, 'HOSTED_RUN_ID')
    public = Path(env['GITHUB_WORKSPACE']).resolve(strict=True)
    temp = Path(env['RUNNER_TEMP']).resolve(strict=True)
    need(public.is_dir() and temp.is_dir() and public != temp and not temp.is_relative_to(public),
         'HOSTED_TEMP_SCOPE')
    return public, temp / ('vf-p08-hosted-' + rid), public / 'transient-p08-source', public / 'transient-p08-control'


def verify_dispatch(public, home):
    e = os.environ
    head = git(public, safe_env(home), 'rev-parse', 'HEAD')
    rid = dispatch_identity(e, head=head, workflow_path=WORKFLOW)
    return rid, head


def recipient_bytes(public):
    # The certificate alone is public; do not put any private key in Git or logs.
    path = public / RECIPIENT
    need(path.is_file() and not path.is_symlink() and path.stat().st_size <= 8192,
         'HOSTED_RECIPIENT_NOT_PROVISIONED')
    row = json.loads(path.read_bytes(), object_pairs_hook=unique_object)
    need(set(row) == {'schema', 'project', 'sha256', 'der'} and
         row['schema'] == 'vf.cms-recipient/v1' and row['project'] == 'APP06' and
         re.fullmatch(r'[0-9a-f]{64}', row['sha256']) is not None,
         'HOSTED_RECIPIENT_SCOPE')
    der = base64.b64decode(row['der'], validate=True)
    need(0 < len(der) <= 4096 and hashlib.sha256(der).hexdigest() == row['sha256'],
         'HOSTED_RECIPIENT_BYTES')
    return der, row['sha256']


def verify_recipient(public, spool):
    der, digest = recipient_bytes(public)
    write(spool / 'recipient.der', der)
    env = safe_env(spool)
    cmd(['/usr/bin/openssl', 'x509', '-inform', 'DER', '-in', spool / 'recipient.der',
         '-out', spool / 'recipient.pem'], spool, env, 'RECIPIENT_CERT')
    cmd(['/usr/bin/openssl', 'x509', '-in', spool / 'recipient.pem', '-checkend',
         '10800', '-noout'], spool, env, 'RECIPIENT_EXPIRY')
    print('P08_HOSTED_RECIPIENT=PASS;SHA256=' + digest, flush=True)


def require_pr_ci(read, head):
    # The current job depends on successful same-run public selftest. Demand
    # only the independent exact-head Pages/security workflow here.
    rows = read('/actions/workflows/pages-security-gate.yml/runs?head_sha=' + head +
                '&event=pull_request&per_page=100')
    runs = rows.get('workflow_runs', [])
    need(rows.get('total_count') == len(runs) <= 100, 'HOSTED_PR_CI_INVENTORY')
    accepted = [r for r in runs if r.get('head_sha') == head and
                r.get('event') == 'pull_request' and r.get('status') == 'completed' and
                r.get('conclusion') == 'success' and r.get('run_attempt') == 1 and
                r.get('repository', {}).get('id') == int(REPO_ID)]
    need(len(accepted) == 1 and type(accepted[0].get('id')) is int and
         accepted[0]['id'] > 0, 'HOSTED_PR_CI_REQUIRED')
    jobs = read('/actions/runs/' + str(accepted[0]['id']) + '/attempts/1/jobs?per_page=100')
    inv = jobs.get('jobs', [])
    need(jobs.get('total_count') == len(inv) <= 100 and
         len([j for j in inv if j.get('name') == 'S03 Pages Security Required' and
              j.get('conclusion') == 'success' and
              j.get('run_id') == accepted[0]['id'] and
              'Check Pages reserved environment and entire workflow estate' in
              {st.get('name') for st in j.get('steps', []) if st.get('conclusion') == 'success'}]) == 1,
         'HOSTED_PR_CI_STEPS')
    print('P08_HOSTED_EXACT_PR_CI=PASS', flush=True)


def verify_owner_recovery_go(read):
    # This records approval; it cannot grant release/channel/Production write.
    row = read('/issues/comments/7810312564')
    body = row.get('body')
    need(row.get('id') == 7810312564 and actor(row.get('user', {})) and
         row.get('author_association') == 'OWNER' and
         row.get('issue_url') ==
         'https://api.github.com/repos/llhzx2018/system-runner-public/issues/5085' and
         row.get('created_at') == row.get('updated_at') ==
         '2026-12-17T15:07:15Z' and isinstance(body, str) and
         'OWNER 新候选一次性制品批次恢复 GO' in body and
         '批准新批次恢复申请 #7810073508' in body and SOURCE in body and TREE in body and
         'git push --dry-run' in body and '非强制 fast-forward' in body,
         'HOSTED_OWNER_RECOVERY_GO')
    print('P08_HOSTED_OWNER_RECOVERY_GO=PASS;COMMENT=7810312564', flush=True)


def preflight(public, spool, root, control):
    need(not any(os.path.lexists(p) for p in (spool, root, control)), 'HOSTED_EXISTING_WORK')
    spool.mkdir(mode=0o700)
    private_dir(spool)
    rid, head = verify_dispatch(public, spool)
    # No ephemeral CMS recipient or old handoff. First admit the exact Owner GO.
    token = os.environ.pop('VF_PUBLIC_READ', '')
    need(bool(token), 'HOSTED_PUBLIC_READ')
    read = lambda path: json_get(token, REPO, path)
    need(ident(read(''), REPO, REPO_ID, False), 'HOSTED_PUBLIC_REPO')
    need(read('/git/ref/heads/main').get('object', {}).get('sha') == PUBLIC_BASE,
         'HOSTED_PUBLIC_MAIN_DRIFT')
    pr = read('/pulls/5085')
    need(pr.get('state') == 'open' and pr.get('draft') is False and actor(pr.get('user', {})) and
         pr.get('head', {}).get('ref') == BRANCH and pr['head'].get('sha') == head and
         pr.get('base', {}).get('ref') == 'main' and
         all(pr.get(side, {}).get('repo', {}).get('id') == int(REPO_ID) for side in ('head', 'base')),
         'HOSTED_PUBLIC_PR')
    verify_owner_recovery_go(read)
    require_pr_ci(read, head)
    run = read('/actions/runs/' + rid)
    need(run.get('id') == int(rid) and run.get('head_sha') == head and
         run.get('event') == 'pull_request' and run.get('run_attempt') == 1 and
         run.get('head_branch') == BRANCH and actor(run.get('actor', {})) and
         actor(run.get('triggering_actor', {})) and run.get('path', '').split('@')[0] == WORKFLOW,
         'HOSTED_LIVE_RUN')
    # Test-only synchronize runs have a skipped private job and do not
    # consume batch admission. Any earlier non-skipped private attempt does.
    rows = read('/actions/workflows/runner-selftest-current.yml/runs?branch=' + BRANCH +
                '&event=pull_request&created=%3E%3D2026-12-17T15%3A07%3A15Z&per_page=100')
    runs = rows.get('workflow_runs', [])
    need(rows.get('total_count') == len(runs) <= 100, 'HOSTED_RECOVERY_RUN_INVENTORY')
    current = [r for r in runs if r.get('id') == int(rid) and
               r.get('head_sha') == head and r.get('run_attempt') == 1 and
               r.get('status') in ('queued', 'in_progress')]
    need(len(current) == 1, 'HOSTED_RECOVERY_CURRENT_RUN')
    for previous in runs:
        other = previous.get('id')
        if other == int(rid):
            continue
        need(type(other) is int and other > 0 and
             previous.get('event') == 'pull_request', 'HOSTED_RECOVERY_RUN_SCOPE')
        previous_jobs = read('/actions/runs/' + str(other) + '/attempts/1/jobs?per_page=100')
        inventory = previous_jobs.get('jobs', [])
        need(previous_jobs.get('total_count') == len(inventory) <= 100,
             'HOSTED_RECOVERY_PRIOR_JOBS')
        consumed = [j for j in inventory
                    if j.get('name') == 'P08 independent Hosted acceptance' and
                    any(st.get('name') == 'Preflight exact APP06 private Hold write scope and real push dry-run' and
                        st.get('conclusion') != 'skipped' for st in j.get('steps', []))]
        need(not consumed, 'HOSTED_RECOVERY_ALREADY_ATTEMPTED')
    work = spool / 'work'
    work.mkdir(mode=0o700)
    print('P08_HOSTED_READY_EVENT=PASS;RUN=' + rid, flush=True)


def exact_checkout(folder, expected, env):
    need(folder.is_dir() and not folder.is_symlink() and folder.resolve() == folder,
         'HOSTED_CHECKOUT_DIRECTORY')
    need(git(folder, env, 'rev-parse', 'HEAD') == expected and
         not git(folder, env, 'status', '--porcelain') and
         git(folder, env, 'remote', 'get-url', 'origin').removesuffix('.git') ==
         'https://github.com/' + PRODUCT, 'HOSTED_CHECKOUT_IDENTITY')
    config = git(folder, env, 'config', '--local', '--list').lower()
    need('extraheader' not in config and 'credential.helper' not in config,
         'HOSTED_PERSISTED_AUTH')


def checkout_private(folder, sha, token, env, *, shallow):
    need(not os.path.lexists(folder) and re.fullmatch(r'[0-9a-f]{40}', sha) is not None,
         'HOSTED_CHECKOUT_SCOPE')
    folder.mkdir(mode=0o700)
    git(folder, env, 'init', '--quiet')
    git(folder, env, 'remote', 'add', 'origin', 'https://github.com/' + PRODUCT + '.git')
    auth = base64.b64encode(('x-access-token:' + token).encode()).decode()
    scoped = dict(env, GIT_CONFIG_COUNT='1',
                  GIT_CONFIG_KEY_0='http.https://github.com/.extraheader',
                  GIT_CONFIG_VALUE_0='AUTHORIZATION: basic ' + auth)
    # No token in git config, argv, remote URL or output. All Git output stays private.
    args = ['/usr/bin/git', '--no-replace-objects', '-c', 'core.hooksPath=/dev/null',
            '-c', 'protocol.file.allow=never', '-c', 'protocol.ext.allow=never',
            '-C', str(folder), 'fetch', '--no-tags']
    if shallow:
        args += ['--depth=1']
    subprocess.run(args + ['origin', sha], env=scoped, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=300)
    del scoped, auth
    git(folder, env, 'checkout', '--quiet', '--detach', sha)


def input_phase(public, spool, root, control):
    private_dir(spool)
    work = private_dir(spool / 'work')
    env = safe_env(work)
    token = os.environ.pop('VF_PRIVATE_READ_TOKEN', '')
    need(bool(token), 'HOSTED_PRIVATE_READ')
    read = lambda repo, path: json_get(token, repo, path)
    need(ident(read(PRODUCT, ''), PRODUCT, PRODUCT_ID, True), 'HOSTED_PRODUCT_REPO')
    pr = read(PRODUCT, '/pulls/268')
    need(pr.get('state') == 'open' and actor(pr.get('user', {})) and
         pr.get('head', {}).get('sha') == SOURCE and pr.get('base', {}).get('ref') == 'main' and
         all(pr.get(side, {}).get('repo', {}).get('id') == PRODUCT_ID for side in ('head', 'base')),
         'HOSTED_PRODUCT_PR')
    need(read(PRODUCT, '/git/ref/heads/main').get('object', {}).get('sha') == CONTROL,
         'HOSTED_PRODUCT_MAIN_DRIFT')
    need(read(PRODUCT, '/git/commits/' + SOURCE).get('tree', {}).get('sha') == TREE,
         'HOSTED_PRODUCT_TREE')
    need(read(PRODUCT, '/git/ref/heads/private-hold/app06-v0.1.20').get('object', {}).get('sha') == SOURCE,
         'HOSTED_HOLD_RESERVATION')
    historical = read(PRODUCT, '/git/commits/' + HOLD)
    need(historical.get('sha') == HOLD and historical.get('tree', {}).get('sha') == HOLD_TREE,
         'HOSTED_ISSUED_HOLD')
    checkout_private(root, SOURCE, token, env, shallow=False)
    checkout_private(control, CONTROL, token, env, shallow=True)
    exact_checkout(root, SOURCE, env)
    exact_checkout(control, CONTROL, env)
    need(git(root, env, 'rev-parse', 'HEAD^{tree}') == TREE and
         (root / 'VERSION').read_bytes() == b'0.1.20\n', 'HOSTED_FROZEN_SOURCE')
    # Same existing registered credential, fixed same-repo GET-only Git fetch.
    # Credential is in child environment only, not argv, disk, or output.
    auth = base64.b64encode(('x-access-token:' + token).encode()).decode()
    fetch_env = dict(env, GIT_CONFIG_COUNT='1',
                     GIT_CONFIG_KEY_0='http.https://github.com/.extraheader',
                     GIT_CONFIG_VALUE_0='AUTHORIZATION: basic ' + auth)
    subprocess.run(['/usr/bin/git', '--no-replace-objects', '-c', 'core.hooksPath=/dev/null',
                    '-c', 'protocol.file.allow=never', '-c', 'protocol.ext.allow=never',
                    '-C', str(root), 'fetch', '--no-tags', 'origin', HOLD + ':refs/vf/issued-full'],
                   env=fetch_env, check=True, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=300)
    del fetch_env, auth
    consume_retained_full(root, control, work, read)
    token = ''
    print('P08_HOSTED_SOURCE=' + SOURCE, flush=True)
    print('P08_HOSTED_TREE=' + TREE, flush=True)
    print('P08_HOSTED_ISSUED_RETAINED_FULL=PASS', flush=True)


def pin_file(folder, rel, digest, env):
    path = folder / rel
    need(path.is_file() and not path.is_symlink() and path.resolve() == path,
         'HOSTED_CONTROL_FILE')
    raw = path.read_bytes()
    need(hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest() == digest
         and git(folder, env, 'rev-parse', 'HEAD:' + rel) == digest, 'HOSTED_CONTROL_BLOB')
    return path


def runtime_env(work, rid):
    env = safe_env(work)
    env.update(CI='true', GITHUB_ACTIONS='true', GITHUB_RUN_ID=rid,
               RUNNER_TEMP=str(work), P08_ISOLATED_INSTALL_TEST='YES',
               PLAYWRIGHT_BROWSERS_PATH=str(work / 'browsers'),
               npm_config_cache=str(work / 'npm-cache'), PNPM_HOME=str(work / 'pnpm-home'))
    return env


def copy_pair(work, retained):
    ledger = package_ledger(work)
    retained.mkdir(mode=0o700)
    for name in PACKAGES + ('package-receipt.json',):
        write(retained / name, (work / name).read_bytes())
    need(package_ledger(retained) == ledger, 'HOSTED_SPOOL_READBACK')
    for name in sorted(ledger):
        v = ledger[name]
        print('P08_HOSTED_ORIGINAL=PASS;NAME=' + name + ';BYTES=' + str(v['bytes']) +
              ';SHA256=' + v['sha256'], flush=True)
    return ledger


def acceptance(public, spool, root, control):
    work = private_dir(spool / 'work')
    rid = os.environ['GITHUB_RUN_ID']
    env = runtime_env(work, rid)
    need((spool / 'hold-preflight.ok').is_file() and
         (spool / 'hold-preflight.ok').read_bytes() == rid.encode(),
         'HOSTED_HOLD_PREFLIGHT_REQUIRED')
    need(not any(os.environ.get(k) for k in ('VF_PRIVATE_READ_TOKEN', 'VF_REPO_TOKEN',
             'VF_PUBLIC_READ', 'GH_TOKEN', 'GITHUB_TOKEN')), 'HOSTED_ACCEPTANCE_CREDENTIAL')
    exact_checkout(root, SOURCE, env)
    exact_checkout(control, CONTROL, env)
    need(git(root, env, 'rev-parse', 'HEAD^{tree}') == TREE, 'HOSTED_SOURCE_TREE')
    for rel, digest in PINS.items():
        pin_file(control, rel, digest, env)
    candidate_adapter = new_batch_adapter_copy(control / ADAPTER)
    builder = pin_file(root, BOOTSTRAP, BOOTSTRAP_BLOB, env)
    issued = work / 'VF_AdOps_V0.1.19_FULL.zip'
    need(not (spool / 'originals').exists() and not (work / 'package-receipt.json').exists(),
         'HOSTED_SINGLE_BUILD')
    py = [sys.executable, '-I', '-B']
    adapter = candidate_adapter
    http = control / HTTP
    cmd(py + [adapter, 'prepare', '--root', root, '--work', work, '--full', issued],
        root, env, 'PREPARE', 300, [b'P08_V020_RUNTIME_INPUT=PASS'])
    cmd(py + [builder, '--root', root, '--issued-full', issued, '--output', work / 'bootstrap',
              '--source', SOURCE, '--tree', TREE], root, env, 'BOOTSTRAP', 120)
    runtime = work / 'candidate-runtime'
    # Independent disposable host prerequisites before any canonical build.
    for port in (18497, 19097, 3306):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            probe.bind(('127.0.0.1', port))
    need(Path('/usr/sbin/nginx').is_file(), 'HOSTED_NGINX_MISSING')
    for image in ('mysql:8.4', 'mariadb:11.8'):
        cmd(['/usr/bin/docker', 'pull', image], work, env, 'DB_IMAGE', 600)
    # The existing private harness prepares its exact PHP 8.5.13 isolated FPM/CLI
    # runtime. All subsequent Composer commands use that same verified wrapper.
    tools = work / 'tools'
    tools.mkdir(mode=0o700)
    def download(url, path, digest):
        cmd(['/usr/bin/curl', '--proto', '=https', '--tlsv1.2', '--fail', '--silent',
             '--show-error', '--connect-timeout', '45', '--max-time', '240',
             '--output', path, url], work, env, 'TOOL_DOWNLOAD', 255)
        need(hashlib.sha256(path.read_bytes()).hexdigest() == digest, 'HOSTED_TOOL_DIGEST')
    node = tools / 'node.tar.xz'
    composer = tools / 'composer.phar'
    download('https://nodejs.org/dist/v24.22.3/node-v24.22.3-linux-x64.tar.xz', node, NODE_SHA)
    download('https://getcomposer.org/download/2.11.3/composer.phar', composer, COMPOSER_SHA)
    with tarfile.open(node, 'r:xz') as archive:
        archive.extractall(tools, filter='data')
    nodebin = tools / 'node-v24.22.3-linux-x64/bin'
    prefix = tools / 'pnpm'
    prefix.mkdir(mode=0o700)
    env['PATH'] = str(nodebin) + ':' + env['PATH']
    cmd([nodebin / 'npm', 'install', '--prefix', prefix, '--ignore-scripts',
         '--no-fund', '--no-audit', 'pnpm@11.29.0'], work, env, 'PNPM_TOOL', 240)
    pnpm = prefix / 'node_modules/.bin/pnpm'
    env['PATH'] = str(pnpm.parent) + ':' + env['PATH']
    need(cmd([nodebin / 'node', '--version'], work, env, 'NODE_VERSION').strip() == b'v24.22.3'
         and cmd([pnpm, '--version'], work, env, 'PNPM_VERSION').strip() == b'11.29.0',
         'HOSTED_TOOL_VERSION')
    # Create the pinned PID1-safe wrapper before the runtime probe creates work/php-container.
    # Probe and HTTP acceptance must use the same exact --init wrapper.
    reason_reader = http_reason_only_copy(http)
    cmd(py + [reason_reader, '--root', root, '--work', work, '--issued', issued, '--pnpm', pnpm,
              '--runtime-probe'], root, env, 'FPM_PROBE', 1500,
        [b'P08_V020_ISOLATED_RUNTIME_PROBE=PASS'])
    php = work / 'php'
    need(re.search(rb'(?m)^Composer version 2\.11\.3(?:\s|$)',
         cmd([php, composer, '--no-plugins', '--no-scripts', '--no-ansi', '--version'],
             runtime, env, 'COMPOSER_VERSION')) is not None, 'HOSTED_COMPOSER_VERSION')
    cmd([php, composer, 'install', '--no-dev', '--no-scripts', '--no-plugins',
         '--prefer-dist', '--no-interaction', '--no-progress'], runtime, env, 'COMPOSER', 600)
    cmd([php, composer, 'check-platform-reqs', '--no-dev'], runtime, env, 'PLATFORM', 90)
    cmd([pnpm, 'install', '--frozen-lockfile'], runtime, env, 'PNPM_LOCKED', 600)
    cmd([pnpm, 'exec', 'vitest', 'run', 'tests/js/future-update-check-feedback.test.ts'],
        runtime, env, 'STATUS_UNIT', 180)
    print('P08_HOSTED_STATUS_UNIT=PASS', flush=True)
    cmd([pnpm, 'run', 'build'], runtime, env, 'VITE', 300)
    cmd(py + [adapter, 'package', '--work', work], runtime, env, 'PACKAGE', 600,
        [b'P08_V020_PACKAGES=BUILT_NOT_ACCEPTED'])
    ledger = copy_pair(work, spool / 'originals')
    # The Owner authorized one fresh product-byte identity. A continuation may
    # re-materialize only that exact first-batch pair; any byte drift fails
    # before browser/FPM acceptance and can never become release evidence.
    print('P08_HOSTED_NEW_BATCH_ORIGINALS=PASS;RUN=' + rid, flush=True)
    cmd([pnpm, 'exec', 'playwright', 'install', '--with-deps', '--only-shell', 'chromium'],
        runtime, env, 'BROWSER', 600)
    # Real three-engine HTTP, rollback and independent kill/recovery fixture.
    try:
        raw = cmd(py + [reason_reader, '--root', root, '--work', work, '--issued', issued,
                        '--pnpm', pnpm], root, env, 'FPM_HTTP', 4200,
                  [x.encode() for x in REQUIRED], safe_failure=True)
    finally:
        need(reason_reader.parent == http.parent and reason_reader.name == 'p08_v020_http_reason_only.py',
             'HOSTED_HTTP_DIAGNOSTIC_CLEANUP_SCOPE')
        reason_reader.unlink()
        need(candidate_adapter.name == 'p08_v020_bootstrap_new_batch.py'
             and candidate_adapter.parent == http.parent,
             'HOSTED_NEW_ADAPTER_CLEANUP_SCOPE')
        candidate_adapter.unlink()
    need(package_ledger(work) == ledger and package_ledger(spool / 'originals') == ledger,
         'HOSTED_ORIGINAL_DRIFT')
    exact_checkout(root, SOURCE, env)
    exact_checkout(control, CONTROL, env)
    for line in sorted(REQUIRED):
        need(line.encode() in raw.splitlines(), 'HOSTED_REQUIRED_MARKER')
        print(line, flush=True)
    write(spool / 'accepted.json', json.dumps({'run': rid, 'markers': sorted(REQUIRED),
          'assets': ledger}, sort_keys=True).encode())


def runtime_cleanup(public, spool, root, control):
    if not spool.is_dir():
        return
    private_dir(spool)
    rid = os.environ['GITHUB_RUN_ID']
    env = safe_env(spool)
    tag = 'vf-p08-v020-fpm:' + rid
    docker = '/usr/bin/docker'
    # Only the run's own labelled resources, never unrelated host containers.
    for label in ('vf.p08.v020=' + rid,):
        rows = cmd([docker, 'ps', '-aq', '--filter', 'label=' + label],
                   spool, env, 'CLEANUP_LIST', 30).decode().split()
        for cid in rows:
            need(re.fullmatch(r'[0-9a-f]{12,64}', cid) is not None, 'HOSTED_DOCKER_ID')
            cmd([docker, 'rm', '-f', '-v', cid], spool, env, 'CLEANUP_CONTAINER', 60)
        need(not cmd([docker, 'ps', '-aq', '--filter', 'label=' + label],
                     spool, env, 'CLEANUP_VERIFY', 30).strip(), 'HOSTED_CONTAINER_RESIDUE')
    result = subprocess.run([docker, 'image', 'inspect', tag], env=env,
                            capture_output=True, timeout=30)
    if result.returncode == 0:
        rows = json.loads(result.stdout)
        need(len(rows) == 1 and (rows[0].get('Config', {}).get('Labels') or {}).get('vf.p08.v020.runtime') == rid,
             'HOSTED_IMAGE_OWNER')
        cmd([docker, 'image', 'rm', tag], spool, env, 'CLEANUP_IMAGE', 60)
        need(subprocess.run([docker, 'image', 'inspect', tag], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30).returncode != 0, 'HOSTED_IMAGE_RESIDUE')
    # The fixed ports must be free after the isolated HTTP and database fixtures.
    for port in (18497, 19097, 3306):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            probe.bind(('127.0.0.1', port))
    for path in (spool / 'work', root, control):
        if os.path.lexists(path):
            need(path.is_dir() and not path.is_symlink() and path.resolve() == path,
                 'HOSTED_CLEANUP_SCOPE')
            shutil.rmtree(path)
        need(not os.path.lexists(path), 'HOSTED_CLEANUP_RESIDUE')
    write(spool / 'cleanup.ok', rid.encode())
    print('P08_HOSTED_RUNTIME_CLEANUP=PASS', flush=True)


def seal(public, spool):
    if not (spool / 'originals').is_dir():
        return
    private_dir(spool)
    retained = private_dir(spool / 'originals')
    ledger = package_ledger(retained)
    rid = os.environ['GITHUB_RUN_ID']
    qualified = False
    marker = spool / 'accepted.json'
    if marker.is_file() and (spool / 'cleanup.ok').is_file():
        receipt = json.loads(marker.read_bytes(), object_pairs_hook=unique_object)
        need(receipt.get('run') == rid and receipt.get('assets') == ledger and
             (spool / 'cleanup.ok').read_bytes() == rid.encode(), 'HOSTED_ACCEPTANCE_RECEIPT')
        machine = qualified_receipt(rid, ledger, receipt['markers'],
                                    phase_ok=True, cleanup_ok=True)
        qualified = True
    else:
        machine = {'repository': PRODUCT, 'repository_id': PRODUCT_ID, 'run_id': rid,
                   'source': SOURCE, 'tree': TREE, 'version': '0.1.20', 'assets': ledger,
                   'status': 'BUILT_NOT_ACCEPTED'}
    write(retained / 'machine-receipt.json', json.dumps(machine, sort_keys=True).encode())
    envelope = spool / 'APP06-ORIGINAL-HANDOFF.zip'
    with zipfile.ZipFile(envelope, 'x', compression=zipfile.ZIP_STORED) as z:
        for name in sorted(PACKAGES + ('package-receipt.json', 'machine-receipt.json')):
            z.writestr(name, (retained / name).read_bytes())
    envelope.chmod(0o600)
    with zipfile.ZipFile(envelope) as z:
        need(z.testzip() is None and len(z.namelist()) == 4, 'HOSTED_ENVELOPE')
    raw = envelope.read_bytes()
    encrypted = spool / 'originals.zip.cms'
    der, _ = recipient_bytes(public)
    need((spool / 'recipient.der').read_bytes() == der and
         cmd(['/usr/bin/openssl', 'x509', '-in', spool / 'recipient.pem',
              '-outform', 'DER'], spool, safe_env(spool), 'CMS_RECIPIENT_READBACK') == der,
         'HOSTED_RECIPIENT_DRIFT')
    cmd(['/usr/bin/openssl', 'cms', '-encrypt', '-binary', '-aes-256-cbc',
         '-in', envelope, '-out', encrypted, '-outform', 'DER', spool / 'recipient.pem'],
        spool, safe_env(spool), 'CMS_SEAL', 120)
    encrypted.chmod(0o600)
    cipher = encrypted.read_bytes()
    need(len(cipher) > len(raw) and cipher != raw, 'HOSTED_CMS_BYTES')
    envelope.unlink()
    shutil.rmtree(retained)
    print('P08_HOSTED_HANDOFF=' + ('PASS' if qualified else 'UNQUALIFIED') +
          ';RUN=' + rid + ';BYTES=' + str(len(raw)) + ';SHA256=' +
          hashlib.sha256(raw).hexdigest(), flush=True)
    print('P08_HOSTED_CIPHERTEXT=PASS;BYTES=' + str(len(cipher)) + ';SHA256=' +
          hashlib.sha256(cipher).hexdigest(), flush=True)
    with open(os.environ['GITHUB_OUTPUT'], 'a') as out:
        out.write('handoff=yes\n')


def final_cleanup(public, spool, root, control):
    for path in (root, control, spool):
        if os.path.lexists(path):
            need(path.is_dir() and not path.is_symlink() and path.resolve() == path,
                 'HOSTED_FINAL_CLEANUP_SCOPE')
            shutil.rmtree(path)
        need(not os.path.lexists(path), 'HOSTED_FINAL_RESIDUE')
    print('P08_HOSTED_PRIVATE_CLEANUP=PASS', flush=True)


def main():
    os.umask(0o077)
    need(len(sys.argv) == 2, 'HOSTED_PHASE_ARGS')
    phase = sys.argv[1]
    public, spool, root, control = paths()
    if phase == 'preflight':
        preflight(public, spool, root, control)
    elif phase == 'input':
        input_phase(public, spool, root, control)
    elif phase == 'acceptance':
        acceptance(public, spool, root, control)
    elif phase == 'runtime-cleanup':
        runtime_cleanup(public, spool, root, control)
    elif phase == 'seal':
        seal(public, spool)
    elif phase == 'cleanup':
        final_cleanup(public, spool, root, control)
    else:
        need(False, 'HOSTED_PHASE_UNKNOWN')


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        # No raw private exception, command, stack trace, or credential in public logs.
        code = str(exc)
        print('P08_HOSTED_BLOCKED=' + (code if re.fullmatch(r'HOSTED_[A-Z0-9_]+', code)
                                      else type(exc).__name__.upper()), flush=True)
        raise SystemExit(1) from None
