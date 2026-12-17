"""Temporary P08 Hosted batch: fixed admission and independent byte ledger.

This helper does not dispatch, issue, write private Git, or grant Publisher
admission. The actual Hosted job and independent run verification remain
mandatory. Reuses the existing owning issued-input adapter.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from pathlib import Path

SOURCE = '745b7f692d3b63ef340dc2783c9fe6685c235fb1'
TREE = '8c541bc62ce9a5eb8332f8f796ed7c3e061db009'
BRANCH = 'p08-v020-cycle-lock-approved-20261217'
WORKFLOW = '.github/workflows/runner-selftest-current.yml'
REPO = 'llhzx2018/system-runner-public'
REPO_ID = '1334918847'
OWNER = 'llhzx2018'
OWNER_ID = '211045687'
PRODUCT = 'llhzx2018/app-adops'
PRODUCT_ID = 1452541191
OLD_RUNS = {'49519064635', '49520393334', '49523409340', '50071286597', '50046032517', '50070950798', '50071204135', '50071286597', '50079479025'}
ISSUED_FULL = '1f8bbee2421723e4e8e88a970e22b2e727a82ff07950de80c5e6eacf0304da17'
ISSUED_MANIFEST = '13e93fb193e263d92ca5457018d90f5741c572ea1faa92aa3da25f45041b23cf'
PACKAGES = ('VF_AdOps_V0.1.20_FULL.zip', 'VF_AdOps_V0.1.20_UPDATE.zip')
REQUIRED = frozenset(
    'P08_V020_' + engine + '_' + mode + '=PASS'
    for engine in ('SQLITE', 'MYSQL', 'MARIADB')
    for mode in ('NORMAL', 'FAULT', 'KILL')
) | {'P08_V020_FPM_HTTP_THREE_DB_AND_RECOVERY=PASS', 'P08_V020_HTTP_TASK_SYNC=PASS'}


def need(ok, code):
    if not ok:
        raise ValueError(code)


def dispatch_identity(env, *, head, workflow_path, event=None):
    """Bind the exact post-approval Owner synchronize event; never trust a PR merge ref as control."""
    need(workflow_path == WORKFLOW, 'HOSTED_WORKFLOW_SCOPE')
    expected = {
        'GITHUB_REPOSITORY': REPO, 'GITHUB_REPOSITORY_ID': REPO_ID,
        'GITHUB_ACTOR': OWNER, 'GITHUB_ACTOR_ID': OWNER_ID,
        'GITHUB_TRIGGERING_ACTOR': OWNER, 'GITHUB_EVENT_NAME': 'pull_request',
        'GITHUB_HEAD_REF': BRANCH, 'GITHUB_BASE_REF': 'main',
        'GITHUB_RUN_ATTEMPT': '1', 'GITHUB_ACTIONS': 'true',
    }
    need(re.fullmatch(r'[0-9a-f]{40}', head) is not None and
         all(env.get(k) == v for k, v in expected.items()), 'HOSTED_READY_SCOPE')
    if event is None:
        event_path = Path(env.get('GITHUB_EVENT_PATH', ''))
        need(event_path.is_file() and not event_path.is_symlink() and
             event_path.stat().st_size <= 2 * 1024 * 1024, 'HOSTED_EVENT_FILE')
        event = json.loads(event_path.read_bytes(), object_pairs_hook=unique_object)
    pr = event.get('pull_request', {}) if isinstance(event, dict) else {}
    user = pr.get('user', {})
    head_row, base_row = pr.get('head', {}), pr.get('base', {})
    need(event.get('action') == 'synchronize' and pr.get('number') == 5085 and
         pr.get('state') == 'open' and pr.get('draft') is False and
         user.get('login') == OWNER and user.get('id') == int(OWNER_ID) and
         head_row.get('ref') == BRANCH and head_row.get('sha') == head and
         head_row.get('repo', {}).get('id') == int(REPO_ID) and
         base_row.get('ref') == 'main' and base_row.get('repo', {}).get('id') == int(REPO_ID),
         'HOSTED_READY_EVENT')
    run = env.get('GITHUB_RUN_ID', '')
    need(re.fullmatch(r'[1-9][0-9]*', run) is not None and run not in OLD_RUNS, 'HOSTED_NEW_RUN')
    need(env.get('RUNNER_ENVIRONMENT') == 'github-hosted', 'HOSTED_RUNNER_SCOPE')
    return run

def unique_object(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, 'HOSTED_RECEIPT_DUPLICATE')
        result[key] = value
    return result


def package_ledger(work):
    """Read only the new run-owned original pair, not a cached or supplied digest."""
    work = Path(work)
    need(work.is_absolute() and work.resolve(strict=True) == work, 'HOSTED_WORK_PATH')
    st = work.lstat()
    need(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o700, 'HOSTED_WORK_MODE')
    assets = {}
    for name in PACKAGES + ('package-receipt.json',):
        fd = os.open(work / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as stream:
            before = os.fstat(stream.fileno())
            limit = 65536 if name.endswith('.json') else 16 * 1024 * 1024
            need(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid() and before.st_nlink == 1 and stat.S_IMODE(before.st_mode) == 0o600 and 0 < before.st_size <= limit, 'HOSTED_ORIGINAL_FILE')
            raw = stream.read(limit + 1)
            after = os.fstat(stream.fileno())
            need(len(raw) == before.st_size and (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns, before.st_nlink) == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns, after.st_nlink), 'HOSTED_ORIGINAL_CHANGED')
        if name.endswith('.json'):
            receipt = json.loads(raw, object_pairs_hook=unique_object)
        else:
            assets[name] = {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
    need(receipt == {'source': SOURCE, 'tree': TREE, 'version': '0.1.20', 'issued_full_sha256': ISSUED_FULL, 'issued_manifest_sha256': ISSUED_MANIFEST, 'assets': assets}, 'HOSTED_PACKAGE_RECEIPT')
    return assets


def qualified_receipt(run, assets, markers, *, phase_ok, cleanup_ok):
    """Construct the existing Publisher machine-receipt shape only on success.

    This is job-local evidence, not independent GitHub Run/Job verification.
    """
    need(isinstance(run, str) and re.fullmatch(r'[1-9][0-9]*', run) is not None and run not in OLD_RUNS, 'HOSTED_NEW_RUN')
    need(phase_ok is True and cleanup_ok is True and REQUIRED <= set(markers), 'HOSTED_ACCEPTANCE_NOT_PROVEN')
    need(set(assets) == set(PACKAGES) and all(isinstance(v, dict) and set(v) == {'bytes', 'sha256'} and type(v['bytes']) is int and 0 < v['bytes'] <= 16 * 1024 * 1024 and isinstance(v['sha256'], str) and re.fullmatch(r'[0-9a-f]{64}', v['sha256']) for v in assets.values()), 'HOSTED_ASSET_LEDGER')
    return {'repository': PRODUCT, 'repository_id': PRODUCT_ID, 'run_id': run, 'source': SOURCE, 'tree': TREE, 'version': '0.1.20', 'assets': assets, 'status': 'HTTP_AND_RECOVERY_PASS'}


# Only metadata GETs from the existing issued-input contract. No binary GET,
# alternate token, fallback, or forged GITHUB_REPOSITORY context.
ISSUED_METADATA_PATHS = frozenset({
    '', '/releases/467154207', '/git/ref/tags/v0.1.19',
    '/git/commits/adedf9b67b76add98dee39b66879f12b245e10bd',
})
CONTROL = '45a8fda59825c14bfbcb445b7c1474c270b3ef30'
ADAPTER = '.github/checks/p08_v020_bootstrap_acceptance.py'
ADAPTER_BLOB = 'bd65556994116fa7cbf42118578d4c081f4384a1'


def issued_metadata_reader(read_json):
    def read(path, binary=False):
        need(type(path) is str and path in ISSUED_METADATA_PATHS and binary is False, 'HOSTED_ISSUED_METADATA_SCOPE')
        return read_json(PRODUCT, path)
    return read


def consume_retained_full(root, control, work, read_json):
    """Reuse #266's actual retained Git reader and official metadata checks.

    Trusted caller must first independently admit the private checkouts and
    fetch the fixed historical hold ref. No arbitrary endpoint or binary GET.
    The metadata callback belongs to the existing read-only credential phase.
    """
    import importlib.util
    import subprocess
    import sys
    root, control, work = map(Path, (root, control, work))
    need(all(p.is_absolute() and p.resolve(strict=True) == p and p.is_dir() for p in (root, control, work)), 'HOSTED_INPUT_PATH')
    need(len({root, control, work}) == 3 and not work.is_relative_to(root) and not work.is_relative_to(control), 'HOSTED_INPUT_ISOLATION')
    need(not any(k in os.environ for k in ('VF_REPO_TOKEN', 'GH_TOKEN', 'GITHUB_TOKEN', 'VF_PRIVATE_READ_TOKEN')), 'HOSTED_CREDENTIAL_SEPARATION')
    safe = {'PATH': '/usr/bin:/bin', 'HOME': '/nonexistent', 'LANG': 'C.UTF-8', 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_TERMINAL_PROMPT': '0'}
    def git(folder, *args):
        return subprocess.check_output(['/usr/bin/git', '--no-replace-objects', '-C', str(folder), *args], env=safe, stderr=subprocess.DEVNULL, timeout=30).decode().strip()
    need(git(root, 'rev-parse', 'HEAD') == SOURCE and git(root, 'rev-parse', 'HEAD^{tree}') == TREE and not git(root, 'status', '--porcelain'), 'HOSTED_CANDIDATE_IDENTITY')
    need(git(control, 'rev-parse', 'HEAD') == CONTROL and not git(control, 'status', '--porcelain'), 'HOSTED_CONTROL_IDENTITY')
    adapter = control / ADAPTER
    need(adapter.is_file() and not adapter.is_symlink() and adapter.resolve() == adapter, 'HOSTED_ADAPTER_FILE')
    raw = adapter.read_bytes()
    need(hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest() == ADAPTER_BLOB and git(control, 'rev-parse', 'HEAD:' + ADAPTER) == ADAPTER_BLOB, 'HOSTED_ADAPTER_BLOB')
    spec = importlib.util.spec_from_file_location('vf_p08_verified_issued_adapter', adapter)
    need(spec is not None and spec.loader is not None, 'HOSTED_ADAPTER_LOAD')
    module = importlib.util.module_from_spec(spec)
    previous = sys.dont_write_bytecode
    try:
        sys.dont_write_bytecode = True
        spec.loader.exec_module(module)
        return module.recover_issued(issued_metadata_reader(read_json), work / 'VF_AdOps_V0.1.19_FULL.zip', retained_reader=lambda: module.read_held_git(root))
    finally:
        sys.dont_write_bytecode = previous
