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

SOURCE = '184a835d7f14a9ace01fb3d1cfe7a8199805d3ca'
TREE = '56c4aa4640ba35f2d50b02ea7c4f4d7a57f5495d'
BRANCH = 'p08-v020-hosted-batch'
REPO = 'llhzx2018/system-runner-public'
REPO_ID = '1334918847'
OWNER = 'llhzx2018'
OWNER_ID = '211045687'
PRODUCT = 'llhzx2018/app-adops'
PRODUCT_ID = 1452541191
OLD_RUNS = {'49519064635', '49520393334', '49523409340'}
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


def dispatch_identity(env, *, head, workflow_path):
    """Bind real workflow event context; never substitute product repo context."""
    expected = {
        'GITHUB_REPOSITORY': REPO, 'GITHUB_REPOSITORY_ID': REPO_ID,
        'GITHUB_ACTOR': OWNER, 'GITHUB_ACTOR_ID': OWNER_ID,
        'GITHUB_TRIGGERING_ACTOR': OWNER, 'GITHUB_EVENT_NAME': 'workflow_dispatch',
        'GITHUB_REF': 'refs/heads/' + BRANCH, 'GITHUB_REF_TYPE': 'branch',
        'GITHUB_RUN_ATTEMPT': '1', 'GITHUB_ACTIONS': 'true',
        'GITHUB_SHA': head, 'GITHUB_WORKFLOW_SHA': head,
        'GITHUB_WORKFLOW_REF': REPO + '/' + workflow_path + '@refs/heads/' + BRANCH,
    }
    need(re.fullmatch(r'[0-9a-f]{40}', head) is not None and all(env.get(k) == v for k, v in expected.items()), 'HOSTED_DISPATCH_SCOPE')
    run = env.get('GITHUB_RUN_ID', '')
    need(re.fullmatch(r'[1-9][0-9]*', run) is not None and run not in OLD_RUNS, 'HOSTED_NEW_RUN')
    need(env.get('RUNNER_ENVIRONMENT') == 'github-hosted', 'HOSTED_RUNNER_SCOPE')
    return run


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
            receipt = json.loads(raw)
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
