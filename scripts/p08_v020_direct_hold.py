"""Single approved APP06 v0.1.20 batch: preflight before build; direct immutable private retention.

No CMS, no public original artifact, no credential persistence, and no release writer.
The reviewed existing workflow invokes these fixed phases. The final merged SYS03
control must remove this temporary helper after the product's originals are held.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import sys
import zipfile

from p08_v020_hosted_batch import (
    PRODUCT, PRODUCT_ID, REPO, SOURCE, TREE, CONTROL, PACKAGES, REQUIRED,
    need, package_ledger, qualified_receipt, unique_object,
)
from p08_v020_hosted_execute import json_get, paths, private_dir, write, verify_owner_recovery_go

HOLD_BLOB = 'ed6f6d1577fa0714e5587cab3d3eb40da8c44e27'
PUBLISHER_BLOB = 'ed63a5f6d5c283d007d7c1dadfd8e5f17db4b5af'
ISSUED_FULL = '1f8bbee2421723e4e8e88a970e22b2e727a82ff07950de80c5e6eacf0304da17'
ISSUED_MANIFEST = '13e93fb193e263d92ca5457018d90f5741c572ea1faa92aa3da25f45041b23cf'
ISSUED_SOURCE = 'adedf9b67b76add98dee39b66879f12b245e10bd'
APPROVAL_ID = 7810312564


def pinned_modules(public):
    for path, expected in (
        ('scripts/shared_private_hold.py', HOLD_BLOB),
        ('scripts/shared_private_publisher.py', PUBLISHER_BLOB),
    ):
        file = public / path
        need(file.is_file() and not file.is_symlink() and file.resolve() == file,
             'DIRECT_TRUSTED_MODULE_PATH')
        raw = file.read_bytes()
        actual = hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()
        need(actual == expected, 'DIRECT_TRUSTED_MODULE_BLOB')
    if str(public) not in sys.path:
        sys.path.insert(0, str(public))
    from scripts import shared_private_publisher as p
    from scripts import shared_private_hold as hold
    need(hold.identity('APP06', '0.1.20', SOURCE, TREE) ==
         (PRODUCT, PRODUCT_ID, 'refs/heads/private-hold/app06-v0.1.20'),
         'DIRECT_COMMON_HOLD_IDENTITY')
    return p, hold


def metadata_public():
    token = os.environ.pop('VF_PUBLIC_READ', '')
    need(bool(token), 'DIRECT_OWNER_EVENT_TOKEN')
    verify_owner_recovery_go(lambda path: json_get(token, REPO, path))
    rid = os.environ.get('GITHUB_RUN_ID', '')
    need(re.fullmatch(r'[1-9][0-9]*', rid) is not None,
         'DIRECT_RUN_ID')
    return token, rid


def private_tokens():
    read_token = os.environ.pop('VF_PRIVATE_READ_TOKEN', '')
    write_token = os.environ.pop('VF_RELEASE_WRITE_TOKEN', '')
    need(bool(read_token) and bool(write_token) and
         not any(os.environ.get(x) for x in ('GH_TOKEN', 'VF_REPO_TOKEN', 'GITHUB_TOKEN')),
         'DIRECT_REGISTERED_CREDENTIALS')
    return read_token, write_token


def check_product(p, readonly):
    repo = p.scope(readonly, 'APP06')
    need(repo == PRODUCT, 'DIRECT_PRODUCT_SCOPE')
    p.commit_tree(readonly, PRODUCT, SOURCE, TREE)
    p.main_is(readonly, PRODUCT, CONTROL)
    pr = p.get(readonly, PRODUCT, '/pulls/268')
    need(pr.get('number') == 268 and pr.get('state') == 'open' and
         pr.get('head', {}).get('sha') == SOURCE and
         pr.get('base', {}).get('ref') == 'main' and
         pr.get('user', {}).get('login') == 'llhzx2018' and
         all(pr.get(s, {}).get('repo', {}).get('id') == PRODUCT_ID
             for s in ('head', 'base')),
         'DIRECT_FROZEN_PRODUCT_PR')
    original = p.get(readonly, PRODUCT, '/pulls/256')
    need(original.get('number') == 256 and original.get('state') == 'open'
         and original.get('head', {}).get('sha') ==
         '184a835d7f14a9ace01fb3d1cfe7a8199805d3ca'
         and original.get('base', {}).get('ref') == 'main'
         and original.get('user', {}).get('login') == 'llhzx2018'
         and all(original.get(part, {}).get('repo', {}).get('id') == PRODUCT_ID
                 for part in ('head', 'base')),
         'DIRECT_ORIGINAL_256_IMMUTABLE')
    relation = p.get(readonly, PRODUCT,
        '/compare/184a835d7f14a9ace01fb3d1cfe7a8199805d3ca...' + SOURCE)
    need(relation.get('status') == 'ahead' and relation.get('behind_by') == 0
         and relation.get('merge_base_commit', {}).get('sha') ==
         '184a835d7f14a9ace01fb3d1cfe7a8199805d3ca'
         and {f.get('filename') for f in relation.get('files', [])} ==
         {'src/Upgrade/OwnerPreviousCycleArchive.php',
          'tests/test_owner_previous_cycle_archive.php'},
         'DIRECT_REVIEWED_ANCESTRY_DIFF')
    ref = p.get(readonly, PRODUCT, '/git/ref/heads/private-hold/app06-v0.1.20')
    need(ref.get('ref') == 'refs/heads/private-hold/app06-v0.1.20' and
         ref.get('object', {}).get('sha') == SOURCE,
         'DIRECT_EXACT_HOLD_RESERVATION')


def with_admission(p, read_token, write_token, public_token, run, fn):
    need('GH_TOKEN' not in os.environ, 'DIRECT_GH_ENV')
    try:
        os.environ['GH_TOKEN'] = write_token
        p.scope(p.ReadOnly(), 'APP06', write=True)
        os.environ['GH_TOKEN'] = read_token
        readonly = p.ReadOnly()
        def revalidate():
            verify_owner_recovery_go(
                lambda path: json_get(public_token, REPO, path))
            check_product(p, readonly)
        revalidate()
        return fn(readonly, revalidate)
    finally:
        os.environ.pop('GH_TOKEN', None)


def preflight():
    public, spool, _, _ = paths()
    private_dir(spool)
    private_dir(spool / 'work')
    need(not (spool / 'hold-preflight.ok').exists(), 'DIRECT_ALREADY_PREFLIGHTED')
    p, hold = pinned_modules(public)
    public_token, rid = metadata_public()
    read_token, write_token = private_tokens()
    def do(readonly, revalidate):
        return hold.preflight(readonly, write_token, spool / 'work',
                              project='APP06', version='0.1.20', source=SOURCE,
                              tree=TREE, main=CONTROL,
                              revalidate_admission=revalidate)
    result = with_admission(p, read_token, write_token, public_token, rid, do)
    need(result == {'repository': PRODUCT,
                    'ref': 'refs/heads/private-hold/app06-v0.1.20',
                    'source': SOURCE, 'tree': TREE, 'dry_run': True,
                    'originals_retained': False}, 'DIRECT_HOLD_PREFLIGHT_RESULT')
    write(spool / 'hold-preflight.ok', rid.encode())
    print('P08_DIRECT_HOLD_PREFLIGHT=PASS;RUN=' + rid +
          ';REPO_ID=' + str(PRODUCT_ID) + ';GIT_DRY_RUN=PASS', flush=True)


def zip_manifest(name, raw):
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        info = archive.infolist()
        need(0 < len(info) <= 25001 and len({i.filename for i in info}) == len(info)
             and sum(i.file_size for i in info) <= 150 * 1024 * 1024
             and all(not i.is_dir() and not (i.flag_bits & 1)
                     and (i.external_attr >> 28) in (0, 8)
                     and '\\' not in i.filename
                     and all(x not in ('', '.', '..') for x in i.filename.split('/'))
                     for i in info) and archive.testzip() is None,
             'DIRECT_ZIP_INTEGRITY')
        key = 'FULL_MANIFEST.json' if name.endswith('_FULL.zip') else 'ATOMIC_MANIFEST.json'
        need(key in archive.namelist() and archive.getinfo(key).file_size <= 2*1024*1024,
             'DIRECT_MANIFEST_EXISTS')
        m = json.loads(archive.read(key), object_pairs_hook=unique_object)
        need(m.get('project_id') == 'P08' and
             m.get('repository') == 'llhzx2018/vf-adops' and
             m.get('target_version') == '0.1.20', 'DIRECT_MANIFEST_IDENTITY')
        if name.endswith('_FULL.zip'):
            need(m.get('type') == 'CLEAN_FULL_ONLY' and
                 m.get('source_sha') == SOURCE and
                 m.get('data_included') is False and
                 m.get('owner_setup_completed') is False, 'DIRECT_FULL_CONTRACT')
        else:
            need(m.get('type') == 'P08_ATOMIC_CODE_ONLY_V1' and
                 m.get('source_version') == '0.1.19' and
                 m.get('source_sha') == ISSUED_SOURCE and
                 m.get('source_full_manifest_sha256') == ISSUED_MANIFEST and
                 m.get('target_sha') == SOURCE and
                 m.get('schema_changes') is False, 'DIRECT_UPDATE_CONTRACT')


def package_members(p, spool, rid, job_id):
    retained = private_dir(spool / 'originals')
    ledger = package_ledger(retained)
    need((spool / 'hold-preflight.ok').read_bytes() == rid.encode() and
         (spool / 'cleanup.ok').read_bytes() == rid.encode(),
         'DIRECT_PREFLIGHT_AND_RUNTIME_CLEANUP')
    accepted = json.loads((spool / 'accepted.json').read_bytes(),
                          object_pairs_hook=unique_object)
    need(accepted == {'run': rid, 'markers': sorted(REQUIRED), 'assets': ledger},
         'DIRECT_EXACT_ACCEPTANCE')
    machine = qualified_receipt(rid, ledger, accepted['markers'],
                                phase_ok=True, cleanup_ok=True)
    package = json.loads((retained / 'package-receipt.json').read_bytes(),
                         object_pairs_hook=unique_object)
    need(package == {'source': SOURCE, 'tree': TREE, 'version': '0.1.20',
                     'issued_full_sha256': ISSUED_FULL,
                     'issued_manifest_sha256': ISSUED_MANIFEST, 'assets': ledger},
         'DIRECT_PACKAGE_RECEIPT')
    originals = {}
    for name in PACKAGES:
        raw = (retained / name).read_bytes()
        need(len(raw) == ledger[name]['bytes'] and
             hashlib.sha256(raw).hexdigest() == ledger[name]['sha256'],
             'DIRECT_PACKAGE_BYTES')
        zip_manifest(name, raw)
        originals[name] = raw
    original_ledgers = {k: dict(ledger[k]) for k in PACKAGES}
    originals['RELEASE_PROVENANCE.json'] = (json.dumps({
        'status': 'QUALIFIED_ORIGINAL_PREPUBLICATION_NOT_ISSUED',
        'canonical_project': 'APP06', 'project': 'P08',
        'source_sha': SOURCE, 'tree_sha': TREE, 'version': '0.1.20',
        'run': int(rid), 'job': job_id, 'approval_comment': APPROVAL_ID,
        'batch': 'DIRECT_PRIVATE_HOLD_POST_APPROVAL',
        'package_receipt': package, 'machine_receipt': machine,
        'assets': original_ledgers, 'formal_release': False,
        'production_authorized': False,
    }, sort_keys=True) + '\n').encode()
    originals['SHA256SUMS'] = ''.join(
        original_ledgers[n]['sha256'] + '  ' + n + '\n'
        for n in sorted(PACKAGES)).encode()
    originals['RELEASE_NOTES.md'] = (
        '# VF AdOps v0.1.20\n\n'
        'One-time permanent repository identity maintenance. '
        'New-batch original FULL and UPDATE are independently held after '
        'verified real three-engine HTTP acceptance.\n\n'
        'Formal Release, distribution and Owner Production upgrade remain separate.\n'
    ).encode()
    need(set(originals) == p.names('APP06', '0.1.20'),
         'DIRECT_COMPLETE_FIVE_ASSETS')
    receipt = {n: {'bytes': len(raw), 'sha256': p.sha(raw), 'blob': p.blob(raw)}
               for n, raw in originals.items()}
    return originals, receipt


def retain():
    public, spool, _, _ = paths()
    private_dir(spool)
    private_dir(spool / 'work') if (spool / 'work').is_dir() else None
    p, hold = pinned_modules(public)
    public_token, rid = metadata_public()
    read_token, write_token = private_tokens()
    jobs = json_get(public_token, REPO,
                    '/actions/runs/' + rid + '/attempts/1/jobs?per_page=100')
    found = [j for j in jobs.get('jobs', [])
             if j.get('name') == 'P08 independent Hosted acceptance' and
             j.get('run_id') == int(rid) and
             j.get('status') == 'in_progress' and
             type(j.get('id')) is int]
    need(len(found) == 1 and jobs.get('total_count') == len(jobs.get('jobs', [])) == 2,
         'DIRECT_EXACT_MACHINE_JOB')
    job_id = found[0]['id']
    originals, receipt = package_members(p, spool, rid, job_id)
    def do(readonly, revalidate):
        return hold.retain(readonly, write_token, spool, project='APP06',
                           version='0.1.20', source=SOURCE, tree=TREE,
                           main=CONTROL, originals=originals,
                           receipt=receipt, revalidate_admission=revalidate)
    result = with_admission(p, read_token, write_token, public_token, rid, do)
    need(result.get('repository') == PRODUCT and
         result.get('repository_id') == PRODUCT_ID and
         result.get('source') == SOURCE and result.get('tree') == TREE and
         result.get('ref') == 'refs/heads/private-hold/app06-v0.1.20' and
         re.fullmatch(r'[0-9a-f]{40}', str(result.get('hold'))) and
         re.fullmatch(r'[0-9a-f]{40}', str(result.get('hold_tree'))) and
         {r['path'].split('/')[-1] for r in result.get('assets', [])} ==
         set(originals), 'DIRECT_HOLD_REMOTE_RESULT')
    print('P08_DIRECT_HOLD_REMOTE=PASS;RUN=' + rid +
          ';JOB=' + str(job_id) + ';HOLD=' + result['hold'] +
          ';TREE=' + result['hold_tree'], flush=True)
    for name in sorted(PACKAGES):
        print('P08_DIRECT_ORIGINAL=PASS;NAME=' + name +
              ';BYTES=' + str(receipt[name]['bytes']) +
              ';SHA256=' + receipt[name]['sha256'] +
              ';BLOB=' + receipt[name]['blob'], flush=True)


def main():
    os.umask(0o077)
    need(len(sys.argv) == 2, 'DIRECT_PHASE_ARGS')
    if sys.argv[1] == 'preflight':
        preflight()
    elif sys.argv[1] == 'retain':
        retain()
    else:
        need(False, 'DIRECT_PHASE')


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        reason = str(exc)
        code = reason if re.fullmatch(r'[A-Z0-9_]{4,100}', reason) else type(exc).__name__.upper()
        print('P08_DIRECT_HOLD_BLOCKED=' + code, flush=True)
        raise SystemExit(1) from None
