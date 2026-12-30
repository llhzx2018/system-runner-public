"""Shared native Git transport for admitted private originals (no Artifact quota).

This is developer code for already reviewed same-repository owning workflows,
not a dispatch surface, admission gate, release writer, or runner service.
The owning workflow must reserve the private ref, prove its Owner/event,
runner, exact candidate, machine acceptance and original-byte receipts,
and isolate the write credential from candidate code. It must pin this
module and its existing Publisher dependencies before loading them.
"""
import base64
import os
import re
from pathlib import Path
import subprocess
import stat
import tempfile
import time

from scripts import shared_private_publisher as p


def fetch_failure(stderr):
    """Return a fixed classification. Captured Git output stays private."""
    if re.search(rb"(?i)authenticat|access denied|permission denied|repository not found|"
                 rb"certificate|ssl|tls|integrity|checksum|http[^\r\n]*\b4\d\d\b|"
                 rb"returned error: 4\d\d|couldn't find remote ref", stderr):
        return "REJECTED"
    if re.search(rb"(?i)temporary failure in name resolution|connection reset by peer|"
                 rb"connection timed out|operation timed out|returned error: 50[234]\b", stderr):
        return "TRANSPORT"
    return "UNCLASSIFIED"


def identity(project, version, source, tree):
    # SYS02 admits only pre-existing module originals, not native hold creation.
    p.need(project != "SYS02", "TARGET_NOT_ADOPTED")
    repo, rid, _, _ = p.profile(project)
    p.need(p.match(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", version)
           and len(version) <= 32 and p.match(p.HEX, source) and p.match(p.HEX, tree),
           "HOLD_IDENTITY")
    return repo, rid, "refs/heads/private-hold/" + project.lower() + "-v" + version


def original_members(project, version, source, tree, originals, receipt):
    """Require the full existing Publisher asset inventory and original receipts.

    receipt is the owning acceptance's independently bound byte ledger, not
    one synthesized from an unverified spool. This does not prove provenance
    or machine acceptance; those checks belong to the trusted owning caller.
    """
    repo, _, _ = identity(project, version, source, tree)
    expected = p.names(project, version)
    p.need(isinstance(originals, dict) and set(originals) == expected
           and isinstance(receipt, dict) and set(receipt) == expected, "HOLD_INVENTORY")
    p.need(all(isinstance(raw, bytes) and 0 < len(raw) <= p.MAX_FILE
               for raw in originals.values())
           and sum(map(len, originals.values())) <= p.MAX_TOTAL, "HOLD_SIZE")
    members, specs = {}, []
    q = {"project": project, "version": version}
    for name in sorted(expected):
        raw = originals[name]
        actual = {"bytes": len(raw), "sha256": p.sha(raw), "blob": p.blob(raw)}
        row = receipt[name]
        p.need(isinstance(row, dict) and set(row) == set(actual)
               and type(row["bytes"]) is int and row == actual, "HOLD_ORIGINAL_RECEIPT")
        spec = {"path": "release-inputs/v" + version + "/" + name, **actual}
        encoded = (p.prepare_segmented_zip(repo, spec, q, raw) if name.endswith(".zip")
                   else {spec["path"]: raw})
        p.need(not set(encoded).intersection(members), "HOLD_MEMBER_COLLISION")
        members.update(encoded)
        specs.append(spec)
    return members, specs


class Git:
    """Isolated Git plumbing. No working checkout, hooks, redirects or force."""
    def __init__(self, root, token):
        home = Path(root) / "git-home"
        home.mkdir(mode=0o700)
        ask = home / "askpass"
        ask.write_text('#!/bin/sh\ncase "$1" in *Username*) printf "%s\\n" x-access-token;; '
                       '*Password*) printf "%s\\n" "$VF_HOLD_TOKEN";; *) exit 1;; esac\n')
        ask.chmod(0o700)
        self.token = token
        self.env = {"PATH": "/usr/bin:/bin", "HOME": str(home), "LANG": "C.UTF-8",
                    "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
                    "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": str(ask),
                    "GIT_AUTHOR_NAME": "VF Private Hold", "GIT_AUTHOR_EMAIL": "vf-hold@users.noreply.github.com",
                    "GIT_COMMITTER_NAME": "VF Private Hold", "GIT_COMMITTER_EMAIL": "vf-hold@users.noreply.github.com"}
        # Reuse only the existing non-credential runner proxy settings, as the
        # accepted DEV02 native transport does. Keep Git/config/HOME isolated.
        for key in ("http_proxy","https_proxy","no_proxy","HTTP_PROXY","HTTPS_PROXY","NO_PROXY"):
            value = os.environ.get(key)
            if value and not any(ch in value for ch in ("@", "\r", "\n", "\0")):
                self.env[key] = value

    def run(self, repo, args, data=None, network=False, timeout=90):
        env = dict(self.env)
        if network:
            p.need(isinstance(self.token, str) and bool(self.token), "HOLD_CREDENTIAL")
            env["VF_HOLD_TOKEN"] = self.token
        command = ["git", "-c", "core.hooksPath=/dev/null", "-c", "credential.helper=",
             "-c", "protocol.file.allow=never", "-c", "protocol.ext.allow=never",
             "-c", "http.followRedirects=false", "-c", "http.sslVerify=true",
             "-c", "http.version=HTTP/1.1"]
        command += ([] if repo is None else ["--git-dir", str(repo)]) + args
        for attempt in (1, 2):
            result = subprocess.run(command, input=data, env=env, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, timeout=timeout)
            if result.returncode == 0 or not network or args[0] != "fetch":
                break
            reason = fetch_failure(result.stderr)
            p.need(reason == "TRANSPORT" and attempt == 1, "HOLD_GIT_FETCH_" + reason)
            time.sleep(90)
        p.need(result.returncode == 0, "HOLD_GIT_" + args[0].upper())
        return result.stdout

    def fetch(self, bare, remote, ref, *, depth=1):
        p.need(type(depth) is int and depth in (1, 2), "HOLD_FETCH_DEPTH")
        self.run(None, ["init", "--bare", str(bare)])
        self.run(bare, ["fetch", "--no-tags", "--depth=" + str(depth), remote, ref],
                 network=True, timeout=180)
        return self.run(bare, ["rev-parse", "FETCH_HEAD"]).decode().strip()


def build_commit(git, bare, source, tree, members, project, version):
    p.need(git.run(bare, ["rev-parse", source + "^{tree}"]).decode().strip() == tree,
           "HOLD_SOURCE_TREE")
    git.run(bare, ["read-tree", source])
    for path, raw in sorted(members.items()):
        # Only original_members generates paths; check the exact release prefix
        # again before passing any path to Git, never accept caller paths.
        prefix = "release-inputs/v" + version + "/"
        p.need(path.startswith(prefix) and all(x not in ("", ".", "..") for x in path.split("/"))
               and not any(x in path for x in ("\\", "\n", "\r", "\t", ",", "\0")), "HOLD_PATH")
        digest = git.run(bare, ["hash-object", "-w", "--stdin"], raw).decode().strip()
        p.need(digest == p.blob(raw), "HOLD_BLOB")
        git.run(bare, ["update-index", "--add", "--cacheinfo", "100644," + digest + "," + path])
    hold_tree = git.run(bare, ["write-tree"]).decode().strip()
    changes = git.run(bare, ["diff-tree", "--no-commit-id", "--name-status", "-r",
                             "--no-renames", tree, hold_tree]).decode().splitlines()
    p.need(len(changes) == len(members) and set(changes) == {"A\t" + x for x in members},
           "HOLD_DIFF")
    hold = git.run(bare, ["commit-tree", hold_tree, "-p", source, "-m",
                         "hold: retain qualified " + project + " v" + version + " originals"]).decode().strip()
    p.need(p.match(p.HEX, hold) and p.match(p.HEX, hold_tree), "HOLD_COMMIT")
    return hold, hold_tree


def verify_readback(git, bare, source, hold, hold_tree, members, specs, project, version, originals):
    p.need(git.run(bare, ["rev-parse", hold + "^{tree}"]).decode().strip() == hold_tree,
           "HOLD_REMOTE_TREE")
    parents = [x for x in git.run(bare, ["cat-file", "-p", hold]).decode().splitlines()
               if x.startswith("parent ")]
    p.need(parents == ["parent " + source], "HOLD_REMOTE_PARENT")
    # Tree equality to the locally verified addition-only tree establishes the
    # entire diff, even for a shallow fresh readback. Read every member anew.
    rows = {path: git.run(bare, ["show", hold + ":" + path]) for path in members}
    p.need(rows == members, "HOLD_REMOTE_MEMBER_BYTES")
    inventory = {path: ("blob", "100644", p.blob(raw), len(raw)) for path, raw in rows.items()}
    by_blob = {p.blob(raw): raw for raw in rows.values()}
    repo = p.profile(project)[0]

    class LocalBlobs:
        def call(self, path, **kw):
            prefix = "repos/" + repo + "/git/blobs/"
            p.need(not kw and path.startswith(prefix) and path[len(prefix):] in by_blob,
                   "HOLD_READBACK_SCOPE")
            digest = path[len(prefix):]
            raw = by_blob[digest]
            return {"sha": digest, "size": len(raw), "encoding": "base64",
                    "content": base64.b64encode(raw).decode("ascii")}

    q = {"project": project, "version": version}
    for spec in specs:
        name = p.file_name(spec)
        raw = (p.read_base64_shards(LocalBlobs(), repo, inventory, spec, q)
               if name.endswith(".zip") else rows[spec["path"]])
        p.need(raw == originals[name] and p.blob(raw) == spec["blob"]
               and p.sha(raw) == spec["sha256"] and len(raw) == spec["bytes"],
               "HOLD_REMOTE_ORIGINAL")


def checked_ref(api, project, version, source, tree, main):
    repo, rid, ref = identity(project, version, source, tree)
    p.need(p.match(p.HEX, main), "HOLD_MAIN")
    p.need(p.scope(api, project) == repo, "HOLD_PRIVATE_SCOPE")
    p.commit_tree(api, repo, source, tree)
    p.main_is(api, repo, main)
    row = p.get(api, repo, "/git/ref/" + ref.removeprefix("refs/"))
    tip = row.get("object", {}).get("sha")
    p.need(row.get("ref") == ref and p.match(p.HEX, tip)
           and row.get("object", {}).get("type") == "commit", "HOLD_RESERVED_REF")
    return repo, rid, ref, tip


def check_reserved(api, project, version, source, tree, main):
    repo, rid, ref, tip = checked_ref(api, project, version, source, tree, main)
    p.need(tip == source, "HOLD_RESERVED_REF")
    return repo, rid, ref


def resume(api, token, work_parent, *, project, version, source, tree, main,
           originals, receipt, revalidate_admission):
    """Read-only continuation of an already attempted original retention.

    Call only after the owning workflow re-admits the exact old evidence,
    spool and recovery condition. The token need only read the same private
    repository. No push, reservation, rebuild, write retry or fallback.
    A still-reserved ref, changed source or any unexpected member fails closed.
    """
    p.need(callable(revalidate_admission) and isinstance(token, str) and bool(token),
           "HOLD_ADMISSION")
    revalidate_admission()
    repo, rid, ref, hold = checked_ref(api, project, version, source, tree, main)
    p.need(hold != source, "HOLD_RESUME_NOT_RETAINED")
    members, specs = original_members(project, version, source, tree, originals, receipt)
    remote = "https://github.com/" + repo + ".git"
    with tempfile.TemporaryDirectory(prefix="vf-private-hold-resume-",
                                     dir=private_parent(work_parent)) as tmp:
        git = Git(Path(tmp), token)
        bare = Path(tmp) / "readback.git"
        p.need(git.fetch(bare, remote, ref, depth=2) == hold, "HOLD_REMOTE_REF")
        hold_tree = git.run(bare, ["rev-parse", hold + "^{tree}"]).decode().strip()
        p.need(p.match(p.HEX, hold_tree), "HOLD_REMOTE_TREE")
        parents = [x for x in git.run(bare, ["cat-file", "-p", hold]).decode().splitlines()
                   if x.startswith("parent ")]
        p.need(parents == ["parent " + source], "HOLD_REMOTE_PARENT")
        p.need(git.run(bare, ["rev-parse", source + "^{tree}"]).decode().strip() == tree,
               "HOLD_SOURCE_TREE")
        # Full actual diff: exact additions, regular modes, immutable blob IDs.
        # NUL framing also rejects ambiguous filenames without decoding them.
        actual = git.run(bare, ["diff-tree", "--no-commit-id", "--raw", "--no-abbrev",
                                "--no-renames", "-r", "-z", tree, hold_tree])
        expected = {
            (":000000 100644 " + "0" * 40 + " " + p.blob(raw) + " A").encode()
            + b"\0" + path.encode()
            for path, raw in members.items()
        }
        fields = actual.split(b"\0")
        p.need(fields[-1] == b"" and len(fields) == 2 * len(expected) + 1
               and {fields[i] + b"\0" + fields[i+1]
                    for i in range(0, len(fields)-1, 2)} == expected,
               "HOLD_RESUME_DIFF")
        verify_readback(git, bare, source, hold, hold_tree, members, specs,
                        project, version, originals)
        revalidate_admission()
        p.need(checked_ref(api, project, version, source, tree, main) ==
               (repo, rid, ref, hold), "HOLD_REMOTE_DRIFT")
    return {"repository": repo, "repository_id": rid, "ref": ref, "source": source,
            "tree": tree, "hold": hold, "hold_tree": hold_tree, "assets": specs}


def private_parent(work_parent):
    parent = Path(work_parent)
    s = parent.lstat()
    p.need(stat.S_ISDIR(s.st_mode) and s.st_uid == os.geteuid()
           and stat.S_IMODE(s.st_mode) == 0o700 and parent.resolve() == parent.absolute(),
           "HOLD_WORKSPACE")
    return parent


def preflight(api, token, work_parent, *, project, version, source, tree, main,
              revalidate_admission):
    """Check the reserved exact ref and ordinary push route before a build.

    The existing owning preflight reserves the ref and rejects previous
    spools. Dry-run is not a write receipt or a promise of future permission.
    No remote originals or build are created here.
    """
    p.need(callable(revalidate_admission) and isinstance(token, str) and bool(token), "HOLD_ADMISSION")
    revalidate_admission()
    repo, _, ref = check_reserved(api, project, version, source, tree, main)
    remote = "https://github.com/" + repo + ".git"
    with tempfile.TemporaryDirectory(prefix="vf-private-hold-preflight-", dir=private_parent(work_parent)) as tmp:
        root = Path(tmp)
        git = Git(root, token)
        bare = root / "preflight.git"
        p.need(git.fetch(bare, remote, ref) == source
               and git.run(bare, ["rev-parse", source + "^{tree}"]).decode().strip() == tree,
               "HOLD_SOURCE_TREE")
        trial = git.run(bare, ["commit-tree", tree, "-p", source, "-m",
                              "synthetic private hold route preflight"]).decode().strip()
        p.need(p.match(p.HEX, trial), "HOLD_COMMIT")
        revalidate_admission()
        check_reserved(api, project, version, source, tree, main)
        git.run(bare, ["push", "--dry-run", "--porcelain", remote, trial + ":" + ref],
                network=True, timeout=180)
        check_reserved(api, project, version, source, tree, main)
    return {"repository": repo, "ref": ref, "source": source, "tree": tree,
            "dry_run": True, "originals_retained": False}


def retain(api, token, work_parent, *, project, version, source, tree, main,
           originals, receipt, revalidate_admission):
    """Write only a new child of an admitted source on its reserved hold ref.

    api must be the owning trusted read capability. revalidate_admission is
    the *existing* owning gate, not supplied by an Owner request or candidate.
    Caller retains the isolated original spool on any failure and clears it
    only after this function returns. Never retries a denied write.
    """
    p.need(callable(revalidate_admission) and isinstance(token, str) and bool(token), "HOLD_ADMISSION")
    revalidate_admission()
    repo, rid, ref = check_reserved(api, project, version, source, tree, main)
    members, specs = original_members(project, version, source, tree, originals, receipt)
    remote = "https://github.com/" + repo + ".git"
    parent = private_parent(work_parent)
    with tempfile.TemporaryDirectory(prefix="vf-private-hold-", dir=parent) as tmp:
        root = Path(tmp)
        git = Git(root, token)
        bare = root / "hold.git"
        p.need(git.fetch(bare, remote, ref) == source, "HOLD_REMOTE_RESERVED")
        hold, hold_tree = build_commit(git, bare, source, tree, members, project, version)
        revalidate_admission()
        check_reserved(api, project, version, source, tree, main)
        git.run(bare, ["push", "--porcelain", remote, hold + ":" + ref],
                network=True, timeout=300)
        readback = root / "readback.git"
        p.need(git.fetch(readback, remote, ref) == hold, "HOLD_REMOTE_REF")
        verify_readback(git, readback, source, hold, hold_tree, members, specs, project, version, originals)
        p.need(p.scope(api, project) == repo, "HOLD_PRIVATE_SCOPE")
        row = p.get(api, repo, "/git/ref/" + ref.removeprefix("refs/"))
        p.need(row.get("ref") == ref and row.get("object", {}).get("sha") == hold,
               "HOLD_REMOTE_DRIFT")
    return {"repository": repo, "repository_id": rid, "ref": ref, "source": source,
            "tree": tree, "hold": hold, "hold_tree": hold_tree, "assets": specs}
