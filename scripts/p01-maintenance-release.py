#!/usr/bin/env python3
from __future__ import annotations

import argparse
import importlib.util
import base64
import hashlib
import json
import re
import io
import stat
import subprocess
import sys
import zipfile
from pathlib import Path, PurePosixPath

SEMVER = re.compile(r"^\d+\.\d+\.\d+$")
PUBLIC_CONST = r"public const {name}='([^']*)';"
PRIVATE_CONST = r"private const {name}='([^']*)';"
UPDATER_PATHS = (
    "app/UpdateManager.php",
    "app/CoreUpdates/UpdateCore.php",
    "app/CoreUpdates/GitHubClient.php",
)

# Exception is limited to the one reviewed repository-rename transport transition.
# Ordinary maintenance releases still refuse *every* updater mechanism change.
P01_V518_RENAME_TRANSITION = {
    "source_version": "2.47.516",
    "version": "2.47.518",
    "source_tree": "a680d54940c79c43cda6bd374f89cfe0de0b2b94",
    "pinned_blobs": {
        "app/CoreUpdates/GitHubClient.php": "7b240d6450805966f7eb9e35a8f4a8778f36934a",
        "app/CoreUpdates/GitHubMajorReleaseMethods.php": "e477c9e94660bfba38e2412994e6275aaf27a061",
    },
}


def qualifies_v518_rename_only(args, target_files: dict[str, bytes],
                               *, expected: dict | None = None) -> bool:
    case = P01_V518_RENAME_TRANSITION if expected is None else expected
    if (args.version != case["version"]
            or args.source_version != case["source_version"]
            or args.target_tree != case["source_tree"]):
        return False
    for path, pinned_git_blob in case["pinned_blobs"].items():
        raw = target_files.get(path)
        if not isinstance(raw, bytes):
            return False
        git_blob = hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()
        if git_blob != pinned_git_blob:
            return False
    return True



def die(message: str) -> "NoReturn":
    raise SystemExit(message)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def safe_rel(rel: str) -> str:
    q = PurePosixPath(rel)
    if rel.startswith("/") or "\\" in rel or ".." in q.parts or str(q) != rel or rel in ("", "."):
        die(f"unsafe path: {rel}")
    return rel


def collect(root: Path) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    forbidden_parts = {"private", "private_data", "PRIVATE_DATA", "backups", "backup", "sessions", "tokens", "staging"}
    forbidden_suffixes = (".sqlite", ".sqlite3", ".db", ".log", ".env")
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.is_symlink():
            continue
        rel = p.relative_to(root).as_posix()
        safe_rel(rel)
        parts = PurePosixPath(rel).parts
        low = rel.lower()
        if any(part in forbidden_parts or part.startswith(".vfnav-data-") for part in parts):
            continue
        if low.endswith(forbidden_suffixes):
            continue
        out[rel] = p.read_bytes()
    return out


def parse_public(text: str, name: str) -> str:
    m = re.search(PUBLIC_CONST.format(name=re.escape(name)), text)
    if not m:
        die(f"missing public constant: {name}")
    return m.group(1)


def decode_private(text: str, name: str):
    m = re.search(PRIVATE_CONST.format(name=re.escape(name)), text)
    if not m:
        die(f"missing private constant: {name}")
    try:
        return json.loads(base64.b64decode(m.group(1)).decode())
    except Exception as exc:
        die(f"invalid private constant {name}: {exc}")


def replace_public(text: str, name: str, value: str) -> str:
    pattern = r"(public const " + re.escape(name) + r"=)'[^']*';"
    out, count = re.subn(pattern, lambda m: m.group(1) + "'" + value + "';", text, count=1)
    if count != 1:
        die(f"cannot replace public constant: {name}")
    return out


def replace_private(text: str, name: str, obj) -> str:
    encoded = base64.b64encode(
        json.dumps(obj, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode()
    ).decode()
    pattern = r"(private const " + re.escape(name) + r"=)'[^']*';"
    out, count = re.subn(pattern, lambda m: m.group(1) + "'" + encoded + "';", text, count=1)
    if count != 1:
        die(f"cannot replace private constant: {name}")
    return out


def zip_deterministic(path: Path, files: dict[str, bytes]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for rel in sorted(files):
            safe_rel(rel)
            info = zipfile.ZipInfo(rel, (2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (0o100644 & 0xFFFF) << 16
            info.create_system = 3
            z.writestr(info, files[rel])


def subset(files: dict[str, bytes], prefix: str) -> dict[str, str]:
    return {k: sha(v) for k, v in files.items() if k.startswith(prefix)}


# Self-upgrade is an explicitly reviewed, narrow source class, not a version
# exception. Keep the historical major/migration/auth/recovery engine outside it.
SELF_UPGRADE_PATHS = frozenset({
    "app/UpdateManager.php", "app/PermanentUpdateMethods.php",
    "app/CoreUpdates/GitHubClient.php", "app/CoreUpdates/UpdateCore.php",
    "app/CoreUpdates/PermanentGitHubClient.php",
    "app/CoreUpdates/PermanentGitHubTransport.php",
    "app/CoreUpdates/RepositoryIdentity.php", "app/CoreUpdates/UpdateAdapter.php",
})
# One narrowly reviewed historical-client bootstrap profile. The extra legacy
# transport trait is NOT added to the ordinary self-upgrade allowlist; only this
# exact v516 source, candidate, and original package identity may use it.
P01_V516_BOOTSTRAP_REVIEW = {
    "schema": "p01-reviewed-updater-self-upgrade/v1",
    "source_version": "2.47.516",
    "version": "2.47.519",
    "source": "ab49e83c4715cc9246c4333679fc5388e554cc98",
    "source_tree": "20820cabb6c018e7e2f34bfa04dcc7e604835de3",
    "target_sha": "fe8d2567b0bfae188f46274582c988848ff8a144",
    "target_tree": "e5d85c880f2b7c4264d87a65d2e933843db64135",
    "release_id": 450865608,
    "full": {
        "id": 766156722,
        "bytes": 1874648,
        "sha256": "016edb85c7cfa48bf939d69fce1f0925f6f50647fded286a5b6df3789ca580ce",
    },
    "update": {
        "id": 766156724,
        "bytes": 4058614,
        "sha256": "962a3b084b5bf2294baa092bb1098b6ea8f52b999bf24dcb92a0064ddad325a8",
    },
    "changes": {
        "app/CoreUpdates/GitHubClient.php": "13c8f43f545561c9f7943d03da89d6e86caa200b",
        "app/CoreUpdates/GitHubMajorReleaseMethods.php": "e477c9e94660bfba38e2412994e6275aaf27a061",
        "app/CoreUpdates/PermanentGitHubClient.php": "b7f4450dfd00eeb519b9691fd77a400e5fa3524d",
        "app/CoreUpdates/PermanentGitHubTransport.php": "cb5664e51e8a6cdadcf9803572b98b086556de2f",
        "app/CoreUpdates/RepositoryIdentity.php": "07a30f845a70a53c1b1e9b19827f925392b6c542",
        "app/CoreUpdates/UpdateAdapter.php": "94b97a018d4266bf568e3963c8cc412b1d37d1ac",
        "app/CoreUpdates/UpdateCore.php": "0225bc8ca6b0869c49f859641e3265eb1d553cd7",
        "app/PermanentUpdateMethods.php": "f1e63f05b9d035140d725b70d5d570ea93bab7c0",
        "app/UpdateManager.php": "5dbf57502af0ee4fc49c46e186921aea25b32090",
    },
}
VERSION_PATHS = frozenset({"VERSION.txt", "app/bootstrap.php"})
SHA1 = re.compile(r"[0-9a-f]{40}")
SHA256 = re.compile(r"[0-9a-f]{64}")
MAX_ARCHIVE = 100 * 1024 * 1024
MAX_EXPANDED = 256 * 1024 * 1024


def git_blob(raw: bytes) -> str:
    return hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()


def exact_json(raw):
    def pairs(items):
        result = {}
        for k, v in items:
            if k in result:
                die("duplicate review key")
            result[k] = v
        return result
    return json.loads(raw, object_pairs_hook=pairs)


# The historical runtime/asset exception remains pinned. Only an explicitly
# bound bootstrap script revision may vary, and only in inspection.
LEGACY_BOOTSTRAP_PATH = "scripts/p01_v516_repository_id_bootstrap.php"
LEGACY_BOOTSTRAP_ANCHOR_BLOB = "a6282c94ac0e76f823521dfb5e7fc61ef4198dca"


def is_v516_bootstrap_review(q):
    if q == P01_V516_BOOTSTRAP_REVIEW:
        return True
    if not isinstance(q, dict) or set(q) != set(P01_V516_BOOTSTRAP_REVIEW) | {"bootstrap_script_blob"}:
        return False
    return (all(isinstance(q[k], str) and SHA1.fullmatch(q[k])
                for k in ("target_sha", "target_tree", "bootstrap_script_blob"))
            and all(q[k] == v for k, v in P01_V516_BOOTSTRAP_REVIEW.items()
                    if k not in ("target_sha", "target_tree")))


def verify_legacy_bootstrap_revision(root, q, inspect_only):
    if not is_v516_bootstrap_review(q):
        return
    if not inspect_only:
        die("legacy bootstrap requires inspection only")
    anchor = P01_V516_BOOTSTRAP_REVIEW["target_sha"]
    if git(root, "rev-parse", anchor + "^{tree}").decode().strip() != P01_V516_BOOTSTRAP_REVIEW["target_tree"]:
        die("reviewed bootstrap anchor tree mismatch")
    if git(root, "merge-base", anchor, q["target_sha"]).decode().strip() != anchor:
        die("reviewed bootstrap revision ancestry mismatch")
    delta = git(root, "diff", "--no-renames", "--name-status", anchor, q["target_sha"]).decode().strip()
    if delta not in ("", "M\t" + LEGACY_BOOTSTRAP_PATH):
        die("reviewed bootstrap revision outside exact script scope")
    expected = q.get("bootstrap_script_blob", LEGACY_BOOTSTRAP_ANCHOR_BLOB)
    for ref, pinned in ((anchor, LEGACY_BOOTSTRAP_ANCHOR_BLOB), (q["target_sha"], expected)):
        entry = git(root, "ls-tree", ref, "--", LEGACY_BOOTSTRAP_PATH).decode().strip()
        if entry != "100644 blob " + pinned + "\t" + LEGACY_BOOTSTRAP_PATH:
            die("reviewed bootstrap script blob mismatch")
    script = root / LEGACY_BOOTSTRAP_PATH
    if script.is_symlink() or not script.is_file() or git_blob(script.read_bytes()) != expected:
        die("reviewed bootstrap checked out bytes mismatch")


# Exact v520 maintenance scope: the existing history display is paired with
# the existing updater's standalone CLI history helper. No general UI or
# updater path admission expansion, no credential-bearing candidate runtime.
P01_V520_HISTORY_REVIEW = {
    "schema": "p01-reviewed-updater-self-upgrade/v1",
    "source_version": "2.47.519",
    "version": "2.47.520",
    "source": "0f017924aa85ad2b469681a5fbd53b87d342f01a",
    "source_tree": "74405d15a211389ab36f00783df2ca67e8125202",
    "target_sha": "1cd1229765a3965d9578e2fd8b991c650b555a07",
    "target_tree": "c8876c2a1a5472ac330edc3ebbbeb69b1c23cfb8",
    "release_id": 481429158,
    "full": {
        "id": 878999226,
        "bytes": 1892346,
        "sha256": "57948799941daf04c9fc7e2bba204801638b2149ae5cee72816b0b7439f6f676"
    },
    "update": {
        "id": 878999301,
        "bytes": 4094111,
        "sha256": "a1144658444f46d4843b21e84e535e30a0398454766dbefb3f5f3370322e22df"
    },
    "changes": {
        "app/UpdateManager.php": "12f2c41abea4e3fb87ece4933934bcb0ec08406c",
        "assets/update-core.js": "f31e34f2620dae38f061622db033d344b54ec277"
    }
}

def is_v520_history_review(q):
    return q == P01_V520_HISTORY_REVIEW


P01_V521_REVIEW = {
    "schema": "p01-reviewed-updater-self-upgrade/v1",
    "source_version": "2.47.520",
    "version": "2.47.521",
    "source": "1cd1229765a3965d9578e2fd8b991c650b555a07",
    "source_tree": "c8876c2a1a5472ac330edc3ebbbeb69b1c23cfb8",
    "target_sha": "2d06301c38477f1929c8b7dcc2c787ad42e0079d",
    "target_tree": "7015edcbf2e4927874e8a04a01a54fd37adbeab0",
    "release_id": 481889905,
    "full": {
        "id": 880420323,
        "bytes": 1892929,
        "sha256": "24480bdc54ef2790ddebbc64735d5740f2ad1423ba306a7f91f6b09c38867f47"
    },
    "update": {
        "id": 880420388,
        "bytes": 4096266,
        "sha256": "3bf86c023a55d92591c98890b5eefb236d85744d829db2dd45b29af5b4399149"
    },
    "changes": {
        "app/JobManager.php": "02540b79db2404f72108568c1d7e723b40dc8b3f",
        "app/Platform/Barrier.php": "30c3e1d6b7ad8085a41cc15e67eb4253cb7e4ad0",
        "app/UpdateFailureMethods.php": "13da145579a0593c9276b8f198e9263bd90c5b8d",
        "app/UpdateManager.php": "bd8beca7b55fa50e088c0857477731f7701fa041",
        "assets/auto-tasks.js": "1e6af55a29989726b8758445ca3cd527bd59f1e6",
        "assets/update-core.js": "93282e0495d3be1c36a7b5f7372e18f216f1fa9d",
        "cli/worker.php": "8bb5aa0d66b5b512165ad229b6beb030f1181b61"
    }
}
P01_V521_OLDER = {
    "source_version": "2.47.519",
    "source": "0f017924aa85ad2b469681a5fbd53b87d342f01a",
    "source_tree": "74405d15a211389ab36f00783df2ca67e8125202",
    "release_id": 481429158,
    "full": {
        "id": 878999226,
        "bytes": 1892346,
        "sha256": "57948799941daf04c9fc7e2bba204801638b2149ae5cee72816b0b7439f6f676"
    },
    "update": {
        "id": 878999301,
        "bytes": 4094111,
        "sha256": "a1144658444f46d4843b21e84e535e30a0398454766dbefb3f5f3370322e22df"
    }
}

def is_v521_review(q):
    return q == P01_V521_REVIEW


def reviewed_inputs(path: Path) -> dict:
    q = exact_json(path.read_bytes())
    fields = {
        "schema", "source_version", "version", "source", "source_tree",
        "target_sha", "target_tree", "release_id", "full", "update", "changes",
    }
    if not isinstance(q, dict) or set(q) not in (fields, fields | {"bootstrap_script_blob"}) or q["schema"] != "p01-reviewed-updater-self-upgrade/v1":
        die("invalid reviewed self-upgrade input fields")
    if not all(isinstance(q[k], str) and SEMVER.fullmatch(q[k]) for k in ("source_version", "version")):
        die("invalid reviewed version")
    if not all(isinstance(q[k], str) and SHA1.fullmatch(q[k]) for k in (
            "source", "source_tree", "target_sha", "target_tree")) or q["source"] == q["target_sha"]:
        die("invalid reviewed source identity")
    if type(q["release_id"]) is not int or q["release_id"] <= 0:
        die("invalid predecessor release id")
    for key in ("full", "update"):
        a = q[key]
        if not isinstance(a, dict) or set(a) != {"id", "bytes", "sha256"} or (
                type(a["id"]) is not int or a["id"] <= 0 or
                type(a["bytes"]) is not int or not 0 < a["bytes"] <= MAX_ARCHIVE or
                not isinstance(a["sha256"], str) or not SHA256.fullmatch(a["sha256"])):
            die("invalid predecessor asset identity")
    if q["full"]["id"] == q["update"]["id"]:
        die("duplicate predecessor asset id")
    changes = q["changes"]
    if not isinstance(changes, dict) or not changes:
        die("reviewed updater path outside safety boundary")
    if ("bootstrap_script_blob" in q or q["target_sha"] == P01_V516_BOOTSTRAP_REVIEW["target_sha"] or
            "app/CoreUpdates/GitHubMajorReleaseMethods.php" in changes):
        if not is_v516_bootstrap_review(q):
            die("reviewed legacy v516 bootstrap profile mismatch")
    elif not set(changes) <= SELF_UPGRADE_PATHS and not is_v520_history_review(q) and not is_v521_review(q):
        die("reviewed updater path outside safety boundary")
    if not all(isinstance(v, str) and SHA1.fullmatch(v) for v in changes.values()):
        die("invalid reviewed updater blob")
    return q


def checked_archive(path: Path, expected: dict) -> bytes:
    if not path.is_file() or path.is_symlink() or path.stat().st_size != expected["bytes"]:
        die("historical archive size/path mismatch")
    raw = path.read_bytes()
    if sha(raw) != expected["sha256"]:
        die("historical archive SHA256 mismatch")
    return raw


def protected_path(rel: str) -> bool:
    parts = PurePosixPath(rel.lower()).parts
    return (any(p in {"private", "private_data", "backups", "backup", "sessions",
                      "tokens", "staging", ".git"} or p.startswith(".vfnav-data-") for p in parts)
            or parts[-1] == ".runtime.php" or rel.lower().endswith(
                (".sqlite", ".sqlite3", ".db", ".log", ".env")))


def archive_files(raw: bytes) -> dict[str, bytes]:
    result = {}
    total = 0
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos = z.infolist()
        if not infos or len(infos) > 20000:
            die("historical archive inventory limit")
        for info in infos:
            name = safe_rel(info.filename)
            mode = stat.S_IFMT(info.external_attr >> 16)
            if (name in result or info.is_dir() or mode not in (0, stat.S_IFREG)
                    or info.flag_bits & 1 or protected_path(name)
                    or not 0 <= info.file_size <= MAX_EXPANDED):
                die("unsafe historical archive member")
            total += info.file_size
            if total > MAX_EXPANDED:
                die("historical archive expanded limit")
            result[name] = z.read(info)
            if len(result[name]) != info.file_size:
                die("historical archive member size mismatch")
    return result


def load_predecessor(q: dict, full: Path, update: Path):
    files = archive_files(checked_archive(full, q["full"]))
    atomic = archive_files(checked_archive(update, q["update"]))
    name = "repair-v" + q["source_version"] + ".php"
    if set(atomic) != {name}:
        die("historical UPDATE inventory mismatch")
    return files, atomic[name].decode("utf-8")


def git(root: Path, *args: str) -> bytes:
    env = {k: v for k, v in __import__("os").environ.items()
           if k in ("PATH", "HOME", "LANG", "TMPDIR")}
    p = subprocess.run(["git", "-C", str(root), *args], env=env,
                       capture_output=True, timeout=60)
    if p.returncode:
        die("reviewed git identity unavailable")
    return p.stdout


def git_files(root: Path, commit: str) -> dict[str, str]:
    entries = {}
    for row in git(root, "ls-tree", "-r", "-z", commit, "--", "src").split(b"\0"):
        if not row:
            continue
        meta, path = row.split(b"\t", 1)
        mode, kind, blob = meta.decode("ascii").split()
        rel = path.decode("utf-8").removeprefix("src/")
        safe_rel(rel)
        if mode not in ("100644", "100755") or kind != "blob" or protected_path(rel):
            die("reviewed source contains unsafe tracked runtime path")
        entries[rel] = blob
    if not entries:
        die("empty reviewed runtime tree")
    return entries


def reviewed_source(args, q: dict, candidate: Path, candidate_all: dict[str, bytes]):
    if any(getattr(args, k) != q[k] for k in (
            "version", "source_version", "target_sha", "target_tree")):
        die("reviewed request/CLI identity mismatch")
    source_v = tuple(map(int, q["source_version"].split(".")))
    target_v = tuple(map(int, q["version"].split(".")))
    if target_v < source_v or (target_v == source_v and not args.inspect_only):
        die("self-upgrade requires a distinct newer version")
    root = candidate.parent
    if candidate.name != "src" or git(root, "rev-parse", "--show-toplevel").decode().strip() != str(root):
        die("reviewed candidate must be exact repository src")
    for ref, tree in ((q["source"], q["source_tree"]), (q["target_sha"], q["target_tree"])):
        if git(root, "rev-parse", ref + "^{tree}").decode().strip() != tree:
            die("reviewed Git tree mismatch")
    if (git(root, "rev-parse", "HEAD").decode().strip() != q["target_sha"]
            or git(root, "status", "--porcelain", "--untracked-files=all")
            or git(root, "merge-base", q["source"], q["target_sha"]).decode().strip() != q["source"]):
        die("reviewed candidate HEAD/ancestry/cleanliness mismatch")
    if (git(root, "show", q["source"] + ":VERSION").strip() != q["source_version"].encode()
            or (root / "VERSION").read_bytes().strip() != q["version"].encode()):
        die("reviewed root VERSION mismatch")
    verify_legacy_bootstrap_revision(root, q, args.inspect_only)
    before, after = git_files(root, q["source"]), git_files(root, q["target_sha"])
    if set(candidate_all) != set(after) or any(git_blob(raw) != after[path]
                                               for path, raw in candidate_all.items()):
        die("reviewed candidate files differ from tracked runtime tree")
    changes = {k for k in set(before) | set(after) if before.get(k) != after.get(k)}
    expected = set(q["changes"]) | (set(VERSION_PATHS) if target_v > source_v else set())
    if changes != expected or any(after.get(k) != v for k, v in q["changes"].items()):
        die("reviewed Git runtime delta mismatch")
    if target_v > source_v:
        old = git(root, "show", q["source"] + ":src/app/bootstrap.php")
        line = ("define('VF_VERSION', '" + q["source_version"] + "');").encode()
        new = ("define('VF_VERSION', '" + q["version"] + "');").encode()
        if old.count(line) != 1 or old.replace(line, new, 1) != candidate_all["app/bootstrap.php"]:
            die("bootstrap contains more than reviewed version change")
        if candidate_all["VERSION.txt"].strip() != q["version"].encode():
            die("reviewed runtime VERSION mismatch")
    return before, after


def reviewed_manifest_identity(q, inspect_only, manifest, old_schema, old_target, root):
    common = (manifest.get("source_commit") == q["source"]
              and manifest.get("runtime_data_included") is False
              and str(manifest.get("schema_version", "")) == old_schema)
    if common and manifest.get("source_tree") == q["source_tree"]:
        return
    # The issued v516 bridge builder copied the v515 manifest and updated
    # source_commit but did not replace source_tree. The v515 official tag and
    # tree are independently bound below, as is the current v516 Git source
    # by reviewed_source + download_reviewed_predecessor. Do not treat the
    # inherited field as the v516 tree or allow any arbitrary tree mismatch.
    prior_source = "ddd9d5dd0325772e2741d7a9e498b043e964c310"
    prior_tree = "e61ab637c067a8d061d166371af94c46f4424b6b"
    bridge = manifest.get("bridge")
    if (inspect_only and is_v516_bootstrap_review(q) and common
            and manifest.get("source_tree") == prior_tree
            and manifest.get("source_version") == "2.47.515"
            and manifest.get("version") == "2.47.516"
            and manifest.get("release_type") == "P01_PHP_MAJOR_BRIDGE"
            and manifest.get("stage") == "OFFICIAL_ARTIFACT_CONTENT"
            and manifest.get("deployable") is True
            and manifest.get("schema_change") is False
            and manifest.get("schema_migrations") == []
            and isinstance(bridge, dict)
            and bridge.get("from_version") == "2.47.515"
            and bridge.get("bridge_version") == "2.47.516"
            and bridge.get("production_authorized") is False
            and manifest.get("runtime_files") == old_target
            and manifest.get("runtime_hashed_file_count") == len(old_target)
            and git(root, "rev-parse", "refs/tags/v2.47.515^{commit}").decode().strip() == prior_source
            and git(root, "rev-parse", prior_source + "^{tree}").decode().strip() == prior_tree
            and git(root, "merge-base", prior_source, q["source"]).decode().strip() == prior_source):
        print("P01_V516_HISTORICAL_MANIFEST_LINEAGE=PASS", flush=True)
        return
    die("reviewed predecessor release manifest identity mismatch")


def legacy_inspect_projection(q, inspect_only, baseline_all, source_files,
                              target_files, before, after):
    # Actual original-byte evidence: SYS03 Run 49238171037 / Job 151477969658.
    # One unchanged tracked path (ordinal 74 of 494) is absent from the
    # issued v516 FULL and Atomic target ledger. Retain that historical
    # absence ONLY in the exact legacy-bootstrap inspection. No packaging,
    # ordinary reviewed upgrade, or other source is admitted by this rule.
    if not inspect_only or not is_v516_bootstrap_review(q):
        return target_files
    names = sorted(set(before) | set(after))
    if len(names) != 494:
        die("reviewed legacy tracked inventory mismatch")
    rel = names[74]
    pinned = "d8774e60847bd87da77a6444a39353081ad5d8a4"
    if (before.get(rel) != pinned or after.get(rel) != pinned
            or rel in baseline_all or rel in source_files
            or rel in q["changes"] or rel in VERSION_PATHS
            or protected_path(rel) or rel not in target_files
            or git_blob(target_files[rel]) != pinned):
        die("reviewed legacy historical omission mismatch")
    projected = dict(target_files)
    del projected[rel]
    # The existing full runtime delta and blob checks must still pass on this
    # projection. This never changes source, archives or any installed file.
    print("P01_V516_EXACT_HISTORICAL_OMISSION=PASS", flush=True)
    return projected


def installed_delta_receipt(q, source_files, target_files, before, after):
    """Public-safe diagnostic: identify tracked paths by exact Git-tree ordinal.
    No private names, contents, or file hashes leave the temporary workspace.
    Known public metadata names already used by this builder are safe labels.
    """
    expected = set(q["changes"])
    if q["version"] != q["source_version"]:
        expected |= set(VERSION_PATHS)
    delta = {k for k in set(source_files) | set(target_files)
             if source_files.get(k) != target_files.get(k)} - {"release-manifest.json"}
    tracked = {name: i for i, name in enumerate(sorted(set(before) | set(after)))}
    installed = {name: i for i, name in enumerate(sorted(source_files))}
    safe_names = set(q["changes"]) | set(VERSION_PATHS) | {
        "release-manifest.json", "FULL-PACKAGE-NOTES.txt"
    }
    def row(k, kind):
        old = source_files.get(k)
        relation = ("missing" if old is None else
                    "untracked" if k not in before else
                    "matches_git" if git_blob(old) == before[k] else "differs_git")
        return {
            "kind": kind,
            "tracked_index": tracked.get(k, -1),
            "installed_index": installed.get(k, -1),
            "path": k if k in safe_names else "",
            "old_relation": relation,
            "target_present": k in target_files,
            "git_changed": before.get(k) != after.get(k),
        }
    return {
        "expected": len(expected), "actual": len(delta),
        "tracked_count": len(tracked), "installed_count": len(installed),
        "unexpected": [row(k, "extra") for k in sorted(delta - expected)],
        "missing": [row(k, "missing") for k in sorted(expected - delta)],
    }


def validate_runtime_delta(q, source_files, target_files, before, after):
    # The predecessor repair's actual target manifest is the installed-file
    # authority. Generated release-manifest.json is rebuilt below, never used
    # to hide another runtime change.
    delta = {k for k in set(source_files) | set(target_files)
             if source_files.get(k) != target_files.get(k)} - {"release-manifest.json"}
    expected = set(q["changes"])
    if q["version"] != q["source_version"]:
        expected |= set(VERSION_PATHS)
    if delta != expected:
        if is_v516_bootstrap_review(q):
            print("P01_REVIEWED_INSTALLED_DELTA=" + json.dumps(
                installed_delta_receipt(q, source_files, target_files, before, after),
                separators=(",", ":")), flush=True)
        die("reviewed installed runtime delta mismatch")
    for k in expected:
        old = source_files.get(k)
        new = target_files.get(k)
        if ((old is None) != (k not in before)
                or (old is not None and git_blob(old) != before[k])
                or new is None or git_blob(new) != after[k]):
            die("reviewed installed runtime blob mismatch")
    if any(protected_path(k) for k in set(source_files) | set(target_files)):
        die("protected runtime path in reviewed self-upgrade")


def ordinary_updater_changes(source_files, target_files):
    return sorted(k for k in set(source_files) | set(target_files)
                  if (k in UPDATER_PATHS or k in SELF_UPGRADE_PATHS
                      or k.startswith("app/CoreUpdates/")
                      or re.fullmatch(r"app/(?:Update|PermanentUpdate|AtomicRuntime)[A-Za-z0-9_]*\.php", k))
                  and source_files.get(k) != target_files.get(k))


def download_reviewed_predecessor(q, out: Path):
    # Existing registered Private Read only. The shared Publisher's proven
    # read-only GitHub transport has no write method available to this phase.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from scripts import shared_private_publisher as p
    api = p.ReadOnly()
    repo = p.scope(api, "APP01")
    tag = "v" + q["source_version"]
    p.tag_identity(api, repo, tag, q["source"])
    p.commit_tree(api, repo, q["source"], q["source_tree"])
    rel = p.get(api, repo, "/releases/tags/" + tag)
    if (rel.get("id") != q["release_id"] or rel.get("tag_name") != tag
            or rel.get("draft") is not False or rel.get("prerelease") is not False):
        die("historical release identity mismatch")
    names = {"full": "VF-Start-V" + q["source_version"] + "-FULL.zip",
             "update": "VF_Start_V" + q["source_version"] + "_UPDATE.zip"}
    if len(rel.get("assets", [])) != 2 or {a.get("name") for a in rel["assets"]} != set(names.values()):
        die("historical release asset inventory mismatch")
    out.mkdir(mode=0o700, exist_ok=False)
    for key, name in names.items():
        a = next(a for a in rel["assets"] if a["name"] == name)
        spec = q[key]
        aid = p.asset_receipt(a, name, spec, spec["id"])
        raw = p.remote_bytes(api, repo, aid, spec)
        p.write_private(out / name, raw)
    load_predecessor(q, out / names["full"], out / names["update"])
    print("P01_REVIEWED_PREDECESSOR_REMOTE_BYTES=PASS;ASSETS=2;WRITES=0")


def read_inputs_main():
    ap = argparse.ArgumentParser(description="Read exact already-issued P01 predecessor assets; never publish.")
    ap.add_argument("--review", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args(sys.argv[2:])
    download_reviewed_predecessor(reviewed_inputs(Path(args.review)), Path(args.out).resolve())


def main() -> None:
    ap = argparse.ArgumentParser(description="Build one P01 no-schema maintenance release from the prior formal release bytes.")
    ap.add_argument("--candidate", required=True)
    ap.add_argument("--baseline-full", required=True)
    ap.add_argument("--baseline-repair", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--version", required=True)
    ap.add_argument("--source-version", required=True)
    ap.add_argument("--target-sha", required=True)
    ap.add_argument("--target-tree", required=True)
    ap.add_argument("--updater-review", help="Exact reviewed self-upgrade input JSON; baseline arguments are original ZIPs")
    ap.add_argument("--inspect-only", action="store_true", help="Verify exact reviewed inputs; never build artifacts")
    args = ap.parse_args()
    if args.inspect_only and not args.updater_review:
        die("inspect-only requires reviewed self-upgrade input")

    if not SEMVER.fullmatch(args.version) or not SEMVER.fullmatch(args.source_version):
        die("version must be x.y.z")
    if not re.fullmatch(r"[0-9a-f]{40}", args.target_sha):
        die("target sha must be 40 lowercase hex")
    if not re.fullmatch(r"[0-9a-f]{40}", args.target_tree):
        die("target tree must be 40 lowercase hex")

    candidate = Path(args.candidate).resolve()
    baseline = Path(args.baseline_full).resolve()
    baseline_repair = Path(args.baseline_repair).resolve()
    out = Path(args.out).resolve()
    q = reviewed_inputs(Path(args.updater_review)) if args.updater_review else None
    candidate_all = collect(candidate)
    if q:
        before, after = reviewed_source(args, q, candidate, candidate_all)
        baseline_all, old = load_predecessor(q, baseline, baseline_repair)
    else:
        baseline_all = collect(baseline)
        if not baseline_repair.is_file():
            die("baseline repair script missing")
        old = baseline_repair.read_text(encoding="utf-8")

    if candidate_all.get("VERSION.txt", b"").strip() != args.version.encode():
        die("candidate VERSION.txt mismatch")
    if baseline_all.get("VERSION.txt", b"").strip() != args.source_version.encode():
        die("baseline FULL VERSION.txt mismatch")
    if "release-manifest.json" not in baseline_all:
        die("baseline FULL release-manifest.json missing")
    old_target_version = parse_public(old, "TARGET_VERSION")
    old_schema = parse_public(old, "TARGET_SCHEMA")
    if old_target_version != args.source_version:
        die(f"baseline repair target {old_target_version} != source version {args.source_version}")

    old_target = decode_private(old, "TARGET_MANIFEST")
    if not isinstance(old_target, dict) or not old_target:
        die("baseline TARGET_MANIFEST invalid")

    missing = sorted(k for k in old_target if k not in baseline_all)
    if missing:
        die("baseline FULL misses prior Atomic target files: " + ",".join(missing[:10]))
    for rel, expected in old_target.items():
        if sha(baseline_all[rel]) != expected:
            die("baseline FULL bytes do not match prior Atomic target: " + rel)

    source_files = {k: baseline_all[k] for k in sorted(old_target)}
    source_profiles=None
    if q and is_v521_review(q):
        # Both actual immutable FULLs must match their own issued UPDATE
        # target ledger in full, with the same schema and exact inventory.
        older=P01_V521_OLDER
        v=older["source_version"]
        alternate_dir=baseline.parent.parent/"older-originals"
        old_files,old_repair=load_predecessor(older,alternate_dir/("VF-Start-V"+v+"-FULL.zip"),
                                      alternate_dir/("VF_Start_V"+v+"_UPDATE.zip"))
        old_profile=decode_private(old_repair,"TARGET_MANIFEST")
        old_release=exact_json(old_files["release-manifest.json"])
        if (parse_public(old_repair,"TARGET_VERSION")!=v or parse_public(old_repair,"TARGET_SCHEMA")!=old_schema
                or old_files.get("VERSION.txt",b"").strip()!=v.encode()
                or old_release.get("version")!=v or old_release.get("source_commit")!=older["source"]
                or old_release.get("source_tree")!=older["source_tree"]
                or old_release.get("runtime_data_included") is not False
                or str(old_release.get("schema_version",""))!=old_schema
                or set(old_profile)!=set(old_target)
                or any(k not in old_files or sha(old_files[k])!=digest for k,digest in old_profile.items())
                or git(candidate.parent,"rev-parse",older["source"]+"^{tree}").decode().strip()!=older["source_tree"]
                or git(candidate.parent,"merge-base",older["source"],q["target_sha"]).decode().strip()!=older["source"]):
            die("reviewed secondary predecessor identity mismatch")
        if subset(old_files,"migrations/")!=subset(source_files,"migrations/"):
            die("reviewed secondary predecessor schema delta")
        source_profiles={v:old_profile}
        print("P01_V521_DUAL_OFFICIAL_SOURCE_LEDGERS=PASS",flush=True)
    package_only = set(baseline_all) - set(old_target)
    target_files = {k: v for k, v in candidate_all.items() if k not in package_only}
    if q:
        target_files = legacy_inspect_projection(
            q, args.inspect_only, baseline_all, source_files,
            target_files, before, after)

    # Maintenance path deliberately rejects Schema/Migration and updater-mechanism changes.
    if subset(source_files, "migrations/") != subset(target_files, "migrations/"):
        die("maintenance release cannot change migrations")
    modified_updaters = ordinary_updater_changes(source_files, target_files)
    rename_exception = False
    if q:
        validate_runtime_delta(q, source_files, target_files, before, after)
        expected_updaters = set(q["changes"])
        if is_v520_history_review(q):
            expected_updaters.remove("assets/update-core.js")
        if is_v521_review(q):
            expected_updaters={"app/UpdateManager.php","app/UpdateFailureMethods.php"}
        if set(modified_updaters) != expected_updaters:
            die("reviewed updater mechanism delta mismatch")
    elif modified_updaters:
        legacy = [rel for rel in UPDATER_PATHS if source_files.get(rel) != target_files.get(rel)]
        if (legacy != ["app/CoreUpdates/GitHubClient.php"]
                or not set(modified_updaters) <= set(P01_V518_RENAME_TRANSITION["pinned_blobs"])
                or not qualifies_v518_rename_only(args, target_files)):
            die("maintenance release cannot change updater mechanism: "
                + ",".join(modified_updaters))
        rename_exception = True
        print("P01_V518_EXACT_RENAME_TRANSPORT_EXCEPTION=PASS")

    baseline_manifest = json.loads(baseline_all["release-manifest.json"].decode("utf-8"))
    if str(baseline_manifest.get("version", "")) != args.source_version:
        die("baseline release manifest version mismatch")
    baseline_schema = str(baseline_manifest.get("schema_version", ""))
    if baseline_schema and baseline_schema != old_schema:
        die("baseline release manifest schema mismatch")
    if q:
        reviewed_manifest_identity(q, args.inspect_only, baseline_manifest,
                                   old_schema, old_target, candidate.parent)
        print("P01_REVIEWED_UPDATER_INPUTS=PASS;MACHINE_ACCEPTANCE=NOT_RUN")
        if args.inspect_only:
            return
        if out.exists():
            die("reviewed candidate output directory must be new")
    out.mkdir(parents=True, exist_ok=not bool(q))

    runtime_identity = dict(target_files)
    runtime_identity.pop("release-manifest.json", None)

    formal = dict(baseline_manifest)
    formal.update({
        "project": "VF Start",
        "project_id": "P01",
        "project_slug": "vf-start",
        "version": args.version,
        "source_version": args.source_version,
        "release_type": "formal-maintenance-release",
        "stage": "FORMAL_ARTIFACT_CANDIDATE_GATE" if q else "FORMAL_RELEASE",
        "deployable": True,
        "source_commit": args.target_sha,
        "source_tree": args.target_tree,
        "schema_version": old_schema,
        "schema_change": False,
        "schema_migrations": [],
        "runtime_data_included": False,
        "seed_user_business_data_included": False,
        "runtime_hashed_file_count": len(runtime_identity),
        "runtime_files": {k: sha(v) for k, v in sorted(runtime_identity.items())},
        "maintenance_release": {
            "schema_unchanged": True,
            "migrations_unchanged": True,
            "updater_mechanism_unchanged": not bool(modified_updaters),
            "exact_approved_rename_transport_only": rename_exception,
            "reviewed_updater_self_upgrade": bool(q),
            "atomic_interruption_recovery": True,
            "builder": "core-free-runner-public/scripts/p01-maintenance-release.py",
        },
    })
    if q:
        formal.update({"release_authorized": False, "machine_acceptance": "NOT_RUN"})
        if is_v521_review(q):formal["supported_from"]=["2.47.519","2.47.520"]
    release_manifest_bytes = (json.dumps(formal, ensure_ascii=False, indent=2) + "\n").encode()
    target_files["release-manifest.json"] = release_manifest_bytes

    source_manifest = {k: sha(v) for k, v in sorted(source_files.items())}
    target_manifest = {k: sha(v) for k, v in sorted(target_files.items())}
    payload = {k: base64.b64encode(v).decode() for k, v in sorted(target_files.items())}
    removed = sorted(set(source_manifest) - set(target_manifest))

    # The published 2.47.491 repair is the source-file authority, but it is
    # not a safe executable template for the next candidate: it lacks the
    # interruption journal/recovery implementation. Build from the existing
    # public journal-capable Atomic engine, never silently downgrade to old.
    engine = Path(__file__).with_name("p01-build-release-v2.py")
    spec = importlib.util.spec_from_file_location("p01_journal_atomic", engine)
    if spec is None or spec.loader is None:
        die("journal-capable Atomic engine unavailable")
    atomic_module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(atomic_module)
    repair = atomic_module.build_repair(source_files, target_files, "",
                                        standalone_history=bool(q and (is_v520_history_review(q) or is_v521_review(q))),
                                        source_profiles=source_profiles)
    repair = replace_public(repair, "SOURCE_VERSION", args.source_version)
    repair = replace_public(repair, "TARGET_VERSION", args.version)
    repair = replace_public(repair, "TARGET_SCHEMA", old_schema)
    for name, obj in (
        ("SOURCE_MANIFEST", source_manifest),
        ("TARGET_MANIFEST", target_manifest),
        ("PAYLOAD", payload),
        ("REMOVED", removed),
        ("SOURCE_ALTERNATES", {}),
    ):
        repair = replace_private(repair, name, obj)
    for guard in ("recoverInterrupted", "journalPath", "VF_ATOMIC_TEST_HARD_EXIT_AFTER_APPLY"):
        if guard not in repair:
            die("Atomic interruption recovery engine missing: " + guard)

    repair_name = f"repair-v{args.version}.php"
    repair_bytes = repair.encode("utf-8")

    full_files = dict(candidate_all)
    full_files["release-manifest.json"] = release_manifest_bytes
    full_files["FULL-PACKAGE-NOTES.txt"] = (
        f"VF Start V{args.version} FINAL FULL\n\n"
        "FULL = clean first-install package.\n"
        "No live SQLite, private data, backup, log, session, token, secret, repair or staging data is included.\n"
        f"Existing V{args.source_version} installations must use the formal Atomic UPDATE instead of overwriting with FULL.\n"
    ).encode("utf-8")

    full_name = f"VF-Start-V{args.version}-FULL.zip"
    update_name = f"VF_Start_V{args.version}_UPDATE.zip"
    zip_deterministic(out / full_name, full_files)
    zip_deterministic(out / update_name, {repair_name: repair_bytes})

    receipt = {
        "project_id": "P01",
        "mode": "reviewed-updater-self-upgrade" if q else "maintenance",
        "version": args.version,
        "source_version": args.source_version,
        "target_sha": args.target_sha,
        "target_tree": args.target_tree,
        "schema": old_schema,
        "baseline_atomic_target_files": len(old_target),
        "target_atomic_files": len(target_manifest),
        "removed_files": removed,
        "full_name": full_name,
        "full_bytes": (out / full_name).stat().st_size,
        "full_sha256": sha((out / full_name).read_bytes()),
        "update_name": update_name,
        "update_bytes": (out / update_name).stat().st_size,
        "update_sha256": sha((out / update_name).read_bytes()),
    }
    if q:
        receipt.update({"predecessor_release_id": q["release_id"],
                        "predecessor_source": q["source"], "predecessor_tree": q["source_tree"],
                        "predecessor_assets": {"full": q["full"], "update": q["update"]},
                        "reviewed_updater_blobs": q["changes"],
                        "machine_acceptance": "NOT_RUN", "release_authorized": False})
    if q and is_v521_review(q):
        receipt["supported_from"]=["2.47.519","2.47.520"]
        receipt["secondary_predecessor"]=P01_V521_OLDER
    (out / "P01_MAINTENANCE_ARTIFACT_RECEIPT.json").write_text(
        json.dumps(receipt, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(receipt, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "read-inputs":
        read_inputs_main()
    else:
        main()
