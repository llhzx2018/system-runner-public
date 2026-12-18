"""Cache only pinned public VF engine bytes; never cache product source or data."""
from __future__ import annotations
import base64
import fcntl
import errno
import hashlib
import json
import os
import re
import stat
import socket
import time
import urllib.error
import tempfile
import urllib.request
from pathlib import Path

REPO = "llhzx2018/system-runner-public"
HOLD_REPO = "llhzx2018/system-runner-public"
HOLD_COMMIT = "6e08124e23eada984da0bf5f42e963fd999d6f77"
HOLD_LIMIT = 524288
# Fixed reviewed common hold import closure, not caller-selected paths or pins.
HOLD_FILES = {
    "shared_private_hold.py": ("scripts/shared_private_hold.py", "3f5621b41b76f9655a3e35c32fcd0fdf0482ce52"),
    "shared_private_publisher.py": ("scripts/shared_private_publisher.py", "1ae9b1b08c296b05cc678a90ecff29ca1f51ed1d"),
    "pages_runtime.py": ("scripts/pages_runtime.py", "404c10eb9b0f7464be12a5c109ee03c9b5ed3ade"),
    "pages_contract.py": ("scripts/pages_contract.py", "f8d6cd679b809a439ead6eae3ed3e758ae3d1ec2"),
    "pages_release_admission.py": ("scripts/pages_release_admission.py", "59616f5119f0d5a936689b29011b90ccfb352950"),
    "pages_readonly_target.py": ("scripts/pages_readonly_target.py", "0f72c5ad1f83452f3f3cdd3ed3e21bbdfc2384fb"),
    "targets.json": ("ops/pages/targets.json", "18d87c172cc9ffe2d151c3d27a8af5486b0521e5"),
}
LIMIT = 131072
FILES = {"shared_test_execution.py", "shared_test_result.py"}
HEX = re.compile(r"[0-9a-f]{40}\Z")

def blob_id(data: bytes) -> str:
    return hashlib.sha1(b"blob " + str(len(data)).encode() + bytes([0]) + data).hexdigest()

def safe_dir(path: Path) -> None:
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700:
        raise ValueError("CACHE_DIRECTORY_UNSAFE")

def read_verified(path: Path, expected: str, limit=LIMIT) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != 0o600 or st.st_size > limit:
            raise ValueError("CACHE_FILE_UNSAFE")
        data = stream.read(limit + 1)
    if len(data) > limit or blob_id(data) != expected:
        raise ValueError("CACHE_IDENTITY_MISMATCH")
    return data

def _recoverable_transport(exc: OSError) -> bool:
    # HTTP responses (including auth/rate limits), TLS, invalid identity and
    # unknown failures are not transport retries. Never fall back after denial.
    if isinstance(exc, urllib.error.HTTPError):
        return False
    reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
    if isinstance(reason, socket.gaierror):
        return reason.errno == socket.EAI_AGAIN
    return isinstance(reason, TimeoutError) or (
        isinstance(reason, OSError) and reason.errno in
        (errno.ETIMEDOUT, errno.ECONNRESET)
    )


def fetch_public(commit: str, name: str, expected: str) -> bytes:
    # Anonymous reads of the same public immutable object. At most one
    # alternate endpoint, only for a known recoverable transport failure.
    if not HEX.fullmatch(commit) or name not in FILES or not HEX.fullmatch(expected):
        raise ValueError("CACHE_PIN_INVALID")
    urls = (
        ("raw", f"https://raw.githubusercontent.com/{REPO}/{commit}/scripts/{name}"),
        ("blob", f"https://api.github.com/repos/{REPO}/git/blobs/{expected}"),
    )
    for attempt, (kind, url) in enumerate(urls):
        req = urllib.request.Request(url, headers={"User-Agent": "VF-Shared-Engine/1", "Accept": "application/vnd.github+json" if kind == "blob" else "application/octet-stream"})
        try:
            with urllib.request.urlopen(req, timeout=20) as response:
                data = response.read(2 * LIMIT + 1)
        except OSError as exc:
            if attempt == 0 and _recoverable_transport(exc):
                time.sleep(90)
                continue
            raise RuntimeError("PUBLIC_ENGINE_FETCH_FAILED") from None
        if len(data) > 2 * LIMIT:
            raise ValueError("DOWNLOAD_IDENTITY_MISMATCH")
        if kind == "blob":
            try:
                item = json.loads(data)
                if item.get("sha") != expected or item.get("encoding") != "base64":
                    raise ValueError("DOWNLOAD_IDENTITY_MISMATCH")
                data = base64.b64decode("".join(item["content"].split()), validate=True)
            except (ValueError, KeyError, TypeError, AttributeError):
                raise ValueError("DOWNLOAD_IDENTITY_MISMATCH") from None
        if len(data) > LIMIT or blob_id(data) != expected:
            raise ValueError("DOWNLOAD_IDENTITY_MISMATCH")
        return data
    raise RuntimeError("PUBLIC_ENGINE_FETCH_FAILED")


def materialize(cache_parent: Path, destination: Path, *, commit: str,
                blobs: dict[str, str], fetch=fetch_public) -> dict:
    """Existing trusted owner-only queue parent; destination is run-owned.
    Validate on every hit, fail closed on corruption. No global imports from
    mutable cache: only verified bytes copied into the disposable workspace.
    """
    if not HEX.fullmatch(commit) or set(blobs) != FILES or any(not HEX.fullmatch(x) for x in blobs.values()):
        raise ValueError("CACHE_PIN_INVALID")
    return _materialize(cache_parent, destination, commit, blobs, fetch, LIMIT)


def fetch_hold_public(commit, name, expected):
    # Single anonymous immutable GET on a cold cache. No fallback after
    # denial, identity mismatch or transport failure; no retry budget reset.
    if (commit != HOLD_COMMIT or name not in HOLD_FILES or HOLD_FILES[name][1] != expected
            or not HEX.fullmatch(expected)):
        raise ValueError("CACHE_PIN_INVALID")
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None
    url = "https://raw.githubusercontent.com/" + HOLD_REPO + "/" + commit + "/" + HOLD_FILES[name][0]
    req = urllib.request.Request(url, headers={"User-Agent": "VF-Shared-Hold-Cache/1"})
    with urllib.request.build_opener(NoRedirect()).open(req, timeout=30) as response:
        return response.read(HOLD_LIMIT + 1)


def materialize_hold(cache_parent: Path, destination: Path, fetch=fetch_hold_public):
    """Same existing cache and atomic writer, fixed public hold bundle only."""
    pins = {n: row[1] for n, row in HOLD_FILES.items()}
    if not HEX.fullmatch(HOLD_COMMIT) or len(pins) != 7 or not all(HEX.fullmatch(pin) for pin in pins.values()):
        raise ValueError("CACHE_PIN_INVALID")
    return _materialize(cache_parent, destination, HOLD_COMMIT, pins, fetch, HOLD_LIMIT)


def _materialize(cache_parent, destination, commit, blobs, fetch, limit):
    safe_dir(cache_parent)
    safe_dir(destination)
    root = cache_parent / "public-engine-cache"
    root.mkdir(mode=0o700, exist_ok=True)
    safe_dir(root)
    lock = os.open(root / ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        st = os.fstat(lock)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != 0o600:
            raise ValueError("CACHE_LOCK_UNSAFE")
        fcntl.flock(lock, fcntl.LOCK_EX)
        version = root / commit
        version.mkdir(mode=0o700, exist_ok=True)
        safe_dir(version)
        hits = misses = 0
        for name, expected in sorted(blobs.items()):
            target = version / name
            try:
                data = read_verified(target, expected, limit)
                hits += 1
            except FileNotFoundError:
                data = fetch(commit, name, expected)
                if not isinstance(data, bytes) or len(data) > limit or blob_id(data) != expected:
                    raise ValueError("DOWNLOAD_IDENTITY_MISMATCH")
                with tempfile.NamedTemporaryFile(dir=version, prefix=".pending-", delete=False) as tmp:
                    pending = Path(tmp.name)
                    try:
                        tmp.write(data)
                        tmp.flush()
                        os.fsync(tmp.fileno())
                        os.link(pending, target, follow_symlinks=False)
                    finally:
                        pending.unlink()
                misses += 1
            fd = os.open(destination / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as out:
                out.write(data)
        return {"commit": commit, "hits": hits, "misses": misses}
    finally:
        os.close(lock)
