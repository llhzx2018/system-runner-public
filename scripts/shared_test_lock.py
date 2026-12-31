"""Linux resource admission for trusted native heavy jobs.

Call from trusted control only, after source admission. Hold through cleanup.
The host owns the global lock, cgroup configuration and ticket directories.
"""
from contextlib import ExitStack, contextmanager
from datetime import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile
import time

QUEUE = Path("/run/lock/vf-shared-native-tickets")
GLOBAL = Path("/run/lock/vf-shared-heavy.lock")
LIMITS = {"memory.max": "12884901888", "memory.high": "10737418240",
          "memory.swap.max": "1073741824", "pids.max": "768", "cpu.max": "800000 100000"}


def _require(condition, label):
    if not condition:
        raise ValueError(label)


def _private(info, label):
    _require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
             and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600, label)


def _resources(component):
    _require(os.geteuid() != 0, "NONROOT")
    line = next((x for x in Path("/proc/self/cgroup").read_text().splitlines()
                 if x.startswith("0::")), "")
    _require(line.startswith("0::/vftest.slice/") and f"VF-{component}-HyperV" in line, "CGROUP")
    group = Path("/sys/fs/cgroup") / line[4:]
    for name, expected in LIMITS.items():
        _require((group / name).read_text().strip() == expected, "CGROUP_LIMIT")
    return group


def _capacity(group):
    memory = next(int(x.split()[1]) * 1024 for x in Path("/proc/meminfo").read_text().splitlines()
                  if x.startswith("MemAvailable:"))
    # The finite aggregate slice also constrains this job, including other
    # listeners and Docker workloads sharing its budget.
    aggregate = group.parent
    _require(aggregate.name == "vftest.slice", "CGROUP")
    remaining = min(int((scope / "memory.max").read_text()) -
                    int((scope / "memory.current").read_text())
                    for scope in (group, aggregate))
    _require(len(os.sched_getaffinity(0)) >= 6 and min(memory, remaining) >= 10 * 1024**3
             and shutil.disk_usage(os.environ["GITHUB_WORKSPACE"]).free >= 12 * 1024**3,
             "RESOURCE_CAPACITY")


def _waiting(ticket, resources):
    order = ticket.stat().st_ctime_ns, ticket.name
    for peer in ticket.parent.glob("*.json"):
        if peer == ticket:
            continue
        try:
            info = peer.lstat()
            _private(info, "QUEUE_TICKET")
            _require(info.st_size <= 65536, "QUEUE_TICKET")
            if (info.st_ctime_ns, peer.name) < order:
                fd = os.open(peer, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd) as stream:
                    current = os.fstat(fd)
                    if current.st_nlink == 0:  # The previous owner just acquired its locks.
                        continue
                    _private(current, "QUEUE_TICKET")
                    _require(os.path.samestat(info, current), "QUEUE_TICKET")
                    other = json.loads(stream.read(65537))["resources"]
                _require(isinstance(other, list) and all(isinstance(r, str) for r in other),
                         "QUEUE_FORMAT")
                if resources.intersection(other):
                    return True
        except FileNotFoundError:
            continue
    return False


# Preserve execution and cleanup time inside the existing 90+ minute job limits.
MAX_WAIT = 45 * 60


def _lock(stack, path, create=False):
    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    fd = os.open(path, flags | (os.O_CREAT if create else 0), 0o600)
    handle = stack.enter_context(os.fdopen(fd, "r+b"))
    info = os.fstat(fd)
    _private(info, "LOCK_IDENTITY")
    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    _require(os.path.samestat(info, path.lstat()), "LOCK_INODE")


def _host_busy():
    # Never grant a turn from this probe. Only a real holder can extend idle wait.
    with ExitStack() as stack:
        try:
            _lock(stack, GLOBAL)
        except BlockingIOError:
            return True
        return False


@contextmanager
def _ticket(path, resources):
    # Publish complete JSON. Never overwrite a pre-existing ticket for this run.
    pending = path.with_suffix(".pending")
    fd = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    mine = os.fstat(fd)
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump({"resources": resources}, stream)
        _require(not os.path.lexists(path), "QUEUE_TICKET_EXISTS")
        pending.rename(path)
        yield
    finally:
        for owned in (pending, path):
            try:
                if os.path.samestat(mine, owned.lstat()):
                    owned.unlink()
            except FileNotFoundError:
                pass


def _request():
    # Called after the workflow has verified the Owner and exact request grammar.
    if os.environ.get("GITHUB_EVENT_NAME") != "issue_comment":
        return None
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
    comment = event["comment"]
    identity = [os.environ["GITHUB_REPOSITORY_ID"], os.environ["GITHUB_SHA"],
                event["issue"]["number"], comment["body"].strip()]
    digest = hashlib.sha256(json.dumps(identity, separators=(",", ":")).encode()).hexdigest()
    created = datetime.fromisoformat(comment["created_at"].replace("Z", "+00:00"))
    _require(created.tzinfo is not None, "REQUEST_TIME")
    return digest, int(created.timestamp())


def _previous(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return {}
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        _private(info, "REQUEST_RECEIPT")
        _require(info.st_size <= 16384, "REQUEST_RECEIPT")
        records = json.loads(stream.read(16385))
    _require(isinstance(records, dict) and len(records) <= 64, "REQUEST_RECEIPT")
    for key, row in records.items():
        _require(re.fullmatch("[a-f0-9]{64}", key) and isinstance(row, list)
                 and len(row) == 2 and type(row[0]) is int and isinstance(row[1], str)
                 and re.fullmatch("[1-9][0-9]{0,24}", row[1]), "REQUEST_RECEIPT")
    return records


def _check_overlap(path, request, run):
    if request is None:
        return
    key, submitted = request
    previous = _previous(path).get(key)
    if previous and (submitted <= previous[0] or run == previous[1]):
        # This job is not test evidence. Follow the original, including any failure.
        raise ValueError("VF_NATIVE_DUPLICATE ORIGINAL_RUN=" + previous[1])


def _remember(path, request, run):
    # Serialized by the existing project lock. Volatile, bounded, no comment or source.
    if request is None:
        return
    records = _previous(path)
    key, _ = request
    records.pop(key, None)
    records[key] = [int(time.time()), run]
    pending = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    scratch = Path(pending.name)
    try:
        with pending:
            pending.write(json.dumps(dict(list(records.items())[-64:])).encode())
        scratch.replace(path)
    finally:
        scratch.unlink(missing_ok=True)


@contextmanager
def _hold(component, group, idle):
    run = os.environ["GITHUB_RUN_ID"]
    _require(re.fullmatch(r"[1-9][0-9]{0,24}", run), "LOCK_RUN")
    for folder in (QUEUE, QUEUE / "tickets", QUEUE / "locks"):
        info = folder.lstat()
        _require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
                 and stat.S_IMODE(info.st_mode) == 0o700, "PRIVATE_DIRECTORY")
    _require(not GLOBAL.parent.is_symlink() and GLOBAL.parent.is_dir(), "LOCK_PARENT")
    project = "project-" + component
    resources = ["heavy", project]
    prefix = "app10" + component[-1] if component.startswith("S01-") else "native-" + component.lower()
    ticket = QUEUE / "tickets" / f"{prefix}-{run}.json"
    receipt = QUEUE / "locks" / (project + ".recent")
    request = _request()
    _check_overlap(receipt, request, run)
    started = time.monotonic()
    idle_end = started + idle
    report = started + 60
    with _ticket(ticket, resources):
        while True:
            now = time.monotonic()
            if now - started >= MAX_WAIT:
                raise ValueError("RESOURCE_WAIT_TIMEOUT:JOB_BUDGET")
            if not _waiting(ticket, set(resources)):
                with ExitStack() as stack:
                    try:
                        _lock(stack, QUEUE / "locks" / (project + ".lock"), create=True)
                        _check_overlap(receipt, request, run)
                        _lock(stack, GLOBAL)
                    except BlockingIOError:
                        pass
                    else:
                        ticket.unlink()
                        if group is not None:
                            _capacity(group)
                        print("VF_SHARED_FIFO=ACQUIRED wait_seconds=" + str(int(now - started)), flush=True)
                        try:
                            yield
                        finally:
                            _remember(receipt, request, run)
                        return
            if now >= report or now >= idle_end:
                busy = _host_busy()
                if busy:
                    idle_end = now + idle
                elif now >= idle_end:
                    raise ValueError("RESOURCE_WAIT_TIMEOUT:IDLE")
                print(f"VF_SHARED_FIFO=WAITING elapsed={int(now - started)} host_busy={int(busy)}",
                      flush=True)
                report = now + 60
            time.sleep(1)


@contextmanager
def heavy_lock(component):
    _require(component in ("S01-C01", "S01-C02", "S01-C03"), "LOCK_PROJECT")
    with _hold(component, _resources(component), 900):
        yield


@contextmanager
def native_heavy_lock(component):
    # The native DB workflows own their extra port, image, container and capacity checks.
    _require(component in ("P01", "P02"), "LOCK_PROJECT")
    _require(os.geteuid() != 0, "NONROOT")
    with _hold(component, None, 480):
        yield
