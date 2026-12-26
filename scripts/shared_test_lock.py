"""Linux resource admission shared by the three registered S01 jobs.

Call from trusted control only, after source admission. Hold through cleanup.
The host owns the global lock, cgroup configuration and ticket directories.
"""
from contextlib import ExitStack, contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import stat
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
    remaining = int((group / "memory.max").read_text()) - int((group / "memory.current").read_text())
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


def _acquire(stack, project):
    for path, flags in ((QUEUE / "locks" / (project + ".lock"), os.O_CREAT), (GLOBAL, 0)):
        fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | flags, 0o600)
        handle = stack.enter_context(os.fdopen(fd, "a+"))
        info = os.fstat(fd)
        _private(info, "LOCK_IDENTITY")
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        _require(os.path.samestat(info, path.lstat()), "LOCK_INODE")


@contextmanager
def heavy_lock(component):
    _require(component in ("S01-C01", "S01-C02", "S01-C03"), "LOCK_PROJECT")
    run = os.environ["GITHUB_RUN_ID"]
    _require(re.fullmatch(r"[1-9][0-9]*", run), "LOCK_RUN")
    group = _resources(component)
    for folder in (QUEUE, QUEUE / "tickets", QUEUE / "locks"):
        info = folder.lstat()
        _require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
                 and stat.S_IMODE(info.st_mode) == 0o700, "PRIVATE_DIRECTORY")
    project = "project-" + component
    resources = ["heavy", project]
    ticket = QUEUE / "tickets" / f"app10{component[-1]}-{run}.json"
    fd = os.open(ticket, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    queued = True
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump({"resources": resources}, stream)
        deadline = time.monotonic() + 900
        while time.monotonic() < deadline:
            if not _waiting(ticket, set(resources)):
                with ExitStack() as stack:
                    try:
                        _acquire(stack, project)
                    except BlockingIOError:
                        pass
                    else:
                        ticket.unlink()
                        queued = False
                        _capacity(group)
                        yield
                        return
            time.sleep(1)
        raise ValueError("RESOURCE_WAIT_TIMEOUT")
    finally:
        if queued:
            ticket.unlink(missing_ok=True)
