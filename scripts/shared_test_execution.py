"""Shared command execution for already-admitted VF test lanes.

The existing workflow owns exact Git admission, test ID, resource lock, fixed
argv, explicit synthetic environment, and workspace cleanup. This module does
not dispatch jobs, choose authorization, run shell text, or change the host.
"""
from __future__ import annotations

import hashlib
import io
import json
import shutil
import zipfile
from contextlib import contextmanager
import os
import re
import selectors
import signal
import stat
import subprocess
import time
import threading
import platform
import sys
from dataclasses import dataclass, field
from pathlib import Path

from shared_test_result import MAX_REPORT, summarize_junit

MAX_OUTPUT = 4 * 1024 * 1024
MAX_MANIFEST = 256 * 1024
PHASE = re.compile(r"[a-zA-Z][a-zA-Z0-9_-]{0,63}\Z")
FAILURE_HINTS = (
    ("NETWORK_DNS", ("could not resolve", "temporary failure in name resolution", "curl error 6")),
    ("NETWORK_TIMEOUT", ("curl error 28", "operation timed out")),
    ("LOCKFILE_MISMATCH", ("lock file is not up to date", "lockfile is not up to date", "frozen-lockfile")),
    ("RUNTIME_PLATFORM", ("requires php", "platform requirements")),
    ("INVALID_TOOL_OPTION", ("option does not exist", "unknown option", "option is not defined")),
    ("PERMISSION_DENIED", ("permission denied", "eacces")),
    ("MISSING_DEPENDENCY", ("module not found", "cannot find module", "class not found", "command not found")),
    ("DB_CONNECTION", ("sqlstate[hy000] [2002]", "connection refused")),
)

@dataclass(frozen=True)
class PhaseResult:
    phase: str
    exit_code: int | None
    reason: str
    private_output: bytes = field(repr=False)
    report: dict | None = None

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and self.reason == "EXIT_ZERO"

    def receipt(self) -> dict:
        # No command, env, absolute path or raw subprocess output.
        return {"phase": self.phase, "exit_code": self.exit_code,
                "reason": self.reason, "junit": self.report}


def _regular_bytes(path: Path, limit: int) -> bytes:
    # Never follow a report symlink, device, FIFO or hardlink. The caller
    # owns the parent directory within the admitted isolated workspace.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1
                or st.st_uid != os.geteuid() or st.st_size > limit):
            raise ValueError("UNSAFE_INPUT")
        data = f.read(limit + 1)
        if len(data) > limit:
            raise ValueError("INPUT_LIMIT")
        return data


def _report(path: Path | None, names: frozenset[str]) -> dict | None:
    if path is None:
        return None
    try:
        return summarize_junit(_regular_bytes(path, MAX_REPORT), known_names=names)
    except FileNotFoundError:
        return {"status": "REPORT_NOT_CREATED"}
    except (OSError, ValueError):
        return {"status": "REPORT_UNSAFE_OR_UNREADABLE"}


def _failure(output: bytes) -> str:
    low = output.decode("utf-8", errors="replace").lower()
    for reason, terms in FAILURE_HINTS:
        if any(term in low for term in terms):
            return reason
    return "NONZERO_WITHOUT_STRUCTURED_CAUSE"


def _group_exists(pid: int) -> bool:
    try:
        os.killpg(pid, 0)
    except ProcessLookupError:
        return False
    return True


def _pnpm_bootstrap_recursion(pgid: int) -> bool:
    """Detect the observed repeated pnpm self-bootstrap inside our own group.

    A pinned manager must not install successive temporary manager copies.
    Do not signal or enumerate command lines outside the admitted group.
    """
    dirs = set()
    try:
        with os.scandir("/proc") as entries:
            for entry in entries:
                if not entry.name.isdigit():
                    continue
                try:
                    if os.getpgid(int(entry.name)) != pgid:
                        continue
                    root = Path(entry.path)
                    if (root / "comm").read_text().strip() not in ("node", "nodejs"):
                        continue
                    cwd = os.readlink(root / "cwd")
                    if re.search(r"/\.tools/pnpm/[^/]+_tmp_[0-9]+(?:/|$)", cwd):
                        dirs.add(cwd)
                        if len(dirs) >= 3:
                            return True
                except (OSError, ValueError):
                    continue
    except OSError:
        return False
    return False


def _stop_group(proc: subprocess.Popen) -> None:
    # Only the process group created by our own start_new_session=True.
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        pass
    if _group_exists(proc.pid):
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    proc.wait(timeout=5)


@contextmanager
def trusted_service(argv, env, cwd, logfile):
    """Use the existing process-group cleanup for admitted local services."""
    with logfile.open("xb") as log:
        proc = subprocess.Popen(argv, env=env, cwd=cwd, stdin=subprocess.DEVNULL,
                                stdout=log, stderr=subprocess.STDOUT,
                                start_new_session=True, shell=False)
        try:
            yield proc
        finally:
            if proc.poll() is None or _group_exists(proc.pid):
                _stop_group(proc)
            if _group_exists(proc.pid):
                raise ValueError("SERVICE_GROUP_REMAINS")


# The upstream release digest is fixed by the existing APP101/102 contract.
# No downloader, dependency installer, or new cache is introduced.
_WP_CORE_LIMIT = 80 * 1024 * 1024
_WP_CORE_SHA1 = "d7d004a092a4e8f2b28dc8f4089a11fea9a38807"
_WP_CORE_MD5 = "b3cd3d168311b48027527aacdee447fe"


def _wp_verified_bytes(path: Path) -> bytes:
    for parent in path.parents:
        st = parent.lstat()
        if (not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0, os.geteuid())
                or st.st_mode & 0o022):
            raise ValueError("WP_CORE_CACHE_SCOPE")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        st = os.fstat(f.fileno())
        if (not stat.S_ISREG(st.st_mode) or st.st_uid not in (0, os.geteuid())
                or st.st_mode & 0o022 or st.st_nlink != 1
                or not 0 < st.st_size <= _WP_CORE_LIMIT):
            raise ValueError("WP_CORE_ARCHIVE_SCOPE")
        raw = f.read(_WP_CORE_LIMIT + 1)
    if (len(raw) != st.st_size or hashlib.sha1(raw).hexdigest() != _WP_CORE_SHA1
            or hashlib.md5(raw).hexdigest() != _WP_CORE_MD5):
        raise ValueError("WP_CORE_ARCHIVE_DIGEST")
    return raw


def cached_wordpress_core(home: Path, archive: Path) -> tuple[int, str]:
    """Read the existing WP-CLI cache, never download or overwrite anything."""
    if not home.is_absolute() or ".." in home.parts:
        raise ValueError("WP_CORE_CACHE_SCOPE")
    cache = home / ".wp-cli/cache/core/wordpress-7.1.5-en_US.zip"
    if not os.path.lexists(cache):
        raise ValueError("WP_CORE_CACHE_MISS_RECOVERY_REQUIRED")
    raw = _wp_verified_bytes(cache)
    with archive.open("xb") as out:
        out.write(raw)
    return len(raw), hashlib.sha256(raw).hexdigest()


def extract_wordpress_core(archive: Path, destination: Path):
    """Extract the verified official ZIP into a fresh caller-owned directory."""
    st = destination.lstat()
    if (not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid()
            or st.st_mode & 0o022 or any(destination.iterdir())):
        raise ValueError("WP_CORE_DESTINATION")
    # Workspaces may be under sticky /tmp; the source is the already verified
    # private copy, not a second cache lookup. Validate the exact bytes again.
    raw = _regular_bytes(archive, _WP_CORE_LIMIT)
    if (hashlib.sha1(raw).hexdigest() != _WP_CORE_SHA1
            or hashlib.md5(raw).hexdigest() != _WP_CORE_MD5):
        raise ValueError("WP_CORE_ARCHIVE_DIGEST")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        seen, files, total = set(), set(), 0
        for item in z.infolist():
            parts = tuple(item.filename.rstrip("/").split("/"))
            mode = item.external_attr >> 16
            if (parts[0] != "wordpress" or any(p in ("", ".", "..") for p in parts)
                    or "\\" in item.filename or parts in seen
                    or stat.S_IFMT(mode) not in (0, stat.S_IFREG, stat.S_IFDIR)
                    or (len(parts) == 1 and not item.is_dir())):
                raise ValueError("WP_CORE_ZIP_SCOPE")
            seen.add(parts)
            if not item.is_dir():
                files.add(parts)
            total += item.file_size
            if len(seen) > 40000 or total > 400 * 1024 * 1024:
                raise ValueError("WP_CORE_ZIP_LIMIT")
        if not {("wordpress", "wp-load.php"),
                ("wordpress", "wp-includes", "version.php")} <= files:
            raise ValueError("WP_CORE_ZIP_CONTENT")
        for item in z.infolist():
            target = destination.joinpath(*item.filename.rstrip("/").split("/")[1:])
            if item.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with z.open(item) as src, target.open("xb") as out:
                    shutil.copyfileobj(src, out)


def run_trusted_phase(argv: list[str], *, cwd: Path, env: dict[str, str],
                      phase: str, timeout: int, junit: Path | None = None,
                      known_names: frozenset[str] = frozenset()) -> PhaseResult:
    """Call a fixed, reviewed argv from an already-admitted workflow.

    The API is intentionally not a CLI or request parser. The caller retains
    its assertion/lockfile/source checks, and a zero exit is not a machine PASS.
    """
    if (not isinstance(argv, list) or not argv
            or not argv[0] or any(not isinstance(x, str) or "\0" in x for x in argv)
            or not PHASE.fullmatch(phase)
            or type(timeout) is not int or not 1 <= timeout <= 7200
            or not isinstance(env, dict) or not env.get("PATH")
            or any(not isinstance(k, str) or not isinstance(v, str)
                   or "\0" in k or "\0" in v or "=" in k for k, v in env.items())):
        raise ValueError("INVALID_TRUSTED_PHASE")
    if junit is not None and os.path.lexists(junit):
        raise ValueError("REPORT_ALREADY_EXISTS")
    try:
        proc = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                start_new_session=True, shell=False)
    except FileNotFoundError:
        return PhaseResult(phase, None, "EXECUTABLE_MISSING", b"")
    except OSError:
        return PhaseResult(phase, None, "PROCESS_START_FAILED", b"")
    output = bytearray()
    reason = None
    deadline = time.monotonic() + timeout
    handlers = {}
    def abort_phase(signum, _frame):
        raise SystemExit(128 + signum)
    try:
        # Preserve explicit caller handlers (P02 already has a signal bridge).
        # Default TERM/HUP would otherwise kill the supervisor before cleanup.
        if threading.current_thread() is threading.main_thread():
            for sig in (signal.SIGTERM, signal.SIGHUP):
                if signal.getsignal(sig) == signal.SIG_DFL:
                    handlers[sig] = signal.signal(sig, abort_phase)
        assert proc.stdout is not None
        with selectors.DefaultSelector() as sel:
            sel.register(proc.stdout, selectors.EVENT_READ)
            while sel.get_map():
                left = deadline - time.monotonic()
                if left <= 0:
                    reason = "PROCESS_TIMEOUT"
                    break
                # Poll even on silent commands; the timeout is still absolute.
                if _pnpm_bootstrap_recursion(proc.pid):
                    reason = "PNPM_BOOTSTRAP_RECURSION"
                    break
                for key, _ in sel.select(min(left, 1.0)):
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        sel.unregister(key.fileobj)
                    elif len(output) + len(chunk) > MAX_OUTPUT:
                        reason = "OUTPUT_LIMIT"
                        break
                    else:
                        output.extend(chunk)
                if reason:
                    break
        if not reason:
            try:
                proc.wait(timeout=max(0.0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                reason = "PROCESS_TIMEOUT"
        if not reason and _group_exists(proc.pid):
            reason = "PROCESS_GROUP_REMAINS"
        if reason:
            _stop_group(proc)
    except BaseException:
        _stop_group(proc)
        raise
    finally:
        for sig, handler in handlers.items():
            signal.signal(sig, handler)
        if proc.stdout is not None:
            proc.stdout.close()
    report = _report(junit, known_names)
    if reason is None:
        if proc.returncode == 0:
            if junit is not None and (not report or report.get("status") != "REPORT_OBSERVED" or report.get("failed", 0)):
                reason = "REPORT_INCONSISTENT_OR_MISSING"
            elif junit is not None and report["cases"] == report["skipped"]:
                # A successful command with no executed test case is not proof.
                reason = "REPORT_ALL_SKIPPED"
            else:
                reason = "EXIT_ZERO"
        elif report and report.get("failed", 0):
            reason = "REPORTED_TEST_FAILURE"
        else:
            reason = _failure(bytes(output))
    return PhaseResult(phase, proc.returncode, reason, bytes(output), report)


def _manifest(root: Path, name: str) -> dict:
    try:
        data = json.loads(_regular_bytes(root / name, MAX_MANIFEST))
    except (OSError, ValueError, UnicodeError):
        return {}
    return data if isinstance(data, dict) else {}


def discover_stack(root: Path) -> tuple[str, ...]:
    """Advisory capabilities only: never infer authorization or coverage."""
    hints = set()
    php = _manifest(root, "composer.json")
    node = _manifest(root, "package.json")
    php_deps = set()
    node_deps = set()
    for key in ("require", "require-dev"):
        if isinstance(php.get(key), dict):
            php_deps.update(php[key])
    for key in ("dependencies", "devDependencies"):
        if isinstance(node.get(key), dict):
            node_deps.update(node[key])
    if php:
        hints.update(("php", "composer"))
    if "laravel/framework" in php_deps:
        hints.add("laravel")
    if "phpunit/phpunit" in php_deps:
        hints.add("phpunit")
    for capability, dependencies in (
        ("vue", {"vue"}), ("vitest", {"vitest"}), ("vite", {"vite"}),
        ("playwright", {"playwright", "@playwright/test", "playwright-core"}),
    ):
        if dependencies & node_deps:
            hints.add(capability)
    if node:
        hints.add("node")
    for name, capability in (("pyproject.toml", "python"), ("requirements.txt", "python"),
                             ("Dockerfile", "docker"), ("compose.yml", "docker"),
                             ("docker-compose.yml", "docker")):
        path = root / name
        if path.is_file() and not path.is_symlink():
            hints.add(capability)
    for rel, capability in (("tests", "python"), ("bin", "shell")):
        folder = root / rel
        if folder.is_dir() and not folder.is_symlink():
            # Only bounded, direct source-shape hints; no script execution.
            for n, item in enumerate(folder.iterdir()):
                if n >= 256:
                    break
                if item.is_file() and not item.is_symlink() and (
                    (capability == "python" and item.suffix == ".py")
                    or (capability == "shell" and item.suffix == ".sh")):
                    hints.add(capability)
                    break
    return tuple(sorted(hints))


# Fixed public runtime profile for Ubuntu 24.04 x86-64 / CPython 3.12.
# Playwright matches the reviewed Node driver version; greenlet is the
# upstream playwright-python v1.65.2 requirements.txt pin. Wheel digests:
# https://pypi.org/project/playwright/1.65.2/
# https://pypi.org/project/greenlet/3.5.6/
PYTHON_BROWSER_LOCK = (
    "playwright==1.65.2 --hash=sha256:58932d35f56767ab7ebcdd3d4a733bfb3e62a1a5bc43c08e28b9fa9b3e61cf33\n"
    "greenlet==3.5.6 --hash=sha256:975736b002ed080d124cf81a79cb7e05cb26d6b3f5c7a7b651c0fcce70353aa1\n"
)

def _browser_cache_directory(path, *, writable=False):
    if not path.is_absolute() or path.resolve() != path:
        raise ValueError("BROWSER_CACHE_SCOPE")
    for parent in (path, *path.parents):
        st = parent.lstat()
        if (not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0, os.geteuid())
                or st.st_mode & 0o022):
            raise ValueError("BROWSER_CACHE_SCOPE")
    if writable and path.stat().st_uid != os.geteuid():
        raise ValueError("BROWSER_CACHE_SCOPE")
    return str(path)

# A real multiline program, not a string containing literal backslash-n tokens.
BROWSER_LAUNCH_CODE = """from importlib.metadata import version
from playwright.sync_api import sync_playwright
assert version("playwright") == "1.65.2", "BROWSER_DRIVER_VERSION_MISMATCH"
with sync_playwright() as p:
    browser = p.chromium.launch()
    try:
        assert browser.is_connected(), "BROWSER_CONNECTION_FAILED"
    finally:
        browser.close()
"""

def browser_launch_diagnostic(output):
    low = output.lower()
    for marker, code in (
        (b"syntaxerror", "PYTHON_SYNTAX"),
        (b"browser_driver_version_mismatch", "DRIVER_VERSION_MISMATCH"),
        (b"no module named", "DRIVER_IMPORT"),
        (b"executable doesn't exist", "CACHE_REVISION_OR_EXECUTABLE_MISSING"),
        (b"host system is missing dependencies", "HOST_LIBRARIES"),
        (b"error while loading shared libraries", "HOST_LIBRARIES"),
        (b"permission denied", "EXECUTION_PERMISSION"),
        (b"browser_connection_failed", "CONNECTION_FAILED"),
        (b"targetclosederror", "BROWSER_CLOSED"),
    ):
        if marker in low:
            return code
    return "UNCLASSIFIED"

def prepare_python_browser(work: Path, env: dict[str, str], *, pip_cache: Path | None = None) -> str:
    """Existing admitted job only: isolated driver, existing browser bytes, no host installs."""
    if sys.platform != "linux" or sys.version_info[:2] != (3, 12) or platform.machine() != "x86_64":
        raise ValueError("BROWSER_PYTHON_PROFILE")
    st = work.lstat()
    if not work.is_absolute() or work.resolve() != work or not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700:
        raise ValueError("BROWSER_WORK_SCOPE")
    if not env.get("PLAYWRIGHT_BROWSERS_PATH"):
        raise ValueError("BROWSER_CACHE_UNAVAILABLE")
    browser_cache = _browser_cache_directory(Path(env["PLAYWRIGHT_BROWSERS_PATH"]))
    cache_args = ["--no-cache-dir"] if pip_cache is None else ["--cache-dir", _browser_cache_directory(pip_cache, writable=True)]
    home = work / "home"
    home.mkdir(mode=0o700)
    # Fresh explicit environment; never inherit caller secrets or Python startup settings.
    safe = {"PATH":"/usr/local/bin:/usr/bin:/bin", "HOME":str(home), "LANG":"C.UTF-8",
            "PIP_CONFIG_FILE":"/dev/null", "PLAYWRIGHT_BROWSERS_PATH":browser_cache,
            "PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD":"1"}
    for name in ("http_proxy","https_proxy","no_proxy","HTTP_PROXY","HTTPS_PROXY","NO_PROXY"):
        if env.get(name) and "@" not in env[name]:
            safe[name] = env[name]
    lock = work / "browser-requirements.txt"
    with os.fdopen(os.open(lock, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),"w") as f:
        f.write(PYTHON_BROWSER_LOCK)
    venv = work / "venv"
    python = str(venv / "bin/python")
    commands = (
        ("browser-venv",[sys.executable,"-I","-m","venv","--copies",str(venv)],120),
        ("browser-dependencies",[python,"-I","-m","pip","--isolated","--disable-pip-version-check","--no-input",
            "install","--index-url","https://pypi.org/simple","--only-binary=:all:","--require-hashes","--no-deps",
            "--retries","0","--timeout","30",*cache_args,"-r",str(lock)],300),
        ("browser-dependency-check",[python,"-I","-m","pip","--isolated","--disable-pip-version-check","check"],30),
        ("browser-launch",[python,"-I","-B","-c",BROWSER_LAUNCH_CODE],60),
    )
    for phase, argv, timeout in commands:
        result = run_trusted_phase(argv,cwd=work,env=safe,phase=phase,timeout=timeout)
        print(json.dumps(result.receipt(),sort_keys=True),flush=True)
        if not result.ok:
            if phase == "browser-launch":
                print("BROWSER_LAUNCH_DIAGNOSTIC="+browser_launch_diagnostic(result.private_output),flush=True)
            raise ValueError("BROWSER_RUNTIME_"+phase.upper().replace("-","_"))
    return python
