"""What Phagos needs from the operating system, with the parts every system shares.

Each system (linux.py, windows.py, macos.py) subclasses Platform. Processes come from psutil on all
three. A user is named by a "user key" text: the numeric uid on Linux and macOS, DOMAIN\\name
(lowercase) on Windows; files, history events, quarantine items and API callers all use it.
"""
from __future__ import annotations

import os
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Iterator

import psutil

from .. import __version__

INTERPRETERS = {"python", "python3", "pythonw", "perl", "ruby", "node", "nodejs", "php", "lua", "bash", "sh", "dash",
                "zsh", "fish", "ksh", "tclsh", "java", "javaw", "busybox", "pwsh", "powershell", "osascript", "cmd",
                "wscript", "cscript", "mshta", "rundll32", "regsvr32"}
DECOY_FOLDERS = ("Documents", "Pictures", "Desktop", "Downloads")
DECOY_NAME = ".phagos-decoy.docx"


@dataclass
class Proc:
    pid: int
    ppid: int
    user: str
    name: str
    exe: str
    cmdline: list[str]
    start: float                # creation time; with pid, a unique antigen id
    cpu: float                  # user + system CPU seconds
    deleted: bool = False

    @property
    def key(self) -> str:
        return f"{self.pid}:{self.start:.2f}"


@dataclass
class Peer:
    """Who is calling the service's API."""
    pid: int | None
    user: str
    admin: bool
    extra: dict = field(default_factory=dict)


@dataclass
class Home:
    path: str
    user: str
    uid: int | None = None      # POSIX only, to give decoys and restored files their owner
    gid: int | None = None


def base_name(p: Proc) -> str:
    b = os.path.basename(p.exe or p.name).lower()
    for suffix in (".exe", ".com"):
        if b.endswith(suffix):
            b = b[:-len(suffix)]
    return b.rstrip("0123456789.") or p.name.lower()


def interpreter(p: Proc) -> bool:
    return base_name(p) in INTERPRETERS or p.name.lower() in INTERPRETERS


def script_of(p: Proc) -> str | None:
    """The script file an interpreter is running, if any (first argument that is an existing file)."""
    args = p.cmdline[1:6]
    i = 0
    while i < len(args):
        a = args[i]
        low = a.lower()
        if low in ("-file", "/c", "/k", "-command", "-c", "/e:jscript", "/e:vbscript", "/b", "//b", "//nologo", "-noprofile",
                   "-executionpolicy", "bypass", "-nop", "-ep", "-windowstyle", "hidden", "-w"):
            i += 1
            continue
        if a.startswith("-") or a.startswith("//"):
            i += 1
            continue
        try:
            if os.path.isfile(a):
                return os.path.abspath(a)
        except (OSError, ValueError):
            pass
        break
    return None


class Platform:
    name = "generic"
    protected: set[str] = set()          # process names never paused (the desktop, the session, Phagos)
    service_label = "Phagos"

    def __init__(self, state_dir: str | Path | None = None):
        self.state_dir = Path(state_dir) if state_dir else self.default_state_dir()
        self._trust_cache: dict[tuple, bool] = {}

    # ------------------------------------------------------------------ places
    def default_state_dir(self) -> Path:
        raise NotImplementedError

    def rules_dirs(self) -> list[Path]:
        """Rules shipped with Phagos, then the administrator's own (local additions)."""
        return [bundled_dir("rules"), self.state_dir / "rules.d"]

    def ipc_address(self) -> str:
        raise NotImplementedError

    def user_state_dir(self) -> Path:
        raise NotImplementedError

    @property
    def risky(self) -> tuple[str, ...]:
        from ..core import features
        return features.default_risky()

    def homes(self) -> list[Home]:
        raise NotImplementedError

    def quick_targets(self, homes: Iterable[Home]) -> list[str]:
        raise NotImplementedError

    def full_targets(self) -> list[str]:
        raise NotImplementedError

    def skip_dirs(self) -> list[str]:
        """Never scanned: Phagos's own state (the quarantine) and its install folder (its rule files
        describe threats, so they contain what they describe)."""
        return [str(self.state_dir), str(install_dir())]

    def watch_roots(self, homes: Iterable[Home]) -> list[str]:
        """Folders watched for writes when the system offers no whole-disk events (Windows, macOS)."""
        return [h.path for h in homes]

    def watch_skip(self) -> tuple[str, ...]:
        """Parts of paths whose writes are not watched (caches and the like), lowercase, with "/"."""
        return ()

    def private_part(self, rel: str) -> bool:
        """A path inside a home (relative, with "/") that holds program data, not the user's own files
        (hidden folders; AppData on Windows; Library on macOS). Mass rewrites there are not counted
        as damage to the user's files."""
        return any(part.startswith(".") for part in rel.split("/"))

    # ------------------------------------------------------------------ files and users
    def owner(self, path: str) -> str | None:
        try:
            return str(os.stat(path).st_uid)
        except OSError:
            return None

    def user_of_uid(self, uid: int) -> str:
        return str(uid)

    def secure_dir(self, path: Path) -> None:
        """Make a folder readable by the service and administrators only."""
        path.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass

    def hide(self, path: str) -> None:
        """Hide a file from the usual folder view (dot files already are, on Linux and macOS)."""

    def place_file(self, path: Path, text: str, home: Home) -> None:
        path.write_text(text, encoding="utf-8")
        if home.uid is not None and hasattr(os, "chown"):
            try:
                os.chown(path, home.uid, home.gid if home.gid is not None else -1)
            except OSError:
                pass
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        self.hide(str(path))

    def trusted(self, path: str) -> bool:
        """A program from the system or a known vendor: the safe signal for behaviour, and never
        quarantined over a rule match when it is unchanged."""
        if not path:
            return False
        try:
            st = os.stat(path)
        except OSError:
            return False
        k = (path, st.st_size, st.st_mtime_ns)
        hit = self._trust_cache.get(k)
        if hit is None:
            hit = self._trusted(path)
            if len(self._trust_cache) > 20000:
                self._trust_cache.clear()
            self._trust_cache[k] = hit
        return hit

    def _trusted(self, path: str) -> bool:
        return False

    def unchanged(self, path: str, fd: int | None = None) -> bool:
        """The vendor's file exactly as installed (default: a valid vendor signature)."""
        return self.trusted(path)

    def self_samples(self) -> Iterator[str]:
        """Programs known to be fine on this computer, to learn "self" from."""
        return iter(())

    def integrity(self) -> list[tuple[str, str]]:
        """System programs changed since they were installed: (path, how)."""
        return []

    # ------------------------------------------------------------------ processes
    def _proc(self, p: psutil.Process) -> Proc | None:
        try:
            with p.oneshot():
                try:
                    exe = p.exe() or ""
                except (psutil.AccessDenied, psutil.ZombieProcess, OSError):
                    exe = ""
                try:
                    cmd = p.cmdline()
                except (psutil.AccessDenied, psutil.ZombieProcess, OSError):
                    cmd = []
                try:
                    cpu = sum(p.cpu_times()[:2])
                except (psutil.AccessDenied, OSError):
                    cpu = 0.0
                return Proc(p.pid, p.ppid(), self._user_of(p), p.name(), exe, cmd, p.create_time(), cpu,
                            exe.endswith(" (deleted)"))
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            return None

    def _user_of(self, p: psutil.Process) -> str:
        try:
            return str(p.uids().real)
        except (AttributeError, psutil.Error):
            return ""

    def proc(self, pid: int) -> Proc | None:
        try:
            return self._proc(psutil.Process(pid))
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError, ValueError):
            return None

    def processes(self) -> list[Proc]:
        out = []
        for p in psutil.process_iter():
            x = self._proc(p)
            if x is not None:
                out.append(x)
        return out

    def pids(self) -> set[int]:
        return set(psutil.pids())

    def descendants(self, pid: int) -> list[int]:
        try:
            return [c.pid for c in psutil.Process(pid).children(recursive=True)]
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return []

    def _each(self, pids: Iterable[int], how: str) -> int:
        n = 0
        for pid in pids:
            try:
                getattr(psutil.Process(pid), how)()
                n += 1
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        return n

    def suspend(self, pids: Iterable[int]) -> int:
        return self._each(pids, "suspend")

    def resume(self, pids: Iterable[int]) -> int:
        return self._each(pids, "resume")

    def kill(self, pids: Iterable[int]) -> int:
        return self._each(pids, "kill")

    def write_bytes(self, pid: int) -> int | None:
        """Bytes this process has written so far (None where the system does not say)."""
        try:
            return psutil.Process(pid).io_counters().write_bytes
        except (psutil.NoSuchProcess, psutil.AccessDenied, AttributeError, NotImplementedError, OSError):
            return None

    def sockets(self, pid: int) -> int:
        try:
            return len(psutil.Process(pid).net_connections(kind="inet"))
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            return 0

    def injected(self, pid: int) -> bool:
        """Code injected into the process through the loader's environment (LD_PRELOAD and the like)."""
        return False

    def boot_time(self) -> float:
        return psutil.boot_time()

    # ------------------------------------------------------------------ the service
    def realtime(self, service):
        from .watch import WatcherRealtime
        return WatcherRealtime(service, self)

    def is_admin(self) -> bool:
        return hasattr(os, "geteuid") and os.geteuid() == 0

    def describe(self) -> dict:
        return {"system": self.name, "version": __version__}


def frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def install_dir() -> Path:
    """The folder Phagos runs from (the PyInstaller bundle, or the source checkout)."""
    if frozen():
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parents[2]


def bundled_dir(name: str) -> Path:
    """A data folder inside the phagos package (rules, ui), frozen or not."""
    base = Path(getattr(sys, "_MEIPASS", "")) / "phagos" if frozen() else Path(__file__).resolve().parents[1]
    return base / name


def self_command() -> list[str]:
    """How to start Phagos again (for the elevated helper and the agent)."""
    if frozen():
        return [sys.executable]
    return [sys.executable, "-m", "phagos"]


def now() -> float:
    return time.time()
