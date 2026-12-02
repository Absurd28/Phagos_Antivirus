"""macOS: a LaunchDaemon running as root, the folder watcher (FSEvents), the process list, per-process
disk writes from proc_pid_rusage, and code signatures (`codesign`) as the sign of a known developer.

Apple's real-time interface for security tools (Endpoint Security) needs an entitlement Apple grants
to approved developers; Phagos does not have it, so a program cannot be held before it starts: a
malicious one is stopped right after it starts. Reading users' Documents, Desktop and Downloads
needs Full Disk Access, which only the user can grant (System Settings > Privacy & Security).
"""
from __future__ import annotations

import ctypes
import ctypes.util
import os
import subprocess
from pathlib import Path
from typing import Iterable, Iterator

import psutil

from .base import Home, Platform

WATCH_SKIP = ("/library/caches/", "/library/containers/", "/library/group containers/", "/library/metadata/",
              "/library/logs/", "/library/safari/", "/library/application support/google/chrome/",
              "/library/application support/firefox/profiles/", "/library/application support/code/",
              "/.git/objects/", "/node_modules/", "/.trash/", "/library/biome/", "/library/daemon containers/",
              ".phagos-restore", "/.ds_store")
SIP = ("/System/", "/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/libexec/", "/bin/", "/sbin/", "/Library/Apple/")
TCC_DB = "/Library/Application Support/com.apple.TCC/TCC.db"

_libproc = None


def _proc_lib():
    global _libproc
    if _libproc is None:
        _libproc = ctypes.CDLL(ctypes.util.find_library("proc") or "/usr/lib/libproc.dylib", use_errno=True)
        _libproc.proc_pid_rusage.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
        _libproc.proc_pid_rusage.restype = ctypes.c_int
    return _libproc


def disk_written(pid: int) -> int | None:
    """Bytes a process has written, from proc_pid_rusage (a 16-byte uuid, then 64-bit fields).

    RUSAGE_INFO_V4's ri_logical_writes (the 28th field) counts writes as they are made;
    RUSAGE_INFO_V2's ri_diskio_byteswritten (the 18th) only once they reach the disk, seconds
    later. The first is used where the system offers it."""
    buf = ctypes.create_string_buffer(1024)
    try:
        lib = _proc_lib()
        if lib.proc_pid_rusage(pid, 4, buf) == 0:
            return int.from_bytes(buf.raw[16 + 27 * 8:16 + 28 * 8], "little")
        if lib.proc_pid_rusage(pid, 2, buf) == 0:
            return int.from_bytes(buf.raw[16 + 17 * 8:16 + 18 * 8], "little")
    except (OSError, AttributeError):
        pass
    return None


class MacOS(Platform):
    name = "macos"
    protected = {"launchd", "kernel_task", "WindowServer", "loginwindow", "Finder", "Dock", "SystemUIServer", "mds",
                 "mds_stores", "mdworker", "mdworker_shared", "fseventsd", "backupd", "backupd-helper", "cloudd", "bird",
                 "coreaudiod", "configd", "UserEventAgent", "ControlCenter", "phagos", "Phagos", "Spotlight",
                 "distnoted", "cfprefsd", "trustd", "syspolicyd", "XprotectService", "XProtect", "softwareupdated",
                 "installd", "system_installd", "diskarbitrationd", "opendirectoryd", "securityd", "tccd"}

    def __init__(self, state_dir=None, homes: list[str] | None = None):
        super().__init__(state_dir)
        self._homes = homes

    def default_state_dir(self) -> Path:
        return Path("/Library/Application Support/Phagos")

    def ipc_address(self) -> str:
        return os.environ.get("PHAGOS_SOCKET", "/var/run/phagos.sock")

    def user_state_dir(self) -> Path:
        d = Path.home() / "Library" / "Application Support" / "Phagos"
        d.mkdir(parents=True, exist_ok=True)
        return d

    def homes(self) -> list[Home]:
        dirs = self._homes
        if dirs is None:
            try:
                dirs = [os.path.join("/Users", d) for d in os.listdir("/Users") if not d.startswith(".")
                        and d not in ("Shared", "Guest")]
            except OSError:
                dirs = []
        out = []
        for d in dirs:
            try:
                st = os.stat(d)
            except OSError:
                continue
            if os.path.isdir(d) and (self._homes is not None or st.st_uid >= 500):
                out.append(Home(d, str(st.st_uid), st.st_uid, st.st_gid))
        return out

    def quick_targets(self, homes: Iterable[Home]) -> list[str]:
        t = ["/private/tmp", "/Users/Shared", "/Library/LaunchAgents", "/Library/LaunchDaemons", "/Library/StartupItems",
             "/etc/periodic", "/private/etc/zshenv"]
        for h in homes:
            p = h.path
            t += [f"{p}/Downloads", f"{p}/Desktop", f"{p}/Library/LaunchAgents", f"{p}/.zshrc", f"{p}/.zprofile",
                  f"{p}/.bash_profile", f"{p}/.ssh/authorized_keys"]
        return t

    def full_targets(self) -> list[str]:
        return ["/"]

    def skip_dirs(self) -> list[str]:
        return super().skip_dirs() + ["/System", "/dev", "/Volumes", "/private/var/vm", "/cores", "/private/var/db",
                                      "/Library/Caches"]

    def watch_roots(self, homes: Iterable[Home]) -> list[str]:
        roots = [h.path for h in homes] + ["/Library/LaunchAgents", "/Library/LaunchDaemons", "/private/tmp",
                                           "/Users/Shared", "/Applications"]
        return [r for r in roots if os.path.isdir(r)]

    def watch_skip(self) -> tuple[str, ...]:
        return WATCH_SKIP

    def private_part(self, rel: str) -> bool:
        return rel.split("/", 1)[0] == "Library" or super().private_part(rel)

    # ------------------------------------------------------------------ trust
    def _trusted(self, path: str) -> bool:
        if path.startswith(SIP):
            return True                     # protected by System Integrity Protection
        try:
            r = subprocess.run(["/usr/bin/codesign", "--verify", "--strict", "-R=anchor apple generic", path],
                               capture_output=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            return False
        return r.returncode == 0           # signed by Apple or with a Developer ID, and unmodified

    def self_samples(self) -> Iterator[str]:
        import random
        cands = []
        for d in ("/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/libexec"):
            try:
                cands += [os.path.join(d, f) for f in os.listdir(d)]
            except OSError:
                pass
        for apps in ("/System/Applications", "/Applications"):
            try:
                for app in os.listdir(apps):
                    mac = os.path.join(apps, app, "Contents", "MacOS")
                    if os.path.isdir(mac):
                        cands += [os.path.join(mac, f) for f in os.listdir(mac)]
            except OSError:
                pass
        random.Random(42).shuffle(cands)
        for p in cands:
            if os.path.isfile(p) and not os.path.islink(p) and os.access(p, os.X_OK):
                yield p

    def full_disk_access(self) -> bool | None:
        """Whether this process may read files that macOS protects (None: not root, cannot tell)."""
        if os.geteuid() != 0:
            return None
        try:
            with open(TCC_DB, "rb") as f:
                f.read(16)
            return True
        except PermissionError:
            return False
        except OSError:
            return None

    # ------------------------------------------------------------------ processes
    def write_bytes(self, pid: int) -> int | None:
        return disk_written(pid)

    def injected(self, pid: int) -> bool:
        try:
            return "DYLD_INSERT_LIBRARIES" in psutil.Process(pid).environ()
        except (psutil.Error, OSError):
            return False

    def describe(self) -> dict:
        d = super().describe()
        d["full_disk_access"] = self.full_disk_access()
        return d
