"""Linux: fanotify (a program judged malicious is not allowed to start), /proc, dpkg and rpm.

Phagos runs as a systemd service as root. If the kernel offers no fanotify permission events
(a few minimal kernels), it falls back to the watcher used on Windows and macOS.
"""
from __future__ import annotations

import concurrent.futures as cf
import hashlib
import os
import pwd
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Iterable, Iterator

import psutil

from .base import Home, Platform

SKIP_WRITES = ("/proc/", "/sys/", "/dev/", "/run/", "/var/log/", "/var/cache/", "/var/lib/apt/",
               "/var/lib/dpkg/", "/var/lib/rpm/", "/var/lib/systemd/", "/var/tmp/systemd-", "/var/lib/flatpak/repo/")
WATCH_SKIP = ("/.cache/", "/.local/share/trash/", "/.config/chromium/", "/.config/google-chrome/", "/.mozilla/",
              "/.local/state/", "/.local/share/baloo/", "/.local/share/kactivitymanagerd/", "/.git/objects/",
              "/node_modules/", "/.var/app/", "/.local/share/tracker", "/.local/share/gvfs-metadata/")


def spawn(cmd: list[str], timeout: float) -> subprocess.CompletedProcess:
    """Run a helper program from the service. start_new_session=True keeps Python off its posix_spawn
    path, which holds the interpreter lock while the child starts: the child's start waits for
    Phagos's own fanotify answer, and Phagos could not answer without the lock (a deadlock)."""
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, start_new_session=True)


class Ownership:
    """Which files the system's packages installed: dpkg's own lists, else the rpm database."""

    def __init__(self, info_dir: str = "/var/lib/dpkg/info", extra: set[str] | None = None, use_rpm: bool = True):
        self.info_dir = info_dir
        self.md5: dict[str, str] | None = None        # loaded on first use
        self.paths: set[str] = set(extra or ())
        self.manager = ""
        if Path(info_dir).is_dir():
            self.manager = "dpkg"
            for lst in Path(info_dir).glob("*.list"):
                try:
                    self.paths.update(lst.read_text(errors="replace").splitlines())
                except OSError:
                    continue
        elif use_rpm and (Path("/var/lib/rpm").exists() or Path("/usr/lib/sysimage/rpm").exists()):
            try:
                out = spawn(["rpm", "-qa", "--qf", "[%{FILENAMES}\n]"], timeout=300).stdout
                self.paths.update(out.splitlines())
                self.manager = "rpm"
            except (OSError, subprocess.TimeoutExpired):
                pass
        # /bin -> /usr/bin and friends (merged /usr)
        self.paths |= {"/usr" + p for p in self.paths if p.startswith(("/bin/", "/sbin/", "/lib/", "/lib64/"))}

    def owned(self, path: str) -> bool:
        return bool(path) and (path in self.paths or os.path.realpath(path) in self.paths)

    def unchanged(self, path: str, fd: int | None = None) -> bool:
        """A package's file, byte for byte as the package installed it."""
        if not self.owned(path):
            return False
        if self.manager == "rpm":
            return self._rpm_unchanged(path)
        if self.md5 is None:
            self.md5 = {}
            for f in Path(self.info_dir).glob("*.md5sums"):
                try:
                    for line in f.read_text(errors="replace").splitlines():
                        digest, _, rel = line.partition("  ")
                        if rel:
                            self.md5["/" + rel] = digest
                except OSError:
                    continue
        real = os.path.realpath(path)
        want = self.md5.get(path) or self.md5.get(real) or self.md5.get(real.removeprefix("/usr"))
        return bool(want) and _digest(path, fd, "md5") == want

    def _rpm_unchanged(self, path: str) -> bool:
        real = os.path.realpath(path)
        try:
            out = spawn(["rpm", "-qf", "--qf", "[%{FILENAMES} %{FILEDIGESTALGO} %{FILEDIGESTS}\n]", real], timeout=60).stdout
        except (OSError, subprocess.TimeoutExpired):
            return False
        algos = {"1": "md5", "2": "sha1", "8": "sha256", "9": "sha384", "10": "sha512"}
        for line in out.splitlines():
            parts = line.split()
            if len(parts) == 3 and parts[0] == real and parts[1] in algos:
                return _digest(real, None, algos[parts[1]]) == parts[2]
        return False


def _digest(path: str, fd: int | None, algo: str) -> str | None:
    h = hashlib.new(algo, usedforsecurity=False)
    try:
        if fd is not None:
            off = 0
            while chunk := os.pread(fd, 1 << 20, off):
                h.update(chunk)
                off += len(chunk)
        else:
            with open(path, "rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


class Linux(Platform):
    name = "linux"
    protected = {"systemd", "init", "kwin_wayland", "kwin_x11", "plasmashell", "Xwayland", "Xorg", "sddm", "sddm-helper",
                 "gdm", "gdm-session-worker", "gnome-shell", "mutter", "lightdm", "xfwm4", "xfce4-session", "cinnamon",
                 "dbus-daemon", "dbus-broker", "pipewire", "wireplumber", "pipewire-pulse", "pulseaudio", "polkitd",
                 "NetworkManager", "systemd-logind", "systemd-journald", "udevd", "systemd-udevd", "phagos", "phagosd",
                 "kded6", "kded5", "ksmserver", "startplasma-wayland", "plasma_session", "gnome-session-binary"}

    def __init__(self, state_dir=None, dpkg_info: str = "/var/lib/dpkg/info", homes: list[str] | None = None):
        super().__init__(state_dir)
        self.dpkg_info = dpkg_info
        self._own: Ownership | None = None
        self._homes = homes

    @property
    def own(self) -> Ownership:
        if self._own is None:
            self._own = Ownership(self.dpkg_info)
        return self._own

    def default_state_dir(self) -> Path:
        return Path("/var/lib/phagos")

    def ipc_address(self) -> str:
        return os.environ.get("PHAGOS_SOCKET", "/run/phagos/phagos.sock")

    def user_state_dir(self) -> Path:
        d = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local" / "state")) / "phagos"
        d.mkdir(parents=True, exist_ok=True)
        return d

    def homes(self) -> list[Home]:
        if self._homes is not None:
            out = []
            for h in self._homes:
                if os.path.isdir(h):
                    st = os.stat(h)
                    out.append(Home(str(h), str(st.st_uid), st.st_uid, st.st_gid))
            return out
        return [Home(u.pw_dir, str(u.pw_uid), u.pw_uid, u.pw_gid) for u in pwd.getpwall()
                if 1000 <= u.pw_uid < 65534 and u.pw_dir not in ("/", "") and os.path.isdir(u.pw_dir)
                and not u.pw_shell.endswith(("nologin", "false"))]

    def quick_targets(self, homes: Iterable[Home]) -> list[str]:
        t = ["/tmp", "/var/tmp", "/dev/shm", "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/crontab",
             "/var/spool/cron", "/etc/systemd/system", "/etc/profile.d", "/etc/ld.so.preload", "/etc/rc.local",
             "/etc/xdg/autostart"]
        for h in homes:
            p = h.path
            t += [f"{p}/Downloads", f"{p}/Desktop", f"{p}/.config/autostart", f"{p}/.config/systemd/user",
                  f"{p}/.local/bin", f"{p}/.bashrc", f"{p}/.profile", f"{p}/.ssh/authorized_keys", f"{p}/.cache/tmp"]
        return t

    def full_targets(self) -> list[str]:
        return ["/"]

    def skip_dirs(self) -> list[str]:
        return super().skip_dirs() + ["/proc", "/sys", "/dev", "/run", "/snap", "/var/cache/apt", "/var/lib/docker",
                                      "/var/lib/containers"]

    def watch_skip(self) -> tuple[str, ...]:
        return WATCH_SKIP

    def private_part(self, rel: str) -> bool:
        return any(part.startswith(".") for part in rel.split("/"))

    # ------------------------------------------------------------------ trust
    def _trusted(self, path: str) -> bool:
        return self.own.owned(path)

    def trusted(self, path: str) -> bool:
        return bool(path) and self.own.owned(path)       # a set lookup: no cache needed

    def unchanged(self, path: str, fd: int | None = None) -> bool:
        return self.own.unchanged(path, fd)

    def self_samples(self) -> Iterator[str]:
        cands = sorted(p for p in self.own.paths
                       if p.startswith(("/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/libexec/", "/opt/"))
                       and not p.endswith((".py", ".pyc", ".h", ".txt", ".gz", ".png", ".svg", ".mo", ".json")))
        if not cands:
            for d in ("/usr/bin", "/usr/sbin", "/usr/libexec"):
                try:
                    cands += [os.path.join(d, f) for f in os.listdir(d)]
                except OSError:
                    pass
        import random
        random.Random(42).shuffle(cands)
        for p in cands:
            try:
                if os.path.isfile(p) and not os.path.islink(p) and os.access(p, os.X_OK):
                    yield p
            except OSError:
                continue

    def integrity(self) -> list[tuple[str, str]]:
        """Package programs whose contents changed since install (dpkg --verify), excluding config files."""
        if self.own.manager != "dpkg":
            return []
        try:
            out = spawn(["dpkg", "--verify"], timeout=1800).stdout
        except (OSError, subprocess.TimeoutExpired):
            return []
        bad = []
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2 and len(parts[0]) == 9 and parts[0][2] == "5" and parts[1] != "c":
                path = parts[-1]
                if path.startswith(("/usr/bin/", "/usr/sbin/", "/usr/lib/", "/bin/", "/sbin/", "/lib/")):
                    bad.append((path, f"dpkg --verify: {parts[0]}"))
        return bad

    # ------------------------------------------------------------------ processes
    def _proc(self, p):
        x = super()._proc(p)
        if x is not None and x.exe:
            try:
                link = os.readlink(f"/proc/{x.pid}/exe")
                x.deleted = link.endswith(" (deleted)")
                x.exe = link.removesuffix(" (deleted)")
            except OSError:
                pass
        return x

    def write_bytes(self, pid: int) -> int | None:
        """Bytes passed to write() (wchar): write_bytes counts only what reaches a disk, which is
        nothing on tmpfs and seconds late elsewhere."""
        try:
            io = psutil.Process(pid).io_counters()
            return getattr(io, "write_chars", io.write_bytes)
        except (psutil.Error, OSError):
            return None

    def injected(self, pid: int) -> bool:
        try:
            return any(e.startswith(b"LD_PRELOAD=") for e in Path(f"/proc/{pid}/environ").read_bytes().split(b"\0"))
        except OSError:
            return False

    def sockets(self, pid: int) -> int:
        try:
            return sum(1 for fd in os.listdir(f"/proc/{pid}/fd")
                       if os.readlink(f"/proc/{pid}/fd/{fd}").startswith("socket:"))
        except OSError:
            return 0

    # ------------------------------------------------------------------ the service
    def realtime(self, service):
        from . import fanotify as fa
        try:
            rt = FanotifyRealtime(service, self)
            rt.start_fan()
            return rt
        except (fa.FanotifyError, OSError) as exc:
            service.log(f"fanotify is not available ({exc}); using the folder watcher instead")
            return super().realtime(service)


def watched_mounts() -> list[str]:
    real = {"ext4", "ext3", "ext2", "xfs", "btrfs", "f2fs", "overlay", "vfat", "exfat", "ntfs3", "jfs", "reiserfs",
            "zfs", "bcachefs"}
    out = []
    for line in Path("/proc/self/mounts").read_text().splitlines():
        dev, mnt, fstype = line.split()[:3]
        mnt = mnt.replace("\\040", " ")
        if fstype in real and not mnt.startswith(("/proc", "/sys", "/run/live/rootfs", "/run/live/medium", "/boot/efi",
                                                  "/snap/")):
            out.append(mnt)
        elif fstype == "tmpfs" and mnt in ("/tmp", "/dev/shm", "/var/tmp"):
            out.append(mnt)               # where downloaded droppers usually land
    return out or ["/"]


class FanotifyRealtime:
    """fanotify for Phagos, built so a program can never be left waiting.

    Every permission event is answered exactly once (`pending` is the single source of truth: an
    answer and the closing of its descriptor happen together, under a lock). A watchdog answers
    "allow" for any event still waiting after STALL_S and logs every thread's stack, so a stall is
    both healed and explained. If the reading thread dies, the fanotify descriptor is closed (the
    kernel then allows everything pending) and real-time protection starts again.
    """
    kind = "fanotify"
    blocks_before_start = True
    STALL_S = 2.0
    EXEC_BUDGET_S = 1.0                  # a program waits at most this long for its verdict
    BACKLOG = 4000                       # write events waiting to be scanned; beyond this, skip

    def __init__(self, service, platform: Linux):
        from . import fanotify as fa
        self.fa, self.svc, self.p = fa, service, platform
        self.lock = threading.Lock()
        self.pending: dict[int, tuple[object, float]] = {}
        self.pool = cf.ThreadPoolExecutor(max_workers=4, thread_name_prefix="phagos-exec")
        self.answerers = cf.ThreadPoolExecutor(max_workers=32, thread_name_prefix="phagos-answer")
        self.writes = cf.ThreadPoolExecutor(max_workers=2, thread_name_prefix="phagos-write")
        self.fan = None
        self.reader: threading.Thread | None = None
        self.last_dump = 0.0
        self.stalls = self.backlog = self.dropped = 0
        self.mounts: list[str] = []
        self.skip = tuple(s.lower() for s in WATCH_SKIP)
        self.stopping = False

    def start_fan(self) -> None:
        fa = self.fa
        self.fan = fa.Fanotify()
        self.mounts = []
        for m in watched_mounts():
            try:
                self.fan.mark_mount(m, fa.FAN_CLOSE_WRITE | fa.FAN_OPEN_EXEC_PERM)
                self.mounts.append(m)
            except fa.FanotifyError as exc:
                self.svc.log(f"not watching {m}: {exc}")

    def start(self) -> None:
        if self.fan is None:
            self.start_fan()
        self.svc.log(f"real-time protection (fanotify) on {self.mounts}")
        self.reader = threading.Thread(target=self._read, args=(self.fan,), name="phagos-realtime", daemon=True)
        self.reader.start()
        threading.Thread(target=self.watchdog, name="phagos-watchdog", daemon=True).start()

    def rewatch(self) -> None:
        pass                              # whole mounts are watched

    def stop(self) -> None:
        self.stopping = True
        try:
            self.fan.close()              # the kernel allows anything still waiting
        except (OSError, AttributeError):
            pass

    def stats(self) -> dict:
        return {"kind": self.kind, "mounts": len(self.mounts), "waiting": self.backlog, "skipped": self.dropped,
                "stalls": self.stalls, "blocks_before_start": True}

    def answer(self, fd: int, allow: bool) -> bool:
        """Answer one permission event (once; later calls for the same event do nothing)."""
        with self.lock:
            item = self.pending.pop(fd, None)
            if item is None:
                return False
            try:
                os.write(self.fan.fd, self.fa.response(fd, allow))
            except OSError as exc:
                self.svc.log(f"could not answer a program start: {exc}")
            finally:
                os.close(fd)
        return True

    def _exec(self, ev) -> None:
        allow = True
        try:
            # the scan reads its own copy of the descriptor: the event's own may be answered and
            # closed (by the watchdog) while a slow scan is still reading
            path, scan_fd = ev.path(), os.dup(ev.fd)
            fut = self.pool.submit(self.svc.on_exec, path, scan_fd, ev.pid)
            fut.add_done_callback(lambda _f, fd=scan_fd: os.close(fd))
            allow = fut.result(timeout=self.EXEC_BUDGET_S)
        except cf.TimeoutError:
            allow = True                  # never keep a program waiting
        except Exception as exc:
            self.svc.log(f"exec check failed: {exc}")
        finally:
            self.answer(ev.fd, allow)

    def _write(self, path: str, pid: int) -> None:
        """Scan a written file by path (the event's descriptor was closed at once, see _read)."""
        fd = None
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            self.svc.on_written(path, fd, pid)
        except FileNotFoundError:
            pass                              # already gone (temporary files)
        except Exception as exc:
            self.svc.log(f"write check failed: {exc}")
        finally:
            if fd is not None:
                os.close(fd)
            with self.lock:
                self.backlog -= 1

    def _read(self, fan) -> None:
        while True:
            try:
                events = fan.read()
            except OSError as exc:
                if fan is not self.fan or self.stopping:
                    return                  # replaced by the watchdog, or stopping
                self.svc.log(f"reading events failed: {exc}")
                time.sleep(0.2)
                continue
            for ev in events:
                if ev.fd == self.fa.FAN_NOFD:
                    continue
                if ev.is_perm:
                    with self.lock:
                        self.pending[ev.fd] = (ev, time.monotonic())
                    try:
                        self.answerers.submit(self._exec, ev)
                    except RuntimeError:
                        self.answer(ev.fd, True)
                else:
                    # never hold an event's descriptor in a queue: with many writes (a browser
                    # starting) the open descriptors reach the limit, the kernel can then hand
                    # Phagos no events at all, and every program start waits for an answer
                    # that cannot come. Keep the path, close the descriptor now.
                    path = ev.path()
                    os.close(ev.fd)
                    if not path or path.startswith(SKIP_WRITES) or any(s in path.lower() for s in self.skip) \
                            or self.svc.ignored(path):
                        continue
                    with self.lock:
                        if self.backlog >= self.BACKLOG:
                            self.dropped += 1
                            continue
                        self.backlog += 1
                    self.writes.submit(self._write, path, ev.pid)

    def watchdog(self) -> None:
        import faulthandler
        while not self.stopping:
            time.sleep(0.5)
            now = time.monotonic()
            with self.lock:
                late = [fd for fd, (_, t) in self.pending.items() if now - t > self.STALL_S]
            for fd in late:
                if self.answer(fd, True):
                    self.stalls += 1
            if late and now - self.last_dump > 60:
                self.last_dump = now
                self.svc.log(f"{len(late)} program start(s) waited over {self.STALL_S}s; allowed them. Threads:")
                faulthandler.dump_traceback(file=sys.stdout, all_threads=True)
                sys.stdout.flush()
            if self.reader is not None and not self.reader.is_alive() and not self.stopping:
                self.svc.log("real-time thread stopped; restarting it")
                old = self.fan
                with self.lock:
                    for fd in list(self.pending):
                        os.close(fd)
                    self.pending.clear()
                try:
                    old.close()                 # the kernel allows anything still waiting
                except OSError:
                    pass
                self.start_fan()
                self.reader = threading.Thread(target=self._read, args=(self.fan,), name="phagos-realtime", daemon=True)
                self.reader.start()
