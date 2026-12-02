"""The Phagos service: runs as root (Linux, macOS) or LocalSystem (Windows).

Real-time protection    files are scanned when written; a malicious program is blocked before it
                        starts (Linux, fanotify) or stopped right after it starts (Windows, macOS)
Behaviour monitoring    every 2 s: processes' signals go to the Dendritic Cell Algorithm; an
                        anomalous process is paused and its user decides
Ransomware shield       decoy files in users' folders; writing or removing one is a sure sign
Scans                   quick, full and custom, one at a time (plus a package check on Linux)
API                     JSON lines on a local socket or pipe (ipc.py); what a caller may do depends
                        on who it is; restoring, allowing and turning protection off need an administrator

Response policy (like Windows Defender): known malware is blocked and quarantined automatically;
a suspicious file is reported and, when it is a program being started, paused until the user
decides; a process acting dangerously is paused until the user chooses stop, quarantine or allow.

Which process wrote a file: fanotify says so (Linux). Windows' and macOS's change notifications do
not, so writes are charged at each tick to the process whose own write counter grew the most.
"""
from __future__ import annotations

import json
import logging
import logging.handlers
import os
import queue
import random
import sys
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path

from . import __version__
from .core import features as F
from .core.engines import clonal
from .core.engines.dca import DendriticCells
from .core.engines.nsa import NegativeSelection
from .core.engines.rules import RuleSet
from .core.quarantine import Quarantine, QuarantineError
from .core.scanner import Scanner, Verdict, walk
from .core.store import Store
from .platform.base import DECOY_FOLDERS, DECOY_NAME, Home, Peer, Platform, Proc, interpreter, script_of

TICK_S = 2.0
HOT_ENTROPY = 7.5
MIN_CHARGE = 64 * 1024               # a process must have written this much in a tick to be charged with writes
DECOY_TEXT = ("Quarterly budget review\n\nRevenue and costs by region, to be finalised before the board "
              "meeting. Keep this file: it is used by the system.\n") * 20


class ApiError(Exception):
    pass


@dataclass
class Activity:
    writes: int = 0             # files written in user folders
    hot: int = 0                # of them, random-looking (likely encrypted)
    canary: int = 0             # decoy files written or removed
    bad_writes: int = 0         # files written that a signature rule flagged
    paths: list[str] = field(default_factory=list)

    def add(self, o: "Activity") -> None:
        self.writes += o.writes
        self.hot += o.hot
        self.canary += o.canary
        self.bad_writes += o.bad_writes
        self.paths = (self.paths + o.paths)[-5:]

    def __bool__(self) -> bool:
        return bool(self.writes or self.hot or self.canary or self.bad_writes)


@dataclass
class Paused:
    event_id: int
    key: str
    pid: int
    user: str
    exe: str
    script: str | None
    reasons: list[str]
    mcav: float
    threat: str = "Behavior.Dangerous"
    ts: float = field(default_factory=time.time)


def make_log(state: Path | None) -> logging.Logger:
    log = logging.getLogger("phagos")
    if not log.handlers:
        log.setLevel(logging.INFO)
        h = logging.StreamHandler(sys.stdout)
        h.setFormatter(logging.Formatter("phagos: %(message)s"))
        log.addHandler(h)
        if state is not None:
            try:
                fh = logging.handlers.RotatingFileHandler(state / "phagos.log", maxBytes=2 << 20, backupCount=2,
                                                          encoding="utf-8")
                fh.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
                log.addHandler(fh)
            except OSError:
                pass
    return log


class Phagos:
    def __init__(self, platform: Platform, seed: int | None = None, train: bool = True, logger=None):
        self.p = platform
        state = platform.state_dir
        platform.secure_dir(state)
        self._log = logger or make_log(state)
        self.rules = RuleSet.load(*platform.rules_dirs())
        self.store = Store(state / "phagos.db")
        self.quarantine = Quarantine(state / "quarantine", platform.owner)
        self.nsa: NegativeSelection | None = self._load_nsa()
        self.scanner = Scanner(self.rules, self.nsa, self.store.is_allowed, platform.risky)
        self.dca = DendriticCells(seed=seed)
        self.rng = random.Random(seed)
        self.lock = threading.RLock()
        self.cache: OrderedDict[tuple, Verdict] = OrderedDict()
        self.activity: dict[str, Activity] = {}
        self.loose = Activity()                     # writes no process was named for (Windows, macOS)
        self.writes_prev: dict[str, int] = {}
        self.cpu_prev: dict[str, tuple[float, float]] = {}
        self.sock_prev: dict[str, int] = {}
        self.paused: dict[int, Paused] = {}
        self.allowed_behaviour: set[str] = set(self.store.get("allowed_behaviour", []))
        self.subscribers: list[tuple[queue.Queue, Peer]] = []
        self.decoys: dict[str, tuple[int, float]] = {}
        self.scan_job: dict | None = None
        self.realtime = bool(self.store.get("realtime", True))
        self.training = False
        self.rt = None
        self.server = None
        self.own_pid = os.getpid()
        self._homes: tuple[float, list[Home]] = (0.0, [])
        self.skip = tuple(os.path.normcase(s) for s in platform.skip_dirs())
        self.stopping = threading.Event()
        if self.nsa is None and train:
            threading.Thread(target=self.train_self, name="phagos-train", daemon=True).start()

    def log(self, msg: str) -> None:
        self._log.info(msg)

    # ------------------------------------------------------------------ the self model
    def _load_nsa(self) -> NegativeSelection | None:
        p = self.p.state_dir / "nsa.json"
        if p.exists():
            try:
                return NegativeSelection.from_json(json.loads(p.read_text(encoding="utf-8")))
            except (OSError, ValueError, KeyError):
                pass
        return None

    def train_self(self, limit: int = 2500, samples=None) -> int:
        """Learn "self" from the programs this computer already has, then generate detectors."""
        self.training = True
        try:
            try:
                if hasattr(os, "nice"):
                    os.nice(10)
            except OSError:
                pass
            vecs = []
            for p in (samples if samples is not None else self.p.self_samples()):
                if len(vecs) >= limit:
                    break
                info = F.read(p, risky=self.p.risky)
                if info and (info.traits["binary"] or info.traits["script"]):
                    vecs.append(info.vector)
            nsa = NegativeSelection(F.DIM, seed=42)
            nsa.add_self(vecs)
            nsa.train()
            nsa.save(self.p.state_dir / "nsa.json")
            with self.lock:
                self.nsa = nsa
                self.scanner.nsa = nsa
                self.cache.clear()
            self.log(f"learned self from {len(vecs)} programs; {len(nsa.detectors)} detectors")
            return len(vecs)
        finally:
            self.training = False

    def _save_nsa(self) -> None:
        if self.nsa is not None:
            self.nsa.save(self.p.state_dir / "nsa.json")

    # ------------------------------------------------------------------ users, paths, decoys
    def homes(self) -> list[Home]:
        t, h = self._homes
        if time.monotonic() - t > 60 or not h:
            h = self.p.homes()
            self._homes = (time.monotonic(), h)
        return h

    def home_of(self, path: str) -> Home | None:
        n = os.path.normcase(path)
        for h in self.homes():
            hp = os.path.normcase(h.path)
            if n.startswith(hp.rstrip("\\/") + os.sep):
                return h
        return None

    def ignored(self, path: str) -> bool:
        n = os.path.normcase(path)
        return any(n == s or n.startswith(s.rstrip("\\/") + os.sep) for s in self.skip) or ".phagos-restore" in n

    def user_files(self, path: str, home: Home) -> bool:
        rel = os.path.relpath(path, home.path).replace("\\", "/")
        return not self.p.private_part(rel)

    def place_decoys(self) -> int:
        for home in self.homes():
            for d in DECOY_FOLDERS:
                folder = Path(home.path) / d
                if not folder.is_dir():
                    continue
                p = folder / DECOY_NAME
                try:
                    if not p.exists():
                        self.p.place_file(p, DECOY_TEXT, home)
                    st = p.stat()
                    self.decoys[str(p)] = (st.st_size, st.st_mtime)
                except OSError:
                    continue
        return len(self.decoys)

    def check_decoys(self) -> list[str]:
        """Decoys removed or changed since last check."""
        hit = []
        for p, (size, mtime) in list(self.decoys.items()):
            try:
                st = os.stat(p)
                if (st.st_size, st.st_mtime) != (size, mtime):
                    hit.append(p)
            except FileNotFoundError:
                hit.append(p)
            except OSError:
                continue
        return hit

    # ------------------------------------------------------------------ events
    def subscribe(self, peer: Peer) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=1000)
        with self.lock:
            self.subscribers.append((q, peer))
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self.lock:
            self.subscribers[:] = [s for s in self.subscribers if s[0] is not q]

    def publish(self, ev: dict, user: str | None) -> None:
        with self.lock:
            subs = list(self.subscribers)
        for q, peer in subs:
            if user is None or peer.admin or peer.user == user:
                try:
                    q.put_nowait(ev)
                except queue.Full:
                    pass

    def record(self, kind: str, verdict: Verdict | None = None, user: str | None = None, **kw) -> dict:
        data: dict = dict(kind=kind, user=user)
        if verdict is not None:
            data.update(level=verdict.level, threat=verdict.threat, path=verdict.path, engine=verdict.engine,
                        detail={"reasons": verdict.reasons, "sha256": verdict.sha256, "score": round(verdict.score, 2)})
        for k, v in kw.items():
            if k == "detail" and isinstance(v, dict) and isinstance(data.get("detail"), dict):
                data["detail"] = {**data["detail"], **v}
            else:
                data[k] = v
        data["id"] = self.store.event(**data)
        data["ts"] = time.time()
        self.publish(data, user)
        return data

    # ------------------------------------------------------------------ files
    @staticmethod
    def _key(st: os.stat_result) -> tuple:
        return (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size)

    def verdict(self, path: str, fd: int | None = None, hash_limit: int | None = None) -> Verdict:
        try:
            st = os.fstat(fd) if fd is not None else os.stat(path)
        except OSError:
            return Verdict(path)
        k = self._key(st) + (path,)
        with self.lock:
            v = self.cache.get(k)
            if v is not None:
                self.cache.move_to_end(k)
                return v
        v = self.scanner.scan(path, fd) if hash_limit is None else self.scanner.scan(path, fd, hash_limit)
        with self.lock:
            self.cache[k] = v
            while len(self.cache) > 50000:
                self.cache.popitem(last=False)
        return v

    def contain(self, v: Verdict, user: str | None, how: str) -> dict:
        """Act on a verdict by policy: quarantine the malicious, report the suspicious, and only note
        an anomaly that Negative Selection alone sees (no popup: builds and new tools are unusual too)."""
        if v.engine == "nsa":
            return self.record("anomaly", v, user, action="noted")
        if v.level == "malicious" and self.p.unchanged(v.path):
            return self.record("anomaly", v, user, action="matched a rule, but it is exactly the file its vendor or "
                                                          "package installed: left in place")
        if v.level == "malicious":
            meta = None
            for attempt in range(5):                # a program just stopped may hold its file a moment longer
                try:
                    meta = self.quarantine.add(v.path, v.threat, v.level, v.engine)
                    break
                except QuarantineError as exc:
                    err = exc
                    if not os.path.exists(v.path):
                        break
                    time.sleep(0.3 * (attempt + 1))
            if meta is None:
                return self.record("threat", v, user, action=f"{how}; could not quarantine: {err}")
            if self.nsa is not None and v.vector and (v.vector[2] or v.vector[3] or v.vector[11]):
                if clonal.mature(self.nsa, v.vector, v.threat, rng=self.rng) is not None:
                    self._save_nsa()
            return self.record("threat", v, user, action=f"{how}; quarantined",
                               detail={"reasons": v.reasons, "quarantine": meta["id"], "sha256": v.sha256})
        return self.record("suspicious", v, user, action=how)

    def on_exec(self, path: str, fd: int, pid: int) -> bool:
        """Linux (fanotify): allow or deny a program about to start. Must return within a second."""
        if not self.realtime or pid == self.own_pid:
            return True
        try:
            packaged = os.fstat(fd).st_uid == 0 and self.p.trusted(path)
        except OSError:
            packaged = False
        # a packaged program is checked on its sampled bytes only: hashing a 250 MB browser at every
        # start would cost more than it finds (the full scan's package check covers replaced binaries)
        v = self.verdict(path, fd, hash_limit=0 if packaged else None)
        if v.level == "clean":
            return True
        if v.engine == "nsa" or (packaged and self.p.unchanged(path, fd)):
            threading.Thread(target=self.contain, args=(v, None, "ran"), daemon=True).start()
            return True
        proc = self.p.proc(pid)
        user = proc.user if proc else self.p.owner(path)
        threading.Thread(target=self.contain, args=(v, user, "blocked from running"), daemon=True).start()
        return False

    def on_process_started(self, proc: Proc) -> None:
        """Windows and macOS (and Linux without fanotify): a program has just started. A malicious one
        is stopped and quarantined; a suspicious one is paused until its user decides."""
        if not self.realtime or proc.pid == self.own_pid or proc.name in self.p.protected \
                or proc.name.lower() in self.p.protected:
            return
        targets = [proc.exe]
        if interpreter(proc):
            s = script_of(proc)
            if s:
                targets.append(s)
        for t in targets:
            if not t or self.ignored(t):
                continue
            trusted = self.p.trusted(t)
            v = self.verdict(t, hash_limit=0 if trusted else None)
            if v.level == "clean":
                continue
            if v.engine == "nsa" or (trusted and self.p.unchanged(t)):
                threading.Thread(target=self.contain, args=(v, None, "ran"), daemon=True).start()
                continue
            tree = [proc.pid] + self.p.descendants(proc.pid)
            if v.level == "malicious":
                self.p.kill(tree)
                self.contain(v, proc.user, "stopped right after it started")
            else:
                self.p.suspend(tree)
                self.pause(proc, 1.0, v.reasons or [f"{v.threat}"], threat=v.threat, target=t, suspended=True)
            return

    def note_write(self, path: str) -> None:
        """A write the watcher saw (before its scan): decoys count at once."""
        if path in self.decoys:
            with self.lock:
                self.loose.canary += 1

    def note_deleted(self, path: str) -> None:
        if path in self.decoys:
            with self.lock:
                self.loose.canary += 1

    def on_written(self, path: str, fd: int | None, pid: int | None) -> None:
        if not self.realtime or pid == self.own_pid or not path or self.ignored(path):
            return
        home = self.home_of(path)
        resp = self.responsible(pid) if (home is not None and pid) else None
        if path in self.decoys:
            if resp is not None:
                with self.lock:
                    self.activity.setdefault(resp.key, Activity()).canary += 1
                self.pause(resp, 1.0, [f"wrote the decoy file {path}"])
            return
        try:
            st = os.fstat(fd) if fd is not None else os.stat(path)
        except OSError:
            return
        if st.st_size > 64 * 1024 * 1024:
            return
        hot = False
        if home is not None and self.user_files(path, home) and (pid is None or resp is not None):
            if st.st_size >= 4096:
                try:
                    if fd is not None:
                        sample = F.pread(fd, 65536, 0)
                    else:
                        with open(path, "rb") as fh:
                            sample = fh.read(65536)
                    hot = F.entropy(sample) >= HOT_ENTROPY
                except OSError:
                    pass
            with self.lock:
                a = self.activity.setdefault(resp.key, Activity()) if resp is not None else self.loose
                a.writes += 1
                if hot:
                    a.hot += 1
                    a.paths = (a.paths + [path])[-5:]
        v = self.verdict(path, fd)
        if v.level != "clean":
            if v.level == "malicious":
                with self.lock:
                    a = self.activity.setdefault(resp.key, Activity()) if resp is not None else self.loose
                    a.bad_writes += 1
            self.contain(v, self.p.owner(path), "found when written")

    # ------------------------------------------------------------------ behaviour (Danger Theory)
    def responsible(self, pid: int, depth: int = 8) -> Proc | None:
        """The process to judge for what `pid` does: past trusted tools (openssl, cp, PowerShell's
        own helpers) up the parent chain to the first program that is not trusted, or to an
        interpreter running a script that is not trusted. A user's own `cp` in a terminal stays
        charged to `cp`."""
        p = self.p.proc(pid)
        if p is None:
            return None
        first = p
        for _ in range(depth):
            if not self._trusted_proc(p):
                return p
            if p.ppid <= 1:
                break
            parent = self.p.proc(p.ppid)
            if parent is None or parent.user != p.user or (interpreter(parent) and script_of(parent) is None):
                break                                   # reached an interactive shell or another user
            p = parent
        return first

    def _trusted_proc(self, p: Proc) -> bool:
        if not self.p.trusted(p.exe):
            return False
        if interpreter(p):
            s = script_of(p)
            return s is None or self.p.trusted(s)       # an interactive shell, or a trusted script
        return True

    def signals(self, p: Proc, a: Activity, cpu_frac: float, new_sockets: int, injected: bool,
                age_s: float) -> tuple[float, float, float, list[str]]:
        """(pamp, danger, safe, reasons) for one process over one sampling period."""
        why = []
        pamp = 0.0
        if a.canary:
            pamp += 10; why.append(f"wrote or removed {a.canary} decoy file(s)")
        if a.bad_writes:
            pamp += 5; why.append(f"wrote {a.bad_writes} file(s) flagged by signatures")
        if F.in_risky_place(p.exe, self.p.risky):
            pamp += 2; why.append("runs from a temporary or download folder")
        if p.deleted:
            pamp += 3; why.append("runs from a deleted file")
        if injected:
            pamp += 2; why.append("code injected through the loader")
        danger = 0.0
        if a.hot > 3:               # saving a few photos or archives is normal; dozens a second is not
            danger += (a.hot - 3) * 0.8; why.append(f"rewrote {a.hot} file(s) with random-looking data")
        if a.writes:
            danger += a.writes * 0.1
        if cpu_frac > 0.9:          # on its own never enough (simulations, builds), only with other signs
            danger += 1; why.append("CPU flat out")
        if new_sockets > 0:
            danger += min(4, new_sockets * 0.5); why.append(f"{new_sockets} new connection(s)")
        safe = 5.0 if self._trusted_proc(p) else 0.5
        if age_s > 600 and a.writes == 0:
            safe += 2
        return min(10, pamp), min(10, danger), min(10, safe), why

    def _allowed(self, p: Proc) -> bool:
        target = (script_of(p) if interpreter(p) else None) or p.exe
        return p.key in self.allowed_behaviour or f"path:{target}" in self.allowed_behaviour

    def _skip_proc(self, p: Proc) -> bool:
        return p.pid in (0, 1, self.own_pid) or not p.exe or p.name in self.p.protected \
            or p.name.lower() in self.p.protected

    def tick(self, now: float | None = None, only: set[int] | None = None) -> list[Paused]:
        """One behaviour sample of every active process; pauses the ones the dendritic cells flag.
        `only` limits it to some pids (tests)."""
        now = time.monotonic() if now is None else now
        with self.lock:
            acts, self.activity = self.activity, {}
            loose, self.loose = self.loose, Activity()
        decoy_hits = self.check_decoys() if self.decoys else []
        procs = [p for p in self.p.processes() if (only is None or p.pid in only) and not self._skip_proc(p)]
        # writes no process was named for go to the process that wrote the most bytes this tick
        deltas: dict[str, int] = {}
        for p in procs:
            wb = self.p.write_bytes(p.pid)
            if wb is None:
                continue
            prev = self.writes_prev.get(p.key)
            self.writes_prev[p.key] = wb
            if prev is not None:
                deltas[p.key] = wb - prev
        if decoy_hits and not loose.canary and not any(a.canary for a in acts.values()):
            loose.canary += len(decoy_hits)
        if loose:
            top = max(deltas.items(), key=lambda kv: kv[1], default=(None, 0))
            if top[0] is not None and top[1] >= MIN_CHARGE:
                acts.setdefault(top[0], Activity()).add(loose)
            elif acts and loose.canary:
                k = max(acts, key=lambda k: acts[k].writes)      # fanotify named the writers: the busiest
                acts[k].add(loose)
        seen, flagged = set(), []
        up = time.time()
        for p in procs:
            seen.add(p.key)
            prev = self.cpu_prev.get(p.key)
            self.cpu_prev[p.key] = (p.cpu, now)
            cpu_frac = (p.cpu - prev[0]) / max(0.1, now - prev[1]) if prev else 0.0
            a = acts.get(p.key, Activity())
            risky = F.in_risky_place(p.exe, self.p.risky) or p.deleted
            if not (a or cpu_frac > 0.5 or risky):
                continue
            if self._allowed(p) or any(x.key == p.key for x in self.paused.values()):
                continue
            n_sock = self.p.sockets(p.pid)
            new_sock = max(0, n_sock - self.sock_prev.get(p.key, n_sock))
            self.sock_prev[p.key] = n_sock
            pamp, danger, safe, why = self.signals(p, a, cpu_frac, new_sock, self.p.injected(p.pid), up - p.start)
            if decoy_hits and a.canary:
                why = why + [f"decoy file(s) changed or removed: {', '.join(decoy_hits)}"]
            self.dca.sample(p.key, pamp, danger, safe)
            if self.dca.anomalous(p.key):
                paused = self.pause(p, self.dca.mcav(p.key)[0], why)
                if paused:
                    flagged.append(paused)
        for gone in set(self.cpu_prev) - seen:
            self.cpu_prev.pop(gone, None)
            self.sock_prev.pop(gone, None)
            self.writes_prev.pop(gone, None)
            self.dca.forget(gone)
        if decoy_hits:
            for d in decoy_hits:
                self.decoys.pop(d, None)
            self.place_decoys()                   # put fresh ones back
        return flagged

    def pause(self, p: Proc, mcav: float, why: list[str], threat: str = "Behavior.Dangerous", target: str | None = None,
              suspended: bool = False) -> Paused | None:
        with self.lock:
            if self._allowed(p) or any(x.key == p.key for x in self.paused.values()):
                return None
            if not suspended:
                self.p.suspend([p.pid] + self.p.descendants(p.pid))
            script = target if target and target != p.exe else (script_of(p) if interpreter(p) else None)
            engine = "dca" if threat == "Behavior.Dangerous" else "start"
            ev = self.record("behavior", None, p.user, level="suspicious", threat=threat, path=script or p.exe,
                             pid=p.pid, exe=p.exe, engine=engine, action="paused",
                             detail={"reasons": why, "mcav": round(mcav, 2), "cmdline": p.cmdline[:6]})
            x = Paused(ev["id"], p.key, p.pid, p.user, p.exe, script, why, mcav, threat)
            self.paused[x.event_id] = x
        self.log(f"paused {p.exe} (pid {p.pid}): {'; '.join(why)}")
        return x

    def decide(self, event_id: int, choice: str, peer: Peer) -> dict:
        x = self.paused.get(event_id)
        if x is None:
            raise ApiError("nothing is waiting for that decision")
        if not peer.admin and peer.user != x.user:
            raise ApiError("that program belongs to another user")
        targets = [x.pid] + self.p.descendants(x.pid)
        if choice == "allow":
            self.p.resume(targets)
            self.allowed_behaviour |= {x.key, f"path:{x.script or x.exe}"}
            self.store.put("allowed_behaviour", sorted(self.allowed_behaviour)[-500:])
            if x.threat != "Behavior.Dangerous":
                v = self.scanner.scan(x.script or x.exe)
                if v.sha256:
                    self.store.allow(v.sha256, v.path, x.threat)
                    self.cache.clear()
            self.dca.forget(x.key)
            action = "allowed by you"
        elif choice in ("kill", "quarantine"):
            self.p.kill(targets)
            action = "stopped"
            if choice == "quarantine":
                target = x.script or x.exe
                if target and not self.p.trusted(target):
                    time.sleep(0.3)
                    v = self.scanner.scan(target)
                    v.level, v.engine = "malicious", "dca"
                    v.threat = x.threat if x.threat != "Behavior.Dangerous" else "Behavior.Dangerous"
                    try:
                        meta = self.quarantine.add(target, v.threat, v.level, v.engine)
                        action = f"stopped; {target} quarantined"
                        if self.nsa is not None and v.vector:
                            clonal.mature(self.nsa, v.vector, v.threat, rng=self.rng)
                            self._save_nsa()
                        self.record("threat", v, x.user, action="quarantined after you chose to",
                                    detail={"quarantine": meta["id"], "from_event": event_id})
                    except QuarantineError as exc:
                        action = f"stopped; could not quarantine: {exc}"
                else:
                    action = "stopped (it is a system or vendor program, so it was not quarantined)"
            self.dca.forget(x.key)
        else:
            raise ApiError("choose kill, quarantine or allow")
        self.store.set_action(event_id, action)
        del self.paused[event_id]
        out = {"event_id": event_id, "action": action}
        self.publish({"kind": "decided", **out}, x.user)
        return out

    # ------------------------------------------------------------------ scans
    def start_scan(self, kind: str, path: str | None, peer: Peer) -> dict:
        with self.lock:
            if self.scan_job and not self.scan_job["done"]:
                raise ApiError("a scan is already running")
            homes = [h for h in self.homes() if peer.admin or h.user == peer.user]
            if kind == "quick":
                exes = sorted({p.exe for p in self.p.processes() if p.exe and os.path.isfile(p.exe)})
                targets = self.p.quick_targets(homes) + exes
            elif kind == "full":
                targets = self.p.full_targets() if peer.admin else [h.path for h in homes]
            elif kind == "custom" and path:
                real = os.path.realpath(path)
                if not os.path.exists(real):
                    raise ApiError(f"{path} does not exist")
                if not peer.admin and not self._may_read(real, peer):
                    raise ApiError(f"you cannot scan {path}")
                targets = [real]
            else:
                raise ApiError("scan kind must be quick, full or custom (with a path)")
            self.scan_job = {"id": int(time.time()), "kind": kind, "targets": targets[:5], "scanned": 0,
                             "found": [], "current": "", "done": False, "started": time.time(), "finished": None,
                             "user": peer.user, "admin": peer.admin}
            job = self.scan_job
        threading.Thread(target=self._scan, args=(job, targets), daemon=True).start()
        return {k: v for k, v in job.items() if k not in ("user", "admin")}

    def _may_read(self, path: str, peer: Peer) -> bool:
        n = os.path.normcase(path)
        for h in self.homes():
            hp = os.path.normcase(h.path)
            if h.user == peer.user and (n == hp or n.startswith(hp.rstrip("\\/") + os.sep)):
                return True
        tmp = [os.path.normcase(t) for t in ("/tmp", "/var/tmp", "/private/tmp")]
        return any(n == t or n.startswith(t + os.sep) for t in tmp) if os.name != "nt" else False

    def _scan(self, job: dict, targets: list[str]) -> None:
        try:
            for p in walk(targets, self.skip):
                if self.stopping.is_set():
                    break
                job["current"] = p
                job["scanned"] += 1
                v = self.verdict(p)
                if v.level != "clean":
                    ev = self.contain(v, self.p.owner(p) or job["user"], f"found by a {job['kind']} scan")
                    job["found"].append({"path": p, "level": v.level, "threat": v.threat, "engine": v.engine,
                                         "action": ev.get("action"), "event_id": ev.get("id")})
            if job["kind"] == "full" and job["admin"]:
                for path, how in self.p.integrity():
                    self.record("integrity", None, None, level="suspicious", threat="Integrity.Modified", path=path,
                                engine="packages", action="reported", detail={"how": how})
                    job["found"].append({"path": path, "level": "suspicious", "threat": "Integrity.Modified",
                                         "engine": "packages", "action": "reported"})
        finally:
            job["done"], job["finished"], job["current"] = True, time.time(), ""
            self.store.put(f"last_{job['kind']}_scan", {"ts": job["finished"], "scanned": job["scanned"],
                                                        "found": len(job["found"])})
            self.record("scan", None, job["user"], action=f"{job['kind']} scan finished",
                        detail={"scanned": job["scanned"], "found": len(job["found"])})

    # ------------------------------------------------------------------ API
    def status(self) -> dict:
        last = {k: self.store.get(f"last_{k}_scan") for k in ("quick", "full", "custom")}
        threats = [e for e in self.store.events(500, ("threat", "suspicious", "behavior"))
                   if e["ts"] > time.time() - 30 * 86400]
        nsa = self.nsa
        rt = self.rt.stats() if self.rt is not None else {"kind": "off"}
        return {
            "product": "Phagos", "version": __version__, "system": self.p.describe(), "realtime": self.realtime,
            "realtime_engine": rt, "protected": self.realtime and not self.paused and self.rt is not None,
            "engines": {"rules": len(self.rules.rules), "blocklist": len(self.rules.blocklist),
                        "self_samples": len(nsa.self_points) if nsa else 0,
                        "detectors": len(nsa.detectors) if nsa else 0,
                        "memory_detectors": sum(1 for d in nsa.detectors if d.memory) if nsa else 0,
                        "self_model": "learning" if self.training else ("ready" if nsa else "not learned yet"),
                        "dendritic_cells": "watching"},
            "ransomware_shield": {"decoys": len(self.decoys)},
            "threats_30_days": len(threats), "quarantined": len(self.quarantine.items()),
            "paused": [vars(p) for p in self.paused.values()],
            "last_scans": last, "scan": self.scan_status(),
        }

    def scan_status(self) -> dict | None:
        j = self.scan_job
        return None if j is None else {k: v for k, v in j.items() if k not in ("user", "admin")}

    def respond(self, req: dict, peer: Peer) -> dict:
        try:
            return {"ok": True, **self.api(req, peer)}
        except (ApiError, QuarantineError) as exc:
            return {"ok": False, "error": str(exc)}
        except Exception as exc:                    # never let one request take the service down
            self.log(f"request {req.get('method')!r} failed: {exc!r}")
            return {"ok": False, "error": f"internal error: {exc}"}

    def api(self, req: dict, peer: Peer) -> dict:
        m, a = req.get("method"), req.get("params") or {}
        if not isinstance(a, dict):
            raise ApiError("params must be an object")
        if m == "status":
            return self.status()
        if m == "scan":
            return self.start_scan(a.get("kind", "quick"), a.get("path"), peer)
        if m == "scan_status":
            return {"scan": self.scan_status()}
        if m == "history":
            ev = self.store.events(int(a.get("limit", 50)))
            return {"events": [e for e in ev if peer.admin or e["user"] in (None, peer.user)]}
        if m == "quarantine_list":
            items = self.quarantine.items()
            return {"items": [i for i in items if peer.admin or i.get("owner") == peer.user]}
        if m == "quarantine_file":
            path = os.path.realpath(str(a.get("path", "")))
            if not os.path.isfile(path):
                raise ApiError(f"{a.get('path')} is not a file")
            if not peer.admin and self.p.owner(path) != peer.user:
                raise ApiError("not allowed: the file is not yours")
            v = self.scanner.scan(path)
            meta = self.quarantine.add(path, v.threat or "Quarantined.ByUser", v.level, v.engine or "user")
            self.record("threat", v, peer.user, action="quarantined by you", detail={"quarantine": meta["id"]})
            return {"quarantined": meta}
        if m in ("quarantine_restore", "quarantine_delete", "allow", "unallow", "realtime"):
            if not peer.admin:
                raise ApiError("not allowed: an administrator must approve this")
            if m == "quarantine_restore":
                meta = self.quarantine.restore(str(a.get("id", "")))
                self.store.allow(meta["sha256"], meta["path"], meta["threat"])
                if self.nsa is not None:
                    info = F.read(meta["path"], risky=self.p.risky)
                    if info:
                        self.nsa.tolerate(info.vector)
                        self._save_nsa()
                self.cache.clear()
                self.record("restored", None, meta.get("owner"), path=meta["path"], threat=meta["threat"],
                            action="restored and allowed")
                return {"restored": meta}
            if m == "quarantine_delete":
                self.quarantine.delete(str(a.get("id", "")))
                return {"deleted": a.get("id")}
            if m == "allow":
                sha = str(a.get("sha256", ""))
                if len(sha) != 64:
                    raise ApiError("allow needs the file's sha256")
                self.store.allow(sha, str(a.get("path", "")), str(a.get("threat", "")))
                if self.nsa is not None and a.get("path"):
                    info = F.read(str(a["path"]), risky=self.p.risky)
                    if info:
                        self.nsa.tolerate(info.vector)
                        self._save_nsa()
                self.cache.clear()
                return {"allowed": sha}
            if m == "unallow":
                return {"removed": self.store.unallow(str(a.get("sha256", "")))}
            if m == "realtime":
                self.realtime = bool(a.get("on", True))
                self.store.put("realtime", self.realtime)
                self.record("settings", None, peer.user,
                            action=f"real-time protection turned {'on' if self.realtime else 'off'}")
                return {"realtime": self.realtime}
        if m == "allowed_list":
            return {"items": self.store.allowed()}
        if m == "decide":
            return self.decide(int(a.get("event_id", -1)), str(a.get("choice", "")), peer)
        if m == "whoami":
            return {"user": peer.user, "admin": peer.admin}
        raise ApiError(f"unknown method {m!r}")

    # ------------------------------------------------------------------ running
    def start(self) -> None:
        from .ipc import Server
        self.place_decoys()
        rt = self.p.realtime(self)
        rt.start()
        self.rt = rt
        # the API opens only once protection runs, so no caller ever sees a half-started service
        self.server = Server(self.p.ipc_address(), self.respond, self.subscribe, self.unsubscribe, self.log)
        self.server.start()
        self.log(f"Phagos {__version__} on {self.p.name}: {len(self.rules.rules)} rules, self model "
                 f"{'ready' if self.nsa else 'learning'}, {len(self.decoys)} decoys")

    def run(self, stop: threading.Event | None = None) -> None:
        stop = stop or self.stopping
        self.start()
        last_prune = last_decoys = time.time()
        while not stop.is_set():
            try:
                self.tick()
            except Exception as exc:
                self.log(f"behaviour check failed: {exc!r}")
            if time.time() - last_prune > 86400:
                self.store.prune()
                last_prune = time.time()
            if time.time() - last_decoys > 60:      # users and their folders can appear after boot
                self.place_decoys()
                if hasattr(self.rt, "rewatch"):
                    self.rt.rewatch()
                last_decoys = time.time()
            stop.wait(TICK_S)
        self.shutdown()

    def shutdown(self) -> None:
        self.stopping.set()
        with self.lock:
            for q, _ in self.subscribers:
                try:
                    q.put_nowait(None)
                except queue.Full:
                    pass
        if self.rt is not None:
            self.rt.stop()
        if self.server is not None:
            self.server.stop()


def main(argv: list[str] | None = None) -> int:
    import argparse
    import signal
    from .platform import current
    ap = argparse.ArgumentParser(prog="phagos service", description="run the Phagos protection service")
    ap.add_argument("--train-only", action="store_true", help="learn the self model and exit")
    args = ap.parse_args(argv)
    p = current()
    if not p.is_admin():
        print("The Phagos service must run as root (Linux, macOS) or as an administrator / LocalSystem (Windows).",
              file=sys.stderr)
        return 1
    ph = Phagos(p, train=not args.train_only)
    if args.train_only:
        n = ph.train_self()
        print(f"phagos: learned self from {n} programs; {len(ph.nsa.detectors)} detectors")
        return 0
    stop = threading.Event()
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, lambda *a: stop.set())
    try:
        ph.run(stop)
    except KeyboardInterrupt:
        ph.shutdown()
    return 0
