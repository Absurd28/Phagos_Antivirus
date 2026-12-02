"""Real-time protection without kernel hooks (Windows, macOS, and Linux without fanotify).

Files:     the system's change notifications through `watchdog` (ReadDirectoryChangesW on Windows,
           FSEvents on macOS, inotify on Linux). A file is scanned once it has been quiet for a
           moment, so a download still being written is not scanned half-way.
Programs:  the process list is checked twice a second; a program that was not there before has its
           file (and its script, for interpreters) scanned. A malicious one is stopped right after it
           starts, not before: without a kernel driver, Windows and macOS do not let a user-mode
           program hold a start.

Neither tells Phagos which process wrote a file; the service charges writes to processes by their
own write counters (see service.Phagos.tick).
"""
from __future__ import annotations

import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

QUIET_S = 0.6            # a written file is scanned after this long without new writes
POLL_S = 0.5             # process list
BACKLOG = 4000           # written files waiting for a scan; beyond this, skip (counted)


class _Handler(FileSystemEventHandler):
    def __init__(self, rt: "WatcherRealtime"):
        self.rt = rt

    def on_created(self, event):
        if not event.is_directory:
            self.rt.touched(event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self.rt.touched(event.src_path)

    def on_closed(self, event):
        if not event.is_directory:
            self.rt.touched(event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self.rt.touched(event.dest_path)

    def on_deleted(self, event):
        if not event.is_directory:
            self.rt.deleted(event.src_path)

    def on_events_lost(self, event):
        self.rt.lost += 1


class WatcherRealtime:
    kind = "watcher"
    blocks_before_start = False

    def __init__(self, service, platform, watch_processes: bool = True):
        self.svc, self.p = service, platform
        self.watch_processes = watch_processes
        self.lock = threading.Lock()
        self.pending: dict[str, float] = {}
        self.pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="phagos-write")
        self.observer = None
        self.roots: list[str] = []
        self.skip = tuple(s.lower() for s in platform.watch_skip())
        self.stop_event = threading.Event()
        self.known: set[int] = set()
        self.dropped = self.lost = self.scanned = 0
        self.threads: list[threading.Thread] = []

    # ------------------------------------------------------------------ files
    def wanted(self, path: str) -> bool:
        low = path.lower().replace("\\", "/")
        return not any(s in low for s in self.skip) and not self.svc.ignored(path)

    def touched(self, path: str) -> None:
        if not self.wanted(path):
            return
        self.svc.note_write(path)
        with self.lock:
            if path not in self.pending and len(self.pending) >= BACKLOG:
                self.dropped += 1
                return
            self.pending[path] = time.monotonic()

    def deleted(self, path: str) -> None:
        self.svc.note_deleted(path)

    def _flush(self) -> None:
        while not self.stop_event.wait(0.2):
            now = time.monotonic()
            with self.lock:
                ready = [p for p, t in self.pending.items() if now - t >= QUIET_S]
                for p in ready:
                    del self.pending[p]
            for p in ready:
                self.pool.submit(self._scan, p)

    def _scan(self, path: str) -> None:
        try:
            self.svc.on_written(path, None, None)
            self.scanned += 1
        except Exception as exc:                          # never let one file stop the watcher
            self.svc.log(f"write check failed for {path}: {exc}")

    # ------------------------------------------------------------------ programs
    def _poll(self) -> None:
        self.known = self.p.pids()
        while not self.stop_event.wait(POLL_S):
            try:
                now = self.p.pids()
            except Exception as exc:
                self.svc.log(f"process list failed: {exc}")
                continue
            new = now - self.known
            self.known = now
            for pid in sorted(new):
                proc = self.p.proc(pid)
                if proc is not None:
                    try:
                        self.svc.on_process_started(proc)
                    except Exception as exc:
                        self.svc.log(f"program check failed for pid {pid}: {exc}")

    # ------------------------------------------------------------------ life
    def start(self) -> None:
        self.roots = [r for r in dict.fromkeys(self.p.watch_roots(self.svc.homes()))]
        self.observer = Observer()
        watching = []
        for r in self.roots:
            try:
                with os.scandir(r):                 # a folder it cannot open would crash the watcher's thread
                    pass
                self.observer.schedule(_Handler(self), r, recursive=True)
                watching.append(r)
            except (OSError, RuntimeError) as exc:
                self.svc.log(f"not watching {r}: {exc}")
        self.observer.start()
        self.roots = watching
        self.threads = [threading.Thread(target=self._flush, name="phagos-flush", daemon=True)]
        if self.watch_processes:
            self.threads.append(threading.Thread(target=self._poll, name="phagos-procs", daemon=True))
        for t in self.threads:
            t.start()
        self.svc.log(f"real-time protection: watching {len(watching)} folder(s); programs checked as they start")

    def rewatch(self) -> None:
        """New users' folders can appear after boot."""
        want = [r for r in dict.fromkeys(self.p.watch_roots(self.svc.homes())) if r not in self.roots]
        for r in want:
            try:
                with os.scandir(r):
                    pass
                self.observer.schedule(_Handler(self), r, recursive=True)
                self.roots.append(r)
            except (OSError, RuntimeError):
                pass

    def stop(self) -> None:
        self.stop_event.set()
        if self.observer is not None:
            try:
                self.observer.stop()
                self.observer.join(timeout=5)
            except RuntimeError:
                pass
        self.pool.shutdown(wait=False, cancel_futures=True)

    def stats(self) -> dict:
        return {"kind": self.kind, "folders": len(self.roots), "waiting": len(self.pending), "skipped": self.dropped,
                "events_lost": self.lost, "blocks_before_start": self.blocks_before_start}
