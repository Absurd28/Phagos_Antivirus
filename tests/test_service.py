"""The service's logic on this computer's own system: files written, programs started, scans,
quarantine, the API's permissions, decoys, and behaviour. Real, harmless child processes are
paused, stopped or resumed; a harmless "ransomware simulator" (a child that writes random bytes into
new files in a fake home) is caught through the real folder watcher.
"""
from __future__ import annotations

import os
import shutil
import sys
import time
from pathlib import Path

import psutil
import pytest

from conftest import PY, RULES, child, make_platform, me, stopped, wait_for
from phagos import testfile
from phagos.core.engines.rules import RuleSet
from phagos.platform.base import Peer
from phagos.platform.watch import WatcherRealtime
from phagos.service import Activity, ApiError, Phagos

SLEEP = "import time; time.sleep(60)"


def tree(p) -> set[int]:
    """A child and its children (on Windows a venv's python.exe starts the real Python as a child)."""
    try:
        return {p.pid} | {c.pid for c in psutil.Process(p.pid).children(recursive=True)}
    except psutil.NoSuchProcess:
        return {p.pid}


def worker(p) -> int:
    """The Python process doing the work: the deepest one in the tree (not Windows's conhost)."""
    for pid in sorted(tree(p), reverse=True):
        try:
            q = psutil.Process(pid)
            if "python" in q.name().lower() and not any("python" in c.name().lower() for c in q.children()):
                return pid
        except psutil.NoSuchProcess:
            continue
    return p.pid


def started(ph, p, script: Path | None = None):
    """The child as Phagos sees it, once its command line is readable."""
    def ready():
        x = ph.p.proc(worker(p))
        return x if x and x.cmdline and (script is None or any(str(script) in a for a in x.cmdline)) else None
    assert wait_for(lambda: ready() is not None, 10)
    return ready()


def kill(p):
    for pid in tree(p):
        try:
            psutil.Process(pid).kill()
        except psutil.NoSuchProcess:
            pass


# ---------------------------------------------------------------- files
def test_test_file_written_to_downloads_is_quarantined(ph):
    f = testfile.write(ph.home / "Downloads" / "check.txt")
    ph.on_written(str(f), None, None)
    assert not f.exists()
    ev = ph.store.events(5, ("threat",))[0]
    assert ev["threat"] == "Phagos-Test-File" and "quarantined" in ev["action"]
    items = ph.quarantine.items()
    assert len(items) == 1 and items[0]["path"] == str(f)


def test_scan_finds_and_reports(ph):
    (ph.home / "Downloads" / "x.php").write_text("<?php eval(base64_decode($_POST['x'])); ?>")
    (ph.home / "Downloads" / "notes.txt").write_text("nothing to see")
    admin = Peer(None, "root", True)
    ph.start_scan("custom", str(ph.home / "Downloads"), admin)
    assert wait_for(lambda: ph.scan_status()["done"], 10)
    st = ph.scan_status()
    assert st["scanned"] >= 2
    assert [f["threat"] for f in st["found"]] == ["Webshell.PHP"]
    with pytest.raises(ApiError, match="does not exist"):
        ph.start_scan("custom", str(ph.home / "no" / "such"), admin)


def test_api_permissions(ph):
    f = testfile.write(ph.home / "Downloads" / "t.txt")
    owner = me(ph.p, f)
    ph.contain(ph.verdict(str(f)), owner, "test")
    qid = ph.quarantine.items()[0]["id"]
    user, admin = Peer(os.getpid(), owner, False), Peer(os.getpid(), "admin", True)
    assert ph.api({"method": "status"}, user)["realtime"] is True
    assert [i["id"] for i in ph.api({"method": "quarantine_list"}, user)["items"]] == [qid]
    assert ph.api({"method": "quarantine_list"}, Peer(1, "someone-else", False))["items"] == []
    with pytest.raises(ApiError, match="administrator"):
        ph.api({"method": "quarantine_restore", "params": {"id": qid}}, user)
    with pytest.raises(ApiError, match="administrator"):
        ph.api({"method": "realtime", "params": {"on": False}}, user)
    out = ph.api({"method": "quarantine_restore", "params": {"id": qid}}, admin)
    assert f.exists() and out["restored"]["threat"] == "Phagos-Test-File"
    assert ph.verdict(str(f)).engine == "allowed"          # restored means allowed
    with pytest.raises(ApiError, match="unknown method"):
        ph.api({"method": "rm_rf"}, admin)
    other = ph.home / "Downloads" / "mine.txt"
    other.write_text("hello")
    with pytest.raises(ApiError, match="not yours"):
        ph.api({"method": "quarantine_file", "params": {"path": str(other)}}, Peer(1, "someone-else", False))


def test_decoys_notice_tampering(ph):
    assert ph.place_decoys() == 4
    assert ph.check_decoys() == []
    decoy = ph.home / "Documents" / ".phagos-decoy.docx"
    with open(decoy, "r+b") as f:                       # rewritten in place, as ransomware does
        f.write(os.urandom(4096))
    assert ph.check_decoys() == [str(decoy)]


# ---------------------------------------------------------------- programs
def test_a_malicious_program_is_stopped_and_quarantined_when_it_starts(ph):
    script = ph.home / "Downloads" / "evil.py"
    script.write_text(f"# {testfile.signature()}\nimport time\ntime.sleep(60)\n")
    p = child("import runpy, sys; runpy.run_path(sys.argv[1])", str(script))
    try:
        proc = started(ph, p)
        proc.cmdline = [PY, str(script)]                  # as if started as `python evil.py`
        ph.on_process_started(proc)
        assert wait_for(lambda: p.poll() is not None, 10), "the program kept running"
        assert wait_for(lambda: not script.exists(), 10), "the script was not quarantined"
        ev = ph.store.events(5, ("threat",))[0]
        assert ev["threat"] == "Phagos-Test-File" and "stopped right after it started" in ev["action"]
    finally:
        kill(p)


def test_a_suspicious_program_is_paused_until_its_user_decides(ph):
    script = ph.home / "Downloads" / "cleanup.py"
    script.write_text("# wmic shadowcopy delete\nimport time\ntime.sleep(60)\n")
    p = child("import runpy, sys; runpy.run_path(sys.argv[1])", str(script))
    try:
        proc = started(ph, p)
        proc.cmdline = [PY, str(script)]
        ph.on_process_started(proc)
        assert len(ph.paused) == 1
        x = next(iter(ph.paused.values()))
        assert x.threat == "Win.ShadowCopy.Delete" and x.script == str(script)
        assert wait_for(lambda: stopped(proc.pid), 5)
        with pytest.raises(ApiError, match="another user"):
            ph.decide(x.event_id, "kill", Peer(1, "someone-else", False))
        out = ph.decide(x.event_id, "quarantine", Peer(None, x.user, False))
        assert "quarantined" in out["action"]
        assert wait_for(lambda: not psutil.pid_exists(proc.pid) or psutil.Process(proc.pid).status() == "zombie", 10)
        assert not script.exists()
    finally:
        kill(p)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="fanotify holds program starts on Linux only")
def test_exec_of_a_blocklisted_program_is_denied_and_others_run(tmp_path):
    import hashlib
    local = tmp_path / "local"
    local.mkdir()
    good, bad = tmp_path / "true-copy", tmp_path / "bad-tool"
    shutil.copy(shutil.which("true"), good)
    shutil.copy(shutil.which("true"), bad)
    with open(bad, "ab") as f:
        f.write(b"phagos-test-marker")
    (local / "test.sha256").write_text(hashlib.sha256(bad.read_bytes()).hexdigest() + " Test.Blocklisted\n")
    ph = Phagos(make_platform(tmp_path, extra_rules=[local]), seed=1, train=False)
    try:
        for path, expect in ((good, True), (bad, False)):
            fd = os.open(path, os.O_RDONLY)
            assert ph.on_exec(str(path), fd, 999999999) is expect
            os.close(fd)
        assert wait_for(lambda: not bad.exists(), 5) and good.exists()
    finally:
        ph.shutdown()


# ---------------------------------------------------------------- behaviour (Danger Theory)
def ransomware_like(ph, pid: int, ticks: int = 8):
    p = ph.p.proc(pid)
    out = []
    for i in range(ticks):
        ph.activity[p.key] = Activity(writes=40, hot=40, paths=["Documents/a.locked"])
        out += ph.tick(now=time.monotonic() + i * 2, only={pid})
    return out


def test_dangerous_behaviour_is_paused_then_stopped(ph):
    p = child(SLEEP)
    try:
        pid = started(ph, p).pid
        flagged = ransomware_like(ph, pid)
        assert len(flagged) == 1 and flagged[0].pid == pid
        assert wait_for(lambda: stopped(pid), 5)
        ev = ph.store.events(5, ("behavior",))[0]
        assert ev["action"] == "paused" and ev["engine"] == "dca"
        with pytest.raises(ApiError, match="another user"):
            ph.decide(flagged[0].event_id, "kill", Peer(1, "someone-else", False))
        assert ph.decide(flagged[0].event_id, "kill", Peer(None, flagged[0].user, False))["action"] == "stopped"
        assert wait_for(lambda: p.poll() is not None or not psutil.pid_exists(pid), 10)
    finally:
        kill(p)


def test_allowed_behaviour_resumes_and_is_left_alone(ph):
    p = child(SLEEP)
    try:
        pid = started(ph, p).pid
        flagged = ransomware_like(ph, pid)
        ph.decide(flagged[0].event_id, "allow", Peer(None, flagged[0].user, False))
        assert wait_for(lambda: not stopped(pid), 5)
        assert ransomware_like(ph, pid) == []                 # not asked again
    finally:
        kill(p)


def test_a_trusted_program_doing_the_same_is_not_paused(tmp_path):
    ph = Phagos(make_platform(tmp_path), seed=1, train=False)
    p = child(SLEEP)
    try:
        proc = started(ph, p)
        pid = proc.pid
        # trust the program the child really runs (macOS's framework Python re-runs itself as Python.app)
        ph.p.trusted_paths = {os.path.normcase(os.path.realpath(proc.exe))}
        assert ransomware_like(ph, pid, ticks=12) == []
        assert not stopped(pid)
    finally:
        kill(p)
        ph.shutdown()


SIMULATOR = r"""
import os, sys, time
folder = sys.argv[1]
n = 0
while True:
    for i in range(20):
        with open(os.path.join(folder, f"report-{n}-{i}.docx.locked"), "wb") as f:
            f.write(os.urandom(8192))
    n += 1
    time.sleep(0.25)
"""


def test_a_ransomware_simulator_is_caught_through_the_folder_watcher(ph):
    """No process is named for the writes (as on Windows and macOS): they are charged to the
    process whose own write counter grew, and the dendritic cells pause it."""
    folder = ph.home / "Documents" / "work"
    folder.mkdir()
    rt = WatcherRealtime(ph, ph.p, watch_processes=False)
    ph.rt = rt
    rt.start()
    p = child(SIMULATOR, str(folder))
    try:
        flagged = []
        deadline = time.monotonic() + 40
        while not flagged and time.monotonic() < deadline:
            time.sleep(0.5)
            flagged = ph.tick(only=tree(p))
        assert flagged, f"not paused; watcher: {rt.stats()}"
        x = flagged[0]
        assert any("random-looking" in r for r in x.reasons), x.reasons
        assert wait_for(lambda: stopped(x.pid), 5)
        ph.decide(x.event_id, "kill", Peer(None, x.user, False))
    finally:
        kill(p)
        rt.stop()


def test_ordinary_writes_are_not_an_attack(ph):
    folder = ph.home / "Documents" / "notes"
    folder.mkdir()
    rt = WatcherRealtime(ph, ph.p, watch_processes=False)
    ph.rt = rt
    rt.start()
    code = ("import sys, time, os\nfor n in range(40):\n"
            "    open(os.path.join(sys.argv[1], f'n{n}.txt'), 'w').write('Meeting notes. ' * 400)\n    time.sleep(0.25)\n")
    p = child(code, str(folder))
    try:
        flagged = []
        for _ in range(20):
            time.sleep(0.5)
            flagged += ph.tick(only=tree(p))
        assert flagged == []
    finally:
        kill(p)
        rt.stop()


# ---------------------------------------------------------------- real-time, end to end
def test_the_watcher_quarantines_a_test_file_saved_in_downloads(ph):
    rt = WatcherRealtime(ph, ph.p, watch_processes=False)
    ph.rt = rt
    rt.start()
    try:
        time.sleep(0.5)
        f = testfile.write(ph.home / "Downloads" / "phagos-test.txt")
        assert wait_for(lambda: not f.exists(), 15), f"still there; watcher: {rt.stats()}"
        assert ph.quarantine.items()[0]["threat"] == "Phagos-Test-File"
    finally:
        rt.stop()


def test_the_process_watcher_stops_a_malicious_program(ph):
    script = ph.home / "Downloads" / "evil2.py"
    script.write_text(f"# {testfile.signature()}\nimport time\ntime.sleep(60)\n")
    rt = WatcherRealtime(ph, ph.p, watch_processes=True)
    ph.rt = rt
    rt.start()
    p = None
    try:
        time.sleep(1)
        flags = getattr(__import__("subprocess"), "CREATE_NO_WINDOW", 0)
        p = __import__("subprocess").Popen([PY, str(script)], creationflags=flags)
        assert wait_for(lambda: p.poll() is not None, 15), "the program kept running"
        assert wait_for(lambda: not script.exists(), 10)
    finally:
        if p is not None:
            kill(p)
        rt.stop()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="fanotify is Linux's")
def test_fanotify_records_parse():
    from phagos.platform import fanotify as fa
    raw = fa.METADATA.pack(24, 3, 0, 24, fa.FAN_OPEN_EXEC_PERM, 7, 1234) + \
        fa.METADATA.pack(24, 3, 0, 24, fa.FAN_CLOSE_WRITE, 8, 99)
    evs = fa.parse(raw)
    assert [(e.fd, e.pid, e.is_perm) for e in evs] == [(7, 1234, True), (8, 99, False)]
    assert fa.response(7, False) == fa.RESPONSE.pack(7, fa.FAN_DENY)
    with pytest.raises(fa.FanotifyError):
        fa.parse(fa.METADATA.pack(24, 2, 0, 24, 0, 1, 1))


def test_rules_dir_is_complete():
    assert {f.name for f in RULES.iterdir()} >= {"common.toml", "linux.toml", "windows.toml", "macos.toml",
                                                 "blocklist.sha256"}
    assert len(RuleSet.load(RULES).rules) >= 25
