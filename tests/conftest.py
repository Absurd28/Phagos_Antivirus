"""Shared test setup: Phagos on this computer's own platform class, but with a temporary state
folder, a fake home, the repo's rules, a private IPC address, and an explicit list of trusted
programs (so no test depends on dpkg, Authenticode or codesign)."""
from __future__ import annotations

import os
import secrets
import subprocess
import sys
import time
from pathlib import Path

import psutil
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from phagos.platform import current  # noqa: E402

RULES = ROOT / "phagos" / "rules"
PY = sys.executable


def make_platform(tmp_path: Path, trusted=(), extra_rules=()):
    base = type(current())
    home = tmp_path / "home" / "u"
    for d in ("Documents", "Downloads", "Pictures", "Desktop"):
        (home / d).mkdir(parents=True, exist_ok=True)
    if sys.platform == "win32":
        address = rf"\\.\pipe\phagos-test-{secrets.token_hex(4)}"
    else:
        address = str(Path(os.environ.get("PHAGOS_TEST_SOCK_DIR", "/tmp")) / f"phagos-{secrets.token_hex(4)}.sock")

    class TestPlatform(base):
        def rules_dirs(self):
            return [RULES, *extra_rules]

        def ipc_address(self):
            return address

        def trusted(self, path):
            return bool(path) and os.path.normcase(os.path.realpath(path)) in self.trusted_paths

        def unchanged(self, path, fd=None):
            return self.trusted(path)

        def skip_dirs(self):
            return [str(self.state_dir)]

        def watch_roots(self, homes):
            return [h.path for h in homes]

        def user_state_dir(self):
            d = tmp_path / "user-state"
            d.mkdir(exist_ok=True)
            return d

    kw = {"state_dir": tmp_path / "state", "homes": [str(home)]}
    if sys.platform.startswith("linux"):
        kw["dpkg_info"] = str(tmp_path / "no-dpkg")
    p = TestPlatform(**kw)
    p.trusted_paths = {os.path.normcase(os.path.realpath(t)) for t in trusted}
    p.home = home
    return p


@pytest.fixture
def plat(tmp_path):
    return make_platform(tmp_path)


@pytest.fixture
def ph(tmp_path):
    from phagos.service import Phagos
    p = make_platform(tmp_path)
    s = Phagos(p, seed=1, train=False)
    s.home = p.home
    yield s
    s.shutdown()


def me(plat, path) -> str:
    """The user key of whoever runs the tests, as Phagos names them (by a file they own)."""
    return plat.owner(str(path))


def child(code: str, *args: str) -> subprocess.Popen:
    """A harmless Python child process running `code`."""
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return subprocess.Popen([PY, "-c", code, *args], creationflags=flags)


def stopped(pid: int) -> bool:
    """The process is paused (SIGSTOP on Linux and macOS, all threads suspended on Windows)."""
    try:
        return psutil.Process(pid).status() == psutil.STATUS_STOPPED
    except psutil.NoSuchProcess:
        return False


def wait_for(cond, timeout: float = 10.0, step: float = 0.1) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(step)
    return cond()
