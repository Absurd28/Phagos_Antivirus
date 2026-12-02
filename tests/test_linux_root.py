"""Linux, as root: the real fanotify path. A written test file is quarantined, and a blocklisted
program is refused before it starts (the kernel waits for Phagos's answer). Skipped unless root on
Linux (CI runs it with sudo)."""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys

import pytest

from conftest import make_platform, wait_for
from phagos import testfile
from phagos.service import Phagos

# Every subprocess here starts with start_new_session=True: Python's posix_spawn path holds the
# interpreter lock while the child starts, and the child's start waits for this very process's
# fanotify answer (see phagos.platform.linux.spawn).

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux") or os.geteuid() != 0,
                                reason="fanotify needs root on Linux")


def test_fanotify_quarantines_on_write_and_blocks_before_start(tmp_path):
    bad = tmp_path / "bad-tool"
    shutil.copy(shutil.which("true"), bad)
    with open(bad, "ab") as f:
        f.write(os.urandom(16))                          # a hash nothing else has
    bad.chmod(0o755)
    local = tmp_path / "local"
    local.mkdir()
    (local / "test.sha256").write_text(hashlib.sha256(bad.read_bytes()).hexdigest() + " Test.Blocklisted\n")
    ph = Phagos(make_platform(tmp_path, extra_rules=[local]), seed=1, train=False)
    ph.rt = ph.p.realtime(ph)
    assert ph.rt.kind == "fanotify" and ph.rt.blocks_before_start
    ph.rt.start()
    try:
        f = ph.p.home / "Downloads" / "check.txt"           # written by another process: Phagos ignores its own
        subprocess.run([sys.executable, "-c", "import sys; open(sys.argv[1], 'wb').write(bytes.fromhex(sys.argv[2]))",
                        str(f), testfile.content().hex()], check=True, start_new_session=True)
        assert wait_for(lambda: not f.exists(), 10), ph.rt.stats()
        with pytest.raises(PermissionError):
            subprocess.run([str(bad)], check=False, start_new_session=True)
        assert wait_for(lambda: not bad.exists(), 10)
        threats = {e["threat"] for e in ph.store.events(10, ("threat",))}
        assert {"Phagos-Test-File", "Test.Blocklisted"} <= threats
        assert subprocess.run([shutil.which("true")], start_new_session=True).returncode == 0      # everything else still runs
    finally:
        ph.shutdown()
