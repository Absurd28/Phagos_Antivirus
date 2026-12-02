"""Check an installed Phagos (run by release.yml right after installing each package on its runner).

    python packaging/smoke_test.py --cli "C:\\Program Files\\Phagos\\phagos.exe" --drop "%USERPROFILE%\\Downloads"

1. the installed service answers (`phagos status`) within a minute;
2. the harmless Phagos test file saved in a watched folder is quarantined within a minute;
3. the protection history names it.
Exit code 0 when all three hold. It prints what it saw, so a failed run explains itself.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from phagos import testfile  # noqa: E402
from phagos.ipc import Client, PhagosError  # noqa: E402


def wait(cond, seconds: float, what: str):
    end = time.monotonic() + seconds
    last = None
    while time.monotonic() < end:
        try:
            out = cond()
            if out:
                return out
        except Exception as exc:          # keep trying until the deadline; show the last error
            last = exc
        time.sleep(1)
    raise SystemExit(f"FAIL: {what} (last error: {last})")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli", required=True, help="the installed phagos program")
    ap.add_argument("--drop", required=True, help="a folder the service watches")
    ap.add_argument("--expect-engine", help="fanotify or watcher")
    a = ap.parse_args()
    c = Client(timeout=20)
    def running():
        s = c.call("status")
        return s if s["realtime_engine"]["kind"] != "off" else None
    status = wait(running, 90, "the Phagos service did not answer with real-time protection running")
    print("status:", json.dumps({k: status[k] for k in ("version", "system", "realtime", "realtime_engine", "engines")},
                                indent=1))
    assert status["realtime"], "real-time protection is off"
    assert status["engines"]["rules"] >= 25, status["engines"]
    if a.expect_engine:
        assert status["realtime_engine"]["kind"] == a.expect_engine, status["realtime_engine"]
    out = subprocess.run([a.cli, "status"], capture_output=True, text=True, timeout=60)
    print("phagos status:\n" + out.stdout + out.stderr)
    assert out.returncode == 0, f"`phagos status` exited with {out.returncode}"
    drop = Path(os.path.expandvars(a.drop))
    drop.mkdir(parents=True, exist_ok=True)
    time.sleep(3)                              # a folder just made: let the watcher see it
    f = testfile.write(drop / f"phagos-smoke-{int(time.time())}.txt")
    print("saved", f)
    wait(lambda: not f.exists(), 90, f"{f} was not quarantined")
    print("quarantined:", f)

    def named():
        try:
            ev = c.call("history", limit=20)["events"]
        except PhagosError:
            return None
        return [e for e in ev if e.get("threat") == "Phagos-Test-File" and (e.get("path") or "").endswith(f.name)]
    hits = wait(named, 30, "the history does not name the test file")
    print("history:", hits[0]["action"])
    print("SMOKE TEST PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
