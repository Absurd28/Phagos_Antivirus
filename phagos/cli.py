"""phagos: Phagos from a terminal (and the entry point of every Phagos program).

  phagos status                     protection state, engines, last scans
  phagos scan [--quick|--full|PATH] run a scan and wait for it
  phagos history [-n 20]            protection history
  phagos quarantine [list|restore ID|delete ID]
  phagos allowed                    files you allowed
  phagos realtime on|off            (administrator)
  phagos test-file [PATH]           save the harmless Phagos test file, to check protection works
  phagos ui                         open the Phagos Security window
  phagos agent                      run this user's agent (notifications and the window; started at login)
  phagos service                    run the protection service (root / administrator; started at boot)
  phagos winservice                 (Windows) how the Service Control Manager starts the service
  phagos admin --in F --out F       the elevated helper the window uses for administrator actions
  phagos install-service            (Linux AppImage) install the service and menu entries; as root
  phagos uninstall-service          (Linux AppImage) remove them; as root
"""
from __future__ import annotations

import argparse
import datetime as dt
import sys
import time

from . import __version__
from .ipc import Client, PhagosError


def _ts(t) -> str:
    return dt.datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M") if t else "never"


def _admin_hint(exc: PhagosError) -> str:
    if "administrator" in str(exc):
        how = "an elevated (Run as administrator) terminal" if sys.platform == "win32" else "sudo"
        return f"{exc} (run this with {how}, or use the Phagos Security window)"
    return str(exc)


def cli(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="phagos", description="Phagos, an antivirus designed like an immune system")
    ap.add_argument("--version", action="version", version=f"Phagos {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    sc = sub.add_parser("scan")
    g = sc.add_mutually_exclusive_group()
    g.add_argument("--quick", action="store_true")
    g.add_argument("--full", action="store_true")
    sc.add_argument("path", nargs="?")
    h = sub.add_parser("history")
    h.add_argument("-n", type=int, default=20)
    q = sub.add_parser("quarantine")
    q.add_argument("action", nargs="?", default="list", choices=["list", "restore", "delete"])
    q.add_argument("id", nargs="?")
    sub.add_parser("allowed")
    r = sub.add_parser("realtime")
    r.add_argument("state", choices=["on", "off"])
    t = sub.add_parser("test-file")
    t.add_argument("path", nargs="?")
    a = ap.parse_args(argv)
    if a.cmd == "test-file":
        from pathlib import Path
        from . import testfile
        target = Path(a.path) if a.path else Path.home() / "Downloads" / f"phagos-test-{int(time.time())}.txt"
        if target.is_dir():
            target = target / f"phagos-test-{int(time.time())}.txt"
        print("saved the harmless Phagos test file:", testfile.write(target))
        return 0
    c = Client()
    try:
        if a.cmd == "status":
            s = c.call("status")
            e, rt = s["engines"], s.get("realtime_engine", {})
            print(f"Phagos {s['version']} on {s['system']['system']}: real-time protection "
                  f"{'ON' if s['realtime'] else 'OFF'}{'' if s['protected'] else ' (action needed)'}")
            print(f"  real-time engine: {rt.get('kind')}; programs "
                  f"{'blocked before they start' if rt.get('blocks_before_start') else 'stopped right after they start'}")
            if s["system"].get("full_disk_access") is False:
                print("  Full Disk Access: MISSING (System Settings > Privacy & Security > Full Disk Access)")
            print(f"  signatures: {e['rules']} rules, {e['blocklist']} blocklisted files")
            print(f"  immune model: {e['self_model']}; {e['self_samples']} self samples, {e['detectors']} detectors "
                  f"({e['memory_detectors']} memory)")
            print(f"  ransomware shield: {s['ransomware_shield']['decoys']} decoys")
            print(f"  threats in 30 days: {s['threats_30_days']}; quarantined: {s['quarantined']}")
            for k, v in s["last_scans"].items():
                if v:
                    print(f"  last {k} scan: {_ts(v['ts'])}, {v['scanned']} files, {v['found']} found")
            for p in s["paused"]:
                print(f"  PAUSED: {p['exe']} (pid {p['pid']}): {'; '.join(p['reasons'])}  [event {p['event_id']}]")
        elif a.cmd == "scan":
            kind = "full" if a.full else ("custom" if a.path else "quick")
            c.call("scan", kind=kind, path=a.path)
            last = -1
            while True:
                st = c.call("scan_status")["scan"]
                if st["scanned"] // 500 != last // 500:
                    print(f"  {st['scanned']} files...", file=sys.stderr)
                last = st["scanned"]
                if st["done"]:
                    break
                time.sleep(1)
            print(f"{kind} scan: {st['scanned']} files, {len(st['found'])} found")
            for f in st["found"]:
                print(f"  {f['level'].upper():10} {f['threat']:32} {f['path']}  ({f['action']})")
            return 2 if st["found"] else 0
        elif a.cmd == "history":
            for e in c.call("history", limit=a.n)["events"]:
                print(f"{_ts(e['ts'])}  {e['kind']:10} {e.get('threat') or '':28} {e.get('path') or '':40} "
                      f"{e.get('action') or ''}")
        elif a.cmd == "quarantine":
            if a.action == "list":
                for i in c.call("quarantine_list")["items"]:
                    print(f"{i['id']}  {_ts(i['ts'])}  {i['threat']:28} {i['path']}")
            elif not a.id:
                ap.error("give the quarantine ID")
            elif a.action == "restore":
                print("restored:", c.call("quarantine_restore", timeout=300, id=a.id)["restored"]["path"])
            else:
                c.call("quarantine_delete", timeout=300, id=a.id)
                print("deleted for good:", a.id)
        elif a.cmd == "allowed":
            for i in c.call("allowed_list")["items"]:
                print(f"{i['sha256'][:16]}…  {i['threat']:28} {i['path']}")
        elif a.cmd == "realtime":
            out = c.call("realtime", timeout=300, on=a.state == "on")
            print("real-time protection", "on" if out["realtime"] else "off")
    except PhagosError as exc:
        print(f"phagos: {_admin_hint(exc)}", file=sys.stderr)
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    windowed = sys.stdout is None or getattr(sys, "frozen", False) and sys.executable.lower().endswith("phagosw.exe")
    if not argv:
        if windowed or (getattr(sys, "frozen", False) and sys.platform == "darwin"):
            argv = ["ui"]                               # double-clicked: open the window
        else:
            argv = ["--help"]
    cmd, rest = argv[0], argv[1:]
    if cmd == "service":
        from .service import main as service_main
        return service_main(rest)
    if cmd == "winservice":
        from .winservice import main as win_main
        return win_main()
    if cmd == "agent":
        from .agent import main as agent_main
        return agent_main(rest)
    if cmd == "ui":
        from .agent import ui_main
        return ui_main(rest[0] if rest else "")
    if cmd == "admin":
        from .agent import admin_main
        return admin_main(rest)
    if cmd in ("install-windows-service", "uninstall-windows-service"):
        from . import winservice
        from .platform.base import self_command
        return winservice.install(self_command()[0]) if cmd.startswith("install") else winservice.uninstall()
    if cmd in ("install-service", "uninstall-service", "--install-service", "--uninstall-service"):
        from .linux_install import main as install_main
        return install_main(cmd.lstrip("-"))
    return cli(argv)


if __name__ == "__main__":
    sys.exit(main())
