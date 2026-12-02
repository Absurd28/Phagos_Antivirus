"""The Phagos agent: Phagos in each signed-in user's session (started at login).

  notifications  threats, suspicious files and paused programs; where the system's notifications
                 have buttons (Linux, and dialogs on macOS) the user decides there, otherwise the
                 Phagos Security window opens at the decision
  the app        a local web server (127.0.0.1, random port, secret token) for the Phagos Security
                 window; it relays requests to the service as this user, and asks for an
                 administrator (UAC, macOS's password prompt, polkit) for admin actions
"""
from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import sys
import threading
import time
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import testfile
from .ipc import Client, PhagosError
from .platform import current
from .platform.base import bundled_dir, self_command

UI = bundled_dir("ui")
USER_METHODS = {"status", "scan", "scan_status", "history", "quarantine_list", "quarantine_file", "allowed_list",
                "decide", "whoami"}
ADMIN_METHODS = {"quarantine_restore", "quarantine_delete", "allow", "unallow", "realtime"}
ADMIN_WHY = {"quarantine_restore": "restore a file from quarantine", "quarantine_delete": "delete a quarantined file",
             "allow": "allow a file Phagos flagged", "unallow": "stop allowing a file",
             "realtime": "change real-time protection"}
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


# ---------------------------------------------------------------------- administrator actions
def admin_call(method: str, params: dict) -> dict:
    """Run one admin request through an elevated copy of Phagos (`phagos admin`), which the user
    approves in the system's own prompt."""
    d = current().user_state_dir()
    tag = secrets.token_hex(6)
    pin, pout = d / f"admin-{tag}.in.json", d / f"admin-{tag}.out.json"
    pin.write_text(json.dumps({"method": method, "params": params}), encoding="utf-8")
    args = ["admin", "--in", str(pin), "--out", str(pout)]
    try:
        code = _elevated(args, ADMIN_WHY.get(method, "make a change"))
        try:
            out = json.loads(pout.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise PhagosError("the administrator prompt was cancelled" if code else "no answer from the elevated helper")
        if not out.pop("ok", False):
            raise PhagosError(out.get("error", "failed"))
        return out
    finally:
        for f in (pin, pout):
            try:
                f.unlink()
            except OSError:
                pass


def _elevated(args: list[str], why: str) -> int:
    cmd = self_command()
    if sys.platform == "win32":
        exe = cmd[0]
        gui = os.path.join(os.path.dirname(exe), "phagosw.exe")
        if exe.lower().endswith("phagos.exe") and os.path.exists(gui):
            exe = gui                                        # no console window flashing up
        return _runas(exe, subprocess.list2cmdline(cmd[1:] + args))
    if sys.platform == "darwin":
        import shlex
        line = " ".join(shlex.quote(c) for c in cmd + args)
        script = (f'do shell script "{_as_text(line)}" with administrator privileges '
                  f'with prompt "Phagos needs an administrator to {_as_text(why)}."')
        return subprocess.run(["osascript", "-e", script], capture_output=True, timeout=600).returncode
    appimage = os.environ.get("APPIMAGE")
    if appimage:
        cmd = [appimage]                                     # root cannot read the user's FUSE mount
    if not shutil.which("pkexec"):
        raise PhagosError("no pkexec on this system: run `sudo phagos ...` in a terminal instead")
    return subprocess.run(["pkexec"] + cmd + args, capture_output=True, timeout=600).returncode


def _runas(exe: str, params: str) -> int:
    """ShellExecuteExW with the "runas" verb (the UAC prompt), waiting for the elevated process.
    Plain ctypes: pywin32's shell module needs win32api, which Smart App Control blocks on some PCs."""
    import ctypes
    from ctypes import wintypes

    class SEI(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.DWORD), ("fMask", ctypes.c_ulong), ("hwnd", wintypes.HWND),
                    ("lpVerb", wintypes.LPCWSTR), ("lpFile", wintypes.LPCWSTR), ("lpParameters", wintypes.LPCWSTR),
                    ("lpDirectory", wintypes.LPCWSTR), ("nShow", ctypes.c_int), ("hInstApp", wintypes.HINSTANCE),
                    ("lpIDList", ctypes.c_void_p), ("lpClass", wintypes.LPCWSTR), ("hkeyClass", wintypes.HKEY),
                    ("dwHotKey", wintypes.DWORD), ("hIconOrMonitor", wintypes.HANDLE), ("hProcess", wintypes.HANDLE)]

    sei = SEI(cbSize=ctypes.sizeof(SEI), fMask=0x40 | 0x400, lpVerb="runas", lpFile=exe, lpParameters=params,
              nShow=0)                                   # SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI, SW_HIDE
    shell32, kernel32 = ctypes.windll.shell32, ctypes.windll.kernel32
    shell32.ShellExecuteExW.argtypes = [ctypes.POINTER(SEI)]
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    if not shell32.ShellExecuteExW(ctypes.byref(sei)) or not sei.hProcess:
        raise PhagosError("the administrator prompt was cancelled")      # ERROR_CANCELLED (1223) and others
    try:
        kernel32.WaitForSingleObject(sei.hProcess, 600_000)
        code = wintypes.DWORD()
        kernel32.GetExitCodeProcess(sei.hProcess, ctypes.byref(code))
        return code.value
    finally:
        kernel32.CloseHandle(sei.hProcess)


def _as_text(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def admin_main(argv: list[str]) -> int:
    """`phagos admin --in FILE --out FILE`: the elevated helper."""
    import argparse
    ap = argparse.ArgumentParser(prog="phagos admin")
    ap.add_argument("--in", dest="inp", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    try:
        req = json.loads(Path(a.inp).read_text(encoding="utf-8"))
        if req.get("method") not in ADMIN_METHODS:
            raise PhagosError("not an administrator action")
        out = {"ok": True, **Client().call(req["method"], timeout=300, **(req.get("params") or {}))}
    except (PhagosError, OSError, ValueError) as exc:
        out = {"ok": False, "error": str(exc)}
    Path(a.out).write_text(json.dumps(out, default=str), encoding="utf-8")
    return 0 if out["ok"] else 1


# ---------------------------------------------------------------------- notifications
def notify(title: str, body: str, actions: dict[str, str] | None = None, urgency: str = "normal") -> str | None:
    """A desktop notification; returns the action the user chose, when the system can ask."""
    actions = actions or {}
    try:
        if sys.platform == "win32":
            _toast(title, body)
            return None
        if sys.platform == "darwin":
            if actions:
                labels = list(actions.values())[:3]
                script = (f'display dialog "{_as_text(body)}" with title "{_as_text(title)}" buttons '
                          "{" + ", ".join(f'"{_as_text(x)}"' for x in labels) + "}"
                          f' default button "{_as_text(labels[-1])}" with icon caution giving up after 3600')
                out = subprocess.run(["osascript", "-e", script], capture_output=True, text=True, timeout=3700).stdout
                for k, label in actions.items():
                    if f"button returned:{label}" in out:
                        return k
                return None
            subprocess.run(["osascript", "-e", f'display notification "{_as_text(body)}" with title "{_as_text(title)}"'],
                           capture_output=True, timeout=30)
            return None
        if not shutil.which("notify-send"):
            return None
        cmd = ["notify-send", "-a", "Phagos", "-i", "security-high", "-u", urgency]
        if actions:
            cmd.append("--wait")
            for k, label in actions.items():
                cmd += ["-A", f"{k}={label}"]
        out = subprocess.run(cmd + [title, body], capture_output=True, text=True, timeout=3600)
        return out.stdout.strip() or None
    except (OSError, subprocess.TimeoutExpired):
        return None


def _toast(title: str, body: str) -> None:
    """A Windows toast through PowerShell's WinRT bridge (no extra packages)."""
    def x(s: str) -> str:
        return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
                .replace("'", "''"))
    ps = ("[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null;"
          "[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] > $null;"
          "$d = New-Object Windows.Data.Xml.Dom.XmlDocument;"
          f"$d.LoadXml('<toast><visual><binding template=\"ToastGeneric\"><text>{x(title)}</text><text>{x(body)}</text>"
          "</binding></visual></toast>');"
          "$app = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe';"
          "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app).Show("
          "[Windows.UI.Notifications.ToastNotification]::new($d))")
    subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps], capture_output=True, timeout=60,
                   creationflags=NO_WINDOW)


# ---------------------------------------------------------------------- the window
def token_file() -> Path:
    return current().user_state_dir() / "ui.token"


def read_token() -> tuple[int, str] | None:
    try:
        port, token = token_file().read_text(encoding="utf-8").split()
        return int(port), token
    except (OSError, ValueError):
        return None


def agent_alive(port: int) -> bool:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/alive", timeout=2) as r:
            return r.status == 200
    except OSError:
        return False


def app_url(page: str = "") -> str | None:
    t = read_token()
    if t is None or not agent_alive(t[0]):
        return None
    return f"http://127.0.0.1:{t[0]}/?t={t[1]}" + (f"#{page}" if page else "")


def _app_browser() -> list[str] | None:
    """A Chromium-based browser that can show the page as an app window (no tabs, no address bar)."""
    if sys.platform == "win32":
        for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles"), os.environ.get("LOCALAPPDATA")):
            for rel in (r"Microsoft\Edge\Application\msedge.exe", r"Google\Chrome\Application\chrome.exe"):
                if base and os.path.exists(os.path.join(base, rel)):
                    return [os.path.join(base, rel)]
        return None
    if sys.platform == "darwin":
        for app in ("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
                    "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"):
            if os.path.exists(app):
                return [app]
        return None
    for name in ("chromium", "chromium-browser", "google-chrome", "microsoft-edge", "brave-browser"):
        if shutil.which(name):
            return [shutil.which(name)]
    return None


def open_window(page: str = "") -> bool:
    url = app_url(page)
    if url is None:
        return False
    br = _app_browser()
    if br:
        try:
            subprocess.Popen(br + [f"--app={url}", "--window-size=1100,760"], stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, start_new_session=True, creationflags=NO_WINDOW)
            return True
        except OSError:
            pass
    return webbrowser.open(url)


def ui_main(page: str = "") -> int:
    """`phagos ui`: open the Phagos Security window, starting this user's agent if it is not running."""
    if not open_window(page):
        start_agent_detached()
        for _ in range(50):
            time.sleep(0.2)
            if open_window(page):
                return 0
        notify("Phagos", "The Phagos window could not be opened.")
        return 1
    return 0


def start_agent_detached() -> None:
    kw = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL, "stdin": subprocess.DEVNULL}
    if sys.platform == "win32":
        kw["creationflags"] = NO_WINDOW | getattr(subprocess, "DETACHED_PROCESS", 0)
    else:
        kw["start_new_session"] = True
    cmd = self_command()
    if sys.platform == "win32" and cmd[0].lower().endswith("phagos.exe"):
        gui = os.path.join(os.path.dirname(cmd[0]), "phagosw.exe")
        if os.path.exists(gui):
            cmd = [gui]
    subprocess.Popen(cmd + ["agent"], **kw)


# ---------------------------------------------------------------------- the agent
def on_event(ev: dict, client: Client) -> None:
    kind, threat, path = ev.get("kind"), ev.get("threat") or "", ev.get("path") or ""
    detail = ev.get("detail") if isinstance(ev.get("detail"), dict) else {}
    reasons = "; ".join((detail or {}).get("reasons", [])[:2])
    can_ask = sys.platform != "win32"
    try:
        if kind == "threat":
            notify("Threat removed", f"{threat} in {path}\n{ev.get('action', '')}.", {}, "critical")
        elif kind == "suspicious":
            if not can_ask:
                notify("Suspicious file", f"{threat}: {path}\n{reasons}")
                open_window("history")
                return
            choice = notify("Suspicious file", f"{threat}: {path}\n{reasons}",
                            {"open": "Details", "allow": "Allow", "quarantine": "Quarantine"})
            if choice == "quarantine":
                client.call("quarantine_file", timeout=300, path=path)
            elif choice == "allow" and detail.get("sha256"):
                admin_call("allow", {"sha256": detail["sha256"], "path": path, "threat": threat})
            elif choice == "open":
                open_window("history")
        elif kind == "behavior":
            title = "Phagos paused a program"
            body = f"{path} (pid {ev.get('pid')}): {reasons or threat}.\nIt stays paused until you choose."
            if not can_ask:
                notify(title, body)
                open_window("behavior")
                return
            choice = notify(title, body, {"allow": "Allow", "quarantine": "Stop and quarantine", "kill": "Stop it"},
                            "critical")
            if choice in ("kill", "quarantine", "allow"):
                client.call("decide", event_id=ev["id"], choice=choice)
            else:
                open_window("behavior")          # dismissed: the program stays paused; show where to decide
    except PhagosError as exc:
        notify("Phagos", f"That did not work: {exc}")


def watch(client: Client) -> None:
    while True:
        try:
            for ev in client.events():
                if ev.get("kind") in ("threat", "suspicious", "behavior"):
                    threading.Thread(target=on_event, args=(ev, client), daemon=True).start()
        except (PhagosError, OSError):
            pass
        time.sleep(5)                # the service restarted or is not up yet


def test_file() -> dict:
    """Save the harmless test file where this user's files are watched."""
    home = Path.home()
    folder = home / "Downloads" if (home / "Downloads").is_dir() else home
    p = testfile.write(folder / f"phagos-test-{int(time.time())}.txt")
    return {"path": str(p)}


def serve(client: Client) -> ThreadingHTTPServer:
    token = secrets.token_urlsafe(24)

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code: int, body: bytes, ctype: str = "application/json") -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                             "script-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; "
                             "form-action 'none'")
            self.end_headers()
            self.wfile.write(body)

        def _host_ok(self) -> bool:
            return self.headers.get("Host") in (f"127.0.0.1:{srv.server_port}", f"localhost:{srv.server_port}")

        def do_GET(self):
            if not self._host_ok():
                return self._send(403, b'{"error":"bad host"}')
            path, _, query = self.path.partition("?")
            if path == "/alive":
                return self._send(200, b'{"ok":true}')
            if path == "/":
                # the page carries the token, so it is served only to whoever already has it
                # (the token file is readable by this user alone)
                if not secrets.compare_digest(query.removeprefix("t="), token):
                    return self._send(403, b"Open Phagos from its menu entry or with `phagos ui`.", "text/plain")
                return self._send(200, (UI / "index.html").read_text(encoding="utf-8").replace("__TOKEN__", token).encode(),
                                  "text/html; charset=utf-8")
            if path == "/phagos.svg":
                return self._send(200, (UI / "phagos.svg").read_bytes(), "image/svg+xml")
            self._send(404, b'{"error":"not found"}')

        def do_POST(self):
            if not self._host_ok() or not secrets.compare_digest(self.headers.get("X-Phagos-Token", ""), token):
                return self._send(403, b'{"error":"forbidden"}')
            try:
                req = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
            except ValueError:
                return self._send(400, b'{"error":"bad json"}')
            method, params = req.get("method"), req.get("params") or {}
            try:
                if method in USER_METHODS:
                    out = {"ok": True, **client.call(method, timeout=300, **params)}
                elif method in ADMIN_METHODS:
                    out = {"ok": True, **admin_call(method, params)}
                elif method == "test_file":
                    out = {"ok": True, **test_file()}
                else:
                    return self._send(400, b'{"error":"unknown method"}')
            except (PhagosError, OSError) as exc:
                out = {"ok": False, "error": str(exc)}
            self._send(200, json.dumps(out, default=str).encode())

        def do_OPTIONS(self):
            self._send(403, b'{"error":"no cross-origin requests"}')

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    f = token_file()
    fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(f"{srv.server_port} {token}\n")
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def main(argv: list[str] | None = None) -> int:
    t = read_token()
    if t is not None and agent_alive(t[0]):
        print("phagos agent: already running", flush=True)
        return 0
    client = Client()
    srv = serve(client)
    print(f"phagos agent: app on http://127.0.0.1:{srv.server_port}/", flush=True)
    try:
        watch(client)
    except KeyboardInterrupt:
        pass
    return 0
