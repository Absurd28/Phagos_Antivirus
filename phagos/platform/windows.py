"""Windows: a service running as LocalSystem, the folder watcher (ReadDirectoryChangesW), the process
list, and Authenticode signatures (WinVerifyTrust) as the sign of a known vendor's program.

Without a kernel driver (which Phagos does not have), a program cannot be held before it starts:
a malicious one is stopped right after it starts.
"""
from __future__ import annotations

import ctypes
import os
import subprocess
from ctypes import wintypes
from pathlib import Path
from typing import Iterable, Iterator

import psutil

from .base import Home, Platform

PIPE = r"\\.\pipe\phagos"
WATCH_SKIP = ("/appdata/local/microsoft/", "/appdata/local/packages/", "/appdata/local/google/chrome/user data/",
              "/appdata/local/microsoft/edge/user data/", "/appdata/local/bravesoftware/", "/appdata/local/mozilla/",
              "/cache2/", "/code cache/", "/gpucache/", "/cache/cache_data/", "/appdata/local/d3dscache/",
              "/appdata/local/nvidia/", "/appdata/local/crashdumps/", "/ntuser.dat", "/.git/objects/",
              "/node_modules/", "/appdata/roaming/code/", "/appdata/local/pip/cache/", ".phagos-restore")
SYSTEM_SID, ADMINS_SID = "S-1-5-18", "S-1-5-32-544"


# ---------------------------------------------------------------------- Authenticode
class _GUID(ctypes.Structure):
    _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD),
                ("Data4", ctypes.c_ubyte * 8)]


class _FileInfo(ctypes.Structure):
    _fields_ = [("cbStruct", wintypes.DWORD), ("pcwszFilePath", wintypes.LPCWSTR), ("hFile", wintypes.HANDLE),
                ("pgKnownSubject", ctypes.POINTER(_GUID))]


class _TrustData(ctypes.Structure):
    _fields_ = [("cbStruct", wintypes.DWORD), ("pPolicyCallbackData", ctypes.c_void_p),
                ("pSIPClientData", ctypes.c_void_p), ("dwUIChoice", wintypes.DWORD),
                ("fdwRevocationChecks", wintypes.DWORD), ("dwUnionChoice", wintypes.DWORD),
                ("pFile", ctypes.POINTER(_FileInfo)), ("dwStateAction", wintypes.DWORD),
                ("hWVTStateData", wintypes.HANDLE), ("pwszURLReference", wintypes.LPCWSTR),
                ("dwProvFlags", wintypes.DWORD), ("dwUIContext", wintypes.DWORD),
                ("pSignatureSettings", ctypes.c_void_p)]


_ACTION = _GUID(0x00AAC56B, 0xCD44, 0x11D0, (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))


def authenticode_ok(path: str) -> bool:
    """A valid embedded Authenticode signature chaining to a trusted root (no network lookups)."""
    try:
        wvt = ctypes.windll.wintrust.WinVerifyTrust
    except (AttributeError, OSError):
        return False
    wvt.argtypes = [wintypes.HWND, ctypes.POINTER(_GUID), ctypes.POINTER(_TrustData)]
    wvt.restype = ctypes.c_long
    fi = _FileInfo(ctypes.sizeof(_FileInfo), path, None, None)
    data = _TrustData()
    data.cbStruct = ctypes.sizeof(_TrustData)
    data.dwUIChoice = 2                 # WTD_UI_NONE
    data.fdwRevocationChecks = 0        # WTD_REVOKE_NONE
    data.dwUnionChoice = 1              # WTD_CHOICE_FILE
    data.pFile = ctypes.pointer(fi)
    data.dwStateAction = 1              # WTD_STATEACTION_VERIFY
    data.dwProvFlags = 0x1000 | 0x80    # WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE
    action = _GUID(_ACTION.Data1, _ACTION.Data2, _ACTION.Data3, _ACTION.Data4)
    result = wvt(None, ctypes.byref(action), ctypes.byref(data))
    data.dwStateAction = 2              # WTD_STATEACTION_CLOSE
    wvt(None, ctypes.byref(action), ctypes.byref(data))
    return result == 0


# ---------------------------------------------------------------------- accounts
_names: dict[str, str] = {}


def sid_name(sid) -> str:
    """DOMAIN\\name (lowercase) for a SID object or string; the SID text if it cannot be looked up."""
    import win32security
    text = sid if isinstance(sid, str) else win32security.ConvertSidToStringSid(sid)
    if text not in _names:
        try:
            obj = win32security.ConvertStringSidToSid(text) if isinstance(sid, str) else sid
            name, domain, _ = win32security.LookupAccountSid(None, obj)
            _names[text] = f"{domain}\\{name}".lower()
        except Exception:
            _names[text] = text
    return _names[text]


def file_owner(path: str) -> str | None:
    try:
        import win32security
        sd = win32security.GetFileSecurity(path, win32security.OWNER_SECURITY_INFORMATION)
        return sid_name(sd.GetSecurityDescriptorOwner())
    except Exception:
        return None


def profiles() -> list[tuple[str, str]]:
    """(SID, profile folder) of real user accounts, from the registry's ProfileList."""
    import winreg
    out = []
    key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as k:
            i = 0
            while True:
                try:
                    sid = winreg.EnumKey(k, i)
                except OSError:
                    break
                i += 1
                if not sid.startswith("S-1-5-21-") or sid.endswith(".bak"):
                    continue
                try:
                    with winreg.OpenKey(k, sid) as sk:
                        path = os.path.expandvars(winreg.QueryValueEx(sk, "ProfileImagePath")[0])
                except OSError:
                    continue
                if os.path.isdir(path):
                    out.append((sid, path))
    except OSError:
        pass
    return out


class Windows(Platform):
    name = "windows"
    protected = {"system", "registry", "idle", "system idle process", "smss.exe", "csrss.exe", "wininit.exe",
                 "winlogon.exe", "services.exe", "lsass.exe", "lsaiso.exe", "svchost.exe", "explorer.exe", "dwm.exe",
                 "sihost.exe", "fontdrvhost.exe", "ctfmon.exe", "msmpeng.exe", "nissrv.exe", "taskhostw.exe",
                 "runtimebroker.exe", "startmenuexperiencehost.exe", "shellexperiencehost.exe", "searchhost.exe",
                 "textinputhost.exe", "audiodg.exe", "spoolsv.exe", "conhost.exe", "memory compression",
                 "securityhealthservice.exe", "phagos.exe", "phagosw.exe", "trustedinstaller.exe", "tiworker.exe",
                 "msiexec.exe", "wuauclt.exe", "usocoreworker.exe", "mousocoreworker.exe"}

    def __init__(self, state_dir=None, homes: list[str] | None = None):
        super().__init__(state_dir)
        self._homes = homes
        self.windir = os.path.normcase(os.environ.get("SystemRoot", r"C:\Windows"))

    def default_state_dir(self) -> Path:
        return Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "Phagos"

    def ipc_address(self) -> str:
        return os.environ.get("PHAGOS_PIPE", PIPE)

    def user_state_dir(self) -> Path:
        d = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local")) / "Phagos"
        d.mkdir(parents=True, exist_ok=True)
        return d

    @property
    def risky(self) -> tuple[str, ...]:
        return ("\\appdata\\local\\temp\\", "\\windows\\temp\\", "\\downloads\\", "\\users\\public\\")

    def homes(self) -> list[Home]:
        if self._homes is not None:
            return [Home(h, file_owner(h) or "") for h in self._homes if os.path.isdir(h)]
        return [Home(path, sid_name(sid)) for sid, path in profiles()]

    def quick_targets(self, homes: Iterable[Home]) -> list[str]:
        pd = os.environ.get("ProgramData", r"C:\ProgramData")
        t = [os.path.join(self.windir, "Temp"), os.path.join(pd, r"Microsoft\Windows\Start Menu\Programs\StartUp"),
             os.path.join(os.environ.get("PUBLIC", r"C:\Users\Public"))]
        for h in homes:
            p = h.path
            t += [os.path.join(p, "Downloads"), os.path.join(p, "Desktop"), os.path.join(p, r"AppData\Local\Temp"),
                  os.path.join(p, r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup")]
        return t

    def full_targets(self) -> list[str]:
        out = []
        for part in psutil.disk_partitions(all=False):
            if "fixed" in part.opts or part.fstype.upper() in ("NTFS", "REFS", "FAT32", "EXFAT"):
                out.append(part.mountpoint)
        return out or ["C:\\"]

    def skip_dirs(self) -> list[str]:
        drives = self.full_targets()
        extra = [os.path.join(self.windir, "WinSxS"), os.path.join(self.windir, "Installer"),
                 os.path.join(self.windir, "SoftwareDistribution")]
        for d in drives:
            extra += [os.path.join(d, "System Volume Information"), os.path.join(d, "$Recycle.Bin")]
        return super().skip_dirs() + extra

    def watch_roots(self, homes: Iterable[Home]) -> list[str]:
        pd = os.environ.get("ProgramData", r"C:\ProgramData")
        roots = [h.path for h in homes] + [os.path.join(self.windir, "Temp"),
                                           os.path.join(pd, r"Microsoft\Windows\Start Menu\Programs\StartUp"),
                                           os.environ.get("PUBLIC", r"C:\Users\Public")]
        return [r for r in roots if os.path.isdir(r)]

    def watch_skip(self) -> tuple[str, ...]:
        return WATCH_SKIP

    def private_part(self, rel: str) -> bool:
        first = rel.split("/", 1)[0].lower()
        return first in ("appdata", "ntuser.dat") or super().private_part(rel)

    # ------------------------------------------------------------------ files and users
    def owner(self, path: str) -> str | None:
        return file_owner(path)

    def secure_dir(self, path: Path) -> None:
        path.mkdir(parents=True, exist_ok=True)
        if not self.is_admin():
            return                          # tests and development: leave the folder as it is
        subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", f"*{SYSTEM_SID}:(OI)(CI)F",
                        "/grant:r", f"*{ADMINS_SID}:(OI)(CI)F"], capture_output=True, timeout=60,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))

    def hide(self, path: str) -> None:
        try:
            ctypes.windll.kernel32.SetFileAttributesW(str(path), 0x2)       # FILE_ATTRIBUTE_HIDDEN
        except (AttributeError, OSError):
            pass

    def _trusted(self, path: str) -> bool:
        if os.path.normcase(os.path.abspath(path)).startswith(self.windir + os.sep):
            return True                     # Windows's own folder: only TrustedInstaller and admins write there
        return authenticode_ok(path)

    def self_samples(self) -> Iterator[str]:
        import random
        cands = []
        sys32 = os.path.join(self.windir, "System32")
        try:
            cands += [os.path.join(sys32, f) for f in os.listdir(sys32) if f.lower().endswith((".exe", ".dll"))]
        except OSError:
            pass
        for pf in {os.environ.get("ProgramFiles"), os.environ.get("ProgramFiles(x86)")} - {None}:
            for root, dirs, files in os.walk(pf):
                if root.count(os.sep) - pf.count(os.sep) >= 3:
                    dirs[:] = []
                cands += [os.path.join(root, f) for f in files if f.lower().endswith(".exe")]
                if len(cands) > 20000:
                    break
        random.Random(42).shuffle(cands)
        yield from cands

    # ------------------------------------------------------------------ processes
    def _user_of(self, p) -> str:
        try:
            return (p.username() or "").lower()
        except (psutil.Error, OSError):
            return ""

    def sockets(self, pid: int) -> int:
        try:
            return len(psutil.Process(pid).net_connections(kind="inet"))
        except (psutil.Error, OSError):
            return 0

    def is_admin(self) -> bool:
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False
