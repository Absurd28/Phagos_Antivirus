"""The Windows service host: the Service Control Manager starts `phagos.exe winservice`.

Plain ctypes on advapi32 (StartServiceCtrlDispatcherW, RegisterServiceCtrlHandlerExW,
SetServiceStatus): pywin32's service helpers import win32api, whose DLL Smart App Control blocks
on some PCs. The service's own log is phagos.log in its state folder (C:\\ProgramData\\Phagos).
"""
from __future__ import annotations

import ctypes
import sys
import threading
from ctypes import wintypes

NAME = "Phagos"
OWN_PROCESS = 0x10
STOPPED, START_PENDING, STOP_PENDING, RUNNING = 1, 2, 3, 4
CONTROL_STOP, CONTROL_INTERROGATE, CONTROL_SHUTDOWN = 1, 4, 5
ACCEPT_STOP, ACCEPT_SHUTDOWN = 1, 4


class SERVICE_STATUS(ctypes.Structure):
    _fields_ = [("dwServiceType", wintypes.DWORD), ("dwCurrentState", wintypes.DWORD),
                ("dwControlsAccepted", wintypes.DWORD), ("dwWin32ExitCode", wintypes.DWORD),
                ("dwServiceSpecificExitCode", wintypes.DWORD), ("dwCheckPoint", wintypes.DWORD),
                ("dwWaitHint", wintypes.DWORD)]


HANDLER = ctypes.WINFUNCTYPE(wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.LPVOID)
SERVICE_MAIN = ctypes.WINFUNCTYPE(None, wintypes.DWORD, ctypes.POINTER(wintypes.LPWSTR))


class SERVICE_TABLE_ENTRYW(ctypes.Structure):
    _fields_ = [("lpServiceName", wintypes.LPWSTR), ("lpServiceProc", SERVICE_MAIN)]


class Host:
    def __init__(self):
        self.adv = ctypes.WinDLL("advapi32", use_last_error=True)
        self.adv.RegisterServiceCtrlHandlerExW.argtypes = [wintypes.LPCWSTR, HANDLER, wintypes.LPVOID]
        self.adv.RegisterServiceCtrlHandlerExW.restype = wintypes.HANDLE
        self.adv.SetServiceStatus.argtypes = [wintypes.HANDLE, ctypes.POINTER(SERVICE_STATUS)]
        self.adv.StartServiceCtrlDispatcherW.argtypes = [ctypes.POINTER(SERVICE_TABLE_ENTRYW)]
        self.stop = threading.Event()
        self.handle = None
        self.status = SERVICE_STATUS(OWN_PROCESS, START_PENDING, 0, 0, 0, 0, 10_000)
        # keep the callbacks alive for as long as the process runs
        self._handler = HANDLER(self.on_control)
        self._main = SERVICE_MAIN(self.service_main)

    def set(self, state: int, accept: int = 0, exit_code: int = 0, wait_ms: int = 0) -> None:
        self.status.dwCurrentState = state
        self.status.dwControlsAccepted = accept
        self.status.dwWin32ExitCode = exit_code
        self.status.dwWaitHint = wait_ms
        self.status.dwCheckPoint = 0 if state in (RUNNING, STOPPED) else self.status.dwCheckPoint + 1
        if self.handle:
            self.adv.SetServiceStatus(self.handle, ctypes.byref(self.status))

    def on_control(self, control, event_type, event_data, context) -> int:
        if control in (CONTROL_STOP, CONTROL_SHUTDOWN):
            self.set(STOP_PENDING, wait_ms=15_000)
            self.stop.set()
        elif control == CONTROL_INTERROGATE:
            self.set(self.status.dwCurrentState, self.status.dwControlsAccepted)
        return 0

    def service_main(self, argc, argv) -> None:
        self.handle = self.adv.RegisterServiceCtrlHandlerExW(NAME, self._handler, None)
        self.set(START_PENDING, wait_ms=30_000)
        code = 0
        try:
            from .platform import current
            from .service import Phagos
            ph = Phagos(current())
            self.set(RUNNING, ACCEPT_STOP | ACCEPT_SHUTDOWN)
            ph.run(self.stop)
        except Exception as exc:                    # recorded in phagos.log when the logger got that far
            import logging
            logging.getLogger("phagos").exception(f"Phagos stopped with an error: {exc!r}")
            code = 1066                             # ERROR_SERVICE_SPECIFIC_ERROR: the SCM's recovery restarts it
        self.set(STOPPED, exit_code=code)

    def run(self) -> int:
        table = (SERVICE_TABLE_ENTRYW * 2)(SERVICE_TABLE_ENTRYW(NAME, self._main),
                                           SERVICE_TABLE_ENTRYW(None, SERVICE_MAIN()))
        if not self.adv.StartServiceCtrlDispatcherW(table):
            err = ctypes.get_last_error()
            if err == 1063:                         # ERROR_FAILED_SERVICE_CONTROLLER_CONNECT: not started by the SCM
                print("This is how Windows starts the Phagos service. To run it by hand, use `phagos service` "
                      "in an elevated terminal.", file=sys.stderr)
            else:
                print(f"could not start the service dispatcher (error {err})", file=sys.stderr)
            return 1
        return 0


def main() -> int:
    return Host().run()


# ---------------------------------------------------------------------- install and remove (the installer runs these)
class SERVICE_DESCRIPTIONW(ctypes.Structure):
    _fields_ = [("lpDescription", wintypes.LPWSTR)]


class SC_ACTION(ctypes.Structure):
    _fields_ = [("Type", wintypes.DWORD), ("Delay", wintypes.DWORD)]


class SERVICE_FAILURE_ACTIONSW(ctypes.Structure):
    _fields_ = [("dwResetPeriod", wintypes.DWORD), ("lpRebootMsg", wintypes.LPWSTR), ("lpCommand", wintypes.LPWSTR),
                ("cActions", wintypes.DWORD), ("lpsaActions", ctypes.POINTER(SC_ACTION))]


def _scm():
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    for f in ("OpenSCManagerW", "OpenServiceW", "CreateServiceW"):
        getattr(adv, f).restype = wintypes.HANDLE
    adv.OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
    adv.OpenServiceW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.DWORD]
    adv.CreateServiceW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                   wintypes.DWORD, wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPVOID,
                                   wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR]
    adv.ChangeServiceConfigW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, wintypes.LPCWSTR,
                                         wintypes.LPCWSTR, wintypes.LPVOID, wintypes.LPCWSTR, wintypes.LPCWSTR,
                                         wintypes.LPCWSTR, wintypes.LPCWSTR]
    adv.ChangeServiceConfig2W.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID]
    adv.StartServiceW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID]
    adv.ControlService.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(SERVICE_STATUS)]
    adv.QueryServiceStatus.argtypes = [wintypes.HANDLE, ctypes.POINTER(SERVICE_STATUS)]
    adv.DeleteService.argtypes = [wintypes.HANDLE]
    adv.CloseServiceHandle.argtypes = [wintypes.HANDLE]
    scm = adv.OpenSCManagerW(None, None, 0xF003F)              # SC_MANAGER_ALL_ACCESS
    if not scm:
        raise OSError(ctypes.get_last_error(), "cannot open the Service Control Manager (run as administrator)")
    return adv, scm


def _wait(adv, svc, state: int, seconds: float = 30) -> bool:
    import time
    st = SERVICE_STATUS()
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if adv.QueryServiceStatus(svc, ctypes.byref(st)) and st.dwCurrentState == state:
            return True
        time.sleep(0.3)
    return False


def install(exe: str) -> int:
    """Register (or update) the Phagos service: automatic start, restarted when it fails; then start it."""
    adv, scm = _scm()
    cmd = f'"{exe}" winservice'
    try:
        svc = adv.OpenServiceW(scm, NAME, 0xF01FF)              # SERVICE_ALL_ACCESS
        if svc:
            st = SERVICE_STATUS()
            adv.ControlService(svc, CONTROL_STOP, ctypes.byref(st))
            _wait(adv, svc, STOPPED)
            if not adv.ChangeServiceConfigW(svc, OWN_PROCESS, 2, 1, cmd, None, None, None, None, None, "Phagos Antivirus"):
                raise OSError(ctypes.get_last_error(), "cannot update the Phagos service")
        else:
            svc = adv.CreateServiceW(scm, NAME, "Phagos Antivirus", 0xF01FF, OWN_PROCESS, 2, 1, cmd, None, None, None,
                                     None, None)               # SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, LocalSystem
            if not svc:
                raise OSError(ctypes.get_last_error(), "cannot create the Phagos service")
        desc = SERVICE_DESCRIPTIONW("Real-time protection designed like an immune system "
                                    "(github.com/Absurd28/Phagos_Antivirus).")
        adv.ChangeServiceConfig2W(svc, 1, ctypes.byref(desc))                        # SERVICE_CONFIG_DESCRIPTION
        actions = (SC_ACTION * 3)(SC_ACTION(1, 5000), SC_ACTION(1, 10000), SC_ACTION(1, 60000))   # restart
        fa = SERVICE_FAILURE_ACTIONSW(86400, None, None, 3, actions)
        adv.ChangeServiceConfig2W(svc, 2, ctypes.byref(fa))                          # SERVICE_CONFIG_FAILURE_ACTIONS
        if not adv.StartServiceW(svc, 0, None) and ctypes.get_last_error() != 1056:  # already running
            raise OSError(ctypes.get_last_error(), "the Phagos service did not start")
        ok = _wait(adv, svc, RUNNING, 60)
        adv.CloseServiceHandle(svc)
        print("Phagos service installed and running" if ok else "Phagos service installed; it is still starting")
        return 0
    finally:
        adv.CloseServiceHandle(scm)


def uninstall() -> int:
    adv, scm = _scm()
    try:
        svc = adv.OpenServiceW(scm, NAME, 0xF01FF)
        if not svc:
            print("the Phagos service is not installed")
            return 0
        st = SERVICE_STATUS()
        adv.ControlService(svc, CONTROL_STOP, ctypes.byref(st))
        _wait(adv, svc, STOPPED)
        ok = adv.DeleteService(svc)
        adv.CloseServiceHandle(svc)
        print("Phagos service removed" if ok else f"could not remove the service (error {ctypes.get_last_error()})")
        return 0 if ok else 1
    finally:
        adv.CloseServiceHandle(scm)
