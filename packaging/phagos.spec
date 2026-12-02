# PyInstaller spec for Phagos: one folder ("onedir") per system.
#   Windows: phagos.exe (console: the CLI and the service) and phagosw.exe (no console: the window, the agent)
#   macOS:   Phagos.app, whose program `phagos` is the window, the agent and (with an argument) the daemon
#   Linux:   phagos
# Build: pyinstaller --noconfirm --clean packaging/phagos.spec   (from the repository root)
import sys
from pathlib import Path

ROOT = Path(SPECPATH).parent
sys.path.insert(0, str(ROOT))
from phagos import __version__  # noqa: E402

datas = [(str(ROOT / "phagos" / "rules"), "phagos/rules"), (str(ROOT / "phagos" / "ui"), "phagos/ui")]
hidden = ["phagos.service", "phagos.agent", "phagos.ipc", "phagos.platform.watch", "phagos.testfile"]
if sys.platform == "win32":
    hidden += ["phagos.platform.windows", "phagos.winservice", "win32security", "win32pipe", "win32file",
               "win32con", "pywintypes", "watchdog.observers.read_directory_changes"]
elif sys.platform == "darwin":
    hidden += ["phagos.platform.macos", "watchdog.observers.fsevents"]
else:
    hidden += ["phagos.platform.linux", "phagos.platform.fanotify", "phagos.linux_install", "watchdog.observers.inotify"]

a = Analysis([str(ROOT / "packaging" / "entry.py")], pathex=[str(ROOT)], datas=datas, hiddenimports=hidden,
             excludes=["tkinter", "unittest", "pydoc", "test", "win32api", "win32com", "win32serviceutil"],
             noarchive=False)
pyz = PYZ(a.pure)

if sys.platform == "darwin":
    exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name="phagos", console=False, argv_emulation=False,
              target_arch=None, codesign_identity=None)
    coll = COLLECT(exe, a.binaries, a.datas, name="phagos")
    app = BUNDLE(coll, name="Phagos.app", bundle_identifier="io.github.absurd28.phagos",
                 info_plist={"CFBundleName": "Phagos", "CFBundleDisplayName": "Phagos Security",
                             "CFBundleShortVersionString": __version__, "CFBundleVersion": __version__,
                             "LSMinimumSystemVersion": "11.0", "NSHumanReadableCopyright": "MIT License, Aryan Mitra",
                             "LSApplicationCategoryType": "public.app-category.utilities"})
elif sys.platform == "win32":
    cli = EXE(pyz, a.scripts, [], exclude_binaries=True, name="phagos", console=True)
    gui = EXE(pyz, a.scripts, [], exclude_binaries=True, name="phagosw", console=False)
    coll = COLLECT(cli, gui, a.binaries, a.datas, name="phagos")
else:
    exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name="phagos", console=True)
    coll = COLLECT(exe, a.binaries, a.datas, name="phagos")
