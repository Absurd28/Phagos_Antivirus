"""Install or remove the Phagos service from the Linux AppImage (the .deb does this itself).

    sudo ./Phagos-x86_64.AppImage install-service
    sudo /opt/phagos/Phagos.AppImage uninstall-service
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

DIR = Path("/opt/phagos")
APP = DIR / "Phagos.AppImage"
UNIT = Path("/etc/systemd/system/phagos.service")
AUTOSTART = Path("/etc/xdg/autostart/phagos-agent.desktop")
MENU = Path("/usr/share/applications/phagos.desktop")
LINK = Path("/usr/local/bin/phagos")

UNIT_TEXT = f"""[Unit]
Description=Phagos antivirus (real-time protection)
Documentation=https://github.com/Absurd28/Phagos_Antivirus
After=local-fs.target

[Service]
Type=simple
# no FUSE needed: the AppImage unpacks itself to a temporary folder
Environment=APPIMAGE_EXTRACT_AND_RUN=1
ExecStart={APP} service
Restart=on-failure
RestartSec=3
Nice=-5
LimitNOFILE=524288

[Install]
WantedBy=multi-user.target
"""

AGENT_TEXT = f"""[Desktop Entry]
Type=Application
Name=Phagos agent
Comment=Phagos notifications and the Phagos Security window
Exec={APP} agent
NoDisplay=true
X-GNOME-Autostart-enabled=true
"""

MENU_TEXT = f"""[Desktop Entry]
Type=Application
Name=Phagos Security
Comment=Antivirus designed like an immune system
Exec={APP} ui
Icon=security-high
Categories=System;Security;
"""


def main(cmd: str) -> int:
    if os.geteuid() != 0:
        print("Run this as root: sudo ./Phagos-*.AppImage " + cmd, file=sys.stderr)
        return 1
    if cmd == "install-service":
        if shutil.which("phagosd") or Path("/lib/systemd/system/phagosd.service").exists():
            print("This is AIRUX, which has Phagos built in (phagosd); a second copy would only get in its way.",
                  file=sys.stderr)
            return 1
        src = os.environ.get("APPIMAGE")
        if not src:
            print("install-service works from the AppImage; the .deb package installs the service itself.",
                  file=sys.stderr)
            return 1
        DIR.mkdir(parents=True, exist_ok=True)
        if Path(src).resolve() != APP.resolve():
            shutil.copy2(src, APP)
        APP.chmod(0o755)
        UNIT.write_text(UNIT_TEXT)
        AUTOSTART.parent.mkdir(parents=True, exist_ok=True)
        AUTOSTART.write_text(AGENT_TEXT)
        MENU.parent.mkdir(parents=True, exist_ok=True)
        MENU.write_text(MENU_TEXT)
        LINK.parent.mkdir(parents=True, exist_ok=True)
        if LINK.is_symlink() or LINK.exists():
            LINK.unlink()
        LINK.symlink_to(APP)
        subprocess.run(["systemctl", "daemon-reload"], check=False)
        r = subprocess.run(["systemctl", "enable", "--now", "phagos.service"], check=False)
        print("Phagos is installed: the service runs now and at every boot; the agent starts at your next login"
              " (or run `phagos ui`).")
        return r.returncode
    subprocess.run(["systemctl", "disable", "--now", "phagos.service"], check=False)
    for f in (UNIT, AUTOSTART, MENU, LINK):
        try:
            f.unlink()
        except FileNotFoundError:
            pass
    subprocess.run(["systemctl", "daemon-reload"], check=False)
    try:
        APP.unlink()
        DIR.rmdir()
    except OSError:
        pass
    print("Phagos is removed. Its history and quarantine stay in /var/lib/phagos (delete that folder to remove them).")
    return 0
