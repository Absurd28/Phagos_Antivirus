#!/bin/sh
# Make dist/phagos-antivirus_<version>_amd64.deb from dist/phagos (PyInstaller onedir).
#   packaging/linux/build_deb.sh 0.1.0
# The package is called phagos-antivirus: AIRUX's own built-in Phagos is the package "phagos".
set -eu
VER=$1
HERE=$(cd "$(dirname "$0")" && pwd)
P=build/deb
rm -rf "$P"
mkdir -p "$P/DEBIAN" "$P/opt/phagos" "$P/usr/bin" "$P/lib/systemd/system" "$P/etc/xdg/autostart" \
  "$P/usr/share/applications" "$P/usr/share/icons/hicolor/scalable/apps" "$P/usr/share/doc/phagos-antivirus"
cp -a dist/phagos/. "$P/opt/phagos/"
ln -s /opt/phagos/phagos "$P/usr/bin/phagos"
install -m 644 "$HERE/phagos.service" "$P/lib/systemd/system/phagos.service"
install -m 644 "$HERE/phagos-agent.desktop" "$P/etc/xdg/autostart/phagos-agent.desktop"
install -m 644 "$HERE/phagos.desktop" "$P/usr/share/applications/phagos.desktop"
install -m 644 phagos/ui/phagos.svg "$P/usr/share/icons/hicolor/scalable/apps/phagos.svg"
install -m 644 LICENSE "$P/usr/share/doc/phagos-antivirus/copyright"
SIZE=$(du -sk "$P" | cut -f1)
sed -e "s/@VERSION@/$VER/" -e "s/@SIZE@/$SIZE/" "$HERE/control.in" > "$P/DEBIAN/control"
install -m 755 "$HERE/postinst" "$P/DEBIAN/postinst"
install -m 755 "$HERE/prerm" "$P/DEBIAN/prerm"
install -m 755 "$HERE/postrm" "$P/DEBIAN/postrm"
dpkg-deb --build --root-owner-group -Zxz "$P" "dist/phagos-antivirus_${VER}_amd64.deb"
ls -l "dist/phagos-antivirus_${VER}_amd64.deb"
