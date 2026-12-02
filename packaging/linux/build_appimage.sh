#!/bin/sh
# Make dist/Phagos-<version>-x86_64.AppImage from dist/phagos (PyInstaller onedir).
#   packaging/linux/build_appimage.sh 0.1.0 /path/to/appimagetool
set -eu
VER=$1
TOOL=$2
HERE=$(cd "$(dirname "$0")" && pwd)
A=build/Phagos.AppDir
rm -rf "$A"
mkdir -p "$A/usr/lib"
cp -a dist/phagos "$A/usr/lib/phagos"
install -m 755 "$HERE/AppRun" "$A/AppRun"
sed -e 's|^Exec=.*|Exec=phagos|' "$HERE/phagos.desktop" > "$A/phagos.desktop"
install -m 644 phagos/ui/phagos.svg "$A/phagos.svg"
ARCH=x86_64 "$TOOL" --no-appstream "$A" "dist/Phagos-$VER-x86_64.AppImage"
ls -l "dist/Phagos-$VER-x86_64.AppImage"
