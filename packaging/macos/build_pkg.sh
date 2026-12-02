#!/bin/sh
# Make dist/Phagos-<version>-macos-<arch>.pkg from dist/Phagos.app (PyInstaller).
#   packaging/macos/build_pkg.sh 0.1.0 arm64
set -eu
VER=$1
ARCH=$2
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=build/pkgroot
rm -rf "$ROOT" build/phagos-component.pkg build/components.plist
mkdir -p "$ROOT/Applications" "$ROOT/Library/LaunchDaemons" "$ROOT/Library/LaunchAgents"
cp -R dist/Phagos.app "$ROOT/Applications/"
install -m 755 "$HERE/uninstall.sh" "$ROOT/Applications/Phagos.app/Contents/Resources/uninstall.sh"
install -m 644 "$HERE/io.github.absurd28.phagos.plist" "$ROOT/Library/LaunchDaemons/"
install -m 644 "$HERE/io.github.absurd28.phagos.agent.plist" "$ROOT/Library/LaunchAgents/"
chmod 755 "$HERE/scripts/preinstall" "$HERE/scripts/postinstall"
# the bundle changed (uninstall.sh was added): seal it again with an ad-hoc signature
codesign --force --deep --sign - "$ROOT/Applications/Phagos.app"
codesign --verify --deep --strict "$ROOT/Applications/Phagos.app"
# never let Installer move the app onto another copy it finds elsewhere
pkgbuild --analyze --root "$ROOT" build/components.plist
/usr/libexec/PlistBuddy -c "Set :0:BundleIsRelocatable false" build/components.plist
pkgbuild --root "$ROOT" --component-plist build/components.plist --identifier io.github.absurd28.phagos \
  --version "$VER" --scripts "$HERE/scripts" --install-location / build/phagos-component.pkg
productbuild --package build/phagos-component.pkg "dist/Phagos-$VER-macos-$ARCH.pkg"
ls -l "dist/Phagos-$VER-macos-$ARCH.pkg"
