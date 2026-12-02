#!/usr/bin/env bash
set -euo pipefail

version="${1:?Pass the Exitflow release version}"
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT

install -d "$stage/DEBIAN" "$stage/opt/exitflow" "$stage/usr/bin" "$stage/usr/share/applications" release-assets
cp -a dist/Exitflow/. "$stage/opt/exitflow/"
install -Dm644 assets/exitflow.png "$stage/usr/share/icons/hicolor/256x256/apps/exitflow.png"
ln -s /opt/exitflow/Exitflow "$stage/usr/bin/exitflow"
cat > "$stage/DEBIAN/control" <<CONTROL
Package: exitflow
Version: $version
Architecture: amd64
Maintainer: LordDeveloper <LordDeveloper@users.noreply.github.com>
Section: net
Priority: optional
Depends: libnss3, libnspr4, libgbm1, libegl1, libgl1, libxkbcommon-x11-0, libxcb-cursor0, libxcb-icccm4, libxcb-keysyms1, libxcb-randr0, libxcb-render-util0, libxcb-shape0, libxcb-xfixes0, libxcb-xinerama0, libxcb-xinput0, libasound2t64 | libasound2
Description: Exitflow desktop dashboard for RouterOS and Mullvad
CONTROL
cat > "$stage/usr/share/applications/exitflow.desktop" <<'DESKTOP'
[Desktop Entry]
Type=Application
Name=Exitflow
Comment=Manage RouterOS and Mullvad
Exec=/usr/bin/exitflow
Icon=exitflow
Terminal=false
Categories=Network;
DESKTOP
chmod -R a+rX,go-w "$stage"
dpkg-deb --root-owner-group -Zxz -z3 --build "$stage" release-assets/exitflow-linux-amd64.deb
