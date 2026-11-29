#!/usr/bin/env bash
# Run in the target distro's disposable build container.
set -euo pipefail
format=${1:?Pass arch, deb or rpm}
input=${2:?Input directory containing the tagged source and desktop assets}
out=${3:?Output directory}
jobs=${KRELLIX_BUILD_JOBS:-2}
if [[ -n "${KRELLIX_BUILD_WORK_DIR:-}" ]]; then
    work=$KRELLIX_BUILD_WORK_DIR
    mkdir -p "$work"
else
    work=$(mktemp -d)
    trap 'rm -rf -- "$work"' EXIT
fi
src="$work/krellix-1.0.0-rc1"
payload="$work/payload"
arch=x86_64
[[ "$(uname -m)" == "$arch" ]]
[[ -n "$(fc-list)" ]] || { echo 'Install a desktop font for the layout tests.' >&2; exit 1; }
tar -xzf "$input/krellix-1.0.0-rc1-source.tar.gz" -C "$work"
cmake -S "$src" -B "$work/build" -G Ninja -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX=/usr -DCMAKE_SKIP_RPATH=ON -DBUILD_TESTING=ON
cmake --build "$work/build" --parallel "$jobs"
QT_QPA_PLATFORM=offscreen ctest --test-dir "$work/build" --output-on-failure
install -Dm755 "$work/build/bin/krellix" "$payload/usr/bin/krellix"
strip --strip-unneeded "$payload/usr/bin/krellix"
install -Dm644 "$src/README.md" "$payload/usr/share/doc/krellix/README.md"
install -Dm644 "$src/LICENSE" "$payload/usr/share/licenses/krellix/LICENSE"
install -Dm644 "$input/krellix.png" "$payload/usr/share/icons/hicolor/1024x1024/apps/krellix.png"
install -Dm644 "$input/org.cerberix.krellix.desktop" "$payload/usr/share/applications/org.cerberix.krellix.desktop"
mkdir -p "$payload/usr/share/krellix/themes"
cp -a "$src/themes/." "$payload/usr/share/krellix/themes/"
mkdir -p "$out"

case "$format" in
    arch)
        cd "$work"
        export PKGDEST="$out"
        cat > PKGBUILD <<'RECIPE'
pkgname=krellix
pkgver=1.0.0rc1
pkgrel=1
pkgdesc='Krellix desktop monitor, 1.0 release candidate 1'
arch=(x86_64)
url='https://github.com/yodabytz/krellix'
license=('GPL-3.0-or-later')
depends=(qt6-base)
optdepends=('krellix-server: remote monitoring' 'krellix-krelltop: optional process monitor')
options=(!strip !debug)
package() { cp -a "$startdir/payload/." "$pkgdir/"; }
RECIPE
        makepkg --noconfirm --nodeps
        ;;
    deb)
        install -d "$payload/DEBIAN"
        cat > "$payload/DEBIAN/control" <<'CONTROL'
Package: krellix
Version: 1.0.0~rc1-1
Architecture: amd64
Maintainer: Cerberix Linux <hello@cerberix.org>
Depends: libc6 (>= 2.38), libgcc-s1, libstdc++6 (>= 13), libqt6core6t64 (>= 6.4), libqt6gui6t64 (>= 6.4), libqt6network6t64 (>= 6.4), libqt6widgets6t64 (>= 6.4), qt6-qpa-plugins
Suggests: krellix-server, krellix-krelltop
Section: utils
Priority: optional
Description: Krellix desktop monitor, 1.0 release candidate 1
 Core desktop monitors and themes. Optional plugins are separate.
CONTROL
        artifact="$out/krellix_1.0.0~rc1-1_amd64.deb"
        dpkg-deb --root-owner-group --build "$payload" "$artifact"
        ;;
    rpm)
        cat > "$work/krellix.spec" <<SPEC
Name: krellix
Version: 1.0.0~rc1
Release: 1%{?dist}
Summary: Krellix desktop monitor, 1.0 release candidate 1
License: GPL-3.0-or-later
URL: https://github.com/yodabytz/krellix
Requires: qt6-qtbase-gui
Suggests: krellix-krelltop
%description
Core desktop monitors and themes. Optional plugins are separate.
%install
mkdir -p %{buildroot}
cp -a "$payload/." %{buildroot}/
%files
/usr/bin/krellix
%license /usr/share/licenses/krellix/LICENSE
%doc /usr/share/doc/krellix/README.md
/usr/share/applications/org.cerberix.krellix.desktop
/usr/share/icons/hicolor/1024x1024/apps/krellix.png
/usr/share/krellix
SPEC
        rpmbuild -bb --define "_topdir $work/rpmbuild" --define '_build_id_links none' \
            --define 'debug_package %{nil}' "$work/krellix.spec"
        artifact=$(find "$work/rpmbuild/RPMS" -type f -name 'krellix-*.rpm')
        install -m644 "$artifact" "$out/"
        ;;
    *) exit 2 ;;
esac
