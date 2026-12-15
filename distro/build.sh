#!/bin/bash
# ============================================================
# Cerberix Linux — Master Build Script
# ============================================================
# Builds the Cerberix Linux ISO using Docker.
# Run: bash distro/build.sh
# Output: output/cerberix-linux-0.1.3-x86_64.iso
# ============================================================

set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DISTRO_DIR="${PROJECT_ROOT}/distro"
VERSION="${CERBERIX_VERSION:-0.1.3}"
OUT_DIR="${CERBERIX_OUTPUT_DIR:-${PROJECT_ROOT}/output}"
BUILD_CORES="${CERBERIX_BUILD_CORES:-4}"
[[ "$BUILD_CORES" =~ ^[1-9][0-9]*$ ]] || exit 2
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?(-rc[1-9][0-9]*)?$ ]] || {
    printf 'Invalid Cerberix version: %s\n' "$VERSION" >&2
    exit 2
}

echo "============================================"
echo " Cerberix Linux — ISO Build"
echo "============================================"
echo ""

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
ISO="$OUT_DIR/cerberix-linux-$VERSION-x86_64.iso"
if [[ -e "$ISO" || -L "$ISO" ]]; then
    printf 'Refusing to overwrite %s\n' "$ISO" >&2
    exit 1
fi

bash "${DISTRO_DIR}/check-image-state.sh" "${PROJECT_ROOT}/rootfs"

echo "[0/3] Staging rootfs into build context..."
: "${CERBERIX_SCOUT_PACKAGE:?Set CERBERIX_SCOUT_PACKAGE to the signed Scout package from cerberix-extra}"
context=$(mktemp -d)
trap 'rm -rf -- "$context"' EXIT
cp -a "${DISTRO_DIR}/." "$context/"
cp -a "${PROJECT_ROOT}/rootfs" "$context/rootfs"

scout="$CERBERIX_SCOUT_PACKAGE"
install -Dm644 "$PROJECT_ROOT/site/gpg.asc" "$context/install-assets/gpg.asc"
gpg --batch --dearmor --output "$context/cerberix-release.gpg" "$context/install-assets/gpg.asc"
gpgv --keyring "$context/cerberix-release.gpg" "$scout.sig" "$scout"
rm "$context/cerberix-release.gpg"
scout_metadata=$(tar -xOf "$scout" .PKGINFO)
if ! grep -qx 'pkgname = scout' <<<"$scout_metadata" || ! grep -qx 'arch = x86_64' <<<"$scout_metadata"; then
    printf 'Expected a signed Scout x86_64 package: %s\n' "$scout" >&2
    exit 1
fi
install -Dm644 "$scout" "$context/install-assets/scout.pkg.tar.zst"
install -Dm644 "$scout.sig" "$context/install-assets/scout.pkg.tar.zst.sig"

if [[ -n "${CERBERIX_STARTUP_PACKAGE:-}" ]]; then
    package="$CERBERIX_STARTUP_PACKAGE"
    [[ "$VERSION" != *-rc* || -f "$package.sig" ]]
    gpg --batch --verify "$package.sig" "$package"
    install -Dm644 "$package" "$context/install-assets/startup-defaults.pkg.tar.zst"
    install -Dm644 "$package.sig" "$context/install-assets/startup-defaults.pkg.tar.zst.sig"
elif [[ "$VERSION" == *-rc* ]]; then
    printf 'Set CERBERIX_STARTUP_PACKAGE to the signed startup-defaults package for the RC.\n' >&2
    exit 1
fi

if [[ -v CERBERIX_DESKTOP_PACKAGE ]] && [[ -n "$CERBERIX_DESKTOP_PACKAGE" ]]; then
    package="$CERBERIX_DESKTOP_PACKAGE"
    gpg --batch --verify "$package.sig" "$package"
    install -Dm644 "$package" "$context/install-assets/desktop.pkg.tar.zst"
    install -Dm644 "$package.sig" "$context/install-assets/desktop.pkg.tar.zst.sig"
elif [[ "$VERSION" == 1.0-rc2 ]]; then
    printf 'Set CERBERIX_DESKTOP_PACKAGE to the signed desktop package for RC2.\n' >&2
    exit 1
fi

echo "[1/3] Building ISO builder container..."
builder="cerberix-iso-builder:$VERSION"
tar -C "$context" -cf - . | docker build -t "$builder" -f Dockerfile.iso -

echo ""
echo "[2/3] Building ISO (this will take 10-20 minutes)..."
cache_args=()
if [[ -n "${CERBERIX_CACHE_DIR:-}" ]]; then
    mkdir -p "$CERBERIX_CACHE_DIR"
    cache_dir="$(cd "$CERBERIX_CACHE_DIR" && pwd)"
    cache_args+=(--mount "type=bind,source=$cache_dir,target=/var/cache/pacman/pkg")
fi
docker run --rm \
    --privileged \
    --cpus "$BUILD_CORES" \
    -e "CERBERIX_VERSION=$VERSION" \
    -e "CERBERIX_BUILD_CORES=$BUILD_CORES" \
    "${cache_args[@]}" \
    -v "$OUT_DIR:/output" \
    "$builder"

echo ""
echo "[3/3] Done!"
echo ""
ls -lh "$ISO"
echo ""
echo "To test: boot the ISO in a VM"
echo "To install: boot → cerberix-install"
