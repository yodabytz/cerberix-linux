#!/usr/bin/env bash
# Assemble the isolated RC1 repository indexes, then sign the exact artifacts.
set -euo pipefail
stage=$(realpath "${1:?Pass the verified candidate tree}")
mode=${2:?Use indexes or manifest}
key=49840314FFF3DFE2D6E75439577040DEDD8E521E
arch="$stage/arch/x86_64"
apt="$stage/apt"
rpm="$stage/rpm/x86_64"
sign() { gpg --batch --local-user "$key" "$@"; }
cd "$stage"

if [[ "$mode" == manifest ]]; then
    [[ ! -e SHA256SUMS ]]
    find . -type f \( -name '*.dmg' -o -name '*.tar.gz' -o -name '*.zip' -o -name '*.deb' -o -name '*.rpm' -o -name '*.pkg.tar.zst' \) \
        -printf '%P\0' | sort -z | xargs -0 -r sha256sum > SHA256SUMS
    [[ -s SHA256SUMS ]]
    while read -r checksum rel; do
        [[ "$checksum" =~ ^[a-f0-9]{64}$ ]]
        if [[ ! -e "$rel.sig" ]]; then sign --detach-sign "$rel"; fi
        gpg --batch --verify "$rel.sig" "$rel" >/dev/null 2>&1
    done < SHA256SUMS
    sign --detach-sign SHA256SUMS
    for metadata in macos/{x86_64,arm64}/*.sha256; do sign --detach-sign "$metadata"; done
    sha256sum --strict -c SHA256SUMS
    exit 0
fi
[[ "$mode" == indexes && ! -e "$arch/krellix-testing.db" ]]

rpmsign --define "_gpg_name $key" --define '__gpg /usr/bin/gpg' --addsign "$rpm"/*.rpm
rpmdb=$(mktemp -d)
trap 'rm -rf -- "$rpmdb"' EXIT
sign --armor --export "$key" > "$rpmdb/key.asc"
rpmkeys --dbpath "$rpmdb" --import "$rpmdb/key.asc"
rpmkeys --dbpath "$rpmdb" --checksig "$rpm"/*.rpm

for artifact in "$arch"/*.pkg.tar.zst "$apt"/pool/main/k/krellix/*.deb "$rpm"/*.rpm; do
    sign --detach-sign "$artifact"
    gpg --batch --verify "$artifact.sig" "$artifact" >/dev/null 2>&1
done

docker run --rm --entrypoint /bin/bash -v "$arch:/repo" krellix-arch-builder:settings-fix \
    -ec 'cd /repo; repo-add --include-sigs krellix-testing.db.tar.zst ./*.pkg.tar.zst'
for index in krellix-testing.db krellix-testing.files; do
    [[ -L "$arch/$index" ]]
    rm -- "$arch/$index"
    install -m644 "$arch/$index.tar.zst" "$arch/$index"
    sign --detach-sign "$arch/$index"
    install -m644 "$arch/$index.sig" "$arch/$index.tar.zst.sig"
done

(
    cd "$apt"
    dist=dists/rc1
    packages="$dist/main/binary-amd64/Packages"
    mkdir -p "${packages%/*}"
    apt-ftparchive packages pool > "$packages"
    gzip -n -c "$packages" > "$packages.gz"
    apt-ftparchive -o APT::FTPArchive::Release::Origin=Cerberix -o APT::FTPArchive::Release::Label='Krellix RC1' \
        -o APT::FTPArchive::Release::Suite=rc1 -o APT::FTPArchive::Release::Codename=rc1 \
        -o APT::FTPArchive::Release::Architectures=amd64 -o APT::FTPArchive::Release::Components=main \
        release "$dist" > "$dist/Release.tmp"
    mv "$dist/Release.tmp" "$dist/Release"
    sign --clearsign -o "$dist/InRelease" "$dist/Release"
    sign --armor --detach-sign -o "$dist/Release.gpg" "$dist/Release"
)

createrepo_c "$rpm"
sign --armor --detach-sign -o "$rpm/repodata/repomd.xml.asc" "$rpm/repodata/repomd.xml"
