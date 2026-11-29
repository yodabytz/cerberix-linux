#!/usr/bin/env bash
# Verify installation from the actual public, signed channel in a disposable container.
set -euo pipefail
base=https://repo.cerberix.org/testing/krellix/1.0.0-rc1
key=${1:-/cerberix.asc}
source /etc/os-release
case "$ID:${VERSION_ID:-rolling}" in
    arch:*)
        pacman-key --init
        pacman-key --add "$key"
        pacman-key --lsign-key 49840314FFF3DFE2D6E75439577040DEDD8E521E
        conf=$(mktemp)
        printf '[options]\nArchitecture = auto\nSigLevel = Required\n[krellix-testing]\nServer = %s/arch/$arch\n' "$base" > "$conf"
        pacman --config "$conf" -Sy --noconfirm
        pacman --config "$conf" -S --noconfirm krellix-testing/krellix
        [[ $(pacman -Q krellix) == 'krellix 1.0.0rc1-1' ]]
        [[ $(vercmp 1.0.0rc1 1.0.0) == -1 ]]
        ;;
    ubuntu:24.04)
        export DEBIAN_FRONTEND=noninteractive
        if [[ ! -s /etc/ssl/certs/ca-certificates.crt ]]; then
            apt-get -qq update
            apt-get -qq install -y --no-install-recommends ca-certificates
        fi
        printf 'deb [arch=amd64 signed-by=%s] %s/apt rc1 main\n' "$key" "$base" > /etc/apt/sources.list.d/krellix-testing.list
        apt-get -qq update
        apt-get -qq install -y --no-install-recommends 'krellix=1.0.0~rc1-1'
        [[ $(dpkg-query -W -f '${Version}' krellix) == '1.0.0~rc1-1' ]]
        dpkg --compare-versions '1.0.0~rc1-1' lt '1.0.0-1'
        ;;
    fedora:43|fedora:44)
        printf '[krellix-testing]\nname=Krellix RC1\nbaseurl=%s/rpm/x86_64/\ngpgkey=file://%s\ngpgcheck=1\nrepo_gpgcheck=1\n' "$base" "$key" > /etc/yum.repos.d/krellix-testing.repo
        dnf -y --setopt=install_weak_deps=False install krellix
        [[ $(rpm -q --qf '%{VERSION}-%{RELEASE}' krellix) == '1.0.0~rc1-1.fc43' ]]
        ;;
    *) exit 2 ;;
esac
[[ $(QT_QPA_PLATFORM=offscreen krellix --version) == 'krellix 1.0.0-rc1' ]]
printf 'Installed and verified the public signed RC on %s %s.\n' "$ID" "${VERSION_ID:-rolling}"
