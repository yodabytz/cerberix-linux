#!/usr/bin/env bash
# Test the packaged host with and without an existing standalone plugin.
set -euo pipefail
format=${1:?Pass arch, deb or rpm}
artifact=${2:?Pass the RC1 package}
plugin=${3:?Pass the standalone KrellTop package}
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/extracted" "$work/addon"
case "$format" in
    arch) tar -xf "$artifact" -C "$work/extracted"; tar -xf "$plugin" -C "$work/addon" ;;
    deb) dpkg-deb -x "$artifact" "$work/extracted"; dpkg-deb -x "$plugin" "$work/addon" ;;
    rpm)
        (cd "$work/extracted"; rpm2cpio "$artifact" | cpio -id --quiet)
        (cd "$work/addon"; rpm2cpio "$plugin" | cpio -id --quiet)
        ;;
    *) exit 2 ;;
esac
[[ ! -e "$work/extracted/usr/lib/krellix/plugins" ]]
[[ ! -e "$work/extracted/usr/share/krellix/plugins" ]]
[[ ! -e "$work/extracted/usr/bin/krellixd" ]]
home="$work/test-home"
mkdir -p "$home/data/krellix/plugins" "$home/config" "$home/run"
chmod 700 "$home/run"
export HOME="$home" XDG_CONFIG_HOME="$home/config" XDG_DATA_HOME="$home/data"
export XDG_RUNTIME_DIR="$home/run" QT_QPA_PLATFORM=offscreen QT_LOGGING_RULES=krellix.plugin.info=true
export QT_FORCE_STDERR_LOGGING=1 QT_MESSAGE_PATTERN='%{category}: %{message}'
host="$work/extracted/usr/bin/krellix"
version=$("$host" --version)
printf '%s\n' "$version"
[[ "$version" == 'krellix 1.0.0-rc1' ]]
smoke() {
    local expected=$1 rc=0 count
    timeout 4s "$host" --instance rc-package-check --monitors host,cpu,mem,proc >"$work/startup.log" 2>&1 || rc=$?
    count=$(grep -c 'factory ready' "$work/startup.log" || :)
    [[ "$rc" == 124 && "$count" == "$expected" ]] && ! grep -Eq 'failed to load|bad IID' "$work/startup.log" || {
        cat "$work/startup.log"; return 1;
    }
    printf 'Extracted %s package launched with %s optional plugins.\n' "$format" "$expected"
}
smoke 0
install -m755 "$work/addon/usr/lib/krellix/plugins/libkrelltop.so" "$home/data/krellix/plugins/"
smoke 1
