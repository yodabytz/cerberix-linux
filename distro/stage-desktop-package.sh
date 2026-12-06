#!/bin/bash
set -euo pipefail

project=$(cd "$(dirname "$0")/.." && pwd)
stage=$1
install -d "$stage"
install -m0644 "$project/packaging/cerberix-extra/cerberix-desktop/"{PKGBUILD,70-desktop-scan.conf} "$stage/"
for name in cerberix-shield cerberix-firstboot cerberix-window-snapping cerberix-firewall cerberix-rkhunter-check cerberix-scan-status; do
    install -m0755 "$project/rootfs/usr/local/bin/$name" "$stage/"
done
for name in cerberix-control-room cerberix-window-snapping; do
    install -m0644 "$project/rootfs/usr/share/applications/$name.desktop" "$stage/"
done
