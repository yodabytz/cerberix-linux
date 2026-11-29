#!/usr/bin/env bash
# Publish a verified candidate tree separately from stable repositories.
set -euo pipefail
stage=$(realpath "${1:?Pass the verified candidate tree}")
mode=${2:?Use artifacts, indexes or metadata}
root=$(cd "$(dirname "$0")" && pwd)
prefix=testing/krellix/1.0.0-rc1
wrangler=${WRANGLER:-wrangler}
mirror=/var/www/cerberix.org/repo
public=https://repo.cerberix.org
export stage root prefix wrangler mirror public

publish() {
    local rel="$prefix/$1" file="$stage/$1" code target scratch
    local url="$public/$rel"
    for target in "$root/repo/$rel" "$mirror/$rel"; do
        [[ ! -e "$target" ]] || cmp "$file" "$target"
    done
    code=$(curl -sSI --max-time 20 -o /dev/null -w '%{http_code}' "$url?preflight=$$")
    case "$code" in
        404)
            scratch=$(mktemp)
            if ! "$wrangler" r2 object put "cerberix-repo/$rel" --file "$file" --remote >"$scratch" 2>&1; then
                cat "$scratch" >&2
                return 1
            fi
            rm -- "$scratch"
            ;;
        200) curl -fsS --max-time 120 "$url?preflight=$$" | cmp - "$file" ;;
        *) printf 'Unexpected HTTP %s: %s\n' "$code" "$url" >&2; return 1 ;;
    esac
    install -Dm644 "$file" "$root/repo/$rel"
    sudo -n install -o www-data -g www-data -Dm644 "$file" "$mirror/$rel"
    curl -fsS --retry 2 --max-time 120 "$url" | cmp - "$file"
    printf 'Verified %s\n' "$rel"
}
export -f publish

case "$mode" in
    artifacts)
        (cd "$stage"; find . -type f \( -name '*.dmg' -o -name '*.tar.gz' -o -name '*.zip' \
           -o -name '*.deb' -o -name '*.rpm' -o -name '*.pkg.tar.zst' \) -printf '%P\0' | sort -z) |
          xargs -0 -r -P 4 -n 1 bash -e -o pipefail -c 'publish "$1"' _
        ;;
    indexes|metadata)
        (cd "$stage"; find . -type f -name '*.sig' -printf '%P\0' | sort -z) |
          xargs -0 -r -P 4 -n 1 bash -e -o pipefail -c 'publish "$1"' _
        (cd "$stage"; find . -type f ! \( -name '*.dmg' -o -name '*.tar.gz' -o -name '*.zip' \
           -o -name '*.deb' -o -name '*.rpm' -o -name '*.pkg.tar.zst' -o -name '*.sig' \
           -o -name InRelease -o -name 'krellix-testing.db' -o -name repomd.xml -o -name SHA256SUMS \) \
           -printf '%P\0' | sort -z) |
          xargs -0 -r -P 4 -n 1 bash -e -o pipefail -c 'publish "$1"' _
        for index in arch/x86_64/krellix-testing.db apt/dists/rc1/InRelease rpm/x86_64/repodata/repomd.xml; do
            publish "$index"
        done
        if [[ "$mode" == metadata ]]; then publish SHA256SUMS; fi
        ;;
    *) printf 'Unknown mode: %s\n' "$mode" >&2; exit 2 ;;
esac
