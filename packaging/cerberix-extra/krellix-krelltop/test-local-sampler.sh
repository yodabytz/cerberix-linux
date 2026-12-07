#!/bin/bash
# Run with the signed host and plugin packages in a disposable environment.
set -euo pipefail
src=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/config/krellix"
printf '%s\n' '#!/bin/sh' \
    'printf "%s 450 50 900000 self-sampler\\n" "$$"' \
    'printf "2147483647 350 1 8192 ps\\n"' > "$tmp/bin/ps"
chmod +x "$tmp/bin/ps"
printf '[plugins]\nkrelltop\\enabled=true\n' > "$tmp/config/krellix/krellix-sampler-test.ini"
c++ -fPIC -shared "$src/test-local-sampler.cpp" -o "$tmp/test.so" \
    $(pkg-config --cflags --libs Qt6Widgets)
status=0
timeout 12s env KRELLTOP_TEST=1 QT_QPA_PLATFORM=offscreen QT_FORCE_STDERR_LOGGING=1 \
    XDG_CONFIG_HOME="$tmp/config" PATH="$tmp/bin:$PATH" LD_PRELOAD="$tmp/test.so" \
    /usr/bin/krellix --instance sampler-test --monitors host,krelltop || status=$?
test "$status" = 43
