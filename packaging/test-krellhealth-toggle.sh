#!/usr/bin/env bash
# Run in a disposable Linux environment with the signed client and plugin installed.
set -euo pipefail
src=$(cd "$(dirname "$0")" && pwd)
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
c++ -fPIC -shared -o "$scratch/health-test.so" "$src/test-krellhealth-toggle.cpp" \
    $(pkg-config --cflags --libs Qt6Widgets Qt6Network)
export XDG_CONFIG_HOME="$scratch/config" QT_QPA_PLATFORM=offscreen
export KRELLHEALTH_TEST=1 QT_FORCE_STDERR_LOGGING=1
mkdir -p "$XDG_CONFIG_HOME/krellix" "$scratch/probes"
printf '%s\n' '#!/bin/sh' 'printf "%s\n" "$KRELLHEALTH_TEST_JOURNAL"' \
    > "$scratch/probes/journalctl"
chmod +x "$scratch/probes/journalctl"

run_client() {
    local instance=$1
    shift
    printf '[appearance]\npanel_width=120\n[plugins]\nkrellhealth\\enabled=false\n' \
        > "$XDG_CONFIG_HOME/krellix/krellix-$instance.ini"
    timeout 15s env LD_PRELOAD="$scratch/health-test.so" PATH="$scratch/probes" \
        /usr/bin/krellix --instance "$instance" "$@"
}

KRELLHEALTH_TEST_JOURNAL='-- No entries --' run_client empty
KRELLHEALTH_TEST_JOURNAL='Fixture journal error' \
    KRELLHEALTH_TEST_EXPECT='Journal errors - Fixture journal error' run_client error
KRELLHEALTH_TEST_PORT=19151 run_client remote --host 127.0.0.1:19151

art="$XDG_CONFIG_HOME/krellix/themes/HealthFixture"
mkdir -p "$art"
printf '%s\n' '{"name":"HealthFixture","metrics":{"panel_icon_krellhealth_status_size":48},"images":{"panel_icon_krellhealth_status_healthy":"healthy.png","panel_icon_krellhealth_status_warning":"warning.png"}}' > "$art/theme.json"
KRELLHEALTH_TEST_ART_DIR="$art" KRELLHEALTH_TEST_COLOR='#27b56d' \
    KRELLHEALTH_TEST_JOURNAL='-- No entries --' run_client themed-empty --theme HealthFixture
KRELLHEALTH_TEST_ART_DIR="$art" KRELLHEALTH_TEST_COLOR='#e1b72d' \
    KRELLHEALTH_TEST_PORT=19151 run_client themed-remote --theme HealthFixture --host 127.0.0.1:19151
