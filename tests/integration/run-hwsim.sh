#!/bin/sh
# hwsim integration test: boot Astia in QEMU and drive wpad against the
# kernel's simulated AP.  Needs the Astia build environment (kernel worktree
# with .harness/, QEMU, OVMF); no physical card is involved.
#
#   ASTIA_KERNEL=/path/to/kernel WPAD_BIN=/path/to/wpad \
#       ./tests/integration/run-hwsim.sh
set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
kernel=${ASTIA_KERNEL:-}
wpad_bin=${WPAD_BIN:-$root/build/bin/wpad}
timeout_s=${TIMEOUT:-90}

if [ -z "$kernel" ] || [ ! -x "$kernel/.harness/run.sh" ]; then
    echo "set ASTIA_KERNEL to the Astia kernel worktree (with .harness/run.sh)" >&2
    exit 2
fi

if [ ! -x "$wpad_bin" ]; then
    echo "missing wpad binary: $wpad_bin (set WPAD_BIN)" >&2
    exit 2
fi

output=$("$kernel/.harness/run.sh" "$wpad_bin" "$root/tests/integration/hwsim-zshenv" \
    "$timeout_s" 'E2E')
printf '%s\n' "$output"

case $output in
*"E2E: rc=0"*) exit 0 ;;
*)
    echo "hwsim E2E failed" >&2
    exit 1
    ;;
esac
