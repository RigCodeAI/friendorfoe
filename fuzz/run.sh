#!/bin/sh
# Run every fuzz target for a fixed time. Usage: fuzz/run.sh [seconds-per-target]
# Needs a nightly toolchain and `cargo install cargo-fuzz`.
#
# The crate forbids unsafe code, so the default is no sanitizer: the targets
# look for panics, hangs, runaway memory and broken properties. Set
# FUZZ_SANITIZER=address to add AddressSanitizer (on Linux; it can hang at
# start-up on recent macOS).
set -u
cd "$(dirname "$0")/.."
secs="${1:-60}"
sanitizer="${FUZZ_SANITIZER:-none}"
status=0
for target in $(cargo +nightly fuzz list); do
    mkdir -p "fuzz/corpus/$target"
    seeds=""
    [ -d "fuzz/seeds/$target" ] && seeds="fuzz/seeds/$target"
    if cargo +nightly fuzz run -s "$sanitizer" "$target" "fuzz/corpus/$target" $seeds -- \
        -max_total_time="$secs" -max_len=4096 -timeout=10 -rss_limit_mb=2048 \
        >"fuzz/$target.log" 2>&1; then
        echo "ok    $target  $(grep -Eo 'Done [0-9]+ runs' "fuzz/$target.log" | tail -1 | cut -d' ' -f2) runs"
    else
        echo "FAIL  $target  (see fuzz/$target.log)"
        status=1
    fi
done
exit $status
