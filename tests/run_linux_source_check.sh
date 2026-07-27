#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "usage: $0 <source-directory> <zig-executable>" >&2
    exit 2
fi

source_root=$(realpath "$1")
zig_executable=$(realpath "$2")
test_root=$(mktemp -d /tmp/zopentracker-linux-source-XXXXXX)
resolved_root=$(realpath "$test_root")
case "$resolved_root" in
    /tmp/zopentracker-linux-source-*) ;;
    *)
        echo "unsafe Linux source-test directory: $resolved_root" >&2
        exit 2
        ;;
esac

cleanup() {
    rm -rf -- "$resolved_root"
}
trap cleanup EXIT

tar \
    --exclude=.git \
    --exclude=.zig-cache \
    --exclude=.zig-global-cache \
    --exclude=zig-out \
    --exclude=zig-out-linux-phase6 \
    -C "$source_root" -cf - . |
    tar -C "$resolved_root" -xf -

cd "$resolved_root"
export ZIG_GLOBAL_CACHE_DIR="$resolved_root/.zig-global-cache"
timeout 180s "$zig_executable" build check
