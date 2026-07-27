#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "usage: $0 <linux-test-artifact>" >&2
    exit 2
fi

source_artifact=$(realpath "$1")
test_root=$(mktemp -d /tmp/zopentracker-linux-test-XXXXXX)
resolved_root=$(realpath "$test_root")
case "$resolved_root" in
    /tmp/zopentracker-linux-test-*) ;;
    *)
        echo "unsafe Linux test directory: $resolved_root" >&2
        exit 2
        ;;
esac

cleanup() {
    rm -rf -- "$resolved_root"
}
trap cleanup EXIT

cp "$source_artifact" "$resolved_root/zopentracker-tests"
chmod 700 "$resolved_root/zopentracker-tests"
cd "$resolved_root"
timeout 60s ./zopentracker-tests
