#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 4 ]]; then
    echo "usage: $0 <tracker> <loadgen> <python-harness> <stack-output>" >&2
    exit 2
fi

tracker=$(realpath "$1")
loadgen=$(realpath "$2")
harness=$(realpath "$3")
stack_output=$(realpath -m "$4")
profile_dir=$(mktemp -d /tmp/zopentracker-private-profile.XXXXXX)
pid_file="$profile_dir/tracker.pid"
harness_output="$profile_dir/harness.log"
harness_pid=""

cleanup() {
    if [[ -n "$harness_pid" ]] && kill -0 "$harness_pid" 2>/dev/null; then
        kill -TERM "$harness_pid" 2>/dev/null || true
        wait "$harness_pid" 2>/dev/null || true
    fi
    rm -f "$pid_file" "$harness_output"
    rmdir "$profile_dir" 2>/dev/null || true
}
trap cleanup EXIT

: >"$stack_output"
python3 "$harness" \
    --tracker "$tracker" \
    --loadgen "$loadgen" \
    --requests 300000 \
    --peers 32768 \
    --window 2 \
    --runs 1 \
    --pid-file "$pid_file" \
    >"$harness_output" 2>&1 &
harness_pid=$!

for _ in $(seq 1 160); do
    [[ -s "$pid_file" ]] && break
    kill -0 "$harness_pid" 2>/dev/null || {
        cat "$harness_output" >&2
        exit 1
    }
    sleep 0.05
done
[[ -s "$pid_file" ]] || {
    echo "tracker PID was not published" >&2
    exit 1
}
tracker_pid=$(tr -d '\r\n' <"$pid_file")

for sample in $(seq 1 5); do
    {
        echo "===== sample $sample ====="
        gdb --batch --quiet \
            -ex "set debuginfod enabled off" \
            -ex "set pagination off" \
            -ex "thread apply all bt 16" \
            -p "$tracker_pid"
    } >>"$stack_output" 2>&1
    sleep 0.25
done

wait "$harness_pid"
harness_pid=""
cat "$harness_output"
