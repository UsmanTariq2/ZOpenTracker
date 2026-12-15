#!/usr/bin/env bash
# Samples every tracker thread's stack with gdb during the live private
# accounting benchmark. Run from the source root (ZIG names the compiler):
#   bench/profile_private_accounting.sh <stack-output>
set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "usage: $0 <stack-output>" >&2
    exit 2
fi

zig=${ZIG:-zig}
stack_output=$(realpath -m "$1")
profile_dir=$(mktemp -d /tmp/zopentracker-private-profile.XXXXXX)
pid_file="$profile_dir/tracker.pid"
bench_output="$profile_dir/bench.log"
bench_pid=""

cleanup() {
    if [[ -n "$bench_pid" ]] && kill -0 "$bench_pid" 2>/dev/null; then
        kill -TERM "$bench_pid" 2>/dev/null || true
        wait "$bench_pid" 2>/dev/null || true
    fi
    rm -f "$pid_file" "$bench_output"
    rmdir "$profile_dir" 2>/dev/null || true
}
trap cleanup EXIT

# Compile first, so the PID wait below only covers tracker startup.
"$zig" build check -Doptimize=fast >/dev/null 2>&1

: >"$stack_output"
"$zig" build bench-private-accounting -Doptimize=fast -- \
    --requests 100000 \
    --peers 32768 \
    --window 1 \
    --runs 8 \
    --pid-file "$pid_file" \
    >"$bench_output" 2>&1 &
bench_pid=$!

for _ in $(seq 1 1200); do
    [[ -s "$pid_file" ]] && break
    kill -0 "$bench_pid" 2>/dev/null || {
        cat "$bench_output" >&2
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

wait "$bench_pid" || {
    cat "$bench_output" >&2
    exit 1
}
bench_pid=""
cat "$bench_output"
