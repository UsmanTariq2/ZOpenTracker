#!/bin/bash
# UDP announce throughput against a real server on loopback.
# usage: bench/udp_scaling.sh <prefix> <server-cpus> <client-cpus> <clients> <udp-workers>
# <prefix> holds bin/zopentracker-test-driver and bin/zopentracker-loadgen, e.g.
#   zig build install-test-driver install-loadgen -Doptimize=fast --prefix /tmp/zt
# Environment: REQ (per client, default 200000), WIN (window, default 16),
# BATCH (udp.receive_batch_size, default 1), PORT (default 16972).
# Prints the aggregate announces/second of all clients.
set -euo pipefail
P=$1; SC=$2; CC=$3; N=$4; UW=$5
PORT=${PORT:-16972}
D=$(mktemp -d)
trap 'rm -rf "$D"' EXIT
"$P/bin/zopentracker-test-driver" init --data-dir "$D/data" --admin-name bench --plaintext >/dev/null 2>&1
python3 - "$D/data/zopentracker.json" "$UW" "${BATCH:-1}" "$PORT" <<'PY'
import json, sys
path, workers, batch, port = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
c = json.load(open(path))
c["network"].update(mode="ipv6_only", bind="::1", tracker_tcp_port=port,
                    tracker_udp_port=port, tcp_workers=1)
c.setdefault("udp", {}).update(workers=workers, receive_batch_size=batch,
                               receive_buffer_bytes=4194304, send_buffer_bytes=4194304)
c["admin"] = {"enabled": False}
c["rate_limits"] = {"enabled": False}
c["tracker"] = {"shards": 64, "max_swarms": 10000, "max_peers": 1000000,
                "max_peers_per_swarm": 1000, "max_numwant": 50,
                "auto_register_public": True}
json.dump(c, open(path, "w"))
PY
taskset -c "$SC" "$P/bin/zopentracker-test-driver" --config "$D/data/zopentracker.json" >"$D/log" 2>&1 &
S=$!
for _ in $(seq 50); do grep -q "ready to accept" "$D/log" && break; sleep 0.1; done
pids=()
for i in $(seq 0 $((N - 1))); do
  timeout 60 taskset -c "$CC" "$P/bin/zopentracker-loadgen" --port "$PORT" \
    --requests "${REQ:-200000}" --swarms 2048 --peers 32768 \
    --start $((i * ${REQ:-200000})) --window "${WIN:-16}" >"$D/lg$i" 2>&1 &
  pids+=($!)
done
for p in "${pids[@]}"; do wait "$p" || true; done
kill -TERM "$S"; wait "$S" 2>/dev/null || true
total=0
for i in $(seq 0 $((N - 1))); do
  rate=$(sed -n 's/.*(\([0-9]*\)\/s).*/\1/p' "$D/lg$i")
  [ -n "$rate" ] || { echo "client $i failed: $(cat "$D/lg$i")" >&2; exit 1; }
  total=$((total + rate))
done
echo "$total"
