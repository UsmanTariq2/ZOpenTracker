# WSL2 bounded-overload and backpressure evidence — 2026-07-26

Status: reproducible live-kernel release stress

## Environment

- AMD Ryzen 7 9700X, 8 cores / 16 threads.
- WSL2 Linux `6.18.33.2-microsoft-standard-WSL2`, x86_64.
- ZOpenTracker built `ReleaseFast` with Zig
  `0.17.0-dev.877+a3ae499dc`.
- One native-IPv6 TCP listener and one native-IPv6 UDP socket.
- Eight fixed TCP workers, four UDP workers, three-second header timeout,
  two-second write timeout, and four-second shutdown grace.

The executable test is `tests/posix_overload.py`; Linux CI runs the same test
through `zig build posix-overload -Doptimize=ReleaseSafe`.

## Simultaneous slow-header, UDP, and reload stress

The harness occupied all eight TCP workers with incomplete request headers,
then sent valid BEP 15 connect floods from four clients while repeatedly
issuing transactional policy reloads and health checks on the separate
loopback admin listener.

Final recorded run:

- 139,192 UDP packets sent;
- 787 successful live policy reloads;
- admin health remained responsive;
- baseline RSS 4,836 KiB;
- stressed high-water RSS 5,184 KiB;
- normal HTTP announce recovered after the slow connections closed.

The workload creates no connection task or unbounded application queue. Slow
headers own at most the configured fixed workers and expire through the
socket/request deadline.

## Populated full-scrape backpressure

The same process was then populated with 60,000 public swarms and 60,000 peers
using the ReleaseFast UDP load generator. Population took 1.578 seconds
(38,016 announces/s) and reached 45,604 KiB RSS/high water.

A client set a 4 KiB receive buffer, requested a public full scrape, and then
read no response bytes. The test requires:

- the full-scrape connection to leave the active set by its bounded deadline;
- the independent admin health route to remain responsive;
- the process to remain alive;
- high-water memory to remain within 32 MiB of the populated baseline.

Observed high water was 45,648 KiB—only 44 KiB above the populated store.
This proves that the 60,000-entry response is streamed through fixed batches
and does not build a response-sized heap image.

## Defect found and corrected

The first version of this test exposed that `SO_SNDTIMEO` alone is a
per-syscall timeout: repeated partial progress can reset it during a large
response. ZOpenTracker now applies one monotonic absolute deadline across
partial sends and across the complete HTTP/full-scrape response. The expanded
test failed before that correction and passes after it.

## Saturated shutdown

The harness again occupied all eight TCP workers, resumed the UDP flood, and
requested admin shutdown. The process stopped with exit code zero in
3.04 seconds, inside the configured four-second grace plus harness tolerance.

## Reproduction

```text
python3 tests/posix_overload.py \
  --executable zig-out-linux-releasefast/bin/zopentracker \
  --loadgen zig-out-linux-releasefast/bin/zopentracker-loadgen
```

Every child and socket phase has an independent finite deadline and forced
cleanup on failure. This is bounded loopback evidence, not a substitute for
long-duration production canaries, WAN loss testing, or OS-specific capacity
tuning.
