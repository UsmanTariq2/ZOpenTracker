# Matched WSL2 UDP comparison — 2026-07-26

Status: reproducible IPv6 loopback comparison against the supplied C source

## Environment and builds

- Host CPU: AMD Ryzen 7 9700X, 8 cores / 16 threads.
- Kernel: WSL2 Linux `6.18.33.2-microsoft-standard-WSL2`, x86_64.
- ZOpenTracker: Zig `0.17.0-dev.877+a3ae499dc`, `ReleaseFast`.
- C opentracker: supplied commit
  `1c7fac4cc23801ac81a2abd7d3110683831c4811`, GCC 16.0.1, `-O3`,
  libowfat 0.34, gzip and full scrape enabled.
- Client: the same ReleaseFast `zopentracker-loadgen` executable for both
  servers.
- Transport: IPv6 loopback and BEP 15 UDP announce with `numwant=0`.

ZOpenTracker retained source-bound HMAC-SHA256 connection tokens. Private
policy and rate limiting were disabled for this public comparison. Each C
server used its documented worker mode and each Zig server used the same
explicit worker count.

## Workload

Each server was started fresh and populated with 32,768 endpoint identities
across 2,048 swarms. Each measured run renewed 262,144 existing endpoints.
Five runs were taken per server. The aggregate in-flight window was 32 in
both matrices:

- four workers: four clients, window eight per client;
- eight workers: eight clients, window four per client.

The harness starts clients concurrently and sums their internally timed rates.
Every client must receive every response. Each client has a 45-second deadline;
server startup and shutdown have independent finite deadlines and forced
cleanup.

## Results

| Workers / clients | ZOpenTracker median | C opentracker median | Relative | Zig range | C range |
|---|---:|---:|---:|---:|---:|
| 4 / 4 | 302,326/s | 331,393/s | Zig 8.77% lower | 297,811–307,440/s | 326,494–331,769/s |
| 8 / 8 | 335,724/s | 332,572/s | Zig 0.95% higher | 325,902–351,078/s | 320,095–333,737/s |

Observed resident/high-water memory after population and measurement:

| Workers | ZOpenTracker | C opentracker |
|---|---:|---:|
| 4 | 6,744 KiB | 4,000 KiB |
| 8 | 7,876 KiB | 4,080 KiB |

The eight-worker point was the best measured ZOpenTracker configuration.
Sixteen workers with the same aggregate in-flight depth reached 319,810/s in
a one-run probe, so automatic worker selection is capped at eight. Four
clients with window 64 caused a C client to miss a response and hit the
deadline; that overload probe is excluded from throughput results.

## Reproduction

Install the C build dependencies in Ubuntu:

```text
apt-get install libowfat-dev zlib1g-dev
```

Build the supplied C source with GCC and libowfat 0.34, then build the Linux
Zig artifacts:

```text
make -j8 opentracker CC=gcc PREFIX=/usr \
  LIBOWFAT_HEADERS=/usr/include/libowfat \
  LIBOWFAT_LIBRARY=/usr/lib/x86_64-linux-gnu

zig build -Dtarget=x86_64-linux -Doptimize=ReleaseFast \
  --prefix zig-out-linux-releasefast
zig build install-loadgen -Dtarget=x86_64-linux -Doptimize=ReleaseFast \
  --prefix zig-out-linux-releasefast
```

Run either matrix with `bench/compare_udp.py`, for example:

```text
python3 bench/compare_udp.py \
  --zig zig-out-linux-releasefast/bin/zopentracker \
  --c /path/to/c/opentracker \
  --loadgen zig-out-linux-releasefast/bin/zopentracker-loadgen \
  --runs 5 --population 32768 --requests 32768 \
  --swarms 2048 --peers 32768 --window 4 --clients 8 --workers 8
```

## Interpretation

This proves competitive saturated UDP renewal throughput on one machine, not
universal superiority. It does not measure HTTP, WAN loss, response sampling,
large scrape output, or tail latency. ZOpenTracker slightly exceeds the C
tracker at the measured scaling point while retaining stronger connection
tokens, but uses about 3.7 MiB more RSS. The four-worker result and memory
cost remain explicit optimization targets.
