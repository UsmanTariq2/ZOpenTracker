# Matched WSL2 HTTP comparison — 2026-07-26

Status: reproducible IPv6-loopback comparison against the supplied C source

## Environment and builds

- Host CPU: AMD Ryzen 7 9700X, 8 cores / 16 threads.
- Kernel: WSL2 Linux `6.18.33.2-microsoft-standard-WSL2`, x86_64.
- ZOpenTracker: Zig `0.17.0-dev.877+a3ae499dc`, `ReleaseFast`.
- C opentracker: supplied commit
  `1c7fac4cc23801ac81a2abd7d3110683831c4811`, GCC 16.0.1, `-O3`,
  libowfat 0.34, gzip and full scrape enabled.
- Client: Ubuntu `wrk` 4.1.0 with `--latency`.
- Transport: native IPv6 loopback and HTTP announce.

Private policy and source-prefix rate limiting were disabled for this public
data-plane comparison. ZOpenTracker used its automatic eight-worker TCP pool.

## Workload

Each server was started fresh. A two-second warm-up preceded five measured
five-second runs with eight client threads and 64 open connections. Every
request renewed one public peer with `compact=1` and `numwant=0`; responses
were checked for non-success status codes.

The harness gives startup, each `wrk` child, server shutdown, and final cleanup
independent finite deadlines. RSS and high-water RSS are sampled from
`/proc/<pid>/status` after the measured runs.

## Results

| Server | Median throughput | Range | Median p99 | p99 range | RSS / high water |
|---|---:|---:|---:|---:|---:|
| ZOpenTracker | 40,305.21/s | 35,494.88–42,671.41/s | 2.27 ms | 1.98–2.38 ms | 3,864 KiB |
| C opentracker | 25,168.02/s | 24,723.34–25,838.37/s | 4.84 ms | 4.69–5.07 ms | 2,912 KiB |

Raw ZOpenTracker rates were `35,494.88`, `37,824.54`, `40,305.21`,
`42,671.41`, and `41,824.60` requests/s. Its p99 observations were `2.38`,
`2.28`, `2.27`, `1.98`, and `2.03` ms.

Raw C rates were `25,168.02`, `24,723.34`, `25,155.73`, `25,838.37`, and
`25,741.68` requests/s. Its p99 observations were `4.84`, `5.07`, `4.89`,
`4.69`, and `4.77` ms.

At this operating point, ZOpenTracker's median throughput was 60.14% higher
and its median p99 latency was 53.10% lower. It used 952 KiB more resident
memory.

## Reproduction

Build the supplied C source and the Linux Zig artifact as described in the
UDP comparison report, install `wrk`, then run:

```text
python3 bench/compare_http.py \
  --zig zig-out-linux-releasefast/bin/zopentracker \
  --c /path/to/c/opentracker \
  --runs 5 --duration 5 --threads 8 --connections 64
```

## Important correction found by the benchmark

The first implementation created one `std.Io.Group.concurrent` task for every
accepted TCP connection. A short 32-connection smoke run reached roughly
541 MiB RSS and only 20.8k requests/s because the current threaded Zig runtime
continually created connection task/thread state.

The measured implementation instead starts a fixed, bounded pool of
long-lived TCP workers. The same smoke shape then used 3.8 MiB and reached
47.6k requests/s. The release design therefore contains no per-connection
task creation; `network.tcp_workers=0` selects at most eight workers and an
explicit value from 1 through 64 remains available.

## Interpretation

This is one local renewal workload, not a claim of universal superiority. It
does not measure WAN behavior, TLS termination, nonzero peer responses,
full-scrape output, NUMA scaling, or every client distribution. Both trackers
were tested by the same client on the same host, but their feature sets and
internal concurrency designs are not identical. The result establishes a
reproducible favorable HTTP point while retaining the C tracker's lower RSS
as an explicit cost.
