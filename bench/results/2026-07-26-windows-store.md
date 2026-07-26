# Windows store microbenchmark — 2026-07-26

Status: preliminary implementation evidence, not a network/C comparison

## Environment

- CPU: AMD Ryzen 7 9700X, 8 cores / 16 logical processors
- OS: Microsoft Windows 10.0.26200, x86_64
- Zig: `0.17.0-dev.877+a3ae499dc`
- Build: `ReleaseFast`
- Runtime workers: 16
- Affinity: default scheduler placement, not pinned
- Power profile: not recorded
- Population: 4,096 swarms, 32 peers per swarm, 131,072 peers total
- Operation: established endpoint renewal plus self-excluding sample,
  `numwant=50`
- Samples: five independent processes, 5,000,000 measured operations each

Command:

```text
zig build --global-cache-dir ..\.zig-global-cache bench-store -- --operations 5000000
```

## Results

| Path | Median | Observed range |
|---|---:|---:|
| sequential | 5,898,249 announce/s | 5,802,732–5,947,488 |
| sequential latency | 169.5 ns/op | 168.1–172.3 |
| 16-worker aggregate | 48,107,684 announce/s | 45,830,942–48,420,710 |
| 16-worker amortized | 20.8 ns/op | 20.7–21.8 |

Every run consumed sampled peer output in a checksum so response sampling
could not be optimized away. Checksums differ across processes because shard
and sample seeds are intentionally randomized.

## Interpretation limits

This result demonstrates that the current sharded store scales on a
many-swarm in-memory workload. It does **not** include HTTP/UDP parsing,
sockets, rate limiting, task scheduling, or kernel overhead, and therefore
does not prove end-to-end superiority over C Opentracker.

The required comparison remains a matched loopback/network benchmark of the
supplied C source and ZOpenTracker with identical protocol, population,
response size, compiler mode, CPU affinity, and enabled features. A hot-swarm
case and memory/RSS measurements also remain required.
