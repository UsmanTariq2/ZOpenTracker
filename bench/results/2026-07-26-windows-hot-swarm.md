# Windows hot-swarm benchmark — 2026-07-26

Status: reproducible single-shard contention evidence

Environment: AMD Ryzen 7 9700X, Windows 10.0.26200 x86_64, Zig
`0.17.0-dev.877+a3ae499dc`, ReleaseFast, default process affinity.

Command, repeated five times:

```text
zig build --global-cache-dir ..\.zig-global-cache bench-hot-swarm -- --peers 65536 --operations 1000000
```

The benchmark preloads one info hash with 65,536 IPv4 endpoints. Every measured
operation renews one established endpoint and selects up to 50 peers. The
concurrent phase runs 16 workers against the same swarm and therefore the same
shard lock.

| Mode | Median rate | Median time |
|---|---:|---:|
| sequential | 3,624,022 announce/s | 275.9 ns/announce |
| 16-worker contended | 3,385,407 announce/s | 295.4 ns/announce |

Observed ranges were 3,592,184–3,649,233 announce/s sequential and
3,370,128–3,405,677 announce/s contended. Every run produced a nonzero
result-dependent checksum.

This is intentionally not an aggregate scaling benchmark. It measures the
serialization ceiling for one extremely popular swarm and confirms that
adding network workers does not manufacture parallel mutation of one info
hash. The distributed 4,096-swarm store benchmark remains the evidence for
cross-shard scaling.
