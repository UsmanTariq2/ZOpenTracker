# Windows peer-set crossover — 2026-07-26

Status: threshold-tuning evidence

Environment matches
[the store result](2026-07-26-windows-store.md): Ryzen 7 9700X,
Windows 10.0.26200 x86_64, Zig
`0.17.0-dev.877+a3ae499dc`, ReleaseFast, default process affinity.

Command:

```text
zig build --global-cache-dir ..\.zig-global-cache bench-peer-set -- --operations 1000000
```

Each size measured 1,000,000 established renewals and 100,000 randomized
samples of up to 50 peers. Output was checksum-consumed.

| Peers | Representation | Renew ns/op | Sample ns/op |
|---:|---|---:|---:|
| 8 | dense linear | 10.3 | 21.5 |
| 16 | dense linear | 11.6 | 35.5 |
| 32 | dense linear | 14.6 | 70.4 |
| 40 | dense linear | 16.1 | 89.8 |
| 48 | dense linear | 19.1 | 115.9 |
| 56 | dense linear | 20.3 | 109.2 |
| 63 | dense linear | 20.8 | 114.0 |
| 64 | dense + endpoint index | 14.4 | 111.0 |
| 128 | dense + endpoint index | 15.6 | 111.6 |
| 1,024 | dense + endpoint index | 15.6 | 116.7 |
| 8,192 | dense + endpoint index | 17.6 | 120.5 |

The measured linear renewal cliff begins around 48 peers, while indexed
renewal stays nearly flat. The implementation therefore now upgrades at 48
and downgrades below 24. This retains index-free density for the dominant
small-swarm case and provides hysteresis against representation thrashing.

A post-change 500,000-operation verification measured the now-indexed
48-peer case at 17.0 ns/op (versus 19.1 ns/op linear above) and the indexed
56-peer case at 14.3 ns/op. The full table above remains the pre-change
crossover dataset so the decision is reproducible rather than rewritten
after tuning.

Sampling is still a bounded dense-array walk and therefore does not depend on
the endpoint index. Sample cost levels off once the requested 50 entries can
be filled.
