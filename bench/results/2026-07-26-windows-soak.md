# Windows UDP and RSS soak — 2026-07-26

Status: bounded overload/memory evidence

Environment: AMD Ryzen 7 9700X, Windows 10.0.26200 x86_64, Zig
`0.17.0-dev.877+a3ae499dc`. Tracker and load generator were ReleaseFast.

Command:

```text
zig build --global-cache-dir ..\.zig-global-cache windows-soak
```

The first pass created exactly 2,048 public swarms and 32,768 IPv6 peers over
BEP 15 UDP. The second pass sent 131,072 established endpoint renewals over
the same population. General rate limiting was disabled for this state/RSS
test; store caps remained enabled and were checked through metrics.

| Pass | Requests | Client-observed rate | Tracker working set |
|---|---:|---:|---:|
| population | 32,768 | 102,773 announce/s | 11.1 MiB |
| established renewal | 131,072 | 105,278 announce/s | 11.1 MiB |

The load generator used a 64-packet window against four workers sharing the
tracker's single AF_INET6 UDP socket. The rate is client-observed rather than a
formal saturation result. Every load-generator phase now has a 30-second
wall-clock deadline and forced process cleanup. The load generator also uses
the shared socket adapter's two-second receive deadline, so a lost UDP reply
fails explicitly even when the tool is run outside the script. The relevant acceptance
evidence is that metrics reached exactly the configured population,
established renewals succeeded, RSS did not grow, and the process then exited
cleanly through its bounded shutdown path.
