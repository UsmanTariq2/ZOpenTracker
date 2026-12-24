# UDP rate, memory and size of the published build

Measured on 2026-12-24 at commit 775342d, with builds like those of a release:
`-Doptimize=safe -Dcpu=baseline`, which runs on any x86_64 processor and keeps the
safety checks.

- **Host:** AMD Ryzen 7 9700X (8 cores, 16 threads), 30 GiB RAM, Fedora 45,
  Linux 7.3.10, Zig 0.17.1. A desktop session and other programs were running, with a
  load average of 4 before the UDP runs.
- **Network:** loopback in a network namespace of its own, rate limits off.
- **Clients:** 8 `zopentracker-loadgen` processes on CPUs 8–15, which are the second
  threads of the cores the tracker used.

## UDP announces

`zig build bench-udp-scaling -Doptimize=safe -Dcpu=baseline -- --clients 8
--sockets 128 --sources --runs 5`, with `--workers W` and the server on CPUs 0 to
W−1. One shared socket, mmsg. 1.6 million announces per run from 1,024 source
addresses, 2,048 swarms.

| Workers | Median, announces/s | Range | Server CPU per announce |
| ---: | ---: | ---: | ---: |
| 1 | 804,000 | 751,000 – 807,000 | 931 ns |
| 2 | 1,201,000 | 1,163,000 – 1,249,000 | 1,250 ns |
| 4 | 1,998,000 | 1,979,000 – 2,003,000 | 1,475 ns |
| 8 | 2,092,000 | 2,076,000 – 2,131,000 | 2,825 ns |

The CPU time is that of the median run. The clients asked for no peers, so each reply
carries the swarm counts only. With 8 workers, clients and
tracker share all cores, so the clients limit that row.

## Memory

The tracker as it starts, with `auto_register_public` on, filled as in the
[earlier test](2026-12-15-memory-per-peer.md): 1,015,544 peers in 100,297 swarms, one
address each. The small swarms were filled first. Each figure is from a single run, so
a few bytes may be noise. The idle figures are those of a new installation with 8 TCP and 8 UDP
workers, 6 seconds after its start.

| Build | Idle | With 1 million peers | Per peer, whole process | Per peer, without the idle process |
| --- | ---: | ---: | ---: | ---: |
| `linux-musl-standard` (static, Mbed TLS) | 19 MB | 368 MB | 362 bytes | 343 bytes |
| `x86_64-linux-gnu`, Mbed TLS | 22 MB | 370 MB | 365 bytes | 343 bytes |
| Native Linux build with OpenSSL 4 and HTTP/3 | 27 MB | 376 MB | 370 bytes | 343 bytes |
| `zig build release-fast`, for comparison | 26 MB | 355 MB | 349 bytes | 323 bytes |

The idle process is a fixed cost. To estimate a larger population, multiply the last
column and add the idle memory once.

**Compared with older versions,** the memory for each peer has not grown. Three
`release-fast` builds, filled in the same way, one run each, in bytes per peer:

| Commit | Filled first | Without the idle process | Whole process |
| --- | --- | ---: | ---: |
| 1b2daf5 (15 December) | Small swarms | 332.8 | 351.0 |
| v0.3.2 | Small swarms | 324.1 | 342.7 |
| 775342d | Small swarms | 323.2 | 349.1 |
| 1b2daf5 (15 December) | Large swarms | 320.3 | 338.5 |
| 775342d | Large swarms | 313.4 | 339.2 |

- The order of filling alone changes the result by 7 to 13 bytes.
- The idle process grew from 18.9 MB in v0.3.2 to 26.2 MB. With 1 million peers, that
  is about 7 bytes for each.
- The [test of 15 December](2026-12-15-memory-per-peer.md) gave 309 bytes without the
  idle process and 327 with it, at commit 1b2daf5. That could not be reproduced.

With those million peers in memory, 8 workers (OpenSSL build) answered 2.02 million
renewals per second: the median of five runs with 8 million announces each, between
1.98 and 2.06 million. These clients asked for no peers either.

## TLS connections

At commit 1a43898: resident memory for each of 1,000 connections over loopback, one run
each, with the default settings except for longer timeouts and no rate limits. The client's first
message had 1.5 KB:

| The client | OpenSSL 4 build | `linux-musl-standard` |
| --- | ---: | ---: |
| Has connected and sent nothing | 1.1 KB | 1.1 KB |
| Has sent half of its first message | 52 KB | 49 KB |
| Has sent it and does not go on | 58 KB | 50 KB |
| Has finished the handshake and sent no request | 31 KB | 50 KB |

## Size

Stripped, in bytes:

| Build | Size |
| --- | ---: |
| `build-variant.sh native standard` (system OpenSSL, HTTP/3) | 2,990,392 |
| `build-variant.sh x86_64-linux-musl standard` | 3,286,112 |
| `build-variant.sh x86_64-linux-musl minimal` | 1,856,048 |
| `zig build release-fast` (system OpenSSL, HTTP/3) | 3,134,176 |
| `zig build release-small` (system OpenSSL, HTTP/3) | 1,904,800 |
| Static Mbed TLS, `small` | 1,903,424 |
| The same with `-Dwebui=false` | 1,871,168 |
| The same with `-Dtls12=false` | 1,888,320 |
