# Phase 8 remote-management qualification

Date: 2026-07-27

## Environment

- Source: working tree based on Git `b2ce162`, including the Phase 8 bounded
  remote-management pipeline.
- Zig: `0.17.0-dev.877+a3ae499dc`.
- Target/build: `x86_64-linux-gnu`, `ReleaseFast`, cross-built on Windows and
  run natively under WSL2.
- Kernel: Linux `6.18.33.2-microsoft-standard-WSL2`.
- CPU: AMD Ryzen 7 9700X, 8 cores / 16 logical CPUs.
- TLS client: Python/OpenSSL with certificate and hostname verification and
  `TCP_NODELAY`.
- Server sockets also use `TCP_NODELAY`.

## Method

`bench/remote_management.py` created an isolated schema and certificate,
started a real tracker with four management handshake workers, four management
request workers, and 32 maximum management connections, then:

1. warmed 20 authenticated health requests;
2. measured 500 new TLS connections and authenticated requests per run;
3. repeated the complete process five times;
4. occupied all 32 management slots with fully negotiated TLS connections;
5. verified authenticated local metrics remained responsive and reported
   exactly 32 active remote connections;
6. sampled process RSS five times in both the idle and saturated states.

Handshake latency starts after TCP connect and ends when TLS negotiation
finishes. Request latency starts immediately before sending the authenticated
HTTP request and ends when the complete declared response body arrives. It
does not include CLI process startup or connection-close delay.

## Five runs

All latency values are microseconds. RSS values are KiB.

| Run | TLS p50 | TLS p95 | TLS p99 | request p50 | request p95 | request p99 | idle RSS | saturated RSS | delta | upper bytes/connection |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 1046 | 1177 | 1277 | 145 | 188 | 254 | 12684 | 14048 | 1364 | 43648 |
| 2 | 1034 | 1178 | 1379 | 142 | 188 | 241 | 12680 | 14044 | 1364 | 43648 |
| 3 | 1022 | 1148 | 1278 | 140 | 186 | 271 | 12684 | 14040 | 1356 | 43392 |
| 4 | 1031 | 1189 | 1334 | 142 | 200 | 281 | 12680 | 14048 | 1368 | 43776 |
| 5 | 1026 | 1175 | 1355 | 140 | 189 | 281 | 12684 | 14040 | 1356 | 43392 |
| Median | **1031** | **1177** | **1334** | **142** | **188** | **271** | **12684** | **14044** | **1364** | **43648** |

The saturated RSS delta is a whole-process upper bound, not an allocator-only
TLS-session size. It includes lazily faulted code/data and all queue/session
objects. At the complete configured capacity it remained bounded at a median
1.332 MiB increase, or 43,648 bytes per connection.

## Binary and gates

- Unstripped installed Linux executable: 24,267,024 bytes.
- GNU-stripped Linux executable: 4,355,552 bytes (4.15 MiB), below the existing
  5.5 MiB completed-TLS release budget.
- Windows: all 181 unit/property tests and the complete integration gate pass.
- Linux: the exact 181-test artifact, parser fuzz targets, remote-management
  fixture, and one-socket dual-stack/IPv6-only lifecycle fixture pass natively
  under WSL.
- Live Windows and Linux remote fixtures cover wrong trust, plaintext
  rejection, route isolation, oversized bodies, slow handshakes, full
  connection capacity, source/principal throttles, independent admin
  revocation, audit attribution, and clean shutdown.

## Interpretation

Remote management remains a bounded low-volume control plane. It is isolated
from announce workers and provides sub-0.3 ms p99 authenticated request
processing after TLS on this loopback host. A new verified TLS handshake is
about 1.33 ms p99. Filling every configured management connection consumes a
bounded amount of memory and does not prevent local authenticated recovery.
