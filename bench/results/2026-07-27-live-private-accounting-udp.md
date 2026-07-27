# Live private UDP accounting benchmark — 2026-07-27

## Scope and method

This is the complete live private UDP path:

```text
IPv6 UDP socket
  -> BEP 15 parsing and connection-token validation
  -> BEP 41 URLData passkey authentication
  -> immutable private torrent/group policy
  -> logical swarm/session mutation and compact response
  -> bounded accounting reservation/observation
  -> reducer, SQLite ledger/aggregates, WAL, and durable drain
```

The reproducible `bench/private_accounting_udp.py` harness creates an isolated
schema-v5 database and configuration, inserts one UDP-scoped user credential,
one group and one private torrent, warms 32,768 stable peer sessions, and runs
five consecutive 100,000-announce samples against the same growing database.
Every later announce reports increasing cumulative counters.

Configuration:

- IPv6-only `::1`, one AF_INET6 UDP socket;
- one UDP worker and one accounting writer;
- 32,768 logical peers on one private torrent, `numwant=1`;
- 4,096-observation queue and maximum batch, 100 ms commit interval;
- source/principal rate limits disabled for capacity measurement;
- `ReleaseFast`, Zig `0.17.0-dev.877+a3ae499dc`;
- Linux x86_64 binary executed from WSL2 Ubuntu's native `/tmp`;
- kernel `6.18.33.2-microsoft-standard-WSL2`, 16 logical processors.

Command shape:

```text
python3 bench/private_accounting_udp.py \
  --tracker <release-linux-zopentracker> \
  --loadgen <release-linux-loadgen> \
  --requests 100000 --peers 32768 --window 2 --runs 5
```

“Accepted” covers live request/response time. “Durable” starts at the same
point and ends when SQLite reaches the exact expected ledger row count; its
20 ms polling interval makes this rate slightly conservative. Latencies are
logarithmic upper-bound buckets for individual announce responses.

## Sustainable zero-rejection result

| Run | accepted/s | durable/s | p50 | p95 | p99 |
|---|---:|---:|---:|---:|---:|
| 1 | 20,247 | 19,881 | ≤128 µs | ≤128 µs | ≤128 µs |
| 2 | 20,256 | 19,876 | ≤128 µs | ≤128 µs | ≤128 µs |
| 3 | 20,525 | 20,220 | ≤128 µs | ≤128 µs | ≤128 µs |
| 4 | 20,367 | 19,971 | ≤128 µs | ≤128 µs | ≤128 µs |
| 5 | 20,415 | 20,010 | ≤128 µs | ≤128 µs | ≤128 µs |
| **median** | **20,367** | **19,971** | **≤128 µs** | **≤128 µs** | **≤128 µs** |

The exact ledger target was verified after every run. Shutdown was clean, the
final passive checkpoint reported no outstanding frames, the durable incident
count was zero, and no temporary benchmark directory survived.

At a 1,800-second announce interval, 19,971 observations/s is approximately
35.9 million evenly distributed announces per interval. This only illustrates
rate versus population: real clients are bursty, hardware and torrent
distribution differ, and in-memory capacity must also be sized. It is not a
claim that this test stored 35.9 million simultaneous peers.

## Saturation canaries

The harness treats any BEP 15 tracker failure as a failed benchmark rather
than counting it as throughput:

- window 4 completed one isolated 100,000-announcement run at 27,725
  accepted/s and 26,857 durable/s with p99 ≤256 µs;
- in a five-run window-4 series, four runs completed at 27,272–28,720
  durable/s, then the fifth encountered a tracker failure as the ledger and
  indexes grew;
- window 32 saturated during the small validation workload.

These failures demonstrate the finite boundary: private admission fails
closed before peer disclosure when durable accounting cannot keep up. Window
4 is a burst ceiling; window 2 is the sustained zero-rejection result.

## Call-tree ownership profile

The reproducible `bench/profile_private_accounting.sh` wrapper captured five
GDB all-thread stack snapshots during a separate 300,000-announce live run.
That profiled run completed at 19,831 accepted and 19,739 durable
observations/s with p99 ≤256 µs and zero incidents; debugger pauses explain
the small latency increase.

Mechanical classification found:

- five samples;
- `server.Server.udpTask` present in all five;
- `server.Server.accountingWriterTask` present in all five;
- zero UDP-task stack blocks containing `sqlite3_*`,
  `storage.control_store`, or `accounting.writer`.

Active UDP stacks were rooted in
`udpTask → handleUdp → UdpSocket.send/receive`. SQLite stacks were rooted
separately in
`accountingWriterTask → Pipeline.run → writer.applyBatch → sqlite3_*`.
The complete 61,432-byte capture is preserved in
[2026-07-27-private-accounting-gdb-stacks.txt](2026-07-27-private-accounting-gdb-stacks.txt).
It contains no passkey or bearer value.

This is bounded call-tree ownership evidence rather than a statistically
weighted CPU flame graph. Together with the source boundary—announce workers
only reserve/publish fixed memory while the writer owns `ControlStore`—it
establishes that private announce processing performs no SQL or filesystem
operation.
