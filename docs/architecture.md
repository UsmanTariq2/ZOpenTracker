# ZOpenTracker architecture

14 December 2026 • Zig 0.17.1 • design review against Git baseline `d9ff63d`

Read this first when changing the runtime. The [core implementation guide](core-implementation.md)
records the sparse-family design, implementation and validation. The [measured store
review](core-review.md), [embedding contract](embedding.md) and [web and
management contract](web-api.md) cover their respective boundaries.

## Goals, history and decisions

The historical documents are in the original project's `opentracker/docs/design`
directory. Read 02 for the original requirements, 03 and 09 for the July
architecture, 11 for logical identity and 12–15 for TLS, management, accounting
and the private roadmap. The corresponding working reports are in
`opentracker/implementation`. Those documents describe multiple points in
time. The following decisions reconcile them with the source in this checkout.

| Original intention | Current design | Open question or acceptance gate |
|---|---|---|
| Small single-node public and private tracker | One process with one sharded soft-state store and distinct trust classes | Keep administrative data and private swarm existence out of public responses |
| No database query on announce | Published in-memory policy plus bounded private observations | Exercise degraded storage, queue pressure, restart reconciliation and stop cleanup |
| CLI-only administration | WebUI and automation share the authenticated management API; the few commands of the program only cover what the API cannot do: checking, backing up and regaining access | Keep static assets free of operator data, exercise both management listeners |
| Embedded storage | The libmdbx control store remains internal to standalone. A separate Zig module provides an in-process tracker | Hosts supply scheduling, security decisions and durability. No C ABI is implied |
| One keyed shard per announce, work proportional to requested peers | Full-hash routing and bounded output, with a potentially linear search for scarce eligible sessions | Absent and requester-only families can exit early. Sparse eligible addresses can still require a long walk |
| Cross-platform deployment | Zig 0.17.1 compiler, portable receive path, batched by default on Linux | Run native Linux x86-64, Linux aarch64 and Windows x86-64 tests. Cross-compilation alone only checks the build |
| High throughput on contemporary CPUs | Shorter store critical sections and separate accounting cursor ownership | Benchmark hot and dispersed traffic independently. Measure p99 and loss before changing defaults |

An operator console changes the earlier exclusion of a web UI. Public torrent
hosting, end-user accounts for a website, public search, distributed consensus
and cross-process peer replication remain outside this architecture. The
management UI/API and the embedding API serve different callers.

## Components and ownership

```text
Standalone process
  tracker TCP/TLS + HTTP/3 (QUIC) + UDP → admission → protocol codecs → policy → swarm store
                                                          ↘ private reservation
  store transition → a few shared queues → reducer → committer → control store (libmdbx)
  browser / HTTP client → management listener → API → control transaction → control store
  control store → control snapshot → policy publication → swarm registration updates

Host process
  verified typed request or borrowed HTTP / UDP input → embedded.Tracker
  embedded.Tracker → its own swarm store → caller-owned response
```

The reservation happens **before** the private store mutation. An accepted
transition supplies the data that completes the reservation. No live state is
shared between independently created trackers.

| Boundary | Owner and lifetime | Change here |
|---|---|---|
| Initialization | [main.zig](../src/main.zig) owns allocator-backed state until server tasks finish | Config validation, opening storage, startup policy, selected worker counts |
| Network | [runtime](../src/runtime/) owns listener operations and transport adapters. [server.zig](../src/server.zig) owns worker groups and connection limits | Timeouts, queueing, error handling, I/O cancellation |
| Transport and TLS | [tls](../src/tls/) holds the Zig TLS backends (`openssl_shim.zig`, `mbedtls_shim.zig`) behind [mbedtls.zig](../src/tls/mbedtls.zig). [runtime/http3.zig](../src/runtime/http3.zig) is the QUIC/HTTP/3 glue. See [transport.md](transport.md) | TLS policy, groups, Alt-Svc, fallback, certificate reload |
| Tracker wire contract | [protocol](../src/protocol/) consumes bounded inputs and formats responses | Parse and encode before changing state or sending bytes respectively |
| Policy | [control/cache.zig](../src/control/cache.zig) builds a candidate. [core/policy.zig](../src/core/policy.zig) guards the published maps | Credential channels, groups, bans, limits and versioned decisions |
| Memory | [heap.zig](../src/heap.zig) is the allocator of the service, and in the standalone program also of Mbed TLS. Its header states how much it can hold and which mistakes safe builds notice. | Bounded growth under repeated requests |
| Peer state | [core/store.zig](../src/core/store.zig) owns shards, swarms and activity manager. [session_set.zig](../src/core/session_set.zig) owns records, optional index and overflow | Registration, announce, scrape, sampling, expiry |
| Accounting | [pipeline.zig](../src/accounting/pipeline.zig) owns the queues, the reducer and the committer thread. [batch.zig](../src/accounting/batch.zig) holds what is not written yet, [writer.zig](../src/accounting/writer.zig) stores it | Admission, order of announces, drain, commit failure and recovery |
| Administration | [management](../src/management/) and server handlers serve browser and API operations. [storage](../src/storage/) owns the format record, the upgrade and transactions | Keep authority and validation at the server boundary |
| Local networks | [runtime/local_network.zig](../src/runtime/local_network.zig) owns the address poll, the site table ([core/locality.zig](../src/core/locality.zig)) and the mDNS responder ([runtime/mdns.zig](../src/runtime/mdns.zig)) as one background task, only with `local_network.enabled`. The table is replaced under the exclusive policy gate. See [local networks](local-networks.md) | Peer preference, sites, admission, names |
| Embedded host | [embedded.zig](../src/embedded.zig) wraps a store, connection tokens, optional limiter and private resolver | No implicit files, listeners, worker threads or SQL |

The standalone build links libmdbx and a TLS backend: system OpenSSL 4 on
native Linux (needed for HTTP/3 and post-quantum key exchange), or vendored
static Mbed TLS for cross, Windows and small builds. A host can import
`zopentracker-core` independently. A live tracker must stay at a stable
address. The embedding host retains the allocator and I/O backend, joins
callers before destruction, supplies a trustworthy source and identity, calls
maintenance and keeps each output buffer alive through transmission. A typed
private request is already trusted by the host. Wire adapters depend on the
host resolver for private credentials. Neither interface silently inherits
standalone bans, accounting, audit, TLS or service lifecycle.

## TCP connections and workers

A worker never waits for a client. Sockets are non-blocking, and
[runtime/poller.zig](../src/runtime/poller.zig) hands each socket that has
something to do to one worker, which owns the connection until it arms the
socket again. The worker collects the whole request, runs the handler, which
writes its response to memory, and sends as much as the client takes. What is
left waits in the poller, not in a thread. The TLS libraries say when they need
to read or write. TLS state is created with the first byte of a handshake, so
a silent connection costs little memory.

[runtime/connections.zig](../src/runtime/connections.zig) keeps the account:
connections, handshakes and memory per network, deadlines, and who leaves when
there is no room. Nothing it does under its mutex goes through all connections: each
question has a list of its own, oldest first. Its mutex decides who owns a connection. Only one that waits can be
ended, and the worker that gets the resulting event frees it. Every worker
sweeps for deadlines in turn, twice a second.

Local and remote management share a second poller and their own workers, because
some of their requests take long. A full scrape can take as long as its client
wants, up to the write timeout, so it moves to a thread of its own.

Linux uses epoll. Elsewhere one of the waiting workers calls `poll` or
`WSAPoll` for all, which looks at every waiting socket each time. With 16
threads and 10,000 waiting connections, epoll served 285,000 connections a
second in a bare test and poll 21,000. `-Dpoll` builds a Linux tracker with
poll. The integration suites run a part of their tests with it, so that
path is tested on Linux too.

All tracker workers wait on one epoll and accept from one socket. One epoll passes
on about 2.4 million events per second with 16 threads, however many wait, so it
is the first limit to expect for HTTP on very large machines. In a bare test, 16
workers with two epolls and two `SO_REUSEPORT` sockets accepted 30 percent more
connections. The tracker does not do that: the places and the limits per network
would have to be divided, and any program of the same user could join the port.

## Transport and encryption

Tracker and management HTTP run over plain TCP, TLS over TCP, or HTTP/3 over
QUIC. All three feed the same handlers. An HTTP/3 request is rendered as
an HTTP/1.1 message on an in-memory `transport.Stream` and passes
through `Server.handleConnection` or `handleManagement`. Announce, scrape and
management semantics, limits and response bytes are therefore identical on
every transport. The policy source address is the QUIC connection's
validated UDP peer address, never a header.

* **Libraries, not protocol code.** OpenSSL 4 provides QUIC and TLS.
  Vendored nghttp3 provides HTTP/3 framing and QPACK. Our code is Zig glue
  over translate-c'd headers, with no C files of our own.
* **TLS policy:** TLS 1.3 with X25519MLKEM768 first, then X25519, P-256 and
  P-384 (OpenSSL backend), AEAD suites only, no tickets, resumption or 0-RTT.
  TLS 1.2 (ECDHE+AEAD) remains available on TCP for legacy BitTorrent
  clients unless `minimum_version` is `tls1_3`. The Mbed TLS backend is
  classical ECDHE only.
* **Discovery and fallback:** HTTPS responses advertise `Alt-Svc: h3`. If the
  QUIC listener can't start or fails at runtime, the tracker keeps serving
  HTTPS and stops advertising.
* **Build split:** `-Dhttp3` (native Linux with OpenSSL 4+ by default) and
  `-Dtls-backend=openssl|mbedtls`. With `-Dhttp3=false`, nghttp3 and the
  QUIC code are not compiled. `-Dtls12=false` makes Mbed TLS builds TLS 1.3
  only.

Full design, library evaluation, configuration and measured sizes:
[transport.md](transport.md).

## Request path and lock ordering

1. A tracker worker receives a bounded request. The canonical family comes
   from the transport, including normalization of IPv4-mapped addresses.
   Source admission and parser validation precede swarm mutation. UDP uses a
   source-bound connection token. [BEP 15](https://www.bittorrent.org/beps/bep_0015.html)
   defines the UDP message format and family-specific compact peers.
2. Standalone obtains the policy gate for shared reading, identifies the
   credential channel and applies access decisions. A restricted leecher
   can be tracked as hidden with zero peers requested. Its accounting
   transition and peer publication are distinct decisions.
3. When private accounting applies, the worker reserves its own queue slot.
   Normal admission fails when capacity or writer health is insufficient.
   Cleanup has special rules below. No storage call is made by the store.
4. The store validates port and completion, clamps requested count to the
   configured and compiled cap (200), derives a session tag and only
   calculates the sampling seed when needed. A per-process seeded Wyhash of
   the full 20-byte info hash selects a power-of-two shard. One shard mutex
   protects authorization, public auto-registration, capacity checks,
   mutation, count changes and sampling. A denied or unregistered private
   request cannot auto-create a public swarm.
5. Private changes may acquire one of 64 principal locks while holding the
   swarm lock. Principal limits span torrents. Reserve capacity before
   mutation, undo failed reservations and commit activity only on success.
   The principal guard leaves before normal sampling. Store counters shared
   across shards use atomics. An aggregate read across counters is approximate.
6. The store returns copied values. The caller publishes a completed
   observation or cancels the reservation. Certain rejected requests can
   publish rejection evidence. Success encoding and network writes use
   caller-owned buffers after the shard lock is released.

| Operation | Required order and consequences |
|---|---|
| Standalone announce | Shared policy gate → optional queue reservation → one swarm shard → optional principal lock. Never acquire a shard from a principal guard |
| Expiry | One shard at a time → principal activity removal when needed. Removal callbacks run while records remain valid |
| Registration replacement | Exclusive policy gate in standalone or registration mutex in embedded mode → all shard locks in ascending order, release in reverse. This is an administrative operation |
| Scrape | A single hash locks one shard. Multi-scrape visits hashes separately. Public pages copy entries under one shard lock and can be empty before completion |
| Reducer and committer | The reducer reads published slots and adds announces up, the committer writes them. The reducer must never wait for a producer to release a swarm lock before it can drain a queue |

**Latency risk.** Some standalone failure paths return a send operation
from inside the shared policy scope. These replies are small and fit the
socket's send buffer. A full scrape is checked under the gate but streamed
without it, so a slow reader cannot delay a policy publication. One that has
started may therefore finish, within the write timeout, after a torrent ban that
would have refused it. Avoid retaining policy pointers past
unlock.

## State model and invariants

A shard maps an info hash to a separately allocated swarm and lists the due
time of each for clean-up. One swarm owns its access class, groups, completion count
and SessionSet. Dense records use swap removal. A small set uses linear
lookup, attempts an index ([tag_index.zig](../src/core/tag_index.zig)) at 48
records and drops it below 24. The moved record's tag must point to its new slot. Index creation can fall back to
linear lookup on allocation failure. A record stores one endpoint inline and
allocates three overflow slots only when needed. Limits are four addresses
total and two per family or lower configured values.

A process-secret SipHash-128 tag binds the torrent, peer ID, public/private
domain and private principal where applicable. A present key permits
cross-address correlation even when clients use different socket keys.
An omitted HTTP key adds the source endpoint to the identity. This follows
the project's design 11 compatibility choice. [BEP 7](https://www.bittorrent.org/beps/bep_0007.html)
recommends a stable key across addresses. A public tag grants no authority.
An incarnation distinguishes recreation and a sequence orders observations
within a session.

* Announcing a known address can refresh its port. A fresh full set may
  accept a session-only renewal. Stale replacement must respect both caps.
* Stop removes only a retained source address. A correlated stop for an
  unretained address may advance sequencing without deleting siblings.
  Expiry visits individual endpoints and removes the record after its last
  endpoint goes away.
* Visible seeders and leechers are **sessions**. Peer capacity concerns
  **endpoints**. One dual-stack session contributes at most one response
  address. The requester, hidden sessions and incompatible scopes are
  excluded. Mixed responses prefer the requester family. Same-family
  responses require it. ULA sharing uses the matching /48 and private IPv4
  uses a compatible private realm.
* An empty unregistered public swarm can age out. A registered swarm remains
  governed by policy. The startup snapshot imports persisted registered
  completion totals. Live peers, auto-created swarms and in-flight
  observations must be treated as volatile. Verify restart behavior per
  access class before promising durable public scrape counts.

For same-family sampling, SessionSet maintains a count of retained IPv6
endpoints and infers IPv4 from the total. It bounds the number of responses
by the matching endpoint count, subtracting requester addresses when the
lookup is cheap. With no remaining candidates it skips the permutation.
A retained address can be hidden or unreachable. A positive bound therefore
still requires the normal visibility, family and scope checks. The
[implementation and measurements](core-implementation.md#8-measured-results)
show the workload where this helps and the cost per swarm.

**Clean-up.** Expired endpoints are found without scanning the population.
Every level keeps a time that is never later than the truth:

| Level | Bound | Space |
| --- | --- | --- |
| 64 sessions of a swarm | Oldest endpoint in the group | 8 bytes per group, only above 64 sessions |
| Swarm | Oldest endpoint; with the timeout it gives the swarm's due time | 8 bytes in the swarm, 8 in the shard's list |
| 64 swarms of a shard | Earliest due time | 8 bytes per group |

A renewal only makes the truth later, so it updates no bound. An insertion or
an earlier clock lowers the bounds it affects. Clean-up opens a group when its
bound has passed, removes what expired and stores the exact new bound. A live
group is therefore opened about once per `peer_timeout_seconds` minus the age of
its oldest peer, and the work follows the announce rate.

- The service cleans every shard once in 30 seconds, on a thread of its own.
  Accounting, status, metrics and database maintenance run on other threads.
  It looks for cancellation every few milliseconds.
- A shard lock covers at most 256 units of work plus about 200 sessions. Between
  two holds a waiting announce goes first (`maintenance.unlockForOthers`).
- Sampling skips endpoints past their timeout itself and gives up after 512
  expired sessions, so a swarm that just lost most of its peers can return fewer
  peers than it has until it is cleaned.
- Memory of expired peers is reused for other swarms. Large blocks go back to
  the system in steps of 1 MiB, outside the lock.
- Timeouts release principal quotas but queue no accounting observation. They do
  not depend on the accounting queues.
- `Store.expire(now, budget)` serves embedded hosts with the same mechanism.

## Accounting and cache behavior

[The queue](../src/accounting/queue.zig) is bounded and has many producers and one
consumer. A site has four of them, and the user decides which one an announce goes
to, so all announces of a user reach the reducer in one queue. A worker takes a
place by moving the shared write cursor, before it changes the swarm. It fills
the place afterwards and publishes it with a release-store. The reducer stops
at a place that is not filled yet, and skips one that was given back. Memory is
queues × capacity × observation size and does not depend on the number of workers.

Two workers can publish two announces of one client in the wrong order. The
reducer sorts what it takes in one round by client and sequence. An announce that
still comes too late is stale. Counters are running totals, so it costs no credit.

The reducer never waits for the drive. It adds announces up in memory and hands
the changes to the committer every few seconds, then goes on with an empty
batch. libmdbx gives wait-free MVCC readers and one writer slot, shared with
management mutations and other processes. The committer waits a bounded time for
that slot. Only after about a second does accounting become `degraded` and refuse
announces. Track busy failures, commit latency, queue rejections and unpersisted
stops together. [Storage](storage.md#accounting-batches) describes the batches.

Cleanup reservations can proceed while degraded. A stop with unavailable
capacity may still remove live state and increment the unpersisted-stop
counter. Reconciliation reads a snapshot and stops nothing. It says how many
announces are not in the store yet.
Acknowledging an announce precedes durable commit. On graceful stop, readiness
falls, workers drain or cancel within configured connection handling rules,
then accounting receives its stop request. A failed drain is an error.

## Durable storage

All control and accounting state lives in one libmdbx 0.14.4 file,
`zopentracker.db`, through the typed table layer in
[src/storage](../src/storage/). Uniqueness, partial indexes, CHECK-style
validation, foreign-key checks and cascades are explicit Zig with tests.
The file carries a format record. The tracker converts an older format into a new
file before it opens it, and newer formats fail closed. Commits are durable, a crash
loses only uncommitted transactions, and no recovery runs at startup.
`zopentracker backup` takes a compacted online copy and verifies it
([commands.zig](../src/runtime/commands.zig)). Stores from
the SQLite builds are refused (`LegacySqliteDatabase`) and must be
re-initialised; there is no import before 1.0. [Storage](storage.md) has
the layout, what the ledger keeps, invariants, recovery, migration rules,
measurements and supply chain.

## UDP sockets, I/O backends and batching

On Linux, up to 8 UDP workers share one socket, and more get one
`SO_REUSEPORT` socket for every four. They receive with `recvmmsg` and reply
with `sendmmsg` in batches of 16 (4 on 1–2 CPU hosts). A socket per worker
(`udp.socket_mode = "reuseport"`) and io_uring with
multishot `RECVMSG` (`udp.io_backend = "uring"`, probed at startup) are
opt-in. Windows,
other platforms, the embedded library and boards under 128 MiB use one
blocking `recvfrom`/`sendto` loop per worker. Connection IDs are
SipHash-2-4 MACs validated with one MAC. Connects pass a lossy count-min
limiter with a global reply ceiling. Announces and scrapes are validated
before the per-prefix limiter charges them. [UDP architecture](udp-architecture.md)
has the per-platform table, knobs, automatic rules, the security notes
(reuseport same-UID hijack, amplification), io_uring design and sizing, and
the measurements. On a wildcard bind (Linux), datagrams carry `IPV6_PKTINFO`
both ways while the host has more than one address of a family, so a reply
leaves from the address the client asked. The sweep task checks every second.

The [store-only tests](core-review.md) saw 16-worker medians of 24.07 million
announces/s across dispersed swarms and 1.21 million/s on one hot swarm.
The latter trails a single worker on that same swarm. Adding shards does
not split one hash. Test owner queues only when measured contention justifies
their extra copying, queueing and lifecycle complexity. For modern machines,
sweep physical cores and SMT separately, then compare NUMA placement and
cache traffic. Preserve portable builds. A fixed SIMD width or unconditional
CPU affinity has no evidence here.

## Verification and release sequence

Use disposable data for integration checks. The existing deployment contains
private state and is outside the test fixture. Run from the checkout.

```sh
zig version
zig build check
zig build test
zig build example-embedded
zig build bench-store
zig build bench-hot-swarm
zig build bench-sparse-family
zig build bench-session-memory
zig build -Doptimize=fast --prefix zig-out-fast install install-loadgen
zig build bench-udp-batch -Doptimize=fast
```

The final two commands target Linux. The default-profile commands exercise
the package graph. The bench steps use optimized targets. Repeat the
[WebUI tests](web-api.md) and native platform integrations separately. These
commands specify validation steps and do not assert every platform has run.

1. Pin the compiler and baseline revision. Preserve the config, database
   backup and matching secrets through the documented backup procedure.
   Verify restore in isolation. Record worker counts, limits and defaults.
2. Exercise public/private separation, IPv4-mapped and native IPv6,
   stale replacement, full scrape, concurrent policy replacement, queue
   wraparound, storage failure, TLS reload and bounded shutdown. Validate
   embedded mode with no listener or database. Confirm static console assets
   are confined to management listeners.
3. Stage with receive size 1. Monitor error rates, p99, queue depth, commit
   latency, dropped stops, scope correctness, memory per session and restart
   recovery. A single incorrect peer disclosure or count mismatch blocks
   rollout irrespective of throughput.
4. Evaluate one change at a time. Return batching to 1 and restart to undo
   that experiment. For a code regression drain the service, deploy the
   previous compatible binary and config, and verify state compatibility
   before opening the database. Never run two writers against the same test
   deployment for a performance comparison.
