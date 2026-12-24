# Changelog

All notable changes to ZOpenTracker are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
While the major version is 0, a minor release (0.x.0) may contain breaking
changes; patch releases (0.x.y) never do. [Releasing](docs/releasing.md)
describes the versioning rules, including how the configuration file
version, the storage format version and the embedded C ABI relate to the
release version.

## [Unreleased]

## [0.4.0] - 2026-12-24

**The first start converts the database**, which takes seconds for small sites and
minutes for very large ones. It needs free space, says how much and how long, and
keeps the old file as `zopentracker.db.format1`. See
[the guide](https://github.com/UsmanTariq2/ZOpenTracker/blob/v0.4.0/docs/administrator-guide.md#upgrade).

**Going back to 0.3.1 or 0.3.2** means going back to that old file. Everything since
the upgrade is lost: credit, points and completions, and also new users, passkeys,
bans and settings. A few settings must be removed from `zopentracker.json` as well.
See [the guide](https://github.com/UsmanTariq2/ZOpenTracker/blob/v0.4.0/docs/administrator-guide.md#going-back-to-031-or-032).

### What behaves differently

Your settings file stays valid. If it came from the example file, it contains three old
defaults, which stay in force: `"max_concurrent_handshakes": 512`, `"queue_capacity":
4096` and `"commit_interval_milliseconds": 100`. Remove these lines to get the new ones.

Check these points before you update:

- **Database:** it has a new format, which older versions cannot read.
- **Private accounting is saved every 5 seconds**, not every 100 ms, unless your
  settings say otherwise. Stops and completions are saved within about a second. After
  a power cut, up to that much is missing. Ratio rules, obligations and points use
  what is saved, so a restriction can come up to that much later, and points up to
  about 30 minutes later. `accounting.commit_interval_milliseconds` can be up to
  5 minutes.
- **Stopping:** open connections get three quarters of
  `network.shutdown_grace_seconds` to finish, 15 seconds by default instead of 20. The
  rest is for saving the accounting. Nothing changes if `accounting.enabled` is `false`.
- **Connections:** `network.max_connections` means what it says. 0.3.2 stopped at 768
  connections, and at 64 or a quarter of the workers for one network. Now, when all
  places are taken, networks with many connections make room for others.
- **TLS handshakes at a time:** if `max_concurrent_handshakes` is not set, it is
  `max_connections`, at most 4,096. It was 512.
- **Workers:** the automatic number is still 8 on machines with up to 16 CPUs, and then
  grows by one for every four CPUs. Above 8 UDP workers, Linux uses one socket for
  every four, so run such a tracker under a user of its own.
- **Accounting queue:** `accounting.queue_capacity` is now for each of the queues that
  all workers share, not for each worker. The default is 16,384 instead of 4,096.
- **Renewed certificates** are used within 15 seconds without a command. Set
  `tls.auto_reload` to `false` to keep the old behaviour.
- **SIGHUP** checks the certificate files at once. Before, it stopped the process. In a
  terminal it still does, but cleanly.
- **Log and terminal:** the texts are new, so check any alerts that match them. JSON log
  lines have a `time` field (UTC), except in the embedded library. A failed start ends
  with `ZOpenTracker did not start (NAME).`
- **Refused users:** a user with a valid passkey learns why: `unregistered torrent`,
  `not permitted`, or `try again later` while accounting is unavailable. Everyone else
  still gets `request unavailable` for everything.
- **Ratio and seeding policies** accept times up to ten years (315,360,000 seconds).
- **Long absence:** a client that was away while the tracker ran for more than 30 days
  starts from its new counters. Its record is kept as long as it has an open or missed
  obligation.
- **Points** that are given automatically make one record per user and day.
- **HTTP/3:** a request with more than 16 KiB of headers ends without an answer instead
  of a `413`. Its connection stays open.

For programs that use the API:

- **Breaking:** `GET` and `POST /admin/v1/settings` and the settings page of the console
  are gone. Nothing in the tracker ever read these records.
- **Breaking:** the accounting history with one row for each announce is gone. What
  counts is kept: totals, completions with their obligations, adjustments, held
  credits and points.
- **Breaking:** these fields described that history and are gone: `ledger_rows`,
  `bonus_source_mismatches` and `completion_rows` in `GET
  /admin/v1/accounting/reconcile`, `accrue_after_ledger_id` in `bonus-policy`, and
  `reconciliation_rejected` in the status. So is the metric
  `zopentracker_accounting_reconciliation_rejected_total`.
- **Breaking:** `GET /admin/v1/accounting/sessions` lists each client of a user on a
  torrent once, also if it announces with several keys. `announce_keys` says how many
  of them are known, at most nine. `anomaly_score` is gone.
- **Breaking:** `invalid_json` now only means that the body is not JSON. A field that is
  missing, unknown, there twice or of the wrong type has an error code of its own, and
  `field` says which one it is. See [the list](https://github.com/UsmanTariq2/ZOpenTracker/blob/v0.4.0/docs/web-api.md#writing-through-the-same-api).
- `GET /admin/v1/accounting/reconcile` no longer refuses announces while it runs, so it
  never answers `409` or `503` because of them. It compares the totals of each user
  with the sum of their torrents. An error that is in both cannot be found.

### Added

- A second tracker with the same database refuses to start and names the folder.
- Commands for the program itself. Without arguments it still runs the tracker.
  - `zopentracker check` checks the settings, certificates and database, also while
    the tracker runs. The exit status is 0 if all is well and 1 if not.
  - `zopentracker backup FILE` makes a consistent, checked copy of the database
    while the tracker runs. It never replaces a file.
  - `zopentracker reset-admin NAME` gives an administrator a new token when no
    other works, and ends the older ones. The tracker must be stopped.
  - `zopentracker database split` divides the database of a very large site into 65
    files, so that accounting can write to several at a time. Most sites never need
    it, and the only way back is the old file. The tracker must be stopped. See
    [the guide](https://github.com/UsmanTariq2/ZOpenTracker/blob/v0.4.0/docs/administrator-guide.md#split-a-very-large-database).
  - `--help`, also after a command, and `--version`.
  - On Linux, root is refused if the data belongs to another user, or others can
    write to its folder, and is shown what to run instead.
- Local networks: an optional `local_network` block for trackers on a company or home
  network, over IPv6 alone if need be. It prefers peers on the requester's own link and
  site, answers for `zopentracker.local` (Linux), can refuse addresses from outside the
  network, and lists the announce URLs. `ZOPENTRACKER_SETUP=lan` on the first start
  writes such a configuration. Off by default. See
  [local networks](https://github.com/UsmanTariq2/ZOpenTracker/blob/v0.4.0/docs/local-networks.md).
- Users can keep the passkeys of another tracker. `POST /admin/v1/user-passkeys`
  takes over a 32-character hexadecimal `passkey`, and announce URLs may have
  the passkey after the word, as in UNIT3D: `/announce/<passkey>`. A resolver
  in a program that embeds the tracker can now get 32 characters as well as 64.
- A daily warning when a certificate expires within 14 days. `GET
  /admin/v1/tls-status` and the metrics show when it does. The status also covers
  remote management.
- Up to 1,024 TCP and 1,024 UDP workers, instead of 64 each. See
  [large machines](https://github.com/UsmanTariq2/ZOpenTracker/blob/v0.4.0/docs/administrator-guide.md#large-machines).
- Metrics count refused requests by reason: malformed, unknown user, unregistered
  torrent, not permitted, banned and accounting unavailable. For
  `local_network.restrict` there is `zopentracker_local_network_refused_total`.
- `data.maximum_size_gib` limits the size of the database, 1,024 GiB by default.
- Examples for Linux in `deploy/`: a hardened systemd unit, a timer for daily backups, a
  container file and a certbot hook. The Linux downloads include them.

### Changed

- The console shows dates and times with their time zone, ratios as numbers, points
  instead of micropoints, and "No limit" instead of 4294967295. Hold the pointer over a
  value to see the exact one. Groups of settings are tables, not JSON.
- Private accounting keeps up with many more announces and writes far less to the
  drive. See [the measurements](https://github.com/UsmanTariq2/ZOpenTracker/blob/v0.4.0/docs/storage.md#measurements).
- HTTP, HTTPS and both management listeners serve many slow connections with few
  workers. Waiting for a request, a handshake or a slow reader no longer holds a
  worker. See the [administrator guide](https://github.com/UsmanTariq2/ZOpenTracker/blob/v0.4.0/docs/administrator-guide.md#network).
- Connections that wait may hold a quarter of the memory together, at most 1 GB.
- The terminal output is new. The start shows the announce URLs, who can reach the
  tracker, the admin console and, until you delete it, the file with the first admin
  token. A repeated warning appears once a minute with a count.
- A start without the right to write, or without a settings file, names the folder or
  file and says what to do.
- A start with accounts in the database but without the accounting key logs a warning.
- `accounting.seed_grace_seconds` follows `tracker.announce_interval_seconds` when that
  is shorter than 120 seconds, unless you set it. Before, the tracker refused to start.
- A TLS file that is missing or cannot be read is named as the certificate or the key.
- The tracker needs less memory for each worker.
- The tracker raises its own limit on open files as far as the system allows,
  and warns if `network.max_connections` does not fit. The embedded library
  leaves the limit of its program alone.
- HTTP/3 uses nghttp3 1.20.0.

### Fixed

Private tracking:

- A stop could lose the last private announces when another program, such as a
  backup tool, kept the database locked for more than about two seconds. The tracker
  now tries for most of `shutdown_grace_seconds`, and says how many were lost.
- Private announces are no longer refused as soon as a change by an administrator
  keeps the database busy for 100 ms.
- Extreme times in a seeding or ratio policy could stop accounting or the ratio rules.
  Values that are already stored do no harm any more.
- Reconciliation reported a difference for good after an administrator corrected
  absurd counters. Such users are now counted in `users_at_maximum`.
- A download that ended with a `stopped` announce was missing from the history, so
  that reconciliation reported a difference. The totals and completions were right.
- `GET /admin/v1/ratio-policy/users/<user>` showed the global
  `restriction_seconds` for a user whose own policy has none. It now shows
  `null`, which is what was enforced all along.

Network:

- On a Linux machine with several addresses, UDP replies come from the address the
  client asked. Before, they could come from another one, and libtorrent
  clients such as qBittorrent ignored them. This applies when the tracker
  listens on `::`.
- IPv4 clients that reach an IPv6 tracker through NAT64 or SIIT
  (`64:ff9b::/96`, `64:ff9b:1::/48`) no longer share one rate limit. They count by
  their IPv4 network.
- A client announcing from several IPv6 addresses keeps one of each kind
  (unique local and global). Before, two unique local addresses could push out
  the global one, hiding the client from part of the network.
- `http3.idle_timeout_seconds` was ignored. It now closes connections that have
  had no request for that long, but not while a slow client is still receiving an answer.
- HTTP/3 requests that are cancelled or refused no longer hold up other requests.

Running it:

- Memory no longer keeps growing with the number of requests. In embedded hosts, Mbed
  TLS keeps using libc unless the host calls `zt_use_own_tls_memory()`.
- With OpenSSL, the tracker recovers by itself after a shortage of memory. Clients that
  are turned away because of one are logged, at most once in ten seconds with their
  number.
- A power cut soon after the first start could lose the new database.
- A failed first write while opening the database is reported as an error. Before,
  the program aborted.
- A completely full disk could end the start with a bus error on Linux. The
  tracker now says that there is no space left.

## [0.3.2] - 2026-12-23

This release only fixes faults, some of them serious. **Private trackers should
update soon:** in 0.3.0 and 0.3.1, one member's client can stop accounting
for everyone until the tracker is restarted, and some clients are credited more
than they transferred.

| You run | What 0.3.2 fixes for you |
| --- | --- |
| A private tracker | Accounting that one client could stop, and upload and download counted more than once. Update soon |
| A tracker with HTTP, HTTPS or HTTP/3 open to the internet, or remote management | A few clients could keep all others from being served. Update soon |
| A public tracker with many clients | Peers that had left stayed listed for hours, the tracker became slower over time, and new networks could be refused |
| A program with the embedded library | The faults above that apply to the parts you use, and a stop request that could be lost |

To update, stop the tracker, replace the program and start it again with the same
data directory. The configuration and the storage format have not changed, and
you can go back to 0.3.1 in the same way. [Which file to
download](https://github.com/UsmanTariq2/ZOpenTracker/releases/tag/v0.3.1) is
the same as for 0.3.1.

### Before you update

- **Totals are not corrected.** What earlier versions counted more than once stays
  in the users' totals. Administrators can correct accounts by hand.
- **Connections per network are limited** while rate limits are on, which is the
  default. One network (IPv4 /24 or IPv6 /48) can use a quarter of the workers
  and keep 64 connections open, or `rate_limits.burst` if that is more.
  Loopback, private and other local addresses and `100.64.0.0/10` are exempt,
  because a proxy or router there can stand for all clients. A proxy or NAT with
  a public address counts as one network.
- **At most 768 TCP connections are open at a time**, even if
  `network.max_connections` is higher. More wait in the system's queue.
- **Monitoring:** `GET /admin/v1/health` can now answer `"healthy":false`, and
  `zopentracker_http_failures_total` also counts malformed requests.

### Security

- Private trackers: an announce that cannot be recorded no longer stops
  accounting and private announces for everyone. It is left out by itself, and
  the log and the audit log say so. The log reports damaged data in the database
  as an error. Stopping the tracker no longer loses the credit of others.
- Private trackers: what a client transferred is credited and charged once,
  however often it is reported.
- HTTP, HTTPS and remote management: slow or numerous connections from one network
  no longer keep others from being served. Requests and TLS handshakes have a
  fixed time to arrive. This does not protect against several networks together.
- HTTP/3: idle connections make way for new ones, and full scrapes no longer add
  up in memory.
- When the rate limiter tracks as many networks as it can hold, new ones are still
  served, with a limit of their own. Before, they were refused.
- A slow reader of a full scrape no longer delays policy changes and announces.
- Expired bans and passkeys stop working on time even if one of the periodic
  evaluations fails.
- An administrator token that expires no longer counts as the last way in. The
  last token without expiry cannot be revoked, nor its administrator disabled,
  and the tracker warns at start if every token expires.
- Linux: a tracker that runs as root with its data in a folder that another user
  can write to is better protected from that user. The protection is not complete:
  do not run it like that, use an account of its own.

### Fixed

- Slow clients can no longer delay a stop beyond `shutdown_grace_seconds`.
- The tracker could fail to exit when it was asked to stop while another process
  held its database. A start that fails halfway, for example because the system
  allows no more threads, now also exits with its error.
- HTTP/3 kept the old certificate after `tls-reload` when the new one had another
  type of key, for example RSA instead of ECDSA.
- Embedded library: `zt_host_stop` works before the service has started, and a
  response that did not fit the buffer, which may hold a new passkey, can be
  fetched by repeating the call.
- Clients that vanish without a `stopped` event are now removed about 30 seconds
  after `peer_timeout_seconds`, however many peers, swarms and shards there are.
  Before, large swarms could keep them for hours or days.
- Announce replies no longer contain peers past their timeout.
- The tracker no longer slows down as peers come and go. Finding a new peer in a
  large swarm, a new torrent or a new source network took longer and longer.
- Memory of expired peers can be used by other swarms.
- The rate limiter drops idle source networks within minutes at any table size,
  instead of checking 128 per second, and now also for remote management.
- Clients that finished only the files they wanted stay in the swarm. libtorrent,
  which qBittorrent and Deluge use, reports this as `event=paused` (BEP 21, UDP
  event 4), which the tracker refused. Any other unknown event now also counts
  as a regular announce.
- Startup errors say what to fix: the configuration field and its line, the file,
  or the address and port. A machine without IPv6 gets a message about that.
- A relative `udp.connection_secret_file` is found next to the configuration
  file, like every other path. A file that is only in the working directory still
  works, with a warning.
- `GET /admin/v1/health` reports `"healthy":false` when policy cannot be published
  or accounting cannot write. Before, it always said `true`.
- `zopentracker_http_failures_total` counts malformed tracker requests, as its
  description says.
- A certificate and a key that do not belong together are refused at start and on
  reload by builds with Mbed TLS too. Before, they were accepted and every TLS
  connection failed.
- The private tracker guide leads to a working torrent: it left out the group
  that every private torrent needs. Other documents no longer promise console
  pages, a backup command and `.torrent` import that do not exist.

### Changed

- The log says when private accounting starts to fail and when it recovers.
- A warning at start tells you if private tracking is in use while
  `private.enabled` is false, which does not turn it off. It also says if
  passkeys then travel unencrypted.
- Clean-up runs on its own thread. Its work follows the number of announces,
  and it holds no lock for long.
- Swarms with thousands of peers need about 15 percent less memory.

## [0.3.1] - 2026-12-16

ZOpenTracker is a modern, lightweight BitTorrent tracker for public trackers,
private communities and programs that embed one. It is one small program with a
browser console and no database server.

This release puts ZOpenTracker under the MIT License and adds the license texts
of its third-party code to the downloads. The 0.3.0 downloads lacked most of
those texts, so 0.3.1 replaces them. The tracker itself, its configuration and
its storage have not changed. To upgrade from 0.3.0, stop the tracker, replace
the program and start it again with the same data directory.

The [README](https://github.com/UsmanTariq2/ZOpenTracker/blob/v0.3.1/README.md)
describes the features and measured performance, and the
[0.3.0 notes](https://github.com/UsmanTariq2/ZOpenTracker/releases/tag/v0.3.0)
list everything that is new since 0.2.

### Which file to download

| System | File |
| --- | --- |
| Linux, most distributions | `x86_64-linux-musl-standard` or `aarch64-linux-musl-standard` |
| Linux with OpenSSL 4, such as Fedora 45 (adds HTTP/3 and post-quantum TLS) | `x86_64-linux-gnu-standard` or `aarch64-linux-gnu-standard` |
| Linux on RISC-V | `riscv64-linux-musl-standard` |
| Windows 11 24H2 or Server 2025 | `x86_64-windows-gnu-standard` or `aarch64-windows-gnu-standard` |
| Smallest build, without the console, TLS 1.3 only | the `minimal` file for your system |
| Library and C header for embedding | the `embedded` file for your system |

Unpack it and run `bin/zopentracker` from the directory where it should keep
its data. [Getting started](https://github.com/UsmanTariq2/ZOpenTracker/blob/v0.3.1/docs/getting-started.md)
covers the rest.

### Before you use it

- **Databases from 0.2 cannot be imported.** SQLite files are refused and left
  untouched. Start with a new data directory.
- **Large public trackers** must raise `rate_limits.max_prefixes`. The default
  allows 100,000 source networks at a time.
- **Keep disk space free and make backups.** libmdbx 0.14.5, not yet released,
  lists a fix for failed disk writes being reported as success. The code in
  question appears to be in the bundled 0.14.4 as well.
- **Not tested yet:** real network cards, Docker and Kubernetes, and the
  Transmission client. We have not run the RISC-V and Windows ARM64 builds.

### Added

- ZOpenTracker's own code is under the MIT License. Third-party code keeps its
  own licenses, listed in
  [THIRD_PARTY_NOTICES.md](https://github.com/UsmanTariq2/ZOpenTracker/blob/v0.3.1/THIRD_PARTY_NOTICES.md).
- Every archive has a `licenses/` directory with the license texts of libmdbx,
  Mbed TLS, TF-PSA-Crypto, nghttp3, sfparse, Preact, Zig, LLVM, musl, glibc and
  mingw-w64. The notices now also cover the code that Zig links into the
  programs.

### Changed

- Getting started explains the downloads first: which file to take, how to
  check it, unpack it and start it.

### Fixed

- Links in the README, changelog and notices inside the archives work. Those to
  files that are not in the archive lead to GitHub.

## [0.3.0] - 2026-12-16

The first published release of ZOpenTracker, a modern, lightweight BitTorrent
tracker for public trackers, private communities and programs that embed one.
It is one small program with a browser console and no database server.

### Highlights

- **Fast.** 1.89 million UDP announces per second with 8 workers on an 8-core
  desktop. That is over loopback, with no peer lists in the replies.
- **Small.** 327 bytes of memory per peer, measured with 1 million peers. One
  server is estimated to hold 20 million peers in about 6.5 GB.
- **Modern protocols.** HTTPS with TLS 1.3, UDP, IPv4 and IPv6. The Linux
  builds for OpenSSL 4 add HTTP/3 and post-quantum key exchange.
- **Private tracking.** Passkeys, upload and download accounting, ratio and
  hit-and-run rules.
- **Easy to run.** A browser console, a JSON API and Prometheus metrics.
- **Embeddable.** Run the full service inside a Zig or C program.

The [README](https://github.com/UsmanTariq2/ZOpenTracker/blob/v0.3.0/README.md)
explains how these numbers were obtained. They come from the speed-optimized
build (`zig build release-fast`). The downloads below keep extra safety checks
on and may be slower; their speed has not been measured.

### Which file to download

| System | File |
| --- | --- |
| Linux, most distributions | `x86_64-linux-musl-standard` or `aarch64-linux-musl-standard` |
| Linux with OpenSSL 4, such as Fedora 45 (adds HTTP/3 and post-quantum TLS) | `x86_64-linux-gnu-standard` or `aarch64-linux-gnu-standard` |
| Linux on RISC-V | `riscv64-linux-musl-standard` |
| Windows 11 24H2 or Server 2025 | `x86_64-windows-gnu-standard` or `aarch64-windows-gnu-standard` |
| Smallest build, without the console, TLS 1.3 only | the `minimal` file for your system |
| Library and C header for embedding | the `embedded` file for your system |

Unpack it and run `bin/zopentracker` from the directory where it should keep
its data. [Getting started](https://github.com/UsmanTariq2/ZOpenTracker/blob/v0.3.0/docs/getting-started.md)
covers the rest.

### Before you use it

- **Databases from 0.2 cannot be imported.** SQLite files are refused and left
  untouched. Start with a new data directory.
- **Large public trackers** must raise `rate_limits.max_prefixes`. The default
  allows 100,000 source networks at a time.
- **Keep disk space free and make backups.** libmdbx 0.14.5, not yet released,
  lists a fix for failed disk writes being reported as success. The code in
  question appears to be in the bundled 0.14.4 as well.
- **Not tested yet:** real network cards, Docker and Kubernetes, and the
  Transmission client. The RISC-V and Windows ARM64 builds compile, but their
  test results are not recorded yet.

### Added

- HTTP/3 over QUIC on native Linux builds, using the QUIC stack of the
  system OpenSSL 4 and vendored nghttp3 1.19.0. It is advertised with
  `Alt-Svc`, and clients fall back to HTTPS.
- Post-quantum hybrid TLS 1.3 key exchange (X25519MLKEM768, preferred) on
  the OpenSSL backend. `-Dtls-backend=openssl|mbedtls` selects the backend;
  Mbed TLS remains the static, portable, classical backend.
- `-Dtls12=false` builds Mbed TLS without TLS 1.2 server support.
- `-Dprofile=embedded`: a static library (`libzopentracker.a`) and C header
  (`include/zopentracker.h`) that run the full service in-process with
  in-process management, never containing the WebUI. Zig and C host
  examples and an asset scan (`zig build test-embedded`).
- `-Dwebui=false` (headless standalone) and `-Dstrip`.
- The socket-free embedded core module (`zopentracker-core`) with typed
  host APIs.
- The bundled TypeScript/Preact administration console and paginated
  management API.
- Release versioning: `build.zig.zon` is the single source of the version;
  untagged builds report `X.Y.Z-dev.N+gHASH`; `-Dversion` overrides
  pre-release and build metadata; the version is reported by
  `/admin/v1/status`, the WebUI overview, the `zopentracker_build_info`
  metric, `zopentracker.version` (Zig) and `ZT_VERSION_*` / `zt_version()`
  (C).
- GitHub Actions workflows: CI for x86_64, aarch64 and riscv64 Linux and
  x86_64 and aarch64 Windows, a nightly run, and a tag-driven release with
  SHA-256 checksums and build provenance.
- Workload, store, UDP and accounting benchmarks.
- UDP settings: `udp.io_backend` (`auto`, `uring`, `mmsg`, `blocking`),
  `udp.socket_mode` (`auto`, `shared`, `reuseport`), a connect limit per
  source prefix and a global connect-reply ceiling.
- Every CI run offers its builds as downloads on the run's Summary page for
  14 days.

### Changed

- UDP on Linux receives with `recvmmsg` and replies with `sendmmsg` on one
  shared socket by default; `udp.receive_batch_size` defaults to 0
  (automatic: 16, or 4 on 1-2 CPU hosts). Median loopback announces per
  second before and after, at 1/2/4/8 workers: 435k/773k/1175k/1989k and
  529k/889k/1476k/1892k. That is faster up to 4 workers and 5% slower at 8;
  it was not measured on a real network card. io_uring and per-worker
  `SO_REUSEPORT` sockets are opt-in because neither was faster across worker
  counts.
- UDP connection IDs use SipHash-2-4 instead of HMAC-SHA256: 16.6 ns per
  check instead of 70.6-141 ns. IDs issued before the upgrade are rejected
  once and clients reconnect.
- Announces and scrapes are checked against their connection ID before they
  are charged to the rate limit, so forged IDs cannot spend it.
- The live tests, live benchmarks and the vendor verifier are Zig programs
  run by `zig build`; the Python and PowerShell scripts are gone.
- UDP sockets no longer set `SO_REUSEADDR`.
- **Breaking:** the control-plane store is libmdbx 0.14.4 instead of
  SQLite 3.55, behind a typed Zig table layer. Legacy SQLite files are
  refused untouched (`LegacySqliteDatabase`) and must be re-initialised.
  Accounting writes are about 4.7x faster and binaries 17-24% smaller.
- Requires Zig 0.17.1.
- TLS and QUIC glue rewritten from C shims to Zig over `translate-c`;
  vendored C is compiled with per-function sections.
- Stripped non-Windows builds drop unwind tables.
- Readable log lines in a terminal honor `NO_COLOR` and `TERM=dumb` and escape
  control characters. Errors that stop startup use the same form as other log
  lines, so redirected output is JSON there too.
- Faster peer sampling and queue ownership.
- Mbed TLS updated to 4.3.0 with threaded crypto.

### Removed

- 32-bit targets (x86, x32, armv7, x86 Windows) are not supported; only
  64-bit x86_64, aarch64 and riscv64 are.
- **Breaking:** the management CLI and SSH-style administration. All
  management goes through the HTTP management API, the WebUI or the
  embedded host API.

### Fixed

- `/admin/v1/status` no longer stalls while the store's writer is held.
  Management writes wait at most 1 second and then return 503, background
  maintenance at most 100 ms, and reads do not wait for the writer.
- A tracker using io_uring can restart on its port at once. The kernel frees
  a dead process's ring a little later (up to 37 ms measured), so the socket
  is now released first on a clean stop, and after a crash the first UDP bind
  retries for at most 250 ms.
- Shard indexes derived from 64-bit hashes truncate instead of using a
  checked cast.
- libmdbx compiles for aarch64 Windows (native SEH); the result has not been
  run.
- The load generator's receive timeout.
- The packaged Linux `standard` builds target the baseline CPU of their
  architecture. Before, they could need features of the build machine, such
  as AVX-512, and crash on older CPUs.

## [0.2.0] - 2026-07-27

### Added

- Durable private-tracker accounting pipeline (observation, reducer,
  writer, single-producer queues) with history keys and arithmetic checks.
- Access policy, principal activity tracking, logical session sets and a
  control cache.
- Administrator bootstrap and authenticated remote management (service,
  protocol, client, output and profiles).
- Reachability probing, torrent metainfo parsing and UDP protocol
  extensions.
- Accounting, session-memory and reachability benchmarks, remote
  management and Windows qualification results.

### Changed

- Rewritten runtime and configuration (configuration file version 2;
  version 1 files are rejected).
- Import documents moved to `examples/import-v1/`.
- The ad-hoc persistence layer was replaced by the control store.

## [0.1.0] - 2026-07-26

### Added

- Initial cross-platform Zig BitTorrent tracker: HTTP and UDP announce and
  scrape, single-socket dual-stack and IPv6-only networking, public and
  private policy, persistence, tests, CI, load tools and benchmarks.
- Loopback administrative metrics with readable uptime and organised
  output.

### Fixed

- Public BEP 41 UDP announces using the canonical `/announce` URLData.

[Unreleased]: https://github.com/UsmanTariq2/ZOpenTracker/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/UsmanTariq2/ZOpenTracker/compare/v0.3.2...v0.4.0
[0.3.2]: https://github.com/UsmanTariq2/ZOpenTracker/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/UsmanTariq2/ZOpenTracker/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/UsmanTariq2/ZOpenTracker/releases/tag/v0.3.0
[0.2.0]: https://github.com/UsmanTariq2/ZOpenTracker/compare/88772c3...d9ff63d
[0.1.0]: https://github.com/UsmanTariq2/ZOpenTracker/tree/88772c3
