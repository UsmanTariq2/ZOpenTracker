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

The next release is 0.3.0. It contains breaking changes (storage engine,
removed CLI), so existing 0.2 deployments must re-initialise their data
directory.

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
  SHA-256 checksums and build provenance. CI has run on GitHub since
  2026-12-15; see the [Actions page](https://github.com/UsmanTariq2/ZOpenTracker/actions)
  for results.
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

[Unreleased]: https://github.com/UsmanTariq2/ZOpenTracker/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/UsmanTariq2/ZOpenTracker/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/UsmanTariq2/ZOpenTracker/releases/tag/v0.1.0
