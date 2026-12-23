# Implementation and release guide

Start with [architecture](architecture.md) for ownership and concurrency,
[embedding](embedding.md) for the in-process contract, and the
[management API](web-api.md) for browser and automation behavior. This guide maps
changes to the files and tests they affect. The source baseline is
`d9ff63d9661786f46a31faa0505d6844598d3097`. Dependency research and
archive checks below are dated 14 December 2026.

## Build from a clean source checkout

Use [Zig 0.17.1](https://ziglang.org/download/). Check `zig version` before
reproducing results. The compiler is both the Zig toolchain and the C
compiler for the bundled sources. Run these from the project root.

```sh
zig version
zig build check --summary all
zig build example-embedded
zig test src/embedded.zig
zig build debug
zig build release-small
zig build release-fast
```

The default install goes to `zig-out/bin/`. Named builds go to
`zig-out/debug/<os>-<arch>/bin/` or
`zig-out/release/<profile>/<os>-<arch>/bin/`. Every standalone profile
includes the private tracker, TLS, the libmdbx store, management and browser assets.
Check `zig build --help` for target-specific steps. Use
`ZIG_GLOBAL_CACHE_DIR` for a writable compiler cache when needed.
The sample uses the default CPU target. Keep distribution builds portable.
Measure CPU-specific builds separately on the intended hardware.

A normal build uses the checked-in web assets. To change the frontend,
install [Bun 1.5.0](https://github.com/oven-sh/bun/releases/tag/bun-v1.5.0)
and [Node.js 26.15.1 LTS](https://nodejs.org/en/blog/release/v26.15.1) for the client tests. Then run

```sh
(cd webui && bun install --frozen-lockfile --ignore-scripts && bun run test && bun run build)
zig build
zig build integration -Dtest-filter=WebUI
```

The manifest pins Preact for the browser and TypeScript for checking.
`webui/bun.lock` fixes transitive versions. Use the frontend guide for
asset ownership and browser checks. Rebuild the Zig binary after any
embedded asset changes. The server has no runtime Bun dependency.

## Implementation sequence

1. **Establish the compiler baseline.** Keep `build.zig.zon`, CI, scripts and
   the developer guide on one compiler. The earlier development build used
   different optimization tags and standard library names. Use the 0.17.1
   build modes `debug`, `safe`, `fast` and `small`. In
   `src/management/client.zig` keep bracketed IPv6 endpoint parsing separate
   from DNS hostname validation.
2. **Update each C dependency as a unit.** Verify archives before extraction,
   compare upstream source lists, then update `vendor/`, `build.zig` and
   [notices](../THIRD_PARTY_NOTICES.md) together. Rebuild the test binary,
   service and probes. Run storage tests after libmdbx and TLS tests after
   Mbed TLS to isolate regressions. Keep application-specific changes in
   the shims and configuration headers outside vendor sources.
3. **Keep the shared data plane independent.** Implement request types in
   `src/types.zig`, codecs in `src/protocol/`, and session mutation,
   sampling, quota checks and expiry in `src/core/`. Update
   `src/embedded.zig` and `src/server.zig` when request fields or wire
   semantics change. Exercise both with the same public, private, denied,
   IPv4-mapped and IPv6 cases. Reject invalid input before mutating peer
   state. Test session identity, scope filtering and completion transitions
   alongside throughput changes.
4. **Integrate service-only behavior.** Wire validated configuration through
   `src/config.zig` and `src/main.zig`. Keep listener setup and OS-specific
   calls in `src/runtime/`. Use immutable policy views and bounded
   accounting observations on the announce path. Put SQL work in
   `src/storage/`, `src/management/` or the accounting writer. Test queue
   saturation, restart, failed reload and shutdown with active workers.
5. **Expose one management contract.** Extend the authenticated dispatcher
   and `src/management/service.zig` before adding browser controls. Test
   authorization, input limits, audit, retry behavior, page boundaries and
   redaction. Update the web client, [API tests](../tests/integration/management.zig) and [route guide](web-api.md)
   together. Keep management traffic on management listeners.
6. **Qualify and package.** Run the matrix below, compare performance against
   a matched baseline, then verify a fresh checkout without populated
   caches. Record compiler and dependency versions, source revision,
   target, optimization mode, artifact digest and test results with the
   release. A build alone does not qualify an operating system.

### Where the two APIs diverge

| Concern | Embedded host | Standalone service |
| --- | --- | --- |
| Entry point | `zopentracker-core` or `zopentracker.embedded` | `src/main.zig` and `src/server.zig` |
| Time, buffers, lifetime | Host schedules maintenance, owns buffers and joins workers | Service runs bounded workers, sweeps and shutdown |
| Identity | Host validates typed identities or supplies the channel-specific resolver | Published control snapshot and policy checks |
| Persistence | Host handles observations and durability | libmdbx control store and accounting writer |
| Administration | Host decides whether to expose administrative actions | Same-origin web console and automation share the authenticated API |

Test `examples/embedded.zig` from a separate host project as described in
[embedding](embedding.md). A core-only build must keep working without
linking C, opening listeners, creating files for tracker state or installing
process-wide signal handlers. Avoid passing untrusted client-supplied
principals directly into the typed API.

## Dependency upgrade record

The earlier checkout contained SQLite 3.53.4 (later 3.55.0, since replaced by
libmdbx; see [Storage](storage.md)) and Mbed TLS 4.1.1 with
TF-PSA-Crypto 1.1.1. Its notices incorrectly described TLS as pending.
The selected stable releases and verified source archives are listed here.
These hashes describe the original compressed archives, before extraction.

| Source | Verification |
| --- | --- |
| [libmdbx 0.14.4 tag archive](https://github.com/Mithril-mine/libmdbx/archive/refs/tags/v0.14.4.tar.gz) | SHA-256 `fb53f23ae6d9ed219b09792b1687b2f48598b95cfd12afb437d9d5e953052c21` |
| [Mbed TLS 4.3.0 release archive](https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-4.3.0/mbedtls-4.3.0.tar.bz2) | SHA-256 `1c87cba094cb40f097ebe0eba440a74939b71dab4e1d0d566bc90749ff381d18` |

Match libmdbx against the primary repository and signed tag as described in
[Storage](storage.md#supply-chain).
Match Mbed TLS against the [release record](https://github.com/Mbed-TLS/mbedtls/releases/tag/mbedtls-4.3.0)
and [checksum file](https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-4.3.0/mbedtls-4.3.0-sha256sum.txt).
The official tarball includes generated files and
[TF-PSA-Crypto 1.3.0](https://github.com/Mbed-TLS/TF-PSA-Crypto/releases/tag/tf-psa-crypto-1.3.0).
GitHub's autogenerated snapshots lack required content. Use the bundled
pair. The 4.3.0 update takes the current feature line with upstream fixes.
The [4.1 LTS branch](https://github.com/Mbed-TLS/mbedtls/blob/mbedtls-4.3.0/BRANCHES.md)
has a different maintenance policy. Recheck advisories and current stable
releases before each refresh.

To check the exact shipped sources, save both archives in a scratch
directory and run the [offline verifier](../tools/verify_vendor.zig).
It checks the archive digests before processing files, then
compares every selected file byte for byte and rejects extra files.

```sh
zig build verify-vendor -- "$ARCHIVES"
```

To refresh, update the version and digest constants using the release
records above. With both destination directories absent in a clean
working copy, run `zig build verify-vendor -- "$ARCHIVES" --install`.
It refuses to overwrite existing source directories. Verify again without
`--install` after reviewing the diff. Keep the upstream license texts
and per-file notices in the package, and update the paths of the license
files in `.github/scripts/package.sh` and THIRD_PARTY_NOTICES.md. Remove
superseded directories after the new version passes qualification.

[`licenses/`](../licenses) holds the license texts that are not in a vendored
directory: Preact, Zig, and the musl, glibc and mingw-w64 code that Zig links
into the programs. When Zig or Preact is updated, compare them with the new version's
files. The three `NOTICES.txt` files collect the license comments of the C
and assembly sources in Zig's `lib/libc/musl`, `lib/libc/glibc` and
`lib/libc/mingw`. Packaging stops until
they name the Zig version in `build.zig.zon`.

The libmdbx subset is the amalgamated `mdbx.c`, its two headers and the
license, notice, copyright and version files.
The TLS subset includes both upstream license files and C and header
files for the library, includes, PSA core, drivers and support code. The
PSA dispatch headers reference the PQCP interface headers even when the
driver is disabled. Those headers are included. The optional ML-DSA
implementation, upstream examples, framework, tests and tools stay outside
the build. The `build.zig` source list selects the actual linked units.
Keep original vendor bytes across operating systems via `.gitattributes`.

Inspect archive paths and license files before importing. Keep the libmdbx
header and implementation from one release, with identical translation and
compilation defines. Check both custom configuration headers
under `src/tls/` against new upstream defaults. The 1.3.0 archive drops
`drivers/builtin/src/ecp_curves_new.c`. Reconcile the explicit list against
upstream instead of carrying that source forward. Retain the stream-server
TLS 1.2 and 1.3 profile, certificate tooling and the independent Zig client
probe. Verify that every compiled file is present after a clean checkout,
including generated headers that upstream ignore rules can hide.

### TLS worker synchronization

The standalone process runs multiple handshakes at once. Worker-local TLS
sessions still share process-wide PSA key storage. The earlier build left
that library's optional synchronization disabled. The
[upstream threading guidance](https://mbed-tls.readthedocs.io/en/latest/kb/development/thread-safety-and-multi-threading/)
and the bundled `psa/crypto_config.h` require a threading backend for
concurrent PSA use. The project now sets `MBEDTLS_THREADING_C` and
`MBEDTLS_THREADING_PTHREAD` in
[the PSA user configuration](../src/tls/zopentracker_psa_crypto_user_config.h).
The C shim rejects builds missing either macro. Linux uses POSIX threads.
The Zig Windows GNU target supplies Winpthreads. A different Windows
toolchain needs a compatible pthread implementation or a separate supported
threading backend. This change leaves the C-free embedding module untouched.

These mutexes protect library internals. Continue to use a separate TLS
session for each connection, hold a reference to the shared configuration
through the session and publish replacements under the service's TLS gate.
Do not share a mutable session between workers. A successful concurrent
test exercises the configuration without proving the absence of races.

### CI pins and qualification

Use full commit IDs in `.github/workflows/ci.yml` with a release comment.
These IDs resolve the upstream tags at review time. Recheck both the tag
and its action manifest when updating. Give checkout read-only repository
permissions and disable persisted credentials for build-only jobs.

| Action | Resolved commit |
| --- | --- |
| [actions/checkout v7.0.1](https://github.com/actions/checkout/releases/tag/v7.0.1) | `3d3c42e5aac5ba805825da76410c181273ba90b1` |
| [actions/cache v6.1.0](https://github.com/actions/cache/releases/tag/v6.1.0) | `55cc8345863c7cc4c66a329aec7e433d2d1c52a9` |
| [actions/upload-artifact v7.0.2](https://github.com/actions/upload-artifact/releases/tag/v7.0.2) | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` |
| [actions/setup-node v7.2.0](https://github.com/actions/setup-node/releases/tag/v7.2.0) | `8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce` |
| [oven-sh/setup-bun v2.2.0](https://github.com/oven-sh/setup-bun/releases/tag/v2.2.0) | `0c5077e51419868618aeaa5fe8019c62421857d6` |

Zig is installed by the repository's own `.github/actions/setup-zig`, which
pins the version and the SHA-256 of each archive ([Zig setup](ci.md#zig-setup)).

Run live suites serially on an isolated host with IPv6 loopback and free
test ports. Use temporary fixture data and certificates throughout. The
HTTP/3 suite requires OpenSSL and curl with HTTP/3. For browser testing, set
`ZOT_BROWSER` to a Chromium executable and use a Node runtime capable of
running the TypeScript test with the installed Playwright Core package.

```sh
zig build check --summary all
zig build example-embedded
zig build integration -Doptimize=safe
zig build integration-tls -Doptimize=safe
zig build integration-http3 -Doptimize=safe
zig build storage-fault -Doptimize=safe
zig build overload -Doptimize=safe
zig build webui-e2e
zig build -Dtarget=x86_64-windows -Doptimize=safe --prefix zig-out-windows
zig build -Dtarget=aarch64-linux -Doptimize=safe --prefix zig-out-arm64
```

The [testing guide](testing.md) describes each suite and its requirements.
The integration step includes remote management. The TLS step runs two
minimum-version configurations. Fault tests intentionally interrupt test
processes. Overload tests check bounded operation and recovery. Cross builds
use separate output directories so later native tests still use the host
executable. Run the same steps on native Windows. Run them on native Linux ARM64 before
claiming equivalent runtime coverage. For reproducibility, rebuild the UI
from the frozen lockfile and compare `src/admin/app.bundle` to the checked-in
artifact. Track hosted CI separately from local verification.

Use [core review](core-review.md) for workload definitions. Record worker
count, shard count, churn, peer distribution, CPU, RSS, p50/p99 latency,
timeouts and dropped requests. Verify accounting totals and shutdown under
load. Compare socket throughput separately from store microbenchmarks.

## Data compatibility, rehearsal and rollback

The tracker accepts configuration version 2 and store format 2 (libmdbx).
At start it converts format 1 into a new file (`src/storage/upgrade.zig`) and keeps
the old one. A newer format stops startup; see
[Storage](storage.md#format-versions-and-migration). Databases from the
SQLite builds cannot be imported before 1.0: re-initialise the data directory
and recreate state through the management API. Version 1 configuration
requires separate conversion.

1. Record the previous executable, config, worker settings and baseline
   health. Quiesce writes and drain accounting before the final backup.
   Use the matching old binary to back up and verify the database. Keep a
   separate protected copy of the config, accounting history key, TLS
   material and any external UDP secret. The database backup omits them.
2. Use a fresh directory with a verified backup named `zopentracker.db`.
   The harness database commands target that filename under `--data-dir`.
   Check custom paths explicitly. Use `backup create` rather than copying
   an open database file. It takes a consistent, compacted libmdbx copy
   (`mdbx_env_copy`) and verifies it.
3. For rehearsal, redirect all absolute database and secret paths to
   isolated fixtures, use loopback and nonconflicting ports, and check
   relative paths against the configuration directory. Never point tests
   at an existing deployment. For an older supported schema only, run the
   harness `database migrate` on the rehearsal copy first. Recheck integrity,
   configuration, management login, representative public and private
   announces, accounting, TLS, restart and backup restoration.
4. Switch the executable only after the rehearsal passes. Keep the old
   configuration available. The optional `udp.receive_batch_size` defaults
   to 0 (automatic). Linux supports 1 through 16. Other hosts require 0 or 1.
   UDP connection IDs issued before the upgrade are rejected once, and
   clients reconnect. Older
   executables can reject new fields, and older list clients must learn to
   follow `next_cursor` to see all resources.
5. On failure, stop the candidate and preserve its state separately.
   Reconcile any writes since the backup before restoring. Restore the old
   executable, matching configuration, protected keys and verified snapshot
   into a clean directory without a stale `zopentracker.db-lck` file. Validate
   with the original binary before reopening traffic. A snapshot restore
   discards later changes unless separately reconciled. Peers repopulate
   through normal announces.

The commands `check` and `backup` work on `tracker-data/` in the current
directory. For rehearsal elsewhere use the matching fixture harness built by
`zig build install-test-driver` (`zopentracker-test-driver`), which links the
same storage and configuration code. `$SNAPSHOT` must identify a new file
outside the active data directory.

```sh
"$OLD_HARNESS" backup create --data-dir "$SOURCE" --out "$SNAPSHOT"
"$OLD_HARNESS" backup verify "$SNAPSHOT"
"$NEW_HARNESS" database check --data-dir "$REHEARSAL"
"$NEW_HARNESS" check-config --config "$REHEARSAL/zopentracker.json"
```

## Local qualification on 14 December 2026

This record covers the updated working tree on Linux x86-64 with Zig
0.17.1. The core optimization and final web bundle were present during
the final run. The checks used disposable test data. No deployed instance
or production database was upgraded. It is a record of that day: it does not
cover later changes, and the artifacts listed below are no longer kept.
[Testing](testing.md#what-has-and-has-not-been-run) has the current state.

| Check | Observed result |
| --- | --- |
| `zig build check example-embedded` | All 24 steps passed, including 202 unit and property tests, formatting, tooling compilation and a one-seed scrape from the example |
| `zig test src/embedded.zig` | All 81 tests passed without linking the C dependencies. These tests overlap with the full suite |
| `zig build bench-sparse-family` | All six population and response-mode checks completed with peer count assertions enabled |
| Clean source snapshot | Built and ran the example and built the service using files eligible for source control, without the original local build cache or frontend dependency tree. All 311 vendor files matched the pinned archives |
| Linux safe-mode integration | Passed six waves of four simultaneous client exchanges at each TLS minimum (1.2 and 1.3), storage interruption recovery, schema 11 backup verification, dual-stack and IPv6-only sockets, lifecycle, remote management, overload and recovery |
| Web client and API | Frozen Bun 1.4.5 install, eight client tests, strict TypeScript check, reproducible bundle, headless Brave workflow, listener isolation and all 14 list resources passed. Local Node was 26.8.2 |
| Cross builds | Linked safe-mode Windows x86-64 PE and Linux ARM64 ELF binaries. Verified the complete HTML, CSS and JavaScript bytes in both and in the native executable |

The production bundle SHA-256 was
`2e9300dc2670e9600d16c390c06bb49bffbb95dd0c3bc6e2b452653adfb1297d`.
The local checks did not exercise hosted GitHub Actions, native Windows
or ARM64 execution, or optional Transmission interoperability. No claim
about sustained production throughput follows from these gates.

### Local safe-mode artifacts

These paths are relative to the checkout. They are ignored build outputs.
The binaries below include the pthread-enabled TLS backend and the final
browser bundle. The Windows import table contained no separate pthread DLL.

| Target | Artifact | SHA-256 |
| --- | --- | --- |
| Linux x86-64 native | `zig-out-safe/bin/zopentracker` | `cad9404734897f458c09a67027def313c92aa4f61aced19a256eaf3785d1733f` |
| Windows x86-64 | `zig-out-x86_64-windows/bin/zopentracker.exe` | `82b6d072fbd1dcc08038206704f0f4d9cacdf332924b7b31607c4a80fd90a4a5` |
| Linux ARM64 | `zig-out-aarch64-linux/bin/zopentracker` | `2e20135b0d65b985b0b20238d080c9575a98167403ab5958eb7ab6e5ce27e4d2` |
