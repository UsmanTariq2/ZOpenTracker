# Testing

All live tests are Zig programs run by `zig build`. They start real tracker
processes in a temporary directory, talk to them over loopback and stop them
again. The shared client, process and certificate code is
[`tests/integration/harness.zig`](../tests/integration/harness.zig).

## Running the suites

| Step | Covers | Needs |
| --- | --- | --- |
| `zig build test` | Unit tests, including the harness, bench and vendor-verifier parsers | |
| `zig build check` | Format, unit tests, and compilation of every artifact and live suite. Does not run the live suites | |
| `zig build integration` | Listeners, management API, private tracking and accounting, remote management, WebUI, zero-argument start, the [commands](administrator-guide.md#12-backups-migration-and-recovery) and [local networks](local-networks.md#what-was-tested) | Free port 6969 for the WebUI test. Linux `unshare` and `ip` for the local network test, which runs in its own network namespaces; `unshare` also for the full-disk, network drive (with `fuse-overlayfs`), root and PID namespace tests; `strace` for the tests of failed system calls |
| `zig build integration-tls` | TLS floors, ALPN, saturation, certificate reload | `openssl` for the pinned-version requests (those checks are omitted without it) |
| `zig build integration-http3` | HTTP/3, Alt-Svc, post-quantum groups, fallback | `openssl` 3.5+, `curl` with HTTP3, a build with `http3` |
| `zig build storage-fault` | Interrupted migration and write, backup | |
| `zig build overload` | Slow clients, UDP flood, RSS bounds, soak, bounded shutdown | Linux or Windows |
| `zig build webui-e2e` | The WebUI flow plus `webui/browser.test.ts` in a real browser | `ZOT_BROWSER`, `node`, `webui/node_modules`, free port 6969 |
| `zig build interop-transmission` | Real Transmission HTTP and UDP announces | `transmission-create`, `transmission-cli` |
| `zig build verify-vendor -- ARCHIVE_DIR` | `vendor/` against the pinned upstream archives | The archives, downloaded beforehand |

```sh
zig build check test --summary all
zig build integration integration-tls integration-http3 storage-fault --summary all
zig build overload --summary all
ZOT_BROWSER=/path/to/chromium zig build webui-e2e --summary all
```

A missing external tool makes the test **skip** and print the reason. A skip
is not a pass: read the `--summary all` totals. The live suites need a
target this host can run: the same OS and CPU architecture. An explicit
`-Dtarget` such as `x86_64-linux-musl` on x86_64 Linux is fine. For other
targets, `zig build check -Dtarget=...` compiles them.

Run one suite at a time on a machine without other load. The overload and soak
tests measure memory and time.

### Where tests put their files

On Linux, unit tests and live suites keep their files in memory: in `$TMPDIR`, `/tmp` or
`/dev/shm`, the first that is a tmpfs with 1 GiB free. libmdbx syncs every commit, and
on btrfs one run of the unit tests turned 0.2 GB of data into 5 GB of writes. Without
such a folder, and on other systems, unit tests use `.zig-cache/tmp` and the live suites
the usual temporary folder.

`ZOT_TEST_DIR` decides otherwise: the path of an existing folder, or `drive` for the folders
used without memory. GitHub sets `drive`, so that everything also runs on a real file
system. `zig build` does not repeat unit tests that passed only because this
setting changed, so run the program itself:

```sh
zig build install-tests
ZOT_TEST_DIR=drive zig-out/bin/zopentracker-tests
ZOT_TEST_DIR=drive zig build integration storage-fault
```

The build itself writes to `.zig-cache`. `--cache-dir` and `--prefix` put that in memory
too. `bench-accounting` measures the drive, so it always writes to `.zig-cache`.

### One test

`-Dtest-filter` selects tests by name. The private tracking, accounting and
writer-fault test runs alone with

```sh
zig build integration -Dtest-filter="private tracking" --summary all
```

### UDP backends

Choose the tracker's UDP path for every process the harness starts with
`--config`:

```sh
zig build integration -Dudp-io-backend=uring       # auto, uring, mmsg, blocking
zig build integration -Dudp-socket-mode=reuseport  # auto, shared, reuseport
```

`ZOT_UDP_IO_BACKEND` and `ZOT_UDP_SOCKET_MODE` override the options without a
rebuild. The WebUI test starts the tracker without arguments, so the choice
does not reach it.

### Waiting with poll

Linux waits for connections with epoll, other systems with poll. The tests for
slow clients, attacks from many addresses and the TLS 1.2 floor also start a
tracker built with poll. `-Dpoll` uses it for everything:

```sh
zig build test integration integration-tls -Dpoll --summary all
```

### Failures

A failing test prints the output of each process it started.
`ZOT_KEEP_TEST_ROOT=1` also keeps the temporary directory.

## Conversion checklist

The live tests used to be Python (Linux) and PowerShell (Windows) scripts.
Each case and where it lives now:

### `tests/posix_integration.py`, `tests/windows_integration.ps1` → `network.zig`

- [x] IPv4 and IPv6 HTTP announces with the right compact stride, over one
      dual-stack socket: *dual-stack HTTP, UDP, burst ...*
- [x] UDP connect, BEP 41 announce and plain announce per family: same test
- [x] Interleaved UDP burst with an oversized frame: same test
- [x] `/metrics` and `/healthz` are not published: same test
- [x] IPv6-only listeners refuse IPv4 over TCP and UDP: *IPv6-only listener ...*
- [x] SIGTERM and API shutdown within the deadline, restart on the same ports:
      *graceful stop and restart ...*
- [x] An occupied admin port fails startup and releases every listener:
      *partial startup failure ...*
- [x] A version 1 configuration is refused: *obsolete v1 configuration ...*

### New in Zig: `refusals.zig`

- [x] Imported 32-character passkeys work in both URL forms over HTTP and UDP,
      are taken over once, and appear in no answer, log or audit entry:
      *imported 32-character passkeys work in both URL forms and appear nowhere*
- [x] A wrong, revoked or expired passkey and a disabled user get the same bytes
      whether the torrent exists or not, over HTTP and UDP; a valid passkey gets
      the reason; every refusal is counted once: *only a user learns why a
      request was refused*

### `tests/management_operations.py`, `tests/management_api.py`, `tests/ManagementApi.ps1` → `management.zig`, `harness.zig`

- [x] Administrators, token rotate, issue, revoke; idempotent replay and
      conflict; groups, users, passkeys, limits; torrents, v2 hash
      and soft removal; accounting reads and corrections; bonus, ratio and
      hit-and-run; client rules and bans; reload, audit, shutdown:
      *management API operations*
- [x] The two API client libraries: `Api` in `harness.zig`

### `tests/windows_management_torrent_integration.ps1` → `policy.zig`

Runs on every platform now, as *private tracking, accounting, fault recovery
and client policy*.

- [x] Equal administrators, secret-free listings and audit, plaintext TLS status
- [x] HTTP and UDP passkey separation, rotation, revocation and expiry
- [x] Durable accounting, multipliers, snatches and checkpoint metrics
- [x] A held store writer degrades accounting, refuses new private peers,
      accepts `stopped`, and loses nothing after recovery
- [x] Corrections, obligations, bonus and reconciliation
- [x] A forced kill loses only the uncommitted update; the next cumulative
      announce recovers it
- [x] Ratio restriction and automatic clearing; per-user UDP rate limits
- [x] Torrent access, client rules, bans, ban expiry, removal and reactivation
- [x] A deleted group slot is reused

### `tests/posix_remote_management.py`, `tests/windows_remote_management_integration.ps1` → `remote_management.zig`

All in *remote management over TLS*.

- [x] Route isolation, certificate validation, plaintext refusal
- [x] Stalled handshakes do not block local administration
- [x] Connection capacity, rejection counter, held sessions still answered
- [x] Oversized body, capacity and event metrics, idempotent reload
- [x] Equal administrators, revocation, audited source fingerprint
- [x] Principal and source-prefix throttling, remote shutdown

### `tests/posix_tls_integration.py`, `tests/windows_tls_reload_integration.ps1` → `tls.zig`

- [x] TLS 1.2 and 1.3 floors, ALPN, concurrent exchanges, handshake
      saturation, plaintext refusal: *TLS listener with a TLS 1.2 floor* and
      *... 1.3 floor*
- [x] Reload keeps live connections, serves the new certificate, replays
      idempotently and rejects a broken file: *TLS certificate reload*
- [x] Renewed files are used without a request, not before they match, and at
      once on SIGHUP: *renewed TLS certificates are picked up without a
      request*, *SIGHUP checks the certificate files at once*

### `tests/posix_http3.py` → `http3.zig`

All in *HTTP/3 and post-quantum TLS*.

- [x] Announce, scrape and 404 parity; Alt-Svc; peer address from the UDP path
- [x] X25519MLKEM768 on QUIC and TCP, X25519 and TLS 1.2 fallbacks
- [x] Management over HTTP/3, 401 without a token, reload on QUIC and TCP
- [x] Fallback when the UDP port is taken; HTTP/3 disabled

### `tests/posix_storage_fault.py`, `tests/windows_storage_fault.ps1` → `storage_fault.zig`

- [x] Interrupted migration and write, recovery, backup create and verify:
      *migration and write interruption recovery with backup*

### `tests/posix_overload.py`, `tests/windows_soak.ps1` → `overload.zig`

- [x] Slow headers, UDP flood, live reloads, RSS limit, recovery, slow full
      scrape, shutdown under load: *overload: slow clients ...*
- [x] Fill and renewals plateau with exact populations: *soak: ...*

### `tests/web_ui.py` → `webui_flow.zig`

- [x] Stale command and incomplete directory refusal, zero-argument start,
      private file modes, asset headers, listener isolation, API reads,
      idempotency, paging and secrecy: *embedded WebUI and zero-argument
      bootstrap* in `integration`
- [x] The Playwright run: *WebUI in a real browser* in `webui-e2e`

### `tests/transmission_interop.py` → `transmission.zig`

- [x] HTTP and UDP announces from real clients, two swarms, clean shutdown:
      *Transmission HTTP and UDP announces*

### Wrappers, benchmarks and tools

| Old file | Replacement |
| --- | --- |
| `tests/run_linux_source_check.sh` | `zig build check` |
| `tests/run_linux_test_artifact.sh` | `zig build test` |
| `bench/compare_udp.py` | `zig build bench-compare-udp -- --c PATH` |
| `bench/compare_http.py` | `zig build bench-compare-http -- --c PATH` |
| `bench/private_accounting_udp.py` | `zig build bench-private-accounting` |
| `bench/remote_management.py` | `zig build bench-remote-management` |
| `bench/udp_batch.py` | `zig build bench-udp-batch` |
| `bench/udp_scaling.sh` | `zig build bench-udp-scaling` |
| `tools/verify_vendor.py` | `zig build verify-vendor -- ARCHIVE_DIR` |

## Differences from the scripts

- **TLS client.** Zig's TLS client offers 1.2 and 1.3 together and has no ALPN.
  Floors and ALPN are checked with a hand-built ClientHello, and `openssl
  s_client` repeats the full HTTP request at each pinned version when it is
  installed. The TLS 1.2 half of the concurrent wave also uses `openssl`;
  without it those clients stop after ServerHello.
- **Passkey expiry** waits 2100 ms, not 1200 ms. Expiry has one-second
  resolution, so the shorter wait raced it.
- **Slow full scrape** shrinks the client's receive buffer after connecting,
  not before.
- **HTTP/3 peer address** is checked on Linux hosts with a non-loopback IPv4
  address. The test prints whether it ran.
- **RSS limits** apply on Linux and Windows. The overload tests skip elsewhere.
- **Private accounting benchmark** defaults to window 1 and a queue of 65536.
  With the old defaults (64 and 4096) the tracker now admits announces faster
  than they can be committed, the queue fills and the run fails, in the old
  script too.

## What has and has not been run

Run on Linux x86_64 (Fedora 45) on 2026-12-15: every suite above except
`interop-transmission`, and `webui-e2e` with Brave as the browser.

Not covered by that run:

- **Other platforms.** Windows, aarch64 and riscv64 are left to [CI](ci.md).
  The same tests pass on Linux x86_64, which says nothing about Windows
  sockets, processes or file modes.
- **`interop-transmission`.** Transmission was not installed.
- **`bench-compare-udp` and `bench-compare-http`** against the real C
  opentracker and `wrk`. Only the program flow and the output parser were
  checked, with stand-ins, so there are no comparison results from them.

`verify-vendor` passed against the genuine upstream archives on 2026-12-15:
libmdbx 7 files, Mbed TLS 308 and nghttp3 67, all matching their pinned
SHA-256 digests. Archives repacked from `vendor/` are refused with
"unexpected archive digest".

## Product bugs the policy test caught

Both are fixed in the tracker. The test has no wait or retry for either, so it
fails if one returns.

- **`/status` stalled while the store writer was held.** The maintenance loop
  kept the management gate while it waited for the libmdbx writer without a
  time limit. Accounting could also show `healthy` just as the lock was
  released. That was correct: the batch had committed.
- **A killed io_uring tracker could not restart on its port.** The kernel
  frees a dead ring, and the socket it holds, a little after the process exits.
  The tracker now retries the UDP bind for up to 250 ms. See
  [UDP architecture](udp-architecture.md). With the `uring` backend the test
  failed in 2 of 6 runs before the fix and in 0 of 10 after it.
