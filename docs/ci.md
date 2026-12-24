# Continuous integration

Three GitHub Actions workflows build and test ZOpenTracker. `ci.yml` has run
on GitHub since 2026-12-15; the [Actions page](https://github.com/UsmanTariq2/ZOpenTracker/actions)
has the current results, and [Results so far](#results-so-far) records the
first ones. This page describes what the workflows do.

| Workflow | Trigger | Purpose | Wall time (estimate) |
| --- | --- | --- | --- |
| [`ci.yml`](../.github/workflows/ci.yml) | Pull requests, pushes to `main`, manual | Lint, native tests on Linux and Windows, cross builds of the release matrix | ~15 min |
| [`nightly.yml`](../.github/workflows/nightly.yml) | Manual, once before each release | "Before a release": Windows on Arm, riscv64 unit tests under QEMU, macOS compile canary, kernel 7.3 VM, Transmission interop, benchmarks | ~45 min |
| [`release.yml`](../.github/workflows/release.yml) | Tag `vX.Y.Z` or `vX.Y.Z-rc.N` | Verify the tag, build and package every artifact, checksums, provenance, GitHub release | ~25 min |

[Releasing](releasing.md) covers versioning and the release procedure.

## Downloading the builds of a run

Every `ci.yml` run, pull requests included, uploads its builds. Open the run
on the Actions page, choose **Summary** and scroll to **Artifacts**. GitHub
requires you to be signed in to download them, and deletes them after 14 days.

Each entry is one archive with the layout of a release archive, named
`zopentracker-<version>-<target>-<variant>.tar.gz` (`.zip` for Windows), for
example `zopentracker-0.3.0-dev.38+g5669e3c50d25-x86_64-linux-gnu-standard.tar.gz`.
The version is the one the program reports, so the part after `g` is the
commit. In a pull request that is GitHub's temporary merge commit, not the
branch's own. [Variants](#variants) lists what the variants contain.

| Target | Variants |
| --- | --- |
| `x86_64-linux-gnu` | `standard` (OpenSSL 4, HTTP/3), `embedded` |
| `aarch64-linux-gnu` | `standard` (OpenSSL 4, HTTP/3), `embedded` |
| `x86_64-linux-musl` | `standard`, `minimal` |
| `aarch64-linux-musl` | `standard`, `minimal` |
| `riscv64-linux-musl` | `standard`, `minimal` |
| `riscv64-linux-gnu` | `embedded` |
| `x86_64-windows-gnu` | `standard`, `minimal`, `embedded` |
| `aarch64-windows-gnu` | `standard`, `minimal`, `embedded` |

The archives are uploaded before the job's tests, so a build can be there
although the run failed. They are development builds: not attested, and for a
pull request they contain its unreviewed code. Use a
[release](releasing.md) for anything else.

## Platform requirements

The project supports current platforms only. These are the minimums
behind the CI choices; [README](../README.md#platform-requirements) has
the user-facing summary.

| Component | Requirement | Notes |
| --- | --- | --- |
| Zig | 0.17.1, exactly | Pinned with its checksums in [`setup-zig/install.sh`](../.github/actions/setup-zig/install.sh) and in build.zig.zon `minimum_zig_version` |
| Linux kernel | 7.3+ recommended (the target), not a hard minimum | UDP defaults to `recvmmsg`/`sendmmsg`. The opt-in io_uring backend probes features, not the kernel version, and refuses to start when io_uring is missing or blocked (seccomp in Docker/Kubernetes, `kernel.io_uring_disabled`). 6.x kernels are expected to work, but are untested and not the support target. Releases target x86_64, aarch64, riscv64 |
| OpenSSL (native Linux `standard`) | 4.0 | Server-side QUIC for HTTP/3 and the X25519MLKEM768 hybrid group. `hasQuicTls` in build.zig requires `pkg-config --atleast-version=4.0.0 openssl` |
| glibc (native Linux `standard`) | 2.38 | Highest symbol version the binary imports; in practice any distribution with OpenSSL 4. On Fedora arm64 Zig does not find the system glibc and links as for 2.31, so build.zig lets system OpenSSL's newer glibc symbols resolve at run time |
| Mbed TLS | 4.3.0, vendored | Static builds; classical key exchange only |
| Windows | Windows 11 24H2 / Server 2025 | x86_64 and aarch64 (`windows-2025`, `windows-11-arm` runners) |
| macOS | Not supported | Compile-only canary before a release |
| FreeBSD | Not supported | Does not build: libmdbx needs BSD types Zig's FreeBSD libc headers hide |
| 32-bit targets (x86, x32, armv7, x86 Windows, any other) | Not supported | Only 64-bit targets: x86_64, aarch64, riscv64. See "32-bit targets" below |
| WebUI toolchain | Bun 1.5.0, Node 26.15.1 | Only to rebuild `src/admin/app.bundle` |

### What GitHub-hosted runners provide

| Runner | OS image | Kernel | OpenSSL | Consequence |
| --- | --- | --- | --- | --- |
| `ubuntu-26.04` | Ubuntu 26.04 | 7.0 | 3.5 | Below the kernel target and OpenSSL 4 |
| `ubuntu-26.04-arm` | Ubuntu 26.04 (arm64) | 7.0 | 3.5 | Below the kernel target and OpenSSL 4 |
| `windows-2025`, `windows-11-arm` | Windows Server 2025, Windows 11 | | | Meets the Windows minimum |

Ubuntu 26.04 has been [generally available](https://github.com/actions/runner-images/issues/14747)
on GitHub since 2026-09-17, for x64 and Arm64. `.github/actionlint.yaml`
declares its two labels because actionlint 1.7.12 does not know them yet.

The kernel and OpenSSL columns are from the published runner images and
Ubuntu release contents, not measured by this project; every Linux job runs
[`platform-report.sh`](../.github/scripts/platform-report.sh), which writes
the actual kernel, io_uring sysctl and OpenSSL version to the job summary
and emits a notice when the kernel is older than the 7.3 target.

How CI deals with the gaps:

- **OpenSSL 4**: the native `standard` jobs run in a
  `registry.fedoraproject.org/fedora:45` container, which ships OpenSSL 4.0
  and a curl with HTTP/3, on both the x86_64 and the arm64 runner. The
  container gets `--security-opt seccomp=unconfined` because Docker's
  default seccomp profile blocks `io_uring_setup`, `io_uring_enter` and
  `io_uring_register`. Pin the image by digest when updating it.
- **Kernel 7.3 target**: a container shares the runner's kernel, so it
  does not help here. The suites use the default `recvmmsg` backend, so they
  should run on the hosted runners' 7.0 kernels; only tests that
  specifically exercise io_uring features probe for them at run time and
  skip with a notice when they are absent (`platform-report.sh` reports the
  kernel and io_uring state in the summary). The `kernel-vm` job of `nightly.yml` covers the target kernel: it runs
  the unit and integration tests in a KVM guest that boots a pinned
  Linux >= 7.3 kernel with the runner's userland
  through virtme-ng. It is enabled by setting two repository variables:
  `KERNEL_IMAGE_URL` (a bzImage, for example from a Fedora 45
  `kernel-core` package or a kernel.org build) and `KERNEL_IMAGE_SHA256`.
  Without them the job is skipped. This is the recommended route: hosted
  Linux runners expose `/dev/kvm`, the guest boots in seconds, and unlike
  a self-hosted runner it is safe for a public repository's pull
  requests. A self-hosted Fedora runner is the alternative if the UDP
  performance work needs real NICs or stable timing.

## Variants

[`build-variant.sh`](../.github/scripts/build-variant.sh) is the single
definition of the variant flags; `ci.yml`, `nightly.yml`, release and local builds
all call it.

| Variant | Flags | Artifact |
| --- | --- | --- |
| `standard` on native Linux | `-Doptimize=safe -Dprofile=standalone -Dwebui=true -Dtls12=true -Dtls-backend=openssl -Dhttp3=true` | `bin/zopentracker`, dynamically linked to glibc and OpenSSL 4 |
| `standard` elsewhere | `-Doptimize=safe -Dprofile=standalone -Dwebui=true -Dtls12=true -Dtls-backend=mbedtls -Dhttp3=false` | static `bin/zopentracker[.exe]` |
| `minimal` | `-Doptimize=small -Dprofile=standalone -Dwebui=false -Dtls12=false -Dtls-backend=mbedtls -Dhttp3=false` | static headless `bin/zopentracker[.exe]`, TLS 1.3 only |
| `embedded` | `-Doptimize=safe -Dprofile=embedded -Dtls12=true -Dtls-backend=mbedtls -Dhttp3=false` | `lib/libzopentracker.a` (`zopentracker.lib` on Windows) and `include/zopentracker.h` |

Choices:

- **Baseline CPU.** Native builds pass `-Dcpu=baseline`. Without it Zig uses
  every feature of the build machine, and a build from an AVX-512 runner
  would crash on an older CPU. Cross builds use the baseline anyway. If you
  build for your own machine only, plain `zig build` keeps the native CPU.
- **ReleaseSafe for `standard` and `embedded`.** The tracker parses
  untrusted network input; keeping bounds and overflow checks in the
  shipped service is worth its cost. `minimal` is for small devices and
  uses ReleaseSmall. The `release-fast` and `release-small` build steps
  remain for users who build their own.
- **`minimal` drops TLS 1.2** (`-Dtls12=false`, about 15 KB) and the
  WebUI (about 31 KB); the management API stays.
- **`embedded` uses Mbed TLS** so the archive is self-contained.
  Linux embedded archives are built for `-gnu` because host applications
  link glibc; `minimal` uses musl for fully static binaries.
- **No OpenSSL cross builds.** OpenSSL is a system library; cross
  targets would need a target sysroot. riscv64 and Windows therefore ship
  Mbed TLS `standard` builds (no HTTP/3, classical TLS).

## Target matrix

The table is the plan, not a record of results. "Run" means the tests
execute natively; "QEMU" means unit tests under
QEMU user mode; "build" means compile, link, embedded asset scan and size
report only.

| Target | `standard` | `minimal` | `embedded` | Where | Reason |
| --- | --- | --- | --- | --- | --- |
| x86_64 Linux | Run: check, integration, TLS, HTTP/3, storage-fault, overload (Fedora 45, OpenSSL 4) | Build (musl), plus Mbed TLS unit tests, TLS and WebUI e2e on Ubuntu | Build (gnu) | PR | Primary platform |
| aarch64 Linux | Run: check, integration, TLS, HTTP/3, storage-fault (Fedora 45 on `ubuntu-26.04-arm`) | Build (musl) | Build (gnu) | PR | Primary platform, native runner available |
| riscv64 Linux | Build (musl, Mbed TLS) | Build (musl) | Build (gnu) | PR; QEMU unit tests before a release | No hosted runner; libmdbx supports riscv64 (`vendor/libmdbx-0.14.4/mdbx.h` detects it) |
| x86_64 Windows | Run: check, unit tests, integration, TLS, storage-fault (`windows-2025`); build | Build | Build | PR | Supported platform |
| aarch64 Windows | Build in PR; run before a release (`windows-11-arm`) | Build | Build | PR + before a release | Supported; arm runner kept out of PR CI for queue time |
| aarch64 / x86_64 macOS | Build | Build | Build | Before a release | Not supported; cheap canary for POSIX portability |
| Any 32-bit target (x86, x32, armv7, x86 Windows) | n/a | n/a | n/a | | Not supported, see below |
| riscv64 Windows | n/a | n/a | n/a | | Windows has no riscv64 port |
| FreeBSD | n/a | n/a | n/a | | Does not build, see below |

Why PR CI stops there: each extra job costs runner minutes and queue
time on every push. The PR matrix covers every artifact the release
publishes (so a release cannot fail on a target PR CI never built) and
runs tests on each architecture that has a free native runner. The
workflow before a release adds coverage that is slow (QEMU, the VM, Windows on Arm
queue times), noisy (benchmarks) or for unsupported platforms.

### 32-bit targets

Only 64-bit targets are supported: x86_64, aarch64 and riscv64. All
32-bit targets (x86, the x32 ABI, armv7 and other 32-bit Arm, x86
Windows) are unsupported and not built in CI. The reasons, measured
before that decision:

- The service uses `std.atomic.Value(u64)` and `i64` in 67 places, and
  Zig 0.17.1 rejects 64-bit atomics on every 32-bit target ("expected
  32-bit integer type or smaller").
- libmdbx caps a 32-bit map at `MAX_MAPSIZE32` (about 2 GiB on POSIX,
  896 MiB on Windows). `src/storage/mdbx.zig` keeps a 768 MiB
  `size_upper` branch for 32-bit as a harmless guard.
- The `u64` to `usize` shard-index fixes made while investigating
  (`src/core/store.zig`, `rate_limit.zig`, `reachability.zig`,
  `core/principal_activity.zig`) are kept: they are equivalent on 64-bit.

### FreeBSD

`zig build -Dtarget=x86_64-freebsd` fails in `mdbx.c`: Zig's FreeBSD libc
headers hide `u_char`/`u_int` and `S_IF*` under libmdbx's feature macros,
and `-D__BSD_VISIBLE=1` only removes half of the errors. Fixing it means
patching vendored libmdbx or Zig's headers, so FreeBSD is left out.

### aarch64 Windows (fixed)

libmdbx's fallback SEH for non-MSVC compilers on Windows rewrites the
x86 `Eip`/`Rip` context register, so `mdbx.c` did not compile for
`aarch64-windows-gnu`. Clang supports `__try`/`__except` on that target,
so build.zig now compiles libmdbx there with `-DMDBX_NATIVE_SEH=1
-fms-extensions`. The Windows builds, including this target, have passed on CI.
That shows the code compiles; no run of the aarch64 binary is recorded here.

## Jobs

### `ci.yml`

- **lint**: actionlint (pinned release, SHA-256 checked; shellcheck from
  the runner image checks `run:` blocks), `zig fmt --check`,
  `zig build verify-vendor` against the pinned upstream archives (fetched
  and SHA-256 checked by
  [`fetch-vendor-archives.sh`](../.github/scripts/fetch-vendor-archives.sh),
  cached), the WebUI type check, unit tests and bundle rebuild, then
  `git diff --exit-code -- src/admin/app.bundle` so the committed bundle
  must be what `bun run build` produces.
- **linux-native** (x86_64, aarch64): Fedora 45 container, `standard`
  variant: builds, packages and uploads it first, with its size, then runs
  `check` (format, unit tests, every artifact, embedded asset
  scan, C ABI and header version checks), `example-embedded`,
  `example-host`, `integration`, `integration-tls`, `integration-http3`,
  `storage-fault` and `overload` (x86_64). It installs strace, iproute,
  fuse-overlayfs and util-linux for the tests that need them. The
  container does not allow mounts in a user namespace, so four `integration` tests
  skip there and print the reason: the full disk, root and other users, the network
  drive, and local networks. They run only on a system that allows it.
- **linux-static**: Ubuntu, Mbed TLS: unit tests with and without TLS 1.2,
  `integration-tls`, and `webui-e2e` in the preinstalled Chrome
  (`ZOT_BROWSER`).
- **windows** (x86_64): `check`, `test` (with the harness unit tests), host examples, `integration`,
  `integration-tls`, `storage-fault`.
- **cross**: every remaining target and variant of the release matrix
  through `build-variant.sh`, packaged and uploaded, then `test-embedded` (compiles the library and
  host examples for the target and scans them for WebUI bytes; the hosts
  only run natively), and the binary size table with a 5% regression
  threshold against [`.github/size-baseline.tsv`](../.github/size-baseline.tsv).
  That file lists only what this job builds. The size of the native `standard`
  builds is shown but not compared, and nothing reports that of the macOS builds.

### `nightly.yml`

On GitHub its name is "Before a release". It has no schedule: start it by hand
on the release branch, once before each release, as
[Releasing](releasing.md#release-procedure) says. The file keeps its old name
because GitHub knows a workflow by its file.

`windows-arm64` (native tests), `qemu-user` (`zig build test -fqemu` for
riscv64 musl), `macos-cross`, `kernel-vm`,
`interop` (`interop-transmission` with Fedora's transmission-daemon) and
`bench` (the in-process `bench-*` steps, printed to the summary; hosted
runners are too noisy to gate on).

QEMU's user mode does not emulate two things, so their tests skip there:
io_uring, and the robust locks that libmdbx needs (the system call
`get_robust_list`). The second means that **no test that opens a database runs
on riscv64**. aarch64 needs no emulation, because `ci.yml` tests it on real
hardware.

### `release.yml`

See [Releasing](releasing.md#release-procedure).

## Results so far

In the first CI runs, from 2026-12-15:

- **Passed:** lint, all 8 platform builds in the `cross` job (Linux and
  Windows), and the native Linux x86_64 job.
- **Failed on the first runs:** the static Linux, Windows x86_64 and Linux
  ARM64 jobs.
- **All 13 jobs passed** at commit 1b7eb7f, the last code change before 0.3.0.

This is a record of those runs, not the current state. See the
[Actions page](https://github.com/UsmanTariq2/ZOpenTracker/actions) for that.

No result is recorded here for `nightly.yml` or `release.yml`. That includes
the QEMU tests for riscv64, the Windows ARM64 tests, the macOS
builds, the `kernel-vm` job and `interop-transmission`.

[Testing](testing.md#what-has-and-has-not-been-run) lists what did run.

## Conventions

- **Least privilege.** Workflows default to `contents: read`. Only the
  release `publish` job gets `contents: write`, `id-token: write` and
  `attestations: write`. Checkouts use `persist-credentials: false`.
- **Pinned actions.** Every action is pinned to a full commit SHA with the
  version in a comment (checked with `git ls-remote` on 2026-12-15):
  `actions/checkout` v7.0.1,
  `actions/setup-node` v7.2.0, `oven-sh/setup-bun` v2.2.0,
  `actions/cache` v6.1.0, `actions/upload-artifact` v7.0.2,
  `actions/download-artifact` v8.0.2,
  `actions/attest-build-provenance` v4.2.2. The release is created with
  the preinstalled `gh` CLI instead of a third-party action. All of them
  run on Node 24 or are composite actions.
- **Caching.** Each job caches its Zig build cache; vendored C (libmdbx,
  Mbed TLS) dominates a cold build and is reused across runs. Release builds
  use no cache at all. See [Zig setup](#zig-setup).
- **Uploads.** Uploading an artifact needs no extra permission, so pull
  request runs keep the read-only token and get no secrets. `release.yml`
  only takes artifacts from its own run, never from a CI run.
- **Concurrency.** A new push cancels the running CI for the same pull
  request; runs on `main` and tags are never cancelled.
- **Timeouts.** Every job has `timeout-minutes`.
- **Versions in CI.** Checkouts use `fetch-depth: 0` so development builds
  report `X.Y.Z-dev.N+gHASH`; releases pass `-Dversion=<tag>`.

## Zig setup

[`.github/actions/setup-zig`](../.github/actions/setup-zig/action.yml) is a
composite action: a shell script plus `actions/cache`. It replaced
`mlugg/setup-zig`, whose latest release still runs on the deprecated Node 20.

- **Pinned.** `install.sh` holds the Zig version and one SHA-256 per host
  (Linux and Windows, x64 and Arm64), from
  [ziglang.org's index](https://ziglang.org/download/index.json). Update the
  version and all four together, with build.zig.zon.
- **Download.** As ziglang.org [asks of automated users](https://ziglang.org/download/community-mirrors/),
  it tries the community mirrors in random order and ziglang.org last. The
  checksum is tested for every source, and again when the archive comes from
  the cache, so no mirror has to be trusted.
- **Build cache.** `ZIG_LOCAL_CACHE_DIR` and `ZIG_GLOBAL_CACHE_DIR` both point
  to `.zig-cache` in the workspace. Its key contains the job, the platform,
  the Zig version, the `cache-key` input and the run; a run restores the
  newest entry of the same job. Only a successful job saves its cache.
- **Size limit.** A restored cache above 2048 MiB (`cache-size-limit`) is
  cleared, and the job starts cold.
- **Releases** pass `cache: false`: neither the Zig archive nor the build
  cache is restored or saved. Other workflow runs can write to the cache, and
  a manipulated entry must not reach a release.

## Running the same builds locally

```sh
# Lint
actionlint                                     # if installed
zig fmt --check build.zig build.zig.zon src bench examples tools tests
.github/scripts/fetch-vendor-archives.sh .vendor-archives
zig build verify-vendor -- "$PWD/.vendor-archives"
(cd webui && bun install --frozen-lockfile --ignore-scripts && bun run test && bun run build)
git diff --exit-code -- src/admin/app.bundle

# Native Linux standard (needs OpenSSL 4 and pkg-config; Fedora 45 works)
zig build check -Dtls-backend=openssl -Dhttp3=true
zig build integration integration-tls integration-http3 storage-fault overload \
  -Doptimize=safe -Dtls-backend=openssl -Dhttp3=true

# One target and variant, exactly as CI and release build it
.github/scripts/build-variant.sh riscv64-linux-musl standard out/riscv64-linux-musl/standard
.github/scripts/build-variant.sh aarch64-windows-gnu embedded out/aarch64-windows-gnu/embedded
zig build test-embedded -Dtarget=aarch64-windows-gnu -Dtls-backend=mbedtls -Dhttp3=false

# The whole PR cross matrix and its size table
for tv in x86_64-linux-musl:standard x86_64-linux-musl:minimal x86_64-linux-gnu:embedded \
          aarch64-linux-musl:standard aarch64-linux-musl:minimal aarch64-linux-gnu:embedded \
          riscv64-linux-musl:standard riscv64-linux-musl:minimal riscv64-linux-gnu:embedded \
          x86_64-windows-gnu:standard x86_64-windows-gnu:minimal x86_64-windows-gnu:embedded \
          aarch64-windows-gnu:standard aarch64-windows-gnu:minimal aarch64-windows-gnu:embedded; do
  .github/scripts/build-variant.sh "${tv%%:*}" "${tv##*:}" "out/${tv%%:*}/${tv##*:}"
done
SIZE_REGRESSION_PCT=5 .github/scripts/size-report.sh out .github/size-baseline.tsv
.github/scripts/size-report.sh --tsv out     # new baseline rows after an intended change

# An archive named after the version the build reports, as CI uploads it
version=$(.github/scripts/built-version.sh out/riscv64-linux-musl/minimal)
.github/scripts/package.sh "$version" riscv64-linux-musl minimal out/riscv64-linux-musl/minimal dist

# Unit tests under QEMU user mode (needs qemu-user)
zig build test -fqemu -Dtarget=riscv64-linux-musl -Dtls-backend=mbedtls -Dhttp3=false

# Release checks for a tag, and a reproducible archive
.github/scripts/release-verify.sh v0.3.2
.github/scripts/release-notes.sh 0.3.2
.github/scripts/package.sh 0.3.2 riscv64-linux-musl minimal out/riscv64-linux-musl/minimal dist
```
