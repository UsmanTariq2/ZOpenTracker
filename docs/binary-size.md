# Binary size

This page lists the size of each build profile and what each feature costs. The
sizes of today are under [Current x86_64 Linux sizes](#current-x86_64-linux-sizes);
the rest is the record of how they came about.
Measured with Zig 0.17.1 on 14 December 2026, cross-compiled from Linux
x86_64. All results are in bytes and stripped (the default except in Debug).
Unless noted, builds use `-Dtls-backend=mbedtls -Dhttp3=false`, which gives
fully static artifacts that are comparable across targets.

## Sizes

| Artifact | x86_64-linux | aarch64-linux | x86_64-windows |
| --- | ---: | ---: | ---: |
| Standalone, `-Doptimize=small` | 1,920,352 | 1,809,512 | 2,338,816 |
| Standalone headless (`-Dwebui=false`), small | 1,889,120 | 1,777,640 | 2,306,560 |
| Standalone, `-Doptimize=fast` | 2,919,520 | 2,764,520 | 3,325,952 |
| Standalone headless, fast | 2,887,264 | 2,732,392 | 3,293,696 |
| Embedded `libzopentracker.a` / `.lib`, small | 2,915,764 | 3,009,702 | 3,049,110 |
| Embedded `libzopentracker.a` / `.lib`, fast | 4,407,620 | 4,258,238 | 4,104,826 |

The embedded profile produces a static archive, so its size is that of the
unlinked objects. The archive is not a measure of what a host binary grows
by. Linking it adds about as much as the headless standalone executable,
less whatever the host already links (libc, for example).

Linux with the system OpenSSL, x86_64, small, linked dynamically (OpenSSL
itself is not counted):

| Build | Size |
| --- | ---: |
| `-Dtls-backend=openssl -Dhttp3=false` | 1,577,400 |
| Default native build (`openssl`, HTTP/3 with vendored nghttp3) | 1,692,504 |

## What each feature costs

These figures were measured on x86_64-linux with `-Doptimize=small`.

| Feature | Cost | How it was measured |
| --- | ---: | --- |
| WebUI assets (`index.html`, `app.css`, `app.bundle`) | 31,232 (1.6%) | Standalone minus headless. On Windows: 32,256 |
| HTTP/3 (nghttp3 and QUIC glue) | 115,104 | OpenSSL build with HTTP/3 minus the same build without it (124,448 before nghttp3 got section GC) |
| Unwind tables, now removed from stripped non-Windows builds | 207,272 (9.7%) | Before and after the change. On aarch64: 251,432 |
| SQLite 3.55 (amalgamation, with the existing `OMIT` flags), since replaced | ~700,000 (~36%) | Symbol sizes in an unstripped build |
| libmdbx 0.14.4, which replaced SQLite | ~358,000 `.text` (object, `-Os`) | Net saving per binary: see "Storage replacement" below |
| Mbed TLS 4.3 and TF-PSA-Crypto | ~276,000 (~14%) | Symbol sizes |
| Zig standard library (I/O, JSON, formatting, hashing) | ~306,000 | Symbol sizes |
| ZOpenTracker code | ~243,000 | Symbol sizes. `Server.handleManagement` alone is ~128 KB |
| Constant data (strings, tables, SQL, WebUI) | ~182,000 | Symbol sizes |
| libc (musl or mingw) and compiler-rt | ~104,000 | Symbol sizes |

The symbol-size rows come from `readelf -s` on the same build with
`-Dstrip=false`. Rows sum to more than the stripped total because the
unstripped build also keeps stack-trace code (about 120 KB) that stripped
builds drop.

## Changes made

- **Unwind tables are dropped from stripped builds.** This applies to the
  service module, its C sources and the executable. Stripped builds cannot
  print stack traces, and nothing in the service unwinds: there are no C++
  exceptions, no `pthread_cancel` and no host callbacks. Windows keeps its
  tables because mingw-w64's SEH prologues need them. Debug and
  `-Dstrip=false` builds are unchanged.
- **`-Dwebui=false`** builds a headless standalone binary. It still serves
  the full management API.
- **`-Dprofile=embedded`** leaves out both the WebUI and the management
  listener. `zig build test-embedded` proves the assets are absent.
- **`-Dstrip`** makes the stripping decision explicit, so size studies can
  keep symbols.

One idea was rejected. Replacing the default panic handler with
`std.debug.simple_panic` saved only 1 KB, because stripped builds already
compile out stack tracing.

## Further reductions, not yet made

- **Storage.** Done: SQLite was replaced by libmdbx; see "Storage
  replacement" below.
- **TLS (Mbed TLS).** All four candidate cuts were measured; see "TLS
  size work" below. Only the section GC is applied by default.
- **Management dispatch.** `Server.handleManagement` instantiates JSON
  parsing per route. Moving route handlers into separate non-inlined
  functions sharing one parse helper should shrink it. Measure before
  changing.
- **Per-thread memory.** This does not affect file size. Done: stripped builds with
  safety checks have a `signal_stack_size` (the `.tbss` section) of 16 KiB per
  thread, or 32 KiB on macOS, instead of 256 KiB. Builds without safety checks have
  none.

## TLS size work

Measured on 14 December 2026: stripped, `-Doptimize=small`,
`-Dtls-backend=mbedtls -Dhttp3=false`, back to back on one tree. The
baseline matches the standalone `small` row in the Sizes table above.
That table's other rows were measured before this work.

| Build | x86_64-linux | aarch64-linux | x86_64-windows |
| --- | ---: | ---: | ---: |
| Baseline | 1,920,352 | 1,809,512 | 2,338,816 |
| **Section GC for vendored C (applied)** | **1,838,248** | **1,726,768** | **2,240,000** |
| Saved by section GC | 82,104 | 82,744 | 98,816 |
| `-Dtls12=false` (opt-in, TLS 1.3 only) | 1,823,272 | 1,713,200 | 2,224,128 |
| Saved by `-Dtls12=false` | 14,976 | 13,568 | 15,872 |
| Without RSA (experiment, not applied) | 1,822,632 | 1,711,792 | 2,223,104 |
| Would save without RSA | 15,616 | 14,976 | 16,896 |

- **Section GC (applied).** The vendored Mbed TLS / TF-PSA-Crypto and
  nghttp3 sources are now compiled with `-ffunction-sections
  -fdata-sections`. Before this, every object file was linked whole, so
  unused entry points stayed in the binary: `mbedtls_rsa_self_test`,
  `mbedtls_x509_crt_info`, OAEP/PKCS#1 v1.5 encryption, the CSR writer and
  more. This is the largest TLS saving and changes no behaviour. On the
  native OpenSSL build it also saves 9,344 bytes of nghttp3.
- **TLS 1.2 (opt-in `-Dtls12=false`, default stays on).** BitTorrent
  clients built on older TLS stacks still need TLS 1.2, and
  `minimum_version: tls1_2` is the shipped default. The saving is about
  15 KB. With the option off, a `tls1_2` setting serves TLS 1.3 and
  logs one warning, so existing configurations keep working.
- **RSA (kept).** Dropping RSA breaks common certificates, not only RSA
  leaves:
  - A build without RSA rejected a plain RSA leaf
    ("Requested OID is unknown").
  - It also rejected an ECDSA leaf whose chain contains an RSA-signed
    certificate, with an intermediate parse failure. That is the shape of
    Let's Encrypt's ECDSA chains, which still pass through the RSA root
    ISRG Root X1. Many ACME clients, hosting panels and commercial CAs
    also still issue RSA leaves by default.

  Both certificates load with RSA enabled. Saving about 15 KB is not worth
  failing at start-up on a renewed certificate.
- **`x509write*` / `x509_create` (kept).** `admin/bootstrap.zig` creates
  the first self-signed certificate at runtime, and the test driver's
  `generate-self-signed` uses it too. After section GC the certificate
  writer, name parsing and PEM key writer total about 8.5 KB of symbols. A
  Zig DER writer would replace them with code of its own for a few KB net,
  so it was not done.
- **`generateCsr` / `inspectCertificate` (removed).** No product code,
  driver, WebUI or API route called them. They are removed from the TLS
  facade and both backends, and `x509write_csr.c` is no longer compiled.
  This saved 0 bytes, because section GC already dropped them; it
  removes dead API.

## Storage replacement

Measured on 14 December 2026: stripped, `-Doptimize=small`,
`-Dtls-backend=mbedtls -Dhttp3=false`. Both columns are the same tree
(section GC applied, see above), with only the storage engine changed.

| Build | x86_64-linux | aarch64-linux | x86_64-windows |
| --- | ---: | ---: | ---: |
| SQLite 3.55 | 1,842,472 | 1,730,096 | 2,241,024 |
| **libmdbx 0.14.4** | **1,494,312** | **1,323,840** | **1,854,464** |
| Saved | 348,160 (18.9%) | 406,256 (23.5%) | 386,560 (17.2%) |

The saving is smaller than SQLite's ~700 KB of symbols. libmdbx adds its
own ~358 KB of `.text` (343,883 on aarch64-musl, 360,734 on
x86_64-windows), and the typed table layer in Zig replaces the SQL text and
binding code. libmdbx is compiled with section GC in release builds. Debug
builds omit those flags because Zig's self-hosted Debug linker then drops
its symbols. [Storage](storage.md) gives the decision, throughput and
layout.

## Current x86_64 Linux sizes

Built on 24 December 2026 at commit 775342d, stripped. They replace the
x86_64-linux figures above, which are from before 0.4.0. The second column has the
same builds from 15 December (commit 1b2daf5), where they were measured.

| Build | Size | 15 December |
| --- | ---: | ---: |
| Release download `linux-musl-standard` (static Mbed TLS) | 3,286,112 | |
| Release build with OpenSSL 4 (linked dynamically) and HTTP/3 | 2,990,392 | |
| Release download `minimal` (static, no console, TLS 1.3 only) | 1,856,048 | |
| `zig build release-small` (OpenSSL linked dynamically, HTTP/3) | 1,904,800 | 1,461,736 |
| `zig build release-fast` (OpenSSL linked dynamically, HTTP/3) | 3,134,176 | 2,435,896 |
| Static Mbed TLS, `small` (first command below) | 1,903,424 | 1,509,064 |
| The same without the console (`-Dwebui=false`) | 1,871,168 | |

## Reproducing

```sh
zig build -Doptimize=small -Dtarget=x86_64-linux -Dtls-backend=mbedtls -Dhttp3=false --prefix out/std
zig build -Doptimize=small -Dtarget=x86_64-linux -Dtls-backend=mbedtls -Dhttp3=false -Dwebui=false --prefix out/headless
zig build -Doptimize=small -Dtarget=x86_64-linux -Dtls-backend=mbedtls -Dhttp3=false -Dprofile=embedded --prefix out/embedded
zig build -Doptimize=small -Dtarget=x86_64-linux -Dtls-backend=mbedtls -Dhttp3=false -Dstrip=false --prefix out/symbols
readelf -sW out/symbols/bin/zopentracker | sort -k3 -n | tail -40
```
