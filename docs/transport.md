# Transport and encryption

This document covers how ZOpenTracker serves HTTP/3 next to HTTP/1.1 and
HTTPS, which TLS library each build uses, and why. It also describes the
post-quantum (PQ) key exchange policy and the operating rules. For the
component map see [architecture](architecture.md).

## Summary

| Build | Tracker TCP | Tracker HTTP/3 | Key exchange (TLS 1.3) | TLS library |
|---|---|---|---|---|
| Native Linux, OpenSSL ≥ 4.0 found (default) | HTTP/1.1 + HTTPS | Yes, UDP | **X25519MLKEM768**, then X25519, P-256, P-384 | System OpenSSL, dynamically linked |
| `-Dhttp3=false -Dtls-backend=openssl` | HTTP/1.1 + HTTPS | No | X25519MLKEM768 first | System OpenSSL |
| Windows, cross builds, embedded/small (`-Dhttp3=false`, default `mbedtls`) | HTTP/1.1 + HTTPS | No | X25519, P-256, P-384 (no PQ) | Vendored Mbed TLS 4.3.0, static |

* `-Dhttp3` defaults to on only for a native Linux build that finds OpenSSL
  4.0 or newer through `pkg-config`. Cross builds (`-Dtarget=...`) default to
  off.
* `-Dtls-backend=openssl|mbedtls` defaults to `openssl` when `-Dhttp3` is on
  and to `mbedtls` otherwise. `-Dhttp3=true` requires `openssl`, because
  QUIC uses OpenSSL.
* Both backends are Zig modules with the same `zot_tls_*` surface
  (`src/tls/openssl_shim.zig`, `src/tls/mbedtls_shim.zig`), imported as
  `tls_backend`. As a result, `src/tls/mbedtls.zig`, the listeners and the
  certificate tooling don't change between backends.
* `zopentracker-core` (the embedded library, `src/embedded.zig`) has no
  sockets and links no TLS library.

## Design decision

### Which QUIC and TLS stack

The tracker needs the client's real network address for every policy check:
rate limits, bans, the announced peer address and reachability probes. A
QUIC stack therefore has to:

1. run as a server,
2. expose the validated UDP peer address of each connection,
3. support the X25519MLKEM768 hybrid key exchange, and
4. stay small enough for constrained and embedded deployments.

Status of the candidates in December 2026:

| Option | Server QUIC | PQ hybrid (X25519MLKEM768) | Footprint in our binary | Windows / aarch64 cross builds | Maintenance | Verdict |
|---|---|---|---|---|---|---|
| **OpenSSL 4.0 QUIC + nghttp3** (chosen) | Yes, since 3.5 ([openssl-quic(7)], `SSL_new_listener`, `SSL_get_peer_addr`) | Yes, and in the default group list since 3.5 ([OpenSSL 3.5 notes], local `CHANGES.md` for 4.0) | +112 KiB (nghttp3 + Zig glue) over the OpenSSL TCP-only build (measured below). libssl 1.1 MiB and libcrypto 5.6 MiB are shared system libraries | Linux only here. Cross builds would need a target OpenSSL sysroot | Distribution security updates. OpenSSL is an LTS project | Chosen for Linux |
| ngtcp2 + nghttp3 + a TLS backend (`ngtcp2_crypto_ossl`, wolfSSL, GnuTLS, BoringSSL, picotls) | Yes ([ngtcp2]) | Inherits it from the TLS backend | libngtcp2 320 KiB + crypto helper 50 KiB + nghttp3 160 KiB + TLS library | Portable C, but it still needs a TLS library with QUIC hooks | Active (curl uses it) | Fallback option: more glue code (UDP I/O, packet pacing, timers) for the same result on Linux |
| quiche (Cloudflare, Rust + BoringSSL) | Yes | Yes (BoringSSL) | Rust toolchain plus BoringSSL, several MiB | Needs a Rust cross toolchain | Active | Rejected: second toolchain, size |
| msquic (Microsoft) | Yes | Through SChannel or OpenSSL (quictls) | Large (> 1 MiB) | Good on Windows | Active | Rejected for size. It may suit a future Windows-only HTTP/3 |
| lsquic (LiteSpeed, BoringSSL) | Yes | Via BoringSSL | BoringSSL is required, > 1 MiB | Hard | Active | Rejected |
| picoquic + picotls | Yes | picotls supports hybrids with a provider | Small | Portable | Research-grade API churn | Rejected: no HTTP/3 layer of record |
| s2n-quic (AWS, Rust) | Yes | Yes (s2n-tls / aws-lc) | Rust and aws-lc, several MiB | Rust toolchain | Active | Rejected: toolchain, size |
| Mbed TLS 4.3 / TF-PSA-Crypto 1.3 (vendored) for TCP | No QUIC API | **No.** The TLS group table stops at x25519/x448/NIST/FFDHE (`include/mbedtls/ssl.h`). PQCP adds only ML-DSA (`TF_PSA_CRYPTO_PQCP_MLDSA_ENABLED`) | About 200 KiB more than the OpenSSL backend (measured below) | Yes (Windows, aarch64, arm) | Active | Kept as the portable/static backend, classical only |

[openssl-quic(7)]: https://docs.openssl.org/master/man7/openssl-quic/
[OpenSSL 3.5 notes]: https://openssl-library.org/news/openssl-3.5-notes/
[ngtcp2]: https://github.com/ngtcp2/ngtcp2

Options considered for post-quantum TCP TLS:

1. **Keep Mbed TLS for TCP and use OpenSSL only for QUIC.** Two TLS stacks
   in one process, and no PQ on TCP. TCP is the fallback that most BitTorrent
   clients use today, so this misses the goal for the transport that matters
   most.
2. **Use OpenSSL for every transport where it is available (chosen).** One
   library, one policy, PQ on both TCP and QUIC. Because OpenSSL is a
   dynamically linked system library, the binary gets *smaller* than with
   static Mbed TLS. The distribution also patches it, which is safer for
   long-lived trackers. A static OpenSSL would add about 6–7 MiB (libcrypto
   and libssl), so static linking is not offered.
3. **Patch X25519MLKEM768 into the vendored Mbed TLS.** Zig's
   `std.crypto.kem.ml_kem` makes this technically possible, but it means
   carrying a fork of the TLS 1.3 key-share code. We'll revisit this when
   TF-PSA-Crypto ships ML-KEM upstream.

HTTP/3 is **Linux-only and optional**. A portable QUIC stack would add
either a second TLS library or a Rust toolchain to every build. Windows and
cross-compiled embedded targets keep HTTPS over Mbed TLS. Small and
embedded builds turn it off with `-Dhttp3=false`. nghttp3, the HTTP/3 glue
and the OpenSSL dependency are then not compiled or linked at all.

### What is a library and what is our code

The protocol engines are embedded, widely deployed libraries. None of QUIC,
HTTP/3 framing or QPACK is implemented here:

* **QUIC** (handshake, loss recovery, congestion control, flow control,
  Retry address validation, stream state): OpenSSL 4.0's server QUIC stack.
* **HTTP/3 framing and QPACK**: vendored nghttp3 1.20.0, the same library
  that curl and ngtcp2 deployments use.
* **TLS**: OpenSSL (TCP and QUIC) or vendored Mbed TLS (TCP, static builds).

ngtcp2 was the alternative QUIC stack. It needs a TLS library with QUIC hooks
anyway (OpenSSL 3.5+ via `ngtcp2_crypto_ossl` on this platform), and we would
have to write the UDP I/O, timers and pacing loop that OpenSSL already does.
The result on Linux is the same, with more glue code and about 370 KiB more
binary. quiche, a Rust stack, is not used: it would add cargo and BoringSSL
to the build and does not win on any of the criteria above.

Our own code is Zig. It consumes the C headers through the build system's
translate-c (`b.addTranslateC`, not `@cImport`):

| File | Role |
|---|---|
| `src/runtime/http3.zig` | The QUIC/HTTP/3 glue: UDP socket (via `listener.bindUdp`) and poll loop, connection admission, nghttp3 callbacks, the stream read/write pump, mapping HTTP/3 requests to and from the tracker's HTTP/1.1 handlers, reload, shutdown |
| `src/tls/openssl_shim.zig` | OpenSSL TLS backend: policy (`configureContext`, shared with QUIC), the custom stream BIO, handshake and I/O, CSR, self-signed certificate and inspection helpers |
| `src/tls/mbedtls_shim.zig` | Mbed TLS backend with the same surface |
| `src/server.zig` | Listener start-up and fallback, Alt-Svc, per-request handler |

`build.zig` generates the include lists that translate-c consumes
(`openssl_imports.h`, `mbedtls_imports.h`) in the cache, and translates
`nghttp3/nghttp3.h` with `NGHTTP3_STATICLIB`. The Mbed TLS translation uses
the same `MBEDTLS_USER_CONFIG_FILE` and `TF_PSA_CRYPTO_USER_CONFIG_FILE`
defines as the library build, so struct layouts match.

### C files we keep

**None of our own.** The only C compiled is vendored third-party source:
nghttp3, Mbed TLS / TF-PSA-Crypto, and libmdbx, which STORAGE owns. The
former `src/runtime/http3.c`, `src/tls/openssl_shim.c` and
`src/tls/mbedtls_shim.c` (with their headers) were ported to Zig and deleted.

translate-c gaps worked around in Zig, without C:

* `SSL_OP_*` are `SSL_OP_BIT(n)` macros, which translate-c renders with a
  shift-amount type that doesn't compile (`u64` shifted by `u64`).
  `openssl_shim.zig` spells out the five option bits, which are stable ABI
  values from `<openssl/ssl.h>`.
* `PSA_KEY_ATTRIBUTES_INIT` (a brace initializer) doesn't translate.
  `psa_key_attributes_init()` is used instead.
* `STACK_OF(X509_EXTENSION)` helpers become the untyped
  `OPENSSL_sk_*` calls with a typed free callback.
* `MBEDTLS_OID_SIZE(x)` is `sizeof` of a string literal. The Zig slice
  length (`MBEDTLS_OID_SERVER_AUTH.len`) gives the same value.

## Protocol behaviour

### Request mapping (same semantics on every transport)

`src/runtime/http3.zig` is transport-only glue. Each complete HTTP/3
request (`:method`, `:path`, `:authority`, fields and body) becomes an
HTTP/1.1 message:

```
GET /announce?... HTTP/1.1
Host: <:authority>
<fields>
Content-Length: <n>        (only when a body exists)
```

The engine passes this message to the *same* server functions the TCP path
uses (`Server.handleConnection` for the tracker, `Server.handleManagement`
for remote management). It reads them through an in-memory
`transport.Stream` (`transport.Exchange`). The HTTP/1.1 response is
converted back: the status line becomes `:status`, header names are
lowercased, and connection-specific fields (`connection`, `transfer-encoding`,
`keep-alive`, `upgrade`, `alt-svc`) are dropped. The body is sent as
HTTP/3 DATA. As a result, announce, scrape, failure bodies, status codes,
404s and management JSON are byte-identical over HTTP/1.1, HTTPS and
HTTP/3. The integration test compares them.

Limits: request field section ≤ 16 KiB (nghttp3 `max_field_section_size`),
tracker request body ≤ 16 KiB (bodies are rejected like on TCP), management
body ≤ `management_protocol.max_request_bytes`. The field section counts 32
bytes more per field. Requests over that limit and responses over theirs reset
the stream; the connection and its other requests continue. A full scrape over HTTP/3 is buffered up to
`min(full_scrape.max_response_bytes + 4 KiB, 64 MiB)`, and refused while clients
have yet to take 1 MiB or more of earlier responses.

### Client address for policy

The source address passed to policy is the QUIC connection's **validated
UDP peer address**: `SSL_get_peer_addr()`, read for each request, never a
header. IPv4 clients on the dual-stack socket arrive as `::ffff:a.b.c.d` and
are canonicalized to IPv4 like TCP peers. The OpenSSL listener keeps
address validation on (Retry tokens), so a spoofed source can't open a
connection or reach announce handling.

### Admission and limits

* New QUIC connections pass the same handshake rate limiter as TCP TLS
  handshakes (`rate_limits`). The management listener uses the management
  source limiter. Refused connections are closed with `H3_EXCESSIVE_LOAD`.
* `http3.max_connections` (≤ 256) bounds live QUIC connections per listener.
  OpenSSL's pending-connection queue is bounded to the same value. With rate
  limits on, one network (IPv4 `/24` or IPv6 `/48`) may have an eighth of
  them, at least four. Loopback, private and other local addresses are exempt.
  When the places are taken, the connection that has been without a request
  for longest, and for at least two seconds, is closed for a new one.
* Each request still passes the per-source request rate limiter inside
  `handleConnection`, exactly like TCP.
* Each connection may open 100 concurrent request streams. The QPACK dynamic
  table is 4 KiB in each direction, with at most 16 blocked streams.

### Known limits

* In rare cases, OpenSSL's QUIC stack can leave a single HTTP/3 connection
  without further answers; other connections are not affected, and the client
  can open a new one.

### Alt-Svc and fallback

* HTTPS responses on the tracker port carry
  `Alt-Svc: h3=":<http3 port>"; ma=<alt_svc_max_age_seconds>`. Remote
  management HTTPS responses carry the management UDP port. Plain HTTP
  responses (`transport: plaintext`, local admin on `::1`) never advertise
  h3. HTTP/3 needs the TLS certificate, and browsers ignore Alt-Svc on
  insecure origins.
* **Start-up fallback:** if the QUIC listener can't start (port in use,
  certificate rejected, OpenSSL missing QUIC), the tracker logs
  `HTTP/3 is off for the tracker: ...` with the reason and runs without h3. Alt-Svc is never published in that case.
* **Runtime fallback:** if the QUIC listener fails later, its task stops and
  clears Alt-Svc. TCP keeps serving.
* **Blocked UDP:** clients that follow Alt-Svc fall back to TCP when QUIC
  doesn't connect (RFC 9114 §3.1.1). Nothing changes on the server side.
  `ma` (default 24 h) bounds how long a client remembers h3.
* Configuration (`http3.enabled=false`) and builds without `-Dhttp3` serve
  HTTPS only and advertise nothing.

### 0-RTT (early data): disabled, by design

Announces are **not idempotent**. Each one changes swarm membership, private
accounting (upload and download deltas, credit) and event state
(`started`/`completed`/`stopped`). A replayed 0-RTT announce could double
count credit or resurrect a stopped peer, and RFC 8470 / RFC 9001 §9.2 leave
replay protection to the application. The savings are small: a client
announces about every 30 minutes, so one RTT per announce is negligible.
Therefore:

* TCP TLS: `SSL_CTX_set_max_early_data(0)` plus no session tickets
  (`num_tickets=0`, `SSL_OP_NO_TICKET`). Without tickets there is no PSK
  resumption, so every TLS 1.3 handshake performs a fresh hybrid key
  exchange. The Mbed TLS backend is configured the same way (ephemeral
  key exchange mode only).
* QUIC: OpenSSL's QUIC stack doesn't implement early data
  ([openssl-quic(7)] "TLSv1.3 Early Data" is listed as unavailable), and the
  shared context disables it explicitly anyway.

### Connection migration, GSO/GRO

* **Migration:** OpenSSL 4.0's QUIC server keeps a connection on its
  validated path. Because the policy address is read *per request* from the
  connection, a future OpenSSL with server-side migration would follow the
  validated new path automatically. Today a client whose NAT rebinding moves
  it to a new path reconnects, which costs one Retry and one handshake.
* **GSO/GRO:** OpenSSL's datagram BIO batches I/O with
  `recvmmsg`/`sendmmsg` on Linux. UDP GSO segmentation isn't exposed by
  OpenSSL 4.0. Tracker responses are a few hundred bytes (one or two
  packets per request), so GSO would save little. The BEP 15 UDP listener
  keeps its own `recvmmsg` batching (`udp.receive_batch_size`).

## TLS policy (TCP and QUIC)

| Setting | Value | Notes |
|---|---|---|
| Protocol | TLS 1.3, plus TLS 1.2 when `minimum_version: tls1_2` | QUIC is always TLS 1.3 |
| Groups | `X25519MLKEM768`, `X25519`, `secp256r1`, `secp384r1` | One preference tuple: a client that already sent an X25519MLKEM768 key share gets it without a HelloRetryRequest. Clients without ML-KEM get X25519 with no extra round trip. `?` marks groups as optional, for FIPS providers |
| TLS 1.3 suites | AES-128-GCM, ChaCha20-Poly1305, AES-256-GCM | `SSL_OP_PRIORITIZE_CHACHA` honours clients without AES hardware. CCM is not offered (QUIC doesn't support it) |
| TLS 1.2 suites | ECDHE-{ECDSA,RSA} with AES-GCM or ChaCha20-Poly1305 only | Forward secrecy and AEAD only. No CBC, RSA key transport, SHA-1 MACs or renegotiation |
| Resumption / tickets / 0-RTT | Off | See 0-RTT above |
| ALPN | `http/1.1` on TCP, `h3` on QUIC | A mismatch fails the handshake (`no_application_protocol`) |
| Compression, renegotiation | Off | |

**Why the default is `tls1_2`.** Many BitTorrent clients in the field
(older libtorrent-rasterbar and Transmission builds, embedded NAS and router
clients with old TLS libraries) still speak only TLS 1.2. Refusing them
would push them to plaintext HTTP or UDP, which is strictly worse. TLS 1.2
is therefore limited to ECDHE + AEAD (the same suites as the Mbed TLS
backend). TLS 1.2 can't carry ML-KEM hybrids, which are a TLS 1.3-only
mechanism, so such clients get classical X25519 or P-256 ECDHE. Operators
who don't need legacy clients should set `minimum_version: "tls1_3"`. QUIC
is TLS 1.3-only regardless.

**Post-quantum details.** X25519MLKEM768 (IANA codepoint 0x11EC,
draft-ietf-tls-ecdhe-mlkem) concatenates an ML-KEM-768 (FIPS 203)
encapsulation with X25519. The session is secure if *either* component is.
It protects recorded traffic against later quantum decryption ("harvest now,
decrypt later"). The client share is 1,216 bytes and the server share 1,120
bytes. That is about 2.2 KiB extra per handshake: a QUIC Initial still fits
in two packets, and on TCP the cost is noise. Certificates remain classical
(ECDSA P-256 or RSA). PQ signatures (ML-DSA) protect only against active,
real-time attacks, and public CAs don't issue them yet.

**Certificate reload.** Changed files, SIGHUP or `POST /admin/v1/tls-reload`
make [certificates.zig](../src/runtime/certificates.zig) build and validate a
new TCP context, then swap it atomically. The HTTP/3 engine notices the
generation change on its own thread and loads the same files into a new QUIC
context. New connections take their certificate from it, so the key type may
change, for example from ECDSA to RSA; existing
connections finish on the old one. If validation fails, the old certificate
stays in place, the failure is logged and the engine tries again.

**Certificate key types: RSA stays.** Both backends accept RSA and ECDSA
certificates. Removing RSA from the Mbed TLS build would save about 15 KB
(see [binary-size.md](binary-size.md)), but it was tested and rejected:

* A build without RSA refused a plain RSA leaf.
* It also refused an ECDSA leaf whose chain includes an RSA-signed
  certificate, which is how Let's Encrypt's ECDSA chains reach the RSA root
  ISRG Root X1. Many ACME clients, hosting panels and commercial CAs still
  issue RSA leaves by default.

A tracker that fails to start after a routine renewal is worse than 15 KB.

**TLS 1.3-only Mbed TLS builds (`-Dtls12=false`).** This is an opt-in
build option for appliances that need no legacy clients. It removes the
TLS 1.2 server code from Mbed TLS (about 15 KB). In such a build,
`minimum_version: "tls1_2"` serves TLS 1.3 and logs one warning, so the
default configuration still starts. It has no effect on the OpenSSL
backend, which always keeps TLS 1.2 available for the configured floor.
The default build keeps TLS 1.2, for the reasons above.

## Configuration

```json
"tracker_tcp": {
  "transport": "tls",
  "tls": {
    "certificate_chain_file": "tls/tracker-chain.pem",
    "private_key_file": "tls/tracker-key.pem",
    "minimum_version": "tls1_2"
  }
},
"http3": {
  "enabled": true,
  "port": 6970,
  "max_connections": 64,
  "idle_timeout_seconds": 30,
  "alt_svc_max_age_seconds": 86400,
  "management": true
}
```

| Field | Default | Meaning |
|---|---|---|
| `http3.enabled` | `true` | Run the QUIC listener when the build has `-Dhttp3` and `tracker_tcp.transport` is `tls`. Otherwise it's ignored |
| `http3.port` | derived | UDP port. If omitted: `tracker_tcp_port` when it differs from `tracker_udp_port`, else `tracker_tcp_port + 1`. QUIC can't share the BEP 15 UDP port, because the protocols can't be demultiplexed reliably |
| `http3.max_connections` | `64` | 1–256 live QUIC connections per listener |
| `http3.idle_timeout_seconds` | `30` | 1–600. A connection without a request for this long is closed. Silent connections end after 30 seconds in any case, which OpenSSL does not let a server change; longer values only help clients that send keep-alives |
| `http3.alt_svc_max_age_seconds` | `86400` | `0` stops advertising (h3 is still served for clients that know the port) |
| `http3.management` | `true` | Also serve remote management over HTTP/3 on UDP `management.port` when `management.remote_enabled` is set. It uses the management certificate |

The listener binds `network.bind` / `network.mode` (and the management
equivalents), so dual-stack and IPv6-only modes behave as they do on TCP.

## Operations

* **Firewall:** open the HTTP/3 UDP port (default `tracker_tcp_port + 1`)
  in addition to TCP and the BEP 15 UDP port. If you can't, set
  `alt_svc_max_age_seconds: 0` or `enabled: false` so clients don't keep
  trying QUIC.
* **JSON logs:** `HTTP/3 tracker ready on UDP [...]:port (QUIC, TLS 1.3, groups
  X25519MLKEM768,...)` at start. Shutdown logs per-listener connection and
  request counts. Fallback and reload failures are logged at warning or
  error level.
* **Checks:** `openssl s_client -connect host:443 -groups X25519MLKEM768`
  shows `Negotiated TLS1.3 group: X25519MLKEM768`. `curl --http3-only -v
  https://host:port/announce?...` shows the QUIC group in its handshake line.
* **Crypto policy:** on distributions with system crypto policies (Fedora,
  RHEL), the explicit ZOpenTracker group and cipher lists apply to its own
  contexts. Policies that remove ML-KEM (for example FIPS without ML-KEM)
  quietly fall back to X25519 or P-256.
* **Build matrix:** `zig build -Dhttp3=false -Dtls-backend=mbedtls` gives a
  fully static TLS stack with no system dependency, for appliances and
  Windows.

## Verification

* `zig build integration-http3` runs
  [tests/integration/http3.zig](../tests/integration/http3.zig).
  It checks HTTP/3 announce, scrape and 404 parity with HTTPS, takes the
  peer address from the UDP path, checks Alt-Svc on HTTPS, checks the
  X25519MLKEM768 group on QUIC (curl) and TCP (`openssl s_client`) plus the
  X25519 and TLS 1.2 fallbacks, and runs the busy-port start-up fallback and
  the configuration disable. It uses the system `curl` (HTTP3 feature
  required) and `openssl`. Nothing is downloaded.
* `zig build integration-tls` covers TLS 1.2/1.3 interoperability, ALPN,
  concurrent handshakes and saturation isolation on the chosen backend.

## Post-quantum on portable builds

> **Decision (2026-12-14): keep Mbed TLS; portable builds stay
> classical-only.**
>
> * Native Linux builds (system OpenSSL) have post-quantum TLS:
>   X25519MLKEM768 on TCP and QUIC.
> * Portable builds are **classical-only**: Windows, cross-compiled,
>   static and embedded builds, all of which use vendored Mbed TLS. Their
>   key exchange is X25519 (with P-256 and P-384), with no post-quantum
>   protection and no HTTP/3.
> * No static OpenSSL is built or vendored.
> * Revisit at each TF-PSA-Crypto release, or when the user reopens the
>   question. If it is reopened, static OpenSSL 4 is the preferred path (see
>   the recommendation below).


**Status (December 2026).** The native Linux build (OpenSSL 4) negotiates
X25519MLKEM768 on TCP and QUIC. The portable builds use vendored Mbed TLS
(Windows, cross-compiled, static and embedded) and have no post-quantum key
exchange and no HTTP/3. This section evaluates ways to close that gap.

**Sizes below are not measured.** Measuring requires downloading each
library's source, which is waiting on approval. The figures are estimates
with their basis given, to be replaced by measured stripped ReleaseSmall
sizes for x86_64-linux, aarch64-linux and x86_64-windows.

| Option | PQ hybrid (X25519MLKEM768) | QUIC / HTTP/3 | Windows | Builds with Zig | Static size cost vs. Mbed TLS today | Licence | Effort |
|---|---|---|---|---|---|---|---|
| **Mbed TLS / TF-PSA-Crypto (today)** | **No.** The roadmap lists "ML-KEM Support" under *Future* with no date. TF-PSA-Crypto 1.3.0 (16 Nov) ships only experimental ML-DSA-87 at the driver layer, "not yet exposed to applications" | No QUIC API | Yes | Yes (current) | 0 | Apache-2.0 | None. Wait |
| Mbed TLS plus our own X25519MLKEM768 group (Zig `std.crypto.kem.ml_kem` + X25519) | Yes | No | Yes | Yes | Small (ML-KEM is a few tens of KB, est.) | Apache-2.0 (a fork) | 1–2 weeks, plus carrying a fork of the TLS 1.3 key-share code until upstream ships ML-KEM |
| **Static OpenSSL 4** (`no-shared`, trimmed) | Yes, in the default group list | Yes: the same OpenSSL QUIC server we use on Linux. The QUIC docs cover Winsock (`WSAECONNRESET`) and the demos have `_WIN32` paths | Yes | Not natively. Upstream uses Perl Configure plus make (`CC="zig cc"` works as a pre-build step). The community `build.zig` ports (allyourcodebase/openssl, kassane/openssl-zig) stop at 3.3, which has no QUIC server and no ML-KEM | Est. +2.5–4 MB. In 3.x, `no-*` options barely shrink libcrypto (openssl-users, 2023). Static apps report about 3–4.8 MB. Our dynamic libssl + libcrypto are 6.7 MiB, an upper bound | Apache-2.0 | 2–3 weeks: a reproducible Zig-driven build for three targets, Winsock in the HTTP/3 poll loop. `openssl_shim.zig` and `http3.zig` are reused unchanged on Linux |
| AWS-LC | Yes (ships mlkem-native; AWS enabled hybrid PQ TLS by default across its services in 2026) | BoringSSL-style QUIC *TLS* API only. A QUIC stack (ngtcp2, MIT) and new HTTP/3 glue would be needed | Yes | CMake, but AWS-LC ships generated build files that need no Perl or Go. libssl is C++ (Zig bundles libc++) | Unmeasured. Expected well under OpenSSL, but libc++ is pulled in | Apache-2.0 or ISC (new code), plus OpenSSL/SSLeay-derived files | TLS backend: about 1 week (OpenSSL-like API, so `openssl_shim.zig` adapts). HTTP/3 via ngtcp2: about 2–3 more weeks |
| BoringSSL | Yes, offered by default ("ssl: Support ML-KEM by default") | Same as AWS-LC (QUIC TLS API, needs ngtcp2) | Yes | Community `build.zig` ports exist (driven by sources.json) | Similar to AWS-LC | Mostly Apache-2.0 / ISC | Like AWS-LC. Google states no API stability or releases for outside users, so not recommended |
| wolfSSL | Yes (X25519MLKEM768, `--enable-mlkem`) | QUIC TLS API (`wolfSSL_set_quic_method`, used by ngtcp2 and curl). Needs ngtcp2 | Yes | autoconf/CMake; plain C, so a `build.zig` is feasible | Smallest of the full stacks (embedded focus), unmeasured | **GPLv3 or commercial** (USD 7,500 per product/SKU). Every distributed tracker binary would have to be GPLv3, which is incompatible with embedding it in non-GPL hosts | 1–2 weeks TLS, plus ngtcp2 for HTTP/3. Blocked on the licence decision |
| rustls-ffi + aws-lc-rs | Yes, preferred by default (`prefer-post-quantum`) | No QUIC in the C FFI. rustls' QUIC support is Rust-only (quinn) | Yes | No: it needs cargo plus CMake, and AWS-LC underneath | Unmeasured. Rust std plus AWS-LC | Apache-2.0 / MIT / ISC | Second toolchain in every build. Rejected under the "Rust only if it clearly wins" rule |
| s2n-tls | Yes | QUIC hooks are aimed at s2n-quic (Rust) | **No.** AWS documents hybrid PQ TLS in s2n-tls as Linux-only | CMake | – | Apache-2.0 | Not a fit for portable builds |
| Windows Schannel (OS TLS) | `x25519_mlkem768` exists, but only in recent Windows 11 / Server 2025 builds and is **disabled by default** (enabled by group policy or TLS cmdlets) | MsQuic uses Schannel on Windows | Windows only | System API via translate-c | About 0 (OS library) | OS component | 2–3 weeks for a third TLS backend. PQ depends on each host's OS build and admin policy, so we can't guarantee it |

Sources: [Mbed TLS roadmap](https://mbed-tls.readthedocs.io/en/latest/roadmap/),
[TF-PSA-Crypto releases](https://github.com/Mbed-TLS/TF-PSA-Crypto/releases),
[TrustedFirmware TSC update, Feb 2026](https://lists.trustedfirmware.org/archives/list/tsc@lists.trustedfirmware.org/thread/3PMZIZ25FQOI6WY4L4VTMCEFWH3HNFWI/),
[openssl-quic(7)](https://docs.openssl.org/master/man7/openssl-quic/),
[OpenSSL SSL_CTX_set1_groups_list (4.0)](https://docs.openssl.org/4.0/man3/SSL_CTX_set1_curves),
[openssl-users: 3.0 libcrypto.a size](https://mta.openssl.org/pipermail/openssl-users/2023-April/016258.html),
[openssl-users: static footprint](https://mta.openssl.org/pipermail/openssl-users/2021-September/014273.html),
[allyourcodebase/openssl](https://awesome.ecosyste.ms/projects/github.com%2Fallyourcodebase%2Fopenssl),
[AWS-LC README](https://github.com/aws/aws-lc), [AWS-LC LICENSE](https://github.com/aws/aws-lc/blob/main/LICENSE),
[BoringSSL "Support ML-KEM by default"](https://boringssl.googlesource.com/boringssl.git/+/e748facbaa5ef6e53aa51c68328e2b2245325e72%5E%21/),
[BoringSSL with the Zig build system](https://ziggit.dev/t/build-boringssl-in-fully-zig-build-system/14727),
[wolfSSL licensing](https://www.wolfssl.com/license/), [wolfSSL QUIC](https://www.wolfssl.com/documentation/manuals/wolfssl/quic_8h.html),
[wolfCrypt PQ](https://www.wolfssl.com/products/wolfcrypt-post-quantum/),
[rustls defaults](https://docs.rs/crate/rustls/latest/source/src/manual/defaults.rs),
[rustls-ffi options](https://docs.rs/crate/rustls-ffi/latest/source/cmake/options.cmake),
[AWS KMS hybrid PQ TLS (s2n-tls Linux-only)](https://docs.aws.amazon.com/kms/latest/developerguide/pqtls.html),
[Schannel supported groups](https://learn.microsoft.com/en-us/windows/win32/secauthn/tls-supported-groups-in-windows-11-24h2-and-later),
[RFC 10024](https://www.rfc-editor.org/rfc/rfc10024).

### Recommendation

1. **Make static OpenSSL 4 the portable post-quantum backend (opt-in).**
   Build OpenSSL 4 with `zig cc` for each target, `no-shared` and trimmed
   (no legacy, engine, DTLS, SRP, CMS, OCSP or TS), driven from `build.zig`.
   Link it statically when `-Dtls-backend=openssl` is combined with a
   cross target or a static build.
   * It is the only option that brings **both** PQ and HTTP/3 to Windows
     and aarch64.
   * It reuses the code that is already written and tested
     (`openssl_shim.zig`, `http3.zig`) instead of a third TLS backend or a
     second QUIC stack.
   * Its licence (Apache-2.0) matches the vendored libraries.
   * Windows work: port the HTTP/3 poll loop to Winsock (`WSAPoll`, socket
     handles) and set `SIO_UDP_CONNRESET` off as the OpenSSL QUIC docs
     advise.
   * The price is binary size: an estimated 2.5–4 MB more per binary. That
     doubles or triples today's size, so the option stays opt-in.
2. **Keep Mbed TLS as the small, classical default** for embedded and
   minimal builds, labelled as such in the build help and the
   administrator docs. Recheck at each TF-PSA-Crypto release and switch on
   PQ there when ML-KEM ships upstream.
3. **Not recommended now:**
   * wolfSSL: GPLv3, or a commercial licence per product.
   * BoringSSL: no stable API for outside users.
   * rustls-ffi: adds the Rust toolchain.
   * s2n-tls: no Windows.
   * Schannel: PQ off by default and tied to the host's OS build.
   * Our own ML-KEM group in Mbed TLS: a security-critical fork to maintain.

   AWS-LC is the fallback if measurement shows static OpenSSL 4 is too
   large: about the same TLS work, but HTTP/3 needs ngtcp2.

**Before committing:** measure. Download the OpenSSL 4.0.x and AWS-LC
release tarballs into a scratch directory, build each statically with
`zig cc` for the three targets, and record stripped ReleaseSmall tracker
sizes here.

## Measured sizes

**Historical.** These builds predate the switch from SQLite to libmdbx, so the
totals are too high for the current code. [Binary size](binary-size.md#current-x86_64-linux-sizes)
has newer totals. The table is kept to compare TLS and HTTP/3 options.

`-Doptimize=small`, stripped, measured on 2026-12-14 with Zig 0.17.1 and
OpenSSL 4.0.4. The native rows are glibc builds linked dynamically, and the
cross rows are static. The vendored C (Mbed TLS, nghttp3) is compiled with
`-ffunction-sections -fdata-sections` so unused library code is dropped at
link time.

| Target and flags | TLS | HTTP/3 | Size (bytes) | Runtime TLS dependency |
|---|---|---|---|---|
| native x86_64-linux (default: `-Dhttp3=true`) | OpenSSL | yes | 1,692,504 | libssl.so.4, libcrypto.so.4 |
| native x86_64-linux `-Dhttp3=false -Dtls-backend=openssl` | OpenSSL | no | 1,577,400 | libssl.so.4, libcrypto.so.4 |
| native x86_64-linux `-Dhttp3=false` | Mbed TLS | no | 1,781,104 | none (TLS static) |
| `-Dtarget=x86_64-linux` (cross default) | Mbed TLS | no | 1,838,248 | none |
| `-Dtarget=aarch64-linux` (cross default) | Mbed TLS | no | 1,726,768 | none |
| `-Dtarget=x86_64-windows` (cross default) | Mbed TLS | no | 2,240,000 | none |
| the three cross rows with `-Dtls12=false` | Mbed TLS, TLS 1.3 only | no | 1,823,272 / 1,713,200 / 2,224,128 | none |

* HTTP/3 (vendored nghttp3 1.20.0 plus the Zig glue) costs
  **+115,104 bytes (about 112 KiB)**.
* The system OpenSSL is 203,704 bytes smaller than static Mbed TLS on the
  same native target. The trade-off is a runtime dependency on OpenSSL 4.0
  (about 6.7 MiB of shared libraries that are normally already installed).
* Section GC for the vendored C saved 82–99 KB per target. The other TLS
  cuts are evaluated in [binary-size.md](binary-size.md#tls-size-work).
* Builds for constrained or embedded hosts that need no system libraries use
  `-Dhttp3=false -Dtls-backend=mbedtls` (the cross-build default), plus
  `-Dtls12=false` if legacy clients don't matter.
