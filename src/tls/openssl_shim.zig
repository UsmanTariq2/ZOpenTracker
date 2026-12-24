//! OpenSSL TLS backend, written in Zig over translate-c'd OpenSSL headers.
//!
//! Selected with `-Dtls-backend=openssl` (the default when `-Dhttp3` is on).
//! It exposes the same `zot_tls_*` surface as the Mbed TLS backend so that
//! `mbedtls.zig` (the backend-neutral glue) compiles unchanged against
//! either one. It also exports `configureContext`/`loadIdentity`, which the
//! HTTP/3 engine uses so that TCP and QUIC share one TLS policy.
//!
//! Policy (identical in intent to the Mbed TLS backend):
//! - TLS 1.3 always; TLS 1.2 only with minimum_version == tls1_2, ECDHE+AEAD.
//! - Groups: X25519MLKEM768 (hybrid PQ) first, then X25519, P-256, P-384.
//! - Ephemeral-only TLS 1.3: no session tickets, no resumption, no 0-RTT.
//! - No renegotiation, no compression; ALPN "http/1.1" only.
const std = @import("std");
pub const c = @import("openssl_c");

comptime {
    if (c.OPENSSL_VERSION_NUMBER < 0x30500000)
        @compileError("the OpenSSL TLS backend requires OpenSSL 3.5+ (X25519MLKEM768)");
}

pub const ZOT_TLS_MIN_1_2: c_int = 12;
pub const ZOT_TLS_MIN_1_3: c_int = 13;

/// The OpenSSL backend always offers TLS 1.2 (the -Dtls12 option is Mbed TLS only).
pub const tls12_available = true;

/// One preference tuple: a client that already sent an X25519MLKEM768 key
/// share gets it without HelloRetryRequest; '?' tolerates providers (FIPS)
/// that lack a group.
pub const groups_list = "?X25519MLKEM768:X25519:?secp256r1:?secp384r1";
const tls13_suites = "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384";
const tls12_suites = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:" ++
    "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:" ++
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384";

/// SSL_OP_* are SSL_OP_BIT(n) macros, which translate-c renders with an
/// ill-typed shift; the bit numbers come from <openssl/ssl.h> (stable ABI).
const ssl_options: u64 = (1 << 14) | // SSL_OP_NO_TICKET
    (1 << 17) | // SSL_OP_NO_COMPRESSION
    (1 << 21) | // SSL_OP_PRIORITIZE_CHACHA
    (1 << 22) | // SSL_OP_SERVER_PREFERENCE (CIPHER_SERVER_PREFERENCE)
    (1 << 30); // SSL_OP_NO_RENEGOTIATION

/// Results besides success and failure: the call has to be repeated once the
/// connection can be read or written. The receive and send callbacks return
/// `ZOT_TLS_WANT_READ` when they would block, whichever of the two they are.
pub const ZOT_TLS_WANT_READ = -2;
pub const ZOT_TLS_WANT_WRITE = -3;
/// Failures that are not the client's: memory ran out, or something else went
/// wrong inside the library, often for the same reason.
pub const zot_tls_no_memory = -4;
pub const zot_tls_internal = -5;

pub const zot_tls_recv_fn = ?*const fn (?*anyopaque, [*c]u8, usize) callconv(.c) isize;
pub const zot_tls_send_fn = ?*const fn (?*anyopaque, [*c]const u8, usize) callconv(.c) isize;

pub const zot_tls_server = struct {
    context: *c.SSL_CTX,
};

pub const zot_tls_session = struct {
    ssl: *c.SSL,
    io_context: ?*anyopaque,
    receive: *const fn (?*anyopaque, [*c]u8, usize) callconv(.c) isize,
    send: *const fn (?*anyopaque, [*c]const u8, usize) callconv(.c) isize,
};

const allocator = std.heap.c_allocator;

// ---------------------------------------------------------------- errors

fn setMessage(buffer: [*c]u8, length: usize, message: []const u8) void {
    if (buffer == null or length == 0) return;
    const out = buffer[0..length];
    const amount = @min(message.len, length - 1);
    @memcpy(out[0..amount], message[0..amount]);
    out[amount] = 0;
}

fn setOpenSslError(buffer: [*c]u8, length: usize, fallback: []const u8) void {
    const code = c.ERR_peek_last_error();
    if (buffer != null and length != 0) {
        if (code == 0) setMessage(buffer, length, fallback) else c.ERR_error_string_n(code, buffer, length);
    }
    c.ERR_clear_error();
}

/// Describes a failed call and tells whose fault it was.
fn failure(buffer: [*c]u8, length: usize, fallback: []const u8) c_int {
    const last = c.ERR_peek_last_error();
    if (buffer != null and length != 0) {
        if (last == 0) setMessage(buffer, length, fallback) else c.ERR_error_string_n(last, buffer, length);
    }
    var result: c_int = -1;
    while (true) {
        const code = c.ERR_get_error();
        if (code == 0) return result;
        if (c.ERR_GET_REASON(code) == c.ERR_R_MALLOC_FAILURE) result = zot_tls_no_memory;
        if (result == -1 and c.ERR_FATAL_ERROR(code) != 0) result = zot_tls_internal;
    }
}

// ----------------------------------------------------------- memory shortage

/// OpenSSL loads the algorithms of a kind when the first of them is needed. One
/// that did not fit into memory then is missing for good (`ossl_method_construct`
/// notes that the kind is loaded either way), and every handshake fails.
fn loadAlgorithms() void {
    c.EVP_MD_do_all_provided(null, ignore(c.EVP_MD), null);
    c.EVP_CIPHER_do_all_provided(null, ignore(c.EVP_CIPHER), null);
    c.EVP_MAC_do_all_provided(null, ignore(c.EVP_MAC), null);
    c.EVP_KDF_do_all_provided(null, ignore(c.EVP_KDF), null);
    c.EVP_RAND_do_all_provided(null, ignore(c.EVP_RAND), null);
    c.EVP_KEYMGMT_do_all_provided(null, ignore(c.EVP_KEYMGMT), null);
    c.EVP_KEYEXCH_do_all_provided(null, ignore(c.EVP_KEYEXCH), null);
    c.EVP_KEM_do_all_provided(null, ignore(c.EVP_KEM), null);
    c.EVP_SIGNATURE_do_all_provided(null, ignore(c.EVP_SIGNATURE), null);
}

threadlocal var thread_ready = false;

/// Must be true before a thread uses OpenSSL otherwise. OpenSSL makes the list
/// of a thread's errors when it is needed. If there is no memory for it, that is
/// an error of its own, which needs the list, and so on until the stack is full.
///
/// Threads of the server call it when they start. For any other one it looks for
/// memory first, though another thread may still be faster to take that.
pub fn prepareThread() bool {
    if (thread_ready) return true;
    // Much more than the list takes.
    const room = std.c.malloc(16 * 1024);
    std.mem.doNotOptimizeAway(room);
    std.c.free(room orelse return false);
    // Making the list can also fail without a word, so try it.
    c.ERR_new();
    c.ERR_set_error(c.ERR_LIB_USER, 1, null);
    thread_ready = c.ERR_peek_error() != 0;
    c.ERR_clear_error();
    return thread_ready;
}

fn ignore(comptime Method: type) fn (?*Method, ?*anyopaque) callconv(.c) void {
    return struct {
        fn ignore(_: ?*Method, _: ?*anyopaque) callconv(.c) void {}
    }.ignore;
}

// ------------------------------------------------------------ shared policy

/// Apply the tracker TLS policy to a context. `quic` skips TLS 1.2 settings
/// (QUIC is TLS 1.3 only and ignores protocol version bounds).
pub fn configureContext(context: *c.SSL_CTX, minimum_version: c_int, quic: bool) bool {
    loadAlgorithms();
    if (!quic) {
        const floor: c_long = if (minimum_version == ZOT_TLS_MIN_1_3) c.TLS1_3_VERSION else c.TLS1_2_VERSION;
        if (c.SSL_CTX_ctrl(context, c.SSL_CTRL_SET_MIN_PROTO_VERSION, floor, null) != 1 or
            c.SSL_CTX_ctrl(context, c.SSL_CTRL_SET_MAX_PROTO_VERSION, c.TLS1_3_VERSION, null) != 1 or
            c.SSL_CTX_set_cipher_list(context, tls12_suites) != 1)
            return false;
    }
    _ = c.SSL_CTX_set_options(context, ssl_options);
    // Waiting connections keep no record buffers.
    if (!quic) _ = c.SSL_CTX_ctrl(context, c.SSL_CTRL_MODE, c.SSL_MODE_RELEASE_BUFFERS, null);
    if (c.SSL_CTX_set_num_tickets(context, 0) != 1 or
        c.SSL_CTX_set_max_early_data(context, 0) != 1 or
        c.SSL_CTX_set_ciphersuites(context, tls13_suites) != 1 or
        c.SSL_CTX_ctrl(context, c.SSL_CTRL_SET_GROUPS_LIST, 0, @constCast(groups_list)) != 1)
        return false;
    _ = c.SSL_CTX_ctrl(context, c.SSL_CTRL_SET_SESS_CACHE_MODE, c.SSL_SESS_CACHE_OFF, null);
    return true;
}

pub fn loadIdentity(context: *c.SSL_CTX, certificate_chain_file: [*:0]const u8, private_key_file: [*:0]const u8) bool {
    return c.SSL_CTX_use_certificate_chain_file(context, certificate_chain_file) == 1 and
        c.SSL_CTX_use_PrivateKey_file(context, private_key_file, c.SSL_FILETYPE_PEM) == 1 and
        c.SSL_CTX_check_private_key(context) == 1;
}

/// RFC 7301 server-side ALPN selection against one wire-format protocol.
pub fn selectAlpn(
    comptime wire: []const u8,
) fn (?*c.SSL, [*c][*c]const u8, [*c]u8, [*c]const u8, c_uint, ?*anyopaque) callconv(.c) c_int {
    return struct {
        fn select(
            _: ?*c.SSL,
            out: [*c][*c]const u8,
            out_length: [*c]u8,
            in: [*c]const u8,
            in_length: c_uint,
            _: ?*anyopaque,
        ) callconv(.c) c_int {
            var selected: [*c]u8 = null;
            if (c.SSL_select_next_proto(&selected, out_length, wire.ptr, wire.len, in, in_length) !=
                c.OPENSSL_NPN_NEGOTIATED)
                return c.SSL_TLSEXT_ERR_ALERT_FATAL;
            out.* = selected;
            return c.SSL_TLSEXT_ERR_OK;
        }
    }.select;
}

// ------------------------------------------------------------- stream BIO

var bio_method: std.atomic.Value(?*c.BIO_METHOD) = .init(null);

fn bioWrite(bio: ?*c.BIO, data: [*c]const u8, length: usize, written: [*c]usize) callconv(.c) c_int {
    c.BIO_clear_flags(bio, c.BIO_FLAGS_RWS | c.BIO_FLAGS_SHOULD_RETRY);
    const session: *zot_tls_session = @ptrCast(@alignCast(c.BIO_get_data(bio) orelse return 0));
    const result = session.send(session.io_context, data, length);
    if (result == ZOT_TLS_WANT_READ) c.BIO_set_flags(bio, c.BIO_FLAGS_WRITE | c.BIO_FLAGS_SHOULD_RETRY);
    if (result < 0 or @as(usize, @intCast(result)) > length) return 0;
    written.* = @intCast(result);
    return 1;
}

fn bioRead(bio: ?*c.BIO, data: [*c]u8, length: usize, read_bytes: [*c]usize) callconv(.c) c_int {
    c.BIO_clear_flags(bio, c.BIO_FLAGS_RWS | c.BIO_FLAGS_SHOULD_RETRY);
    const session: *zot_tls_session = @ptrCast(@alignCast(c.BIO_get_data(bio) orelse return 0));
    const result = session.receive(session.io_context, data, length);
    if (result == ZOT_TLS_WANT_READ) c.BIO_set_flags(bio, c.BIO_FLAGS_READ | c.BIO_FLAGS_SHOULD_RETRY);
    if (result <= 0 or @as(usize, @intCast(result)) > length) return 0;
    read_bytes.* = @intCast(result);
    return 1;
}

fn bioCtrl(_: ?*c.BIO, command: c_int, _: c_long, _: ?*anyopaque) callconv(.c) c_long {
    return switch (command) {
        c.BIO_CTRL_FLUSH, c.BIO_CTRL_PUSH, c.BIO_CTRL_POP => 1,
        else => 0,
    };
}

fn bioCreate(bio: ?*c.BIO) callconv(.c) c_int {
    c.BIO_set_init(bio, 1);
    return 1;
}

fn streamBioMethod() ?*c.BIO_METHOD {
    if (bio_method.load(.acquire)) |method| return method;
    const method = c.BIO_meth_new(c.BIO_get_new_index() | c.BIO_TYPE_SOURCE_SINK, "zopentracker-stream") orelse return null;
    if (c.BIO_meth_set_write_ex(method, bioWrite) != 1 or
        c.BIO_meth_set_read_ex(method, bioRead) != 1 or
        c.BIO_meth_set_ctrl(method, bioCtrl) != 1 or
        c.BIO_meth_set_create(method, bioCreate) != 1)
    {
        c.BIO_meth_free(method);
        return null;
    }
    if (bio_method.cmpxchgStrong(null, method, .acq_rel, .acquire)) |winner| {
        c.BIO_meth_free(method);
        return winner;
    }
    return method;
}

// ------------------------------------------------------------ server API

pub fn zot_tls_server_create(
    certificate_chain_file: [*c]const u8,
    private_key_file: [*c]const u8,
    minimum_version: c_int,
    error_buffer: [*c]u8,
    error_buffer_length: usize,
) ?*zot_tls_server {
    if (certificate_chain_file == null or private_key_file == null or
        (minimum_version != ZOT_TLS_MIN_1_2 and minimum_version != ZOT_TLS_MIN_1_3))
    {
        setMessage(error_buffer, error_buffer_length, "invalid TLS server arguments");
        return null;
    }
    if (!prepareThread()) {
        setMessage(error_buffer, error_buffer_length, "not enough memory");
        return null;
    }
    c.ERR_clear_error();
    const context = c.SSL_CTX_new(c.TLS_server_method()) orelse {
        setOpenSslError(error_buffer, error_buffer_length, "TLS context allocation failed");
        return null;
    };
    if (!configureContext(context, minimum_version, false) or
        !loadIdentity(context, certificate_chain_file, private_key_file))
    {
        setOpenSslError(error_buffer, error_buffer_length, "TLS configuration failed");
        c.SSL_CTX_free(context);
        return null;
    }
    c.SSL_CTX_set_alpn_select_cb(context, selectAlpn("\x08http/1.1"), null);
    const server = allocator.create(zot_tls_server) catch {
        c.SSL_CTX_free(context);
        setMessage(error_buffer, error_buffer_length, "out of memory");
        return null;
    };
    server.* = .{ .context = context };
    setMessage(error_buffer, error_buffer_length, "");
    return server;
}

pub fn zot_tls_server_destroy(server: ?*zot_tls_server) void {
    const value = server orelse return;
    c.SSL_CTX_free(value.context);
    allocator.destroy(value);
}

pub fn zot_tls_session_create(
    server: ?*zot_tls_server,
    io_context: ?*anyopaque,
    receive: zot_tls_recv_fn,
    send: zot_tls_send_fn,
    error_buffer: [*c]u8,
    error_buffer_length: usize,
) ?*zot_tls_session {
    if (server == null or receive == null or send == null) {
        setMessage(error_buffer, error_buffer_length, "invalid TLS session arguments");
        return null;
    }
    if (!prepareThread()) {
        setMessage(error_buffer, error_buffer_length, "not enough memory");
        return null;
    }
    const method = streamBioMethod() orelse {
        setMessage(error_buffer, error_buffer_length, "TLS BIO setup failed");
        return null;
    };
    const ssl = c.SSL_new(server.?.context) orelse {
        setOpenSslError(error_buffer, error_buffer_length, "TLS session setup failed");
        return null;
    };
    const bio = c.BIO_new(method) orelse {
        c.SSL_free(ssl);
        setOpenSslError(error_buffer, error_buffer_length, "TLS session setup failed");
        return null;
    };
    const session = allocator.create(zot_tls_session) catch {
        _ = c.BIO_free(bio);
        c.SSL_free(ssl);
        setMessage(error_buffer, error_buffer_length, "out of memory");
        return null;
    };
    session.* = .{ .ssl = ssl, .io_context = io_context, .receive = receive.?, .send = send.? };
    c.BIO_set_data(bio, session);
    c.SSL_set_bio(ssl, bio, bio);
    c.SSL_set_accept_state(ssl);
    setMessage(error_buffer, error_buffer_length, "");
    return session;
}

pub fn zot_tls_session_destroy(session: ?*zot_tls_session) void {
    const value = session orelse return;
    c.SSL_free(value.ssl);
    allocator.destroy(value);
}

/// What an unfinished call waits for; null when it failed.
fn wants(session: *zot_tls_session) ?c_int {
    return switch (c.SSL_get_error(session.ssl, 0)) {
        c.SSL_ERROR_WANT_READ => ZOT_TLS_WANT_READ,
        c.SSL_ERROR_WANT_WRITE => ZOT_TLS_WANT_WRITE,
        else => null,
    };
}

pub fn zot_tls_handshake(session: ?*zot_tls_session, error_buffer: [*c]u8, error_buffer_length: usize) c_int {
    const value = session orelse return -1;
    if (!prepareThread()) {
        setMessage(error_buffer, error_buffer_length, "not enough memory");
        return zot_tls_no_memory;
    }
    c.ERR_clear_error();
    if (c.SSL_accept(value.ssl) != 1) {
        if (wants(value)) |want| return want;
        return failure(error_buffer, error_buffer_length, "TLS handshake failed");
    }
    setMessage(error_buffer, error_buffer_length, "");
    return 0;
}

pub fn zot_tls_read(
    session: ?*zot_tls_session,
    buffer: [*c]u8,
    length: usize,
    error_buffer: [*c]u8,
    error_buffer_length: usize,
) isize {
    const value = session orelse return -1;
    if (!prepareThread()) {
        setMessage(error_buffer, error_buffer_length, "not enough memory");
        return zot_tls_no_memory;
    }
    c.ERR_clear_error();
    var amount: usize = 0;
    if (c.SSL_read_ex(value.ssl, buffer, length, &amount) == 1) {
        setMessage(error_buffer, error_buffer_length, "");
        return @intCast(amount);
    }
    if (wants(value)) |want| return want;
    if (c.SSL_get_error(value.ssl, 0) == c.SSL_ERROR_ZERO_RETURN) {
        setMessage(error_buffer, error_buffer_length, "");
        return 0;
    }
    return failure(error_buffer, error_buffer_length, "TLS read failed");
}

pub fn zot_tls_write(
    session: ?*zot_tls_session,
    buffer: [*c]const u8,
    length: usize,
    error_buffer: [*c]u8,
    error_buffer_length: usize,
) isize {
    const value = session orelse return -1;
    if (!prepareThread()) {
        setMessage(error_buffer, error_buffer_length, "not enough memory");
        return zot_tls_no_memory;
    }
    c.ERR_clear_error();
    var written: usize = 0;
    if (c.SSL_write_ex(value.ssl, buffer, length, &written) != 1) {
        if (wants(value)) |want| return want;
        return failure(error_buffer, error_buffer_length, "TLS write failed");
    }
    setMessage(error_buffer, error_buffer_length, "");
    return @intCast(written);
}

pub fn zot_tls_close_notify(session: ?*zot_tls_session) c_int {
    const value = session orelse return -1;
    if (!prepareThread()) return -1;
    c.ERR_clear_error();
    return if (c.SSL_shutdown(value.ssl) >= 0) 0 else -1;
}

pub fn zot_tls_version() [*c]const u8 {
    return c.OpenSSL_version(c.OPENSSL_VERSION);
}

pub fn zot_tls_key_exchange_groups() [*c]const u8 {
    return "X25519MLKEM768,X25519,secp256r1,secp384r1";
}

pub fn zot_tls_session_group(session: ?*zot_tls_session) [*c]const u8 {
    const value = session orelse return "";
    return c.SSL_get0_group_name(value.ssl) orelse "";
}

// ------------------------------------------- certificate lifecycle helpers

fn validDnsHostname(hostname: []const u8) bool {
    if (hostname.len == 0 or hostname.len > 253 or hostname[0] == '.' or
        hostname[hostname.len - 1] == '.' or hostname[hostname.len - 1] == '-')
        return false;
    var labels = std.mem.splitScalar(u8, hostname, '.');
    while (labels.next()) |label| {
        if (label.len == 0 or label.len > 63 or label[0] == '-' or label[label.len - 1] == '-')
            return false;
        for (label) |byte| if (!std.ascii.isAlphanumeric(byte) and byte != '-') return false;
    }
    return true;
}

/// "IP:<address>" or "DNS:<name>" subjectAltName value, null if invalid.
fn identitySan(hostname: []const u8, buffer: []u8) ?[:0]const u8 {
    if (std.Io.net.IpAddress.parse(hostname, 0)) |_| {
        return std.fmt.bufPrintSentinel(buffer, "IP:{s}", .{hostname}, 0) catch null;
    } else |_| {}
    if (!validDnsHostname(hostname)) return null;
    return std.fmt.bufPrintSentinel(buffer, "DNS:{s}", .{hostname}, 0) catch null;
}

fn bioContents(bio: *c.BIO) []const u8 {
    var data: [*c]u8 = null;
    const length = c.BIO_ctrl(bio, c.BIO_CTRL_INFO, 0, @ptrCast(&data));
    if (length <= 0 or data == null) return "";
    return data[0..@intCast(length)];
}

fn copyOut(bytes: []const u8, output: [*c]u8, output_length: usize) bool {
    if (bytes.len == 0 or bytes.len >= output_length) return false;
    @memcpy(output[0..bytes.len], bytes);
    output[bytes.len] = 0;
    return true;
}

/// SEC1 "BEGIN EC PRIVATE KEY" form, matching the Mbed TLS backend.
fn writeKeyPem(key: *c.EVP_PKEY, output: [*c]u8, output_length: usize) bool {
    const encoder = c.OSSL_ENCODER_CTX_new_for_pkey(key, c.EVP_PKEY_KEYPAIR, "PEM", "type-specific", null) orelse return false;
    defer c.OSSL_ENCODER_CTX_free(encoder);
    const bio = c.BIO_new(c.BIO_s_mem()) orelse return false;
    defer _ = c.BIO_free(bio);
    return c.OSSL_ENCODER_to_bio(encoder, bio) == 1 and copyOut(bioContents(bio), output, output_length);
}

fn generateP256() ?*c.EVP_PKEY {
    return c.EVP_PKEY_Q_keygen(null, null, "EC", @as([*c]const u8, "P-256"));
}

pub fn zot_tls_generate_self_signed(
    hostname: [*c]const u8,
    not_before: [*c]const u8,
    not_after: [*c]const u8,
    certificate_output: [*c]u8,
    certificate_output_length: usize,
    key_output: [*c]u8,
    key_output_length: usize,
    error_buffer: [*c]u8,
    error_buffer_length: usize,
) c_int {
    var san_buffer: [300]u8 = undefined;
    const san = if (hostname != null) identitySan(std.mem.span(hostname), &san_buffer) else null;
    if (san == null or not_before == null or not_after == null or
        std.mem.len(not_before) != 14 or std.mem.len(not_after) != 14 or
        certificate_output == null or certificate_output_length == 0 or
        key_output == null or key_output_length == 0)
    {
        setMessage(error_buffer, error_buffer_length, "invalid certificate identity");
        return -1;
    }
    @memset(certificate_output[0..certificate_output_length], 0);
    @memset(key_output[0..key_output_length], 0);
    if (!prepareThread()) {
        setMessage(error_buffer, error_buffer_length, "not enough memory");
        return -1;
    }
    c.ERR_clear_error();
    if (generateSelfSigned(hostname, san.?, not_before, not_after, certificate_output, certificate_output_length, key_output, key_output_length)) {
        setMessage(error_buffer, error_buffer_length, "");
        return 0;
    }
    setOpenSslError(error_buffer, error_buffer_length, "certificate generation failed");
    c.OPENSSL_cleanse(key_output, key_output_length);
    return -1;
}

fn generateSelfSigned(
    hostname: [*c]const u8,
    san: [:0]const u8,
    not_before: [*c]const u8,
    not_after: [*c]const u8,
    certificate_output: [*c]u8,
    certificate_output_length: usize,
    key_output: [*c]u8,
    key_output_length: usize,
) bool {
    var before: [16:0]u8 = undefined;
    var after: [16:0]u8 = undefined;
    _ = std.fmt.bufPrintSentinel(&before, "{s}Z", .{not_before[0..14]}, 0) catch return false;
    _ = std.fmt.bufPrintSentinel(&after, "{s}Z", .{not_after[0..14]}, 0) catch return false;
    const key = generateP256() orelse return false;
    defer c.EVP_PKEY_free(key);
    const certificate = c.X509_new() orelse return false;
    defer c.X509_free(certificate);
    const name = c.X509_NAME_new() orelse return false;
    defer c.X509_NAME_free(name);
    const start = c.ASN1_TIME_new() orelse return false;
    defer c.ASN1_TIME_free(start);
    const end = c.ASN1_TIME_new() orelse return false;
    defer c.ASN1_TIME_free(end);
    const bio = c.BIO_new(c.BIO_s_mem()) orelse return false;
    defer _ = c.BIO_free(bio);
    var serial_bytes: [16]u8 = undefined;
    if (c.RAND_bytes(&serial_bytes, serial_bytes.len) != 1) return false;
    serial_bytes[0] = (serial_bytes[0] & 0x7f) | 0x01;
    const serial = c.BN_bin2bn(&serial_bytes, serial_bytes.len, null) orelse return false;
    defer c.BN_free(serial);
    if (c.BN_to_ASN1_INTEGER(serial, c.X509_get_serialNumber(certificate)) == null or
        c.X509_set_version(certificate, c.X509_VERSION_3) != 1 or
        c.ASN1_TIME_set_string_X509(start, &before) != 1 or
        c.ASN1_TIME_set_string_X509(end, &after) != 1 or
        c.X509_set1_notBefore(certificate, start) != 1 or
        c.X509_set1_notAfter(certificate, end) != 1 or
        c.X509_NAME_add_entry_by_txt(name, "CN", c.MBSTRING_UTF8, hostname, -1, -1, 0) != 1 or
        c.X509_set_subject_name(certificate, name) != 1 or
        c.X509_set_issuer_name(certificate, name) != 1 or
        c.X509_set_pubkey(certificate, key) != 1)
        return false;
    var context: c.X509V3_CTX = std.mem.zeroes(c.X509V3_CTX);
    c.X509V3_set_ctx(&context, certificate, certificate, null, null, 0);
    for ([_]struct { nid: c_int, value: [*:0]const u8 }{
        .{ .nid = c.NID_basic_constraints, .value = "critical,CA:FALSE" },
        .{ .nid = c.NID_key_usage, .value = "critical,digitalSignature" },
        .{ .nid = c.NID_ext_key_usage, .value = "serverAuth" },
        .{ .nid = c.NID_subject_alt_name, .value = san.ptr },
    }) |entry| {
        const extension = c.X509V3_EXT_nconf_nid(null, &context, entry.nid, entry.value) orelse return false;
        defer c.X509_EXTENSION_free(extension);
        if (c.X509_add_ext(certificate, extension, -1) != 1) return false;
    }
    return c.X509_sign(certificate, key, c.EVP_sha256()) > 0 and
        c.PEM_write_bio_X509(bio, certificate) == 1 and
        copyOut(bioContents(bio), certificate_output, certificate_output_length) and
        writeKeyPem(key, key_output, key_output_length);
}
