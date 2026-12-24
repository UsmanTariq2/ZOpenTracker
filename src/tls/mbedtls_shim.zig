//! Mbed TLS backend, written in Zig over translate-c'd Mbed TLS 4.3 /
//! TF-PSA-Crypto 1.3 headers (same user config defines as the library
//! build, so struct layouts match). This is the static, portable backend:
//! Windows, cross and embedded builds, and every build with `-Dhttp3=false`
//! unless `-Dtls-backend=openssl` is chosen.
//!
//! It exposes the same `zot_tls_*` surface as openssl_shim.zig.
//! Key exchange is classical ECDHE only, because Mbed TLS 4.3 has no ML-KEM
//! TLS groups (see docs/transport.md).
const std = @import("std");
pub const c = @import("mbedtls_c");

comptime {
    if (!@hasDecl(c, "MBEDTLS_THREADING_C") or !@hasDecl(c, "MBEDTLS_THREADING_PTHREAD"))
        @compileError("concurrent tracker and management TLS workers require the PSA pthread backend");
    if (c.TF_PSA_CRYPTO_VERSION_NUMBER != 0x01030000)
        @compileError("refresh Mbed TLS and its pinned TF-PSA-Crypto 1.3.0 sources together");
}

/// Failures that are not the client's: memory ran out, or something else went
/// wrong inside the library.
pub const zot_tls_no_memory: c_int = c.PSA_ERROR_INSUFFICIENT_MEMORY;
pub const zot_tls_internal: c_int = c.MBEDTLS_ERR_SSL_INTERNAL_ERROR;

pub const ZOT_TLS_MIN_1_2: c_int = 12;
pub const ZOT_TLS_MIN_1_3: c_int = 13;

/// `-Dtls12=false` removes MBEDTLS_SSL_PROTO_TLS1_2 (see the user config).
pub const tls12_available = @hasDecl(c, "MBEDTLS_SSL_PROTO_TLS1_2");

/// See openssl_shim.zig.
pub const ZOT_TLS_WANT_READ = -2;
pub const ZOT_TLS_WANT_WRITE = -3;

pub const zot_tls_recv_fn = ?*const fn (?*anyopaque, [*c]u8, usize) callconv(.c) isize;
pub const zot_tls_send_fn = ?*const fn (?*anyopaque, [*c]const u8, usize) callconv(.c) isize;

pub const zot_tls_server = struct {
    config: c.mbedtls_ssl_config,
    certificate: c.mbedtls_x509_crt,
    private_key: c.mbedtls_pk_context,
};

pub const zot_tls_session = struct {
    ssl: c.mbedtls_ssl_context,
    io_context: ?*anyopaque,
    receive: *const fn (?*anyopaque, [*c]u8, usize) callconv(.c) isize,
    send: *const fn (?*anyopaque, [*c]const u8, usize) callconv(.c) isize,
};

var allocator = std.heap.c_allocator;

/// Takes memory from elsewhere than libc. Only before anything else here is
/// used, as what one allocator gave cannot go back to another. False if PSA is
/// initialised already, unless `own` is in use since before.
pub fn zot_tls_use_memory(own: std.mem.Allocator, calloc: *const Calloc, free: *const Free) bool {
    if (allocator.vtable == own.vtable) return true;
    // Only PSA tells whether it is in use. Before that, this call frees all it
    // allocates, so nothing of the old allocator is left.
    var byte: u8 = 0;
    if (c.psa_generate_random(&byte, 1) != c.PSA_ERROR_BAD_STATE) return false;
    allocator = own;
    _ = c.mbedtls_platform_set_calloc_free(calloc, free);
    return true;
}

pub const Calloc = fn (usize, usize) callconv(.c) ?*anyopaque;
pub const Free = fn (?*anyopaque) callconv(.c) void;

// Mbed TLS keeps these pointers, so they need static storage.
const tracker_ciphersuites = [_]c_int{
    c.MBEDTLS_TLS1_3_AES_128_GCM_SHA256,
    c.MBEDTLS_TLS1_3_CHACHA20_POLY1305_SHA256,
    c.MBEDTLS_TLS1_3_AES_256_GCM_SHA384,
    c.MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    c.MBEDTLS_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    c.MBEDTLS_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    c.MBEDTLS_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    c.MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    c.MBEDTLS_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    0,
};
const tracker_alpn = [_][*c]const u8{ "http/1.1", null };
const server_auth_oid = c.MBEDTLS_OID_SERVER_AUTH;

fn setError(code: c_int, buffer: [*c]u8, length: usize) void {
    if (buffer == null or length == 0) return;
    if (code == 0) {
        buffer[0] = 0;
        return;
    }
    if (code == zot_tls_no_memory) {
        // mbedtls_strerror does not know this one.
        _ = std.fmt.bufPrintSentinel(buffer[0..length], "not enough memory", .{}, 0) catch {};
        return;
    }
    c.mbedtls_strerror(code, buffer, length);
    buffer[length - 1] = 0;
}

fn psaReady() bool {
    return c.psa_crypto_init() == c.PSA_SUCCESS;
}

fn generateServerKey(key: *c.mbedtls_pk_context, key_id: *c.mbedtls_svc_key_id_t) c_int {
    var attributes = c.psa_key_attributes_init();
    key_id.* = c.MBEDTLS_SVC_KEY_ID_INIT;
    c.psa_set_key_type(&attributes, c.PSA_KEY_TYPE_ECC_KEY_PAIR(c.PSA_ECC_FAMILY_SECP_R1));
    c.psa_set_key_bits(&attributes, 256);
    c.psa_set_key_usage_flags(&attributes, c.PSA_KEY_USAGE_EXPORT | c.PSA_KEY_USAGE_SIGN_HASH);
    c.psa_set_key_algorithm(&attributes, c.PSA_ALG_ECDSA(c.PSA_ALG_SHA_256));
    const status = c.psa_generate_key(&attributes, key_id);
    c.psa_reset_key_attributes(&attributes);
    if (status != c.PSA_SUCCESS) return status;
    const result = c.mbedtls_pk_wrap_psa(key, key_id.*);
    if (result != 0) {
        _ = c.psa_destroy_key(key_id.*);
        key_id.* = c.MBEDTLS_SVC_KEY_ID_INIT;
    }
    return result;
}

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

/// One subjectAltName entry: iPAddress for IP literals, dNSName otherwise.
fn setIdentitySan(san: *c.mbedtls_x509_san_list, hostname: [*c]const u8, ip_address: *[16]u8) bool {
    if (hostname == null) return false;
    san.* = std.mem.zeroes(c.mbedtls_x509_san_list);
    const ip_length = c.mbedtls_x509_crt_parse_cn_inet_pton(hostname, ip_address);
    if (ip_length != 0) {
        san.node.type = c.MBEDTLS_X509_SAN_IP_ADDRESS;
        san.node.san.unstructured_name = .{ .tag = 0, .len = ip_length, .p = ip_address };
        return true;
    }
    const name = std.mem.span(hostname);
    if (!validDnsHostname(name)) return false;
    san.node.type = c.MBEDTLS_X509_SAN_DNS_NAME;
    san.node.san.unstructured_name = .{ .tag = 0, .len = name.len, .p = @constCast(name.ptr) };
    return true;
}

fn receiveAdapter(context: ?*anyopaque, buffer: [*c]u8, length: usize) callconv(.c) c_int {
    const session: *zot_tls_session = @ptrCast(@alignCast(context.?));
    const result = session.receive(session.io_context, buffer, length);
    if (result == ZOT_TLS_WANT_READ) return c.MBEDTLS_ERR_SSL_WANT_READ;
    if (result < 0) return c.MBEDTLS_ERR_NET_RECV_FAILED;
    if (@as(usize, @intCast(result)) > length or result > std.math.maxInt(i32)) return c.MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    return @intCast(result);
}

fn sendAdapter(context: ?*anyopaque, buffer: [*c]const u8, length: usize) callconv(.c) c_int {
    const session: *zot_tls_session = @ptrCast(@alignCast(context.?));
    const result = session.send(session.io_context, buffer, length);
    if (result == ZOT_TLS_WANT_READ) return c.MBEDTLS_ERR_SSL_WANT_WRITE;
    if (result < 0) return c.MBEDTLS_ERR_NET_SEND_FAILED;
    if (@as(usize, @intCast(result)) > length or result > std.math.maxInt(i32)) return c.MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    return @intCast(result);
}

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
        setError(c.MBEDTLS_ERR_SSL_BAD_INPUT_DATA, error_buffer, error_buffer_length);
        return null;
    }
    if (!psaReady()) {
        setError(c.MBEDTLS_ERR_SSL_HW_ACCEL_FAILED, error_buffer, error_buffer_length);
        return null;
    }
    const server = allocator.create(zot_tls_server) catch {
        setError(c.MBEDTLS_ERR_SSL_ALLOC_FAILED, error_buffer, error_buffer_length);
        return null;
    };
    c.mbedtls_ssl_config_init(&server.config);
    c.mbedtls_x509_crt_init(&server.certificate);
    c.mbedtls_pk_init(&server.private_key);
    const result = configureServer(server, certificate_chain_file, private_key_file, minimum_version);
    if (result != 0) {
        setError(result, error_buffer, error_buffer_length);
        zot_tls_server_destroy(server);
        return null;
    }
    // The library accepts any two files, and then every handshake fails.
    if (c.mbedtls_pk_check_pair(&server.certificate.pk, &server.private_key) != 0) {
        const message = "the private key does not belong to the certificate";
        if (error_buffer != null and error_buffer_length > message.len)
            @memcpy(error_buffer[0 .. message.len + 1], message ++ "\x00");
        zot_tls_server_destroy(server);
        return null;
    }
    setError(0, error_buffer, error_buffer_length);
    return server;
}

fn configureServer(
    server: *zot_tls_server,
    certificate_chain_file: [*c]const u8,
    private_key_file: [*c]const u8,
    minimum_version: c_int,
) c_int {
    var result = c.mbedtls_x509_crt_parse_file(&server.certificate, certificate_chain_file);
    if (result != 0) return result;
    result = c.mbedtls_pk_parse_keyfile(&server.private_key, private_key_file, null);
    if (result != 0) return result;
    result = c.mbedtls_ssl_config_defaults(&server.config, c.MBEDTLS_SSL_IS_SERVER, c.MBEDTLS_SSL_TRANSPORT_STREAM, c.MBEDTLS_SSL_PRESET_DEFAULT);
    if (result != 0) return result;
    c.mbedtls_ssl_conf_min_tls_version(&server.config, if (minimum_version == ZOT_TLS_MIN_1_3)
        c.MBEDTLS_SSL_VERSION_TLS1_3
    else
        c.MBEDTLS_SSL_VERSION_TLS1_2);
    c.mbedtls_ssl_conf_ciphersuites(&server.config, &tracker_ciphersuites);
    c.mbedtls_ssl_conf_tls13_key_exchange_modes(&server.config, c.MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_EPHEMERAL);
    result = c.mbedtls_ssl_conf_alpn_protocols(&server.config, @constCast(&tracker_alpn));
    if (result != 0) return result;
    return c.mbedtls_ssl_conf_own_cert(&server.config, &server.certificate, &server.private_key);
}

pub fn zot_tls_server_destroy(server: ?*zot_tls_server) void {
    const value = server orelse return;
    c.mbedtls_ssl_config_free(&value.config);
    c.mbedtls_x509_crt_free(&value.certificate);
    c.mbedtls_pk_free(&value.private_key);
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
        setError(c.MBEDTLS_ERR_SSL_BAD_INPUT_DATA, error_buffer, error_buffer_length);
        return null;
    }
    const session = allocator.create(zot_tls_session) catch {
        setError(c.MBEDTLS_ERR_SSL_ALLOC_FAILED, error_buffer, error_buffer_length);
        return null;
    };
    c.mbedtls_ssl_init(&session.ssl);
    session.io_context = io_context;
    session.receive = receive.?;
    session.send = send.?;
    const result = c.mbedtls_ssl_setup(&session.ssl, &server.?.config);
    if (result != 0) {
        setError(result, error_buffer, error_buffer_length);
        zot_tls_session_destroy(session);
        return null;
    }
    c.mbedtls_ssl_set_bio(&session.ssl, session, sendAdapter, receiveAdapter, null);
    setError(0, error_buffer, error_buffer_length);
    return session;
}

pub fn zot_tls_session_destroy(session: ?*zot_tls_session) void {
    const value = session orelse return;
    c.mbedtls_ssl_free(&value.ssl);
    allocator.destroy(value);
}

/// What an unfinished call waits for; null when it is finished or failed.
fn wants(result: c_int) ?c_int {
    return switch (result) {
        c.MBEDTLS_ERR_SSL_WANT_READ => ZOT_TLS_WANT_READ,
        c.MBEDTLS_ERR_SSL_WANT_WRITE => ZOT_TLS_WANT_WRITE,
        else => null,
    };
}

pub fn zot_tls_handshake(session: ?*zot_tls_session, error_buffer: [*c]u8, error_buffer_length: usize) c_int {
    const value = session orelse {
        setError(c.MBEDTLS_ERR_SSL_BAD_INPUT_DATA, error_buffer, error_buffer_length);
        return -1;
    };
    const result = c.mbedtls_ssl_handshake(&value.ssl);
    if (wants(result)) |want| return want;
    setError(result, error_buffer, error_buffer_length);
    return result;
}

pub fn zot_tls_read(
    session: ?*zot_tls_session,
    buffer: [*c]u8,
    length: usize,
    error_buffer: [*c]u8,
    error_buffer_length: usize,
) isize {
    if (session == null or buffer == null) {
        setError(c.MBEDTLS_ERR_SSL_BAD_INPUT_DATA, error_buffer, error_buffer_length);
        return -1;
    }
    const result = c.mbedtls_ssl_read(&session.?.ssl, buffer, length);
    if (wants(result)) |want| return want;
    if (result == c.MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
        setError(0, error_buffer, error_buffer_length);
        return 0;
    }
    setError(if (result < 0) result else 0, error_buffer, error_buffer_length);
    return result;
}

pub fn zot_tls_write(
    session: ?*zot_tls_session,
    buffer: [*c]const u8,
    length: usize,
    error_buffer: [*c]u8,
    error_buffer_length: usize,
) isize {
    if (session == null or buffer == null) {
        setError(c.MBEDTLS_ERR_SSL_BAD_INPUT_DATA, error_buffer, error_buffer_length);
        return -1;
    }
    const result = c.mbedtls_ssl_write(&session.?.ssl, buffer, length);
    if (wants(result)) |want| return want;
    setError(if (result < 0) result else 0, error_buffer, error_buffer_length);
    return result;
}

pub fn zot_tls_close_notify(session: ?*zot_tls_session) c_int {
    const value = session orelse return -1;
    return c.mbedtls_ssl_close_notify(&value.ssl);
}

pub fn zot_tls_version() [*c]const u8 {
    return c.MBEDTLS_VERSION_STRING_FULL;
}

pub fn zot_tls_key_exchange_groups() [*c]const u8 {
    // Mbed TLS 4.3 / TF-PSA-Crypto 1.3 ship no ML-KEM TLS groups, so this
    // backend is classical ECDHE only (preset default order).
    return "x25519,secp256r1,secp384r1";
}

pub fn zot_tls_session_group(session: ?*zot_tls_session) [*c]const u8 {
    _ = session;
    return "";
}

fn subjectName(buffer: *[260]u8, hostname: [*c]const u8) ?[*:0]const u8 {
    const text = std.fmt.bufPrintSentinel(buffer, "CN={s}", .{std.mem.span(hostname)}, 0) catch return null;
    return text.ptr;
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
    var san: c.mbedtls_x509_san_list = undefined;
    var ip_address: [16]u8 = undefined;
    var subject_buffer: [260]u8 = undefined;
    const invalid: c_int = c.MBEDTLS_ERR_X509_BAD_INPUT_DATA;
    if (!setIdentitySan(&san, hostname, &ip_address) or not_before == null or not_after == null or
        certificate_output == null or certificate_output_length == 0 or
        key_output == null or key_output_length == 0)
    {
        setError(invalid, error_buffer, error_buffer_length);
        return invalid;
    }
    const subject = subjectName(&subject_buffer, hostname) orelse {
        setError(invalid, error_buffer, error_buffer_length);
        return invalid;
    };
    @memset(certificate_output[0..certificate_output_length], 0);
    @memset(key_output[0..key_output_length], 0);

    var server_auth = std.mem.zeroes(c.mbedtls_asn1_sequence);
    server_auth.buf = .{ .tag = c.MBEDTLS_ASN1_OID, .len = server_auth_oid.len, .p = @constCast(server_auth_oid.ptr) };
    var key: c.mbedtls_pk_context = undefined;
    var certificate: c.mbedtls_x509write_cert = undefined;
    var key_id: c.mbedtls_svc_key_id_t = c.MBEDTLS_SVC_KEY_ID_INIT;
    c.mbedtls_pk_init(&key);
    c.mbedtls_x509write_crt_init(&certificate);
    const result: c_int = blk: {
        if (!psaReady()) break :blk c.MBEDTLS_ERR_SSL_HW_ACCEL_FAILED;
        var status = generateServerKey(&key, &key_id);
        if (status != 0) break :blk status;
        var serial: [16]u8 = undefined;
        if (c.psa_generate_random(&serial, serial.len) != c.PSA_SUCCESS) break :blk c.MBEDTLS_ERR_SSL_HW_ACCEL_FAILED;
        serial[0] = (serial[0] & 0x7f) | 0x01;
        c.mbedtls_x509write_crt_set_version(&certificate, c.MBEDTLS_X509_CRT_VERSION_3);
        c.mbedtls_x509write_crt_set_md_alg(&certificate, c.MBEDTLS_MD_SHA256);
        c.mbedtls_x509write_crt_set_subject_key(&certificate, &key);
        c.mbedtls_x509write_crt_set_issuer_key(&certificate, &key);
        status = c.mbedtls_x509write_crt_set_serial_raw(&certificate, &serial, serial.len);
        if (status != 0) break :blk status;
        status = c.mbedtls_x509write_crt_set_validity(&certificate, not_before, not_after);
        if (status != 0) break :blk status;
        status = c.mbedtls_x509write_crt_set_subject_name(&certificate, subject);
        if (status != 0) break :blk status;
        status = c.mbedtls_x509write_crt_set_issuer_name(&certificate, subject);
        if (status != 0) break :blk status;
        status = c.mbedtls_x509write_crt_set_basic_constraints(&certificate, 0, 0);
        if (status != 0) break :blk status;
        status = c.mbedtls_x509write_crt_set_key_usage(&certificate, c.MBEDTLS_X509_KU_DIGITAL_SIGNATURE);
        if (status != 0) break :blk status;
        status = c.mbedtls_x509write_crt_set_ext_key_usage(&certificate, &server_auth);
        if (status != 0) break :blk status;
        status = c.mbedtls_x509write_crt_set_subject_alternative_name(&certificate, &san);
        if (status != 0) break :blk status;
        status = c.mbedtls_pk_write_key_pem(&key, key_output, key_output_length);
        if (status != 0) break :blk status;
        break :blk c.mbedtls_x509write_crt_pem(&certificate, certificate_output, certificate_output_length);
    };
    c.mbedtls_x509write_crt_free(&certificate);
    c.mbedtls_pk_free(&key);
    _ = c.psa_destroy_key(key_id);
    setError(result, error_buffer, error_buffer_length);
    return result;
}
