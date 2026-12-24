//! Backend-neutral TLS facade over the zot_tls_* surface of the `tls_backend`
//! module: either mbedtls_shim.zig (vendored Mbed TLS, static, classical
//! ECDHE) or openssl_shim.zig (system OpenSSL 3.5+, X25519MLKEM768 hybrid
//! first), both Zig over translate-c'd headers; see
//! `-Dtls-backend` in build.zig and docs/transport.md.
const std = @import("std");
const heap = @import("../heap.zig");
const c = @import("tls_backend");

/// True when the linked backend is OpenSSL (post-quantum hybrid capable).
pub const is_openssl = @import("transport_options").tls_openssl;

/// False for Mbed TLS builds made with `-Dtls12=false` (TLS 1.3 only).
pub const tls12_available = c.tls12_available;

/// Lets Mbed TLS take its memory from the program's own allocator. Call it
/// before anything else in the process uses Mbed TLS, and before other threads
/// do. `TooLate` if PSA is initialised already; other uses go unnoticed. Calling
/// it again does no harm. OpenSSL keeps using libc, where it is no problem: only
/// the libc of static musl builds never finds all free memory.
pub fn useOwnMemory() error{TooLate}!void {
    if (comptime is_openssl) return;
    if (!c.zot_tls_use_memory(heap.allocator, heap.c.calloc, heap.c.free)) return error.TooLate;
}

/// For a thread that will use TLS, called while there is enough memory. OpenSSL
/// crashes if a thread runs out of memory before it has done anything else.
/// False if there was not enough. Sessions try again by themselves.
pub fn prepareThread() bool {
    return if (comptime is_openssl) c.prepareThread() else true;
}

var tls12_fallback_logged: std.atomic.Value(bool) = .init(false);

pub const MinimumVersion = enum(c_int) {
    tls1_2 = c.ZOT_TLS_MIN_1_2,
    tls1_3 = c.ZOT_TLS_MIN_1_3,
};

pub const Error = error{
    ConfigurationFailed,
    SessionFailed,
    HandshakeFailed,
    OutOfMemory,
    /// Something went wrong inside the library, and not because of the client.
    LibraryFailed,
    ReadFailed,
    WriteFailed,
    /// Repeat the call when the connection can be read, or written.
    WantRead,
    WantWrite,
};

/// What a `ReceiveFn` or `SendFn` returns instead of waiting.
pub const would_block: isize = c.ZOT_TLS_WANT_READ;

pub const error_buffer_length = 256;

pub const Server = struct {
    handle: *c.zot_tls_server,

    pub fn init(
        certificate_chain_file: [*:0]const u8,
        private_key_file: [*:0]const u8,
        minimum_version: MinimumVersion,
        error_buffer: *[error_buffer_length]u8,
    ) Error!Server {
        // A TLS 1.3-only build serves TLS 1.3 when tls1_2 is configured, so
        // the default configuration keeps working. It says so once.
        const effective: MinimumVersion = if (minimum_version == .tls1_2 and !tls12_available) effective: {
            if (!tls12_fallback_logged.swap(true, .monotonic))
                std.log.warn("This build supports TLS 1.3 only. Programs that need TLS 1.2 cannot connect; the standard build accepts both.", .{});
            break :effective .tls1_3;
        } else minimum_version;
        const handle = c.zot_tls_server_create(
            certificate_chain_file,
            private_key_file,
            @backingInt(effective),
            error_buffer,
            error_buffer.len,
        ) orelse return error.ConfigurationFailed;
        return .{ .handle = handle };
    }

    pub fn deinit(self: *Server) void {
        c.zot_tls_server_destroy(self.handle);
        self.* = undefined;
    }
};

pub const SharedServer = struct {
    allocator: std.mem.Allocator,
    server: Server,
    references: std.atomic.Value(usize) = .init(1),

    pub fn create(
        allocator: std.mem.Allocator,
        certificate_chain_file: [*:0]const u8,
        private_key_file: [*:0]const u8,
        minimum_version: MinimumVersion,
        error_buffer: *[error_buffer_length]u8,
    ) (std.mem.Allocator.Error || Error)!*SharedServer {
        const result = try allocator.create(SharedServer);
        errdefer allocator.destroy(result);
        result.* = .{
            .allocator = allocator,
            .server = try Server.init(
                certificate_chain_file,
                private_key_file,
                minimum_version,
                error_buffer,
            ),
        };
        return result;
    }

    pub fn acquire(self: *SharedServer) void {
        const previous = self.references.fetchAdd(1, .acquire);
        std.debug.assert(previous > 0);
    }

    pub fn release(self: *SharedServer) void {
        const previous = self.references.fetchSub(1, .acq_rel);
        std.debug.assert(previous > 0);
        if (previous != 1) return;
        const allocator = self.allocator;
        self.server.deinit();
        self.* = undefined;
        allocator.destroy(self);
    }
};

pub const ReceiveFn = *const fn (
    context: ?*anyopaque,
    buffer: [*c]u8,
    length: usize,
) callconv(.c) isize;

pub const SendFn = *const fn (
    context: ?*anyopaque,
    buffer: [*c]const u8,
    length: usize,
) callconv(.c) isize;

pub const Session = struct {
    handle: *c.zot_tls_session,
    owner: ?*SharedServer = null,

    pub fn init(
        server: *Server,
        context: ?*anyopaque,
        receive: ReceiveFn,
        send: SendFn,
        error_buffer: *[error_buffer_length]u8,
    ) Error!Session {
        const handle = c.zot_tls_session_create(
            server.handle,
            context,
            receive,
            send,
            error_buffer,
            error_buffer.len,
        ) orelse return error.SessionFailed;
        return .{ .handle = handle };
    }

    pub fn initShared(
        server: *SharedServer,
        context: ?*anyopaque,
        receive: ReceiveFn,
        send: SendFn,
        error_buffer: *[error_buffer_length]u8,
    ) Error!Session {
        server.acquire();
        errdefer server.release();
        var result = try init(
            &server.server,
            context,
            receive,
            send,
            error_buffer,
        );
        result.owner = server;
        return result;
    }

    pub fn deinit(self: *Session) void {
        c.zot_tls_session_destroy(self.handle);
        if (self.owner) |owner| owner.release();
        self.* = undefined;
    }

    pub fn handshake(
        self: *Session,
        error_buffer: *[error_buffer_length]u8,
    ) Error!void {
        const result = c.zot_tls_handshake(self.handle, error_buffer, error_buffer.len);
        try check(result);
        if (result != 0) return error.HandshakeFailed;
    }

    pub fn read(
        self: *Session,
        buffer: []u8,
        error_buffer: *[error_buffer_length]u8,
    ) Error!usize {
        const amount = c.zot_tls_read(
            self.handle,
            buffer.ptr,
            buffer.len,
            error_buffer,
            error_buffer.len,
        );
        try check(amount);
        if (amount < 0) return error.ReadFailed;
        return @intCast(amount);
    }

    /// At least one byte. After `WantRead` or `WantWrite`, the next call must
    /// have the same bytes.
    pub fn write(
        self: *Session,
        bytes: []const u8,
        error_buffer: *[error_buffer_length]u8,
    ) Error!usize {
        const amount = c.zot_tls_write(
            self.handle,
            bytes.ptr,
            bytes.len,
            error_buffer,
            error_buffer.len,
        );
        try check(amount);
        if (amount <= 0) return error.WriteFailed;
        return @intCast(amount);
    }

    fn check(result: isize) Error!void {
        if (result == c.zot_tls_no_memory) return error.OutOfMemory;
        if (result == c.zot_tls_internal) return error.LibraryFailed;
        if (result == c.ZOT_TLS_WANT_READ) return error.WantRead;
        if (result == c.ZOT_TLS_WANT_WRITE) return error.WantWrite;
    }

    pub fn closeNotify(self: *Session) void {
        _ = c.zot_tls_close_notify(self.handle);
    }

    /// Negotiated key exchange group (e.g. "X25519MLKEM768"), "" if unknown.
    pub fn group(self: *Session) []const u8 {
        return std.mem.span(c.zot_tls_session_group(self.handle));
    }
};

/// Configured key exchange groups in server preference order.
pub fn keyExchangeGroups() []const u8 {
    return std.mem.span(c.zot_tls_key_exchange_groups());
}

pub fn version() []const u8 {
    return std.mem.span(c.zot_tls_version());
}

pub fn validateFiles(
    allocator: std.mem.Allocator,
    certificate_chain_file: []const u8,
    private_key_file: []const u8,
    minimum_version: MinimumVersion,
    error_buffer: *[error_buffer_length]u8,
) (std.mem.Allocator.Error || Error)!void {
    const certificate = try allocator.dupeSentinel(
        u8,
        certificate_chain_file,
        0,
    );
    defer allocator.free(certificate);
    const private_key = try allocator.dupeSentinel(
        u8,
        private_key_file,
        0,
    );
    defer allocator.free(private_key);
    var server = try Server.init(
        certificate,
        private_key,
        minimum_version,
        error_buffer,
    );
    server.deinit();
}

pub fn generateSelfSigned(
    allocator: std.mem.Allocator,
    hostname: []const u8,
    not_before: *const [15:0]u8,
    not_after: *const [15:0]u8,
    certificate_output: []u8,
    key_output: []u8,
    error_buffer: *[error_buffer_length]u8,
) (std.mem.Allocator.Error || Error)!struct {
    certificate: []const u8,
    private_key: []const u8,
} {
    const hostname_z = try allocator.dupeSentinel(u8, hostname, 0);
    defer allocator.free(hostname_z);
    if (c.zot_tls_generate_self_signed(
        hostname_z,
        not_before,
        not_after,
        certificate_output.ptr,
        certificate_output.len,
        key_output.ptr,
        key_output.len,
        error_buffer,
        error_buffer.len,
    ) != 0) return error.ConfigurationFailed;
    return .{
        .certificate = std.mem.sliceTo(certificate_output, 0),
        .private_key = std.mem.sliceTo(key_output, 0),
    };
}

test "linked TLS backend version is the expected release" {
    if (is_openssl) {
        try std.testing.expect(std.mem.startsWith(u8, version(), "OpenSSL "));
        try std.testing.expect(std.mem.startsWith(u8, keyExchangeGroups(), "X25519MLKEM768,"));
    } else {
        try std.testing.expectEqualStrings("Mbed TLS 4.3.0", version());
    }
}

test "certificate lifecycle generates ECDSA PEM material with bounded inputs" {
    var error_buffer: [error_buffer_length]u8 = @splat(0);
    var certificate: [8192]u8 = undefined;
    var private_key: [4096]u8 = undefined;
    const generated = try generateSelfSigned(
        std.testing.allocator,
        "tracker.example.test",
        &([15:0]u8{
            '2', '0', '2', '6', '0', '1', '0', '1',
            '0', '0', '0', '0', '0', '0', 0,
        }),
        &([15:0]u8{
            '2', '0', '2', '7', '0', '1', '0', '1',
            '0', '0', '0', '0', '0', '0', 0,
        }),
        &certificate,
        &private_key,
        &error_buffer,
    );
    try std.testing.expect(std.mem.startsWith(
        u8,
        generated.certificate,
        "-----BEGIN CERTIFICATE-----",
    ));
    try std.testing.expect(std.mem.startsWith(
        u8,
        generated.private_key,
        "-----BEGIN EC PRIVATE KEY-----",
    ));
}

test "certificate lifecycle encodes IPv4 and IPv6 identities as IP SANs" {
    var error_buffer: [error_buffer_length]u8 = @splat(0);
    var certificate: [8192]u8 = undefined;
    var private_key: [4096]u8 = undefined;

    for ([_][]const u8{
        "192.0.2.15",
        "2400:adc5:176:5501::1",
    }) |address| {
        const generated = try generateSelfSigned(
            std.testing.allocator,
            address,
            &([15:0]u8{
                '2', '0', '2', '6', '0', '1', '0', '1',
                '0', '0', '0', '0', '0', '0', 0,
            }),
            &([15:0]u8{
                '2', '0', '2', '7', '0', '1', '0', '1',
                '0', '0', '0', '0', '0', '0', 0,
            }),
            &certificate,
            &private_key,
            &error_buffer,
        );
        // The DER must carry a [7] iPAddress SAN with the raw address bytes.
        const der = try pemBody(std.testing.allocator, generated.certificate);
        defer std.testing.allocator.free(der);
        const ip = try std.Io.net.IpAddress.parse(address, 0);
        var expected: [18]u8 = undefined;
        const raw: []const u8 = switch (ip) {
            .ip4 => |value| &value.bytes,
            .ip6 => |value| &value.bytes,
        };
        expected[0] = 0x87;
        expected[1] = @intCast(raw.len);
        @memcpy(expected[2..][0..raw.len], raw);
        try std.testing.expect(std.mem.find(u8, der, expected[0 .. raw.len + 2]) != null);
    }
}

fn pemBody(allocator: std.mem.Allocator, pem: []const u8) ![]u8 {
    const begin = (std.mem.find(u8, pem, "-----\n") orelse return error.InvalidPem) + 6;
    const end = std.mem.find(u8, pem, "-----END") orelse return error.InvalidPem;
    var text: std.ArrayList(u8) = .empty;
    defer text.deinit(allocator);
    for (pem[begin..end]) |byte| if (byte != '\n' and byte != '\r') try text.append(allocator, byte);
    const decoder = std.base64.standard.Decoder;
    const der = try allocator.alloc(u8, try decoder.calcSizeForSlice(text.items));
    errdefer allocator.free(der);
    try decoder.decode(der, text.items);
    return der;
}
