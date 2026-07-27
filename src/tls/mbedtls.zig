const std = @import("std");
const c = @import("mbedtls_shim");

pub const MinimumVersion = enum(c_int) {
    tls1_2 = c.ZOT_TLS_MIN_1_2,
    tls1_3 = c.ZOT_TLS_MIN_1_3,
};

pub const Error = error{
    ConfigurationFailed,
    SessionFailed,
    HandshakeFailed,
    ReadFailed,
    WriteFailed,
};

pub const error_buffer_length = 256;

pub const Server = struct {
    handle: *c.zot_tls_server,

    pub fn init(
        certificate_chain_file: [*:0]const u8,
        private_key_file: [*:0]const u8,
        minimum_version: MinimumVersion,
        error_buffer: *[error_buffer_length]u8,
    ) Error!Server {
        const handle = c.zot_tls_server_create(
            certificate_chain_file,
            private_key_file,
            @intFromEnum(minimum_version),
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
        if (c.zot_tls_handshake(
            self.handle,
            error_buffer,
            error_buffer.len,
        ) != 0) return error.HandshakeFailed;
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
        if (amount < 0) return error.ReadFailed;
        return @intCast(amount);
    }

    pub fn writeAll(
        self: *Session,
        bytes: []const u8,
        error_buffer: *[error_buffer_length]u8,
    ) Error!void {
        var offset: usize = 0;
        while (offset < bytes.len) {
            const amount = c.zot_tls_write(
                self.handle,
                bytes[offset..].ptr,
                bytes.len - offset,
                error_buffer,
                error_buffer.len,
            );
            if (amount <= 0) return error.WriteFailed;
            offset += @intCast(amount);
        }
    }

    pub fn closeNotify(self: *Session) void {
        _ = c.zot_tls_close_notify(self.handle);
    }
};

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

pub fn inspectCertificate(
    allocator: std.mem.Allocator,
    certificate_file: []const u8,
    output: []u8,
    error_buffer: *[error_buffer_length]u8,
) (std.mem.Allocator.Error || Error)![]const u8 {
    const certificate = try allocator.dupeSentinel(
        u8,
        certificate_file,
        0,
    );
    defer allocator.free(certificate);
    const length = c.zot_tls_certificate_inspect(
        certificate,
        output.ptr,
        output.len,
        error_buffer,
        error_buffer.len,
    );
    if (length < 0) return error.ConfigurationFailed;
    return output[0..@intCast(length)];
}

pub fn generateCsr(
    allocator: std.mem.Allocator,
    hostname: []const u8,
    csr_output: []u8,
    key_output: []u8,
    error_buffer: *[error_buffer_length]u8,
) (std.mem.Allocator.Error || Error)!struct {
    csr: []const u8,
    private_key: []const u8,
} {
    const hostname_z = try allocator.dupeSentinel(u8, hostname, 0);
    defer allocator.free(hostname_z);
    if (c.zot_tls_generate_csr(
        hostname_z,
        csr_output.ptr,
        csr_output.len,
        key_output.ptr,
        key_output.len,
        error_buffer,
        error_buffer.len,
    ) != 0) return error.ConfigurationFailed;
    return .{
        .csr = std.mem.sliceTo(csr_output, 0),
        .private_key = std.mem.sliceTo(key_output, 0),
    };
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

test "linked Mbed TLS version is the pinned LTS release" {
    try std.testing.expectEqualStrings("Mbed TLS 4.1.1", version());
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

    var csr: [8192]u8 = undefined;
    const request = try generateCsr(
        std.testing.allocator,
        "tracker.example.test",
        &csr,
        &private_key,
        &error_buffer,
    );
    try std.testing.expect(std.mem.startsWith(
        u8,
        request.csr,
        "-----BEGIN CERTIFICATE REQUEST-----",
    ));
    try std.testing.expectError(
        error.ConfigurationFailed,
        generateCsr(
            std.testing.allocator,
            "bad/name",
            &csr,
            &private_key,
            &error_buffer,
        ),
    );
}

test "certificate lifecycle encodes IPv4 and IPv6 identities as IP SANs" {
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    var error_buffer: [error_buffer_length]u8 = @splat(0);
    var certificate: [8192]u8 = undefined;
    var private_key: [4096]u8 = undefined;
    var csr: [8192]u8 = undefined;
    var inspection_buffer: [8192]u8 = undefined;

    for ([_][]const u8{
        "192.0.2.15",
        "2400:adc5:176:5501::1",
    }, 0..) |address, index| {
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
        const certificate_path = try std.fmt.allocPrint(
            std.testing.allocator,
            ".zig-cache/tmp/{s}/address-{d}.pem",
            .{ &temporary.sub_path, index },
        );
        defer std.testing.allocator.free(certificate_path);
        try std.Io.Dir.cwd().writeFile(std.testing.io, .{
            .sub_path = certificate_path,
            .data = generated.certificate,
        });
        const inspection = try inspectCertificate(
            std.testing.allocator,
            certificate_path,
            &inspection_buffer,
            &error_buffer,
        );
        try std.testing.expect(std.mem.indexOf(
            u8,
            inspection,
            "iPAddress",
        ) != null);

        const request = try generateCsr(
            std.testing.allocator,
            address,
            &csr,
            &private_key,
            &error_buffer,
        );
        try std.testing.expect(std.mem.startsWith(
            u8,
            request.csr,
            "-----BEGIN CERTIFICATE REQUEST-----",
        ));
    }
}
