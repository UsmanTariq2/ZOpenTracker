const std = @import("std");

pub const max_response_bytes: usize = 128 * 1024;
pub const request_timeout_seconds: i64 = 10;

pub const Response = struct {
    status: std.http.Status,
    body: []const u8,
};

// Zig 0.17 validates DNS names separately from bracketed IPv6 literals.
// Return the unbracketed address for both the socket and TLS verifier.
fn endpointHost(uri: std.Uri, buffer: *[std.Io.net.HostName.max_len]u8) ![]const u8 {
    const component = uri.host orelse return error.InvalidEndpoint;
    const host = component.percent_encoded;
    if (host.len >= 2 and host[0] == '[' and host[host.len - 1] == ']') {
        const literal = host[1 .. host.len - 1];
        _ = std.Io.net.IpAddress.parseIp6(literal, 0) catch return error.InvalidEndpoint;
        return literal;
    }
    const name = std.Io.net.HostName.fromUri(uri, buffer) catch return error.InvalidEndpoint;
    return name.bytes;
}

pub fn validateEndpoint(endpoint: []const u8) !void {
    if (endpoint.len == 0 or endpoint.len > 2048)
        return error.InvalidEndpoint;
    const uri = std.Uri.parse(endpoint) catch return error.InvalidEndpoint;
    const scheme = uri.scheme;
    if (!std.mem.eql(u8, scheme, "http") and
        !std.mem.eql(u8, scheme, "https"))
        return error.InvalidEndpointScheme;
    if (uri.user != null or uri.password != null or uri.query != null or
        uri.fragment != null)
        return error.InvalidEndpoint;
    var host_buffer: [std.Io.net.HostName.max_len]u8 = undefined;
    _ = try endpointHost(uri, &host_buffer);
    const path = uri.path.percent_encoded;
    if (path.len != 0 and !std.mem.eql(u8, path, "/"))
        return error.InvalidEndpoint;
}

pub fn get(
    io: std.Io,
    allocator: std.mem.Allocator,
    endpoint: []const u8,
    path: []const u8,
    token: []const u8,
    ca_file: ?[]const u8,
    response_buffer: []u8,
) !Response {
    return request(
        io,
        allocator,
        endpoint,
        path,
        token,
        ca_file,
        .GET,
        null,
        null,
        response_buffer,
    );
}

pub fn post(
    io: std.Io,
    allocator: std.mem.Allocator,
    endpoint: []const u8,
    path: []const u8,
    token: []const u8,
    ca_file: ?[]const u8,
    idempotency_key: []const u8,
    body: []const u8,
    response_buffer: []u8,
) !Response {
    return request(
        io,
        allocator,
        endpoint,
        path,
        token,
        ca_file,
        .POST,
        idempotency_key,
        body,
        response_buffer,
    );
}

fn request(
    io: std.Io,
    allocator: std.mem.Allocator,
    endpoint: []const u8,
    path: []const u8,
    token: []const u8,
    ca_file: ?[]const u8,
    method: std.http.Method,
    idempotency_key: ?[]const u8,
    body: ?[]const u8,
    response_buffer: []u8,
) !Response {
    const Outcome = union(enum) {
        response: anyerror!Response,
        timeout: std.Io.Cancelable!void,
    };
    var outcomes: [2]Outcome = undefined;
    var selector = std.Io.Select(Outcome).init(io, &outcomes);
    try selector.concurrent(.response, requestImpl, .{
        io,
        allocator,
        endpoint,
        path,
        token,
        ca_file,
        method,
        idempotency_key,
        body,
        response_buffer,
    });
    errdefer selector.cancelDiscard();
    try selector.concurrent(.timeout, waitForTimeout, .{
        io,
        std.Io.Duration.fromSeconds(request_timeout_seconds),
    });
    defer selector.cancelDiscard();
    return switch (try selector.await()) {
        .response => |result| try result,
        .timeout => |result| {
            try result;
            return error.ManagementRequestTimedOut;
        },
    };
}

fn waitForTimeout(io: std.Io, duration: std.Io.Duration) std.Io.Cancelable!void {
    return io.sleep(duration, .awake);
}

fn requestImpl(
    io: std.Io,
    allocator: std.mem.Allocator,
    endpoint: []const u8,
    path: []const u8,
    token: []const u8,
    ca_file: ?[]const u8,
    method: std.http.Method,
    idempotency_key: ?[]const u8,
    body: ?[]const u8,
    response_buffer: []u8,
) !Response {
    try validateEndpoint(endpoint);
    if (ca_file != null) {
        const endpoint_uri = std.Uri.parse(endpoint) catch
            return error.InvalidEndpoint;
        if (!std.mem.eql(u8, endpoint_uri.scheme, "https"))
            return error.ManagementCaRequiresHttps;
    }
    if (!std.mem.startsWith(u8, path, "/admin/v1/"))
        return error.InvalidManagementPath;
    const bounded_response = response_buffer[0..@min(
        response_buffer.len,
        max_response_bytes,
    )];
    const endpoint_uri = std.Uri.parse(endpoint) catch
        return error.InvalidEndpoint;
    var host_buffer: [std.Io.net.HostName.max_len]u8 = undefined;
    const literal_host = try endpointHost(endpoint_uri, &host_buffer);
    const endpoint_port: u16 = endpoint_uri.port orelse
        if (std.mem.eql(u8, endpoint_uri.scheme, "https")) 443 else 80;
    if (std.Io.net.IpAddress.parse(
        literal_host,
        endpoint_port,
    )) |address| {
        return requestIpLiteral(
            io,
            allocator,
            endpoint_uri.scheme,
            literal_host,
            address,
            path,
            token,
            ca_file,
            method,
            idempotency_key,
            body,
            bounded_response,
        );
    } else |_| {}

    const base = std.mem.trimEnd(u8, endpoint, "/");
    const url = try std.fmt.allocPrint(allocator, "{s}{s}", .{ base, path });
    defer allocator.free(url);
    const authorization = try std.fmt.allocPrint(
        allocator,
        "Bearer {s}",
        .{token},
    );
    defer {
        @memset(authorization, 0);
        allocator.free(authorization);
    }
    var writer = std.Io.Writer.fixed(bounded_response);
    var http_client: std.http.Client = .{
        .allocator = allocator,
        .io = io,
    };
    defer http_client.deinit();
    if (ca_file) |ca_path| {
        if (!std.fs.path.isAbsolute(ca_path))
            return error.ManagementCaPathMustBeAbsolute;
        const now = std.Io.Clock.real.now(io);
        try http_client.ca_bundle.addCertsFromFilePathAbsolute(
            allocator,
            io,
            now,
            ca_path,
        );
        http_client.now = now;
    }
    var extra_headers_buffer: [1]std.http.Header = undefined;
    const extra_headers: []const std.http.Header = if (idempotency_key) |key| blk: {
        if (key.len == 0 or key.len > 128 or
            std.mem.findAny(u8, key, "\r\n") != null)
            return error.InvalidIdempotencyKey;
        extra_headers_buffer[0] = .{
            .name = "Idempotency-Key",
            .value = key,
        };
        break :blk &extra_headers_buffer;
    } else &.{};
    const result = try http_client.fetch(.{
        .location = .{ .url = url },
        .method = method,
        .payload = body,
        .response_writer = &writer,
        .keep_alive = false,
        .redirect_behavior = .unhandled,
        .headers = .{
            .authorization = .{ .override = authorization },
            .content_type = if (body != null)
                .{ .override = "application/json" }
            else
                .default,
        },
        .extra_headers = extra_headers,
    });
    return .{
        .status = result.status,
        .body = writer.buffered(),
    };
}

fn requestIpLiteral(
    io: std.Io,
    allocator: std.mem.Allocator,
    scheme: []const u8,
    host: []const u8,
    address: std.Io.net.IpAddress,
    path: []const u8,
    token: []const u8,
    ca_file: ?[]const u8,
    method: std.http.Method,
    idempotency_key: ?[]const u8,
    body: ?[]const u8,
    response_buffer: []u8,
) !Response {
    const idempotency_header = if (idempotency_key) |key| blk: {
        if (key.len == 0 or key.len > 128 or
            std.mem.findAny(u8, key, "\r\n") != null)
            return error.InvalidIdempotencyKey;
        break :blk try std.fmt.allocPrint(
            allocator,
            "Idempotency-Key: {s}\r\n",
            .{key},
        );
    } else null;
    defer if (idempotency_header) |header| allocator.free(header);
    const content_header = if (body) |payload|
        try std.fmt.allocPrint(
            allocator,
            "Content-Type: application/json\r\nContent-Length: {d}\r\n",
            .{payload.len},
        )
    else
        null;
    defer if (content_header) |header| allocator.free(header);
    const port = address.getPort();
    const host_header = if (std.mem.findScalar(u8, host, ':') != null)
        try std.fmt.allocPrint(allocator, "[{s}]:{d}", .{ host, port })
    else
        try std.fmt.allocPrint(allocator, "{s}:{d}", .{ host, port });
    defer allocator.free(host_header);
    const request_bytes = try std.fmt.allocPrint(
        allocator,
        "{s} {s} HTTP/1.1\r\nHost: {s}\r\n" ++
            "Authorization: Bearer {s}\r\n{s}{s}" ++
            "Connection: close\r\n\r\n{s}",
        .{
            @tagName(method),
            path,
            host_header,
            token,
            idempotency_header orelse "",
            content_header orelse "",
            body orelse "",
        },
    );
    defer {
        @memset(request_bytes, 0);
        allocator.free(request_bytes);
    }

    var stream = try address.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    var socket_read_buffer: [std.crypto.tls.Client.min_buffer_len]u8 =
        undefined;
    var socket_write_buffer: [std.crypto.tls.Client.min_buffer_len]u8 =
        undefined;
    var stream_reader = stream.reader(io, &socket_read_buffer);
    var stream_writer = stream.writer(io, &socket_write_buffer);
    if (std.mem.eql(u8, scheme, "http")) {
        try stream_writer.interface.writeAll(request_bytes);
        try stream_writer.interface.flush();
        return readLiteralResponse(
            &stream_reader.interface,
            response_buffer,
        );
    }

    var tls_read_buffer: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
    var tls_write_buffer: [std.crypto.tls.max_ciphertext_record_len]u8 =
        undefined;
    var entropy: [std.crypto.tls.Client.Options.entropy_len]u8 = undefined;
    io.random(&entropy);
    const now = std.Io.Clock.real.now(io);
    var ca_bundle = std.crypto.Certificate.Bundle.empty;
    defer ca_bundle.deinit(allocator);
    if (ca_file) |ca_path| {
        if (!std.fs.path.isAbsolute(ca_path))
            return error.ManagementCaPathMustBeAbsolute;
        try ca_bundle.addCertsFromFilePathAbsolute(
            allocator,
            io,
            now,
            ca_path,
        );
    } else {
        try ca_bundle.rescan(allocator, io, now);
    }
    var ca_lock: std.Io.RwLock = .init;
    var tls_client = try std.crypto.tls.Client.init(
        &stream_reader.interface,
        &stream_writer.interface,
        .{
            .host = .{ .explicit = host },
            .ca = .{ .bundle = .{
                .gpa = allocator,
                .io = io,
                .lock = &ca_lock,
                .bundle = &ca_bundle,
            } },
            .write_buffer = &tls_write_buffer,
            .read_buffer = &tls_read_buffer,
            .entropy = &entropy,
            .realtime_now = now,
            .allow_truncation_attacks = true,
        },
    );
    try tls_client.writer.writeAll(request_bytes);
    try tls_client.writer.flush();
    try stream_writer.interface.flush();
    return readLiteralResponse(&tls_client.reader, response_buffer);
}

fn readLiteralResponse(
    reader: *std.Io.Reader,
    response_buffer: []u8,
) !Response {
    var used: usize = 0;
    while (true) {
        if (parseLiteralResponse(response_buffer[0..used])) |response|
            return response;
        if (used == response_buffer.len)
            return error.ManagementResponseTooLarge;
        const amount = try reader.readSliceShort(response_buffer[used..]);
        if (amount == 0) return error.IncompleteManagementResponse;
        used += amount;
    }
}

fn parseLiteralResponse(bytes: []u8) ?Response {
    const marker = std.mem.find(u8, bytes, "\r\n\r\n") orelse
        return null;
    const header_end = marker + 4;
    if (header_end > 16 * 1024) return null;
    const first_line_end = std.mem.find(u8, bytes[0..marker], "\r\n") orelse
        return null;
    const first_line = bytes[0..first_line_end];
    if (first_line.len < 13 or
        !std.mem.startsWith(u8, first_line, "HTTP/1.1 ") or
        first_line[12] != ' ')
        return null;
    const status_number = std.fmt.parseInt(
        u10,
        first_line[9..12],
        10,
    ) catch return null;
    const status: std.http.Status = @fromBackingInt(@intCast(status_number));
    var content_length: ?usize = null;
    var lines = std.mem.splitSequence(
        u8,
        bytes[first_line_end + 2 .. marker],
        "\r\n",
    );
    while (lines.next()) |line| {
        const separator = std.mem.findScalar(u8, line, ':') orelse
            return null;
        const name = std.mem.trim(u8, line[0..separator], " \t");
        const value = std.mem.trim(u8, line[separator + 1 ..], " \t");
        if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            if (content_length != null) return null;
            content_length = std.fmt.parseInt(usize, value, 10) catch
                return null;
        }
    }
    const body_length = content_length orelse return null;
    const total_length = std.math.add(
        usize,
        header_end,
        body_length,
    ) catch return null;
    if (bytes.len < total_length) return null;
    return .{
        .status = status,
        .body = bytes[header_end..total_length],
    };
}

test "management endpoints reject ambiguous or credential-bearing URLs" {
    try validateEndpoint("http://[::1]:9090");
    try validateEndpoint("https://[2001:db8::1]:9443");
    try validateEndpoint("http://127.0.0.1:9090");
    try std.testing.expectError(error.InvalidEndpoint, validateEndpoint("https://[invalid]:9443"));
    try validateEndpoint("https://admin.example.test:9443/");
    try std.testing.expectError(
        error.InvalidEndpointScheme,
        validateEndpoint("ftp://admin.example.test"),
    );
    try std.testing.expectError(
        error.InvalidEndpoint,
        validateEndpoint("https://token@admin.example.test"),
    );
    try std.testing.expectError(
        error.InvalidEndpoint,
        validateEndpoint("https://admin.example.test/not-admin"),
    );
}

test "custom certificate authorities require HTTPS and absolute paths" {
    var response: [64]u8 = undefined;
    try std.testing.expectError(
        error.ManagementCaRequiresHttps,
        get(
            std.testing.io,
            std.testing.allocator,
            "http://[::1]:9090",
            "/admin/v1/health",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" ++
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "C:\\test-ca.pem",
            &response,
        ),
    );
}

test "literal endpoint response parser obeys declared body length" {
    var complete = [_]u8{
        'H', 'T', 'T',  'P',  '/', '1', '.', '1', ' ',  '2',  '0',  '0',  ' ',
        'O', 'K', '\r', '\n', 'C', 'o', 'n', 't', 'e',  'n',  't',  '-',  'L',
        'e', 'n', 'g',  't',  'h', ':', ' ', '2', '\r', '\n', '\r', '\n', '{',
        '}',
    };
    const response = parseLiteralResponse(&complete).?;
    try std.testing.expectEqual(std.http.Status.ok, response.status);
    try std.testing.expectEqualStrings("{}", response.body);
    try std.testing.expect(parseLiteralResponse(
        complete[0 .. complete.len - 1],
    ) == null);
}
