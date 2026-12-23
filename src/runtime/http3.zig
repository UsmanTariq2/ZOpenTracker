//! HTTP/3 server engine in Zig: OpenSSL (4.0+) server-side QUIC plus the
//! vendored nghttp3 (HTTP/3 framing, QPACK), both consumed through
//! translate-c. See docs/transport.md for the design.
//!
//! The engine only does transport. Each complete request becomes an
//! HTTP/1.1 message that goes to `Handler.handle`, which returns an
//! HTTP/1.1 response. The engine maps that response back to HTTP/3, so
//! announce, scrape and management behave byte for byte as on TCP.
//!
//! Event loop (application driven, nonblocking, one thread per listener):
//!   poll(udp fd, min(caller timeout, QUIC timer))
//!   SSL_handle_events(listener)           QUIC I/O, timers, handshakes
//!   SSL_accept_connection(NO_BLOCK)       admit or refuse new connections
//!   per connection: accept streams, SSL_read_ex -> nghttp3_conn_read_stream,
//!   run complete requests, nghttp3_conn_writev_stream -> SSL_write_ex2.
//!
//! OpenSSL copies stream data into its own send buffers, so written bytes
//! are acknowledged to nghttp3 right away. Response bodies stay owned by
//! the request until the stream is collected.
//!
//! With `-Dhttp3=false` everything compiles to stubs that report
//! `error.Http3Unavailable`.
const std = @import("std");
const builtin = @import("builtin");
const listener = @import("listener.zig");
const address_boundary = @import("address.zig");
const connection_queue = @import("connection_queue.zig");

pub const enabled = @import("transport_options").http3;
const tls = if (enabled) @import("tls_backend") else struct {};
const c = if (enabled) tls.c else struct {};
const ng = if (enabled) @import("nghttp3_c") else struct {};

pub const error_buffer_length = 256;
const max_head_bytes = 16 * 1024;
const max_streams_per_connection = 128;
const read_chunk = 16 * 1024;
const max_response_fields = 32;

pub const Options = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    bind: []const u8,
    port: u16,
    ipv6_only: bool,
    certificate_chain_file: [:0]const u8,
    private_key_file: [:0]const u8,
    max_connections: u32,
    /// Connections one network may have at a time.
    max_network_connections: u32 = std.math.maxInt(u32),
    /// How long a connection may stay without a request. OpenSSL refuses to
    /// change QUIC's own limit of 30 seconds of silence on the server side.
    idle_timeout_milliseconds: u32 = 30_000,
    max_request_bytes: usize,
};

/// Callbacks run synchronously on the engine thread.
pub const Handler = struct {
    context: *anyopaque,
    /// Return false to refuse a new QUIC connection (rate limits, overload).
    admit: *const fn (context: *anyopaque, peer: std.Io.net.IpAddress) bool,
    /// Serve one rendered HTTP/1.1 request. Return the HTTP/1.1 response,
    /// allocated with `Options.allocator` (the engine frees it), or null to
    /// reset the stream.
    handle: *const fn (
        context: *anyopaque,
        peer: std.Io.net.IpAddress,
        request: []const u8,
    ) ?[]u8,
};

pub const Stats = struct {
    connections_accepted: u64 = 0,
    connections_refused: u64 = 0,
    requests: u64 = 0,
    request_errors: u64 = 0,
    active_connections: u64 = 0,
};

pub const Server = struct {
    engine: if (enabled) *Engine else void,

    pub fn create(
        options: Options,
        handler: *Handler,
        error_buffer: *[error_buffer_length]u8,
    ) error{ Http3Unavailable, Http3StartFailed }!Server {
        if (!enabled) return error.Http3Unavailable;
        return .{ .engine = Engine.create(options, handler, error_buffer) catch
            return error.Http3StartFailed };
    }

    pub fn poll(self: *Server, timeout_milliseconds: u31) !void {
        if (!enabled) return;
        try self.engine.poll(timeout_milliseconds);
    }

    pub fn reload(
        self: *Server,
        certificate_chain_file: [:0]const u8,
        private_key_file: [:0]const u8,
        error_buffer: *[error_buffer_length]u8,
    ) !void {
        if (!enabled) return;
        try self.engine.reload(certificate_chain_file, private_key_file, error_buffer);
    }

    pub fn stats(self: *const Server) Stats {
        if (!enabled) return .{};
        return self.engine.stats;
    }

    /// Response bytes that clients have not taken yet.
    pub fn bufferedBytes(self: *const Server) usize {
        return if (enabled) self.engine.buffered_bytes else 0;
    }

    pub fn deinit(self: *Server) void {
        if (enabled) self.engine.destroy();
        self.* = undefined;
    }
};

pub fn nghttp3Version() []const u8 {
    if (!enabled) return "";
    const info = ng.nghttp3_version(0) orelse return "";
    return std.mem.span(info.*.version_str);
}

/// RFC 7838 Alt-Svc value advertising h3 on `port` (same host).
pub fn altSvcValue(buffer: []u8, port: u16, max_age_seconds: u32) []const u8 {
    return std.fmt.bufPrint(buffer, "h3=\":{d}\"; ma={d}", .{ port, max_age_seconds }) catch unreachable;
}

// =================================================================== engine

const StreamFlags = packed struct {
    read_done: bool = false,
    write_done: bool = false,
    local: bool = false,
    request_ready: bool = false,
    h3_closed: bool = false,
    blocked: bool = false,
};

const Request = struct {
    method: [16]u8 = undefined,
    method_len: usize = 0,
    path: std.ArrayList(u8) = .empty,
    has_path: bool = false,
    authority: std.ArrayList(u8) = .empty,
    has_authority: bool = false,
    head: std.ArrayList(u8) = .empty,
    body: std.ArrayList(u8) = .empty,
    too_large: bool = false,
    invalid: bool = false,
    response: []u8 = &.{},
    body_offset: usize = 0,
    body_sent: bool = false,

    /// The response is not included: see `Engine.setResponse`.
    fn deinit(self: *Request, allocator: std.mem.Allocator) void {
        self.path.deinit(allocator);
        self.authority.deinit(allocator);
        self.head.deinit(allocator);
        self.body.deinit(allocator);
    }

    fn methodName(self: *const Request) []const u8 {
        return self.method[0..self.method_len];
    }
};

const Stream = struct {
    id: i64,
    ssl: *c.SSL,
    flags: StreamFlags = .{},
    request: ?*Request = null,
};

const Connection = struct {
    engine: *Engine,
    ssl: *c.SSL,
    h3: ?*ng.nghttp3_conn = null,
    streams: std.ArrayList(Stream) = .empty,
    closing: bool = false,
    closing_since_ns: u64 = 0,
    network: u64,
    /// When the latest request arrived, or the connection itself.
    active_ns: u64,
    /// When a request was last under way, for the idle timeout. An unfinished
    /// one does not count for `active_ns`, so it can't hold a place.
    busy_ns: u64,
    dead: bool = false,

    fn find(self: *Connection, id: i64) ?*Stream {
        for (self.streams.items) |*entry| if (entry.id == id) return entry;
        return null;
    }

    fn requestFor(self: *Connection, id: i64) ?*Request {
        const entry = self.find(id) orelse return null;
        if (entry.request == null) {
            const request = self.engine.allocator.create(Request) catch return null;
            request.* = .{};
            entry.request = request;
        }
        return entry.request;
    }

    fn addStream(self: *Connection, ssl: *c.SSL, flags: StreamFlags) ?*Stream {
        if (self.streams.items.len == max_streams_per_connection) return null;
        self.streams.append(self.engine.allocator, .{
            .id = @intCast(c.SSL_get_stream_id(ssl)),
            .ssl = ssl,
            .flags = flags,
        }) catch return null;
        _ = c.SSL_ctrl(ssl, c.SSL_CTRL_MODE, c.SSL_MODE_ENABLE_PARTIAL_WRITE, null);
        return &self.streams.items[self.streams.items.len - 1];
    }

    fn freeRequest(self: *Connection, entry: *Stream) void {
        const request = entry.request orelse return;
        self.engine.setResponse(request, &.{});
        request.deinit(self.engine.allocator);
        self.engine.allocator.destroy(request);
        entry.request = null;
    }

    fn freeStream(self: *Connection, entry: *Stream) void {
        self.freeRequest(entry);
        c.SSL_free(entry.ssl);
    }

    fn destroy(self: *Connection) void {
        for (self.streams.items) |*entry| self.freeStream(entry);
        self.streams.deinit(self.engine.allocator);
        ng.nghttp3_conn_del(self.h3);
        c.SSL_free(self.ssl);
        self.engine.allocator.destroy(self);
    }

    fn idleTooLong(self: *Connection) bool {
        const now = monotonicNanoseconds();
        for (self.streams.items) |entry| {
            // A request, or an answer that its client does not have yet.
            if (!entry.flags.local and isBidi(entry.id)) {
                self.busy_ns = now;
                return false;
            }
        }
        return now - @max(self.busy_ns, self.active_ns) >= @as(u64, self.engine.options.idle_timeout_milliseconds) * std.time.ns_per_ms;
    }

    fn beginClose(self: *Connection, code: u64, reason: [*:0]const u8) void {
        if (self.closing) return;
        self.closing = true;
        self.closing_since_ns = monotonicNanoseconds();
        var args: c.SSL_SHUTDOWN_EX_ARGS = .{ .quic_error_code = code, .quic_reason = reason };
        _ = c.SSL_shutdown_ex(self.ssl, c.SSL_SHUTDOWN_FLAG_NO_BLOCK, &args, @sizeOf(c.SSL_SHUTDOWN_EX_ARGS));
    }
};

fn isBidi(id: i64) bool {
    return id & 0x2 == 0;
}

fn monotonicNanoseconds() u64 {
    var now: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &now);
    return @as(u64, @intCast(now.sec)) * std.time.ns_per_s + @as(u64, @intCast(now.nsec));
}

fn appendBounded(list: *std.ArrayList(u8), allocator: std.mem.Allocator, bytes: []const u8, limit: usize) bool {
    if (list.items.len + bytes.len > limit) return false;
    list.appendSlice(allocator, bytes) catch return false;
    return true;
}

/// Validated UDP path address of a QUIC connection, as IPv6 (IPv4 peers
/// become ::ffff:a.b.c.d; address.fromSocket canonicalizes them later).
fn peerOf(ssl: *c.SSL) std.Io.net.IpAddress {
    var bytes: [16]u8 = @splat(0);
    var port: u16 = 0;
    if (c.BIO_ADDR_new()) |address| {
        defer c.BIO_ADDR_free(address);
        if (c.SSL_get_peer_addr(ssl, address) == 1) {
            var raw: [16]u8 = undefined;
            var length: usize = 0;
            const family = c.BIO_ADDR_family(address);
            if (c.BIO_ADDR_rawaddress(address, &raw, &length) == 1) {
                if (family == c.AF_INET and length == 4) {
                    bytes[10] = 0xff;
                    bytes[11] = 0xff;
                    @memcpy(bytes[12..16], raw[0..4]);
                } else if (family == c.AF_INET6 and length == 16) {
                    bytes = raw;
                }
            }
            port = std.mem.bigToNative(u16, c.BIO_ADDR_rawport(address));
        }
    }
    return .{ .ip6 = .{ .bytes = bytes, .port = port, .flow = 0, .interface = .none } };
}

// -------------------------------------------------------- nghttp3 callbacks

fn connectionOf(user_data: ?*anyopaque) *Connection {
    return @ptrCast(@alignCast(user_data.?));
}

fn onRecvHeader(
    _: ?*ng.nghttp3_conn,
    stream_id: i64,
    _: i32,
    name_buffer: ?*ng.nghttp3_rcbuf,
    value_buffer: ?*ng.nghttp3_rcbuf,
    _: u8,
    user_data: ?*anyopaque,
    _: ?*anyopaque,
) callconv(.c) c_int {
    const conn = connectionOf(user_data);
    const allocator = conn.engine.allocator;
    const request = conn.requestFor(stream_id) orelse return ng.NGHTTP3_ERR_CALLBACK_FAILURE;
    const name_vec = ng.nghttp3_rcbuf_get_buf(name_buffer);
    const value_vec = ng.nghttp3_rcbuf_get_buf(value_buffer);
    const name = name_vec.base[0..name_vec.len];
    const value = value_vec.base[0..value_vec.len];
    // Defence in depth: nghttp3 validates fields, but nothing that could
    // split the synthesized HTTP/1.1 message may pass.
    if (std.mem.indexOfAny(u8, value, "\r\n\x00") != null) {
        request.invalid = true;
        return 0;
    }
    if (name.len > 0 and name[0] == ':') {
        if (std.mem.eql(u8, name, ":method")) {
            if (value.len == 0 or value.len > request.method.len) {
                request.invalid = true;
            } else {
                @memcpy(request.method[0..value.len], value);
                request.method_len = value.len;
            }
        } else if (std.mem.eql(u8, name, ":path")) {
            request.path.clearRetainingCapacity();
            request.has_path = value.len > 0 and value[0] == '/' and
                appendBounded(&request.path, allocator, value, max_head_bytes);
            if (!request.has_path) request.invalid = true;
        } else if (std.mem.eql(u8, name, ":authority")) {
            request.authority.clearRetainingCapacity();
            request.has_authority = appendBounded(&request.authority, allocator, value, 1024);
            if (!request.has_authority) request.invalid = true;
        }
        // :scheme and :protocol carry nothing the HTTP/1.1 handlers need.
        return 0;
    }
    // Our synthesized Host and Content-Length win. nghttp3 has already
    // rejected connection-specific fields (RFC 9114 section 4.2).
    if (std.mem.eql(u8, name, "content-length") or std.mem.eql(u8, name, "host")) return 0;
    if (!appendBounded(&request.head, allocator, name, max_head_bytes) or
        !appendBounded(&request.head, allocator, ": ", max_head_bytes) or
        !appendBounded(&request.head, allocator, value, max_head_bytes) or
        !appendBounded(&request.head, allocator, "\r\n", max_head_bytes))
        request.too_large = true;
    return 0;
}

fn onRecvData(
    _: ?*ng.nghttp3_conn,
    stream_id: i64,
    data: [*c]const u8,
    length: usize,
    user_data: ?*anyopaque,
    _: ?*anyopaque,
) callconv(.c) c_int {
    const conn = connectionOf(user_data);
    const request = conn.requestFor(stream_id) orelse return ng.NGHTTP3_ERR_CALLBACK_FAILURE;
    if (!request.too_large and
        !appendBounded(&request.body, conn.engine.allocator, data[0..length], conn.engine.options.max_request_bytes))
        request.too_large = true;
    return 0;
}

fn onEndStream(_: ?*ng.nghttp3_conn, stream_id: i64, user_data: ?*anyopaque, _: ?*anyopaque) callconv(.c) c_int {
    const conn = connectionOf(user_data);
    if (conn.find(stream_id)) |entry| {
        if (conn.requestFor(stream_id) != null) entry.flags.request_ready = true;
    }
    return 0;
}

fn onStreamClose(_: ?*ng.nghttp3_conn, stream_id: i64, _: u64, user_data: ?*anyopaque, _: ?*anyopaque) callconv(.c) c_int {
    const conn = connectionOf(user_data);
    if (conn.find(stream_id)) |entry| entry.flags.h3_closed = true;
    return 0;
}

fn onResetStream(_: ?*ng.nghttp3_conn, stream_id: i64, code: u64, user_data: ?*anyopaque, _: ?*anyopaque) callconv(.c) c_int {
    const conn = connectionOf(user_data);
    if (conn.find(stream_id)) |entry| {
        var args: c.SSL_STREAM_RESET_ARGS = .{ .quic_error_code = code };
        _ = c.SSL_stream_reset(entry.ssl, &args, @sizeOf(c.SSL_STREAM_RESET_ARGS));
        entry.flags.write_done = true;
    }
    return 0;
}

/// nghttp3 refuses the rest of a stream. If it is a request, `collectStreams`
/// frees it, and OpenSSL then tells the client to stop. A unidirectional
/// stream stays until the connection ends, unread.
fn onStopSending(_: ?*ng.nghttp3_conn, stream_id: i64, _: u64, user_data: ?*anyopaque, _: ?*anyopaque) callconv(.c) c_int {
    const conn = connectionOf(user_data);
    if (conn.find(stream_id)) |entry| entry.flags.read_done = true;
    return 0;
}

fn onRand(destination: [*c]u8, length: usize) callconv(.c) void {
    if (c.RAND_bytes(destination, @intCast(length)) != 1) @memset(destination[0..length], 0);
}

fn readResponseBody(
    _: ?*ng.nghttp3_conn,
    stream_id: i64,
    vec: [*c]ng.nghttp3_vec,
    vec_count: usize,
    flags: [*c]u32,
    user_data: ?*anyopaque,
    _: ?*anyopaque,
) callconv(.c) ng.nghttp3_ssize {
    const conn = connectionOf(user_data);
    const entry = conn.find(stream_id) orelse return ng.NGHTTP3_ERR_CALLBACK_FAILURE;
    const request = entry.request orelse return ng.NGHTTP3_ERR_CALLBACK_FAILURE;
    if (vec_count == 0) return ng.NGHTTP3_ERR_CALLBACK_FAILURE;
    flags.* |= ng.NGHTTP3_DATA_FLAG_EOF;
    if (request.body_sent or request.body_offset == request.response.len) return 0;
    vec[0] = .{
        .base = request.response.ptr + request.body_offset,
        .len = request.response.len - request.body_offset,
    };
    request.body_sent = true;
    return 1;
}

// --------------------------------------------------- HTTP/1.1 <-> HTTP/3

fn buildHttp11Request(allocator: std.mem.Allocator, request: *const Request) ?[]u8 {
    var writer: std.Io.Writer.Allocating = .init(allocator);
    defer writer.deinit();
    const out = &writer.writer;
    out.print("{s} {s} HTTP/1.1\r\n", .{ request.methodName(), request.path.items }) catch return null;
    if (request.has_authority)
        out.print("Host: {s}\r\n", .{request.authority.items}) catch return null;
    out.writeAll(request.head.items) catch return null;
    if (request.body.items.len != 0)
        out.print("Content-Length: {d}\r\n", .{request.body.items.len}) catch return null;
    out.writeAll("\r\n") catch return null;
    out.writeAll(request.body.items) catch return null;
    return writer.toOwnedSlice() catch null;
}

fn droppedResponseField(name: []const u8) bool {
    for ([_][]const u8{ "connection", "keep-alive", "transfer-encoding", "upgrade", "proxy-connection", "alt-svc" }) |dropped| {
        if (std.ascii.eqlIgnoreCase(name, dropped)) return true;
    }
    return false;
}

/// Convert the handler's HTTP/1.1 response into HTTP/3 fields plus body.
fn submitResponse(conn: *Connection, entry: *Stream) bool {
    const request = entry.request.?;
    const response = request.response;
    var fields: [max_response_fields]ng.nghttp3_nv = undefined;
    var lowered: [max_response_fields][64]u8 = undefined;
    var count: usize = 0;

    const status_end = std.mem.indexOf(u8, response, "\r\n") orelse return false;
    if (status_end < 12 or !std.mem.startsWith(u8, response, "HTTP/1.")) return false;
    fields[count] = .{ .name = ":status", .namelen = 7, .value = response.ptr + 9, .valuelen = 3, .flags = ng.NGHTTP3_NV_FLAG_NONE };
    count += 1;
    var cursor = status_end + 2;
    while (true) {
        const line_end = cursor + (std.mem.indexOf(u8, response[cursor..], "\r\n") orelse return false);
        if (line_end == cursor) {
            cursor += 2;
            break;
        }
        const line = response[cursor..line_end];
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return false;
        if (colon == 0) return false;
        const name = line[0..colon];
        const value = std.mem.trimStart(u8, line[colon + 1 ..], " \t");
        if (!droppedResponseField(name)) {
            if (count == max_response_fields or name.len > lowered[0].len) return false;
            const lower = std.ascii.lowerString(&lowered[count], name);
            fields[count] = .{
                .name = lower.ptr,
                .namelen = lower.len,
                .value = value.ptr,
                .valuelen = value.len,
                .flags = ng.NGHTTP3_NV_FLAG_NONE,
            };
            count += 1;
        }
        cursor = line_end + 2;
    }
    request.body_offset = cursor;
    request.body_sent = false;
    const reader: ng.nghttp3_data_reader = .{ .read_data = readResponseBody };
    const no_body = std.mem.eql(u8, request.methodName(), "HEAD") or cursor == response.len;
    return ng.nghttp3_conn_submit_response(conn.h3, entry.id, &fields, count, if (no_body) null else &reader) == 0;
}

fn submitStatus(conn: *Connection, entry: *Stream, comptime status: []const u8) bool {
    const allocator = conn.engine.allocator;
    const request = entry.request orelse return false;
    const response = allocator.dupe(u8, "HTTP/1.1 " ++ status ++
        "\r\nContent-Type: text/plain\r\nCache-Control: no-store\r\n\r\n" ++ status ++ "\n") catch return false;
    conn.engine.setResponse(request, response);
    return submitResponse(conn, entry);
}

fn resetStream(entry: *Stream, code: u64) void {
    var args: c.SSL_STREAM_RESET_ARGS = .{ .quic_error_code = code };
    _ = c.SSL_stream_reset(entry.ssl, &args, @sizeOf(c.SSL_STREAM_RESET_ARGS));
    entry.flags.write_done = true;
    entry.flags.read_done = true;
}

fn runRequest(conn: *Connection, entry: *Stream) void {
    const engine = conn.engine;
    const request = entry.request.?;
    entry.flags.request_ready = false;
    engine.stats.requests += 1;
    conn.active_ns = monotonicNanoseconds();
    if (request.invalid or request.method_len == 0 or !request.has_path) {
        engine.stats.request_errors += 1;
        if (!submitStatus(conn, entry, "400 Bad Request")) resetStream(entry, ng.NGHTTP3_H3_INTERNAL_ERROR);
        return;
    }
    if (request.too_large) {
        engine.stats.request_errors += 1;
        if (!submitStatus(conn, entry, "413 Payload Too Large")) resetStream(entry, ng.NGHTTP3_H3_INTERNAL_ERROR);
        return;
    }
    // The policy source is the connection's validated UDP path, read for
    // each request so that it follows the connection's current path.
    const peer = peerOf(conn.ssl);
    const message = buildHttp11Request(engine.allocator, request) orelse {
        engine.stats.request_errors += 1;
        return resetStream(entry, ng.NGHTTP3_H3_INTERNAL_ERROR);
    };
    defer engine.allocator.free(message);
    const response = engine.handler.handle(engine.handler.context, peer, message) orelse {
        engine.stats.request_errors += 1;
        return resetStream(entry, ng.NGHTTP3_H3_INTERNAL_ERROR);
    };
    engine.setResponse(request, response);
    if (!submitResponse(conn, entry)) {
        engine.stats.request_errors += 1;
        if (!submitStatus(conn, entry, "502 Bad Gateway")) resetStream(entry, ng.NGHTTP3_H3_INTERNAL_ERROR);
    }
}

// ------------------------------------------------------------- connections

fn startH3(conn: *Connection) bool {
    var callbacks = std.mem.zeroes(ng.nghttp3_callbacks);
    callbacks.recv_header = onRecvHeader;
    callbacks.recv_data = onRecvData;
    callbacks.end_stream = onEndStream;
    callbacks.stream_close = onStreamClose;
    callbacks.reset_stream = onResetStream;
    callbacks.stop_sending = onStopSending;
    callbacks.rand = onRand;
    var settings: ng.nghttp3_settings = undefined;
    ng.nghttp3_settings_default_versioned(ng.NGHTTP3_SETTINGS_VERSION, &settings);
    // QPACK: modest dynamic tables in both directions; bounded field section.
    settings.max_field_section_size = max_head_bytes;
    settings.qpack_max_dtable_capacity = 4096;
    settings.qpack_encoder_max_dtable_capacity = 4096;
    settings.qpack_blocked_streams = 16;
    if (ng.nghttp3_conn_server_new_versioned(&conn.h3, ng.NGHTTP3_CALLBACKS_VERSION, &callbacks, ng.NGHTTP3_SETTINGS_VERSION, &settings, null, conn) != 0)
        return false;
    ng.nghttp3_conn_set_max_client_streams_bidi(conn.h3, 100);

    var local: [3]*c.SSL = undefined;
    for (&local, 0..) |*slot, index| {
        slot.* = c.SSL_new_stream(conn.ssl, c.SSL_STREAM_FLAG_UNI | c.SSL_STREAM_FLAG_NO_BLOCK) orelse {
            for (local[0..index]) |created| c.SSL_free(created);
            return false;
        };
    }
    for (local, 0..) |ssl, index| {
        if (conn.addStream(ssl, .{ .local = true, .read_done = true }) == null) {
            for (local[index..]) |remaining| c.SSL_free(remaining);
            return false;
        }
    }
    return ng.nghttp3_conn_bind_control_stream(conn.h3, @intCast(c.SSL_get_stream_id(local[0]))) == 0 and
        ng.nghttp3_conn_bind_qpack_streams(conn.h3, @intCast(c.SSL_get_stream_id(local[1])), @intCast(c.SSL_get_stream_id(local[2]))) == 0;
}

fn acceptStreams(conn: *Connection) void {
    while (c.SSL_accept_stream(conn.ssl, c.SSL_ACCEPT_STREAM_NO_BLOCK)) |incoming| {
        // Client unidirectional streams (control, QPACK) are read only.
        const flags: StreamFlags = .{ .write_done = !isBidi(@intCast(c.SSL_get_stream_id(incoming))) };
        if (conn.addStream(incoming, flags) == null) {
            var args: c.SSL_STREAM_RESET_ARGS = .{ .quic_error_code = ng.NGHTTP3_H3_EXCESSIVE_LOAD };
            _ = c.SSL_stream_reset(incoming, &args, @sizeOf(c.SSL_STREAM_RESET_ARGS));
            c.SSL_free(incoming);
        }
    }
}

fn h3Failure(conn: *Connection, code: isize) bool {
    conn.beginClose(ng.nghttp3_err_infer_quic_app_error_code(@intCast(code)), "h3 error");
    return false;
}

fn readStreams(conn: *Connection) bool {
    const buffer = &conn.engine.read_buffer;
    for (conn.streams.items) |*entry| {
        while (!entry.flags.read_done) {
            var amount: usize = 0;
            if (c.SSL_read_ex(entry.ssl, buffer, buffer.len, &amount) == 1) {
                const consumed = ng.nghttp3_conn_read_stream(conn.h3, entry.id, buffer, amount, 0);
                if (consumed < 0) return h3Failure(conn, consumed);
                continue;
            }
            switch (c.SSL_get_error(entry.ssl, 0)) {
                c.SSL_ERROR_WANT_READ => {},
                c.SSL_ERROR_ZERO_RETURN => {
                    entry.flags.read_done = true;
                    const consumed = ng.nghttp3_conn_read_stream(conn.h3, entry.id, null, 0, 1);
                    if (consumed < 0) return h3Failure(conn, consumed);
                },
                else => {
                    c.ERR_clear_error();
                    entry.flags.read_done = true;
                    switch (c.SSL_get_stream_read_state(entry.ssl)) {
                        c.SSL_STREAM_STATE_RESET_REMOTE => if (isBidi(entry.id)) {
                            // Peer abandoned the request: drop it quietly.
                            _ = ng.nghttp3_conn_close_stream(conn.h3, entry.id, ng.NGHTTP3_H3_NO_ERROR);
                            entry.flags.write_done = true;
                            entry.flags.h3_closed = true;
                        },
                        c.SSL_STREAM_STATE_CONN_CLOSED => {
                            conn.dead = true;
                            return false;
                        },
                        else => {},
                    }
                },
            }
            break;
        }
    }
    return true;
}

fn writeStreams(conn: *Connection) bool {
    while (true) {
        var vec: [16]ng.nghttp3_vec = undefined;
        var stream_id: i64 = -1;
        var fin: c_int = 0;
        const count = ng.nghttp3_conn_writev_stream(conn.h3, &stream_id, &fin, &vec, vec.len);
        if (count < 0) return h3Failure(conn, count);
        if (stream_id < 0) return true;
        const entry = conn.find(stream_id) orelse {
            conn.beginClose(ng.NGHTTP3_H3_INTERNAL_ERROR, "unknown stream");
            return false;
        };
        const parts = vec[0..@intCast(count)];
        var total: usize = 0;
        for (parts) |part| total += part.len;
        var accepted: usize = 0;
        for (parts, 0..) |part, index| {
            if (part.len == 0) continue;
            const flags: u64 = if (fin != 0 and index + 1 == parts.len) c.SSL_WRITE_FLAG_CONCLUDE else 0;
            var written: usize = 0;
            if (c.SSL_write_ex2(entry.ssl, part.base, part.len, flags, &written) != 1) {
                c.ERR_clear_error();
                // Its client no longer wants the answer, or the connection
                // is gone: this stream will never take more.
                if (c.SSL_get_stream_write_state(entry.ssl) != c.SSL_STREAM_STATE_OK) entry.flags.write_done = true;
            }
            accepted += written;
            if (written < part.len) break;
        }
        if (entry.flags.write_done) {
            ng.nghttp3_conn_shutdown_stream_write(conn.h3, stream_id);
            continue;
        }
        if (fin != 0 and total == 0) _ = c.SSL_stream_conclude(entry.ssl, 0);
        if (ng.nghttp3_conn_add_write_offset(conn.h3, stream_id, accepted) != 0 or
            ng.nghttp3_conn_add_ack_offset(conn.h3, stream_id, accepted) != 0)
        {
            conn.beginClose(ng.NGHTTP3_H3_INTERNAL_ERROR, "h3 write");
            return false;
        }
        if (accepted < total) {
            // QUIC send buffer full: retry after the next ACKs arrive.
            ng.nghttp3_conn_block_stream(conn.h3, stream_id);
            entry.flags.blocked = true;
            continue;
        }
        if (fin != 0) entry.flags.write_done = true;
    }
}

/// Whether the client has yet to acknowledge part of the answer.
fn undelivered(ssl: *c.SSL) bool {
    switch (c.SSL_get_stream_write_state(ssl)) {
        c.SSL_STREAM_STATE_OK, c.SSL_STREAM_STATE_FINISHED => {},
        else => return false,
    }
    var waiting: u64 = 0;
    return c.SSL_get_value_uint(ssl, c.SSL_VALUE_CLASS_GENERIC, c.SSL_VALUE_STREAM_WRITE_BUF_USED, &waiting) == 1 and waiting != 0;
}

/// Reads what has arrived of a stream that is about to be freed. OpenSSL
/// counts unread bytes against what the connection may receive, for good.
/// What can have arrived is limited; the bound is for a client that goes on
/// sending meanwhile.
fn discardInput(engine: *Engine, ssl: *c.SSL) void {
    for (0..64) |_| {
        var amount: usize = 0;
        if (c.SSL_read_ex(ssl, &engine.read_buffer, engine.read_buffer.len, &amount) != 1) break;
    }
    c.ERR_clear_error();
}

fn collectStreams(conn: *Connection) void {
    var index: usize = 0;
    while (index < conn.streams.items.len) {
        const entry = &conn.streams.items[index];
        const finished = entry.flags.read_done and entry.flags.write_done and
            !entry.flags.local and isBidi(entry.id);
        if (!finished) {
            index += 1;
            continue;
        }
        if (!entry.flags.h3_closed) {
            _ = ng.nghttp3_conn_close_stream(conn.h3, entry.id, ng.NGHTTP3_H3_NO_ERROR);
            entry.flags.h3_closed = true;
        }
        conn.freeRequest(entry);
        // OpenSSL would deliver the rest without us, but as long as the stream
        // is here the connection is not idle.
        if (undelivered(entry.ssl)) {
            index += 1;
            continue;
        }
        discardInput(conn.engine, entry.ssl);
        conn.freeStream(entry);
        _ = conn.streams.swapRemove(index);
    }
}

fn processConnection(conn: *Connection) void {
    var info: c.SSL_CONN_CLOSE_INFO = undefined;
    if (c.SSL_get_conn_close_info(conn.ssl, &info, @sizeOf(c.SSL_CONN_CLOSE_INFO)) == 1) {
        conn.dead = true;
        return;
    }
    if (conn.closing) {
        if (c.SSL_shutdown_ex(conn.ssl, c.SSL_SHUTDOWN_FLAG_NO_BLOCK, null, 0) == 1 or
            monotonicNanoseconds() - conn.closing_since_ns > 3 * std.time.ns_per_s)
            conn.dead = true;
        return;
    }
    if (conn.h3 == null) {
        if (c.SSL_is_init_finished(conn.ssl) != 1) {
            if (conn.idleTooLong()) return conn.beginClose(ng.NGHTTP3_H3_NO_ERROR, "idle");
            _ = c.SSL_handle_events(conn.ssl);
            c.ERR_clear_error();
            return;
        }
        if (!startH3(conn)) return conn.beginClose(ng.NGHTTP3_H3_INTERNAL_ERROR, "h3 setup");
    }
    acceptStreams(conn);
    if (!readStreams(conn)) return;
    for (conn.streams.items) |*entry| {
        if (entry.flags.blocked) {
            entry.flags.blocked = false;
            _ = ng.nghttp3_conn_unblock_stream(conn.h3, entry.id);
        }
        if (entry.flags.request_ready and entry.request != null) runRequest(conn, entry);
    }
    if (!writeStreams(conn)) return;
    collectStreams(conn);
    // Last, so that a request that has arrived counts.
    if (conn.idleTooLong()) conn.beginClose(ng.NGHTTP3_H3_NO_ERROR, "idle");
}

const Engine = struct {
    allocator: std.mem.Allocator,
    options: Options,
    handler: *Handler,
    context: *c.SSL_CTX,
    listener: *c.SSL,
    connections: std.ArrayList(*Connection) = .empty,
    stats: Stats = .{},
    /// The lengths of all `Request.response`, which clients have not taken
    /// yet. Only `setResponse` changes either.
    buffered_bytes: usize = 0,
    /// Holds the certificate and key since the last reload.
    reloaded: ?*c.SSL_CTX = null,
    read_buffer: [read_chunk]u8 = undefined,

    const alpn_h3 = tls.selectAlpn("\x02h3");

    fn makeContext(certificate: [*:0]const u8, key: [*:0]const u8) ?*c.SSL_CTX {
        const context = c.SSL_CTX_new(c.OSSL_QUIC_server_method()) orelse return null;
        if (!tls.configureContext(context, tls.ZOT_TLS_MIN_1_3, true) or
            !tls.loadIdentity(context, certificate, key))
        {
            c.SSL_CTX_free(context);
            return null;
        }
        c.SSL_CTX_set_alpn_select_cb(context, alpn_h3, null);
        return context;
    }

    fn fail(error_buffer: *[error_buffer_length]u8, comptime message: []const u8, detail: []const u8) error{Http3StartFailed} {
        describe(error_buffer, message, detail);
        return error.Http3StartFailed;
    }

    fn describe(error_buffer: *[error_buffer_length]u8, comptime message: []const u8, detail: []const u8) void {
        const code = c.ERR_peek_last_error();
        var reason: [160]u8 = @splat(0);
        if (code != 0) c.ERR_error_string_n(code, &reason, reason.len);
        c.ERR_clear_error();
        _ = std.fmt.bufPrintSentinel(error_buffer, message ++ "{s}{s}", .{ detail, std.mem.sliceTo(&reason, 0) }, 0) catch {};
    }

    fn create(options: Options, handler: *Handler, error_buffer: *[error_buffer_length]u8) error{Http3StartFailed}!*Engine {
        c.ERR_clear_error();
        error_buffer[0] = 0;
        if (options.max_connections == 0) return fail(error_buffer, "invalid HTTP/3 options", "");
        const context = makeContext(options.certificate_chain_file, options.private_key_file) orelse
            return fail(error_buffer, "QUIC TLS configuration failed: ", "");
        errdefer c.SSL_CTX_free(context);

        var address = std.Io.net.IpAddress.parseIp6(options.bind, options.port) catch
            return fail(error_buffer, "invalid HTTP/3 bind address", "");
        address.setPort(options.port);
        const socket = listener.bindUdp(options.io, address, options.ipv6_only) catch |err|
            return fail(error_buffer, "QUIC UDP bind failed: ", @errorName(err));
        const fd = socket.handle.standard.handle;
        const bio = c.BIO_new_dgram(fd, c.BIO_CLOSE) orelse {
            socket.close(options.io);
            return fail(error_buffer, "QUIC datagram BIO failed: ", "");
        };
        _ = c.BIO_socket_nbio(fd, 1);
        const quic_listener = c.SSL_new_listener(context, 0) orelse {
            _ = c.BIO_free(bio);
            return fail(error_buffer, "QUIC listener setup failed: ", "");
        };
        c.SSL_set_bio(quic_listener, bio, bio); // the listener now owns the BIO and fd
        errdefer c.SSL_free(quic_listener);
        if (c.SSL_set_blocking_mode(quic_listener, 0) != 1)
            return fail(error_buffer, "QUIC nonblocking mode failed: ", "");
        // Bound handshakes queued for accept. Address validation (Retry)
        // stays on, so spoofed sources never reach policy.
        _ = c.SSL_set_value_uint(quic_listener, c.SSL_VALUE_CLASS_GENERIC, c.SSL_VALUE_QUIC_MAX_PENDING_CONNS, options.max_connections);
        c.ERR_clear_error();
        if (c.SSL_listen(quic_listener) != 1) return fail(error_buffer, "QUIC listen failed: ", "");

        const engine = options.allocator.create(Engine) catch return fail(error_buffer, "out of memory", "");
        engine.* = .{
            .allocator = options.allocator,
            .options = options,
            .handler = handler,
            .context = context,
            .listener = quic_listener,
        };
        c.SSL_CTX_set_cert_cb(context, chooseIdentity, engine);
        return engine;
    }

    /// Frees the response of `request` and puts `response` in its place.
    fn setResponse(self: *Engine, request: *Request, response: []u8) void {
        self.buffered_bytes -= request.response.len;
        self.allocator.free(request.response);
        request.response = response;
        self.buffered_bytes += response.len;
    }

    fn listenerFd(self: *Engine) ?std.posix.fd_t {
        var descriptor: c.BIO_POLL_DESCRIPTOR = undefined;
        if (c.SSL_get_rpoll_descriptor(self.listener, &descriptor) != 1 or
            descriptor.type != c.BIO_POLL_DESCRIPTOR_TYPE_SOCK_FD)
            return null;
        return descriptor.value.fd;
    }

    fn poll(self: *Engine, timeout_milliseconds: u31) !void {
        var wait: i32 = timeout_milliseconds;
        var timeout: c.struct_timeval = undefined;
        var infinite: c_int = 1;
        if (c.SSL_get_event_timeout(self.listener, &timeout, &infinite) == 1 and infinite == 0) {
            const milliseconds = @as(i64, timeout.tv_sec) * 1000 + @divFloor(@as(i64, timeout.tv_usec) + 999, 1000);
            wait = @intCast(@min(@as(i64, wait), milliseconds));
        }
        if (self.listenerFd()) |fd| {
            if (wait > 0) {
                var descriptors = [1]std.posix.pollfd{.{
                    .fd = fd,
                    .events = @as(i16, std.posix.POLL.IN) |
                        @as(i16, if (c.SSL_net_write_desired(self.listener) == 1) std.posix.POLL.OUT else 0),
                    .revents = 0,
                }};
                _ = std.posix.poll(&descriptors, wait) catch {};
            }
        } else return error.Http3ListenerFailed;
        _ = c.SSL_handle_events(self.listener);
        c.ERR_clear_error();
        self.acceptConnections();

        var index: usize = 0;
        while (index < self.connections.items.len) {
            const conn = self.connections.items[index];
            processConnection(conn);
            c.ERR_clear_error();
            if (conn.dead) {
                conn.destroy();
                _ = self.connections.swapRemove(index);
                self.stats.active_connections -= 1;
                continue;
            }
            index += 1;
        }
        // Flush what request processing queued, without waiting a full tick.
        _ = c.SSL_handle_events(self.listener);
        c.ERR_clear_error();
    }

    /// Whether a new connection may stay. When all places are taken, or all
    /// of its network, the one without a request for longest makes way, but
    /// not within its first two seconds or those after a request.
    fn makeRoom(self: *Engine, network: u64) bool {
        const minimum_idle_ns = 2 * std.time.ns_per_s;
        var open: usize = 0;
        var same_network: usize = 0;
        var idlest: ?*Connection = null;
        var idlest_of_network: ?*Connection = null;
        for (self.connections.items) |conn| {
            if (conn.closing or conn.dead) continue;
            open += 1;
            if (conn.network == network) {
                same_network += 1;
                if (idlest_of_network == null or conn.active_ns < idlest_of_network.?.active_ns)
                    idlest_of_network = conn;
            }
            if (idlest == null or conn.active_ns < idlest.?.active_ns) idlest = conn;
        }
        const conn = if (network != 0 and same_network >= self.options.max_network_connections)
            idlest_of_network orelse return false
        else if (open >= self.options.max_connections)
            idlest orelse return false
        else
            return true;
        if (monotonicNanoseconds() - conn.active_ns < minimum_idle_ns) return false;
        conn.beginClose(ng.NGHTTP3_H3_EXCESSIVE_LOAD, "idle");
        return true;
    }

    fn acceptConnections(self: *Engine) void {
        while (c.SSL_accept_connection(self.listener, c.SSL_ACCEPT_CONNECTION_NO_BLOCK)) |incoming| {
            const peer = peerOf(incoming);
            const network = connection_queue.networkOf(address_boundary.fromSocket(peer));
            const admitted = self.handler.admit(self.handler.context, peer) and
                self.makeRoom(network);
            const conn: ?*Connection = if (admitted) self.allocator.create(Connection) catch null else null;
            if (conn == null or (self.connections.append(self.allocator, conn.?) catch null) == null) {
                if (conn) |value| self.allocator.destroy(value);
                self.stats.connections_refused += 1;
                var args: c.SSL_SHUTDOWN_EX_ARGS = .{ .quic_error_code = ng.NGHTTP3_H3_EXCESSIVE_LOAD, .quic_reason = "refused" };
                _ = c.SSL_shutdown_ex(incoming, c.SSL_SHUTDOWN_FLAG_RAPID | c.SSL_SHUTDOWN_FLAG_NO_BLOCK, &args, @sizeOf(c.SSL_SHUTDOWN_EX_ARGS));
                c.SSL_free(incoming);
                continue;
            }
            conn.?.* = .{
                .engine = self,
                .ssl = incoming,
                .network = network,
                .active_ns = monotonicNanoseconds(),
                .busy_ns = monotonicNanoseconds(),
            };
            _ = c.SSL_set_blocking_mode(incoming, 0);
            _ = c.SSL_set_default_stream_mode(incoming, c.SSL_DEFAULT_STREAM_MODE_NONE);
            _ = c.SSL_set_incoming_stream_policy(incoming, c.SSL_INCOMING_STREAM_POLICY_ACCEPT, 0);
            self.stats.connections_accepted += 1;
            self.stats.active_connections += 1;
        }
        c.ERR_clear_error();
    }

    fn reload(
        self: *Engine,
        certificate_chain_file: [:0]const u8,
        private_key_file: [:0]const u8,
        error_buffer: *[error_buffer_length]u8,
    ) !void {
        c.ERR_clear_error();
        const candidate = makeContext(certificate_chain_file, private_key_file) orelse {
            describe(error_buffer, "QUIC certificate reload rejected: ", "");
            return error.Http3ReloadFailed;
        };
        // Safe because this runs on the engine thread, like every handshake.
        if (self.reloaded) |previous| c.SSL_CTX_free(previous);
        self.reloaded = candidate;
    }

    /// Gives a new connection the reloaded identity. The listener keeps its
    /// first SSL_CTX, and loading a pair into that would only replace one of
    /// the same key type.
    fn chooseIdentity(ssl: ?*c.SSL, context: ?*anyopaque) callconv(.c) c_int {
        const self: *Engine = @ptrCast(@alignCast(context));
        const identity = self.reloaded orelse return 1;
        var chain: ?*c.struct_stack_st_X509 = null;
        _ = c.SSL_CTX_ctrl(identity, c.SSL_CTRL_GET_CHAIN_CERTS, 0, @ptrCast(&chain));
        c.SSL_certs_clear(ssl);
        return c.SSL_use_cert_and_key(
            ssl,
            c.SSL_CTX_get0_certificate(identity),
            c.SSL_CTX_get0_privatekey(identity),
            chain,
            1,
        );
    }

    fn destroy(self: *Engine) void {
        for (self.connections.items) |conn| {
            if (conn.h3) |h3| {
                _ = ng.nghttp3_conn_shutdown(h3);
                _ = writeStreams(conn);
            }
            conn.beginClose(ng.NGHTTP3_H3_NO_ERROR, "shutdown");
        }
        // Give CONNECTION_CLOSE frames a brief chance to leave the socket.
        for (0..5) |_| {
            if (self.connections.items.len == 0) break;
            _ = c.SSL_handle_events(self.listener);
            c.ERR_clear_error();
        }
        for (self.connections.items) |conn| conn.destroy();
        self.connections.deinit(self.allocator);
        c.SSL_free(self.listener);
        c.SSL_CTX_free(self.context);
        if (self.reloaded) |identity| c.SSL_CTX_free(identity);
        self.allocator.destroy(self);
    }
};

test "alt-svc value names the UDP port and max age" {
    var buffer: [64]u8 = undefined;
    try std.testing.expectEqualStrings("h3=\":443\"; ma=86400", altSvcValue(&buffer, 443, 86400));
}

test "response field filter drops connection-specific HTTP/1.1 fields" {
    try std.testing.expect(droppedResponseField("Connection"));
    try std.testing.expect(droppedResponseField("alt-svc"));
    try std.testing.expect(!droppedResponseField("content-type"));
}

/// A connection without a network, for requests given to nghttp3 directly.
/// Its SSL objects are plain TLS ones: every QUIC call on them just fails.
const TestConnection = struct {
    handler: Handler = .{ .context = undefined, .admit = admit, .handle = handle },
    engine: Engine,
    conn: *Connection,
    next_stream: i64 = 0,
    method: []const u8 = "GET",
    /// What the handler answers with.
    response: ?[]const u8 = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nbody",

    fn create() !*TestConnection {
        const allocator = std.testing.allocator;
        const self = try allocator.create(TestConnection);
        errdefer allocator.destroy(self);
        const context = c.SSL_CTX_new(c.TLS_method()) orelse return error.OutOfMemory;
        errdefer c.SSL_CTX_free(context);
        const conn = try allocator.create(Connection);
        errdefer allocator.destroy(conn);
        self.* = .{
            .engine = .{
                .allocator = allocator,
                .options = .{
                    .allocator = allocator,
                    .io = std.testing.io,
                    .bind = "::1",
                    .port = 0,
                    .ipv6_only = true,
                    .certificate_chain_file = "",
                    .private_key_file = "",
                    .max_connections = 1,
                    .max_request_bytes = 4,
                },
                .handler = &self.handler,
                .context = context,
                .listener = undefined,
            },
            .conn = conn,
        };
        self.handler.context = self;
        conn.* = .{
            .engine = &self.engine,
            .ssl = c.SSL_new(context) orelse return error.OutOfMemory,
            .network = 0,
            .active_ns = 0,
            .busy_ns = 0,
        };
        // Opening the server's own streams needs QUIC; the rest is ready.
        try std.testing.expect(!startH3(conn));
        return self;
    }

    fn destroy(self: *TestConnection) void {
        self.conn.destroy();
        c.SSL_CTX_free(self.engine.context);
        std.testing.allocator.destroy(self);
    }

    fn admit(_: *anyopaque, _: std.Io.net.IpAddress) bool {
        return true;
    }

    fn handle(context: *anyopaque, _: std.Io.net.IpAddress, _: []const u8) ?[]u8 {
        const self: *TestConnection = @ptrCast(@alignCast(context));
        return std.testing.allocator.dupe(u8, self.response orelse return null) catch null;
    }

    fn openStream(self: *TestConnection) !*Stream {
        const ssl = c.SSL_new(self.engine.context) orelse return error.OutOfMemory;
        self.conn.streams.append(std.testing.allocator, .{ .id = self.next_stream, .ssl = ssl }) catch |err| {
            c.SSL_free(ssl);
            return err;
        };
        self.next_stream += 4;
        return &self.conn.streams.items[self.conn.streams.items.len - 1];
    }

    /// Runs `method` on "/" with `body` and returns its stream, not yet
    /// collected.
    fn request(self: *TestConnection, body: []const u8) !*Stream {
        const entry = try self.openStream();
        // HEADERS with names and some values from QPACK's static table: the
        // method, "/", https and the authority "a". Then DATA.
        var bytes: [64]u8 = undefined;
        const message = try std.fmt.bufPrint(&bytes, "\x01{c}\x00\x00\x5f\x00{c}{s}\xc1\xd7\x50\x01a\x00{c}{s}", .{
            @as(u8, @intCast(10 + self.method.len)), @as(u8, @intCast(self.method.len)), self.method,
            @as(u8, @intCast(body.len)),             body,
        });
        entry.flags.read_done = true;
        if (ng.nghttp3_conn_read_stream(self.conn.h3, entry.id, message.ptr, message.len, 1) < 0) return error.RequestRefused;
        try std.testing.expect(entry.flags.request_ready);
        runRequest(self.conn, entry);
        return entry;
    }

    fn expectAnswer(self: *TestConnection, entry: *Stream, status: []const u8) !void {
        const response = entry.request.?.response;
        try std.testing.expect(std.mem.startsWith(u8, response, "HTTP/1.1 ") and std.mem.startsWith(u8, response[9..], status));
        try std.testing.expectEqual(response.len, self.engine.buffered_bytes);
    }

    fn expectFreed(self: *TestConnection, entry: *Stream) !void {
        entry.flags.write_done = true;
        collectStreams(self.conn);
        try std.testing.expectEqual(0, self.conn.streams.items.len);
        try std.testing.expectEqual(0, self.engine.buffered_bytes);
    }
};

test "a request that is too large leaves the count of buffered bytes correct" {
    if (comptime !enabled) return error.SkipZigTest;
    const t = try TestConnection.create();
    defer t.destroy();
    for ([_][]const u8{ "", "12345", "1234" }, [_][]const u8{ "200 OK", "413 ", "200 OK" }) |body, status| {
        const entry = try t.request(body);
        try t.expectAnswer(entry, status);
        try t.expectFreed(entry);
    }
}

test "refused and failed requests leave the count of buffered bytes correct" {
    if (comptime !enabled) return error.SkipZigTest;
    const t = try TestConnection.create();
    defer t.destroy();
    const good = t.response;

    t.method = "LONGER-THAN-ANY-METHOD";
    var entry = try t.request("");
    try t.expectAnswer(entry, "400 ");
    try t.expectFreed(entry);
    t.method = "GET";

    // The handler's answer cannot be converted, and is replaced.
    t.response = "HTTP/1.1 200 OK\r\nno colon\r\n\r\n";
    entry = try t.request("");
    try t.expectAnswer(entry, "502 ");
    try t.expectFreed(entry);

    // The handler has no answer, so the stream is reset.
    t.response = null;
    entry = try t.request("");
    try std.testing.expect(entry.flags.write_done);
    try t.expectFreed(entry);

    t.response = good;
    entry = try t.request("");
    try t.expectAnswer(entry, "200 OK");
    try t.expectFreed(entry);
    try std.testing.expectEqual(3, t.engine.stats.request_errors);
}

test "running out of memory for an answer leaves the count of buffered bytes correct" {
    if (comptime !enabled) return error.SkipZigTest;
    const t = try TestConnection.create();
    defer t.destroy();
    t.response = "HTTP/1.1 200 OK\r\nno colon\r\n\r\n";
    // Finds how many allocations a request needs, then fails each in turn.
    var failing: std.testing.FailingAllocator = .init(std.testing.allocator, .{});
    t.engine.allocator = failing.allocator();
    try t.expectFreed(try t.request(""));
    const allocations = failing.alloc_index;
    try std.testing.expect(allocations > 2);
    for (0..allocations) |index| {
        failing = .init(std.testing.allocator, .{ .fail_index = index });
        const entry = t.request("") catch |err| switch (err) {
            // nghttp3 closes the connection if there is no room for a request.
            error.RequestRefused => {
                try t.expectFreed(&t.conn.streams.items[0]);
                continue;
            },
            else => return err,
        };
        try t.expectFreed(entry);
    }
}

test "closing a connection frees the responses its client has not taken" {
    if (comptime !enabled) return error.SkipZigTest;
    const t = try TestConnection.create();
    defer t.destroy();
    var buffered: usize = 0;
    for ([_][]const u8{ "", "12345", "" }) |body| buffered += (try t.request(body)).request.?.response.len;
    try std.testing.expectEqual(buffered, t.engine.buffered_bytes);
    for (t.conn.streams.items) |*entry| t.conn.freeStream(entry);
    t.conn.streams.clearRetainingCapacity();
    try std.testing.expectEqual(0, t.engine.buffered_bytes);
}

test "running out of memory while building a request frees what was built" {
    if (comptime !enabled) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var request: Request = .{};
    defer request.deinit(allocator);
    request.method[0..3].* = "GET".*;
    request.method_len = 3;
    try request.path.appendSlice(allocator, "/");
    try request.head.appendNTimes(allocator, 'h', 2000);
    try request.body.appendNTimes(allocator, 'b', 8000);
    var index: usize = 0;
    while (true) : (index += 1) {
        // No growing in place, so that each step is an allocation.
        var failing: std.testing.FailingAllocator = .init(allocator, .{ .fail_index = index, .resize_fail_index = 0 });
        const message = buildHttp11Request(failing.allocator(), &request) orelse continue;
        defer failing.allocator().free(message);
        try std.testing.expect(std.mem.endsWith(u8, message, request.body.items));
        break;
    }
    try std.testing.expect(index > 1);
}

/// A HEADERS frame with more than `max_head_bytes`: 130 fields "x" of 100
/// bytes. Each counts 32 bytes more than its text.
fn oversizedHeaders() ![]u8 {
    const field = "\x21x\x64" ++ @as([100]u8, @splat('v'));
    const length = 2 + 130 * field.len;
    const message = try std.testing.allocator.alloc(u8, 3 + length);
    message[0..5].* = .{ 0x01, 0x40 | length >> 8, length & 0xff, 0, 0 };
    for (0..130) |index| message[5 + index * field.len ..][0..field.len].* = field.*;
    return message;
}

test "header fields over the limit reset the stream and are freed" {
    if (comptime !enabled) return error.SkipZigTest;
    const t = try TestConnection.create();
    defer t.destroy();
    const message = try oversizedHeaders();
    defer std.testing.allocator.free(message);
    const entry = try t.openStream();
    try std.testing.expect(ng.nghttp3_conn_read_stream(t.conn.h3, entry.id, message.ptr, message.len, 1) >= 0);
    try std.testing.expect(entry.flags.write_done and !entry.flags.request_ready);
    try std.testing.expect(entry.request.?.head.items.len > max_head_bytes / 2);
    try std.testing.expect(entry.flags.read_done);
    try t.expectFreed(entry);
    // The connection serves the next request.
    const next = try t.request("");
    try t.expectAnswer(next, "200 OK");
    try t.expectFreed(next);
}

/// HEADERS with `GET /` for the authority "a".
const get_request = "\x01\x08\x00\x00\xd1\xc1\xd7\x50\x01a";

/// A server and one real QUIC client, both driven by the test's thread.
const LiveTest = struct {
    const allocator = std.testing.allocator;

    tmp: std.testing.TmpDir,
    handler: Handler = .{ .context = undefined, .admit = admit, .handle = handle },
    server: Server,
    context: *c.SSL_CTX,
    client: *c.SSL,
    socket: listener.UdpSocket,
    /// The length of every answer.
    answer: usize = 0,

    fn create(idle_timeout_milliseconds: u32) !*LiveTest {
        const self = try allocator.create(LiveTest);
        errdefer allocator.destroy(self);
        self.* = .{ .tmp = std.testing.tmpDir(.{}), .server = undefined, .context = undefined, .client = undefined, .socket = undefined };
        errdefer self.tmp.cleanup();
        self.handler.context = self;
        const folder = try self.tmp.dir.realPathFileAlloc(std.testing.io, ".", allocator);
        defer allocator.free(folder);
        const certificate = try std.fmt.allocPrintSentinel(allocator, "{s}/cert.pem", .{folder}, 0);
        defer allocator.free(certificate);
        const key = try std.fmt.allocPrintSentinel(allocator, "{s}/key.pem", .{folder}, 0);
        defer allocator.free(key);
        try writeIdentity(certificate, key);
        var error_buffer: [error_buffer_length]u8 = undefined;
        self.server = try .create(.{
            .allocator = allocator,
            .io = std.testing.io,
            .bind = "::1",
            .port = 0,
            .ipv6_only = true,
            .certificate_chain_file = certificate,
            .private_key_file = key,
            .max_connections = 4,
            .idle_timeout_milliseconds = idle_timeout_milliseconds,
            .max_request_bytes = 1024,
        }, &self.handler, &error_buffer);
        errdefer self.server.deinit();

        self.context = c.SSL_CTX_new(c.OSSL_QUIC_client_method()) orelse return error.OutOfMemory;
        errdefer c.SSL_CTX_free(self.context);
        self.client = c.SSL_new(self.context) orelse return error.OutOfMemory;
        errdefer c.SSL_free(self.client);
        const io = std.testing.io;
        const any = try std.Io.net.IpAddress.parse("::1", 0);
        self.socket = try listener.bindUdp(io, any, true);
        errdefer self.socket.close(io);
        const bio = c.BIO_new_dgram(self.socket.handle.standard.handle, c.BIO_NOCLOSE) orelse return error.OutOfMemory;
        _ = c.BIO_ctrl(bio, c.BIO_C_SET_NBIO, 1, null);
        c.SSL_set_bio(self.client, bio, bio);
        const peer = c.BIO_ADDR_new() orelse return error.OutOfMemory;
        defer c.BIO_ADDR_free(peer);
        const loopback: [16]u8 = @bitCast(@as(u128, std.mem.nativeToBig(u128, 1)));
        const port = try listener.boundPort(.{ .handle = .{ .standard = .{ .handle = self.server.engine.listenerFd().?, .address = undefined } } });
        try std.testing.expectEqual(1, c.BIO_ADDR_rawmake(peer, c.AF_INET6, &loopback, loopback.len, std.mem.nativeToBig(u16, port)));
        try std.testing.expectEqual(1, c.SSL_set1_initial_peer_addr(self.client, peer));
        try std.testing.expectEqual(0, c.SSL_set_alpn_protos(self.client, "\x02h3", 3));
        _ = c.SSL_set_blocking_mode(self.client, 0);
        _ = c.SSL_set_default_stream_mode(self.client, c.SSL_DEFAULT_STREAM_MODE_NONE);
        for (0..1000) |_| {
            if (c.SSL_connect(self.client) == 1) break;
            try self.turn();
        } else return error.HandshakeFailed;
        // The control stream with empty settings.
        try self.send(c.SSL_STREAM_FLAG_UNI, "\x00\x04\x00", 0, null);
        return self;
    }

    fn destroy(self: *LiveTest) void {
        c.SSL_free(self.client);
        c.SSL_CTX_free(self.context);
        self.socket.close(std.testing.io);
        self.server.deinit();
        self.tmp.cleanup();
        allocator.destroy(self);
    }

    fn turn(self: *LiveTest) !void {
        try self.server.poll(2);
        _ = c.SSL_handle_events(self.client);
        c.ERR_clear_error();
    }

    fn send(self: *LiveTest, stream_flags: u64, bytes: []const u8, flags: u64, stream: ?**c.SSL) !void {
        const opened = c.SSL_new_stream(self.client, stream_flags) orelse return error.NoStream;
        var written: usize = 0;
        const sent = c.SSL_write_ex2(opened, bytes.ptr, bytes.len, flags, &written);
        if (stream) |out| out.* = opened else c.SSL_free(opened);
        if (sent != 1 or written != bytes.len) return error.WriteFailed;
    }

    /// Sends `GET /` and reads up to `limit` bytes of the answer.
    fn get(self: *LiveTest, limit: usize) !*c.SSL {
        var stream: *c.SSL = undefined;
        try self.send(0, get_request, c.SSL_WRITE_FLAG_CONCLUDE, &stream);
        errdefer c.SSL_free(stream);
        var total: usize = 0;
        for (0..5000) |_| {
            try self.turn();
            var buffer: [4096]u8 = undefined;
            var amount: usize = 0;
            while (total < limit and c.SSL_read_ex(stream, &buffer, buffer.len, &amount) == 1) total += amount;
            if (total >= limit) return stream;
        }
        return error.NoAnswer;
    }

    fn admit(_: *anyopaque, _: std.Io.net.IpAddress) bool {
        return true;
    }

    fn handle(context: *anyopaque, _: std.Io.net.IpAddress, _: []const u8) ?[]u8 {
        const self: *LiveTest = @ptrCast(@alignCast(context));
        const head = "HTTP/1.1 200 OK\r\n\r\n";
        const answer = allocator.alloc(u8, head.len + self.answer) catch return null;
        @memcpy(answer[0..head.len], head);
        @memset(answer[head.len..], 'a');
        return answer;
    }

    fn writeIdentity(certificate_path: [:0]const u8, key_path: [:0]const u8) !void {
        const key = c.EVP_PKEY_Q_keygen(null, null, "EC", "P-256") orelse return error.NoKey;
        defer c.EVP_PKEY_free(key);
        const certificate = c.X509_new() orelse return error.OutOfMemory;
        defer c.X509_free(certificate);
        const name = c.X509_NAME_new() orelse return error.OutOfMemory;
        defer c.X509_NAME_free(name);
        _ = c.X509_NAME_add_entry_by_txt(name, "CN", c.MBSTRING_ASC, "localhost", -1, -1, 0);
        _ = c.X509_set_version(certificate, 2);
        _ = c.X509_set_subject_name(certificate, name);
        _ = c.X509_set_issuer_name(certificate, name);
        _ = c.X509_gmtime_adj(c.X509_getm_notBefore(certificate), 0);
        _ = c.X509_gmtime_adj(c.X509_getm_notAfter(certificate), 3600);
        _ = c.X509_set_pubkey(certificate, key);
        if (c.X509_sign(certificate, key, c.EVP_sha256()) == 0) return error.NotSigned;
        const files = [_][:0]const u8{ certificate_path, key_path };
        for (files, 0..) |path, index| {
            const file = c.BIO_new_file(path, "w") orelse return error.NotWritten;
            defer _ = c.BIO_free(file);
            const written = if (index == 0)
                c.PEM_write_bio_X509(file, certificate)
            else
                c.PEM_write_bio_PrivateKey(file, key, null, null, 0, null, null);
            if (written != 1) return error.NotWritten;
        }
    }
};

test "a cancelled answer is dropped at once" {
    if (comptime !enabled) return error.SkipZigTest;
    const t = try LiveTest.create(30_000);
    defer t.destroy();
    t.answer = 4 * 1024 * 1024;
    const stream = try t.get(100_000);
    try std.testing.expect(t.server.bufferedBytes() > t.answer);
    // Freeing a stream before its end tells the server to stop.
    c.SSL_free(stream);
    for (0..500) |_| {
        try t.turn();
        if (t.server.bufferedBytes() == 0) break;
    } else return error.AnswerKept;
    // The connection goes on.
    t.answer = 1000;
    c.SSL_free(try t.get(1000));
    try std.testing.expectEqual(1, t.server.stats().connections_accepted);
}

test "a connection without requests is closed after the idle timeout" {
    if (comptime !enabled) return error.SkipZigTest;
    const t = try LiveTest.create(300);
    defer t.destroy();
    t.answer = 4 * 1024 * 1024;
    // An answer that is not finished keeps the connection.
    const stream = try t.get(1);
    const started = monotonicNanoseconds();
    while (monotonicNanoseconds() - started < 600 * std.time.ns_per_ms) try t.turn();
    try std.testing.expectEqual(1, t.server.stats().active_connections);
    c.SSL_free(stream);
    for (0..5000) |_| {
        try t.turn();
        if (t.server.stats().active_connections == 0) break;
    } else return error.StillOpen;
    try std.testing.expect(monotonicNanoseconds() - started >= 300 * std.time.ns_per_ms);
}

test "a refused request is dropped before its client has sent it all" {
    if (comptime !enabled) return error.SkipZigTest;
    const t = try LiveTest.create(30_000);
    defer t.destroy();
    // Header fields over the limit, and no end of the stream.
    const headers = try oversizedHeaders();
    defer std.testing.allocator.free(headers);
    var stream: *c.SSL = undefined;
    try t.send(0, headers, 0, &stream);
    defer c.SSL_free(stream);
    const connection = while (true) {
        try t.turn();
        if (t.server.engine.connections.items.len == 1) break t.server.engine.connections.items[0];
    };
    for (0..1000) |_| {
        try t.turn();
        if (c.SSL_get_stream_read_state(stream) == c.SSL_STREAM_STATE_RESET_REMOTE) break;
    } else return error.NotReset;
    for (0..100) |_| try t.turn();
    for (connection.streams.items) |entry| try std.testing.expect(entry.request == null);
    // The client was told to stop: its OpenSSL has reset its side by itself.
    try std.testing.expectEqual(c.SSL_STREAM_STATE_RESET_LOCAL, c.SSL_get_stream_write_state(stream));
    c.SSL_free(try t.get(1));
}

test "small requests keep a connection from being idle" {
    if (comptime !enabled) return error.SkipZigTest;
    const t = try LiveTest.create(300);
    defer t.destroy();
    t.answer = 100;
    const started = monotonicNanoseconds();
    while (monotonicNanoseconds() - started < 900 * std.time.ns_per_ms) {
        c.SSL_free(try t.get(100));
        const pause = monotonicNanoseconds();
        while (monotonicNanoseconds() - pause < 50 * std.time.ns_per_ms) try t.turn();
    }
    try std.testing.expectEqual(1, t.server.stats().active_connections);
}

test "an answer on its way keeps a connection from being idle" {
    if (comptime !enabled) return error.SkipZigTest;
    const t = try LiveTest.create(300);
    defer t.destroy();
    // OpenSSL accepts all of it at once, but the client answers only once in
    // 200 ms.
    t.answer = 100_000;
    var stream: *c.SSL = undefined;
    try t.send(0, get_request, c.SSL_WRITE_FLAG_CONCLUDE, &stream);
    defer c.SSL_free(stream);
    const started = monotonicNanoseconds();
    var last = started;
    var total: usize = 0;
    while (c.SSL_get_stream_read_state(stream) == c.SSL_STREAM_STATE_OK) {
        if (monotonicNanoseconds() - started > 20 * std.time.ns_per_s) return error.TooSlow;
        try t.server.poll(2);
        for (t.server.engine.connections.items) |conn| try std.testing.expect(!conn.closing);
        if (monotonicNanoseconds() - last < 200 * std.time.ns_per_ms) continue;
        last = monotonicNanoseconds();
        _ = c.SSL_handle_events(t.client);
        var buffer: [4096]u8 = undefined;
        var amount: usize = 0;
        while (c.SSL_read_ex(stream, &buffer, buffer.len, &amount) == 1) total += amount;
        c.ERR_clear_error();
    }
    try std.testing.expectEqual(c.SSL_STREAM_STATE_FINISHED, c.SSL_get_stream_read_state(stream));
    try std.testing.expect(total > t.answer);
    try std.testing.expect(last - started > 600 * std.time.ns_per_ms);
}

test "refused requests give back what their connection may send" {
    if (comptime !enabled) return error.SkipZigTest;
    const headers = try oversizedHeaders();
    defer std.testing.allocator.free(headers);
    const body: [60_000]u8 = @splat(0);
    // The body comes with the headers, or while the server refuses them.
    for ([_]usize{ 0, 1, 2, 3 }) |turns| {
        const t = try LiveTest.create(30_000);
        defer t.destroy();
        for (0..60) |_| {
            var stream: *c.SSL = undefined;
            try t.send(0, headers, 0, &stream);
            defer c.SSL_free(stream);
            for (0..turns) |_| try t.turn();
            var written: usize = 0;
            _ = c.SSL_write_ex2(stream, &body, body.len, 0, &written);
            for (0..15) |_| try t.turn();
        }
        c.SSL_free(try t.get(1));
        try std.testing.expectEqual(1, t.server.stats().connections_accepted);
    }
}
