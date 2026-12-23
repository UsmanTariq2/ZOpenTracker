const std = @import("std");
const listener = @import("listener.zig");
const tls = @import("../tls/mbedtls.zig");
const ConnectionQueue = @import("connection_queue.zig").ConnectionQueue;

/// One buffered request/response exchange for a transport that is not a
/// byte stream (HTTP/3): the request arrives as a rendered HTTP/1.1 message
/// and the handler's HTTP/1.1 response is captured for re-framing.
pub const Exchange = struct {
    allocator: std.mem.Allocator,
    request: []const u8,
    source: std.Io.net.IpAddress,
    response_limit: usize,
    large_response_allowed: bool = true,
    offset: usize = 0,
    response: std.ArrayList(u8) = .empty,

    pub fn deinit(self: *Exchange) void {
        self.response.deinit(self.allocator);
    }
};

pub const Stream = struct {
    io: std.Io,
    plain: listener.TcpStream,
    write_timeout_seconds: u32,
    tls_session: ?tls.Session = null,
    last_tls_error: [tls.error_buffer_length]u8 = @splat(0),
    exchange: ?*Exchange = null,
    /// When reading gives up, in milliseconds of the awake clock, however
    /// steadily single bytes arrive.
    read_deadline: i64 = std.math.maxInt(i64),
    /// Reading gives up at `yield_at` already if a connection waiting here
    /// could have the worker.
    yield_to: ?*ConnectionQueue = null,
    yield_at: i64 = std.math.maxInt(i64),
    /// Reads and writes end at this time, which the owner sets when it stops.
    stop_at: *const std.atomic.Value(i64) = &never,
    write_deadline: ?std.Io.Timestamp = null,
    /// Owned by the queue and the owner of the connection.
    next: ?*Stream = null,
    network: u64 = 0,

    const never: std.atomic.Value(i64) = .init(std.math.maxInt(i64));
    /// How soon a blocked connection notices `stop_at` and `yield_to`.
    const wait_step_milliseconds = 200;
    /// Enough for a slow but honest client while others wait for its worker.
    const patience_milliseconds = 2000;

    /// Limits the time for everything read from now on.
    pub fn limitReading(self: *Stream, seconds: u32, yield_to: ?*ConnectionQueue) void {
        const now = std.Io.Clock.awake.now(self.io).toMilliseconds();
        self.read_deadline = now +| @as(i64, seconds) * std.time.ms_per_s;
        self.yield_to = yield_to;
        self.yield_at = now +| patience_milliseconds;
    }

    fn readPlain(self: *Stream, buffer: []u8) !usize {
        while (true) {
            const now = std.Io.Clock.awake.now(self.io).toMilliseconds();
            const end = @min(self.read_deadline, self.stop_at.load(.monotonic));
            if (now >= end) return error.ReceiveTimeout;
            if (self.yield_to) |queue|
                if (now >= self.yield_at and queue.wantsWorkerOf(self.io, self.network)) return error.ReceiveTimeout;
            if (try self.plain.readSome(
                self.io,
                buffer,
                @intCast(@min(end - now, wait_step_milliseconds)),
            )) |amount| return amount;
        }
    }

    fn writePlain(self: *Stream, bytes: []const u8, deadline: std.Io.Timestamp) !void {
        var remaining = bytes;
        while (remaining.len != 0) {
            const now = std.Io.Clock.awake.now(self.io).toMilliseconds();
            const end = @min(deadline.toMilliseconds(), self.stop_at.load(.monotonic));
            if (now >= end) return error.SendTimeout;
            const written = try self.plain.writeSome(
                self.io,
                remaining,
                @intCast(@min(end - now, wait_step_milliseconds)),
            );
            remaining = remaining[written..];
        }
    }

    /// In-memory stream for HTTP/3 requests. `plain` is never touched.
    pub fn initExchange(io: std.Io, exchange: *Exchange) Stream {
        return .{
            .io = io,
            .plain = undefined,
            .write_timeout_seconds = 0,
            .exchange = exchange,
        };
    }

    pub fn initPlain(
        io: std.Io,
        plain: listener.TcpStream,
        write_timeout_seconds: u32,
    ) Stream {
        return .{
            .io = io,
            .plain = plain,
            .write_timeout_seconds = write_timeout_seconds,
        };
    }

    pub fn prepareTls(self: *Stream, server: *tls.SharedServer) !void {
        self.last_tls_error = @splat(0);
        self.tls_session = try tls.Session.initShared(
            server,
            self,
            receive,
            send,
            &self.last_tls_error,
        );
        errdefer {
            self.tls_session.?.deinit();
            self.tls_session = null;
        }
    }

    pub fn handshakeTls(self: *Stream) !void {
        try self.tls_session.?.handshake(&self.last_tls_error);
    }

    pub fn enableTls(self: *Stream, server: *tls.SharedServer) !void {
        try self.prepareTls(server);
        try self.handshakeTls();
    }

    pub fn read(self: *Stream, buffer: []u8) !usize {
        if (self.exchange) |exchange| {
            const amount = @min(buffer.len, exchange.request.len - exchange.offset);
            @memcpy(buffer[0..amount], exchange.request[exchange.offset..][0..amount]);
            exchange.offset += amount;
            return amount;
        }
        if (self.tls_session) |*session|
            return session.read(buffer, &self.last_tls_error);
        return self.readPlain(buffer);
    }

    pub fn writeAll(
        self: *Stream,
        io: std.Io,
        bytes: []const u8,
        deadline: std.Io.Timestamp,
    ) !void {
        if (self.exchange) |exchange| {
            if (bytes.len > exchange.response_limit -| exchange.response.items.len)
                return error.ResponseTooLarge;
            return exchange.response.appendSlice(exchange.allocator, bytes);
        }
        if (self.tls_session) |*session| {
            if (std.Io.Clock.awake.now(io).nanoseconds >=
                deadline.nanoseconds)
                return error.SendTimeout;
            self.write_deadline = deadline;
            defer self.write_deadline = null;
            return session.writeAll(bytes, &self.last_tls_error);
        }
        return self.writePlain(bytes, deadline);
    }

    pub fn close(self: *Stream, io: std.Io) void {
        if (self.exchange != null) return;
        if (self.tls_session) |*session| {
            session.closeNotify();
            session.deinit();
            self.tls_session = null;
        }
        self.plain.close(io);
    }

    pub fn sourceAddress(self: *const Stream) std.Io.net.IpAddress {
        if (self.exchange) |exchange| return exchange.source;
        return self.plain.source_address;
    }

    pub fn tlsError(self: *const Stream) []const u8 {
        return std.mem.sliceTo(&self.last_tls_error, 0);
    }

    fn receive(
        context: ?*anyopaque,
        buffer: [*c]u8,
        length: usize,
    ) callconv(.c) isize {
        const self: *Stream = @ptrCast(@alignCast(context orelse return -1));
        const amount = self.readPlain(buffer[0..length]) catch return -1;
        return @intCast(amount);
    }

    fn send(
        context: ?*anyopaque,
        buffer: [*c]const u8,
        length: usize,
    ) callconv(.c) isize {
        const self: *Stream = @ptrCast(@alignCast(context orelse return -1));
        const deadline = self.write_deadline orelse std.Io.Clock.awake.now(self.io).addDuration(
            .fromSeconds(self.write_timeout_seconds),
        );
        self.writePlain(buffer[0..length], deadline) catch return -1;
        return @intCast(length);
    }
};
