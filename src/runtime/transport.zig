const std = @import("std");
const listener = @import("listener.zig");
const tls = @import("../tls/mbedtls.zig");

/// One buffered request/response exchange for a transport that is not a
/// byte stream (HTTP/3): the request arrives as a rendered HTTP/1.1 message
/// and the handler's HTTP/1.1 response is captured for re-framing.
pub const Exchange = struct {
    allocator: std.mem.Allocator,
    request: []const u8,
    source: std.Io.net.IpAddress,
    response_limit: usize,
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

    pub fn read(self: *Stream, io: std.Io, buffer: []u8) !usize {
        if (self.exchange) |exchange| {
            const amount = @min(buffer.len, exchange.request.len - exchange.offset);
            @memcpy(buffer[0..amount], exchange.request[exchange.offset..][0..amount]);
            exchange.offset += amount;
            return amount;
        }
        if (self.tls_session) |*session|
            return session.read(buffer, &self.last_tls_error);
        return self.plain.read(io, buffer);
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
            return session.writeAll(bytes, &self.last_tls_error);
        }
        return self.plain.writeAll(io, bytes, deadline);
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
        const amount = self.plain.read(
            self.io,
            buffer[0..length],
        ) catch return -1;
        return @intCast(amount);
    }

    fn send(
        context: ?*anyopaque,
        buffer: [*c]const u8,
        length: usize,
    ) callconv(.c) isize {
        const self: *Stream = @ptrCast(@alignCast(context orelse return -1));
        const deadline = std.Io.Clock.awake.now(self.io).addDuration(
            .fromSeconds(self.write_timeout_seconds),
        );
        self.plain.writeAll(
            self.io,
            buffer[0..length],
            deadline,
        ) catch return -1;
        return @intCast(length);
    }
};
