const std = @import("std");
const listener = @import("listener.zig");
const Connection = @import("connections.zig").Connection;

/// One request and its response, whichever way the request came in. The
/// request is a complete HTTP/1.1 message and so is the response, which the
/// transport sends once the handler has returned.
pub const Stream = struct {
    allocator: std.mem.Allocator,
    request: []const u8,
    source: std.Io.net.IpAddress,
    response_limit: usize,
    large_response_allowed: bool = true,
    /// HTTPS over TCP: the response may advertise HTTP/3.
    advertise_http3: bool = false,
    /// The TCP connection, if there is one. A full scrape takes it over.
    connection: ?*Connection = null,
    taken_over: bool = false,
    offset: usize = 0,
    response: std.ArrayList(u8) = .empty,

    pub fn deinit(self: *Stream) void {
        self.response.deinit(self.allocator);
    }

    pub fn read(self: *Stream, buffer: []u8) !usize {
        const amount = @min(buffer.len, self.request.len - self.offset);
        @memcpy(buffer[0..amount], self.request[self.offset..][0..amount]);
        self.offset += amount;
        return amount;
    }

    pub fn writeAll(self: *Stream, bytes: []const u8) !void {
        if (self.taken_over) return self.connection.?.writeAll(bytes);
        if (bytes.len > self.response_limit -| self.response.items.len)
            return error.ResponseTooLarge;
        return self.response.appendSlice(self.allocator, bytes);
    }

    pub fn sourceAddress(self: *const Stream) std.Io.net.IpAddress {
        return self.source;
    }
};
