//! Connections waiting for a worker thread, shared fairly between networks.
const std = @import("std");
const types = @import("../types.zig");
const address = @import("address.zig");
const Stream = @import("transport.zig").Stream;

/// The network a connection counts against: an IPv4 /24 or an IPv6 /48. A /48
/// can hold many customers of one provider, so it only decides who waits and
/// limits connections open at the same moment. It is not a request rate limit.
///
/// 0, which has no limits, for addresses that are not reachable from the
/// internet: behind a proxy, a container network or a router, one of them can
/// stand for every client. 100.64.0.0/10 is shared address space (RFC 6598).
pub fn networkOf(source: types.IpAddress) u64 {
    if (source.scope() != .global) return 0;
    return switch (source) {
        .v4 => |bytes| if (bytes[0] == 100 and bytes[1] & 0xc0 == 64) 0 else 4 << 56 | @as(u64, std.mem.readInt(u24, bytes[0..3], .big)),
        .v6 => |bytes| 6 << 56 | @as(u64, std.mem.readInt(u48, bytes[0..6], .big)),
    };
}

pub const ConnectionQueue = struct {
    pub const max_workers = 64;

    mutex: std.Io.Mutex = .init,
    ready: std.Io.Condition = .init,
    head: ?*Stream = null,
    tail: ?*Stream = null,
    waiting: std.atomic.Value(usize) = .init(0),
    closed: bool = false,
    /// The network each worker is serving; 0 while it is idle or serves one
    /// without limits.
    serving: [max_workers]u64 = @splat(0),
    /// Workers one network may occupy at a time while the queue is open.
    share: usize,

    /// Never blocks. False after `close`.
    pub fn put(self: *ConnectionQueue, io: std.Io, stream: *Stream) bool {
        {
            self.mutex.lockUncancelable(io);
            defer self.mutex.unlock(io);
            if (self.closed) return false;
            stream.next = null;
            if (self.tail) |tail| tail.next = stream else self.head = stream;
            self.tail = stream;
            _ = self.waiting.fetchAdd(1, .monotonic);
        }
        self.ready.signal(io);
        return true;
    }

    /// The oldest connection whose network has a worker to spare. `worker`
    /// has finished its previous one. Null when closed and empty.
    pub fn take(self: *ConnectionQueue, io: std.Io, worker: usize) std.Io.Cancelable!?*Stream {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.serving[worker] = 0;
        while (true) {
            if (self.pick(worker)) |stream| {
                // The worker that became free may allow yet another one.
                if (self.head != null) self.ready.signal(io);
                return stream;
            }
            if (self.closed) return null;
            try self.ready.wait(io, &self.mutex);
        }
    }

    pub fn tryTake(self: *ConnectionQueue, io: std.Io, worker: usize) ?*Stream {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.serving[worker] = 0;
        return self.pick(worker);
    }

    pub fn close(self: *ConnectionQueue, io: std.Io) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.closed = true;
        self.ready.broadcast(io);
    }

    /// Whether a waiting connection could have the worker that serves
    /// `network` now.
    pub fn wantsWorkerOf(self: *ConnectionQueue, io: std.Io, network: u64) bool {
        if (self.waiting.load(.monotonic) == 0) return false;
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        var current = self.head;
        while (current) |stream| : (current = stream.next) {
            if (stream.network == network or self.hasShare(stream.network)) return true;
        }
        return false;
    }

    fn hasShare(self: *const ConnectionQueue, network: u64) bool {
        return self.closed or network == 0 or
            std.mem.countScalar(u64, &self.serving, network) < self.share;
    }

    fn pick(self: *ConnectionQueue, worker: usize) ?*Stream {
        var previous: ?*Stream = null;
        var current = self.head;
        while (current) |stream| : ({
            previous = stream;
            current = stream.next;
        }) {
            if (!self.hasShare(stream.network)) continue;
            if (previous) |before| before.next = stream.next else self.head = stream.next;
            if (self.tail == stream) self.tail = previous;
            stream.next = null;
            self.serving[worker] = stream.network;
            _ = self.waiting.fetchSub(1, .monotonic);
            return stream;
        }
        return null;
    }
};

/// Open connections per network. Networks share a counter now and then, which
/// can only make the limit apply earlier.
pub const OpenConnections = struct {
    const slots = 1024;
    counts: [slots]std.atomic.Value(u32) = @splat(.init(0)),
    seed: u64 = 0,

    pub fn enter(self: *OpenConnections, network: u64, limit: usize) bool {
        if (network == 0) return true;
        const count = self.slot(network);
        if (count.fetchAdd(1, .monotonic) < limit) return true;
        _ = count.fetchSub(1, .monotonic);
        return false;
    }

    pub fn leave(self: *OpenConnections, network: u64) void {
        if (network == 0) return;
        _ = self.slot(network).fetchSub(1, .monotonic);
    }

    fn slot(self: *OpenConnections, network: u64) *std.atomic.Value(u32) {
        return &self.counts[std.hash.Wyhash.hash(self.seed, std.mem.asBytes(&network)) % slots];
    }
};

test "one network occupies only its share of the workers" {
    const io = std.testing.io;
    var streams: [5]Stream = undefined;
    for (&streams, [_]u64{ 1, 1, 1, 2, 1 }) |*stream, network| {
        stream.next = null;
        stream.network = network;
    }
    var queue: ConnectionQueue = .{ .share = 2 };
    for (&streams) |*stream| try std.testing.expect(queue.put(io, stream));
    try std.testing.expectEqual(&streams[0], (try queue.take(io, 0)).?);
    try std.testing.expectEqual(&streams[1], (try queue.take(io, 1)).?);
    try std.testing.expectEqual(&streams[3], (try queue.take(io, 2)).?);
    try std.testing.expectEqual(null, queue.tryTake(io, 3));
    // Network 1 waits for its own workers only.
    try std.testing.expect(queue.wantsWorkerOf(io, 1));
    try std.testing.expect(!queue.wantsWorkerOf(io, 2));
    try std.testing.expectEqual(&streams[2], (try queue.take(io, 0)).?);
    // Closing hands out the rest at once, for a quick stop.
    queue.close(io);
    try std.testing.expect(!queue.put(io, &streams[0]));
    try std.testing.expectEqual(&streams[4], (try queue.take(io, 3)).?);
    try std.testing.expectEqual(null, try queue.take(io, 3));
    try std.testing.expect(!queue.wantsWorkerOf(io, 1));
}

test "addresses that can stand for many clients share no limit" {
    const io = std.testing.io;
    for ([_][]const u8{
        "127.0.0.1",   "10.1.2.3", "172.17.0.1", "192.168.1.1",   "169.254.1.1",       "100.64.0.1",
        "100.127.0.1", "::1",      "fe80::1",    "fd00:1:2:3::4", "::ffff:172.17.0.1",
    }) |text| {
        const source = address.fromSocket(try .parse(text, 0));
        try std.testing.expectEqual(0, networkOf(source));
    }
    for ([_][]const u8{ "100.63.0.1", "100.128.0.1", "172.32.0.1", "2001:db8::1", "::ffff:192.0.2.1" }) |text| {
        const source = address.fromSocket(try .parse(text, 0));
        try std.testing.expect(networkOf(source) != 0);
    }
    var streams: [3]Stream = undefined;
    for (&streams) |*stream| {
        stream.next = null;
        stream.network = 0;
    }
    var queue: ConnectionQueue = .{ .share = 1 };
    var open: OpenConnections = .{};
    for (&streams, 0..) |*stream, worker| {
        try std.testing.expect(open.enter(0, 1));
        try std.testing.expect(queue.put(io, stream));
        // Slow ones still make way when others wait.
        try std.testing.expect(queue.wantsWorkerOf(io, 0));
        try std.testing.expectEqual(stream, (try queue.take(io, worker)).?);
    }
    for (streams) |stream| open.leave(stream.network);
    for (&open.counts) |*count| try std.testing.expectEqual(0, count.load(.monotonic));
}

test "networks are IPv4 /24 and IPv6 /48 and have an open-connection limit" {
    const a = networkOf(.{ .v4 = .{ 192, 0, 2, 1 } });
    try std.testing.expectEqual(a, networkOf(.{ .v4 = .{ 192, 0, 2, 99 } }));
    try std.testing.expect(a != networkOf(.{ .v4 = .{ 192, 0, 3, 1 } }));
    var v6: [16]u8 = @splat(0x20);
    const b = networkOf(.{ .v6 = v6 });
    v6[6] = 1;
    try std.testing.expectEqual(b, networkOf(.{ .v6 = v6 }));
    v6[5] = 1;
    try std.testing.expect(b != networkOf(.{ .v6 = v6 }));
    var open: OpenConnections = .{};
    try std.testing.expect(open.enter(a, 2));
    try std.testing.expect(open.enter(a, 2));
    try std.testing.expect(!open.enter(a, 2));
    open.leave(a);
    try std.testing.expect(open.enter(a, 2));
}
