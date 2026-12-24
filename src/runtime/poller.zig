//! Tells worker threads which sockets have something to do.
//!
//! Each `Watch` is armed for one event and handed to one worker, which then
//! owns whatever belongs to it until it arms the watch again. Linux uses
//! epoll. Elsewhere one of the waiting workers calls poll or WSAPoll for all,
//! which looks at every waiting socket each time: fine for hundreds of slow
//! connections, slow for many thousands (docs/architecture.md).
const std = @import("std");
const builtin = @import("builtin");
const listener = @import("listener.zig");
const linux = std.os.linux;

pub const Poller = if (builtin.os.tag == .linux and !@import("transport_options").poll) Epoll else Poll;

pub const Watch = struct {
    kind: enum { listener, connection },
    socket: listener.RawSocket,
    /// Used by the poller.
    added: std.atomic.Value(bool) = .init(false),
    interest: listener.Readiness = .read,
    nudged: bool = false,
    next: ?*Watch = null,
};

pub const Epoll = struct {
    fd: linux.fd_t,

    pub fn init(_: std.Io) !Epoll {
        const result = linux.epoll_create1(linux.EPOLL.CLOEXEC);
        if (linux.errno(result) != .SUCCESS) return error.SystemResources;
        return .{ .fd = @intCast(result) };
    }

    pub fn deinit(self: *Epoll, _: std.Io, _: std.mem.Allocator) void {
        _ = linux.close(self.fd);
    }

    pub fn arm(self: *Epoll, _: std.Io, watch: *Watch, interest: listener.Readiness) !void {
        var event: linux.epoll_event = .{
            .events = linux.EPOLL.ONESHOT | @as(u32, if (interest == .read) linux.EPOLL.IN else linux.EPOLL.OUT),
            .data = .{ .ptr = @intFromPtr(watch) },
        };
        // Another worker may have the watch, and even have freed it, as soon
        // as epoll_ctl returns.
        const operation: u32 = if (watch.added.load(.monotonic)) linux.EPOLL.CTL_MOD else linux.EPOLL.CTL_ADD;
        const socket = watch.socket;
        // Pairs with the load in `wait`: the next worker sees what this one wrote.
        watch.added.store(true, .release);
        const result = linux.epoll_ctl(self.fd, operation, socket, &event);
        if (linux.errno(result) != .SUCCESS) return error.SystemResources;
    }

    /// Null after the time or when interrupted.
    pub fn wait(self: *Epoll, _: std.Io, _: std.mem.Allocator, timeout_milliseconds: u31) ?*Watch {
        var event: [1]linux.epoll_event = undefined;
        const result = linux.epoll_wait(self.fd, &event, 1, timeout_milliseconds);
        if (linux.errno(result) != .SUCCESS or result == 0) return null;
        const watch: *Watch = @ptrFromInt(event[0].data.ptr);
        _ = watch.added.load(.acquire);
        return watch;
    }

    /// Arms a listener that may have more connections.
    pub fn again(self: *Epoll, io: std.Io, watch: *Watch) !void {
        return self.arm(io, watch, .read);
    }

    /// Epoll notices that a socket was shut down.
    pub fn nudge(_: *Epoll, _: std.Io, _: *Watch) void {}

    pub fn wakeAll(_: *Epoll, _: std.Io) void {}
};

pub const Poll = struct {
    mutex: std.Io.Mutex = .init,
    changed: std.Io.Condition = .init,
    /// Armed since the last poll, and ready for a worker.
    armed: ?*Watch = null,
    ready: ?*Watch = null,
    last_ready: *Watch = undefined,
    /// A worker is polling. It alone uses the two lists.
    polling: bool = false,
    woken: bool = false,
    descriptors: std.ArrayList(listener.PollFd) = .empty,
    watches: std.ArrayList(*Watch) = .empty,
    /// Sends itself a datagram to end a poll early.
    waker: listener.UdpSocket,
    waker_address: std.Io.net.IpAddress,

    pub fn init(io: std.Io) !Poll {
        const waker = try listener.bindUdp(io, .{ .ip6 = .loopback(0) }, true);
        errdefer waker.close(io);
        var address: std.Io.net.IpAddress = .{ .ip6 = .loopback(0) };
        address.setPort(try listener.boundPort(waker.raw()));
        return .{ .waker = waker, .waker_address = address };
    }

    pub fn deinit(self: *Poll, io: std.Io, allocator: std.mem.Allocator) void {
        self.waker.close(io);
        self.descriptors.deinit(allocator);
        self.watches.deinit(allocator);
    }

    pub fn arm(self: *Poll, io: std.Io, watch: *Watch, interest: listener.Readiness) !void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        watch.interest = interest;
        watch.next = self.armed;
        self.armed = watch;
        self.wake(io);
    }

    /// Hands a listener that may have more connections to the next worker,
    /// after what is ready already, which may be the caller. That saves a poll
    /// for each connection.
    pub fn again(self: *Poll, io: std.Io, watch: *Watch) !void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.push(watch);
        self.changed.signal(io);
    }

    pub fn wait(self: *Poll, io: std.Io, allocator: std.mem.Allocator, timeout_milliseconds: u31) ?*Watch {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        while (self.ready == null) {
            if (self.polling) {
                self.changed.waitUncancelable(io, &self.mutex);
                // Woken without work: the caller looks at the clock, too.
                if (self.ready == null and self.polling) return null;
                continue;
            }
            self.polling = true;
            const found = self.pollOnce(io, allocator, timeout_milliseconds);
            self.polling = false;
            if (!found) {
                self.changed.signal(io);
                return null;
            }
        }
        const watch = self.ready.?;
        self.ready = watch.next;
        // Another worker takes the next one, or polls.
        self.changed.signal(io);
        return watch;
    }

    /// Hands an armed watch to a worker although nothing has happened. Not
    /// every system reports a socket that was shut down.
    pub fn nudge(self: *Poll, io: std.Io, watch: *Watch) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        watch.nudged = true;
        self.wake(io);
    }

    pub fn wakeAll(self: *Poll, io: std.Io) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.changed.broadcast(io);
        self.wake(io);
    }

    fn wake(self: *Poll, io: std.Io) void {
        if (!self.polling or self.woken) return;
        self.woken = true;
        self.waker.send(io, &self.waker_address, "w") catch {};
    }

    /// Called and returns with the mutex held, but polls without it.
    fn pollOnce(self: *Poll, io: std.Io, allocator: std.mem.Allocator, timeout_milliseconds: u31) bool {
        self.add(allocator) catch {
            // No memory to wait for them: let the workers try them now.
            while (self.armed) |watch| {
                self.armed = watch.next;
                self.push(watch);
            }
            return self.ready != null;
        };
        // Nudged while nobody was polling.
        const timeout = for (self.watches.items) |watch| {
            if (watch.nudged) break 0;
        } else timeout_milliseconds;
        self.mutex.unlock(io);
        const count = listener.poll(self.descriptors.items, timeout) catch failed: {
            for (self.descriptors.items) |*descriptor| descriptor.revents = 0;
            break :failed 0;
        };
        if (count != 0 and self.descriptors.items[0].revents != 0) {
            var byte: [8]u8 = undefined;
            _ = self.waker.receiveTimeout(io, &byte, 0) catch {};
        }
        self.mutex.lockUncancelable(io);
        self.woken = false;
        var i = self.watches.items.len;
        while (i != 0) {
            i -= 1;
            if (self.descriptors.items[i + 1].revents == 0 and !self.watches.items[i].nudged) continue;
            _ = self.descriptors.swapRemove(i + 1);
            self.push(self.watches.swapRemove(i));
        }
        return self.ready != null or self.armed != null;
    }

    fn add(self: *Poll, allocator: std.mem.Allocator) !void {
        if (self.descriptors.items.len == 0)
            try self.descriptors.append(allocator, listener.pollFd(self.waker.raw(), .read));
        while (self.armed) |watch| {
            try self.descriptors.ensureUnusedCapacity(allocator, 1);
            try self.watches.append(allocator, watch);
            self.descriptors.appendAssumeCapacity(listener.pollFd(watch.socket, watch.interest));
            self.armed = watch.next;
        }
    }

    fn push(self: *Poll, watch: *Watch) void {
        watch.next = null;
        if (self.ready == null) self.ready = watch else self.last_ready.next = watch;
        self.last_ready = watch;
    }
};

fn expectDelivery(comptime Subject: type) !void {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var poller: Subject = try .init(io);
    defer poller.deinit(io, allocator);
    var sockets: [3]listener.UdpSocket = undefined;
    var watches: [3]Watch = undefined;
    for (&sockets, &watches) |*socket, *watch| {
        socket.* = try listener.bindUdp(io, .{ .ip6 = .loopback(0) }, true);
        watch.* = .{ .kind = .connection, .socket = socket.raw() };
        try poller.arm(io, watch, .read);
    }
    defer for (sockets) |socket| socket.close(io);
    try std.testing.expectEqual(null, poller.wait(io, allocator, 1));
    const target: std.Io.net.IpAddress = .{ .ip6 = .loopback(try listener.boundPort(sockets[1].raw())) };
    try sockets[0].send(io, &target, "x");
    try std.testing.expectEqual(&watches[1], poller.wait(io, allocator, 1000).?);
    // Once only, until it is armed again.
    try std.testing.expectEqual(null, poller.wait(io, allocator, 1));
    try poller.arm(io, &watches[1], .read);
    try std.testing.expectEqual(&watches[1], poller.wait(io, allocator, 1000).?);
    try poller.arm(io, &watches[1], .write);
    try std.testing.expectEqual(&watches[1], poller.wait(io, allocator, 1000).?);

    // Many workers get each of many events exactly once.
    const Worker = struct {
        fn run(subject: *Subject, seen: *std.atomic.Value(u32)) void {
            while (seen.load(.monotonic) < 3000) {
                const watch = subject.wait(std.testing.io, std.testing.allocator, 100) orelse continue;
                _ = seen.fetchAdd(1, .monotonic);
                subject.arm(std.testing.io, watch, .write) catch unreachable;
            }
            subject.wakeAll(std.testing.io);
        }
    };
    var seen: std.atomic.Value(u32) = .init(0);
    var threads: [4]std.Thread = undefined;
    try poller.arm(io, &watches[1], .write);
    for (&threads) |*thread| thread.* = try std.Thread.spawn(.{}, Worker.run, .{ &poller, &seen });
    for (threads) |thread| thread.join();
}

test "a watch is delivered to one worker each time it is armed" {
    try expectDelivery(Poll);
    if (comptime builtin.os.tag == .linux) try expectDelivery(Epoll);
}

test "poll hands over a watch that is nudged before or after it is armed" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var poller: Poll = try .init(io);
    defer poller.deinit(io, allocator);
    const socket = try listener.bindUdp(io, .{ .ip6 = .loopback(0) }, true);
    defer socket.close(io);
    for ([_]bool{ true, false }) |before| {
        var watch: Watch = .{ .kind = .connection, .socket = socket.raw() };
        if (before) poller.nudge(io, &watch);
        try poller.arm(io, &watch, .read);
        if (!before) {
            try std.testing.expectEqual(null, poller.wait(io, allocator, 1));
            poller.nudge(io, &watch);
        }
        // At once, not after the time.
        const start = std.Io.Clock.awake.now(io).toMilliseconds();
        try std.testing.expectEqual(&watch, poller.wait(io, allocator, 10_000).?);
        try std.testing.expect(std.Io.Clock.awake.now(io).toMilliseconds() - start < 5_000);
    }
}
