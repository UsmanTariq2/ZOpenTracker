//! TCP connections that hold a worker only while they have something to do.
//!
//! A `Listener` keeps account of its connections. When it is full, a new
//! connection takes the place of one that waits:
//!
//! 1. one that has not sent anything for a tenth of a second, or else
//! 2. the oldest of the network with the most connections. If that network has
//!    no more than the new one, its connection must have had its time first.
//!
//! The same happens when waiting connections together hold too much memory. Then
//! the network that holds most of it counts, not the one with most connections.
//!
//! One network can thus use everything while nobody else needs it, and a flood
//! from very many networks lets some clients in and serves those, instead of
//! pushing out each before it is served. A connection a worker is using is
//! never closed.
const std = @import("std");
const types = @import("../types.zig");
const listener = @import("listener.zig");
const tls = @import("../tls/mbedtls.zig");
const certificates = @import("certificates.zig");
const poller = @import("poller.zig");
const Poller = poller.Poller;
const log = @import("../logging.zig");

/// The network a connection counts against: an IPv4 /24 or an IPv6 /48. A /48
/// can hold many customers of one provider, so it only decides who has to
/// leave when there is no room. It is not a request rate limit.
///
/// Addresses that are not reachable from the internet count by themselves:
/// behind a proxy, a container network or a router, one of them can stand for
/// every client. 100.64.0.0/10 is shared address space (RFC 6598).
pub fn networkOf(address: types.IpAddress) u64 {
    const source = address.forLimits();
    const local = source.scope() != .global;
    return switch (source) {
        .v4 => |bytes| if (local or (bytes[0] == 100 and bytes[1] & 0xc0 == 64))
            5 << 56 | @as(u64, std.mem.readInt(u32, &bytes, .big))
        else
            4 << 56 | @as(u64, std.mem.readInt(u24, bytes[0..3], .big)),
        .v6 => |bytes| if (local)
            7 << 56 | std.hash.Wyhash.hash(0, &bytes) >> 8
        else
            6 << 56 | @as(u64, std.mem.readInt(u48, bytes[0..6], .big)),
    };
}

pub fn isLocal(network: u64) bool {
    return network >> 56 & 1 == 1;
}

/// What a client may send before its handshake is finished: one or two
/// ClientHellos of about 2 KB with post-quantum keys, and little more. OpenSSL
/// alone would collect 128 KB. Client certificates would need a higher limit.
const max_handshake_bytes = 32 * 1024;

pub const Phase = enum { handshake, request, response };

pub const Connection = struct {
    watch: poller.Watch,
    owner: *Listener,
    stream: listener.TcpStream,
    network: u64,
    opened_at: i64,
    /// The current phase ends at this time, in milliseconds of the awake
    /// clock, however steadily single bytes arrive.
    deadline: i64,
    phase: Phase,
    session: ?tls.Session = null,
    /// Bytes of the TLS handshake.
    received: usize = 0,
    tls_error: [tls.error_buffer_length]u8 = @splat(0),
    /// The first part of a request. Whole ones are never copied here.
    input: std.ArrayList(u8) = .empty,
    output: std.ArrayList(u8) = .empty,
    sent: usize = 0,

    // The rest belongs to the owner and its mutex.
    slot: usize,
    by_network: std.DoublyLinkedList.Node = .{},
    by_handshake: std.DoublyLinkedList.Node = .{},
    by_memory: std.DoublyLinkedList.Node = .{},
    by_silence: std.DoublyLinkedList.Node = .{},
    by_deadline: std.DoublyLinkedList.Node = .{},
    /// The list of deadlines it is in.
    listed: Phase,
    waiting: bool = false,
    /// Nothing has arrived yet.
    silent: bool = true,
    handshaking: bool = false,
    /// Kilobytes counted for it.
    held: u32 = 0,
    ended: ?enum { displaced, late } = null,

    /// Kilobytes beyond what every connection has. A TLS session was measured,
    /// with both libraries. After the handshake, OpenSSL needs up to 48 for part
    /// of a 16 KB record, and Mbed TLS always 37.
    fn holds(self: *const Connection) u32 {
        const session: usize = if (self.session == null) 0 else if (self.phase == .handshake) 56 + (self.received + 1023) / 1024 else 48;
        return @intCast(session + (self.input.capacity + self.output.capacity) / 1024);
    }

    pub fn startTls(self: *Connection, server: *tls.SharedServer) !void {
        self.session = try tls.Session.initShared(server, self, receive, send, &self.tls_error);
    }

    pub fn read(self: *Connection, buffer: []u8) !usize {
        if (self.session) |*session| return session.read(buffer, &self.tls_error);
        return self.stream.read(buffer) catch |err| if (err == error.WouldBlock) error.WantRead else err;
    }

    pub fn write(self: *Connection, bytes: []const u8) !usize {
        if (self.session) |*session| return session.write(bytes, &self.tls_error);
        return self.stream.write(bytes) catch |err| if (err == error.WouldBlock) error.WantWrite else err;
    }

    /// Waits until the client has taken everything or the time is up. For a
    /// thread of its own.
    pub fn writeAll(self: *Connection, bytes: []const u8) !void {
        var rest = bytes;
        while (rest.len != 0) {
            if (self.write(rest)) |amount| {
                rest = rest[amount..];
                continue;
            } else |err| {
                const readiness: listener.Readiness = switch (err) {
                    error.WantRead => .read,
                    error.WantWrite => .write,
                    else => return err,
                };
                if (self.owner.now() >= @min(self.deadline, self.owner.stop_at.load(.monotonic))) return error.SendTimeout;
                try self.stream.waitFor(readiness, 200);
            }
        }
    }

    pub fn tlsError(self: *const Connection) []const u8 {
        return std.mem.sliceTo(&self.tls_error, 0);
    }

    fn receive(context: ?*anyopaque, buffer: [*c]u8, length: usize) callconv(.c) isize {
        const self: *Connection = @ptrCast(@alignCast(context.?));
        const handshake = self.phase == .handshake;
        const wanted = if (handshake) @min(length, max_handshake_bytes - self.received) else length;
        if (wanted == 0) return -1;
        const amount = self.stream.read(buffer[0..wanted]) catch |err|
            return if (err == error.WouldBlock) tls.would_block else -1;
        if (handshake) self.received += amount;
        return @intCast(amount);
    }

    fn send(context: ?*anyopaque, buffer: [*c]const u8, length: usize) callconv(.c) isize {
        const self: *Connection = @ptrCast(@alignCast(context.?));
        const amount = self.stream.write(buffer[0..length]) catch |err|
            return if (err == error.WouldBlock) tls.would_block else -1;
        return @intCast(amount);
    }
};

pub const Options = struct {
    limit: usize,
    /// TLS handshakes in progress.
    handshake_limit: usize = 0,
    /// Kilobytes that waiting connections may hold together.
    memory_limit: usize = std.math.maxInt(usize),
    header_seconds: u32,
    write_seconds: u32,
    handshake_seconds: u32 = 0,
    certificate: ?*certificates.Slot = null,
};

/// Read by anyone, changed by the listener.
pub const Counters = struct {
    open: std.atomic.Value(usize) = .init(0),
    handshakes: std.atomic.Value(usize) = .init(0),
    turned_away: TurnedAway = .{},
};

/// Limits the log to one line in a while about clients that are turned away.
const TurnedAway = struct {
    const interval_milliseconds = 10_000;

    count: std.atomic.Value(u64) = .init(0),
    /// When the next line may be written.
    next: std.atomic.Value(i64) = .init(std.math.minInt(i64)),

    /// How many clients to report now, with this one. Null for no line.
    fn note(self: *TurnedAway, now: i64) ?u64 {
        _ = self.count.fetchAdd(1, .monotonic);
        return self.due(now);
    }

    fn due(self: *TurnedAway, now: i64) ?u64 {
        if (self.count.load(.monotonic) == 0) return null;
        const next = self.next.load(.monotonic);
        if (now < next or self.next.cmpxchgStrong(next, now + interval_milliseconds, .monotonic, .monotonic) != null) return null;
        return self.count.swap(0, .monotonic);
    }
};

test "clients turned away are reported once in ten seconds with their number" {
    var turned_away: TurnedAway = .{};
    try std.testing.expectEqual(1, turned_away.note(100_000));
    for (0..5) |_| try std.testing.expectEqual(null, turned_away.note(109_999));
    try std.testing.expectEqual(6, turned_away.note(110_000));
    try std.testing.expectEqual(null, turned_away.note(111_000));
    try std.testing.expectEqual(2, turned_away.note(500_000));
    // Those after the last line are not forgotten.
    try std.testing.expectEqual(null, turned_away.note(501_000));
    try std.testing.expectEqual(null, turned_away.due(509_999));
    try std.testing.expectEqual(1, turned_away.due(510_000));
    try std.testing.expectEqual(null, turned_away.due(600_000));
}

pub const Listener = struct {
    const max_slots = 16384;
    /// A network may be in any of so many neighbouring slots.
    const slots_per_group = 8;
    /// How many candidates are compared before one has to leave.
    const candidates = 32;
    /// Files kept for connections that were told to leave but are not closed yet.
    pub const leaving_limit = 256;
    /// Clients send with their first packet, right after they connect.
    const silence_milliseconds = 100;
    /// The time a slow but honest client needs: a handshake takes one or two
    /// round trips.
    const handshake_patience_milliseconds = 1000;
    const patience_milliseconds = 3000;

    kind: Kind,
    io: std.Io,
    allocator: std.mem.Allocator,
    server: *listener.TcpServer,
    poller: *Poller,
    watch: poller.Watch,
    options: Options,
    /// Set when stopping: every connection ends by then.
    stop_at: *const std.atomic.Value(i64),
    accept_warned_at: i64 = std.math.minInt(i64),

    mutex: std.Io.Mutex = .init,
    seed: u64,
    /// The connections of one network, oldest first. Networks share a slot only
    /// when their group is full, because the one with fewer connections would
    /// lose its places to the other. No choice walks past those that do not
    /// qualify, except the few that a worker is using.
    slots: []std.DoublyLinkedList,
    /// Those that hold memory, and those in a handshake, once more.
    memory_slots: []std.DoublyLinkedList,
    handshake_slots: []std.DoublyLinkedList,
    /// Connections, handshakes and kilobytes of each slot, by themselves to be
    /// quick to compare.
    open_in: []u32,
    handshakes_in: []u32,
    held_in: []u32,
    held: usize = 0,
    silent: std.DoublyLinkedList = .{},
    /// By phase, because all connections get the same time for one. So the first
    /// of each list is the first to end.
    deadlines: std.EnumArray(Phase, std.DoublyLinkedList) = .initFill(.{}),
    cursor: usize = 0,
    leaving: usize = 0,
    counters: *Counters,

    pub const Kind = enum { tracker, local, remote };

    pub fn init(
        io: std.Io,
        allocator: std.mem.Allocator,
        kind: Kind,
        server: *listener.TcpServer,
        shared_poller: *Poller,
        stop_at: *const std.atomic.Value(i64),
        counters: *Counters,
        options: Options,
    ) !Listener {
        const count = std.math.ceilPowerOfTwoAssert(usize, std.math.clamp(options.limit *| 64, 1024, max_slots));
        const slots = try allocator.alloc(std.DoublyLinkedList, if (options.handshake_limit == 0) count * 2 else count * 3);
        errdefer allocator.free(slots);
        @memset(slots, .{});
        const counts = try allocator.alloc(u32, count * 3);
        @memset(counts, 0);
        var seed: u64 = undefined;
        io.random(std.mem.asBytes(&seed));
        return .{
            .kind = kind,
            .io = io,
            .allocator = allocator,
            .server = server,
            .poller = shared_poller,
            .watch = .{ .kind = .listener, .socket = server.raw() },
            .options = options,
            .stop_at = stop_at,
            .counters = counters,
            .seed = seed,
            .slots = slots[0..count],
            .memory_slots = slots[count..][0..count],
            .handshake_slots = slots[count * 2 ..],
            .open_in = counts[0..count],
            .handshakes_in = counts[count..][0..count],
            .held_in = counts[count * 2 ..],
        };
    }

    pub fn deinit(self: *Listener) void {
        self.allocator.free(self.slots.ptr[0 .. self.slots.len * 2 + self.handshake_slots.len]);
        self.allocator.free(self.open_in.ptr[0 .. self.open_in.len * 3]);
    }

    pub fn now(self: *const Listener) i64 {
        return std.Io.Clock.awake.now(self.io).toMilliseconds();
    }

    pub fn deadlineIn(self: *const Listener, seconds: u32) i64 {
        return self.now() +| @as(i64, seconds) * std.time.ms_per_s;
    }

    /// Takes the connection in, if necessary in place of another. Null when
    /// there is no room; the caller closes the stream.
    pub fn enter(self: *Listener, stream: listener.TcpStream, network: u64) ?*Connection {
        const connection = self.allocator.create(Connection) catch |err| {
            self.turnedAway(err, "");
            return null;
        };
        const secure = self.options.certificate != null;
        connection.* = .{
            .watch = .{ .kind = .connection, .socket = stream.raw() },
            .owner = self,
            .stream = stream,
            .network = network,
            .slot = undefined,
            .opened_at = self.now(),
            .deadline = self.deadlineIn(if (secure) self.options.handshake_seconds else self.options.header_seconds),
            .phase = if (secure) .handshake else .request,
            .listed = if (secure) .handshake else .request,
        };
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const slot = self.slotOf(network);
        connection.slot = slot;
        if (self.leaving >= leaving_limit or
            (self.counters.open.load(.monotonic) >= self.options.limit and !self.displace(.places, connection.opened_at, slot)))
        {
            self.allocator.destroy(connection);
            return null;
        }
        self.slots[slot].append(&connection.by_network);
        self.open_in[slot] += 1;
        self.silent.append(&connection.by_silence);
        self.deadlines.getPtr(connection.listed).append(&connection.by_deadline);
        _ = self.counters.open.fetchAdd(1, .monotonic);
        return connection;
    }

    /// Reports a client that was not served for lack of memory, or because of a
    /// fault inside the TLS library, which mostly has the same cause. There can
    /// be thousands a second.
    pub fn turnedAway(self: *Listener, err: anyerror, detail: []const u8) void {
        const count = self.counters.turned_away.note(self.now()) orelse return;
        self.reportTurnedAway(@errorName(err), detail, count);
    }

    fn reportTurnedAway(self: *const Listener, reason: []const u8, detail: []const u8, count: u64) void {
        log.err("Connections to {s} could not be served ({s}{s}{s}). Clients turned away since the last report: {d}.", .{
            switch (self.kind) {
                .tracker => "the tracker",
                .local => "local management",
                .remote => "remote management",
            },
            reason,
            if (detail.len == 0) "" else ": ",
            detail,
            count,
        });
    }

    /// Reports those since the last line at once. For the end of the server.
    pub fn reportRest(self: *Listener) void {
        const count = self.counters.turned_away.count.swap(0, .monotonic);
        if (count != 0) self.reportTurnedAway("as reported before", "", count);
    }

    /// Makes one waiting connection leave, to get its file back.
    pub fn makeRoom(self: *Listener) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        _ = self.displace(.places, self.now(), null);
    }

    /// Before the first step of a handshake. False when too many are under way.
    pub fn enterHandshake(self: *Listener, connection: *Connection) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.counters.handshakes.load(.monotonic) >= self.options.handshake_limit and
            !self.displace(.handshakes, self.now(), connection.slot)) return false;
        connection.handshaking = true;
        self.handshake_slots[connection.slot].append(&connection.by_handshake);
        self.handshakes_in[connection.slot] += 1;
        _ = self.counters.handshakes.fetchAdd(1, .monotonic);
        return true;
    }

    pub fn leaveHandshake(self: *Listener, connection: *Connection) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.forgetHandshake(connection);
    }

    /// The worker is done with the connection until `interest`, and must not
    /// touch it again. On failure it still owns it.
    pub fn park(self: *Listener, connection: *Connection, interest: listener.Readiness, heard: bool) !void {
        {
            self.mutex.lockUncancelable(self.io);
            defer self.mutex.unlock(self.io);
            if (heard) self.forgetSilence(connection);
            const before = connection.held;
            self.setHeld(connection, connection.holds());
            if (connection.held > before) while (self.held > self.options.memory_limit) {
                if (self.leaving >= leaving_limit or !self.displace(.memory, self.now(), connection.slot)) return error.NoMemoryLeft;
            };
            if (connection.listed != connection.phase) {
                self.deadlines.getPtr(connection.listed).remove(&connection.by_deadline);
                connection.listed = connection.phase;
                self.deadlines.getPtr(connection.listed).append(&connection.by_deadline);
            }
            connection.waiting = true;
        }
        self.poller.arm(self.io, &connection.watch, interest) catch |err| {
            _ = self.resumed(connection);
            return err;
        };
    }

    /// The worker owns the connection again. If this returns false, all it
    /// may do is close it.
    pub fn resumed(self: *Listener, connection: *Connection) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        connection.waiting = false;
        return connection.ended == null;
    }

    /// Closes and frees a connection the caller owns.
    pub fn close(self: *Listener, connection: *Connection) void {
        {
            self.mutex.lockUncancelable(self.io);
            defer self.mutex.unlock(self.io);
            if (connection.ended != null) self.leaving -= 1 else self.forget(connection);
        }
        // Only now: until here, `end` could still use the socket.
        if (connection.session) |*session| {
            session.closeNotify();
            session.deinit();
        }
        connection.stream.close(self.io);
        connection.input.deinit(self.allocator);
        connection.output.deinit(self.allocator);
        self.allocator.destroy(connection);
    }

    /// Ends what has waited past its deadline. When stopping, also what has
    /// not asked for anything. True if it has to go on soon: only some end at a
    /// time, because newcomers cannot enter while too many are leaving.
    pub fn sweep(self: *Listener, stopping: bool) bool {
        const time = self.now();
        if (self.counters.turned_away.due(time)) |count| self.reportTurnedAway("as reported before", "", count);
        const stop_at = self.stop_at.load(.monotonic);
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (stopping) {
            var node = self.silent.first;
            while (node) |current| {
                node = current.next;
                const connection: *Connection = @fieldParentPtr("by_silence", current);
                if (connection.waiting) self.end(connection, .late);
            }
        }
        for (&self.deadlines.values) |*list| {
            var node = list.first;
            while (node) |current| {
                node = current.next;
                const connection: *Connection = @fieldParentPtr("by_deadline", current);
                if (!connection.waiting) continue;
                if (time < @min(connection.deadline, stop_at)) break;
                if (!stopping and self.leaving >= leaving_limit / 2) return true;
                self.end(connection, .late);
            }
        }
        return false;
    }

    pub fn isEmpty(self: *Listener) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.counters.open.load(.monotonic) + self.leaving == 0;
    }

    /// The slot the network already has, or else a free one of its group. Only the
    /// oldest connection names the slot, so a network that shares one may get a second.
    fn slotOf(self: *const Listener, network: u64) usize {
        const own: usize = @intCast(std.hash.Wyhash.hash(self.seed, std.mem.asBytes(&network)) & (self.slots.len - 1));
        const start = own - own % slots_per_group;
        var free: ?usize = null;
        for (start..start + slots_per_group) |index| {
            const oldest = self.slots[index].first orelse {
                free = free orelse index;
                continue;
            };
            if (@as(*Connection, @fieldParentPtr("by_network", oldest)).network == network) return index;
        }
        return free orelse own;
    }

    fn setHeld(self: *Listener, connection: *Connection, kilobytes: u32) void {
        const slot = connection.slot;
        if (connection.held == 0 and kilobytes != 0) self.memory_slots[slot].append(&connection.by_memory);
        if (connection.held != 0 and kilobytes == 0) self.memory_slots[slot].remove(&connection.by_memory);
        const total = &self.held_in[slot];
        total.* = total.* - connection.held + kilobytes;
        self.held = self.held - connection.held + kilobytes;
        connection.held = kilobytes;
    }

    /// What there is too little of.
    const Shortage = enum { places, handshakes, memory };

    /// Ends one connection for another in slot `newcomer`, or for none.
    fn displace(self: *Listener, shortage: Shortage, time: i64, newcomer: ?usize) bool {
        const victim = self.chooseVictim(shortage, time, newcomer) orelse return false;
        self.end(victim, .displaced);
        return true;
    }

    fn chooseVictim(self: *Listener, shortage: Shortage, time: i64, newcomer: ?usize) ?*Connection {
        // What clients want arrives together with their connection. Whoever
        // sends nothing gets no share.
        if (shortage == .places) {
            var node = self.silent.first;
            for (0..candidates) |_| {
                const connection: *Connection = @fieldParentPtr("by_silence", node orelse break);
                node = node.?.next;
                if (time - connection.opened_at < silence_milliseconds) break;
                if (!connection.waiting) continue;
                // When the workers are held up, it may only seem silent.
                if (!(connection.stream.hasInput() catch false)) return connection;
                self.forgetSilence(connection);
            }
        }
        const counts = switch (shortage) {
            .places => self.open_in,
            .handshakes => self.handshakes_in,
            .memory => self.held_in,
        };
        const most = std.mem.max(u32, counts);
        // Many networks may have equally many. A few of them are enough to
        // find one that is among the oldest.
        var best: ?*Connection = null;
        var compared: usize = 0;
        for (0..counts.len) |offset| {
            const index = (self.cursor + offset) & (counts.len - 1);
            if (counts[index] != most) continue;
            const candidate = switch (shortage) {
                .places => oldestIn(self.slots[index], "by_network"),
                .handshakes => oldestIn(self.handshake_slots[index], "by_handshake"),
                .memory => oldestIn(self.memory_slots[index], "by_memory"),
            } orelse continue;
            if (best == null or candidate.opened_at < best.?.opened_at) best = candidate;
            compared += 1;
            if (compared == candidates) {
                self.cursor = index + 1;
                break;
            }
        }
        const victim = best orelse return null;
        if (newcomer) |slot| {
            const patience: i64 = if (victim.handshaking) handshake_patience_milliseconds else patience_milliseconds;
            if (most <= counts[slot] + 1 and time - victim.opened_at < patience) return null;
        }
        return victim;
    }

    fn oldestIn(slot: std.DoublyLinkedList, comptime field: []const u8) ?*Connection {
        var node = slot.first;
        while (node) |current| : (node = current.next) {
            const connection: *Connection = @fieldParentPtr(field, current);
            if (connection.waiting) return connection;
        }
        return null;
    }

    /// Whoever gets the event this causes closes it. The connection no longer
    /// counts.
    fn end(self: *Listener, connection: *Connection, reason: @FieldType(Connection, "ended")) void {
        connection.waiting = false;
        connection.ended = reason;
        self.leaving += 1;
        self.forget(connection);
        connection.stream.shutdown();
        self.poller.nudge(self.io, &connection.watch);
    }

    fn forget(self: *Listener, connection: *Connection) void {
        self.forgetHandshake(connection);
        self.forgetSilence(connection);
        self.setHeld(connection, 0);
        self.slots[connection.slot].remove(&connection.by_network);
        self.deadlines.getPtr(connection.listed).remove(&connection.by_deadline);
        self.open_in[connection.slot] -= 1;
        _ = self.counters.open.fetchSub(1, .monotonic);
    }

    fn forgetSilence(self: *Listener, connection: *Connection) void {
        if (!connection.silent) return;
        connection.silent = false;
        self.silent.remove(&connection.by_silence);
    }

    fn forgetHandshake(self: *Listener, connection: *Connection) void {
        if (!connection.handshaking) return;
        connection.handshaking = false;
        self.handshake_slots[connection.slot].remove(&connection.by_handshake);
        self.handshakes_in[connection.slot] -= 1;
        _ = self.counters.handshakes.fetchSub(1, .monotonic);
    }
};

test "networks are IPv4 /24, IPv6 /48 and single local addresses" {
    const address = @import("address.zig");
    const Case = struct { []const u8, []const u8, bool, bool };
    for ([_]Case{
        .{ "192.0.2.1", "192.0.2.200", true, false },
        .{ "192.0.2.1", "192.0.3.1", false, false },
        .{ "::ffff:192.0.2.1", "192.0.2.9", true, false },
        // Behind NAT64, by the IPv4 address.
        .{ "64:ff9b::192.0.2.1", "192.0.2.9", true, false },
        .{ "64:ff9b::192.0.2.1", "64:ff9b::192.0.3.1", false, false },
        .{ "64:ff9b:1:fffe::192.0.2.1", "192.0.2.9", true, false },
        .{ "64:ff9b:1::10.1.2.3", "64:ff9b:1::10.1.2.4", false, true },
        .{ "64:ff9c::192.0.2.1", "64:ff9c::192.0.3.1", true, false },
        .{ "2001:4860:1:2::1", "2001:4860:1:ffff::2", true, false },
        .{ "2001:4860:1::1", "2001:4860:2::1", false, false },
        .{ "127.0.0.1", "127.0.0.2", false, true },
        .{ "10.1.2.3", "10.1.2.4", false, true },
        .{ "::ffff:172.17.0.1", "172.17.0.1", true, true },
        .{ "100.64.0.1", "100.127.0.1", false, true },
        .{ "100.63.0.1", "100.63.0.2", true, false },
        .{ "100.128.0.1", "100.128.0.2", true, false },
        .{ "::1", "fe80::1", false, true },
        .{ "fd00:1:2:3::4", "fd00:1:2:3::5", false, true },
    }) |case| {
        const a = networkOf(address.fromSocket(try .parse(case[0], 0)));
        const b = networkOf(address.fromSocket(try .parse(case[1], 0)));
        try std.testing.expectEqual(case[2], a == b);
        try std.testing.expectEqual(case[3], isLocal(a));
    }
}

const Fixture = struct {
    const io = std.testing.io;
    server: listener.TcpServer,
    port: u16,
    poll: Poller,
    counters: Counters = .{},
    stop_at: std.atomic.Value(i64) = .init(std.math.maxInt(i64)),
    owner: Listener = undefined,
    clients: [Listener.leaving_limit]std.Io.net.Stream = undefined,
    connected: usize = 0,
    /// For the listener, whose clock stands still: a slow computer makes no
    /// connection older than the test says.
    stopped_clock: std.Io.VTable,

    fn init(self: *Fixture, options: Options) !void {
        const server = try listener.listenTcp(io, .{ .ip6 = .loopback(0) }, true, 16);
        self.* = .{
            .server = server,
            .port = try listener.boundPort(server.raw()),
            .poll = try .init(io),
            .stopped_clock = io.vtable.*,
        };
        self.stopped_clock.now = struct {
            fn now(_: ?*anyopaque, _: std.Io.Clock) std.Io.Timestamp {
                return .fromNanoseconds(std.time.ns_per_hour);
            }
        }.now;
        self.owner = try .init(.{ .userdata = io.userdata, .vtable = &self.stopped_clock }, std.testing.allocator, .tracker, &self.server, &self.poll, &self.stop_at, &self.counters, options);
    }

    fn deinit(self: *Fixture) void {
        for (self.clients[0..self.connected]) |client| client.close(io);
        self.owner.deinit();
        self.poll.deinit(io, std.testing.allocator);
        self.server.deinit(io);
    }

    /// A connection of `network`, opened `age` milliseconds ago.
    fn enter(self: *Fixture, network: u64, age: i64) !?*Connection {
        const address: std.Io.net.IpAddress = .{ .ip6 = .loopback(self.port) };
        self.clients[self.connected] = try address.connect(io, .{ .mode = .stream });
        self.connected += 1;
        const stream = while (true) {
            break self.server.accept() catch |err| {
                if (err != error.WouldBlock) return err;
                continue;
            };
        };
        const connection = self.owner.enter(stream, network) orelse {
            stream.close(io);
            return null;
        };
        connection.opened_at -= age;
        return connection;
    }

    /// The connection that had to leave, which is then closed.
    fn left(self: *Fixture) !*Connection {
        const watch = self.poll.wait(io, std.testing.allocator, 1000) orelse return error.NobodyLeft;
        const connection: *Connection = @fieldParentPtr("watch", watch);
        try std.testing.expect(!self.owner.resumed(connection));
        self.owner.close(connection);
        return connection;
    }
};

test "who has to leave when there is no room" {
    var f: Fixture = undefined;
    try f.init(.{ .limit = 4, .header_seconds = 5, .write_seconds = 5 });
    defer f.deinit();
    const active = (try f.enter(1, 9000)).?;
    const first = (try f.enter(1, 3000)).?;
    const second = (try f.enter(1, 2500)).?;
    const other = (try f.enter(2, 4000)).?;
    try f.owner.park(first, .read, true);
    try f.owner.park(second, .read, true);
    try f.owner.park(other, .read, true);

    // The oldest of the network with the most, but never one in use.
    const silent = (try f.enter(3, 1500)).?;
    try std.testing.expectEqual(first, try f.left());
    try f.owner.park(silent, .read, false);
    // Whoever has sent nothing for a while goes before all others.
    const fresh = (try f.enter(4, 0)).?;
    try std.testing.expectEqual(silent, try f.left());
    try f.owner.park(fresh, .read, false);
    // One that has just come does not.
    const next = (try f.enter(5, 0)).?;
    try std.testing.expectEqual(second, try f.left());

    // With one of each network, a new one waits for its turn.
    other.opened_at += 2000;
    try std.testing.expectEqual(null, try f.enter(6, 0));
    other.opened_at -= 2000;

    // Nobody waits any more: the newcomer has to go.
    try std.testing.expect(f.owner.resumed(other));
    try std.testing.expect(f.owner.resumed(fresh));
    try std.testing.expectEqual(null, try f.enter(6, 0));
    for ([_]*Connection{ active, other, fresh, next }) |connection| f.owner.close(connection);
    try std.testing.expect(f.owner.isEmpty());
}

test "networks with the same hash are counted apart" {
    var f: Fixture = undefined;
    try f.init(.{ .limit = 11, .header_seconds = 5, .write_seconds = 5 });
    defer f.deinit();
    // One more than fit in a group.
    var networks: [Listener.slots_per_group + 1]u64 = undefined;
    var next: u64 = 1;
    for (&networks) |*network| {
        while (f.owner.slotOf(next) != f.owner.slotOf(1)) next += 1;
        network.* = next;
        next += 1;
    }
    const honest = (try f.enter(networks[0], 9000)).?;
    try f.owner.park(honest, .read, true);
    var attackers: [10]*Connection = undefined;
    for (&attackers, [_]usize{ 1, 1, 1, 2, 3, 4, 5, 6, 7, 8 }) |*connection, index| {
        connection.* = (try f.enter(networks[index], 4000)).?;
        try f.owner.park(connection.*, .read, true);
    }
    // Not the oldest one, but one of the network with three.
    const new = (try f.enter(networks[0], 0)).?;
    try std.testing.expectEqual(attackers[0], try f.left());
    // The last one had to share.
    var used: usize = 0;
    for (f.owner.open_in) |count| used += @intFromBool(count != 0);
    try std.testing.expectEqual(Listener.slots_per_group, used);
    f.owner.close(new);
    for (attackers[1..] ++ .{honest}) |connection| {
        try std.testing.expect(f.owner.resumed(connection));
        f.owner.close(connection);
    }
    try std.testing.expect(f.owner.isEmpty());
}

test "a request that no worker has got to yet is not silence" {
    var f: Fixture = undefined;
    try f.init(.{ .limit = 1, .header_seconds = 5, .write_seconds = 5 });
    defer f.deinit();
    const early = (try f.enter(1, 200)).?;
    try f.owner.park(early, .read, false);
    var writer = f.clients[0].writer(Fixture.io, &.{});
    try writer.interface.writeAll("G");
    while (!try early.stream.hasInput()) {}
    try std.testing.expectEqual(null, try f.enter(2, 0));
    try std.testing.expect(f.owner.resumed(early));
    f.owner.close(early);
}

test "connections end at their deadline, and silent ones when stopping" {
    var f: Fixture = undefined;
    try f.init(.{ .limit = 4, .header_seconds = 5, .write_seconds = 5 });
    defer f.deinit();
    const late = (try f.enter(1, 0)).?;
    const busy = (try f.enter(1, 0)).?;
    const silent = (try f.enter(1, 0)).?;
    late.deadline = 0;
    busy.deadline = 0;
    try f.owner.park(late, .read, true);
    try f.owner.park(silent, .read, false);
    try std.testing.expect(!f.owner.sweep(false));
    try std.testing.expectEqual(late, try f.left());
    try std.testing.expect(!f.owner.sweep(true));
    try std.testing.expectEqual(silent, try f.left());
    try std.testing.expect(f.owner.resumed(busy));
    busy.deadline = std.math.maxInt(i64);
    try f.owner.park(busy, .read, true);
    try std.testing.expect(!f.owner.sweep(true));
    f.stop_at.store(0, .monotonic);
    try std.testing.expect(!f.owner.sweep(true));
    try std.testing.expectEqual(busy, try f.left());
    try std.testing.expect(f.owner.isEmpty());
}

test "many deadlines at once leave room for newcomers" {
    var f: Fixture = undefined;
    try f.init(.{ .limit = 1000, .header_seconds = 5, .write_seconds = 5 });
    defer f.deinit();
    const some = Listener.leaving_limit / 2;
    for (0..some + 10) |_| {
        const connection = (try f.enter(1, 0)).?;
        connection.deadline = 0;
        try f.owner.park(connection, .read, true);
    }
    try std.testing.expect(f.owner.sweep(false));
    try std.testing.expectEqual(some, f.owner.leaving);
    f.owner.close((try f.enter(2, 0)).?);
    for (0..10) |_| _ = try f.left();
    try std.testing.expect(!f.owner.sweep(false));
    for (0..some) |_| _ = try f.left();
    try std.testing.expect(f.owner.isEmpty());
}

test "who has to leave when waiting connections hold too much memory" {
    var f: Fixture = undefined;
    try f.init(.{ .limit = 16, .memory_limit = 40, .header_seconds = 5, .write_seconds = 5 });
    defer f.deinit();
    const Hold = struct {
        fn hold(connection: *Connection, kilobytes: usize) !void {
            try connection.input.ensureTotalCapacityPrecise(std.testing.allocator, kilobytes * 1024);
            try connection.owner.park(connection, .read, true);
        }
    };
    // Many small ones of a network do not matter, nor how old they are.
    var small: [5]*Connection = undefined;
    for (&small) |*connection| {
        connection.* = (try f.enter(1, 9000)).?;
        try Hold.hold(connection.*, 2);
    }
    // One that holds nothing gives nothing back.
    const empty = (try f.enter(2, 9000)).?;
    try Hold.hold(empty, 0);
    const large = (try f.enter(2, 500)).?;
    try Hold.hold(large, 16);
    const other = (try f.enter(3, 400)).?;
    try Hold.hold(other, 8);
    const new = (try f.enter(4, 0)).?;
    try Hold.hold(new, 8);
    try std.testing.expectEqual(large, try f.left());
    try std.testing.expectEqual(26, f.owner.held);

    // Nobody holds more than this one, and none has had its time.
    const last = (try f.enter(5, 0)).?;
    for (small) |connection| connection.opened_at += 9000;
    try std.testing.expectError(error.NoMemoryLeft, Hold.hold(last, 16));
    for (small) |connection| connection.opened_at -= 9000;
    f.owner.close(last);
    try std.testing.expectEqual(26, f.owner.held);

    for (small ++ .{ empty, other, new }) |connection| {
        try std.testing.expect(f.owner.resumed(connection));
        f.owner.close(connection);
    }
    try std.testing.expectEqual(0, f.owner.held);
}

test "handshakes have a limit of their own" {
    var f: Fixture = undefined;
    try f.init(.{ .limit = 8, .handshake_limit = 2, .header_seconds = 5, .write_seconds = 5 });
    defer f.deinit();
    const finished = (try f.enter(1, 9000)).?;
    try std.testing.expect(f.owner.enterHandshake(finished));
    f.owner.leaveHandshake(finished);
    try f.owner.park(finished, .read, true);
    const old = (try f.enter(1, 2000)).?;
    const new = (try f.enter(2, 400)).?;
    try std.testing.expect(f.owner.enterHandshake(old));
    try std.testing.expect(f.owner.enterHandshake(new));
    const third = (try f.enter(3, 0)).?;
    // Finished ones are not even looked at, however many there are.
    try std.testing.expectEqual(&old.by_handshake, f.owner.handshake_slots[old.slot].first);
    // Both are in use.
    try std.testing.expect(!f.owner.enterHandshake(third));
    try f.owner.park(new, .read, true);
    try f.owner.park(old, .read, true);
    old.opened_at += 1500;
    try std.testing.expect(!f.owner.enterHandshake(third));
    old.opened_at -= 1500;
    try std.testing.expect(f.owner.enterHandshake(third));
    try std.testing.expectEqual(old, try f.left());
    try std.testing.expectEqual(2, f.counters.handshakes.load(.monotonic));
    try std.testing.expect(f.owner.resumed(finished) and f.owner.resumed(new));
    for ([_]*Connection{ finished, new, third }) |connection| f.owner.close(connection);
    try std.testing.expectEqual(0, f.counters.handshakes.load(.monotonic));
}
