//! A bounded queue that many announce workers fill and one reducer empties.
//!
//! A worker takes a place before it changes the swarm and fills it afterwards,
//! so a full queue refuses an announce while nothing has changed yet. Every
//! place carries a turn number: `n` means free for the n-th reservation, `n + 1`
//! filled by it.
const std = @import("std");
const Observation = @import("observation.zig").Observation;

pub const Queue = struct {
    const Slot = struct {
        turn: std.atomic.Value(u64),
        /// Null when the worker gave the place back.
        item: ?Observation,
    };

    slots: []Slot,
    mask: u64,
    /// The next reservation.
    tail: std.atomic.Value(u64) align(std.atomic.cache_line) = .init(0),
    /// The next place to empty. Only the reducer changes it.
    head: std.atomic.Value(u64) align(std.atomic.cache_line) = .init(0),

    pub fn init(allocator: std.mem.Allocator, capacity: usize) !Queue {
        if (capacity < 2 or !std.math.isPowerOfTwo(capacity)) return error.InvalidQueueCapacity;
        const slots = try allocator.alloc(Slot, capacity);
        for (slots, 0..) |*slot, turn| slot.turn = .init(turn);
        return .{ .slots = slots, .mask = capacity - 1 };
    }

    pub fn deinit(self: *Queue, allocator: std.mem.Allocator) void {
        allocator.free(self.slots);
        self.* = undefined;
    }

    pub const Reservation = struct {
        slot: *Slot,
        turn: u64,

        /// Ends the reservation. The reducer waits for it, so never keep one.
        pub fn publish(self: Reservation, item: ?Observation) void {
            self.slot.item = item;
            self.slot.turn.store(self.turn + 1, .release);
        }
    };

    /// Null when the queue is full.
    pub fn reserve(self: *Queue) ?Reservation {
        var turn = self.tail.load(.monotonic);
        while (true) {
            const slot = &self.slots[@intCast(turn & self.mask)];
            const at = slot.turn.load(.acquire);
            if (at == turn) {
                turn = self.tail.cmpxchgWeak(turn, turn + 1, .monotonic, .monotonic) orelse
                    return .{ .slot = slot, .turn = turn };
            } else if (at < turn) {
                return null;
            } else {
                turn = self.tail.load(.monotonic);
            }
        }
    }

    /// Reducer only. Skips places that were given back. Stops at one that is
    /// reserved and not filled yet, although later ones may be.
    pub fn pop(self: *Queue) ?Observation {
        while (true) {
            const turn = self.head.load(.monotonic);
            const slot = &self.slots[@intCast(turn & self.mask)];
            if (slot.turn.load(.acquire) != turn + 1) return null;
            const item = slot.item;
            slot.turn.store(turn + self.slots.len, .release);
            self.head.store(turn + 1, .release);
            if (item) |filled| return filled;
        }
    }

    /// Places taken, filled or not. Exact only for the reducer, and only
    /// while no worker reserves.
    pub fn countApprox(self: *const Queue) usize {
        const head = self.head.load(.acquire);
        return @intCast(@min(self.tail.load(.acquire) -| head, self.slots.len));
    }
};

fn numbered(user: u64, number: u64) Observation {
    var item = std.mem.zeroes(Observation);
    item.principal_id = user;
    item.session_sequence = number;
    return item;
}

test "a full queue refuses, and places are reused in order" {
    var queue: Queue = try .init(std.testing.allocator, 4);
    defer queue.deinit(std.testing.allocator);
    for (0..10) |round| {
        for (0..4) |i| queue.reserve().?.publish(numbered(1, round * 4 + i));
        try std.testing.expect(queue.reserve() == null);
        try std.testing.expectEqual(@as(usize, 4), queue.countApprox());
        for (0..4) |i| try std.testing.expectEqual(round * 4 + i, queue.pop().?.session_sequence);
        try std.testing.expect(queue.pop() == null);
    }
    try std.testing.expectError(error.InvalidQueueCapacity, Queue.init(std.testing.allocator, 6));
}

test "an unfilled place holds back later ones, a returned one is skipped" {
    var queue: Queue = try .init(std.testing.allocator, 8);
    defer queue.deinit(std.testing.allocator);
    const first = queue.reserve().?;
    const second = queue.reserve().?;
    queue.reserve().?.publish(numbered(1, 3));
    try std.testing.expect(queue.pop() == null);
    second.publish(null);
    first.publish(numbered(1, 1));
    try std.testing.expectEqual(@as(u64, 1), queue.pop().?.session_sequence);
    try std.testing.expectEqual(@as(u64, 3), queue.pop().?.session_sequence);
    try std.testing.expectEqual(@as(usize, 0), queue.countApprox());
}

test "hundreds of workers share a queue without losing or repeating an announce" {
    const workers = 400;
    const each = 100;
    const Shared = struct {
        queue: Queue,
        refused: std.atomic.Value(u64) = .init(0),
        fn work(self: *@This(), id: u64) void {
            for (0..each) |number| {
                const place = while (true) {
                    if (self.queue.reserve()) |place| break place;
                    _ = self.refused.fetchAdd(1, .monotonic);
                    std.Thread.yield() catch {};
                };
                place.publish(numbered(id, number));
            }
        }
    };
    var shared: Shared = .{ .queue = try .init(std.testing.allocator, 64) };
    defer shared.queue.deinit(std.testing.allocator);
    var threads: [workers]std.Thread = undefined;
    for (&threads, 0..) |*thread, id|
        thread.* = try std.Thread.spawn(.{ .stack_size = 1024 * 1024 }, Shared.work, .{ &shared, id });
    var next: [workers]u64 = @splat(0);
    var total: usize = 0;
    while (total < workers * each) {
        const item = shared.queue.pop() orelse {
            std.Thread.yield() catch {};
            continue;
        };
        // One worker's announces keep their order, whatever the others do.
        try std.testing.expectEqual(next[@intCast(item.principal_id)], item.session_sequence);
        next[@intCast(item.principal_id)] += 1;
        total += 1;
    }
    for (threads) |thread| thread.join();
    try std.testing.expect(shared.queue.pop() == null);
    // The queue was far too small, so workers were refused and tried again.
    try std.testing.expect(shared.refused.load(.monotonic) != 0);
}
