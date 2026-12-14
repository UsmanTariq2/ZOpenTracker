const std = @import("std");
const observation = @import("observation.zig");

pub const min_capacity: usize = 2;
pub const max_capacity: usize = 65_536;

/// One announce worker is the sole producer and the accounting reducer is
/// the sole consumer. A reservation is intentionally unpublished until the
/// store mutation has succeeded and the observation is complete.
pub const Queue = struct {
    allocator: std.mem.Allocator,
    slots: []observation.Observation,
    mask: usize,
    // Keep the producer's writes off the consumer's cache line. Each side
    // refreshes its private bound only when it would otherwise stall.
    producer: struct {
        write_position: std.atomic.Value(u64) = .init(0),
        cached_read: u64 = 0,
        producer_reserved: bool = false,
        reserved_position: u64 = 0,
    } align(std.atomic.cache_line) = .{},
    consumer: struct {
        read_position: std.atomic.Value(u64) = .init(0),
        cached_write: u64 = 0,
    } align(std.atomic.cache_line) = .{},

    pub const Reservation = struct {
        queue: *Queue,
        position: u64,
        active: bool = true,

        pub fn publish(
            self: *Reservation,
            value: observation.Observation,
        ) void {
            std.debug.assert(self.active);
            std.debug.assert(self.queue.producer.producer_reserved);
            std.debug.assert(self.queue.producer.reserved_position == self.position);
            const index = @as(usize, @intCast(self.position)) &
                self.queue.mask;
            self.queue.slots[index] = value;
            self.queue.producer.producer_reserved = false;
            self.active = false;
            self.queue.producer.write_position.store(self.position +% 1, .release);
        }

        pub fn cancel(self: *Reservation) void {
            std.debug.assert(self.active);
            std.debug.assert(self.queue.producer.producer_reserved);
            std.debug.assert(self.queue.producer.reserved_position == self.position);
            self.queue.producer.producer_reserved = false;
            self.active = false;
        }
    };

    pub fn init(
        allocator: std.mem.Allocator,
        capacity_value: usize,
    ) !Queue {
        if (capacity_value < min_capacity or
            capacity_value > max_capacity or
            !std.math.isPowerOfTwo(capacity_value))
            return error.InvalidQueueCapacity;
        return .{
            .allocator = allocator,
            .slots = try allocator.alloc(
                observation.Observation,
                capacity_value,
            ),
            .mask = capacity_value - 1,
        };
    }

    pub fn deinit(self: *Queue) void {
        std.debug.assert(!self.producer.producer_reserved);
        self.allocator.free(self.slots);
        self.* = undefined;
    }

    pub fn capacity(self: *const Queue) usize {
        return self.slots.len;
    }

    pub fn reserve(self: *Queue) ?Reservation {
        std.debug.assert(!self.producer.producer_reserved);
        const write = self.producer.write_position.load(.monotonic);
        if (write -% self.producer.cached_read >= self.slots.len) {
            self.producer.cached_read = self.consumer.read_position.load(.acquire);
            if (write -% self.producer.cached_read >= self.slots.len) return null;
        }
        self.producer.producer_reserved = true;
        self.producer.reserved_position = write;
        return .{ .queue = self, .position = write };
    }

    pub fn pop(self: *Queue) ?observation.Observation {
        const read = self.consumer.read_position.load(.monotonic);
        if (read == self.consumer.cached_write) {
            self.consumer.cached_write = self.producer.write_position.load(.acquire);
            if (read == self.consumer.cached_write) return null;
        }
        const result = self.slots[
            @as(usize, @intCast(read)) & self.mask
        ];
        self.consumer.read_position.store(read +% 1, .release);
        return result;
    }

    pub fn countApprox(self: *const Queue) usize {
        // Read the consumer first so a concurrent drain cannot underflow.
        // The producer may lap this snapshot while the observer is preempted.
        const read = self.consumer.read_position.load(.acquire);
        const write = self.producer.write_position.load(.acquire);
        return @intCast(@min(write -% read, self.slots.len));
    }
};

fn fixture(sequence: u64) observation.Observation {
    return .{
        .observation_id = @splat(@truncate(sequence)),
        .session_tag = @splat(0),
        .info_hash = @splat(0),
        .peer_fingerprint = @splat(0),
        .source_fingerprint = @splat(0),
        .session_sequence = sequence,
        .session_incarnation = 1,
        .principal_id = 0,
        .credential_id = 0,
        .torrent_id = 0,
        .uploaded = 0,
        .downloaded = 0,
        .left = 0,
        .observed_monotonic_seconds = 0,
        .observed_wall_seconds = 0,
        .policy_generation = 0,
        .announce_key = 0,
        .upload_multiplier_bp = 10_000,
        .download_multiplier_bp = 10_000,
        .event = .none,
        .source_family = .v6,
        .source_scope = .global,
        .client_classification = .none,
        .flags = .{},
    };
}

test "reservation is invisible until publish and cancellation consumes no capacity" {
    var queue = try Queue.init(std.testing.allocator, 2);
    defer queue.deinit();

    var cancelled = queue.reserve().?;
    try std.testing.expect(queue.pop() == null);
    cancelled.cancel();
    try std.testing.expectEqual(@as(usize, 0), queue.countApprox());

    var first = queue.reserve().?;
    first.publish(fixture(1));
    var second = queue.reserve().?;
    second.publish(fixture(2));
    try std.testing.expect(queue.reserve() == null);
    try std.testing.expectEqual(@as(u64, 1), queue.pop().?.session_sequence);
    try std.testing.expectEqual(@as(u64, 2), queue.pop().?.session_sequence);
    try std.testing.expect(queue.pop() == null);
}

test "single producer and consumer preserve 100000 observations across wraparound" {
    var queue = try Queue.init(std.testing.allocator, 64);
    defer queue.deinit();
    const total: u64 = 100_000;

    const Producer = struct {
        fn run(target: *Queue, count: u64) void {
            var sequence: u64 = 1;
            while (sequence <= count) {
                if (target.reserve()) |reservation_value| {
                    var reservation = reservation_value;
                    reservation.publish(fixture(sequence));
                    sequence += 1;
                } else {
                    std.atomic.spinLoopHint();
                }
            }
        }
    };
    var producer = try std.Thread.spawn(.{}, Producer.run, .{
        &queue,
        total,
    });
    var expected: u64 = 1;
    while (expected <= total) {
        if (queue.pop()) |value| {
            try std.testing.expectEqual(expected, value.session_sequence);
            expected += 1;
        } else {
            std.atomic.spinLoopHint();
        }
    }
    producer.join();
    try std.testing.expectEqual(@as(usize, 0), queue.countApprox());
}

test "cached SPSC cursors cross u64 rollover and telemetry stays bounded" {
    var q = try Queue.init(std.testing.allocator, 2);
    defer q.deinit();
    const end = std.math.maxInt(u64);
    q.producer.write_position.store(end, .monotonic);
    q.consumer.read_position.store(end, .monotonic);
    q.producer.cached_read = end;
    q.consumer.cached_write = end;
    for (0..2) |i| {
        var r = q.reserve().?;
        r.publish(fixture(i));
    }
    try std.testing.expect(q.reserve() == null);
    try std.testing.expectEqual(2, q.countApprox());
    for (0..2) |i| try std.testing.expectEqual(i, q.pop().?.session_sequence);
    try std.testing.expect(q.pop() == null);
    try std.testing.expectEqual(0, q.countApprox());
    // Simulate a stale read snapshot across more than a full ring.
    q.producer.write_position.store(8, .monotonic);
    try std.testing.expectEqual(q.capacity(), q.countApprox());
}
