const std = @import("std");
const types = @import("types.zig");

pub const Target = struct {
    source: types.IpAddress,
    port: u16,
    user_id: u64,
    torrent_id: u64,
    observed_at: i64,

    /// The target cannot contain an alternate client-supplied address. Its
    /// only constructor accepts the canonical kernel-observed source.
    pub fn fromObservedSource(
        source: types.IpAddress,
        announced_port: u16,
        user_id: u64,
        torrent_id: u64,
        observed_at: i64,
    ) !Target {
        if (announced_port == 0) return error.InvalidAnnouncedPort;
        if (user_id == 0 or torrent_id == 0)
            return error.InvalidPrivateIdentity;
        if (!source.scope().publishable())
            return error.ProhibitedProbeDestination;
        return .{
            .source = source,
            .port = announced_port,
            .user_id = user_id,
            .torrent_id = torrent_id,
            .observed_at = observed_at,
        };
    }
};

/// One announce worker owns the producer side and exactly one probe worker
/// owns the consumer side. Admission never waits and memory is fixed at
/// initialization.
pub const Queue = struct {
    allocator: std.mem.Allocator,
    slots: []Target,
    mask: usize,
    write_position: std.atomic.Value(u64) = .init(0),
    read_position: std.atomic.Value(u64) = .init(0),

    pub fn init(
        allocator: std.mem.Allocator,
        capacity_value: usize,
    ) !Queue {
        if (capacity_value < 16 or capacity_value > 4096 or
            !std.math.isPowerOfTwo(capacity_value))
            return error.InvalidQueueCapacity;
        return .{
            .allocator = allocator,
            .slots = try allocator.alloc(Target, capacity_value),
            .mask = capacity_value - 1,
        };
    }

    pub fn deinit(self: *Queue) void {
        self.allocator.free(self.slots);
        self.* = undefined;
    }

    pub fn tryPush(self: *Queue, target: Target) bool {
        const write = self.write_position.load(.monotonic);
        const read = self.read_position.load(.acquire);
        if (write -% read >= self.slots.len) return false;
        self.slots[@as(usize, @intCast(write)) & self.mask] = target;
        self.write_position.store(write +% 1, .release);
        return true;
    }

    pub fn pop(self: *Queue) ?Target {
        const read = self.read_position.load(.monotonic);
        const write = self.write_position.load(.acquire);
        if (read == write) return null;
        const result = self.slots[@as(usize, @intCast(read)) & self.mask];
        self.read_position.store(read +% 1, .release);
        return result;
    }

    pub fn countApprox(self: *const Queue) usize {
        return @intCast(
            self.write_position.load(.acquire) -%
                self.read_position.load(.acquire),
        );
    }
};

const prefix_shards = 64;
const PrefixKey = [9]u8;

const PrefixSlot = struct {
    key: PrefixKey = @splat(0),
    last_probe_seconds: u64 = 0,
    occupied: bool = false,
};

const PrefixShard = struct {
    mutex: std.Io.Mutex = .init,
    slots: []PrefixSlot = &.{},
};

/// A fixed-allocation `/24` IPv4 and `/64` IPv6 interval gate. A full shard
/// rejects novel prefixes until one slot is old enough to replace.
pub const PrefixGate = struct {
    io: std.Io,
    allocator: std.mem.Allocator,
    storage: []PrefixSlot,
    shards: [prefix_shards]PrefixShard = @splat(.{}),
    seed: u64,
    interval_seconds: u32,

    pub fn init(
        io: std.Io,
        allocator: std.mem.Allocator,
        max_prefixes: usize,
        interval_seconds: u32,
    ) !PrefixGate {
        if (max_prefixes < prefix_shards or max_prefixes > 1_000_000 or
            interval_seconds < 10 or interval_seconds > 86_400)
            return error.InvalidPrefixGateOptions;
        const per_shard = (max_prefixes + prefix_shards - 1) /
            prefix_shards;
        const storage = try allocator.alloc(
            PrefixSlot,
            per_shard * prefix_shards,
        );
        @memset(storage, .{});
        var seed: u64 = undefined;
        io.random(std.mem.asBytes(&seed));
        var result: PrefixGate = .{
            .io = io,
            .allocator = allocator,
            .storage = storage,
            .seed = seed,
            .interval_seconds = interval_seconds,
        };
        for (&result.shards, 0..) |*shard, index|
            shard.slots = storage[index * per_shard .. (index + 1) * per_shard];
        return result;
    }

    pub fn deinit(self: *PrefixGate) void {
        self.allocator.free(self.storage);
        self.* = undefined;
    }

    pub fn allow(
        self: *PrefixGate,
        source: types.IpAddress,
        now_seconds: u64,
    ) bool {
        const key = prefixKey(source);
        const hash = std.hash.Wyhash.hash(self.seed, &key);
        const shard = &self.shards[
            @as(usize, @truncate(hash)) & (prefix_shards - 1)
        ];
        shard.mutex.lockUncancelable(self.io);
        defer shard.mutex.unlock(self.io);
        var replacement: ?*PrefixSlot = null;
        for (shard.slots) |*slot| {
            if (slot.occupied and std.mem.eql(u8, &slot.key, &key)) {
                if (now_seconds -| slot.last_probe_seconds <
                    self.interval_seconds)
                    return false;
                slot.last_probe_seconds = now_seconds;
                return true;
            }
            if (!slot.occupied) {
                replacement = slot;
                break;
            }
            if (replacement == null or
                slot.last_probe_seconds <
                    replacement.?.last_probe_seconds)
                replacement = slot;
        }
        const target = replacement orelse return false;
        if (target.occupied and now_seconds -| target.last_probe_seconds <
            self.interval_seconds)
            return false;
        target.* = .{
            .key = key,
            .last_probe_seconds = now_seconds,
            .occupied = true,
        };
        return true;
    }
};

pub const Manager = struct {
    allocator: std.mem.Allocator,
    queues: []Queue,
    probe_workers: usize,
    prefix_gate: PrefixGate,
    queue_full_total: std.atomic.Value(u64) = .init(0),
    prefix_limited_total: std.atomic.Value(u64) = .init(0),
    attempted_total: std.atomic.Value(u64) = .init(0),
    succeeded_total: std.atomic.Value(u64) = .init(0),
    failed_total: std.atomic.Value(u64) = .init(0),
    evidence_failure_total: std.atomic.Value(u64) = .init(0),
    cursor: []usize,

    pub fn init(
        io: std.Io,
        allocator: std.mem.Allocator,
        announce_workers: usize,
        probe_workers: usize,
        queue_capacity_per_worker: usize,
        max_prefixes: usize,
        prefix_interval_seconds: u32,
    ) !Manager {
        if (announce_workers == 0 or announce_workers > 128 or
            probe_workers == 0 or probe_workers > 16 or
            probe_workers > announce_workers)
            return error.InvalidWorkerCount;
        const queues = try allocator.alloc(Queue, announce_workers);
        errdefer allocator.free(queues);
        var initialized: usize = 0;
        errdefer for (queues[0..initialized]) |*queue| queue.deinit();
        for (queues) |*queue| {
            queue.* = try Queue.init(allocator, queue_capacity_per_worker);
            initialized += 1;
        }
        const cursor = try allocator.alloc(usize, probe_workers);
        errdefer allocator.free(cursor);
        @memset(cursor, 0);
        return .{
            .allocator = allocator,
            .queues = queues,
            .probe_workers = probe_workers,
            .prefix_gate = try PrefixGate.init(
                io,
                allocator,
                max_prefixes,
                prefix_interval_seconds,
            ),
            .cursor = cursor,
        };
    }

    pub fn deinit(self: *Manager) void {
        for (self.queues) |*queue| queue.deinit();
        self.allocator.free(self.queues);
        self.prefix_gate.deinit();
        self.allocator.free(self.cursor);
        self.* = undefined;
    }

    pub fn enqueue(
        self: *Manager,
        announce_worker: usize,
        target: Target,
        now_seconds: u64,
    ) bool {
        if (announce_worker >= self.queues.len) return false;
        if (!self.prefix_gate.allow(target.source, now_seconds)) {
            _ = self.prefix_limited_total.fetchAdd(1, .monotonic);
            return false;
        }
        if (!self.queues[announce_worker].tryPush(target)) {
            _ = self.queue_full_total.fetchAdd(1, .monotonic);
            return false;
        }
        return true;
    }

    /// Each queue is assigned to one probe worker, preserving its SPSC
    /// ownership while round-robin cursoring prevents a busy producer from
    /// starving the others.
    pub fn popForWorker(
        self: *Manager,
        probe_worker: usize,
    ) ?Target {
        if (probe_worker >= self.probe_workers) return null;
        const queue_count = self.queues.len;
        var examined: usize = 0;
        var cursor_value = self.cursor[probe_worker] % queue_count;
        while (examined < queue_count) : (examined += 1) {
            const queue_index = cursor_value;
            cursor_value = (cursor_value + 1) % queue_count;
            if (queue_index % self.probe_workers != probe_worker) continue;
            if (self.queues[queue_index].pop()) |target| {
                self.cursor[probe_worker] = cursor_value;
                return target;
            }
        }
        self.cursor[probe_worker] = cursor_value;
        return null;
    }

    pub fn pendingApprox(self: *const Manager) usize {
        var total: usize = 0;
        for (self.queues) |*queue| total += queue.countApprox();
        return total;
    }
};

fn prefixKey(source: types.IpAddress) PrefixKey {
    var key: PrefixKey = @splat(0);
    switch (source) {
        .v4 => |bytes| {
            key[0] = 4;
            @memcpy(key[1..4], bytes[0..3]);
        },
        .v6 => |bytes| {
            key[0] = 6;
            @memcpy(key[1..9], bytes[0..8]);
        },
    }
    return key;
}

test "probe target accepts only publishable observed source and valid identity" {
    const global: types.IpAddress = .{ .v6 = .{
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
        0,    0,    0,    0,    0, 0, 0, 1,
    } };
    const target = try Target.fromObservedSource(global, 51413, 7, 9, 100);
    try std.testing.expect(target.source.eql(global));
    try std.testing.expectEqual(@as(u16, 51413), target.port);
    try std.testing.expectError(
        error.InvalidAnnouncedPort,
        Target.fromObservedSource(global, 0, 7, 9, 100),
    );
    try std.testing.expectError(
        error.InvalidPrivateIdentity,
        Target.fromObservedSource(global, 51413, 0, 9, 100),
    );
    try std.testing.expectError(
        error.ProhibitedProbeDestination,
        Target.fromObservedSource(
            .{ .v6 = .{
                0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 1,
            } },
            51413,
            7,
            9,
            100,
        ),
    );
    try std.testing.expectError(
        error.ProhibitedProbeDestination,
        Target.fromObservedSource(
            .{ .v4 = .{ 224, 0, 0, 1 } },
            51413,
            7,
            9,
            100,
        ),
    );
}

test "probe queue is fixed nonblocking and preserves wraparound order" {
    var queue = try Queue.init(std.testing.allocator, 16);
    defer queue.deinit();
    const source: types.IpAddress = .{ .v4 = .{ 192, 168, 1, 2 } };
    for (0..16) |index| {
        const target = try Target.fromObservedSource(
            source,
            @intCast(10_000 + index),
            1,
            1,
            1,
        );
        try std.testing.expect(queue.tryPush(target));
    }
    try std.testing.expect(!queue.tryPush(try Target.fromObservedSource(
        source,
        20_000,
        1,
        1,
        1,
    )));
    for (0..8) |index|
        try std.testing.expectEqual(
            @as(u16, @intCast(10_000 + index)),
            queue.pop().?.port,
        );
    for (0..8) |index|
        try std.testing.expect(queue.tryPush(
            try Target.fromObservedSource(
                source,
                @intCast(20_000 + index),
                1,
                1,
                1,
            ),
        ));
    for (8..16) |index|
        try std.testing.expectEqual(
            @as(u16, @intCast(10_000 + index)),
            queue.pop().?.port,
        );
    for (0..8) |index|
        try std.testing.expectEqual(
            @as(u16, @intCast(20_000 + index)),
            queue.pop().?.port,
        );
    try std.testing.expect(queue.pop() == null);
}

test "prefix gate is exact by canonical family prefix and fixed capacity" {
    var gate = try PrefixGate.init(
        std.testing.io,
        std.testing.allocator,
        4096,
        30,
    );
    defer gate.deinit();
    try std.testing.expect(gate.allow(
        .{ .v4 = .{ 192, 0, 2, 1 } },
        100,
    ));
    try std.testing.expect(!gate.allow(
        .{ .v4 = .{ 192, 0, 2, 250 } },
        129,
    ));
    try std.testing.expect(gate.allow(
        .{ .v4 = .{ 192, 0, 2, 250 } },
        130,
    ));
    try std.testing.expect(gate.allow(
        .{ .v6 = .{
            0x20, 1, 0x0d, 0xb8, 0, 0, 0, 1,
            0,    0, 0,    0,    0, 0, 0, 1,
        } },
        100,
    ));
    try std.testing.expect(!gate.allow(
        .{ .v6 = .{
            0x20, 1, 0x0d, 0xb8, 0, 0, 0, 1,
            9,    8, 7,    6,    5, 4, 3, 2,
        } },
        100,
    ));
}

test "manager preserves one producer consumer ownership and fair draining" {
    var manager = try Manager.init(
        std.testing.io,
        std.testing.allocator,
        4,
        2,
        16,
        128,
        10,
    );
    defer manager.deinit();
    for (0..4) |worker| {
        const source: types.IpAddress = .{ .v4 = .{
            10,
            @intCast(worker),
            0,
            1,
        } };
        try std.testing.expect(manager.enqueue(
            worker,
            try Target.fromObservedSource(
                source,
                @intCast(10_000 + worker),
                1,
                1,
                100,
            ),
            100,
        ));
    }
    try std.testing.expectEqual(@as(usize, 4), manager.pendingApprox());
    try std.testing.expectEqual(@as(u16, 10_000), manager.popForWorker(0).?.port);
    try std.testing.expectEqual(@as(u16, 10_002), manager.popForWorker(0).?.port);
    try std.testing.expectEqual(@as(u16, 10_001), manager.popForWorker(1).?.port);
    try std.testing.expectEqual(@as(u16, 10_003), manager.popForWorker(1).?.port);
    try std.testing.expectEqual(@as(usize, 0), manager.pendingApprox());
}

test "queue and prefix saturation remain bounded and nonblocking" {
    var manager = try Manager.init(
        std.testing.io,
        std.testing.allocator,
        1,
        1,
        16,
        4096,
        30,
    );
    defer manager.deinit();
    const queue_slots = manager.queues[0].slots.len;
    const prefix_slots = manager.prefix_gate.storage.len;
    for (0..16) |index| {
        const source: types.IpAddress = .{ .v6 = .{
            0x20,
            1,
            0x0d,
            0xb8,
            @intCast(index),
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            1,
        } };
        try std.testing.expect(manager.enqueue(
            0,
            try Target.fromObservedSource(
                source,
                @intCast(10_000 + index),
                1,
                1,
                100,
            ),
            100,
        ));
    }
    try std.testing.expect(!manager.enqueue(
        0,
        try Target.fromObservedSource(
            .{ .v6 = .{
                0x20, 1, 0x0d, 0xb8, 99, 0, 0, 0,
                0,    0, 0,    0,    0,  0, 0, 1,
            } },
            20_000,
            1,
            1,
            100,
        ),
        100,
    ));
    try std.testing.expectEqual(
        @as(u64, 1),
        manager.queue_full_total.load(.monotonic),
    );
    try std.testing.expect(!manager.enqueue(
        0,
        try Target.fromObservedSource(
            .{ .v6 = .{
                0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0,
                0,    0, 0,    0,    0, 0, 0, 2,
            } },
            20_001,
            1,
            1,
            100,
        ),
        100,
    ));
    try std.testing.expectEqual(
        @as(u64, 1),
        manager.prefix_limited_total.load(.monotonic),
    );
    try std.testing.expectEqual(@as(usize, 16), manager.pendingApprox());
    try std.testing.expectEqual(queue_slots, manager.queues[0].slots.len);
    try std.testing.expectEqual(
        prefix_slots,
        manager.prefix_gate.storage.len,
    );
}
