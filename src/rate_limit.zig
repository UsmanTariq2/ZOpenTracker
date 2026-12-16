const std = @import("std");
const types = @import("types.zig");
const maintenance = @import("core/maintenance.zig");

const Key = [9]u8;
pub const shard_count = 64;
const prune_quantum = 256;

const Bucket = struct {
    tokens: u64,
    last_refill_seconds: u64,
    last_seen_seconds: u64,
    sweep_index: usize,
};

const Shard = struct {
    mutex: std.Io.Mutex = .init,
    buckets: std.AutoHashMapUnmanaged(Key, Bucket) = .empty,
    sweep_keys: std.ArrayList(Key) = .empty,
    sweep_cursor: usize = 0,
    removals: maintenance.Removals = .{},
};

pub const RateLimiter = struct {
    io: std.Io,
    allocator: std.mem.Allocator,
    shards: [shard_count]Shard = @splat(.{}),
    shard_seed: u64,
    rate: u32,
    burst: u32,
    max_prefixes: usize,
    bucket_count: std.atomic.Value(usize) = .init(0),
    prune_cursor: std.atomic.Value(usize) = .init(0),

    pub fn init(
        io: std.Io,
        allocator: std.mem.Allocator,
        rate: u32,
        burst: u32,
        max_prefixes: usize,
    ) RateLimiter {
        var seed: u64 = undefined;
        io.random(std.mem.asBytes(&seed));
        return .{
            .io = io,
            .allocator = allocator,
            .shard_seed = seed,
            .rate = rate,
            .burst = burst,
            .max_prefixes = max_prefixes,
        };
    }

    pub fn deinit(self: *RateLimiter) void {
        for (&self.shards) |*shard| {
            shard.buckets.deinit(self.allocator);
            shard.sweep_keys.deinit(self.allocator);
        }
        self.* = undefined;
    }

    pub fn allow(self: *RateLimiter, source: types.IpAddress, now_seconds: u64) bool {
        return self.allowKey(prefixKey(source), now_seconds);
    }

    pub fn allowPrincipal(
        self: *RateLimiter,
        principal_id: u64,
        now_seconds: u64,
    ) bool {
        var key: Key = undefined;
        key[0] = 0xa1;
        std.mem.writeInt(u64, key[1..9], principal_id, .big);
        return self.allowKey(key, now_seconds);
    }

    fn allowKey(self: *RateLimiter, key: Key, now_seconds: u64) bool {
        const shard = self.shardFor(key);
        shard.mutex.lockUncancelable(self.io);
        defer shard.mutex.unlock(self.io);

        if (shard.buckets.getPtr(key)) |bucket| {
            const elapsed = now_seconds -| bucket.last_refill_seconds;
            const refill = std.math.mul(u64, elapsed, self.rate) catch
                std.math.maxInt(u64);
            bucket.tokens = @min(@as(u64, self.burst), bucket.tokens +| refill);
            bucket.last_refill_seconds = now_seconds;
            bucket.last_seen_seconds = now_seconds;
            if (bucket.tokens == 0) return false;
            bucket.tokens -= 1;
            return true;
        }

        if (!self.reserveBucket()) return false;
        shard.sweep_keys.append(self.allocator, key) catch {
            _ = self.bucket_count.fetchSub(1, .monotonic);
            return false;
        };
        shard.buckets.put(self.allocator, key, .{
            .tokens = self.burst - 1,
            .last_refill_seconds = now_seconds,
            .last_seen_seconds = now_seconds,
            .sweep_index = shard.sweep_keys.items.len - 1,
        }) catch {
            _ = shard.sweep_keys.pop();
            _ = self.bucket_count.fetchSub(1, .monotonic);
            return false;
        };
        return true;
    }

    /// Drops entries last used before the cutoff and looks at up to `budget`
    /// of them.
    pub fn prune(self: *RateLimiter, cutoff_seconds: u64, budget: usize) usize {
        if (budget == 0) return 0;
        const start = self.prune_cursor.fetchAdd(1, .monotonic);
        var removed: usize = 0;
        var left = budget;
        for (0..shard_count) |offset| {
            if (left == 0) break;
            removed += self.pruneShard(start +% offset, cutoff_seconds, &left);
        }
        return removed;
    }

    /// Looks at every entry of one shard, a different one in each call:
    /// `shard_count` calls cover the table, whatever its size.
    pub fn pruneNextShard(self: *RateLimiter, cutoff_seconds: u64) usize {
        var unlimited: usize = std.math.maxInt(usize);
        return self.pruneShard(self.prune_cursor.fetchAdd(1, .monotonic), cutoff_seconds, &unlimited);
    }

    /// At most one lap over the shard. The lock is released after every
    /// `prune_quantum` entries.
    fn pruneShard(self: *RateLimiter, index: usize, cutoff_seconds: u64, left: *usize) usize {
        const shard = &self.shards[index % shard_count];
        var removed: usize = 0;
        var lap: ?usize = null;
        while (left.* != 0 and lap != 0) {
            shard.mutex.lockUncancelable(self.io);
            defer maintenance.unlockForOthers(&shard.mutex, self.io);
            const entries = shard.sweep_keys.items.len;
            const visits = @min(left.*, prune_quantum, lap orelse entries, entries);
            if (visits == 0) break;
            lap = (lap orelse entries) - visits;
            left.* -= visits;
            for (0..visits) |_| {
                if (shard.sweep_cursor >= shard.sweep_keys.items.len)
                    shard.sweep_cursor = 0;
                const key = shard.sweep_keys.items[shard.sweep_cursor];
                if (shard.buckets.get(key).?.last_seen_seconds < cutoff_seconds) {
                    removeBucketLocked(shard, key);
                    removed += 1;
                } else {
                    shard.sweep_cursor += 1;
                }
            }
        }
        if (removed != 0)
            _ = self.bucket_count.fetchSub(removed, .monotonic);
        return removed;
    }

    fn shardFor(self: *RateLimiter, key: Key) *Shard {
        const hash = std.hash.Wyhash.hash(self.shard_seed, &key);
        return &self.shards[@as(usize, @truncate(hash)) & (shard_count - 1)];
    }

    fn reserveBucket(self: *RateLimiter) bool {
        var current = self.bucket_count.load(.monotonic);
        while (current < self.max_prefixes) {
            if (self.bucket_count.cmpxchgWeak(
                current,
                current + 1,
                .monotonic,
                .monotonic,
            )) |observed| {
                current = observed;
            } else {
                return true;
            }
        }
        return false;
    }

    pub fn prefixKey(source: types.IpAddress) Key {
        var key: Key = @splat(0);
        switch (source) {
            .v4 => |bytes| {
                key[0] = 4;
                // Canonical IPv4 /24, matching the IPv6 /64 aggregation
                // below. One attacker cannot multiply buckets by rotating
                // host addresses inside the same ordinary source prefix.
                @memcpy(key[1..4], bytes[0..3]);
            },
            .v6 => |bytes| {
                key[0] = 6;
                @memcpy(key[1..9], bytes[0..8]);
            },
        }
        return key;
    }
};

fn removeBucketLocked(shard: *Shard, key: Key) void {
    const removed = shard.buckets.fetchRemove(key).?;
    shard.removals.note(&shard.buckets, std.hash_map.AutoContext(Key){});
    const index = removed.value.sweep_index;
    const last_index = shard.sweep_keys.items.len - 1;
    const moved_key = shard.sweep_keys.items[last_index];
    _ = shard.sweep_keys.swapRemove(index);
    if (index != last_index)
        shard.buckets.getPtr(moved_key).?.sweep_index = index;
    if (shard.sweep_cursor > shard.sweep_keys.items.len)
        shard.sweep_cursor = shard.sweep_keys.items.len;
}

/// Lossy limiter for BEP 15 connect requests, which arrive before any
/// proof of address ownership and so must cost almost nothing.
///
/// Goal: cap reflection and CPU, not per-client fairness. A count-min
/// sketch of `slots` u32 counters keyed by source prefix (IPv4 /24, IPv6
/// /64) with two hash positions per prefix: every connect charges both, and
/// is allowed while the smaller count is within `per_prefix` this second.
/// Collisions only overestimate, so an unlucky prefix may be limited early,
/// never late. Each second the counters reset and the hash is rekeyed, so an
/// attacker cannot learn which prefixes collide. A global ceiling bounds
/// connect replies per second from all sources together; workers claim it
/// from one counter in chunks of `global_chunk`, so the hot path touches no
/// shared cache line for the ceiling.
///
/// One sketch is shared by all workers with relaxed atomics. Per-worker
/// sketches are about 14 ns faster per connect at 8 workers
/// (docs/udp-architecture.md) but would multiply the per-prefix limit by
/// the number of SO_REUSEPORT sockets a prefix's flows hash to.
pub const ConnectLimiter = struct {
    slots: []std.atomic.Value(u32),
    per_prefix: u32,
    global_per_second: u32,
    base_seed: u64,
    second: std.atomic.Value(u64) = .init(0),
    seed: std.atomic.Value(u64) = .init(0),
    global_used: std.atomic.Value(u32) = .init(0),
    budgets: []WorkerBudget,

    pub const global_chunk = 32;

    /// One per worker thread, written only by its worker.
    const WorkerBudget = struct {
        second: u64 align(std.atomic.cache_line) = 0,
        tokens: u32 = 0,
    };

    /// About 64 Ki slots on servers, 4 Ki on embedded builds.
    pub const server_slots = 64 * 1024;
    pub const embedded_slots = 4 * 1024;

    pub fn init(
        io: std.Io,
        allocator: std.mem.Allocator,
        slot_count: usize,
        per_prefix: u32,
        global_per_second: u32,
        /// Distinct `worker_index` values passed to `allow` are below this.
        workers: usize,
    ) !ConnectLimiter {
        std.debug.assert(std.math.isPowerOfTwo(slot_count) and slot_count >= 2);
        const slots = try allocator.alloc(std.atomic.Value(u32), slot_count);
        errdefer allocator.free(slots);
        @memset(slots, .init(0));
        const budgets = try allocator.alloc(WorkerBudget, @max(workers, 1));
        @memset(budgets, .{});
        var seed: u64 = undefined;
        io.random(std.mem.asBytes(&seed));
        return .{
            .slots = slots,
            .per_prefix = per_prefix,
            .global_per_second = global_per_second,
            .base_seed = seed,
            .seed = .init(seed),
            .budgets = budgets,
        };
    }

    pub fn deinit(self: *ConnectLimiter, allocator: std.mem.Allocator) void {
        allocator.free(self.slots);
        allocator.free(self.budgets);
        self.* = undefined;
    }

    /// `worker_index` must be unique to the calling thread.
    pub fn allow(
        self: *ConnectLimiter,
        source: types.IpAddress,
        now_seconds: u64,
        worker_index: usize,
    ) bool {
        self.advance(now_seconds);
        const budget = &self.budgets[worker_index % self.budgets.len];
        if (budget.second != now_seconds) {
            budget.second = now_seconds;
            budget.tokens = 0;
        }
        if (budget.tokens == 0) {
            const used = self.global_used.fetchAdd(global_chunk, .monotonic);
            if (used >= self.global_per_second) return false;
            budget.tokens = @min(global_chunk, self.global_per_second - used);
        }
        budget.tokens -= 1;
        const key = RateLimiter.prefixKey(source);
        const hash = std.hash.Wyhash.hash(self.seed.load(.monotonic), &key);
        const mask = self.slots.len - 1;
        const first: usize = @intCast(hash & mask);
        var second: usize = @intCast((hash >> 32) & mask);
        if (second == first) second ^= 1;
        const a = self.slots[first].fetchAdd(1, .monotonic) +| 1;
        const b = self.slots[second].fetchAdd(1, .monotonic) +| 1;
        return @min(a, b) <= self.per_prefix;
    }

    /// The first caller in a new second clears the counters and rekeys.
    /// Racing callers may count against a half-cleared array; the limiter
    /// is lossy by design.
    fn advance(self: *ConnectLimiter, now_seconds: u64) void {
        const current = self.second.load(.monotonic);
        if (now_seconds <= current) return;
        if (self.second.cmpxchgStrong(current, now_seconds, .monotonic, .monotonic) != null) return;
        self.seed.store(std.hash.Wyhash.hash(self.base_seed, std.mem.asBytes(&now_seconds)), .monotonic);
        for (self.slots) |*slot| slot.store(0, .monotonic);
        self.global_used.store(0, .monotonic);
    }
};

test "connect limiter: per-prefix limit, reset each second, global ceiling" {
    var limiter = try ConnectLimiter.init(std.testing.io, std.testing.allocator, 1024, 3, 1000, 1);
    defer limiter.deinit(std.testing.allocator);
    const a: types.IpAddress = .{ .v4 = .{ 198, 51, 100, 7 } };
    const same_prefix: types.IpAddress = .{ .v4 = .{ 198, 51, 100, 200 } };
    const b: types.IpAddress = .{ .v6 = .{ 0x20, 1, 0xd, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9 } };
    try std.testing.expect(limiter.allow(a, 10, 0));
    try std.testing.expect(limiter.allow(a, 10, 0));
    try std.testing.expect(limiter.allow(same_prefix, 10, 0));
    try std.testing.expect(!limiter.allow(a, 10, 0)); // the /24 is spent
    try std.testing.expect(limiter.allow(b, 10, 0)); // others are not charged
    try std.testing.expect(limiter.allow(a, 11, 0)); // a new second resets
    // Global ceiling across distinct prefixes.
    var small = try ConnectLimiter.init(std.testing.io, std.testing.allocator, 4096, 100, 50, 3);
    defer small.deinit(std.testing.allocator);
    var allowed: usize = 0;
    for (0..200) |i| {
        if (small.allow(.{ .v4 = .{ 10, @intCast(i), 0, 1 } }, 5, i % 3)) allowed += 1;
    }
    try std.testing.expectEqual(@as(usize, 50), allowed);
}

test "connect limiter: count-min never under-counts a prefix" {
    // A tiny sketch saturated by many prefixes still enforces the limit
    // for each one (collisions only overestimate).
    var limiter = try ConnectLimiter.init(std.testing.io, std.testing.allocator, 64, 4, 1_000_000, 1);
    defer limiter.deinit(std.testing.allocator);
    for (0..500) |i| {
        const source: types.IpAddress = .{ .v4 = .{ 10, @intCast(i >> 8), @intCast(i & 0xff), 1 } };
        var allowed: usize = 0;
        for (0..10) |_| {
            if (limiter.allow(source, 1, 0)) allowed += 1;
        }
        try std.testing.expect(allowed <= 4);
    }
}

test "token buckets are bounded by canonical source prefix" {
    var limiter = RateLimiter.init(std.testing.io, std.testing.allocator, 2, 3, 10);
    defer limiter.deinit();
    const source: types.IpAddress = .{ .v4 = .{ 192, 0, 2, 1 } };
    try std.testing.expect(limiter.allow(source, 10));
    try std.testing.expect(limiter.allow(source, 10));
    try std.testing.expect(limiter.allow(source, 10));
    try std.testing.expect(!limiter.allow(source, 10));
    try std.testing.expect(limiter.allow(source, 11));
    try std.testing.expect(limiter.allow(
        .{ .v4 = .{ 192, 0, 2, 250 } },
        11,
    ));
    try std.testing.expect(!limiter.allow(
        .{ .v4 = .{ 192, 0, 2, 99 } },
        11,
    ));

    const v6a: types.IpAddress = .{ .v6 = .{ 0x20, 1, 0x0d, 0xb8, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 1 } };
    const v6b: types.IpAddress = .{ .v6 = .{ 0x20, 1, 0x0d, 0xb8, 0, 0, 0, 1, 2, 0, 0, 0, 0, 0, 0, 1 } };
    try std.testing.expect(limiter.allow(v6a, 10));
    try std.testing.expect(limiter.allow(v6b, 10));
    try std.testing.expectEqual(@as(usize, 2), limiter.bucket_count.load(.monotonic));
}

test "prefix capacity is atomic under concurrent insertion" {
    var limiter = RateLimiter.init(std.testing.io, std.testing.allocator, 1, 1, 17);
    defer limiter.deinit();
    var tasks: std.Io.Group = .init;
    for (0..128) |i| {
        try tasks.concurrent(std.testing.io, insertPrefixTask, .{ &limiter, i });
    }
    try tasks.await(std.testing.io);
    try std.testing.expectEqual(
        @as(usize, 17),
        limiter.bucket_count.load(.monotonic),
    );
}

test "principal token buckets are independent and bounded" {
    var limiter = RateLimiter.init(
        std.testing.io,
        std.testing.allocator,
        1,
        2,
        2,
    );
    defer limiter.deinit();
    try std.testing.expect(limiter.allowPrincipal(42, 10));
    try std.testing.expect(limiter.allowPrincipal(42, 10));
    try std.testing.expect(!limiter.allowPrincipal(42, 10));
    try std.testing.expect(limiter.allowPrincipal(43, 10));
    try std.testing.expect(!limiter.allowPrincipal(44, 10));
    try std.testing.expect(limiter.allowPrincipal(42, 11));
}

test "small prune budgets eventually reclaim all stale prefixes" {
    var limiter = RateLimiter.init(std.testing.io, std.testing.allocator, 1, 1, 128);
    defer limiter.deinit();
    for (0..128) |i| {
        _ = limiter.allow(.{ .v4 = .{
            10,
            0,
            @intCast(i),
            1,
        } }, 1);
    }
    var removed: usize = 0;
    for (0..256) |_| removed += limiter.prune(2, 3);
    try std.testing.expectEqual(@as(usize, 128), removed);
    try std.testing.expectEqual(@as(usize, 0), limiter.bucket_count.load(.monotonic));
}

test "one round over the shards drops every idle prefix at any size" {
    for ([_]usize{ 50, 60_000 }) |prefixes| {
        var limiter = RateLimiter.init(std.testing.io, std.testing.allocator, 1, 1, prefixes);
        defer limiter.deinit();
        for (0..prefixes) |i| {
            const source: types.IpAddress = .{ .v4 = .{ 11, @truncate(i >> 8), @truncate(i), 1 } };
            // One in ten is still in use.
            try std.testing.expect(limiter.allow(source, if (i % 10 == 0) 2000 else 1));
        }
        var removed: usize = 0;
        for (0..shard_count) |_| removed += limiter.pruneNextShard(1000);
        try std.testing.expectEqual(prefixes - prefixes / 10, removed);
        try std.testing.expectEqual(prefixes / 10, limiter.bucket_count.load(.monotonic));
        var entries: usize = 0;
        for (&limiter.shards) |*shard| {
            entries += shard.buckets.count();
            for (shard.sweep_keys.items, 0..) |key, i|
                try std.testing.expectEqual(i, shard.buckets.get(key).?.sweep_index);
        }
        try std.testing.expectEqual(prefixes / 10, entries);
        // The room is usable at once.
        try std.testing.expect(limiter.allow(.{ .v4 = .{ 12, 0, 0, 1 } }, 2000));
    }
}

fn insertPrefixTask(limiter: *RateLimiter, i: usize) std.Io.Cancelable!void {
    const source = types.IpAddress{ .v6 = .{
        0x20,
        1,
        0x0d,
        0xb8,
        @truncate(i >> 24),
        @truncate(i >> 16),
        @truncate(i >> 8),
        @truncate(i),
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        1,
    } };
    _ = limiter.allow(source, 1);
}
