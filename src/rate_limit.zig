const std = @import("std");
const types = @import("types.zig");

const Key = [9]u8;
const shard_count = 64;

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

    pub fn prune(self: *RateLimiter, cutoff_seconds: u64, budget: usize) usize {
        if (budget == 0) return 0;
        const start = self.prune_cursor.fetchAdd(1, .monotonic) % shard_count;
        var removed: usize = 0;
        var examined: usize = 0;
        for (0..shard_count) |offset| {
            if (examined >= budget) break;
            const shard = &self.shards[(start + offset) % shard_count];
            shard.mutex.lockUncancelable(self.io);
            const maximum_visits = @min(
                shard.sweep_keys.items.len,
                budget - examined,
            );
            var visits: usize = 0;
            while (visits < maximum_visits and
                shard.sweep_keys.items.len != 0 and
                examined < budget)
            {
                if (shard.sweep_cursor >= shard.sweep_keys.items.len)
                    shard.sweep_cursor = 0;
                const key = shard.sweep_keys.items[shard.sweep_cursor];
                const bucket = shard.buckets.get(key).?;
                visits += 1;
                examined += 1;
                if (bucket.last_seen_seconds < cutoff_seconds) {
                    removeBucketLocked(shard, key);
                    removed += 1;
                } else {
                    shard.sweep_cursor += 1;
                }
            }
            shard.mutex.unlock(self.io);
        }
        if (removed != 0)
            _ = self.bucket_count.fetchSub(removed, .monotonic);
        return removed;
    }

    fn shardFor(self: *RateLimiter, key: Key) *Shard {
        const hash = std.hash.Wyhash.hash(self.shard_seed, &key);
        return &self.shards[@as(usize, @intCast(hash)) & (shard_count - 1)];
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

    fn prefixKey(source: types.IpAddress) Key {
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
    const index = removed.value.sweep_index;
    const last_index = shard.sweep_keys.items.len - 1;
    const moved_key = shard.sweep_keys.items[last_index];
    _ = shard.sweep_keys.swapRemove(index);
    if (index != last_index)
        shard.buckets.getPtr(moved_key).?.sweep_index = index;
    if (shard.sweep_cursor > shard.sweep_keys.items.len)
        shard.sweep_cursor = shard.sweep_keys.items.len;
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
