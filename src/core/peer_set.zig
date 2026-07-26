const std = @import("std");

pub const index_upgrade_threshold = 48;
pub const index_downgrade_threshold = 24;

pub const PeerMeta = struct {
    last_seen_seconds: u64,
    seeder: bool,
    completed_reported: bool,
};

pub const Update = struct {
    inserted: bool,
    completion_transition: bool,
};

pub const ExpireResult = struct {
    examined: usize = 0,
    removed: usize = 0,
};

pub fn PeerSet(comptime key_len: usize) type {
    const Key = [key_len]u8;
    const Record = struct {
        key: Key,
        meta: PeerMeta,
    };
    const Index = std.AutoHashMapUnmanaged(Key, u32);

    return struct {
        const Self = @This();

        records: std.ArrayList(Record) = .empty,
        index: ?Index = null,
        seed_count: u32 = 0,
        expiry_cursor: usize = 0,

        pub fn deinit(self: *Self, allocator: std.mem.Allocator) void {
            self.records.deinit(allocator);
            if (self.index) |*index| index.deinit(allocator);
            self.* = .{};
        }

        pub fn count(self: *const Self) usize {
            return self.records.items.len;
        }

        pub fn findIndex(self: *const Self, key: Key) ?usize {
            if (self.index) |index| {
                return if (index.get(key)) |i| @intCast(i) else null;
            }
            for (self.records.items, 0..) |record, i| {
                if (std.mem.eql(u8, &record.key, &key)) return i;
            }
            return null;
        }

        fn buildIndex(self: *Self, allocator: std.mem.Allocator) !void {
            if (self.index != null or self.records.items.len < index_upgrade_threshold) return;
            var index: Index = .empty;
            errdefer index.deinit(allocator);
            try index.ensureTotalCapacity(allocator, @intCast(self.records.items.len));
            for (self.records.items, 0..) |record, i| {
                index.putAssumeCapacity(record.key, @intCast(i));
            }
            self.index = index;
        }

        pub fn upsert(
            self: *Self,
            allocator: std.mem.Allocator,
            key: Key,
            now_seconds: u64,
            seeder: bool,
            completed: bool,
        ) !Update {
            if (self.findIndex(key)) |i| {
                const meta = &self.records.items[i].meta;
                if (meta.seeder != seeder) {
                    if (seeder) self.seed_count += 1 else self.seed_count -= 1;
                }
                const transition = completed and !meta.completed_reported;
                meta.last_seen_seconds = now_seconds;
                meta.seeder = seeder;
                meta.completed_reported = meta.completed_reported or completed;
                return .{ .inserted = false, .completion_transition = transition };
            }

            try self.records.append(allocator, .{
                .key = key,
                .meta = .{
                    .last_seen_seconds = now_seconds,
                    .seeder = seeder,
                    .completed_reported = completed,
                },
            });
            if (seeder) self.seed_count += 1;

            if (self.index) |*index| {
                index.put(allocator, key, @intCast(self.records.items.len - 1)) catch |err| {
                    _ = self.records.pop();
                    if (seeder) self.seed_count -= 1;
                    return err;
                };
            } else {
                self.buildIndex(allocator) catch {};
            }
            return .{ .inserted = true, .completion_transition = completed };
        }

        pub fn remove(self: *Self, allocator: std.mem.Allocator, key: Key) bool {
            const i = self.findIndex(key) orelse return false;
            const last_i = self.records.items.len - 1;
            const removed = self.records.items[i];
            const moved_key = self.records.items[last_i].key;
            _ = self.records.swapRemove(i);
            if (removed.meta.seeder) self.seed_count -= 1;
            if (self.expiry_cursor > self.records.items.len)
                self.expiry_cursor = self.records.items.len;

            if (self.index) |*index| {
                _ = index.remove(key);
                if (i != last_i) {
                    const slot = index.getPtr(moved_key).?;
                    slot.* = @intCast(i);
                }
                if (self.records.items.len < index_downgrade_threshold) {
                    index.deinit(allocator);
                    self.index = null;
                }
            }
            return true;
        }

        pub fn expireBefore(
            self: *Self,
            allocator: std.mem.Allocator,
            cutoff_seconds: u64,
            budget: usize,
        ) ExpireResult {
            var result: ExpireResult = .{};
            const maximum = @min(budget, self.records.items.len);
            while (result.examined < maximum and self.records.items.len != 0) {
                if (self.expiry_cursor >= self.records.items.len)
                    self.expiry_cursor = 0;
                const key = self.records.items[self.expiry_cursor].key;
                const expired =
                    self.records.items[self.expiry_cursor].meta.last_seen_seconds <
                    cutoff_seconds;
                result.examined += 1;
                if (!expired) {
                    self.expiry_cursor += 1;
                    continue;
                }
                _ = self.remove(allocator, key);
                result.removed += 1;
            }
            return result;
        }

        pub fn sample(
            self: *const Self,
            out: []Key,
            exclude: ?Key,
            random_seed: u64,
        ) usize {
            const n = self.records.items.len;
            if (n == 0 or out.len == 0) return 0;

            var stride: usize = @intCast((random_seed >> 32) % n);
            stride |= 1;
            if (stride >= n) stride = 1;
            while (greatestCommonDivisor(stride, n) != 1) {
                stride += 2;
                if (stride >= n) stride = 1;
            }

            var cursor: usize = @intCast(random_seed % n);
            var visited: usize = 0;
            var written: usize = 0;
            while (visited < n and written < out.len) : (visited += 1) {
                const key = self.records.items[cursor].key;
                if (exclude == null or !std.mem.eql(u8, &key, &exclude.?)) {
                    out[written] = key;
                    written += 1;
                }
                cursor = (cursor + stride) % n;
            }
            return written;
        }

        fn greatestCommonDivisor(a_value: usize, b_value: usize) usize {
            var a = a_value;
            var b = b_value;
            while (b != 0) {
                const next = a % b;
                a = b;
                b = next;
            }
            return a;
        }
    };
}

test "peer set upgrades, renews, samples, and downgrades" {
    const Set = PeerSet(6);
    var set: Set = .{};
    defer set.deinit(std.testing.allocator);

    for (0..80) |i| {
        var key: [6]u8 = @splat(0);
        std.mem.writeInt(u32, key[0..4], @intCast(i), .big);
        const update = try set.upsert(std.testing.allocator, key, 10, i % 3 == 0, false);
        try std.testing.expect(update.inserted);
    }
    try std.testing.expect(set.index != null);
    try std.testing.expectEqual(@as(usize, 80), set.count());

    var self_key: [6]u8 = @splat(0);
    std.mem.writeInt(u32, self_key[0..4], 3, .big);
    var sample_out: [20][6]u8 = undefined;
    const sampled = set.sample(&sample_out, self_key, 0x1234567812345678);
    try std.testing.expectEqual(@as(usize, 20), sampled);
    for (sample_out[0..sampled]) |key| {
        try std.testing.expect(!std.mem.eql(u8, &key, &self_key));
    }

    for (0..57) |i| {
        var key: [6]u8 = @splat(0);
        std.mem.writeInt(u32, key[0..4], @intCast(i), .big);
        try std.testing.expect(set.remove(std.testing.allocator, key));
    }
    try std.testing.expect(set.index == null);
    try std.testing.expectEqual(@as(usize, 23), set.count());
}

test "deterministic sampling covers a large peer set without material bias" {
    const Set = PeerSet(6);
    var set: Set = .{};
    defer set.deinit(std.testing.allocator);

    for (0..256) |i| {
        var key: [6]u8 = @splat(0);
        std.mem.writeInt(u32, key[0..4], @intCast(i), .big);
        _ = try set.upsert(std.testing.allocator, key, 1, false, false);
    }

    var observations: [256]u32 = @splat(0);
    var output: [16][6]u8 = undefined;
    var state: u64 = 0xd1b5_4a32_d192_ed03;
    for (0..65_536) |_| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        const sampled = set.sample(&output, null, state);
        try std.testing.expectEqual(output.len, sampled);
        for (output) |key| {
            const index = std.mem.readInt(u32, key[0..4], .big);
            observations[index] += 1;
        }
    }

    // Expected count is 4,096. The deliberately loose 25% envelope makes
    // this a deterministic regression check for material selection bias,
    // not a flaky statistical claim.
    for (observations) |count| {
        try std.testing.expect(count >= 3_072);
        try std.testing.expect(count <= 5_120);
    }
}

test "completion is counted once per endpoint lifetime" {
    const Set = PeerSet(6);
    var set: Set = .{};
    defer set.deinit(std.testing.allocator);
    const key = [6]u8{ 1, 2, 3, 4, 0x1b, 0x39 };

    var update = try set.upsert(std.testing.allocator, key, 1, false, false);
    try std.testing.expect(!update.completion_transition);
    update = try set.upsert(std.testing.allocator, key, 2, true, true);
    try std.testing.expect(update.completion_transition);
    update = try set.upsert(std.testing.allocator, key, 3, true, true);
    try std.testing.expect(!update.completion_transition);
}

test "expiry cursor eventually examines records beyond a fresh tail" {
    const Set = PeerSet(6);
    var set: Set = .{};
    defer set.deinit(std.testing.allocator);

    for (0..12) |i| {
        var key: [6]u8 = @splat(0);
        std.mem.writeInt(u32, key[0..4], @intCast(i), .big);
        _ = try set.upsert(
            std.testing.allocator,
            key,
            if (i < 6) 1 else 100,
            false,
            false,
        );
    }
    var removed: usize = 0;
    for (0..4) |_| {
        const expired = set.expireBefore(std.testing.allocator, 50, 3);
        try std.testing.expect(expired.examined <= 3);
        removed += expired.removed;
    }
    try std.testing.expectEqual(@as(usize, 6), removed);
    try std.testing.expectEqual(@as(usize, 6), set.count());
}
