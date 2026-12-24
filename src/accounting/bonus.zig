//! Bonus points for seeding.
//!
//! A credited seeding interval earns points unless the user was seeding enough
//! torrents with lower numbers when it ended. That needs single intervals, so
//! each batch adds them to a short list per user and half hour. A list is settled
//! as a whole, once every interval that can compete with it is in the file, and
//! then deleted.
const std = @import("std");
const storage = @import("../storage/control_store.zig");
const model = storage.model;
const Tx = storage.Tx;
const List = model.SeedingList;
const Lists = model.SeedingLists;

/// Long lists go on in a new part, so that adding to one stays cheap.
const intervals_per_part = 128;

pub fn append(tx: *Tx, user_id: i64, generation: i64, intervals: []const model.SeedingInterval) !void {
    const allocator = tx.allocator();
    const taken = try allocator.alloc(bool, intervals.len);
    @memset(taken, false);
    for (intervals, 0..) |first, index| {
        if (taken[index]) continue;
        const period = @divFloor(first.ended_at, List.period_seconds);
        var added: std.ArrayList(model.SeedingInterval) = .empty;
        for (intervals[index..], taken[index..]) |interval, *mark| {
            if (@divFloor(interval.ended_at, List.period_seconds) != period) continue;
            mark.* = true;
            try added.append(allocator, interval);
        }
        var parts = try Lists.scan(tx, .{ period, user_id }, .{ .reverse = true });
        const newest = try parts.next();
        parts.deinit();
        if (newest) |last| if (last.policy_generation == generation and last.intervals.len < intervals_per_part) {
            var row = last;
            row.intervals = try std.mem.concat(allocator, model.SeedingInterval, &.{ last.intervals, added.items });
            try Lists.replace(tx, last, row);
            continue;
        };
        _ = try Lists.insert(tx, .{
            .period = period,
            .user_id = user_id,
            .part = if (newest) |last| last.part + 1 else 1,
            .policy_generation = generation,
            .intervals = added.items,
        });
    }
}

pub const Settlement = struct {
    intervals: usize = 0,
    awarded_micropoints: u64 = 0,
    automatic_redemptions: usize = 0,
    /// Lists that could not be read. They were deleted.
    damaged: usize = 0,
    /// More lists are due.
    more: bool = false,
};

/// How far back an interval can reach, and when the lists are complete.
pub const Horizon = struct {
    /// Every announce received until this wall time is in the file.
    complete_until: i64,
    /// No interval is longer: the announce interval plus grace.
    longest_interval: i64,

    /// The first period that is not due yet. An interval that competes with one
    /// of an earlier period ended at most `longest_interval` later.
    fn end(self: Horizon) i64 {
        return @divFloor(self.complete_until -| self.longest_interval, List.period_seconds);
    }
};

/// Whether any list is due.
pub fn due(tx: *Tx, horizon: Horizon) !bool {
    var lists = try Lists.scan(tx, .{}, .{});
    defer lists.deinit();
    const first = try lists.nextEntry() orelse return false;
    return try periodOf(first.key) < horizon.end();
}

fn periodOf(key: []const u8) !i64 {
    const rest = key[Lists.primary_prefix.len..];
    const after = storage.codec.skipCompact(rest, 1) orelse return error.CorruptRecord;
    var period: i64 = 0;
    for (rest[1 .. rest.len - after.len]) |byte| period = period << 8 | byte;
    return period;
}

/// Settles due lists of up to about `maximum_intervals` intervals.
pub fn settle(
    store: *storage.Store,
    tx: *Tx,
    policy: model.BonusPolicy,
    horizon: Horizon,
    maximum_intervals: usize,
    now: i64,
) !Settlement {
    var result: Settlement = .{};
    while (result.intervals < maximum_intervals) {
        const next = next: {
            var lists = try Lists.scan(tx, .{}, .{});
            defer lists.deinit();
            const entry = try lists.nextEntry() orelse return result;
            const key = try tx.allocator().dupe(u8, entry.key);
            const period = try periodOf(key);
            if (period >= horizon.end()) return result;
            const after = storage.codec.skipCompact(key[Lists.primary_prefix.len..], 2) orelse return error.CorruptRecord;
            break :next .{ period, key[0 .. key.len - after.len] };
        };
        const before = result;
        var savepoint = try store.savepoint(tx);
        const outcome = settleUser(&savepoint, policy, horizon, next[0], next[1], now, &result);
        if (outcome) {
            defer savepoint.deinit();
            try savepoint.commit();
        } else |err| {
            savepoint.deinit();
            switch (err) {
                error.CorruptRecord, error.ConstraintViolation, error.CorruptIndex => {},
                else => return err,
            }
            // It would fail every time and block all others.
            result = before;
            result.damaged += 1;
            try deletePrefix(tx, next[1]);
        }
        tx.releaseRows();
    }
    result.more = true;
    return result;
}

fn deletePrefix(tx: *Tx, prefix: []const u8) !void {
    while (true) {
        const key = key: {
            var cursor = try tx.txn.cursor(tx.dbi);
            defer cursor.close();
            const entry = try cursor.seek(prefix) orelse return;
            if (!std.mem.startsWith(u8, entry.key, prefix)) return;
            break :key try tx.allocator().dupe(u8, entry.key);
        };
        _ = try tx.delRaw(key);
    }
}

const Entry = struct {
    interval: model.SeedingInterval,
    generation: i64,
    /// Counts up in the order of arrival.
    number: usize,

    /// In the order of time, and of arrival where that is the same. No two are
    /// equal, so every way to sort gives the same order.
    fn isBefore(_: void, a: Entry, b: Entry) bool {
        if (a.interval.ended_at != b.interval.ended_at) return a.interval.ended_at < b.interval.ended_at;
        return a.number < b.number;
    }
};

fn settleUser(
    tx: *Tx,
    policy: model.BonusPolicy,
    horizon: Horizon,
    period: i64,
    prefix: []const u8,
    now: i64,
    result: *Settlement,
) !void {
    const allocator = tx.allocator();
    var due_entries: std.ArrayList(Entry) = .empty;
    var user_id: i64 = 0;
    {
        var lists = try Lists.scan(tx, .{period}, .{});
        defer lists.deinit();
        lists.start = .{};
        lists.start.raw(prefix) catch unreachable;
        lists.prefix = lists.start;
        while (try lists.next()) |list| {
            user_id = list.user_id;
            for (list.intervals) |interval|
                try due_entries.append(allocator, .{ .interval = interval, .generation = list.policy_generation, .number = due_entries.items.len });
        }
    }
    result.intervals += @max(due_entries.items.len, 1);
    if (policy.enabled and policy.micropoints_per_seed_hour != 0 and due_entries.items.len != 0) {
        var others: std.ArrayList(model.SeedingInterval) = .empty;
        for (due_entries.items) |entry| try others.append(allocator, entry.interval);
        const last_period = period + @divFloor(horizon.longest_interval, List.period_seconds) + 1;
        var later = period + 1;
        while (later <= last_period) : (later += 1) {
            for (try Lists.collect(tx, .{ later, user_id })) |list| try others.appendSlice(allocator, list.intervals);
        }
        std.mem.sortUnstable(model.SeedingInterval, others.items, {}, struct {
            fn lessThan(_: void, a: model.SeedingInterval, b: model.SeedingInterval) bool {
                return a.torrent_id < b.torrent_id;
            }
        }.lessThan);
        std.mem.sortUnstable(Entry, due_entries.items, {}, Entry.isBefore);
        try award(tx, policy, user_id, due_entries.items, others.items, now, result);
    }
    try deletePrefix(tx, prefix);
}

fn award(
    tx: *Tx,
    policy: model.BonusPolicy,
    user_id: i64,
    entries: []const Entry,
    others: []const model.SeedingInterval,
    now: i64,
    result: *Settlement,
) !void {
    const allocator = tx.allocator();
    const stored = try model.UserTotalsTable.get(tx, .{user_id}) orelse return;
    var totals = stored;
    var torrents: std.AutoArrayHashMapUnmanaged(i64, struct { old: model.UserTorrentTotals, new: model.UserTorrentTotals }) = .empty;
    var earned: i64 = 0;
    for (entries) |entry| {
        if (entry.generation != policy.generation) continue;
        const interval = entry.interval;
        if (competing(others, interval, policy.maximum_credited_torrents)) continue;
        const slot = try torrents.getOrPut(allocator, interval.torrent_id);
        if (!slot.found_existing) {
            const row = try model.UserTorrentTotalsTable.get(tx, .{ user_id, interval.torrent_id }) orelse {
                _ = torrents.pop();
                continue;
            };
            slot.value_ptr.* = .{ .old = row, .new = row };
            if (row.bonus.generation != policy.generation) slot.value_ptr.new.bonus = .{ .generation = policy.generation };
        }
        const progress = &slot.value_ptr.new.bonus;
        progress.eligible_seed_seconds +|= interval.seconds;
        const numerator = interval.seconds *| policy.micropoints_per_seed_hour;
        if (!progress.qualified and progress.eligible_seed_seconds < policy.minimum_seed_seconds) {
            progress.pending_numerator +|= numerator;
            continue;
        }
        progress.qualified = true;
        const sum = progress.pending_numerator +| numerator +| progress.remainder_numerator;
        progress.pending_numerator = 0;
        progress.remainder_numerator = @mod(sum, 3600);
        const room = @max(policy.balance_cap_micropoints -| totals.bonus_micropoints, 0);
        const points = @min(@divFloor(sum, 3600), room);
        if (points == 0) continue;
        totals.bonus_micropoints += points;
        earned += points;
        const threshold = policy.automatic_redemption_threshold_micropoints orelse continue;
        const price = policy.automatic_redemption_micropoints.?;
        if (totals.bonus_micropoints < threshold or totals.bonus_micropoints < price) continue;
        const upload = policy.automatic_upload_credit_bytes.?;
        totals.bonus_micropoints -= price;
        totals.credited_uploaded +|= upload;
        if (totals.credited_uploaded == std.math.maxInt(i64)) totals.reached_maximum = true;
        _ = try model.BonusLedger.insert(tx, .{
            .user_id = user_id,
            .occurred_at = now,
            .kind = "automatic_redemption",
            .micropoints_delta = -price,
            .upload_credit_delta = upload,
            .reason = "automatic bonus redemption",
        });
        result.automatic_redemptions += 1;
    }
    for (torrents.values()) |torrent| try model.UserTorrentTotalsTable.replace(tx, torrent.old, torrent.new);
    if (earned == 0) return;
    result.awarded_micropoints +|= @intCast(earned);
    totals.updated_at = now;
    try model.UserTotalsTable.replace(tx, stored, totals);
    const day = @divFloor(now, 86_400);
    if (try model.BonusLedger.getUnique(tx, 0, .{ user_id, @as(?i64, day) })) |existing| {
        var row = existing;
        row.micropoints_delta +|= earned;
        row.occurred_at = now;
        try model.BonusLedger.replace(tx, existing, row);
    } else _ = try model.BonusLedger.insert(tx, .{
        .user_id = user_id,
        .occurred_at = now,
        .kind = "accrual",
        .micropoints_delta = earned,
        .reason = "automatic seed-time accrual",
        .accrual_day = day,
    });
}

/// Whether the user was seeding `maximum` torrents with lower numbers at the
/// moment `candidate` ended. `others` is sorted by torrent.
fn competing(others: []const model.SeedingInterval, candidate: model.SeedingInterval, maximum: i64) bool {
    var count: i64 = 0;
    var last: i64 = 0;
    for (others) |other| {
        if (other.torrent_id >= candidate.torrent_id) return false;
        if (other.torrent_id == last or other.ended_at < candidate.ended_at or
            other.ended_at - other.seconds >= candidate.ended_at) continue;
        last = other.torrent_id;
        count += 1;
        if (count >= maximum) return true;
    }
    return false;
}

/// The calculation up to 0.3, which kept every interval for good and settled
/// one after the other.
const Reference = struct {
    const Item = struct { user: usize, generation: i64, interval: model.SeedingInterval, settled: bool = false };
    const Progress = struct { pending: i64 = 0, remainder: i64 = 0, eligible: i64 = 0, qualified: bool = false };

    items: std.ArrayList(Item) = .empty,
    progress: std.AutoHashMapUnmanaged([2]i64, Progress) = .empty,
    balance: [users + 1]i64 = @splat(0),
    earned: [users + 1]i64 = @splat(0),
    upload: [users + 1]i64 = @splat(0),

    const users = 3;

    fn deinit(self: *Reference) void {
        self.items.deinit(std.testing.allocator);
        self.progress.deinit(std.testing.allocator);
    }

    fn settle(self: *Reference, policy: model.BonusPolicy, cutoff: i64) !void {
        for (self.items.items) |*item| {
            if (item.settled or item.generation != policy.generation or item.interval.ended_at > cutoff) continue;
            item.settled = true;
            const candidate = item.interval;
            var seen: std.StaticBitSet(16) = .empty;
            for (self.items.items) |other| {
                if (other.user != item.user or other.interval.ended_at < candidate.ended_at or
                    other.interval.torrent_id >= candidate.torrent_id or
                    other.interval.ended_at - other.interval.seconds >= candidate.ended_at) continue;
                seen.set(@intCast(other.interval.torrent_id));
            }
            if (seen.count() >= policy.maximum_credited_torrents) continue;
            const slot = try self.progress.getOrPutValue(std.testing.allocator, .{ @intCast(item.user), candidate.torrent_id }, .{});
            const state = slot.value_ptr;
            state.eligible += candidate.seconds;
            const numerator = candidate.seconds * policy.micropoints_per_seed_hour;
            if (!state.qualified and state.eligible < policy.minimum_seed_seconds) {
                state.pending += numerator;
                continue;
            }
            state.qualified = true;
            const sum = state.pending + numerator + state.remainder;
            state.pending = 0;
            state.remainder = @mod(sum, 3600);
            const points = @min(@divFloor(sum, 3600), @max(0, policy.balance_cap_micropoints - self.balance[item.user]));
            if (points == 0) continue;
            self.balance[item.user] += points;
            self.earned[item.user] += points;
            const threshold = policy.automatic_redemption_threshold_micropoints orelse continue;
            const price = policy.automatic_redemption_micropoints.?;
            if (self.balance[item.user] < threshold or self.balance[item.user] < price) continue;
            self.balance[item.user] -= price;
            self.upload[item.user] += policy.automatic_upload_credit_bytes.?;
        }
    }
};

test "random histories earn the same points as with the calculation of 0.3" {
    const longest = 1920;
    for (0..120) |seed| {
        var prng: std.Random.DefaultPrng = .init(seed);
        const random = prng.random();
        // Which interval meets a full balance or triggers a redemption depends
        // on the order. The old one was the order of arrival, so these two are
        // compared only where that is the order of time, as it mostly is.
        const in_order = seed % 2 == 0;
        var fixture = try storage.TestStore.init(std.testing.allocator);
        defer fixture.deinit(std.testing.allocator);
        try fixture.stopSyncing();
        const store = &fixture.store;
        var policy: model.BonusPolicy = undefined;
        {
            var tx = try store.write();
            defer tx.deinit();
            for (1..Reference.users + 1) |id| {
                var name: [8]u8 = undefined;
                _ = try model.createUser(&tx, .{ .id = @intCast(id), .name = try std.fmt.bufPrint(&name, "user-{d}", .{id}), .created_at = 1 });
            }
            policy = (try model.BonusPolicies.get(&tx, .{@as(i64, 1)})).?;
            policy.enabled = true;
            policy.micropoints_per_seed_hour = random.intRangeAtMost(i64, 1, 10_000_000);
            policy.maximum_credited_torrents = random.intRangeAtMost(i64, 1, 4);
            policy.minimum_seed_seconds = random.uintLessThan(u32, 20_000);
            policy.balance_cap_micropoints = std.math.maxInt(i64);
            if (in_order and random.boolean()) policy.balance_cap_micropoints = 10 * policy.micropoints_per_seed_hour;
            if (in_order and random.boolean()) {
                policy.automatic_redemption_threshold_micropoints = 4 * policy.micropoints_per_seed_hour;
                policy.automatic_redemption_micropoints = 3 * policy.micropoints_per_seed_hour;
                policy.automatic_upload_credit_bytes = 1000;
            }
            try model.BonusPolicies.update(&tx, policy);
            try tx.commit();
        }
        var reference: Reference = .{};
        defer reference.deinit();
        const start: i64 = 1_700_000_000;
        var now = start;
        // When each torrent of each user was last counted.
        var counted: [Reference.users + 1][8]i64 = @splat(@splat(start));
        for (0..80) |round| {
            var tx = try store.write();
            defer tx.deinit();
            if (round == 50 and seed % 5 == 0) {
                // What is not settled yet under the old policy is lost, then as now.
                policy.generation += 1;
                policy.maximum_credited_torrents = 2;
                try model.BonusPolicies.update(&tx, policy);
                reference.progress.clearRetainingCapacity();
            }
            var arrived: [30]Reference.Item = undefined;
            const count = random.uintAtMost(usize, arrived.len);
            var used: usize = 0;
            for (0..count) |_| {
                const user = random.intRangeAtMost(usize, 1, Reference.users);
                const torrent = random.intRangeAtMost(usize, 1, 7);
                const ended = now - random.uintLessThan(u16, 300);
                const seconds = @min(random.intRangeAtMost(i64, 1, longest), ended - counted[user][torrent]);
                if (seconds <= 0) continue;
                counted[user][torrent] = ended;
                arrived[used] = .{ .user = user, .generation = policy.generation, .interval = .{ .torrent_id = @intCast(torrent), .ended_at = ended, .seconds = seconds } };
                used += 1;
            }
            if (in_order) std.mem.sort(Reference.Item, arrived[0..used], {}, struct {
                fn lessThan(_: void, a: Reference.Item, b: Reference.Item) bool {
                    return a.interval.ended_at < b.interval.ended_at;
                }
            }.lessThan);
            try reference.items.appendSlice(std.testing.allocator, arrived[0..used]);
            for (1..Reference.users + 1) |user| {
                var intervals: std.ArrayList(model.SeedingInterval) = .empty;
                for (arrived[0..used]) |item| {
                    if (item.user != user) continue;
                    try intervals.append(tx.allocator(), item.interval);
                    const old = try model.UserTorrentTotalsTable.get(&tx, .{ @as(i64, @intCast(user)), item.interval.torrent_id });
                    if (old == null) _ = try model.UserTorrentTotalsTable.insert(&tx, .{ .user_id = @intCast(user), .torrent_id = item.interval.torrent_id, .last_activity_at = 1 });
                }
                if (try model.UserTotalsTable.get(&tx, .{@as(i64, @intCast(user))}) == null)
                    _ = try model.UserTotalsTable.insert(&tx, .{ .user_id = @intCast(user), .updated_at = 1 });
                try append(&tx, @intCast(user), policy.generation, intervals.items);
            }
            // Every announce of this round is stored now.
            const horizon: Horizon = .{ .complete_until = now, .longest_interval = longest };
            _ = try settle(store, &tx, policy, horizon, random.intRangeAtMost(usize, 1, 60), now);
            try tx.commit();
            now += 300 + random.uintLessThan(u16, 3600);
            // Both have settled the same when the policy changes.
            if (round == 49) {
                now += 3 * longest;
                try settleAll(store, policy, now, longest);
                try reference.settle(policy, now - longest);
            }
        }
        now += 3 * longest;
        try settleAll(store, policy, now, longest);
        try reference.settle(policy, now - longest);

        var tx = try store.read();
        defer tx.deinit();
        try std.testing.expectEqual(@as(u64, 0), try Lists.count(&tx));
        for (1..Reference.users + 1) |user| {
            const id: i64 = @intCast(user);
            const totals = (try model.UserTotalsTable.get(&tx, .{id})).?;
            try std.testing.expectEqual(reference.balance[user], totals.bonus_micropoints);
            try std.testing.expectEqual(reference.upload[user], totals.credited_uploaded);
            var earned: i64 = 0;
            for (try model.BonusLedger.collectIndex(&tx, 1, .{id})) |entry| {
                if (entry.accrual_day != null) earned += entry.micropoints_delta;
            }
            try std.testing.expectEqual(reference.earned[user], earned);
            for (try model.UserTorrentTotalsTable.collect(&tx, .{id})) |torrent| {
                const state = reference.progress.get(.{ id, torrent.torrent_id }) orelse continue;
                try std.testing.expectEqual(state.eligible, torrent.bonus.eligible_seed_seconds);
                try std.testing.expectEqual(state.remainder, torrent.bonus.remainder_numerator);
            }
        }
        try std.testing.expect(reference.earned[1] > 0);
    }
}

test "intervals that ended at the same time are settled in the order of arrival" {
    var prng: std.Random.DefaultPrng = .init(1);
    const random = prng.random();
    for (0..300) |_| {
        var buffer: [600]Entry = undefined;
        const entries = buffer[0..random.uintAtMost(usize, buffer.len)];
        const times = random.intRangeAtMost(i64, 1, 50);
        for (entries, 0..) |*entry, number| entry.* = .{
            .interval = .{ .torrent_id = 1, .ended_at = random.uintLessThan(u32, @intCast(times)), .seconds = 1 },
            .generation = 1,
            .number = number,
        };
        var stable = buffer;
        std.mem.sort(Entry, stable[0..entries.len], {}, struct {
            fn lessThan(_: void, a: Entry, b: Entry) bool {
                return a.interval.ended_at < b.interval.ended_at;
            }
        }.lessThan);
        std.mem.sortUnstable(Entry, entries, {}, Entry.isBefore);
        for (entries, stable[0..entries.len]) |a, b| try std.testing.expectEqual(b.number, a.number);
    }
}

fn settleAll(store: *storage.Store, policy: model.BonusPolicy, now: i64, longest: i64) !void {
    // A list is due once its half hour is over.
    const horizon: Horizon = .{ .complete_until = now + List.period_seconds, .longest_interval = longest };
    while (true) {
        var tx = try store.write();
        defer tx.deinit();
        const result = try settle(store, &tx, policy, horizon, 1000, now);
        try std.testing.expectEqual(@as(usize, 0), result.damaged);
        try tx.commit();
        if (!result.more) return;
    }
}

test "a damaged list costs its own points only, and a disabled policy pays nothing" {
    var fixture = try storage.TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const store = &fixture.store;
    var tx = try store.write();
    defer tx.deinit();
    var policy = (try model.BonusPolicies.get(&tx, .{@as(i64, 1)})).?;
    policy.enabled = true;
    policy.micropoints_per_seed_hour = 3600;
    for ([_]i64{ 1, 2, 3 }) |user| {
        var name: [8]u8 = undefined;
        _ = try model.createUser(&tx, .{ .name = try std.fmt.bufPrint(&name, "user-{d}", .{user}), .created_at = 1 });
        _ = try model.UserTotalsTable.insert(&tx, .{ .user_id = user, .updated_at = 1 });
        _ = try model.UserTorrentTotalsTable.insert(&tx, .{ .user_id = user, .torrent_id = 1, .last_activity_at = 1 });
        // Long enough for several parts.
        for (0..3) |_| {
            var intervals: [100]model.SeedingInterval = undefined;
            for (&intervals, 0..) |*interval, i| interval.* = .{ .torrent_id = 1, .ended_at = @intCast(i), .seconds = 1 };
            try append(&tx, user, policy.generation, &intervals);
        }
        try std.testing.expectEqual(@as(usize, 2), (try Lists.collect(&tx, .{ @as(i64, 0), user })).len);
    }
    const damaged = try Lists.pkKey((try Lists.collect(&tx, .{ @as(i64, 0), @as(i64, 2) }))[1]);
    try tx.putRaw(damaged.bytes(), "damaged");
    const horizon: Horizon = .{ .complete_until = 1800, .longest_interval = 0 };
    const result = try settle(store, &tx, policy, horizon, 10_000, 1800);
    try std.testing.expectEqual(@as(usize, 1), result.damaged);
    try std.testing.expectEqual(@as(u64, 600), result.awarded_micropoints);
    try std.testing.expectEqual(@as(u64, 0), try Lists.count(&tx));

    try append(&tx, 1, policy.generation, &.{.{ .torrent_id = 1, .ended_at = 5, .seconds = 1 }});
    policy.enabled = false;
    const disabled = try settle(store, &tx, policy, horizon, 10_000, 1800);
    try std.testing.expectEqual(@as(u64, 0), disabled.awarded_micropoints);
    try std.testing.expectEqual(@as(u64, 0), try Lists.count(&tx));
}
