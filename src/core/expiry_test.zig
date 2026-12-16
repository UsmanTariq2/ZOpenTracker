//! Deterministic checks of peer clean-up: how long a vanished peer can stay,
//! that replies never contain one, and that every counter returns to zero.
const std = @import("std");
const session_set = @import("session_set.zig");
const store_mod = @import("store.zig");
const types = @import("../types.zig");
const Store = store_mod.Store;
const gpa = std.testing.allocator;

const timeout = 100;

fn open(shards: usize) !Store {
    return Store.init(std.testing.io, gpa, .{
        .shard_count = shards,
        .peer_timeout_seconds = timeout,
        .empty_swarm_timeout_seconds = 1000,
    });
}

fn hashOf(id: usize) types.InfoHash {
    var hash: types.InfoHash = @splat(0x5e);
    std.mem.writeInt(u64, hash[0..8], id, .little);
    return hash;
}

fn request(swarm: usize, peer: usize, now: u64) types.AnnounceRequest {
    var req: types.AnnounceRequest = .{
        .info_hash = hashOf(swarm),
        .source = .{ .v4 = .{ 11, @truncate(peer >> 16), @truncate(peer >> 8), @truncate(peer) } },
        .port = 6881,
        .left = peer % 2,
        .numwant = 0,
        .now_seconds = now,
        .key_present = true,
    };
    std.mem.writeInt(u64, req.peer_id[0..8], peer, .little);
    return req;
}

/// One rotation of the service's clean-up thread at a fixed time.
fn rotate(store: *Store, now: u64) usize {
    var removed: usize = 0;
    for (0..store.shardCount()) |shard| {
        while (true) {
            const step = store.expireShard(shard, now, 1000);
            removed += step.removed_endpoints;
            if (step.done) break;
        }
    }
    return removed;
}

fn expectEmpty(store: *Store) !void {
    inline for (.{ "peer_count", "session_count", "seed_count", "multi_endpoint_session_count" }) |name|
        try std.testing.expectEqual(0, @field(store, name).load(.monotonic));
}

/// Recomputes every bound from the records it stands for.
fn expectSound(store: *Store) !void {
    for (store.shards) |*shard| {
        try std.testing.expectEqual(shard.swarms.count(), shard.sweep.items.len);
        try std.testing.expectEqual(
            std.math.divCeil(usize, shard.sweep.items.len, 64) catch unreachable,
            shard.sweep_groups.items.len,
        );
        for (shard.sweep.items, 0..) |entry, i| {
            const swarm = entry.swarm;
            try std.testing.expectEqual(i, swarm.sweep_index);
            try std.testing.expectEqual(swarm, shard.swarms.get(swarm.info_hash).?);
            try std.testing.expect(shard.sweep_groups.items[i / 64] <= entry.due);
            const set = &swarm.sessions;
            for (set.records.items, 0..) |*record, k| {
                var seen = record.inline_endpoint.last_seen_seconds;
                if (record.overflow) |overflow| {
                    for (overflow.endpoints[0 .. record.endpoint_count - 1]) |endpoint|
                        seen = @min(seen, endpoint.last_seen_seconds);
                }
                try std.testing.expect(set.oldest <= seen);
                try std.testing.expect(entry.due <= seen + timeout + 1);
                if (set.groups.items.len != 0)
                    try std.testing.expect(set.groups.items[k / 64] <= seen);
                try std.testing.expectEqual(k, set.findIndex(record.tag).?);
            }
        }
    }
}

test "one rotation removes exactly the vanished peers: one huge swarm" {
    var store = try open(4);
    defer store.deinit();
    var result: types.AnnounceResult = .{};
    for (0..20_000) |peer| try store.announce(request(0, peer, 1), &result);
    for (0..20_000) |peer| {
        if (peer % 10 == 0) try store.announce(request(0, peer, 50), &result);
    }
    try std.testing.expectEqual(0, rotate(&store, 1 + timeout));
    try std.testing.expectEqual(18_000, rotate(&store, 2 + timeout));
    try expectSound(&store);
    try std.testing.expectEqual(2000, store.peer_count.load(.monotonic));
    try std.testing.expectEqual(0, rotate(&store, 50 + timeout));
    try std.testing.expectEqual(2000, rotate(&store, 51 + timeout));
    try expectEmpty(&store);
}

test "one rotation removes exactly the vanished peers: many small swarms" {
    var store = try open(16);
    defer store.deinit();
    var result: types.AnnounceResult = .{};
    for (0..5000) |swarm| {
        for (0..1 + swarm % 3) |peer| try store.announce(request(swarm, peer, 1 + swarm % 2), &result);
    }
    const total = store.peer_count.load(.monotonic);
    const first = rotate(&store, 2 + timeout);
    try std.testing.expect(first != 0 and first < total);
    try expectSound(&store);
    try std.testing.expectEqual(total - first, rotate(&store, 3 + timeout));
    try expectEmpty(&store);
    try std.testing.expectEqual(5000, store.swarm_count.load(.monotonic));
    _ = rotate(&store, 1001);
    _ = rotate(&store, 1002);
    try std.testing.expectEqual(0, store.swarm_count.load(.monotonic));
    try expectSound(&store);
}

test "few peers in many shards need one call and no wasted work" {
    var store = try open(65_536);
    defer store.deinit();
    var result: types.AnnounceResult = .{};
    for (0..10) |swarm| try store.announce(request(swarm, 1, 1), &result);
    try std.testing.expectEqual(0, store.expire(1 + timeout, 20));
    try std.testing.expectEqual(10, store.expire(2 + timeout, 20));
    try expectEmpty(&store);
}

test "small budgets make progress in one large swarm and then move on" {
    var store = try open(4);
    defer store.deinit();
    var result: types.AnnounceResult = .{};
    for (0..1000) |peer| try store.announce(request(0, peer, 1), &result);
    for (1..9) |swarm| try store.announce(request(swarm, 1, 1), &result);
    var calls: usize = 0;
    while (store.peer_count.load(.monotonic) != 0) : (calls += 1) {
        try std.testing.expect(store.expire(500, 1) <= 128);
        try std.testing.expect(calls < 64);
    }
    try expectEmpty(&store);
}

test "a secondary address expires on its own while the session lives" {
    var store = try open(4);
    defer store.deinit();
    var result: types.AnnounceResult = .{};
    var second = request(0, 1, 1);
    second.source = .{ .v6 = .{ 0x20, 1, 0xd, 0xb8 } ++ @as([12]u8, @splat(7)) };
    try store.announce(second, &result);
    for (0..100) |peer| try store.announce(request(0, peer, 2), &result);
    try std.testing.expectEqual(1, store.multi_endpoint_session_count.load(.monotonic));
    for (0..100) |peer| try store.announce(request(0, peer, 90), &result);
    try std.testing.expectEqual(1, rotate(&store, 2 + timeout));
    try std.testing.expectEqual(0, store.multi_endpoint_session_count.load(.monotonic));
    try std.testing.expectEqual(100, store.session_count.load(.monotonic));
    try expectSound(&store);
}

test "random renewals, stops, clock steps and partial sweeps keep every bound sound" {
    var store = try open(4);
    defer store.deinit();
    var rng = std.Random.DefaultPrng.init(0x7ac3);
    const random = rng.random();
    var result: types.AnnounceResult = .{};
    var now: u64 = 1000;
    for (0..60_000) |i| {
        if (i % 50 == 0) now += 1;
        const swarm = if (random.boolean()) 0 else random.uintLessThan(usize, 300);
        var req = request(swarm, random.uintLessThan(usize, 900), now);
        if (random.uintLessThan(u8, 20) == 0) req.now_seconds -= 3;
        if (random.uintLessThan(u8, 4) == 0)
            req.source = .{ .v6 = .{ 0x20, 1, 0xd, 0xb8 } ++ @as([12]u8, @splat(random.int(u2))) };
        if (random.uintLessThan(u8, 6) == 0) req.event = .stopped;
        try store.announce(req, &result);
        if (i % 7 == 0) _ = store.expire(now, 1 + random.uintLessThan(usize, 90));
        if (i % 3000 == 0) try expectSound(&store);
    }
    _ = rotate(&store, now);
    _ = rotate(&store, now);
    try expectSound(&store);
    for (store.shards) |*shard| {
        for (shard.sweep.items) |entry| try std.testing.expect(entry.due > now);
    }
    _ = rotate(&store, now + timeout + 1);
    try expectEmpty(&store);
    for (store.shards) |*shard| {
        for (shard.sweep.items) |entry| {
            try std.testing.expectEqual(0, entry.swarm.sessions.records.capacity);
            try std.testing.expectEqual(0, entry.swarm.sessions.groups.capacity);
        }
    }
}

test "no reply contains an expired peer: IPv4, IPv6 and ULA" {
    const Kind = enum { v4, v6, ula };
    for ([_]Kind{ .v4, .v6, .ula }) |kind| for ([_]usize{ 3, 40, 2000 }) |peers| for ([_]usize{ 0, 1, 2 }) |live| {
        var store = try open(4);
        defer store.deinit();
        var result: types.AnnounceResult = .{};
        const source = struct {
            fn of(k: Kind, peer: usize) types.IpAddress {
                const high: u8 = @truncate(peer >> 8);
                const low: u8 = @truncate(peer);
                return switch (k) {
                    .v4 => .{ .v4 = .{ 11, 0, high, low } },
                    .v6 => .{ .v6 = .{ 0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, high, low } },
                    .ula => .{ .v6 = .{ 0xfd, 1, 2, 3, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, high, low } },
                };
            }
        }.of;
        for (0..peers) |peer| {
            var req = request(0, peer, if (peer < live) 50 else 1);
            req.source = source(kind, peer);
            try store.announce(req, &result);
        }
        for (0..20) |round| {
            var req = request(0, 60_000, 2 + timeout);
            req.source = source(kind, 60_000);
            req.numwant = 200;
            req.key = @intCast(round);
            try store.announce(req, &result);
            for (result.peers_v4[0..result.peers_v4_len]) |peer|
                try std.testing.expect(peer[3] < live and peer[2] == 0);
            for (result.peers_v6[0..result.peers_v6_len]) |peer|
                try std.testing.expect(peer[15] < live and peer[14] == 0);
            // Below the skip limit, every live peer is still found.
            if (peers < 512) try std.testing.expectEqual(live, result.totalPeers());
        }
        // Exactly at its timeout a peer still counts as present.
        var boundary = request(0, 60_000, 50 + timeout);
        boundary.source = source(kind, 60_000);
        boundary.numwant = 200;
        try store.announce(boundary, &result);
        if (peers < 512) try std.testing.expectEqual(live, result.totalPeers());
        _ = rotate(&store, 50 + timeout);
        try std.testing.expectEqual(live + 1, store.peer_count.load(.monotonic));
        try store.announce(boundary, &result);
        try std.testing.expectEqual(live, result.totalPeers());
    };
}

test "mass expiry of private sessions releases every principal" {
    var store = try open(4);
    defer store.deinit();
    var result: types.AnnounceResult = .{};
    for (0..40) |swarm| try store.registerSwarm(hashOf(swarm), .private, 1, 0);
    for (0..40) |swarm| for (0..100) |peer| {
        var req = request(swarm, peer, 1);
        req.request_class = .{ .private = .{ .id = 1 + peer % 70, .groups = 1 } };
        try store.announce(req, &result);
    };
    try std.testing.expectEqual(80, store.activity.counts(1).?.sessions);
    try std.testing.expectEqual(4000, rotate(&store, 2 + timeout));
    try expectEmpty(&store);
    try std.testing.expectEqual(0, store.activity.state_count.load(.monotonic));
    // The freed quota is usable at once.
    var again = request(0, 1, 2 + timeout);
    again.request_class = .{ .private = .{ .id = 1, .groups = 1 } };
    again.principal_limits = .{ .max_sessions = 1 };
    try store.announce(again, &result);
}

fn refresh(store: *Store, worker: usize, clock: *std.atomic.Value(u64), failures: *std.atomic.Value(usize)) std.Io.Cancelable!void {
    var result: types.AnnounceResult = .{};
    for (0..200) |_| for (0..64) |peer| {
        // Workers own disjoint peers. Their clocks never lag by the timeout.
        const now = clock.load(.acquire);
        store.announce(request(peer % 3, worker * 1000 + peer, now), &result) catch {
            _ = failures.fetchAdd(1, .monotonic);
        };
    };
}

fn sweeper(store: *Store, clock: *std.atomic.Value(u64), stop: *std.atomic.Value(bool)) std.Io.Cancelable!void {
    while (!stop.load(.acquire)) {
        const now = clock.fetchAdd(1, .acq_rel);
        _ = rotate(store, now);
    }
}

test "renewals racing with two sweepers leave exact counters" {
    var store = try open(4);
    defer store.deinit();
    var clock: std.atomic.Value(u64) = .init(1000);
    var stop: std.atomic.Value(bool) = .init(false);
    var failures: std.atomic.Value(usize) = .init(0);
    var sweepers: std.Io.Group = .init;
    var workers: std.Io.Group = .init;
    errdefer {
        stop.store(true, .release);
        workers.cancel(std.testing.io);
        sweepers.cancel(std.testing.io);
    }
    for (0..2) |_| try sweepers.concurrent(std.testing.io, sweeper, .{ &store, &clock, &stop });
    for (0..4) |worker| try workers.concurrent(std.testing.io, refresh, .{ &store, worker, &clock, &failures });
    try workers.await(std.testing.io);
    stop.store(true, .release);
    try sweepers.await(std.testing.io);
    try std.testing.expectEqual(0, failures.load(.monotonic));
    try expectSound(&store);
    var sessions: usize = 0;
    for (store.shards) |*shard| {
        for (shard.sweep.items) |entry| sessions += entry.swarm.sessions.count();
    }
    try std.testing.expectEqual(sessions, store.session_count.load(.monotonic));
    _ = rotate(&store, clock.load(.monotonic) + timeout + 1);
    try expectEmpty(&store);
}

test "a shrunken swarm gives its memory back and stays intact" {
    var store = try open(4);
    defer store.deinit();
    var result: types.AnnounceResult = .{};
    // Both sides of the limit below which `compact` copies, and a set whose
    // spare capacity is less than one shrink step.
    const sizes = [_][2]usize{ .{ 60_000, 3000 }, .{ 5000, 1100 }, .{ 5000, 100 }, .{ 5000, 10 } };
    for (sizes, 0..) |size, swarm| {
        for (0..size[0]) |peer| try store.announce(request(swarm, peer, 1), &result);
        for (0..size[1]) |peer| try store.announce(request(swarm, peer * 3, 50), &result);
    }
    _ = rotate(&store, 2 + timeout);
    try expectSound(&store);
    for (0..8) |step| {
        // Keep one session and let another go, so that each swarm is due.
        for (0..sizes.len) |swarm| try store.announce(request(swarm, 70_000, 1 + step), &result);
        _ = rotate(&store, 2 + timeout + step);
    }
    try expectSound(&store);
    for (sizes, 0..) |size, swarm| {
        const hash = hashOf(swarm);
        const set = &store.shards[store.shardIndex(hash)].swarms.get(hash).?.sessions;
        try std.testing.expectEqual(size[1], set.count());
        try std.testing.expect(set.records.capacity <= size[1] * 4);
        if (size[1] < 24) try std.testing.expect(set.index == null);
    }
    _ = rotate(&store, 51 + timeout);
    try expectEmpty(&store);
}
