//! Build against either store tree as documented in docs/store-scaling.md.
const std = @import("std");
const zt = @import("zopentracker");
const Store = zt.store.Store;
const Request = zt.types.AnnounceRequest;
const Result = zt.types.AnnounceResult;
const allocator = std.heap.smp_allocator;
const swarms = 1024;
const operations = 262_144;
const Workload = enum { public, shared, spread, limited };

fn hashFor(i: usize) zt.types.InfoHash {
    var hash: zt.types.InfoHash = @splat(0);
    std.mem.writeInt(u64, hash[0..8], i, .little);
    return hash;
}

fn makeStore(io: std.Io, shards: usize) !Store {
    var store = try Store.init(io, allocator, .{
        .shard_count = shards,
        .peer_timeout_seconds = 60,
    });
    // Fixed test-only material keeps routing and sampling identical.
    store.shard_seed = 0x218f2175b94513b1;
    store.session_secret = @splat(0x4b);
    return store;
}

fn request(index: usize, workload: Workload, now: u64) Request {
    const user_id = if (workload == .spread) index + 1 else 1;
    return .{
        .info_hash = hashFor(index),
        .source = .{ .v4 = .{ 192, 0, 2, 1 } },
        .port = 6881,
        .left = 1,
        .numwant = 0,
        .now_seconds = now,
        .request_class = if (workload == .public) .public else .{
            .private = .{ .id = user_id, .groups = 1 },
        },
        .principal_limits = if (workload == .limited)
            .{ .requests_per_second = 1, .request_burst = operations + swarms }
        else
            .{},
    };
}

fn expiry(io: std.Io) !void {
    const n = 8192;
    const rounds = 96;
    var store = try makeStore(io, 1);
    defer store.deinit();
    var result: Result = .{};
    for (0..n) |i| try store.announce(request(i, .public, 1), &result);
    // Allow one entire swarm pass even with the old 64-slot budget.
    var removed: usize = 0;
    const start = std.Io.Clock.awake.now(io);
    for (0..rounds) |_| removed += store.expire(40, n * 65);
    const elapsed = std.Io.Clock.awake.now(io).nanoseconds - start.nanoseconds;
    if (removed != 0 or store.peer_count.load(.monotonic) != n) return error.UnexpectedExpiry;

    // Fresh even swarms and expired odd swarms in deterministic insertion order.
    for (0..n / 2) |i| try store.announce(request(2 * i, .public, 100), &result);
    var calls: usize = 0;
    while (removed < n / 2 and calls < n) : (calls += 1) {
        removed += store.expire(101, 10_000);
    }
    if (removed != n / 2 or store.session_count.load(.monotonic) != n / 2)
        return error.UnexpectedExpiry;
    for (0..n) |i| {
        const stats = store.scrape(hashFor(i), .public) orelse return error.MissingSwarm;
        if (stats.incomplete != 1 - (i & 1)) return error.UnexpectedExpiry;
    }
    std.debug.print("expiry {d:.2} ns/swarm calls {d} removed {d}\n", .{
        @as(f64, @floatFromInt(elapsed)) / (rounds * n), calls, removed,
    });
}

fn worker(store: *Store, workload: Workload, index: usize, workers: usize, total: *std.atomic.Value(u64)) std.Io.Cancelable!void {
    var result: Result = .{};
    var checksum: u64 = 0;
    for (0..operations / workers) |i| {
        // Disjoint swarm sets per worker, interleaved across keyed shards.
        const id = (i * workers + index) % swarms;
        var transition: ?zt.store.AnnounceTransition = null;
        store.announceWithTransition(request(id, workload, 1), &result, &transition) catch return;
        if (result.incomplete != 1 or transition == null or transition.?.inserted_session) return;
        checksum +%= transition.?.session_sequence;
    }
    _ = total.fetchAdd(checksum, .monotonic);
}

fn renew(io: std.Io, workload: Workload, workers: usize) !void {
    var store = try makeStore(io, 1024);
    defer store.deinit();
    var result: Result = .{};
    for (0..swarms) |i| {
        if (workload != .public) try store.registerSwarm(hashFor(i), .private, 1, 1);
        try store.announce(request(i, workload, 1), &result);
    }
    var total: std.atomic.Value(u64) = .init(0);
    const start = std.Io.Clock.awake.now(io);
    if (workers == 1) {
        try worker(&store, workload, 0, 1, &total);
    } else {
        var group: std.Io.Group = .init;
        errdefer group.cancel(io);
        for (0..workers) |i| try group.concurrent(io, worker, .{ &store, workload, i, workers, &total });
        try group.await(io);
    }
    const elapsed = std.Io.Clock.awake.now(io).nanoseconds - start.nanoseconds;
    const expected = operations * (operations / swarms + 3) / 2;
    if (total.load(.monotonic) != expected or store.session_count.load(.monotonic) != swarms)
        return error.IncorrectTransitions;
    if (workload == .limited) {
        try std.testing.expectError(error.PrincipalRateLimit, store.announce(request(0, workload, 1), &result));
    }
    std.debug.print("{s} {d} {d:.0} renewals/s checksum {d}\n", .{
        @tagName(workload), workers, @as(f64, operations * std.time.ns_per_s) / @as(f64, @floatFromInt(elapsed)), total.load(.monotonic),
    });
}

pub fn main(init: std.process.Init) !void {
    try expiry(init.io);
    // Optional arguments: worker counts to sweep (default 1 and 8).
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var counts: [16]usize = undefined;
    var count_len: usize = 0;
    for (args[1..]) |arg| {
        if (count_len == counts.len) return error.TooManyWorkerCounts;
        counts[count_len] = try std.fmt.parseInt(usize, arg, 10);
        count_len += 1;
    }
    if (count_len == 0) {
        counts[0] = 1;
        counts[1] = 8;
        count_len = 2;
    }
    for ([_]Workload{ .public, .shared, .spread, .limited }) |workload| {
        for (counts[0..count_len]) |workers| try renew(init.io, workload, workers);
    }
}
