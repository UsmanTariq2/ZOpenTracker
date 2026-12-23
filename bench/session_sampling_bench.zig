//! Stable synthetic populations, no network or durable state. See docs/session-scaling.md.
const std = @import("std");
const zt = @import("zopentracker");
const ss = zt.session_set;
const types = zt.types;
const Workload = enum { mixed, ipv4, hidden, private, ula, churn, spread, nearby, one_link };

pub fn main(init: std.process.Init) !void {
    std.debug.print("SessionSet {d} bytes\n", .{@sizeOf(ss.SessionSet)});
    try measure(init.io, .ipv4, 32, 32, 500_000);
    try measure(init.io, .ipv4, 65536, 1, 1024);
    try measure(init.io, .ipv4, 65536, 2, 512);
    try measure(init.io, .ipv4, 65536, 656, 4096);
    try measure(init.io, .ipv4, 65536, 32768, 150_000);
    try measure(init.io, .mixed, 65536, 32768, 150_000);
    try measure(init.io, .hidden, 65536, 1, 512);
    try measure(init.io, .hidden, 65536, 656, 4096);
    try measure(init.io, .private, 65536, 0, 512);
    try measure(init.io, .ula, 65536, 0, 512);
    try measure(init.io, .churn, 65536, 32768, 200_000);
    // One peer in a hundred is on the requester's link: without and with the
    // preference for nearby peers (docs/local-networks.md).
    for ([_]usize{ 32, 1000, 65536 }) |n| {
        try measure(init.io, .spread, n, 0, 150_000);
        try measure(init.io, .nearby, n, 0, 150_000);
        try measure(init.io, .one_link, n, 0, 150_000);
    }
}

fn tag(id: usize) ss.SessionTag {
    var value: ss.SessionTag = @splat(0);
    std.mem.writeInt(u64, value[0..8], id *% 0x9e3779b97f4a7c15, .little);
    return value;
}

fn local(mode: Workload) bool {
    return mode == .spread or mode == .nearby or mode == .one_link;
}

fn address(mode: Workload, id: usize, split: usize) types.IpAddress {
    const hi: u8 = @truncate(id >> 8);
    const lo: u8 = @truncate(id);
    if (mode == .private) return .{ .v4 = .{ 10, 51, hi, lo } };
    if (mode == .ula) return .{ .v6 = .{ 0xfd, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, hi, lo } };
    if (local(mode)) return .{ .v6 = .{ 0x20, 1, 0xd, 0xb8, 0, if (mode == .one_link or id % 100 == 0) 0 else 1, 0, 0, 0, 0, 0, 0, 0, 0, hi, lo } };
    if (id < split) return .{ .v4 = .{ 198, 51, hi, lo } };
    return .{ .v6 = .{ 0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, hi, lo } };
}

fn measure(io: std.Io, mode: Workload, n: usize, split: usize, iterations: usize) !void {
    const allocator = std.heap.smp_allocator;
    var set: ss.SessionSet = .{};
    defer set.deinit(allocator);
    for (0..n) |i| {
        _ = try set.upsert(allocator, tag(i), .{ .address = address(mode, i, split), .port = 6000 }, 1, false, false, false, 0);
        if (mode == .hidden and i >= split) _ = set.setVisibility(tag(i), false);
    }
    const requester: types.IpAddress = if (mode == .ula)
        .{ .v6 = .{ 0xfd, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } }
    else if (local(mode))
        address(mode, 0, 0)
    else
        .{ .v4 = .{ 198, 51, 0, 0 } };
    const table: zt.locality.Table = .{};
    const family: ?types.AddressFamily = if (mode == .ipv4) .v4 else null;
    const expected = switch (mode) {
        .ipv4, .hidden => @min(split - 1, 50),
        .mixed => 50,
        .spread, .nearby, .one_link => @min(n - 1, 50),
        else => 0,
    };
    var checksum: u64 = 0;
    var result: types.AnnounceResult = .{};
    var seed: u64 = 0x6a09e667f3bcc909;
    const start = std.Io.Clock.awake.now(io).nanoseconds;
    for (0..iterations) |i| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        if (mode == .churn) {
            const id: usize = @intCast(seed % n);
            const addr = address(mode, id, split);
            const removed = set.stop(allocator, tag(id), addr);
            if (!removed.removed_session) return error.BadStop;
            const added = try set.upsert(allocator, tag(id), .{ .address = addr, .port = 6000 }, i + 2, false, false, false, 0);
            if (id % 8 == 0) _ = set.setVisibility(tag(id), false);
            checksum +%= added.session_incarnation;
        } else {
            if (mode == .nearby or mode == .one_link) {
                const view = table.view(requester);
                set.sampleLive(&result, 50, tag(0), requester, family, seed, 0, &view);
            } else set.sampleCompact(&result, 50, tag(0), requester, family, seed);
            if (result.totalPeers() != expected) return error.BadSample;
            checksum +%= result.totalPeers();
            if (result.peers_v4_len != 0) checksum +%= result.peers_v4[0][3];
            if (result.peers_v6_len != 0) checksum +%= result.peers_v6[0][15];
            std.mem.doNotOptimizeAway(&result);
        }
    }
    const elapsed = std.Io.Clock.awake.now(io).nanoseconds - start;
    const nanos = @as(f64, @floatFromInt(elapsed)) / @as(f64, @floatFromInt(iterations));
    std.debug.print("{s} {d} {d} {d} {d:.1} {x}\n", .{ @tagName(mode), n, split, iterations, nanos, checksum });
}
