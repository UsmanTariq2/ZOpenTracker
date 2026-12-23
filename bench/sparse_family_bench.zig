//! Compare a requesting IPv4 session against progressively denser IPv4 populations.
//! Compile against either checkout as shown in docs/core-implementation.md.
const std = @import("std");
const zt = @import("zopentracker");
const population = 65_536;
const hash: zt.types.InfoHash = @splat(3);

pub fn main(init: std.process.Init) !void {
    std.debug.print("SessionSet {d} bytes\n", .{@sizeOf(zt.session_set.SessionSet)});
    try run(init.io, 1, .same_family, 256);
    try run(init.io, 2, .same_family, 256);
    try run(init.io, 656, .same_family, 2048);
    try run(init.io, population / 2, .same_family, 200_000);
    try run(init.io, population, .same_family, 200_000);
    try run(init.io, population / 2, .mixed, 200_000);
}

fn run(io: std.Io, v4_count: usize, mode: zt.types.ResponseMode, operations: usize) !void {
    var store = try zt.store.Store.init(io, std.heap.smp_allocator, .{ .shard_count = 4 });
    defer store.deinit();
    // Benchmark data only. Match routing, session tags and sampling across binaries.
    store.shard_seed = 0x9172_d2cb_3501_d8ce;
    store.session_secret = @splat(55);
    var result: zt.types.AnnounceResult = .{};
    for (0..population) |id| {
        var req = request(id, v4_count);
        req.numwant = 0;
        try store.announce(req, &result);
    }
    var req = request(0, v4_count);
    req.response_mode = mode;
    const expected = if (mode == .mixed) 50 else @min(v4_count - 1, 50);
    var checksum: u64 = 0;
    const start = std.Io.Clock.awake.now(io).nanoseconds;
    for (0..operations) |i| {
        // Vary the seed without changing endpoint-bound identity.
        // Time stays within the peer timeout, or everyone else expires.
        req.now_seconds = 2 + i % 1024;
        try store.announce(req, &result);
        if (result.totalPeers() != expected or result.incomplete != population)
            return error.UnexpectedPeerCount;
        checksum +%= result.incomplete;
        if (result.peers_v4_len > 0) checksum +%= result.peers_v4[0][3];
        if (result.peers_v6_len > 0) checksum +%= result.peers_v6[0][15];
    }
    const elapsed = std.Io.Clock.awake.now(io).nanoseconds - start;
    std.debug.print("{s} {d} {d} {d:.1} {x}\n", .{
        @tagName(mode),                                                         v4_count, operations,
        @as(f64, @floatFromInt(elapsed)) / @as(f64, @floatFromInt(operations)), checksum,
    });
}

fn request(id: usize, v4_count: usize) zt.types.AnnounceRequest {
    const high: u8 = @truncate(id >> 8);
    const low: u8 = @truncate(id);
    return .{
        .info_hash = hash,
        .source = if (id < v4_count)
            .{ .v4 = .{ 198, 51, high, low } }
        else
            .{ .v6 = .{ 0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, high, low } },
        .port = 6000,
        .left = 1,
        .numwant = 50,
        .now_seconds = 1,
    };
}
