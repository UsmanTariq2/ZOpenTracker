const std = @import("std");
const zt = @import("zopentracker");

const default_peers = 65_536;
const default_operations = 1_000_000;
const hot_hash: zt.types.InfoHash = @splat(0x9a);

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var peers: usize = default_peers;
    var operations: usize = default_operations;
    var i: usize = 1;
    while (i < args.len) : (i += 2) {
        if (i + 1 >= args.len) return error.InvalidArguments;
        if (std.mem.eql(u8, args[i], "--peers")) {
            peers = try std.fmt.parseInt(usize, args[i + 1], 10);
        } else if (std.mem.eql(u8, args[i], "--operations")) {
            operations = try std.fmt.parseInt(usize, args[i + 1], 10);
        } else {
            return error.InvalidArguments;
        }
    }
    if (peers < 64 or peers > 200_000 or operations == 0)
        return error.InvalidArguments;

    var store = try zt.store.Store.init(init.io, std.heap.smp_allocator, .{
        .shard_count = 64,
        .max_swarms = 1,
        .max_peers = peers,
        .max_peers_per_swarm = peers,
    });
    defer store.deinit();
    var result: zt.types.AnnounceResult = .{};
    for (0..peers) |peer|
        try store.announce(request(peer, 1), &result);

    var seed: u64 = 0x6a09_e667_f3bc_c909;
    var sequential_checksum: u64 = 0;
    const sequential_started = std.Io.Clock.awake.now(init.io).nanoseconds;
    for (0..operations) |_| {
        seed = next(seed);
        try store.announce(request(@intCast(seed % peers), 2), &result);
        sequential_checksum +%= result.incomplete;
        sequential_checksum +%= result.peers_v4[0][5];
    }
    const sequential_elapsed =
        std.Io.Clock.awake.now(init.io).nanoseconds - sequential_started;

    const cpu_count = std.Thread.getCpuCount() catch 4;
    const workers = @max(2, @min(cpu_count, 16));
    var failures: std.atomic.Value(usize) = .init(0);
    var concurrent_checksum: std.atomic.Value(u64) = .init(0);
    var tasks: std.Io.Group = .init;
    const concurrent_started = std.Io.Clock.awake.now(init.io).nanoseconds;
    for (0..workers) |worker| {
        const worker_operations =
            operations / workers + @intFromBool(worker < operations % workers);
        try tasks.concurrent(init.io, workerTask, .{
            &store,
            peers,
            worker,
            worker_operations,
            &failures,
            &concurrent_checksum,
        });
    }
    try tasks.await(init.io);
    const concurrent_elapsed =
        std.Io.Clock.awake.now(init.io).nanoseconds - concurrent_started;
    if (failures.load(.monotonic) != 0) return error.BenchmarkOperationFailed;

    std.debug.print(
        \\ZOpenTracker hot-swarm benchmark
        \\population: 1 swarm, {d} peers, numwant=50
        \\sequential: {d:.0} announce/s, {d:.1} ns/announce
        \\contended: {d:.0} announce/s, {d:.1} ns/announce ({d} workers)
        \\checksum: {x} / {x}
        \\
    , .{
        peers,
        rate(operations, sequential_elapsed),
        nanosPerOperation(operations, sequential_elapsed),
        rate(operations, concurrent_elapsed),
        nanosPerOperation(operations, concurrent_elapsed),
        workers,
        sequential_checksum,
        concurrent_checksum.load(.monotonic),
    });
}

fn workerTask(
    store: *zt.store.Store,
    peers: usize,
    worker: usize,
    operations: usize,
    failures: *std.atomic.Value(usize),
    checksum: *std.atomic.Value(u64),
) std.Io.Cancelable!void {
    var seed: u64 = 0xbb67_ae85_84ca_a73b ^ @as(u64, @intCast(worker));
    var result: zt.types.AnnounceResult = .{};
    var local_checksum: u64 = 0;
    for (0..operations) |_| {
        seed = next(seed);
        store.announce(request(@intCast(seed % peers), 3), &result) catch {
            _ = failures.fetchAdd(1, .monotonic);
            return;
        };
        local_checksum +%= result.incomplete;
        local_checksum +%= result.peers_v4[0][5];
    }
    _ = checksum.fetchXor(local_checksum, .monotonic);
}

fn request(peer: usize, now_seconds: u64) zt.types.AnnounceRequest {
    const ports_per_address = 60_000;
    const address_index = peer / ports_per_address;
    const port_index = peer % ports_per_address;
    return .{
        .info_hash = hot_hash,
        .source = .{ .v4 = .{
            10,
            99,
            @truncate(address_index >> 8),
            @truncate(address_index),
        } },
        .port = @intCast(1024 + port_index),
        .left = 1,
        .numwant = 50,
        .now_seconds = now_seconds,
    };
}

fn next(value: u64) u64 {
    var state = value;
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    return state;
}

fn rate(operations: usize, elapsed_nanoseconds: i96) f64 {
    return @as(f64, @floatFromInt(operations)) *
        @as(f64, std.time.ns_per_s) /
        @as(f64, @floatFromInt(elapsed_nanoseconds));
}

fn nanosPerOperation(operations: usize, elapsed_nanoseconds: i96) f64 {
    return @as(f64, @floatFromInt(elapsed_nanoseconds)) /
        @as(f64, @floatFromInt(operations));
}
