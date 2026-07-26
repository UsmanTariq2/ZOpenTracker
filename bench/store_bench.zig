const std = @import("std");
const zt = @import("zopentracker");

const default_swarms = 4096;
const default_peers_per_swarm = 32;
const default_operations = 1_000_000;

pub fn main(init: std.process.Init) !void {
    const allocator = std.heap.smp_allocator;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const operations = if (args.len == 3 and
        std.mem.eql(u8, args[1], "--operations"))
        try std.fmt.parseInt(usize, args[2], 10)
    else if (args.len == 1)
        default_operations
    else
        return error.InvalidArguments;
    if (operations == 0) return error.InvalidArguments;

    var store = try zt.store.Store.init(init.io, allocator, .{
        .shard_count = 1024,
        .max_swarms = default_swarms,
        .max_peers = default_swarms * default_peers_per_swarm,
    });
    defer store.deinit();

    var result: zt.types.AnnounceResult = .{};
    for (0..default_swarms) |swarm_index| {
        const hash = infoHash(swarm_index);
        for (0..default_peers_per_swarm) |peer_index| {
            try store.announce(request(
                hash,
                swarm_index,
                peer_index,
                1,
            ), &result);
        }
    }

    const sequential_start = std.Io.Clock.awake.now(init.io).nanoseconds;
    var seed: u64 = 0x91e1_0da5_c79e_7b1d;
    var sequential_checksum: u64 = 0;
    for (0..operations) |_| {
        seed = next(seed);
        const swarm_index: usize = @intCast(seed % default_swarms);
        seed = next(seed);
        const peer_index: usize = @intCast(seed % default_peers_per_swarm);
        try store.announce(
            request(infoHash(swarm_index), swarm_index, peer_index, 2),
            &result,
        );
        sequential_checksum +%= result.complete;
        sequential_checksum +%= result.incomplete;
        if (result.peers_v4_len != 0)
            sequential_checksum +%= result.peers_v4[0][3];
    }
    const sequential_elapsed =
        std.Io.Clock.awake.now(init.io).nanoseconds - sequential_start;

    const cpu_count = std.Thread.getCpuCount() catch 4;
    const workers = @max(2, @min(cpu_count, 16));
    var failures: std.atomic.Value(usize) = .init(0);
    var concurrent_checksum: std.atomic.Value(u64) = .init(0);
    var tasks: std.Io.Group = .init;
    const concurrent_start = std.Io.Clock.awake.now(init.io).nanoseconds;
    for (0..workers) |worker| {
        const worker_operations =
            operations / workers + @intFromBool(worker < operations % workers);
        try tasks.concurrent(init.io, benchmarkWorker, .{
            &store,
            worker,
            worker_operations,
            &failures,
            &concurrent_checksum,
        });
    }
    try tasks.await(init.io);
    const concurrent_elapsed =
        std.Io.Clock.awake.now(init.io).nanoseconds - concurrent_start;
    if (failures.load(.monotonic) != 0) return error.BenchmarkOperationFailed;

    std.debug.print(
        \\ZOpenTracker store benchmark
        \\population: {d} swarms, {d} peers ({d}/swarm), numwant=50
        \\sequential: {d:.0} announce/s, {d:.1} ns/announce
        \\concurrent: {d:.0} announce/s, {d:.1} ns/announce ({d} workers)
        \\checksum: {x} / {x}
        \\
    , .{
        default_swarms,
        default_swarms * default_peers_per_swarm,
        default_peers_per_swarm,
        rate(operations, sequential_elapsed),
        nanosPerOperation(operations, sequential_elapsed),
        rate(operations, concurrent_elapsed),
        nanosPerOperation(operations, concurrent_elapsed),
        workers,
        sequential_checksum,
        concurrent_checksum.load(.monotonic),
    });
}

fn benchmarkWorker(
    store: *zt.store.Store,
    worker: usize,
    operations: usize,
    failures: *std.atomic.Value(usize),
    checksum: *std.atomic.Value(u64),
) std.Io.Cancelable!void {
    var seed: u64 = 0x517c_c1b7_2722_0a95 ^ @as(u64, @intCast(worker));
    var result: zt.types.AnnounceResult = .{};
    var local_checksum: u64 = 0;
    for (0..operations) |_| {
        seed = next(seed);
        const swarm_index: usize = @intCast(seed % default_swarms);
        seed = next(seed);
        const peer_index: usize = @intCast(seed % default_peers_per_swarm);
        store.announce(
            request(infoHash(swarm_index), swarm_index, peer_index, 3),
            &result,
        ) catch {
            _ = failures.fetchAdd(1, .monotonic);
            return;
        };
        local_checksum +%= result.complete;
        local_checksum +%= result.incomplete;
        if (result.peers_v4_len != 0)
            local_checksum +%= result.peers_v4[0][3];
    }
    _ = checksum.fetchXor(local_checksum, .monotonic);
}

fn infoHash(swarm_index: usize) zt.types.InfoHash {
    var hash: zt.types.InfoHash = @splat(0);
    std.mem.writeInt(u64, hash[0..8], @intCast(swarm_index), .little);
    return hash;
}

fn request(
    hash: zt.types.InfoHash,
    swarm_index: usize,
    peer_index: usize,
    now_seconds: u64,
) zt.types.AnnounceRequest {
    const address_value: u32 = @intCast(
        0x0a00_0000 +
            ((swarm_index * default_peers_per_swarm + peer_index) %
                0x00ff_ffff),
    );
    var address: [4]u8 = undefined;
    std.mem.writeInt(u32, &address, address_value, .big);
    return .{
        .info_hash = hash,
        .source = .{ .v4 = address },
        .port = @intCast(1024 + peer_index),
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
