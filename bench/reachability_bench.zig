const std = @import("std");
const zt = @import("zopentracker");

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var operations: usize = 5_000_000;
    var announce_workers: usize = 16;
    var queue_capacity: usize = 64;
    var max_prefixes: usize = 16_384;
    var i: usize = 1;
    while (i < args.len) : (i += 2) {
        if (i + 1 >= args.len) return error.InvalidArguments;
        const value = try std.fmt.parseInt(usize, args[i + 1], 10);
        if (std.mem.eql(u8, args[i], "--operations"))
            operations = value
        else if (std.mem.eql(u8, args[i], "--announce-workers"))
            announce_workers = value
        else if (std.mem.eql(u8, args[i], "--queue-capacity"))
            queue_capacity = value
        else if (std.mem.eql(u8, args[i], "--max-prefixes"))
            max_prefixes = value
        else
            return error.InvalidArguments;
    }
    if (operations == 0 or announce_workers == 0)
        return error.InvalidArguments;

    var tracked: std.heap.DebugAllocator(.{
        .enable_memory_limit = true,
        .stack_trace_frames = 0,
    }) = .{};
    defer _ = tracked.deinit();
    const allocator = tracked.allocator();
    var manager = try zt.reachability.Manager.init(
        init.io,
        allocator,
        announce_workers,
        @min(announce_workers, 2),
        queue_capacity,
        max_prefixes,
        300,
    );
    defer manager.deinit();
    const requested_bytes = tracked.total_requested_bytes;
    const target = try zt.reachability.Target.fromObservedSource(
        .{ .v6 = .{
            0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0,
            0,    0,    0,    0,    0, 0, 0, 1,
        } },
        51_413,
        1,
        1,
        1,
    );
    if (!manager.enqueue(0, target, 1))
        return error.InitialAdmissionFailed;

    var accepted: usize = 0;
    const prefix_started = std.Io.Clock.awake.now(init.io).nanoseconds;
    for (0..operations) |_|
        accepted += @intFromBool(managerEnqueue(&manager, target));
    const prefix_elapsed =
        std.Io.Clock.awake.now(init.io).nanoseconds - prefix_started;
    if (accepted != 0 or manager.pendingApprox() != 1)
        return error.PrefixLimitInvariantFailed;

    var queue = try zt.reachability.Queue.init(allocator, queue_capacity);
    defer queue.deinit();
    for (0..queue_capacity) |_|
        if (!queue.tryPush(target)) return error.QueueFillFailed;
    var full_accepted: usize = 0;
    const full_started = std.Io.Clock.awake.now(init.io).nanoseconds;
    for (0..operations) |_|
        full_accepted += @intFromBool(queueTryPush(&queue, target));
    const full_elapsed =
        std.Io.Clock.awake.now(init.io).nanoseconds - full_started;
    if (full_accepted != 0 or queue.countApprox() != queue_capacity)
        return error.QueueBoundInvariantFailed;

    std.debug.print(
        \\ZOpenTracker reachability saturation benchmark
        \\configuration: {d} announce workers, {d} slots/worker, {d} prefix slots
        \\allocator-requested initialization bytes: {d}
        \\requested bytes/announce worker: {d:.2}
        \\prefix-limited admissions: {d} operations, {d:.2} ns/operation
        \\full-queue admissions: {d} operations, {d:.2} ns/operation
        \\bounded state: manager depth={d}, full queue depth={d}
        \\
    , .{
        announce_workers,
        queue_capacity,
        manager.prefix_gate.storage.len,
        requested_bytes,
        @as(f64, @floatFromInt(requested_bytes)) /
            @as(f64, @floatFromInt(announce_workers)),
        operations,
        @as(f64, @floatFromInt(prefix_elapsed)) /
            @as(f64, @floatFromInt(operations)),
        operations,
        @as(f64, @floatFromInt(full_elapsed)) /
            @as(f64, @floatFromInt(operations)),
        manager.pendingApprox(),
        queue.countApprox(),
    });
}

noinline fn managerEnqueue(
    manager: *zt.reachability.Manager,
    target: zt.reachability.Target,
) bool {
    return manager.enqueue(0, target, 1);
}

noinline fn queueTryPush(
    queue: *zt.reachability.Queue,
    target: zt.reachability.Target,
) bool {
    return queue.tryPush(target);
}
