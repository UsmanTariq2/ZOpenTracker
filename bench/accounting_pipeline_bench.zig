const std = @import("std");
const zt = @import("zopentracker");

const default_operations: usize = 100_000;
const default_sessions: usize = 1024;

pub fn main(init: std.process.Init) !void {
    const allocator = std.heap.smp_allocator;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const options = try parseOptions(args);

    try std.Io.Dir.cwd().createDirPath(init.io, ".zig-cache");
    var nonce: [8]u8 = undefined;
    try init.io.randomSecure(&nonce);
    const nonce_hex = std.fmt.bytesToHex(nonce, .lower);
    const database_path = try std.fmt.allocPrint(
        allocator,
        ".zig-cache/accounting-bench-{s}.db",
        .{&nonce_hex},
    );
    defer allocator.free(database_path);
    const wal_path = try std.fmt.allocPrint(
        allocator,
        "{s}-wal",
        .{database_path},
    );
    defer allocator.free(wal_path);
    const shm_path = try std.fmt.allocPrint(
        allocator,
        "{s}-shm",
        .{database_path},
    );
    defer allocator.free(shm_path);
    defer cleanup(init.io, database_path, wal_path, shm_path);

    var initialized = try zt.control_store.ControlStore.initialize(
        allocator,
        database_path,
    );
    initialized.close();

    var pipeline = try zt.accounting_pipeline.Pipeline.init(
        init.io,
        allocator,
        database_path,
        1,
        .{
            .queue_capacity = 4096,
            .maximum_batch = 4096,
            .commit_interval_milliseconds = 100,
            .database_busy_timeout_milliseconds = 100,
            .wal_checkpoint_bytes = 16 * 1024 * 1024,
            .wal_checkpoint_interval_seconds = 60,
        },
    );
    defer pipeline.deinit();
    try pipeline.store.database.exec(
        allocator,
        "INSERT INTO users(id,name,created_at) " ++
            "VALUES(1,'accounting-benchmark',1);" ++
            "INSERT INTO torrents(" ++
            "id,info_hash,size_bytes,access,enabled,created_at,updated_at" ++
            ") VALUES(1,zeroblob(20),1,'private',1,1,1);",
    );

    var tasks: std.Io.Group = .init;
    try tasks.concurrent(init.io, zt.accounting_pipeline.Pipeline.run, .{
        &pipeline,
    });

    const started = std.Io.Clock.awake.now(init.io).nanoseconds;
    const wall_seconds = std.Io.Clock.real.now(init.io).toSeconds();
    for (0..options.operations) |operation| {
        while (true) {
            if (pipeline.state() == .degraded or
                pipeline.state() == .failed)
            {
                pipeline.requestStop();
                try tasks.await(init.io);
                return error.AccountingPipelineDegraded;
            }
            if (try pipeline.reserve(0)) |reserved_value| {
                var reserved = reserved_value;
                reserved.publish(makeObservation(
                    reserved.observation_id,
                    operation,
                    options.sessions,
                    wall_seconds,
                ));
                break;
            }
            try init.io.sleep(.fromMicroseconds(100), .awake);
        }
    }
    const admitted = std.Io.Clock.awake.now(init.io).nanoseconds;
    pipeline.requestStop();
    try tasks.await(init.io);
    const durable = std.Io.Clock.awake.now(init.io).nanoseconds;

    if (pipeline.state() != .stopped)
        return error.AccountingPipelineDidNotStop;
    const committed = pipeline.committed_total.load(.monotonic);
    if (committed != options.operations)
        return error.AccountingBenchmarkLostObservation;
    const batches = pipeline.batches_total.load(.monotonic);
    const database_bytes = (try std.Io.Dir.cwd().statFile(
        init.io,
        database_path,
        .{},
    )).size;
    const admission_elapsed = admitted - started;
    const durable_elapsed = durable - started;

    std.debug.print(
        \\ZOpenTracker durable accounting pipeline benchmark
        \\workload: {d} observations across {d} persistent sessions
        \\admission: {d:.0} observation/s, {d:.1} ns/observation
        \\durable: {d:.0} observation/s, {d:.1} ns/observation
        \\commits: {d} batches, {d:.1} observations/batch
        \\commit latency bucket upper bounds: p50={d} us, p95={d} us, p99={d} us
        \\queue saturation retries: {d}
        \\WAL: {d} bytes after shutdown, {d} checkpoints, {d} checkpoint failures
        \\database: {d} bytes
        \\scope: queue, reducer, ledger/aggregate SQLite transactions, WAL, and durable drain; excludes network parsing, TLS, and in-memory swarm lookup
        \\
    , .{
        options.operations,
        options.sessions,
        rate(options.operations, admission_elapsed),
        nanosPerOperation(options.operations, admission_elapsed),
        rate(options.operations, durable_elapsed),
        nanosPerOperation(options.operations, durable_elapsed),
        batches,
        @as(f64, @floatFromInt(committed)) /
            @as(f64, @floatFromInt(@max(batches, 1))),
        pipeline.commitLatencyPercentileNanoseconds(50) /
            std.time.ns_per_us,
        pipeline.commitLatencyPercentileNanoseconds(95) /
            std.time.ns_per_us,
        pipeline.commitLatencyPercentileNanoseconds(99) /
            std.time.ns_per_us,
        pipeline.queue_full_total.load(.monotonic),
        pipeline.wal_bytes.load(.monotonic),
        pipeline.checkpoint_total.load(.monotonic),
        pipeline.checkpoint_failure_total.load(.monotonic),
        database_bytes,
    });
}

const Options = struct {
    operations: usize = default_operations,
    sessions: usize = default_sessions,
};

fn parseOptions(args: []const []const u8) !Options {
    var result: Options = .{};
    var index: usize = 1;
    while (index < args.len) : (index += 1) {
        if (std.mem.eql(u8, args[index], "--operations") and
            index + 1 < args.len)
        {
            index += 1;
            result.operations = try std.fmt.parseInt(
                usize,
                args[index],
                10,
            );
        } else if (std.mem.eql(u8, args[index], "--sessions") and
            index + 1 < args.len)
        {
            index += 1;
            result.sessions = try std.fmt.parseInt(
                usize,
                args[index],
                10,
            );
        } else return error.InvalidArguments;
    }
    if (result.operations == 0 or result.operations > 10_000_000 or
        result.sessions == 0 or result.sessions > result.operations or
        result.sessions > 100_000)
        return error.InvalidArguments;
    return result;
}

fn makeObservation(
    id: zt.accounting_observation.ObservationId,
    operation: usize,
    session_count: usize,
    wall_seconds: i64,
) zt.accounting_observation.Observation {
    const session_index = operation % session_count;
    const sequence: u64 = @intCast(operation / session_count + 1);
    var session_tag: [16]u8 = @splat(0x51);
    std.mem.writeInt(u64, session_tag[0..8], session_index + 1, .little);
    var peer_fingerprint: [16]u8 = @splat(0xa7);
    std.mem.writeInt(
        u64,
        peer_fingerprint[0..8],
        session_index + 1,
        .little,
    );
    var source_fingerprint: [16]u8 = @splat(0x6b);
    std.mem.writeInt(
        u64,
        source_fingerprint[0..8],
        session_index + 1,
        .little,
    );
    return .{
        .observation_id = id,
        .session_tag = session_tag,
        .info_hash = @splat(0),
        .peer_fingerprint = peer_fingerprint,
        .source_fingerprint = source_fingerprint,
        .session_sequence = sequence,
        .session_incarnation = 1,
        .principal_id = 1,
        .credential_id = 1,
        .torrent_id = 1,
        .uploaded = sequence * 16 * 1024,
        .downloaded = sequence * 32 * 1024,
        .left = 1,
        .observed_monotonic_seconds = sequence * 30,
        .observed_wall_seconds = wall_seconds,
        .policy_generation = 1,
        .announce_key = @intCast(session_index),
        .upload_multiplier_bp = 10_000,
        .download_multiplier_bp = 10_000,
        .event = if (sequence == 1) .started else .none,
        .source_family = .v6,
        .source_scope = .global,
        .client_classification = .none,
        .flags = .{ .inserted_session = sequence == 1 },
    };
}

fn cleanup(
    io: std.Io,
    database_path: []const u8,
    wal_path: []const u8,
    shm_path: []const u8,
) void {
    const cwd = std.Io.Dir.cwd();
    cwd.deleteFile(io, shm_path) catch {};
    cwd.deleteFile(io, wal_path) catch {};
    cwd.deleteFile(io, database_path) catch {};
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
