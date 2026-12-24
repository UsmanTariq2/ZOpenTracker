//! Durable accounting throughput. The default workload is a private tracker:
//! 100,000 sessions of 5,000 users on 10,000 torrents, 80 percent seeding. All
//! sessions exist before the clock starts, and each of them announces once
//! before any of them announces again, in scattered order. A batch is written
//! as soon as it holds them all, so no two announces of a session share a
//! write, as on a site whose announce interval is far longer than the commit
//! interval. `--merging` waits the usual five seconds instead, in which the same
//! sessions announce many times. That shows the cost of the code, not the speed
//! of a real tracker. `--rate N` sends N announces a second and commits every five
//! seconds, as a tracker does. `--split` does the same on a split site, where a
//! batch stays smaller than the sessions of the smallest file.
const std = @import("std");
const zt = @import("zopentracker");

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
    // libmdbx keeps its reader table in a "-lck" file next to the data.
    const lock_path = try std.fmt.allocPrint(
        allocator,
        "{s}-lck",
        .{database_path},
    );
    defer allocator.free(lock_path);
    defer cleanup(init.io, database_path, lock_path);

    {
        var initialized = try zt.control_store.ControlStore.initialize(
            allocator,
            database_path,
            1,
        );
        defer initialized.close();
        try addSite(&initialized, options);
    }
    if (options.split) try zt.control_store.split.run(init.io, allocator, database_path, .{});

    const limit = (zt.accounting_pipeline.Options{}).pending_limit;
    const separate = !options.merging and options.rate == 0;
    const pairs = if (separate) try countPairs(allocator, options) else limit;
    // A batch exceeds the limit by what one round takes, which is much for a
    // small file.
    const round = if (separate and options.split) std.math.clamp(pairs / 4, 1, 4096) else 4096;
    var pipeline = try zt.accounting_pipeline.Pipeline.init(
        init.io,
        allocator,
        database_path,
        .{
            .queue_capacity = 16_384,
            .maximum_batch = round,
            .commit_interval_milliseconds = 5000,
            .pending_limit = if (separate and options.split)
                // Each file has a 32nd of the limit.
                @min(limit, (pairs - round) * 32)
            else
                @min(limit, pairs),
            .database_busy_timeout_milliseconds = 100,
            .wal_checkpoint_bytes = 16 * 1024 * 1024,
            .wal_checkpoint_interval_seconds = 60,
        },
    );
    defer pipeline.deinit();
    var tasks: std.Io.Group = .init;
    try tasks.concurrent(init.io, zt.accounting_pipeline.Pipeline.run, .{
        &pipeline,
    });

    const wall_seconds = std.Io.Clock.real.now(init.io).toSeconds();
    var settler: Settler = .{ .io = init.io, .pipeline = &pipeline, .options = options, .wall_seconds = wall_seconds };
    defer settler.finish();
    if (options.bonus) settler.thread = try .spawn(.{}, Settler.run, .{&settler});
    const preload = options.sessions;
    for (0..preload) |operation|
        try publish(init.io, &pipeline, options, operation, wall_seconds);
    while (pipeline.committed_total.load(.acquire) < preload) {
        if (pipeline.state() != .healthy) return error.AccountingPipelineDegraded;
        try init.io.sleep(.fromMilliseconds(1), .awake);
    }
    std.debug.print("all sessions exist\n", .{});
    const written_before = writtenBytes(init.io);
    const batches_before = pipeline.batches_total.load(.monotonic);
    const started = std.Io.Clock.awake.now(init.io).nanoseconds;
    for (preload..preload + options.operations, 1..) |operation, number| {
        if (options.rate != 0) {
            const due = started + @divFloor(@as(i96, number) * std.time.ns_per_s, @as(i96, options.rate));
            const early = due - std.Io.Clock.awake.now(init.io).nanoseconds;
            if (early > std.time.ns_per_ms) try init.io.sleep(.fromNanoseconds(early), .awake);
        }
        try publish(init.io, &pipeline, options, operation, wall_seconds);
    }
    const admitted = std.Io.Clock.awake.now(init.io).nanoseconds;
    const memory = residentBytes(init.io);
    pipeline.requestStop();
    try tasks.await(init.io);
    const durable = std.Io.Clock.awake.now(init.io).nanoseconds;
    const written = writtenBytes(init.io) - written_before;
    settler.finish();

    if (pipeline.state() != .stopped)
        return error.AccountingPipelineDidNotStop;
    const committed = pipeline.committed_total.load(.monotonic);
    if (committed != preload + options.operations)
        return error.AccountingBenchmarkLostObservation;
    const batches = pipeline.batches_total.load(.monotonic) - batches_before;
    const database_bytes = (try std.Io.Dir.cwd().statFile(
        init.io,
        database_path,
        .{},
    )).size + try pipeline.partitions.size();
    const admission_elapsed = admitted - started;
    const durable_elapsed = durable - started;

    std.debug.print(
        \\ZOpenTracker durable accounting pipeline benchmark
        \\workload: {s}{s}{s}, {d} observations, {d} sessions, {d} users, {d} torrents
        \\admission: {d:.0} observation/s, {d:.1} ns/observation
        \\durable: {d:.0} observation/s, {d:.1} ns/observation
        \\commits: {d} batches, {d:.1} observations/batch
        \\commit latency bucket upper bounds: p50={d} us, p95={d} us, p99={d} us
        \\queue saturation retries: {d}
        \\drive: {d:.0} bytes written/observation, {d:.0} MB/s
        \\memory: {d} MB of the process, without the database file
        \\database: {d} MB
        \\bonus: {d} intervals settled
        \\scope: queue, reducer, libmdbx transactions and durable drain; excludes network parsing, TLS, and in-memory swarm lookup
        \\
    , .{
        if (options.rate != 0) "private tracker, steady" else if (options.merging) "private tracker, announces of a session share writes" else "private tracker, nothing merges",
        if (options.bonus) " with bonus" else "",
        if (options.split) ", split site" else "",
        options.operations,
        options.sessions,
        options.users,
        options.torrents,
        rate(options.operations, admission_elapsed),
        nanosPerOperation(options.operations, admission_elapsed),
        rate(options.operations, durable_elapsed),
        nanosPerOperation(options.operations, durable_elapsed),
        batches,
        @as(f64, @floatFromInt(options.operations)) /
            @as(f64, @floatFromInt(@max(batches, 1))),
        pipeline.commitLatencyPercentileNanoseconds(50) /
            std.time.ns_per_us,
        pipeline.commitLatencyPercentileNanoseconds(95) /
            std.time.ns_per_us,
        pipeline.commitLatencyPercentileNanoseconds(99) /
            std.time.ns_per_us,
        pipeline.queue_full_total.load(.monotonic),
        @as(f64, @floatFromInt(written)) / @as(f64, @floatFromInt(options.operations)),
        @as(f64, @floatFromInt(written)) * 1000 / @as(f64, @floatFromInt(durable_elapsed)),
        memory / 1_000_000,
        database_bytes / 1_000_000,
        settler.intervals,
    });
}

fn addSite(store: *zt.control_store.Store, options: Options) !void {
    const model = zt.control_store.model;
    var tx = try store.write();
    defer tx.deinit();
    for (1..options.users + 1) |id| {
        var name: [32]u8 = undefined;
        _ = try model.createUser(&tx, .{
            .id = @intCast(id),
            .name = try std.fmt.bufPrint(&name, "benchmark-{d}", .{id}),
            .created_at = 1,
        });
    }
    for (1..options.torrents + 1) |id| {
        var info_hash: [20]u8 = @splat(0);
        std.mem.writeInt(u64, info_hash[0..8], std.hash.int(@as(u64, id)), .big);
        _ = try model.Torrents.insert(&tx, .{
            .id = @intCast(id),
            .info_hash = info_hash,
            .size_bytes = 1,
            .access = .private,
            .created_at = 1,
            .updated_at = 1,
        });
    }
    if (options.bonus) {
        var bonus = (try model.BonusPolicies.get(&tx, .{@as(i64, 1)})).?;
        bonus.enabled = true;
        bonus.micropoints_per_seed_hour = 1000;
        try model.BonusPolicies.update(&tx, bonus);
    }
    try tx.commit();
}

/// The announces a private tracker settles bonus points for, in the time of the
/// sessions: every round of theirs is half an hour.
const Settler = struct {
    io: std.Io,
    pipeline: *zt.accounting_pipeline.Pipeline,
    options: Options,
    wall_seconds: i64,
    thread: ?std.Thread = null,
    stop: std.atomic.Value(bool) = .init(false),
    intervals: usize = 0,

    fn run(self: *Settler) void {
        while (!self.stop.load(.acquire)) {
            const rounds = self.pipeline.committed_total.load(.acquire) / self.options.sessions;
            const more = self.settle(self.wall_seconds + @as(i64, @intCast(rounds)) * 1800) catch |err|
                return std.debug.print("settling failed: {s}\n", .{@errorName(err)});
            if (!more) self.io.sleep(.fromMilliseconds(5), .awake) catch return;
        }
    }

    fn settle(self: *Settler, until: i64) !bool {
        const store = &self.pipeline.store;
        const horizon: zt.accounting_bonus.Horizon = .{ .complete_until = until, .longest_interval = 1920 };
        var tx = store.writeWithin(self.io, 1000) catch |err| return if (err == error.DatabaseBusy) true else err;
        defer tx.deinit();
        const policy = (try zt.control_store.model.BonusPolicies.get(&tx, .{@as(i64, 1)})).?;
        const result = try zt.accounting_bonus.settle(store, &tx, policy, horizon, 16_384, until);
        self.intervals += result.intervals;
        if (result.intervals == 0) return false;
        try tx.commit();
        return result.more;
    }

    fn finish(self: *Settler) void {
        self.stop.store(true, .release);
        if (self.thread) |thread| thread.join();
        self.thread = null;
    }
};

/// How many different users and torrents one round has, on a split site in the
/// file with the fewest.
fn countPairs(allocator: std.mem.Allocator, options: Options) !usize {
    var pairs: std.AutoHashMapUnmanaged([2]u64, void) = .empty;
    defer pairs.deinit(allocator);
    var files: [zt.control_store.partitions.count]usize = @splat(0);
    for (0..options.sessions) |index| {
        const item = makeObservation(@splat(0), index, options, 0);
        const entry = try pairs.getOrPut(allocator, .{ item.principal_id, item.torrent_id });
        if (!entry.found_existing) files[zt.control_store.partitions.numberOf(@intCast(item.principal_id))] += 1;
    }
    if (!options.split) return pairs.count();
    const fewest = std.mem.min(usize, &files);
    // Too few to keep the announces of a session apart.
    return if (fewest < 2) error.InvalidArguments else fewest;
}

/// Zero where the system does not tell.
fn writtenBytes(io: std.Io) u64 {
    return procValue(io, "/proc/self/io", "\nwrite_bytes: ");
}

fn residentBytes(io: std.Io) u64 {
    return 1024 * procValue(io, "/proc/self/status", "\nRssAnon:");
}

fn procValue(io: std.Io, path: []const u8, name: []const u8) u64 {
    var buffer: [8192]u8 = undefined;
    const text = std.Io.Dir.cwd().readFile(io, path, &buffer) catch return 0;
    const start = (std.mem.find(u8, text, name) orelse return 0) + name.len;
    const rest = std.mem.trimStart(u8, text[start..], " \t");
    const end = std.mem.findNone(u8, rest, "0123456789") orelse rest.len;
    return std.fmt.parseInt(u64, rest[0..end], 10) catch 0;
}

const Options = struct {
    operations: usize = 3_000_000,
    sessions: usize = 100_000,
    users: usize = 5_000,
    torrents: usize = 10_000,
    seeder_percent: usize = 80,
    /// Turns a bonus policy on and settles the points as well.
    bonus: bool = false,
    merging: bool = false,
    split: bool = false,
    /// Announces per second. Zero is as fast as possible.
    rate: usize = 0,
};

fn parseOptions(args: []const []const u8) !Options {
    var result: Options = .{};
    var index: usize = 1;
    next: while (index < args.len) : (index += 1) {
        if (std.mem.eql(u8, args[index], "--merging")) {
            result.merging = true;
            continue;
        }
        if (std.mem.eql(u8, args[index], "--split")) {
            result.split = true;
            continue;
        }
        if (std.mem.eql(u8, args[index], "--bonus")) {
            result.bonus = true;
            continue;
        }
        if (index + 1 == args.len) return error.InvalidArguments;
        inline for (.{
            .{ "--operations", "operations" },
            .{ "--sessions", "sessions" },
            .{ "--users", "users" },
            .{ "--torrents", "torrents" },
            .{ "--seeder-percent", "seeder_percent" },
            .{ "--rate", "rate" },
        }) |flag| {
            if (std.mem.eql(u8, args[index], flag[0])) {
                index += 1;
                const field = &@field(result, flag[1]);
                field.* = try std.fmt.parseInt(@TypeOf(field.*), args[index], 10);
                continue :next;
            }
        }
        return error.InvalidArguments;
    }
    if (result.operations == 0 or result.operations > 1_000_000_000 or
        result.sessions == 0 or result.sessions > 2_000_000 or
        result.users == 0 or result.users > result.sessions or
        result.torrents == 0 or result.torrents > 1_000_000 or
        result.seeder_percent > 100 or
        // The settling here knows one file only.
        (result.split and result.bonus))
        return error.InvalidArguments;
    return result;
}

fn publish(
    io: std.Io,
    pipeline: *zt.accounting_pipeline.Pipeline,
    options: Options,
    operation: usize,
    wall_seconds: i64,
) !void {
    var item = makeObservation(@splat(0), operation, options, wall_seconds);
    while (true) {
        if (pipeline.state() != .healthy) return error.AccountingPipelineDegraded;
        if (try pipeline.reserve(item.principal_id)) |reserved_value| {
            var reserved = reserved_value;
            item.observation_id = reserved.observation_id;
            reserved.publish(item);
            return;
        }
        try io.sleep(.fromMicroseconds(100), .awake);
    }
}

fn makeObservation(
    id: zt.accounting_observation.ObservationId,
    operation: usize,
    options: Options,
    wall_seconds: i64,
) zt.accounting_observation.Observation {
    // After the first round, sessions announce in another order than the one
    // they were created in. The multiplier is a prime above the session limit.
    const position = operation % options.sessions;
    const session_index = if (operation < options.sessions)
        position
    else
        position *% 2_654_435_761 % options.sessions;
    const sequence: u64 = @intCast(operation / options.sessions + 1);
    // Real session tags are keyed hashes, so neighbours share nothing.
    const hash = std.hash.int(@as(u64, session_index) +% 1);
    var tag: [16]u8 = undefined;
    std.mem.writeInt(u64, tag[0..8], hash, .little);
    std.mem.writeInt(u64, tag[8..16], std.hash.int(hash +% 1), .little);
    const user: u64 = session_index % options.users + 1;
    const seeding = hash % 100 < options.seeder_percent;
    return .{
        .observation_id = id,
        .session_tag = tag,
        .info_hash = @splat(0),
        .peer_fingerprint = tag,
        // Two addresses for each user.
        .source_fingerprint = @splat(@truncate(std.hash.int(user * 2 + (hash >> 40) % 2))),
        .session_sequence = sequence,
        .session_incarnation = 1,
        .principal_id = user,
        .credential_id = user,
        .torrent_id = (hash >> 8) % options.torrents + 1,
        .uploaded = sequence * 16 * 1024,
        .downloaded = if (seeding) 0 else sequence * 32 * 1024,
        .left = if (seeding) 0 else 1,
        .observed_monotonic_seconds = sequence * 1800,
        .observed_wall_seconds = wall_seconds + @as(i64, @intCast(sequence)) * 1800,
        .policy_generation = 1,
        .announce_key = @truncate(session_index),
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
    lock_path: []const u8,
) void {
    const cwd = std.Io.Dir.cwd();
    cwd.deleteFile(io, lock_path) catch {};
    cwd.deleteFile(io, database_path) catch {};
    var buffer: [256]u8 = undefined;
    for (0..zt.control_store.partitions.count) |number| for ([_][]const u8{ "", "-lck" }) |more| {
        const suffix = zt.control_store.partitions.suffix(@intCast(number));
        const file = std.fmt.bufPrint(&buffer, "{s}{s}{s}", .{ database_path, &suffix, more }) catch continue;
        cwd.deleteFile(io, file) catch {};
    };
    const kept = std.fmt.bufPrint(&buffer, "{s}{s}", .{ database_path, zt.control_store.split.kept_suffix }) catch return;
    cwd.deleteFile(io, kept) catch {};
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
