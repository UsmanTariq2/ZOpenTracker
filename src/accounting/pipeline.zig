//! Takes announces from the workers and gets them into the store.
//!
//! Workers put announces into a few shared queues. One reducer thread empties
//! them and applies the accounting rules in memory. Every few seconds it hands
//! what has changed to a committer thread and goes on with an empty batch.
//!
//! A split site has a queue and batches for each of its files. Up to four such
//! pairs of threads share the files between them.
const std = @import("std");
const observation = @import("observation.zig");
const history_key = @import("history_key.zig");
const queue_mod = @import("queue.zig");
const batch_mod = @import("batch.zig");
const reducer = @import("reducer.zig");
const writer = @import("writer.zig");
const storage = @import("../storage/control_store.zig");
const log = @import("../logging.zig");
const Batch = batch_mod.Batch;

pub const State = enum(u8) {
    healthy,
    degraded,
    draining,
    stopped,
    failed,
};

pub const Options = struct {
    /// Places in each shared queue.
    queue_capacity: usize = 16_384,
    /// Announces taken from the queues at once.
    maximum_batch: usize = 4096,
    commit_interval_milliseconds: u32 = 5000,
    /// How long a commit waits for another writer, such as an administrator,
    /// before it is tried again.
    database_busy_timeout_milliseconds: u32 = 100,
    /// How long `requestStop` goes on trying when something cannot be saved.
    stop_patience_milliseconds: u32 = 18_000,
    announce_interval_seconds: u64 = 1800,
    seed_grace_seconds: u64 = 120,
    history_key_file: ?[]const u8 = null,
    /// Store flush policy (legacy names from the SQLite WAL era): the
    /// store is flushed with `Store.sync` once this many committed bytes
    /// are not yet on stable storage, or after the interval. In the
    /// default durable mode every commit is already fsynced and the
    /// flush is a cheap no-op; see docs/storage.md.
    wal_checkpoint_bytes: u64 = 64 * 1024 * 1024,
    wal_checkpoint_interval_seconds: u32 = 60,
    evidence_prune_interval_seconds: u32 = 3600,
    evidence_prune_batch: usize = 256,
    /// A batch is written early when this many users and torrents, clients or
    /// addresses wait in it.
    /// Each takes about 700 bytes, and a second batch may be on its way to the
    /// drive.
    pending_limit: usize = 262_144,
};

/// The file for the records of some users.
const Shard = struct {
    /// Which of the files, on a split site.
    partition: u8,
    store: storage.Store,
    queues: []queue_mod.Queue,
    /// Reducer only.
    active: Batch,
    /// Belongs to the committer while `phase` is not `idle`. The reducer may
    /// read it.
    frozen: Batch,
    phase: std.atomic.Value(Phase) = .init(.idle),
    number: u64,
    /// What the last attempt to write the frozen batch would have written.
    attempted: ?writer.Result = null,
    /// Batches that are in the file, while the main file lacks their evidence.
    /// Only at a stop. They belong to whoever `frozen` belongs to.
    late: std.ArrayList(Late) = .empty,
    /// `writer.runningSeconds` at the start.
    ran_before: i64,
    started: i96,
    /// Not only the urgent part of what waited.
    frozen_whole: bool = false,
    /// The frozen batch is a full one that was complete until then.
    frozen_complete_until: ?i64 = null,
    /// Every announce received until this wall time is in the file.
    complete_until: std.atomic.Value(i64),
    read_failing: std.atomic.Value(bool) = .init(false),
    write_failing: std.atomic.Value(bool) = .init(false),
    /// How often in a row another writer was in the way.
    busy_attempts: u8 = 0,
    /// At a stop, when it was impossible for too long. Other files go on.
    read_gave_up: std.atomic.Value(bool) = .init(false),
    write_gave_up: std.atomic.Value(bool) = .init(false),
    /// Why, for the log.
    failure: []const u8 = "",
    full_due: i96,
    urgent_due: i96 = 0,
    /// Taken from a queue while the store could not be read.
    waiting: std.ArrayList(observation.Observation) = .empty,
    /// Announces that are out of the queues and not in the file.
    unwritten: std.atomic.Value(usize) = .init(0),
    sweep: writer.Sweep = .{},
    sweep_due: i96 = 0,

    const Late = struct { batch: Batch, number: u64 };

    const Phase = enum(u8) {
        /// `frozen` belongs to the reducer.
        idle,
        /// The committer has to write it.
        ready,
        writing,
        /// Its records are in the file, and its evidence is not in the main
        /// file yet. At a stop, the reducer may go on with the next batch.
        saved,
    };
};

/// What one reducer and one committer look after.
const Lane = struct {
    shards: []Shard,
    /// This committer also does the work that is there once.
    first: bool,
    reduced: std.atomic.Value(bool) = .init(false),
    /// Committer only: something failed in the last pass.
    failing: bool = false,
    /// Committer only: the main file could not be written until the end.
    main_gave_up: bool = false,
};

pub const Pipeline = struct {
    /// The store's own work holds the writer now and then. Each attempt waits
    /// for `database_busy_timeout_milliseconds`.
    const maximum_busy_attempts: u8 = 10;
    const commit_latency_bucket_count: usize = 32;
    const queues_per_file = 4;
    const maximum_lanes = 4;
    /// The memory for all files of a split site is larger than for one, but not
    /// as many times. Users are spread evenly over them.
    const partition_share = 32;
    /// Batches in a row that took more than half of the interval, before the log
    /// says what helps.
    const slow_batches = 12;
    /// Stops and completions wait no longer than this.
    const urgent_interval_ns: i96 = std.time.ns_per_s;
    /// An announce may enter its queue a little after the time it carries.
    const arrival_margin_seconds = 5;
    const sweep_rows = 512;
    const sweep_pause_ns: i96 = std.time.ns_per_hour;

    io: std.Io,
    allocator: std.mem.Allocator,
    store: storage.Store,
    partitions: storage.partitions.Set,
    shards: []Shard,
    queues: []queue_mod.Queue,
    options: Options,
    /// Places in each queue.
    queue_places: usize,
    pending_limit: usize,
    /// Milliseconds of the awake clock. Set before `stop_requested`.
    stop_deadline: std.atomic.Value(i64) = .init(std.math.maxInt(i64)),
    ids: observation.IdGenerator,
    fingerprint_secret: [16]u8,
    state_value: std.atomic.Value(u8) = .init(@backingInt(State.healthy)),
    stop_requested: std.atomic.Value(bool) = .init(false),
    reservation_rejected_total: std.atomic.Value(u64) = .init(0),
    queue_full_total: std.atomic.Value(u64) = .init(0),
    unpersisted_stops_total: std.atomic.Value(u64) = .init(0),
    incident_persist_failure_total: std.atomic.Value(u64) = .init(0),
    committed_total: std.atomic.Value(u64) = .init(0),
    commit_failure_total: std.atomic.Value(u64) = .init(0),
    batches_total: std.atomic.Value(u64) = .init(0),
    last_batch_size: std.atomic.Value(usize) = .init(0),
    last_commit_nanoseconds: std.atomic.Value(u64) = .init(0),
    last_commit_wall_seconds: std.atomic.Value(i64) = .init(0),
    commit_latency_buckets: [commit_latency_bucket_count]std.atomic.Value(u64) =
        @splat(.init(0)),
    /// Committed bytes not yet flushed to stable storage (reported under
    /// the legacy `wal_bytes` metric name).
    wal_bytes: std.atomic.Value(u64) = .init(0),
    checkpoint_total: std.atomic.Value(u64) = .init(0),
    checkpoint_failure_total: std.atomic.Value(u64) = .init(0),
    last_checkpoint_wall_seconds: std.atomic.Value(i64) = .init(0),
    evidence_pruned_total: std.atomic.Value(u64) = .init(0),
    evidence_prune_failure_total: std.atomic.Value(u64) = .init(0),
    history_pruned_total: std.atomic.Value(u64) = .init(0),
    last_evidence_prune_wall_seconds: std.atomic.Value(i64) = .init(0),
    rejected_total: std.atomic.Value(u64) = .init(0),
    rejections_lock: std.Io.Mutex = .init,
    rejections: Rejections = .{},
    /// Committer only.
    reported_unpersisted_stops: u64 = 0,
    incident_failing: std.atomic.Value(bool) = .init(false),
    slow_in_a_row: u32 = 0,
    /// Announces that a stop could not save.
    lost_at_stop: usize = 0,

    pub const Reservation = struct {
        pipeline: *Pipeline,
        slot: queue_mod.Queue.Reservation,
        observation_id: observation.ObservationId,
        active: bool = true,

        pub fn cancel(self: *Reservation) void {
            self.end(null);
        }

        pub fn publish(self: *Reservation, item: observation.Observation) void {
            self.end(item);
        }

        fn end(self: *Reservation, item: ?observation.Observation) void {
            if (!self.active) return;
            self.active = false;
            self.slot.publish(item);
        }
    };

    pub fn init(
        io: std.Io,
        allocator: std.mem.Allocator,
        database_path: []const u8,
        options: Options,
    ) !Pipeline {
        if (options.maximum_batch == 0 or
            options.maximum_batch > 65_536 or
            options.commit_interval_milliseconds == 0 or
            options.database_busy_timeout_milliseconds == 0 or
            options.wal_checkpoint_bytes < 1024 * 1024 or
            options.wal_checkpoint_interval_seconds == 0 or
            options.evidence_prune_interval_seconds < 60 or
            options.evidence_prune_interval_seconds > 86_400 or
            options.evidence_prune_batch == 0 or
            options.evidence_prune_batch > writer.maximum_prune_rows or
            options.pending_limit == 0)
            return error.InvalidAccountingOptions;
        // Another writer holding the slot past this bound fails the batch,
        // which degrades admission rather than stalling the commit loop.
        const busy_timeout: storage.Store.BusyTimeout = .{
            .io = io,
            .milliseconds = options.database_busy_timeout_milliseconds,
        };
        var store = try storage.ControlStore.open(allocator, database_path, false);
        errdefer store.close();
        store.busy_timeout = busy_timeout;

        var partitions = try storage.partitions.Set.open(io, allocator, &store, database_path, .{});
        errdefer partitions.close();
        const divided = partitions.files.len != 0;
        const queue_places = if (divided) @max(options.queue_capacity / 4, 64) else options.queue_capacity;

        const shards = try allocator.alloc(Shard, @max(partitions.files.len, 1));
        errdefer allocator.free(shards);
        const queues = try allocator.alloc(queue_mod.Queue, if (divided) shards.len else queues_per_file);
        errdefer allocator.free(queues);
        var queue_count: usize = 0;
        errdefer for (queues[0..queue_count]) |*queue| queue.deinit(allocator);
        for (queues) |*queue| {
            queue.* = try .init(allocator, queue_places);
            queue_count += 1;
        }
        const wall = std.Io.Clock.real.now(io).toSeconds();
        const now = std.Io.Clock.awake.now(io).nanoseconds;
        var opened: usize = 0;
        errdefer for (shards[0..opened]) |*shard| shard.store.close();
        const per_shard = queues.len / shards.len;
        for (shards, 0..) |*shard, index| {
            // Two handles of one file share it. Each has its own bound for waiting.
            var records = if (divided)
                partitions.files[index].another()
            else
                store.another();
            errdefer records.close();
            records.busy_timeout = busy_timeout;
            var tx = try records.read();
            defer tx.deinit();
            shard.* = .{
                .partition = @intCast(index),
                .store = records,
                .queues = queues[index * per_shard ..][0..per_shard],
                .active = .{ .allocator = allocator },
                .frozen = .{ .allocator = allocator },
                .number = try writer.lastBatch(&tx),
                .ran_before = try writer.runningSeconds(&tx),
                .started = now,
                .complete_until = .init(wall),
                // Many files take turns.
                .full_due = now + @divTrunc(intervalNanoseconds(options) * @as(i96, @intCast(index + 1)), @as(i96, @intCast(shards.len))),
            };
            opened += 1;
        }
        var fingerprint_secret: [16]u8 = undefined;
        if (options.history_key_file) |path|
            fingerprint_secret = history_key.loadOrCreate(io, allocator, path) catch |err| {
                log.err("Cannot use the accounting history key {s}: {s}. If the file was lost or damaged, restore it from a backup.", .{ path, @errorName(err) });
                return err;
            }
        else
            try io.randomSecure(&fingerprint_secret);
        return .{
            .io = io,
            .allocator = allocator,
            .store = store,
            .partitions = partitions,
            .shards = shards,
            .queues = queues,
            .options = options,
            .queue_places = queue_places,
            .pending_limit = if (divided) @max(options.pending_limit / partition_share, 1) else options.pending_limit,
            .ids = try observation.IdGenerator.init(io),
            .fingerprint_secret = fingerprint_secret,
        };
    }

    pub fn deinit(self: *Pipeline) void {
        for (self.shards) |*shard| {
            shard.active.deinit();
            shard.frozen.deinit();
            for (shard.late.items) |*late| late.batch.deinit();
            shard.late.deinit(self.allocator);
            shard.waiting.deinit(self.allocator);
            shard.store.close();
        }
        for (self.queues) |*queue| queue.deinit(self.allocator);
        self.allocator.free(self.queues);
        self.allocator.free(self.shards);
        self.partitions.close();
        self.store.close();
        self.* = undefined;
    }

    fn intervalNanoseconds(options: Options) i96 {
        return @as(i96, options.commit_interval_milliseconds) * std.time.ns_per_ms;
    }

    pub fn state(self: *const Pipeline) State {
        return @fromBackingInt(@intCast(self.state_value.load(.acquire)));
    }

    pub fn isHealthy(self: *const Pipeline) bool {
        return self.state() == .healthy;
    }

    pub fn queueCapacity(self: *const Pipeline) usize {
        return self.queues.len * self.queue_places;
    }

    /// Every announce received until this wall time is in the store. Decisions
    /// that depend on time, such as an expired deadline, use it as the present,
    /// so they never overtake the announces.
    pub fn completeUntil(self: *const Pipeline) i64 {
        var earliest: i64 = std.math.maxInt(i64);
        for (self.shards) |*shard| earliest = @min(earliest, shard.complete_until.load(.acquire));
        return earliest;
    }

    fn queueFor(self: *Pipeline, principal_id: u64) *queue_mod.Queue {
        const shard = &self.shards[@intCast(principal_id % self.shards.len)];
        return &shard.queues[@intCast(principal_id / self.shards.len % shard.queues.len)];
    }

    /// Takes a place for an announce of this user, before the swarm changes.
    /// Null when the announce must be refused.
    pub fn reserve(self: *Pipeline, principal_id: u64) !?Reservation {
        return self.reserveInternal(principal_id, false);
    }

    /// Cleanup observations may still enter the bounded queue while
    /// the durable writer is degraded. This lets stopped announces remove
    /// live peer state immediately without needlessly losing the durable
    /// session transition. A full queue remains a hard bound.
    pub fn reserveCleanup(self: *Pipeline, principal_id: u64) !?Reservation {
        return self.reserveInternal(principal_id, true);
    }

    fn reserveInternal(self: *Pipeline, principal_id: u64, cleanup: bool) !?Reservation {
        const current_state = self.state();
        if (current_state != .healthy and !(cleanup and current_state == .degraded)) {
            _ = self.reservation_rejected_total.fetchAdd(1, .monotonic);
            return null;
        }
        const id = try self.ids.next();
        const slot = self.queueFor(principal_id).reserve() orelse {
            _ = self.queue_full_total.fetchAdd(1, .monotonic);
            _ = self.reservation_rejected_total.fetchAdd(1, .monotonic);
            return null;
        };
        return .{
            .pipeline = self,
            .slot = slot,
            .observation_id = id,
        };
    }

    pub fn requestStop(self: *Pipeline) void {
        self.requestStopWithin(self.options.stop_patience_milliseconds);
    }

    /// Without trouble it takes no longer than the writing. Otherwise it goes on
    /// trying for `milliseconds`: what is not saved by then is lost.
    pub fn requestStopWithin(self: *Pipeline, milliseconds: u32) void {
        self.stop_deadline.store(std.Io.Clock.awake.now(self.io).toMilliseconds() + milliseconds, .release);
        self.stop_requested.store(true, .release);
        self.state_value.store(@backingInt(State.draining), .release);
    }

    /// Announces that are not in the store yet, and places taken for more.
    pub fn pendingApprox(self: *const Pipeline) usize {
        var total: usize = 0;
        for (self.shards) |*shard| total += shard.unwritten.load(.acquire);
        for (self.queues) |*queue| total += queue.countApprox();
        return total;
    }

    /// Returns the upper-bound nanoseconds of the requested batch-commit
    /// latency percentile. Buckets are powers of two microseconds and are
    /// updated only by the accounting writer.
    pub fn commitLatencyPercentileNanoseconds(
        self: *const Pipeline,
        percentile: u8,
    ) u64 {
        if (percentile == 0 or percentile > 100) return 0;
        var total: u64 = 0;
        for (self.commit_latency_buckets) |bucket|
            total +|= bucket.load(.monotonic);
        if (total == 0) return 0;
        const target = @max(
            @as(u64, 1),
            (total *| percentile + 99) / 100,
        );
        var seen: u64 = 0;
        var upper_microseconds: u64 = 1;
        for (self.commit_latency_buckets, 0..) |bucket, index| {
            seen +|= bucket.load(.monotonic);
            if (seen >= target)
                return upper_microseconds * std.time.ns_per_us;
            if (index + 1 < commit_latency_bucket_count)
                upper_microseconds *|= 2;
        }
        return upper_microseconds * std.time.ns_per_us;
    }

    /// Runs until `requestStop`, or until the caller cancels it.
    pub fn run(self: *Pipeline) std.Io.Cancelable!void {
        var lanes: [maximum_lanes]Lane = undefined;
        var threads: std.Io.Group = .init;
        defer threads.cancel(self.io);
        const wanted = if (self.shards.len == 1) 1 else std.math.clamp((std.Thread.getCpuCount() catch 2) / 2, 1, maximum_lanes);
        const each = self.shards.len / wanted;
        // The first lane, in this thread, takes what no other could be started
        // for.
        var rest = self.shards;
        for (lanes[1..wanted]) |*lane| {
            lane.* = .{ .shards = rest[rest.len - each ..], .first = false };
            threads.concurrent(self.io, laneTask, .{ self, lane }) catch break;
            rest = rest[0 .. rest.len - each];
        }
        lanes[0] = .{ .shards = rest, .first = true };
        try self.runLane(&lanes[0]);
        try threads.await(self.io);
        self.finish();
    }

    fn laneTask(self: *Pipeline, lane: *Lane) std.Io.Cancelable!void {
        try self.runLane(lane);
    }

    fn runLane(self: *Pipeline, lane: *Lane) std.Io.Cancelable!void {
        var committer: std.Io.Group = .init;
        defer committer.cancel(self.io);
        const separate = if (committer.concurrent(self.io, commitTask, .{ self, lane })) true else |_| false;
        while (true) {
            const stopping = self.stop_requested.load(.acquire);
            var busy = false;
            var failing = false;
            var done = true;
            for (lane.shards) |*shard| {
                if (shard.read_gave_up.load(.acquire) or shard.write_gave_up.load(.acquire)) continue;
                if (self.reduce(shard, stopping)) |worked| {
                    busy = busy or worked;
                    self.recover(&shard.read_failing);
                } else |err| {
                    failing = true;
                    self.fail(&shard.read_failing, err);
                    if (stopping and self.isTooLate()) {
                        shard.failure = reasonOf(err);
                        shard.read_gave_up.store(true, .release);
                        continue;
                    }
                }
                const written = switch (shard.phase.load(.acquire)) {
                    .idle, .saved => true,
                    .ready, .writing => false,
                };
                done = done and written and shard.active.isEmpty() and shard.waiting.items.len == 0 and queuedIn(shard) == 0;
            }
            if (!separate) _ = self.commitPass(lane, stopping);
            if (stopping and done) break;
            if (!busy) try self.pause(stopping and (failing or (!separate and lane.failing)));
        }
        lane.reduced.store(true, .release);
        if (separate) try committer.await(self.io) else try self.commitTask(lane);
    }

    fn pause(self: *Pipeline, long: bool) std.Io.Cancelable!void {
        try self.io.sleep(.fromMilliseconds(if (long) 100 else 2), .awake);
    }

    /// Whether a stop has waited long enough for a file that cannot be used.
    fn isTooLate(self: *Pipeline) bool {
        return std.Io.Clock.awake.now(self.io).toMilliseconds() >= self.stop_deadline.load(.acquire);
    }

    fn queuedIn(shard: *const Shard) usize {
        var total: usize = 0;
        for (shard.queues) |*queue| total += queue.countApprox();
        return total;
    }

    /// One round for one file: takes announces, applies them, and hands the
    /// batch over when it is time. False when there was nothing to take.
    fn reduce(self: *Pipeline, shard: *Shard, stopping: bool) !bool {
        // Before the snapshot is taken: a commit that ended before is in it.
        const phase = shard.phase.load(.acquire);
        if (phase == .idle) shard.frozen.deinit();
        const written = phase == .idle or phase == .saved;
        const crowded = shard.active.size() >= self.pending_limit;

        // Whatever arrived until now is either in a queue or already here.
        const wall = std.Io.Clock.real.now(self.io).toSeconds() - arrival_margin_seconds;
        var received_until: ?i64 = wall;
        const kept = shard.waiting.items.len;
        // While the store cannot be read, they wait in the queues. Those become
        // full, and announces are refused.
        if (crowded or kept != 0) {
            received_until = null;
        } else for (shard.queues) |*queue| {
            const share = self.options.maximum_batch / shard.queues.len + 1;
            try shard.waiting.ensureUnusedCapacity(self.allocator, share);
            var taken: usize = 0;
            while (taken < share) : (taken += 1) {
                const item = queue.pop() orelse break;
                shard.waiting.appendAssumeCapacity(item);
            } else received_until = @min(
                received_until.?,
                shard.waiting.getLast().observed_wall_seconds - arrival_margin_seconds,
            );
        }
        const taken = shard.waiting.items.len - kept;
        if (taken != 0) _ = shard.unwritten.fetchAdd(taken, .acq_rel);

        if (shard.waiting.items.len != 0) {
            const items = shard.waiting.items;
            // Workers can overtake each other on the way here.
            std.mem.sortUnstable(observation.Observation, items, {}, observationLessThan);
            var records = try shard.store.read();
            defer records.deinit();
            var separate: ?storage.Tx = if (self.shards.len > 1) try self.store.read() else null;
            defer if (separate) |*main| main.deinit();
            const source: batch_mod.Source = .{
                .earlier = if (written) null else &shard.frozen,
                .records = &records,
                .main = if (separate) |*main| main else &records,
            };
            const policy = try batch_mod.Policy.load(source.main);
            const options: reducer.Options = .{
                .announce_interval_seconds = self.options.announce_interval_seconds,
                .seed_grace_seconds = self.options.seed_grace_seconds,
            };
            var rejected: writer.Rejections = .{};
            defer self.addRejections(rejected);
            var applied: usize = 0;
            defer {
                const rest = items.len - applied;
                std.mem.copyForwards(observation.Observation, items[0..rest], items[applied..]);
                shard.waiting.shrinkRetainingCapacity(rest);
                _ = shard.unwritten.fetchSub(rejected.count, .acq_rel);
            }
            for (items) |item| {
                _ = try writer.reduce(&shard.active, source, policy, options, item, &rejected);
                applied += 1;
                if (applied % 256 == 0) records.releaseRows();
            }
        }

        if (written) try self.handOver(shard, stopping, received_until);
        return taken != 0;
    }

    /// Gives the committer the batch if it is due, or only its urgent part.
    fn handOver(self: *Pipeline, shard: *Shard, stopping: bool, received_until: ?i64) !void {
        const now = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (shard.active.isEmpty()) {
            shard.full_due = now + intervalNanoseconds(self.options);
            if (shard.waiting.items.len == 0) advance(shard, received_until);
            return;
        }
        const full = stopping or now >= shard.full_due or shard.active.size() >= self.pending_limit;
        if (!full and (shard.active.urgent.items.len == 0 or now < shard.urgent_due)) return;
        if (!try self.takeBack(shard, stopping)) return;
        if (full) {
            shard.frozen = shard.active;
            shard.active = .{ .allocator = self.allocator };
            shard.frozen_whole = true;
            shard.frozen_complete_until = received_until;
            shard.full_due = now + intervalNanoseconds(self.options);
            shard.urgent_due = now + urgent_interval_ns;
        } else {
            shard.frozen = try shard.active.takeUrgent();
            shard.frozen_whole = false;
            shard.frozen_complete_until = null;
            shard.urgent_due = now + urgent_interval_ns;
        }
        shard.number += 1;
        shard.phase.store(.ready, .release);
    }

    /// Makes `frozen` free for the next batch. False while it is needed.
    fn takeBack(self: *Pipeline, shard: *Shard, stopping: bool) !bool {
        if (shard.phase.load(.acquire) == .idle) {
            shard.frozen.deinit();
            return true;
        }
        // While the tracker runs, evidence waits for the main file, and announces
        // wait for the evidence. At a stop, credit goes first.
        if (!stopping) return false;
        try shard.late.ensureUnusedCapacity(self.allocator, 1);
        if (shard.phase.cmpxchgStrong(.saved, .idle, .acq_rel, .acquire) != null) return false;
        if (writer.hasEvidence(self.targetOf(shard), &shard.frozen))
            shard.late.appendAssumeCapacity(.{ .batch = shard.frozen, .number = shard.number })
        else
            shard.frozen.deinit();
        shard.frozen = .{ .allocator = self.allocator };
        return true;
    }

    /// Also goes back, when the clock was set back.
    fn advance(shard: *Shard, until: ?i64) void {
        if (until) |time| shard.complete_until.store(time, .release);
    }

    fn commitTask(self: *Pipeline, lane: *Lane) std.Io.Cancelable!void {
        while (true) {
            // First, so that nothing is handed over after the last look.
            const reduced = lane.reduced.load(.acquire);
            const stopping = self.stop_requested.load(.acquire);
            const worked = self.commitPass(lane, stopping);
            if (reduced and !self.hasMore(lane)) break;
            if (!worked) try self.pause(stopping and lane.failing);
        }
    }

    /// Many locked files, one after the other, must not make a stop much longer.
    fn limitWait(self: *Pipeline, store: *storage.Store) void {
        const left = self.stop_deadline.load(.acquire) - std.Io.Clock.awake.now(self.io).toMilliseconds();
        const limit = &store.busy_timeout.?.milliseconds;
        limit.* = std.math.lossyCast(u32, std.math.clamp(left, 0, limit.*));
    }

    fn hasMore(self: *Pipeline, lane: *const Lane) bool {
        for (lane.shards) |*shard| switch (shard.phase.load(.acquire)) {
            .idle => {},
            .ready, .writing => if (!shard.write_gave_up.load(.acquire)) return true,
            .saved => if (!lane.main_gave_up) return true,
        };
        return lane.first and !lane.main_gave_up and
            self.unpersisted_stops_total.load(.acquire) > self.reported_unpersisted_stops;
    }

    /// Writes what is ready, then looks after the store. False when there was
    /// nothing to write, or it failed.
    fn commitPass(self: *Pipeline, lane: *Lane, stopping: bool) bool {
        var worked = false;
        lane.failing = false;
        // The accounts of all files before any evidence.
        for (lane.shards) |*shard| {
            if (shard.write_gave_up.load(.acquire) or shard.phase.load(.acquire) != .ready) continue;
            shard.phase.store(.writing, .monotonic);
            if (stopping) self.limitWait(&shard.store);
            if (self.commit(shard)) {
                worked = true;
            } else |err| {
                shard.phase.store(.ready, .release);
                self.failWrite(lane, shard, err, stopping);
                if (stopping and self.isTooLate()) {
                    shard.failure = reasonOf(err);
                    shard.write_gave_up.store(true, .release);
                }
            }
        }
        if (!lane.main_gave_up) for (lane.shards) |*shard| {
            if (shard.phase.cmpxchgStrong(.saved, .writing, .acq_rel, .acquire) != null) continue;
            if (self.commitEvidence(shard)) {
                self.recover(&shard.write_failing);
                shard.phase.store(.idle, .release);
                worked = true;
            } else |err| {
                shard.phase.store(.saved, .release);
                self.failWrite(lane, shard, err, stopping);
                if (stopping and self.isTooLate()) lane.main_gave_up = true;
                // It is the same main file for the others.
                if (err == error.DatabaseBusy) break;
            }
        };
        if (lane.first) self.reportCleanupLoss(lane, stopping);
        if (!worked) self.maintain(lane, stopping);
        // A stop does it in the end, when the main file is most likely free.
        if (lane.first and !stopping) self.reportRejections(false);
        return worked;
    }

    fn failWrite(self: *Pipeline, lane: *Lane, shard: *Shard, err: anyerror, stopping: bool) void {
        lane.failing = true;
        shard.busy_attempts = if (err == error.DatabaseBusy) shard.busy_attempts +| 1 else maximum_busy_attempts;
        // The announces wait in memory meanwhile, and lose nothing.
        if (shard.busy_attempts < maximum_busy_attempts and !stopping) return;
        self.fail(&shard.write_failing, err);
        _ = self.commit_failure_total.fetchAdd(1, .monotonic);
    }

    /// For the log, in the thread that had the error.
    fn reasonOf(err: anyerror) []const u8 {
        return switch (err) {
            error.DatabaseBusy => "the database stayed locked",
            error.StorageFailure, error.Corrupted => storage.mdbx.lastErrorText(),
            error.MapFull => "the database has reached data.maximum_size_gib",
            else => @errorName(err),
        };
    }

    fn timeOf(self: *Pipeline, shard: *const Shard, wall: i64) writer.Time {
        const passed = std.Io.Clock.awake.now(self.io).nanoseconds - shard.started;
        return .{ .now = wall, .running = shard.ran_before +| @as(i64, @intCast(@max(0, @divTrunc(passed, std.time.ns_per_s)))) };
    }

    fn targetOf(self: *Pipeline, shard: *Shard) writer.Target {
        return .{ .records = &shard.store, .main = &self.store, .partition = shard.partition };
    }

    fn commit(self: *Pipeline, shard: *Shard) !void {
        const started = std.Io.Clock.awake.now(self.io).nanoseconds;
        const committed_at = std.Io.Clock.real.now(self.io).toSeconds();
        const target = self.targetOf(shard);
        const result = try writer.writeRecords(
            target,
            &shard.frozen,
            shard.number,
            self.timeOf(shard, committed_at),
            &shard.attempted,
        );
        shard.attempted = null;
        shard.busy_attempts = 0;
        const took: u64 = @intCast(@max(std.Io.Clock.awake.now(self.io).nanoseconds - started, 0));
        const size = result.committed + result.rejections.count;
        _ = self.committed_total.fetchAdd(result.committed, .monotonic);
        _ = self.batches_total.fetchAdd(1, .monotonic);
        self.addRejections(result.rejections);
        self.last_batch_size.store(size, .monotonic);
        self.last_commit_nanoseconds.store(took, .monotonic);
        self.recordCommitLatency(took);
        if (self.shards.len == 1 and shard.frozen_whole) self.adviseIfSlow(took);
        self.last_commit_wall_seconds.store(committed_at, .release);
        _ = shard.unwritten.fetchSub(size, .acq_rel);
        advance(shard, shard.frozen_complete_until);
        self.maintainWal(shard, committed_at);
        if (shard.late.items.len != 0 or writer.hasEvidence(target, &shard.frozen))
            return shard.phase.store(.saved, .release);
        self.recover(&shard.write_failing);
        // From here on the reducer may free the batch.
        shard.phase.store(.idle, .release);
    }

    /// In the order of the batches, because the main file has only the number of
    /// the last one.
    fn commitEvidence(self: *Pipeline, shard: *Shard) !void {
        const target = self.targetOf(shard);
        while (shard.late.items.len != 0) {
            const late = &shard.late.items[0];
            try writer.writeMain(target, &late.batch, late.number);
            late.batch.deinit();
            _ = shard.late.orderedRemove(0);
        }
        if (writer.hasEvidence(target, &shard.frozen)) try writer.writeMain(target, &shard.frozen, shard.number);
        shard.busy_attempts = 0;
    }

    fn fail(self: *Pipeline, failing: *std.atomic.Value(bool), err: anyerror) void {
        failing.store(true, .release);
        self.enter(.degraded, reasonOf(err));
    }

    /// Healthy again once nothing fails any more.
    fn recover(self: *Pipeline, failing: *std.atomic.Value(bool)) void {
        if (!failing.swap(false, .acq_rel) or self.incident_failing.load(.acquire)) return;
        for (self.shards) |*shard|
            if (shard.read_failing.load(.acquire) or shard.write_failing.load(.acquire)) return;
        self.enter(if (self.stop_requested.load(.acquire)) .draining else .healthy, "");
    }

    /// The last thing the committer does.
    fn finish(self: *Pipeline) void {
        self.reportRejections(true);
        var announces: usize = 0;
        var evidence: usize = 0;
        var files: usize = 0;
        var reason: []const u8 = "";
        for (self.shards) |*shard| {
            for (shard.late.items) |*late| evidence += evidenceIn(&late.batch);
            if (shard.phase.load(.acquire) == .saved and writer.hasEvidence(self.targetOf(shard), &shard.frozen))
                evidence += evidenceIn(&shard.frozen);
            if (!shard.read_gave_up.load(.acquire) and !shard.write_gave_up.load(.acquire)) continue;
            files += 1;
            reason = shard.failure;
            announces += shard.unwritten.load(.acquire) + queuedIn(shard);
        }
        if (evidence != 0)
            log.warn("{d} entries about suspicious announces could not be saved before the stop, because the database file could not be written. The accounts are not affected.", .{evidence});
        if (files != 0) {
            self.lost_at_stop = announces;
            return self.enter(.failed, reason);
        }
        for (self.shards) |*shard| self.checkpoint(shard, std.Io.Clock.real.now(self.io).toSeconds());
        self.enter(.stopped, "");
    }

    fn evidenceIn(batch: *const Batch) usize {
        return batch.events.count() + batch.evidence.items.len;
    }

    /// Logs only when accounting starts failing, recovers, or gives up.
    fn enter(self: *Pipeline, next: State, reason: []const u8) void {
        const previous: State = @fromBackingInt(@intCast(
            self.state_value.swap(@backingInt(next), .acq_rel),
        ));
        if (previous == next) return;
        switch (next) {
            .degraded => if (self.stop_requested.load(.acquire)) {
                const seconds = @divTrunc(@max(0, self.stop_deadline.load(.acquire) - std.Io.Clock.awake.now(self.io).toMilliseconds()) + 999, 1000);
                log.warn("The last accounting cannot be saved yet: {s}. ZOpenTracker keeps trying for up to {d} second{s}, then it stops.", .{
                    reason, seconds, if (seconds == 1) "" else "s",
                });
            } else {
                log.warn("Announces for private torrents cannot be saved, so they are refused for now: {s}. ZOpenTracker keeps trying. Check the free disk space and the database file.", .{reason});
            },
            .failed => log.err("{d} announces for private torrents could not be saved before the stop and are not counted: {s}.", .{ self.lost_at_stop, reason }),
            .healthy, .draining => if (previous == .degraded)
                log.info("Announces for private torrents are saved again.", .{}),
            .stopped => {},
        }
    }

    /// Stops that found their queue full are counted by the workers. The
    /// administrators must hear of them.
    fn reportCleanupLoss(self: *Pipeline, lane: *Lane, stopping: bool) void {
        const total = self.unpersisted_stops_total.load(.acquire);
        if (lane.main_gave_up or total <= self.reported_unpersisted_stops) return;
        if (writer.recordStoppedCleanupLoss(
            &self.store,
            total - self.reported_unpersisted_stops,
            std.Io.Clock.real.now(self.io).toSeconds(),
        )) {
            self.reported_unpersisted_stops = total;
            self.recover(&self.incident_failing);
        } else |err| {
            _ = self.incident_persist_failure_total.fetchAdd(1, .monotonic);
            self.fail(&self.incident_failing, err);
            lane.failing = true;
            if (stopping and self.isTooLate()) {
                log.warn("{d} sessions ended without being saved, and this could not be noted in the database.", .{total - self.reported_unpersisted_stops});
                lane.main_gave_up = true;
            }
        }
    }

    /// Any user can send unusable announces, so one log line and one audit
    /// entry an hour cover all of them.
    const Rejections = struct {
        const interval: i96 = std.time.ns_per_hour;
        found: writer.Rejections = .{},
        due: i96 = std.math.minInt(i96),
        damage_due: i96 = std.math.minInt(i96),
    };

    fn addRejections(self: *Pipeline, found: writer.Rejections) void {
        const last = found.last orelse return;
        _ = self.rejected_total.fetchAdd(found.count, .monotonic);
        self.rejections_lock.lockUncancelable(self.io);
        defer self.rejections_lock.unlock(self.io);
        self.rejections.found.add(
            .{ .user_id = last.user_id, .torrent_id = last.torrent_id },
            found.count,
            last.reason,
            last.damaged,
        );
    }

    /// Committer only.
    fn reportRejections(self: *Pipeline, stopping: bool) void {
        const found = found: {
            self.rejections_lock.lockUncancelable(self.io);
            defer self.rejections_lock.unlock(self.io);
            const rejections = &self.rejections;
            const last = rejections.found.last orelse return;
            const now = std.Io.Clock.awake.now(self.io).nanoseconds;
            const due = if (last.damaged) &rejections.damage_due else &rejections.due;
            if (now < due.* and !stopping) return;
            due.* = now + Rejections.interval;
            defer rejections.found = .{};
            break :found rejections.found;
        };
        const last = found.last.?;
        if (last.damaged)
            log.err("The tracker database is damaged: {s}. {d} announces for private torrents could not be counted, one of them from user {d} for torrent {d}. Restore a backup.", .{ last.reason, found.count, last.user_id, last.torrent_id })
        else
            log.warn("{d} announces for private torrents could not be counted. The last came from user {d} for torrent {d}: {s}.", .{ found.count, last.user_id, last.torrent_id, last.reason });
        writer.recordRejections(
            &self.store,
            last,
            found.count,
            std.Io.Clock.real.now(self.io).toSeconds(),
        ) catch |err| {
            _ = self.incident_persist_failure_total.fetchAdd(1, .monotonic);
            log.warn("These announces could not be added to the audit log: {s}.", .{@errorName(err)});
        };
    }

    /// Work that can wait, one short step at a time.
    fn maintain(self: *Pipeline, lane: *Lane, stopping: bool) void {
        if (stopping) return;
        const wall_now = std.Io.Clock.real.now(self.io).toSeconds();
        const last_evidence_prune = self.last_evidence_prune_wall_seconds.load(.monotonic);
        if (!lane.first) {} else if (last_evidence_prune <= 0 or (wall_now >= last_evidence_prune and
            wall_now - last_evidence_prune >= self.options.evidence_prune_interval_seconds))
        {
            if (writer.pruneEvidence(&self.store, wall_now, self.options.evidence_prune_batch)) |pruned|
                _ = self.evidence_pruned_total.fetchAdd(pruned.total(), .monotonic)
            else |_|
                _ = self.evidence_prune_failure_total.fetchAdd(1, .monotonic);
            self.last_evidence_prune_wall_seconds.store(wall_now, .release);
        }
        for (lane.shards) |*shard| {
            const started = std.Io.Clock.awake.now(self.io).nanoseconds;
            if (started < shard.sweep_due) continue;
            const step = shard.sweep.step(
                self.targetOf(shard),
                self.timeOf(shard, wall_now),
                sweep_rows,
            ) catch {
                // Nothing was removed. Accounting itself is unaffected.
                _ = self.evidence_prune_failure_total.fetchAdd(1, .monotonic);
                shard.sweep_due = started + 10 * std.time.ns_per_s;
                continue;
            };
            _ = self.history_pruned_total.fetchAdd(step.removed, .monotonic);
            const finished = std.Io.Clock.awake.now(self.io).nanoseconds;
            // At most a twentieth of the time, until everything was looked at.
            shard.sweep_due = finished + if (step.finished) sweep_pause_ns else 20 * (finished - started);
            return;
        }
    }

    fn maintainWal(self: *Pipeline, shard: *Shard, now: i64) void {
        const bytes = self.refreshWalBytes(shard);
        const previous = self.last_checkpoint_wall_seconds.load(.acquire);
        const due_by_time = previous <= 0 or
            now -| previous >= self.options.wal_checkpoint_interval_seconds;
        if (bytes >= self.options.wal_checkpoint_bytes or due_by_time)
            self.checkpoint(shard, now);
    }

    /// Only while one file has all records, and once in each run.
    fn adviseIfSlow(self: *Pipeline, nanoseconds: u64) void {
        if (self.slow_in_a_row > slow_batches) return;
        const slow = nanoseconds > @as(u64, self.options.commit_interval_milliseconds) * std.time.ns_per_ms / 2;
        self.slow_in_a_row = if (slow) self.slow_in_a_row + 1 else 0;
        if (self.slow_in_a_row <= slow_batches) return;
        log.warn("Saving the accounts now takes more than half of the time between two saves. If this goes on, set accounting.commit_interval_milliseconds higher, or stop the tracker and run: zopentracker database split", .{});
    }

    fn recordCommitLatency(self: *Pipeline, nanoseconds: u64) void {
        var index: usize = 0;
        var upper_nanoseconds: u64 = std.time.ns_per_us;
        while (index + 1 < commit_latency_bucket_count and
            nanoseconds > upper_nanoseconds)
        {
            index += 1;
            upper_nanoseconds *|= 2;
        }
        _ = self.commit_latency_buckets[index].fetchAdd(1, .monotonic);
    }

    fn checkpoint(self: *Pipeline, shard: *Shard, now: i64) void {
        shard.store.sync() catch |err| {
            // Another writer is active. Never wait for it here (the state
            // would stay healthy meanwhile); the next commit retries.
            if (err == error.Busy) return;
            _ = self.checkpoint_failure_total.fetchAdd(1, .monotonic);
            return;
        };
        _ = self.checkpoint_total.fetchAdd(1, .monotonic);
        self.last_checkpoint_wall_seconds.store(now, .release);
        _ = self.refreshWalBytes(shard);
    }

    fn refreshWalBytes(self: *Pipeline, shard: *Shard) u64 {
        const info = shard.store.info() catch return self.wal_bytes.load(.monotonic);
        self.wal_bytes.store(info.unsynced_bytes, .monotonic);
        return info.unsynced_bytes;
    }
};

fn observationLessThan(
    _: void,
    left: observation.Observation,
    right: observation.Observation,
) bool {
    const left_epoch = std.mem.readInt(
        u64,
        left.observation_id[0..8],
        .big,
    );
    const right_epoch = std.mem.readInt(
        u64,
        right.observation_id[0..8],
        .big,
    );
    if (left_epoch != right_epoch) return left_epoch < right_epoch;
    // One client's announces stay in the order they arrived, whichever `key`
    // each of them carries.
    const peer_order = std.mem.order(u8, &left.peer_fingerprint, &right.peer_fingerprint);
    if (peer_order != .eq) return peer_order == .lt;
    if (left.session_incarnation != right.session_incarnation)
        return left.session_incarnation < right.session_incarnation;
    if (left.session_sequence != right.session_sequence)
        return left.session_sequence < right.session_sequence;
    return std.mem.order(
        u8,
        &left.observation_id,
        &right.observation_id,
    ) == .lt;
}

fn fixture(id: observation.ObservationId) observation.Observation {
    return .{
        .observation_id = id,
        .session_tag = @splat(1),
        .info_hash = @splat(2),
        .peer_fingerprint = @splat(3),
        .source_fingerprint = @splat(4),
        .session_sequence = 1,
        .session_incarnation = 1,
        .principal_id = 1,
        .credential_id = 1,
        .torrent_id = 1,
        .uploaded = 0,
        .downloaded = 0,
        .left = 1,
        .observed_monotonic_seconds = 1,
        .observed_wall_seconds = std.Io.Clock.real.now(std.testing.io).toSeconds(),
        .policy_generation = 1,
        .announce_key = 1,
        .upload_multiplier_bp = 10_000,
        .download_multiplier_bp = 10_000,
        .event = .started,
        .source_family = .v6,
        .source_scope = .global,
        .client_classification = .none,
        .flags = .{ .inserted_session = true },
    };
}

fn seedTestIdentity(store: *storage.Store, name: []const u8, with_torrent: bool) !void {
    var tx = try store.write();
    defer tx.deinit();
    _ = try storage.model.createUser(&tx, .{ .name = name, .created_at = 1 });
    if (with_torrent) _ = try storage.model.Torrents.insert(&tx, .{
        .info_hash = @splat(0),
        .size_bytes = 1,
        .access = .private,
        .created_at = 1,
        .updated_at = 1,
    });
    try tx.commit();
}

fn expectCleanupLoss(store: *storage.Store, expected: i64) !void {
    for (0..2000) |_| {
        {
            var tx = try store.read();
            defer tx.deinit();
            if (try storage.model.Incidents.get(&tx, .{storage.model.IncidentKind.stopped_cleanup_unpersisted})) |row|
                if (row.count == expected) return;
        }
        try std.testing.io.sleep(.fromMilliseconds(1), .awake);
    }
    return error.TestExpectedIncident;
}

test "a place is given back when the announce is refused, and refused when degraded" {
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const database_path = try std.fmt.allocPrint(
        std.testing.allocator,
        ".zig-cache/tmp/{s}/accounting.db",
        .{&temporary.sub_path},
    );
    defer std.testing.allocator.free(database_path);
    var initialized = try storage.ControlStore.initialize(
        std.testing.allocator,
        database_path,
        1,
    );
    initialized.close();

    var pipeline = try Pipeline.init(
        std.testing.io,
        std.testing.allocator,
        database_path,
        .{ .queue_capacity = 64 },
    );
    defer pipeline.deinit();
    try std.testing.expectEqual(State.healthy, pipeline.state());
    var reservation = (try pipeline.reserve(1)).?;
    reservation.cancel();
    try std.testing.expect(!try pipeline.reduce(&pipeline.shards[0], false));
    try std.testing.expectEqual(@as(usize, 0), pipeline.pendingApprox());

    pipeline.state_value.store(@backingInt(State.degraded), .release);
    try std.testing.expect((try pipeline.reserve(1)) == null);
    var cleanup = (try pipeline.reserveCleanup(1)).?;
    cleanup.cancel();
    try std.testing.expectEqual(
        @as(u64, 1),
        pipeline.reservation_rejected_total.load(.monotonic),
    );
}

test "a full queue refuses its own users and nobody else" {
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const database_path = try std.fmt.allocPrint(
        std.testing.allocator,
        ".zig-cache/tmp/{s}/accounting-full.db",
        .{&temporary.sub_path},
    );
    defer std.testing.allocator.free(database_path);
    var initialized = try storage.ControlStore.initialize(
        std.testing.allocator,
        database_path,
        1,
    );
    initialized.close();

    var pipeline = try Pipeline.init(
        std.testing.io,
        std.testing.allocator,
        database_path,
        .{ .queue_capacity = 64 },
    );
    defer pipeline.deinit();
    for (0..64) |_| {
        var reserved = (try pipeline.reserve(1)).?;
        var item = fixture(reserved.observation_id);
        item.flags.direct_evidence = .principal_rate_limit;
        reserved.publish(item);
    }
    try std.testing.expectEqual(@as(usize, 64), pipeline.pendingApprox());
    try std.testing.expect((try pipeline.reserve(1)) == null);
    try std.testing.expect((try pipeline.reserveCleanup(1)) == null);
    var other = (try pipeline.reserve(2)).?;
    other.cancel();
    try std.testing.expectEqual(
        @as(u64, 2),
        pipeline.queue_full_total.load(.monotonic),
    );
}

test "pipeline drains a published reservation and stops after durable commit" {
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const database_path = try std.fmt.allocPrint(
        std.testing.allocator,
        ".zig-cache/tmp/{s}/accounting-run.db",
        .{&temporary.sub_path},
    );
    defer std.testing.allocator.free(database_path);
    var initialized = try storage.ControlStore.initialize(
        std.testing.allocator,
        database_path,
        1,
    );
    initialized.close();

    var pipeline = try Pipeline.init(
        std.testing.io,
        std.testing.allocator,
        database_path,
        .{
            .queue_capacity = 64,
            .maximum_batch = 64,
            .commit_interval_milliseconds = 10,
        },
    );
    defer pipeline.deinit();
    try seedTestIdentity(&pipeline.store, "pipeline", true);

    var reserved = (try pipeline.reserve(1)).?;
    reserved.publish(fixture(reserved.observation_id));

    var tasks: std.Io.Group = .init;
    try tasks.concurrent(std.testing.io, Pipeline.run, .{&pipeline});
    const deadline = std.Io.Clock.awake.now(std.testing.io).addDuration(
        .fromSeconds(2),
    );
    while (pipeline.committed_total.load(.acquire) != 1) {
        if (std.Io.Clock.awake.now(std.testing.io).nanoseconds >=
            deadline.nanoseconds)
        {
            pipeline.requestStop();
            try tasks.await(std.testing.io);
            return error.AccountingCommitTimeout;
        }
        try std.testing.io.sleep(.fromMilliseconds(1), .awake);
    }
    pipeline.requestStop();
    try tasks.await(std.testing.io);
    try std.testing.expectEqual(State.stopped, pipeline.state());
    try std.testing.expect(
        pipeline.checkpoint_total.load(.monotonic) >= 1,
    );
    try std.testing.expect(
        pipeline.commitLatencyPercentileNanoseconds(99) >=
            std.time.ns_per_us,
    );
    try std.testing.expectEqual(
        @as(u64, 0),
        pipeline.checkpoint_failure_total.load(.monotonic),
    );
    try std.testing.expectEqual(
        @as(u64, 0),
        pipeline.wal_bytes.load(.monotonic),
    );
    var tx = try pipeline.store.read();
    defer tx.deinit();
    try std.testing.expectEqual(@as(u64, 1), try storage.model.Clients.count(&tx));
}

test "stops that were lost are reported, each once" {
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const database_path = try std.fmt.allocPrint(
        std.testing.allocator,
        ".zig-cache/tmp/{s}/accounting-incident.db",
        .{&temporary.sub_path},
    );
    defer std.testing.allocator.free(database_path);
    var initialized = try storage.ControlStore.initialize(
        std.testing.allocator,
        database_path,
        1,
    );
    initialized.close();

    var pipeline = try Pipeline.init(
        std.testing.io,
        std.testing.allocator,
        database_path,
        .{ .queue_capacity = 64 },
    );
    defer pipeline.deinit();
    pipeline.unpersisted_stops_total.store(3, .release);

    var tasks: std.Io.Group = .init;
    try tasks.concurrent(std.testing.io, Pipeline.run, .{&pipeline});
    try expectCleanupLoss(&pipeline.store, 3);

    _ = pipeline.unpersisted_stops_total.fetchAdd(2, .release);
    try expectCleanupLoss(&pipeline.store, 5);

    pipeline.requestStop();
    try tasks.await(std.testing.io);
    try std.testing.expectEqual(State.stopped, pipeline.state());
    try std.testing.expectEqual(
        @as(u64, 0),
        pipeline.incident_persist_failure_total.load(.monotonic),
    );
}

test "durable writer failure degrades admission and bounded shutdown reports drain failure" {
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const database_path = try std.fmt.allocPrint(
        std.testing.allocator,
        ".zig-cache/tmp/{s}/accounting-failure.db",
        .{&temporary.sub_path},
    );
    defer std.testing.allocator.free(database_path);
    var initialized = try storage.ControlStore.initialize(
        std.testing.allocator,
        database_path,
        1,
    );
    initialized.close();

    var pipeline = try Pipeline.init(
        std.testing.io,
        std.testing.allocator,
        database_path,
        .{
            .queue_capacity = 64,
            .maximum_batch = 64,
            .commit_interval_milliseconds = 10,
            .database_busy_timeout_milliseconds = 10,
            .stop_patience_milliseconds = 50,
        },
    );
    defer pipeline.deinit();
    try seedTestIdentity(&pipeline.store, "failure", true);
    // A held writer slot stands in for any durable write failure.
    var holder = try storage.ControlStore.open(std.testing.allocator, database_path, false);
    defer holder.close();
    var held = try holder.write();
    defer held.deinit();
    var reserved = (try pipeline.reserve(1)).?;
    reserved.publish(fixture(reserved.observation_id));

    var tasks: std.Io.Group = .init;
    try tasks.concurrent(std.testing.io, Pipeline.run, .{&pipeline});
    const deadline = std.Io.Clock.awake.now(std.testing.io).addDuration(
        .fromSeconds(2),
    );
    while (pipeline.state() != .degraded) {
        if (std.Io.Clock.awake.now(std.testing.io).nanoseconds >=
            deadline.nanoseconds)
        {
            tasks.cancel(std.testing.io);
            _ = tasks.await(std.testing.io) catch {};
            return error.AccountingDegradedTimeout;
        }
        try std.testing.io.sleep(.fromMilliseconds(1), .awake);
    }
    try std.testing.expect((try pipeline.reserve(1)) == null);
    try std.testing.expectEqual(
        @as(u64, 1),
        pipeline.reservation_rejected_total.load(.monotonic),
    );
    pipeline.requestStop();
    try tasks.await(std.testing.io);
    try std.testing.expectEqual(State.failed, pipeline.state());
}

test "a split site accounts every user in the right file, also after a restart" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const model = storage.model;
    const users = 200;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    var buffer: [64]u8 = undefined;
    const path = try std.fmt.bufPrint(&buffer, ".zig-cache/tmp/{s}/t.db", .{&temporary.sub_path});
    {
        var store = try storage.ControlStore.initialize(allocator, path, 1);
        defer store.close();
        try seedTestIdentity(&store, "u0", true);
        var tx = try store.write();
        defer tx.deinit();
        for (1..users) |i| {
            var name: [8]u8 = undefined;
            _ = try model.createUser(&tx, .{ .name = try std.fmt.bufPrint(&name, "u{d}", .{i}), .created_at = 1 });
        }
        try tx.commit();
    }
    try storage.split.run(io, allocator, path, .{});
    for (1..4) |start| {
        var pipeline = try Pipeline.init(io, allocator, path, .{ .commit_interval_milliseconds = 20 });
        defer pipeline.deinit();
        try std.testing.expectEqual(storage.partitions.count, pipeline.shards.len);
        var tasks: std.Io.Group = .init;
        try tasks.concurrent(io, Pipeline.run, .{&pipeline});
        for (1..users + 1) |user| {
            var place = (try pipeline.reserve(user)).?;
            var item = fixture(place.observation_id);
            item.principal_id = user;
            item.session_sequence = start;
            item.uploaded = 100 * user * start;
            item.event = if (start == 1) .started else .none;
            item.client_classification = .warned;
            place.publish(item);
        }
        pipeline.requestStop();
        try tasks.await(io);
        try std.testing.expectEqual(State.stopped, pipeline.state());
        try std.testing.expectEqual(0, pipeline.rejected_total.load(.monotonic));
        try std.testing.expectEqual(0, pipeline.pendingApprox());
    }
    var main = try storage.ControlStore.open(allocator, path, true);
    defer main.close();
    var set = try storage.partitions.Set.open(io, allocator, &main, path, .{ .read_only = true });
    defer set.close();
    try set.check(&main);
    var warned: i64 = 0;
    {
        var tx = try main.read();
        defer tx.deinit();
        var rows = try model.Anomalies.scan(&tx, .{}, .{});
        defer rows.deinit();
        while (try rows.next()) |row| warned += row.count;
    }
    try std.testing.expectEqual(3 * users, warned);
    for (1..users + 1) |user| {
        const id: i64 = @intCast(user);
        var tx = try set.files[storage.partitions.numberOf(id)].read();
        defer tx.deinit();
        try std.testing.expectEqual(200 * id, (try model.UserTotalsTable.get(&tx, .{id})).?.raw_uploaded);
    }
}

test "what an urgent write leaves behind is written at a clean stop" {
    const io = std.testing.io;
    const model = storage.model;
    var database = try storage.TestStore.init(std.testing.allocator);
    defer database.deinit(std.testing.allocator);
    try seedTestIdentity(&database.store, "Alice", true);
    var pipeline = try Pipeline.init(io, std.testing.allocator, database.path, .{ .queue_capacity = 64 });
    defer pipeline.deinit();
    const shard = &pipeline.shards[0];
    // Every pair is urgent.
    for ([_]@FieldType(observation.Observation, "event"){ .started, .stopped }, 1..) |event, sequence| {
        var place = (try pipeline.reserve(1)).?;
        var item = fixture(place.observation_id);
        item.event = event;
        item.session_sequence = sequence;
        item.flags = .{ .inserted_session = event == .started, .removed_session = event == .stopped };
        item.client_classification = .warned;
        place.publish(item);
    }
    shard.full_due = std.math.maxInt(i64);
    _ = try pipeline.reduce(shard, false);
    try std.testing.expectEqual(1, shard.frozen.pairs.count());
    try std.testing.expectEqual(0, shard.active.pairs.count());

    var tasks: std.Io.Group = .init;
    try tasks.concurrent(io, Pipeline.run, .{&pipeline});
    pipeline.requestStop();
    try tasks.await(io);
    var tx = try database.store.read();
    defer tx.deinit();
    try std.testing.expectEqual(1, try model.SourceAddresses.count(&tx));
    try std.testing.expectEqual(1, try model.Anomalies.count(&tx));
}

test "the advice to split comes only after many slow saves of everything" {
    var database = try storage.TestStore.init(std.testing.allocator);
    defer database.deinit(std.testing.allocator);
    var pipeline = try Pipeline.init(std.testing.io, std.testing.allocator, database.path, .{ .commit_interval_milliseconds = 1000 });
    defer pipeline.deinit();
    const slow = 501 * std.time.ns_per_ms;
    for (0..Pipeline.slow_batches) |_| pipeline.adviseIfSlow(slow);
    pipeline.adviseIfSlow(499 * std.time.ns_per_ms);
    try std.testing.expectEqual(0, pipeline.slow_in_a_row);
    for (0..Pipeline.slow_batches + 1) |_| pipeline.adviseIfSlow(slow);
    try std.testing.expect(pipeline.slow_in_a_row > Pipeline.slow_batches);
    // It was said, and is not said again.
    pipeline.adviseIfSlow(0);
    try std.testing.expect(pipeline.slow_in_a_row > Pipeline.slow_batches);
}

test "a stop notes rejected announces after a wait for the main file" {
    const io = std.testing.io;
    var site: StopSite = undefined;
    try site.init();
    defer site.directory.cleanup();
    var pipeline = try site.pipelineWith(30_000);
    defer pipeline.deinit();
    var place = (try pipeline.reserve(1)).?;
    var item = fixture(place.observation_id);
    item.torrent_id = 999;
    place.publish(item);
    try StopSite.publish(&pipeline, 2, 1);
    var tasks: std.Io.Group = .init;
    defer tasks.cancel(io);
    {
        var held = try pipeline.store.write();
        defer held.deinit();
        pipeline.requestStop();
        try tasks.concurrent(io, Pipeline.run, .{&pipeline});
        while (pipeline.commit_failure_total.load(.acquire) < 3 and pipeline.state() != .failed) try io.sleep(.fromMilliseconds(5), .awake);
    }
    try tasks.await(io);
    var tx = try pipeline.store.read();
    defer tx.deinit();
    try std.testing.expectEqual(1, try storage.model.Audit.count(&tx));
}

/// A split site with a user for every file, for tests of its stop.
const StopSite = struct {
    directory: std.testing.TmpDir,
    path_buffer: [64]u8 = undefined,
    path: []const u8 = "",

    const io = std.testing.io;
    const users = storage.partitions.count;

    fn init(self: *StopSite) !void {
        self.* = .{ .directory = std.testing.tmpDir(.{}) };
        self.path = try std.fmt.bufPrint(&self.path_buffer, ".zig-cache/tmp/{s}/t.db", .{&self.directory.sub_path});
        {
            var store = try storage.ControlStore.initialize(std.testing.allocator, self.path, 1);
            defer store.close();
            try seedTestIdentity(&store, "u0", true);
            var tx = try store.write();
            defer tx.deinit();
            for (1..users) |i| {
                var name: [8]u8 = undefined;
                _ = try storage.model.createUser(&tx, .{ .name = try std.fmt.bufPrint(&name, "u{d}", .{i}), .created_at = 1 });
            }
            try tx.commit();
        }
        try storage.split.run(io, std.testing.allocator, self.path, .{});
    }

    fn pipelineWith(self: *StopSite, patience: u32) !Pipeline {
        return .init(io, std.testing.allocator, self.path, .{
            .database_busy_timeout_milliseconds = 10,
            .stop_patience_milliseconds = patience,
            // Every announce is a full batch.
            .pending_limit = 1,
        });
    }

    /// Each has an entry for the main file.
    fn publish(to: *Pipeline, user: u64, client: u8) !void {
        var place = (try to.reserveCleanup(user)).?;
        var item = fixture(place.observation_id);
        item.principal_id = user;
        item.session_tag = @splat(client);
        item.peer_fingerprint = @splat(client);
        item.client_classification = .warned;
        place.publish(item);
    }

    fn clientsIn(file: *storage.Store) !u64 {
        var tx = try file.read();
        defer tx.deinit();
        return storage.model.Clients.count(&tx);
    }

    fn warnings(pipeline: *Pipeline) !i64 {
        var tx = try pipeline.store.read();
        defer tx.deinit();
        var total: i64 = 0;
        var rows = try storage.model.Anomalies.scan(&tx, .{}, .{});
        defer rows.deinit();
        while (try rows.next()) |row| total += row.count;
        return total;
    }
};

test "at a stop, a file that cannot be written does not cost the others anything" {
    const io = std.testing.io;
    var site: StopSite = undefined;
    try site.init();
    defer site.directory.cleanup();
    var pipeline = try site.pipelineWith(300);
    defer pipeline.deinit();
    // Another thread is still busy with file 40 when file 5 is given up.
    const slow = &pipeline.shards[40];
    slow.store.busy_timeout.?.milliseconds = 60_000;
    var tasks: std.Io.Group = .init;
    defer tasks.cancel(io);
    {
        var held = try pipeline.partitions.files[5].write();
        defer held.deinit();
        {
            var busy = try pipeline.partitions.files[40].write();
            defer busy.deinit();
            for (1..StopSite.users + 1) |user| {
                if (user != 5) try StopSite.publish(&pipeline, user, 1);
            }
            try tasks.concurrent(io, Pipeline.run, .{&pipeline});
            while (slow.phase.load(.acquire) != .writing) try io.sleep(.fromMilliseconds(1), .awake);
            // Waits behind the batch that is being written.
            try StopSite.publish(&pipeline, 40, 2);
            try StopSite.publish(&pipeline, 5, 1);
            pipeline.requestStop();
            // With fewer than four processors, one thread does all, and does not give
            // up before file 40 is free.
            for (0..2000) |_| {
                if (pipeline.shards[5].write_gave_up.load(.acquire)) break;
                try io.sleep(.fromMilliseconds(1), .awake);
            }
        }
        try tasks.await(io);
    }
    try std.testing.expectEqual(State.failed, pipeline.state());
    try std.testing.expectEqual(1, pipeline.lost_at_stop);
    for (pipeline.partitions.files, 0..) |*file, number|
        try std.testing.expectEqual(@as(u64, switch (number) {
            5 => 0,
            40 => 2,
            else => 1,
        }), try StopSite.clientsIn(file));
}

test "at a stop, many locked files do not add up" {
    const io = std.testing.io;
    var site: StopSite = undefined;
    try site.init();
    defer site.directory.cleanup();
    var pipeline = try site.pipelineWith(300);
    defer pipeline.deinit();
    for (pipeline.shards) |*shard| shard.store.busy_timeout.?.milliseconds = 5_000;
    var held: [64]storage.Tx = undefined;
    var count: usize = 0;
    defer for (held[0..count]) |*tx| tx.deinit();
    for (pipeline.partitions.files, &held) |*file, *tx| {
        tx.* = try file.write();
        count += 1;
    }
    for (1..StopSite.users + 1) |user| try StopSite.publish(&pipeline, user, 1);
    pipeline.requestStop();
    const started = std.Io.Clock.awake.now(io).toMilliseconds();
    var tasks: std.Io.Group = .init;
    defer tasks.cancel(io);
    try tasks.concurrent(io, Pipeline.run, .{&pipeline});
    try tasks.await(io);
    try std.testing.expectEqual(State.failed, pipeline.state());
    try std.testing.expectEqual(StopSite.users, pipeline.lost_at_stop);
    // One wait after the other takes more than a minute.
    try std.testing.expect(std.Io.Clock.awake.now(io).toMilliseconds() - started < 20_000);
}

test "at a stop, a main file that cannot be written costs evidence and no credit" {
    const io = std.testing.io;
    var site: StopSite = undefined;
    try site.init();
    defer site.directory.cleanup();
    for ([_]bool{ false, true }) |freed| {
        var pipeline = try site.pipelineWith(if (freed) 30_000 else 300);
        defer pipeline.deinit();
        const before = try StopSite.warnings(&pipeline);
        const client: u8 = if (freed) 3 else 1;
        var tasks: std.Io.Group = .init;
        defer tasks.cancel(io);
        {
            var held = try pipeline.store.write();
            defer held.deinit();
            try tasks.concurrent(io, Pipeline.run, .{&pipeline});
            // The second batch of each file comes while the evidence of the first
            // waits. All accounts are safe while the main file is still locked.
            for (1..3) |round| {
                for (1..StopSite.users + 1) |user|
                    try StopSite.publish(&pipeline, user, client + @as(u8, @intCast(round - 1)));
                if (round == 2) pipeline.requestStop();
                for (0..10_000) |_| {
                    if (pipeline.committed_total.load(.acquire) == round * StopSite.users) break;
                    try io.sleep(.fromMilliseconds(1), .awake);
                } else return error.TestTimeout;
            }
            if (!freed) try tasks.await(io);
        }
        try tasks.await(io);
        try std.testing.expectEqual(State.stopped, pipeline.state());
        try std.testing.expectEqual(0, pipeline.pendingApprox());
        for (pipeline.partitions.files) |*file|
            try std.testing.expectEqual(client + 1, try StopSite.clientsIn(file));
        try std.testing.expectEqual(if (freed) before + 2 * StopSite.users else 0, try StopSite.warnings(&pipeline));
    }
}

test "a stop waits for a database that is locked, and not without a reason" {
    const io = std.testing.io;
    var database = try storage.TestStore.init(std.testing.allocator);
    defer database.deinit(std.testing.allocator);
    try seedTestIdentity(&database.store, "patience", true);
    var pipeline = try Pipeline.init(io, std.testing.allocator, database.path, .{ .database_busy_timeout_milliseconds = 10 });
    defer pipeline.deinit();
    try StopSite.publish(&pipeline, 1, 1);
    var tasks: std.Io.Group = .init;
    defer tasks.cancel(io);
    {
        var held = try database.store.write();
        defer held.deinit();
        try tasks.concurrent(io, Pipeline.run, .{&pipeline});
        pipeline.requestStop();
        // It used to give up after ten attempts.
        while (pipeline.commit_failure_total.load(.acquire) < 15 and pipeline.state() != .failed) try io.sleep(.fromMilliseconds(5), .awake);
    }
    const freed = std.Io.Clock.awake.now(io);
    try tasks.await(io);
    try std.testing.expect(freed.untilNow(io, .awake).toMilliseconds() < 5000);
    try std.testing.expectEqual(State.stopped, pipeline.state());
    try std.testing.expectEqual(1, try StopSite.clientsIn(&database.store));
}

test "records that were left out are counted although the main file failed" {
    var site: StopSite = undefined;
    try site.init();
    defer site.directory.cleanup();
    var pipeline = try site.pipelineWith(30_000);
    defer pipeline.deinit();
    const shard = &pipeline.shards[7];
    {
        // Damaged after the announce was applied.
        try StopSite.publish(&pipeline, 7, 1);
        _ = try pipeline.reduce(shard, true);
        var tx = try pipeline.partitions.files[7].write();
        defer tx.deinit();
        const key = try storage.model.UserTotalsTable.keyFor(.{@as(i64, 7)});
        try tx.putRaw(key.bytes(), "nonsense");
        try tx.commit();
    }
    var lane: Lane = .{ .shards = pipeline.shards, .first = true };
    {
        var held = try pipeline.store.write();
        defer held.deinit();
        for (0..3) |_| _ = pipeline.commitPass(&lane, false);
        try std.testing.expectEqual(1, pipeline.rejected_total.load(.monotonic));
        try std.testing.expectEqual(0, pipeline.pendingApprox());
    }
    // As after a commit that reached the file but reported an error.
    var attempted: ?writer.Result = null;
    const target = pipeline.targetOf(shard);
    const time: writer.Time = .{ .now = 1, .running = 1 };
    try StopSite.publish(&pipeline, 7, 2);
    try std.testing.expect(pipeline.commitPass(&lane, false));
    try std.testing.expectEqual(1, try StopSite.warnings(&pipeline));
    _ = try pipeline.reduce(shard, true);
    for (0..2) |_|
        try std.testing.expectEqual(1, (try writer.writeRecords(target, &shard.frozen, shard.number, time, &attempted)).rejections.count);
}

test "an older copy of one file is refused" {
    const io = std.testing.io;
    var site: StopSite = undefined;
    try site.init();
    defer site.directory.cleanup();
    const dir = site.directory.dir;
    for (1..3) |round| {
        try dir.copyFile("t.db.p07", dir, "older", io, .{});
        var pipeline = try site.pipelineWith(1000);
        defer pipeline.deinit();
        try StopSite.publish(&pipeline, 7, @intCast(round));
        pipeline.requestStop();
        try pipeline.run();
        try std.testing.expectEqual(State.stopped, pipeline.state());
    }
    try dir.rename("older", dir, "t.db.p07", io);
    try std.testing.expectError(error.PartitionOlder, site.pipelineWith(1000));
    try std.testing.expectEqual(7, storage.partitions.problem);
}

test "announces wait in the queues while the store cannot be read" {
    var database = try storage.TestStore.init(std.testing.allocator);
    defer database.deinit(std.testing.allocator);
    try seedTestIdentity(&database.store, "Alice", true);
    var pipeline = try Pipeline.init(std.testing.io, std.testing.allocator, database.path, .{ .queue_capacity = 256, .maximum_batch = 16 });
    defer pipeline.deinit();
    const Policy = storage.model.AnomalyPolicies;
    const policy = policy: {
        var tx = try pipeline.store.write();
        defer tx.deinit();
        const row = (try Policy.get(&tx, .{@as(i64, 1)})).?;
        try Policy.deleteRow(&tx, row);
        try tx.commit();
        break :policy row;
    };
    for (0..200) |i| {
        var place = (try pipeline.reserve(1)).?;
        var item = fixture(place.observation_id);
        item.session_sequence = i + 1;
        place.publish(item);
    }
    const shard = &pipeline.shards[0];
    for (0..50) |_| try std.testing.expectError(error.AnomalyPolicyNotFound, pipeline.reduce(shard, false));
    try std.testing.expect(shard.waiting.items.len <= 16);
    try std.testing.expectEqual(200, pipeline.pendingApprox());
    {
        var tx = try pipeline.store.write();
        defer tx.deinit();
        _ = try Policy.insert(&tx, policy);
        try tx.commit();
    }
    while (pipeline.queues[0].countApprox() + pipeline.queues[1].countApprox() != 0) _ = try pipeline.reduce(shard, false);
    _ = try pipeline.reduce(shard, true);
    try std.testing.expectEqual(0, shard.waiting.items.len);
}

test "bad records at shutdown neither block nor lose the others" {
    var database = try storage.TestStore.init(std.testing.allocator);
    defer database.deinit(std.testing.allocator);
    const io = std.testing.io;
    var pipeline = try Pipeline.init(io, std.testing.allocator, database.path, .{
        .queue_capacity = 64,
        .maximum_batch = 64,
        .commit_interval_milliseconds = 10,
    });
    defer pipeline.deinit();
    try seedTestIdentity(&database.store, "rejected", true);
    for (0..4) |index| {
        var reserved = (try pipeline.reserve(1)).?;
        var item = fixture(reserved.observation_id);
        item.session_sequence = index + 1;
        item.event = .none;
        item.left = 1;
        switch (index) {
            0 => item.uploaded = 0,
            1 => item.uploaded = std.math.maxInt(u64),
            2 => item.torrent_id = 999,
            else => item.uploaded = 1000,
        }
        reserved.publish(item);
    }
    pipeline.requestStop();
    var tasks: std.Io.Group = .init;
    try tasks.concurrent(io, Pipeline.run, .{&pipeline});
    try tasks.await(io);
    try std.testing.expectEqual(State.stopped, pipeline.state());
    try std.testing.expectEqual(@as(u64, 2), pipeline.rejected_total.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), pipeline.commit_failure_total.load(.monotonic));

    var tx = try database.store.read();
    defer tx.deinit();
    const totals = (try storage.model.UserTotalsTable.get(&tx, .{@as(i64, 1)})).?;
    try std.testing.expectEqual(@as(i64, 1000), totals.raw_uploaded);
    const audit = try storage.model.Audit.collect(&tx, .{});
    try std.testing.expectEqual(@as(usize, 1), audit.len);
    try std.testing.expectEqualStrings("accounting.record_rejected", audit[0].operation);
}

test "a held writer slot keeps accounting degraded until a commit succeeds" {
    var database = try storage.TestStore.init(std.testing.allocator);
    defer database.deinit(std.testing.allocator);
    const io = std.testing.io;
    var pipeline = try Pipeline.init(io, std.testing.allocator, database.path, .{
        .queue_capacity = 64,
        .maximum_batch = 64,
        .commit_interval_milliseconds = 10,
        .database_busy_timeout_milliseconds = 10,
    });
    defer pipeline.deinit();
    try seedTestIdentity(&database.store, "held-writer", true);
    var holder = try database.store.write();
    var held = true;
    defer if (held) holder.deinit();
    var reserved = (try pipeline.reserve(1)).?;
    reserved.publish(fixture(reserved.observation_id));
    var tasks: std.Io.Group = .init;
    try tasks.concurrent(io, Pipeline.run, .{&pipeline});
    defer tasks.cancel(io);

    var waited: usize = 0;
    while (pipeline.state() != .degraded) : (waited += 1) {
        if (waited == 2000) return error.AccountingDegradedTimeout;
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    // Several retries fail; none of them may report healthy.
    waited = 0;
    while (pipeline.commit_failure_total.load(.monotonic) < 4) : (waited += 1) {
        if (waited == 5000) return error.AccountingRetryTimeout;
        try std.testing.expectEqual(State.degraded, pipeline.state());
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    try std.testing.expectEqual(State.degraded, pipeline.state());
    try std.testing.expectEqual(@as(u64, 0), pipeline.committed_total.load(.monotonic));

    holder.deinit();
    held = false;
    waited = 0;
    while (pipeline.state() != .healthy) : (waited += 1) {
        if (waited == 2000) return error.AccountingRecoveryTimeout;
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    try std.testing.expectEqual(@as(u64, 1), pipeline.committed_total.load(.monotonic));
    pipeline.requestStop();
    try tasks.await(io);
}

test "a wrong clock never makes the clean-up delete a client" {
    var database: storage.TestStore = try .init(std.testing.allocator);
    defer database.deinit(std.testing.allocator);
    try seedTestIdentity(&database.store, "clock", true);
    var pipeline: Pipeline = try .init(std.testing.io, std.testing.allocator, database.path, .{ .queue_capacity = 64 });
    defer pipeline.deinit();
    // The clock said 1970 when the client announced, and says today now.
    var slot = (try pipeline.reserve(1)).?;
    var item = fixture(slot.observation_id);
    item.observed_wall_seconds = 1;
    slot.publish(item);
    const shard = &pipeline.shards[0];
    _ = try pipeline.reduce(shard, true);
    var lane: Lane = .{ .shards = pipeline.shards, .first = true };
    try std.testing.expect(pipeline.commitPass(&lane, false));
    for (0..4) |_| {
        shard.sweep_due = 0;
        pipeline.maintain(&lane, false);
    }
    var tx = try database.store.read();
    defer tx.deinit();
    try std.testing.expectEqual(@as(u64, 1), try storage.model.Clients.count(&tx));
}

test "a short wait for the writer slot refuses no announces" {
    var database = try storage.TestStore.init(std.testing.allocator);
    defer database.deinit(std.testing.allocator);
    const io = std.testing.io;
    var pipeline = try Pipeline.init(io, std.testing.allocator, database.path, .{
        .queue_capacity = 64,
        .maximum_batch = 64,
        .commit_interval_milliseconds = 10,
        .database_busy_timeout_milliseconds = 100,
    });
    defer pipeline.deinit();
    try seedTestIdentity(&database.store, "short-wait", true);
    var holder = try database.store.write();
    var held = true;
    defer if (held) holder.deinit();
    var reserved = (try pipeline.reserve(1)).?;
    reserved.publish(fixture(reserved.observation_id));
    var tasks: std.Io.Group = .init;
    try tasks.concurrent(io, Pipeline.run, .{&pipeline});
    defer tasks.cancel(io);
    // Two attempts or more end meanwhile, of ten.
    try io.sleep(.fromMilliseconds(250), .awake);
    try std.testing.expectEqual(State.healthy, pipeline.state());
    holder.deinit();
    held = false;
    pipeline.requestStop();
    try tasks.await(io);
    try std.testing.expectEqual(@as(u64, 1), pipeline.committed_total.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), pipeline.commit_failure_total.load(.monotonic));
}

test "completions are written within a second or so, however long the interval is" {
    var database = try storage.TestStore.init(std.testing.allocator);
    defer database.deinit(std.testing.allocator);
    const io = std.testing.io;
    var pipeline = try Pipeline.init(io, std.testing.allocator, database.path, .{
        .queue_capacity = 64,
        .maximum_batch = 64,
        .commit_interval_milliseconds = 300_000,
    });
    defer pipeline.deinit();
    try seedTestIdentity(&database.store, "urgent", true);
    const wall = std.Io.Clock.real.now(io).toSeconds();
    // Two users with a usual announce, then one of them stops.
    {
        var tx = try database.store.write();
        defer tx.deinit();
        _ = try storage.model.createUser(&tx, .{ .name = "patient", .created_at = 1 });
        try tx.commit();
    }
    for ([_]u64{ 1, 2, 1 }, 1..) |user, sequence| {
        var reserved = (try pipeline.reserve(user)).?;
        var item = fixture(reserved.observation_id);
        item.principal_id = user;
        item.session_sequence = sequence;
        item.observed_wall_seconds = wall;
        item.event = if (sequence == 3) .stopped else .none;
        item.flags = .{ .removed_session = sequence == 3 };
        reserved.publish(item);
    }
    var tasks: std.Io.Group = .init;
    try tasks.concurrent(io, Pipeline.run, .{&pipeline});
    defer tasks.cancel(io);
    var waited: usize = 0;
    while (pipeline.committed_total.load(.acquire) == 0) : (waited += 1) {
        if (waited == 5000) return error.TestTimeout;
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    {
        var tx = try database.store.read();
        defer tx.deinit();
        const clients = try storage.model.Clients.collect(&tx, .{});
        try std.testing.expectEqual(@as(usize, 1), clients.len);
        try std.testing.expectEqual(storage.model.SessionState.stopped, clients[0].state());
    }
    // The other one still waits, so nothing after it counts as complete.
    try std.testing.expectEqual(@as(usize, 1), pipeline.pendingApprox());
    try std.testing.expect(pipeline.completeUntil() <= wall);
    pipeline.requestStop();
    try tasks.await(io);
    try std.testing.expectEqual(@as(usize, 0), pipeline.pendingApprox());
    var tx = try database.store.read();
    defer tx.deinit();
    try std.testing.expectEqual(@as(u64, 2), try storage.model.Clients.count(&tx));
}

test "hundreds of producers share the queues, and every client stays in order" {
    var database = try storage.TestStore.init(std.testing.allocator);
    defer database.deinit(std.testing.allocator);
    const io = std.testing.io;
    const producers = 256;
    const announces = 40;
    var pipeline = try Pipeline.init(io, std.testing.allocator, database.path, .{
        // Small, so that they fill up.
        .queue_capacity = 64,
        .maximum_batch = 256,
        .commit_interval_milliseconds = 20,
    });
    defer pipeline.deinit();
    {
        var tx = try database.store.write();
        defer tx.deinit();
        for (0..producers) |i| {
            var name: [16]u8 = undefined;
            _ = try storage.model.createUser(&tx, .{ .name = try std.fmt.bufPrint(&name, "user{d}", .{i}), .created_at = 1 });
        }
        _ = try storage.model.Torrents.insert(&tx, .{ .info_hash = @splat(0), .size_bytes = 1, .access = .private, .created_at = 1, .updated_at = 1 });
        try tx.commit();
    }
    const Producer = struct {
        fn run(p: *Pipeline, user: u64, refused: *std.atomic.Value(u64), done: *std.atomic.Value(u64)) void {
            for (0..announces) |i| {
                var slot = while (true) {
                    if (p.reserve(user) catch null) |reservation| break reservation;
                    _ = refused.fetchAdd(1, .monotonic);
                    std.Thread.yield() catch {};
                };
                // A refused announce has changed nothing; this one counts.
                var item = fixture(slot.observation_id);
                item.principal_id = user;
                item.session_sequence = i + 1;
                item.uploaded = i * 10;
                item.event = .none;
                item.observed_monotonic_seconds = 100 + i;
                item.observed_wall_seconds += @intCast(i);
                slot.publish(item);
            }
            _ = done.fetchAdd(1, .monotonic);
        }
    };
    var tasks: std.Io.Group = .init;
    try tasks.concurrent(io, Pipeline.run, .{&pipeline});
    defer tasks.cancel(io);
    var refused: std.atomic.Value(u64) = .init(0);
    var done: std.atomic.Value(u64) = .init(0);
    var threads: [producers]std.Thread = undefined;
    for (&threads, 1..) |*thread, user|
        thread.* = try .spawn(.{ .stack_size = 1024 * 1024 }, Producer.run, .{ &pipeline, user, &refused, &done });
    for (threads) |thread| thread.join();
    pipeline.requestStop();
    try tasks.await(io);
    try std.testing.expectEqual(State.stopped, pipeline.state());
    try std.testing.expectEqual(@as(u64, producers), done.load(.monotonic));
    try std.testing.expectEqual(@as(u64, producers * announces), pipeline.committed_total.load(.monotonic));
    try std.testing.expectEqual(refused.load(.monotonic), pipeline.queue_full_total.load(.monotonic));
    var tx = try database.store.read();
    defer tx.deinit();
    for (1..producers + 1) |user| {
        // Out of order, an announce would count less or open a second run.
        const totals = (try storage.model.UserTotalsTable.get(&tx, .{@as(i64, @intCast(user))})).?;
        try std.testing.expectEqual(@as(i64, (announces - 1) * 10), totals.raw_uploaded);
    }
    try std.testing.expectEqual(@as(u64, 0), try storage.model.Anomalies.count(&tx));
}
