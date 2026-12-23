const std = @import("std");
const observation = @import("observation.zig");
const history_key = @import("history_key.zig");
const queue_mod = @import("spsc_queue.zig");
const reducer = @import("reducer.zig");
const writer = @import("writer.zig");
const storage = @import("../storage/control_store.zig");
const log = @import("../logging.zig");

pub const State = enum(u8) {
    healthy,
    degraded,
    draining,
    stopped,
    failed,
};

pub const Options = struct {
    queue_capacity: usize = 4096,
    maximum_batch: usize = 4096,
    commit_interval_milliseconds: u32 = 100,
    /// Unused since the libmdbx store: writers are serialized by the
    /// environment's write lock and wait rather than fail. Kept so
    /// existing configuration files remain valid.
    database_busy_timeout_milliseconds: u32 = 100,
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
};

pub const Pipeline = struct {
    const max_drain_commit_attempts: u8 = 10;
    const commit_latency_bucket_count: usize = 32;
    io: std.Io,
    allocator: std.mem.Allocator,
    store: storage.ControlStore,
    queues: []queue_mod.Queue,
    batch_buffer: []observation.Observation,
    options: Options,
    ids: observation.IdGenerator,
    fingerprint_secret: [16]u8,
    state_value: std.atomic.Value(u8) = .init(@backingInt(State.healthy)),
    stop_requested: std.atomic.Value(bool) = .init(false),
    queue_full_total: std.atomic.Value(u64) = .init(0),
    reservation_rejected_total: std.atomic.Value(u64) = .init(0),
    unpersisted_stops_total: std.atomic.Value(u64) = .init(0),
    incident_persist_failure_total: std.atomic.Value(u64) = .init(0),
    commit_failure_total: std.atomic.Value(u64) = .init(0),
    committed_total: std.atomic.Value(u64) = .init(0),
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
    last_evidence_prune_wall_seconds: std.atomic.Value(i64) = .init(0),
    rejected_total: std.atomic.Value(u64) = .init(0),
    batch_pending: std.atomic.Value(usize) = .init(0),
    reconciliation_active: std.atomic.Value(bool) = .init(false),
    admission_inflight: std.atomic.Value(usize) = .init(0),
    reconciliation_requested: std.atomic.Value(u64) = .init(0),
    reconciliation_completed: std.atomic.Value(u64) = .init(0),
    reconciliation_rejected_total: std.atomic.Value(u64) = .init(0),

    pub const Reservation = struct {
        pipeline: *Pipeline,
        slot: queue_mod.Queue.Reservation,
        observation_id: observation.ObservationId,
        active: bool = true,

        pub fn cancel(self: *Reservation) void {
            if (!self.active) return;
            self.slot.cancel();
            self.release();
        }

        pub fn publish(
            self: *Reservation,
            item: observation.Observation,
        ) void {
            if (!self.active) return;
            self.slot.publish(item);
            self.release();
        }

        fn release(self: *Reservation) void {
            self.active = false;
            _ = self.pipeline.admission_inflight.fetchSub(1, .release);
        }
    };

    pub const ReconciliationBarrier = struct {
        pipeline: *Pipeline,
        active: bool = true,

        pub fn waitUntilDrained(
            self: *ReconciliationBarrier,
            timeout_seconds: u32,
        ) anyerror!void {
            if (!self.active) return error.InactiveReconciliationBarrier;
            if (timeout_seconds == 0)
                return error.InvalidReconciliationTimeout;
            const deadline = std.Io.Clock.awake.now(self.pipeline.io)
                .addDuration(.fromSeconds(timeout_seconds));
            while (self.pipeline.admission_inflight.load(.acquire) != 0) {
                if (std.Io.Clock.awake.now(self.pipeline.io).nanoseconds >=
                    deadline.nanoseconds)
                    return error.ReconciliationBarrierTimeout;
                try self.pipeline.io.sleep(.fromMilliseconds(1), .awake);
            }
            if (!self.pipeline.isHealthy())
                return error.AccountingUnavailable;
            const previous = self.pipeline.reconciliation_requested.fetchAdd(
                1,
                .acq_rel,
            );
            if (previous == std.math.maxInt(u64))
                return error.ReconciliationGenerationExhausted;
            const requested = previous + 1;
            while (self.pipeline.reconciliation_completed.load(.acquire) <
                requested)
            {
                if (!self.pipeline.isHealthy())
                    return error.AccountingUnavailable;
                if (std.Io.Clock.awake.now(self.pipeline.io).nanoseconds >=
                    deadline.nanoseconds)
                    return error.ReconciliationBarrierTimeout;
                try self.pipeline.io.sleep(.fromMilliseconds(1), .awake);
            }
        }

        pub fn deinit(self: *ReconciliationBarrier) void {
            if (!self.active) return;
            self.active = false;
            self.pipeline.reconciliation_active.store(false, .release);
        }
    };

    pub fn init(
        io: std.Io,
        allocator: std.mem.Allocator,
        database_path: []const u8,
        worker_count: usize,
        options: Options,
    ) !Pipeline {
        if (worker_count == 0 or worker_count > 2 * 1024 + 1) // TCP, UDP and HTTP/3
            return error.InvalidAccountingWorkerCount;
        if (options.maximum_batch == 0 or
            options.maximum_batch > writer.max_batch_observations or
            options.commit_interval_milliseconds == 0 or
            options.database_busy_timeout_milliseconds == 0 or
            options.wal_checkpoint_bytes < 1024 * 1024 or
            options.wal_checkpoint_interval_seconds == 0 or
            options.evidence_prune_interval_seconds < 60 or
            options.evidence_prune_interval_seconds > 86_400 or
            options.evidence_prune_batch == 0 or
            options.evidence_prune_batch > writer.max_batch_observations)
            return error.InvalidAccountingOptions;
        var store = try storage.ControlStore.open(
            allocator,
            database_path,
            false,
        );
        errdefer store.close();
        // Another writer holding the slot past this bound fails the batch,
        // which degrades admission rather than stalling the commit loop.
        store.busy_timeout = .{
            .io = io,
            .milliseconds = options.database_busy_timeout_milliseconds,
        };

        const queues = try allocator.alloc(queue_mod.Queue, worker_count);
        errdefer allocator.free(queues);
        var initialized: usize = 0;
        errdefer {
            for (queues[0..initialized]) |*queue| queue.deinit();
        }
        for (queues) |*queue| {
            queue.* = try queue_mod.Queue.init(
                allocator,
                options.queue_capacity,
            );
            initialized += 1;
        }
        const batch_buffer = try allocator.alloc(
            observation.Observation,
            options.maximum_batch,
        );
        errdefer allocator.free(batch_buffer);
        var fingerprint_secret: [16]u8 = undefined;
        if (options.history_key_file) |path|
            fingerprint_secret = history_key.loadOrCreate(
                io,
                allocator,
                path,
            ) catch |err| {
                log.err("Cannot use the accounting history key {s}: {s}. If the file was lost or damaged, restore it from a backup.", .{ path, @errorName(err) });
                return err;
            }
        else
            try io.randomSecure(&fingerprint_secret);
        return .{
            .io = io,
            .allocator = allocator,
            .store = store,
            .queues = queues,
            .batch_buffer = batch_buffer,
            .options = options,
            .ids = try observation.IdGenerator.init(io),
            .fingerprint_secret = fingerprint_secret,
        };
    }

    pub fn deinit(self: *Pipeline) void {
        for (self.queues) |*queue| queue.deinit();
        self.allocator.free(self.queues);
        self.allocator.free(self.batch_buffer);
        self.store.close();
        self.* = undefined;
    }

    pub fn state(self: *const Pipeline) State {
        return @fromBackingInt(@intCast(self.state_value.load(.acquire)));
    }

    pub fn isHealthy(self: *const Pipeline) bool {
        return self.state() == .healthy;
    }

    pub fn reserve(
        self: *Pipeline,
        worker_index: usize,
    ) !?Reservation {
        return self.reserveInternal(worker_index, false);
    }

    /// Cleanup observations may still enter a bounded producer queue while
    /// the durable writer is degraded. This lets stopped announces remove
    /// live peer state immediately without needlessly losing the durable
    /// session transition. A full queue remains a hard bound.
    pub fn reserveCleanup(
        self: *Pipeline,
        worker_index: usize,
    ) !?Reservation {
        return self.reserveInternal(worker_index, true);
    }

    fn reserveInternal(
        self: *Pipeline,
        worker_index: usize,
        cleanup: bool,
    ) !?Reservation {
        if (worker_index >= self.queues.len)
            return error.InvalidAccountingWorkerIndex;
        if (self.reconciliation_active.load(.acquire)) {
            _ = self.reconciliation_rejected_total.fetchAdd(1, .monotonic);
            return error.ReconciliationBarrierActive;
        }
        _ = self.admission_inflight.fetchAdd(1, .acq_rel);
        if (self.reconciliation_active.load(.acquire)) {
            _ = self.admission_inflight.fetchSub(1, .release);
            _ = self.reconciliation_rejected_total.fetchAdd(1, .monotonic);
            return error.ReconciliationBarrierActive;
        }
        errdefer _ = self.admission_inflight.fetchSub(1, .release);
        const current_state = self.state();
        const admissible = current_state == .healthy or
            (cleanup and current_state == .degraded);
        if (!admissible) {
            _ = self.reservation_rejected_total.fetchAdd(1, .monotonic);
            _ = self.admission_inflight.fetchSub(1, .release);
            return null;
        }
        const queue = &self.queues[worker_index];
        var slot = queue.reserve() orelse {
            _ = self.queue_full_total.fetchAdd(1, .monotonic);
            _ = self.reservation_rejected_total.fetchAdd(1, .monotonic);
            _ = self.admission_inflight.fetchSub(1, .release);
            return null;
        };
        const id = self.ids.next() catch |err| {
            slot.cancel();
            return err;
        };
        return .{
            .pipeline = self,
            .slot = slot,
            .observation_id = id,
        };
    }

    /// Establishes an exact private-accounting cut. New private reservations
    /// fail closed until the guard is released; public announces do not use
    /// this gate. The writer acknowledgement proves that every reservation
    /// which entered before the gate has either cancelled or committed.
    pub fn beginReconciliation(self: *Pipeline) !ReconciliationBarrier {
        if (self.reconciliation_active.cmpxchgStrong(
            false,
            true,
            .acq_rel,
            .acquire,
        ) != null)
            return error.ReconciliationAlreadyActive;
        return .{ .pipeline = self };
    }

    pub fn requestStop(self: *Pipeline) void {
        self.stop_requested.store(true, .release);
        self.state_value.store(@backingInt(State.draining), .release);
    }

    pub fn pendingApprox(self: *const Pipeline) usize {
        var total: usize = 0;
        for (self.queues) |*queue| total += queue.countApprox();
        return total + self.batch_pending.load(.acquire);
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

    pub fn run(self: *Pipeline) std.Io.Cancelable!void {
        var batch_len: usize = 0;
        var next_queue: usize = 0;
        var consecutive_commit_failures: u8 = 0;
        var reported_unpersisted_stops: u64 = 0;
        var last_evidence_prune: i64 = 0;
        var rejections: Rejections = .{};
        var last_commit = std.Io.Clock.awake.now(self.io);
        while (true) {
            while (batch_len < self.batch_buffer.len) {
                var found = false;
                for (0..self.queues.len) |_| {
                    const index = next_queue;
                    next_queue = (next_queue + 1) % self.queues.len;
                    if (self.queues[index].pop()) |item| {
                        self.batch_buffer[batch_len] = item;
                        batch_len += 1;
                        found = true;
                        break;
                    }
                }
                if (!found) break;
            }
            self.batch_pending.store(batch_len, .release);
            const stopping = self.stop_requested.load(.acquire);
            if (batch_len == 0) {
                const unpersisted_stops =
                    self.unpersisted_stops_total.load(.acquire);
                if (unpersisted_stops > reported_unpersisted_stops) {
                    writer.recordStoppedCleanupLoss(
                        &self.store,
                        unpersisted_stops - reported_unpersisted_stops,
                        std.Io.Clock.real.now(self.io).toSeconds(),
                    ) catch |err| {
                        _ = self.incident_persist_failure_total.fetchAdd(
                            1,
                            .monotonic,
                        );
                        consecutive_commit_failures +|= 1;
                        self.enter(.degraded, @errorName(err));
                        if (stopping and
                            consecutive_commit_failures >=
                                max_drain_commit_attempts)
                        {
                            self.enter(.failed, @errorName(err));
                            return;
                        }
                        try self.io.sleep(.fromMilliseconds(100), .awake);
                        continue;
                    };
                    reported_unpersisted_stops = unpersisted_stops;
                    consecutive_commit_failures = 0;
                    self.enter(if (stopping) .draining else .healthy, "");
                }
                const requested = self.reconciliation_requested.load(
                    .acquire,
                );
                self.reconciliation_completed.store(requested, .release);
            }

            const wall_now = std.Io.Clock.real.now(self.io).toSeconds();
            if (batch_len == 0 and
                (last_evidence_prune <= 0 or
                    (wall_now >= last_evidence_prune and
                        wall_now - last_evidence_prune >=
                            self.options.evidence_prune_interval_seconds)))
            {
                const pruned = writer.pruneEvidence(
                    &self.store,
                    wall_now,
                    self.options.evidence_prune_batch,
                ) catch {
                    _ = self.evidence_prune_failure_total.fetchAdd(
                        1,
                        .monotonic,
                    );
                    last_evidence_prune = wall_now;
                    self.last_evidence_prune_wall_seconds.store(
                        wall_now,
                        .release,
                    );
                    continue;
                };
                _ = self.evidence_pruned_total.fetchAdd(
                    pruned.total(),
                    .monotonic,
                );
                last_evidence_prune = wall_now;
                self.last_evidence_prune_wall_seconds.store(
                    wall_now,
                    .release,
                );
            }

            const now = std.Io.Clock.awake.now(self.io);
            const elapsed_ns = now.nanoseconds - last_commit.nanoseconds;
            const interval_ns =
                @as(i128, self.options.commit_interval_milliseconds) *
                std.time.ns_per_ms;
            if (batch_len != 0 and
                (batch_len == self.batch_buffer.len or
                    elapsed_ns >= interval_ns or stopping))
            {
                std.mem.sort(
                    observation.Observation,
                    self.batch_buffer[0..batch_len],
                    {},
                    observationLessThan,
                );
                const commit_started = std.Io.Clock.awake.now(self.io);
                const committed_at = std.Io.Clock.real.now(self.io).toSeconds();
                const applied = writer.applyBatch(
                    &self.store,
                    self.batch_buffer[0..batch_len],
                    .{
                        .announce_interval_seconds = self.options.announce_interval_seconds,
                        .seed_grace_seconds = self.options.seed_grace_seconds,
                    },
                    committed_at,
                ) catch |err| {
                    _ = self.commit_failure_total.fetchAdd(1, .monotonic);
                    consecutive_commit_failures +|= 1;
                    self.enter(.degraded, @errorName(err));
                    if (stopping and
                        consecutive_commit_failures >=
                            max_drain_commit_attempts)
                    {
                        self.enter(.failed, @errorName(err));
                        return;
                    }
                    try self.io.sleep(.fromMilliseconds(100), .awake);
                    continue;
                };
                consecutive_commit_failures = 0;
                _ = self.committed_total.fetchAdd(
                    applied.committed,
                    .monotonic,
                );
                if (applied.rejection) |last| {
                    _ = self.rejected_total.fetchAdd(applied.rejected, .monotonic);
                    if (last.damaged or rejections.last == null or !rejections.last.?.damaged)
                        rejections.last = last;
                    rejections.count += applied.rejected;
                }
                _ = self.batches_total.fetchAdd(1, .monotonic);
                self.last_batch_size.store(batch_len, .monotonic);
                const commit_finished = std.Io.Clock.awake.now(self.io);
                const duration = @max(
                    commit_finished.nanoseconds - commit_started.nanoseconds,
                    0,
                );
                self.last_commit_nanoseconds.store(
                    @intCast(@min(duration, std.math.maxInt(u64))),
                    .monotonic,
                );
                self.recordCommitLatency(
                    @intCast(@min(duration, std.math.maxInt(u64))),
                );
                self.last_commit_wall_seconds.store(
                    committed_at,
                    .release,
                );
                self.maintainWal(committed_at);
                batch_len = 0;
                self.batch_pending.store(0, .release);
                last_commit = now;
                self.enter(if (stopping) .draining else .healthy, "");
            }

            self.reportRejections(&rejections, stopping);

            if (stopping and batch_len == 0 and self.pendingApprox() == 0) {
                self.checkpoint(
                    std.Io.Clock.real.now(self.io).toSeconds(),
                );
                self.enter(.stopped, "");
                return;
            }
            try self.io.sleep(.fromMilliseconds(1), .awake);
        }
    }

    /// Logs only when accounting starts failing, recovers, or gives up.
    fn enter(self: *Pipeline, next: State, reason: []const u8) void {
        const previous: State = @fromBackingInt(@intCast(
            self.state_value.swap(@backingInt(next), .acq_rel),
        ));
        if (previous == next) return;
        switch (next) {
            .degraded => log.warn("Announces for private torrents cannot be saved, so they are refused for now: {s}. ZOpenTracker keeps trying. Check the free disk space and the database file.", .{reason}),
            .failed => log.err("The last announces for private torrents could not be saved before the stop and are not counted: {s}.", .{reason}),
            .healthy, .draining => if (previous == .degraded)
                log.info("Announces for private torrents are saved again.", .{}),
            .stopped => {},
        }
    }

    /// Any user can send unusable announces, so one log line and one audit
    /// entry an hour cover all of them.
    const Rejections = struct {
        const interval: i96 = std.time.ns_per_hour;
        last: ?writer.Rejection = null,
        count: u64 = 0,
        due: i96 = std.math.minInt(i96),
        damage_due: i96 = std.math.minInt(i96),
    };

    fn reportRejections(self: *Pipeline, rejections: *Rejections, stopping: bool) void {
        const last = rejections.last orelse return;
        const now = std.Io.Clock.awake.now(self.io).nanoseconds;
        const due = if (last.damaged) &rejections.damage_due else &rejections.due;
        if (now < due.* and !stopping) return;
        due.* = now + Rejections.interval;
        if (last.damaged)
            log.err("The tracker database is damaged: {s}. {d} announces for private torrents could not be counted, one of them from user {d} for torrent {d}. Restore a backup.", .{ last.reason, rejections.count, last.user_id, last.torrent_id })
        else
            log.warn("{d} announces for private torrents could not be counted. The last came from user {d} for torrent {d}: {s}.", .{ rejections.count, last.user_id, last.torrent_id, last.reason });
        writer.recordRejections(
            &self.store,
            last,
            rejections.count,
            std.Io.Clock.real.now(self.io).toSeconds(),
        ) catch |err| {
            _ = self.incident_persist_failure_total.fetchAdd(1, .monotonic);
            log.warn("These announces could not be added to the audit log: {s}.", .{@errorName(err)});
        };
        rejections.last = null;
        rejections.count = 0;
    }

    fn maintainWal(self: *Pipeline, now: i64) void {
        const bytes = self.refreshWalBytes();
        const previous = self.last_checkpoint_wall_seconds.load(.acquire);
        const due_by_time = previous <= 0 or
            now -| previous >= self.options.wal_checkpoint_interval_seconds;
        if (bytes >= self.options.wal_checkpoint_bytes or due_by_time)
            self.checkpoint(now);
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

    fn checkpoint(self: *Pipeline, now: i64) void {
        self.store.sync() catch |err| {
            // Another writer is active. Never wait for it here (the state
            // would stay healthy meanwhile); the next commit retries.
            if (err == error.Busy) return;
            _ = self.checkpoint_failure_total.fetchAdd(1, .monotonic);
            return;
        };
        _ = self.checkpoint_total.fetchAdd(1, .monotonic);
        self.last_checkpoint_wall_seconds.store(now, .release);
        _ = self.refreshWalBytes();
    }

    fn refreshWalBytes(self: *Pipeline) u64 {
        const info = self.store.info() catch return self.wal_bytes.load(.monotonic);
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
        .observed_wall_seconds = 1,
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

fn stoppedCleanupLoss(store: *storage.Store) !i64 {
    var tx = try store.read();
    defer tx.deinit();
    const row = (try storage.model.Incidents.get(
        &tx,
        .{storage.model.IncidentKind.stopped_cleanup_unpersisted},
    )) orelse return 0;
    return row.count;
}

test "pipeline allocates one bounded producer queue per worker" {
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

    try std.testing.expectError(error.InvalidAccountingWorkerCount, Pipeline.init(
        std.testing.io,
        std.testing.allocator,
        database_path,
        2050,
        .{ .queue_capacity = 64 },
    ));
    var pipeline = try Pipeline.init(
        std.testing.io,
        std.testing.allocator,
        database_path,
        2049,
        .{ .queue_capacity = 64 },
    );
    defer pipeline.deinit();
    try std.testing.expectEqual(@as(usize, 2049), pipeline.queues.len);
    try std.testing.expectEqual(State.healthy, pipeline.state());
    var reservation = (try pipeline.reserve(2)).?;
    try std.testing.expectEqual(@as(usize, 0), pipeline.pendingApprox());
    reservation.cancel();
    try std.testing.expectEqual(@as(usize, 0), pipeline.pendingApprox());

    pipeline.state_value.store(@backingInt(State.degraded), .release);
    try std.testing.expect((try pipeline.reserve(2)) == null);
    var cleanup = (try pipeline.reserveCleanup(2)).?;
    cleanup.cancel();
    try std.testing.expectEqual(
        @as(u64, 1),
        pipeline.reservation_rejected_total.load(.monotonic),
    );
}

test "a full producer queue rejects reservations within its exact bound" {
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
        1,
        .{ .queue_capacity = 64 },
    );
    defer pipeline.deinit();
    for (0..64) |_| {
        var reserved = (try pipeline.reserve(0)).?;
        var item = fixture(reserved.observation_id);
        item.flags.direct_evidence = .principal_rate_limit;
        reserved.publish(item);
    }
    try std.testing.expectEqual(@as(usize, 64), pipeline.pendingApprox());
    try std.testing.expect((try pipeline.reserve(0)) == null);
    try std.testing.expect((try pipeline.reserveCleanup(0)) == null);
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
        1,
        .{
            .queue_capacity = 64,
            .maximum_batch = 64,
            .commit_interval_milliseconds = 10,
        },
    );
    defer pipeline.deinit();
    try seedTestIdentity(&pipeline.store, "pipeline", true);

    var reserved = (try pipeline.reserve(0)).?;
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
    try std.testing.expectEqual(@as(u64, 1), try storage.model.Ledger.count(&tx));
}

test "reconciliation barrier fences admission and waits for a durable cut" {
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const database_path = try std.fmt.allocPrint(
        std.testing.allocator,
        ".zig-cache/tmp/{s}/accounting-barrier.db",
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
        1,
        .{
            .queue_capacity = 64,
            .maximum_batch = 64,
            .commit_interval_milliseconds = 10,
        },
    );
    defer pipeline.deinit();
    try seedTestIdentity(&pipeline.store, "barrier", true);

    var entered_before_barrier = (try pipeline.reserve(0)).?;
    var barrier = try pipeline.beginReconciliation();
    defer barrier.deinit();
    try std.testing.expectError(
        error.ReconciliationBarrierActive,
        pipeline.reserve(0),
    );
    entered_before_barrier.publish(fixture(
        entered_before_barrier.observation_id,
    ));

    var tasks: std.Io.Group = .init;
    try tasks.concurrent(std.testing.io, Pipeline.run, .{&pipeline});
    try barrier.waitUntilDrained(2);
    try std.testing.expectEqual(@as(usize, 0), pipeline.pendingApprox());
    try std.testing.expectEqual(
        @as(u64, 1),
        pipeline.committed_total.load(.acquire),
    );
    try std.testing.expectError(
        error.ReconciliationBarrierActive,
        pipeline.reserveCleanup(0),
    );
    barrier.deinit();

    var after_barrier = (try pipeline.reserve(0)).?;
    after_barrier.cancel();
    pipeline.requestStop();
    try tasks.await(std.testing.io);
    try std.testing.expectEqual(State.stopped, pipeline.state());
    try std.testing.expectEqual(
        @as(u64, 2),
        pipeline.reconciliation_rejected_total.load(.monotonic),
    );
}

test "writer persists coalesced stopped-cleanup loss evidence before a cut" {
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
        1,
        .{ .queue_capacity = 64 },
    );
    defer pipeline.deinit();
    pipeline.unpersisted_stops_total.store(3, .release);

    var tasks: std.Io.Group = .init;
    try tasks.concurrent(std.testing.io, Pipeline.run, .{&pipeline});
    var first_cut = try pipeline.beginReconciliation();
    try first_cut.waitUntilDrained(2);
    first_cut.deinit();
    try std.testing.expectEqual(@as(i64, 3), try stoppedCleanupLoss(&pipeline.store));

    _ = pipeline.unpersisted_stops_total.fetchAdd(2, .release);
    var second_cut = try pipeline.beginReconciliation();
    try second_cut.waitUntilDrained(2);
    second_cut.deinit();
    try std.testing.expectEqual(@as(i64, 5), try stoppedCleanupLoss(&pipeline.store));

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
        1,
        .{
            .queue_capacity = 64,
            .maximum_batch = 64,
            .commit_interval_milliseconds = 10,
            .database_busy_timeout_milliseconds = 10,
        },
    );
    defer pipeline.deinit();
    try seedTestIdentity(&pipeline.store, "failure", true);
    // A held writer slot stands in for any durable write failure.
    var holder = try storage.ControlStore.open(std.testing.allocator, database_path, false);
    defer holder.close();
    var held = try holder.write();
    defer held.deinit();
    var reserved = (try pipeline.reserve(0)).?;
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
    try std.testing.expect((try pipeline.reserve(0)) == null);
    try std.testing.expectEqual(
        @as(u64, 1),
        pipeline.reservation_rejected_total.load(.monotonic),
    );
    pipeline.requestStop();
    try tasks.await(std.testing.io);
    try std.testing.expectEqual(State.failed, pipeline.state());
}

test "bad records at shutdown neither block nor lose the others" {
    var database = try storage.TestStore.init(std.testing.allocator);
    defer database.deinit(std.testing.allocator);
    const io = std.testing.io;
    var pipeline = try Pipeline.init(io, std.testing.allocator, database.path, 1, .{
        .queue_capacity = 64,
        .maximum_batch = 64,
        .commit_interval_milliseconds = 10,
    });
    defer pipeline.deinit();
    try seedTestIdentity(&database.store, "rejected", true);
    for (0..4) |index| {
        var reserved = (try pipeline.reserve(0)).?;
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
    var pipeline = try Pipeline.init(io, std.testing.allocator, database.path, 1, .{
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
    var reserved = (try pipeline.reserve(0)).?;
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
