//! Writes reduced batches to the store, and clears away what no rule needs any
//! more.
const std = @import("std");
const batch_mod = @import("batch.zig");
const bonus = @import("bonus.zig");
const observation_mod = @import("observation.zig");
const reducer = @import("reducer.zig");
const storage = @import("../storage/control_store.zig");
const model = storage.model;
const Tx = storage.Tx;
const Batch = batch_mod.Batch;
const Pair = batch_mod.Pair;
const Amounts = batch_mod.Amounts;

/// What became of a batch.
pub const Result = struct {
    committed: usize = 0,
    rejections: Rejections = .{},

    fn reject(self: *Result, pair: *const Pair, err: RecordError) void {
        self.committed -= pair.observations;
        self.rejections.add(pair.key, pair.observations, @errorName(err), isDamage(err));
    }
};

/// Announces that can never be accounted. They are left out of the batch.
pub const Rejections = struct {
    count: usize = 0,
    /// The last of them, or the last that met damaged data.
    last: ?Rejection = null,

    pub fn add(self: *Rejections, key: batch_mod.PairKey, count: usize, reason: []const u8, damaged: bool) void {
        self.count += count;
        if (self.last) |kept| if (kept.damaged and !damaged) return;
        self.last = .{ .user_id = key.user_id, .torrent_id = key.torrent_id, .reason = reason, .damaged = damaged };
    }
};

pub const Rejection = struct {
    user_id: i64,
    torrent_id: i64,
    reason: []const u8,
    /// The database is damaged; the announce itself was fine.
    damaged: bool,
};

pub const maximum_prune_rows: usize = 4096;

pub const PruneResult = struct {
    anomalies: usize = 0,
    direct_events: usize = 0,

    pub fn total(self: PruneResult) usize {
        return self.anomalies + self.direct_events;
    }
};

/// Removes only expired, non-active evidence in a short bounded transaction.
/// Open and reviewing anomaly cases are retained irrespective of age.
pub fn pruneEvidence(
    store: *storage.Store,
    now: i64,
    maximum_rows: usize,
) !PruneResult {
    if (now < 0) return error.InvalidPruneTime;
    if (maximum_rows == 0 or maximum_rows > maximum_prune_rows)
        return error.InvalidPruneBatch;
    var tx = try store.write();
    defer tx.deinit();
    const policy = try model.AnomalyPolicies.get(&tx, .{@as(i64, 1)}) orelse
        return error.AnomalyPolicyNotFound;
    const retention = policy.retention_seconds;
    if (retention < 86_400 or retention > 31_536_000)
        return error.InvalidAnomalyPolicy;
    const cutoff = @max(@as(i64, 0), now - @min(now, retention));
    var result: PruneResult = .{};

    // Closed anomalies ordered by (last_seen_at, id) across both states.
    var candidates: std.ArrayList(model.Anomaly) = .empty;
    inline for (.{ model.AnomalyState.resolved, model.AnomalyState.dismissed }) |state| {
        var rows = try model.Anomalies.scanIndex(&tx, 0, .{state}, .{});
        defer rows.deinit();
        var taken: usize = 0;
        while (taken < maximum_rows) : (taken += 1) {
            const row = try rows.next() orelse break;
            if (row.last_seen_at >= cutoff) break;
            try candidates.append(tx.allocator(), row);
        }
    }
    std.mem.sortUnstable(model.Anomaly, candidates.items, {}, struct {
        fn lessThan(_: void, a: model.Anomaly, b: model.Anomaly) bool {
            if (a.last_seen_at != b.last_seen_at) return a.last_seen_at < b.last_seen_at;
            return a.id < b.id;
        }
    }.lessThan);
    for (candidates.items[0..@min(candidates.items.len, maximum_rows)]) |anomaly| {
        // ON DELETE CASCADE: the anomaly's score contribution.
        _ = try model.ScoreContributions.delete(&tx, .{anomaly.id});
        try model.Anomalies.deleteRow(&tx, anomaly);
        result.anomalies += 1;
    }

    const remaining = maximum_rows - result.anomalies;
    if (remaining != 0) {
        var expired: std.ArrayList(model.EvidenceEvent) = .empty;
        var rows = try model.EvidenceEvents.scanIndex(&tx, 0, .{}, .{});
        defer rows.deinit();
        while (expired.items.len < remaining) {
            const row = try rows.next() orelse break;
            if (row.observed_at >= cutoff) break;
            try expired.append(tx.allocator(), row);
        }
        for (expired.items) |row| try model.EvidenceEvents.deleteRow(&tx, row);
        result.direct_events = expired.items.len;
    }
    try tx.commit();
    return result;
}

pub fn recordStoppedCleanupLoss(
    store: *storage.Store,
    count: u64,
    observed_at: i64,
) !void {
    if (count == 0 or count > std.math.maxInt(i64))
        return error.InvalidIncidentCount;
    if (observed_at < 0) return error.InvalidIncidentTime;
    var tx = try store.write();
    defer tx.deinit();
    const evidence = "{\"detail\":\"accounting_queue_full\"}";
    if (try model.Incidents.get(&tx, .{model.IncidentKind.stopped_cleanup_unpersisted})) |existing| {
        var row = existing;
        row.last_seen_at = @max(row.last_seen_at, observed_at);
        row.count = std.math.add(i64, row.count, @intCast(count)) catch std.math.maxInt(i64);
        row.evidence_json = evidence;
        row.state = .open;
        row.resolved_at = null;
        row.resolution = null;
        row.resolved_by = null;
        try model.Incidents.update(&tx, row);
    } else {
        _ = try model.Incidents.insert(&tx, .{
            .kind = .stopped_cleanup_unpersisted,
            .first_seen_at = observed_at,
            .last_seen_at = observed_at,
            .count = @intCast(count),
            .evidence_json = evidence,
        });
    }
    try tx.commit();
}

/// Tells administrators that announces were not accounted. One audit entry
/// covers `count` of them.
pub fn recordRejections(store: *storage.Store, rejection: Rejection, count: u64, now: i64) !void {
    var tx = try store.write();
    defer tx.deinit();
    const detail = try std.json.Stringify.valueAlloc(tx.allocator(), .{
        .reason = rejection.reason,
        .torrent_id = rejection.torrent_id,
        .count = count,
    }, .{});
    _ = try model.Audit.insert(&tx, .{
        .occurred_at = @max(now, 0),
        .operation = "accounting.record_rejected",
        .target_type = "user",
        .target_id = rejection.user_id,
        .success = false,
        .detail_json = detail,
    });
    try tx.commit();
}

/// Where a batch goes.
pub const Target = struct {
    /// The file with the users' records.
    records: *storage.Store,
    /// The main file, which has the policies, anomalies and evidence. The same
    /// store unless the site is split.
    main: *storage.Store,
    /// Which of the files `records` is, on a split site.
    partition: u8 = 0,

    fn split(self: Target) bool {
        return self.records.shared != self.main.shared;
    }
};

/// The number of the last batch in the file.
pub const lastBatch = storage.partitions.lastBatch;

const running_key = [_]u8{ 0, 0, 't' };

/// How many seconds the tracker has run with this file, over all starts. Only
/// the monotonic clock advances it, and time in which the tracker was off does
/// not count. A crash loses what passed since the last batch.
pub fn runningSeconds(tx: *Tx) !i64 {
    const raw = try tx.getRaw(&running_key) orelse return 0;
    if (raw.len != 8) return error.CorruptRecord;
    return @max(0, std.mem.readInt(i64, raw[0..8], .little));
}

/// `now` is the wall clock. `running` counts on from `runningSeconds`.
pub const Time = struct { now: i64, running: i64 };

/// Writes a batch in one durable transaction. Its number is stored with it, so
/// a batch that did reach the file, although its commit reported an error, is
/// not applied again. An error means that the batch must be kept and tried again
/// with the same number: it is about the store, never about one record.
///
/// `attempted` is null at the first attempt and the same variable at each of
/// the next, so that the records that were left out are known in any case.
///
/// If `hasEvidence` then says so, `writeMain` must follow.
pub fn writeRecords(target: Target, batch: *const Batch, number: u64, time: Time, attempted: *?Result) !Result {
    if (time.now < 0) return error.InvalidCommitTime;
    const pairs = try batch.sorted(batch.allocator);
    defer batch.allocator.free(pairs);
    // Bad records are rare, so savepoints are used only after one was found.
    return try writeAll(target, batch, pairs, number, time, false, attempted) orelse
        try writeAll(target, batch, pairs, number, time, true, attempted) orelse unreachable;
}

/// Whether a part of the batch belongs into another file than its records.
pub fn hasEvidence(target: Target, batch: *const Batch) bool {
    return target.split() and (batch.events.count() != 0 or batch.evidence.items.len != 0);
}

/// Writes the evidence of a batch whose records are in their file. It may be
/// lost, credit never. The main file has a number for each partition too, so
/// that a batch that is tried again does not count its anomalies twice.
pub fn writeMain(target: Target, batch: *const Batch, number: u64) !void {
    var tx = try target.main.write();
    defer tx.deinit();
    const key = storage.partitions.batchKey(target.partition);
    if (try storage.partitions.readNumber(&tx, &key) >= number) return;
    var raw: [8]u8 = undefined;
    std.mem.writeInt(u64, &raw, number, .little);
    try tx.putRaw(&key, &raw);
    var records = try target.records.read();
    defer records.deinit();
    try writeEvidence(target.main, &tx, &records, batch, true);
    try tx.commit();
}

/// Null when a record failed and `isolate` is false.
fn writeAll(target: Target, batch: *const Batch, pairs: []const *Pair, number: u64, time: Time, isolate: bool, attempted: *?Result) !?Result {
    var tx = try target.records.write();
    defer tx.deinit();
    var result: Result = .{ .committed = batch.evidence.items.len };
    for (pairs) |pair| result.committed += pair.observations;
    if (try lastBatch(&tx) >= number) return attempted.* orelse result;
    var raw_number: [8]u8 = undefined;
    std.mem.writeInt(u64, &raw_number, number, .little);
    try tx.putRaw(&storage.partitions.batch_key, &raw_number);
    const running = @max(time.running, try runningSeconds(&tx));
    var raw_running: [8]u8 = undefined;
    std.mem.writeInt(i64, &raw_running, running, .little);
    try tx.putRaw(&running_key, &raw_running);

    var separate: ?Tx = if (target.split()) try target.main.read() else null;
    defer if (separate) |*open| open.deinit();
    const generation = try bonusGeneration(if (separate) |*open| open else &tx);

    var start: usize = 0;
    while (start < pairs.len) {
        const user_id = pairs[start].key.user_id;
        var end = start + 1;
        while (end < pairs.len and pairs[end].key.user_id == user_id) end += 1;
        const user_pairs = pairs[start..end];
        start = end;
        var writer: UserWriter = .{
            .store = target.records,
            .tx = &tx,
            .main = if (separate) |*open| open else null,
            .generation = generation,
            .now = time.now,
            .running = running,
            .isolate = isolate,
            .result = &result,
        };
        if (isolate) {
            const before = result;
            var savepoint = try target.records.savepoint(&tx);
            defer savepoint.deinit();
            writer.tx = &savepoint;
            if (writer.run(user_pairs)) {
                try savepoint.commit();
            } else |err| {
                try requireRecordError(err);
                result = before;
                for (user_pairs) |pair| result.reject(pair, err);
            }
        } else writer.run(user_pairs) catch |err| {
            try requireRecordError(err);
            return null;
        };
        tx.releaseRows();
        if (separate) |*open| open.releaseRows();
    }

    var addresses = batch.addresses.iterator();
    while (addresses.next()) |entry| {
        writeAddress(&tx, entry.key_ptr.*, entry.value_ptr.*) catch |err| {
            // A damaged address is replaced. Nothing depends on it.
            try requireRecordError(err);
            const key = try model.SourceAddresses.keyFor(.{ entry.key_ptr.user_id, entry.key_ptr.credential_id, entry.key_ptr.fingerprint });
            _ = try tx.delRaw(key.bytes());
        };
        tx.releaseRows();
    }
    if (!target.split()) writeEvidence(target.records, &tx, null, batch, isolate) catch |err| {
        if (isolate) return err;
        try requireRecordError(err);
        return null;
    };
    attempted.* = result;
    try tx.commit();
    return result;
}

fn bonusGeneration(tx: *Tx) !?i64 {
    const policy = try model.BonusPolicies.get(tx, .{@as(i64, 1)}) orelse return error.BonusPolicyMissing;
    return if (policy.enabled and policy.micropoints_per_seed_hour != 0) policy.generation else null;
}

const UserWriter = struct {
    store: *storage.Store,
    tx: *Tx,
    /// Null when `tx` has everything.
    main: ?*Tx,
    /// Of the bonus policy, or null when it is off.
    generation: ?i64,
    now: i64,
    running: i64,
    isolate: bool,
    result: *Result,

    /// The user's totals get exactly what the torrents got, so every committed
    /// state reconciles.
    fn run(self: UserWriter, pairs: []const *Pair) RecordError!void {
        var sum: Amounts = .{};
        var changed = false;
        var reached_maximum = false;
        var last_activity: i64 = 0;
        var intervals: std.ArrayList(model.SeedingInterval) = .empty;
        for (pairs) |pair| {
            if (!pair.changed) continue;
            if (self.isolate) {
                var savepoint = try self.store.savepoint(self.tx);
                defer savepoint.deinit();
                if (self.writePair(&savepoint, pair)) |reached| {
                    try savepoint.commit();
                    reached_maximum = reached_maximum or reached;
                } else |err| {
                    try requireRecordError(err);
                    self.result.reject(pair, err);
                    continue;
                }
            } else reached_maximum = try self.writePair(self.tx, pair) or reached_maximum;
            changed = true;
            sum.add(pair.amounts);
            last_activity = @max(last_activity, pair.last_activity_at);
            if (self.generation != null) for (pair.intervals.items) |interval| try intervals.append(self.tx.allocator(), .{
                .torrent_id = pair.key.torrent_id,
                .ended_at = interval.ended_at,
                .seconds = try batch_mod.toI64(interval.seconds),
            });
        }
        if (!changed) return;
        const user_id = pairs[0].key.user_id;
        const stored = try model.UserTotalsTable.get(self.tx, .{user_id});
        var totals: model.UserTotals = stored orelse .{ .user_id = user_id, .updated_at = last_activity };
        if (sum.addTo(&totals) or reached_maximum) totals.reached_maximum = true;
        totals.updated_at = last_activity;
        if (stored) |old|
            try model.UserTotalsTable.replace(self.tx, old, totals)
        else
            _ = try model.UserTotalsTable.insert(self.tx, totals);
        if (self.generation) |generation| try bonus.append(self.tx, user_id, generation, intervals.items);
    }

    /// Whether a total of the torrent is as large as it can be.
    fn writePair(self: UserWriter, tx: *Tx, pair: *const Pair) RecordError!bool {
        const user_id = pair.key.user_id;
        const torrent_id = pair.key.torrent_id;
        const stored = try model.UserTorrentTotalsTable.get(tx, .{ user_id, torrent_id });
        var totals: model.UserTorrentTotals = stored orelse
            .{ .user_id = user_id, .torrent_id = torrent_id, .last_activity_at = 0 };
        const reached_maximum = pair.amounts.addTo(&totals);
        totals.last_activity_at = pair.last_activity_at;
        totals.last_completion = @max(totals.last_completion, pair.last_completion);
        totals.seeding_epoch = pair.seeding_epoch;
        totals.seeding = pair.seeding.items;
        if (stored) |old|
            try model.UserTorrentTotalsTable.replace(tx, old, totals)
        else
            _ = try model.UserTorrentTotalsTable.insert(tx, totals);

        for (pair.clients.items) |*client| {
            if (!client.changed) continue;
            const old = try model.Clients.get(tx, .{ user_id, torrent_id, client.fingerprint });
            var row: model.Client = .{
                .user_id = user_id,
                .torrent_id = torrent_id,
                .peer_fingerprint = client.fingerprint,
                .completion = client.completion,
                .keys = client.keys.items,
                .former_keys = client.former_keys.items,
                .seen_running = self.running,
            };
            if (old) |existing| {
                row.id = existing.id;
                try model.Clients.replace(tx, existing, row);
            } else row = try model.Clients.insert(tx, row);
            if (client.earlier_seconds != 0) {
                // Missing only if its batch had to leave it out.
                if (try model.Snatches.get(tx, .{ user_id, torrent_id, client.earlier_completion })) |completion| {
                    var updated = completion;
                    updated.seed_seconds +|= try batch_mod.toI64(client.earlier_seconds);
                    try model.Snatches.replace(tx, completion, updated);
                }
            }
            for (client.completions.items) |completion|
                try insertCompletion(tx, self.main orelse tx, pair, row.id, completion);
        }
        for (pair.held.items) |held| _ = try model.HeldCredits.insert(tx, .{
            .source_observation_id = held.observation_id,
            .user_id = user_id,
            .torrent_id = torrent_id,
            .amount = try batch_mod.toI64(held.amount),
            .policy_generation = try batch_mod.toI64(held.policy_generation),
            .held_at = held.held_at,
            .state = .held,
        });
        return reached_maximum;
    }
};

fn insertCompletion(
    tx: *Tx,
    main: *Tx,
    pair: *const Pair,
    session_id: i64,
    completion: batch_mod.Completion,
) !void {
    var row: model.Snatch = .{
        .user_id = pair.key.user_id,
        .torrent_id = pair.key.torrent_id,
        .number = completion.number,
        .session_id = session_id,
        .completed_at = completion.completed_at,
        .downloaded_in_epoch = try batch_mod.toI64(completion.downloaded),
        .seed_seconds = try batch_mod.toI64(completion.seed_seconds),
        .obligation_state = .none,
        .policy_generation = try batch_mod.toI64(completion.policy_generation),
    };
    if (try seedPolicy(main, pair.key.torrent_id)) |policy| {
        if (policy.required_seed_seconds != 0 or policy.minimum_ratio_bp != 0) row.obligation_state = .open;
        row.required_seed_seconds = policy.required_seed_seconds;
        row.required_ratio_bp = policy.minimum_ratio_bp;
        row.allowed_active_violations = policy.allowed_active_violations;
        // Older versions took any number. One that is too large never ends.
        row.grace_until = completion.completed_at +| policy.completion_grace_seconds;
        row.deadline_at = completion.completed_at +| @max(policy.completion_grace_seconds, policy.deadline_seconds);
    }
    _ = try model.Snatches.insert(tx, row);
}

fn seedPolicy(tx: *Tx, torrent_id: i64) !?model.SeedPolicy {
    const link = try model.TorrentSeedPolicies.get(tx, .{torrent_id}) orelse return null;
    const policy = try model.SeedPolicies.get(tx, .{link.policy_id}) orelse return null;
    if (!policy.enabled) return null;
    if (policy.required_seed_seconds < 0 or policy.minimum_ratio_bp < 0 or
        policy.minimum_ratio_bp > std.math.maxInt(u32) or
        policy.completion_grace_seconds < 0 or policy.deadline_seconds < 0 or
        policy.allowed_active_violations < 0 or
        policy.allowed_active_violations > std.math.maxInt(u32))
        return error.InvalidSeedPolicyRecord;
    return policy;
}

fn writeAddress(tx: *Tx, key: batch_mod.AddressKey, address: batch_mod.Address) !void {
    const stored = try model.SourceAddresses.get(tx, .{ key.user_id, key.credential_id, key.fingerprint });
    var row: model.SourceAddress = stored orelse .{
        .user_id = key.user_id,
        .credential_id = key.credential_id,
        .address_fingerprint = key.fingerprint,
        .family = address.family,
        .first_seen_at = address.first_seen_at,
        .last_seen_at = address.last_seen_at,
    };
    row.first_seen_at = @min(row.first_seen_at, address.first_seen_at);
    row.last_seen_at = @max(row.last_seen_at, address.last_seen_at);
    if (stored) |old|
        try model.SourceAddresses.replace(tx, old, row)
    else
        _ = try model.SourceAddresses.insert(tx, row);
}

/// `records` finds the session numbers when `tx` belongs to the main file only.
fn writeEvidence(store: *storage.Store, tx: *Tx, records: ?*Tx, batch: *const Batch, isolate: bool) !void {
    for (batch.evidence.items) |event| {
        if (isolate) {
            var savepoint = try store.savepoint(tx);
            defer savepoint.deinit();
            insertEvidence(&savepoint, event) catch |err| {
                try requireRecordError(err);
                continue;
            };
            try savepoint.commit();
        } else try insertEvidence(tx, event);
        tx.releaseRows();
    }
    for (batch.events.keys(), batch.events.values()) |key, event| {
        if (isolate) {
            var savepoint = try store.savepoint(tx);
            defer savepoint.deinit();
            // One damaged case must not hold up the accounts.
            writeEvent(&savepoint, records orelse &savepoint, key, event) catch |err| {
                try requireRecordError(err);
                continue;
            };
            try savepoint.commit();
        } else try writeEvent(tx, records orelse tx, key, event);
        tx.releaseRows();
    }
}

fn insertEvidence(tx: *Tx, event: model.EvidenceEvent) RecordError!void {
    if (try model.EvidenceEvents.exists(tx, .{event.observation_id})) return;
    _ = try model.EvidenceEvents.insert(tx, event);
}

/// Coalesces into the newest open anomaly of the same identity and kind, or
/// opens a new case.
fn writeEvent(tx: *Tx, records: *Tx, key: batch_mod.EventKey, event: batch_mod.Event) RecordError!void {
    const session_id: ?i64 = if (key.client) |fingerprint|
        if (try model.Clients.get(records, .{ key.user_id, key.torrent_id, fingerprint })) |client| client.id else null
    else
        null;
    const kind = @tagName(key.kind);
    var newest = try model.Anomalies.scanIndex(
        tx,
        2,
        .{ key.user_id, @as(?i64, key.torrent_id), session_id, kind, model.AnomalyState.open },
        .{ .reverse = true },
    );
    defer newest.deinit();
    if (try newest.next()) |existing| {
        var row = existing;
        row.severity = @max(row.severity, key.kind.severity());
        row.evidence_json = key.kind.evidence();
        row.first_seen_at = @min(row.first_seen_at, event.first_seen_at);
        row.last_seen_at = @max(row.last_seen_at, event.last_seen_at);
        row.count +|= event.count;
        row.score_dirty = true;
        try model.Anomalies.update(tx, row);
        return;
    }
    _ = try model.Anomalies.insert(tx, .{
        .user_id = key.user_id,
        .torrent_id = key.torrent_id,
        .session_id = session_id,
        .kind = kind,
        .severity = key.kind.severity(),
        .evidence_json = key.kind.evidence(),
        .first_seen_at = event.first_seen_at,
        .last_seen_at = event.last_seen_at,
        .count = event.count,
        .state = .open,
    });
}

/// Everything that can go wrong with one announce or its records.
pub const RecordError = std.mem.Allocator.Error || storage.mdbx.Error || storage.codec.Error ||
    storage.table.Error || error{
    CorruptIndex,
    InvalidStoredAccountingValue,
    InvalidEvidenceKind,
    AccountingValueOutOfRange,
    ForeignKeyViolation,
    InvalidObservationIdentity,
    SessionIdentityMismatch,
    CounterEpochExhausted,
    MultiplierOutOfRange,
    InvalidSeedInterval,
    InvalidStoredSeedCoverage,
    InvalidSeedPolicyRecord,
    AccountingOverflow,
    TransactionFinished,
    /// From adding times of the settings.
    Overflow,
};

/// Returns when `err` is about one record: it would fail in every retry.
/// Passes on errors of the store. There is no `else`, so a new error does not
/// compile until it is sorted into one of the two.
pub fn requireRecordError(err: RecordError) !void {
    switch (err) {
        error.OutOfMemory,
        error.NotFound,
        error.KeyExists,
        error.MapFull,
        error.Busy,
        error.Corrupted,
        error.Incompatible,
        error.ReadOnly,
        error.InvalidArgument,
        error.FileExists,
        error.FileNotFound,
        error.StorageFailure,
        error.TransactionFinished,
        => |store_error| return store_error,
        error.Overflow,
        error.KeyTooLong,
        error.InvalidKey,
        error.CorruptRecord,
        error.RecordTooLarge,
        error.ConstraintViolation,
        error.DuplicateKey,
        error.UniqueViolation,
        error.CorruptIndex,
        error.RowNotFound,
        error.InvalidStoredAccountingValue,
        error.InvalidEvidenceKind,
        error.AccountingValueOutOfRange,
        error.ForeignKeyViolation,
        error.InvalidObservationIdentity,
        error.SessionIdentityMismatch,
        error.CounterEpochExhausted,
        error.MultiplierOutOfRange,
        error.InvalidSeedInterval,
        error.InvalidStoredSeedCoverage,
        error.InvalidSeedPolicyRecord,
        error.AccountingOverflow,
        => {},
    }
}

/// Stored data that no announce can cause.
pub fn isDamage(err: RecordError) bool {
    return switch (err) {
        error.CorruptRecord,
        error.CorruptIndex,
        error.RowNotFound,
        error.InvalidStoredAccountingValue,
        error.InvalidStoredSeedCoverage,
        => true,
        else => false,
    };
}

/// Retention in small steps: each call looks at no more than `maximum_rows`
/// records and deletes those that no rule can need any more.
pub const Sweep = struct {
    /// A client's next announce is credited against its record, and its seeding
    /// counts for the completion the record names. After this time both start
    /// afresh. The key-change check looks back 7 days at most. It is time that
    /// the tracker has run, so a wrong clock deletes nothing.
    pub const client_retention_seconds: i64 = 30 * 86_400;

    clients_from: ?struct { i64, i64, [16]u8 } = null,
    addresses_from: ?struct { i64, i64, [16]u8 } = null,
    clients_done: bool = false,

    pub const Step = struct { removed: usize = 0, finished: bool = false };

    pub fn step(self: *Sweep, target: Target, time: Time, maximum_rows: usize) !Step {
        if (time.now < 0) return error.InvalidPruneTime;
        if (maximum_rows == 0 or maximum_rows > maximum_prune_rows) return error.InvalidPruneBatch;
        if (!self.clients_done) {
            const Expired = struct {
                records: *Tx,
                cutoff: i64,
                pub fn check(context: @This(), row: model.Client) !bool {
                    if (row.seen_running >= context.cutoff) return false;
                    if (row.completion == 0) return true;
                    const completion = try model.Snatches.get(context.records, .{ row.user_id, row.torrent_id, row.completion }) orelse
                        return true;
                    return completion.obligation_state != .open and completion.obligation_state != .missed;
                }
            };
            const part = try sweepTable(model.Clients, Expired, target.records, &self.clients_from, time.running -| client_retention_seconds, maximum_rows);
            self.clients_done = part.finished;
            return .{ .removed = part.removed };
        }
        const retention = retention: {
            var tx = try target.main.read();
            defer tx.deinit();
            const policy = try model.AnomalyPolicies.get(&tx, .{@as(i64, 1)}) orelse return error.AnomalyPolicyNotFound;
            break :retention policy.retention_seconds;
        };
        const Expired = struct {
            records: *Tx,
            cutoff: i64,
            pub fn check(context: @This(), row: model.SourceAddress) !bool {
                return row.last_seen_at < context.cutoff;
            }
        };
        const part = try sweepTable(model.SourceAddresses, Expired, target.records, &self.addresses_from, time.now -| retention, maximum_rows);
        if (part.finished) self.* = .{};
        return part;
    }
};

/// Looks with a read transaction, so the writer is free unless something has
/// expired.
fn sweepTable(
    comptime T: type,
    comptime Expired: type,
    store: *storage.Store,
    position: anytype,
    cutoff: i64,
    maximum_rows: usize,
) !Sweep.Step {
    var result: Sweep.Step = .{};
    var next: @TypeOf(position.*) = null;
    var reader = try store.read();
    defer reader.deinit();
    var expired: std.ArrayList(@typeInfo(@TypeOf(position.*)).optional.child) = .empty;
    defer expired.deinit(store.allocator);
    {
        var rows = if (position.*) |from| try T.scanFrom(&reader, from, .{}) else try T.scan(&reader, .{}, .{});
        defer rows.deinit();
        var seen: usize = 0;
        while (try rows.nextEntry()) |entry| : (seen += 1) {
            // Damaged records stay for the integrity check to find.
            const row = T.decode(&reader, entry.value) catch |err| if (err == error.CorruptRecord) continue else return err;
            const key = .{ @field(row, T.primary_key[0]), @field(row, T.primary_key[1]), @field(row, T.primary_key[2]) };
            if (seen >= maximum_rows) {
                next = key;
                break;
            }
            row.validate() catch continue;
            if (try (Expired{ .records = &reader, .cutoff = cutoff }).check(row)) try expired.append(store.allocator, key);
        } else result.finished = true;
    }
    if (expired.items.len != 0) {
        var tx = try store.write();
        defer tx.deinit();
        for (expired.items) |key| {
            // It may have come back since.
            const row = try T.get(&tx, key) orelse continue;
            if (!try (Expired{ .records = &tx, .cutoff = cutoff }).check(row)) continue;
            try T.deleteRow(&tx, row);
            result.removed += 1;
        }
        try tx.commit();
    }
    position.* = next;
    return result;
}

/// Reduces and writes some announces at once, without a pipeline.
pub fn applyBatch(
    store: *storage.Store,
    observations: []const observation_mod.Observation,
    options: reducer.Options,
    now: i64,
) !Result {
    var batch: Batch = .{ .allocator = store.allocator };
    defer batch.deinit();
    var rejections: Rejections = .{};
    var number: u64 = undefined;
    var running: i64 = undefined;
    {
        var tx = try store.read();
        defer tx.deinit();
        number = try lastBatch(&tx) + 1;
        running = try runningSeconds(&tx);
        const policy = try batch_mod.Policy.load(&tx);
        for (observations) |observation|
            _ = try reduce(&batch, .{ .records = &tx, .main = &tx }, policy, options, observation, &rejections);
    }
    var attempted: ?Result = null;
    var result = try writeRecords(.{ .records = store, .main = store }, &batch, number, .{ .now = now, .running = running }, &attempted);
    if (rejections.last) |last|
        result.rejections.add(.{ .user_id = last.user_id, .torrent_id = last.torrent_id }, rejections.count, last.reason, last.damaged);
    return result;
}

/// `Batch.apply`, with announces that can never be accounted counted instead of
/// returned as an error. Null for those. An error is about the store.
pub fn reduce(
    batch: *Batch,
    source: batch_mod.Source,
    policy: batch_mod.Policy,
    options: reducer.Options,
    observation: observation_mod.Observation,
    rejections: *Rejections,
) !?batch_mod.Applied {
    const key: batch_mod.PairKey = .{
        .user_id = std.math.cast(i64, observation.principal_id) orelse 0,
        .torrent_id = std.math.cast(i64, observation.torrent_id) orelse 0,
    };
    // Cheap, because any user can send these.
    if (observation.flags.direct_evidence == .none and !reducer.usableCounters(observation)) {
        rejections.add(key, 1, "counter_out_of_range", false);
        return null;
    }
    return batch.apply(source, policy, options, observation) catch |err| {
        try requireRecordError(err);
        rejections.add(key, 1, @errorName(err), isDamage(err));
        return null;
    };
}

fn fixture(
    observation_sequence: u64,
    session_sequence: u64,
) observation_mod.Observation {
    var id: observation_mod.ObservationId = @splat(0);
    std.mem.writeInt(u64, id[0..8], 77, .big);
    std.mem.writeInt(u64, id[8..16], observation_sequence, .big);
    return .{
        .observation_id = id,
        .session_tag = @splat(1),
        .info_hash = @splat(2),
        .peer_fingerprint = @splat(3),
        .source_fingerprint = @splat(4),
        .session_sequence = session_sequence,
        .session_incarnation = 1,
        .principal_id = 1,
        .credential_id = 1,
        .torrent_id = 1,
        .uploaded = 100,
        .downloaded = 200,
        .left = 100,
        .observed_monotonic_seconds = 100,
        .observed_wall_seconds = 1000,
        .policy_generation = 1,
        .announce_key = 5,
        .upload_multiplier_bp = 20_000,
        .download_multiplier_bp = 5_000,
        .event = .none,
        .source_family = .v6,
        .source_scope = .global,
        .client_classification = .none,
        .flags = .{},
    };
}

const testing_options: reducer.Options = .{
    .announce_interval_seconds = 1800,
    .seed_grace_seconds = 120,
};

/// Test fixture: user 1 and torrent 1 (all-zero info hash).
fn seedIdentity(store: *storage.Store, name: []const u8) !void {
    var tx = try store.write();
    defer tx.deinit();
    _ = try model.createUser(&tx, .{ .name = name, .created_at = 1 });
    _ = try model.Torrents.insert(&tx, .{
        .info_hash = @splat(0),
        .size_bytes = 1000,
        .access = .private,
        .created_at = 1,
        .updated_at = 1,
    });
    try tx.commit();
}

fn countAnomalies(tx: *Tx, kind: ?[]const u8, state: ?model.AnomalyState) !i64 {
    var total: i64 = 0;
    var rows = try model.Anomalies.scan(tx, .{}, .{});
    defer rows.deinit();
    while (try rows.next()) |row| {
        if (kind) |wanted| if (!std.mem.eql(u8, row.kind, wanted)) continue;
        if (state) |wanted| if (row.state != wanted) continue;
        total += 1;
    }
    return total;
}

fn anomalyCount(tx: *Tx, kind: []const u8) !i64 {
    var rows = try model.Anomalies.scan(tx, .{}, .{});
    defer rows.deinit();
    while (try rows.next()) |row| if (std.mem.eql(u8, row.kind, kind)) return row.count;
    return error.TestExpectedAnomaly;
}

test "announces of several batches add up, and bad ones leave nothing behind" {
    var fixture_store = try storage.TestStore.init(std.testing.allocator);
    defer fixture_store.deinit(std.testing.allocator);
    const store = &fixture_store.store;
    try seedIdentity(store, "alice");
    {
        var tx = try store.write();
        defer tx.deinit();
        _ = try model.SeedPolicies.insert(&tx, .{
            .name = "writer-test",
            .required_seed_seconds = 3600,
            .deadline_seconds = 1000,
            .minimum_ratio_bp = 20000,
            .completion_grace_seconds = 100,
            .allowed_active_violations = 2,
        });
        _ = try model.TorrentSeedPolicies.insert(&tx, .{ .torrent_id = 1, .policy_id = 1 });
        try tx.commit();
    }

    var baseline_observation = fixture(1, 1);
    baseline_observation.event = .started;
    baseline_observation.flags.inserted_session = true;
    var update = fixture(2, 2);
    update.uploaded = 150;
    update.downloaded = 250;
    update.left = 50;
    update.observed_monotonic_seconds = 110;
    update.observed_wall_seconds = 1010;
    var completion = fixture(3, 3);
    completion.uploaded = 200;
    completion.downloaded = 300;
    completion.left = 0;
    completion.event = .completed;
    completion.flags.completion_transition = true;
    completion.observed_monotonic_seconds = 120;
    completion.observed_wall_seconds = 1020;

    const first = try applyBatch(store, &.{ baseline_observation, update, completion }, testing_options, 1030);
    try std.testing.expectEqual(@as(usize, 3), first.committed);
    // The same completion again earns nothing, see the totals below.
    _ = try applyBatch(store, &.{completion}, testing_options, 1040);

    var stale = update;
    std.mem.writeInt(u64, stale.observation_id[8..16], 4, .big);
    var seeding = fixture(5, 4);
    seeding.uploaded = 210;
    seeding.downloaded = 300;
    seeding.left = 0;
    seeding.observed_monotonic_seconds = 4000;
    seeding.observed_wall_seconds = 1050;
    var reset = fixture(6, 5);
    reset.uploaded = 1;
    reset.downloaded = 1;
    reset.left = 0;
    reset.observed_monotonic_seconds = 4005;
    reset.observed_wall_seconds = 1055;
    var stopped = fixture(7, 6);
    stopped.uploaded = 1;
    stopped.downloaded = 1;
    stopped.left = 0;
    stopped.event = .stopped;
    stopped.flags.removed_session = true;
    stopped.observed_monotonic_seconds = 4010;
    stopped.observed_wall_seconds = 1060;
    const second = try applyBatch(store, &.{ stale, seeding, reset, stopped }, testing_options, 1070);
    try std.testing.expectEqual(@as(usize, 4), second.committed);

    {
        var tx = try store.read();
        defer tx.deinit();
        const totals = (try model.UserTotalsTable.get(&tx, .{@as(i64, 1)})).?;
        try std.testing.expectEqual(@as(i64, 110), totals.raw_uploaded);
        try std.testing.expectEqual(@as(i64, 100), totals.raw_downloaded);
        try std.testing.expectEqual(@as(i64, 220), totals.credited_uploaded);
        try std.testing.expectEqual(@as(i64, 50), totals.charged_downloaded);
        try std.testing.expectEqual(@as(i64, 1925), totals.seed_seconds);
        try std.testing.expectEqual(@as(i64, 1), totals.snatches);
        const pair = (try model.UserTorrentTotalsTable.get(&tx, .{ 1, 1 })).?;
        try std.testing.expectEqual(@as(i64, 110), pair.raw_uploaded);
        try std.testing.expectEqual(@as(i64, 1925), pair.seed_seconds);
        try std.testing.expectEqual(@as(i64, 1060), pair.last_activity_at);
        const snatches = try model.Snatches.collect(&tx, .{});
        try std.testing.expectEqual(@as(usize, 1), snatches.len);
        const snatch = snatches[0];
        try std.testing.expectEqual(@as(i64, 100), snatch.downloaded_in_epoch);
        try std.testing.expectEqual(@as(i64, 1925), snatch.seed_seconds);
        try std.testing.expectEqual(model.ObligationState.open, snatch.obligation_state);
        try std.testing.expectEqual(@as(i64, 3600), snatch.required_seed_seconds);
        try std.testing.expectEqual(@as(i64, 20000), snatch.required_ratio_bp);
        try std.testing.expectEqual(@as(?i64, 1120), snatch.grace_until);
        try std.testing.expectEqual(@as(?i64, 2020), snatch.deadline_at);
        try std.testing.expectEqual(@as(i64, 1), snatch.policy_generation);
        try std.testing.expectEqual(@as(i64, 2), snatch.allowed_active_violations);
        const sessions = try model.Clients.collect(&tx, .{});
        try std.testing.expectEqual(@as(usize, 1), sessions.len);
        try std.testing.expectEqual(snatch.session_id, sessions[0].id);
        try std.testing.expectEqual(model.SessionState.stopped, sessions[0].state());
        try std.testing.expectEqual(@as(u64, 6), sessions[0].latest().last_sequence);
        try std.testing.expectEqual(@as(u64, 1), try model.SourceAddresses.count(&tx));
        try std.testing.expectEqual(@as(i64, 2), try anomalyCount(&tx, "stale_sequence"));
        try std.testing.expectEqual(@as(i64, 1), try countAnomalies(&tx, "counter_reset", .open));
    }

    var valid = fixture(10, 1);
    valid.session_tag = @splat(10);
    valid.announce_key = 10;
    valid.session_incarnation = 2;
    var invalid = fixture(11, 1);
    invalid.session_tag = @splat(11);
    invalid.session_incarnation = 3;
    invalid.torrent_id = 999;
    const mixed = try applyBatch(store, &.{ invalid, valid, invalid }, testing_options, 1080);
    try std.testing.expectEqual(@as(usize, 1), mixed.committed);
    try std.testing.expectEqual(@as(usize, 2), mixed.rejections.count);
    try std.testing.expectEqual(@as(i64, 999), mixed.rejections.last.?.torrent_id);
    var tx = try store.read();
    defer tx.deinit();
    try std.testing.expectEqual(@as(u64, 1), try model.UserTorrentTotalsTable.count(&tx));
    try std.testing.expectEqual(@as(usize, 2), (try model.Clients.collect(&tx, .{}))[0].keys.len);
    tx.abort();
    try store.integrityCheck(std.testing.allocator);
}

test "evidence policy coalesces fixed traffic identity and claim anomalies" {
    var fixture_store = try storage.TestStore.init(std.testing.allocator);
    defer fixture_store.deinit(std.testing.allocator);
    const store = &fixture_store.store;
    try seedIdentity(store, "evidence");
    {
        var tx = try store.write();
        defer tx.deinit();
        var policy = (try model.AnomalyPolicies.get(&tx, .{@as(i64, 1)})).?;
        policy.maximum_upload_bytes_per_second = 100;
        policy.maximum_download_bytes_per_second = 100;
        policy.large_baseline_bytes = 500;
        policy.maximum_keys_per_peer = 1;
        policy.maximum_sources_per_credential = 1;
        try model.AnomalyPolicies.update(&tx, policy);
        try tx.commit();
    }
    var baseline_observation = fixture(1, 1);
    baseline_observation.event = .started;
    baseline_observation.flags.inserted_session = true;
    baseline_observation.uploaded = 600;
    baseline_observation.client_classification = .warned;
    var update = fixture(2, 2);
    update.uploaded = 800;
    update.downloaded = 400;
    update.left = 150;
    update.observed_monotonic_seconds = 101;
    update.observed_wall_seconds = 1001;
    update.client_classification = .warned;
    var stale = update;
    std.mem.writeInt(u64, stale.observation_id[8..16], 3, .big);
    var churn = fixture(4, 1);
    churn.session_tag = @splat(9);
    churn.session_incarnation = 2;
    churn.announce_key = 6;
    churn.flags.inserted_session = true;
    churn.source_fingerprint = @splat(8);
    churn.observed_wall_seconds = 1002;
    _ = try applyBatch(store, &.{ baseline_observation, update, stale, churn }, testing_options, 1010);
    var tx = try store.read();
    defer tx.deinit();
    try std.testing.expectEqual(@as(i64, 8), try countAnomalies(&tx, null, .open));
    try std.testing.expectEqual(@as(i64, 3), try anomalyCount(&tx, "client_claim_warning"));
    for ([_][]const u8{
        "large_baseline",
        "upload_speed_envelope",
        "download_speed_envelope",
        "left_counter_mismatch",
        "stale_sequence",
        "peer_key_churn",
        "credential_source_churn",
    }) |kind| {
        try std.testing.expectEqual(@as(i64, 1), try countAnomalies(&tx, kind, null));
    }
}

test "evidence pruning is bounded and preserves active anomaly cases" {
    var fixture_store = try storage.TestStore.init(std.testing.allocator);
    defer fixture_store.deinit(std.testing.allocator);
    const store = &fixture_store.store;
    try seedIdentity(store, "retention");
    {
        var tx = try store.write();
        defer tx.deinit();
        var policy = (try model.AnomalyPolicies.get(&tx, .{@as(i64, 1)})).?;
        policy.retention_seconds = 86400;
        try model.AnomalyPolicies.update(&tx, policy);
        const cases = [_]struct { []const u8, i64, model.AnomalyState }{
            .{ "open-old", 1000, .open },
            .{ "review-old", 1000, .reviewing },
            .{ "resolved-old", 1000, .resolved },
            .{ "dismissed-old", 1000, .dismissed },
            .{ "resolved-new", 190000, .resolved },
        };
        for (cases) |case| {
            const anomaly = try model.Anomalies.insert(&tx, .{
                .user_id = 1,
                .torrent_id = 1,
                .kind = case[0],
                .severity = 10,
                .evidence_json = "{}",
                .first_seen_at = 1,
                .last_seen_at = case[1],
                .state = case[2],
            });
            _ = try model.ScoreContributions.insert(&tx, .{
                .anomaly_id = anomaly.id,
                .user_id = 1,
                .decayed_at = 1,
                .updated_at = 1,
            });
        }
        try tx.commit();
    }
    const first = try pruneEvidence(store, 200_000, 3);
    try std.testing.expectEqual(@as(usize, 2), first.total());
    {
        var tx = try store.read();
        defer tx.deinit();
        try std.testing.expectEqual(@as(u64, 3), try model.Anomalies.count(&tx));
        try std.testing.expectEqual(@as(u64, 3), try model.ScoreContributions.count(&tx));
        try std.testing.expectEqual(@as(i64, 1), try countAnomalies(&tx, null, .open));
        try std.testing.expectEqual(@as(i64, 1), try countAnomalies(&tx, null, .reviewing));
    }
    try std.testing.expectError(error.InvalidPruneBatch, pruneEvidence(store, 200_000, 0));
    try store.integrityCheck(std.testing.allocator);
}

test "rejected announce evidence is durable and not accounting" {
    var fixture_store = try storage.TestStore.init(std.testing.allocator);
    defer fixture_store.deinit(std.testing.allocator);
    const store = &fixture_store.store;
    try seedIdentity(store, "rejected");
    var rejected = fixture(1, 1);
    rejected.flags.direct_evidence = .principal_session_limit;
    const first = try applyBatch(store, &.{rejected}, testing_options, 1010);
    try std.testing.expectEqual(@as(usize, 1), first.committed);
    {
        var tx = try store.read();
        defer tx.deinit();
        try std.testing.expectEqual(@as(u64, 0), try model.UserTotalsTable.count(&tx));
        try std.testing.expectEqual(@as(u64, 0), try model.Clients.count(&tx));
    }
    var repeated = rejected;
    std.mem.writeInt(u64, repeated.observation_id[8..16], 2, .big);
    repeated.observed_wall_seconds += 1;
    const second = try applyBatch(store, &.{repeated}, testing_options, 1011);
    try std.testing.expectEqual(@as(usize, 1), second.committed);
    var tx = try store.read();
    defer tx.deinit();
    try std.testing.expectEqual(@as(u64, 2), try model.EvidenceEvents.count(&tx));
    try std.testing.expectEqual(@as(i64, 2), try anomalyCount(&tx, "principal_session_limit"));
}

test "heuristic hold preserves raw traffic and withholds only credited upload" {
    var fixture_store = try storage.TestStore.init(std.testing.allocator);
    defer fixture_store.deinit(std.testing.allocator);
    const store = &fixture_store.store;
    try seedIdentity(store, "held");
    var baseline = fixture(1, 1);
    baseline.event = .started;
    baseline.flags.inserted_session = true;
    var update = fixture(2, 2);
    update.uploaded = 200;
    update.observed_monotonic_seconds = 101;
    update.observed_wall_seconds = 1001;
    update.flags.hold_credit = true;
    _ = try applyBatch(store, &.{ baseline, update }, testing_options, 1010);
    var tx = try store.read();
    defer tx.deinit();
    const totals = (try model.UserTotalsTable.get(&tx, .{@as(i64, 1)})).?;
    try std.testing.expectEqual(@as(i64, 100), totals.raw_uploaded);
    try std.testing.expectEqual(@as(i64, 0), totals.credited_uploaded);
    const held = try model.HeldCredits.collect(&tx, .{});
    try std.testing.expectEqual(@as(usize, 1), held.len);
    try std.testing.expectEqual(@as(i64, 200), held[0].amount);
    try std.testing.expectEqual(model.HeldCreditState.held, held[0].state);
}

test "new process reconnects to one durable session and recovers byte delta" {
    var fixture_store = try storage.TestStore.init(std.testing.allocator);
    defer fixture_store.deinit(std.testing.allocator);
    const store = &fixture_store.store;
    try seedIdentity(store, "recovery");
    var baseline_observation = fixture(1, 1);
    baseline_observation.event = .started;
    baseline_observation.left = 0;
    _ = try applyBatch(store, &.{baseline_observation}, testing_options, 1000);

    var recovered = fixture(1, 1);
    std.mem.writeInt(u64, recovered.observation_id[0..8], 88, .big);
    recovered.uploaded = 175;
    recovered.downloaded = 250;
    recovered.left = 0;
    recovered.observed_monotonic_seconds = 10_000;
    recovered.observed_wall_seconds = 2000;
    _ = try applyBatch(store, &.{recovered}, testing_options, 2000);
    var tx = try store.read();
    defer tx.deinit();
    const sessions = try model.Clients.collect(&tx, .{});
    try std.testing.expectEqual(@as(usize, 1), sessions.len);
    try std.testing.expectEqual(@as(u64, 88), sessions[0].latest().process_epoch);
    const totals = (try model.UserTotalsTable.get(&tx, .{@as(i64, 1)})).?;
    try std.testing.expectEqual(@as(i64, 75), totals.raw_uploaded);
    try std.testing.expectEqual(@as(i64, 50), totals.raw_downloaded);
    try std.testing.expectEqual(@as(i64, 150), totals.credited_uploaded);
    try std.testing.expectEqual(@as(i64, 25), totals.charged_downloaded);
    try std.testing.expectEqual(@as(i64, 0), totals.seed_seconds);
}

test "overlapping sessions credit only the user-torrent seed-time union" {
    var fixture_store = try storage.TestStore.init(std.testing.allocator);
    defer fixture_store.deinit(std.testing.allocator);
    const store = &fixture_store.store;
    try seedIdentity(store, "seed-union");
    var first_a = fixture(1, 1);
    first_a.event = .started;
    first_a.left = 0;
    first_a.observed_monotonic_seconds = 100;
    var first_b = fixture(2, 1);
    first_b.event = .started;
    first_b.left = 0;
    first_b.session_tag = @splat(2);
    first_b.peer_fingerprint = @splat(2);
    first_b.session_incarnation = 2;
    first_b.observed_monotonic_seconds = 150;
    var next_a = fixture(3, 2);
    next_a.left = 0;
    next_a.observed_monotonic_seconds = 200;
    var next_b = fixture(4, 2);
    next_b.left = 0;
    next_b.session_tag = @splat(2);
    next_b.peer_fingerprint = @splat(2);
    next_b.session_incarnation = 2;
    next_b.observed_monotonic_seconds = 250;
    _ = try applyBatch(store, &.{ first_a, first_b, next_a, next_b }, testing_options, 1100);
    var tx = try store.read();
    defer tx.deinit();
    const totals = (try model.UserTorrentTotalsTable.get(&tx, .{ @as(i64, 1), @as(i64, 1) })).?;
    try std.testing.expectEqual(@as(i64, 150), totals.seed_seconds);
    try std.testing.expectEqual(@as(usize, 1), totals.seeding.len);
    try std.testing.expectEqual(model.SeedingSpan{ .start = 100, .seconds = 150 }, totals.seeding[0]);
}

test "a damaged record is told apart from a bad announce" {
    var fixture_store = try storage.TestStore.init(std.testing.allocator);
    defer fixture_store.deinit(std.testing.allocator);
    const store = &fixture_store.store;
    try seedIdentity(store, "damaged");
    _ = try applyBatch(store, &.{fixture(1, 1)}, testing_options, 1100);
    {
        var tx = try store.write();
        defer tx.deinit();
        const key = try model.Clients.pkKey((try model.Clients.collect(&tx, .{}))[0]);
        try tx.putRaw(key.bytes(), "damaged");
        try tx.commit();
    }
    var unusable = fixture(3, 3);
    unusable.uploaded = std.math.maxInt(u64);
    const result = try applyBatch(store, &.{ fixture(2, 2), unusable }, testing_options, 1200);
    try std.testing.expectEqual(@as(usize, 2), result.rejections.count);
    try std.testing.expect(result.rejections.last.?.damaged);
    try std.testing.expectEqualStrings("CorruptRecord", result.rejections.last.?.reason);
    const usual = try applyBatch(store, &.{unusable}, testing_options, 1300);
    try std.testing.expect(!usual.rejections.last.?.damaged);
}

test "extreme counters neither fail a batch nor overflow totals" {
    var fixture_store = try storage.TestStore.init(std.testing.allocator);
    defer fixture_store.deinit(std.testing.allocator);
    const store = &fixture_store.store;
    try seedIdentity(store, "extreme");
    var first = fixture(1, 1);
    first.uploaded = 0;
    first.downloaded = 0;
    var unusable = fixture(2, 2);
    unusable.uploaded = std.math.maxInt(u64);
    var largest = fixture(3, 3);
    largest.uploaded = std.math.maxInt(i64);
    largest.downloaded = std.math.maxInt(i64);
    var again = fixture(4, 4);
    again.uploaded = 0;
    again.downloaded = 0;
    var once_more = largest;
    std.mem.writeInt(u64, once_more.observation_id[8..16], 5, .big);
    once_more.session_sequence = 5;
    const result = try applyBatch(store, &.{ first, unusable, largest, again, once_more }, testing_options, 1100);
    try std.testing.expectEqual(@as(usize, 4), result.committed);
    try std.testing.expectEqual(@as(usize, 1), result.rejections.count);
    var tx = try store.read();
    defer tx.deinit();
    const totals = (try model.UserTotalsTable.get(&tx, .{@as(i64, 1)})).?;
    try std.testing.expectEqual(@as(i64, std.math.maxInt(i64)), totals.raw_uploaded);
    try std.testing.expectEqual(@as(i64, std.math.maxInt(i64)), totals.credited_uploaded);
}

fn socketFixture(id: u64, sequence: u64, key: u8, uploaded: u64) observation_mod.Observation {
    var item = fixture(id, sequence);
    item.session_tag = @splat(key);
    item.announce_key = key;
    item.uploaded = uploaded;
    item.downloaded = uploaded * 2;
    item.observed_monotonic_seconds = 100 + sequence;
    item.observed_wall_seconds = @intCast(1000 + sequence);
    return item;
}

test "two sockets of one client earn the real amount once" {
    var fixture_store = try storage.TestStore.init(std.testing.allocator);
    defer fixture_store.deinit(std.testing.allocator);
    const store = &fixture_store.store;
    try seedIdentity(store, "sockets");
    var batch: [14]observation_mod.Observation = .{
        socketFixture(1, 1, 1, 0),
        socketFixture(2, 2, 2, 0),
        socketFixture(3, 3, 1, 1000),
        socketFixture(4, 4, 2, 1000),
        // The second socket now announces first, and is ahead.
        socketFixture(5, 5, 2, 1500),
        socketFixture(6, 6, 1, 1600),
        // A key never seen before, without `started`.
        socketFixture(7, 7, 3, 2000),
        socketFixture(8, 8, 1, 2000),
        // The client restarts with new keys.
        socketFixture(9, 9, 4, 0),
        socketFixture(10, 10, 5, 0),
        socketFixture(11, 11, 4, 300),
        socketFixture(12, 12, 5, 300),
        // Both sockets report the completion.
        socketFixture(13, 13, 4, 300),
        socketFixture(14, 14, 5, 300),
    };
    for ([_]usize{ 0, 1, 8, 9 }) |index| batch[index].event = .started;
    for (batch[12..]) |*item| {
        item.left = 0;
        item.event = .completed;
    }
    for (batch) |item| _ = try applyBatch(store, &.{item}, testing_options, 1100);
    var tx = try store.read();
    defer tx.deinit();
    const totals = (try model.UserTotalsTable.get(&tx, .{@as(i64, 1)})).?;
    try std.testing.expectEqual(@as(i64, 2300), totals.raw_uploaded);
    try std.testing.expectEqual(@as(i64, 4600), totals.raw_downloaded);
    try std.testing.expectEqual(@as(i64, 4600), totals.credited_uploaded);
    try std.testing.expectEqual(@as(i64, 1), totals.snatches);
}

test "keys whose runs an earlier version counted apart converge without a second credit" {
    var fixture_store = try storage.TestStore.init(std.testing.allocator);
    defer fixture_store.deinit(std.testing.allocator);
    const store = &fixture_store.store;
    try seedIdentity(store, "upgrade");
    _ = try applyBatch(store, &.{
        socketFixture(1, 1, 1, 1000),
        socketFixture(2, 2, 2, 1000),
    }, testing_options, 1100);
    {
        // 0.3.1 counted runs separately for every key.
        var tx = try store.write();
        defer tx.deinit();
        const row = (try model.Clients.collect(&tx, .{}))[0];
        const keys = try tx.allocator().dupe(model.ClientKey, row.keys);
        for (keys) |*key| key.counter_epoch = if (key.announce_key == 1) 4 else 1;
        var changed = row;
        changed.keys = keys;
        try model.Clients.update(&tx, changed);
        try tx.commit();
    }
    _ = try applyBatch(store, &.{
        socketFixture(3, 3, 1, 1500),
        socketFixture(4, 4, 2, 1500),
        socketFixture(5, 5, 2, 1700),
        socketFixture(6, 6, 1, 1700),
    }, testing_options, 1200);
    var tx = try store.read();
    defer tx.deinit();
    const totals = (try model.UserTotalsTable.get(&tx, .{@as(i64, 1)})).?;
    try std.testing.expectEqual(@as(i64, 700), totals.raw_uploaded);
}

/// Returns the raw upload credited for these observations.
fn creditedBy(items: []const observation_mod.Observation) !i64 {
    var fixture_store = try storage.TestStore.init(std.testing.allocator);
    defer fixture_store.deinit(std.testing.allocator);
    const store = &fixture_store.store;
    try seedIdentity(store, "joining");
    _ = try applyBatch(store, items, testing_options, 1100);
    var tx = try store.read();
    defer tx.deinit();
    const totals = (try model.UserTotalsTable.get(&tx, .{@as(i64, 1)})).?;
    try std.testing.expectEqual(totals.raw_uploaded * 2, totals.raw_downloaded);
    try std.testing.expectEqual(totals.raw_uploaded * 2, totals.credited_uploaded);
    try std.testing.expectEqual(totals.raw_uploaded, totals.charged_downloaded);
    return totals.raw_uploaded;
}

test "a socket that joins a running client loses no traffic" {
    var items: [6]observation_mod.Observation = .{
        socketFixture(1, 1, 1, 0),
        socketFixture(2, 2, 1, 1000),
        socketFixture(3, 3, 2, 5000),
        socketFixture(4, 4, 1, 5000),
        socketFixture(5, 5, 1, 6000),
        socketFixture(6, 6, 2, 6000),
    };
    items[0].event = .started;
    items[2].event = .started;
    try std.testing.expectEqual(@as(i64, 6000), try creditedBy(&items));
    // The first socket is gone and never reports again.
    try std.testing.expectEqual(@as(i64, 6000), try creditedBy(&.{ items[0], items[1], items[2], items[5] }));
    // A known socket that starts again beside a running one.
    var again = socketFixture(7, 7, 1, 6500);
    again.event = .started;
    try std.testing.expectEqual(@as(i64, 6500), try creditedBy(&(items ++ .{ again, socketFixture(8, 8, 2, 6500) })));
    // Repeating a start earns nothing.
    again.uploaded = 6000;
    again.downloaded = 12000;
    try std.testing.expectEqual(@as(i64, 6000), try creditedBy(&(items ++ .{again})));
}

test "a new socket earns nothing after a stop, a long absence or a restart" {
    var items: [4]observation_mod.Observation = .{
        socketFixture(1, 1, 1, 0),
        socketFixture(2, 2, 1, 1000),
        socketFixture(3, 3, 1, 1000),
        socketFixture(4, 4, 2, 5000),
    };
    items[0].event = .started;
    items[3].event = .started;
    items[2].event = .stopped;
    items[2].flags.removed_session = true;
    try std.testing.expectEqual(@as(i64, 1000), try creditedBy(&items));

    items[2].event = .none;
    items[2].flags.removed_session = false;
    items[3].observed_wall_seconds = items[2].observed_wall_seconds + 1920;
    try std.testing.expectEqual(@as(i64, 5000), try creditedBy(&items));
    items[3].observed_wall_seconds += 1;
    try std.testing.expectEqual(@as(i64, 1000), try creditedBy(&items));

    // The client starts again at zero under a new key, and its second socket
    // joins later.
    items[3] = socketFixture(4, 4, 2, 0);
    items[3].event = .started;
    var second = socketFixture(5, 5, 3, 400);
    second.event = .started;
    try std.testing.expectEqual(@as(i64, 1000), try creditedBy(&items));
    try std.testing.expectEqual(@as(i64, 1400), try creditedBy(&(items ++ .{second})));
}

test "a forgotten client that returns with an older report opens no new run" {
    var items: [5]observation_mod.Observation = .{
        socketFixture(1, 1, 1, 0),
        socketFixture(2, 2, 2, 500),
        socketFixture(3, 3, 1, 1000),
        // The tracker lost the session; this report was overtaken.
        socketFixture(4, 4, 2, 600),
        socketFixture(5, 5, 3, 1000),
    };
    items[0].event = .started;
    items[4].event = .started;
    for (items[3..]) |*item| item.session_incarnation = 2;
    try std.testing.expectEqual(@as(i64, 1000), try creditedBy(&items));
}

test "traffic counted from another key is held to the speed envelope" {
    var fixture_store = try storage.TestStore.init(std.testing.allocator);
    defer fixture_store.deinit(std.testing.allocator);
    const store = &fixture_store.store;
    try seedIdentity(store, "speed");
    {
        var tx = try store.write();
        defer tx.deinit();
        var policy = (try model.AnomalyPolicies.get(&tx, .{@as(i64, 1)})).?;
        policy.maximum_upload_bytes_per_second = 100;
        try model.AnomalyPolicies.update(&tx, policy);
        try tx.commit();
    }
    var plausible = socketFixture(2, 2, 2, 6000);
    plausible.event = .started;
    var excessive = socketFixture(3, 3, 3, 60_000);
    excessive.event = .started;
    _ = try applyBatch(store, &.{ socketFixture(1, 1, 1, 0), plausible }, testing_options, 1100);
    {
        var tx = try store.read();
        defer tx.deinit();
        try std.testing.expectEqual(@as(i64, 0), try countAnomalies(&tx, "upload_speed_envelope", null));
    }
    _ = try applyBatch(store, &.{excessive}, testing_options, 1100);
    var tx = try store.read();
    defer tx.deinit();
    try std.testing.expectEqual(@as(i64, 1), try countAnomalies(&tx, "upload_speed_envelope", null));
}

test "random socket orders earn exactly what the client moved" {
    var prng = std.Random.DefaultPrng.init(0x5EC0_0032);
    const random = prng.random();
    for (0..200) |round| {
        // A client record has room for nine keys. More must earn no less and,
        // above all, no more.
        const sockets: usize = if (round % 2 == 0) 4 else 20;
        var items: std.ArrayList(observation_mod.Observation) = .empty;
        defer items.deinit(std.testing.allocator);
        // The model: a client run is worth its highest report.
        var expected: u64 = 0;
        var counter: u64 = 0;
        var reported: u64 = 0;
        // Zero marks a socket that is not open yet.
        var keys: [20]u8 = @splat(0);
        var next_key: u8 = 1;
        for (0..100) |step| {
            const id: u64 = step + 1;
            if (step == 0 or random.uintLessThan(u8, 12) == 0) {
                // The client restarts without `stopped`, at zero.
                expected += reported;
                counter = 0;
                reported = 0;
                keys = @splat(0);
            } else counter += random.uintLessThan(u64, 1000);
            const socket = &keys[random.uintLessThan(usize, sockets)];
            // An open socket may be replaced: the network changed.
            const opens = socket.* == 0 or random.uintLessThan(u8, 8) == 0;
            if (opens) {
                socket.* = next_key;
                next_key += 1;
            }
            var item = socketFixture(id, id, socket.*, counter);
            if (opens) item.event = .started;
            // Announces are up to half an interval apart.
            item.observed_wall_seconds = @intCast(1000 + id * 900);
            item.observed_monotonic_seconds = 100 + id * 900;
            reported = counter;
            try items.append(std.testing.allocator, item);
        }
        expected += reported;
        try std.testing.expectEqual(@as(i64, @intCast(expected)), try creditedBy(items.items));
    }
}

test "a batch reads what the batch before has not written yet" {
    var fixture_store = try storage.TestStore.init(std.testing.allocator);
    defer fixture_store.deinit(std.testing.allocator);
    const store = &fixture_store.store;
    try seedIdentity(store, "layers");
    const target: Target = .{ .records = store, .main = store };
    var items: [9]observation_mod.Observation = undefined;
    for (&items, 1..) |*item, i| {
        item.* = socketFixture(i, i, if (i == 5) 2 else 1, i * 100);
        item.observed_monotonic_seconds = 100 + i * 60;
        // Finishes, starts another run and finishes that, too.
        item.left = if (i == 1 or i == 6) 1 else 0;
        if (i == 6) item.event = .started;
        if (i == 6) item.uploaded = 0;
        if (i == 6) item.downloaded = 0;
    }
    var earlier: Batch = .{ .allocator = std.testing.allocator };
    defer earlier.deinit();
    var later: Batch = .{ .allocator = std.testing.allocator };
    defer later.deinit();
    {
        var tx = try store.read();
        defer tx.deinit();
        const policy = try batch_mod.Policy.load(&tx);
        for (items[0..4]) |item| _ = try earlier.apply(.{ .records = &tx, .main = &tx }, policy, testing_options, item);
        for (items[4..]) |item| _ = try later.apply(.{ .earlier = &earlier, .records = &tx, .main = &tx }, policy, testing_options, item);
    }
    _ = try write(target, &earlier, 1, .{ .now = 1100, .running = 0 });
    _ = try write(target, &later, 2, .{ .now = 1200, .running = 0 });
    // The same batch again, as after a commit with an unknown outcome.
    _ = try write(target, &later, 2, .{ .now = 1300, .running = 0 });

    var together = try storage.TestStore.init(std.testing.allocator);
    defer together.deinit(std.testing.allocator);
    try seedIdentity(&together.store, "layers");
    _ = try applyBatch(&together.store, &items, testing_options, 1100);

    var a = try store.read();
    defer a.deinit();
    var b = try together.store.read();
    defer b.deinit();
    inline for (.{ model.UserTotalsTable, model.UserTorrentTotalsTable, model.Clients, model.Snatches }) |T| {
        const left = try T.collect(&a, .{});
        const right = try T.collect(&b, .{});
        try std.testing.expectEqualDeep(right, left);
        try std.testing.expect(left.len != 0);
    }
    try std.testing.expectEqual(@as(i64, 2), (try model.UserTotalsTable.get(&a, .{@as(i64, 1)})).?.snatches);
}

test "a client keeps its nine most recent keys and its place among many" {
    var fixture_store = try storage.TestStore.init(std.testing.allocator);
    defer fixture_store.deinit(std.testing.allocator);
    const store = &fixture_store.store;
    try seedIdentity(store, "keys");
    {
        var tx = try store.write();
        defer tx.deinit();
        var policy = (try model.AnomalyPolicies.get(&tx, .{@as(i64, 1)})).?;
        policy.maximum_keys_per_peer = 12;
        try model.AnomalyPolicies.update(&tx, policy);
        try tx.commit();
    }
    for (1..15) |i| {
        var item = socketFixture(i, i, @intCast(i), i * 100);
        item.flags.inserted_session = true;
        _ = try applyBatch(store, &.{item}, testing_options, 1100);
        var tx = try store.read();
        defer tx.deinit();
        const client = (try model.Clients.collect(&tx, .{}))[0];
        try std.testing.expectEqual(@min(i, 9), client.keys.len);
        try std.testing.expectEqual(@as(i64, 1), client.id);
        try std.testing.expectEqual(@as(u32, @intCast(i)), client.latest().announce_key);
        // Keys the record forgot still count for the key-change check.
        try std.testing.expectEqual(@as(i64, if (i > 12) 1 else 0), try countAnomalies(&tx, "peer_key_churn", null));
    }
    var tx = try store.read();
    defer tx.deinit();
    // The first key counts from nothing, every other one from the run.
    try std.testing.expectEqual(@as(i64, 1300), (try model.UserTotalsTable.get(&tx, .{@as(i64, 1)})).?.raw_uploaded);
}

test "client records go after 30 days of running, but never while an obligation is undecided" {
    var fixture_store = try storage.TestStore.init(std.testing.allocator);
    defer fixture_store.deinit(std.testing.allocator);
    const store = &fixture_store.store;
    try seedIdentity(store, "sweep");
    const target: Target = .{ .records = store, .main = store };
    const day: i64 = 86_400;
    const now: i64 = 100 * day;
    const cases = [_]struct { age: i64, state: ?model.ObligationState, kept: bool }{
        .{ .age = 31 * day, .state = null, .kept = false },
        .{ .age = 31 * day, .state = .open, .kept = true },
        .{ .age = 31 * day, .state = .missed, .kept = true },
        .{ .age = 31 * day, .state = .satisfied, .kept = false },
        .{ .age = 31 * day, .state = .none, .kept = false },
        .{ .age = 29 * day, .state = null, .kept = true },
    };
    for (cases, 1..) |case, i| {
        var item = fixture(i, 1);
        item.peer_fingerprint = @splat(@intCast(i));
        item.source_fingerprint = @splat(@intCast(i));
        // What the clock said makes no difference to a client.
        item.observed_wall_seconds = if (i % 2 == 0) 1 else now - day;
        if (case.state != null) {
            item.left = 0;
            item.flags.completion_transition = true;
        }
        try setRunning(store, now - case.age);
        _ = try applyBatch(store, &.{item}, testing_options, now);
        const state = case.state orelse continue;
        var tx = try store.write();
        defer tx.deinit();
        var snatches = try model.Snatches.scanIndex(&tx, 0, .{}, .{ .reverse = true });
        defer snatches.deinit();
        var row = (try snatches.next()).?;
        row.obligation_state = state;
        try model.Snatches.update(&tx, row);
        try tx.commit();
    }
    {
        var tx = try store.write();
        defer tx.deinit();
        var policy = (try model.AnomalyPolicies.get(&tx, .{@as(i64, 1)})).?;
        policy.retention_seconds = 30 * day;
        try model.AnomalyPolicies.update(&tx, policy);
        try tx.commit();
    }
    // A clock that is years ahead removes addresses, which only checks need.
    try std.testing.expectEqual(@as(usize, 6), try sweepAll(target, .{ .now = 100 * now, .running = now - 2 * day }));
    // In steps of two, so it has to find its place again.
    try std.testing.expectEqual(@as(usize, 3), try sweepAll(target, .{ .now = now, .running = now }));
    var tx = try store.read();
    defer tx.deinit();
    for (cases, 1..) |case, i|
        try std.testing.expectEqual(case.kept, try model.Clients.exists(&tx, .{ 1, 1, @as([16]u8, @splat(@intCast(i))) }));
    try std.testing.expectEqual(@as(u64, 4), try model.Snatches.count(&tx));
}

test "the time the tracker has run goes on after a start and never back" {
    var fixture_store = try storage.TestStore.init(std.testing.allocator);
    defer fixture_store.deinit(std.testing.allocator);
    const store = &fixture_store.store;
    try seedIdentity(store, "running");
    const target: Target = .{ .records = store, .main = store };
    // A start that could not read more than 300 must not take time back.
    for ([_]i64{ 500, 300, 700 }, [_]i64{ 500, 500, 700 }, 1..) |running, expected, number| {
        var batch: Batch = .{ .allocator = std.testing.allocator };
        defer batch.deinit();
        {
            var tx = try store.read();
            defer tx.deinit();
            const policy = try batch_mod.Policy.load(&tx);
            _ = try batch.apply(.{ .records = &tx, .main = &tx }, policy, testing_options, fixture(number, number));
        }
        _ = try write(target, &batch, number, .{ .now = 1000, .running = running });
        var tx = try store.read();
        defer tx.deinit();
        try std.testing.expectEqual(expected, try runningSeconds(&tx));
        try std.testing.expectEqual(expected, (try model.Clients.collect(&tx, .{}))[0].seen_running);
    }
}

test "the time of the last activity follows a clock that was set back" {
    var fixture_store = try storage.TestStore.init(std.testing.allocator);
    defer fixture_store.deinit(std.testing.allocator);
    const store = &fixture_store.store;
    try seedIdentity(store, "clock");
    for ([_]i64{ 4_000_000_000, 1_800_000_000 }, 1..) |wall, number| {
        var item = fixture(number, number);
        item.observed_wall_seconds = wall;
        _ = try applyBatch(store, &.{item}, testing_options, wall);
        var tx = try store.read();
        defer tx.deinit();
        try std.testing.expectEqual(wall, (try model.UserTorrentTotalsTable.get(&tx, .{ 1, 1 })).?.last_activity_at);
    }
}

fn setRunning(store: *storage.Store, seconds: i64) !void {
    var tx = try store.write();
    defer tx.deinit();
    var raw: [8]u8 = undefined;
    std.mem.writeInt(i64, &raw, seconds, .little);
    try tx.putRaw(&running_key, &raw);
    try tx.commit();
}

fn sweepAll(target: Target, time: Time) !usize {
    var sweep: Sweep = .{};
    var removed: usize = 0;
    for (0..20) |_| {
        const step = try sweep.step(target, time, 2);
        removed += step.removed;
        if (step.finished) return removed;
    }
    return error.SweepNotFinished;
}

test "one member with thousands of clients keeps every one, and they count" {
    var fixture_store = try storage.TestStore.init(std.testing.allocator);
    defer fixture_store.deinit(std.testing.allocator);
    const store = &fixture_store.store;
    try seedIdentity(store, "Alice");
    const clients = 3000;
    var batch: Batch = .{ .allocator = std.testing.allocator };
    defer batch.deinit();
    var rejections: Rejections = .{};
    {
        var tx = try store.read();
        defer tx.deinit();
        const policy = try batch_mod.Policy.load(&tx);
        for (1..3) |round| for (0..clients) |i| {
            var item = fixture(round * clients + i, round);
            std.mem.writeInt(u64, item.peer_fingerprint[0..8], i, .little);
            item.event = if (round == 1) .started else .completed;
            item.uploaded = if (round == 1) 0 else i;
            item.left = if (round == 1) 1 else 0;
            _ = try reduce(&batch, .{ .records = &tx, .main = &tx }, policy, testing_options, item, &rejections);
        };
    }
    try std.testing.expectEqual(0, rejections.count);
    try std.testing.expectEqual(clients, batch.size());
    try std.testing.expectEqual(clients, batch.listed);
    var urgent = try batch.takeUrgent();
    defer urgent.deinit();
    try std.testing.expectEqual(clients, urgent.size());
    try std.testing.expectEqual(0, batch.clients + batch.listed);
    _ = try write(.{ .records = store, .main = store }, &urgent, 1, .{ .now = 1100, .running = 1 });
    var tx = try store.read();
    defer tx.deinit();
    try std.testing.expectEqual(clients, try model.Clients.count(&tx));
    try std.testing.expectEqual(clients, try model.Snatches.count(&tx));
    try std.testing.expectEqual(clients * (clients - 1) / 2, (try model.UserTotalsTable.get(&tx, .{@as(i64, 1)})).?.raw_uploaded);
}

/// Both files, as by a process that knows nothing of earlier attempts.
fn write(target: Target, batch: *const Batch, number: u64, time: Time) !Result {
    var attempted: ?Result = null;
    const result = try writeRecords(target, batch, number, time, &attempted);
    if (hasEvidence(target, batch)) try writeMain(target, batch, number);
    return result;
}

test "a batch that is tried again is recognised in both files" {
    var main_fixture = try storage.TestStore.init(std.testing.allocator);
    defer main_fixture.deinit(std.testing.allocator);
    var records_fixture = try storage.TestStore.init(std.testing.allocator);
    defer records_fixture.deinit(std.testing.allocator);
    const main = &main_fixture.store;
    const records = &records_fixture.store;
    try seedIdentity(main, "Alice");
    const target: Target = .{ .records = records, .main = main, .partition = 1 };
    var batch: Batch = .{ .allocator = std.testing.allocator };
    defer batch.deinit();
    var rejections: Rejections = .{};
    {
        var tx = try records.read();
        defer tx.deinit();
        var main_tx = try main.read();
        defer main_tx.deinit();
        var first = fixture(1, 1);
        first.client_classification = .warned;
        const policy = try batch_mod.Policy.load(&main_tx);
        _ = try reduce(&batch, .{ .records = &tx, .main = &main_tx }, policy, testing_options, first, &rejections);
        var second = fixture(2, 2);
        second.uploaded += 50;
        _ = try reduce(&batch, .{ .records = &tx, .main = &main_tx }, policy, testing_options, second, &rejections);
    }
    // As after a commit whose outcome was not known, to one file or both.
    for (0..3) |_| try std.testing.expectEqual(2, (try write(target, &batch, 1, .{ .now = 1100, .running = 1 })).committed);
    {
        var tx = try main.read();
        defer tx.deinit();
        try std.testing.expectEqual(1, try anomalyCount(&tx, "client_claim_warning"));
        var part = try records.read();
        defer part.deinit();
        try std.testing.expectEqual(50, (try model.UserTotalsTable.get(&part, .{@as(i64, 1)})).?.raw_uploaded);
        try std.testing.expectEqual(null, try model.UserTotalsTable.get(&tx, .{@as(i64, 1)}));
    }
    // Another partition counts on its own.
    _ = try write(.{ .records = records, .main = main, .partition = 2 }, &batch, 1, .{ .now = 1100, .running = 1 });
    var tx = try main.read();
    defer tx.deinit();
    try std.testing.expectEqual(2, try anomalyCount(&tx, "client_claim_warning"));
}

test "evidence that cannot be written is left out" {
    var fixture_store = try storage.TestStore.init(std.testing.allocator);
    defer fixture_store.deinit(std.testing.allocator);
    const store = &fixture_store.store;
    try seedIdentity(store, "Alice");
    var batch: Batch = .{ .allocator = std.testing.allocator };
    defer batch.deinit();
    for ([_]i64{ 1, -1, 2 }, 1..) |credential, i| try batch.evidence.append(std.testing.allocator, .{
        .observation_id = @splat(@intCast(i)),
        .user_id = 1,
        .credential_id = credential,
        .kind = .principal_session_limit,
        .peer_fingerprint = @splat(1),
        .source_fingerprint = @splat(1),
        .observed_at = 1,
        .policy_generation = 1,
    });
    _ = try write(.{ .records = store, .main = store }, &batch, 1, .{ .now = 1, .running = 1 });
    var tx = try store.read();
    defer tx.deinit();
    try std.testing.expectEqual(2, try model.EvidenceEvents.count(&tx));
    try std.testing.expectEqual(1, try lastBatch(&tx));
}

test "an extreme deadline of an older version does not stop the accounting" {
    var fixture_store = try storage.TestStore.init(std.testing.allocator);
    defer fixture_store.deinit(std.testing.allocator);
    const store = &fixture_store.store;
    try seedIdentity(store, "Alice");
    {
        var tx = try store.write();
        defer tx.deinit();
        const never = std.math.maxInt(i64);
        _ = try model.SeedPolicies.insert(&tx, .{ .name = "old", .required_seed_seconds = 1, .deadline_seconds = never, .minimum_ratio_bp = 0, .completion_grace_seconds = never, .allowed_active_violations = 0 });
        _ = try model.TorrentSeedPolicies.insert(&tx, .{ .torrent_id = 1, .policy_id = 1 });
        try tx.commit();
    }
    var started = fixture(1, 1);
    started.event = .started;
    var completed = fixture(2, 2);
    completed.event = .completed;
    completed.left = 0;
    completed.uploaded += 50;
    const result = try applyBatch(store, &.{ started, completed }, testing_options, 1030);
    try std.testing.expectEqual(0, result.rejections.count);
    var tx = try store.read();
    defer tx.deinit();
    const snatch = (try model.Snatches.getUnique(&tx, 0, .{@as(i64, 1)})).?;
    try std.testing.expectEqual(std.math.maxInt(i64), snatch.deadline_at.?);
    try std.testing.expectEqual(1, (try model.UserTotalsTable.get(&tx, .{@as(i64, 1)})).?.snatches);
}

test "a user whose record cannot be written does not hold up the others" {
    var fixture_store = try storage.TestStore.init(std.testing.allocator);
    defer fixture_store.deinit(std.testing.allocator);
    const store = &fixture_store.store;
    try seedIdentity(store, "first");
    {
        var tx = try store.write();
        defer tx.deinit();
        for ([_][]const u8{ "second", "third" }) |name| _ = try model.createUser(&tx, .{ .name = name, .created_at = 1 });
        _ = try model.Torrents.insert(&tx, .{ .info_hash = @splat(1), .size_bytes = 1, .access = .private, .created_at = 1, .updated_at = 1 });
        // Found only while writing.
        const totals = try model.UserTotalsTable.keyFor(.{@as(i64, 2)});
        try tx.putRaw(totals.bytes(), "damaged");
        const policy = try model.TorrentSeedPolicies.keyFor(.{@as(i64, 2)});
        try tx.putRaw(policy.bytes(), "damaged");
        try tx.commit();
    }
    var items: [6]observation_mod.Observation = undefined;
    for (&items, 0..) |*item, i| {
        item.* = fixture(i + 1, 1);
        item.principal_id = i / 2 + 1;
        item.torrent_id = i % 2 + 1;
        item.left = 0;
        item.flags.completion_transition = true;
    }
    const result = try applyBatch(store, &items, testing_options, 1100);
    // The damaged policy costs each user torrent 2, the damaged totals cost
    // user 2 the other one as well.
    try std.testing.expectEqual(@as(usize, 2), result.committed);
    try std.testing.expectEqual(@as(usize, 4), result.rejections.count);
    try std.testing.expect(result.rejections.last.?.damaged);
    var tx = try store.read();
    defer tx.deinit();
    for ([_]i64{ 1, 3 }) |user_id| {
        try std.testing.expectEqual(@as(i64, 1), (try model.UserTotalsTable.get(&tx, .{user_id})).?.snatches);
        try std.testing.expectEqual(@as(usize, 1), (try model.UserTorrentTotalsTable.collect(&tx, .{user_id})).len);
    }
    try std.testing.expectEqual(@as(usize, 0), (try model.UserTorrentTotalsTable.collect(&tx, .{@as(i64, 2)})).len);
}
