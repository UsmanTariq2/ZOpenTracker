const std = @import("std");
const observation_mod = @import("observation.zig");
const reducer = @import("reducer.zig");
const storage = @import("../storage/control_store.zig");
const model = storage.model;
const Tx = storage.Tx;

pub const max_batch_observations: usize = 4096;

pub const BatchResult = struct {
    committed: usize = 0,
    duplicates: usize = 0,
    stale: usize = 0,
    baselines: usize = 0,
    updates: usize = 0,
    resets: usize = 0,
    snatches: usize = 0,
    evidence: usize = 0,
    /// Records that can never be stored. They are left out of the batch.
    rejected: usize = 0,
    /// The last of them, or the last that met damaged data.
    rejection: ?Rejection = null,

    fn reject(self: *BatchResult, observation: observation_mod.Observation, reason: []const u8, damaged: bool) void {
        self.rejected += 1;
        if (self.rejection) |kept| if (kept.damaged and !damaged) return;
        self.rejection = .{
            .user_id = observation.principal_id,
            .torrent_id = observation.torrent_id,
            .reason = reason,
            .damaged = damaged,
        };
    }
};

pub const Rejection = struct {
    user_id: u64,
    torrent_id: u64,
    reason: []const u8,
    /// The database is damaged; the announce itself was fine.
    damaged: bool,
};

pub const PruneResult = struct {
    anomalies: usize = 0,
    direct_events: usize = 0,
    source_history: usize = 0,

    pub fn total(self: PruneResult) usize {
        return self.anomalies + self.direct_events + self.source_history;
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
    if (maximum_rows == 0 or maximum_rows > max_batch_observations)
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
    std.mem.sort(model.Anomaly, candidates.items, {}, struct {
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

    var remaining = maximum_rows - result.anomalies;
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
        remaining -= result.direct_events;
    }
    if (remaining != 0) {
        var expired: std.ArrayList(model.IpHistory) = .empty;
        var rows = try model.IpHistoryTable.scanIndex(&tx, 2, .{}, .{});
        defer rows.deinit();
        while (expired.items.len < remaining) {
            const row = try rows.next() orelse break;
            if (row.last_seen_at >= cutoff) break;
            try expired.append(tx.allocator(), row);
        }
        for (expired.items) |row| try model.IpHistoryTable.deleteRow(&tx, row);
        result.source_history = expired.items.len;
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
        .target_id = std.math.cast(i64, rejection.user_id) orelse 0,
        .success = false,
        .detail_json = detail,
    });
    try tx.commit();
}

const LoadedSession = struct {
    row: model.AccountingSession,
    user_id: u64,
    torrent_id: u64,
    state: reducer.SessionState,
};

const SeedPolicySnapshot = struct {
    required_seed_seconds: u64,
    minimum_ratio_bp: u32,
    completion_grace_seconds: u64,
    deadline_seconds: u64,
    allowed_active_violations: u32,
};

const EvidencePolicy = struct {
    maximum_upload_bytes_per_second: u64,
    maximum_download_bytes_per_second: u64,
    large_baseline_bytes: u64,
    identity_window_seconds: u64,
    maximum_keys_per_peer: u32,
    maximum_sources_per_credential: u32,
};

/// Applies a batch in one write transaction: after a return every observation
/// is durable, except records that can never be stored, which are counted as
/// rejected. An error means that nothing was stored and the batch must be
/// retried: it is about the store, never about one record.
pub fn applyBatch(
    store: *storage.Store,
    observations: []const observation_mod.Observation,
    options: reducer.Options,
    committed_at: i64,
) !BatchResult {
    if (observations.len > max_batch_observations)
        return error.AccountingBatchTooLarge;
    if (committed_at < 0) return error.InvalidCommitTime;
    // Bad records are rare, so savepoints are used only after one was found.
    return try applyAll(store, observations, options, committed_at, false) orelse
        (try applyAll(store, observations, options, committed_at, true)).?;
}

/// Null when a record failed and `isolate` is false.
fn applyAll(
    store: *storage.Store,
    observations: []const observation_mod.Observation,
    options: reducer.Options,
    committed_at: i64,
    isolate: bool,
) !?BatchResult {
    var tx = try store.write();
    defer tx.deinit();
    const evidence_policy = try loadEvidencePolicy(&tx);
    var result: BatchResult = .{};
    for (observations) |observation| {
        // Cheap, because any user can send these.
        if (observation.flags.direct_evidence == .none and !reducer.usableCounters(observation)) {
            result.reject(observation, "counter_out_of_range", false);
            continue;
        }
        const disposition = if (isolate) isolated: {
            var savepoint = try store.savepoint(&tx);
            defer savepoint.deinit();
            const applied = applyOne(&savepoint, observation, options, evidence_policy, committed_at) catch |err| {
                try requireRecordError(err);
                result.reject(observation, @errorName(err), isDamage(err));
                continue;
            };
            try savepoint.commit();
            break :isolated applied;
        } else applyOne(&tx, observation, options, evidence_policy, committed_at) catch |err| {
            try requireRecordError(err);
            return null;
        };
        switch (disposition) {
            .duplicate => result.duplicates += 1,
            .stale => {
                result.committed += 1;
                result.stale += 1;
            },
            .baseline => {
                result.committed += 1;
                result.baselines += 1;
            },
            .update => |snatch| {
                result.committed += 1;
                result.updates += 1;
                result.snatches += @intFromBool(snatch);
            },
            .reset => {
                result.committed += 1;
                result.resets += 1;
            },
            .evidence => {
                result.committed += 1;
                result.evidence += 1;
            },
        }
    }
    try tx.commit();
    return result;
}

/// Returns when `err` is about one record: it would fail in every retry.
/// Passes on errors of the store. There is no `else`, so a new error does not
/// compile until it is sorted into one of the two.
fn requireRecordError(err: ApplyError) !void {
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
        => |store_error| return store_error,
        error.Overflow,
        error.KeyTooLong,
        error.CorruptRecord,
        error.RecordTooLarge,
        error.ConstraintViolation,
        error.DuplicateKey,
        error.UniqueViolation,
        error.CorruptIndex,
        error.RowNotFound,
        error.AccountingOverflow,
        error.InvalidStoredAccountingValue,
        error.InvalidEvidenceKind,
        error.AccountingValueOutOfRange,
        error.ForeignKeyViolation,
        error.AccountingIdentityConflict,
        error.InvalidObservationIdentity,
        error.SessionIdentityMismatch,
        error.CounterEpochExhausted,
        error.MultiplierOutOfRange,
        error.InvalidSeedInterval,
        error.InvalidStoredSeedInterval,
        error.InvalidStoredSeedCoverage,
        error.InvalidEvidenceCount,
        error.InvalidSeedPolicyRecord,
        => {},
    }
}

/// Stored data that no announce can cause.
fn isDamage(err: ApplyError) bool {
    return switch (err) {
        error.CorruptRecord,
        error.CorruptIndex,
        error.RowNotFound,
        error.InvalidStoredAccountingValue,
        error.InvalidStoredSeedInterval,
        error.InvalidStoredSeedCoverage,
        => true,
        else => false,
    };
}

const ApplyError = @typeInfo(@typeInfo(@TypeOf(applyOne)).@"fn".return_type.?).error_union.error_set;

const Applied = union(enum) {
    duplicate,
    stale,
    baseline,
    update: bool,
    reset,
    evidence,
};

/// Foreign keys: every accounting row references an existing user and
/// torrent.
fn requireIdentity(tx: *Tx, observation: observation_mod.Observation) !void {
    if (!try model.Users.exists(tx, .{try toI64(observation.principal_id)}))
        return error.ForeignKeyViolation;
    if (!try model.Torrents.exists(tx, .{try toI64(observation.torrent_id)}))
        return error.ForeignKeyViolation;
}

fn applyOne(
    tx: *Tx,
    observation: observation_mod.Observation,
    options: reducer.Options,
    evidence_policy: EvidencePolicy,
    committed_at: i64,
) !Applied {
    if (observation.flags.direct_evidence != .none)
        return if (try recordDirectEvidence(tx, observation))
            .evidence
        else
            .duplicate;
    if (try model.Ledger.getUnique(tx, 0, .{observation.observation_id}) != null)
        return .duplicate;
    try requireIdentity(tx, observation);

    const process_epoch = std.mem.readInt(
        u64,
        observation.observation_id[0..8],
        .big,
    );
    const loaded = try loadSession(tx, observation.session_tag);
    if (loaded) |existing| {
        if (existing.user_id != observation.principal_id or
            existing.torrent_id != observation.torrent_id)
            return error.AccountingIdentityConflict;
    }
    var siblings: Siblings = .{};
    try siblings.load(tx, observation);
    var reduction = try reducer.reduceShared(
        if (loaded) |existing| existing.state else null,
        if (loaded) |existing| existing.row.first_seen_at else 0,
        siblings.states[0..siblings.len],
        observation,
        options,
    );
    const session_seed_seconds = reduction.seed_seconds_delta;
    if (session_seed_seconds != 0) {
        reduction.seed_seconds_delta = try creditSeedCoverage(
            tx,
            observation,
            process_epoch,
            session_seed_seconds,
        );
    }

    var session_id: i64 = if (loaded) |existing| existing.row.id else 0;
    if (reduction.disposition != .stale) {
        if (loaded) |existing| {
            try updateSession(tx, existing.row, reduction.next);
        } else {
            session_id = try insertSession(tx, observation, reduction.next);
        }
    }

    const held_credit = if (observation.flags.hold_credit)
        reduction.credited_upload_delta
    else
        0;
    if (held_credit != 0) reduction.credited_upload_delta = 0;
    try insertLedger(tx, observation, session_id, reduction, committed_at);
    if (held_credit != 0)
        try recordHeldCredit(tx, observation, held_credit);
    try recordSource(tx, observation, session_id);
    try recordAnomalies(
        tx,
        observation,
        session_id,
        if (loaded) |existing| existing.state else null,
        reduction,
        evidence_policy,
    );
    if (reduction.disposition != .stale) {
        try updateAggregates(
            tx,
            observation,
            session_id,
            reduction,
            session_seed_seconds - reduction.repeated_seed_seconds,
            siblings.ids[0..siblings.len],
        );
    }

    return switch (reduction.disposition) {
        .stale => .stale,
        .baseline => .baseline,
        .update => .{ .update = reduction.snatch },
        .counter_reset => .reset,
    };
}

fn recordDirectEvidence(
    tx: *Tx,
    observation: observation_mod.Observation,
) !bool {
    const kind_tag = @tagName(observation.flags.direct_evidence);
    const kind = std.meta.stringToEnum(model.EvidenceKind, kind_tag) orelse
        return error.InvalidEvidenceKind;
    if (try model.EvidenceEvents.exists(tx, .{observation.observation_id}))
        return false;
    try requireIdentity(tx, observation);
    _ = try model.EvidenceEvents.insert(tx, .{
        .observation_id = observation.observation_id,
        .user_id = try toI64(observation.principal_id),
        .torrent_id = try toI64(observation.torrent_id),
        .credential_id = try toI64(observation.credential_id),
        .kind = kind,
        .peer_fingerprint = observation.peer_fingerprint,
        .source_fingerprint = observation.source_fingerprint,
        .observed_at = observation.observed_wall_seconds,
        .policy_generation = try toI64(observation.policy_generation),
    });
    try upsertAnomaly(
        tx,
        observation,
        null,
        kind_tag,
        directEvidenceSeverity(observation.flags.direct_evidence),
        directEvidenceDetail(observation.flags.direct_evidence),
    );
    return true;
}

fn directEvidenceSeverity(evidence: observation_mod.DirectEvidence) i64 {
    return switch (evidence) {
        .none => unreachable,
        .principal_minimum_interval, .principal_rate_limit => 15,
        .invalid_completion => 20,
        .principal_source_prefix_limit => 25,
        .principal_session_limit,
        .principal_leech_torrent_limit,
        .principal_seed_torrent_limit,
        .principal_torrent_session_limit,
        => 20,
    };
}

fn directEvidenceDetail(evidence: observation_mod.DirectEvidence) []const u8 {
    return switch (evidence) {
        .none => unreachable,
        .principal_session_limit => "{\"detail\":\"principal_session_limit_rejected\"}",
        .principal_leech_torrent_limit => "{\"detail\":\"principal_leech_torrent_limit_rejected\"}",
        .principal_seed_torrent_limit => "{\"detail\":\"principal_seed_torrent_limit_rejected\"}",
        .principal_torrent_session_limit => "{\"detail\":\"principal_torrent_session_limit_rejected\"}",
        .principal_source_prefix_limit => "{\"detail\":\"principal_source_prefix_limit_rejected\"}",
        .principal_rate_limit => "{\"detail\":\"principal_rate_limit_rejected\"}",
        .principal_minimum_interval => "{\"detail\":\"principal_minimum_interval_rejected\"}",
        .invalid_completion => "{\"detail\":\"completed_event_with_nonzero_left_rejected\"}",
    };
}

fn loadEvidencePolicy(tx: *Tx) !EvidencePolicy {
    const policy = try model.AnomalyPolicies.get(tx, .{@as(i64, 1)}) orelse
        return error.AnomalyPolicyNotFound;
    return .{
        .maximum_upload_bytes_per_second = try fromI64(policy.maximum_upload_bytes_per_second),
        .maximum_download_bytes_per_second = try fromI64(policy.maximum_download_bytes_per_second),
        .large_baseline_bytes = try fromI64(policy.large_baseline_bytes),
        .identity_window_seconds = try fromI64(policy.identity_window_seconds),
        .maximum_keys_per_peer = std.math.cast(u32, policy.maximum_keys_per_peer) orelse
            return error.InvalidAnomalyPolicy,
        .maximum_sources_per_credential = std.math.cast(u32, policy.maximum_sources_per_credential) orelse
            return error.InvalidAnomalyPolicy,
    };
}

fn loadSession(tx: *Tx, session_tag: [16]u8) !?LoadedSession {
    const row = try model.Sessions.getUnique(tx, 0, .{session_tag}) orelse return null;
    return .{
        .row = row,
        .user_id = try fromI64(row.user_id),
        .torrent_id = try fromI64(row.torrent_id),
        .state = try sessionStateOf(row),
    };
}

/// The most recent sessions of the same client under other announce keys.
/// Every announce raises the newest of them, so a few are enough, however many
/// keys a client invents.
const Siblings = struct {
    const capacity = 8;
    states: [capacity]reducer.SessionState = undefined,
    ids: [capacity]i64 = undefined,
    len: usize = 0,

    fn load(self: *Siblings, tx: *Tx, observation: observation_mod.Observation) !void {
        var rows = try model.Sessions.scanIndex(tx, 2, .{
            try toI64(observation.principal_id),
            try toI64(observation.torrent_id),
            observation.peer_fingerprint,
        }, .{ .reverse = true });
        defer rows.deinit();
        while (self.len < capacity) {
            const row = try rows.next() orelse break;
            if (std.mem.eql(u8, &row.private_session_tag, &observation.session_tag)) continue;
            self.states[self.len] = try sessionStateOf(row);
            self.ids[self.len] = row.id;
            self.len += 1;
        }
    }
};

fn sessionStateOf(row: model.AccountingSession) !reducer.SessionState {
    return .{
        .process_epoch = try fromI64(row.process_epoch),
        .session_tag = row.private_session_tag,
        .session_incarnation = try fromI64(row.session_incarnation),
        .last_sequence = try fromI64(row.last_sequence),
        .counter_epoch = try fromI64(row.counter_epoch),
        .last_uploaded = try fromI64(row.last_uploaded),
        .last_downloaded = try fromI64(row.last_downloaded),
        .last_left = try fromI64(row.last_left),
        .last_monotonic_seconds = try fromI64(row.last_monotonic_seconds),
        .last_wall_seconds = row.last_seen_at,
        .completed_in_epoch = row.completed_in_epoch,
        .epoch_downloaded = try fromI64(row.epoch_downloaded),
        .stopped = row.state == .stopped,
    };
}

fn applySessionState(row: *model.AccountingSession, state: reducer.SessionState) !void {
    row.process_epoch = try toI64(state.process_epoch);
    row.session_incarnation = try toI64(state.session_incarnation);
    row.counter_epoch = try toI64(state.counter_epoch);
    row.last_sequence = try toI64(state.last_sequence);
    row.last_uploaded = try toI64(state.last_uploaded);
    row.last_downloaded = try toI64(state.last_downloaded);
    row.last_left = try toI64(state.last_left);
    row.last_seen_at = state.last_wall_seconds;
    row.stopped_at = if (state.stopped) state.last_wall_seconds else null;
    row.state = sessionState(state);
    row.last_monotonic_seconds = try toI64(state.last_monotonic_seconds);
    row.completed_in_epoch = state.completed_in_epoch;
    row.epoch_downloaded = try toI64(state.epoch_downloaded);
}

fn insertSession(
    tx: *Tx,
    observation: observation_mod.Observation,
    state: reducer.SessionState,
) !i64 {
    var row: model.AccountingSession = .{
        .process_epoch = 0,
        .private_session_tag = state.session_tag,
        .user_id = try toI64(observation.principal_id),
        .torrent_id = try toI64(observation.torrent_id),
        .peer_fingerprint = observation.peer_fingerprint,
        .announce_key = observation.announce_key,
        .first_seen_at = state.last_wall_seconds,
        .last_seen_at = state.last_wall_seconds,
        .state = .leecher,
    };
    try applySessionState(&row, state);
    const stored = try model.Sessions.insert(tx, row);
    return stored.id;
}

fn updateSession(
    tx: *Tx,
    existing: model.AccountingSession,
    state: reducer.SessionState,
) !void {
    var row = existing;
    try applySessionState(&row, state);
    try model.Sessions.update(tx, row);
}

fn insertLedger(
    tx: *Tx,
    observation: observation_mod.Observation,
    session_id: i64,
    reduction: reducer.Reduction,
    committed_at: i64,
) !void {
    _ = try model.Ledger.insert(tx, .{
        .observed_at = observation.observed_wall_seconds,
        .committed_at = committed_at,
        .user_id = try toI64(observation.principal_id),
        .torrent_id = try toI64(observation.torrent_id),
        .session_id = if (session_id == 0) null else session_id,
        .kind = ledgerKind(observation, reduction),
        .raw_upload_delta = try toI64(reduction.raw_upload_delta),
        .raw_download_delta = try toI64(reduction.raw_download_delta),
        .credited_upload_delta = try toI64(reduction.credited_upload_delta),
        .charged_download_delta = try toI64(reduction.charged_download_delta),
        .seed_seconds_delta = try toI64(reduction.seed_seconds_delta),
        .source_observation_id = observation.observation_id,
        .policy_generation = try toI64(observation.policy_generation),
        .detail_code = if (reduction.counter_reset_anomaly)
            "counter_reset"
        else if (reduction.time_regression_anomaly)
            "monotonic_time_regression"
        else
            null,
    });
}

fn recordHeldCredit(
    tx: *Tx,
    observation: observation_mod.Observation,
    amount: u64,
) !void {
    _ = try model.HeldCredits.insert(tx, .{
        .source_observation_id = observation.observation_id,
        .user_id = try toI64(observation.principal_id),
        .torrent_id = try toI64(observation.torrent_id),
        .amount = try toI64(amount),
        .policy_generation = try toI64(observation.policy_generation),
        .held_at = observation.observed_wall_seconds,
        .state = .held,
    });
}

fn recordSource(
    tx: *Tx,
    observation: observation_mod.Observation,
    session_id: i64,
) !void {
    const user_id = try toI64(observation.principal_id);
    const session: ?i64 = if (session_id == 0) null else session_id;
    const family: i64 = if (observation.source_family == .v4) 4 else 6;
    if (session != null) {
        if (try model.IpHistoryTable.getUnique(tx, 0, .{
            user_id,
            session,
            family,
            observation.source_fingerprint,
        })) |existing| {
            var row = existing;
            row.last_seen_at = @max(row.last_seen_at, observation.observed_wall_seconds);
            try model.IpHistoryTable.update(tx, row);
            return;
        }
    }
    _ = try model.IpHistoryTable.insert(tx, .{
        .user_id = user_id,
        .session_id = session,
        .family = family,
        .address_fingerprint = observation.source_fingerprint,
        .first_seen_at = observation.observed_wall_seconds,
        .last_seen_at = observation.observed_wall_seconds,
        .credential_id = try toI64(observation.credential_id),
    });
}

fn recordAnomalies(
    tx: *Tx,
    observation: observation_mod.Observation,
    session_id: i64,
    previous: ?reducer.SessionState,
    reduction: reducer.Reduction,
    policy: EvidencePolicy,
) !void {
    const session: ?i64 = session_id;
    if (reduction.counter_reset_anomaly)
        try upsertAnomaly(tx, observation, session, "counter_reset", 30, "{\"detail\":\"counter_reset\"}");
    if (reduction.time_regression_anomaly)
        try upsertAnomaly(tx, observation, session, "monotonic_time_regression", 20, "{\"detail\":\"monotonic_time_regression\"}");
    if (reduction.disposition == .stale)
        try upsertAnomaly(tx, observation, session, "stale_sequence", 15, "{\"detail\":\"stale_session_sequence\"}");
    if (observation.client_classification == .warned)
        try upsertAnomaly(tx, observation, session, "client_claim_warning", 10, "{\"detail\":\"spoofable_client_claim\"}");
    if (policy.large_baseline_bytes != 0 and
        reduction.disposition == .baseline and
        (observation.uploaded >= policy.large_baseline_bytes or
            observation.downloaded >= policy.large_baseline_bytes))
        try upsertAnomaly(tx, observation, session, "large_baseline", 20, "{\"detail\":\"large_uncredited_baseline\"}");

    if (previous) |prior| {
        if (observation.event == .started and !prior.stopped)
            try upsertAnomaly(tx, observation, session, "unexpected_started", 10, "{\"detail\":\"started_while_session_active\"}");
        if (observation.event == .completed and
            prior.completed_in_epoch and !reduction.snatch)
            try upsertAnomaly(tx, observation, session, "duplicate_completion", 10, "{\"detail\":\"completion_already_recorded\"}");
        if (prior.stopped and observation.event != .started and
            observation.event != .stopped)
            try upsertAnomaly(tx, observation, session, "ghost_reappearance", 25, "{\"detail\":\"stopped_session_reappeared\"}");
        if (reduction.disposition == .update and
            reduction.raw_download_delta != 0 and
            observation.left > prior.last_left)
            try upsertAnomaly(tx, observation, session, "left_counter_mismatch", 20, "{\"detail\":\"left_increased_with_download\"}");
    }
    if (reduction.disposition == .update) {
        // Reports of two sockets can overtake each other on the way here.
        const socket_delay_seconds = 60;
        const elapsed = if (reduction.counted_from_seconds) |from|
            observation.observed_monotonic_seconds -| from +| socket_delay_seconds
        else if (previous) |prior|
            observation.observed_monotonic_seconds -| prior.last_monotonic_seconds
        else
            0;
        if (elapsed != 0) {
            if (exceedsRate(reduction.raw_upload_delta, elapsed, policy.maximum_upload_bytes_per_second))
                try upsertAnomaly(tx, observation, session, "upload_speed_envelope", 35, "{\"detail\":\"upload_delta_above_envelope\"}");
            if (exceedsRate(reduction.raw_download_delta, elapsed, policy.maximum_download_bytes_per_second))
                try upsertAnomaly(tx, observation, session, "download_speed_envelope", 35, "{\"detail\":\"download_delta_above_envelope\"}");
        }
    }

    const cutoff = @max(
        @as(i64, 0),
        observation.observed_wall_seconds -
            @min(
                observation.observed_wall_seconds,
                @as(i64, @intCast(policy.identity_window_seconds)),
            ),
    );
    if (policy.maximum_keys_per_peer != 0 and
        observation.flags.inserted_session and
        try distinctPeerKeys(tx, observation, cutoff) > policy.maximum_keys_per_peer)
        try upsertAnomaly(tx, observation, session, "peer_key_churn", 25, "{\"detail\":\"peer_exceeded_distinct_key_window\"}");
    if (policy.maximum_sources_per_credential != 0 and
        try distinctCredentialSources(tx, observation, cutoff) > policy.maximum_sources_per_credential)
        try upsertAnomaly(tx, observation, session, "credential_source_churn", 30, "{\"detail\":\"credential_exceeded_source_window\"}");
}

/// Coalesces into the newest open anomaly of the same identity and kind,
/// or opens a new case.
fn upsertAnomaly(
    tx: *Tx,
    observation: observation_mod.Observation,
    session_id: ?i64,
    kind: []const u8,
    severity: i64,
    evidence: []const u8,
) !void {
    const user_id = try toI64(observation.principal_id);
    const torrent_id: ?i64 = try toI64(observation.torrent_id);
    var newest = try model.Anomalies.scanIndex(
        tx,
        2,
        .{ user_id, torrent_id, session_id, kind, model.AnomalyState.open },
        .{ .reverse = true },
    );
    defer newest.deinit();
    if (try newest.next()) |existing| {
        var row = existing;
        row.severity = @max(row.severity, severity);
        row.evidence_json = evidence;
        row.last_seen_at = @max(row.last_seen_at, observation.observed_wall_seconds);
        if (row.count != std.math.maxInt(i64)) row.count += 1;
        row.score_dirty = true;
        try model.Anomalies.update(tx, row);
        return;
    }
    _ = try model.Anomalies.insert(tx, .{
        .user_id = user_id,
        .torrent_id = torrent_id,
        .session_id = session_id,
        .kind = kind,
        .severity = severity,
        .evidence_json = evidence,
        .first_seen_at = observation.observed_wall_seconds,
        .last_seen_at = observation.observed_wall_seconds,
        .state = .open,
    });
}

fn distinctPeerKeys(
    tx: *Tx,
    observation: observation_mod.Observation,
    cutoff: i64,
) !u32 {
    const user_id = try toI64(observation.principal_id);
    const torrent_id = try toI64(observation.torrent_id);
    var keys: std.AutoHashMapUnmanaged(i64, void) = .empty;
    var rows = try model.Sessions.scanIndexFrom(
        tx,
        2,
        .{ user_id, torrent_id, observation.peer_fingerprint },
        .{ user_id, torrent_id, observation.peer_fingerprint, cutoff },
        .{},
    );
    defer rows.deinit();
    while (try rows.next()) |row| try keys.put(tx.allocator(), row.announce_key, {});
    return std.math.cast(u32, keys.count()) orelse error.InvalidEvidenceCount;
}

fn distinctCredentialSources(
    tx: *Tx,
    observation: observation_mod.Observation,
    cutoff: i64,
) !u32 {
    const credential: ?i64 = try toI64(observation.credential_id);
    var sources: std.AutoHashMapUnmanaged([16]u8, void) = .empty;
    var rows = try model.IpHistoryTable.scanIndexFrom(
        tx,
        1,
        .{credential},
        .{ credential, cutoff },
        .{},
    );
    defer rows.deinit();
    while (try rows.next()) |row| try sources.put(tx.allocator(), row.address_fingerprint, {});
    return std.math.cast(u32, sources.count()) orelse error.InvalidEvidenceCount;
}

/// Totals stop at the largest value they can hold.
fn addTotal(value: i64, delta: u64) !i64 {
    return value +| try toI64(delta);
}

fn updateAggregates(
    tx: *Tx,
    observation: observation_mod.Observation,
    session_id: i64,
    reduction: reducer.Reduction,
    session_seed_seconds: u64,
    sibling_ids: []const i64,
) !void {
    const user_id = try toI64(observation.principal_id);
    const torrent_id = try toI64(observation.torrent_id);
    const snatch_delta: u64 = @intFromBool(reduction.snatch);
    if (try model.UserTotalsTable.get(tx, .{user_id})) |existing| {
        var totals = existing;
        totals.raw_uploaded = try addTotal(totals.raw_uploaded, reduction.raw_upload_delta);
        totals.raw_downloaded = try addTotal(totals.raw_downloaded, reduction.raw_download_delta);
        totals.credited_uploaded = try addTotal(totals.credited_uploaded, reduction.credited_upload_delta);
        totals.charged_downloaded = try addTotal(totals.charged_downloaded, reduction.charged_download_delta);
        totals.seed_seconds = try addTotal(totals.seed_seconds, reduction.seed_seconds_delta);
        totals.snatches = try addTotal(totals.snatches, snatch_delta);
        totals.updated_at = observation.observed_wall_seconds;
        try model.UserTotalsTable.update(tx, totals);
    }

    if (try model.UserTorrentTotalsTable.get(tx, .{ user_id, torrent_id })) |existing| {
        var totals = existing;
        totals.raw_uploaded = try addTotal(totals.raw_uploaded, reduction.raw_upload_delta);
        totals.raw_downloaded = try addTotal(totals.raw_downloaded, reduction.raw_download_delta);
        totals.credited_uploaded = try addTotal(totals.credited_uploaded, reduction.credited_upload_delta);
        totals.charged_downloaded = try addTotal(totals.charged_downloaded, reduction.charged_download_delta);
        totals.seed_seconds = try addTotal(totals.seed_seconds, reduction.seed_seconds_delta);
        totals.snatches = try addTotal(totals.snatches, snatch_delta);
        totals.last_activity_at = observation.observed_wall_seconds;
        try model.UserTorrentTotalsTable.update(tx, totals);
    } else {
        _ = try model.UserTorrentTotalsTable.insert(tx, .{
            .user_id = user_id,
            .torrent_id = torrent_id,
            .raw_uploaded = try toI64(reduction.raw_upload_delta),
            .raw_downloaded = try toI64(reduction.raw_download_delta),
            .credited_uploaded = try toI64(reduction.credited_upload_delta),
            .charged_downloaded = try toI64(reduction.charged_download_delta),
            .seed_seconds = try toI64(reduction.seed_seconds_delta),
            .snatches = try toI64(snatch_delta),
            .last_activity_at = observation.observed_wall_seconds,
        });
    }

    if (reduction.snatch) {
        const seed_policy = try loadSeedPolicy(tx, observation.torrent_id);
        const has_obligation = if (seed_policy) |selected|
            selected.required_seed_seconds != 0 or
                selected.minimum_ratio_bp != 0
        else
            false;
        const grace_until: ?i64 = if (seed_policy) |selected|
            try addWallSeconds(
                observation.observed_wall_seconds,
                selected.completion_grace_seconds,
            )
        else
            null;
        const deadline_at: ?i64 = if (seed_policy) |selected|
            try addWallSeconds(
                observation.observed_wall_seconds,
                @max(
                    selected.completion_grace_seconds,
                    selected.deadline_seconds,
                ),
            )
        else
            null;
        _ = try model.Snatches.insert(tx, .{
            .user_id = user_id,
            .torrent_id = torrent_id,
            .session_id = session_id,
            .completed_at = observation.observed_wall_seconds,
            .downloaded_in_epoch = try toI64(reduction.next.epoch_downloaded),
            .obligation_state = if (has_obligation) .open else .none,
            .deadline_at = deadline_at,
            .required_seed_seconds = if (seed_policy) |selected|
                try toI64(selected.required_seed_seconds)
            else
                0,
            .required_ratio_bp = if (seed_policy) |selected| selected.minimum_ratio_bp else 0,
            .grace_until = grace_until,
            .policy_generation = try toI64(observation.policy_generation),
            .allowed_active_violations = if (seed_policy) |selected|
                selected.allowed_active_violations
            else
                0,
        });
    }
    if (session_seed_seconds != 0) {
        // The client's newest snatch accrues its seeding, whichever of its
        // keys reported the completion.
        var latest = try newestSnatch(tx, session_id);
        for (sibling_ids) |sibling_id| {
            const snatch = try newestSnatch(tx, sibling_id) orelse continue;
            if (latest == null or snatch.id > latest.?.id) latest = snatch;
        }
        if (latest) |found| {
            var row = found;
            row.seed_seconds = try addTotal(row.seed_seconds, session_seed_seconds);
            try model.Snatches.update(tx, row);
        }
    }
}

fn newestSnatch(tx: *Tx, session_id: i64) !?model.Snatch {
    var latest: ?model.Snatch = null;
    var rows = try model.Snatches.scanIndex(tx, 0, .{session_id}, .{});
    defer rows.deinit();
    while (try rows.next()) |row| {
        if (latest == null or row.id > latest.?.id) latest = row;
    }
    return latest;
}

fn loadSeedPolicy(tx: *Tx, torrent_id: u64) !?SeedPolicySnapshot {
    const link = try model.TorrentSeedPolicies.get(tx, .{try toI64(torrent_id)}) orelse return null;
    const policy = try model.SeedPolicies.get(tx, .{link.policy_id}) orelse return null;
    if (!policy.enabled) return null;
    if (policy.required_seed_seconds < 0 or policy.minimum_ratio_bp < 0 or
        policy.minimum_ratio_bp > std.math.maxInt(u32) or
        policy.completion_grace_seconds < 0 or policy.deadline_seconds < 0 or
        policy.allowed_active_violations < 0 or
        policy.allowed_active_violations > std.math.maxInt(u32))
        return error.InvalidSeedPolicyRecord;
    return .{
        .required_seed_seconds = @intCast(policy.required_seed_seconds),
        .minimum_ratio_bp = @intCast(policy.minimum_ratio_bp),
        .completion_grace_seconds = @intCast(policy.completion_grace_seconds),
        .deadline_seconds = @intCast(policy.deadline_seconds),
        .allowed_active_violations = @intCast(policy.allowed_active_violations),
    };
}

fn exceedsRate(delta: u64, elapsed: u64, maximum: u64) bool {
    if (maximum == 0 or elapsed == 0) return false;
    const envelope = std.math.mul(u64, elapsed, maximum) catch
        std.math.maxInt(u64);
    return delta > envelope;
}

fn addWallSeconds(now: i64, seconds: u64) !i64 {
    if (now < 0 or seconds > std.math.maxInt(i64))
        return error.AccountingValueOutOfRange;
    return std.math.add(i64, now, @intCast(seconds)) catch
        return error.AccountingValueOutOfRange;
}

/// Merges the new seeding interval with every stored interval it overlaps
/// or touches and returns only the newly covered seconds, so overlapping
/// sessions of one principal never double-credit seed time.
fn creditSeedCoverage(
    tx: *Tx,
    observation: observation_mod.Observation,
    process_epoch: u64,
    session_seconds: u64,
) !u64 {
    const end_seconds = observation.observed_monotonic_seconds;
    if (session_seconds > end_seconds)
        return error.InvalidSeedInterval;
    const start_seconds = end_seconds - session_seconds;
    var merged_start = start_seconds;
    var merged_end = end_seconds;
    var existing_coverage: u64 = 0;
    const epoch = try toI64(process_epoch);
    const user_id = try toI64(observation.principal_id);
    const torrent_id = try toI64(observation.torrent_id);
    var overlapping: std.ArrayList(model.SeedCoverageInterval) = .empty;
    var rows = try model.SeedCoverage.scan(tx, .{ epoch, user_id, torrent_id }, .{});
    defer rows.deinit();
    while (try rows.next()) |row| {
        const start = try fromI64(row.start_monotonic_seconds);
        const end = try fromI64(row.end_monotonic_seconds);
        if (end <= start) return error.InvalidStoredSeedInterval;
        if (end < start_seconds or start > end_seconds) continue;
        existing_coverage = try std.math.add(u64, existing_coverage, end - start);
        merged_start = @min(merged_start, start);
        merged_end = @max(merged_end, end);
        try overlapping.append(tx.allocator(), row);
    }
    for (overlapping.items) |row| try model.SeedCoverage.deleteRow(tx, row);
    _ = try model.SeedCoverage.insert(tx, .{
        .process_epoch = epoch,
        .user_id = user_id,
        .torrent_id = torrent_id,
        .start_monotonic_seconds = try toI64(merged_start),
        .end_monotonic_seconds = try toI64(merged_end),
    });

    const merged_coverage = merged_end - merged_start;
    if (existing_coverage > merged_coverage)
        return error.InvalidStoredSeedCoverage;
    return merged_coverage - existing_coverage;
}

fn sessionState(state: reducer.SessionState) model.SessionState {
    if (state.stopped) return .stopped;
    return if (state.last_left == 0) .seeder else .leecher;
}

fn ledgerKind(
    observation: observation_mod.Observation,
    reduction: reducer.Reduction,
) []const u8 {
    if (reduction.disposition == .stale) return "stale";
    if (observation.event == .stopped)
        return if (observation.flags.removed_session)
            "stopped"
        else
            "endpoint_stopped";
    if (reduction.snatch) return "completion";
    return switch (reduction.disposition) {
        .baseline => "baseline",
        .update => "update",
        .counter_reset => "counter_reset",
        .stale => unreachable,
    };
}

fn toI64(value: u64) !i64 {
    if (value > std.math.maxInt(i64)) return error.AccountingValueOutOfRange;
    return @intCast(value);
}

fn fromI64(value: i64) !u64 {
    if (value < 0) return error.InvalidStoredAccountingValue;
    return @intCast(value);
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

test "batch writer is cumulative, idempotent, ordered, and transactional" {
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
    try std.testing.expectEqual(@as(usize, 1), first.snatches);

    const duplicate = try applyBatch(store, &.{completion}, testing_options, 1040);
    try std.testing.expectEqual(@as(usize, 1), duplicate.duplicates);
    try std.testing.expectEqual(@as(usize, 0), duplicate.committed);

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
    try std.testing.expectEqual(@as(usize, 1), second.stale);
    try std.testing.expectEqual(@as(usize, 4), second.committed);
    try std.testing.expectEqual(@as(usize, 1), second.resets);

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
        try std.testing.expectEqual(@as(u64, 7), try model.Ledger.count(&tx));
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
        const sessions = try model.Sessions.collect(&tx, .{});
        try std.testing.expectEqual(@as(usize, 1), sessions.len);
        try std.testing.expectEqual(model.SessionState.stopped, sessions[0].state);
        try std.testing.expectEqual(@as(i64, 6), sessions[0].last_sequence);
        try std.testing.expectEqual(@as(u64, 1), try model.IpHistoryTable.count(&tx));
        try std.testing.expectEqual(@as(i64, 1), try countAnomalies(&tx, "counter_reset", .open));
    }

    var valid = fixture(10, 1);
    valid.session_tag = @splat(10);
    valid.session_incarnation = 2;
    var invalid = fixture(11, 1);
    invalid.session_tag = @splat(11);
    invalid.session_incarnation = 3;
    invalid.torrent_id = 999;
    const mixed = try applyBatch(store, &.{ invalid, valid, invalid }, testing_options, 1080);
    try std.testing.expectEqual(@as(usize, 1), mixed.committed);
    try std.testing.expectEqual(@as(usize, 2), mixed.rejected);
    try std.testing.expectEqual(@as(u64, 999), mixed.rejection.?.torrent_id);
    var tx = try store.read();
    defer tx.deinit();
    try std.testing.expectEqual(@as(u64, 8), try model.Ledger.count(&tx));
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
        for ([_][2]i64{ .{ 1, 1000 }, .{ 1, 1001 }, .{ 190000, 190000 } }) |times| {
            _ = try model.IpHistoryTable.insert(&tx, .{
                .user_id = 1,
                .family = 6,
                .address_fingerprint = @splat(0),
                .first_seen_at = times[0],
                .last_seen_at = times[1],
            });
        }
        try tx.commit();
    }
    const first = try pruneEvidence(store, 200_000, 3);
    try std.testing.expectEqual(@as(usize, 2), first.anomalies);
    try std.testing.expectEqual(@as(usize, 1), first.source_history);
    try std.testing.expectEqual(@as(usize, 3), first.total());
    {
        var tx = try store.read();
        defer tx.deinit();
        try std.testing.expectEqual(@as(u64, 3), try model.Anomalies.count(&tx));
        try std.testing.expectEqual(@as(u64, 3), try model.ScoreContributions.count(&tx));
        try std.testing.expectEqual(@as(i64, 1), try countAnomalies(&tx, null, .open));
        try std.testing.expectEqual(@as(i64, 1), try countAnomalies(&tx, null, .reviewing));
    }
    const second = try pruneEvidence(store, 200_000, 1);
    try std.testing.expectEqual(@as(usize, 1), second.source_history);
    {
        var tx = try store.read();
        defer tx.deinit();
        try std.testing.expectEqual(@as(u64, 1), try model.IpHistoryTable.count(&tx));
    }
    try std.testing.expectError(error.InvalidPruneBatch, pruneEvidence(store, 200_000, 0));
    try store.integrityCheck(std.testing.allocator);
}

test "rejected announce evidence is durable idempotent and not accounting" {
    var fixture_store = try storage.TestStore.init(std.testing.allocator);
    defer fixture_store.deinit(std.testing.allocator);
    const store = &fixture_store.store;
    try seedIdentity(store, "rejected");
    var rejected = fixture(1, 1);
    rejected.flags.direct_evidence = .principal_session_limit;
    const first = try applyBatch(store, &.{ rejected, rejected }, testing_options, 1010);
    try std.testing.expectEqual(@as(usize, 1), first.evidence);
    try std.testing.expectEqual(@as(usize, 1), first.duplicates);
    {
        var tx = try store.read();
        defer tx.deinit();
        try std.testing.expectEqual(@as(u64, 0), try model.Ledger.count(&tx));
        try std.testing.expectEqual(@as(u64, 0), try model.Sessions.count(&tx));
    }
    var repeated = rejected;
    std.mem.writeInt(u64, repeated.observation_id[8..16], 2, .big);
    repeated.observed_wall_seconds += 1;
    const second = try applyBatch(store, &.{repeated}, testing_options, 1011);
    try std.testing.expectEqual(@as(usize, 1), second.evidence);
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
    for (try model.Ledger.collect(&tx, .{})) |entry|
        try std.testing.expectEqual(@as(i64, 0), entry.credited_upload_delta);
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
    const sessions = try model.Sessions.collect(&tx, .{});
    try std.testing.expectEqual(@as(usize, 1), sessions.len);
    try std.testing.expectEqual(@as(i64, 88), sessions[0].process_epoch);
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
    first_b.session_incarnation = 2;
    first_b.observed_monotonic_seconds = 150;
    var next_a = fixture(3, 2);
    next_a.left = 0;
    next_a.observed_monotonic_seconds = 200;
    var next_b = fixture(4, 2);
    next_b.left = 0;
    next_b.session_tag = @splat(2);
    next_b.session_incarnation = 2;
    next_b.observed_monotonic_seconds = 250;
    _ = try applyBatch(store, &.{ first_a, first_b, next_a, next_b }, testing_options, 1100);
    var tx = try store.read();
    defer tx.deinit();
    const totals = (try model.UserTorrentTotalsTable.get(&tx, .{ @as(i64, 1), @as(i64, 1) })).?;
    try std.testing.expectEqual(@as(i64, 150), totals.seed_seconds);
    const intervals = try model.SeedCoverage.collect(&tx, .{});
    try std.testing.expectEqual(@as(usize, 1), intervals.len);
    try std.testing.expectEqual(@as(i64, 100), intervals[0].start_monotonic_seconds);
    try std.testing.expectEqual(@as(i64, 250), intervals[0].end_monotonic_seconds);
    var seed_total: i64 = 0;
    for (try model.Ledger.collect(&tx, .{})) |entry| seed_total += entry.seed_seconds_delta;
    try std.testing.expectEqual(@as(i64, 150), seed_total);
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
        const key = try model.Sessions.pkKey((try model.Sessions.collect(&tx, .{}))[0]);
        try tx.putRaw(key.bytes(), "damaged");
        try tx.commit();
    }
    var unusable = fixture(3, 3);
    unusable.uploaded = std.math.maxInt(u64);
    const result = try applyBatch(store, &.{ fixture(2, 2), unusable }, testing_options, 1200);
    try std.testing.expectEqual(@as(usize, 2), result.rejected);
    try std.testing.expect(result.rejection.?.damaged);
    try std.testing.expectEqualStrings("CorruptRecord", result.rejection.?.reason);
    const usual = try applyBatch(store, &.{unusable}, testing_options, 1300);
    try std.testing.expect(!usual.rejection.?.damaged);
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
    try std.testing.expectEqual(@as(usize, 1), result.rejected);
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

test "duplicate sessions stored by an earlier version converge without a second credit" {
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
        for (try model.Sessions.collect(&tx, .{})) |row| {
            var changed = row;
            changed.counter_epoch = if (row.announce_key == 1) 4 else 1;
            try model.Sessions.update(&tx, changed);
        }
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
    for (0..200) |_| {
        var items: std.ArrayList(observation_mod.Observation) = .empty;
        defer items.deinit(std.testing.allocator);
        // The model: a client run is worth its highest report.
        var expected: u64 = 0;
        var counter: u64 = 0;
        var reported: u64 = 0;
        // Zero marks a socket that is not open yet.
        var keys: [4]u8 = @splat(0);
        var next_key: u8 = 1;
        for (0..40) |step| {
            const id: u64 = step + 1;
            if (step == 0 or random.uintLessThan(u8, 12) == 0) {
                // The client restarts without `stopped`, at zero.
                expected += reported;
                counter = 0;
                reported = 0;
                keys = @splat(0);
            } else counter += random.uintLessThan(u64, 1000);
            const socket = &keys[random.uintLessThan(usize, keys.len)];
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
