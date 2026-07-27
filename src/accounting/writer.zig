const std = @import("std");
const observation_mod = @import("observation.zig");
const reducer = @import("reducer.zig");
const storage = @import("../storage/control_store.zig");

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
    allocator: std.mem.Allocator,
    database: *storage.Database,
    now: i64,
    maximum_rows: usize,
) !PruneResult {
    if (now < 0) return error.InvalidPruneTime;
    if (maximum_rows == 0 or maximum_rows > max_batch_observations)
        return error.InvalidPruneBatch;
    var transaction = try storage.Transaction.begin(database, allocator);
    defer transaction.deinit();
    const retention = try database.queryInt(
        allocator,
        "SELECT retention_seconds FROM anomaly_policies WHERE id=1;",
    );
    if (retention < 86_400 or retention > 31_536_000)
        return error.InvalidAnomalyPolicy;
    const cutoff = @max(@as(i64, 0), now - @min(now, retention));
    var result: PruneResult = .{};

    var prune_anomalies = try database.prepare(
        allocator,
        "DELETE FROM anomalies WHERE id IN (" ++
            "SELECT id FROM anomalies WHERE " ++
            "state IN ('resolved','dismissed') AND last_seen_at<?1 " ++
            "ORDER BY last_seen_at,id LIMIT ?2);",
    );
    defer prune_anomalies.finalize();
    try prune_anomalies.bindInt(1, cutoff);
    try prune_anomalies.bindInt(2, @intCast(maximum_rows));
    try prune_anomalies.stepDone();
    result.anomalies = @intCast(database.changes());

    var remaining = maximum_rows - result.anomalies;
    if (remaining != 0) {
        var prune_events = try database.prepare(
            allocator,
            "DELETE FROM anomaly_evidence_events WHERE observation_id IN (" ++
                "SELECT observation_id FROM anomaly_evidence_events " ++
                "WHERE observed_at<?1 ORDER BY observed_at,observation_id " ++
                "LIMIT ?2);",
        );
        defer prune_events.finalize();
        try prune_events.bindInt(1, cutoff);
        try prune_events.bindInt(2, @intCast(remaining));
        try prune_events.stepDone();
        result.direct_events = @intCast(database.changes());
        remaining -= result.direct_events;
    }
    if (remaining != 0) {
        var prune_sources = try database.prepare(
            allocator,
            "DELETE FROM ip_history WHERE id IN (" ++
                "SELECT id FROM ip_history WHERE last_seen_at<?1 " ++
                "ORDER BY last_seen_at,id LIMIT ?2);",
        );
        defer prune_sources.finalize();
        try prune_sources.bindInt(1, cutoff);
        try prune_sources.bindInt(2, @intCast(remaining));
        try prune_sources.stepDone();
        result.source_history = @intCast(database.changes());
    }
    try transaction.commit();
    return result;
}

pub fn recordStoppedCleanupLoss(
    allocator: std.mem.Allocator,
    database: *storage.Database,
    count: u64,
    observed_at: i64,
) !void {
    if (count == 0 or count > std.math.maxInt(i64))
        return error.InvalidIncidentCount;
    if (observed_at < 0) return error.InvalidIncidentTime;
    var statement = try database.prepare(
        allocator,
        "INSERT INTO accounting_incidents(" ++
            "kind,first_seen_at,last_seen_at,count,evidence_json,state" ++
            ") VALUES(" ++
            "'stopped_cleanup_unpersisted',?1,?1,?2," ++
            "'{\"detail\":\"accounting_queue_full\"}','open') " ++
            "ON CONFLICT(kind) DO UPDATE SET " ++
            "last_seen_at=max(last_seen_at,excluded.last_seen_at)," ++
            "count=CASE WHEN count>9223372036854775807-excluded.count " ++
            "THEN 9223372036854775807 ELSE count+excluded.count END," ++
            "evidence_json=excluded.evidence_json,state='open'," ++
            "resolved_at=NULL,resolution=NULL,resolved_by=NULL;",
    );
    defer statement.finalize();
    try statement.bindInt(1, observed_at);
    try statement.bindInt(2, @intCast(count));
    try statement.stepDone();
}

const LoadedSession = struct {
    id: i64,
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

pub fn applyBatch(
    allocator: std.mem.Allocator,
    database: *storage.Database,
    observations: []const observation_mod.Observation,
    options: reducer.Options,
    committed_at: i64,
) !BatchResult {
    if (observations.len > max_batch_observations)
        return error.AccountingBatchTooLarge;
    if (committed_at < 0) return error.InvalidCommitTime;
    var transaction = try storage.Transaction.begin(database, allocator);
    defer transaction.deinit();
    const evidence_policy = try loadEvidencePolicy(allocator, database);
    var result: BatchResult = .{};
    for (observations) |observation| {
        const disposition = try applyOne(
            allocator,
            database,
            observation,
            options,
            evidence_policy,
            committed_at,
        );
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
    try transaction.commit();
    return result;
}

const Applied = union(enum) {
    duplicate,
    stale,
    baseline,
    update: bool,
    reset,
    evidence,
};

fn applyOne(
    allocator: std.mem.Allocator,
    database: *storage.Database,
    observation: observation_mod.Observation,
    options: reducer.Options,
    evidence_policy: EvidencePolicy,
    committed_at: i64,
) !Applied {
    if (observation.flags.direct_evidence != .none)
        return if (try recordDirectEvidence(
            allocator,
            database,
            observation,
        ))
            .evidence
        else
            .duplicate;
    if (try observationExists(allocator, database, observation.observation_id))
        return .duplicate;

    const process_epoch = std.mem.readInt(
        u64,
        observation.observation_id[0..8],
        .big,
    );
    const loaded = try loadSession(
        allocator,
        database,
        observation.session_tag,
    );
    if (loaded) |existing| {
        if (existing.user_id != observation.principal_id or
            existing.torrent_id != observation.torrent_id)
            return error.AccountingIdentityConflict;
    }
    var reduction = try reducer.reduce(
        if (loaded) |existing| existing.state else null,
        observation,
        options,
    );
    const session_seed_seconds = reduction.seed_seconds_delta;
    if (session_seed_seconds != 0) {
        reduction.seed_seconds_delta = try creditSeedCoverage(
            allocator,
            database,
            observation,
            process_epoch,
            session_seed_seconds,
        );
    }

    var session_id: i64 = if (loaded) |existing| existing.id else 0;
    if (reduction.disposition != .stale) {
        if (loaded == null) {
            session_id = try insertSession(
                allocator,
                database,
                observation,
                reduction.next,
            );
        } else {
            try updateSession(
                allocator,
                database,
                session_id,
                reduction.next,
            );
        }
    }

    const held_credit = if (observation.flags.hold_credit)
        reduction.credited_upload_delta
    else
        0;
    if (held_credit != 0) reduction.credited_upload_delta = 0;
    try insertLedger(
        allocator,
        database,
        observation,
        session_id,
        reduction,
        committed_at,
    );
    if (held_credit != 0)
        try recordHeldCredit(
            allocator,
            database,
            observation,
            held_credit,
        );
    try recordSource(
        allocator,
        database,
        observation,
        session_id,
    );
    try recordAnomalies(
        allocator,
        database,
        observation,
        session_id,
        if (loaded) |existing| existing.state else null,
        reduction,
        evidence_policy,
    );
    if (reduction.disposition != .stale) {
        try updateAggregates(
            allocator,
            database,
            observation,
            session_id,
            reduction,
            session_seed_seconds,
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
    allocator: std.mem.Allocator,
    database: *storage.Database,
    observation: observation_mod.Observation,
) !bool {
    const kind = @tagName(observation.flags.direct_evidence);
    var event = try database.prepare(
        allocator,
        "INSERT OR IGNORE INTO anomaly_evidence_events(" ++
            "observation_id,user_id,torrent_id,credential_id,kind," ++
            "peer_fingerprint,source_fingerprint,observed_at," ++
            "policy_generation) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9);",
    );
    defer event.finalize();
    try event.bindBlob(1, &observation.observation_id);
    try event.bindInt(2, try toI64(observation.principal_id));
    try event.bindInt(3, try toI64(observation.torrent_id));
    try event.bindInt(4, try toI64(observation.credential_id));
    try event.bindText(5, kind);
    try event.bindBlob(6, &observation.peer_fingerprint);
    try event.bindBlob(7, &observation.source_fingerprint);
    try event.bindInt(8, observation.observed_wall_seconds);
    try event.bindInt(9, try toI64(observation.policy_generation));
    try event.stepDone();
    if (database.changes() == 0) return false;

    const detail = directEvidenceDetail(observation.flags.direct_evidence);
    var update = try database.prepare(
        allocator,
        "UPDATE anomalies SET severity=max(severity,?4)," ++
            "evidence_json=?5,last_seen_at=max(last_seen_at,?3)," ++
            "count=CASE WHEN count=9223372036854775807 THEN count " ++
            "ELSE count+1 END,score_dirty=1 " ++
            "WHERE id=(SELECT id FROM anomalies " ++
            "WHERE user_id=?1 AND torrent_id=?2 AND session_id IS NULL " ++
            "AND kind=?6 AND state='open' ORDER BY id DESC LIMIT 1);",
    );
    defer update.finalize();
    try update.bindInt(1, try toI64(observation.principal_id));
    try update.bindInt(2, try toI64(observation.torrent_id));
    try update.bindInt(3, observation.observed_wall_seconds);
    try update.bindInt(
        4,
        directEvidenceSeverity(observation.flags.direct_evidence),
    );
    try update.bindText(5, detail);
    try update.bindText(6, kind);
    try update.stepDone();
    if (database.changes() != 0) return true;

    var insert = try database.prepare(
        allocator,
        "INSERT INTO anomalies(" ++
            "user_id,torrent_id,session_id,kind,severity,evidence_json," ++
            "first_seen_at,last_seen_at,count,state" ++
            ") VALUES(?1,?2,NULL,?3,?4,?5,?6,?6,1,'open');",
    );
    defer insert.finalize();
    try insert.bindInt(1, try toI64(observation.principal_id));
    try insert.bindInt(2, try toI64(observation.torrent_id));
    try insert.bindText(3, kind);
    try insert.bindInt(
        4,
        directEvidenceSeverity(observation.flags.direct_evidence),
    );
    try insert.bindText(5, detail);
    try insert.bindInt(6, observation.observed_wall_seconds);
    try insert.stepDone();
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

fn observationExists(
    allocator: std.mem.Allocator,
    database: *storage.Database,
    id: observation_mod.ObservationId,
) !bool {
    var query = try database.prepare(
        allocator,
        "SELECT 1 FROM accounting_ledger " ++
            "WHERE source_observation_id=?1 LIMIT 1;",
    );
    defer query.finalize();
    try query.bindBlob(1, &id);
    return try query.step() == .row;
}

fn loadEvidencePolicy(
    allocator: std.mem.Allocator,
    database: *storage.Database,
) !EvidencePolicy {
    var query = try database.prepare(
        allocator,
        "SELECT maximum_upload_bytes_per_second," ++
            "maximum_download_bytes_per_second,large_baseline_bytes," ++
            "identity_window_seconds,maximum_keys_per_peer," ++
            "maximum_sources_per_credential " ++
            "FROM anomaly_policies WHERE id=1;",
    );
    defer query.finalize();
    if (try query.step() != .row) return error.AnomalyPolicyNotFound;
    return .{
        .maximum_upload_bytes_per_second = try fromI64(query.columnInt(0)),
        .maximum_download_bytes_per_second = try fromI64(query.columnInt(1)),
        .large_baseline_bytes = try fromI64(query.columnInt(2)),
        .identity_window_seconds = try fromI64(query.columnInt(3)),
        .maximum_keys_per_peer = std.math.cast(
            u32,
            query.columnInt(4),
        ) orelse return error.InvalidAnomalyPolicy,
        .maximum_sources_per_credential = std.math.cast(
            u32,
            query.columnInt(5),
        ) orelse return error.InvalidAnomalyPolicy,
    };
}

fn loadSession(
    allocator: std.mem.Allocator,
    database: *storage.Database,
    session_tag: [16]u8,
) !?LoadedSession {
    var query = try database.prepare(
        allocator,
        "SELECT id,user_id,torrent_id,process_epoch," ++
            "session_incarnation,last_sequence," ++
            "counter_epoch,last_uploaded,last_downloaded,last_left," ++
            "last_monotonic_seconds,last_seen_at,completed_in_epoch," ++
            "epoch_downloaded,state FROM accounting_sessions " ++
            "WHERE private_session_tag=?1;",
    );
    defer query.finalize();
    try query.bindBlob(1, &session_tag);
    if (try query.step() == .done) return null;
    const stored_tag = session_tag;
    return .{
        .id = query.columnInt(0),
        .user_id = try fromI64(query.columnInt(1)),
        .torrent_id = try fromI64(query.columnInt(2)),
        .state = .{
            .process_epoch = try fromI64(query.columnInt(3)),
            .session_tag = stored_tag,
            .session_incarnation = try fromI64(query.columnInt(4)),
            .last_sequence = try fromI64(query.columnInt(5)),
            .counter_epoch = try fromI64(query.columnInt(6)),
            .last_uploaded = try fromI64(query.columnInt(7)),
            .last_downloaded = try fromI64(query.columnInt(8)),
            .last_left = try fromI64(query.columnInt(9)),
            .last_monotonic_seconds = try fromI64(query.columnInt(10)),
            .last_wall_seconds = query.columnInt(11),
            .completed_in_epoch = query.columnInt(12) != 0,
            .epoch_downloaded = try fromI64(query.columnInt(13)),
            .stopped = std.mem.eql(
                u8,
                try query.columnText(14),
                "stopped",
            ),
        },
    };
}

fn insertSession(
    allocator: std.mem.Allocator,
    database: *storage.Database,
    observation: observation_mod.Observation,
    state: reducer.SessionState,
) !i64 {
    var insert = try database.prepare(
        allocator,
        "INSERT INTO accounting_sessions(" ++
            "process_epoch,private_session_tag,user_id,torrent_id," ++
            "peer_fingerprint,announce_key,counter_epoch,last_sequence," ++
            "last_uploaded,last_downloaded,last_left,first_seen_at," ++
            "last_seen_at,stopped_at,state,session_incarnation," ++
            "last_monotonic_seconds,completed_in_epoch,epoch_downloaded" ++
            ") VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13," ++
            "?14,?15,?16,?17,?18,?19);",
    );
    defer insert.finalize();
    try insert.bindInt(1, try toI64(state.process_epoch));
    try insert.bindBlob(2, &state.session_tag);
    try insert.bindInt(3, try toI64(observation.principal_id));
    try insert.bindInt(4, try toI64(observation.torrent_id));
    try insert.bindBlob(5, &observation.peer_fingerprint);
    try insert.bindInt(6, observation.announce_key);
    try insert.bindInt(7, try toI64(state.counter_epoch));
    try insert.bindInt(8, try toI64(state.last_sequence));
    try insert.bindInt(9, try toI64(state.last_uploaded));
    try insert.bindInt(10, try toI64(state.last_downloaded));
    try insert.bindInt(11, try toI64(state.last_left));
    try insert.bindInt(12, state.last_wall_seconds);
    try insert.bindInt(13, state.last_wall_seconds);
    if (state.stopped)
        try insert.bindInt(14, state.last_wall_seconds)
    else
        try insert.bindNull(14);
    try insert.bindText(15, stateName(state));
    try insert.bindInt(16, try toI64(state.session_incarnation));
    try insert.bindInt(17, try toI64(state.last_monotonic_seconds));
    try insert.bindInt(18, @intFromBool(state.completed_in_epoch));
    try insert.bindInt(19, try toI64(state.epoch_downloaded));
    try insert.stepDone();
    return database.lastInsertRowId();
}

fn updateSession(
    allocator: std.mem.Allocator,
    database: *storage.Database,
    session_id: i64,
    state: reducer.SessionState,
) !void {
    var update = try database.prepare(
        allocator,
        "UPDATE accounting_sessions SET process_epoch=?2," ++
            "session_incarnation=?3,counter_epoch=?4,last_sequence=?5," ++
            "last_uploaded=?6,last_downloaded=?7,last_left=?8," ++
            "last_seen_at=?9,stopped_at=?10,state=?11," ++
            "last_monotonic_seconds=?12,completed_in_epoch=?13," ++
            "epoch_downloaded=?14 WHERE id=?1;",
    );
    defer update.finalize();
    try update.bindInt(1, session_id);
    try update.bindInt(2, try toI64(state.process_epoch));
    try update.bindInt(3, try toI64(state.session_incarnation));
    try update.bindInt(4, try toI64(state.counter_epoch));
    try update.bindInt(5, try toI64(state.last_sequence));
    try update.bindInt(6, try toI64(state.last_uploaded));
    try update.bindInt(7, try toI64(state.last_downloaded));
    try update.bindInt(8, try toI64(state.last_left));
    try update.bindInt(9, state.last_wall_seconds);
    if (state.stopped)
        try update.bindInt(10, state.last_wall_seconds)
    else
        try update.bindNull(10);
    try update.bindText(11, stateName(state));
    try update.bindInt(12, try toI64(state.last_monotonic_seconds));
    try update.bindInt(13, @intFromBool(state.completed_in_epoch));
    try update.bindInt(14, try toI64(state.epoch_downloaded));
    try update.stepDone();
}

fn insertLedger(
    allocator: std.mem.Allocator,
    database: *storage.Database,
    observation: observation_mod.Observation,
    session_id: i64,
    reduction: reducer.Reduction,
    committed_at: i64,
) !void {
    var insert = try database.prepare(
        allocator,
        "INSERT INTO accounting_ledger(" ++
            "observed_at,committed_at,user_id,torrent_id,session_id,kind," ++
            "raw_upload_delta,raw_download_delta,credited_upload_delta," ++
            "charged_download_delta,seed_seconds_delta," ++
            "source_observation_id,policy_generation,detail_code" ++
            ") VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14);",
    );
    defer insert.finalize();
    try insert.bindInt(1, observation.observed_wall_seconds);
    try insert.bindInt(2, committed_at);
    try insert.bindInt(3, try toI64(observation.principal_id));
    try insert.bindInt(4, try toI64(observation.torrent_id));
    try insert.bindInt(5, session_id);
    try insert.bindText(6, ledgerKind(observation, reduction));
    try insert.bindInt(7, try toI64(reduction.raw_upload_delta));
    try insert.bindInt(8, try toI64(reduction.raw_download_delta));
    try insert.bindInt(9, try toI64(reduction.credited_upload_delta));
    try insert.bindInt(10, try toI64(reduction.charged_download_delta));
    try insert.bindInt(11, try toI64(reduction.seed_seconds_delta));
    try insert.bindBlob(12, &observation.observation_id);
    try insert.bindInt(13, try toI64(observation.policy_generation));
    if (reduction.counter_reset_anomaly)
        try insert.bindText(14, "counter_reset")
    else if (reduction.time_regression_anomaly)
        try insert.bindText(14, "monotonic_time_regression")
    else
        try insert.bindNull(14);
    try insert.stepDone();
}

fn recordHeldCredit(
    allocator: std.mem.Allocator,
    database: *storage.Database,
    observation: observation_mod.Observation,
    amount: u64,
) !void {
    var insert = try database.prepare(
        allocator,
        "INSERT INTO held_credits(" ++
            "source_observation_id,user_id,torrent_id,amount," ++
            "policy_generation,held_at,state" ++
            ") VALUES(?1,?2,?3,?4,?5,?6,'held');",
    );
    defer insert.finalize();
    try insert.bindBlob(1, &observation.observation_id);
    try insert.bindInt(2, try toI64(observation.principal_id));
    try insert.bindInt(3, try toI64(observation.torrent_id));
    try insert.bindInt(4, try toI64(amount));
    try insert.bindInt(5, try toI64(observation.policy_generation));
    try insert.bindInt(6, observation.observed_wall_seconds);
    try insert.stepDone();
}

fn recordSource(
    allocator: std.mem.Allocator,
    database: *storage.Database,
    observation: observation_mod.Observation,
    session_id: i64,
) !void {
    var insert = try database.prepare(
        allocator,
        "INSERT INTO ip_history(" ++
            "user_id,session_id,family,prefix,address_fingerprint," ++
            "first_seen_at,last_seen_at,credential_id" ++
            ") VALUES(?1,?2,?3,NULL,?4,?5,?5,?6) " ++
            "ON CONFLICT(user_id,session_id,family,address_fingerprint) " ++
            "DO UPDATE SET last_seen_at=" ++
            "max(ip_history.last_seen_at,excluded.last_seen_at);",
    );
    defer insert.finalize();
    try insert.bindInt(1, try toI64(observation.principal_id));
    try insert.bindInt(2, session_id);
    try insert.bindInt(3, if (observation.source_family == .v4) 4 else 6);
    try insert.bindBlob(4, &observation.source_fingerprint);
    try insert.bindInt(5, observation.observed_wall_seconds);
    try insert.bindInt(6, try toI64(observation.credential_id));
    try insert.stepDone();
}

fn recordAnomalies(
    allocator: std.mem.Allocator,
    database: *storage.Database,
    observation: observation_mod.Observation,
    session_id: i64,
    previous: ?reducer.SessionState,
    reduction: reducer.Reduction,
    policy: EvidencePolicy,
) !void {
    if (reduction.counter_reset_anomaly)
        try upsertAnomaly(
            allocator,
            database,
            observation,
            session_id,
            "counter_reset",
            30,
            "{\"detail\":\"counter_reset\"}",
        );
    if (reduction.time_regression_anomaly)
        try upsertAnomaly(
            allocator,
            database,
            observation,
            session_id,
            "monotonic_time_regression",
            20,
            "{\"detail\":\"monotonic_time_regression\"}",
        );
    if (reduction.disposition == .stale)
        try upsertAnomaly(
            allocator,
            database,
            observation,
            session_id,
            "stale_sequence",
            15,
            "{\"detail\":\"stale_session_sequence\"}",
        );
    if (observation.client_classification == .warned)
        try upsertAnomaly(
            allocator,
            database,
            observation,
            session_id,
            "client_claim_warning",
            10,
            "{\"detail\":\"spoofable_client_claim\"}",
        );
    if (policy.large_baseline_bytes != 0 and
        reduction.disposition == .baseline and
        (observation.uploaded >= policy.large_baseline_bytes or
            observation.downloaded >= policy.large_baseline_bytes))
        try upsertAnomaly(
            allocator,
            database,
            observation,
            session_id,
            "large_baseline",
            20,
            "{\"detail\":\"large_uncredited_baseline\"}",
        );

    if (previous) |prior| {
        if (observation.event == .started and !prior.stopped)
            try upsertAnomaly(
                allocator,
                database,
                observation,
                session_id,
                "unexpected_started",
                10,
                "{\"detail\":\"started_while_session_active\"}",
            );
        if (observation.event == .completed and
            prior.completed_in_epoch and !reduction.snatch)
            try upsertAnomaly(
                allocator,
                database,
                observation,
                session_id,
                "duplicate_completion",
                10,
                "{\"detail\":\"completion_already_recorded\"}",
            );
        if (prior.stopped and observation.event != .started and
            observation.event != .stopped)
            try upsertAnomaly(
                allocator,
                database,
                observation,
                session_id,
                "ghost_reappearance",
                25,
                "{\"detail\":\"stopped_session_reappeared\"}",
            );
        if (reduction.disposition == .update and
            reduction.raw_download_delta != 0 and
            observation.left > prior.last_left)
            try upsertAnomaly(
                allocator,
                database,
                observation,
                session_id,
                "left_counter_mismatch",
                20,
                "{\"detail\":\"left_increased_with_download\"}",
            );
        if (reduction.disposition == .update and
            observation.observed_monotonic_seconds >
                prior.last_monotonic_seconds)
        {
            const elapsed = observation.observed_monotonic_seconds -
                prior.last_monotonic_seconds;
            if (exceedsRate(
                reduction.raw_upload_delta,
                elapsed,
                policy.maximum_upload_bytes_per_second,
            ))
                try upsertAnomaly(
                    allocator,
                    database,
                    observation,
                    session_id,
                    "upload_speed_envelope",
                    35,
                    "{\"detail\":\"upload_delta_above_envelope\"}",
                );
            if (exceedsRate(
                reduction.raw_download_delta,
                elapsed,
                policy.maximum_download_bytes_per_second,
            ))
                try upsertAnomaly(
                    allocator,
                    database,
                    observation,
                    session_id,
                    "download_speed_envelope",
                    35,
                    "{\"detail\":\"download_delta_above_envelope\"}",
                );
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
        try distinctPeerKeys(
            allocator,
            database,
            observation,
            cutoff,
        ) > policy.maximum_keys_per_peer)
        try upsertAnomaly(
            allocator,
            database,
            observation,
            session_id,
            "peer_key_churn",
            25,
            "{\"detail\":\"peer_exceeded_distinct_key_window\"}",
        );
    if (policy.maximum_sources_per_credential != 0 and
        try distinctCredentialSources(
            allocator,
            database,
            observation,
            cutoff,
        ) > policy.maximum_sources_per_credential)
        try upsertAnomaly(
            allocator,
            database,
            observation,
            session_id,
            "credential_source_churn",
            30,
            "{\"detail\":\"credential_exceeded_source_window\"}",
        );
}

fn upsertAnomaly(
    allocator: std.mem.Allocator,
    database: *storage.Database,
    observation: observation_mod.Observation,
    session_id: i64,
    kind: []const u8,
    severity: i64,
    evidence: []const u8,
) !void {
    var update = try database.prepare(
        allocator,
        "UPDATE anomalies SET severity=max(severity,?5)," ++
            "evidence_json=?6,last_seen_at=max(last_seen_at,?4)," ++
            "count=CASE WHEN count=9223372036854775807 THEN count " ++
            "ELSE count+1 END,score_dirty=1 " ++
            "WHERE id=(SELECT id FROM anomalies " ++
            "WHERE user_id=?1 AND torrent_id=?2 AND session_id=?3 " ++
            "AND kind=?7 AND state='open' ORDER BY id DESC LIMIT 1);",
    );
    defer update.finalize();
    try update.bindInt(1, try toI64(observation.principal_id));
    try update.bindInt(2, try toI64(observation.torrent_id));
    try update.bindInt(3, session_id);
    try update.bindInt(4, observation.observed_wall_seconds);
    try update.bindInt(5, severity);
    try update.bindText(6, evidence);
    try update.bindText(7, kind);
    try update.stepDone();
    if (database.changes() != 0) return;

    var insert = try database.prepare(
        allocator,
        "INSERT INTO anomalies(" ++
            "user_id,torrent_id,session_id,kind,severity,evidence_json," ++
            "first_seen_at,last_seen_at,count,state" ++
            ") VALUES(?1,?2,?3,?4,?5,?6,?7,?7,1,'open');",
    );
    defer insert.finalize();
    try insert.bindInt(1, try toI64(observation.principal_id));
    try insert.bindInt(2, try toI64(observation.torrent_id));
    try insert.bindInt(3, session_id);
    try insert.bindText(4, kind);
    try insert.bindInt(5, severity);
    try insert.bindText(6, evidence);
    try insert.bindInt(7, observation.observed_wall_seconds);
    try insert.stepDone();
}

fn exceedsRate(delta: u64, elapsed: u64, maximum: u64) bool {
    if (maximum == 0 or elapsed == 0) return false;
    const envelope = std.math.mul(u64, elapsed, maximum) catch
        std.math.maxInt(u64);
    return delta > envelope;
}

fn distinctPeerKeys(
    allocator: std.mem.Allocator,
    database: *storage.Database,
    observation: observation_mod.Observation,
    cutoff: i64,
) !u32 {
    var query = try database.prepare(
        allocator,
        "SELECT count(DISTINCT announce_key) FROM accounting_sessions " ++
            "WHERE user_id=?1 AND torrent_id=?2 AND " ++
            "peer_fingerprint=?3 AND last_seen_at>=?4;",
    );
    defer query.finalize();
    try query.bindInt(1, try toI64(observation.principal_id));
    try query.bindInt(2, try toI64(observation.torrent_id));
    try query.bindBlob(3, &observation.peer_fingerprint);
    try query.bindInt(4, cutoff);
    if (try query.step() != .row) return error.EvidenceQueryFailed;
    return std.math.cast(u32, query.columnInt(0)) orelse
        error.InvalidEvidenceCount;
}

fn distinctCredentialSources(
    allocator: std.mem.Allocator,
    database: *storage.Database,
    observation: observation_mod.Observation,
    cutoff: i64,
) !u32 {
    var query = try database.prepare(
        allocator,
        "SELECT count(DISTINCT address_fingerprint) FROM ip_history " ++
            "WHERE credential_id=?1 AND last_seen_at>=?2;",
    );
    defer query.finalize();
    try query.bindInt(1, try toI64(observation.credential_id));
    try query.bindInt(2, cutoff);
    if (try query.step() != .row) return error.EvidenceQueryFailed;
    return std.math.cast(u32, query.columnInt(0)) orelse
        error.InvalidEvidenceCount;
}

fn updateAggregates(
    allocator: std.mem.Allocator,
    database: *storage.Database,
    observation: observation_mod.Observation,
    session_id: i64,
    reduction: reducer.Reduction,
    session_seed_seconds: u64,
) !void {
    const snatch_delta: i64 = @intFromBool(reduction.snatch);
    var user = try database.prepare(
        allocator,
        "UPDATE user_totals SET raw_uploaded=raw_uploaded+?2," ++
            "raw_downloaded=raw_downloaded+?3," ++
            "credited_uploaded=credited_uploaded+?4," ++
            "charged_downloaded=charged_downloaded+?5," ++
            "seed_seconds=seed_seconds+?6,snatches=snatches+?7," ++
            "updated_at=?8 WHERE user_id=?1;",
    );
    defer user.finalize();
    try bindDeltas(&user, observation, reduction, snatch_delta);
    try user.stepDone();

    var torrent = try database.prepare(
        allocator,
        "INSERT INTO user_torrent_totals(" ++
            "user_id,torrent_id,raw_uploaded,raw_downloaded," ++
            "credited_uploaded,charged_downloaded,seed_seconds,snatches," ++
            "last_activity_at" ++
            ") VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9) " ++
            "ON CONFLICT(user_id,torrent_id) DO UPDATE SET " ++
            "raw_uploaded=raw_uploaded+excluded.raw_uploaded," ++
            "raw_downloaded=raw_downloaded+excluded.raw_downloaded," ++
            "credited_uploaded=credited_uploaded+excluded.credited_uploaded," ++
            "charged_downloaded=charged_downloaded+" ++
            "excluded.charged_downloaded," ++
            "seed_seconds=seed_seconds+excluded.seed_seconds," ++
            "snatches=snatches+excluded.snatches," ++
            "last_activity_at=excluded.last_activity_at;",
    );
    defer torrent.finalize();
    try torrent.bindInt(1, try toI64(observation.principal_id));
    try torrent.bindInt(2, try toI64(observation.torrent_id));
    try torrent.bindInt(3, try toI64(reduction.raw_upload_delta));
    try torrent.bindInt(4, try toI64(reduction.raw_download_delta));
    try torrent.bindInt(5, try toI64(reduction.credited_upload_delta));
    try torrent.bindInt(6, try toI64(reduction.charged_download_delta));
    try torrent.bindInt(7, try toI64(reduction.seed_seconds_delta));
    try torrent.bindInt(8, snatch_delta);
    try torrent.bindInt(9, observation.observed_wall_seconds);
    try torrent.stepDone();

    if (reduction.snatch) {
        const seed_policy = try loadSeedPolicy(
            allocator,
            database,
            observation.torrent_id,
        );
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
        var snatch = try database.prepare(
            allocator,
            "INSERT INTO snatches(" ++
                "user_id,torrent_id,session_id,completed_at," ++
                "downloaded_in_epoch,seed_seconds,obligation_state," ++
                "deadline_at,required_seed_seconds,required_ratio_bp," ++
                "grace_until,policy_generation,allowed_active_violations" ++
                ") VALUES(?1,?2,?3,?4,?5,0,?6,?7,?8,?9,?10,?11,?12);",
        );
        defer snatch.finalize();
        try snatch.bindInt(1, try toI64(observation.principal_id));
        try snatch.bindInt(2, try toI64(observation.torrent_id));
        try snatch.bindInt(3, session_id);
        try snatch.bindInt(4, observation.observed_wall_seconds);
        try snatch.bindInt(5, try toI64(reduction.next.epoch_downloaded));
        try snatch.bindText(6, if (has_obligation) "open" else "none");
        if (deadline_at) |value|
            try snatch.bindInt(7, value)
        else
            try snatch.bindNull(7);
        try snatch.bindInt(
            8,
            if (seed_policy) |selected|
                try toI64(selected.required_seed_seconds)
            else
                0,
        );
        try snatch.bindInt(
            9,
            if (seed_policy) |selected| selected.minimum_ratio_bp else 0,
        );
        if (grace_until) |value|
            try snatch.bindInt(10, value)
        else
            try snatch.bindNull(10);
        try snatch.bindInt(11, try toI64(observation.policy_generation));
        try snatch.bindInt(
            12,
            if (seed_policy) |selected|
                selected.allowed_active_violations
            else
                0,
        );
        try snatch.stepDone();
    }
    if (session_seed_seconds != 0) {
        var seed = try database.prepare(
            allocator,
            "UPDATE snatches SET seed_seconds=seed_seconds+?2 " ++
                "WHERE id=(SELECT id FROM snatches WHERE session_id=?1 " ++
                "ORDER BY id DESC LIMIT 1);",
        );
        defer seed.finalize();
        try seed.bindInt(1, session_id);
        try seed.bindInt(2, try toI64(session_seed_seconds));
        try seed.stepDone();
    }
}

fn loadSeedPolicy(
    allocator: std.mem.Allocator,
    database: *storage.Database,
    torrent_id: u64,
) !?SeedPolicySnapshot {
    var query = try database.prepare(
        allocator,
        "SELECT p.required_seed_seconds,p.minimum_ratio_bp," ++
            "p.completion_grace_seconds,p.deadline_seconds," ++
            "p.allowed_active_violations FROM torrent_seed_policies t " ++
            "JOIN seed_policies p ON p.id=t.policy_id " ++
            "WHERE t.torrent_id=?1 AND p.enabled=1;",
    );
    defer query.finalize();
    try query.bindInt(1, try toI64(torrent_id));
    if (try query.step() != .row) return null;
    const required_seed_seconds = query.columnInt(0);
    const minimum_ratio_bp = query.columnInt(1);
    const completion_grace_seconds = query.columnInt(2);
    const deadline_seconds = query.columnInt(3);
    const allowed_active_violations = query.columnInt(4);
    if (required_seed_seconds < 0 or minimum_ratio_bp < 0 or
        minimum_ratio_bp > std.math.maxInt(u32) or
        completion_grace_seconds < 0 or deadline_seconds < 0 or
        allowed_active_violations < 0 or
        allowed_active_violations > std.math.maxInt(u32))
        return error.InvalidSeedPolicyRecord;
    return .{
        .required_seed_seconds = @intCast(required_seed_seconds),
        .minimum_ratio_bp = @intCast(minimum_ratio_bp),
        .completion_grace_seconds = @intCast(completion_grace_seconds),
        .deadline_seconds = @intCast(deadline_seconds),
        .allowed_active_violations = @intCast(allowed_active_violations),
    };
}

fn addWallSeconds(now: i64, seconds: u64) !i64 {
    if (now < 0 or seconds > std.math.maxInt(i64))
        return error.AccountingValueOutOfRange;
    return std.math.add(i64, now, @intCast(seconds)) catch
        return error.AccountingValueOutOfRange;
}

fn creditSeedCoverage(
    allocator: std.mem.Allocator,
    database: *storage.Database,
    observation: observation_mod.Observation,
    process_epoch: u64,
    session_seconds: u64,
) !u64 {
    const end_seconds = observation.observed_monotonic_seconds;
    if (session_seconds > end_seconds)
        return error.InvalidSeedInterval;
    var merged_start = end_seconds - session_seconds;
    var merged_end = end_seconds;
    var existing_coverage: u64 = 0;
    var query = try database.prepare(
        allocator,
        "SELECT start_monotonic_seconds,end_monotonic_seconds " ++
            "FROM seed_coverage_intervals " ++
            "WHERE process_epoch=?1 AND user_id=?2 AND torrent_id=?3 " ++
            "AND end_monotonic_seconds>=?4 " ++
            "AND start_monotonic_seconds<=?5 " ++
            "ORDER BY start_monotonic_seconds;",
    );
    defer query.finalize();
    try query.bindInt(1, try toI64(process_epoch));
    try query.bindInt(2, try toI64(observation.principal_id));
    try query.bindInt(3, try toI64(observation.torrent_id));
    try query.bindInt(4, try toI64(merged_start));
    try query.bindInt(5, try toI64(merged_end));
    while (try query.step() == .row) {
        const start = try fromI64(query.columnInt(0));
        const end = try fromI64(query.columnInt(1));
        if (end <= start) return error.InvalidStoredSeedInterval;
        existing_coverage = try std.math.add(
            u64,
            existing_coverage,
            end - start,
        );
        merged_start = @min(merged_start, start);
        merged_end = @max(merged_end, end);
    }

    var remove = try database.prepare(
        allocator,
        "DELETE FROM seed_coverage_intervals " ++
            "WHERE process_epoch=?1 AND user_id=?2 AND torrent_id=?3 " ++
            "AND end_monotonic_seconds>=?4 " ++
            "AND start_monotonic_seconds<=?5;",
    );
    defer remove.finalize();
    try remove.bindInt(1, try toI64(process_epoch));
    try remove.bindInt(2, try toI64(observation.principal_id));
    try remove.bindInt(3, try toI64(observation.torrent_id));
    try remove.bindInt(4, try toI64(merged_start));
    try remove.bindInt(5, try toI64(merged_end));
    try remove.stepDone();

    var insert = try database.prepare(
        allocator,
        "INSERT INTO seed_coverage_intervals(" ++
            "process_epoch,user_id,torrent_id," ++
            "start_monotonic_seconds,end_monotonic_seconds" ++
            ") VALUES(?1,?2,?3,?4,?5);",
    );
    defer insert.finalize();
    try insert.bindInt(1, try toI64(process_epoch));
    try insert.bindInt(2, try toI64(observation.principal_id));
    try insert.bindInt(3, try toI64(observation.torrent_id));
    try insert.bindInt(4, try toI64(merged_start));
    try insert.bindInt(5, try toI64(merged_end));
    try insert.stepDone();

    const merged_coverage = merged_end - merged_start;
    if (existing_coverage > merged_coverage)
        return error.InvalidStoredSeedCoverage;
    return merged_coverage - existing_coverage;
}

fn bindDeltas(
    statement: *storage.Statement,
    observation: observation_mod.Observation,
    reduction: reducer.Reduction,
    snatch_delta: i64,
) !void {
    try statement.bindInt(1, try toI64(observation.principal_id));
    try statement.bindInt(2, try toI64(reduction.raw_upload_delta));
    try statement.bindInt(3, try toI64(reduction.raw_download_delta));
    try statement.bindInt(4, try toI64(reduction.credited_upload_delta));
    try statement.bindInt(5, try toI64(reduction.charged_download_delta));
    try statement.bindInt(6, try toI64(reduction.seed_seconds_delta));
    try statement.bindInt(7, snatch_delta);
    try statement.bindInt(8, observation.observed_wall_seconds);
}

fn stateName(state: reducer.SessionState) []const u8 {
    if (state.stopped) return "stopped";
    return if (state.last_left == 0) "seeder" else "leecher";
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

test "batch writer is cumulative, idempotent, ordered, and transactional" {
    var store = try storage.ControlStore.initialize(
        std.testing.allocator,
        ":memory:",
    );
    defer store.close();
    try store.database.exec(
        std.testing.allocator,
        "INSERT INTO users(id,name,created_at) VALUES(1,'alice',1);" ++
            "INSERT INTO torrents(" ++
            "id,info_hash,size_bytes,access,enabled,created_at,updated_at" ++
            ") VALUES(1,zeroblob(20),1000,'private',1,1,1);" ++
            "INSERT INTO seed_policies(" ++
            "id,name,required_seed_seconds,deadline_seconds," ++
            "minimum_ratio_bp,completion_grace_seconds," ++
            "allowed_active_violations" ++
            ") VALUES(1,'writer-test',3600,1000,20000,100,2);" ++
            "INSERT INTO torrent_seed_policies(torrent_id,policy_id) " ++
            "VALUES(1,1);",
    );
    const options: reducer.Options = .{
        .announce_interval_seconds = 1800,
        .seed_grace_seconds = 120,
    };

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

    const first = try applyBatch(
        std.testing.allocator,
        &store.database,
        &.{ baseline_observation, update, completion },
        options,
        1030,
    );
    try std.testing.expectEqual(@as(usize, 3), first.committed);
    try std.testing.expectEqual(@as(usize, 1), first.snatches);

    const duplicate = try applyBatch(
        std.testing.allocator,
        &store.database,
        &.{completion},
        options,
        1040,
    );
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
    const second = try applyBatch(
        std.testing.allocator,
        &store.database,
        &.{ stale, seeding, reset, stopped },
        options,
        1070,
    );
    try std.testing.expectEqual(@as(usize, 1), second.stale);
    try std.testing.expectEqual(@as(usize, 4), second.committed);
    try std.testing.expectEqual(@as(usize, 1), second.resets);

    var totals = try store.database.prepare(
        std.testing.allocator,
        "SELECT raw_uploaded,raw_downloaded,credited_uploaded," ++
            "charged_downloaded,seed_seconds,snatches FROM user_totals " ++
            "WHERE user_id=1;",
    );
    defer totals.finalize();
    try totals.stepRow();
    try std.testing.expectEqual(@as(i64, 110), totals.columnInt(0));
    try std.testing.expectEqual(@as(i64, 100), totals.columnInt(1));
    try std.testing.expectEqual(@as(i64, 220), totals.columnInt(2));
    try std.testing.expectEqual(@as(i64, 50), totals.columnInt(3));
    try std.testing.expectEqual(@as(i64, 1925), totals.columnInt(4));
    try std.testing.expectEqual(@as(i64, 1), totals.columnInt(5));
    try std.testing.expectEqual(
        @as(i64, 7),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM accounting_ledger;",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 1),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM snatches " ++
                "WHERE downloaded_in_epoch=100 AND seed_seconds=1925 " ++
                "AND obligation_state='open' " ++
                "AND required_seed_seconds=3600 " ++
                "AND required_ratio_bp=20000 AND grace_until=1120 " ++
                "AND deadline_at=2020 AND policy_generation=1 " ++
                "AND allowed_active_violations=2;",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 1),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM accounting_sessions " ++
                "WHERE state='stopped' AND last_sequence=6;",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 1),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM ip_history;",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 1),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM anomalies " ++
                "WHERE kind='counter_reset' AND state='open';",
        ),
    );

    var valid = fixture(10, 1);
    valid.session_tag = @splat(10);
    valid.session_incarnation = 2;
    var invalid = fixture(11, 1);
    invalid.session_tag = @splat(11);
    invalid.session_incarnation = 3;
    invalid.torrent_id = 999;
    try std.testing.expectError(
        error.DatabaseConstraintOrWriteFailed,
        applyBatch(
            std.testing.allocator,
            &store.database,
            &.{ valid, invalid },
            options,
            1080,
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 7),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM accounting_ledger;",
        ),
    );
}

test "evidence policy coalesces fixed traffic identity and claim anomalies" {
    var store = try storage.ControlStore.initialize(
        std.testing.allocator,
        ":memory:",
    );
    defer store.close();
    try store.database.exec(
        std.testing.allocator,
        "INSERT INTO users(id,name,created_at) VALUES(1,'evidence',1);" ++
            "INSERT INTO torrents(" ++
            "id,info_hash,size_bytes,access,enabled,created_at,updated_at" ++
            ") VALUES(1,zeroblob(20),1000,'private',1,1,1);" ++
            "UPDATE anomaly_policies SET " ++
            "maximum_upload_bytes_per_second=100," ++
            "maximum_download_bytes_per_second=100," ++
            "large_baseline_bytes=500,maximum_keys_per_peer=1," ++
            "maximum_sources_per_credential=1 WHERE id=1;",
    );
    const options: reducer.Options = .{
        .announce_interval_seconds = 1800,
        .seed_grace_seconds = 120,
    };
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
    _ = try applyBatch(
        std.testing.allocator,
        &store.database,
        &.{ baseline_observation, update, stale, churn },
        options,
        1010,
    );
    try std.testing.expectEqual(
        @as(i64, 8),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM anomalies WHERE state='open';",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 3),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count FROM anomalies " ++
                "WHERE kind='client_claim_warning';",
        ),
    );
    for ([_][]const u8{
        "large_baseline",
        "upload_speed_envelope",
        "download_speed_envelope",
        "left_counter_mismatch",
        "stale_sequence",
        "peer_key_churn",
        "credential_source_churn",
    }) |kind| {
        var query = try store.database.prepare(
            std.testing.allocator,
            "SELECT count(*) FROM anomalies WHERE kind=?1;",
        );
        defer query.finalize();
        try query.bindText(1, kind);
        try query.stepRow();
        try std.testing.expectEqual(@as(i64, 1), query.columnInt(0));
    }
}

test "evidence pruning is bounded and preserves active anomaly cases" {
    var store = try storage.ControlStore.initialize(
        std.testing.allocator,
        ":memory:",
    );
    defer store.close();
    try store.database.exec(
        std.testing.allocator,
        "INSERT INTO users(id,name,created_at) VALUES(1,'retention',1);" ++
            "INSERT INTO torrents(" ++
            "id,info_hash,size_bytes,access,enabled,created_at,updated_at" ++
            ") VALUES(1,zeroblob(20),1000,'private',1,1,1);" ++
            "UPDATE anomaly_policies SET retention_seconds=86400 " ++
            "WHERE id=1;" ++
            "INSERT INTO anomalies(" ++
            "id,user_id,torrent_id,kind,severity,evidence_json," ++
            "first_seen_at,last_seen_at,state" ++
            ") VALUES" ++
            "(1,1,1,'open-old',10,'{}',1,1000,'open')," ++
            "(2,1,1,'review-old',10,'{}',1,1000,'reviewing')," ++
            "(3,1,1,'resolved-old',10,'{}',1,1000,'resolved')," ++
            "(4,1,1,'dismissed-old',10,'{}',1,1000,'dismissed')," ++
            "(5,1,1,'resolved-new',10,'{}',190000,190000,'resolved');" ++
            "INSERT INTO ip_history(" ++
            "id,user_id,family,address_fingerprint," ++
            "first_seen_at,last_seen_at" ++
            ") VALUES" ++
            "(1,1,6,zeroblob(16),1,1000)," ++
            "(2,1,6,zeroblob(16),1,1001)," ++
            "(3,1,6,zeroblob(16),190000,190000);",
    );
    const first = try pruneEvidence(
        std.testing.allocator,
        &store.database,
        200_000,
        3,
    );
    try std.testing.expectEqual(@as(usize, 2), first.anomalies);
    try std.testing.expectEqual(@as(usize, 1), first.source_history);
    try std.testing.expectEqual(@as(usize, 3), first.total());
    try std.testing.expectEqual(
        @as(i64, 3),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM anomalies;",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 2),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM anomalies WHERE " ++
                "state IN ('open','reviewing');",
        ),
    );
    const second = try pruneEvidence(
        std.testing.allocator,
        &store.database,
        200_000,
        1,
    );
    try std.testing.expectEqual(@as(usize, 1), second.source_history);
    try std.testing.expectEqual(
        @as(i64, 1),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM ip_history;",
        ),
    );
    try std.testing.expectError(
        error.InvalidPruneBatch,
        pruneEvidence(
            std.testing.allocator,
            &store.database,
            200_000,
            0,
        ),
    );
}

test "rejected announce evidence is durable idempotent and not accounting" {
    var store = try storage.ControlStore.initialize(
        std.testing.allocator,
        ":memory:",
    );
    defer store.close();
    try store.database.exec(
        std.testing.allocator,
        "INSERT INTO users(id,name,created_at) VALUES(1,'rejected',1);" ++
            "INSERT INTO torrents(" ++
            "id,info_hash,size_bytes,access,enabled,created_at,updated_at" ++
            ") VALUES(1,zeroblob(20),1000,'private',1,1,1);",
    );
    const options: reducer.Options = .{
        .announce_interval_seconds = 1800,
        .seed_grace_seconds = 120,
    };
    var rejected = fixture(1, 1);
    rejected.flags.direct_evidence = .principal_session_limit;
    const first = try applyBatch(
        std.testing.allocator,
        &store.database,
        &.{ rejected, rejected },
        options,
        1010,
    );
    try std.testing.expectEqual(@as(usize, 1), first.evidence);
    try std.testing.expectEqual(@as(usize, 1), first.duplicates);
    try std.testing.expectEqual(
        @as(i64, 0),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM accounting_ledger;",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 0),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM accounting_sessions;",
        ),
    );

    var repeated = rejected;
    std.mem.writeInt(u64, repeated.observation_id[8..16], 2, .big);
    repeated.observed_wall_seconds += 1;
    const second = try applyBatch(
        std.testing.allocator,
        &store.database,
        &.{repeated},
        options,
        1011,
    );
    try std.testing.expectEqual(@as(usize, 1), second.evidence);
    try std.testing.expectEqual(
        @as(i64, 2),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM anomaly_evidence_events;",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 2),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count FROM anomalies WHERE " ++
                "kind='principal_session_limit';",
        ),
    );
}

test "heuristic hold preserves raw traffic and withholds only credited upload" {
    var store = try storage.ControlStore.initialize(
        std.testing.allocator,
        ":memory:",
    );
    defer store.close();
    try store.database.exec(
        std.testing.allocator,
        "INSERT INTO users(id,name,created_at) VALUES(1,'held',1);" ++
            "INSERT INTO torrents(" ++
            "id,info_hash,size_bytes,access,enabled,created_at,updated_at" ++
            ") VALUES(1,zeroblob(20),1000,'private',1,1,1);",
    );
    const options: reducer.Options = .{
        .announce_interval_seconds = 1800,
        .seed_grace_seconds = 120,
    };
    var baseline = fixture(1, 1);
    baseline.event = .started;
    baseline.flags.inserted_session = true;
    var update = fixture(2, 2);
    update.uploaded = 200;
    update.observed_monotonic_seconds = 101;
    update.observed_wall_seconds = 1001;
    update.flags.hold_credit = true;
    _ = try applyBatch(
        std.testing.allocator,
        &store.database,
        &.{ baseline, update },
        options,
        1010,
    );
    try std.testing.expectEqual(
        @as(i64, 100),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT raw_uploaded FROM user_totals WHERE user_id=1;",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 0),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT credited_uploaded FROM user_totals WHERE user_id=1;",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 200),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT amount FROM held_credits WHERE state='held';",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 0),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT sum(credited_upload_delta) FROM accounting_ledger;",
        ),
    );
}

test "new process reconnects to one durable session and recovers byte delta" {
    var store = try storage.ControlStore.initialize(
        std.testing.allocator,
        ":memory:",
    );
    defer store.close();
    try store.database.exec(
        std.testing.allocator,
        "INSERT INTO users(id,name,created_at) VALUES(1,'recovery',1);" ++
            "INSERT INTO torrents(" ++
            "id,info_hash,size_bytes,access,enabled,created_at,updated_at" ++
            ") VALUES(1,zeroblob(20),1000,'private',1,1,1);",
    );
    const options: reducer.Options = .{
        .announce_interval_seconds = 1800,
        .seed_grace_seconds = 120,
    };
    var baseline_observation = fixture(1, 1);
    baseline_observation.event = .started;
    baseline_observation.left = 0;
    _ = try applyBatch(
        std.testing.allocator,
        &store.database,
        &.{baseline_observation},
        options,
        1000,
    );

    var recovered = fixture(1, 1);
    std.mem.writeInt(u64, recovered.observation_id[0..8], 88, .big);
    recovered.uploaded = 175;
    recovered.downloaded = 250;
    recovered.left = 0;
    recovered.observed_monotonic_seconds = 10_000;
    recovered.observed_wall_seconds = 2000;
    _ = try applyBatch(
        std.testing.allocator,
        &store.database,
        &.{recovered},
        options,
        2000,
    );
    try std.testing.expectEqual(
        @as(i64, 1),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM accounting_sessions;",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 88),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT process_epoch FROM accounting_sessions;",
        ),
    );
    var totals = try store.database.prepare(
        std.testing.allocator,
        "SELECT raw_uploaded,raw_downloaded,credited_uploaded," ++
            "charged_downloaded,seed_seconds FROM user_totals " ++
            "WHERE user_id=1;",
    );
    defer totals.finalize();
    try totals.stepRow();
    try std.testing.expectEqual(@as(i64, 75), totals.columnInt(0));
    try std.testing.expectEqual(@as(i64, 50), totals.columnInt(1));
    try std.testing.expectEqual(@as(i64, 150), totals.columnInt(2));
    try std.testing.expectEqual(@as(i64, 25), totals.columnInt(3));
    try std.testing.expectEqual(@as(i64, 0), totals.columnInt(4));
}

test "overlapping sessions credit only the user-torrent seed-time union" {
    var store = try storage.ControlStore.initialize(
        std.testing.allocator,
        ":memory:",
    );
    defer store.close();
    try store.database.exec(
        std.testing.allocator,
        "INSERT INTO users(id,name,created_at) VALUES(1,'seed-union',1);" ++
            "INSERT INTO torrents(" ++
            "id,info_hash,size_bytes,access,enabled,created_at,updated_at" ++
            ") VALUES(1,zeroblob(20),1000,'private',1,1,1);",
    );
    const options: reducer.Options = .{
        .announce_interval_seconds = 1800,
        .seed_grace_seconds = 120,
    };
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

    _ = try applyBatch(
        std.testing.allocator,
        &store.database,
        &.{ first_a, first_b, next_a, next_b },
        options,
        1100,
    );
    try std.testing.expectEqual(
        @as(i64, 150),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT seed_seconds FROM user_torrent_totals " ++
                "WHERE user_id=1 AND torrent_id=1;",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 1),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM seed_coverage_intervals " ++
                "WHERE start_monotonic_seconds=100 " ++
                "AND end_monotonic_seconds=250;",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 150),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT sum(seed_seconds_delta) FROM accounting_ledger;",
        ),
    );
}
