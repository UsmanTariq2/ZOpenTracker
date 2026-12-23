//! The records of storage format 1, written by 0.3, that format 2 stores in
//! another way. Only the upgrade reads them; see `upgrade.zig`. Every other
//! table is the same in both formats.
const std = @import("std");
const model = @import("model.zig");
const table = @import("table.zig");
const Table = table.Table;
const SessionState = model.SessionState;
const ObligationState = model.ObligationState;

fn nonNegative(values: anytype) !void {
    inline for (values) |value| if (value < 0) return error.ConstraintViolation;
}

fn between(value: i64, minimum: i64, maximum: i64) !void {
    if (value < minimum or value > maximum) return error.ConstraintViolation;
}

pub const BonusPolicy = struct {
    pub const space: u16 = 30;
    pub const primary_key = .{"id"};
    id: i64 = 1,
    enabled: bool = false,
    micropoints_per_seed_hour: i64 = 0,
    maximum_credited_torrents: i64 = 1,
    minimum_seed_seconds: i64 = 0,
    balance_cap_micropoints: i64 = std.math.maxInt(i64),
    automatic_redemption_threshold_micropoints: ?i64 = null,
    automatic_redemption_micropoints: ?i64 = null,
    automatic_upload_credit_bytes: ?i64 = null,
    accrue_after_ledger_id: i64 = 0,
    generation: i64 = 0,
    updated_at: i64,
    updated_by: ?i64 = null,
    pub fn validate(row: BonusPolicy) !void {
        if (row.id != 1) return error.ConstraintViolation;
        try between(row.micropoints_per_seed_hour, 0, 1_000_000_000);
        try between(row.maximum_credited_torrents, 1, 1024);
        try between(row.minimum_seed_seconds, 0, 315_360_000);
        if (row.balance_cap_micropoints <= 0) return error.ConstraintViolation;
        const a = row.automatic_redemption_threshold_micropoints;
        const b = row.automatic_redemption_micropoints;
        const c = row.automatic_upload_credit_bytes;
        const all_null = a == null and b == null and c == null;
        const all_set = a != null and b != null and c != null;
        if (!all_null and !all_set) return error.ConstraintViolation;
        if (all_set and (a.? <= 0 or b.? <= 0 or c.? <= 0)) return error.ConstraintViolation;
        try nonNegative(.{ row.accrue_after_ledger_id, row.generation });
    }
};

pub const UserTorrentTotals = struct {
    pub const space: u16 = 15;
    pub const primary_key = .{ "user_id", "torrent_id" };
    pub const indexes = .{.{ .fields = .{"torrent_id"} }};
    user_id: i64,
    torrent_id: i64,
    raw_uploaded: i64 = 0,
    raw_downloaded: i64 = 0,
    credited_uploaded: i64 = 0,
    charged_downloaded: i64 = 0,
    seed_seconds: i64 = 0,
    snatches: i64 = 0,
    last_activity_at: i64,
    pub fn validate(row: UserTorrentTotals) !void {
        try nonNegative(.{
            row.raw_uploaded,       row.raw_downloaded, row.credited_uploaded,
            row.charged_downloaded, row.seed_seconds,   row.snatches,
        });
    }
};

pub const AccountingSession = struct {
    pub const space: u16 = 16;
    pub const primary_key = .{"id"};
    pub const auto_id = true;
    pub const indexes = .{
        .{ .fields = .{"private_session_tag"}, .unique = true },
        .{ .fields = .{ "user_id", "torrent_id", "state" } },
        .{ .fields = .{ "user_id", "torrent_id", "peer_fingerprint", "last_seen_at", "announce_key" } },
        .{ .fields = .{ "torrent_id", "state" } },
    };
    id: i64 = 0,
    process_epoch: i64,
    private_session_tag: [16]u8,
    user_id: i64,
    torrent_id: i64,
    peer_fingerprint: [16]u8,
    announce_key: i64,
    counter_epoch: i64 = 0,
    last_sequence: i64 = 0,
    last_uploaded: i64 = 0,
    last_downloaded: i64 = 0,
    last_left: i64 = 0,
    first_seen_at: i64,
    last_seen_at: i64,
    stopped_at: ?i64 = null,
    state: SessionState,
    anomaly_score: i64 = 0,
    session_incarnation: i64 = 1,
    last_monotonic_seconds: i64 = 0,
    completed_in_epoch: bool = false,
    epoch_downloaded: i64 = 0,
    pub fn validate(row: AccountingSession) !void {
        try nonNegative(.{
            row.process_epoch,    row.counter_epoch,          row.last_sequence,
            row.last_uploaded,    row.last_downloaded,        row.last_left,
            row.epoch_downloaded, row.last_monotonic_seconds,
        });
        try between(row.announce_key, 0, 4_294_967_295);
        if (row.session_incarnation <= 0) return error.ConstraintViolation;
    }
};

pub const Snatch = struct {
    pub const space: u16 = 17;
    pub const primary_key = .{"id"};
    pub const auto_id = true;
    pub const indexes = .{
        .{ .fields = .{ "session_id", "completed_at" }, .unique = true },
        .{ .fields = .{ "user_id", "torrent_id" } },
        .{ .fields = .{ "obligation_state", "id" } },
    };
    id: i64 = 0,
    user_id: i64,
    torrent_id: i64,
    session_id: i64,
    completed_at: i64,
    downloaded_in_epoch: i64,
    seed_seconds: i64 = 0,
    obligation_state: ObligationState,
    deadline_at: ?i64 = null,
    required_seed_seconds: i64 = 0,
    required_ratio_bp: i64 = 0,
    grace_until: ?i64 = null,
    policy_generation: i64 = 0,
    allowed_active_violations: i64 = 0,
    pub fn validate(row: Snatch) !void {
        try nonNegative(.{
            row.downloaded_in_epoch, row.seed_seconds,      row.required_seed_seconds,
            row.required_ratio_bp,   row.policy_generation, row.allowed_active_violations,
        });
    }
};

pub const LedgerEntry = struct {
    pub const space: u16 = 18;
    pub const primary_key = .{"id"};
    pub const auto_id = true;
    pub const indexes = .{
        .{ .fields = .{"source_observation_id"}, .unique = true },
        .{ .fields = .{ "user_id", "committed_at" } },
        .{ .fields = .{ "user_id", "observed_at", "torrent_id" } },
        .{ .fields = .{ "user_id", "torrent_id" } },
    };
    pub fn indexFilter(comptime i: usize, row: LedgerEntry) bool {
        return if (i == 2) row.seed_seconds_delta > 0 else true;
    }
    id: i64 = 0,
    observed_at: i64,
    committed_at: i64,
    user_id: i64,
    torrent_id: i64,
    session_id: ?i64,
    kind: []const u8,
    raw_upload_delta: i64 = 0,
    raw_download_delta: i64 = 0,
    credited_upload_delta: i64 = 0,
    charged_download_delta: i64 = 0,
    seed_seconds_delta: i64 = 0,
    source_observation_id: [16]u8,
    policy_generation: i64,
    detail_code: ?[]const u8 = null,
    pub fn validate(row: LedgerEntry) !void {
        try nonNegative(.{
            row.raw_upload_delta,       row.raw_download_delta, row.credited_upload_delta,
            row.charged_download_delta, row.seed_seconds_delta, row.policy_generation,
        });
    }
};

pub const BonusLedgerEntry = struct {
    pub const space: u16 = 19;
    pub const primary_key = .{"id"};
    pub const auto_id = true;
    pub const indexes = .{
        .{ .fields = .{ "source_ledger_id", "kind" }, .unique = true },
        .{ .fields = .{ "user_id", "occurred_at" } },
    };
    pub fn indexFilter(comptime i: usize, row: BonusLedgerEntry) bool {
        return if (i == 0) row.source_ledger_id != null else true;
    }
    id: i64 = 0,
    user_id: i64,
    occurred_at: i64,
    kind: []const u8,
    micropoints_delta: i64 = 0,
    upload_credit_delta: i64 = 0,
    admin_id: ?i64 = null,
    reason: ?[]const u8 = null,
    source_ledger_id: ?i64 = null,
};

pub const BonusAccrualState = struct {
    pub const space: u16 = 31;
    pub const primary_key = .{ "user_id", "torrent_id" };
    user_id: i64,
    torrent_id: i64,
    eligible_seed_seconds: i64 = 0,
    pending_numerator: i64 = 0,
    remainder_numerator: i64 = 0,
    qualified: bool = false,
    updated_at: i64,
    pub fn validate(row: BonusAccrualState) !void {
        try nonNegative(.{ row.eligible_seed_seconds, row.pending_numerator });
        try between(row.remainder_numerator, 0, 3599);
    }
};

pub const BonusAccrualSource = struct {
    pub const space: u16 = 32;
    pub const primary_key = .{"source_ledger_id"};
    pub const indexes = .{.{ .fields = .{ "user_id", "torrent_id", "source_ledger_id" } }};
    source_ledger_id: i64,
    user_id: i64,
    torrent_id: i64,
    source_seed_seconds: i64,
    eligible: bool,
    micropoints_awarded: i64 = 0,
    policy_generation: i64,
    processed_at: i64,
    pub fn validate(row: BonusAccrualSource) !void {
        if (row.source_seed_seconds <= 0) return error.ConstraintViolation;
        try nonNegative(.{ row.micropoints_awarded, row.policy_generation });
    }
};

pub const IpHistory = struct {
    pub const space: u16 = 25;
    pub const primary_key = .{"id"};
    pub const auto_id = true;
    pub const indexes = .{
        .{ .fields = .{ "user_id", "session_id", "family", "address_fingerprint" }, .unique = true },
        .{ .fields = .{ "credential_id", "last_seen_at", "address_fingerprint" } },
        .{ .fields = .{ "last_seen_at", "id" } },
    };
    id: i64 = 0,
    user_id: i64,
    session_id: ?i64 = null,
    family: i64,
    prefix: ?[]const u8 = null,
    address_fingerprint: [16]u8,
    first_seen_at: i64,
    last_seen_at: i64,
    credential_id: ?i64 = null,
    pub fn validate(row: IpHistory) !void {
        if (row.family != 4 and row.family != 6) return error.ConstraintViolation;
        if (row.credential_id) |id| try nonNegative(.{id});
    }
};

pub const BonusPolicies = Table(BonusPolicy);
pub const UserTorrentTotalsTable = Table(UserTorrentTotals);
pub const Sessions = Table(AccountingSession);
pub const Snatches = Table(Snatch);
pub const Ledger = Table(LedgerEntry);
pub const BonusLedger = Table(BonusLedgerEntry);
pub const BonusAccrualStates = Table(BonusAccrualState);
pub const BonusAccrualSources = Table(BonusAccrualSource);
pub const IpHistoryTable = Table(IpHistory);

/// The number at `position` of a key: 8 bytes, big-endian, sign bit flipped.
pub fn keyNumber(key: []const u8, position: usize) !i64 {
    const at = 3 + position * 8;
    if (key.len < at) return error.CorruptRecord;
    return number(key[at..]);
}

/// The number that `bytes`, part of a key, starts with.
pub fn number(bytes: []const u8) !i64 {
    if (bytes.len < 8) return error.CorruptRecord;
    return @bitCast(std.mem.readInt(u64, bytes[0..8], .big) ^ (1 << 63));
}

test "numbers are read back from keys" {
    const key = try Sessions.keyFor(.{@as(i64, 70_000)});
    try std.testing.expectEqual(@as(i64, 70_000), try keyNumber(key.bytes(), 0));
    try std.testing.expectError(error.CorruptRecord, keyNumber(key.bytes(), 1));
}
