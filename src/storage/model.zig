//! The control-plane data model: one row type per table.
//!
//! Space ids, field order and enum tag values are part of the on-disk
//! format. Never renumber or reorder them; only append fields (with a
//! default value) or add new tables and indexes (see docs/storage.md).
const std = @import("std");
const table = @import("table.zig");

pub const Table = table.Table;

fn nonNegative(values: anytype) !void {
    inline for (values) |value| if (value < 0) return error.ConstraintViolation;
}

fn optionalNonNegative(value: ?i64) !void {
    if (value) |inner| if (inner < 0) return error.ConstraintViolation;
}

fn between(value: i64, low: i64, high: i64) !void {
    if (value < low or value > high) return error.ConstraintViolation;
}

// ---------------------------------------------------------------- enums

pub const UserState = enum(u8) { enabled = 0, disabled = 1, banned = 2, deleted = 3 };
pub const CredentialScope = enum(u8) { http_tracker = 0, udp_tracker = 1, legacy_shared = 2 };
pub const Access = enum(u8) { public = 0, private = 1 };
pub const SessionState = enum(u8) { leecher = 0, seeder = 1, stopped = 2, expired = 3 };
pub const ObligationState = enum(u8) { none = 0, open = 1, satisfied = 2, missed = 3, waived = 4 };
pub const BanSubject = enum(u8) { user = 0, ip = 1, prefix = 2, credential = 3, torrent = 4, client = 5 };
pub const ClientAction = enum(u8) { allow = 0, deny = 1, warn = 2 };
pub const AnomalyState = enum(u8) { open = 0, reviewing = 1, resolved = 2, dismissed = 3 };
pub const EnforcementAction = enum(u8) { warn = 0, restrict_leech = 1, throttle = 2, @"suspend" = 3, ban = 4 };
pub const EnforcementSource = enum(u8) { policy = 0, admin = 1, heuristic = 2 };
pub const HeldCreditState = enum(u8) { held = 0, restored = 1, forfeited = 2 };
pub const IncidentKind = enum(u8) { stopped_cleanup_unpersisted = 0 };
pub const IncidentState = enum(u8) { open = 0, resolved = 1 };
pub const HeuristicLevel = enum(u8) {
    observe = 0,
    warn = 1,
    throttle = 2,
    hold_credit = 3,
    quarantine = 4,
    restrict_leech = 5,
};
pub const EvidenceKind = enum(u8) {
    principal_session_limit = 0,
    principal_leech_torrent_limit = 1,
    principal_seed_torrent_limit = 2,
    principal_torrent_session_limit = 3,
    principal_source_prefix_limit = 4,
    principal_rate_limit = 5,
    principal_minimum_interval = 6,
    invalid_completion = 7,
};

/// Kinds pre-seeded into anomaly_kind_policies on initialization.
pub const anomaly_kinds = [_][]const u8{
    "counter_reset",                   "monotonic_time_regression",
    "stale_sequence",                  "client_claim_warning",
    "large_baseline",                  "unexpected_started",
    "duplicate_completion",            "ghost_reappearance",
    "left_counter_mismatch",           "upload_speed_envelope",
    "download_speed_envelope",         "peer_key_churn",
    "credential_source_churn",         "principal_session_limit",
    "principal_leech_torrent_limit",   "principal_seed_torrent_limit",
    "principal_torrent_session_limit", "principal_source_prefix_limit",
    "principal_rate_limit",            "principal_minimum_interval",
    "invalid_completion",              "unreachable_endpoint",
};

// ---------------------------------------------------------------- identity

pub const Setting = struct {
    pub const space: u16 = 1;
    pub const primary_key = .{"key"};
    key: []const u8,
    value: []const u8,
    generation: i64,
    updated_at: i64,
    updated_by: ?i64,
    pub fn validate(row: Setting) !void {
        try nonNegative(.{row.generation});
    }
};

pub const Admin = struct {
    pub const space: u16 = 2;
    pub const primary_key = .{"id"};
    pub const auto_id = true;
    pub const indexes = .{.{ .fields = .{"name"}, .unique = true }};
    id: i64 = 0,
    name: []const u8,
    enabled: bool = true,
    created_at: i64,
    last_seen_at: ?i64 = null,
};

pub const AdminToken = struct {
    pub const space: u16 = 3;
    pub const primary_key = .{"id"};
    pub const auto_id = true;
    pub const indexes = .{
        .{ .fields = .{"digest"}, .unique = true },
        .{ .fields = .{"admin_id"} },
    };
    id: i64 = 0,
    admin_id: i64,
    digest: [32]u8,
    created_at: i64,
    expires_at: ?i64 = null,
    revoked_at: ?i64 = null,
    label: ?[]const u8 = null,
};

pub const User = struct {
    pub const space: u16 = 4;
    pub const primary_key = .{"id"};
    pub const auto_id = true;
    pub const indexes = .{.{ .fields = .{"name"}, .unique = true }};
    id: i64 = 0,
    name: []const u8,
    state: UserState = .enabled,
    created_at: i64,
    disabled_at: ?i64 = null,
    notes: ?[]const u8 = null,
};

pub const TrackerCredential = struct {
    pub const space: u16 = 5;
    pub const primary_key = .{"id"};
    pub const auto_id = true;
    pub const indexes = .{
        .{ .fields = .{"digest"}, .unique = true },
        .{ .fields = .{ "user_id", "scope" } },
    };
    id: i64 = 0,
    user_id: i64,
    scope: CredentialScope,
    digest: [32]u8,
    created_at: i64,
    not_before: i64,
    expires_at: ?i64 = null,
    revoked_at: ?i64 = null,
    rotation_parent_id: ?i64 = null,
    label: ?[]const u8 = null,
    last_used_at: ?i64 = null,
};

pub const TrackerGroup = struct {
    pub const space: u16 = 6;
    pub const primary_key = .{"id"};
    pub const auto_id = true;
    pub const indexes = .{
        .{ .fields = .{"name"}, .unique = true },
        .{ .fields = .{"hot_slot"}, .unique = true },
    };
    id: i64 = 0,
    name: []const u8,
    enabled: bool = true,
    hot_slot: ?i64 = null,
    pub fn validate(row: TrackerGroup) !void {
        if (row.hot_slot) |slot| try between(slot, 0, 63);
    }
};

pub const UserGroup = struct {
    pub const space: u16 = 7;
    pub const primary_key = .{ "user_id", "group_id" };
    pub const indexes = .{.{ .fields = .{"group_id"} }};
    user_id: i64,
    group_id: i64,
};

pub const Torrent = struct {
    pub const space: u16 = 8;
    pub const primary_key = .{"id"};
    pub const auto_id = true;
    pub const indexes = .{.{ .fields = .{"info_hash"}, .unique = true }};
    id: i64 = 0,
    info_hash: [20]u8,
    size_bytes: i64,
    access: Access,
    enabled: bool = true,
    completed_total: i64 = 0,
    upload_multiplier_bp: i64 = 10_000,
    download_multiplier_bp: i64 = 10_000,
    created_at: i64,
    updated_at: i64,
    pub fn validate(row: Torrent) !void {
        try nonNegative(.{ row.size_bytes, row.completed_total });
        try between(row.upload_multiplier_bp, 0, 1_000_000);
        try between(row.download_multiplier_bp, 0, 1_000_000);
    }
};

pub const TorrentGroup = struct {
    pub const space: u16 = 9;
    pub const primary_key = .{ "torrent_id", "group_id" };
    pub const indexes = .{.{ .fields = .{"group_id"} }};
    torrent_id: i64,
    group_id: i64,
};

// ---------------------------------------------------------------- policy

pub const RatioPolicy = struct {
    pub const space: u16 = 10;
    pub const primary_key = .{"id"};
    pub const auto_id = true;
    pub const indexes = .{.{ .fields = .{"name"}, .unique = true }};
    id: i64 = 0,
    name: []const u8,
    minimum_ratio_bp: i64,
    grace_download_bytes: i64,
    grace_seconds: i64,
    enabled: bool = true,
    maximum_hit_and_runs: i64 = 4_294_967_295,
    restriction_seconds: ?i64 = null,
    seed_only_recovery: bool = true,
    pub fn validate(row: RatioPolicy) !void {
        try nonNegative(.{ row.minimum_ratio_bp, row.grace_download_bytes, row.grace_seconds });
        try between(row.maximum_hit_and_runs, 0, 4_294_967_295);
        if (row.restriction_seconds) |value| if (value <= 0) return error.ConstraintViolation;
    }
};

pub const SeedPolicy = struct {
    pub const space: u16 = 11;
    pub const primary_key = .{"id"};
    pub const auto_id = true;
    pub const indexes = .{.{ .fields = .{"name"}, .unique = true }};
    id: i64 = 0,
    name: []const u8,
    required_seed_seconds: i64,
    deadline_seconds: i64,
    minimum_ratio_bp: i64,
    enabled: bool = true,
    completion_grace_seconds: i64 = 0,
    allowed_active_violations: i64 = 0,
    pub fn validate(row: SeedPolicy) !void {
        try nonNegative(.{
            row.required_seed_seconds,     row.deadline_seconds,
            row.minimum_ratio_bp,          row.completion_grace_seconds,
            row.allowed_active_violations,
        });
    }
};

pub const TorrentSeedPolicy = struct {
    pub const space: u16 = 12;
    pub const primary_key = .{"torrent_id"};
    pub const indexes = .{.{ .fields = .{"policy_id"} }};
    torrent_id: i64,
    policy_id: i64,
};

pub const UserLimitOverride = struct {
    pub const space: u16 = 13;
    pub const primary_key = .{"user_id"};
    user_id: i64,
    max_sessions: ?i64 = null,
    max_leech_torrents: ?i64 = null,
    max_seed_torrents: ?i64 = null,
    max_sessions_per_torrent: ?i64 = null,
    max_source_prefixes: ?i64 = null,
    ratio_policy_id: ?i64 = null,
    requests_per_second: ?i64 = null,
    request_burst: ?i64 = null,
    minimum_announce_interval_seconds: ?i64 = null,
    pub fn validate(row: UserLimitOverride) !void {
        if (row.max_sessions) |v| if (v <= 0) return error.ConstraintViolation;
        try optionalNonNegative(row.max_leech_torrents);
        try optionalNonNegative(row.max_seed_torrents);
        if (row.max_sessions_per_torrent) |v| if (v <= 0) return error.ConstraintViolation;
        if (row.max_source_prefixes) |v| if (v <= 0) return error.ConstraintViolation;
        if (row.requests_per_second) |v| try between(v, 0, 1_000_000);
        if (row.request_burst) |v| try between(v, 0, 1_000_000);
        if (row.minimum_announce_interval_seconds) |v| try between(v, 0, 86_400);
    }
};

pub const LimitPolicy = struct {
    pub const space: u16 = 33;
    pub const primary_key = .{"id"};
    id: i64 = 1,
    max_sessions: i64 = 4_294_967_295,
    max_leech_torrents: i64 = 4_294_967_295,
    max_seed_torrents: i64 = 4_294_967_295,
    max_sessions_per_torrent: i64 = 4_294_967_295,
    max_source_prefixes: i64 = 4_294_967_295,
    requests_per_second: i64 = 0,
    request_burst: i64 = 0,
    minimum_announce_interval_seconds: i64 = 0,
    generation: i64 = 0,
    updated_at: i64,
    updated_by: ?i64 = null,
    pub fn validate(row: LimitPolicy) !void {
        if (row.id != 1) return error.ConstraintViolation;
        try between(row.max_sessions, 1, 4_294_967_295);
        try between(row.max_leech_torrents, 0, 4_294_967_295);
        try between(row.max_seed_torrents, 0, 4_294_967_295);
        try between(row.max_sessions_per_torrent, 1, 4_294_967_295);
        try between(row.max_source_prefixes, 1, 4_294_967_295);
        try between(row.requests_per_second, 0, 1_000_000);
        try between(row.request_burst, 0, 1_000_000);
        try between(row.minimum_announce_interval_seconds, 0, 86_400);
        try nonNegative(.{row.generation});
        const off = row.requests_per_second == 0 and row.request_burst == 0;
        const on = row.requests_per_second > 0 and row.request_burst >= row.requests_per_second;
        if (!off and !on) return error.ConstraintViolation;
    }
};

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
        try nonNegative(.{row.generation});
    }
};

pub const AnomalyPolicy = struct {
    pub const space: u16 = 34;
    pub const primary_key = .{"id"};
    id: i64 = 1,
    maximum_upload_bytes_per_second: i64 = 0,
    maximum_download_bytes_per_second: i64 = 0,
    large_baseline_bytes: i64 = 0,
    identity_window_seconds: i64 = 3600,
    maximum_keys_per_peer: i64 = 0,
    maximum_sources_per_credential: i64 = 0,
    retention_seconds: i64 = 7_776_000,
    generation: i64 = 0,
    updated_at: i64,
    updated_by: ?i64 = null,
    pub fn validate(row: AnomalyPolicy) !void {
        if (row.id != 1) return error.ConstraintViolation;
        try nonNegative(.{
            row.maximum_upload_bytes_per_second,
            row.maximum_download_bytes_per_second,
            row.large_baseline_bytes,
            row.generation,
        });
        try between(row.identity_window_seconds, 60, 604_800);
        try between(row.maximum_keys_per_peer, 0, 1024);
        try between(row.maximum_sources_per_credential, 0, 65_536);
        try between(row.retention_seconds, 86_400, 31_536_000);
    }
};

pub const AnomalyResponsePolicy = struct {
    pub const space: u16 = 36;
    pub const primary_key = .{"id"};
    id: i64 = 1,
    enabled: bool = false,
    decay_interval_seconds: i64 = 3600,
    decay_points: i64 = 10,
    maximum_score: i64 = 10_000,
    warn_threshold: i64 = 0,
    throttle_threshold: i64 = 0,
    hold_credit_threshold: i64 = 0,
    quarantine_threshold: i64 = 0,
    restrict_leech_threshold: i64 = 0,
    response_duration_seconds: i64 = 3600,
    throttle_requests_per_second: i64 = 1,
    throttle_request_burst: i64 = 2,
    throttle_minimum_interval_seconds: i64 = 60,
    generation: i64 = 0,
    updated_at: i64,
    updated_by: ?i64 = null,
    pub fn validate(row: AnomalyResponsePolicy) !void {
        if (row.id != 1) return error.ConstraintViolation;
        try between(row.decay_interval_seconds, 60, 604_800);
        try between(row.decay_points, 1, 1_000_000);
        try between(row.maximum_score, 1, 1_000_000);
        try nonNegative(.{
            row.warn_threshold,           row.throttle_threshold,
            row.hold_credit_threshold,    row.quarantine_threshold,
            row.restrict_leech_threshold, row.generation,
        });
        try between(row.response_duration_seconds, 60, 604_800);
        try between(row.throttle_requests_per_second, 1, 1_000_000);
        try between(row.throttle_request_burst, 1, 1_000_000);
        try between(row.throttle_minimum_interval_seconds, 1, 86_400);
    }
};

pub const AnomalyKindPolicy = struct {
    pub const space: u16 = 37;
    pub const primary_key = .{"kind"};
    kind: []const u8,
    enabled: bool = false,
    points: i64 = 0,
    contribution_cap: i64 = 0,
    generation: i64 = 0,
    updated_at: i64,
    updated_by: ?i64 = null,
    pub fn validate(row: AnomalyKindPolicy) !void {
        try between(row.points, 0, 1_000_000);
        try between(row.contribution_cap, 0, 1_000_000);
        try nonNegative(.{row.generation});
    }
};

// ---------------------------------------------------------------- accounting

pub const UserTotals = struct {
    pub const space: u16 = 14;
    pub const primary_key = .{"user_id"};
    user_id: i64,
    raw_uploaded: i64 = 0,
    raw_downloaded: i64 = 0,
    credited_uploaded: i64 = 0,
    charged_downloaded: i64 = 0,
    seed_seconds: i64 = 0,
    snatches: i64 = 0,
    bonus_micropoints: i64 = 0,
    updated_at: i64,
    /// A total once was as large as it can be, and what came on top is lost.
    /// Only absurd counters do that. The sum of the torrents then differs.
    reached_maximum: bool = false,
    pub fn validate(row: UserTotals) !void {
        try nonNegative(.{
            row.raw_uploaded,       row.raw_downloaded, row.credited_uploaded,
            row.charged_downloaded, row.seed_seconds,   row.snatches,
        });
    }
};

/// Everything about one user on one torrent lies side by side in the file: the
/// totals, then the clients, then the completions.
const pair_space: u16 = 50;

pub const SeedingSpan = struct { start: u64, seconds: u64 };

/// Progress of the seeding bonus. It counts only under the bonus policy with
/// this generation.
pub const BonusProgress = struct {
    generation: i64 = 0,
    eligible_seed_seconds: i64 = 0,
    pending_numerator: i64 = 0,
    remainder_numerator: i64 = 0,
    qualified: bool = false,
};

pub const UserTorrentTotals = struct {
    pub const space: u16 = pair_space;
    pub const primary_key = .{ "user_id", "torrent_id" };
    pub const cluster = .{ .fields = 2, .tag = 1 };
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
    /// The highest number a completion of this user and torrent has had.
    last_completion: i64 = 0,
    /// When the user was already seeding, in the monotonic time of one run of
    /// the tracker, so that several clients are not credited for the same time.
    seeding_epoch: u64 = 0,
    seeding: []const SeedingSpan = &.{},
    bonus: BonusProgress = .{},
    pub fn validate(row: UserTorrentTotals) !void {
        try nonNegative(.{
            row.raw_uploaded,       row.raw_downloaded,  row.credited_uploaded,
            row.charged_downloaded, row.seed_seconds,    row.snatches,
            row.last_activity_at,   row.last_completion,
        });
        try nonNegative(.{ row.bonus.eligible_seed_seconds, row.bonus.pending_numerator });
        try between(row.bonus.remainder_numerator, 0, 3599);
        for (row.seeding) |span| if (span.seconds == 0 or
            span.seconds > std.math.maxInt(i64) or span.start > std.math.maxInt(i64))
            return error.ConstraintViolation;
    }
};

/// What one announce key of a client last reported. The accounting rules read
/// it; see `accounting/reducer.zig`.
pub const ClientKey = struct {
    announce_key: u32,
    first_seen_at: i64,
    last_seen_at: i64,
    process_epoch: u64,
    session_incarnation: u64,
    last_sequence: u64,
    /// The client run this key belongs to.
    counter_epoch: u64,
    last_uploaded: u64,
    last_downloaded: u64,
    last_left: u64,
    last_monotonic_seconds: u64,
    epoch_downloaded: u64,
    completed_in_epoch: bool,
    stopped: bool,
};

/// An announce key the record no longer describes, for the key-change check.
pub const FormerKey = struct { announce_key: u32, last_seen_at: i64 };

/// One client: a user's peer fingerprint on a torrent. `id` is the session
/// number in the API.
pub const Client = struct {
    /// The rules look at a key and the eight most recent others.
    pub const maximum_keys = 9;
    pub const space: u16 = pair_space;
    pub const primary_key = .{ "user_id", "torrent_id", "peer_fingerprint" };
    pub const cluster = .{ .fields = 2, .tag = 2 };
    pub const auto_id = true;
    pub const indexes = .{.{ .fields = .{"id"}, .unique = true }};
    id: i64 = 0,
    user_id: i64,
    torrent_id: i64,
    peer_fingerprint: [16]u8,
    /// Number of the newest completion, which this client's seeding counts for.
    completion: i64 = 0,
    keys: []const ClientKey,
    former_keys: []const FormerKey = &.{},
    /// When it last announced, in seconds that the tracker has run (see
    /// `accounting/writer.zig`). A wrong clock does not change its age.
    seen_running: i64 = 0,
    pub fn validate(row: Client) !void {
        if (row.keys.len == 0 or row.keys.len > maximum_keys or row.completion < 0 or row.seen_running < 0)
            return error.ConstraintViolation;
        for (row.keys) |key| {
            try nonNegative(.{ key.first_seen_at, key.last_seen_at });
            if (key.session_incarnation == 0) return error.ConstraintViolation;
            for ([_]u64{
                key.process_epoch, key.session_incarnation, key.last_sequence,
                key.counter_epoch, key.last_uploaded,       key.last_downloaded,
                key.last_left,     key.epoch_downloaded,    key.last_monotonic_seconds,
            }) |value| if (value > std.math.maxInt(i64)) return error.ConstraintViolation;
        }
    }

    /// The key that announced last.
    pub fn latest(row: Client) ClientKey {
        var result = row.keys[0];
        for (row.keys[1..]) |key| if (key.last_seen_at > result.last_seen_at or
            (key.last_seen_at == result.last_seen_at and key.last_sequence > result.last_sequence))
        {
            result = key;
        };
        return result;
    }

    pub fn state(row: Client) SessionState {
        const key = row.latest();
        if (key.stopped) return .stopped;
        return if (key.last_left == 0) .seeder else .leecher;
    }

    pub fn firstSeen(row: Client) i64 {
        var first = row.keys[0].first_seen_at;
        for (row.keys[1..]) |key| first = @min(first, key.first_seen_at);
        return first;
    }
};

/// A finished download and its seeding obligation.
pub const Snatch = struct {
    pub const space: u16 = pair_space;
    pub const primary_key = .{ "user_id", "torrent_id", "number" };
    pub const cluster = .{ .fields = 2, .tag = 3 };
    pub const auto_id = true;
    pub const indexes = .{
        .{ .fields = .{"id"}, .unique = true },
        .{ .fields = .{"obligation_state"} },
    };
    /// Only the undecided ones are ever looked for.
    pub fn indexFilter(comptime i: usize, row: Snatch) bool {
        return i == 0 or row.obligation_state == .open or row.obligation_state == .missed;
    }
    id: i64 = 0,
    user_id: i64,
    torrent_id: i64,
    /// Counts up for each user and torrent.
    number: i64,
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
        if (row.number <= 0) return error.ConstraintViolation;
        try nonNegative(.{
            row.downloaded_in_epoch, row.seed_seconds,      row.required_seed_seconds,
            row.required_ratio_bp,   row.policy_generation, row.allowed_active_violations,
        });
    }
};

/// A network address a passkey was used from, as a fingerprint.
pub const SourceAddress = struct {
    pub const space: u16 = 51;
    pub const primary_key = .{ "user_id", "credential_id", "address_fingerprint" };
    pub const compact_key = true;
    user_id: i64,
    credential_id: i64,
    address_fingerprint: [16]u8,
    family: u8,
    first_seen_at: i64,
    last_seen_at: i64,
    pub fn validate(row: SourceAddress) !void {
        if (row.family != 4 and row.family != 6) return error.ConstraintViolation;
        try nonNegative(.{ row.first_seen_at, row.last_seen_at });
    }
};

pub const SeedingInterval = struct {
    torrent_id: i64,
    /// Its end, in wall time.
    ended_at: i64,
    seconds: i64,
};

/// Credited seeding that waits for its bonus, in the order it arrived: one list
/// per user and half hour, in parts so that adding to a long one stays cheap.
/// Only used while a bonus policy is on, and deleted when settled.
pub const SeedingList = struct {
    pub const period_seconds: i64 = 1800;
    pub const space: u16 = 52;
    pub const primary_key = .{ "period", "user_id", "part" };
    pub const compact_key = true;
    period: i64,
    user_id: i64,
    part: i64,
    /// Generation of the bonus policy when the intervals were stored. Those of
    /// an earlier policy earn nothing, but still compete.
    policy_generation: i64,
    intervals: []const SeedingInterval,
    pub fn validate(row: SeedingList) !void {
        if (row.intervals.len == 0) return error.ConstraintViolation;
        for (row.intervals) |interval| if (interval.seconds <= 0 or interval.ended_at < 0 or
            interval.torrent_id <= 0) return error.ConstraintViolation;
    }
};

pub const BonusLedgerEntry = struct {
    pub const space: u16 = 53;
    pub const primary_key = .{"id"};
    pub const auto_id = true;
    pub const indexes = .{
        .{ .fields = .{ "user_id", "accrual_day" }, .unique = true },
        .{ .fields = .{ "user_id", "occurred_at" } },
    };
    pub fn indexFilter(comptime i: usize, row: BonusLedgerEntry) bool {
        return i != 0 or row.accrual_day != null;
    }
    id: i64 = 0,
    user_id: i64,
    occurred_at: i64,
    kind: []const u8,
    micropoints_delta: i64 = 0,
    upload_credit_delta: i64 = 0,
    admin_id: ?i64 = null,
    reason: ?[]const u8 = null,
    /// Automatic points of one user and day share an entry. Days since 1970.
    accrual_day: ?i64 = null,
};

pub const ManualAdjustment = struct {
    pub const space: u16 = 20;
    pub const primary_key = .{"id"};
    pub const auto_id = true;
    pub const indexes = .{.{ .fields = .{ "user_id", "torrent_id" } }};
    id: i64 = 0,
    user_id: i64,
    torrent_id: ?i64 = null,
    upload_credit_delta: i64 = 0,
    download_charge_delta: i64 = 0,
    admin_id: i64,
    reason: []const u8,
    created_at: i64,
    pub fn validate(row: ManualAdjustment) !void {
        if (row.reason.len == 0) return error.ConstraintViolation;
    }
};

pub const AccountingIncident = struct {
    pub const space: u16 = 29;
    pub const primary_key = .{"kind"};
    kind: IncidentKind,
    first_seen_at: i64,
    last_seen_at: i64,
    count: i64,
    evidence_json: []const u8,
    state: IncidentState = .open,
    resolved_at: ?i64 = null,
    resolution: ?[]const u8 = null,
    resolved_by: ?i64 = null,
    pub fn validate(row: AccountingIncident) !void {
        if (row.count <= 0) return error.ConstraintViolation;
    }
};

pub const HeldCredit = struct {
    pub const space: u16 = 41;
    pub const primary_key = .{"id"};
    pub const auto_id = true;
    pub const indexes = .{
        .{ .fields = .{"source_observation_id"}, .unique = true },
        .{ .fields = .{ "user_id", "state", "held_at", "id" } },
    };
    id: i64 = 0,
    source_observation_id: [16]u8,
    user_id: i64,
    torrent_id: ?i64 = null,
    amount: i64,
    policy_generation: i64,
    held_at: i64,
    state: HeldCreditState,
    restored_at: ?i64 = null,
    restored_by: ?i64 = null,
    restoration_adjustment_id: ?i64 = null,
    reason: ?[]const u8 = null,
    pub fn validate(row: HeldCredit) !void {
        if (row.amount <= 0 or row.policy_generation < 0) return error.ConstraintViolation;
        if (row.state == .held and row.restored_at != null) return error.ConstraintViolation;
    }
};

/// The files that a split site keeps the records of its users in. Without any,
/// the main file has them.
pub const Partition = struct {
    pub const space: u16 = 54;
    pub const primary_key = .{"number"};
    number: i64,
    generation: i64,
    /// Empty for the folder of the main file. Nothing else is supported yet.
    location: []const u8 = "",
    pub fn validate(row: Partition) !void {
        if (row.number < 0 or row.generation <= 0) return error.ConstraintViolation;
    }
};

// ---------------------------------------------------------------- enforcement

pub const Ban = struct {
    pub const space: u16 = 21;
    pub const primary_key = .{"id"};
    pub const auto_id = true;
    pub const indexes = .{.{ .fields = .{ "subject_type", "subject_value", "enabled" } }};
    id: i64 = 0,
    subject_type: BanSubject,
    subject_value: []const u8,
    starts_at: i64,
    expires_at: ?i64 = null,
    enabled: bool = true,
    reason: []const u8,
    created_by: i64,
    created_at: i64,
};

pub const ClientRule = struct {
    pub const space: u16 = 22;
    pub const primary_key = .{"id"};
    pub const auto_id = true;
    id: i64 = 0,
    action: ClientAction,
    peer_id_prefix: ?[]const u8 = null,
    user_agent_pattern: ?[]const u8 = null,
    starts_at: i64,
    expires_at: ?i64 = null,
    reason: []const u8,
    pub fn validate(row: ClientRule) !void {
        if (row.peer_id_prefix == null and row.user_agent_pattern == null)
            return error.ConstraintViolation;
    }
};

pub const Anomaly = struct {
    pub const space: u16 = 23;
    pub const primary_key = .{"id"};
    pub const auto_id = true;
    pub const indexes = .{
        .{ .fields = .{ "state", "last_seen_at", "id" } },
        .{ .fields = .{ "score_dirty", "id" } },
        .{ .fields = .{ "user_id", "torrent_id", "session_id", "kind", "state", "id" } },
        .{ .fields = .{ "user_id", "id" } },
    };
    id: i64 = 0,
    user_id: i64,
    torrent_id: ?i64 = null,
    session_id: ?i64 = null,
    kind: []const u8,
    severity: i64,
    evidence_json: []const u8,
    first_seen_at: i64,
    last_seen_at: i64,
    count: i64 = 1,
    state: AnomalyState,
    resolution: ?[]const u8 = null,
    resolved_by: ?i64 = null,
    score_dirty: bool = true,
    reviewed_at: ?i64 = null,
    reviewed_by: ?i64 = null,
    resolved_at: ?i64 = null,
    pub fn validate(row: Anomaly) !void {
        try between(row.severity, 0, 100);
        if (row.count <= 0) return error.ConstraintViolation;
    }
};

pub const EnforcementActionRow = struct {
    pub const space: u16 = 24;
    pub const primary_key = .{"id"};
    pub const auto_id = true;
    pub const indexes = .{.{ .fields = .{ "user_id", "id" } }};
    id: i64 = 0,
    user_id: i64,
    action: EnforcementAction,
    starts_at: i64,
    expires_at: ?i64 = null,
    source: EnforcementSource,
    reason: []const u8,
    policy_generation: i64,
    cleared_at: ?i64 = null,
    pub fn validate(row: EnforcementActionRow) !void {
        try nonNegative(.{row.policy_generation});
    }
};

pub const AuditEntry = struct {
    pub const space: u16 = 26;
    pub const primary_key = .{"id"};
    pub const auto_id = true;
    id: i64 = 0,
    occurred_at: i64,
    admin_id: ?i64 = null,
    operation: []const u8,
    target_type: ?[]const u8 = null,
    target_id: ?i64 = null,
    request_id: ?[]const u8 = null,
    remote_fingerprint: ?[]const u8 = null,
    success: bool,
    detail_json: []const u8,
    admin_token_id: ?i64 = null,
};

pub const IdempotencyResult = struct {
    pub const space: u16 = 27;
    pub const primary_key = .{ "admin_id", "request_id" };
    admin_id: i64,
    request_id: []const u8,
    request_digest: [32]u8,
    response_code: i64,
    response_json: []const u8,
    created_at: i64,
    expires_at: i64,
};

pub const EvidenceEvent = struct {
    pub const space: u16 = 35;
    pub const primary_key = .{"observation_id"};
    pub const indexes = .{.{ .fields = .{ "observed_at", "observation_id" } }};
    observation_id: [16]u8,
    user_id: i64,
    torrent_id: ?i64 = null,
    credential_id: i64,
    kind: EvidenceKind,
    peer_fingerprint: [16]u8,
    source_fingerprint: [16]u8,
    observed_at: i64,
    policy_generation: i64,
    pub fn validate(row: EvidenceEvent) !void {
        try nonNegative(.{ row.credential_id, row.policy_generation });
    }
};

pub const ScoreContribution = struct {
    pub const space: u16 = 38;
    pub const primary_key = .{"anomaly_id"};
    pub const indexes = .{
        // Decay sweep: only contributions that still carry a score.
        .{ .fields = .{ "decayed_at", "anomaly_id" } },
        .{ .fields = .{ "user_id", "anomaly_id" } },
    };
    pub fn indexFilter(comptime i: usize, row: ScoreContribution) bool {
        return if (i == 0) row.score > 0 else true;
    }
    anomaly_id: i64,
    user_id: i64,
    score: i64 = 0,
    scored_count: i64 = 0,
    decayed_at: i64,
    updated_at: i64,
    pub fn validate(row: ScoreContribution) !void {
        try nonNegative(.{ row.score, row.scored_count });
    }
};

pub const UserAnomalyScore = struct {
    pub const space: u16 = 39;
    pub const primary_key = .{"user_id"};
    user_id: i64,
    score: i64 = 0,
    updated_at: i64,
    pub fn validate(row: UserAnomalyScore) !void {
        try nonNegative(.{row.score});
    }
};

pub const HeuristicResponse = struct {
    pub const space: u16 = 40;
    pub const primary_key = .{"user_id"};
    pub const indexes = .{.{ .fields = .{ "level", "expires_at", "user_id" } }};
    user_id: i64,
    level: HeuristicLevel,
    score: i64,
    starts_at: i64,
    expires_at: ?i64 = null,
    policy_generation: i64,
    updated_at: i64,
    pub fn validate(row: HeuristicResponse) !void {
        try nonNegative(.{ row.score, row.policy_generation });
        if (row.level == .observe) {
            if (row.expires_at != null) return error.ConstraintViolation;
        } else {
            const expires = row.expires_at orelse return error.ConstraintViolation;
            if (expires <= row.starts_at) return error.ConstraintViolation;
        }
    }
};

// ---------------------------------------------------------------- registry

pub const Settings = Table(Setting);
pub const Admins = Table(Admin);
pub const AdminTokens = Table(AdminToken);
pub const Users = Table(User);
pub const Credentials = Table(TrackerCredential);
pub const Groups = Table(TrackerGroup);
pub const UserGroups = Table(UserGroup);
pub const Torrents = Table(Torrent);
pub const TorrentGroups = Table(TorrentGroup);
pub const RatioPolicies = Table(RatioPolicy);
pub const SeedPolicies = Table(SeedPolicy);
pub const TorrentSeedPolicies = Table(TorrentSeedPolicy);
pub const UserLimitOverrides = Table(UserLimitOverride);
pub const UserTotalsTable = Table(UserTotals);
pub const UserTorrentTotalsTable = Table(UserTorrentTotals);
pub const Clients = Table(Client);
pub const Snatches = Table(Snatch);
pub const BonusLedger = Table(BonusLedgerEntry);
pub const ManualAdjustments = Table(ManualAdjustment);
pub const Bans = Table(Ban);
pub const ClientRules = Table(ClientRule);
pub const Anomalies = Table(Anomaly);
pub const EnforcementActions = Table(EnforcementActionRow);
pub const SourceAddresses = Table(SourceAddress);
pub const SeedingLists = Table(SeedingList);
pub const Audit = Table(AuditEntry);
pub const Idempotency = Table(IdempotencyResult);
pub const Incidents = Table(AccountingIncident);
pub const BonusPolicies = Table(BonusPolicy);
pub const LimitPolicies = Table(LimitPolicy);
pub const AnomalyPolicies = Table(AnomalyPolicy);
pub const EvidenceEvents = Table(EvidenceEvent);
pub const ResponsePolicies = Table(AnomalyResponsePolicy);
pub const KindPolicies = Table(AnomalyKindPolicy);
pub const ScoreContributions = Table(ScoreContribution);
pub const UserScores = Table(UserAnomalyScore);
pub const HeuristicResponses = Table(HeuristicResponse);
pub const HeldCredits = Table(HeldCredit);
pub const Partitions = Table(Partition);

pub const all_tables = .{
    Settings,           Admins,          AdminTokens,            Users,
    Credentials,        Groups,          UserGroups,             Torrents,
    TorrentGroups,      RatioPolicies,   SeedPolicies,           TorrentSeedPolicies,
    UserLimitOverrides, UserTotalsTable, UserTorrentTotalsTable, Clients,
    Snatches,           BonusLedger,     ManualAdjustments,      Bans,
    ClientRules,        Anomalies,       EnforcementActions,     SourceAddresses,
    SeedingLists,       Audit,           Idempotency,            Incidents,
    BonusPolicies,      LimitPolicies,   AnomalyPolicies,        EvidenceEvents,
    ResponsePolicies,   KindPolicies,    ScoreContributions,     UserScores,
    HeuristicResponses, HeldCredits,     Partitions,
};

comptime {
    // Space ids must be unique and non-zero (0 is the meta space). Tables of a
    // cluster share one and differ in their tag.
    @setEvalBranchQuota(10_000);
    for (all_tables, 0..) |T, i| {
        if (T.space == 0 or T.space > 255) @compileError("invalid table space");
        for (all_tables, 0..) |Other, j| {
            if (i == j or T.space != Other.space) continue;
            if (T.cluster_fields == 0 or T.cluster_fields != Other.cluster_fields or
                T.cluster_tag == Other.cluster_tag) @compileError("duplicate table space");
        }
    }
}

// ---------------------------------------------------------------- invariants

/// Creates a user. Its totals appear with the first announce or adjustment.
pub fn createUser(tx: *table.Tx, user: User) !User {
    return Users.insert(tx, user);
}

/// The totals of an existing user; all zero before the first announce.
pub fn userTotals(tx: *table.Tx, user: User) !UserTotals {
    return try UserTotalsTable.get(tx, .{user.id}) orelse
        .{ .user_id = user.id, .updated_at = user.created_at };
}
