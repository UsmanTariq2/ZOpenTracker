pub const current_version: i64 = 11;

/// The digest stored in `schema_migrations` is SHA-256 over these exact bytes.
/// Keep migrations immutable after release; add a new migration instead.
pub const migration_1 =
    \\CREATE TABLE schema_migrations (
    \\    version INTEGER PRIMARY KEY,
    \\    applied_at INTEGER NOT NULL,
    \\    checksum TEXT NOT NULL CHECK(length(checksum) = 64)
    \\) STRICT;
    \\
    \\CREATE TABLE settings (
    \\    key TEXT PRIMARY KEY,
    \\    value TEXT NOT NULL,
    \\    generation INTEGER NOT NULL CHECK(generation >= 0),
    \\    updated_at INTEGER NOT NULL,
    \\    updated_by INTEGER
    \\) STRICT;
    \\
    \\CREATE TABLE admins (
    \\    id INTEGER PRIMARY KEY,
    \\    name TEXT NOT NULL UNIQUE,
    \\    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
    \\    created_at INTEGER NOT NULL,
    \\    last_seen_at INTEGER
    \\) STRICT;
    \\
    \\CREATE TABLE admin_tokens (
    \\    id INTEGER PRIMARY KEY,
    \\    admin_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
    \\    digest BLOB NOT NULL UNIQUE CHECK(length(digest) = 32),
    \\    created_at INTEGER NOT NULL,
    \\    expires_at INTEGER,
    \\    revoked_at INTEGER,
    \\    label TEXT
    \\) STRICT;
    \\CREATE INDEX admin_tokens_admin ON admin_tokens(admin_id);
    \\
    \\CREATE TABLE users (
    \\    id INTEGER PRIMARY KEY,
    \\    name TEXT NOT NULL UNIQUE,
    \\    state TEXT NOT NULL DEFAULT 'enabled'
    \\        CHECK(state IN ('enabled', 'disabled', 'banned', 'deleted')),
    \\    created_at INTEGER NOT NULL,
    \\    disabled_at INTEGER,
    \\    notes TEXT
    \\) STRICT;
    \\
    \\CREATE TABLE tracker_credentials (
    \\    id INTEGER PRIMARY KEY,
    \\    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    \\    scope TEXT NOT NULL
    \\        CHECK(scope IN ('http_tracker', 'udp_tracker', 'legacy_shared')),
    \\    digest BLOB NOT NULL UNIQUE CHECK(length(digest) = 32),
    \\    created_at INTEGER NOT NULL,
    \\    not_before INTEGER NOT NULL,
    \\    expires_at INTEGER,
    \\    revoked_at INTEGER,
    \\    rotation_parent_id INTEGER REFERENCES tracker_credentials(id),
    \\    label TEXT,
    \\    last_used_at INTEGER
    \\) STRICT;
    \\CREATE INDEX tracker_credentials_user_scope
    \\    ON tracker_credentials(user_id, scope);
    \\
    \\CREATE TABLE tracker_groups (
    \\    id INTEGER PRIMARY KEY,
    \\    name TEXT NOT NULL UNIQUE,
    \\    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
    \\    hot_slot INTEGER UNIQUE CHECK(hot_slot IS NULL OR hot_slot BETWEEN 0 AND 63)
    \\) STRICT;
    \\
    \\CREATE TABLE user_groups (
    \\    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    \\    group_id INTEGER NOT NULL REFERENCES tracker_groups(id) ON DELETE CASCADE,
    \\    PRIMARY KEY(user_id, group_id)
    \\) STRICT;
    \\
    \\CREATE TABLE torrents (
    \\    id INTEGER PRIMARY KEY,
    \\    info_hash BLOB NOT NULL UNIQUE CHECK(length(info_hash) = 20),
    \\    size_bytes INTEGER NOT NULL CHECK(size_bytes >= 0),
    \\    access TEXT NOT NULL CHECK(access IN ('public', 'private')),
    \\    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
    \\    completed_total INTEGER NOT NULL DEFAULT 0 CHECK(completed_total >= 0),
    \\    upload_multiplier_bp INTEGER NOT NULL DEFAULT 10000
    \\        CHECK(upload_multiplier_bp BETWEEN 0 AND 1000000),
    \\    download_multiplier_bp INTEGER NOT NULL DEFAULT 10000
    \\        CHECK(download_multiplier_bp BETWEEN 0 AND 1000000),
    \\    created_at INTEGER NOT NULL,
    \\    updated_at INTEGER NOT NULL
    \\) STRICT;
    \\
    \\CREATE TABLE torrent_groups (
    \\    torrent_id INTEGER NOT NULL REFERENCES torrents(id) ON DELETE CASCADE,
    \\    group_id INTEGER NOT NULL REFERENCES tracker_groups(id) ON DELETE CASCADE,
    \\    PRIMARY KEY(torrent_id, group_id)
    \\) STRICT;
    \\
    \\CREATE TABLE ratio_policies (
    \\    id INTEGER PRIMARY KEY,
    \\    name TEXT NOT NULL UNIQUE,
    \\    minimum_ratio_bp INTEGER NOT NULL CHECK(minimum_ratio_bp >= 0),
    \\    grace_download_bytes INTEGER NOT NULL CHECK(grace_download_bytes >= 0),
    \\    grace_seconds INTEGER NOT NULL CHECK(grace_seconds >= 0),
    \\    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1))
    \\) STRICT;
    \\
    \\CREATE TABLE seed_policies (
    \\    id INTEGER PRIMARY KEY,
    \\    name TEXT NOT NULL UNIQUE,
    \\    required_seed_seconds INTEGER NOT NULL CHECK(required_seed_seconds >= 0),
    \\    deadline_seconds INTEGER NOT NULL CHECK(deadline_seconds >= 0),
    \\    minimum_ratio_bp INTEGER NOT NULL CHECK(minimum_ratio_bp >= 0),
    \\    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1))
    \\) STRICT;
    \\
    \\CREATE TABLE torrent_seed_policies (
    \\    torrent_id INTEGER PRIMARY KEY REFERENCES torrents(id) ON DELETE CASCADE,
    \\    policy_id INTEGER NOT NULL REFERENCES seed_policies(id)
    \\) STRICT;
    \\
    \\CREATE TABLE user_limit_overrides (
    \\    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    \\    max_sessions INTEGER CHECK(max_sessions IS NULL OR max_sessions > 0),
    \\    max_leech_torrents INTEGER
    \\        CHECK(max_leech_torrents IS NULL OR max_leech_torrents >= 0),
    \\    max_seed_torrents INTEGER
    \\        CHECK(max_seed_torrents IS NULL OR max_seed_torrents >= 0),
    \\    max_sessions_per_torrent INTEGER
    \\        CHECK(max_sessions_per_torrent IS NULL OR max_sessions_per_torrent > 0),
    \\    max_source_prefixes INTEGER
    \\        CHECK(max_source_prefixes IS NULL OR max_source_prefixes > 0),
    \\    ratio_policy_id INTEGER REFERENCES ratio_policies(id)
    \\) STRICT;
    \\
    \\CREATE TABLE user_totals (
    \\    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    \\    raw_uploaded INTEGER NOT NULL DEFAULT 0 CHECK(raw_uploaded >= 0),
    \\    raw_downloaded INTEGER NOT NULL DEFAULT 0 CHECK(raw_downloaded >= 0),
    \\    credited_uploaded INTEGER NOT NULL DEFAULT 0 CHECK(credited_uploaded >= 0),
    \\    charged_downloaded INTEGER NOT NULL DEFAULT 0 CHECK(charged_downloaded >= 0),
    \\    seed_seconds INTEGER NOT NULL DEFAULT 0 CHECK(seed_seconds >= 0),
    \\    snatches INTEGER NOT NULL DEFAULT 0 CHECK(snatches >= 0),
    \\    bonus_micropoints INTEGER NOT NULL DEFAULT 0,
    \\    updated_at INTEGER NOT NULL
    \\) STRICT;
    \\
    \\CREATE TABLE user_torrent_totals (
    \\    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    \\    torrent_id INTEGER NOT NULL REFERENCES torrents(id) ON DELETE CASCADE,
    \\    raw_uploaded INTEGER NOT NULL DEFAULT 0 CHECK(raw_uploaded >= 0),
    \\    raw_downloaded INTEGER NOT NULL DEFAULT 0 CHECK(raw_downloaded >= 0),
    \\    credited_uploaded INTEGER NOT NULL DEFAULT 0 CHECK(credited_uploaded >= 0),
    \\    charged_downloaded INTEGER NOT NULL DEFAULT 0 CHECK(charged_downloaded >= 0),
    \\    seed_seconds INTEGER NOT NULL DEFAULT 0 CHECK(seed_seconds >= 0),
    \\    snatches INTEGER NOT NULL DEFAULT 0 CHECK(snatches >= 0),
    \\    last_activity_at INTEGER NOT NULL,
    \\    PRIMARY KEY(user_id, torrent_id)
    \\) STRICT;
    \\
    \\CREATE TABLE accounting_sessions (
    \\    id INTEGER PRIMARY KEY,
    \\    process_epoch INTEGER NOT NULL CHECK(process_epoch >= 0),
    \\    private_session_tag BLOB NOT NULL CHECK(length(private_session_tag) = 16),
    \\    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    \\    torrent_id INTEGER NOT NULL REFERENCES torrents(id) ON DELETE CASCADE,
    \\    peer_fingerprint BLOB NOT NULL CHECK(length(peer_fingerprint) = 16),
    \\    announce_key INTEGER NOT NULL CHECK(announce_key BETWEEN 0 AND 4294967295),
    \\    counter_epoch INTEGER NOT NULL DEFAULT 0 CHECK(counter_epoch >= 0),
    \\    last_sequence INTEGER NOT NULL DEFAULT 0 CHECK(last_sequence >= 0),
    \\    last_uploaded INTEGER NOT NULL DEFAULT 0 CHECK(last_uploaded >= 0),
    \\    last_downloaded INTEGER NOT NULL DEFAULT 0 CHECK(last_downloaded >= 0),
    \\    last_left INTEGER NOT NULL DEFAULT 0 CHECK(last_left >= 0),
    \\    first_seen_at INTEGER NOT NULL,
    \\    last_seen_at INTEGER NOT NULL,
    \\    stopped_at INTEGER,
    \\    state TEXT NOT NULL CHECK(state IN ('leecher', 'seeder', 'stopped', 'expired')),
    \\    anomaly_score INTEGER NOT NULL DEFAULT 0,
    \\    UNIQUE(process_epoch, private_session_tag)
    \\) STRICT;
    \\CREATE INDEX accounting_sessions_user_torrent
    \\    ON accounting_sessions(user_id, torrent_id, state);
    \\
    \\CREATE TABLE snatches (
    \\    id INTEGER PRIMARY KEY,
    \\    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    \\    torrent_id INTEGER NOT NULL REFERENCES torrents(id) ON DELETE CASCADE,
    \\    session_id INTEGER NOT NULL REFERENCES accounting_sessions(id) ON DELETE CASCADE,
    \\    completed_at INTEGER NOT NULL,
    \\    downloaded_in_epoch INTEGER NOT NULL CHECK(downloaded_in_epoch >= 0),
    \\    seed_seconds INTEGER NOT NULL DEFAULT 0 CHECK(seed_seconds >= 0),
    \\    obligation_state TEXT NOT NULL
    \\        CHECK(obligation_state IN ('none', 'open', 'satisfied', 'missed', 'waived')),
    \\    deadline_at INTEGER,
    \\    UNIQUE(session_id, completed_at)
    \\) STRICT;
    \\
    \\CREATE TABLE accounting_ledger (
    \\    id INTEGER PRIMARY KEY,
    \\    observed_at INTEGER NOT NULL,
    \\    committed_at INTEGER NOT NULL,
    \\    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    \\    torrent_id INTEGER NOT NULL REFERENCES torrents(id) ON DELETE CASCADE,
    \\    session_id INTEGER REFERENCES accounting_sessions(id) ON DELETE SET NULL,
    \\    kind TEXT NOT NULL,
    \\    raw_upload_delta INTEGER NOT NULL DEFAULT 0 CHECK(raw_upload_delta >= 0),
    \\    raw_download_delta INTEGER NOT NULL DEFAULT 0 CHECK(raw_download_delta >= 0),
    \\    credited_upload_delta INTEGER NOT NULL DEFAULT 0 CHECK(credited_upload_delta >= 0),
    \\    charged_download_delta INTEGER NOT NULL DEFAULT 0 CHECK(charged_download_delta >= 0),
    \\    seed_seconds_delta INTEGER NOT NULL DEFAULT 0 CHECK(seed_seconds_delta >= 0),
    \\    source_observation_id BLOB NOT NULL UNIQUE CHECK(length(source_observation_id) = 16),
    \\    policy_generation INTEGER NOT NULL CHECK(policy_generation >= 0),
    \\    detail_code TEXT
    \\) STRICT;
    \\CREATE INDEX accounting_ledger_user_time
    \\    ON accounting_ledger(user_id, committed_at);
    \\
    \\CREATE TABLE bonus_ledger (
    \\    id INTEGER PRIMARY KEY,
    \\    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    \\    occurred_at INTEGER NOT NULL,
    \\    kind TEXT NOT NULL,
    \\    micropoints_delta INTEGER NOT NULL DEFAULT 0,
    \\    upload_credit_delta INTEGER NOT NULL DEFAULT 0,
    \\    admin_id INTEGER REFERENCES admins(id) ON DELETE SET NULL,
    \\    reason TEXT,
    \\    source_ledger_id INTEGER REFERENCES accounting_ledger(id) ON DELETE SET NULL
    \\) STRICT;
    \\
    \\CREATE TABLE manual_adjustments (
    \\    id INTEGER PRIMARY KEY,
    \\    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    \\    torrent_id INTEGER REFERENCES torrents(id) ON DELETE SET NULL,
    \\    upload_credit_delta INTEGER NOT NULL DEFAULT 0,
    \\    download_charge_delta INTEGER NOT NULL DEFAULT 0,
    \\    admin_id INTEGER NOT NULL REFERENCES admins(id),
    \\    reason TEXT NOT NULL CHECK(length(reason) > 0),
    \\    created_at INTEGER NOT NULL
    \\) STRICT;
    \\
    \\CREATE TABLE bans (
    \\    id INTEGER PRIMARY KEY,
    \\    subject_type TEXT NOT NULL
    \\        CHECK(subject_type IN ('user', 'ip', 'prefix', 'credential', 'torrent', 'client')),
    \\    subject_value BLOB NOT NULL,
    \\    starts_at INTEGER NOT NULL,
    \\    expires_at INTEGER,
    \\    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
    \\    reason TEXT NOT NULL,
    \\    created_by INTEGER NOT NULL REFERENCES admins(id),
    \\    created_at INTEGER NOT NULL
    \\) STRICT;
    \\CREATE INDEX bans_subject ON bans(subject_type, subject_value, enabled);
    \\
    \\CREATE TABLE client_rules (
    \\    id INTEGER PRIMARY KEY,
    \\    action TEXT NOT NULL CHECK(action IN ('allow', 'deny', 'warn')),
    \\    peer_id_prefix BLOB,
    \\    user_agent_pattern TEXT,
    \\    starts_at INTEGER NOT NULL,
    \\    expires_at INTEGER,
    \\    reason TEXT NOT NULL,
    \\    CHECK(peer_id_prefix IS NOT NULL OR user_agent_pattern IS NOT NULL)
    \\) STRICT;
    \\
    \\CREATE TABLE anomalies (
    \\    id INTEGER PRIMARY KEY,
    \\    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    \\    torrent_id INTEGER REFERENCES torrents(id) ON DELETE SET NULL,
    \\    session_id INTEGER REFERENCES accounting_sessions(id) ON DELETE SET NULL,
    \\    kind TEXT NOT NULL,
    \\    severity INTEGER NOT NULL CHECK(severity BETWEEN 0 AND 100),
    \\    evidence_json TEXT NOT NULL CHECK(json_valid(evidence_json)),
    \\    first_seen_at INTEGER NOT NULL,
    \\    last_seen_at INTEGER NOT NULL,
    \\    count INTEGER NOT NULL DEFAULT 1 CHECK(count > 0),
    \\    state TEXT NOT NULL CHECK(state IN ('open', 'reviewing', 'resolved', 'dismissed')),
    \\    resolution TEXT,
    \\    resolved_by INTEGER REFERENCES admins(id)
    \\) STRICT;
    \\
    \\CREATE TABLE enforcement_actions (
    \\    id INTEGER PRIMARY KEY,
    \\    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    \\    action TEXT NOT NULL
    \\        CHECK(action IN ('warn', 'restrict_leech', 'throttle', 'suspend', 'ban')),
    \\    starts_at INTEGER NOT NULL,
    \\    expires_at INTEGER,
    \\    source TEXT NOT NULL CHECK(source IN ('policy', 'admin', 'heuristic')),
    \\    reason TEXT NOT NULL,
    \\    policy_generation INTEGER NOT NULL CHECK(policy_generation >= 0),
    \\    cleared_at INTEGER
    \\) STRICT;
    \\CREATE INDEX enforcement_active
    \\    ON enforcement_actions(user_id, starts_at, expires_at, cleared_at);
    \\
    \\CREATE TABLE ip_history (
    \\    id INTEGER PRIMARY KEY,
    \\    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    \\    session_id INTEGER REFERENCES accounting_sessions(id) ON DELETE SET NULL,
    \\    family INTEGER NOT NULL CHECK(family IN (4, 6)),
    \\    prefix BLOB,
    \\    address_fingerprint BLOB NOT NULL CHECK(length(address_fingerprint) = 16),
    \\    first_seen_at INTEGER NOT NULL,
    \\    last_seen_at INTEGER NOT NULL
    \\) STRICT;
    \\
    \\CREATE TABLE audit_log (
    \\    id INTEGER PRIMARY KEY,
    \\    occurred_at INTEGER NOT NULL,
    \\    admin_id INTEGER REFERENCES admins(id) ON DELETE SET NULL,
    \\    operation TEXT NOT NULL,
    \\    target_type TEXT,
    \\    target_id INTEGER,
    \\    request_id TEXT,
    \\    remote_fingerprint BLOB,
    \\    success INTEGER NOT NULL CHECK(success IN (0, 1)),
    \\    detail_json TEXT NOT NULL CHECK(json_valid(detail_json))
    \\) STRICT;
    \\CREATE INDEX audit_log_time ON audit_log(occurred_at);
    \\
    \\CREATE TABLE idempotency_results (
    \\    admin_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
    \\    request_id TEXT NOT NULL,
    \\    request_digest BLOB NOT NULL CHECK(length(request_digest) = 32),
    \\    response_code INTEGER NOT NULL,
    \\    response_json TEXT NOT NULL CHECK(json_valid(response_json)),
    \\    created_at INTEGER NOT NULL,
    \\    expires_at INTEGER NOT NULL,
    \\    PRIMARY KEY(admin_id, request_id)
    \\) STRICT;
    \\
    \\CREATE TRIGGER users_create_totals
    \\AFTER INSERT ON users
    \\BEGIN
    \\    INSERT INTO user_totals(user_id, updated_at)
    \\    VALUES(NEW.id, NEW.created_at);
    \\END;
;

/// Migration 1 is immutable. New installations and upgrades apply this
/// separately so each released migration retains its own checksum.
pub const migration_2 =
    \\ALTER TABLE audit_log ADD COLUMN admin_token_id INTEGER
    \\    REFERENCES admin_tokens(id) ON DELETE SET NULL;
    \\ALTER TABLE seed_policies ADD COLUMN completion_grace_seconds INTEGER
    \\    NOT NULL DEFAULT 0 CHECK(completion_grace_seconds >= 0);
    \\ALTER TABLE seed_policies ADD COLUMN allowed_active_violations INTEGER
    \\    NOT NULL DEFAULT 0 CHECK(allowed_active_violations >= 0);
;

/// Accounting reducer state needed to preserve exact logical-session
/// ordering and monotonic seed-time semantics across writer batches.
pub const migration_3 =
    \\ALTER TABLE accounting_sessions ADD COLUMN session_incarnation INTEGER
    \\    NOT NULL DEFAULT 1 CHECK(session_incarnation > 0);
    \\ALTER TABLE accounting_sessions ADD COLUMN last_monotonic_seconds INTEGER
    \\    NOT NULL DEFAULT 0 CHECK(last_monotonic_seconds >= 0);
    \\ALTER TABLE accounting_sessions ADD COLUMN completed_in_epoch INTEGER
    \\    NOT NULL DEFAULT 0 CHECK(completed_in_epoch IN (0, 1));
    \\ALTER TABLE accounting_sessions ADD COLUMN epoch_downloaded INTEGER
    \\    NOT NULL DEFAULT 0 CHECK(epoch_downloaded >= 0);
    \\CREATE UNIQUE INDEX ip_history_identity
    \\    ON ip_history(user_id, session_id, family, address_fingerprint);
    \\CREATE TABLE seed_coverage_intervals (
    \\    process_epoch INTEGER NOT NULL CHECK(process_epoch > 0),
    \\    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    \\    torrent_id INTEGER NOT NULL REFERENCES torrents(id) ON DELETE CASCADE,
    \\    start_monotonic_seconds INTEGER NOT NULL
    \\        CHECK(start_monotonic_seconds >= 0),
    \\    end_monotonic_seconds INTEGER NOT NULL
    \\        CHECK(end_monotonic_seconds > start_monotonic_seconds),
    \\    PRIMARY KEY(
    \\        process_epoch,user_id,torrent_id,
    \\        start_monotonic_seconds,end_monotonic_seconds
    \\    )
    \\) STRICT;
    \\CREATE INDEX seed_coverage_overlap
    \\    ON seed_coverage_intervals(
    \\        process_epoch,user_id,torrent_id,
    \\        start_monotonic_seconds,end_monotonic_seconds
    \\    );
;

/// Durable accounting identity is process-independent. Observation IDs remain
/// process-scoped, but one stable private client fingerprint must identify the
/// same cumulative-counter baseline after tracker restart.
pub const migration_4 =
    \\CREATE UNIQUE INDEX accounting_session_stable_identity
    \\    ON accounting_sessions(private_session_tag);
;

/// Process-level accounting loss evidence is intentionally separate from
/// user anomaly heuristics. It remains durable and countable even when a
/// completely full observation queue prevents attribution to one session.
pub const migration_5 =
    \\CREATE TABLE accounting_incidents (
    \\    kind TEXT PRIMARY KEY
    \\        CHECK(kind IN ('stopped_cleanup_unpersisted')),
    \\    first_seen_at INTEGER NOT NULL,
    \\    last_seen_at INTEGER NOT NULL,
    \\    count INTEGER NOT NULL CHECK(count > 0),
    \\    evidence_json TEXT NOT NULL CHECK(json_valid(evidence_json)),
    \\    state TEXT NOT NULL DEFAULT 'open'
    \\        CHECK(state IN ('open', 'resolved')),
    \\    resolved_at INTEGER,
    \\    resolution TEXT,
    \\    resolved_by INTEGER REFERENCES admins(id) ON DELETE SET NULL
    \\) STRICT;
;

/// Phase 6 policy fields are immutable snapshots at the point where they
/// affect accounting. Ratio enforcement remains opt-in because the installed
/// default policy has a zero minimum ratio and effectively unlimited
/// hit-and-run allowance.
pub const migration_6 =
    \\ALTER TABLE ratio_policies ADD COLUMN maximum_hit_and_runs INTEGER
    \\    NOT NULL DEFAULT 4294967295
    \\    CHECK(maximum_hit_and_runs BETWEEN 0 AND 4294967295);
    \\ALTER TABLE ratio_policies ADD COLUMN restriction_seconds INTEGER
    \\    CHECK(restriction_seconds IS NULL OR restriction_seconds > 0);
    \\ALTER TABLE ratio_policies ADD COLUMN seed_only_recovery INTEGER
    \\    NOT NULL DEFAULT 1 CHECK(seed_only_recovery IN (0, 1));
    \\INSERT INTO ratio_policies(
    \\    name,minimum_ratio_bp,grace_download_bytes,grace_seconds,
    \\    maximum_hit_and_runs,restriction_seconds,seed_only_recovery,enabled
    \\) VALUES('default',0,0,0,4294967295,NULL,1,1);
    \\ALTER TABLE snatches ADD COLUMN required_seed_seconds INTEGER
    \\    NOT NULL DEFAULT 0 CHECK(required_seed_seconds >= 0);
    \\ALTER TABLE snatches ADD COLUMN required_ratio_bp INTEGER
    \\    NOT NULL DEFAULT 0 CHECK(required_ratio_bp >= 0);
    \\ALTER TABLE snatches ADD COLUMN grace_until INTEGER;
    \\ALTER TABLE snatches ADD COLUMN policy_generation INTEGER
    \\    NOT NULL DEFAULT 0 CHECK(policy_generation >= 0);
    \\ALTER TABLE snatches ADD COLUMN allowed_active_violations INTEGER
    \\    NOT NULL DEFAULT 0 CHECK(allowed_active_violations >= 0);
    \\CREATE UNIQUE INDEX bonus_ledger_source_kind
    \\    ON bonus_ledger(source_ledger_id,kind)
    \\    WHERE source_ledger_id IS NOT NULL;
;

/// Bonus accrual is opt-in and starts at an explicit accounting-ledger
/// watermark, so enabling or changing a policy never awards an ambiguous
/// historical period. Fractional points and minimum-duration progress remain
/// exact integer state; every considered source row receives durable
/// provenance even when it earns no points.
pub const migration_7 =
    \\CREATE TABLE bonus_policies (
    \\    id INTEGER PRIMARY KEY CHECK(id = 1),
    \\    enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0, 1)),
    \\    micropoints_per_seed_hour INTEGER NOT NULL DEFAULT 0
    \\        CHECK(micropoints_per_seed_hour BETWEEN 0 AND 1000000000),
    \\    maximum_credited_torrents INTEGER NOT NULL DEFAULT 1
    \\        CHECK(maximum_credited_torrents BETWEEN 1 AND 1024),
    \\    minimum_seed_seconds INTEGER NOT NULL DEFAULT 0
    \\        CHECK(minimum_seed_seconds BETWEEN 0 AND 315360000),
    \\    balance_cap_micropoints INTEGER NOT NULL DEFAULT 9223372036854775807
    \\        CHECK(balance_cap_micropoints > 0),
    \\    automatic_redemption_threshold_micropoints INTEGER
    \\        CHECK(automatic_redemption_threshold_micropoints IS NULL OR
    \\              automatic_redemption_threshold_micropoints > 0),
    \\    automatic_redemption_micropoints INTEGER
    \\        CHECK(automatic_redemption_micropoints IS NULL OR
    \\              automatic_redemption_micropoints > 0),
    \\    automatic_upload_credit_bytes INTEGER
    \\        CHECK(automatic_upload_credit_bytes IS NULL OR
    \\              automatic_upload_credit_bytes > 0),
    \\    accrue_after_ledger_id INTEGER NOT NULL DEFAULT 0
    \\        CHECK(accrue_after_ledger_id >= 0),
    \\    generation INTEGER NOT NULL DEFAULT 0 CHECK(generation >= 0),
    \\    updated_at INTEGER NOT NULL,
    \\    updated_by INTEGER REFERENCES admins(id) ON DELETE SET NULL,
    \\    CHECK(
    \\        (automatic_redemption_threshold_micropoints IS NULL AND
    \\         automatic_redemption_micropoints IS NULL AND
    \\         automatic_upload_credit_bytes IS NULL) OR
    \\        (automatic_redemption_threshold_micropoints IS NOT NULL AND
    \\         automatic_redemption_micropoints IS NOT NULL AND
    \\         automatic_upload_credit_bytes IS NOT NULL)
    \\    )
    \\) STRICT;
    \\INSERT INTO bonus_policies(id,updated_at) VALUES(1,unixepoch());
    \\
    \\CREATE TABLE bonus_accrual_state (
    \\    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    \\    torrent_id INTEGER NOT NULL REFERENCES torrents(id) ON DELETE CASCADE,
    \\    eligible_seed_seconds INTEGER NOT NULL DEFAULT 0
    \\        CHECK(eligible_seed_seconds >= 0),
    \\    pending_numerator INTEGER NOT NULL DEFAULT 0
    \\        CHECK(pending_numerator >= 0),
    \\    remainder_numerator INTEGER NOT NULL DEFAULT 0
    \\        CHECK(remainder_numerator BETWEEN 0 AND 3599),
    \\    qualified INTEGER NOT NULL DEFAULT 0 CHECK(qualified IN (0, 1)),
    \\    updated_at INTEGER NOT NULL,
    \\    PRIMARY KEY(user_id,torrent_id)
    \\) STRICT;
    \\
    \\CREATE TABLE bonus_accrual_sources (
    \\    source_ledger_id INTEGER PRIMARY KEY
    \\        REFERENCES accounting_ledger(id) ON DELETE CASCADE,
    \\    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    \\    torrent_id INTEGER NOT NULL REFERENCES torrents(id) ON DELETE CASCADE,
    \\    source_seed_seconds INTEGER NOT NULL CHECK(source_seed_seconds > 0),
    \\    eligible INTEGER NOT NULL CHECK(eligible IN (0, 1)),
    \\    micropoints_awarded INTEGER NOT NULL DEFAULT 0
    \\        CHECK(micropoints_awarded >= 0),
    \\    policy_generation INTEGER NOT NULL CHECK(policy_generation >= 0),
    \\    processed_at INTEGER NOT NULL
    \\) STRICT;
    \\CREATE INDEX bonus_accrual_sources_user_torrent
    \\    ON bonus_accrual_sources(user_id,torrent_id,source_ledger_id);
    \\CREATE INDEX accounting_ledger_bonus_overlap
    \\    ON accounting_ledger(user_id,observed_at,torrent_id)
    \\    WHERE seed_seconds_delta > 0;
    \\CREATE INDEX bonus_ledger_user_time
    \\    ON bonus_ledger(user_id,occurred_at);
;

/// Deterministic principal limits are permissive by default. A global row
/// supplies concrete inherited values and sparse per-user rows override only
/// selected fields. Zero request rate disables principal token-bucket
/// limiting; zero minimum interval disables interval evidence/enforcement.
pub const migration_8 =
    \\CREATE TABLE limit_policies (
    \\    id INTEGER PRIMARY KEY CHECK(id = 1),
    \\    max_sessions INTEGER NOT NULL DEFAULT 4294967295
    \\        CHECK(max_sessions BETWEEN 1 AND 4294967295),
    \\    max_leech_torrents INTEGER NOT NULL DEFAULT 4294967295
    \\        CHECK(max_leech_torrents BETWEEN 0 AND 4294967295),
    \\    max_seed_torrents INTEGER NOT NULL DEFAULT 4294967295
    \\        CHECK(max_seed_torrents BETWEEN 0 AND 4294967295),
    \\    max_sessions_per_torrent INTEGER NOT NULL DEFAULT 4294967295
    \\        CHECK(max_sessions_per_torrent BETWEEN 1 AND 4294967295),
    \\    max_source_prefixes INTEGER NOT NULL DEFAULT 4294967295
    \\        CHECK(max_source_prefixes BETWEEN 1 AND 4294967295),
    \\    requests_per_second INTEGER NOT NULL DEFAULT 0
    \\        CHECK(requests_per_second BETWEEN 0 AND 1000000),
    \\    request_burst INTEGER NOT NULL DEFAULT 0
    \\        CHECK(request_burst BETWEEN 0 AND 1000000),
    \\    minimum_announce_interval_seconds INTEGER NOT NULL DEFAULT 0
    \\        CHECK(minimum_announce_interval_seconds BETWEEN 0 AND 86400),
    \\    generation INTEGER NOT NULL DEFAULT 0 CHECK(generation >= 0),
    \\    updated_at INTEGER NOT NULL,
    \\    updated_by INTEGER REFERENCES admins(id) ON DELETE SET NULL,
    \\    CHECK(
    \\        (requests_per_second = 0 AND request_burst = 0) OR
    \\        (requests_per_second > 0 AND request_burst >= requests_per_second)
    \\    )
    \\) STRICT;
    \\INSERT INTO limit_policies(id,updated_at) VALUES(1,unixepoch());
    \\ALTER TABLE user_limit_overrides ADD COLUMN requests_per_second INTEGER
    \\    CHECK(requests_per_second IS NULL OR
    \\          requests_per_second BETWEEN 0 AND 1000000);
    \\ALTER TABLE user_limit_overrides ADD COLUMN request_burst INTEGER
    \\    CHECK(request_burst IS NULL OR request_burst BETWEEN 0 AND 1000000);
    \\ALTER TABLE user_limit_overrides ADD COLUMN
    \\    minimum_announce_interval_seconds INTEGER
    \\    CHECK(minimum_announce_interval_seconds IS NULL OR
    \\          minimum_announce_interval_seconds BETWEEN 0 AND 86400);
;

/// Evidence collection is conservative by default: exact protocol/order
/// anomalies are recorded, while operator-specific physical envelopes and
/// churn thresholds remain disabled until configured. The writer loads this
/// singleton once per transaction batch, never on an announce worker.
pub const migration_9 =
    \\CREATE TABLE anomaly_policies (
    \\    id INTEGER PRIMARY KEY CHECK(id = 1),
    \\    maximum_upload_bytes_per_second INTEGER NOT NULL DEFAULT 0
    \\        CHECK(maximum_upload_bytes_per_second >= 0),
    \\    maximum_download_bytes_per_second INTEGER NOT NULL DEFAULT 0
    \\        CHECK(maximum_download_bytes_per_second >= 0),
    \\    large_baseline_bytes INTEGER NOT NULL DEFAULT 0
    \\        CHECK(large_baseline_bytes >= 0),
    \\    identity_window_seconds INTEGER NOT NULL DEFAULT 3600
    \\        CHECK(identity_window_seconds BETWEEN 60 AND 604800),
    \\    maximum_keys_per_peer INTEGER NOT NULL DEFAULT 0
    \\        CHECK(maximum_keys_per_peer BETWEEN 0 AND 1024),
    \\    maximum_sources_per_credential INTEGER NOT NULL DEFAULT 0
    \\        CHECK(maximum_sources_per_credential BETWEEN 0 AND 65536),
    \\    retention_seconds INTEGER NOT NULL DEFAULT 7776000
    \\        CHECK(retention_seconds BETWEEN 86400 AND 31536000),
    \\    generation INTEGER NOT NULL DEFAULT 0 CHECK(generation >= 0),
    \\    updated_at INTEGER NOT NULL,
    \\    updated_by INTEGER REFERENCES admins(id) ON DELETE SET NULL
    \\) STRICT;
    \\INSERT INTO anomaly_policies(id,updated_at) VALUES(1,unixepoch());
    \\ALTER TABLE ip_history ADD COLUMN credential_id INTEGER
    \\    CHECK(credential_id IS NULL OR credential_id >= 0);
    \\CREATE INDEX anomalies_state_last_seen
    \\    ON anomalies(state,last_seen_at,id);
    \\CREATE INDEX accounting_sessions_peer_churn
    \\    ON accounting_sessions(
    \\        user_id,torrent_id,peer_fingerprint,last_seen_at,announce_key
    \\    );
    \\CREATE INDEX ip_history_credential_window
    \\    ON ip_history(
    \\        credential_id,last_seen_at,address_fingerprint
    \\    );
    \\CREATE TABLE anomaly_evidence_events (
    \\    observation_id BLOB PRIMARY KEY CHECK(length(observation_id) = 16),
    \\    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    \\    torrent_id INTEGER REFERENCES torrents(id) ON DELETE SET NULL,
    \\    credential_id INTEGER NOT NULL CHECK(credential_id >= 0),
    \\    kind TEXT NOT NULL CHECK(kind IN (
    \\        'principal_session_limit',
    \\        'principal_leech_torrent_limit',
    \\        'principal_seed_torrent_limit',
    \\        'principal_torrent_session_limit',
    \\        'principal_source_prefix_limit',
    \\        'principal_rate_limit',
    \\        'principal_minimum_interval',
    \\        'invalid_completion'
    \\    )),
    \\    peer_fingerprint BLOB NOT NULL CHECK(length(peer_fingerprint) = 16),
    \\    source_fingerprint BLOB NOT NULL
    \\        CHECK(length(source_fingerprint) = 16),
    \\    observed_at INTEGER NOT NULL,
    \\    policy_generation INTEGER NOT NULL CHECK(policy_generation >= 0)
    \\) STRICT;
    \\CREATE INDEX anomaly_evidence_events_retention
    \\    ON anomaly_evidence_events(observed_at,observation_id);
;

/// Heuristic scoring is opt-in and remains separate from deterministic
/// enforcement. Contributions decay independently so resolving one anomaly
/// can remove only its remaining score without disturbing unrelated evidence.
pub const migration_10 =
    \\ALTER TABLE anomalies ADD COLUMN score_dirty INTEGER NOT NULL DEFAULT 1
    \\    CHECK(score_dirty IN (0,1));
    \\ALTER TABLE anomalies ADD COLUMN reviewed_at INTEGER;
    \\ALTER TABLE anomalies ADD COLUMN reviewed_by INTEGER
    \\    REFERENCES admins(id) ON DELETE SET NULL;
    \\ALTER TABLE anomalies ADD COLUMN resolved_at INTEGER;
    \\CREATE INDEX anomalies_score_dirty ON anomalies(score_dirty,id);
    \\CREATE TABLE anomaly_response_policies (
    \\    id INTEGER PRIMARY KEY CHECK(id=1),
    \\    enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0,1)),
    \\    decay_interval_seconds INTEGER NOT NULL DEFAULT 3600
    \\        CHECK(decay_interval_seconds BETWEEN 60 AND 604800),
    \\    decay_points INTEGER NOT NULL DEFAULT 10
    \\        CHECK(decay_points BETWEEN 1 AND 1000000),
    \\    maximum_score INTEGER NOT NULL DEFAULT 10000
    \\        CHECK(maximum_score BETWEEN 1 AND 1000000),
    \\    warn_threshold INTEGER NOT NULL DEFAULT 0 CHECK(warn_threshold>=0),
    \\    throttle_threshold INTEGER NOT NULL DEFAULT 0
    \\        CHECK(throttle_threshold>=0),
    \\    hold_credit_threshold INTEGER NOT NULL DEFAULT 0
    \\        CHECK(hold_credit_threshold>=0),
    \\    quarantine_threshold INTEGER NOT NULL DEFAULT 0
    \\        CHECK(quarantine_threshold>=0),
    \\    restrict_leech_threshold INTEGER NOT NULL DEFAULT 0
    \\        CHECK(restrict_leech_threshold>=0),
    \\    response_duration_seconds INTEGER NOT NULL DEFAULT 3600
    \\        CHECK(response_duration_seconds BETWEEN 60 AND 604800),
    \\    throttle_requests_per_second INTEGER NOT NULL DEFAULT 1
    \\        CHECK(throttle_requests_per_second BETWEEN 1 AND 1000000),
    \\    throttle_request_burst INTEGER NOT NULL DEFAULT 2
    \\        CHECK(throttle_request_burst BETWEEN 1 AND 1000000),
    \\    throttle_minimum_interval_seconds INTEGER NOT NULL DEFAULT 60
    \\        CHECK(throttle_minimum_interval_seconds BETWEEN 1 AND 86400),
    \\    generation INTEGER NOT NULL DEFAULT 0 CHECK(generation>=0),
    \\    updated_at INTEGER NOT NULL,
    \\    updated_by INTEGER REFERENCES admins(id) ON DELETE SET NULL
    \\) STRICT;
    \\INSERT INTO anomaly_response_policies(id,updated_at)
    \\    VALUES(1,unixepoch());
    \\CREATE TABLE anomaly_kind_policies (
    \\    kind TEXT PRIMARY KEY,
    \\    enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0,1)),
    \\    points INTEGER NOT NULL DEFAULT 0
    \\        CHECK(points BETWEEN 0 AND 1000000),
    \\    contribution_cap INTEGER NOT NULL DEFAULT 0
    \\        CHECK(contribution_cap BETWEEN 0 AND 1000000),
    \\    generation INTEGER NOT NULL DEFAULT 0 CHECK(generation>=0),
    \\    updated_at INTEGER NOT NULL,
    \\    updated_by INTEGER REFERENCES admins(id) ON DELETE SET NULL
    \\) STRICT;
    \\INSERT INTO anomaly_kind_policies(kind,updated_at) VALUES
    \\    ('counter_reset',unixepoch()),
    \\    ('monotonic_time_regression',unixepoch()),
    \\    ('stale_sequence',unixepoch()),
    \\    ('client_claim_warning',unixepoch()),
    \\    ('large_baseline',unixepoch()),
    \\    ('unexpected_started',unixepoch()),
    \\    ('duplicate_completion',unixepoch()),
    \\    ('ghost_reappearance',unixepoch()),
    \\    ('left_counter_mismatch',unixepoch()),
    \\    ('upload_speed_envelope',unixepoch()),
    \\    ('download_speed_envelope',unixepoch()),
    \\    ('peer_key_churn',unixepoch()),
    \\    ('credential_source_churn',unixepoch()),
    \\    ('principal_session_limit',unixepoch()),
    \\    ('principal_leech_torrent_limit',unixepoch()),
    \\    ('principal_seed_torrent_limit',unixepoch()),
    \\    ('principal_torrent_session_limit',unixepoch()),
    \\    ('principal_source_prefix_limit',unixepoch()),
    \\    ('principal_rate_limit',unixepoch()),
    \\    ('principal_minimum_interval',unixepoch()),
    \\    ('invalid_completion',unixepoch());
    \\CREATE TABLE anomaly_score_contributions (
    \\    anomaly_id INTEGER PRIMARY KEY
    \\        REFERENCES anomalies(id) ON DELETE CASCADE,
    \\    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    \\    score INTEGER NOT NULL DEFAULT 0 CHECK(score>=0),
    \\    scored_count INTEGER NOT NULL DEFAULT 0 CHECK(scored_count>=0),
    \\    decayed_at INTEGER NOT NULL,
    \\    updated_at INTEGER NOT NULL
    \\) STRICT;
    \\CREATE INDEX anomaly_score_contributions_due
    \\    ON anomaly_score_contributions(score,decayed_at,anomaly_id);
    \\CREATE TABLE user_anomaly_scores (
    \\    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    \\    score INTEGER NOT NULL DEFAULT 0 CHECK(score>=0),
    \\    updated_at INTEGER NOT NULL
    \\) STRICT;
    \\CREATE TABLE heuristic_responses (
    \\    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    \\    level TEXT NOT NULL CHECK(level IN (
    \\        'observe','warn','throttle','hold_credit',
    \\        'quarantine','restrict_leech'
    \\    )),
    \\    score INTEGER NOT NULL CHECK(score>=0),
    \\    starts_at INTEGER NOT NULL,
    \\    expires_at INTEGER,
    \\    policy_generation INTEGER NOT NULL CHECK(policy_generation>=0),
    \\    updated_at INTEGER NOT NULL,
    \\    CHECK((level='observe' AND expires_at IS NULL) OR
    \\          (level<>'observe' AND expires_at>starts_at))
    \\) STRICT;
    \\CREATE INDEX heuristic_responses_active
    \\    ON heuristic_responses(level,expires_at,user_id);
    \\CREATE TABLE held_credits (
    \\    id INTEGER PRIMARY KEY,
    \\    source_observation_id BLOB NOT NULL UNIQUE
    \\        CHECK(length(source_observation_id)=16),
    \\    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    \\    torrent_id INTEGER REFERENCES torrents(id) ON DELETE SET NULL,
    \\    amount INTEGER NOT NULL CHECK(amount>0),
    \\    policy_generation INTEGER NOT NULL CHECK(policy_generation>=0),
    \\    held_at INTEGER NOT NULL,
    \\    state TEXT NOT NULL CHECK(state IN ('held','restored','forfeited')),
    \\    restored_at INTEGER,
    \\    restored_by INTEGER REFERENCES admins(id) ON DELETE SET NULL,
    \\    restoration_adjustment_id INTEGER
    \\        REFERENCES manual_adjustments(id) ON DELETE SET NULL,
    \\    reason TEXT,
    \\    CHECK((state='held' AND restored_at IS NULL) OR state<>'held')
    \\) STRICT;
    \\CREATE INDEX held_credits_user_state
    \\    ON held_credits(user_id,state,held_at,id);
;

/// Reachability is low-severity heuristic evidence and is disabled until an
/// administrator explicitly assigns this kind a nonzero score.
pub const migration_11 =
    \\INSERT INTO anomaly_kind_policies(kind,updated_at)
    \\    VALUES('unreachable_endpoint',unixepoch());
;
