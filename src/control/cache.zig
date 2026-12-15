const std = @import("std");
const types = @import("../types.zig");
const control_store = @import("../storage/control_store.zig");
const model = control_store.model;
const Tx = control_store.Tx;

pub const UserState = enum {
    enabled,
    disabled,
    banned,
};

pub const CredentialScope = enum {
    http_tracker,
    udp_tracker,
    legacy_shared,
};

pub const UserPolicy = struct {
    state: UserState,
    groups: u64 = 0,
};

pub const PrincipalLimits = types.PrincipalLimits;

pub const CredentialPolicy = struct {
    id: u64,
    user_id: u64,
    scope: CredentialScope,
};

pub const TorrentPolicy = struct {
    id: u64 = 0,
    access: types.Access,
    groups: u64 = 0,
    completed: u64,
    upload_multiplier_bp: u32,
    download_multiplier_bp: u32,
};

pub const Ban = struct {
    subject_type: SubjectType,
    subject_value: []u8,
    starts_at: i64,
    expires_at: ?i64,

    pub const SubjectType = enum {
        user,
        ip,
        prefix,
        credential,
        torrent,
        client,
    };
};

pub const ClientRule = struct {
    action: Action,
    peer_id_prefix: ?[]u8,
    user_agent_pattern: ?[]u8,
    starts_at: i64,
    expires_at: ?i64,

    pub const Action = enum {
        allow,
        deny,
        warn,
    };
};

pub const Enforcement = packed struct(u8) {
    warn: bool = false,
    restrict_leech: bool = false,
    throttle: bool = false,
    hold_credit: bool = false,
    quarantine: bool = false,
    @"suspend": bool = false,
    ban: bool = false,
    _padding: u1 = 0,
};

pub const HeuristicThrottle = struct {
    requests_per_second: u32 = 1,
    request_burst: u32 = 2,
    minimum_announce_interval_seconds: u32 = 60,
};

pub const Snapshot = struct {
    allocator: std.mem.Allocator,
    generation: u64 = 0,
    next_expiration: ?i64 = null,
    default_limits: PrincipalLimits = .{},
    users: std.AutoHashMapUnmanaged(u64, UserPolicy) = .empty,
    user_limits: std.AutoHashMapUnmanaged(
        u64,
        PrincipalLimits,
    ) = .empty,
    credentials: std.AutoHashMapUnmanaged(
        [32]u8,
        CredentialPolicy,
    ) = .empty,
    torrents: std.AutoHashMapUnmanaged(
        types.InfoHash,
        TorrentPolicy,
    ) = .empty,
    settings: std.StringHashMapUnmanaged([]u8) = .empty,
    bans: []Ban = &.{},
    client_rules: []ClientRule = &.{},
    enforcement: std.AutoHashMapUnmanaged(u64, Enforcement) = .empty,
    heuristic_throttle: HeuristicThrottle = .{},

    pub fn build(
        allocator: std.mem.Allocator,
        store: *control_store.ControlStore,
        now: i64,
    ) !Snapshot {
        var result: Snapshot = .{ .allocator = allocator };
        errdefer result.deinit();
        // One read snapshot: the cache generation is self-consistent and
        // never blocks (or is blocked by) the writer.
        var tx = try store.read();
        defer tx.deinit();
        try result.loadDefaultLimits(&tx);
        try result.loadUsers(&tx);
        try result.loadUserGroups(&tx);
        try result.loadUserLimits(&tx);
        try result.loadCredentials(&tx, now);
        try result.loadTorrents(&tx);
        try result.loadTorrentGroups(&tx);
        try result.loadSettings(&tx);
        try result.loadBans(&tx, now);
        try result.loadClientRules(&tx, now);
        try result.loadEnforcement(&tx, now);
        try result.loadHeuristicResponses(&tx, now);
        return result;
    }

    pub fn deinit(self: *Snapshot) void {
        self.users.deinit(self.allocator);
        self.user_limits.deinit(self.allocator);
        self.credentials.deinit(self.allocator);
        self.torrents.deinit(self.allocator);
        var setting_iterator = self.settings.iterator();
        while (setting_iterator.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            self.allocator.free(entry.value_ptr.*);
        }
        self.settings.deinit(self.allocator);
        for (self.bans) |ban| self.allocator.free(ban.subject_value);
        self.allocator.free(self.bans);
        for (self.client_rules) |rule| {
            if (rule.peer_id_prefix) |value| self.allocator.free(value);
            if (rule.user_agent_pattern) |value| self.allocator.free(value);
        }
        self.allocator.free(self.client_rules);
        self.enforcement.deinit(self.allocator);
        self.* = undefined;
    }

    fn loadUsers(self: *Snapshot, tx: *Tx) !void {
        var rows = try model.Users.scan(tx, .{}, .{});
        defer rows.deinit();
        while (try rows.next()) |user| {
            const state: UserState = switch (user.state) {
                .deleted => continue,
                .enabled => .enabled,
                .disabled => .disabled,
                .banned => .banned,
            };
            try self.users.put(self.allocator, try unsigned(user.id), .{ .state = state });
        }
    }

    fn loadDefaultLimits(self: *Snapshot, tx: *Tx) !void {
        const policy = try model.LimitPolicies.get(tx, .{@as(i64, 1)}) orelse
            return error.LimitPolicyMissing;
        const result: PrincipalLimits = .{
            .max_sessions = try limitValue(policy.max_sessions),
            .max_leech_torrents = try limitValue(policy.max_leech_torrents),
            .max_seed_torrents = try limitValue(policy.max_seed_torrents),
            .max_sessions_per_torrent = try limitValue(policy.max_sessions_per_torrent),
            .max_source_prefixes = try limitValue(policy.max_source_prefixes),
            .requests_per_second = try limitValue(policy.requests_per_second),
            .request_burst = try limitValue(policy.request_burst),
            .minimum_announce_interval_seconds = try limitValue(policy.minimum_announce_interval_seconds),
        };
        try validateLimits(result);
        self.default_limits = result;
        self.generation = @max(self.generation, try unsigned(policy.generation));
    }

    fn loadUserLimits(self: *Snapshot, tx: *Tx) !void {
        var rows = try model.UserLimitOverrides.scan(tx, .{}, .{});
        defer rows.deinit();
        while (try rows.next()) |row| {
            const user_id = try unsigned(row.user_id);
            if (!self.users.contains(user_id))
                return error.InvalidLimitOverride;
            var limits = self.default_limits;
            if (row.max_sessions) |v| limits.max_sessions = try limitValue(v);
            if (row.max_leech_torrents) |v| limits.max_leech_torrents = try limitValue(v);
            if (row.max_seed_torrents) |v| limits.max_seed_torrents = try limitValue(v);
            if (row.max_sessions_per_torrent) |v| limits.max_sessions_per_torrent = try limitValue(v);
            if (row.max_source_prefixes) |v| limits.max_source_prefixes = try limitValue(v);
            if (row.requests_per_second) |v| limits.requests_per_second = try limitValue(v);
            if (row.request_burst) |v| limits.request_burst = try limitValue(v);
            if (row.minimum_announce_interval_seconds) |v|
                limits.minimum_announce_interval_seconds = try limitValue(v);
            try validateLimits(limits);
            try self.user_limits.put(self.allocator, user_id, limits);
        }
    }

    pub fn limitsFor(self: *const Snapshot, user_id: u64) PrincipalLimits {
        return self.user_limits.get(user_id) orelse self.default_limits;
    }

    fn hotSlot(tx: *Tx, group_id: i64) !?u6 {
        const group = try model.Groups.get(tx, .{group_id}) orelse return null;
        if (!group.enabled) return null;
        const slot = group.hot_slot orelse return null;
        return std.math.cast(u6, slot) orelse error.InvalidGroupSlot;
    }

    fn loadUserGroups(self: *Snapshot, tx: *Tx) !void {
        var rows = try model.UserGroups.scan(tx, .{}, .{});
        defer rows.deinit();
        while (try rows.next()) |membership| {
            const slot = try hotSlot(tx, membership.group_id) orelse continue;
            if (self.users.getPtr(try unsigned(membership.user_id))) |user| {
                user.groups |= @as(u64, 1) << slot;
            }
        }
    }

    fn loadCredentials(self: *Snapshot, tx: *Tx, now: i64) !void {
        var rows = try model.Credentials.scan(tx, .{}, .{});
        defer rows.deinit();
        while (try rows.next()) |credential| {
            if (credential.not_before > now or credential.revoked_at != null) continue;
            if (credential.expires_at) |expires| if (expires <= now) continue;
            const user = try model.Users.get(tx, .{credential.user_id}) orelse
                return error.InvalidCredentialOwner;
            if (user.state != .enabled) continue;
            try self.credentials.put(self.allocator, credential.digest, .{
                .id = try unsigned(credential.id),
                .user_id = try unsigned(credential.user_id),
                .scope = switch (credential.scope) {
                    .http_tracker => .http_tracker,
                    .udp_tracker => .udp_tracker,
                    .legacy_shared => .legacy_shared,
                },
            });
            if (credential.expires_at) |expires| self.noteExpiration(expires);
        }
    }

    fn loadTorrents(self: *Snapshot, tx: *Tx) !void {
        var rows = try model.Torrents.scan(tx, .{}, .{});
        defer rows.deinit();
        while (try rows.next()) |torrent| {
            try self.torrents.put(self.allocator, torrent.info_hash, .{
                .id = try unsigned(torrent.id),
                .access = if (!torrent.enabled) .denied else switch (torrent.access) {
                    .public => .public,
                    .private => .private,
                },
                .completed = try unsigned(torrent.completed_total),
                .upload_multiplier_bp = std.math.cast(u32, torrent.upload_multiplier_bp) orelse
                    return error.InvalidMultiplier,
                .download_multiplier_bp = std.math.cast(u32, torrent.download_multiplier_bp) orelse
                    return error.InvalidMultiplier,
            });
        }
    }

    fn loadTorrentGroups(self: *Snapshot, tx: *Tx) !void {
        var rows = try model.TorrentGroups.scan(tx, .{}, .{});
        defer rows.deinit();
        while (try rows.next()) |membership| {
            const slot = try hotSlot(tx, membership.group_id) orelse continue;
            const torrent = try model.Torrents.get(tx, .{membership.torrent_id}) orelse continue;
            if (self.torrents.getPtr(torrent.info_hash)) |entry| {
                entry.groups |= @as(u64, 1) << slot;
            }
        }
    }

    fn loadSettings(self: *Snapshot, tx: *Tx) !void {
        var rows = try model.Settings.scan(tx, .{}, .{});
        defer rows.deinit();
        while (try rows.next()) |setting| {
            const key = try self.allocator.dupe(u8, setting.key);
            errdefer self.allocator.free(key);
            const value = try self.allocator.dupe(u8, setting.value);
            errdefer self.allocator.free(value);
            try self.settings.put(self.allocator, key, value);
            self.generation = @max(self.generation, try unsigned(setting.generation));
        }
    }

    fn active(starts_at: i64, expires_at: ?i64, now: i64) bool {
        if (starts_at > now) return false;
        if (expires_at) |expires| return expires > now;
        return true;
    }

    fn loadBans(self: *Snapshot, tx: *Tx, now: i64) !void {
        var list: std.ArrayList(Ban) = .empty;
        defer list.deinit(self.allocator);
        errdefer for (list.items) |ban| self.allocator.free(ban.subject_value);
        var rows = try model.Bans.scan(tx, .{}, .{});
        defer rows.deinit();
        while (try rows.next()) |ban| {
            if (!ban.enabled or !active(ban.starts_at, ban.expires_at, now)) continue;
            const subject = try self.allocator.dupe(u8, ban.subject_value);
            errdefer self.allocator.free(subject);
            try list.append(self.allocator, .{
                .subject_type = switch (ban.subject_type) {
                    inline else => |tag| @field(Ban.SubjectType, @tagName(tag)),
                },
                .subject_value = subject,
                .starts_at = ban.starts_at,
                .expires_at = ban.expires_at,
            });
            if (ban.expires_at) |expires| self.noteExpiration(expires);
        }
        self.bans = try list.toOwnedSlice(self.allocator);
    }

    fn loadClientRules(self: *Snapshot, tx: *Tx, now: i64) !void {
        var list: std.ArrayList(ClientRule) = .empty;
        defer list.deinit(self.allocator);
        errdefer for (list.items) |rule| {
            if (rule.peer_id_prefix) |value| self.allocator.free(value);
            if (rule.user_agent_pattern) |value| self.allocator.free(value);
        };
        var rows = try model.ClientRules.scan(tx, .{}, .{});
        defer rows.deinit();
        while (try rows.next()) |rule| {
            if (!active(rule.starts_at, rule.expires_at, now)) continue;
            const peer_id_prefix = if (rule.peer_id_prefix) |value|
                try self.allocator.dupe(u8, value)
            else
                null;
            errdefer if (peer_id_prefix) |value| self.allocator.free(value);
            const user_agent_pattern = if (rule.user_agent_pattern) |value|
                try self.allocator.dupe(u8, value)
            else
                null;
            errdefer if (user_agent_pattern) |value| self.allocator.free(value);
            try list.append(self.allocator, .{
                .action = switch (rule.action) {
                    inline else => |tag| @field(ClientRule.Action, @tagName(tag)),
                },
                .peer_id_prefix = peer_id_prefix,
                .user_agent_pattern = user_agent_pattern,
                .starts_at = rule.starts_at,
                .expires_at = rule.expires_at,
            });
            if (rule.expires_at) |expires| self.noteExpiration(expires);
        }
        self.client_rules = try list.toOwnedSlice(self.allocator);
    }

    fn loadEnforcement(self: *Snapshot, tx: *Tx, now: i64) !void {
        var rows = try model.EnforcementActions.scan(tx, .{}, .{});
        defer rows.deinit();
        while (try rows.next()) |action| {
            if (action.cleared_at != null or !active(action.starts_at, action.expires_at, now)) continue;
            const entry = try self.enforcement.getOrPut(self.allocator, try unsigned(action.user_id));
            if (!entry.found_existing) entry.value_ptr.* = .{};
            switch (action.action) {
                .warn => entry.value_ptr.warn = true,
                .restrict_leech => entry.value_ptr.restrict_leech = true,
                .throttle => entry.value_ptr.throttle = true,
                .@"suspend" => entry.value_ptr.@"suspend" = true,
                .ban => entry.value_ptr.ban = true,
            }
            if (action.expires_at) |expires| self.noteExpiration(expires);
        }
    }

    fn loadHeuristicResponses(self: *Snapshot, tx: *Tx, now: i64) !void {
        const policy = try model.ResponsePolicies.get(tx, .{@as(i64, 1)}) orelse
            return error.HeuristicPolicyNotFound;
        const requests = policy.throttle_requests_per_second;
        const burst = policy.throttle_request_burst;
        const interval = policy.throttle_minimum_interval_seconds;
        if (requests <= 0 or requests > 1_000_000 or
            burst < requests or burst > 1_000_000 or
            interval <= 0 or interval > 86_400)
            return error.InvalidHeuristicPolicy;
        self.heuristic_throttle = .{
            .requests_per_second = @intCast(requests),
            .request_burst = @intCast(burst),
            .minimum_announce_interval_seconds = @intCast(interval),
        };
        if (!policy.enabled) return;

        var rows = try model.HeuristicResponses.scan(tx, .{}, .{});
        defer rows.deinit();
        while (try rows.next()) |response| {
            if (response.level == .observe) continue;
            const expires = response.expires_at orelse continue;
            if (expires <= now) continue;
            const level = response.level;
            const entry = try self.enforcement.getOrPut(self.allocator, try unsigned(response.user_id));
            if (!entry.found_existing) entry.value_ptr.* = .{};
            entry.value_ptr.warn = true;
            if (level != .warn) entry.value_ptr.throttle = true;
            if (level == .hold_credit or level == .quarantine or
                level == .restrict_leech)
                entry.value_ptr.hold_credit = true;
            if (level == .quarantine or level == .restrict_leech)
                entry.value_ptr.quarantine = true;
            if (level == .restrict_leech)
                entry.value_ptr.restrict_leech = true;
            self.noteExpiration(expires);
        }
    }

    fn noteExpiration(self: *Snapshot, expires_at: i64) void {
        if (self.next_expiration == null or
            expires_at < self.next_expiration.?)
            self.next_expiration = expires_at;
    }
};

fn unsigned(value: i64) !u64 {
    return std.math.cast(u64, value) orelse error.InvalidStoredValue;
}

fn limitValue(value: i64) !u32 {
    return std.math.cast(u32, value) orelse error.InvalidLimitPolicy;
}

fn validateLimits(limits: PrincipalLimits) !void {
    if (limits.max_sessions == 0 or
        limits.max_sessions_per_torrent == 0 or
        limits.max_source_prefixes == 0 or
        limits.requests_per_second > 1_000_000 or
        limits.request_burst > 1_000_000 or
        limits.minimum_announce_interval_seconds > 86_400 or
        ((limits.requests_per_second == 0) !=
            (limits.request_burst == 0)) or
        (limits.requests_per_second != 0 and
            limits.request_burst < limits.requests_per_second))
        return error.InvalidLimitPolicy;
}

test "cache builder publishes one self-contained immutable generation" {
    var fixture = try control_store.TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const store = &fixture.store;
    {
        var tx = try store.write();
        defer tx.deinit();
        _ = try model.Admins.insert(&tx, .{ .name = "root", .created_at = 1 });
        _ = try model.Users.insert(&tx, .{ .name = "alice", .created_at = 2 });
        _ = try model.Groups.insert(&tx, .{ .name = "members", .hot_slot = 3 });
        _ = try model.UserGroups.insert(&tx, .{ .user_id = 1, .group_id = 1 });
        _ = try model.Credentials.insert(&tx, .{
            .user_id = 1,
            .scope = .http_tracker,
            .digest = @splat(0xa1),
            .created_at = 2,
            .not_before = 2,
        });
        _ = try model.Torrents.insert(&tx, .{
            .info_hash = @splat(0xb2),
            .size_bytes = 100,
            .access = .private,
            .created_at = 2,
            .updated_at = 2,
        });
        _ = try model.TorrentGroups.insert(&tx, .{ .torrent_id = 1, .group_id = 1 });
        _ = try model.Settings.insert(&tx, .{
            .key = "ratio.default",
            .value = "10000",
            .generation = 7,
            .updated_at = 2,
            .updated_by = 1,
        });
        _ = try model.Bans.insert(&tx, .{
            .subject_type = .user,
            .subject_value = &.{1},
            .starts_at = 2,
            .reason = "test",
            .created_by = 1,
            .created_at = 2,
        });
        _ = try model.ClientRules.insert(&tx, .{
            .action = .warn,
            .peer_id_prefix = "-UT",
            .starts_at = 2,
            .reason = "test",
        });
        _ = try model.EnforcementActions.insert(&tx, .{
            .user_id = 1,
            .action = .restrict_leech,
            .starts_at = 2,
            .source = .policy,
            .reason = "ratio",
            .policy_generation = 7,
        });
        var limits = (try model.LimitPolicies.get(&tx, .{@as(i64, 1)})).?;
        limits.max_sessions = 50;
        limits.generation = 8;
        try model.LimitPolicies.update(&tx, limits);
        _ = try model.UserLimitOverrides.insert(&tx, .{
            .user_id = 1,
            .max_sessions = 5,
            .requests_per_second = 2,
            .request_burst = 4,
        });
        var response = (try model.ResponsePolicies.get(&tx, .{@as(i64, 1)})).?;
        response.enabled = true;
        response.throttle_requests_per_second = 3;
        response.throttle_request_burst = 6;
        response.throttle_minimum_interval_seconds = 90;
        try model.ResponsePolicies.update(&tx, response);
        _ = try model.HeuristicResponses.insert(&tx, .{
            .user_id = 1,
            .level = .quarantine,
            .score = 40,
            .starts_at = 2,
            .expires_at = 20,
            .policy_generation = 8,
            .updated_at = 2,
        });
        try tx.commit();
    }

    var snapshot = try Snapshot.build(std.testing.allocator, store, 10);
    defer snapshot.deinit();
    try std.testing.expectEqual(@as(u64, 8), snapshot.generation);
    try std.testing.expectEqual(@as(usize, 1), snapshot.users.count());
    try std.testing.expectEqual(
        @as(u64, 1) << 3,
        snapshot.users.get(1).?.groups,
    );
    try std.testing.expectEqual(@as(usize, 1), snapshot.credentials.count());
    try std.testing.expectEqual(@as(usize, 1), snapshot.torrents.count());
    const hash: [20]u8 = @splat(0xb2);
    const torrent = snapshot.torrents.get(hash).?;
    try std.testing.expectEqual(types.Access.private, torrent.access);
    try std.testing.expectEqual(@as(u64, 1) << 3, torrent.groups);
    try std.testing.expectEqualStrings(
        "10000",
        snapshot.settings.get("ratio.default").?,
    );
    try std.testing.expectEqual(@as(usize, 1), snapshot.bans.len);
    try std.testing.expectEqual(@as(usize, 1), snapshot.client_rules.len);
    try std.testing.expect(snapshot.enforcement.get(1).?.restrict_leech);
    try std.testing.expect(snapshot.enforcement.get(1).?.throttle);
    try std.testing.expect(snapshot.enforcement.get(1).?.hold_credit);
    try std.testing.expect(snapshot.enforcement.get(1).?.quarantine);
    try std.testing.expectEqual(
        @as(u32, 3),
        snapshot.heuristic_throttle.requests_per_second,
    );
    try std.testing.expectEqual(
        @as(u32, 50),
        snapshot.default_limits.max_sessions,
    );
    try std.testing.expectEqual(@as(u32, 5), snapshot.limitsFor(1).max_sessions);
    try std.testing.expectEqual(
        @as(u32, 2),
        snapshot.limitsFor(1).requests_per_second,
    );
}
