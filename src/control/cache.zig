const std = @import("std");
const types = @import("../types.zig");
const control_store = @import("../storage/control_store.zig");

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
        try result.loadDefaultLimits(store);
        try result.loadUsers(store);
        try result.loadUserGroups(store);
        try result.loadUserLimits(store);
        try result.loadCredentials(store, now);
        try result.loadTorrents(store);
        try result.loadTorrentGroups(store);
        try result.loadSettings(store);
        try result.loadBans(store, now);
        try result.loadClientRules(store, now);
        try result.loadEnforcement(store, now);
        try result.loadHeuristicResponses(store, now);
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

    fn loadUsers(
        self: *Snapshot,
        store: *control_store.ControlStore,
    ) !void {
        var query = try store.database.prepare(
            self.allocator,
            "SELECT id, state FROM users WHERE state <> 'deleted';",
        );
        defer query.finalize();
        while (try query.step() == .row) {
            const id: u64 = @intCast(query.columnInt(0));
            const state = try parseEnum(UserState, try query.columnText(1));
            try self.users.put(self.allocator, id, .{ .state = state });
        }
    }

    fn loadDefaultLimits(
        self: *Snapshot,
        store: *control_store.ControlStore,
    ) !void {
        var query = try store.database.prepare(
            self.allocator,
            "SELECT max_sessions,max_leech_torrents,max_seed_torrents," ++
                "max_sessions_per_torrent,max_source_prefixes," ++
                "requests_per_second,request_burst," ++
                "minimum_announce_interval_seconds,generation " ++
                "FROM limit_policies WHERE id=1;",
        );
        defer query.finalize();
        if (try query.step() != .row) return error.LimitPolicyMissing;
        self.default_limits = try limitsFromColumns(&query, 0);
        self.generation = @max(
            self.generation,
            @as(u64, @intCast(query.columnInt(8))),
        );
    }

    fn loadUserLimits(
        self: *Snapshot,
        store: *control_store.ControlStore,
    ) !void {
        var query = try store.database.prepare(
            self.allocator,
            "SELECT user_id,max_sessions,max_leech_torrents," ++
                "max_seed_torrents,max_sessions_per_torrent," ++
                "max_source_prefixes,requests_per_second,request_burst," ++
                "minimum_announce_interval_seconds " ++
                "FROM user_limit_overrides;",
        );
        defer query.finalize();
        while (try query.step() == .row) {
            const user_id: u64 = @intCast(query.columnInt(0));
            if (!self.users.contains(user_id))
                return error.InvalidLimitOverride;
            var limits = self.default_limits;
            if (!query.columnIsNull(1))
                limits.max_sessions = try limitColumn(&query, 1);
            if (!query.columnIsNull(2))
                limits.max_leech_torrents = try limitColumn(&query, 2);
            if (!query.columnIsNull(3))
                limits.max_seed_torrents = try limitColumn(&query, 3);
            if (!query.columnIsNull(4))
                limits.max_sessions_per_torrent =
                    try limitColumn(&query, 4);
            if (!query.columnIsNull(5))
                limits.max_source_prefixes = try limitColumn(&query, 5);
            if (!query.columnIsNull(6))
                limits.requests_per_second = try limitColumn(&query, 6);
            if (!query.columnIsNull(7))
                limits.request_burst = try limitColumn(&query, 7);
            if (!query.columnIsNull(8))
                limits.minimum_announce_interval_seconds =
                    try limitColumn(&query, 8);
            try validateLimits(limits);
            try self.user_limits.put(self.allocator, user_id, limits);
        }
    }

    pub fn limitsFor(self: *const Snapshot, user_id: u64) PrincipalLimits {
        return self.user_limits.get(user_id) orelse self.default_limits;
    }

    fn loadUserGroups(
        self: *Snapshot,
        store: *control_store.ControlStore,
    ) !void {
        var query = try store.database.prepare(
            self.allocator,
            "SELECT ug.user_id, g.hot_slot " ++
                "FROM user_groups ug JOIN tracker_groups g ON g.id=ug.group_id " ++
                "WHERE g.enabled=1 AND g.hot_slot IS NOT NULL;",
        );
        defer query.finalize();
        while (try query.step() == .row) {
            const id: u64 = @intCast(query.columnInt(0));
            const slot: u6 = @intCast(query.columnInt(1));
            if (self.users.getPtr(id)) |user| {
                user.groups |= @as(u64, 1) << slot;
            }
        }
    }

    fn loadCredentials(
        self: *Snapshot,
        store: *control_store.ControlStore,
        now: i64,
    ) !void {
        var query = try store.database.prepare(
            self.allocator,
            "SELECT c.digest, c.id, c.user_id, c.scope,c.expires_at " ++
                "FROM tracker_credentials c JOIN users u ON u.id=c.user_id " ++
                "WHERE u.state='enabled' AND c.not_before<=?1 " ++
                "AND (c.expires_at IS NULL OR c.expires_at>?1) " ++
                "AND c.revoked_at IS NULL;",
        );
        defer query.finalize();
        try query.bindInt(1, now);
        while (try query.step() == .row) {
            const bytes = try query.columnBlob(0);
            if (bytes.len != 32) return error.InvalidCredentialDigest;
            const digest: [32]u8 = bytes[0..32].*;
            try self.credentials.put(self.allocator, digest, .{
                .id = @intCast(query.columnInt(1)),
                .user_id = @intCast(query.columnInt(2)),
                .scope = try parseEnum(
                    CredentialScope,
                    try query.columnText(3),
                ),
            });
            if (!query.columnIsNull(4))
                self.noteExpiration(query.columnInt(4));
        }
    }

    fn loadTorrents(
        self: *Snapshot,
        store: *control_store.ControlStore,
    ) !void {
        var query = try store.database.prepare(
            self.allocator,
            "SELECT id, info_hash, access, enabled, completed_total, " ++
                "upload_multiplier_bp, download_multiplier_bp FROM torrents;",
        );
        defer query.finalize();
        while (try query.step() == .row) {
            const bytes = try query.columnBlob(1);
            if (bytes.len != 20) return error.InvalidInfoHash;
            const hash: types.InfoHash = bytes[0..20].*;
            const enabled = query.columnInt(3) == 1;
            try self.torrents.put(self.allocator, hash, .{
                .id = @intCast(query.columnInt(0)),
                .access = if (enabled)
                    try parseEnum(types.Access, try query.columnText(2))
                else
                    .denied,
                .completed = @intCast(query.columnInt(4)),
                .upload_multiplier_bp = @intCast(query.columnInt(5)),
                .download_multiplier_bp = @intCast(query.columnInt(6)),
            });
        }
    }

    fn loadTorrentGroups(
        self: *Snapshot,
        store: *control_store.ControlStore,
    ) !void {
        var query = try store.database.prepare(
            self.allocator,
            "SELECT t.info_hash, g.hot_slot " ++
                "FROM torrent_groups tg " ++
                "JOIN torrents t ON t.id=tg.torrent_id " ++
                "JOIN tracker_groups g ON g.id=tg.group_id " ++
                "WHERE g.enabled=1 AND g.hot_slot IS NOT NULL;",
        );
        defer query.finalize();
        while (try query.step() == .row) {
            const bytes = try query.columnBlob(0);
            if (bytes.len != 20) return error.InvalidInfoHash;
            const hash: types.InfoHash = bytes[0..20].*;
            const slot: u6 = @intCast(query.columnInt(1));
            if (self.torrents.getPtr(hash)) |torrent| {
                torrent.groups |= @as(u64, 1) << slot;
            }
        }
    }

    fn loadSettings(
        self: *Snapshot,
        store: *control_store.ControlStore,
    ) !void {
        var query = try store.database.prepare(
            self.allocator,
            "SELECT key, value, generation FROM settings;",
        );
        defer query.finalize();
        while (try query.step() == .row) {
            const key = try self.allocator.dupe(u8, try query.columnText(0));
            errdefer self.allocator.free(key);
            const value = try self.allocator.dupe(u8, try query.columnText(1));
            errdefer self.allocator.free(value);
            try self.settings.put(self.allocator, key, value);
            self.generation = @max(
                self.generation,
                @as(u64, @intCast(query.columnInt(2))),
            );
        }
    }

    fn loadBans(
        self: *Snapshot,
        store: *control_store.ControlStore,
        now: i64,
    ) !void {
        var list: std.ArrayList(Ban) = .empty;
        defer list.deinit(self.allocator);
        var query = try store.database.prepare(
            self.allocator,
            "SELECT subject_type, subject_value, starts_at, expires_at " ++
                "FROM bans WHERE enabled=1 AND starts_at<=?1 " ++
                "AND (expires_at IS NULL OR expires_at>?1);",
        );
        defer query.finalize();
        try query.bindInt(1, now);
        while (try query.step() == .row) {
            const subject = try self.allocator.dupe(
                u8,
                try query.columnBlob(1),
            );
            errdefer self.allocator.free(subject);
            try list.append(self.allocator, .{
                .subject_type = try parseEnum(
                    Ban.SubjectType,
                    try query.columnText(0),
                ),
                .subject_value = subject,
                .starts_at = query.columnInt(2),
                .expires_at = if (query.columnIsNull(3))
                    null
                else
                    query.columnInt(3),
            });
            if (!query.columnIsNull(3))
                self.noteExpiration(query.columnInt(3));
        }
        self.bans = try list.toOwnedSlice(self.allocator);
    }

    fn loadClientRules(
        self: *Snapshot,
        store: *control_store.ControlStore,
        now: i64,
    ) !void {
        var list: std.ArrayList(ClientRule) = .empty;
        defer list.deinit(self.allocator);
        var query = try store.database.prepare(
            self.allocator,
            "SELECT action, peer_id_prefix, user_agent_pattern, " ++
                "starts_at, expires_at FROM client_rules " ++
                "WHERE starts_at<=?1 AND (expires_at IS NULL OR expires_at>?1);",
        );
        defer query.finalize();
        try query.bindInt(1, now);
        while (try query.step() == .row) {
            const peer_id_prefix = if (query.columnIsNull(1))
                null
            else
                try self.allocator.dupe(u8, try query.columnBlob(1));
            errdefer if (peer_id_prefix) |value| self.allocator.free(value);
            const user_agent_pattern = if (query.columnIsNull(2))
                null
            else
                try self.allocator.dupe(u8, try query.columnText(2));
            errdefer if (user_agent_pattern) |value| self.allocator.free(value);
            try list.append(self.allocator, .{
                .action = try parseEnum(
                    ClientRule.Action,
                    try query.columnText(0),
                ),
                .peer_id_prefix = peer_id_prefix,
                .user_agent_pattern = user_agent_pattern,
                .starts_at = query.columnInt(3),
                .expires_at = if (query.columnIsNull(4))
                    null
                else
                    query.columnInt(4),
            });
            if (!query.columnIsNull(4))
                self.noteExpiration(query.columnInt(4));
        }
        self.client_rules = try list.toOwnedSlice(self.allocator);
    }

    fn loadEnforcement(
        self: *Snapshot,
        store: *control_store.ControlStore,
        now: i64,
    ) !void {
        var query = try store.database.prepare(
            self.allocator,
            "SELECT user_id, action, expires_at FROM enforcement_actions " ++
                "WHERE starts_at<=?1 AND (expires_at IS NULL OR expires_at>?1) " ++
                "AND cleared_at IS NULL;",
        );
        defer query.finalize();
        try query.bindInt(1, now);
        while (try query.step() == .row) {
            const user_id: u64 = @intCast(query.columnInt(0));
            const action = try query.columnText(1);
            const entry = try self.enforcement.getOrPut(
                self.allocator,
                user_id,
            );
            if (!entry.found_existing) entry.value_ptr.* = .{};
            if (std.mem.eql(u8, action, "warn"))
                entry.value_ptr.warn = true
            else if (std.mem.eql(u8, action, "restrict_leech"))
                entry.value_ptr.restrict_leech = true
            else if (std.mem.eql(u8, action, "throttle"))
                entry.value_ptr.throttle = true
            else if (std.mem.eql(u8, action, "suspend"))
                entry.value_ptr.@"suspend" = true
            else if (std.mem.eql(u8, action, "ban"))
                entry.value_ptr.ban = true
            else
                return error.InvalidEnforcementAction;
            if (!query.columnIsNull(2))
                self.noteExpiration(query.columnInt(2));
        }
    }

    fn loadHeuristicResponses(
        self: *Snapshot,
        store: *control_store.ControlStore,
        now: i64,
    ) !void {
        var policy_query = try store.database.prepare(
            self.allocator,
            "SELECT enabled,throttle_requests_per_second," ++
                "throttle_request_burst," ++
                "throttle_minimum_interval_seconds " ++
                "FROM anomaly_response_policies WHERE id=1;",
        );
        defer policy_query.finalize();
        if (try policy_query.step() != .row)
            return error.HeuristicPolicyNotFound;
        const requests = policy_query.columnInt(1);
        const burst = policy_query.columnInt(2);
        const interval = policy_query.columnInt(3);
        if (requests <= 0 or requests > 1_000_000 or
            burst < requests or burst > 1_000_000 or
            interval <= 0 or interval > 86_400)
            return error.InvalidHeuristicPolicy;
        self.heuristic_throttle = .{
            .requests_per_second = @intCast(requests),
            .request_burst = @intCast(burst),
            .minimum_announce_interval_seconds = @intCast(interval),
        };
        if (policy_query.columnInt(0) == 0) return;

        var query = try store.database.prepare(
            self.allocator,
            "SELECT user_id,level,expires_at FROM heuristic_responses " ++
                "WHERE level<>'observe' AND expires_at>?1;",
        );
        defer query.finalize();
        try query.bindInt(1, now);
        while (try query.step() == .row) {
            const level = std.meta.stringToEnum(
                enum {
                    warn,
                    throttle,
                    hold_credit,
                    quarantine,
                    restrict_leech,
                },
                try query.columnText(1),
            ) orelse return error.InvalidHeuristicResponse;
            const entry = try self.enforcement.getOrPut(
                self.allocator,
                @intCast(query.columnInt(0)),
            );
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
            self.noteExpiration(query.columnInt(2));
        }
    }

    fn noteExpiration(self: *Snapshot, expires_at: i64) void {
        if (self.next_expiration == null or
            expires_at < self.next_expiration.?)
            self.next_expiration = expires_at;
    }
};

fn parseEnum(comptime T: type, value: []const u8) !T {
    return std.meta.stringToEnum(T, value) orelse error.InvalidDatabaseEnum;
}

fn limitColumn(query: *const control_store.Statement, column: c_int) !u32 {
    const value = query.columnInt(column);
    if (value < 0 or value > std.math.maxInt(u32))
        return error.InvalidLimitPolicy;
    return @intCast(value);
}

fn limitsFromColumns(
    query: *const control_store.Statement,
    first: c_int,
) !PrincipalLimits {
    const result: PrincipalLimits = .{
        .max_sessions = try limitColumn(query, first),
        .max_leech_torrents = try limitColumn(query, first + 1),
        .max_seed_torrents = try limitColumn(query, first + 2),
        .max_sessions_per_torrent = try limitColumn(query, first + 3),
        .max_source_prefixes = try limitColumn(query, first + 4),
        .requests_per_second = try limitColumn(query, first + 5),
        .request_burst = try limitColumn(query, first + 6),
        .minimum_announce_interval_seconds = try limitColumn(
            query,
            first + 7,
        ),
    };
    try validateLimits(result);
    return result;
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
    var store = try control_store.ControlStore.initialize(
        std.testing.allocator,
        ":memory:",
    );
    defer store.close();
    const digest_hex = "A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1" ++
        "A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1";
    const hash_hex = "B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2";
    try store.database.exec(
        std.testing.allocator,
        "INSERT INTO admins(name,created_at) VALUES('root',1);" ++
            "INSERT INTO users(name,created_at) VALUES('alice',2);" ++
            "INSERT INTO tracker_groups(name,hot_slot) VALUES('members',3);" ++
            "INSERT INTO user_groups VALUES(1,1);" ++
            "INSERT INTO tracker_credentials(" ++
            "user_id,scope,digest,created_at,not_before" ++
            ") VALUES(1,'http_tracker',X'" ++ digest_hex ++ "',2,2);" ++
            "INSERT INTO torrents(" ++
            "info_hash,size_bytes,access,created_at,updated_at" ++
            ") VALUES(X'" ++ hash_hex ++ "',100,'private',2,2);" ++
            "INSERT INTO torrent_groups VALUES(1,1);" ++
            "INSERT INTO settings VALUES('ratio.default','10000',7,2,1);" ++
            "INSERT INTO bans(" ++
            "subject_type,subject_value,starts_at,reason,created_by,created_at" ++
            ") VALUES('user',X'01',2,'test',1,2);" ++
            "INSERT INTO client_rules(" ++
            "action,peer_id_prefix,starts_at,reason" ++
            ") VALUES('warn',X'2D5554',2,'test');" ++
            "INSERT INTO enforcement_actions(" ++
            "user_id,action,starts_at,source,reason,policy_generation" ++
            ") VALUES(1,'restrict_leech',2,'policy','ratio',7);" ++
            "UPDATE limit_policies SET max_sessions=50,generation=8;" ++
            "INSERT INTO user_limit_overrides(" ++
            "user_id,max_sessions,requests_per_second,request_burst" ++
            ") VALUES(1,5,2,4);" ++
            "UPDATE anomaly_response_policies SET enabled=1," ++
            "throttle_requests_per_second=3,throttle_request_burst=6," ++
            "throttle_minimum_interval_seconds=90 WHERE id=1;" ++
            "INSERT INTO heuristic_responses(" ++
            "user_id,level,score,starts_at,expires_at," ++
            "policy_generation,updated_at" ++
            ") VALUES(1,'quarantine',40,2,20,8,2);",
    );

    var snapshot = try Snapshot.build(std.testing.allocator, &store, 10);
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
