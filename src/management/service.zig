const std = @import("std");
const control_cache = @import("../control/cache.zig");
const reachability = @import("../reachability.zig");
const policy = @import("../core/policy.zig");
const control_store = @import("../storage/control_store.zig");
const accounting_arithmetic = @import("../accounting/arithmetic.zig");

const paging = @import("page.zig");

/// Step one extra row before returning a continuation. Never retain a pointer
/// to SQLite text after the next step, and reserve space for a full final row.
const PageRows = struct {
    left: u8,
    last_id: i64 = 0,
    last_key: [64]u8 = undefined,
    key_len: usize = 0,
    more: bool = false,

    fn init(query: *control_store.Statement, page: paging.Page, order: enum { ascending, descending, settings }) !PageRows {
        switch (order) {
            .ascending => try query.bindInt(1, page.id orelse 0),
            .descending => try query.bindInt(1, if (page.id) |id| id - 1 else std.math.maxInt(i64)),
            .settings => try query.bindText(1, page.key),
        }
        try query.bindInt(2, @as(i64, page.limit) + 1);
        return .{ .left = page.limit };
    }

    fn next(self: *PageRows, query: *control_store.Statement, writer: *std.Io.Writer, comptime settings: bool) !bool {
        if (try query.step() != .row) return false;
        if (self.left == 0 or ((self.last_id != 0 or self.key_len != 0) and writer.unusedCapacityLen() < 4096)) {
            self.more = true;
            return false;
        }
        self.left -= 1;
        if (settings) {
            const key = try query.columnText(0);
            if (key.len > self.last_key.len) return error.InvalidSetting;
            @memcpy(self.last_key[0..key.len], key);
            self.key_len = key.len;
        } else self.last_id = query.columnInt(0);
        return true;
    }

    fn finish(self: *const PageRows, writer: *std.Io.Writer) !void {
        try writer.writeAll("],\"next_cursor\":");
        if (!self.more) {
            try writer.writeAll("null");
        } else if (self.key_len != 0) {
            try std.json.Stringify.value(self.last_key[0..self.key_len], .{}, writer);
        } else {
            try writer.print("\"{d}\"", .{self.last_id});
        }
        try writer.writeByte('}');
    }
};

pub const AdminPrincipal = struct {
    admin_id: i64,
    token_id: i64,
    remote_fingerprint: ?[16]u8 = null,
    name_buffer: [128]u8 = undefined,
    name_length: u8,

    pub fn name(self: *const AdminPrincipal) []const u8 {
        return self.name_buffer[0..self.name_length];
    }
};

pub const IdempotencyResult = union(enum) {
    miss,
    replay: struct {
        response_code: u16,
        response_json: []u8,
    },
    conflict,

    pub fn deinit(self: *IdempotencyResult, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .replay => |value| allocator.free(value.response_json),
            else => {},
        }
        self.* = undefined;
    }
};

pub const MutationResponse = struct {
    allocator: std.mem.Allocator,
    status: u16,
    json: []u8,
    replayed: bool,

    pub fn deinit(self: *MutationResponse) void {
        @memset(self.json, 0);
        self.allocator.free(self.json);
        self.* = undefined;
    }
};

pub const ServiceAction = enum {
    shutdown,
    reload,
};

pub const EnforcementEvaluation = struct {
    examined: usize,
    transitions: usize,
    generation: ?u64,
};

pub const ObligationEvaluation = struct {
    examined: usize,
    transitions: usize,
};

pub const BonusEvaluation = struct {
    examined: usize,
    awarded_micropoints: u64,
    automatic_redemptions: usize,
};

pub const CredentialChannel = enum {
    http,
    udp,

    fn scope(self: CredentialChannel) []const u8 {
        return switch (self) {
            .http => "http_tracker",
            .udp => "udp_tracker",
        };
    }
};

pub const ManagedUserState = enum {
    enabled,
    disabled,
    deleted,
};

pub const ManagedAdminState = enum {
    enabled,
    disabled,
};

pub const MembershipAction = enum {
    add,
    remove,
};

pub const TorrentAccess = enum {
    public,
    private,
    denied,
};

pub const BanSubjectType = enum {
    user,
    ip,
    prefix,
    credential,
    torrent,
    client,
};

pub const ClientRuleAction = enum {
    allow,
    deny,
    warn,
};

pub const ObligationAction = enum {
    waive,
    reset,
};

pub const BonusAction = enum {
    grant,
    deduct,
    redeem,
};

pub const AnomalyAction = enum {
    review,
    resolve,
    dismiss,
};

pub const AnomalyPolicy = struct {
    maximum_upload_bytes_per_second: u64,
    maximum_download_bytes_per_second: u64,
    large_baseline_bytes: u64,
    identity_window_seconds: u32,
    maximum_keys_per_peer: u32,
    maximum_sources_per_credential: u32,
    retention_seconds: u32,
};

pub const HeuristicEvaluation = struct {
    anomalies_examined: usize,
    contributions_decayed: usize,
    response_transitions: usize,
    generation: ?u64,
};

const HeuristicLevel = enum {
    observe,
    warn,
    throttle,
    hold_credit,
    quarantine,
    restrict_leech,
};

pub const HeuristicResponsePolicy = struct {
    enabled: bool,
    decay_interval_seconds: u64,
    decay_points: u64,
    maximum_score: u64,
    warn_threshold: u64,
    throttle_threshold: u64,
    hold_credit_threshold: u64,
    quarantine_threshold: u64,
    restrict_leech_threshold: u64,
    response_duration_seconds: u64,
    throttle_requests_per_second: u32,
    throttle_request_burst: u32,
    throttle_minimum_interval_seconds: u32,
};

const HeuristicPolicy = HeuristicResponsePolicy;

const DirtyScoreCandidate = struct {
    anomaly_id: i64,
    user_id: i64,
    count: u64,
    active: bool,
    kind_enabled: bool,
    points: u64,
    cap: u64,
    contribution: u64,
    scored_count: u64,
    decayed_at: i64,
};

const TouchedScore = struct {
    user_id: i64,
    increased: bool,
};

const ResponseChange = struct {
    user_id: i64,
    score: u64,
    level: HeuristicLevel,
};

const StoredHeuristicResponse = struct {
    level: HeuristicLevel,
    expires_at: ?i64,
};

pub const Service = struct {
    io: std.Io,
    allocator: std.mem.Allocator,
    store: *control_store.ControlStore,
    gate: std.Io.Mutex = .init,
    ratio_scan_cursor: i64 = 0,
    obligation_scan_cursor: i64 = 0,

    pub fn buildSnapshot(
        self: *Service,
        allocator: std.mem.Allocator,
        now: i64,
    ) !control_cache.Snapshot {
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        return control_cache.Snapshot.build(allocator, self.store, now);
    }

    pub fn authenticate(
        self: *Service,
        raw_token: []const u8,
        now: i64,
    ) !?AdminPrincipal {
        policy.validateToken(raw_token) catch return null;
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(raw_token, &digest, .{});

        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var query = try self.store.database.prepare(
            self.allocator,
            "SELECT a.id, t.id, a.name " ++
                "FROM admin_tokens t JOIN admins a ON a.id=t.admin_id " ++
                "WHERE t.digest=?1 AND a.enabled=1 " ++
                "AND t.revoked_at IS NULL " ++
                "AND (t.expires_at IS NULL OR t.expires_at>?2);",
        );
        defer query.finalize();
        try query.bindBlob(1, &digest);
        try query.bindInt(2, now);
        if (try query.step() != .row) return null;
        const name = try query.columnText(2);
        if (name.len == 0 or name.len > 128) return error.InvalidAdminRecord;
        var result: AdminPrincipal = .{
            .admin_id = query.columnInt(0),
            .token_id = query.columnInt(1),
            .name_length = @intCast(name.len),
        };
        @memcpy(result.name_buffer[0..name.len], name);
        return result;
    }

    pub fn findIdempotency(
        self: *Service,
        admin_id: i64,
        request_id: []const u8,
        request_digest: [32]u8,
        now: i64,
    ) !IdempotencyResult {
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var query = try self.store.database.prepare(
            self.allocator,
            "SELECT request_digest, response_code, response_json " ++
                "FROM idempotency_results " ++
                "WHERE admin_id=?1 AND request_id=?2 AND expires_at>?3;",
        );
        defer query.finalize();
        try query.bindInt(1, admin_id);
        try query.bindText(2, request_id);
        try query.bindInt(3, now);
        if (try query.step() != .row) return .miss;
        const stored_digest = try query.columnBlob(0);
        if (stored_digest.len != 32) return error.InvalidIdempotencyRecord;
        if (!std.crypto.timing_safe.eql(
            [32]u8,
            stored_digest[0..32].*,
            request_digest,
        )) return .conflict;
        const code = query.columnInt(1);
        if (code < 100 or code > 599) return error.InvalidIdempotencyRecord;
        return .{ .replay = .{
            .response_code = @intCast(code),
            .response_json = try self.allocator.dupe(
                u8,
                try query.columnText(2),
            ),
        } };
    }

    pub fn recordOperationalMutation(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        operation: []const u8,
        now: i64,
    ) !MutationResponse {
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        if (!std.mem.eql(u8, operation, "tls.reload") and
            !std.mem.eql(u8, operation, "service.shutdown") and
            !std.mem.eql(u8, operation, "service.reload"))
            return error.InvalidOperationalMutation;
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        const generation = try bumpGeneration(self, principal.admin_id, now);
        try appendAudit(
            self,
            principal,
            request_id,
            operation,
            "service",
            0,
            now,
        );
        const response_json = try std.json.Stringify.valueAlloc(
            self.allocator,
            .{
                .ok = true,
                .generation = generation,
                .operation = operation,
            },
            .{},
        );
        errdefer allocatorFreeAndWipe(self.allocator, response_json);
        try recordIdempotency(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            200,
            response_json,
            now,
        );
        try transaction.commit();
        return .{
            .allocator = self.allocator,
            .status = 200,
            .json = response_json,
            .replayed = false,
        };
    }

    pub fn listPage(self: *Service, resource: paging.Resource, page: paging.Page, output: []u8) ![]const u8 {
        if (page.limit == 0 or page.limit > 100 or (page.id orelse 1) < 1 or
            (resource == .settings and page.id != null) or
            (resource != .settings and page.key.len != 0) or page.key.len > 64)
            return error.InvalidPage;
        return switch (resource) {
            .admins => self.listAdminsPage(page, output),
            .@"admin-tokens" => self.listAdminTokensPage(page, output),
            .users => self.listUsersPage(page, output),
            .@"user-passkeys" => self.listPasskeysPage(page, output),
            .groups => self.listGroupsPage(page, output),
            .settings => self.listSettingsPage(page, output),
            .audit => self.listAuditPage(page, output),
            .torrents => self.listTorrentsPage(page, output),
            .bans => self.listBansPage(page, output),
            .@"client-rules" => self.listClientRulesPage(page, output),
            .anomalies => self.listAnomaliesPage(page, output),
            .@"held-credits" => self.listHeldCreditsPage(page, output),
            .@"accounting/sessions" => self.listAccountingSessionsPage(page, output),
            .@"accounting/snatches" => self.listAccountingSnatchesPage(page, output),
        };
    }

    pub fn listAdmins(self: *Service, output: []u8) ![]const u8 {
        return self.listAdminsPage(.{}, output);
    }

    fn listAdminsPage(self: *Service, page: paging.Page, output: []u8) ![]const u8 {
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var query = try self.store.database.prepare(
            self.allocator,
            "SELECT id,name,enabled,created_at,last_seen_at " ++
                "FROM admins WHERE id>?1 ORDER BY id LIMIT ?2;",
        );
        defer query.finalize();
        var rows = try PageRows.init(&query, page, .ascending);
        var writer = std.Io.Writer.fixed(output);
        try writer.writeAll("{\"ok\":true,\"admins\":[");
        var first = true;
        while (try rows.next(&query, &writer, false)) {
            if (!first) try writer.writeByte(',');
            first = false;
            try writer.print(
                "{{\"id\":{d},\"name\":",
                .{query.columnInt(0)},
            );
            try std.json.Stringify.value(
                try query.columnText(1),
                .{},
                &writer,
            );
            try writer.print(
                ",\"state\":\"{s}\",\"created_at\":{d},\"last_seen_at\":",
                .{
                    if (query.columnInt(2) == 1) "enabled" else "disabled",
                    query.columnInt(3),
                },
            );
            if (query.columnIsNull(4))
                try writer.writeAll("null}")
            else
                try writer.print("{d}}}", .{query.columnInt(4)});
        }
        try rows.finish(&writer);
        return writer.buffered();
    }

    pub fn listAdminTokens(self: *Service, output: []u8) ![]const u8 {
        return self.listAdminTokensPage(.{}, output);
    }

    fn listAdminTokensPage(self: *Service, page: paging.Page, output: []u8) ![]const u8 {
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var query = try self.store.database.prepare(
            self.allocator,
            "SELECT t.id,a.id,a.name,t.created_at,t.expires_at," ++
                "t.revoked_at,t.label FROM admin_tokens t " ++
                "JOIN admins a ON a.id=t.admin_id WHERE t.id>?1 ORDER BY t.id LIMIT ?2;",
        );
        defer query.finalize();
        var rows = try PageRows.init(&query, page, .ascending);
        var writer = std.Io.Writer.fixed(output);
        try writer.writeAll("{\"ok\":true,\"tokens\":[");
        var first = true;
        while (try rows.next(&query, &writer, false)) {
            if (!first) try writer.writeByte(',');
            first = false;
            try writer.print(
                "{{\"id\":{d},\"admin\":{{\"id\":{d},\"name\":",
                .{ query.columnInt(0), query.columnInt(1) },
            );
            try std.json.Stringify.value(
                try query.columnText(2),
                .{},
                &writer,
            );
            try writer.print(
                "}},\"created_at\":{d},\"expires_at\":",
                .{query.columnInt(3)},
            );
            if (query.columnIsNull(4))
                try writer.writeAll("null")
            else
                try writer.print("{d}", .{query.columnInt(4)});
            try writer.writeAll(",\"revoked_at\":");
            if (query.columnIsNull(5))
                try writer.writeAll("null")
            else
                try writer.print("{d}", .{query.columnInt(5)});
            try writer.writeAll(",\"label\":");
            if (query.columnIsNull(6))
                try writer.writeAll("null")
            else
                try std.json.Stringify.value(
                    try query.columnText(6),
                    .{},
                    &writer,
                );
            try writer.writeByte('}');
        }
        try rows.finish(&writer);
        return writer.buffered();
    }

    pub fn addAdmin(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        name: []const u8,
        expires_in_seconds: ?u64,
        now: i64,
    ) !MutationResponse {
        try validateDisplayName(name);
        const expires_at = try expirationFromDuration(now, expires_in_seconds);
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        var generated = try policy.generatePasskey(self.io);
        defer {
            @memset(&generated.token, 0);
            @memset(&generated.digest, 0);
        }
        const token_digest = try policy.decodeHex(32, &generated.digest);
        var insert_admin = try self.store.database.prepare(
            self.allocator,
            "INSERT INTO admins(name,created_at) VALUES(?1,?2);",
        );
        defer insert_admin.finalize();
        try insert_admin.bindText(1, name);
        try insert_admin.bindInt(2, now);
        try insert_admin.stepDone();
        const admin_id = self.store.database.lastInsertRowId();
        var insert_token = try self.store.database.prepare(
            self.allocator,
            "INSERT INTO admin_tokens(" ++
                "admin_id,digest,created_at,expires_at,label" ++
                ") VALUES(?1,?2,?3,?4,'initial');",
        );
        defer insert_token.finalize();
        try insert_token.bindInt(1, admin_id);
        try insert_token.bindBlob(2, &token_digest);
        try insert_token.bindInt(3, now);
        if (expires_at) |value|
            try insert_token.bindInt(4, value)
        else
            try insert_token.bindNull(4);
        try insert_token.stepDone();
        const token_id = self.store.database.lastInsertRowId();
        const generation = try bumpGeneration(self, principal.admin_id, now);
        try appendAudit(
            self,
            principal,
            request_id,
            "admin.add",
            "admin",
            admin_id,
            now,
        );
        const stored_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"admin\":{{\"id\":{d}}},\"token\":{{\"id\":{d}}},\"secret_replay\":false}}",
            .{ generation, admin_id, token_id },
        );
        defer allocatorFreeAndWipe(self.allocator, stored_json);
        try recordIdempotency(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            201,
            stored_json,
            now,
        );
        try transaction.commit();
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"admin\":{{\"id\":{d}}},\"token\":{{\"id\":{d},\"value\":\"{s}\"}},\"secret_replay\":false}}",
            .{ generation, admin_id, token_id, &generated.token },
        );
        return .{
            .allocator = self.allocator,
            .status = 201,
            .json = response_json,
            .replayed = false,
        };
    }

    pub fn setAdminState(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        name: []const u8,
        state: ManagedAdminState,
        now: i64,
    ) !MutationResponse {
        try validateDisplayName(name);
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        const admin_id = try findNamedId(
            self,
            "SELECT id FROM admins WHERE name=?1;",
            name,
        );
        if (state == .disabled) {
            var count = try self.store.database.prepare(
                self.allocator,
                "SELECT count(*) FROM admins WHERE enabled=1;",
            );
            defer count.finalize();
            try count.stepRow();
            if (count.columnInt(0) <= 1) return error.LastEnabledAdmin;
        }
        var update = try self.store.database.prepare(
            self.allocator,
            "UPDATE admins SET enabled=?2 WHERE id=?1;",
        );
        defer update.finalize();
        try update.bindInt(1, admin_id);
        try update.bindInt(2, if (state == .enabled) 1 else 0);
        try update.stepDone();
        const generation = try bumpGeneration(self, principal.admin_id, now);
        try appendAudit(
            self,
            principal,
            request_id,
            if (state == .enabled) "admin.enable" else "admin.disable",
            "admin",
            admin_id,
            now,
        );
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"admin\":{{\"id\":{d},\"state\":\"{s}\"}}}}",
            .{ generation, admin_id, @tagName(state) },
        );
        errdefer allocatorFreeAndWipe(self.allocator, response_json);
        try recordIdempotency(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            200,
            response_json,
            now,
        );
        try transaction.commit();
        return .{
            .allocator = self.allocator,
            .status = 200,
            .json = response_json,
            .replayed = false,
        };
    }

    pub fn issueAdminToken(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        admin_name: []const u8,
        label: ?[]const u8,
        expires_in_seconds: ?u64,
        now: i64,
    ) !MutationResponse {
        try validateDisplayName(admin_name);
        if (label) |value| try validateDisplayName(value);
        const expires_at = try expirationFromDuration(now, expires_in_seconds);
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        const admin_id = try findNamedId(
            self,
            "SELECT id FROM admins WHERE name=?1 AND enabled=1;",
            admin_name,
        );
        var count = try self.store.database.prepare(
            self.allocator,
            "SELECT count(*) FROM admin_tokens WHERE admin_id=?1 " ++
                "AND revoked_at IS NULL " ++
                "AND (expires_at IS NULL OR expires_at>?2);",
        );
        defer count.finalize();
        try count.bindInt(1, admin_id);
        try count.bindInt(2, now);
        try count.stepRow();
        if (count.columnInt(0) >= 8) return error.LiveAdminTokenLimitReached;
        var generated = try policy.generatePasskey(self.io);
        defer {
            @memset(&generated.token, 0);
            @memset(&generated.digest, 0);
        }
        const token_digest = try policy.decodeHex(32, &generated.digest);
        var insert = try self.store.database.prepare(
            self.allocator,
            "INSERT INTO admin_tokens(" ++
                "admin_id,digest,created_at,expires_at,label" ++
                ") VALUES(?1,?2,?3,?4,?5);",
        );
        defer insert.finalize();
        try insert.bindInt(1, admin_id);
        try insert.bindBlob(2, &token_digest);
        try insert.bindInt(3, now);
        if (expires_at) |value|
            try insert.bindInt(4, value)
        else
            try insert.bindNull(4);
        if (label) |value|
            try insert.bindText(5, value)
        else
            try insert.bindNull(5);
        try insert.stepDone();
        const token_id = self.store.database.lastInsertRowId();
        const generation = try bumpGeneration(self, principal.admin_id, now);
        try appendAudit(
            self,
            principal,
            request_id,
            "admin.token.issue",
            "admin_token",
            token_id,
            now,
        );
        const stored_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"token\":{{\"id\":{d},\"admin_id\":{d}}},\"secret_replay\":false}}",
            .{ generation, token_id, admin_id },
        );
        defer allocatorFreeAndWipe(self.allocator, stored_json);
        try recordIdempotency(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            201,
            stored_json,
            now,
        );
        try transaction.commit();
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"token\":{{\"id\":{d},\"admin_id\":{d},\"value\":\"{s}\"}},\"secret_replay\":false}}",
            .{ generation, token_id, admin_id, &generated.token },
        );
        return .{
            .allocator = self.allocator,
            .status = 201,
            .json = response_json,
            .replayed = false,
        };
    }

    pub fn revokeAdminToken(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        token_id: u64,
        now: i64,
    ) !MutationResponse {
        if (token_id > std.math.maxInt(i64)) return error.InvalidAdminTokenId;
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        var existing = try self.store.database.prepare(
            self.allocator,
            "SELECT id FROM admin_tokens WHERE id=?1 AND revoked_at IS NULL " ++
                "AND (expires_at IS NULL OR expires_at>?2);",
        );
        defer existing.finalize();
        try existing.bindInt(1, @intCast(token_id));
        try existing.bindInt(2, now);
        if (try existing.step() != .row) return error.AdminTokenNotFound;
        var remaining = try self.store.database.prepare(
            self.allocator,
            "SELECT count(*) FROM admin_tokens t " ++
                "JOIN admins a ON a.id=t.admin_id " ++
                "WHERE a.enabled=1 AND t.id<>?1 AND t.revoked_at IS NULL " ++
                "AND (t.expires_at IS NULL OR t.expires_at>?2);",
        );
        defer remaining.finalize();
        try remaining.bindInt(1, @intCast(token_id));
        try remaining.bindInt(2, now);
        try remaining.stepRow();
        if (remaining.columnInt(0) == 0) return error.LastLiveAdminToken;
        var update = try self.store.database.prepare(
            self.allocator,
            "UPDATE admin_tokens SET revoked_at=?2 WHERE id=?1;",
        );
        defer update.finalize();
        try update.bindInt(1, @intCast(token_id));
        try update.bindInt(2, now);
        try update.stepDone();
        const generation = try bumpGeneration(self, principal.admin_id, now);
        try appendAudit(
            self,
            principal,
            request_id,
            "admin.token.revoke",
            "admin_token",
            @intCast(token_id),
            now,
        );
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"token\":{{\"id\":{d},\"revoked_at\":{d}}}}}",
            .{ generation, token_id, now },
        );
        errdefer allocatorFreeAndWipe(self.allocator, response_json);
        try recordIdempotency(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            200,
            response_json,
            now,
        );
        try transaction.commit();
        return .{
            .allocator = self.allocator,
            .status = 200,
            .json = response_json,
            .replayed = false,
        };
    }

    pub fn rotateAdminToken(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        old_token_id: u64,
        now: i64,
    ) !MutationResponse {
        if (old_token_id > std.math.maxInt(i64))
            return error.InvalidAdminTokenId;
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        var old = try self.store.database.prepare(
            self.allocator,
            "SELECT t.admin_id FROM admin_tokens t " ++
                "JOIN admins a ON a.id=t.admin_id " ++
                "WHERE t.id=?1 AND a.enabled=1 AND t.revoked_at IS NULL " ++
                "AND (t.expires_at IS NULL OR t.expires_at>?2);",
        );
        defer old.finalize();
        try old.bindInt(1, @intCast(old_token_id));
        try old.bindInt(2, now);
        if (try old.step() != .row) return error.AdminTokenNotFound;
        const admin_id = old.columnInt(0);
        var generated = try policy.generatePasskey(self.io);
        defer {
            @memset(&generated.token, 0);
            @memset(&generated.digest, 0);
        }
        const token_digest = try policy.decodeHex(32, &generated.digest);
        const label = try std.fmt.allocPrint(
            self.allocator,
            "rotation-of-{d}",
            .{old_token_id},
        );
        defer self.allocator.free(label);
        var insert = try self.store.database.prepare(
            self.allocator,
            "INSERT INTO admin_tokens(" ++
                "admin_id,digest,created_at,label" ++
                ") VALUES(?1,?2,?3,?4);",
        );
        defer insert.finalize();
        try insert.bindInt(1, admin_id);
        try insert.bindBlob(2, &token_digest);
        try insert.bindInt(3, now);
        try insert.bindText(4, label);
        try insert.stepDone();
        const new_token_id = self.store.database.lastInsertRowId();
        var revoke = try self.store.database.prepare(
            self.allocator,
            "UPDATE admin_tokens SET revoked_at=?2 WHERE id=?1;",
        );
        defer revoke.finalize();
        try revoke.bindInt(1, @intCast(old_token_id));
        try revoke.bindInt(2, now);
        try revoke.stepDone();
        const generation = try bumpGeneration(self, principal.admin_id, now);
        try appendAudit(
            self,
            principal,
            request_id,
            "admin.token.rotate",
            "admin_token",
            new_token_id,
            now,
        );
        const stored_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"token\":{{\"id\":{d},\"admin_id\":{d},\"rotation_parent_id\":{d}}},\"secret_replay\":false}}",
            .{ generation, new_token_id, admin_id, old_token_id },
        );
        defer allocatorFreeAndWipe(self.allocator, stored_json);
        try recordIdempotency(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            201,
            stored_json,
            now,
        );
        try transaction.commit();
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"token\":{{\"id\":{d},\"admin_id\":{d},\"rotation_parent_id\":{d},\"value\":\"{s}\"}},\"secret_replay\":false}}",
            .{
                generation,
                new_token_id,
                admin_id,
                old_token_id,
                &generated.token,
            },
        );
        return .{
            .allocator = self.allocator,
            .status = 201,
            .json = response_json,
            .replayed = false,
        };
    }

    pub fn addUser(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        name: []const u8,
        issue_http_passkey: bool,
        now: i64,
    ) !MutationResponse {
        try validateDisplayName(name);
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);

        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }

        var insert_user = try self.store.database.prepare(
            self.allocator,
            "INSERT INTO users(name, created_at) VALUES(?1, ?2);",
        );
        defer insert_user.finalize();
        try insert_user.bindText(1, name);
        try insert_user.bindInt(2, now);
        try insert_user.stepDone();
        const user_id = self.store.database.lastInsertRowId();

        var generated: ?policy.GeneratedPasskey = null;
        defer if (generated) |*credential| {
            @memset(&credential.token, 0);
            @memset(&credential.digest, 0);
        };
        if (issue_http_passkey) {
            generated = try policy.generatePasskey(self.io);
            const credential_digest = try policy.decodeHex(
                32,
                &generated.?.digest,
            );
            var insert_credential = try self.store.database.prepare(
                self.allocator,
                "INSERT INTO tracker_credentials(" ++
                    "user_id,scope,digest,created_at,not_before,label" ++
                    ") VALUES(?1,'http_tracker',?2,?3,?3,'initial');",
            );
            defer insert_credential.finalize();
            try insert_credential.bindInt(1, user_id);
            try insert_credential.bindBlob(2, &credential_digest);
            try insert_credential.bindInt(3, now);
            try insert_credential.stepDone();
        }
        const generation = try bumpGeneration(self, principal.admin_id, now);
        try appendAudit(
            self,
            principal,
            request_id,
            "user.add",
            "user",
            user_id,
            now,
        );
        const stored_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"user\":{{\"id\":{d}}},\"secret_replay\":false}}",
            .{ generation, user_id },
        );
        defer allocatorFreeAndWipe(self.allocator, stored_json);
        try recordIdempotency(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            201,
            stored_json,
            now,
        );
        try transaction.commit();

        const response_json = if (generated) |credential|
            try std.fmt.allocPrint(
                self.allocator,
                "{{\"ok\":true,\"generation\":{d},\"user\":{{\"id\":{d}}},\"http_passkey\":\"{s}\",\"secret_replay\":false}}",
                .{ generation, user_id, &credential.token },
            )
        else
            try self.allocator.dupe(u8, stored_json);
        return .{
            .allocator = self.allocator,
            .status = 201,
            .json = response_json,
            .replayed = false,
        };
    }

    pub fn issuePasskey(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        user_name: []const u8,
        channel: CredentialChannel,
        now: i64,
    ) !MutationResponse {
        try validateDisplayName(user_name);
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        var user_query = try self.store.database.prepare(
            self.allocator,
            "SELECT id FROM users WHERE name=?1 AND state='enabled';",
        );
        defer user_query.finalize();
        try user_query.bindText(1, user_name);
        if (try user_query.step() != .row) return error.UserNotFoundOrDisabled;
        const user_id = user_query.columnInt(0);

        var count_query = try self.store.database.prepare(
            self.allocator,
            "SELECT count(*) FROM tracker_credentials " ++
                "WHERE user_id=?1 AND scope=?2 AND revoked_at IS NULL " ++
                "AND not_before<=?3 AND (expires_at IS NULL OR expires_at>?3);",
        );
        defer count_query.finalize();
        try count_query.bindInt(1, user_id);
        try count_query.bindText(2, channel.scope());
        try count_query.bindInt(3, now);
        try count_query.stepRow();
        if (count_query.columnInt(0) >= 2)
            return error.LiveCredentialLimitReached;

        var generated = try policy.generatePasskey(self.io);
        defer {
            @memset(&generated.token, 0);
            @memset(&generated.digest, 0);
        }
        const credential_digest = try policy.decodeHex(32, &generated.digest);
        var insert = try self.store.database.prepare(
            self.allocator,
            "INSERT INTO tracker_credentials(" ++
                "user_id,scope,digest,created_at,not_before,label" ++
                ") VALUES(?1,?2,?3,?4,?4,'issued');",
        );
        defer insert.finalize();
        try insert.bindInt(1, user_id);
        try insert.bindText(2, channel.scope());
        try insert.bindBlob(3, &credential_digest);
        try insert.bindInt(4, now);
        try insert.stepDone();
        const credential_id = self.store.database.lastInsertRowId();
        const generation = try bumpGeneration(self, principal.admin_id, now);
        try appendAudit(
            self,
            principal,
            request_id,
            "credential.issue",
            "credential",
            credential_id,
            now,
        );
        const stored_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"credential\":{{\"id\":{d},\"user_id\":{d},\"channel\":\"{s}\"}},\"secret_replay\":false}}",
            .{ generation, credential_id, user_id, @tagName(channel) },
        );
        defer allocatorFreeAndWipe(self.allocator, stored_json);
        try recordIdempotency(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            201,
            stored_json,
            now,
        );
        try transaction.commit();
        return .{
            .allocator = self.allocator,
            .status = 201,
            .json = try std.fmt.allocPrint(
                self.allocator,
                "{{\"ok\":true,\"generation\":{d},\"credential\":{{\"id\":{d},\"user_id\":{d},\"channel\":\"{s}\"}},\"passkey\":\"{s}\",\"secret_replay\":false}}",
                .{
                    generation,
                    credential_id,
                    user_id,
                    @tagName(channel),
                    &generated.token,
                },
            ),
            .replayed = false,
        };
    }

    pub fn listPasskeys(self: *Service, output: []u8) ![]const u8 {
        return self.listPasskeysPage(.{}, output);
    }

    fn listPasskeysPage(self: *Service, page: paging.Page, output: []u8) ![]const u8 {
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var query = try self.store.database.prepare(
            self.allocator,
            "SELECT c.id,u.id,u.name,c.scope,c.created_at,c.not_before," ++
                "c.expires_at,c.revoked_at,c.label " ++
                "FROM tracker_credentials c JOIN users u ON u.id=c.user_id " ++
                "WHERE c.id>?1 ORDER BY c.id LIMIT ?2;",
        );
        defer query.finalize();
        var rows = try PageRows.init(&query, page, .ascending);
        var writer = std.Io.Writer.fixed(output);
        try writer.writeAll("{\"ok\":true,\"credentials\":[");
        var first = true;
        while (try rows.next(&query, &writer, false)) {
            if (!first) try writer.writeByte(',');
            first = false;
            try writer.print(
                "{{\"id\":{d},\"user\":{{\"id\":{d},\"name\":",
                .{ query.columnInt(0), query.columnInt(1) },
            );
            try std.json.Stringify.value(
                try query.columnText(2),
                .{},
                &writer,
            );
            try writer.print(
                "}},\"scope\":\"{s}\",\"created_at\":{d}," ++
                    "\"not_before\":{d},\"expires_at\":",
                .{
                    try query.columnText(3),
                    query.columnInt(4),
                    query.columnInt(5),
                },
            );
            if (query.columnIsNull(6))
                try writer.writeAll("null")
            else
                try writer.print("{d}", .{query.columnInt(6)});
            try writer.writeAll(",\"revoked_at\":");
            if (query.columnIsNull(7))
                try writer.writeAll("null")
            else
                try writer.print("{d}", .{query.columnInt(7)});
            try writer.writeAll(",\"label\":");
            if (query.columnIsNull(8))
                try writer.writeAll("null")
            else
                try std.json.Stringify.value(
                    try query.columnText(8),
                    .{},
                    &writer,
                );
            try writer.writeByte('}');
        }
        try rows.finish(&writer);
        return writer.buffered();
    }

    pub fn rotatePasskey(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        user_name: []const u8,
        channel: CredentialChannel,
        grace_seconds: u64,
        now: i64,
    ) !MutationResponse {
        try validateDisplayName(user_name);
        if (grace_seconds > std.math.maxInt(i64))
            return error.InvalidCredentialGrace;
        const grace_deadline = std.math.add(
            i64,
            now,
            @intCast(grace_seconds),
        ) catch return error.TimestampOverflow;
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        var user_query = try self.store.database.prepare(
            self.allocator,
            "SELECT id FROM users WHERE name=?1 AND state='enabled';",
        );
        defer user_query.finalize();
        try user_query.bindText(1, user_name);
        if (try user_query.step() != .row)
            return error.UserNotFoundOrDisabled;
        const user_id = user_query.columnInt(0);
        var current_ids: [2]i64 = undefined;
        var current_count: usize = 0;
        var current = try self.store.database.prepare(
            self.allocator,
            "SELECT id FROM tracker_credentials " ++
                "WHERE user_id=?1 AND scope=?2 AND revoked_at IS NULL " ++
                "AND not_before<=?3 AND (expires_at IS NULL OR expires_at>?3) " ++
                "ORDER BY created_at DESC,id DESC LIMIT 2;",
        );
        defer current.finalize();
        try current.bindInt(1, user_id);
        try current.bindText(2, channel.scope());
        try current.bindInt(3, now);
        while (try current.step() == .row) {
            current_ids[current_count] = current.columnInt(0);
            current_count += 1;
        }
        if (current_count == 2) {
            var revoke_oldest = try self.store.database.prepare(
                self.allocator,
                "UPDATE tracker_credentials SET revoked_at=?2 WHERE id=?1;",
            );
            defer revoke_oldest.finalize();
            try revoke_oldest.bindInt(1, current_ids[1]);
            try revoke_oldest.bindInt(2, now);
            try revoke_oldest.stepDone();
        }
        if (current_count != 0) {
            var expire_current = try self.store.database.prepare(
                self.allocator,
                "UPDATE tracker_credentials SET expires_at=" ++
                    "CASE WHEN expires_at IS NULL OR expires_at>?2 " ++
                    "THEN ?2 ELSE expires_at END WHERE id=?1;",
            );
            defer expire_current.finalize();
            try expire_current.bindInt(1, current_ids[0]);
            try expire_current.bindInt(2, grace_deadline);
            try expire_current.stepDone();
        }
        var generated = try policy.generatePasskey(self.io);
        defer {
            @memset(&generated.token, 0);
            @memset(&generated.digest, 0);
        }
        const digest = try policy.decodeHex(32, &generated.digest);
        var insert = try self.store.database.prepare(
            self.allocator,
            "INSERT INTO tracker_credentials(" ++
                "user_id,scope,digest,created_at,not_before," ++
                "rotation_parent_id,label" ++
                ") VALUES(?1,?2,?3,?4,?4,?5,'rotated');",
        );
        defer insert.finalize();
        try insert.bindInt(1, user_id);
        try insert.bindText(2, channel.scope());
        try insert.bindBlob(3, &digest);
        try insert.bindInt(4, now);
        if (current_count == 0)
            try insert.bindNull(5)
        else
            try insert.bindInt(5, current_ids[0]);
        try insert.stepDone();
        const credential_id = self.store.database.lastInsertRowId();
        const generation = try bumpGeneration(self, principal.admin_id, now);
        try appendAudit(
            self,
            principal,
            request_id,
            "credential.rotate",
            "credential",
            credential_id,
            now,
        );
        const stored_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"credential\":{{\"id\":{d},\"user_id\":{d},\"channel\":\"{s}\"}},\"grace_deadline\":{d},\"secret_replay\":false}}",
            .{
                generation,
                credential_id,
                user_id,
                @tagName(channel),
                grace_deadline,
            },
        );
        defer allocatorFreeAndWipe(self.allocator, stored_json);
        try recordIdempotency(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            201,
            stored_json,
            now,
        );
        try transaction.commit();
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"credential\":{{\"id\":{d},\"user_id\":{d},\"channel\":\"{s}\"}},\"passkey\":\"{s}\",\"grace_deadline\":{d},\"secret_replay\":false}}",
            .{
                generation,
                credential_id,
                user_id,
                @tagName(channel),
                &generated.token,
                grace_deadline,
            },
        );
        return .{
            .allocator = self.allocator,
            .status = 201,
            .json = response_json,
            .replayed = false,
        };
    }

    pub fn revokePasskey(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        credential_id: u64,
        now: i64,
    ) !MutationResponse {
        if (credential_id > std.math.maxInt(i64))
            return error.InvalidCredentialId;
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        var existing = try self.store.database.prepare(
            self.allocator,
            "SELECT id FROM tracker_credentials " ++
                "WHERE id=?1 AND revoked_at IS NULL;",
        );
        defer existing.finalize();
        try existing.bindInt(1, @intCast(credential_id));
        if (try existing.step() != .row) return error.CredentialNotFound;
        var update = try self.store.database.prepare(
            self.allocator,
            "UPDATE tracker_credentials SET revoked_at=?2 WHERE id=?1;",
        );
        defer update.finalize();
        try update.bindInt(1, @intCast(credential_id));
        try update.bindInt(2, now);
        try update.stepDone();
        const generation = try bumpGeneration(self, principal.admin_id, now);
        try appendAudit(
            self,
            principal,
            request_id,
            "credential.revoke",
            "credential",
            @intCast(credential_id),
            now,
        );
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"credential\":{{\"id\":{d},\"revoked_at\":{d}}}}}",
            .{ generation, credential_id, now },
        );
        errdefer allocatorFreeAndWipe(self.allocator, response_json);
        try recordIdempotency(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            200,
            response_json,
            now,
        );
        try transaction.commit();
        return .{
            .allocator = self.allocator,
            .status = 200,
            .json = response_json,
            .replayed = false,
        };
    }

    pub fn expirePasskey(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        credential_id: u64,
        expires_in_seconds: u64,
        now: i64,
    ) !MutationResponse {
        if (credential_id > std.math.maxInt(i64))
            return error.InvalidCredentialId;
        const expires_at = (try expirationFromDuration(
            now,
            expires_in_seconds,
        )).?;
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        var existing = try self.store.database.prepare(
            self.allocator,
            "SELECT id FROM tracker_credentials " ++
                "WHERE id=?1 AND revoked_at IS NULL " ++
                "AND (expires_at IS NULL OR expires_at>?2);",
        );
        defer existing.finalize();
        try existing.bindInt(1, @intCast(credential_id));
        try existing.bindInt(2, now);
        if (try existing.step() != .row) return error.CredentialNotFound;
        var update = try self.store.database.prepare(
            self.allocator,
            "UPDATE tracker_credentials SET expires_at=?2 WHERE id=?1;",
        );
        defer update.finalize();
        try update.bindInt(1, @intCast(credential_id));
        try update.bindInt(2, expires_at);
        try update.stepDone();
        const generation = try bumpGeneration(self, principal.admin_id, now);
        try appendAudit(
            self,
            principal,
            request_id,
            "credential.expire",
            "credential",
            @intCast(credential_id),
            now,
        );
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"credential\":{{\"id\":{d},\"expires_at\":{d}}}}}",
            .{ generation, credential_id, expires_at },
        );
        errdefer allocatorFreeAndWipe(self.allocator, response_json);
        try recordIdempotency(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            200,
            response_json,
            now,
        );
        try transaction.commit();
        return .{
            .allocator = self.allocator,
            .status = 200,
            .json = response_json,
            .replayed = false,
        };
    }

    pub fn listUsers(self: *Service, output: []u8) ![]const u8 {
        return self.listUsersPage(.{}, output);
    }

    fn listUsersPage(self: *Service, page: paging.Page, output: []u8) ![]const u8 {
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var query = try self.store.database.prepare(
            self.allocator,
            "SELECT id,name,state,created_at FROM users " ++
                "WHERE id>?1 ORDER BY id LIMIT ?2;",
        );
        defer query.finalize();
        var rows = try PageRows.init(&query, page, .ascending);
        var writer = std.Io.Writer.fixed(output);
        try writer.writeAll("{\"ok\":true,\"users\":[");
        var first = true;
        while (try rows.next(&query, &writer, false)) {
            if (!first) try writer.writeByte(',');
            first = false;
            try writer.print(
                "{{\"id\":{d},\"name\":",
                .{query.columnInt(0)},
            );
            try std.json.Stringify.value(
                try query.columnText(1),
                .{},
                &writer,
            );
            try writer.print(
                ",\"state\":\"{s}\",\"created_at\":{d}}}",
                .{ try query.columnText(2), query.columnInt(3) },
            );
        }
        try rows.finish(&writer);
        return writer.buffered();
    }

    pub fn showUserAccounting(
        self: *Service,
        identifier: []const u8,
        output: []u8,
    ) ![]const u8 {
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        const user_id = try resolveUserIdentifier(self, identifier);
        var query = try self.store.database.prepare(
            self.allocator,
            "SELECT u.id,u.name,u.state," ++
                "x.raw_uploaded,x.raw_downloaded,x.credited_uploaded," ++
                "x.charged_downloaded,x.seed_seconds,x.snatches," ++
                "x.bonus_micropoints,x.updated_at," ++
                "(SELECT count(*) FROM accounting_sessions s " ++
                " WHERE s.user_id=u.id AND s.state IN ('leecher','seeder')) " ++
                "FROM users u JOIN user_totals x ON x.user_id=u.id " ++
                "WHERE u.id=?1;",
        );
        defer query.finalize();
        try query.bindInt(1, user_id);
        if (try query.step() != .row) return error.NamedObjectNotFound;
        var writer = std.Io.Writer.fixed(output);
        try writer.print(
            "{{\"ok\":true,\"user\":{{\"id\":{d},\"name\":{f}," ++
                "\"state\":\"{s}\"}},\"totals\":{{" ++
                "\"raw_uploaded\":{d},\"raw_downloaded\":{d}," ++
                "\"credited_uploaded\":{d},\"charged_downloaded\":{d}," ++
                "\"seed_seconds\":{d},\"snatches\":{d}," ++
                "\"bonus_micropoints\":{d},\"updated_at\":{d}," ++
                "\"active_sessions\":{d},",
            .{
                query.columnInt(0),
                std.json.fmt(try query.columnText(1), .{}),
                try query.columnText(2),
                query.columnInt(3),
                query.columnInt(4),
                query.columnInt(5),
                query.columnInt(6),
                query.columnInt(7),
                query.columnInt(8),
                query.columnInt(9),
                query.columnInt(10),
                query.columnInt(11),
            },
        );
        try writeRatio(
            &writer,
            query.columnInt(5),
            query.columnInt(6),
        );
        try writer.writeAll("}}");
        return writer.buffered();
    }

    pub fn adjustUserAccounting(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        user_identifier: []const u8,
        torrent_identifier: ?[]const u8,
        upload_credit_delta: i64,
        download_charge_delta: i64,
        reason: []const u8,
        now: i64,
    ) !MutationResponse {
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        try validateAdjustment(
            upload_credit_delta,
            download_charge_delta,
            reason,
        );
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        const user_id = try resolveUserIdentifier(self, user_identifier);
        const torrent_id = if (torrent_identifier) |identifier|
            try resolveTorrentIdentifier(self, identifier)
        else
            null;

        // SQLite evaluates the CHECK constraints as part of the same
        // transaction. A deduction that would make either aggregate negative
        // therefore rolls the immutable adjustment record back as well.
        var global = try self.store.database.prepare(
            self.allocator,
            "UPDATE user_totals SET " ++
                "credited_uploaded=credited_uploaded+?2," ++
                "charged_downloaded=charged_downloaded+?3," ++
                "updated_at=?4 WHERE user_id=?1;",
        );
        defer global.finalize();
        try global.bindInt(1, user_id);
        try global.bindInt(2, upload_credit_delta);
        try global.bindInt(3, download_charge_delta);
        try global.bindInt(4, now);
        try global.stepDone();
        if (self.store.database.changes() != 1)
            return error.NamedObjectNotFound;

        if (torrent_id) |id| {
            var ensure_per_torrent = try self.store.database.prepare(
                self.allocator,
                "INSERT INTO user_torrent_totals(" ++
                    "user_id,torrent_id,last_activity_at" ++
                    ") VALUES(?1,?2,?3) " ++
                    "ON CONFLICT(user_id,torrent_id) DO NOTHING;",
            );
            defer ensure_per_torrent.finalize();
            try ensure_per_torrent.bindInt(1, user_id);
            try ensure_per_torrent.bindInt(2, id);
            try ensure_per_torrent.bindInt(3, now);
            try ensure_per_torrent.stepDone();

            var per_torrent = try self.store.database.prepare(
                self.allocator,
                "UPDATE user_torrent_totals SET " ++
                    "credited_uploaded=credited_uploaded+?3," ++
                    "charged_downloaded=charged_downloaded+?4," ++
                    "last_activity_at=max(last_activity_at,?5) " ++
                    "WHERE user_id=?1 AND torrent_id=?2;",
            );
            defer per_torrent.finalize();
            try per_torrent.bindInt(1, user_id);
            try per_torrent.bindInt(2, id);
            try per_torrent.bindInt(3, upload_credit_delta);
            try per_torrent.bindInt(4, download_charge_delta);
            try per_torrent.bindInt(5, now);
            try per_torrent.stepDone();
        }

        var insert = try self.store.database.prepare(
            self.allocator,
            "INSERT INTO manual_adjustments(" ++
                "user_id,torrent_id,upload_credit_delta," ++
                "download_charge_delta,admin_id,reason,created_at" ++
                ") VALUES(?1,?2,?3,?4,?5,?6,?7);",
        );
        defer insert.finalize();
        try insert.bindInt(1, user_id);
        if (torrent_id) |id|
            try insert.bindInt(2, id)
        else
            try insert.bindNull(2);
        try insert.bindInt(3, upload_credit_delta);
        try insert.bindInt(4, download_charge_delta);
        try insert.bindInt(5, principal.admin_id);
        try insert.bindText(6, reason);
        try insert.bindInt(7, now);
        try insert.stepDone();
        const adjustment_id = self.store.database.lastInsertRowId();

        const generation = try bumpGeneration(self, principal.admin_id, now);
        try appendAudit(
            self,
            principal,
            request_id,
            "accounting.adjust",
            "manual_adjustment",
            adjustment_id,
            now,
        );
        var response_writer: std.Io.Writer.Allocating = .init(self.allocator);
        errdefer response_writer.deinit();
        try response_writer.writer.print(
            "{{\"ok\":true,\"generation\":{d}," ++
                "\"adjustment\":{{\"id\":{d},\"user_id\":{d}," ++
                "\"torrent_id\":",
            .{ generation, adjustment_id, user_id },
        );
        if (torrent_id) |id|
            try response_writer.writer.print("{d}", .{id})
        else
            try response_writer.writer.writeAll("null");
        try response_writer.writer.print(
            ",\"upload_credit_delta\":{d}," ++
                "\"download_charge_delta\":{d}}}}}",
            .{ upload_credit_delta, download_charge_delta },
        );
        const final_response = try response_writer.toOwnedSlice();
        errdefer allocatorFreeAndWipe(self.allocator, final_response);
        try recordIdempotency(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            200,
            final_response,
            now,
        );
        try transaction.commit();
        return .{
            .allocator = self.allocator,
            .status = 200,
            .json = final_response,
            .replayed = false,
        };
    }

    pub fn showRatioPolicy(
        self: *Service,
        user_identifier: ?[]const u8,
        output: []u8,
    ) ![]const u8 {
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        const user_id = if (user_identifier) |identifier|
            try resolveUserIdentifier(self, identifier)
        else
            null;
        var query = if (user_id) |id| blk: {
            var statement = try self.store.database.prepare(
                self.allocator,
                "SELECT COALESCE(p.id,d.id),COALESCE(p.name,d.name)," ++
                    "COALESCE(p.minimum_ratio_bp,d.minimum_ratio_bp)," ++
                    "COALESCE(p.grace_download_bytes,d.grace_download_bytes)," ++
                    "COALESCE(p.grace_seconds,d.grace_seconds)," ++
                    "COALESCE(p.maximum_hit_and_runs,d.maximum_hit_and_runs)," ++
                    "COALESCE(p.restriction_seconds,d.restriction_seconds)," ++
                    "COALESCE(p.seed_only_recovery,d.seed_only_recovery)," ++
                    "CASE WHEN p.id IS NULL THEN 'default' ELSE 'user' END " ++
                    "FROM ratio_policies d LEFT JOIN user_limit_overrides o " ++
                    "ON o.user_id=?1 LEFT JOIN ratio_policies p " ++
                    "ON p.id=o.ratio_policy_id AND p.enabled=1 " ++
                    "WHERE d.name='default' AND d.enabled=1;",
            );
            try statement.bindInt(1, id);
            break :blk statement;
        } else try self.store.database.prepare(
            self.allocator,
            "SELECT id,name,minimum_ratio_bp,grace_download_bytes," ++
                "grace_seconds,maximum_hit_and_runs,restriction_seconds," ++
                "seed_only_recovery,'default' FROM ratio_policies " ++
                "WHERE name='default' AND enabled=1;",
        );
        defer query.finalize();
        if (try query.step() != .row) return error.RatioPolicyNotFound;
        var writer = std.Io.Writer.fixed(output);
        try writer.print(
            "{{\"ok\":true,\"policy\":{{\"id\":{d},\"name\":{f}," ++
                "\"scope\":\"{s}\",\"user_id\":",
            .{
                query.columnInt(0),
                std.json.fmt(try query.columnText(1), .{}),
                try query.columnText(8),
            },
        );
        if (user_id) |id|
            try writer.print("{d}", .{id})
        else
            try writer.writeAll("null");
        try writer.print(
            ",\"minimum_ratio_bp\":{d},\"download_grace_bytes\":{d}," ++
                "\"account_age_grace_seconds\":{d}," ++
                "\"maximum_hit_and_runs\":{d},\"restriction_seconds\":",
            .{
                query.columnInt(2),
                query.columnInt(3),
                query.columnInt(4),
                query.columnInt(5),
            },
        );
        if (query.columnIsNull(6))
            try writer.writeAll("null")
        else
            try writer.print("{d}", .{query.columnInt(6)});
        try writer.print(
            ",\"seed_only_recovery\":{s}}}}}",
            .{if (query.columnInt(7) != 0) "true" else "false"},
        );
        return writer.buffered();
    }

    pub fn showPrincipalLimits(
        self: *Service,
        user_identifier: ?[]const u8,
        output: []u8,
    ) ![]const u8 {
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        const user_id = if (user_identifier) |identifier|
            try resolveUserIdentifier(self, identifier)
        else
            null;
        var query = if (user_id) |id| blk: {
            var statement = try self.store.database.prepare(
                self.allocator,
                "SELECT COALESCE(o.max_sessions,d.max_sessions)," ++
                    "COALESCE(o.max_leech_torrents,d.max_leech_torrents)," ++
                    "COALESCE(o.max_seed_torrents,d.max_seed_torrents)," ++
                    "COALESCE(o.max_sessions_per_torrent," ++
                    "d.max_sessions_per_torrent)," ++
                    "COALESCE(o.max_source_prefixes," ++
                    "d.max_source_prefixes)," ++
                    "COALESCE(o.requests_per_second," ++
                    "d.requests_per_second)," ++
                    "COALESCE(o.request_burst,d.request_burst)," ++
                    "COALESCE(o.minimum_announce_interval_seconds," ++
                    "d.minimum_announce_interval_seconds)," ++
                    "CASE WHEN o.max_sessions IS NULL AND " ++
                    "o.max_leech_torrents IS NULL AND " ++
                    "o.max_seed_torrents IS NULL AND " ++
                    "o.max_sessions_per_torrent IS NULL AND " ++
                    "o.max_source_prefixes IS NULL AND " ++
                    "o.requests_per_second IS NULL AND " ++
                    "o.request_burst IS NULL AND " ++
                    "o.minimum_announce_interval_seconds IS NULL " ++
                    "THEN 'default' ELSE 'user' END " ++
                    "FROM limit_policies d LEFT JOIN " ++
                    "user_limit_overrides o ON o.user_id=?1 " ++
                    "WHERE d.id=1;",
            );
            try statement.bindInt(1, id);
            break :blk statement;
        } else try self.store.database.prepare(
            self.allocator,
            "SELECT max_sessions,max_leech_torrents,max_seed_torrents," ++
                "max_sessions_per_torrent,max_source_prefixes," ++
                "requests_per_second,request_burst," ++
                "minimum_announce_interval_seconds,'default' " ++
                "FROM limit_policies WHERE id=1;",
        );
        defer query.finalize();
        if (try query.step() != .row) return error.LimitPolicyNotFound;
        var writer = std.Io.Writer.fixed(output);
        try writer.print(
            "{{\"ok\":true,\"limits\":{{\"scope\":\"{s}\"," ++
                "\"user_id\":",
            .{try query.columnText(8)},
        );
        if (user_id) |id|
            try writer.print("{d}", .{id})
        else
            try writer.writeAll("null");
        try writer.print(
            ",\"max_sessions\":{d},\"max_leech_torrents\":{d}," ++
                "\"max_seed_torrents\":{d}," ++
                "\"max_sessions_per_torrent\":{d}," ++
                "\"max_source_prefixes\":{d}," ++
                "\"requests_per_second\":{d},\"request_burst\":{d}," ++
                "\"minimum_announce_interval_seconds\":{d}}}}}",
            .{
                query.columnInt(0),
                query.columnInt(1),
                query.columnInt(2),
                query.columnInt(3),
                query.columnInt(4),
                query.columnInt(5),
                query.columnInt(6),
                query.columnInt(7),
            },
        );
        return writer.buffered();
    }

    pub fn showAnomalyPolicy(
        self: *Service,
        output: []u8,
    ) ![]const u8 {
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var query = try self.store.database.prepare(
            self.allocator,
            "SELECT maximum_upload_bytes_per_second," ++
                "maximum_download_bytes_per_second,large_baseline_bytes," ++
                "identity_window_seconds,maximum_keys_per_peer," ++
                "maximum_sources_per_credential,retention_seconds," ++
                "generation,updated_at FROM anomaly_policies WHERE id=1;",
        );
        defer query.finalize();
        if (try query.step() != .row) return error.AnomalyPolicyNotFound;
        return std.fmt.bufPrint(
            output,
            "{{\"ok\":true,\"policy\":{{" ++
                "\"maximum_upload_bytes_per_second\":{d}," ++
                "\"maximum_download_bytes_per_second\":{d}," ++
                "\"large_baseline_bytes\":{d}," ++
                "\"identity_window_seconds\":{d}," ++
                "\"maximum_keys_per_peer\":{d}," ++
                "\"maximum_sources_per_credential\":{d}," ++
                "\"retention_seconds\":{d},\"generation\":{d}," ++
                "\"updated_at\":{d}}}}}",
            .{
                query.columnInt(0),
                query.columnInt(1),
                query.columnInt(2),
                query.columnInt(3),
                query.columnInt(4),
                query.columnInt(5),
                query.columnInt(6),
                query.columnInt(7),
                query.columnInt(8),
            },
        );
    }

    pub fn showHeuristicPolicy(
        self: *Service,
        output: []u8,
    ) ![]const u8 {
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        const policy_value = try loadHeuristicPolicy(self);
        var metadata = try self.store.database.prepare(
            self.allocator,
            "SELECT generation,updated_at FROM anomaly_response_policies " ++
                "WHERE id=1;",
        );
        defer metadata.finalize();
        try metadata.stepRow();
        var writer = std.Io.Writer.fixed(output);
        try writer.print(
            "{{\"ok\":true,\"policy\":{{\"enabled\":{s}," ++
                "\"decay_interval_seconds\":{d},\"decay_points\":{d}," ++
                "\"maximum_score\":{d},\"warn_threshold\":{d}," ++
                "\"throttle_threshold\":{d}," ++
                "\"hold_credit_threshold\":{d}," ++
                "\"quarantine_threshold\":{d}," ++
                "\"restrict_leech_threshold\":{d}," ++
                "\"response_duration_seconds\":{d}," ++
                "\"throttle_requests_per_second\":{d}," ++
                "\"throttle_request_burst\":{d}," ++
                "\"throttle_minimum_interval_seconds\":{d}," ++
                "\"generation\":{d},\"updated_at\":{d}}},\"kinds\":[",
            .{
                if (policy_value.enabled) "true" else "false",
                policy_value.decay_interval_seconds,
                policy_value.decay_points,
                policy_value.maximum_score,
                policy_value.warn_threshold,
                policy_value.throttle_threshold,
                policy_value.hold_credit_threshold,
                policy_value.quarantine_threshold,
                policy_value.restrict_leech_threshold,
                policy_value.response_duration_seconds,
                policy_value.throttle_requests_per_second,
                policy_value.throttle_request_burst,
                policy_value.throttle_minimum_interval_seconds,
                metadata.columnInt(0),
                metadata.columnInt(1),
            },
        );
        var kinds = try self.store.database.prepare(
            self.allocator,
            "SELECT kind,enabled,points,contribution_cap,generation," ++
                "updated_at FROM anomaly_kind_policies ORDER BY kind;",
        );
        defer kinds.finalize();
        var first = true;
        while (try kinds.step() == .row) {
            if (!first) try writer.writeByte(',');
            first = false;
            try writer.print(
                "{{\"kind\":{f},\"enabled\":{s},\"points\":{d}," ++
                    "\"contribution_cap\":{d},\"generation\":{d}," ++
                    "\"updated_at\":{d}}}",
                .{
                    std.json.fmt(try kinds.columnText(0), .{}),
                    if (kinds.columnInt(1) != 0) "true" else "false",
                    kinds.columnInt(2),
                    kinds.columnInt(3),
                    kinds.columnInt(4),
                    kinds.columnInt(5),
                },
            );
        }
        try writer.writeAll("]}");
        return writer.buffered();
    }

    pub fn listAnomalies(self: *Service, output: []u8) ![]const u8 {
        return self.listAnomaliesPage(.{}, output);
    }

    fn listAnomaliesPage(self: *Service, page: paging.Page, output: []u8) ![]const u8 {
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var query = try self.store.database.prepare(
            self.allocator,
            "SELECT a.id,a.user_id,u.name,a.torrent_id,a.kind,a.severity," ++
                "a.count,a.state,a.first_seen_at,a.last_seen_at," ++
                "COALESCE(c.score,0),COALESCE(s.score,0) " ++
                "FROM anomalies a JOIN users u ON u.id=a.user_id " ++
                "LEFT JOIN anomaly_score_contributions c " ++
                "ON c.anomaly_id=a.id LEFT JOIN user_anomaly_scores s " ++
                "ON s.user_id=a.user_id WHERE a.id<=?1 ORDER BY a.id DESC LIMIT ?2;",
        );
        defer query.finalize();
        var rows = try PageRows.init(&query, page, .descending);
        var writer = std.Io.Writer.fixed(output);
        try writer.writeAll("{\"ok\":true,\"anomalies\":[");
        var first = true;
        while (try rows.next(&query, &writer, false)) {
            if (!first) try writer.writeByte(',');
            first = false;
            try writer.print(
                "{{\"id\":{d},\"user\":{{\"id\":{d},\"name\":{f}}}," ++
                    "\"torrent_id\":",
                .{
                    query.columnInt(0),
                    query.columnInt(1),
                    std.json.fmt(try query.columnText(2), .{}),
                },
            );
            if (query.columnIsNull(3))
                try writer.writeAll("null")
            else
                try writer.print("{d}", .{query.columnInt(3)});
            try writer.print(
                ",\"kind\":{f},\"severity\":{d},\"count\":{d}," ++
                    "\"state\":\"{s}\",\"first_seen_at\":{d}," ++
                    "\"last_seen_at\":{d},\"contribution_score\":{d}," ++
                    "\"user_score\":{d}}}",
                .{
                    std.json.fmt(try query.columnText(4), .{}),
                    query.columnInt(5),
                    query.columnInt(6),
                    try query.columnText(7),
                    query.columnInt(8),
                    query.columnInt(9),
                    query.columnInt(10),
                    query.columnInt(11),
                },
            );
        }
        try rows.finish(&writer);
        return writer.buffered();
    }

    pub fn showAnomaly(
        self: *Service,
        anomaly_id: i64,
        output: []u8,
    ) ![]const u8 {
        if (anomaly_id <= 0) return error.InvalidAnomalyIdentifier;
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var query = try self.store.database.prepare(
            self.allocator,
            "SELECT a.id,a.user_id,u.name,a.torrent_id,a.session_id," ++
                "a.kind,a.severity,a.evidence_json,a.first_seen_at," ++
                "a.last_seen_at,a.count,a.state,a.resolution," ++
                "a.reviewed_at,a.resolved_at,COALESCE(c.score,0)," ++
                "COALESCE(c.scored_count,0),COALESCE(s.score,0) " ++
                "FROM anomalies a JOIN users u ON u.id=a.user_id " ++
                "LEFT JOIN anomaly_score_contributions c " ++
                "ON c.anomaly_id=a.id LEFT JOIN user_anomaly_scores s " ++
                "ON s.user_id=a.user_id WHERE a.id=?1;",
        );
        defer query.finalize();
        try query.bindInt(1, anomaly_id);
        if (try query.step() != .row) return error.AnomalyNotFound;
        var writer = std.Io.Writer.fixed(output);
        try writer.print(
            "{{\"ok\":true,\"anomaly\":{{\"id\":{d}," ++
                "\"user\":{{\"id\":{d},\"name\":{f}}},\"torrent_id\":",
            .{
                query.columnInt(0),
                query.columnInt(1),
                std.json.fmt(try query.columnText(2), .{}),
            },
        );
        if (query.columnIsNull(3))
            try writer.writeAll("null")
        else
            try writer.print("{d}", .{query.columnInt(3)});
        try writer.writeAll(",\"session_id\":");
        if (query.columnIsNull(4))
            try writer.writeAll("null")
        else
            try writer.print("{d}", .{query.columnInt(4)});
        try writer.print(
            ",\"kind\":{f},\"severity\":{d},\"evidence\":{s}," ++
                "\"first_seen_at\":{d},\"last_seen_at\":{d}," ++
                "\"count\":{d},\"state\":\"{s}\",\"resolution\":",
            .{
                std.json.fmt(try query.columnText(5), .{}),
                query.columnInt(6),
                try query.columnText(7),
                query.columnInt(8),
                query.columnInt(9),
                query.columnInt(10),
                try query.columnText(11),
            },
        );
        if (query.columnIsNull(12))
            try writer.writeAll("null")
        else
            try writer.print("{f}", .{
                std.json.fmt(try query.columnText(12), .{}),
            });
        try writer.writeAll(",\"reviewed_at\":");
        if (query.columnIsNull(13))
            try writer.writeAll("null")
        else
            try writer.print("{d}", .{query.columnInt(13)});
        try writer.writeAll(",\"resolved_at\":");
        if (query.columnIsNull(14))
            try writer.writeAll("null")
        else
            try writer.print("{d}", .{query.columnInt(14)});
        try writer.print(
            ",\"contribution_score\":{d},\"scored_count\":{d}," ++
                "\"user_score\":{d}}}}}",
            .{
                query.columnInt(15),
                query.columnInt(16),
                query.columnInt(17),
            },
        );
        return writer.buffered();
    }

    pub fn listHeldCredits(self: *Service, output: []u8) ![]const u8 {
        return self.listHeldCreditsPage(.{}, output);
    }

    fn listHeldCreditsPage(self: *Service, page: paging.Page, output: []u8) ![]const u8 {
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var query = try self.store.database.prepare(
            self.allocator,
            "SELECT h.id,h.user_id,u.name,h.torrent_id,h.amount," ++
                "h.policy_generation,h.held_at,h.state,h.restored_at," ++
                "h.restoration_adjustment_id,h.reason " ++
                "FROM held_credits h JOIN users u ON u.id=h.user_id " ++
                "WHERE h.id<=?1 ORDER BY h.id DESC LIMIT ?2;",
        );
        defer query.finalize();
        var rows = try PageRows.init(&query, page, .descending);
        var writer = std.Io.Writer.fixed(output);
        try writer.writeAll("{\"ok\":true,\"held_credits\":[");
        var first = true;
        while (try rows.next(&query, &writer, false)) {
            if (!first) try writer.writeByte(',');
            first = false;
            try writer.print(
                "{{\"id\":{d},\"user\":{{\"id\":{d},\"name\":{f}}}," ++
                    "\"torrent_id\":",
                .{
                    query.columnInt(0),
                    query.columnInt(1),
                    std.json.fmt(try query.columnText(2), .{}),
                },
            );
            if (query.columnIsNull(3))
                try writer.writeAll("null")
            else
                try writer.print("{d}", .{query.columnInt(3)});
            try writer.print(
                ",\"amount\":{d},\"policy_generation\":{d}," ++
                    "\"held_at\":{d},\"state\":\"{s}\",\"restored_at\":",
                .{
                    query.columnInt(4),
                    query.columnInt(5),
                    query.columnInt(6),
                    try query.columnText(7),
                },
            );
            if (query.columnIsNull(8))
                try writer.writeAll("null")
            else
                try writer.print("{d}", .{query.columnInt(8)});
            try writer.writeAll(",\"adjustment_id\":");
            if (query.columnIsNull(9))
                try writer.writeAll("null")
            else
                try writer.print("{d}", .{query.columnInt(9)});
            try writer.writeAll(",\"reason\":");
            if (query.columnIsNull(10))
                try writer.writeAll("null")
            else
                try writer.print("{f}", .{
                    std.json.fmt(try query.columnText(10), .{}),
                });
            try writer.writeByte('}');
        }
        try rows.finish(&writer);
        return writer.buffered();
    }

    pub fn recordReachabilityFailure(
        self: *Service,
        target: reachability.Target,
        now: i64,
    ) !void {
        if (target.user_id == 0 or target.torrent_id == 0)
            return error.InvalidPrivateIdentity;
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        var update = try self.store.database.prepare(
            self.allocator,
            "UPDATE anomalies SET severity=max(severity,10)," ++
                "evidence_json='{\"detail\":\"tcp_connect_failed\"}'," ++
                "last_seen_at=max(last_seen_at,?3)," ++
                "count=CASE WHEN count=9223372036854775807 THEN count " ++
                "ELSE count+1 END,score_dirty=1 " ++
                "WHERE id=(SELECT id FROM anomalies WHERE user_id=?1 " ++
                "AND torrent_id=?2 AND session_id IS NULL " ++
                "AND kind='unreachable_endpoint' AND state='open' " ++
                "ORDER BY id DESC LIMIT 1);",
        );
        defer update.finalize();
        try update.bindInt(1, std.math.cast(i64, target.user_id) orelse
            return error.InvalidPrivateIdentity);
        try update.bindInt(
            2,
            std.math.cast(i64, target.torrent_id) orelse
                return error.InvalidPrivateIdentity,
        );
        try update.bindInt(3, now);
        try update.stepDone();
        if (self.store.database.changes() == 0) {
            var insert = try self.store.database.prepare(
                self.allocator,
                "INSERT INTO anomalies(" ++
                    "user_id,torrent_id,session_id,kind,severity," ++
                    "evidence_json,first_seen_at,last_seen_at,count,state" ++
                    ") VALUES(?1,?2,NULL,'unreachable_endpoint',10," ++
                    "'{\"detail\":\"tcp_connect_failed\"}',?3,?3,1,'open');",
            );
            defer insert.finalize();
            try insert.bindInt(
                1,
                std.math.cast(i64, target.user_id) orelse
                    return error.InvalidPrivateIdentity,
            );
            try insert.bindInt(
                2,
                std.math.cast(i64, target.torrent_id) orelse
                    return error.InvalidPrivateIdentity,
            );
            try insert.bindInt(3, now);
            try insert.stepDone();
        }
        try transaction.commit();
    }

    pub fn showBonus(
        self: *Service,
        user_identifier: []const u8,
        output: []u8,
    ) ![]const u8 {
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        const user_id = try resolveUserIdentifier(self, user_identifier);
        var query = try self.store.database.prepare(
            self.allocator,
            "SELECT u.id,u.name,x.bonus_micropoints," ++
                "COALESCE(sum(CASE WHEN b.kind='accrual' " ++
                "THEN b.micropoints_delta ELSE 0 END),0)," ++
                "COALESCE(sum(CASE WHEN b.kind IN ('grant','deduct') " ++
                "THEN b.micropoints_delta ELSE 0 END),0)," ++
                "COALESCE(-sum(CASE WHEN b.kind IN (" ++
                "'redemption','automatic_redemption') " ++
                "THEN b.micropoints_delta ELSE 0 END),0)," ++
                "COALESCE(sum(b.upload_credit_delta),0) " ++
                "FROM users u JOIN user_totals x ON x.user_id=u.id " ++
                "LEFT JOIN bonus_ledger b ON b.user_id=u.id " ++
                "WHERE u.id=?1 GROUP BY u.id;",
        );
        defer query.finalize();
        try query.bindInt(1, user_id);
        if (try query.step() != .row) return error.NamedObjectNotFound;
        return std.fmt.bufPrint(
            output,
            "{{\"ok\":true,\"user\":{{\"id\":{d},\"name\":{f}}}," ++
                "\"bonus\":{{\"current_micropoints\":{d}," ++
                "\"earned_micropoints\":{d}," ++
                "\"adjusted_micropoints\":{d}," ++
                "\"spent_micropoints\":{d}," ++
                "\"upload_credit_bytes\":{d}}}}}",
            .{
                query.columnInt(0),
                std.json.fmt(try query.columnText(1), .{}),
                query.columnInt(2),
                query.columnInt(3),
                query.columnInt(4),
                query.columnInt(5),
                query.columnInt(6),
            },
        );
    }

    pub fn showBonusPolicy(self: *Service, output: []u8) ![]const u8 {
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var query = try self.store.database.prepare(
            self.allocator,
            "SELECT enabled,micropoints_per_seed_hour," ++
                "maximum_credited_torrents,minimum_seed_seconds," ++
                "balance_cap_micropoints," ++
                "automatic_redemption_threshold_micropoints," ++
                "automatic_redemption_micropoints," ++
                "automatic_upload_credit_bytes,accrue_after_ledger_id," ++
                "generation,updated_at FROM bonus_policies WHERE id=1;",
        );
        defer query.finalize();
        if (try query.step() != .row) return error.BonusPolicyMissing;
        var writer = std.Io.Writer.fixed(output);
        try writer.print(
            "{{\"ok\":true,\"policy\":{{\"enabled\":{s}," ++
                "\"micropoints_per_seed_hour\":{d}," ++
                "\"maximum_credited_torrents\":{d}," ++
                "\"minimum_seed_seconds\":{d}," ++
                "\"balance_cap_micropoints\":{d}," ++
                "\"automatic_redemption\":",
            .{
                if (query.columnInt(0) != 0) "true" else "false",
                query.columnInt(1),
                query.columnInt(2),
                query.columnInt(3),
                query.columnInt(4),
            },
        );
        if (query.columnIsNull(5)) {
            try writer.writeAll("null");
        } else {
            try writer.print(
                "{{\"threshold_micropoints\":{d}," ++
                    "\"redeem_micropoints\":{d}," ++
                    "\"upload_credit_bytes\":{d}}}",
                .{
                    query.columnInt(5),
                    query.columnInt(6),
                    query.columnInt(7),
                },
            );
        }
        try writer.print(
            ",\"accrue_after_ledger_id\":{d},\"generation\":{d}," ++
                "\"updated_at\":{d}}}}}",
            .{
                query.columnInt(8),
                query.columnInt(9),
                query.columnInt(10),
            },
        );
        return writer.buffered();
    }

    pub fn setBonusPolicy(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        enabled: bool,
        micropoints_per_seed_hour: i64,
        maximum_credited_torrents: u32,
        minimum_seed_seconds: u64,
        balance_cap_micropoints: i64,
        automatic_threshold_micropoints: ?i64,
        automatic_redemption_micropoints: ?i64,
        automatic_upload_credit_bytes: ?i64,
        now: i64,
    ) !MutationResponse {
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        const minimum_seconds = std.math.cast(i64, minimum_seed_seconds) orelse
            return error.InvalidBonusPolicy;
        if (micropoints_per_seed_hour < 0 or
            micropoints_per_seed_hour > 1_000_000_000 or
            (enabled and micropoints_per_seed_hour == 0) or
            maximum_credited_torrents == 0 or
            maximum_credited_torrents > 1024 or
            minimum_seconds > 315_360_000 or
            balance_cap_micropoints <= 0)
            return error.InvalidBonusPolicy;
        const automatic_count: u8 =
            @as(u8, @intFromBool(automatic_threshold_micropoints != null)) +
            @as(u8, @intFromBool(
                automatic_redemption_micropoints != null,
            )) +
            @as(u8, @intFromBool(automatic_upload_credit_bytes != null));
        if (automatic_count != 0 and automatic_count != 3)
            return error.InvalidBonusPolicy;
        if (automatic_count == 3 and
            (automatic_threshold_micropoints.? <= 0 or
                automatic_redemption_micropoints.? <= 0 or
                automatic_upload_credit_bytes.? <= 0 or
                automatic_redemption_micropoints.? >
                    automatic_threshold_micropoints.? or
                automatic_threshold_micropoints.? >
                    balance_cap_micropoints))
            return error.InvalidBonusPolicy;

        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        const watermark = try self.store.database.queryInt(
            self.allocator,
            "SELECT COALESCE(max(id),0) FROM accounting_ledger;",
        );
        var update = try self.store.database.prepare(
            self.allocator,
            "UPDATE bonus_policies SET enabled=?1," ++
                "micropoints_per_seed_hour=?2," ++
                "maximum_credited_torrents=?3,minimum_seed_seconds=?4," ++
                "balance_cap_micropoints=?5," ++
                "automatic_redemption_threshold_micropoints=?6," ++
                "automatic_redemption_micropoints=?7," ++
                "automatic_upload_credit_bytes=?8," ++
                "accrue_after_ledger_id=?9,generation=generation+1," ++
                "updated_at=?10,updated_by=?11 WHERE id=1;",
        );
        defer update.finalize();
        try update.bindInt(1, if (enabled) 1 else 0);
        try update.bindInt(2, micropoints_per_seed_hour);
        try update.bindInt(3, maximum_credited_torrents);
        try update.bindInt(4, minimum_seconds);
        try update.bindInt(5, balance_cap_micropoints);
        if (automatic_threshold_micropoints) |value|
            try update.bindInt(6, value)
        else
            try update.bindNull(6);
        if (automatic_redemption_micropoints) |value|
            try update.bindInt(7, value)
        else
            try update.bindNull(7);
        if (automatic_upload_credit_bytes) |value|
            try update.bindInt(8, value)
        else
            try update.bindNull(8);
        try update.bindInt(9, watermark);
        try update.bindInt(10, now);
        try update.bindInt(11, principal.admin_id);
        try update.stepDone();
        try self.store.database.exec(
            self.allocator,
            "DELETE FROM bonus_accrual_state;",
        );
        const generation = try bumpGeneration(self, principal.admin_id, now);
        try appendAudit(
            self,
            principal,
            request_id,
            "bonus.policy.set",
            "bonus_policy",
            1,
            now,
        );
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"policy\":{{" ++
                "\"enabled\":{s},\"micropoints_per_seed_hour\":{d}," ++
                "\"maximum_credited_torrents\":{d}," ++
                "\"minimum_seed_seconds\":{d}," ++
                "\"balance_cap_micropoints\":{d}," ++
                "\"accrue_after_ledger_id\":{d}}}}}",
            .{
                generation,
                if (enabled) "true" else "false",
                micropoints_per_seed_hour,
                maximum_credited_torrents,
                minimum_seconds,
                balance_cap_micropoints,
                watermark,
            },
        );
        errdefer allocatorFreeAndWipe(self.allocator, response_json);
        try recordIdempotency(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            200,
            response_json,
            now,
        );
        try transaction.commit();
        return .{
            .allocator = self.allocator,
            .status = 200,
            .json = response_json,
            .replayed = false,
        };
    }

    pub fn adjustBonus(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        user_identifier: []const u8,
        micropoints_delta: i64,
        reason: []const u8,
        now: i64,
    ) !MutationResponse {
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        if (micropoints_delta == 0) return error.EmptyBonusAdjustment;
        try validateReason(reason);
        return self.mutateBonus(
            principal,
            request_id,
            request_digest,
            user_identifier,
            micropoints_delta,
            0,
            if (micropoints_delta > 0) "grant" else "deduct",
            reason,
            now,
        );
    }

    pub fn redeemBonus(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        user_identifier: []const u8,
        micropoints: i64,
        upload_credit_bytes: i64,
        reason: []const u8,
        now: i64,
    ) !MutationResponse {
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        if (micropoints <= 0 or upload_credit_bytes <= 0)
            return error.InvalidBonusRedemption;
        try validateReason(reason);
        return self.mutateBonus(
            principal,
            request_id,
            request_digest,
            user_identifier,
            -micropoints,
            upload_credit_bytes,
            "redemption",
            reason,
            now,
        );
    }

    fn mutateBonus(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        user_identifier: []const u8,
        micropoints_delta: i64,
        upload_credit_delta: i64,
        kind: []const u8,
        reason: []const u8,
        now: i64,
    ) !MutationResponse {
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        const user_id = try resolveUserIdentifier(self, user_identifier);
        var totals = try self.store.database.prepare(
            self.allocator,
            "SELECT bonus_micropoints,credited_uploaded FROM user_totals " ++
                "WHERE user_id=?1;",
        );
        defer totals.finalize();
        try totals.bindInt(1, user_id);
        if (try totals.step() != .row) return error.NamedObjectNotFound;
        const current_bonus = totals.columnInt(0);
        const current_upload = totals.columnInt(1);
        const next_bonus = std.math.add(
            i64,
            current_bonus,
            micropoints_delta,
        ) catch return error.BonusBalanceOverflow;
        const next_upload = std.math.add(
            i64,
            current_upload,
            upload_credit_delta,
        ) catch return error.AccountingOverflow;
        if (next_bonus < 0) return error.InsufficientBonusBalance;
        if (next_upload < 0) return error.AccountingOverflow;
        var update = try self.store.database.prepare(
            self.allocator,
            "UPDATE user_totals SET bonus_micropoints=?2," ++
                "credited_uploaded=?3,updated_at=?4 WHERE user_id=?1;",
        );
        defer update.finalize();
        try update.bindInt(1, user_id);
        try update.bindInt(2, next_bonus);
        try update.bindInt(3, next_upload);
        try update.bindInt(4, now);
        try update.stepDone();
        var ledger = try self.store.database.prepare(
            self.allocator,
            "INSERT INTO bonus_ledger(" ++
                "user_id,occurred_at,kind,micropoints_delta," ++
                "upload_credit_delta,admin_id,reason" ++
                ") VALUES(?1,?2,?3,?4,?5,?6,?7);",
        );
        defer ledger.finalize();
        try ledger.bindInt(1, user_id);
        try ledger.bindInt(2, now);
        try ledger.bindText(3, kind);
        try ledger.bindInt(4, micropoints_delta);
        try ledger.bindInt(5, upload_credit_delta);
        try ledger.bindInt(6, principal.admin_id);
        try ledger.bindText(7, reason);
        try ledger.stepDone();
        const ledger_id = self.store.database.lastInsertRowId();
        const generation = try bumpGeneration(self, principal.admin_id, now);
        try appendAudit(
            self,
            principal,
            request_id,
            if (std.mem.eql(u8, kind, "redemption"))
                "bonus.redeem"
            else
                "bonus.adjust",
            "bonus_ledger",
            ledger_id,
            now,
        );
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"bonus\":{{" ++
                "\"ledger_id\":{d},\"user_id\":{d},\"kind\":\"{s}\"," ++
                "\"micropoints_delta\":{d}," ++
                "\"upload_credit_delta\":{d}," ++
                "\"current_micropoints\":{d}}}}}",
            .{
                generation,
                ledger_id,
                user_id,
                kind,
                micropoints_delta,
                upload_credit_delta,
                next_bonus,
            },
        );
        errdefer allocatorFreeAndWipe(self.allocator, response_json);
        try recordIdempotency(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            200,
            response_json,
            now,
        );
        try transaction.commit();
        return .{
            .allocator = self.allocator,
            .status = 200,
            .json = response_json,
            .replayed = false,
        };
    }

    pub fn setPrincipalLimits(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        user_identifier: ?[]const u8,
        limits: control_cache.PrincipalLimits,
        now: i64,
    ) !MutationResponse {
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        try validateManagedLimits(limits);
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        const user_id = if (user_identifier) |identifier|
            try resolveUserIdentifier(self, identifier)
        else
            null;
        if (user_id) |id| {
            var update = try self.store.database.prepare(
                self.allocator,
                "INSERT INTO user_limit_overrides(" ++
                    "user_id,max_sessions,max_leech_torrents," ++
                    "max_seed_torrents,max_sessions_per_torrent," ++
                    "max_source_prefixes,requests_per_second," ++
                    "request_burst,minimum_announce_interval_seconds" ++
                    ") VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9) " ++
                    "ON CONFLICT(user_id) DO UPDATE SET " ++
                    "max_sessions=excluded.max_sessions," ++
                    "max_leech_torrents=excluded.max_leech_torrents," ++
                    "max_seed_torrents=excluded.max_seed_torrents," ++
                    "max_sessions_per_torrent=" ++
                    "excluded.max_sessions_per_torrent," ++
                    "max_source_prefixes=excluded.max_source_prefixes," ++
                    "requests_per_second=excluded.requests_per_second," ++
                    "request_burst=excluded.request_burst," ++
                    "minimum_announce_interval_seconds=" ++
                    "excluded.minimum_announce_interval_seconds;",
            );
            defer update.finalize();
            try bindPrincipalLimits(&update, 1, id, limits);
            try update.stepDone();
        } else {
            var update = try self.store.database.prepare(
                self.allocator,
                "UPDATE limit_policies SET max_sessions=?1," ++
                    "max_leech_torrents=?2,max_seed_torrents=?3," ++
                    "max_sessions_per_torrent=?4,max_source_prefixes=?5," ++
                    "requests_per_second=?6,request_burst=?7," ++
                    "minimum_announce_interval_seconds=?8," ++
                    "updated_at=?9,updated_by=?10 WHERE id=1;",
            );
            defer update.finalize();
            try bindLimitFields(&update, 1, limits);
            try update.bindInt(9, now);
            try update.bindInt(10, principal.admin_id);
            try update.stepDone();
        }
        const generation = try bumpGeneration(
            self,
            principal.admin_id,
            now,
        );
        try appendAudit(
            self,
            principal,
            request_id,
            "user.limits.set",
            if (user_id == null) "limit_policy" else "user",
            user_id orelse 1,
            now,
        );
        const final_response = if (user_id) |id|
            try std.fmt.allocPrint(
                self.allocator,
                "{{\"ok\":true,\"generation\":{d}," ++
                    "\"scope\":\"user\",\"user_id\":{d}}}",
                .{ generation, id },
            )
        else
            try std.fmt.allocPrint(
                self.allocator,
                "{{\"ok\":true,\"generation\":{d}," ++
                    "\"scope\":\"default\",\"user_id\":null}}",
                .{generation},
            );
        errdefer allocatorFreeAndWipe(self.allocator, final_response);
        try recordIdempotency(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            200,
            final_response,
            now,
        );
        try transaction.commit();
        return .{
            .allocator = self.allocator,
            .status = 200,
            .json = final_response,
            .replayed = false,
        };
    }

    pub fn clearPrincipalLimits(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        user_identifier: []const u8,
        now: i64,
    ) !MutationResponse {
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        const user_id = try resolveUserIdentifier(self, user_identifier);
        var clear = try self.store.database.prepare(
            self.allocator,
            "UPDATE user_limit_overrides SET max_sessions=NULL," ++
                "max_leech_torrents=NULL,max_seed_torrents=NULL," ++
                "max_sessions_per_torrent=NULL,max_source_prefixes=NULL," ++
                "requests_per_second=NULL,request_burst=NULL," ++
                "minimum_announce_interval_seconds=NULL WHERE user_id=?1;",
        );
        defer clear.finalize();
        try clear.bindInt(1, user_id);
        try clear.stepDone();
        var prune = try self.store.database.prepare(
            self.allocator,
            "DELETE FROM user_limit_overrides WHERE user_id=?1 " ++
                "AND ratio_policy_id IS NULL;",
        );
        defer prune.finalize();
        try prune.bindInt(1, user_id);
        try prune.stepDone();
        const generation = try bumpGeneration(
            self,
            principal.admin_id,
            now,
        );
        try appendAudit(
            self,
            principal,
            request_id,
            "user.limits.clear",
            "user",
            user_id,
            now,
        );
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d}," ++
                "\"scope\":\"default\",\"user_id\":{d}}}",
            .{ generation, user_id },
        );
        errdefer allocatorFreeAndWipe(self.allocator, response_json);
        try recordIdempotency(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            200,
            response_json,
            now,
        );
        try transaction.commit();
        return .{
            .allocator = self.allocator,
            .status = 200,
            .json = response_json,
            .replayed = false,
        };
    }

    pub fn setAnomalyPolicy(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        anomaly_policy: AnomalyPolicy,
        now: i64,
    ) !MutationResponse {
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        try validateAnomalyPolicy(anomaly_policy);
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        const generation = try bumpGeneration(
            self,
            principal.admin_id,
            now,
        );
        var update = try self.store.database.prepare(
            self.allocator,
            "UPDATE anomaly_policies SET " ++
                "maximum_upload_bytes_per_second=?1," ++
                "maximum_download_bytes_per_second=?2," ++
                "large_baseline_bytes=?3,identity_window_seconds=?4," ++
                "maximum_keys_per_peer=?5," ++
                "maximum_sources_per_credential=?6," ++
                "retention_seconds=?7,generation=?8,updated_at=?9," ++
                "updated_by=?10 WHERE id=1;",
        );
        defer update.finalize();
        try update.bindInt(
            1,
            @intCast(anomaly_policy.maximum_upload_bytes_per_second),
        );
        try update.bindInt(
            2,
            @intCast(anomaly_policy.maximum_download_bytes_per_second),
        );
        try update.bindInt(3, @intCast(anomaly_policy.large_baseline_bytes));
        try update.bindInt(4, anomaly_policy.identity_window_seconds);
        try update.bindInt(5, anomaly_policy.maximum_keys_per_peer);
        try update.bindInt(
            6,
            anomaly_policy.maximum_sources_per_credential,
        );
        try update.bindInt(7, anomaly_policy.retention_seconds);
        try update.bindInt(8, @intCast(generation));
        try update.bindInt(9, now);
        try update.bindInt(10, principal.admin_id);
        try update.stepDone();
        try appendAudit(
            self,
            principal,
            request_id,
            "anomaly.policy.set",
            "anomaly_policy",
            1,
            now,
        );
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d}," ++
                "\"anomaly_policy\":{{\"id\":1}}}}",
            .{generation},
        );
        errdefer allocatorFreeAndWipe(self.allocator, response_json);
        try recordIdempotency(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            200,
            response_json,
            now,
        );
        try transaction.commit();
        return .{
            .allocator = self.allocator,
            .status = 200,
            .json = response_json,
            .replayed = false,
        };
    }

    pub fn setHeuristicPolicy(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        policy_value: HeuristicResponsePolicy,
        now: i64,
    ) !MutationResponse {
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        try validateHeuristicPolicy(policy_value);
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        const generation = try bumpGeneration(
            self,
            principal.admin_id,
            now,
        );
        var update = try self.store.database.prepare(
            self.allocator,
            "UPDATE anomaly_response_policies SET enabled=?1," ++
                "decay_interval_seconds=?2,decay_points=?3," ++
                "maximum_score=?4,warn_threshold=?5," ++
                "throttle_threshold=?6,hold_credit_threshold=?7," ++
                "quarantine_threshold=?8,restrict_leech_threshold=?9," ++
                "response_duration_seconds=?10," ++
                "throttle_requests_per_second=?11," ++
                "throttle_request_burst=?12," ++
                "throttle_minimum_interval_seconds=?13,generation=?14," ++
                "updated_at=?15,updated_by=?16 WHERE id=1;",
        );
        defer update.finalize();
        try update.bindInt(1, @intFromBool(policy_value.enabled));
        try update.bindInt(
            2,
            @intCast(policy_value.decay_interval_seconds),
        );
        try update.bindInt(3, @intCast(policy_value.decay_points));
        try update.bindInt(4, @intCast(policy_value.maximum_score));
        try update.bindInt(5, @intCast(policy_value.warn_threshold));
        try update.bindInt(6, @intCast(policy_value.throttle_threshold));
        try update.bindInt(7, @intCast(policy_value.hold_credit_threshold));
        try update.bindInt(8, @intCast(policy_value.quarantine_threshold));
        try update.bindInt(
            9,
            @intCast(policy_value.restrict_leech_threshold),
        );
        try update.bindInt(
            10,
            @intCast(policy_value.response_duration_seconds),
        );
        try update.bindInt(11, policy_value.throttle_requests_per_second);
        try update.bindInt(12, policy_value.throttle_request_burst);
        try update.bindInt(
            13,
            policy_value.throttle_minimum_interval_seconds,
        );
        try update.bindInt(14, @intCast(generation));
        try update.bindInt(15, now);
        try update.bindInt(16, principal.admin_id);
        try update.stepDone();
        try self.store.database.exec(
            self.allocator,
            "UPDATE anomalies SET score_dirty=1;",
        );
        var clear_responses = try self.store.database.prepare(
            self.allocator,
            "UPDATE heuristic_responses SET level='observe'," ++
                "expires_at=NULL,updated_at=?1;",
        );
        defer clear_responses.finalize();
        try clear_responses.bindInt(1, now);
        try clear_responses.stepDone();
        try appendAudit(
            self,
            principal,
            request_id,
            "heuristic.policy.set",
            "heuristic_policy",
            1,
            now,
        );
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d}," ++
                "\"heuristic_policy\":{{\"id\":1}}}}",
            .{generation},
        );
        errdefer allocatorFreeAndWipe(self.allocator, response_json);
        try recordIdempotency(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            200,
            response_json,
            now,
        );
        try transaction.commit();
        return .{
            .allocator = self.allocator,
            .status = 200,
            .json = response_json,
            .replayed = false,
        };
    }

    pub fn setAnomalyKindPolicy(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        kind: []const u8,
        enabled: bool,
        points: u32,
        contribution_cap: u32,
        now: i64,
    ) !MutationResponse {
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        if (kind.len == 0 or kind.len > 64 or points > 1_000_000 or
            contribution_cap > 1_000_000 or
            points > contribution_cap or
            (enabled and (points == 0 or contribution_cap < points)))
            return error.InvalidAnomalyKindPolicy;
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        var exists = try self.store.database.prepare(
            self.allocator,
            "SELECT 1 FROM anomaly_kind_policies WHERE kind=?1;",
        );
        defer exists.finalize();
        try exists.bindText(1, kind);
        if (try exists.step() != .row) return error.UnknownAnomalyKind;
        const generation = try bumpGeneration(
            self,
            principal.admin_id,
            now,
        );
        var update = try self.store.database.prepare(
            self.allocator,
            "UPDATE anomaly_kind_policies SET enabled=?1,points=?2," ++
                "contribution_cap=?3,generation=?4,updated_at=?5," ++
                "updated_by=?6 WHERE kind=?7;",
        );
        defer update.finalize();
        try update.bindInt(1, @intFromBool(enabled));
        try update.bindInt(2, points);
        try update.bindInt(3, contribution_cap);
        try update.bindInt(4, @intCast(generation));
        try update.bindInt(5, now);
        try update.bindInt(6, principal.admin_id);
        try update.bindText(7, kind);
        try update.stepDone();
        var dirty = try self.store.database.prepare(
            self.allocator,
            "UPDATE anomalies SET score_dirty=1 WHERE kind=?1;",
        );
        defer dirty.finalize();
        try dirty.bindText(1, kind);
        try dirty.stepDone();
        try appendAudit(
            self,
            principal,
            request_id,
            "anomaly.kind-policy.set",
            "anomaly_kind_policy",
            1,
            now,
        );
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"kind\":{f}}}",
            .{ generation, std.json.fmt(kind, .{}) },
        );
        errdefer allocatorFreeAndWipe(self.allocator, response_json);
        try recordIdempotency(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            200,
            response_json,
            now,
        );
        try transaction.commit();
        return .{
            .allocator = self.allocator,
            .status = 200,
            .json = response_json,
            .replayed = false,
        };
    }

    pub fn transitionAnomaly(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        anomaly_id: i64,
        action: AnomalyAction,
        reason: []const u8,
        now: i64,
    ) !MutationResponse {
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        if (anomaly_id <= 0) return error.InvalidAnomalyIdentifier;
        try validateReason(reason);
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        var find = try self.store.database.prepare(
            self.allocator,
            "SELECT state FROM anomalies WHERE id=?1;",
        );
        defer find.finalize();
        try find.bindInt(1, anomaly_id);
        if (try find.step() != .row) return error.AnomalyNotFound;
        const current = try find.columnText(0);
        switch (action) {
            .review => {
                if (!std.mem.eql(u8, current, "open"))
                    return error.InvalidAnomalyTransition;
                var update = try self.store.database.prepare(
                    self.allocator,
                    "UPDATE anomalies SET state='reviewing',reviewed_at=?2," ++
                        "reviewed_by=?3 WHERE id=?1 AND state='open';",
                );
                defer update.finalize();
                try update.bindInt(1, anomaly_id);
                try update.bindInt(2, now);
                try update.bindInt(3, principal.admin_id);
                try update.stepDone();
            },
            .resolve, .dismiss => {
                if (!std.mem.eql(u8, current, "open") and
                    !std.mem.eql(u8, current, "reviewing"))
                    return error.InvalidAnomalyTransition;
                var update = try self.store.database.prepare(
                    self.allocator,
                    "UPDATE anomalies SET state=?2,resolution=?3," ++
                        "resolved_at=?4,resolved_by=?5,score_dirty=1 " ++
                        "WHERE id=?1 AND state IN ('open','reviewing');",
                );
                defer update.finalize();
                try update.bindInt(1, anomaly_id);
                try update.bindText(
                    2,
                    if (action == .resolve) "resolved" else "dismissed",
                );
                try update.bindText(3, reason);
                try update.bindInt(4, now);
                try update.bindInt(5, principal.admin_id);
                try update.stepDone();
            },
        }
        if (self.store.database.changes() != 1)
            return error.InvalidAnomalyTransition;
        const generation = try bumpGeneration(
            self,
            principal.admin_id,
            now,
        );
        try appendAuditWithReason(
            self,
            principal,
            request_id,
            switch (action) {
                .review => "anomaly.review",
                .resolve => "anomaly.resolve",
                .dismiss => "anomaly.dismiss",
            },
            "anomaly",
            anomaly_id,
            reason,
            now,
        );
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"anomaly\":{{" ++
                "\"id\":{d},\"state\":\"{s}\"}}}}",
            .{
                generation,
                anomaly_id,
                switch (action) {
                    .review => "reviewing",
                    .resolve => "resolved",
                    .dismiss => "dismissed",
                },
            },
        );
        errdefer allocatorFreeAndWipe(self.allocator, response_json);
        try recordIdempotency(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            200,
            response_json,
            now,
        );
        try transaction.commit();
        return .{
            .allocator = self.allocator,
            .status = 200,
            .json = response_json,
            .replayed = false,
        };
    }

    pub fn restoreHeldCredit(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        held_credit_id: i64,
        reason: []const u8,
        now: i64,
    ) !MutationResponse {
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        if (held_credit_id <= 0) return error.InvalidHeldCreditIdentifier;
        try validateReason(reason);
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        var find = try self.store.database.prepare(
            self.allocator,
            "SELECT user_id,torrent_id,amount,state FROM held_credits " ++
                "WHERE id=?1;",
        );
        defer find.finalize();
        try find.bindInt(1, held_credit_id);
        if (try find.step() != .row) return error.HeldCreditNotFound;
        if (!std.mem.eql(u8, try find.columnText(3), "held"))
            return error.HeldCreditAlreadyDecided;
        const user_id = find.columnInt(0);
        const torrent_id: ?i64 = if (find.columnIsNull(1))
            null
        else
            find.columnInt(1);
        const amount = find.columnInt(2);
        if (user_id <= 0 or amount <= 0)
            return error.InvalidHeldCreditRecord;

        var global = try self.store.database.prepare(
            self.allocator,
            "UPDATE user_totals SET credited_uploaded=" ++
                "credited_uploaded+?2,updated_at=?3 WHERE user_id=?1;",
        );
        defer global.finalize();
        try global.bindInt(1, user_id);
        try global.bindInt(2, amount);
        try global.bindInt(3, now);
        try global.stepDone();
        if (self.store.database.changes() != 1)
            return error.InvalidHeldCreditRecord;
        if (torrent_id) |id| {
            var torrent = try self.store.database.prepare(
                self.allocator,
                "UPDATE user_torrent_totals SET credited_uploaded=" ++
                    "credited_uploaded+?3,last_activity_at=" ++
                    "max(last_activity_at,?4) WHERE user_id=?1 " ++
                    "AND torrent_id=?2;",
            );
            defer torrent.finalize();
            try torrent.bindInt(1, user_id);
            try torrent.bindInt(2, id);
            try torrent.bindInt(3, amount);
            try torrent.bindInt(4, now);
            try torrent.stepDone();
            if (self.store.database.changes() != 1)
                return error.InvalidHeldCreditRecord;
        }
        var adjustment = try self.store.database.prepare(
            self.allocator,
            "INSERT INTO manual_adjustments(" ++
                "user_id,torrent_id,upload_credit_delta," ++
                "download_charge_delta,admin_id,reason,created_at" ++
                ") VALUES(?1,?2,?3,0,?4,?5,?6);",
        );
        defer adjustment.finalize();
        try adjustment.bindInt(1, user_id);
        if (torrent_id) |id|
            try adjustment.bindInt(2, id)
        else
            try adjustment.bindNull(2);
        try adjustment.bindInt(3, amount);
        try adjustment.bindInt(4, principal.admin_id);
        try adjustment.bindText(5, reason);
        try adjustment.bindInt(6, now);
        try adjustment.stepDone();
        const adjustment_id = self.store.database.lastInsertRowId();
        var restore = try self.store.database.prepare(
            self.allocator,
            "UPDATE held_credits SET state='restored',restored_at=?2," ++
                "restored_by=?3,restoration_adjustment_id=?4,reason=?5 " ++
                "WHERE id=?1 AND state='held';",
        );
        defer restore.finalize();
        try restore.bindInt(1, held_credit_id);
        try restore.bindInt(2, now);
        try restore.bindInt(3, principal.admin_id);
        try restore.bindInt(4, adjustment_id);
        try restore.bindText(5, reason);
        try restore.stepDone();
        if (self.store.database.changes() != 1)
            return error.HeldCreditAlreadyDecided;
        const generation = try bumpGeneration(
            self,
            principal.admin_id,
            now,
        );
        try appendAuditWithReason(
            self,
            principal,
            request_id,
            "held-credit.restore",
            "held_credit",
            held_credit_id,
            reason,
            now,
        );
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"held_credit\":{{" ++
                "\"id\":{d},\"state\":\"restored\",\"amount\":{d}," ++
                "\"adjustment_id\":{d}}}}}",
            .{ generation, held_credit_id, amount, adjustment_id },
        );
        errdefer allocatorFreeAndWipe(self.allocator, response_json);
        try recordIdempotency(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            200,
            response_json,
            now,
        );
        try transaction.commit();
        return .{
            .allocator = self.allocator,
            .status = 200,
            .json = response_json,
            .replayed = false,
        };
    }

    pub fn evaluateHeuristicResponses(
        self: *Service,
        maximum_anomalies: usize,
        maximum_decay: usize,
        now: i64,
    ) !HeuristicEvaluation {
        if (maximum_anomalies == 0 or maximum_anomalies > 256 or
            maximum_decay == 0 or maximum_decay > 256 or now < 0)
            return error.InvalidHeuristicEvaluation;
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        const response_policy = try loadHeuristicPolicy(self);
        try validateHeuristicPolicy(response_policy);

        var dirty: [256]DirtyScoreCandidate = undefined;
        var dirty_count: usize = 0;
        var dirty_query = try self.store.database.prepare(
            self.allocator,
            "SELECT a.id,a.user_id,a.count,a.state,k.enabled,k.points," ++
                "k.contribution_cap,COALESCE(c.score,0)," ++
                "COALESCE(c.scored_count,0),COALESCE(c.decayed_at,?2) " ++
                "FROM anomalies a LEFT JOIN anomaly_kind_policies k " ++
                "ON k.kind=a.kind LEFT JOIN anomaly_score_contributions c " ++
                "ON c.anomaly_id=a.id WHERE a.score_dirty=1 " ++
                "ORDER BY a.id LIMIT ?1;",
        );
        defer dirty_query.finalize();
        try dirty_query.bindInt(1, @intCast(maximum_anomalies));
        try dirty_query.bindInt(2, now);
        while (try dirty_query.step() == .row) {
            if (dirty_query.columnIsNull(4))
                return error.UnknownAnomalyKind;
            const count = dirty_query.columnInt(2);
            const points = dirty_query.columnInt(5);
            const cap = dirty_query.columnInt(6);
            const contribution = dirty_query.columnInt(7);
            const scored_count = dirty_query.columnInt(8);
            const decayed_at = dirty_query.columnInt(9);
            if (count < 0 or points < 0 or cap < 0 or contribution < 0 or
                scored_count < 0 or scored_count > count or
                decayed_at < 0 or decayed_at > now)
                return error.InvalidAnomalyScoreRecord;
            const state = try dirty_query.columnText(3);
            const active = std.mem.eql(u8, state, "open") or
                std.mem.eql(u8, state, "reviewing");
            if (!active and
                !std.mem.eql(u8, state, "resolved") and
                !std.mem.eql(u8, state, "dismissed"))
                return error.InvalidAnomalyState;
            dirty[dirty_count] = .{
                .anomaly_id = dirty_query.columnInt(0),
                .user_id = dirty_query.columnInt(1),
                .count = @intCast(count),
                .active = active,
                .kind_enabled = dirty_query.columnInt(4) != 0,
                .points = @intCast(points),
                .cap = @intCast(cap),
                .contribution = @intCast(contribution),
                .scored_count = @intCast(scored_count),
                .decayed_at = decayed_at,
            };
            dirty_count += 1;
        }

        var touched: [512]TouchedScore = undefined;
        var touched_count: usize = 0;
        for (dirty[0..dirty_count]) |candidate| {
            const decayed = decayContribution(
                candidate.contribution,
                candidate.decayed_at,
                now,
                response_policy.decay_interval_seconds,
                response_policy.decay_points,
            );
            var next_contribution: u64 = if (candidate.active and
                candidate.kind_enabled)
                decayed.score
            else
                0;
            var increased = false;
            if (candidate.active and candidate.kind_enabled and
                candidate.count > candidate.scored_count)
            {
                const occurrences = candidate.count - candidate.scored_count;
                const proposed = std.math.mul(
                    u64,
                    occurrences,
                    candidate.points,
                ) catch std.math.maxInt(u64);
                const kind_headroom = candidate.cap -|
                    @min(next_contribution, candidate.cap);
                const current_user = try loadUserAnomalyScore(
                    self,
                    candidate.user_id,
                );
                const user_after_decay = current_user -|
                    (candidate.contribution - decayed.score);
                const user_headroom = response_policy.maximum_score -|
                    @min(user_after_decay, response_policy.maximum_score);
                const added = @min(proposed, @min(kind_headroom, user_headroom));
                next_contribution += added;
                increased = added != 0;
            }
            try updateContribution(
                self,
                candidate,
                next_contribution,
                decayed.decayed_at,
                now,
            );
            const delta = signedScoreDelta(
                candidate.contribution,
                next_contribution,
            );
            if (delta != 0)
                try applyUserScoreDelta(
                    self,
                    candidate.user_id,
                    delta,
                    response_policy.maximum_score,
                    now,
                );
            try noteTouched(
                &touched,
                &touched_count,
                candidate.user_id,
                increased,
            );
        }

        const Due = struct {
            anomaly_id: i64,
            user_id: i64,
            score: u64,
            decayed_at: i64,
        };
        var due: [256]Due = undefined;
        var due_count: usize = 0;
        var due_query = try self.store.database.prepare(
            self.allocator,
            "SELECT anomaly_id,user_id,score,decayed_at " ++
                "FROM anomaly_score_contributions WHERE score>0 " ++
                "AND decayed_at+?1<=?2 ORDER BY decayed_at,anomaly_id " ++
                "LIMIT ?3;",
        );
        defer due_query.finalize();
        try due_query.bindInt(
            1,
            @intCast(response_policy.decay_interval_seconds),
        );
        try due_query.bindInt(2, now);
        try due_query.bindInt(3, @intCast(maximum_decay));
        while (try due_query.step() == .row) {
            const score = due_query.columnInt(2);
            const decayed_at = due_query.columnInt(3);
            if (score < 0 or decayed_at < 0 or decayed_at > now)
                return error.InvalidAnomalyScoreRecord;
            due[due_count] = .{
                .anomaly_id = due_query.columnInt(0),
                .user_id = due_query.columnInt(1),
                .score = @intCast(score),
                .decayed_at = decayed_at,
            };
            due_count += 1;
        }
        for (due[0..due_count]) |candidate| {
            const decayed = decayContribution(
                candidate.score,
                candidate.decayed_at,
                now,
                response_policy.decay_interval_seconds,
                response_policy.decay_points,
            );
            if (decayed.score != candidate.score) {
                var update = try self.store.database.prepare(
                    self.allocator,
                    "UPDATE anomaly_score_contributions SET score=?1," ++
                        "decayed_at=?2,updated_at=?3 WHERE anomaly_id=?4;",
                );
                defer update.finalize();
                try update.bindInt(1, @intCast(decayed.score));
                try update.bindInt(2, decayed.decayed_at);
                try update.bindInt(3, now);
                try update.bindInt(4, candidate.anomaly_id);
                try update.stepDone();
                try applyUserScoreDelta(
                    self,
                    candidate.user_id,
                    signedScoreDelta(candidate.score, decayed.score),
                    response_policy.maximum_score,
                    now,
                );
                try noteTouched(
                    &touched,
                    &touched_count,
                    candidate.user_id,
                    false,
                );
            }
        }

        var response_changes: [512]ResponseChange = undefined;
        var response_change_count: usize = 0;
        for (touched[0..touched_count]) |entry| {
            const score = try loadUserAnomalyScore(self, entry.user_id);
            const desired = responseLevel(response_policy, score);
            const existing = try loadHeuristicResponse(self, entry.user_id);
            const transition = existing.level != desired or
                (desired != .observe and entry.increased and
                    (existing.expires_at == null or
                        existing.expires_at.? <= now));
            if (!transition) {
                try updateHeuristicResponseScore(
                    self,
                    entry.user_id,
                    score,
                    now,
                );
                continue;
            }
            response_changes[response_change_count] = .{
                .user_id = entry.user_id,
                .score = score,
                .level = desired,
            };
            response_change_count += 1;
        }

        var generation: ?u64 = null;
        if (response_change_count != 0) {
            generation = try bumpSystemGeneration(self, now);
            for (response_changes[0..response_change_count]) |change| {
                try storeHeuristicResponse(
                    self,
                    change,
                    response_policy.response_duration_seconds,
                    generation.?,
                    now,
                );
                try appendSystemHeuristicAudit(
                    self,
                    change.user_id,
                    change.level,
                    change.score,
                    now,
                );
            }
        }
        try transaction.commit();
        return .{
            .anomalies_examined = dirty_count,
            .contributions_decayed = due_count,
            .response_transitions = response_change_count,
            .generation = generation,
        };
    }

    pub fn setRatioPolicy(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        user_identifier: ?[]const u8,
        minimum_ratio_bp: u32,
        download_grace_bytes: u64,
        account_age_grace_seconds: u64,
        maximum_hit_and_runs: u32,
        restriction_seconds: ?u64,
        seed_only_recovery: bool,
        now: i64,
    ) !MutationResponse {
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        if (minimum_ratio_bp >
            accounting_arithmetic.maximum_multiplier_basis_points or
            download_grace_bytes > std.math.maxInt(i64) or
            account_age_grace_seconds > std.math.maxInt(i64) or
            (restriction_seconds != null and
                (restriction_seconds.? == 0 or
                    restriction_seconds.? > std.math.maxInt(i64))) or
            (!seed_only_recovery and restriction_seconds == null))
            return error.InvalidRatioPolicy;
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        const user_id = if (user_identifier) |identifier|
            try resolveUserIdentifier(self, identifier)
        else
            null;
        var name_buffer: [64]u8 = undefined;
        const policy_name = if (user_id) |id|
            try std.fmt.bufPrint(&name_buffer, "user:{d}", .{id})
        else
            "default";
        var upsert = try self.store.database.prepare(
            self.allocator,
            "INSERT INTO ratio_policies(" ++
                "name,minimum_ratio_bp,grace_download_bytes,grace_seconds," ++
                "maximum_hit_and_runs,restriction_seconds," ++
                "seed_only_recovery,enabled" ++
                ") VALUES(?1,?2,?3,?4,?5,?6,?7,1) " ++
                "ON CONFLICT(name) DO UPDATE SET " ++
                "minimum_ratio_bp=excluded.minimum_ratio_bp," ++
                "grace_download_bytes=excluded.grace_download_bytes," ++
                "grace_seconds=excluded.grace_seconds," ++
                "maximum_hit_and_runs=excluded.maximum_hit_and_runs," ++
                "restriction_seconds=excluded.restriction_seconds," ++
                "seed_only_recovery=excluded.seed_only_recovery,enabled=1;",
        );
        defer upsert.finalize();
        try upsert.bindText(1, policy_name);
        try upsert.bindInt(2, minimum_ratio_bp);
        try upsert.bindInt(3, @intCast(download_grace_bytes));
        try upsert.bindInt(4, @intCast(account_age_grace_seconds));
        try upsert.bindInt(5, maximum_hit_and_runs);
        if (restriction_seconds) |seconds|
            try upsert.bindInt(6, @intCast(seconds))
        else
            try upsert.bindNull(6);
        try upsert.bindInt(7, @intFromBool(seed_only_recovery));
        try upsert.stepDone();

        var find = try self.store.database.prepare(
            self.allocator,
            "SELECT id FROM ratio_policies WHERE name=?1;",
        );
        defer find.finalize();
        try find.bindText(1, policy_name);
        if (try find.step() != .row) return error.RatioPolicyNotFound;
        const policy_id = find.columnInt(0);
        if (user_id) |id| {
            var attach = try self.store.database.prepare(
                self.allocator,
                "INSERT INTO user_limit_overrides(user_id,ratio_policy_id) " ++
                    "VALUES(?1,?2) ON CONFLICT(user_id) DO UPDATE SET " ++
                    "ratio_policy_id=excluded.ratio_policy_id;",
            );
            defer attach.finalize();
            try attach.bindInt(1, id);
            try attach.bindInt(2, policy_id);
            try attach.stepDone();
        }
        const generation = try bumpGeneration(self, principal.admin_id, now);
        try appendAudit(
            self,
            principal,
            request_id,
            "ratio.policy.set",
            if (user_id == null) "ratio_policy" else "user",
            user_id orelse policy_id,
            now,
        );
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"policy_id\":{d}," ++
                "\"scope\":\"{s}\",\"minimum_ratio_bp\":{d}}}",
            .{
                generation,
                policy_id,
                if (user_id == null) "default" else "user",
                minimum_ratio_bp,
            },
        );
        errdefer allocatorFreeAndWipe(self.allocator, response_json);
        try recordIdempotency(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            200,
            response_json,
            now,
        );
        try transaction.commit();
        return .{
            .allocator = self.allocator,
            .status = 200,
            .json = response_json,
            .replayed = false,
        };
    }

    pub fn evaluateRatioEnforcement(
        self: *Service,
        maximum_users: usize,
        now: i64,
    ) !EnforcementEvaluation {
        if (maximum_users == 0 or maximum_users > 256 or now < 0)
            return error.InvalidEnforcementEvaluation;
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);

        const Candidate = struct {
            user_id: i64,
            created_at: i64,
            credited_uploaded: u64,
            charged_downloaded: u64,
            minimum_ratio_bp: u32,
            grace_download_bytes: u64,
            grace_seconds: u64,
            maximum_hit_and_runs: u64,
            restriction_seconds: ?u64,
            seed_only_recovery: bool,
            missed: u64,
            seed_policy_violated: bool,
            existing_id: ?i64,
            existing_seed_only: bool,
            should_restrict: bool = false,
        };
        var candidates: [256]Candidate = undefined;
        var candidate_count: usize = 0;
        var query = try self.store.database.prepare(
            self.allocator,
            "SELECT u.id,u.created_at,x.credited_uploaded," ++
                "x.charged_downloaded," ++
                "CASE WHEN p.id IS NULL THEN d.minimum_ratio_bp " ++
                "ELSE p.minimum_ratio_bp END," ++
                "CASE WHEN p.id IS NULL THEN d.grace_download_bytes " ++
                "ELSE p.grace_download_bytes END," ++
                "CASE WHEN p.id IS NULL THEN d.grace_seconds " ++
                "ELSE p.grace_seconds END," ++
                "CASE WHEN p.id IS NULL THEN d.maximum_hit_and_runs " ++
                "ELSE p.maximum_hit_and_runs END," ++
                "CASE WHEN p.id IS NULL THEN d.restriction_seconds " ++
                "ELSE p.restriction_seconds END," ++
                "CASE WHEN p.id IS NULL THEN d.seed_only_recovery " ++
                "ELSE p.seed_only_recovery END," ++
                "(SELECT count(*) FROM snatches n WHERE n.user_id=u.id " ++
                " AND n.obligation_state='missed')," ++
                "EXISTS(SELECT 1 FROM snatches n WHERE n.user_id=u.id " ++
                " AND n.obligation_state='missed' AND " ++
                "(SELECT count(*) FROM snatches m WHERE m.user_id=u.id " ++
                " AND m.obligation_state='missed')" ++
                ">n.allowed_active_violations)," ++
                "(SELECT e.id FROM enforcement_actions e " ++
                " WHERE e.user_id=u.id AND e.source='policy' " ++
                " AND e.action IN ('restrict_leech','suspend') " ++
                " AND e.cleared_at IS NULL ORDER BY e.id DESC LIMIT 1)," ++
                "(SELECT e.action FROM enforcement_actions e " ++
                " WHERE e.user_id=u.id AND e.source='policy' " ++
                " AND e.action IN ('restrict_leech','suspend') " ++
                " AND e.cleared_at IS NULL ORDER BY e.id DESC LIMIT 1) " ++
                "FROM users u JOIN user_totals x ON x.user_id=u.id " ++
                "JOIN ratio_policies d ON d.name='default' AND d.enabled=1 " ++
                "LEFT JOIN user_limit_overrides o ON o.user_id=u.id " ++
                "LEFT JOIN ratio_policies p ON p.id=o.ratio_policy_id " ++
                "AND p.enabled=1 WHERE u.state='enabled' AND u.id>?1 " ++
                "ORDER BY u.id LIMIT ?2;",
        );
        defer query.finalize();
        try query.bindInt(1, self.ratio_scan_cursor);
        try query.bindInt(2, @intCast(maximum_users));
        var last_user_id = self.ratio_scan_cursor;
        while (try query.step() == .row) {
            const credited = query.columnInt(2);
            const charged = query.columnInt(3);
            const minimum = query.columnInt(4);
            const grace_bytes = query.columnInt(5);
            const grace_seconds = query.columnInt(6);
            const maximum_hit_and_runs = query.columnInt(7);
            const restriction = if (query.columnIsNull(8))
                null
            else
                query.columnInt(8);
            const missed = query.columnInt(10);
            if (credited < 0 or charged < 0 or minimum < 0 or
                minimum > std.math.maxInt(u32) or grace_bytes < 0 or
                grace_seconds < 0 or maximum_hit_and_runs < 0 or
                missed < 0 or (restriction != null and restriction.? <= 0))
                return error.InvalidRatioPolicyRecord;
            const existing_id = if (query.columnIsNull(12))
                null
            else
                query.columnInt(12);
            const existing_seed_only = if (query.columnIsNull(13))
                false
            else
                std.mem.eql(
                    u8,
                    try query.columnText(13),
                    "restrict_leech",
                );
            const created_at = query.columnInt(1);
            const account_old_enough = created_at >= 0 and now >= created_at and
                @as(u64, @intCast(now - created_at)) >=
                    @as(u64, @intCast(grace_seconds));
            const bad_ratio = account_old_enough and
                @as(u64, @intCast(charged)) >
                    @as(u64, @intCast(grace_bytes)) and
                !accounting_arithmetic.meetsRatio(
                    @intCast(credited),
                    @intCast(charged),
                    @intCast(minimum),
                );
            const too_many_hit_and_runs =
                @as(u64, @intCast(missed)) >
                @as(u64, @intCast(maximum_hit_and_runs));
            candidates[candidate_count] = .{
                .user_id = query.columnInt(0),
                .created_at = created_at,
                .credited_uploaded = @intCast(credited),
                .charged_downloaded = @intCast(charged),
                .minimum_ratio_bp = @intCast(minimum),
                .grace_download_bytes = @intCast(grace_bytes),
                .grace_seconds = @intCast(grace_seconds),
                .maximum_hit_and_runs = @intCast(maximum_hit_and_runs),
                .restriction_seconds = if (restriction) |seconds|
                    @intCast(seconds)
                else
                    null,
                .seed_only_recovery = query.columnInt(9) != 0,
                .missed = @intCast(missed),
                .seed_policy_violated = query.columnInt(11) != 0,
                .existing_id = existing_id,
                .existing_seed_only = existing_seed_only,
                .should_restrict = bad_ratio or too_many_hit_and_runs or
                    query.columnInt(11) != 0,
            };
            last_user_id = candidates[candidate_count].user_id;
            candidate_count += 1;
        }
        var transitions: usize = 0;
        for (candidates[0..candidate_count]) |candidate| {
            const action_changed = candidate.existing_id != null and
                candidate.should_restrict and
                candidate.existing_seed_only != candidate.seed_only_recovery;
            if ((candidate.should_restrict and candidate.existing_id == null) or
                (!candidate.should_restrict and candidate.existing_id != null) or
                action_changed)
                transitions += 1;
        }
        var generation: ?u64 = null;
        if (transitions != 0) {
            try setEvaluatorBusyTimeout(self, 1);
            defer setEvaluatorBusyTimeout(self, 5000) catch {};
            var transaction = try control_store.Transaction.begin(
                &self.store.database,
                self.allocator,
            );
            defer transaction.deinit();
            generation = try bumpSystemGeneration(self, now);
            const new_generation = generation.?;
            for (candidates[0..candidate_count]) |candidate| {
                const action_changed = candidate.existing_id != null and
                    candidate.should_restrict and
                    candidate.existing_seed_only !=
                        candidate.seed_only_recovery;
                if ((!candidate.should_restrict or action_changed) and
                    candidate.existing_id != null)
                {
                    var clear = try self.store.database.prepare(
                        self.allocator,
                        "UPDATE enforcement_actions SET cleared_at=?2 " ++
                            "WHERE id=?1 AND cleared_at IS NULL;",
                    );
                    defer clear.finalize();
                    try clear.bindInt(1, candidate.existing_id.?);
                    try clear.bindInt(2, now);
                    try clear.stepDone();
                    try appendSystemAudit(
                        self,
                        "enforcement.auto.clear",
                        candidate.user_id,
                        now,
                    );
                }
                if (candidate.should_restrict and
                    (candidate.existing_id == null or action_changed))
                {
                    var insert = try self.store.database.prepare(
                        self.allocator,
                        "INSERT INTO enforcement_actions(" ++
                            "user_id,action,starts_at,expires_at,source," ++
                            "reason,policy_generation" ++
                            ") VALUES(?1,?2,?3,?4,'policy'," ++
                            "'ratio or seeding policy',?5);",
                    );
                    defer insert.finalize();
                    try insert.bindInt(1, candidate.user_id);
                    try insert.bindText(
                        2,
                        if (candidate.seed_only_recovery)
                            "restrict_leech"
                        else
                            "suspend",
                    );
                    try insert.bindInt(3, now);
                    if (candidate.restriction_seconds) |seconds| {
                        const expires = std.math.add(
                            i64,
                            now,
                            @intCast(seconds),
                        ) catch return error.InvalidRatioPolicy;
                        try insert.bindInt(4, expires);
                    } else {
                        try insert.bindNull(4);
                    }
                    try insert.bindInt(5, @intCast(new_generation));
                    try insert.stepDone();
                    try appendSystemAudit(
                        self,
                        "enforcement.auto.restrict",
                        candidate.user_id,
                        now,
                    );
                }
            }
            try transaction.commit();
        }
        self.ratio_scan_cursor = if (candidate_count < maximum_users)
            0
        else
            last_user_id;
        return .{
            .examined = candidate_count,
            .transitions = transitions,
            .generation = generation,
        };
    }

    pub fn evaluateSeedObligations(
        self: *Service,
        maximum_snatches: usize,
        now: i64,
    ) !ObligationEvaluation {
        if (maximum_snatches == 0 or maximum_snatches > 256 or now < 0)
            return error.InvalidObligationEvaluation;
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        const ObligationState = enum { open, missed };
        const ObligationNext = enum { satisfied, missed };
        const Candidate = struct {
            id: i64,
            state: ObligationState,
            next: ?ObligationNext,
        };
        var candidates: [256]Candidate = undefined;
        var candidate_count: usize = 0;
        var query = try self.store.database.prepare(
            self.allocator,
            "SELECT n.id,n.obligation_state,n.seed_seconds," ++
                "n.required_seed_seconds,n.required_ratio_bp," ++
                "n.grace_until,n.deadline_at," ++
                "COALESCE(x.credited_uploaded,0)," ++
                "COALESCE(x.charged_downloaded,0) FROM snatches n " ++
                "LEFT JOIN user_torrent_totals x ON x.user_id=n.user_id " ++
                "AND x.torrent_id=n.torrent_id WHERE n.id>?1 " ++
                "AND n.obligation_state IN ('open','missed') " ++
                "ORDER BY n.id LIMIT ?2;",
        );
        defer query.finalize();
        try query.bindInt(1, self.obligation_scan_cursor);
        try query.bindInt(2, @intCast(maximum_snatches));
        var last_id = self.obligation_scan_cursor;
        while (try query.step() == .row) {
            const state_text = try query.columnText(1);
            const state: ObligationState = if (std.mem.eql(
                u8,
                state_text,
                "open",
            ))
                .open
            else if (std.mem.eql(u8, state_text, "missed"))
                .missed
            else
                return error.InvalidObligationRecord;
            const seed_seconds = query.columnInt(2);
            const required_seed = query.columnInt(3);
            const required_ratio = query.columnInt(4);
            const credited = query.columnInt(7);
            const charged = query.columnInt(8);
            if (seed_seconds < 0 or required_seed < 0 or required_ratio < 0 or
                required_ratio > std.math.maxInt(u32) or credited < 0 or
                charged < 0)
                return error.InvalidObligationRecord;
            const seed_satisfied = required_seed != 0 and
                seed_seconds >= required_seed;
            const ratio_satisfied = required_ratio != 0 and
                accounting_arithmetic.meetsRatio(
                    @intCast(credited),
                    @intCast(charged),
                    @intCast(required_ratio),
                );
            const grace_elapsed = query.columnIsNull(5) or
                now >= query.columnInt(5);
            const deadline_elapsed = !query.columnIsNull(6) and
                now >= query.columnInt(6);
            const next: ?ObligationNext = if (seed_satisfied or
                ratio_satisfied)
                .satisfied
            else if (state == .open and grace_elapsed and deadline_elapsed)
                .missed
            else
                null;
            candidates[candidate_count] = .{
                .id = query.columnInt(0),
                .state = state,
                .next = next,
            };
            last_id = candidates[candidate_count].id;
            candidate_count += 1;
        }
        var planned_transitions: usize = 0;
        for (candidates[0..candidate_count]) |candidate| {
            const next = candidate.next orelse continue;
            if ((next == .satisfied and candidate.state == .open) or
                (next == .satisfied and candidate.state == .missed) or
                (next == .missed and candidate.state == .open))
                planned_transitions += 1;
        }
        var transitions: usize = 0;
        if (planned_transitions != 0) {
            try setEvaluatorBusyTimeout(self, 1);
            defer setEvaluatorBusyTimeout(self, 5000) catch {};
            var transaction = try control_store.Transaction.begin(
                &self.store.database,
                self.allocator,
            );
            defer transaction.deinit();
            for (candidates[0..candidate_count]) |candidate| {
                const next = candidate.next orelse continue;
                if (!((next == .satisfied and candidate.state == .open) or
                    (next == .satisfied and candidate.state == .missed) or
                    (next == .missed and candidate.state == .open)))
                    continue;
                var update = try self.store.database.prepare(
                    self.allocator,
                    "UPDATE snatches SET obligation_state=?2 WHERE id=?1 " ++
                        "AND obligation_state IN ('open','missed');",
                );
                defer update.finalize();
                try update.bindInt(1, candidate.id);
                try update.bindText(2, @tagName(next));
                try update.stepDone();
                transitions += self.store.database.changes();
            }
            try transaction.commit();
        }
        self.obligation_scan_cursor = if (candidate_count < maximum_snatches)
            0
        else
            last_id;
        return .{
            .examined = candidate_count,
            .transitions = transitions,
        };
    }

    pub fn evaluateBonusAccrual(
        self: *Service,
        maximum_sources: usize,
        now: i64,
        settlement_seconds: u64,
    ) !BonusEvaluation {
        if (maximum_sources == 0 or maximum_sources > 256 or now < 0)
            return error.InvalidBonusEvaluation;
        const settlement = std.math.cast(i64, settlement_seconds) orelse
            return error.InvalidBonusEvaluation;
        const cutoff = std.math.sub(i64, now, settlement) catch
            return .{
                .examined = 0,
                .awarded_micropoints = 0,
                .automatic_redemptions = 0,
            };
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);

        const Policy = struct {
            rate: i64,
            maximum_torrents: i64,
            minimum_seconds: i64,
            balance_cap: i64,
            automatic_threshold: ?i64,
            automatic_points: ?i64,
            automatic_upload: ?i64,
            watermark: i64,
            generation: i64,
        };
        var policy_query = try self.store.database.prepare(
            self.allocator,
            "SELECT enabled,micropoints_per_seed_hour," ++
                "maximum_credited_torrents,minimum_seed_seconds," ++
                "balance_cap_micropoints," ++
                "automatic_redemption_threshold_micropoints," ++
                "automatic_redemption_micropoints," ++
                "automatic_upload_credit_bytes,accrue_after_ledger_id," ++
                "generation FROM bonus_policies WHERE id=1;",
        );
        defer policy_query.finalize();
        if (try policy_query.step() != .row) return error.BonusPolicyMissing;
        if (policy_query.columnInt(0) == 0 or policy_query.columnInt(1) == 0)
            return .{
                .examined = 0,
                .awarded_micropoints = 0,
                .automatic_redemptions = 0,
            };
        const bonus_policy: Policy = .{
            .rate = policy_query.columnInt(1),
            .maximum_torrents = policy_query.columnInt(2),
            .minimum_seconds = policy_query.columnInt(3),
            .balance_cap = policy_query.columnInt(4),
            .automatic_threshold = if (policy_query.columnIsNull(5))
                null
            else
                policy_query.columnInt(5),
            .automatic_points = if (policy_query.columnIsNull(6))
                null
            else
                policy_query.columnInt(6),
            .automatic_upload = if (policy_query.columnIsNull(7))
                null
            else
                policy_query.columnInt(7),
            .watermark = policy_query.columnInt(8),
            .generation = policy_query.columnInt(9),
        };
        const Candidate = struct {
            source_id: i64,
            user_id: i64,
            torrent_id: i64,
            observed_at: i64,
            seed_seconds: i64,
        };
        var candidates: [256]Candidate = undefined;
        var candidate_count: usize = 0;
        var sources = try self.store.database.prepare(
            self.allocator,
            "SELECT l.id,l.user_id,l.torrent_id,l.observed_at," ++
                "l.seed_seconds_delta FROM accounting_ledger l " ++
                "LEFT JOIN bonus_accrual_sources b " ++
                "ON b.source_ledger_id=l.id WHERE l.id>?1 " ++
                "AND l.seed_seconds_delta>0 AND l.observed_at<=?2 " ++
                "AND b.source_ledger_id IS NULL ORDER BY l.id LIMIT ?3;",
        );
        defer sources.finalize();
        try sources.bindInt(1, bonus_policy.watermark);
        try sources.bindInt(2, cutoff);
        try sources.bindInt(3, @intCast(maximum_sources));
        while (try sources.step() == .row) {
            candidates[candidate_count] = .{
                .source_id = sources.columnInt(0),
                .user_id = sources.columnInt(1),
                .torrent_id = sources.columnInt(2),
                .observed_at = sources.columnInt(3),
                .seed_seconds = sources.columnInt(4),
            };
            candidate_count += 1;
        }
        if (candidate_count == 0) return .{
            .examined = 0,
            .awarded_micropoints = 0,
            .automatic_redemptions = 0,
        };

        try setEvaluatorBusyTimeout(self, 1);
        defer setEvaluatorBusyTimeout(self, 5000) catch {};
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        var awarded_total: u64 = 0;
        var automatic_redemptions: usize = 0;
        for (candidates[0..candidate_count]) |candidate| {
            var competing = try self.store.database.prepare(
                self.allocator,
                "SELECT count(DISTINCT torrent_id) FROM accounting_ledger " ++
                    "WHERE user_id=?1 AND torrent_id<?2 " ++
                    "AND seed_seconds_delta>0 AND observed_at>=?3 " ++
                    "AND observed_at-seed_seconds_delta<?3;",
            );
            defer competing.finalize();
            try competing.bindInt(1, candidate.user_id);
            try competing.bindInt(2, candidate.torrent_id);
            try competing.bindInt(3, candidate.observed_at);
            if (try competing.step() != .row) return error.DatabaseError;
            const eligible =
                competing.columnInt(0) < bonus_policy.maximum_torrents;

            var award: i64 = 0;
            if (eligible) {
                var state = try self.store.database.prepare(
                    self.allocator,
                    "SELECT eligible_seed_seconds,pending_numerator," ++
                        "remainder_numerator,qualified " ++
                        "FROM bonus_accrual_state " ++
                        "WHERE user_id=?1 AND torrent_id=?2;",
                );
                defer state.finalize();
                try state.bindInt(1, candidate.user_id);
                try state.bindInt(2, candidate.torrent_id);
                var eligible_seconds: i64 = 0;
                var pending_numerator: i64 = 0;
                var remainder_numerator: i64 = 0;
                var qualified = false;
                if (try state.step() == .row) {
                    eligible_seconds = state.columnInt(0);
                    pending_numerator = state.columnInt(1);
                    remainder_numerator = state.columnInt(2);
                    qualified = state.columnInt(3) != 0;
                }
                eligible_seconds = std.math.add(
                    i64,
                    eligible_seconds,
                    candidate.seed_seconds,
                ) catch return error.BonusAccrualOverflow;
                const source_numerator = std.math.mul(
                    i64,
                    candidate.seed_seconds,
                    bonus_policy.rate,
                ) catch return error.BonusAccrualOverflow;
                if (!qualified and
                    eligible_seconds < bonus_policy.minimum_seconds)
                {
                    pending_numerator = std.math.add(
                        i64,
                        pending_numerator,
                        source_numerator,
                    ) catch return error.BonusAccrualOverflow;
                } else {
                    qualified = true;
                    var numerator = std.math.add(
                        i64,
                        pending_numerator,
                        source_numerator,
                    ) catch return error.BonusAccrualOverflow;
                    numerator = std.math.add(
                        i64,
                        numerator,
                        remainder_numerator,
                    ) catch return error.BonusAccrualOverflow;
                    award = @divFloor(numerator, 3600);
                    remainder_numerator = @mod(numerator, 3600);
                    pending_numerator = 0;
                }
                var save_state = try self.store.database.prepare(
                    self.allocator,
                    "INSERT INTO bonus_accrual_state(" ++
                        "user_id,torrent_id,eligible_seed_seconds," ++
                        "pending_numerator,remainder_numerator,qualified," ++
                        "updated_at) VALUES(?1,?2,?3,?4,?5,?6,?7) " ++
                        "ON CONFLICT(user_id,torrent_id) DO UPDATE SET " ++
                        "eligible_seed_seconds=excluded.eligible_seed_seconds," ++
                        "pending_numerator=excluded.pending_numerator," ++
                        "remainder_numerator=excluded.remainder_numerator," ++
                        "qualified=excluded.qualified," ++
                        "updated_at=excluded.updated_at;",
                );
                defer save_state.finalize();
                try save_state.bindInt(1, candidate.user_id);
                try save_state.bindInt(2, candidate.torrent_id);
                try save_state.bindInt(3, eligible_seconds);
                try save_state.bindInt(4, pending_numerator);
                try save_state.bindInt(5, remainder_numerator);
                try save_state.bindInt(6, if (qualified) 1 else 0);
                try save_state.bindInt(7, now);
                try save_state.stepDone();
            }

            var totals = try self.store.database.prepare(
                self.allocator,
                "SELECT bonus_micropoints,credited_uploaded " ++
                    "FROM user_totals WHERE user_id=?1;",
            );
            defer totals.finalize();
            try totals.bindInt(1, candidate.user_id);
            if (try totals.step() != .row) return error.DatabaseError;
            var balance = totals.columnInt(0);
            var credited_upload = totals.columnInt(1);
            if (award > 0) {
                const available = @max(
                    @as(i64, 0),
                    bonus_policy.balance_cap -| balance,
                );
                award = @min(award, available);
            }
            if (award > 0) {
                balance = std.math.add(i64, balance, award) catch
                    return error.BonusAccrualOverflow;
                var ledger = try self.store.database.prepare(
                    self.allocator,
                    "INSERT INTO bonus_ledger(" ++
                        "user_id,occurred_at,kind,micropoints_delta," ++
                        "upload_credit_delta,reason,source_ledger_id" ++
                        ") VALUES(?1,?2,'accrual',?3,0," ++
                        "'automatic seed-time accrual',?4);",
                );
                defer ledger.finalize();
                try ledger.bindInt(1, candidate.user_id);
                try ledger.bindInt(2, now);
                try ledger.bindInt(3, award);
                try ledger.bindInt(4, candidate.source_id);
                try ledger.stepDone();
                awarded_total = std.math.add(
                    u64,
                    awarded_total,
                    @intCast(award),
                ) catch return error.BonusAccrualOverflow;
            }

            if (award > 0 and bonus_policy.automatic_threshold != null and
                balance >= bonus_policy.automatic_threshold.? and
                balance >= bonus_policy.automatic_points.?)
            {
                balance -= bonus_policy.automatic_points.?;
                credited_upload = std.math.add(
                    i64,
                    credited_upload,
                    bonus_policy.automatic_upload.?,
                ) catch return error.BonusAccrualOverflow;
                var redemption = try self.store.database.prepare(
                    self.allocator,
                    "INSERT INTO bonus_ledger(" ++
                        "user_id,occurred_at,kind,micropoints_delta," ++
                        "upload_credit_delta,reason,source_ledger_id" ++
                        ") VALUES(?1,?2,'automatic_redemption',?3,?4," ++
                        "'automatic bonus redemption',?5);",
                );
                defer redemption.finalize();
                try redemption.bindInt(1, candidate.user_id);
                try redemption.bindInt(2, now);
                try redemption.bindInt(3, -bonus_policy.automatic_points.?);
                try redemption.bindInt(4, bonus_policy.automatic_upload.?);
                try redemption.bindInt(5, candidate.source_id);
                try redemption.stepDone();
                automatic_redemptions += 1;
            }
            var update_totals = try self.store.database.prepare(
                self.allocator,
                "UPDATE user_totals SET bonus_micropoints=?2," ++
                    "credited_uploaded=?3,updated_at=?4 WHERE user_id=?1;",
            );
            defer update_totals.finalize();
            try update_totals.bindInt(1, candidate.user_id);
            try update_totals.bindInt(2, balance);
            try update_totals.bindInt(3, credited_upload);
            try update_totals.bindInt(4, now);
            try update_totals.stepDone();

            var provenance = try self.store.database.prepare(
                self.allocator,
                "INSERT INTO bonus_accrual_sources(" ++
                    "source_ledger_id,user_id,torrent_id," ++
                    "source_seed_seconds,eligible,micropoints_awarded," ++
                    "policy_generation,processed_at" ++
                    ") VALUES(?1,?2,?3,?4,?5,?6,?7,?8);",
            );
            defer provenance.finalize();
            try provenance.bindInt(1, candidate.source_id);
            try provenance.bindInt(2, candidate.user_id);
            try provenance.bindInt(3, candidate.torrent_id);
            try provenance.bindInt(4, candidate.seed_seconds);
            try provenance.bindInt(5, if (eligible) 1 else 0);
            try provenance.bindInt(6, award);
            try provenance.bindInt(7, bonus_policy.generation);
            try provenance.bindInt(8, now);
            try provenance.stepDone();
        }
        try transaction.commit();
        return .{
            .examined = candidate_count,
            .awarded_micropoints = awarded_total,
            .automatic_redemptions = automatic_redemptions,
        };
    }

    pub fn showTorrentAccounting(
        self: *Service,
        identifier: []const u8,
        output: []u8,
    ) ![]const u8 {
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        const torrent_id = try resolveTorrentIdentifier(self, identifier);
        var query = try self.store.database.prepare(
            self.allocator,
            "SELECT t.id,t.info_hash,t.size_bytes,t.access,t.enabled," ++
                "COALESCE(sum(x.raw_uploaded),0)," ++
                "COALESCE(sum(x.raw_downloaded),0)," ++
                "COALESCE(sum(x.credited_uploaded),0)," ++
                "COALESCE(sum(x.charged_downloaded),0)," ++
                "COALESCE(sum(x.seed_seconds),0)," ++
                "COALESCE(sum(x.snatches),0)," ++
                "count(x.user_id)," ++
                "(SELECT count(*) FROM accounting_sessions s " ++
                " WHERE s.torrent_id=t.id AND s.state IN ('leecher','seeder')) " ++
                "FROM torrents t LEFT JOIN user_torrent_totals x " ++
                "ON x.torrent_id=t.id WHERE t.id=?1 GROUP BY t.id;",
        );
        defer query.finalize();
        try query.bindInt(1, torrent_id);
        if (try query.step() != .row) return error.NamedObjectNotFound;
        const hash = try query.columnBlob(1);
        if (hash.len != 20) return error.InvalidTorrentRecord;
        var writer = std.Io.Writer.fixed(output);
        try writer.print(
            "{{\"ok\":true,\"torrent\":{{\"id\":{d}," ++
                "\"info_hash\":\"{x}\",\"size_bytes\":{d}," ++
                "\"access\":\"{s}\",\"enabled\":{s}}}," ++
                "\"totals\":{{\"raw_uploaded\":{d}," ++
                "\"raw_downloaded\":{d},\"credited_uploaded\":{d}," ++
                "\"charged_downloaded\":{d},\"seed_seconds\":{d}," ++
                "\"snatches\":{d},\"users\":{d}," ++
                "\"active_sessions\":{d},",
            .{
                query.columnInt(0),
                hash,
                query.columnInt(2),
                try query.columnText(3),
                if (query.columnInt(4) != 0) "true" else "false",
                query.columnInt(5),
                query.columnInt(6),
                query.columnInt(7),
                query.columnInt(8),
                query.columnInt(9),
                query.columnInt(10),
                query.columnInt(11),
                query.columnInt(12),
            },
        );
        try writeRatio(
            &writer,
            query.columnInt(7),
            query.columnInt(8),
        );
        try writer.writeAll("}}");
        return writer.buffered();
    }

    pub fn showUserTorrentAccounting(
        self: *Service,
        user_identifier: []const u8,
        torrent_identifier: []const u8,
        output: []u8,
    ) ![]const u8 {
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        const user_id = try resolveUserIdentifier(self, user_identifier);
        const torrent_id = try resolveTorrentIdentifier(
            self,
            torrent_identifier,
        );
        var query = try self.store.database.prepare(
            self.allocator,
            "SELECT u.id,u.name,t.id,t.info_hash," ++
                "COALESCE(x.raw_uploaded,0),COALESCE(x.raw_downloaded,0)," ++
                "COALESCE(x.credited_uploaded,0)," ++
                "COALESCE(x.charged_downloaded,0)," ++
                "COALESCE(x.seed_seconds,0),COALESCE(x.snatches,0)," ++
                "x.last_activity_at," ++
                "(SELECT count(*) FROM accounting_sessions s " ++
                " WHERE s.user_id=u.id AND s.torrent_id=t.id " ++
                " AND s.state IN ('leecher','seeder')) " ++
                "FROM users u CROSS JOIN torrents t " ++
                "LEFT JOIN user_torrent_totals x " ++
                "ON x.user_id=u.id AND x.torrent_id=t.id " ++
                "WHERE u.id=?1 AND t.id=?2;",
        );
        defer query.finalize();
        try query.bindInt(1, user_id);
        try query.bindInt(2, torrent_id);
        if (try query.step() != .row) return error.NamedObjectNotFound;
        const hash = try query.columnBlob(3);
        if (hash.len != 20) return error.InvalidTorrentRecord;
        var writer = std.Io.Writer.fixed(output);
        try writer.print(
            "{{\"ok\":true,\"user\":{{\"id\":{d},\"name\":{f}}}," ++
                "\"torrent\":{{\"id\":{d},\"info_hash\":\"{x}\"}}," ++
                "\"totals\":{{\"raw_uploaded\":{d}," ++
                "\"raw_downloaded\":{d},\"credited_uploaded\":{d}," ++
                "\"charged_downloaded\":{d},\"seed_seconds\":{d}," ++
                "\"snatches\":{d},\"last_activity_at\":",
            .{
                query.columnInt(0),
                std.json.fmt(try query.columnText(1), .{}),
                query.columnInt(2),
                hash,
                query.columnInt(4),
                query.columnInt(5),
                query.columnInt(6),
                query.columnInt(7),
                query.columnInt(8),
                query.columnInt(9),
            },
        );
        if (query.columnIsNull(10))
            try writer.writeAll("null")
        else
            try writer.print("{d}", .{query.columnInt(10)});
        try writer.print(
            ",\"active_sessions\":{d},",
            .{query.columnInt(11)},
        );
        try writeRatio(
            &writer,
            query.columnInt(6),
            query.columnInt(7),
        );
        try writer.writeAll("}}");
        return writer.buffered();
    }

    pub fn listAccountingSessions(
        self: *Service,
        output: []u8,
    ) ![]const u8 {
        return self.listAccountingSessionsPage(.{}, output);
    }

    fn listAccountingSessionsPage(self: *Service, page: paging.Page, output: []u8) ![]const u8 {
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var query = try self.store.database.prepare(
            self.allocator,
            "SELECT s.id,s.user_id,u.name,s.torrent_id,t.info_hash," ++
                "s.counter_epoch,s.last_sequence,s.last_uploaded," ++
                "s.last_downloaded,s.last_left,s.first_seen_at," ++
                "s.last_seen_at,s.stopped_at,s.state,s.anomaly_score," ++
                "s.session_incarnation " ++
                "FROM accounting_sessions s JOIN users u ON u.id=s.user_id " ++
                "JOIN torrents t ON t.id=s.torrent_id " ++
                "WHERE s.id<=?1 ORDER BY s.id DESC LIMIT ?2;",
        );
        defer query.finalize();
        var rows = try PageRows.init(&query, page, .descending);
        var writer = std.Io.Writer.fixed(output);
        try writer.writeAll("{\"ok\":true,\"sessions\":[");
        var first = true;
        while (try rows.next(&query, &writer, false)) {
            const hash = try query.columnBlob(4);
            if (hash.len != 20) return error.InvalidTorrentRecord;
            if (!first) try writer.writeByte(',');
            first = false;
            try writer.print(
                "{{\"id\":{d},\"user_id\":{d},\"user_name\":{f}," ++
                    "\"torrent_id\":{d},\"info_hash\":\"{x}\"," ++
                    "\"counter_epoch\":{d},\"last_sequence\":{d}," ++
                    "\"last_uploaded\":{d},\"last_downloaded\":{d}," ++
                    "\"last_left\":{d},\"first_seen_at\":{d}," ++
                    "\"last_seen_at\":{d},\"stopped_at\":",
                .{
                    query.columnInt(0),
                    query.columnInt(1),
                    std.json.fmt(try query.columnText(2), .{}),
                    query.columnInt(3),
                    hash,
                    query.columnInt(5),
                    query.columnInt(6),
                    query.columnInt(7),
                    query.columnInt(8),
                    query.columnInt(9),
                    query.columnInt(10),
                    query.columnInt(11),
                },
            );
            if (query.columnIsNull(12))
                try writer.writeAll("null")
            else
                try writer.print("{d}", .{query.columnInt(12)});
            try writer.print(
                ",\"state\":\"{s}\",\"anomaly_score\":{d}," ++
                    "\"session_incarnation\":{d}}}",
                .{
                    try query.columnText(13),
                    query.columnInt(14),
                    query.columnInt(15),
                },
            );
        }
        try rows.finish(&writer);
        return writer.buffered();
    }

    pub fn listAccountingSnatches(
        self: *Service,
        output: []u8,
    ) ![]const u8 {
        return self.listAccountingSnatchesPage(.{}, output);
    }

    fn listAccountingSnatchesPage(self: *Service, page: paging.Page, output: []u8) ![]const u8 {
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var query = try self.store.database.prepare(
            self.allocator,
            "SELECT n.id,n.user_id,u.name,n.torrent_id,t.info_hash," ++
                "n.session_id,n.completed_at,n.downloaded_in_epoch," ++
                "n.seed_seconds,n.obligation_state,n.deadline_at," ++
                "n.required_seed_seconds,n.required_ratio_bp," ++
                "n.grace_until,n.policy_generation," ++
                "n.allowed_active_violations " ++
                "FROM snatches n JOIN users u ON u.id=n.user_id " ++
                "JOIN torrents t ON t.id=n.torrent_id " ++
                "WHERE n.id<=?1 ORDER BY n.id DESC LIMIT ?2;",
        );
        defer query.finalize();
        var rows = try PageRows.init(&query, page, .descending);
        var writer = std.Io.Writer.fixed(output);
        try writer.writeAll("{\"ok\":true,\"snatches\":[");
        var first = true;
        while (try rows.next(&query, &writer, false)) {
            const hash = try query.columnBlob(4);
            if (hash.len != 20) return error.InvalidTorrentRecord;
            if (!first) try writer.writeByte(',');
            first = false;
            try writer.print(
                "{{\"id\":{d},\"user_id\":{d},\"user_name\":{f}," ++
                    "\"torrent_id\":{d},\"info_hash\":\"{x}\"," ++
                    "\"session_id\":{d},\"completed_at\":{d}," ++
                    "\"downloaded_in_epoch\":{d},\"seed_seconds\":{d}," ++
                    "\"obligation_state\":\"{s}\",\"deadline_at\":",
                .{
                    query.columnInt(0),
                    query.columnInt(1),
                    std.json.fmt(try query.columnText(2), .{}),
                    query.columnInt(3),
                    hash,
                    query.columnInt(5),
                    query.columnInt(6),
                    query.columnInt(7),
                    query.columnInt(8),
                    try query.columnText(9),
                },
            );
            if (query.columnIsNull(10))
                try writer.writeAll("null")
            else
                try writer.print("{d}", .{query.columnInt(10)});
            try writer.print(
                ",\"required_seed_seconds\":{d}," ++
                    "\"required_ratio_bp\":{d},\"grace_until\":",
                .{ query.columnInt(11), query.columnInt(12) },
            );
            if (query.columnIsNull(13))
                try writer.writeAll("null")
            else
                try writer.print("{d}", .{query.columnInt(13)});
            try writer.print(
                ",\"policy_generation\":{d}," ++
                    "\"allowed_active_violations\":{d}}}",
                .{ query.columnInt(14), query.columnInt(15) },
            );
        }
        try rows.finish(&writer);
        return writer.buffered();
    }

    pub fn mutateObligation(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        snatch_id: i64,
        action: ObligationAction,
        reason: []const u8,
        now: i64,
    ) !MutationResponse {
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        if (snatch_id <= 0 or now < 0) return error.InvalidObligation;
        try validateReason(reason);
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        var find = try self.store.database.prepare(
            self.allocator,
            "SELECT completed_at,grace_until,deadline_at," ++
                "required_seed_seconds,required_ratio_bp,obligation_state " ++
                "FROM snatches WHERE id=?1;",
        );
        defer find.finalize();
        try find.bindInt(1, snatch_id);
        if (try find.step() != .row) return error.ObligationNotFound;
        const completed_at = find.columnInt(0);
        const grace_until = if (find.columnIsNull(1))
            null
        else
            find.columnInt(1);
        const deadline_at = if (find.columnIsNull(2))
            null
        else
            find.columnInt(2);
        const required_seed = find.columnInt(3);
        const required_ratio = find.columnInt(4);
        const current_state = try find.columnText(5);
        if (required_seed < 0 or required_ratio < 0 or completed_at < 0)
            return error.InvalidObligationRecord;

        var update = switch (action) {
            .waive => try self.store.database.prepare(
                self.allocator,
                "UPDATE snatches SET obligation_state='waived' " ++
                    "WHERE id=?1 AND obligation_state IN ('open','missed');",
            ),
            .reset => blk: {
                if (required_seed == 0 and required_ratio == 0)
                    return error.InvalidObligation;
                if (std.mem.eql(u8, current_state, "open"))
                    return error.InvalidObligationTransition;
                const grace_duration = if (grace_until) |value|
                    @max(value - completed_at, 0)
                else
                    0;
                const deadline_duration = if (deadline_at) |value|
                    @max(value - completed_at, grace_duration)
                else
                    grace_duration;
                const new_grace = std.math.add(
                    i64,
                    now,
                    grace_duration,
                ) catch return error.InvalidObligation;
                const new_deadline = std.math.add(
                    i64,
                    now,
                    deadline_duration,
                ) catch return error.InvalidObligation;
                var statement = try self.store.database.prepare(
                    self.allocator,
                    "UPDATE snatches SET obligation_state='open'," ++
                        "grace_until=?2,deadline_at=?3 WHERE id=?1 " ++
                        "AND obligation_state IN (" ++
                        "'satisfied','missed','waived');",
                );
                try statement.bindInt(2, new_grace);
                try statement.bindInt(3, new_deadline);
                break :blk statement;
            },
        };
        defer update.finalize();
        try update.bindInt(1, snatch_id);
        try update.stepDone();
        if (self.store.database.changes() != 1)
            return error.InvalidObligationTransition;
        const generation = try bumpGeneration(self, principal.admin_id, now);
        try appendAudit(
            self,
            principal,
            request_id,
            switch (action) {
                .waive => "hit_and_run.waive",
                .reset => "hit_and_run.reset",
            },
            "snatch",
            snatch_id,
            now,
        );
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"snatch_id\":{d}," ++
                "\"obligation_state\":\"{s}\"}}",
            .{
                generation,
                snatch_id,
                if (action == .waive) "waived" else "open",
            },
        );
        errdefer allocatorFreeAndWipe(self.allocator, response_json);
        try recordIdempotency(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            200,
            response_json,
            now,
        );
        try transaction.commit();
        return .{
            .allocator = self.allocator,
            .status = 200,
            .json = response_json,
            .replayed = false,
        };
    }

    pub fn reconcileAccounting(
        self: *Service,
        pending_observations: usize,
        output: []u8,
    ) ![]const u8 {
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        const user_mismatches = try self.store.database.queryInt(
            self.allocator,
            "WITH components AS (" ++
                "SELECT user_id,raw_upload_delta raw_uploaded," ++
                "raw_download_delta raw_downloaded," ++
                "credited_upload_delta credited_uploaded," ++
                "charged_download_delta charged_downloaded," ++
                "seed_seconds_delta seed_seconds," ++
                "CASE WHEN kind='completion' THEN 1 ELSE 0 END snatches " ++
                "FROM accounting_ledger UNION ALL " ++
                "SELECT user_id,0,0,upload_credit_delta," ++
                "download_charge_delta,0,0 FROM manual_adjustments " ++
                "UNION ALL SELECT user_id,0,0,upload_credit_delta,0,0,0 " ++
                "FROM bonus_ledger" ++
                "), expected AS (" ++
                "SELECT user_id,sum(raw_uploaded) raw_uploaded," ++
                "sum(raw_downloaded) raw_downloaded," ++
                "sum(credited_uploaded) credited_uploaded," ++
                "sum(charged_downloaded) charged_downloaded," ++
                "sum(seed_seconds) seed_seconds,sum(snatches) snatches " ++
                "FROM components GROUP BY user_id" ++
                ") SELECT count(*) FROM user_totals x " ++
                "LEFT JOIN expected e ON e.user_id=x.user_id WHERE " ++
                "x.raw_uploaded<>coalesce(e.raw_uploaded,0) OR " ++
                "x.raw_downloaded<>coalesce(e.raw_downloaded,0) OR " ++
                "x.credited_uploaded<>coalesce(e.credited_uploaded,0) OR " ++
                "x.charged_downloaded<>coalesce(e.charged_downloaded,0) OR " ++
                "x.seed_seconds<>coalesce(e.seed_seconds,0) OR " ++
                "x.snatches<>coalesce(e.snatches,0);",
        );
        const user_torrent_mismatches = try self.store.database.queryInt(
            self.allocator,
            "WITH components AS (" ++
                "SELECT user_id,torrent_id,raw_upload_delta raw_uploaded," ++
                "raw_download_delta raw_downloaded," ++
                "credited_upload_delta credited_uploaded," ++
                "charged_download_delta charged_downloaded," ++
                "seed_seconds_delta seed_seconds," ++
                "CASE WHEN kind='completion' THEN 1 ELSE 0 END snatches " ++
                "FROM accounting_ledger UNION ALL " ++
                "SELECT user_id,torrent_id,0,0,upload_credit_delta," ++
                "download_charge_delta,0,0 FROM manual_adjustments " ++
                "WHERE torrent_id IS NOT NULL" ++
                "), expected AS (" ++
                "SELECT user_id,torrent_id,sum(raw_uploaded) raw_uploaded," ++
                "sum(raw_downloaded) raw_downloaded," ++
                "sum(credited_uploaded) credited_uploaded," ++
                "sum(charged_downloaded) charged_downloaded," ++
                "sum(seed_seconds) seed_seconds,sum(snatches) snatches " ++
                "FROM components GROUP BY user_id,torrent_id" ++
                "), differences AS (" ++
                "SELECT x.user_id,x.torrent_id FROM user_torrent_totals x " ++
                "LEFT JOIN expected e ON e.user_id=x.user_id " ++
                "AND e.torrent_id=x.torrent_id WHERE " ++
                "x.raw_uploaded<>coalesce(e.raw_uploaded,0) OR " ++
                "x.raw_downloaded<>coalesce(e.raw_downloaded,0) OR " ++
                "x.credited_uploaded<>coalesce(e.credited_uploaded,0) OR " ++
                "x.charged_downloaded<>coalesce(e.charged_downloaded,0) OR " ++
                "x.seed_seconds<>coalesce(e.seed_seconds,0) OR " ++
                "x.snatches<>coalesce(e.snatches,0) " ++
                "UNION ALL SELECT e.user_id,e.torrent_id FROM expected e " ++
                "LEFT JOIN user_torrent_totals x ON x.user_id=e.user_id " ++
                "AND x.torrent_id=e.torrent_id WHERE x.user_id IS NULL" ++
                ") SELECT count(*) FROM differences;",
        );
        const ledger_rows = try self.store.database.queryInt(
            self.allocator,
            "SELECT count(*) FROM accounting_ledger;",
        );
        const adjustment_rows = try self.store.database.queryInt(
            self.allocator,
            "SELECT count(*) FROM manual_adjustments;",
        );
        const bonus_rows = try self.store.database.queryInt(
            self.allocator,
            "SELECT count(*) FROM bonus_ledger;",
        );
        const bonus_mismatches = try self.store.database.queryInt(
            self.allocator,
            "WITH expected AS (" ++
                "SELECT user_id,sum(micropoints_delta) balance " ++
                "FROM bonus_ledger GROUP BY user_id" ++
                ") SELECT count(*) FROM user_totals x " ++
                "LEFT JOIN expected e ON e.user_id=x.user_id " ++
                "WHERE x.bonus_micropoints<>coalesce(e.balance,0);",
        );
        const bonus_source_mismatches = try self.store.database.queryInt(
            self.allocator,
            "SELECT (" ++
                "SELECT count(*) FROM bonus_accrual_sources s " ++
                "LEFT JOIN bonus_ledger b ON b.source_ledger_id=" ++
                "s.source_ledger_id AND b.kind='accrual' " ++
                "WHERE s.micropoints_awarded<>coalesce(" ++
                "b.micropoints_delta,0)" ++
                ")+(" ++
                "SELECT count(*) FROM bonus_ledger b " ++
                "LEFT JOIN bonus_accrual_sources s " ++
                "ON s.source_ledger_id=b.source_ledger_id " ++
                "WHERE b.kind IN ('accrual','automatic_redemption') " ++
                "AND (b.source_ledger_id IS NULL OR " ++
                "s.source_ledger_id IS NULL)" ++
                ");",
        );
        const snatch_rows = try self.store.database.queryInt(
            self.allocator,
            "SELECT count(*) FROM snatches;",
        );
        const completion_rows = try self.store.database.queryInt(
            self.allocator,
            "SELECT count(*) FROM accounting_ledger " ++
                "WHERE kind='completion';",
        );
        const stopped_cleanup_losses = try self.store.database.queryInt(
            self.allocator,
            "SELECT coalesce((" ++
                "SELECT count FROM accounting_incidents " ++
                "WHERE kind='stopped_cleanup_unpersisted' " ++
                "AND state='open'),0);",
        );
        const consistent = user_mismatches == 0 and
            user_torrent_mismatches == 0 and
            bonus_mismatches == 0 and
            bonus_source_mismatches == 0 and
            snatch_rows == completion_rows and
            stopped_cleanup_losses == 0 and
            pending_observations == 0;
        return std.fmt.bufPrint(
            output,
            "{{\"ok\":true,\"dry_run\":true,\"consistent\":{s}," ++
                "\"pending_observations\":{d},\"ledger_rows\":{d}," ++
                "\"adjustment_rows\":{d}," ++
                "\"bonus_rows\":{d},\"bonus_mismatches\":{d}," ++
                "\"bonus_source_mismatches\":{d}," ++
                "\"user_mismatches\":{d}," ++
                "\"user_torrent_mismatches\":{d}," ++
                "\"snatch_rows\":{d},\"completion_rows\":{d}," ++
                "\"stopped_cleanup_losses\":{d}}}",
            .{
                if (consistent) "true" else "false",
                pending_observations,
                ledger_rows,
                adjustment_rows,
                bonus_rows,
                bonus_mismatches,
                bonus_source_mismatches,
                user_mismatches,
                user_torrent_mismatches,
                snatch_rows,
                completion_rows,
                stopped_cleanup_losses,
            },
        );
    }

    pub fn setUserState(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        user_name: []const u8,
        state: ManagedUserState,
        now: i64,
    ) !MutationResponse {
        try validateDisplayName(user_name);
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        var find = try self.store.database.prepare(
            self.allocator,
            "SELECT id FROM users WHERE name=?1;",
        );
        defer find.finalize();
        try find.bindText(1, user_name);
        if (try find.step() != .row) return error.UserNotFound;
        const user_id = find.columnInt(0);
        var update = try self.store.database.prepare(
            self.allocator,
            "UPDATE users SET state=?1,disabled_at=" ++
                "CASE WHEN ?1='enabled' THEN NULL ELSE ?2 END " ++
                "WHERE id=?3;",
        );
        defer update.finalize();
        try update.bindText(1, @tagName(state));
        try update.bindInt(2, now);
        try update.bindInt(3, user_id);
        try update.stepDone();
        const generation = try bumpGeneration(self, principal.admin_id, now);
        const operation = switch (state) {
            .enabled => "user.enable",
            .disabled => "user.disable",
            .deleted => "user.delete",
        };
        try appendAudit(
            self,
            principal,
            request_id,
            operation,
            "user",
            user_id,
            now,
        );
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"user\":{{\"id\":{d},\"state\":\"{s}\"}}}}",
            .{ generation, user_id, @tagName(state) },
        );
        errdefer allocatorFreeAndWipe(self.allocator, response_json);
        try recordIdempotency(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            200,
            response_json,
            now,
        );
        try transaction.commit();
        return .{
            .allocator = self.allocator,
            .status = 200,
            .json = response_json,
            .replayed = false,
        };
    }

    pub fn listGroups(self: *Service, output: []u8) ![]const u8 {
        return self.listGroupsPage(.{}, output);
    }

    fn listGroupsPage(self: *Service, page: paging.Page, output: []u8) ![]const u8 {
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var query = try self.store.database.prepare(
            self.allocator,
            "SELECT id,name,hot_slot FROM tracker_groups " ++
                "WHERE enabled=1 AND id>?1 ORDER BY id LIMIT ?2;",
        );
        defer query.finalize();
        var rows = try PageRows.init(&query, page, .ascending);
        var writer = std.Io.Writer.fixed(output);
        try writer.writeAll("{\"ok\":true,\"groups\":[");
        var first = true;
        while (try rows.next(&query, &writer, false)) {
            if (!first) try writer.writeByte(',');
            first = false;
            try writer.print("{{\"id\":{d},\"name\":", .{query.columnInt(0)});
            try std.json.Stringify.value(
                try query.columnText(1),
                .{},
                &writer,
            );
            try writer.print(",\"slot\":{d}}}", .{query.columnInt(2)});
        }
        try rows.finish(&writer);
        return writer.buffered();
    }

    pub fn listSettings(self: *Service, output: []u8) ![]const u8 {
        return self.listSettingsPage(.{}, output);
    }

    fn listSettingsPage(self: *Service, page: paging.Page, output: []u8) ![]const u8 {
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var query = try self.store.database.prepare(
            self.allocator,
            "SELECT key,value,generation,updated_at FROM settings " ++
                "WHERE key<>'control.generation' AND key>?1 ORDER BY key LIMIT ?2;",
        );
        defer query.finalize();
        var rows = try PageRows.init(&query, page, .settings);
        var writer = std.Io.Writer.fixed(output);
        try writer.writeAll("{\"ok\":true,\"settings\":[");
        var first = true;
        while (try rows.next(&query, &writer, true)) {
            if (!first) try writer.writeByte(',');
            first = false;
            try writer.writeAll("{\"key\":");
            try std.json.Stringify.value(
                try query.columnText(0),
                .{},
                &writer,
            );
            try writer.writeAll(",\"value\":");
            try std.json.Stringify.value(
                try query.columnText(1),
                .{},
                &writer,
            );
            try writer.print(
                ",\"generation\":{d},\"updated_at\":{d}}}",
                .{ query.columnInt(2), query.columnInt(3) },
            );
        }
        try rows.finish(&writer);
        return writer.buffered();
    }

    pub fn listAudit(self: *Service, output: []u8) ![]const u8 {
        return self.listAuditPage(.{}, output);
    }

    fn listAuditPage(self: *Service, page: paging.Page, output: []u8) ![]const u8 {
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var query = try self.store.database.prepare(
            self.allocator,
            "SELECT l.id,l.occurred_at,l.admin_id,a.name," ++
                "l.admin_token_id,l.operation,l.target_type,l.target_id," ++
                "l.request_id,l.remote_fingerprint,l.success," ++
                "l.detail_json FROM audit_log l " ++
                "LEFT JOIN admins a ON a.id=l.admin_id " ++
                "WHERE l.id<=?1 ORDER BY l.id DESC LIMIT ?2;",
        );
        defer query.finalize();
        var rows = try PageRows.init(&query, page, .descending);
        var writer = std.Io.Writer.fixed(output);
        try writer.writeAll("{\"ok\":true,\"events\":[");
        var first = true;
        while (try rows.next(&query, &writer, false)) {
            if (!first) try writer.writeByte(',');
            first = false;
            try writer.print(
                "{{\"id\":{d},\"occurred_at\":{d},\"admin\":",
                .{ query.columnInt(0), query.columnInt(1) },
            );
            if (query.columnIsNull(2)) {
                try writer.writeAll("null");
            } else {
                try writer.print("{{\"id\":{d},\"name\":", .{
                    query.columnInt(2),
                });
                if (query.columnIsNull(3))
                    try writer.writeAll("null")
                else
                    try std.json.Stringify.value(
                        try query.columnText(3),
                        .{},
                        &writer,
                    );
                try writer.writeByte('}');
            }
            try writer.writeAll(",\"admin_token_id\":");
            if (query.columnIsNull(4))
                try writer.writeAll("null")
            else
                try writer.print("{d}", .{query.columnInt(4)});
            try writer.writeAll(",\"operation\":");
            try std.json.Stringify.value(
                try query.columnText(5),
                .{},
                &writer,
            );
            try writer.writeAll(",\"target_type\":");
            if (query.columnIsNull(6))
                try writer.writeAll("null")
            else
                try std.json.Stringify.value(
                    try query.columnText(6),
                    .{},
                    &writer,
                );
            try writer.writeAll(",\"target_id\":");
            if (query.columnIsNull(7))
                try writer.writeAll("null")
            else
                try writer.print("{d}", .{query.columnInt(7)});
            try writer.writeAll(",\"request_id\":");
            if (query.columnIsNull(8))
                try writer.writeAll("null")
            else
                try std.json.Stringify.value(
                    try query.columnText(8),
                    .{},
                    &writer,
                );
            try writer.writeAll(",\"remote_source_fingerprint\":");
            if (query.columnIsNull(9)) {
                try writer.writeAll("null");
            } else {
                const fingerprint = try query.columnBlob(9);
                if (fingerprint.len != 16)
                    return error.InvalidAuditFingerprint;
                const encoded = std.fmt.bytesToHex(
                    fingerprint[0..16].*,
                    .lower,
                );
                try writer.print("\"{s}\"", .{&encoded});
            }
            try writer.print(
                ",\"success\":{},\"detail\":{s}}}",
                .{
                    query.columnInt(10) == 1,
                    try query.columnText(11),
                },
            );
        }
        try rows.finish(&writer);
        return writer.buffered();
    }

    pub fn recordServiceAction(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        action: ServiceAction,
        now: i64,
    ) !MutationResponse {
        if (!validRequestId(request_id))
            return error.InvalidIdempotencyKey;
        if (now < 0) return error.InvalidTimestamp;
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        const operation = switch (action) {
            .shutdown => "service.shutdown",
            .reload => "service.reload",
        };
        const action_name = @tagName(action);
        const response_status: u16 = switch (action) {
            .shutdown => 202,
            .reload => 200,
        };
        const response = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"action\":\"{s}\"}}",
            .{action_name},
        );
        errdefer self.allocator.free(response);
        try appendAudit(
            self,
            principal,
            request_id,
            operation,
            "service",
            0,
            now,
        );
        try recordIdempotency(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            response_status,
            response,
            now,
        );
        try transaction.commit();
        return .{
            .allocator = self.allocator,
            .status = response_status,
            .json = response,
            .replayed = false,
        };
    }

    pub fn setSetting(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        key: []const u8,
        value: []const u8,
        now: i64,
    ) !MutationResponse {
        try validateSetting(key, value);
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        const generation = try bumpGeneration(self, principal.admin_id, now);
        var upsert = try self.store.database.prepare(
            self.allocator,
            "INSERT INTO settings(key,value,generation,updated_at,updated_by) " ++
                "VALUES(?1,?2,?3,?4,?5) ON CONFLICT(key) DO UPDATE SET " ++
                "value=excluded.value,generation=excluded.generation," ++
                "updated_at=excluded.updated_at,updated_by=excluded.updated_by;",
        );
        defer upsert.finalize();
        try upsert.bindText(1, key);
        try upsert.bindText(2, value);
        try upsert.bindInt(3, @intCast(generation));
        try upsert.bindInt(4, now);
        try upsert.bindInt(5, principal.admin_id);
        try upsert.stepDone();
        try appendAudit(
            self,
            principal,
            request_id,
            "setting.set",
            "setting",
            0,
            now,
        );
        const complete_json = try std.json.Stringify.valueAlloc(
            self.allocator,
            .{
                .ok = true,
                .generation = generation,
                .setting = .{ .key = key, .value = value },
            },
            .{},
        );
        errdefer allocatorFreeAndWipe(self.allocator, complete_json);
        try recordIdempotency(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            200,
            complete_json,
            now,
        );
        try transaction.commit();
        return .{
            .allocator = self.allocator,
            .status = 200,
            .json = complete_json,
            .replayed = false,
        };
    }

    pub fn addGroup(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        name: []const u8,
        now: i64,
    ) !MutationResponse {
        try validateDisplayName(name);
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        var used_slots: u64 = 0;
        var slots = try self.store.database.prepare(
            self.allocator,
            "SELECT hot_slot FROM tracker_groups " ++
                "WHERE enabled=1 AND hot_slot IS NOT NULL;",
        );
        defer slots.finalize();
        while (try slots.step() == .row) {
            const slot = slots.columnInt(0);
            if (slot < 0 or slot > 63) return error.InvalidGroupSlot;
            used_slots |= @as(u64, 1) << @intCast(slot);
        }
        if (used_slots == std.math.maxInt(u64))
            return error.ActiveGroupLimitReached;
        const free_slot: u6 = @intCast(@ctz(~used_slots));
        var insert = try self.store.database.prepare(
            self.allocator,
            "INSERT INTO tracker_groups(name,hot_slot) VALUES(?1,?2);",
        );
        defer insert.finalize();
        try insert.bindText(1, name);
        try insert.bindInt(2, free_slot);
        try insert.stepDone();
        const group_id = self.store.database.lastInsertRowId();
        const generation = try bumpGeneration(self, principal.admin_id, now);
        try appendAudit(
            self,
            principal,
            request_id,
            "group.add",
            "group",
            group_id,
            now,
        );
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"group\":{{\"id\":{d},\"slot\":{d}}}}}",
            .{ generation, group_id, free_slot },
        );
        errdefer allocatorFreeAndWipe(self.allocator, response_json);
        try recordIdempotency(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            201,
            response_json,
            now,
        );
        try transaction.commit();
        return .{
            .allocator = self.allocator,
            .status = 201,
            .json = response_json,
            .replayed = false,
        };
    }

    pub fn deleteGroup(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        name: []const u8,
        now: i64,
    ) !MutationResponse {
        try validateDisplayName(name);
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        const group_id = try findNamedId(
            self,
            "SELECT id FROM tracker_groups WHERE name=?1 AND enabled=1;",
            name,
        );
        var update = try self.store.database.prepare(
            self.allocator,
            "UPDATE tracker_groups SET enabled=0,hot_slot=NULL WHERE id=?1;",
        );
        defer update.finalize();
        try update.bindInt(1, group_id);
        try update.stepDone();
        const generation = try bumpGeneration(self, principal.admin_id, now);
        try appendAudit(
            self,
            principal,
            request_id,
            "group.delete",
            "group",
            group_id,
            now,
        );
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"group\":{{\"id\":{d},\"state\":\"deleted\"}}}}",
            .{ generation, group_id },
        );
        errdefer allocatorFreeAndWipe(self.allocator, response_json);
        try recordIdempotency(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            200,
            response_json,
            now,
        );
        try transaction.commit();
        return .{
            .allocator = self.allocator,
            .status = 200,
            .json = response_json,
            .replayed = false,
        };
    }

    pub fn setUserGroup(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        user_name: []const u8,
        group_name: []const u8,
        action: MembershipAction,
        now: i64,
    ) !MutationResponse {
        try validateDisplayName(user_name);
        try validateDisplayName(group_name);
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        const user_id = try findNamedId(
            self,
            "SELECT id FROM users WHERE name=?1 AND state<>'deleted';",
            user_name,
        );
        const group_id = try findNamedId(
            self,
            "SELECT id FROM tracker_groups WHERE name=?1 AND enabled=1;",
            group_name,
        );
        var mutation = try self.store.database.prepare(
            self.allocator,
            switch (action) {
                .add => "INSERT INTO user_groups(user_id,group_id) VALUES(?1,?2);",
                .remove => "DELETE FROM user_groups WHERE user_id=?1 AND group_id=?2;",
            },
        );
        defer mutation.finalize();
        try mutation.bindInt(1, user_id);
        try mutation.bindInt(2, group_id);
        try mutation.stepDone();
        const generation = try bumpGeneration(self, principal.admin_id, now);
        try appendAudit(
            self,
            principal,
            request_id,
            if (action == .add) "user.group.add" else "user.group.remove",
            "user",
            user_id,
            now,
        );
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"user_id\":{d},\"group_id\":{d},\"action\":\"{s}\"}}",
            .{ generation, user_id, group_id, @tagName(action) },
        );
        errdefer allocatorFreeAndWipe(self.allocator, response_json);
        try recordIdempotency(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            200,
            response_json,
            now,
        );
        try transaction.commit();
        return .{
            .allocator = self.allocator,
            .status = 200,
            .json = response_json,
            .replayed = false,
        };
    }

    pub fn listTorrents(self: *Service, output: []u8) ![]const u8 {
        return self.listTorrentsPage(.{}, output);
    }

    fn listTorrentsPage(self: *Service, page: paging.Page, output: []u8) ![]const u8 {
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var query = try self.store.database.prepare(
            self.allocator,
            "SELECT t.id,t.info_hash,t.size_bytes,t.access,t.enabled," ++
                "t.upload_multiplier_bp,t.download_multiplier_bp," ++
                "sp.required_seed_seconds,sp.minimum_ratio_bp," ++
                "sp.completion_grace_seconds,sp.deadline_seconds," ++
                "sp.allowed_active_violations " ++
                "FROM torrents t LEFT JOIN torrent_seed_policies tsp " ++
                "ON tsp.torrent_id=t.id LEFT JOIN seed_policies sp " ++
                "ON sp.id=tsp.policy_id AND sp.enabled=1 " ++
                "WHERE t.id>?1 ORDER BY t.id LIMIT ?2;",
        );
        defer query.finalize();
        var rows = try PageRows.init(&query, page, .ascending);
        var writer = std.Io.Writer.fixed(output);
        try writer.writeAll("{\"ok\":true,\"torrents\":[");
        var first = true;
        while (try rows.next(&query, &writer, false)) {
            const hash = try query.columnBlob(1);
            if (hash.len != 20) return error.InvalidTorrentRecord;
            if (!first) try writer.writeByte(',');
            first = false;
            try writer.print(
                "{{\"id\":{d},\"info_hash\":\"{x}\",\"size_bytes\":{d}," ++
                    "\"access\":\"{s}\",\"configured_access\":\"{s}\"," ++
                    "\"enabled\":{s},\"upload_multiplier_bp\":{d}," ++
                    "\"download_multiplier_bp\":{d},\"seed_policy\":",
                .{
                    query.columnInt(0),
                    hash,
                    query.columnInt(2),
                    if (query.columnInt(4) == 0)
                        "denied"
                    else
                        try query.columnText(3),
                    try query.columnText(3),
                    if (query.columnInt(4) != 0) "true" else "false",
                    query.columnInt(5),
                    query.columnInt(6),
                },
            );
            if (query.columnIsNull(7)) {
                try writer.writeAll("null}");
            } else {
                try writer.print(
                    "{{\"required_seed_seconds\":{d}," ++
                        "\"minimum_ratio_bp\":{d}," ++
                        "\"completion_grace_seconds\":{d}," ++
                        "\"deadline_seconds\":{d}," ++
                        "\"allowed_active_violations\":{d}}}}}",
                    .{
                        query.columnInt(7),
                        query.columnInt(8),
                        query.columnInt(9),
                        query.columnInt(10),
                        query.columnInt(11),
                    },
                );
            }
        }
        try rows.finish(&writer);
        return writer.buffered();
    }

    pub fn showTorrent(
        self: *Service,
        identifier: []const u8,
        output: []u8,
    ) ![]const u8 {
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        const torrent_id = try resolveTorrentIdentifier(self, identifier);
        var query = try self.store.database.prepare(
            self.allocator,
            "SELECT t.id,t.info_hash,t.size_bytes,t.access,t.enabled," ++
                "t.completed_total,t.upload_multiplier_bp," ++
                "t.download_multiplier_bp,t.created_at,t.updated_at," ++
                "sp.required_seed_seconds,sp.minimum_ratio_bp," ++
                "sp.completion_grace_seconds,sp.deadline_seconds," ++
                "sp.allowed_active_violations " ++
                "FROM torrents t LEFT JOIN torrent_seed_policies tsp " ++
                "ON tsp.torrent_id=t.id LEFT JOIN seed_policies sp " ++
                "ON sp.id=tsp.policy_id AND sp.enabled=1 WHERE t.id=?1;",
        );
        defer query.finalize();
        try query.bindInt(1, torrent_id);
        if (try query.step() != .row) return error.NamedObjectNotFound;
        const hash = try query.columnBlob(1);
        if (hash.len != 20) return error.InvalidTorrentRecord;
        var writer = std.Io.Writer.fixed(output);
        try writer.print(
            "{{\"ok\":true,\"torrent\":{{\"id\":{d}," ++
                "\"info_hash\":\"{x}\",\"size_bytes\":{d}," ++
                "\"access\":\"{s}\",\"configured_access\":\"{s}\"," ++
                "\"enabled\":{s},\"completed_total\":{d}," ++
                "\"upload_multiplier_bp\":{d}," ++
                "\"download_multiplier_bp\":{d},\"created_at\":{d}," ++
                "\"updated_at\":{d},\"groups\":[",
            .{
                query.columnInt(0),
                hash,
                query.columnInt(2),
                if (query.columnInt(4) == 0)
                    "denied"
                else
                    try query.columnText(3),
                try query.columnText(3),
                if (query.columnInt(4) != 0) "true" else "false",
                query.columnInt(5),
                query.columnInt(6),
                query.columnInt(7),
                query.columnInt(8),
                query.columnInt(9),
            },
        );
        var groups = try self.store.database.prepare(
            self.allocator,
            "SELECT g.id,g.name FROM torrent_groups tg " ++
                "JOIN tracker_groups g ON g.id=tg.group_id " ++
                "WHERE tg.torrent_id=?1 ORDER BY g.id LIMIT 100;",
        );
        defer groups.finalize();
        try groups.bindInt(1, torrent_id);
        var first = true;
        while (try groups.step() == .row) {
            if (!first) try writer.writeByte(',');
            first = false;
            try writer.print(
                "{{\"id\":{d},\"name\":{f}}}",
                .{
                    groups.columnInt(0),
                    std.json.fmt(try groups.columnText(1), .{}),
                },
            );
        }
        try writer.writeAll("],\"seed_policy\":");
        if (query.columnIsNull(10)) {
            try writer.writeAll("null}}");
        } else {
            try writer.print(
                "{{\"required_seed_seconds\":{d}," ++
                    "\"minimum_ratio_bp\":{d}," ++
                    "\"completion_grace_seconds\":{d}," ++
                    "\"deadline_seconds\":{d}," ++
                    "\"allowed_active_violations\":{d}",
                .{
                    query.columnInt(10),
                    query.columnInt(11),
                    query.columnInt(12),
                    query.columnInt(13),
                    query.columnInt(14),
                },
            );
            try writer.writeAll("}}}");
        }
        return writer.buffered();
    }

    pub fn addTorrent(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        info_hash_hex: []const u8,
        size_bytes: u64,
        access: TorrentAccess,
        now: i64,
    ) !MutationResponse {
        const info_hash = try policy.decodeHex(20, info_hash_hex);
        if (size_bytes > std.math.maxInt(i64)) return error.InvalidTorrentSize;
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        var insert = try self.store.database.prepare(
            self.allocator,
            "INSERT INTO torrents(" ++
                "info_hash,size_bytes,access,enabled,created_at,updated_at" ++
                ") VALUES(?1,?2,?3,?4,?5,?5);",
        );
        defer insert.finalize();
        try insert.bindBlob(1, &info_hash);
        try insert.bindInt(2, @intCast(size_bytes));
        try insert.bindText(
            3,
            if (access == .private) "private" else "public",
        );
        try insert.bindInt(4, if (access == .denied) 0 else 1);
        try insert.bindInt(5, now);
        try insert.stepDone();
        const torrent_id = self.store.database.lastInsertRowId();
        const generation = try bumpGeneration(self, principal.admin_id, now);
        try appendAudit(
            self,
            principal,
            request_id,
            "torrent.add",
            "torrent",
            torrent_id,
            now,
        );
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"torrent\":{{\"id\":{d},\"info_hash\":\"{s}\",\"access\":\"{s}\"}}}}",
            .{ generation, torrent_id, info_hash_hex, @tagName(access) },
        );
        errdefer allocatorFreeAndWipe(self.allocator, response_json);
        try recordIdempotency(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            201,
            response_json,
            now,
        );
        try transaction.commit();
        return .{
            .allocator = self.allocator,
            .status = 201,
            .json = response_json,
            .replayed = false,
        };
    }

    pub fn setTorrentAccess(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        info_hash_hex: []const u8,
        access: TorrentAccess,
        now: i64,
    ) !MutationResponse {
        const info_hash = try policy.decodeHex(20, info_hash_hex);
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        const torrent_id = try findTorrentId(self, info_hash);
        var update = try self.store.database.prepare(
            self.allocator,
            if (access == .denied)
                "UPDATE torrents SET enabled=0,updated_at=?2 WHERE id=?1;"
            else
                "UPDATE torrents SET access=?3,enabled=1,updated_at=?2 " ++
                    "WHERE id=?1;",
        );
        defer update.finalize();
        try update.bindInt(1, torrent_id);
        try update.bindInt(2, now);
        if (access != .denied)
            try update.bindText(3, @tagName(access));
        try update.stepDone();
        return finishTorrentMutation(
            self,
            &transaction,
            principal,
            request_id,
            request_digest,
            "torrent.access.set",
            torrent_id,
            access,
            now,
        );
    }

    pub fn removeTorrent(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        identifier: []const u8,
        now: i64,
    ) !MutationResponse {
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        const torrent_id = try resolveTorrentIdentifier(self, identifier);
        var update = try self.store.database.prepare(
            self.allocator,
            "UPDATE torrents SET enabled=0,updated_at=?2 WHERE id=?1;",
        );
        defer update.finalize();
        try update.bindInt(1, torrent_id);
        try update.bindInt(2, now);
        try update.stepDone();
        const generation = try bumpGeneration(self, principal.admin_id, now);
        try appendAudit(
            self,
            principal,
            request_id,
            "torrent.remove",
            "torrent",
            torrent_id,
            now,
        );
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"torrent_id\":{d}," ++
                "\"enabled\":false,\"access\":\"denied\"}}",
            .{ generation, torrent_id },
        );
        errdefer allocatorFreeAndWipe(self.allocator, response_json);
        try recordIdempotency(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            200,
            response_json,
            now,
        );
        try transaction.commit();
        return .{
            .allocator = self.allocator,
            .status = 200,
            .json = response_json,
            .replayed = false,
        };
    }

    pub fn setTorrentGroup(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        info_hash_hex: []const u8,
        group_name: []const u8,
        action: MembershipAction,
        now: i64,
    ) !MutationResponse {
        const info_hash = try policy.decodeHex(20, info_hash_hex);
        try validateDisplayName(group_name);
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        const torrent_id = try findTorrentId(self, info_hash);
        const group_id = try findNamedId(
            self,
            "SELECT id FROM tracker_groups WHERE name=?1 AND enabled=1;",
            group_name,
        );
        var mutation = try self.store.database.prepare(
            self.allocator,
            switch (action) {
                .add => "INSERT INTO torrent_groups(torrent_id,group_id) " ++
                    "VALUES(?1,?2);",
                .remove => "DELETE FROM torrent_groups " ++
                    "WHERE torrent_id=?1 AND group_id=?2;",
            },
        );
        defer mutation.finalize();
        try mutation.bindInt(1, torrent_id);
        try mutation.bindInt(2, group_id);
        try mutation.stepDone();
        const generation = try bumpGeneration(self, principal.admin_id, now);
        try appendAudit(
            self,
            principal,
            request_id,
            if (action == .add)
                "torrent.group.add"
            else
                "torrent.group.remove",
            "torrent",
            torrent_id,
            now,
        );
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"torrent_id\":{d},\"group_id\":{d},\"action\":\"{s}\"}}",
            .{ generation, torrent_id, group_id, @tagName(action) },
        );
        errdefer allocatorFreeAndWipe(self.allocator, response_json);
        try recordIdempotency(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            200,
            response_json,
            now,
        );
        try transaction.commit();
        return .{
            .allocator = self.allocator,
            .status = 200,
            .json = response_json,
            .replayed = false,
        };
    }

    pub fn setTorrentMultipliers(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        info_hash_hex: []const u8,
        upload_bp: u32,
        download_bp: u32,
        now: i64,
    ) !MutationResponse {
        const info_hash = try policy.decodeHex(20, info_hash_hex);
        if (upload_bp > 1_000_000 or download_bp > 1_000_000)
            return error.InvalidMultiplier;
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        const torrent_id = try findTorrentId(self, info_hash);
        var update = try self.store.database.prepare(
            self.allocator,
            "UPDATE torrents SET upload_multiplier_bp=?2," ++
                "download_multiplier_bp=?3,updated_at=?4 WHERE id=?1;",
        );
        defer update.finalize();
        try update.bindInt(1, torrent_id);
        try update.bindInt(2, upload_bp);
        try update.bindInt(3, download_bp);
        try update.bindInt(4, now);
        try update.stepDone();
        const generation = try bumpGeneration(self, principal.admin_id, now);
        try appendAudit(
            self,
            principal,
            request_id,
            "torrent.multiplier.set",
            "torrent",
            torrent_id,
            now,
        );
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"torrent_id\":{d},\"upload_multiplier_bp\":{d},\"download_multiplier_bp\":{d}}}",
            .{ generation, torrent_id, upload_bp, download_bp },
        );
        errdefer allocatorFreeAndWipe(self.allocator, response_json);
        try recordIdempotency(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            200,
            response_json,
            now,
        );
        try transaction.commit();
        return .{
            .allocator = self.allocator,
            .status = 200,
            .json = response_json,
            .replayed = false,
        };
    }

    pub fn setTorrentSeedPolicy(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        info_hash_hex: []const u8,
        required_seed_seconds: u64,
        minimum_ratio_bp: u32,
        completion_grace_seconds: u64,
        deadline_seconds: u64,
        allowed_active_violations: u32,
        now: i64,
    ) !MutationResponse {
        const info_hash = try policy.decodeHex(20, info_hash_hex);
        if (required_seed_seconds > std.math.maxInt(i64) or
            completion_grace_seconds > std.math.maxInt(i64) or
            deadline_seconds > std.math.maxInt(i64))
            return error.InvalidSeedPolicy;
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        const torrent_id = try findTorrentId(self, info_hash);
        var existing = try self.store.database.prepare(
            self.allocator,
            "SELECT policy_id FROM torrent_seed_policies " ++
                "WHERE torrent_id=?1;",
        );
        defer existing.finalize();
        try existing.bindInt(1, torrent_id);
        const policy_id = if (try existing.step() == .row) existing_id: {
            const id = existing.columnInt(0);
            var update = try self.store.database.prepare(
                self.allocator,
                "UPDATE seed_policies SET required_seed_seconds=?2," ++
                    "minimum_ratio_bp=?3,completion_grace_seconds=?4," ++
                    "deadline_seconds=?5,allowed_active_violations=?6," ++
                    "enabled=1 WHERE id=?1;",
            );
            defer update.finalize();
            try update.bindInt(1, id);
            try update.bindInt(2, @intCast(required_seed_seconds));
            try update.bindInt(3, minimum_ratio_bp);
            try update.bindInt(4, @intCast(completion_grace_seconds));
            try update.bindInt(5, @intCast(deadline_seconds));
            try update.bindInt(6, allowed_active_violations);
            try update.stepDone();
            break :existing_id id;
        } else new_id: {
            const name = try std.fmt.allocPrint(
                self.allocator,
                "torrent:{s}",
                .{info_hash_hex},
            );
            defer self.allocator.free(name);
            var insert = try self.store.database.prepare(
                self.allocator,
                "INSERT INTO seed_policies(" ++
                    "name,required_seed_seconds,minimum_ratio_bp," ++
                    "completion_grace_seconds,deadline_seconds," ++
                    "allowed_active_violations" ++
                    ") VALUES(?1,?2,?3,?4,?5,?6);",
            );
            defer insert.finalize();
            try insert.bindText(1, name);
            try insert.bindInt(2, @intCast(required_seed_seconds));
            try insert.bindInt(3, minimum_ratio_bp);
            try insert.bindInt(4, @intCast(completion_grace_seconds));
            try insert.bindInt(5, @intCast(deadline_seconds));
            try insert.bindInt(6, allowed_active_violations);
            try insert.stepDone();
            const id = self.store.database.lastInsertRowId();
            var map = try self.store.database.prepare(
                self.allocator,
                "INSERT INTO torrent_seed_policies(torrent_id,policy_id) " ++
                    "VALUES(?1,?2);",
            );
            defer map.finalize();
            try map.bindInt(1, torrent_id);
            try map.bindInt(2, id);
            try map.stepDone();
            break :new_id id;
        };
        const generation = try bumpGeneration(self, principal.admin_id, now);
        try appendAudit(
            self,
            principal,
            request_id,
            "torrent.seed-policy.set",
            "torrent",
            torrent_id,
            now,
        );
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"torrent_id\":{d}," ++
                "\"seed_policy\":{{\"id\":{d},\"required_seed_seconds\":{d}," ++
                "\"minimum_ratio_bp\":{d},\"completion_grace_seconds\":{d}," ++
                "\"deadline_seconds\":{d},\"allowed_active_violations\":{d}}}}}",
            .{
                generation,
                torrent_id,
                policy_id,
                required_seed_seconds,
                minimum_ratio_bp,
                completion_grace_seconds,
                deadline_seconds,
                allowed_active_violations,
            },
        );
        errdefer allocatorFreeAndWipe(self.allocator, response_json);
        try recordIdempotency(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            200,
            response_json,
            now,
        );
        try transaction.commit();
        return .{
            .allocator = self.allocator,
            .status = 200,
            .json = response_json,
            .replayed = false,
        };
    }

    pub fn listBans(self: *Service, output: []u8) ![]const u8 {
        return self.listBansPage(.{}, output);
    }

    fn listBansPage(self: *Service, page: paging.Page, output: []u8) ![]const u8 {
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var query = try self.store.database.prepare(
            self.allocator,
            "SELECT id,subject_type,subject_value,starts_at,expires_at," ++
                "enabled,reason,created_by,created_at FROM bans " ++
                "WHERE id>?1 ORDER BY id LIMIT ?2;",
        );
        defer query.finalize();
        var rows = try PageRows.init(&query, page, .ascending);
        var writer = std.Io.Writer.fixed(output);
        try writer.writeAll("{\"ok\":true,\"bans\":[");
        var first = true;
        while (try rows.next(&query, &writer, false)) {
            if (!first) try writer.writeByte(',');
            first = false;
            const kind = std.meta.stringToEnum(
                BanSubjectType,
                try query.columnText(1),
            ) orelse return error.InvalidDatabaseEnum;
            var subject_buffer: [192]u8 = undefined;
            const subject = try renderBanSubject(
                &subject_buffer,
                kind,
                try query.columnBlob(2),
            );
            try writer.print(
                "{{\"id\":{d},\"subject_type\":\"{s}\",\"subject\":",
                .{ query.columnInt(0), @tagName(kind) },
            );
            try std.json.Stringify.value(subject, .{}, &writer);
            try writer.print(",\"starts_at\":{d},\"expires_at\":", .{
                query.columnInt(3),
            });
            if (query.columnIsNull(4))
                try writer.writeAll("null")
            else
                try writer.print("{d}", .{query.columnInt(4)});
            try writer.print(",\"enabled\":{s},\"reason\":", .{
                if (query.columnInt(5) == 1) "true" else "false",
            });
            try std.json.Stringify.value(
                try query.columnText(6),
                .{},
                &writer,
            );
            try writer.print(
                ",\"created_by\":{d},\"created_at\":{d}}}",
                .{ query.columnInt(7), query.columnInt(8) },
            );
        }
        try rows.finish(&writer);
        return writer.buffered();
    }

    pub fn addBan(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        requested_type: BanSubjectType,
        subject: []const u8,
        reason: []const u8,
        expires_in_seconds: ?u64,
        now: i64,
    ) !MutationResponse {
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        try validateReason(reason);
        const expires_at = try expirationFromDuration(
            now,
            expires_in_seconds,
        );
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        const canonical = try canonicalBanSubject(
            self,
            requested_type,
            subject,
        );
        var duplicate = try self.store.database.prepare(
            self.allocator,
            "SELECT id FROM bans WHERE subject_type=?1 AND subject_value=?2 " ++
                "AND enabled=1 AND (expires_at IS NULL OR expires_at>?3);",
        );
        defer duplicate.finalize();
        try duplicate.bindText(1, @tagName(canonical.kind));
        try duplicate.bindBlob(2, canonical.value());
        try duplicate.bindInt(3, now);
        if (try duplicate.step() == .row) return error.BanAlreadyExists;
        var insert = try self.store.database.prepare(
            self.allocator,
            "INSERT INTO bans(subject_type,subject_value,starts_at," ++
                "expires_at,reason,created_by,created_at) " ++
                "VALUES(?1,?2,?3,?4,?5,?6,?3);",
        );
        defer insert.finalize();
        try insert.bindText(1, @tagName(canonical.kind));
        try insert.bindBlob(2, canonical.value());
        try insert.bindInt(3, now);
        if (expires_at) |value|
            try insert.bindInt(4, value)
        else
            try insert.bindNull(4);
        try insert.bindText(5, reason);
        try insert.bindInt(6, principal.admin_id);
        try insert.stepDone();
        const ban_id = self.store.database.lastInsertRowId();
        return finishSimpleMutation(
            self,
            &transaction,
            principal,
            request_id,
            request_digest,
            "ban.add",
            "ban",
            ban_id,
            201,
            now,
        );
    }

    pub fn removeBan(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        ban_id: u64,
        now: i64,
    ) !MutationResponse {
        if (ban_id == 0 or ban_id > std.math.maxInt(i64))
            return error.InvalidBanId;
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        var exists = try self.store.database.prepare(
            self.allocator,
            "SELECT id FROM bans WHERE id=?1 AND enabled=1;",
        );
        defer exists.finalize();
        try exists.bindInt(1, @intCast(ban_id));
        if (try exists.step() != .row) return error.BanNotFound;
        var update = try self.store.database.prepare(
            self.allocator,
            "UPDATE bans SET enabled=0 WHERE id=?1;",
        );
        defer update.finalize();
        try update.bindInt(1, @intCast(ban_id));
        try update.stepDone();
        return finishSimpleMutation(
            self,
            &transaction,
            principal,
            request_id,
            request_digest,
            "ban.remove",
            "ban",
            @intCast(ban_id),
            200,
            now,
        );
    }

    pub fn listClientRules(self: *Service, output: []u8) ![]const u8 {
        return self.listClientRulesPage(.{}, output);
    }

    fn listClientRulesPage(self: *Service, page: paging.Page, output: []u8) ![]const u8 {
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var query = try self.store.database.prepare(
            self.allocator,
            "SELECT id,action,peer_id_prefix,user_agent_pattern," ++
                "starts_at,expires_at,reason FROM client_rules " ++
                "WHERE id>?1 ORDER BY id LIMIT ?2;",
        );
        defer query.finalize();
        var rows = try PageRows.init(&query, page, .ascending);
        var writer = std.Io.Writer.fixed(output);
        try writer.writeAll("{\"ok\":true,\"client_rules\":[");
        var first = true;
        while (try rows.next(&query, &writer, false)) {
            if (!first) try writer.writeByte(',');
            first = false;
            try writer.print(
                "{{\"id\":{d},\"action\":\"{s}\",\"peer_id_prefix_hex\":",
                .{ query.columnInt(0), try query.columnText(1) },
            );
            if (query.columnIsNull(2)) {
                try writer.writeAll("null");
            } else {
                const prefix = try query.columnBlob(2);
                var hex_buffer: [40]u8 = undefined;
                var hex_writer = std.Io.Writer.fixed(&hex_buffer);
                try writeHex(&hex_writer, prefix);
                const encoded = hex_writer.buffered();
                try std.json.Stringify.value(
                    encoded,
                    .{},
                    &writer,
                );
            }
            try writer.writeAll(",\"user_agent_pattern\":");
            if (query.columnIsNull(3))
                try writer.writeAll("null")
            else
                try std.json.Stringify.value(
                    try query.columnText(3),
                    .{},
                    &writer,
                );
            try writer.print(",\"starts_at\":{d},\"expires_at\":", .{
                query.columnInt(4),
            });
            if (query.columnIsNull(5))
                try writer.writeAll("null")
            else
                try writer.print("{d}", .{query.columnInt(5)});
            try writer.writeAll(",\"reason\":");
            try std.json.Stringify.value(
                try query.columnText(6),
                .{},
                &writer,
            );
            try writer.writeByte('}');
        }
        try rows.finish(&writer);
        return writer.buffered();
    }

    pub fn addClientRule(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        action: ClientRuleAction,
        peer_id_prefix: ?[]const u8,
        user_agent_pattern: ?[]const u8,
        reason: []const u8,
        expires_in_seconds: ?u64,
        now: i64,
    ) !MutationResponse {
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        try validateClientRule(peer_id_prefix, user_agent_pattern);
        try validateReason(reason);
        const expires_at = try expirationFromDuration(
            now,
            expires_in_seconds,
        );
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        var insert = try self.store.database.prepare(
            self.allocator,
            "INSERT INTO client_rules(action,peer_id_prefix," ++
                "user_agent_pattern,starts_at,expires_at,reason) " ++
                "VALUES(?1,?2,?3,?4,?5,?6);",
        );
        defer insert.finalize();
        try insert.bindText(1, @tagName(action));
        if (peer_id_prefix) |value|
            try insert.bindBlob(2, value)
        else
            try insert.bindNull(2);
        if (user_agent_pattern) |value|
            try insert.bindText(3, value)
        else
            try insert.bindNull(3);
        try insert.bindInt(4, now);
        if (expires_at) |value|
            try insert.bindInt(5, value)
        else
            try insert.bindNull(5);
        try insert.bindText(6, reason);
        try insert.stepDone();
        const rule_id = self.store.database.lastInsertRowId();
        return finishSimpleMutation(
            self,
            &transaction,
            principal,
            request_id,
            request_digest,
            "client-rule.add",
            "client_rule",
            rule_id,
            201,
            now,
        );
    }

    pub fn removeClientRule(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        rule_id: u64,
        now: i64,
    ) !MutationResponse {
        if (rule_id == 0 or rule_id > std.math.maxInt(i64))
            return error.InvalidClientRuleId;
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        var transaction = try control_store.Transaction.begin(
            &self.store.database,
            self.allocator,
        );
        defer transaction.deinit();
        if (try findIdempotencyLocked(
            self,
            principal.admin_id,
            request_id,
            request_digest,
            now,
        )) |stored| {
            if (stored.conflict) return error.IdempotencyConflict;
            return .{
                .allocator = self.allocator,
                .status = stored.response_code,
                .json = stored.response_json,
                .replayed = true,
            };
        }
        var exists = try self.store.database.prepare(
            self.allocator,
            "SELECT id FROM client_rules WHERE id=?1;",
        );
        defer exists.finalize();
        try exists.bindInt(1, @intCast(rule_id));
        if (try exists.step() != .row) return error.ClientRuleNotFound;
        var remove = try self.store.database.prepare(
            self.allocator,
            "DELETE FROM client_rules WHERE id=?1;",
        );
        defer remove.finalize();
        try remove.bindInt(1, @intCast(rule_id));
        try remove.stepDone();
        return finishSimpleMutation(
            self,
            &transaction,
            principal,
            request_id,
            request_digest,
            "client-rule.remove",
            "client_rule",
            @intCast(rule_id),
            200,
            now,
        );
    }
};

const CanonicalBanSubject = struct {
    kind: BanSubjectType,
    bytes: [20]u8 = @splat(0),
    length: u8,

    fn value(self: *const CanonicalBanSubject) []const u8 {
        return self.bytes[0..self.length];
    }
};

fn canonicalBanSubject(
    self: *Service,
    requested_type: BanSubjectType,
    subject: []const u8,
) !CanonicalBanSubject {
    if (subject.len == 0) return error.InvalidBanSubject;
    var result: CanonicalBanSubject = .{
        .kind = requested_type,
        .length = 0,
    };
    switch (requested_type) {
        .user => {
            try validateDisplayName(subject);
            const id = try findNamedId(
                self,
                "SELECT id FROM users WHERE name=?1 AND state<>'deleted';",
                subject,
            );
            if (id <= 0) return error.InvalidBanSubject;
            std.mem.writeInt(u64, result.bytes[0..8], @intCast(id), .big);
            result.length = 8;
        },
        .credential => {
            const id = std.fmt.parseInt(u64, subject, 10) catch
                return error.InvalidBanSubject;
            if (id == 0 or id > std.math.maxInt(i64))
                return error.InvalidBanSubject;
            var query = try self.store.database.prepare(
                self.allocator,
                "SELECT id FROM tracker_credentials WHERE id=?1;",
            );
            defer query.finalize();
            try query.bindInt(1, @intCast(id));
            if (try query.step() != .row) return error.NamedObjectNotFound;
            std.mem.writeInt(u64, result.bytes[0..8], id, .big);
            result.length = 8;
        },
        .torrent => {
            const hash = policy.decodeHex(20, subject) catch
                return error.InvalidBanSubject;
            _ = try findTorrentId(self, hash);
            @memcpy(result.bytes[0..20], &hash);
            result.length = 20;
        },
        .client => {
            if (subject.len > 20) return error.InvalidBanSubject;
            for (subject) |byte| {
                if (byte < 0x21 or byte > 0x7e)
                    return error.InvalidBanSubject;
            }
            @memcpy(result.bytes[0..subject.len], subject);
            result.length = @intCast(subject.len);
        },
        .ip, .prefix => {
            const slash = std.mem.findScalar(u8, subject, '/');
            if (requested_type == .prefix and slash == null)
                return error.InvalidBanSubject;
            const address_text = if (slash) |index|
                subject[0..index]
            else
                subject;
            if (address_text.len == 0) return error.InvalidBanSubject;
            const parsed = std.Io.net.IpAddress.parse(
                address_text,
                0,
            ) catch return error.InvalidBanSubject;
            var prefix: ?u8 = if (slash) |index|
                std.fmt.parseInt(u8, subject[index + 1 ..], 10) catch
                    return error.InvalidBanSubject
            else
                null;
            const canonical = switch (parsed) {
                .ip4 => parsed,
                .ip6 => |ip6| if (std.Io.net.Ip4Address.fromIp6(ip6)) |ip4| blk: {
                    if (prefix) |bits| {
                        if (bits < 96) return error.InvalidBanSubject;
                        prefix = bits - 96;
                    }
                    break :blk std.Io.net.IpAddress{ .ip4 = ip4 };
                } else parsed,
            };
            switch (canonical) {
                .ip4 => |ip4| {
                    const bits = prefix orelse 32;
                    if (bits > 32) return error.InvalidBanSubject;
                    if (prefix == null and requested_type == .ip) {
                        result.kind = .ip;
                        @memcpy(result.bytes[0..4], &ip4.bytes);
                        result.length = 4;
                    } else {
                        result.kind = .prefix;
                        result.bytes[0] = 4;
                        result.bytes[1] = bits;
                        @memcpy(result.bytes[2..6], &ip4.bytes);
                        maskHostBits(result.bytes[2..6], bits);
                        result.length = 6;
                    }
                },
                .ip6 => |ip6| {
                    const bits = prefix orelse 128;
                    if (bits > 128) return error.InvalidBanSubject;
                    if (prefix == null and requested_type == .ip) {
                        result.kind = .ip;
                        @memcpy(result.bytes[0..16], &ip6.bytes);
                        result.length = 16;
                    } else {
                        result.kind = .prefix;
                        result.bytes[0] = 6;
                        result.bytes[1] = bits;
                        @memcpy(result.bytes[2..18], &ip6.bytes);
                        maskHostBits(result.bytes[2..18], bits);
                        result.length = 18;
                    }
                },
            }
        },
    }
    return result;
}

fn maskHostBits(bytes: []u8, prefix_length: u8) void {
    const whole_bytes = prefix_length / 8;
    const remaining_bits = prefix_length % 8;
    if (remaining_bits != 0) {
        const mask: u8 = @as(u8, 0xff) << @intCast(8 - remaining_bits);
        bytes[whole_bytes] &= mask;
    }
    const zero_start: usize = whole_bytes +
        @as(usize, @intFromBool(remaining_bits != 0));
    @memset(bytes[zero_start..], 0);
}

fn renderBanSubject(
    output: []u8,
    kind: BanSubjectType,
    value: []const u8,
) ![]const u8 {
    var writer = std.Io.Writer.fixed(output);
    switch (kind) {
        .user, .credential => {
            if (value.len != 8) return error.InvalidDatabaseRecord;
            try writer.print("{d}", .{
                std.mem.readInt(u64, value[0..8], .big),
            });
        },
        .torrent, .client => try writeHex(&writer, value),
        .ip => switch (value.len) {
            4 => try writeIp4(&writer, value[0..4].*),
            16 => try writeIp6(&writer, value[0..16].*),
            else => return error.InvalidDatabaseRecord,
        },
        .prefix => {
            if (value.len == 6 and value[0] == 4 and value[1] <= 32) {
                try writeIp4(&writer, value[2..6].*);
            } else if (value.len == 18 and value[0] == 6 and
                value[1] <= 128)
            {
                try writeIp6(&writer, value[2..18].*);
            } else return error.InvalidDatabaseRecord;
            try writer.print("/{d}", .{value[1]});
        },
    }
    return writer.buffered();
}

fn writeIp4(writer: *std.Io.Writer, bytes: [4]u8) !void {
    try writer.print("{d}.{d}.{d}.{d}", .{
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
    });
}

fn writeIp6(writer: *std.Io.Writer, bytes: [16]u8) !void {
    for (0..8) |index| {
        if (index != 0) try writer.writeByte(':');
        try writer.print("{x}", .{
            std.mem.readInt(
                u16,
                bytes[index * 2 ..][0..2],
                .big,
            ),
        });
    }
}

fn writeHex(writer: *std.Io.Writer, bytes: []const u8) !void {
    const alphabet = "0123456789abcdef";
    for (bytes) |byte| {
        try writer.writeByte(alphabet[byte >> 4]);
        try writer.writeByte(alphabet[byte & 0x0f]);
    }
}

fn validateManagedLimits(limits: control_cache.PrincipalLimits) !void {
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
        return error.InvalidPrincipalLimits;
}

fn validateAnomalyPolicy(anomaly_policy: AnomalyPolicy) !void {
    if (anomaly_policy.maximum_upload_bytes_per_second >
        std.math.maxInt(i64) or
        anomaly_policy.maximum_download_bytes_per_second >
            std.math.maxInt(i64) or
        anomaly_policy.large_baseline_bytes > std.math.maxInt(i64) or
        anomaly_policy.identity_window_seconds < 60 or
        anomaly_policy.identity_window_seconds > 604_800 or
        anomaly_policy.maximum_keys_per_peer > 1_024 or
        anomaly_policy.maximum_sources_per_credential > 65_536 or
        anomaly_policy.retention_seconds < 86_400 or
        anomaly_policy.retention_seconds > 31_536_000)
        return error.InvalidAnomalyPolicy;
}

fn loadHeuristicPolicy(self: *Service) !HeuristicPolicy {
    var query = try self.store.database.prepare(
        self.allocator,
        "SELECT enabled,decay_interval_seconds,decay_points,maximum_score," ++
            "warn_threshold,throttle_threshold,hold_credit_threshold," ++
            "quarantine_threshold,restrict_leech_threshold," ++
            "response_duration_seconds,throttle_requests_per_second," ++
            "throttle_request_burst,throttle_minimum_interval_seconds " ++
            "FROM anomaly_response_policies WHERE id=1;",
    );
    defer query.finalize();
    if (try query.step() != .row) return error.HeuristicPolicyNotFound;
    var values: [12]u64 = undefined;
    for (1..13) |column| {
        const value = query.columnInt(@intCast(column));
        if (value < 0) return error.InvalidHeuristicPolicy;
        values[column - 1] = @intCast(value);
    }
    return .{
        .enabled = query.columnInt(0) != 0,
        .decay_interval_seconds = values[0],
        .decay_points = values[1],
        .maximum_score = values[2],
        .warn_threshold = values[3],
        .throttle_threshold = values[4],
        .hold_credit_threshold = values[5],
        .quarantine_threshold = values[6],
        .restrict_leech_threshold = values[7],
        .response_duration_seconds = values[8],
        .throttle_requests_per_second = std.math.cast(
            u32,
            values[9],
        ) orelse return error.InvalidHeuristicPolicy,
        .throttle_request_burst = std.math.cast(
            u32,
            values[10],
        ) orelse return error.InvalidHeuristicPolicy,
        .throttle_minimum_interval_seconds = std.math.cast(
            u32,
            values[11],
        ) orelse return error.InvalidHeuristicPolicy,
    };
}

fn validateHeuristicPolicy(value: HeuristicPolicy) !void {
    if (value.decay_interval_seconds < 60 or
        value.decay_interval_seconds > 604_800 or
        value.decay_points == 0 or value.decay_points > 1_000_000 or
        value.maximum_score == 0 or value.maximum_score > 1_000_000 or
        value.response_duration_seconds < 60 or
        value.response_duration_seconds > 604_800 or
        value.throttle_requests_per_second == 0 or
        value.throttle_requests_per_second > 1_000_000 or
        value.throttle_request_burst <
            value.throttle_requests_per_second or
        value.throttle_request_burst > 1_000_000 or
        value.throttle_minimum_interval_seconds == 0 or
        value.throttle_minimum_interval_seconds > 86_400)
        return error.InvalidHeuristicPolicy;
    var previous: u64 = 0;
    for ([_]u64{
        value.warn_threshold,
        value.throttle_threshold,
        value.hold_credit_threshold,
        value.quarantine_threshold,
        value.restrict_leech_threshold,
    }) |threshold| {
        if (threshold == 0) continue;
        if (threshold > value.maximum_score or threshold <= previous)
            return error.InvalidHeuristicPolicy;
        previous = threshold;
    }
}

const DecayedContribution = struct {
    score: u64,
    decayed_at: i64,
};

fn decayContribution(
    score: u64,
    decayed_at: i64,
    now: i64,
    interval: u64,
    points: u64,
) DecayedContribution {
    if (score == 0 or now <= decayed_at) return .{
        .score = score,
        .decayed_at = decayed_at,
    };
    const elapsed: u64 = @intCast(now - decayed_at);
    const intervals = elapsed / interval;
    if (intervals == 0) return .{
        .score = score,
        .decayed_at = decayed_at,
    };
    const deduction = std.math.mul(u64, intervals, points) catch
        std.math.maxInt(u64);
    const advanced = std.math.mul(u64, intervals, interval) catch elapsed;
    return .{
        .score = score -| deduction,
        .decayed_at = decayed_at + @as(i64, @intCast(@min(advanced, elapsed))),
    };
}

fn signedScoreDelta(before: u64, after: u64) i64 {
    std.debug.assert(before <= 1_000_000 and after <= 1_000_000);
    return if (after >= before)
        @intCast(after - before)
    else
        -@as(i64, @intCast(before - after));
}

fn loadUserAnomalyScore(self: *Service, user_id: i64) !u64 {
    var query = try self.store.database.prepare(
        self.allocator,
        "SELECT score FROM user_anomaly_scores WHERE user_id=?1;",
    );
    defer query.finalize();
    try query.bindInt(1, user_id);
    if (try query.step() == .done) return 0;
    const score = query.columnInt(0);
    if (score < 0 or score > 1_000_000)
        return error.InvalidAnomalyScoreRecord;
    return @intCast(score);
}

fn applyUserScoreDelta(
    self: *Service,
    user_id: i64,
    delta: i64,
    maximum_score: u64,
    now: i64,
) !void {
    const current = try loadUserAnomalyScore(self, user_id);
    const next: u64 = if (delta >= 0)
        @min(
            maximum_score,
            std.math.add(u64, current, @intCast(delta)) catch
                std.math.maxInt(u64),
        )
    else blk: {
        const magnitude: u64 = @intCast(-delta);
        if (magnitude > current) return error.InvalidAnomalyScoreAggregate;
        break :blk current - magnitude;
    };
    var update = try self.store.database.prepare(
        self.allocator,
        "INSERT INTO user_anomaly_scores(user_id,score,updated_at) " ++
            "VALUES(?1,?2,?3) ON CONFLICT(user_id) DO UPDATE SET " ++
            "score=excluded.score,updated_at=excluded.updated_at;",
    );
    defer update.finalize();
    try update.bindInt(1, user_id);
    try update.bindInt(2, @intCast(next));
    try update.bindInt(3, now);
    try update.stepDone();
}

fn updateContribution(
    self: *Service,
    candidate: DirtyScoreCandidate,
    score: u64,
    decayed_at: i64,
    now: i64,
) !void {
    var update = try self.store.database.prepare(
        self.allocator,
        "INSERT INTO anomaly_score_contributions(" ++
            "anomaly_id,user_id,score,scored_count,decayed_at,updated_at" ++
            ") VALUES(?1,?2,?3,?4,?5,?6) " ++
            "ON CONFLICT(anomaly_id) DO UPDATE SET score=excluded.score," ++
            "scored_count=excluded.scored_count," ++
            "decayed_at=excluded.decayed_at,updated_at=excluded.updated_at;",
    );
    defer update.finalize();
    try update.bindInt(1, candidate.anomaly_id);
    try update.bindInt(2, candidate.user_id);
    try update.bindInt(3, @intCast(score));
    try update.bindInt(4, @intCast(candidate.count));
    try update.bindInt(5, decayed_at);
    try update.bindInt(6, now);
    try update.stepDone();
    var clean = try self.store.database.prepare(
        self.allocator,
        "UPDATE anomalies SET score_dirty=0 WHERE id=?1;",
    );
    defer clean.finalize();
    try clean.bindInt(1, candidate.anomaly_id);
    try clean.stepDone();
}

fn noteTouched(
    touched: *[512]TouchedScore,
    count: *usize,
    user_id: i64,
    increased: bool,
) !void {
    for (touched[0..count.*]) |*entry| {
        if (entry.user_id != user_id) continue;
        entry.increased = entry.increased or increased;
        return;
    }
    if (count.* == touched.len) return error.TooManyTouchedScores;
    touched[count.*] = .{ .user_id = user_id, .increased = increased };
    count.* += 1;
}

fn responseLevel(
    policy_value: HeuristicPolicy,
    score: u64,
) HeuristicLevel {
    if (!policy_value.enabled) return .observe;
    if (policy_value.restrict_leech_threshold != 0 and
        score >= policy_value.restrict_leech_threshold)
        return .restrict_leech;
    if (policy_value.quarantine_threshold != 0 and
        score >= policy_value.quarantine_threshold)
        return .quarantine;
    if (policy_value.hold_credit_threshold != 0 and
        score >= policy_value.hold_credit_threshold)
        return .hold_credit;
    if (policy_value.throttle_threshold != 0 and
        score >= policy_value.throttle_threshold)
        return .throttle;
    if (policy_value.warn_threshold != 0 and
        score >= policy_value.warn_threshold)
        return .warn;
    return .observe;
}

fn loadHeuristicResponse(
    self: *Service,
    user_id: i64,
) !StoredHeuristicResponse {
    var query = try self.store.database.prepare(
        self.allocator,
        "SELECT level,expires_at FROM heuristic_responses WHERE user_id=?1;",
    );
    defer query.finalize();
    try query.bindInt(1, user_id);
    if (try query.step() == .done)
        return .{ .level = .observe, .expires_at = null };
    return .{
        .level = std.meta.stringToEnum(
            HeuristicLevel,
            try query.columnText(0),
        ) orelse return error.InvalidHeuristicResponse,
        .expires_at = if (query.columnIsNull(1))
            null
        else
            query.columnInt(1),
    };
}

fn updateHeuristicResponseScore(
    self: *Service,
    user_id: i64,
    score: u64,
    now: i64,
) !void {
    var update = try self.store.database.prepare(
        self.allocator,
        "UPDATE heuristic_responses SET score=?1,updated_at=?2 " ++
            "WHERE user_id=?3;",
    );
    defer update.finalize();
    try update.bindInt(1, @intCast(score));
    try update.bindInt(2, now);
    try update.bindInt(3, user_id);
    try update.stepDone();
}

fn storeHeuristicResponse(
    self: *Service,
    change: ResponseChange,
    duration_seconds: u64,
    generation: u64,
    now: i64,
) !void {
    const expires_at = if (change.level == .observe)
        null
    else
        std.math.add(
            i64,
            now,
            @intCast(duration_seconds),
        ) catch return error.TimestampOverflow;
    var update = try self.store.database.prepare(
        self.allocator,
        "INSERT INTO heuristic_responses(" ++
            "user_id,level,score,starts_at,expires_at," ++
            "policy_generation,updated_at" ++
            ") VALUES(?1,?2,?3,?4,?5,?6,?4) " ++
            "ON CONFLICT(user_id) DO UPDATE SET level=excluded.level," ++
            "score=excluded.score,starts_at=excluded.starts_at," ++
            "expires_at=excluded.expires_at," ++
            "policy_generation=excluded.policy_generation," ++
            "updated_at=excluded.updated_at;",
    );
    defer update.finalize();
    try update.bindInt(1, change.user_id);
    try update.bindText(2, @tagName(change.level));
    try update.bindInt(3, @intCast(change.score));
    try update.bindInt(4, now);
    if (expires_at) |value|
        try update.bindInt(5, value)
    else
        try update.bindNull(5);
    try update.bindInt(6, @intCast(generation));
    try update.stepDone();
}

fn appendSystemHeuristicAudit(
    self: *Service,
    user_id: i64,
    level: HeuristicLevel,
    score: u64,
    now: i64,
) !void {
    var audit = try self.store.database.prepare(
        self.allocator,
        "INSERT INTO audit_log(" ++
            "occurred_at,admin_id,admin_token_id,operation,target_type," ++
            "target_id,success,detail_json" ++
            ") VALUES(?1,NULL,NULL,'heuristic.response.transition'," ++
            "'user',?2,1,json_object('level',?3,'score',?4));",
    );
    defer audit.finalize();
    try audit.bindInt(1, now);
    try audit.bindInt(2, user_id);
    try audit.bindText(3, @tagName(level));
    try audit.bindInt(4, @intCast(score));
    try audit.stepDone();
}

fn bindLimitFields(
    statement: *control_store.Statement,
    first: c_int,
    limits: control_cache.PrincipalLimits,
) !void {
    try statement.bindInt(first, limits.max_sessions);
    try statement.bindInt(first + 1, limits.max_leech_torrents);
    try statement.bindInt(first + 2, limits.max_seed_torrents);
    try statement.bindInt(first + 3, limits.max_sessions_per_torrent);
    try statement.bindInt(first + 4, limits.max_source_prefixes);
    try statement.bindInt(first + 5, limits.requests_per_second);
    try statement.bindInt(first + 6, limits.request_burst);
    try statement.bindInt(
        first + 7,
        limits.minimum_announce_interval_seconds,
    );
}

fn bindPrincipalLimits(
    statement: *control_store.Statement,
    first: c_int,
    user_id: i64,
    limits: control_cache.PrincipalLimits,
) !void {
    try statement.bindInt(first, user_id);
    try bindLimitFields(statement, first + 1, limits);
}

fn validateReason(reason: []const u8) !void {
    if (reason.len == 0 or reason.len > 512 or
        !std.unicode.utf8ValidateSlice(reason))
        return error.InvalidReason;
    for (reason) |byte| {
        if (byte < 0x20 or byte == 0x7f) return error.InvalidReason;
    }
}

fn validateAdjustment(
    upload_credit_delta: i64,
    download_charge_delta: i64,
    reason: []const u8,
) !void {
    if (upload_credit_delta == 0 and download_charge_delta == 0)
        return error.EmptyAdjustment;
    try validateReason(reason);
}

fn validateClientRule(
    peer_id_prefix: ?[]const u8,
    user_agent_pattern: ?[]const u8,
) !void {
    if (peer_id_prefix == null and user_agent_pattern == null)
        return error.InvalidClientRule;
    if (peer_id_prefix) |prefix| {
        if (prefix.len == 0 or prefix.len > 20)
            return error.InvalidClientRule;
        for (prefix) |byte| {
            if (byte < 0x21 or byte > 0x7e)
                return error.InvalidClientRule;
        }
    }
    if (user_agent_pattern) |pattern| {
        if (pattern.len == 0 or pattern.len > 128 or
            !std.unicode.utf8ValidateSlice(pattern))
            return error.InvalidClientRule;
        for (pattern) |byte| {
            if (byte < 0x20 or byte == 0x7f)
                return error.InvalidClientRule;
        }
    }
}

fn finishSimpleMutation(
    self: *Service,
    transaction: *control_store.Transaction,
    principal: AdminPrincipal,
    request_id: []const u8,
    request_digest: [32]u8,
    operation: []const u8,
    noun: []const u8,
    target_id: i64,
    status: u16,
    now: i64,
) !MutationResponse {
    const generation = try bumpGeneration(self, principal.admin_id, now);
    try appendAudit(
        self,
        principal,
        request_id,
        operation,
        noun,
        target_id,
        now,
    );
    const response_json = try std.fmt.allocPrint(
        self.allocator,
        "{{\"ok\":true,\"generation\":{d},\"{s}\":{{\"id\":{d}}}}}",
        .{ generation, noun, target_id },
    );
    errdefer allocatorFreeAndWipe(self.allocator, response_json);
    try recordIdempotency(
        self,
        principal.admin_id,
        request_id,
        request_digest,
        status,
        response_json,
        now,
    );
    try transaction.commit();
    return .{
        .allocator = self.allocator,
        .status = status,
        .json = response_json,
        .replayed = false,
    };
}

fn finishTorrentMutation(
    self: *Service,
    transaction: *control_store.Transaction,
    principal: AdminPrincipal,
    request_id: []const u8,
    request_digest: [32]u8,
    operation: []const u8,
    torrent_id: i64,
    access: TorrentAccess,
    now: i64,
) !MutationResponse {
    const generation = try bumpGeneration(self, principal.admin_id, now);
    try appendAudit(
        self,
        principal,
        request_id,
        operation,
        "torrent",
        torrent_id,
        now,
    );
    const response_json = try std.fmt.allocPrint(
        self.allocator,
        "{{\"ok\":true,\"generation\":{d},\"torrent_id\":{d},\"access\":\"{s}\"}}",
        .{ generation, torrent_id, @tagName(access) },
    );
    errdefer allocatorFreeAndWipe(self.allocator, response_json);
    try recordIdempotency(
        self,
        principal.admin_id,
        request_id,
        request_digest,
        200,
        response_json,
        now,
    );
    try transaction.commit();
    return .{
        .allocator = self.allocator,
        .status = 200,
        .json = response_json,
        .replayed = false,
    };
}

const StoredIdempotency = struct {
    conflict: bool,
    response_code: u16 = 0,
    response_json: []u8 = &.{},
};

fn findIdempotencyLocked(
    self: *Service,
    admin_id: i64,
    request_id: []const u8,
    request_digest: [32]u8,
    now: i64,
) !?StoredIdempotency {
    var query = try self.store.database.prepare(
        self.allocator,
        "SELECT request_digest,response_code,response_json " ++
            "FROM idempotency_results " ++
            "WHERE admin_id=?1 AND request_id=?2 AND expires_at>?3;",
    );
    defer query.finalize();
    try query.bindInt(1, admin_id);
    try query.bindText(2, request_id);
    try query.bindInt(3, now);
    if (try query.step() != .row) return null;
    const digest = try query.columnBlob(0);
    if (digest.len != 32) return error.InvalidIdempotencyRecord;
    if (!std.crypto.timing_safe.eql(
        [32]u8,
        digest[0..32].*,
        request_digest,
    )) return .{ .conflict = true };
    const code = query.columnInt(1);
    if (code < 100 or code > 599) return error.InvalidIdempotencyRecord;
    return .{
        .conflict = false,
        .response_code = @intCast(code),
        .response_json = try self.allocator.dupe(
            u8,
            try query.columnText(2),
        ),
    };
}

fn bumpGeneration(self: *Service, admin_id: i64, now: i64) !u64 {
    const current = try self.store.database.queryInt(
        self.allocator,
        "SELECT coalesce(max(generation),0) FROM settings;",
    );
    if (current < 0 or current == std.math.maxInt(i64))
        return error.GenerationOverflow;
    const next = current + 1;
    var statement = try self.store.database.prepare(
        self.allocator,
        "INSERT INTO settings(key,value,generation,updated_at,updated_by) " ++
            "VALUES('__control_generation','',?1,?2,?3) " ++
            "ON CONFLICT(key) DO UPDATE SET generation=excluded.generation," ++
            "updated_at=excluded.updated_at,updated_by=excluded.updated_by;",
    );
    defer statement.finalize();
    try statement.bindInt(1, next);
    try statement.bindInt(2, now);
    try statement.bindInt(3, admin_id);
    try statement.stepDone();
    return @intCast(next);
}

fn bumpSystemGeneration(self: *Service, now: i64) !u64 {
    const current = try self.store.database.queryInt(
        self.allocator,
        "SELECT coalesce(max(generation),0) FROM settings;",
    );
    if (current < 0 or current == std.math.maxInt(i64))
        return error.GenerationOverflow;
    const next = current + 1;
    var statement = try self.store.database.prepare(
        self.allocator,
        "INSERT INTO settings(key,value,generation,updated_at,updated_by) " ++
            "VALUES('__control_generation','',?1,?2,NULL) " ++
            "ON CONFLICT(key) DO UPDATE SET generation=excluded.generation," ++
            "updated_at=excluded.updated_at,updated_by=NULL;",
    );
    defer statement.finalize();
    try statement.bindInt(1, next);
    try statement.bindInt(2, now);
    try statement.stepDone();
    return @intCast(next);
}

fn appendSystemAudit(
    self: *Service,
    operation: []const u8,
    user_id: i64,
    now: i64,
) !void {
    var audit = try self.store.database.prepare(
        self.allocator,
        "INSERT INTO audit_log(" ++
            "occurred_at,admin_id,admin_token_id,operation,target_type," ++
            "target_id,success,detail_json" ++
            ") VALUES(?1,NULL,NULL,?2,'user',?3,1," ++
            "'{\"source\":\"ratio_policy\"}');",
    );
    defer audit.finalize();
    try audit.bindInt(1, now);
    try audit.bindText(2, operation);
    try audit.bindInt(3, user_id);
    try audit.stepDone();
}

fn setEvaluatorBusyTimeout(self: *Service, milliseconds: u32) !void {
    var buffer: [64]u8 = undefined;
    const sql = try std.fmt.bufPrint(
        &buffer,
        "PRAGMA busy_timeout={d};",
        .{milliseconds},
    );
    try self.store.database.exec(self.allocator, sql);
}

fn appendAudit(
    self: *Service,
    principal: AdminPrincipal,
    request_id: []const u8,
    operation: []const u8,
    target_type: []const u8,
    target_id: i64,
    now: i64,
) !void {
    var audit = try self.store.database.prepare(
        self.allocator,
        "INSERT INTO audit_log(" ++
            "occurred_at,admin_id,admin_token_id,operation,target_type," ++
            "target_id,request_id,remote_fingerprint,success,detail_json" ++
            ") VALUES(?1,?2,?3,?4,?5,?6,?7,?8,1,'{}');",
    );
    defer audit.finalize();
    try audit.bindInt(1, now);
    try audit.bindInt(2, principal.admin_id);
    try audit.bindInt(3, principal.token_id);
    try audit.bindText(4, operation);
    try audit.bindText(5, target_type);
    try audit.bindInt(6, target_id);
    try audit.bindText(7, request_id);
    if (principal.remote_fingerprint) |fingerprint|
        try audit.bindBlob(8, &fingerprint)
    else
        try audit.bindNull(8);
    try audit.stepDone();
}

fn appendAuditWithReason(
    self: *Service,
    principal: AdminPrincipal,
    request_id: []const u8,
    operation: []const u8,
    target_type: []const u8,
    target_id: i64,
    reason: []const u8,
    now: i64,
) !void {
    var audit = try self.store.database.prepare(
        self.allocator,
        "INSERT INTO audit_log(" ++
            "occurred_at,admin_id,admin_token_id,operation,target_type," ++
            "target_id,request_id,remote_fingerprint,success,detail_json" ++
            ") VALUES(?1,?2,?3,?4,?5,?6,?7,?8,1," ++
            "json_object('reason',?9));",
    );
    defer audit.finalize();
    try audit.bindInt(1, now);
    try audit.bindInt(2, principal.admin_id);
    try audit.bindInt(3, principal.token_id);
    try audit.bindText(4, operation);
    try audit.bindText(5, target_type);
    try audit.bindInt(6, target_id);
    try audit.bindText(7, request_id);
    if (principal.remote_fingerprint) |fingerprint|
        try audit.bindBlob(8, &fingerprint)
    else
        try audit.bindNull(8);
    try audit.bindText(9, reason);
    try audit.stepDone();
}

fn recordIdempotency(
    self: *Service,
    admin_id: i64,
    request_id: []const u8,
    request_digest: [32]u8,
    response_code: u16,
    response_json: []const u8,
    now: i64,
) !void {
    const expires = std.math.add(i64, now, 24 * 60 * 60) catch
        return error.TimestampOverflow;
    var statement = try self.store.database.prepare(
        self.allocator,
        "INSERT INTO idempotency_results(" ++
            "admin_id,request_id,request_digest,response_code,response_json," ++
            "created_at,expires_at) VALUES(?1,?2,?3,?4,?5,?6,?7);",
    );
    defer statement.finalize();
    try statement.bindInt(1, admin_id);
    try statement.bindText(2, request_id);
    try statement.bindBlob(3, &request_digest);
    try statement.bindInt(4, response_code);
    try statement.bindText(5, response_json);
    try statement.bindInt(6, now);
    try statement.bindInt(7, expires);
    try statement.stepDone();
}

fn validateDisplayName(name: []const u8) !void {
    if (name.len == 0 or name.len > 128 or
        !std.unicode.utf8ValidateSlice(name))
        return error.InvalidDisplayName;
    if (!std.mem.eql(u8, name, std.mem.trim(u8, name, " \t\r\n")))
        return error.InvalidDisplayName;
    for (name) |byte| {
        if (byte < 0x20 or byte == 0x7f) return error.InvalidDisplayName;
    }
}

fn validateSetting(key: []const u8, value: []const u8) !void {
    if (key.len == 0 or key.len > 64 or
        std.mem.eql(u8, key, "control.generation"))
        return error.InvalidSetting;
    if (key[0] == '.' or key[key.len - 1] == '.')
        return error.InvalidSetting;
    for (key) |byte| switch (byte) {
        'a'...'z', '0'...'9', '.', '_', '-' => {},
        else => return error.InvalidSetting,
    };
    if (value.len == 0 or value.len > 1024 or
        !std.unicode.utf8ValidateSlice(value))
        return error.InvalidSetting;
    for (value) |byte| {
        if (byte < 0x20 or byte == 0x7f) return error.InvalidSetting;
    }
}

fn findNamedId(
    self: *Service,
    sql: []const u8,
    name: []const u8,
) !i64 {
    var query = try self.store.database.prepare(self.allocator, sql);
    defer query.finalize();
    try query.bindText(1, name);
    if (try query.step() != .row) return error.NamedObjectNotFound;
    return query.columnInt(0);
}

fn findTorrentId(self: *Service, info_hash: [20]u8) !i64 {
    var query = try self.store.database.prepare(
        self.allocator,
        "SELECT id FROM torrents WHERE info_hash=?1;",
    );
    defer query.finalize();
    try query.bindBlob(1, &info_hash);
    if (try query.step() != .row) return error.NamedObjectNotFound;
    return query.columnInt(0);
}

fn resolveUserIdentifier(self: *Service, identifier: []const u8) !i64 {
    if (std.fmt.parseInt(i64, identifier, 10)) |user_id| {
        if (user_id <= 0) return error.InvalidUserIdentifier;
        var query = try self.store.database.prepare(
            self.allocator,
            "SELECT id FROM users WHERE id=?1;",
        );
        defer query.finalize();
        try query.bindInt(1, user_id);
        if (try query.step() != .row) return error.NamedObjectNotFound;
        return query.columnInt(0);
    } else |_| {}
    validateDisplayName(identifier) catch
        return error.InvalidUserIdentifier;
    return findNamedId(
        self,
        "SELECT id FROM users WHERE name=?1;",
        identifier,
    );
}

fn resolveTorrentIdentifier(self: *Service, identifier: []const u8) !i64 {
    if (identifier.len == 40) {
        const info_hash = policy.decodeHex(20, identifier) catch
            return error.InvalidTorrentIdentifier;
        return findTorrentId(self, info_hash);
    }
    const torrent_id = std.fmt.parseInt(i64, identifier, 10) catch
        return error.InvalidTorrentIdentifier;
    if (torrent_id <= 0) return error.InvalidTorrentIdentifier;
    var query = try self.store.database.prepare(
        self.allocator,
        "SELECT id FROM torrents WHERE id=?1;",
    );
    defer query.finalize();
    try query.bindInt(1, torrent_id);
    if (try query.step() != .row) return error.NamedObjectNotFound;
    return query.columnInt(0);
}

fn writeRatio(
    writer: *std.Io.Writer,
    numerator: i64,
    denominator: i64,
) !void {
    if (numerator < 0 or denominator < 0)
        return error.InvalidAccountingAggregate;
    try writer.print(
        "\"ratio\":{{\"unlimited\":{s},\"numerator\":{d}," ++
            "\"denominator\":{d}}}",
        .{
            if (denominator == 0) "true" else "false",
            numerator,
            denominator,
        },
    );
}

fn allocatorFreeAndWipe(
    allocator: std.mem.Allocator,
    bytes: []u8,
) void {
    @memset(bytes, 0);
    allocator.free(bytes);
}

fn validRequestId(value: []const u8) bool {
    if (value.len == 0 or value.len > 128) return false;
    for (value) |byte| {
        if (byte < 0x21 or byte > 0x7e) return false;
    }
    return true;
}

fn expirationFromDuration(now: i64, duration: ?u64) !?i64 {
    const seconds = duration orelse return null;
    if (seconds == 0 or seconds > std.math.maxInt(i64))
        return error.InvalidExpiration;
    return std.math.add(i64, now, @intCast(seconds)) catch
        return error.InvalidExpiration;
}

test "administrator authentication separates raw tokens from stored digests" {
    var store = try control_store.ControlStore.initialize(
        std.testing.allocator,
        ":memory:",
    );
    defer store.close();
    const raw = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" ++
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(raw, &digest, .{});
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "operator",
        digest,
        100,
    );
    var service: Service = .{
        .io = std.testing.io,
        .allocator = std.testing.allocator,
        .store = &store,
    };
    const principal = (try service.authenticate(raw, 101)).?;
    try std.testing.expectEqual(@as(i64, 1), principal.admin_id);
    try std.testing.expectEqualStrings("operator", principal.name());
    try std.testing.expect((try service.authenticate(
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" ++
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        101,
    )) == null);
    try std.testing.expect((try service.authenticate(raw, 99_999)) != null);

    try store.database.exec(
        std.testing.allocator,
        "UPDATE admin_tokens SET revoked_at=102;",
    );
    try std.testing.expect((try service.authenticate(raw, 103)) == null);
}

test "administrator creation is secret-safe and prevents total disablement" {
    var store = try control_store.ControlStore.initialize(
        std.testing.allocator,
        ":memory:",
    );
    defer store.close();
    const root_raw = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" ++
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    var root_digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(root_raw, &root_digest, .{});
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "root",
        root_digest,
        100,
    );
    var service: Service = .{
        .io = std.testing.io,
        .allocator = std.testing.allocator,
        .store = &store,
    };
    const principal = (try service.authenticate(root_raw, 101)).?;
    var created = try service.addAdmin(
        principal,
        "admin-add-operator",
        @splat(0x91),
        "operator",
        3600,
        200,
    );
    defer created.deinit();
    const marker = "\"value\":\"";
    const token_start = (std.mem.find(u8, created.json, marker) orelse
        return error.MissingOneTimeAdminToken) + marker.len;
    try std.testing.expect(created.json.len >= token_start + 64);
    var operator_raw: [64]u8 = undefined;
    @memcpy(&operator_raw, created.json[token_start..][0..64]);
    defer @memset(&operator_raw, 0);
    try std.testing.expect((try service.authenticate(&operator_raw, 201)) != null);
    const stored = try store.database.queryTextAlloc(
        std.testing.allocator,
        "SELECT response_json FROM idempotency_results " ++
            "WHERE request_id='admin-add-operator';",
    );
    defer std.testing.allocator.free(stored);
    try std.testing.expect(std.mem.find(u8, stored, "value") == null);
    var listed_buffer: [4096]u8 = undefined;
    const listed = try service.listAdminTokens(&listed_buffer);
    try std.testing.expect(std.mem.find(u8, listed, "digest") == null);
    try std.testing.expect(std.mem.find(u8, listed, "value") == null);

    var disabled = try service.setAdminState(
        principal,
        "admin-disable-operator",
        @splat(0x92),
        "operator",
        .disabled,
        202,
    );
    defer disabled.deinit();
    try std.testing.expect((try service.authenticate(&operator_raw, 203)) == null);
    try std.testing.expectError(
        error.LastEnabledAdmin,
        service.setAdminState(
            principal,
            "admin-disable-root",
            @splat(0x93),
            "root",
            .disabled,
            204,
        ),
    );
    var enabled = try service.setAdminState(
        principal,
        "admin-enable-operator",
        @splat(0x94),
        "operator",
        .enabled,
        205,
    );
    defer enabled.deinit();
    try std.testing.expect((try service.authenticate(&operator_raw, 206)) != null);
    var issued = try service.issueAdminToken(
        principal,
        "admin-token-issue",
        @splat(0x95),
        "operator",
        "automation",
        600,
        207,
    );
    defer issued.deinit();
    const issued_start = (std.mem.find(u8, issued.json, marker) orelse
        return error.MissingOneTimeAdminToken) + marker.len;
    var issued_raw: [64]u8 = undefined;
    @memcpy(&issued_raw, issued.json[issued_start..][0..64]);
    defer @memset(&issued_raw, 0);
    try std.testing.expect((try service.authenticate(&issued_raw, 208)) != null);
    const issued_id = try store.database.queryInt(
        std.testing.allocator,
        "SELECT max(id) FROM admin_tokens;",
    );
    var revoked = try service.revokeAdminToken(
        principal,
        "admin-token-revoke",
        @splat(0x96),
        @intCast(issued_id),
        209,
    );
    defer revoked.deinit();
    try std.testing.expect((try service.authenticate(&issued_raw, 210)) == null);
    var rotated = try service.rotateAdminToken(
        principal,
        "admin-token-rotate",
        @splat(0x97),
        2,
        211,
    );
    defer rotated.deinit();
    const rotated_start = (std.mem.find(u8, rotated.json, marker) orelse
        return error.MissingOneTimeAdminToken) + marker.len;
    var rotated_raw: [64]u8 = undefined;
    @memcpy(&rotated_raw, rotated.json[rotated_start..][0..64]);
    defer @memset(&rotated_raw, 0);
    try std.testing.expect((try service.authenticate(&operator_raw, 212)) == null);
    try std.testing.expect((try service.authenticate(&rotated_raw, 212)) != null);
    var disabled_again = try service.setAdminState(
        principal,
        "admin-disable-operator-again",
        @splat(0x98),
        "operator",
        .disabled,
        213,
    );
    defer disabled_again.deinit();
    try std.testing.expectError(
        error.LastLiveAdminToken,
        service.revokeAdminToken(
            principal,
            "admin-token-last-live",
            @splat(0x99),
            1,
            214,
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 1),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT admin_token_id FROM audit_log " ++
                "WHERE operation='admin.add';",
        ),
    );
}

test "idempotency lookup distinguishes replay from digest conflict" {
    var store = try control_store.ControlStore.initialize(
        std.testing.allocator,
        ":memory:",
    );
    defer store.close();
    const digest: [32]u8 = @splat(0x11);
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "operator",
        digest,
        100,
    );
    try store.database.exec(
        std.testing.allocator,
        "INSERT INTO idempotency_results(" ++
            "admin_id,request_id,request_digest,response_code,response_json," ++
            "created_at,expires_at) VALUES(" ++
            "1,'req-1',x'22222222222222222222222222222222" ++
            "22222222222222222222222222222222',201,'{\"ok\":true}',100,200);",
    );
    var service: Service = .{
        .io = std.testing.io,
        .allocator = std.testing.allocator,
        .store = &store,
    };
    var replay = try service.findIdempotency(
        1,
        "req-1",
        @splat(0x22),
        150,
    );
    defer replay.deinit(std.testing.allocator);
    try std.testing.expectEqual(
        @as(u16, 201),
        replay.replay.response_code,
    );
    try std.testing.expectEqualStrings(
        "{\"ok\":true}",
        replay.replay.response_json,
    );
    var conflict = try service.findIdempotency(
        1,
        "req-1",
        @splat(0x23),
        150,
    );
    defer conflict.deinit(std.testing.allocator);
    try std.testing.expect(conflict == .conflict);
    var expired = try service.findIdempotency(
        1,
        "req-1",
        @splat(0x22),
        201,
    );
    defer expired.deinit(std.testing.allocator);
    try std.testing.expect(expired == .miss);
}

test "ban and client-rule mutations are canonical transactional and publishable" {
    var store = try control_store.ControlStore.initialize(
        std.testing.allocator,
        ":memory:",
    );
    defer store.close();
    const admin_token: [32]u8 = @splat(0x31);
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "operator",
        admin_token,
        100,
    );
    try store.database.exec(
        std.testing.allocator,
        "INSERT INTO users(name,created_at) VALUES('alice',100);" ++
            "INSERT INTO tracker_credentials(" ++
            "user_id,scope,digest,created_at,not_before" ++
            ") VALUES(1,'http_tracker',zeroblob(32),100,100);" ++
            "INSERT INTO torrents(" ++
            "info_hash,size_bytes,access,created_at,updated_at" ++
            ") VALUES(zeroblob(20),1,'public',100,100);",
    );
    var service: Service = .{
        .io = std.testing.io,
        .allocator = std.testing.allocator,
        .store = &store,
    };
    var principal: AdminPrincipal = .{
        .admin_id = 1,
        .token_id = 1,
        .name_length = 8,
    };
    @memcpy(principal.name_buffer[0..8], "operator");

    var added = try service.addBan(
        principal,
        "ban-prefix-add",
        @splat(0x41),
        .ip,
        "::ffff:192.0.2.99/120",
        "test mapped-prefix normalization",
        3600,
        200,
    );
    defer added.deinit();
    try std.testing.expectEqual(@as(u16, 201), added.status);
    var replay = try service.addBan(
        principal,
        "ban-prefix-add",
        @splat(0x41),
        .user,
        "not-evaluated-on-replay",
        "not evaluated",
        null,
        201,
    );
    defer replay.deinit();
    try std.testing.expect(replay.replayed);
    try std.testing.expectError(
        error.IdempotencyConflict,
        service.addBan(
            principal,
            "ban-prefix-add",
            @splat(0x42),
            .user,
            "alice",
            "conflict",
            null,
            202,
        ),
    );
    var list_buffer: [8192]u8 = undefined;
    const listed = try service.listBans(&list_buffer);
    try std.testing.expect(std.mem.find(
        u8,
        listed,
        "\"subject_type\":\"prefix\"",
    ) != null);
    try std.testing.expect(std.mem.find(
        u8,
        listed,
        "\"subject\":\"192.0.2.0/24\"",
    ) != null);

    var rule = try service.addClientRule(
        principal,
        "client-rule-add",
        @splat(0x43),
        .deny,
        "-XX",
        "blocked client",
        "spoofable claim policy",
        null,
        203,
    );
    defer rule.deinit();
    var rule_list_buffer: [8192]u8 = undefined;
    const rules = try service.listClientRules(&rule_list_buffer);
    try std.testing.expect(std.mem.find(
        u8,
        rules,
        "\"peer_id_prefix_hex\":\"2d5858\"",
    ) != null);
    try std.testing.expect(std.mem.find(
        u8,
        rules,
        "\"user_agent_pattern\":\"blocked client\"",
    ) != null);

    var snapshot = try control_cache.Snapshot.build(
        std.testing.allocator,
        &store,
        204,
    );
    defer snapshot.deinit();
    var compiled = try @import("../core/access_policy.zig").Compiled.build(
        std.testing.allocator,
        &snapshot,
    );
    defer compiled.deinit();
    try std.testing.expect(!compiled.decide(.{
        .source = .{ .v4 = .{ 192, 0, 2, 15 } },
    }).allowed);
    var blocked_peer: [20]u8 = @splat(0);
    @memcpy(blocked_peer[0..3], "-XX");
    try std.testing.expect(!compiled.decide(.{
        .source = .{ .v4 = .{ 198, 51, 100, 1 } },
        .peer_id = blocked_peer,
        .user_agent = "BLOCKED CLIENT 1.0",
    }).allowed);

    var removed_rule = try service.removeClientRule(
        principal,
        "client-rule-remove",
        @splat(0x44),
        1,
        205,
    );
    defer removed_rule.deinit();
    var removed_ban = try service.removeBan(
        principal,
        "ban-prefix-remove",
        @splat(0x45),
        1,
        206,
    );
    defer removed_ban.deinit();
    try std.testing.expectEqual(
        @as(i64, 0),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM client_rules;",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 0),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM bans WHERE enabled=1;",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 4),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM audit_log WHERE operation IN (" ++
                "'ban.add','ban.remove','client-rule.add'," ++
                "'client-rule.remove');",
        ),
    );
}

test "service actions are audited idempotent and source attributed" {
    var store = try control_store.ControlStore.initialize(
        std.testing.allocator,
        ":memory:",
    );
    defer store.close();
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "operator",
        @splat(0x33),
        100,
    );
    var service: Service = .{
        .io = std.testing.io,
        .allocator = std.testing.allocator,
        .store = &store,
    };
    var principal: AdminPrincipal = .{
        .admin_id = 1,
        .token_id = 1,
        .remote_fingerprint = @splat(0xbb),
        .name_length = 8,
    };
    @memcpy(principal.name_buffer[0..8], "operator");
    var first = try service.recordServiceAction(
        principal,
        "service-reload",
        @splat(0x11),
        .reload,
        200,
    );
    defer first.deinit();
    try std.testing.expectEqual(@as(u16, 200), first.status);
    try std.testing.expect(!first.replayed);
    var replay = try service.recordServiceAction(
        principal,
        "service-reload",
        @splat(0x11),
        .reload,
        201,
    );
    defer replay.deinit();
    try std.testing.expect(replay.replayed);
    try std.testing.expectError(
        error.IdempotencyConflict,
        service.recordServiceAction(
            principal,
            "service-reload",
            @splat(0x12),
            .reload,
            202,
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 1),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM audit_log " ++
                "WHERE operation='service.reload' " ++
                "AND length(remote_fingerprint)=16;",
        ),
    );
}

test "user creation is transactional, audited, idempotent, and secret-safe" {
    var store = try control_store.ControlStore.initialize(
        std.testing.allocator,
        ":memory:",
    );
    defer store.close();
    const admin_token: [32]u8 = @splat(0x44);
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "operator",
        admin_token,
        100,
    );
    var service: Service = .{
        .io = std.testing.io,
        .allocator = std.testing.allocator,
        .store = &store,
    };
    var principal: AdminPrincipal = .{
        .admin_id = 1,
        .token_id = 1,
        .remote_fingerprint = @splat(0xaa),
        .name_length = 8,
    };
    @memcpy(principal.name_buffer[0..8], "operator");
    var created = try service.addUser(
        principal,
        "request-user-alice",
        @splat(0x55),
        "alice",
        true,
        200,
    );
    defer created.deinit();
    try std.testing.expectEqual(@as(u16, 201), created.status);
    try std.testing.expect(std.mem.find(
        u8,
        created.json,
        "\"http_passkey\":\"",
    ) != null);
    try std.testing.expectEqual(
        @as(i64, 1),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM users WHERE name='alice';",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 1),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM tracker_credentials;",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 1),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM audit_log WHERE operation='user.add';",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 16),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT length(remote_fingerprint) FROM audit_log " ++
                "WHERE operation='user.add';",
        ),
    );
    var audit_output: [4096]u8 = undefined;
    const audit = try service.listAudit(&audit_output);
    try std.testing.expect(std.mem.find(
        u8,
        audit,
        "\"remote_source_fingerprint\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"",
    ) != null);
    const stored_response = try store.database.queryTextAlloc(
        std.testing.allocator,
        "SELECT response_json FROM idempotency_results " ++
            "WHERE request_id='request-user-alice';",
    );
    defer std.testing.allocator.free(stored_response);
    try std.testing.expect(std.mem.find(
        u8,
        stored_response,
        "passkey",
    ) == null);

    var replay = try service.addUser(
        principal,
        "request-user-alice",
        @splat(0x55),
        "different-name-is-not-executed",
        true,
        201,
    );
    defer replay.deinit();
    try std.testing.expect(replay.replayed);
    try std.testing.expect(std.mem.find(u8, replay.json, "passkey") == null);
    try std.testing.expectEqual(
        @as(i64, 1),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM users;",
        ),
    );
    try std.testing.expectError(
        error.IdempotencyConflict,
        service.addUser(
            principal,
            "request-user-alice",
            @splat(0x56),
            "mallory",
            false,
            202,
        ),
    );
}

test "group slots and user membership are transactional and idempotent" {
    var store = try control_store.ControlStore.initialize(
        std.testing.allocator,
        ":memory:",
    );
    defer store.close();
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "operator",
        @splat(0x61),
        100,
    );
    var service: Service = .{
        .io = std.testing.io,
        .allocator = std.testing.allocator,
        .store = &store,
    };
    var principal: AdminPrincipal = .{
        .admin_id = 1,
        .token_id = 1,
        .name_length = 8,
    };
    @memcpy(principal.name_buffer[0..8], "operator");
    var user = try service.addUser(
        principal,
        "group-test-user",
        @splat(0x62),
        "alice",
        false,
        200,
    );
    defer user.deinit();
    var first_group = try service.addGroup(
        principal,
        "group-test-first",
        @splat(0x63),
        "members",
        201,
    );
    defer first_group.deinit();
    var second_group = try service.addGroup(
        principal,
        "group-test-second",
        @splat(0x64),
        "trusted",
        202,
    );
    defer second_group.deinit();
    try std.testing.expectEqual(
        @as(i64, 0),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT hot_slot FROM tracker_groups WHERE name='members';",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 1),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT hot_slot FROM tracker_groups WHERE name='trusted';",
        ),
    );

    var membership = try service.setUserGroup(
        principal,
        "group-test-membership",
        @splat(0x65),
        "alice",
        "trusted",
        .add,
        203,
    );
    defer membership.deinit();
    var replay = try service.setUserGroup(
        principal,
        "group-test-membership",
        @splat(0x65),
        "unused-after-idempotency-match",
        "unused-after-idempotency-match",
        .remove,
        204,
    );
    defer replay.deinit();
    try std.testing.expect(replay.replayed);
    try std.testing.expectEqual(
        @as(i64, 1),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM user_groups;",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 1),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM audit_log " ++
                "WHERE operation='user.group.add';",
        ),
    );
    var deleted = try service.deleteGroup(
        principal,
        "group-test-delete",
        @splat(0x66),
        "trusted",
        205,
    );
    defer deleted.deinit();
    var replacement = try service.addGroup(
        principal,
        "group-test-replacement",
        @splat(0x67),
        "replacement",
        206,
    );
    defer replacement.deinit();
    try std.testing.expectEqual(
        @as(i64, 1),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT hot_slot FROM tracker_groups " ++
                "WHERE name='replacement';",
        ),
    );
    var snapshot = try control_cache.Snapshot.build(
        std.testing.allocator,
        &store,
        207,
    );
    defer snapshot.deinit();
    try std.testing.expectEqual(
        @as(u64, 0),
        snapshot.users.get(1).?.groups,
    );
}

test "torrent policy mutations publish complete cache state" {
    var store = try control_store.ControlStore.initialize(
        std.testing.allocator,
        ":memory:",
    );
    defer store.close();
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "operator",
        @splat(0x71),
        100,
    );
    var service: Service = .{
        .io = std.testing.io,
        .allocator = std.testing.allocator,
        .store = &store,
    };
    var principal: AdminPrincipal = .{
        .admin_id = 1,
        .token_id = 1,
        .name_length = 8,
    };
    @memcpy(principal.name_buffer[0..8], "operator");
    var group = try service.addGroup(
        principal,
        "torrent-test-group",
        @splat(0x72),
        "members",
        200,
    );
    defer group.deinit();
    const hash_hex = "abababababababababababababababababababab";
    var torrent = try service.addTorrent(
        principal,
        "torrent-test-add",
        @splat(0x73),
        hash_hex,
        4_294_967_296,
        .private,
        201,
    );
    defer torrent.deinit();
    var replay = try service.addTorrent(
        principal,
        "torrent-test-add",
        @splat(0x73),
        hash_hex,
        1,
        .public,
        202,
    );
    defer replay.deinit();
    try std.testing.expect(replay.replayed);
    var membership = try service.setTorrentGroup(
        principal,
        "torrent-test-membership",
        @splat(0x74),
        hash_hex,
        "members",
        .add,
        203,
    );
    defer membership.deinit();
    var multipliers = try service.setTorrentMultipliers(
        principal,
        "torrent-test-multipliers",
        @splat(0x75),
        hash_hex,
        20_000,
        0,
        204,
    );
    defer multipliers.deinit();
    var seed_policy = try service.setTorrentSeedPolicy(
        principal,
        "torrent-test-seed-policy",
        @splat(0x77),
        hash_hex,
        72 * 60 * 60,
        100_000,
        24 * 60 * 60,
        14 * 24 * 60 * 60,
        2,
        205,
    );
    defer seed_policy.deinit();
    var denied = try service.setTorrentAccess(
        principal,
        "torrent-test-access",
        @splat(0x76),
        hash_hex,
        .denied,
        206,
    );
    defer denied.deinit();

    var snapshot = try control_cache.Snapshot.build(
        std.testing.allocator,
        &store,
        207,
    );
    defer snapshot.deinit();
    const hash = try policy.decodeHex(20, hash_hex);
    const cached = snapshot.torrents.get(hash).?;
    try std.testing.expectEqual(.denied, cached.access);
    try std.testing.expectEqual(@as(u64, 1), cached.groups);
    try std.testing.expectEqual(@as(u32, 20_000), cached.upload_multiplier_bp);
    try std.testing.expectEqual(@as(u32, 0), cached.download_multiplier_bp);
    try std.testing.expectEqual(
        @as(i64, 1),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM torrents;",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 86_400),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT completion_grace_seconds FROM seed_policies;",
        ),
    );
    var output: [4096]u8 = undefined;
    const listed = try service.listTorrents(&output);
    try std.testing.expect(std.mem.find(
        u8,
        listed,
        "\"allowed_active_violations\":2",
    ) != null);
    var shown_output: [4096]u8 = undefined;
    const shown = try service.showTorrent(hash_hex, &shown_output);
    var parsed_shown = try std.json.parseFromSlice(
        std.json.Value,
        std.testing.allocator,
        shown,
        .{},
    );
    defer parsed_shown.deinit();
    try std.testing.expect(std.mem.find(
        u8,
        shown,
        "\"configured_access\":\"private\"",
    ) != null);
    try std.testing.expect(std.mem.find(
        u8,
        shown,
        "\"groups\":[{\"id\":1,\"name\":\"members\"}]",
    ) != null);

    var restored = try service.setTorrentAccess(
        principal,
        "torrent-test-restore",
        @splat(0x78),
        hash_hex,
        .private,
        208,
    );
    defer restored.deinit();
    var removed = try service.removeTorrent(
        principal,
        "torrent-test-remove",
        @splat(0x79),
        "1",
        209,
    );
    defer removed.deinit();
    try std.testing.expect(std.mem.find(
        u8,
        removed.json,
        "\"enabled\":false",
    ) != null);
    var remove_replay = try service.removeTorrent(
        principal,
        "torrent-test-remove",
        @splat(0x79),
        "not-resolved-on-replay",
        210,
    );
    defer remove_replay.deinit();
    try std.testing.expect(remove_replay.replayed);
    try std.testing.expectError(
        error.IdempotencyConflict,
        service.removeTorrent(
            principal,
            "torrent-test-remove",
            @splat(0x7a),
            "1",
            211,
        ),
    );
    var removed_snapshot = try control_cache.Snapshot.build(
        std.testing.allocator,
        &store,
        212,
    );
    defer removed_snapshot.deinit();
    try std.testing.expect(
        removed_snapshot.torrents.get(hash).?.access == .denied,
    );
    var removed_output: [4096]u8 = undefined;
    const shown_removed = try service.showTorrent("1", &removed_output);
    var parsed_removed = try std.json.parseFromSlice(
        std.json.Value,
        std.testing.allocator,
        shown_removed,
        .{},
    );
    defer parsed_removed.deinit();
    try std.testing.expect(std.mem.find(
        u8,
        shown_removed,
        "\"enabled\":false",
    ) != null);
    try std.testing.expectEqual(
        @as(i64, 1),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM torrents;",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 1),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM audit_log " ++
                "WHERE operation='torrent.remove';",
        ),
    );
}

test "passkey rotation keeps one bounded grace credential and revokes safely" {
    var store = try control_store.ControlStore.initialize(
        std.testing.allocator,
        ":memory:",
    );
    defer store.close();
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "operator",
        @splat(0x81),
        100,
    );
    var service: Service = .{
        .io = std.testing.io,
        .allocator = std.testing.allocator,
        .store = &store,
    };
    var principal: AdminPrincipal = .{
        .admin_id = 1,
        .token_id = 1,
        .name_length = 8,
    };
    @memcpy(principal.name_buffer[0..8], "operator");
    var user = try service.addUser(
        principal,
        "rotation-user",
        @splat(0x82),
        "alice",
        true,
        200,
    );
    defer user.deinit();
    var rotated = try service.rotatePasskey(
        principal,
        "rotation-passkey",
        @splat(0x83),
        "alice",
        .http,
        60,
        300,
    );
    defer rotated.deinit();
    try std.testing.expect(std.mem.find(
        u8,
        rotated.json,
        "\"passkey\":\"",
    ) != null);
    try std.testing.expectEqual(
        @as(i64, 2),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM tracker_credentials " ++
                "WHERE revoked_at IS NULL;",
        ),
    );
    const stored = try store.database.queryTextAlloc(
        std.testing.allocator,
        "SELECT response_json FROM idempotency_results " ++
            "WHERE request_id='rotation-passkey';",
    );
    defer std.testing.allocator.free(stored);
    try std.testing.expect(std.mem.find(u8, stored, "passkey") == null);
    const newest_id = try store.database.queryInt(
        std.testing.allocator,
        "SELECT max(id) FROM tracker_credentials;",
    );
    var revoked = try service.revokePasskey(
        principal,
        "revoke-passkey",
        @splat(0x84),
        @intCast(newest_id),
        301,
    );
    defer revoked.deinit();
    var snapshot_during_grace = try control_cache.Snapshot.build(
        std.testing.allocator,
        &store,
        302,
    );
    defer snapshot_during_grace.deinit();
    try std.testing.expectEqual(
        @as(usize, 1),
        snapshot_during_grace.credentials.count(),
    );
    var snapshot_after_grace = try control_cache.Snapshot.build(
        std.testing.allocator,
        &store,
        361,
    );
    defer snapshot_after_grace.deinit();
    try std.testing.expectEqual(
        @as(usize, 0),
        snapshot_after_grace.credentials.count(),
    );
    var output: [4096]u8 = undefined;
    const listed = try service.listPasskeys(&output);
    try std.testing.expect(std.mem.find(u8, listed, "digest") == null);
    try std.testing.expect(std.mem.find(u8, listed, "passkey") == null);
    try std.testing.expectEqual(
        @as(i64, 1),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT admin_token_id FROM audit_log " ++
                "WHERE operation='credential.rotate';",
        ),
    );
    var udp = try service.issuePasskey(
        principal,
        "issue-expiring-udp",
        @splat(0x85),
        "alice",
        .udp,
        400,
    );
    defer udp.deinit();
    const udp_id = try store.database.queryInt(
        std.testing.allocator,
        "SELECT max(id) FROM tracker_credentials;",
    );
    var expiring = try service.expirePasskey(
        principal,
        "expire-udp",
        @splat(0x86),
        @intCast(udp_id),
        10,
        401,
    );
    defer expiring.deinit();
    var before_expiry = try control_cache.Snapshot.build(
        std.testing.allocator,
        &store,
        405,
    );
    defer before_expiry.deinit();
    try std.testing.expectEqual(@as(usize, 1), before_expiry.credentials.count());
    var after_expiry = try control_cache.Snapshot.build(
        std.testing.allocator,
        &store,
        412,
    );
    defer after_expiry.deinit();
    try std.testing.expectEqual(@as(usize, 0), after_expiry.credentials.count());
}

test "dynamic settings are bounded, versioned, and snapshot-published" {
    var store = try control_store.ControlStore.initialize(
        std.testing.allocator,
        ":memory:",
    );
    defer store.close();
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "operator",
        @splat(0xa1),
        100,
    );
    var service: Service = .{
        .io = std.testing.io,
        .allocator = std.testing.allocator,
        .store = &store,
    };
    var principal: AdminPrincipal = .{
        .admin_id = 1,
        .token_id = 1,
        .name_length = 8,
    };
    @memcpy(principal.name_buffer[0..8], "operator");
    var response = try service.setSetting(
        principal,
        "setting-ratio",
        @splat(0xa2),
        "ratio.minimum",
        "0.75",
        200,
    );
    defer response.deinit();
    var replay = try service.setSetting(
        principal,
        "setting-ratio",
        @splat(0xa2),
        "unused.after.replay",
        "unused",
        201,
    );
    defer replay.deinit();
    try std.testing.expect(replay.replayed);
    var snapshot = try control_cache.Snapshot.build(
        std.testing.allocator,
        &store,
        202,
    );
    defer snapshot.deinit();
    try std.testing.expectEqualStrings(
        "0.75",
        snapshot.settings.get("ratio.minimum").?,
    );
    try std.testing.expectError(
        error.InvalidSetting,
        service.setSetting(
            principal,
            "setting-reserved",
            @splat(0xa3),
            "control.generation",
            "999",
            203,
        ),
    );
    var audit_output: [4096]u8 = undefined;
    const audit = try service.listAudit(&audit_output);
    try std.testing.expect(std.mem.find(
        u8,
        audit,
        "\"operation\":\"setting.set\"",
    ) != null);
    try std.testing.expect(std.mem.find(
        u8,
        audit,
        "\"admin_token_id\":1",
    ) != null);
}

test "accounting reads expose exact ratios and bounded durable history" {
    var store = try control_store.ControlStore.initialize(
        std.testing.allocator,
        ":memory:",
    );
    defer store.close();
    try store.database.exec(
        std.testing.allocator,
        "INSERT INTO users(id,name,created_at) " ++
            "VALUES(1,'Alice Example',100);" ++
            "INSERT INTO torrents(" ++
            "id,info_hash,size_bytes,access,enabled,created_at,updated_at" ++
            ") VALUES(1,zeroblob(20),4096,'private',1,100,100);" ++
            "UPDATE user_totals SET raw_uploaded=30,raw_downloaded=40," ++
            "credited_uploaded=75,charged_downloaded=0,seed_seconds=50," ++
            "snatches=1,bonus_micropoints=7,updated_at=200 WHERE user_id=1;" ++
            "INSERT INTO user_torrent_totals(" ++
            "user_id,torrent_id,raw_uploaded,raw_downloaded," ++
            "credited_uploaded,charged_downloaded,seed_seconds,snatches," ++
            "last_activity_at) VALUES(1,1,30,40,75,0,50,1,200);" ++
            "INSERT INTO accounting_sessions(" ++
            "id,process_epoch,private_session_tag,user_id,torrent_id," ++
            "peer_fingerprint,announce_key,counter_epoch,last_sequence," ++
            "last_uploaded,last_downloaded,last_left,first_seen_at," ++
            "last_seen_at,state,session_incarnation" ++
            ") VALUES(1,1,zeroblob(16),1,1,zeroblob(16),7,1,2," ++
            "30,40,0,100,200,'seeder',3);" ++
            "INSERT INTO accounting_ledger(" ++
            "id,observed_at,committed_at,user_id,torrent_id,session_id,kind," ++
            "raw_upload_delta,raw_download_delta,credited_upload_delta," ++
            "charged_download_delta,seed_seconds_delta," ++
            "source_observation_id,policy_generation" ++
            ") VALUES(1,200,200,1,1,1,'completion',30,40,75,0,50," ++
            "zeroblob(16),1);" ++
            "INSERT INTO bonus_ledger(" ++
            "id,user_id,micropoints_delta,upload_credit_delta," ++
            "kind,occurred_at" ++
            ") VALUES(1,1,7,0,'grant',200);" ++
            "INSERT INTO snatches(" ++
            "id,user_id,torrent_id,session_id,completed_at," ++
            "downloaded_in_epoch,seed_seconds,obligation_state" ++
            ") VALUES(1,1,1,1,150,40,50,'open');",
    );
    var service: Service = .{
        .io = std.testing.io,
        .allocator = std.testing.allocator,
        .store = &store,
    };
    var output: [16 * 1024]u8 = undefined;
    const user = try service.showUserAccounting("Alice Example", &output);
    try std.testing.expect(std.mem.find(
        u8,
        user,
        "\"credited_uploaded\":75",
    ) != null);
    try std.testing.expect(std.mem.find(
        u8,
        user,
        "\"ratio\":{\"unlimited\":true,\"numerator\":75,\"denominator\":0}",
    ) != null);
    const torrent = try service.showTorrentAccounting("1", &output);
    try std.testing.expect(std.mem.find(
        u8,
        torrent,
        "\"active_sessions\":1",
    ) != null);
    const pair = try service.showUserTorrentAccounting(
        "1",
        "1",
        &output,
    );
    try std.testing.expect(std.mem.find(
        u8,
        pair,
        "\"last_activity_at\":200",
    ) != null);
    const sessions = try service.listAccountingSessions(&output);
    try std.testing.expect(std.mem.find(
        u8,
        sessions,
        "\"session_incarnation\":3",
    ) != null);
    const snatches = try service.listAccountingSnatches(&output);
    try std.testing.expect(std.mem.find(
        u8,
        snatches,
        "\"obligation_state\":\"open\"",
    ) != null);
    const reconciliation = try service.reconcileAccounting(0, &output);
    try std.testing.expect(std.mem.find(
        u8,
        reconciliation,
        "\"consistent\":true",
    ) != null);
    const pending = try service.reconcileAccounting(1, &output);
    try std.testing.expect(std.mem.find(
        u8,
        pending,
        "\"consistent\":false",
    ) != null);
    try service.store.database.exec(
        std.testing.allocator,
        "INSERT INTO accounting_incidents(" ++
            "kind,first_seen_at,last_seen_at,count,evidence_json,state" ++
            ") VALUES('stopped_cleanup_unpersisted',1,2,2,'{}','open');",
    );
    const known_loss = try service.reconcileAccounting(0, &output);
    try std.testing.expect(std.mem.find(
        u8,
        known_loss,
        "\"consistent\":false",
    ) != null);
    try std.testing.expect(std.mem.find(
        u8,
        known_loss,
        "\"stopped_cleanup_losses\":2",
    ) != null);
}

test "manual accounting adjustment is atomic idempotent audited and reconcilable" {
    var store = try control_store.ControlStore.initialize(
        std.testing.allocator,
        ":memory:",
    );
    defer store.close();
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "operator",
        @splat(0xb1),
        100,
    );
    try store.database.exec(
        std.testing.allocator,
        "INSERT INTO users(id,name,created_at) VALUES(1,'Alice',100);" ++
            "INSERT INTO torrents(" ++
            "id,info_hash,size_bytes,access,enabled,created_at,updated_at" ++
            ") VALUES(1,zeroblob(20),4096,'private',1,100,100);" ++
            "UPDATE user_totals SET credited_uploaded=100," ++
            "charged_downloaded=50,updated_at=100 WHERE user_id=1;" ++
            "INSERT INTO user_torrent_totals(" ++
            "user_id,torrent_id,credited_uploaded,charged_downloaded," ++
            "last_activity_at) VALUES(1,1,100,50,100);" ++
            "INSERT INTO accounting_ledger(" ++
            "observed_at,committed_at,user_id,torrent_id,kind," ++
            "credited_upload_delta,charged_download_delta," ++
            "source_observation_id,policy_generation" ++
            ") VALUES(100,100,1,1,'update',100,50,zeroblob(16),1);",
    );
    var service: Service = .{
        .io = std.testing.io,
        .allocator = std.testing.allocator,
        .store = &store,
    };
    var principal: AdminPrincipal = .{
        .admin_id = 1,
        .token_id = 1,
        .name_length = 8,
    };
    @memcpy(principal.name_buffer[0..8], "operator");

    var response = try service.adjustUserAccounting(
        principal,
        "adjust-1",
        @splat(0xb2),
        "Alice",
        "1",
        25,
        -10,
        "correct imported credit",
        200,
    );
    defer response.deinit();
    try std.testing.expect(std.mem.find(
        u8,
        response.json,
        "\"upload_credit_delta\":25",
    ) != null);
    try std.testing.expectEqual(
        @as(i64, 125),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT credited_uploaded FROM user_totals WHERE user_id=1;",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 40),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT charged_downloaded FROM user_torrent_totals " ++
                "WHERE user_id=1 AND torrent_id=1;",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 1),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM manual_adjustments;",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 1),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM audit_log " ++
                "WHERE operation='accounting.adjust';",
        ),
    );
    var replay = try service.adjustUserAccounting(
        principal,
        "adjust-1",
        @splat(0xb2),
        "unused",
        null,
        1,
        0,
        "unused replay body",
        201,
    );
    defer replay.deinit();
    try std.testing.expect(replay.replayed);
    try std.testing.expectEqual(
        @as(i64, 1),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM manual_adjustments;",
        ),
    );

    var output: [4096]u8 = undefined;
    const reconciled = try service.reconcileAccounting(0, &output);
    try std.testing.expect(std.mem.find(
        u8,
        reconciled,
        "\"consistent\":true",
    ) != null);
    try std.testing.expect(std.mem.find(
        u8,
        reconciled,
        "\"adjustment_rows\":1",
    ) != null);

    try std.testing.expectError(
        error.DatabaseConstraintOrWriteFailed,
        service.adjustUserAccounting(
            principal,
            "adjust-too-far",
            @splat(0xb3),
            "Alice",
            "1",
            -126,
            0,
            "invalid excessive deduction",
            202,
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 1),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM manual_adjustments;",
        ),
    );
}

test "bonus adjustments and redemption are durable idempotent and reconcilable" {
    var store = try control_store.ControlStore.initialize(
        std.testing.allocator,
        ":memory:",
    );
    defer store.close();
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "operator",
        @splat(0xc1),
        100,
    );
    try store.database.exec(
        std.testing.allocator,
        "INSERT INTO users(id,name,created_at) VALUES(1,'Alice',100);",
    );
    var service: Service = .{
        .io = std.testing.io,
        .allocator = std.testing.allocator,
        .store = &store,
    };
    var principal: AdminPrincipal = .{
        .admin_id = 1,
        .token_id = 1,
        .name_length = 8,
    };
    @memcpy(principal.name_buffer[0..8], "operator");

    var grant = try service.adjustBonus(
        principal,
        "bonus-grant",
        @splat(0xc2),
        "Alice",
        2_000_000,
        "initial bonus grant",
        200,
    );
    defer grant.deinit();
    var replay = try service.adjustBonus(
        principal,
        "bonus-grant",
        @splat(0xc2),
        "unused",
        1,
        "replayed request",
        201,
    );
    defer replay.deinit();
    try std.testing.expect(replay.replayed);

    var deduction = try service.adjustBonus(
        principal,
        "bonus-deduct",
        @splat(0xc3),
        "1",
        -500_000,
        "correct mistaken grant",
        202,
    );
    defer deduction.deinit();
    var redemption = try service.redeemBonus(
        principal,
        "bonus-redeem",
        @splat(0xc4),
        "Alice",
        1_000_000,
        4096,
        "manual upload redemption",
        203,
    );
    defer redemption.deinit();
    try std.testing.expectEqual(
        @as(i64, 500_000),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT bonus_micropoints FROM user_totals WHERE user_id=1;",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 4096),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT credited_uploaded FROM user_totals WHERE user_id=1;",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 3),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM bonus_ledger;",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 3),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM audit_log WHERE operation LIKE 'bonus.%';",
        ),
    );
    var output: [4096]u8 = undefined;
    const shown = try service.showBonus("Alice", &output);
    try std.testing.expect(std.mem.find(
        u8,
        shown,
        "\"current_micropoints\":500000",
    ) != null);
    try std.testing.expect(std.mem.find(
        u8,
        shown,
        "\"spent_micropoints\":1000000",
    ) != null);
    const reconciled = try service.reconcileAccounting(0, &output);
    try std.testing.expect(std.mem.find(
        u8,
        reconciled,
        "\"consistent\":true",
    ) != null);
    try std.testing.expect(std.mem.find(
        u8,
        reconciled,
        "\"bonus_rows\":3",
    ) != null);

    try std.testing.expectError(
        error.InsufficientBonusBalance,
        service.redeemBonus(
            principal,
            "bonus-too-far",
            @splat(0xc5),
            "Alice",
            500_001,
            1,
            "reject excessive redemption",
            204,
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 3),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM bonus_ledger;",
        ),
    );
}

test "bonus policy accrues exact seed time with cap and automatic redemption" {
    var store = try control_store.ControlStore.initialize(
        std.testing.allocator,
        ":memory:",
    );
    defer store.close();
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "operator",
        @splat(0xd1),
        100,
    );
    try store.database.exec(
        std.testing.allocator,
        "INSERT INTO users(id,name,created_at) VALUES(1,'Alice',100);" ++
            "INSERT INTO torrents(" ++
            "id,info_hash,size_bytes,access,enabled,created_at,updated_at" ++
            ") VALUES(1,zeroblob(20),1000,'private',1,100,100);" ++
            "INSERT INTO torrents(" ++
            "id,info_hash,size_bytes,access,enabled,created_at,updated_at" ++
            ") VALUES(2,x'0101010101010101010101010101010101010101'," ++
            "1000,'private',1,100,100);",
    );
    var service: Service = .{
        .io = std.testing.io,
        .allocator = std.testing.allocator,
        .store = &store,
    };
    var principal: AdminPrincipal = .{
        .admin_id = 1,
        .token_id = 1,
        .name_length = 8,
    };
    @memcpy(principal.name_buffer[0..8], "operator");
    var configured = try service.setBonusPolicy(
        principal,
        "bonus-policy",
        @splat(0xd2),
        true,
        3_600_000,
        1,
        120,
        2_000_000,
        1_000_000,
        1_000_000,
        1024,
        100,
    );
    defer configured.deinit();
    var replay = try service.setBonusPolicy(
        principal,
        "bonus-policy",
        @splat(0xd2),
        false,
        0,
        2,
        0,
        1,
        null,
        null,
        null,
        101,
    );
    defer replay.deinit();
    try std.testing.expect(replay.replayed);
    var policy_output: [4096]u8 = undefined;
    const shown_policy = try service.showBonusPolicy(&policy_output);
    try std.testing.expect(std.mem.find(
        u8,
        shown_policy,
        "\"micropoints_per_seed_hour\":3600000",
    ) != null);

    try store.database.exec(
        std.testing.allocator,
        "INSERT INTO accounting_ledger(" ++
            "id,observed_at,committed_at,user_id,torrent_id,kind," ++
            "seed_seconds_delta,source_observation_id,policy_generation" ++
            ") VALUES(1,200,200,1,1,'update',60," ++
            "x'00000000000000000000000000000001',1);" ++
            "INSERT INTO accounting_ledger(" ++
            "id,observed_at,committed_at,user_id,torrent_id,kind," ++
            "seed_seconds_delta,source_observation_id,policy_generation" ++
            ") VALUES(2,260,260,1,1,'update',60," ++
            "x'00000000000000000000000000000002',1);" ++
            "INSERT INTO accounting_ledger(" ++
            "id,observed_at,committed_at,user_id,torrent_id,kind," ++
            "seed_seconds_delta,source_observation_id,policy_generation" ++
            ") VALUES(3,260,260,1,2,'update',60," ++
            "x'00000000000000000000000000000003',1);" ++
            "INSERT INTO accounting_ledger(" ++
            "id,observed_at,committed_at,user_id,torrent_id,kind," ++
            "seed_seconds_delta,source_observation_id,policy_generation" ++
            ") VALUES(4,1160,1160,1,1,'update',900," ++
            "x'00000000000000000000000000000004',1);" ++
            "UPDATE user_totals SET seed_seconds=1080,updated_at=1160 " ++
            "WHERE user_id=1;" ++
            "INSERT INTO user_torrent_totals(" ++
            "user_id,torrent_id,seed_seconds,last_activity_at" ++
            ") VALUES(1,1,1020,1160),(1,2,60,260);",
    );
    const evaluation = try service.evaluateBonusAccrual(256, 2000, 0);
    try std.testing.expectEqual(@as(usize, 4), evaluation.examined);
    try std.testing.expectEqual(
        @as(u64, 1_020_000),
        evaluation.awarded_micropoints,
    );
    try std.testing.expectEqual(
        @as(usize, 1),
        evaluation.automatic_redemptions,
    );
    try std.testing.expectEqual(
        @as(i64, 20_000),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT bonus_micropoints FROM user_totals WHERE user_id=1;",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 1024),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT credited_uploaded FROM user_totals WHERE user_id=1;",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 0),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT micropoints_awarded FROM bonus_accrual_sources " ++
                "WHERE source_ledger_id=3 AND eligible=0;",
        ),
    );
    const repeated = try service.evaluateBonusAccrual(256, 2001, 0);
    try std.testing.expectEqual(@as(usize, 0), repeated.examined);
    const reconciled = try service.reconcileAccounting(0, &policy_output);
    try std.testing.expect(std.mem.find(
        u8,
        reconciled,
        "\"consistent\":true",
    ) != null);
}

test "principal limits are audited idempotent published and clearable" {
    var store = try control_store.ControlStore.initialize(
        std.testing.allocator,
        ":memory:",
    );
    defer store.close();
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "operator",
        @splat(0xe1),
        50,
    );
    try store.database.exec(
        std.testing.allocator,
        "INSERT INTO users(id,name,created_at) VALUES(1,'Alice',100);",
    );
    var service: Service = .{
        .io = std.testing.io,
        .allocator = std.testing.allocator,
        .store = &store,
    };
    var principal: AdminPrincipal = .{
        .admin_id = 1,
        .token_id = 1,
        .name_length = 8,
    };
    @memcpy(principal.name_buffer[0..8], "operator");
    const limits: control_cache.PrincipalLimits = .{
        .max_sessions = 5,
        .max_leech_torrents = 2,
        .max_seed_torrents = 3,
        .max_sessions_per_torrent = 1,
        .max_source_prefixes = 2,
        .requests_per_second = 10,
        .request_burst = 20,
        .minimum_announce_interval_seconds = 30,
    };
    var set = try service.setPrincipalLimits(
        principal,
        "limits-set",
        @splat(0xe2),
        "Alice",
        limits,
        100,
    );
    defer set.deinit();
    var replay = try service.setPrincipalLimits(
        principal,
        "limits-set",
        @splat(0xe2),
        null,
        .{},
        101,
    );
    defer replay.deinit();
    try std.testing.expect(replay.replayed);
    var output: [4096]u8 = undefined;
    const shown = try service.showPrincipalLimits("Alice", &output);
    try std.testing.expect(std.mem.find(
        u8,
        shown,
        "\"scope\":\"user\"",
    ) != null);
    try std.testing.expect(std.mem.find(
        u8,
        shown,
        "\"request_burst\":20",
    ) != null);
    var snapshot = try service.buildSnapshot(std.testing.allocator, 101);
    defer snapshot.deinit();
    try std.testing.expectEqual(
        @as(u32, 5),
        snapshot.limitsFor(1).max_sessions,
    );

    var cleared = try service.clearPrincipalLimits(
        principal,
        "limits-clear",
        @splat(0xe3),
        "Alice",
        102,
    );
    defer cleared.deinit();
    const inherited = try service.showPrincipalLimits("Alice", &output);
    try std.testing.expect(std.mem.find(
        u8,
        inherited,
        "\"scope\":\"default\"",
    ) != null);
    try std.testing.expectEqual(
        @as(i64, 2),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM audit_log WHERE " ++
                "operation IN ('user.limits.set','user.limits.clear');",
        ),
    );
    try std.testing.expectError(
        error.InvalidPrincipalLimits,
        service.setPrincipalLimits(
            principal,
            "limits-invalid",
            @splat(0xe4),
            "Alice",
            .{
                .requests_per_second = 10,
                .request_burst = 5,
            },
            103,
        ),
    );
}

test "anomaly policy is validated audited and idempotent" {
    var store = try control_store.ControlStore.initialize(
        std.testing.allocator,
        ":memory:",
    );
    defer store.close();
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "operator",
        @splat(0xe5),
        50,
    );
    var service: Service = .{
        .io = std.testing.io,
        .allocator = std.testing.allocator,
        .store = &store,
    };
    var principal: AdminPrincipal = .{
        .admin_id = 1,
        .token_id = 1,
        .name_length = 8,
    };
    @memcpy(principal.name_buffer[0..8], "operator");
    const anomaly_policy: AnomalyPolicy = .{
        .maximum_upload_bytes_per_second = 1_000_000_000,
        .maximum_download_bytes_per_second = 2_000_000_000,
        .large_baseline_bytes = 4_000_000_000,
        .identity_window_seconds = 7_200,
        .maximum_keys_per_peer = 8,
        .maximum_sources_per_credential = 16,
        .retention_seconds = 2_592_000,
    };
    var set = try service.setAnomalyPolicy(
        principal,
        "anomaly-set",
        @splat(0xe6),
        anomaly_policy,
        100,
    );
    defer set.deinit();
    var replay = try service.setAnomalyPolicy(
        principal,
        "anomaly-set",
        @splat(0xe6),
        .{
            .maximum_upload_bytes_per_second = 0,
            .maximum_download_bytes_per_second = 0,
            .large_baseline_bytes = 0,
            .identity_window_seconds = 60,
            .maximum_keys_per_peer = 0,
            .maximum_sources_per_credential = 0,
            .retention_seconds = 86_400,
        },
        101,
    );
    defer replay.deinit();
    try std.testing.expect(replay.replayed);
    try std.testing.expectEqualStrings(set.json, replay.json);

    var output: [4096]u8 = undefined;
    const shown = try service.showAnomalyPolicy(&output);
    try std.testing.expect(std.mem.find(
        u8,
        shown,
        "\"maximum_upload_bytes_per_second\":1000000000",
    ) != null);
    try std.testing.expect(std.mem.find(
        u8,
        shown,
        "\"retention_seconds\":2592000",
    ) != null);
    try std.testing.expectEqual(
        @as(i64, 1),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM audit_log " ++
                "WHERE operation='anomaly.policy.set';",
        ),
    );
    try std.testing.expectError(
        error.InvalidAnomalyPolicy,
        service.setAnomalyPolicy(
            principal,
            "anomaly-invalid",
            @splat(0xe7),
            .{
                .maximum_upload_bytes_per_second = 0,
                .maximum_download_bytes_per_second = 0,
                .large_baseline_bytes = 0,
                .identity_window_seconds = 59,
                .maximum_keys_per_peer = 0,
                .maximum_sources_per_credential = 0,
                .retention_seconds = 86_400,
            },
            102,
        ),
    );
}

test "heuristic scores are capped independently decay and transition reversibly" {
    var store = try control_store.ControlStore.initialize(
        std.testing.allocator,
        ":memory:",
    );
    defer store.close();
    try store.database.exec(
        std.testing.allocator,
        "INSERT INTO users(id,name,created_at) VALUES(1,'scored',1);" ++
            "INSERT INTO torrents(" ++
            "id,info_hash,size_bytes,access,enabled,created_at,updated_at" ++
            ") VALUES(1,zeroblob(20),1000,'private',1,1,1);" ++
            "UPDATE anomaly_kind_policies SET enabled=1,points=10," ++
            "contribution_cap=30 WHERE kind='counter_reset';" ++
            "UPDATE anomaly_response_policies SET enabled=1," ++
            "decay_interval_seconds=60,decay_points=5,maximum_score=100," ++
            "warn_threshold=10,throttle_threshold=20," ++
            "hold_credit_threshold=30,quarantine_threshold=40," ++
            "restrict_leech_threshold=50,response_duration_seconds=120 " ++
            "WHERE id=1;" ++
            "INSERT INTO anomalies(" ++
            "user_id,torrent_id,kind,severity,evidence_json," ++
            "first_seen_at,last_seen_at,count,state" ++
            ") VALUES(1,1,'counter_reset',30,'{}',1,1,2,'open');",
    );
    var service: Service = .{
        .io = std.testing.io,
        .allocator = std.testing.allocator,
        .store = &store,
    };
    const first = try service.evaluateHeuristicResponses(256, 256, 1);
    try std.testing.expectEqual(@as(usize, 1), first.anomalies_examined);
    try std.testing.expectEqual(@as(usize, 1), first.response_transitions);
    try std.testing.expect(first.generation != null);
    try std.testing.expectEqual(
        @as(i64, 20),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT score FROM user_anomaly_scores WHERE user_id=1;",
        ),
    );
    var response = try store.database.prepare(
        std.testing.allocator,
        "SELECT level,expires_at FROM heuristic_responses WHERE user_id=1;",
    );
    defer response.finalize();
    try response.stepRow();
    try std.testing.expectEqualStrings(
        "throttle",
        try response.columnText(0),
    );
    try std.testing.expectEqual(@as(i64, 121), response.columnInt(1));

    const repeated = try service.evaluateHeuristicResponses(256, 256, 2);
    try std.testing.expectEqual(@as(usize, 0), repeated.response_transitions);
    try std.testing.expect(repeated.generation == null);

    const decayed = try service.evaluateHeuristicResponses(256, 256, 181);
    try std.testing.expectEqual(@as(usize, 1), decayed.contributions_decayed);
    try std.testing.expectEqual(@as(usize, 1), decayed.response_transitions);
    try std.testing.expectEqual(
        @as(i64, 5),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT score FROM user_anomaly_scores WHERE user_id=1;",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 1),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM heuristic_responses " ++
                "WHERE user_id=1 AND level='observe' AND expires_at IS NULL;",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 2),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM audit_log " ++
                "WHERE operation='heuristic.response.transition';",
        ),
    );
}

test "heuristic policy management is complete audited and idempotent" {
    var store = try control_store.ControlStore.initialize(
        std.testing.allocator,
        ":memory:",
    );
    defer store.close();
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "operator",
        @splat(0xe8),
        50,
    );
    var service: Service = .{
        .io = std.testing.io,
        .allocator = std.testing.allocator,
        .store = &store,
    };
    var principal: AdminPrincipal = .{
        .admin_id = 1,
        .token_id = 1,
        .name_length = 8,
    };
    @memcpy(principal.name_buffer[0..8], "operator");
    const policy_value: HeuristicResponsePolicy = .{
        .enabled = true,
        .decay_interval_seconds = 3600,
        .decay_points = 5,
        .maximum_score = 100,
        .warn_threshold = 10,
        .throttle_threshold = 20,
        .hold_credit_threshold = 30,
        .quarantine_threshold = 40,
        .restrict_leech_threshold = 50,
        .response_duration_seconds = 7200,
        .throttle_requests_per_second = 2,
        .throttle_request_burst = 4,
        .throttle_minimum_interval_seconds = 60,
    };
    var set = try service.setHeuristicPolicy(
        principal,
        "heuristic-set",
        @splat(0xe9),
        policy_value,
        100,
    );
    defer set.deinit();
    var replay = try service.setHeuristicPolicy(
        principal,
        "heuristic-set",
        @splat(0xe9),
        policy_value,
        101,
    );
    defer replay.deinit();
    try std.testing.expect(replay.replayed);
    var kind = try service.setAnomalyKindPolicy(
        principal,
        "kind-set",
        @splat(0xea),
        "counter_reset",
        true,
        10,
        30,
        102,
    );
    defer kind.deinit();
    var output: [32 * 1024]u8 = undefined;
    const shown = try service.showHeuristicPolicy(&output);
    try std.testing.expect(std.mem.find(
        u8,
        shown,
        "\"enabled\":true",
    ) != null);
    try std.testing.expect(std.mem.find(
        u8,
        shown,
        "\"kind\":\"counter_reset\",\"enabled\":true,\"points\":10",
    ) != null);
    try std.testing.expectEqual(
        @as(i64, 2),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM audit_log WHERE operation IN (" ++
                "'heuristic.policy.set','anomaly.kind-policy.set');",
        ),
    );
    var invalid = policy_value;
    invalid.throttle_threshold = 5;
    try std.testing.expectError(
        error.InvalidHeuristicPolicy,
        service.setHeuristicPolicy(
            principal,
            "heuristic-invalid",
            @splat(0xeb),
            invalid,
            103,
        ),
    );
    try std.testing.expectError(
        error.UnknownAnomalyKind,
        service.setAnomalyKindPolicy(
            principal,
            "kind-missing",
            @splat(0xec),
            "not_a_kind",
            true,
            1,
            1,
            104,
        ),
    );
}

test "anomaly review lifecycle is bounded audited and idempotent" {
    var store = try control_store.ControlStore.initialize(
        std.testing.allocator,
        ":memory:",
    );
    defer store.close();
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "operator",
        @splat(0xed),
        50,
    );
    try store.database.exec(
        std.testing.allocator,
        "INSERT INTO users(id,name,created_at) VALUES(1,'Alice',50);" ++
            "INSERT INTO anomalies(" ++
            "id,user_id,kind,severity,evidence_json,first_seen_at," ++
            "last_seen_at,count,state" ++
            ") VALUES(1,1,'counter_reset',20,'{\"sequence\":7}'," ++
            "60,70,1,'open');",
    );
    var service: Service = .{
        .io = std.testing.io,
        .allocator = std.testing.allocator,
        .store = &store,
    };
    var principal: AdminPrincipal = .{
        .admin_id = 1,
        .token_id = 1,
        .name_length = 8,
    };
    @memcpy(principal.name_buffer[0..8], "operator");

    var output: [64 * 1024]u8 = undefined;
    const listed = try service.listAnomalies(&output);
    try std.testing.expect(std.mem.find(
        u8,
        listed,
        "\"kind\":\"counter_reset\"",
    ) != null);
    const shown = try service.showAnomaly(1, &output);
    try std.testing.expect(std.mem.find(
        u8,
        shown,
        "\"evidence\":{\"sequence\":7}",
    ) != null);

    var review = try service.transitionAnomaly(
        principal,
        "anomaly-review",
        @splat(0xee),
        1,
        .review,
        "operator began investigation",
        100,
    );
    defer review.deinit();
    var review_replay = try service.transitionAnomaly(
        principal,
        "anomaly-review",
        @splat(0xee),
        999,
        .dismiss,
        "replay ignores the decoded body",
        101,
    );
    defer review_replay.deinit();
    try std.testing.expect(review_replay.replayed);
    try std.testing.expectEqualStrings(review.json, review_replay.json);

    var resolved = try service.transitionAnomaly(
        principal,
        "anomaly-resolve",
        @splat(0xef),
        1,
        .resolve,
        "counter reset was caused by a verified client restart",
        110,
    );
    defer resolved.deinit();
    try std.testing.expectEqual(
        @as(i64, 1),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM anomalies WHERE id=1 " ++
                "AND state='resolved' AND reviewed_at=100 " ++
                "AND resolved_at=110 AND score_dirty=1;",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 2),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM audit_log WHERE operation IN (" ++
                "'anomaly.review','anomaly.resolve') " ++
                "AND detail_json LIKE '%reason%';",
        ),
    );
    try std.testing.expectError(
        error.InvalidAnomalyTransition,
        service.transitionAnomaly(
            principal,
            "anomaly-resolve-again",
            @splat(0xf0),
            1,
            .dismiss,
            "a final case cannot be changed",
            111,
        ),
    );
}

test "held upload credit restoration is exact audited and reconcilable" {
    var store = try control_store.ControlStore.initialize(
        std.testing.allocator,
        ":memory:",
    );
    defer store.close();
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "operator",
        @splat(0xf1),
        50,
    );
    try store.database.exec(
        std.testing.allocator,
        "INSERT INTO users(id,name,created_at) VALUES(1,'Alice',50);" ++
            "INSERT INTO torrents(" ++
            "id,info_hash,size_bytes,access,enabled,created_at,updated_at" ++
            ") VALUES(1,zeroblob(20),1000,'private',1,50,50);" ++
            "UPDATE user_totals SET raw_uploaded=200,updated_at=60 " ++
            "WHERE user_id=1;" ++
            "INSERT INTO user_torrent_totals(" ++
            "user_id,torrent_id,raw_uploaded,last_activity_at" ++
            ") VALUES(1,1,200,60);" ++
            "INSERT INTO accounting_ledger(" ++
            "observed_at,committed_at,user_id,torrent_id,kind," ++
            "raw_upload_delta,credited_upload_delta," ++
            "source_observation_id,policy_generation" ++
            ") VALUES(60,60,1,1,'update',200,0," ++
            "x'00000000000000000000000000000001',1);" ++
            "INSERT INTO held_credits(" ++
            "id,source_observation_id,user_id,torrent_id,amount," ++
            "policy_generation,held_at,state" ++
            ") VALUES(1,x'00000000000000000000000000000001'," ++
            "1,1,200,1,60,'held');",
    );
    var service: Service = .{
        .io = std.testing.io,
        .allocator = std.testing.allocator,
        .store = &store,
    };
    var principal: AdminPrincipal = .{
        .admin_id = 1,
        .token_id = 1,
        .name_length = 8,
    };
    @memcpy(principal.name_buffer[0..8], "operator");

    var output: [64 * 1024]u8 = undefined;
    const listed = try service.listHeldCredits(&output);
    try std.testing.expect(std.mem.find(
        u8,
        listed,
        "\"amount\":200",
    ) != null);
    var restored = try service.restoreHeldCredit(
        principal,
        "held-restore",
        @splat(0xf2),
        1,
        "traffic was independently verified",
        100,
    );
    defer restored.deinit();
    var replay = try service.restoreHeldCredit(
        principal,
        "held-restore",
        @splat(0xf2),
        999,
        "replayed body",
        101,
    );
    defer replay.deinit();
    try std.testing.expect(replay.replayed);
    try std.testing.expectEqualStrings(restored.json, replay.json);
    try std.testing.expectEqual(
        @as(i64, 200),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT credited_uploaded FROM user_totals WHERE user_id=1;",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 200),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT credited_uploaded FROM user_torrent_totals " ++
                "WHERE user_id=1 AND torrent_id=1;",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 1),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM held_credits h " ++
                "JOIN manual_adjustments a " ++
                "ON a.id=h.restoration_adjustment_id " ++
                "WHERE h.id=1 AND h.state='restored' " ++
                "AND a.upload_credit_delta=200;",
        ),
    );
    const reconciled = try service.reconcileAccounting(0, &output);
    try std.testing.expect(std.mem.find(
        u8,
        reconciled,
        "\"consistent\":true",
    ) != null);
    try std.testing.expectError(
        error.HeldCreditAlreadyDecided,
        service.restoreHeldCredit(
            principal,
            "held-restore-again",
            @splat(0xf3),
            1,
            "must not restore twice",
            102,
        ),
    );
}

test "reachability failures coalesce without retaining a source address" {
    var store = try control_store.ControlStore.initialize(
        std.testing.allocator,
        ":memory:",
    );
    defer store.close();
    try store.database.exec(
        std.testing.allocator,
        "INSERT INTO users(id,name,created_at) VALUES(1,'Alice',50);" ++
            "INSERT INTO torrents(" ++
            "id,info_hash,size_bytes,access,enabled,created_at,updated_at" ++
            ") VALUES(1,zeroblob(20),1000,'private',1,50,50);",
    );
    var service: Service = .{
        .io = std.testing.io,
        .allocator = std.testing.allocator,
        .store = &store,
    };
    const target = try reachability.Target.fromObservedSource(
        .{ .v6 = .{
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
            0,    0,    0,    0,    0, 0, 0, 7,
        } },
        51413,
        1,
        1,
        100,
    );
    try service.recordReachabilityFailure(target, 100);
    try service.recordReachabilityFailure(target, 110);
    try std.testing.expectEqual(
        @as(i64, 1),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM anomalies " ++
                "WHERE kind='unreachable_endpoint';",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 2),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count FROM anomalies " ++
                "WHERE kind='unreachable_endpoint';",
        ),
    );
    const evidence = try store.database.queryTextAlloc(
        std.testing.allocator,
        "SELECT evidence_json FROM anomalies " ++
            "WHERE kind='unreachable_endpoint';",
    );
    defer std.testing.allocator.free(evidence);
    try std.testing.expectEqualStrings(
        "{\"detail\":\"tcp_connect_failed\"}",
        evidence,
    );
    try std.testing.expect(std.mem.find(u8, evidence, "2001") == null);
    const evaluation = try service.evaluateHeuristicResponses(256, 256, 120);
    try std.testing.expectEqual(@as(usize, 1), evaluation.anomalies_examined);
    try std.testing.expectEqual(@as(usize, 0), evaluation.response_transitions);
    try std.testing.expectEqual(
        @as(i64, 0),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM heuristic_responses " ++
                "WHERE level<>'observe';",
        ),
    );
}

test "ordinary false-positive evidence is inert under default heuristic policy" {
    var store = try control_store.ControlStore.initialize(
        std.testing.allocator,
        ":memory:",
    );
    defer store.close();
    try store.database.exec(
        std.testing.allocator,
        "INSERT INTO users(id,name,created_at) VALUES(1,'mobile-peer',1);" ++
            "INSERT INTO torrents(" ++
            "id,info_hash,size_bytes,access,enabled,created_at,updated_at" ++
            ") VALUES(1,zeroblob(20),1000,'private',1,1,1);" ++
            "INSERT INTO anomalies(" ++
            "user_id,torrent_id,kind,severity,evidence_json," ++
            "first_seen_at,last_seen_at,count,state" ++
            ") VALUES" ++
            "(1,1,'counter_reset',20,'{}',10,10,1,'open')," ++
            "(1,1,'client_claim_warning',10,'{}',11,11,1,'open')," ++
            "(1,1,'unreachable_endpoint',10,'{}',12,12,1,'open');",
    );
    var service: Service = .{
        .io = std.testing.io,
        .allocator = std.testing.allocator,
        .store = &store,
    };
    const evaluation = try service.evaluateHeuristicResponses(256, 256, 20);
    try std.testing.expectEqual(@as(usize, 3), evaluation.anomalies_examined);
    try std.testing.expectEqual(@as(usize, 0), evaluation.response_transitions);
    try std.testing.expectEqual(
        @as(i64, 0),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM heuristic_responses " ++
                "WHERE level<>'observe';",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 0),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT coalesce(sum(score),0) FROM user_anomaly_scores;",
        ),
    );
}

test "ratio policy evaluator honors grace exact boundary and idempotent recovery" {
    var store = try control_store.ControlStore.initialize(
        std.testing.allocator,
        ":memory:",
    );
    defer store.close();
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "operator",
        @splat(0xc1),
        50,
    );
    try store.database.exec(
        std.testing.allocator,
        "INSERT INTO users(id,name,created_at) VALUES(1,'Alice',100);" ++
            "UPDATE user_totals SET credited_uploaded=7499," ++
            "charged_downloaded=10000,updated_at=150 WHERE user_id=1;",
    );
    var service: Service = .{
        .io = std.testing.io,
        .allocator = std.testing.allocator,
        .store = &store,
    };
    var principal: AdminPrincipal = .{
        .admin_id = 1,
        .token_id = 1,
        .name_length = 8,
    };
    @memcpy(principal.name_buffer[0..8], "operator");
    var set = try service.setRatioPolicy(
        principal,
        "ratio-user-1",
        @splat(0xc2),
        "Alice",
        7500,
        500,
        100,
        std.math.maxInt(u32),
        null,
        true,
        150,
    );
    defer set.deinit();
    var output: [4096]u8 = undefined;
    const shown = try service.showRatioPolicy("Alice", &output);
    try std.testing.expect(std.mem.find(
        u8,
        shown,
        "\"scope\":\"user\"",
    ) != null);
    try std.testing.expect(std.mem.find(
        u8,
        shown,
        "\"minimum_ratio_bp\":7500",
    ) != null);

    const grace = try service.evaluateRatioEnforcement(256, 199);
    try std.testing.expectEqual(@as(usize, 0), grace.transitions);
    const restricted = try service.evaluateRatioEnforcement(256, 200);
    try std.testing.expectEqual(@as(usize, 1), restricted.transitions);
    try std.testing.expect(restricted.generation != null);
    try std.testing.expectEqual(
        @as(i64, 1),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM enforcement_actions WHERE " ++
                "user_id=1 AND action='restrict_leech' " ++
                "AND cleared_at IS NULL;",
        ),
    );
    const unchanged = try service.evaluateRatioEnforcement(256, 201);
    try std.testing.expectEqual(@as(usize, 0), unchanged.transitions);

    try store.database.exec(
        std.testing.allocator,
        "UPDATE user_totals SET credited_uploaded=7500 WHERE user_id=1;",
    );
    const recovered = try service.evaluateRatioEnforcement(256, 202);
    try std.testing.expectEqual(@as(usize, 1), recovered.transitions);
    try std.testing.expectEqual(
        @as(i64, 0),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM enforcement_actions WHERE " ++
                "user_id=1 AND cleared_at IS NULL;",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 2),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM audit_log WHERE operation IN (" ++
                "'enforcement.auto.restrict','enforcement.auto.clear');",
        ),
    );
}

test "seeding obligation misses only at deadline and later recovery clears enforcement" {
    var store = try control_store.ControlStore.initialize(
        std.testing.allocator,
        ":memory:",
    );
    defer store.close();
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "operator",
        @splat(0xd1),
        1,
    );
    try store.database.exec(
        std.testing.allocator,
        "INSERT INTO users(id,name,created_at) VALUES(1,'Alice',1);" ++
            "INSERT INTO torrents(" ++
            "id,info_hash,size_bytes,access,enabled,created_at,updated_at" ++
            ") VALUES(1,zeroblob(20),100,'private',1,1,1);" ++
            "INSERT INTO user_torrent_totals(" ++
            "user_id,torrent_id,credited_uploaded,charged_downloaded," ++
            "last_activity_at) VALUES(1,1,0,100,100);" ++
            "INSERT INTO accounting_sessions(" ++
            "id,process_epoch,private_session_tag,user_id,torrent_id," ++
            "peer_fingerprint,announce_key,counter_epoch,last_sequence," ++
            "last_uploaded,last_downloaded,last_left,first_seen_at," ++
            "last_seen_at,state,session_incarnation" ++
            ") VALUES(1,1,zeroblob(16),1,1,zeroblob(16),1,1,1," ++
            "0,100,0,100,100,'seeder',1);" ++
            "INSERT INTO snatches(" ++
            "id,user_id,torrent_id,session_id,completed_at," ++
            "downloaded_in_epoch,seed_seconds,obligation_state," ++
            "deadline_at,required_seed_seconds,required_ratio_bp," ++
            "grace_until,policy_generation,allowed_active_violations" ++
            ") VALUES(1,1,1,1,100,100,0,'open',200,100,20000," ++
            "150,1,0);",
    );
    var service: Service = .{
        .io = std.testing.io,
        .allocator = std.testing.allocator,
        .store = &store,
    };
    var principal: AdminPrincipal = .{
        .admin_id = 1,
        .token_id = 1,
        .name_length = 8,
    };
    @memcpy(principal.name_buffer[0..8], "operator");
    const before = try service.evaluateSeedObligations(256, 199);
    try std.testing.expectEqual(@as(usize, 0), before.transitions);
    const missed = try service.evaluateSeedObligations(256, 200);
    try std.testing.expectEqual(@as(usize, 1), missed.transitions);
    const missed_state = try store.database.queryTextAlloc(
        std.testing.allocator,
        "SELECT obligation_state FROM snatches WHERE id=1;",
    );
    defer std.testing.allocator.free(missed_state);
    try std.testing.expectEqualStrings("missed", missed_state);
    var waived = try service.mutateObligation(
        principal,
        "waive-obligation",
        @splat(0xd2),
        1,
        .waive,
        "approved exception",
        201,
    );
    defer waived.deinit();
    var reset = try service.mutateObligation(
        principal,
        "reset-obligation",
        @splat(0xd3),
        1,
        .reset,
        "grant a fresh window",
        300,
    );
    defer reset.deinit();
    const before_reset_deadline = try service.evaluateSeedObligations(256, 399);
    try std.testing.expectEqual(
        @as(usize, 0),
        before_reset_deadline.transitions,
    );
    const missed_again = try service.evaluateSeedObligations(256, 400);
    try std.testing.expectEqual(@as(usize, 1), missed_again.transitions);
    const restricted = try service.evaluateRatioEnforcement(256, 400);
    try std.testing.expectEqual(@as(usize, 1), restricted.transitions);
    try store.database.exec(
        std.testing.allocator,
        "UPDATE snatches SET seed_seconds=100 WHERE id=1;",
    );
    const satisfied = try service.evaluateSeedObligations(256, 401);
    try std.testing.expectEqual(@as(usize, 1), satisfied.transitions);
    const cleared = try service.evaluateRatioEnforcement(256, 401);
    try std.testing.expectEqual(@as(usize, 1), cleared.transitions);
    try std.testing.expectEqual(
        @as(i64, 0),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM enforcement_actions " ++
                "WHERE cleared_at IS NULL;",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 2),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM audit_log WHERE operation IN (" ++
                "'hit_and_run.waive','hit_and_run.reset');",
        ),
    );
}
