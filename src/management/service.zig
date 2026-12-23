const std = @import("std");
const control_cache = @import("../control/cache.zig");
const reachability = @import("../reachability.zig");
const policy = @import("../core/policy.zig");
const passkey = @import("../core/passkey.zig");
const control_store = @import("../storage/control_store.zig");
const accounting_arithmetic = @import("../accounting/arithmetic.zig");
const model = control_store.model;
const Tx = control_store.Tx;

const paging = @import("page.zig");

/// Keyset pagination over a typed scan. Rows are admitted one at a time;
/// one extra row is examined before a continuation is emitted, and space
/// is reserved for a full final row.
const PageRows = struct {
    left: u8,
    last_id: i64 = 0,
    more: bool = false,

    fn init(page: paging.Page) PageRows {
        return .{ .left = page.limit };
    }

    /// First id (inclusive) of an ascending scan.
    fn ascendingStart(page: paging.Page) i64 {
        return (page.id orelse 0) +| 1;
    }

    /// First id (inclusive) of a descending scan.
    fn descendingStart(page: paging.Page) i64 {
        return if (page.id) |id| id - 1 else std.math.maxInt(i64);
    }

    /// Returns false (and marks a continuation) when the page is full.
    fn admit(self: *PageRows, writer: *std.Io.Writer, id: i64) bool {
        if (self.left == 0 or (self.last_id != 0 and writer.unusedCapacityLen() < 4096)) {
            self.more = true;
            return false;
        }
        self.left -= 1;
        self.last_id = id;
        return true;
    }

    fn finish(self: *const PageRows, writer: *std.Io.Writer) !void {
        try writer.writeAll("],\"next_cursor\":");
        if (!self.more) {
            try writer.writeAll("null");
        } else {
            try writer.print("\"{d}\"", .{self.last_id});
        }
        try writer.writeByte('}');
    }
};

fn writeOptionalInt(writer: *std.Io.Writer, value: ?i64) !void {
    if (value) |inner| try writer.print("{d}", .{inner}) else try writer.writeAll("null");
}

fn writeOptionalString(writer: *std.Io.Writer, value: ?[]const u8) !void {
    if (value) |inner|
        try std.json.Stringify.value(inner, .{}, writer)
    else
        try writer.writeAll("null");
}

fn writeString(writer: *std.Io.Writer, value: []const u8) !void {
    try std.json.Stringify.value(value, .{}, writer);
}

fn nonNegative(value: i64) !u64 {
    return std.math.cast(u64, value) orelse error.InvalidStoredValue;
}

fn toStored(value: u64) !i64 {
    return std.math.cast(i64, value) orelse error.ValueOutOfRange;
}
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

    fn scope(self: CredentialChannel) model.CredentialScope {
        return switch (self) {
            .http => .http_tracker,
            .udp => .udp_tracker,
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

const HeuristicLevel = model.HeuristicLevel;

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
    /// Protects the evaluator scan cursors below and nothing else. Reads use
    /// one MVCC read transaction and mutations are serialised by libmdbx's
    /// writer slot, so neither takes it: a request must never queue behind a
    /// holder that is waiting for the writer.
    gate: std.Io.Mutex = .init,
    ratio_scan_cursor: i64 = 0,
    obligation_scan_cursor: i64 = 0,
    /// Longest wait of a management mutation for the writer slot before it
    /// fails with error.DatabaseBusy (HTTP 503).
    write_timeout_milliseconds: u32 = 1000,
    /// The same bound for the periodic evaluators, which retry next tick.
    background_write_timeout_milliseconds: u32 = 100,

    fn beginWrite(self: *Service) !Tx {
        return self.store.writeWithin(self.io, self.write_timeout_milliseconds);
    }

    fn beginBackgroundWrite(self: *Service) !Tx {
        return self.store.writeWithin(self.io, self.background_write_timeout_milliseconds);
    }

    pub fn buildSnapshot(
        self: *Service,
        allocator: std.mem.Allocator,
        now: i64,
    ) !control_cache.Snapshot {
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

        var tx = try self.store.read();
        defer tx.deinit();
        const token = try model.AdminTokens.getUnique(&tx, 0, .{digest}) orelse return null;
        if (!liveToken(token, now)) return null;
        const admin = try model.Admins.get(&tx, .{token.admin_id}) orelse return null;
        if (!admin.enabled) return null;
        if (admin.name.len == 0 or admin.name.len > 128) return error.InvalidAdminRecord;
        var result: AdminPrincipal = .{
            .admin_id = admin.id,
            .token_id = token.id,
            .name_length = @intCast(admin.name.len),
        };
        @memcpy(result.name_buffer[0..admin.name.len], admin.name);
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
        var tx = try self.store.read();
        defer tx.deinit();
        const stored = try findIdempotencyLocked(self, &tx, admin_id, request_id, request_digest, now) orelse
            return .miss;
        if (stored.conflict) return .conflict;
        return .{ .replay = .{
            .response_code = stored.response_code,
            .response_json = stored.response_json,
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
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        const generation = try bumpGeneration(&tx, principal.admin_id, now);
        try appendAudit(&tx, principal, request_id, operation, "service", 0, now);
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
        try recordIdempotency(&tx, principal.admin_id, request_id, request_digest, 200, response_json, now);
        try tx.commit();
        return .{
            .allocator = self.allocator,
            .status = 200,
            .json = response_json,
            .replayed = false,
        };
    }

    pub fn listPage(self: *Service, resource: paging.Resource, page: paging.Page, output: []u8) ![]const u8 {
        if (page.limit == 0 or page.limit > 100 or (page.id orelse 1) < 1)
            return error.InvalidPage;
        return switch (resource) {
            .admins => self.listAdminsPage(page, output),
            .@"admin-tokens" => self.listAdminTokensPage(page, output),
            .users => self.listUsersPage(page, output),
            .@"user-passkeys" => self.listPasskeysPage(page, output),
            .groups => self.listGroupsPage(page, output),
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
        var tx = try self.store.read();
        defer tx.deinit();
        var rows = PageRows.init(page);
        var it = try model.Admins.scanFrom(&tx, .{PageRows.ascendingStart(page)}, .{});
        defer it.deinit();
        var writer = std.Io.Writer.fixed(output);
        try writer.writeAll("{\"ok\":true,\"admins\":[");
        var first = true;
        while (try it.next()) |admin| {
            if (!rows.admit(&writer, admin.id)) break;
            if (!first) try writer.writeByte(',');
            first = false;
            try writer.print("{{\"id\":{d},\"name\":", .{admin.id});
            try writeString(&writer, admin.name);
            try writer.print(
                ",\"state\":\"{s}\",\"created_at\":{d},\"last_seen_at\":",
                .{ if (admin.enabled) "enabled" else "disabled", admin.created_at },
            );
            try writeOptionalInt(&writer, admin.last_seen_at);
            try writer.writeByte('}');
        }
        try rows.finish(&writer);
        return writer.buffered();
    }

    pub fn listAdminTokens(self: *Service, output: []u8) ![]const u8 {
        return self.listAdminTokensPage(.{}, output);
    }

    fn listAdminTokensPage(self: *Service, page: paging.Page, output: []u8) ![]const u8 {
        var tx = try self.store.read();
        defer tx.deinit();
        var rows = PageRows.init(page);
        var it = try model.AdminTokens.scanFrom(&tx, .{PageRows.ascendingStart(page)}, .{});
        defer it.deinit();
        var writer = std.Io.Writer.fixed(output);
        try writer.writeAll("{\"ok\":true,\"tokens\":[");
        var first = true;
        while (try it.next()) |token| {
            const admin = try model.Admins.get(&tx, .{token.admin_id}) orelse continue;
            if (!rows.admit(&writer, token.id)) break;
            if (!first) try writer.writeByte(',');
            first = false;
            try writer.print("{{\"id\":{d},\"admin\":{{\"id\":{d},\"name\":", .{ token.id, admin.id });
            try writeString(&writer, admin.name);
            try writer.print("}},\"created_at\":{d},\"expires_at\":", .{token.created_at});
            try writeOptionalInt(&writer, token.expires_at);
            try writer.writeAll(",\"revoked_at\":");
            try writeOptionalInt(&writer, token.revoked_at);
            try writer.writeAll(",\"label\":");
            try writeOptionalString(&writer, token.label);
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
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        var generated = try policy.generatePasskey(self.io);
        defer {
            @memset(&generated.token, 0);
            @memset(&generated.digest, 0);
        }
        const token_digest = try policy.decodeHex(32, &generated.digest);
        const admin = try insertRow(model.Admins, &tx, .{ .name = name, .created_at = now });
        const token = try insertRow(model.AdminTokens, &tx, .{
            .admin_id = admin.id,
            .digest = token_digest,
            .created_at = now,
            .expires_at = expires_at,
            .label = "initial",
        });
        const generation = try bumpGeneration(&tx, principal.admin_id, now);
        try appendAudit(&tx, principal, request_id, "admin.add", "admin", admin.id, now);
        const stored_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"admin\":{{\"id\":{d}}},\"token\":{{\"id\":{d}}},\"secret_replay\":false}}",
            .{ generation, admin.id, token.id },
        );
        defer allocatorFreeAndWipe(self.allocator, stored_json);
        try recordIdempotency(&tx, principal.admin_id, request_id, request_digest, 201, stored_json, now);
        try tx.commit();
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"admin\":{{\"id\":{d}}},\"token\":{{\"id\":{d},\"value\":\"{s}\"}},\"secret_replay\":false}}",
            .{ generation, admin.id, token.id, &generated.token },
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
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        var admin = try model.Admins.getUnique(&tx, 0, .{name}) orelse
            return error.NamedObjectNotFound;
        if (state == .disabled) {
            var enabled: usize = 0;
            var it = try model.Admins.scan(&tx, .{}, .{});
            defer it.deinit();
            while (try it.next()) |row| {
                if (row.enabled) enabled += 1;
            }
            if (enabled <= 1) return error.LastEnabledAdmin;
            if (admin.enabled and !try accessOutlasts(&tx, .{ .admin = admin.id }, now))
                return error.LastLiveAdminToken;
        }
        admin.enabled = state == .enabled;
        try updateRow(model.Admins, &tx, admin);
        const generation = try bumpGeneration(&tx, principal.admin_id, now);
        try appendAudit(
            &tx,
            principal,
            request_id,
            if (state == .enabled) "admin.enable" else "admin.disable",
            "admin",
            admin.id,
            now,
        );
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"admin\":{{\"id\":{d},\"state\":\"{s}\"}}}}",
            .{ generation, admin.id, @tagName(state) },
        );
        errdefer allocatorFreeAndWipe(self.allocator, response_json);
        try recordIdempotency(&tx, principal.admin_id, request_id, request_digest, 200, response_json, now);
        try tx.commit();
        return .{
            .allocator = self.allocator,
            .status = 200,
            .json = response_json,
            .replayed = false,
        };
    }

    /// When the last administrator token expires; 0 when none is valid.
    /// Null while one never expires.
    pub fn adminAccessEnds(self: *Service, now: i64) !?i64 {
        var tx = try self.store.read();
        defer tx.deinit();
        var last: i64 = 0;
        var it = try model.AdminTokens.scan(&tx, .{}, .{});
        defer it.deinit();
        while (try it.next()) |token| {
            if (!liveToken(token, now)) continue;
            const admin = try model.Admins.get(&tx, .{token.admin_id}) orelse continue;
            if (!admin.enabled) continue;
            last = @max(last, token.expires_at orelse return null);
        }
        return last;
    }

    /// Whether an administrator can sign in with `token` now.
    fn adminTokenWorks(self: *Service, token: []const u8, now: i64) !bool {
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(token, &digest, .{});
        var tx = try self.store.read();
        defer tx.deinit();
        const found = try model.AdminTokens.getUnique(&tx, 0, .{digest}) orelse return false;
        const admin = try model.Admins.get(&tx, .{found.admin_id}) orelse return false;
        return admin.enabled and liveToken(found, now);
    }

    pub fn tokenFileWorks(self: *Service, path: []const u8, now: i64) bool {
        var contents: [256]u8 = undefined;
        defer std.crypto.secureZero(u8, &contents);
        const token = std.Io.Dir.cwd().readFile(self.io, path, &contents) catch return false;
        return self.adminTokenWorks(std.mem.trim(u8, token, " \r\n"), now) catch false;
    }

    pub const AdminReset = struct {
        /// How many tokens stopped working.
        revoked: usize,
        was_disabled: bool,
        created: bool,
    };

    /// For whoever has the tracker's files but no token that works: gives
    /// `name` a new token, revokes the older ones and enables the
    /// administrator. Creates one only if the store has none at all.
    pub fn resetAdmin(self: *Service, name: []const u8, token_digest: [32]u8, now: i64) !AdminReset {
        try validateDisplayName(name);
        var tx = try self.beginWrite();
        defer tx.deinit();
        var result: AdminReset = .{ .revoked = 0, .was_disabled = false, .created = false };
        const admin = try model.Admins.getUnique(&tx, 0, .{name}) orelse blk: {
            var admins = try model.Admins.scan(&tx, .{}, .{});
            defer admins.deinit();
            if (try admins.next() != null) return error.NamedObjectNotFound;
            result.created = true;
            break :blk try insertRow(model.Admins, &tx, .{ .name = name, .created_at = now });
        };
        if (!admin.enabled) {
            result.was_disabled = true;
            var enabled = admin;
            enabled.enabled = true;
            try updateRow(model.Admins, &tx, enabled);
        }
        for (try model.AdminTokens.collect(&tx, .{})) |token| {
            // Also one that is not valid yet: `now` may be wrong.
            if (token.admin_id != admin.id or token.revoked_at != null) continue;
            if (liveToken(token, now)) result.revoked += 1;
            var revoked = token;
            revoked.revoked_at = now;
            try updateRow(model.AdminTokens, &tx, revoked);
        }
        _ = try insertRow(model.AdminTokens, &tx, .{
            .admin_id = admin.id,
            .digest = token_digest,
            .created_at = now,
            .label = "reset-admin",
        });
        _ = try bumpSystemGeneration(&tx, now);
        _ = try model.Audit.insert(&tx, .{
            .occurred_at = now,
            .operation = "admin.reset",
            .target_type = "admin",
            .target_id = admin.id,
            .success = true,
            .detail_json = try std.fmt.allocPrint(
                tx.allocator(),
                "{{\"source\":\"command\",\"revoked_tokens\":{d},\"enabled\":{},\"created\":{}}}",
                .{ result.revoked, result.was_disabled, result.created },
            ),
        });
        try tx.commit();
        return result;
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
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        const admin = try model.Admins.getUnique(&tx, 0, .{admin_name}) orelse
            return error.NamedObjectNotFound;
        if (!admin.enabled) return error.NamedObjectNotFound;
        var live: usize = 0;
        {
            var it = try model.AdminTokens.scanIndex(&tx, 1, .{admin.id}, .{});
            defer it.deinit();
            while (try it.next()) |token| {
                if (liveToken(token, now)) live += 1;
            }
        }
        if (live >= 8) return error.LiveAdminTokenLimitReached;
        var generated = try policy.generatePasskey(self.io);
        defer {
            @memset(&generated.token, 0);
            @memset(&generated.digest, 0);
        }
        const token_digest = try policy.decodeHex(32, &generated.digest);
        const token = try insertRow(model.AdminTokens, &tx, .{
            .admin_id = admin.id,
            .digest = token_digest,
            .created_at = now,
            .expires_at = expires_at,
            .label = label,
        });
        const generation = try bumpGeneration(&tx, principal.admin_id, now);
        try appendAudit(&tx, principal, request_id, "admin.token.issue", "admin_token", token.id, now);
        const stored_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"token\":{{\"id\":{d},\"admin_id\":{d}}},\"secret_replay\":false}}",
            .{ generation, token.id, admin.id },
        );
        defer allocatorFreeAndWipe(self.allocator, stored_json);
        try recordIdempotency(&tx, principal.admin_id, request_id, request_digest, 201, stored_json, now);
        try tx.commit();
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"token\":{{\"id\":{d},\"admin_id\":{d},\"value\":\"{s}\"}},\"secret_replay\":false}}",
            .{ generation, token.id, admin.id, &generated.token },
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
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        var token = try model.AdminTokens.get(&tx, .{@as(i64, @intCast(token_id))}) orelse
            return error.AdminTokenNotFound;
        if (!liveToken(token, now)) return error.AdminTokenNotFound;
        if (!try accessOutlasts(&tx, .{ .token = token.id }, now)) return error.LastLiveAdminToken;
        token.revoked_at = now;
        try updateRow(model.AdminTokens, &tx, token);
        const generation = try bumpGeneration(&tx, principal.admin_id, now);
        try appendAudit(&tx, principal, request_id, "admin.token.revoke", "admin_token", token.id, now);
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"token\":{{\"id\":{d},\"revoked_at\":{d}}}}}",
            .{ generation, token_id, now },
        );
        errdefer allocatorFreeAndWipe(self.allocator, response_json);
        try recordIdempotency(&tx, principal.admin_id, request_id, request_digest, 200, response_json, now);
        try tx.commit();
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
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        var old = try model.AdminTokens.get(&tx, .{@as(i64, @intCast(old_token_id))}) orelse
            return error.AdminTokenNotFound;
        if (!liveToken(old, now)) return error.AdminTokenNotFound;
        const owner = try model.Admins.get(&tx, .{old.admin_id}) orelse
            return error.AdminTokenNotFound;
        if (!owner.enabled) return error.AdminTokenNotFound;
        const admin_id = old.admin_id;
        var generated = try policy.generatePasskey(self.io);
        defer {
            @memset(&generated.token, 0);
            @memset(&generated.digest, 0);
        }
        const token_digest = try policy.decodeHex(32, &generated.digest);
        const label = try std.fmt.allocPrint(tx.allocator(), "rotation-of-{d}", .{old_token_id});
        const new_token = try insertRow(model.AdminTokens, &tx, .{
            .admin_id = admin_id,
            .digest = token_digest,
            .created_at = now,
            .label = label,
        });
        old.revoked_at = now;
        try updateRow(model.AdminTokens, &tx, old);
        const generation = try bumpGeneration(&tx, principal.admin_id, now);
        try appendAudit(&tx, principal, request_id, "admin.token.rotate", "admin_token", new_token.id, now);
        const stored_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"token\":{{\"id\":{d},\"admin_id\":{d},\"rotation_parent_id\":{d}}},\"secret_replay\":false}}",
            .{ generation, new_token.id, admin_id, old_token_id },
        );
        defer allocatorFreeAndWipe(self.allocator, stored_json);
        try recordIdempotency(&tx, principal.admin_id, request_id, request_digest, 201, stored_json, now);
        try tx.commit();
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"token\":{{\"id\":{d},\"admin_id\":{d},\"rotation_parent_id\":{d},\"value\":\"{s}\"}},\"secret_replay\":false}}",
            .{
                generation,
                new_token.id,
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
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        const user = model.createUser(&tx, .{ .name = name, .created_at = now }) catch |err|
            return mapConstraint(err);
        const user_id = user.id;

        var generated: ?policy.GeneratedPasskey = null;
        defer if (generated) |*credential| {
            @memset(&credential.token, 0);
            @memset(&credential.digest, 0);
        };
        if (issue_http_passkey) {
            generated = try policy.generatePasskey(self.io);
            const credential_digest = try policy.decodeHex(32, &generated.?.digest);
            _ = try insertRow(model.Credentials, &tx, .{
                .user_id = user_id,
                .scope = .http_tracker,
                .digest = credential_digest,
                .created_at = now,
                .not_before = now,
                .label = "initial",
            });
        }
        const generation = try bumpGeneration(&tx, principal.admin_id, now);
        try appendAudit(&tx, principal, request_id, "user.add", "user", user_id, now);
        const stored_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"user\":{{\"id\":{d}}},\"secret_replay\":false}}",
            .{ generation, user_id },
        );
        defer allocatorFreeAndWipe(self.allocator, stored_json);
        try recordIdempotency(&tx, principal.admin_id, request_id, request_digest, 201, stored_json, now);
        try tx.commit();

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

    /// Issues a new passkey, or takes over `imported`. The answer, the audit
    /// log and the stored result never contain an imported one.
    pub fn issuePasskey(
        self: *Service,
        principal: AdminPrincipal,
        request_id: []const u8,
        request_digest: [32]u8,
        user_name: []const u8,
        channel: CredentialChannel,
        imported: ?[]const u8,
        now: i64,
    ) !MutationResponse {
        try validateDisplayName(user_name);
        if (!validRequestId(request_id)) return error.InvalidIdempotencyKey;
        if (imported) |key| {
            if (key.len != passkey.imported_length or !passkey.valid(key)) return error.InvalidPasskey;
            if (passkey.guessable(key)) return error.GuessablePasskey;
        }
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        const user = try model.Users.getUnique(&tx, 0, .{user_name}) orelse
            return error.UserNotFoundOrDisabled;
        if (user.state != .enabled) return error.UserNotFoundOrDisabled;
        const user_id = user.id;
        if (try countLiveCredentials(&tx, user_id, channel.scope(), now) >= 2)
            return error.LiveCredentialLimitReached;

        var generated: ?policy.GeneratedPasskey = if (imported == null) try policy.generatePasskey(self.io) else null;
        defer if (generated) |*issued| {
            @memset(&issued.token, 0);
            @memset(&issued.digest, 0);
        };
        var credential_digest: [32]u8 = undefined;
        if (imported) |key| {
            std.crypto.hash.sha2.Sha256.hash(key, &credential_digest, .{});
            // Also finds revoked ones, and those of the other channel.
            if (try model.Credentials.getUnique(&tx, 0, .{credential_digest}) != null)
                return error.PasskeyAlreadyUsed;
        } else credential_digest = try policy.decodeHex(32, &generated.?.digest);
        const credential = try insertRow(model.Credentials, &tx, .{
            .user_id = user_id,
            .scope = channel.scope(),
            .digest = credential_digest,
            .created_at = now,
            .not_before = now,
            .label = if (imported == null) "issued" else "imported",
        });
        const credential_id = credential.id;
        const generation = try bumpGeneration(&tx, principal.admin_id, now);
        try appendAudit(&tx, principal, request_id, if (imported == null) "credential.issue" else "credential.import", "credential", credential_id, now);
        const stored_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"credential\":{{\"id\":{d},\"user_id\":{d},\"channel\":\"{s}\"}},\"secret_replay\":false}}",
            .{ generation, credential_id, user_id, @tagName(channel) },
        );
        defer allocatorFreeAndWipe(self.allocator, stored_json);
        try recordIdempotency(&tx, principal.admin_id, request_id, request_digest, 201, stored_json, now);
        try tx.commit();
        return .{
            .allocator = self.allocator,
            .status = 201,
            .json = if (generated) |*issued| try std.fmt.allocPrint(
                self.allocator,
                "{{\"ok\":true,\"generation\":{d},\"credential\":{{\"id\":{d},\"user_id\":{d},\"channel\":\"{s}\"}},\"passkey\":\"{s}\",\"secret_replay\":false}}",
                .{
                    generation,
                    credential_id,
                    user_id,
                    @tagName(channel),
                    &issued.token,
                },
            ) else try self.allocator.dupe(u8, stored_json),
            .replayed = false,
        };
    }

    pub fn listPasskeys(self: *Service, output: []u8) ![]const u8 {
        return self.listPasskeysPage(.{}, output);
    }

    fn listPasskeysPage(self: *Service, page: paging.Page, output: []u8) ![]const u8 {
        var tx = try self.store.read();
        defer tx.deinit();
        var rows = PageRows.init(page);
        var it = try model.Credentials.scanFrom(&tx, .{PageRows.ascendingStart(page)}, .{});
        defer it.deinit();
        var writer = std.Io.Writer.fixed(output);
        try writer.writeAll("{\"ok\":true,\"credentials\":[");
        var first = true;
        while (try it.next()) |credential| {
            const user = try model.Users.get(&tx, .{credential.user_id}) orelse continue;
            if (!rows.admit(&writer, credential.id)) break;
            if (!first) try writer.writeByte(',');
            first = false;
            try writer.print("{{\"id\":{d},\"user\":{{\"id\":{d},\"name\":", .{ credential.id, user.id });
            try writeString(&writer, user.name);
            try writer.print(
                "}},\"scope\":\"{s}\",\"created_at\":{d}," ++
                    "\"not_before\":{d},\"expires_at\":",
                .{ @tagName(credential.scope), credential.created_at, credential.not_before },
            );
            try writeOptionalInt(&writer, credential.expires_at);
            try writer.writeAll(",\"revoked_at\":");
            try writeOptionalInt(&writer, credential.revoked_at);
            try writer.writeAll(",\"label\":");
            try writeOptionalString(&writer, credential.label);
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
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        const user = try model.Users.getUnique(&tx, 0, .{user_name}) orelse
            return error.UserNotFoundOrDisabled;
        if (user.state != .enabled) return error.UserNotFoundOrDisabled;
        const user_id = user.id;
        // The two newest live credentials (created_at DESC, id DESC).
        var current: [2]model.TrackerCredential = undefined;
        var current_count: usize = 0;
        {
            var it = try model.Credentials.scanIndex(&tx, 1, .{ user_id, channel.scope() }, .{});
            defer it.deinit();
            while (try it.next()) |credential| {
                if (!liveCredential(credential, now)) continue;
                var slot: usize = current_count;
                while (slot > 0 and newerCredential(credential, current[slot - 1])) : (slot -= 1) {
                    if (slot < 2) current[slot] = current[slot - 1];
                }
                if (slot < 2) current[slot] = credential;
                if (current_count < 2) current_count += 1;
            }
        }
        if (current_count == 2) {
            var oldest = current[1];
            oldest.revoked_at = now;
            try updateRow(model.Credentials, &tx, oldest);
        }
        if (current_count != 0) {
            var newest = current[0];
            if (newest.expires_at == null or newest.expires_at.? > grace_deadline) {
                newest.expires_at = grace_deadline;
                try updateRow(model.Credentials, &tx, newest);
            }
        }
        var generated = try policy.generatePasskey(self.io);
        defer {
            @memset(&generated.token, 0);
            @memset(&generated.digest, 0);
        }
        const digest = try policy.decodeHex(32, &generated.digest);
        const credential = try insertRow(model.Credentials, &tx, .{
            .user_id = user_id,
            .scope = channel.scope(),
            .digest = digest,
            .created_at = now,
            .not_before = now,
            .rotation_parent_id = if (current_count == 0) null else current[0].id,
            .label = "rotated",
        });
        const credential_id = credential.id;
        const generation = try bumpGeneration(&tx, principal.admin_id, now);
        try appendAudit(&tx, principal, request_id, "credential.rotate", "credential", credential_id, now);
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
        try recordIdempotency(&tx, principal.admin_id, request_id, request_digest, 201, stored_json, now);
        try tx.commit();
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
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        var credential = try model.Credentials.get(&tx, .{@as(i64, @intCast(credential_id))}) orelse
            return error.CredentialNotFound;
        if (credential.revoked_at != null) return error.CredentialNotFound;
        credential.revoked_at = now;
        try updateRow(model.Credentials, &tx, credential);
        const generation = try bumpGeneration(&tx, principal.admin_id, now);
        try appendAudit(&tx, principal, request_id, "credential.revoke", "credential", credential.id, now);
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"credential\":{{\"id\":{d},\"revoked_at\":{d}}}}}",
            .{ generation, credential_id, now },
        );
        errdefer allocatorFreeAndWipe(self.allocator, response_json);
        try recordIdempotency(&tx, principal.admin_id, request_id, request_digest, 200, response_json, now);
        try tx.commit();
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
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        var credential = try model.Credentials.get(&tx, .{@as(i64, @intCast(credential_id))}) orelse
            return error.CredentialNotFound;
        if (credential.revoked_at != null or
            (credential.expires_at != null and credential.expires_at.? <= now))
            return error.CredentialNotFound;
        credential.expires_at = expires_at;
        try updateRow(model.Credentials, &tx, credential);
        const generation = try bumpGeneration(&tx, principal.admin_id, now);
        try appendAudit(&tx, principal, request_id, "credential.expire", "credential", credential.id, now);
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"credential\":{{\"id\":{d},\"expires_at\":{d}}}}}",
            .{ generation, credential_id, expires_at },
        );
        errdefer allocatorFreeAndWipe(self.allocator, response_json);
        try recordIdempotency(&tx, principal.admin_id, request_id, request_digest, 200, response_json, now);
        try tx.commit();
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
        var tx = try self.store.read();
        defer tx.deinit();
        var rows = PageRows.init(page);
        var it = try model.Users.scanFrom(&tx, .{PageRows.ascendingStart(page)}, .{});
        defer it.deinit();
        var writer = std.Io.Writer.fixed(output);
        try writer.writeAll("{\"ok\":true,\"users\":[");
        var first = true;
        while (try it.next()) |user| {
            if (!rows.admit(&writer, user.id)) break;
            if (!first) try writer.writeByte(',');
            first = false;
            try writer.print("{{\"id\":{d},\"name\":", .{user.id});
            try writeString(&writer, user.name);
            try writer.print(
                ",\"state\":\"{s}\",\"created_at\":{d}}}",
                .{ @tagName(user.state), user.created_at },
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
        var tx = try self.store.read();
        defer tx.deinit();
        const user_id = try resolveUserIdentifier(&tx, identifier);
        const user = try model.Users.get(&tx, .{user_id}) orelse return error.NamedObjectNotFound;
        const totals = try model.UserTotalsTable.get(&tx, .{user_id}) orelse
            return error.NamedObjectNotFound;
        const active_sessions = try countActiveSessions(&tx, user_id);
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
                user.id,
                std.json.fmt(user.name, .{}),
                @tagName(user.state),
                totals.raw_uploaded,
                totals.raw_downloaded,
                totals.credited_uploaded,
                totals.charged_downloaded,
                totals.seed_seconds,
                totals.snatches,
                totals.bonus_micropoints,
                totals.updated_at,
                active_sessions,
            },
        );
        try writeRatio(&writer, totals.credited_uploaded, totals.charged_downloaded);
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
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        const user_id = try resolveUserIdentifier(&tx, user_identifier);
        const torrent_id = if (torrent_identifier) |identifier|
            try resolveTorrentIdentifier(&tx, identifier)
        else
            null;

        // Every change below belongs to one write transaction: a deduction
        // that would make an aggregate negative fails its CHECK and rolls
        // the immutable adjustment record back as well.
        var global = try model.UserTotalsTable.get(&tx, .{user_id}) orelse
            return error.NamedObjectNotFound;
        global.credited_uploaded = std.math.add(i64, global.credited_uploaded, upload_credit_delta) catch
            return error.DatabaseConstraintOrWriteFailed;
        global.charged_downloaded = std.math.add(i64, global.charged_downloaded, download_charge_delta) catch
            return error.DatabaseConstraintOrWriteFailed;
        global.updated_at = now;
        try updateRow(model.UserTotalsTable, &tx, global);

        if (torrent_id) |id| {
            var per_torrent = try model.UserTorrentTotalsTable.get(&tx, .{ user_id, id }) orelse
                model.UserTorrentTotals{ .user_id = user_id, .torrent_id = id, .last_activity_at = now };
            per_torrent.credited_uploaded = std.math.add(i64, per_torrent.credited_uploaded, upload_credit_delta) catch
                return error.DatabaseConstraintOrWriteFailed;
            per_torrent.charged_downloaded = std.math.add(i64, per_torrent.charged_downloaded, download_charge_delta) catch
                return error.DatabaseConstraintOrWriteFailed;
            per_torrent.last_activity_at = @max(per_torrent.last_activity_at, now);
            upsert(model.UserTorrentTotalsTable, &tx, per_torrent) catch |err| return mapConstraint(err);
        }

        const adjustment = try insertRow(model.ManualAdjustments, &tx, .{
            .user_id = user_id,
            .torrent_id = torrent_id,
            .upload_credit_delta = upload_credit_delta,
            .download_charge_delta = download_charge_delta,
            .admin_id = principal.admin_id,
            .reason = reason,
            .created_at = now,
        });
        const adjustment_id = adjustment.id;

        const generation = try bumpGeneration(&tx, principal.admin_id, now);
        try appendAudit(&tx, principal, request_id, "accounting.adjust", "manual_adjustment", adjustment_id, now);
        var response_writer: std.Io.Writer.Allocating = .init(self.allocator);
        errdefer response_writer.deinit();
        try response_writer.writer.print(
            "{{\"ok\":true,\"generation\":{d}," ++
                "\"adjustment\":{{\"id\":{d},\"user_id\":{d}," ++
                "\"torrent_id\":",
            .{ generation, adjustment_id, user_id },
        );
        try writeOptionalInt(&response_writer.writer, torrent_id);
        try response_writer.writer.print(
            ",\"upload_credit_delta\":{d}," ++
                "\"download_charge_delta\":{d}}}}}",
            .{ upload_credit_delta, download_charge_delta },
        );
        const final_response = try response_writer.toOwnedSlice();
        errdefer allocatorFreeAndWipe(self.allocator, final_response);
        try recordIdempotency(&tx, principal.admin_id, request_id, request_digest, 200, final_response, now);
        try tx.commit();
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
        var tx = try self.store.read();
        defer tx.deinit();
        const user_id = if (user_identifier) |identifier|
            try resolveUserIdentifier(&tx, identifier)
        else
            null;
        const default_policy = try model.RatioPolicies.getUnique(&tx, 0, .{"default"}) orelse
            return error.RatioPolicyNotFound;
        if (!default_policy.enabled) return error.RatioPolicyNotFound;
        var effective = default_policy;
        var scope: []const u8 = "default";
        if (user_id) |id| {
            if (try userRatioPolicy(&tx, id)) |assigned| {
                effective = assigned;
                scope = "user";
            }
        }
        var writer = std.Io.Writer.fixed(output);
        try writer.print(
            "{{\"ok\":true,\"policy\":{{\"id\":{d},\"name\":{f}," ++
                "\"scope\":\"{s}\",\"user_id\":",
            .{ effective.id, std.json.fmt(effective.name, .{}), scope },
        );
        try writeOptionalInt(&writer, user_id);
        try writer.print(
            ",\"minimum_ratio_bp\":{d},\"download_grace_bytes\":{d}," ++
                "\"account_age_grace_seconds\":{d}," ++
                "\"maximum_hit_and_runs\":{d},\"restriction_seconds\":",
            .{
                effective.minimum_ratio_bp,
                effective.grace_download_bytes,
                effective.grace_seconds,
                effective.maximum_hit_and_runs,
            },
        );
        try writeOptionalInt(&writer, effective.restriction_seconds);
        try writer.print(
            ",\"seed_only_recovery\":{s}}}}}",
            .{if (effective.seed_only_recovery) "true" else "false"},
        );
        return writer.buffered();
    }

    pub fn showPrincipalLimits(
        self: *Service,
        user_identifier: ?[]const u8,
        output: []u8,
    ) ![]const u8 {
        var tx = try self.store.read();
        defer tx.deinit();
        const user_id = if (user_identifier) |identifier|
            try resolveUserIdentifier(&tx, identifier)
        else
            null;
        const defaults = try model.LimitPolicies.get(&tx, .{@as(i64, 1)}) orelse
            return error.LimitPolicyNotFound;
        var effective = defaults;
        var scope: []const u8 = "default";
        if (user_id) |id| {
            if (try model.UserLimitOverrides.get(&tx, .{id})) |override| {
                var any = false;
                inline for (limit_fields) |name| {
                    if (@field(override, name)) |value| {
                        @field(effective, name) = value;
                        any = true;
                    }
                }
                if (any) scope = "user";
            }
        }
        var writer = std.Io.Writer.fixed(output);
        try writer.print(
            "{{\"ok\":true,\"limits\":{{\"scope\":\"{s}\"," ++
                "\"user_id\":",
            .{scope},
        );
        try writeOptionalInt(&writer, user_id);
        try writer.print(
            ",\"max_sessions\":{d},\"max_leech_torrents\":{d}," ++
                "\"max_seed_torrents\":{d}," ++
                "\"max_sessions_per_torrent\":{d}," ++
                "\"max_source_prefixes\":{d}," ++
                "\"requests_per_second\":{d},\"request_burst\":{d}," ++
                "\"minimum_announce_interval_seconds\":{d}}}}}",
            .{
                effective.max_sessions,
                effective.max_leech_torrents,
                effective.max_seed_torrents,
                effective.max_sessions_per_torrent,
                effective.max_source_prefixes,
                effective.requests_per_second,
                effective.request_burst,
                effective.minimum_announce_interval_seconds,
            },
        );
        return writer.buffered();
    }

    pub fn showAnomalyPolicy(
        self: *Service,
        output: []u8,
    ) ![]const u8 {
        var tx = try self.store.read();
        defer tx.deinit();
        const row = try model.AnomalyPolicies.get(&tx, .{@as(i64, 1)}) orelse
            return error.AnomalyPolicyNotFound;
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
                row.maximum_upload_bytes_per_second,
                row.maximum_download_bytes_per_second,
                row.large_baseline_bytes,
                row.identity_window_seconds,
                row.maximum_keys_per_peer,
                row.maximum_sources_per_credential,
                row.retention_seconds,
                row.generation,
                row.updated_at,
            },
        );
    }

    pub fn showHeuristicPolicy(
        self: *Service,
        output: []u8,
    ) ![]const u8 {
        var tx = try self.store.read();
        defer tx.deinit();
        const policy_value = try loadHeuristicPolicy(&tx);
        const metadata = try model.ResponsePolicies.get(&tx, .{@as(i64, 1)}) orelse
            return error.HeuristicPolicyNotFound;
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
                metadata.generation,
                metadata.updated_at,
            },
        );
        var kinds = try model.KindPolicies.scan(&tx, .{}, .{});
        defer kinds.deinit();
        var first = true;
        while (try kinds.next()) |kind| {
            if (!first) try writer.writeByte(',');
            first = false;
            try writer.print(
                "{{\"kind\":{f},\"enabled\":{s},\"points\":{d}," ++
                    "\"contribution_cap\":{d},\"generation\":{d}," ++
                    "\"updated_at\":{d}}}",
                .{
                    std.json.fmt(kind.kind, .{}),
                    if (kind.enabled) "true" else "false",
                    kind.points,
                    kind.contribution_cap,
                    kind.generation,
                    kind.updated_at,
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
        var tx = try self.store.read();
        defer tx.deinit();
        var rows = PageRows.init(page);
        var it = try model.Anomalies.scanFrom(&tx, .{PageRows.descendingStart(page)}, .{ .reverse = true });
        defer it.deinit();
        var writer = std.Io.Writer.fixed(output);
        try writer.writeAll("{\"ok\":true,\"anomalies\":[");
        var first = true;
        while (try it.next()) |anomaly| {
            const user = try model.Users.get(&tx, .{anomaly.user_id}) orelse continue;
            if (!rows.admit(&writer, anomaly.id)) break;
            if (!first) try writer.writeByte(',');
            first = false;
            const contribution = try model.ScoreContributions.get(&tx, .{anomaly.id});
            try writer.print(
                "{{\"id\":{d},\"user\":{{\"id\":{d},\"name\":{f}}}," ++
                    "\"torrent_id\":",
                .{ anomaly.id, user.id, std.json.fmt(user.name, .{}) },
            );
            try writeOptionalInt(&writer, anomaly.torrent_id);
            try writer.print(
                ",\"kind\":{f},\"severity\":{d},\"count\":{d}," ++
                    "\"state\":\"{s}\",\"first_seen_at\":{d}," ++
                    "\"last_seen_at\":{d},\"contribution_score\":{d}," ++
                    "\"user_score\":{d}}}",
                .{
                    std.json.fmt(anomaly.kind, .{}),
                    anomaly.severity,
                    anomaly.count,
                    @tagName(anomaly.state),
                    anomaly.first_seen_at,
                    anomaly.last_seen_at,
                    if (contribution) |value| value.score else 0,
                    try loadUserAnomalyScore(&tx, anomaly.user_id),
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
        var tx = try self.store.read();
        defer tx.deinit();
        const anomaly = try model.Anomalies.get(&tx, .{anomaly_id}) orelse return error.AnomalyNotFound;
        const user = try model.Users.get(&tx, .{anomaly.user_id}) orelse return error.AnomalyNotFound;
        const contribution = try model.ScoreContributions.get(&tx, .{anomaly.id});
        var writer = std.Io.Writer.fixed(output);
        try writer.print(
            "{{\"ok\":true,\"anomaly\":{{\"id\":{d}," ++
                "\"user\":{{\"id\":{d},\"name\":{f}}},\"torrent_id\":",
            .{ anomaly.id, user.id, std.json.fmt(user.name, .{}) },
        );
        try writeOptionalInt(&writer, anomaly.torrent_id);
        try writer.writeAll(",\"session_id\":");
        try writeOptionalInt(&writer, anomaly.session_id);
        try writer.print(
            ",\"kind\":{f},\"severity\":{d},\"evidence\":{s}," ++
                "\"first_seen_at\":{d},\"last_seen_at\":{d}," ++
                "\"count\":{d},\"state\":\"{s}\",\"resolution\":",
            .{
                std.json.fmt(anomaly.kind, .{}),
                anomaly.severity,
                anomaly.evidence_json,
                anomaly.first_seen_at,
                anomaly.last_seen_at,
                anomaly.count,
                @tagName(anomaly.state),
            },
        );
        try writeOptionalString(&writer, anomaly.resolution);
        try writer.writeAll(",\"reviewed_at\":");
        try writeOptionalInt(&writer, anomaly.reviewed_at);
        try writer.writeAll(",\"resolved_at\":");
        try writeOptionalInt(&writer, anomaly.resolved_at);
        try writer.print(
            ",\"contribution_score\":{d},\"scored_count\":{d}," ++
                "\"user_score\":{d}}}}}",
            .{
                if (contribution) |value| value.score else 0,
                if (contribution) |value| value.scored_count else 0,
                try loadUserAnomalyScore(&tx, anomaly.user_id),
            },
        );
        return writer.buffered();
    }

    pub fn listHeldCredits(self: *Service, output: []u8) ![]const u8 {
        return self.listHeldCreditsPage(.{}, output);
    }

    fn listHeldCreditsPage(self: *Service, page: paging.Page, output: []u8) ![]const u8 {
        var tx = try self.store.read();
        defer tx.deinit();
        var rows = PageRows.init(page);
        var it = try model.HeldCredits.scanFrom(&tx, .{PageRows.descendingStart(page)}, .{ .reverse = true });
        defer it.deinit();
        var writer = std.Io.Writer.fixed(output);
        try writer.writeAll("{\"ok\":true,\"held_credits\":[");
        var first = true;
        while (try it.next()) |held| {
            const user = try model.Users.get(&tx, .{held.user_id}) orelse continue;
            if (!rows.admit(&writer, held.id)) break;
            if (!first) try writer.writeByte(',');
            first = false;
            try writer.print(
                "{{\"id\":{d},\"user\":{{\"id\":{d},\"name\":{f}}}," ++
                    "\"torrent_id\":",
                .{ held.id, user.id, std.json.fmt(user.name, .{}) },
            );
            try writeOptionalInt(&writer, held.torrent_id);
            try writer.print(
                ",\"amount\":{d},\"policy_generation\":{d}," ++
                    "\"held_at\":{d},\"state\":\"{s}\",\"restored_at\":",
                .{ held.amount, held.policy_generation, held.held_at, @tagName(held.state) },
            );
            try writeOptionalInt(&writer, held.restored_at);
            try writer.writeAll(",\"adjustment_id\":");
            try writeOptionalInt(&writer, held.restoration_adjustment_id);
            try writer.writeAll(",\"reason\":");
            try writeOptionalString(&writer, held.reason);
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
        const user_id = std.math.cast(i64, target.user_id) orelse
            return error.InvalidPrivateIdentity;
        const torrent_id = std.math.cast(i64, target.torrent_id) orelse
            return error.InvalidPrivateIdentity;
        var tx = try self.beginWrite();
        defer tx.deinit();
        const evidence = "{\"detail\":\"tcp_connect_failed\"}";
        var latest: ?model.Anomaly = null;
        {
            var it = try model.Anomalies.scanIndex(&tx, 2, .{
                user_id,
                @as(?i64, torrent_id),
                @as(?i64, null),
                "unreachable_endpoint",
                model.AnomalyState.open,
            }, .{ .reverse = true });
            defer it.deinit();
            latest = try it.next();
        }
        if (latest) |found| {
            var anomaly = found;
            anomaly.severity = @max(anomaly.severity, 10);
            anomaly.evidence_json = evidence;
            anomaly.last_seen_at = @max(anomaly.last_seen_at, now);
            if (anomaly.count != std.math.maxInt(i64)) anomaly.count += 1;
            anomaly.score_dirty = true;
            try updateRow(model.Anomalies, &tx, anomaly);
        } else {
            _ = try insertRow(model.Anomalies, &tx, .{
                .user_id = user_id,
                .torrent_id = torrent_id,
                .kind = "unreachable_endpoint",
                .severity = 10,
                .evidence_json = evidence,
                .first_seen_at = now,
                .last_seen_at = now,
                .state = .open,
            });
        }
        try tx.commit();
    }

    pub fn showBonus(
        self: *Service,
        user_identifier: []const u8,
        output: []u8,
    ) ![]const u8 {
        var tx = try self.store.read();
        defer tx.deinit();
        const user_id = try resolveUserIdentifier(&tx, user_identifier);
        const user = try model.Users.get(&tx, .{user_id}) orelse return error.NamedObjectNotFound;
        const totals = try model.UserTotalsTable.get(&tx, .{user_id}) orelse
            return error.NamedObjectNotFound;
        var earned: i64 = 0;
        var adjusted: i64 = 0;
        var spent: i64 = 0;
        var upload_credit: i64 = 0;
        var it = try model.BonusLedger.scanIndex(&tx, 1, .{user_id}, .{});
        defer it.deinit();
        while (try it.next()) |entry| {
            if (std.mem.eql(u8, entry.kind, "accrual")) {
                earned += entry.micropoints_delta;
            } else if (std.mem.eql(u8, entry.kind, "grant") or std.mem.eql(u8, entry.kind, "deduct")) {
                adjusted += entry.micropoints_delta;
            } else if (std.mem.eql(u8, entry.kind, "redemption") or
                std.mem.eql(u8, entry.kind, "automatic_redemption"))
            {
                spent -= entry.micropoints_delta;
            }
            upload_credit += entry.upload_credit_delta;
        }
        return std.fmt.bufPrint(
            output,
            "{{\"ok\":true,\"user\":{{\"id\":{d},\"name\":{f}}}," ++
                "\"bonus\":{{\"current_micropoints\":{d}," ++
                "\"earned_micropoints\":{d}," ++
                "\"adjusted_micropoints\":{d}," ++
                "\"spent_micropoints\":{d}," ++
                "\"upload_credit_bytes\":{d}}}}}",
            .{
                user.id,
                std.json.fmt(user.name, .{}),
                totals.bonus_micropoints,
                earned,
                adjusted,
                spent,
                upload_credit,
            },
        );
    }

    pub fn showBonusPolicy(self: *Service, output: []u8) ![]const u8 {
        var tx = try self.store.read();
        defer tx.deinit();
        const row = try model.BonusPolicies.get(&tx, .{@as(i64, 1)}) orelse
            return error.BonusPolicyMissing;
        var writer = std.Io.Writer.fixed(output);
        try writer.print(
            "{{\"ok\":true,\"policy\":{{\"enabled\":{s}," ++
                "\"micropoints_per_seed_hour\":{d}," ++
                "\"maximum_credited_torrents\":{d}," ++
                "\"minimum_seed_seconds\":{d}," ++
                "\"balance_cap_micropoints\":{d}," ++
                "\"automatic_redemption\":",
            .{
                if (row.enabled) "true" else "false",
                row.micropoints_per_seed_hour,
                row.maximum_credited_torrents,
                row.minimum_seed_seconds,
                row.balance_cap_micropoints,
            },
        );
        if (row.automatic_redemption_threshold_micropoints) |threshold| {
            try writer.print(
                "{{\"threshold_micropoints\":{d}," ++
                    "\"redeem_micropoints\":{d}," ++
                    "\"upload_credit_bytes\":{d}}}",
                .{
                    threshold,
                    row.automatic_redemption_micropoints orelse 0,
                    row.automatic_upload_credit_bytes orelse 0,
                },
            );
        } else {
            try writer.writeAll("null");
        }
        try writer.print(
            ",\"accrue_after_ledger_id\":{d},\"generation\":{d}," ++
                "\"updated_at\":{d}}}}}",
            .{ row.accrue_after_ledger_id, row.generation, row.updated_at },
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

        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        const watermark = try maxLedgerId(&tx);
        var row = try model.BonusPolicies.get(&tx, .{@as(i64, 1)}) orelse
            return error.BonusPolicyMissing;
        row.enabled = enabled;
        row.micropoints_per_seed_hour = micropoints_per_seed_hour;
        row.maximum_credited_torrents = maximum_credited_torrents;
        row.minimum_seed_seconds = minimum_seconds;
        row.balance_cap_micropoints = balance_cap_micropoints;
        row.automatic_redemption_threshold_micropoints = automatic_threshold_micropoints;
        row.automatic_redemption_micropoints = automatic_redemption_micropoints;
        row.automatic_upload_credit_bytes = automatic_upload_credit_bytes;
        row.accrue_after_ledger_id = watermark;
        row.generation += 1;
        row.updated_at = now;
        row.updated_by = principal.admin_id;
        try updateRow(model.BonusPolicies, &tx, row);
        try clearTable(model.BonusAccrualStates, &tx);
        const generation = try bumpGeneration(&tx, principal.admin_id, now);
        try appendAudit(&tx, principal, request_id, "bonus.policy.set", "bonus_policy", 1, now);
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
        try recordIdempotency(&tx, principal.admin_id, request_id, request_digest, 200, response_json, now);
        try tx.commit();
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
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        const user_id = try resolveUserIdentifier(&tx, user_identifier);
        var totals = try model.UserTotalsTable.get(&tx, .{user_id}) orelse
            return error.NamedObjectNotFound;
        const next_bonus = std.math.add(
            i64,
            totals.bonus_micropoints,
            micropoints_delta,
        ) catch return error.BonusBalanceOverflow;
        const next_upload = std.math.add(
            i64,
            totals.credited_uploaded,
            upload_credit_delta,
        ) catch return error.AccountingOverflow;
        if (next_bonus < 0) return error.InsufficientBonusBalance;
        if (next_upload < 0) return error.AccountingOverflow;
        totals.bonus_micropoints = next_bonus;
        totals.credited_uploaded = next_upload;
        totals.updated_at = now;
        try updateRow(model.UserTotalsTable, &tx, totals);
        const ledger = try insertRow(model.BonusLedger, &tx, .{
            .user_id = user_id,
            .occurred_at = now,
            .kind = kind,
            .micropoints_delta = micropoints_delta,
            .upload_credit_delta = upload_credit_delta,
            .admin_id = principal.admin_id,
            .reason = reason,
        });
        const ledger_id = ledger.id;
        const generation = try bumpGeneration(&tx, principal.admin_id, now);
        try appendAudit(
            &tx,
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
        try recordIdempotency(&tx, principal.admin_id, request_id, request_digest, 200, response_json, now);
        try tx.commit();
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
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        const user_id = if (user_identifier) |identifier|
            try resolveUserIdentifier(&tx, identifier)
        else
            null;
        if (user_id) |id| {
            var row = limitOverride(id, limits);
            if (try model.UserLimitOverrides.get(&tx, .{id})) |existing|
                row.ratio_policy_id = existing.ratio_policy_id;
            upsert(model.UserLimitOverrides, &tx, row) catch |err| return mapConstraint(err);
        } else {
            var row = try model.LimitPolicies.get(&tx, .{@as(i64, 1)}) orelse
                return error.LimitPolicyNotFound;
            inline for (limit_fields) |name| @field(row, name) = @field(limits, name);
            row.updated_at = now;
            row.updated_by = principal.admin_id;
            try updateRow(model.LimitPolicies, &tx, row);
        }
        const generation = try bumpGeneration(&tx, principal.admin_id, now);
        try appendAudit(
            &tx,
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
        try recordIdempotency(&tx, principal.admin_id, request_id, request_digest, 200, final_response, now);
        try tx.commit();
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
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        const user_id = try resolveUserIdentifier(&tx, user_identifier);
        if (try model.UserLimitOverrides.get(&tx, .{user_id})) |existing| {
            if (existing.ratio_policy_id == null) {
                try model.UserLimitOverrides.deleteRow(&tx, existing);
            } else {
                try updateRow(model.UserLimitOverrides, &tx, .{
                    .user_id = user_id,
                    .ratio_policy_id = existing.ratio_policy_id,
                });
            }
        }
        const generation = try bumpGeneration(&tx, principal.admin_id, now);
        try appendAudit(&tx, principal, request_id, "user.limits.clear", "user", user_id, now);
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d}," ++
                "\"scope\":\"default\",\"user_id\":{d}}}",
            .{ generation, user_id },
        );
        return finishResponse(self, &tx, principal, request_id, request_digest, 200, response_json, now);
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
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        const generation = try bumpGeneration(&tx, principal.admin_id, now);
        var row = try model.AnomalyPolicies.get(&tx, .{@as(i64, 1)}) orelse
            return error.AnomalyPolicyNotFound;
        row.maximum_upload_bytes_per_second = @intCast(anomaly_policy.maximum_upload_bytes_per_second);
        row.maximum_download_bytes_per_second = @intCast(anomaly_policy.maximum_download_bytes_per_second);
        row.large_baseline_bytes = @intCast(anomaly_policy.large_baseline_bytes);
        row.identity_window_seconds = anomaly_policy.identity_window_seconds;
        row.maximum_keys_per_peer = anomaly_policy.maximum_keys_per_peer;
        row.maximum_sources_per_credential = anomaly_policy.maximum_sources_per_credential;
        row.retention_seconds = anomaly_policy.retention_seconds;
        row.generation = @intCast(generation);
        row.updated_at = now;
        row.updated_by = principal.admin_id;
        try updateRow(model.AnomalyPolicies, &tx, row);
        try appendAudit(&tx, principal, request_id, "anomaly.policy.set", "anomaly_policy", 1, now);
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d}," ++
                "\"anomaly_policy\":{{\"id\":1}}}}",
            .{generation},
        );
        return finishResponse(self, &tx, principal, request_id, request_digest, 200, response_json, now);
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
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        const generation = try bumpGeneration(&tx, principal.admin_id, now);
        var row = try model.ResponsePolicies.get(&tx, .{@as(i64, 1)}) orelse
            return error.HeuristicPolicyNotFound;
        row.enabled = policy_value.enabled;
        row.decay_interval_seconds = @intCast(policy_value.decay_interval_seconds);
        row.decay_points = @intCast(policy_value.decay_points);
        row.maximum_score = @intCast(policy_value.maximum_score);
        row.warn_threshold = @intCast(policy_value.warn_threshold);
        row.throttle_threshold = @intCast(policy_value.throttle_threshold);
        row.hold_credit_threshold = @intCast(policy_value.hold_credit_threshold);
        row.quarantine_threshold = @intCast(policy_value.quarantine_threshold);
        row.restrict_leech_threshold = @intCast(policy_value.restrict_leech_threshold);
        row.response_duration_seconds = @intCast(policy_value.response_duration_seconds);
        row.throttle_requests_per_second = policy_value.throttle_requests_per_second;
        row.throttle_request_burst = policy_value.throttle_request_burst;
        row.throttle_minimum_interval_seconds = policy_value.throttle_minimum_interval_seconds;
        row.generation = @intCast(generation);
        row.updated_at = now;
        row.updated_by = principal.admin_id;
        try updateRow(model.ResponsePolicies, &tx, row);
        try markAllAnomaliesDirty(&tx, null);
        for (try model.HeuristicResponses.collect(&tx, .{})) |response| {
            var cleared = response;
            cleared.level = .observe;
            cleared.expires_at = null;
            cleared.updated_at = now;
            try model.HeuristicResponses.update(&tx, cleared);
        }
        try appendAudit(&tx, principal, request_id, "heuristic.policy.set", "heuristic_policy", 1, now);
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d}," ++
                "\"heuristic_policy\":{{\"id\":1}}}}",
            .{generation},
        );
        return finishResponse(self, &tx, principal, request_id, request_digest, 200, response_json, now);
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
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        var row = try model.KindPolicies.get(&tx, .{kind}) orelse return error.UnknownAnomalyKind;
        const generation = try bumpGeneration(&tx, principal.admin_id, now);
        row.enabled = enabled;
        row.points = points;
        row.contribution_cap = contribution_cap;
        row.generation = @intCast(generation);
        row.updated_at = now;
        row.updated_by = principal.admin_id;
        try updateRow(model.KindPolicies, &tx, row);
        try markAllAnomaliesDirty(&tx, kind);
        try appendAudit(&tx, principal, request_id, "anomaly.kind-policy.set", "anomaly_kind_policy", 1, now);
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"kind\":{f}}}",
            .{ generation, std.json.fmt(kind, .{}) },
        );
        return finishResponse(self, &tx, principal, request_id, request_digest, 200, response_json, now);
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
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        var anomaly = try model.Anomalies.get(&tx, .{anomaly_id}) orelse return error.AnomalyNotFound;
        switch (action) {
            .review => {
                if (anomaly.state != .open) return error.InvalidAnomalyTransition;
                anomaly.state = .reviewing;
                anomaly.reviewed_at = now;
                anomaly.reviewed_by = principal.admin_id;
            },
            .resolve, .dismiss => {
                if (anomaly.state != .open and anomaly.state != .reviewing)
                    return error.InvalidAnomalyTransition;
                anomaly.state = if (action == .resolve) .resolved else .dismissed;
                anomaly.resolution = reason;
                anomaly.resolved_at = now;
                anomaly.resolved_by = principal.admin_id;
                anomaly.score_dirty = true;
            },
        }
        try updateRow(model.Anomalies, &tx, anomaly);
        const generation = try bumpGeneration(&tx, principal.admin_id, now);
        try appendAuditWithReason(
            &tx,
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
            .{ generation, anomaly_id, @tagName(anomaly.state) },
        );
        return finishResponse(self, &tx, principal, request_id, request_digest, 200, response_json, now);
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
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        var held = try model.HeldCredits.get(&tx, .{held_credit_id}) orelse
            return error.HeldCreditNotFound;
        if (held.state != .held) return error.HeldCreditAlreadyDecided;
        const user_id = held.user_id;
        const torrent_id = held.torrent_id;
        const amount = held.amount;
        if (user_id <= 0 or amount <= 0)
            return error.InvalidHeldCreditRecord;

        var global = try model.UserTotalsTable.get(&tx, .{user_id}) orelse
            return error.InvalidHeldCreditRecord;
        global.credited_uploaded = std.math.add(i64, global.credited_uploaded, amount) catch
            return error.DatabaseConstraintOrWriteFailed;
        global.updated_at = now;
        try updateRow(model.UserTotalsTable, &tx, global);
        if (torrent_id) |id| {
            var torrent = try model.UserTorrentTotalsTable.get(&tx, .{ user_id, id }) orelse
                return error.InvalidHeldCreditRecord;
            torrent.credited_uploaded = std.math.add(i64, torrent.credited_uploaded, amount) catch
                return error.DatabaseConstraintOrWriteFailed;
            torrent.last_activity_at = @max(torrent.last_activity_at, now);
            try updateRow(model.UserTorrentTotalsTable, &tx, torrent);
        }
        const adjustment = try insertRow(model.ManualAdjustments, &tx, .{
            .user_id = user_id,
            .torrent_id = torrent_id,
            .upload_credit_delta = amount,
            .download_charge_delta = 0,
            .admin_id = principal.admin_id,
            .reason = reason,
            .created_at = now,
        });
        held.state = .restored;
        held.restored_at = now;
        held.restored_by = principal.admin_id;
        held.restoration_adjustment_id = adjustment.id;
        held.reason = reason;
        try updateRow(model.HeldCredits, &tx, held);
        const generation = try bumpGeneration(&tx, principal.admin_id, now);
        try appendAuditWithReason(&tx, principal, request_id, "held-credit.restore", "held_credit", held_credit_id, reason, now);
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"held_credit\":{{" ++
                "\"id\":{d},\"state\":\"restored\",\"amount\":{d}," ++
                "\"adjustment_id\":{d}}}}}",
            .{ generation, held_credit_id, amount, adjustment.id },
        );
        return finishResponse(self, &tx, principal, request_id, request_digest, 200, response_json, now);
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
        {
            // Most ticks have nothing to score; find out without the writer.
            var tx = try self.store.read();
            defer tx.deinit();
            const response_policy = try loadHeuristicPolicy(&tx);
            try validateHeuristicPolicy(response_policy);
            if (!try heuristicWorkPending(&tx, response_policy, now)) return .{
                .anomalies_examined = 0,
                .contributions_decayed = 0,
                .response_transitions = 0,
                .generation = null,
            };
        }
        var tx = try self.beginBackgroundWrite();
        defer tx.deinit();
        const response_policy = try loadHeuristicPolicy(&tx);
        try validateHeuristicPolicy(response_policy);

        var dirty: [256]DirtyScoreCandidate = undefined;
        var dirty_count: usize = 0;
        {
            var it = try model.Anomalies.scanIndex(&tx, 1, .{true}, .{});
            defer it.deinit();
            while (dirty_count < maximum_anomalies) {
                const anomaly = try it.next() orelse break;
                const kind = try model.KindPolicies.get(&tx, .{anomaly.kind}) orelse
                    return error.UnknownAnomalyKind;
                const stored = try model.ScoreContributions.get(&tx, .{anomaly.id});
                const contribution = if (stored) |value| value.score else 0;
                const scored_count = if (stored) |value| value.scored_count else 0;
                const decayed_at = if (stored) |value| value.decayed_at else now;
                if (anomaly.count < 0 or kind.points < 0 or kind.contribution_cap < 0 or
                    contribution < 0 or scored_count < 0 or scored_count > anomaly.count or
                    decayed_at < 0 or decayed_at > now)
                    return error.InvalidAnomalyScoreRecord;
                dirty[dirty_count] = .{
                    .anomaly_id = anomaly.id,
                    .user_id = anomaly.user_id,
                    .count = @intCast(anomaly.count),
                    .active = anomaly.state == .open or anomaly.state == .reviewing,
                    .kind_enabled = kind.enabled,
                    .points = @intCast(kind.points),
                    .cap = @intCast(kind.contribution_cap),
                    .contribution = @intCast(contribution),
                    .scored_count = @intCast(scored_count),
                    .decayed_at = decayed_at,
                };
                dirty_count += 1;
            }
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
                const current_user = try loadUserAnomalyScore(&tx, candidate.user_id);
                const user_after_decay = current_user -|
                    (candidate.contribution - decayed.score);
                const user_headroom = response_policy.maximum_score -|
                    @min(user_after_decay, response_policy.maximum_score);
                const added = @min(proposed, @min(kind_headroom, user_headroom));
                next_contribution += added;
                increased = added != 0;
            }
            try updateContribution(&tx, candidate, next_contribution, decayed.decayed_at, now);
            const delta = signedScoreDelta(candidate.contribution, next_contribution);
            if (delta != 0)
                try applyUserScoreDelta(&tx, candidate.user_id, delta, response_policy.maximum_score, now);
            try noteTouched(&touched, &touched_count, candidate.user_id, increased);
        }

        // Contributions due for decay, oldest first (decayed_at, anomaly_id).
        var due: [256]model.ScoreContribution = undefined;
        var due_count: usize = 0;
        {
            const interval: i64 = @intCast(response_policy.decay_interval_seconds);
            var it = try model.ScoreContributions.scanIndex(&tx, 0, .{}, .{});
            defer it.deinit();
            while (due_count < maximum_decay) {
                const contribution = try it.next() orelse break;
                if (contribution.decayed_at +| interval > now) break;
                if (contribution.score < 0 or contribution.decayed_at < 0 or contribution.decayed_at > now)
                    return error.InvalidAnomalyScoreRecord;
                due[due_count] = contribution;
                due_count += 1;
            }
        }
        for (due[0..due_count]) |candidate| {
            const score: u64 = @intCast(candidate.score);
            const decayed = decayContribution(
                score,
                candidate.decayed_at,
                now,
                response_policy.decay_interval_seconds,
                response_policy.decay_points,
            );
            if (decayed.score != score) {
                var updated = candidate;
                updated.score = @intCast(decayed.score);
                updated.decayed_at = decayed.decayed_at;
                updated.updated_at = now;
                try model.ScoreContributions.update(&tx, updated);
                try applyUserScoreDelta(
                    &tx,
                    candidate.user_id,
                    signedScoreDelta(score, decayed.score),
                    response_policy.maximum_score,
                    now,
                );
                try noteTouched(&touched, &touched_count, candidate.user_id, false);
            }
        }

        var response_changes: [512]ResponseChange = undefined;
        var response_change_count: usize = 0;
        for (touched[0..touched_count]) |entry| {
            const score = try loadUserAnomalyScore(&tx, entry.user_id);
            const desired = responseLevel(response_policy, score);
            const existing = try loadHeuristicResponse(&tx, entry.user_id);
            const transition = existing.level != desired or
                (desired != .observe and entry.increased and
                    (existing.expires_at == null or
                        existing.expires_at.? <= now));
            if (!transition) {
                try updateHeuristicResponseScore(&tx, entry.user_id, score, now);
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
            generation = try bumpSystemGeneration(&tx, now);
            for (response_changes[0..response_change_count]) |change| {
                try storeHeuristicResponse(&tx, change, response_policy.response_duration_seconds, generation.?, now);
                try appendSystemHeuristicAudit(&tx, change.user_id, change.level, change.score, now);
            }
        }
        try tx.commit();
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
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        const user_id = if (user_identifier) |identifier|
            try resolveUserIdentifier(&tx, identifier)
        else
            null;
        var name_buffer: [64]u8 = undefined;
        const policy_name = if (user_id) |id|
            try std.fmt.bufPrint(&name_buffer, "user:{d}", .{id})
        else
            "default";
        var row: model.RatioPolicy = try model.RatioPolicies.getUnique(&tx, 0, .{policy_name}) orelse
            .{ .name = policy_name, .minimum_ratio_bp = 0, .grace_download_bytes = 0, .grace_seconds = 0 };
        row.minimum_ratio_bp = minimum_ratio_bp;
        row.grace_download_bytes = @intCast(download_grace_bytes);
        row.grace_seconds = @intCast(account_age_grace_seconds);
        row.maximum_hit_and_runs = maximum_hit_and_runs;
        row.restriction_seconds = if (restriction_seconds) |seconds| @intCast(seconds) else null;
        row.seed_only_recovery = seed_only_recovery;
        row.enabled = true;
        const policy_id = if (row.id == 0)
            (try insertRow(model.RatioPolicies, &tx, row)).id
        else blk: {
            try updateRow(model.RatioPolicies, &tx, row);
            break :blk row.id;
        };
        if (user_id) |id| {
            var override = try model.UserLimitOverrides.get(&tx, .{id}) orelse
                model.UserLimitOverride{ .user_id = id };
            override.ratio_policy_id = policy_id;
            upsert(model.UserLimitOverrides, &tx, override) catch |err| return mapConstraint(err);
        }
        const generation = try bumpGeneration(&tx, principal.admin_id, now);
        try appendAudit(
            &tx,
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
        return finishResponse(self, &tx, principal, request_id, request_digest, 200, response_json, now);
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

        var candidates: [256]RatioCandidate = undefined;
        var scan: RatioScan = undefined;
        var transitions: usize = 0;
        {
            var tx = try self.store.read();
            defer tx.deinit();
            scan = try collectRatioCandidates(&tx, self.ratio_scan_cursor, maximum_users, now, &candidates);
            transitions = countRatioTransitions(candidates[0..scan.count]);
        }
        var generation: ?u64 = null;
        if (transitions != 0) {
            // Re-evaluate inside the write transaction so the transitions
            // applied are exactly those of the committed snapshot.
            var tx = try self.beginBackgroundWrite();
            defer tx.deinit();
            scan = try collectRatioCandidates(&tx, self.ratio_scan_cursor, maximum_users, now, &candidates);
            transitions = countRatioTransitions(candidates[0..scan.count]);
            if (transitions != 0) {
                generation = try bumpSystemGeneration(&tx, now);
                const new_generation = generation.?;
                for (candidates[0..scan.count]) |candidate| {
                    const action_changed = candidate.existing_id != null and
                        candidate.should_restrict and
                        candidate.existing_seed_only !=
                            candidate.seed_only_recovery;
                    if ((!candidate.should_restrict or action_changed) and
                        candidate.existing_id != null)
                    {
                        if (try model.EnforcementActions.get(&tx, .{candidate.existing_id.?})) |existing| {
                            if (existing.cleared_at == null) {
                                var cleared = existing;
                                cleared.cleared_at = now;
                                try model.EnforcementActions.update(&tx, cleared);
                            }
                        }
                        try appendSystemAudit(&tx, "enforcement.auto.clear", candidate.user_id, now);
                    }
                    if (candidate.should_restrict and
                        (candidate.existing_id == null or action_changed))
                    {
                        _ = try model.EnforcementActions.insert(&tx, .{
                            .user_id = candidate.user_id,
                            .action = if (candidate.seed_only_recovery) .restrict_leech else .@"suspend",
                            .starts_at = now,
                            .expires_at = if (candidate.restriction_seconds) |seconds|
                                std.math.add(i64, now, @intCast(seconds)) catch return error.InvalidRatioPolicy
                            else
                                null,
                            .source = .policy,
                            .reason = "ratio or seeding policy",
                            .policy_generation = @intCast(new_generation),
                        });
                        try appendSystemAudit(&tx, "enforcement.auto.restrict", candidate.user_id, now);
                    }
                }
                try tx.commit();
            }
        }
        self.ratio_scan_cursor = if (scan.count < maximum_users)
            0
        else
            scan.last_user_id;
        return .{
            .examined = scan.count,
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
        var candidates: [256]ObligationCandidate = undefined;
        var scan: ObligationScan = undefined;
        {
            var tx = try self.store.read();
            defer tx.deinit();
            scan = try collectObligations(&tx, self.obligation_scan_cursor, maximum_snatches, now, &candidates);
        }
        var transitions: usize = 0;
        if (scan.planned != 0) {
            var tx = try self.beginBackgroundWrite();
            defer tx.deinit();
            scan = try collectObligations(&tx, self.obligation_scan_cursor, maximum_snatches, now, &candidates);
            for (candidates[0..scan.count]) |candidate| {
                const next = candidate.next orelse continue;
                if (next == candidate.snatch.obligation_state) continue;
                var snatch = candidate.snatch;
                snatch.obligation_state = next;
                try model.Snatches.update(&tx, snatch);
                transitions += 1;
            }
            try tx.commit();
        }
        self.obligation_scan_cursor = if (scan.count < maximum_snatches)
            0
        else
            scan.last_id;
        return .{
            .examined = scan.count,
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
        const empty: BonusEvaluation = .{
            .examined = 0,
            .awarded_micropoints = 0,
            .automatic_redemptions = 0,
        };
        const cutoff = std.math.sub(i64, now, settlement) catch return empty;

        {
            var tx = try self.store.read();
            defer tx.deinit();
            const bonus_policy = try model.BonusPolicies.get(&tx, .{@as(i64, 1)}) orelse
                return error.BonusPolicyMissing;
            if (!bonus_policy.enabled or bonus_policy.micropoints_per_seed_hour == 0) return empty;
            var probe: [1]model.LedgerEntry = undefined;
            if (try collectBonusSources(&tx, bonus_policy.accrue_after_ledger_id, cutoff, &probe) == 0)
                return empty;
        }

        var tx = try self.beginBackgroundWrite();
        defer tx.deinit();
        const bonus_policy = try model.BonusPolicies.get(&tx, .{@as(i64, 1)}) orelse
            return error.BonusPolicyMissing;
        if (!bonus_policy.enabled or bonus_policy.micropoints_per_seed_hour == 0) return empty;
        const rate = bonus_policy.micropoints_per_seed_hour;
        var candidates: [256]model.LedgerEntry = undefined;
        const candidate_count = try collectBonusSources(
            &tx,
            bonus_policy.accrue_after_ledger_id,
            cutoff,
            candidates[0..maximum_sources],
        );
        if (candidate_count == 0) return empty;

        var awarded_total: u64 = 0;
        var automatic_redemptions: usize = 0;
        for (candidates[0..candidate_count]) |candidate| {
            const competing = try countCompetingTorrents(&tx, candidate);
            const eligible = competing < bonus_policy.maximum_credited_torrents;

            var award: i64 = 0;
            if (eligible) {
                var state = try model.BonusAccrualStates.get(&tx, .{ candidate.user_id, candidate.torrent_id }) orelse
                    model.BonusAccrualState{
                        .user_id = candidate.user_id,
                        .torrent_id = candidate.torrent_id,
                        .updated_at = now,
                    };
                state.eligible_seed_seconds = std.math.add(
                    i64,
                    state.eligible_seed_seconds,
                    candidate.seed_seconds_delta,
                ) catch return error.BonusAccrualOverflow;
                const source_numerator = std.math.mul(
                    i64,
                    candidate.seed_seconds_delta,
                    rate,
                ) catch return error.BonusAccrualOverflow;
                if (!state.qualified and
                    state.eligible_seed_seconds < bonus_policy.minimum_seed_seconds)
                {
                    state.pending_numerator = std.math.add(
                        i64,
                        state.pending_numerator,
                        source_numerator,
                    ) catch return error.BonusAccrualOverflow;
                } else {
                    state.qualified = true;
                    var numerator = std.math.add(
                        i64,
                        state.pending_numerator,
                        source_numerator,
                    ) catch return error.BonusAccrualOverflow;
                    numerator = std.math.add(
                        i64,
                        numerator,
                        state.remainder_numerator,
                    ) catch return error.BonusAccrualOverflow;
                    award = @divFloor(numerator, 3600);
                    state.remainder_numerator = @mod(numerator, 3600);
                    state.pending_numerator = 0;
                }
                state.updated_at = now;
                try upsert(model.BonusAccrualStates, &tx, state);
            }

            var totals = try model.UserTotalsTable.get(&tx, .{candidate.user_id}) orelse
                return error.DatabaseError;
            if (award > 0) {
                const available = @max(
                    @as(i64, 0),
                    bonus_policy.balance_cap_micropoints -| totals.bonus_micropoints,
                );
                award = @min(award, available);
            }
            if (award > 0) {
                totals.bonus_micropoints = std.math.add(i64, totals.bonus_micropoints, award) catch
                    return error.BonusAccrualOverflow;
                _ = try model.BonusLedger.insert(&tx, .{
                    .user_id = candidate.user_id,
                    .occurred_at = now,
                    .kind = "accrual",
                    .micropoints_delta = award,
                    .reason = "automatic seed-time accrual",
                    .source_ledger_id = candidate.id,
                });
                awarded_total = std.math.add(
                    u64,
                    awarded_total,
                    @intCast(award),
                ) catch return error.BonusAccrualOverflow;
            }

            if (award > 0 and bonus_policy.automatic_redemption_threshold_micropoints != null and
                totals.bonus_micropoints >= bonus_policy.automatic_redemption_threshold_micropoints.? and
                totals.bonus_micropoints >= bonus_policy.automatic_redemption_micropoints.?)
            {
                const points = bonus_policy.automatic_redemption_micropoints.?;
                const upload = bonus_policy.automatic_upload_credit_bytes.?;
                totals.bonus_micropoints -= points;
                totals.credited_uploaded = std.math.add(i64, totals.credited_uploaded, upload) catch
                    return error.BonusAccrualOverflow;
                _ = try model.BonusLedger.insert(&tx, .{
                    .user_id = candidate.user_id,
                    .occurred_at = now,
                    .kind = "automatic_redemption",
                    .micropoints_delta = -points,
                    .upload_credit_delta = upload,
                    .reason = "automatic bonus redemption",
                    .source_ledger_id = candidate.id,
                });
                automatic_redemptions += 1;
            }
            totals.updated_at = now;
            try model.UserTotalsTable.update(&tx, totals);

            _ = try model.BonusAccrualSources.insert(&tx, .{
                .source_ledger_id = candidate.id,
                .user_id = candidate.user_id,
                .torrent_id = candidate.torrent_id,
                .source_seed_seconds = candidate.seed_seconds_delta,
                .eligible = eligible,
                .micropoints_awarded = award,
                .policy_generation = bonus_policy.generation,
                .processed_at = now,
            });
        }
        try tx.commit();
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
        var tx = try self.store.read();
        defer tx.deinit();
        const torrent_id = try resolveTorrentIdentifier(&tx, identifier);
        const torrent = try model.Torrents.get(&tx, .{torrent_id}) orelse return error.NamedObjectNotFound;
        var sums: model.UserTorrentTotals = .{ .user_id = 0, .torrent_id = torrent_id, .last_activity_at = 0 };
        var users: i64 = 0;
        {
            var it = try model.UserTorrentTotalsTable.scanIndex(&tx, 0, .{torrent_id}, .{});
            defer it.deinit();
            while (try it.next()) |row| {
                sums.raw_uploaded +|= row.raw_uploaded;
                sums.raw_downloaded +|= row.raw_downloaded;
                sums.credited_uploaded +|= row.credited_uploaded;
                sums.charged_downloaded +|= row.charged_downloaded;
                sums.seed_seconds +|= row.seed_seconds;
                sums.snatches +|= row.snatches;
                users += 1;
            }
        }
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
                torrent.id,
                torrent.info_hash[0..],
                torrent.size_bytes,
                @tagName(torrent.access),
                if (torrent.enabled) "true" else "false",
                sums.raw_uploaded,
                sums.raw_downloaded,
                sums.credited_uploaded,
                sums.charged_downloaded,
                sums.seed_seconds,
                sums.snatches,
                users,
                try countActiveTorrentSessions(&tx, torrent_id, null),
            },
        );
        try writeRatio(&writer, sums.credited_uploaded, sums.charged_downloaded);
        try writer.writeAll("}}");
        return writer.buffered();
    }

    pub fn showUserTorrentAccounting(
        self: *Service,
        user_identifier: []const u8,
        torrent_identifier: []const u8,
        output: []u8,
    ) ![]const u8 {
        var tx = try self.store.read();
        defer tx.deinit();
        const user_id = try resolveUserIdentifier(&tx, user_identifier);
        const torrent_id = try resolveTorrentIdentifier(&tx, torrent_identifier);
        const user = try model.Users.get(&tx, .{user_id}) orelse return error.NamedObjectNotFound;
        const torrent = try model.Torrents.get(&tx, .{torrent_id}) orelse return error.NamedObjectNotFound;
        const stored = try model.UserTorrentTotalsTable.get(&tx, .{ user_id, torrent_id });
        const totals: model.UserTorrentTotals = stored orelse
            .{ .user_id = user_id, .torrent_id = torrent_id, .last_activity_at = 0 };
        var writer = std.Io.Writer.fixed(output);
        try writer.print(
            "{{\"ok\":true,\"user\":{{\"id\":{d},\"name\":{f}}}," ++
                "\"torrent\":{{\"id\":{d},\"info_hash\":\"{x}\"}}," ++
                "\"totals\":{{\"raw_uploaded\":{d}," ++
                "\"raw_downloaded\":{d},\"credited_uploaded\":{d}," ++
                "\"charged_downloaded\":{d},\"seed_seconds\":{d}," ++
                "\"snatches\":{d},\"last_activity_at\":",
            .{
                user.id,
                std.json.fmt(user.name, .{}),
                torrent.id,
                torrent.info_hash[0..],
                totals.raw_uploaded,
                totals.raw_downloaded,
                totals.credited_uploaded,
                totals.charged_downloaded,
                totals.seed_seconds,
                totals.snatches,
            },
        );
        try writeOptionalInt(&writer, if (stored) |value| value.last_activity_at else null);
        try writer.print(
            ",\"active_sessions\":{d},",
            .{try countActiveTorrentSessions(&tx, torrent_id, user_id)},
        );
        try writeRatio(&writer, totals.credited_uploaded, totals.charged_downloaded);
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
        var tx = try self.store.read();
        defer tx.deinit();
        var rows = PageRows.init(page);
        var it = try model.Sessions.scanFrom(&tx, .{PageRows.descendingStart(page)}, .{ .reverse = true });
        defer it.deinit();
        var writer = std.Io.Writer.fixed(output);
        try writer.writeAll("{\"ok\":true,\"sessions\":[");
        var first = true;
        while (try it.next()) |session| {
            const user = try model.Users.get(&tx, .{session.user_id}) orelse continue;
            const torrent = try model.Torrents.get(&tx, .{session.torrent_id}) orelse continue;
            if (!rows.admit(&writer, session.id)) break;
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
                    session.id,
                    session.user_id,
                    std.json.fmt(user.name, .{}),
                    session.torrent_id,
                    torrent.info_hash[0..],
                    session.counter_epoch,
                    session.last_sequence,
                    session.last_uploaded,
                    session.last_downloaded,
                    session.last_left,
                    session.first_seen_at,
                    session.last_seen_at,
                },
            );
            try writeOptionalInt(&writer, session.stopped_at);
            try writer.print(
                ",\"state\":\"{s}\",\"anomaly_score\":{d}," ++
                    "\"session_incarnation\":{d}}}",
                .{ @tagName(session.state), session.anomaly_score, session.session_incarnation },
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
        var tx = try self.store.read();
        defer tx.deinit();
        var rows = PageRows.init(page);
        var it = try model.Snatches.scanFrom(&tx, .{PageRows.descendingStart(page)}, .{ .reverse = true });
        defer it.deinit();
        var writer = std.Io.Writer.fixed(output);
        try writer.writeAll("{\"ok\":true,\"snatches\":[");
        var first = true;
        while (try it.next()) |snatch| {
            const user = try model.Users.get(&tx, .{snatch.user_id}) orelse continue;
            const torrent = try model.Torrents.get(&tx, .{snatch.torrent_id}) orelse continue;
            if (!rows.admit(&writer, snatch.id)) break;
            if (!first) try writer.writeByte(',');
            first = false;
            try writer.print(
                "{{\"id\":{d},\"user_id\":{d},\"user_name\":{f}," ++
                    "\"torrent_id\":{d},\"info_hash\":\"{x}\"," ++
                    "\"session_id\":{d},\"completed_at\":{d}," ++
                    "\"downloaded_in_epoch\":{d},\"seed_seconds\":{d}," ++
                    "\"obligation_state\":\"{s}\",\"deadline_at\":",
                .{
                    snatch.id,
                    snatch.user_id,
                    std.json.fmt(user.name, .{}),
                    snatch.torrent_id,
                    torrent.info_hash[0..],
                    snatch.session_id,
                    snatch.completed_at,
                    snatch.downloaded_in_epoch,
                    snatch.seed_seconds,
                    @tagName(snatch.obligation_state),
                },
            );
            try writeOptionalInt(&writer, snatch.deadline_at);
            try writer.print(
                ",\"required_seed_seconds\":{d}," ++
                    "\"required_ratio_bp\":{d},\"grace_until\":",
                .{ snatch.required_seed_seconds, snatch.required_ratio_bp },
            );
            try writeOptionalInt(&writer, snatch.grace_until);
            try writer.print(
                ",\"policy_generation\":{d}," ++
                    "\"allowed_active_violations\":{d}}}",
                .{ snatch.policy_generation, snatch.allowed_active_violations },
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
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        var snatch = try model.Snatches.get(&tx, .{snatch_id}) orelse return error.ObligationNotFound;
        const completed_at = snatch.completed_at;
        if (snatch.required_seed_seconds < 0 or snatch.required_ratio_bp < 0 or completed_at < 0)
            return error.InvalidObligationRecord;
        switch (action) {
            .waive => {
                if (snatch.obligation_state != .open and snatch.obligation_state != .missed)
                    return error.InvalidObligationTransition;
                snatch.obligation_state = .waived;
            },
            .reset => {
                if (snatch.required_seed_seconds == 0 and snatch.required_ratio_bp == 0)
                    return error.InvalidObligation;
                if (snatch.obligation_state == .open)
                    return error.InvalidObligationTransition;
                if (snatch.obligation_state != .satisfied and snatch.obligation_state != .missed and
                    snatch.obligation_state != .waived)
                    return error.InvalidObligationTransition;
                const grace_duration = if (snatch.grace_until) |value|
                    @max(value - completed_at, 0)
                else
                    0;
                const deadline_duration = if (snatch.deadline_at) |value|
                    @max(value - completed_at, grace_duration)
                else
                    grace_duration;
                snatch.grace_until = std.math.add(i64, now, grace_duration) catch
                    return error.InvalidObligation;
                snatch.deadline_at = std.math.add(i64, now, deadline_duration) catch
                    return error.InvalidObligation;
                snatch.obligation_state = .open;
            },
        }
        try updateRow(model.Snatches, &tx, snatch);
        const generation = try bumpGeneration(&tx, principal.admin_id, now);
        try appendAudit(
            &tx,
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
        return finishResponse(self, &tx, principal, request_id, request_digest, 200, response_json, now);
    }

    pub fn reconcileAccounting(
        self: *Service,
        pending_observations: usize,
        output: []u8,
    ) ![]const u8 {
        var tx = try self.store.read();
        defer tx.deinit();
        const report = try reconcile(&tx);
        const consistent = report.user_mismatches == 0 and
            report.user_torrent_mismatches == 0 and
            report.bonus_mismatches == 0 and
            report.bonus_source_mismatches == 0 and
            report.snatch_rows == report.completion_rows and
            report.stopped_cleanup_losses == 0 and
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
                report.ledger_rows,
                report.adjustment_rows,
                report.bonus_rows,
                report.bonus_mismatches,
                report.bonus_source_mismatches,
                report.user_mismatches,
                report.user_torrent_mismatches,
                report.snatch_rows,
                report.completion_rows,
                report.stopped_cleanup_losses,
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
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        var user = try model.Users.getUnique(&tx, 0, .{user_name}) orelse return error.UserNotFound;
        user.state = switch (state) {
            .enabled => .enabled,
            .disabled => .disabled,
            .deleted => .deleted,
        };
        user.disabled_at = if (state == .enabled) null else now;
        try updateRow(model.Users, &tx, user);
        const generation = try bumpGeneration(&tx, principal.admin_id, now);
        const operation = switch (state) {
            .enabled => "user.enable",
            .disabled => "user.disable",
            .deleted => "user.delete",
        };
        try appendAudit(&tx, principal, request_id, operation, "user", user.id, now);
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"user\":{{\"id\":{d},\"state\":\"{s}\"}}}}",
            .{ generation, user.id, @tagName(state) },
        );
        return finishResponse(self, &tx, principal, request_id, request_digest, 200, response_json, now);
    }

    pub fn listGroups(self: *Service, output: []u8) ![]const u8 {
        return self.listGroupsPage(.{}, output);
    }

    fn listGroupsPage(self: *Service, page: paging.Page, output: []u8) ![]const u8 {
        var tx = try self.store.read();
        defer tx.deinit();
        var rows = PageRows.init(page);
        var it = try model.Groups.scanFrom(&tx, .{PageRows.ascendingStart(page)}, .{});
        defer it.deinit();
        var writer = std.Io.Writer.fixed(output);
        try writer.writeAll("{\"ok\":true,\"groups\":[");
        var first = true;
        while (try it.next()) |group| {
            if (!group.enabled) continue;
            if (!rows.admit(&writer, group.id)) break;
            if (!first) try writer.writeByte(',');
            first = false;
            try writer.print("{{\"id\":{d},\"name\":", .{group.id});
            try writeString(&writer, group.name);
            try writer.print(",\"slot\":{d}}}", .{group.hot_slot orelse 0});
        }
        try rows.finish(&writer);
        return writer.buffered();
    }

    pub fn listAudit(self: *Service, output: []u8) ![]const u8 {
        return self.listAuditPage(.{}, output);
    }

    fn listAuditPage(self: *Service, page: paging.Page, output: []u8) ![]const u8 {
        var tx = try self.store.read();
        defer tx.deinit();
        var rows = PageRows.init(page);
        var it = try model.Audit.scanFrom(&tx, .{PageRows.descendingStart(page)}, .{ .reverse = true });
        defer it.deinit();
        var writer = std.Io.Writer.fixed(output);
        try writer.writeAll("{\"ok\":true,\"events\":[");
        var first = true;
        while (try it.next()) |event| {
            if (!rows.admit(&writer, event.id)) break;
            if (!first) try writer.writeByte(',');
            first = false;
            try writer.print("{{\"id\":{d},\"occurred_at\":{d},\"admin\":", .{ event.id, event.occurred_at });
            if (event.admin_id) |admin_id| {
                try writer.print("{{\"id\":{d},\"name\":", .{admin_id});
                const admin = try model.Admins.get(&tx, .{admin_id});
                try writeOptionalString(&writer, if (admin) |value| value.name else null);
                try writer.writeByte('}');
            } else {
                try writer.writeAll("null");
            }
            try writer.writeAll(",\"admin_token_id\":");
            try writeOptionalInt(&writer, event.admin_token_id);
            try writer.writeAll(",\"operation\":");
            try writeString(&writer, event.operation);
            try writer.writeAll(",\"target_type\":");
            try writeOptionalString(&writer, event.target_type);
            try writer.writeAll(",\"target_id\":");
            try writeOptionalInt(&writer, event.target_id);
            try writer.writeAll(",\"request_id\":");
            try writeOptionalString(&writer, event.request_id);
            try writer.writeAll(",\"remote_source_fingerprint\":");
            if (event.remote_fingerprint) |fingerprint| {
                if (fingerprint.len != 16)
                    return error.InvalidAuditFingerprint;
                const encoded = std.fmt.bytesToHex(fingerprint[0..16].*, .lower);
                try writer.print("\"{s}\"", .{&encoded});
            } else {
                try writer.writeAll("null");
            }
            try writer.print(
                ",\"success\":{},\"detail\":{s}}}",
                .{ event.success, event.detail_json },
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
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        const operation = switch (action) {
            .shutdown => "service.shutdown",
            .reload => "service.reload",
        };
        const response_status: u16 = switch (action) {
            .shutdown => 202,
            .reload => 200,
        };
        const response = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"action\":\"{s}\"}}",
            .{@tagName(action)},
        );
        errdefer self.allocator.free(response);
        try appendAudit(&tx, principal, request_id, operation, "service", 0, now);
        return finishResponse(self, &tx, principal, request_id, request_digest, response_status, response, now);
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
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        var used_slots: u64 = 0;
        {
            var it = try model.Groups.scan(&tx, .{}, .{});
            defer it.deinit();
            while (try it.next()) |group| {
                if (!group.enabled) continue;
                const slot = group.hot_slot orelse continue;
                if (slot < 0 or slot > 63) return error.InvalidGroupSlot;
                used_slots |= @as(u64, 1) << @intCast(slot);
            }
        }
        if (used_slots == std.math.maxInt(u64))
            return error.ActiveGroupLimitReached;
        const free_slot: u6 = @intCast(@ctz(~used_slots));
        const group = try insertRow(model.Groups, &tx, .{ .name = name, .hot_slot = free_slot });
        const generation = try bumpGeneration(&tx, principal.admin_id, now);
        try appendAudit(&tx, principal, request_id, "group.add", "group", group.id, now);
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"group\":{{\"id\":{d},\"slot\":{d}}}}}",
            .{ generation, group.id, free_slot },
        );
        return finishResponse(self, &tx, principal, request_id, request_digest, 201, response_json, now);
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
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        var group = try enabledGroupByName(&tx, name);
        group.enabled = false;
        group.hot_slot = null;
        try updateRow(model.Groups, &tx, group);
        const generation = try bumpGeneration(&tx, principal.admin_id, now);
        try appendAudit(&tx, principal, request_id, "group.delete", "group", group.id, now);
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"group\":{{\"id\":{d},\"state\":\"deleted\"}}}}",
            .{ generation, group.id },
        );
        return finishResponse(self, &tx, principal, request_id, request_digest, 200, response_json, now);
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
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        const user = try model.Users.getUnique(&tx, 0, .{user_name}) orelse return error.NamedObjectNotFound;
        if (user.state == .deleted) return error.NamedObjectNotFound;
        const group = try enabledGroupByName(&tx, group_name);
        switch (action) {
            .add => _ = try insertRow(model.UserGroups, &tx, .{ .user_id = user.id, .group_id = group.id }),
            .remove => _ = try model.UserGroups.delete(&tx, .{ user.id, group.id }),
        }
        const generation = try bumpGeneration(&tx, principal.admin_id, now);
        try appendAudit(
            &tx,
            principal,
            request_id,
            if (action == .add) "user.group.add" else "user.group.remove",
            "user",
            user.id,
            now,
        );
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"user_id\":{d},\"group_id\":{d},\"action\":\"{s}\"}}",
            .{ generation, user.id, group.id, @tagName(action) },
        );
        return finishResponse(self, &tx, principal, request_id, request_digest, 200, response_json, now);
    }

    pub fn listTorrents(self: *Service, output: []u8) ![]const u8 {
        return self.listTorrentsPage(.{}, output);
    }

    fn listTorrentsPage(self: *Service, page: paging.Page, output: []u8) ![]const u8 {
        var tx = try self.store.read();
        defer tx.deinit();
        var rows = PageRows.init(page);
        var it = try model.Torrents.scanFrom(&tx, .{PageRows.ascendingStart(page)}, .{});
        defer it.deinit();
        var writer = std.Io.Writer.fixed(output);
        try writer.writeAll("{\"ok\":true,\"torrents\":[");
        var first = true;
        while (try it.next()) |torrent| {
            if (!rows.admit(&writer, torrent.id)) break;
            if (!first) try writer.writeByte(',');
            first = false;
            try writer.print(
                "{{\"id\":{d},\"info_hash\":\"{x}\",\"size_bytes\":{d}," ++
                    "\"access\":\"{s}\",\"configured_access\":\"{s}\"," ++
                    "\"enabled\":{s},\"upload_multiplier_bp\":{d}," ++
                    "\"download_multiplier_bp\":{d},\"seed_policy\":",
                .{
                    torrent.id,
                    torrent.info_hash[0..],
                    torrent.size_bytes,
                    if (!torrent.enabled) "denied" else @tagName(torrent.access),
                    @tagName(torrent.access),
                    if (torrent.enabled) "true" else "false",
                    torrent.upload_multiplier_bp,
                    torrent.download_multiplier_bp,
                },
            );
            if (try torrentSeedPolicy(&tx, torrent.id)) |seed_policy|
                try writeSeedPolicy(&writer, seed_policy)
            else
                try writer.writeAll("null");
            try writer.writeByte('}');
        }
        try rows.finish(&writer);
        return writer.buffered();
    }

    pub fn showTorrent(
        self: *Service,
        identifier: []const u8,
        output: []u8,
    ) ![]const u8 {
        var tx = try self.store.read();
        defer tx.deinit();
        const torrent_id = try resolveTorrentIdentifier(&tx, identifier);
        const torrent = try model.Torrents.get(&tx, .{torrent_id}) orelse return error.NamedObjectNotFound;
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
                torrent.id,
                torrent.info_hash[0..],
                torrent.size_bytes,
                if (!torrent.enabled) "denied" else @tagName(torrent.access),
                @tagName(torrent.access),
                if (torrent.enabled) "true" else "false",
                torrent.completed_total,
                torrent.upload_multiplier_bp,
                torrent.download_multiplier_bp,
                torrent.created_at,
                torrent.updated_at,
            },
        );
        {
            var links = try model.TorrentGroups.scan(&tx, .{torrent_id}, .{});
            defer links.deinit();
            var first = true;
            var listed: usize = 0;
            while (listed < 100) {
                const link = try links.next() orelse break;
                const group = try model.Groups.get(&tx, .{link.group_id}) orelse continue;
                if (!first) try writer.writeByte(',');
                first = false;
                listed += 1;
                try writer.print("{{\"id\":{d},\"name\":{f}}}", .{ group.id, std.json.fmt(group.name, .{}) });
            }
        }
        try writer.writeAll("],\"seed_policy\":");
        if (try torrentSeedPolicy(&tx, torrent_id)) |seed_policy| {
            try writeSeedPolicy(&writer, seed_policy);
            try writer.writeAll("}}");
        } else {
            try writer.writeAll("null}}");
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
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        const torrent = try insertRow(model.Torrents, &tx, .{
            .info_hash = info_hash,
            .size_bytes = @intCast(size_bytes),
            .access = if (access == .private) .private else .public,
            .enabled = access != .denied,
            .created_at = now,
            .updated_at = now,
        });
        const generation = try bumpGeneration(&tx, principal.admin_id, now);
        try appendAudit(&tx, principal, request_id, "torrent.add", "torrent", torrent.id, now);
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"torrent\":{{\"id\":{d},\"info_hash\":\"{s}\",\"access\":\"{s}\"}}}}",
            .{ generation, torrent.id, info_hash_hex, @tagName(access) },
        );
        return finishResponse(self, &tx, principal, request_id, request_digest, 201, response_json, now);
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
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        var torrent = try model.Torrents.getUnique(&tx, 0, .{info_hash}) orelse
            return error.NamedObjectNotFound;
        switch (access) {
            .denied => torrent.enabled = false,
            .public, .private => {
                torrent.access = if (access == .private) .private else .public;
                torrent.enabled = true;
            },
        }
        torrent.updated_at = now;
        try updateRow(model.Torrents, &tx, torrent);
        return finishTorrentMutation(self, &tx, principal, request_id, request_digest, "torrent.access.set", torrent.id, access, now);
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
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        const torrent_id = try resolveTorrentIdentifier(&tx, identifier);
        var torrent = try model.Torrents.get(&tx, .{torrent_id}) orelse return error.NamedObjectNotFound;
        torrent.enabled = false;
        torrent.updated_at = now;
        try updateRow(model.Torrents, &tx, torrent);
        const generation = try bumpGeneration(&tx, principal.admin_id, now);
        try appendAudit(&tx, principal, request_id, "torrent.remove", "torrent", torrent_id, now);
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"torrent_id\":{d}," ++
                "\"enabled\":false,\"access\":\"denied\"}}",
            .{ generation, torrent_id },
        );
        return finishResponse(self, &tx, principal, request_id, request_digest, 200, response_json, now);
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
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        const torrent_id = try findTorrentId(&tx, info_hash);
        const group = try enabledGroupByName(&tx, group_name);
        switch (action) {
            .add => _ = try insertRow(model.TorrentGroups, &tx, .{ .torrent_id = torrent_id, .group_id = group.id }),
            .remove => _ = try model.TorrentGroups.delete(&tx, .{ torrent_id, group.id }),
        }
        const generation = try bumpGeneration(&tx, principal.admin_id, now);
        try appendAudit(
            &tx,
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
            .{ generation, torrent_id, group.id, @tagName(action) },
        );
        return finishResponse(self, &tx, principal, request_id, request_digest, 200, response_json, now);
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
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        var torrent = try model.Torrents.getUnique(&tx, 0, .{info_hash}) orelse
            return error.NamedObjectNotFound;
        torrent.upload_multiplier_bp = upload_bp;
        torrent.download_multiplier_bp = download_bp;
        torrent.updated_at = now;
        try updateRow(model.Torrents, &tx, torrent);
        const generation = try bumpGeneration(&tx, principal.admin_id, now);
        try appendAudit(&tx, principal, request_id, "torrent.multiplier.set", "torrent", torrent.id, now);
        const response_json = try std.fmt.allocPrint(
            self.allocator,
            "{{\"ok\":true,\"generation\":{d},\"torrent_id\":{d},\"upload_multiplier_bp\":{d},\"download_multiplier_bp\":{d}}}",
            .{ generation, torrent.id, upload_bp, download_bp },
        );
        return finishResponse(self, &tx, principal, request_id, request_digest, 200, response_json, now);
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
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        const torrent_id = try findTorrentId(&tx, info_hash);
        const policy_id = if (try model.TorrentSeedPolicies.get(&tx, .{torrent_id})) |link| existing: {
            if (try model.SeedPolicies.get(&tx, .{link.policy_id})) |stored| {
                var seed_policy = stored;
                seed_policy.required_seed_seconds = @intCast(required_seed_seconds);
                seed_policy.minimum_ratio_bp = minimum_ratio_bp;
                seed_policy.completion_grace_seconds = @intCast(completion_grace_seconds);
                seed_policy.deadline_seconds = @intCast(deadline_seconds);
                seed_policy.allowed_active_violations = allowed_active_violations;
                seed_policy.enabled = true;
                try updateRow(model.SeedPolicies, &tx, seed_policy);
            }
            break :existing link.policy_id;
        } else created: {
            const name = try std.fmt.allocPrint(tx.allocator(), "torrent:{s}", .{info_hash_hex});
            const seed_policy = try insertRow(model.SeedPolicies, &tx, .{
                .name = name,
                .required_seed_seconds = @intCast(required_seed_seconds),
                .deadline_seconds = @intCast(deadline_seconds),
                .minimum_ratio_bp = minimum_ratio_bp,
                .completion_grace_seconds = @intCast(completion_grace_seconds),
                .allowed_active_violations = allowed_active_violations,
            });
            _ = try insertRow(model.TorrentSeedPolicies, &tx, .{ .torrent_id = torrent_id, .policy_id = seed_policy.id });
            break :created seed_policy.id;
        };
        const generation = try bumpGeneration(&tx, principal.admin_id, now);
        try appendAudit(&tx, principal, request_id, "torrent.seed-policy.set", "torrent", torrent_id, now);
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
        return finishResponse(self, &tx, principal, request_id, request_digest, 200, response_json, now);
    }

    pub fn listBans(self: *Service, output: []u8) ![]const u8 {
        return self.listBansPage(.{}, output);
    }

    fn listBansPage(self: *Service, page: paging.Page, output: []u8) ![]const u8 {
        var tx = try self.store.read();
        defer tx.deinit();
        var rows = PageRows.init(page);
        var it = try model.Bans.scanFrom(&tx, .{PageRows.ascendingStart(page)}, .{});
        defer it.deinit();
        var writer = std.Io.Writer.fixed(output);
        try writer.writeAll("{\"ok\":true,\"bans\":[");
        var first = true;
        while (try it.next()) |ban| {
            if (!rows.admit(&writer, ban.id)) break;
            if (!first) try writer.writeByte(',');
            first = false;
            const kind = banSubjectType(ban.subject_type);
            var subject_buffer: [192]u8 = undefined;
            const subject = try renderBanSubject(&subject_buffer, kind, ban.subject_value);
            try writer.print(
                "{{\"id\":{d},\"subject_type\":\"{s}\",\"subject\":",
                .{ ban.id, @tagName(kind) },
            );
            try writeString(&writer, subject);
            try writer.print(",\"starts_at\":{d},\"expires_at\":", .{ban.starts_at});
            try writeOptionalInt(&writer, ban.expires_at);
            try writer.print(",\"enabled\":{s},\"reason\":", .{if (ban.enabled) "true" else "false"});
            try writeString(&writer, ban.reason);
            try writer.print(
                ",\"created_by\":{d},\"created_at\":{d}}}",
                .{ ban.created_by, ban.created_at },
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
        const expires_at = try expirationFromDuration(now, expires_in_seconds);
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        const canonical = try canonicalBanSubject(&tx, requested_type, subject);
        {
            var duplicate = try model.Bans.scanIndex(&tx, 0, .{ banSubject(canonical.kind), canonical.value(), true }, .{});
            defer duplicate.deinit();
            while (try duplicate.next()) |ban| {
                if (ban.expires_at == null or ban.expires_at.? > now) return error.BanAlreadyExists;
            }
        }
        const ban = try insertRow(model.Bans, &tx, .{
            .subject_type = banSubject(canonical.kind),
            .subject_value = canonical.value(),
            .starts_at = now,
            .expires_at = expires_at,
            .reason = reason,
            .created_by = principal.admin_id,
            .created_at = now,
        });
        return finishSimpleMutation(self, &tx, principal, request_id, request_digest, "ban.add", "ban", ban.id, 201, now);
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
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        var ban = try model.Bans.get(&tx, .{@as(i64, @intCast(ban_id))}) orelse return error.BanNotFound;
        if (!ban.enabled) return error.BanNotFound;
        ban.enabled = false;
        try updateRow(model.Bans, &tx, ban);
        return finishSimpleMutation(self, &tx, principal, request_id, request_digest, "ban.remove", "ban", ban.id, 200, now);
    }

    pub fn listClientRules(self: *Service, output: []u8) ![]const u8 {
        return self.listClientRulesPage(.{}, output);
    }

    fn listClientRulesPage(self: *Service, page: paging.Page, output: []u8) ![]const u8 {
        var tx = try self.store.read();
        defer tx.deinit();
        var rows = PageRows.init(page);
        var it = try model.ClientRules.scanFrom(&tx, .{PageRows.ascendingStart(page)}, .{});
        defer it.deinit();
        var writer = std.Io.Writer.fixed(output);
        try writer.writeAll("{\"ok\":true,\"client_rules\":[");
        var first = true;
        while (try it.next()) |rule| {
            if (!rows.admit(&writer, rule.id)) break;
            if (!first) try writer.writeByte(',');
            first = false;
            try writer.print(
                "{{\"id\":{d},\"action\":\"{s}\",\"peer_id_prefix_hex\":",
                .{ rule.id, @tagName(rule.action) },
            );
            if (rule.peer_id_prefix) |prefix| {
                var hex_buffer: [40]u8 = undefined;
                var hex_writer = std.Io.Writer.fixed(&hex_buffer);
                try writeHex(&hex_writer, prefix);
                try writeString(&writer, hex_writer.buffered());
            } else {
                try writer.writeAll("null");
            }
            try writer.writeAll(",\"user_agent_pattern\":");
            try writeOptionalString(&writer, rule.user_agent_pattern);
            try writer.print(",\"starts_at\":{d},\"expires_at\":", .{rule.starts_at});
            try writeOptionalInt(&writer, rule.expires_at);
            try writer.writeAll(",\"reason\":");
            try writeString(&writer, rule.reason);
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
        const expires_at = try expirationFromDuration(now, expires_in_seconds);
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        const rule = try insertRow(model.ClientRules, &tx, .{
            .action = switch (action) {
                .allow => .allow,
                .deny => .deny,
                .warn => .warn,
            },
            .peer_id_prefix = peer_id_prefix,
            .user_agent_pattern = user_agent_pattern,
            .starts_at = now,
            .expires_at = expires_at,
            .reason = reason,
        });
        return finishSimpleMutation(self, &tx, principal, request_id, request_digest, "client-rule.add", "client_rule", rule.id, 201, now);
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
        var tx = try self.beginWrite();
        defer tx.deinit();
        if (try replayOrNull(self, &tx, principal.admin_id, request_id, request_digest, now)) |replay|
            return replay;
        if (!try model.ClientRules.delete(&tx, .{@as(i64, @intCast(rule_id))}))
            return error.ClientRuleNotFound;
        return finishSimpleMutation(self, &tx, principal, request_id, request_digest, "client-rule.remove", "client_rule", @intCast(rule_id), 200, now);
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
    tx: *Tx,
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
            const user = try model.Users.getUnique(tx, 0, .{subject}) orelse
                return error.NamedObjectNotFound;
            if (user.state == .deleted) return error.NamedObjectNotFound;
            const id = user.id;
            if (id <= 0) return error.InvalidBanSubject;
            std.mem.writeInt(u64, result.bytes[0..8], @intCast(id), .big);
            result.length = 8;
        },
        .credential => {
            const id = std.fmt.parseInt(u64, subject, 10) catch
                return error.InvalidBanSubject;
            if (id == 0 or id > std.math.maxInt(i64))
                return error.InvalidBanSubject;
            if (!try model.Credentials.exists(tx, .{@as(i64, @intCast(id))}))
                return error.NamedObjectNotFound;
            std.mem.writeInt(u64, result.bytes[0..8], id, .big);
            result.length = 8;
        },
        .torrent => {
            const hash = policy.decodeHex(20, subject) catch
                return error.InvalidBanSubject;
            _ = try findTorrentId(tx, hash);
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
/// Whether an evaluation would examine a dirty anomaly or a contribution due
/// for decay: the two scans that drive `evaluateHeuristicResponses`.
fn heuristicWorkPending(tx: *Tx, response_policy: HeuristicPolicy, now: i64) !bool {
    {
        var it = try model.Anomalies.scanIndex(tx, 1, .{true}, .{});
        defer it.deinit();
        if (try it.next() != null) return true;
    }
    const interval: i64 = @intCast(response_policy.decay_interval_seconds);
    var it = try model.ScoreContributions.scanIndex(tx, 0, .{}, .{});
    defer it.deinit();
    const oldest = try it.next() orelse return false;
    return oldest.decayed_at +| interval <= now;
}

fn loadHeuristicPolicy(tx: *Tx) !HeuristicPolicy {
    const row = try model.ResponsePolicies.get(tx, .{@as(i64, 1)}) orelse
        return error.HeuristicPolicyNotFound;
    return .{
        .enabled = row.enabled,
        .decay_interval_seconds = try heuristicValue(row.decay_interval_seconds),
        .decay_points = try heuristicValue(row.decay_points),
        .maximum_score = try heuristicValue(row.maximum_score),
        .warn_threshold = try heuristicValue(row.warn_threshold),
        .throttle_threshold = try heuristicValue(row.throttle_threshold),
        .hold_credit_threshold = try heuristicValue(row.hold_credit_threshold),
        .quarantine_threshold = try heuristicValue(row.quarantine_threshold),
        .restrict_leech_threshold = try heuristicValue(row.restrict_leech_threshold),
        .response_duration_seconds = try heuristicValue(row.response_duration_seconds),
        .throttle_requests_per_second = std.math.cast(u32, row.throttle_requests_per_second) orelse
            return error.InvalidHeuristicPolicy,
        .throttle_request_burst = std.math.cast(u32, row.throttle_request_burst) orelse
            return error.InvalidHeuristicPolicy,
        .throttle_minimum_interval_seconds = std.math.cast(u32, row.throttle_minimum_interval_seconds) orelse
            return error.InvalidHeuristicPolicy,
    };
}

fn heuristicValue(value: i64) !u64 {
    return std.math.cast(u64, value) orelse error.InvalidHeuristicPolicy;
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

fn loadUserAnomalyScore(tx: *Tx, user_id: i64) !u64 {
    const row = try model.UserScores.get(tx, .{user_id}) orelse return 0;
    if (row.score < 0 or row.score > 1_000_000)
        return error.InvalidAnomalyScoreRecord;
    return @intCast(row.score);
}

fn applyUserScoreDelta(
    tx: *Tx,
    user_id: i64,
    delta: i64,
    maximum_score: u64,
    now: i64,
) !void {
    const current = try loadUserAnomalyScore(tx, user_id);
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
    try upsert(model.UserScores, tx, .{
        .user_id = user_id,
        .score = @intCast(next),
        .updated_at = now,
    });
}

/// Inserts `row`, or replaces the stored row with the same primary key.
fn upsert(comptime T: type, tx: *Tx, row: T.Row) !void {
    const key = try T.pkKey(row);
    if (try T.getByKey(tx, key.bytes()) != null)
        try T.update(tx, row)
    else
        _ = try T.insert(tx, row);
}

fn updateContribution(
    tx: *Tx,
    candidate: DirtyScoreCandidate,
    score: u64,
    decayed_at: i64,
    now: i64,
) !void {
    try upsert(model.ScoreContributions, tx, .{
        .anomaly_id = candidate.anomaly_id,
        .user_id = candidate.user_id,
        .score = @intCast(score),
        .scored_count = @intCast(candidate.count),
        .decayed_at = decayed_at,
        .updated_at = now,
    });
    var anomaly = try model.Anomalies.get(tx, .{candidate.anomaly_id}) orelse
        return error.AnomalyNotFound;
    if (anomaly.score_dirty) {
        anomaly.score_dirty = false;
        try model.Anomalies.update(tx, anomaly);
    }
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

fn loadHeuristicResponse(tx: *Tx, user_id: i64) !StoredHeuristicResponse {
    const row = try model.HeuristicResponses.get(tx, .{user_id}) orelse
        return .{ .level = .observe, .expires_at = null };
    return .{ .level = row.level, .expires_at = row.expires_at };
}

fn updateHeuristicResponseScore(tx: *Tx, user_id: i64, score: u64, now: i64) !void {
    var row = try model.HeuristicResponses.get(tx, .{user_id}) orelse return;
    row.score = @intCast(score);
    row.updated_at = now;
    try model.HeuristicResponses.update(tx, row);
}

fn storeHeuristicResponse(
    tx: *Tx,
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
    try upsert(model.HeuristicResponses, tx, .{
        .user_id = change.user_id,
        .level = change.level,
        .score = @intCast(change.score),
        .starts_at = now,
        .expires_at = expires_at,
        .policy_generation = try toStored(generation),
        .updated_at = now,
    });
}

fn appendSystemHeuristicAudit(
    tx: *Tx,
    user_id: i64,
    level: HeuristicLevel,
    score: u64,
    now: i64,
) !void {
    _ = try model.Audit.insert(tx, .{
        .occurred_at = now,
        .operation = "heuristic.response.transition",
        .target_type = "user",
        .target_id = user_id,
        .success = true,
        .detail_json = try std.fmt.allocPrint(
            tx.allocator(),
            "{{\"level\":\"{s}\",\"score\":{d}}}",
            .{ @tagName(level), score },
        ),
    });
}

fn limitOverride(user_id: i64, limits: control_cache.PrincipalLimits) model.UserLimitOverride {
    return .{
        .user_id = user_id,
        .max_sessions = limits.max_sessions,
        .max_leech_torrents = limits.max_leech_torrents,
        .max_seed_torrents = limits.max_seed_torrents,
        .max_sessions_per_torrent = limits.max_sessions_per_torrent,
        .max_source_prefixes = limits.max_source_prefixes,
        .requests_per_second = limits.requests_per_second,
        .request_burst = limits.request_burst,
        .minimum_announce_interval_seconds = limits.minimum_announce_interval_seconds,
    };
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
    tx: *Tx,
    principal: AdminPrincipal,
    request_id: []const u8,
    request_digest: [32]u8,
    operation: []const u8,
    noun: []const u8,
    target_id: i64,
    status: u16,
    now: i64,
) !MutationResponse {
    const generation = try bumpGeneration(tx, principal.admin_id, now);
    try appendAudit(tx, principal, request_id, operation, noun, target_id, now);
    const response_json = try std.fmt.allocPrint(
        self.allocator,
        "{{\"ok\":true,\"generation\":{d},\"{s}\":{{\"id\":{d}}}}}",
        .{ generation, noun, target_id },
    );
    errdefer allocatorFreeAndWipe(self.allocator, response_json);
    try recordIdempotency(tx, principal.admin_id, request_id, request_digest, status, response_json, now);
    try tx.commit();
    return .{
        .allocator = self.allocator,
        .status = status,
        .json = response_json,
        .replayed = false,
    };
}

fn finishTorrentMutation(
    self: *Service,
    tx: *Tx,
    principal: AdminPrincipal,
    request_id: []const u8,
    request_digest: [32]u8,
    operation: []const u8,
    torrent_id: i64,
    access: TorrentAccess,
    now: i64,
) !MutationResponse {
    const generation = try bumpGeneration(tx, principal.admin_id, now);
    try appendAudit(tx, principal, request_id, operation, "torrent", torrent_id, now);
    const response_json = try std.fmt.allocPrint(
        self.allocator,
        "{{\"ok\":true,\"generation\":{d},\"torrent_id\":{d},\"access\":\"{s}\"}}",
        .{ generation, torrent_id, @tagName(access) },
    );
    errdefer allocatorFreeAndWipe(self.allocator, response_json);
    try recordIdempotency(tx, principal.admin_id, request_id, request_digest, 200, response_json, now);
    try tx.commit();
    return .{
        .allocator = self.allocator,
        .status = 200,
        .json = response_json,
        .replayed = false,
    };
}

/// Replays a stored response for the same idempotency key, or fails on a
/// digest conflict. Returns null when the request is new.
fn replayOrNull(
    self: *Service,
    tx: *Tx,
    admin_id: i64,
    request_id: []const u8,
    request_digest: [32]u8,
    now: i64,
) !?MutationResponse {
    const stored = try findIdempotencyLocked(self, tx, admin_id, request_id, request_digest, now) orelse
        return null;
    if (stored.conflict) return error.IdempotencyConflict;
    return .{
        .allocator = self.allocator,
        .status = stored.response_code,
        .json = stored.response_json,
        .replayed = true,
    };
}

const StoredIdempotency = struct {
    conflict: bool,
    response_code: u16 = 0,
    response_json: []u8 = &.{},
};

fn findIdempotencyLocked(
    self: *Service,
    tx: *Tx,
    admin_id: i64,
    request_id: []const u8,
    request_digest: [32]u8,
    now: i64,
) !?StoredIdempotency {
    const row = try model.Idempotency.get(tx, .{ admin_id, request_id }) orelse return null;
    if (row.expires_at <= now) return null;
    if (!std.crypto.timing_safe.eql([32]u8, row.request_digest, request_digest))
        return .{ .conflict = true };
    if (row.response_code < 100 or row.response_code > 599)
        return error.InvalidIdempotencyRecord;
    return .{
        .conflict = false,
        .response_code = @intCast(row.response_code),
        .response_json = try self.allocator.dupe(u8, row.response_json),
    };
}

/// The control generation is the maximum over this table. Since 0.4.0 it only
/// gets the row `__control_generation`; older rows are left-over settings.
fn currentGeneration(tx: *Tx) !i64 {
    var maximum: i64 = 0;
    var rows = try model.Settings.scan(tx, .{}, .{});
    defer rows.deinit();
    while (try rows.next()) |row| maximum = @max(maximum, row.generation);
    return maximum;
}

fn bumpGeneration(tx: *Tx, admin_id: ?i64, now: i64) !u64 {
    const current = try currentGeneration(tx);
    if (current < 0 or current == std.math.maxInt(i64))
        return error.GenerationOverflow;
    const next = current + 1;
    try upsert(model.Settings, tx, .{
        .key = "__control_generation",
        .value = "",
        .generation = next,
        .updated_at = now,
        .updated_by = admin_id,
    });
    return @intCast(next);
}

fn bumpSystemGeneration(tx: *Tx, now: i64) !u64 {
    return bumpGeneration(tx, null, now);
}

fn appendSystemAudit(tx: *Tx, operation: []const u8, user_id: i64, now: i64) !void {
    _ = try model.Audit.insert(tx, .{
        .occurred_at = now,
        .operation = operation,
        .target_type = "user",
        .target_id = user_id,
        .success = true,
        .detail_json = "{\"source\":\"ratio_policy\"}",
    });
}

fn appendAudit(
    tx: *Tx,
    principal: AdminPrincipal,
    request_id: []const u8,
    operation: []const u8,
    target_type: []const u8,
    target_id: i64,
    now: i64,
) !void {
    try appendAuditDetail(tx, principal, request_id, operation, target_type, target_id, "{}", now);
}

fn appendAuditDetail(
    tx: *Tx,
    principal: AdminPrincipal,
    request_id: []const u8,
    operation: []const u8,
    target_type: []const u8,
    target_id: i64,
    detail_json: []const u8,
    now: i64,
) !void {
    _ = try model.Audit.insert(tx, .{
        .occurred_at = now,
        .admin_id = principal.admin_id,
        .admin_token_id = principal.token_id,
        .operation = operation,
        .target_type = target_type,
        .target_id = target_id,
        .request_id = request_id,
        .remote_fingerprint = if (principal.remote_fingerprint) |*fingerprint|
            fingerprint
        else
            null,
        .success = true,
        .detail_json = detail_json,
    });
}

fn appendAuditWithReason(
    tx: *Tx,
    principal: AdminPrincipal,
    request_id: []const u8,
    operation: []const u8,
    target_type: []const u8,
    target_id: i64,
    reason: []const u8,
    now: i64,
) !void {
    const detail = try std.json.Stringify.valueAlloc(tx.allocator(), .{ .reason = reason }, .{});
    try appendAuditDetail(tx, principal, request_id, operation, target_type, target_id, detail, now);
}

fn recordIdempotency(
    tx: *Tx,
    admin_id: i64,
    request_id: []const u8,
    request_digest: [32]u8,
    response_code: u16,
    response_json: []const u8,
    now: i64,
) !void {
    const expires = std.math.add(i64, now, 24 * 60 * 60) catch
        return error.TimestampOverflow;
    // An expired record for the same key is replaced; a live one was
    // already answered by `findIdempotencyLocked`.
    try upsert(model.Idempotency, tx, .{
        .admin_id = admin_id,
        .request_id = request_id,
        .request_digest = request_digest,
        .response_code = response_code,
        .response_json = response_json,
        .created_at = now,
        .expires_at = expires,
    });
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

fn resolveUserIdentifier(tx: *Tx, identifier: []const u8) !i64 {
    if (std.fmt.parseInt(i64, identifier, 10)) |user_id| {
        if (user_id <= 0) return error.InvalidUserIdentifier;
        if (!try model.Users.exists(tx, .{user_id})) return error.NamedObjectNotFound;
        return user_id;
    } else |_| {}
    validateDisplayName(identifier) catch
        return error.InvalidUserIdentifier;
    const user = try model.Users.getUnique(tx, 0, .{identifier}) orelse
        return error.NamedObjectNotFound;
    return user.id;
}

fn findTorrentId(tx: *Tx, info_hash: [20]u8) !i64 {
    const torrent = try model.Torrents.getUnique(tx, 0, .{info_hash}) orelse
        return error.NamedObjectNotFound;
    return torrent.id;
}

fn resolveTorrentIdentifier(tx: *Tx, identifier: []const u8) !i64 {
    if (identifier.len == 40) {
        const info_hash = policy.decodeHex(20, identifier) catch
            return error.InvalidTorrentIdentifier;
        return findTorrentId(tx, info_hash);
    }
    const torrent_id = std.fmt.parseInt(i64, identifier, 10) catch
        return error.InvalidTorrentIdentifier;
    if (torrent_id <= 0) return error.InvalidTorrentIdentifier;
    if (!try model.Torrents.exists(tx, .{torrent_id})) return error.NamedObjectNotFound;
    return torrent_id;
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

fn ConstraintError(comptime E: type) type {
    return E || error{DatabaseConstraintOrWriteFailed};
}

fn mapConstraint(err: anytype) ConstraintError(@TypeOf(err)) {
    const generic: anyerror = err;
    if (generic == error.UniqueViolation or generic == error.DuplicateKey or
        generic == error.ConstraintViolation)
        return error.DatabaseConstraintOrWriteFailed;
    return err;
}

/// Inserts with SQL-like constraint reporting: uniqueness and CHECK
/// failures surface as `DatabaseConstraintOrWriteFailed`.
fn insertRow(comptime T: type, tx: *Tx, row: T.Row) !T.Row {
    return T.insert(tx, row) catch |err| return mapConstraint(err);
}

fn updateRow(comptime T: type, tx: *Tx, row: T.Row) !void {
    T.update(tx, row) catch |err| return mapConstraint(err);
}

fn liveToken(token: model.AdminToken, now: i64) bool {
    return token.revoked_at == null and
        (token.expires_at == null or token.expires_at.? > now);
}

const forever = std.math.maxInt(i64);

/// Whether administrators keep access for at least as long without `removed`
/// as with it. A token without expiry lasts forever, so the last one of those
/// stays. While every token expires, the one that lasts longest does.
fn accessOutlasts(tx: *Tx, removed: union(enum) { token: i64, admin: i64 }, now: i64) !bool {
    var kept: i64 = 0;
    var lost: i64 = 0;
    var it = try model.AdminTokens.scan(tx, .{}, .{});
    defer it.deinit();
    while (try it.next()) |token| {
        if (!liveToken(token, now)) continue;
        const admin = try model.Admins.get(tx, .{token.admin_id}) orelse continue;
        if (!admin.enabled) continue;
        const end = if (switch (removed) {
            .token => |id| token.id == id,
            .admin => |id| admin.id == id,
        }) &lost else &kept;
        end.* = @max(end.*, token.expires_at orelse forever);
    }
    return kept >= lost and kept != 0;
}

fn liveCredential(credential: model.TrackerCredential, now: i64) bool {
    return credential.revoked_at == null and credential.not_before <= now and
        (credential.expires_at == null or credential.expires_at.? > now);
}

fn countLiveCredentials(tx: *Tx, user_id: i64, scope: model.CredentialScope, now: i64) !usize {
    var total: usize = 0;
    var it = try model.Credentials.scanIndex(tx, 1, .{ user_id, scope }, .{});
    defer it.deinit();
    while (try it.next()) |credential| {
        if (liveCredential(credential, now)) total += 1;
    }
    return total;
}

fn newerCredential(a: model.TrackerCredential, b: model.TrackerCredential) bool {
    return a.created_at > b.created_at or (a.created_at == b.created_at and a.id > b.id);
}

const limit_fields = .{
    "max_sessions",
    "max_leech_torrents",
    "max_seed_torrents",
    "max_sessions_per_torrent",
    "max_source_prefixes",
    "requests_per_second",
    "request_burst",
    "minimum_announce_interval_seconds",
};

fn sessionActive(state: model.SessionState) bool {
    return state == .leecher or state == .seeder;
}

fn countActiveSessions(tx: *Tx, user_id: i64) !i64 {
    var total: i64 = 0;
    var it = try model.Sessions.scanIndex(tx, 1, .{user_id}, .{});
    defer it.deinit();
    while (try it.next()) |session| {
        if (sessionActive(session.state)) total += 1;
    }
    return total;
}

/// The enabled ratio policy assigned to a user, if any.
fn userRatioPolicy(tx: *Tx, user_id: i64) !?model.RatioPolicy {
    const override = try model.UserLimitOverrides.get(tx, .{user_id}) orelse return null;
    const policy_id = override.ratio_policy_id orelse return null;
    const assigned = try model.RatioPolicies.get(tx, .{policy_id}) orelse return null;
    return if (assigned.enabled) assigned else null;
}

fn maxLedgerId(tx: *Tx) !i64 {
    var it = try model.Ledger.scan(tx, .{}, .{ .reverse = true });
    defer it.deinit();
    const last = try it.next() orelse return 0;
    return last.id;
}

/// Removes every row of a table (used for derived state that is rebuilt).
fn clearTable(comptime T: type, tx: *Tx) !void {
    const rows = try T.collect(tx, .{});
    for (rows) |row| try T.deleteRow(tx, row);
}

/// Records the response for replay, commits, and hands ownership of
/// `response_json` to the caller (it is wiped and freed on failure).
fn finishResponse(
    self: *Service,
    tx: *Tx,
    principal: AdminPrincipal,
    request_id: []const u8,
    request_digest: [32]u8,
    status: u16,
    response_json: []u8,
    now: i64,
) !MutationResponse {
    errdefer allocatorFreeAndWipe(self.allocator, response_json);
    try recordIdempotency(tx, principal.admin_id, request_id, request_digest, status, response_json, now);
    try tx.commit();
    return .{
        .allocator = self.allocator,
        .status = status,
        .json = response_json,
        .replayed = false,
    };
}

fn markAllAnomaliesDirty(tx: *Tx, kind: ?[]const u8) !void {
    const rows = try model.Anomalies.collect(tx, .{});
    for (rows) |row| {
        if (kind) |wanted| if (!std.mem.eql(u8, row.kind, wanted)) continue;
        if (row.score_dirty) continue;
        var dirty = row;
        dirty.score_dirty = true;
        try model.Anomalies.update(tx, dirty);
    }
}

const RatioCandidate = struct {
    user_id: i64,
    seed_only_recovery: bool,
    restriction_seconds: ?u64,
    existing_id: ?i64,
    existing_seed_only: bool,
    should_restrict: bool,
};

const RatioScan = struct {
    count: usize,
    last_user_id: i64,
};

/// Evaluates up to `maximum_users` enabled users after `cursor` against
/// their effective ratio policy (the user's enabled policy, else the
/// enabled default) and their missed seeding obligations.
fn collectRatioCandidates(
    tx: *Tx,
    cursor: i64,
    maximum_users: usize,
    now: i64,
    candidates: *[256]RatioCandidate,
) !RatioScan {
    var result: RatioScan = .{ .count = 0, .last_user_id = cursor };
    const default_policy = try model.RatioPolicies.getUnique(tx, 0, .{"default"}) orelse return result;
    if (!default_policy.enabled) return result;
    var users = try model.Users.scanFrom(tx, .{cursor +| 1}, .{});
    defer users.deinit();
    while (result.count < maximum_users) {
        const user = try users.next() orelse break;
        if (user.state != .enabled) continue;
        const totals = try model.UserTotalsTable.get(tx, .{user.id}) orelse continue;
        const effective = try userRatioPolicy(tx, user.id) orelse default_policy;

        var missed: i64 = 0;
        var minimum_allowed: i64 = std.math.maxInt(i64);
        {
            var snatches = try model.Snatches.scanIndex(tx, 1, .{user.id}, .{});
            defer snatches.deinit();
            while (try snatches.next()) |snatch| {
                if (snatch.obligation_state != .missed) continue;
                missed += 1;
                minimum_allowed = @min(minimum_allowed, snatch.allowed_active_violations);
            }
        }
        const seed_policy_violated = missed > 0 and missed > minimum_allowed;

        var existing: ?model.EnforcementActionRow = null;
        {
            var actions = try model.EnforcementActions.scanIndex(tx, 0, .{user.id}, .{ .reverse = true });
            defer actions.deinit();
            while (try actions.next()) |action| {
                if (action.source != .policy or action.cleared_at != null) continue;
                if (action.action != .restrict_leech and action.action != .@"suspend") continue;
                existing = action;
                break;
            }
        }

        const credited = totals.credited_uploaded;
        const charged = totals.charged_downloaded;
        const minimum = effective.minimum_ratio_bp;
        if (credited < 0 or charged < 0 or minimum < 0 or
            minimum > std.math.maxInt(u32) or effective.grace_download_bytes < 0 or
            effective.grace_seconds < 0 or effective.maximum_hit_and_runs < 0 or
            (effective.restriction_seconds != null and effective.restriction_seconds.? <= 0))
            return error.InvalidRatioPolicyRecord;
        const created_at = user.created_at;
        const account_old_enough = created_at >= 0 and now >= created_at and
            @as(u64, @intCast(now - created_at)) >=
                @as(u64, @intCast(effective.grace_seconds));
        const bad_ratio = account_old_enough and
            @as(u64, @intCast(charged)) >
                @as(u64, @intCast(effective.grace_download_bytes)) and
            !accounting_arithmetic.meetsRatio(
                @intCast(credited),
                @intCast(charged),
                @intCast(minimum),
            );
        const too_many_hit_and_runs = missed > effective.maximum_hit_and_runs;
        candidates[result.count] = .{
            .user_id = user.id,
            .seed_only_recovery = effective.seed_only_recovery,
            .restriction_seconds = if (effective.restriction_seconds) |seconds|
                @intCast(seconds)
            else
                null,
            .existing_id = if (existing) |action| action.id else null,
            .existing_seed_only = if (existing) |action| action.action == .restrict_leech else false,
            .should_restrict = bad_ratio or too_many_hit_and_runs or seed_policy_violated,
        };
        result.last_user_id = user.id;
        result.count += 1;
    }
    return result;
}

fn countRatioTransitions(candidates: []const RatioCandidate) usize {
    var transitions: usize = 0;
    for (candidates) |candidate| {
        const action_changed = candidate.existing_id != null and
            candidate.should_restrict and
            candidate.existing_seed_only != candidate.seed_only_recovery;
        if ((candidate.should_restrict and candidate.existing_id == null) or
            (!candidate.should_restrict and candidate.existing_id != null) or
            action_changed)
            transitions += 1;
    }
    return transitions;
}

const ObligationCandidate = struct {
    snatch: model.Snatch,
    next: ?model.ObligationState,
};

const ObligationScan = struct {
    count: usize,
    planned: usize,
    last_id: i64,
};

/// Open and missed obligations after `cursor`, in id order, with the
/// transition each one is due for.
fn collectObligations(
    tx: *Tx,
    cursor: i64,
    maximum: usize,
    now: i64,
    candidates: *[256]ObligationCandidate,
) !ObligationScan {
    var result: ObligationScan = .{ .count = 0, .planned = 0, .last_id = cursor };
    var open = try model.Snatches.scanIndexFrom(tx, 2, .{model.ObligationState.open}, .{ model.ObligationState.open, cursor +| 1 }, .{});
    defer open.deinit();
    var missed = try model.Snatches.scanIndexFrom(tx, 2, .{model.ObligationState.missed}, .{ model.ObligationState.missed, cursor +| 1 }, .{});
    defer missed.deinit();
    var next_open = try open.next();
    var next_missed = try missed.next();
    while (result.count < maximum) {
        const take_open = if (next_open) |a| (if (next_missed) |b| a.id < b.id else true) else false;
        const snatch = if (take_open) next_open.? else next_missed orelse break;
        if (take_open) next_open = try open.next() else next_missed = try missed.next();

        const totals = try model.UserTorrentTotalsTable.get(tx, .{ snatch.user_id, snatch.torrent_id });
        const credited = if (totals) |value| value.credited_uploaded else 0;
        const charged = if (totals) |value| value.charged_downloaded else 0;
        if (snatch.seed_seconds < 0 or snatch.required_seed_seconds < 0 or
            snatch.required_ratio_bp < 0 or snatch.required_ratio_bp > std.math.maxInt(u32) or
            credited < 0 or charged < 0)
            return error.InvalidObligationRecord;
        const seed_satisfied = snatch.required_seed_seconds != 0 and
            snatch.seed_seconds >= snatch.required_seed_seconds;
        const ratio_satisfied = snatch.required_ratio_bp != 0 and
            accounting_arithmetic.meetsRatio(
                @intCast(credited),
                @intCast(charged),
                @intCast(snatch.required_ratio_bp),
            );
        const grace_elapsed = snatch.grace_until == null or now >= snatch.grace_until.?;
        const deadline_elapsed = snatch.deadline_at != null and now >= snatch.deadline_at.?;
        const next: ?model.ObligationState = if (seed_satisfied or ratio_satisfied)
            .satisfied
        else if (snatch.obligation_state == .open and grace_elapsed and deadline_elapsed)
            .missed
        else
            null;
        if (next) |value| {
            if (value != snatch.obligation_state) result.planned += 1;
        }
        candidates[result.count] = .{ .snatch = snatch, .next = next };
        result.last_id = snatch.id;
        result.count += 1;
    }
    return result;
}

/// Ledger rows after the policy watermark that carry seed time, have
/// settled (`observed_at <= cutoff`), and have not been accrued yet.
fn collectBonusSources(
    tx: *Tx,
    watermark: i64,
    cutoff: i64,
    out: []model.LedgerEntry,
) !usize {
    var count: usize = 0;
    var it = try model.Ledger.scanFrom(tx, .{watermark +| 1}, .{});
    defer it.deinit();
    while (count < out.len) {
        const entry = try it.next() orelse break;
        if (entry.seed_seconds_delta <= 0 or entry.observed_at > cutoff) continue;
        if (try model.BonusAccrualSources.exists(tx, .{entry.id})) continue;
        out[count] = entry;
        count += 1;
    }
    return count;
}

/// Distinct lower-id torrents the user was also seeding at the moment the
/// candidate's seed interval ended.
fn countCompetingTorrents(tx: *Tx, candidate: model.LedgerEntry) !i64 {
    var seen: std.AutoHashMapUnmanaged(i64, void) = .empty;
    var it = try model.Ledger.scanIndexFrom(
        tx,
        2,
        .{candidate.user_id},
        .{ candidate.user_id, candidate.observed_at },
        .{},
    );
    defer it.deinit();
    while (try it.next()) |entry| {
        if (entry.torrent_id >= candidate.torrent_id) continue;
        if (entry.observed_at - entry.seed_seconds_delta >= candidate.observed_at) continue;
        try seen.put(tx.allocator(), entry.torrent_id, {});
    }
    return @intCast(seen.count());
}

fn countActiveTorrentSessions(tx: *Tx, torrent_id: i64, user_id: ?i64) !i64 {
    var total: i64 = 0;
    for ([_]model.SessionState{ .leecher, .seeder }) |state| {
        var it = try model.Sessions.scanIndex(tx, 3, .{ torrent_id, state }, .{});
        defer it.deinit();
        while (try it.next()) |session| {
            if (user_id) |wanted| if (session.user_id != wanted) continue;
            total += 1;
        }
    }
    return total;
}

const Aggregate = struct {
    raw_uploaded: i64 = 0,
    raw_downloaded: i64 = 0,
    credited_uploaded: i64 = 0,
    charged_downloaded: i64 = 0,
    seed_seconds: i64 = 0,
    snatches: i64 = 0,
    bonus: i64 = 0,

    fn matches(self: Aggregate, row: anytype) bool {
        return self.raw_uploaded == row.raw_uploaded and
            self.raw_downloaded == row.raw_downloaded and
            self.credited_uploaded == row.credited_uploaded and
            self.charged_downloaded == row.charged_downloaded and
            self.seed_seconds == row.seed_seconds and
            self.snatches == row.snatches;
    }
};

const PairKey = struct { user_id: i64, torrent_id: i64 };

const Reconciliation = struct {
    user_mismatches: u64 = 0,
    user_torrent_mismatches: u64 = 0,
    ledger_rows: u64 = 0,
    adjustment_rows: u64 = 0,
    bonus_rows: u64 = 0,
    bonus_mismatches: u64 = 0,
    bonus_source_mismatches: u64 = 0,
    snatch_rows: u64 = 0,
    completion_rows: u64 = 0,
    stopped_cleanup_losses: i64 = 0,
};

/// Recomputes every aggregate from the immutable ledgers (accounting
/// ledger, manual adjustments, bonus ledger) and compares it with the
/// stored totals. Read-only.
fn reconcile(tx: *Tx) !Reconciliation {
    const allocator = tx.allocator();
    var report: Reconciliation = .{};
    var users: std.AutoHashMapUnmanaged(i64, Aggregate) = .empty;
    var pairs: std.AutoHashMapUnmanaged(PairKey, Aggregate) = .empty;
    {
        var it = try model.Ledger.scan(tx, .{}, .{});
        defer it.deinit();
        while (try it.next()) |entry| {
            report.ledger_rows += 1;
            const completion: i64 = if (std.mem.eql(u8, entry.kind, "completion")) 1 else 0;
            report.completion_rows += @intCast(completion);
            const user = try users.getOrPutValue(allocator, entry.user_id, .{});
            const pair = try pairs.getOrPutValue(allocator, .{ .user_id = entry.user_id, .torrent_id = entry.torrent_id }, .{});
            inline for (.{ user.value_ptr, pair.value_ptr }) |aggregate| {
                aggregate.raw_uploaded +|= entry.raw_upload_delta;
                aggregate.raw_downloaded +|= entry.raw_download_delta;
                aggregate.credited_uploaded +|= entry.credited_upload_delta;
                aggregate.charged_downloaded +|= entry.charged_download_delta;
                aggregate.seed_seconds +|= entry.seed_seconds_delta;
                aggregate.snatches +|= completion;
            }
        }
    }
    {
        var it = try model.ManualAdjustments.scan(tx, .{}, .{});
        defer it.deinit();
        while (try it.next()) |adjustment| {
            report.adjustment_rows += 1;
            const user = try users.getOrPutValue(allocator, adjustment.user_id, .{});
            user.value_ptr.credited_uploaded +|= adjustment.upload_credit_delta;
            user.value_ptr.charged_downloaded +|= adjustment.download_charge_delta;
            if (adjustment.torrent_id) |torrent_id| {
                const pair = try pairs.getOrPutValue(allocator, .{ .user_id = adjustment.user_id, .torrent_id = torrent_id }, .{});
                pair.value_ptr.credited_uploaded +|= adjustment.upload_credit_delta;
                pair.value_ptr.charged_downloaded +|= adjustment.download_charge_delta;
            }
        }
    }
    {
        var it = try model.BonusLedger.scan(tx, .{}, .{});
        defer it.deinit();
        while (try it.next()) |entry| {
            report.bonus_rows += 1;
            const user = try users.getOrPutValue(allocator, entry.user_id, .{});
            user.value_ptr.credited_uploaded +|= entry.upload_credit_delta;
            user.value_ptr.bonus +|= entry.micropoints_delta;
            const sourced = std.mem.eql(u8, entry.kind, "accrual") or
                std.mem.eql(u8, entry.kind, "automatic_redemption");
            if (sourced) {
                const source = entry.source_ledger_id orelse {
                    report.bonus_source_mismatches += 1;
                    continue;
                };
                if (!try model.BonusAccrualSources.exists(tx, .{source}))
                    report.bonus_source_mismatches += 1;
            }
        }
    }
    {
        var it = try model.BonusAccrualSources.scan(tx, .{}, .{});
        defer it.deinit();
        while (try it.next()) |source| {
            const accrual = try model.BonusLedger.getUnique(tx, 0, .{ @as(?i64, source.source_ledger_id), "accrual" });
            const awarded = if (accrual) |entry| entry.micropoints_delta else 0;
            if (awarded != source.micropoints_awarded) report.bonus_source_mismatches += 1;
        }
    }
    {
        var it = try model.UserTotalsTable.scan(tx, .{}, .{});
        defer it.deinit();
        while (try it.next()) |totals| {
            const expected = users.get(totals.user_id) orelse Aggregate{};
            if (!expected.matches(totals)) report.user_mismatches += 1;
            if (expected.bonus != totals.bonus_micropoints) report.bonus_mismatches += 1;
        }
    }
    {
        var it = try model.UserTorrentTotalsTable.scan(tx, .{}, .{});
        defer it.deinit();
        while (try it.next()) |totals| {
            const key: PairKey = .{ .user_id = totals.user_id, .torrent_id = totals.torrent_id };
            if (pairs.fetchRemove(key)) |entry| {
                if (!entry.value.matches(totals)) report.user_torrent_mismatches += 1;
            } else if (!(Aggregate{}).matches(totals)) {
                report.user_torrent_mismatches += 1;
            }
        }
        // Expected aggregates with no stored row at all.
        report.user_torrent_mismatches += pairs.count();
    }
    report.snatch_rows = try model.Snatches.count(tx);
    if (try model.Incidents.get(tx, .{model.IncidentKind.stopped_cleanup_unpersisted})) |incident| {
        if (incident.state == .open) report.stopped_cleanup_losses = incident.count;
    }
    return report;
}

fn torrentSeedPolicy(tx: *Tx, torrent_id: i64) !?model.SeedPolicy {
    const link = try model.TorrentSeedPolicies.get(tx, .{torrent_id}) orelse return null;
    const seed_policy = try model.SeedPolicies.get(tx, .{link.policy_id}) orelse return null;
    return if (seed_policy.enabled) seed_policy else null;
}

fn writeSeedPolicy(writer: *std.Io.Writer, seed_policy: model.SeedPolicy) !void {
    try writer.print(
        "{{\"required_seed_seconds\":{d}," ++
            "\"minimum_ratio_bp\":{d}," ++
            "\"completion_grace_seconds\":{d}," ++
            "\"deadline_seconds\":{d}," ++
            "\"allowed_active_violations\":{d}}}",
        .{
            seed_policy.required_seed_seconds,
            seed_policy.minimum_ratio_bp,
            seed_policy.completion_grace_seconds,
            seed_policy.deadline_seconds,
            seed_policy.allowed_active_violations,
        },
    );
}

fn enabledGroupByName(tx: *Tx, name: []const u8) !model.TrackerGroup {
    const group = try model.Groups.getUnique(tx, 0, .{name}) orelse return error.NamedObjectNotFound;
    if (!group.enabled) return error.NamedObjectNotFound;
    return group;
}

fn banSubject(kind: BanSubjectType) model.BanSubject {
    return switch (kind) {
        .user => .user,
        .ip => .ip,
        .prefix => .prefix,
        .credential => .credential,
        .torrent => .torrent,
        .client => .client,
    };
}

fn banSubjectType(kind: model.BanSubject) BanSubjectType {
    return switch (kind) {
        .user => .user,
        .ip => .ip,
        .prefix => .prefix,
        .credential => .credential,
        .torrent => .torrent,
        .client => .client,
    };
}

// ---------------------------------------------------------------- tests

const TestStore = control_store.TestStore;

fn testService(store: *control_store.Store) Service {
    return .{
        .io = std.testing.io,
        .allocator = std.testing.allocator,
        .store = store,
    };
}

/// Counts rows of `T` accepted by `predicate`.
fn countWhere(
    store: *control_store.Store,
    comptime T: type,
    comptime predicate: fn (T.Row) bool,
) !i64 {
    var tx = try store.read();
    defer tx.deinit();
    var total: i64 = 0;
    var it = try T.scan(&tx, .{}, .{});
    defer it.deinit();
    while (try it.next()) |row| {
        if (predicate(row)) total += 1;
    }
    return total;
}

fn countAll(store: *control_store.Store, comptime T: type) !i64 {
    var tx = try store.read();
    defer tx.deinit();
    return @intCast(try T.count(&tx));
}

fn auditCount(store: *control_store.Store, operations: []const []const u8) !i64 {
    var tx = try store.read();
    defer tx.deinit();
    var total: i64 = 0;
    var it = try model.Audit.scan(&tx, .{}, .{});
    defer it.deinit();
    while (try it.next()) |event| {
        for (operations) |operation| {
            if (std.mem.eql(u8, event.operation, operation)) {
                total += 1;
                break;
            }
        }
    }
    return total;
}

fn auditPrefixCount(store: *control_store.Store, prefix: []const u8) !i64 {
    var tx = try store.read();
    defer tx.deinit();
    var total: i64 = 0;
    var it = try model.Audit.scan(&tx, .{}, .{});
    defer it.deinit();
    while (try it.next()) |event| {
        if (std.mem.startsWith(u8, event.operation, prefix)) total += 1;
    }
    return total;
}

/// The first audit event with `operation`.
fn auditEvent(store: *control_store.Store, tx: *Tx, operation: []const u8) !model.AuditEntry {
    _ = store;
    var it = try model.Audit.scan(tx, .{}, .{});
    defer it.deinit();
    while (try it.next()) |event| {
        if (std.mem.eql(u8, event.operation, operation)) return event;
    }
    return error.TestExpectedAuditEvent;
}

/// The stored idempotent response for `request_id`, owned by the caller.
fn storedResponse(store: *control_store.Store, request_id: []const u8) ![]u8 {
    var tx = try store.read();
    defer tx.deinit();
    var it = try model.Idempotency.scan(&tx, .{}, .{});
    defer it.deinit();
    while (try it.next()) |row| {
        if (std.mem.eql(u8, row.request_id, request_id))
            return std.testing.allocator.dupe(u8, row.response_json);
    }
    return error.TestExpectedIdempotencyRecord;
}

fn maxId(store: *control_store.Store, comptime T: type) !i64 {
    var tx = try store.read();
    defer tx.deinit();
    var it = try T.scan(&tx, .{}, .{ .reverse = true });
    defer it.deinit();
    const row = try it.next() orelse return 0;
    return row.id;
}

/// Inserts a user (with its totals row) and returns its id.
fn testUser(store: *control_store.Store, name: []const u8, created_at: i64) !i64 {
    var tx = try store.write();
    defer tx.deinit();
    const user = try model.createUser(&tx, .{ .name = name, .created_at = created_at });
    try tx.commit();
    return user.id;
}

fn testTorrent(store: *control_store.Store, info_hash: [20]u8, size_bytes: i64, access: model.Access) !i64 {
    var tx = try store.write();
    defer tx.deinit();
    const torrent = try model.Torrents.insert(&tx, .{
        .info_hash = info_hash,
        .size_bytes = size_bytes,
        .access = access,
        .created_at = 1,
        .updated_at = 1,
    });
    try tx.commit();
    return torrent.id;
}

fn testAdmin(store: *control_store.Store, raw: []const u8, now: i64) !AdminPrincipal {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(raw, &digest, .{});
    _ = try store.createFirstAdmin(std.testing.allocator, "operator", digest, now);
    var service = testService(store);
    return (try service.authenticate(raw, now + 1)).?;
}

const test_root_token = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" ++
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

test "administrator authentication separates raw tokens from stored digests" {
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const store = &fixture.store;
    const raw = test_root_token;
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(raw, &digest, .{});
    _ = try store.createFirstAdmin(std.testing.allocator, "operator", digest, 100);
    var service = testService(store);
    const principal = (try service.authenticate(raw, 101)).?;
    try std.testing.expectEqual(@as(i64, 1), principal.admin_id);
    try std.testing.expectEqualStrings("operator", principal.name());
    try std.testing.expect((try service.authenticate(
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" ++
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        101,
    )) == null);
    try std.testing.expect((try service.authenticate(raw, 99_999)) != null);
    {
        var tx = try store.write();
        defer tx.deinit();
        for (try model.AdminTokens.collect(&tx, .{})) |token| {
            var revoked = token;
            revoked.revoked_at = 102;
            try model.AdminTokens.update(&tx, revoked);
        }
        try tx.commit();
    }
    try std.testing.expect((try service.authenticate(raw, 103)) == null);
}

test "administrator creation is secret-safe and prevents total disablement" {
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const store = &fixture.store;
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
    var service = testService(store);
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
    const stored = try storedResponse(store, "admin-add-operator");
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
    const issued_id = try maxId(store, model.AdminTokens);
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
    var tx = try store.read();
    defer tx.deinit();
    try std.testing.expectEqual(
        @as(?i64, 1),
        (try auditEvent(store, &tx, "admin.add")).admin_token_id,
    );
}

test "a token that expires is never the last way in" {
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const store = &fixture.store;
    const root_raw: [64]u8 = @splat('a');
    var root_digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&root_raw, &root_digest, .{});
    _ = try store.createFirstAdmin(std.testing.allocator, "root", root_digest, 100);
    var service = testService(store);
    const root = (try service.authenticate(&root_raw, 101)).?;
    try std.testing.expectEqual(null, try service.adminAccessEnds(101));

    // Token 1 (root) never expires, 2 and 3 (operator) do.
    var added = try service.addAdmin(root, "add", @splat(1), "operator", 1000, 200);
    defer added.deinit();
    var issued = try service.issueAdminToken(root, "issue", @splat(2), "operator", null, 5000, 200);
    defer issued.deinit();
    try std.testing.expectError(error.LastLiveAdminToken, service.revokeAdminToken(root, "revoke-1", @splat(3), 1, 201));
    try std.testing.expectError(error.LastLiveAdminToken, service.setAdminState(root, "disable-root", @splat(4), "root", .disabled, 201));

    // 0.3.1 allowed that, so a store can have only tokens that expire.
    {
        var tx = try store.write();
        defer tx.deinit();
        var token = (try model.AdminTokens.get(&tx, .{1})).?;
        token.revoked_at = 202;
        try updateRow(model.AdminTokens, &tx, token);
        try tx.commit();
    }
    try std.testing.expectEqual(5200, try service.adminAccessEnds(203));
    try std.testing.expectError(error.LastLiveAdminToken, service.revokeAdminToken(root, "revoke-3", @splat(5), 3, 203));
    var revoked = try service.revokeAdminToken(root, "revoke-2", @splat(6), 2, 203);
    defer revoked.deinit();
    // Rotation is the way out: the new token does not expire.
    var rotated = try service.rotateAdminToken(root, "rotate-3", @splat(7), 3, 204);
    defer rotated.deinit();
    try std.testing.expectEqual(null, try service.adminAccessEnds(205));
    // The root administrator has no live token left and may go.
    var disabled = try service.setAdminState(root, "disable-root-2", @splat(8), "root", .disabled, 205);
    defer disabled.deinit();
}

test "idempotency lookup distinguishes replay from digest conflict" {
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const store = &fixture.store;
    _ = try store.createFirstAdmin(std.testing.allocator, "operator", @splat(0x11), 100);
    {
        var tx = try store.write();
        defer tx.deinit();
        _ = try model.Idempotency.insert(&tx, .{
            .admin_id = 1,
            .request_id = "req-1",
            .request_digest = @splat(0x22),
            .response_code = 201,
            .response_json = "{\"ok\":true}",
            .created_at = 100,
            .expires_at = 200,
        });
        try tx.commit();
    }
    var service = testService(store);
    var replay = try service.findIdempotency(1, "req-1", @splat(0x22), 150);
    defer replay.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 201), replay.replay.response_code);
    try std.testing.expectEqualStrings("{\"ok\":true}", replay.replay.response_json);
    var conflict = try service.findIdempotency(1, "req-1", @splat(0x23), 150);
    defer conflict.deinit(std.testing.allocator);
    try std.testing.expect(conflict == .conflict);
    var expired = try service.findIdempotency(1, "req-1", @splat(0x22), 201);
    defer expired.deinit(std.testing.allocator);
    try std.testing.expect(expired == .miss);
}

const one: i64 = 1;

fn toInt(value: anytype) i64 {
    return @intCast(value);
}

fn observation(n: u8) [16]u8 {
    var id: [16]u8 = @splat(0);
    id[15] = n;
    return id;
}

/// Runs `f(tx)` in a read transaction.
fn readInt(store: *control_store.Store, f: anytype) !i64 {
    var tx = try store.read();
    defer tx.deinit();
    return f(&tx);
}

/// Runs `f(tx)` in a read transaction and returns an owned copy.
fn readText(store: *control_store.Store, f: anytype) ![]u8 {
    var tx = try store.read();
    defer tx.deinit();
    return std.testing.allocator.dupe(u8, try f(&tx));
}

/// Runs `f(tx)` in a committed write transaction (test fixtures).
fn writeFixture(store: *control_store.Store, f: anytype) !void {
    var tx = try store.write();
    defer tx.deinit();
    try f(&tx);
    try tx.commit();
}

fn countIn(tx: *Tx, comptime T: type, comptime predicate: fn (T.Row) bool) !i64 {
    var total: i64 = 0;
    var it = try T.scan(tx, .{}, .{});
    defer it.deinit();
    while (try it.next()) |row| {
        if (predicate(row)) total += 1;
    }
    return total;
}

fn auditCountTx(tx: *Tx, operations: []const []const u8) !i64 {
    var total: i64 = 0;
    var it = try model.Audit.scan(tx, .{}, .{});
    defer it.deinit();
    while (try it.next()) |event| {
        for (operations) |operation| {
            if (std.mem.eql(u8, event.operation, operation)) {
                total += 1;
                break;
            }
        }
    }
    return total;
}

fn auditEventTx(tx: *Tx, operation: []const u8) !model.AuditEntry {
    return auditEvent(undefined, tx, operation);
}

fn groupNamed(tx: *Tx, name: []const u8) !model.TrackerGroup {
    return (try model.Groups.getUnique(tx, 0, .{name})) orelse error.TestExpectedGroup;
}

fn onlyRow(tx: *Tx, comptime T: type) !T.Row {
    const rows = try T.collect(tx, .{});
    if (rows.len != 1) return error.TestExpectedSingleRow;
    return rows[0];
}

fn maxIdTx(tx: *Tx, comptime T: type) !i64 {
    var it = try T.scan(tx, .{}, .{ .reverse = true });
    defer it.deinit();
    const row = try it.next() orelse return 0;
    return row.id;
}

fn anomalyOfKind(tx: *Tx, kind: []const u8) !model.Anomaly {
    var it = try model.Anomalies.scan(tx, .{}, .{});
    defer it.deinit();
    while (try it.next()) |row| {
        if (std.mem.eql(u8, row.kind, kind)) return row;
    }
    return error.TestExpectedAnomaly;
}

test "ban and client-rule mutations are canonical transactional and publishable" {
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const store = &fixture.store;
    const admin_token: [32]u8 = @splat(0x31);
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "operator",
        admin_token,
        100,
    );
    {
        var tx = try store.write();
        defer tx.deinit();
        _ = try model.createUser(&tx, .{ .name = "alice", .created_at = 100 });
        _ = try model.Credentials.insert(&tx, .{
            .user_id = 1,
            .scope = .http_tracker,
            .digest = @splat(0),
            .created_at = 100,
            .not_before = 100,
        });
        _ = try model.Torrents.insert(&tx, .{
            .info_hash = @splat(0),
            .size_bytes = 1,
            .access = .public,
            .created_at = 100,
            .updated_at = 100,
        });
        try tx.commit();
    }
    var service = testService(store);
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
        store,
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
    try std.testing.expectEqual(@as(i64, 0), try countAll(store, model.ClientRules));
    try std.testing.expectEqual(@as(i64, 0), try countWhere(store, model.Bans, struct {
        fn f(row: model.Ban) bool {
            return row.enabled;
        }
    }.f));
    try std.testing.expectEqual(@as(i64, 4), try auditCount(store, &.{
        "ban.add", "ban.remove", "client-rule.add", "client-rule.remove",
    }));
}

test "service actions are audited idempotent and source attributed" {
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const store = &fixture.store;
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "operator",
        @splat(0x33),
        100,
    );
    var service = testService(store);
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
    try std.testing.expectEqual(@as(i64, 1), try countWhere(store, model.Audit, struct {
        fn f(row: model.AuditEntry) bool {
            return std.mem.eql(u8, row.operation, "service.reload") and
                row.remote_fingerprint != null and row.remote_fingerprint.?.len == 16;
        }
    }.f));
}

test "user creation is transactional, audited, idempotent, and secret-safe" {
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const store = &fixture.store;
    const admin_token: [32]u8 = @splat(0x44);
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "operator",
        admin_token,
        100,
    );
    var service = testService(store);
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
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return countIn(tx, model.Users, struct {
                    fn p(r: model.User) bool {
                        return std.mem.eql(u8, r.name, "alice");
                    }
                }.p);
            }
        }.f),
    );
    try std.testing.expectEqual(
        @as(i64, 1),
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return toInt(try model.Credentials.count(tx));
            }
        }.f),
    );
    try std.testing.expectEqual(
        @as(i64, 1),
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return auditCountTx(tx, &.{"user.add"});
            }
        }.f),
    );
    try std.testing.expectEqual(
        @as(i64, 16),
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return toInt((try auditEventTx(tx, "user.add")).remote_fingerprint.?.len);
            }
        }.f),
    );
    var audit_output: [4096]u8 = undefined;
    const audit = try service.listAudit(&audit_output);
    try std.testing.expect(std.mem.find(
        u8,
        audit,
        "\"remote_source_fingerprint\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"",
    ) != null);
    const stored_response = try storedResponse(store, "request-user-alice");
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
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return toInt(try model.Users.count(tx));
            }
        }.f),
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
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const store = &fixture.store;
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "operator",
        @splat(0x61),
        100,
    );
    var service = testService(store);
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
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return (try groupNamed(tx, "members")).hot_slot.?;
            }
        }.f),
    );
    try std.testing.expectEqual(
        @as(i64, 1),
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return (try groupNamed(tx, "trusted")).hot_slot.?;
            }
        }.f),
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
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return toInt(try model.UserGroups.count(tx));
            }
        }.f),
    );
    try std.testing.expectEqual(
        @as(i64, 1),
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return auditCountTx(tx, &.{"user.group.add"});
            }
        }.f),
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
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return (try groupNamed(tx, "replacement")).hot_slot.?;
            }
        }.f),
    );
    var snapshot = try control_cache.Snapshot.build(
        std.testing.allocator,
        store,
        207,
    );
    defer snapshot.deinit();
    try std.testing.expectEqual(
        @as(u64, 0),
        snapshot.users.get(1).?.groups,
    );
}

test "torrent policy mutations publish complete cache state" {
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const store = &fixture.store;
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "operator",
        @splat(0x71),
        100,
    );
    var service = testService(store);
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
        store,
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
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return toInt(try model.Torrents.count(tx));
            }
        }.f),
    );
    try std.testing.expectEqual(
        @as(i64, 86_400),
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return (try onlyRow(tx, model.SeedPolicies)).completion_grace_seconds;
            }
        }.f),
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
        store,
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
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return toInt(try model.Torrents.count(tx));
            }
        }.f),
    );
    try std.testing.expectEqual(
        @as(i64, 1),
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return auditCountTx(tx, &.{"torrent.remove"});
            }
        }.f),
    );
}

test "an imported passkey is taken over once and never repeated" {
    const allocator = std.testing.allocator;
    var fixture = try TestStore.init(allocator);
    defer fixture.deinit(allocator);
    const store = &fixture.store;
    _ = try store.createFirstAdmin(allocator, "operator", @splat(0x81), 100);
    var service = testService(store);
    var principal: AdminPrincipal = .{ .admin_id = 1, .token_id = 1, .name_length = 8 };
    @memcpy(principal.name_buffer[0..8], "operator");
    for ([_][]const u8{ "alice", "bob" }, 0..) |name, i| {
        var user = try service.addUser(principal, name, @splat(@intCast(i)), name, false, 200);
        user.deinit();
    }

    const key = "5f0c8a1be39d7246c40fa2917e6bd853";
    var imported = try service.issuePasskey(principal, "import", @splat(0x90), "alice", .http, key, 300);
    defer imported.deinit();
    const stored = try storedResponse(store, "import");
    defer allocator.free(stored);
    var replayed = try service.issuePasskey(principal, "import", @splat(0x90), "alice", .http, key, 301);
    defer replayed.deinit();
    try std.testing.expect(replayed.replayed);
    try std.testing.expectEqualStrings(imported.json, replayed.json);
    var buffer: [16 * 1024]u8 = undefined;
    const digest = std.fmt.bytesToHex(blk: {
        var bytes: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(key, &bytes, .{});
        break :blk bytes;
    }, .lower);
    const audit = try service.listAudit(&buffer);
    try std.testing.expect(std.mem.find(u8, audit, "credential.import") != null);
    for ([_][]const u8{ imported.json, stored, audit }) |text| {
        try std.testing.expect(std.mem.find(u8, text, key) == null);
        try std.testing.expect(std.mem.find(u8, text, &digest) == null);
    }
    const listed = try service.listPasskeys(&buffer);
    try std.testing.expect(std.mem.find(u8, listed, "\"label\":\"imported\"") != null);
    try std.testing.expect(std.mem.find(u8, listed, key) == null);

    // Not for anyone else, on neither channel, and not after it was revoked.
    try std.testing.expectError(error.PasskeyAlreadyUsed, service.issuePasskey(principal, "a", @splat(0x91), "bob", .http, key, 302));
    try std.testing.expectError(error.PasskeyAlreadyUsed, service.issuePasskey(principal, "b", @splat(0x92), "alice", .udp, key, 302));
    var revoked = try service.revokePasskey(principal, "c", @splat(0x93), 1, 303);
    revoked.deinit();
    try std.testing.expectError(error.PasskeyAlreadyUsed, service.issuePasskey(principal, "d", @splat(0x94), "alice", .http, key, 304));

    for ([_][]const u8{ "", key[1..], key ++ key, "5F0C8A1BE39D7246C40FA2917E6BD853", "zf0c8a1be39d7246c40fa2917e6bd853" }) |bad|
        try std.testing.expectError(error.InvalidPasskey, service.issuePasskey(principal, "e", @splat(0x95), "bob", .http, bad, 305));
    try std.testing.expectError(error.GuessablePasskey, service.issuePasskey(principal, "f", @splat(0x96), "bob", .http, "0123456789abcdef0123456789abcdef", 305));
}

test "passkey rotation keeps one bounded grace credential and revokes safely" {
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const store = &fixture.store;
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "operator",
        @splat(0x81),
        100,
    );
    var service = testService(store);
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
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return countIn(tx, model.Credentials, struct {
                    fn p(r: model.TrackerCredential) bool {
                        return r.revoked_at == null;
                    }
                }.p);
            }
        }.f),
    );
    const stored = try storedResponse(store, "rotation-passkey");
    defer std.testing.allocator.free(stored);
    try std.testing.expect(std.mem.find(u8, stored, "passkey") == null);
    const newest_id = try readInt(store, struct {
        fn f(tx: *Tx) !i64 {
            return maxIdTx(tx, model.Credentials);
        }
    }.f);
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
        store,
        302,
    );
    defer snapshot_during_grace.deinit();
    try std.testing.expectEqual(
        @as(usize, 1),
        snapshot_during_grace.credentials.count(),
    );
    var snapshot_after_grace = try control_cache.Snapshot.build(
        std.testing.allocator,
        store,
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
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return (try auditEventTx(tx, "credential.rotate")).admin_token_id.?;
            }
        }.f),
    );
    var udp = try service.issuePasskey(
        principal,
        "issue-expiring-udp",
        @splat(0x85),
        "alice",
        .udp,
        null,
        400,
    );
    defer udp.deinit();
    const udp_id = try readInt(store, struct {
        fn f(tx: *Tx) !i64 {
            return maxIdTx(tx, model.Credentials);
        }
    }.f);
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
        store,
        405,
    );
    defer before_expiry.deinit();
    try std.testing.expectEqual(@as(usize, 1), before_expiry.credentials.count());
    var after_expiry = try control_cache.Snapshot.build(
        std.testing.allocator,
        store,
        412,
    );
    defer after_expiry.deinit();
    try std.testing.expectEqual(@as(usize, 0), after_expiry.credentials.count());
}

test "an administrator reset works when no administrator can sign in" {
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const store = &fixture.store;
    var service = testService(store);
    const last = [2]Service.AdminReset{
        .{ .revoked = 0, .was_disabled = false, .created = true },
        .{ .revoked = 1, .was_disabled = true, .created = false },
    };
    // A store without any administrator gets one.
    try std.testing.expectEqual(last[0], try service.resetAdmin("root", @splat(1), 100));
    // Names are not guessed: a typing error must not create an administrator.
    try std.testing.expectError(error.NamedObjectNotFound, service.resetAdmin("rot", @splat(2), 101));
    try std.testing.expectEqual(null, try service.adminAccessEnds(101));

    // The only one is disabled, and a token has expired.
    try writeFixture(store, struct {
        fn f(tx: *Tx) !void {
            var admin = (try model.Admins.getUnique(tx, 0, .{"root"})).?;
            admin.enabled = false;
            try model.Admins.update(tx, admin);
            _ = try model.AdminTokens.insert(tx, .{ .admin_id = admin.id, .digest = @splat(3), .created_at = 100, .expires_at = 150 });
        }
    }.f);
    try std.testing.expectEqual(0, try service.adminAccessEnds(200));
    try std.testing.expectEqual(last[1], try service.resetAdmin("root", @splat(4), 200));
    try std.testing.expectEqual(null, try service.adminAccessEnds(200));

    var tx = try store.read();
    defer tx.deinit();
    for ([_]u8{ 1, 3, 4 }) |byte| {
        const token = (try model.AdminTokens.getUnique(&tx, 0, .{@as([32]u8, @splat(byte))})).?;
        // The expired one too: the clock may have been wrong.
        try std.testing.expectEqual(byte == 4, token.revoked_at == null);
    }
    const audit = try model.Audit.collect(&tx, .{});
    try std.testing.expectEqualStrings("admin.reset", audit[audit.len - 1].operation);
    try std.testing.expectEqual(null, audit[audit.len - 1].admin_id);
}

test "left-over settings are ignored and the generation never goes back" {
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const store = &fixture.store;
    _ = try store.createFirstAdmin(std.testing.allocator, "operator", @splat(0xa1), 100);
    try writeFixture(store, struct {
        fn f(tx: *Tx) !void {
            _ = try model.Settings.insert(tx, .{
                .key = "ratio.minimum",
                .value = "0.75",
                .generation = 41,
                .updated_at = 150,
                .updated_by = 1,
            });
        }
    }.f);
    var service = testService(store);
    var principal: AdminPrincipal = .{ .admin_id = 1, .token_id = 1, .name_length = 8 };
    @memcpy(principal.name_buffer[0..8], "operator");
    var response = try service.addUser(principal, "user", @splat(0xa2), "alice", false, 200);
    defer response.deinit();
    try std.testing.expect(std.mem.find(u8, response.json, "\"generation\":42") != null);
    var snapshot = try control_cache.Snapshot.build(std.testing.allocator, store, 202);
    defer snapshot.deinit();
    try std.testing.expectEqual(42, snapshot.generation);
}

test "accounting reads expose exact ratios and bounded durable history" {
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const store = &fixture.store;
    try writeFixture(store, struct {
        fn f(tx: *Tx) !void {
            _ = try model.createUser(tx, .{ .id = 1, .name = "Alice Example", .created_at = 100 });
            _ = try model.Torrents.insert(tx, .{ .id = 1, .info_hash = @splat(0), .size_bytes = 4096, .access = .private, .created_at = 100, .updated_at = 100 });
            var totals = (try model.UserTotalsTable.get(tx, .{one})).?;
            totals.raw_uploaded = 30;
            totals.raw_downloaded = 40;
            totals.credited_uploaded = 75;
            totals.charged_downloaded = 0;
            totals.seed_seconds = 50;
            totals.snatches = 1;
            totals.bonus_micropoints = 7;
            totals.updated_at = 200;
            try model.UserTotalsTable.update(tx, totals);
            _ = try model.UserTorrentTotalsTable.insert(tx, .{ .user_id = 1, .torrent_id = 1, .raw_uploaded = 30, .raw_downloaded = 40, .credited_uploaded = 75, .charged_downloaded = 0, .seed_seconds = 50, .snatches = 1, .last_activity_at = 200 });
            _ = try model.Sessions.insert(tx, .{ .id = 1, .process_epoch = 1, .private_session_tag = @splat(0), .user_id = 1, .torrent_id = 1, .peer_fingerprint = @splat(0), .announce_key = 7, .counter_epoch = 1, .last_sequence = 2, .last_uploaded = 30, .last_downloaded = 40, .last_left = 0, .first_seen_at = 100, .last_seen_at = 200, .state = .seeder, .session_incarnation = 3 });
            _ = try model.Ledger.insert(tx, .{ .id = 1, .observed_at = 200, .committed_at = 200, .user_id = 1, .torrent_id = 1, .session_id = 1, .kind = "completion", .raw_upload_delta = 30, .raw_download_delta = 40, .credited_upload_delta = 75, .charged_download_delta = 0, .seed_seconds_delta = 50, .source_observation_id = @splat(0), .policy_generation = 1 });
            _ = try model.BonusLedger.insert(tx, .{ .id = 1, .user_id = 1, .micropoints_delta = 7, .upload_credit_delta = 0, .kind = "grant", .occurred_at = 200 });
            _ = try model.Snatches.insert(tx, .{ .id = 1, .user_id = 1, .torrent_id = 1, .session_id = 1, .completed_at = 150, .downloaded_in_epoch = 40, .seed_seconds = 50, .obligation_state = .open });
        }
    }.f);
    var service = testService(store);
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
    try writeFixture(store, struct {
        fn f(tx: *Tx) !void {
            _ = try model.Incidents.insert(tx, .{ .kind = .stopped_cleanup_unpersisted, .first_seen_at = 1, .last_seen_at = 2, .count = 2, .evidence_json = "{}", .state = .open });
        }
    }.f);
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
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const store = &fixture.store;
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "operator",
        @splat(0xb1),
        100,
    );
    try writeFixture(store, struct {
        fn f(tx: *Tx) !void {
            _ = try model.createUser(tx, .{ .id = 1, .name = "Alice", .created_at = 100 });
            _ = try model.Torrents.insert(tx, .{ .id = 1, .info_hash = @splat(0), .size_bytes = 4096, .access = .private, .created_at = 100, .updated_at = 100 });
            var totals = (try model.UserTotalsTable.get(tx, .{one})).?;
            totals.credited_uploaded = 100;
            totals.charged_downloaded = 50;
            totals.updated_at = 100;
            try model.UserTotalsTable.update(tx, totals);
            _ = try model.UserTorrentTotalsTable.insert(tx, .{ .user_id = 1, .torrent_id = 1, .credited_uploaded = 100, .charged_downloaded = 50, .last_activity_at = 100 });
            _ = try model.Ledger.insert(tx, .{ .observed_at = 100, .committed_at = 100, .user_id = 1, .torrent_id = 1, .session_id = null, .kind = "update", .credited_upload_delta = 100, .charged_download_delta = 50, .source_observation_id = @splat(0), .policy_generation = 1 });
        }
    }.f);
    var service = testService(store);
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
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return toInt((try model.UserTotalsTable.get(tx, .{one})).?.credited_uploaded);
            }
        }.f),
    );
    try std.testing.expectEqual(
        @as(i64, 40),
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return toInt((try model.UserTorrentTotalsTable.get(tx, .{ one, one })).?.charged_downloaded);
            }
        }.f),
    );
    try std.testing.expectEqual(
        @as(i64, 1),
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return toInt(try model.ManualAdjustments.count(tx));
            }
        }.f),
    );
    try std.testing.expectEqual(
        @as(i64, 1),
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return auditCountTx(tx, &.{"accounting.adjust"});
            }
        }.f),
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
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return toInt(try model.ManualAdjustments.count(tx));
            }
        }.f),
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
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return toInt(try model.ManualAdjustments.count(tx));
            }
        }.f),
    );
}

test "bonus adjustments and redemption are durable idempotent and reconcilable" {
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const store = &fixture.store;
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "operator",
        @splat(0xc1),
        100,
    );
    try writeFixture(store, struct {
        fn f(tx: *Tx) !void {
            _ = try model.createUser(tx, .{ .id = 1, .name = "Alice", .created_at = 100 });
        }
    }.f);
    var service = testService(store);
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
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return toInt((try model.UserTotalsTable.get(tx, .{one})).?.bonus_micropoints);
            }
        }.f),
    );
    try std.testing.expectEqual(
        @as(i64, 4096),
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return toInt((try model.UserTotalsTable.get(tx, .{one})).?.credited_uploaded);
            }
        }.f),
    );
    try std.testing.expectEqual(
        @as(i64, 3),
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return toInt(try model.BonusLedger.count(tx));
            }
        }.f),
    );
    try std.testing.expectEqual(
        @as(i64, 3),
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return countIn(tx, model.Audit, struct {
                    fn p(r: model.AuditEntry) bool {
                        return std.mem.startsWith(u8, r.operation, "bonus.");
                    }
                }.p);
            }
        }.f),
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
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return toInt(try model.BonusLedger.count(tx));
            }
        }.f),
    );
}

test "bonus policy accrues exact seed time with cap and automatic redemption" {
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const store = &fixture.store;
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "operator",
        @splat(0xd1),
        100,
    );
    try writeFixture(store, struct {
        fn f(tx: *Tx) !void {
            _ = try model.createUser(tx, .{ .id = 1, .name = "Alice", .created_at = 100 });
            _ = try model.Torrents.insert(tx, .{ .id = 1, .info_hash = @splat(0), .size_bytes = 1000, .access = .private, .created_at = 100, .updated_at = 100 });
            _ = try model.Torrents.insert(tx, .{ .id = 2, .info_hash = @splat(1), .size_bytes = 1000, .access = .private, .created_at = 100, .updated_at = 100 });
        }
    }.f);
    var service = testService(store);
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

    try writeFixture(store, struct {
        fn f(tx: *Tx) !void {
            _ = try model.Ledger.insert(tx, .{ .id = 1, .observed_at = 200, .committed_at = 200, .user_id = 1, .torrent_id = 1, .session_id = null, .kind = "update", .seed_seconds_delta = 60, .source_observation_id = observation(1), .policy_generation = 1 });
            _ = try model.Ledger.insert(tx, .{ .id = 2, .observed_at = 260, .committed_at = 260, .user_id = 1, .torrent_id = 1, .session_id = null, .kind = "update", .seed_seconds_delta = 60, .source_observation_id = observation(2), .policy_generation = 1 });
            _ = try model.Ledger.insert(tx, .{ .id = 3, .observed_at = 260, .committed_at = 260, .user_id = 1, .torrent_id = 2, .session_id = null, .kind = "update", .seed_seconds_delta = 60, .source_observation_id = observation(3), .policy_generation = 1 });
            _ = try model.Ledger.insert(tx, .{ .id = 4, .observed_at = 1160, .committed_at = 1160, .user_id = 1, .torrent_id = 1, .session_id = null, .kind = "update", .seed_seconds_delta = 900, .source_observation_id = observation(4), .policy_generation = 1 });
            var totals = (try model.UserTotalsTable.get(tx, .{one})).?;
            totals.seed_seconds = 1080;
            totals.updated_at = 1160;
            try model.UserTotalsTable.update(tx, totals);
            _ = try model.UserTorrentTotalsTable.insert(tx, .{ .user_id = 1, .torrent_id = 1, .seed_seconds = 1020, .last_activity_at = 1160 });
            _ = try model.UserTorrentTotalsTable.insert(tx, .{ .user_id = 1, .torrent_id = 2, .seed_seconds = 60, .last_activity_at = 260 });
        }
    }.f);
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
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return toInt((try model.UserTotalsTable.get(tx, .{one})).?.bonus_micropoints);
            }
        }.f),
    );
    try std.testing.expectEqual(
        @as(i64, 1024),
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return toInt((try model.UserTotalsTable.get(tx, .{one})).?.credited_uploaded);
            }
        }.f),
    );
    try std.testing.expectEqual(
        @as(i64, 0),
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                const row = (try model.BonusAccrualSources.get(tx, .{@as(i64, 3)})).?;
                try std.testing.expect(!row.eligible);
                return row.micropoints_awarded;
            }
        }.f),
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
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const store = &fixture.store;
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "operator",
        @splat(0xe1),
        50,
    );
    try writeFixture(store, struct {
        fn f(tx: *Tx) !void {
            _ = try model.createUser(tx, .{ .id = 1, .name = "Alice", .created_at = 100 });
        }
    }.f);
    var service = testService(store);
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
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return auditCountTx(tx, &.{ "user.limits.set", "user.limits.clear" });
            }
        }.f),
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
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const store = &fixture.store;
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "operator",
        @splat(0xe5),
        50,
    );
    var service = testService(store);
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
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return auditCountTx(tx, &.{"anomaly.policy.set"});
            }
        }.f),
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
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const store = &fixture.store;
    try writeFixture(store, struct {
        fn f(tx: *Tx) !void {
            _ = try model.createUser(tx, .{ .id = 1, .name = "scored", .created_at = 1 });
            _ = try model.Torrents.insert(tx, .{ .id = 1, .info_hash = @splat(0), .size_bytes = 1000, .access = .private, .created_at = 1, .updated_at = 1 });
            var kind = (try model.KindPolicies.get(tx, .{@as([]const u8, "counter_reset")})).?;
            kind.enabled = true;
            kind.points = 10;
            kind.contribution_cap = 30;
            try model.KindPolicies.update(tx, kind);
            var response = (try model.ResponsePolicies.get(tx, .{one})).?;
            response.enabled = true;
            response.decay_interval_seconds = 60;
            response.decay_points = 5;
            response.maximum_score = 100;
            response.warn_threshold = 10;
            response.throttle_threshold = 20;
            response.hold_credit_threshold = 30;
            response.quarantine_threshold = 40;
            response.restrict_leech_threshold = 50;
            response.response_duration_seconds = 120;
            try model.ResponsePolicies.update(tx, response);
            _ = try model.Anomalies.insert(tx, .{ .user_id = 1, .torrent_id = 1, .kind = "counter_reset", .severity = 30, .evidence_json = "{}", .first_seen_at = 1, .last_seen_at = 1, .count = 2, .state = .open });
        }
    }.f);
    var service = testService(store);
    const first = try service.evaluateHeuristicResponses(256, 256, 1);
    try std.testing.expectEqual(@as(usize, 1), first.anomalies_examined);
    try std.testing.expectEqual(@as(usize, 1), first.response_transitions);
    try std.testing.expect(first.generation != null);
    try std.testing.expectEqual(
        @as(i64, 20),
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return toInt((try model.UserScores.get(tx, .{one})).?.score);
            }
        }.f),
    );
    {
        var tx = try store.read();
        defer tx.deinit();
        const response = (try model.HeuristicResponses.get(&tx, .{one})).?;
        try std.testing.expectEqual(model.HeuristicLevel.throttle, response.level);
        try std.testing.expectEqual(@as(?i64, 121), response.expires_at);
    }

    const repeated = try service.evaluateHeuristicResponses(256, 256, 2);
    try std.testing.expectEqual(@as(usize, 0), repeated.response_transitions);
    try std.testing.expect(repeated.generation == null);

    const decayed = try service.evaluateHeuristicResponses(256, 256, 181);
    try std.testing.expectEqual(@as(usize, 1), decayed.contributions_decayed);
    try std.testing.expectEqual(@as(usize, 1), decayed.response_transitions);
    try std.testing.expectEqual(
        @as(i64, 5),
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return toInt((try model.UserScores.get(tx, .{one})).?.score);
            }
        }.f),
    );
    try std.testing.expectEqual(
        @as(i64, 1),
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return countIn(tx, model.HeuristicResponses, struct {
                    fn p(r: model.HeuristicResponse) bool {
                        return r.user_id == 1 and r.level == .observe and r.expires_at == null;
                    }
                }.p);
            }
        }.f),
    );
    try std.testing.expectEqual(
        @as(i64, 2),
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return auditCountTx(tx, &.{"heuristic.response.transition"});
            }
        }.f),
    );
}

test "heuristic policy management is complete audited and idempotent" {
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const store = &fixture.store;
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "operator",
        @splat(0xe8),
        50,
    );
    var service = testService(store);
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
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return auditCountTx(tx, &.{ "heuristic.policy.set", "anomaly.kind-policy.set" });
            }
        }.f),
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
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const store = &fixture.store;
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "operator",
        @splat(0xed),
        50,
    );
    try writeFixture(store, struct {
        fn f(tx: *Tx) !void {
            _ = try model.createUser(tx, .{ .id = 1, .name = "Alice", .created_at = 50 });
            _ = try model.Anomalies.insert(tx, .{ .id = 1, .user_id = 1, .kind = "counter_reset", .severity = 20, .evidence_json = "{\"sequence\":7}", .first_seen_at = 60, .last_seen_at = 70, .count = 1, .state = .open });
        }
    }.f);
    var service = testService(store);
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
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return countIn(tx, model.Anomalies, struct {
                    fn p(r: model.Anomaly) bool {
                        return r.id == 1 and r.state == .resolved and r.reviewed_at == 100 and r.resolved_at == 110 and r.score_dirty;
                    }
                }.p);
            }
        }.f),
    );
    try std.testing.expectEqual(
        @as(i64, 2),
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return countIn(tx, model.Audit, struct {
                    fn p(r: model.AuditEntry) bool {
                        return (std.mem.eql(u8, r.operation, "anomaly.review") or std.mem.eql(u8, r.operation, "anomaly.resolve")) and std.mem.find(u8, r.detail_json, "reason") != null;
                    }
                }.p);
            }
        }.f),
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
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const store = &fixture.store;
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "operator",
        @splat(0xf1),
        50,
    );
    try writeFixture(store, struct {
        fn f(tx: *Tx) !void {
            _ = try model.createUser(tx, .{ .id = 1, .name = "Alice", .created_at = 50 });
            _ = try model.Torrents.insert(tx, .{ .id = 1, .info_hash = @splat(0), .size_bytes = 1000, .access = .private, .created_at = 50, .updated_at = 50 });
            var totals = (try model.UserTotalsTable.get(tx, .{one})).?;
            totals.raw_uploaded = 200;
            totals.updated_at = 60;
            try model.UserTotalsTable.update(tx, totals);
            _ = try model.UserTorrentTotalsTable.insert(tx, .{ .user_id = 1, .torrent_id = 1, .raw_uploaded = 200, .last_activity_at = 60 });
            _ = try model.Ledger.insert(tx, .{ .observed_at = 60, .committed_at = 60, .user_id = 1, .torrent_id = 1, .session_id = null, .kind = "update", .raw_upload_delta = 200, .credited_upload_delta = 0, .source_observation_id = observation(1), .policy_generation = 1 });
            _ = try model.HeldCredits.insert(tx, .{ .id = 1, .source_observation_id = observation(1), .user_id = 1, .torrent_id = 1, .amount = 200, .policy_generation = 1, .held_at = 60, .state = .held });
        }
    }.f);
    var service = testService(store);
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
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return toInt((try model.UserTotalsTable.get(tx, .{one})).?.credited_uploaded);
            }
        }.f),
    );
    try std.testing.expectEqual(
        @as(i64, 200),
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return toInt((try model.UserTorrentTotalsTable.get(tx, .{ one, one })).?.credited_uploaded);
            }
        }.f),
    );
    try std.testing.expectEqual(
        @as(i64, 1),
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                const held = (try model.HeldCredits.get(tx, .{one})).?;
                if (held.state != .restored) return 0;
                const adjustment = (try model.ManualAdjustments.get(tx, .{held.restoration_adjustment_id.?})) orelse return 0;
                return @intFromBool(adjustment.upload_credit_delta == 200);
            }
        }.f),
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
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const store = &fixture.store;
    try writeFixture(store, struct {
        fn f(tx: *Tx) !void {
            _ = try model.createUser(tx, .{ .id = 1, .name = "Alice", .created_at = 50 });
            _ = try model.Torrents.insert(tx, .{ .id = 1, .info_hash = @splat(0), .size_bytes = 1000, .access = .private, .created_at = 50, .updated_at = 50 });
        }
    }.f);
    var service = testService(store);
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
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return countIn(tx, model.Anomalies, struct {
                    fn p(r: model.Anomaly) bool {
                        return std.mem.eql(u8, r.kind, "unreachable_endpoint");
                    }
                }.p);
            }
        }.f),
    );
    try std.testing.expectEqual(
        @as(i64, 2),
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return (try anomalyOfKind(tx, "unreachable_endpoint")).count;
            }
        }.f),
    );
    const evidence = try readText(store, struct {
        fn f(tx: *Tx) ![]const u8 {
            return (try anomalyOfKind(tx, "unreachable_endpoint")).evidence_json;
        }
    }.f);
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
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return countIn(tx, model.HeuristicResponses, struct {
                    fn p(r: model.HeuristicResponse) bool {
                        return r.level != .observe;
                    }
                }.p);
            }
        }.f),
    );
}

test "ordinary false-positive evidence is inert under default heuristic policy" {
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const store = &fixture.store;
    try writeFixture(store, struct {
        fn f(tx: *Tx) !void {
            _ = try model.createUser(tx, .{ .id = 1, .name = "mobile-peer", .created_at = 1 });
            _ = try model.Torrents.insert(tx, .{ .id = 1, .info_hash = @splat(0), .size_bytes = 1000, .access = .private, .created_at = 1, .updated_at = 1 });
            _ = try model.Anomalies.insert(tx, .{ .user_id = 1, .torrent_id = 1, .kind = "counter_reset", .severity = 20, .evidence_json = "{}", .first_seen_at = 10, .last_seen_at = 10, .count = 1, .state = .open });
            _ = try model.Anomalies.insert(tx, .{ .user_id = 1, .torrent_id = 1, .kind = "client_claim_warning", .severity = 10, .evidence_json = "{}", .first_seen_at = 11, .last_seen_at = 11, .count = 1, .state = .open });
            _ = try model.Anomalies.insert(tx, .{ .user_id = 1, .torrent_id = 1, .kind = "unreachable_endpoint", .severity = 10, .evidence_json = "{}", .first_seen_at = 12, .last_seen_at = 12, .count = 1, .state = .open });
        }
    }.f);
    var service = testService(store);
    const evaluation = try service.evaluateHeuristicResponses(256, 256, 20);
    try std.testing.expectEqual(@as(usize, 3), evaluation.anomalies_examined);
    try std.testing.expectEqual(@as(usize, 0), evaluation.response_transitions);
    try std.testing.expectEqual(
        @as(i64, 0),
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return countIn(tx, model.HeuristicResponses, struct {
                    fn p(r: model.HeuristicResponse) bool {
                        return r.level != .observe;
                    }
                }.p);
            }
        }.f),
    );
    try std.testing.expectEqual(
        @as(i64, 0),
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                var total: i64 = 0;
                for (try model.UserScores.collect(tx, .{})) |row| total += row.score;
                return total;
            }
        }.f),
    );
}

test "ratio policy evaluator honors grace exact boundary and idempotent recovery" {
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const store = &fixture.store;
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "operator",
        @splat(0xc1),
        50,
    );
    try writeFixture(store, struct {
        fn f(tx: *Tx) !void {
            _ = try model.createUser(tx, .{ .id = 1, .name = "Alice", .created_at = 100 });
            var totals = (try model.UserTotalsTable.get(tx, .{one})).?;
            totals.credited_uploaded = 7499;
            totals.charged_downloaded = 10000;
            totals.updated_at = 150;
            try model.UserTotalsTable.update(tx, totals);
        }
    }.f);
    var service = testService(store);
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
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return countIn(tx, model.EnforcementActions, struct {
                    fn p(r: model.EnforcementActionRow) bool {
                        return r.user_id == 1 and r.action == .restrict_leech and r.cleared_at == null;
                    }
                }.p);
            }
        }.f),
    );
    const unchanged = try service.evaluateRatioEnforcement(256, 201);
    try std.testing.expectEqual(@as(usize, 0), unchanged.transitions);

    try writeFixture(store, struct {
        fn f(tx: *Tx) !void {
            var totals = (try model.UserTotalsTable.get(tx, .{one})).?;
            totals.credited_uploaded = 7500;
            try model.UserTotalsTable.update(tx, totals);
        }
    }.f);
    const recovered = try service.evaluateRatioEnforcement(256, 202);
    try std.testing.expectEqual(@as(usize, 1), recovered.transitions);
    try std.testing.expectEqual(
        @as(i64, 0),
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return countIn(tx, model.EnforcementActions, struct {
                    fn p(r: model.EnforcementActionRow) bool {
                        return r.user_id == 1 and r.cleared_at == null;
                    }
                }.p);
            }
        }.f),
    );
    try std.testing.expectEqual(
        @as(i64, 2),
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return auditCountTx(tx, &.{ "enforcement.auto.restrict", "enforcement.auto.clear" });
            }
        }.f),
    );
}

test "a timed ratio restriction applies once until the user has recovered" {
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const store = &fixture.store;
    _ = try store.createFirstAdmin(std.testing.allocator, "operator", @splat(0xc1), 50);
    const Totals = struct {
        fn low(tx: *Tx) !void {
            try set(tx, 1);
        }
        fn good(tx: *Tx) !void {
            try set(tx, 10000);
        }
        fn set(tx: *Tx, uploaded: i64) !void {
            var totals = (try model.UserTotalsTable.get(tx, .{one})).?;
            totals.credited_uploaded = uploaded;
            totals.charged_downloaded = 10000;
            try model.UserTotalsTable.update(tx, totals);
        }
    };
    try writeFixture(store, struct {
        fn f(tx: *Tx) !void {
            _ = try model.createUser(tx, .{ .id = 1, .name = "Alice", .created_at = 100 });
            try Totals.low(tx);
        }
    }.f);
    var service = testService(store);
    var principal: AdminPrincipal = .{ .admin_id = 1, .token_id = 1, .name_length = 8 };
    @memcpy(principal.name_buffer[0..8], "operator");
    var set = try service.setRatioPolicy(principal, "ratio-timed", @splat(0xc2), null, 7500, 500, 0, std.math.maxInt(u32), 100, true, 150);
    defer set.deinit();

    // Restricted from 200 to 300, and deliberately not again while the ratio
    // stays too low.
    try std.testing.expectEqual(1, (try service.evaluateRatioEnforcement(256, 200)).transitions);
    for ([_]i64{ 299, 300, 301, 100_000 }) |now|
        try std.testing.expectEqual(0, (try service.evaluateRatioEnforcement(256, now)).transitions);
    try std.testing.expectEqual(300, try readInt(store, struct {
        fn f(tx: *Tx) !i64 {
            const actions = try model.EnforcementActions.collect(tx, .{});
            try std.testing.expectEqual(1, actions.len);
            return actions[0].expires_at.?;
        }
    }.f));

    // Recovery clears the ended restriction, so the next failure counts anew.
    try writeFixture(store, Totals.good);
    try std.testing.expectEqual(1, (try service.evaluateRatioEnforcement(256, 100_001)).transitions);
    try writeFixture(store, Totals.low);
    try std.testing.expectEqual(1, (try service.evaluateRatioEnforcement(256, 100_002)).transitions);
    try std.testing.expectEqual(100_102, try readInt(store, struct {
        fn f(tx: *Tx) !i64 {
            const actions = try model.EnforcementActions.collect(tx, .{});
            try std.testing.expectEqual(2, actions.len);
            return actions[1].expires_at.?;
        }
    }.f));
}

test "a user's ratio policy without a time limit is shown and enforced as such" {
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const store = &fixture.store;
    _ = try store.createFirstAdmin(std.testing.allocator, "operator", @splat(0xc1), 50);
    try writeFixture(store, struct {
        fn f(tx: *Tx) !void {
            _ = try model.createUser(tx, .{ .id = 1, .name = "Alice", .created_at = 100 });
            var totals = (try model.UserTotalsTable.get(tx, .{one})).?;
            totals.charged_downloaded = 10000;
            try model.UserTotalsTable.update(tx, totals);
        }
    }.f);
    var service = testService(store);
    var principal: AdminPrincipal = .{ .admin_id = 1, .token_id = 1, .name_length = 8 };
    @memcpy(principal.name_buffer[0..8], "operator");
    var global = try service.setRatioPolicy(principal, "ratio-global", @splat(0xc2), null, 7500, 500, 0, std.math.maxInt(u32), 100, true, 150);
    defer global.deinit();
    var output: [4096]u8 = undefined;
    // Without a policy of their own, users have the global one.
    try std.testing.expect(std.mem.find(u8, try service.showRatioPolicy("Alice", &output), "\"restriction_seconds\":100,") != null);

    var own = try service.setRatioPolicy(principal, "ratio-own", @splat(0xc3), "Alice", 7500, 500, 0, std.math.maxInt(u32), null, true, 151);
    defer own.deinit();
    try std.testing.expect(std.mem.find(u8, try service.showRatioPolicy("Alice", &output), "\"restriction_seconds\":null,") != null);
    try std.testing.expectEqual(1, (try service.evaluateRatioEnforcement(256, 200)).transitions);
    try std.testing.expectEqual(1, try readInt(store, struct {
        fn f(tx: *Tx) !i64 {
            return countIn(tx, model.EnforcementActions, struct {
                fn p(r: model.EnforcementActionRow) bool {
                    return r.user_id == 1 and r.expires_at == null;
                }
            }.p);
        }
    }.f));
}

test "seeding obligation misses only at deadline and later recovery clears enforcement" {
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const store = &fixture.store;
    _ = try store.createFirstAdmin(
        std.testing.allocator,
        "operator",
        @splat(0xd1),
        1,
    );
    try writeFixture(store, struct {
        fn f(tx: *Tx) !void {
            _ = try model.createUser(tx, .{ .id = 1, .name = "Alice", .created_at = 1 });
            _ = try model.Torrents.insert(tx, .{ .id = 1, .info_hash = @splat(0), .size_bytes = 100, .access = .private, .created_at = 1, .updated_at = 1 });
            _ = try model.UserTorrentTotalsTable.insert(tx, .{ .user_id = 1, .torrent_id = 1, .credited_uploaded = 0, .charged_downloaded = 100, .last_activity_at = 100 });
            _ = try model.Sessions.insert(tx, .{ .id = 1, .process_epoch = 1, .private_session_tag = @splat(0), .user_id = 1, .torrent_id = 1, .peer_fingerprint = @splat(0), .announce_key = 1, .counter_epoch = 1, .last_sequence = 1, .last_uploaded = 0, .last_downloaded = 100, .last_left = 0, .first_seen_at = 100, .last_seen_at = 100, .state = .seeder, .session_incarnation = 1 });
            _ = try model.Snatches.insert(tx, .{ .id = 1, .user_id = 1, .torrent_id = 1, .session_id = 1, .completed_at = 100, .downloaded_in_epoch = 100, .seed_seconds = 0, .obligation_state = .open, .deadline_at = 200, .required_seed_seconds = 100, .required_ratio_bp = 20000, .grace_until = 150, .policy_generation = 1, .allowed_active_violations = 0 });
        }
    }.f);
    var service = testService(store);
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
    const missed_state = try readText(store, struct {
        fn f(tx: *Tx) ![]const u8 {
            return @tagName((try model.Snatches.get(tx, .{one})).?.obligation_state);
        }
    }.f);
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
    try writeFixture(store, struct {
        fn f(tx: *Tx) !void {
            var snatch = (try model.Snatches.get(tx, .{one})).?;
            snatch.seed_seconds = 100;
            try model.Snatches.update(tx, snatch);
        }
    }.f);
    const satisfied = try service.evaluateSeedObligations(256, 401);
    try std.testing.expectEqual(@as(usize, 1), satisfied.transitions);
    const cleared = try service.evaluateRatioEnforcement(256, 401);
    try std.testing.expectEqual(@as(usize, 1), cleared.transitions);
    try std.testing.expectEqual(
        @as(i64, 0),
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return countIn(tx, model.EnforcementActions, struct {
                    fn p(r: model.EnforcementActionRow) bool {
                        return r.cleared_at == null;
                    }
                }.p);
            }
        }.f),
    );
    try std.testing.expectEqual(
        @as(i64, 2),
        try readInt(store, struct {
            fn f(tx: *Tx) !i64 {
                return auditCountTx(tx, &.{ "hit_and_run.waive", "hit_and_run.reset" });
            }
        }.f),
    );
}

test "reads never wait on the writer and mutations fail within their bound" {
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const store = &fixture.store;
    const io = std.testing.io;
    const principal = try testAdmin(store, test_root_token, 100);
    const user = try testUser(store, "alice", 100);
    try writeFixture(store, struct {
        fn f(tx: *Tx) !void {
            // A dirty anomaly makes the heuristic evaluator need the writer.
            _ = try model.Anomalies.insert(tx, .{
                .user_id = 1,
                .kind = "counter_reset",
                .severity = 20,
                .evidence_json = "{}",
                .first_seen_at = 100,
                .last_seen_at = 100,
                .state = .open,
            });
        }
    }.f);
    try std.testing.expectEqual(@as(i64, 1), user);
    var service = testService(store);
    service.write_timeout_milliseconds = 50;
    // Longer than the rest of the test, however slow the machine: the evaluator
    // waits until the writer is free.
    service.background_write_timeout_milliseconds = 60_000;

    // Stands in for another process holding the single writer slot.
    var holder = try store.write();
    var held = true;
    defer if (held) holder.deinit();
    const Evaluator = struct {
        done: std.atomic.Value(bool) = .init(false),
        result: ?anyerror = null,
        fn run(self: *@This(), target: *Service) void {
            _ = target.evaluateHeuristicResponses(256, 256, 200) catch |err| {
                self.result = err;
            };
            self.done.store(true, .release);
        }
    };
    var evaluator: Evaluator = .{};
    const thread = try std.Thread.spawn(.{}, Evaluator.run, .{ &evaluator, &service });
    defer thread.join();
    try io.sleep(.fromMilliseconds(50), .awake);

    // The path of GET /admin/v1/status, a list and the snapshot build.
    try std.testing.expect((try service.authenticate(test_root_token, 201)) != null);
    var output: [4096]u8 = undefined;
    _ = try service.listUsers(&output);
    var snapshot = try service.buildSnapshot(std.testing.allocator, 201);
    snapshot.deinit();
    try std.testing.expectError(
        error.DatabaseBusy,
        service.addUser(principal, "busy-user", @splat(0x77), "bob", false, 202),
    );
    // All of that finished while the evaluator still waited for the writer.
    try std.testing.expect(!evaluator.done.load(.acquire));

    // The evaluator may get the writer first and keep it for a moment.
    service.write_timeout_milliseconds = 60_000;
    holder.deinit();
    held = false;
    var added = try service.addUser(principal, "busy-user", @splat(0x77), "bob", false, 203);
    defer added.deinit();
    try std.testing.expect(!added.replayed);
}
