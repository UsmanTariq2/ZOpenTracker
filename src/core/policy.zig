const std = @import("std");
const types = @import("../types.zig");
const passkey = @import("passkey.zig");
const store_mod = @import("store.zig");
const access_policy = @import("access_policy.zig");
const control_cache = @import("../control/cache.zig");
const ReaderLock = @import("reader_lock.zig").ReaderLock;

pub const CredentialFile = struct {
    version: u16 = 1,
    users: []const User = &.{},

    pub const User = struct {
        id: u64,
        enabled: bool = true,
        token_sha256: []const []const u8,
        groups: u64 = 0,
    };
};

pub const TorrentFile = struct {
    version: u16 = 1,
    torrents: []const Torrent = &.{},

    pub const Torrent = struct {
        info_hash: []const u8,
        access: types.Access,
        groups: u64 = 0,
        completed: u64 = 0,
    };
};

pub const GeneratedPasskey = struct {
    token: [64]u8,
    digest: [64]u8,
};

pub const ValidationSummary = struct {
    users: usize,
    enabled_users: usize,
    credentials: usize,
    torrents: usize,
    public_torrents: usize,
    private_torrents: usize,
    denied_torrents: usize,
};

pub fn generatePasskey(io: std.Io) !GeneratedPasskey {
    var random: [32]u8 = undefined;
    try io.randomSecure(&random);
    const token = std.fmt.bytesToHex(random, .lower);
    var digest_bytes: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&token, &digest_bytes, .{});
    return .{
        .token = token,
        .digest = std.fmt.bytesToHex(digest_bytes, .lower),
    };
}

pub fn validateFiles(
    io: std.Io,
    allocator: std.mem.Allocator,
    credentials_path: []const u8,
    torrents_path: []const u8,
) !ValidationSummary {
    const credentials_bytes = try std.Io.Dir.cwd().readFileAlloc(
        io,
        credentials_path,
        allocator,
        .limited(16 * 1024 * 1024),
    );
    defer allocator.free(credentials_bytes);
    const torrents_bytes = try std.Io.Dir.cwd().readFileAlloc(
        io,
        torrents_path,
        allocator,
        .limited(64 * 1024 * 1024),
    );
    defer allocator.free(torrents_bytes);

    const credential_document = try std.json.parseFromSlice(
        CredentialFile,
        allocator,
        credentials_bytes,
        .{
            .ignore_unknown_fields = false,
            .duplicate_field_behavior = .@"error",
        },
    );
    defer credential_document.deinit();
    if (credential_document.value.version != 1)
        return error.UnsupportedVersion;
    const torrent_document = try std.json.parseFromSlice(
        TorrentFile,
        allocator,
        torrents_bytes,
        .{
            .ignore_unknown_fields = false,
            .duplicate_field_behavior = .@"error",
        },
    );
    defer torrent_document.deinit();
    if (torrent_document.value.version != 1)
        return error.UnsupportedVersion;

    var credentials = try parseCredentials(
        allocator,
        allocator,
        credentials_bytes,
    );
    defer credentials.deinit(allocator);
    var torrents = try parseTorrents(allocator, torrents_bytes);
    defer torrents.deinit(allocator);
    try validateReferences(&credentials, &torrents);

    var enabled_users: usize = 0;
    for (credential_document.value.users) |user| {
        if (user.enabled) enabled_users += 1;
    }
    var public_torrents: usize = 0;
    var private_torrents: usize = 0;
    var denied_torrents: usize = 0;
    for (torrent_document.value.torrents) |torrent| {
        switch (torrent.access) {
            .public => public_torrents += 1,
            .private => private_torrents += 1,
            .denied => denied_torrents += 1,
        }
    }
    return .{
        .users = credential_document.value.users.len,
        .enabled_users = enabled_users,
        .credentials = credentials.count(),
        .torrents = torrents.count(),
        .public_torrents = public_torrents,
        .private_torrents = private_torrents,
        .denied_torrents = denied_torrents,
    };
}

pub const Policy = struct {
    pub const AccountingTorrent = struct {
        id: u64,
        upload_multiplier_bp: u32,
        download_multiplier_bp: u32,
    };

    pub const AccountingContext = struct {
        principal_id: u64,
        credential_id: u64,
        torrent_id: u64,
        policy_generation: u64,
        upload_multiplier_bp: u32,
        download_multiplier_bp: u32,
    };

    io: std.Io,
    allocator: std.mem.Allocator,
    gate: ReaderLock = .{},
    credentials: std.AutoHashMapUnmanaged([32]u8, types.Principal) = .empty,
    udp_credentials: std.AutoHashMapUnmanaged(
        [32]u8,
        types.Principal,
    ) = .empty,
    credential_ids: std.AutoHashMapUnmanaged([32]u8, u64) = .empty,
    udp_credential_ids: std.AutoHashMapUnmanaged([32]u8, u64) = .empty,
    accounting_torrents: std.AutoHashMapUnmanaged(
        types.InfoHash,
        AccountingTorrent,
    ) = .empty,
    default_limits: types.PrincipalLimits = .{},
    principal_limits: std.AutoHashMapUnmanaged(
        u64,
        types.PrincipalLimits,
    ) = .empty,
    heuristic_throttle: control_cache.HeuristicThrottle = .{},
    control_generation: u64 = 0,
    access: ?access_policy.Compiled = null,
    next_expiration: std.atomic.Value(i64) = .init(std.math.maxInt(i64)),

    pub fn init(io: std.Io, allocator: std.mem.Allocator) Policy {
        return .{ .io = io, .allocator = allocator };
    }

    pub fn deinit(self: *Policy) void {
        self.credentials.deinit(self.allocator);
        self.udp_credentials.deinit(self.allocator);
        self.credential_ids.deinit(self.allocator);
        self.udp_credential_ids.deinit(self.allocator);
        self.accounting_torrents.deinit(self.allocator);
        self.principal_limits.deinit(self.allocator);
        if (self.access) |*compiled| compiled.deinit();
        self.* = undefined;
    }

    pub fn addTokenDigest(self: *Policy, digest: [32]u8, principal: types.Principal) !void {
        if (self.credentials.contains(digest) or
            self.udp_credentials.contains(digest))
            return error.DuplicateCredential;
        try self.credentials.put(self.allocator, digest, principal);
        errdefer _ = self.credentials.remove(digest);
        try self.udp_credentials.put(self.allocator, digest, principal);
        errdefer _ = self.udp_credentials.remove(digest);
        try self.credential_ids.put(self.allocator, digest, 0);
        errdefer _ = self.credential_ids.remove(digest);
        try self.udp_credential_ids.put(self.allocator, digest, 0);
    }

    pub fn addRawToken(self: *Policy, token: []const u8, principal: types.Principal) !void {
        if (!passkey.valid(token)) return error.InvalidToken;
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(token, &digest, .{});
        try self.addTokenDigest(digest, principal);
    }

    pub fn authenticate(self: *const Policy, token: []const u8) ?types.Principal {
        const mutable: *Policy = @constCast(self);
        mutable.gate.lockShared(self.io);
        defer mutable.gate.unlockShared(self.io);
        return self.authenticateLocked(token);
    }

    pub fn authenticateLocked(self: *const Policy, token: []const u8) ?types.Principal {
        if (!passkey.valid(token)) return null;
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(token, &digest, .{});
        return self.credentials.get(digest);
    }

    pub fn authenticateUdpLocked(
        self: *const Policy,
        token: []const u8,
    ) ?types.Principal {
        if (!passkey.valid(token)) return null;
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(token, &digest, .{});
        return self.udp_credentials.get(digest);
    }

    pub const TrackerIdentity = struct {
        principal: types.Principal,
        credential_id: u64,
        limits: types.PrincipalLimits,
    };

    pub fn identifyHttpLocked(
        self: *const Policy,
        token: []const u8,
    ) ?TrackerIdentity {
        if (!passkey.valid(token)) return null;
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(token, &digest, .{});
        return .{
            .principal = self.credentials.get(digest) orelse return null,
            .credential_id = self.credential_ids.get(digest) orelse 0,
            .limits = self.limitsForLocked(
                (self.credentials.get(digest) orelse unreachable).id,
            ),
        };
    }

    pub fn identifyUdpLocked(
        self: *const Policy,
        token: []const u8,
    ) ?TrackerIdentity {
        if (!passkey.valid(token)) return null;
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(token, &digest, .{});
        return .{
            .principal = self.udp_credentials.get(digest) orelse return null,
            .credential_id = self.udp_credential_ids.get(digest) orelse 0,
            .limits = self.limitsForLocked(
                (self.udp_credentials.get(digest) orelse unreachable).id,
            ),
        };
    }

    pub fn limitsForLocked(
        self: *const Policy,
        principal_id: u64,
    ) types.PrincipalLimits {
        return self.principal_limits.get(principal_id) orelse
            self.default_limits;
    }

    pub fn applyHeuristicThrottleLocked(
        self: *const Policy,
        limits: types.PrincipalLimits,
        enabled: bool,
    ) types.PrincipalLimits {
        if (!enabled) return limits;
        var result = limits;
        result.requests_per_second = if (result.requests_per_second == 0)
            self.heuristic_throttle.requests_per_second
        else
            @min(
                result.requests_per_second,
                self.heuristic_throttle.requests_per_second,
            );
        result.request_burst = if (result.request_burst == 0)
            self.heuristic_throttle.request_burst
        else
            @min(
                result.request_burst,
                self.heuristic_throttle.request_burst,
            );
        result.minimum_announce_interval_seconds = @max(
            result.minimum_announce_interval_seconds,
            self.heuristic_throttle.minimum_announce_interval_seconds,
        );
        return result;
    }

    pub fn decideLocked(
        self: *const Policy,
        identity: ?TrackerIdentity,
        claims: access_policy.Claims,
    ) access_policy.Decision {
        const compiled = self.access orelse
            return .{ .allowed = true };
        var complete_claims = claims;
        if (identity) |value| {
            complete_claims.user_id = value.principal.id;
            complete_claims.credential_id = value.credential_id;
        }
        return compiled.decide(complete_claims);
    }

    pub fn accountingContextLocked(
        self: *const Policy,
        identity: TrackerIdentity,
        info_hash: types.InfoHash,
    ) ?AccountingContext {
        const torrent = self.accounting_torrents.get(info_hash) orelse
            return null;
        return .{
            .principal_id = identity.principal.id,
            .credential_id = identity.credential_id,
            .torrent_id = torrent.id,
            .policy_generation = self.control_generation,
            .upload_multiplier_bp = torrent.upload_multiplier_bp,
            .download_multiplier_bp = torrent.download_multiplier_bp,
        };
    }

    pub fn expirationDue(self: *const Policy, now: i64) bool {
        return now >= self.next_expiration.load(.acquire);
    }

    pub fn hasTorrentBansLocked(self: *const Policy) bool {
        return if (self.access) |*compiled|
            compiled.hasTorrentBans()
        else
            false;
    }

    pub fn lockShared(self: *Policy) void {
        self.gate.lockShared(self.io);
    }

    pub fn unlockShared(self: *Policy) void {
        self.gate.unlockShared(self.io);
    }

    pub fn publishControlSnapshot(
        self: *Policy,
        scratch: std.mem.Allocator,
        tracker_store: *store_mod.Store,
        snapshot: *const control_cache.Snapshot,
        now_seconds: u64,
    ) !void {
        var candidate_credentials: std.AutoHashMapUnmanaged(
            [32]u8,
            types.Principal,
        ) = .empty;
        errdefer candidate_credentials.deinit(self.allocator);
        var candidate_udp_credentials: std.AutoHashMapUnmanaged(
            [32]u8,
            types.Principal,
        ) = .empty;
        errdefer candidate_udp_credentials.deinit(self.allocator);
        var candidate_credential_ids: std.AutoHashMapUnmanaged(
            [32]u8,
            u64,
        ) = .empty;
        errdefer candidate_credential_ids.deinit(self.allocator);
        var candidate_udp_credential_ids: std.AutoHashMapUnmanaged(
            [32]u8,
            u64,
        ) = .empty;
        errdefer candidate_udp_credential_ids.deinit(self.allocator);
        var credential_iterator = snapshot.credentials.iterator();
        while (credential_iterator.next()) |entry| {
            const user = snapshot.users.get(entry.value_ptr.user_id) orelse
                return error.CredentialReferencesMissingUser;
            if (user.state != .enabled) continue;
            const principal: types.Principal = .{
                .id = entry.value_ptr.user_id,
                .groups = user.groups,
            };
            switch (entry.value_ptr.scope) {
                .http_tracker => try candidate_credentials.put(
                    self.allocator,
                    entry.key_ptr.*,
                    principal,
                ),
                .udp_tracker => try candidate_udp_credentials.put(
                    self.allocator,
                    entry.key_ptr.*,
                    principal,
                ),
                .legacy_shared => {
                    try candidate_credentials.put(
                        self.allocator,
                        entry.key_ptr.*,
                        principal,
                    );
                    try candidate_udp_credentials.put(
                        self.allocator,
                        entry.key_ptr.*,
                        principal,
                    );
                },
            }
            switch (entry.value_ptr.scope) {
                .http_tracker => try candidate_credential_ids.put(
                    self.allocator,
                    entry.key_ptr.*,
                    entry.value_ptr.id,
                ),
                .udp_tracker => try candidate_udp_credential_ids.put(
                    self.allocator,
                    entry.key_ptr.*,
                    entry.value_ptr.id,
                ),
                .legacy_shared => {
                    try candidate_credential_ids.put(
                        self.allocator,
                        entry.key_ptr.*,
                        entry.value_ptr.id,
                    );
                    try candidate_udp_credential_ids.put(
                        self.allocator,
                        entry.key_ptr.*,
                        entry.value_ptr.id,
                    );
                },
            }
        }
        var candidate_access = try access_policy.Compiled.build(
            self.allocator,
            snapshot,
        );
        var candidate_access_owned = true;
        defer if (candidate_access_owned) candidate_access.deinit();
        var candidate_torrents: std.AutoHashMapUnmanaged(
            types.InfoHash,
            store_mod.PolicyRule,
        ) = .empty;
        defer candidate_torrents.deinit(scratch);
        var candidate_accounting: std.AutoHashMapUnmanaged(
            types.InfoHash,
            AccountingTorrent,
        ) = .empty;
        errdefer candidate_accounting.deinit(self.allocator);
        var candidate_limits: std.AutoHashMapUnmanaged(
            u64,
            types.PrincipalLimits,
        ) = .empty;
        errdefer candidate_limits.deinit(self.allocator);
        var limit_iterator = snapshot.user_limits.iterator();
        while (limit_iterator.next()) |entry| {
            try candidate_limits.put(
                self.allocator,
                entry.key_ptr.*,
                entry.value_ptr.*,
            );
        }
        var torrent_iterator = snapshot.torrents.iterator();
        while (torrent_iterator.next()) |entry| {
            try candidate_torrents.put(scratch, entry.key_ptr.*, .{
                .access = entry.value_ptr.access,
                .groups = entry.value_ptr.groups,
                .completed = entry.value_ptr.completed,
            });
            if (entry.value_ptr.access == .private) {
                try candidate_accounting.put(
                    self.allocator,
                    entry.key_ptr.*,
                    .{
                        .id = entry.value_ptr.id,
                        .upload_multiplier_bp = entry.value_ptr.upload_multiplier_bp,
                        .download_multiplier_bp = entry.value_ptr.download_multiplier_bp,
                    },
                );
            }
        }
        self.gate.lock(self.io);
        defer self.gate.unlock(self.io);
        try tracker_store.applyPolicy(
            scratch,
            &candidate_torrents,
            now_seconds,
        );
        var old_credentials = self.credentials;
        var old_udp_credentials = self.udp_credentials;
        var old_credential_ids = self.credential_ids;
        var old_udp_credential_ids = self.udp_credential_ids;
        var old_access = self.access;
        var old_accounting = self.accounting_torrents;
        var old_limits = self.principal_limits;
        self.credentials = candidate_credentials;
        self.udp_credentials = candidate_udp_credentials;
        self.credential_ids = candidate_credential_ids;
        self.udp_credential_ids = candidate_udp_credential_ids;
        self.access = candidate_access;
        self.accounting_torrents = candidate_accounting;
        self.default_limits = snapshot.default_limits;
        self.principal_limits = candidate_limits;
        self.heuristic_throttle = snapshot.heuristic_throttle;
        self.control_generation = snapshot.generation;
        candidate_credentials = .empty;
        candidate_udp_credentials = .empty;
        candidate_credential_ids = .empty;
        candidate_udp_credential_ids = .empty;
        candidate_access_owned = false;
        candidate_accounting = .empty;
        candidate_limits = .empty;
        old_credentials.deinit(self.allocator);
        old_udp_credentials.deinit(self.allocator);
        old_credential_ids.deinit(self.allocator);
        old_udp_credential_ids.deinit(self.allocator);
        if (old_access) |*compiled| compiled.deinit();
        old_accounting.deinit(self.allocator);
        old_limits.deinit(self.allocator);
        self.next_expiration.store(
            snapshot.next_expiration orelse std.math.maxInt(i64),
            .release,
        );
    }
};

fn parseCredentials(
    allocator: std.mem.Allocator,
    scratch: std.mem.Allocator,
    bytes: []const u8,
) !std.AutoHashMapUnmanaged([32]u8, types.Principal) {
    const parsed = try std.json.parseFromSlice(CredentialFile, scratch, bytes, .{
        .ignore_unknown_fields = false,
        .duplicate_field_behavior = .@"error",
    });
    defer parsed.deinit();
    if (parsed.value.version != 1) return error.UnsupportedVersion;

    var result: std.AutoHashMapUnmanaged([32]u8, types.Principal) = .empty;
    errdefer result.deinit(allocator);
    var user_ids: std.AutoHashMapUnmanaged(u64, void) = .empty;
    defer user_ids.deinit(scratch);
    for (parsed.value.users) |user| {
        if (user_ids.contains(user.id)) return error.DuplicateUser;
        try user_ids.put(scratch, user.id, {});
        if (!user.enabled) continue;
        if (user.token_sha256.len == 0 or user.token_sha256.len > 2)
            return error.InvalidCredential;
        for (user.token_sha256) |encoded| {
            const digest = try decodeHex(32, encoded);
            if (result.contains(digest)) return error.DuplicateCredential;
            try result.put(allocator, digest, .{
                .id = user.id,
                .groups = user.groups,
            });
        }
    }
    return result;
}

fn parseTorrents(
    allocator: std.mem.Allocator,
    bytes: []const u8,
) !std.AutoHashMapUnmanaged(types.InfoHash, store_mod.PolicyRule) {
    const parsed = try std.json.parseFromSlice(TorrentFile, allocator, bytes, .{
        .ignore_unknown_fields = false,
        .duplicate_field_behavior = .@"error",
    });
    defer parsed.deinit();
    if (parsed.value.version != 1) return error.UnsupportedVersion;

    var result: std.AutoHashMapUnmanaged(types.InfoHash, store_mod.PolicyRule) = .empty;
    errdefer result.deinit(allocator);
    for (parsed.value.torrents) |torrent| {
        const info_hash = try decodeHex(20, torrent.info_hash);
        if (torrent.access == .private and torrent.groups == 0)
            return error.PrivateTorrentHasNoGroups;
        if (torrent.access != .private and torrent.groups != 0)
            return error.NonPrivateTorrentHasGroups;
        if (result.contains(info_hash)) return error.DuplicateTorrent;
        try result.put(allocator, info_hash, .{
            .access = torrent.access,
            .groups = torrent.groups,
            .completed = torrent.completed,
        });
    }
    return result;
}

fn validateReferences(
    credentials: *const std.AutoHashMapUnmanaged([32]u8, types.Principal),
    torrents: *const std.AutoHashMapUnmanaged(types.InfoHash, store_mod.PolicyRule),
) !void {
    var enabled_groups: u64 = 0;
    var credential_iterator = credentials.valueIterator();
    while (credential_iterator.next()) |principal|
        enabled_groups |= principal.groups;

    var torrent_iterator = torrents.valueIterator();
    while (torrent_iterator.next()) |rule| {
        if (rule.access == .private and rule.groups & enabled_groups == 0)
            return error.PrivateTorrentHasNoAuthorizedGroup;
    }
}

pub fn validateToken(token: []const u8) !void {
    if (token.len != 64) return error.InvalidToken;
    for (token) |byte| switch (byte) {
        '0'...'9', 'a'...'f' => {},
        else => return error.InvalidToken,
    };
}

pub fn decodeHex(comptime n: usize, encoded: []const u8) ![n]u8 {
    if (encoded.len != n * 2) return error.InvalidHex;
    var result: [n]u8 = undefined;
    for (&result, 0..) |*byte, i| {
        const high = hexNibble(encoded[i * 2]) orelse return error.InvalidHex;
        const low = hexNibble(encoded[i * 2 + 1]) orelse return error.InvalidHex;
        byte.* = (high << 4) | low;
    }
    return result;
}

fn hexNibble(byte: u8) ?u8 {
    return switch (byte) {
        '0'...'9' => byte - '0',
        'a'...'f' => byte - 'a' + 10,
        else => null,
    };
}

test "opaque passkeys authenticate by digest" {
    var policy = Policy.init(std.testing.io, std.testing.allocator);
    defer policy.deinit();
    const token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    try policy.addRawToken(token, .{ .id = 7, .groups = 0b10 });
    const principal = policy.authenticate(token).?;
    try std.testing.expectEqual(@as(u64, 7), principal.id);
    try std.testing.expect(policy.authenticate(
        "1123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    ) == null);
}

test "candidate parsing rejects duplicates before publication" {
    const duplicate_credentials =
        \\{"version":1,"users":[
        \\{"id":1,"token_sha256":["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]},
        \\{"id":1,"token_sha256":["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]}
        \\]}
    ;
    try std.testing.expectError(
        error.DuplicateUser,
        parseCredentials(
            std.testing.allocator,
            std.testing.allocator,
            duplicate_credentials,
        ),
    );

    const duplicate_torrents =
        \\{"version":1,"torrents":[
        \\{"info_hash":"1111111111111111111111111111111111111111","access":"public"},
        \\{"info_hash":"1111111111111111111111111111111111111111","access":"denied"}
        \\]}
    ;
    try std.testing.expectError(
        error.DuplicateTorrent,
        parseTorrents(std.testing.allocator, duplicate_torrents),
    );
}

test "hex decoder is canonical lowercase" {
    const value = try decodeHex(4, "0012abff");
    try std.testing.expectEqualSlices(u8, &.{ 0, 0x12, 0xab, 0xff }, &value);
    try std.testing.expectError(error.InvalidHex, decodeHex(4, "0012ABff"));
}

test "policy schema rejects group misuse and unreachable private torrents" {
    const public_with_groups =
        \\{"version":1,"torrents":[
        \\{"info_hash":"1111111111111111111111111111111111111111","access":"public","groups":1}
        \\]}
    ;
    try std.testing.expectError(
        error.NonPrivateTorrentHasGroups,
        parseTorrents(std.testing.allocator, public_with_groups),
    );

    const private_torrents =
        \\{"version":1,"torrents":[
        \\{"info_hash":"2222222222222222222222222222222222222222","access":"private","groups":4}
        \\]}
    ;
    var torrents = try parseTorrents(std.testing.allocator, private_torrents);
    defer torrents.deinit(std.testing.allocator);
    var credentials: std.AutoHashMapUnmanaged([32]u8, types.Principal) = .empty;
    defer credentials.deinit(std.testing.allocator);
    try credentials.put(std.testing.allocator, @splat(1), .{
        .id = 1,
        .groups = 2,
    });
    try std.testing.expectError(
        error.PrivateTorrentHasNoAuthorizedGroup,
        validateReferences(&credentials, &torrents),
    );
    try credentials.put(std.testing.allocator, @splat(2), .{
        .id = 2,
        .groups = 4,
    });
    try validateReferences(&credentials, &torrents);
}

test "generated passkeys are canonical 256-bit tokens with matching digest" {
    const generated = try generatePasskey(std.testing.io);
    try validateToken(&generated.token);
    _ = try decodeHex(32, &generated.digest);
    var digest_bytes: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&generated.token, &digest_bytes, .{});
    const expected = std.fmt.bytesToHex(digest_bytes, .lower);
    try std.testing.expectEqualSlices(u8, &expected, &generated.digest);
}

test "published credentials remain isolated to their tracker transport" {
    var policy = Policy.init(std.testing.io, std.testing.allocator);
    defer policy.deinit();
    var tracker_store = try store_mod.Store.init(
        std.testing.io,
        std.testing.allocator,
        .{ .shard_count = 1 },
    );
    defer tracker_store.deinit();
    var snapshot: control_cache.Snapshot = .{
        .allocator = std.testing.allocator,
        .generation = 17,
    };
    defer snapshot.deinit();
    try snapshot.users.put(std.testing.allocator, 7, .{
        .state = .enabled,
        .groups = 1,
    });
    snapshot.default_limits = .{ .max_sessions = 50 };
    snapshot.heuristic_throttle = .{
        .requests_per_second = 2,
        .request_burst = 4,
        .minimum_announce_interval_seconds = 90,
    };
    try snapshot.user_limits.put(std.testing.allocator, 7, .{
        .max_sessions = 3,
        .max_source_prefixes = 2,
    });
    const http_token =
        "1111111111111111111111111111111111111111111111111111111111111111";
    const udp_token =
        "2222222222222222222222222222222222222222222222222222222222222222";
    const legacy_token =
        "3333333333333333333333333333333333333333333333333333333333333333";
    var http_digest: [32]u8 = undefined;
    var udp_digest: [32]u8 = undefined;
    var legacy_digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(http_token, &http_digest, .{});
    std.crypto.hash.sha2.Sha256.hash(udp_token, &udp_digest, .{});
    std.crypto.hash.sha2.Sha256.hash(legacy_token, &legacy_digest, .{});
    try snapshot.credentials.put(std.testing.allocator, http_digest, .{
        .id = 11,
        .user_id = 7,
        .scope = .http_tracker,
    });
    try snapshot.credentials.put(std.testing.allocator, udp_digest, .{
        .id = 12,
        .user_id = 7,
        .scope = .udp_tracker,
    });
    try snapshot.credentials.put(std.testing.allocator, legacy_digest, .{
        .id = 13,
        .user_id = 7,
        .scope = .legacy_shared,
    });
    var banned_credential: [8]u8 = undefined;
    std.mem.writeInt(u64, &banned_credential, 11, .big);
    snapshot.bans = try std.testing.allocator.dupe(
        control_cache.Ban,
        &.{.{
            .subject_type = .credential,
            .subject_value = try std.testing.allocator.dupe(
                u8,
                &banned_credential,
            ),
            .starts_at = 1,
            .expires_at = null,
        }},
    );
    const staged_hash: types.InfoHash = @splat(0x33);
    try snapshot.torrents.put(std.testing.allocator, staged_hash, .{
        .id = 21,
        .access = .private,
        .groups = 0,
        .completed = 0,
        .upload_multiplier_bp = 20_000,
        .download_multiplier_bp = 5_000,
    });

    try policy.publishControlSnapshot(
        std.testing.allocator,
        &tracker_store,
        &snapshot,
        1,
    );
    try std.testing.expect(policy.authenticateLocked(http_token) != null);
    try std.testing.expect(policy.authenticateUdpLocked(http_token) == null);
    try std.testing.expect(policy.authenticateLocked(udp_token) == null);
    try std.testing.expect(policy.authenticateUdpLocked(udp_token) != null);
    try std.testing.expect(policy.authenticateLocked(legacy_token) != null);
    try std.testing.expect(policy.authenticateUdpLocked(legacy_token) != null);
    const http_identity = policy.identifyHttpLocked(http_token).?;
    const udp_identity = policy.identifyUdpLocked(udp_token).?;
    try std.testing.expectEqual(@as(u64, 11), http_identity.credential_id);
    try std.testing.expectEqual(@as(u64, 12), udp_identity.credential_id);
    try std.testing.expectEqual(@as(u32, 3), http_identity.limits.max_sessions);
    try std.testing.expectEqual(
        @as(u32, 2),
        udp_identity.limits.max_source_prefixes,
    );
    const throttled = policy.applyHeuristicThrottleLocked(
        http_identity.limits,
        true,
    );
    try std.testing.expectEqual(@as(u32, 2), throttled.requests_per_second);
    try std.testing.expectEqual(@as(u32, 4), throttled.request_burst);
    try std.testing.expectEqual(
        @as(u32, 90),
        throttled.minimum_announce_interval_seconds,
    );
    const accounting = policy.accountingContextLocked(
        udp_identity,
        staged_hash,
    ).?;
    try std.testing.expectEqual(@as(u64, 7), accounting.principal_id);
    try std.testing.expectEqual(@as(u64, 12), accounting.credential_id);
    try std.testing.expectEqual(@as(u64, 21), accounting.torrent_id);
    try std.testing.expectEqual(@as(u64, 17), accounting.policy_generation);
    try std.testing.expectEqual(
        @as(u32, 20_000),
        accounting.upload_multiplier_bp,
    );
    try std.testing.expect(!policy.decideLocked(http_identity, .{
        .source = .{ .v6 = @splat(1) },
    }).allowed);
    try std.testing.expect(policy.decideLocked(udp_identity, .{
        .source = .{ .v6 = @splat(1) },
    }).allowed);
    try std.testing.expect(policy.decideLocked(http_identity, .{
        .source = .{ .v6 = @splat(1) },
        .stopped = true,
    }).allowed);
    var result: types.AnnounceResult = .{};
    try std.testing.expectError(
        error.AccessDenied,
        tracker_store.announce(.{
            .info_hash = staged_hash,
            .source = .{ .v6 = @splat(1) },
            .port = 6881,
            .left = 1,
            .now_seconds = 2,
            .request_class = .{ .private = .{
                .id = 7,
                .groups = std.math.maxInt(u64),
            } },
        }, &result),
    );
}

test "v1 file validation reports exact import dry-run counts" {
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const credentials_path = try std.fmt.allocPrint(
        std.testing.allocator,
        ".zig-cache/tmp/{s}/credentials.json",
        .{&temporary.sub_path},
    );
    defer std.testing.allocator.free(credentials_path);
    const torrents_path = try std.fmt.allocPrint(
        std.testing.allocator,
        ".zig-cache/tmp/{s}/torrents.json",
        .{&temporary.sub_path},
    );
    defer std.testing.allocator.free(torrents_path);
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = credentials_path,
        .data =
        \\{"version":1,"users":[
        \\{"id":1,"enabled":true,"groups":1,"token_sha256":[
        \\"0000000000000000000000000000000000000000000000000000000000000000"]},
        \\{"id":2,"enabled":false,"groups":0,"token_sha256":[
        \\"1111111111111111111111111111111111111111111111111111111111111111"]}
        \\]}
        ,
    });
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = torrents_path,
        .data =
        \\{"version":1,"torrents":[
        \\{"info_hash":"0000000000000000000000000000000000000000",
        \\"access":"private","groups":1},
        \\{"info_hash":"1111111111111111111111111111111111111111",
        \\"access":"public"}
        \\]}
        ,
    });
    const summary = try validateFiles(
        std.testing.io,
        std.testing.allocator,
        credentials_path,
        torrents_path,
    );
    try std.testing.expectEqual(@as(usize, 2), summary.users);
    try std.testing.expectEqual(@as(usize, 1), summary.enabled_users);
    try std.testing.expectEqual(@as(usize, 1), summary.credentials);
    try std.testing.expectEqual(@as(usize, 2), summary.torrents);
    try std.testing.expectEqual(@as(usize, 1), summary.public_torrents);
    try std.testing.expectEqual(@as(usize, 1), summary.private_torrents);
    try std.testing.expectEqual(@as(usize, 0), summary.denied_torrents);
}
