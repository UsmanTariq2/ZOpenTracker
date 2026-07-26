const std = @import("std");
const types = @import("../types.zig");
const store_mod = @import("store.zig");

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

pub const Policy = struct {
    io: std.Io,
    allocator: std.mem.Allocator,
    gate: std.Io.RwLock = .init,
    credentials: std.AutoHashMapUnmanaged([32]u8, types.Principal) = .empty,

    pub fn init(io: std.Io, allocator: std.mem.Allocator) Policy {
        return .{ .io = io, .allocator = allocator };
    }

    pub fn deinit(self: *Policy) void {
        self.credentials.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn addTokenDigest(self: *Policy, digest: [32]u8, principal: types.Principal) !void {
        if (self.credentials.contains(digest)) return error.DuplicateCredential;
        try self.credentials.put(self.allocator, digest, principal);
    }

    pub fn addRawToken(self: *Policy, token: []const u8, principal: types.Principal) !void {
        try validateToken(token);
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(token, &digest, .{});
        try self.addTokenDigest(digest, principal);
    }

    pub fn authenticate(self: *const Policy, token: []const u8) ?types.Principal {
        const mutable: *Policy = @constCast(self);
        mutable.gate.lockSharedUncancelable(self.io);
        defer mutable.gate.unlockShared(self.io);
        return self.authenticateLocked(token);
    }

    pub fn authenticateLocked(self: *const Policy, token: []const u8) ?types.Principal {
        validateToken(token) catch return null;
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(token, &digest, .{});
        return self.credentials.get(digest);
    }

    pub fn lockShared(self: *Policy) void {
        self.gate.lockSharedUncancelable(self.io);
    }

    pub fn unlockShared(self: *Policy) void {
        self.gate.unlockShared(self.io);
    }

    pub fn reload(
        self: *Policy,
        scratch: std.mem.Allocator,
        tracker_store: *store_mod.Store,
        credentials_path: ?[]const u8,
        torrents_path: []const u8,
        now_seconds: u64,
    ) !void {
        const torrents_bytes = try std.Io.Dir.cwd().readFileAlloc(
            self.io,
            torrents_path,
            scratch,
            .limited(64 * 1024 * 1024),
        );
        defer scratch.free(torrents_bytes);

        var candidate_credentials: std.AutoHashMapUnmanaged(
            [32]u8,
            types.Principal,
        ) = if (credentials_path) |path| blk: {
            const credentials_bytes = try std.Io.Dir.cwd().readFileAlloc(
                self.io,
                path,
                scratch,
                .limited(16 * 1024 * 1024),
            );
            defer scratch.free(credentials_bytes);
            break :blk try parseCredentials(
                self.allocator,
                scratch,
                credentials_bytes,
            );
        } else .empty;
        errdefer candidate_credentials.deinit(self.allocator);
        var candidate_torrents = try parseTorrents(scratch, torrents_bytes);
        defer candidate_torrents.deinit(scratch);
        try validateReferences(&candidate_credentials, &candidate_torrents);

        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        try tracker_store.applyPolicy(scratch, &candidate_torrents, now_seconds);
        var old_credentials = self.credentials;
        self.credentials = candidate_credentials;
        candidate_credentials = .empty;
        old_credentials.deinit(self.allocator);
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
