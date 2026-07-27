const std = @import("std");
const types = @import("../types.zig");
const control_cache = @import("../control/cache.zig");

const no_child = std.math.maxInt(u32);

const PrefixTrie = struct {
    nodes: std.ArrayList(Node) = .empty,
    v4_root: u32 = 0,
    v6_root: u32 = 1,

    const Node = struct {
        children: [2]u32 = .{ no_child, no_child },
        terminal: bool = false,
    };

    fn init(allocator: std.mem.Allocator) !PrefixTrie {
        var result: PrefixTrie = .{};
        errdefer result.deinit(allocator);
        try result.nodes.append(allocator, .{});
        try result.nodes.append(allocator, .{});
        return result;
    }

    fn deinit(self: *PrefixTrie, allocator: std.mem.Allocator) void {
        self.nodes.deinit(allocator);
        self.* = .{};
    }

    fn insert(
        self: *PrefixTrie,
        allocator: std.mem.Allocator,
        address: types.IpAddress,
        prefix_length: u8,
    ) !void {
        const bytes, const maximum_bits, var cursor = switch (address) {
            .v4 => |value| .{ value[0..], @as(u8, 32), self.v4_root },
            .v6 => |value| .{ value[0..], @as(u8, 128), self.v6_root },
        };
        if (prefix_length > maximum_bits) return error.InvalidBanSubject;
        for (0..prefix_length) |bit_index| {
            const bit = addressBit(bytes, bit_index);
            var child = self.nodes.items[cursor].children[bit];
            if (child == no_child) {
                child = @intCast(self.nodes.items.len);
                try self.nodes.append(allocator, .{});
                self.nodes.items[cursor].children[bit] = child;
            }
            cursor = child;
        }
        self.nodes.items[cursor].terminal = true;
    }

    fn contains(self: *const PrefixTrie, address: types.IpAddress) bool {
        const bytes, const maximum_bits, var cursor = switch (address) {
            .v4 => |value| .{ value[0..], @as(usize, 32), self.v4_root },
            .v6 => |value| .{ value[0..], @as(usize, 128), self.v6_root },
        };
        if (self.nodes.items[cursor].terminal) return true;
        for (0..maximum_bits) |bit_index| {
            const child = self.nodes.items[cursor].children[
                addressBit(bytes, bit_index)
            ];
            if (child == no_child) return false;
            cursor = child;
            if (self.nodes.items[cursor].terminal) return true;
        }
        return false;
    }
};

pub const Claims = struct {
    source: types.IpAddress,
    user_id: ?u64 = null,
    credential_id: ?u64 = null,
    torrent: ?types.InfoHash = null,
    peer_id: ?types.PeerId = null,
    user_agent: ?[]const u8 = null,
    stopped: bool = false,
};

pub const Decision = struct {
    allowed: bool,
    warn: bool = false,
    leech_restricted: bool = false,
    throttle: bool = false,
    hold_credit: bool = false,
    quarantine: bool = false,
};

const CompiledClientRule = struct {
    action: control_cache.ClientRule.Action,
    peer_id_prefix: ?[]u8,
    user_agent_pattern: ?[]u8,
};

pub const Compiled = struct {
    allocator: std.mem.Allocator,
    ip_bans: PrefixTrie,
    users: std.AutoHashMapUnmanaged(u64, void) = .empty,
    credentials: std.AutoHashMapUnmanaged(u64, void) = .empty,
    torrents: std.AutoHashMapUnmanaged(types.InfoHash, void) = .empty,
    client_bans: std.ArrayList([]u8) = .empty,
    client_rules: std.ArrayList(CompiledClientRule) = .empty,
    enforcement: std.AutoHashMapUnmanaged(
        u64,
        control_cache.Enforcement,
    ) = .empty,

    pub fn init(allocator: std.mem.Allocator) !Compiled {
        return .{
            .allocator = allocator,
            .ip_bans = try PrefixTrie.init(allocator),
        };
    }

    pub fn deinit(self: *Compiled) void {
        self.ip_bans.deinit(self.allocator);
        self.users.deinit(self.allocator);
        self.credentials.deinit(self.allocator);
        self.torrents.deinit(self.allocator);
        for (self.client_bans.items) |prefix| self.allocator.free(prefix);
        self.client_bans.deinit(self.allocator);
        for (self.client_rules.items) |rule| {
            if (rule.peer_id_prefix) |prefix| self.allocator.free(prefix);
            if (rule.user_agent_pattern) |pattern|
                self.allocator.free(pattern);
        }
        self.client_rules.deinit(self.allocator);
        self.enforcement.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn build(
        allocator: std.mem.Allocator,
        snapshot: *const control_cache.Snapshot,
    ) !Compiled {
        var result = try Compiled.init(allocator);
        errdefer result.deinit();
        for (snapshot.bans) |ban| try result.addBan(ban);
        for (snapshot.client_rules) |rule| try result.addClientRule(rule);
        var enforcement = snapshot.enforcement.iterator();
        try result.enforcement.ensureTotalCapacity(
            allocator,
            snapshot.enforcement.count(),
        );
        while (enforcement.next()) |entry|
            result.enforcement.putAssumeCapacity(
                entry.key_ptr.*,
                entry.value_ptr.*,
            );
        return result;
    }

    pub fn decide(self: *const Compiled, claims: Claims) Decision {
        // A valid authenticated stop remains usable for cleanup even if a
        // deterministic policy changed after the endpoint was admitted.
        if (claims.stopped) return .{ .allowed = true };
        if (self.ip_bans.contains(claims.source))
            return .{ .allowed = false };
        var leech_restricted = false;
        var enforcement_warn = false;
        var throttle = false;
        var hold_credit = false;
        var quarantine = false;
        if (claims.user_id) |id| {
            if (self.users.contains(id)) return .{ .allowed = false };
            if (self.enforcement.get(id)) |actions| {
                if (actions.ban or actions.@"suspend")
                    return .{ .allowed = false };
                leech_restricted = actions.restrict_leech;
                enforcement_warn = actions.warn;
                throttle = actions.throttle;
                hold_credit = actions.hold_credit;
                quarantine = actions.quarantine;
            }
        }
        if (claims.credential_id) |id| {
            if (self.credentials.contains(id)) return .{ .allowed = false };
        }
        if (claims.torrent) |hash| {
            if (self.torrents.contains(hash)) return .{ .allowed = false };
        }
        if (claims.peer_id) |peer_id| {
            for (self.client_bans.items) |prefix| {
                if (std.mem.startsWith(u8, &peer_id, prefix))
                    return .{ .allowed = false };
            }
        }

        var applicable_allow = false;
        var matched_allow = false;
        var warn = false;
        for (self.client_rules.items) |rule| {
            const applicable = ruleApplicable(rule, claims);
            if (!applicable) continue;
            if (rule.action == .allow) applicable_allow = true;
            if (!ruleMatches(rule, claims)) continue;
            switch (rule.action) {
                .deny => return .{ .allowed = false },
                .allow => matched_allow = true,
                .warn => warn = true,
            }
        }
        return .{
            .allowed = !applicable_allow or matched_allow,
            .warn = warn or enforcement_warn,
            .leech_restricted = leech_restricted,
            .throttle = throttle,
            .hold_credit = hold_credit,
            .quarantine = quarantine,
        };
    }

    pub fn hasTorrentBans(self: *const Compiled) bool {
        return self.torrents.count() != 0;
    }

    fn addBan(self: *Compiled, ban: control_cache.Ban) !void {
        switch (ban.subject_type) {
            .user => try self.users.put(
                self.allocator,
                try decodeU64(ban.subject_value),
                {},
            ),
            .credential => try self.credentials.put(
                self.allocator,
                try decodeU64(ban.subject_value),
                {},
            ),
            .torrent => {
                if (ban.subject_value.len != 20)
                    return error.InvalidBanSubject;
                try self.torrents.put(
                    self.allocator,
                    ban.subject_value[0..20].*,
                    {},
                );
            },
            .ip => {
                const address: types.IpAddress = switch (ban.subject_value.len) {
                    4 => .{ .v4 = ban.subject_value[0..4].* },
                    16 => .{ .v6 = ban.subject_value[0..16].* },
                    else => return error.InvalidBanSubject,
                };
                try self.ip_bans.insert(
                    self.allocator,
                    address,
                    if (ban.subject_value.len == 4) 32 else 128,
                );
            },
            .prefix => {
                const decoded = try decodePrefix(ban.subject_value);
                try self.ip_bans.insert(
                    self.allocator,
                    decoded.address,
                    decoded.length,
                );
            },
            .client => {
                if (ban.subject_value.len == 0 or ban.subject_value.len > 20)
                    return error.InvalidBanSubject;
                try self.client_bans.append(
                    self.allocator,
                    try self.allocator.dupe(u8, ban.subject_value),
                );
            },
        }
    }

    fn addClientRule(
        self: *Compiled,
        rule: control_cache.ClientRule,
    ) !void {
        if (rule.peer_id_prefix == null and rule.user_agent_pattern == null)
            return error.InvalidClientRule;
        if (rule.peer_id_prefix) |prefix| {
            if (prefix.len == 0 or prefix.len > 20)
                return error.InvalidClientRule;
        }
        if (rule.user_agent_pattern) |pattern| {
            if (pattern.len == 0 or pattern.len > 128)
                return error.InvalidClientRule;
        }
        const peer_id_prefix = if (rule.peer_id_prefix) |prefix|
            try self.allocator.dupe(u8, prefix)
        else
            null;
        errdefer if (peer_id_prefix) |prefix| self.allocator.free(prefix);
        const user_agent_pattern = if (rule.user_agent_pattern) |pattern|
            try self.allocator.dupe(u8, pattern)
        else
            null;
        errdefer if (user_agent_pattern) |pattern|
            self.allocator.free(pattern);
        try self.client_rules.append(self.allocator, .{
            .action = rule.action,
            .peer_id_prefix = peer_id_prefix,
            .user_agent_pattern = user_agent_pattern,
        });
    }
};

fn decodeU64(bytes: []const u8) !u64 {
    if (bytes.len != 8) return error.InvalidBanSubject;
    return std.mem.readInt(u64, bytes[0..8], .big);
}

const DecodedPrefix = struct {
    address: types.IpAddress,
    length: u8,
};

fn decodePrefix(bytes: []const u8) !DecodedPrefix {
    if (bytes.len < 2) return error.InvalidBanSubject;
    const result: DecodedPrefix = switch (bytes[0]) {
        4 => if (bytes.len == 6 and bytes[1] <= 32)
            .{ .address = .{ .v4 = bytes[2..6].* }, .length = bytes[1] }
        else
            return error.InvalidBanSubject,
        6 => if (bytes.len == 18 and bytes[1] <= 128)
            .{ .address = .{ .v6 = bytes[2..18].* }, .length = bytes[1] }
        else
            return error.InvalidBanSubject,
        else => return error.InvalidBanSubject,
    };
    if (!hostBitsAreZero(result.address, result.length))
        return error.InvalidBanSubject;
    return result;
}

fn hostBitsAreZero(address: types.IpAddress, prefix_length: u8) bool {
    const bytes = switch (address) {
        .v4 => |value| value[0..],
        .v6 => |value| value[0..],
    };
    for (prefix_length..bytes.len * 8) |bit_index| {
        if (addressBit(bytes, bit_index) != 0) return false;
    }
    return true;
}

fn addressBit(bytes: []const u8, bit_index: usize) u1 {
    const shift: u3 = @intCast(7 - (bit_index & 7));
    return @truncate(bytes[bit_index / 8] >> shift);
}

fn ruleApplicable(rule: CompiledClientRule, claims: Claims) bool {
    if (rule.peer_id_prefix != null and claims.peer_id == null) return false;
    if (rule.user_agent_pattern != null and claims.user_agent == null)
        return false;
    return true;
}

fn ruleMatches(rule: CompiledClientRule, claims: Claims) bool {
    if (rule.peer_id_prefix) |prefix| {
        if (!std.mem.startsWith(u8, &claims.peer_id.?, prefix)) return false;
    }
    if (rule.user_agent_pattern) |pattern| {
        if (std.ascii.findIgnoreCasePos(claims.user_agent.?, 0, pattern) == null)
            return false;
    }
    return true;
}

test "compiled deterministic bans and client claims have exact precedence" {
    var snapshot: control_cache.Snapshot = .{
        .allocator = std.testing.allocator,
    };
    defer snapshot.deinit();
    var user_value: [8]u8 = undefined;
    std.mem.writeInt(u64, &user_value, 42, .big);
    var credential_value: [8]u8 = undefined;
    std.mem.writeInt(u64, &credential_value, 77, .big);
    const torrent_value: [20]u8 = @splat(0x55);
    snapshot.bans = try std.testing.allocator.dupe(
        control_cache.Ban,
        &.{
            .{
                .subject_type = .user,
                .subject_value = try std.testing.allocator.dupe(
                    u8,
                    &user_value,
                ),
                .starts_at = 1,
                .expires_at = null,
            },
            .{
                .subject_type = .prefix,
                .subject_value = try std.testing.allocator.dupe(
                    u8,
                    &.{
                        6, 32, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0,
                        0, 0,  0,    0,    0,    0,    0, 0, 0,
                    },
                ),
                .starts_at = 1,
                .expires_at = null,
            },
            .{
                .subject_type = .credential,
                .subject_value = try std.testing.allocator.dupe(
                    u8,
                    &credential_value,
                ),
                .starts_at = 1,
                .expires_at = null,
            },
            .{
                .subject_type = .torrent,
                .subject_value = try std.testing.allocator.dupe(
                    u8,
                    &torrent_value,
                ),
                .starts_at = 1,
                .expires_at = null,
            },
            .{
                .subject_type = .client,
                .subject_value = try std.testing.allocator.dupe(
                    u8,
                    "-BC",
                ),
                .starts_at = 1,
                .expires_at = null,
            },
        },
    );
    snapshot.client_rules = try std.testing.allocator.dupe(
        control_cache.ClientRule,
        &.{
            .{
                .action = .allow,
                .peer_id_prefix = try std.testing.allocator.dupe(
                    u8,
                    "-ZT",
                ),
                .user_agent_pattern = null,
                .starts_at = 1,
                .expires_at = null,
            },
            .{
                .action = .deny,
                .peer_id_prefix = null,
                .user_agent_pattern = try std.testing.allocator.dupe(
                    u8,
                    "blocked",
                ),
                .starts_at = 1,
                .expires_at = null,
            },
        },
    );
    try snapshot.enforcement.put(std.testing.allocator, 99, .{
        .restrict_leech = true,
    });
    try snapshot.enforcement.put(std.testing.allocator, 100, .{
        .@"suspend" = true,
    });
    try snapshot.enforcement.put(std.testing.allocator, 101, .{
        .warn = true,
        .throttle = true,
        .hold_credit = true,
        .quarantine = true,
    });
    var compiled = try Compiled.build(std.testing.allocator, &snapshot);
    defer compiled.deinit();
    const ordinary_source: types.IpAddress = .{ .v6 = @splat(1) };
    const banned_source: types.IpAddress = .{
        .v6 = .{
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
            0,    0,    0,    0,    0, 0, 0, 0,
        },
    };
    var allowed_peer: types.PeerId = @splat(0);
    @memcpy(allowed_peer[0..3], "-ZT");
    try std.testing.expect(!compiled.decide(.{
        .source = ordinary_source,
        .user_id = 42,
        .peer_id = allowed_peer,
    }).allowed);
    try std.testing.expect(!compiled.decide(.{
        .source = banned_source,
        .peer_id = allowed_peer,
    }).allowed);
    try std.testing.expect(!compiled.decide(.{
        .source = ordinary_source,
        .credential_id = 77,
        .peer_id = allowed_peer,
    }).allowed);
    try std.testing.expect(!compiled.decide(.{
        .source = ordinary_source,
        .torrent = torrent_value,
        .peer_id = allowed_peer,
    }).allowed);
    var banned_client: types.PeerId = @splat(0);
    @memcpy(banned_client[0..3], "-BC");
    try std.testing.expect(!compiled.decide(.{
        .source = ordinary_source,
        .peer_id = banned_client,
    }).allowed);
    try std.testing.expect(compiled.decide(.{
        .source = banned_source,
        .user_id = 42,
        .peer_id = allowed_peer,
        .user_agent = "blocked client",
        .stopped = true,
    }).allowed);
    try std.testing.expect(compiled.decide(.{
        .source = ordinary_source,
        .peer_id = allowed_peer,
        .user_agent = "ZOpenTracker",
    }).allowed);
    const heuristic = compiled.decide(.{
        .source = ordinary_source,
        .user_id = 101,
        .peer_id = allowed_peer,
    });
    try std.testing.expect(heuristic.allowed);
    try std.testing.expect(heuristic.warn);
    try std.testing.expect(heuristic.throttle);
    try std.testing.expect(heuristic.hold_credit);
    try std.testing.expect(heuristic.quarantine);
    var denied_peer: types.PeerId = @splat(0);
    @memcpy(denied_peer[0..3], "-XX");
    try std.testing.expect(!compiled.decide(.{
        .source = ordinary_source,
        .peer_id = denied_peer,
        .user_agent = "ordinary",
    }).allowed);
    try std.testing.expect(!compiled.decide(.{
        .source = ordinary_source,
        .peer_id = allowed_peer,
        .user_agent = "BLOCKED CLIENT",
    }).allowed);
    // The HTTP-only User-Agent deny rule is inapplicable to UDP claims.
    try std.testing.expect(compiled.decide(.{
        .source = ordinary_source,
        .peer_id = allowed_peer,
    }).allowed);
    const restricted = compiled.decide(.{
        .source = ordinary_source,
        .user_id = 99,
        .peer_id = allowed_peer,
    });
    try std.testing.expect(restricted.allowed);
    try std.testing.expect(restricted.leech_restricted);
    try std.testing.expect(!compiled.decide(.{
        .source = ordinary_source,
        .user_id = 100,
        .peer_id = allowed_peer,
    }).allowed);
    try std.testing.expect(compiled.decide(.{
        .source = ordinary_source,
        .user_id = 100,
        .peer_id = allowed_peer,
        .stopped = true,
    }).allowed);
}
