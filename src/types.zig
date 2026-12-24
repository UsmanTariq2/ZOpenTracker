const std = @import("std");

pub const InfoHash = [20]u8;
pub const PeerId = [20]u8;
pub const CompactV4 = [6]u8;
pub const CompactV6 = [18]u8;
pub const max_numwant: usize = 200;

pub const AddressFamily = enum(u8) {
    v4,
    v6,
};

pub const AddressScope = enum(u8) {
    global,
    ula,
    private,
    link_local,
    loopback,
    unspecified,
    multicast,

    pub fn publishable(self: AddressScope) bool {
        return self == .global or self == .ula or self == .private;
    }
};

pub const IpAddress = union(AddressFamily) {
    v4: [4]u8,
    v6: [16]u8,

    pub fn family(self: IpAddress) AddressFamily {
        return self;
    }

    pub fn eql(a: IpAddress, b: IpAddress) bool {
        return switch (a) {
            .v4 => |bytes| switch (b) {
                .v4 => |other| std.mem.eql(u8, &bytes, &other),
                .v6 => false,
            },
            .v6 => |bytes| switch (b) {
                .v4 => false,
                .v6 => |other| std.mem.eql(u8, &bytes, &other),
            },
        };
    }

    /// The address to count a client by. Behind NAT64 or SIIT, IPv4 clients
    /// arrive from 64:ff9b::/96 or a /96 of the local-use 64:ff9b:1::/48
    /// (RFC 6052, RFC 8215), where all of them would be one IPv6 network.
    /// Neither prefix is routed on the internet: only the tracker's own
    /// network or provider can deliver from it, and answers go back to its
    /// translator. So nobody else gets past a limit with such an address.
    pub fn forLimits(self: IpAddress) IpAddress {
        const bytes = switch (self) {
            .v4 => return self,
            .v6 => |bytes| bytes,
        };
        const well_known = std.mem.eql(u8, bytes[0..8], &.{ 0, 0x64, 0xff, 0x9b, 0, 0, 0, 0 });
        const local_use = std.mem.eql(u8, bytes[0..6], &.{ 0, 0x64, 0xff, 0x9b, 0, 1 });
        if (!(well_known or local_use) or !std.mem.allEqual(u8, bytes[8..12], 0)) return self;
        return .{ .v4 = bytes[12..16].* };
    }

    pub fn scope(self: IpAddress) AddressScope {
        return switch (self) {
            .v4 => |address| blk: {
                if (std.mem.allEqual(u8, &address, 0))
                    break :blk .unspecified;
                if (address[0] == 127) break :blk .loopback;
                if (address[0] >= 224) break :blk .multicast;
                if (address[0] == 169 and address[1] == 254)
                    break :blk .link_local;
                if (address[0] == 10 or
                    (address[0] == 172 and address[1] >= 16 and
                        address[1] <= 31) or
                    (address[0] == 192 and address[1] == 168))
                    break :blk .private;
                break :blk .global;
            },
            .v6 => |address| blk: {
                if (std.mem.allEqual(u8, &address, 0))
                    break :blk .unspecified;
                if (std.mem.allEqual(u8, address[0..15], 0) and
                    address[15] == 1)
                    break :blk .loopback;
                if (address[0] == 0xff) break :blk .multicast;
                if (address[0] == 0xfe and (address[1] & 0xc0) == 0x80)
                    break :blk .link_local;
                if ((address[0] & 0xfe) == 0xfc) break :blk .ula;
                break :blk .global;
            },
        };
    }

    pub fn canReach(requester: IpAddress, candidate: IpAddress) bool {
        return canReachScoped(
            requester,
            requester.scope(),
            candidate,
            candidate.scope(),
        );
    }

    pub fn canReachScoped(
        requester: IpAddress,
        requester_scope: AddressScope,
        candidate: IpAddress,
        candidate_scope: AddressScope,
    ) bool {
        if (!candidate_scope.publishable()) return false;
        return switch (candidate_scope) {
            .global => true,
            .ula => switch (requester) {
                .v6 => |source| switch (candidate) {
                    .v6 => |target| requester_scope == .ula and
                        std.mem.eql(u8, source[0..6], target[0..6]),
                    .v4 => false,
                },
                .v4 => false,
            },
            .private => switch (requester) {
                .v4 => |source| switch (candidate) {
                    .v4 => |target| samePrivateRealm(source, target),
                    .v6 => false,
                },
                .v6 => false,
            },
            else => false,
        };
    }
};

fn samePrivateRealm(a: [4]u8, b: [4]u8) bool {
    if (a[0] == 10 and b[0] == 10) return true;
    if (a[0] == 172 and b[0] == 172)
        return (a[1] & 0xf0) == 0x10 and (b[1] & 0xf0) == 0x10;
    return a[0] == 192 and a[1] == 168 and
        b[0] == 192 and b[1] == 168;
}

pub const Endpoint = struct {
    address: IpAddress,
    port: u16,

    pub fn compactV4(self: Endpoint) ?CompactV4 {
        const ip = switch (self.address) {
            .v4 => |v| v,
            .v6 => return null,
        };
        var result: CompactV4 = undefined;
        @memcpy(result[0..4], &ip);
        std.mem.writeInt(u16, result[4..6], self.port, .big);
        return result;
    }

    pub fn compactV6(self: Endpoint) ?CompactV6 {
        const ip = switch (self.address) {
            .v4 => return null,
            .v6 => |v| v,
        };
        var result: CompactV6 = undefined;
        @memcpy(result[0..16], &ip);
        std.mem.writeInt(u16, result[16..18], self.port, .big);
        return result;
    }
};

pub const Event = enum(u8) {
    none,
    completed,
    started,
    stopped,

    /// Not returned any more; kept for embedding programs that handle it.
    pub const Error = error{InvalidEvent};

    // BEP 21 partial seeds send `paused` (UDP: 4) with every announce. They
    // are present and incomplete, so this is a regular announce, and so is
    // any event a later client adds: the rest of the request is still valid.

    pub fn fromUdp(value: u32) Error!Event {
        return switch (value) {
            1 => .completed,
            2 => .started,
            3 => .stopped,
            else => .none,
        };
    }

    pub fn fromHttp(value: []const u8) Error!Event {
        if (std.mem.eql(u8, value, "completed")) return .completed;
        if (std.mem.eql(u8, value, "started")) return .started;
        if (std.mem.eql(u8, value, "stopped")) return .stopped;
        return .none;
    }
};

pub const Access = enum(u8) {
    public,
    private,
    denied,
};

pub const Principal = struct {
    id: u64,
    groups: u64,
};

pub const PrincipalLimits = struct {
    pub const unlimited: u32 = std.math.maxInt(u32);

    max_sessions: u32 = unlimited,
    max_leech_torrents: u32 = unlimited,
    max_seed_torrents: u32 = unlimited,
    max_sessions_per_torrent: u32 = unlimited,
    max_source_prefixes: u32 = unlimited,
    requests_per_second: u32 = 0,
    request_burst: u32 = 0,
    minimum_announce_interval_seconds: u32 = 0,
};

pub const RequestClass = union(enum) {
    public,
    private: Principal,
};

pub const ResponseMode = enum {
    same_family,
    mixed,
};

pub const AnnounceRequest = struct {
    info_hash: InfoHash,
    peer_id: PeerId = @splat(0),
    source: IpAddress,
    port: u16,
    event: Event = .none,
    left: u64,
    downloaded: u64 = 0,
    uploaded: u64 = 0,
    key: u32 = 0,
    key_present: bool = false,
    numwant: u16 = 50,
    request_class: RequestClass = .public,
    principal_limits: PrincipalLimits = .{},
    quarantine_new_endpoints: bool = false,
    response_mode: ResponseMode = .mixed,
    visible: bool = true,
    now_seconds: u64,
};

pub const AnnounceResult = struct {
    complete: u32 = 0,
    incomplete: u32 = 0,
    downloaded: u64 = 0,
    interval_seconds: u32 = 1800,
    peers_v4: [max_numwant]CompactV4 = undefined,
    peers_v6: [max_numwant]CompactV6 = undefined,
    peers_v4_len: u16 = 0,
    peers_v6_len: u16 = 0,

    pub fn reset(self: *AnnounceResult) void {
        self.complete = 0;
        self.incomplete = 0;
        self.downloaded = 0;
        self.peers_v4_len = 0;
        self.peers_v6_len = 0;
    }

    pub fn totalPeers(self: *const AnnounceResult) usize {
        return @as(usize, self.peers_v4_len) + @as(usize, self.peers_v6_len);
    }
};

pub const ScrapeStats = struct {
    complete: u32,
    incomplete: u32,
    downloaded: u64,
};

test "compact endpoints use network byte order" {
    const v4 = Endpoint{ .address = .{ .v4 = .{ 1, 2, 3, 4 } }, .port = 0x1234 };
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4, 0x12, 0x34 }, &(v4.compactV4().?));

    const v6 = Endpoint{ .address = .{ .v6 = @splat(0) }, .port = 6969 };
    const compact = v6.compactV6().?;
    try std.testing.expectEqual(@as(u16, 6969), std.mem.readInt(u16, compact[16..18], .big));
}

test "mapped and native addresses are distinct core values" {
    const mapped_bytes = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1 };
    const native = IpAddress{ .v6 = mapped_bytes };
    const canonical = IpAddress{ .v4 = .{ 127, 0, 0, 1 } };
    try std.testing.expect(!native.eql(canonical));
}

test "address scopes enforce ULA realms and reject nonpublishable sources" {
    const ula_a = IpAddress{ .v6 = .{
        0xfd, 1, 2, 3, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    } };
    const ula_same = IpAddress{ .v6 = .{
        0xfd, 1, 2, 3, 4, 5, 9, 0, 0, 0, 0, 0, 0, 0, 0, 2,
    } };
    const ula_other = IpAddress{ .v6 = .{
        0xfd, 1, 2, 3, 4, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3,
    } };
    try std.testing.expectEqual(AddressScope.ula, ula_a.scope());
    try std.testing.expect(IpAddress.canReach(ula_a, ula_same));
    try std.testing.expect(!IpAddress.canReach(ula_a, ula_other));
    try std.testing.expect(
        !IpAddress.canReach(ula_a, .{ .v6 = @splat(0) }),
    );
    try std.testing.expectEqual(
        AddressScope.link_local,
        (IpAddress{ .v6 = .{
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        } }).scope(),
    );
}
