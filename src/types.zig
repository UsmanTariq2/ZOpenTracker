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
};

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

    pub fn fromUdp(value: u32) !Event {
        return switch (value) {
            0 => .none,
            1 => .completed,
            2 => .started,
            3 => .stopped,
            else => error.InvalidEvent,
        };
    }

    pub fn fromHttp(value: []const u8) !Event {
        if (value.len == 0) return .none;
        if (std.mem.eql(u8, value, "completed")) return .completed;
        if (std.mem.eql(u8, value, "started")) return .started;
        if (std.mem.eql(u8, value, "stopped")) return .stopped;
        return error.InvalidEvent;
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
    numwant: u16 = 50,
    request_class: RequestClass = .public,
    response_mode: ResponseMode = .mixed,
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
