const std = @import("std");
const types = @import("../types.zig");

pub const protocol_id: u64 = 0x41727101980;
pub const max_url_data = 512;
pub const max_scrape_hashes = 72;
pub const max_response_datagram = 1472;
pub const max_ipv4_announce_peers: u16 = 200;
pub const max_ipv6_announce_peers: u16 = 66;

pub const ParseError = error{
    Truncated,
    InvalidProtocolId,
    InvalidAction,
    InvalidEvent,
    InvalidScrape,
    OptionTooLarge,
};

pub const Header = struct {
    connection_id: u64,
    action: u32,
    transaction_id: u32,
};

pub const Connect = struct {
    transaction_id: u32,
};

pub const Announce = struct {
    header: Header,
    info_hash: types.InfoHash,
    peer_id: types.PeerId,
    downloaded: u64,
    left: u64,
    uploaded: u64,
    event: types.Event,
    key: u32,
    numwant: i32,
    port: u16,
    /// BEP 41 URLData: a view into the datagram for one option, or into the
    /// caller's scratch when several options must be joined.
    url_data: []const u8 = "",
};

pub const Scrape = struct {
    header: Header,
    /// A view into the datagram.
    hashes: []const types.InfoHash,
};

/// Room for BEP 41 URLData split over several options.
pub const Scratch = [max_url_data]u8;

pub const Request = union(enum) {
    connect: Connect,
    announce: Announce,
    scrape: Scrape,
};

pub fn boundedNumwant(
    family: types.AddressFamily,
    requested: i32,
    configured_max: u16,
) u16 {
    const transport_max = switch (family) {
        .v4 => max_ipv4_announce_peers,
        .v6 => max_ipv6_announce_peers,
    };
    const client_requested: u16 = if (requested < 0)
        50
    else
        @intCast(@min(@as(i32, transport_max), requested));
    return @min(client_requested, configured_max);
}

/// Parses without copying: the request borrows `packet` (and `scratch` for
/// split URLData) and is valid while both are.
pub fn parse(packet: []const u8, scratch: *Scratch) ParseError!Request {
    if (packet.len < 16) return error.Truncated;
    const header: Header = .{
        .connection_id = std.mem.readInt(u64, packet[0..8], .big),
        .action = std.mem.readInt(u32, packet[8..12], .big),
        .transaction_id = std.mem.readInt(u32, packet[12..16], .big),
    };
    return switch (header.action) {
        0 => blk: {
            if (header.connection_id != protocol_id) return error.InvalidProtocolId;
            if (packet.len != 16) return error.InvalidAction;
            break :blk .{ .connect = .{ .transaction_id = header.transaction_id } };
        },
        1 => .{ .announce = try parseAnnounce(packet, header, scratch) },
        2 => .{ .scrape = try parseScrape(packet, header) },
        else => error.InvalidAction,
    };
}

fn parseAnnounce(packet: []const u8, header: Header, scratch: *Scratch) ParseError!Announce {
    if (packet.len < 98) return error.Truncated;
    var result: Announce = .{
        .header = header,
        .info_hash = packet[16..36].*,
        .peer_id = packet[36..56].*,
        .downloaded = std.mem.readInt(u64, packet[56..64], .big),
        // As over HTTP: -1 and other huge values mean an unknown size.
        .left = @min(std.mem.readInt(u64, packet[64..72], .big), std.math.maxInt(i64)),
        .uploaded = std.mem.readInt(u64, packet[72..80], .big),
        .event = types.Event.fromUdp(std.mem.readInt(u32, packet[80..84], .big)) catch
            return error.InvalidEvent,
        .key = std.mem.readInt(u32, packet[88..92], .big),
        .numwant = @bitCast(std.mem.readInt(u32, packet[92..96], .big)),
        .port = std.mem.readInt(u16, packet[96..98], .big),
    };
    try parseOptions(packet[98..], &result, scratch);
    return result;
}

fn parseOptions(options: []const u8, announce_request: *Announce, scratch: *Scratch) ParseError!void {
    var cursor: usize = 0;
    while (cursor < options.len) {
        const option_type = options[cursor];
        cursor += 1;
        switch (option_type) {
            0 => return,
            1 => continue,
            else => {
                if (cursor >= options.len) return error.Truncated;
                const len = options[cursor];
                cursor += 1;
                if (len > options.len - cursor) return error.Truncated;
                if (option_type == 2) {
                    const old = announce_request.url_data;
                    const piece = options[cursor..][0..len];
                    if (old.len + len > max_url_data) return error.OptionTooLarge;
                    if (old.len == 0) {
                        announce_request.url_data = piece;
                    } else {
                        // A second option: join in scratch (old may already
                        // be there; copyForwards handles that in place).
                        std.mem.copyForwards(u8, scratch[0..old.len], old);
                        @memcpy(scratch[old.len..][0..len], piece);
                        announce_request.url_data = scratch[0 .. old.len + len];
                    }
                }
                cursor += len;
            },
        }
    }
}

fn parseScrape(packet: []const u8, header: Header) ParseError!Scrape {
    if (packet.len < 36 or (packet.len - 16) % 20 != 0) return error.InvalidScrape;
    const count = (packet.len - 16) / 20;
    if (count > max_scrape_hashes) return error.InvalidScrape;
    return .{
        .header = header,
        .hashes = std.mem.bytesAsSlice(types.InfoHash, packet[16..][0 .. count * 20]),
    };
}

pub fn encodeConnect(out: []u8, transaction_id: u32, connection_id: u64) ![]const u8 {
    if (out.len < 16) return error.NoSpaceLeft;
    std.mem.writeInt(u32, out[0..4], 0, .big);
    std.mem.writeInt(u32, out[4..8], transaction_id, .big);
    std.mem.writeInt(u64, out[8..16], connection_id, .big);
    return out[0..16];
}

pub fn encodeError(out: []u8, transaction_id: u32, message: []const u8) ![]const u8 {
    if (out.len < 8 + message.len) return error.NoSpaceLeft;
    std.mem.writeInt(u32, out[0..4], 3, .big);
    std.mem.writeInt(u32, out[4..8], transaction_id, .big);
    @memcpy(out[8..][0..message.len], message);
    return out[0 .. 8 + message.len];
}

pub fn encodeAnnounce(
    out: []u8,
    transaction_id: u32,
    result: *const types.AnnounceResult,
    family: types.AddressFamily,
) ![]const u8 {
    if (out.len < 20) return error.NoSpaceLeft;
    std.mem.writeInt(u32, out[0..4], 1, .big);
    std.mem.writeInt(u32, out[4..8], transaction_id, .big);
    std.mem.writeInt(u32, out[8..12], result.interval_seconds, .big);
    std.mem.writeInt(u32, out[12..16], result.incomplete, .big);
    std.mem.writeInt(u32, out[16..20], result.complete, .big);
    const peers = switch (family) {
        .v4 => std.mem.sliceAsBytes(result.peers_v4[0..result.peers_v4_len]),
        .v6 => std.mem.sliceAsBytes(result.peers_v6[0..result.peers_v6_len]),
    };
    if (peers.len > out.len - 20) return error.NoSpaceLeft;
    @memcpy(out[20..][0..peers.len], peers);
    return out[0 .. 20 + peers.len];
}

pub fn encodeScrape(
    out: []u8,
    transaction_id: u32,
    stats: []const types.ScrapeStats,
) ![]const u8 {
    if (stats.len > max_scrape_hashes) return error.TooManyHashes;
    const body_len = try std.math.mul(usize, stats.len, 12);
    const total_len = try std.math.add(usize, 8, body_len);
    if (out.len < total_len) return error.NoSpaceLeft;
    std.mem.writeInt(u32, out[0..4], 2, .big);
    std.mem.writeInt(u32, out[4..8], transaction_id, .big);
    var cursor: usize = 8;
    for (stats) |value| {
        std.mem.writeInt(u32, out[cursor..][0..4], value.complete, .big);
        std.mem.writeInt(
            u32,
            out[cursor + 4 ..][0..4],
            @intCast(@min(value.downloaded, std.math.maxInt(u32))),
            .big,
        );
        std.mem.writeInt(u32, out[cursor + 8 ..][0..4], value.incomplete, .big);
        cursor += 12;
    }
    return out[0..total_len];
}

var test_scratch: Scratch = undefined;

test "parse connect and BEP 41 URLData announce" {
    var connect: [16]u8 = undefined;
    std.mem.writeInt(u64, connect[0..8], protocol_id, .big);
    std.mem.writeInt(u32, connect[8..12], 0, .big);
    std.mem.writeInt(u32, connect[12..16], 42, .big);
    const connect_request = try parse(&connect, &test_scratch);
    try std.testing.expectEqual(@as(u32, 42), connect_request.connect.transaction_id);

    var announce_packet: [128]u8 = @splat(0);
    std.mem.writeInt(u64, announce_packet[0..8], 123, .big);
    std.mem.writeInt(u32, announce_packet[8..12], 1, .big);
    std.mem.writeInt(u32, announce_packet[12..16], 9, .big);
    std.mem.writeInt(u32, announce_packet[80..84], 2, .big);
    std.mem.writeInt(u16, announce_packet[96..98], 6969, .big);
    announce_packet[98] = 2;
    announce_packet[99] = 4;
    @memcpy(announce_packet[100..104], "/abc");
    announce_packet[104] = 2;
    announce_packet[105] = 4;
    @memcpy(announce_packet[106..110], "/def");
    announce_packet[110] = 0;
    const request = try parse(announce_packet[0..111], &test_scratch);
    try std.testing.expectEqualStrings("/abc/def", request.announce.url_data);
}

test "single BEP 41 option is a view into the datagram" {
    var packet: [128]u8 = @splat(0);
    std.mem.writeInt(u32, packet[8..12], 1, .big);
    packet[98] = 2;
    packet[99] = 9;
    @memcpy(packet[100..109], "/announce");
    var scratch: Scratch = undefined;
    const parsed = try parse(packet[0..109], &scratch);
    try std.testing.expectEqual(@as([*]const u8, packet[100..].ptr), parsed.announce.url_data.ptr);
    try std.testing.expect(@sizeOf(Request) <= 160);
}

test "every truncated UDP announce is rejected" {
    var packet: [98]u8 = @splat(0);
    std.mem.writeInt(u32, packet[8..12], 1, .big);
    for (0..98) |len| {
        try std.testing.expectError(error.Truncated, parse(packet[0..len], &test_scratch));
    }
}

test "BEP 41 handles NOP unknown end and malformed options" {
    var packet: [128]u8 = @splat(0);
    std.mem.writeInt(u32, packet[8..12], 1, .big);
    packet[98] = 1;
    packet[99] = 9;
    packet[100] = 2;
    packet[101] = 0xaa;
    packet[102] = 0xbb;
    packet[103] = 2;
    packet[104] = 3;
    @memcpy(packet[105..108], "abc");
    packet[108] = 0;
    packet[109] = 2; // ignored after EndOfOptions
    const parsed = try parse(packet[0..110], &test_scratch);
    try std.testing.expectEqualStrings(
        "abc",
        parsed.announce.url_data,
    );

    packet[98] = 2;
    try std.testing.expectError(error.Truncated, parse(packet[0..99], &test_scratch));
    packet[99] = 4;
    try std.testing.expectError(error.Truncated, parse(packet[0..102], &test_scratch));
}

test "BEP 41 cumulative URLData and scrape count are bounded" {
    var packet: [620]u8 = @splat(0);
    std.mem.writeInt(u32, packet[8..12], 1, .big);
    var cursor: usize = 98;
    for ([_]usize{ 255, 255, 3 }) |length| {
        packet[cursor] = 2;
        packet[cursor + 1] = @intCast(length);
        cursor += 2 + length;
    }
    try std.testing.expectError(error.OptionTooLarge, parse(packet[0..cursor], &test_scratch));

    var scrape: [16 + (max_scrape_hashes + 1) * 20]u8 = @splat(0);
    std.mem.writeInt(u32, scrape[8..12], 2, .big);
    try std.testing.expect((try parse(
        scrape[0 .. 16 + max_scrape_hashes * 20],
        &test_scratch,
    )).scrape.hashes.len == max_scrape_hashes);
    try std.testing.expectError(error.InvalidScrape, parse(&scrape, &test_scratch));
}

test "UDP scrape response is golden big endian and bounded" {
    var output: [32]u8 = undefined;
    const encoded = try encodeScrape(&output, 0x01020304, &.{
        .{ .complete = 1, .downloaded = 2, .incomplete = 3 },
        .{
            .complete = 0x11223344,
            .downloaded = std.math.maxInt(u64),
            .incomplete = 0xaabbccdd,
        },
    });
    try std.testing.expectEqualSlices(u8, &.{
        0,    0,    0,    2,    1,    2,    3,    4,
        0,    0,    0,    1,    0,    0,    0,    2,
        0,    0,    0,    3,    0x11, 0x22, 0x33, 0x44,
        0xff, 0xff, 0xff, 0xff, 0xaa, 0xbb, 0xcc, 0xdd,
    }, encoded);
    try std.testing.expectError(
        error.NoSpaceLeft,
        encodeScrape(output[0 .. output.len - 1], 1, &.{
            .{ .complete = 1, .downloaded = 2, .incomplete = 3 },
            .{ .complete = 4, .downloaded = 5, .incomplete = 6 },
        }),
    );
    var too_many: [max_scrape_hashes + 1]types.ScrapeStats = @splat(.{
        .complete = 0,
        .downloaded = 0,
        .incomplete = 0,
    });
    try std.testing.expectError(
        error.TooManyHashes,
        encodeScrape(&output, 1, &too_many),
    );
}

test "announce response peer counts remain within fixed datagram budgets" {
    try std.testing.expectEqual(
        @as(u16, 50),
        boundedNumwant(.v4, -1, 200),
    );
    try std.testing.expectEqual(
        max_ipv4_announce_peers,
        boundedNumwant(.v4, std.math.maxInt(i32), 200),
    );
    try std.testing.expectEqual(
        max_ipv6_announce_peers,
        boundedNumwant(.v6, std.math.maxInt(i32), 200),
    );
    try std.testing.expectEqual(
        @as(u16, 10),
        boundedNumwant(.v6, 100, 10),
    );

    var output: [max_response_datagram]u8 = undefined;
    var result: types.AnnounceResult = .{
        .peers_v4 = @splat(@splat(0)),
        .peers_v6 = @splat(@splat(0)),
        .peers_v4_len = max_ipv4_announce_peers,
        .peers_v6_len = max_ipv6_announce_peers,
    };
    const v4 = try encodeAnnounce(&output, 1, &result, .v4);
    const v6 = try encodeAnnounce(&output, 1, &result, .v6);
    try std.testing.expectEqual(
        @as(usize, 20 + max_ipv4_announce_peers * 6),
        v4.len,
    );
    try std.testing.expectEqual(
        @as(usize, 20 + max_ipv6_announce_peers * 18),
        v6.len,
    );
    try std.testing.expect(v4.len <= max_response_datagram);
    try std.testing.expect(v6.len <= 1232);
}

test "connect and scrape packet length matrix is exact" {
    var connect: [17]u8 = @splat(0);
    std.mem.writeInt(u64, connect[0..8], protocol_id, .big);
    try std.testing.expectError(error.Truncated, parse(connect[0..15], &test_scratch));
    try std.testing.expect((try parse(connect[0..16], &test_scratch)) == .connect);
    try std.testing.expectError(error.InvalidAction, parse(&connect, &test_scratch));

    var scrape: [56]u8 = @splat(0);
    std.mem.writeInt(u32, scrape[8..12], 2, .big);
    for (0..36) |len| {
        const expected = if (len < 16) error.Truncated else error.InvalidScrape;
        try std.testing.expectError(expected, parse(scrape[0..len], &test_scratch));
    }
    try std.testing.expectEqual(
        @as(usize, 1),
        (try parse(scrape[0..36], &test_scratch)).scrape.hashes.len,
    );
    for (37..56) |len|
        try std.testing.expectError(error.InvalidScrape, parse(scrape[0..len], &test_scratch));
    try std.testing.expectEqual(
        @as(usize, 2),
        (try parse(&scrape, &test_scratch)).scrape.hashes.len,
    );
}

test "fuzz bounded UDP parser" {
    try std.testing.fuzz({}, fuzzOnePacket, .{});
}

fn fuzzOnePacket(_: void, smith: *std.testing.Smith) !void {
    var packet: [2048]u8 = undefined;
    const len: usize = smith.valueRangeAtMost(u16, 0, packet.len);
    smith.bytes(packet[0..len]);
    _ = parse(packet[0..len], &test_scratch) catch return;
}

test "UDP event 4, a BEP 21 partial seed, is a regular announce" {
    // As libtorrent RC_2_0 sends it: the event number, then BEP 41 URLData
    // without an end-of-options marker.
    var packet: [98 + 2 + 9]u8 = @splat(0);
    std.mem.writeInt(u32, packet[8..12], 1, .big);
    std.mem.writeInt(u64, packet[64..72], 300, .big);
    std.mem.writeInt(u16, packet[96..98], 6881, .big);
    packet[98..].* = "\x02\x09/announce".*;
    for ([_]types.Event{ .none, .completed, .started, .stopped, .none, .none }, 0..) |expected, event| {
        std.mem.writeInt(u32, packet[80..84], @intCast(event), .big);
        var scratch: Scratch = undefined;
        const announce = (try parse(&packet, &scratch)).announce;
        try std.testing.expectEqual(expected, announce.event);
        try std.testing.expectEqual(@as(u64, 300), announce.left);
        try std.testing.expectEqualStrings("/announce", announce.url_data);
    }
}
