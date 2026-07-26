const std = @import("std");
const types = @import("../types.zig");

pub const Buffer = struct {
    bytes: []u8,
    len: usize = 0,

    pub fn init(bytes: []u8) Buffer {
        return .{ .bytes = bytes };
    }

    pub fn append(self: *Buffer, data: []const u8) !void {
        if (data.len > self.bytes.len - self.len) return error.NoSpaceLeft;
        @memcpy(self.bytes[self.len..][0..data.len], data);
        self.len += data.len;
    }

    pub fn integer(self: *Buffer, value: anytype) !void {
        try self.append("i");
        const rendered = try std.fmt.bufPrint(self.bytes[self.len..], "{d}", .{value});
        self.len += rendered.len;
        try self.append("e");
    }

    pub fn string(self: *Buffer, data: []const u8) !void {
        const rendered = try std.fmt.bufPrint(self.bytes[self.len..], "{d}:", .{data.len});
        self.len += rendered.len;
        try self.append(data);
    }

    pub fn slice(self: *const Buffer) []const u8 {
        return self.bytes[0..self.len];
    }
};

pub fn announce(out: []u8, result: *const types.AnnounceResult) ![]const u8 {
    var buffer = Buffer.init(out);
    try buffer.append("d8:complete");
    try buffer.integer(result.complete);
    try buffer.append("10:downloaded");
    try buffer.integer(result.downloaded);
    try buffer.append("10:incomplete");
    try buffer.integer(result.incomplete);
    try buffer.append("8:interval");
    try buffer.integer(result.interval_seconds);

    try buffer.append("5:peers");
    const peers4 = std.mem.sliceAsBytes(result.peers_v4[0..result.peers_v4_len]);
    try buffer.string(peers4);
    try buffer.append("6:peers6");
    const peers6 = std.mem.sliceAsBytes(result.peers_v6[0..result.peers_v6_len]);
    try buffer.string(peers6);
    try buffer.append("e");
    return buffer.slice();
}

pub fn failure(out: []u8, reason: []const u8) ![]const u8 {
    var buffer = Buffer.init(out);
    try buffer.append("d14:failure reason");
    try buffer.string(reason);
    try buffer.append("e");
    return buffer.slice();
}

pub fn scrape(
    out: []u8,
    hashes: []const types.InfoHash,
    stats: []const ?types.ScrapeStats,
) ![]const u8 {
    if (hashes.len != stats.len) return error.InvalidInput;
    var buffer = Buffer.init(out);
    try buffer.append("d5:filesd");
    for (hashes, stats) |hash, maybe_stats| {
        const value = maybe_stats orelse continue;
        try buffer.string(&hash);
        try buffer.append("d8:complete");
        try buffer.integer(value.complete);
        try buffer.append("10:downloaded");
        try buffer.integer(value.downloaded);
        try buffer.append("10:incomplete");
        try buffer.integer(value.incomplete);
        try buffer.append("e");
    }
    try buffer.append("ee");
    return buffer.slice();
}

pub fn scrapeEntry(
    out: []u8,
    hash: types.InfoHash,
    stats: types.ScrapeStats,
) ![]const u8 {
    var buffer = Buffer.init(out);
    try buffer.string(&hash);
    try buffer.append("d8:complete");
    try buffer.integer(stats.complete);
    try buffer.append("10:downloaded");
    try buffer.integer(stats.downloaded);
    try buffer.append("10:incomplete");
    try buffer.integer(stats.incomplete);
    try buffer.append("e");
    return buffer.slice();
}

test "announce response is compact bencode" {
    var result: types.AnnounceResult = .{
        .complete = 1,
        .incomplete = 2,
        .downloaded = 3,
        .interval_seconds = 1800,
        .peers_v4_len = 1,
    };
    result.peers_v4[0] = .{ 1, 2, 3, 4, 0x1b, 0x39 };
    var output: [256]u8 = undefined;
    const encoded = try announce(&output, &result);
    try std.testing.expect(std.mem.startsWith(u8, encoded, "d8:completei1e"));
    try std.testing.expect(std.mem.indexOf(u8, encoded, "5:peers6:") != null);
}

test "scrape hides absent entries" {
    const hashes = [_]types.InfoHash{ @splat(1), @splat(2) };
    const stats = [_]?types.ScrapeStats{
        .{ .complete = 1, .incomplete = 2, .downloaded = 3 },
        null,
    };
    var output: [256]u8 = undefined;
    const encoded = try scrape(&output, &hashes, &stats);
    try std.testing.expect(std.mem.indexOf(u8, encoded, &hashes[0]) != null);
    try std.testing.expect(std.mem.indexOf(u8, encoded, &hashes[1]) == null);
}

test "full scrape entry is independently bounded" {
    var output: [128]u8 = undefined;
    const hash: types.InfoHash = @splat(0x55);
    const encoded = try scrapeEntry(&output, hash, .{
        .complete = 1,
        .incomplete = 2,
        .downloaded = 3,
    });
    try std.testing.expect(std.mem.startsWith(u8, encoded, "20:"));
    try std.testing.expect(std.mem.indexOf(u8, encoded, &hash) != null);
    try std.testing.expect(std.mem.endsWith(u8, encoded, "10:incompletei2ee"));
}
