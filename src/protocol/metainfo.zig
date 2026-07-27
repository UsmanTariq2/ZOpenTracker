const std = @import("std");

pub const max_file_bytes: usize = 16 * 1024 * 1024;
const max_depth: usize = 64;

pub const Version = enum {
    v1,
    v2,
    hybrid,
};

pub const Derived = struct {
    info_hash: [20]u8,
    size_bytes: u64,
    version: Version,
};

const Parser = struct {
    bytes: []const u8,
    index: usize = 0,

    fn parseString(self: *Parser) ![]const u8 {
        const start = self.index;
        while (self.index < self.bytes.len and
            self.bytes[self.index] >= '0' and self.bytes[self.index] <= '9')
        {
            self.index += 1;
        }
        if (self.index == start or self.index >= self.bytes.len or
            self.bytes[self.index] != ':')
            return error.InvalidMetainfo;
        const digits = self.bytes[start..self.index];
        if (digits.len > 1 and digits[0] == '0') return error.InvalidMetainfo;
        const length = std.fmt.parseInt(usize, digits, 10) catch
            return error.InvalidMetainfo;
        self.index += 1;
        const end = std.math.add(usize, self.index, length) catch
            return error.InvalidMetainfo;
        if (end > self.bytes.len) return error.InvalidMetainfo;
        const value = self.bytes[self.index..end];
        self.index = end;
        return value;
    }

    fn parseInteger(self: *Parser) !i64 {
        if (self.index >= self.bytes.len or self.bytes[self.index] != 'i')
            return error.InvalidMetainfo;
        self.index += 1;
        const start = self.index;
        while (self.index < self.bytes.len and self.bytes[self.index] != 'e')
            self.index += 1;
        if (self.index >= self.bytes.len or self.index == start)
            return error.InvalidMetainfo;
        const digits = self.bytes[start..self.index];
        if ((digits.len > 1 and digits[0] == '0') or
            (digits[0] == '-' and
                (digits.len == 1 or digits[1] == '0')))
            return error.InvalidMetainfo;
        const value = std.fmt.parseInt(i64, digits, 10) catch
            return error.InvalidMetainfo;
        self.index += 1;
        return value;
    }

    fn parseValue(self: *Parser, depth: usize) !void {
        if (depth > max_depth or self.index >= self.bytes.len)
            return error.InvalidMetainfo;
        switch (self.bytes[self.index]) {
            'i' => _ = try self.parseInteger(),
            'l' => {
                self.index += 1;
                while (self.index < self.bytes.len and
                    self.bytes[self.index] != 'e')
                    try self.parseValue(depth + 1);
                if (self.index >= self.bytes.len) return error.InvalidMetainfo;
                self.index += 1;
            },
            'd' => {
                self.index += 1;
                var previous: ?[]const u8 = null;
                while (self.index < self.bytes.len and
                    self.bytes[self.index] != 'e')
                {
                    const key = try self.parseString();
                    if (previous) |old| {
                        if (std.mem.order(u8, old, key) != .lt)
                            return error.InvalidMetainfo;
                    }
                    previous = key;
                    try self.parseValue(depth + 1);
                }
                if (self.index >= self.bytes.len) return error.InvalidMetainfo;
                self.index += 1;
            },
            '0'...'9' => _ = try self.parseString(),
            else => return error.InvalidMetainfo,
        }
    }
};

pub fn derive(bytes: []const u8) !Derived {
    if (bytes.len == 0 or bytes.len > max_file_bytes)
        return error.InvalidMetainfo;

    var parser = Parser{ .bytes = bytes };
    if (parser.index >= bytes.len or bytes[parser.index] != 'd')
        return error.InvalidMetainfo;
    parser.index += 1;
    var previous: ?[]const u8 = null;
    var info_bytes: ?[]const u8 = null;
    while (parser.index < bytes.len and bytes[parser.index] != 'e') {
        const key = try parser.parseString();
        if (previous) |old| {
            if (std.mem.order(u8, old, key) != .lt)
                return error.InvalidMetainfo;
        }
        previous = key;
        const value_start = parser.index;
        try parser.parseValue(1);
        if (std.mem.eql(u8, key, "info")) {
            if (info_bytes != null) return error.InvalidMetainfo;
            info_bytes = bytes[value_start..parser.index];
        }
    }
    if (parser.index >= bytes.len) return error.InvalidMetainfo;
    parser.index += 1;
    if (parser.index != bytes.len) return error.InvalidMetainfo;

    const raw_info = info_bytes orelse return error.MissingInfoDictionary;
    const details = try inspectInfo(raw_info);
    var result: Derived = .{
        .info_hash = undefined,
        .size_bytes = details.size_bytes,
        .version = details.version,
    };
    if (details.version == .v1) {
        std.crypto.hash.Sha1.hash(raw_info, &result.info_hash, .{});
    } else {
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(raw_info, &digest, .{});
        result.info_hash = digest[0..20].*;
    }
    return result;
}

/// Return a canonical metainfo file whose top-level tracker URLs have been
/// replaced. The `info` dictionary is copied byte-for-byte, so the tracker
/// hash remains unchanged. This deliberately accepts the passkey-bearing URL
/// only from the caller; metainfo handling never stores credentials.
pub fn personalize(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    announce_url: []const u8,
) ![]u8 {
    const Entry = struct {
        key: []const u8,
        value: []const u8,
    };
    const Replacement = struct {
        key: []const u8,
        value: []const u8,
    };
    const replacements = [_]Replacement{
        .{ .key = "announce", .value = announce_url },
        .{ .key = "announce-list", .value = announce_url },
    };
    var entries: [128]Entry = undefined;
    var entries_len: usize = 0;
    var parser = Parser{ .bytes = bytes };
    if (bytes.len == 0 or bytes.len > max_file_bytes or
        parser.index >= bytes.len or parser.bytes[parser.index] != 'd')
        return error.InvalidMetainfo;
    parser.index += 1;
    var previous: ?[]const u8 = null;
    var has_info = false;
    while (parser.index < parser.bytes.len and parser.bytes[parser.index] != 'e') {
        const key = try parser.parseString();
        if (previous) |old| {
            if (std.mem.order(u8, old, key) != .lt)
                return error.InvalidMetainfo;
        }
        previous = key;
        const value_start = parser.index;
        try parser.parseValue(1);
        if (std.mem.eql(u8, key, "info")) has_info = true;
        if (entries_len == entries.len) return error.InvalidMetainfo;
        entries[entries_len] = .{
            .key = key,
            .value = bytes[value_start..parser.index],
        };
        entries_len += 1;
    }
    if (parser.index >= parser.bytes.len or !has_info) return error.InvalidMetainfo;
    parser.index += 1;
    if (parser.index != parser.bytes.len) return error.InvalidMetainfo;

    var output: std.Io.Writer.Allocating = .init(allocator);
    errdefer output.deinit();
    try output.writer.writeByte('d');
    var replacement_index: usize = 0;
    for (entries[0..entries_len]) |entry| {
        while (replacement_index < replacements.len and
            std.mem.order(u8, replacements[replacement_index].key, entry.key) == .lt)
        {
            try writeString(
                &output.writer,
                replacements[replacement_index].key,
            );
            try writeString(
                &output.writer,
                replacements[replacement_index].value,
            );
            replacement_index += 1;
        }
        if (replacement_index < replacements.len and
            std.mem.eql(u8, replacements[replacement_index].key, entry.key))
        {
            try writeString(
                &output.writer,
                replacements[replacement_index].key,
            );
            try writeString(
                &output.writer,
                replacements[replacement_index].value,
            );
            replacement_index += 1;
        } else {
            try writeString(&output.writer, entry.key);
            try output.writer.writeAll(entry.value);
        }
    }
    while (replacement_index < replacements.len) : (replacement_index += 1) {
        try writeString(&output.writer, replacements[replacement_index].key);
        try writeString(&output.writer, replacements[replacement_index].value);
    }
    try output.writer.writeByte('e');
    return output.toOwnedSlice();
}

fn writeString(writer: *std.Io.Writer, value: []const u8) !void {
    try writer.print("{d}:", .{value.len});
    try writer.writeAll(value);
}

const InfoDetails = struct {
    size_bytes: u64,
    version: Version,
};

fn inspectInfo(bytes: []const u8) !InfoDetails {
    var parser = Parser{ .bytes = bytes };
    if (parser.index >= bytes.len or bytes[parser.index] != 'd')
        return error.InvalidInfoDictionary;
    parser.index += 1;
    var single_length: ?u64 = null;
    var files_length: ?u64 = null;
    var tree_length: ?u64 = null;
    var meta_version: ?i64 = null;
    var has_pieces = false;
    while (parser.index < bytes.len and bytes[parser.index] != 'e') {
        const key = try parser.parseString();
        if (std.mem.eql(u8, key, "length")) {
            single_length = try parseNonNegative(&parser);
        } else if (std.mem.eql(u8, key, "files")) {
            files_length = try parseV1Files(&parser);
        } else if (std.mem.eql(u8, key, "file tree")) {
            tree_length = try parseFileTree(&parser, 1);
        } else if (std.mem.eql(u8, key, "meta version")) {
            meta_version = try parser.parseInteger();
        } else {
            if (std.mem.eql(u8, key, "pieces")) has_pieces = true;
            try parser.parseValue(1);
        }
    }
    if (parser.index >= bytes.len) return error.InvalidInfoDictionary;
    parser.index += 1;
    if (parser.index != bytes.len) return error.InvalidInfoDictionary;

    if (meta_version) |version| {
        if (version != 2) return error.UnsupportedMetainfoVersion;
        const v2_size = tree_length orelse return error.MissingFileTree;
        const has_v1_layout = single_length != null or files_length != null or
            has_pieces;
        if (has_v1_layout) {
            const v1_size = try chooseV1Size(
                single_length,
                files_length,
                has_pieces,
            );
            if (v1_size != v2_size) return error.HybridSizeMismatch;
            return .{ .size_bytes = v2_size, .version = .hybrid };
        }
        return .{ .size_bytes = v2_size, .version = .v2 };
    }
    return .{
        .size_bytes = try chooseV1Size(
            single_length,
            files_length,
            has_pieces,
        ),
        .version = .v1,
    };
}

fn chooseV1Size(
    single_length: ?u64,
    files_length: ?u64,
    has_pieces: bool,
) !u64 {
    if (!has_pieces or (single_length == null) == (files_length == null))
        return error.InvalidV1Layout;
    return single_length orelse files_length.?;
}

fn parseNonNegative(parser: *Parser) !u64 {
    const value = try parser.parseInteger();
    if (value < 0) return error.InvalidFileLength;
    return @intCast(value);
}

fn parseV1Files(parser: *Parser) !u64 {
    if (parser.index >= parser.bytes.len or parser.bytes[parser.index] != 'l')
        return error.InvalidFileList;
    parser.index += 1;
    var total: u64 = 0;
    var count: usize = 0;
    while (parser.index < parser.bytes.len and
        parser.bytes[parser.index] != 'e')
    {
        if (parser.bytes[parser.index] != 'd') return error.InvalidFileList;
        parser.index += 1;
        var length: ?u64 = null;
        while (parser.index < parser.bytes.len and
            parser.bytes[parser.index] != 'e')
        {
            const key = try parser.parseString();
            if (std.mem.eql(u8, key, "length"))
                length = try parseNonNegative(parser)
            else
                try parser.parseValue(2);
        }
        if (parser.index >= parser.bytes.len) return error.InvalidFileList;
        parser.index += 1;
        total = std.math.add(u64, total, length orelse
            return error.MissingFileLength) catch
            return error.TorrentSizeOverflow;
        count += 1;
    }
    if (parser.index >= parser.bytes.len or count == 0)
        return error.InvalidFileList;
    parser.index += 1;
    return total;
}

fn parseFileTree(parser: *Parser, depth: usize) !u64 {
    if (depth > max_depth or parser.index >= parser.bytes.len or
        parser.bytes[parser.index] != 'd')
        return error.InvalidFileTree;
    parser.index += 1;
    var total: u64 = 0;
    var entries: usize = 0;
    while (parser.index < parser.bytes.len and
        parser.bytes[parser.index] != 'e')
    {
        const name = try parser.parseString();
        if (name.len == 0) return error.InvalidFileTree;
        total = std.math.add(
            u64,
            total,
            try parseFileTreeEntry(parser, depth + 1),
        ) catch return error.TorrentSizeOverflow;
        entries += 1;
    }
    if (parser.index >= parser.bytes.len or entries == 0)
        return error.InvalidFileTree;
    parser.index += 1;
    return total;
}

fn parseFileTreeEntry(parser: *Parser, depth: usize) !u64 {
    if (depth > max_depth or parser.index >= parser.bytes.len or
        parser.bytes[parser.index] != 'd')
        return error.InvalidFileTree;
    parser.index += 1;
    if (parser.index >= parser.bytes.len) return error.InvalidFileTree;
    if (parser.bytes[parser.index] >= '0' and
        parser.bytes[parser.index] <= '9')
    {
        const key = try parser.parseString();
        if (!std.mem.eql(u8, key, "")) return error.InvalidFileTree;
        if (parser.index >= parser.bytes.len or parser.bytes[parser.index] != 'd')
            return error.InvalidFileTree;
        parser.index += 1;
        var length: ?u64 = null;
        while (parser.index < parser.bytes.len and
            parser.bytes[parser.index] != 'e')
        {
            const attribute = try parser.parseString();
            if (std.mem.eql(u8, attribute, "length"))
                length = try parseNonNegative(parser)
            else
                try parser.parseValue(depth + 1);
        }
        if (parser.index >= parser.bytes.len) return error.InvalidFileTree;
        parser.index += 1;
        if (parser.index >= parser.bytes.len or parser.bytes[parser.index] != 'e')
            return error.InvalidFileTree;
        parser.index += 1;
        return length orelse error.MissingFileLength;
    }

    var total: u64 = 0;
    var entries: usize = 0;
    while (parser.index < parser.bytes.len and
        parser.bytes[parser.index] != 'e')
    {
        const name = try parser.parseString();
        if (name.len == 0) return error.InvalidFileTree;
        total = std.math.add(
            u64,
            total,
            try parseFileTreeEntry(parser, depth + 1),
        ) catch return error.TorrentSizeOverflow;
        entries += 1;
    }
    if (parser.index >= parser.bytes.len or entries == 0)
        return error.InvalidFileTree;
    parser.index += 1;
    return total;
}

test "derives v1 hash from exact raw info and sums files" {
    const bytes =
        "d4:infod5:filesld6:lengthi3e4:pathl1:aee" ++
        "d6:lengthi5e4:pathl1:beee4:name1:x12:piece lengthi4e" ++
        "6:pieces20:01234567890123456789ee";
    const result = try derive(bytes);
    try std.testing.expectEqual(Version.v1, result.version);
    try std.testing.expectEqual(@as(u64, 8), result.size_bytes);
    const raw_info = bytes[7 .. bytes.len - 1];
    var expected: [20]u8 = undefined;
    std.crypto.hash.Sha1.hash(raw_info, &expected, .{});
    try std.testing.expectEqualSlices(u8, &expected, &result.info_hash);
}

test "derives truncated v2 hash and size" {
    const bytes =
        "d4:infod9:file treed5:a.txtd0:d6:lengthi5eeee" ++
        "12:meta versioni2e4:name1:xee";
    const result = try derive(bytes);
    try std.testing.expectEqual(Version.v2, result.version);
    try std.testing.expectEqual(@as(u64, 5), result.size_bytes);
    const raw_info = bytes[7 .. bytes.len - 1];
    var expected: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(raw_info, &expected, .{});
    try std.testing.expectEqualSlices(u8, expected[0..20], &result.info_hash);
}

test "rejects hybrid size disagreement and noncanonical input" {
    const mismatch =
        "d4:infod9:file treed1:ad0:d6:lengthi5eeee6:lengthi4e" ++
        "12:meta versioni2e4:name1:x6:pieces20:01234567890123456789ee";
    try std.testing.expectError(error.HybridSizeMismatch, derive(mismatch));
    try std.testing.expectError(
        error.InvalidMetainfo,
        derive("d4:infod4:name1:x4:name1:yee"),
    );
}

test "personalization replaces tracker URLs without changing the tracker hash" {
    const source =
        "d8:announce28:https://old.example/announce4:infod6:lengthi1e" ++
        "4:name1:x12:piece lengthi16384e6:pieces20:01234567890123456789" ++
        "7:privatei1eee";
    const original = try derive(source);
    const personalized = try personalize(
        std.testing.allocator,
        source,
        "https://tracker.example/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/announce",
    );
    defer std.testing.allocator.free(personalized);
    const rewritten = try derive(personalized);
    try std.testing.expectEqualSlices(
        u8,
        &original.info_hash,
        &rewritten.info_hash,
    );
    try std.testing.expect(std.mem.indexOf(
        u8,
        personalized,
        "old.example",
    ) == null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        personalized,
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ) != null);
}
