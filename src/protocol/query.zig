const std = @import("std");
const types = @import("../types.zig");

pub const DecodeError = error{
    InvalidEscape,
    InvalidLength,
};

pub fn percentDecodeExact(comptime n: usize, encoded: []const u8) DecodeError![n]u8 {
    var result: [n]u8 = undefined;
    var source: usize = 0;
    var dest: usize = 0;
    while (source < encoded.len) {
        if (dest >= n) return error.InvalidLength;
        if (encoded[source] == '%') {
            if (source + 2 >= encoded.len) return error.InvalidEscape;
            const high = hex(encoded[source + 1]) orelse return error.InvalidEscape;
            const low = hex(encoded[source + 2]) orelse return error.InvalidEscape;
            result[dest] = (high << 4) | low;
            source += 3;
        } else {
            result[dest] = encoded[source];
            source += 1;
        }
        dest += 1;
    }
    if (dest != n) return error.InvalidLength;
    return result;
}

fn hex(byte: u8) ?u8 {
    return switch (byte) {
        '0'...'9' => byte - '0',
        'a'...'f' => byte - 'a' + 10,
        'A'...'F' => byte - 'A' + 10,
        else => null,
    };
}

pub const FieldIterator = struct {
    remaining: []const u8,

    pub const Field = struct {
        name: []const u8,
        value: []const u8,
    };

    pub fn next(self: *FieldIterator) ?Field {
        if (self.remaining.len == 0) return null;
        const amp = std.mem.findScalar(u8, self.remaining, '&') orelse self.remaining.len;
        const pair = self.remaining[0..amp];
        self.remaining = if (amp == self.remaining.len) &.{} else self.remaining[amp + 1 ..];
        const equals = std.mem.findScalar(u8, pair, '=') orelse pair.len;
        return .{
            .name = pair[0..equals],
            .value = if (equals == pair.len) &.{} else pair[equals + 1 ..],
        };
    }
};

test "percent decode exact binary info hash" {
    const decoded = try percentDecodeExact(20, "%00%01abcdefghijklmnopqr");
    try std.testing.expectEqual(@as(u8, 0), decoded[0]);
    try std.testing.expectEqual(@as(u8, 1), decoded[1]);
    try std.testing.expectEqualStrings("abcdefghijklmnopqr", decoded[2..]);
    try std.testing.expectError(error.InvalidEscape, percentDecodeExact(20, "%0"));
}

test "field iterator retains repeated fields" {
    var iterator: FieldIterator = .{ .remaining = "info_hash=a&info_hash=b&port=1" };
    const first = iterator.next().?;
    try std.testing.expectEqualStrings("info_hash", first.name);
    try std.testing.expectEqualStrings("a", first.value);
    const second = iterator.next().?;
    try std.testing.expectEqualStrings("info_hash", second.name);
    try std.testing.expectEqualStrings("b", second.value);
    try std.testing.expectEqualStrings("port", iterator.next().?.name);
    try std.testing.expect(iterator.next() == null);
}

comptime {
    _ = types;
}
