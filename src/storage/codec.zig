//! Byte encodings for the libmdbx control store.
//!
//! Keys use an order-preserving tuple encoding so that lexicographic byte
//! order (libmdbx's default comparator) equals the logical order of the
//! encoded values:
//!   * unsigned integers: big-endian, full width
//!   * signed integers:   big-endian with the sign bit flipped
//!   * bool / enum:       the integer tag, big-endian
//!   * [N]u8:             the raw bytes
//!   * []const u8:        bytes with 0x00 escaped as 0x00 0xFF, then 0x00 0x00
//!   * ?T:                0x00 for null (sorts first), else 0x01 then T
//!
//! `addCompact` writes a length byte and then only the bytes a number needs.
//! That keeps the order as well, for numbers that are not negative.
//!
//! Records are encoded field by field after a one byte format version. Integers
//! take 7 bits per byte, signed ones in zigzag form. Format 1, whose integers
//! have full width, is still read. Fields may only be appended; decoding a
//! record that ends early fills the remaining fields from their declared
//! defaults, which is how row layouts evolve without rewriting stored data.
const std = @import("std");

pub const record_format: u8 = 2;
const fixed_width_format: u8 = 1;
pub const max_key_bytes = 1024;

pub const Error = error{ KeyTooLong, InvalidKey, CorruptRecord, RecordTooLarge };

pub const Key = struct {
    buffer: [max_key_bytes]u8 = undefined,
    len: usize = 0,

    pub fn bytes(self: *const Key) []const u8 {
        return self.buffer[0..self.len];
    }

    fn put(self: *Key, data: []const u8) Error!void {
        if (self.len + data.len > max_key_bytes) return error.KeyTooLong;
        @memcpy(self.buffer[self.len..][0..data.len], data);
        self.len += data.len;
    }

    pub fn raw(self: *Key, data: []const u8) Error!void {
        try self.put(data);
    }

    pub fn add(self: *Key, value: anytype) Error!void {
        const T = @TypeOf(value);
        switch (@typeInfo(T)) {
            .comptime_int => try self.add(@as(i64, value)),
            .int => |info| {
                const U = @Int(.unsigned, info.bits);
                var encoded: U = @bitCast(value);
                if (info.signedness == .signed)
                    encoded ^= @as(U, 1) << (info.bits - 1);
                var out: [@divExact(info.bits, 8)]u8 = undefined;
                std.mem.writeInt(U, &out, encoded, .big);
                try self.put(&out);
            },
            .bool => try self.put(&.{@intFromBool(value)}),
            .@"enum" => try self.add(@backingInt(value)),
            .optional => {
                if (value) |inner| {
                    try self.put(&.{1});
                    try self.add(inner);
                } else try self.put(&.{0});
            },
            .array => |info| {
                if (info.child != u8) @compileError("unsupported key array");
                try self.put(&value);
            },
            .pointer => |info| {
                if (info.size == .one) {
                    // String literal or pointer to array.
                    const child = @typeInfo(info.child);
                    if (child == .array and child.array.child == u8)
                        return self.addBytes(value);
                    @compileError("unsupported key pointer " ++ @typeName(T));
                }
                if (info.child != u8) @compileError("unsupported key slice");
                try self.addBytes(value);
            },
            .@"struct" => |info| {
                if (!info.is_tuple) @compileError("key structs must be tuples");
                inline for (value) |item| try self.add(item);
            },
            else => @compileError("unsupported key type " ++ @typeName(T)),
        }
    }

    /// Like `add`, with integers in as few bytes as they need.
    pub fn addCompact(self: *Key, value: anytype) Error!void {
        switch (@typeInfo(@TypeOf(value))) {
            .comptime_int => try self.addCompact(@as(i64, value)),
            .int => {
                const number = std.math.cast(u64, value) orelse return error.InvalidKey;
                const width = compactWidth(number);
                var out: [9]u8 = undefined;
                std.mem.writeInt(u64, out[1..9], number, .big);
                out[8 - width] = @intCast(width);
                try self.put(out[8 - width ..]);
            },
            .@"struct" => |info| {
                if (!info.is_tuple) @compileError("key structs must be tuples");
                inline for (value) |item| try self.addCompact(item);
            },
            else => try self.add(value),
        }
    }

    fn addBytes(self: *Key, value: []const u8) Error!void {
        for (value) |byte| {
            if (byte == 0) try self.put(&.{ 0, 0xff }) else try self.put(&.{byte});
        }
        try self.put(&.{ 0, 0 });
    }
};

fn compactWidth(value: u64) usize {
    return @max(1, (64 - @as(usize, @clz(value)) + 7) / 8);
}

/// The bytes left after the first `count` compact integers of `bytes`.
pub fn skipCompact(bytes: []const u8, count: usize) ?[]const u8 {
    var rest = bytes;
    for (0..count) |_| {
        if (rest.len == 0 or rest[0] == 0 or rest[0] > 8 or rest.len < 1 + @as(usize, rest[0])) return null;
        rest = rest[1 + @as(usize, rest[0]) ..];
    }
    return rest;
}

pub fn key(prefix: []const u8, values: anytype) Error!Key {
    var result: Key = .{};
    try result.raw(prefix);
    try result.add(values);
    return result;
}

/// Smallest key strictly greater than every key that starts with `prefix`.
pub fn prefixEnd(prefix: []const u8) Error!Key {
    var result: Key = .{};
    try result.raw(prefix);
    var i = result.len;
    while (i > 0) {
        i -= 1;
        if (result.buffer[i] != 0xff) {
            result.buffer[i] += 1;
            result.len = i + 1;
            return result;
        }
    }
    // All 0xff: no upper bound representable; callers treat len 0 as open.
    result.len = 0;
    return result;
}

// ---------------------------------------------------------------- records

pub fn encode(allocator: std.mem.Allocator, value: anytype) ![]u8 {
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(allocator);
    try list.append(allocator, record_format);
    try encodeValue(allocator, &list, value);
    return list.toOwnedSlice(allocator);
}

fn encodeValue(
    allocator: std.mem.Allocator,
    list: *std.ArrayList(u8),
    value: anytype,
) !void {
    const T = @TypeOf(value);
    switch (@typeInfo(T)) {
        .int => |info| {
            const wide: u64 = if (info.signedness == .signed) signed: {
                const number: i64 = value;
                break :signed @as(u64, @bitCast(number << 1)) ^ @as(u64, @bitCast(number >> 63));
            } else value;
            var out: [10]u8 = undefined;
            var len: usize = 0;
            var rest = wide;
            while (rest >= 0x80) : (rest >>= 7) {
                out[len] = @as(u8, @truncate(rest)) | 0x80;
                len += 1;
            }
            out[len] = @intCast(rest);
            try list.appendSlice(allocator, out[0 .. len + 1]);
        },
        .bool => try list.append(allocator, @intFromBool(value)),
        .@"enum" => try encodeValue(allocator, list, @backingInt(value)),
        .optional => {
            if (value) |inner| {
                try list.append(allocator, 1);
                try encodeValue(allocator, list, inner);
            } else try list.append(allocator, 0);
        },
        .array => |info| {
            if (info.child != u8) @compileError("unsupported record array");
            try list.appendSlice(allocator, &value);
        },
        .pointer => |info| {
            if (info.size != .slice)
                @compileError("unsupported record pointer " ++ @typeName(T));
            const len = std.math.cast(u32, value.len) orelse return error.RecordTooLarge;
            try encodeValue(allocator, list, len);
            if (info.child == u8)
                try list.appendSlice(allocator, value)
            else for (value) |item| try encodeValue(allocator, list, item);
        },
        .@"struct" => |info| {
            inline for (info.field_names) |name|
                try encodeValue(allocator, list, @field(value, name));
        },
        else => @compileError("unsupported record type " ++ @typeName(T)),
    }
}

const Reader = struct {
    bytes: []const u8,
    index: usize = 0,
    fixed_width: bool,

    fn int(self: *Reader, comptime T: type) Error!T {
        const info = @typeInfo(T).int;
        if (self.fixed_width) {
            const size = @divExact(info.bits, 8);
            const raw = try self.take(size);
            return std.mem.readInt(T, raw[0..size], .little);
        }
        var wide: u64 = 0;
        var shift: u7 = 0;
        while (true) : (shift += 7) {
            const byte = (try self.take(1))[0];
            // The tenth byte has room for one bit.
            if (shift == 63 and byte > 1) return error.CorruptRecord;
            wide |= @as(u64, byte & 0x7f) << @intCast(shift);
            if (byte < 0x80) break;
        }
        if (info.signedness == .unsigned)
            return std.math.cast(T, wide) orelse error.CorruptRecord;
        const number = @as(i64, @bitCast(wide >> 1)) ^ -@as(i64, @intCast(wide & 1));
        return std.math.cast(T, number) orelse error.CorruptRecord;
    }

    fn take(self: *Reader, n: usize) Error![]const u8 {
        if (self.bytes.len - self.index < n) return error.CorruptRecord;
        defer self.index += n;
        return self.bytes[self.index..][0..n];
    }

    fn done(self: *const Reader) bool {
        return self.index == self.bytes.len;
    }
};

/// Decodes a record. Byte slices are copied with `allocator` so the result
/// outlives the memory map page it came from.
pub fn decode(comptime T: type, allocator: std.mem.Allocator, bytes: []const u8) !T {
    if (bytes.len == 0 or (bytes[0] != record_format and bytes[0] != fixed_width_format))
        return error.CorruptRecord;
    var reader: Reader = .{ .bytes = bytes, .index = 1, .fixed_width = bytes[0] == fixed_width_format };
    const info = @typeInfo(T).@"struct";
    var result: T = undefined;
    inline for (info.field_names, info.field_types, info.field_attrs) |name, FieldType, attrs| {
        if (reader.done()) {
            if (attrs.defaultValue(FieldType)) |default|
                @field(result, name) = default
            else
                return error.CorruptRecord;
        } else {
            @field(result, name) = try decodeValue(FieldType, allocator, &reader);
        }
    }
    if (!reader.done()) return error.CorruptRecord;
    return result;
}

fn decodeValue(comptime T: type, allocator: std.mem.Allocator, reader: *Reader) !T {
    switch (@typeInfo(T)) {
        .int => return reader.int(T),
        .bool => {
            const raw = try reader.take(1);
            return switch (raw[0]) {
                0 => false,
                1 => true,
                else => error.CorruptRecord,
            };
        },
        .@"enum" => |info| {
            const tag = try decodeValue(info.tag_type, allocator, reader);
            return std.enums.fromInt(T, tag) orelse error.CorruptRecord;
        },
        .optional => |info| {
            const raw = try reader.take(1);
            return switch (raw[0]) {
                0 => null,
                1 => try decodeValue(info.child, allocator, reader),
                else => error.CorruptRecord,
            };
        },
        .array => |info| {
            const raw = try reader.take(info.len);
            return raw[0..info.len].*;
        },
        .pointer => |info| {
            const len = try reader.int(u32);
            // Every item takes at least one byte.
            if (len > reader.bytes.len - reader.index) return error.CorruptRecord;
            if (info.child == u8) return try allocator.dupe(u8, try reader.take(len));
            const items = try allocator.alloc(info.child, len);
            errdefer allocator.free(items);
            for (items) |*item| item.* = try decodeValue(info.child, allocator, reader);
            return items;
        },
        .@"struct" => |info| {
            var result: T = undefined;
            inline for (info.field_names, info.field_types) |name, FieldType|
                @field(result, name) = try decodeValue(FieldType, allocator, reader);
            return result;
        },
        else => @compileError("unsupported record type " ++ @typeName(T)),
    }
}

test "key encoding preserves numeric, optional and byte order" {
    const a = try key(&.{}, .{ @as(i64, -5), @as(?i64, null), "a" });
    const b = try key(&.{}, .{ @as(i64, -5), @as(?i64, 0), "a" });
    const c = try key(&.{}, .{ @as(i64, 3), @as(?i64, null), "" });
    try std.testing.expect(std.mem.order(u8, a.bytes(), b.bytes()) == .lt);
    try std.testing.expect(std.mem.order(u8, b.bytes(), c.bytes()) == .lt);
    const s1 = try key(&.{}, .{"ab"});
    const s2 = try key(&.{}, .{"ab\x00"});
    const s3 = try key(&.{}, .{"abc"});
    try std.testing.expect(std.mem.order(u8, s1.bytes(), s2.bytes()) == .lt);
    try std.testing.expect(std.mem.order(u8, s2.bytes(), s3.bytes()) == .lt);
    const end = try prefixEnd(&.{ 1, 0xff });
    try std.testing.expectEqualSlices(u8, &.{2}, end.bytes());
}

test "records round-trip and grow by appending defaulted fields" {
    const V1 = struct { id: i64, name: []const u8, flag: ?u32 };
    const V2 = struct { id: i64, name: []const u8, flag: ?u32, extra: u8 = 7 };
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const encoded = try encode(arena.allocator(), V1{ .id = -2, .name = "x\x00y", .flag = 9 });
    const decoded = try decode(V2, arena.allocator(), encoded);
    try std.testing.expectEqual(@as(i64, -2), decoded.id);
    try std.testing.expectEqualStrings("x\x00y", decoded.name);
    try std.testing.expectEqual(@as(?u32, 9), decoded.flag);
    try std.testing.expectEqual(@as(u8, 7), decoded.extra);
    try std.testing.expectError(error.CorruptRecord, decode(V1, arena.allocator(), encoded[0 .. encoded.len - 1]));
}

test "compact keys keep the order of numbers and can be skipped" {
    var previous: Key = .{};
    for ([_]i64{ 0, 1, 255, 256, 65_535, 65_536, 1 << 40, std.math.maxInt(i64) }) |number| {
        var next: Key = .{};
        try next.addCompact(.{number});
        try std.testing.expect(std.mem.order(u8, previous.bytes(), next.bytes()) == .lt);
        previous = next;
    }
    var pair: Key = .{};
    try pair.addCompact(.{ 7, @as(i64, 70_000) });
    try pair.raw("rest");
    try std.testing.expectEqualStrings("rest", skipCompact(pair.bytes(), 2).?);
    try std.testing.expect(skipCompact(pair.bytes()[0..3], 2) == null);
    try std.testing.expectError(error.InvalidKey, pair.addCompact(.{@as(i64, -1)}));
}

test "integers take only the bytes they need, and lists hold records" {
    const Item = struct { at: i64, seconds: u32 };
    const Row = struct { number: u64, delta: i64, items: []const Item };
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    try std.testing.expectEqual(@as(usize, 4), (try encode(allocator, Row{ .number = 5, .delta = -3, .items = &.{} })).len);
    const row: Row = .{
        .number = std.math.maxInt(u64),
        .delta = std.math.minInt(i64),
        .items = &.{ .{ .at = -1, .seconds = 0 }, .{ .at = std.math.maxInt(i64), .seconds = std.math.maxInt(u32) } },
    };
    const bytes = try encode(allocator, row);
    const decoded = try decode(Row, allocator, bytes);
    try std.testing.expectEqual(row.number, decoded.number);
    try std.testing.expectEqual(row.delta, decoded.delta);
    try std.testing.expectEqualSlices(Item, row.items, decoded.items);
    for (0..bytes.len) |len|
        try std.testing.expectError(error.CorruptRecord, decode(struct { number: u64, delta: i64, items: []const Item }, allocator, bytes[0..len]));
    // A length or a number that cannot be true.
    try std.testing.expectError(error.CorruptRecord, decode(Row, allocator, &.{ 2, 1, 1, 0xff, 0xff, 0xff, 0xff, 0x0f }));
    try std.testing.expectError(error.CorruptRecord, decode(Row, allocator, &.{ 2, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2 }));
}

test "records with full-width integers are still read" {
    const Row = struct { id: i64, name: []const u8, small: ?u32 };
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const old = [_]u8{ 1, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 0, 0, 0, 'h', 'i', 1, 9, 0, 0, 0 };
    const row = try decode(Row, arena.allocator(), &old);
    try std.testing.expectEqual(@as(i64, -2), row.id);
    try std.testing.expectEqualStrings("hi", row.name);
    try std.testing.expectEqual(@as(?u32, 9), row.small);
}
