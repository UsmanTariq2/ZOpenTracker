const std = @import("std");
const types = @import("../types.zig");

const Sha256 = std.crypto.hash.sha2.Sha256;
const Hmac = std.crypto.auth.hmac.sha2.HmacSha256;

pub const ConnectionTokens = struct {
    // RFC 2104 §4. These immutable state snapshots are key material.
    // Workers copy them before hashing a source and time slice.
    inner: Sha256,
    outer: Sha256,
    slice_seconds: u64 = 60,

    pub fn init(secret: [32]u8, slice_seconds: u64) ConnectionTokens {
        // Keep key normalization and both pad derivations in Zig's HMAC.
        var keyed = Hmac.init(&secret);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&keyed));
        var outer = Sha256.init(.{});
        outer.update(&keyed.o_key_pad);
        return .{
            .inner = keyed.hash,
            .outer = outer,
            .slice_seconds = slice_seconds,
        };
    }

    pub fn random(io: std.Io, slice_seconds: u64) !ConnectionTokens {
        var secret: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &secret);
        try io.randomSecure(&secret);
        return init(secret, slice_seconds);
    }

    pub fn issue(self: *const ConnectionTokens, source: types.IpAddress, now_seconds: u64) u64 {
        return self.issueForSlice(source, now_seconds / self.slice_seconds);
    }

    pub fn validate(
        self: *const ConnectionTokens,
        token: u64,
        source: types.IpAddress,
        now_seconds: u64,
    ) bool {
        const current_slice = now_seconds / self.slice_seconds;
        const current = self.issueForSlice(source, current_slice);
        const supplied_bytes: [8]u8 = @bitCast(token);
        const current_bytes: [8]u8 = @bitCast(current);
        if (std.crypto.timing_safe.eql([8]u8, supplied_bytes, current_bytes))
            return true;
        if (current_slice == 0) return false;
        const previous = self.issueForSlice(source, current_slice - 1);
        const previous_bytes: [8]u8 = @bitCast(previous);
        return std.crypto.timing_safe.eql([8]u8, supplied_bytes, previous_bytes);
    }

    fn issueForSlice(
        self: *const ConnectionTokens,
        source: types.IpAddress,
        time_slice: u64,
    ) u64 {
        var message: [25]u8 = undefined;
        const len: usize = switch (source) {
            .v4 => |bytes| blk: {
                message[0] = 4;
                @memcpy(message[1..5], &bytes);
                std.mem.writeInt(u64, message[5..13], time_slice, .big);
                break :blk 13;
            },
            .v6 => |bytes| blk: {
                message[0] = 6;
                @memcpy(message[1..17], &bytes);
                std.mem.writeInt(u64, message[17..25], time_slice, .big);
                break :blk 25;
            },
        };
        var inner = self.inner;
        var outer = self.outer;
        inner.update(message[0..len]);
        outer.update(&inner.finalResult());
        const mac = outer.finalResult();
        return std.mem.readInt(u64, mac[0..8], .big);
    }
};

test "connection IDs bind family, address, and adjacent time slices" {
    const tokens = ConnectionTokens.init(@splat(0x42), 60);
    const address = types.IpAddress{ .v4 = .{ 127, 0, 0, 1 } };
    const token = tokens.issue(address, 100);
    try std.testing.expect(tokens.validate(token, address, 100));
    try std.testing.expect(tokens.validate(token, address, 121));
    try std.testing.expect(!tokens.validate(token, address, 180));
    try std.testing.expect(!tokens.validate(token, .{ .v4 = .{ 127, 0, 0, 2 } }, 100));
    try std.testing.expect(!tokens.validate(token, .{ .v6 = @splat(0) }, 100));
}

test "precomputed tokens exactly match stdlib HMAC across families, keys and slice boundaries" {
    const sources = [_]types.IpAddress{
        .{ .v4 = .{ 192, 0, 2, 9 } },
        .{ .v6 = .{ 0x20, 1, 0xd, 0xb8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 } },
    };
    for ([_]u8{ 0, 0x42, 0xff }) |seed| {
        var secret: [32]u8 = undefined;
        for (&secret, 0..) |*byte, i| byte.* = seed +% @as(u8, @intCast(i));
        const tokens = ConnectionTokens.init(secret, 60);
        for (sources) |source| {
            for ([_]u64{ 0, 59, 60, 119, 120, 0x1020304050607080, std.math.maxInt(u64) }) |now| {
                var reference = Hmac.init(&secret);
                switch (source) {
                    .v4 => |addr| reference.update(&([_]u8{4} ++ addr)),
                    .v6 => |addr| reference.update(&([_]u8{6} ++ addr)),
                }
                reference.update(&std.mem.toBytes(std.mem.nativeToBig(u64, now / 60)));
                const expected = std.mem.readInt(u64, reference.finalResult()[0..8], .big);
                try std.testing.expectEqual(expected, tokens.issue(source, now));
                try std.testing.expect(tokens.validate(expected, source, now));
                try std.testing.expect(!tokens.validate(expected ^ 1, source, now));
                if (now <= std.math.maxInt(u64) - 120) {
                    try std.testing.expect(tokens.validate(expected, source, now + 60));
                    try std.testing.expect(!tokens.validate(expected, source, now + 120));
                }
            }
        }
    }
}
