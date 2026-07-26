const std = @import("std");
const types = @import("../types.zig");

const Hmac = std.crypto.auth.hmac.sha2.HmacSha256;

pub const ConnectionTokens = struct {
    keyed_state: Hmac,
    slice_seconds: u64 = 60,

    pub fn init(secret: [32]u8, slice_seconds: u64) ConnectionTokens {
        return .{
            .keyed_state = Hmac.init(&secret),
            .slice_seconds = slice_seconds,
        };
    }

    pub fn random(io: std.Io, slice_seconds: u64) !ConnectionTokens {
        var secret: [32]u8 = undefined;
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
        var mac: [Hmac.mac_length]u8 = undefined;
        var keyed_state = self.keyed_state;
        keyed_state.update(message[0..len]);
        keyed_state.final(&mac);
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
