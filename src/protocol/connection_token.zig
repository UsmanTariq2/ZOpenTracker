//! BEP 15 connection IDs as stateless MACs.
//!
//! id = (SipHash-2-4(k, family || address || slice) & ~1) | (slice & 1)
//!
//! The low bit carries the parity of the time slice the ID was issued in, so
//! validation computes exactly one MAC: for the current slice when the parity
//! matches, otherwise for the previous slice. An ID is accepted for one to two
//! slices (`slice_seconds` to 2 x `slice_seconds`).
//!
//! Security (docs/udp-architecture.md): SipHash-2-4 is a PRF with a 128-bit
//! key, so an off-path attacker who cannot see replies forges an ID with
//! probability 2^-63 per guess (63 MAC bits). Keys come from the configured
//! secret file or the OS CSPRNG, so they rotate at least on every restart
//! without a secret file. Never use SipHash-1-3 here: its margin is for hash
//! tables, not MACs. The ID format changed from HMAC-SHA256, so IDs issued
//! before an upgrade are rejected once and clients simply reconnect.
const std = @import("std");
const types = @import("../types.zig");

const SipHash = std.crypto.auth.siphash.SipHash64(2, 4);
const Hmac = std.crypto.auth.hmac.sha2.HmacSha256;

pub const ConnectionTokens = struct {
    key: [SipHash.key_length]u8,
    slice_seconds: u64 = 60,

    /// Derives the SipHash key from a 32-byte secret, so one secret file
    /// format serves any MAC this module uses.
    pub fn init(secret: [32]u8, slice_seconds: u64) ConnectionTokens {
        var derived: [Hmac.mac_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &derived);
        Hmac.create(&derived, "zopentracker udp connection id siphash-2-4 v1", &secret);
        return .{ .key = derived[0..SipHash.key_length].*, .slice_seconds = slice_seconds };
    }

    pub fn random(io: std.Io, slice_seconds: u64) !ConnectionTokens {
        var secret: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &secret);
        try io.randomSecure(&secret);
        return init(secret, slice_seconds);
    }

    /// Zeroes the key.
    pub fn deinit(self: *ConnectionTokens) void {
        std.crypto.secureZero(u8, &self.key);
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
        // Parity picks the one slice this ID can belong to. A previous slice
        // before 0 does not exist.
        const slice = if ((token ^ current_slice) & 1 == 0)
            current_slice
        else if (current_slice == 0)
            return false
        else
            current_slice - 1;
        const expected: [8]u8 = @bitCast(self.issueForSlice(source, slice));
        return std.crypto.timing_safe.eql([8]u8, @bitCast(token), expected);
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
        const mac = SipHash.toInt(message[0..len], &self.key);
        return (mac & ~@as(u64, 1)) | (time_slice & 1);
    }
};

test "connection IDs bind family, address, and adjacent time slices" {
    var tokens = ConnectionTokens.init(@splat(0x42), 60);
    defer tokens.deinit();
    const address = types.IpAddress{ .v4 = .{ 127, 0, 0, 1 } };
    const token = tokens.issue(address, 100);
    try std.testing.expect(tokens.validate(token, address, 100));
    try std.testing.expect(tokens.validate(token, address, 121));
    try std.testing.expect(!tokens.validate(token, address, 180));
    try std.testing.expect(!tokens.validate(token, .{ .v4 = .{ 127, 0, 0, 2 } }, 100));
    try std.testing.expect(!tokens.validate(token, .{ .v6 = @splat(0) }, 100));
    // An IPv4 source and its IPv4-mapped IPv6 form are different inputs.
    const mapped = types.IpAddress{ .v6 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1 } };
    try std.testing.expect(!tokens.validate(token, mapped, 100));
}

test "connection IDs match the SipHash-2-4 definition and roll over slices" {
    const sources = [_]types.IpAddress{
        .{ .v4 = .{ 192, 0, 2, 9 } },
        .{ .v6 = .{ 0x20, 1, 0xd, 0xb8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 } },
    };
    for ([_]u8{ 0, 0x42, 0xff }) |seed| {
        var secret: [32]u8 = undefined;
        for (&secret, 0..) |*byte, i| byte.* = seed +% @as(u8, @intCast(i));
        const tokens = ConnectionTokens.init(secret, 60);
        for (sources) |source| {
            for ([_]u64{ 0, 59, 60, 119, 120, 0x1020304050607080, std.math.maxInt(u64) - 180 }) |now| {
                const slice = now / 60;
                var message: [25]u8 = undefined;
                const len: usize = switch (source) {
                    .v4 => |addr| blk: {
                        message[0..5].* = [_]u8{4} ++ addr;
                        std.mem.writeInt(u64, message[5..13], slice, .big);
                        break :blk 13;
                    },
                    .v6 => |addr| blk: {
                        message[0..17].* = [_]u8{6} ++ addr;
                        std.mem.writeInt(u64, message[17..25], slice, .big);
                        break :blk 25;
                    },
                };
                const expected = (SipHash.toInt(message[0..len], &tokens.key) & ~@as(u64, 1)) | (slice & 1);
                try std.testing.expectEqual(expected, tokens.issue(source, now));
                try std.testing.expect(tokens.validate(expected, source, now));
                try std.testing.expect(!tokens.validate(expected ^ 2, source, now));
                // Valid through the next slice, rejected two slices on.
                try std.testing.expect(tokens.validate(expected, source, now + 60));
                try std.testing.expect(!tokens.validate(expected, source, now + 120));
            }
        }
    }
}

test "connection IDs: slice 0 has no previous slice" {
    const tokens = ConnectionTokens.init(@splat(7), 60);
    const source = types.IpAddress{ .v4 = .{ 10, 0, 0, 1 } };
    // A parity-1 ID in slice 0 would claim slice -1: rejected without a MAC.
    for ([_]u64{ 1, 3, std.math.maxInt(u64) }) |odd| {
        try std.testing.expect(!tokens.validate(odd, source, 0));
        try std.testing.expect(!tokens.validate(odd, source, 59));
    }
    const first = tokens.issue(source, 0);
    try std.testing.expectEqual(@as(u64, 0), first & 1);
    try std.testing.expect(tokens.validate(first, source, 60));
}

test "connection IDs: forgery is rejected" {
    var tokens = ConnectionTokens.init(@splat(0x5a), 60);
    defer tokens.deinit();
    const victim = types.IpAddress{ .v6 = .{ 0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } };
    const now: u64 = 1_000_000;
    const genuine = tokens.issue(victim, now);
    // Every single-bit flip of a genuine ID fails (bit 0 moves it to the
    // other slice, where the MAC differs).
    for (0..64) |bit| try std.testing.expect(!tokens.validate(genuine ^ (@as(u64, 1) << @intCast(bit)), victim, now));
    // A different key never validates the genuine ID.
    const other = ConnectionTokens.init(@splat(0x5b), 60);
    try std.testing.expect(!other.validate(genuine, victim, now));
    // A few hundred thousand blind guesses: at 2^-63 each, none passes.
    var prng = std.Random.DefaultPrng.init(0x1234);
    const random = prng.random();
    var accepted: usize = 0;
    for (0..200_000) |_| {
        if (tokens.validate(random.int(u64), victim, now)) accepted += 1;
    }
    try std.testing.expectEqual(@as(usize, 0), accepted);
    // deinit zeroes the key.
    var doomed = ConnectionTokens.init(@splat(1), 60);
    doomed.deinit();
    try std.testing.expect(std.mem.allEqual(u8, &doomed.key, 0));
}
