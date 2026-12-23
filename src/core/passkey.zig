//! Tracker passkeys and the paths that carry them. The tracker issues 64
//! hexadecimal characters. 32 are accepted for users who come from a tracker
//! that issued those.
const std = @import("std");

pub const issued_length = 64;
pub const imported_length = 32;

pub fn valid(key: []const u8) bool {
    if (key.len != issued_length and key.len != imported_length) return false;
    for (key) |byte| switch (byte) {
        '0'...'9', 'a'...'f' => {},
        else => return false,
    };
    return true;
}

pub const Action = enum { announce, scrape };
pub const Route = struct { key: []const u8, action: Action };

/// `/<key>/announce`, or `/announce/<key>` as UNIT3D has it; the same for
/// scrape. Clients turn an announce URL into a scrape URL by that word.
pub fn parsePath(path: []const u8) ?Route {
    for ([_]Action{ .announce, .scrape }) |action| {
        const name = switch (action) {
            .announce => "/announce",
            .scrape => "/scrape",
        };
        if (path.len <= name.len + 1 or path[0] != '/') continue;
        const key = if (std.mem.endsWith(u8, path, name))
            path[1 .. path.len - name.len]
        else if (std.mem.startsWith(u8, path, name) and path[name.len] == '/')
            path[name.len + 1 ..]
        else
            continue;
        if (valid(key)) return .{ .key = key, .action = action };
    }
    return null;
}

/// Whether an imported key has the look of one that someone made up. A
/// random key fails any of these less than once in ten million.
pub fn guessable(key: []const u8) bool {
    var characters: u16 = 0;
    var steps: u16 = 0;
    for (key, 0..) |byte, i| {
        const digit = std.fmt.charToDigit(byte, 16) catch return true;
        const next = std.fmt.charToDigit(key[(i + 1) % key.len], 16) catch return true;
        characters |= @as(u16, 1) << @intCast(digit);
        steps |= @as(u16, 1) << @intCast((next + 16 - digit) % 16);
    }
    if (@popCount(characters) < 8 or @popCount(steps) < 5) return true;
    for (1..key.len / 2 + 1) |period| {
        if (std.mem.eql(u8, key[period..], key[0 .. key.len - period])) return true;
    }
    return false;
}

test "passkey paths have two lengths and two orders" {
    const long = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const short = "0123456789abcdef0123456789abcdef";
    inline for (.{ long, short }) |key| {
        inline for (.{ Action.announce, Action.scrape }) |action| {
            inline for (.{ "/" ++ key ++ "/" ++ @tagName(action), "/" ++ @tagName(action) ++ "/" ++ key }) |path| {
                const route = parsePath(path).?;
                try std.testing.expectEqualStrings(key, route.key);
                try std.testing.expectEqual(action, route.action);
            }
        }
    }
    for ([_][]const u8{
        "",                                                                       "/",                                                "/announce",                          "/announce/",
        "//announce",                                                             "/scrape/",                                         "/" ++ short,                         "/announce" ++ short,
        "/" ++ short ++ "announce",                                               "/" ++ short ++ "/announce/",                       "/announce/" ++ short ++ "/",         "/announce/" ++ short ++ "0",
        "/" ++ "000000000000000000000000000000000000000000000000" ++ "/announce", "/announce/" ++ "ABCDEF01ABCDEF01ABCDEF01ABCDEF01", "/announce/" ++ short ++ "/announce", "/x/announce/" ++ short,
    }) |path| try std.testing.expect(parsePath(path) == null);
}

test "made-up keys are recognized and random ones are not" {
    for ([_][]const u8{
        "00000000000000000000000000000000", "0123456789abcdef0123456789abcdef",
        "fedcba9876543210fedcba9876543210", "00112233445566778899aabbccddeeff",
        "deadbeefdeadbeefdeadbeefdeadbeef", "13579bdf02468ace13579bdf02468ace",
        "abababababababababababababababab", "a3f19c07a3f19c07a3f19c07a3f19c07",
    }) |key| try std.testing.expect(guessable(key));
    var random: std.Random.DefaultPrng = .init(1);
    for (0..20_000) |_| {
        var bytes: [16]u8 = undefined;
        random.random().bytes(&bytes);
        try std.testing.expect(!guessable(&std.fmt.bytesToHex(bytes, .lower)));
    }
}
