const std = @import("std");
const types = @import("../types.zig");

pub fn fromSocket(address: std.Io.net.IpAddress) types.IpAddress {
    const canonical = switch (address) {
        .ip4 => address,
        .ip6 => |ip6| std.Io.net.IpAddress.fromIp6(ip6),
    };
    return switch (canonical) {
        .ip4 => |ip4| .{ .v4 = ip4.bytes },
        .ip6 => |ip6| .{ .v6 = ip6.bytes },
    };
}

pub fn toSocket(address: types.IpAddress, port: u16) std.Io.net.IpAddress {
    return switch (address) {
        .v4 => |bytes| .{ .ip6 = .{
            .bytes = .{
                0, 0, 0,    0,    0,        0,        0,        0,
                0, 0, 0xff, 0xff, bytes[0], bytes[1], bytes[2], bytes[3],
            },
            .port = port,
            .flow = 0,
            .interface = .none,
        } },
        .v6 => |bytes| .{ .ip6 = .{
            .bytes = bytes,
            .port = port,
            .flow = 0,
            .interface = .none,
        } },
    };
}

pub fn sourcePort(address: std.Io.net.IpAddress) u16 {
    return address.getPort();
}

test "mapped socket address normalizes and reverses at boundary" {
    const mapped: std.Io.net.IpAddress = .{ .ip6 = .{
        .bytes = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1 },
        .port = 1234,
        .flow = 0,
        .interface = .none,
    } };
    const canonical = fromSocket(mapped);
    try std.testing.expect(canonical.eql(.{ .v4 = .{ 192, 0, 2, 1 } }));
    const reversed = toSocket(canonical, 1234);
    try std.testing.expectEqual(std.Io.net.IpAddress.Family.ip6, std.meta.activeTag(reversed));
    try std.testing.expectEqual(@as(u16, 1234), reversed.getPort());
}
