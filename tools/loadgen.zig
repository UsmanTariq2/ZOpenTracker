const std = @import("std");
const zt = @import("zopentracker");

const protocol_id: u64 = 0x41727101980;

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var port: u16 = 16972;
    var requests: usize = 32_768;
    var swarms: usize = 2048;
    var peers: usize = 32_768;
    var start: usize = 0;
    var window: usize = 1;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const value = if (i + 1 < args.len) args[i + 1] else return error.InvalidArguments;
        if (std.mem.eql(u8, args[i], "--port")) {
            port = try std.fmt.parseInt(u16, value, 10);
        } else if (std.mem.eql(u8, args[i], "--requests")) {
            requests = try std.fmt.parseInt(usize, value, 10);
        } else if (std.mem.eql(u8, args[i], "--swarms")) {
            swarms = try std.fmt.parseInt(usize, value, 10);
        } else if (std.mem.eql(u8, args[i], "--peers")) {
            peers = try std.fmt.parseInt(usize, value, 10);
        } else if (std.mem.eql(u8, args[i], "--start")) {
            start = try std.fmt.parseInt(usize, value, 10);
        } else if (std.mem.eql(u8, args[i], "--window")) {
            window = try std.fmt.parseInt(usize, value, 10);
        } else {
            return error.InvalidArguments;
        }
        i += 1;
    }
    if (port == 0 or requests == 0 or swarms == 0 or peers == 0 or
        peers > 64_000 or window == 0 or window > 256)
        return error.InvalidArguments;
    const last_operation = std.math.add(usize, start, requests - 1) catch
        return error.InvalidArguments;
    if (last_operation > std.math.maxInt(u32)) return error.InvalidArguments;

    const bind_address = std.Io.net.IpAddress{
        .ip6 = .loopback(0),
    };
    const socket = try zt.runtime_listener.bindUdp(init.io, bind_address, true);
    defer socket.close(init.io);
    const destination = std.Io.net.IpAddress{
        .ip6 = .loopback(port),
    };

    var packet: [98]u8 = @splat(0);
    var response: [2048]u8 = undefined;
    var connection_id: u64 = 0;
    var token_uses: usize = 0;
    const started = std.Io.Clock.awake.now(init.io).nanoseconds;
    var offset: usize = 0;
    while (offset < requests) {
        if (token_uses == 0 or token_uses == 4096) {
            connection_id = try connect(
                init.io,
                socket,
                destination,
                &response,
                @truncate(start + offset),
            );
            token_uses = 0;
        }
        const batch_len = @min(
            @min(window, requests - offset),
            4096 - token_uses,
        );
        for (0..batch_len) |batch_offset| {
            const operation = start + offset + batch_offset;
            std.mem.writeInt(u64, packet[0..8], connection_id, .big);
            std.mem.writeInt(u32, packet[8..12], 1, .big);
            const transaction: u32 = @truncate(operation ^ 0x5a5a_a5a5);
            std.mem.writeInt(u32, packet[12..16], transaction, .big);
            @memset(packet[16..36], 0);
            std.mem.writeInt(
                u64,
                packet[16..24],
                @intCast(operation % swarms),
                .little,
            );
            @memset(packet[36..56], 0);
            std.mem.writeInt(u64, packet[36..44], @intCast(operation), .little);
            std.mem.writeInt(u64, packet[64..72], 1, .big);
            std.mem.writeInt(u32, packet[92..96], 0, .big);
            std.mem.writeInt(
                u16,
                packet[96..98],
                @intCast(1024 + operation % peers),
                .big,
            );
            try socket.send(init.io, &destination, &packet);
        }
        for (0..batch_len) |_| {
            const incoming = (try socket.receiveTimeout(
                init.io,
                &response,
                2000,
            )) orelse return error.ResponseTimeout;
            if (incoming.data.len < 20 or
                std.mem.readInt(u32, incoming.data[0..4], .big) != 1)
                return error.InvalidAnnounceResponse;
            const transaction = std.mem.readInt(u32, incoming.data[4..8], .big);
            const operation: usize = @intCast(transaction ^ 0x5a5a_a5a5);
            if (operation < start + offset or
                operation >= start + offset + batch_len)
                return error.InvalidAnnounceResponse;
        }
        offset += batch_len;
        token_uses += batch_len;
    }
    const elapsed =
        std.Io.Clock.awake.now(init.io).nanoseconds - started;
    const per_second = @as(f64, @floatFromInt(requests)) *
        @as(f64, std.time.ns_per_s) /
        @as(f64, @floatFromInt(elapsed));
    std.debug.print(
        "UDP load: {d} announces in {d:.3}s ({d:.0}/s)\n",
        .{
            requests,
            @as(f64, @floatFromInt(elapsed)) /
                @as(f64, std.time.ns_per_s),
            per_second,
        },
    );
}

fn connect(
    io: std.Io,
    socket: zt.runtime_listener.UdpSocket,
    destination: std.Io.net.IpAddress,
    response: []u8,
    transaction: u32,
) !u64 {
    var packet: [16]u8 = undefined;
    std.mem.writeInt(u64, packet[0..8], protocol_id, .big);
    std.mem.writeInt(u32, packet[8..12], 0, .big);
    std.mem.writeInt(u32, packet[12..16], transaction, .big);
    try socket.send(io, &destination, &packet);
    const incoming = (try socket.receiveTimeout(
        io,
        response,
        2000,
    )) orelse return error.ResponseTimeout;
    if (incoming.data.len != 16 or
        std.mem.readInt(u32, incoming.data[0..4], .big) != 0 or
        std.mem.readInt(u32, incoming.data[4..8], .big) != transaction)
        return error.InvalidConnectResponse;
    return std.mem.readInt(u64, incoming.data[8..16], .big);
}
