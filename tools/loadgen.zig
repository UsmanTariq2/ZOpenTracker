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
    var url_data: []const u8 = "";
    var socket_count: usize = 1;
    var source_base: ?usize = null;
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
        } else if (std.mem.eql(u8, args[i], "--url-data")) {
            url_data = value;
        } else if (std.mem.eql(u8, args[i], "--sockets")) {
            socket_count = try std.fmt.parseInt(usize, value, 10);
        } else if (std.mem.eql(u8, args[i], "--source")) {
            source_base = try std.fmt.parseInt(usize, value, 10);
        } else {
            return error.InvalidArguments;
        }
        i += 1;
    }
    if (port == 0 or requests == 0 or swarms == 0 or peers == 0 or
        peers > 64_000 or window == 0 or window > 256 or
        url_data.len > 255 or socket_count == 0 or socket_count > 4096)
        return error.InvalidArguments;
    const last_operation = std.math.add(usize, start, requests - 1) catch
        return error.InvalidArguments;
    if (last_operation > std.math.maxInt(u32)) return error.InvalidArguments;

    // Each socket is one client flow with its own ephemeral port and, with
    // --source, its own IPv4 loopback source 127.a.b.c (sent as
    // IPv4-mapped IPv6; the tracker must run dual-stack). Many distinct
    // tuples are what spread load across SO_REUSEPORT sockets.
    const clients = try init.gpa.alloc(Client, socket_count);
    defer init.gpa.free(clients);
    var opened: usize = 0;
    defer for (clients[0..opened]) |client| client.socket.close(init.io);
    for (clients, 0..) |*client, index| {
        const bind_address: std.Io.net.IpAddress = if (source_base) |base|
            mappedLoopback(base + index, 0)
        else
            .{ .ip6 = .loopback(0) };
        client.* = .{ .socket = try zt.runtime_listener.bindUdp(init.io, bind_address, source_base == null) };
        opened += 1;
        // Matching SO_RCVTIMEO keeps each receive to one blocking call.
        try client.socket.setReceiveTimeoutMilliseconds(2000);
    }
    const destination: std.Io.net.IpAddress = if (source_base != null)
        mappedLoopback(0, port)
    else
        .{ .ip6 = .loopback(port) };

    var packet: [356]u8 = @splat(0);
    const packet_len = if (url_data.len == 0)
        98
    else
        98 + 2 + url_data.len + 1;
    if (url_data.len != 0) {
        packet[98] = 2;
        packet[99] = @intCast(url_data.len);
        @memcpy(packet[100 .. 100 + url_data.len], url_data);
        packet[100 + url_data.len] = 0;
    }
    var response: [2048]u8 = undefined;
    var latency_buckets: [32]u64 = @splat(0);
    const started = std.Io.Clock.awake.now(init.io).nanoseconds;
    var offset: usize = 0;
    var round: usize = 0;
    while (offset < requests) : (round += 1) {
        const client = &clients[round % clients.len];
        const socket = client.socket;
        if (client.token_uses == 0 or client.token_uses == 4096) {
            client.connection_id = try connect(
                init.io,
                socket,
                destination,
                &response,
                @truncate(start + offset),
            );
            client.token_uses = 0;
        }
        const connection_id = client.connection_id;
        const batch_len = @min(
            @min(window, requests - offset),
            4096 - client.token_uses,
        );
        var sent_at: [256]i96 = undefined;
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
            const peer_index = operation % peers;
            std.mem.writeInt(
                u64,
                packet[36..44],
                @intCast(peer_index),
                .little,
            );
            const counter_epoch: u64 = @intCast(operation / peers);
            std.mem.writeInt(
                u64,
                packet[56..64],
                counter_epoch * 32 * 1024,
                .big,
            );
            std.mem.writeInt(u64, packet[64..72], 1, .big);
            std.mem.writeInt(
                u64,
                packet[72..80],
                counter_epoch * 16 * 1024,
                .big,
            );
            std.mem.writeInt(u32, packet[92..96], 0, .big);
            std.mem.writeInt(
                u16,
                packet[96..98],
                @intCast(1024 + operation % peers),
                .big,
            );
            sent_at[batch_offset] =
                std.Io.Clock.awake.now(init.io).nanoseconds;
            try socket.send(init.io, &destination, packet[0..packet_len]);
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
            const sent_index = operation - (start + offset);
            recordLatency(
                &latency_buckets,
                std.Io.Clock.awake.now(init.io).nanoseconds -
                    sent_at[sent_index],
            );
        }
        offset += batch_len;
        client.token_uses += batch_len;
    }
    const elapsed =
        std.Io.Clock.awake.now(init.io).nanoseconds - started;
    const per_second = @as(f64, @floatFromInt(requests)) *
        @as(f64, std.time.ns_per_s) /
        @as(f64, @floatFromInt(elapsed));
    std.debug.print(
        "UDP load: {d} announces in {d:.3}s ({d:.0}/s), " ++
            "p50<={d}us p95<={d}us p99<={d}us\n",
        .{
            requests,
            @as(f64, @floatFromInt(elapsed)) /
                @as(f64, std.time.ns_per_s),
            per_second,
            percentileUpperMicroseconds(&latency_buckets, requests, 50),
            percentileUpperMicroseconds(&latency_buckets, requests, 95),
            percentileUpperMicroseconds(&latency_buckets, requests, 99),
        },
    );
}

const Client = struct {
    socket: zt.runtime_listener.UdpSocket,
    connection_id: u64 = 0,
    token_uses: usize = 0,
};

/// ::ffff:127.a.b.c for client `index` (index 0 is 127.0.0.1).
fn mappedLoopback(index: usize, port: u16) std.Io.net.IpAddress {
    var bytes: [16]u8 = @splat(0);
    bytes[10] = 0xff;
    bytes[11] = 0xff;
    bytes[12] = 127;
    const host: u24 = @intCast((index % ((1 << 24) - 2)) + 1);
    bytes[13] = @intCast(host >> 16);
    bytes[14] = @intCast((host >> 8) & 0xff);
    bytes[15] = @intCast(host & 0xff);
    return .{ .ip6 = .{ .port = port, .bytes = bytes } };
}

fn recordLatency(buckets: *[32]u64, nanoseconds_value: i96) void {
    const nanoseconds: u64 = @intCast(@max(nanoseconds_value, 0));
    var index: usize = 0;
    var upper_nanoseconds: u64 = std.time.ns_per_us;
    while (index + 1 < buckets.len and nanoseconds > upper_nanoseconds) {
        index += 1;
        upper_nanoseconds *|= 2;
    }
    buckets[index] += 1;
}

fn percentileUpperMicroseconds(
    buckets: *const [32]u64,
    total: usize,
    percentile: u8,
) u64 {
    const target: u64 = @max(
        1,
        (@as(u64, @intCast(total)) * percentile + 99) / 100,
    );
    var seen: u64 = 0;
    var upper_microseconds: u64 = 1;
    for (buckets, 0..) |count, index| {
        seen += count;
        if (seen >= target) return upper_microseconds;
        if (index + 1 < buckets.len) upper_microseconds *|= 2;
    }
    return upper_microseconds;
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
