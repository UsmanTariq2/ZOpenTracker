//! Public listener behaviour: one-socket dual-stack and IPv6-only HTTP and
//! BEP 15 UDP, public-route isolation, graceful stop and restart, partial
//! startup unwind and obsolete configuration rejection.
//! Ported from tests/posix_integration.py and tests/windows_integration.ps1.
const std = @import("std");
const t = @import("harness");

const Harness = t.Harness;
const Family = t.Family;

pub const Mode = enum { dual_stack, ipv6_only };

/// The configuration both legacy harnesses wrote for these tests.
pub fn writeConfig(h: *Harness, config_path: []const u8, data_dir: []const u8, mode: Mode, tracker_port: u16, admin_port: u16) !void {
    try h.writeJson(config_path, .{
        .version = 2,
        .data = .{ .database_file = h.fmt("{s}{c}zopentracker.db", .{ data_dir, std.fs.path.sep }) },
        .network = .{
            .mode = @tagName(mode),
            .bind = "::",
            .tracker_tcp_port = tracker_port,
            .tracker_udp_port = tracker_port,
            .tcp_backlog = 128,
            .max_connections = 64,
            .header_timeout_seconds = 2,
            .write_timeout_seconds = 2,
            .shutdown_grace_seconds = 4,
        },
        .tracker_tcp = .{ .transport = "plaintext" },
        .tracker = .{
            .shards = 16,
            .max_swarms = 1000,
            .max_peers = 1000,
            .max_peers_per_swarm = 100,
            .max_numwant = 50,
            .announce_interval_seconds = 1800,
            .peer_timeout_seconds = 2700,
            .empty_swarm_timeout_seconds = 86400,
            .auto_register_public = true,
        },
        .private = .{ .enabled = false },
        .udp = .{
            .connection_slice_seconds = 60,
            .workers = 4,
            .receive_batch_size = @as(u32, if (mode == .dual_stack and t.is_linux) 8 else 1),
        },
        .admin = .{ .enabled = true, .bind = "::1", .port = admin_port },
        .rate_limits = .{ .enabled = false },
        .accounting = .{
            .enabled = true,
            .history_key_file = h.fmt("{s}{c}accounting-history.key", .{ data_dir, std.fs.path.sep }),
        },
    });
}

pub fn announceRequest(h: *Harness, info_hash: [20]u8, peer_id: []const u8, port: u16) []const u8 {
    return h.fmt(
        "GET /announce?info_hash={s}&peer_id={s}&port={d}&uploaded=0&downloaded=0&left=1&compact=1&numwant=20 HTTP/1.1\r\n" ++
            "Host: localhost\r\nConnection: close\r\n\r\n",
        .{ t.percentAll(h, &info_hash), t.percentAll(h, peer_id), port },
    );
}

fn okBody(h: *Harness, family: Family, port: u16, request: []const u8) ![]const u8 {
    const raw = try h.httpRaw(family, port, request, 2000);
    const response = try t.Response.parse(raw);
    try t.check(t.startsWith(raw, "HTTP/1.1 200 OK"), "unexpected HTTP response: {s}", .{raw[0..@min(raw.len, 160)]});
    return response.body;
}

/// Two announces into one swarm; the second must carry the source family's
/// compact stride, or both compact families empty because loopback sources
/// are accounted but never disclosed.
pub fn checkHttpFamily(h: *Harness, family: Family, port: u16, marker: u8) !void {
    const info_hash = t.filled20(marker);
    const first = try okBody(h, family, port, announceRequest(h, info_hash, "-ZO0001-POSIX-PEER01", 6100 + @as(u16, marker)));
    const second = try okBody(h, family, port, announceRequest(h, info_hash, "-ZO0001-POSIX-PEER02", 6200 + @as(u16, marker)));
    try t.check(!t.contains(first, "failure reason") and !t.contains(second, "failure reason"), "HTTP announce returned a tracker failure", .{});
    const expected = if (family == .ip4) "5:peers6:" else "6:peers618:";
    const loopback_hidden = t.contains(second, "5:peers0:") and t.contains(second, "6:peers60:");
    try t.check(t.contains(second, expected) or loopback_hidden, "HTTP compact peer stride did not match source family: {s}", .{second});
}

/// Connect, a BEP 41 URLData announce and a plain announce.
pub fn checkUdpFamily(h: *Harness, family: Family, port: u16, marker: u8) !void {
    var udp = try t.Udp.open(h, family);
    defer udp.close();
    const connection_id = try udp.connect(port, 0x11000000 + @as(u32, marker));
    const base: t.AnnounceOptions = .{ .info_hash = t.filled20(marker), .peer_id = t.bytes20("-ZO0001-POSIX-UDP001"), .port = 7000 };
    var with_url = base;
    with_url.url_data = "/announce";
    _ = try udp.announce(port, connection_id, 0x22000000 + @as(u32, marker), with_url);
    var second = base;
    second.port = 7001;
    const response = try udp.announce(port, connection_id, 0x33000000 + @as(u32, marker), second);
    const stride: usize = if (family == .ip4) 6 else 18;
    const peer_bytes = response.len - 20;
    try t.check(peer_bytes == 0 or (peer_bytes >= stride and peer_bytes % stride == 0), "UDP compact peer stride did not match source family", .{});
}

/// Interleaves two source sockets, an oversized frame and 64 connects; each
/// socket must receive exactly its own 32 transactions.
pub fn checkUdpBurst(h: *Harness, port: u16) !void {
    var sockets = [2]t.Udp{ try t.Udp.open(h, .ip6), try t.Udp.open(h, .ip4) };
    defer for (&sockets) |*s| s.close();
    var packet: [16 + 4096]u8 = @splat(0);
    std.mem.writeInt(u64, packet[0..8], t.protocol_id, .big);
    for (0..64) |i| {
        const client = &sockets[i % 2];
        if (i == 16) {
            std.mem.writeInt(u32, packet[12..16], 999, .big);
            try client.send(port, &packet);
        }
        std.mem.writeInt(u32, packet[12..16], @intCast(i), .big);
        try client.send(port, packet[0..16]);
    }
    for (&sockets, 0..) |*client, parity| {
        var seen: u64 = 0;
        for (0..32) |_| {
            var buffer: [2048]u8 = undefined;
            const reply = try client.receive(&buffer, 2000);
            try t.check(reply.len >= 8 and std.mem.readInt(u32, reply[0..4], .big) == 0, "UDP burst reply was not a connect", .{});
            const transaction = std.mem.readInt(u32, reply[4..8], .big);
            try t.check(transaction < 64 and transaction % 2 == parity, "UDP burst reply {d} reached the wrong socket", .{transaction});
            seen |= @as(u64, 1) << @intCast(transaction);
        }
        var expected: u64 = 0;
        var i: u6 = @intCast(parity);
        while (true) : (i += 2) {
            expected |= @as(u64, 1) << i;
            if (i >= 62) break;
        }
        try t.check(seen == expected, "UDP burst replies were incomplete for parity {d}", .{parity});
    }
}

pub fn checkPublicMetricsAbsent(h: *Harness, port: u16) !void {
    const raw = try h.httpRaw(.ip6, port, "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", 2000);
    try t.check(t.startsWith(raw, "HTTP/1.1 404 Not Found"), "public tracker listener exposed administrative metrics", .{});
}

const Fixture = struct {
    h: *Harness,
    data: []const u8,
    config: []const u8,
    token: []const u8,
    tracker_port: u16,
    admin_port: u16,

    fn init(h: *Harness, mode: Mode) !Fixture {
        const data = try h.mkdir("data");
        const token = try h.bootstrap(data, null);
        const ports = try h.freePorts(2);
        const config = h.path("tracker.json");
        try writeConfig(h, config, data, mode, ports[0], ports[1]);
        return .{ .h = h, .data = data, .config = config, .token = token, .tracker_port = ports[0], .admin_port = ports[1] };
    }

    fn api(f: Fixture) t.Api {
        return .{ .h = f.h, .port = f.admin_port, .token = f.token };
    }

    fn start(f: Fixture, name: []const u8) !*t.Process {
        const p = try f.h.startTracker(name, f.config);
        try f.h.waitTracker404(p, f.tracker_port);
        return p;
    }
};

test "dual-stack HTTP, UDP, burst, route isolation and local management" {
    const h = try Harness.create("dual-stack");
    defer h.destroy();
    errdefer h.dumpLogs();
    const f = try Fixture.init(h, .dual_stack);
    const p = try f.start("dual-stack");
    try checkHttpFamily(h, .ip4, f.tracker_port, 0x31);
    try checkHttpFamily(h, .ip6, f.tracker_port, 0x32);
    try checkUdpFamily(h, .ip4, f.tracker_port, 0x33);
    try checkUdpFamily(h, .ip6, f.tracker_port, 0x34);
    try checkUdpBurst(h, f.tracker_port);
    try checkPublicMetricsAbsent(h, f.tracker_port);

    // Authenticated local management works; the legacy unauthenticated
    // health route is gone.
    const health = try f.api().call("GET", "health", null, null);
    try t.check(t.startsWith(health.raw, "HTTP/1.1 200 OK"), "authenticated local management health failed", .{});
    const legacy = try h.httpRaw(.ip6, f.admin_port, "GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", 3000);
    try t.check(t.startsWith(legacy, "HTTP/1.1 404 Not Found"), "legacy unauthenticated health route remains reachable", .{});
    try t.stopGraceful(f.api(), p);
}

test "IPv6-only listener rejects IPv4 and stops through the API" {
    const h = try Harness.create("ipv6-only");
    defer h.destroy();
    errdefer h.dumpLogs();
    const f = try Fixture.init(h, .ipv6_only);
    const p = try f.start("ipv6-only");
    try checkHttpFamily(h, .ip6, f.tracker_port, 0x41);
    if (h.httpRaw(.ip4, f.tracker_port, announceRequest(h, t.filled20(0x42), "-ZO0001-POSIX-PEER03", 6881), 750)) |_| {
        return t.fail("IPv6-only TCP listener accepted IPv4", .{});
    } else |err| try t.tolerate(err);
    try checkUdpFamily(h, .ip6, f.tracker_port, 0x43);
    {
        var udp = try t.Udp.open(h, .ip4);
        defer udp.close();
        if (udp.connectTimeout(f.tracker_port, 0x44000000, 500)) |_| {
            return t.fail("IPv6-only UDP listener accepted IPv4", .{});
        } else |err| try t.tolerate(err);
    }
    try t.apiShutdown(f.api(), p, 6000);
}

test "graceful stop and restart on the same ports" {
    const h = try Harness.create("restart");
    defer h.destroy();
    errdefer h.dumpLogs();
    const f = try Fixture.init(h, .dual_stack);
    for (0..2) |iteration| {
        const p = try f.start(if (iteration == 0) "signal-0" else "signal-1");
        try t.stopGraceful(f.api(), p);
    }
}

test "partial startup failure unwinds every listener" {
    const h = try Harness.create("startup-failure");
    defer h.destroy();
    errdefer h.dumpLogs();
    const f = try Fixture.init(h, .dual_stack);
    {
        const blocker_address: std.Io.net.IpAddress = .{ .ip6 = .loopback(f.admin_port) };
        var blocker = try blocker_address.listen(h.io, .{ .reuse_address = true, .kernel_backlog = 1 });
        defer blocker.deinit(h.io);
        const p = try h.startTracker("startup-failure", f.config);
        const term = p.waitFor(5000) orelse
            return t.fail("tracker published readiness despite admin bind failure", .{});
        try t.check(!term.success(), "tracker accepted a conflicting admin listener", .{});
    }
    // Public TCP/UDP were created before the admin bind. Reusing every port
    // proves that the partial-startup unwind closed them.
    const p = try f.start("startup-recovered");
    try checkHttpFamily(h, .ip6, f.tracker_port, 0x51);
    try checkUdpFamily(h, .ip6, f.tracker_port, 0x52);
    try t.stopGraceful(f.api(), p);
}

test "obsolete v1 configuration is rejected promptly" {
    const h = try Harness.create("invalid-v1");
    defer h.destroy();
    errdefer h.dumpLogs();
    const port = try h.freePort();
    const config = h.path("invalid.json");
    try h.writeJson(config, .{
        .version = 1,
        .network = .{ .mode = "dual_stack", .bind = "::", .http_port = port, .udp_port = port },
    });
    const p = try h.startTracker("invalid-v1", config);
    const term = p.waitFor(3000) orelse
        return t.fail("obsolete v1 configuration did not terminate promptly", .{});
    try t.check(!term.success(), "obsolete v1 configuration was unexpectedly accepted", .{});
}
