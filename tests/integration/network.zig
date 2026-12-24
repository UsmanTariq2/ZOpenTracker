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

fn openSlow(h: *Harness, port: u16) !std.Io.net.Stream {
    const stream = try h.tcpConnect(.ip6, port, 2000);
    errdefer stream.close(h.io);
    try sendPart(h, stream, "GET /announce?");
    return stream;
}

fn sendPart(h: *Harness, stream: std.Io.net.Stream, bytes: []const u8) !void {
    var buffer: [32]u8 = undefined;
    var writer = stream.writer(h.io, &buffer);
    try writer.interface.writeAll(bytes);
    try writer.interface.flush();
}

fn keepDripping(h: *Harness, streams: []const std.Io.net.Stream, stop: *std.atomic.Value(bool)) void {
    while (!stop.load(.acquire)) {
        for (streams) |stream| sendPart(h, stream, "x") catch {};
        t.sleepMs(h.io, 200);
    }
}

test "slow clients neither block others nor delay a stop" {
    for ([_]bool{ false, true }) |use_poll| try checkSlowClients(use_poll);
}

fn checkSlowClients(use_poll: bool) !void {
    const h = try Harness.create("slow-clients");
    defer h.destroy();
    errdefer h.dumpLogs();
    h.use_poll = use_poll;
    const f = try Fixture.init(h, .dual_stack);
    var config = try h.loadJson(f.config);
    h.setJson(&config, "network.tcp_workers", 2);
    h.setJson(&config, "network.max_connections", 16);
    h.setJson(&config, "network.header_timeout_seconds", 8);
    h.setJson(&config, "network.shutdown_grace_seconds", 8);
    try h.writeJsonValue(f.config, config);
    const p = try f.start("slow-clients");

    // Far more than there are workers, and more than there is room for.
    var slow: [24]std.Io.net.Stream = undefined;
    var opened: usize = 0;
    defer for (slow[0..opened]) |stream| stream.close(h.io);
    for (&slow) |*stream| {
        stream.* = try openSlow(h, f.tracker_port);
        opened += 1;
    }
    // The last ones found no room: the others of their network had not had their
    // time yet.
    const last = &slow[15];
    const started = t.nowMs(h.io);
    for (0..8) |i| {
        const answer = try h.httpRaw(.ip4, f.tracker_port, announceRequest(h, t.filled20(0x61), "-ZO0001-SLOW-PEER-01", 6881 + @as(u16, @intCast(i))), 5000);
        try t.check(t.startsWith(answer, "HTTP/1.1 200 OK"), "slow clients blocked another client", .{});
    }
    const metrics = try f.api().get("metrics");
    const open = try t.expectMetric(metrics, "zopentracker_active_connections");
    try t.check(open >= 8 and open <= 16, "{d} slow connections are open", .{open});
    try t.check(try t.expectMetric(metrics, "zopentracker_connection_rejected_total") >= 8, "connections without room were not counted", .{});

    // Single bytes do not extend the time for a request.
    while (true) {
        try t.check(t.nowMs(h.io) - started < 16_000, "a dripping request outlived its deadline", .{});
        sendPart(h, last.*, "x") catch break;
        t.sleepMs(h.io, 200);
    }
    try t.check(t.nowMs(h.io) - started > 6000, "a dripping request ended before its deadline", .{});

    // The grace period is 8 seconds, for all of them together. One after the
    // other, they would take much longer.
    for (slow[0..12]) |*stream| {
        stream.close(h.io);
        stream.* = try openSlow(h, f.tracker_port);
    }
    var stop: std.atomic.Value(bool) = .init(false);
    const drip = try std.Thread.spawn(.{}, keepDripping, .{ h, slow[0..12], &stop });
    defer {
        stop.store(true, .release);
        drip.join();
    }
    t.sleepMs(h.io, 200);
    try t.apiShutdown(f.api(), p, 14_000);
}

/// Opens connections from many addresses for as long as it runs. None of them
/// ever finishes its request.
const Attack = struct {
    h: *Harness,
    port: u16,
    networks: u8,
    stop: std.atomic.Value(bool) = .init(false),
    opened: std.atomic.Value(usize) = .init(0),

    fn run(self: *Attack) void {
        const linux = std.os.linux;
        var sockets: [512]linux.fd_t = @splat(-1);
        defer for (sockets) |socket| if (socket >= 0) {
            _ = linux.close(socket);
        };
        var next: usize = 0;
        while (!self.stop.load(.acquire)) : (next += 1) {
            const socket: linux.fd_t = @intCast(linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0));
            const place = &sockets[next % sockets.len];
            if (place.* >= 0) _ = linux.close(place.*);
            place.* = socket;
            // Local addresses count by themselves, like networks elsewhere.
            const from: linux.sockaddr.in = .{ .port = 0, .addr = @bitCast([4]u8{ 127, 0, 2, @intCast(1 + next % self.networks) }) };
            const to: linux.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, self.port), .addr = @bitCast([4]u8{ 127, 0, 0, 1 }) };
            _ = linux.bind(socket, @ptrCast(&from), @sizeOf(linux.sockaddr.in));
            if (linux.errno(linux.connect(socket, @ptrCast(&to), @sizeOf(linux.sockaddr.in))) != .SUCCESS) continue;
            if (next % 3 != 0) _ = linux.sendto(socket, "GET /", 5, linux.MSG.NOSIGNAL, null, 0);
            _ = self.opened.fetchAdd(1, .monotonic);
            t.sleepMs(self.h.io, 2);
        }
    }
};

test "slow but honest clients get through while many networks open connections" {
    if (!t.is_linux) return error.SkipZigTest;
    for ([_]bool{ false, true }) |use_poll| {
        const h = try Harness.create("many-networks");
        defer h.destroy();
        errdefer h.dumpLogs();
        h.use_poll = use_poll;
        const f = try Fixture.init(h, .dual_stack);
        var config = try h.loadJson(f.config);
        h.setJson(&config, "network.header_timeout_seconds", 8);
        h.setJson(&config, "network.shutdown_grace_seconds", 8);
        try h.writeJsonValue(f.config, config);
        const p = try f.start("many-networks");
        var attack: Attack = .{ .h = h, .port = f.tracker_port, .networks = 40 };
        const thread = try std.Thread.spawn(.{}, Attack.run, .{&attack});
        defer {
            attack.stop.store(true, .release);
            thread.join();
        }
        t.sleepMs(h.io, 500);
        // The request takes three seconds to arrive.
        const request = announceRequest(h, t.filled20(0x62), "-ZO0001-SLOW-PEER-02", 6881);
        const honest = try h.tcpConnect(.ip6, f.tracker_port, 2000);
        defer honest.close(h.io);
        for (0..6) |i| {
            try sendPart(h, honest, request[request.len * i / 6 .. request.len * (i + 1) / 6]);
            t.sleepMs(h.io, 500);
        }
        var buffer: [1024]u8 = undefined;
        var reader: t.TimedReader = .init(honest, h.io, &buffer, t.deadlineMs(h.io, 5000));
        const answer = reader.interface.take(15) catch "";
        try t.check(t.startsWith(answer, "HTTP/1.1 200 OK"), "a slow client was pushed out", .{});
        try t.check(attack.opened.load(.monotonic) > 300, "the attack was too weak to mean anything", .{});
        try t.apiShutdown(f.api(), p, 14_000);
    }
}

test "a slow full scrape does not hold up a reload or announces" {
    const h = try Harness.create("slow-scrape");
    defer h.destroy();
    errdefer h.dumpLogs();
    const f = try Fixture.init(h, .dual_stack);
    var config = try h.loadJson(f.config);
    h.setJson(&config, "tracker.max_swarms", 65536);
    h.setJson(&config, "tracker.max_peers", 65536);
    h.setJson(&config, "tracker.full_scrape", .{
        .enabled = true,
        .max_concurrent = 1,
        .max_entries = 65536,
        .max_response_bytes = 8 * 1024 * 1024,
    });
    h.setJson(&config, "network.write_timeout_seconds", 4);
    try h.writeJsonValue(f.config, config);
    const p = try f.start("slow-scrape");
    _ = try h.runOk(&.{ h.loadgen, "--port", h.fmt("{d}", .{f.tracker_port}), "--requests", "60000", "--swarms", "60000", "--peers", "60000", "--start", "0", "--window", "64" }, 20_000);

    const reader = try h.tcpConnect(.ip6, f.tracker_port, 2000);
    defer reader.close(h.io);
    t.shrinkReceiveBuffer(h.io, reader, 4096);
    var buffer: [64]u8 = undefined;
    var writer = reader.writer(h.io, &buffer);
    try writer.interface.writeAll("GET /scrape HTTP/1.1\r\nHost: localhost\r\n\r\n");
    try writer.interface.flush();
    for (0..60) |_| {
        t.sleepMs(h.io, 50);
        if (t.metric(try f.api().get("metrics"), "zopentracker_active_full_scrapes") == 1) break;
    } else return t.fail("the full scrape is not in progress", .{});
    const started = t.nowMs(h.io);
    const reload = try f.api().postStatus("reload", "{}", null);
    try t.check(reload.status == 200, "reload failed: {d}", .{reload.status});
    const answer = try h.httpRaw(.ip4, f.tracker_port, announceRequest(h, t.filled20(0x71), "-ZO0001-SCRAPE-PEER1", 6881), 5000);
    try t.check(t.startsWith(answer, "HTTP/1.1 200 OK"), "announce failed during a full scrape", .{});
    try t.check(t.nowMs(h.io) - started < 3500, "a slow full scrape held up the tracker", .{});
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

test "hundreds of workers share the ports" {
    const h = try Harness.create("many-workers");
    defer h.destroy();
    errdefer h.dumpLogs();
    const f = try Fixture.init(h, .dual_stack);
    var config = try h.loadJson(f.config);
    h.setJson(&config, "network.tcp_workers", 100);
    h.setJson(&config, "network.max_connections", 1000);
    h.setJson(&config, "udp.workers", 150);
    try h.writeJsonValue(f.config, config);
    const p = try f.start("many-workers");
    try checkHttpFamily(h, .ip4, f.tracker_port, 0x35);
    try checkHttpFamily(h, .ip6, f.tracker_port, 0x36);
    // Many clients, so that many sockets and workers get some of them.
    for (0..100) |marker| try checkUdpFamily(h, if (marker % 2 == 0) .ip4 else .ip6, f.tracker_port, @intCast(marker));
    try checkUdpBurst(h, f.tracker_port);
    const metrics = try f.api().get("metrics");
    const announces = t.metric(metrics, "zopentracker_udp_announces_total") orelse 0;
    try t.check(announces == 200, "{d} of 200 UDP announces were counted", .{announces});
    // Although many sockets share it, the UDP port is not free for another tracker.
    const ports = try h.freePorts(2);
    h.setJson(&config, "network.tracker_tcp_port", ports[0]);
    h.setJson(&config, "admin.port", ports[1]);
    h.setJson(&config, "data.database_file", h.path("second.db"));
    h.setJson(&config, "accounting.history_key_file", h.path("second.key"));
    try h.writeJsonValue(h.path("second.json"), config);
    const second = try h.startTracker("second", h.path("second.json"));
    const term = second.waitFor(5000) orelse return t.fail("two trackers share a UDP port", .{});
    try t.check(!term.success() and t.contains(second.log(), "UDP"), "the second tracker did not report the UDP port", .{});
    try t.stopGraceful(f.api(), p);
    // Workers may serve before the last one has started and the log says so.
    if (t.is_linux and h.udpOverride(.socket_mode) == null)
        try t.check(t.contains(p.log(), "BEP 15 (38 sockets, "), "the UDP workers do not have one socket for every four", .{});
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

test "partial seeds stay in the swarm and malformed requests are counted" {
    const h = try Harness.create("partial-seed");
    defer h.destroy();
    errdefer h.dumpLogs();
    const f = try Fixture.init(h, .dual_stack);
    const p = try f.start("partial-seed");
    const info_hash = t.filled20(0x61);
    const paused = h.fmt(
        "GET /announce?info_hash={s}&peer_id=-LT20B0-abcdefghijkl&port=6881&uploaded=700&downloaded=500&left=300&corrupt=0" ++
            "&key=0A1B2C3D&event=paused&numwant=200&compact=1&no_peer_id=1&supportcrypto=1&redundant=0 HTTP/1.1\r\n" ++
            "Host: localhost\r\nUser-Agent: libtorrent/2.0.11.0\r\nConnection: close\r\n\r\n",
        .{t.percentAll(h, &info_hash)},
    );
    // Incomplete, as BEP 21 says, and still there after the next one.
    for (0..2) |_| try t.expectContains(try okBody(h, .ip6, f.tracker_port, paused), "10:incompletei1e");
    var udp = try t.Udp.open(h, .ip6);
    defer udp.close();
    const connection_id = try udp.connect(f.tracker_port, 0x61000000);
    const reply = try udp.announce(f.tracker_port, connection_id, 0x61000001, .{
        .info_hash = info_hash,
        .peer_id = t.bytes20("-LT20B0-mnopqrstuvwx"),
        .port = 6882,
        .left = 300,
        .event = 4,
        .url_data = "/announce",
    });
    try t.check(std.mem.readInt(u32, reply[12..16], .big) == 2, "UDP partial seed was not counted as incomplete", .{});

    const name = "zopentracker_http_failures_total";
    const before = try t.expectMetric(try f.api().get("metrics"), name);
    const malformed = try h.httpRaw(.ip6, f.tracker_port, "GET /announce?port=1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", 2000);
    try t.check(t.startsWith(malformed, "HTTP/1.1 400 Bad Request"), "malformed announce was not refused", .{});
    var counted: u64 = 0;
    for (0..20) |_| {
        counted = try t.expectMetric(try f.api().get("metrics"), name);
        if (counted > before) break;
        t.sleepMs(h.io, 50);
    }
    try t.check(counted == before + 1, "malformed announce changed the failure counter by {d}", .{counted - before});
    try t.stopGraceful(f.api(), p);
}

test "startup errors name the field, the file or the address" {
    const h = try Harness.create("startup-errors");
    defer h.destroy();
    errdefer h.dumpLogs();
    const f = try Fixture.init(h, .dual_stack);
    const Case = struct { field: []const u8, value: []const u8, expected: []const u8 };
    for ([_]Case{
        .{ .field = "udp.connection_secret_file", .value = "missing.secret", .expected = "missing.secret: FileNotFound" },
        .{ .field = "admin.bind", .value = "::2", .expected = "admin.bind" },
        .{ .field = "admin.bnd", .value = "::1", .expected = "admin.bnd" },
        .{ .field = "network.mode", .value = "ipv4_only", .expected = "network.mode" },
    }) |case| {
        var config = try h.loadJson(f.config);
        h.setJson(&config, case.field, case.value);
        const path = h.path("broken.json");
        try h.writeJsonValue(path, config);
        const p = try h.startTracker("broken", path);
        const term = p.waitFor(5000) orelse return t.fail("tracker started with a bad {s}", .{case.field});
        try t.check(!term.success(), "tracker accepted a bad {s}", .{case.field});
        try t.expectContains(p.log(), case.expected);
        if (t.contains(case.expected, ".b") or t.contains(case.expected, "mode")) try t.expectContains(p.log(), "broken.json line ");
    }
    const blocker_address: std.Io.net.IpAddress = .{ .ip6 = .loopback(f.admin_port) };
    var blocker = try blocker_address.listen(h.io, .{ .reuse_address = true, .kernel_backlog = 1 });
    defer blocker.deinit(h.io);
    const p = try h.startTracker("port-in-use", f.config);
    _ = p.waitFor(5000) orelse return t.fail("tracker started without its admin port", .{});
    const expected = if (t.is_windows) "local management (admin) on [::1]" else h.fmt("local management (admin) on [::1]:{d}: another program", .{f.admin_port});
    try t.expectContains(p.log(), expected);
}

test "root refuses a link in place of the lock file" {
    if (comptime !t.is_linux) return error.SkipZigTest;
    const h = try Harness.create("lock-link");
    defer h.destroy();
    errdefer h.dumpLogs();
    // Root of a user namespace; some systems do not allow one.
    const unshare = try h.requireTool("unshare");
    const probe = try h.run(&.{ unshare, "-Ur", "true" }, 5000);
    if (!probe.ok()) return Harness.skip("no user namespaces", probe.output);
    const f = try Fixture.init(h, .dual_stack);
    const command = [_][]const u8{ unshare, "-Ur", h.driver, "--config", f.config };
    const lock = h.path("data/zopentracker.db-lck");
    const other = h.path("other");
    try h.writeFile(other, "0123456789");
    if (h.exists(lock)) try h.deleteFile(lock);
    try std.Io.Dir.cwd().symLink(h.io, other, lock, .{});
    var p = try h.spawn("linked", &command, .{});
    const term = p.waitFor(5000);
    if (term == null) p.stop(5000);
    try std.testing.expectEqualStrings("0123456789", try h.readFile(other));
    try t.check(term != null and !term.?.success(), "the tracker started with a linked lock file", .{});
    try t.expectContains(p.log(), "is a link");

    try h.deleteFile(lock);
    p = try h.spawn("not-linked", &command, .{});
    try h.waitHealthy(p, f.api());
    try t.stopGraceful(f.api(), p);
}
