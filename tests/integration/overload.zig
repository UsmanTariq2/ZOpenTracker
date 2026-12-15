//! `zig build overload`: slow-header saturation, UDP flood with live
//! reloads, RSS allowance, HTTP recovery, slow full-scrape backpressure and
//! bounded shutdown under saturation; then a fill/renew soak whose RSS must
//! plateau.
//! Ported from tests/posix_overload.py and tests/windows_soak.ps1.
const std = @import("std");
const t = @import("harness");

const Harness = t.Harness;

fn metrics(api: t.Api) ![]const u8 {
    return api.get("metrics");
}

fn waitActive(api: t.Api, expected: u64, timeout_ms: i64) !void {
    const deadline = t.nowMs(api.h.io) + timeout_ms;
    while (t.nowMs(api.h.io) < deadline) {
        const text = try metrics(api);
        if (t.metric(text, "zopentracker_active_connections")) |active| {
            if (active == expected) return;
        }
        t.sleepMs(api.h.io, 25);
    }
    return t.fail("active TCP connections did not reach {d}", .{expected});
}

fn openSlowHeaders(h: *Harness, port: u16, streams: *[8]std.Io.net.Stream) !void {
    for (streams) |*stream| {
        stream.* = try h.tcpConnect(.ip6, port, 1000);
        var buffer: [32]u8 = undefined;
        var writer = stream.writer(h.io, &buffer);
        try writer.interface.writeAll("GET /announce?");
        try writer.interface.flush();
    }
}

fn closeAll(h: *Harness, streams: []std.Io.net.Stream) void {
    for (streams) |stream| stream.close(h.io);
}

const Flood = struct {
    h: *Harness,
    port: u16,
    stop: std.atomic.Value(bool) = .init(false),
    sent: std.atomic.Value(u64) = .init(0),
    threads: [4]std.Thread = undefined,

    fn worker(flood: *Flood, index: u32) void {
        var udp = t.Udp.open(flood.h, .ip6) catch return;
        defer udp.close();
        var packet: [16]u8 = undefined;
        std.mem.writeInt(u64, packet[0..8], t.protocol_id, .big);
        std.mem.writeInt(u32, packet[8..12], 0, .big);
        var transaction: u32 = index << 24;
        var sent: u64 = 0;
        while (!flood.stop.load(.acquire)) {
            transaction +%= 1;
            std.mem.writeInt(u32, packet[12..16], transaction, .big);
            udp.send(flood.port, &packet) catch continue;
            sent += 1;
        }
        _ = flood.sent.fetchAdd(sent, .monotonic);
    }

    fn start(flood: *Flood) !void {
        flood.stop.store(false, .release);
        for (&flood.threads, 0..) |*thread, index| thread.* = try std.Thread.spawn(.{}, worker, .{ flood, @as(u32, @intCast(index)) });
    }

    fn finish(flood: *Flood) u64 {
        flood.stop.store(true, .release);
        for (flood.threads) |thread| thread.join();
        return flood.sent.swap(0, .monotonic);
    }
};

fn overloadConfig(h: *Harness, tracker_port: u16, admin_port: u16) !void {
    try h.writeJson(h.path("tracker.json"), .{
        .version = 2,
        .data = .{ .database_file = h.path("zopentracker.db") },
        .network = .{
            .mode = "ipv6_only",
            .bind = "::1",
            .tracker_tcp_port = tracker_port,
            .tracker_udp_port = tracker_port,
            .tcp_backlog = 128,
            .tcp_workers = 8,
            .max_connections = 8,
            .header_timeout_seconds = 3,
            .write_timeout_seconds = 2,
            .shutdown_grace_seconds = 4,
        },
        .tracker_tcp = .{ .transport = "plaintext" },
        .tracker = .{
            .shards = 64,
            .max_swarms = 65536,
            .max_peers = 65536,
            .max_peers_per_swarm = 1024,
            .max_numwant = 50,
            .announce_interval_seconds = 1800,
            .peer_timeout_seconds = 2700,
            .empty_swarm_timeout_seconds = 86400,
            .auto_register_public = true,
            .full_scrape = .{
                .enabled = true,
                .max_concurrent = 1,
                .max_entries = 65536,
                .max_response_bytes = 8 * 1024 * 1024,
            },
        },
        .private = .{ .enabled = false },
        .udp = .{
            .connection_slice_seconds = 60,
            .workers = 4,
            .receive_buffer_bytes = 4 * 1024 * 1024,
            .send_buffer_bytes = 4 * 1024 * 1024,
        },
        .admin = .{ .enabled = true, .bind = "::1", .port = admin_port },
        .rate_limits = .{ .enabled = false },
        .accounting = .{ .enabled = true, .history_key_file = h.path("accounting-history.key") },
    });
}

test "overload: slow clients, UDP flood, reloads, RSS and bounded shutdown" {
    if (comptime !(t.is_linux or t.is_windows)) return error.SkipZigTest; // RSS probes
    const h = try Harness.create("overload");
    defer h.destroy();
    errdefer h.dumpLogs();
    const ports = try h.freePorts(2);
    const tracker_port = ports[0];
    const token = try h.bootstrap(h.root, null);
    try overloadConfig(h, tracker_port, ports[1]);
    const p = try h.startTracker("overload", h.path("tracker.json"));
    const api: t.Api = .{ .h = h, .port = ports[1], .token = token };
    try h.waitHealthy(p, api);
    const baseline = try p.memoryKib();

    var slow: [8]std.Io.net.Stream = undefined;
    try openSlowHeaders(h, tracker_port, &slow);
    var slow_open = true;
    defer if (slow_open) closeAll(h, &slow);
    try waitActive(api, 8, 5000);

    var flood: Flood = .{ .h = h, .port = tracker_port };
    try flood.start();
    var flooding = true;
    defer if (flooding) {
        _ = flood.finish();
    };
    var reloads: usize = 0;
    const flood_deadline = t.nowMs(h.io) + 1500;
    while (t.nowMs(h.io) < flood_deadline) {
        const reload = try api.postStatus("reload", "{}", null);
        try t.check(reload.status == 200, "reload failed under flood: {d}", .{reload.status});
        reloads += 1;
        try t.check(api.status("GET", "health", null, null) == 200, "health failed under UDP/TCP saturation", .{});
    }
    var flooded = flood.finish();
    flooding = false;
    try t.check(flooded >= 10_000, "UDP saturation was too small: {d} packets", .{flooded});
    const stressed = try p.memoryKib();
    try t.check(stressed.hwm <= @max(baseline.hwm, baseline.rss) + 32 * 1024, "RSS grew beyond the 32 MiB overload allowance: baseline={d} KiB HWM={d} KiB", .{ baseline.rss, stressed.hwm });

    closeAll(h, &slow);
    slow_open = false;
    try waitActive(api, 0, 5000);
    const announce = try h.httpRaw(.ip6, tracker_port, "GET /announce?info_hash=AAAAAAAAAAAAAAAAAAAA" ++
        "&peer_id=-ZO0001-OVERLOAD0001&port=6881&uploaded=0&downloaded=0&left=1" ++
        "&compact=1&numwant=0 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", 2000);
    try t.check(t.startsWith(announce, "HTTP/1.1 200 OK"), "HTTP did not recover after saturation", .{});

    const population = try h.runOk(&.{ h.loadgen, "--port", h.fmt("{d}", .{tracker_port}), "--requests", "60000", "--swarms", "60000", "--peers", "60000", "--start", "0", "--window", "64" }, 20_000);
    const populated = try p.memoryKib();

    // A full scrape to a reader that never drains is bounded by the write
    // timeout.
    {
        const scrape = try h.tcpConnect(.ip6, tracker_port, 1000);
        defer scrape.close(h.io);
        t.shrinkReceiveBuffer(h.io, scrape, 4096);
        var buffer: [128]u8 = undefined;
        var writer = scrape.writer(h.io, &buffer);
        try writer.interface.writeAll("GET /scrape HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        try writer.interface.flush();
        try waitActive(api, 1, 5000);
        try waitActive(api, 0, 6000);
    }
    try t.check(api.status("GET", "health", null, null) == 200, "health failed after slow full scrape", .{});
    const scraped = try p.memoryKib();
    try t.check(scraped.hwm <= @max(populated.hwm, populated.rss) + 32 * 1024, "full-scrape backpressure exceeded the 32 MiB allowance: population={d} KiB HWM={d} KiB", .{ populated.rss, scraped.hwm });

    // Shutdown under renewed saturation completes within the grace bound.
    try openSlowHeaders(h, tracker_port, &slow);
    slow_open = true;
    try waitActive(api, 8, 5000);
    try flood.start();
    flooding = true;
    const shutdown_started = t.nowMs(h.io);
    const shutdown = try api.postStatus("shutdown", "{}", null);
    try t.check(shutdown.status == 202, "shutdown was not accepted under saturation", .{});
    const term = p.waitFor(7000) orelse return t.fail("tracker did not exit within 7 seconds of shutdown", .{});
    const shutdown_ms = t.nowMs(h.io) - shutdown_started;
    flooded += flood.finish();
    flooding = false;
    try t.check(term.success(), "tracker exited with {f}", .{term});
    try t.check(shutdown_ms <= 6000, "bounded shutdown took {d} ms", .{shutdown_ms});
    std.debug.print("overload passed: {d} UDP packets, {d} live reloads, RSS {d}->{d} KiB HWM, slow full scrape after {s}, population RSS/HWM {d}/{d} KiB, scrape HWM {d} KiB, shutdown {d} ms\n", .{
        flooded, reloads, baseline.rss, stressed.hwm, std.mem.trim(u8, population, " \r\n"), populated.rss, populated.hwm, scraped.hwm, shutdown_ms,
    });
}

test "soak: fill and renewals plateau" {
    if (comptime !(t.is_linux or t.is_windows)) return error.SkipZigTest; // RSS probes
    const h = try Harness.create("soak");
    defer h.destroy();
    errdefer h.dumpLogs();
    const ports = try h.freePorts(2);
    const tracker_port = ports[0];
    const token = try h.bootstrap(h.root, null);
    const config = h.path("soak.json");
    try h.writeJson(config, .{
        .version = 2,
        .data = .{ .database_file = h.path("zopentracker.db") },
        .network = .{
            .mode = "dual_stack",
            .bind = "::",
            .tracker_tcp_port = tracker_port,
            .tracker_udp_port = tracker_port,
            .tcp_backlog = 128,
            .max_connections = 128,
            .header_timeout_seconds = 2,
            .write_timeout_seconds = 2,
            .shutdown_grace_seconds = 5,
        },
        .tracker_tcp = .{ .transport = "plaintext" },
        .tracker = .{
            .shards = 256,
            .max_swarms = 2048,
            .max_peers = 32768,
            .max_numwant = 50,
            .announce_interval_seconds = 1800,
            .peer_timeout_seconds = 2700,
            .empty_swarm_timeout_seconds = 86400,
            .auto_register_public = true,
        },
        .private = .{ .enabled = false, .allow_udp_bep41_announce = false },
        .udp = .{ .connection_slice_seconds = 60, .workers = 4 },
        .admin = .{ .enabled = true, .bind = "::1", .port = ports[1] },
        .rate_limits = .{ .enabled = false },
        .accounting = .{ .enabled = true, .history_key_file = h.path("accounting-history.key") },
    });
    const p = try h.startTracker("soak", config);
    const api: t.Api = .{ .h = h, .port = ports[1], .token = token };
    try h.waitHealthy(p, api);
    const port_text = h.fmt("{d}", .{tracker_port});
    _ = try h.runOk(&.{ h.loadgen, "--port", port_text, "--requests", "32768", "--swarms", "2048", "--peers", "32768", "--window", "64", "--start", "0" }, 30_000);
    const fill = try p.memoryKib();
    _ = try h.runOk(&.{ h.loadgen, "--port", port_text, "--requests", "131072", "--swarms", "2048", "--peers", "32768", "--window", "64", "--start", "0" }, 30_000);
    const renew = try p.memoryKib();
    const allowed = @max(16 * 1024, fill.rss * 15 / 100);
    try t.check(renew.rss <= fill.rss + allowed, "tracker RSS did not plateau after established renewals: fill={d} KiB renew={d} KiB", .{ fill.rss, renew.rss });
    const text = try metrics(api);
    try t.check(t.contains(text, "zopentracker_swarms 2048"), "soak did not reach the configured swarm population", .{});
    try t.check(t.contains(text, "zopentracker_peers 32768"), "soak did not reach the configured peer population", .{});
    const shutdown = try api.postStatus("shutdown", "{}", "soak-shutdown");
    try t.check(shutdown.status == 202, "soak shutdown was not accepted", .{});
    try p.expectCleanExit(8000);
}
