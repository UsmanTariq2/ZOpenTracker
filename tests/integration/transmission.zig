//! `zig build interop-transmission`: a real Transmission client announces
//! over native-IPv6 HTTP and BEP 15 UDP. Skips without transmission-create
//! and transmission-cli. Ported from tests/transmission_interop.py.
const std = @import("std");
const t = @import("harness");

const Harness = t.Harness;

fn makeTorrent(h: *Harness, creator: []const u8, name: []const u8, url: []const u8) ![]const u8 {
    const payload = h.path(h.fmt("{s}.bin", .{name}));
    const line = h.fmt("{s}\n", .{name});
    const data = try h.gpa.alloc(u8, line.len * 1024);
    for (data, 0..) |*byte, index| byte.* = line[index % line.len];
    try h.writeFile(payload, data);
    const torrent = h.path(h.fmt("{s}.torrent", .{name}));
    _ = try h.runOk(&.{ creator, "--anonymize", "--tracker", url, "--outfile", torrent, payload }, 10_000);
    return torrent;
}

/// Runs the client until `metric` advances past its value in `previous`.
fn clientUntil(api: t.Api, client: []const u8, name: []const u8, torrent: []const u8, metric: []const u8, previous: []const u8) !void {
    const h = api.h;
    const before = t.metric(previous, metric) orelse 0;
    const p = try h.spawn(name, &.{
        client,                                      "--config-dir",   try h.mkdir(h.fmt("config-{s}", .{name})),
        "--no-portmap",                              "--no-blocklist", "--download-dir",
        try h.mkdir(h.fmt("download-{s}", .{name})), torrent,
    }, .{});
    defer p.stop(3000);
    const deadline = t.nowMs(h.io) + 15_000;
    while (t.nowMs(h.io) < deadline) {
        if (p.exited()) return t.fail("Transmission exited before {s} advanced", .{metric});
        if ((t.metric(try api.get("metrics"), metric) orelse 0) > before) {
            if (comptime !t.is_windows) {
                p.signal(.INT);
                _ = p.waitFor(5000);
            }
            return;
        }
        t.sleepMs(h.io, 200);
    }
    return t.fail("Transmission did not advance {s}", .{metric});
}

test "Transmission HTTP and UDP announces" {
    const h = try Harness.create("transmission");
    defer h.destroy();
    errdefer h.dumpLogs();
    const creator = try h.requireTool("transmission-create");
    const client = try h.requireTool("transmission-cli");
    const ports = try h.freePorts(2);
    const tracker_port = ports[0];
    const token = try h.bootstrap(h.root, null);
    const config = h.path("zopentracker.json");
    try h.writeJson(config, .{
        .version = 2,
        .data = .{ .database_file = h.path("zopentracker.db") },
        .network = .{
            .mode = "ipv6_only",
            .bind = "::1",
            .tracker_tcp_port = tracker_port,
            .tracker_udp_port = tracker_port,
            .tcp_backlog = 128,
            .max_connections = 64,
            .header_timeout_seconds = 3,
            .write_timeout_seconds = 3,
            .shutdown_grace_seconds = 5,
        },
        .tracker_tcp = .{ .transport = "plaintext" },
        .tracker = .{
            .shards = 16,
            .max_swarms = 100,
            .max_peers = 100,
            .max_peers_per_swarm = 50,
            .max_numwant = 50,
            .announce_interval_seconds = 120,
            .peer_timeout_seconds = 240,
            .empty_swarm_timeout_seconds = 600,
            .auto_register_public = true,
        },
        .private = .{ .enabled = false },
        .udp = .{ .connection_slice_seconds = 60, .workers = 2 },
        .admin = .{ .enabled = true, .bind = "::1", .port = ports[1] },
        .rate_limits = .{ .enabled = false },
        .accounting = .{ .enabled = true, .history_key_file = h.path("accounting-history.key") },
    });
    const http_torrent = try makeTorrent(h, creator, "http-client", h.fmt("http://[::1]:{d}/announce", .{tracker_port}));
    const udp_torrent = try makeTorrent(h, creator, "udp-client", h.fmt("udp://[::1]:{d}/announce", .{tracker_port}));
    const p = try h.startTracker("tracker", config);
    const api: t.Api = .{ .h = h, .port = ports[1], .token = token };
    try h.waitHealthy(p, api);
    try clientUntil(api, client, "http-client", http_torrent, "zopentracker_http_requests_total", try api.get("metrics"));
    try clientUntil(api, client, "udp-client", udp_torrent, "zopentracker_udp_announces_total", try api.get("metrics"));
    try t.check((t.metric(try api.get("metrics"), "zopentracker_swarms") orelse 0) >= 2, "real clients did not create both swarms", .{});
    try t.apiShutdown(api, p, 8000);
}
