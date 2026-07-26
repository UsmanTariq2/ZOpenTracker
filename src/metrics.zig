const std = @import("std");
const builtin = @import("builtin");
const version = @import("version.zig");

pub const Snapshot = struct {
    uptime_seconds: u64,
    swarms: usize,
    peers: usize,
    seeds: usize,
    active_connections: usize,
    active_full_scrapes: usize,
    max_swarms: usize,
    max_peers: usize,
    max_connections: usize,
    max_peers_per_swarm: usize,
    max_full_scrapes: usize,
    tcp_workers: usize,
    udp_workers: usize,
    ready: bool,
};

pub const Metrics = struct {
    http_requests: std.atomic.Value(u64) = .init(0),
    http_announces: std.atomic.Value(u64) = .init(0),
    http_scrapes: std.atomic.Value(u64) = .init(0),
    http_failures: std.atomic.Value(u64) = .init(0),
    connection_rejected: std.atomic.Value(u64) = .init(0),
    full_scrapes: std.atomic.Value(u64) = .init(0),
    full_scrape_rejected: std.atomic.Value(u64) = .init(0),
    reload_success: std.atomic.Value(u64) = .init(0),
    reload_failure: std.atomic.Value(u64) = .init(0),
    capacity_rejected: std.atomic.Value(u64) = .init(0),
    snapshot_failure: std.atomic.Value(u64) = .init(0),
    udp_connects: std.atomic.Value(u64) = .init(0),
    udp_announces: std.atomic.Value(u64) = .init(0),
    udp_scrapes: std.atomic.Value(u64) = .init(0),
    udp_errors: std.atomic.Value(u64) = .init(0),
    rate_limited: std.atomic.Value(u64) = .init(0),
    http_announce_rate: std.atomic.Value(u64) = .init(0),
    udp_announce_rate: std.atomic.Value(u64) = .init(0),

    pub fn render(
        self: *const Metrics,
        out: []u8,
        snapshot: Snapshot,
    ) ![]const u8 {
        const seeds = @min(snapshot.seeds, snapshot.peers);
        const prefix = try std.fmt.bufPrint(out,
            \\# TYPE zopentracker_build_info gauge
            \\zopentracker_build_info{{version="{s}",zig_version="{s}",os="{s}",arch="{s}",optimize="{s}"}} 1
            \\# TYPE zopentracker_process_uptime_seconds gauge
            \\zopentracker_process_uptime_seconds {d}
            \\# TYPE zopentracker_http_requests_total counter
            \\zopentracker_http_requests_total {d}
            \\# TYPE zopentracker_http_announces_total counter
            \\zopentracker_http_announces_total {d}
            \\# TYPE zopentracker_http_scrapes_total counter
            \\zopentracker_http_scrapes_total {d}
            \\# TYPE zopentracker_http_failures_total counter
            \\zopentracker_http_failures_total {d}
            \\# TYPE zopentracker_connection_rejected_total counter
            \\zopentracker_connection_rejected_total {d}
            \\# TYPE zopentracker_full_scrapes_total counter
            \\zopentracker_full_scrapes_total {d}
            \\# TYPE zopentracker_full_scrape_rejected_total counter
            \\zopentracker_full_scrape_rejected_total {d}
            \\# TYPE zopentracker_reload_success_total counter
            \\zopentracker_reload_success_total {d}
            \\# TYPE zopentracker_reload_failure_total counter
            \\zopentracker_reload_failure_total {d}
            \\# TYPE zopentracker_capacity_rejected_total counter
            \\zopentracker_capacity_rejected_total {d}
            \\# TYPE zopentracker_snapshot_failure_total counter
            \\zopentracker_snapshot_failure_total {d}
            \\# TYPE zopentracker_udp_connects_total counter
            \\zopentracker_udp_connects_total {d}
            \\# TYPE zopentracker_udp_announces_total counter
            \\zopentracker_udp_announces_total {d}
            \\# TYPE zopentracker_udp_scrapes_total counter
            \\zopentracker_udp_scrapes_total {d}
            \\# TYPE zopentracker_udp_errors_total counter
            \\zopentracker_udp_errors_total {d}
            \\# TYPE zopentracker_rate_limited_total counter
            \\zopentracker_rate_limited_total {d}
        , .{
            version.string,
            builtin.zig_version_string,
            @tagName(builtin.os.tag),
            @tagName(builtin.cpu.arch),
            @tagName(builtin.mode),
            snapshot.uptime_seconds,
            self.http_requests.load(.monotonic),
            self.http_announces.load(.monotonic),
            self.http_scrapes.load(.monotonic),
            self.http_failures.load(.monotonic),
            self.connection_rejected.load(.monotonic),
            self.full_scrapes.load(.monotonic),
            self.full_scrape_rejected.load(.monotonic),
            self.reload_success.load(.monotonic),
            self.reload_failure.load(.monotonic),
            self.capacity_rejected.load(.monotonic),
            self.snapshot_failure.load(.monotonic),
            self.udp_connects.load(.monotonic),
            self.udp_announces.load(.monotonic),
            self.udp_scrapes.load(.monotonic),
            self.udp_errors.load(.monotonic),
            self.rate_limited.load(.monotonic),
        });
        const suffix = try std.fmt.bufPrint(out[prefix.len..],
            \\# TYPE zopentracker_http_announce_rate_per_second gauge
            \\zopentracker_http_announce_rate_per_second {d}
            \\# TYPE zopentracker_udp_announce_rate_per_second gauge
            \\zopentracker_udp_announce_rate_per_second {d}
            \\# TYPE zopentracker_swarms gauge
            \\zopentracker_swarms {d}
            \\# TYPE zopentracker_swarm_capacity gauge
            \\zopentracker_swarm_capacity {d}
            \\# TYPE zopentracker_peers gauge
            \\zopentracker_peers {d}
            \\# TYPE zopentracker_peer_capacity gauge
            \\zopentracker_peer_capacity {d}
            \\# TYPE zopentracker_seeds gauge
            \\zopentracker_seeds {d}
            \\# TYPE zopentracker_leechers gauge
            \\zopentracker_leechers {d}
            \\# TYPE zopentracker_active_connections gauge
            \\zopentracker_active_connections {d}
            \\# TYPE zopentracker_connection_capacity gauge
            \\zopentracker_connection_capacity {d}
            \\# TYPE zopentracker_peer_per_swarm_capacity gauge
            \\zopentracker_peer_per_swarm_capacity {d}
            \\# TYPE zopentracker_active_full_scrapes gauge
            \\zopentracker_active_full_scrapes {d}
            \\# TYPE zopentracker_full_scrape_capacity gauge
            \\zopentracker_full_scrape_capacity {d}
            \\# TYPE zopentracker_tcp_workers gauge
            \\zopentracker_tcp_workers {d}
            \\# TYPE zopentracker_udp_workers gauge
            \\zopentracker_udp_workers {d}
            \\# TYPE zopentracker_ready gauge
            \\zopentracker_ready {d}
            \\
        , .{
            self.http_announce_rate.load(.monotonic),
            self.udp_announce_rate.load(.monotonic),
            snapshot.swarms,
            snapshot.max_swarms,
            snapshot.peers,
            snapshot.max_peers,
            seeds,
            snapshot.peers - seeds,
            snapshot.active_connections,
            snapshot.max_connections,
            snapshot.max_peers_per_swarm,
            snapshot.active_full_scrapes,
            snapshot.max_full_scrapes,
            snapshot.tcp_workers,
            snapshot.udp_workers,
            @intFromBool(snapshot.ready),
        });
        return out[0 .. prefix.len + suffix.len];
    }
};

test "metrics schema has bounded labels and no attacker values" {
    var metrics: Metrics = .{};
    _ = metrics.http_requests.fetchAdd(11, .monotonic);
    _ = metrics.http_announces.fetchAdd(12, .monotonic);
    _ = metrics.http_scrapes.fetchAdd(13, .monotonic);
    _ = metrics.udp_announces.fetchAdd(22, .monotonic);
    _ = metrics.capacity_rejected.fetchAdd(33, .monotonic);
    metrics.http_announce_rate.store(7, .monotonic);
    metrics.udp_announce_rate.store(8, .monotonic);
    const snapshot: Snapshot = .{
        .uptime_seconds = 9,
        .swarms = 44,
        .peers = 55,
        .seeds = 21,
        .active_connections = 66,
        .active_full_scrapes = 2,
        .max_swarms = 100,
        .max_peers = 200,
        .max_connections = 300,
        .max_peers_per_swarm = 40,
        .max_full_scrapes = 3,
        .tcp_workers = 4,
        .udp_workers = 5,
        .ready = true,
    };
    var output: [8192]u8 = undefined;
    const rendered = try metrics.render(&output, snapshot);

    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, rendered, "{"));
    try std.testing.expect(std.mem.indexOf(u8, rendered, "zopentracker_build_info{version=") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "info_hash") == null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "passkey") == null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "peer_id") == null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "address") == null);
    for ([_][]const u8{
        "zopentracker_process_uptime_seconds 9\n",
        "zopentracker_http_requests_total 11\n",
        "zopentracker_http_announces_total 12\n",
        "zopentracker_http_scrapes_total 13\n",
        "zopentracker_udp_announces_total 22\n",
        "zopentracker_capacity_rejected_total 33\n",
        "zopentracker_http_announce_rate_per_second 7\n",
        "zopentracker_udp_announce_rate_per_second 8\n",
        "zopentracker_swarms 44\n",
        "zopentracker_swarm_capacity 100\n",
        "zopentracker_peers 55\n",
        "zopentracker_peer_capacity 200\n",
        "zopentracker_seeds 21\n",
        "zopentracker_leechers 34\n",
        "zopentracker_active_connections 66\n",
        "zopentracker_connection_capacity 300\n",
        "zopentracker_peer_per_swarm_capacity 40\n",
        "zopentracker_active_full_scrapes 2\n",
        "zopentracker_full_scrape_capacity 3\n",
        "zopentracker_tcp_workers 4\n",
        "zopentracker_udp_workers 5\n",
        "zopentracker_ready 1\n",
    }) |fixture|
        try std.testing.expect(std.mem.indexOf(u8, rendered, fixture) != null);

    var too_small: [64]u8 = undefined;
    try std.testing.expectError(
        error.NoSpaceLeft,
        metrics.render(&too_small, snapshot),
    );
}
