const std = @import("std");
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
        const uptime_days = snapshot.uptime_seconds / 86_400;
        const uptime_hours = (snapshot.uptime_seconds / 3_600) % 24;
        const uptime_minutes = (snapshot.uptime_seconds / 60) % 60;
        const uptime_seconds = snapshot.uptime_seconds % 60;
        const prefix = try std.fmt.bufPrint(out,
            \\# ZOpenTracker original metrics
            \\
            \\# TYPE zopentracker_http_requests_total counter
            \\zopentracker_http_requests_total {d}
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
            \\# TYPE zopentracker_swarms gauge
            \\zopentracker_swarms {d}
            \\# TYPE zopentracker_peers gauge
            \\zopentracker_peers {d}
            \\# TYPE zopentracker_active_connections gauge
            \\zopentracker_active_connections {d}
            \\# TYPE zopentracker_ready gauge
            \\zopentracker_ready {d}
            \\
            \\
            \\
        , .{
            self.http_requests.load(.monotonic),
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
            snapshot.swarms,
            snapshot.peers,
            snapshot.active_connections,
            @intFromBool(snapshot.ready),
        });
        const suffix = try std.fmt.bufPrint(out[prefix.len..],
            \\# ZOpenTracker enhanced overall statistics
            \\
            \\# Build and uptime
            \\# TYPE zopentracker_version_info gauge
            \\zopentracker_version_info{{version="{s}"}} 1
            \\# Uptime: {d}d {d}h {d}m {d}s
            \\# TYPE zopentracker_uptime_seconds gauge
            \\zopentracker_uptime_seconds {d}
            \\
            \\# Request activity
            \\# TYPE zopentracker_http_announces_total counter
            \\zopentracker_http_announces_total {d}
            \\# TYPE zopentracker_http_scrapes_total counter
            \\zopentracker_http_scrapes_total {d}
            \\# TYPE zopentracker_http_announces_per_second gauge
            \\zopentracker_http_announces_per_second {d}
            \\# TYPE zopentracker_udp_announces_per_second gauge
            \\zopentracker_udp_announces_per_second {d}
            \\
            \\# Swarm population
            \\# TYPE zopentracker_seeds gauge
            \\zopentracker_seeds {d}
            \\# TYPE zopentracker_leechers gauge
            \\zopentracker_leechers {d}
            \\
            \\# Capacity limits
            \\# TYPE zopentracker_max_swarms gauge
            \\zopentracker_max_swarms {d}
            \\# TYPE zopentracker_max_peers gauge
            \\zopentracker_max_peers {d}
            \\# TYPE zopentracker_max_connections gauge
            \\zopentracker_max_connections {d}
            \\# TYPE zopentracker_max_peers_per_swarm gauge
            \\zopentracker_max_peers_per_swarm {d}
            \\# TYPE zopentracker_active_full_scrapes gauge
            \\zopentracker_active_full_scrapes {d}
            \\# TYPE zopentracker_max_full_scrapes gauge
            \\zopentracker_max_full_scrapes {d}
            \\
            \\# Workers
            \\# TYPE zopentracker_tcp_workers gauge
            \\zopentracker_tcp_workers {d}
            \\# TYPE zopentracker_udp_workers gauge
            \\zopentracker_udp_workers {d}
            \\
        , .{
            version.string,
            uptime_days,
            uptime_hours,
            uptime_minutes,
            uptime_seconds,
            snapshot.uptime_seconds,
            self.http_announces.load(.monotonic),
            self.http_scrapes.load(.monotonic),
            self.http_announce_rate.load(.monotonic),
            self.udp_announce_rate.load(.monotonic),
            seeds,
            snapshot.peers - seeds,
            snapshot.max_swarms,
            snapshot.max_peers,
            snapshot.max_connections,
            snapshot.max_peers_per_swarm,
            snapshot.active_full_scrapes,
            snapshot.max_full_scrapes,
            snapshot.tcp_workers,
            snapshot.udp_workers,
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
        .uptime_seconds = 34_571_529,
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
    const original_heading = std.mem.indexOf(
        u8,
        rendered,
        "# ZOpenTracker original metrics",
    ).?;
    const enhanced_heading = std.mem.indexOf(
        u8,
        rendered,
        "# ZOpenTracker enhanced overall statistics",
    ).?;
    try std.testing.expect(original_heading < enhanced_heading);
    try std.testing.expect(std.mem.indexOf(
        u8,
        rendered,
        "zopentracker_ready 1\n\n\n# ZOpenTracker enhanced overall statistics\n\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "zopentracker_version_info{version=") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "info_hash") == null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "passkey") == null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "peer_id") == null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "address") == null);
    for ([_][]const u8{
        "zopentracker_http_requests_total 11\n",
        "zopentracker_capacity_rejected_total 33\n",
        "zopentracker_udp_announces_total 22\n",
        "zopentracker_swarms 44\n",
        "zopentracker_peers 55\n",
        "zopentracker_active_connections 66\n",
        "zopentracker_ready 1\n",
        "# Uptime: 400d 3h 12m 9s\n",
        "zopentracker_uptime_seconds 34571529\n",
        "zopentracker_http_announces_total 12\n",
        "zopentracker_http_scrapes_total 13\n",
        "zopentracker_http_announces_per_second 7\n",
        "zopentracker_udp_announces_per_second 8\n",
        "zopentracker_seeds 21\n",
        "zopentracker_leechers 34\n",
        "zopentracker_max_swarms 100\n",
        "zopentracker_max_peers 200\n",
        "zopentracker_max_connections 300\n",
        "zopentracker_max_peers_per_swarm 40\n",
        "zopentracker_active_full_scrapes 2\n",
        "zopentracker_max_full_scrapes 3\n",
        "zopentracker_tcp_workers 4\n",
        "zopentracker_udp_workers 5\n",
    }) |fixture|
        try std.testing.expect(std.mem.indexOf(u8, rendered, fixture) != null);

    var too_small: [64]u8 = undefined;
    try std.testing.expectError(
        error.NoSpaceLeft,
        metrics.render(&too_small, snapshot),
    );
}
