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
            \\# ZOpenTracker metrics
            \\
            \\# Total HTTP requests received
            \\zopentracker_http_requests_total {d}
            \\
            \\# HTTP requests that could not be processed
            \\zopentracker_http_failures_total {d}
            \\
            \\# TCP connections rejected because the connection limit was reached
            \\zopentracker_connection_rejected_total {d}
            \\
            \\# Public full-scrape requests accepted
            \\zopentracker_full_scrapes_total {d}
            \\
            \\# Full-scrape requests rejected because the concurrency limit was reached
            \\zopentracker_full_scrape_rejected_total {d}
            \\
            \\# Policy reloads completed successfully
            \\zopentracker_reload_success_total {d}
            \\
            \\# Policy reloads that failed
            \\zopentracker_reload_failure_total {d}
            \\
            \\# Announces rejected because a tracker or swarm capacity limit was reached
            \\zopentracker_capacity_rejected_total {d}
            \\
            \\# Persistence snapshots that failed
            \\zopentracker_snapshot_failure_total {d}
            \\
            \\# UDP connect requests received
            \\zopentracker_udp_connects_total {d}
            \\
            \\# UDP announce requests received
            \\zopentracker_udp_announces_total {d}
            \\
            \\# UDP scrape requests received
            \\zopentracker_udp_scrapes_total {d}
            \\
            \\# UDP packets that could not be processed
            \\zopentracker_udp_errors_total {d}
            \\
            \\# HTTP and UDP requests rejected by the rate limiter
            \\zopentracker_rate_limited_total {d}
            \\
            \\# Swarms currently held in memory
            \\zopentracker_swarms {d}
            \\
            \\# Peers currently held in memory
            \\zopentracker_peers {d}
            \\
            \\# Tracker TCP connections currently active
            \\zopentracker_active_connections {d}
            \\
            \\# Service readiness: 1 is ready, 0 is not ready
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
            \\# ZOpenTracker statistics
            \\
            \\# Build and uptime
            \\# Running ZOpenTracker version
            \\zopentracker_version_info{{version="{s}"}} 1
            \\# Uptime: {d}d {d}h {d}m {d}s
            \\# Exact process uptime in seconds
            \\zopentracker_uptime_seconds {d}
            \\
            \\# Request activity
            \\# HTTP announce requests received
            \\zopentracker_http_announces_total {d}
            \\# HTTP scrape requests received
            \\zopentracker_http_scrapes_total {d}
            \\# HTTP announces per second during the last completed sample interval
            \\zopentracker_http_announces_per_second {d}
            \\# UDP announces per second during the last completed sample interval
            \\zopentracker_udp_announces_per_second {d}
            \\
            \\# Swarm population
            \\# Peers currently reporting that they have the complete torrent
            \\zopentracker_seeds {d}
            \\# Peers currently reporting that they are still downloading
            \\zopentracker_leechers {d}
            \\
            \\# Capacity limits
            \\# Configured maximum number of swarms
            \\zopentracker_max_swarms {d}
            \\# Configured maximum number of peers across all swarms
            \\zopentracker_max_peers {d}
            \\# Configured maximum number of simultaneous TCP connections
            \\zopentracker_max_connections {d}
            \\# Configured maximum number of peers in one swarm
            \\zopentracker_max_peers_per_swarm {d}
            \\# Public full-scrape responses currently being generated
            \\zopentracker_active_full_scrapes {d}
            \\# Configured maximum number of concurrent full scrapes
            \\zopentracker_max_full_scrapes {d}
            \\
            \\# Workers
            \\# Configured TCP worker count
            \\zopentracker_tcp_workers {d}
            \\# Configured UDP worker count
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
    const metrics_heading = std.mem.indexOf(
        u8,
        rendered,
        "# ZOpenTracker metrics",
    ).?;
    const statistics_heading = std.mem.indexOf(
        u8,
        rendered,
        "# ZOpenTracker statistics",
    ).?;
    try std.testing.expect(metrics_heading < statistics_heading);
    try std.testing.expect(std.mem.indexOf(
        u8,
        rendered,
        "zopentracker_ready 1\n\n\n# ZOpenTracker statistics\n\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "# TYPE ") == null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        rendered,
        "# Total HTTP requests received\nzopentracker_http_requests_total 11\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        rendered,
        "# Service readiness: 1 is ready, 0 is not ready\nzopentracker_ready 1\n",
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
