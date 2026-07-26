const std = @import("std");

pub const Metrics = struct {
    http_requests: std.atomic.Value(u64) = .init(0),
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

    pub fn render(
        self: *const Metrics,
        out: []u8,
        swarms: usize,
        peers: usize,
        active_connections: usize,
        ready: bool,
    ) ![]const u8 {
        return std.fmt.bufPrint(out,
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
            swarms,
            peers,
            active_connections,
            @intFromBool(ready),
        });
    }
};

test "metrics schema has fixed names and no labels or attacker values" {
    var metrics: Metrics = .{};
    _ = metrics.http_requests.fetchAdd(11, .monotonic);
    _ = metrics.udp_announces.fetchAdd(22, .monotonic);
    _ = metrics.capacity_rejected.fetchAdd(33, .monotonic);
    var output: [4096]u8 = undefined;
    const rendered = try metrics.render(&output, 44, 55, 66, true);

    try std.testing.expect(std.mem.indexOf(u8, rendered, "{") == null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "info_hash") == null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "passkey") == null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "peer_id") == null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "address") == null);
    for ([_][]const u8{
        "zopentracker_http_requests_total 11\n",
        "zopentracker_udp_announces_total 22\n",
        "zopentracker_capacity_rejected_total 33\n",
        "zopentracker_swarms 44\n",
        "zopentracker_peers 55\n",
        "zopentracker_active_connections 66\n",
        "zopentracker_ready 1\n",
    }) |fixture|
        try std.testing.expect(std.mem.indexOf(u8, rendered, fixture) != null);

    var too_small: [64]u8 = undefined;
    try std.testing.expectError(
        error.NoSpaceLeft,
        metrics.render(&too_small, 0, 0, 0, false),
    );
}
