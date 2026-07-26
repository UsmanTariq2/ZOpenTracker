const std = @import("std");

pub const NetworkMode = enum {
    dual_stack,
    ipv6_only,
};

pub const FullScrape = struct {
    enabled: bool = false,
    max_concurrent: u16 = 1,
    max_entries: usize = 1_000_000,
    max_response_bytes: usize = 128 * 1024 * 1024,
};

pub const Network = struct {
    mode: NetworkMode = .dual_stack,
    bind: []const u8 = "::",
    http_port: u16 = 6969,
    udp_port: u16 = 6969,
    tcp_backlog: u31 = 4096,
    tcp_workers: u16 = 0,
    max_connections: usize = 50_000,
    header_timeout_seconds: u32 = 10,
    write_timeout_seconds: u32 = 10,
    shutdown_grace_seconds: u32 = 20,
};

pub const Tracker = struct {
    shards: usize = 1024,
    max_swarms: usize = 2_000_000,
    max_peers: usize = 20_000_000,
    max_peers_per_swarm: usize = 200_000,
    max_numwant: u16 = 200,
    announce_interval_seconds: u32 = 1800,
    peer_timeout_seconds: u64 = 2700,
    empty_swarm_timeout_seconds: u64 = 86_400,
    auto_register_public: bool = true,
    full_scrape: FullScrape = .{},
};

pub const Private = struct {
    enabled: bool = false,
    credentials_file: ?[]const u8 = null,
    policy_file: ?[]const u8 = null,
    allow_udp_bep41_announce: bool = true,
};

pub const Udp = struct {
    connection_secret_file: ?[]const u8 = null,
    connection_slice_seconds: u64 = 60,
    workers: u16 = 0,
    receive_buffer_bytes: u32 = 4 * 1024 * 1024,
    send_buffer_bytes: u32 = 4 * 1024 * 1024,
};

pub const Admin = struct {
    enabled: bool = true,
    bind: []const u8 = "::1",
    port: u16 = 9090,
    shutdown_enabled: bool = false,
    reload_enabled: bool = false,
};

pub const Persistence = struct {
    enabled: bool = false,
    snapshot_file: []const u8 = "zopentracker.state",
    interval_seconds: u64 = 300,
};

pub const RateLimits = struct {
    enabled: bool = true,
    requests_per_second: u32 = 20,
    burst: u32 = 80,
    max_prefixes: usize = 100_000,
};

pub const Config = struct {
    version: u16 = 1,
    network: Network = .{},
    tracker: Tracker = .{},
    private: Private = .{},
    udp: Udp = .{},
    admin: Admin = .{},
    persistence: Persistence = .{},
    rate_limits: RateLimits = .{},

    pub fn validate(self: Config) !void {
        if (self.version != 1) return error.UnsupportedVersion;
        if (self.network.http_port == 0 or self.network.udp_port == 0)
            return error.InvalidTrackerPort;
        _ = std.Io.net.IpAddress.parseIp6(
            self.network.bind,
            self.network.http_port,
        ) catch return error.InvalidTrackerBind;
        if (!std.mem.eql(u8, self.network.bind, "::") and self.network.mode == .dual_stack)
            return error.DualStackRequiresWildcard;
        if (!std.math.isPowerOfTwo(self.tracker.shards) or
            self.tracker.shards < 4 or
            self.tracker.shards > 65_536)
            return error.InvalidShardCount;
        if (self.network.tcp_backlog == 0 or
            self.network.tcp_backlog > 65_535 or
            self.network.tcp_workers > 64 or
            self.network.max_connections == 0 or
            self.network.header_timeout_seconds == 0 or
            self.network.write_timeout_seconds == 0 or
            self.network.shutdown_grace_seconds == 0)
            return error.InvalidNetworkLimit;
        if (self.network.tcp_workers != 0 and
            self.network.tcp_workers > self.network.max_connections)
            return error.InvalidNetworkLimit;
        if (self.network.header_timeout_seconds > self.network.shutdown_grace_seconds or
            self.network.write_timeout_seconds > self.network.shutdown_grace_seconds)
            return error.ShutdownDeadlineTooShort;
        if (self.tracker.max_swarms == 0 or
            self.tracker.max_peers == 0 or
            self.tracker.max_peers_per_swarm == 0)
            return error.InvalidCapacity;
        if (self.tracker.max_numwant == 0 or self.tracker.max_numwant > 200)
            return error.InvalidNumwant;
        if (self.tracker.full_scrape.max_concurrent == 0 or
            self.tracker.full_scrape.max_entries == 0 or
            self.tracker.full_scrape.max_response_bytes < 1024)
            return error.InvalidFullScrapeLimit;
        if (self.tracker.announce_interval_seconds == 0 or
            self.tracker.peer_timeout_seconds == 0 or
            self.tracker.empty_swarm_timeout_seconds == 0)
            return error.InvalidTimeout;
        if (self.tracker.peer_timeout_seconds < self.tracker.announce_interval_seconds)
            return error.PeerTimeoutTooShort;
        if (self.private.enabled and
            (self.private.credentials_file == null or self.private.policy_file == null))
            return error.MissingPrivateFiles;
        if (!self.private.enabled and self.private.credentials_file != null)
            return error.CredentialsRequirePrivateMode;
        if (self.udp.connection_slice_seconds < 10 or self.udp.connection_slice_seconds > 600)
            return error.InvalidConnectionSlice;
        if (self.udp.workers > 64)
            return error.InvalidUdpWorkers;
        if (self.udp.receive_buffer_bytes < 64 * 1024 or
            self.udp.receive_buffer_bytes > 64 * 1024 * 1024 or
            self.udp.send_buffer_bytes < 64 * 1024 or
            self.udp.send_buffer_bytes > 64 * 1024 * 1024)
            return error.InvalidUdpBuffer;
        if (self.persistence.enabled and self.persistence.interval_seconds < 10)
            return error.InvalidPersistenceInterval;
        if (self.persistence.enabled and self.persistence.snapshot_file.len == 0)
            return error.InvalidSnapshotPath;
        if (self.admin.enabled) {
            if (self.admin.port == 0 or self.admin.port == self.network.http_port)
                return error.InvalidAdminPort;
            _ = std.Io.net.IpAddress.parseIp6(
                self.admin.bind,
                self.admin.port,
            ) catch return error.InvalidAdminBind;
            if (!std.mem.eql(u8, self.admin.bind, "::1"))
                return error.UnprotectedAdminBind;
        } else if (self.admin.shutdown_enabled or self.admin.reload_enabled) {
            return error.DisabledAdminControl;
        }
        if (self.admin.reload_enabled and self.private.policy_file == null)
            return error.ReloadRequiresPolicyFile;
        if (self.rate_limits.enabled and
            (self.rate_limits.requests_per_second == 0 or
                self.rate_limits.burst < self.rate_limits.requests_per_second or
                self.rate_limits.max_prefixes == 0))
            return error.InvalidRateLimit;
    }
};

pub fn resolveUdpWorkers(configured: u16, cpu_count: usize) u16 {
    if (configured != 0) return configured;
    return @intCast(@min(@max(cpu_count, 1), 8));
}

pub fn resolveTcpWorkers(
    configured: u16,
    cpu_count: usize,
    max_connections: usize,
) u16 {
    if (configured != 0) return configured;
    return @intCast(@min(@min(@max(cpu_count, 1), 8), max_connections));
}

pub fn load(io: std.Io, allocator: std.mem.Allocator, path: []const u8) !Config {
    const bytes = try std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(1024 * 1024));
    defer allocator.free(bytes);
    const config = try std.json.parseFromSliceLeaky(Config, allocator, bytes, .{
        .ignore_unknown_fields = false,
        .duplicate_field_behavior = .@"error",
        .allocate = .alloc_always,
    });
    try config.validate();
    return config;
}

test "UDP worker auto mode is bounded and explicit values are preserved" {
    try std.testing.expectEqual(@as(u16, 1), resolveUdpWorkers(0, 0));
    try std.testing.expectEqual(@as(u16, 4), resolveUdpWorkers(0, 4));
    try std.testing.expectEqual(@as(u16, 8), resolveUdpWorkers(0, 64));
    try std.testing.expectEqual(@as(u16, 32), resolveUdpWorkers(32, 2));
}

test "TCP worker auto mode is bounded by CPUs, eight, and connection capacity" {
    try std.testing.expectEqual(@as(u16, 1), resolveTcpWorkers(0, 0, 50_000));
    try std.testing.expectEqual(@as(u16, 4), resolveTcpWorkers(0, 4, 50_000));
    try std.testing.expectEqual(@as(u16, 8), resolveTcpWorkers(0, 64, 50_000));
    try std.testing.expectEqual(@as(u16, 3), resolveTcpWorkers(0, 64, 3));
    try std.testing.expectEqual(@as(u16, 32), resolveTcpWorkers(32, 2, 64));
}

test "configuration rejects ambiguous dual-stack bind and unknown fields" {
    const valid =
        \\{"version":1,"network":{"mode":"dual_stack","bind":"::","http_port":6969,"udp_port":6969,"tcp_backlog":128}}
    ;
    const config = try std.json.parseFromSliceLeaky(Config, std.testing.allocator, valid, .{});
    defer {
        // The test allocator owns no strings here because all values reference
        // the input slice.
    }
    try config.validate();

    var bad = config;
    bad.network.bind = "2001:db8::1";
    try std.testing.expectError(error.DualStackRequiresWildcard, bad.validate());
}

test "configuration rejects unsafe admin and impossible shutdown bounds" {
    var config: Config = .{};
    config.admin.bind = "2001:db8::1";
    try std.testing.expectError(error.UnprotectedAdminBind, config.validate());

    config.admin.bind = "::1";
    config.network.shutdown_grace_seconds = 5;
    config.network.write_timeout_seconds = 6;
    try std.testing.expectError(error.ShutdownDeadlineTooShort, config.validate());

    config.network.write_timeout_seconds = 5;
    config.network.header_timeout_seconds = 5;
    config.admin.reload_enabled = true;
    try std.testing.expectError(error.ReloadRequiresPolicyFile, config.validate());
}

test "public policy file does not require private credentials" {
    var config: Config = .{};
    config.private.policy_file = "torrents.json";
    try config.validate();
    config.private.credentials_file = "credentials.json";
    try std.testing.expectError(
        error.CredentialsRequirePrivateMode,
        config.validate(),
    );
}

test "per-swarm peer capacity must be nonzero" {
    var config: Config = .{};
    config.tracker.max_peers_per_swarm = 0;
    try std.testing.expectError(error.InvalidCapacity, config.validate());

    config.tracker.max_peers = 10;
    config.tracker.max_peers_per_swarm = 11;
    try config.validate();
}

test "shard and listen backlog startup resources are bounded" {
    var config: Config = .{};
    config.tracker.shards = 131_072;
    try std.testing.expectError(error.InvalidShardCount, config.validate());

    config.tracker.shards = 1024;
    config.network.tcp_backlog = 0;
    try std.testing.expectError(error.InvalidNetworkLimit, config.validate());
    config.network.tcp_backlog = 65_536;
    try std.testing.expectError(error.InvalidNetworkLimit, config.validate());
    config.network.tcp_backlog = 65_535;
    try config.validate();
}

test "UDP kernel buffer requests are bounded" {
    var config: Config = .{};
    config.udp.receive_buffer_bytes = 65_535;
    try std.testing.expectError(error.InvalidUdpBuffer, config.validate());
    config.udp.receive_buffer_bytes = 64 * 1024;
    config.udp.send_buffer_bytes = 64 * 1024 * 1024 + 1;
    try std.testing.expectError(error.InvalidUdpBuffer, config.validate());
    config.udp.send_buffer_bytes = 64 * 1024 * 1024;
    try config.validate();
}
