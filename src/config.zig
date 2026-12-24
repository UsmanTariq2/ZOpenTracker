const std = @import("std");
const locality = @import("core/locality.zig");
const mdns = @import("runtime/mdns.zig");
const session_max_endpoints: u8 = 4;

pub const NetworkMode = enum {
    dual_stack,
    ipv6_only,
};

/// HTTP/3 (QUIC) listener, active only in `-Dhttp3` builds and only when the
/// tracker TCP transport is TLS (it reuses that certificate). HTTPS stays
/// on TCP as the fallback; responses there advertise h3 via Alt-Svc.
pub const Http3 = struct {
    enabled: bool = true,
    /// UDP port. Default: tracker_tcp_port when that differs from
    /// tracker_udp_port (BEP 15), else tracker_tcp_port + 1.
    port: ?u16 = null,
    max_connections: u16 = 64,
    /// QUIC idle timeout before a silent connection is dropped.
    idle_timeout_seconds: u32 = 30,
    /// Alt-Svc "ma" lifetime; 0 disables advertising (h3 still served).
    alt_svc_max_age_seconds: u32 = 86_400,
    /// Also serve remote management over HTTP/3 on UDP management.port.
    management: bool = true,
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
    tracker_tcp_port: u16 = 6969,
    tracker_udp_port: u16 = 6969,
    tcp_backlog: u31 = 4096,
    tcp_workers: u16 = 0,
    max_connections: usize = 50_000,
    header_timeout_seconds: u32 = 10,
    write_timeout_seconds: u32 = 10,
    shutdown_grace_seconds: u32 = 20,
};

pub const TcpTransport = enum {
    tls,
    plaintext,
};

pub const TlsMinimumVersion = enum {
    tls1_2,
    tls1_3,
};

pub const Tls = struct {
    certificate_chain_file: []const u8,
    private_key_file: []const u8,
    minimum_version: TlsMinimumVersion = .tls1_2,
    handshake_timeout_seconds: u32 = 5,
    /// Null follows the number of connections.
    max_concurrent_handshakes: ?usize = null,
    /// Use renewed certificate files without a restart or a request.
    auto_reload: bool = true,

    pub fn handshakes(self: Tls, connections: usize) usize {
        return self.max_concurrent_handshakes orelse @min(4096, connections);
    }
};

pub const TrackerTcp = struct {
    transport: TcpTransport = .tls,
    tls: ?Tls = null,
};

pub const Data = struct {
    database_file: []const u8 = "zopentracker.db",
    /// Upper bound of the database file. Reserves address space only.
    maximum_size_gib: u32 = 1024,
};

pub const Tracker = struct {
    shards: usize = 1024,
    max_swarms: usize = 2_000_000,
    max_peers: usize = 20_000_000,
    max_peers_per_swarm: usize = 200_000,
    max_sessions: usize = 20_000_000,
    max_sessions_per_swarm: usize = 200_000,
    max_endpoints_per_session: u8 = 4,
    max_endpoints_per_family: u8 = 2,
    max_numwant: u16 = 200,
    announce_interval_seconds: u32 = 1800,
    peer_timeout_seconds: u64 = 2700,
    empty_swarm_timeout_seconds: u64 = 86_400,
    auto_register_public: bool = true,
    full_scrape: FullScrape = .{},
};

pub const Private = struct {
    enabled: bool = false,
    allow_udp_bep41_announce: bool = false,
    allow_insecure_plaintext: bool = false,
};

/// How UDP workers share the tracker port (docs/udp-architecture.md).
pub const UdpSocketMode = enum {
    /// One socket for up to 8 workers, and one for every 4 if there are more
    /// (Linux; elsewhere always one).
    auto,
    /// One socket and receive queue for all workers (every platform).
    shared,
    /// One SO_REUSEPORT socket and receive queue per worker (Linux).
    reuseport,
};

/// How a UDP worker moves datagrams.
pub const UdpIoBackend = enum {
    /// The measured best available backend; see docs/udp-architecture.md.
    auto,
    /// io_uring: multishot recvmsg into a provided buffer ring (Linux).
    uring,
    /// recvmmsg + sendmmsg batches (Linux).
    mmsg,
    /// One recvfrom/sendto per datagram (every platform).
    blocking,
};

pub const Udp = struct {
    connection_secret_file: ?[]const u8 = null,
    connection_slice_seconds: u64 = 60,
    workers: u16 = 0,
    socket_mode: UdpSocketMode = .auto,
    io_backend: UdpIoBackend = .auto,
    /// Datagrams per recvmmsg/sendmmsg; 0 chooses automatically.
    receive_batch_size: u8 = 0,
    receive_buffer_bytes: u32 = 4 * 1024 * 1024,
    send_buffer_bytes: u32 = 4 * 1024 * 1024,
    /// Connect requests per second per source prefix (IPv4 /24, IPv6 /64)
    /// while `rate_limits` is enabled; 0 uses `rate_limits.burst`.
    connect_limit_per_prefix: u32 = 0,
    /// Ceiling on connect replies per second from all sources together
    /// while `rate_limits` is enabled; caps reflection. 0 chooses 100,000
    /// (5,000 in the embedded library).
    connect_replies_per_second: u32 = 0,
};

pub const Admin = struct {
    enabled: bool = true,
    bind: []const u8 = "::1",
    port: u16 = 9090,
};

pub const Management = struct {
    remote_enabled: bool = false,
    bind: []const u8 = "::",
    port: u16 = 9443,
    network_mode: NetworkMode = .dual_stack,
    tcp_backlog: u31 = 128,
    workers: u8 = 2,
    max_connections: usize = 64,
    header_timeout_seconds: u32 = 5,
    write_timeout_seconds: u32 = 5,
    requests_per_second: u32 = 10,
    burst: u32 = 40,
    max_source_prefixes: usize = 4096,
    principal_requests_per_second: u32 = 20,
    principal_burst: u32 = 80,
    max_principals: usize = 1024,
    tls: ?Tls = null,
};

pub const RateLimits = struct {
    enabled: bool = true,
    requests_per_second: u32 = 20,
    burst: u32 = 80,
    max_prefixes: usize = 100_000,
};

pub const Accounting = struct {
    enabled: bool = true,
    history_key_file: []const u8 = "accounting-history.key",
    queue_capacity: usize = 16_384,
    maximum_batch: usize = 4096,
    commit_interval_milliseconds: u32 = 5000,
    database_busy_timeout_milliseconds: u32 = 100,
    /// Null: 120, or the announce interval if that is shorter.
    seed_grace_seconds: ?u32 = null,
    wal_checkpoint_bytes: u64 = 64 * 1024 * 1024,
    wal_checkpoint_interval_seconds: u32 = 60,
};

pub const Reachability = struct {
    enabled: bool = false,
    queue_capacity_per_worker: usize = 64,
    workers: u8 = 2,
    connect_timeout_milliseconds: u32 = 1500,
    prefix_interval_seconds: u32 = 300,
    max_prefixes: usize = 16_384,
};

/// Support for company and home networks (docs/local-networks.md).
pub const LocalNetwork = struct {
    enabled: bool = false,
    /// Each site is a list of prefixes that can reach each other, such as
    /// ["fd12:3456:789a::/48", "2001:db8:1::/48"]. The tracker's own networks
    /// are added automatically.
    sites: []const []const []const u8 = &.{},
    /// Refuse public addresses that belong to no known network.
    restrict: bool = false,
    /// Answer for `<mdns_name>.local` on the local link (Linux).
    mdns: bool = false,
    mdns_name: []const u8 = "zopentracker",
    /// Use only these interfaces, by name; empty uses all suitable ones.
    interfaces: []const []const u8 = &.{},

    /// The settings that have no effect because `enabled` is false.
    /// `restrict` and `mdns` are refused then.
    pub fn ignored(self: LocalNetwork, buffer: *[64]u8) []const u8 {
        var writer: std.Io.Writer = .fixed(buffer);
        if (self.enabled) return "";
        const defaults: LocalNetwork = .{};
        for ([_][]const u8{ "sites", "interfaces", "mdns_name" }, [_]bool{
            self.sites.len != 0,
            self.interfaces.len != 0,
            !std.mem.eql(u8, self.mdns_name, defaults.mdns_name),
        }) |name, set| {
            if (set) writer.print("{s}{s}", .{ if (writer.end == 0) "" else ", ", name }) catch unreachable;
        }
        return writer.buffered();
    }
};

pub const Config = struct {
    version: u16,
    data: Data = .{},
    network: Network = .{},
    tracker_tcp: TrackerTcp = .{},
    http3: Http3 = .{},
    tracker: Tracker = .{},
    private: Private = .{},
    udp: Udp = .{},
    admin: Admin = .{},
    management: Management = .{},
    rate_limits: RateLimits = .{},
    accounting: Accounting = .{},
    reachability: Reachability = .{},
    local_network: LocalNetwork = .{},

    pub fn http3Active(self: Config) bool {
        return @import("transport_options").http3 and self.http3.enabled and self.tcpTransport() == .tls;
    }

    pub fn managementHttp3Active(self: Config) bool {
        return self.http3Active() and self.http3.management and
            self.management.remote_enabled;
    }

    pub fn http3Port(self: Config) u16 {
        if (self.http3.port) |port| return port;
        const tcp = self.trackerTcpPort();
        if (tcp != self.trackerUdpPort()) return tcp;
        return if (tcp == 65535) 65534 else tcp + 1;
    }

    pub fn announceWorkerCount(self: Config) usize {
        return @as(usize, self.network.tcp_workers) + self.udp.workers + @intFromBool(self.http3Active());
    }

    pub fn trackerTcpPort(self: Config) u16 {
        return self.network.tracker_tcp_port;
    }

    pub fn trackerUdpPort(self: Config) u16 {
        return self.network.tracker_udp_port;
    }

    pub fn tcpTransport(self: Config) TcpTransport {
        return self.tracker_tcp.transport;
    }

    pub fn seedGrace(self: Config) u32 {
        return self.accounting.seed_grace_seconds orelse @min(120, self.tracker.announce_interval_seconds);
    }

    pub fn validate(self: Config) !void {
        if (self.version != 2) return error.UnsupportedVersion;
        if (self.data.maximum_size_gib < 64 or self.data.maximum_size_gib > 8192)
            return error.InvalidDatabaseSizeLimit;
        if (self.trackerTcpPort() == 0 or self.trackerUdpPort() == 0)
            return error.InvalidTrackerPort;
        if (self.http3.enabled and self.tcpTransport() == .tls and
            (self.http3Port() == 0 or self.http3Port() == self.trackerUdpPort() or
                self.http3.max_connections == 0 or self.http3.max_connections > 256 or
                self.http3.idle_timeout_seconds == 0 or
                self.http3.idle_timeout_seconds > 600))
            return error.InvalidHttp3Config;
        if (self.http3.enabled and self.http3.management and
            self.tcpTransport() == .tls and self.management.remote_enabled and
            (self.management.port == self.trackerUdpPort() or
                self.management.port == self.http3Port()))
            return error.InvalidHttp3Config;
        _ = std.Io.net.IpAddress.parseIp6(
            self.network.bind,
            self.trackerTcpPort(),
        ) catch return error.InvalidTrackerBind;
        if (!std.mem.eql(u8, self.network.bind, "::") and self.network.mode == .dual_stack)
            return error.DualStackRequiresWildcard;
        if (!std.math.isPowerOfTwo(self.tracker.shards) or
            self.tracker.shards < 4 or
            self.tracker.shards > 65_536)
            return error.InvalidShardCount;
        if (self.network.tcp_backlog == 0 or
            self.network.tcp_backlog > 65_535 or
            self.network.tcp_workers > max_workers or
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
            self.tracker.max_peers_per_swarm == 0 or
            self.tracker.max_sessions == 0 or
            self.tracker.max_sessions_per_swarm == 0 or
            self.tracker.max_endpoints_per_session == 0 or
            self.tracker.max_endpoints_per_session >
                session_max_endpoints or
            self.tracker.max_endpoints_per_family == 0 or
            self.tracker.max_endpoints_per_family >
                self.tracker.max_endpoints_per_session or
            self.tracker.max_endpoints_per_family > 2)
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
        if (self.tcpTransport() == .tls) {
            const tls = self.tracker_tcp.tls orelse
                return error.MissingTlsConfiguration;
            if (tls.certificate_chain_file.len == 0 or
                tls.private_key_file.len == 0)
                return error.InvalidTlsPath;
            if (tls.handshake_timeout_seconds == 0 or
                tls.handshake_timeout_seconds >
                    self.network.shutdown_grace_seconds or
                tls.handshakes(self.network.max_connections) == 0 or
                tls.handshakes(self.network.max_connections) >
                    self.network.max_connections)
                return error.InvalidTlsLimit;
        } else if (self.tracker_tcp.tls != null) {
            return error.TlsFieldsRequireTlsTransport;
        }
        if (self.private.enabled and
            self.tcpTransport() == .plaintext and
            !self.private.allow_insecure_plaintext)
            return error.PrivatePlaintextRequiresAcknowledgement;
        if (self.udp.connection_slice_seconds < 10 or self.udp.connection_slice_seconds > 600)
            return error.InvalidConnectionSlice;
        if (self.udp.workers > max_workers)
            return error.InvalidUdpWorkers;
        const linux = @import("builtin").os.tag == .linux;
        if (self.udp.receive_batch_size > 16 or
            (self.udp.receive_batch_size > 1 and !linux))
            return error.InvalidUdpBatchSize;
        if (!linux and (self.udp.socket_mode == .reuseport or
            self.udp.io_backend == .uring or self.udp.io_backend == .mmsg))
            return error.UdpModeRequiresLinux;
        if (self.udp.receive_buffer_bytes < 64 * 1024 or
            self.udp.receive_buffer_bytes > 64 * 1024 * 1024 or
            self.udp.send_buffer_bytes < 64 * 1024 or
            self.udp.send_buffer_bytes > 64 * 1024 * 1024)
            return error.InvalidUdpBuffer;
        if (self.admin.enabled) {
            if (self.admin.port == 0 or self.admin.port == self.trackerTcpPort())
                return error.InvalidAdminPort;
            _ = std.Io.net.IpAddress.parseIp6(
                self.admin.bind,
                self.admin.port,
            ) catch return error.InvalidAdminBind;
            if (!std.mem.eql(u8, self.admin.bind, "::1"))
                return error.UnprotectedAdminBind;
        }
        if (self.management.remote_enabled) {
            if (self.management.port == 0 or
                self.management.port == self.trackerTcpPort() or
                (self.admin.enabled and
                    self.management.port == self.admin.port and
                    std.mem.eql(
                        u8,
                        self.management.bind,
                        self.admin.bind,
                    )))
                return error.InvalidManagementPort;
            _ = std.Io.net.IpAddress.parseIp6(
                self.management.bind,
                self.management.port,
            ) catch return error.InvalidManagementBind;
            if (!std.mem.eql(u8, self.management.bind, "::") and
                self.management.network_mode == .dual_stack)
                return error.ManagementDualStackRequiresWildcard;
            if (self.management.tcp_backlog == 0 or
                self.management.tcp_backlog > 4096 or
                self.management.workers == 0 or
                self.management.workers > 16 or
                self.management.max_connections == 0 or
                self.management.max_connections > 1024 or
                self.management.workers >
                    self.management.max_connections or
                self.management.header_timeout_seconds == 0 or
                self.management.header_timeout_seconds > 30 or
                self.management.write_timeout_seconds == 0 or
                self.management.write_timeout_seconds > 30 or
                self.management.requests_per_second == 0 or
                self.management.burst <
                    self.management.requests_per_second or
                self.management.max_source_prefixes == 0 or
                self.management.max_source_prefixes > 65_536 or
                self.management.principal_requests_per_second == 0 or
                self.management.principal_burst <
                    self.management.principal_requests_per_second or
                self.management.max_principals == 0 or
                self.management.max_principals > 65_536)
                return error.InvalidManagementLimit;
            const management_tls = self.management.tls orelse
                return error.MissingManagementTlsConfiguration;
            if (management_tls.certificate_chain_file.len == 0 or
                management_tls.private_key_file.len == 0)
                return error.InvalidManagementTlsPath;
            if (management_tls.handshake_timeout_seconds == 0 or
                management_tls.handshake_timeout_seconds > 30 or
                management_tls.handshakes(self.management.max_connections) == 0 or
                management_tls.handshakes(self.management.max_connections) >
                    self.management.max_connections or
                management_tls.handshakes(self.management.max_connections) <
                    self.management.workers)
                return error.InvalidManagementTlsLimit;
        } else if (self.management.tls != null) {
            return error.ManagementTlsRequiresRemoteListener;
        }
        if (self.rate_limits.enabled and
            (self.rate_limits.requests_per_second == 0 or
                self.rate_limits.burst < self.rate_limits.requests_per_second or
                self.rate_limits.max_prefixes == 0))
            return error.InvalidRateLimit;
        if (self.accounting.history_key_file.len == 0 or
            self.accounting.queue_capacity < 64 or
            self.accounting.queue_capacity > 65_536 or
            !std.math.isPowerOfTwo(self.accounting.queue_capacity) or
            self.accounting.maximum_batch == 0 or
            self.accounting.maximum_batch > 4096 or
            self.accounting.commit_interval_milliseconds < 10 or
            self.accounting.commit_interval_milliseconds > 300_000 or
            self.accounting.database_busy_timeout_milliseconds == 0 or
            self.accounting.database_busy_timeout_milliseconds > 1000 or
            self.accounting.wal_checkpoint_bytes < 1024 * 1024 or
            self.accounting.wal_checkpoint_bytes > 1024 * 1024 * 1024 or
            self.accounting.wal_checkpoint_interval_seconds == 0 or
            self.accounting.wal_checkpoint_interval_seconds > 3600)
            return error.InvalidAccountingLimit;
        if (self.seedGrace() > self.tracker.announce_interval_seconds)
            return error.SeedGraceTooLong;
        if (self.private.enabled and
            !self.accounting.enabled)
            return error.PrivateAccountingRequired;
        if (self.reachability.queue_capacity_per_worker < 16 or
            self.reachability.queue_capacity_per_worker > 4096 or
            !std.math.isPowerOfTwo(
                self.reachability.queue_capacity_per_worker,
            ) or
            self.reachability.workers == 0 or
            self.reachability.workers > 16 or
            self.reachability.connect_timeout_milliseconds < 100 or
            self.reachability.connect_timeout_milliseconds > 5000 or
            self.reachability.prefix_interval_seconds < 10 or
            self.reachability.prefix_interval_seconds > 86_400 or
            self.reachability.max_prefixes < 64 or
            self.reachability.max_prefixes > 1_000_000)
            return error.InvalidReachabilityLimit;
        if (self.reachability.enabled and
            (!self.private.enabled or !self.accounting.enabled))
            return error.ReachabilityRequiresPrivateAccounting;
        _ = locality.Table.init(self.local_network.sites) catch |err| return switch (err) {
            error.InvalidPrefix => error.InvalidLocalNetworkPrefix,
            error.SitesOverlap => error.LocalNetworkSitesOverlap,
            error.TooManyPrefixes => error.TooManyLocalNetworkPrefixes,
        };
        if (!mdns.validName(self.local_network.mdns_name))
            return error.InvalidMdnsName;
        if (!self.local_network.enabled and
            (self.local_network.restrict or self.local_network.mdns))
            return error.LocalNetworkNotEnabled;
    }
};

test "local network settings without effect are named" {
    var buffer: [64]u8 = undefined;
    const sites: []const []const []const u8 = &.{&.{"fd00:1::/48"}};
    try std.testing.expectEqualStrings("", (LocalNetwork{}).ignored(&buffer));
    try std.testing.expectEqualStrings("", (LocalNetwork{ .enabled = true, .sites = sites }).ignored(&buffer));
    try std.testing.expectEqualStrings("sites", (LocalNetwork{ .sites = sites }).ignored(&buffer));
    try std.testing.expectEqualStrings(
        "sites, interfaces, mdns_name",
        (LocalNetwork{ .sites = sites, .interfaces = &.{"eth0"}, .mdns_name = "files" }).ignored(&buffer),
    );
}

test "local network settings are optional, checked and off by default" {
    const allocator = std.testing.allocator;
    const base = "{\"version\":2,\"tracker_tcp\":{\"transport\":\"plaintext\"}";
    const Case = struct { text: []const u8, result: anyerror!void };
    for ([_]Case{
        .{ .text = "", .result = {} },
        .{ .text = "{\"enabled\":true,\"restrict\":true,\"mdns\":true,\"mdns_name\":\"files\",\"interfaces\":[\"eth0\"],\"sites\":[[\"fd00:1:1::/48\",\"2001:db8:1::/48\"],[\"fd00:2:2::/48\"]]}", .result = {} },
        .{ .text = "{\"mdns\":true}", .result = error.LocalNetworkNotEnabled },
        .{ .text = "{\"restrict\":true}", .result = error.LocalNetworkNotEnabled },
        .{ .text = "{\"sites\":[[\"fd00:1:1::1/48\"]]}", .result = error.InvalidLocalNetworkPrefix },
        .{ .text = "{\"sites\":[[\"fe80::/64\"]]}", .result = error.InvalidLocalNetworkPrefix },
        .{ .text = "{\"sites\":[[\"fd00:1:1::/48\"],[\"fd00:1:1:2::/64\"]]}", .result = error.LocalNetworkSitesOverlap },
        .{ .text = "{\"mdns_name\":\"My Tracker\"}", .result = error.InvalidMdnsName },
        .{ .text = "{\"mdns_name\":\"\"}", .result = error.InvalidMdnsName },
    }) |case| {
        const text = if (case.text.len == 0)
            try allocator.dupe(u8, base ++ "}")
        else
            try std.mem.concat(allocator, u8, &.{ base, ",\"local_network\":", case.text, "}" });
        defer allocator.free(text);
        const parsed = try std.json.parseFromSlice(Config, allocator, text, .{ .ignore_unknown_fields = false });
        defer parsed.deinit();
        try std.testing.expectEqual(case.result, parsed.value.validate());
        if (case.text.len == 0) try std.testing.expect(!parsed.value.local_network.enabled);
    }
}

/// The UDP data path chosen at startup from the configuration, the platform
/// and the host (docs/udp-architecture.md).
pub const UdpPlan = struct {
    sockets: usize,
    io_backend: UdpIoBackend,
    batch_size: u8,
};

pub const UdpHost = struct {
    linux: bool,
    usable_cpus: usize,
    /// Embedded library profile or a board with under 128 MiB of RAM.
    constrained: bool,
    /// Null when io_uring works; otherwise why not.
    uring_unavailable: ?[]const u8,
    /// Whether `auto` prefers io_uring over recvmmsg/sendmmsg (from the A/B
    /// in docs/udp-architecture.md).
    prefer_uring: bool,
};

/// Resolves every `auto`. Several sockets are still subject to a successful
/// bind of the second one at startup.
pub fn planUdp(udp: Udp, host: UdpHost) UdpPlan {
    const workers: usize = @max(udp.workers, 1);
    const sockets = switch (udp.socket_mode) {
        // Workers on one socket wait for its locks, but share the work evenly.
        // Measured in docs/udp-architecture.md.
        .auto => if (host.linux and workers > 8) (workers + 3) / 4 else 1,
        .shared => 1,
        .reuseport => workers,
    };
    const io_backend: UdpIoBackend = switch (udp.io_backend) {
        .auto => if (!host.linux or host.constrained)
            .blocking
        else if (host.prefer_uring and host.uring_unavailable == null)
            .uring
        else
            .mmsg,
        else => |backend| backend,
    };
    const batch_size: u8 = if (udp.receive_batch_size != 0)
        udp.receive_batch_size
    else if (io_backend == .blocking)
        1
    else if (host.usable_cpus <= 2)
        4
    else
        16;
    return .{ .sockets = sockets, .io_backend = io_backend, .batch_size = batch_size };
}

test "the seeding grace follows a short announce interval" {
    var config: Config = .{ .version = 2, .tracker_tcp = .{ .transport = .plaintext } };
    try std.testing.expectEqual(120, config.seedGrace());
    config.tracker.announce_interval_seconds = 60;
    try config.validate();
    try std.testing.expectEqual(60, config.seedGrace());
    config.accounting.seed_grace_seconds = 61;
    try std.testing.expectError(error.SeedGraceTooLong, config.validate());
}

test "the database size limit has bounds" {
    var config: Config = .{ .version = 2 };
    for ([_]u32{ 0, 63, 8193 }) |gib| {
        config.data.maximum_size_gib = gib;
        try std.testing.expectError(error.InvalidDatabaseSizeLimit, config.validate());
    }
}

test "UDP plan: automatic choices per platform" {
    const server: UdpHost = .{ .linux = true, .usable_cpus = 16, .constrained = false, .uring_unavailable = null, .prefer_uring = true };
    var udp: Udp = .{ .workers = 8 };
    try std.testing.expectEqual(UdpPlan{ .sockets = 1, .io_backend = .uring, .batch_size = 16 }, planUdp(udp, server));
    var blocked = server;
    blocked.uring_unavailable = "seccomp";
    try std.testing.expectEqual(UdpIoBackend.mmsg, planUdp(udp, blocked).io_backend);
    for ([_][2]u16{ .{ 1, 1 }, .{ 8, 1 }, .{ 9, 3 }, .{ 16, 4 }, .{ 132, 33 }, .{ 1024, 256 } }) |case| {
        const many: Udp = .{ .workers = case[0] };
        try std.testing.expectEqual(case[1], planUdp(many, server).sockets);
        try std.testing.expectEqual(1, planUdp(.{ .workers = case[0], .socket_mode = .shared }, server).sockets);
        try std.testing.expectEqual(case[0], planUdp(.{ .workers = case[0], .socket_mode = .reuseport }, server).sockets);
    }
    var small = server;
    small.usable_cpus = 2;
    try std.testing.expectEqual(UdpPlan{ .sockets = 1, .io_backend = .uring, .batch_size = 4 }, planUdp(udp, small));
    const embedded: UdpHost = .{ .linux = true, .usable_cpus = 4, .constrained = true, .uring_unavailable = null, .prefer_uring = true };
    try std.testing.expectEqual(UdpPlan{ .sockets = 1, .io_backend = .blocking, .batch_size = 1 }, planUdp(udp, embedded));
    const windows: UdpHost = .{ .linux = false, .usable_cpus = 8, .constrained = false, .uring_unavailable = "Linux-only", .prefer_uring = true };
    udp.workers = 64;
    try std.testing.expectEqual(UdpPlan{ .sockets = 1, .io_backend = .blocking, .batch_size = 1 }, planUdp(udp, windows));
    udp.io_backend = .mmsg;
    udp.receive_batch_size = 8;
    try std.testing.expectEqual(UdpPlan{ .sockets = 1, .io_backend = .mmsg, .batch_size = 8 }, planUdp(udp, windows));
}

/// The most TCP workers, and the most UDP workers.
pub const max_workers = 1024;

/// TCP and UDP get this many workers each. On large machines that leaves CPUs to
/// the kernel's network code.
fn automaticWorkers(cpu_count: usize) u16 {
    const more = (cpu_count -| 16) / 4;
    return @intCast(@min(@max(cpu_count, 1), 8 + more, max_workers));
}

pub fn resolveUdpWorkers(configured: u16, cpu_count: usize) u16 {
    return if (configured != 0) configured else automaticWorkers(cpu_count);
}

pub fn resolveTcpWorkers(
    configured: u16,
    cpu_count: usize,
    max_connections: usize,
) u16 {
    if (configured != 0) return configured;
    return @intCast(@min(automaticWorkers(cpu_count), max_connections));
}

const log = @import("logging.zig");
const startup_error = @import("startup_error.zig");

fn plaintextTestConfig() Config {
    return .{
        .version = 2,
        .tracker_tcp = .{ .transport = .plaintext },
    };
}

pub fn load(io: std.Io, allocator: std.mem.Allocator, path: []const u8) !Config {
    const bytes = std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(1024 * 1024)) catch |err| {
        log.err("{s}", .{try startup_error.describeUnreadable(io, allocator, path, err)});
        return err;
    };
    defer allocator.free(bytes);
    var scanner = std.json.Scanner.initCompleteInput(allocator, bytes);
    defer scanner.deinit();
    var diagnostics: std.json.Diagnostics = .{};
    scanner.enableDiagnostics(&diagnostics);
    var config = std.json.parseFromTokenSourceLeaky(Config, allocator, &scanner, .{
        .ignore_unknown_fields = false,
        .duplicate_field_behavior = .@"error",
        .allocate = .alloc_always,
    }) catch |err| {
        log.err("{s}", .{try startup_error.describeParse(allocator, path, bytes, diagnostics.getByteOffset(), err)});
        return err;
    };
    if (std.fs.path.dirname(path)) |directory| {
        if (config.tracker_tcp.tls) |*tls| {
            tls.certificate_chain_file = try relativeTo(
                allocator,
                directory,
                tls.certificate_chain_file,
            );
            tls.private_key_file = try relativeTo(
                allocator,
                directory,
                tls.private_key_file,
            );
        }
        if (config.management.tls) |*tls| {
            tls.certificate_chain_file = try relativeTo(
                allocator,
                directory,
                tls.certificate_chain_file,
            );
            tls.private_key_file = try relativeTo(
                allocator,
                directory,
                tls.private_key_file,
            );
        }
        config.data.database_file = try relativeTo(
            allocator,
            directory,
            config.data.database_file,
        );
        config.accounting.history_key_file = try relativeTo(
            allocator,
            directory,
            config.accounting.history_key_file,
        );
        if (config.udp.connection_secret_file) |secret|
            config.udp.connection_secret_file = try secretPath(io, allocator, directory, secret);
    }
    config.validate() catch |err| {
        log.err("{s}", .{try startup_error.describeInvalid(allocator, path, bytes, config, err)});
        return err;
    };
    return config;
}

/// Until 0.3.1 this one path was relative to the working directory. A file
/// that is only there keeps working.
fn secretPath(io: std.Io, allocator: std.mem.Allocator, directory: []const u8, path: []const u8) ![]const u8 {
    const resolved = try relativeTo(allocator, directory, path);
    std.Io.Dir.cwd().access(io, resolved, .{}) catch {
        if (std.Io.Dir.cwd().access(io, path, .{})) |_| {
            if (!@import("builtin").is_test) log.warn(
                "The file in udp.connection_secret_file, {s}, was found in the working directory. Paths in the settings are relative to the configuration file, so move it to {s}.",
                .{ path, resolved },
            );
            return path;
        } else |_| {}
    };
    return resolved;
}

fn relativeTo(
    allocator: std.mem.Allocator,
    directory: []const u8,
    path: []const u8,
) ![]const u8 {
    if (std.fs.path.isAbsolute(path)) return path;
    return std.fs.path.join(allocator, &.{ directory, path });
}

test "automatic worker counts follow the CPUs and explicit ones are kept" {
    for ([_][2]usize{
        .{ 0, 1 },     .{ 4, 4 },          .{ 8, 8 },   .{ 16, 8 },   .{ 19, 8 },
        .{ 20, 9 },    .{ 32, 12 },        .{ 64, 20 }, .{ 128, 36 }, .{ 256, 68 },
        .{ 512, 132 }, .{ 100_000, 1024 },
    }) |case| {
        try std.testing.expectEqual(case[1], resolveUdpWorkers(0, case[0]));
        try std.testing.expectEqual(case[1], resolveTcpWorkers(0, case[0], 50_000));
    }
    try std.testing.expectEqual(@as(u16, 3), resolveTcpWorkers(0, 64, 3));
    try std.testing.expectEqual(@as(u16, 32), resolveTcpWorkers(32, 2, 64));
    try std.testing.expectEqual(@as(u16, 32), resolveUdpWorkers(32, 2));
}

test "up to 1,024 workers of each kind are accepted" {
    var config = plaintextTestConfig();
    config.network.tcp_workers = 1024;
    config.udp.workers = 1024;
    try config.validate();
    config.udp.workers = 1025;
    try std.testing.expectError(error.InvalidUdpWorkers, config.validate());
    config.udp.workers = 0;
    config.network.tcp_workers = 1025;
    try std.testing.expectError(error.InvalidNetworkLimit, config.validate());
}

test "configuration rejects ambiguous dual-stack bind and unknown fields" {
    const valid =
        \\{"version":2,"network":{"mode":"dual_stack","bind":"::","tracker_tcp_port":6969,"tracker_udp_port":6969,"tcp_backlog":128},"tracker_tcp":{"transport":"plaintext"}}
    ;
    const config = try std.json.parseFromSliceLeaky(Config, std.testing.allocator, valid, .{});
    defer {
        // The test allocator owns no strings here because all values reference
        // the input slice.
    }
    try config.validate();
    try std.testing.expect(!config.private.allow_udp_bep41_announce);

    var bad = config;
    bad.network.bind = "2001:db8::1";
    try std.testing.expectError(error.DualStackRequiresWildcard, bad.validate());
}

test "runtime configuration rejects version one" {
    const legacy =
        \\{"version":1,"network":{"mode":"dual_stack","bind":"::"},"tracker_tcp":{"transport":"plaintext"}}
    ;
    const config = try std.json.parseFromSliceLeaky(
        Config,
        std.testing.allocator,
        legacy,
        .{},
    );
    try std.testing.expectError(error.UnsupportedVersion, config.validate());
}

test "configuration rejects unsafe admin and impossible shutdown bounds" {
    var config = plaintextTestConfig();
    config.admin.bind = "2001:db8::1";
    try std.testing.expectError(error.UnprotectedAdminBind, config.validate());

    config.admin.bind = "::1";
    config.network.shutdown_grace_seconds = 5;
    config.network.write_timeout_seconds = 6;
    try std.testing.expectError(error.ShutdownDeadlineTooShort, config.validate());
}

test "per-swarm peer capacity must be nonzero" {
    var config = plaintextTestConfig();
    config.tracker.max_peers_per_swarm = 0;
    try std.testing.expectError(error.InvalidCapacity, config.validate());

    config.tracker.max_peers = 10;
    config.tracker.max_peers_per_swarm = 11;
    try config.validate();

    config.tracker.max_endpoints_per_session = 5;
    try std.testing.expectError(error.InvalidCapacity, config.validate());
    config.tracker.max_endpoints_per_session = 2;
    config.tracker.max_endpoints_per_family = 3;
    try std.testing.expectError(error.InvalidCapacity, config.validate());
}

test "shard and listen backlog startup resources are bounded" {
    var config = plaintextTestConfig();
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
    var config = plaintextTestConfig();
    config.udp.receive_buffer_bytes = 65_535;
    try std.testing.expectError(error.InvalidUdpBuffer, config.validate());
    config.udp.receive_buffer_bytes = 64 * 1024;
    config.udp.send_buffer_bytes = 64 * 1024 * 1024 + 1;
    try std.testing.expectError(error.InvalidUdpBuffer, config.validate());
    config.udp.send_buffer_bytes = 64 * 1024 * 1024;
    try config.validate();
}

test "configuration defaults to TLS and enforces bounded complete TLS settings" {
    const json =
        \\{
        \\  "version": 2,
        \\  "network": {
        \\    "tracker_tcp_port": 6969,
        \\    "tracker_udp_port": 6969
        \\  },
        \\  "tracker_tcp": {
        \\    "tls": {
        \\      "certificate_chain_file": "chain.pem",
        \\      "private_key_file": "key.pem"
        \\    }
        \\  }
        \\}
    ;
    const config = try std.json.parseFromSliceLeaky(
        Config,
        std.testing.allocator,
        json,
        .{},
    );
    try config.validate();
    try std.testing.expectEqual(TcpTransport.tls, config.tcpTransport());
    try std.testing.expectEqual(@as(u16, 6969), config.trackerTcpPort());

    var invalid = config;
    invalid.tracker_tcp.tls.?.max_concurrent_handshakes = 0;
    try std.testing.expectError(error.InvalidTlsLimit, invalid.validate());
}

test "plaintext is explicit and private plaintext needs acknowledgement" {
    var config: Config = .{
        .version = 2,
        .network = .{
            .tracker_tcp_port = 6969,
            .tracker_udp_port = 6969,
        },
        .tracker_tcp = .{ .transport = .plaintext },
    };
    try config.validate();
    config.private = .{
        .enabled = true,
    };
    try std.testing.expectError(
        error.PrivatePlaintextRequiresAcknowledgement,
        config.validate(),
    );
    config.private.allow_insecure_plaintext = true;
    try config.validate();
}

test "private accounting is mandatory and queue bounds are explicit" {
    var config: Config = .{
        .version = 2,
        .network = .{
            .tracker_tcp_port = 6969,
            .tracker_udp_port = 6969,
        },
        .tracker_tcp = .{ .transport = .plaintext },
        .private = .{
            .enabled = true,
            .allow_insecure_plaintext = true,
        },
    };
    config.accounting.enabled = false;
    try std.testing.expectError(
        error.PrivateAccountingRequired,
        config.validate(),
    );
    config.accounting.enabled = true;
    config.accounting.queue_capacity = 1000;
    try std.testing.expectError(
        error.InvalidAccountingLimit,
        config.validate(),
    );
    config.accounting.queue_capacity = 4096;
    try config.validate();

    config.accounting.wal_checkpoint_bytes = 1024 * 1024 - 1;
    try std.testing.expectError(
        error.InvalidAccountingLimit,
        config.validate(),
    );
    config.accounting.wal_checkpoint_bytes = 64 * 1024 * 1024;
    config.accounting.wal_checkpoint_interval_seconds = 0;
    try std.testing.expectError(
        error.InvalidAccountingLimit,
        config.validate(),
    );
}

test "reachability is disabled by default and has explicit bounded resources" {
    var config = plaintextTestConfig();
    try config.validate();
    try std.testing.expect(!config.reachability.enabled);

    config.reachability.enabled = true;
    try std.testing.expectError(
        error.ReachabilityRequiresPrivateAccounting,
        config.validate(),
    );
    config.private = .{
        .enabled = true,
        .allow_insecure_plaintext = true,
    };
    try config.validate();
    config.reachability.queue_capacity_per_worker = 63;
    try std.testing.expectError(
        error.InvalidReachabilityLimit,
        config.validate(),
    );
    config.reachability.queue_capacity_per_worker = 64;
    config.reachability.connect_timeout_milliseconds = 5001;
    try std.testing.expectError(
        error.InvalidReachabilityLimit,
        config.validate(),
    );
}

test "remote management is disabled by default and strictly TLS only" {
    var config: Config = .{
        .version = 2,
        .network = .{
            .tracker_tcp_port = 6969,
            .tracker_udp_port = 6969,
        },
        .tracker_tcp = .{ .transport = .plaintext },
    };
    try config.validate();
    try std.testing.expect(!config.management.remote_enabled);

    config.management.remote_enabled = true;
    try std.testing.expectError(
        error.MissingManagementTlsConfiguration,
        config.validate(),
    );
    config.management.tls = .{
        .certificate_chain_file = "management-chain.pem",
        .private_key_file = "management-key.pem",
        .max_concurrent_handshakes = 16,
    };
    try config.validate();

    // Without a number, handshakes may take every connection up to 4096.
    config.management.tls.?.max_concurrent_handshakes = null;
    try config.validate();
    try std.testing.expectEqual(64, config.management.tls.?.handshakes(64));
    try std.testing.expectEqual(4096, config.management.tls.?.handshakes(50_000));

    config.management.bind = "::1";
    try std.testing.expectError(
        error.ManagementDualStackRequiresWildcard,
        config.validate(),
    );
    config.management.network_mode = .ipv6_only;
    try config.validate();

    config.management.tls.?.max_concurrent_handshakes = 1;
    try std.testing.expectError(
        error.InvalidManagementTlsLimit,
        config.validate(),
    );
}

test "UDP receive batching is bounded and Linux-only" {
    var config = plaintextTestConfig();
    config.udp.receive_batch_size = 17;
    try std.testing.expectError(error.InvalidUdpBatchSize, config.validate());
    config.udp.receive_batch_size = 0; // automatic
    try config.validate();
    config.udp.receive_batch_size = 16;
    if (@import("builtin").os.tag == .linux)
        try config.validate()
    else
        try std.testing.expectError(error.InvalidUdpBatchSize, config.validate());
}

test "HTTP/3 port defaults avoid the BEP 15 UDP port and collisions are rejected" {
    var config: Config = .{ .version = 2 };
    try std.testing.expectEqual(@as(u16, 6970), config.http3Port());
    config.network.tracker_tcp_port = 443;
    try std.testing.expectEqual(@as(u16, 443), config.http3Port());
    config.http3.port = 6969;
    config.tracker_tcp.tls = .{
        .certificate_chain_file = "chain.pem",
        .private_key_file = "key.pem",
    };
    try std.testing.expectError(error.InvalidHttp3Config, config.validate());
    config.http3.port = 8443;
    config.http3.idle_timeout_seconds = 0;
    try std.testing.expectError(error.InvalidHttp3Config, config.validate());
}

test "the UDP secret is found next to the configuration file, or where 0.3.1 looked" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const directory = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    const path = try std.fs.path.join(allocator, &.{ directory, "zopentracker.json" });
    const beside = try std.fs.path.join(allocator, &.{ directory, "udp.secret" });
    const write = struct {
        /// Escapes the path, which has backslashes on Windows.
        fn write(dir: std.Io.Dir, gpa: std.mem.Allocator, secret: []const u8) !void {
            try dir.writeFile(std.testing.io, .{
                .sub_path = "zopentracker.json",
                .data = try std.json.Stringify.valueAlloc(gpa, .{
                    .version = 2,
                    .tracker_tcp = .{ .transport = "plaintext" },
                    .udp = .{ .connection_secret_file = secret },
                }, .{}),
            });
        }
    }.write;

    try write(tmp.dir, allocator, "udp.secret");
    // Missing everywhere: the documented place is the one to report.
    try std.testing.expectEqualStrings(beside, (try load(io, allocator, path)).udp.connection_secret_file.?);
    try tmp.dir.writeFile(io, .{ .sub_path = "udp.secret", .data = "x" });
    try std.testing.expectEqualStrings(beside, (try load(io, allocator, path)).udp.connection_secret_file.?);

    // Relative to the working directory, as 0.3.1 needed it.
    try write(tmp.dir, allocator, beside);
    try std.testing.expectEqualStrings(beside, (try load(io, allocator, path)).udp.connection_secret_file.?);
}
