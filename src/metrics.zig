const std = @import("std");
const version = @import("version.zig");

/// Constant build identity as a Prometheus info gauge (value 1; the labels
/// carry the data), so dashboards can join on version and features.
const build_info_metric = std.fmt.comptimePrint(
    "# Build identity: version, parsed semver parts, commit, Zig, TLS backend and features\n" ++
        "zopentracker_build_info{{version=\"{s}\",major=\"{d}\",minor=\"{d}\",patch=\"{d}\"," ++
        "commit=\"{s}\",zig=\"{s}\",tls_backend=\"{s}\",http3=\"{}\",webui=\"{}\"," ++
        "config_format=\"{d}\",storage_format=\"{d}\"}} 1",
    .{
        version.string,
        version.major,
        version.minor,
        version.patch,
        version.commit,
        version.zig,
        if (@import("transport_options").tls_openssl) "openssl" else "mbedtls",
        @import("transport_options").http3,
        @import("features").webui,
        version.config_format,
        version.storage_format,
    },
);

pub const Snapshot = struct {
    uptime_seconds: u64,
    swarms: usize,
    peers: usize,
    seeds: usize,
    active_connections: usize,
    active_tls_handshakes: usize,
    active_full_scrapes: usize,
    max_swarms: usize,
    max_peers: usize,
    max_sessions: usize,
    max_connections: usize,
    max_tls_handshakes: usize,
    max_peers_per_swarm: usize,
    max_sessions_per_swarm: usize,
    max_endpoints_per_session: u8,
    max_full_scrapes: usize,
    tcp_workers: usize,
    udp_workers: usize,
    ready: bool,
    accounting_enabled: bool = false,
    accounting_healthy: bool = true,
    accounting_pending: usize = 0,
    accounting_queue_capacity: usize = 0,
    accounting_committed: u64 = 0,
    accounting_queue_full: u64 = 0,
    accounting_rejected: u64 = 0,
    accounting_reconciliation_rejected: u64 = 0,
    accounting_unpersisted_stops: u64 = 0,
    accounting_incident_persist_failures: u64 = 0,
    accounting_commit_failures: u64 = 0,
    accounting_batches: u64 = 0,
    accounting_last_batch_size: usize = 0,
    accounting_last_commit_nanoseconds: u64 = 0,
    accounting_last_commit_age_seconds: u64 = 0,
    accounting_wal_bytes: u64 = 0,
    accounting_checkpoints: u64 = 0,
    accounting_checkpoint_failures: u64 = 0,
    accounting_last_checkpoint_age_seconds: u64 = 0,
    accounting_evidence_pruned: u64 = 0,
    accounting_evidence_prune_failures: u64 = 0,
    accounting_last_evidence_prune_age_seconds: u64 = 0,
    reachability_enabled: bool = false,
    reachability_workers: usize = 0,
    reachability_queue_depth: usize = 0,
    reachability_queue_capacity: usize = 0,
    reachability_attempted: u64 = 0,
    reachability_succeeded: u64 = 0,
    reachability_failed: u64 = 0,
    reachability_queue_full: u64 = 0,
    reachability_prefix_limited: u64 = 0,
    reachability_evidence_failures: u64 = 0,
    management_remote_enabled: bool = false,
    management_active_connections: usize = 0,
    management_active_tls_handshakes: usize = 0,
    management_max_connections: usize = 0,
    management_max_tls_handshakes: usize = 0,
    management_workers: usize = 0,
    /// Unix time; null without TLS or when it could not be read.
    tracker_certificate_expires_at: ?i64 = null,
    management_certificate_expires_at: ?i64 = null,
};

/// Why an announce or scrape was refused. Capacity, activity limits and rate
/// limits have counters of their own.
pub const Refusal = enum {
    malformed,
    unknown_user,
    unregistered,
    not_permitted,
    banned,
    accounting_unavailable,

    /// The failure reason a client gets. Only someone who proved to be a user
    /// learns more than that the request was refused: anyone else could use
    /// the difference to find out which users or torrents exist.
    pub fn reason(self: Refusal, is_user: bool) []const u8 {
        if (is_user) switch (self) {
            .unregistered => return "unregistered torrent",
            .not_permitted, .banned => return "not permitted",
            .accounting_unavailable => return "try again later",
            .malformed, .unknown_user => {},
        };
        return "request unavailable";
    }
};

pub const RefusalCounters = std.enums.EnumArray(Refusal, std.atomic.Value(u64));

/// UDP request counters for one worker on its own cache line, so workers
/// never contend on a shared counter in the datagram path.
pub const UdpWorkerCounters = struct {
    datagrams: std.atomic.Value(u64) align(std.atomic.cache_line) = .init(0),
    connects: std.atomic.Value(u64) = .init(0),
    announces: std.atomic.Value(u64) = .init(0),
    scrapes: std.atomic.Value(u64) = .init(0),
    errors: std.atomic.Value(u64) = .init(0),
    rate_limited: std.atomic.Value(u64) = .init(0),
    refused: RefusalCounters = .initFill(.init(0)),
};

pub const Metrics = struct {
    /// One for each UDP worker, from the owner of this.
    udp_workers: []UdpWorkerCounters = &.{},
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
    principal_limit_rejected: std.atomic.Value(u64) = .init(0),
    udp_connects: std.atomic.Value(u64) = .init(0),
    udp_announces: std.atomic.Value(u64) = .init(0),
    udp_scrapes: std.atomic.Value(u64) = .init(0),
    udp_errors: std.atomic.Value(u64) = .init(0),
    udp_receive_buffers_exhausted: std.atomic.Value(u64) = .init(0),
    rate_limited: std.atomic.Value(u64) = .init(0),
    tls_handshakes: std.atomic.Value(u64) = .init(0),
    tls_handshake_failures: std.atomic.Value(u64) = .init(0),
    local_network_refused: std.atomic.Value(u64) = .init(0),
    tls_handshake_rejected: std.atomic.Value(u64) = .init(0),
    management_requests: std.atomic.Value(u64) = .init(0),
    management_auth_failures: std.atomic.Value(u64) = .init(0),
    management_source_rate_limited: std.atomic.Value(u64) = .init(0),
    management_principal_rate_limited: std.atomic.Value(u64) = .init(0),
    management_connection_rejected: std.atomic.Value(u64) = .init(0),
    management_tls_handshakes: std.atomic.Value(u64) = .init(0),
    management_tls_handshake_failures: std.atomic.Value(u64) = .init(0),
    /// Over HTTP; each UDP worker counts its own.
    http_refused: RefusalCounters = .initFill(.init(0)),
    http_announce_rate: std.atomic.Value(u64) = .init(0),
    udp_announce_rate: std.atomic.Value(u64) = .init(0),

    /// The indexes of the UDP workers follow each other but need not start at 0.
    pub fn udpWorker(self: *Metrics, worker_index: usize) *UdpWorkerCounters {
        return &self.udp_workers[worker_index % self.udp_workers.len];
    }

    pub fn refusedTotal(self: *const Metrics, refusal: Refusal) u64 {
        var total = self.http_refused.getPtrConst(refusal).load(.monotonic);
        for (self.udp_workers) |*worker|
            total +%= worker.refused.getPtrConst(refusal).load(.monotonic);
        return total;
    }

    /// The shared counter plus every worker's counter.
    pub fn udpTotal(self: *const Metrics, comptime field: enum { connects, announces, scrapes, errors, rate_limited }) u64 {
        var total: u64 = switch (field) {
            .connects => self.udp_connects.load(.monotonic),
            .announces => self.udp_announces.load(.monotonic),
            .scrapes => self.udp_scrapes.load(.monotonic),
            .errors => self.udp_errors.load(.monotonic),
            .rate_limited => self.rate_limited.load(.monotonic),
        };
        for (self.udp_workers) |*worker| total +%= @field(worker, @tagName(field)).load(.monotonic);
        return total;
    }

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
            \\# Private announces rejected by a configured principal activity limit
            \\zopentracker_principal_limit_rejected_total {d}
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
            \\# Times io_uring UDP receive ran out of provided buffers (ENOBUFS)
            \\zopentracker_udp_receive_buffers_exhausted_total {d}
            \\
            \\# HTTP and UDP requests rejected by the rate limiter
            \\zopentracker_rate_limited_total {d}
            \\
            \\# Connections and UDP packets refused by local_network.restrict
            \\zopentracker_local_network_refused_total {d}
            \\
            \\# TLS handshakes completed successfully
            \\zopentracker_tls_handshakes_total {d}
            \\
            \\# TLS handshakes that failed
            \\zopentracker_tls_handshake_failures_total {d}
            \\
            \\# TLS handshakes rejected before processing
            \\zopentracker_tls_handshake_rejected_total {d}
            \\
            \\# Swarms currently held in memory
            \\zopentracker_swarms {d}
            \\
            \\# Logical peers currently held in memory
            \\zopentracker_peers {d}
            \\
            \\# Tracker TCP connections currently active
            \\zopentracker_active_connections {d}
            \\
            \\# TLS handshakes currently active
            \\zopentracker_active_tls_handshakes {d}
            \\
            \\# Service readiness: 1 is ready, 0 is not ready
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
            self.principal_limit_rejected.load(.monotonic),
            self.udpTotal(.connects),
            self.udpTotal(.announces),
            self.udpTotal(.scrapes),
            self.udpTotal(.errors),
            self.udp_receive_buffers_exhausted.load(.monotonic),
            self.udpTotal(.rate_limited),
            self.local_network_refused.load(.monotonic),
            self.tls_handshakes.load(.monotonic),
            self.tls_handshake_failures.load(.monotonic),
            self.tls_handshake_rejected.load(.monotonic),
            snapshot.swarms,
            snapshot.peers,
            snapshot.active_connections,
            snapshot.active_tls_handshakes,
            @intFromBool(snapshot.ready),
        });
        const management = try std.fmt.bufPrint(out[prefix.len..],
            \\# Remote management listener: 1 is enabled, 0 is disabled
            \\zopentracker_management_remote_enabled {d}
            \\
            \\# Remote management requests received after a successful TLS handshake
            \\zopentracker_management_requests_total {d}
            \\
            \\# Remote management requests rejected because authentication failed
            \\zopentracker_management_auth_failures_total {d}
            \\
            \\# Remote management connections rejected by the source-prefix rate limit
            \\zopentracker_management_source_rate_limited_total {d}
            \\
            \\# Authenticated remote management requests rejected by the administrator-token rate limit
            \\zopentracker_management_principal_rate_limited_total {d}
            \\
            \\# Remote management connections rejected because the connection limit was reached
            \\zopentracker_management_connection_rejected_total {d}
            \\
            \\# Remote management TLS handshakes completed successfully
            \\zopentracker_management_tls_handshakes_total {d}
            \\
            \\# Remote management TLS handshakes that failed or timed out
            \\zopentracker_management_tls_handshake_failures_total {d}
            \\
            \\# Remote management connections currently active
            \\zopentracker_management_active_connections {d}
            \\
            \\# Remote management TLS handshakes currently active
            \\zopentracker_management_active_tls_handshakes {d}
            \\
        , .{
            @intFromBool(snapshot.management_remote_enabled),
            self.management_requests.load(.monotonic),
            self.management_auth_failures.load(.monotonic),
            self.management_source_rate_limited.load(.monotonic),
            self.management_principal_rate_limited.load(.monotonic),
            self.management_connection_rejected.load(.monotonic),
            self.management_tls_handshakes.load(.monotonic),
            self.management_tls_handshake_failures.load(.monotonic),
            snapshot.management_active_connections,
            snapshot.management_active_tls_handshakes,
        });
        const accounting = try std.fmt.bufPrint(out[prefix.len + management.len ..],
            \\# Accounting pipeline health: 1 is healthy or disabled, 0 is degraded
            \\zopentracker_accounting_healthy {d}
            \\
            \\# Accounting observations currently queued or awaiting a batch commit
            \\zopentracker_accounting_pending {d}
            \\
            \\# Accounting observations committed to the durable ledger
            \\zopentracker_accounting_committed_total {d}
            \\
            \\# Private announces rejected because their accounting queue was full
            \\zopentracker_accounting_queue_full_total {d}
            \\
            \\# Private announces rejected because accounting capacity was unavailable
            \\zopentracker_accounting_rejected_total {d}
            \\
            \\# Private announces rejected during an exact reconciliation fence
            \\zopentracker_accounting_reconciliation_rejected_total {d}
            \\
            \\# Stopped announces applied to memory without a durable accounting observation
            \\zopentracker_accounting_unpersisted_stops_total {d}
            \\
            \\# Attempts to persist stopped-cleanup loss evidence that failed
            \\zopentracker_accounting_incident_persist_failures_total {d}
            \\
            \\# Accounting database batch commits that failed
            \\zopentracker_accounting_commit_failures_total {d}
            \\
            \\# Accounting batches committed to the store
            \\zopentracker_accounting_batches_total {d}
            \\
            \\# Number of observations in the most recently committed accounting batch
            \\zopentracker_accounting_last_batch_size {d}
            \\
            \\# Duration of the most recent accounting commit in nanoseconds
            \\zopentracker_accounting_last_commit_nanoseconds {d}
            \\
            \\# Seconds since the most recent accounting commit
            \\zopentracker_accounting_last_commit_age_seconds {d}
            \\
            \\# Accounting bytes committed but not yet synced to disk (0 with durable commits)
            \\zopentracker_accounting_wal_bytes {d}
            \\
            \\# Accounting durable syncs completed successfully
            \\zopentracker_accounting_checkpoints_total {d}
            \\
            \\# Accounting durable sync attempts that failed
            \\zopentracker_accounting_checkpoint_failures_total {d}
            \\
            \\# Seconds since the most recent successful accounting durable sync
            \\zopentracker_accounting_last_checkpoint_age_seconds {d}
            \\
            \\# Expired anomaly and source-history evidence rows removed
            \\zopentracker_accounting_evidence_pruned_total {d}
            \\
            \\# Bounded evidence-retention transactions that failed
            \\zopentracker_accounting_evidence_prune_failures_total {d}
            \\
            \\# Seconds since the most recent evidence-retention attempt
            \\zopentracker_accounting_last_evidence_prune_age_seconds {d}
            \\
            \\# Optional source-only TCP reachability probing: 1 is enabled, 0 is disabled
            \\zopentracker_reachability_enabled {d}
            \\
            \\# Reachability targets currently waiting in fixed announce-worker queues
            \\zopentracker_reachability_queue_depth {d}
            \\
            \\# Source-only TCP reachability connections attempted
            \\zopentracker_reachability_attempted_total {d}
            \\
            \\# Source-only TCP reachability connections completed
            \\zopentracker_reachability_succeeded_total {d}
            \\
            \\# Source-only TCP reachability connections that failed or timed out
            \\zopentracker_reachability_failed_total {d}
            \\
            \\# Reachability targets dropped because their fixed producer queue was full
            \\zopentracker_reachability_queue_full_total {d}
            \\
            \\# Reachability targets skipped by the canonical source-prefix interval limit
            \\zopentracker_reachability_prefix_limited_total {d}
            \\
            \\# Reachability failures whose bounded anomaly evidence could not be stored
            \\zopentracker_reachability_evidence_failures_total {d}
            \\
            \\
            \\
        , .{
            @intFromBool(snapshot.accounting_healthy),
            snapshot.accounting_pending,
            snapshot.accounting_committed,
            snapshot.accounting_queue_full,
            snapshot.accounting_rejected,
            snapshot.accounting_reconciliation_rejected,
            snapshot.accounting_unpersisted_stops,
            snapshot.accounting_incident_persist_failures,
            snapshot.accounting_commit_failures,
            snapshot.accounting_batches,
            snapshot.accounting_last_batch_size,
            snapshot.accounting_last_commit_nanoseconds,
            snapshot.accounting_last_commit_age_seconds,
            snapshot.accounting_wal_bytes,
            snapshot.accounting_checkpoints,
            snapshot.accounting_checkpoint_failures,
            snapshot.accounting_last_checkpoint_age_seconds,
            snapshot.accounting_evidence_pruned,
            snapshot.accounting_evidence_prune_failures,
            snapshot.accounting_last_evidence_prune_age_seconds,
            @intFromBool(snapshot.reachability_enabled),
            snapshot.reachability_queue_depth,
            snapshot.reachability_attempted,
            snapshot.reachability_succeeded,
            snapshot.reachability_failed,
            snapshot.reachability_queue_full,
            snapshot.reachability_prefix_limited,
            snapshot.reachability_evidence_failures,
        });
        const suffix = try std.fmt.bufPrint(out[prefix.len + management.len + accounting.len ..],
            \\# ZOpenTracker statistics
            \\
            \\# Build and uptime
            \\# Running ZOpenTracker version
            \\zopentracker_version_info{{version="{s}"}} 1
            \\{s}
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
            \\# Logical sessions currently reporting that they have the complete torrent
            \\zopentracker_seeds {d}
            \\# Logical sessions currently reporting that they are still downloading
            \\zopentracker_leechers {d}
            \\
            \\# Capacity limits
            \\# Configured maximum number of swarms
            \\zopentracker_max_swarms {d}
            \\# Configured maximum number of peers across all swarms
            \\zopentracker_max_peers {d}
            \\# Configured maximum number of logical sessions across all swarms
            \\zopentracker_max_peer_sessions {d}
            \\# Configured maximum number of simultaneous TCP connections
            \\zopentracker_max_connections {d}
            \\# Configured maximum number of simultaneous TLS handshakes
            \\zopentracker_max_tls_handshakes {d}
            \\# Configured maximum number of peers in one swarm
            \\zopentracker_max_peers_per_swarm {d}
            \\# Configured maximum number of logical sessions in one swarm
            \\zopentracker_max_peer_sessions_per_swarm {d}
            \\# Configured maximum number of endpoints in one logical session
            \\zopentracker_max_endpoints_per_session {d}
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
            \\# Total configured accounting queue slots across announce workers
            \\zopentracker_accounting_queue_capacity {d}
            \\# Configured reachability probe worker count
            \\zopentracker_reachability_workers {d}
            \\# Total configured reachability queue slots across announce workers
            \\zopentracker_reachability_queue_capacity {d}
            \\# Configured remote management worker count
            \\zopentracker_management_workers {d}
            \\# Configured maximum number of simultaneous remote management connections
            \\zopentracker_management_max_connections {d}
            \\# Effective maximum number of simultaneous remote management TLS handshakes
            \\zopentracker_management_max_tls_handshakes {d}
            \\
        , .{
            version.string,
            build_info_metric,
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
            snapshot.max_sessions,
            snapshot.max_connections,
            snapshot.max_tls_handshakes,
            snapshot.max_peers_per_swarm,
            snapshot.max_sessions_per_swarm,
            snapshot.max_endpoints_per_session,
            snapshot.active_full_scrapes,
            snapshot.max_full_scrapes,
            snapshot.tcp_workers,
            snapshot.udp_workers,
            snapshot.accounting_queue_capacity,
            snapshot.reachability_workers,
            snapshot.reachability_queue_capacity,
            snapshot.management_workers,
            snapshot.management_max_connections,
            snapshot.management_max_tls_handshakes,
        });
        var rest: std.Io.Writer = .fixed(out[prefix.len + management.len + accounting.len + suffix.len ..]);
        self.renderRest(&rest, snapshot) catch return error.NoSpaceLeft;
        return out[0 .. prefix.len + management.len + accounting.len +
            suffix.len + rest.end];
    }

    fn renderRest(self: *const Metrics, writer: *std.Io.Writer, snapshot: Snapshot) !void {
        try writer.writeAll("\n# Refused announces and scrapes by reason\n");
        inline for (comptime std.enums.values(Refusal)) |refusal| {
            try writer.writeAll(switch (refusal) {
                .malformed => "# Not a valid tracker request\n",
                .unknown_user => "# No active user has the key in the request\n",
                .unregistered => "# The torrent is not registered\n",
                .not_permitted => "# Not allowed for this user or torrent\n",
                .banned => "# Excluded by a ban, a suspension or a client rule\n",
                .accounting_unavailable => "# Accounting could not take the announce\n",
            });
            try writer.print("zopentracker_" ++ @tagName(refusal) ++ "_rejected_total {d}\n", .{self.refusedTotal(refusal)});
        }
        // Left out when unknown, so that an alert cannot fire on a zero.
        if (snapshot.tracker_certificate_expires_at) |at| try writer.print(
            "\n# When the tracker's TLS certificate expires, in Unix time\n" ++
                "zopentracker_tls_certificate_expiry_timestamp_seconds {d}\n",
            .{at},
        );
        if (snapshot.management_certificate_expires_at) |at| try writer.print(
            "\n# When the remote management TLS certificate expires, in Unix time\n" ++
                "zopentracker_management_tls_certificate_expiry_timestamp_seconds {d}\n",
            .{at},
        );
    }
};

test "metrics schema has bounded labels and no attacker values" {
    var udp_workers: [2]UdpWorkerCounters = @splat(.{});
    var metrics: Metrics = .{ .udp_workers = &udp_workers };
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
        .peers = 50,
        .seeds = 21,
        .active_connections = 66,
        .active_tls_handshakes = 6,
        .active_full_scrapes = 2,
        .max_swarms = 100,
        .max_peers = 200,
        .max_sessions = 150,
        .max_connections = 300,
        .max_tls_handshakes = 30,
        .max_peers_per_swarm = 40,
        .max_sessions_per_swarm = 30,
        .max_endpoints_per_session = 4,
        .max_full_scrapes = 3,
        .tcp_workers = 4,
        .udp_workers = 5,
        .ready = true,
        .accounting_wal_bytes = 4096,
        .accounting_reconciliation_rejected = 3,
        .accounting_incident_persist_failures = 4,
        .accounting_checkpoints = 7,
        .accounting_checkpoint_failures = 2,
        .accounting_last_checkpoint_age_seconds = 13,
        .accounting_evidence_pruned = 17,
        .accounting_evidence_prune_failures = 1,
        .accounting_last_evidence_prune_age_seconds = 19,
        .reachability_enabled = true,
        .reachability_workers = 2,
        .reachability_queue_depth = 3,
        .reachability_queue_capacity = 256,
        .reachability_attempted = 8,
        .reachability_succeeded = 5,
        .reachability_failed = 3,
        .reachability_queue_full = 4,
        .reachability_prefix_limited = 6,
        .reachability_evidence_failures = 1,
        .management_remote_enabled = true,
        .management_active_connections = 2,
        .management_active_tls_handshakes = 1,
        .management_max_connections = 64,
        .management_max_tls_handshakes = 2,
        .management_workers = 2,
        .tracker_certificate_expires_at = 1_798_761_600,
    };
    _ = metrics.http_refused.getPtr(.banned).fetchAdd(2, .monotonic);
    _ = metrics.udpWorker(3).refused.getPtr(.banned).fetchAdd(4, .monotonic);
    _ = metrics.management_requests.fetchAdd(9, .monotonic);
    _ = metrics.management_auth_failures.fetchAdd(2, .monotonic);
    _ = metrics.management_source_rate_limited.fetchAdd(3, .monotonic);
    _ = metrics.management_principal_rate_limited.fetchAdd(4, .monotonic);
    _ = metrics.management_connection_rejected.fetchAdd(5, .monotonic);
    _ = metrics.management_tls_handshakes.fetchAdd(8, .monotonic);
    _ = metrics.management_tls_handshake_failures.fetchAdd(1, .monotonic);
    var output: [16 * 1024]u8 = undefined;
    const rendered = try metrics.render(&output, snapshot);

    // Only the two constant build-identity info gauges carry labels.
    try std.testing.expectEqual(@as(usize, 2), std.mem.count(u8, rendered, "{"));
    const metrics_heading = std.mem.find(
        u8,
        rendered,
        "# ZOpenTracker metrics",
    ).?;
    const statistics_heading = std.mem.find(
        u8,
        rendered,
        "# ZOpenTracker statistics",
    ).?;
    try std.testing.expect(metrics_heading < statistics_heading);
    try std.testing.expect(std.mem.find(
        u8,
        rendered,
        "zopentracker_reachability_evidence_failures_total 1\n\n\n" ++
            "# ZOpenTracker statistics\n\n",
    ) != null);
    try std.testing.expect(std.mem.find(u8, rendered, "# TYPE ") == null);
    try std.testing.expect(std.mem.find(
        u8,
        rendered,
        "# Total HTTP requests received\nzopentracker_http_requests_total 11\n",
    ) != null);
    try std.testing.expect(std.mem.find(
        u8,
        rendered,
        "# Service readiness: 1 is ready, 0 is not ready\nzopentracker_ready 1\n",
    ) != null);
    try std.testing.expect(std.mem.find(u8, rendered, "zopentracker_version_info{version=") != null);
    try std.testing.expect(std.mem.find(u8, rendered, "\nzopentracker_build_info{version=\"" ++ version.string ++ "\",") != null);
    try std.testing.expect(std.mem.find(u8, rendered, "info_hash") == null);
    try std.testing.expect(std.mem.find(u8, rendered, "passkey") == null);
    try std.testing.expect(std.mem.find(u8, rendered, "peer_id") == null);
    try std.testing.expect(std.mem.find(u8, rendered, "address") == null);
    for ([_][]const u8{
        "zopentracker_management_tls_certificate_expiry_timestamp_seconds ",
        "zopentracker_peer_sessions ",
        "zopentracker_multi_endpoint_sessions ",
        "zopentracker_endpoint_retention_skipped_total ",
    }) |internal_metric| {
        try std.testing.expect(
            std.mem.find(u8, rendered, internal_metric) == null,
        );
    }
    for ([_][]const u8{
        "zopentracker_http_requests_total 11\n",
        "zopentracker_capacity_rejected_total 33\n",
        "zopentracker_udp_announces_total 22\n",
        "zopentracker_swarms 44\n",
        "zopentracker_peers 50\n",
        "zopentracker_active_connections 66\n",
        "zopentracker_active_tls_handshakes 6\n",
        "zopentracker_ready 1\n",
        "zopentracker_management_remote_enabled 1\n",
        "zopentracker_management_requests_total 9\n",
        "zopentracker_management_auth_failures_total 2\n",
        "zopentracker_management_source_rate_limited_total 3\n",
        "zopentracker_management_principal_rate_limited_total 4\n",
        "zopentracker_management_connection_rejected_total 5\n",
        "zopentracker_management_tls_handshakes_total 8\n",
        "zopentracker_management_tls_handshake_failures_total 1\n",
        "zopentracker_management_active_connections 2\n",
        "zopentracker_management_active_tls_handshakes 1\n",
        "zopentracker_accounting_wal_bytes 4096\n",
        "zopentracker_accounting_reconciliation_rejected_total 3\n",
        "zopentracker_accounting_incident_persist_failures_total 4\n",
        "zopentracker_accounting_checkpoints_total 7\n",
        "zopentracker_accounting_checkpoint_failures_total 2\n",
        "zopentracker_accounting_last_checkpoint_age_seconds 13\n",
        "# Uptime: 400d 3h 12m 9s\n",
        "zopentracker_uptime_seconds 34571529\n",
        "zopentracker_http_announces_total 12\n",
        "zopentracker_http_scrapes_total 13\n",
        "zopentracker_http_announces_per_second 7\n",
        "zopentracker_udp_announces_per_second 8\n",
        "zopentracker_seeds 21\n",
        "zopentracker_leechers 29\n",
        "zopentracker_max_swarms 100\n",
        "zopentracker_max_peers 200\n",
        "zopentracker_max_peer_sessions 150\n",
        "zopentracker_max_connections 300\n",
        "zopentracker_max_tls_handshakes 30\n",
        "zopentracker_max_peers_per_swarm 40\n",
        "zopentracker_max_peer_sessions_per_swarm 30\n",
        "zopentracker_max_endpoints_per_session 4\n",
        "zopentracker_active_full_scrapes 2\n",
        "zopentracker_max_full_scrapes 3\n",
        "zopentracker_tcp_workers 4\n",
        "zopentracker_udp_workers 5\n",
        "zopentracker_reachability_enabled 1\n",
        "zopentracker_reachability_queue_depth 3\n",
        "zopentracker_reachability_attempted_total 8\n",
        "zopentracker_reachability_succeeded_total 5\n",
        "zopentracker_reachability_failed_total 3\n",
        "zopentracker_reachability_queue_full_total 4\n",
        "zopentracker_reachability_prefix_limited_total 6\n",
        "zopentracker_reachability_evidence_failures_total 1\n",
        "zopentracker_reachability_workers 2\n",
        "zopentracker_reachability_queue_capacity 256\n",
        "zopentracker_management_workers 2\n",
        "zopentracker_management_max_connections 64\n",
        "zopentracker_management_max_tls_handshakes 2\n",
        "zopentracker_tls_certificate_expiry_timestamp_seconds 1798761600\n",
        "zopentracker_banned_rejected_total 6\n",
        "zopentracker_malformed_rejected_total 0\n",
    }) |fixture|
        try std.testing.expect(std.mem.find(u8, rendered, fixture) != null);

    var too_small: [64]u8 = undefined;
    try std.testing.expectError(
        error.NoSpaceLeft,
        metrics.render(&too_small, snapshot),
    );
}
