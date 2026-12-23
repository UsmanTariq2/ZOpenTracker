//! Shared runtime startup for the standalone server and integration harness.
const std = @import("std");
const zt = @import("../root.zig");
const embedded = @import("features").embedded;
const log = zt.logging;

pub fn serve(init: std.process.Init, path: []const u8, check_only: bool) !void {
    return serveWith(init.io, init.arena.allocator(), path, check_only, null);
}

/// Lets an embedding host reach the running server in-process. `attach` is
/// called with the server before it starts and with null after it stopped;
/// the host must not use the pointer after the null call returns. A hosted
/// server installs no signal handlers.
pub const Hooks = struct {
    context: *anyopaque,
    attach: *const fn (context: *anyopaque, server: ?*zt.server.Server) void,
};

pub fn serveWith(
    io: std.Io,
    arena: std.mem.Allocator,
    path: []const u8,
    check_only: bool,
    hooks: ?Hooks,
) !void {
    const allocator = std.heap.smp_allocator;
    var config = try zt.config.load(io, arena, path);
    log.record("Starting ZOpenTracker {s}", .{zt.version.string});
    log.record("Configuration loaded from {s}", .{path});
    log.screen("Starting ZOpenTracker {s} with the settings in {s}", .{ zt.version.string, path });
    // Affinity mask and cgroup quota, not host CPUs.
    const cpu_count = zt.runtime_cpus.usable(io);
    const explicit_workers = config.network.tcp_workers != 0 or config.udp.workers != 0;
    config.network.tcp_workers = zt.config.resolveTcpWorkers(
        config.network.tcp_workers,
        cpu_count,
        config.network.max_connections,
    );
    config.udp.workers = zt.config.resolveUdpWorkers(config.udp.workers, cpu_count);
    if (config.private.enabled and
        config.private.allow_udp_bep41_announce)
    {
        log.warn(
            "Private torrents over UDP are not encrypted: others on the network path can read and change the traffic, including passkeys. Use the HTTPS address or a trusted VPN, or set private.allow_udp_bep41_announce to false.",
            .{},
        );
    }

    var tracker_store = try zt.store.Store.init(io, allocator, .{
        .shard_count = config.tracker.shards,
        .max_swarms = config.tracker.max_swarms,
        .max_peers = config.tracker.max_peers,
        .max_peers_per_swarm = config.tracker.max_peers_per_swarm,
        .max_sessions = config.tracker.max_sessions,
        .max_sessions_per_swarm = config.tracker.max_sessions_per_swarm,
        .max_endpoints_per_session = config.tracker.max_endpoints_per_session,
        .max_endpoints_per_family = config.tracker.max_endpoints_per_family,
        .max_numwant = config.tracker.max_numwant,
        .auto_register_public = config.tracker.auto_register_public,
        .announce_interval_seconds = config.tracker.announce_interval_seconds,
        .peer_timeout_seconds = config.tracker.peer_timeout_seconds,
        .empty_swarm_timeout_seconds = config.tracker.empty_swarm_timeout_seconds,
    });
    defer tracker_store.deinit();

    var policy = zt.policy.Policy.init(io, allocator);
    defer policy.deinit();
    const now = zt.server.nowSeconds(io);

    var tokens = try loadConnectionTokens(io, allocator, config);
    defer tokens.deinit();
    var control_store = zt.control_store.ControlStore.open(
        allocator,
        config.data.database_file,
        check_only,
    ) catch |err| return fileError("database", config.data.database_file, err);
    defer control_store.close();
    var snapshot = try zt.control_cache.Snapshot.build(
        allocator,
        &control_store,
        zt.server.realNowSeconds(io),
    );
    defer snapshot.deinit();
    try policy.publishControlSnapshot(
        allocator,
        &tracker_store,
        &snapshot,
        now,
    );
    if (check_only) {
        if (config.tcpTransport() == .tls) {
            const tls_config = config.tracker_tcp.tls.?;
            var error_buffer: [zt.tls.error_buffer_length]u8 = @splat(0);
            zt.tls.validateFiles(
                allocator,
                tls_config.certificate_chain_file,
                tls_config.private_key_file,
                switch (tls_config.minimum_version) {
                    .tls1_2 => .tls1_2,
                    .tls1_3 => .tls1_3,
                },
                &error_buffer,
            ) catch |err| {
                log.err(
                    "TLS certificate/key validation failed: {s}: {s}",
                    .{ @errorName(err), std.mem.sliceTo(&error_buffer, 0) },
                );
                return err;
            };
        }
        if (config.management.remote_enabled) {
            const tls_config = config.management.tls.?;
            var error_buffer: [zt.tls.error_buffer_length]u8 = @splat(0);
            zt.tls.validateFiles(
                allocator,
                tls_config.certificate_chain_file,
                tls_config.private_key_file,
                switch (tls_config.minimum_version) {
                    .tls1_2 => .tls1_2,
                    .tls1_3 => .tls1_3,
                },
                &error_buffer,
            ) catch |err| {
                log.err(
                    "remote management TLS certificate/key validation failed: {s}: {s}",
                    .{ @errorName(err), std.mem.sliceTo(&error_buffer, 0) },
                );
                return err;
            };
        }
        std.debug.print(
            "configuration and referenced state valid: {s}\n",
            .{path},
        );
        return;
    }
    var rate_limiter = zt.rate_limit.RateLimiter.init(
        io,
        allocator,
        config.rate_limits.requests_per_second,
        config.rate_limits.burst,
        config.rate_limits.max_prefixes,
    );
    defer rate_limiter.deinit();
    var connect_limiter = try zt.rate_limit.ConnectLimiter.init(
        io,
        allocator,
        if (embedded) zt.rate_limit.ConnectLimiter.embedded_slots else zt.rate_limit.ConnectLimiter.server_slots,
        if (config.udp.connect_limit_per_prefix != 0)
            config.udp.connect_limit_per_prefix
        else
            config.rate_limits.burst,
        if (config.udp.connect_replies_per_second != 0)
            config.udp.connect_replies_per_second
        else if (embedded) 5_000 else 100_000,
        @as(usize, config.network.tcp_workers) + config.udp.workers,
    );
    defer connect_limiter.deinit(allocator);
    var handshake_rate_limiter = zt.rate_limit.RateLimiter.init(
        io,
        allocator,
        config.rate_limits.requests_per_second,
        config.rate_limits.burst,
        config.rate_limits.max_prefixes,
    );
    defer handshake_rate_limiter.deinit();
    var management_rate_limiter = zt.rate_limit.RateLimiter.init(
        io,
        allocator,
        config.management.requests_per_second,
        config.management.burst,
        config.management.max_source_prefixes,
    );
    defer management_rate_limiter.deinit();
    var management_principal_rate_limiter = zt.rate_limit.RateLimiter.init(
        io,
        allocator,
        config.management.principal_requests_per_second,
        config.management.principal_burst,
        config.management.max_principals,
    );
    defer management_principal_rate_limiter.deinit();
    var management_service: zt.management_service.Service = .{
        .io = io,
        .allocator = allocator,
        .store = &control_store,
    };
    const wall_now = zt.server.realNowSeconds(io);
    if (try management_service.adminAccessEnds(wall_now)) |end| {
        if (end == 0)
            log.warn("No administrator token is valid any more, so nobody can manage this tracker.", .{})
        else
            log.warn(
                "Every administrator token expires, the last one in {d} hours. After that nobody can manage this tracker. Rotate one of them (admin-token-rotate) to get a token that does not expire.",
                .{@divFloor(end - wall_now, 3600)},
            );
    }
    var accounting_pipeline: ?zt.accounting_pipeline.Pipeline =
        if (config.accounting.enabled)
            try zt.accounting_pipeline.Pipeline.init(
                io,
                allocator,
                config.data.database_file,
                config.announceWorkerCount(),
                .{
                    .history_key_file = config.accounting.history_key_file,
                    .queue_capacity = config.accounting.queue_capacity,
                    .maximum_batch = config.accounting.maximum_batch,
                    .commit_interval_milliseconds = config.accounting.commit_interval_milliseconds,
                    .database_busy_timeout_milliseconds = config.accounting.database_busy_timeout_milliseconds,
                    .announce_interval_seconds = config.tracker.announce_interval_seconds,
                    .seed_grace_seconds = config.accounting.seed_grace_seconds,
                    .wal_checkpoint_bytes = config.accounting.wal_checkpoint_bytes,
                    .wal_checkpoint_interval_seconds = config.accounting.wal_checkpoint_interval_seconds,
                },
            )
        else
            null;
    defer if (accounting_pipeline) |*pipeline| pipeline.deinit();
    const announce_worker_count = config.announceWorkerCount();
    if (config.reachability.enabled)
        config.reachability.workers = @intCast(@min(
            @as(usize, config.reachability.workers),
            announce_worker_count,
        ));
    var reachability_manager: ?zt.reachability.Manager =
        if (config.reachability.enabled)
            try zt.reachability.Manager.init(
                io,
                allocator,
                announce_worker_count,
                config.reachability.workers,
                config.reachability.queue_capacity_per_worker,
                config.reachability.max_prefixes,
                config.reachability.prefix_interval_seconds,
            )
        else
            null;
    defer if (reachability_manager) |*manager| manager.deinit();
    var ignored_buffer: [64]u8 = undefined;
    const ignored = config.local_network.ignored(&ignored_buffer);
    if (ignored.len != 0)
        log.warn("These local_network settings have no effect, because local_network.enabled is false: {s}. Set it to true or remove them.", .{ignored});
    var local_network: zt.runtime_local_network.Manager = undefined;
    if (config.local_network.enabled)
        try local_network.init(io, config, &policy, &tracker_store);
    var server: zt.server.Server = .{
        .io = io,
        .allocator = allocator,
        .config = config,
        .store = &tracker_store,
        .policy = &policy,
        .management = &management_service,
        .accounting = if (accounting_pipeline) |*pipeline| pipeline else null,
        .reachability = if (reachability_manager) |*manager| manager else null,
        .local_network = if (config.local_network.enabled) &local_network else null,
        .rate_limiter = if (config.rate_limits.enabled) &rate_limiter else null,
        .connect_limiter = if (config.rate_limits.enabled) &connect_limiter else null,
        .handshake_rate_limiter = if (config.rate_limits.enabled and
            config.tcpTransport() == .tls)
            &handshake_rate_limiter
        else
            null,
        .management_rate_limiter = if (config.management.remote_enabled)
            &management_rate_limiter
        else
            null,
        .management_principal_rate_limiter = if (config.management.remote_enabled)
            &management_principal_rate_limiter
        else
            null,
        .connection_tokens = tokens,
        .explicit_workers = explicit_workers,
    };
    if (hooks) |h| {
        zt.runtime_shutdown.reset();
        h.attach(h.context, &server);
    } else try zt.runtime_shutdown.install();
    defer if (hooks) |h| h.attach(h.context, null);
    defer server.connection_tokens.deinit();
    try server.run();
}

fn fileError(comptime what: []const u8, path: []const u8, err: anytype) @TypeOf(err) {
    log.err("Cannot use the " ++ what ++ " {s}: {s}.", .{ path, @errorName(err) });
    return err;
}

fn loadConnectionTokens(
    io: std.Io,
    allocator: std.mem.Allocator,
    config: zt.config.Config,
) !zt.connection_token.ConnectionTokens {
    if (config.udp.connection_secret_file) |path| {
        const bytes = std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(33)) catch |err|
            return fileError("UDP connection secret", path, if (err == error.StreamTooLong) error.InvalidUdpSecretLength else err);
        defer {
            std.crypto.secureZero(u8, bytes);
            allocator.free(bytes);
        }
        if (bytes.len != 32) return fileError("UDP connection secret (exactly 32 bytes)", path, error.InvalidUdpSecretLength);
        return zt.connection_token.ConnectionTokens.init(
            bytes[0..32].*,
            config.udp.connection_slice_seconds,
        );
    }
    log.record("UDP clients reconnect by themselves after each restart; set udp.connection_secret_file to avoid that", .{});
    return zt.connection_token.ConnectionTokens.random(
        io,
        config.udp.connection_slice_seconds,
    );
}
