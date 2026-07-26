const std = @import("std");
const zt = @import("zopentracker");
const log = zt.logging;

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const allocator = std.heap.smp_allocator;
    const args = try init.minimal.args.toSlice(arena);

    if (args.len == 1 or (args.len == 2 and
        (std.mem.eql(u8, args[1], "--help") or std.mem.eql(u8, args[1], "-h"))))
    {
        std.debug.print(
            \\ZOpenTracker {s}
            \\Usage: zopentracker --config <path>
            \\       zopentracker check-config --config <path>
            \\       zopentracker generate-passkey
            \\
            \\One AF_INET6 socket serves mapped IPv4 plus native IPv6 in
            \\dual-stack mode, or native IPv6 only in ipv6_only mode.
            \\
        , .{zt.version.string});
        return;
    }
    if (args.len == 2 and std.mem.eql(u8, args[1], "generate-passkey")) {
        const generated = try zt.policy.generatePasskey(init.io);
        std.debug.print(
            "passkey (show once): {s}\nsha256 digest:      {s}\n",
            .{ &generated.token, &generated.digest },
        );
        return;
    }

    var check_only = false;
    var config_path: ?[]const u8 = null;
    var i: usize = 1;
    if (i < args.len and std.mem.eql(u8, args[i], "check-config")) {
        check_only = true;
        i += 1;
    }
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--config") and i + 1 < args.len) {
            i += 1;
            config_path = args[i];
        } else {
            log.err("unknown or incomplete command-line argument", .{});
            return error.InvalidArguments;
        }
    }
    const path = config_path orelse return error.MissingConfigPath;
    var config = try zt.config.load(init.io, arena, path);
    const cpu_count = std.Thread.getCpuCount() catch 4;
    config.network.tcp_workers = zt.config.resolveTcpWorkers(
        config.network.tcp_workers,
        cpu_count,
        config.network.max_connections,
    );
    config.udp.workers = zt.config.resolveUdpWorkers(config.udp.workers, cpu_count);

    var tracker_store = try zt.store.Store.init(init.io, allocator, .{
        .shard_count = config.tracker.shards,
        .max_swarms = config.tracker.max_swarms,
        .max_peers = config.tracker.max_peers,
        .max_peers_per_swarm = config.tracker.max_peers_per_swarm,
        .max_numwant = config.tracker.max_numwant,
        .auto_register_public = config.tracker.auto_register_public,
        .announce_interval_seconds = config.tracker.announce_interval_seconds,
        .peer_timeout_seconds = config.tracker.peer_timeout_seconds,
        .empty_swarm_timeout_seconds = config.tracker.empty_swarm_timeout_seconds,
    });
    defer tracker_store.deinit();

    var policy = zt.policy.Policy.init(init.io, allocator);
    defer policy.deinit();
    const now = zt.server.nowSeconds(init.io);
    if (config.private.policy_file) |policy_path| {
        try policy.reload(
            allocator,
            &tracker_store,
            config.private.credentials_file,
            policy_path,
            now,
        );
    }
    if (config.persistence.enabled) {
        const restored = try zt.persistence.restore(
            init.io,
            allocator,
            &tracker_store,
            config.persistence.snapshot_file,
            now,
        );
        log.info("restored {d} swarm counters", .{restored});
    }

    const tokens = try loadConnectionTokens(init.io, allocator, config);
    if (check_only) {
        std.debug.print(
            "configuration and referenced state valid: {s}\n",
            .{path},
        );
        return;
    }
    var rate_limiter = zt.rate_limit.RateLimiter.init(
        init.io,
        allocator,
        config.rate_limits.requests_per_second,
        config.rate_limits.burst,
        config.rate_limits.max_prefixes,
    );
    defer rate_limiter.deinit();
    var server: zt.server.Server = .{
        .io = init.io,
        .allocator = allocator,
        .config = config,
        .store = &tracker_store,
        .policy = &policy,
        .rate_limiter = if (config.rate_limits.enabled) &rate_limiter else null,
        .connection_tokens = tokens,
    };
    try zt.runtime_shutdown.install();
    try server.run();
}

fn loadConnectionTokens(
    io: std.Io,
    allocator: std.mem.Allocator,
    config: zt.config.Config,
) !zt.connection_token.ConnectionTokens {
    if (config.udp.connection_secret_file) |path| {
        const bytes = try std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(33));
        defer allocator.free(bytes);
        if (bytes.len != 32) return error.InvalidUdpSecretLength;
        return zt.connection_token.ConnectionTokens.init(
            bytes[0..32].*,
            config.udp.connection_slice_seconds,
        );
    }
    log.warn("using an ephemeral UDP connection secret; tokens reset on restart", .{});
    return zt.connection_token.ConnectionTokens.random(
        io,
        config.udp.connection_slice_seconds,
    );
}
