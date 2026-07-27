const std = @import("std");
const builtin = @import("builtin");
const zt = @import("zopentracker");
const log = zt.logging;

var cli_output_options: zt.management_output.Options = .{};
var cli_profile_directory: ?[]const u8 = null;

pub fn main(init: std.process.Init) !void {
    configureWindowsUtf8Console(init);
    const arena = init.arena.allocator();
    const allocator = std.heap.smp_allocator;
    const raw_args = try init.minimal.args.toSlice(arena);
    const args = try parseGlobalCliOptions(init, arena, raw_args);
    configureLogging(init);

    if (args.len == 1 or (args.len == 2 and
        (std.mem.eql(u8, args[1], "--help") or std.mem.eql(u8, args[1], "-h"))))
    {
        std.debug.print(
            \\ZOpenTracker {s}
            \\Usage: zopentracker --config <path>
            \\       zopentracker check-config --config <path>
            \\       zopentracker init --data-dir <path> [--admin-name <name>]
            \\                        [--plaintext]
            \\       zopentracker database check --data-dir <path>
            \\       zopentracker database migrate --data-dir <path>
            \\       zopentracker backup create --data-dir <path> --out <path>
            \\       zopentracker backup verify <path>
            \\       zopentracker import-v1 --credentials <path>
            \\                              --torrents <path> --dry-run
            \\       zopentracker tls inspect --cert <path>
            \\       zopentracker tls verify-pair --cert <path> --key <path>
            \\       zopentracker tls status [--profile <name>]
            \\       zopentracker tls reload [--profile <name>]
            \\                              [--idempotency-key <key>]
            \\       zopentracker tls generate-csr --hostname <name-or-address>
            \\                       --out <path> --key-out <path>
            \\       zopentracker tls generate-self-signed --hostname <name-or-address>
            \\                       --days <1..3650> --cert-out <path>
            \\                       --key-out <path>
            \\       zopentracker auth login --endpoint <http[s]://host:port>
            \\                       --token-stdin [--profile <name>]
            \\                       [--ca <certificate-file>]
            \\       zopentracker auth logout [--profile <name>]
            \\       zopentracker console [--profile <name>]
            \\       zopentracker health|ready|status [--profile <name>]
            \\       zopentracker metrics [--profile <name>]
            \\       zopentracker shutdown|reload [--profile <name>]
            \\                       [--idempotency-key <key>]
            \\       zopentracker admin add --name <name>
            \\                       [--expires <duration>]
            \\       zopentracker admin list
            \\       zopentracker admin enable|disable <admin>
            \\       zopentracker admin token list
            \\       zopentracker admin token issue <admin>
            \\                       [--label <text>] [--expires <duration>]
            \\       zopentracker admin token revoke <token-id>
            \\       zopentracker admin token rotate <token-id>
            \\       zopentracker settings get
            \\       zopentracker settings set <key> <value>
            \\       zopentracker audit list
            \\       zopentracker ban add --user <name>|--ip <address/prefix>
            \\                       |--credential <id>|--torrent <hash>
            \\                       |--client-prefix <bytes> --reason <text>
            \\                       [--expires <duration>]
            \\       zopentracker ban list
            \\       zopentracker ban remove <ban-id>
            \\       zopentracker client-rule add --allow|--deny|--warn
            \\                       [--peer-prefix <bytes>]
            \\                       [--user-agent <pattern>]
            \\                       --reason <text> [--expires <duration>]
            \\       zopentracker client-rule list
            \\       zopentracker client-rule remove <rule-id>
            \\       zopentracker user add --name <name>
            \\                       [--issue-http-passkey]
            \\                       [--profile <name>]
            \\       zopentracker user passkey issue <user>
            \\                       --channel <http|udp>
            \\       zopentracker user passkey list
            \\       zopentracker user passkey rotate <user>
            \\                       --channel <http|udp> --grace <duration>
            \\       zopentracker user passkey revoke <credential-id>
            \\       zopentracker user passkey expire <credential-id>
            \\                       --in <duration>
            \\       zopentracker user list [--profile <name>]
            \\       zopentracker user enable|disable <user>
            \\       zopentracker user delete <user> --yes
            \\       zopentracker user group add|remove <user> <group>
            \\       zopentracker user limits show [<user>]
            \\       zopentracker user limits set <user>|--default
            \\                       --max-sessions <count>
            \\                       --max-leech-torrents <count>
            \\                       --max-seed-torrents <count>
            \\                       --max-sessions-per-torrent <count>
            \\                       --max-source-prefixes <count>
            \\                       --requests-per-second <count>
            \\                       --request-burst <count>
            \\                       --minimum-announce-interval <duration>
            \\       zopentracker user limits clear <user>
            \\       zopentracker group add --name <name>
            \\       zopentracker group list
            \\       zopentracker group delete <group> --yes
            \\       zopentracker torrent add (--info-hash <hex>
            \\                       --size <bytes>|--torrent-file <path>)
            \\                       --access <public|private|denied>
            \\       zopentracker torrent personalize --torrent-file <path>
            \\                       --tracker-base <https://host:port>
            \\                       --passkey-stdin --out <path>
            \\       zopentracker torrent list
            \\       zopentracker torrent show <hash-or-id>
            \\       zopentracker torrent remove <hash-or-id>
            \\       zopentracker torrent access set <hash> <access>
            \\       zopentracker torrent group add|remove <hash> <group>
            \\       zopentracker torrent multiplier set <hash>
            \\                       --upload <factor> --download <factor>
            \\       zopentracker torrent seed-policy set <hash>
            \\                       --minimum-seed <duration>
            \\                       --minimum-ratio <factor>
            \\                       --completion-grace <duration>
            \\                       --deadline <duration>
            \\                       --allowed-active-violations <count>
            \\       zopentracker accounting user <user>
            \\       zopentracker accounting torrent <torrent>
            \\       zopentracker accounting user-torrent <user> <torrent>
            \\       zopentracker accounting sessions
            \\       zopentracker accounting snatches
            \\       zopentracker accounting reconcile --dry-run
            \\       zopentracker accounting adjust <user>
            \\                       [--torrent <torrent>]
            \\                       [--upload-credit <signed-bytes>]
            \\                       [--download-charge <signed-bytes>]
            \\                       --reason <text>
            \\       zopentracker ratio policy show [--user <user>]
            \\       zopentracker ratio policy set [--user <user>]
            \\                       --minimum <factor>
            \\                       --download-grace <bytes>
            \\                       --account-age-grace <duration>
            \\                       --maximum-hit-and-runs <count>
            \\                       [--restriction <duration>
            \\                        |--until-recovered]
            \\                       [--seed-only-recovery <true|false>]
            \\       zopentracker anomaly policy show
            \\       zopentracker anomaly policy set
            \\                       --maximum-upload-bytes-per-second <bytes>
            \\                       --maximum-download-bytes-per-second <bytes>
            \\                       --large-baseline-bytes <bytes>
            \\                       --identity-window <duration>
            \\                       --maximum-keys-per-peer <count>
            \\                       --maximum-sources-per-credential <count>
            \\                       --retention <duration>
            \\       zopentracker anomaly heuristic show
            \\       zopentracker anomaly heuristic set --enabled <bool>
            \\                       --decay-interval <duration>
            \\                       --decay-points <points>
            \\                       --maximum-score <points>
            \\                       --warn-threshold <points>
            \\                       --throttle-threshold <points>
            \\                       --hold-credit-threshold <points>
            \\                       --quarantine-threshold <points>
            \\                       --restrict-leech-threshold <points>
            \\                       --response-duration <duration>
            \\                       --throttle-rate <requests/s>
            \\                       --throttle-burst <count>
            \\                       --throttle-minimum-interval <duration>
            \\       zopentracker anomaly kind set <kind>
            \\                       --enabled <bool> --points <points>
            \\                       --cap <points>
            \\       zopentracker anomaly list
            \\       zopentracker anomaly show <id>
            \\       zopentracker anomaly review <id> --reason <text>
            \\       zopentracker anomaly resolve <id> --reason <text>
            \\       zopentracker anomaly dismiss <id> --reason <text>
            \\       zopentracker anomaly held-credit list
            \\       zopentracker anomaly held-credit restore <id>
            \\                       --reason <text>
            \\       zopentracker hit-and-run list
            \\       zopentracker hit-and-run waive|reset <snatch-id>
            \\                       --reason <text>
            \\       zopentracker bonus show <user>
            \\       zopentracker bonus grant|deduct <user> <points>
            \\                       --reason <text>
            \\       zopentracker bonus redeem <user> <points>
            \\                       --upload-credit <bytes>
            \\                       --reason <text>
            \\       zopentracker bonus policy show
            \\       zopentracker bonus policy set --enabled <true|false>
            \\                       --points-per-seed-hour <points>
            \\                       --maximum-credited-torrents <count>
            \\                       --minimum-seed <duration>
            \\                       --balance-cap <points>
            \\                       [--automatic-threshold <points>
            \\                        --automatic-redeem <points>
            \\                        --automatic-upload-credit <bytes>]
            \\       zopentracker generate-passkey
            \\
            \\Management presentation options:
            \\  --json                    Stable machine-readable JSON
            \\  --plain                   Human-readable text without color
            \\  --color <auto|always|never>
            \\  --no-color                Alias for --color never
            \\  --profile-dir <path>      Absolute credential/profile directory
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
    if (args.len >= 2 and std.mem.eql(u8, args[1], "init")) {
        return runInit(init, allocator, args);
    }
    if (args.len >= 2 and std.mem.eql(u8, args[1], "database")) {
        return runDatabase(allocator, args);
    }
    if (args.len >= 2 and std.mem.eql(u8, args[1], "backup")) {
        return runBackup(init.io, allocator, args);
    }
    if (args.len >= 2 and std.mem.eql(u8, args[1], "import-v1")) {
        return runImportV1(init.io, allocator, args);
    }
    if (args.len >= 3 and std.mem.eql(u8, args[1], "tls") and
        std.mem.eql(u8, args[2], "status"))
    {
        const profile_name = try parseReadProfile(args, 3);
        return managementGet(
            init,
            allocator,
            profile_name,
            "/admin/v1/tls-status",
        );
    }
    if (args.len >= 3 and std.mem.eql(u8, args[1], "tls") and
        std.mem.eql(u8, args[2], "reload"))
    {
        const options = try parseProfileAndRequestId(args, 3);
        return managementPost(
            init,
            allocator,
            options.profile_name,
            "/admin/v1/tls-reload",
            options.request_id,
            "{}",
        );
    }
    if (args.len >= 2 and std.mem.eql(u8, args[1], "tls")) {
        return runTls(init.io, allocator, args);
    }
    if (args.len >= 2 and std.mem.eql(u8, args[1], "auth")) {
        return runAuth(init, allocator, args);
    }
    if (args.len >= 2 and std.mem.eql(u8, args[1], "console")) {
        return runConsole(init, allocator, args);
    }
    if (args.len >= 2 and
        (std.mem.eql(u8, args[1], "shutdown") or
            std.mem.eql(u8, args[1], "reload")))
    {
        const options = try parseProfileAndRequestId(args, 2);
        const path = if (std.mem.eql(u8, args[1], "shutdown"))
            "/admin/v1/shutdown"
        else
            "/admin/v1/reload";
        return managementPost(
            init,
            allocator,
            options.profile_name,
            path,
            options.request_id,
            "{}",
        );
    }
    if (args.len >= 2 and
        (std.mem.eql(u8, args[1], "health") or
            std.mem.eql(u8, args[1], "ready") or
            std.mem.eql(u8, args[1], "status") or
            std.mem.eql(u8, args[1], "metrics")))
    {
        return runManagementRead(init, allocator, args);
    }
    if (args.len >= 2 and std.mem.eql(u8, args[1], "user")) {
        return runUser(init, allocator, args);
    }
    if (args.len >= 2 and std.mem.eql(u8, args[1], "admin")) {
        return runAdmin(init, allocator, args);
    }
    if (args.len >= 2 and std.mem.eql(u8, args[1], "settings")) {
        return runSettings(init, allocator, args);
    }
    if (args.len >= 2 and std.mem.eql(u8, args[1], "audit")) {
        if (args.len < 3 or !std.mem.eql(u8, args[2], "list"))
            return error.UnknownAuditCommand;
        const profile_name = try parseReadProfile(args, 3);
        return managementGet(
            init,
            allocator,
            profile_name,
            "/admin/v1/audit",
        );
    }
    if (args.len >= 2 and std.mem.eql(u8, args[1], "ban")) {
        return runBan(init, allocator, args);
    }
    if (args.len >= 2 and std.mem.eql(u8, args[1], "client-rule")) {
        return runClientRule(init, allocator, args);
    }
    if (args.len >= 2 and std.mem.eql(u8, args[1], "group")) {
        return runGroup(init, allocator, args);
    }
    if (args.len >= 2 and std.mem.eql(u8, args[1], "torrent")) {
        return runTorrent(init, allocator, args);
    }
    if (args.len >= 2 and std.mem.eql(u8, args[1], "accounting")) {
        return runAccounting(init, allocator, args);
    }
    if (args.len >= 2 and std.mem.eql(u8, args[1], "ratio")) {
        return runRatio(init, allocator, args);
    }
    if (args.len >= 2 and std.mem.eql(u8, args[1], "anomaly")) {
        return runAnomaly(init, allocator, args);
    }
    if (args.len >= 2 and std.mem.eql(u8, args[1], "hit-and-run")) {
        return runHitAndRun(init, allocator, args);
    }
    if (args.len >= 2 and std.mem.eql(u8, args[1], "bonus")) {
        return runBonus(init, allocator, args);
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
    log.info("Starting ZOpenTracker {s}", .{zt.version.string});
    log.info("Configuration loaded from {s}", .{path});
    const cpu_count = std.Thread.getCpuCount() catch 4;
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
            "private UDP is enabled: BEP 15/41 traffic and UDP passkeys are plaintext and can be observed or modified on-path; use HTTPS or a trusted VPN when confidentiality matters",
            .{},
        );
    }

    var tracker_store = try zt.store.Store.init(init.io, allocator, .{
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

    var policy = zt.policy.Policy.init(init.io, allocator);
    defer policy.deinit();
    const now = zt.server.nowSeconds(init.io);

    const tokens = try loadConnectionTokens(init.io, allocator, config);
    var control_store = try zt.control_store.ControlStore.open(
        allocator,
        config.data.database_file,
        check_only,
    );
    defer control_store.close();
    var snapshot = try zt.control_cache.Snapshot.build(
        allocator,
        &control_store,
        zt.server.realNowSeconds(init.io),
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
        init.io,
        allocator,
        config.rate_limits.requests_per_second,
        config.rate_limits.burst,
        config.rate_limits.max_prefixes,
    );
    defer rate_limiter.deinit();
    var handshake_rate_limiter = zt.rate_limit.RateLimiter.init(
        init.io,
        allocator,
        config.rate_limits.requests_per_second,
        config.rate_limits.burst,
        config.rate_limits.max_prefixes,
    );
    defer handshake_rate_limiter.deinit();
    var management_rate_limiter = zt.rate_limit.RateLimiter.init(
        init.io,
        allocator,
        config.management.requests_per_second,
        config.management.burst,
        config.management.max_source_prefixes,
    );
    defer management_rate_limiter.deinit();
    var management_principal_rate_limiter = zt.rate_limit.RateLimiter.init(
        init.io,
        allocator,
        config.management.principal_requests_per_second,
        config.management.principal_burst,
        config.management.max_principals,
    );
    defer management_principal_rate_limiter.deinit();
    var management_service: zt.management_service.Service = .{
        .io = init.io,
        .allocator = allocator,
        .store = &control_store,
    };
    var accounting_pipeline: ?zt.accounting_pipeline.Pipeline =
        if (config.accounting.enabled)
            try zt.accounting_pipeline.Pipeline.init(
                init.io,
                allocator,
                config.data.database_file,
                @as(usize, config.network.tcp_workers) +
                    @as(usize, config.udp.workers),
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
    const announce_worker_count = @as(usize, config.network.tcp_workers) +
        @as(usize, config.udp.workers);
    if (config.reachability.enabled)
        config.reachability.workers = @intCast(@min(
            @as(usize, config.reachability.workers),
            announce_worker_count,
        ));
    var reachability_manager: ?zt.reachability.Manager =
        if (config.reachability.enabled)
            try zt.reachability.Manager.init(
                init.io,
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
    var server: zt.server.Server = .{
        .io = init.io,
        .allocator = allocator,
        .config = config,
        .store = &tracker_store,
        .policy = &policy,
        .management = &management_service,
        .accounting = if (accounting_pipeline) |*pipeline| pipeline else null,
        .reachability = if (reachability_manager) |*manager| manager else null,
        .rate_limiter = if (config.rate_limits.enabled) &rate_limiter else null,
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
    };
    try zt.runtime_shutdown.install();
    try server.run();
}

fn configureLogging(init: std.process.Init) void {
    const stderr = std.Io.File.stderr();
    const terminal = stderr.isTty(init.io) catch false;
    const human = cli_output_options.mode != .json and
        (terminal or cli_output_options.mode == .plain);
    const color = human and cli_output_options.mode == .human and
        zt.management_output.resolveColorForFile(
            init.io,
            init.environ_map,
            cli_output_options.color,
            stderr,
        );
    log.configure(human, color);
}

fn configureWindowsUtf8Console(init: std.process.Init) void {
    if (comptime builtin.os.tag != .windows) return;

    const stdout_is_terminal =
        std.Io.File.stdout().isTty(init.io) catch false;
    const stderr_is_terminal =
        std.Io.File.stderr().isTty(init.io) catch false;
    if (!stdout_is_terminal and !stderr_is_terminal) return;

    // Native Windows processes inherit the console code page independently
    // of PowerShell's own text encoding. Match the UTF-8 bytes emitted by the
    // human renderer so Windows Terminal decodes symbols and box drawing
    // characters correctly.
    _ = SetConsoleOutputCP(windows_utf8_code_page);
    _ = SetConsoleCP(windows_utf8_code_page);
}

const windows_utf8_code_page: c_uint = 65001;

extern "kernel32" fn SetConsoleOutputCP(
    code_page: c_uint,
) callconv(.winapi) c_int;

extern "kernel32" fn SetConsoleCP(
    code_page: c_uint,
) callconv(.winapi) c_int;

fn runInit(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    var data_dir: ?[]const u8 = null;
    var admin_name: []const u8 = "admin";
    var plaintext = false;
    var i: usize = 2;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--data-dir") and i + 1 < args.len) {
            i += 1;
            data_dir = args[i];
        } else if (std.mem.eql(u8, args[i], "--admin-name") and i + 1 < args.len) {
            i += 1;
            admin_name = args[i];
        } else if (std.mem.eql(u8, args[i], "--plaintext")) {
            plaintext = true;
        } else {
            return error.InvalidInitArgument;
        }
    }
    const directory = data_dir orelse return error.MissingDataDirectory;
    const result = try zt.bootstrap.initialize(
        init.io,
        allocator,
        .{
            .data_dir = directory,
            .admin_name = admin_name,
            .plaintext = plaintext,
        },
        zt.server.realNowSeconds(init.io),
    );
    std.debug.print(
        \\initialized ZOpenTracker data at: {s}
        \\administrator: {s} (id {d})
        \\admin token (show once): {s}
        \\configuration transport: {s}
        \\
    , .{
        directory,
        admin_name,
        result.admin_id,
        &result.credential.token,
        if (plaintext) "plaintext (explicit)" else "TLS (default)",
    });
    if (!plaintext) {
        std.debug.print(
            "install the configured certificate and private key before serving\n",
            .{},
        );
    }
}

fn runDatabase(
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 3) return error.MissingDatabaseCommand;
    const command = args[2];
    var data_dir: ?[]const u8 = null;
    var i: usize = 3;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--data-dir") and i + 1 < args.len) {
            i += 1;
            data_dir = args[i];
        } else {
            return error.InvalidDatabaseArgument;
        }
    }
    const directory = data_dir orelse return error.MissingDataDirectory;
    const version = if (std.mem.eql(u8, command, "check"))
        try zt.bootstrap.check(allocator, directory)
    else if (std.mem.eql(u8, command, "migrate"))
        try zt.bootstrap.migrate(allocator, directory)
    else
        return error.UnknownDatabaseCommand;
    std.debug.print(
        "database {s} succeeded: schema version {d}\n",
        .{ command, version },
    );
}

fn runBackup(
    io: std.Io,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 3) return error.MissingBackupCommand;
    if (std.mem.eql(u8, args[2], "verify")) {
        if (args.len != 4) return error.InvalidBackupArgument;
        try zt.bootstrap.verifyBackup(allocator, args[3]);
        std.debug.print("backup verified: {s}\n", .{args[3]});
        return;
    }
    if (!std.mem.eql(u8, args[2], "create"))
        return error.UnknownBackupCommand;
    var data_dir: ?[]const u8 = null;
    var output: ?[]const u8 = null;
    var i: usize = 3;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--data-dir") and i + 1 < args.len) {
            i += 1;
            data_dir = args[i];
        } else if (std.mem.eql(u8, args[i], "--out") and i + 1 < args.len) {
            i += 1;
            output = args[i];
        } else {
            return error.InvalidBackupArgument;
        }
    }
    const directory = data_dir orelse return error.MissingDataDirectory;
    const path = output orelse return error.MissingBackupPath;
    try zt.bootstrap.backup(io, allocator, directory, path);
    std.debug.print("backup created and verified: {s}\n", .{path});
}

fn runImportV1(
    io: std.Io,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    var credentials_path: ?[]const u8 = null;
    var torrents_path: ?[]const u8 = null;
    var dry_run = false;
    var i: usize = 2;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--credentials") and i + 1 < args.len) {
            i += 1;
            credentials_path = args[i];
        } else if (std.mem.eql(u8, args[i], "--torrents") and i + 1 < args.len) {
            i += 1;
            torrents_path = args[i];
        } else if (std.mem.eql(u8, args[i], "--dry-run")) {
            dry_run = true;
        } else {
            return error.InvalidImportArgument;
        }
    }
    if (!dry_run) return error.ImportRequiresDryRun;
    const summary = try zt.policy.validateFiles(
        io,
        allocator,
        credentials_path orelse return error.MissingCredentialsPath,
        torrents_path orelse return error.MissingTorrentsPath,
    );
    std.debug.print(
        \\v1 import dry-run valid
        \\users: {d} ({d} enabled)
        \\credentials: {d}
        \\torrents: {d} ({d} public, {d} private, {d} denied)
        \\no files or database rows were changed
        \\
    , .{
        summary.users,
        summary.enabled_users,
        summary.credentials,
        summary.torrents,
        summary.public_torrents,
        summary.private_torrents,
        summary.denied_torrents,
    });
}

fn runTls(
    io: std.Io,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 3) return error.MissingTlsCommand;
    const command = args[2];
    var certificate: ?[]const u8 = null;
    var private_key: ?[]const u8 = null;
    var hostname: ?[]const u8 = null;
    var output_path: ?[]const u8 = null;
    var key_output_path: ?[]const u8 = null;
    var days: ?u16 = null;
    var i: usize = 3;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--cert") and i + 1 < args.len) {
            i += 1;
            certificate = args[i];
        } else if (std.mem.eql(u8, args[i], "--key") and i + 1 < args.len) {
            i += 1;
            private_key = args[i];
        } else if (std.mem.eql(u8, args[i], "--hostname") and i + 1 < args.len) {
            i += 1;
            hostname = args[i];
        } else if (std.mem.eql(u8, args[i], "--out") and i + 1 < args.len) {
            i += 1;
            output_path = args[i];
        } else if (std.mem.eql(u8, args[i], "--cert-out") and i + 1 < args.len) {
            i += 1;
            output_path = args[i];
        } else if (std.mem.eql(u8, args[i], "--key-out") and i + 1 < args.len) {
            i += 1;
            key_output_path = args[i];
        } else if (std.mem.eql(u8, args[i], "--days") and i + 1 < args.len) {
            i += 1;
            days = std.fmt.parseInt(u16, args[i], 10) catch
                return error.InvalidCertificateLifetime;
        } else {
            return error.InvalidTlsArgument;
        }
    }
    var error_buffer: [zt.tls.error_buffer_length]u8 = @splat(0);
    if (std.mem.eql(u8, command, "inspect")) {
        if (private_key != null or hostname != null or output_path != null or
            key_output_path != null or days != null)
        {
            return error.InvalidTlsArgument;
        }
        const certificate_path = certificate orelse
            return error.MissingCertificatePath;
        var output: [8192]u8 = undefined;
        const details = zt.tls.inspectCertificate(
            allocator,
            certificate_path,
            &output,
            &error_buffer,
        ) catch |err| {
            log.err(
                "certificate inspection failed: {s}: {s}",
                .{ @errorName(err), std.mem.sliceTo(&error_buffer, 0) },
            );
            return err;
        };
        std.debug.print("{s}", .{details});
        return;
    }
    if (std.mem.eql(u8, command, "verify-pair")) {
        if (hostname != null or output_path != null or
            key_output_path != null or days != null)
        {
            return error.InvalidTlsArgument;
        }
        const certificate_path = certificate orelse
            return error.MissingCertificatePath;
        const private_key_path = private_key orelse
            return error.MissingPrivateKeyPath;
        zt.tls.validateFiles(
            allocator,
            certificate_path,
            private_key_path,
            .tls1_2,
            &error_buffer,
        ) catch |err| {
            log.err(
                "certificate/key verification failed: {s}: {s}",
                .{ @errorName(err), std.mem.sliceTo(&error_buffer, 0) },
            );
            return err;
        };
        std.debug.print("certificate and private key match\n", .{});
        return;
    }
    if (std.mem.eql(u8, command, "generate-csr")) {
        if (certificate != null or private_key != null or days != null)
            return error.InvalidTlsArgument;
        var csr: [8192]u8 = undefined;
        var key: [4096]u8 = undefined;
        const generated = zt.tls.generateCsr(
            allocator,
            hostname orelse return error.MissingHostname,
            &csr,
            &key,
            &error_buffer,
        ) catch |err| {
            log.err(
                "certificate request generation failed: {s}: {s}",
                .{ @errorName(err), std.mem.sliceTo(&error_buffer, 0) },
            );
            return err;
        };
        const csr_path = output_path orelse return error.MissingOutputPath;
        const key_path = key_output_path orelse
            return error.MissingPrivateKeyOutputPath;
        try writeGeneratedPair(
            io,
            csr_path,
            generated.csr,
            key_path,
            generated.private_key,
        );
        std.debug.print(
            "certificate request written to {s}\nprivate key written to {s}\n",
            .{ csr_path, key_path },
        );
        return;
    }
    if (std.mem.eql(u8, command, "generate-self-signed")) {
        if (certificate != null or private_key != null)
            return error.InvalidTlsArgument;
        const lifetime_days = days orelse
            return error.MissingCertificateLifetime;
        if (lifetime_days == 0 or lifetime_days > 3650)
            return error.InvalidCertificateLifetime;
        const real_seconds = std.Io.Clock.real.now(io).toSeconds();
        if (real_seconds < 0) return error.InvalidCertificateTime;
        const now: u64 = @intCast(real_seconds);
        const lifetime_seconds = @as(u64, lifetime_days) * 24 * 60 * 60;
        const expires = std.math.add(u64, now, lifetime_seconds) catch
            return error.InvalidCertificateLifetime;
        var not_before = try formatCertificateTime(now);
        var not_after = try formatCertificateTime(expires);
        var cert: [8192]u8 = undefined;
        var key: [4096]u8 = undefined;
        const generated = zt.tls.generateSelfSigned(
            allocator,
            hostname orelse return error.MissingHostname,
            &not_before,
            &not_after,
            &cert,
            &key,
            &error_buffer,
        ) catch |err| {
            log.err(
                "self-signed certificate generation failed: {s}: {s}",
                .{ @errorName(err), std.mem.sliceTo(&error_buffer, 0) },
            );
            return err;
        };
        const certificate_path = output_path orelse
            return error.MissingCertificateOutputPath;
        const key_path = key_output_path orelse
            return error.MissingPrivateKeyOutputPath;
        try writeGeneratedPair(
            io,
            certificate_path,
            generated.certificate,
            key_path,
            generated.private_key,
        );
        std.debug.print(
            "self-signed certificate written to {s}\nprivate key written to {s}\n",
            .{ certificate_path, key_path },
        );
        return;
    }
    return error.UnknownTlsCommand;
}

fn runAuth(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 3) return error.MissingAuthCommand;
    const command = args[2];
    var profile_name: []const u8 = "default";
    var endpoint: ?[]const u8 = null;
    var ca_file: ?[]const u8 = null;
    var token_stdin = false;
    var i: usize = 3;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--profile") and i + 1 < args.len) {
            i += 1;
            profile_name = args[i];
        } else if (std.mem.eql(u8, args[i], "--endpoint") and
            i + 1 < args.len)
        {
            i += 1;
            endpoint = args[i];
        } else if (std.mem.eql(u8, args[i], "--token-stdin")) {
            token_stdin = true;
        } else if (std.mem.eql(u8, args[i], "--ca") and i + 1 < args.len) {
            i += 1;
            ca_file = args[i];
        } else {
            return error.InvalidAuthArgument;
        }
    }
    const directory = try profileDirectory(init, allocator);
    defer allocator.free(directory);
    if (std.mem.eql(u8, command, "logout")) {
        if (endpoint != null or token_stdin or ca_file != null)
            return error.InvalidAuthArgument;
        try zt.management_profile.remove(
            init.io,
            allocator,
            directory,
            profile_name,
        );
        std.debug.print("removed management profile: {s}\n", .{profile_name});
        return;
    }
    if (!std.mem.eql(u8, command, "login"))
        return error.UnknownAuthCommand;
    if (!token_stdin) return error.TokenStdinRequired;
    const management_endpoint = endpoint orelse return error.MissingEndpoint;
    const absolute_ca_file: ?[:0]u8 = if (ca_file) |path|
        try std.Io.Dir.cwd().realPathFileAlloc(
            init.io,
            path,
            allocator,
        )
    else
        null;
    defer if (absolute_ca_file) |path| allocator.free(path);
    var stdin_buffer: [256]u8 = undefined;
    var stdin_reader = std.Io.File.stdin().readerStreaming(
        init.io,
        &stdin_buffer,
    );
    const token_input = try stdin_reader.interface.allocRemaining(
        allocator,
        .limited(1024),
    );
    defer {
        @memset(token_input, 0);
        allocator.free(token_input);
    }
    const token = std.mem.trim(u8, token_input, " \t\r\n");
    try zt.policy.validateToken(token);
    var response_buffer: [16 * 1024]u8 = undefined;
    const response = try zt.management_client.get(
        init.io,
        allocator,
        management_endpoint,
        "/admin/v1/whoami",
        token,
        absolute_ca_file,
        &response_buffer,
    );
    if (response.status != .ok) {
        try writeManagementResponse(init, allocator, response.body);
        return error.AuthenticationFailed;
    }
    try zt.management_profile.save(
        init.io,
        allocator,
        directory,
        profile_name,
        management_endpoint,
        token,
        absolute_ca_file,
    );
    std.debug.print(
        "authenticated and saved management profile: {s}\n",
        .{profile_name},
    );
    try writeManagementResponse(init, allocator, response.body);
}

fn runManagementRead(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    const command = args[1];
    var profile_name: []const u8 = "default";
    var format: ?[]const u8 = null;
    var i: usize = 2;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--profile") and i + 1 < args.len) {
            i += 1;
            profile_name = args[i];
        } else if (std.mem.eql(u8, args[i], "--format") and
            i + 1 < args.len and std.mem.eql(u8, command, "metrics"))
        {
            i += 1;
            format = args[i];
        } else {
            return error.InvalidManagementArgument;
        }
    }
    if (format) |value| {
        if (!std.mem.eql(u8, value, "human") and
            !std.mem.eql(u8, value, "prometheus"))
            return error.UnsupportedMetricsFormat;
    }
    const directory = try profileDirectory(init, allocator);
    defer allocator.free(directory);
    var profile = try zt.management_profile.load(
        init.io,
        allocator,
        directory,
        profile_name,
    );
    defer profile.deinit();
    const path = try std.fmt.allocPrint(
        allocator,
        "/admin/v1/{s}",
        .{command},
    );
    defer allocator.free(path);
    var response_buffer: [zt.management_client.max_response_bytes]u8 =
        undefined;
    const response = try zt.management_client.get(
        init.io,
        allocator,
        profile.endpoint,
        path,
        profile.token,
        profile.ca_file,
        &response_buffer,
    );
    try writeManagementResponse(init, allocator, response.body);
    if (response.status.class() != .success)
        return error.ManagementRequestFailed;
}

fn runAccounting(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 3) return error.UnknownAccountingCommand;
    const command = args[2];
    if (std.mem.eql(u8, command, "adjust")) {
        if (args.len < 4) return error.MissingUserIdentifier;
        const user = args[3];
        var torrent: ?[]const u8 = null;
        var upload_credit_delta: i64 = 0;
        var download_charge_delta: i64 = 0;
        var reason: ?[]const u8 = null;
        var profile_name: []const u8 = "default";
        var request_id: ?[]const u8 = null;
        var i: usize = 4;
        while (i < args.len) : (i += 1) {
            if (std.mem.eql(u8, args[i], "--torrent") and i + 1 < args.len) {
                i += 1;
                torrent = args[i];
                try validateAccountingTorrentIdentifier(args[i]);
            } else if (std.mem.eql(u8, args[i], "--upload-credit") and
                i + 1 < args.len)
            {
                i += 1;
                upload_credit_delta = std.fmt.parseInt(i64, args[i], 10) catch
                    return error.InvalidAccountingAdjustment;
            } else if (std.mem.eql(u8, args[i], "--download-charge") and
                i + 1 < args.len)
            {
                i += 1;
                download_charge_delta = std.fmt.parseInt(
                    i64,
                    args[i],
                    10,
                ) catch return error.InvalidAccountingAdjustment;
            } else if (std.mem.eql(u8, args[i], "--reason") and
                i + 1 < args.len)
            {
                i += 1;
                reason = args[i];
            } else if (std.mem.eql(u8, args[i], "--profile") and
                i + 1 < args.len)
            {
                i += 1;
                profile_name = args[i];
            } else if (std.mem.eql(u8, args[i], "--idempotency-key") and
                i + 1 < args.len)
            {
                i += 1;
                request_id = args[i];
            } else return error.InvalidAccountingArgument;
        }
        if (upload_credit_delta == 0 and download_charge_delta == 0)
            return error.EmptyAccountingAdjustment;
        const Body = struct {
            user: []const u8,
            torrent: ?[]const u8,
            upload_credit_delta: i64,
            download_charge_delta: i64,
            reason: []const u8,
        };
        const body = try std.json.Stringify.valueAlloc(
            allocator,
            Body{
                .user = user,
                .torrent = torrent,
                .upload_credit_delta = upload_credit_delta,
                .download_charge_delta = download_charge_delta,
                .reason = reason orelse return error.MissingAdjustmentReason,
            },
            .{},
        );
        defer allocator.free(body);
        return managementPost(
            init,
            allocator,
            profile_name,
            "/admin/v1/accounting/adjust",
            request_id,
            body,
        );
    }
    if (std.mem.eql(u8, command, "sessions") or
        std.mem.eql(u8, command, "snatches"))
    {
        const profile_name = try parseReadProfile(args, 3);
        var path_buffer: [64]u8 = undefined;
        const path = try std.fmt.bufPrint(
            &path_buffer,
            "/admin/v1/accounting/{s}",
            .{command},
        );
        return managementGet(init, allocator, profile_name, path);
    }
    if (std.mem.eql(u8, command, "reconcile")) {
        var profile_name: []const u8 = "default";
        var dry_run = false;
        var i: usize = 3;
        while (i < args.len) : (i += 1) {
            if (std.mem.eql(u8, args[i], "--dry-run")) {
                dry_run = true;
            } else if (std.mem.eql(u8, args[i], "--profile") and
                i + 1 < args.len)
            {
                i += 1;
                profile_name = args[i];
            } else return error.InvalidAccountingArgument;
        }
        if (!dry_run) return error.AccountingReconcileRequiresDryRun;
        return managementGet(
            init,
            allocator,
            profile_name,
            "/admin/v1/accounting/reconcile",
        );
    }
    if (std.mem.eql(u8, command, "user")) {
        if (args.len < 4) return error.MissingUserIdentifier;
        const profile_name = try parseReadProfile(args, 4);
        var encoded_buffer: [384]u8 = undefined;
        const encoded = try encodeManagementPathSegment(
            args[3],
            &encoded_buffer,
        );
        var path_buffer: [512]u8 = undefined;
        const path = try std.fmt.bufPrint(
            &path_buffer,
            "/admin/v1/accounting/users/{s}",
            .{encoded},
        );
        return managementGet(init, allocator, profile_name, path);
    }
    if (std.mem.eql(u8, command, "torrent")) {
        if (args.len < 4) return error.MissingTorrentIdentifier;
        try validateAccountingTorrentIdentifier(args[3]);
        const profile_name = try parseReadProfile(args, 4);
        var path_buffer: [128]u8 = undefined;
        const path = try std.fmt.bufPrint(
            &path_buffer,
            "/admin/v1/accounting/torrents/{s}",
            .{args[3]},
        );
        return managementGet(init, allocator, profile_name, path);
    }
    if (std.mem.eql(u8, command, "user-torrent")) {
        if (args.len < 5) return error.MissingAccountingIdentifier;
        try validateAccountingTorrentIdentifier(args[4]);
        const profile_name = try parseReadProfile(args, 5);
        var encoded_buffer: [384]u8 = undefined;
        const encoded = try encodeManagementPathSegment(
            args[3],
            &encoded_buffer,
        );
        var path_buffer: [512]u8 = undefined;
        const path = try std.fmt.bufPrint(
            &path_buffer,
            "/admin/v1/accounting/user-torrents/{s}/{s}",
            .{ encoded, args[4] },
        );
        return managementGet(init, allocator, profile_name, path);
    }
    return error.UnknownAccountingCommand;
}

fn runRatio(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 4 or !std.mem.eql(u8, args[2], "policy"))
        return error.UnknownRatioCommand;
    const command = args[3];
    if (std.mem.eql(u8, command, "show")) {
        var user: ?[]const u8 = null;
        var profile_name: []const u8 = "default";
        var i: usize = 4;
        while (i < args.len) : (i += 1) {
            if (std.mem.eql(u8, args[i], "--user") and i + 1 < args.len) {
                i += 1;
                user = args[i];
            } else if (std.mem.eql(u8, args[i], "--profile") and
                i + 1 < args.len)
            {
                i += 1;
                profile_name = args[i];
            } else return error.InvalidRatioPolicyArgument;
        }
        if (user) |identifier| {
            var encoded_buffer: [384]u8 = undefined;
            const encoded = try encodeManagementPathSegment(
                identifier,
                &encoded_buffer,
            );
            var path_buffer: [512]u8 = undefined;
            const path = try std.fmt.bufPrint(
                &path_buffer,
                "/admin/v1/ratio-policy/users/{s}",
                .{encoded},
            );
            return managementGet(
                init,
                allocator,
                profile_name,
                path,
            );
        }
        return managementGet(
            init,
            allocator,
            profile_name,
            "/admin/v1/ratio-policy",
        );
    }
    if (!std.mem.eql(u8, command, "set"))
        return error.UnknownRatioCommand;
    var user: ?[]const u8 = null;
    var minimum_ratio_bp: ?u32 = null;
    var download_grace_bytes: ?u64 = null;
    var account_age_grace_seconds: ?u64 = null;
    var maximum_hit_and_runs: ?u32 = null;
    var restriction_seconds: ?u64 = null;
    var seed_only_recovery = true;
    var profile_name: []const u8 = "default";
    var request_id: ?[]const u8 = null;
    var i: usize = 4;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--user") and i + 1 < args.len) {
            i += 1;
            user = args[i];
        } else if (std.mem.eql(u8, args[i], "--minimum") and
            i + 1 < args.len)
        {
            i += 1;
            minimum_ratio_bp =
                try zt.management_values.parseMultiplierBasisPoints(args[i]);
        } else if (std.mem.eql(u8, args[i], "--download-grace") and
            i + 1 < args.len)
        {
            i += 1;
            download_grace_bytes = std.fmt.parseInt(
                u64,
                args[i],
                10,
            ) catch return error.InvalidRatioPolicyArgument;
        } else if (std.mem.eql(u8, args[i], "--account-age-grace") and
            i + 1 < args.len)
        {
            i += 1;
            account_age_grace_seconds =
                try zt.management_values.parseDurationSeconds(args[i]);
        } else if (std.mem.eql(
            u8,
            args[i],
            "--maximum-hit-and-runs",
        ) and i + 1 < args.len) {
            i += 1;
            maximum_hit_and_runs = std.fmt.parseInt(
                u32,
                args[i],
                10,
            ) catch return error.InvalidRatioPolicyArgument;
        } else if (std.mem.eql(u8, args[i], "--restriction") and
            i + 1 < args.len)
        {
            i += 1;
            restriction_seconds =
                try zt.management_values.parseDurationSeconds(args[i]);
        } else if (std.mem.eql(u8, args[i], "--until-recovered")) {
            restriction_seconds = null;
        } else if (std.mem.eql(u8, args[i], "--seed-only-recovery") and
            i + 1 < args.len)
        {
            i += 1;
            seed_only_recovery = if (std.mem.eql(u8, args[i], "true"))
                true
            else if (std.mem.eql(u8, args[i], "false"))
                false
            else
                return error.InvalidRatioPolicyArgument;
        } else if (std.mem.eql(u8, args[i], "--profile") and
            i + 1 < args.len)
        {
            i += 1;
            profile_name = args[i];
        } else if (std.mem.eql(u8, args[i], "--idempotency-key") and
            i + 1 < args.len)
        {
            i += 1;
            request_id = args[i];
        } else return error.InvalidRatioPolicyArgument;
    }
    const Body = struct {
        user: ?[]const u8,
        minimum_ratio_bp: u32,
        download_grace_bytes: u64,
        account_age_grace_seconds: u64,
        maximum_hit_and_runs: u32,
        restriction_seconds: ?u64,
        seed_only_recovery: bool,
    };
    const body = try std.json.Stringify.valueAlloc(
        allocator,
        Body{
            .user = user,
            .minimum_ratio_bp = minimum_ratio_bp orelse
                return error.MissingMinimumRatio,
            .download_grace_bytes = download_grace_bytes orelse
                return error.MissingDownloadGrace,
            .account_age_grace_seconds = account_age_grace_seconds orelse
                return error.MissingAccountAgeGrace,
            .maximum_hit_and_runs = maximum_hit_and_runs orelse
                return error.MissingMaximumHitAndRuns,
            .restriction_seconds = restriction_seconds,
            .seed_only_recovery = seed_only_recovery,
        },
        .{},
    );
    defer allocator.free(body);
    return managementPost(
        init,
        allocator,
        profile_name,
        "/admin/v1/ratio-policy",
        request_id,
        body,
    );
}

fn runAnomaly(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 3) return error.UnknownAnomalyCommand;
    if (std.mem.eql(u8, args[2], "list")) {
        const profile_name = try parseReadProfile(args, 3);
        return managementGet(
            init,
            allocator,
            profile_name,
            "/admin/v1/anomalies",
        );
    }
    if (std.mem.eql(u8, args[2], "show")) {
        if (args.len < 4) return error.UnknownAnomalyCommand;
        _ = std.fmt.parseInt(i64, args[3], 10) catch
            return error.InvalidAnomalyIdentifier;
        const profile_name = try parseReadProfile(args, 4);
        const path = try std.fmt.allocPrint(
            allocator,
            "/admin/v1/anomalies/{s}",
            .{args[3]},
        );
        defer allocator.free(path);
        return managementGet(init, allocator, profile_name, path);
    }
    if (std.mem.eql(u8, args[2], "review") or
        std.mem.eql(u8, args[2], "resolve") or
        std.mem.eql(u8, args[2], "dismiss"))
    {
        return runAnomalyTransition(init, allocator, args);
    }
    if (std.mem.eql(u8, args[2], "held-credit"))
        return runHeldCredit(init, allocator, args);
    if (args.len < 4) return error.UnknownAnomalyCommand;
    if (std.mem.eql(u8, args[2], "heuristic"))
        return runAnomalyHeuristic(init, allocator, args);
    if (std.mem.eql(u8, args[2], "kind"))
        return runAnomalyKind(init, allocator, args);
    if (!std.mem.eql(u8, args[2], "policy"))
        return error.UnknownAnomalyCommand;
    const command = args[3];
    if (std.mem.eql(u8, command, "show")) {
        const profile_name = try parseReadProfile(args, 4);
        return managementGet(
            init,
            allocator,
            profile_name,
            "/admin/v1/anomaly-policy",
        );
    }
    if (!std.mem.eql(u8, command, "set"))
        return error.UnknownAnomalyCommand;
    var maximum_upload_bytes_per_second: ?u64 = null;
    var maximum_download_bytes_per_second: ?u64 = null;
    var large_baseline_bytes: ?u64 = null;
    var identity_window_seconds: ?u32 = null;
    var maximum_keys_per_peer: ?u32 = null;
    var maximum_sources_per_credential: ?u32 = null;
    var retention_seconds: ?u32 = null;
    var profile_name: []const u8 = "default";
    var request_id: ?[]const u8 = null;
    var i: usize = 4;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(
            u8,
            args[i],
            "--maximum-upload-bytes-per-second",
        ) and i + 1 < args.len) {
            i += 1;
            maximum_upload_bytes_per_second = std.fmt.parseInt(
                u64,
                args[i],
                10,
            ) catch return error.InvalidAnomalyPolicyArgument;
        } else if (std.mem.eql(
            u8,
            args[i],
            "--maximum-download-bytes-per-second",
        ) and i + 1 < args.len) {
            i += 1;
            maximum_download_bytes_per_second = std.fmt.parseInt(
                u64,
                args[i],
                10,
            ) catch return error.InvalidAnomalyPolicyArgument;
        } else if (std.mem.eql(
            u8,
            args[i],
            "--large-baseline-bytes",
        ) and i + 1 < args.len) {
            i += 1;
            large_baseline_bytes = std.fmt.parseInt(
                u64,
                args[i],
                10,
            ) catch return error.InvalidAnomalyPolicyArgument;
        } else if (std.mem.eql(
            u8,
            args[i],
            "--identity-window",
        ) and i + 1 < args.len) {
            i += 1;
            identity_window_seconds = std.math.cast(
                u32,
                try zt.management_values.parseDurationSeconds(args[i]),
            ) orelse return error.InvalidAnomalyPolicyArgument;
        } else if (std.mem.eql(
            u8,
            args[i],
            "--maximum-keys-per-peer",
        ) and i + 1 < args.len) {
            i += 1;
            maximum_keys_per_peer = std.fmt.parseInt(
                u32,
                args[i],
                10,
            ) catch return error.InvalidAnomalyPolicyArgument;
        } else if (std.mem.eql(
            u8,
            args[i],
            "--maximum-sources-per-credential",
        ) and i + 1 < args.len) {
            i += 1;
            maximum_sources_per_credential = std.fmt.parseInt(
                u32,
                args[i],
                10,
            ) catch return error.InvalidAnomalyPolicyArgument;
        } else if (std.mem.eql(
            u8,
            args[i],
            "--retention",
        ) and i + 1 < args.len) {
            i += 1;
            retention_seconds = std.math.cast(
                u32,
                try zt.management_values.parseDurationSeconds(args[i]),
            ) orelse return error.InvalidAnomalyPolicyArgument;
        } else if (std.mem.eql(u8, args[i], "--profile") and
            i + 1 < args.len)
        {
            i += 1;
            profile_name = args[i];
        } else if (std.mem.eql(u8, args[i], "--idempotency-key") and
            i + 1 < args.len)
        {
            i += 1;
            request_id = args[i];
        } else return error.InvalidAnomalyPolicyArgument;
    }
    const Body = struct {
        maximum_upload_bytes_per_second: u64,
        maximum_download_bytes_per_second: u64,
        large_baseline_bytes: u64,
        identity_window_seconds: u32,
        maximum_keys_per_peer: u32,
        maximum_sources_per_credential: u32,
        retention_seconds: u32,
    };
    const body = try std.json.Stringify.valueAlloc(
        allocator,
        Body{
            .maximum_upload_bytes_per_second = maximum_upload_bytes_per_second orelse
                return error.MissingMaximumUploadRate,
            .maximum_download_bytes_per_second = maximum_download_bytes_per_second orelse
                return error.MissingMaximumDownloadRate,
            .large_baseline_bytes = large_baseline_bytes orelse
                return error.MissingLargeBaseline,
            .identity_window_seconds = identity_window_seconds orelse
                return error.MissingIdentityWindow,
            .maximum_keys_per_peer = maximum_keys_per_peer orelse
                return error.MissingMaximumKeysPerPeer,
            .maximum_sources_per_credential = maximum_sources_per_credential orelse
                return error.MissingMaximumSourcesPerCredential,
            .retention_seconds = retention_seconds orelse
                return error.MissingAnomalyRetention,
        },
        .{},
    );
    defer allocator.free(body);
    return managementPost(
        init,
        allocator,
        profile_name,
        "/admin/v1/anomaly-policy",
        request_id,
        body,
    );
}

fn runAnomalyTransition(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 4) return error.UnknownAnomalyCommand;
    const anomaly_id = std.fmt.parseInt(i64, args[3], 10) catch
        return error.InvalidAnomalyIdentifier;
    if (anomaly_id <= 0) return error.InvalidAnomalyIdentifier;
    var reason: ?[]const u8 = null;
    var profile_name: []const u8 = "default";
    var request_id: ?[]const u8 = null;
    var i: usize = 4;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--reason") and i + 1 < args.len) {
            i += 1;
            reason = args[i];
        } else if (std.mem.eql(u8, args[i], "--profile") and
            i + 1 < args.len)
        {
            i += 1;
            profile_name = args[i];
        } else if (std.mem.eql(u8, args[i], "--idempotency-key") and
            i + 1 < args.len)
        {
            i += 1;
            request_id = args[i];
        } else return error.InvalidAnomalyMutationArgument;
    }
    const Body = struct {
        id: i64,
        action: []const u8,
        reason: []const u8,
    };
    const body = try std.json.Stringify.valueAlloc(
        allocator,
        Body{
            .id = anomaly_id,
            .action = args[2],
            .reason = reason orelse return error.MissingReason,
        },
        .{},
    );
    defer allocator.free(body);
    return managementPost(
        init,
        allocator,
        profile_name,
        "/admin/v1/anomalies",
        request_id,
        body,
    );
}

fn runHeldCredit(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 4) return error.UnknownAnomalyCommand;
    if (std.mem.eql(u8, args[3], "list")) {
        const profile_name = try parseReadProfile(args, 4);
        return managementGet(
            init,
            allocator,
            profile_name,
            "/admin/v1/held-credits",
        );
    }
    if (!std.mem.eql(u8, args[3], "restore") or args.len < 5)
        return error.UnknownAnomalyCommand;
    const held_credit_id = std.fmt.parseInt(i64, args[4], 10) catch
        return error.InvalidHeldCreditIdentifier;
    if (held_credit_id <= 0) return error.InvalidHeldCreditIdentifier;
    var reason: ?[]const u8 = null;
    var profile_name: []const u8 = "default";
    var request_id: ?[]const u8 = null;
    var i: usize = 5;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--reason") and i + 1 < args.len) {
            i += 1;
            reason = args[i];
        } else if (std.mem.eql(u8, args[i], "--profile") and
            i + 1 < args.len)
        {
            i += 1;
            profile_name = args[i];
        } else if (std.mem.eql(u8, args[i], "--idempotency-key") and
            i + 1 < args.len)
        {
            i += 1;
            request_id = args[i];
        } else return error.InvalidHeldCreditArgument;
    }
    const Body = struct {
        id: i64,
        reason: []const u8,
    };
    const body = try std.json.Stringify.valueAlloc(
        allocator,
        Body{
            .id = held_credit_id,
            .reason = reason orelse return error.MissingReason,
        },
        .{},
    );
    defer allocator.free(body);
    return managementPost(
        init,
        allocator,
        profile_name,
        "/admin/v1/held-credits/restore",
        request_id,
        body,
    );
}

fn runAnomalyHeuristic(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    const command = args[3];
    if (std.mem.eql(u8, command, "show")) {
        const profile_name = try parseReadProfile(args, 4);
        return managementGet(
            init,
            allocator,
            profile_name,
            "/admin/v1/heuristic-policy",
        );
    }
    if (!std.mem.eql(u8, command, "set"))
        return error.UnknownAnomalyCommand;
    var value: struct {
        enabled: ?bool = null,
        decay_interval_seconds: ?u64 = null,
        decay_points: ?u64 = null,
        maximum_score: ?u64 = null,
        warn_threshold: ?u64 = null,
        throttle_threshold: ?u64 = null,
        hold_credit_threshold: ?u64 = null,
        quarantine_threshold: ?u64 = null,
        restrict_leech_threshold: ?u64 = null,
        response_duration_seconds: ?u64 = null,
        throttle_requests_per_second: ?u32 = null,
        throttle_request_burst: ?u32 = null,
        throttle_minimum_interval_seconds: ?u32 = null,
    } = .{};
    var profile_name: []const u8 = "default";
    var request_id: ?[]const u8 = null;
    var i: usize = 4;
    while (i < args.len) : (i += 1) {
        const argument = args[i];
        if (std.mem.eql(u8, argument, "--enabled") and i + 1 < args.len) {
            i += 1;
            value.enabled = parseCliBool(args[i]) catch
                return error.InvalidHeuristicPolicyArgument;
        } else if (std.mem.eql(u8, argument, "--decay-interval") and
            i + 1 < args.len)
        {
            i += 1;
            value.decay_interval_seconds =
                try zt.management_values.parseDurationSeconds(args[i]);
        } else if (std.mem.eql(u8, argument, "--decay-points") and
            i + 1 < args.len)
        {
            i += 1;
            value.decay_points = parseCliU64(args[i]) catch
                return error.InvalidHeuristicPolicyArgument;
        } else if (std.mem.eql(u8, argument, "--maximum-score") and
            i + 1 < args.len)
        {
            i += 1;
            value.maximum_score = parseCliU64(args[i]) catch
                return error.InvalidHeuristicPolicyArgument;
        } else if (std.mem.eql(u8, argument, "--warn-threshold") and
            i + 1 < args.len)
        {
            i += 1;
            value.warn_threshold = parseCliU64(args[i]) catch
                return error.InvalidHeuristicPolicyArgument;
        } else if (std.mem.eql(u8, argument, "--throttle-threshold") and
            i + 1 < args.len)
        {
            i += 1;
            value.throttle_threshold = parseCliU64(args[i]) catch
                return error.InvalidHeuristicPolicyArgument;
        } else if (std.mem.eql(u8, argument, "--hold-credit-threshold") and
            i + 1 < args.len)
        {
            i += 1;
            value.hold_credit_threshold = parseCliU64(args[i]) catch
                return error.InvalidHeuristicPolicyArgument;
        } else if (std.mem.eql(u8, argument, "--quarantine-threshold") and
            i + 1 < args.len)
        {
            i += 1;
            value.quarantine_threshold = parseCliU64(args[i]) catch
                return error.InvalidHeuristicPolicyArgument;
        } else if (std.mem.eql(
            u8,
            argument,
            "--restrict-leech-threshold",
        ) and i + 1 < args.len) {
            i += 1;
            value.restrict_leech_threshold = parseCliU64(args[i]) catch
                return error.InvalidHeuristicPolicyArgument;
        } else if (std.mem.eql(u8, argument, "--response-duration") and
            i + 1 < args.len)
        {
            i += 1;
            value.response_duration_seconds =
                try zt.management_values.parseDurationSeconds(args[i]);
        } else if (std.mem.eql(u8, argument, "--throttle-rate") and
            i + 1 < args.len)
        {
            i += 1;
            value.throttle_requests_per_second = parseCliU32(args[i]) catch
                return error.InvalidHeuristicPolicyArgument;
        } else if (std.mem.eql(u8, argument, "--throttle-burst") and
            i + 1 < args.len)
        {
            i += 1;
            value.throttle_request_burst = parseCliU32(args[i]) catch
                return error.InvalidHeuristicPolicyArgument;
        } else if (std.mem.eql(
            u8,
            argument,
            "--throttle-minimum-interval",
        ) and i + 1 < args.len) {
            i += 1;
            value.throttle_minimum_interval_seconds = std.math.cast(
                u32,
                try zt.management_values.parseDurationSeconds(args[i]),
            ) orelse return error.InvalidHeuristicPolicyArgument;
        } else if (std.mem.eql(u8, argument, "--profile") and
            i + 1 < args.len)
        {
            i += 1;
            profile_name = args[i];
        } else if (std.mem.eql(u8, argument, "--idempotency-key") and
            i + 1 < args.len)
        {
            i += 1;
            request_id = args[i];
        } else return error.InvalidHeuristicPolicyArgument;
    }
    const body = try std.json.Stringify.valueAlloc(
        allocator,
        zt.management_service.HeuristicResponsePolicy{
            .enabled = value.enabled orelse
                return error.MissingHeuristicEnabled,
            .decay_interval_seconds = value.decay_interval_seconds orelse
                return error.MissingHeuristicDecayInterval,
            .decay_points = value.decay_points orelse
                return error.MissingHeuristicDecayPoints,
            .maximum_score = value.maximum_score orelse
                return error.MissingHeuristicMaximumScore,
            .warn_threshold = value.warn_threshold orelse
                return error.MissingHeuristicWarnThreshold,
            .throttle_threshold = value.throttle_threshold orelse
                return error.MissingHeuristicThrottleThreshold,
            .hold_credit_threshold = value.hold_credit_threshold orelse
                return error.MissingHeuristicHoldThreshold,
            .quarantine_threshold = value.quarantine_threshold orelse
                return error.MissingHeuristicQuarantineThreshold,
            .restrict_leech_threshold = value.restrict_leech_threshold orelse
                return error.MissingHeuristicRestrictionThreshold,
            .response_duration_seconds = value.response_duration_seconds orelse
                return error.MissingHeuristicResponseDuration,
            .throttle_requests_per_second = value.throttle_requests_per_second orelse
                return error.MissingHeuristicThrottleRate,
            .throttle_request_burst = value.throttle_request_burst orelse
                return error.MissingHeuristicThrottleBurst,
            .throttle_minimum_interval_seconds = value.throttle_minimum_interval_seconds orelse
                return error.MissingHeuristicThrottleInterval,
        },
        .{},
    );
    defer allocator.free(body);
    return managementPost(
        init,
        allocator,
        profile_name,
        "/admin/v1/heuristic-policy",
        request_id,
        body,
    );
}

fn runAnomalyKind(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (!std.mem.eql(u8, args[3], "set") or args.len < 5)
        return error.UnknownAnomalyCommand;
    const kind = args[4];
    var enabled: ?bool = null;
    var points: ?u32 = null;
    var cap: ?u32 = null;
    var profile_name: []const u8 = "default";
    var request_id: ?[]const u8 = null;
    var i: usize = 5;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--enabled") and i + 1 < args.len) {
            i += 1;
            enabled = parseCliBool(args[i]) catch
                return error.InvalidAnomalyKindPolicyArgument;
        } else if (std.mem.eql(u8, args[i], "--points") and
            i + 1 < args.len)
        {
            i += 1;
            points = parseCliU32(args[i]) catch
                return error.InvalidAnomalyKindPolicyArgument;
        } else if (std.mem.eql(u8, args[i], "--cap") and i + 1 < args.len) {
            i += 1;
            cap = parseCliU32(args[i]) catch
                return error.InvalidAnomalyKindPolicyArgument;
        } else if (std.mem.eql(u8, args[i], "--profile") and
            i + 1 < args.len)
        {
            i += 1;
            profile_name = args[i];
        } else if (std.mem.eql(u8, args[i], "--idempotency-key") and
            i + 1 < args.len)
        {
            i += 1;
            request_id = args[i];
        } else return error.InvalidAnomalyKindPolicyArgument;
    }
    const Body = struct {
        kind: []const u8,
        enabled: bool,
        points: u32,
        contribution_cap: u32,
    };
    const body = try std.json.Stringify.valueAlloc(
        allocator,
        Body{
            .kind = kind,
            .enabled = enabled orelse return error.MissingAnomalyKindEnabled,
            .points = points orelse return error.MissingAnomalyKindPoints,
            .contribution_cap = cap orelse
                return error.MissingAnomalyKindCap,
        },
        .{},
    );
    defer allocator.free(body);
    return managementPost(
        init,
        allocator,
        profile_name,
        "/admin/v1/anomaly-kind-policy",
        request_id,
        body,
    );
}

fn parseCliBool(value: []const u8) !bool {
    if (std.mem.eql(u8, value, "true")) return true;
    if (std.mem.eql(u8, value, "false")) return false;
    return error.InvalidBoolean;
}

fn parseCliU64(value: []const u8) !u64 {
    return std.fmt.parseInt(u64, value, 10);
}

fn parseCliU32(value: []const u8) !u32 {
    return std.fmt.parseInt(u32, value, 10);
}

fn runHitAndRun(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 3) return error.UnknownHitAndRunCommand;
    if (std.mem.eql(u8, args[2], "list")) {
        const profile_name = try parseReadProfile(args, 3);
        return managementGet(
            init,
            allocator,
            profile_name,
            "/admin/v1/accounting/snatches",
        );
    }
    const action = std.meta.stringToEnum(
        zt.management_service.ObligationAction,
        args[2],
    ) orelse return error.UnknownHitAndRunCommand;
    if (args.len < 4) return error.MissingSnatchIdentifier;
    const snatch_id = std.fmt.parseInt(i64, args[3], 10) catch
        return error.InvalidSnatchIdentifier;
    if (snatch_id <= 0) return error.InvalidSnatchIdentifier;
    var reason: ?[]const u8 = null;
    var profile_name: []const u8 = "default";
    var request_id: ?[]const u8 = null;
    var i: usize = 4;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--reason") and i + 1 < args.len) {
            i += 1;
            reason = args[i];
        } else if (std.mem.eql(u8, args[i], "--profile") and
            i + 1 < args.len)
        {
            i += 1;
            profile_name = args[i];
        } else if (std.mem.eql(u8, args[i], "--idempotency-key") and
            i + 1 < args.len)
        {
            i += 1;
            request_id = args[i];
        } else return error.InvalidHitAndRunArgument;
    }
    const Body = struct {
        snatch_id: i64,
        action: zt.management_service.ObligationAction,
        reason: []const u8,
    };
    const body = try std.json.Stringify.valueAlloc(
        allocator,
        Body{
            .snatch_id = snatch_id,
            .action = action,
            .reason = reason orelse return error.MissingObligationReason,
        },
        .{},
    );
    defer allocator.free(body);
    return managementPost(
        init,
        allocator,
        profile_name,
        "/admin/v1/hit-and-run",
        request_id,
        body,
    );
}

fn runBonus(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 4) return error.UnknownBonusCommand;
    if (std.mem.eql(u8, args[2], "policy"))
        return runBonusPolicy(init, allocator, args);
    if (std.mem.eql(u8, args[2], "show")) {
        if (args.len < 4) return error.MissingUserIdentifier;
        var encoded_buffer: [384]u8 = undefined;
        const encoded = try encodeManagementPathSegment(
            args[3],
            &encoded_buffer,
        );
        var path_buffer: [512]u8 = undefined;
        const path = try std.fmt.bufPrint(
            &path_buffer,
            "/admin/v1/bonus/users/{s}",
            .{encoded},
        );
        const profile_name = try parseReadProfile(args, 4);
        return managementGet(init, allocator, profile_name, path);
    }
    const action = std.meta.stringToEnum(
        zt.management_service.BonusAction,
        args[2],
    ) orelse return error.UnknownBonusCommand;
    if (args.len < 5) return error.InvalidBonusCommand;
    const micropoints =
        try zt.management_values.parseBonusMicropoints(args[4]);
    if (micropoints <= 0) return error.InvalidBonusPoints;
    var upload_credit_bytes: ?i64 = null;
    var reason: ?[]const u8 = null;
    var profile_name: []const u8 = "default";
    var request_id: ?[]const u8 = null;
    var i: usize = 5;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--upload-credit") and
            i + 1 < args.len)
        {
            i += 1;
            upload_credit_bytes = std.fmt.parseInt(
                i64,
                args[i],
                10,
            ) catch return error.InvalidBonusUploadCredit;
            if (upload_credit_bytes.? <= 0)
                return error.InvalidBonusUploadCredit;
        } else if (std.mem.eql(u8, args[i], "--reason") and
            i + 1 < args.len)
        {
            i += 1;
            reason = args[i];
        } else if (std.mem.eql(u8, args[i], "--profile") and
            i + 1 < args.len)
        {
            i += 1;
            profile_name = args[i];
        } else if (std.mem.eql(u8, args[i], "--idempotency-key") and
            i + 1 < args.len)
        {
            i += 1;
            request_id = args[i];
        } else return error.InvalidBonusArgument;
    }
    if (action == .redeem and upload_credit_bytes == null)
        return error.MissingBonusUploadCredit;
    if (action != .redeem and upload_credit_bytes != null)
        return error.UnexpectedBonusUploadCredit;
    const Body = struct {
        user: []const u8,
        action: zt.management_service.BonusAction,
        micropoints: i64,
        upload_credit_bytes: ?i64,
        reason: []const u8,
    };
    const body = try std.json.Stringify.valueAlloc(
        allocator,
        Body{
            .user = args[3],
            .action = action,
            .micropoints = micropoints,
            .upload_credit_bytes = upload_credit_bytes,
            .reason = reason orelse return error.MissingBonusReason,
        },
        .{},
    );
    defer allocator.free(body);
    return managementPost(
        init,
        allocator,
        profile_name,
        "/admin/v1/bonus",
        request_id,
        body,
    );
}

fn runBonusPolicy(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 4) return error.UnknownBonusPolicyCommand;
    if (std.mem.eql(u8, args[3], "show")) {
        const profile_name = try parseReadProfile(args, 4);
        return managementGet(
            init,
            allocator,
            profile_name,
            "/admin/v1/bonus-policy",
        );
    }
    if (!std.mem.eql(u8, args[3], "set"))
        return error.UnknownBonusPolicyCommand;
    var enabled: ?bool = null;
    var rate: ?i64 = null;
    var maximum_torrents: ?u32 = null;
    var minimum_seed_seconds: ?u64 = null;
    var balance_cap: ?i64 = null;
    var automatic_threshold: ?i64 = null;
    var automatic_redemption: ?i64 = null;
    var automatic_upload: ?i64 = null;
    var profile_name: []const u8 = "default";
    var request_id: ?[]const u8 = null;
    var i: usize = 4;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--enabled") and i + 1 < args.len) {
            i += 1;
            enabled = if (std.mem.eql(u8, args[i], "true"))
                true
            else if (std.mem.eql(u8, args[i], "false"))
                false
            else
                return error.InvalidBonusPolicyArgument;
        } else if (std.mem.eql(
            u8,
            args[i],
            "--points-per-seed-hour",
        ) and i + 1 < args.len) {
            i += 1;
            rate = try zt.management_values.parseBonusMicropoints(args[i]);
        } else if (std.mem.eql(
            u8,
            args[i],
            "--maximum-credited-torrents",
        ) and i + 1 < args.len) {
            i += 1;
            maximum_torrents = std.fmt.parseInt(
                u32,
                args[i],
                10,
            ) catch return error.InvalidBonusPolicyArgument;
        } else if (std.mem.eql(u8, args[i], "--minimum-seed") and
            i + 1 < args.len)
        {
            i += 1;
            minimum_seed_seconds =
                try zt.management_values.parseDurationSeconds(args[i]);
        } else if (std.mem.eql(u8, args[i], "--balance-cap") and
            i + 1 < args.len)
        {
            i += 1;
            balance_cap =
                try zt.management_values.parseBonusMicropoints(args[i]);
        } else if (std.mem.eql(
            u8,
            args[i],
            "--automatic-threshold",
        ) and i + 1 < args.len) {
            i += 1;
            automatic_threshold =
                try zt.management_values.parseBonusMicropoints(args[i]);
        } else if (std.mem.eql(
            u8,
            args[i],
            "--automatic-redeem",
        ) and i + 1 < args.len) {
            i += 1;
            automatic_redemption =
                try zt.management_values.parseBonusMicropoints(args[i]);
        } else if (std.mem.eql(
            u8,
            args[i],
            "--automatic-upload-credit",
        ) and i + 1 < args.len) {
            i += 1;
            automatic_upload = std.fmt.parseInt(
                i64,
                args[i],
                10,
            ) catch return error.InvalidBonusPolicyArgument;
        } else if (std.mem.eql(u8, args[i], "--profile") and
            i + 1 < args.len)
        {
            i += 1;
            profile_name = args[i];
        } else if (std.mem.eql(u8, args[i], "--idempotency-key") and
            i + 1 < args.len)
        {
            i += 1;
            request_id = args[i];
        } else return error.InvalidBonusPolicyArgument;
    }
    const Body = struct {
        enabled: bool,
        micropoints_per_seed_hour: i64,
        maximum_credited_torrents: u32,
        minimum_seed_seconds: u64,
        balance_cap_micropoints: i64,
        automatic_threshold_micropoints: ?i64,
        automatic_redemption_micropoints: ?i64,
        automatic_upload_credit_bytes: ?i64,
    };
    const body = try std.json.Stringify.valueAlloc(
        allocator,
        Body{
            .enabled = enabled orelse return error.MissingBonusPolicyEnabled,
            .micropoints_per_seed_hour = rate orelse
                return error.MissingBonusPolicyRate,
            .maximum_credited_torrents = maximum_torrents orelse
                return error.MissingBonusPolicyTorrentCap,
            .minimum_seed_seconds = minimum_seed_seconds orelse
                return error.MissingBonusPolicyMinimumSeed,
            .balance_cap_micropoints = balance_cap orelse
                return error.MissingBonusPolicyBalanceCap,
            .automatic_threshold_micropoints = automatic_threshold,
            .automatic_redemption_micropoints = automatic_redemption,
            .automatic_upload_credit_bytes = automatic_upload,
        },
        .{},
    );
    defer allocator.free(body);
    return managementPost(
        init,
        allocator,
        profile_name,
        "/admin/v1/bonus-policy",
        request_id,
        body,
    );
}

fn encodeManagementPathSegment(
    value: []const u8,
    output: []u8,
) ![]const u8 {
    if (value.len == 0 or !std.unicode.utf8ValidateSlice(value))
        return error.InvalidManagementPathSegment;
    const alphabet = "0123456789ABCDEF";
    var used: usize = 0;
    for (value) |byte| {
        const unreserved = switch (byte) {
            'a'...'z', 'A'...'Z', '0'...'9', '-', '.', '_', '~' => true,
            else => false,
        };
        const needed: usize = if (unreserved) 1 else 3;
        if (needed > output.len - used)
            return error.ManagementPathSegmentTooLong;
        if (unreserved) {
            output[used] = byte;
            used += 1;
        } else {
            output[used] = '%';
            output[used + 1] = alphabet[byte >> 4];
            output[used + 2] = alphabet[byte & 0x0f];
            used += 3;
        }
    }
    return output[0..used];
}

fn validateAccountingTorrentIdentifier(value: []const u8) !void {
    if (value.len == 0 or value.len > 40)
        return error.InvalidTorrentIdentifier;
    for (value) |byte| switch (byte) {
        '0'...'9', 'a'...'f', 'A'...'F' => {},
        else => return error.InvalidTorrentIdentifier,
    };
}

fn runBan(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 3) return error.UnknownBanCommand;
    if (std.mem.eql(u8, args[2], "list")) {
        const profile_name = try parseReadProfile(args, 3);
        return managementGet(
            init,
            allocator,
            profile_name,
            "/admin/v1/bans",
        );
    }
    if (std.mem.eql(u8, args[2], "remove")) {
        if (args.len < 4) return error.MissingBanId;
        const ban_id = try std.fmt.parseInt(u64, args[3], 10);
        const options = try parseProfileAndRequestId(args, 4);
        const body = try std.json.Stringify.valueAlloc(
            allocator,
            .{ .ban_id = ban_id },
            .{},
        );
        defer allocator.free(body);
        return managementPost(
            init,
            allocator,
            options.profile_name,
            "/admin/v1/ban-remove",
            options.request_id,
            body,
        );
    }
    if (!std.mem.eql(u8, args[2], "add"))
        return error.UnknownBanCommand;
    var subject_type: ?zt.management_service.BanSubjectType = null;
    var subject: ?[]const u8 = null;
    var reason: ?[]const u8 = null;
    var expires_in_seconds: ?u64 = null;
    var profile_name: []const u8 = "default";
    var request_id: ?[]const u8 = null;
    var i: usize = 3;
    while (i < args.len) : (i += 1) {
        const possible_type: ?zt.management_service.BanSubjectType =
            if (std.mem.eql(u8, args[i], "--user"))
                .user
            else if (std.mem.eql(u8, args[i], "--ip"))
                .ip
            else if (std.mem.eql(u8, args[i], "--credential"))
                .credential
            else if (std.mem.eql(u8, args[i], "--torrent"))
                .torrent
            else if (std.mem.eql(u8, args[i], "--client-prefix"))
                .client
            else
                null;
        if (possible_type) |kind| {
            if (i + 1 >= args.len or subject_type != null)
                return error.InvalidBanArgument;
            i += 1;
            subject_type = kind;
            subject = args[i];
        } else if (std.mem.eql(u8, args[i], "--reason") and
            i + 1 < args.len)
        {
            i += 1;
            reason = args[i];
        } else if (std.mem.eql(u8, args[i], "--expires") and
            i + 1 < args.len)
        {
            i += 1;
            expires_in_seconds =
                try zt.management_values.parseDurationSeconds(args[i]);
        } else if (std.mem.eql(u8, args[i], "--profile") and
            i + 1 < args.len)
        {
            i += 1;
            profile_name = args[i];
        } else if (std.mem.eql(u8, args[i], "--idempotency-key") and
            i + 1 < args.len)
        {
            i += 1;
            request_id = args[i];
        } else return error.InvalidBanArgument;
    }
    const Body = struct {
        subject_type: zt.management_service.BanSubjectType,
        subject: []const u8,
        reason: []const u8,
        expires_in_seconds: ?u64,
    };
    const body = try std.json.Stringify.valueAlloc(
        allocator,
        Body{
            .subject_type = subject_type orelse
                return error.MissingBanSubject,
            .subject = subject orelse return error.MissingBanSubject,
            .reason = reason orelse return error.MissingReason,
            .expires_in_seconds = expires_in_seconds,
        },
        .{},
    );
    defer allocator.free(body);
    return managementPost(
        init,
        allocator,
        profile_name,
        "/admin/v1/bans",
        request_id,
        body,
    );
}

fn runClientRule(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 3) return error.UnknownClientRuleCommand;
    if (std.mem.eql(u8, args[2], "list")) {
        const profile_name = try parseReadProfile(args, 3);
        return managementGet(
            init,
            allocator,
            profile_name,
            "/admin/v1/client-rules",
        );
    }
    if (std.mem.eql(u8, args[2], "remove")) {
        if (args.len < 4) return error.MissingClientRuleId;
        const rule_id = try std.fmt.parseInt(u64, args[3], 10);
        const options = try parseProfileAndRequestId(args, 4);
        const body = try std.json.Stringify.valueAlloc(
            allocator,
            .{ .rule_id = rule_id },
            .{},
        );
        defer allocator.free(body);
        return managementPost(
            init,
            allocator,
            options.profile_name,
            "/admin/v1/client-rule-remove",
            options.request_id,
            body,
        );
    }
    if (!std.mem.eql(u8, args[2], "add"))
        return error.UnknownClientRuleCommand;
    var action: ?zt.management_service.ClientRuleAction = null;
    var peer_id_prefix: ?[]const u8 = null;
    var user_agent_pattern: ?[]const u8 = null;
    var reason: ?[]const u8 = null;
    var expires_in_seconds: ?u64 = null;
    var profile_name: []const u8 = "default";
    var request_id: ?[]const u8 = null;
    var i: usize = 3;
    while (i < args.len) : (i += 1) {
        const possible_action: ?zt.management_service.ClientRuleAction =
            if (std.mem.eql(u8, args[i], "--allow"))
                .allow
            else if (std.mem.eql(u8, args[i], "--deny"))
                .deny
            else if (std.mem.eql(u8, args[i], "--warn"))
                .warn
            else
                null;
        if (possible_action) |value| {
            if (action != null) return error.InvalidClientRuleArgument;
            action = value;
        } else if (std.mem.eql(u8, args[i], "--peer-prefix") and
            i + 1 < args.len)
        {
            i += 1;
            peer_id_prefix = args[i];
        } else if (std.mem.eql(u8, args[i], "--user-agent") and
            i + 1 < args.len)
        {
            i += 1;
            user_agent_pattern = args[i];
        } else if (std.mem.eql(u8, args[i], "--reason") and
            i + 1 < args.len)
        {
            i += 1;
            reason = args[i];
        } else if (std.mem.eql(u8, args[i], "--expires") and
            i + 1 < args.len)
        {
            i += 1;
            expires_in_seconds =
                try zt.management_values.parseDurationSeconds(args[i]);
        } else if (std.mem.eql(u8, args[i], "--profile") and
            i + 1 < args.len)
        {
            i += 1;
            profile_name = args[i];
        } else if (std.mem.eql(u8, args[i], "--idempotency-key") and
            i + 1 < args.len)
        {
            i += 1;
            request_id = args[i];
        } else return error.InvalidClientRuleArgument;
    }
    const Body = struct {
        action: zt.management_service.ClientRuleAction,
        peer_id_prefix: ?[]const u8,
        user_agent_pattern: ?[]const u8,
        reason: []const u8,
        expires_in_seconds: ?u64,
    };
    const body = try std.json.Stringify.valueAlloc(
        allocator,
        Body{
            .action = action orelse return error.MissingClientRuleAction,
            .peer_id_prefix = peer_id_prefix,
            .user_agent_pattern = user_agent_pattern,
            .reason = reason orelse return error.MissingReason,
            .expires_in_seconds = expires_in_seconds,
        },
        .{},
    );
    defer allocator.free(body);
    return managementPost(
        init,
        allocator,
        profile_name,
        "/admin/v1/client-rules",
        request_id,
        body,
    );
}

fn runSettings(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 3) return error.UnknownSettingsCommand;
    if (std.mem.eql(u8, args[2], "get")) {
        const profile_name = try parseReadProfile(args, 3);
        return managementGet(
            init,
            allocator,
            profile_name,
            "/admin/v1/settings",
        );
    }
    if (!std.mem.eql(u8, args[2], "set") or args.len < 5)
        return error.UnknownSettingsCommand;
    const options = try parseProfileAndRequestId(args, 5);
    const Body = struct {
        key: []const u8,
        value: []const u8,
    };
    const body = try std.json.Stringify.valueAlloc(
        allocator,
        Body{ .key = args[3], .value = args[4] },
        .{},
    );
    defer allocator.free(body);
    return managementPost(
        init,
        allocator,
        options.profile_name,
        "/admin/v1/settings",
        options.request_id,
        body,
    );
}

fn runAdmin(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 3) return error.UnknownAdminCommand;
    if (std.mem.eql(u8, args[2], "list")) {
        const options = try parseReadProfile(args, 3);
        return managementGet(
            init,
            allocator,
            options,
            "/admin/v1/admins",
        );
    }
    if (args.len >= 4 and std.mem.eql(u8, args[2], "token") and
        std.mem.eql(u8, args[3], "list"))
    {
        const options = try parseReadProfile(args, 4);
        return managementGet(
            init,
            allocator,
            options,
            "/admin/v1/admin-tokens",
        );
    }
    if (args.len >= 4 and std.mem.eql(u8, args[2], "token") and
        std.mem.eql(u8, args[3], "issue"))
        return runAdminTokenIssue(init, allocator, args);
    if (args.len >= 4 and std.mem.eql(u8, args[2], "token") and
        std.mem.eql(u8, args[3], "revoke"))
        return runAdminTokenRevoke(init, allocator, args);
    if (args.len >= 4 and std.mem.eql(u8, args[2], "token") and
        std.mem.eql(u8, args[3], "rotate"))
        return runAdminTokenRotate(init, allocator, args);
    if (std.mem.eql(u8, args[2], "add"))
        return runAdminAdd(init, allocator, args);
    if (std.mem.eql(u8, args[2], "enable") or
        std.mem.eql(u8, args[2], "disable"))
        return runAdminState(init, allocator, args);
    return error.UnknownAdminCommand;
}

fn runAdminAdd(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    var name: ?[]const u8 = null;
    var expires_in_seconds: ?u64 = null;
    var profile_name: []const u8 = "default";
    var request_id: ?[]const u8 = null;
    var i: usize = 3;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--name") and i + 1 < args.len) {
            i += 1;
            name = args[i];
        } else if (std.mem.eql(u8, args[i], "--expires") and
            i + 1 < args.len)
        {
            i += 1;
            expires_in_seconds =
                try zt.management_values.parseDurationSeconds(args[i]);
        } else if (std.mem.eql(u8, args[i], "--profile") and
            i + 1 < args.len)
        {
            i += 1;
            profile_name = args[i];
        } else if (std.mem.eql(u8, args[i], "--idempotency-key") and
            i + 1 < args.len)
        {
            i += 1;
            request_id = args[i];
        } else return error.InvalidAdminAddArgument;
    }
    const Body = struct {
        name: []const u8,
        expires_in_seconds: ?u64,
    };
    const body = try std.json.Stringify.valueAlloc(
        allocator,
        Body{
            .name = name orelse return error.MissingAdminName,
            .expires_in_seconds = expires_in_seconds,
        },
        .{},
    );
    defer allocator.free(body);
    return managementPost(
        init,
        allocator,
        profile_name,
        "/admin/v1/admins",
        request_id,
        body,
    );
}

fn runAdminState(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 4) return error.MissingAdminName;
    const state: zt.management_service.ManagedAdminState =
        if (std.mem.eql(u8, args[2], "enable")) .enabled else .disabled;
    const options = try parseProfileAndRequestId(args, 4);
    const Body = struct {
        name: []const u8,
        state: zt.management_service.ManagedAdminState,
    };
    const body = try std.json.Stringify.valueAlloc(
        allocator,
        Body{ .name = args[3], .state = state },
        .{},
    );
    defer allocator.free(body);
    return managementPost(
        init,
        allocator,
        options.profile_name,
        "/admin/v1/admin-state",
        options.request_id,
        body,
    );
}

fn runAdminTokenIssue(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 5) return error.MissingAdminName;
    const admin_name = args[4];
    var label: ?[]const u8 = null;
    var expires_in_seconds: ?u64 = null;
    var profile_name: []const u8 = "default";
    var request_id: ?[]const u8 = null;
    var i: usize = 5;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--label") and i + 1 < args.len) {
            i += 1;
            label = args[i];
        } else if (std.mem.eql(u8, args[i], "--expires") and
            i + 1 < args.len)
        {
            i += 1;
            expires_in_seconds =
                try zt.management_values.parseDurationSeconds(args[i]);
        } else if (std.mem.eql(u8, args[i], "--profile") and
            i + 1 < args.len)
        {
            i += 1;
            profile_name = args[i];
        } else if (std.mem.eql(u8, args[i], "--idempotency-key") and
            i + 1 < args.len)
        {
            i += 1;
            request_id = args[i];
        } else return error.InvalidAdminTokenIssueArgument;
    }
    const Body = struct {
        admin: []const u8,
        label: ?[]const u8,
        expires_in_seconds: ?u64,
    };
    const body = try std.json.Stringify.valueAlloc(
        allocator,
        Body{
            .admin = admin_name,
            .label = label,
            .expires_in_seconds = expires_in_seconds,
        },
        .{},
    );
    defer allocator.free(body);
    return managementPost(
        init,
        allocator,
        profile_name,
        "/admin/v1/admin-token-issue",
        request_id,
        body,
    );
}

fn runAdminTokenRevoke(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 5) return error.MissingAdminTokenId;
    const token_id = try std.fmt.parseInt(u64, args[4], 10);
    const options = try parseProfileAndRequestId(args, 5);
    const Body = struct { token_id: u64 };
    const body = try std.json.Stringify.valueAlloc(
        allocator,
        Body{ .token_id = token_id },
        .{},
    );
    defer allocator.free(body);
    return managementPost(
        init,
        allocator,
        options.profile_name,
        "/admin/v1/admin-token-revoke",
        options.request_id,
        body,
    );
}

fn runAdminTokenRotate(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 5) return error.MissingAdminTokenId;
    const token_id = try std.fmt.parseInt(u64, args[4], 10);
    const options = try parseProfileAndRequestId(args, 5);
    const Body = struct { token_id: u64 };
    const body = try std.json.Stringify.valueAlloc(
        allocator,
        Body{ .token_id = token_id },
        .{},
    );
    defer allocator.free(body);
    return managementPost(
        init,
        allocator,
        options.profile_name,
        "/admin/v1/admin-token-rotate",
        options.request_id,
        body,
    );
}

fn parseReadProfile(args: []const []const u8, start: usize) ![]const u8 {
    var profile_name: []const u8 = "default";
    var i = start;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--profile") and i + 1 < args.len) {
            i += 1;
            profile_name = args[i];
        } else return error.InvalidReadProfileArgument;
    }
    return profile_name;
}

fn runUser(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 3) return error.UnknownUserCommand;
    if (std.mem.eql(u8, args[2], "add"))
        return runUserAdd(init, allocator, args);
    if (std.mem.eql(u8, args[2], "list"))
        return runUserList(init, allocator, args);
    if (std.mem.eql(u8, args[2], "enable") or
        std.mem.eql(u8, args[2], "disable") or
        std.mem.eql(u8, args[2], "delete"))
        return runUserState(init, allocator, args);
    if (args.len >= 4 and std.mem.eql(u8, args[2], "passkey") and
        std.mem.eql(u8, args[3], "issue"))
        return runUserPasskeyIssue(init, allocator, args);
    if (args.len >= 4 and std.mem.eql(u8, args[2], "passkey") and
        std.mem.eql(u8, args[3], "list"))
        return runUserPasskeyList(init, allocator, args);
    if (args.len >= 4 and std.mem.eql(u8, args[2], "passkey") and
        std.mem.eql(u8, args[3], "rotate"))
        return runUserPasskeyRotate(init, allocator, args);
    if (args.len >= 4 and std.mem.eql(u8, args[2], "passkey") and
        std.mem.eql(u8, args[3], "revoke"))
        return runUserPasskeyRevoke(init, allocator, args);
    if (args.len >= 4 and std.mem.eql(u8, args[2], "passkey") and
        std.mem.eql(u8, args[3], "expire"))
        return runUserPasskeyExpire(init, allocator, args);
    if (args.len >= 4 and std.mem.eql(u8, args[2], "group") and
        (std.mem.eql(u8, args[3], "add") or
            std.mem.eql(u8, args[3], "remove")))
        return runUserGroup(init, allocator, args);
    if (args.len >= 4 and std.mem.eql(u8, args[2], "limits"))
        return runUserLimits(init, allocator, args);
    return error.UnknownUserCommand;
}

fn runUserLimits(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    const command = args[3];
    if (std.mem.eql(u8, command, "show")) {
        var user: ?[]const u8 = null;
        var profile_name: []const u8 = "default";
        var i: usize = 4;
        while (i < args.len) : (i += 1) {
            if (std.mem.eql(u8, args[i], "--profile") and
                i + 1 < args.len)
            {
                i += 1;
                profile_name = args[i];
            } else if (user == null and !std.mem.startsWith(
                u8,
                args[i],
                "--",
            )) {
                user = args[i];
            } else return error.InvalidUserLimitsArgument;
        }
        if (user) |identifier| {
            var encoded_buffer: [384]u8 = undefined;
            const encoded = try encodeManagementPathSegment(
                identifier,
                &encoded_buffer,
            );
            var path_buffer: [512]u8 = undefined;
            const path = try std.fmt.bufPrint(
                &path_buffer,
                "/admin/v1/user-limits/users/{s}",
                .{encoded},
            );
            return managementGet(
                init,
                allocator,
                profile_name,
                path,
            );
        }
        return managementGet(
            init,
            allocator,
            profile_name,
            "/admin/v1/user-limits",
        );
    }
    const Action = enum { set, clear };
    const action = std.meta.stringToEnum(Action, command) orelse
        return error.UnknownUserLimitsCommand;
    var user: ?[]const u8 = null;
    var use_default = false;
    var max_sessions: ?u32 = null;
    var max_leech_torrents: ?u32 = null;
    var max_seed_torrents: ?u32 = null;
    var max_sessions_per_torrent: ?u32 = null;
    var max_source_prefixes: ?u32 = null;
    var requests_per_second: ?u32 = null;
    var request_burst: ?u32 = null;
    var minimum_announce_interval_seconds: ?u32 = null;
    var profile_name: []const u8 = "default";
    var request_id: ?[]const u8 = null;
    var i: usize = 4;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--default")) {
            use_default = true;
        } else if (std.mem.eql(u8, args[i], "--profile") and
            i + 1 < args.len)
        {
            i += 1;
            profile_name = args[i];
        } else if (std.mem.eql(u8, args[i], "--idempotency-key") and
            i + 1 < args.len)
        {
            i += 1;
            request_id = args[i];
        } else if (std.mem.eql(u8, args[i], "--max-sessions") and
            i + 1 < args.len)
        {
            i += 1;
            max_sessions = try parseUserLimit(args[i]);
        } else if (std.mem.eql(
            u8,
            args[i],
            "--max-leech-torrents",
        ) and i + 1 < args.len) {
            i += 1;
            max_leech_torrents = try parseUserLimit(args[i]);
        } else if (std.mem.eql(
            u8,
            args[i],
            "--max-seed-torrents",
        ) and i + 1 < args.len) {
            i += 1;
            max_seed_torrents = try parseUserLimit(args[i]);
        } else if (std.mem.eql(
            u8,
            args[i],
            "--max-sessions-per-torrent",
        ) and i + 1 < args.len) {
            i += 1;
            max_sessions_per_torrent = try parseUserLimit(args[i]);
        } else if (std.mem.eql(
            u8,
            args[i],
            "--max-source-prefixes",
        ) and i + 1 < args.len) {
            i += 1;
            max_source_prefixes = try parseUserLimit(args[i]);
        } else if (std.mem.eql(
            u8,
            args[i],
            "--requests-per-second",
        ) and i + 1 < args.len) {
            i += 1;
            requests_per_second = try parseUserLimit(args[i]);
        } else if (std.mem.eql(u8, args[i], "--request-burst") and
            i + 1 < args.len)
        {
            i += 1;
            request_burst = try parseUserLimit(args[i]);
        } else if (std.mem.eql(
            u8,
            args[i],
            "--minimum-announce-interval",
        ) and i + 1 < args.len) {
            i += 1;
            const parsed = try zt.management_values.parseDurationSeconds(
                args[i],
            );
            minimum_announce_interval_seconds = std.math.cast(
                u32,
                parsed,
            ) orelse return error.InvalidUserLimitsArgument;
        } else if (user == null and !std.mem.startsWith(
            u8,
            args[i],
            "--",
        )) {
            user = args[i];
        } else return error.InvalidUserLimitsArgument;
    }
    if (use_default and user != null)
        return error.InvalidUserLimitsArgument;
    if (action == .clear and (user == null or use_default))
        return error.InvalidUserLimitsArgument;
    if (action == .set and user == null and !use_default)
        return error.InvalidUserLimitsArgument;
    const Body = struct {
        action: Action,
        user: ?[]const u8,
        max_sessions: ?u32 = null,
        max_leech_torrents: ?u32 = null,
        max_seed_torrents: ?u32 = null,
        max_sessions_per_torrent: ?u32 = null,
        max_source_prefixes: ?u32 = null,
        requests_per_second: ?u32 = null,
        request_burst: ?u32 = null,
        minimum_announce_interval_seconds: ?u32 = null,
    };
    const body = try std.json.Stringify.valueAlloc(
        allocator,
        Body{
            .action = action,
            .user = user,
            .max_sessions = max_sessions,
            .max_leech_torrents = max_leech_torrents,
            .max_seed_torrents = max_seed_torrents,
            .max_sessions_per_torrent = max_sessions_per_torrent,
            .max_source_prefixes = max_source_prefixes,
            .requests_per_second = requests_per_second,
            .request_burst = request_burst,
            .minimum_announce_interval_seconds = minimum_announce_interval_seconds,
        },
        .{},
    );
    defer allocator.free(body);
    return managementPost(
        init,
        allocator,
        profile_name,
        "/admin/v1/user-limits",
        request_id,
        body,
    );
}

fn parseUserLimit(value: []const u8) !u32 {
    if (std.mem.eql(u8, value, "unlimited"))
        return std.math.maxInt(u32);
    return std.fmt.parseInt(u32, value, 10) catch
        error.InvalidUserLimitsArgument;
}

fn runUserAdd(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 3)
        return error.UnknownUserCommand;
    var name: ?[]const u8 = null;
    var issue_http_passkey = false;
    var profile_name: []const u8 = "default";
    var supplied_idempotency_key: ?[]const u8 = null;
    var i: usize = 3;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--name") and i + 1 < args.len) {
            i += 1;
            name = args[i];
        } else if (std.mem.eql(u8, args[i], "--issue-http-passkey")) {
            issue_http_passkey = true;
        } else if (std.mem.eql(u8, args[i], "--profile") and i + 1 < args.len) {
            i += 1;
            profile_name = args[i];
        } else if (std.mem.eql(u8, args[i], "--idempotency-key") and
            i + 1 < args.len)
        {
            i += 1;
            supplied_idempotency_key = args[i];
        } else {
            return error.InvalidUserArgument;
        }
    }
    const Body = struct {
        name: []const u8,
        issue_http_passkey: bool,
    };
    const body = try std.json.Stringify.valueAlloc(
        allocator,
        Body{
            .name = name orelse return error.MissingUserName,
            .issue_http_passkey = issue_http_passkey,
        },
        .{},
    );
    defer allocator.free(body);
    var random_request_id: [16]u8 = undefined;
    try init.io.randomSecure(&random_request_id);
    const generated_request_id = std.fmt.bytesToHex(
        random_request_id,
        .lower,
    );
    const idempotency_key = supplied_idempotency_key orelse
        generated_request_id[0..];
    const directory = try profileDirectory(init, allocator);
    defer allocator.free(directory);
    var profile = try zt.management_profile.load(
        init.io,
        allocator,
        directory,
        profile_name,
    );
    defer profile.deinit();
    var response_buffer: [zt.management_client.max_response_bytes]u8 =
        undefined;
    defer @memset(&response_buffer, 0);
    const response = try zt.management_client.post(
        init.io,
        allocator,
        profile.endpoint,
        "/admin/v1/users",
        profile.token,
        profile.ca_file,
        idempotency_key,
        body,
        &response_buffer,
    );
    try writeManagementResponse(init, allocator, response.body);
    if (response.status.class() != .success)
        return error.ManagementRequestFailed;
}

fn runUserPasskeyIssue(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 5) return error.MissingUserName;
    const user_name = args[4];
    var channel: ?zt.management_service.CredentialChannel = null;
    var profile_name: []const u8 = "default";
    var supplied_idempotency_key: ?[]const u8 = null;
    var i: usize = 5;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--channel") and i + 1 < args.len) {
            i += 1;
            channel = std.meta.stringToEnum(
                zt.management_service.CredentialChannel,
                args[i],
            ) orelse return error.InvalidCredentialChannel;
        } else if (std.mem.eql(u8, args[i], "--profile") and i + 1 < args.len) {
            i += 1;
            profile_name = args[i];
        } else if (std.mem.eql(u8, args[i], "--idempotency-key") and
            i + 1 < args.len)
        {
            i += 1;
            supplied_idempotency_key = args[i];
        } else {
            return error.InvalidUserArgument;
        }
    }
    const Body = struct {
        user: []const u8,
        channel: zt.management_service.CredentialChannel,
    };
    const body = try std.json.Stringify.valueAlloc(
        allocator,
        Body{
            .user = user_name,
            .channel = channel orelse return error.MissingCredentialChannel,
        },
        .{},
    );
    defer allocator.free(body);
    var random_request_id: [16]u8 = undefined;
    try init.io.randomSecure(&random_request_id);
    const generated_request_id = std.fmt.bytesToHex(
        random_request_id,
        .lower,
    );
    const idempotency_key = supplied_idempotency_key orelse
        generated_request_id[0..];
    const directory = try profileDirectory(init, allocator);
    defer allocator.free(directory);
    var profile = try zt.management_profile.load(
        init.io,
        allocator,
        directory,
        profile_name,
    );
    defer profile.deinit();
    var response_buffer: [zt.management_client.max_response_bytes]u8 =
        undefined;
    defer @memset(&response_buffer, 0);
    const response = try zt.management_client.post(
        init.io,
        allocator,
        profile.endpoint,
        "/admin/v1/user-passkeys",
        profile.token,
        profile.ca_file,
        idempotency_key,
        body,
        &response_buffer,
    );
    try writeManagementResponse(init, allocator, response.body);
    if (response.status.class() != .success)
        return error.ManagementRequestFailed;
}

fn runUserPasskeyList(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    var profile_name: []const u8 = "default";
    var i: usize = 4;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--profile") and i + 1 < args.len) {
            i += 1;
            profile_name = args[i];
        } else return error.InvalidPasskeyListArgument;
    }
    return managementGet(
        init,
        allocator,
        profile_name,
        "/admin/v1/user-passkeys",
    );
}

fn runUserPasskeyRotate(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 5) return error.MissingUserName;
    const user_name = args[4];
    var channel: ?zt.management_service.CredentialChannel = null;
    var grace_seconds: ?u64 = null;
    var profile_name: []const u8 = "default";
    var request_id: ?[]const u8 = null;
    var i: usize = 5;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--channel") and i + 1 < args.len) {
            i += 1;
            channel = std.meta.stringToEnum(
                zt.management_service.CredentialChannel,
                args[i],
            ) orelse return error.InvalidCredentialChannel;
        } else if (std.mem.eql(u8, args[i], "--grace") and
            i + 1 < args.len)
        {
            i += 1;
            grace_seconds =
                try zt.management_values.parseDurationSeconds(args[i]);
        } else if (std.mem.eql(u8, args[i], "--profile") and
            i + 1 < args.len)
        {
            i += 1;
            profile_name = args[i];
        } else if (std.mem.eql(u8, args[i], "--idempotency-key") and
            i + 1 < args.len)
        {
            i += 1;
            request_id = args[i];
        } else return error.InvalidPasskeyRotateArgument;
    }
    const Body = struct {
        user: []const u8,
        channel: zt.management_service.CredentialChannel,
        grace_seconds: u64,
    };
    const body = try std.json.Stringify.valueAlloc(
        allocator,
        Body{
            .user = user_name,
            .channel = channel orelse return error.MissingCredentialChannel,
            .grace_seconds = grace_seconds orelse
                return error.MissingCredentialGrace,
        },
        .{},
    );
    defer allocator.free(body);
    return managementPost(
        init,
        allocator,
        profile_name,
        "/admin/v1/user-passkey-rotate",
        request_id,
        body,
    );
}

fn runUserPasskeyRevoke(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 5) return error.MissingCredentialId;
    const credential_id = try std.fmt.parseInt(u64, args[4], 10);
    const options = try parseProfileAndRequestId(args, 5);
    const Body = struct { credential_id: u64 };
    const body = try std.json.Stringify.valueAlloc(
        allocator,
        Body{ .credential_id = credential_id },
        .{},
    );
    defer allocator.free(body);
    return managementPost(
        init,
        allocator,
        options.profile_name,
        "/admin/v1/user-passkey-revoke",
        options.request_id,
        body,
    );
}

fn runUserPasskeyExpire(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 7 or !std.mem.eql(u8, args[5], "--in"))
        return error.InvalidPasskeyExpireArgument;
    const credential_id = try std.fmt.parseInt(u64, args[4], 10);
    const expires_in_seconds =
        try zt.management_values.parseDurationSeconds(args[6]);
    const options = try parseProfileAndRequestId(args, 7);
    const Body = struct {
        credential_id: u64,
        expires_in_seconds: u64,
    };
    const body = try std.json.Stringify.valueAlloc(
        allocator,
        Body{
            .credential_id = credential_id,
            .expires_in_seconds = expires_in_seconds,
        },
        .{},
    );
    defer allocator.free(body);
    return managementPost(
        init,
        allocator,
        options.profile_name,
        "/admin/v1/user-passkey-expire",
        options.request_id,
        body,
    );
}

fn runUserList(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    var profile_name: []const u8 = "default";
    var i: usize = 3;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--profile") and i + 1 < args.len) {
            i += 1;
            profile_name = args[i];
        } else return error.InvalidUserArgument;
    }
    const directory = try profileDirectory(init, allocator);
    defer allocator.free(directory);
    var profile = try zt.management_profile.load(
        init.io,
        allocator,
        directory,
        profile_name,
    );
    defer profile.deinit();
    var response_buffer: [zt.management_client.max_response_bytes]u8 =
        undefined;
    const response = try zt.management_client.get(
        init.io,
        allocator,
        profile.endpoint,
        "/admin/v1/users",
        profile.token,
        profile.ca_file,
        &response_buffer,
    );
    try writeManagementResponse(init, allocator, response.body);
    if (response.status.class() != .success)
        return error.ManagementRequestFailed;
}

fn runUserState(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 4) return error.MissingUserName;
    const state: zt.management_service.ManagedUserState =
        if (std.mem.eql(u8, args[2], "enable"))
            .enabled
        else if (std.mem.eql(u8, args[2], "disable"))
            .disabled
        else
            .deleted;
    const user_name = args[3];
    var profile_name: []const u8 = "default";
    var confirmed = false;
    var supplied_idempotency_key: ?[]const u8 = null;
    var i: usize = 4;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--profile") and i + 1 < args.len) {
            i += 1;
            profile_name = args[i];
        } else if (std.mem.eql(u8, args[i], "--yes")) {
            confirmed = true;
        } else if (std.mem.eql(u8, args[i], "--idempotency-key") and
            i + 1 < args.len)
        {
            i += 1;
            supplied_idempotency_key = args[i];
        } else return error.InvalidUserArgument;
    }
    if (state == .deleted and !confirmed)
        return error.ConfirmationRequired;
    const Body = struct {
        user: []const u8,
        state: zt.management_service.ManagedUserState,
    };
    const body = try std.json.Stringify.valueAlloc(
        allocator,
        Body{ .user = user_name, .state = state },
        .{},
    );
    defer allocator.free(body);
    var random_request_id: [16]u8 = undefined;
    try init.io.randomSecure(&random_request_id);
    const generated_request_id = std.fmt.bytesToHex(
        random_request_id,
        .lower,
    );
    const request_id = supplied_idempotency_key orelse
        generated_request_id[0..];
    const directory = try profileDirectory(init, allocator);
    defer allocator.free(directory);
    var profile = try zt.management_profile.load(
        init.io,
        allocator,
        directory,
        profile_name,
    );
    defer profile.deinit();
    var response_buffer: [zt.management_client.max_response_bytes]u8 =
        undefined;
    const response = try zt.management_client.post(
        init.io,
        allocator,
        profile.endpoint,
        "/admin/v1/user-state",
        profile.token,
        profile.ca_file,
        request_id,
        body,
        &response_buffer,
    );
    try writeManagementResponse(init, allocator, response.body);
    if (response.status.class() != .success)
        return error.ManagementRequestFailed;
}

fn runUserGroup(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 6) return error.InvalidUserGroupArgument;
    const action: zt.management_service.MembershipAction =
        if (std.mem.eql(u8, args[3], "add")) .add else .remove;
    const user_name = args[4];
    const group_name = args[5];
    var profile_name: []const u8 = "default";
    var request_id: ?[]const u8 = null;
    var i: usize = 6;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--profile") and i + 1 < args.len) {
            i += 1;
            profile_name = args[i];
        } else if (std.mem.eql(u8, args[i], "--idempotency-key") and
            i + 1 < args.len)
        {
            i += 1;
            request_id = args[i];
        } else return error.InvalidUserGroupArgument;
    }
    const Body = struct {
        user: []const u8,
        group: []const u8,
        action: zt.management_service.MembershipAction,
    };
    const body = try std.json.Stringify.valueAlloc(
        allocator,
        Body{
            .user = user_name,
            .group = group_name,
            .action = action,
        },
        .{},
    );
    defer allocator.free(body);
    try managementPost(
        init,
        allocator,
        profile_name,
        "/admin/v1/user-groups",
        request_id,
        body,
    );
}

fn runGroup(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 3) return error.UnknownGroupCommand;
    const command = args[2];
    if (std.mem.eql(u8, command, "delete"))
        return runGroupDelete(init, allocator, args);
    var profile_name: []const u8 = "default";
    var name: ?[]const u8 = null;
    var request_id: ?[]const u8 = null;
    var i: usize = 3;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--profile") and i + 1 < args.len) {
            i += 1;
            profile_name = args[i];
        } else if (std.mem.eql(u8, args[i], "--name") and i + 1 < args.len) {
            i += 1;
            name = args[i];
        } else if (std.mem.eql(u8, args[i], "--idempotency-key") and
            i + 1 < args.len)
        {
            i += 1;
            request_id = args[i];
        } else return error.InvalidGroupArgument;
    }
    if (std.mem.eql(u8, command, "list")) {
        if (name != null or request_id != null)
            return error.InvalidGroupArgument;
        return managementGet(
            init,
            allocator,
            profile_name,
            "/admin/v1/groups",
        );
    }
    if (!std.mem.eql(u8, command, "add"))
        return error.UnknownGroupCommand;
    const Body = struct { name: []const u8 };
    const body = try std.json.Stringify.valueAlloc(
        allocator,
        Body{ .name = name orelse return error.MissingGroupName },
        .{},
    );
    defer allocator.free(body);
    try managementPost(
        init,
        allocator,
        profile_name,
        "/admin/v1/groups",
        request_id,
        body,
    );
}

fn runGroupDelete(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 5) return error.InvalidGroupDeleteArgument;
    const name = args[3];
    var confirmed = false;
    var profile_name: []const u8 = "default";
    var request_id: ?[]const u8 = null;
    var i: usize = 4;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--yes")) {
            confirmed = true;
        } else if (std.mem.eql(u8, args[i], "--profile") and
            i + 1 < args.len)
        {
            i += 1;
            profile_name = args[i];
        } else if (std.mem.eql(u8, args[i], "--idempotency-key") and
            i + 1 < args.len)
        {
            i += 1;
            request_id = args[i];
        } else return error.InvalidGroupDeleteArgument;
    }
    if (!confirmed) return error.ConfirmationRequired;
    const Body = struct { name: []const u8 };
    const body = try std.json.Stringify.valueAlloc(
        allocator,
        Body{ .name = name },
        .{},
    );
    defer allocator.free(body);
    return managementPost(
        init,
        allocator,
        profile_name,
        "/admin/v1/group-delete",
        request_id,
        body,
    );
}

fn runTorrent(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 3) return error.UnknownTorrentCommand;
    if (std.mem.eql(u8, args[2], "list"))
        return runTorrentList(init, allocator, args);
    if (std.mem.eql(u8, args[2], "add"))
        return runTorrentAdd(init, allocator, args);
    if (std.mem.eql(u8, args[2], "personalize"))
        return runTorrentPersonalize(init, allocator, args);
    if (std.mem.eql(u8, args[2], "show"))
        return runTorrentShow(init, allocator, args);
    if (std.mem.eql(u8, args[2], "remove"))
        return runTorrentRemove(init, allocator, args);
    if (std.mem.eql(u8, args[2], "access"))
        return runTorrentAccess(init, allocator, args);
    if (std.mem.eql(u8, args[2], "group"))
        return runTorrentGroup(init, allocator, args);
    if (std.mem.eql(u8, args[2], "multiplier"))
        return runTorrentMultiplier(init, allocator, args);
    if (std.mem.eql(u8, args[2], "seed-policy"))
        return runTorrentSeedPolicy(init, allocator, args);
    return error.UnknownTorrentCommand;
}

fn runTorrentList(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    var profile_name: []const u8 = "default";
    var i: usize = 3;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--profile") and i + 1 < args.len) {
            i += 1;
            profile_name = args[i];
        } else return error.InvalidTorrentListArgument;
    }
    return managementGet(
        init,
        allocator,
        profile_name,
        "/admin/v1/torrents",
    );
}

fn runTorrentAdd(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    var info_hash: ?[]const u8 = null;
    var size_bytes: ?u64 = null;
    var torrent_file: ?[]const u8 = null;
    var access: ?zt.management_service.TorrentAccess = null;
    var profile_name: []const u8 = "default";
    var request_id: ?[]const u8 = null;
    var i: usize = 3;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--info-hash") and i + 1 < args.len) {
            i += 1;
            info_hash = args[i];
        } else if (std.mem.eql(u8, args[i], "--size") and
            i + 1 < args.len)
        {
            i += 1;
            size_bytes = try std.fmt.parseInt(u64, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--torrent-file") and
            i + 1 < args.len)
        {
            i += 1;
            torrent_file = args[i];
        } else if (std.mem.eql(u8, args[i], "--access") and
            i + 1 < args.len)
        {
            i += 1;
            access = std.meta.stringToEnum(
                zt.management_service.TorrentAccess,
                args[i],
            ) orelse return error.InvalidTorrentAccess;
        } else if (std.mem.eql(u8, args[i], "--profile") and
            i + 1 < args.len)
        {
            i += 1;
            profile_name = args[i];
        } else if (std.mem.eql(u8, args[i], "--idempotency-key") and
            i + 1 < args.len)
        {
            i += 1;
            request_id = args[i];
        } else return error.InvalidTorrentAddArgument;
    }
    var derived_hash: [40]u8 = undefined;
    var derived_size: u64 = 0;
    const final_hash: []const u8 = if (torrent_file) |path| from_file: {
        if (info_hash != null or size_bytes != null)
            return error.ConflictingTorrentSource;
        const bytes = try std.Io.Dir.cwd().readFileAlloc(
            init.io,
            path,
            allocator,
            .limited(zt.metainfo.max_file_bytes),
        );
        defer allocator.free(bytes);
        const derived = try zt.metainfo.derive(bytes);
        _ = try std.fmt.bufPrint(
            &derived_hash,
            "{x}",
            .{&derived.info_hash},
        );
        derived_size = derived.size_bytes;
        break :from_file &derived_hash;
    } else explicit: {
        if (info_hash == null or size_bytes == null)
            return error.MissingTorrentSource;
        break :explicit info_hash.?;
    };
    const final_size = if (torrent_file != null)
        derived_size
    else
        size_bytes.?;
    const Body = struct {
        info_hash: []const u8,
        size_bytes: u64,
        access: zt.management_service.TorrentAccess,
    };
    const body = try std.json.Stringify.valueAlloc(
        allocator,
        Body{
            .info_hash = final_hash,
            .size_bytes = final_size,
            .access = access orelse return error.MissingTorrentAccess,
        },
        .{},
    );
    defer allocator.free(body);
    return managementPost(
        init,
        allocator,
        profile_name,
        "/admin/v1/torrents",
        request_id,
        body,
    );
}

fn runTorrentPersonalize(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    var torrent_file: ?[]const u8 = null;
    var tracker_base: ?[]const u8 = null;
    var output_path: ?[]const u8 = null;
    var passkey_stdin = false;
    var i: usize = 3;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--torrent-file") and i + 1 < args.len) {
            i += 1;
            torrent_file = args[i];
        } else if (std.mem.eql(u8, args[i], "--tracker-base") and i + 1 < args.len) {
            i += 1;
            tracker_base = args[i];
        } else if (std.mem.eql(u8, args[i], "--out") and i + 1 < args.len) {
            i += 1;
            output_path = args[i];
        } else if (std.mem.eql(u8, args[i], "--passkey-stdin")) {
            passkey_stdin = true;
        } else return error.InvalidTorrentPersonalizeArgument;
    }
    if (!passkey_stdin) return error.PasskeyStdinRequired;
    const source_path = torrent_file orelse return error.MissingTorrentFile;
    const base = tracker_base orelse return error.MissingTrackerBase;
    const destination = output_path orelse return error.MissingOutputPath;
    if (!(std.mem.startsWith(u8, base, "https://") or
        std.mem.startsWith(u8, base, "http://")) or
        std.mem.indexOfAny(u8, base, "?#") != null)
        return error.InvalidTrackerBase;

    var stdin_buffer: [256]u8 = undefined;
    var stdin_reader = std.Io.File.stdin().readerStreaming(init.io, &stdin_buffer);
    const passkey_input = try stdin_reader.interface.allocRemaining(
        allocator,
        .limited(1024),
    );
    defer {
        @memset(passkey_input, 0);
        allocator.free(passkey_input);
    }
    const passkey = std.mem.trim(u8, passkey_input, " \t\r\n");
    try zt.policy.validateToken(passkey);
    const trimmed_base = std.mem.trimEnd(u8, base, "/");
    if (trimmed_base.len == 0) return error.InvalidTrackerBase;
    const announce_url = try std.fmt.allocPrint(
        allocator,
        "{s}/{s}/announce",
        .{ trimmed_base, passkey },
    );
    defer {
        @memset(announce_url, 0);
        allocator.free(announce_url);
    }
    const source = try std.Io.Dir.cwd().readFileAlloc(
        init.io,
        source_path,
        allocator,
        .limited(zt.metainfo.max_file_bytes),
    );
    defer allocator.free(source);
    const personalized = try zt.metainfo.personalize(
        allocator,
        source,
        announce_url,
    );
    defer {
        @memset(personalized, 0);
        allocator.free(personalized);
    }
    var atomic = try std.Io.Dir.cwd().createFileAtomic(init.io, destination, .{
        .permissions = privateKeyPermissions(),
    });
    defer atomic.deinit(init.io);
    try atomic.file.writeStreamingAll(init.io, personalized);
    try atomic.file.sync(init.io);
    try atomic.link(init.io);
    std.debug.print("personalized torrent written to {s}\n", .{destination});
}

fn runTorrentShow(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 4) return error.MissingTorrentIdentifier;
    const options = try parseReadProfile(args, 4);
    try validateTorrentIdentifier(args[3]);
    const path = try std.fmt.allocPrint(
        allocator,
        "/admin/v1/torrents/{s}",
        .{args[3]},
    );
    defer allocator.free(path);
    return managementGet(init, allocator, options, path);
}

fn runTorrentRemove(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 4) return error.MissingTorrentIdentifier;
    try validateTorrentIdentifier(args[3]);
    const options = try parseProfileAndRequestId(args, 4);
    const body = try std.json.Stringify.valueAlloc(
        allocator,
        .{ .identifier = args[3] },
        .{},
    );
    defer allocator.free(body);
    return managementPost(
        init,
        allocator,
        options.profile_name,
        "/admin/v1/torrent-remove",
        options.request_id,
        body,
    );
}

fn validateTorrentIdentifier(value: []const u8) !void {
    if (value.len == 0 or value.len > 40)
        return error.InvalidTorrentIdentifier;
    if (value.len == 40) {
        for (value) |byte| switch (byte) {
            '0'...'9', 'a'...'f', 'A'...'F' => {},
            else => return error.InvalidTorrentIdentifier,
        };
        return;
    }
    for (value) |byte| switch (byte) {
        '0'...'9' => {},
        else => return error.InvalidTorrentIdentifier,
    };
}

fn runTorrentAccess(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 6 or !std.mem.eql(u8, args[3], "set"))
        return error.InvalidTorrentAccessArgument;
    const access = std.meta.stringToEnum(
        zt.management_service.TorrentAccess,
        args[5],
    ) orelse return error.InvalidTorrentAccess;
    const options = try parseProfileAndRequestId(args, 6);
    const Body = struct {
        info_hash: []const u8,
        access: zt.management_service.TorrentAccess,
    };
    const body = try std.json.Stringify.valueAlloc(
        allocator,
        Body{ .info_hash = args[4], .access = access },
        .{},
    );
    defer allocator.free(body);
    return managementPost(
        init,
        allocator,
        options.profile_name,
        "/admin/v1/torrent-access",
        options.request_id,
        body,
    );
}

fn runTorrentGroup(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 6) return error.InvalidTorrentGroupArgument;
    const action: zt.management_service.MembershipAction =
        if (std.mem.eql(u8, args[3], "add"))
            .add
        else if (std.mem.eql(u8, args[3], "remove"))
            .remove
        else
            return error.InvalidTorrentGroupArgument;
    const options = try parseProfileAndRequestId(args, 6);
    const Body = struct {
        info_hash: []const u8,
        group: []const u8,
        action: zt.management_service.MembershipAction,
    };
    const body = try std.json.Stringify.valueAlloc(
        allocator,
        Body{
            .info_hash = args[4],
            .group = args[5],
            .action = action,
        },
        .{},
    );
    defer allocator.free(body);
    return managementPost(
        init,
        allocator,
        options.profile_name,
        "/admin/v1/torrent-groups",
        options.request_id,
        body,
    );
}

fn runTorrentMultiplier(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 5 or !std.mem.eql(u8, args[3], "set"))
        return error.InvalidTorrentMultiplierArgument;
    const info_hash = args[4];
    var upload_bp: ?u32 = null;
    var download_bp: ?u32 = null;
    var profile_name: []const u8 = "default";
    var request_id: ?[]const u8 = null;
    var i: usize = 5;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--upload") and i + 1 < args.len) {
            i += 1;
            upload_bp = try zt.management_values.parseMultiplierBasisPoints(
                args[i],
            );
        } else if (std.mem.eql(u8, args[i], "--download") and
            i + 1 < args.len)
        {
            i += 1;
            download_bp = try zt.management_values.parseMultiplierBasisPoints(
                args[i],
            );
        } else if (std.mem.eql(u8, args[i], "--profile") and
            i + 1 < args.len)
        {
            i += 1;
            profile_name = args[i];
        } else if (std.mem.eql(u8, args[i], "--idempotency-key") and
            i + 1 < args.len)
        {
            i += 1;
            request_id = args[i];
        } else return error.InvalidTorrentMultiplierArgument;
    }
    const Body = struct {
        info_hash: []const u8,
        upload_bp: u32,
        download_bp: u32,
    };
    const body = try std.json.Stringify.valueAlloc(
        allocator,
        Body{
            .info_hash = info_hash,
            .upload_bp = upload_bp orelse return error.MissingUploadMultiplier,
            .download_bp = download_bp orelse
                return error.MissingDownloadMultiplier,
        },
        .{},
    );
    defer allocator.free(body);
    return managementPost(
        init,
        allocator,
        profile_name,
        "/admin/v1/torrent-multipliers",
        request_id,
        body,
    );
}

fn runTorrentSeedPolicy(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 5 or !std.mem.eql(u8, args[3], "set"))
        return error.InvalidTorrentSeedPolicyArgument;
    const info_hash = args[4];
    var required_seed_seconds: ?u64 = null;
    var minimum_ratio_bp: ?u32 = null;
    var completion_grace_seconds: ?u64 = null;
    var deadline_seconds: ?u64 = null;
    var allowed_active_violations: ?u32 = null;
    var profile_name: []const u8 = "default";
    var request_id: ?[]const u8 = null;
    var i: usize = 5;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--minimum-seed") and
            i + 1 < args.len)
        {
            i += 1;
            required_seed_seconds =
                try zt.management_values.parseDurationSeconds(args[i]);
        } else if (std.mem.eql(u8, args[i], "--minimum-ratio") and
            i + 1 < args.len)
        {
            i += 1;
            minimum_ratio_bp =
                try zt.management_values.parseMultiplierBasisPoints(args[i]);
        } else if (std.mem.eql(u8, args[i], "--completion-grace") and
            i + 1 < args.len)
        {
            i += 1;
            completion_grace_seconds =
                try zt.management_values.parseDurationSeconds(args[i]);
        } else if (std.mem.eql(u8, args[i], "--deadline") and
            i + 1 < args.len)
        {
            i += 1;
            deadline_seconds =
                try zt.management_values.parseDurationSeconds(args[i]);
        } else if (std.mem.eql(
            u8,
            args[i],
            "--allowed-active-violations",
        ) and i + 1 < args.len) {
            i += 1;
            allowed_active_violations = try std.fmt.parseInt(
                u32,
                args[i],
                10,
            );
        } else if (std.mem.eql(u8, args[i], "--profile") and
            i + 1 < args.len)
        {
            i += 1;
            profile_name = args[i];
        } else if (std.mem.eql(u8, args[i], "--idempotency-key") and
            i + 1 < args.len)
        {
            i += 1;
            request_id = args[i];
        } else return error.InvalidTorrentSeedPolicyArgument;
    }
    const Body = struct {
        info_hash: []const u8,
        required_seed_seconds: u64,
        minimum_ratio_bp: u32,
        completion_grace_seconds: u64,
        deadline_seconds: u64,
        allowed_active_violations: u32,
    };
    const body = try std.json.Stringify.valueAlloc(
        allocator,
        Body{
            .info_hash = info_hash,
            .required_seed_seconds = required_seed_seconds orelse
                return error.MissingMinimumSeedDuration,
            .minimum_ratio_bp = minimum_ratio_bp orelse
                return error.MissingMinimumTorrentRatio,
            .completion_grace_seconds = completion_grace_seconds orelse
                return error.MissingCompletionGrace,
            .deadline_seconds = deadline_seconds orelse
                return error.MissingObligationDeadline,
            .allowed_active_violations = allowed_active_violations orelse
                return error.MissingAllowedActiveViolations,
        },
        .{},
    );
    defer allocator.free(body);
    return managementPost(
        init,
        allocator,
        profile_name,
        "/admin/v1/torrent-seed-policy",
        request_id,
        body,
    );
}

const ProfileAndRequestId = struct {
    profile_name: []const u8,
    request_id: ?[]const u8,
};

fn parseGlobalCliOptions(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    raw_args: []const []const u8,
) ![]const []const u8 {
    var filtered: std.ArrayList([]const u8) = .empty;
    errdefer filtered.deinit(allocator);
    if (raw_args.len != 0) try filtered.append(allocator, raw_args[0]);
    var index: usize = 1;
    while (index < raw_args.len) : (index += 1) {
        const argument = raw_args[index];
        if (std.mem.eql(u8, argument, "--json")) {
            cli_output_options.mode = .json;
        } else if (std.mem.eql(u8, argument, "--plain")) {
            cli_output_options.mode = .plain;
        } else if (std.mem.eql(u8, argument, "--no-color")) {
            cli_output_options.color = .never;
        } else if (std.mem.eql(u8, argument, "--color") and
            index + 1 < raw_args.len)
        {
            index += 1;
            cli_output_options.color = try parseColorChoice(raw_args[index]);
        } else if (std.mem.startsWith(u8, argument, "--color=")) {
            cli_output_options.color = try parseColorChoice(
                argument["--color=".len..],
            );
        } else if (std.mem.eql(u8, argument, "--profile-dir") and
            index + 1 < raw_args.len)
        {
            index += 1;
            if (!std.fs.path.isAbsolute(raw_args[index]))
                return error.ProfileDirectoryMustBeAbsolute;
            cli_profile_directory = raw_args[index];
        } else {
            try filtered.append(allocator, argument);
        }
    }
    cli_output_options.use_color = zt.management_output.resolveColor(
        init.io,
        init.environ_map,
        cli_output_options.color,
    );
    return filtered.toOwnedSlice(allocator);
}

fn parseColorChoice(value: []const u8) !zt.management_output.Color {
    return std.meta.stringToEnum(
        zt.management_output.Color,
        value,
    ) orelse error.InvalidColorChoice;
}

fn writeManagementResponse(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    body: []const u8,
) !void {
    const rendered = try zt.management_output.render(
        allocator,
        body,
        cli_output_options,
    );
    defer {
        @memset(rendered, 0);
        allocator.free(rendered);
    }
    try writeStdout(init.io, rendered);
    if (rendered.len == 0 or rendered[rendered.len - 1] != '\n')
        try writeStdout(init.io, "\n");
}

fn writeStdout(io: std.Io, bytes: []const u8) !void {
    var buffer: [4096]u8 = undefined;
    var file_writer = std.Io.File.stdout().writer(io, &buffer);
    try file_writer.interface.writeAll(bytes);
    try file_writer.interface.flush();
}

fn runConsole(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    const profile_name = try parseReadProfile(args, 2);
    const directory = try profileDirectory(init, allocator);
    defer allocator.free(directory);
    var profile = try zt.management_profile.load(
        init.io,
        allocator,
        directory,
        profile_name,
    );
    defer profile.deinit();

    var stdin_buffer: [4096]u8 = undefined;
    var stdin_reader = std.Io.File.stdin().readerStreaming(
        init.io,
        &stdin_buffer,
    );
    try writeConsoleHeader(init.io, profile_name, profile.endpoint);
    while (true) {
        try writeConsoleMenu(init.io);
        const selection = (try readConsoleLine(&stdin_reader.interface)) orelse
            break;
        if (selection.len == 0) continue;
        if (std.ascii.eqlIgnoreCase(selection, "q") or
            std.ascii.eqlIgnoreCase(selection, "quit") or
            std.ascii.eqlIgnoreCase(selection, "exit"))
            break;
        if (std.mem.eql(u8, selection, "1")) {
            try consoleDashboard(init, allocator, &profile);
        } else if (std.mem.eql(u8, selection, "2")) {
            try consoleUsers(init, allocator, &profile, &stdin_reader.interface);
        } else if (std.mem.eql(u8, selection, "3")) {
            try consoleTorrents(
                init,
                allocator,
                &profile,
                &stdin_reader.interface,
            );
        } else if (std.mem.eql(u8, selection, "4")) {
            try consoleGroups(init, allocator, &profile, &stdin_reader.interface);
        } else if (std.mem.eql(u8, selection, "5")) {
            try consoleGet(init, allocator, &profile, "/admin/v1/bans");
        } else if (std.mem.eql(u8, selection, "6")) {
            try consoleGet(init, allocator, &profile, "/admin/v1/anomalies");
        } else if (std.mem.eql(u8, selection, "7")) {
            try consoleGet(init, allocator, &profile, "/admin/v1/audit");
        } else if (std.mem.eql(u8, selection, "8")) {
            try consoleGet(init, allocator, &profile, "/admin/v1/settings");
        } else if (std.mem.eql(u8, selection, "9")) {
            try consoleGet(init, allocator, &profile, "/admin/v1/tls-status");
        } else {
            try writeStdout(init.io, "Unknown selection. Choose 1-9 or q.\n");
        }
    }
    try writeStdout(
        init.io,
        "\n✓ Disconnected from ZOpenTracker management.\n",
    );
}

fn writeConsoleHeader(
    io: std.Io,
    profile_name: []const u8,
    endpoint: []const u8,
) !void {
    const color = cli_output_options.mode == .human and
        cli_output_options.use_color;
    if (color) try writeStdout(io, "\x1b[1;36m");
    try writeStdout(
        io,
        "\n╭─ ZOpenTracker 0.2 Management Console ───────────────╮\n",
    );
    if (color) try writeStdout(io, "\x1b[0m");
    var buffer: [1024]u8 = undefined;
    const line = try std.fmt.bufPrint(
        &buffer,
        "│ Profile   {s}\n│ Endpoint  {s}\n" ++
            "╰─────────────────────────────────────────────────────╯\n",
        .{ profile_name, endpoint },
    );
    try writeStdout(io, line);
}

fn writeConsoleMenu(io: std.Io) !void {
    try writeStdout(io,
        \\
        \\╭─ Management ──────────────────────────────────────
        \\│  1  Dashboard
        \\│  2  Users
        \\│  3  Torrents
        \\│  4  Groups
        \\│  5  Bans
        \\│  6  Anomalies
        \\│  7  Audit log
        \\│  8  Settings
        \\│  9  TLS status
        \\│  q  Disconnect
        \\╰─ Select:
    );
    try writeStdout(io, " ");
}

fn readConsoleLine(reader: *std.Io.Reader) !?[]const u8 {
    const line = try reader.takeDelimiter('\n') orelse return null;
    return std.mem.trim(u8, line, " \t\r\n");
}

fn consoleDashboard(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    profile: *const zt.management_profile.Loaded,
) !void {
    try writeStdout(init.io, "\nDashboard\n");
    try consoleGet(init, allocator, profile, "/admin/v1/status");
    try consoleGet(init, allocator, profile, "/admin/v1/health");
    try consoleGet(init, allocator, profile, "/admin/v1/ready");
}

fn consoleUsers(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    profile: *const zt.management_profile.Loaded,
    reader: *std.Io.Reader,
) !void {
    while (true) {
        try writeStdout(
            init.io,
            "\nUsers: [l]ist  [a]dd  [e]nable  [d]isable  [b]ack\nSelect: ",
        );
        const action = (try readConsoleLine(reader)) orelse return;
        if (std.ascii.eqlIgnoreCase(action, "b")) return;
        if (std.ascii.eqlIgnoreCase(action, "l")) {
            try consoleGet(init, allocator, profile, "/admin/v1/users");
            continue;
        }
        if (!(std.ascii.eqlIgnoreCase(action, "a") or
            std.ascii.eqlIgnoreCase(action, "e") or
            std.ascii.eqlIgnoreCase(action, "d")))
        {
            try writeStdout(init.io, "Unknown user action.\n");
            continue;
        }
        try writeStdout(init.io, "User name: ");
        const name = (try readConsoleLine(reader)) orelse return;
        if (name.len == 0) {
            try writeStdout(init.io, "A user name is required.\n");
            continue;
        }
        const body = if (std.ascii.eqlIgnoreCase(action, "a"))
            try std.json.Stringify.valueAlloc(
                allocator,
                .{ .name = name, .issue_http_passkey = false },
                .{},
            )
        else
            try std.json.Stringify.valueAlloc(
                allocator,
                .{
                    .user = name,
                    .state = if (std.ascii.eqlIgnoreCase(action, "e"))
                        "enabled"
                    else
                        "disabled",
                },
                .{},
            );
        defer allocator.free(body);
        try consolePost(
            init,
            allocator,
            profile,
            if (std.ascii.eqlIgnoreCase(action, "a"))
                "/admin/v1/users"
            else
                "/admin/v1/user-state",
            body,
        );
    }
}

fn consoleTorrents(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    profile: *const zt.management_profile.Loaded,
    reader: *std.Io.Reader,
) !void {
    while (true) {
        try writeStdout(
            init.io,
            "\nTorrents: [l]ist  [s]how  [b]ack\nSelect: ",
        );
        const action = (try readConsoleLine(reader)) orelse return;
        if (std.ascii.eqlIgnoreCase(action, "b")) return;
        if (std.ascii.eqlIgnoreCase(action, "l")) {
            try consoleGet(init, allocator, profile, "/admin/v1/torrents");
        } else if (std.ascii.eqlIgnoreCase(action, "s")) {
            try writeStdout(init.io, "Torrent hash or ID: ");
            const identifier = (try readConsoleLine(reader)) orelse return;
            try validateTorrentIdentifier(identifier);
            const path = try std.fmt.allocPrint(
                allocator,
                "/admin/v1/torrents/{s}",
                .{identifier},
            );
            defer allocator.free(path);
            try consoleGet(init, allocator, profile, path);
        } else {
            try writeStdout(init.io, "Unknown torrent action.\n");
        }
    }
}

fn consoleGroups(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    profile: *const zt.management_profile.Loaded,
    reader: *std.Io.Reader,
) !void {
    while (true) {
        try writeStdout(
            init.io,
            "\nGroups: [l]ist  [a]dd  [b]ack\nSelect: ",
        );
        const action = (try readConsoleLine(reader)) orelse return;
        if (std.ascii.eqlIgnoreCase(action, "b")) return;
        if (std.ascii.eqlIgnoreCase(action, "l")) {
            try consoleGet(init, allocator, profile, "/admin/v1/groups");
        } else if (std.ascii.eqlIgnoreCase(action, "a")) {
            try writeStdout(init.io, "Group name: ");
            const name = (try readConsoleLine(reader)) orelse return;
            if (name.len == 0) {
                try writeStdout(init.io, "A group name is required.\n");
                continue;
            }
            const body = try std.json.Stringify.valueAlloc(
                allocator,
                .{ .name = name },
                .{},
            );
            defer allocator.free(body);
            try consolePost(
                init,
                allocator,
                profile,
                "/admin/v1/groups",
                body,
            );
        } else {
            try writeStdout(init.io, "Unknown group action.\n");
        }
    }
}

fn consoleGet(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    profile: *const zt.management_profile.Loaded,
    path: []const u8,
) !void {
    var response_buffer: [zt.management_client.max_response_bytes]u8 =
        undefined;
    defer @memset(&response_buffer, 0);
    const response = try zt.management_client.get(
        init.io,
        allocator,
        profile.endpoint,
        path,
        profile.token,
        profile.ca_file,
        &response_buffer,
    );
    try writeManagementResponse(init, allocator, response.body);
    if (response.status.class() != .success)
        return error.ManagementRequestFailed;
}

fn consolePost(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    profile: *const zt.management_profile.Loaded,
    path: []const u8,
    body: []const u8,
) !void {
    var random_request_id: [16]u8 = undefined;
    try init.io.randomSecure(&random_request_id);
    const request_id = std.fmt.bytesToHex(random_request_id, .lower);
    var response_buffer: [zt.management_client.max_response_bytes]u8 =
        undefined;
    defer @memset(&response_buffer, 0);
    const response = try zt.management_client.post(
        init.io,
        allocator,
        profile.endpoint,
        path,
        profile.token,
        profile.ca_file,
        &request_id,
        body,
        &response_buffer,
    );
    try writeManagementResponse(init, allocator, response.body);
    if (response.status.class() != .success)
        return error.ManagementRequestFailed;
}

fn parseProfileAndRequestId(
    args: []const []const u8,
    start: usize,
) !ProfileAndRequestId {
    var result: ProfileAndRequestId = .{
        .profile_name = "default",
        .request_id = null,
    };
    var i = start;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--profile") and i + 1 < args.len) {
            i += 1;
            result.profile_name = args[i];
        } else if (std.mem.eql(u8, args[i], "--idempotency-key") and
            i + 1 < args.len)
        {
            i += 1;
            result.request_id = args[i];
        } else return error.InvalidManagementMutationArgument;
    }
    return result;
}

fn managementGet(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    profile_name: []const u8,
    path: []const u8,
) !void {
    const directory = try profileDirectory(init, allocator);
    defer allocator.free(directory);
    var profile = try zt.management_profile.load(
        init.io,
        allocator,
        directory,
        profile_name,
    );
    defer profile.deinit();
    var response_buffer: [zt.management_client.max_response_bytes]u8 =
        undefined;
    const response = try zt.management_client.get(
        init.io,
        allocator,
        profile.endpoint,
        path,
        profile.token,
        profile.ca_file,
        &response_buffer,
    );
    try writeManagementResponse(init, allocator, response.body);
    if (response.status.class() != .success)
        return error.ManagementRequestFailed;
}

fn managementPost(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    profile_name: []const u8,
    path: []const u8,
    supplied_request_id: ?[]const u8,
    body: []const u8,
) !void {
    var random_request_id: [16]u8 = undefined;
    try init.io.randomSecure(&random_request_id);
    const generated_request_id = std.fmt.bytesToHex(
        random_request_id,
        .lower,
    );
    const request_id = supplied_request_id orelse generated_request_id[0..];
    const directory = try profileDirectory(init, allocator);
    defer allocator.free(directory);
    var profile = try zt.management_profile.load(
        init.io,
        allocator,
        directory,
        profile_name,
    );
    defer profile.deinit();
    var response_buffer: [zt.management_client.max_response_bytes]u8 =
        undefined;
    defer @memset(&response_buffer, 0);
    const response = try zt.management_client.post(
        init.io,
        allocator,
        profile.endpoint,
        path,
        profile.token,
        profile.ca_file,
        request_id,
        body,
        &response_buffer,
    );
    try writeManagementResponse(init, allocator, response.body);
    if (response.status.class() != .success)
        return error.ManagementRequestFailed;
}

fn profileDirectory(
    init: std.process.Init,
    allocator: std.mem.Allocator,
) ![]u8 {
    if (cli_profile_directory) |path| {
        if (!std.fs.path.isAbsolute(path))
            return error.ProfileDirectoryMustBeAbsolute;
        return allocator.dupe(u8, path);
    }
    if (builtin.os.tag == .windows) {
        const base = init.environ_map.get("APPDATA") orelse
            init.environ_map.get("LOCALAPPDATA") orelse
            return error.ProfileDirectoryUnavailable;
        return std.fs.path.join(
            allocator,
            &.{ base, "ZOpenTracker", "profiles" },
        );
    }
    if (init.environ_map.get("XDG_CONFIG_HOME")) |base| {
        return std.fs.path.join(
            allocator,
            &.{ base, "zopentracker", "profiles" },
        );
    }
    const home = init.environ_map.get("HOME") orelse
        return error.ProfileDirectoryUnavailable;
    return std.fs.path.join(
        allocator,
        &.{ home, ".config", "zopentracker", "profiles" },
    );
}

fn formatCertificateTime(seconds: u64) ![15:0]u8 {
    const epoch = std.time.epoch.EpochSeconds{ .secs = seconds };
    const year_day = epoch.getEpochDay().calculateYearDay();
    if (year_day.year > 9999) return error.InvalidCertificateTime;
    const month_day = year_day.calculateMonthDay();
    const day_seconds = epoch.getDaySeconds();
    var result: [15:0]u8 = @splat(0);
    const formatted = try std.fmt.bufPrint(
        result[0..14],
        "{d:0>4}{d:0>2}{d:0>2}{d:0>2}{d:0>2}{d:0>2}",
        .{
            year_day.year,
            month_day.month.numeric(),
            @as(u8, month_day.day_index) + 1,
            day_seconds.getHoursIntoDay(),
            day_seconds.getMinutesIntoHour(),
            day_seconds.getSecondsIntoMinute(),
        },
    );
    if (formatted.len != 14) return error.InvalidCertificateTime;
    return result;
}

fn privateKeyPermissions() std.Io.File.Permissions {
    if (comptime @import("builtin").os.tag == .windows)
        return .default_file;
    return std.Io.File.Permissions.fromMode(0o600);
}

fn writeGeneratedPair(
    io: std.Io,
    public_path: []const u8,
    public_bytes: []const u8,
    private_path: []const u8,
    private_bytes: []const u8,
) !void {
    if (std.mem.eql(u8, public_path, private_path))
        return error.OutputPathsMustDiffer;
    const cwd = std.Io.Dir.cwd();
    var private_atomic = try cwd.createFileAtomic(io, private_path, .{
        .permissions = privateKeyPermissions(),
    });
    defer private_atomic.deinit(io);
    var public_atomic = try cwd.createFileAtomic(io, public_path, .{});
    defer public_atomic.deinit(io);

    try private_atomic.file.writeStreamingAll(io, private_bytes);
    try private_atomic.file.sync(io);
    try public_atomic.file.writeStreamingAll(io, public_bytes);
    try public_atomic.file.sync(io);

    try private_atomic.link(io);
    public_atomic.link(io) catch |err| {
        cwd.deleteFile(io, private_path) catch {};
        return err;
    };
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
