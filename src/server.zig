const std = @import("std");
const log = @import("logging.zig");
const startup_screen = @import("runtime/startup_screen.zig");
const types = @import("types.zig");
const config_mod = @import("config.zig");
const store_mod = @import("core/store.zig");
const policy_mod = @import("core/policy.zig");
const http = @import("protocol/http.zig");
const bencode = @import("protocol/bencode.zig");
const udp = @import("protocol/udp.zig");
const connection_token = @import("protocol/connection_token.zig");
const address_boundary = @import("runtime/address.zig");
const listener = @import("runtime/listener.zig");
const interfaces = @import("runtime/interfaces.zig");
const local_network = @import("runtime/local_network.zig");
const transport = @import("runtime/transport.zig");
const startup_error = @import("startup_error.zig");
const tls = @import("tls/mbedtls.zig");
const certificates = @import("runtime/certificates.zig");
const shutdown = @import("runtime/shutdown.zig");
const metrics_mod = @import("metrics.zig");
const Metrics = metrics_mod.Metrics;
const Refusal = @import("metrics.zig").Refusal;
const management_protocol = @import("management/protocol.zig");
const management_service = @import("management/service.zig");
const accounting_observation = @import("accounting/observation.zig");
const accounting_pipeline = @import("accounting/pipeline.zig");
const control_cache = @import("control/cache.zig");
const passkey = @import("core/passkey.zig");
const rate_limit = @import("rate_limit.zig");
const RateLimiter = rate_limit.RateLimiter;
const reachability = @import("reachability.zig");
const connections = @import("runtime/connection_queue.zig");
const ConnectionQueue = connections.ConnectionQueue;
const http3 = @import("runtime/http3.zig");

/// RFC 7838 Alt-Svc header advertising a live HTTP/3 listener. Written once
/// by the starter before publication; cleared if the QUIC engine stops.
const AltSvc = struct {
    buffer: [64]u8 = undefined,
    len: std.atomic.Value(usize) = .init(0),

    fn publish(self: *AltSvc, port: u16, max_age_seconds: u32) void {
        if (max_age_seconds == 0) return;
        const prefix = "Alt-Svc: ";
        @memcpy(self.buffer[0..prefix.len], prefix);
        const value = http3.altSvcValue(self.buffer[prefix.len..], port, max_age_seconds);
        self.buffer[prefix.len + value.len ..][0..2].* = "\r\n".*;
        self.len.store(prefix.len + value.len + 2, .release);
    }

    fn clear(self: *AltSvc) void {
        self.len.store(0, .release);
    }

    /// Header line (with CRLF) for TLS-over-TCP responses, else "".
    fn line(self: *const AltSvc, stream: *const transport.Stream) []const u8 {
        if (stream.tls_session == null) return "";
        return self.buffer[0..self.len.load(.acquire)];
    }
};

const Http3Kind = enum {
    tracker,
    management,

    fn name(self: Http3Kind) []const u8 {
        return if (self == .tracker) "the tracker" else "remote management";
    }
};

/// One QUIC listener: owned and driven by its http3Task.
const Http3Listener = struct {
    server: *Server,
    kind: Http3Kind,
    engine: http3.Server,
    handler: http3.Handler,
    certificate_chain_file: [:0]u8,
    private_key_file: [:0]u8,
};

/// Every store shard is cleaned once in this time, so a peer is removed at
/// most this long after its timeout, plus the time the clean-up itself takes.
const expiry_rotation_seconds = 30;
/// One of a rate limiter's 64 shards is cleaned this often, so an idle entry
/// stays at most about four minutes longer than `rate_limit_idle_seconds`.
const prune_interval_seconds = 4;
const rate_limit_idle_seconds = 600;
/// How often the certificate files are compared with the ones in use.
const certificate_check_seconds = 15;
/// Clean-up work between two looks at cancellation: a few milliseconds.
const expiry_step = 16 * 1024;

/// Compile-time feature selection from the build (`-Dwebui`, `-Dprofile`).
const features = @import("features");
const udp_io = @import("runtime/udp_io.zig");
const runtime_cpus = @import("runtime/cpus.zig");
/// Whether `udp.io_backend = auto` prefers io_uring over recvmmsg/sendmmsg
/// where both work. Set from the A/B in docs/udp-architecture.md: io_uring
/// was not >= 5% faster at 1, 4 and 8 workers.
const udp_prefer_uring = false;
/// Whether `udp.socket_mode = auto` prefers per-worker SO_REUSEPORT
/// sockets. Set from the same A/B: one shared socket was faster at 4 and 8
/// workers on loopback, where reuseport's 4-tuple hash left workers up to
/// 20% apart. Re-measure on NIC hardware with RSS before changing.
const udp_prefer_reuseport = false;

const ManagementOrigin = enum {
    local,
    remote,
};

fn listenError(what: []const u8, bind: []const u8, port: u16, err: anytype) @TypeOf(err) {
    var buffer: [768]u8 = undefined;
    log.err("{s}", .{startup_error.describeListen(&buffer, what, bind, port, err)});
    return err;
}

pub const Server = struct {
    io: std.Io,
    allocator: std.mem.Allocator,
    config: config_mod.Config,
    store: *store_mod.Store,
    policy: *policy_mod.Policy,
    management: ?*management_service.Service = null,
    accounting: ?*accounting_pipeline.Pipeline = null,
    reachability: ?*reachability.Manager = null,
    local_network: ?*local_network.Manager = null,
    reply_source: ?*ReplySource = null,
    rate_limiter: ?*RateLimiter,
    /// Lossy BEP 15 connect limiter (count-min); see rate_limit.zig.
    connect_limiter: ?*rate_limit.ConnectLimiter = null,
    /// Whether the configuration set a TCP or UDP worker count itself.
    explicit_workers: bool = false,
    handshake_rate_limiter: ?*RateLimiter = null,
    management_rate_limiter: ?*RateLimiter = null,
    management_principal_rate_limiter: ?*RateLimiter = null,
    connection_tokens: connection_token.ConnectionTokens,
    metrics: Metrics = .{},
    udp_plan: config_mod.UdpPlan = .{ .socket_mode = .shared, .io_backend = .blocking, .batch_size = 1 },
    background_tasks: std.Io.Group = .init,
    handshake_tasks: std.Io.Group = .init,
    connection_tasks: std.Io.Group = .init,
    accounting_tasks: std.Io.Group = .init,
    reachability_tasks: std.Io.Group = .init,
    management_handshake_tasks: std.Io.Group = .init,
    management_connection_tasks: std.Io.Group = .init,
    /// Accepted TLS connections before their handshake.
    handshake_queue: ConnectionQueue = .{ .share = 1 },
    connection_queue: ConnectionQueue = .{ .share = 1 },
    management_handshake_queue: ConnectionQueue = .{ .share = 1 },
    management_connection_queue: ConnectionQueue = .{ .share = 1 },
    open_connections: connections.OpenConnections = .{},
    open_management_connections: connections.OpenConnections = .{},
    refusals: Refusals = .{},
    management_refusals: Refusals = .{},
    /// Set when stopping: slow clients are cut off at this time.
    connections_end: std.atomic.Value(i64) = .init(std.math.maxInt(i64)),
    tcp_accept_mutex: std.Io.Mutex = .init,
    management_accept_mutex: std.Io.Mutex = .init,
    active_connections: std.atomic.Value(usize) = .init(0),
    background_started: std.atomic.Value(usize) = .init(0),
    ready: std.atomic.Value(bool) = .init(false),
    control_ready: std.atomic.Value(bool) = .init(true),
    stopping: std.atomic.Value(bool) = .init(false),
    active_full_scrapes: std.atomic.Value(u16) = .init(0),
    active_tls_handshakes: std.atomic.Value(usize) = .init(0),
    active_management_connections: std.atomic.Value(usize) = .init(0),
    active_management_tls_handshakes: std.atomic.Value(usize) = .init(0),
    tracker_certificate: certificates.Slot = .{ .name = "the tracker" },
    management_certificate: certificates.Slot = .{ .name = "remote management" },
    started_at_seconds: u64 = 0,
    tracker_alt_svc: AltSvc = .{},
    management_alt_svc: AltSvc = .{},

    pub fn run(self: *Server) !void {
        self.started_at_seconds = nowSeconds(self.io);
        defer self.tracker_certificate.install(self.io, null);
        defer self.management_certificate.install(self.io, null);
        if (self.config.tcpTransport() == .tls)
            try self.openCertificate(&self.tracker_certificate, self.config.tracker_tcp.tls.?);
        if (self.config.management.remote_enabled)
            try self.openCertificate(&self.management_certificate, self.config.management.tls.?);
        const bind_address = try std.Io.net.IpAddress.parseIp6(
            self.config.network.bind,
            self.config.trackerTcpPort(),
        );
        const ipv6_only = self.config.network.mode == .ipv6_only;
        var tcp_server = listener.listenTcp(
            self.io,
            bind_address,
            ipv6_only,
            self.config.network.tcp_backlog,
        ) catch |err| return listenError("TCP tracker", self.config.network.bind, self.config.trackerTcpPort(), err);
        defer tcp_server.deinit(self.io);

        var udp_address = bind_address;
        udp_address.setPort(self.config.trackerUdpPort());
        self.udp_plan = try self.planUdpPath();
        const udp_sockets = self.bindUdpSockets(udp_address, ipv6_only) catch |err|
            return listenError("UDP tracker", self.config.network.bind, self.config.trackerUdpPort(), err);
        defer {
            for (udp_sockets) |socket| socket.close(self.io);
            self.allocator.free(udp_sockets);
        }
        // Binding turned it on for wildcard addresses.
        var reply_source: ReplySource = .{
            .sockets = udp_sockets,
            .on = @import("builtin").os.tag == .linux and std.mem.allEqual(u8, &udp_address.ip6.bytes, 0),
        };
        if (reply_source.on) {
            reply_source.update(self);
            self.reply_source = &reply_source;
        }
        defer self.reply_source = null;

        var admin_server: ?listener.TcpServer = if (self.config.admin.enabled) blk: {
            const address = try std.Io.net.IpAddress.parseIp6(
                self.config.admin.bind,
                self.config.admin.port,
            );
            break :blk listener.listenTcp(self.io, address, true, 128) catch |err|
                return listenError("local management (admin)", self.config.admin.bind, self.config.admin.port, err);
        } else null;
        defer if (admin_server) |*admin| admin.deinit(self.io);
        var management_server: ?listener.TcpServer =
            if (self.config.management.remote_enabled) blk: {
                const address = try std.Io.net.IpAddress.parseIp6(
                    self.config.management.bind,
                    self.config.management.port,
                );
                break :blk listener.listenTcp(
                    self.io,
                    address,
                    self.config.management.network_mode == .ipv6_only,
                    self.config.management.tcp_backlog,
                ) catch |err|
                    return listenError("remote management", self.config.management.bind, self.config.management.port, err);
            } else null;
        defer if (management_server) |*server| server.deinit(self.io);

        const handshake_workers: usize = if (self.config.tracker_tcp.tls) |tls_config|
            @min(self.config.network.tcp_workers, tls_config.max_concurrent_handshakes)
        else
            self.config.network.tcp_workers;
        // Every connection holds a worker while its request arrives. No
        // network may take more than a quarter of them.
        const limited = self.rate_limiter != null;
        self.handshake_queue = .{ .share = if (limited) workerShare(handshake_workers) else handshake_workers };
        self.connection_queue = .{ .share = if (limited)
            workerShare(self.config.network.tcp_workers)
        else
            self.config.network.tcp_workers };
        const management_share = workerShare(self.config.management.workers);
        self.management_handshake_queue = .{ .share = management_share };
        self.management_connection_queue = .{ .share = management_share };
        self.io.random(std.mem.asBytes(&self.open_connections.seed));
        self.io.random(std.mem.asBytes(&self.open_management_connections.seed));
        self.connections_end.store(std.math.maxInt(i64), .monotonic);

        errdefer self.background_tasks.cancel(self.io);
        errdefer self.handshake_tasks.cancel(self.io);
        errdefer self.connection_tasks.cancel(self.io);
        errdefer self.accounting_tasks.cancel(self.io);
        errdefer self.reachability_tasks.cancel(self.io);
        errdefer self.management_handshake_tasks.cancel(self.io);
        errdefer self.management_connection_tasks.cancel(self.io);
        errdefer self.connection_queue.close(self.io);
        errdefer self.management_connection_queue.close(self.io);
        errdefer self.connections_end.store(0, .monotonic);
        // Most tasks look at this only, so without it a failed start hangs.
        errdefer self.stopping.store(true, .release);
        for (0..handshake_workers) |worker_index|
            try self.handshake_tasks.concurrent(
                self.io,
                tcpWorkerTask,
                .{ self, &tcp_server, worker_index },
            );
        for (0..self.config.network.tcp_workers) |worker_index|
            try self.connection_tasks.concurrent(
                self.io,
                httpWorkerTask,
                .{ self, worker_index },
            );
        // HTTP/3 is opportunistic: a failed QUIC start logs a warning and the
        // tracker keeps serving HTTP/1.1 over TLS without advertising h3.
        var http3_tasks: usize = 0;
        var tracker_http3 = false;
        if (self.config.http3Active()) {
            if (self.startHttp3(.tracker)) |state| {
                self.background_tasks.concurrent(self.io, http3Task, .{ self, state }) catch |err| {
                    self.destroyHttp3(state);
                    return err;
                };
                http3_tasks += 1;
                tracker_http3 = true;
            }
        }
        if (self.config.managementHttp3Active()) {
            if (self.startHttp3(.management)) |state| {
                self.background_tasks.concurrent(self.io, http3Task, .{ self, state }) catch |err| {
                    self.destroyHttp3(state);
                    return err;
                };
                http3_tasks += 1;
            }
        }
        for (0..self.config.udp.workers) |worker_index|
            try self.background_tasks.concurrent(self.io, udpTask, .{
                self,
                udp_sockets[worker_index % udp_sockets.len],
                @as(usize, self.config.network.tcp_workers) + worker_index,
            });
        if (self.accounting != null)
            try self.accounting_tasks.concurrent(
                self.io,
                accountingWriterTask,
                .{self},
            );
        if (self.reachability != null)
            for (0..self.config.reachability.workers) |worker_index|
                try self.reachability_tasks.concurrent(
                    self.io,
                    reachabilityWorkerTask,
                    .{ self, worker_index },
                );
        try self.background_tasks.concurrent(self.io, sweepTask, .{self});
        try self.background_tasks.concurrent(self.io, expiryTask, .{self});
        const watch_certificates = self.config.tcpTransport() == .tls or self.config.management.remote_enabled;
        if (watch_certificates)
            try self.background_tasks.concurrent(self.io, certificateTask, .{self});
        if (self.local_network != null)
            try self.background_tasks.concurrent(self.io, localNetworkTask, .{self});
        if (admin_server) |*admin|
            try self.background_tasks.concurrent(self.io, adminTask, .{ self, admin });
        if (management_server) |*remote|
            for (0..self.config.management.workers) |worker_index| {
                try self.management_handshake_tasks.concurrent(
                    self.io,
                    remoteManagementHandshakeTask,
                    .{ self, remote, worker_index },
                );
                try self.management_connection_tasks.concurrent(
                    self.io,
                    remoteManagementWorkerTask,
                    .{ self, worker_index },
                );
            };

        const expected_background: usize =
            handshake_workers +
            self.config.network.tcp_workers +
            self.config.udp.workers + 2 + http3_tasks +
            @intFromBool(watch_certificates) +
            self.config.reachability.workers *
                @intFromBool(self.reachability != null) +
            @intFromBool(self.local_network != null) +
            @intFromBool(admin_server != null) +
            @as(usize, self.config.management.workers) * 2 *
                @intFromBool(management_server != null);
        const startup_deadline = std.Io.Clock.awake.now(self.io).addDuration(
            .fromSeconds(5),
        );
        while (self.background_started.load(.acquire) != expected_background) {
            if (std.Io.Clock.awake.now(self.io).nanoseconds >=
                startup_deadline.nanoseconds)
                return error.BackgroundStartupTimeout;
            try self.io.sleep(.fromMilliseconds(1), .awake);
        }
        self.ready.store(true, .release);
        defer self.ready.store(false, .release);

        log.record(
            "TCP tracker ready on [{s}]:{d} using {s}",
            .{
                self.config.network.bind,
                self.config.trackerTcpPort(),
                if (self.config.tcpTransport() == .tls) "HTTPS" else "HTTP",
            },
        );
        log.record(
            "UDP tracker ready on [{s}]:{d} using BEP 15 ({s} socket{s}, {s} I/O, batch {d})",
            .{
                self.config.network.bind,
                self.config.trackerUdpPort(),
                @tagName(self.udp_plan.socket_mode),
                if (self.udp_plan.socket_mode == .reuseport) " per worker" else "",
                @tagName(self.udp_plan.io_backend),
                self.udp_plan.batch_size,
            },
        );
        log.record(
            "Network mode: {s}; workers: {d} TCP and {d} UDP",
            .{
                if (self.config.network.mode == .dual_stack)
                    "dual-stack IPv4/IPv6"
                else
                    "IPv6-only",
                self.config.network.tcp_workers,
                self.config.udp.workers,
            },
        );
        if (admin_server != null)
            log.record(
                "Local management ready at http://[{s}]:{d}",
                .{
                    self.config.admin.bind,
                    self.config.admin.port,
                },
            );
        if (management_server != null)
            log.record(
                "Remote management ready at https://[{s}]:{d} ({s}, {d} workers)",
                .{
                    self.config.management.bind,
                    self.config.management.port,
                    if (self.config.management.network_mode == .dual_stack)
                        "dual-stack IPv4/IPv6"
                    else
                        "IPv6-only",
                    self.config.management.workers,
                },
            );
        self.warnUnexpectedPrivate();
        log.record("ZOpenTracker started successfully and is ready to accept peers.", .{});
        startup_screen.show(self.io, self.config, self.udp_plan, tracker_http3);
        log.startupDone();

        while (!self.shouldStop()) {
            try self.io.sleep(.fromMilliseconds(10), .awake);
        }

        log.gap(); // Ctrl+C leaves "^C" on the line.
        log.screen("Stopping. Open connections get up to {d} seconds to finish.", .{self.config.network.shutdown_grace_seconds});
        self.ready.store(false, .release);
        // Everything below waits for connections, so slow clients get their
        // deadline first.
        const drain_deadline = std.Io.Clock.awake.now(self.io).addDuration(
            .fromSeconds(self.config.network.shutdown_grace_seconds),
        );
        self.connections_end.store(drain_deadline.toMilliseconds(), .monotonic);
        self.background_tasks.cancel(self.io);
        self.reachability_tasks.cancel(self.io);
        self.management_handshake_tasks.cancel(self.io);
        try self.handshake_tasks.await(self.io);
        try self.reachability_tasks.await(self.io);
        self.connection_queue.close(self.io);
        self.management_connection_queue.close(self.io);
        // The workers finish what is queued, or fail it at the deadline.
        try self.connection_tasks.await(self.io);
        try self.management_connection_tasks.await(self.io);
        self.dropQueued(&self.handshake_queue, destroyConnection);
        self.dropQueued(&self.management_handshake_queue, destroyManagementConnection);
        if (self.accounting) |pipeline| {
            pipeline.requestStop();
            try self.accounting_tasks.await(self.io);
            if (pipeline.state() == .failed)
                return error.AccountingDrainFailed;
        }

        self.logUdpWorkerSpread();
        log.record("tracker stopped cleanly", .{});
        log.screen("ZOpenTracker has stopped.", .{});
    }

    /// Passkeys work whatever `private.enabled` says, and without it nothing
    /// checked that they travel encrypted.
    fn warnUnexpectedPrivate(self: *Server) void {
        if (self.config.private.enabled) return;
        self.policy.lockShared();
        const passkeys = self.policy.credentials.count();
        const torrents = self.policy.accounting_torrents.count();
        self.policy.unlockShared();
        if (passkeys == 0 and torrents == 0) return;
        log.warn(
            "Private tracking is active although private.enabled is false: the database has {d} passkeys and {d} private torrents{s}. Set private.enabled to true if you use them, or remove them.",
            .{
                passkeys,
                torrents,
                if (self.config.tcpTransport() == .plaintext)
                    ", and passkeys travel unencrypted over HTTP"
                else
                    "",
            },
        );
    }

    /// Datagrams handled by each UDP worker, to show how evenly the kernel
    /// spread flows (SO_REUSEPORT hashes the 4-tuple).
    fn logUdpWorkerSpread(self: *Server) void {
        var text: [512]u8 = undefined;
        var writer: std.Io.Writer = .fixed(&text);
        const first = self.config.network.tcp_workers;
        for (0..self.config.udp.workers) |i| {
            const count = self.metrics.udpWorker(first + i).datagrams.load(.monotonic);
            writer.print("{s}{d}", .{ if (i == 0) "" else " ", count }) catch break;
        }
        log.record("UDP datagrams per worker: {s}", .{writer.buffered()});
    }

    fn startHttp3(self: *Server, kind: Http3Kind) ?*Http3Listener {
        const tls_config = switch (kind) {
            .tracker => self.config.tracker_tcp.tls.?,
            .management => self.config.management.tls.?,
        };
        const port = switch (kind) {
            .tracker => self.config.http3Port(),
            .management => self.config.management.port,
        };
        const bind = switch (kind) {
            .tracker => self.config.network.bind,
            .management => self.config.management.bind,
        };
        const ipv6_only = switch (kind) {
            .tracker => self.config.network.mode == .ipv6_only,
            .management => self.config.management.network_mode == .ipv6_only,
        };
        const state = self.allocator.create(Http3Listener) catch return null;
        state.* = .{
            .server = self,
            .kind = kind,
            .engine = undefined,
            .handler = .{
                .context = state,
                .admit = http3Admit,
                .handle = http3Handle,
            },
            .certificate_chain_file = self.allocator.dupeSentinel(u8, tls_config.certificate_chain_file, 0) catch {
                self.allocator.destroy(state);
                return null;
            },
            .private_key_file = undefined,
        };
        state.private_key_file = self.allocator.dupeSentinel(u8, tls_config.private_key_file, 0) catch {
            self.allocator.free(state.certificate_chain_file);
            self.allocator.destroy(state);
            return null;
        };
        var error_buffer: [http3.error_buffer_length]u8 = @splat(0);
        state.engine = http3.Server.create(.{
            .allocator = self.allocator,
            .io = self.io,
            .bind = bind,
            .port = port,
            .ipv6_only = ipv6_only,
            .certificate_chain_file = state.certificate_chain_file,
            .private_key_file = state.private_key_file,
            .max_connections = self.config.http3.max_connections,
            .max_network_connections = if (self.rate_limiter == null)
                self.config.http3.max_connections
            else
                @max(4, self.config.http3.max_connections / 8),
            .idle_timeout_milliseconds = self.config.http3.idle_timeout_seconds * 1000,
            .max_request_bytes = switch (kind) {
                .tracker => 16 * 1024,
                .management => management_protocol.max_request_bytes,
            },
        }, &state.handler, &error_buffer) catch |err| {
            log.warn(
                "HTTP/3 is off for {s}: UDP port {d} on [{s}] could not be opened ({s}: {s}). Clients use HTTPS over TCP instead. If another program uses the port, change {s} and restart.",
                .{ kind.name(), port, bind, @errorName(err), std.mem.sliceTo(&error_buffer, 0), if (kind == .tracker) "http3.port" else "management.port" },
            );
            self.allocator.free(state.certificate_chain_file);
            self.allocator.free(state.private_key_file);
            self.allocator.destroy(state);
            return null;
        };
        switch (kind) {
            .tracker => self.tracker_alt_svc.publish(port, self.config.http3.alt_svc_max_age_seconds),
            .management => self.management_alt_svc.publish(port, self.config.http3.alt_svc_max_age_seconds),
        }
        log.record(
            "HTTP/3 {s} ready on UDP [{s}]:{d} (QUIC, TLS 1.3, groups {s}, nghttp3 {s})",
            .{ @tagName(kind), bind, port, tls.keyExchangeGroups(), http3.nghttp3Version() },
        );
        return state;
    }

    fn destroyHttp3(self: *Server, state: *Http3Listener) void {
        switch (state.kind) {
            .tracker => self.tracker_alt_svc.clear(),
            .management => self.management_alt_svc.clear(),
        }
        state.engine.deinit();
        self.allocator.free(state.certificate_chain_file);
        self.allocator.free(state.private_key_file);
        self.allocator.destroy(state);
    }

    fn http3Task(self: *Server, state: *Http3Listener) std.Io.Cancelable!void {
        _ = self.background_started.fetchAdd(1, .release);
        defer self.destroyHttp3(state);
        const slot = switch (state.kind) {
            .tracker => &self.tracker_certificate,
            .management => &self.management_certificate,
        };
        var generation = slot.generation.load(.acquire);
        var retry_at: u64 = 0;
        while (!self.stopping.load(.acquire)) {
            state.engine.poll(50) catch |err| {
                // Runtime fallback: stop advertising h3; HTTPS keeps serving.
                log.err("HTTP/3 for {s} stopped working: {s}. Clients use HTTPS over TCP instead. Restart ZOpenTracker to turn HTTP/3 on again.", .{ state.kind.name(), @errorName(err) });
                return;
            };
            const current = slot.generation.load(.acquire);
            if (current == generation or nowSeconds(self.io) < retry_at) continue;
            var error_buffer: [http3.error_buffer_length]u8 = @splat(0);
            state.engine.reload(
                state.certificate_chain_file,
                state.private_key_file,
                &error_buffer,
            ) catch |err| {
                // The files are read a second time here and may have changed since.
                log.err("HTTP/3 for {s} still uses the previous TLS certificate, because the new one was not accepted ({s}: {s}). HTTPS over TCP uses the new one. ZOpenTracker tries again in {d} seconds.", .{ state.kind.name(), @errorName(err), std.mem.sliceTo(&error_buffer, 0), certificate_check_seconds });
                retry_at = nowSeconds(self.io) + certificate_check_seconds;
                continue;
            };
            generation = current;
            log.record("HTTP/3 {s} certificate reloaded (generation {d})", .{ @tagName(state.kind), current });
        }
        const stats = state.engine.stats();
        log.record(
            "HTTP/3 {s} stopped: {d} connections accepted, {d} refused, {d} requests, {d} request errors",
            .{ @tagName(state.kind), stats.connections_accepted, stats.connections_refused, stats.requests, stats.request_errors },
        );
    }

    fn http3Admit(context: *anyopaque, peer: std.Io.net.IpAddress) bool {
        const state: *Http3Listener = @ptrCast(@alignCast(context));
        const self = state.server;
        if (self.stopping.load(.acquire)) return false;
        if (state.kind == .tracker and !self.admits(peer)) return false;
        const limiter = switch (state.kind) {
            .tracker => self.handshake_rate_limiter,
            .management => self.management_rate_limiter,
        };
        if (limiter) |active| {
            if (!active.allow(address_boundary.fromSocket(peer), nowSeconds(self.io))) {
                _ = self.metrics.rate_limited.fetchAdd(1, .monotonic);
                return false;
            }
        }
        return true;
    }

    /// Serve one HTTP/3 request through the exact HTTP/1.1 handlers used on
    /// TCP; the source address is the QUIC connection's validated UDP peer.
    fn http3Handle(context: *anyopaque, peer: std.Io.net.IpAddress, request: []const u8) ?[]u8 {
        const state: *Http3Listener = @ptrCast(@alignCast(context));
        const self = state.server;
        var exchange: transport.Exchange = .{
            .allocator = self.allocator,
            .request = request,
            .source = peer,
            .response_limit = switch (state.kind) {
                .tracker => if (self.config.tracker.full_scrape.enabled)
                    @min(self.config.tracker.full_scrape.max_response_bytes + 4096, 64 * 1024 * 1024)
                else
                    256 * 1024,
                .management => 32 * 1024 * 1024,
            },
            // HTTP/3 keeps a whole response in memory until its client has
            // taken it, so only one large one at a time.
            .large_response_allowed = state.engine.bufferedBytes() < 1024 * 1024,
        };
        defer exchange.deinit();
        var stream = transport.Stream.initExchange(self.io, &exchange);
        switch (state.kind) {
            .tracker => {
                // The announce worker slot reserved for HTTP/3 by
                // Config.announceWorkerCount (accounting/reachability queues).
                const worker_index = @as(usize, self.config.network.tcp_workers) + self.config.udp.workers;
                self.handleConnection(&stream, worker_index) catch |err| {
                    _ = self.metrics.http_failures.fetchAdd(1, .monotonic);
                    log.debug("HTTP/3 request ended: {s}", .{@errorName(err)});
                };
            },
            .management => self.handleManagement(&stream, .remote) catch |err| {
                log.debug("HTTP/3 management request ended: {s}", .{@errorName(err)});
            },
        }
        if (exchange.response.items.len == 0) return null;
        return exchange.response.toOwnedSlice(self.allocator) catch null;
    }

    fn tcpWorkerTask(
        self: *Server,
        tcp_server: *listener.TcpServer,
        worker_index: usize,
    ) std.Io.Cancelable!void {
        _ = self.background_started.fetchAdd(1, .release);
        const uses_tls = self.config.tracker_tcp.tls != null;
        while (!self.stopping.load(.acquire)) {
            if (self.handshake_queue.tryTake(self.io, worker_index)) |stream| {
                if (self.establishTls(stream)) self.enqueue(stream);
                continue;
            }
            // Leave the rest to the system's backlog.
            if (self.active_connections.load(.monotonic) >= self.connectionLimit()) {
                try self.io.sleep(.fromMilliseconds(5), .awake);
                continue;
            }
            const stream = try self.acceptConnection(tcp_server) orelse continue;
            if (!uses_tls)
                self.enqueue(stream)
            else if (!self.handshake_queue.put(self.io, stream))
                self.destroyConnection(stream);
        }
    }

    fn enqueue(self: *Server, stream: *transport.Stream) void {
        if (!self.connection_queue.put(self.io, stream)) self.destroyConnection(stream);
    }

    /// Open connections one network may have at a time.
    fn networkConnectionLimit(self: *const Server) usize {
        if (self.rate_limiter == null) return std.math.maxInt(usize);
        return @max(64, self.config.rate_limits.burst);
    }

    /// Several networks at their limit leave room for others, within the
    /// number of files a process may commonly open.
    fn connectionLimit(self: *const Server) usize {
        return @min(self.config.network.max_connections, 768);
    }

    fn workerShare(workers: usize) usize {
        return @max(1, workers / 4);
    }

    fn dropQueued(
        self: *Server,
        queue: *ConnectionQueue,
        comptime destroy: fn (*Server, *transport.Stream) void,
    ) void {
        queue.close(self.io);
        while (queue.tryTake(self.io, 0)) |stream| destroy(self, stream);
    }

    fn acceptConnection(self: *Server, tcp_server: *listener.TcpServer) std.Io.Cancelable!?*transport.Stream {
        self.tcp_accept_mutex.lockUncancelable(self.io);
        if (self.stopping.load(.acquire)) {
            self.tcp_accept_mutex.unlock(self.io);
            return null;
        }
        const accepted = tcp_server.acceptTimeout(self.io, 100) catch |err| {
            self.tcp_accept_mutex.unlock(self.io);
            if (self.stopping.load(.acquire)) return null;
            if (err == error.Canceled) return error.Canceled;
            log.err("A new TCP connection could not be accepted: {s}. If this repeats, raise the limit on open files for ZOpenTracker.", .{@errorName(err)});
            return null;
        };
        self.tcp_accept_mutex.unlock(self.io);
        const plain = accepted orelse return null;
        if (!self.admits(plain.source_address)) {
            plain.close(self.io);
            return null;
        }
        const source = address_boundary.fromSocket(plain.source_address);
        if (self.handshake_rate_limiter) |limiter| {
            if (!limiter.allow(source, nowSeconds(self.io))) {
                plain.close(self.io);
                _ = self.metrics.rate_limited.fetchAdd(1, .monotonic);
                _ = self.metrics.tls_handshake_rejected.fetchAdd(
                    1,
                    .monotonic,
                );
                return null;
            }
        }
        plain.setReceiveTimeout(self.config.network.header_timeout_seconds) catch {
            plain.close(self.io);
            _ = self.metrics.http_failures.fetchAdd(1, .monotonic);
            return null;
        };
        plain.setSendTimeout(self.config.network.write_timeout_seconds) catch {
            plain.close(self.io);
            _ = self.metrics.http_failures.fetchAdd(1, .monotonic);
            return null;
        };
        const network = connections.networkOf(source);
        if (!self.open_connections.enter(network, self.networkConnectionLimit())) {
            plain.close(self.io);
            _ = self.metrics.connection_rejected.fetchAdd(1, .monotonic);
            return null;
        }
        if (!self.reserveConnection()) {
            self.open_connections.leave(network);
            plain.close(self.io);
            _ = self.metrics.connection_rejected.fetchAdd(1, .monotonic);
            return null;
        }
        const stream = self.allocator.create(transport.Stream) catch {
            self.open_connections.leave(network);
            plain.close(self.io);
            _ = self.active_connections.fetchSub(1, .monotonic);
            _ = self.metrics.connection_rejected.fetchAdd(1, .monotonic);
            self.turnedAway(.tracker, "no memory", "");
            return null;
        };
        stream.* = transport.Stream.initPlain(
            self.io,
            plain,
            self.config.network.write_timeout_seconds,
        );
        stream.network = network;
        stream.stop_at = &self.connections_end;
        return stream;
    }

    /// Reports a client that got no connection, which is nearly always for
    /// lack of memory. There can be thousands a second.
    fn turnedAway(self: *Server, service: enum { tracker, management }, reason: []const u8, detail: []const u8) void {
        const refusals = if (service == .tracker) &self.refusals else &self.management_refusals;
        const count = refusals.note(nowSeconds(self.io)) orelse return;
        log.err("New connections to {s} could not be set up ({s}{s}{s}). Clients turned away since the last report: {d}.", .{
            if (service == .tracker) "the tracker" else "remote management",
            reason,
            if (detail.len == 0) "" else ": ",
            detail,
            count,
        });
    }

    /// UDP sockets on a wildcard address. Replies name their source address
    /// while the host has more than one to choose from. Checked every second:
    /// addresses come and go.
    const ReplySource = struct {
        sockets: []const listener.UdpSocket,
        on: bool,

        fn update(source: *ReplySource, self: *Server) void {
            const needed = interfaces.severalAddresses(self.io, self.config.network.mode == .dual_stack);
            if (needed == source.on) return;
            for (source.sockets) |socket| socket.reportDestination(needed) catch return;
            source.on = needed;
            log.debug("UDP replies name their source address: {}", .{needed});
        }
    };

    fn localNetworkTask(self: *Server) std.Io.Cancelable!void {
        _ = self.background_started.fetchAdd(1, .release);
        // Its first lines belong below the start-up screen.
        while (!log.isRunning()) {
            if (self.stopping.load(.acquire)) return;
            try self.io.sleep(.fromMilliseconds(10), .awake);
        }
        return self.local_network.?.run(&self.stopping);
    }

    /// False for a source that `local_network.restrict` keeps out.
    fn admits(self: *Server, source: std.Io.net.IpAddress) bool {
        const manager = self.local_network orelse return true;
        if (manager.admits(address_boundary.fromSocket(source))) return true;
        _ = self.metrics.local_network_refused.fetchAdd(1, .monotonic);
        return false;
    }

    fn shouldStop(self: *Server) bool {
        if (self.stopping.load(.acquire)) return true;
        if (shutdown.isRequested()) {
            self.stopping.store(true, .release);
            return true;
        }
        return false;
    }

    fn isReady(self: *const Server) bool {
        return self.ready.load(.acquire) and
            self.control_ready.load(.acquire) and
            (self.accounting == null or self.accounting.?.isHealthy());
    }

    /// The process answers, so what is left are the services behind it.
    fn isHealthy(self: *const Server) bool {
        if (!self.control_ready.load(.acquire)) return false;
        const pipeline = self.accounting orelse return true;
        return switch (pipeline.state()) {
            .degraded, .failed => false,
            else => true,
        };
    }

    fn accountingWriterTask(self: *Server) std.Io.Cancelable!void {
        const pipeline = self.accounting orelse return;
        try pipeline.run();
    }

    fn reachabilityWorkerTask(
        self: *Server,
        worker_index: usize,
    ) std.Io.Cancelable!void {
        _ = self.background_started.fetchAdd(1, .release);
        const manager = self.reachability orelse return;
        while (!self.stopping.load(.acquire)) {
            const target = manager.popForWorker(worker_index) orelse {
                try self.io.sleep(.fromMilliseconds(10), .awake);
                continue;
            };
            _ = manager.attempted_total.fetchAdd(1, .monotonic);
            const destination = address_boundary.toSocket(
                target.source,
                target.port,
            );
            const connected = destination.connect(self.io, .{
                .mode = .stream,
                .timeout = .{ .duration = .{
                    .raw = .fromMilliseconds(
                        self.config.reachability.connect_timeout_milliseconds,
                    ),
                    .clock = .awake,
                } },
            }) catch {
                if (self.stopping.load(.acquire)) return;
                _ = manager.failed_total.fetchAdd(1, .monotonic);
                if (self.management) |service|
                    service.recordReachabilityFailure(
                        target,
                        realNowSeconds(self.io),
                    ) catch {
                        _ = manager.evidence_failure_total.fetchAdd(
                            1,
                            .monotonic,
                        );
                    };
                continue;
            };
            connected.close(self.io);
            _ = manager.succeeded_total.fetchAdd(1, .monotonic);
        }
    }

    /// Destroys the connection when the handshake fails.
    fn establishTls(self: *Server, stream: *transport.Stream) bool {
        const tls_config = self.config.tracker_tcp.tls.?;
        var retained = false;
        defer if (!retained) self.destroyConnection(stream);
        {
            {
                var active = self.active_tls_handshakes.load(.monotonic);
                while (active < tls_config.max_concurrent_handshakes) {
                    if (self.active_tls_handshakes.cmpxchgWeak(
                        active,
                        active + 1,
                        .monotonic,
                        .monotonic,
                    )) |observed| {
                        active = observed;
                    } else break;
                } else {
                    _ = self.metrics.connection_rejected.fetchAdd(
                        1,
                        .monotonic,
                    );
                    _ = self.metrics.tls_handshake_rejected.fetchAdd(
                        1,
                        .monotonic,
                    );
                    return false;
                }
                defer _ = self.active_tls_handshakes.fetchSub(1, .monotonic);
                stream.limitReading(tls_config.handshake_timeout_seconds, &self.handshake_queue);
                {
                    const tls_server = self.tracker_certificate.acquire(self.io) orelse return false;
                    defer tls_server.release();
                    stream.prepareTls(tls_server) catch |err| {
                        _ = self.metrics.tls_handshake_failures.fetchAdd(
                            1,
                            .monotonic,
                        );
                        self.turnedAway(.tracker, @errorName(err), stream.tlsError());
                        _ = self.metrics.http_failures.fetchAdd(1, .monotonic);
                        return false;
                    };
                }
                stream.handshakeTls() catch |err| {
                    _ = self.metrics.tls_handshake_failures.fetchAdd(
                        1,
                        .monotonic,
                    );
                    if (err == error.OutOfMemory) self.turnedAway(.tracker, "no memory", "") else log.debug(
                        "TLS handshake ended: {s}: {s}",
                        .{ @errorName(err), stream.tlsError() },
                    );
                    _ = self.metrics.http_failures.fetchAdd(1, .monotonic);
                    return false;
                };
                _ = self.metrics.tls_handshakes.fetchAdd(1, .monotonic);
            }
        }
        retained = true;
        return true;
    }

    fn httpWorkerTask(
        self: *Server,
        worker_index: usize,
    ) std.Io.Cancelable!void {
        _ = self.background_started.fetchAdd(1, .release);
        while (true) {
            const stream = try self.connection_queue.take(self.io, worker_index) orelse return;
            self.processConnection(stream, worker_index);
        }
    }

    fn processConnection(
        self: *Server,
        stream: *transport.Stream,
        worker_index: usize,
    ) void {
        defer self.destroyConnection(stream);
        self.handleConnection(stream, worker_index) catch |err| {
            _ = self.metrics.http_failures.fetchAdd(1, .monotonic);
            if (stream.tlsError().len != 0) {
                log.debug(
                    "HTTP connection ended: {s}: {s}",
                    .{ @errorName(err), stream.tlsError() },
                );
            } else {
                log.debug("HTTP connection ended: {s}", .{@errorName(err)});
            }
        };
    }

    fn destroyConnection(self: *Server, stream: *transport.Stream) void {
        stream.close(self.io);
        self.open_connections.leave(stream.network);
        self.allocator.destroy(stream);
        _ = self.active_connections.fetchSub(1, .monotonic);
    }

    fn reserveConnection(self: *Server) bool {
        var current = self.active_connections.load(.monotonic);
        while (current < self.config.network.max_connections) {
            if (self.active_connections.cmpxchgWeak(
                current,
                current + 1,
                .monotonic,
                .monotonic,
            )) |observed| {
                current = observed;
            } else {
                return true;
            }
        }
        return false;
    }

    fn handleConnection(
        self: *Server,
        stream: *transport.Stream,
        worker_index: usize,
    ) !void {
        _ = self.metrics.http_requests.fetchAdd(1, .monotonic);
        stream.limitReading(self.config.network.header_timeout_seconds, &self.connection_queue);

        var request_buffer: [8192]u8 = undefined;
        var request_len: usize = 0;
        while (std.mem.find(u8, request_buffer[0..request_len], "\r\n\r\n") == null) {
            if (request_len == request_buffer.len) return error.HeaderTooLarge;
            const read = try stream.read(request_buffer[request_len..]);
            if (read == 0) return error.EndOfStream;
            request_len += read;
        }
        const end = std.mem.find(u8, request_buffer[0..request_len], "\r\n\r\n").? + 4;
        if (request_len != end) return self.refuseMalformed(stream);
        const source = address_boundary.fromSocket(stream.sourceAddress());
        if (self.rate_limiter) |limiter| {
            if (!limiter.allow(source, nowSeconds(self.io))) {
                _ = self.metrics.rate_limited.fetchAdd(1, .monotonic);
                return self.sendTrackerHttp(stream, "429 Too Many Requests", "text/plain", "rate limited\n");
            }
        }
        const request = http.parseHead(request_buffer[0..end]) catch return self.refuseMalformed(stream);

        switch (request) {
            .announce => |announce_request| {
                _ = self.metrics.http_announces.fetchAdd(1, .monotonic);
                try self.handleHttpAnnounce(
                    stream,
                    source,
                    announce_request,
                    worker_index,
                );
            },
            .scrape => |scrape_request| {
                _ = self.metrics.http_scrapes.fetchAdd(1, .monotonic);
                try self.handleHttpScrape(stream, source, scrape_request);
            },
            .health, .metrics => try self.sendTrackerHttp(stream, "404 Not Found", "text/plain", "not found\n"),
        }
    }

    fn refuseMalformed(self: *Server, stream: *transport.Stream) !void {
        try self.sendTrackerHttp(stream, "400 Bad Request", "text/plain", "bad request\n");
        _ = self.metrics.http_refused.getPtr(.malformed).fetchAdd(1, .monotonic);
        // A failed send is counted by the caller.
        _ = self.metrics.http_failures.fetchAdd(1, .monotonic);
    }

    fn handleHttpAnnounce(
        self: *Server,
        stream: *transport.Stream,
        source: types.IpAddress,
        parsed: http.Announce,
        worker_index: usize,
    ) !void {
        var result: types.AnnounceResult = .{};
        var leech_restricted = false;
        var probe_target: ?reachability.Target = null;
        {
            self.policy.lockShared();
            defer self.policy.unlockShared();
            const identity: ?policy_mod.Policy.TrackerIdentity =
                switch (parsed.route_class) {
                    .public => null,
                    .private => |token| if (!self.control_ready.load(.acquire))
                        return self.sendTrackerFailure(
                            stream,
                            "request unavailable",
                        )
                    else
                        self.policy.identifyHttpLocked(token) orelse
                            return self.refuseTracker(stream, .unknown_user, false),
                };
            const is_user = identity != null;
            const decision = self.policy.decideLocked(identity, .{
                .source = source,
                .torrent = parsed.info_hash,
                .peer_id = parsed.peer_id,
                .user_agent = parsed.user_agent,
                .stopped = parsed.event == .stopped,
            });
            if (!decision.allowed)
                return self.refuseTracker(stream, .banned, is_user);
            leech_restricted = decision.leech_restricted and
                parsed.left != 0 and parsed.event != .stopped;
            const class: types.RequestClass = if (identity) |value|
                .{ .private = value.principal }
            else
                .public;
            const announce_request: types.AnnounceRequest = .{
                .info_hash = parsed.info_hash,
                .peer_id = parsed.peer_id,
                .source = source,
                .port = parsed.port,
                .event = parsed.event,
                .left = parsed.left,
                .downloaded = parsed.downloaded,
                .uploaded = parsed.uploaded,
                .key = parsed.key,
                .key_present = parsed.key_present,
                .numwant = if (leech_restricted) 0 else parsed.numwant,
                .request_class = class,
                .principal_limits = if (identity) |value|
                    self.policy.applyHeuristicThrottleLocked(
                        value.limits,
                        decision.throttle,
                    )
                else
                    .{},
                .quarantine_new_endpoints = decision.quarantine,
                .response_mode = .mixed,
                .visible = !leech_restricted,
                .now_seconds = nowSeconds(self.io),
            };
            if (identity != null and self.accounting != null) {
                const private_identity = identity.?;
                const pipeline = self.accounting.?;
                const context = self.policy.accountingContextLocked(
                    private_identity,
                    parsed.info_hash,
                ) orelse return self.refuseTracker(stream, .unregistered, is_user);
                var reservation_optional = (if (parsed.event == .stopped)
                    pipeline.reserveCleanup(private_identity.principal.id)
                else
                    pipeline.reserve(private_identity.principal.id)) catch
                    return self.refuseTracker(stream, .accounting_unavailable, is_user);
                if (reservation_optional == null and
                    parsed.event != .stopped)
                    return self.refuseTracker(stream, .accounting_unavailable, is_user);
                var transition: ?store_mod.AnnounceTransition = null;
                self.store.announceWithTransition(
                    announce_request,
                    &result,
                    &transition,
                ) catch |err| {
                    if (reservation_optional) |*reservation| {
                        if (!self.publishRejectedAccountingEvidence(
                            reservation,
                            announce_request,
                            context.credential_id,
                            context.torrent_id,
                            context.policy_generation,
                            err,
                        ))
                            reservation.cancel();
                    }
                    return self.refuseTracker(stream, self.recordStoreRejection(err), is_user);
                };
                if (reservation_optional == null and transition != null)
                    _ = pipeline.unpersisted_stops_total.fetchAdd(
                        1,
                        .release,
                    );
                if (reservation_optional) |*reservation| {
                    if (transition) |accepted| {
                        const observation =
                            accounting_observation.Observation.fromTransition(
                                .{
                                    .observation_id = reservation.observation_id,
                                    .transition = accepted,
                                    .request = announce_request,
                                    .credential_id = context.credential_id,
                                    .torrent_id = context.torrent_id,
                                    .observed_wall_seconds = realNowSeconds(self.io),
                                    .policy_generation = context.policy_generation,
                                    .upload_multiplier_bp = context.upload_multiplier_bp,
                                    .download_multiplier_bp = context.download_multiplier_bp,
                                    .client_classification = if (decision.warn)
                                        .warned
                                    else
                                        .none,
                                    .hold_credit = decision.hold_credit,
                                    .fingerprint_secret = pipeline.fingerprint_secret,
                                },
                            ) catch unreachable;
                        reservation.publish(observation);
                    } else {
                        reservation.cancel();
                    }
                }
                if (self.reachability != null and
                    parsed.event != .stopped)
                    probe_target = reachability.Target.fromObservedSource(
                        source,
                        parsed.port,
                        private_identity.principal.id,
                        context.torrent_id,
                        realNowSeconds(self.io),
                    ) catch null;
            } else {
                self.store.announce(
                    announce_request,
                    &result,
                ) catch |err| {
                    return self.refuseTracker(stream, self.recordStoreRejection(err), is_user);
                };
            }
        }
        if (probe_target) |target|
            _ = self.reachability.?.enqueue(
                worker_index,
                target,
                nowSeconds(self.io),
            );
        if (leech_restricted)
            return self.sendTrackerFailure(stream, "leeching disabled");
        var body_buffer: [8192]u8 = undefined;
        const body = try bencode.announce(&body_buffer, &result);
        try self.sendTrackerHttp(stream, "200 OK", "text/plain", body);
    }

    fn handleHttpScrape(
        self: *Server,
        stream: *transport.Stream,
        source: types.IpAddress,
        parsed: http.Scrape,
    ) !void {
        var stats: [http.max_scrape_hashes]?types.ScrapeStats = @splat(null);
        scrape: {
            self.policy.lockShared();
            defer self.policy.unlockShared();
            const identity: ?policy_mod.Policy.TrackerIdentity =
                switch (parsed.route_class) {
                    .public => null,
                    .private => |token| if (!self.control_ready.load(.acquire))
                        return self.sendTrackerFailure(
                            stream,
                            "request unavailable",
                        )
                    else
                        self.policy.identifyHttpLocked(token) orelse
                            return self.refuseTracker(stream, .unknown_user, false),
                };
            const overall_decision = self.policy.decideLocked(identity, .{
                .source = source,
                .user_agent = parsed.user_agent,
            });
            if (!overall_decision.allowed)
                return self.refuseTracker(stream, .banned, identity != null);
            if (overall_decision.leech_restricted)
                return self.refuseTracker(stream, .not_permitted, identity != null);
            const class: types.RequestClass = if (identity) |value|
                .{ .private = value.principal }
            else
                .public;
            if (parsed.full) {
                if (class != .public or
                    !self.config.tracker.full_scrape.enabled or
                    self.policy.hasTorrentBansLocked())
                    return self.refuseTracker(stream, .not_permitted, identity != null);
                break :scrape;
            }
            for (parsed.hashes[0..parsed.hashes_len], 0..) |hash, i| {
                const decision = self.policy.decideLocked(identity, .{
                    .source = source,
                    .torrent = hash,
                    .user_agent = parsed.user_agent,
                });
                stats[i] = if (decision.allowed and
                    !decision.leech_restricted)
                    self.store.scrape(hash, class)
                else
                    null;
            }
        }
        // Without the policy lock: a slow reader must not hold up a change of
        // policy, and with it every announce.
        if (parsed.full) return self.handleFullScrape(stream);
        var body_buffer: [32 * 1024]u8 = undefined;
        const body = try bencode.scrape(
            &body_buffer,
            parsed.hashes[0..parsed.hashes_len],
            stats[0..parsed.hashes_len],
        );
        try self.sendTrackerHttp(stream, "200 OK", "text/plain", body);
    }

    fn handleFullScrape(self: *Server, stream: *transport.Stream) !void {
        if (stream.exchange) |exchange| if (!exchange.large_response_allowed) {
            _ = self.metrics.full_scrape_rejected.fetchAdd(1, .monotonic);
            return self.sendTrackerFailure(stream, "request unavailable");
        };
        var future = self.io.concurrent(fullScrapeWorker, .{ self, stream }) catch
            return self.sendTrackerFailure(stream, "request unavailable");
        return try future.await(self.io);
    }

    fn fullScrapeWorker(self: *Server, stream: *transport.Stream) !void {
        var active = self.active_full_scrapes.load(.monotonic);
        while (active < self.config.tracker.full_scrape.max_concurrent) {
            if (self.active_full_scrapes.cmpxchgWeak(
                active,
                active + 1,
                .monotonic,
                .monotonic,
            )) |observed| {
                active = observed;
            } else break;
        } else {
            _ = self.metrics.full_scrape_rejected.fetchAdd(1, .monotonic);
            return self.sendTrackerFailure(stream, "request unavailable");
        }
        defer _ = self.active_full_scrapes.fetchSub(1, .monotonic);
        _ = self.metrics.full_scrapes.fetchAdd(1, .monotonic);
        const write_deadline = std.Io.Clock.awake.now(self.io).addDuration(
            .fromSeconds(self.config.network.write_timeout_seconds),
        );

        try self.writeBeforeDeadline(
            stream,
            write_deadline,
            "HTTP/1.1 200 OK\r\n" ++
                "Content-Type: text/plain\r\n" ++
                "Connection: close\r\n" ++
                "Cache-Control: no-store\r\n",
        );
        try self.writeBeforeDeadline(stream, write_deadline, self.tracker_alt_svc.line(stream));
        try self.writeBeforeDeadline(stream, write_deadline, "\r\n");
        const prefix = "d5:filesd";
        const suffix = "ee";
        try self.writeBeforeDeadline(stream, write_deadline, prefix);
        var bytes_sent: usize = prefix.len;
        var entries_sent: usize = 0;
        var entries: [128]store_mod.PublicScrapeEntry = undefined;
        var encoded: [128]u8 = undefined;
        var write_buffer: [32 * 1024]u8 = undefined;
        var write_len: usize = 0;

        outer: for (0..self.store.shardCount()) |shard_index| {
            var skip: usize = 0;
            while (true) {
                const batch = self.store.publicScrapeBatch(
                    shard_index,
                    skip,
                    &entries,
                    512,
                );
                for (entries[0..batch.written]) |entry| {
                    if (entries_sent == self.config.tracker.full_scrape.max_entries)
                        break :outer;
                    const item = try bencode.scrapeEntry(
                        &encoded,
                        entry.info_hash,
                        entry.stats,
                    );
                    if (item.len + suffix.len >
                        self.config.tracker.full_scrape.max_response_bytes -|
                            bytes_sent)
                        break :outer;
                    if (item.len > write_buffer.len - write_len) {
                        try self.writeBeforeDeadline(
                            stream,
                            write_deadline,
                            write_buffer[0..write_len],
                        );
                        write_len = 0;
                    }
                    @memcpy(write_buffer[write_len..][0..item.len], item);
                    write_len += item.len;
                    bytes_sent += item.len;
                    entries_sent += 1;
                }
                skip += batch.visited;
                if (batch.done or batch.visited == 0) break;
            }
        }
        if (write_len != 0)
            try self.writeBeforeDeadline(
                stream,
                write_deadline,
                write_buffer[0..write_len],
            );
        try self.writeBeforeDeadline(stream, write_deadline, suffix);
    }

    fn sendTrackerFailure(self: *Server, stream: *transport.Stream, reason: []const u8) !void {
        var body_buffer: [256]u8 = undefined;
        const body = try bencode.failure(&body_buffer, reason);
        try self.sendTrackerHttp(stream, "200 OK", "text/plain", body);
    }

    /// Counts and answers a refusal. Null has a counter of its own already.
    /// `is_user`: the request carried a valid passkey.
    fn refuseTracker(
        self: *Server,
        stream: *transport.Stream,
        refusal: ?Refusal,
        is_user: bool,
    ) !void {
        const reason = refusal orelse return self.sendTrackerFailure(stream, "request unavailable");
        _ = self.metrics.http_refused.getPtr(reason).fetchAdd(1, .monotonic);
        return self.sendTrackerFailure(stream, reason.reason(is_user));
    }

    fn sendTrackerHttp(
        self: *Server,
        stream: *transport.Stream,
        status: []const u8,
        content_type: []const u8,
        body: []const u8,
    ) !void {
        const write_deadline = std.Io.Clock.awake.now(self.io).addDuration(
            .fromSeconds(self.config.network.write_timeout_seconds),
        );
        var header_buffer: [512]u8 = undefined;
        const header = try std.fmt.bufPrint(
            &header_buffer,
            "HTTP/1.1 {s}\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nConnection: close\r\nCache-Control: no-store\r\n{s}\r\n",
            .{ status, content_type, body.len, self.tracker_alt_svc.line(stream) },
        );
        try self.writeBeforeDeadline(stream, write_deadline, header);
        try self.writeBeforeDeadline(stream, write_deadline, body);
    }

    fn writeBeforeDeadline(
        self: *Server,
        stream: *transport.Stream,
        deadline: std.Io.Timestamp,
        bytes: []const u8,
    ) !void {
        if (std.Io.Clock.awake.now(self.io).nanoseconds >= deadline.nanoseconds)
            return error.SendTimeout;
        try stream.writeAll(self.io, bytes, deadline);
    }

    /// Resolves socket mode, I/O backend and batch size for this host.
    fn planUdpPath(self: *Server) !config_mod.UdpPlan {
        const is_linux = @import("builtin").os.tag == .linux;
        const memory_constrained = if (is_linux) blk: {
            var info: std.os.linux.Sysinfo = undefined;
            if (std.os.linux.sysinfo(&info) != 0) break :blk false;
            break :blk @as(u64, info.totalram) * info.mem_unit < 128 * 1024 * 1024;
        } else false;
        const wants_uring = self.config.udp.io_backend == .uring or
            (udp_prefer_uring and self.config.udp.io_backend == .auto);
        const uring_unavailable: ?[]const u8 = if (!is_linux)
            "io_uring is Linux-only"
        else if (wants_uring) udp_io.probeUring() else "not requested";
        if (self.config.udp.io_backend == .uring) if (uring_unavailable) |reason| {
            log.err("udp.io_backend is \"uring\", but {s}. Set it to \"auto\".", .{reason});
            return error.UdpIoUringUnavailable;
        };
        const usable_cpus = runtime_cpus.usable(self.io);
        const all_workers = @as(usize, self.config.network.tcp_workers) + self.config.udp.workers;
        if (all_workers > usable_cpus) {
            const format = "{d} TCP and {d} UDP workers share {d} CPUs, which can be slower. Set network.tcp_workers and udp.workers to 0 to let ZOpenTracker choose.";
            const args = .{ self.config.network.tcp_workers, self.config.udp.workers, usable_cpus };
            // The automatic counts overlap by design on small hosts.
            if (self.explicit_workers) log.warn(format, args) else log.record("{d} TCP and {d} UDP workers share {d} CPUs", args);
        }
        const plan = config_mod.planUdp(self.config.udp, .{
            .linux = is_linux,
            .usable_cpus = usable_cpus,
            .constrained = features.embedded or memory_constrained,
            .uring_unavailable = uring_unavailable,
            .prefer_uring = udp_prefer_uring,
            .prefer_reuseport = udp_prefer_reuseport,
        });
        if (self.config.udp.io_backend == .auto and plan.io_backend != .uring and
            udp_prefer_uring and is_linux and uring_unavailable != null)
            log.record("UDP io_uring unavailable ({s}); using recvmmsg/sendmmsg", .{uring_unavailable.?});
        return plan;
    }

    /// Waits briefly for a port that a killed tracker's io_uring still
    /// holds, whatever backend this process uses.
    fn bindFirstUdpSocket(
        self: *Server,
        address: std.Io.net.IpAddress,
        ipv6_only: bool,
        reuse_port: bool,
    ) !listener.UdpSocket {
        const budget: u64 = if (comptime @import("builtin").os.tag == .linux)
            listener.udp_bind_retry_milliseconds
        else
            0;
        const bound = listener.bindUdpRetry(self.io, address, ipv6_only, reuse_port, budget) catch |err| {
            return err;
        };
        if (bound.waited_milliseconds >= 5)
            log.record(
                "UDP port {d} was still in use by a program that was closing; opened after {d} ms",
                .{ address.getPort(), bound.waited_milliseconds },
            );
        return bound.socket;
    }

    /// One shared socket, or one SO_REUSEPORT socket per worker. An `auto`
    /// reuseport group that cannot be formed (sandbox) falls back to shared.
    fn bindUdpSockets(
        self: *Server,
        address: std.Io.net.IpAddress,
        ipv6_only: bool,
    ) ![]listener.UdpSocket {
        const plan = &self.udp_plan;
        const workers: usize = @max(self.config.udp.workers, 1);
        var sockets: std.ArrayList(listener.UdpSocket) = .empty;
        errdefer {
            for (sockets.items) |socket| socket.close(self.io);
            sockets.deinit(self.allocator);
        }
        if (plan.socket_mode == .reuseport and listener.udp_reuse_port_supported) {
            try sockets.ensureTotalCapacity(self.allocator, workers);
            for (0..workers) |index| {
                const bound = if (index == 0)
                    self.bindFirstUdpSocket(address, ipv6_only, true)
                else
                    listener.bindUdpReusePort(self.io, address, ipv6_only);
                const socket = bound catch |err| {
                    if (self.config.udp.socket_mode == .reuseport or sockets.items.len == 0) return err;
                    log.warn("The system refused a UDP socket for each worker ({s}). The workers share one instead; the tracker works normally.", .{@errorName(err)});
                    for (sockets.items) |open_socket| open_socket.close(self.io);
                    sockets.clearRetainingCapacity();
                    plan.socket_mode = .shared;
                    break;
                };
                sockets.appendAssumeCapacity(socket);
            }
        }
        if (sockets.items.len == 0) {
            plan.socket_mode = .shared;
            try sockets.append(self.allocator, try self.bindFirstUdpSocket(address, ipv6_only, false));
        }
        for (sockets.items, 0..) |*socket, index| {
            try socket.setBufferSizes(
                self.config.udp.receive_buffer_bytes,
                self.config.udp.send_buffer_bytes,
            );
            try socket.setReceiveTimeoutMilliseconds(100);
            if (index == 0) if (socket.bufferSizes()) |applied| {
                if (applied.receive < self.config.udp.receive_buffer_bytes or
                    applied.send < self.config.udp.send_buffer_bytes)
                    log.warn(
                        "The system limits the UDP buffers to {d} bytes for receiving and {d} for sending; the settings ask for {d} and {d}. A busy tracker can lose requests. On Linux, raise net.core.rmem_max and net.core.wmem_max.",
                        .{ applied.receive, applied.send, self.config.udp.receive_buffer_bytes, self.config.udp.send_buffer_bytes },
                    );
            } else |_| {};
        }
        return sockets.toOwnedSlice(self.allocator);
    }

    fn udpTask(
        self: *Server,
        socket: listener.UdpSocket,
        worker_index: usize,
    ) std.Io.Cancelable!void {
        _ = self.background_started.fetchAdd(1, .release);
        udp_io.runWorker(self.allocator, self.io, socket, .{
            .backend = switch (self.udp_plan.io_backend) {
                .uring => .uring,
                .mmsg => .mmsg,
                .blocking, .auto => .blocking,
            },
            .batch_size = self.udp_plan.batch_size,
            .worker_index = worker_index,
            .uring_buffers = udp_io.uringBufferCount(self.config.udp.receive_buffer_bytes),
        }, .{
            .context = self,
            .handle = processDatagram,
            .dropped = udpDropped,
            .buffers_exhausted = udpBuffersExhausted,
            .stopping = &self.stopping,
        });
    }

    fn udpDropped(context: *anyopaque, worker_index: usize, count: usize) void {
        const self: *Server = @ptrCast(@alignCast(context));
        _ = self.metrics.udpWorker(worker_index).errors.fetchAdd(count, .monotonic);
    }

    fn udpBuffersExhausted(context: *anyopaque, worker_index: usize) void {
        _ = worker_index;
        const self: *Server = @ptrCast(@alignCast(context));
        _ = self.metrics.udp_receive_buffers_exhausted.fetchAdd(1, .monotonic);
    }

    fn processDatagram(
        context: *anyopaque,
        socket: udp_io.Sink,
        worker_index: usize,
        packet: ?listener.IncomingDatagram,
    ) void {
        const self: *Server = @ptrCast(@alignCast(context));
        const counters = self.metrics.udpWorker(worker_index);
        _ = counters.datagrams.fetchAdd(1, .monotonic);
        const datagram = packet orelse {
            _ = counters.errors.fetchAdd(1, .monotonic);
            return;
        };
        if (datagram.truncated) {
            _ = counters.refused.getPtr(.malformed).fetchAdd(1, .monotonic);
            _ = counters.errors.fetchAdd(1, .monotonic);
            return;
        }
        self.handleUdp(socket, datagram.from, datagram.data, worker_index) catch {
            _ = counters.errors.fetchAdd(1, .monotonic);
        };
    }

    fn handleUdp(
        self: *Server,
        socket: udp_io.Sink,
        source_socket: std.Io.net.IpAddress,
        packet: []const u8,
        worker_index: usize,
    ) !void {
        if (!self.admits(source_socket)) return;
        const source = address_boundary.fromSocket(source_socket);
        const now = nowSeconds(self.io);
        // Unchanged: a link-local client needs its interface in the reply.
        const destination = source_socket;
        var scratch: udp.Scratch = undefined;
        const request = udp.parse(packet, &scratch) catch |err| {
            _ = self.metrics.udpWorker(worker_index).refused.getPtr(.malformed).fetchAdd(1, .monotonic);
            return err;
        };
        var output: [udp.max_response_datagram]u8 = undefined;

        switch (request) {
            .connect => |connect| {
                _ = self.metrics.udpWorker(worker_index).connects.fetchAdd(1, .monotonic);
                // Unauthenticated: only the lossy sketch, which caps
                // reflection and CPU at a few atomic adds per request.
                if (self.connect_limiter) |limiter| {
                    if (!limiter.allow(source, now, worker_index)) {
                        _ = self.metrics.udpWorker(worker_index).rate_limited.fetchAdd(1, .monotonic);
                        return;
                    }
                }
                const body = try udp.encodeConnect(
                    &output,
                    connect.transaction_id,
                    self.connection_tokens.issue(source, now),
                );
                try socket.send(self.io, &destination, body);
            },
            .announce => |announce_request| {
                _ = self.metrics.udpWorker(worker_index).announces.fetchAdd(1, .monotonic);
                // Validate before rate limiting: a forged connection ID
                // costs one SipHash and cannot spend a real prefix's tokens
                // or grow the limiter's prefix table.
                if (!self.connection_tokens.validate(
                    announce_request.header.connection_id,
                    source,
                    now,
                )) return;
                if (!self.allowUdpRequest(source, now, worker_index)) return;
                const family = source.family();
                const requested = udp.boundedNumwant(
                    family,
                    announce_request.numwant,
                    self.config.tracker.max_numwant,
                );
                var result: types.AnnounceResult = .{};
                var leech_restricted = false;
                var probe_target: ?reachability.Target = null;
                {
                    self.policy.lockShared();
                    defer self.policy.unlockShared();
                    const identity = self.udpIdentity(announce_request.url_data) catch |err| return self.refuseUdp(worker_index, socket, &destination, announce_request.header.transaction_id, switch (err) {
                        error.UnknownUser => .unknown_user,
                        error.InvalidPath => .malformed,
                        error.NotReady => null,
                    }, false);
                    const is_user = !identity.public;
                    const decision = self.policy.decideLocked(
                        if (identity.public) null else identity.private,
                        .{
                            .source = source,
                            .torrent = announce_request.info_hash,
                            .peer_id = announce_request.peer_id,
                            .stopped = announce_request.event == .stopped,
                        },
                    );
                    if (!decision.allowed) return self.refuseUdp(worker_index, socket, &destination, announce_request.header.transaction_id, .banned, is_user);
                    leech_restricted = decision.leech_restricted and
                        announce_request.left != 0 and
                        announce_request.event != .stopped;
                    const class: types.RequestClass = if (identity.public)
                        .public
                    else
                        .{ .private = identity.private.?.principal };
                    const tracker_request: types.AnnounceRequest = .{
                        .info_hash = announce_request.info_hash,
                        .peer_id = announce_request.peer_id,
                        .source = source,
                        .port = announce_request.port,
                        .event = announce_request.event,
                        .left = announce_request.left,
                        .downloaded = announce_request.downloaded,
                        .uploaded = announce_request.uploaded,
                        .key = announce_request.key,
                        .key_present = true,
                        .numwant = if (leech_restricted) 0 else requested,
                        .request_class = class,
                        .principal_limits = if (identity.private) |value|
                            self.policy.applyHeuristicThrottleLocked(
                                value.limits,
                                decision.throttle,
                            )
                        else
                            .{},
                        .quarantine_new_endpoints = decision.quarantine,
                        .response_mode = .same_family,
                        .visible = !leech_restricted,
                        .now_seconds = now,
                    };
                    if (!identity.public and self.accounting != null) {
                        const private_identity = identity.private.?;
                        const pipeline = self.accounting.?;
                        const context = self.policy.accountingContextLocked(
                            private_identity,
                            announce_request.info_hash,
                        ) orelse return self.refuseUdp(worker_index, socket, &destination, announce_request.header.transaction_id, .unregistered, is_user);
                        var reservation_optional =
                            (if (announce_request.event == .stopped)
                                pipeline.reserveCleanup(private_identity.principal.id)
                            else
                                pipeline.reserve(private_identity.principal.id)) catch
                                return self.refuseUdp(worker_index, socket, &destination, announce_request.header.transaction_id, .accounting_unavailable, is_user);
                        if (reservation_optional == null and
                            announce_request.event != .stopped)
                            return self.refuseUdp(worker_index, socket, &destination, announce_request.header.transaction_id, .accounting_unavailable, is_user);
                        var transition: ?store_mod.AnnounceTransition = null;
                        self.store.announceWithTransition(
                            tracker_request,
                            &result,
                            &transition,
                        ) catch |err| {
                            if (reservation_optional) |*reservation| {
                                if (!self.publishRejectedAccountingEvidence(
                                    reservation,
                                    tracker_request,
                                    context.credential_id,
                                    context.torrent_id,
                                    context.policy_generation,
                                    err,
                                ))
                                    reservation.cancel();
                            }
                            return self.refuseUdp(worker_index, socket, &destination, announce_request.header.transaction_id, self.recordStoreRejection(err), is_user);
                        };
                        if (reservation_optional == null and transition != null)
                            _ = pipeline.unpersisted_stops_total.fetchAdd(
                                1,
                                .release,
                            );
                        if (reservation_optional) |*reservation| {
                            if (transition) |accepted| {
                                const observation =
                                    accounting_observation.Observation.fromTransition(
                                        .{
                                            .observation_id = reservation.observation_id,
                                            .transition = accepted,
                                            .request = tracker_request,
                                            .credential_id = context.credential_id,
                                            .torrent_id = context.torrent_id,
                                            .observed_wall_seconds = realNowSeconds(self.io),
                                            .policy_generation = context.policy_generation,
                                            .upload_multiplier_bp = context.upload_multiplier_bp,
                                            .download_multiplier_bp = context.download_multiplier_bp,
                                            .client_classification = if (decision.warn)
                                                .warned
                                            else
                                                .none,
                                            .hold_credit = decision.hold_credit,
                                            .fingerprint_secret = pipeline.fingerprint_secret,
                                        },
                                    ) catch unreachable;
                                reservation.publish(observation);
                            } else {
                                reservation.cancel();
                            }
                        }
                        if (self.reachability != null and
                            announce_request.event != .stopped)
                            probe_target =
                                reachability.Target.fromObservedSource(
                                    source,
                                    announce_request.port,
                                    private_identity.principal.id,
                                    context.torrent_id,
                                    realNowSeconds(self.io),
                                ) catch null;
                    } else {
                        self.store.announce(
                            tracker_request,
                            &result,
                        ) catch |err| {
                            return self.refuseUdp(worker_index, socket, &destination, announce_request.header.transaction_id, self.recordStoreRejection(err), is_user);
                        };
                    }
                }
                if (probe_target) |target|
                    _ = self.reachability.?.enqueue(
                        worker_index,
                        target,
                        nowSeconds(self.io),
                    );
                if (leech_restricted) return self.sendUdpError(
                    socket,
                    &destination,
                    announce_request.header.transaction_id,
                    "leeching disabled",
                );
                const body = try udp.encodeAnnounce(
                    &output,
                    announce_request.header.transaction_id,
                    &result,
                    family,
                );
                try socket.send(self.io, &destination, body);
            },
            .scrape => |scrape_request| {
                _ = self.metrics.udpWorker(worker_index).scrapes.fetchAdd(1, .monotonic);
                if (!self.connection_tokens.validate(
                    scrape_request.header.connection_id,
                    source,
                    now,
                )) return;
                if (!self.allowUdpRequest(source, now, worker_index)) return;
                var stats: [udp.max_scrape_hashes]types.ScrapeStats = undefined;
                {
                    self.policy.lockShared();
                    defer self.policy.unlockShared();
                    if (!self.policy.decideLocked(null, .{
                        .source = source,
                    }).allowed) return self.refuseUdp(worker_index, socket, &destination, scrape_request.header.transaction_id, .banned, false);
                    for (
                        scrape_request.hashes,
                        0..,
                    ) |hash, i| {
                        stats[i] = if (self.policy.decideLocked(null, .{
                            .source = source,
                            .torrent = hash,
                        }).allowed)
                            self.store.scrape(hash, .public) orelse .{
                                .complete = 0,
                                .incomplete = 0,
                                .downloaded = 0,
                            }
                        else
                            .{
                                .complete = 0,
                                .incomplete = 0,
                                .downloaded = 0,
                            };
                    }
                }
                const body = try udp.encodeScrape(
                    &output,
                    scrape_request.header.transaction_id,
                    stats[0..scrape_request.hashes.len],
                );
                try socket.send(self.io, &destination, body);
            },
        }
    }

    fn allowUdpRequest(self: *Server, source: types.IpAddress, now: u64, worker_index: usize) bool {
        const limiter = self.rate_limiter orelse return true;
        if (limiter.allow(source, now)) return true;
        _ = self.metrics.udpWorker(worker_index).rate_limited.fetchAdd(1, .monotonic);
        return false;
    }

    const UdpIdentity = struct {
        public: bool,
        private: ?policy_mod.Policy.TrackerIdentity = null,
    };

    fn udpIdentity(self: *Server, url_data: []const u8) error{ InvalidPath, UnknownUser, NotReady }!UdpIdentity {
        if (url_data.len == 0 or std.mem.eql(u8, url_data, "/announce"))
            return .{ .public = true };
        if (!self.config.private.allow_udp_bep41_announce) return error.InvalidPath;
        const route = passkey.parsePath(url_data) orelse return error.InvalidPath;
        if (route.action != .announce) return error.InvalidPath;
        if (!self.control_ready.load(.acquire)) return error.NotReady;
        const identity = self.policy.identifyUdpLocked(route.key) orelse
            return error.UnknownUser;
        return .{ .public = false, .private = identity };
    }

    /// The same as `refuseTracker`, counted by the worker itself.
    fn refuseUdp(
        self: *Server,
        worker_index: usize,
        socket: udp_io.Sink,
        destination: *const std.Io.net.IpAddress,
        transaction_id: u32,
        refusal: ?Refusal,
        is_user: bool,
    ) !void {
        const reason = refusal orelse
            return self.sendUdpError(socket, destination, transaction_id, "request unavailable");
        _ = self.metrics.udpWorker(worker_index).refused.getPtr(reason).fetchAdd(1, .monotonic);
        return self.sendUdpError(socket, destination, transaction_id, reason.reason(is_user));
    }

    fn sendUdpError(
        self: *Server,
        socket: udp_io.Sink,
        destination: *const std.Io.net.IpAddress,
        transaction_id: u32,
        reason: []const u8,
    ) !void {
        var output: [256]u8 = undefined;
        const body = try udp.encodeError(&output, transaction_id, reason);
        try socket.send(self.io, destination, body);
    }

    /// Counts limits that have their own counter; returns the reason otherwise.
    fn recordStoreRejection(self: *Server, err: store_mod.StoreError) ?Refusal {
        switch (err) {
            error.CapacityExceeded,
            error.ActivityCapacityExceeded,
            => {
                _ = self.metrics.capacity_rejected.fetchAdd(1, .monotonic);
            },
            error.PrincipalSessionLimit,
            error.PrincipalLeechTorrentLimit,
            error.PrincipalSeedTorrentLimit,
            error.PrincipalTorrentSessionLimit,
            error.PrincipalSourcePrefixLimit,
            error.PrincipalRateLimit,
            error.PrincipalMinimumInterval,
            => {
                _ = self.metrics.principal_limit_rejected.fetchAdd(
                    1,
                    .monotonic,
                );
                if (err == error.PrincipalRateLimit)
                    _ = self.metrics.rate_limited.fetchAdd(1, .monotonic);
            },
            error.SwarmNotFound => return .unregistered,
            error.AccessDenied => return .not_permitted,
            error.InvalidPort, error.InvalidCompletion => return .malformed,
            else => {},
        }
        return null;
    }

    fn publishRejectedAccountingEvidence(
        self: *Server,
        reservation: *accounting_pipeline.Pipeline.Reservation,
        request: types.AnnounceRequest,
        credential_id: u64,
        torrent_id: u64,
        policy_generation: u64,
        err: store_mod.StoreError,
    ) bool {
        const evidence = directEvidenceForStoreError(err) orelse return false;
        const item = accounting_observation.Observation.fromRejection(.{
            .observation_id = reservation.observation_id,
            .request = request,
            .credential_id = credential_id,
            .torrent_id = torrent_id,
            .observed_wall_seconds = realNowSeconds(self.io),
            .policy_generation = policy_generation,
            .evidence = evidence,
            .fingerprint_secret = reservation.pipeline.fingerprint_secret,
        }) catch return false;
        reservation.publish(item);
        return true;
    }

    fn directEvidenceForStoreError(
        err: store_mod.StoreError,
    ) ?accounting_observation.DirectEvidence {
        return switch (err) {
            error.PrincipalSessionLimit => .principal_session_limit,
            error.PrincipalLeechTorrentLimit => .principal_leech_torrent_limit,
            error.PrincipalSeedTorrentLimit => .principal_seed_torrent_limit,
            error.PrincipalTorrentSessionLimit => .principal_torrent_session_limit,
            error.PrincipalSourcePrefixLimit => .principal_source_prefix_limit,
            error.PrincipalRateLimit => .principal_rate_limit,
            error.PrincipalMinimumInterval => .principal_minimum_interval,
            error.InvalidCompletion => .invalid_completion,
            else => null,
        };
    }

    /// Counts and logs an evaluator error. Returns true for DatabaseBusy: the
    /// evaluator retries next tick, so only the start of contention is logged.
    fn retryEvaluation(
        self: *Server,
        contention: *WriterContention,
        comptime name: []const u8,
        err: anyerror,
    ) bool {
        switch (contention.note(err)) {
            .started => log.warn(
                name ++ " has to wait: something else is writing to the database. It is retried until it succeeds.",
                .{},
            ),
            .ongoing => {},
            .unrelated => {
                _ = self.metrics.reload_failure.fetchAdd(1, .monotonic);
                log.err(name ++ " failed: {s}. It is retried.", .{@errorName(err)});
                return false;
            },
        }
        return true;
    }

    /// Removes peers that stopped announcing and idle rate-limit entries. Runs
    /// on its own thread, so a long clean-up delays nothing in `sweepTask`.
    fn expiryTask(self: *Server) std.Io.Cancelable!void {
        _ = self.background_started.fetchAdd(1, .release);
        const second: std.Io.Duration = .fromSeconds(1);
        const shards = self.store.shardCount();
        const shards_per_second = std.math.divCeil(usize, shards, expiry_rotation_seconds) catch unreachable;
        var shard: usize = 0;
        var next = std.Io.Clock.awake.now(self.io).addDuration(second);
        var tick: usize = 0;
        while (true) : (tick +%= 1) {
            const started = std.Io.Clock.awake.now(self.io);
            if (started.nanoseconds < next.nanoseconds) {
                try self.io.sleep(started.durationTo(next), .awake);
            } else next = started; // Behind: continue without a pause.
            next = next.addDuration(second);
            if (tick % prune_interval_seconds == 0) {
                const cutoff = nowSeconds(self.io) -| rate_limit_idle_seconds;
                for ([_]?*RateLimiter{
                    self.rate_limiter,
                    self.handshake_rate_limiter,
                    self.management_rate_limiter,
                    self.management_principal_rate_limiter,
                }) |limiter| {
                    if (limiter) |value| _ = value.pruneNextShard(cutoff);
                }
            }
            for (0..shards_per_second) |_| {
                while (true) {
                    try self.io.checkCancel();
                    if (self.store.expireShard(shard, nowSeconds(self.io), expiry_step).done) break;
                }
                shard = (shard + 1) % shards;
            }
        }
    }

    fn openCertificate(self: *Server, slot: *certificates.Slot, tls_config: config_mod.Tls) !void {
        var error_buffer: [tls.error_buffer_length]u8 = @splat(0);
        slot.install(self.io, certificates.open(self.io, self.allocator, tls_config, &error_buffer) catch |err| {
            log.err("The TLS certificate for {s} cannot be used ({s}: {s}). Check {s} and {s}.", .{
                slot.name,
                @errorName(err),
                std.mem.sliceTo(&error_buffer, 0),
                tls_config.certificate_chain_file,
                tls_config.private_key_file,
            });
            return err;
        });
    }

    /// Picks up renewed certificates, and warns before one expires.
    fn certificateTask(self: *Server) std.Io.Cancelable!void {
        _ = self.background_started.fetchAdd(1, .release);
        var tick: u32 = 0;
        while (true) : (tick = (tick + 1) % certificate_check_seconds) {
            const now = realNowSeconds(self.io);
            const requested = shutdown.takeReload();
            if (requested) log.info("Checking the TLS certificate files, as SIGHUP asked.", .{});
            if (self.config.tcpTransport() == .tls)
                try self.watchCertificate(&self.tracker_certificate, self.config.tracker_tcp.tls.?, requested, tick == 0, now);
            if (self.config.management.remote_enabled)
                try self.watchCertificate(&self.management_certificate, self.config.management.tls.?, requested, tick == 0, now);
            try self.io.sleep(.fromSeconds(1), .awake);
        }
    }

    fn watchCertificate(
        self: *Server,
        slot: *certificates.Slot,
        tls_config: config_mod.Tls,
        requested: bool,
        due: bool,
        now: i64,
    ) std.Io.Cancelable!void {
        if (requested or (due and tls_config.auto_reload)) {
            switch (try slot.check(self.io, self.allocator, tls_config, now, requested)) {
                .installed => {
                    _ = self.metrics.reload_success.fetchAdd(1, .monotonic);
                    log.info("The new TLS certificate for {s} is in use.", .{slot.name});
                },
                .refused => _ = self.metrics.reload_failure.fetchAdd(1, .monotonic),
                .unchanged => {},
            }
        }
        if (due) _ = slot.warnExpiry(self.io, now);
    }

    fn writeTlsStatus(
        self: *Server,
        writer: *std.Io.Writer,
        slot: *certificates.Slot,
        configured: ?config_mod.Tls,
    ) !void {
        const tls_config = configured orelse
            return writer.writeAll("{\"enabled\":false,\"generation\":0}");
        try writer.print(
            "{{\"enabled\":true,\"minimum_version\":\"{s}\",\"generation\":{d}," ++
                "\"library\":\"{s}\",\"auto_reload\":{},\"certificate_expires_at\":",
            .{
                @tagName(tls_config.minimum_version),
                slot.generation.load(.acquire),
                tls.version(),
                tls_config.auto_reload,
            },
        );
        if (slot.lifetime(self.io)) |life|
            try writer.print("{d}}}", .{life.ends})
        else
            try writer.writeAll("null}");
    }

    fn sweepTask(self: *Server) std.Io.Cancelable!void {
        _ = self.background_started.fetchAdd(1, .release);
        var previous_time = nowSeconds(self.io);
        var previous_http = self.metrics.http_announces.load(.monotonic);
        var previous_udp = self.metrics.udpTotal(.announces);
        var contention: WriterContention = .{};
        while (!self.stopping.load(.acquire)) {
            try self.io.sleep(.fromSeconds(1), .awake);
            if (self.reply_source) |source| source.update(self);
            const now = nowSeconds(self.io);
            const elapsed = @max(now -| previous_time, 1);
            const current_http = self.metrics.http_announces.load(.monotonic);
            const current_udp = self.metrics.udpTotal(.announces);
            self.metrics.http_announce_rate.store(
                (current_http -| previous_http) / elapsed,
                .monotonic,
            );
            self.metrics.udp_announce_rate.store(
                (current_udp -| previous_udp) / elapsed,
                .monotonic,
            );
            previous_time = now;
            previous_http = current_http;
            previous_udp = current_udp;
            const wall_now = realNowSeconds(self.io);
            if (self.management) |service| {
                // A failed evaluation must not skip the rest of the tick: an already
                // committed generation and expirations still get published.
                contention.begin();
                // Announces from after this time may still wait to be written,
                // so nothing is decided about it yet.
                const stored_until = if (self.accounting) |pipeline|
                    std.math.clamp(pipeline.completeUntil(), 0, wall_now)
                else
                    wall_now;
                // Short steps, so that accounting gets the writer in between.
                for (0..8) |_| {
                    const settled = service.evaluateBonusAccrual(
                        4096,
                        wall_now,
                        .{
                            .complete_until = stored_until,
                            .longest_interval = @as(i64, self.config.tracker.announce_interval_seconds) +
                                @as(i64, @intCast(self.config.accounting.seed_grace_seconds)),
                        },
                    ) catch |err| {
                        _ = self.retryEvaluation(&contention, "Updating bonus points", err);
                        break;
                    };
                    if (settled.damaged != 0)
                        log.err("The tracker database is damaged: {d} lists of seeding times could not be read and earned no bonus points. Restore a backup.", .{settled.damaged});
                    if (!settled.more) break;
                }
                _ = service.evaluateSeedObligations(
                    256,
                    stored_until,
                ) catch |err| {
                    _ = self.retryEvaluation(&contention, "Checking seeding obligations", err);
                };
                const heuristic_generation: ?u64 =
                    if (service.evaluateHeuristicResponses(
                        256,
                        256,
                        wall_now,
                    )) |evaluation| evaluation.generation else |err| busy: {
                        _ = self.retryEvaluation(&contention, "Checking for suspicious activity", err);
                        break :busy null;
                    };
                const ratio_generation: ?u64 =
                    if (service.evaluateRatioEnforcement(
                        256,
                        wall_now,
                    )) |evaluation| evaluation.generation else |err| busy: {
                        _ = self.retryEvaluation(&contention, "Checking ratios", err);
                        break :busy null;
                    };
                if (contention.finish())
                    log.info("The database is free again. The waiting checks are done.", .{});
                if (heuristic_generation != null or
                    ratio_generation != null or
                    !self.control_ready.load(.acquire))
                {
                    self.publishControlState() catch |err| {
                        self.control_ready.store(false, .release);
                        self.ready.store(false, .release);
                        _ = self.metrics.reload_failure.fetchAdd(
                            1,
                            .monotonic,
                        );
                        log.err(
                            "New restrictions were saved but are not in effect yet: {s}. ZOpenTracker reports \"not ready\" and tries again.",
                            .{@errorName(err)},
                        );
                        continue;
                    };
                    _ = self.metrics.reload_success.fetchAdd(
                        1,
                        .monotonic,
                    );
                }
            }
            if (self.policy.expirationDue(wall_now)) {
                self.publishControlState() catch |err| {
                    self.control_ready.store(false, .release);
                    self.ready.store(false, .release);
                    _ = self.metrics.reload_failure.fetchAdd(1, .monotonic);
                    log.err(
                        "An expired permission or restriction could not be removed yet: {s}. ZOpenTracker reports \"not ready\" and tries again.",
                        .{@errorName(err)},
                    );
                    continue;
                };
                _ = self.metrics.reload_success.fetchAdd(1, .monotonic);
            }
        }
    }

    fn adminTask(
        self: *Server,
        admin_server: *listener.TcpServer,
    ) std.Io.Cancelable!void {
        _ = self.background_started.fetchAdd(1, .release);
        while (!self.stopping.load(.acquire)) {
            const stream = (admin_server.acceptTimeout(self.io, 100) catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                else => continue,
            }) orelse continue;
            stream.setReceiveTimeout(self.config.network.header_timeout_seconds) catch {
                stream.close(self.io);
                continue;
            };
            stream.setSendTimeout(self.config.network.write_timeout_seconds) catch {
                stream.close(self.io);
                continue;
            };
            self.handleAdmin(stream) catch {};
        }
    }

    fn remoteManagementHandshakeTask(
        self: *Server,
        management_server: *listener.TcpServer,
        worker_index: usize,
    ) std.Io.Cancelable!void {
        _ = self.background_started.fetchAdd(1, .release);
        while (!self.stopping.load(.acquire)) {
            if (self.management_handshake_queue.tryTake(self.io, worker_index)) |stream| {
                if (self.establishManagementTls(stream) and
                    !self.management_connection_queue.put(self.io, stream))
                    self.destroyManagementConnection(stream);
                continue;
            }
            self.management_accept_mutex.lockUncancelable(self.io);
            if (self.stopping.load(.acquire)) {
                self.management_accept_mutex.unlock(self.io);
                return;
            }
            const accepted = management_server.acceptTimeout(
                self.io,
                100,
            ) catch |err| {
                self.management_accept_mutex.unlock(self.io);
                if (self.stopping.load(.acquire)) return;
                if (err == error.Canceled) return error.Canceled;
                continue;
            };
            self.management_accept_mutex.unlock(self.io);
            const plain = accepted orelse continue;
            const source = address_boundary.fromSocket(plain.source_address);
            if (self.management_rate_limiter) |limiter|
                if (!limiter.allow(source, nowSeconds(self.io))) {
                    plain.close(self.io);
                    _ = self.metrics.rate_limited.fetchAdd(1, .monotonic);
                    _ = self.metrics.management_source_rate_limited.fetchAdd(
                        1,
                        .monotonic,
                    );
                    continue;
                };
            const network = connections.networkOf(source);
            const free = self.open_management_connections.enter(
                network,
                @max(8, self.config.management.max_connections / 4),
            );
            if (!free or !self.reserveManagementConnection()) {
                if (free) self.open_management_connections.leave(network);
                plain.close(self.io);
                _ = self.metrics.connection_rejected.fetchAdd(1, .monotonic);
                _ = self.metrics.management_connection_rejected.fetchAdd(
                    1,
                    .monotonic,
                );
                continue;
            }
            const stream = self.allocator.create(transport.Stream) catch {
                self.open_management_connections.leave(network);
                plain.close(self.io);
                _ = self.active_management_connections.fetchSub(1, .monotonic);
                _ = self.metrics.management_connection_rejected.fetchAdd(
                    1,
                    .monotonic,
                );
                self.turnedAway(.management, "no memory", "");
                continue;
            };
            stream.* = transport.Stream.initPlain(
                self.io,
                plain,
                self.config.management.write_timeout_seconds,
            );
            stream.network = network;
            stream.stop_at = &self.connections_end;
            plain.setReceiveTimeout(self.config.management.header_timeout_seconds) catch {
                self.destroyManagementConnection(stream);
                continue;
            };
            plain.setSendTimeout(self.config.management.write_timeout_seconds) catch {
                self.destroyManagementConnection(stream);
                continue;
            };
            if (!self.management_handshake_queue.put(self.io, stream))
                self.destroyManagementConnection(stream);
        }
    }

    /// Destroys the connection when the handshake fails.
    fn establishManagementTls(
        self: *Server,
        stream: *transport.Stream,
    ) bool {
        const tls_config = self.config.management.tls.?;
        stream.limitReading(tls_config.handshake_timeout_seconds, &self.management_handshake_queue);
        var retained = false;
        defer if (!retained) self.destroyManagementConnection(stream);
        {
            _ = self.active_management_tls_handshakes.fetchAdd(
                1,
                .monotonic,
            );
            defer _ = self.active_management_tls_handshakes.fetchSub(
                1,
                .monotonic,
            );
            const tls_server = self.management_certificate.acquire(self.io) orelse return false;
            defer tls_server.release();
            stream.enableTls(tls_server) catch |err| {
                if (err != error.HandshakeFailed) self.turnedAway(.management, @errorName(err), stream.tlsError());
                _ = self.metrics.management_tls_handshake_failures.fetchAdd(
                    1,
                    .monotonic,
                );
                return false;
            };
            _ = self.metrics.management_tls_handshakes.fetchAdd(
                1,
                .monotonic,
            );
        }
        retained = true;
        return true;
    }

    fn remoteManagementWorkerTask(
        self: *Server,
        worker_index: usize,
    ) std.Io.Cancelable!void {
        _ = self.background_started.fetchAdd(1, .release);
        while (true) {
            const stream = try self.management_connection_queue.take(self.io, worker_index) orelse return;
            stream.limitReading(self.config.management.header_timeout_seconds, &self.management_connection_queue);
            self.handleManagement(stream, .remote) catch {};
            self.destroyManagementConnection(stream);
        }
    }

    fn destroyManagementConnection(
        self: *Server,
        stream: *transport.Stream,
    ) void {
        stream.close(self.io);
        self.open_management_connections.leave(stream.network);
        self.allocator.destroy(stream);
        _ = self.active_management_connections.fetchSub(1, .monotonic);
    }

    fn reserveManagementConnection(self: *Server) bool {
        var active = self.active_management_connections.load(.monotonic);
        while (active < self.config.management.max_connections) {
            if (self.active_management_connections.cmpxchgWeak(
                active,
                active + 1,
                .monotonic,
                .monotonic,
            )) |observed| {
                active = observed;
            } else return true;
        }
        return false;
    }

    fn handleAdmin(self: *Server, plain: listener.TcpStream) !void {
        var stream = transport.Stream.initPlain(
            self.io,
            plain,
            self.config.network.write_timeout_seconds,
        );
        defer stream.close(self.io);
        stream.stop_at = &self.connections_end;
        stream.limitReading(self.config.network.header_timeout_seconds, null);
        return self.handleManagement(&stream, .local);
    }

    /// Serves one management request in-process, without any listener.
    /// The request is a complete HTTP/1.1 message; the HTTP/1.1 response
    /// is appended to `exchange.response`. Used by the embedding host API.
    pub fn handleManagementExchange(
        self: *Server,
        exchange: *transport.Exchange,
    ) !void {
        var stream = transport.Stream.initExchange(self.io, exchange);
        return self.handleManagement(&stream, .local);
    }

    fn handleManagement(
        self: *Server,
        stream: *transport.Stream,
        origin: ManagementOrigin,
    ) !void {
        if (origin == .remote)
            _ = self.metrics.management_requests.fetchAdd(1, .monotonic);
        var bytes: [management_protocol.max_request_bytes]u8 = undefined;
        var used: usize = 0;
        var required: ?usize = null;
        while (required == null or used < required.?) {
            if (used == bytes.len)
                return self.sendManagementError(
                    stream,
                    "413 Payload Too Large",
                    "request_too_large",
                );
            const amount = stream.read(bytes[used..]) catch
                return self.sendManagementError(
                    stream,
                    "400 Bad Request",
                    "malformed_request",
                );
            if (amount == 0)
                return self.sendManagementError(
                    stream,
                    "400 Bad Request",
                    "incomplete_request",
                );
            used += amount;
            if (required == null) {
                const state = management_protocol.requiredLength(
                    bytes[0..used],
                ) catch return self.sendManagementError(
                    stream,
                    "400 Bad Request",
                    "malformed_request",
                );
                if (state) |complete| required = complete.total_length;
            }
            if (required) |total| {
                if (used > total)
                    return self.sendManagementError(
                        stream,
                        "400 Bad Request",
                        "trailing_request_data",
                    );
            }
        }
        const request = management_protocol.parse(bytes[0..used]) catch
            return self.sendManagementError(
                stream,
                "400 Bad Request",
                "malformed_request",
            );
        if (features.webui and request.method == .get and request.body.len == 0) {
            if (std.mem.eql(u8, request.path, "/admin/") or std.mem.eql(u8, request.path, "/admin"))
                return self.sendHttp(stream, "200 OK", "text/html; charset=utf-8", @embedFile("admin/index.html"));
            if (std.mem.eql(u8, request.path, "/admin/app.js"))
                return self.sendHttp(stream, "200 OK", "text/javascript; charset=utf-8", @embedFile("admin/app.bundle"));
            if (std.mem.eql(u8, request.path, "/admin/app.css"))
                return self.sendHttp(stream, "200 OK", "text/css; charset=utf-8", @embedFile("admin/app.css"));
        }
        if (!std.mem.startsWith(u8, request.path, "/admin/v1/"))
            return self.sendManagementError(
                stream,
                "404 Not Found",
                "not_found",
            );
        const token = management_protocol.bearerToken(
            request.authorization,
        ) orelse {
            if (origin == .remote)
                _ = self.metrics.management_auth_failures.fetchAdd(
                    1,
                    .monotonic,
                );
            return self.sendManagementError(
                stream,
                "401 Unauthorized",
                "unauthenticated",
            );
        };
        const service = self.management orelse
            return self.sendManagementError(
                stream,
                "503 Service Unavailable",
                "management_unavailable",
            );
        var principal = (service.authenticate(
            token,
            realNowSeconds(self.io),
        ) catch null) orelse {
            if (origin == .remote)
                _ = self.metrics.management_auth_failures.fetchAdd(
                    1,
                    .monotonic,
                );
            return self.sendManagementError(
                stream,
                "401 Unauthorized",
                "unauthenticated",
            );
        };
        if (origin == .remote) {
            if (self.management_principal_rate_limiter) |limiter|
                if (!limiter.allowPrincipal(
                    @intCast(principal.token_id),
                    nowSeconds(self.io),
                )) {
                    _ = self.metrics.rate_limited.fetchAdd(1, .monotonic);
                    _ = self.metrics.management_principal_rate_limited.fetchAdd(
                        1,
                        .monotonic,
                    );
                    return self.sendManagementError(
                        stream,
                        "429 Too Many Requests",
                        "rate_limited",
                    );
                };
            principal.remote_fingerprint = fingerprintManagementSource(
                token,
                address_boundary.fromSocket(stream.sourceAddress()),
            );
        }
        if (request.method == .post and
            (std.mem.eql(
                u8,
                request.path,
                "/admin/v1/shutdown",
            ) or
                std.mem.eql(
                    u8,
                    request.path,
                    "/admin/v1/reload",
                )))
        {
            return self.handleServiceAction(
                stream,
                service,
                principal,
                &request,
            );
        }
        if (request.method == .post and
            std.mem.eql(u8, request.path, "/admin/v1/tls-reload"))
        {
            return self.handleTlsReload(
                stream,
                service,
                principal,
                &request,
            );
        }
        if (request.method == .post and
            (std.mem.eql(u8, request.path, "/admin/v1/bans") or
                std.mem.eql(u8, request.path, "/admin/v1/ban-remove") or
                std.mem.eql(u8, request.path, "/admin/v1/client-rules") or
                std.mem.eql(
                    u8,
                    request.path,
                    "/admin/v1/client-rule-remove",
                )))
        {
            return self.handleAccessPolicyMutation(
                stream,
                service,
                principal,
                &request,
            );
        }
        if (request.method == .post and
            (std.mem.eql(u8, request.path, "/admin/v1/admins") or
                std.mem.eql(u8, request.path, "/admin/v1/admin-state") or
                std.mem.eql(
                    u8,
                    request.path,
                    "/admin/v1/admin-token-issue",
                ) or
                std.mem.eql(
                    u8,
                    request.path,
                    "/admin/v1/admin-token-revoke",
                ) or
                std.mem.eql(
                    u8,
                    request.path,
                    "/admin/v1/admin-token-rotate",
                )))
        {
            return self.handleAdminMutation(
                stream,
                service,
                principal,
                &request,
            );
        }
        if (request.method == .post and
            std.mem.eql(u8, request.path, "/admin/v1/users"))
        {
            const request_id = request.idempotency_key orelse
                return self.sendManagementError(
                    stream,
                    "428 Precondition Required",
                    "idempotency_key_required",
                );
            const AddUserBody = struct {
                name: []const u8,
                issue_http_passkey: bool = false,
            };
            const parsed = std.json.parseFromSlice(
                AddUserBody,
                self.allocator,
                request.body,
                .{
                    .ignore_unknown_fields = false,
                    .duplicate_field_behavior = .@"error",
                },
            ) catch return self.sendManagementError(
                stream,
                "400 Bad Request",
                "invalid_json",
            );
            defer parsed.deinit();
            var request_digest: [32]u8 = undefined;
            var request_hasher = std.crypto.hash.sha2.Sha256.init(.{});
            request_hasher.update("POST\x00");
            request_hasher.update(request.path);
            request_hasher.update("\x00");
            request_hasher.update(request.body);
            request_hasher.final(&request_digest);
            var response = service.addUser(
                principal,
                request_id,
                request_digest,
                parsed.value.name,
                parsed.value.issue_http_passkey,
                realNowSeconds(self.io),
            ) catch |err| switch (err) {
                error.IdempotencyConflict => return self.sendManagementError(
                    stream,
                    "409 Conflict",
                    "idempotency_conflict",
                ),
                error.InvalidDisplayName => return self.sendManagementError(
                    stream,
                    "422 Unprocessable Entity",
                    "invalid_user_name",
                ),
                error.DatabaseConstraintOrWriteFailed => return self.sendManagementError(
                    stream,
                    "409 Conflict",
                    "user_already_exists",
                ),
                else => return self.sendManagementError(
                    stream,
                    "503 Service Unavailable",
                    "mutation_failed",
                ),
            };
            defer response.deinit();
            self.publishControlState() catch |err| {
                self.control_ready.store(false, .release);
                self.ready.store(false, .release);
                log.err(
                    "A change made by an administrator was saved but is not in effect yet: {s}. ZOpenTracker reports \"not ready\" and tries again.",
                    .{@errorName(err)},
                );
                return self.sendManagementError(
                    stream,
                    "503 Service Unavailable",
                    "publication_failed",
                );
            };
            return self.sendHttp(
                stream,
                if (response.status == 201) "201 Created" else "200 OK",
                "application/json",
                response.json,
            );
        }
        if (request.method == .post and
            std.mem.eql(u8, request.path, "/admin/v1/user-passkeys"))
        {
            const request_id = request.idempotency_key orelse
                return self.sendManagementError(
                    stream,
                    "428 Precondition Required",
                    "idempotency_key_required",
                );
            const IssueBody = struct {
                user: []const u8,
                channel: management_service.CredentialChannel,
                /// One that the user already has, from another tracker.
                passkey: ?[]const u8 = null,
            };
            const parsed = std.json.parseFromSlice(
                IssueBody,
                self.allocator,
                request.body,
                .{
                    .ignore_unknown_fields = false,
                    .duplicate_field_behavior = .@"error",
                },
            ) catch return self.sendManagementError(
                stream,
                "400 Bad Request",
                "invalid_json",
            );
            defer parsed.deinit();
            var request_digest: [32]u8 = undefined;
            var request_hasher = std.crypto.hash.sha2.Sha256.init(.{});
            request_hasher.update("POST\x00");
            request_hasher.update(request.path);
            request_hasher.update("\x00");
            request_hasher.update(request.body);
            request_hasher.final(&request_digest);
            var response = service.issuePasskey(
                principal,
                request_id,
                request_digest,
                parsed.value.user,
                parsed.value.channel,
                parsed.value.passkey,
                realNowSeconds(self.io),
            ) catch |err| switch (err) {
                error.IdempotencyConflict => return self.sendManagementError(
                    stream,
                    "409 Conflict",
                    "idempotency_conflict",
                ),
                error.InvalidPasskey => return self.sendManagementError(
                    stream,
                    "422 Unprocessable Entity",
                    "invalid_passkey",
                ),
                error.GuessablePasskey => return self.sendManagementError(
                    stream,
                    "422 Unprocessable Entity",
                    "guessable_passkey",
                ),
                error.PasskeyAlreadyUsed => return self.sendManagementError(
                    stream,
                    "409 Conflict",
                    "passkey_already_used",
                ),
                error.UserNotFoundOrDisabled => return self.sendManagementError(
                    stream,
                    "404 Not Found",
                    "user_not_found_or_disabled",
                ),
                error.LiveCredentialLimitReached => return self.sendManagementError(
                    stream,
                    "409 Conflict",
                    "live_credential_limit_reached",
                ),
                else => return self.sendManagementError(
                    stream,
                    "503 Service Unavailable",
                    "mutation_failed",
                ),
            };
            defer response.deinit();
            self.publishControlState() catch |err| {
                self.control_ready.store(false, .release);
                self.ready.store(false, .release);
                log.err(
                    "A change made by an administrator was saved but is not in effect yet: {s}. ZOpenTracker reports \"not ready\" and tries again.",
                    .{@errorName(err)},
                );
                return self.sendManagementError(
                    stream,
                    "503 Service Unavailable",
                    "publication_failed",
                );
            };
            return self.sendHttp(
                stream,
                if (response.status == 201) "201 Created" else "200 OK",
                "application/json",
                response.json,
            );
        }
        if (request.method == .post and
            std.mem.eql(
                u8,
                request.path,
                "/admin/v1/user-passkey-rotate",
            ))
        {
            const request_id = request.idempotency_key orelse
                return self.sendManagementError(
                    stream,
                    "428 Precondition Required",
                    "idempotency_key_required",
                );
            const Body = struct {
                user: []const u8,
                channel: management_service.CredentialChannel,
                grace_seconds: u64,
            };
            const parsed = std.json.parseFromSlice(
                Body,
                self.allocator,
                request.body,
                .{
                    .ignore_unknown_fields = false,
                    .duplicate_field_behavior = .@"error",
                },
            ) catch return self.sendManagementError(
                stream,
                "400 Bad Request",
                "invalid_json",
            );
            defer parsed.deinit();
            var request_digest: [32]u8 = undefined;
            var request_hasher = std.crypto.hash.sha2.Sha256.init(.{});
            request_hasher.update("POST\x00");
            request_hasher.update(request.path);
            request_hasher.update("\x00");
            request_hasher.update(request.body);
            request_hasher.final(&request_digest);
            var response = service.rotatePasskey(
                principal,
                request_id,
                request_digest,
                parsed.value.user,
                parsed.value.channel,
                parsed.value.grace_seconds,
                realNowSeconds(self.io),
            ) catch |err| switch (err) {
                error.IdempotencyConflict => return self.sendManagementError(
                    stream,
                    "409 Conflict",
                    "idempotency_conflict",
                ),
                error.UserNotFoundOrDisabled => return self.sendManagementError(
                    stream,
                    "404 Not Found",
                    "user_not_found_or_disabled",
                ),
                error.InvalidCredentialGrace,
                error.TimestampOverflow,
                => return self.sendManagementError(
                    stream,
                    "422 Unprocessable Entity",
                    "invalid_grace",
                ),
                else => return self.sendManagementError(
                    stream,
                    "503 Service Unavailable",
                    "mutation_failed",
                ),
            };
            defer response.deinit();
            return self.publishAndSendMutation(stream, &response);
        }
        if (request.method == .post and
            std.mem.eql(
                u8,
                request.path,
                "/admin/v1/user-passkey-expire",
            ))
        {
            const request_id = request.idempotency_key orelse
                return self.sendManagementError(
                    stream,
                    "428 Precondition Required",
                    "idempotency_key_required",
                );
            const Body = struct {
                credential_id: u64,
                expires_in_seconds: u64,
            };
            const parsed = std.json.parseFromSlice(
                Body,
                self.allocator,
                request.body,
                .{
                    .ignore_unknown_fields = false,
                    .duplicate_field_behavior = .@"error",
                },
            ) catch return self.sendManagementError(
                stream,
                "400 Bad Request",
                "invalid_json",
            );
            defer parsed.deinit();
            var request_digest: [32]u8 = undefined;
            var request_hasher = std.crypto.hash.sha2.Sha256.init(.{});
            request_hasher.update("POST\x00");
            request_hasher.update(request.path);
            request_hasher.update("\x00");
            request_hasher.update(request.body);
            request_hasher.final(&request_digest);
            var response = service.expirePasskey(
                principal,
                request_id,
                request_digest,
                parsed.value.credential_id,
                parsed.value.expires_in_seconds,
                realNowSeconds(self.io),
            ) catch |err| switch (err) {
                error.IdempotencyConflict => return self.sendManagementError(
                    stream,
                    "409 Conflict",
                    "idempotency_conflict",
                ),
                error.CredentialNotFound => return self.sendManagementError(
                    stream,
                    "404 Not Found",
                    "credential_not_found",
                ),
                error.InvalidCredentialId,
                error.InvalidExpiration,
                => return self.sendManagementError(
                    stream,
                    "422 Unprocessable Entity",
                    "invalid_credential_expiry",
                ),
                else => return self.sendManagementError(
                    stream,
                    "503 Service Unavailable",
                    "mutation_failed",
                ),
            };
            defer response.deinit();
            return self.publishAndSendMutation(stream, &response);
        }
        if (request.method == .post and
            std.mem.eql(
                u8,
                request.path,
                "/admin/v1/user-passkey-revoke",
            ))
        {
            const request_id = request.idempotency_key orelse
                return self.sendManagementError(
                    stream,
                    "428 Precondition Required",
                    "idempotency_key_required",
                );
            const Body = struct { credential_id: u64 };
            const parsed = std.json.parseFromSlice(
                Body,
                self.allocator,
                request.body,
                .{
                    .ignore_unknown_fields = false,
                    .duplicate_field_behavior = .@"error",
                },
            ) catch return self.sendManagementError(
                stream,
                "400 Bad Request",
                "invalid_json",
            );
            defer parsed.deinit();
            var request_digest: [32]u8 = undefined;
            var request_hasher = std.crypto.hash.sha2.Sha256.init(.{});
            request_hasher.update("POST\x00");
            request_hasher.update(request.path);
            request_hasher.update("\x00");
            request_hasher.update(request.body);
            request_hasher.final(&request_digest);
            var response = service.revokePasskey(
                principal,
                request_id,
                request_digest,
                parsed.value.credential_id,
                realNowSeconds(self.io),
            ) catch |err| switch (err) {
                error.IdempotencyConflict => return self.sendManagementError(
                    stream,
                    "409 Conflict",
                    "idempotency_conflict",
                ),
                error.CredentialNotFound => return self.sendManagementError(
                    stream,
                    "404 Not Found",
                    "credential_not_found",
                ),
                error.InvalidCredentialId => return self.sendManagementError(
                    stream,
                    "422 Unprocessable Entity",
                    "invalid_credential_id",
                ),
                else => return self.sendManagementError(
                    stream,
                    "503 Service Unavailable",
                    "mutation_failed",
                ),
            };
            defer response.deinit();
            return self.publishAndSendMutation(stream, &response);
        }
        if (request.method == .post and
            std.mem.eql(u8, request.path, "/admin/v1/user-state"))
        {
            const request_id = request.idempotency_key orelse
                return self.sendManagementError(
                    stream,
                    "428 Precondition Required",
                    "idempotency_key_required",
                );
            const StateBody = struct {
                user: []const u8,
                state: management_service.ManagedUserState,
            };
            const parsed = std.json.parseFromSlice(
                StateBody,
                self.allocator,
                request.body,
                .{
                    .ignore_unknown_fields = false,
                    .duplicate_field_behavior = .@"error",
                },
            ) catch return self.sendManagementError(
                stream,
                "400 Bad Request",
                "invalid_json",
            );
            defer parsed.deinit();
            var request_digest: [32]u8 = undefined;
            var request_hasher = std.crypto.hash.sha2.Sha256.init(.{});
            request_hasher.update("POST\x00");
            request_hasher.update(request.path);
            request_hasher.update("\x00");
            request_hasher.update(request.body);
            request_hasher.final(&request_digest);
            var response = service.setUserState(
                principal,
                request_id,
                request_digest,
                parsed.value.user,
                parsed.value.state,
                realNowSeconds(self.io),
            ) catch |err| switch (err) {
                error.IdempotencyConflict => return self.sendManagementError(
                    stream,
                    "409 Conflict",
                    "idempotency_conflict",
                ),
                error.UserNotFound => return self.sendManagementError(
                    stream,
                    "404 Not Found",
                    "user_not_found",
                ),
                else => return self.sendManagementError(
                    stream,
                    "503 Service Unavailable",
                    "mutation_failed",
                ),
            };
            defer response.deinit();
            self.publishControlState() catch |err| {
                self.control_ready.store(false, .release);
                self.ready.store(false, .release);
                log.err(
                    "A change made by an administrator was saved but is not in effect yet: {s}. ZOpenTracker reports \"not ready\" and tries again.",
                    .{@errorName(err)},
                );
                return self.sendManagementError(
                    stream,
                    "503 Service Unavailable",
                    "publication_failed",
                );
            };
            return self.sendHttp(
                stream,
                "200 OK",
                "application/json",
                response.json,
            );
        }
        if (request.method == .post and
            (std.mem.eql(u8, request.path, "/admin/v1/groups") or
                std.mem.eql(u8, request.path, "/admin/v1/user-groups")))
        {
            const request_id = request.idempotency_key orelse
                return self.sendManagementError(
                    stream,
                    "428 Precondition Required",
                    "idempotency_key_required",
                );
            var request_digest: [32]u8 = undefined;
            var request_hasher = std.crypto.hash.sha2.Sha256.init(.{});
            request_hasher.update("POST\x00");
            request_hasher.update(request.path);
            request_hasher.update("\x00");
            request_hasher.update(request.body);
            request_hasher.final(&request_digest);
            var response = if (std.mem.eql(
                u8,
                request.path,
                "/admin/v1/groups",
            )) group: {
                const Body = struct { name: []const u8 };
                const parsed = std.json.parseFromSlice(
                    Body,
                    self.allocator,
                    request.body,
                    .{
                        .ignore_unknown_fields = false,
                        .duplicate_field_behavior = .@"error",
                    },
                ) catch return self.sendManagementError(
                    stream,
                    "400 Bad Request",
                    "invalid_json",
                );
                defer parsed.deinit();
                break :group service.addGroup(
                    principal,
                    request_id,
                    request_digest,
                    parsed.value.name,
                    realNowSeconds(self.io),
                ) catch |err| switch (err) {
                    error.IdempotencyConflict => return self.sendManagementError(
                        stream,
                        "409 Conflict",
                        "idempotency_conflict",
                    ),
                    error.ActiveGroupLimitReached => return self.sendManagementError(
                        stream,
                        "409 Conflict",
                        "active_group_limit_reached",
                    ),
                    error.DatabaseConstraintOrWriteFailed => return self.sendManagementError(
                        stream,
                        "409 Conflict",
                        "group_already_exists",
                    ),
                    else => return self.sendManagementError(
                        stream,
                        "503 Service Unavailable",
                        "mutation_failed",
                    ),
                };
            } else membership: {
                const Body = struct {
                    user: []const u8,
                    group: []const u8,
                    action: management_service.MembershipAction,
                };
                const parsed = std.json.parseFromSlice(
                    Body,
                    self.allocator,
                    request.body,
                    .{
                        .ignore_unknown_fields = false,
                        .duplicate_field_behavior = .@"error",
                    },
                ) catch return self.sendManagementError(
                    stream,
                    "400 Bad Request",
                    "invalid_json",
                );
                defer parsed.deinit();
                break :membership service.setUserGroup(
                    principal,
                    request_id,
                    request_digest,
                    parsed.value.user,
                    parsed.value.group,
                    parsed.value.action,
                    realNowSeconds(self.io),
                ) catch |err| switch (err) {
                    error.IdempotencyConflict => return self.sendManagementError(
                        stream,
                        "409 Conflict",
                        "idempotency_conflict",
                    ),
                    error.NamedObjectNotFound => return self.sendManagementError(
                        stream,
                        "404 Not Found",
                        "user_or_group_not_found",
                    ),
                    error.DatabaseConstraintOrWriteFailed => return self.sendManagementError(
                        stream,
                        "409 Conflict",
                        "membership_already_exists",
                    ),
                    else => return self.sendManagementError(
                        stream,
                        "503 Service Unavailable",
                        "mutation_failed",
                    ),
                };
            };
            defer response.deinit();
            self.publishControlState() catch |err| {
                self.control_ready.store(false, .release);
                self.ready.store(false, .release);
                log.err(
                    "A change made by an administrator was saved but is not in effect yet: {s}. ZOpenTracker reports \"not ready\" and tries again.",
                    .{@errorName(err)},
                );
                return self.sendManagementError(
                    stream,
                    "503 Service Unavailable",
                    "publication_failed",
                );
            };
            return self.sendHttp(
                stream,
                if (response.status == 201) "201 Created" else "200 OK",
                "application/json",
                response.json,
            );
        }
        if (request.method == .post and
            std.mem.eql(u8, request.path, "/admin/v1/group-delete"))
        {
            const request_id = request.idempotency_key orelse
                return self.sendManagementError(
                    stream,
                    "428 Precondition Required",
                    "idempotency_key_required",
                );
            const Body = struct { name: []const u8 };
            const parsed = std.json.parseFromSlice(
                Body,
                self.allocator,
                request.body,
                .{
                    .ignore_unknown_fields = false,
                    .duplicate_field_behavior = .@"error",
                },
            ) catch return self.sendManagementError(
                stream,
                "400 Bad Request",
                "invalid_json",
            );
            defer parsed.deinit();
            var request_digest: [32]u8 = undefined;
            var request_hasher = std.crypto.hash.sha2.Sha256.init(.{});
            request_hasher.update("POST\x00");
            request_hasher.update(request.path);
            request_hasher.update("\x00");
            request_hasher.update(request.body);
            request_hasher.final(&request_digest);
            var response = service.deleteGroup(
                principal,
                request_id,
                request_digest,
                parsed.value.name,
                realNowSeconds(self.io),
            ) catch |err| switch (err) {
                error.IdempotencyConflict => return self.sendManagementError(
                    stream,
                    "409 Conflict",
                    "idempotency_conflict",
                ),
                error.NamedObjectNotFound => return self.sendManagementError(
                    stream,
                    "404 Not Found",
                    "group_not_found",
                ),
                else => return self.sendManagementError(
                    stream,
                    "503 Service Unavailable",
                    "mutation_failed",
                ),
            };
            defer response.deinit();
            return self.publishAndSendMutation(stream, &response);
        }
        if (request.method == .post and
            (std.mem.eql(u8, request.path, "/admin/v1/torrents") or
                std.mem.eql(
                    u8,
                    request.path,
                    "/admin/v1/torrent-access",
                ) or
                std.mem.eql(
                    u8,
                    request.path,
                    "/admin/v1/torrent-groups",
                ) or
                std.mem.eql(
                    u8,
                    request.path,
                    "/admin/v1/torrent-multipliers",
                ) or
                std.mem.eql(
                    u8,
                    request.path,
                    "/admin/v1/torrent-seed-policy",
                ) or
                std.mem.eql(
                    u8,
                    request.path,
                    "/admin/v1/torrent-remove",
                )))
        {
            return self.handleTorrentMutation(
                stream,
                service,
                principal,
                &request,
            );
        }
        if (request.method == .post and std.mem.eql(
            u8,
            request.path,
            "/admin/v1/accounting/adjust",
        )) {
            return self.handleAccountingAdjustment(
                stream,
                service,
                principal,
                &request,
            );
        }
        if (request.method == .post and std.mem.eql(
            u8,
            request.path,
            "/admin/v1/ratio-policy",
        )) {
            return self.handleRatioPolicyMutation(
                stream,
                service,
                principal,
                &request,
            );
        }
        if (request.method == .post and std.mem.eql(
            u8,
            request.path,
            "/admin/v1/user-limits",
        )) {
            return self.handlePrincipalLimitsMutation(
                stream,
                service,
                principal,
                &request,
            );
        }
        if (request.method == .post and std.mem.eql(
            u8,
            request.path,
            "/admin/v1/anomaly-policy",
        )) {
            return self.handleAnomalyPolicyMutation(
                stream,
                service,
                principal,
                &request,
            );
        }
        if (request.method == .post and std.mem.eql(
            u8,
            request.path,
            "/admin/v1/heuristic-policy",
        )) {
            return self.handleHeuristicPolicyMutation(
                stream,
                service,
                principal,
                &request,
            );
        }
        if (request.method == .post and std.mem.eql(
            u8,
            request.path,
            "/admin/v1/anomaly-kind-policy",
        )) {
            return self.handleAnomalyKindPolicyMutation(
                stream,
                service,
                principal,
                &request,
            );
        }
        if (request.method == .post and std.mem.eql(
            u8,
            request.path,
            "/admin/v1/anomalies",
        )) {
            return self.handleAnomalyMutation(
                stream,
                service,
                principal,
                &request,
            );
        }
        if (request.method == .post and std.mem.eql(
            u8,
            request.path,
            "/admin/v1/held-credits/restore",
        )) {
            return self.handleHeldCreditRestore(
                stream,
                service,
                principal,
                &request,
            );
        }
        if (request.method == .post and std.mem.eql(
            u8,
            request.path,
            "/admin/v1/hit-and-run",
        )) {
            return self.handleObligationMutation(
                stream,
                service,
                principal,
                &request,
            );
        }
        if (request.method == .post and std.mem.eql(
            u8,
            request.path,
            "/admin/v1/bonus",
        )) {
            return self.handleBonusMutation(
                stream,
                service,
                principal,
                &request,
            );
        }
        if (request.method == .post and std.mem.eql(
            u8,
            request.path,
            "/admin/v1/bonus-policy",
        )) {
            return self.handleBonusPolicyMutation(
                stream,
                service,
                principal,
                &request,
            );
        }
        if (request.method != .get)
            return self.sendManagementError(
                stream,
                "405 Method Not Allowed",
                "method_not_allowed",
            );

        if (@import("management/page.zig").Resource.fromPath(request.path)) |resource| {
            var body_buffer: [64 * 1024]u8 = undefined;
            const body = service.listPage(resource, request.page, &body_buffer) catch
                return self.sendManagementError(stream, "503 Service Unavailable", "query_failed");
            return self.sendHttp(stream, "200 OK", "application/json", body);
        }
        if (std.mem.eql(u8, request.path, "/admin/v1/whoami")) {
            var body_buffer: [512]u8 = undefined;
            const body = try std.fmt.bufPrint(
                &body_buffer,
                "{{\"ok\":true,\"admin\":{{\"id\":{d},\"name\":{f}}},\"token_id\":{d}}}",
                .{ principal.admin_id, std.json.fmt(principal.name(), .{}), principal.token_id },
            );
            return self.sendHttp(
                stream,
                "200 OK",
                "application/json",
                body,
            );
        }
        if (std.mem.eql(u8, request.path, "/admin/v1/ratio-policy")) {
            var body_buffer: [4096]u8 = undefined;
            const body = service.showRatioPolicy(
                null,
                &body_buffer,
            ) catch return self.sendManagementError(
                stream,
                "503 Service Unavailable",
                "query_failed",
            );
            return self.sendHttp(stream, "200 OK", "application/json", body);
        }
        if (std.mem.eql(u8, request.path, "/admin/v1/user-limits")) {
            var body_buffer: [4096]u8 = undefined;
            const body = service.showPrincipalLimits(
                null,
                &body_buffer,
            ) catch return self.sendManagementError(
                stream,
                "503 Service Unavailable",
                "query_failed",
            );
            return self.sendHttp(stream, "200 OK", "application/json", body);
        }
        if (std.mem.eql(u8, request.path, "/admin/v1/anomaly-policy")) {
            var body_buffer: [4096]u8 = undefined;
            const body = service.showAnomalyPolicy(&body_buffer) catch
                return self.sendManagementError(
                    stream,
                    "503 Service Unavailable",
                    "query_failed",
                );
            return self.sendHttp(stream, "200 OK", "application/json", body);
        }
        if (std.mem.eql(u8, request.path, "/admin/v1/heuristic-policy")) {
            var body_buffer: [32 * 1024]u8 = undefined;
            const body = service.showHeuristicPolicy(&body_buffer) catch
                return self.sendManagementError(
                    stream,
                    "503 Service Unavailable",
                    "query_failed",
                );
            return self.sendHttp(stream, "200 OK", "application/json", body);
        }
        const anomaly_prefix = "/admin/v1/anomalies/";
        if (std.mem.startsWith(u8, request.path, anomaly_prefix)) {
            const id = std.fmt.parseInt(
                i64,
                request.path[anomaly_prefix.len..],
                10,
            ) catch return self.sendManagementError(
                stream,
                "400 Bad Request",
                "invalid_anomaly_identifier",
            );
            var body_buffer: [16 * 1024]u8 = undefined;
            const body = service.showAnomaly(id, &body_buffer) catch |err|
                return switch (err) {
                    error.InvalidAnomalyIdentifier => self.sendManagementError(
                        stream,
                        "400 Bad Request",
                        "invalid_anomaly_identifier",
                    ),
                    error.AnomalyNotFound => self.sendManagementError(
                        stream,
                        "404 Not Found",
                        "anomaly_not_found",
                    ),
                    else => self.sendManagementError(
                        stream,
                        "503 Service Unavailable",
                        "query_failed",
                    ),
                };
            return self.sendHttp(stream, "200 OK", "application/json", body);
        }
        if (std.mem.eql(u8, request.path, "/admin/v1/bonus-policy")) {
            var body_buffer: [4096]u8 = undefined;
            const body = service.showBonusPolicy(&body_buffer) catch
                return self.sendManagementError(
                    stream,
                    "503 Service Unavailable",
                    "query_failed",
                );
            return self.sendHttp(stream, "200 OK", "application/json", body);
        }
        const ratio_user_prefix = "/admin/v1/ratio-policy/users/";
        if (std.mem.startsWith(u8, request.path, ratio_user_prefix)) {
            var identifier_buffer: [128]u8 = undefined;
            const identifier = decodeManagementPathSegment(
                request.path[ratio_user_prefix.len..],
                &identifier_buffer,
            ) catch return self.sendManagementError(
                stream,
                "400 Bad Request",
                "invalid_user_identifier",
            );
            var body_buffer: [4096]u8 = undefined;
            const body = service.showRatioPolicy(
                identifier,
                &body_buffer,
            ) catch |err| return switch (err) {
                error.InvalidUserIdentifier => self.sendManagementError(
                    stream,
                    "422 Unprocessable Entity",
                    "invalid_user_identifier",
                ),
                error.NamedObjectNotFound => self.sendManagementError(
                    stream,
                    "404 Not Found",
                    "user_not_found",
                ),
                else => self.sendManagementError(
                    stream,
                    "503 Service Unavailable",
                    "query_failed",
                ),
            };
            return self.sendHttp(stream, "200 OK", "application/json", body);
        }
        const limits_user_prefix = "/admin/v1/user-limits/users/";
        if (std.mem.startsWith(u8, request.path, limits_user_prefix)) {
            var identifier_buffer: [128]u8 = undefined;
            const identifier = decodeManagementPathSegment(
                request.path[limits_user_prefix.len..],
                &identifier_buffer,
            ) catch return self.sendManagementError(
                stream,
                "400 Bad Request",
                "invalid_user_identifier",
            );
            var body_buffer: [4096]u8 = undefined;
            const body = service.showPrincipalLimits(
                identifier,
                &body_buffer,
            ) catch |err| return switch (err) {
                error.InvalidUserIdentifier => self.sendManagementError(
                    stream,
                    "422 Unprocessable Entity",
                    "invalid_user_identifier",
                ),
                error.NamedObjectNotFound => self.sendManagementError(
                    stream,
                    "404 Not Found",
                    "user_not_found",
                ),
                else => self.sendManagementError(
                    stream,
                    "503 Service Unavailable",
                    "query_failed",
                ),
            };
            return self.sendHttp(stream, "200 OK", "application/json", body);
        }
        const bonus_user_prefix = "/admin/v1/bonus/users/";
        if (std.mem.startsWith(u8, request.path, bonus_user_prefix)) {
            var identifier_buffer: [128]u8 = undefined;
            const identifier = decodeManagementPathSegment(
                request.path[bonus_user_prefix.len..],
                &identifier_buffer,
            ) catch return self.sendManagementError(
                stream,
                "400 Bad Request",
                "invalid_user_identifier",
            );
            var body_buffer: [4096]u8 = undefined;
            const body = service.showBonus(
                identifier,
                &body_buffer,
            ) catch |err| return switch (err) {
                error.InvalidUserIdentifier => self.sendManagementError(
                    stream,
                    "422 Unprocessable Entity",
                    "invalid_user_identifier",
                ),
                error.NamedObjectNotFound => self.sendManagementError(
                    stream,
                    "404 Not Found",
                    "user_not_found",
                ),
                else => self.sendManagementError(
                    stream,
                    "503 Service Unavailable",
                    "query_failed",
                ),
            };
            return self.sendHttp(stream, "200 OK", "application/json", body);
        }
        const accounting_user_torrent_prefix =
            "/admin/v1/accounting/user-torrents/";
        if (std.mem.startsWith(
            u8,
            request.path,
            accounting_user_torrent_prefix,
        )) {
            const identifiers =
                request.path[accounting_user_torrent_prefix.len..];
            const separator = std.mem.findScalar(u8, identifiers, '/') orelse
                return self.sendManagementError(
                    stream,
                    "400 Bad Request",
                    "invalid_accounting_identifier",
                );
            if (separator == 0 or separator + 1 >= identifiers.len)
                return self.sendManagementError(
                    stream,
                    "400 Bad Request",
                    "invalid_accounting_identifier",
                );
            var user_buffer: [128]u8 = undefined;
            const user_identifier = decodeManagementPathSegment(
                identifiers[0..separator],
                &user_buffer,
            ) catch return self.sendManagementError(
                stream,
                "400 Bad Request",
                "invalid_accounting_identifier",
            );
            const torrent_identifier = identifiers[separator + 1 ..];
            var body_buffer: [16 * 1024]u8 = undefined;
            const body = service.showUserTorrentAccounting(
                user_identifier,
                torrent_identifier,
                &body_buffer,
            ) catch |err| return switch (err) {
                error.InvalidUserIdentifier,
                error.InvalidTorrentIdentifier,
                => self.sendManagementError(
                    stream,
                    "422 Unprocessable Entity",
                    "invalid_accounting_identifier",
                ),
                error.NamedObjectNotFound => self.sendManagementError(
                    stream,
                    "404 Not Found",
                    "accounting_subject_not_found",
                ),
                else => self.sendManagementError(
                    stream,
                    "503 Service Unavailable",
                    "query_failed",
                ),
            };
            return self.sendHttp(stream, "200 OK", "application/json", body);
        }
        const accounting_user_prefix = "/admin/v1/accounting/users/";
        if (std.mem.startsWith(u8, request.path, accounting_user_prefix)) {
            var identifier_buffer: [128]u8 = undefined;
            const identifier = decodeManagementPathSegment(
                request.path[accounting_user_prefix.len..],
                &identifier_buffer,
            ) catch return self.sendManagementError(
                stream,
                "400 Bad Request",
                "invalid_accounting_identifier",
            );
            var body_buffer: [16 * 1024]u8 = undefined;
            const body = service.showUserAccounting(
                identifier,
                &body_buffer,
            ) catch |err| return switch (err) {
                error.InvalidUserIdentifier => self.sendManagementError(
                    stream,
                    "422 Unprocessable Entity",
                    "invalid_user_identifier",
                ),
                error.NamedObjectNotFound => self.sendManagementError(
                    stream,
                    "404 Not Found",
                    "user_not_found",
                ),
                else => self.sendManagementError(
                    stream,
                    "503 Service Unavailable",
                    "query_failed",
                ),
            };
            return self.sendHttp(stream, "200 OK", "application/json", body);
        }
        const accounting_torrent_prefix =
            "/admin/v1/accounting/torrents/";
        if (std.mem.startsWith(
            u8,
            request.path,
            accounting_torrent_prefix,
        )) {
            const identifier =
                request.path[accounting_torrent_prefix.len..];
            var body_buffer: [16 * 1024]u8 = undefined;
            const body = service.showTorrentAccounting(
                identifier,
                &body_buffer,
            ) catch |err| return switch (err) {
                error.InvalidTorrentIdentifier => self.sendManagementError(
                    stream,
                    "422 Unprocessable Entity",
                    "invalid_torrent_identifier",
                ),
                error.NamedObjectNotFound => self.sendManagementError(
                    stream,
                    "404 Not Found",
                    "torrent_not_found",
                ),
                else => self.sendManagementError(
                    stream,
                    "503 Service Unavailable",
                    "query_failed",
                ),
            };
            return self.sendHttp(stream, "200 OK", "application/json", body);
        }
        if (std.mem.eql(
            u8,
            request.path,
            "/admin/v1/accounting/reconcile",
        )) {
            var body_buffer: [4096]u8 = undefined;
            const body = service.reconcileAccounting(
                if (self.accounting) |pipeline| pipeline.pendingApprox() else 0,
                &body_buffer,
            ) catch return self.sendManagementError(
                stream,
                "503 Service Unavailable",
                "query_failed",
            );
            return self.sendHttp(stream, "200 OK", "application/json", body);
        }
        if (std.mem.eql(u8, request.path, "/admin/v1/tls-status")) {
            var body_buffer: [1024]u8 = undefined;
            var writer: std.Io.Writer = .fixed(&body_buffer);
            try writer.writeAll("{\"ok\":true,\"tls\":");
            try self.writeTlsStatus(
                &writer,
                &self.tracker_certificate,
                if (self.config.tcpTransport() == .tls) self.config.tracker_tcp.tls else null,
            );
            try writer.writeAll(",\"management_tls\":");
            try self.writeTlsStatus(
                &writer,
                &self.management_certificate,
                if (self.config.management.remote_enabled) self.config.management.tls else null,
            );
            try writer.writeAll("}");
            const body = writer.buffered();
            return self.sendHttp(
                stream,
                "200 OK",
                "application/json",
                body,
            );
        }
        const torrent_show_prefix = "/admin/v1/torrents/";
        if (std.mem.startsWith(u8, request.path, torrent_show_prefix)) {
            const identifier = request.path[torrent_show_prefix.len..];
            if (identifier.len == 0)
                return self.sendManagementError(
                    stream,
                    "400 Bad Request",
                    "invalid_torrent_identifier",
                );
            var body_buffer: [16 * 1024]u8 = undefined;
            const body = service.showTorrent(
                identifier,
                &body_buffer,
            ) catch |err| return switch (err) {
                error.InvalidTorrentIdentifier => self.sendManagementError(
                    stream,
                    "422 Unprocessable Entity",
                    "invalid_torrent_identifier",
                ),
                error.NamedObjectNotFound => self.sendManagementError(
                    stream,
                    "404 Not Found",
                    "torrent_not_found",
                ),
                else => self.sendManagementError(
                    stream,
                    "503 Service Unavailable",
                    "query_failed",
                ),
            };
            return self.sendHttp(
                stream,
                "200 OK",
                "application/json",
                body,
            );
        }
        if (std.mem.eql(u8, request.path, "/admin/v1/health")) {
            const accounting_state = if (self.accounting) |pipeline|
                @tagName(pipeline.state())
            else
                "disabled";
            var health_buffer: [128]u8 = undefined;
            const health = try std.fmt.bufPrint(
                &health_buffer,
                "{{\"ok\":true,\"healthy\":{}," ++
                    "\"accounting\":\"{s}\"}}",
                .{ self.isHealthy(), accounting_state },
            );
            return self.sendHttp(
                stream,
                "200 OK",
                "application/json",
                health,
            );
        }
        if (std.mem.eql(u8, request.path, "/admin/v1/ready")) {
            const is_ready = self.isReady();
            return self.sendHttp(
                stream,
                if (is_ready) "200 OK" else "503 Service Unavailable",
                "application/json",
                if (is_ready)
                    "{\"ok\":true,\"ready\":true}"
                else
                    "{\"ok\":false,\"ready\":false}",
            );
        }
        if (std.mem.eql(u8, request.path, "/admin/v1/status")) {
            const sessions = self.store.session_count.load(.monotonic);
            const logical_counts = logicalPeerCounts(
                sessions,
                self.store.seed_count.load(.monotonic),
            );
            var logical_counts_buffer: [64]u8 = undefined;
            const logical_counts_json = try std.fmt.bufPrint(
                &logical_counts_buffer,
                "\"seeds\":{d},\"leechers\":{d}",
                .{ logical_counts.seeds, logical_counts.leechers },
            );
            const build_version = @import("version.zig");
            var body_buffer: [1536 + local_network.max_urls_json]u8 = undefined;
            const body = try std.fmt.bufPrint(
                &body_buffer,
                "{{\"ok\":true,\"version\":\"{s}\"," ++
                    // Constant build identity; contains no format braces.
                    "\"commit\":\"" ++ build_version.commit ++ "\"," ++
                    std.fmt.comptimePrint("\"config_format\":{d},\"storage_format\":{d},", .{
                        build_version.config_format,
                        build_version.storage_format,
                    }) ++
                    "\"uptime_seconds\":{d}," ++
                    "\"ready\":{s},\"transport\":\"{s}\"," ++
                    "\"network_mode\":\"{s}\",\"swarms\":{d}," ++
                    "\"peers\":{d},{s}," ++
                    "\"active_connections\":{d}," ++
                    "\"accounting\":{{\"enabled\":{s},\"state\":\"{s}\"," ++
                    "\"pending\":{d},\"committed\":{d}," ++
                    "\"queue_full\":{d},\"rejected\":{d}," ++
                    "\"unpersisted_stops\":{d}," ++
                    "\"incident_persist_failures\":{d}," ++
                    "\"commit_failures\":{d},\"batches\":{d}," ++
                    "\"last_batch_size\":{d}," ++
                    "\"last_commit_nanoseconds\":{d}," ++
                    "\"wal_bytes\":{d},\"checkpoints\":{d}," ++
                    "\"checkpoint_failures\":{d}," ++
                    "\"last_checkpoint_age_seconds\":{d}," ++
                    "\"evidence_pruned\":{d}," ++
                    "\"evidence_prune_failures\":{d}," ++
                    "\"last_evidence_prune_age_seconds\":{d}}}{f}}}",
                .{
                    @import("version.zig").string,
                    nowSeconds(self.io) -| self.started_at_seconds,
                    if (self.isReady()) "true" else "false",
                    @tagName(self.config.tcpTransport()),
                    @tagName(self.config.network.mode),
                    self.store.swarm_count.load(.monotonic),
                    sessions,
                    logical_counts_json,
                    self.active_connections.load(.monotonic),
                    if (self.accounting != null) "true" else "false",
                    if (self.accounting) |pipeline|
                        @tagName(pipeline.state())
                    else
                        "disabled",
                    if (self.accounting) |pipeline|
                        pipeline.pendingApprox()
                    else
                        0,
                    if (self.accounting) |pipeline|
                        pipeline.committed_total.load(.monotonic)
                    else
                        0,
                    if (self.accounting) |pipeline|
                        pipeline.queue_full_total.load(.monotonic)
                    else
                        0,
                    if (self.accounting) |pipeline|
                        pipeline.reservation_rejected_total.load(.monotonic)
                    else
                        0,
                    if (self.accounting) |pipeline|
                        pipeline.unpersisted_stops_total.load(.monotonic)
                    else
                        0,
                    if (self.accounting) |pipeline|
                        pipeline.incident_persist_failure_total.load(
                            .monotonic,
                        )
                    else
                        0,
                    if (self.accounting) |pipeline|
                        pipeline.commit_failure_total.load(.monotonic)
                    else
                        0,
                    if (self.accounting) |pipeline|
                        pipeline.batches_total.load(.monotonic)
                    else
                        0,
                    if (self.accounting) |pipeline|
                        pipeline.last_batch_size.load(.monotonic)
                    else
                        0,
                    if (self.accounting) |pipeline|
                        pipeline.last_commit_nanoseconds.load(.monotonic)
                    else
                        0,
                    if (self.accounting) |pipeline|
                        pipeline.wal_bytes.load(.monotonic)
                    else
                        0,
                    if (self.accounting) |pipeline|
                        pipeline.checkpoint_total.load(.monotonic)
                    else
                        0,
                    if (self.accounting) |pipeline|
                        pipeline.checkpoint_failure_total.load(.monotonic)
                    else
                        0,
                    if (self.accounting) |pipeline| blk: {
                        const last = pipeline.last_checkpoint_wall_seconds.load(
                            .acquire,
                        );
                        break :blk if (last <= 0)
                            0
                        else
                            @as(u64, @intCast(@max(
                                realNowSeconds(self.io) - last,
                                0,
                            )));
                    } else 0,
                    if (self.accounting) |pipeline|
                        pipeline.evidence_pruned_total.load(.monotonic)
                    else
                        0,
                    if (self.accounting) |pipeline|
                        pipeline.evidence_prune_failure_total.load(.monotonic)
                    else
                        0,
                    if (self.accounting) |pipeline| blk: {
                        const last =
                            pipeline.last_evidence_prune_wall_seconds.load(
                                .acquire,
                            );
                        break :blk if (last <= 0)
                            0
                        else
                            @as(u64, @intCast(@max(
                                realNowSeconds(self.io) - last,
                                0,
                            )));
                    } else 0,
                    local_network.UrlsField{ .manager = self.local_network },
                },
            );
            return self.sendHttp(
                stream,
                "200 OK",
                "application/json",
                body,
            );
        }
        if (std.mem.eql(u8, request.path, "/admin/v1/metrics")) {
            const sessions = self.store.session_count.load(.monotonic);
            var body_buffer: [16 * 1024]u8 = undefined;
            const body = try self.metrics.render(&body_buffer, .{
                .uptime_seconds = nowSeconds(self.io) -| self.started_at_seconds,
                .swarms = self.store.swarm_count.load(.monotonic),
                .peers = sessions,
                .seeds = @min(
                    self.store.seed_count.load(.monotonic),
                    sessions,
                ),
                .active_connections = self.active_connections.load(.monotonic),
                .active_tls_handshakes = self.active_tls_handshakes.load(
                    .monotonic,
                ),
                .active_full_scrapes = self.active_full_scrapes.load(.monotonic),
                .max_swarms = self.config.tracker.max_swarms,
                .max_peers = self.config.tracker.max_peers,
                .max_sessions = self.config.tracker.max_sessions,
                .max_connections = self.config.network.max_connections,
                .max_tls_handshakes = if (self.config.tracker_tcp.tls) |tls_config|
                    tls_config.max_concurrent_handshakes
                else
                    0,
                .max_peers_per_swarm = self.config.tracker.max_peers_per_swarm,
                .max_sessions_per_swarm = self.config.tracker.max_sessions_per_swarm,
                .max_endpoints_per_session = self.config.tracker.max_endpoints_per_session,
                .max_full_scrapes = self.config.tracker.full_scrape.max_concurrent,
                .tcp_workers = self.config.network.tcp_workers,
                .udp_workers = self.config.udp.workers,
                .ready = self.isReady(),
                .accounting_enabled = self.accounting != null,
                .accounting_healthy = self.accounting == null or
                    self.accounting.?.isHealthy(),
                .accounting_pending = if (self.accounting) |pipeline|
                    pipeline.pendingApprox()
                else
                    0,
                .accounting_queue_capacity = if (self.accounting) |pipeline|
                    pipeline.queueCapacity()
                else
                    0,
                .accounting_committed = if (self.accounting) |pipeline|
                    pipeline.committed_total.load(.monotonic)
                else
                    0,
                .accounting_queue_full = if (self.accounting) |pipeline|
                    pipeline.queue_full_total.load(.monotonic)
                else
                    0,
                .accounting_rejected = if (self.accounting) |pipeline|
                    pipeline.reservation_rejected_total.load(.monotonic)
                else
                    0,
                .accounting_unpersisted_stops = if (self.accounting) |pipeline|
                    pipeline.unpersisted_stops_total.load(.monotonic)
                else
                    0,
                .accounting_incident_persist_failures = if (self.accounting) |pipeline|
                    pipeline.incident_persist_failure_total.load(.monotonic)
                else
                    0,
                .accounting_commit_failures = if (self.accounting) |pipeline|
                    pipeline.commit_failure_total.load(.monotonic)
                else
                    0,
                .accounting_batches = if (self.accounting) |pipeline|
                    pipeline.batches_total.load(.monotonic)
                else
                    0,
                .accounting_last_batch_size = if (self.accounting) |pipeline|
                    pipeline.last_batch_size.load(.monotonic)
                else
                    0,
                .accounting_last_commit_nanoseconds = if (self.accounting) |pipeline|
                    pipeline.last_commit_nanoseconds.load(.monotonic)
                else
                    0,
                .accounting_last_commit_age_seconds = if (self.accounting) |pipeline| blk: {
                    const last = pipeline.last_commit_wall_seconds.load(
                        .acquire,
                    );
                    break :blk if (last <= 0)
                        0
                    else
                        @intCast(@max(
                            realNowSeconds(self.io) - last,
                            0,
                        ));
                } else 0,
                .accounting_wal_bytes = if (self.accounting) |pipeline|
                    pipeline.wal_bytes.load(.monotonic)
                else
                    0,
                .accounting_checkpoints = if (self.accounting) |pipeline|
                    pipeline.checkpoint_total.load(.monotonic)
                else
                    0,
                .accounting_checkpoint_failures = if (self.accounting) |pipeline|
                    pipeline.checkpoint_failure_total.load(.monotonic)
                else
                    0,
                .accounting_last_checkpoint_age_seconds = if (self.accounting) |pipeline| blk: {
                    const last = pipeline.last_checkpoint_wall_seconds.load(
                        .acquire,
                    );
                    break :blk if (last <= 0)
                        0
                    else
                        @intCast(@max(
                            realNowSeconds(self.io) - last,
                            0,
                        ));
                } else 0,
                .accounting_evidence_pruned = if (self.accounting) |pipeline|
                    pipeline.evidence_pruned_total.load(.monotonic)
                else
                    0,
                .accounting_evidence_prune_failures = if (self.accounting) |pipeline|
                    pipeline.evidence_prune_failure_total.load(.monotonic)
                else
                    0,
                .accounting_history_pruned = if (self.accounting) |pipeline|
                    pipeline.history_pruned_total.load(.monotonic)
                else
                    0,
                .accounting_last_evidence_prune_age_seconds = if (self.accounting) |pipeline| blk: {
                    const last =
                        pipeline.last_evidence_prune_wall_seconds.load(
                            .acquire,
                        );
                    break :blk if (last <= 0)
                        0
                    else
                        @intCast(@max(
                            realNowSeconds(self.io) - last,
                            0,
                        ));
                } else 0,
                .reachability_enabled = self.reachability != null,
                .reachability_workers = if (self.reachability) |manager|
                    manager.probe_workers
                else
                    0,
                .reachability_queue_depth = if (self.reachability) |manager|
                    manager.pendingApprox()
                else
                    0,
                .reachability_queue_capacity = if (self.reachability) |manager|
                    manager.queues.len *
                        self.config.reachability.queue_capacity_per_worker
                else
                    0,
                .reachability_attempted = if (self.reachability) |manager|
                    manager.attempted_total.load(.monotonic)
                else
                    0,
                .reachability_succeeded = if (self.reachability) |manager|
                    manager.succeeded_total.load(.monotonic)
                else
                    0,
                .reachability_failed = if (self.reachability) |manager|
                    manager.failed_total.load(.monotonic)
                else
                    0,
                .reachability_queue_full = if (self.reachability) |manager|
                    manager.queue_full_total.load(.monotonic)
                else
                    0,
                .reachability_prefix_limited = if (self.reachability) |manager|
                    manager.prefix_limited_total.load(.monotonic)
                else
                    0,
                .reachability_evidence_failures = if (self.reachability) |manager|
                    manager.evidence_failure_total.load(.monotonic)
                else
                    0,
                .management_remote_enabled = self.config.management.remote_enabled,
                .management_active_connections = self.active_management_connections.load(.monotonic),
                .management_active_tls_handshakes = self.active_management_tls_handshakes.load(.monotonic),
                .management_max_connections = if (self.config.management.remote_enabled)
                    self.config.management.max_connections
                else
                    0,
                .management_max_tls_handshakes = if (self.config.management.remote_enabled)
                    @min(
                        @as(
                            usize,
                            self.config.management.workers,
                        ),
                        self.config.management.tls.?
                            .max_concurrent_handshakes,
                    )
                else
                    0,
                .tracker_certificate_expires_at = if (self.tracker_certificate.lifetime(self.io)) |life| life.ends else null,
                .management_certificate_expires_at = if (self.management_certificate.lifetime(self.io)) |life| life.ends else null,
                .management_workers = if (self.config.management.remote_enabled)
                    self.config.management.workers
                else
                    0,
            });
            return self.sendHttp(
                stream,
                "200 OK",
                "text/plain; version=0.0.4",
                body,
            );
        }
        return self.sendManagementError(
            stream,
            "404 Not Found",
            "not_found",
        );
    }

    fn handleAccessPolicyMutation(
        self: *Server,
        stream: *transport.Stream,
        service: *management_service.Service,
        principal: management_service.AdminPrincipal,
        request: *const management_protocol.Request,
    ) !void {
        const request_id = request.idempotency_key orelse
            return self.sendManagementError(
                stream,
                "428 Precondition Required",
                "idempotency_key_required",
            );
        var request_digest: [32]u8 = undefined;
        var request_hasher = std.crypto.hash.sha2.Sha256.init(.{});
        request_hasher.update("POST\x00");
        request_hasher.update(request.path);
        request_hasher.update("\x00");
        request_hasher.update(request.body);
        request_hasher.final(&request_digest);

        var response = if (std.mem.eql(
            u8,
            request.path,
            "/admin/v1/bans",
        )) add_ban: {
            const Body = struct {
                subject_type: management_service.BanSubjectType,
                subject: []const u8,
                reason: []const u8,
                expires_in_seconds: ?u64 = null,
            };
            const parsed = std.json.parseFromSlice(
                Body,
                self.allocator,
                request.body,
                .{
                    .ignore_unknown_fields = false,
                    .duplicate_field_behavior = .@"error",
                },
            ) catch return self.sendManagementError(
                stream,
                "400 Bad Request",
                "invalid_json",
            );
            defer parsed.deinit();
            break :add_ban service.addBan(
                principal,
                request_id,
                request_digest,
                parsed.value.subject_type,
                parsed.value.subject,
                parsed.value.reason,
                parsed.value.expires_in_seconds,
                realNowSeconds(self.io),
            ) catch |err| return self.sendAccessPolicyMutationError(
                stream,
                err,
            );
        } else if (std.mem.eql(
            u8,
            request.path,
            "/admin/v1/ban-remove",
        )) remove_ban: {
            const Body = struct { ban_id: u64 };
            const parsed = std.json.parseFromSlice(
                Body,
                self.allocator,
                request.body,
                .{
                    .ignore_unknown_fields = false,
                    .duplicate_field_behavior = .@"error",
                },
            ) catch return self.sendManagementError(
                stream,
                "400 Bad Request",
                "invalid_json",
            );
            defer parsed.deinit();
            break :remove_ban service.removeBan(
                principal,
                request_id,
                request_digest,
                parsed.value.ban_id,
                realNowSeconds(self.io),
            ) catch |err| return self.sendAccessPolicyMutationError(
                stream,
                err,
            );
        } else if (std.mem.eql(
            u8,
            request.path,
            "/admin/v1/client-rules",
        )) add_rule: {
            const Body = struct {
                action: management_service.ClientRuleAction,
                peer_id_prefix: ?[]const u8 = null,
                user_agent_pattern: ?[]const u8 = null,
                reason: []const u8,
                expires_in_seconds: ?u64 = null,
            };
            const parsed = std.json.parseFromSlice(
                Body,
                self.allocator,
                request.body,
                .{
                    .ignore_unknown_fields = false,
                    .duplicate_field_behavior = .@"error",
                },
            ) catch return self.sendManagementError(
                stream,
                "400 Bad Request",
                "invalid_json",
            );
            defer parsed.deinit();
            break :add_rule service.addClientRule(
                principal,
                request_id,
                request_digest,
                parsed.value.action,
                parsed.value.peer_id_prefix,
                parsed.value.user_agent_pattern,
                parsed.value.reason,
                parsed.value.expires_in_seconds,
                realNowSeconds(self.io),
            ) catch |err| return self.sendAccessPolicyMutationError(
                stream,
                err,
            );
        } else remove_rule: {
            const Body = struct { rule_id: u64 };
            const parsed = std.json.parseFromSlice(
                Body,
                self.allocator,
                request.body,
                .{
                    .ignore_unknown_fields = false,
                    .duplicate_field_behavior = .@"error",
                },
            ) catch return self.sendManagementError(
                stream,
                "400 Bad Request",
                "invalid_json",
            );
            defer parsed.deinit();
            break :remove_rule service.removeClientRule(
                principal,
                request_id,
                request_digest,
                parsed.value.rule_id,
                realNowSeconds(self.io),
            ) catch |err| return self.sendAccessPolicyMutationError(
                stream,
                err,
            );
        };
        defer response.deinit();
        return self.publishAndSendMutation(stream, &response);
    }

    fn handleServiceAction(
        self: *Server,
        stream: *transport.Stream,
        service: *management_service.Service,
        principal: management_service.AdminPrincipal,
        request: *const management_protocol.Request,
    ) !void {
        const request_id = request.idempotency_key orelse
            return self.sendManagementError(
                stream,
                "428 Precondition Required",
                "idempotency_key_required",
            );
        if (!std.mem.eql(
            u8,
            std.mem.trim(u8, request.body, " \t\r\n"),
            "{}",
        ))
            return self.sendManagementError(
                stream,
                "400 Bad Request",
                "invalid_json",
            );
        const action: management_service.ServiceAction =
            if (std.mem.eql(
                u8,
                request.path,
                "/admin/v1/shutdown",
            ))
                .shutdown
            else
                .reload;
        if (action == .reload)
            self.publishControlState() catch
                return self.sendManagementError(
                    stream,
                    "503 Service Unavailable",
                    "reload_failed",
                );
        var request_digest: [32]u8 = undefined;
        var request_hasher = std.crypto.hash.sha2.Sha256.init(.{});
        request_hasher.update("POST\x00");
        request_hasher.update(request.path);
        request_hasher.update("\x00");
        request_hasher.update(request.body);
        request_hasher.final(&request_digest);
        var response = service.recordServiceAction(
            principal,
            request_id,
            request_digest,
            action,
            realNowSeconds(self.io),
        ) catch |err| return switch (err) {
            error.IdempotencyConflict => self.sendManagementError(
                stream,
                "409 Conflict",
                "idempotency_conflict",
            ),
            error.InvalidIdempotencyKey => self.sendManagementError(
                stream,
                "422 Unprocessable Entity",
                "invalid_idempotency_key",
            ),
            else => self.sendManagementError(
                stream,
                "503 Service Unavailable",
                "service_action_failed",
            ),
        };
        defer response.deinit();
        try self.sendHttp(
            stream,
            if (action == .shutdown) "202 Accepted" else "200 OK",
            "application/json",
            response.json,
        );
        if (action == .shutdown)
            self.stopping.store(true, .release);
    }

    fn handleTorrentMutation(
        self: *Server,
        stream: *transport.Stream,
        service: *management_service.Service,
        principal: management_service.AdminPrincipal,
        request: *const management_protocol.Request,
    ) !void {
        const request_id = request.idempotency_key orelse
            return self.sendManagementError(
                stream,
                "428 Precondition Required",
                "idempotency_key_required",
            );
        var request_digest: [32]u8 = undefined;
        var request_hasher = std.crypto.hash.sha2.Sha256.init(.{});
        request_hasher.update("POST\x00");
        request_hasher.update(request.path);
        request_hasher.update("\x00");
        request_hasher.update(request.body);
        request_hasher.final(&request_digest);

        if (std.mem.eql(u8, request.path, "/admin/v1/torrents")) {
            const Body = struct {
                info_hash: []const u8,
                size_bytes: u64,
                access: management_service.TorrentAccess,
            };
            const parsed = std.json.parseFromSlice(
                Body,
                self.allocator,
                request.body,
                .{
                    .ignore_unknown_fields = false,
                    .duplicate_field_behavior = .@"error",
                },
            ) catch return self.sendManagementError(
                stream,
                "400 Bad Request",
                "invalid_json",
            );
            defer parsed.deinit();
            var response = service.addTorrent(
                principal,
                request_id,
                request_digest,
                parsed.value.info_hash,
                parsed.value.size_bytes,
                parsed.value.access,
                realNowSeconds(self.io),
            ) catch |err| return self.sendTorrentMutationError(stream, err);
            defer response.deinit();
            return self.publishAndSendMutation(stream, &response);
        }
        if (std.mem.eql(u8, request.path, "/admin/v1/torrent-access")) {
            const Body = struct {
                info_hash: []const u8,
                access: management_service.TorrentAccess,
            };
            const parsed = std.json.parseFromSlice(
                Body,
                self.allocator,
                request.body,
                .{
                    .ignore_unknown_fields = false,
                    .duplicate_field_behavior = .@"error",
                },
            ) catch return self.sendManagementError(
                stream,
                "400 Bad Request",
                "invalid_json",
            );
            defer parsed.deinit();
            var response = service.setTorrentAccess(
                principal,
                request_id,
                request_digest,
                parsed.value.info_hash,
                parsed.value.access,
                realNowSeconds(self.io),
            ) catch |err| return self.sendTorrentMutationError(stream, err);
            defer response.deinit();
            return self.publishAndSendMutation(stream, &response);
        }
        if (std.mem.eql(u8, request.path, "/admin/v1/torrent-remove")) {
            const Body = struct { identifier: []const u8 };
            const parsed = std.json.parseFromSlice(
                Body,
                self.allocator,
                request.body,
                .{
                    .ignore_unknown_fields = false,
                    .duplicate_field_behavior = .@"error",
                },
            ) catch return self.sendManagementError(
                stream,
                "400 Bad Request",
                "invalid_json",
            );
            defer parsed.deinit();
            var response = service.removeTorrent(
                principal,
                request_id,
                request_digest,
                parsed.value.identifier,
                realNowSeconds(self.io),
            ) catch |err| return self.sendTorrentMutationError(stream, err);
            defer response.deinit();
            return self.publishAndSendMutation(stream, &response);
        }
        if (std.mem.eql(u8, request.path, "/admin/v1/torrent-groups")) {
            const Body = struct {
                info_hash: []const u8,
                group: []const u8,
                action: management_service.MembershipAction,
            };
            const parsed = std.json.parseFromSlice(
                Body,
                self.allocator,
                request.body,
                .{
                    .ignore_unknown_fields = false,
                    .duplicate_field_behavior = .@"error",
                },
            ) catch return self.sendManagementError(
                stream,
                "400 Bad Request",
                "invalid_json",
            );
            defer parsed.deinit();
            var response = service.setTorrentGroup(
                principal,
                request_id,
                request_digest,
                parsed.value.info_hash,
                parsed.value.group,
                parsed.value.action,
                realNowSeconds(self.io),
            ) catch |err| return self.sendTorrentMutationError(stream, err);
            defer response.deinit();
            return self.publishAndSendMutation(stream, &response);
        }
        if (std.mem.eql(
            u8,
            request.path,
            "/admin/v1/torrent-seed-policy",
        )) {
            const Body = struct {
                info_hash: []const u8,
                required_seed_seconds: u64,
                minimum_ratio_bp: u32,
                completion_grace_seconds: u64,
                deadline_seconds: u64,
                allowed_active_violations: u32,
            };
            const parsed = std.json.parseFromSlice(
                Body,
                self.allocator,
                request.body,
                .{
                    .ignore_unknown_fields = false,
                    .duplicate_field_behavior = .@"error",
                },
            ) catch return self.sendManagementError(
                stream,
                "400 Bad Request",
                "invalid_json",
            );
            defer parsed.deinit();
            var response = service.setTorrentSeedPolicy(
                principal,
                request_id,
                request_digest,
                parsed.value.info_hash,
                parsed.value.required_seed_seconds,
                parsed.value.minimum_ratio_bp,
                parsed.value.completion_grace_seconds,
                parsed.value.deadline_seconds,
                parsed.value.allowed_active_violations,
                realNowSeconds(self.io),
            ) catch |err| return self.sendTorrentMutationError(stream, err);
            defer response.deinit();
            return self.publishAndSendMutation(stream, &response);
        }

        const Body = struct {
            info_hash: []const u8,
            upload_bp: u32,
            download_bp: u32,
        };
        const parsed = std.json.parseFromSlice(
            Body,
            self.allocator,
            request.body,
            .{
                .ignore_unknown_fields = false,
                .duplicate_field_behavior = .@"error",
            },
        ) catch return self.sendManagementError(
            stream,
            "400 Bad Request",
            "invalid_json",
        );
        defer parsed.deinit();
        var response = service.setTorrentMultipliers(
            principal,
            request_id,
            request_digest,
            parsed.value.info_hash,
            parsed.value.upload_bp,
            parsed.value.download_bp,
            realNowSeconds(self.io),
        ) catch |err| return self.sendTorrentMutationError(stream, err);
        defer response.deinit();
        return self.publishAndSendMutation(stream, &response);
    }

    fn handleAccountingAdjustment(
        self: *Server,
        stream: *transport.Stream,
        service: *management_service.Service,
        principal: management_service.AdminPrincipal,
        request: *const management_protocol.Request,
    ) !void {
        const request_id = request.idempotency_key orelse
            return self.sendManagementError(
                stream,
                "428 Precondition Required",
                "idempotency_key_required",
            );
        var request_digest: [32]u8 = undefined;
        var request_hasher = std.crypto.hash.sha2.Sha256.init(.{});
        request_hasher.update("POST\x00");
        request_hasher.update(request.path);
        request_hasher.update("\x00");
        request_hasher.update(request.body);
        request_hasher.final(&request_digest);
        const Body = struct {
            user: []const u8,
            torrent: ?[]const u8 = null,
            upload_credit_delta: i64 = 0,
            download_charge_delta: i64 = 0,
            reason: []const u8,
        };
        const parsed = std.json.parseFromSlice(
            Body,
            self.allocator,
            request.body,
            .{
                .ignore_unknown_fields = false,
                .duplicate_field_behavior = .@"error",
            },
        ) catch return self.sendManagementError(
            stream,
            "400 Bad Request",
            "invalid_json",
        );
        defer parsed.deinit();
        var response = service.adjustUserAccounting(
            principal,
            request_id,
            request_digest,
            parsed.value.user,
            parsed.value.torrent,
            parsed.value.upload_credit_delta,
            parsed.value.download_charge_delta,
            parsed.value.reason,
            realNowSeconds(self.io),
        ) catch |err| return switch (err) {
            error.IdempotencyConflict => self.sendManagementError(
                stream,
                "409 Conflict",
                "idempotency_conflict",
            ),
            error.InvalidUserIdentifier,
            error.InvalidTorrentIdentifier,
            error.EmptyAdjustment,
            error.InvalidReason,
            => self.sendManagementError(
                stream,
                "422 Unprocessable Entity",
                "invalid_accounting_adjustment",
            ),
            error.NamedObjectNotFound => self.sendManagementError(
                stream,
                "404 Not Found",
                "accounting_subject_not_found",
            ),
            error.DatabaseConstraintOrWriteFailed => self.sendManagementError(
                stream,
                "409 Conflict",
                "accounting_total_would_be_negative_or_overflow",
            ),
            else => self.sendManagementError(
                stream,
                "503 Service Unavailable",
                "mutation_failed",
            ),
        };
        defer response.deinit();
        return self.publishAndSendMutation(stream, &response);
    }

    fn handleRatioPolicyMutation(
        self: *Server,
        stream: *transport.Stream,
        service: *management_service.Service,
        principal: management_service.AdminPrincipal,
        request: *const management_protocol.Request,
    ) !void {
        const request_id = request.idempotency_key orelse
            return self.sendManagementError(
                stream,
                "428 Precondition Required",
                "idempotency_key_required",
            );
        var request_digest: [32]u8 = undefined;
        var request_hasher = std.crypto.hash.sha2.Sha256.init(.{});
        request_hasher.update("POST\x00");
        request_hasher.update(request.path);
        request_hasher.update("\x00");
        request_hasher.update(request.body);
        request_hasher.final(&request_digest);
        const Body = struct {
            user: ?[]const u8 = null,
            minimum_ratio_bp: u32,
            download_grace_bytes: u64,
            account_age_grace_seconds: u64,
            maximum_hit_and_runs: u32,
            restriction_seconds: ?u64 = null,
            seed_only_recovery: bool = true,
        };
        const parsed = std.json.parseFromSlice(
            Body,
            self.allocator,
            request.body,
            .{
                .ignore_unknown_fields = false,
                .duplicate_field_behavior = .@"error",
            },
        ) catch return self.sendManagementError(
            stream,
            "400 Bad Request",
            "invalid_json",
        );
        defer parsed.deinit();
        var response = service.setRatioPolicy(
            principal,
            request_id,
            request_digest,
            parsed.value.user,
            parsed.value.minimum_ratio_bp,
            parsed.value.download_grace_bytes,
            parsed.value.account_age_grace_seconds,
            parsed.value.maximum_hit_and_runs,
            parsed.value.restriction_seconds,
            parsed.value.seed_only_recovery,
            realNowSeconds(self.io),
        ) catch |err| return switch (err) {
            error.IdempotencyConflict => self.sendManagementError(
                stream,
                "409 Conflict",
                "idempotency_conflict",
            ),
            error.InvalidUserIdentifier,
            error.InvalidRatioPolicy,
            => self.sendManagementError(
                stream,
                "422 Unprocessable Entity",
                "invalid_ratio_policy",
            ),
            error.NamedObjectNotFound => self.sendManagementError(
                stream,
                "404 Not Found",
                "user_not_found",
            ),
            else => self.sendManagementError(
                stream,
                "503 Service Unavailable",
                "mutation_failed",
            ),
        };
        defer response.deinit();
        return self.publishAndSendMutation(stream, &response);
    }

    fn handlePrincipalLimitsMutation(
        self: *Server,
        stream: *transport.Stream,
        service: *management_service.Service,
        principal: management_service.AdminPrincipal,
        request: *const management_protocol.Request,
    ) !void {
        const request_id = request.idempotency_key orelse
            return self.sendManagementError(
                stream,
                "428 Precondition Required",
                "idempotency_key_required",
            );
        var request_digest: [32]u8 = undefined;
        var request_hasher = std.crypto.hash.sha2.Sha256.init(.{});
        request_hasher.update("POST\x00");
        request_hasher.update(request.path);
        request_hasher.update("\x00");
        request_hasher.update(request.body);
        request_hasher.final(&request_digest);
        const Action = enum { set, clear };
        const Body = struct {
            action: Action,
            user: ?[]const u8 = null,
            max_sessions: ?u32 = null,
            max_leech_torrents: ?u32 = null,
            max_seed_torrents: ?u32 = null,
            max_sessions_per_torrent: ?u32 = null,
            max_source_prefixes: ?u32 = null,
            requests_per_second: ?u32 = null,
            request_burst: ?u32 = null,
            minimum_announce_interval_seconds: ?u32 = null,
        };
        const parsed = std.json.parseFromSlice(
            Body,
            self.allocator,
            request.body,
            .{
                .ignore_unknown_fields = false,
                .duplicate_field_behavior = .@"error",
            },
        ) catch return self.sendManagementError(
            stream,
            "400 Bad Request",
            "invalid_json",
        );
        defer parsed.deinit();
        var response = switch (parsed.value.action) {
            .clear => service.clearPrincipalLimits(
                principal,
                request_id,
                request_digest,
                parsed.value.user orelse
                    return self.sendManagementError(
                        stream,
                        "422 Unprocessable Entity",
                        "user_required",
                    ),
                realNowSeconds(self.io),
            ),
            .set => service.setPrincipalLimits(
                principal,
                request_id,
                request_digest,
                parsed.value.user,
                .{
                    .max_sessions = parsed.value.max_sessions orelse
                        return self.sendManagementError(
                            stream,
                            "422 Unprocessable Entity",
                            "complete_limit_policy_required",
                        ),
                    .max_leech_torrents = parsed.value.max_leech_torrents orelse
                        return self.sendManagementError(
                            stream,
                            "422 Unprocessable Entity",
                            "complete_limit_policy_required",
                        ),
                    .max_seed_torrents = parsed.value.max_seed_torrents orelse
                        return self.sendManagementError(
                            stream,
                            "422 Unprocessable Entity",
                            "complete_limit_policy_required",
                        ),
                    .max_sessions_per_torrent = parsed.value.max_sessions_per_torrent orelse
                        return self.sendManagementError(
                            stream,
                            "422 Unprocessable Entity",
                            "complete_limit_policy_required",
                        ),
                    .max_source_prefixes = parsed.value.max_source_prefixes orelse
                        return self.sendManagementError(
                            stream,
                            "422 Unprocessable Entity",
                            "complete_limit_policy_required",
                        ),
                    .requests_per_second = parsed.value.requests_per_second orelse
                        return self.sendManagementError(
                            stream,
                            "422 Unprocessable Entity",
                            "complete_limit_policy_required",
                        ),
                    .request_burst = parsed.value.request_burst orelse
                        return self.sendManagementError(
                            stream,
                            "422 Unprocessable Entity",
                            "complete_limit_policy_required",
                        ),
                    .minimum_announce_interval_seconds = parsed.value.minimum_announce_interval_seconds orelse
                        return self.sendManagementError(
                            stream,
                            "422 Unprocessable Entity",
                            "complete_limit_policy_required",
                        ),
                },
                realNowSeconds(self.io),
            ),
        } catch |err| return switch (err) {
            error.IdempotencyConflict => self.sendManagementError(
                stream,
                "409 Conflict",
                "idempotency_conflict",
            ),
            error.InvalidUserIdentifier,
            error.InvalidPrincipalLimits,
            => self.sendManagementError(
                stream,
                "422 Unprocessable Entity",
                "invalid_principal_limits",
            ),
            error.NamedObjectNotFound => self.sendManagementError(
                stream,
                "404 Not Found",
                "user_not_found",
            ),
            else => self.sendManagementError(
                stream,
                "503 Service Unavailable",
                "mutation_failed",
            ),
        };
        defer response.deinit();
        return self.publishAndSendMutation(stream, &response);
    }

    fn handleAnomalyPolicyMutation(
        self: *Server,
        stream: *transport.Stream,
        service: *management_service.Service,
        principal: management_service.AdminPrincipal,
        request: *const management_protocol.Request,
    ) !void {
        const request_id = request.idempotency_key orelse
            return self.sendManagementError(
                stream,
                "428 Precondition Required",
                "idempotency_key_required",
            );
        var request_digest: [32]u8 = undefined;
        var request_hasher = std.crypto.hash.sha2.Sha256.init(.{});
        request_hasher.update("POST\x00");
        request_hasher.update(request.path);
        request_hasher.update("\x00");
        request_hasher.update(request.body);
        request_hasher.final(&request_digest);
        const Body = struct {
            maximum_upload_bytes_per_second: u64,
            maximum_download_bytes_per_second: u64,
            large_baseline_bytes: u64,
            identity_window_seconds: u32,
            maximum_keys_per_peer: u32,
            maximum_sources_per_credential: u32,
            retention_seconds: u32,
        };
        const parsed = std.json.parseFromSlice(
            Body,
            self.allocator,
            request.body,
            .{
                .ignore_unknown_fields = false,
                .duplicate_field_behavior = .@"error",
            },
        ) catch return self.sendManagementError(
            stream,
            "400 Bad Request",
            "invalid_json",
        );
        defer parsed.deinit();
        var response = service.setAnomalyPolicy(
            principal,
            request_id,
            request_digest,
            .{
                .maximum_upload_bytes_per_second = parsed.value.maximum_upload_bytes_per_second,
                .maximum_download_bytes_per_second = parsed.value.maximum_download_bytes_per_second,
                .large_baseline_bytes = parsed.value.large_baseline_bytes,
                .identity_window_seconds = parsed.value.identity_window_seconds,
                .maximum_keys_per_peer = parsed.value.maximum_keys_per_peer,
                .maximum_sources_per_credential = parsed.value.maximum_sources_per_credential,
                .retention_seconds = parsed.value.retention_seconds,
            },
            realNowSeconds(self.io),
        ) catch |err| return switch (err) {
            error.IdempotencyConflict => self.sendManagementError(
                stream,
                "409 Conflict",
                "idempotency_conflict",
            ),
            error.InvalidAnomalyPolicy => self.sendManagementError(
                stream,
                "422 Unprocessable Entity",
                "invalid_anomaly_policy",
            ),
            else => self.sendManagementError(
                stream,
                "503 Service Unavailable",
                "mutation_failed",
            ),
        };
        defer response.deinit();
        return self.publishAndSendMutation(stream, &response);
    }

    fn handleHeuristicPolicyMutation(
        self: *Server,
        stream: *transport.Stream,
        service: *management_service.Service,
        principal: management_service.AdminPrincipal,
        request: *const management_protocol.Request,
    ) !void {
        const request_id = request.idempotency_key orelse
            return self.sendManagementError(
                stream,
                "428 Precondition Required",
                "idempotency_key_required",
            );
        var request_digest: [32]u8 = undefined;
        var request_hasher = std.crypto.hash.sha2.Sha256.init(.{});
        request_hasher.update("POST\x00");
        request_hasher.update(request.path);
        request_hasher.update("\x00");
        request_hasher.update(request.body);
        request_hasher.final(&request_digest);
        const Body = management_service.HeuristicResponsePolicy;
        const parsed = std.json.parseFromSlice(
            Body,
            self.allocator,
            request.body,
            .{
                .ignore_unknown_fields = false,
                .duplicate_field_behavior = .@"error",
            },
        ) catch return self.sendManagementError(
            stream,
            "400 Bad Request",
            "invalid_json",
        );
        defer parsed.deinit();
        var response = service.setHeuristicPolicy(
            principal,
            request_id,
            request_digest,
            parsed.value,
            realNowSeconds(self.io),
        ) catch |err| return switch (err) {
            error.IdempotencyConflict => self.sendManagementError(
                stream,
                "409 Conflict",
                "idempotency_conflict",
            ),
            error.InvalidHeuristicPolicy => self.sendManagementError(
                stream,
                "422 Unprocessable Entity",
                "invalid_heuristic_policy",
            ),
            else => self.sendManagementError(
                stream,
                "503 Service Unavailable",
                "mutation_failed",
            ),
        };
        defer response.deinit();
        return self.publishAndSendMutation(stream, &response);
    }

    fn handleAnomalyKindPolicyMutation(
        self: *Server,
        stream: *transport.Stream,
        service: *management_service.Service,
        principal: management_service.AdminPrincipal,
        request: *const management_protocol.Request,
    ) !void {
        const request_id = request.idempotency_key orelse
            return self.sendManagementError(
                stream,
                "428 Precondition Required",
                "idempotency_key_required",
            );
        var request_digest: [32]u8 = undefined;
        var request_hasher = std.crypto.hash.sha2.Sha256.init(.{});
        request_hasher.update("POST\x00");
        request_hasher.update(request.path);
        request_hasher.update("\x00");
        request_hasher.update(request.body);
        request_hasher.final(&request_digest);
        const Body = struct {
            kind: []const u8,
            enabled: bool,
            points: u32,
            contribution_cap: u32,
        };
        const parsed = std.json.parseFromSlice(
            Body,
            self.allocator,
            request.body,
            .{
                .ignore_unknown_fields = false,
                .duplicate_field_behavior = .@"error",
            },
        ) catch return self.sendManagementError(
            stream,
            "400 Bad Request",
            "invalid_json",
        );
        defer parsed.deinit();
        var response = service.setAnomalyKindPolicy(
            principal,
            request_id,
            request_digest,
            parsed.value.kind,
            parsed.value.enabled,
            parsed.value.points,
            parsed.value.contribution_cap,
            realNowSeconds(self.io),
        ) catch |err| return switch (err) {
            error.IdempotencyConflict => self.sendManagementError(
                stream,
                "409 Conflict",
                "idempotency_conflict",
            ),
            error.InvalidAnomalyKindPolicy => self.sendManagementError(
                stream,
                "422 Unprocessable Entity",
                "invalid_anomaly_kind_policy",
            ),
            error.UnknownAnomalyKind => self.sendManagementError(
                stream,
                "404 Not Found",
                "anomaly_kind_not_found",
            ),
            else => self.sendManagementError(
                stream,
                "503 Service Unavailable",
                "mutation_failed",
            ),
        };
        defer response.deinit();
        return self.publishAndSendMutation(stream, &response);
    }

    fn handleAnomalyMutation(
        self: *Server,
        stream: *transport.Stream,
        service: *management_service.Service,
        principal: management_service.AdminPrincipal,
        request: *const management_protocol.Request,
    ) !void {
        const request_id = request.idempotency_key orelse
            return self.sendManagementError(
                stream,
                "428 Precondition Required",
                "idempotency_key_required",
            );
        var request_digest: [32]u8 = undefined;
        var request_hasher = std.crypto.hash.sha2.Sha256.init(.{});
        request_hasher.update("POST\x00");
        request_hasher.update(request.path);
        request_hasher.update("\x00");
        request_hasher.update(request.body);
        request_hasher.final(&request_digest);
        const Body = struct {
            id: i64,
            action: management_service.AnomalyAction,
            reason: []const u8,
        };
        const parsed = std.json.parseFromSlice(
            Body,
            self.allocator,
            request.body,
            .{
                .ignore_unknown_fields = false,
                .duplicate_field_behavior = .@"error",
            },
        ) catch return self.sendManagementError(
            stream,
            "400 Bad Request",
            "invalid_json",
        );
        defer parsed.deinit();
        var response = service.transitionAnomaly(
            principal,
            request_id,
            request_digest,
            parsed.value.id,
            parsed.value.action,
            parsed.value.reason,
            realNowSeconds(self.io),
        ) catch |err| return switch (err) {
            error.IdempotencyConflict => self.sendManagementError(
                stream,
                "409 Conflict",
                "idempotency_conflict",
            ),
            error.InvalidAnomalyTransition => self.sendManagementError(
                stream,
                "409 Conflict",
                "invalid_anomaly_transition",
            ),
            error.InvalidAnomalyIdentifier,
            error.InvalidReason,
            => self.sendManagementError(
                stream,
                "422 Unprocessable Entity",
                "invalid_anomaly_mutation",
            ),
            error.AnomalyNotFound => self.sendManagementError(
                stream,
                "404 Not Found",
                "anomaly_not_found",
            ),
            else => self.sendManagementError(
                stream,
                "503 Service Unavailable",
                "mutation_failed",
            ),
        };
        defer response.deinit();
        return self.publishAndSendMutation(stream, &response);
    }

    fn handleHeldCreditRestore(
        self: *Server,
        stream: *transport.Stream,
        service: *management_service.Service,
        principal: management_service.AdminPrincipal,
        request: *const management_protocol.Request,
    ) !void {
        const request_id = request.idempotency_key orelse
            return self.sendManagementError(
                stream,
                "428 Precondition Required",
                "idempotency_key_required",
            );
        var request_digest: [32]u8 = undefined;
        var request_hasher = std.crypto.hash.sha2.Sha256.init(.{});
        request_hasher.update("POST\x00");
        request_hasher.update(request.path);
        request_hasher.update("\x00");
        request_hasher.update(request.body);
        request_hasher.final(&request_digest);
        const Body = struct {
            id: i64,
            reason: []const u8,
        };
        const parsed = std.json.parseFromSlice(
            Body,
            self.allocator,
            request.body,
            .{
                .ignore_unknown_fields = false,
                .duplicate_field_behavior = .@"error",
            },
        ) catch return self.sendManagementError(
            stream,
            "400 Bad Request",
            "invalid_json",
        );
        defer parsed.deinit();
        var response = service.restoreHeldCredit(
            principal,
            request_id,
            request_digest,
            parsed.value.id,
            parsed.value.reason,
            realNowSeconds(self.io),
        ) catch |err| return switch (err) {
            error.IdempotencyConflict,
            error.HeldCreditAlreadyDecided,
            => self.sendManagementError(
                stream,
                "409 Conflict",
                if (err == error.IdempotencyConflict)
                    "idempotency_conflict"
                else
                    "held_credit_already_decided",
            ),
            error.InvalidHeldCreditIdentifier,
            error.InvalidHeldCreditRecord,
            error.InvalidReason,
            => self.sendManagementError(
                stream,
                "422 Unprocessable Entity",
                "invalid_held_credit_restore",
            ),
            error.HeldCreditNotFound => self.sendManagementError(
                stream,
                "404 Not Found",
                "held_credit_not_found",
            ),
            else => self.sendManagementError(
                stream,
                "503 Service Unavailable",
                "mutation_failed",
            ),
        };
        defer response.deinit();
        return self.publishAndSendMutation(stream, &response);
    }

    fn handleObligationMutation(
        self: *Server,
        stream: *transport.Stream,
        service: *management_service.Service,
        principal: management_service.AdminPrincipal,
        request: *const management_protocol.Request,
    ) !void {
        const request_id = request.idempotency_key orelse
            return self.sendManagementError(
                stream,
                "428 Precondition Required",
                "idempotency_key_required",
            );
        var request_digest: [32]u8 = undefined;
        var request_hasher = std.crypto.hash.sha2.Sha256.init(.{});
        request_hasher.update("POST\x00");
        request_hasher.update(request.path);
        request_hasher.update("\x00");
        request_hasher.update(request.body);
        request_hasher.final(&request_digest);
        const Body = struct {
            snatch_id: i64,
            action: management_service.ObligationAction,
            reason: []const u8,
        };
        const parsed = std.json.parseFromSlice(
            Body,
            self.allocator,
            request.body,
            .{
                .ignore_unknown_fields = false,
                .duplicate_field_behavior = .@"error",
            },
        ) catch return self.sendManagementError(
            stream,
            "400 Bad Request",
            "invalid_json",
        );
        defer parsed.deinit();
        var response = service.mutateObligation(
            principal,
            request_id,
            request_digest,
            parsed.value.snatch_id,
            parsed.value.action,
            parsed.value.reason,
            realNowSeconds(self.io),
        ) catch |err| return switch (err) {
            error.IdempotencyConflict => self.sendManagementError(
                stream,
                "409 Conflict",
                "idempotency_conflict",
            ),
            error.InvalidObligation,
            error.InvalidObligationTransition,
            error.InvalidReason,
            => self.sendManagementError(
                stream,
                "422 Unprocessable Entity",
                "invalid_obligation_transition",
            ),
            error.ObligationNotFound => self.sendManagementError(
                stream,
                "404 Not Found",
                "obligation_not_found",
            ),
            else => self.sendManagementError(
                stream,
                "503 Service Unavailable",
                "mutation_failed",
            ),
        };
        defer response.deinit();
        return self.publishAndSendMutation(stream, &response);
    }

    fn handleBonusMutation(
        self: *Server,
        stream: *transport.Stream,
        service: *management_service.Service,
        principal: management_service.AdminPrincipal,
        request: *const management_protocol.Request,
    ) !void {
        const request_id = request.idempotency_key orelse
            return self.sendManagementError(
                stream,
                "428 Precondition Required",
                "idempotency_key_required",
            );
        var request_digest: [32]u8 = undefined;
        var request_hasher = std.crypto.hash.sha2.Sha256.init(.{});
        request_hasher.update("POST\x00");
        request_hasher.update(request.path);
        request_hasher.update("\x00");
        request_hasher.update(request.body);
        request_hasher.final(&request_digest);
        const Body = struct {
            user: []const u8,
            action: management_service.BonusAction,
            micropoints: i64,
            upload_credit_bytes: ?i64 = null,
            reason: []const u8,
        };
        const parsed = std.json.parseFromSlice(
            Body,
            self.allocator,
            request.body,
            .{
                .ignore_unknown_fields = false,
                .duplicate_field_behavior = .@"error",
            },
        ) catch return self.sendManagementError(
            stream,
            "400 Bad Request",
            "invalid_json",
        );
        defer parsed.deinit();
        var response = switch (parsed.value.action) {
            .grant => if (parsed.value.micropoints <= 0 or
                parsed.value.upload_credit_bytes != null)
                error.InvalidBonusAdjustment
            else
                service.adjustBonus(
                    principal,
                    request_id,
                    request_digest,
                    parsed.value.user,
                    parsed.value.micropoints,
                    parsed.value.reason,
                    realNowSeconds(self.io),
                ),
            .deduct => if (parsed.value.micropoints <= 0 or
                parsed.value.upload_credit_bytes != null)
                error.InvalidBonusAdjustment
            else
                service.adjustBonus(
                    principal,
                    request_id,
                    request_digest,
                    parsed.value.user,
                    -parsed.value.micropoints,
                    parsed.value.reason,
                    realNowSeconds(self.io),
                ),
            .redeem => service.redeemBonus(
                principal,
                request_id,
                request_digest,
                parsed.value.user,
                parsed.value.micropoints,
                parsed.value.upload_credit_bytes orelse
                    return self.sendManagementError(
                        stream,
                        "422 Unprocessable Entity",
                        "invalid_bonus_redemption",
                    ),
                parsed.value.reason,
                realNowSeconds(self.io),
            ),
        } catch |err| return switch (err) {
            error.IdempotencyConflict => self.sendManagementError(
                stream,
                "409 Conflict",
                "idempotency_conflict",
            ),
            error.InsufficientBonusBalance => self.sendManagementError(
                stream,
                "409 Conflict",
                "insufficient_bonus_balance",
            ),
            error.InvalidUserIdentifier,
            error.EmptyBonusAdjustment,
            error.InvalidBonusAdjustment,
            error.InvalidBonusRedemption,
            error.InvalidReason,
            error.BonusBalanceOverflow,
            error.AccountingOverflow,
            => self.sendManagementError(
                stream,
                "422 Unprocessable Entity",
                "invalid_bonus_mutation",
            ),
            error.NamedObjectNotFound => self.sendManagementError(
                stream,
                "404 Not Found",
                "user_not_found",
            ),
            else => self.sendManagementError(
                stream,
                "503 Service Unavailable",
                "mutation_failed",
            ),
        };
        defer response.deinit();
        return self.publishAndSendMutation(stream, &response);
    }

    fn handleBonusPolicyMutation(
        self: *Server,
        stream: *transport.Stream,
        service: *management_service.Service,
        principal: management_service.AdminPrincipal,
        request: *const management_protocol.Request,
    ) !void {
        const request_id = request.idempotency_key orelse
            return self.sendManagementError(
                stream,
                "428 Precondition Required",
                "idempotency_key_required",
            );
        var request_digest: [32]u8 = undefined;
        var request_hasher = std.crypto.hash.sha2.Sha256.init(.{});
        request_hasher.update("POST\x00");
        request_hasher.update(request.path);
        request_hasher.update("\x00");
        request_hasher.update(request.body);
        request_hasher.final(&request_digest);
        const Body = struct {
            enabled: bool,
            micropoints_per_seed_hour: i64,
            maximum_credited_torrents: u32,
            minimum_seed_seconds: u64,
            balance_cap_micropoints: i64,
            automatic_threshold_micropoints: ?i64 = null,
            automatic_redemption_micropoints: ?i64 = null,
            automatic_upload_credit_bytes: ?i64 = null,
        };
        const parsed = std.json.parseFromSlice(
            Body,
            self.allocator,
            request.body,
            .{
                .ignore_unknown_fields = false,
                .duplicate_field_behavior = .@"error",
            },
        ) catch return self.sendManagementError(
            stream,
            "400 Bad Request",
            "invalid_json",
        );
        defer parsed.deinit();
        var response = service.setBonusPolicy(
            principal,
            request_id,
            request_digest,
            parsed.value.enabled,
            parsed.value.micropoints_per_seed_hour,
            parsed.value.maximum_credited_torrents,
            parsed.value.minimum_seed_seconds,
            parsed.value.balance_cap_micropoints,
            parsed.value.automatic_threshold_micropoints,
            parsed.value.automatic_redemption_micropoints,
            parsed.value.automatic_upload_credit_bytes,
            realNowSeconds(self.io),
        ) catch |err| return switch (err) {
            error.IdempotencyConflict => self.sendManagementError(
                stream,
                "409 Conflict",
                "idempotency_conflict",
            ),
            error.InvalidBonusPolicy => self.sendManagementError(
                stream,
                "422 Unprocessable Entity",
                "invalid_bonus_policy",
            ),
            else => self.sendManagementError(
                stream,
                "503 Service Unavailable",
                "mutation_failed",
            ),
        };
        defer response.deinit();
        return self.publishAndSendMutation(stream, &response);
    }

    fn handleAdminMutation(
        self: *Server,
        stream: *transport.Stream,
        service: *management_service.Service,
        principal: management_service.AdminPrincipal,
        request: *const management_protocol.Request,
    ) !void {
        const request_id = request.idempotency_key orelse
            return self.sendManagementError(
                stream,
                "428 Precondition Required",
                "idempotency_key_required",
            );
        var request_digest: [32]u8 = undefined;
        var request_hasher = std.crypto.hash.sha2.Sha256.init(.{});
        request_hasher.update("POST\x00");
        request_hasher.update(request.path);
        request_hasher.update("\x00");
        request_hasher.update(request.body);
        request_hasher.final(&request_digest);
        if (std.mem.eql(u8, request.path, "/admin/v1/admins")) {
            const Body = struct {
                name: []const u8,
                expires_in_seconds: ?u64 = null,
            };
            const parsed = std.json.parseFromSlice(
                Body,
                self.allocator,
                request.body,
                .{
                    .ignore_unknown_fields = false,
                    .duplicate_field_behavior = .@"error",
                },
            ) catch return self.sendManagementError(
                stream,
                "400 Bad Request",
                "invalid_json",
            );
            defer parsed.deinit();
            var response = service.addAdmin(
                principal,
                request_id,
                request_digest,
                parsed.value.name,
                parsed.value.expires_in_seconds,
                realNowSeconds(self.io),
            ) catch |err| return self.sendAdminMutationError(stream, err);
            defer response.deinit();
            return self.publishAndSendMutation(stream, &response);
        }
        if (std.mem.eql(
            u8,
            request.path,
            "/admin/v1/admin-token-issue",
        )) {
            const Body = struct {
                admin: []const u8,
                label: ?[]const u8 = null,
                expires_in_seconds: ?u64 = null,
            };
            const parsed = std.json.parseFromSlice(
                Body,
                self.allocator,
                request.body,
                .{
                    .ignore_unknown_fields = false,
                    .duplicate_field_behavior = .@"error",
                },
            ) catch return self.sendManagementError(
                stream,
                "400 Bad Request",
                "invalid_json",
            );
            defer parsed.deinit();
            var response = service.issueAdminToken(
                principal,
                request_id,
                request_digest,
                parsed.value.admin,
                parsed.value.label,
                parsed.value.expires_in_seconds,
                realNowSeconds(self.io),
            ) catch |err| return self.sendAdminMutationError(stream, err);
            defer response.deinit();
            return self.publishAndSendMutation(stream, &response);
        }
        if (std.mem.eql(
            u8,
            request.path,
            "/admin/v1/admin-token-revoke",
        )) {
            const Body = struct { token_id: u64 };
            const parsed = std.json.parseFromSlice(
                Body,
                self.allocator,
                request.body,
                .{
                    .ignore_unknown_fields = false,
                    .duplicate_field_behavior = .@"error",
                },
            ) catch return self.sendManagementError(
                stream,
                "400 Bad Request",
                "invalid_json",
            );
            defer parsed.deinit();
            var response = service.revokeAdminToken(
                principal,
                request_id,
                request_digest,
                parsed.value.token_id,
                realNowSeconds(self.io),
            ) catch |err| return self.sendAdminMutationError(stream, err);
            defer response.deinit();
            return self.publishAndSendMutation(stream, &response);
        }
        if (std.mem.eql(
            u8,
            request.path,
            "/admin/v1/admin-token-rotate",
        )) {
            const Body = struct { token_id: u64 };
            const parsed = std.json.parseFromSlice(
                Body,
                self.allocator,
                request.body,
                .{
                    .ignore_unknown_fields = false,
                    .duplicate_field_behavior = .@"error",
                },
            ) catch return self.sendManagementError(
                stream,
                "400 Bad Request",
                "invalid_json",
            );
            defer parsed.deinit();
            var response = service.rotateAdminToken(
                principal,
                request_id,
                request_digest,
                parsed.value.token_id,
                realNowSeconds(self.io),
            ) catch |err| return self.sendAdminMutationError(stream, err);
            defer response.deinit();
            return self.publishAndSendMutation(stream, &response);
        }
        const Body = struct {
            name: []const u8,
            state: management_service.ManagedAdminState,
        };
        const parsed = std.json.parseFromSlice(
            Body,
            self.allocator,
            request.body,
            .{
                .ignore_unknown_fields = false,
                .duplicate_field_behavior = .@"error",
            },
        ) catch return self.sendManagementError(
            stream,
            "400 Bad Request",
            "invalid_json",
        );
        defer parsed.deinit();
        var response = service.setAdminState(
            principal,
            request_id,
            request_digest,
            parsed.value.name,
            parsed.value.state,
            realNowSeconds(self.io),
        ) catch |err| return self.sendAdminMutationError(stream, err);
        defer response.deinit();
        return self.publishAndSendMutation(stream, &response);
    }

    fn handleTlsReload(
        self: *Server,
        stream: *transport.Stream,
        service: *management_service.Service,
        principal: management_service.AdminPrincipal,
        request: *const management_protocol.Request,
    ) !void {
        const tls_config = self.config.tracker_tcp.tls orelse
            return self.sendManagementError(
                stream,
                "409 Conflict",
                "tls_not_enabled",
            );
        const request_id = request.idempotency_key orelse
            return self.sendManagementError(
                stream,
                "428 Precondition Required",
                "idempotency_key_required",
            );
        if (!std.mem.eql(u8, request.body, "{}"))
            return self.sendManagementError(
                stream,
                "400 Bad Request",
                "invalid_json",
            );
        var request_digest: [32]u8 = undefined;
        var request_hasher = std.crypto.hash.sha2.Sha256.init(.{});
        request_hasher.update("POST\x00");
        request_hasher.update(request.path);
        request_hasher.update("\x00");
        request_hasher.update(request.body);
        request_hasher.final(&request_digest);
        var preflight = service.findIdempotency(
            principal.admin_id,
            request_id,
            request_digest,
            realNowSeconds(self.io),
        ) catch return self.sendManagementError(
            stream,
            "503 Service Unavailable",
            "idempotency_lookup_failed",
        );
        defer preflight.deinit(self.allocator);
        switch (preflight) {
            .replay => |stored| return self.sendHttp(
                stream,
                "200 OK",
                "application/json",
                stored.response_json,
            ),
            .conflict => return self.sendManagementError(
                stream,
                "409 Conflict",
                "idempotency_conflict",
            ),
            .miss => {},
        }

        var error_buffer: [tls.error_buffer_length]u8 = @splat(0);
        const candidate = certificates.open(
            self.io,
            self.allocator,
            tls_config,
            &error_buffer,
        ) catch |err| {
            _ = self.metrics.reload_failure.fetchAdd(1, .monotonic);
            log.err(
                "The new TLS certificate for the tracker was not accepted, so the current one stays in use ({s}: {s}). Check {s} and {s}.",
                .{ @errorName(err), std.mem.sliceTo(&error_buffer, 0), tls_config.certificate_chain_file, tls_config.private_key_file },
            );
            return self.sendManagementError(
                stream,
                "422 Unprocessable Entity",
                "tls_reload_validation_failed",
            );
        };
        var candidate_owned = true;
        defer if (candidate_owned) candidate.server.release();
        var response = service.recordOperationalMutation(
            principal,
            request_id,
            request_digest,
            "tls.reload",
            realNowSeconds(self.io),
        ) catch |err| switch (err) {
            error.IdempotencyConflict => return self.sendManagementError(
                stream,
                "409 Conflict",
                "idempotency_conflict",
            ),
            else => return self.sendManagementError(
                stream,
                "503 Service Unavailable",
                "mutation_failed",
            ),
        };
        defer response.deinit();
        if (!response.replayed) {
            self.tracker_certificate.install(self.io, candidate);
            candidate_owned = false;
            _ = self.metrics.reload_success.fetchAdd(1, .monotonic);
            log.info("The new TLS certificate for {s} is in use.", .{self.tracker_certificate.name});
        }
        return self.sendHttp(
            stream,
            "200 OK",
            "application/json",
            response.json,
        );
    }

    fn sendAdminMutationError(
        self: *Server,
        stream: *transport.Stream,
        err: anyerror,
    ) !void {
        return switch (err) {
            error.IdempotencyConflict => self.sendManagementError(
                stream,
                "409 Conflict",
                "idempotency_conflict",
            ),
            error.InvalidDisplayName,
            error.InvalidExpiration,
            error.InvalidAdminTokenId,
            => self.sendManagementError(
                stream,
                "422 Unprocessable Entity",
                "invalid_admin",
            ),
            error.NamedObjectNotFound => self.sendManagementError(
                stream,
                "404 Not Found",
                "admin_not_found",
            ),
            error.LastEnabledAdmin => self.sendManagementError(
                stream,
                "409 Conflict",
                "last_enabled_admin",
            ),
            error.LastLiveAdminToken => self.sendManagementError(
                stream,
                "409 Conflict",
                "last_live_admin_token",
            ),
            error.LiveAdminTokenLimitReached => self.sendManagementError(
                stream,
                "409 Conflict",
                "live_admin_token_limit_reached",
            ),
            error.AdminTokenNotFound => self.sendManagementError(
                stream,
                "404 Not Found",
                "admin_token_not_found",
            ),
            error.DatabaseConstraintOrWriteFailed => self.sendManagementError(
                stream,
                "409 Conflict",
                "admin_already_exists",
            ),
            else => self.sendManagementError(
                stream,
                "503 Service Unavailable",
                "mutation_failed",
            ),
        };
    }

    fn sendTorrentMutationError(
        self: *Server,
        stream: *transport.Stream,
        err: anyerror,
    ) !void {
        return switch (err) {
            error.IdempotencyConflict => self.sendManagementError(
                stream,
                "409 Conflict",
                "idempotency_conflict",
            ),
            error.InvalidHex,
            error.InvalidTorrentSize,
            error.InvalidTorrentIdentifier,
            error.InvalidMultiplier,
            error.InvalidSeedPolicy,
            error.InvalidDisplayName,
            => self.sendManagementError(
                stream,
                "422 Unprocessable Entity",
                "invalid_torrent_policy",
            ),
            error.NamedObjectNotFound => self.sendManagementError(
                stream,
                "404 Not Found",
                "torrent_or_group_not_found",
            ),
            error.DatabaseConstraintOrWriteFailed => self.sendManagementError(
                stream,
                "409 Conflict",
                "torrent_policy_conflict",
            ),
            else => self.sendManagementError(
                stream,
                "503 Service Unavailable",
                "mutation_failed",
            ),
        };
    }

    fn sendAccessPolicyMutationError(
        self: *Server,
        stream: *transport.Stream,
        err: anyerror,
    ) !void {
        return switch (err) {
            error.IdempotencyConflict => self.sendManagementError(
                stream,
                "409 Conflict",
                "idempotency_conflict",
            ),
            error.InvalidBanSubject,
            error.InvalidBanId,
            error.InvalidClientRule,
            error.InvalidClientRuleId,
            error.InvalidReason,
            error.InvalidExpiration,
            => self.sendManagementError(
                stream,
                "422 Unprocessable Entity",
                "invalid_access_policy",
            ),
            error.NamedObjectNotFound,
            error.BanNotFound,
            error.ClientRuleNotFound,
            => self.sendManagementError(
                stream,
                "404 Not Found",
                "access_policy_target_not_found",
            ),
            error.BanAlreadyExists => self.sendManagementError(
                stream,
                "409 Conflict",
                "ban_already_exists",
            ),
            else => self.sendManagementError(
                stream,
                "503 Service Unavailable",
                "mutation_failed",
            ),
        };
    }

    fn publishAndSendMutation(
        self: *Server,
        stream: *transport.Stream,
        response: *management_service.MutationResponse,
    ) !void {
        self.publishControlState() catch |err| {
            self.control_ready.store(false, .release);
            self.ready.store(false, .release);
            log.err(
                "A change made by an administrator was saved but is not in effect yet: {s}. ZOpenTracker reports \"not ready\" and tries again.",
                .{@errorName(err)},
            );
            return self.sendManagementError(
                stream,
                "503 Service Unavailable",
                "publication_failed",
            );
        };
        return self.sendHttp(
            stream,
            if (response.status == 201) "201 Created" else "200 OK",
            "application/json",
            response.json,
        );
    }

    fn sendManagementError(
        self: *Server,
        stream: *transport.Stream,
        status: []const u8,
        code: []const u8,
    ) !void {
        var body_buffer: [256]u8 = undefined;
        const body = try std.fmt.bufPrint(
            &body_buffer,
            "{{\"ok\":false,\"error\":{{\"code\":\"{s}\"}}}}",
            .{code},
        );
        return self.sendHttp(stream, status, "application/json", body);
    }

    fn publishControlState(self: *Server) !void {
        const service = self.management orelse return error.ManagementUnavailable;
        var snapshot = try service.buildSnapshot(
            self.allocator,
            realNowSeconds(self.io),
        );
        defer snapshot.deinit();
        try self.policy.publishControlSnapshot(
            self.allocator,
            self.store,
            &snapshot,
            nowSeconds(self.io),
        );
        self.control_ready.store(true, .release);
        if (!self.stopping.load(.acquire))
            self.ready.store(true, .release);
    }

    fn sendHttp(
        self: *Server,
        stream: *transport.Stream,
        status: []const u8,
        content_type: []const u8,
        body: []const u8,
    ) !void {
        const deadline = std.Io.Clock.awake.now(self.io).addDuration(
            .fromSeconds(self.config.network.write_timeout_seconds),
        );
        var header_buffer: [768]u8 = undefined;
        const header = try std.fmt.bufPrint(
            &header_buffer,
            "HTTP/1.1 {s}\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nConnection: close\r\nCache-Control: no-store\r\n" ++
                "Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\n" ++
                "X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nCross-Origin-Resource-Policy: same-origin\r\n{s}\r\n",
            .{ status, content_type, body.len, self.management_alt_svc.line(stream) },
        );
        try stream.writeAll(self.io, header, deadline);
        try stream.writeAll(self.io, body, deadline);
    }
};

/// Limits the log to one line in a while about clients that are turned away.
const Refusals = struct {
    const interval_seconds = 10;

    count: std.atomic.Value(u64) = .init(0),
    /// When the next line may be written.
    next: std.atomic.Value(u64) = .init(0),

    /// How many clients to report now, with this one. Null for no line.
    fn note(self: *Refusals, now: u64) ?u64 {
        _ = self.count.fetchAdd(1, .monotonic);
        const next = self.next.load(.monotonic);
        if (now < next or self.next.cmpxchgStrong(next, now + interval_seconds, .monotonic, .monotonic) != null) return null;
        return self.count.swap(0, .monotonic);
    }
};

test "clients turned away are reported once in ten seconds with their number" {
    var refusals: Refusals = .{};
    try std.testing.expectEqual(1, refusals.note(100));
    for (0..5) |_| try std.testing.expectEqual(null, refusals.note(109));
    try std.testing.expectEqual(6, refusals.note(110));
    try std.testing.expectEqual(null, refusals.note(111));
    try std.testing.expectEqual(2, refusals.note(500));
}

/// Tracks DatabaseBusy across maintenance ticks so that contention is reported
/// once when it starts and once when a whole tick completes without it.
const WriterContention = struct {
    active: bool = false,
    busy_this_tick: bool = false,

    const Note = enum { unrelated, started, ongoing };

    fn begin(self: *WriterContention) void {
        self.busy_this_tick = false;
    }

    fn note(self: *WriterContention, err: anyerror) Note {
        if (err != error.DatabaseBusy) return .unrelated;
        self.busy_this_tick = true;
        if (self.active) return .ongoing;
        self.active = true;
        return .started;
    }

    /// Call once every evaluator has run; true when contention just cleared.
    fn finish(self: *WriterContention) bool {
        if (!self.active or self.busy_this_tick) return false;
        self.active = false;
        return true;
    }
};

test "writer contention is reported once per start and clear" {
    var contention: WriterContention = .{};
    contention.begin();
    try std.testing.expectEqual(.unrelated, contention.note(error.DatabaseError));
    try std.testing.expect(!contention.finish());
    for (0..3) |tick| {
        contention.begin();
        const first: WriterContention.Note = if (tick == 0) .started else .ongoing;
        try std.testing.expectEqual(first, contention.note(error.DatabaseBusy));
        try std.testing.expectEqual(.ongoing, contention.note(error.DatabaseBusy));
        try std.testing.expect(!contention.finish());
    }
    contention.begin();
    try std.testing.expect(contention.finish());
    contention.begin();
    try std.testing.expect(!contention.finish());
    try std.testing.expectEqual(.started, contention.note(error.DatabaseBusy));
}

fn decodeManagementPathSegment(
    encoded: []const u8,
    output: []u8,
) ![]const u8 {
    if (encoded.len == 0) return error.InvalidPathSegment;
    var source: usize = 0;
    var destination: usize = 0;
    while (source < encoded.len) {
        if (destination == output.len) return error.PathSegmentTooLong;
        if (encoded[source] == '%') {
            if (source + 2 >= encoded.len) return error.InvalidPathEscape;
            const high = managementPathHex(encoded[source + 1]) orelse
                return error.InvalidPathEscape;
            const low = managementPathHex(encoded[source + 2]) orelse
                return error.InvalidPathEscape;
            output[destination] = (high << 4) | low;
            source += 3;
        } else {
            output[destination] = encoded[source];
            source += 1;
        }
        destination += 1;
    }
    if (!std.unicode.utf8ValidateSlice(output[0..destination]))
        return error.InvalidPathUtf8;
    return output[0..destination];
}

fn managementPathHex(byte: u8) ?u8 {
    return switch (byte) {
        '0'...'9' => byte - '0',
        'a'...'f' => byte - 'a' + 10,
        'A'...'F' => byte - 'A' + 10,
        else => null,
    };
}

fn fingerprintManagementSource(
    bearer_token: []const u8,
    source: types.IpAddress,
) [16]u8 {
    const Hmac = std.crypto.auth.hmac.sha2.HmacSha256;
    var state = Hmac.init(bearer_token);
    state.update("ZT-ADMIN-SOURCE-1");
    switch (source) {
        .v4 => |address| {
            state.update(&.{4});
            state.update(&address);
        },
        .v6 => |address| {
            state.update(&.{6});
            state.update(&address);
        },
    }
    var digest: [Hmac.mac_length]u8 = undefined;
    state.final(&digest);
    return digest[0..16].*;
}

test "management source fingerprints are protected and family specific" {
    const token = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" ++
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const first = fingerprintManagementSource(
        token,
        .{ .v4 = .{ 192, 0, 2, 1 } },
    );
    try std.testing.expectEqual(
        first,
        fingerprintManagementSource(
            token,
            .{ .v4 = .{ 192, 0, 2, 1 } },
        ),
    );
    const mapped = fingerprintManagementSource(
        token,
        .{ .v6 = .{
            0, 0, 0,    0,    0,   0, 0, 0,
            0, 0, 0xff, 0xff, 192, 0, 2, 1,
        } },
    );
    try std.testing.expect(!std.mem.eql(u8, &first, &mapped));
}

pub fn nowSeconds(io: std.Io) u64 {
    const nanos = std.Io.Clock.awake.now(io).toNanoseconds();
    return @intCast(@max(0, @divFloor(nanos, std.time.ns_per_s)));
}

pub fn realNowSeconds(io: std.Io) i64 {
    return std.Io.Clock.real.now(io).toSeconds();
}

const LogicalPeerCounts = struct {
    seeds: usize,
    leechers: usize,
};

fn logicalPeerCounts(sessions: usize, reported_seeds: usize) LogicalPeerCounts {
    const seeds = @min(sessions, reported_seeds);
    return .{
        .seeds = seeds,
        .leechers = sessions - seeds,
    };
}

test "logical status counts clamp seeds and derive leechers from sessions" {
    try std.testing.expectEqual(
        LogicalPeerCounts{ .seeds = 4, .leechers = 6 },
        logicalPeerCounts(10, 4),
    );
    try std.testing.expectEqual(
        LogicalPeerCounts{ .seeds = 10, .leechers = 0 },
        logicalPeerCounts(10, 12),
    );
}
