const std = @import("std");
const log = @import("logging.zig");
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
const shutdown = @import("runtime/shutdown.zig");
const metrics_mod = @import("metrics.zig");
const Metrics = metrics_mod.Metrics;
const persistence = @import("persistence.zig");
const RateLimiter = @import("rate_limit.zig").RateLimiter;

pub const Server = struct {
    io: std.Io,
    allocator: std.mem.Allocator,
    config: config_mod.Config,
    store: *store_mod.Store,
    policy: *policy_mod.Policy,
    rate_limiter: ?*RateLimiter,
    connection_tokens: connection_token.ConnectionTokens,
    metrics: Metrics = .{},
    background_tasks: std.Io.Group = .init,
    connection_tasks: std.Io.Group = .init,
    tcp_accept_mutex: std.Io.Mutex = .init,
    active_connections: std.atomic.Value(usize) = .init(0),
    background_started: std.atomic.Value(usize) = .init(0),
    ready: std.atomic.Value(bool) = .init(false),
    stopping: std.atomic.Value(bool) = .init(false),
    active_full_scrapes: std.atomic.Value(u16) = .init(0),
    started_at_seconds: u64 = 0,

    pub fn run(self: *Server) !void {
        self.started_at_seconds = nowSeconds(self.io);
        const bind_address = try std.Io.net.IpAddress.parseIp6(
            self.config.network.bind,
            self.config.network.http_port,
        );
        const ipv6_only = self.config.network.mode == .ipv6_only;
        var tcp_server = try listener.listenTcp(
            self.io,
            bind_address,
            ipv6_only,
            self.config.network.tcp_backlog,
        );
        defer tcp_server.deinit(self.io);

        var udp_address = bind_address;
        udp_address.setPort(self.config.network.udp_port);
        const udp_socket = try listener.bindUdp(self.io, udp_address, ipv6_only);
        defer udp_socket.close(self.io);
        try udp_socket.setBufferSizes(
            self.config.udp.receive_buffer_bytes,
            self.config.udp.send_buffer_bytes,
        );
        try udp_socket.setReceiveTimeoutMilliseconds(100);

        var admin_server: ?listener.TcpServer = if (self.config.admin.enabled) blk: {
            const address = try std.Io.net.IpAddress.parseIp6(
                self.config.admin.bind,
                self.config.admin.port,
            );
            break :blk try listener.listenTcp(self.io, address, true, 128);
        } else null;
        defer if (admin_server) |*admin| admin.deinit(self.io);

        errdefer self.background_tasks.cancel(self.io);
        errdefer self.connection_tasks.cancel(self.io);
        for (0..self.config.network.tcp_workers) |_|
            try self.connection_tasks.concurrent(
                self.io,
                tcpWorkerTask,
                .{ self, &tcp_server },
            );
        for (0..self.config.udp.workers) |_|
            try self.background_tasks.concurrent(self.io, udpTask, .{ self, udp_socket });
        try self.background_tasks.concurrent(self.io, sweepTask, .{self});
        if (self.config.persistence.enabled)
            try self.background_tasks.concurrent(self.io, persistenceTask, .{self});
        if (admin_server) |*admin|
            try self.background_tasks.concurrent(self.io, adminTask, .{ self, admin });

        const expected_background: usize =
            self.config.network.tcp_workers +
            self.config.udp.workers + 1 +
            @intFromBool(self.config.persistence.enabled) +
            @intFromBool(admin_server != null);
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

        log.info(
            "tracker listening on [{s}] HTTP/{d} UDP/{d} mode={s} tcp_workers={d} udp_workers={d}",
            .{
                self.config.network.bind,
                self.config.network.http_port,
                self.config.network.udp_port,
                @tagName(self.config.network.mode),
                self.config.network.tcp_workers,
                self.config.udp.workers,
            },
        );

        while (!self.shouldStop()) {
            try self.io.sleep(.fromMilliseconds(10), .awake);
        }

        self.ready.store(false, .release);
        self.background_tasks.cancel(self.io);

        const drain_deadline = std.Io.Clock.awake.now(self.io).addDuration(
            .fromSeconds(self.config.network.shutdown_grace_seconds),
        );
        while (self.active_connections.load(.acquire) != 0 and
            std.Io.Clock.awake.now(self.io).nanoseconds < drain_deadline.nanoseconds)
        {
            self.io.sleep(.fromMilliseconds(10), .awake) catch break;
        }
        if (self.active_connections.load(.acquire) == 0) {
            try self.connection_tasks.await(self.io);
        } else {
            self.connection_tasks.cancel(self.io);
        }

        if (self.config.persistence.enabled) {
            try persistence.save(
                self.io,
                self.allocator,
                self.store,
                self.config.persistence.snapshot_file,
            );
        }
        log.info("tracker stopped cleanly", .{});
    }

    fn tcpWorkerTask(
        self: *Server,
        tcp_server: *listener.TcpServer,
    ) std.Io.Cancelable!void {
        _ = self.background_started.fetchAdd(1, .release);
        while (!self.stopping.load(.acquire)) {
            self.tcp_accept_mutex.lockUncancelable(self.io);
            if (self.stopping.load(.acquire)) {
                self.tcp_accept_mutex.unlock(self.io);
                return;
            }
            const accepted = tcp_server.acceptTimeout(self.io, 100) catch |err| {
                self.tcp_accept_mutex.unlock(self.io);
                if (self.stopping.load(.acquire)) return;
                if (err == error.Canceled) return error.Canceled;
                log.err("TCP accept failed: {s}", .{@errorName(err)});
                continue;
            };
            self.tcp_accept_mutex.unlock(self.io);
            const stream = accepted orelse continue;
            if (self.stopping.load(.acquire)) {
                stream.close(self.io);
                return;
            }
            stream.setReceiveTimeout(self.config.network.header_timeout_seconds) catch {
                stream.close(self.io);
                _ = self.metrics.http_failures.fetchAdd(1, .monotonic);
                continue;
            };
            stream.setSendTimeout(self.config.network.write_timeout_seconds) catch {
                stream.close(self.io);
                _ = self.metrics.http_failures.fetchAdd(1, .monotonic);
                continue;
            };
            if (!self.reserveConnection()) {
                stream.close(self.io);
                _ = self.metrics.connection_rejected.fetchAdd(1, .monotonic);
                continue;
            }
            try self.connectionTask(stream);
        }
    }

    fn shouldStop(self: *Server) bool {
        if (self.stopping.load(.acquire)) return true;
        if (shutdown.isRequested()) {
            self.stopping.store(true, .release);
            return true;
        }
        return false;
    }

    fn connectionTask(self: *Server, stream: listener.TcpStream) std.Io.Cancelable!void {
        defer _ = self.active_connections.fetchSub(1, .monotonic);
        self.handleConnection(stream) catch |err| {
            _ = self.metrics.http_failures.fetchAdd(1, .monotonic);
            log.debug("HTTP connection ended: {s}", .{@errorName(err)});
        };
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

    fn handleConnection(self: *Server, stream: listener.TcpStream) !void {
        defer stream.close(self.io);
        _ = self.metrics.http_requests.fetchAdd(1, .monotonic);

        var request_buffer: [8192]u8 = undefined;
        var request_len: usize = 0;
        while (std.mem.indexOf(u8, request_buffer[0..request_len], "\r\n\r\n") == null) {
            if (request_len == request_buffer.len) return error.HeaderTooLarge;
            const read = try stream.read(self.io, request_buffer[request_len..]);
            if (read == 0) return error.EndOfStream;
            request_len += read;
        }
        const end = std.mem.indexOf(u8, request_buffer[0..request_len], "\r\n\r\n").? + 4;
        if (request_len != end)
            return self.sendHttp(stream, "400 Bad Request", "text/plain", "bad request\n");
        const source = address_boundary.fromSocket(stream.source_address);
        if (self.rate_limiter) |limiter| {
            if (!limiter.allow(source, nowSeconds(self.io))) {
                _ = self.metrics.rate_limited.fetchAdd(1, .monotonic);
                return self.sendHttp(stream, "429 Too Many Requests", "text/plain", "rate limited\n");
            }
        }
        const request = http.parseHead(request_buffer[0..end]) catch {
            return self.sendHttp(stream, "400 Bad Request", "text/plain", "bad request\n");
        };

        switch (request) {
            .announce => |announce_request| {
                _ = self.metrics.http_announces.fetchAdd(1, .monotonic);
                try self.handleHttpAnnounce(stream, source, announce_request);
            },
            .scrape => |scrape_request| {
                _ = self.metrics.http_scrapes.fetchAdd(1, .monotonic);
                try self.handleHttpScrape(stream, scrape_request);
            },
            .health, .metrics => try self.sendHttp(stream, "404 Not Found", "text/plain", "not found\n"),
        }
    }

    fn requestClass(self: *Server, route: http.RouteClass) ?types.RequestClass {
        return switch (route) {
            .public => .public,
            .private => |token| if (self.policy.authenticateLocked(token)) |principal|
                .{ .private = principal }
            else
                null,
        };
    }

    fn handleHttpAnnounce(
        self: *Server,
        stream: listener.TcpStream,
        source: types.IpAddress,
        parsed: http.Announce,
    ) !void {
        var result: types.AnnounceResult = .{};
        {
            if (self.config.private.enabled) self.policy.lockShared();
            defer if (self.config.private.enabled) self.policy.unlockShared();
            const class = self.requestClass(parsed.route_class) orelse
                return self.sendTrackerFailure(stream, "request unavailable");
            self.store.announce(.{
                .info_hash = parsed.info_hash,
                .peer_id = parsed.peer_id,
                .source = source,
                .port = parsed.port,
                .event = parsed.event,
                .left = parsed.left,
                .downloaded = parsed.downloaded,
                .uploaded = parsed.uploaded,
                .key = parsed.key,
                .numwant = parsed.numwant,
                .request_class = class,
                .response_mode = .mixed,
                .now_seconds = nowSeconds(self.io),
            }, &result) catch |err| {
                if (err == error.CapacityExceeded)
                    _ = self.metrics.capacity_rejected.fetchAdd(1, .monotonic);
                return self.sendTrackerFailure(stream, "request unavailable");
            };
        }
        var body_buffer: [8192]u8 = undefined;
        const body = try bencode.announce(&body_buffer, &result);
        try self.sendHttp(stream, "200 OK", "text/plain", body);
    }

    fn handleHttpScrape(
        self: *Server,
        stream: listener.TcpStream,
        parsed: http.Scrape,
    ) !void {
        var stats: [http.max_scrape_hashes]?types.ScrapeStats = @splat(null);
        {
            if (self.config.private.enabled) self.policy.lockShared();
            defer if (self.config.private.enabled) self.policy.unlockShared();
            const class = self.requestClass(parsed.route_class) orelse
                return self.sendTrackerFailure(stream, "request unavailable");
            if (parsed.full) {
                if (class != .public or !self.config.tracker.full_scrape.enabled)
                    return self.sendTrackerFailure(stream, "request unavailable");
                return self.handleFullScrape(stream);
            }
            for (parsed.hashes[0..parsed.hashes_len], 0..) |hash, i| {
                stats[i] = self.store.scrape(hash, class);
            }
        }
        var body_buffer: [32 * 1024]u8 = undefined;
        const body = try bencode.scrape(
            &body_buffer,
            parsed.hashes[0..parsed.hashes_len],
            stats[0..parsed.hashes_len],
        );
        try self.sendHttp(stream, "200 OK", "text/plain", body);
    }

    fn handleFullScrape(self: *Server, stream: listener.TcpStream) !void {
        var future = self.io.concurrent(fullScrapeWorker, .{ self, stream }) catch
            return self.sendTrackerFailure(stream, "request unavailable");
        return try future.await(self.io);
    }

    fn fullScrapeWorker(self: *Server, stream: listener.TcpStream) !void {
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
                "Cache-Control: no-store\r\n\r\n",
        );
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

    fn sendTrackerFailure(self: *Server, stream: listener.TcpStream, reason: []const u8) !void {
        var body_buffer: [256]u8 = undefined;
        const body = try bencode.failure(&body_buffer, reason);
        try self.sendHttp(stream, "200 OK", "text/plain", body);
    }

    fn sendHttp(
        self: *Server,
        stream: listener.TcpStream,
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
            "HTTP/1.1 {s}\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
            .{ status, content_type, body.len },
        );
        try self.writeBeforeDeadline(stream, write_deadline, header);
        try self.writeBeforeDeadline(stream, write_deadline, body);
    }

    fn writeBeforeDeadline(
        self: *Server,
        stream: listener.TcpStream,
        deadline: std.Io.Timestamp,
        bytes: []const u8,
    ) !void {
        if (std.Io.Clock.awake.now(self.io).nanoseconds >= deadline.nanoseconds)
            return error.SendTimeout;
        try stream.writeAll(self.io, bytes, deadline);
    }

    fn udpTask(self: *Server, socket: listener.UdpSocket) std.Io.Cancelable!void {
        _ = self.background_started.fetchAdd(1, .release);
        var packet_buffer: [2048]u8 = undefined;
        while (!self.stopping.load(.acquire)) {
            const incoming = (socket.receiveTimeout(
                self.io,
                &packet_buffer,
                100,
            ) catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                error.ReceiveTimeout => continue,
                else => {
                    _ = self.metrics.udp_errors.fetchAdd(1, .monotonic);
                    continue;
                },
            }) orelse continue;
            if (incoming.truncated) {
                _ = self.metrics.udp_errors.fetchAdd(1, .monotonic);
                continue;
            }
            self.handleUdp(socket, incoming.from, incoming.data) catch {
                _ = self.metrics.udp_errors.fetchAdd(1, .monotonic);
            };
        }
    }

    fn handleUdp(
        self: *Server,
        socket: listener.UdpSocket,
        source_socket: std.Io.net.IpAddress,
        packet: []const u8,
    ) !void {
        const source = address_boundary.fromSocket(source_socket);
        const now = nowSeconds(self.io);
        if (self.rate_limiter) |limiter| {
            if (!limiter.allow(source, now)) {
                _ = self.metrics.rate_limited.fetchAdd(1, .monotonic);
                return;
            }
        }
        const source_port = address_boundary.sourcePort(source_socket);
        const destination = address_boundary.toSocket(source, source_port);
        const request = try udp.parse(packet);
        var output: [1472]u8 = undefined;

        switch (request) {
            .connect => |connect| {
                _ = self.metrics.udp_connects.fetchAdd(1, .monotonic);
                const body = try udp.encodeConnect(
                    &output,
                    connect.transaction_id,
                    self.connection_tokens.issue(source, now),
                );
                try socket.send(self.io, &destination, body);
            },
            .announce => |announce_request| {
                _ = self.metrics.udp_announces.fetchAdd(1, .monotonic);
                if (!self.connection_tokens.validate(
                    announce_request.header.connection_id,
                    source,
                    now,
                )) return;
                const family = source.family();
                const family_max: u16 = if (family == .v4) 200 else 66;
                const requested: u16 = if (announce_request.numwant < 0)
                    50
                else
                    @intCast(@min(@as(i32, family_max), announce_request.numwant));
                var result: types.AnnounceResult = .{};
                {
                    if (self.config.private.enabled) self.policy.lockShared();
                    defer if (self.config.private.enabled) self.policy.unlockShared();
                    const class = self.udpRequestClass(
                        announce_request.url_data[0..announce_request.url_data_len],
                    ) orelse return self.sendUdpError(
                        socket,
                        &destination,
                        announce_request.header.transaction_id,
                        "request unavailable",
                    );
                    self.store.announce(.{
                        .info_hash = announce_request.info_hash,
                        .peer_id = announce_request.peer_id,
                        .source = source,
                        .port = announce_request.port,
                        .event = announce_request.event,
                        .left = announce_request.left,
                        .downloaded = announce_request.downloaded,
                        .uploaded = announce_request.uploaded,
                        .key = announce_request.key,
                        .numwant = @min(requested, self.config.tracker.max_numwant),
                        .request_class = class,
                        .response_mode = .same_family,
                        .now_seconds = now,
                    }, &result) catch |err| {
                        if (err == error.CapacityExceeded)
                            _ = self.metrics.capacity_rejected.fetchAdd(1, .monotonic);
                        return self.sendUdpError(
                            socket,
                            &destination,
                            announce_request.header.transaction_id,
                            "request unavailable",
                        );
                    };
                }
                const body = try udp.encodeAnnounce(
                    &output,
                    announce_request.header.transaction_id,
                    &result,
                    family,
                );
                try socket.send(self.io, &destination, body);
            },
            .scrape => |scrape_request| {
                _ = self.metrics.udp_scrapes.fetchAdd(1, .monotonic);
                if (!self.connection_tokens.validate(
                    scrape_request.header.connection_id,
                    source,
                    now,
                )) return;
                var stats: [udp.max_scrape_hashes]types.ScrapeStats = undefined;
                {
                    if (self.config.private.enabled) self.policy.lockShared();
                    defer if (self.config.private.enabled) self.policy.unlockShared();
                    for (
                        scrape_request.hashes[0..scrape_request.hashes_len],
                        0..,
                    ) |hash, i| {
                        stats[i] = self.store.scrape(hash, .public) orelse .{
                            .complete = 0,
                            .incomplete = 0,
                            .downloaded = 0,
                        };
                    }
                }
                const body = try udp.encodeScrape(
                    &output,
                    scrape_request.header.transaction_id,
                    stats[0..scrape_request.hashes_len],
                );
                try socket.send(self.io, &destination, body);
            },
        }
    }

    fn udpRequestClass(self: *Server, url_data: []const u8) ?types.RequestClass {
        if (url_data.len == 0 or std.mem.eql(u8, url_data, "/announce")) return .public;
        if (!self.config.private.allow_udp_bep41_announce) return null;
        if (url_data.len != 1 + 64 + "/announce".len or url_data[0] != '/') return null;
        if (!std.mem.eql(u8, url_data[65..], "/announce")) return null;
        const principal = self.policy.authenticateLocked(url_data[1..65]) orelse return null;
        return .{ .private = principal };
    }

    fn sendUdpError(
        self: *Server,
        socket: listener.UdpSocket,
        destination: *const std.Io.net.IpAddress,
        transaction_id: u32,
        reason: []const u8,
    ) !void {
        var output: [256]u8 = undefined;
        const body = try udp.encodeError(&output, transaction_id, reason);
        try socket.send(self.io, destination, body);
    }

    fn sweepTask(self: *Server) std.Io.Cancelable!void {
        _ = self.background_started.fetchAdd(1, .release);
        var previous_time = nowSeconds(self.io);
        var previous_http = self.metrics.http_announces.load(.monotonic);
        var previous_udp = self.metrics.udp_announces.load(.monotonic);
        while (true) {
            try self.io.sleep(.fromSeconds(1), .awake);
            const now = nowSeconds(self.io);
            const elapsed = @max(now -| previous_time, 1);
            const current_http = self.metrics.http_announces.load(.monotonic);
            const current_udp = self.metrics.udp_announces.load(.monotonic);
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
            _ = self.store.expire(now, 10_000);
            if (self.rate_limiter) |limiter| _ = limiter.prune(now -| 600, 128);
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

    fn persistenceTask(self: *Server) std.Io.Cancelable!void {
        _ = self.background_started.fetchAdd(1, .release);
        while (true) {
            try self.io.sleep(
                .fromSeconds(@intCast(self.config.persistence.interval_seconds)),
                .awake,
            );
            persistence.save(
                self.io,
                self.allocator,
                self.store,
                self.config.persistence.snapshot_file,
            ) catch |err| {
                _ = self.metrics.snapshot_failure.fetchAdd(1, .monotonic);
                log.err("snapshot failed: {s}", .{@errorName(err)});
            };
        }
    }

    fn handleAdmin(self: *Server, stream: listener.TcpStream) !void {
        defer stream.close(self.io);
        var request: [1024]u8 = undefined;
        const read = try stream.read(self.io, &request);
        const line_end = std.mem.indexOf(u8, request[0..read], "\r\n") orelse
            return self.sendHttp(stream, "400 Bad Request", "text/plain", "bad request\n");
        const line = request[0..line_end];
        if (std.mem.eql(u8, line, "GET /healthz HTTP/1.1") or
            std.mem.eql(u8, line, "GET /healthz HTTP/1.0"))
            return if (self.ready.load(.acquire))
                self.sendHttp(stream, "200 OK", "text/plain", "ok\n")
            else
                self.sendHttp(stream, "503 Service Unavailable", "text/plain", "stopping\n");
        if (std.mem.eql(u8, line, "GET /metrics HTTP/1.1") or
            std.mem.eql(u8, line, "GET /metrics HTTP/1.0"))
        {
            const peers = self.store.peer_count.load(.monotonic);
            var body_buffer: [8192]u8 = undefined;
            const body = try self.metrics.render(&body_buffer, .{
                .uptime_seconds = nowSeconds(self.io) -| self.started_at_seconds,
                .swarms = self.store.swarm_count.load(.monotonic),
                .peers = peers,
                .seeds = @min(self.store.seed_count.load(.monotonic), peers),
                .active_connections = self.active_connections.load(.monotonic),
                .active_full_scrapes = self.active_full_scrapes.load(.monotonic),
                .max_swarms = self.config.tracker.max_swarms,
                .max_peers = self.config.tracker.max_peers,
                .max_connections = self.config.network.max_connections,
                .max_peers_per_swarm = self.config.tracker.max_peers_per_swarm,
                .max_full_scrapes = self.config.tracker.full_scrape.max_concurrent,
                .tcp_workers = self.config.network.tcp_workers,
                .udp_workers = self.config.udp.workers,
                .ready = self.ready.load(.acquire),
            });
            return self.sendHttp(stream, "200 OK", "text/plain; version=0.0.4", body);
        }
        if (self.config.admin.shutdown_enabled and
            (std.mem.eql(u8, line, "POST /shutdown HTTP/1.1") or
                std.mem.eql(u8, line, "POST /shutdown HTTP/1.0")))
        {
            try self.sendHttp(stream, "202 Accepted", "text/plain", "stopping\n");
            self.stopping.store(true, .release);
            return;
        }
        if (self.config.admin.reload_enabled and
            self.config.private.policy_file != null and
            (std.mem.eql(u8, line, "POST /reload HTTP/1.1") or
                std.mem.eql(u8, line, "POST /reload HTTP/1.0")))
        {
            var future = self.io.concurrent(reloadPolicyTask, .{self}) catch {
                _ = self.metrics.reload_failure.fetchAdd(1, .monotonic);
                return self.sendHttp(
                    stream,
                    "503 Service Unavailable",
                    "text/plain",
                    "reload failed\n",
                );
            };
            future.await(self.io) catch |err| {
                _ = self.metrics.reload_failure.fetchAdd(1, .monotonic);
                log.err("policy reload failed: {s}", .{@errorName(err)});
                return self.sendHttp(
                    stream,
                    "503 Service Unavailable",
                    "text/plain",
                    "reload failed\n",
                );
            };
            _ = self.metrics.reload_success.fetchAdd(1, .monotonic);
            return self.sendHttp(stream, "200 OK", "text/plain", "reloaded\n");
        }
        return self.sendHttp(stream, "404 Not Found", "text/plain", "not found\n");
    }

    fn reloadPolicyTask(self: *Server) !void {
        try self.policy.reload(
            self.allocator,
            self.store,
            self.config.private.credentials_file,
            self.config.private.policy_file.?,
            nowSeconds(self.io),
        );
    }
};

pub fn nowSeconds(io: std.Io) u64 {
    const nanos = std.Io.Clock.awake.now(io).toNanoseconds();
    return @intCast(@max(0, @divFloor(nanos, std.time.ns_per_s)));
}
