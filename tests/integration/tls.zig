//! TLS tracker listener: version floors, ALPN, concurrent handshakes,
//! saturation isolation, plaintext refusal, certificate reload with
//! in-flight generation retention, idempotent replay and failed-replacement
//! rollback.
//! Ported from tests/posix_tls_integration.py (run for both floors) and
//! tests/windows_tls_reload_integration.ps1.
//!
//! std.crypto.tls.Client always offers TLS 1.3 and 1.2 and has no ALPN, so
//! version floors and TLS 1.2 ALPN are checked with a raw ClientHello probe
//! (`hello`), full HTTP exchanges use the std client, and `openssl s_client`
//! (when installed) repeats the exact pinned-version + ALPN request checks.
const std = @import("std");
const t = @import("harness");

const Harness = t.Harness;

pub const Version = enum { tls1_2, tls1_3 };

pub const HelloResult = struct {
    accepted: bool,
    version: u16 = 0,
    alpn: []const u8 = "",
};

fn put16(list: *std.ArrayList(u8), gpa: std.mem.Allocator, value: u16) void {
    var bytes: [2]u8 = undefined;
    std.mem.writeInt(u16, &bytes, value, .big);
    list.appendSlice(gpa, &bytes) catch @panic("oom");
}

fn extension(list: *std.ArrayList(u8), gpa: std.mem.Allocator, kind: u16, body: []const u8) void {
    put16(list, gpa, kind);
    put16(list, gpa, @intCast(body.len));
    list.appendSlice(gpa, body) catch @panic("oom");
}

/// Builds a ClientHello that only offers `version`, with ALPN http/1.1.
pub fn clientHello(h: *Harness, version: Version) []const u8 {
    const gpa = h.gpa;
    var ext: std.ArrayList(u8) = .empty;
    extension(&ext, gpa, 0x0000, "\x00\x0c\x00\x00\x09localhost");
    extension(&ext, gpa, 0x000a, "\x00\x06\x00\x1d\x00\x17\x00\x18");
    extension(&ext, gpa, 0x000b, "\x01\x00");
    extension(&ext, gpa, 0x000d, "\x00\x12\x04\x03\x08\x04\x04\x01\x05\x03\x08\x05\x05\x01\x08\x06\x06\x01\x08\x07");
    extension(&ext, gpa, 0x0010, "\x00\x09\x08http/1.1");
    extension(&ext, gpa, 0x0017, "");
    extension(&ext, gpa, 0xff01, "\x00");
    if (version == .tls1_3) {
        extension(&ext, gpa, 0x002b, "\x02\x03\x04");
        extension(&ext, gpa, 0x002d, "\x01\x01");
        var key_share: [38]u8 = undefined;
        @memcpy(key_share[0..6], "\x00\x24\x00\x1d\x00\x20");
        h.io.random(key_share[6..]);
        extension(&ext, gpa, 0x0033, &key_share);
    }
    var body: std.ArrayList(u8) = .empty;
    put16(&body, gpa, 0x0303);
    var random: [32]u8 = undefined;
    h.io.random(&random);
    body.appendSlice(gpa, &random) catch @panic("oom");
    if (version == .tls1_3) {
        var session: [32]u8 = undefined;
        h.io.random(&session);
        body.append(gpa, 32) catch @panic("oom");
        body.appendSlice(gpa, &session) catch @panic("oom");
        body.appendSlice(gpa, "\x00\x06\x13\x01\x13\x02\x13\x03") catch @panic("oom");
    } else {
        body.append(gpa, 0) catch @panic("oom");
        body.appendSlice(gpa, "\x00\x0c\xc0\x2b\xc0\x2f\xc0\x2c\xc0\x30\xcc\xa9\xcc\xa8") catch @panic("oom");
    }
    body.appendSlice(gpa, "\x01\x00") catch @panic("oom");
    put16(&body, gpa, @intCast(ext.items.len));
    body.appendSlice(gpa, ext.items) catch @panic("oom");

    var out: std.ArrayList(u8) = .empty;
    out.appendSlice(gpa, "\x16\x03\x01") catch @panic("oom");
    put16(&out, gpa, @intCast(body.items.len + 4));
    out.append(gpa, 0x01) catch @panic("oom");
    out.append(gpa, 0) catch @panic("oom");
    put16(&out, gpa, @intCast(body.items.len));
    out.appendSlice(gpa, body.items) catch @panic("oom");
    return out.items;
}

/// Sends a pinned-version ClientHello and parses the ServerHello: the
/// selected version (supported_versions for 1.3) and ALPN (visible in the
/// TLS 1.2 ServerHello only). An alert, reset or close is a rejection.
pub fn hello(h: *Harness, port: u16, version: Version) !HelloResult {
    const stream = try h.tcpConnect(.ip6, port, 3000);
    defer stream.close(h.io);
    var write_buffer: [64]u8 = undefined;
    var writer = stream.writer(h.io, &write_buffer);
    try writer.interface.writeAll(clientHello(h, version));
    try writer.interface.flush();
    var read_buffer: [16 * 1024]u8 = undefined;
    var reader: t.TimedReader = .init(stream, h.io, &read_buffer, t.deadlineMs(h.io, 3000));
    const r = &reader.interface;
    const header = r.takeArray(5) catch {
        try reader.checkError();
        return .{ .accepted = false };
    };
    if (header[0] != 0x16) return .{ .accepted = false };
    const length = std.mem.readInt(u16, header[3..5], .big);
    const record = r.take(length) catch {
        try reader.checkError();
        return .{ .accepted = false };
    };
    if (record.len < 4 or record[0] != 0x02) return .{ .accepted = false };
    var p: []const u8 = record[4..];
    if (p.len < 35) return .{ .accepted = false };
    var result: HelloResult = .{ .accepted = true, .version = std.mem.readInt(u16, p[0..2], .big) };
    p = p[34..];
    const session_len = p[0];
    if (p.len < 1 + session_len + 3) return result;
    p = p[1 + session_len + 3 ..];
    if (p.len < 2) return result;
    const ext_len = std.mem.readInt(u16, p[0..2], .big);
    p = p[2..@min(p.len, 2 + ext_len)];
    while (p.len >= 4) {
        const kind = std.mem.readInt(u16, p[0..2], .big);
        const size = std.mem.readInt(u16, p[2..4], .big);
        if (p.len < 4 + size) break;
        const data = p[4 .. 4 + size];
        if (kind == 0x002b and size == 2) result.version = std.mem.readInt(u16, data[0..2], .big);
        if (kind == 0x0010 and size >= 3) result.alpn = try h.gpa.dupe(u8, data[3..@min(data.len, 3 + @as(usize, data[2]))]);
        p = p[4 + size ..];
    }
    return result;
}

/// `openssl s_client` with a pinned version and ALPN: returns the session
/// transcript (null when openssl is not installed).
pub fn sClient(h: *Harness, port: u16, args: []const []const u8, request: []const u8) !?[]const u8 {
    const openssl = h.findTool("openssl") orelse return null;
    var argv: std.ArrayList([]const u8) = .empty;
    try argv.appendSlice(h.gpa, &.{ openssl, "s_client", "-connect", h.fmt("[::1]:{d}", .{port}), "-servername", "localhost", "-ign_eof" });
    try argv.appendSlice(h.gpa, args);
    const p = try h.spawn("s_client", argv.items, .{ .stdin_data = request });
    _ = p.waitFor(10_000) orelse {
        p.forceKill();
        return t.fail("openssl s_client did not finish", .{});
    };
    return p.log();
}

const healthz = "GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

/// TLS request with the std client (negotiates TLS 1.3).
fn stdRequest(h: *Harness, port: u16) ![]const u8 {
    return h.tlsRaw(port, null, healthz, 3000);
}

const Wave = struct {
    h: *Harness,
    port: u16,
    floor: Version,
    failures: std.atomic.Value(u32) = .init(0),
    gate: std.atomic.Value(u32) = .init(0),

    fn worker(wave: *Wave, index: usize) void {
        var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
        defer arena.deinit();
        var local = wave.h.*;
        local.gpa = arena.allocator();
        // Keep this thread's child processes and log files to itself.
        local.processes = .empty;
        local.spawn_count = 1000 * (index + 1);
        // Barrier: start all four handshakes together.
        _ = wave.gate.fetchAdd(1, .acq_rel);
        while (wave.gate.load(.acquire) < 4) std.atomic.spinLoopHint();
        const ok = if (index % 2 == 0 and wave.floor == .tls1_2) blk: {
            // A full TLS 1.2 exchange needs OpenSSL; without it, stop after
            // ServerHello.
            if (sClient(&local, wave.port, &.{ "-tls1_2", "-alpn", "http/1.1" }, healthz) catch break :blk false) |transcript| {
                break :blk t.contains(transcript, "ALPN protocol: http/1.1") and t.contains(transcript, "HTTP/1.1 404 Not Found");
            }
            const result = hello(&local, wave.port, .tls1_2) catch break :blk false;
            break :blk result.accepted and result.version == 0x0303 and std.mem.eql(u8, result.alpn, "http/1.1");
        } else blk: {
            const raw = stdRequest(&local, wave.port) catch break :blk false;
            break :blk t.startsWith(raw, "HTTP/1.1 404 Not Found\r\n");
        };
        if (!ok) _ = wave.failures.fetchAdd(1, .monotonic);
    }
};

fn runFloor(floor: Version, use_poll: bool) !void {
    const h = try Harness.create(h_name(floor));
    defer h.destroy();
    errdefer h.dumpLogs();
    h.use_poll = use_poll;
    const ports = try h.freePorts(2);
    const port = ports[0];
    const admin_port = ports[1];
    _ = try h.bootstrap(h.root, null);
    const certificate = h.path("tracker-chain.pem");
    const private_key = h.path("tracker-key.pem");
    if (h.findTool("openssl")) |openssl| {
        _ = try h.runOk(&.{
            openssl,         "req",       "-x509",                               "-newkey",   "rsa:2048", "-sha256", "-nodes",
            "-keyout",       private_key, "-out",                                certificate, "-days",    "1",       "-subj",
            "/CN=localhost", "-addext",   "subjectAltName=DNS:localhost,IP:::1",
        }, 30_000);
    } else {
        try h.selfSigned("localhost", "1", certificate, private_key);
    }
    const config = h.path("zopentracker.json");
    try h.writeJson(config, .{
        .version = 2,
        .network = .{ .mode = "ipv6_only", .bind = "::1", .tracker_tcp_port = port, .tracker_udp_port = port, .tcp_workers = 4 },
        .tracker_tcp = .{
            .transport = "tls",
            .tls = .{
                .certificate_chain_file = certificate,
                .private_key_file = private_key,
                .minimum_version = @tagName(floor),
                .handshake_timeout_seconds = 2,
                .max_concurrent_handshakes = 4,
            },
        },
        .admin = .{ .enabled = true, .bind = "::1", .port = admin_port },
    });
    const p = try h.spawn("tls-tracker", &.{ h.driver, "--config", config }, .{ .cwd = h.root });

    // Ready when a handshake at the floor version completes.
    {
        const deadline = t.nowMs(h.io) + 8000;
        while (true) {
            if (p.exited()) return t.fail("tracker exited during startup: {f}", .{p.term});
            const result = hello(h, port, floor) catch |err| retry: {
                try t.tolerate(err);
                break :retry HelloResult{ .accepted = false };
            };
            if (result.accepted) break;
            if (t.nowMs(h.io) >= deadline) return t.fail("TLS listener did not become ready", .{});
            t.sleepMs(h.io, 50);
        }
    }
    // Version floor and ALPN.
    const v12 = try hello(h, port, .tls1_2);
    if (floor == .tls1_3) {
        try t.check(!v12.accepted or v12.version != 0x0303, "TLS 1.3 minimum accepted a TLS 1.2 client", .{});
    } else {
        try t.check(v12.accepted and v12.version == 0x0303, "TLS 1.2 client was not accepted at the 1.2 floor", .{});
        try t.check(std.mem.eql(u8, v12.alpn, "http/1.1"), "unexpected negotiated ALPN: {s}", .{v12.alpn});
    }
    const v13 = try hello(h, port, .tls1_3);
    try t.check(v13.accepted and v13.version == 0x0304, "TLS 1.3 ClientHello was not answered with TLS 1.3", .{});
    const response = try stdRequest(h, port);
    try t.check(t.startsWith(response, "HTTP/1.1 404 Not Found\r\n"), "unexpected TLS 1.3 response: {s}", .{response[0..@min(response.len, 120)]});

    // Exact pinned-version requests with ALPN through OpenSSL, when present.
    for ([_]Version{ .tls1_2, .tls1_3 }) |version| {
        const flag = if (version == .tls1_2) "-tls1_2" else "-tls1_3";
        const transcript = try sClient(h, port, &.{ flag, "-alpn", "http/1.1" }, healthz) orelse break;
        if (version == .tls1_2 and floor == .tls1_3) {
            try t.check(!t.contains(transcript, "HTTP/1.1 404 Not Found"), "TLS 1.3 minimum served a TLS 1.2 OpenSSL client", .{});
            continue;
        }
        try t.expectContains(transcript, "ALPN protocol: http/1.1");
        try t.expectContains(transcript, "HTTP/1.1 404 Not Found");
    }

    // Drive all four handshake workers through concurrent exchanges.
    for (0..6) |_| {
        var wave: Wave = .{ .h = h, .port = port, .floor = floor };
        var threads: [4]std.Thread = undefined;
        for (&threads, 0..) |*thread, index| thread.* = try std.Thread.spawn(.{}, Wave.worker, .{ &wave, index });
        for (threads) |thread| thread.join();
        try t.check(wave.failures.load(.monotonic) == 0, "unexpected concurrent TLS response", .{});
    }

    // Four stalled handshakes do not delay the local admin listener.
    {
        var slow: [4]std.Io.net.Stream = undefined;
        for (&slow) |*stream| {
            stream.* = try h.tcpConnect(.ip6, port, 3000);
            var buffer: [8]u8 = undefined;
            var writer = stream.writer(h.io, &buffer);
            try writer.interface.writeAll("\x16");
            try writer.interface.flush();
        }
        defer for (slow) |stream| stream.close(h.io);
        t.sleepMs(h.io, 100);
        const started = t.nowMs(h.io);
        const health = try h.httpRaw(.ip6, admin_port, healthz, 2000);
        const elapsed = t.nowMs(h.io) - started;
        try t.check(t.startsWith(health, "HTTP/1.1 404 Not Found\r\n"), "legacy admin route did not stay unpublished under TLS saturation", .{});
        try t.check(elapsed < 1000, "legacy admin route took {d} ms under TLS saturation", .{elapsed});
    }
    // Plaintext HTTP on the TLS port gets no HTTP reply.
    {
        const raw = h.httpRaw(.ip6, port, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n", 3000) catch |err| refused: {
            try t.tolerate(err);
            break :refused "";
        };
        try t.check(!t.startsWith(raw, "HTTP/"), "TLS listener accepted plaintext HTTP", .{});
    }
    if (comptime t.is_windows) {
        p.forceKill();
    } else {
        p.signal(.TERM);
        const term = p.waitFor(5000) orelse blk: {
            p.forceKill();
            break :blk p.term;
        };
        const ok = switch (term) {
            .exited => |code| code == 0,
            .signal => |sig| sig == .TERM,
            else => false,
        };
        try t.check(ok, "tracker exited with {f}", .{term});
    }
}

fn h_name(floor: Version) []const u8 {
    return if (floor == .tls1_2) "tls-floor-12" else "tls-floor-13";
}

test "TLS listener with a TLS 1.2 floor" {
    try runFloor(.tls1_2, true);
}

test "TLS listener with a TLS 1.3 floor" {
    try runFloor(.tls1_3, false);
}

fn mismatchedPair(h: *Harness, m: *t.Managed) !void {
    try h.selfSigned("localhost", "2", h.path("chain.pem"), h.path("key.pem"));
    try h.selfSigned("localhost", "2", h.path("other-chain.pem"), h.path("other-key.pem"));
    m.set("network.mode", "ipv6_only");
    m.set("network.bind", "::1");
    m.set("network.tracker_tcp_port", m.tracker_port);
    m.set("network.tracker_udp_port", m.tracker_port);
    m.set("tracker_tcp.transport", "tls");
    m.set("tracker_tcp.tls", .{ .certificate_chain_file = h.path("chain.pem"), .private_key_file = h.path("key.pem") });
    m.set("admin", .{ .enabled = true, .bind = "::1", .port = m.admin_port });
}

test "a handshake that is far too long is ended at once" {
    const h = try Harness.create("tls-long-hello");
    defer h.destroy();
    errdefer h.dumpLogs();
    var m = try t.Managed.init(h, "tls-long-hello-admin");
    try mismatchedPair(h, &m);
    m.set("network.shutdown_grace_seconds", 20);
    m.set("rate_limits.enabled", false);
    m.set("tracker_tcp.tls.handshake_timeout_seconds", 15);
    const p = try m.start("tls-long-hello");

    // A ClientHello of 131,000 bytes, as records of 15,000. The last one is missing.
    const record = "\x16\x03\x01\x3a\x98";
    var bytes: [8 * (record.len + 15_000)]u8 = @splat('a');
    for (0..8) |i| bytes[i * (record.len + 15_000) ..][0..record.len].* = record.*;
    bytes[record.len..][0..6].* = "\x01\x01\xff\xb8\x03\x03".*;

    const before = if (comptime t.is_linux) try p.memoryKib() else {};
    var streams: [200]std.Io.net.Stream = undefined;
    var opened: usize = 0;
    defer for (streams[0..opened]) |stream| stream.close(h.io);
    for (&streams) |*stream| {
        stream.* = try h.tcpConnect(.ip6, m.tracker_port, 3000);
        opened += 1;
        // The tracker may have closed it before the last byte.
        var writer = stream.writer(h.io, &.{});
        writer.interface.writeAll(&bytes) catch {};
    }
    if (comptime t.is_linux) {
        const after = try p.memoryKib();
        try t.check(after.rss < before.rss + 16 * 1024, "long handshakes took {d} KiB", .{after.rss - before.rss});
    }
    const started = t.nowMs(h.io);
    for (streams) |stream| {
        var buffer: [256]u8 = undefined;
        var reader = stream.reader(h.io, &buffer);
        _ = reader.interface.discardRemaining() catch {};
    }
    try t.check(t.nowMs(h.io) - started < 8000, "long handshakes were not ended", .{});
    try t.check(t.startsWith(try stdRequest(h, m.tracker_port), "HTTP/1.1 404 Not Found\r\n"), "no answer after long handshakes", .{});
}

test "a key of another certificate is refused at start" {
    const h = try Harness.create("tls-mismatch-start");
    defer h.destroy();
    errdefer h.dumpLogs();
    var m = try t.Managed.init(h, "tls-mismatch-admin");
    try mismatchedPair(h, &m);
    m.set("tracker_tcp.tls.private_key_file", h.path("other-key.pem"));
    try h.writeJsonValue(m.config_path, m.config);
    const p = try h.startTracker("tls-mismatch-start", m.config_path);
    try t.check(p.waitFor(10_000) != null, "the tracker started with a mismatched pair", .{});
    try t.expectContains(p.log(), "The TLS certificate for the tracker cannot be used");

    m.set("tracker_tcp.tls.private_key_file", h.path("gone-key.pem"));
    try h.writeJsonValue(m.config_path, m.config);
    const missing = try h.startTracker("tls-missing-key", m.config_path);
    try t.check(missing.waitFor(10_000) != null, "the tracker started without a key", .{});
    try t.expectContains(missing.log(), "the key file does not exist. Check");
}

test "a key of another certificate is refused on reload" {
    const h = try Harness.create("tls-mismatch-reload");
    defer h.destroy();
    errdefer h.dumpLogs();
    var m = try t.Managed.init(h, "tls-mismatch-admin");
    try mismatchedPair(h, &m);
    const p = try m.start("tls-mismatch-reload");
    const api = m.api();
    const served = h.path("served-chain.pem");
    try h.copyFile(h.path("chain.pem"), served);
    try h.copyFile(h.path("other-chain.pem"), h.path("chain.pem"));
    const reply = try api.postStatus("tls-reload", "{}", "mismatched-reload");
    try t.check(reply.status == 422, "a mismatched pair was loaded: {s}", .{reply.body});
    try t.expectContains(reply.body, "tls_reload_validation_failed");
    try t.check(try verified(h, m.tracker_port, served), "the pair in use was damaged", .{});
    try t.stopGraceful(api, p);
}

/// Verified request with `ca` as the only trust anchor; true on success.
fn verified(h: *Harness, port: u16, ca: []const u8) !bool {
    const response = h.tlsGet(port, ca, "/healthz", null) catch |err| {
        try t.tolerate(err);
        return false;
    };
    return response.status == 404;
}

test "TLS certificate reload" {
    const h = try Harness.create("tls-reload");
    defer h.destroy();
    errdefer h.dumpLogs();
    var m = try t.Managed.init(h, "tls-admin");
    const certificate = h.path("tracker-chain.pem");
    const private_key = h.path("tracker-key.pem");
    const initial_certificate = h.path("tracker-initial-chain.pem");
    const next_certificate = h.path("tracker-next-chain.pem");
    const next_key = h.path("tracker-next-key.pem");
    try h.selfSigned("localhost", "2", certificate, private_key);
    try h.copyFile(certificate, initial_certificate);
    try h.selfSigned("localhost", "3", next_certificate, next_key);
    m.set("network.mode", "ipv6_only");
    m.set("network.bind", "::1");
    m.set("network.tracker_tcp_port", m.tracker_port);
    m.set("network.tracker_udp_port", m.tracker_port);
    m.set("network.tcp_workers", 4);
    m.set("tracker_tcp.transport", "tls");
    m.set("tracker_tcp.tls", .{
        .certificate_chain_file = certificate,
        .private_key_file = private_key,
        .minimum_version = "tls1_2",
        .handshake_timeout_seconds = 2,
        .max_concurrent_handshakes = 4,
    });
    m.set("admin", .{ .enabled = true, .bind = "::1", .port = m.admin_port });
    _ = try m.start("tls-reload");
    const api = m.api();
    _ = try api.get("whoami");
    const initial_status = try api.get("tls-status");
    try t.expectContains(initial_status, "\"enabled\":true");
    try t.expectContains(initial_status, "\"generation\":1");
    try t.check(try verified(h, m.tracker_port, certificate), "TLS probe failed against the initial certificate", .{});

    // A connection established before the reload keeps its generation.
    const held = try t.TlsSession.open(h, m.tracker_port, certificate, 5000);
    defer held.close();
    try h.copyFile(next_certificate, certificate);
    try h.copyFile(next_key, private_key);
    const reload = try api.post("tls-reload", "{}", "windows-tls-reload");
    try t.expectContains(reload, "\"operation\":\"tls.reload\"");
    held.setDeadline(8000);
    const held_response = try t.Response.parse(try held.exchange(healthz));
    try t.check(held_response.status == 404, "pre-reload TLS connection did not survive reload", .{});

    try t.check(try verified(h, m.tracker_port, next_certificate), "new connections were not served the reloaded certificate", .{});
    try t.check(!try verified(h, m.tracker_port, initial_certificate), "new TLS connection still authenticated as the old certificate", .{});
    const replay = try api.post("tls-reload", "{}", "windows-tls-reload");
    try t.check(std.mem.eql(u8, replay, reload), "TLS reload idempotency replay changed the response", .{});
    try t.expectContains(try api.get("tls-status"), "\"generation\":2");

    // A broken replacement is rejected and the live generation survives.
    try h.writeFile(certificate, "not a certificate");
    const invalid = try api.postStatus("tls-reload", "{}", "windows-invalid-tls");
    try t.check(invalid.status != 200, "invalid TLS reload was not rejected", .{});
    try t.expectContains(invalid.body, "tls_reload_validation_failed");
    try t.check(try verified(h, m.tracker_port, next_certificate), "failed TLS reload damaged the live certificate", .{});
    try t.expectContains(try api.get("tls-status"), "\"generation\":2");
}

fn waitGeneration(h: *Harness, api: t.Api, generation: u32, limit_ms: i64) !void {
    const deadline = t.nowMs(h.io) + limit_ms;
    while (!t.contains(try api.get("tls-status"), h.fmt("\"generation\":{d}", .{generation}))) {
        if (t.nowMs(h.io) > deadline) return t.fail("certificate generation {d} did not arrive: {s}", .{ generation, try api.get("tls-status") });
        t.sleepMs(h.io, 100);
    }
}

test "renewed TLS certificates are picked up without a request" {
    const h = try Harness.create("tls-auto-reload");
    defer h.destroy();
    errdefer h.dumpLogs();
    var m = try t.Managed.init(h, "tls-auto-admin");
    const certificate = h.path("chain.pem");
    const private_key = h.path("key.pem");
    const next_certificate = h.path("next-chain.pem");
    const next_key = h.path("next-key.pem");
    try h.selfSigned("localhost", "2", certificate, private_key);
    try h.selfSigned("localhost", "3", next_certificate, next_key);
    m.set("network.mode", "ipv6_only");
    m.set("network.bind", "::1");
    m.set("network.tracker_tcp_port", m.tracker_port);
    m.set("network.tracker_udp_port", m.tracker_port);
    // One network may use a quarter of them, and the held connection takes one.
    m.set("network.tcp_workers", 8);
    m.set("tracker_tcp.transport", "tls");
    m.set("tracker_tcp.tls", .{ .certificate_chain_file = certificate, .private_key_file = private_key });
    // Long enough to hold a silent connection across the renewal.
    m.set("network.header_timeout_seconds", 60);
    m.set("network.shutdown_grace_seconds", 60);
    m.set("admin", .{ .enabled = true, .bind = "::1", .port = m.admin_port });
    const p = try m.start("tls-auto-reload");
    const api = m.api();
    const status = try t.expectFind(try api.get("tls-status"), "\"auto_reload\":true,\"certificate_expires_at\":#}");
    const expires = status.int(0);
    try t.expectContains(try api.get("tls-status"), "\"management_tls\":{\"enabled\":false,\"generation\":0}");
    try t.expectContains(try api.get("metrics"), h.fmt("zopentracker_tls_certificate_expiry_timestamp_seconds {d}\n", .{expires}));

    const held = try t.TlsSession.open(h, m.tracker_port, certificate, 5000);
    defer held.close();
    // Half of a renewal: the live pair stays in use, with one warning.
    try h.copyFile(next_certificate, certificate);
    const warning = "The changed TLS certificate for the tracker was not accepted";
    const deadline = t.nowMs(h.io) + 20_000;
    while (!t.contains(p.log(), warning)) {
        if (t.nowMs(h.io) > deadline) return t.fail("the mismatched pair was not reported", .{});
        t.sleepMs(h.io, 200);
    }
    try waitGeneration(h, api, 1, 0);
    // The other half completes it.
    try h.copyFile(next_key, private_key);
    try waitGeneration(h, api, 2, 20_000);
    try t.check(try verified(h, m.tracker_port, next_certificate), "the renewed certificate is not served", .{});
    held.setDeadline(8000);
    const response = try t.Response.parse(try held.exchange(healthz));
    try t.check(response.status == 404, "the open connection did not survive", .{});
    try t.check(std.mem.count(u8, p.log(), warning) == 1, "the mismatched pair was reported more than once", .{});
    const renewed = try t.expectFind(try api.get("tls-status"), "\"certificate_expires_at\":#}");
    try t.check(renewed.int(0) > expires, "the shown expiry did not change", .{});
    try t.stopGraceful(api, p);
}

test "SIGHUP checks the certificate files at once" {
    if (comptime @import("builtin").os.tag == .windows) return error.SkipZigTest;
    const h = try Harness.create("tls-sighup");
    defer h.destroy();
    errdefer h.dumpLogs();
    var m = try t.Managed.init(h, "tls-hup-admin");
    const certificate = h.path("chain.pem");
    const private_key = h.path("key.pem");
    try h.selfSigned("localhost", "2", certificate, private_key);
    m.set("network.mode", "ipv6_only");
    m.set("network.bind", "::1");
    m.set("network.tracker_tcp_port", m.tracker_port);
    m.set("network.tracker_udp_port", m.tracker_port);
    m.set("tracker_tcp.transport", "tls");
    // Without the regular check, only the signal can have done it.
    m.set("tracker_tcp.tls", .{ .certificate_chain_file = certificate, .private_key_file = private_key, .auto_reload = false });
    m.set("admin", .{ .enabled = true, .bind = "::1", .port = m.admin_port });
    const p = try m.start("tls-sighup");
    const api = m.api();
    try h.selfSigned("localhost", "3", h.path("next-chain.pem"), h.path("next-key.pem"));
    try h.copyFile(h.path("next-chain.pem"), certificate);
    try h.copyFile(h.path("next-key.pem"), private_key);
    p.signal(.HUP);
    try waitGeneration(h, api, 2, 4000);
    try t.check(try verified(h, m.tracker_port, certificate), "the new certificate is not served", .{});
    // Nothing changed: nothing happens, and the tracker keeps running.
    p.signal(.HUP);
    t.sleepMs(h.io, 1500);
    try waitGeneration(h, api, 2, 0);
    try t.stopGraceful(api, p);
}

test "clients refused for lack of memory are logged" {
    if (comptime !t.is_linux) return error.SkipZigTest;
    const h = try Harness.create("tls-memory");
    defer h.destroy();
    errdefer h.dumpLogs();
    var m = try t.Managed.init(h, "tls-memory-admin");
    try h.selfSigned("localhost", "2", h.path("chain.pem"), h.path("key.pem"));
    m.set("network.mode", "ipv6_only");
    m.set("network.bind", "::1");
    m.set("network.tracker_tcp_port", m.tracker_port);
    m.set("network.tracker_udp_port", m.tracker_port);
    m.set("rate_limits.enabled", false);
    m.set("tracker_tcp.transport", "tls");
    m.set("tracker_tcp.tls", .{ .certificate_chain_file = h.path("chain.pem"), .private_key_file = h.path("key.pem") });
    m.set("admin", .{ .enabled = true, .bind = "::1", .port = m.admin_port });
    const p = try m.start("tls-memory");
    const mbedtls = t.contains(try m.api().get("metrics"), "tls_backend=\"mbedtls\"");

    // Leaves the tracker 1 MiB.
    try limitMemory(p, try writableMemory(h, p) + 1024 * 1024);

    const started = t.nowMs(h.io);
    var served: usize = 0;
    for (0..40) |_| {
        const answer = stdRequest(h, m.tracker_port) catch continue;
        if (t.startsWith(answer, "HTTP/1.1 404")) served += 1;
    }
    var refused = served < 40;
    if (mbedtls) {
        // One client at a time fits.
        try t.check(served == 40, "only {d} of 40 clients were served", .{served});
        // Many at once do not.
        var sessions: std.ArrayList(*t.TlsSession) = .empty;
        defer for (sessions.items) |session| session.close();
        for (0..60) |_| try sessions.append(h.gpa, t.TlsSession.open(h, m.tracker_port, null, 3000) catch break);
        refused = sessions.items.len < 60;
        try t.check(refused, "60 clients at once fit into 1 MiB", .{});
        t.sleepMs(h.io, 200);
    }
    try t.check(!p.exited(), "the tracker ended", .{});
    if (refused) {
        // Not a line for each of them.
        const lines = std.mem.count(u8, p.log(), "Clients turned away since the last report: ");
        const most = 1 + @divFloor(t.nowMs(h.io) - started, 10_000);
        try t.check(lines >= 1 and lines <= most, "{d} lines about refused clients: {s}", .{ lines, p.log() });
    }
}

test "HTTPS works again after memory was short from the first client on" {
    if (comptime !t.is_linux) return error.SkipZigTest;
    // It depends on chance how far the first uses get.
    for (0..3) |_| try recoverFromShortage();
}

fn recoverFromShortage() !void {
    const h = try Harness.create("tls-recovery");
    defer h.destroy();
    errdefer h.dumpLogs();
    var m = try t.Managed.init(h, "tls-recovery-admin");
    try h.selfSigned("localhost", "2", h.path("chain.pem"), h.path("key.pem"));
    m.set("network.mode", "ipv6_only");
    m.set("network.bind", "::1");
    m.set("network.tracker_tcp_port", m.tracker_port);
    m.set("network.tracker_udp_port", m.tracker_port);
    m.set("rate_limits.enabled", false);
    m.set("tracker_tcp.transport", "tls");
    m.set("tracker_tcp.tls", .{ .certificate_chain_file = h.path("chain.pem"), .private_key_file = h.path("key.pem") });
    m.set("admin", .{ .enabled = true, .bind = "::1", .port = m.admin_port });
    // Makes glibc ask for memory in small steps, and for all threads together.
    var environment = try h.environ.createMap(h.gpa);
    try environment.put("GLIBC_TUNABLES", "glibc.malloc.arena_max=1:glibc.malloc.top_pad=4096");
    try h.writeJsonValue(m.config_path, m.config);
    const p = try h.spawn("tls-recovery", &.{ h.driver, "--config", m.config_path }, .{ .environ_map = &environment });
    m.process = p;
    try h.waitHealthy(p, m.api());

    const size = try writableMemory(h, p);
    try limitMemory(p, size);
    // Handshakes that have only begun use up what is left.
    var begun: [40]std.Io.net.Stream = undefined;
    for (&begun) |*stream| {
        stream.* = try h.tcpConnect(.ip6, m.tracker_port, 2000);
        var writer = stream.writer(h.io, &.{});
        writer.interface.writeAll("\x16") catch {};
    }
    // Each step gets a little further before memory runs out, so that every
    // first use of something fails once.
    var refused: usize = 0;
    for (0..300) |step| {
        try limitMemory(p, size + step * 4096);
        const answer = stdRequest(h, m.tracker_port) catch "";
        if (answer.len == 0) refused += 1;
        try t.check(!p.exited(), "the tracker ended with {d} KiB left", .{step * 4});
    }
    for (begun) |stream| stream.close(h.io);
    // Mbed TLS uses the memory of the tracker, which grows in larger steps.
    const mbedtls = t.contains(try m.api().get("metrics"), "tls_backend=\"mbedtls\"");
    try t.check(mbedtls or refused > 5, "only {d} clients were refused", .{refused});
    try limitMemory(p, std.math.maxInt(u64));
    for (0..40) |_| {
        const answer = try stdRequest(h, m.tracker_port);
        try t.check(t.startsWith(answer, "HTTP/1.1 404"), "not served: {s}", .{answer});
    }
    try t.apiShutdown(m.api(), p, 14_000);
    // The last ones are reported at the stop.
    var logged: usize = 0;
    var lines = std.mem.splitSequence(u8, p.log(), "Clients turned away since the last report: ");
    _ = lines.first();
    while (lines.next()) |line| logged += try std.fmt.parseInt(usize, line[0..std.mem.findNone(u8, line, "0123456789").?], 10);
    try t.check(logged >= refused, "{d} clients were refused, but only {d} logged", .{ refused, logged });
}

/// Limits what `writableMemory` counts. A limit on addresses would not do: libc
/// reserves many of them for each thread long before it uses them.
fn limitMemory(p: *t.Process, bytes: u64) !void {
    const limit: std.os.linux.rlimit = .{ .cur = bytes, .max = std.math.maxInt(u64) };
    const result = std.os.linux.prlimit(p.os_id, .DATA, &limit, null);
    try t.check(std.os.linux.errno(result) == .SUCCESS, "no limit could be set", .{});
}

/// Bytes that `p` could write to without asking for more memory.
fn writableMemory(h: *Harness, p: *t.Process) !u64 {
    const file = try std.Io.Dir.cwd().openFile(h.io, h.fmt("/proc/{d}/status", .{p.os_id}), .{});
    defer file.close(h.io);
    var buffer: [4096]u8 = undefined;
    const status = buffer[0..try file.readStreaming(h.io, &.{&buffer})];
    var fields = std.mem.tokenizeAny(u8, status[std.mem.find(u8, status, "VmData:").? + 7 ..], " \t");
    return try std.fmt.parseInt(u64, fields.next().?, 10) * 1024;
}
