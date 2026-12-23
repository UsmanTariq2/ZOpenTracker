//! `zig build integration-http3`: HTTP/3 (QUIC) parity with HTTPS, peer
//! address from the QUIC UDP path, Alt-Svc, post-quantum key exchange on
//! QUIC and TCP TLS, management over HTTP/3, TLS reload on both listeners,
//! busy-port runtime fallback and configuration disable.
//! Ported from tests/posix_http3.py.
//!
//! Needs `curl` with HTTP3 and `openssl` (3.5+ for X25519MLKEM768); the
//! test skips cleanly without them or when the tracker was built without
//! HTTP/3. Nothing is downloaded.
const std = @import("std");
const builtin = @import("builtin");
const t = @import("harness");

const Harness = t.Harness;

const info_hash: [20]u8 = blk: {
    var bytes: [20]u8 = undefined;
    for (&bytes, 1..) |*b, i| b.* = @intCast(i);
    break :blk bytes;
};

fn announcePath(h: *Harness, peer_id: []const u8, port: u16) []const u8 {
    return h.fmt("/announce?info_hash={s}&peer_id={s}&port={d}&uploaded=0&downloaded=0&left=100&compact=1&event=started", .{
        t.percentAll(h, &info_hash), t.percentAll(h, peer_id), port,
    });
}

const Curl = struct {
    code: ?u8,
    headers: []const u8,
    body: []const u8,
    verbose: []const u8,
};

var curl_counter: usize = 0;
var curl_path: []const u8 = "curl";
var openssl_path: []const u8 = "openssl";

fn curl(h: *Harness, args: []const []const u8, url: []const u8) !Curl {
    curl_counter += 1;
    const headers = h.path(h.fmt("curl-{d}.headers", .{curl_counter}));
    const body = h.path(h.fmt("curl-{d}.body", .{curl_counter}));
    var argv: std.ArrayList([]const u8) = .empty;
    try argv.appendSlice(h.gpa, &.{ curl_path, "-sS", "-v", "-k", "--max-time", "5", "-D", headers, "-o", body });
    try argv.appendSlice(h.gpa, args);
    try argv.append(h.gpa, url);
    const result = try h.run(argv.items, 15_000);
    return .{
        .code = result.code(),
        .headers = h.readFile(headers) catch "",
        .body = h.readFile(body) catch "",
        .verbose = result.output,
    };
}

fn altSvc(headers: []const u8) ?[]const u8 {
    var lines = std.mem.splitSequence(u8, headers, "\r\n");
    while (lines.next()) |line| {
        if (line.len > 8 and std.ascii.eqlIgnoreCase(line[0..8], "alt-svc:"))
            return std.mem.trim(u8, line[8..], " ");
    }
    return null;
}

fn sClientGroup(h: *Harness, port: u16, groups: []const u8, extra: []const []const u8) ![]const u8 {
    var argv: std.ArrayList([]const u8) = .empty;
    try argv.appendSlice(h.gpa, &.{ openssl_path, "s_client", "-connect", h.fmt("[::1]:{d}", .{port}), "-groups", groups, "-servername", "localhost", "-alpn", "http/1.1" });
    try argv.appendSlice(h.gpa, extra);
    const p = try h.spawn("s_client", argv.items, .{ .stdin_data = "" });
    _ = p.waitFor(15_000) orelse {
        p.forceKill();
        return t.fail("openssl s_client did not finish", .{});
    };
    const output = p.log();
    for ([_][]const u8{ "Negotiated TLS1.3 group: ", "Server Temp Key: ", "Peer Temp Key: " }) |label| {
        if (std.mem.find(u8, output, label)) |at| {
            const rest = output[at + label.len ..];
            var end: usize = 0;
            while (end < rest.len and (std.ascii.isAlphanumeric(rest[end]) or rest[end] == '_' or rest[end] == '-')) end += 1;
            return rest[0..end];
        }
    }
    return t.fail("no negotiated group in s_client output:\n{s}", .{output});
}

/// The host's non-loopback IPv4 address, if any (Linux only: a UDP connect
/// sends nothing and reveals the routed source address).
fn lanIpv4() ?[4]u8 {
    if (comptime builtin.os.tag != .linux) return null;
    const linux = std.os.linux;
    const fd_raw = linux.socket(linux.AF.INET, linux.SOCK.DGRAM, 0);
    if (linux.errno(fd_raw) != .SUCCESS) return null;
    const fd: i32 = @intCast(fd_raw);
    defer _ = linux.close(fd);
    var target: linux.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, 9), .addr = std.mem.nativeToBig(u32, 0xC0000201) };
    if (linux.errno(linux.connect(fd, @ptrCast(&target), @sizeOf(linux.sockaddr.in))) != .SUCCESS) return null;
    var local: linux.sockaddr.in = undefined;
    var len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    if (linux.errno(linux.getsockname(fd, @ptrCast(&local), &len)) != .SUCCESS) return null;
    const bytes: [4]u8 = @bitCast(local.addr);
    if (bytes[0] == 127 or std.mem.eql(u8, &bytes, &.{ 0, 0, 0, 0 })) return null;
    return bytes;
}

fn writeConfig(h: *Harness, name: []const u8, tcp_port: u16, admin_port: u16, http3: anytype, management_port: ?u16) ![]const u8 {
    const path = h.path(name);
    const tls = .{ .certificate_chain_file = h.path("cert.pem"), .private_key_file = h.path("key.pem"), .minimum_version = "tls1_2" };
    const base = .{
        .version = 2,
        .network = .{ .mode = "dual_stack", .bind = "::", .tracker_tcp_port = tcp_port, .tracker_udp_port = tcp_port, .tcp_workers = 2 },
        .tracker_tcp = .{ .transport = "tls", .tls = tls },
        .http3 = http3,
        .udp = .{ .workers = 1 },
        .admin = .{ .enabled = true, .bind = "::1", .port = admin_port },
    };
    var config = h.toValue(base);
    if (management_port) |port| h.setJson(&config, "management", .{
        .remote_enabled = true,
        .bind = "::",
        .port = port,
        .tls = .{ .certificate_chain_file = h.path("cert.pem"), .private_key_file = h.path("key.pem"), .minimum_version = "tls1_3", .max_concurrent_handshakes = 16 },
    });
    try h.writeJsonValue(path, config);
    return path;
}

fn startTracker(h: *Harness, config: []const u8, port: u16) !*t.Process {
    const p = try h.spawn("h3-tracker", &.{ h.driver, "--config", config }, .{ .cwd = h.root });
    const deadline = t.nowMs(h.io) + 10_000;
    while (true) {
        if (p.exited()) return t.fail("tracker exited: {f}", .{p.term});
        const response = try curl(h, &.{}, h.fmt("https://[::1]:{d}/healthz", .{port}));
        if (response.code == 0 and t.startsWith(response.headers, "HTTP/1.1")) return p;
        if (t.nowMs(h.io) > deadline) return t.fail("HTTPS listener did not become ready", .{});
        t.sleepMs(h.io, 100);
    }
}

fn stopTracker(api: t.Api, p: *t.Process) ![]const u8 {
    try t.stopGraceful(api, p);
    return p.log();
}

fn makeCertificate(h: *Harness, common_name: []const u8, key: enum { ecdsa, rsa }) !void {
    const option = if (key == .rsa) "rsa_keygen_bits:2048" else "ec_paramgen_curve:P-256";
    _ = try h.runOk(&.{
        openssl_path, "req",                                 "-x509", "-newkey",          if (key == .rsa) "rsa" else "ec", "-pkeyopt", option,  "-nodes",
        "-keyout",    h.path("key.pem"),                     "-out",  h.path("cert.pem"), "-days",                          "1",        "-subj", h.fmt("/CN={s}", .{common_name}),
        "-addext",    "subjectAltName=DNS:localhost,IP:::1",
    }, 15_000);
}

test "HTTP/3 and post-quantum TLS" {
    const h = try Harness.create("http3");
    defer h.destroy();
    errdefer h.dumpLogs();
    if (!t.options.http3) {
        std.debug.print("skipping: tracker built without HTTP/3\n", .{});
        return error.SkipZigTest;
    }
    openssl_path = try h.requireTool("openssl");
    curl_path = try h.requireTool("curl");
    {
        const version = try h.runOk(&.{ curl_path, "-V" }, 10_000);
        if (!t.contains(version, "HTTP3")) {
            std.debug.print("skipping: curl lacks HTTP3 support\n", .{});
            return error.SkipZigTest;
        }
    }
    const ports = try h.freePorts(4);
    const tcp_port = ports[0];
    const h3_port = ports[1];
    const admin_port = ports[2];
    const management_port = ports[3];
    const token = try h.bootstrap(h.root, null);
    const api: t.Api = .{ .h = h, .port = admin_port, .token = token };
    try makeCertificate(h, "localhost", .ecdsa);
    const tcp = h.fmt("https://[::1]:{d}", .{tcp_port});
    const h3 = h.fmt("https://[::1]:{d}", .{h3_port});
    const peer_a = "-ZT0001-aaaaaaaaaaaa";
    const peer_b = "-ZT0001-bbbbbbbbbbbb";

    // 1. HTTP/3 enabled.
    const config = try writeConfig(h, "h3.json", tcp_port, admin_port, .{ .enabled = true, .port = h3_port }, management_port);
    var p = try startTracker(h, config, tcp_port);
    var peer_check: []const u8 = "skipped (no non-loopback IPv4)";
    var altsvc_upgrade = false;
    {
        var r = try curl(h, &.{}, h.fmt("{s}/healthz", .{tcp}));
        const expected_alt = h.fmt("h3=\":{d}\"; ma=86400", .{h3_port});
        try t.check(altSvc(r.headers) != null and std.mem.eql(u8, altSvc(r.headers).?, expected_alt), "missing/wrong Alt-Svc on HTTPS: {s}", .{r.headers});
        try t.check(t.startsWith(r.headers, "HTTP/1.1 404"), "unexpected HTTPS status: {s}", .{r.headers});

        r = try curl(h, &.{"--http3-only"}, h.fmt("{s}{s}", .{ h3, announcePath(h, peer_a, 6881) }));
        try t.check(r.code == 0 and t.startsWith(r.headers, "HTTP/3 200"), "h3 announce failed ({?d}): {s}\n{s}", .{ r.code, r.headers, r.verbose });
        try t.check(t.contains(r.body, "8:intervali") and altSvc(r.headers) == null, "unexpected h3 announce response: {s} {s}", .{ r.headers, r.body });
        try t.check(t.contains(r.verbose, "X25519MLKEM768"), "QUIC did not negotiate X25519MLKEM768:\n{s}", .{r.verbose});

        // Loopback peers are never published, so prove the policy address
        // comes from the QUIC UDP path with the host's LAN IPv4 (if any).
        if (lanIpv4()) |lan| {
            const lan_text = h.fmt("{d}.{d}.{d}.{d}", .{ lan[0], lan[1], lan[2], lan[3] });
            r = try curl(h, &.{"--http3-only"}, h.fmt("https://{s}:{d}{s}", .{ lan_text, h3_port, announcePath(h, peer_a, 6881) }));
            try t.check(r.code == 0, "h3 announce over IPv4 failed: {s}", .{r.verbose});
            r = try curl(h, &.{}, h.fmt("https://{s}:{d}{s}", .{ lan_text, tcp_port, announcePath(h, peer_b, 6882) }));
            const expected = lan ++ [2]u8{ 0x1a, 0xe1 };
            try t.check(t.contains(r.body, &expected), "h3 peer address not taken from UDP path: {s}", .{r.body});
            peer_check = h.fmt("verified via {s}", .{lan_text});
        }

        // Same semantics: scrape and unknown paths over both transports.
        const scrape = h.fmt("/scrape?info_hash={s}", .{t.percentAll(h, &info_hash)});
        const h3_scrape = try curl(h, &.{"--http3-only"}, h.fmt("{s}{s}", .{ h3, scrape }));
        const tcp_scrape = try curl(h, &.{}, h.fmt("{s}{s}", .{ tcp, scrape }));
        try t.check(std.mem.eql(u8, h3_scrape.body, tcp_scrape.body) and t.contains(h3_scrape.body, "8:completei"), "scrape differs: h3={s} tcp={s}", .{ h3_scrape.body, tcp_scrape.body });
        r = try curl(h, &.{"--http3-only"}, h.fmt("{s}/healthz", .{h3}));
        try t.check(t.startsWith(r.headers, "HTTP/3 404") and std.mem.eql(u8, r.body, "not found\n"), "h3 404 differs: {s} {s}", .{ r.headers, r.body });

        // Alt-Svc driven upgrade: curl learns h3 from the HTTPS response
        // (informational, as in the old script).
        const cache = h.path("altsvc.txt");
        _ = try curl(h, &.{ "--alt-svc", cache }, h.fmt("https://localhost:{d}/healthz", .{tcp_port}));
        r = try curl(h, &.{ "--alt-svc", cache, "--resolve", h.fmt("localhost:{d}:::1", .{tcp_port}), "--resolve", h.fmt("localhost:{d}:::1", .{h3_port}) }, h.fmt("https://localhost:{d}/healthz", .{tcp_port}));
        altsvc_upgrade = t.startsWith(r.headers, "HTTP/3");

        // PQ hybrid on TCP TLS, classical fallback, TLS 1.2 policy.
        var group = try sClientGroup(h, tcp_port, "X25519MLKEM768:X25519", &.{});
        try t.check(std.mem.eql(u8, group, "X25519MLKEM768"), "TCP TLS negotiated {s}, expected X25519MLKEM768", .{group});
        group = try sClientGroup(h, tcp_port, "X25519", &.{});
        try t.check(std.mem.eql(u8, group, "X25519"), "TCP TLS X25519 fallback negotiated {s}", .{group});
        group = try sClientGroup(h, tcp_port, "X25519:P-256", &.{"-tls1_2"});
        try t.check(std.mem.eql(u8, group, "X25519"), "TLS 1.2 ECDHE negotiated {s}", .{group});

        // Remote management: same JSON over HTTPS and HTTP/3, Alt-Svc on the
        // management port, and a TLS reload over HTTP/3 that QUIC then serves.
        const auth = h.fmt("Authorization: Bearer {s}", .{token});
        const management_health = h.fmt("https://[::1]:{d}/admin/v1/health", .{management_port});
        const tcp_management = try curl(h, &.{ "-H", auth }, management_health);
        const expected_management_alt = h.fmt("h3=\":{d}\"; ma=86400", .{management_port});
        try t.check(altSvc(tcp_management.headers) != null and std.mem.eql(u8, altSvc(tcp_management.headers).?, expected_management_alt), "management Alt-Svc wrong: {s}", .{tcp_management.headers});
        r = try curl(h, &.{ "--http3-only", "-H", auth }, management_health);
        try t.check(r.code == 0 and t.startsWith(r.headers, "HTTP/3 200") and std.mem.eql(u8, r.body, tcp_management.body), "management over h3 failed: {s} {s}\n{s}", .{ r.headers, r.body, r.verbose });
        r = try curl(h, &.{"--http3-only"}, management_health);
        try t.check(t.startsWith(r.headers, "HTTP/3 401"), "unauthenticated h3 management not rejected: {s}", .{r.headers});
        // The second one has another key type, like a real certificate after the
        // generated one.
        inline for (.{ "reloaded", "changed-key-type" }, .{ .ecdsa, .rsa }) |name, key| {
            try makeCertificate(h, name, key);
            r = try curl(h, &.{ "--http3-only", "-H", auth, "-X", "POST", "-H", "Content-Type: application/json", "-H", h.fmt("Idempotency-Key: h3-tls-{s}", .{name}), "--data", "{}" }, h.fmt("https://[::1]:{d}/admin/v1/tls-reload", .{management_port}));
            try t.check(t.startsWith(r.headers, "HTTP/3 200"), "tls-reload over h3 failed: {s} {s}", .{ r.headers, r.body });
            const deadline = t.nowMs(h.io) + 3000;
            while (true) {
                r = try curl(h, &.{"--http3-only"}, h.fmt("{s}/healthz", .{h3}));
                if (t.contains(r.verbose, h.fmt("CN={s}", .{name}))) break;
                if (t.nowMs(h.io) > deadline) return t.fail("QUIC listener kept the old certificate:\n{s}", .{r.verbose});
                t.sleepMs(h.io, 100);
            }
            r = try curl(h, &.{}, h.fmt("{s}/healthz", .{tcp}));
            try t.check(t.contains(r.verbose, h.fmt("CN={s}", .{name})), "TCP TLS listener kept the old certificate", .{});
        }
        // The request above is for the tracker. The regular check brings
        // the same files to remote management, on both transports.
        const management_deadline = t.nowMs(h.io) + 20_000;
        while (true) {
            r = try curl(h, &.{ "--http3-only", "-H", auth }, management_health);
            const over_tcp = try curl(h, &.{ "-H", auth }, management_health);
            if (t.contains(r.verbose, "CN=changed-key-type") and t.contains(over_tcp.verbose, "CN=changed-key-type")) break;
            if (t.nowMs(h.io) > management_deadline) return t.fail("remote management kept the old certificate:\n{s}", .{r.verbose});
            t.sleepMs(h.io, 250);
        }
        // A pair that cannot be loaded changes nothing.
        try h.writeFile(h.path("key.pem"), "damaged");
        r = try curl(h, &.{ "-H", auth, "-X", "POST", "-H", "Content-Type: application/json", "-H", "Idempotency-Key: h3-tls-damaged", "--data", "{}" }, h.fmt("https://[::1]:{d}/admin/v1/tls-reload", .{management_port}));
        try t.check(t.startsWith(r.headers, "HTTP/1.1 422"), "a damaged key was accepted: {s}", .{r.headers});
        r = try curl(h, &.{"--http3-only"}, h.fmt("{s}/healthz", .{h3}));
        try t.check(t.contains(r.verbose, "CN=changed-key-type"), "QUIC lost its certificate:\n{s}", .{r.verbose});
        try makeCertificate(h, "localhost", .ecdsa);
    }
    var log = try stopTracker(api, p);
    for ([_][]const u8{ "HTTP/3 tracker ready", "HTTP/3 management ready", "HTTP/3 tracker certificate reloaded", "HTTP/3 management certificate reloaded" }) |expected| {
        try t.check(t.contains(log, expected), "missing log {s}:\n{s}", .{ expected, log });
    }

    // Idle connections that take every place make way for a client.
    {
        const small = try writeConfig(h, "small.json", tcp_port, admin_port, .{ .enabled = true, .port = h3_port, .max_connections = 4 }, null);
        p = try startTracker(h, small, tcp_port);
        var idle: [4]*t.Process = undefined;
        for (&idle) |*client| client.* = try h.spawn("h3-idle", &.{
            openssl_path, "s_client", "-quic", "-alpn", "h3", "-ign_eof", "-connect", h.fmt("[::1]:{d}", .{h3_port}),
        }, .{});
        t.sleepMs(h.io, 2800);
        for (idle) |client| try t.check(!client.exited(), "an idle QUIC client did not stay connected", .{});
        const r = try curl(h, &.{ "--http3-only", "--max-time", "4" }, h.fmt("{s}/healthz", .{h3}));
        try t.check(t.startsWith(r.headers, "HTTP/3 404"), "idle connections blocked HTTP/3: {s}", .{r.verbose});
        for (idle) |client| client.stop(2000);
        _ = try stopTracker(api, p);
    }

    // A refused request gets its answer and harms nothing else.
    {
        const path = try writeConfig(h, "refused.json", tcp_port, admin_port, .{ .enabled = true, .port = h3_port }, null);
        var settings = try h.loadJson(path);
        h.setJson(&settings, "rate_limits.enabled", false);
        try h.writeJsonValue(path, settings);
        p = try startTracker(h, path, tcp_port);
        const health = h.fmt("{s}/healthz", .{h3});
        const large = h.path("large");
        try h.writeFile(large, try std.mem.concat(h.gpa, u8, &.{ "X-Large: ", &@as([17_000]u8, @splat('x')) }));
        const refusals = [_]struct { args: []const []const u8, answer: []const u8 }{
            .{ .args = &.{ "--data-binary", h.fmt("@{s}", .{large}) }, .answer = "HTTP/3 413" },
            .{ .args = &.{ "-X", &@as([100]u8, @splat('A')) }, .answer = "HTTP/3 400" },
        };
        for (refusals) |refusal| {
            var argv: std.ArrayList([]const u8) = .empty;
            try argv.append(h.gpa, "--http3-only");
            try argv.appendSlice(h.gpa, refusal.args);
            const refused = try curl(h, argv.items, health);
            try t.check(t.startsWith(refused.headers, refusal.answer), "expected {s}: {s}\n{s}", .{ refusal.answer, refused.headers, refused.verbose });
            const next = try curl(h, &.{"--http3-only"}, health);
            try t.check(t.startsWith(next.headers, "HTTP/3 404"), "no answer after {s}: {s}", .{ refusal.answer, next.verbose });
        }

        // Header fields over the limit cost a client that request only: the
        // connection goes on.
        // Many fields, so that the tracker has read most of them by then.
        const fields = h.path("fields");
        var lines: std.ArrayList(u8) = .empty;
        for (0..40) |_| {
            try lines.appendSlice(h.gpa, "X-Field: ");
            try lines.appendNTimes(h.gpa, 'x', 500);
            try lines.append(h.gpa, '\n');
        }
        try h.writeFile(fields, lines.items);
        const large_header = h.fmt("@{s}", .{fields});
        const report = [_][]const u8{ "--http3-only", "-w", "%{exitcode} %{http_code} %{num_connects}\n" };
        const mixed = try curl(h, &(report ++ [_][]const u8{ health, "--next", "-sk" } ++ report ++
            [_][]const u8{ "-H", large_header, health, "--next", "-sk" } ++ report), health);
        for ([_][]const u8{ "0 404 1\n", "95 000 0\n", "0 404 0\n" }) |line|
            try t.check(std.mem.find(u8, mixed.verbose, line) != null, "no \"{s}\" around oversized header fields: {s}", .{ line, mixed.verbose });

        // The allocator finds the memory of earlier requests again. The one in
        // std did not on 3 CPUs and more, and took about 14 KiB for each.
        if ((std.Thread.getCpuCount() catch 1) >= 3) {
            var memory: [2]u64 = undefined;
            for (&memory, [_][]const u8{ "?[1-200]", "?[1-1500]" }) |*rss, requests| {
                const refused = try curl(h, &.{ "--http3-only", "-H", large_header }, h.fmt("{s}{s}", .{ health, requests }));
                try t.check(refused.code == 95, "oversized header fields: {s}", .{refused.verbose[refused.verbose.len -| 2000..]});
                rss.* = (try p.memoryKib()).rss;
            }
            try t.check(memory[1] <= memory[0] + 8 * 1024, "1500 requests grew memory from {d} to {d} KiB", .{ memory[0], memory[1] });
        }
        _ = try stopTracker(api, p);
    }

    // One large answer that its client takes slowly is held in memory, and no
    // second one beside it.
    {
        const path = try writeConfig(h, "scrape.json", tcp_port, admin_port, .{ .enabled = true, .port = h3_port }, null);
        var settings = try h.loadJson(path);
        h.setJson(&settings, "rate_limits.enabled", false);
        h.setJson(&settings, "tracker.max_swarms", 65536);
        h.setJson(&settings, "tracker.max_peers", 65536);
        h.setJson(&settings, "tracker.full_scrape", .{
            .enabled = true,
            .max_concurrent = 4,
            .max_entries = 65536,
            .max_response_bytes = 8 * 1024 * 1024,
        });
        try h.writeJsonValue(path, settings);
        p = try startTracker(h, path, tcp_port);
        _ = try h.runOk(&.{ h.loadgen, "--port", h.fmt("{d}", .{tcp_port}), "--requests", "60000", "--swarms", "60000", "--peers", "60000", "--start", "0", "--window", "64" }, 20_000);
        const full = h.fmt("{s}/scrape", .{h3});
        const slow = try h.spawn("h3-slow-scrape", &.{ curl_path, "-sS", "-k", "--http3-only", "--limit-rate", "20K", "--max-time", "10", "-o", h.path("slow-scrape"), full }, .{});
        for (0..50) |_| {
            t.sleepMs(h.io, 100);
            if (t.metric(try api.get("metrics"), "zopentracker_full_scrapes_total") == 1) break;
        } else return t.fail("the slow full scrape did not start", .{});
        t.sleepMs(h.io, 500);
        const refused = try curl(h, &.{"--http3-only"}, full);
        try t.check(!slow.exited() and t.contains(refused.body, "request unavailable"), "a second full scrape over HTTP/3 was not refused: {d} bytes", .{refused.body.len});
        const small = try curl(h, &.{"--http3-only"}, h.fmt("{s}{s}", .{ h3, announcePath(h, peer_a, 6881) }));
        try t.check(t.contains(small.body, "8:intervali"), "a small request was refused beside a full scrape: {s}", .{small.body});
        const over_tcp = try curl(h, &.{}, h.fmt("{s}/scrape", .{tcp}));
        try t.check(over_tcp.body.len > 1024 * 1024, "a full scrape over HTTPS was refused", .{});
        // It gives up, which makes room.
        for (0..150) |_| {
            t.sleepMs(h.io, 100);
            if ((try curl(h, &.{"--http3-only"}, full)).body.len > 1024 * 1024) break;
        } else return t.fail("full scrapes over HTTP/3 stayed refused", .{});
        _ = try stopTracker(api, p);
    }

    // 2. Runtime fallback: the HTTP/3 UDP port is already taken.
    {
        var any: std.Io.net.IpAddress = .{ .ip6 = .unspecified(h3_port) };
        const blocker = try any.bind(h.io, .{ .mode = .dgram });
        defer blocker.close(h.io);
        p = try startTracker(h, config, tcp_port);
        var r = try curl(h, &.{}, h.fmt("{s}/healthz", .{tcp}));
        try t.check(t.startsWith(r.headers, "HTTP/1.1 404") and altSvc(r.headers) == null, "fallback HTTPS wrong: {s}", .{r.headers});
        r = try curl(h, &.{}, h.fmt("{s}{s}", .{ tcp, announcePath(h, peer_a, 6881) }));
        try t.check(t.contains(r.body, "8:intervali"), "fallback announce failed: {s}", .{r.body});
        log = try stopTracker(api, p);
        try t.check(t.contains(log, "HTTP/3 is off for the tracker"), "no fallback warning:\n{s}", .{log});
    }

    // 3. Disabled by configuration.
    {
        const off = try writeConfig(h, "off.json", tcp_port, admin_port, .{ .enabled = false }, null);
        p = try startTracker(h, off, tcp_port);
        var r = try curl(h, &.{}, h.fmt("{s}/healthz", .{tcp}));
        try t.check(altSvc(r.headers) == null, "Alt-Svc advertised with http3 disabled", .{});
        r = try curl(h, &.{ "--http3-only", "--max-time", "2" }, h.fmt("{s}/healthz", .{h3}));
        try t.check(r.code != 0, "h3 served with http3 disabled", .{});
        _ = try stopTracker(api, p);
    }
    std.debug.print("HTTP/3 passed: parity, management over h3, TLS reload on QUIC+TCP, Alt-Svc, X25519MLKEM768 on QUIC and TCP, fallbacks (peer address: {s}; alt-svc upgrade: {})\n", .{ peer_check, altsvc_upgrade });
}
