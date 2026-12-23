//! Remote management over its own TLS-only dual-stack listener: readiness,
//! route isolation, slow-handshake isolation, connection capacity, bounded
//! bodies, certificate validation, plaintext refusal, dedicated counters,
//! idempotent reload, equal admins and revocation, audited source
//! fingerprints, principal/source throttling and remote shutdown.
//! Ported from tests/posix_remote_management.py and
//! tests/windows_remote_management_integration.ps1.
const std = @import("std");
const t = @import("harness");

const Harness = t.Harness;

fn metric(text: []const u8, name: []const u8) !u64 {
    return t.expectMetric(text, name);
}

const PrincipalLoad = struct {
    h: *Harness,
    port: u16,
    token: []const u8,
    ca: []const u8,
    limited: std.atomic.Value(u32) = .init(0),

    fn worker(load: *PrincipalLoad) void {
        var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
        defer arena.deinit();
        var local = load.h.*;
        local.gpa = arena.allocator();
        const api: t.Api = .{ .h = &local, .port = load.port, .token = load.token, .ca = load.ca };
        for (0..15) |_| {
            if (api.status("GET", "health", null, null) != 200) _ = load.limited.fetchAdd(1, .monotonic);
        }
    }
};

test "remote management over TLS" {
    const h = try Harness.create("remote-management");
    defer h.destroy();
    errdefer h.dumpLogs();
    var m = try t.Managed.init(h, "remote-primary");
    const certificate = h.path("management-chain.pem");
    const wrong_certificate = h.path("wrong-chain.pem");
    try h.selfSigned("localhost", "2", certificate, h.path("management-key.pem"));
    try h.selfSigned("wrong.invalid", "2", wrong_certificate, h.path("wrong-key.pem"));
    const management_port = try h.freePort();
    m.set("network.mode", "ipv6_only");
    m.set("network.bind", "::1");
    m.set("network.tracker_tcp_port", m.tracker_port);
    m.set("network.tracker_udp_port", m.tracker_port);
    m.set("network.tcp_workers", 2);
    m.set("admin", .{ .enabled = true, .bind = "::1", .port = m.admin_port });
    m.set("management", .{
        .remote_enabled = true,
        .bind = "::",
        .port = management_port,
        .network_mode = "dual_stack",
        .tcp_backlog = 16,
        .workers = 2,
        .max_connections = 2,
        .header_timeout_seconds = 2,
        .write_timeout_seconds = 2,
        .requests_per_second = 1,
        .burst = 64,
        .max_source_prefixes = 64,
        .principal_requests_per_second = 1,
        .principal_burst = 16,
        .max_principals = 64,
        .tls = .{
            .certificate_chain_file = certificate,
            .private_key_file = h.path("management-key.pem"),
            .minimum_version = "tls1_2",
            .handshake_timeout_seconds = 2,
            .max_concurrent_handshakes = 2,
        },
    });
    try h.writeJsonValue(m.config_path, m.config);
    const p = try h.startTracker("remote-management", m.config_path);

    // Ready when an unauthenticated TLS health request answers 401.
    {
        var ready = false;
        for (0..80) |_| {
            if (p.exited()) return t.fail("tracker exited during startup: {f}", .{p.term});
            if (h.tlsGet(management_port, certificate, "/admin/v1/health", null)) |response| {
                if (response.status == 401) {
                    ready = true;
                    break;
                }
            } else |err| try t.tolerate(err);
            t.sleepMs(h.io, 100);
        }
        try t.check(ready, "remote listener did not become ready", .{});
    }
    try t.check((try h.tlsGet(management_port, certificate, "/announce", null)).status == 404, "remote management exposed the tracker route", .{});
    try t.check((try h.tlsGet(management_port, certificate, "/metrics", null)).status == 404, "remote management exposed a legacy operational route", .{});
    const local = m.api();
    const remote: t.Api = .{ .h = h, .port = management_port, .token = m.token, .ca = certificate };
    _ = try local.get("whoami");

    // Two silent TCP clients occupy both workers in the TLS handshake phase,
    // because local addresses have no share. Local administration stays
    // responsive.
    {
        var slow: [2]std.Io.net.Stream = undefined;
        for (&slow) |*stream| stream.* = try h.tcpConnect(.ip6, management_port, 3000);
        defer for (slow) |stream| stream.close(h.io);
        t.sleepMs(h.io, 250);
        const saturated = try local.get("metrics");
        try t.check(try metric(saturated, "zopentracker_management_active_connections") == 2 and
            try metric(saturated, "zopentracker_management_active_tls_handshakes") == 2, "slow TLS clients did not occupy the workers", .{});
        try t.expectContains(try local.get("health"), "\"ok\":true");
    }

    for (0..60) |_| {
        if (try metric(try local.get("metrics"), "zopentracker_management_active_connections") == 0) break;
        t.sleepMs(h.io, 50);
    } else return t.fail("closed management connections were not released", .{});

    // Two established TLS sessions reach capacity; a third is refused and
    // counted.
    {
        var held: [2]*t.TlsSession = undefined;
        var opened: usize = 0;
        defer for (held[0..opened]) |session| session.close();
        for (&held) |*session| {
            session.* = try t.TlsSession.open(h, management_port, certificate, 3000);
            opened += 1;
        }
        var reached = false;
        for (0..40) |_| {
            const held_metrics = try local.get("metrics");
            if (try metric(held_metrics, "zopentracker_management_active_connections") == 2 and
                try metric(held_metrics, "zopentracker_management_active_tls_handshakes") == 0)
            {
                reached = true;
                break;
            }
            t.sleepMs(h.io, 50);
        }
        try t.check(reached, "established management connections did not reach capacity", .{});
        if (h.tlsGet(management_port, certificate, "/admin/v1/health", null)) |_| {
            return t.fail("management accepted a connection above capacity", .{});
        } else |err| try t.tolerate(err);
        try t.check(try metric(try local.get("metrics"), "zopentracker_management_connection_rejected_total") >= 1, "management capacity rejection was not counted", .{});
        // The held sessions still complete a request after the rejection.
        for (held) |session| {
            session.setDeadline(3000);
            const raw = try session.exchange("GET /admin/v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            try t.check((try t.Response.parse(raw)).status == 401, "held management connection failed after the capacity test", .{});
        }
    }

    // Oversized bodies fail closed before they are read.
    {
        const raw = try h.tlsRaw(management_port, certificate, "POST /admin/v1/reload HTTP/1.1\r\nHost: localhost\r\n" ++
            "Content-Type: application/json\r\nContent-Length: 65537\r\nConnection: close\r\n\r\n", 3000);
        try t.check((try t.Response.parse(raw)).status == 400, "oversized remote management body did not fail closed", .{});
    }
    // The wrong trust anchor is refused.
    if (h.tlsGet(management_port, wrong_certificate, "/admin/v1/health", null)) |_| {
        return t.fail("remote management accepted the wrong certificate authority", .{});
    } else |err| try t.tolerate(err);
    // Plaintext HTTP on the TLS port gets no HTTP reply.
    {
        const raw = h.httpRaw(.ip6, management_port, "GET /admin/v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", 3000) catch |err| refused: {
            try t.tolerate(err);
            break :refused "";
        };
        try t.check(!t.startsWith(raw, "HTTP/"), "remote listener accepted plaintext", .{});
    }

    // Authenticated remote API and dedicated counters.
    _ = try remote.get("whoami");
    try t.expectContains(try remote.get("health"), "\"ok\":true");
    const metrics_text = try remote.get("metrics");
    try t.expectContains(metrics_text, "zopentracker_uptime_seconds");
    for ([_]struct { []const u8, u64 }{
        .{ "zopentracker_management_remote_enabled", 1 },
        .{ "zopentracker_management_workers", 2 },
        .{ "zopentracker_management_max_connections", 2 },
        .{ "zopentracker_management_max_tls_handshakes", 2 },
    }) |expected| {
        try t.check(try metric(metrics_text, expected[0]) == expected[1], "{s} did not match configured capacity", .{expected[0]});
    }
    for ([_][]const u8{
        "zopentracker_management_requests_total",
        "zopentracker_management_auth_failures_total",
        "zopentracker_management_tls_handshakes_total",
        "zopentracker_management_tls_handshake_failures_total",
    }) |name| {
        try t.check(try metric(metrics_text, name) >= 1, "{s} did not observe live traffic", .{name});
    }
    const first_reload = try remote.post("reload", "{}", "remote-service-reload");
    try t.check(std.mem.eql(u8, first_reload, try remote.post("reload", "{}", "remote-service-reload")), "idempotent reload replay diverged", .{});

    // Equal administrators and independent revocation.
    const created = try remote.post("admins", .{ .name = "remote-secondary", .expires_in_seconds = 3600 }, "remote-admin-add");
    const secondary_token = try t.expectFind(created, "\"token\":{\"id\":#,\"value\":\"%\"");
    const secondary = remote.withToken(secondary_token.get(1));
    _ = try secondary.get("whoami");
    _ = try secondary.get("health");
    _ = try remote.post("admin-token-revoke", .{ .token_id = secondary_token.int(0) }, "remote-admin-token-revoke");
    try t.check(secondary.status("GET", "health", null, null) == 401, "revoked remote administrator remained authenticated", .{});
    _ = try remote.get("health");
    {
        const audit = try remote.get("audit");
        const fingerprint = (try t.expectFind(audit, "\"remote_source_fingerprint\":\"%\"")).get(0);
        try t.check(fingerprint.len == 32, "remote audit fingerprint was not 32 hex digits", .{});
    }

    // Principal throttling: 30 concurrent requests from two threads.
    {
        var load: PrincipalLoad = .{ .h = h, .port = management_port, .token = m.token, .ca = certificate };
        var threads: [2]std.Thread = undefined;
        for (&threads) |*thread| thread.* = try std.Thread.spawn(.{}, PrincipalLoad.worker, .{&load});
        for (threads) |thread| thread.join();
        try t.check(load.limited.load(.monotonic) > 0, "administrator-token rate limit did not fail closed", .{});
        try t.check(try metric(try local.get("metrics"), "zopentracker_management_principal_rate_limited_total") >= 1, "principal rate-limit counter omitted live rejection", .{});
    }
    // Source-prefix throttling under a connection burst.
    for (0..100) |_| {
        const stream = h.tcpConnect(.ip6, management_port, 1000) catch continue;
        stream.close(h.io);
    }
    t.sleepMs(h.io, 500);
    try t.check(try metric(try local.get("metrics"), "zopentracker_management_source_rate_limited_total") >= 1, "source-prefix rate limit did not fail closed under a burst", .{});

    t.sleepMs(h.io, 2000);
    _ = try remote.post("shutdown", "{}", "remote-service-shutdown");
    try p.expectCleanExit(10_000);
}
