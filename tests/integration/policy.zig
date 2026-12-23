//! Private tracking end to end: equal-role admins and token lifecycle,
//! token-attributed audit, passkey rotation, expiry and
//! revocation over HTTP and BEP 15/41 UDP, private staging, durable
//! accounting and its queries, live writer-lock fault and process-crash
//! recovery, ratio enforcement, obligations, bonus, v2 metainfo, soft
//! removal and reactivation, IPv6 bans and HTTP/UDP client-claim rules.
//! Ported from tests/windows_management_torrent_integration.ps1; it now runs
//! on every platform.
const std = @import("std");
const t = @import("harness");

const Harness = t.Harness;
const Family = t.Family;
const none: ?u64 = null;
const no_string: ?[]const u8 = null;

const hash = "1234567890abcdef1234567890abcdef12345678";
const udp_peer = "-ZT0001-UDPPRIVATE01";
const families = [_]Family{ .ip6, .ip4 };

const Fixture = struct {
    h: *Harness,
    port: u16,

    /// GET /<passkey>/announce with cumulative counters; returns the body.
    fn privateAnnounce(f: Fixture, peer: []const u8, passkey: []const u8, uploaded: u64, downloaded: u64, left: u64, event: []const u8) ![]const u8 {
        const h = f.h;
        const response = try h.http(.ip6, f.port, h.fmt(
            "GET /{s}/announce?info_hash={s}&peer_id={s}&port=6881&uploaded={d}&downloaded={d}&left={d}&event={s}&key=77&numwant=0 HTTP/1.1\r\n" ++
                "Host: [::1]:{d}\r\nUser-Agent: ZOpenTracker-Accounting-Integration\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            .{ passkey, t.percentAll(h, &t.hex20(hash)), peer, uploaded, downloaded, left, event, f.port },
        ));
        return response.body;
    }

    fn privateScrape(f: Fixture, passkey: []const u8) ![]const u8 {
        const h = f.h;
        const response = try h.http(.ip6, f.port, h.fmt(
            "GET /{s}/scrape?info_hash={s} HTTP/1.1\r\nHost: [::1]:{d}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            .{ passkey, t.percentAll(h, &t.hex20(hash)), f.port },
        ));
        return response.body;
    }

    /// Public announce with a raw 20-byte info_hash text and User-Agent.
    fn policyHttp(f: Fixture, info_hash: []const u8, peer: []const u8, user_agent: []const u8) ![]const u8 {
        const h = f.h;
        const response = try h.http(.ip6, f.port, h.fmt(
            "GET /announce?info_hash={s}&peer_id={s}&port=6881&uploaded=0&downloaded=0&left=1&event=started&numwant=0 HTTP/1.1\r\n" ++
                "Host: [::1]:{d}\r\nUser-Agent: {s}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            .{ info_hash, peer, f.port, user_agent },
        ));
        return response.body;
    }

    fn udpAction(f: Fixture, family: Family, info_hash: [20]u8, peer: []const u8, url_data: []const u8, event: u32) !u32 {
        return t.Udp.policyAnnounce(f.h, family, f.port, .{
            .info_hash = info_hash,
            .peer_id = t.bytes20(peer),
            .event = event,
            .key = 0x55667788,
            .url_data = url_data,
        });
    }

    fn privateUdpAction(f: Fixture, family: Family, url_data: []const u8, event: u32) !u32 {
        return f.udpAction(family, t.hex20(hash), udp_peer, url_data, event);
    }

    fn udp(f: Fixture, family: Family, info_hash: [20]u8, peer: []const u8, expect_success: bool, url_data: []const u8, event: u32) !void {
        const action = try f.udpAction(family, info_hash, peer, url_data, event);
        const expected: u32 = if (expect_success) 1 else 3;
        try t.check(action == expected, "UDP policy action {d} did not match expected {d} for {t} URLData={d}", .{ action, expected, family, url_data.len });
    }

    fn privateUdp(f: Fixture, family: Family, expect_success: bool, url_data: []const u8, event: u32) !void {
        return f.udp(family, t.hex20(hash), udp_peer, expect_success, url_data, event);
    }

    fn scrapeAbsent(f: Fixture, family: Family) !void {
        var u = try t.Udp.open(f.h, family);
        defer u.close();
        const connection_id = try u.connect(f.port, 0x01020304);
        const reply = try u.scrape(f.port, connection_id, t.hex20(hash));
        try t.check(reply.len == 20 and
            std.mem.readInt(u32, reply[0..4], .big) == 2 and
            std.mem.readInt(u32, reply[8..12], .big) == 0 and
            std.mem.readInt(u32, reply[12..16], .big) == 0 and
            std.mem.readInt(u32, reply[16..20], .big) == 0, "private swarm state was exposed through unauthenticated UDP scrape", .{});
    }
};

fn failed(body: []const u8) bool {
    return t.contains(body, "failure reason");
}

fn expectAccepted(body: []const u8, comptime what: []const u8) !void {
    if (failed(body)) return t.fail(what ++ " was rejected: {s}", .{body});
}

fn expectRejected(body: []const u8, comptime what: []const u8) !void {
    if (!failed(body)) return t.fail(what ++ " was accepted: {s}", .{body});
}

fn fieldAtLeast(text: []const u8, comptime field: []const u8, minimum: u64) bool {
    const captures = t.find(text, "\"" ++ field ++ "\":#") orelse return false;
    return captures.int(0) >= minimum;
}

/// Polls /status until it is healthy with at least `committed` commits.
fn waitCommitted(api: t.Api, committed: u64, attempts: usize) ![]const u8 {
    var status: []const u8 = "";
    for (0..attempts) |_| {
        status = try api.get("status");
        if (t.contains(status, "\"state\":\"healthy\"") and fieldAtLeast(status, "committed", committed)) return status;
        t.sleepMs(api.h.io, 100);
    }
    return t.fail("private observations were not durably committed ({d}): {s}", .{ committed, status });
}

fn expectAll(text: []const u8, needles: []const []const u8) !void {
    for (needles) |needle| try t.expectContains(text, needle);
}

test "bans and passkeys expire although an evaluation keeps failing" {
    const h = try Harness.create("failed-evaluation");
    defer h.destroy();
    errdefer h.dumpLogs();
    var m = try t.Managed.init(h, "evaluation-admin");
    m.set("network.mode", "dual_stack");
    m.set("network.bind", "::");
    m.set("network.tracker_tcp_port", m.tracker_port);
    m.set("network.tracker_udp_port", m.tracker_port);
    m.set("private.enabled", true);
    m.set("private.allow_insecure_plaintext", true);
    m.set("admin", .{ .enabled = true, .bind = "::1", .port = m.admin_port });
    _ = try h.driverOk(&.{ "break-evaluation", h.path("data/zopentracker.db") });
    const p = try m.start("failed-evaluation");
    const f: Fixture = .{ .h = h, .port = m.tracker_port };
    const api = m.api();
    _ = try api.post("groups", .{ .name = "members" }, "evaluation-group");
    const user = try api.post("users", .{ .name = "alice", .issue_http_passkey = true }, "evaluation-user");
    const passkey = (try t.expectFind(user, "\"http_passkey\":\"%\"")).get(0);
    _ = try api.post("user-groups", .{ .user = "alice", .group = "members", .action = "add" }, "evaluation-user-group");
    _ = try api.post("torrents", .{ .info_hash = hash, .size_bytes = 1, .access = "private" }, "evaluation-torrent");
    _ = try api.post("torrent-groups", .{ .info_hash = hash, .group = "members", .action = "add" }, "evaluation-torrent-group");
    try expectAccepted(try f.privateAnnounce(udp_peer, passkey, 0, 0, 1, "started"), "announce before the ban");

    _ = try api.post("bans", .{ .subject_type = "ip", .subject = "::1", .reason = "expiry fixture", .expires_in_seconds = @as(?u64, 2) }, "evaluation-ban");
    try expectRejected(try f.privateAnnounce(udp_peer, passkey, 0, 0, 1, ""), "announce during the ban");
    for (0..60) |_| {
        t.sleepMs(h.io, 100);
        if (!failed(try f.privateAnnounce(udp_peer, passkey, 0, 0, 1, ""))) break;
    } else return t.fail("the ban outlived its time", .{});

    const credential = try t.expectFind(try api.get("user-passkeys"), "\"id\":#");
    _ = try api.post("user-passkey-expire", .{ .credential_id = credential.int(0), .expires_in_seconds = 1 }, "evaluation-expire");
    for (0..60) |_| {
        t.sleepMs(h.io, 100);
        if (failed(try f.privateAnnounce(udp_peer, passkey, 0, 0, 1, ""))) break;
    } else return t.fail("the passkey outlived its time", .{});
    try t.expectContains(p.log(), "Checking for suspicious activity failed: UnknownAnomalyKind");
    try t.stopGraceful(api, p);
}

test "a stop while an evaluation waits for the database writer" {
    // Without signals only the management API can stop it, and that request
    // needs the database writer itself. The store has a unit test for the wait.
    if (comptime t.is_windows) return error.SkipZigTest;
    const h = try Harness.create("stop-while-waiting");
    defer h.destroy();
    errdefer h.dumpLogs();
    var m = try t.Managed.init(h, "waiting-admin");
    m.set("network.mode", "dual_stack");
    m.set("network.bind", "::");
    m.set("network.tracker_tcp_port", m.tracker_port);
    m.set("network.tracker_udp_port", m.tracker_port);
    m.set("private.enabled", true);
    m.set("private.allow_insecure_plaintext", true);
    m.set("admin", .{ .enabled = true, .bind = "::1", .port = m.admin_port });
    const database = h.path("data/zopentracker.db");
    _ = try h.driverOk(&.{ "break-evaluation", database });
    const p = try m.start("stop-while-waiting");
    const holder = try h.spawn("writer-lock", &.{ h.storage_fault, "hold-write-lock", database, h.path("writer-lock.ready"), "20000" }, .{});
    for (0..1000) |_| {
        if (t.contains(p.log(), "Checking for suspicious activity has to wait")) break;
        t.sleepMs(h.io, 5);
    } else return t.fail("no evaluation waited for the writer", .{});
    // It waits again for 100 ms, one second later.
    t.sleepMs(h.io, 1040);
    try t.stopGraceful(m.api(), p);
    try t.check(!holder.exited(), "the writer became free before the stop", .{});
    holder.stop(2000);
}

test "private tracking, accounting, fault recovery and client policy" {
    const h = try Harness.create("policy");
    defer h.destroy();
    errdefer h.dumpLogs();
    var m = try t.Managed.init(h, "integration-admin");
    m.set("network.mode", "dual_stack");
    m.set("network.bind", "::");
    m.set("network.tracker_tcp_port", m.tracker_port);
    m.set("network.tracker_udp_port", m.tracker_port);
    m.set("private.enabled", true);
    m.set("private.allow_insecure_plaintext", true);
    m.set("private.allow_udp_bep41_announce", true);
    // A visible but bounded commit window lets this test prove that an
    // accepted intermediate cumulative observation is lost on forced
    // termination and recovered after restart.
    m.set("accounting.commit_interval_milliseconds", 2000);
    m.set("admin", .{ .enabled = true, .bind = "::1", .port = m.admin_port });
    var server = try m.start("policy");
    const f: Fixture = .{ .h = h, .port = m.tracker_port };
    const api = m.api();
    try t.expectContains(server.log(), "Private torrents over UDP are not encrypted");

    // Equal-role administrators and token lifecycle.
    _ = try api.get("whoami");
    const created = try api.post("admins", .{ .name = "operator", .expires_in_seconds = 3600 }, "integration-admin");
    const operator_token = try t.expectFind(created, "\"token\":{\"id\":#,\"value\":\"%\"");
    const operator = api.withToken(operator_token.get(1));
    try t.check(operator.status("GET", "whoami", null, null) == 200, "new equal-role administrator could not authenticate", .{});
    _ = try operator.get("health");
    const tokens = try api.get("admin-tokens");
    try t.expectNotContains(tokens, "\"value\"");
    try t.expectNotContains(tokens, "\"digest\"");
    _ = try api.post("admin-state", .{ .name = "operator", .state = "disabled" }, "integration-admin-disable");
    try t.check(operator.status("GET", "health", null, null) == 401, "disabled administrator remained authenticated", .{});
    _ = try api.post("admin-state", .{ .name = "operator", .state = "enabled" }, "integration-admin-enable");
    _ = try operator.get("health");
    const rotated_admin = try api.post("admin-token-rotate", .{ .token_id = operator_token.int(0) }, "integration-admin-token-rotate");
    const rotated_token = try t.expectFind(rotated_admin, "\"token\":{\"id\":#,\"admin_id\":#,\"rotation_parent_id\":#,\"value\":\"%\"");
    try t.check(operator.status("GET", "health", null, null) == 401, "rotated admin token remained authenticated", .{});
    const rotated_operator = api.withToken(rotated_token.get(3));
    try t.check(rotated_operator.status("GET", "whoami", null, null) == 200, "rotated admin token could not authenticate", .{});
    _ = try rotated_operator.get("health");
    const issued_admin = try api.post("admin-token-issue", .{ .admin = "operator", .label = "automation", .expires_in_seconds = 1800 }, "integration-admin-token-issue");
    const issued_token = try t.expectFind(issued_admin, "\"token\":{\"id\":#,\"admin_id\":#,\"value\":\"%\"");
    const automation = api.withToken(issued_token.get(2));
    try t.check(automation.status("GET", "whoami", null, null) == 200, "issued admin token could not authenticate", .{});
    _ = try automation.get("health");
    _ = try api.post("admin-token-revoke", .{ .token_id = issued_token.int(0) }, "integration-admin-token-revoke");
    try t.check(automation.status("GET", "health", null, null) == 401, "revoked admin token remained authenticated", .{});

    // Token-attributed audit and plaintext TLS status.
    const audit = try api.get("audit");
    try t.expectContains(audit, "\"operation\":\"admin.token.revoke\"");
    _ = try t.expectFind(audit, "\"admin_token_id\":#");
    try t.expectNotContains(audit, "\"value\"");
    try t.expectNotContains(audit, "\"digest\"");
    try expectAll(try api.get("tls-status"), &.{ "\"enabled\":false", "\"generation\":0" });

    // Groups, users and the passkey lifecycle.
    try t.expectContains(try api.post("groups", .{ .name = "members" }, "integration-group"), "\"slot\":0");
    _ = try api.post("users", .{ .name = "alice", .issue_http_passkey = true }, "integration-user");
    _ = try api.post("user-groups", .{ .user = "alice", .group = "members", .action = "add" }, "integration-user-group");
    const rotated = try api.post("user-passkey-rotate", .{ .user = "alice", .channel = "http", .grace_seconds = 600 }, "integration-passkey-rotate");
    const credential = try t.expectFind(rotated, "\"credential\":{\"id\":#");
    try t.check((try t.expectFind(rotated, "\"passkey\":\"%\"")).get(0).len == 64, "passkey rotation did not return one new secret", .{});
    var credentials = try api.get("user-passkeys");
    try t.expectNotContains(credentials, "\"passkey\"");
    try t.expectNotContains(credentials, "\"digest\"");
    _ = try api.post("user-passkey-revoke", .{ .credential_id = credential.int(0) }, "integration-passkey-revoke");
    const accounting_credential = try api.post("user-passkeys", .{ .user = "alice", .channel = "http" }, "integration-passkey-accounting");
    const accounting_passkey = (try t.expectFind(accounting_credential, "\"passkey\":\"%\"")).get(0);
    credentials = try api.get("user-passkeys");
    _ = try t.expectFind(credentials, h.fmt("\"id\":{s}*\"revoked_at\":#", .{credential.get(0)}));
    const udp_issued = try api.post("user-passkeys", .{ .user = "alice", .channel = "udp" }, "integration-passkey-udp");
    const udp_credential = try t.expectFind(udp_issued, "\"credential\":{\"id\":#");
    const udp_passkey = (try t.expectFind(udp_issued, "\"passkey\":\"%\"")).get(0);
    _ = try api.post("user-passkey-expire", .{ .credential_id = udp_credential.int(0), .expires_in_seconds = 600 }, "integration-passkey-expire");
    _ = try t.expectFind(try api.get("user-passkeys"), h.fmt("\"id\":{s}*\"expires_at\":#", .{udp_credential.get(0)}));

    // Private torrent: UDP needs a UDP credential in BEP 41 URLData and
    // never leaks private state through unauthenticated scrape.
    try t.expectContains(try api.post("torrents", .{ .info_hash = hash, .size_bytes = 4294967296, .access = "private" }, "integration-torrent"), "\"access\":\"private\"");
    _ = try api.post("torrent-groups", .{ .info_hash = hash, .group = "members", .action = "add" }, "integration-torrent-group");
    for (families) |family| {
        try f.privateUdp(family, false, "", 2);
        try f.privateUdp(family, false, h.fmt("/{s}/announce", .{accounting_passkey}), 2);
        try f.privateUdp(family, true, h.fmt("/{s}/announce", .{udp_passkey}), 3);
        try f.scrapeAbsent(family);
    }
    try expectRejected(try f.privateAnnounce(udp_peer, udp_passkey, 0, 0, 1, "started"), "UDP-only tracker credential over HTTP");
    try expectAccepted(try f.privateAnnounce(udp_peer, accounting_passkey, 0, 0, 1, "stopped"), "HTTP tracker credential over its own transport");

    const rotated_udp = try api.post("user-passkey-rotate", .{ .user = "alice", .channel = "udp", .grace_seconds = 0 }, "integration-passkey-udp-rotate");
    const rotated_udp_passkey = (try t.expectFind(rotated_udp, "\"passkey\":\"%\"")).get(0);
    const rotated_url = h.fmt("/{s}/announce", .{rotated_udp_passkey});
    for (families) |family| {
        try f.privateUdp(family, false, h.fmt("/{s}/announce", .{udp_passkey}), 2);
        try f.privateUdp(family, true, rotated_url, 3);
    }
    const expiring = try api.post("user-passkeys", .{ .user = "alice", .channel = "udp" }, "integration-passkey-udp-expiring");
    const expiring_id = try t.expectFind(expiring, "\"credential\":{\"id\":#");
    const expiring_passkey = (try t.expectFind(expiring, "\"passkey\":\"%\"")).get(0);
    _ = try api.post("user-passkey-expire", .{ .credential_id = expiring_id.int(0), .expires_in_seconds = 1 }, "integration-passkey-udp-expire-now");
    // Expiry has one-second resolution: wait past two second boundaries
    // (the old script slept 1200 ms, which raced the boundary).
    t.sleepMs(h.io, 2100);
    try f.privateUdp(.ip6, false, h.fmt("/{s}/announce", .{expiring_passkey}), 2);

    // Durable private accounting.
    _ = try api.post("torrent-multipliers", .{ .info_hash = hash, .upload_bp = 25000, .download_bp = 0 }, "integration-torrent-multiplier");
    _ = try api.post("torrent-seed-policy", .{
        .info_hash = hash,
        .required_seed_seconds = 259200,
        .minimum_ratio_bp = 100000,
        .completion_grace_seconds = 86400,
        .deadline_seconds = 1209600,
        .allowed_active_violations = 2,
    }, "integration-torrent-seed-policy");
    const accounting_peer = "-ZT0001-ACCOUNTING12";
    try expectAccepted(try f.privateAnnounce(accounting_peer, accounting_passkey, 100, 200, 10, "started"), "private accounting baseline");
    try expectAccepted(try f.privateAnnounce(accounting_peer, accounting_passkey, 150, 250, 0, "completed"), "private accounting completion");
    const status = try waitCommitted(api, 2, 50);
    _ = try t.expectFind(status, "\"wal_bytes\":#");
    try t.check(fieldAtLeast(status, "checkpoints", 1), "accounting WAL status omitted checkpoints: {s}", .{status});
    try t.expectContains(status, "\"checkpoint_failures\":0");
    _ = try t.expectFind(status, "\"last_checkpoint_age_seconds\":#");
    const metrics = try api.get("metrics");
    _ = try t.expectMetric(metrics, "zopentracker_accounting_wal_bytes");
    try t.check(try t.expectMetric(metrics, "zopentracker_accounting_checkpoints_total") >= 1, "accounting checkpoint metric was zero", .{});
    try t.check(try t.expectMetric(metrics, "zopentracker_accounting_checkpoint_failures_total") == 0, "accounting checkpoint failures were reported", .{});
    _ = try t.expectMetric(metrics, "zopentracker_accounting_last_checkpoint_age_seconds");

    // Hold libmdbx's single writer slot from a separate helper. The tracker
    // must degrade while retaining its pending batch, reject a new private
    // peer before mutation/disclosure, and still accept stopped cleanup.
    const database = h.path("data/zopentracker.db");
    const ready = h.path("writer-lock.ready");
    const holder = try h.spawn("writer-lock", &.{ h.storage_fault, "hold-write-lock", database, ready, "15000" }, .{});
    {
        var acquired = false;
        for (0..30) |_| {
            if (h.exists(ready)) {
                acquired = true;
                break;
            }
            if (holder.exited()) return t.fail("writer-lock helper exited before readiness: {s}", .{holder.log()});
            t.sleepMs(h.io, 100);
        }
        try t.check(acquired, "writer-lock helper did not acquire the store writer within 3 seconds", .{});
    }
    const locked_at = t.nowMs(h.io);
    try expectAccepted(try f.privateAnnounce(accounting_peer, accounting_passkey, 175, 275, 0, "started"), "healthy accounting admission before the writer stall");
    {
        // The commit interval, then a second in which another writer may be in
        // the way.
        var degraded = false;
        var fault_status: []const u8 = "";
        for (0..60) |_| {
            fault_status = try api.get("status");
            if (t.contains(fault_status, "\"state\":\"degraded\"") and fieldAtLeast(fault_status, "commit_failures", 1)) {
                degraded = true;
                break;
            }
            t.sleepMs(h.io, 100);
        }
        try t.check(degraded, "store writer lock did not degrade accounting ({d} ms after the lock, helper exited: {}): {s}", .{ t.nowMs(h.io) - locked_at, holder.exited(), fault_status });
    }
    try expectAll(try api.get("health"), &.{ "\"ok\":true", "\"healthy\":false", "\"accounting\":\"degraded\"" });
    try t.check(!holder.exited(), "store writer lock expired before the fail-closed admission check", .{});
    {
        const before = try api.get("status");
        const body = try f.privateAnnounce("-ZT0001-REJECTED0001", accounting_passkey, 0, 0, 1, "started");
        if (!failed(body)) return t.fail("degraded accounting disclosed peers to a new announce ({d} ms after the lock, helper exited: {}): {s}\nstatus before: {s}\nstatus after: {s}", .{ t.nowMs(h.io) - locked_at, holder.exited(), body, before, try api.get("status") });
        try t.expectContains(body, "15:try again later");
    }
    try expectAccepted(try f.privateAnnounce(accounting_peer, accounting_passkey, 175, 275, 0, "stopped"), "stopped cleanup while accounting degraded");
    try expectAll(try f.privateScrape(accounting_passkey), &.{ "8:completei0e", "10:incompletei0e" });
    try holder.expectCleanExit(17_000);
    {
        var recovered = false;
        var recovered_status: []const u8 = "";
        for (0..50) |_| {
            recovered_status = try api.get("status");
            if (t.contains(recovered_status, "\"state\":\"healthy\"") and
                fieldAtLeast(recovered_status, "committed", 4) and
                fieldAtLeast(recovered_status, "rejected", 1) and
                t.contains(recovered_status, "\"unpersisted_stops\":0"))
            {
                recovered = true;
                break;
            }
            t.sleepMs(h.io, 100);
        }
        try t.check(recovered, "accounting did not durably recover its retained batch: {s}", .{recovered_status});
        try t.expectContains(try api.get("health"), "\"healthy\":true");
    }

    // Exact accounting queries.
    try expectAll(try api.get("accounting/users/alice"), &.{
        "\"raw_uploaded\":50",                                                "\"raw_downloaded\":50",
        "\"credited_uploaded\":125",                                          "\"charged_downloaded\":0",
        "\"ratio\":{\"unlimited\":true,\"numerator\":125,\"denominator\":0}",
    });
    try expectAll(try api.get("accounting/torrents/" ++ hash), &.{ "\"credited_uploaded\":125", "\"snatches\":1", "\"active_sessions\":0" });
    try expectAll(try api.get("accounting/user-torrents/alice/" ++ hash), &.{ "\"raw_downloaded\":50", "\"snatches\":1", "\"active_sessions\":0" });
    try expectAll(try api.get("accounting/sessions"), &.{ "\"state\":\"stopped\"", "\"last_uploaded\":175" });
    var snatches: []const u8 = "";
    for (0..40) |_| {
        snatches = try api.get("accounting/snatches");
        if (t.contains(snatches, "\"obligation_state\":\"satisfied\"")) break;
        t.sleepMs(h.io, 100);
    }
    try expectAll(snatches, &.{
        "\"downloaded_in_epoch\":50",       "\"obligation_state\":\"satisfied\"",
        "\"required_seed_seconds\":259200", "\"required_ratio_bp\":100000",
        "\"allowed_active_violations\":2",
    });

    // Obligations, adjustments, bonus and reconciliation.
    const reset = try api.post("hit-and-run", .{ .snatch_id = 1, .action = "reset", .reason = "integration reset" }, "integration-obligation-reset");
    const waive = try api.post("hit-and-run", .{ .snatch_id = 1, .action = "waive", .reason = "integration waiver" }, "integration-obligation-waive");
    const waive_replay = try api.post("hit-and-run", .{ .snatch_id = 1, .action = "waive", .reason = "integration waiver" }, "integration-obligation-waive");
    try t.expectContains(reset, "\"obligation_state\":\"open\"");
    try t.expectContains(waive, "\"obligation_state\":\"waived\"");
    try t.check(std.mem.eql(u8, waive, waive_replay), "obligation waive replay diverged", .{});
    try t.expectContains(try api.get("accounting/snatches"), "\"obligation_state\":\"waived\"");
    const adjust = .{ .user = "alice", .torrent = hash, .upload_credit_delta = 15, .download_charge_delta = 5, .reason = "integration correction" };
    const adjustment = try api.post("accounting/adjust", adjust, "integration-accounting-adjustment");
    try t.check(std.mem.eql(u8, adjustment, try api.post("accounting/adjust", adjust, "integration-accounting-adjustment")), "accounting adjustment replay diverged", .{});
    try expectAll(adjustment, &.{ "\"upload_credit_delta\":15", "\"download_charge_delta\":5" });
    try expectAll(try api.get("accounting/user-torrents/alice/" ++ hash), &.{ "\"credited_uploaded\":140", "\"charged_downloaded\":5" });
    const grant = .{ .user = "alice", .action = "grant", .micropoints = 2500000, .upload_credit_bytes = none, .reason = "integration bonus grant" };
    const bonus_grant = try api.post("bonus", grant, "integration-bonus-grant");
    try t.check(std.mem.eql(u8, bonus_grant, try api.post("bonus", grant, "integration-bonus-grant")), "bonus grant replay diverged", .{});
    const bonus_deduct = try api.post("bonus", .{ .user = "alice", .action = "deduct", .micropoints = 500000, .upload_credit_bytes = none, .reason = "integration bonus correction" }, "integration-bonus-deduct");
    const bonus_redeem = try api.post("bonus", .{ .user = "alice", .action = "redeem", .micropoints = 1000000, .upload_credit_bytes = @as(?u64, 256), .reason = "integration bonus redemption" }, "integration-bonus-redeem");
    try t.expectContains(bonus_grant, "\"micropoints_delta\":2500000");
    try t.expectContains(bonus_deduct, "\"micropoints_delta\":-500000");
    try t.expectContains(bonus_redeem, "\"upload_credit_delta\":256");
    try expectAll(try api.get("bonus/users/alice"), &.{ "\"current_micropoints\":1000000", "\"spent_micropoints\":1000000", "\"upload_credit_bytes\":256" });
    const bonus_policy = try api.post("bonus-policy", .{
        .enabled = false,
        .micropoints_per_seed_hour = 0,
        .maximum_credited_torrents = 1,
        .minimum_seed_seconds = 0,
        .balance_cap_micropoints = 100000000,
        .automatic_threshold_micropoints = none,
        .automatic_redemption_micropoints = none,
        .automatic_upload_credit_bytes = none,
    }, "integration-bonus-policy");
    try t.expectContains(bonus_policy, "\"enabled\":false");
    try expectAll(try api.get("bonus-policy"), &.{ "\"enabled\":false", "\"balance_cap_micropoints\":100000000" });
    try expectAll(try api.get("accounting/reconcile"), &.{
        "\"consistent\":true",           "\"adjustment_rows\":1",
        "\"bonus_rows\":3",              "\"bonus_mismatches\":0",
        "\"pending_observations\":",     "\"user_mismatches\":0",
        "\"user_torrent_mismatches\":0",
    });

    // Crash recovery: a durable baseline, one accepted cumulative update
    // inside the commit window, then a hard kill. The update must be absent
    // from the store and recovered by the next cumulative announce.
    const crash_peer = "-ZT0001-CRASHRECOV01";
    try expectAccepted(try f.privateAnnounce(crash_peer, accounting_passkey, 1000, 2000, 100, "started"), "crash-recovery baseline");
    _ = try waitCommitted(api, 5, 40);
    try expectAccepted(try f.privateAnnounce(crash_peer, accounting_passkey, 1100, 2200, 100, ""), "pre-crash cumulative update");
    server.forceKill();
    _ = try h.runOk(&.{ h.storage_fault, "assert-latest-session-counters", database, "1000", "2000" }, 30_000);
    try t.check(h.exists(h.path("data/accounting-history.key")), "persistent accounting history key was not created", .{});
    server = try h.startTracker("policy-restart", m.config_path);
    try h.waitHealthy(server, api);
    try expectAccepted(try f.privateAnnounce(crash_peer, accounting_passkey, 1200, 2300, 100, "paused"), "post-restart cumulative recovery by a partial seed (BEP 21)");
    _ = try waitCommitted(api, 1, 40);
    try expectAll(try api.get("accounting/users/alice"), &.{ "\"raw_uploaded\":250", "\"raw_downloaded\":350", "\"credited_uploaded\":896", "\"charged_downloaded\":5" });

    // Ratio enforcement restricts leeching and clears after seeding.
    _ = try api.post("accounting/adjust", .{ .user = "alice", .torrent = hash, .upload_credit_delta = 0, .download_charge_delta = 95, .reason = "ratio enforcement fixture" }, "integration-ratio-charge");
    const ratio_policy = try api.post("ratio-policy", .{
        .user = "alice",
        .minimum_ratio_bp = 100000,
        .download_grace_bytes = 0,
        .account_age_grace_seconds = 0,
        .maximum_hit_and_runs = 4294967295,
        .restriction_seconds = none,
        .seed_only_recovery = true,
    }, "integration-ratio-policy");
    try t.expectContains(ratio_policy, "\"minimum_ratio_bp\":100000");
    try expectAll(try api.get("ratio-policy/users/alice"), &.{ "\"scope\":\"user\"", "\"seed_only_recovery\":true" });
    const restricted_peer = "-ZT0001-RESTRICTED01";
    var restricted: []const u8 = "";
    for (0..40) |_| {
        restricted = try f.privateAnnounce(restricted_peer, accounting_passkey, 0, 0, 100, "started");
        if (t.contains(restricted, "leeching disabled")) break;
        t.sleepMs(h.io, 100);
    }
    try t.expectContains(restricted, "leeching disabled");
    try expectRejected(try f.privateScrape(accounting_passkey), "restricted scrape");
    try expectAccepted(try f.privateAnnounce(restricted_peer, accounting_passkey, 0, 0, 100, "stopped"), "restricted stopped cleanup");
    const recovery_peer = "-ZT0001-RECOVERY0001";
    try t.expectContains(try f.privateAnnounce(recovery_peer, accounting_passkey, 0, 0, 100, "started"), "leeching disabled");
    try expectAccepted(try f.privateAnnounce(recovery_peer, accounting_passkey, 1000, 0, 0, "completed"), "restricted user seeding for recovery");
    var leech: []const u8 = "";
    for (0..80) |_| {
        leech = try f.privateAnnounce(recovery_peer, accounting_passkey, 1000, 0, 100, "");
        if (!failed(leech)) break;
        t.sleepMs(h.io, 100);
    }
    try expectAccepted(leech, "leeching after seeding cleared the ratio restriction");
    try expectAccepted(try f.privateAnnounce(recovery_peer, accounting_passkey, 1000, 0, 100, "stopped"), "post-recovery stopped cleanup");
    try expectAll(try api.get("audit"), &.{ "\"operation\":\"enforcement.auto.restrict\"", "\"operation\":\"enforcement.auto.clear\"" });

    // Per-user request rate limits apply to private UDP.
    _ = try api.post("user-limits", .{
        .action = "set",
        .user = "alice",
        .max_sessions = 4294967295,
        .max_leech_torrents = 4294967295,
        .max_seed_torrents = 4294967295,
        .max_sessions_per_torrent = 4294967295,
        .max_source_prefixes = 4294967295,
        .requests_per_second = 1,
        .request_burst = 2,
        .minimum_announce_interval_seconds = 0,
    }, "integration-private-udp-rate-limit");
    for (families) |family| {
        t.sleepMs(h.io, 2200);
        try f.privateUdp(family, true, rotated_url, 2);
        try f.privateUdp(family, true, rotated_url, 2);
        // The limiter counts whole seconds: each one that begins meanwhile
        // allows one more announce.
        const started = t.nowMs(h.io);
        var allowed: u64 = 0;
        while (try f.privateUdpAction(family, rotated_url, 2) != 3) {
            allowed += 1;
            const seconds = @as(u64, @intCast(t.nowMs(h.io) - started)) / 1000 + 1;
            try t.check(allowed <= seconds, "{d} announces beyond the burst were accepted within {d} s", .{ allowed, seconds });
        }
    }
    _ = try api.post("user-limits", .{
        .action = "clear",
        .user = "alice",
        .max_sessions = none,
        .max_leech_torrents = none,
        .max_seed_torrents = none,
        .max_sessions_per_torrent = none,
        .max_source_prefixes = none,
        .requests_per_second = none,
        .request_burst = none,
        .minimum_announce_interval_seconds = none,
    }, "integration-private-udp-rate-clear");
    for (families) |family| try f.privateUdp(family, true, rotated_url, 3);

    // Published torrent policy.
    _ = try api.post("torrent-access", .{ .info_hash = hash, .access = "denied" }, "integration-torrent-access");
    try expectAll(try api.get("torrents"), &.{
        hash,                               "\"access\":\"denied\"",
        "\"upload_multiplier_bp\":25000",   "\"download_multiplier_bp\":0",
        "\"required_seed_seconds\":259200", "\"minimum_ratio_bp\":100000",
        "\"allowed_active_violations\":2",
    });
    try expectAll(try api.get("torrents/" ++ hash), &.{ "\"configured_access\":\"private\"", "\"enabled\":false", "\"name\":\"members\"" });

    // v2 metainfo: the info hash is the truncated SHA-256 of the info
    // dictionary; soft removal disables it.
    const v2_hash = t.v2InfoHash(h);
    try t.expectContains(try api.post("torrents", .{ .info_hash = v2_hash, .size_bytes = 5, .access = "public" }, "integration-v2-torrent-file"), v2_hash);
    try expectAll(try api.get(h.fmt("torrents/{s}", .{v2_hash})), &.{ "\"size_bytes\":5", "\"enabled\":true" });
    try t.expectContains(try api.post("torrent-remove", .{ .identifier = v2_hash }, "integration-v2-torrent-remove"), "\"enabled\":false");

    // Client claims, IPv6 bans and reactivation over HTTP and UDP.
    const policy_text = "abcdefghijklmnopqrst";
    const policy_hash: [20]u8 = policy_text.*;
    const policy_hex = std.fmt.bytesToHex(policy_hash, .lower);
    const allowed = "-ZT0001-ABCDEFGHIJKL";
    const blocked = "-XX0001-ABCDEFGHIJKL";
    const agent = "ZOpenTracker-Integration";
    _ = try api.post("torrents", .{ .info_hash = &policy_hex, .size_bytes = 1, .access = "public" }, "integration-policy-torrent");
    try expectAccepted(try f.policyHttp(policy_text, blocked, agent), "baseline HTTP policy announce");
    try f.udp(.ip6, policy_hash, blocked, true, "", 2);
    try t.expectContains(try api.post("client-rules", .{ .action = "deny", .peer_id_prefix = "-XX", .user_agent_pattern = no_string, .reason = "blocked peer claim", .expires_in_seconds = none }, "integration-client-peer-deny"), "\"client_rule\":{\"id\":1}");
    try expectRejected(try f.policyHttp(policy_text, blocked, agent), "peer-prefix rule HTTP announce");
    try f.udp(.ip6, policy_hash, blocked, false, "", 2);
    try expectAccepted(try f.policyHttp(policy_text, allowed, agent), "unrelated client under a peer-prefix rule");
    try t.expectContains(try api.post("bans", .{ .subject_type = "ip", .subject = "::1", .reason = "loopback fixture", .expires_in_seconds = none }, "integration-ip-ban"), "\"ban\":{\"id\":1}");
    try t.expectContains(try api.get("bans"), "\"subject\":\"0:0:0:0:0:0:0:1\"");
    try expectRejected(try f.policyHttp(policy_text, allowed, agent), "IPv6 source ban HTTP announce");
    try f.udp(.ip6, policy_hash, allowed, false, "", 2);
    _ = try api.post("ban-remove", .{ .ban_id = 1 }, "integration-ip-unban");
    try expectAccepted(try f.policyHttp(policy_text, allowed, agent), "announce after removing the IP ban");
    _ = try api.post("bans", .{ .subject_type = "ip", .subject = "::1", .reason = "expiry fixture", .expires_in_seconds = @as(?u64, 2) }, "integration-expiring-ip-ban");
    try expectRejected(try f.policyHttp(policy_text, allowed, agent), "expiring IPv6 ban (initially active)");
    {
        var expired = false;
        for (0..40) |_| {
            t.sleepMs(h.io, 100);
            if (!failed(try f.policyHttp(policy_text, allowed, agent))) {
                expired = true;
                break;
            }
        }
        try t.check(expired, "expired IPv6 ban remained in the immutable generation", .{});
    }
    _ = try api.post("client-rules", .{ .action = "deny", .peer_id_prefix = no_string, .user_agent_pattern = "BlockedAgent", .reason = "blocked HTTP claim", .expires_in_seconds = none }, "integration-client-ua-deny");
    try expectRejected(try f.policyHttp(policy_text, allowed, "BlockedAgent/1.0"), "User-Agent rule HTTP announce");
    try f.udp(.ip6, policy_hash, allowed, true, "", 2);
    try expectAll(try api.get("client-rules"), &.{ "\"peer_id_prefix_hex\":\"2d5858\"", "\"user_agent_pattern\":\"BlockedAgent\"" });
    _ = try api.post("client-rule-remove", .{ .rule_id = 1 }, "integration-client-peer-remove");
    _ = try api.post("client-rule-remove", .{ .rule_id = 2 }, "integration-client-ua-remove");
    try expectAccepted(try f.policyHttp(policy_text, blocked, "BlockedAgent/1.0"), "announce after client-rule removal");
    try t.expectContains(try api.post("torrent-remove", .{ .identifier = &policy_hex }, "integration-policy-torrent-remove"), "\"enabled\":false");
    try expectRejected(try f.policyHttp(policy_text, allowed, agent), "removed torrent HTTP announce");
    try f.udp(.ip6, policy_hash, allowed, false, "", 2);
    _ = try api.post("torrent-access", .{ .info_hash = &policy_hex, .access = "public" }, "integration-policy-torrent-restore");
    try expectAccepted(try f.policyHttp(policy_text, allowed, agent), "reactivated torrent HTTP announce");
    try f.udp(.ip6, policy_hash, allowed, true, "", 2);

    // Deleted group slots are reusable.
    _ = try api.post("group-delete", .{ .name = "members" }, "integration-group-delete");
    try t.expectContains(try api.post("groups", .{ .name = "replacement" }, "integration-group-replacement"), "\"slot\":0");
}
