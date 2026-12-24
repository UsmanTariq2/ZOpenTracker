//! Every management operation through the authenticated HTTP API: admins
//! and tokens, idempotency, groups, users, passkeys, limits,
//! torrents and policies, accounting, bonus, ratio, hit-and-run, client
//! rules, bans, reload, audit and shutdown.
//! Ported from tests/management_operations.py (+ tests/management_api.py).
const std = @import("std");
const t = @import("harness");

const Harness = t.Harness;
const none: ?u64 = null;
const zero_token: [64]u8 = @splat('0');

test "management API operations" {
    const h = try Harness.create("operations");
    defer h.destroy();
    errdefer h.dumpLogs();
    var m = try t.Managed.init(h, "integration-admin");
    m.set("network.mode", "ipv6_only");
    m.set("network.bind", "::1");
    m.set("network.tracker_tcp_port", m.tracker_port);
    m.set("network.tracker_udp_port", m.tracker_port);
    m.set("network.tcp_workers", 2);
    m.set("private.enabled", true);
    m.set("private.allow_insecure_plaintext", true);
    m.set("admin", .{ .enabled = true, .bind = "::1", .port = m.admin_port });
    const p = try m.start("operations");
    const api = m.api();

    try t.expectContains(try api.get("whoami"), "\"name\":\"integration-admin\"");
    try t.check(api.withToken(&zero_token).status("GET", "health", null, null) == 401, "an unknown token was accepted", .{});
    for ([_][]const u8{ "ready", "status", "tls-status" }) |route| _ = try api.get(route);
    try t.expectContains(try api.get("metrics"), "zopentracker_");

    // Administrators and tokens: equal-role admins, disable/enable,
    // rotation, issue and revocation all take effect immediately.
    const created = try api.post("admins", .{ .name = "operator", .expires_in_seconds = 3600 }, "ops-admin");
    const admin_token = try t.expectFind(created, "\"token\":{\"id\":#,\"value\":\"%\"");
    const operator = api.withToken(admin_token.get(1));
    _ = try operator.get("health");
    const tokens = try api.get("admin-tokens");
    try t.expectNotContains(tokens, "\"value\"");
    try t.expectNotContains(tokens, "\"digest\"");
    _ = try api.post("admin-state", .{ .name = "operator", .state = "disabled" }, "ops-disable");
    try t.check(operator.status("GET", "health", null, null) == 401, "disabled admin still valid", .{});
    _ = try api.post("admin-state", .{ .name = "operator", .state = "enabled" }, "ops-enable");
    _ = try operator.get("health");
    const rotated = try api.post("admin-token-rotate", .{ .token_id = admin_token.int(0) }, "ops-rotate");
    const rotated_token = try t.expectFind(rotated, "\"rotation_parent_id\":#,\"value\":\"%\"");
    try t.check(operator.status("GET", "health", null, null) == 401, "rotated token still valid", .{});
    _ = try api.withToken(rotated_token.get(1)).get("health");
    const issued = try api.post("admin-token-issue", .{ .admin = "operator", .label = "automation", .expires_in_seconds = 1800 }, "ops-issue");
    const issued_token = try t.expectFind(issued, "\"token\":{\"id\":#,\"admin_id\":#,\"value\":\"%\"");
    const automation = api.withToken(issued_token.get(2));
    _ = try automation.get("health");
    _ = try api.post("admin-token-revoke", .{ .token_id = issued_token.int(0) }, "ops-revoke");
    try t.check(automation.status("GET", "health", null, null) == 401, "revoked token still valid", .{});

    // Idempotency: the same key replays, a different body conflicts.
    const first = try api.post("users", .{ .name = "replayed" }, "ops-replay");
    const replay = try api.post("users", .{ .name = "replayed" }, "ops-replay");
    try t.check(std.mem.eql(u8, first, replay), "idempotent replay diverged", .{});
    const conflict = try api.postStatus("users", .{ .name = "other" }, "ops-replay");
    try t.check(conflict.status == 409, "conflicting idempotent replay returned {d}", .{conflict.status});
    try t.expectNotContains(try api.get("users"), "other");
    const fresh = try api.postStatus("users", .{ .name = "fresh" }, null);
    try t.check(fresh.status >= 200 and fresh.status < 300, "fresh idempotency keys should be accepted", .{});

    // Groups, users, passkeys and limits.
    _ = try api.post("groups", .{ .name = "members" }, "ops-group");
    _ = try api.post("users", .{ .name = "alice", .issue_http_passkey = true }, "ops-user");
    _ = try api.post("user-groups", .{ .user = "alice", .group = "members", .action = "add" }, "ops-user-group");
    const rotated_passkey = try api.post("user-passkey-rotate", .{ .user = "alice", .channel = "http", .grace_seconds = 600 }, "ops-rotate-http");
    const new_passkey = try t.expectFind(rotated_passkey, "\"passkey\":\"%\"");
    try t.check(new_passkey.get(0).len == 64, "passkey rotation omitted the new secret", .{});
    const udp_issued = try api.post("user-passkeys", .{ .user = "alice", .channel = "udp" }, "ops-passkey-udp");
    const credential = try t.expectFind(udp_issued, "\"credential\":{\"id\":#");
    const udp_passkey = try t.expectFind(udp_issued, "\"passkey\":\"%\"");
    try t.expectNotContains(try api.get("user-passkeys"), udp_passkey.get(0));
    _ = try api.post("user-passkey-expire", .{ .credential_id = credential.int(0), .expires_in_seconds = 600 }, "ops-expire");
    _ = try api.post("user-passkey-revoke", .{ .credential_id = credential.int(0) }, "ops-revoke-key");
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
    }, "ops-limits");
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
    }, "ops-limits-clear");
    try t.expectContains(try api.get("users"), "alice");

    // Valid JSON that does not fit names its field, but repeats no secret.
    for ([_][3][]const u8{
        .{ "users", "{\"nam\":\"x\"}", "{\"code\":\"unknown_field\",\"field\":\"nam\"}" },
        .{ "bonus-policy", "{\"enabled\":false}", "{\"code\":\"missing_field\",\"field\":\"micropoints_per_seed_hour\"}" },
        .{ "users", "{\"name\":7}", "{\"code\":\"invalid_field\",\"field\":\"name\"}" },
        .{ "users", "{\"0123456789abcdef\":\"x\"}", "{\"code\":\"unknown_field\"}" },
        .{ "users", "{\"name\":\"x\"", "{\"code\":\"invalid_json\"}" },
    }) |case| {
        const refused = try api.postStatus(case[0], case[1], "ops-unfit");
        try t.check(refused.status == 400, "{s} with {s} answered {d}", .{ case[0], case[1], refused.status });
        try t.expectContains(refused.body, case[2]);
    }

    // Torrents and per-torrent policy.
    const info_hash = "0123456789abcdef0123456789abcdef01234567";
    _ = try api.post("torrents", .{ .info_hash = info_hash, .size_bytes = 4294967296, .access = "private" }, "ops-torrent");
    _ = try api.post("torrent-groups", .{ .info_hash = info_hash, .group = "members", .action = "add" }, "ops-torrent-group");
    _ = try api.post("torrent-multipliers", .{ .info_hash = info_hash, .upload_bp = 25000, .download_bp = 0 }, "ops-multiplier");
    _ = try api.post("torrent-seed-policy", .{
        .info_hash = info_hash,
        .required_seed_seconds = 259200,
        .minimum_ratio_bp = 100000,
        .completion_grace_seconds = 86400,
        .deadline_seconds = 1209600,
        .allowed_active_violations = 2,
    }, "ops-seed");
    const shown = try api.get("torrents/" ++ info_hash);
    try t.expectContains(shown, "\"configured_access\":\"private\"");
    try t.expectContains(shown, "\"name\":\"members\"");
    _ = try api.post("torrent-access", .{ .info_hash = info_hash, .access = "denied" }, "ops-access");
    try t.expectContains(try api.get("torrents"), info_hash);

    // A BitTorrent v2 info hash is the truncated SHA-256 of the info dictionary.
    const v2_hash = t.v2InfoHash(h);
    _ = try api.post("torrents", .{ .info_hash = v2_hash, .size_bytes = 5, .access = "public" }, "ops-v2");
    try t.expectContains(try api.get(h.fmt("torrents/{s}", .{v2_hash})), "\"size_bytes\":5");
    try t.expectContains(try api.post("torrent-remove", .{ .identifier = v2_hash }, "ops-v2-remove"), "\"enabled\":false");

    // Accounting reads, corrections, bonus, ratio and hit-and-run policy.
    for ([_][]const u8{
        "accounting/users/alice",                       "accounting/torrents/" ++ info_hash,
        "accounting/user-torrents/alice/" ++ info_hash, "accounting/sessions",
        "accounting/snatches",                          "accounting/reconcile",
        "bonus/users/alice",                            "ratio-policy/users/alice",
        "bonus-policy",
    }) |route| _ = try api.get(route);
    const adjust = .{ .user = "alice", .torrent = info_hash, .upload_credit_delta = 15, .download_charge_delta = 5, .reason = "integration correction" };
    const adjusted = try api.post("accounting/adjust", adjust, "ops-adjust");
    try t.check(std.mem.eql(u8, adjusted, try api.post("accounting/adjust", adjust, "ops-adjust")), "adjustment replay diverged", .{});
    try t.expectContains(try api.get("accounting/user-torrents/alice/" ++ info_hash), "15");
    _ = try api.post("bonus", .{ .user = "alice", .action = "grant", .micropoints = 2500000, .upload_credit_bytes = none, .reason = "integration bonus grant" }, "ops-bonus-grant");
    _ = try api.post("bonus", .{ .user = "alice", .action = "deduct", .micropoints = 500000, .upload_credit_bytes = none, .reason = "integration bonus deduct" }, "ops-bonus-deduct");
    _ = try api.post("bonus", .{ .user = "alice", .action = "redeem", .micropoints = 1000000, .upload_credit_bytes = @as(?u64, 256), .reason = "integration bonus redeem" }, "ops-bonus-redeem");
    _ = try api.post("bonus-policy", .{
        .enabled = false,
        .micropoints_per_seed_hour = 0,
        .maximum_credited_torrents = 1,
        .minimum_seed_seconds = 0,
        .balance_cap_micropoints = 100000000,
        .automatic_threshold_micropoints = none,
        .automatic_redemption_micropoints = none,
        .automatic_upload_credit_bytes = none,
    }, "ops-bonus-policy");
    _ = try api.post("ratio-policy", .{
        .user = "alice",
        .minimum_ratio_bp = 100000,
        .download_grace_bytes = 0,
        .account_age_grace_seconds = 0,
        .maximum_hit_and_runs = 4294967295,
        .restriction_seconds = none,
        .seed_only_recovery = true,
    }, "ops-ratio");
    try t.expectContains(try api.get("ratio-policy/users/alice"), "\"minimum_ratio_bp\":100000");
    // No snatch exists yet, so hit-and-run actions must fail closed.
    const missing = try api.postStatus("hit-and-run", .{ .snatch_id = 1, .action = "waive", .reason = "none" }, null);
    try t.check(missing.status >= 400, "hit-and-run action on a missing snatch succeeded", .{});

    // Client rules and bans.
    const rule = try api.post("client-rules", .{ .action = "deny", .peer_id_prefix = "-XX", .user_agent_pattern = @as(?[]const u8, null), .reason = "blocked peer claim", .expires_in_seconds = none }, "ops-rule");
    const rule_id = try t.expectFind(rule, "\"client_rule\":{\"id\":#");
    try t.expectContains(try api.get("client-rules"), "\"peer_id_prefix_hex\":\"2d5858\"");
    _ = try api.post("client-rule-remove", .{ .rule_id = rule_id.int(0) }, "ops-rule-remove");
    _ = try api.post("bans", .{ .subject_type = "ip", .subject = "2001:db8::1", .reason = "fixture", .expires_in_seconds = none }, "ops-ban");
    const bans = try api.get("bans");
    try t.expectContains(bans, "2001:db8:0:0:0:0:0:1");
    const ban_id = try t.expectFind(bans, "\"id\":#");
    _ = try api.post("ban-remove", .{ .ban_id = ban_id.int(0) }, "ops-unban");
    _ = try api.post("group-delete", .{ .name = "members" }, "ops-group-delete");
    _ = try api.post("reload", "{}", "ops-reload");
    const audit = try api.get("audit");
    for ([_][]const u8{ "admin", "torrent", "ban" }) |action| try t.expectContains(audit, action);
    try t.expectNotContains(audit, m.token);

    _ = try api.post("shutdown", "{}", "operations-shutdown");
    try p.expectCleanExit(15_000);
}
