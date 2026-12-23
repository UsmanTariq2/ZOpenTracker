//! Passkeys, and what a refused request says: a user learns the reason, and everyone else
//! gets the same bytes whatever exists on the tracker.
const std = @import("std");
const t = @import("harness");

const Harness = t.Harness;
const generic = "request unavailable";
const known = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const other_group = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const unknown = "cccccccccccccccccccccccccccccccccccccccc";
const peer = "-ZT0001-REFUSAL00001";

const Client = struct {
    h: *Harness,
    port: u16,

    /// The whole HTTP response to an announce or a scrape.
    fn http(c: Client, passkey: []const u8, comptime action: []const u8, hash: []const u8) ![]const u8 {
        const h = c.h;
        const response = try h.http(.ip6, c.port, h.fmt(
            "GET {s}/" ++ action ++ "?info_hash={s}&peer_id=" ++ peer ++ "&port=6881&uploaded=0&downloaded=0&left=1 HTTP/1.1\r\nHost: [::1]\r\nConnection: close\r\n\r\n",
            .{ if (passkey.len == 0) "" else h.fmt("/{s}", .{passkey}), t.percentAll(h, &t.hex20(hash)) },
        ));
        return response.raw;
    }

    /// The UDP reply after the action and transaction ID.
    fn udp(c: Client, passkey: []const u8, hash: []const u8) ![]const u8 {
        var u = try t.Udp.open(c.h, .ip6);
        defer u.close();
        const id = try u.connect(c.port, 1);
        const reply = try u.announceRaw(c.port, id, 2, .{
            .info_hash = t.hex20(hash),
            .peer_id = t.bytes20(peer),
            .url_data = if (passkey.len == 0) "" else c.h.fmt("/{s}/announce", .{passkey}),
        });
        try t.check(std.mem.readInt(u32, reply[0..4], .big) == 3, "UDP announce was accepted", .{});
        return reply[8..];
    }

    fn expect(c: Client, http_key: []const u8, udp_key: []const u8, hash: []const u8, reason: []const u8) !void {
        const body = c.h.fmt("\r\n\r\nd14:failure reason{d}:{s}e", .{ reason.len, reason });
        try t.expectContains(try c.http(http_key, "announce", hash), body);
        const reply = try c.udp(udp_key, hash);
        try t.check(std.mem.eql(u8, reply, reason), "UDP gave \"{s}\" instead of \"{s}\"", .{ reply, reason });
    }
};

const Keys = struct { http: []const u8, udp: []const u8, http_id: u64, udp_id: u64 };

fn issue(api: t.Api, user: []const u8) !Keys {
    var keys: Keys = undefined;
    inline for (.{ "http", "udp" }) |channel| {
        const reply = try api.post("user-passkeys", .{ .user = user, .channel = channel }, null);
        @field(keys, channel) = (try t.expectFind(reply, "\"passkey\":\"%\"")).get(0);
        @field(keys, channel ++ "_id") = (try t.expectFind(reply, "\"credential\":{\"id\":#")).int(0);
    }
    return keys;
}

test "only a user learns why a request was refused" {
    const h = try Harness.create("refusals");
    defer h.destroy();
    errdefer h.dumpLogs();
    var m = try t.Managed.init(h, "refusals-admin");
    m.set("network.mode", "ipv6_only");
    m.set("network.bind", "::1");
    m.set("network.tracker_tcp_port", m.tracker_port);
    m.set("network.tracker_udp_port", m.tracker_port);
    m.set("tracker.auto_register_public", false);
    m.set("private.enabled", true);
    m.set("private.allow_insecure_plaintext", true);
    m.set("private.allow_udp_bep41_announce", true);
    m.set("admin", .{ .enabled = true, .bind = "::1", .port = m.admin_port });
    const p = try m.start("refusals");
    const api = m.api();
    const c: Client = .{ .h = h, .port = m.tracker_port };

    for ([_][]const u8{ "members", "staff" }) |group| _ = try api.post("groups", .{ .name = group }, null);
    for ([_][]const u8{ "alice", "revoked", "expired", "disabled", "banned" }) |user| {
        _ = try api.post("users", .{ .name = user }, null);
        _ = try api.post("user-groups", .{ .user = user, .group = "members", .action = "add" }, null);
    }
    for ([_][2][]const u8{ .{ known, "members" }, .{ other_group, "staff" } }) |torrent| {
        _ = try api.post("torrents", .{ .info_hash = torrent[0], .size_bytes = 1048576, .access = "private" }, null);
        _ = try api.post("torrent-groups", .{ .info_hash = torrent[0], .group = torrent[1], .action = "add" }, null);
    }
    const alice = try issue(api, "alice");
    const revoked = try issue(api, "revoked");
    const expired = try issue(api, "expired");
    const disabled = try issue(api, "disabled");
    const banned = try issue(api, "banned");
    try t.check(!t.contains(try c.http(alice.http, "announce", known), "failure"), "a valid announce was refused", .{});

    for ([_]u64{ revoked.http_id, revoked.udp_id }) |id| _ = try api.post("user-passkey-revoke", .{ .credential_id = id }, null);
    for ([_]u64{ expired.http_id, expired.udp_id }) |id| _ = try api.post("user-passkey-expire", .{ .credential_id = id, .expires_in_seconds = 1 }, null);
    _ = try api.post("user-state", .{ .user = "disabled", .state = "disabled" }, null);
    _ = try api.post("bans", .{ .subject_type = "user", .subject = "banned", .reason = "test", .expires_in_seconds = null }, null);
    t.sleepMs(h.io, 2500);

    // Strangers: one answer, to the byte, headers included.
    const wrong: Keys = .{ .http = h.randomHex(32), .udp = h.randomHex(32), .http_id = 0, .udp_id = 0 };
    const reference = try c.http(wrong.http, "announce", unknown);
    try t.expectContains(reference, generic);
    for ([_]Keys{ wrong, revoked, expired, disabled }) |keys| {
        for ([_][]const u8{ known, other_group, unknown }) |hash| {
            const announce = try c.http(keys.http, "announce", hash);
            try t.check(std.mem.eql(u8, announce, reference), "announce differs: {s}", .{announce});
            const scrape = try c.http(keys.http, "scrape", hash);
            try t.check(std.mem.eql(u8, scrape, reference), "scrape differs: {s}", .{scrape});
            try c.expect(keys.http, keys.udp, hash, generic);
        }
    }
    const strangers = try api.get("metrics");
    // 1 + 4 keys x 3 torrents x (3 HTTP + 1 UDP).
    try t.check(try t.expectMetric(strangers, "zopentracker_unknown_user_rejected_total") == 49, "unknown users were not counted", .{});
    try t.check(try t.expectMetric(strangers, "zopentracker_unregistered_rejected_total") == 0, "a stranger's request was counted by torrent", .{});
    // Without a passkey, a private torrent looks like one that does not exist.
    for ([_][]const u8{ known, unknown }) |hash| try c.expect("", "", hash, generic);
    // A user's key for the other channel is no key.
    try c.expect(alice.udp, alice.http, known, generic);

    try c.expect(alice.http, alice.udp, unknown, "unregistered torrent");
    try c.expect(alice.http, alice.udp, other_group, "not permitted");
    try c.expect(banned.http, banned.udp, known, "not permitted");
    const metrics = try api.get("metrics");
    inline for (.{ .{ "unknown_user", 51 }, .{ "unregistered", 4 }, .{ "not_permitted", 4 }, .{ "banned", 2 }, .{ "malformed", 0 }, .{ "accounting_unavailable", 0 } }) |expected| {
        const value = try t.expectMetric(metrics, "zopentracker_" ++ expected[0] ++ "_rejected_total");
        try t.check(value == expected[1], expected[0] ++ " was counted {d} times", .{value});
    }
    try t.stopGraceful(api, p);
}

/// Raw HTTP response for any path.
fn getPath(c: Client, path: []const u8, hash: []const u8) ![]const u8 {
    const h = c.h;
    const response = try h.http(.ip6, c.port, h.fmt(
        "GET {s}?info_hash={s}&peer_id=" ++ peer ++ "&port=6881&uploaded=0&downloaded=0&left=1 HTTP/1.1\r\nHost: [::1]\r\nConnection: close\r\n\r\n",
        .{ path, t.percentAll(h, &t.hex20(hash)) },
    ));
    return response.raw;
}

fn udpPath(c: Client, path: []const u8, hash: []const u8) ![]const u8 {
    var u = try t.Udp.open(c.h, .ip6);
    defer u.close();
    const id = try u.connect(c.port, 1);
    return u.announceRaw(c.port, id, 2, .{ .info_hash = t.hex20(hash), .peer_id = t.bytes20(peer), .url_data = path });
}

test "imported 32-character passkeys work in both URL forms and appear nowhere" {
    const h = try Harness.create("import-passkey");
    defer h.destroy();
    errdefer h.dumpLogs();
    var m = try t.Managed.init(h, "import-admin");
    m.set("network.mode", "ipv6_only");
    m.set("network.bind", "::1");
    m.set("network.tracker_tcp_port", m.tracker_port);
    m.set("network.tracker_udp_port", m.tracker_port);
    m.set("private.enabled", true);
    m.set("private.allow_insecure_plaintext", true);
    m.set("private.allow_udp_bep41_announce", true);
    m.set("admin", .{ .enabled = true, .bind = "::1", .port = m.admin_port });
    const p = try m.start("import-passkey");
    const api = m.api();
    const c: Client = .{ .h = h, .port = m.tracker_port };
    _ = try api.post("groups", .{ .name = "members" }, null);
    _ = try api.post("users", .{ .name = "alice" }, null);
    _ = try api.post("user-groups", .{ .user = "alice", .group = "members", .action = "add" }, null);
    _ = try api.post("torrents", .{ .info_hash = known, .size_bytes = 1048576, .access = "private" }, null);
    _ = try api.post("torrent-groups", .{ .info_hash = known, .group = "members", .action = "add" }, null);

    const http_key = h.randomHex(16);
    const udp_key = h.randomHex(16);
    const reply = try api.post("user-passkeys", .{ .user = "alice", .channel = "http", .passkey = http_key }, "import-http");
    const replay = try api.post("user-passkeys", .{ .user = "alice", .channel = "http", .passkey = http_key }, "import-http");
    try t.check(std.mem.eql(u8, reply, replay), "the retry gave another answer: {s}", .{replay});
    _ = try api.post("user-passkeys", .{ .user = "alice", .channel = "udp", .passkey = udp_key }, null);
    const issued = try issue(api, "alice");

    for ([_][]const u8{ http_key, issued.http }) |key| {
        for (0..2) |form| {
            const path = if (form == 0) h.fmt("/{s}/announce", .{key}) else h.fmt("/announce/{s}", .{key});
            try t.expectContains(try getPath(c, path, known), "8:interval");
            const scrape = if (form == 0) h.fmt("/{s}/scrape", .{key}) else h.fmt("/scrape/{s}", .{key});
            try t.expectContains(try getPath(c, scrape, known), "8:complete");
        }
    }
    for ([_][]const u8{ udp_key, issued.udp }) |key| {
        for ([_][]const u8{ h.fmt("/{s}/announce", .{key}), h.fmt("/announce/{s}", .{key}) }) |path|
            try t.check(std.mem.readInt(u32, (try udpPath(c, path, known))[0..4], .big) == 1, "UDP refused {d} characters", .{path.len});
    }
    // An unknown one is answered like any other, in every form.
    const wrong = h.randomHex(16);
    const reference = try getPath(c, h.fmt("/{s}/announce", .{h.randomHex(32)}), unknown);
    for ([_][]const u8{ known, unknown }) |hash| {
        for ([_][]const u8{ h.fmt("/{s}/announce", .{wrong}), h.fmt("/announce/{s}", .{wrong}), h.fmt("/{s}/scrape", .{wrong}), h.fmt("/scrape/{s}", .{wrong}) }) |path| {
            const answer = try getPath(c, path, hash);
            try t.check(std.mem.eql(u8, answer, reference), "a wrong key got {s}", .{answer});
        }
    }

    _ = try api.post("users", .{ .name = "bob" }, null);
    inline for (.{
        .{ http_key, 409, "passkey_already_used" },
        .{ "0123456789abcdef0123456789abcdef", 422, "guessable_passkey" },
        .{ issued.http, 422, "invalid_passkey" },
    }) |case| {
        const refused = try api.postStatus("user-passkeys", .{ .user = "bob", .channel = "udp", .passkey = case[0] }, null);
        try t.check(refused.status == case[1], "status {d}", .{refused.status});
        try t.expectContains(refused.body, case[2]);
    }
    const audit = try api.get("audit");
    try t.expectContains(audit, "credential.import");
    const credentials = try api.get("user-passkeys");
    try t.stopGraceful(api, p);
    for ([_][]const u8{ http_key, udp_key }) |key|
        for ([_][]const u8{ reply, audit, credentials, p.log() }) |text| try t.expectNotContains(text, key);
}
