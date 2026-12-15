//! The embedded WebUI and zero-argument bootstrap flow, shared by the
//! `integration` suite (no browser) and `webui-e2e` (with the Playwright
//! script webui/browser.test.ts). Uses the shipped `zopentracker`
//! executable, not the test driver. Ported from tests/web_ui.py.
const std = @import("std");
const t = @import("harness");

const Harness = t.Harness;
const Value = std.json.Value;

pub const Browser = struct { node: []const u8 };

const Session = struct {
    h: *Harness,
    api: t.Api,
    token: []const u8,
    key_count: usize = 0,

    const Options = struct {
        expected: u16 = 200,
        port: ?u16 = null,
        auth: bool = true,
        payload: ?[]const u8 = null,
        key: ?[]const u8 = null,
    };

    fn request(s: *Session, resource: []const u8, o: Options) !t.Response {
        const h = s.h;
        const port = o.port orelse s.api.port;
        const authorization = if (o.auth) h.fmt("Authorization: Bearer {s}\r\n", .{s.token}) else "";
        const key = if (o.key) |value| h.fmt("Idempotency-Key: {s}\r\n", .{value}) else "";
        const raw = if (o.payload) |payload|
            h.fmt("POST {s} HTTP/1.1\r\nHost: localhost\r\n{s}Content-Type: application/json\r\n{s}Content-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ resource, authorization, key, payload.len, payload })
        else
            h.fmt("GET {s} HTTP/1.1\r\nHost: localhost\r\n{s}Connection: close\r\n\r\n", .{ resource, authorization });
        const response = try h.http(.ip6, port, raw);
        try t.check(response.status == o.expected, "{s}: status {d}, expected {d}: {s}", .{ resource, response.status, o.expected, response.body });
        try t.check(!t.contains(response.body, s.token), "{s} disclosed the administrator token", .{resource});
        if (port == s.api.port) {
            try t.check(std.mem.eql(u8, response.header("Cache-Control") orelse "", "no-store"), "{s} was cacheable", .{resource});
            try t.check(response.header("Access-Control-Allow-Origin") == null, "{s} allowed cross-origin reads", .{resource});
        }
        return response;
    }

    fn get(s: *Session, route: []const u8) !Value {
        return s.h.parseJson((try s.request(s.h.fmt("/admin/v1/{s}", .{route}), .{})).body);
    }

    fn postKey(s: *Session, route: []const u8, payload: anytype, expected: u16, key: []const u8) !Value {
        const response = try s.request(s.h.fmt("/admin/v1/{s}", .{route}), .{
            .expected = expected,
            .payload = s.h.json(payload),
            .key = key,
        });
        return s.h.parseJson(response.body);
    }

    fn post(s: *Session, route: []const u8, payload: anytype, expected: u16) !Value {
        return s.postKey(route, payload, expected, s.h.randomHex(16));
    }
};

fn field(value: Value, name: []const u8) !Value {
    if (value != .object) return t.fail("expected a JSON object with {s}", .{name});
    return value.object.get(name) orelse t.fail("JSON response omitted {s}", .{name});
}

fn rows(value: Value, name: []const u8) ![]Value {
    return (try field(value, name)).array.items;
}

fn text(value: Value, name: []const u8) ![]const u8 {
    return (try field(value, name)).string;
}

fn expectPrivate(h: *Harness, path: []const u8) !void {
    if (comptime t.is_windows) return; // POSIX mode bits
    const stat = try std.Io.Dir.cwd().statFile(h.io, path, .{});
    try t.check(stat.permissions.toMode() & 0o077 == 0, "{s} is accessible to other users", .{path});
}

fn entryCount(h: *Harness, path: []const u8) !usize {
    var dir = try std.Io.Dir.cwd().openDir(h.io, path, .{ .iterate = true });
    defer dir.close(h.io);
    var iterator = dir.iterate();
    var count: usize = 0;
    while (try iterator.next(h.io)) |_| count += 1;
    return count;
}

pub fn run(h: *Harness, browser: ?Browser) !void {
    var environment = try h.environ.createMap(h.gpa);
    try environment.put("XDG_CONFIG_HOME", h.path("config"));
    const data = h.path("tracker-data");
    const config_path = h.path("tracker-data/zopentracker.json");

    // A stale command must never start a listener or modify the directory.
    {
        const stale = try h.spawn("stale-command", &.{ h.tracker, "init" }, .{ .cwd = h.root });
        const term = stale.waitFor(5000) orelse return t.fail("stale `init` command kept running", .{});
        try t.check(!term.success() and !h.exists(data), "stale `init` command was accepted", .{});
    }
    // An incomplete data directory is refused and left untouched.
    {
        const damaged = try h.mkdir("incomplete");
        const damaged_data = try h.mkdir("incomplete/tracker-data");
        const marker = h.path("incomplete/tracker-data/keep");
        try h.writeFile(marker, "preserve");
        const refused = try h.spawn("incomplete-data", &.{h.tracker}, .{ .cwd = damaged });
        const term = refused.waitFor(5000) orelse return t.fail("incomplete data directory was accepted", .{});
        try t.check(!term.success(), "incomplete data directory was accepted", .{});
        try t.check(try entryCount(h, damaged_data) == 1, "incomplete data directory was modified", .{});
        try t.check(std.mem.eql(u8, try h.readFile(marker), "preserve"), "existing data was overwritten", .{});
    }

    // Zero-argument bootstrap on the default ports.
    try t.check(h.portFree(6969), "the zero-argument bootstrap needs the default port 6969 free", .{});
    const certificate = h.path("tracker-data/tls/tracker-chain.pem");
    const key_file = h.path("tracker-data/tls/tracker-key.pem");
    const token_file = h.path("tracker-data/initial-admin.token");
    const initial = try h.spawn("bootstrap", &.{h.tracker}, .{ .cwd = h.root, .environ_map = &environment });
    var token: []const u8 = "";
    var config: Value = .null;
    {
        const deadline = t.nowMs(h.io) + 15_000;
        while (true) {
            if (initial.exited()) return t.fail("initial startup failed", .{});
            if (t.nowMs(h.io) > deadline) return t.fail("initial tracker did not become ready", .{});
            if (h.exists(config_path)) {
                if (h.loadJson(config_path)) |loaded| {
                    config = loaded;
                    // No credentials are sent to the default ports until the
                    // new process has answered on its own freshly keyed TLS
                    // listener.
                    if (h.tlsGet(6969, certificate, "/metrics", null)) |response| {
                        try t.check(response.status == 404, "bootstrap tracker exposed /metrics", .{});
                        break;
                    } else |err| try t.tolerate(err);
                } else |_| {}
            }
            t.sleepMs(h.io, 50);
        }
    }
    try t.check(std.mem.eql(u8, try text(try field(config, "network"), "bind"), "::1"), "bootstrap tracker is not loopback-only", .{});
    try t.check(std.mem.eql(u8, try text(try field(config, "admin"), "bind"), "::1"), "bootstrap admin listener is not loopback-only", .{});
    try t.check(!(try field(try field(config, "management"), "remote_enabled")).bool, "bootstrap enabled remote management", .{});
    try t.check(!(try field(try field(config, "tracker"), "auto_register_public")).bool, "bootstrap enabled open registration", .{});
    try t.check(std.mem.eql(u8, try text(try field(config, "tracker_tcp"), "transport"), "tls"), "bootstrap tracker is not TLS", .{});
    token = try h.readFile(token_file);
    try t.check(token.len == 64, "initial token is not 64 characters", .{});
    for (token) |c| try t.check(std.ascii.isDigit(c) or (c >= 'a' and c <= 'f'), "initial token is not lowercase hex", .{});
    try expectPrivate(h, data);
    try expectPrivate(h, token_file);
    try expectPrivate(h, key_file);
    initial.stop(10_000);
    try t.check(!t.contains(initial.log(), token), "bootstrap logged the administrator token", .{});
    try h.deleteFile(token_file);

    const ports = try h.freePorts(3);
    const tracker_port = ports[0];
    const remote_port = ports[2];
    h.setJson(&config, "tracker_tcp", .{ .transport = "plaintext" });
    h.setJson(&config, "network.mode", "ipv6_only");
    h.setJson(&config, "network.bind", "::1");
    h.setJson(&config, "network.tracker_tcp_port", tracker_port);
    h.setJson(&config, "network.tracker_udp_port", tracker_port);
    h.setJson(&config, "network.tcp_workers", 2);
    h.setJson(&config, "admin", .{ .enabled = true, .bind = "::1", .port = ports[1] });
    h.setJson(&config, "management", .{
        .remote_enabled = true,
        .port = remote_port,
        .bind = "::1",
        .network_mode = "ipv6_only",
        .tls = .{ .certificate_chain_file = certificate, .max_concurrent_handshakes = 2, .private_key_file = key_file },
    });
    try h.writeJsonValue(config_path, config);
    const p = try h.spawn("webui", &.{h.tracker}, .{ .cwd = h.root, .environ_map = &environment });
    defer p.stop(10_000);
    try h.waitTracker404(p, tracker_port);
    var s: Session = .{ .h = h, .token = token, .api = .{ .h = h, .port = ports[1], .token = token } };

    // Assets, security headers and listener isolation.
    for ([_][2][]const u8{
        .{ "/admin/", "text/html" },
        .{ "/admin/app.js", "text/javascript" },
        .{ "/admin/app.css", "text/css" },
    }) |asset| {
        const route, const mime = asset;
        const response = try s.request(route, .{ .auth = false });
        const content_type = response.header("Content-Type") orelse "";
        var parts = std.mem.splitScalar(u8, content_type, ';');
        try t.check(response.body.len != 0 and std.mem.eql(u8, std.mem.trim(u8, parts.first(), " "), mime), "{s} was served as {s}", .{ route, content_type });
        try t.check(t.contains(response.header("Content-Security-Policy") orelse "", "frame-ancestors 'none'"), "{s} omitted its CSP", .{route});
        try t.check(std.mem.eql(u8, response.header("X-Content-Type-Options") orelse "", "nosniff"), "{s} omitted nosniff", .{route});
        _ = try s.request(route, .{ .expected = 400, .port = tracker_port, .auth = false });
        const remote = try h.tlsGet(remote_port, certificate, route, null);
        try t.check(remote.status == 200 and std.mem.endsWith(u8, remote.raw, response.body), "{s} differs on the remote listener", .{route});
    }
    try t.check((try h.tlsGet(remote_port, certificate, "/admin/v1/users?limit=1", null)).status == 401, "remote API accepted an anonymous request", .{});
    try t.check((try h.tlsGet(remote_port, certificate, "/admin/v1/users?limit=1", token)).status == 200, "remote API refused the administrator", .{});
    _ = try s.request("/admin/v1/users?limit=1", .{ .expected = 401, .auth = false });
    _ = try s.request("/admin/v1/users?limit=101", .{ .expected = 400 });
    _ = try s.request("/admin/v1/users?token=no", .{ .expected = 400 });
    _ = try s.request("/admin/v1/users", .{ .expected = 428, .payload = "{\"name\":\"one\"}" });
    try t.check(!h.exists(token_file), "restart recreated the initial token file", .{});

    // Read routes.
    try t.check(std.mem.eql(u8, try text(try field(try s.get("whoami"), "admin"), "name"), "admin"), "whoami did not report the bootstrap administrator", .{});
    try t.check((try field(try s.get("status"), "ready")).bool, "status was not ready", .{});
    for ([_][]const u8{ "health", "ready", "tls-status", "ratio-policy", "bonus-policy", "user-limits", "anomaly-policy", "heuristic-policy" }) |route| {
        try t.check((try field(try s.get(route), "ok")).bool, "{s} was not ok", .{route});
    }
    try t.expectContains((try s.request("/admin/v1/metrics", .{})).body, "zopentracker_");
    for ([_][]const u8{
        "admins",   "admin-tokens", "users",        "user-passkeys", "groups",       "settings",            "audit",
        "torrents", "bans",         "client-rules", "anomalies",     "held-credits", "accounting/sessions", "accounting/snatches",
    }) |route| _ = try field(try s.get(h.fmt("{s}?limit=2", .{route})), "next_cursor");

    // Idempotency and cursor paging.
    _ = try s.postKey("users", .{ .name = "one" }, 201, "same-key");
    _ = try s.postKey("users", .{ .name = "one" }, 201, "same-key");
    _ = try s.postKey("users", .{ .name = "two" }, 409, "same-key");
    _ = try s.post("users", .{ .name = "two" }, 201);
    var first = try s.get("users?limit=1");
    _ = try s.post("users", .{ .name = "three" }, 201);
    var rest = try s.get(h.fmt("users?limit=2&cursor={s}", .{try text(first, "next_cursor")}));
    {
        const head = try rows(first, "users");
        const tail = try rows(rest, "users");
        try t.check(head.len == 1 and tail.len == 2, "user pages had {d} and {d} rows", .{ head.len, tail.len });
        for ([_]Value{ head[0], tail[0], tail[1] }, [_][]const u8{ "one", "two", "three" }) |row, name| {
            try t.check(std.mem.eql(u8, try text(row, "name"), name), "user paging lost or reordered {s}", .{name});
        }
        try t.check(try field(rest, "next_cursor") == .null, "last user page offered another cursor", .{});
    }

    // Mutations and passkey secrecy.
    const hash = "a" ++ "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    _ = try s.post("groups", .{ .name = "members" }, 201);
    _ = try s.post("user-groups", .{ .user = "one", .group = "members", .action = "add" }, 200);
    _ = try s.post("torrents", .{ .info_hash = hash, .size_bytes = 1024, .access = "private" }, 201);
    _ = try s.post("torrent-groups", .{ .info_hash = hash, .group = "members", .action = "add" }, 200);
    const issued = try s.post("user-passkeys", .{ .user = "one", .channel = "http" }, 201);
    const passkey = try text(issued, "passkey");
    try t.expectNotContains((try s.request("/admin/v1/user-passkeys", .{})).body, passkey);
    _ = try s.post("user-passkey-revoke", .{ .credential_id = (try field(try field(issued, "credential"), "id")).integer }, 200);

    // Settings are sorted across pages.
    for ([_][]const u8{ "z.test", "a.test" }) |key| _ = try s.post("settings", .{ .key = key, .value = "test" }, 200);
    first = try s.get("settings?limit=1");
    rest = try s.get(h.fmt("settings?cursor={s}", .{try text(first, "next_cursor")}));
    try t.check(std.mem.order(u8, try text((try rows(first, "settings"))[0], "key"), try text((try rows(rest, "settings"))[0], "key")) == .lt, "settings pages were not ordered", .{});
    // Escaping quotes doubles the row size. The byte budget should split the
    // page before 100 rows without losing the continuation.
    const quotes: [1024]u8 = @splat('"');
    for (0..36) |index| _ = try s.post("settings", .{ .key = h.fmt("big.{d:0>2}", .{index}), .value = @as([]const u8, &quotes) }, 200);
    first = try s.get("settings");
    rest = try s.get(h.fmt("settings?cursor={s}", .{try text(first, "next_cursor")}));
    {
        var big: usize = 0;
        var previous: []const u8 = "";
        for ([_]Value{ first, rest }) |page| for (try rows(page, "settings")) |row| {
            const key = try text(row, "key");
            try t.check(std.mem.order(u8, previous, key) == .lt, "settings keys were duplicated or unsorted at {s}", .{key});
            previous = key;
            if (t.startsWith(key, "big.")) big += 1;
        };
        try t.check(big == 36, "byte-budget paging returned {d} of 36 large settings", .{big});
    }
    // Audit paging runs newest first and never reveals the passkey.
    first = try s.get("audit?limit=2");
    _ = try s.post("user-state", .{ .user = "two", .state = "disabled" }, 200);
    const audit = try s.request(h.fmt("/admin/v1/audit?cursor={s}", .{try text(first, "next_cursor")}), .{});
    {
        const head = try rows(first, "events");
        const tail = try rows(try h.parseJson(audit.body), "events");
        try t.check((try field(tail[0], "id")).integer < (try field(head[head.len - 1], "id")).integer, "audit continuation overlapped the first page", .{});
        try t.expectNotContains(audit.body, passkey);
    }

    if (browser) |b| {
        const script = h.fmt("{s}{c}webui{c}browser.test.ts", .{ h.source_root, std.fs.path.sep, std.fs.path.sep });
        const node = try h.spawn("browser", &.{ b.node, script, h.fmt("http://[::1]:{d}/admin/", .{ports[1]}) }, .{ .cwd = h.source_root, .stdin_data = token });
        const term = node.waitFor(60_000) orelse return t.fail("browser test exceeded 60 seconds", .{});
        try t.check(term.success(), "browser test failed: {s}", .{node.log()});
    }
}
