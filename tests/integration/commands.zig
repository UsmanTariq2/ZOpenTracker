//! `check`, `backup`, `reset-admin`, `database split`, `--version` and `--help` of the shipped
//! program, beside a running tracker and on a stopped one.
const std = @import("std");
const t = @import("harness");

const Harness = t.Harness;
const Result = struct { code: u8, output: []const u8 };
const is_windows = @import("builtin").os.tag == .windows;

/// Runs the program in the folder that holds `tracker-data`.
fn command(h: *Harness, args: []const []const u8) !Result {
    var argv: std.ArrayList([]const u8) = .empty;
    try argv.append(h.gpa, h.tracker);
    try argv.appendSlice(h.gpa, args);
    const p = try h.spawn(args[0], argv.items, .{ .cwd = h.root });
    const term = p.waitFor(60_000) orelse return t.fail("{s} did not end", .{args[0]});
    return .{ .code = switch (term) {
        .exited => |code| code,
        else => return t.fail("{s} {f}: {s}", .{ args[0], term, p.log() }),
    }, .output = p.log() };
}

fn expect(result: Result, code: u8, texts: []const []const u8) !void {
    try t.check(result.code == code, "exit status {d} instead of {d}: {s}", .{ result.code, code, result.output });
    for (texts) |text| try t.expectContains(result.output, text);
    // For people, not for log collectors.
    try t.expectNotContains(result.output, "{\"level\"");
}

/// Tracker data as the first start leaves it, on free ports.
const Site = struct {
    h: *Harness,
    api: t.Api,
    config: std.json.Value,

    const config_file = "tracker-data/zopentracker.json";
    const database = "tracker-data/zopentracker.db";
    const token_file = "tracker-data/reset-admin.token";
    /// The same as the program prints it, which joins the parts itself.
    const shown_token_file = "tracker-data" ++ std.fs.path.sep_str ++ "reset-admin.token";

    fn init(h: *Harness) !Site {
        const token = try h.bootstrap(h.path("tracker-data"), "admin");
        const ports = try h.freePorts(2);
        var config = try h.loadJson(h.path(config_file));
        h.setJson(&config, "network.mode", "ipv6_only");
        h.setJson(&config, "network.bind", "::1");
        h.setJson(&config, "network.tracker_tcp_port", ports[0]);
        h.setJson(&config, "network.tracker_udp_port", ports[0]);
        h.setJson(&config, "network.tcp_workers", 2);
        h.setJson(&config, "admin", .{ .enabled = true, .bind = "::1", .port = ports[1] });
        try h.writeJsonValue(h.path(config_file), config);
        return .{ .h = h, .api = .{ .h = h, .port = ports[1], .token = token }, .config = config };
    }

    fn with(s: Site, token: []const u8) Site {
        var changed = s;
        changed.api = s.api.withToken(token);
        return changed;
    }

    fn start(s: Site) !*t.Process {
        const p = try s.h.spawn("tracker", &.{s.h.tracker}, .{ .cwd = s.h.root });
        try s.h.waitHealthy(p, s.api);
        return p;
    }

    /// `Process.stop` would end it at once on Windows, and what it had not yet
    /// saved would be missing.
    fn stop(s: Site, p: *t.Process) !void {
        return t.stopGraceful(s.api, p);
    }

    /// How many of user-0, user-1, ... exist. A gap would mean that a backup
    /// has a later change but not an earlier one.
    fn users(s: Site) !usize {
        const h = s.h;
        var seen: usize = 0;
        var route: []const u8 = "users?limit=100";
        while (true) {
            const page = try h.parseJson(try s.api.get(route));
            for (page.object.get("users").?.array.items) |user| {
                try t.check(std.mem.eql(u8, user.object.get("name").?.string, h.fmt("user-{d}", .{seen})), "user-{d} is missing", .{seen});
                seen += 1;
            }
            const next = page.object.get("next_cursor").?;
            if (next == .null) return seen;
            route = h.fmt("users?limit=100&cursor={s}", .{next.string});
        }
    }
};

fn entries(h: *Harness, path: []const u8) !usize {
    var dir = try std.Io.Dir.cwd().openDir(h.io, path, .{ .iterate = true });
    defer dir.close(h.io);
    var it = dir.iterate();
    var count: usize = 0;
    while (try it.next(h.io)) |_| count += 1;
    return count;
}

fn expectPrivate(h: *Harness, path: []const u8) !void {
    if (is_windows) return;
    const stat = try std.Io.Dir.cwd().statFile(h.io, path, .{});
    const mode = stat.permissions.toMode() & 0o777;
    try t.check(mode == 0o600, "{s} has mode {o}", .{ path, mode });
}

/// The database of a small site that the released 0.3.2 made: users alice, bob
/// and eve, who is banned, completions by `completed` and `stopped`, seeding,
/// points and an adjustment.
fn database032(h: *Harness) ![]const u8 {
    var packed_bytes: std.Io.Reader = .fixed(@embedFile("database-0.3.2"));
    var unpacker: std.compress.flate.Decompress = .init(&packed_bytes, .gzip, try h.gpa.alloc(u8, std.compress.flate.max_window_len));
    return unpacker.reader.allocRemaining(h.gpa, .unlimited);
}

test "commands: a database of 0.3.2 is converted at the start, and is still there" {
    const h = try Harness.create("upgrade");
    defer h.destroy();
    errdefer h.dumpLogs();
    var site = try Site.init(h);
    const old = try database032(h);
    try h.writeFile(h.path(Site.database), old);

    // The commands leave it alone.
    try expect(try command(h, &.{"check"}), 0, &.{ "from an older version", "The new file needs up to", "The tracker can start" });
    try expect(try command(h, &.{ "backup", "b.db" }), 1, &.{"from an older version"});
    try expect(try command(h, &.{ "reset-admin", "admin" }), 1, &.{"from an older version"});
    try t.check(std.mem.eql(u8, old, try h.readFile(h.path(Site.database))), "a command changed the old database", .{});

    const first = try h.spawn("first", &.{h.tracker}, .{ .cwd = h.root });
    for (0..600) |_| {
        if (t.contains(first.log(), "ready to accept peers") or first.exited()) break;
        t.sleepMs(h.io, 50);
    }
    try t.expectContains(first.log(), "Converting the database");
    try t.expectContains(first.log(), "The database was converted in");
    first.stop(10_000);
    const kept = h.path(Site.database ++ ".format1");
    try t.check(std.mem.eql(u8, old, try h.readFile(kept)), "the upgrade changed the old database", .{});
    for ([_][]const u8{ ".upgrade", ".upgrade-lck", ".format1-lck" }) |suffix|
        try t.check(!h.exists(h.fmt("{s}{s}", .{ h.path(Site.database), suffix })), "{s} is left", .{suffix});

    // Its administrator, with a new token.
    try expect(try command(h, &.{ "reset-admin", "admin" }), 0, &.{});
    site = site.with(try h.readFile(h.path(Site.token_file)));
    const second = try site.start();
    try t.expectNotContains(second.log(), "Converting");
    for ([_][]const u8{
        "\"raw_uploaded\":970",       "\"raw_downloaded\":1000",
        "\"credited_uploaded\":1055", "\"charged_downloaded\":1005",
        "\"seed_seconds\":5",         "\"snatches\":1",
    }) |text| try t.expectContains(try site.api.get("accounting/users/alice"), text);
    try t.expectContains(try site.api.get("accounting/users/bob"), "\"credited_uploaded\":600");
    try t.expectContains(try site.api.get("bonus/users/alice"), "\"current_micropoints\":25");
    try t.expectContains(try site.api.get("bans"), "\"subject_type\":\"user\",\"subject\":\"3\"");
    try t.expectContains(try site.api.get("audit"), "\"operation\":\"database.upgrade\"");
    // 0.3.2 found a difference here: bob's download ended with `stopped`.
    try t.expectContains(try site.api.get("accounting/reconcile"), "\"consistent\":true");
    try site.stop(second);

    // An old file in the way is never replaced.
    try h.writeFile(h.path(Site.database), old);
    const refused = try h.spawn("refused", &.{h.tracker}, .{ .cwd = h.root });
    try t.check(refused.waitFor(20_000) != null, "the tracker started", .{});
    try t.expectContains(refused.log(), "that file exists already. It is never replaced");
    // `check` knows, and leaves everything as it is.
    try expect(try command(h, &.{"check"}), 1, &.{ "that file exists already", "Problems were found" });
    try h.copyFile(kept, h.path("old.db"));
    try h.deleteFile(kept);
    _ = try h.bootstrap(h.path("other"), "admin");
    try h.copyFile(h.path("other/zopentracker.db"), h.path(Site.database ++ ".upgrade"));
    try expect(try command(h, &.{"check"}), 1, &.{ "another database has it", "Problems were found" });
    try t.check(std.mem.eql(u8, old, try h.readFile(h.path(Site.database))) and h.exists(h.path(Site.database ++ ".upgrade")), "check changed files", .{});
    try h.copyFile(h.path("old.db"), kept);
    try t.check(std.mem.eql(u8, old, try h.readFile(kept)) and std.mem.eql(u8, old, try h.readFile(h.path(Site.database))), "a file was changed", .{});
}

const split_hash: []const u8 = &@as([40]u8, @bitCast(@as([20][2]u8, @splat("5a".*))));

/// Announces as `passkey` to the tracker of `site`, which must accept it.
fn announce(s: Site, passkey: []const u8, event: u32, uploaded: u64, left: u64) !void {
    const h = s.h;
    const port: u16 = @intCast(s.config.object.get("network").?.object.get("tracker_udp_port").?.integer);
    const action = try t.Udp.policyAnnounce(h, .ip6, port, .{
        .url_data = h.fmt("/{s}/announce", .{passkey}),
        .info_hash = @splat(0x5a),
        .peer_id = t.bytes20("-ZT0001-abcdefghijkl"),
        .key = 7,
        .event = event,
        .uploaded = uploaded,
        .left = left,
    });
    try t.check(action == 1, "the announce was refused", .{});
}

test "commands: database split, and everything works with all of its files" {
    const h = try Harness.create("split");
    defer h.destroy();
    errdefer h.dumpLogs();
    var site = try Site.init(h);
    for ([_][]const u8{ "private.enabled", "private.allow_insecure_plaintext", "private.allow_udp_bep41_announce" }) |name|
        h.setJson(&site.config, name, true);
    h.setJson(&site.config, "tracker.auto_register_public", false);
    try h.writeJsonValue(h.path(Site.config_file), site.config);
    const database = h.path(Site.database);
    var running = try site.start();
    _ = try site.api.post("torrents", .{ .info_hash = split_hash, .access = "private", .size_bytes = 1000 }, null);
    _ = try site.api.post("groups", .{ .name = "members" }, null);
    _ = try site.api.post("torrent-groups", .{ .info_hash = split_hash, .group = "members", .action = "add" }, null);
    var passkeys: [70][]const u8 = undefined;
    for (&passkeys, 0..) |*passkey, i| {
        const name = h.fmt("user-{d}", .{i});
        _ = try site.api.post("users", .{ .name = name }, null);
        _ = try site.api.post("user-groups", .{ .user = name, .group = "members", .action = "add" }, null);
        const reply = try site.api.post("user-passkeys", .{ .user = name, .channel = "udp" }, null);
        passkey.* = h.gpa.dupe(u8, (try t.expectFind(reply, "\"passkey\":\"%\"")).get(0)) catch unreachable;
    }
    try announce(site, passkeys[69], 2, 0, 1000);
    try announce(site, passkeys[69], 0, 300, 1000);
    try t.expectNotContains(running.log(), "accounting key");
    try expect(try command(h, &.{ "database", "split" }), 1, &.{ "The tracker is running", "Nothing was changed" });
    try site.stop(running);
    try t.check(!h.exists(h.fmt("{s}.p00", .{database})), "a refused split made files", .{});
    const old = try h.readFile(database);

    // No new file can be written.
    if (@import("builtin").os.tag == .linux) {
        const full = try h.run(&.{ "sh", "-c", "trap '' XFSZ; ulimit -f 64; cd \"$1\" && exec \"$2\" database split", "sh", h.root, h.tracker }, 60_000);
        try t.check(!full.ok(), "a split without space succeeded", .{});
        try t.expectContains(full.output, "zopentracker.db is fine and was not changed");
        try t.check(!h.exists(h.fmt("{s}.p00", .{database})) and std.mem.eql(u8, old, try h.readFile(database)), "a failed split changed files", .{});
    }

    // Killed at any time, it leaves a site that starts. The delays grow until
    // one split ends in time, in larger steps where a split takes long.
    var kills: usize = 0;
    var delay: i64 = 0;
    while (delay < 60_000) : (delay += @max(15, @divTrunc(delay, 10))) {
        const p = try h.spawn("split", &.{ h.tracker, "database", "split" }, .{ .cwd = h.root });
        if (p.waitFor(delay)) |term| {
            // The one before may have been killed after its last step.
            try t.check(term.success() or (kills > 0 and t.contains(p.log(), "is split already")), "split: {s}", .{p.log()});
            break;
        }
        p.forceKill();
        if (kills % 8 == 0) try expect(try command(h, &.{"check"}), 0, &.{"The tracker can start"});
        kills += 1;
    }
    try t.check(kills > 0, "nothing was interrupted", .{});
    try t.check(std.mem.eql(u8, old, try h.readFile(h.fmt("{s}.unsplit", .{database}))), "the split changed the old database", .{});
    try expect(try command(h, &.{ "database", "split" }), 1, &.{"is split already"});
    try expect(try command(h, &.{"check"}), 0, &.{"in 65 files"});
    try expectPrivate(h, h.fmt("{s}.p63", .{database}));

    running = try site.start();
    // Its session goes on where it was before.
    try announce(site, passkeys[69], 0, 500, 1000);
    try announce(site, passkeys[1], 2, 0, 1000);
    try announce(site, passkeys[1], 1, 0, 0);
    _ = try site.api.post("accounting/adjust", .{ .user = "user-69", .torrent = split_hash, .upload_credit_delta = 7, .download_charge_delta = 0, .reason = "split" }, "split-adjust");

    // A backup beside the running tracker.
    const made = try command(h, &.{ "backup", "copy.db" });
    try expect(made, 0, &.{ "copy.db and copy.db.p00 to .p63", "all 65 files", "Never replace only some" });
    try expectPrivate(h, h.path("copy.db.p05"));
    try t.check(!h.exists(h.path("copy.db.incomplete")) and !h.exists(h.path("copy.db.incomplete.p05")), "temporary files are left", .{});
    try h.writeFile(h.path("other.db.p05"), "keep");
    try expect(try command(h, &.{ "backup", "other.db" }), 1, &.{"other.db.p already exist"});
    try t.check(!h.exists(h.path("other.db")) and std.mem.eql(u8, "keep", try h.readFile(h.path("other.db.p05"))), "a refused backup changed files", .{});
    try site.stop(running);
    running = try site.start();
    try t.expectContains(try site.api.get("accounting/users/user-69"), "\"raw_uploaded\":500");
    try t.expectContains(try site.api.get("accounting/users/user-69"), "\"credited_uploaded\":507");
    try t.expectContains(try site.api.get("accounting/users/user-1"), "\"snatches\":1");
    try t.expectContains(try site.api.get("accounting/reconcile"), "\"consistent\":true");
    try site.stop(running);

    // Without one of the files nothing starts, and nothing is created.
    const one = h.fmt("{s}.p05", .{database});
    const other = h.fmt("{s}.p06", .{database});
    const content = try h.readFile(one);
    try h.deleteFile(one);
    try expect(try command(h, &.{"check"}), 1, &.{ "zopentracker.db.p05 is missing", "Problems were found" });
    try expect(try command(h, &.{ "backup", "no.db" }), 1, &.{"zopentracker.db.p05 is missing"});
    var refused = try h.spawn("refused", &.{h.tracker}, .{ .cwd = h.root });
    try t.check(refused.waitFor(20_000) != null, "the tracker started", .{});
    try t.expectContains(refused.log(), "zopentracker.db.p05 is missing");
    try t.check(!h.exists(one) and !h.exists(h.path("no.db")), "a file was created", .{});
    try h.copyFile(other, one);
    try expect(try command(h, &.{"check"}), 1, &.{ "zopentracker.db.p05 does not belong to", "another one" });
    try h.writeFile(one, content);

    // One too many, and a main file from before the split.
    const extra = h.fmt("{s}.p64", .{database});
    try h.copyFile(other, extra);
    try expect(try command(h, &.{"check"}), 0, &.{ "zopentracker.db.p64: not a part of the database", "The tracker can start" });
    var warned = try site.start();
    try t.expectContains(warned.log(), "zopentracker.db.p64: not a part of the database");
    try site.stop(warned);
    try h.deleteFile(extra);
    const whole = try h.readFile(database);
    try h.copyFile(h.fmt("{s}.unsplit", .{database}), database);
    try expect(try command(h, &.{"check"}), 0, &.{ "zopentracker.db.p00 and 63 more like it", "restored alone" });
    try h.writeFile(database, whole);

    // The administrator is in the main file.
    try expect(try command(h, &.{ "reset-admin", "admin" }), 0, &.{"has a new token"});
    const fresh = site.with(try h.readFile(h.path(Site.token_file)));
    try fresh.stop(try fresh.start());

    // The whole backup, put in place.
    for (0..65) |i| {
        const end = if (i == 64) "" else h.fmt(".p{d:0>2}", .{i});
        try h.copyFile(h.path(h.fmt("copy.db{s}", .{end})), h.fmt("{s}{s}", .{ database, end }));
    }
    try expect(try command(h, &.{"check"}), 0, &.{"in 65 files"});
    try h.deleteFile(h.path("tracker-data/accounting-history.key"));
    running = try site.start();
    try t.expectContains(running.log(), "accounting-history.key is missing");
    try t.expectContains(try site.api.get("accounting/reconcile"), "\"consistent\":true");
    try site.stop(running);
}

test "commands: help, version and wrong command lines" {
    const h = try Harness.create("commands");
    defer h.destroy();
    errdefer h.dumpLogs();
    try expect(try command(h, &.{"--help"}), 0, &.{ "zopentracker backup FILE", "zopentracker reset-admin NAME", "zopentracker check", "zopentracker database split" });
    for ([_][]const u8{ "backup", "database" }) |name|
        try expect(try command(h, &.{ name, "--help" }), 0, &.{ "zopentracker backup FILE", "into 65" });
    try expect(try command(h, &.{"--version"}), 0, &.{"zopentracker 0."});
    try expect(try command(h, &.{"serve"}), 2, &.{ "There is no command serve", "--help" });
    try expect(try command(h, &.{"backup"}), 2, &.{"needs the name of one new file"});
    try expect(try command(h, &.{ "reset-admin", "a", "b" }), 2, &.{"needs the name of one administrator"});
    try expect(try command(h, &.{"database"}), 2, &.{"zopentracker database split"});
    try expect(try command(h, &.{ "database", "join" }), 2, &.{"zopentracker database split"});
    // Only a start without arguments creates the data.
    for ([_][]const []const u8{ &.{"check"}, &.{ "backup", "b.db" }, &.{ "reset-admin", "admin" }, &.{ "database", "split" } }) |args|
        try expect(try command(h, args), 1, &.{ "There is no tracker-data/zopentracker.json here", "folder where the tracker runs" });
    try t.check(!h.exists(h.path("tracker-data")) and !h.exists(h.path("b.db")), "a command created files", .{});
}

test "commands: check finds problems, changes nothing and needs no port" {
    const h = try Harness.create("check");
    defer h.destroy();
    errdefer h.dumpLogs();
    var site = try Site.init(h);
    const running = try site.start();
    try expect(try command(h, &.{"check"}), 0, &.{ "Settings       good", "Database       good", "Accounting key good", "The tracker can start" });
    try site.stop(running);

    const config_before = try h.readFile(h.path(Site.config_file));
    const database_before = try h.readFile(h.path(Site.database));
    const count = try entries(h, h.path("tracker-data"));
    try expect(try command(h, &.{"check"}), 0, &.{});
    try t.check(std.mem.eql(u8, config_before, try h.readFile(h.path(Site.config_file))), "check changed the settings", .{});
    try t.check(std.mem.eql(u8, database_before, try h.readFile(h.path(Site.database))), "check changed the database", .{});
    try t.check(try entries(h, h.path("tracker-data")) == count, "check left files behind", .{});

    // Certificates.
    const chain = h.path("tracker-data/chain.pem");
    const key = h.path("tracker-data/key.pem");
    try h.selfSigned("localhost", "3", chain, key);
    h.setJson(&site.config, "tracker_tcp", .{ .transport = "tls", .tls = .{ .certificate_chain_file = "chain.pem", .private_key_file = "key.pem" } });
    try h.writeJsonValue(h.path(Site.config_file), site.config);
    try expect(try command(h, &.{"check"}), 0, &.{"Certificate    good until 20"});
    try h.writeFile(key, "not a key");
    try expect(try command(h, &.{"check"}), 1, &.{ "key.pem cannot be used", "Problems were found" });
    try h.deleteFile(key);
    try expect(try command(h, &.{"check"}), 1, &.{"key.pem cannot be used: the key file does not exist"});
    try h.writeFile(key, "not a key");
    try h.writeFile(h.path("tracker-data/accounting-history.key"), "short");
    // Every problem at once.
    try expect(try command(h, &.{"check"}), 1, &.{ "key.pem cannot be used", "accounting-history.key is damaged" });

    // The database.
    const damaged = try h.gpa.dupe(u8, database_before);
    @memset(damaged[4096 * 4 ..], 0xa5);
    try h.writeFile(h.path(Site.database), damaged);
    try expect(try command(h, &.{"check"}), 1, &.{"Cannot use the database"});
    try h.deleteFile(h.path(Site.database));
    try expect(try command(h, &.{"check"}), 1, &.{ "Cannot use the database", "it does not exist" });
    try t.check(!h.exists(h.path(Site.database)), "check created a database", .{});

    // The settings.
    try h.writeFile(h.path(Site.config_file), "{\n\"version\": 2,\n\"tracker_tcp\": {\"transport\": \"plaintext\"},\n\"nonsense\": 1}");
    try expect(try command(h, &.{"check"}), 1, &.{ "line 4", "\"nonsense\" is not a known field" });
}

test "commands: a backup under load is consistent, and a restored one starts" {
    const h = try Harness.create("backup");
    defer h.destroy();
    errdefer h.dumpLogs();
    const site = try Site.init(h);
    const running = try site.start();
    var created: usize = 0;
    while (created < 150) : (created += 1) _ = try site.api.post("users", .{ .name = h.fmt("user-{d}", .{created}) }, null);

    // New users arrive while each copy is made.
    var before: usize = 0;
    for (0..4) |index| {
        before = created;
        const p = try h.spawn("backup", &.{ h.tracker, "backup", h.fmt("copy {d}.db", .{index}) }, .{ .cwd = h.root });
        while (!p.exited()) : (created += 1)
            _ = try site.api.post("users", .{ .name = h.fmt("user-{d}", .{created}) }, null);
        try expect(.{ .code = if (p.waitFor(0).?.success()) 0 else 1, .output = p.log() }, 0, &.{
            "complete and was checked", "copy ", Site.config_file, "accounting-history.key", "To restore",
        });
        try expectPrivate(h, h.path(h.fmt("copy {d}.db", .{index})));
        try t.check(!h.exists(h.path(h.fmt("copy {d}.db.incomplete", .{index}))), "the temporary copy is still there", .{});
        try t.check(!h.exists(h.path(h.fmt("copy {d}.db.incomplete-lck", .{index}))), "the copy's lock file is still there", .{});
    }
    try t.check(created > before, "nothing was written during the backups", .{});

    // Existing files, also those of an interrupted backup, stay as they are.
    try h.writeFile(h.path("taken"), "keep");
    try expect(try command(h, &.{ "backup", "taken" }), 1, &.{"taken already exists"});
    try h.writeFile(h.path("new.db.incomplete"), "keep");
    try expect(try command(h, &.{ "backup", "new.db" }), 1, &.{"new.db.incomplete or its lock file"});
    for ([_][]const u8{ "taken", "new.db.incomplete" }) |name|
        try t.check(std.mem.eql(u8, try h.readFile(h.path(name)), "keep"), "{s} was changed", .{name});
    try expect(try command(h, &.{ "backup", "missing/new.db" }), 1, &.{"the folder does not exist"});
    try expect(try command(h, &.{ "backup", Site.database }), 1, &.{"already exists"});

    if (t.is_linux and std.os.linux.geteuid() != 0) {
        const locked = try h.mkdir("locked");
        try std.Io.Dir.cwd().setFilePermissions(h.io, locked, .fromMode(0o500), .{});
        defer std.Io.Dir.cwd().setFilePermissions(h.io, locked, .fromMode(0o700), .{}) catch {};
        try expect(try command(h, &.{ "backup", "locked/new.db" }), 1, &.{ "Cannot write the backup", "permission denied" });
        try t.check(try entries(h, locked) == 0, "a failed backup left files", .{});
    }
    try site.stop(running);

    // Restore the last copy beside the old lock file and start.
    try h.deleteFile(h.path(Site.database));
    try h.copyFile(h.path("copy 3.db"), h.path(Site.database));
    try expect(try command(h, &.{"check"}), 0, &.{});
    const restored = try site.start();
    const users = try site.users();
    try t.check(users >= before and users <= created, "the copy has {d} users; {d} existed before it and {d} after", .{ users, before, created });
    _ = try site.api.post("users", .{ .name = "after-restore" }, null);
    try site.stop(restored);
}

test "commands: reset-admin needs a stopped tracker and changes one administrator" {
    const h = try Harness.create("reset-admin");
    defer h.destroy();
    errdefer h.dumpLogs();
    const site = try Site.init(h);
    const token_path = h.path(Site.token_file);
    var running = try site.start();
    const added = try site.api.post("admins", .{ .name = "bob" }, null);
    const bob = site.api.withToken((try t.expectFind(added, "\"token\":{\"id\":#,\"value\":\"%\"")).get(1));
    _ = try site.api.post("admin-state", .{ .name = "bob", .state = "disabled" }, null);

    try expect(try command(h, &.{ "reset-admin", "admin" }), 1, &.{ "The tracker is running", "Stop it first", "Nothing was changed" });
    try t.check(!h.exists(token_path), "a refused reset wrote a token", .{});
    _ = try site.api.get("health");
    // A killed tracker does not count as running.
    running.forceKill();

    try expect(try command(h, &.{ "reset-admin", "carol" }), 1, &.{ "There is no administrator carol", "admin", "bob (disabled)" });
    try t.check(!h.exists(token_path), "a refused reset wrote a token", .{});
    try h.writeFile(token_path, "keep");
    try expect(try command(h, &.{ "reset-admin", "bob" }), 1, &.{ "already exists", "does not work", "Nothing was changed" });
    try t.check(std.mem.eql(u8, try h.readFile(token_path), "keep"), "an existing token file was changed", .{});
    try h.deleteFile(token_path);

    const reset = try command(h, &.{ "reset-admin", "bob" });
    try expect(reset, 0, &.{ "The administrator bob has a new token", Site.shown_token_file, "enabled again", "no longer work (1 revoked)" });
    const token = try h.readFile(token_path);
    try t.check(token.len == 64, "the token file has {d} bytes", .{token.len});
    try t.expectNotContains(reset.output, token);
    try expectPrivate(h, token_path);

    try expect(try command(h, &.{ "reset-admin", "bob" }), 1, &.{ "already exists, and the token in it works", "Nothing was changed" });

    running = try site.start();
    try t.check(bob.status("GET", "health", null, null) == 401, "the old token still works", .{});
    const fresh = site.api.withToken(token);
    try t.expectContains(try fresh.get("whoami"), "\"name\":\"bob\"");
    // Other administrators keep theirs.
    const audit = try site.api.get("audit");
    try t.expectContains(audit, "\"operation\":\"admin.reset\"");
    try t.expectNotContains(audit, token);
    try site.stop(running);
    try t.expectNotContains(running.log(), token);

    if (t.is_linux and std.os.linux.geteuid() != 0) {
        try h.deleteFile(token_path);
        const directory = h.path("tracker-data");
        try std.Io.Dir.cwd().setFilePermissions(h.io, directory, .fromMode(0o500), .{});
        defer std.Io.Dir.cwd().setFilePermissions(h.io, directory, .fromMode(0o700), .{}) catch {};
        try expect(try command(h, &.{ "reset-admin", "bob" }), 1, &.{ "Cannot write", "permission denied", "Nothing was changed" });
    }
    running = try site.start();
    _ = try fresh.get("health");
    try site.stop(running);
}

// Needs a file system of its own, so Linux user namespaces.
test "commands: a full disk stops backup and reset-admin without damage" {
    if (comptime !t.is_linux) return error.SkipZigTest;
    const h = try Harness.create("full-disk");
    defer h.destroy();
    errdefer h.dumpLogs();
    const isolated = [_][]const u8{ "unshare", "--user", "--map-root-user", "--mount" };
    const small = try h.mkdir("small");
    try h.requireSystem("no mounts in a user namespace", &(isolated ++ [_][]const u8{ "mount", "-t", "tmpfs", "-o", "size=1m,mode=755", "tmpfs", small }));
    const site = try Site.init(h);
    const running = try site.start();
    try site.stop(running);

    // The disk is full except for $2 bytes.
    try h.writeFile(h.path("backup.sh"),
        \\mount -t tmpfs -o size=1m,mode=755 tmpfs small || exit 90
        \\head -c 2m /dev/zero > small/filler 2>/dev/null
        \\truncate -s "-$2" small/filler
        \\"$1" backup small/new.db; result=$?
        \\test "$(ls -A small)" = filler || echo "files were left"
        \\exit $result
    );
    try h.writeFile(h.path("reset.sh"),
        \\mount -t tmpfs -o size=2m,mode=755 tmpfs small || exit 90
        \\cp -r --sparse=always tracker-data small/ && cd small || exit 91
        \\head -c 4m /dev/zero > filler 2>/dev/null
        \\truncate -s "-$2" filler
        \\"$1" reset-admin admin; result=$?
        \\rm filler
        \\"$1" check || exit 92
        \\test -e tracker-data/reset-admin.token && echo "token file exists"
        \\exit $result
    );
    const script = struct {
        fn run(harness: *Harness, name: []const u8, free: []const u8) !Result {
            const p = try harness.spawn(name, &(isolated ++ [_][]const u8{ "sh", name, harness.tracker, free }), .{ .cwd = harness.root });
            const term = p.waitFor(60_000) orelse return t.fail("{s} did not end", .{name});
            return .{ .code = switch (term) {
                .exited => |code| code,
                else => 255,
            }, .output = p.log() };
        }
    };
    // From no room at all to enough: every step can be the one that fails.
    var succeeded = [2]usize{ 0, 0 };
    var free: usize = 0;
    while (free <= 128 * 1024) : (free += 8 * 1024) {
        const room = h.fmt("{d}", .{free});
        const copied = try script.run(h, "backup.sh", room);
        if (copied.code == 0) {
            succeeded[0] += 1;
            try expect(copied, 0, &.{ "complete and was checked", "files were left" });
        } else {
            try expect(copied, 1, &.{ "Cannot write the backup small/new.db", "no space left" });
            try t.expectNotContains(copied.output, "files were left");
        }
        const reset = try script.run(h, "reset.sh", room);
        try t.expectContains(reset.output, "The tracker can start");
        if (reset.code == 0) {
            succeeded[1] += 1;
            try expect(reset, 0, &.{ "has a new token", "token file exists" });
        } else {
            try expect(reset, 1, &.{"no space left"});
            try t.expectNotContains(reset.output, "token file exists");
        }
        if (free == 0) try t.check(copied.code == 1 and reset.code == 1, "a full disk went unnoticed", .{});
    }
    for (succeeded) |count| try t.check(count > 0, "never had enough room", .{});
}

// User namespaces with a range of user numbers, from /etc/subuid, stand in for
// root and other users. 12345 has no name.
test "commands: root leaves the data of another user alone" {
    if (comptime !t.is_linux) return error.SkipZigTest;
    const h = try Harness.create("root");
    defer h.destroy();
    errdefer h.dumpLogs();
    for ([_][]const u8{ "unshare", "runuser", "setpriv" }) |tool| _ = try h.requireTool(tool);
    const isolated = [_][]const u8{ "unshare", "--user", "--map-root-user", "--map-auto", "--mount" };
    const probe =
        \\set -e; runuser -u daemon -- true; setpriv --reuid=12345 --regid=12345 --clear-groups -- true
        \\mount -t tmpfs tmpfs "$1"; cd "$1"; touch file; chown 12345 file; mount --bind /dev/null file
    ;
    try h.requireSystem("no mounts in a user namespace with a range of users", &(isolated ++ [_][]const u8{ "sh", "-c", probe, "sh", try h.mkdir("site") }));
    const site = try Site.init(h);
    try site.stop(try site.start());

    // A tmpfs of its own for each run, so nothing with foreign owners is left.
    try h.writeFile(h.path("root.sh"),
        \\set -u
        \\fail() { echo "FAILED: $*"; exit 1; }
        \\umask 022
        \\mount -t tmpfs tmpfs site || fail mount
        \\cp "$1" site/zopentracker && cp -r tracker-data site/ && cd site || fail copy
        \\chown -R 0:0 . ; chmod 755 . zopentracker; chmod 700 tracker-data
        \\z=./zopentracker; lck=tracker-data/zopentracker.db-lck
        \\echo 0123456789 > victim; : > out
        \\list() { find . ! -name out -exec stat -c '%n %u %g %a %s %Y' {} + | sort; }
        \\
        \\# Every command is refused, says $1, and changes nothing.
        \\refused() {
        \\  for c in "check" "backup new.db" "reset-admin admin" "database split"; do
        \\    before=$(list); $z $c > out 2>&1; code=$?
        \\    [ $code = 1 ] || fail "$c: status $code, $(cat out)"
        \\    grep -qF -e "$1" out || fail "$c: no '$1' in $(cat out)"
        \\    grep -q panic out && fail "$c: panic"
        \\    [ "$before" = "$(list)" ] || fail "$c changed something: $(list)"
        \\  done
        \\}
        \\
        \\# Root with its own data, also without a lock file, as after a restore.
        \\rm -f $lck
        \\$z check || fail "check as root"
        \\$z backup root.db || fail "backup as root"
        \\$z reset-admin admin || fail "reset as root"
        \\rm root.db tracker-data/reset-admin.token
        \\
        \\$z backup "$PWD/root.db" || fail "backup to a whole path"
        \\grep -q '"level"' out && fail "log lines"
        \\rm root.db
        \\
        \\# A split site: the links beside every file count.
        \\cp -r tracker-data whole; $z database split || fail "split as root"
        \\$z check || fail "check of a split site"
        \\part=tracker-data/zopentracker.db.p07
        \\rm -f $part-lck; ln -s ../victim $part-lck; refused "zopentracker.db.p07-lck is a link"
        \\[ "$(cat victim)" = 0123456789 ] || fail "the target of a link was changed"
        \\timeout 10 $z > out 2>&1; [ $? = 1 ] || fail "the tracker followed a link: $(cat out)"
        \\grep -q "p07-lck is a link" out || fail "the tracker: $(cat out)"
        \\rm $part-lck; chown 12345 $part; refused "zopentracker.db.p07 belongs to the user"
        \\rm -r tracker-data; mv whole tracker-data
        \\
        \\# Links in root's own folder, also those that a chown made root's.
        \\for owner in 12345 0; do
        \\  rm $lck; ln -s ../victim $lck; chown -h $owner $lck; refused "zopentracker.db-lck is a link"
        \\  ln -sfn ../created $lck; chown -h $owner $lck; refused "zopentracker.db-lck is a link"
        \\done
        \\rm $lck; ln victim $lck; refused "zopentracker.db-lck is a link"
        \\[ "$(cat victim)" = 0123456789 ] || fail "the target of a link was changed"
        \\[ -e created ] && fail "the target of a link was created"
        \\rm $lck; mv tracker-data/zopentracker.db real.db
        \\ln -s ../real.db tracker-data/zopentracker.db; chown -h 12345 tracker-data/zopentracker.db
        \\refused "zopentracker.db is a link"
        \\chown -h 0 tracker-data/zopentracker.db; refused "zopentracker.db is a link"
        \\rm tracker-data/zopentracker.db; mv real.db tracker-data/zopentracker.db
        \\mv tracker-data real; ln -s real tracker-data; refused "tracker-data is a link"
        \\rm tracker-data; mv real tracker-data
        \\# The group of root counts too: it can be an access control list.
        \\for mode in 777 770; do chmod $mode tracker-data; refused "chmod go-w tracker-data"; done
        \\chmod 700 tracker-data
        \\if setfacl -m u:12345:rwx tracker-data 2>/dev/null; then
        \\  refused "chmod go-w tracker-data"; setfacl -b tracker-data; chmod 700 tracker-data
        \\fi
        \\
        \\# Somebody puts another folder in the place of the one that was checked.
        \\if strace -f -o /dev/null -e trace=fchdir -e inject=fchdir:delay_exit=1:when=1 true; then
        \\  cp -r tracker-data evil; ln -s ../victim evil/zopentracker.db-lck; chown -R -h 12345 evil
        \\  for c in "check" "backup new.db" "reset-admin admin"; do
        \\    strace -f -o trace -e trace=fchdir -e inject=fchdir:delay_exit=1500000:when=1 $z $c > out 2>&1 & pid=$!
        \\    n=0; until grep -q fchdir trace 2>/dev/null; do n=$((n+1)); [ $n -lt 200 ] || fail "no fchdir"; sleep 0.05; done
        \\    mv tracker-data good; mv evil tracker-data
        \\    wait $pid || fail "$c after a swap: $(cat out)"
        \\    mv tracker-data evil; mv good tracker-data; rm trace
        \\    [ "$(cat victim)" = 0123456789 ] || fail "$c followed a link in a swapped folder"
        \\  done
        \\  [ -e evil/reset-admin.token ] && fail "the token went to the swapped folder"
        \\  rm -r evil new.db tracker-data/reset-admin.token
        \\fi
        \\
        \\# The tracker itself.
        \\rm -f $lck; timeout 3 $z > out 2>&1; [ $? = 124 ] || fail "root's tracker: $(cat out)"
        \\chown -R 12345 tracker-data; rm -f $lck; ln -s ../victim $lck; chown -h 12345 $lck
        \\timeout 10 $z > out 2>&1; [ $? = 1 ] || fail "the tracker followed a link: $(cat out)"
        \\grep -q "lock file.* is a link" out || fail "the tracker: $(cat out)"
        \\[ "$(cat victim)" = 0123456789 ] || fail "the tracker emptied the target of a link"
        \\rm $lck; chown -R 0:0 tracker-data
        \\
        \\# Where root puts a backup.
        \\mkdir -m 755 theirs; chown 12345 theirs; mkdir -m 1777 shared
        \\for d in theirs shared; do
        \\  $z backup $d/new.db > out 2>&1 && fail "backup to $d"
        \\  grep -q "Choose a folder" out || fail "backup to $d: $(cat out)"
        \\  [ -z "$(ls -A $d)" ] || fail "backup left files in $d"
        \\done
        \\
        \\# The data of a user with a name, with the lock file missing.
        \\name=$(id -un 1); chown -R 1:1 tracker-data; rm -f $lck
        \\refused "runuser -u $name -- ./zopentracker"
        \\[ -e $lck ] && fail "root created the lock file"
        \\# Links that this user could make.
        \\ln -s ../victim $lck; chown -h 1:1 $lck; refused "runuser -u $name"
        \\[ "$(cat victim)" = 0123456789 ] || fail "the target of a link was changed"
        \\ln -sfn ../created $lck; chown -h 1:1 $lck; refused "runuser -u $name"
        \\[ -e created ] && fail "the target of a link was created"
        \\rm $lck
        \\# The settings name a database in another user's folder.
        \\chown 0:0 tracker-data tracker-data/*
        \\mkdir moved; mv tracker-data/zopentracker.db moved/; chown -R 1:1 moved
        \\cp tracker-data/zopentracker.json keep.json
        \\sed -i 's#"zopentracker.db"#"../moved/zopentracker.db"#' tracker-data/zopentracker.json
        \\refused "moved belongs to the user $name"
        \\mv keep.json tracker-data/zopentracker.json; mv moved/zopentracker.db tracker-data/
        \\
        \\# The printed commands work, by name and by number.
        \\for id in 1 12345; do
        \\  chown -R $id:$id tracker-data; rm -f $lck; mkdir -m 700 "for $id"; chown $id:$id "for $id"
        \\  $z backup "for $id/it's.db" > out 2>&1 && fail "root made a backup"
        \\  sh -c "$(tail -n 1 out)" || fail "the printed command: $(tail -n 1 out)"
        \\  [ "$(stat -c '%u %a' "for $id/it's.db" $lck)" = "$id 600
        \\$id 600" ] || fail "owners: $(ls -ln "for $id" tracker-data)"
        \\  $z reset-admin admin > out 2>&1 && fail "root reset"
        \\  sh -c "$(tail -n 1 out)" || fail "the printed command: $(tail -n 1 out)"
        \\  [ "$(stat -c '%u %a' tracker-data/reset-admin.token)" = "$id 600" ] || fail "token owner"
        \\  rm tracker-data/reset-admin.token
        \\done
        \\# In a container there is neither program.
        \\for file in $(readlink -f $(command -v runuser setpriv)); do mount --bind /dev/null "$file" || fail bind; done
        \\$z check > out 2>&1; grep -q "podman exec --user 12345:12345 CONTAINER ./zopentracker check" out || fail "container: $(cat out)"
        \\$z reset-admin admin > out 2>&1
        \\grep -q "podman run --rm --user 12345:12345 -v VOLUME:/data IMAGE reset-admin admin" out || fail "container: $(cat out)"
        \\echo "ALL GOOD"
    );
    const p = try h.spawn("root", &(isolated ++ [_][]const u8{ "sh", "root.sh", h.tracker }), .{ .cwd = h.root });
    const term = p.waitFor(120_000) orelse return t.fail("root.sh did not end", .{});
    try t.check(term.success(), "root.sh {f}: {s}", .{ term, p.log()[p.log().len -| 3000..] });
    try t.expectContains(p.log(), "ALL GOOD");
}

// libmdbx takes every FUSE file system for a network drive.
test "commands: a backup to a network drive" {
    if (comptime !t.is_linux) return error.SkipZigTest;
    const h = try Harness.create("network-drive");
    defer h.destroy();
    errdefer h.dumpLogs();
    _ = try h.requireTool("fuse-overlayfs");
    const isolated = [_][]const u8{ "unshare", "--user", "--map-root-user", "--mount", "sh" };
    const mount =
        \\mount -t tmpfs -o mode=755 tmpfs drive && mkdir drive/lower drive/upper drive/work drive/mount || exit 90
        \\fuse-overlayfs -o lowerdir=drive/lower,upperdir=drive/upper,workdir=drive/work drive/mount || exit 90
        \\
    ;
    try h.requireSystem("no FUSE mount in a user namespace", &(isolated ++ [_][]const u8{
        "-c", "cd \"$1\"\n" ++ mount ++ "touch drive/mount/file && umount drive/mount", "sh", std.fs.path.dirname(try h.mkdir("drive")).?,
    }));
    const site = try Site.init(h);
    try site.stop(try site.start());
    try h.writeFile(h.path("drive.sh"), mount ++
        \\"$1" backup drive/mount/new.db; result=$?
        \\echo "files: $(ls -A drive/mount)"
        \\cp -r tracker-data drive/mount/ && (cd drive/mount && "$1" check)
        \\"$1" database split && "$1" backup drive/mount/split.db || result=1
        \\umount drive/mount
        \\exit $result
    );
    const p = try h.spawn("drive", &(isolated ++ [_][]const u8{ "drive.sh", h.tracker }), .{ .cwd = h.root });
    const term = p.waitFor(60_000) orelse return t.fail("drive.sh did not end", .{});
    try expect(.{ .code = if (term.success()) 0 else 1, .output = p.log() }, 0, &.{ "complete and was checked", "files: new.db\n", "split.db.p00 to .p63", "cannot be used on a network drive" });
}

test "commands: a tracker in another PID namespace counts as running" {
    if (comptime !t.is_linux) return error.SkipZigTest;
    const h = try Harness.create("pid-namespace");
    defer h.destroy();
    errdefer h.dumpLogs();
    const isolated = [_][]const u8{ "unshare", "--user", "--map-root-user", "--pid", "--fork", "--kill-child" };
    try h.requireSystem("no PID namespace in a user namespace", &(isolated ++ [_][]const u8{"true"}));
    const site = try Site.init(h);
    const running = try h.spawn("tracker", &(isolated ++ [_][]const u8{h.tracker}), .{ .cwd = h.root });
    try h.waitHealthy(running, site.api);
    try expect(try command(h, &.{ "reset-admin", "admin" }), 1, &.{ "The tracker is running", "Nothing was changed" });
    // From a third namespace, where process numbers can be the same.
    const p = try h.spawn("elsewhere", &(isolated ++ [_][]const u8{ h.tracker, "reset-admin", "admin" }), .{ .cwd = h.root });
    const term = p.waitFor(60_000) orelse return t.fail("reset-admin did not end", .{});
    try expect(.{ .code = if (term.success()) 0 else 1, .output = p.log() }, 1, &.{ "The tracker is running", "Nothing was changed" });
    _ = try site.api.get("health");
    try refuseStart(h, h.root, &.{"A tracker is already running in the folder"});
    running.forceKill();
}

// Every step at which the lock file is opened fails once. Where processors have
// `open`, two fail together: strace counts it apart from `openat`. aarch64 has only
// `openat`, so there the check before libmdbx opens the file also fails alone. The
// tracker ignores that, and the reset succeeds.
test "commands: reset-admin never deletes a token that may be the only valid one" {
    if (comptime !t.is_linux) return error.SkipZigTest;
    const h = try Harness.create("uncertain");
    defer h.destroy();
    errdefer h.dumpLogs();
    try h.requireStrace();
    const site = try Site.init(h);
    try site.stop(try site.start());
    const token_path = h.path(Site.token_file);
    var uncertain: usize = 0;
    for (1..40) |step| {
        // Root opens the files by their bare names, from inside the folder, and
        // strace compares the names as they are.
        const p = try h.spawn("strace", &.{
            "strace",  "-f",
            "-o",      "trace",
            "-P",      Site.database ++ "-lck",
            "-P",      "zopentracker.db-lck",
            "-e",      "trace=?open,openat",
            "-e",      h.fmt("inject=?open,openat:error=EMFILE:when={d}", .{step}),
            h.tracker, "reset-admin",
            "admin",
        }, .{ .cwd = h.root });
        const term = p.waitFor(60_000) orelse return t.fail("reset-admin did not end", .{});
        const injected = t.contains(try h.readFile(h.path("trace")), "(INJECTED)");
        try t.check(injected or term.success(), "reset-admin failed by itself: {s}", .{p.log()});
        if (term.success() or t.contains(p.log(), "not certain")) {
            // The file has the token that works now.
            const changed = site.with(try h.readFile(token_path));
            try changed.stop(try changed.start());
            try h.deleteFile(token_path);
            if (!term.success()) uncertain += 1;
        } else {
            try t.expectContains(p.log(), "Cannot use the database");
            try t.check(!h.exists(token_path), "a failed reset left a token", .{});
        }
        if (injected) continue;
        try t.check(step > 1, "strace injected no error: is the lock file opened by another name?", .{});
        break;
    } else return t.fail("the lock file is opened too often", .{});
    try t.check(uncertain > 0, "no result was uncertain", .{});
}

// strace makes one write to the database file fail, each one in turn.
test "commands: a failed write while the database opens is an error, not a crash" {
    if (comptime !t.is_linux) return error.SkipZigTest;
    const h = try Harness.create("write-error");
    defer h.destroy();
    errdefer h.dumpLogs();
    try h.requireStrace();
    const site = try Site.init(h);
    try site.stop(try site.start());
    const original = try h.readFile(h.path(Site.database));
    const calls = "pwrite64,pwritev,fdatasync,fsync,ftruncate";
    var failures: usize = 0;
    for (1..40) |step| {
        try h.writeFile(h.path(Site.database), original);
        if (h.exists(h.path(Site.token_file))) try h.deleteFile(h.path(Site.token_file));
        const p = try h.spawn("strace", &.{
            "strace", "-f",                                                        "-o",      "/dev/null",   "-P",    Site.database, "-e", "trace=" ++ calls,
            "-e",     h.fmt("inject=" ++ calls ++ ":error=EIO:when={d}", .{step}), h.tracker, "reset-admin", "admin",
        }, .{ .cwd = h.root });
        const term = p.waitFor(60_000) orelse return t.fail("reset-admin did not end", .{});
        try t.check(term == .exited and term.exited <= 1, "write {d}: {f}", .{ step, term });
        if (term.success()) break;
        failures += 1;
    } else return t.fail("every reset failed", .{});
    try t.check(failures > 0, "no write failed", .{});
}

test "commands: a second tracker with the same database does not start" {
    const h = try Harness.create("second");
    defer h.destroy();
    errdefer h.dumpLogs();
    var site = try Site.init(h);
    const running = try site.start();
    // Everything but the database is its own.
    const ports = try h.freePorts(2);
    h.setJson(&site.config, "network.tracker_tcp_port", ports[0]);
    h.setJson(&site.config, "network.tracker_udp_port", ports[0]);
    h.setJson(&site.config, "admin.port", ports[1]);
    try h.writeJsonValue(h.path(Site.config_file), site.config);
    const refused = try h.spawn("refused", &.{h.tracker}, .{ .cwd = h.root });
    try t.check(refused.waitFor(20_000) != null, "a second tracker started", .{});
    try t.expectContains(refused.log(), "A tracker is already running in the folder");
    try t.expectContains(refused.log(), logged(h, h.root));
    try expect(try command(h, &.{"check"}), 0, &.{"The tracker can start"});
    try expect(try command(h, &.{ "backup", "b.db" }), 0, &.{});

    // A crash leaves nothing that is in the way.
    running.forceKill();
    site.api.port = ports[1];
    const after = try site.start();
    after.forceKill();

    // Of two at the same moment, one runs.
    const both = [_]*t.Process{
        try h.spawn("one", &.{h.tracker}, .{ .cwd = h.root }),
        try h.spawn("two", &.{h.tracker}, .{ .cwd = h.root }),
    };
    for (0..600) |_| {
        if (both[0].exited() or both[1].exited()) break;
        t.sleepMs(h.io, 50);
    }
    const winner = both[@intFromBool(both[0].exited())];
    try h.waitHealthy(winner, site.api);
    const loser = both[@intFromBool(!both[0].exited())];
    try t.check(!winner.exited() and loser.exited(), "both or none run", .{});
    try t.expectContains(loser.log(), "A tracker is already running");
    try site.stop(winner);
}

/// How the tracker's log, which is JSON, shows a path. On Windows a folder above
/// the test's own can have its short name (RUNNER~1) in one place and its long one
/// in another, so the path begins with the test's own folder there.
fn logged(h: *Harness, path: []const u8) []const u8 {
    const above = if (is_windows) std.fs.path.dirname(h.root).?.len else 0;
    const text = h.json(path[above..]);
    return text[1 .. text.len - 1];
}

/// Starts the tracker in `folder`, which it must refuse with these texts.
fn refuseStart(h: *Harness, folder: []const u8, texts: []const []const u8) !void {
    const p = try h.spawn("refused", &.{h.tracker}, .{ .cwd = folder });
    const term = p.waitFor(20_000) orelse return t.fail("the tracker started", .{});
    try t.check(!term.success(), "the tracker ended well", .{});
    for (texts) |text| try t.expectContains(p.log(), text);
}

test "commands: a start without its folder or settings names them" {
    const h = try Harness.create("no-folder");
    defer h.destroy();
    errdefer h.dumpLogs();
    const unfinished = try h.mkdir("unfinished");
    _ = try h.mkdir("unfinished/.tracker-data.initializing");
    try refuseStart(h, unfinished, &.{ logged(h, unfinished), ".tracker-data.initializing", "delete that folder" });
    const empty = try h.mkdir("empty");
    const data = try h.mkdir("empty/tracker-data");
    try refuseStart(h, empty, &.{"The folder tracker-data is empty"});
    try h.writeFile(h.fmt("{s}/zopentracker.db", .{data}), "");
    try refuseStart(h, empty, &.{"tracker-data/zopentracker.json does not exist"});
    // Permissions stop neither root nor, in this way, Windows.
    if (is_windows or (t.is_linux and std.os.linux.geteuid() == 0)) return;
    const locked = try h.mkdir("locked");
    try std.Io.Dir.cwd().setFilePermissions(h.io, locked, .fromMode(0o500), .{});
    defer std.Io.Dir.cwd().setFilePermissions(h.io, locked, .fromMode(0o700), .{}) catch {};
    try refuseStart(h, locked, &.{ "Cannot create the folder tracker-data in", logged(h, locked), "permission denied" });
}

test "commands: check finds files that the tracker cannot write to" {
    const h = try Harness.create("read-only");
    defer h.destroy();
    errdefer h.dumpLogs();
    if (is_windows or (t.is_linux and std.os.linux.geteuid() == 0)) return error.SkipZigTest;
    const site = try Site.init(h);
    try site.stop(try site.start());
    const cwd = std.Io.Dir.cwd();
    const database = h.path(Site.database);
    try cwd.setFilePermissions(h.io, database, .fromMode(0o400), .{});
    try expect(try command(h, &.{"check"}), 1, &.{ "must write to tracker-data/zopentracker.db, but cannot", "Problems were found" });
    try refuseStart(h, h.root, &.{"zopentracker.db: permission denied"});
    try cwd.setFilePermissions(h.io, database, .fromMode(0o600), .{});
    // The lock files are there, so the folder matters only without them.
    const folder = h.path("tracker-data");
    try h.deleteFile(h.fmt("{s}.running-lck", .{database}));
    try cwd.setFilePermissions(h.io, folder, .fromMode(0o500), .{});
    defer cwd.setFilePermissions(h.io, folder, .fromMode(0o700), .{}) catch {};
    try expect(try command(h, &.{"check"}), 1, &.{"must create files in the folder tracker-data"});
    try refuseStart(h, h.root, &.{"permission denied"});
}
