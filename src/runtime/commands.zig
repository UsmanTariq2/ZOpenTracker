//! The commands that work on the tracker's files without starting it. They
//! open no port. Messages go to standard error, and only `--help` and
//! `--version` write to standard output.
const std = @import("std");
const builtin = @import("builtin");
const zt = @import("../root.zig");
const log = zt.logging;
const Config = zt.config.Config;
const Store = zt.control_store.ControlStore;
const mdbx = zt.control_store.mdbx;
const partitions = zt.control_store.partitions;
const database_split = @import("database_split.zig");
const run_lock = @import("run_lock.zig");

pub const Command = union(enum) {
    serve,
    help,
    version,
    check,
    /// The new file.
    backup: []const u8,
    /// The administrator's name.
    reset_admin: []const u8,
    database_split,
};

pub const Parsed = union(enum) {
    command: Command,
    /// What is wrong with the command line.
    invalid: []const u8,
};

/// `args` without the program's own name. `buffer` holds the explanation.
pub fn parse(args: []const [:0]const u8, buffer: []u8) Parsed {
    if (args.len == 0) return .{ .command = .serve };
    const name = args[0];
    const known = for ([_][]const u8{ "check", "backup", "reset-admin", "database" }) |command| {
        if (is(name, command)) break true;
    } else false;
    // Also behind other words, as in `database split --help`.
    if (known) for (args[1..]) |arg| if (is(arg, "--help") or is(arg, "-h")) return .{ .command = .help };
    const operand: ?[]const u8 = if (args.len == 2 and args[1].len != 0 and args[1][0] != '-') args[1] else null;
    if (is(name, "backup")) return if (operand) |path|
        .{ .command = .{ .backup = path } }
    else
        .{ .invalid = "The command backup needs the name of one new file, for example: zopentracker backup /mnt/backup/tracker.db" };
    if (is(name, "reset-admin")) return if (operand) |admin|
        .{ .command = .{ .reset_admin = admin } }
    else
        .{ .invalid = "The command reset-admin needs the name of one administrator, for example: zopentracker reset-admin admin" };
    if (is(name, "database")) return if (operand != null and is(operand.?, "split"))
        .{ .command = .database_split }
    else
        .{ .invalid = "The command database needs the word split: zopentracker database split" };
    const command: Command = if (is(name, "check"))
        .check
    else if (is(name, "--help") or is(name, "-h") or is(name, "help"))
        .help
    else if (is(name, "--version"))
        .version
    else
        return .{ .invalid = std.fmt.bufPrint(buffer, "There is no command {s}. zopentracker --help lists them.", .{name}) catch
            "There is no such command. zopentracker --help lists them." };
    if (args.len != 1)
        return .{ .invalid = std.fmt.bufPrint(buffer, "Nothing can follow {s}. zopentracker --help shows how to use it.", .{name}) catch unreachable };
    return .{ .command = command };
}

fn is(text: []const u8, name: []const u8) bool {
    return std.mem.eql(u8, text, name);
}

pub const help =
    \\ZOpenTracker, a BitTorrent tracker
    \\
    \\  zopentracker                   Run the tracker. The first start creates the
    \\                                 folder tracker-data with the settings and an
    \\                                 administrator token.
    \\  zopentracker check             Check the settings, certificates and database.
    \\  zopentracker backup FILE       Copy the database to a new file and check it.
    \\  zopentracker reset-admin NAME  Give an administrator a new token, in a file.
    \\                                 Stop the tracker first.
    \\  zopentracker database split    Divide the database of a very large site into 65
    \\                                 files. The only way back is the old file, which
    \\                                 is kept, without anything that happened since.
    \\                                 Stop the tracker first.
    \\  zopentracker --version         Show the version.
    \\  zopentracker --help            Show this text.
    \\
    \\Every command uses the folder tracker-data in the current folder. Run it as the
    \\user that runs the tracker. check and backup also work while the tracker runs.
    \\
    \\Exit status: 0 for success, 1 for a failure or a problem found, 2 for a wrong
    \\command line.
    \\
    \\For a tracker on a local network, set ZOPENTRACKER_SETUP=lan for the first start.
    \\
    \\
;

/// Checks what the tracker needs to start. True if it could. `argv` is the whole
/// command line, here and below.
pub fn check(io: std.Io, arena: std.mem.Allocator, path: []const u8, argv: []const [:0]const u8) bool {
    mdbx.silence();
    const site = Site.open(io, arena, path, argv) orelse return false;
    const config = site.config;
    log.title("Checked with the settings in {s}", .{path});
    log.field("Settings", "good", .{});
    const now = zt.server.realNowSeconds(io);
    var good = checkDatabase(io, arena, site, now);
    site.enterSettings();
    if (config.tcpTransport() == .tls)
        good = checkCertificate(io, arena, site, "Certificate", config.tracker_tcp.tls.?, now) and good;
    if (config.management.remote_enabled)
        good = checkCertificate(io, arena, site, "Remote admin", config.management.tls.?, now) and good;
    good = checkSecrets(io, arena, site) and good;
    log.gap();
    if (good)
        log.info("The tracker can start with this. Only its ports were not tried.", .{})
    else
        log.err("Problems were found. Correct them before the next start.", .{});
    return good;
}

fn checkDatabase(io: std.Io, arena: std.mem.Allocator, site: Site, now: i64) bool {
    const count = openAndCheck(io, arena, site, now) catch |err| {
        const path = site.shown(site.config.data.database_file);
        if (err == error.SchemaUpgradeRequired) return checkUpgrade(io, site.database, path) and canRename(io, site);
        if (err == error.DatabaseNotFound and zt.control_store.split.isWaiting(io, std.heap.smp_allocator, site.database)) {
            log.warn("A split of the database {s} was interrupted. The next start completes it.", .{path});
            return canRename(io, site);
        }
        if (err != error.Explained) site.explain(io, err);
        return false;
    };
    return canWrite(io, arena, site, count) catch outOfMemory();
}

/// Whether the next start can convert the database of an older version.
fn checkUpgrade(io: std.Io, database: []const u8, path: []const u8) bool {
    const space = zt.control_store.upgrade.requirement(io, std.heap.smp_allocator, database) catch |err| {
        switch (err) {
            error.UpgradeKeptFileExists, error.UpgradeFileInTheWay => @import("database_upgrade.zig").explain(path, err),
            else => explainDatabase(path, err),
        }
        return false;
    } orelse return true;
    log.warn("The database {s} is from an older version. The next start converts it and keeps the old file.", .{path});
    const free = space.free orelse return true;
    log.field("Space", "The new file needs up to {Bi:.1}, and {Bi:.1} are free.", .{ space.needed, free });
    if (free >= space.needed) return true;
    log.err("There is not enough space to convert the database. Free another {Bi:.1}.", .{space.needed - free});
    return false;
}

/// The tracker writes to all files of the database, and to a lock file for each.
/// Opening a file for writing changes nothing. False if it reported a problem.
fn canWrite(io: std.Io, arena: std.mem.Allocator, site: Site, count: usize) !bool {
    const names = try zt.control_store.upgrade.Names.with(io, arena, site.database, "", "") orelse return true;
    const shown = site.shown(site.config.data.database_file);
    for (0..count + 1) |index| {
        const part = if (index == 0) "" else try arena.dupe(u8, &partitions.suffix(@intCast(index - 1)));
        for ([_][]const u8{ "", "-lck", run_lock.suffix }) |end| {
            if (index != 0 and is(end, run_lock.suffix)) continue;
            const path = try std.mem.concat(arena, u8, &.{ names.database, part, end });
            if (std.Io.Dir.cwd().openFile(io, path, .{ .mode = .read_write, .follow_symlinks = end.len == 0 })) |file| {
                file.close(io);
            } else |err| if (err == error.FileNotFound) {
                if (!canRename(io, site)) return false;
            } else {
                log.err("The tracker must write to {s}{s}{s}, but cannot: {s}.", .{ shown, part, end, switch (err) {
                    error.AccessDenied, error.PermissionDenied => "permission denied. Give the file to the user that runs the tracker, with the right to write",
                    error.SymLinkLoop => "it is a link, which the tracker does not follow. Find out who made it, then delete the link",
                    else => reasonFor(err),
                } });
                return false;
            }
        }
    }
    return true;
}

/// Whether files can be created and renamed in the folder of the database.
fn canRename(io: std.Io, site: Site) bool {
    // Windows does not say so without a try.
    if (builtin.os.tag == .windows) return true;
    const folder = std.fs.path.dirname(site.database) orelse ".";
    std.Io.Dir.cwd().access(io, folder, .{ .write = true, .execute = true }) catch |err| {
        log.err("The tracker must create files in the folder {s}, but cannot: {s}.", .{ std.fs.path.dirname(site.shown(site.config.data.database_file)) orelse ".", reasonFor(err) });
        return false;
    };
    return true;
}

/// The number of files beside the main one.
fn openAndCheck(io: std.Io, arena: std.mem.Allocator, site: Site, now: i64) !usize {
    var store = try Store.open(std.heap.smp_allocator, site.database, true);
    defer store.close();
    try store.integrityCheck(arena);
    const shown = site.shown(site.config.data.database_file);
    var set = database_split.open(io, std.heap.smp_allocator, &store, site.database, shown, .{ .read_only = true }) catch return error.Explained;
    defer set.close();
    set.check(&store) catch |err| {
        database_split.explainFiles(shown, err);
        return error.Explained;
    };
    database_split.warnOfExtra(io, arena, site.database, shown, set.files.len);
    // The rows that every start loads.
    var snapshot = try zt.control_cache.Snapshot.build(std.heap.smp_allocator, &store, now);
    snapshot.deinit();
    const size = (try store.info()).file_size;
    if (set.files.len == 0)
        log.field("Database", "good, {Bi:.1}", .{size})
    else
        log.field("Database", "good, {Bi:.1} in {d} files", .{ size + try set.size(), set.files.len + 1 });
    var service: zt.management_service.Service = .{ .io = io, .allocator = arena, .store = &store, .partitions = &set };
    if (try service.adminAccessEnds(now)) |end| if (end == 0)
        log.warn("No administrator has a valid token, so nobody can manage this tracker. Stop it and run: zopentracker reset-admin NAME", .{});
    return set.files.len;
}

fn checkCertificate(io: std.Io, arena: std.mem.Allocator, site: Site, label: []const u8, tls: zt.config.Tls, now: i64) bool {
    const chain = site.shown(tls.certificate_chain_file);
    var reason: [zt.tls.error_buffer_length]u8 = @splat(0);
    const pair = zt.runtime_certificates.open(io, arena, tls, &reason) catch |err| {
        const text = std.mem.sliceTo(&reason, 0);
        log.err("The certificate {s} with the key {s} cannot be used: {s}.", .{
            chain,
            site.shown(tls.private_key_file),
            if (text.len != 0) text else @errorName(err),
        });
        return false;
    };
    defer pair.server.release();
    const life = pair.lifetime orelse {
        log.field(label, "good", .{});
        return true;
    };
    var buffer: [10]u8 = undefined;
    const end = date(&buffer, life.ends);
    if (life.ends <= now) {
        log.err("The certificate {s} expired on {s}, so clients refuse to connect. Renew it.", .{ chain, end });
        return false;
    }
    log.field(label, "good until {s}", .{end});
    if (now >= life.warnFrom())
        log.warn("The certificate {s} expires on {s}. Renew it before then.", .{ chain, end });
    return true;
}

fn checkSecrets(io: std.Io, arena: std.mem.Allocator, site: Site) bool {
    const config = site.config;
    var good = true;
    if (config.accounting.enabled) {
        const path = site.shown(config.accounting.history_key_file);
        if (zt.accounting_history_key.load(io, arena, config.accounting.history_key_file)) |_| {
            log.field("Accounting key", "good", .{});
        } else |err| switch (err) {
            error.FileNotFound => {
                log.warn("The accounting key {s} is missing. Put it back from your backup if there is one; otherwise the next start creates a new key.", .{path});
                const folder = std.fs.path.dirname(config.accounting.history_key_file) orelse ".";
                if (builtin.os.tag != .windows) std.Io.Dir.cwd().access(io, folder, .{ .write = true, .execute = true }) catch |failure| if (failure != error.FileNotFound) {
                    log.err("The tracker cannot create {s}: {s}.", .{ path, reasonFor(failure) });
                    good = false;
                };
            },
            error.InvalidHistoryKey, error.StreamTooLong => {
                log.err("The accounting key {s} is damaged: it must have exactly 16 bytes. Put it back from your backup.", .{path});
                good = false;
            },
            else => {
                log.err("Cannot read the accounting key {s}: {s}.", .{ path, reasonFor(err) });
                good = false;
            },
        }
    }
    // Reports a problem itself.
    var tokens = @import("serve.zig").loadConnectionTokens(io, arena, config) catch return false;
    tokens.deinit();
    return good;
}

/// Copies the database to `output`, also while the tracker runs.
pub fn backup(io: std.Io, arena: std.mem.Allocator, path: []const u8, output: []const u8, argv: []const [:0]const u8) bool {
    mdbx.silence();
    const site = Site.open(io, arena, path, argv) orelse return false;
    const config = site.config;
    const database = site.shown(config.data.database_file);
    // Verifying the copy creates a lock file beside it, too.
    const target = site.outputFolder(arena, output) orelse return false;
    log.info("Copying the database {s}. This can take a while if it is large.", .{database});
    var count: usize = 0;
    {
        var store = Store.open(std.heap.smp_allocator, site.database, true) catch |err| {
            site.explain(io, err);
            return false;
        };
        defer store.close();
        var set = database_split.open(io, std.heap.smp_allocator, &store, site.database, database, .{ .read_only = true }) catch return false;
        defer set.close();
        count = set.files.len;
        target.enter();
        zt.bootstrap.backupStore(io, std.heap.smp_allocator, &store, &set, target.name) catch |err| {
            switch (err) {
                error.BackupAlreadyExists => log.err("{s} already exists, and a backup never replaces a file. Choose another name.", .{output}),
                error.BackupIncomplete => if (count != 0)
                    log.err("Files whose names begin with {s}{s} or {s}.p already exist. If no other backup is running, an interrupted one left them: delete them and try again.", .{ output, zt.bootstrap.partial_suffix, output })
                else
                    log.err("{s}{s} or its lock file, with -lck at the end, already exists. If no other backup is running, an interrupted one left it: delete it and try again.", .{ output, zt.bootstrap.partial_suffix }),
                error.BackupDamaged => log.err("The copy was damaged, so it was deleted. Run zopentracker check to find out whether the database itself is good.", .{}),
                error.Corrupted => explainDatabase(database, err),
                error.Busy => log.err("The database changes too fast for a backup at the moment. Try again. Nothing was left behind.", .{}),
                else => log.err("Cannot write the backup {s}: {s}. Nothing was left behind.", .{ output, if (err == error.FileNotFound) "the folder does not exist" else reasonFor(err) }),
            }
            return false;
        };
    }
    var size = if (std.Io.Dir.cwd().statFile(io, target.name, .{})) |stat| stat.size else |_| 0;
    for (0..count) |number| {
        const name = std.mem.concat(arena, u8, &.{ target.name, &partitions.suffix(@intCast(number)) }) catch return outOfMemory();
        size += if (std.Io.Dir.cwd().statFile(io, name, .{})) |stat| stat.size else |_| 0;
    }
    site.enterSettings();
    log.title("The backup is complete and was checked.", .{});
    if (count == 0)
        log.field("Backup", "{s}, {Bi:.1}", .{ output, size })
    else
        log.field("Backup", "{s} and {s}.p00 to .p{d}, {Bi:.1} together", .{ output, output, count - 1, size });
    log.field("Copy these too", "{s}", .{path});
    if (config.accounting.enabled) also(io, site, config.accounting.history_key_file);
    for ([_]?zt.config.Tls{ config.tracker_tcp.tls, config.management.tls }) |entry| if (entry) |tls| {
        also(io, site, tls.certificate_chain_file);
        also(io, site, tls.private_key_file);
    };
    if (config.udp.connection_secret_file) |secret| also(io, site, secret);
    log.field("", "They hold secret keys: keep them where only you can read them.", .{});
    if (count == 0)
        log.field("To restore", "Stop the tracker and put the backup in the place of {s}.", .{database})
    else
        log.field("To restore", "Stop the tracker and put all {d} files in the place of {s} and {s}.p00 to .p{d}. Never replace only some of them.", .{ count + 1, database, database, count - 1 });
    log.gap();
    return true;
}

fn also(io: std.Io, site: Site, path: []const u8) void {
    std.Io.Dir.cwd().access(io, path, .{}) catch return;
    log.field("", "{s}", .{site.shown(path)});
}

/// Gives an administrator a new token while the tracker is stopped.
pub fn resetAdmin(io: std.Io, arena: std.mem.Allocator, path: []const u8, name: []const u8, argv: []const [:0]const u8) bool {
    mdbx.silence();
    const site = Site.open(io, arena, path, argv) orelse return false;
    const database = site.shown(site.config.data.database_file);
    const token_name = "reset-admin.token";
    const token_path = std.fs.path.join(arena, &.{ std.fs.path.dirname(site.database) orelse ".", token_name }) catch return outOfMemory();
    const token_file = std.fs.path.join(arena, &.{ std.fs.path.dirname(database) orelse ".", token_name }) catch return outOfMemory();
    var store = Store.openExclusive(std.heap.smp_allocator, site.database) catch |err| {
        if (err == error.Busy)
            log.err("The tracker is running, or another command uses the database. Stop it first. Nothing was changed.", .{})
        else
            site.explain(io, err);
        return false;
    };
    var open = true;
    defer if (open) store.close();

    var service: zt.management_service.Service = .{ .io = io, .allocator = std.heap.smp_allocator, .store = &store };
    const now = zt.server.realNowSeconds(io);

    // The token goes to the file first: a token that nobody can read must
    // never replace the ones that work.
    var generated = zt.policy.generatePasskey(io) catch |err| {
        log.err("Cannot create a token: {s}. Nothing was changed.", .{@errorName(err)});
        return false;
    };
    defer std.crypto.secureZero(u8, &generated.token);
    writeToken(io, token_path, &generated.token) catch |err| {
        if (err != error.PathAlreadyExists)
            log.err("Cannot write {s}: {s}. Nothing was changed.", .{ token_file, reasonFor(err) })
        else if (service.tokenFileWorks(token_path, now))
            log.err("{s} already exists, and the token in it works. Save it if you still need it, delete the file and try again. Nothing was changed.", .{token_file})
        else
            log.err("{s} already exists, but the token in it does not work. An interrupted reset can leave such a file. Delete it and try again. Nothing was changed.", .{token_file});
        return false;
    };
    const digest = zt.policy.decodeHex(32, &generated.digest) catch unreachable;
    var problem: ?[]const u8 = null;
    const result: zt.management_service.Service.AdminReset = service.resetAdmin(name, digest, now) catch |err| failed: {
        // Nothing was written yet with these two.
        if (err == error.NamedObjectNotFound) {
            std.Io.Dir.cwd().deleteFile(io, token_path) catch {};
            log.err("There is no administrator {s}. Nothing was changed. These exist:", .{name});
            listAdmins(&store) catch {};
            return false;
        } else if (err == error.InvalidDisplayName) {
            std.Io.Dir.cwd().deleteFile(io, token_path) catch {};
            log.err("This cannot be an administrator's name. Nothing was changed.", .{});
            return false;
        }
        problem = arena.dupe(u8, reasonFor(err)) catch "unknown";
        break :failed undefined;
    };
    // Whether the token is in the file decides, not what libmdbx says: 0.14.4
    // can miss a failed write, as on a full disk, and a failed sync leaves the
    // question open. The only valid token must never be deleted.
    store.close();
    open = false;
    const saved = hasToken(site.database, digest) catch |err| {
        log.err("Cannot read the database {s} again: {s}. So it is not certain that the new token works. It stays in {s}.", .{ database, reasonFor(err), token_file });
        log.info("Start the tracker and try the token. If it does not work, use the old one, or delete the file and run this command again.", .{});
        return false;
    };
    if (!saved) {
        std.Io.Dir.cwd().deleteFile(io, token_path) catch {};
        if (problem) |reason|
            log.err("Cannot save the change in {s}: {s}. Nothing was changed.", .{ database, reason })
        else
            log.err("The change did not reach the database {s}. Check the free space and the drive, then run zopentracker check.", .{database});
        return false;
    }
    if (problem) |reason| {
        log.err("The new token is in the database {s}, but saving it reported a problem: {s}. The token is in {s}. Run zopentracker check before you start the tracker.", .{ database, reason, token_file });
        return false;
    }

    log.title("{s} {s} has a new token.", .{ if (result.created) "The new administrator" else "The administrator", name });
    log.field("Token", "in the file {s}", .{token_file});
    log.field("", "Save it in a password manager, then delete the file.", .{});
    if (result.was_disabled) log.field("Account", "was disabled and is enabled again", .{});
    if (result.revoked != 0)
        log.field("Older tokens", "no longer work ({d} revoked). Give programs that used one a new token.", .{result.revoked})
    else
        log.field("Older tokens", "none was valid", .{});
    log.field("Other people", "Other administrators keep their tokens.", .{});
    log.field("Next", "Start the tracker again.", .{});
    log.gap();
    return true;
}

/// Divides the database into many files while the tracker is stopped.
pub fn splitDatabase(io: std.Io, arena: std.mem.Allocator, path: []const u8, argv: []const [:0]const u8) bool {
    mdbx.silence();
    const site = Site.open(io, arena, path, argv) orelse return false;
    return database_split.run(io, std.heap.smp_allocator, site.database, site.shown(site.config.data.database_file));
}

fn hasToken(database: []const u8, digest: [32]u8) !bool {
    var store = try Store.open(std.heap.smp_allocator, database, true);
    defer store.close();
    var tx = try store.read();
    defer tx.deinit();
    return try zt.control_store.model.AdminTokens.getUnique(&tx, 0, .{digest}) != null;
}

fn listAdmins(store: *Store) !void {
    var tx = try store.read();
    defer tx.deinit();
    var admins = try zt.control_store.model.Admins.scan(&tx, .{}, .{});
    defer admins.deinit();
    while (try admins.next()) |admin|
        log.field("", "{s}{s}", .{ admin.name, if (admin.enabled) "" else " (disabled)" });
}

fn writeToken(io: std.Io, path: []const u8, token: []const u8) !void {
    const cwd = std.Io.Dir.cwd();
    const file = try cwd.createFile(io, path, .{ .exclusive = true, .permissions = zt.bootstrap.privateKeyPermissions() });
    errdefer cwd.deleteFile(io, path) catch {};
    defer file.close(io);
    try file.writeStreamingAll(io, token);
    try file.sync(io);
    zt.bootstrap.syncDirectory(io, path);
}

fn outOfMemory() bool {
    log.err("There is not enough memory.", .{});
    return false;
}

fn explainDatabase(path: []const u8, err: anyerror) void {
    log.err("Cannot use the database {s}: {s}.", .{ path, switch (err) {
        error.DatabaseNotFound => "it does not exist. Put it back from your backup",
        error.LegacySqliteDatabase => "it is from a version before 0.3, whose databases cannot be used any more",
        error.SchemaTooNew => "it is from a newer version of ZOpenTracker. Use that version",
        error.SchemaUpgradeRequired => "it is from an older version. Use that version for this, or start this one once to convert it",
        error.SchemaNotInitialized, error.Corrupted, error.IntegrityCheckFailed => "it is damaged. Put it back from your backup",
        error.Busy => "another program has it open. If that is a tracker in a container, run this command in the same container",
        error.LockFileIsLink => "its lock file, with -lck at the end, is a link, which root does not follow. Delete the link while the tracker is stopped",
        error.Incompatible => "another program has it open in a way that does not fit, or it is no ZOpenTracker database",
        else => reasonFor(err),
    } });
}

/// The first start could not create `tracker-data`.
pub fn explainFirstStart(io: std.Io, arena: std.mem.Allocator, err: anyerror) void {
    const folder = run_lock.folderOf(io, arena, "tracker-data");
    switch (err) {
        error.InvalidDataDirectory => log.err("tracker-data must be a directory, but something else has that name in {s}. Rename or move it.", .{folder}),
        error.FirstStartUnfinished => log.err("{s} already has a folder {s}. Either another first start is at work, or one was interrupted. If no tracker is starting, delete that folder and start again.", .{ folder, zt.bootstrap.staging }),
        else => log.err("Cannot create the folder tracker-data in {s}: {s}.", .{ folder, reasonFor(err) }),
    }
}

pub fn reasonFor(err: anyerror) []const u8 {
    return switch (err) {
        error.FileNotFound => "it does not exist",
        error.AccessDenied, error.PermissionDenied, error.ReadOnly => "permission denied. Run this as the user that runs the tracker, and use a folder where that user may write",
        error.ReadOnlyFileSystem => "this file system is read-only",
        error.NoSpaceLeft, error.DiskQuota, error.MapFull => "there is no space left. Free some space or use another drive",
        error.StorageFailure => switch (mdbx.last_code) {
            no_space => reasonFor(error.NoSpaceLeft),
            read_only => reasonFor(error.ReadOnlyFileSystem),
            mdbx.c.MDBX_EREMOTE => "a database cannot be used on a network drive. Keep it on a local one",
            else => mdbx.lastErrorText(),
        },
        else => @errorName(err),
    };
}

const no_space = if (builtin.os.tag == .windows) 112 else @backingInt(std.posix.E.NOSPC);
const read_only = if (builtin.os.tag == .windows) 19 else @backingInt(std.posix.E.ROFS);

const linux = std.os.linux;
const is_linux = builtin.os.tag == .linux;

/// The settings, and where their files are.
///
/// Opening a database creates or empties its lock file. In a folder of another
/// user, root would leave a file that this user cannot open, or follow a link
/// that this user made to any file of the system. So root (on Linux) only works
/// in folders where nobody else can write. It opens each folder once, checks
/// what it opened, and works in there with bare names, so that nobody can put
/// another folder in its place meanwhile. Every other user is stopped by the
/// file permissions, and works with the paths as they are.
const Site = struct {
    arena: std.mem.Allocator,
    argv: []const [:0]const u8,
    /// The settings file, as messages name it.
    path: []const u8,
    config: Config = undefined,
    /// What opens the database after `open`.
    database: []const u8 = "",
    root: ?struct { start: linux.fd_t, settings: linux.fd_t, database: linux.fd_t = -1 } = null,

    fn open(io: std.Io, arena: std.mem.Allocator, path: []const u8, argv: []const [:0]const u8) ?Site {
        var site: Site = .{ .arena = arena, .argv = argv, .path = path };
        var name = path;
        if (is_linux and linux.geteuid() == 0) {
            const start = linux.open(".", .{ .DIRECTORY = true, .CLOEXEC = true }, 0);
            if (linux.errno(start) != .SUCCESS) {
                log.err("Cannot open the current folder.", .{});
                return null;
            }
            const directory = std.fs.path.dirname(path) orelse ".";
            const folder = switch (openFolder(arena, directory, directory)) {
                .folder => |fd| fd,
                .missing => {
                    explainMissing(path);
                    return null;
                },
                .distrust => |reason| {
                    site.refuse(reason);
                    return null;
                },
            };
            site.root = .{ .start = @intCast(start), .settings = folder };
            site.enterSettings();
            name = std.fs.path.basename(path);
        }
        std.Io.Dir.cwd().access(io, name, .{}) catch |err| {
            if (err == error.FileNotFound)
                explainMissing(path)
            else
                log.err("Cannot read {s}: {s}.", .{ path, reasonFor(err) });
            return null;
        };
        // Reports a problem itself.
        site.config = zt.config.load(io, arena, name) catch return null;
        site.database = site.config.data.database_file;
        if (is_linux and site.root != null) {
            site.config.udp.connection_secret_file = site.secretFile(io);
            if (!site.enterDatabase()) return null;
        }
        return site;
    }

    fn explainMissing(path: []const u8) void {
        log.err("There is no {s} here. Run this in the folder where the tracker runs, the one with tracker-data in it.", .{path});
    }

    /// A path from the settings as seen from where the command was started.
    fn shown(self: Site, path: []const u8) []const u8 {
        if (self.root == null or std.fs.path.isAbsolute(path)) return path;
        const directory = std.fs.path.dirname(self.path) orelse return path;
        return std.fs.path.join(self.arena, &.{ directory, path }) catch path;
    }

    fn explain(self: Site, io: std.Io, err: anyerror) void {
        const path = self.shown(self.config.data.database_file);
        // The advice for a missing database would undo the split.
        if (err == error.DatabaseNotFound and zt.control_store.split.isWaiting(io, std.heap.smp_allocator, self.database))
            log.err("A split of the database {s} was interrupted. Start the tracker once to complete it, or run: zopentracker database split", .{path})
        else
            explainDatabase(path, err);
    }

    fn enterSettings(self: Site) void {
        if (is_linux) if (self.root) |root| enterFolder(root.settings);
    }

    /// Like the tracker (config.zig), also finds the file where versions
    /// until 0.3.1 looked for it.
    fn secretFile(self: Site, io: std.Io) ?[]const u8 {
        const path = self.config.udp.connection_secret_file orelse return null;
        const cwd = std.Io.Dir.cwd();
        if (std.fs.path.isAbsolute(path)) return path;
        if (cwd.access(io, path, .{})) |_| return path else |_| {}
        const older = std.fs.path.join(self.arena, &.{ "..", path }) catch return path;
        return if (cwd.access(io, older, .{})) |_| older else |_| path;
    }

    fn enterDatabase(self: *Site) bool {
        const path = self.config.data.database_file;
        const directory = std.fs.path.dirname(path) orelse ".";
        const shown_path = self.shown(path);
        switch (openFolder(self.arena, directory, std.fs.path.dirname(shown_path) orelse ".")) {
            .folder => |fd| {
                self.root.?.database = fd;
                enterFolder(fd);
            },
            .missing => {
                explainDatabase(shown_path, error.DatabaseNotFound);
                return false;
            },
            .distrust => |reason| {
                self.refuse(reason);
                return false;
            },
        }
        self.database = std.fs.path.basename(path);
        var suffixes: [2 * (partitions.count + 1)][]const u8 = undefined;
        for (0..partitions.count + 1) |number| {
            const file = if (number == 0) "" else self.arena.dupe(u8, &partitions.suffix(@intCast(number - 1))) catch return outOfMemory();
            suffixes[2 * number] = file;
            suffixes[2 * number + 1] = std.mem.concat(self.arena, u8, &.{ file, "-lck" }) catch return outOfMemory();
        }
        for (suffixes) |suffix| {
            const name = std.fmt.allocPrintSentinel(self.arena, "{s}{s}", .{ self.database, suffix }, 0) catch return outOfMemory();
            const shown_name = std.mem.concat(self.arena, u8, &.{ shown_path, suffix }) catch return outOfMemory();
            var stat: linux.Statx = undefined;
            if (linux.errno(linux.statx(linux.AT.FDCWD, name, linux.AT.SYMLINK_NOFOLLOW, .{ .TYPE = true, .UID = true, .GID = true, .NLINK = true }, &stat)) != .SUCCESS) continue;
            const lock_file = std.mem.endsWith(u8, suffix, "-lck");
            // Hard links count for the lock file: it has another name somewhere.
            const reason: Distrust = if (linux.S.ISLNK(stat.mode) or (lock_file and stat.nlink > 1))
                if (lock_file) .{ .lock_link = shown_name } else .{ .database_link = shown_name }
            else if (stat.uid != 0)
                otherUser(self.arena, shown_name, stat.uid, stat.gid)
            else
                continue;
            self.refuse(reason);
            return false;
        }
        return true;
    }

    const Output = struct {
        fd: ?linux.fd_t = null,
        /// What to create after `enter`.
        name: []const u8,

        fn enter(self: Output) void {
            if (is_linux) if (self.fd) |fd| enterFolder(fd);
        }
    };

    fn outputFolder(self: Site, arena: std.mem.Allocator, output: []const u8) ?Output {
        if (!is_linux) return .{ .name = output };
        const root = self.root orelse return .{ .name = output };
        const directory = std.fs.path.dirname(output) orelse ".";
        enterFolder(root.start);
        const opened = openFolder(arena, directory, directory);
        enterFolder(root.database);
        const own = std.fs.path.dirname(self.path) orelse ".";
        switch (opened) {
            .folder => |fd| return .{ .fd = fd, .name = std.fs.path.basename(output) },
            .missing => log.err("Cannot write the backup {s}: the folder does not exist.", .{output}),
            .distrust => |reason| switch (reason) {
                .owner => |owner| log.err("The folder {s} belongs to the user {s}, who could interfere with a file that root writes there. Choose a folder where only root can write, such as {s}.", .{ owner.path, owner.name, own }),
                .writable => |folder| log.err("Other users can write to the folder {s} and could interfere with a file that root writes there. Choose a folder where only root can write, such as {s}.", .{ folder, own }),
                .folder_link => |folder| log.err("The folder {s} is a link, which root does not follow. Use the path of the folder itself.", .{folder}),
                .lock_link, .database_link => unreachable,
            },
        }
        return null;
    }

    fn refuse(self: Site, reason: Distrust) void {
        const arena = self.arena;
        switch (reason) {
            .owner => |owner| {
                log.err("{s} belongs to the user {s}, so root does not open the database. Nothing was changed. Run this as that user:", .{ owner.path, owner.name });
                log.info("  {s}", .{ownerCommand(arena, owner, self.argv)});
            },
            .writable => |folder| {
                log.err("Other users can write to the folder {s}, so root does not open the database. Nothing was changed. If the tracker runs as root, take that right away:", .{folder});
                log.info("  chmod go-w {s}", .{quoted(arena, folder)});
            },
            .folder_link => |folder| log.err("The folder {s} is a link, which root does not follow. Nothing was changed. Put the folder itself there, or its own path in the settings.", .{folder}),
            .database_link => |path| log.err("The database {s} is a link, which root does not follow. Nothing was changed. If you made it, put the file itself there, or its own path in data.database_file.", .{path}),
            .lock_link => |path| log.err("The lock file {s} is a link, and root would empty the file that it leads to. Nothing was changed. Find out who made the link. Then stop the tracker and delete it; the lock file is created again.", .{path}),
        }
    }
};

const Owner = struct {
    path: []const u8,
    /// The number if the system knows no name.
    name: []const u8,
    known: bool,
    uid: u32,
    gid: u32,
};

const Distrust = union(enum) {
    owner: Owner,
    writable: []const u8,
    folder_link: []const u8,
    database_link: []const u8,
    lock_link: []const u8,
};

const Opened = union(enum) { folder: linux.fd_t, missing, distrust: Distrust };

/// For root. `shown` is the name for messages. The folders above it are not
/// checked: what was opened stays the same, whatever they become.
fn openFolder(arena: std.mem.Allocator, path: []const u8, shown: []const u8) Opened {
    const name = arena.dupeSentinel(u8, path, 0) catch return .missing;
    const rc = linux.open(name, .{ .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    var stat: linux.Statx = undefined;
    if (linux.errno(rc) != .SUCCESS) {
        const found = linux.errno(linux.statx(linux.AT.FDCWD, name, linux.AT.SYMLINK_NOFOLLOW, .{ .TYPE = true }, &stat)) == .SUCCESS;
        return if (found and linux.S.ISLNK(stat.mode)) .{ .distrust = .{ .folder_link = shown } } else .missing;
    }
    const fd: linux.fd_t = @intCast(rc);
    if (linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .UID = true, .GID = true, .MODE = true }, &stat)) != .SUCCESS) return .missing;
    if (stat.uid != 0) return .{ .distrust = otherUser(arena, shown, stat.uid, stat.gid) };
    // With an access control list, the group's bits are the most that any
    // entry of the list allows. So the group counts even if it is root's.
    if (stat.mode & 0o022 != 0) return .{ .distrust = .{ .writable = shown } };
    return .{ .folder = fd };
}

fn enterFolder(fd: linux.fd_t) void {
    // Nothing is safe in the wrong folder. An open one can only be refused
    // when its permissions changed, which root does not feel.
    if (linux.errno(linux.fchdir(fd)) != .SUCCESS) @panic("cannot enter an open folder");
}

fn otherUser(arena: std.mem.Allocator, path: []const u8, uid: u32, gid: u32) Distrust {
    const entry_name = if (std.c.getpwuid(uid)) |entry| entry.name else null;
    const name = if (entry_name) |found|
        arena.dupe(u8, std.mem.span(found))
    else
        std.fmt.allocPrint(arena, "{d}", .{uid});
    return .{ .owner = .{ .path = path, .name = name catch "?", .known = entry_name != null, .uid = uid, .gid = gid } };
}

/// How root runs `argv` as another user. `runuser` only takes users that have
/// an entry. A container image often has neither program.
fn ownerCommand(arena: std.mem.Allocator, owner: Owner, argv: []const [:0]const u8) []const u8 {
    const command = commandLine(arena, argv);
    const text = if (owner.known and hasProgram("runuser"))
        std.fmt.allocPrint(arena, "runuser -u {s} -- {s}", .{ quoted(arena, owner.name), command })
    else if (hasProgram("setpriv"))
        std.fmt.allocPrint(arena, "setpriv --reuid={d} --regid={d} --clear-groups -- {s}", .{ owner.uid, owner.gid, command })
    else if (argv.len > 1 and (is(argv[1], "reset-admin") or is(argv[1], "database")))
        std.fmt.allocPrint(arena, "podman run --rm --user {d}:{d} -v VOLUME:/data IMAGE {s}", .{ owner.uid, owner.gid, commandLine(arena, argv[1..]) })
    else
        std.fmt.allocPrint(arena, "podman exec --user {d}:{d} CONTAINER {s}", .{ owner.uid, owner.gid, command });
    return text catch command;
}

fn hasProgram(comptime name: []const u8) bool {
    inline for (.{ "/usr/sbin/", "/usr/bin/", "/sbin/", "/bin/" }) |directory|
        if (linux.errno(linux.access(directory ++ name, linux.X_OK)) == .SUCCESS) return true;
    return false;
}

fn commandLine(arena: std.mem.Allocator, argv: []const [:0]const u8) []const u8 {
    const words = arena.alloc([]const u8, argv.len) catch return "zopentracker --help";
    for (words, argv) |*word, argument| word.* = quoted(arena, argument);
    return std.mem.join(arena, " ", words) catch "zopentracker --help";
}

/// `word` as a shell reads it back.
fn quoted(arena: std.mem.Allocator, word: []const u8) []const u8 {
    for (word) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and std.mem.findScalar(u8, "/._-+=:@%,", byte) == null) break;
    } else if (word.len != 0) return word;
    const inner = std.mem.replaceOwned(u8, arena, word, "'", "'\\''") catch return word;
    return std.fmt.allocPrint(arena, "'{s}'", .{inner}) catch word;
}

fn date(buffer: *[10]u8, seconds: i64) []const u8 {
    const epoch: std.time.epoch.EpochSeconds = .{ .secs = std.math.cast(u64, seconds) orelse 0 };
    const year_day = epoch.getEpochDay().calculateYearDay();
    const month_day = year_day.calculateMonthDay();
    return std.fmt.bufPrint(buffer, "{d:0>4}-{d:0>2}-{d:0>2}", .{ year_day.year, month_day.month.numeric(), month_day.day_index + 1 }) catch "????-??-??";
}

test "command lines" {
    var buffer: [256]u8 = undefined;
    try std.testing.expect(parse(&.{}, &buffer).command == .serve);
    try std.testing.expect(parse(&.{"check"}, &buffer).command == .check);
    try std.testing.expect(parse(&.{ "database", "split" }, &buffer).command == .database_split);
    try std.testing.expect(parse(&.{"--help"}, &buffer).command == .help);
    for ([_][]const [:0]const u8{ &.{ "backup", "--help" }, &.{ "database", "--help" }, &.{ "database", "split", "-h" }, &.{ "check", "--help" } }) |args|
        try std.testing.expect(parse(args, &buffer).command == .help);
    try std.testing.expect(parse(&.{"--version"}, &buffer).command == .version);
    try std.testing.expectEqualStrings("a b.db", parse(&.{ "backup", "a b.db" }, &buffer).command.backup);
    try std.testing.expectEqualStrings("admin", parse(&.{ "reset-admin", "admin" }, &buffer).command.reset_admin);
    for ([_][]const [:0]const u8{
        &.{"init"},               &.{""},            &.{ "check", "x" },             &.{"backup"},                     &.{ "backup", "" },
        &.{ "backup", "a", "b" }, &.{"reset-admin"}, &.{ "reset-admin", "--force" }, &.{ "backup", "--force" },        &.{ "--version", "check" },
        &.{"serve"},              &.{"database"},    &.{ "database", "join" },       &.{ "database", "split", "now" },
    }) |args| try std.testing.expect(parse(args, &buffer) == .invalid);
}

test "a command line can be pasted into a shell" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectEqualStrings(
        "./zopentracker backup '/mnt/my backup/it'\\''s.db' ''",
        commandLine(arena.allocator(), &.{ "./zopentracker", "backup", "/mnt/my backup/it's.db", "" }),
    );
}

test "dates" {
    var buffer: [10]u8 = undefined;
    try std.testing.expectEqualStrings("2026-12-23", date(&buffer, 1798000000));
}
