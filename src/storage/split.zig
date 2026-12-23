//! Splits a database into a main file and 64 files with the records of users
//! (partitions.zig), while no tracker runs.
//!
//! Like an upgrade, it builds everything beside the old file, checks it and
//! marks it complete before the new main file takes the old one's name. The old
//! file is only read, and stays.
//!
//!   zopentracker.db          the database, old or new
//!   zopentracker.db.split    the new main file until all is complete
//!   zopentracker.db.pNN      the files with the records of users
//!   zopentracker.db.unsplit  the old file afterwards
//!
//! An interruption at any moment leaves one of these:
//!
//!   before the mark          the old database, which works as before. The next
//!                            split deletes the unfinished files and begins again
//!   after the mark           the same, but the next split only renames, if the
//!                            old file is unchanged
//!   between the two renames  the next start or split does the second one
//!
//! The first thing written, and the last deleted, is `.split`. So files `.pNN`
//! beside it are its own, and any others are never touched.
const std = @import("std");
const store_mod = @import("store.zig");
const table = @import("table.zig");
const codec = @import("codec.zig");
const model = @import("model.zig");
const mdbx = @import("mdbx.zig");
const upgrade = @import("upgrade.zig");
const partitions = @import("partitions.zig");
const Store = store_mod.Store;
const Tx = store_mod.Tx;
const Names = upgrade.Names;
const State = upgrade.State;
const count = partitions.count;

pub const unfinished_suffix = ".split";
pub const kept_suffix = ".unsplit";

const mark_key = [_]u8{ 0, 0, 'd' };

pub const Listener = upgrade.Listener;

/// `path` as the settings name it.
///
/// error.AlreadySplit
/// error.SchemaUpgradeRequired: a start must convert the database first.
/// error.Busy: another program, such as the tracker, uses the database.
/// error.NoSpaceForUpgrade: see `upgrade.last_space`. Nothing was changed.
/// error.SplitKeptFileExists: an old file is already in the way.
/// error.SplitFileInTheWay: another file has the name of the new main file.
/// error.PartitionInTheWay: another one has the name of `partitions.problem`.
/// error.SplitSourceDamaged: a record cannot be read. Nothing was changed.
/// error.UpgradeDriveFull: the drive became full. The new files were deleted.
/// error.SplitWriteFailed: a new file could not be written, see `mdbx.last_code`.
/// They were deleted.
/// error.SplitCheckFailed: the new files do not match. They were deleted.
pub fn run(io: std.Io, allocator: std.mem.Allocator, path: []const u8, listener: Listener) !void {
    return runUntil(io, allocator, path, listener, null);
}

/// Does the last step of a split that was interrupted right before it. Call it
/// before the database is opened.
pub fn finish(io: std.Io, allocator: std.mem.Allocator, path: []const u8) !bool {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const names = try Names.with(io, arena.allocator(), path, unfinished_suffix, kept_suffix) orelse return false;
    const state = try waiting(io, allocator, names) orelse return false;
    try upgrade.takePlace(io, allocator, names, state);
    return true;
}

/// Whether `finish` has something to do.
pub fn isWaiting(io: std.Io, allocator: std.mem.Allocator, path: []const u8) bool {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const names = (Names.with(io, arena.allocator(), path, unfinished_suffix, kept_suffix) catch return false) orelse return false;
    return (waiting(io, allocator, names) catch null) != null;
}

/// Whether an interrupted split left files that the next one replaces.
pub fn isUnfinished(io: std.Io, arena: std.mem.Allocator, path: []const u8) bool {
    const names = (Names.with(io, arena, path, unfinished_suffix, kept_suffix) catch return false) orelse return false;
    return upgrade.exists(io, names.new);
}

fn waiting(io: std.Io, allocator: std.mem.Allocator, names: Names) !?State {
    if (upgrade.exists(io, names.database) or !upgrade.exists(io, names.kept) or !upgrade.exists(io, names.new)) return null;
    return switch (try upgrade.inspect(allocator, names.new, mark_key)) {
        .complete => |state| state,
        .unfinished, .foreign => null,
    };
}

/// For tests: stops the way a crash would, with the files left behind.
const Interruption = enum { no_partitions, some_partitions, unmarked, marked, cannot_grow };

fn runUntil(io: std.Io, allocator: std.mem.Allocator, path: []const u8, listener: Listener, interruption: ?Interruption) !void {
    partitions.problem = null;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const names = try Names.with(io, arena.allocator(), path, unfinished_suffix, kept_suffix) orelse return error.DatabaseNotFound;
    const began = std.Io.Clock.awake.now(io);
    const old_size = upgrade.sizeOf(io, if (upgrade.exists(io, names.database)) names.database else names.kept);
    if (try waiting(io, allocator, names)) |state| {
        listener.started(listener.context, .{ .old_size = old_size, .needed = 0, .free = null, .resumes = true });
        try upgrade.takePlace(io, allocator, names, state);
    } else {
        // Nobody else can open it from here on.
        var source = try Store.openSource(allocator, names.database);
        var open = true;
        defer if (open) source.close();
        const format = try source.formatVersion();
        if (format < store_mod.current_format) return error.SchemaUpgradeRequired;
        if (format > store_mod.current_format) return error.SchemaTooNew;
        {
            var tx = try source.read();
            defer tx.deinit();
            var list = try model.Partitions.scan(&tx, .{}, .{});
            defer list.deinit();
            if (try list.nextEntry() != null) return error.AlreadySplit;
        }
        if (upgrade.exists(io, names.kept)) return error.SplitKeptFileExists;
        const state = try State.of(&source);
        const own = upgrade.exists(io, names.new);
        const ready = own and switch (try upgrade.inspect(allocator, names.new, mark_key)) {
            .complete => |other| std.meta.eql(other, state) and isWhole(allocator, names),
            .unfinished => false,
            .foreign => return error.SplitFileInTheWay,
        };
        if (ready) {
            listener.started(listener.context, .{ .old_size = old_size, .needed = 0, .free = null, .resumes = true });
        } else {
            if (own) try removeAll(io, arena.allocator(), names) else for (0..count) |number| {
                if (!upgrade.exists(io, try fileName(arena.allocator(), names, @intCast(number), ""))) continue;
                partitions.problem = @intCast(number);
                return error.PartitionInTheWay;
            }
            const work = try workOf(&source, old_size);
            const space: upgrade.Space = .{
                .needed = work.needed,
                .free = upgrade.freeSpace(arena.allocator(), std.fs.path.dirname(names.database) orelse "."),
            };
            if (space.free) |free| if (free < space.needed) {
                upgrade.last_space = space;
                return error.NoSpaceForUpgrade;
            };
            listener.started(listener.context, .{ .old_size = old_size, .needed = space.needed, .free = space.free, .resumes = false });
            build(io, allocator, &source, names, state, work, listener, interruption) catch |err| {
                if (err == error.Interrupted) return err;
                const code = mdbx.last_code;
                const free = upgrade.freeSpace(arena.allocator(), std.fs.path.dirname(names.database) orelse ".") orelse std.math.maxInt(u64);
                removeAll(io, arena.allocator(), names) catch {};
                mdbx.last_code = code;
                return switch (@as(anyerror, err)) {
                    // `build` reports damage to the old file itself. For a new one,
                    // libmdbx calls a full drive an input/output error at times, and
                    // a damaged file when it could not make it larger.
                    error.StorageFailure, error.Corrupted, error.MapFull, error.NoSpaceLeft => if (free < 8 << 20) error.UpgradeDriveFull else error.SplitWriteFailed,
                    error.CorruptRecord, error.CorruptIndex, error.ConstraintViolation, error.IntegrityCheckFailed => error.SplitCheckFailed,
                    else => err,
                };
            };
        }
        source.close();
        open = false;
        try upgrade.takePlace(io, allocator, names, state);
    }
    var new_size = upgrade.sizeOf(io, names.database);
    for (0..count) |number| new_size += upgrade.sizeOf(io, try fileName(arena.allocator(), names, @intCast(number), ""));
    listener.finished(listener.context, .{
        .kept = names.kept,
        .seconds = @intCast(@max(0, began.untilNow(io, .awake).toSeconds())),
        .new_size = new_size,
        .left_out = 0,
        .restored = 0,
    });
}

fn fileName(arena: std.mem.Allocator, names: Names, number: u8, more: []const u8) ![]const u8 {
    return std.mem.concat(arena, u8, &.{ names.database, &partitions.suffix(number), more });
}

/// The main file last: it shows whose the others are.
fn removeAll(io: std.Io, arena: std.mem.Allocator, names: Names) !void {
    for (0..count) |number| {
        try upgrade.remove(io, try fileName(arena, names, @intCast(number), ""));
        try upgrade.remove(io, try fileName(arena, names, @intCast(number), "-lck"));
    }
    upgrade.syncFolder(io, names.new);
    try upgrade.remove(io, names.new);
    try upgrade.remove(io, names.new_lock);
}

/// Whether all files of a complete split are still there.
fn isWhole(allocator: std.mem.Allocator, names: Names) bool {
    var main = Store.openAnyFormat(allocator, names.new) catch return false;
    defer main.close();
    var set = partitions.Set.openBeside(allocator, &main, names.database, .{ .read_only = true }) catch return false;
    defer set.close();
    return set.files.len == count;
}

fn workOf(source: *Store, size: u64) !upgrade.Work {
    var tx = try source.read();
    defer tx.deinit();
    var rows: u64 = 0;
    inline for (partitions.tables) |T| rows += try T.count(&tx);
    // All pages again, less full, and the smallest size of so many files.
    return .{ .needed = size / 4 * 5 + (128 << 20), .convert = rows, .check = rows };
}

/// Rows and their bytes, in any order.
const Digest = struct {
    rows: u64 = 0,
    sum: u128 = 0,

    fn add(self: *Digest, key: []const u8, value: []const u8) void {
        self.rows += 1;
        const first = std.hash.Wyhash.hash(key.len, key);
        self.sum +%= @as(u128, std.hash.Wyhash.hash(first, value)) << 32 | (first & std.math.maxInt(u32));
    }
};

const rows_per_commit = 50_000;

/// For an error while the old file is read.
fn oldFile(err: anyerror) anyerror {
    return switch (err) {
        error.CorruptRecord, error.CorruptIndex, error.ConstraintViolation, error.Corrupted => error.SplitSourceDamaged,
        else => err,
    };
}

fn build(
    io: std.Io,
    allocator: std.mem.Allocator,
    source: *Store,
    names: Names,
    state: State,
    work: upgrade.Work,
    listener: Listener,
    interruption: ?Interruption,
) !void {
    var site: [16]u8 = undefined;
    try io.randomSecure(&site);
    var main = try Store.createForUpgrade(allocator, names.new);
    defer main.close();
    {
        var tx = try main.write();
        defer tx.deinit();
        try store_mod.writeFormat(&tx, state.created_at);
        try (partitions.Identity{ .site = site, .number = partitions.Identity.main, .generation = 1 }).put(&tx);
        try upgrade.putMark(&tx, mark_key, false, state);
        try tx.commit();
    }
    // Before any other file: it says whose they are.
    try main.sync();
    upgrade.syncFolder(io, names.new);
    if (interruption == .no_partitions) return error.Interrupted;

    var files: Files = .{ .allocator = allocator };
    defer files.close();
    var src = try source.read();
    defer src.deinit();
    const permissions = (try std.Io.Dir.cwd().statFile(io, names.database, .{})).permissions;
    for (0..count) |number| {
        const name = try std.mem.concat(allocator, u8, &.{ names.database, &partitions.suffix(@intCast(number)) });
        defer allocator.free(name);
        try files.create(name, .{ .site = site, .number = @intCast(number), .generation = 1 }, &src, state.created_at);
        if (@import("builtin").os.tag != .windows) {
            const file = try std.Io.Dir.cwd().openFile(io, name, .{});
            defer file.close(io);
            try file.setPermissions(io, permissions);
        }
        if (interruption == .some_partitions and number == 20) return error.Interrupted;
    }

    if (interruption == .cannot_grow) {
        // What libmdbx says when a drive is full at that moment.
        try mdbx.check(mdbx.c.MDBX_PANIC);
    }

    var meter: upgrade.Meter = .init(io, listener, work);
    var expected: [partitions.tables.len]Digest = @splat(.{});
    inline for (partitions.tables, &expected) |T, *digest| {
        var rows = T.scan(&src, .{}, .{}) catch |err| return oldFile(err);
        defer rows.deinit();
        while (rows.next() catch |err| return oldFile(err)) |row| {
            const file = &files.open[partitions.numberOf(row.user_id)];
            _ = T.insert(&file.tx, row) catch |err| return switch (@as(anyerror, err)) {
                // The record is wrong, not the file it goes to.
                error.CorruptRecord, error.ConstraintViolation => error.SplitSourceDamaged,
                else => err,
            };
            const key = try T.pkKey(row);
            digest.add(key.bytes(), try codec.encode(src.allocator(), row));
            src.releaseRows();
            file.tx.releaseRows();
            if (digest.rows % rows_per_commit == 0) try files.commit();
            try meter.tick(1);
        }
    }
    try files.commit();
    const rest = try copyRest(&src, &main);

    // Reads back what is really in the files, not what was meant to be.
    meter.check();
    var found: [partitions.tables.len]Digest = @splat(.{});
    for (files.open[0..files.ready], 0..) |*file, number| {
        file.tx.abort();
        try file.store.sync();
        try file.store.integrityCheck(allocator);
        var tx = try file.store.read();
        defer tx.deinit();
        inline for (partitions.tables, &found) |T, *digest| {
            var rows = try T.scan(&tx, .{}, .{});
            defer rows.deinit();
            while (try rows.nextEntry()) |entry| {
                digest.add(entry.key, entry.value);
                const row = try T.decode(&tx, entry.value);
                if (partitions.numberOf(row.user_id) != number) return error.SplitCheckFailed;
                tx.releaseRows();
                try meter.tick(1);
            }
        }
    }
    if (!std.meta.eql(expected, found)) return error.SplitCheckFailed;
    try main.sync();
    try main.integrityCheck(allocator);
    {
        var tx = try main.read();
        defer tx.deinit();
        if (!std.meta.eql(try digestRest(&tx), rest)) return error.SplitCheckFailed;
    }
    if (interruption == .unmarked) return error.Interrupted;
    upgrade.syncFolder(io, names.new);
    {
        var tx = try main.write();
        defer tx.deinit();
        for (0..count) |number|
            _ = try model.Partitions.insert(&tx, .{ .number = @intCast(number), .generation = 1 });
        try upgrade.putMark(&tx, mark_key, true, state);
        try tx.commit();
    }
    try main.sync();
    if (interruption == .marked) return error.Interrupted;
}

const Files = struct {
    const File = struct { store: Store, tx: Tx };

    allocator: std.mem.Allocator,
    open: [count]File = undefined,
    ready: usize = 0,

    fn create(self: *Files, name: []const u8, identity: partitions.Identity, src: *Tx, created_at: i64) !void {
        var store = try Store.createPartition(self.allocator, name);
        errdefer store.close();
        var tx = try store.write();
        errdefer tx.deinit();
        try store_mod.writeFormat(&tx, created_at);
        try identity.put(&tx);
        // The ages of clients are measured by it.
        if (try src.getRaw(&running_key)) |running| try tx.putRaw(&running_key, running);
        // No number of a record is ever used twice.
        inline for (partitions.tables) |T| if (T.auto_id)
            try table.bumpSequence(&tx, T.sequence, try table.lastNumber(src, T.sequence));
        self.open[self.ready] = .{ .store = store, .tx = tx };
        self.ready += 1;
    }

    fn commit(self: *Files) !void {
        for (self.open[0..self.ready]) |*file| {
            try file.tx.commit();
            const next = try file.store.write();
            file.tx.deinit();
            file.tx = next;
        }
    }

    fn close(self: *Files) void {
        for (self.open[0..self.ready]) |*file| {
            file.tx.deinit();
            file.store.close();
        }
    }
};

const running_key = [_]u8{ 0, 0, 't' };

/// Whether the main file keeps an entry.
fn stays(key: []const u8) bool {
    if (key.len < 3) return true;
    const space = std.mem.readInt(u16, key[0..2], .big);
    if (space != 0) {
        inline for (partitions.tables) |T| if (T.space == space) return false;
        return true;
    }
    return switch (key[2]) {
        // Of accounting, of the upgrade, and what the new file has already.
        'b', 't', 'u', 'd', 'i', 'm', 'v', 'c' => false,
        's' => inline for (partitions.tables) |T| {
            if (T.auto_id and std.mem.eql(u8, key, &table.sequenceKey(T.sequence))) break false;
        } else true,
        else => true,
    };
}

fn copyRest(src: *Tx, main: *Store) !Digest {
    var digest: Digest = .{};
    var tx = try main.write();
    defer tx.deinit();
    var cursor = try src.txn.cursor(src.dbi);
    defer cursor.close();
    var entry = cursor.first() catch |err| return oldFile(err);
    while (entry) |current| : (entry = cursor.next() catch |err| return oldFile(err)) {
        if (!stays(current.key)) continue;
        try tx.putRaw(current.key, current.value);
        digest.add(current.key, current.value);
    }
    try tx.commit();
    return digest;
}

fn digestRest(tx: *Tx) !Digest {
    var digest: Digest = .{};
    var cursor = try tx.txn.cursor(tx.dbi);
    defer cursor.close();
    var entry = try cursor.first();
    while (entry) |current| : (entry = try cursor.next())
        if (stays(current.key)) digest.add(current.key, current.value);
    return digest;
}

// ----------------------------------------------------------------- testing

/// A database with records of 130 users, in a folder of its own.
const Site = struct {
    directory: std.testing.TmpDir,
    path_buffer: [64]u8 = undefined,
    path_length: usize = 0,

    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const users = 130;

    fn init() !Site {
        var site: Site = .{ .directory = std.testing.tmpDir(.{}) };
        errdefer site.directory.cleanup();
        site.path_length = (try std.fmt.bufPrint(&site.path_buffer, ".zig-cache/tmp/{s}/t.db", .{&site.directory.sub_path})).len;
        var store = try Store.initialize(gpa, site.path(), 1);
        defer store.close();
        var tx = try store.write();
        defer tx.deinit();
        var key = std.mem.zeroes(model.ClientKey);
        key.session_incarnation = 1;
        for (0..users) |i| {
            const id: i64 = @intCast(i + 1);
            var name: [8]u8 = undefined;
            _ = try model.createUser(&tx, .{ .name = try std.fmt.bufPrint(&name, "u{d}", .{id}), .created_at = 1 });
            _ = try model.UserTotalsTable.insert(&tx, .{ .user_id = id, .credited_uploaded = 10 * id + 7, .snatches = 1, .updated_at = 1 });
            _ = try model.UserTorrentTotalsTable.insert(&tx, .{ .user_id = id, .torrent_id = 1, .credited_uploaded = 10 * id, .snatches = 1, .last_activity_at = 1 });
            const client = try model.Clients.insert(&tx, .{ .user_id = id, .torrent_id = 1, .peer_fingerprint = @splat(@intCast(i)), .completion = 1, .keys = &.{key}, .former_keys = &.{}, .seen_running = 5 });
            _ = try model.Snatches.insert(&tx, .{ .user_id = id, .torrent_id = 1, .number = 1, .session_id = client.id, .completed_at = 1, .downloaded_in_epoch = 1, .obligation_state = .open });
            _ = try model.ManualAdjustments.insert(&tx, .{ .user_id = id, .upload_credit_delta = 7, .admin_id = 1, .reason = "test", .created_at = 1 });
            _ = try model.BonusLedger.insert(&tx, .{ .user_id = id, .occurred_at = 1, .kind = "grant", .micropoints_delta = 0 });
            _ = try model.HeldCredits.insert(&tx, .{ .source_observation_id = @splat(@intCast(i)), .user_id = id, .amount = 1, .policy_generation = 0, .held_at = 1, .state = .held });
        }
        // A record that is gone keeps its number.
        try table.bumpSequence(&tx, model.HeldCredits.sequence, 1000);
        try tx.putRaw(&running_key, &.{ 9, 0, 0, 0, 0, 0, 0, 0 });
        try tx.commit();
        return site;
    }

    fn deinit(self: *Site) void {
        self.directory.cleanup();
    }

    fn path(self: *const Site) []const u8 {
        return self.path_buffer[0..self.path_length];
    }

    fn has(self: *Site, name: []const u8) bool {
        self.directory.dir.access(io, name, .{}) catch return false;
        return true;
    }

    /// The database works, and has every record once.
    fn expect(self: *Site, files: usize) !void {
        var main = try Store.open(gpa, self.path(), false);
        defer main.close();
        try main.integrityCheck(gpa);
        var set = try partitions.Set.open(io, gpa, &main, self.path(), .{});
        defer set.close();
        try std.testing.expectEqual(files, set.files.len);
        try set.check(&main);
        var tx = try main.read();
        defer tx.deinit();
        try std.testing.expectEqual(@as(u64, users), try model.Users.count(&tx));
        var readers: partitions.Readers = .{ .set = &set, .main = &tx };
        defer readers.deinit();
        for (1..users + 1) |i| {
            const id: i64 = @intCast(i);
            const records = try readers.of(id);
            const totals = (try model.UserTotalsTable.get(records, .{id})).?;
            try std.testing.expectEqual(10 * id + 7, totals.credited_uploaded);
            const client = (try model.Clients.get(records, .{ id, 1, @as([16]u8, @splat(@intCast(i - 1))) })).?;
            try std.testing.expectEqual(5, client.seen_running);
        }
        inline for (partitions.tables) |T| if (T != model.SourceAddresses and T != model.SeedingLists) {
            var rows: u64 = 0;
            for (0..readers.files()) |number| rows += try T.count(try readers.at(number));
            try std.testing.expectEqual(@as(u64, users), rows);
        };
        var newest: partitions.Newest(model.HeldCredits, null) = try .init(&readers, 100);
        defer newest.deinit();
        for (0..100) |i| try std.testing.expectEqual(@as(i64, @intCast(100 - i)), (try newest.next()).?.id);
        try std.testing.expectEqual(null, try newest.next());
    }
};

test "a split keeps every record, and the old file" {
    var site: Site = try .init();
    defer site.deinit();
    const before = try site.directory.dir.readFileAlloc(Site.io, "t.db", Site.gpa, .unlimited);
    defer Site.gpa.free(before);
    try site.expect(0);
    try run(Site.io, Site.gpa, site.path(), .{});
    try site.expect(count);
    const kept = try site.directory.dir.readFileAlloc(Site.io, "t.db" ++ kept_suffix, Site.gpa, .unlimited);
    defer Site.gpa.free(kept);
    // Opening it above was the last to change it.
    try std.testing.expectEqual(before.len, kept.len);
    try std.testing.expect(!site.has("t.db" ++ unfinished_suffix));
    try std.testing.expectError(error.AlreadySplit, run(Site.io, Site.gpa, site.path(), .{}));

    // New numbers are higher than any before, and no two files give the same.
    var main = try Store.open(Site.gpa, site.path(), false);
    defer main.close();
    var set = try partitions.Set.open(Site.io, Site.gpa, &main, site.path(), .{});
    defer set.close();
    for (set.files, 0..) |*file, number| {
        var tx = try file.write();
        defer tx.deinit();
        const held = try model.HeldCredits.insert(&tx, .{ .source_observation_id = @splat(255), .user_id = @intCast(number + count), .amount = 1, .policy_generation = 0, .held_at = 1, .state = .held });
        try std.testing.expect(held.id > 1000);
        try std.testing.expectEqual(@as(i64, @intCast(number)), @mod(held.id, count));
        const running = (try tx.getRaw(&running_key)).?;
        try std.testing.expectEqual(9, running[0]);
    }
}

test "a split that stops anywhere leaves a database that works, and can be done again" {
    inline for (@typeInfo(Interruption).@"enum".field_names) |name| if (@field(Interruption, name) != .cannot_grow) {
        var site: Site = try .init();
        defer site.deinit();
        try std.testing.expectError(error.Interrupted, runUntil(Site.io, Site.gpa, site.path(), .{}, @field(Interruption, name)));
        try site.expect(0);
        try run(Site.io, Site.gpa, site.path(), .{});
        try site.expect(count);
    };
}

test "a new file that cannot grow is not taken for damage to the old one" {
    var site: Site = try .init();
    defer site.deinit();
    const err = runUntil(Site.io, Site.gpa, site.path(), .{}, .cannot_grow);
    // The second where the tests themselves have nearly no space.
    if (err) |_| return error.TestUnexpectedResult else |e| try std.testing.expect(e == error.SplitWriteFailed or e == error.UpgradeDriveFull);
    try std.testing.expect(!site.has("t.db.p00") and !site.has("t.db" ++ unfinished_suffix));
    try site.expect(0);
}

test "files that only look like partitions are found" {
    var site: Site = try .init();
    defer site.deinit();
    var arena: std.heap.ArenaAllocator = .init(Site.gpa);
    defer arena.deinit();
    const dir = site.directory.dir;
    for ([_][]const u8{ "t.db.p5", "t.db.p05.old", "t.db.p05-lck", "t.db.part", "u.db.p05" }) |name|
        try dir.writeFile(Site.io, .{ .sub_path = name, .data = "" });
    try std.testing.expectEqual(null, try partitions.findExtra(Site.io, arena.allocator(), site.path(), 0));
    for ([_][]const u8{ "t.db.p64", "t.db.p05", "t.db.p100" }) |name|
        try dir.writeFile(Site.io, .{ .sub_path = name, .data = "" });
    const beside = (try partitions.findExtra(Site.io, arena.allocator(), site.path(), 0)).?;
    try std.testing.expectEqual(3, beside.count);
    try std.testing.expectEqualStrings(".p05", beside.first);
    const above = (try partitions.findExtra(Site.io, arena.allocator(), site.path(), count)).?;
    try std.testing.expectEqual(2, above.count);
    try std.testing.expectEqualStrings(".p100", above.first);
}

test "a split that is complete but was not used is made again after a change" {
    var site: Site = try .init();
    defer site.deinit();
    try std.testing.expectError(error.Interrupted, runUntil(Site.io, Site.gpa, site.path(), .{}, .marked));
    {
        var store = try Store.open(Site.gpa, site.path(), false);
        defer store.close();
        var tx = try store.write();
        defer tx.deinit();
        _ = try model.HeldCredits.insert(&tx, .{ .source_observation_id = @splat(254), .user_id = 3, .amount = 5, .policy_generation = 0, .held_at = 1, .state = .held });
        try tx.commit();
    }
    try run(Site.io, Site.gpa, site.path(), .{});
    var main = try Store.open(Site.gpa, site.path(), true);
    defer main.close();
    var set = try partitions.Set.open(Site.io, Site.gpa, &main, site.path(), .{ .read_only = true });
    defer set.close();
    var tx = try set.files[3].read();
    defer tx.deinit();
    try std.testing.expect(try model.HeldCredits.getUnique(&tx, 0, .{@as([16]u8, @splat(254))}) != null);
}

test "the next start ends a split that stopped between its two renames" {
    var site: Site = try .init();
    defer site.deinit();
    try std.testing.expect(!isWaiting(Site.io, Site.gpa, site.path()));
    try std.testing.expectError(error.Interrupted, runUntil(Site.io, Site.gpa, site.path(), .{}, .marked));
    try std.testing.expect(!try finish(Site.io, Site.gpa, site.path()));
    try site.directory.dir.rename("t.db", site.directory.dir, "t.db" ++ kept_suffix, Site.io);
    try std.testing.expect(isWaiting(Site.io, Site.gpa, site.path()));
    try std.testing.expect(try finish(Site.io, Site.gpa, site.path()));
    try site.expect(count);
}

test "a split never touches files that are not its own" {
    var site: Site = try .init();
    defer site.deinit();
    const dir = site.directory.dir;
    try dir.writeFile(Site.io, .{ .sub_path = "t.db.p07", .data = "precious" });
    try std.testing.expectError(error.PartitionInTheWay, run(Site.io, Site.gpa, site.path(), .{}));
    try std.testing.expectEqual(@as(?u8, 7), partitions.problem);
    try std.testing.expect(site.has("t.db.p07"));
    try dir.deleteFile(Site.io, "t.db.p07");
    try dir.writeFile(Site.io, .{ .sub_path = "t.db" ++ kept_suffix, .data = "precious" });
    try std.testing.expectError(error.SplitKeptFileExists, run(Site.io, Site.gpa, site.path(), .{}));
    try dir.deleteFile(Site.io, "t.db" ++ kept_suffix);
    {
        var other = try Store.initialize(Site.gpa, ".zig-cache/tmp/other-split.db", 1);
        other.close();
        defer for ([_][]const u8{ ".zig-cache/tmp/other-split.db", ".zig-cache/tmp/other-split.db-lck" }) |name| std.Io.Dir.cwd().deleteFile(Site.io, name) catch {};
        try std.Io.Dir.cwd().rename(".zig-cache/tmp/other-split.db", dir, "t.db" ++ unfinished_suffix, Site.io);
    }
    try std.testing.expectError(error.SplitFileInTheWay, run(Site.io, Site.gpa, site.path(), .{}));
    try dir.deleteFile(Site.io, "t.db" ++ unfinished_suffix);
    try site.expect(0);
}

test "a damaged record stops the split and changes nothing" {
    var site: Site = try .init();
    defer site.deinit();
    {
        var store = try Store.open(Site.gpa, site.path(), false);
        defer store.close();
        var tx = try store.write();
        defer tx.deinit();
        const key = try model.UserTotalsTable.keyFor(.{@as(i64, 5)});
        try tx.putRaw(key.bytes(), "nonsense");
        try tx.commit();
    }
    try std.testing.expectError(error.SplitSourceDamaged, run(Site.io, Site.gpa, site.path(), .{}));
    for ([_][]const u8{ "t.db.p00", "t.db.p63", "t.db" ++ unfinished_suffix, "t.db" ++ kept_suffix }) |name|
        try std.testing.expect(!site.has(name));
}

test "a set refuses a file that is missing, foreign or too new" {
    var site: Site = try .init();
    defer site.deinit();
    try run(Site.io, Site.gpa, site.path(), .{});
    const dir = site.directory.dir;
    const open = struct {
        fn f(path: []const u8) !void {
            var main = try Store.open(Site.gpa, path, false);
            defer main.close();
            var set = try partitions.Set.open(Site.io, Site.gpa, &main, path, .{});
            set.close();
        }
    }.f;
    try open(site.path());

    try dir.rename("t.db.p09", dir, "away", Site.io);
    try std.testing.expectError(error.PartitionMissing, open(site.path()));
    try std.testing.expectEqual(@as(?u8, 9), partitions.problem);
    // It is not created either.
    try std.testing.expect(!site.has("t.db.p09"));
    try dir.copyFile("t.db.p10", dir, "t.db.p09", Site.io, .{});
    try std.testing.expectError(error.PartitionForeign, open(site.path()));
    try std.testing.expectEqual(@as(?u8, 9), partitions.problem);
    try dir.deleteFile(Site.io, "t.db.p09");
    try dir.rename("away", dir, "t.db.p09", Site.io);
    try open(site.path());

    // As when an older main file was put back alone.
    {
        const name = try std.mem.concat(Site.gpa, u8, &.{ site.path(), ".p03" });
        defer Site.gpa.free(name);
        var part = try Store.openPartition(Site.gpa, name, .write, null);
        defer part.close();
        var tx = try part.write();
        defer tx.deinit();
        _ = try model.UserTotalsTable.insert(&tx, .{ .user_id = 3 + 64 * 5, .updated_at = 1 });
        try tx.commit();
    }
    try std.testing.expectError(error.PartitionNewer, open(site.path()));
    try std.testing.expectEqual(@as(?u8, 3), partitions.problem);
}
