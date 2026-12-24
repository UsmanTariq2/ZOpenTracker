//! Brings a database of storage format 1, written by 0.3, to the current one.
//!
//! The new file is built beside the old one, checked and marked complete before
//! it takes the old one's name. The old file stays, under another name. It is
//! only ever opened for reading, so it is the same to the last byte.
//!
//!   zopentracker.db          the database, old or new
//!   zopentracker.db.upgrade  the new file until it is complete
//!   zopentracker.db.format1  the old file afterwards
//!
//! An interruption at any moment leaves one of these, and the next start goes on
//! from there:
//!
//!   before the mark          the new file is deleted and built again
//!   after the mark           the files are renamed, if the old one is unchanged
//!   between the two renames  the second one follows
const std = @import("std");
const builtin = @import("builtin");
const bonus = @import("../accounting/bonus.zig");
const store_mod = @import("store.zig");
const table = @import("table.zig");
const codec = @import("codec.zig");
const mdbx = @import("mdbx.zig");
const model = @import("model.zig");
const format1 = @import("format1.zig");
const Store = store_mod.Store;
const Tx = store_mod.Tx;

pub const unfinished_suffix = ".upgrade";
pub const kept_suffix = ".format1";

pub const Outcome = enum {
    /// There was nothing to do, or nothing that this can do. Opening the
    /// database tells which.
    none,
    upgraded,
};

pub const Phase = enum { convert, verify };

/// What the caller is told meanwhile.
pub const Listener = struct {
    context: ?*anyopaque = null,
    started: *const fn (?*anyopaque, Start) void = ignoreStart,
    /// Every five seconds.
    progress: *const fn (?*anyopaque, Progress) void = ignoreProgress,
    finished: *const fn (?*anyopaque, Finish) void = ignoreFinish,

    fn ignoreStart(_: ?*anyopaque, _: Start) void {}
    fn ignoreProgress(_: ?*anyopaque, _: Progress) void {}
    fn ignoreFinish(_: ?*anyopaque, _: Finish) void {}
};

pub const Start = struct {
    old_size: u64,
    needed: u64,
    /// Null if the system doesn't tell.
    free: ?u64,
    /// The new file is there already and only takes its place.
    resumes: bool,
};
pub const Progress = struct {
    phase: Phase,
    percent: u8,
    /// Null until there is enough to judge by.
    seconds_left: ?u64,
};
pub const Finish = struct {
    /// The path of the old file now.
    kept: []const u8,
    seconds: u64,
    new_size: u64,
    /// Damaged records that could not be converted, and those whose value was
    /// worked out again from the history. Zero after a resumed upgrade.
    left_out: u64,
    restored: u64,
};

/// How much space an upgrade needs and how much there is.
pub const Space = struct { needed: u64, free: ?u64 };
/// Of the last error.NoSpaceForUpgrade in this thread.
pub threadlocal var last_space: Space = .{ .needed = 0, .free = null };

/// `path` as the settings name it. Call it before the database is opened.
///
/// error.Busy: another program uses the old file.
/// error.NoSpaceForUpgrade: see `last_space`. Nothing was changed.
/// error.UpgradeDriveFull: something else took the space meanwhile.
/// error.UpgradeKeptFileExists: an old file is already in the way.
/// error.UpgradeFileInTheWay: a database that no upgrade made has the name of
/// the new file.
/// error.UpgradeSourceDamaged: an account or a rule cannot be read.
pub fn run(io: std.Io, allocator: std.mem.Allocator, path: []const u8, listener: Listener) !Outcome {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const names = try Names.init(io, arena.allocator(), path) orelse return .none;
    const began = std.Io.Clock.awake.now(io);
    var finish: Finish = .{ .kept = names.kept, .seconds = 0, .new_size = 0, .left_out = 0, .restored = 0 };

    if (!exists(io, names.database)) {
        // Interrupted between the two renames?
        if (!exists(io, names.kept) or !exists(io, names.new)) return .none;
        const mark = try inspect(allocator, names.new, mark_key);
        if (mark != .complete) return .none;
        listener.started(listener.context, .{ .old_size = sizeOf(io, names.kept), .needed = 0, .free = null, .resumes = true });
        try takePlace(io, allocator, names, mark.complete);
    } else {
        if ((peekFormat(allocator, names.database) catch return .none) != 1) return .none;
        // Before anything is touched: another start may be at work.
        var source = try Store.openSource(allocator, names.database);
        var open = true;
        defer if (open) source.close();
        if (exists(io, names.kept)) return error.UpgradeKeptFileExists;
        const state = try State.of(&source);
        const ready = exists(io, names.new) and switch (try inspect(allocator, names.new, mark_key)) {
            .complete => |other| std.meta.eql(other, state),
            .unfinished => false,
            .foreign => return error.UpgradeFileInTheWay,
        };
        if (ready) {
            listener.started(listener.context, .{ .old_size = sizeOf(io, names.database), .needed = 0, .free = null, .resumes = true });
        } else {
            try remove(io, names.new);
            try remove(io, names.new_lock);
            const work = work: {
                var tx = try source.read();
                defer tx.deinit();
                break :work try Work.of(&tx);
            };
            const space: Space = .{
                .needed = work.needed,
                .free = freeSpace(arena.allocator(), std.fs.path.dirname(names.database) orelse "."),
            };
            if (space.free) |free| if (free < space.needed) {
                last_space = space;
                return error.NoSpaceForUpgrade;
            };
            listener.started(listener.context, .{
                .old_size = sizeOf(io, names.database),
                .needed = space.needed,
                .free = space.free,
                .resumes = false,
            });
            errdefer {
                remove(io, names.new) catch {};
                remove(io, names.new_lock) catch {};
            }
            const damage = build(io, allocator, &source, names, state, work, listener, null) catch |err| {
                // libmdbx calls this an input/output error at times.
                const free = freeSpace(arena.allocator(), std.fs.path.dirname(names.database) orelse ".");
                return if (err == error.StorageFailure and free != null and free.? < 8 << 20) error.UpgradeDriveFull else err;
            };
            finish.left_out = damage.left_out;
            finish.restored = damage.restored;
        }
        source.close();
        open = false;
        try takePlace(io, allocator, names, state);
    }
    finish.new_size = sizeOf(io, names.database);
    finish.seconds = @intCast(@max(0, began.untilNow(io, .awake).toSeconds()));
    listener.finished(listener.context, finish);
    return .upgraded;
}

/// The space that converting `path` needs. Null if it needs no conversion.
/// Fails like `run` if a file is in the way.
pub fn requirement(io: std.Io, allocator: std.mem.Allocator, path: []const u8) !?Space {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const names = try Names.init(io, arena.allocator(), path) orelse return null;
    if (try peekFormat(allocator, names.database) != 1) return null;
    if (exists(io, names.kept)) return error.UpgradeKeptFileExists;
    // A start that is converting it right now has it open.
    if (exists(io, names.new)) if (inspect(allocator, names.new, mark_key)) |mark| {
        if (mark == .foreign) return error.UpgradeFileInTheWay;
    } else |_| {};
    // Beside a running tracker, too.
    var store = try Store.openAnyFormat(allocator, names.database);
    defer store.close();
    var tx = try store.read();
    defer tx.deinit();
    return .{
        .needed = (try Work.of(&tx)).needed,
        .free = freeSpace(arena.allocator(), std.fs.path.dirname(names.database) orelse "."),
    };
}

// ------------------------------------------------------------------- files

pub const Names = struct {
    database: []const u8,
    lock: []const u8,
    new: []const u8,
    new_lock: []const u8,
    kept: []const u8,
    kept_lock: []const u8,

    /// A link stays a link: the files change where it points to. Null when it
    /// cannot be followed.
    fn init(io: std.Io, arena: std.mem.Allocator, path: []const u8) !?Names {
        return with(io, arena, path, unfinished_suffix, kept_suffix);
    }

    pub fn with(io: std.Io, arena: std.mem.Allocator, path: []const u8, new: []const u8, kept: []const u8) !?Names {
        if (path.len == 0) return null;
        const cwd = std.Io.Dir.cwd();
        var database = path;
        for (0..40) |_| {
            var buffer: [std.fs.max_path_bytes]u8 = undefined;
            const length = cwd.readLink(io, database, &buffer) catch break;
            const target = buffer[0..length];
            database = if (std.fs.path.isAbsolute(target))
                try arena.dupe(u8, target)
            else
                try std.fs.path.join(arena, &.{ std.fs.path.dirname(database) orelse ".", target });
        } else return null;
        const named = struct {
            fn f(a: std.mem.Allocator, base: []const u8, suffix: []const u8, more: []const u8) ![]const u8 {
                return std.mem.concat(a, u8, &.{ base, suffix, more });
            }
        }.f;
        return .{
            .database = database,
            .lock = try named(arena, database, "-lck", ""),
            .new = try named(arena, database, new, ""),
            .new_lock = try named(arena, database, new, "-lck"),
            .kept = try named(arena, database, kept, ""),
            .kept_lock = try named(arena, database, kept, "-lck"),
        };
    }
};

pub fn exists(io: std.Io, path: []const u8) bool {
    std.Io.Dir.cwd().access(io, path, .{}) catch |err| return err != error.FileNotFound;
    return true;
}

pub fn sizeOf(io: std.Io, path: []const u8) u64 {
    return (std.Io.Dir.cwd().statFile(io, path, .{}) catch return 0).size;
}

pub fn remove(io: std.Io, path: []const u8) !void {
    std.Io.Dir.cwd().deleteFile(io, path) catch |err| if (err != error.FileNotFound) return err;
}

/// Makes renames survive a power cut, where the system can do that.
pub fn syncFolder(io: std.Io, path: []const u8) void {
    if (builtin.os.tag == .windows) return;
    const folder = std.Io.Dir.cwd().openFile(io, std.fs.path.dirname(path) orelse ".", .{}) catch return;
    defer folder.close(io);
    folder.sync(io) catch {};
}

/// Tells whether a file is still the one that was converted.
pub const State = struct {
    transaction: u64,
    created_at: i64,
    size: u64,

    pub fn of(store: *Store) !State {
        const info = try store.info();
        var tx = try store.read();
        defer tx.deinit();
        return .{ .transaction = info.last_txn_id, .created_at = try store_mod.createdAt(&tx), .size = info.file_size };
    }
};

/// In the meta space of the new file: whether it is complete, and what it was
/// made from. It stays there.
const mark_key = [_]u8{ 0, 0, 'u' };

pub fn putMark(tx: *Tx, key: [3]u8, complete: bool, state: State) !void {
    var raw: [25]u8 = undefined;
    raw[0] = @intFromBool(complete);
    std.mem.writeInt(u64, raw[1..9], state.transaction, .little);
    std.mem.writeInt(i64, raw[9..17], state.created_at, .little);
    std.mem.writeInt(u64, raw[17..25], state.size, .little);
    try tx.putRaw(&key, &raw);
}

pub const Mark = union(enum) {
    complete: State,
    /// Also a file that cannot be read or has nothing in it.
    unfinished,
    /// A database that no upgrade made.
    foreign,
};

pub fn inspect(allocator: std.mem.Allocator, path: []const u8, key: [3]u8) !Mark {
    var store = Store.openSource(allocator, path) catch |err| return if (err == error.Busy) err else .unfinished;
    defer store.close();
    var tx = store.read() catch return .unfinished;
    defer tx.deinit();
    const found = tx.getRaw(&key) catch return .unfinished;
    const raw = found orelse {
        _ = store.formatVersion() catch return .unfinished;
        return .foreign;
    };
    if (raw.len != 25 or raw[0] != 1) return .unfinished;
    return .{ .complete = .{
        .transaction = std.mem.readInt(u64, raw[1..9], .little),
        .created_at = std.mem.readInt(i64, raw[9..17], .little),
        .size = std.mem.readInt(u64, raw[17..25], .little),
    } };
}

fn peekFormat(allocator: std.mem.Allocator, path: []const u8) !u32 {
    var store = try Store.openAnyFormat(allocator, path);
    defer store.close();
    return store.formatVersion();
}

/// The old file makes way and the new one follows. Both are closed.
pub fn takePlace(io: std.Io, allocator: std.mem.Allocator, names: Names, expected: State) !void {
    const cwd = std.Io.Dir.cwd();
    if (exists(io, names.database)) {
        try cwd.rename(names.database, cwd, names.kept, io);
        syncFolder(io, names.database);
    }
    {
        errdefer {
            cwd.rename(names.kept, cwd, names.database, io) catch {};
            remove(io, names.kept_lock) catch {};
            syncFolder(io, names.database);
        }
        // From here on nobody can open it by its old name. Has somebody
        // before, and written to it?
        var kept = try Store.openSource(allocator, names.kept);
        defer kept.close();
        if (!std.meta.eql(try State.of(&kept), expected)) return error.Busy;
        const permissions = (try cwd.statFile(io, names.kept, .{})).permissions;
        if (builtin.os.tag != .windows) {
            const new = try cwd.openFile(io, names.new, .{});
            defer new.close(io);
            try new.setPermissions(io, permissions);
        }
    }
    // Before the last step, so that nothing is left when it is the last.
    try remove(io, names.lock);
    remove(io, names.new_lock) catch {};
    remove(io, names.kept_lock) catch {};
    try cwd.rename(names.new, cwd, names.database, io);
    syncFolder(io, names.database);
}

extern fn zot_free_space(folder: [*:0]const if (builtin.os.tag == .windows) u16 else u8, bytes: *u64) c_int;

pub fn freeSpace(arena: std.mem.Allocator, folder: []const u8) ?u64 {
    var bytes: u64 = 0;
    const name = if (builtin.os.tag == .windows)
        std.unicode.utf8ToUtf16LeAllocZ(arena, folder) catch return null
    else
        arena.dupeSentinel(u8, folder, 0) catch return null;
    return if (zot_free_space(name.ptr, &bytes) == 0) bytes else null;
}

// --------------------------------------------------------------- estimates

/// The tables that are the same in both formats and only copied.
const copied = blk: {
    var list: []const type = &.{};
    for (model.all_tables) |T| {
        const changed = T == model.UserTotalsTable or T == model.UserTorrentTotalsTable or T == model.Clients or
            T == model.Snatches or T == model.BonusLedger or T == model.SourceAddresses or T == model.SeedingLists or
            T == model.BonusPolicies or T == model.Anomalies;
        if (!changed) list = list ++ &[_]type{T};
    }
    break :blk list;
};

/// Without these the tracker would let in whom it should not, or could not
/// start. 0.3 does not start either when one of them is damaged.
fn isEssential(comptime T: type) bool {
    return switch (T) {
        model.Settings,
        model.ManualAdjustments,
        model.HeldCredits,
        model.EvidenceEvents,
        model.Audit,
        model.Idempotency,
        model.Incidents,
        model.ScoreContributions,
        model.UserScores,
        => false,
        else => true,
    };
}

/// What there is to do, counted before anything is written. The rows are needed
/// for the conversion anyway.
pub const Work = struct {
    /// Bytes of the new file, plus a quarter.
    needed: u64,
    /// In units of the time that reading a row of the history takes.
    convert: u64,
    check: u64,

    fn of(src: *Tx) !Work {
        var bytes: u64 = 0;
        var rows: u64 = 0;
        inline for (copied ++ &[_]type{ model.UserTotalsTable, model.Anomalies }) |T| {
            for (0..T.indexes.len + 1) |part| {
                const all = try count(src, &.{ T.primary_prefix[0], T.primary_prefix[1], @intCast(part) });
                bytes += all.bytes;
                if (part == 0) rows += all.rows;
            }
        }
        // Row and index entries, from the sizes in docs/storage.md.
        inline for (.{
            .{ format1.UserTorrentTotalsTable, 120 },
            .{ format1.Sessions, 170 },
            .{ format1.Snatches, 170 },
            .{ format1.BonusLedger, 130 },
            .{ format1.IpHistoryTable, 60 },
        }) |table_and_size| {
            const all = try count(src, &table_and_size[0].primary_prefix);
            bytes += all.rows * table_and_size[1];
            rows += all.rows;
        }
        const seeding = try waitingRows(src);
        bytes += seeding * 12;
        return .{
            // Pages are not quite full.
            .needed = (bytes * 4 / 3) * 5 / 4 + (32 << 20),
            .convert = rows * row_units + seeding,
            .check = rows * 2,
        };
    }

    fn count(tx: *Tx, prefix: []const u8) !struct { rows: u64, bytes: u64 } {
        var cursor = try tx.txn.cursor(tx.dbi);
        defer cursor.close();
        var rows: u64 = 0;
        var bytes: u64 = 0;
        var entry = try cursor.seek(prefix);
        while (entry) |found| : (entry = try cursor.next()) {
            if (!std.mem.startsWith(u8, found.key, prefix)) break;
            rows += 1;
            bytes += found.key.len + found.value.len + entry_overhead;
        }
        return .{ .rows = rows, .bytes = bytes };
    }

    /// At most as many rows of the history can wait for their points. They are
    /// too many to count, but they are numbered.
    fn waitingRows(tx: *Tx) !u64 {
        const policy = try readKey(format1.BonusPolicies, tx, .{@as(i64, 1)}) orelse return 0;
        if (!policy.enabled) return 0;
        const T = format1.Ledger;
        var cursor = try tx.txn.cursor(tx.dbi);
        defer cursor.close();
        const from = try T.keyFor(.{policy.accrue_after_ledger_id +| 1});
        const first = try cursor.seek(from.bytes()) orelse return 0;
        if (!std.mem.startsWith(u8, first.key, &T.primary_prefix)) return 0;
        const first_id = try format1.keyNumber(first.key, 0);
        const end = try codec.prefixEnd(&T.primary_prefix);
        const last = (if (try cursor.seek(end.bytes()) != null) try cursor.prev() else try cursor.last()) orelse return 0;
        return @intCast(@max(try format1.keyNumber(last.key, 0) -| first_id +| 1, 0));
    }

    const entry_overhead = 12;
    const row_units = 4;
};

// ------------------------------------------------------------------- build

const Damage = struct { left_out: u64 = 0, restored: u64 = 0 };

/// For tests: stops the way a crash would, with the file left behind.
const Interruption = enum { early, late, unmarked };

fn build(
    io: std.Io,
    allocator: std.mem.Allocator,
    source: *Store,
    names: Names,
    state: State,
    work: Work,
    listener: Listener,
    interruption: ?Interruption,
) !Damage {
    var target = try Store.createForUpgrade(allocator, names.new);
    defer target.close();
    var src = try source.read();
    defer src.deinit();
    {
        var tx = try target.write();
        defer tx.deinit();
        try store_mod.writeFormat(&tx, state.created_at);
        try putMark(&tx, mark_key, false, state);
        try tx.commit();
    }
    if (interruption == .early) return error.Interrupted;
    var meter: Meter = .init(io, listener, work);
    var damage: Damage = undefined;
    {
        var converter: Converter = .{
            .allocator = allocator,
            .src = &src,
            .target = &target,
            .tx = try target.write(),
            .meter = &meter,
        };
        defer converter.tx.deinit();
        try converter.all();
        if (interruption == .late) return error.Interrupted;
        try converter.audit(std.Io.Clock.real.now(io).toSeconds(), names);
        try converter.tx.commit();
        damage = converter.damage;
    }
    // Reads back what is really in the file, not what was meant to be.
    try target.sync();
    try verify(&src, &target, &meter);
    if (interruption == .unmarked) return error.Interrupted;
    {
        var tx = try target.write();
        defer tx.deinit();
        try putMark(&tx, mark_key, true, state);
        try tx.commit();
    }
    try target.sync();
    return damage;
}

pub const Meter = struct {
    io: std.Io,
    listener: Listener,
    began: std.Io.Timestamp,
    last: std.Io.Timestamp,
    phase: Phase = .convert,
    /// As in `Work`.
    work: Work,
    done: u64 = 0,
    since_look: u64 = 0,

    pub fn init(io: std.Io, listener: Listener, work: Work) Meter {
        const now = std.Io.Clock.awake.now(io);
        return .{ .io = io, .listener = listener, .began = now, .last = now, .work = work };
    }

    /// Part of `Table.verifyWith`, too.
    pub fn tick(self: *Meter, units: u64) !void {
        self.done += units;
        self.since_look += @max(units, 1);
        if (self.since_look < 1024) return;
        self.since_look = 0;
        const now = std.Io.Clock.awake.now(self.io);
        if (self.last.durationTo(now).toSeconds() < 5) return;
        self.last = now;
        const elapsed: u64 = @intCast(@max(1, self.began.durationTo(now).toSeconds()));
        const total = self.work.convert + self.work.check + 1;
        // The amount can be too low. Never say that it is done before it is.
        const done = @min(self.done, total / 100 * 99 + 1);
        self.listener.progress(self.listener.context, .{
            .phase = self.phase,
            .percent = @intCast(done * 100 / total),
            .seconds_left = if (done < total / 50) null else std.math.cast(u64, @as(u128, elapsed) * (total - done) / done),
        });
    }

    pub fn check(self: *Meter) void {
        self.phase = .verify;
        self.done = self.work.convert;
    }
};

const Converter = struct {
    allocator: std.mem.Allocator,
    src: *Tx,
    target: *Store,
    /// Committed and started again now and then, so that it stays small.
    tx: Tx,
    meter: *Meter,
    uncommitted: usize = 0,
    damage: Damage = .{},

    const rows_per_commit = 50_000;

    fn all(self: *Converter) !void {
        inline for (copied) |T| try self.copy(T);
        const policy = try self.bonusPolicy();
        try self.userTotals();
        try self.accounts(policy);
        try self.anomalies();
        try self.addresses();
        try self.bonusLedger();
        if (policy.enabled and policy.micropoints_per_seed_hour != 0) try self.seeding(policy);
        // Numbers are never used twice, not even those of rows that are gone.
        inline for (copied ++ &[_]type{ model.UserTotalsTable, model.Anomalies }) |T| try self.keepSequence(T, T);
        try self.keepSequence(format1.Sessions, model.Clients);
        try self.keepSequence(format1.Snatches, model.Snatches);
        try self.keepSequence(format1.BonusLedger, model.BonusLedger);
    }

    fn keepSequence(self: *Converter, comptime From: type, comptime To: type) !void {
        if (!From.auto_id) return;
        const raw = try self.src.getRaw(&table.sequenceKey(From.sequence)) orelse return;
        if (raw.len != 8) return error.UpgradeSourceDamaged;
        try table.bumpSequence(&self.tx, To.sequence, std.mem.readInt(i64, raw[0..8], .little));
    }

    /// After `rows` of the old file are done, when none is needed any more.
    fn step(self: *Converter, rows: usize) !void {
        self.src.releaseRows();
        self.tx.releaseRows();
        self.uncommitted += rows;
        if (self.uncommitted >= rows_per_commit) {
            try self.tx.commit();
            self.tx.deinit();
            self.tx = try self.target.write();
            self.uncommitted = 0;
        }
        try self.meter.tick(rows * Work.row_units);
    }

    fn leaveOut(self: *Converter, rows: u64) void {
        self.damage.left_out += rows;
    }

    fn copy(self: *Converter, comptime T: type) !void {
        var rows = try T.scan(self.src, .{}, .{});
        defer rows.deinit();
        while (try rows.nextEntry()) |entry| {
            const row = try read(T, self.src, entry.value);
            const good = if (row) |value| try self.insert(T, value) else false;
            if (!good) {
                if (comptime isEssential(T)) return error.UpgradeSourceDamaged;
                self.leaveOut(1);
            }
            try self.step(1);
        }
    }

    /// False if the row does not fit in, which only damage can cause.
    fn insert(self: *Converter, comptime T: type, row: T.Row) !bool {
        _ = T.insert(&self.tx, row) catch |err| switch (@as(anyerror, err)) {
            error.ConstraintViolation, error.UniqueViolation, error.DuplicateKey, error.InvalidKey, error.KeyTooLong => return false,
            else => return err,
        };
        return true;
    }

    fn bonusPolicy(self: *Converter) !format1.BonusPolicy {
        const old = try readKey(format1.BonusPolicies, self.src, .{@as(i64, 1)}) orelse return error.UpgradeSourceDamaged;
        var new: model.BonusPolicy = .{ .updated_at = 0 };
        inline for (@typeInfo(model.BonusPolicy).@"struct".field_names) |name| @field(new, name) = @field(old, name);
        if (!try self.insert(model.BonusPolicies, new)) return error.UpgradeSourceDamaged;
        return old;
    }

    fn userTotals(self: *Converter) !void {
        const T = model.UserTotalsTable;
        var rows = try T.scan(self.src, .{}, .{});
        defer rows.deinit();
        while (try rows.nextEntry()) |entry| {
            const user_id = format1.keyNumber(entry.key, 0) catch 0;
            if (try read(T, self.src, entry.value)) |row| {
                if (!try self.insert(T, row)) self.leaveOut(1);
            } else if (user_id > 0) {
                var totals: model.UserTotals = .{ .user_id = user_id, .updated_at = 0 };
                try self.addHistory(&totals);
                var points = try format1.BonusLedger.scanIndex(self.src, 1, .{user_id}, .{});
                defer points.deinit();
                while (try points.nextEntry()) |point| {
                    const row = try readIndexed(format1.BonusLedger, self.src, point.value) orelse continue;
                    totals.bonus_micropoints +|= row.micropoints_delta;
                    totals.credited_uploaded +|= row.upload_credit_delta;
                    self.src.releaseRows();
                }
                if (try self.insert(T, totals)) self.damage.restored += 1 else self.leaveOut(1);
            } else self.leaveOut(1);
            try self.step(1);
        }
    }

    /// Adds what the history and the adjustments say. `totals` are those of a
    /// user, or of a user on a torrent.
    fn addHistory(self: *Converter, totals: anytype) !void {
        const narrow = comptime @hasField(@TypeOf(totals.*), "torrent_id");
        const prefix = if (narrow) .{ totals.user_id, totals.torrent_id } else .{totals.user_id};
        const at = if (narrow) &totals.last_activity_at else &totals.updated_at;
        var history = try format1.Ledger.scanIndex(self.src, 3, prefix, .{});
        defer history.deinit();
        while (try history.nextEntry()) |entry| {
            const row = try readIndexed(format1.Ledger, self.src, entry.value) orelse continue;
            totals.raw_uploaded +|= row.raw_upload_delta;
            totals.raw_downloaded +|= row.raw_download_delta;
            totals.credited_uploaded +|= row.credited_upload_delta;
            totals.charged_downloaded +|= row.charged_download_delta;
            totals.seed_seconds +|= row.seed_seconds_delta;
            at.* = @max(at.*, row.observed_at);
            self.src.releaseRows();
        }
        // Until 0.3.2 the history misses completions reported by `stopped`.
        var completions = try format1.Snatches.scanIndex(self.src, 1, prefix, .{});
        defer completions.deinit();
        while (try completions.nextEntry()) |_| totals.snatches += 1;
        const adjusted = if (narrow) .{ totals.user_id, @as(?i64, totals.torrent_id) } else prefix;
        var adjustments = try model.ManualAdjustments.scanIndex(self.src, 0, adjusted, .{});
        defer adjustments.deinit();
        while (try adjustments.nextEntry()) |entry| {
            const row = try readIndexed(model.ManualAdjustments, self.src, entry.value) orelse continue;
            totals.credited_uploaded +|= row.upload_credit_delta;
            totals.charged_downloaded +|= row.download_charge_delta;
            self.src.releaseRows();
        }
    }

    /// Totals, clients and completions, user by user and torrent by torrent.
    /// The old tables have the same order, so they are read side by side.
    fn accounts(self: *Converter, policy: format1.BonusPolicy) !void {
        var totals = try Stream.init(try format1.UserTorrentTotalsTable.scan(self.src, .{}, .{}));
        defer totals.rows.deinit();
        var sessions = try Stream.init(try format1.Sessions.scanIndex(self.src, 2, .{}, .{}));
        defer sessions.rows.deinit();
        var completions = try Stream.init(try format1.Snatches.scanIndex(self.src, 1, .{}, .{}));
        defer completions.rows.deinit();
        var progress = try Stream.init(try format1.BonusAccrualStates.scan(self.src, .{}, .{}));
        defer progress.rows.deinit();
        var arena: std.heap.ArenaAllocator = .init(self.allocator);
        defer arena.deinit();
        var seen_sessions: u64 = 0;
        var seen_completions: u64 = 0;
        while (true) {
            var next: ?Pair = null;
            inline for (.{ &totals, &sessions, &completions, &progress }) |stream| if (stream.head) |head| {
                if (next == null or head.pair.before(next.?)) next = head.pair;
            };
            const pair = next orelse break;
            _ = arena.reset(.retain_capacity);
            var rows: usize = 0;

            var row: ?model.UserTorrentTotals = null;
            var had_totals = false;
            while (totals.take(pair)) |entry| : (try totals.advance()) {
                had_totals = true;
                rows += 1;
                if (try read(format1.UserTorrentTotalsTable, self.src, entry.value)) |old| row = .{
                    .user_id = pair.user_id,
                    .torrent_id = pair.torrent_id,
                    .raw_uploaded = old.raw_uploaded,
                    .raw_downloaded = old.raw_downloaded,
                    .credited_uploaded = old.credited_uploaded,
                    .charged_downloaded = old.charged_downloaded,
                    .seed_seconds = old.seed_seconds,
                    .snatches = old.snatches,
                    .last_activity_at = @max(old.last_activity_at, 0),
                };
            }
            if (row == null) {
                row = .{ .user_id = pair.user_id, .torrent_id = pair.torrent_id, .last_activity_at = 0 };
                try self.addHistory(&row.?);
                if (had_totals) self.damage.restored += 1;
            }
            while (progress.take(pair)) |entry| : (try progress.advance()) {
                const old = try read(format1.BonusAccrualStates, self.src, entry.value) orelse {
                    self.leaveOut(1);
                    continue;
                };
                row.?.bonus = .{
                    .generation = policy.generation,
                    .eligible_seed_seconds = old.eligible_seed_seconds,
                    .pending_numerator = old.pending_numerator,
                    .remainder_numerator = old.remainder_numerator,
                    .qualified = old.qualified,
                };
            }

            // Numbered in the order of the old numbers.
            var finished: std.ArrayList(model.Snatch) = .empty;
            while (completions.take(pair)) |entry| : (try completions.advance()) {
                rows += 1;
                seen_completions += 1;
                const old = try readIndexed(format1.Snatches, self.src, entry.value) orelse {
                    self.leaveOut(1);
                    continue;
                };
                var new: model.Snatch = undefined;
                inline for (@typeInfo(format1.Snatch).@"struct".field_names) |name| @field(new, name) = @field(old, name);
                new.number = @intCast(finished.items.len + 1);
                try finished.append(arena.allocator(), new);
            }
            row.?.last_completion = @intCast(finished.items.len);

            var clients: std.ArrayList(model.Client) = .empty;
            while (sessions.take(pair)) |first| {
                const fingerprint = try fingerprintOf(first.key);
                // In the order in which they were last seen.
                var numbers: std.ArrayList([]const u8) = .empty;
                while (sessions.take(pair)) |entry| : (try sessions.advance()) {
                    if (!std.mem.eql(u8, &try fingerprintOf(entry.key), &fingerprint)) break;
                    try numbers.append(arena.allocator(), entry.value);
                }
                rows += numbers.items.len;
                seen_sessions += numbers.items.len;
                if (try self.client(arena.allocator(), pair, fingerprint, numbers.items, finished.items)) |new|
                    try clients.append(arena.allocator(), new);
            }
            for (clients.items) |new| {
                for (new.keys) |key| row.?.last_activity_at = @max(row.?.last_activity_at, key.last_seen_at);
            }
            if (!try self.insert(model.UserTorrentTotalsTable, row.?)) return error.UpgradeSourceDamaged;
            for (clients.items) |new| if (!try self.insert(model.Clients, new)) self.leaveOut(1);
            for (finished.items) |new| if (!try self.insert(model.Snatches, new)) self.leaveOut(1);
            try self.step(@max(rows, 1));
        }
        // Rows that no index names were not seen.
        self.leaveOut(try format1.Sessions.count(self.src) -| seen_sessions);
        self.leaveOut(try format1.Snatches.count(self.src) -| seen_completions);
    }

    /// One client from its sessions, one per announce key, the one seen last at
    /// the end. Points its completions to it.
    fn client(
        self: *Converter,
        arena: std.mem.Allocator,
        pair: Pair,
        fingerprint: [16]u8,
        numbers: []const []const u8,
        completions: []model.Snatch,
    ) !?model.Client {
        var new: model.Client = .{
            .user_id = pair.user_id,
            .torrent_id = pair.torrent_id,
            .peer_fingerprint = fingerprint,
            .keys = &.{},
        };
        var keys: std.ArrayList(model.ClientKey) = .empty;
        var former: std.ArrayList(model.FormerKey) = .empty;
        var i = numbers.len;
        while (i != 0) {
            i -= 1;
            const id = try format1.number(numbers[i]);
            new.id = @max(new.id, id);
            for (completions) |*completion| if (completion.session_id == id) {
                new.completion = @max(new.completion, completion.number);
            };
            if (former.items.len == maximum_former_keys) continue;
            const old = try readIndexed(format1.Sessions, self.src, numbers[i]) orelse {
                self.leaveOut(1);
                continue;
            };
            const key: model.ClientKey = .{
                .announce_key = @intCast(old.announce_key),
                .first_seen_at = @max(old.first_seen_at, 0),
                .last_seen_at = @max(old.last_seen_at, 0),
                .process_epoch = @intCast(old.process_epoch),
                .session_incarnation = @intCast(old.session_incarnation),
                .last_sequence = @intCast(old.last_sequence),
                .counter_epoch = @intCast(old.counter_epoch),
                .last_uploaded = @intCast(old.last_uploaded),
                .last_downloaded = @intCast(old.last_downloaded),
                .last_left = @intCast(old.last_left),
                .last_monotonic_seconds = @intCast(old.last_monotonic_seconds),
                .epoch_downloaded = @intCast(old.epoch_downloaded),
                .completed_in_epoch = old.completed_in_epoch,
                .stopped = old.state == .stopped,
            };
            const known = for (keys.items) |other| {
                if (other.announce_key == key.announce_key) break true;
            } else false;
            if (known) continue;
            if (keys.items.len < model.Client.maximum_keys)
                try keys.append(arena, key)
            else
                try former.append(arena, .{ .announce_key = key.announce_key, .last_seen_at = key.last_seen_at });
        }
        for (completions) |*completion| for (numbers) |number| {
            if (completion.session_id != try format1.number(number)) continue;
            completion.session_id = new.id;
            break;
        };
        if (keys.items.len == 0) return null;
        std.mem.reverse(model.FormerKey, former.items);
        new.keys = keys.items;
        new.former_keys = former.items;
        return new;
    }

    /// As many as the key-change check can ask for in practice. The first new
    /// key drops those that it does not need.
    const maximum_former_keys = 64;

    /// Cases name the session, and several sessions are one now.
    fn anomalies(self: *Converter) !void {
        const T = model.Anomalies;
        var rows = try T.scan(self.src, .{}, .{});
        defer rows.deinit();
        while (try rows.nextEntry()) |entry| {
            var good = false;
            if (try read(T, self.src, entry.value)) |old| {
                var row = old;
                if (old.session_id) |id| if (try readKey(format1.Sessions, self.src, .{id})) |session| {
                    if (try model.Clients.get(&self.tx, .{ session.user_id, session.torrent_id, session.peer_fingerprint })) |found|
                        row.session_id = found.id;
                };
                good = try self.insert(T, row);
            }
            if (!good) self.leaveOut(1);
            try self.step(1);
        }
    }

    /// One row per passkey and address instead of one per session and address.
    fn addresses(self: *Converter) !void {
        const Key = struct { user_id: i64, credential_id: i64, fingerprint: [16]u8 };
        const Seen = struct { family: u8, first: i64, last: i64 };
        var part: std.AutoArrayHashMapUnmanaged(Key, Seen) = .empty;
        defer part.deinit(self.allocator);
        var rows = try format1.IpHistoryTable.scan(self.src, .{}, .{});
        defer rows.deinit();
        var more = true;
        while (more) {
            const entry = try rows.nextEntry();
            more = entry != null;
            if (entry) |found| {
                if (try read(format1.IpHistoryTable, self.src, found.value)) |old| if (old.credential_id) |credential_id| {
                    const slot = try part.getOrPut(self.allocator, .{ .user_id = old.user_id, .credential_id = credential_id, .fingerprint = old.address_fingerprint });
                    const first = @max(old.first_seen_at, 0);
                    const last = @max(old.last_seen_at, 0);
                    if (slot.found_existing) {
                        slot.value_ptr.first = @min(slot.value_ptr.first, first);
                        slot.value_ptr.last = @max(slot.value_ptr.last, last);
                    } else slot.value_ptr.* = .{ .family = @intCast(old.family), .first = first, .last = last };
                } else {} else self.leaveOut(1);
                self.src.releaseRows();
                try self.meter.tick(Work.row_units);
            }
            if (more and part.count() < rows_per_commit) continue;
            const Order = struct {
                keys: []const Key,
                pub fn lessThan(order: @This(), a: usize, b: usize) bool {
                    const x = order.keys[a];
                    const y = order.keys[b];
                    if (x.user_id != y.user_id) return x.user_id < y.user_id;
                    if (x.credential_id != y.credential_id) return x.credential_id < y.credential_id;
                    return std.mem.lessThan(u8, &x.fingerprint, &y.fingerprint);
                }
            };
            part.sortUnstable(Order{ .keys = part.keys() });
            for (part.keys(), part.values()) |key, seen| {
                var row: model.SourceAddress = .{
                    .user_id = key.user_id,
                    .credential_id = key.credential_id,
                    .address_fingerprint = key.fingerprint,
                    .family = seen.family,
                    .first_seen_at = seen.first,
                    .last_seen_at = seen.last,
                };
                if (try model.SourceAddresses.get(&self.tx, .{ key.user_id, key.credential_id, key.fingerprint })) |stored| {
                    row.first_seen_at = @min(row.first_seen_at, stored.first_seen_at);
                    row.last_seen_at = @max(row.last_seen_at, stored.last_seen_at);
                    try model.SourceAddresses.replace(&self.tx, stored, row);
                } else if (!try self.insert(model.SourceAddresses, row)) self.leaveOut(1);
                self.tx.releaseRows();
            }
            const written = part.count();
            part.clearRetainingCapacity();
            self.uncommitted += written;
            try self.step(0);
        }
    }

    /// The automatic points of a user and day become one entry. Those of
    /// administrators and redemptions stay as they are.
    fn bonusLedger(self: *Converter) !void {
        var seen: u64 = 0;
        var day: ?model.BonusLedgerEntry = null;
        var rows = try format1.BonusLedger.scanIndex(self.src, 1, .{}, .{});
        defer rows.deinit();
        while (try rows.nextEntry()) |entry| {
            seen += 1;
            const old = try readIndexed(format1.BonusLedger, self.src, entry.value) orelse {
                self.leaveOut(1);
                try self.step(1);
                continue;
            };
            var row: model.BonusLedgerEntry = .{
                .id = old.id,
                .user_id = old.user_id,
                .occurred_at = old.occurred_at,
                .kind = old.kind,
                .micropoints_delta = old.micropoints_delta,
                .upload_credit_delta = old.upload_credit_delta,
                .admin_id = old.admin_id,
                .reason = old.reason,
            };
            if (old.source_ledger_id != null and std.mem.eql(u8, old.kind, "accrual")) {
                row.kind = "accrual";
                row.reason = "automatic seed-time accrual";
                row.accrual_day = @divFloor(old.occurred_at, 86_400);
                if (day) |sum| if (sum.user_id == row.user_id and sum.accrual_day.? == row.accrual_day.?) {
                    row.micropoints_delta +|= sum.micropoints_delta;
                    row.upload_credit_delta +|= sum.upload_credit_delta;
                    row.id = @max(row.id, sum.id);
                    day = null;
                };
                if (day) |sum| if (!try self.insert(model.BonusLedger, sum)) self.leaveOut(1);
                day = row;
            } else if (!try self.insert(model.BonusLedger, row)) self.leaveOut(1);
            try self.step(1);
        }
        if (day) |sum| if (!try self.insert(model.BonusLedger, sum)) self.leaveOut(1);
        self.leaveOut(try format1.BonusLedger.count(self.src) -| seen);
    }

    const Waiting = struct { user_id: i64, interval: model.SeedingInterval };

    /// Seeding that has not earned its points yet goes into the lists. What has
    /// may still count as another torrent seeded at the same time, so it goes
    /// there too, under an earlier policy, where it earns nothing.
    fn seeding(self: *Converter, policy: format1.BonusPolicy) !void {
        var part: std.ArrayList(Waiting) = .empty;
        defer part.deinit(self.allocator);
        var earliest: ?i64 = null;
        {
            var rows = try format1.Ledger.scanFrom(self.src, .{policy.accrue_after_ledger_id +| 1}, .{});
            defer rows.deinit();
            while (try rows.nextEntry()) |entry| {
                const old = try read(format1.Ledger, self.src, entry.value) orelse {
                    self.leaveOut(1);
                    continue;
                };
                if (waits(old) and !try format1.BonusAccrualSources.exists(self.src, .{old.id})) {
                    earliest = @min(earliest orelse old.observed_at, old.observed_at);
                    try part.append(self.allocator, .{ .user_id = old.user_id, .interval = intervalOf(old) });
                    if (part.items.len == rows_per_commit) try self.addIntervals(policy.generation, &part);
                }
                self.src.releaseRows();
                try self.meter.tick(1);
            }
        }
        try self.addIntervals(policy.generation, &part);
        const from = earliest orelse return;
        var rows = try format1.Ledger.scan(self.src, .{}, .{ .reverse = true });
        defer rows.deinit();
        while (try rows.nextEntry()) |entry| {
            const old = try read(format1.Ledger, self.src, entry.value) orelse continue;
            // Rows lie in the order in which they were saved, which is almost
            // the order of time.
            if (old.observed_at < from -| 3600) break;
            if (old.observed_at >= from and waits(old) and (old.id <= policy.accrue_after_ledger_id or
                try format1.BonusAccrualSources.exists(self.src, .{old.id})))
            {
                try part.append(self.allocator, .{ .user_id = old.user_id, .interval = intervalOf(old) });
                if (part.items.len == rows_per_commit) try self.addIntervals(policy.generation - 1, &part);
            }
            self.src.releaseRows();
            try self.meter.tick(0);
        }
        try self.addIntervals(policy.generation - 1, &part);
    }

    fn waits(row: format1.LedgerEntry) bool {
        return row.seed_seconds_delta > 0 and row.observed_at >= 0 and row.torrent_id > 0;
    }

    fn intervalOf(row: format1.LedgerEntry) model.SeedingInterval {
        return .{ .torrent_id = row.torrent_id, .ended_at = row.observed_at, .seconds = row.seed_seconds_delta };
    }

    fn addIntervals(self: *Converter, generation: i64, part: *std.ArrayList(Waiting)) !void {
        std.mem.sort(Waiting, part.items, {}, struct {
            fn lessThan(_: void, a: Waiting, b: Waiting) bool {
                return a.user_id < b.user_id;
            }
        }.lessThan);
        var start: usize = 0;
        while (start < part.items.len) {
            const user_id = part.items[start].user_id;
            var list: std.ArrayList(model.SeedingInterval) = .empty;
            while (start < part.items.len and part.items[start].user_id == user_id) : (start += 1)
                try list.append(self.tx.allocator(), part.items[start].interval);
            try bonus.append(&self.tx, user_id, generation, list.items);
            self.tx.releaseRows();
        }
        self.uncommitted += part.items.len;
        part.clearRetainingCapacity();
        try self.step(0);
    }

    fn audit(self: *Converter, now: i64, names: Names) !void {
        const detail = try std.json.Stringify.valueAlloc(self.tx.allocator(), .{
            .from_format = 1,
            .to_format = store_mod.current_format,
            .old_file = std.fs.path.basename(names.kept),
            .damaged_left_out = self.damage.left_out,
            .damaged_restored = self.damage.restored,
        }, .{});
        _ = try model.Audit.insert(&self.tx, .{
            .occurred_at = @max(now, 0),
            .operation = "database.upgrade",
            .target_type = "database",
            .success = true,
            .detail_json = detail,
        });
    }
};

const Pair = struct {
    user_id: i64,
    torrent_id: i64,

    fn before(a: Pair, b: Pair) bool {
        return if (a.user_id != b.user_id) a.user_id < b.user_id else a.torrent_id < b.torrent_id;
    }
};

/// The entries of a table or index whose keys start with user and torrent.
fn StreamOf(comptime Rows: type) type {
    return struct {
        rows: Rows,
        head: ?struct { pair: Pair, entry: mdbx.Entry } = null,

        const Self = @This();

        fn advance(self: *Self) !void {
            const entry = try self.rows.nextEntry() orelse {
                self.head = null;
                return;
            };
            self.head = .{ .entry = entry, .pair = .{
                .user_id = format1.keyNumber(entry.key, 0) catch return error.UpgradeSourceDamaged,
                .torrent_id = format1.keyNumber(entry.key, 1) catch return error.UpgradeSourceDamaged,
            } };
        }

        fn take(self: *const Self, pair: Pair) ?mdbx.Entry {
            const head = self.head orelse return null;
            return if (std.meta.eql(head.pair, pair)) head.entry else null;
        }
    };
}

const Stream = struct {
    fn init(rows: anytype) !StreamOf(@TypeOf(rows)) {
        var stream: StreamOf(@TypeOf(rows)) = .{ .rows = rows };
        errdefer stream.rows.deinit();
        try stream.advance();
        return stream;
    }
};

/// Of a key of the third session index.
fn fingerprintOf(key: []const u8) ![16]u8 {
    if (key.len < 3 + 16 + 16) return error.UpgradeSourceDamaged;
    return key[19..35].*;
}

fn isDamage(err: anyerror) bool {
    return err == error.CorruptRecord or err == error.CorruptIndex or err == error.ConstraintViolation;
}

/// Null if the record is damaged.
fn read(comptime T: type, tx: *Tx, value: []const u8) !?T.Row {
    const row = T.decode(tx, value) catch |err| return if (err == error.CorruptRecord) null else err;
    if (comptime @hasDecl(T.Row, "validate")) row.validate() catch return null;
    return row;
}

fn readKey(comptime T: type, tx: *Tx, key: anytype) !?T.Row {
    const encoded = try T.keyFor(key);
    return read(T, tx, try tx.getRaw(encoded.bytes()) orelse return null);
}

/// `reference` is the value of an index entry: the primary key without prefix.
fn readIndexed(comptime T: type, tx: *Tx, reference: []const u8) !?T.Row {
    var key: codec.Key = .{};
    try key.raw(&T.primary_prefix);
    try key.raw(reference);
    return read(T, tx, try tx.getRaw(key.bytes()) orelse return null);
}

// ------------------------------------------------------------------- check

/// Reads the whole new file and compares every account with the old one.
fn verify(src: *Tx, target: *Store, meter: *Meter) !void {
    var tx = try target.read();
    defer tx.deinit();
    meter.check();
    inline for (model.all_tables) |T| _ = T.verifyWith(&tx, meter) catch |err|
        return if (isDamage(err)) error.UpgradeCheckFailed else err;

    var users = try model.UserTotalsTable.scan(src, .{}, .{});
    defer users.deinit();
    while (try users.nextEntry()) |entry| {
        const old = try read(model.UserTotalsTable, src, entry.value) orelse continue;
        const new = try model.UserTotalsTable.get(&tx, .{old.user_id}) orelse return error.UpgradeCheckFailed;
        if (!std.meta.eql(old, new)) return error.UpgradeCheckFailed;
        try meter.tick(1);
    }
    var torrents = try format1.UserTorrentTotalsTable.scan(src, .{}, .{});
    defer torrents.deinit();
    while (try torrents.nextEntry()) |entry| {
        const old = try read(format1.UserTorrentTotalsTable, src, entry.value) orelse continue;
        const new = try model.UserTorrentTotalsTable.get(&tx, .{ old.user_id, old.torrent_id }) orelse
            return error.UpgradeCheckFailed;
        inline for (.{ "raw_uploaded", "raw_downloaded", "credited_uploaded", "charged_downloaded", "seed_seconds", "snatches" }) |name|
            if (@field(old, name) != @field(new, name)) return error.UpgradeCheckFailed;
        src.releaseRows();
        tx.releaseRows();
        try meter.tick(1);
    }
}

// ----------------------------------------------------------------- testing

/// A database of format 1 in a folder of its own.
const Old = struct {
    directory: std.testing.TmpDir,
    names: Names,
    arena: std.heap.ArenaAllocator,

    const gpa = std.testing.allocator;
    const io = std.testing.io;

    fn init() !Old {
        var directory = std.testing.tmpDir(.{});
        errdefer directory.cleanup();
        var arena: std.heap.ArenaAllocator = .init(gpa);
        errdefer arena.deinit();
        const path = try std.fmt.allocPrint(arena.allocator(), ".zig-cache/tmp/{s}/t.db", .{&directory.sub_path});
        var old: Old = .{ .directory = directory, .names = undefined, .arena = arena };
        old.names = (try Names.init(io, old.arena.allocator(), path)).?;
        var store = try Store.createForUpgrade(gpa, path);
        defer store.close();
        var tx = try store.write();
        defer tx.deinit();
        try store_mod.writeFormat(&tx, 77);
        try tx.putRaw(&.{ 0, 0, 'v' }, &.{ 1, 0, 0, 0 });
        try fill(&tx);
        try tx.commit();
        try store.sync();
        return old;
    }

    fn deinit(self: *Old) void {
        self.arena.deinit();
        self.directory.cleanup();
    }

    fn digest(self: *Old, path: []const u8) ![32]u8 {
        const bytes = try std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .unlimited);
        defer gpa.free(bytes);
        _ = self;
        var result: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(bytes, &result, .{});
        return result;
    }

    fn change(self: *Old, comptime edit: fn (*Tx) anyerror!void) !void {
        var store = try Store.openForTest(gpa, self.names.database);
        defer store.close();
        var tx = try store.write();
        defer tx.deinit();
        try edit(&tx);
        try tx.commit();
    }

    fn upgrade(self: *Old) !Outcome {
        return run(io, gpa, self.names.database, .{});
    }

    /// Builds the new file up to `interruption`, as if the process died there.
    fn interrupt(self: *Old, interruption: ?Interruption) !void {
        var source = try Store.openSource(gpa, self.names.database);
        defer source.close();
        const work = work: {
            var tx = try source.read();
            defer tx.deinit();
            break :work try Work.of(&tx);
        };
        const result = build(io, gpa, &source, self.names, try State.of(&source), work, .{}, interruption);
        if (interruption == null) {
            _ = try result;
        } else try std.testing.expectError(error.Interrupted, result);
    }

    fn fingerprint(byte: u8) [16]u8 {
        return @splat(byte);
    }

    /// Two users and torrents. The first user has a client with eleven keys and
    /// two completions, and seeding that waits for its points.
    fn fill(tx: *Tx) !void {
        for (1..3) |i| {
            const id: i64 = @intCast(i);
            const name: [1]u8 = .{'a' + @as(u8, @intCast(i))};
            _ = try model.Users.insert(tx, .{ .name = &name, .created_at = 5 });
            _ = try model.Torrents.insert(tx, .{ .info_hash = @splat(@intCast(i)), .size_bytes = 1000, .access = .private, .created_at = 1, .updated_at = 1 });
            _ = try model.UserTotalsTable.insert(tx, .{ .user_id = id, .updated_at = 5 });
        }
        _ = try model.LimitPolicies.insert(tx, .{ .updated_at = 1 });
        _ = try model.AnomalyPolicies.insert(tx, .{ .updated_at = 1 });
        _ = try model.ResponsePolicies.insert(tx, .{ .updated_at = 1 });
        _ = try format1.BonusPolicies.insert(tx, .{ .enabled = true, .micropoints_per_seed_hour = 3600, .accrue_after_ledger_id = 1, .generation = 4, .updated_at = 1 });
        for (1..12) |i| {
            const key: i64 = @intCast(i);
            _ = try format1.Sessions.insert(tx, .{
                .process_epoch = 9,
                .private_session_tag = fingerprint(@intCast(i)),
                .user_id = 1,
                .torrent_id = 1,
                .peer_fingerprint = fingerprint(7),
                .announce_key = key,
                .counter_epoch = 3,
                .last_uploaded = key * 100,
                .first_seen_at = 1000 + key,
                .last_seen_at = 2000 + key,
                .state = if (i == 11) .stopped else .seeder,
            });
            _ = try format1.IpHistoryTable.insert(tx, .{
                .user_id = 1,
                .session_id = key,
                .family = 6,
                .address_fingerprint = fingerprint(1),
                .first_seen_at = 1000 + key,
                .last_seen_at = 2000 + key,
                .credential_id = 1,
            });
        }
        _ = try format1.UserTorrentTotalsTable.insert(tx, .{ .user_id = 1, .torrent_id = 1, .raw_uploaded = 1100, .credited_uploaded = 1100, .seed_seconds = 30, .snatches = 2, .last_activity_at = 2011 });
        for ([_]i64{ 2, 4 }) |session| _ = try format1.Snatches.insert(tx, .{ .user_id = 1, .torrent_id = 1, .session_id = session, .completed_at = 1500 + session, .downloaded_in_epoch = 10, .obligation_state = .open });
        _ = try format1.BonusAccrualStates.insert(tx, .{ .user_id = 1, .torrent_id = 1, .eligible_seed_seconds = 10, .remainder_numerator = 5, .qualified = true, .updated_at = 1 });
        // The first is from before the policy, the second has its points.
        for ([_]i64{ 1990, 2005, 2004, 2010 }, 0..) |at, i| _ = try format1.Ledger.insert(tx, .{
            .observed_at = at,
            .committed_at = at,
            .user_id = 1,
            .torrent_id = 1,
            .session_id = 1,
            .kind = "update",
            .raw_upload_delta = 275,
            .credited_upload_delta = 275,
            .seed_seconds_delta = if (i == 0) 0 else 10,
            .source_observation_id = fingerprint(@intCast(i)),
            .policy_generation = 0,
        });
        _ = try format1.BonusAccrualSources.insert(tx, .{ .source_ledger_id = 2, .user_id = 1, .torrent_id = 1, .source_seed_seconds = 10, .eligible = true, .micropoints_awarded = 10, .policy_generation = 4, .processed_at = 1 });
        for ([_]i64{ 100, 200, 90_000 }, 2..) |at, source|
            _ = try format1.BonusLedger.insert(tx, .{ .user_id = 1, .occurred_at = at, .kind = "accrual", .micropoints_delta = 10, .source_ledger_id = @intCast(source) });
        _ = try format1.BonusLedger.insert(tx, .{ .user_id = 1, .occurred_at = 150, .kind = "adjustment", .micropoints_delta = -5, .admin_id = 1, .reason = "test" });
        try model.UserTotalsTable.update(tx, .{ .user_id = 1, .raw_uploaded = 1100, .credited_uploaded = 1100, .seed_seconds = 30, .snatches = 2, .bonus_micropoints = 25, .updated_at = 2011 });
        for ([_]?i64{ 3, null, 99 }) |session| _ = try model.Anomalies.insert(tx, .{ .user_id = 1, .torrent_id = 1, .session_id = session, .kind = "counter_reset", .severity = 1, .evidence_json = "{}", .first_seen_at = 1, .last_seen_at = 2, .count = 1, .state = .open });
        // A completion that was deleted keeps its number.
        try table.bumpSequence(tx, format1.Snatches.sequence, 40);
    }

    /// The state after any successful upgrade of `fill`.
    fn expectNew(self: *Old) !void {
        const expect = std.testing.expectEqual;
        var store = try Store.open(gpa, self.names.database, false);
        defer store.close();
        try store.integrityCheck(gpa);
        var tx = try store.write();
        defer tx.deinit();
        try expect(@as(i64, 77), try store_mod.createdAt(&tx));
        const client = (try model.Clients.collect(&tx, .{}))[0];
        try expect(@as(u64, 1), try model.Clients.count(&tx));
        try expect(@as(i64, 11), client.id);
        try expect(@as(i64, 2), client.completion);
        try expect(@as(usize, 9), client.keys.len);
        try expect(@as(u32, 11), client.latest().announce_key);
        try expect(@as(u64, 1100), client.latest().last_uploaded);
        try expect(@as(u64, 3), client.latest().counter_epoch);
        try std.testing.expect(client.latest().stopped);
        try expect(@as(usize, 2), client.former_keys.len);
        try expect(@as(u32, 1), client.former_keys[0].announce_key);
        const totals = (try model.UserTorrentTotalsTable.get(&tx, .{ @as(i64, 1), @as(i64, 1) })).?;
        try expect(@as(i64, 1100), totals.credited_uploaded);
        try expect(@as(i64, 2), totals.last_completion);
        try expect(model.BonusProgress{ .generation = 4, .eligible_seed_seconds = 10, .remainder_numerator = 5, .qualified = true }, totals.bonus);
        const completions = try model.Snatches.collect(&tx, .{});
        try expect(@as(usize, 2), completions.len);
        for (completions, 1..) |completion, number| {
            try expect(@as(i64, @intCast(number)), completion.number);
            try expect(@as(i64, @intCast(number)), completion.id);
            try expect(@as(i64, 11), completion.session_id);
            try expect(model.ObligationState.open, completion.obligation_state);
        }
        const address = try model.SourceAddresses.collect(&tx, .{});
        try expect(@as(usize, 1), address.len);
        try expect(@as(i64, 1001), address[0].first_seen_at);
        try expect(@as(i64, 2011), address[0].last_seen_at);
        // Two waiting intervals, and one with points that still competes.
        const lists = try model.SeedingLists.collect(&tx, .{});
        try expect(@as(usize, 2), lists.len);
        try expect(@as(i64, 4), lists[0].policy_generation);
        try expect(@as(usize, 2), lists[0].intervals.len);
        try expect(@as(i64, 3), lists[1].policy_generation);
        try expect(@as(i64, 2005), lists[1].intervals[0].ended_at);
        const points = try model.BonusLedger.collect(&tx, .{});
        try expect(@as(usize, 3), points.len);
        try expect(@as(i64, 20), points[0].micropoints_delta);
        try expect(@as(?i64, 0), points[0].accrual_day);
        try expect(@as(?i64, 1), points[1].accrual_day);
        try std.testing.expectEqualStrings("adjustment", points[2].kind);
        const cases = try model.Anomalies.collect(&tx, .{});
        try expect(@as(?i64, 11), cases[0].session_id);
        try expect(@as(?i64, null), cases[1].session_id);
        try expect(@as(?i64, 99), cases[2].session_id);
        try expect(@as(i64, 41), try table.nextSequence(&tx, model.Snatches.sequence, 1));
        for ([_][]const u8{ self.names.new, self.names.new_lock, self.names.kept_lock }) |path|
            try std.testing.expect(!exists(io, path));
        try std.testing.expect(exists(io, self.names.kept));
    }
};

test "a database of 0.3 is converted and its file kept as it was" {
    var old = try Old.init();
    defer old.deinit();
    const before = try old.digest(old.names.database);
    try std.testing.expectError(error.SchemaUpgradeRequired, Store.open(Old.gpa, old.names.database, false));
    try std.testing.expectError(error.SchemaUpgradeRequired, Store.openExclusive(Old.gpa, old.names.database));
    try std.testing.expectEqual(before, try old.digest(old.names.database));
    try std.testing.expectEqual(Outcome.upgraded, try old.upgrade());
    try old.expectNew();
    try std.testing.expectEqual(before, try old.digest(old.names.kept));
    try std.testing.expectEqual(Outcome.none, try old.upgrade());
}

test "an upgrade goes on after an interruption at any stage" {
    const cwd = std.Io.Dir.cwd();
    for (0..6) |stage| {
        var old = try Old.init();
        defer old.deinit();
        const before = try old.digest(old.names.database);
        switch (stage) {
            0 => try cwd.writeFile(Old.io, .{ .sub_path = old.names.new, .data = "" }),
            1 => try old.interrupt(.early),
            2 => try old.interrupt(.late),
            3 => try old.interrupt(.unmarked),
            else => {
                try old.interrupt(null);
                if (stage == 5) try cwd.rename(old.names.database, cwd, old.names.kept, Old.io);
            },
        }
        try std.testing.expectEqual(Outcome.upgraded, try old.upgrade());
        try old.expectNew();
        try std.testing.expectEqual(before, try old.digest(old.names.kept));
    }
}

test "a finished new file is built again when the old one changed since" {
    var old = try Old.init();
    defer old.deinit();
    try old.interrupt(null);
    try old.change(struct {
        fn f(tx: *Tx) !void {
            _ = try model.Users.insert(tx, .{ .name = "late", .created_at = 6 });
        }
    }.f);
    try std.testing.expectEqual(Outcome.upgraded, try old.upgrade());
    try old.expectNew();
    var store = try Store.open(Old.gpa, old.names.database, true);
    defer store.close();
    var tx = try store.read();
    defer tx.deinit();
    try std.testing.expect(try model.Users.getUnique(&tx, 0, .{"late"}) != null);
}

test "files that are not ours stop the upgrade before anything changes" {
    const cwd = std.Io.Dir.cwd();
    var old = try Old.init();
    defer old.deinit();
    try cwd.writeFile(Old.io, .{ .sub_path = old.names.kept, .data = "mine" });
    try std.testing.expectError(error.UpgradeKeptFileExists, old.upgrade());
    try cwd.deleteFile(Old.io, old.names.kept);
    try cwd.copyFile(old.names.database, cwd, old.names.new, Old.io, .{});
    try std.testing.expectError(error.UpgradeFileInTheWay, old.upgrade());
    try std.testing.expect(exists(Old.io, old.names.new));
    // Nothing at all is there.
    try std.testing.expectEqual(Outcome.none, try run(Old.io, Old.gpa, ".zig-cache/tmp/none.db", .{}));
    try std.testing.expectEqual(Outcome.none, try run(Old.io, Old.gpa, "", .{}));
}

test "a link to the database stays a link" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    var old = try Old.init();
    defer old.deinit();
    try old.directory.dir.symLink(Old.io, "t.db", "link.db", .{});
    const link = try std.fmt.allocPrint(old.arena.allocator(), ".zig-cache/tmp/{s}/link.db", .{&old.directory.sub_path});
    try std.testing.expectEqual(Outcome.upgraded, try run(Old.io, Old.gpa, link, .{}));
    try old.expectNew();
}

fn damageRow(tx: *Tx, comptime T: type, key: anytype) !void {
    const encoded = try T.keyFor(key);
    try std.testing.expect(try tx.getRaw(encoded.bytes()) != null);
    try tx.putRaw(encoded.bytes(), &.{ 1, 2, 3 });
}

test "damaged records are left out or worked out again, never damaged accounts" {
    var old = try Old.init();
    defer old.deinit();
    try old.change(struct {
        fn f(tx: *Tx) !void {
            try damageRow(tx, model.UserTotalsTable, .{@as(i64, 1)});
            try damageRow(tx, format1.UserTorrentTotalsTable, .{ @as(i64, 1), @as(i64, 1) });
            try damageRow(tx, format1.Sessions, .{@as(i64, 11)});
            try damageRow(tx, format1.Snatches, .{@as(i64, 2)});
            try damageRow(tx, format1.IpHistoryTable, .{@as(i64, 1)});
            try damageRow(tx, model.Anomalies, .{@as(i64, 2)});
        }
    }.f);
    const Seen = struct {
        var finish: Finish = undefined;
        fn finished(_: ?*anyopaque, value: Finish) void {
            finish = value;
        }
    };
    _ = try run(Old.io, Old.gpa, old.names.database, .{ .finished = Seen.finished });
    try std.testing.expectEqual(@as(u64, 4), Seen.finish.left_out);
    try std.testing.expectEqual(@as(u64, 2), Seen.finish.restored);
    {
        var store = try Store.open(Old.gpa, old.names.database, true);
        defer store.close();
        try store.integrityCheck(Old.gpa);
        var tx = try store.read();
        defer tx.deinit();
        const user = (try model.UserTotalsTable.get(&tx, .{@as(i64, 1)})).?;
        try std.testing.expectEqual(@as(i64, 1100), user.credited_uploaded);
        try std.testing.expectEqual(@as(i64, 30), user.seed_seconds);
        try std.testing.expectEqual(@as(i64, 2), user.snatches);
        try std.testing.expectEqual(@as(i64, 25), user.bonus_micropoints);
        const torrent = (try model.UserTorrentTotalsTable.get(&tx, .{ @as(i64, 1), @as(i64, 1) })).?;
        try std.testing.expectEqual(@as(i64, 1100), torrent.raw_uploaded);
        const client = (try model.Clients.collect(&tx, .{}))[0];
        try std.testing.expectEqual(@as(u32, 10), client.latest().announce_key);
        try std.testing.expectEqual(@as(usize, 9), client.keys.len);
    }

    var other = try Old.init();
    defer other.deinit();
    try other.change(struct {
        fn f(tx: *Tx) !void {
            try damageRow(tx, model.Users, .{@as(i64, 2)});
        }
    }.f);
    const before = try other.digest(other.names.database);
    try std.testing.expectError(error.UpgradeSourceDamaged, other.upgrade());
    try std.testing.expectEqual(before, try other.digest(other.names.database));
    try std.testing.expect(!exists(Old.io, other.names.new));
    try std.testing.expect(!exists(Old.io, other.names.kept));
}
