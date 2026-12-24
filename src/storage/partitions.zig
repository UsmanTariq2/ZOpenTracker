//! The records of the users in many files, so that accounting can write to all
//! of them at the same time.
//!
//!   zopentracker.db      users, passkeys, torrents, rules, audit log and the
//!                        list of the other files
//!   zopentracker.db.p00  all records of the users 64, 128, 192 and so on
//!   zopentracker.db.p01  all records of the users 1, 65, 129 and so on
//!   ...
//!   zopentracker.db.p63
//!
//! A site has one file until its operator splits it (split.zig). The number of
//! files never changes afterwards. Whoever opens the main file must open the
//! others with `Set`, which refuses to go on without one of them.
const std = @import("std");
const store_mod = @import("store.zig");
const table = @import("table.zig");
const model = @import("model.zig");
const upgrade = @import("upgrade.zig");
const Store = store_mod.Store;
const Tx = store_mod.Tx;

pub const count = 64;

/// What moves out of the main file. Every row has a `user_id`.
pub const tables = .{
    model.UserTotalsTable, model.UserTorrentTotalsTable, model.Clients,
    model.Snatches,        model.BonusLedger,            model.SourceAddresses,
    model.SeedingLists,    model.ManualAdjustments,      model.HeldCredits,
};

pub fn numberOf(user_id: i64) u8 {
    return @intCast(@mod(user_id, count));
}

pub const suffix_length = ".p00".len;

pub fn suffix(number: u8) [suffix_length]u8 {
    return .{ '.', 'p', '0' + number / 10, '0' + number % 10 };
}

pub const batch_key = [_]u8{ 0, 0, 'b' };

/// In the main file: the last batch of a partition that left something there.
pub fn batchKey(number: u8) [batch_key.len + 1]u8 {
    return batch_key ++ [_]u8{number};
}

/// The number of the last batch in the file.
pub fn lastBatch(tx: *Tx) !u64 {
    return readNumber(tx, &batch_key);
}

pub fn readNumber(tx: *Tx, key: []const u8) !u64 {
    const raw = try tx.getRaw(key) orelse return 0;
    if (raw.len != 8) return error.CorruptRecord;
    return std.mem.readInt(u64, raw[0..8], .little);
}

/// Every file knows which site it belongs to and which one it is.
pub const Identity = struct {
    site: [16]u8,
    number: u8,
    /// Counts up when a file is replaced by a newer one, so that the old one is
    /// never taken for it. Always 1 so far.
    generation: u64,

    pub const main: u8 = 255;
    const key = [_]u8{ 0, 0, 'i' };

    pub fn put(self: Identity, tx: *Tx) !void {
        var raw: [25]u8 = undefined;
        raw[0..16].* = self.site;
        raw[16] = self.number;
        std.mem.writeInt(u64, raw[17..25], self.generation, .little);
        try tx.putRaw(&key, &raw);
    }

    pub fn get(tx: *Tx) !?Identity {
        const raw = try tx.getRaw(&key) orelse return null;
        if (raw.len != 25) return error.CorruptRecord;
        return .{ .site = raw[0..16].*, .number = raw[16], .generation = std.mem.readInt(u64, raw[17..25], .little) };
    }
};

/// The file that the last error of `Set.open` or `Set.check` in this thread is
/// about.
pub threadlocal var problem: ?u8 = null;

pub const Access = struct {
    read_only: bool = false,
    /// With `read_only`: nobody else has them open, and nobody can meanwhile.
    /// libmdbx reads a file on a network drive only so.
    exclusive: bool = false,
    /// Null keeps the bounds that the files have.
    maximum_size_gib: ?u32 = null,
};

/// All files with records of users. None when the main file has them.
pub const Set = struct {
    allocator: std.mem.Allocator,
    files: []Store = &.{},

    /// `path` is the one of `main`.
    ///
    /// error.PartitionMissing: a file is not there.
    /// error.PartitionForeign: it belongs to another site, or is another one.
    /// error.PartitionNewer: it knows users that the main file does not. One of
    /// the two was replaced alone.
    /// error.PartitionOlder: the main file knows a later batch of it.
    /// error.PartitionListDamaged: the main file does not say what it should.
    pub fn open(io: std.Io, allocator: std.mem.Allocator, main: *Store, path: []const u8, access: Access) !Set {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const names = try upgrade.Names.with(io, arena.allocator(), path, "", "") orelse return error.PartitionListDamaged;
        return openBeside(allocator, main, names.database, access);
    }

    /// `base` is the name that the others are made of. No link is followed.
    pub fn openBeside(allocator: std.mem.Allocator, main: *Store, base: []const u8, access: Access) !Set {
        problem = null;
        var tx = try main.read();
        defer tx.deinit();
        const list = try model.Partitions.collect(&tx, .{});
        if (list.len == 0) return .{ .allocator = allocator };
        const own = try Identity.get(&tx) orelse return error.PartitionListDamaged;
        if (list.len != count or own.number != Identity.main) return error.PartitionListDamaged;
        const newest_user = try table.lastNumber(&tx, model.Users.sequence);

        const files = try allocator.alloc(Store, count);
        errdefer allocator.free(files);
        var opened: usize = 0;
        errdefer for (files[0..opened]) |*file| file.close();
        for (files, list, 0..) |*file, entry, index| {
            const number: u8 = @intCast(index);
            if (entry.number != number or entry.location.len != 0) return error.PartitionListDamaged;
            errdefer problem = number;
            const name = try std.mem.concat(allocator, u8, &.{ base, &suffix(number) });
            defer allocator.free(name);
            file.* = Store.openPartition(allocator, name, if (!access.read_only) .write else if (access.exclusive) .exclusive_read else .read, access.maximum_size_gib) catch |err|
                return if (err == error.DatabaseNotFound) error.PartitionMissing else err;
            opened += 1;
            // No two files ever give the same number to a row.
            file.numbering = .{ .step = count, .offset = number };
            var part = try file.read();
            defer part.deinit();
            const identity = try Identity.get(&part) orelse return error.PartitionForeign;
            if (!std.meta.eql(identity, .{ .site = own.site, .number = number, .generation = std.math.cast(u64, entry.generation) orelse 0 }))
                return error.PartitionForeign;
            var users = try model.UserTotalsTable.scan(&part, .{}, .{ .reverse = true });
            defer users.deinit();
            if (try users.next()) |last| if (last.user_id > newest_user) return error.PartitionNewer;
            // A batch reaches the main file only after the partition.
            if (try lastBatch(&part) < try readNumber(&tx, &batchKey(number))) return error.PartitionOlder;
        }
        return .{ .allocator = allocator, .files = files };
    }

    pub fn close(self: *Set) void {
        for (self.files) |*file| file.close();
        self.allocator.free(self.files);
        self.* = undefined;
    }

    /// Every record can be read and is in the right file.
    pub fn check(self: *Set, main: *Store) !void {
        problem = null;
        if (self.files.len == 0) return;
        {
            var tx = try main.read();
            defer tx.deinit();
            inline for (tables) |T| {
                var rows = try T.scan(&tx, .{}, .{});
                defer rows.deinit();
                if (try rows.nextEntry() != null) return error.IntegrityCheckFailed;
            }
        }
        for (self.files, 0..) |*file, number| {
            errdefer problem = @intCast(number);
            try file.integrityCheck(self.allocator);
            var tx = try file.read();
            defer tx.deinit();
            inline for (tables) |T| {
                var rows = try T.scan(&tx, .{}, .{});
                defer rows.deinit();
                while (try rows.next()) |row| {
                    if (numberOf(row.user_id) != number) return error.IntegrityCheckFailed;
                    tx.releaseRows();
                }
            }
        }
    }

    pub fn size(self: *Set) !u64 {
        var total: u64 = 0;
        for (self.files) |*file| total += (try file.info()).file_size;
        return total;
    }
};

/// Files that are named like a partition and are none.
pub const Extra = struct { count: usize, first: []const u8 };

/// Looks beside the database for `.pNN` files above its own, which are `count`
/// or none. `path` is as for `Set.open`, and `first` is only the ending. Null
/// also if the folder cannot be read.
pub fn findExtra(io: std.Io, arena: std.mem.Allocator, path: []const u8, own: usize) !?Extra {
    const names = try upgrade.Names.with(io, arena, path, "", "") orelse return null;
    var folder = std.Io.Dir.cwd().openDir(io, std.fs.path.dirname(names.database) orelse ".", .{ .iterate = true }) catch return null;
    defer folder.close(io);
    const base = std.fs.path.basename(names.database);
    var result: Extra = .{ .count = 0, .first = "" };
    var entries = folder.iterate();
    while (entries.next(io) catch null) |entry| {
        if (!std.mem.startsWith(u8, entry.name, base)) continue;
        const end = entry.name[base.len..];
        if (end.len < suffix_length or !std.mem.startsWith(u8, end, ".p")) continue;
        if (std.mem.findNone(u8, end[2..], "0123456789") != null) continue;
        if (end.len == suffix_length and (std.fmt.parseInt(usize, end[2..], 10) catch continue) < own) continue;
        if (result.count == 0 or std.mem.lessThan(u8, end, result.first)) result.first = try arena.dupe(u8, end);
        result.count += 1;
    }
    return if (result.count == 0) null else result;
}

/// Read transactions on the files that one piece of work needs. Each starts
/// when it is first used.
pub const Readers = struct {
    set: ?*Set,
    /// The main file. It has the records of a site that is not split.
    main: *Tx,
    open: [count]?Tx = @splat(null),

    pub fn deinit(self: *Readers) void {
        for (&self.open) |*tx| if (tx.*) |*running| running.deinit();
        self.* = undefined;
    }

    pub fn files(self: *const Readers) usize {
        const set = self.set orelse return 1;
        return @max(set.files.len, 1);
    }

    /// Below `files`.
    pub fn at(self: *Readers, index: usize) !*Tx {
        if (self.files() == 1) return self.main;
        const slot = &self.open[index];
        if (slot.* == null) slot.* = try self.set.?.files[index].read();
        return &slot.*.?;
    }

    pub fn of(self: *Readers, user_id: i64) !*Tx {
        return self.at(if (self.files() == 1) 0 else numberOf(user_id));
    }

    pub fn releaseRows(self: *Readers) void {
        for (&self.open) |*tx| if (tx.*) |*running| running.releaseRows();
    }
};

/// Rows of all files with the highest `id` first, below `from`.
pub fn Newest(comptime T: type, comptime index: ?usize) type {
    return struct {
        const Self = @This();
        const Stream = struct { rows: T.Iterator, head: ?T.Row };

        streams: []Stream,

        /// The memory comes from the transactions of `readers`.
        pub fn init(readers: *Readers, from: i64) !Self {
            const streams = try readers.main.allocator().alloc(Stream, readers.files());
            var ready: usize = 0;
            errdefer for (streams[0..ready]) |*stream| stream.rows.deinit();
            for (streams, 0..) |*stream, number| {
                const tx = try readers.at(number);
                stream.rows = if (index) |i|
                    try T.scanIndexFrom(tx, i, .{}, .{from}, .{ .reverse = true })
                else
                    try T.scanFrom(tx, .{from}, .{ .reverse = true });
                ready += 1;
                stream.head = try stream.rows.next();
            }
            return .{ .streams = streams };
        }

        pub fn deinit(self: *Self) void {
            for (self.streams) |*stream| stream.rows.deinit();
        }

        pub fn next(self: *Self) !?T.Row {
            var best: ?*Stream = null;
            for (self.streams) |*stream| {
                const head = stream.head orelse continue;
                if (best == null or head.id > best.?.head.?.id) best = stream;
            }
            const stream = best orelse return null;
            const row = stream.head;
            stream.head = try stream.rows.next();
            return row;
        }
    };
}
