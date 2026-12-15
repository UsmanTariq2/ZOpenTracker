//! Typed tables over a single libmdbx key space.
//!
//! Every table owns a two byte space id. Its rows live under
//! `space ++ 0x00 ++ encode(primary key)` and each secondary index `i`
//! lives under `space ++ (i + 1) ++ encode(index fields) [++ encode(pk)]`
//! with the encoded primary key as the value. A unique index omits the
//! primary key suffix (so a second writer of the same values collides on the
//! key) unless one of the indexed values is null; like SQL, nulls never
//! collide.
//!
//! Row types declare:
//!   pub const space: u16
//!   pub const primary_key = .{ "field", ... }
//!   pub const auto_id = true;                   // optional, i64 `id` field
//!   pub const indexes = .{ .{ .fields = .{..}, .unique = bool }, ... };
//!   pub fn indexFilter(comptime i: usize, row: Self) bool // optional
//!   pub fn validate(row: Self) !void            // optional CHECK constraints
const std = @import("std");
const codec = @import("codec.zig");
const mdbx = @import("mdbx.zig");

pub const Error = error{
    UniqueViolation,
    DuplicateKey,
    RowNotFound,
    ConstraintViolation,
};

/// A transaction plus a scratch arena that owns every decoded row.
pub const Tx = struct {
    txn: mdbx.Txn,
    dbi: mdbx.Dbi,
    arena: std.heap.ArenaAllocator,
    active: bool = true,

    pub fn allocator(self: *Tx) std.mem.Allocator {
        return self.arena.allocator();
    }

    pub fn commit(self: *Tx) !void {
        if (!self.active) return error.TransactionFinished;
        self.active = false;
        try self.txn.commit();
    }

    pub fn abort(self: *Tx) void {
        if (!self.active) return;
        self.active = false;
        self.txn.abort();
    }

    /// Aborts if still active and frees the arena.
    pub fn deinit(self: *Tx) void {
        self.abort();
        self.arena.deinit();
        self.* = undefined;
    }

    pub fn getRaw(self: *Tx, key: []const u8) !?[]const u8 {
        return self.txn.get(self.dbi, key);
    }

    pub fn putRaw(self: *Tx, key: []const u8, value: []const u8) !void {
        try self.txn.put(self.dbi, key, value);
    }

    pub fn delRaw(self: *Tx, key: []const u8) !bool {
        return self.txn.del(self.dbi, key);
    }
};

fn spacePrefix(space: u16, sub: u8) [3]u8 {
    return .{ @intCast(space >> 8), @truncate(space), sub };
}

/// Meta space 0 holds sequences and store metadata.
pub fn sequenceKey(space: u16) [5]u8 {
    return .{ 0, 0, 's', @intCast(space >> 8), @truncate(space) };
}

pub fn nextSequence(tx: *Tx, space: u16, at_least: i64) !i64 {
    const key = sequenceKey(space);
    var current: i64 = 0;
    if (try tx.getRaw(&key)) |raw| {
        if (raw.len != 8) return error.CorruptRecord;
        current = std.mem.readInt(i64, raw[0..8], .little);
    }
    const next = @max(current + 1, at_least);
    var out: [8]u8 = undefined;
    std.mem.writeInt(i64, &out, next, .little);
    try tx.putRaw(&key, &out);
    return next;
}

fn bumpSequence(tx: *Tx, space: u16, value: i64) !void {
    const key = sequenceKey(space);
    var current: i64 = 0;
    if (try tx.getRaw(&key)) |raw| {
        if (raw.len != 8) return error.CorruptRecord;
        current = std.mem.readInt(i64, raw[0..8], .little);
    }
    if (value <= current) return;
    var out: [8]u8 = undefined;
    std.mem.writeInt(i64, &out, value, .little);
    try tx.putRaw(&key, &out);
}

fn hasDecl(comptime Row: type, comptime name: []const u8) bool {
    return @hasDecl(Row, name);
}

fn fieldIsNull(value: anytype) bool {
    return switch (@typeInfo(@TypeOf(value))) {
        .optional => value == null,
        else => false,
    };
}

pub fn Table(comptime RowType: type) type {
    return struct {
        pub const Row = RowType;
        pub const space: u16 = Row.space;
        pub const primary_key = Row.primary_key;
        pub const indexes = if (hasDecl(Row, "indexes")) Row.indexes else .{};
        pub const auto_id = hasDecl(Row, "auto_id") and Row.auto_id;
        pub const primary_prefix = spacePrefix(space, 0);

        const Self = @This();

        pub fn indexPrefix(comptime i: usize) [3]u8 {
            return spacePrefix(space, i + 1);
        }

        pub fn pkKey(row: Row) !codec.Key {
            var key: codec.Key = .{};
            try key.raw(&primary_prefix);
            inline for (primary_key) |name| try key.add(@field(row, name));
            return key;
        }

        /// `values` is a tuple matching `primary_key`.
        pub fn keyFor(values: anytype) !codec.Key {
            return codec.key(&primary_prefix, values);
        }

        fn indexKey(comptime i: usize, row: Row, pk: []const u8) !?codec.Key {
            const spec = indexes[i];
            if (comptime hasDecl(Row, "indexFilter")) {
                if (!Row.indexFilter(i, row)) return null;
            }
            var key: codec.Key = .{};
            try key.raw(&indexPrefix(i));
            var any_null = false;
            inline for (spec.fields) |name| {
                const value = @field(row, name);
                if (fieldIsNull(value)) any_null = true;
                try key.add(value);
            }
            const unique = @hasField(@TypeOf(spec), "unique") and spec.unique;
            if (!unique or any_null) try key.raw(pk[primary_prefix.len..]);
            return key;
        }

        fn validate(row: Row) !void {
            if (comptime hasDecl(Row, "validate")) {
                Row.validate(row) catch return error.ConstraintViolation;
            }
        }

        pub fn decode(tx: *Tx, bytes: []const u8) !Row {
            return codec.decode(Row, tx.allocator(), bytes);
        }

        pub fn getByKey(tx: *Tx, key: []const u8) !?Row {
            const raw = try tx.getRaw(key) orelse return null;
            return try decode(tx, raw);
        }

        pub fn get(tx: *Tx, pk: anytype) !?Row {
            const key = try keyFor(pk);
            return getByKey(tx, key.bytes());
        }

        pub fn exists(tx: *Tx, pk: anytype) !bool {
            const key = try keyFor(pk);
            return (try tx.getRaw(key.bytes())) != null;
        }

        /// Exact lookup through unique index `i`.
        pub fn getUnique(tx: *Tx, comptime i: usize, values: anytype) !?Row {
            const key = try codec.key(&indexPrefix(i), values);
            const pk = try tx.getRaw(key.bytes()) orelse return null;
            var pk_key: codec.Key = .{};
            try pk_key.raw(&primary_prefix);
            try pk_key.raw(pk);
            return getByKey(tx, pk_key.bytes());
        }

        /// Inserts `row`, assigning `id` when the table uses auto ids and
        /// `row.id == 0`. Returns the stored row.
        pub fn insert(tx: *Tx, input: Row) !Row {
            var row = input;
            if (auto_id) {
                if (row.id == 0)
                    row.id = try nextSequence(tx, space, 1)
                else
                    try bumpSequence(tx, space, row.id);
            }
            try validate(row);
            const pk = try pkKey(row);
            if ((try tx.getRaw(pk.bytes())) != null) return error.DuplicateKey;
            // Check every unique key before writing anything so a failed
            // insert leaves no partial index entries (statement atomicity).
            inline for (0..indexes.len) |i| {
                if (try indexKey(i, row, pk.bytes())) |key| {
                    if ((try tx.getRaw(key.bytes())) != null) return error.UniqueViolation;
                }
            }
            inline for (0..indexes.len) |i| {
                if (try indexKey(i, row, pk.bytes())) |key| {
                    tx.txn.insert(tx.dbi, key.bytes(), pk.bytes()[primary_prefix.len..]) catch |err| switch (err) {
                        error.KeyExists => return error.UniqueViolation,
                        else => return err,
                    };
                }
            }
            const encoded = try codec.encode(tx.allocator(), row);
            try tx.putRaw(pk.bytes(), encoded);
            return row;
        }

        /// Replaces the row with the same primary key, maintaining indexes.
        pub fn update(tx: *Tx, row: Row) !void {
            try validate(row);
            const pk = try pkKey(row);
            const old_raw = try tx.getRaw(pk.bytes()) orelse return error.RowNotFound;
            const old = try decode(tx, old_raw);
            inline for (0..indexes.len) |i| {
                const old_key = try indexKey(i, old, pk.bytes());
                if (try indexKey(i, row, pk.bytes())) |key| {
                    const unchanged = old_key != null and std.mem.eql(u8, old_key.?.bytes(), key.bytes());
                    if (!unchanged and (try tx.getRaw(key.bytes())) != null)
                        return error.UniqueViolation;
                }
            }
            inline for (0..indexes.len) |i| {
                const old_key = try indexKey(i, old, pk.bytes());
                const new_key = try indexKey(i, row, pk.bytes());
                const same = if (old_key != null and new_key != null)
                    std.mem.eql(u8, old_key.?.bytes(), new_key.?.bytes())
                else
                    old_key == null and new_key == null;
                if (!same) {
                    if (old_key) |key| _ = try tx.delRaw(key.bytes());
                    if (new_key) |key| {
                        tx.txn.insert(tx.dbi, key.bytes(), pk.bytes()[primary_prefix.len..]) catch |err| switch (err) {
                            error.KeyExists => return error.UniqueViolation,
                            else => return err,
                        };
                    }
                }
            }
            const encoded = try codec.encode(tx.allocator(), row);
            try tx.putRaw(pk.bytes(), encoded);
        }

        pub fn deleteRow(tx: *Tx, row: Row) !void {
            const pk = try pkKey(row);
            inline for (0..indexes.len) |i| {
                if (try indexKey(i, row, pk.bytes())) |key| _ = try tx.delRaw(key.bytes());
            }
            if (!try tx.delRaw(pk.bytes())) return error.RowNotFound;
        }

        /// Returns false when no row has the key.
        pub fn delete(tx: *Tx, pk: anytype) !bool {
            const row = try get(tx, pk) orelse return false;
            try deleteRow(tx, row);
            return true;
        }

        pub const Iterator = struct {
            tx: *Tx,
            cursor: mdbx.Cursor,
            prefix: codec.Key,
            /// Inclusive upper bound for forward scans / start for reverse.
            reverse: bool,
            index: ?usize,
            started: bool = false,
            start: codec.Key,

            pub fn deinit(self: *Iterator) void {
                self.cursor.close();
            }

            fn inPrefix(self: *const Iterator, key: []const u8) bool {
                return std.mem.startsWith(u8, key, self.prefix.bytes());
            }

            fn step(self: *Iterator) !?mdbx.Entry {
                if (!self.started) {
                    self.started = true;
                    if (!self.reverse) return self.cursor.seek(self.start.bytes());
                    // Reverse: position after the last key with the start
                    // bound as prefix, then step back.
                    const end = try codec.prefixEnd(self.start.bytes());
                    if (end.len == 0) return self.cursor.last();
                    if (try self.cursor.seek(end.bytes())) |_| return self.cursor.prev();
                    return self.cursor.last();
                }
                return if (self.reverse) self.cursor.prev() else self.cursor.next();
            }

            /// Next raw entry within the prefix.
            pub fn nextEntry(self: *Iterator) !?mdbx.Entry {
                const entry = try self.step() orelse return null;
                if (!self.inPrefix(entry.key)) return null;
                return entry;
            }

            pub fn next(self: *Iterator) !?Row {
                const entry = try self.nextEntry() orelse return null;
                if (self.index == null) return try decode(self.tx, entry.value);
                var pk_key: codec.Key = .{};
                try pk_key.raw(&primary_prefix);
                try pk_key.raw(entry.value);
                return try getByKey(self.tx, pk_key.bytes()) orelse error.CorruptIndex;
            }
        };

        pub const ScanOptions = struct {
            reverse: bool = false,
        };

        /// Iterates rows whose primary key starts with the tuple `prefix`
        /// (which may be empty `.{}`), in key order.
        pub fn scan(tx: *Tx, prefix: anytype, options: ScanOptions) !Iterator {
            const key = try codec.key(&primary_prefix, prefix);
            return .{
                .tx = tx,
                .cursor = try tx.txn.cursor(tx.dbi),
                .prefix = key,
                .start = key,
                .reverse = options.reverse,
                .index = null,
            };
        }

        /// Iterates rows in primary-key order starting at (or, reversed,
        /// at or before) the tuple `from`, within the whole table.
        pub fn scanFrom(tx: *Tx, from: anytype, options: ScanOptions) !Iterator {
            var prefix: codec.Key = .{};
            try prefix.raw(&primary_prefix);
            const start = try codec.key(&primary_prefix, from);
            return .{
                .tx = tx,
                .cursor = try tx.txn.cursor(tx.dbi),
                .prefix = prefix,
                .start = start,
                .reverse = options.reverse,
                .index = null,
            };
        }

        /// Iterates rows through index `i` whose indexed values start with
        /// the tuple `prefix`.
        pub fn scanIndex(tx: *Tx, comptime i: usize, prefix: anytype, options: ScanOptions) !Iterator {
            const key = try codec.key(&indexPrefix(i), prefix);
            return .{
                .tx = tx,
                .cursor = try tx.txn.cursor(tx.dbi),
                .prefix = key,
                .start = key,
                .reverse = options.reverse,
                .index = i,
            };
        }

        /// Index scan limited to `prefix`, starting at `from` (a longer
        /// tuple that begins with the prefix values).
        pub fn scanIndexFrom(
            tx: *Tx,
            comptime i: usize,
            prefix: anytype,
            from: anytype,
            options: ScanOptions,
        ) !Iterator {
            return .{
                .tx = tx,
                .cursor = try tx.txn.cursor(tx.dbi),
                .prefix = try codec.key(&indexPrefix(i), prefix),
                .start = try codec.key(&indexPrefix(i), from),
                .reverse = options.reverse,
                .index = i,
            };
        }

        /// Counts rows (full scan of the primary space).
        pub fn count(tx: *Tx) !u64 {
            var it = try scan(tx, .{}, .{});
            defer it.deinit();
            var total: u64 = 0;
            while (try it.nextEntry()) |_| total += 1;
            return total;
        }

        /// Collects all rows with the primary-key prefix (for mutation).
        pub fn collect(tx: *Tx, prefix: anytype) ![]Row {
            var list: std.ArrayList(Row) = .empty;
            var it = try scan(tx, prefix, .{});
            defer it.deinit();
            while (try it.next()) |row| try list.append(tx.allocator(), row);
            return list.items;
        }

        pub fn collectIndex(tx: *Tx, comptime i: usize, prefix: anytype) ![]Row {
            var list: std.ArrayList(Row) = .empty;
            var it = try scanIndex(tx, i, prefix, .{});
            defer it.deinit();
            while (try it.next()) |row| try list.append(tx.allocator(), row);
            return list.items;
        }

        /// Verifies that every index entry points at a row that maps back
        /// to the same index key, and that every row has its index entries.
        pub fn verify(tx: *Tx) !u64 {
            var rows: u64 = 0;
            var it = try scan(tx, .{}, .{});
            defer it.deinit();
            while (try it.nextEntry()) |entry| {
                const row = try decode(tx, entry.value);
                const pk = try pkKey(row);
                if (!std.mem.eql(u8, pk.bytes(), entry.key)) return error.CorruptIndex;
                try validate(row);
                inline for (0..indexes.len) |i| {
                    if (try indexKey(i, row, pk.bytes())) |key| {
                        const stored = try tx.getRaw(key.bytes()) orelse return error.CorruptIndex;
                        if (!std.mem.eql(u8, stored, pk.bytes()[primary_prefix.len..]))
                            return error.CorruptIndex;
                    }
                }
                rows += 1;
            }
            inline for (0..indexes.len) |i| {
                var entries: u64 = 0;
                var index_it = try scanIndex(tx, i, .{}, .{});
                defer index_it.deinit();
                while (try index_it.nextEntry()) |entry| {
                    var pk_key: codec.Key = .{};
                    try pk_key.raw(&primary_prefix);
                    try pk_key.raw(entry.value);
                    const row = try getByKey(tx, pk_key.bytes()) orelse return error.CorruptIndex;
                    const expected = try indexKey(i, row, pk_key.bytes()) orelse return error.CorruptIndex;
                    if (!std.mem.eql(u8, expected.bytes(), entry.key)) return error.CorruptIndex;
                    entries += 1;
                }
                _ = &entries;
            }
            return rows;
        }
    };
}
