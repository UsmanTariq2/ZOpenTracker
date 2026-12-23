//! The control-plane store: one libmdbx environment per database file,
//! shared by every `Store` handle in the process.
//!
//! Readers run on MVCC snapshots and never wait for the writer; libmdbx
//! serializes write transactions. Every commit is durable (fsync) unless the
//! store was opened with `.durability = .safe_nosync`.
const std = @import("std");
const mdbx = @import("mdbx.zig");
const table = @import("table.zig");
const codec = @import("codec.zig");
pub const model = @import("model.zig");

pub const Tx = table.Tx;

/// On-disk format version of the key spaces and record layouts.
pub const current_format: u32 = 2;
const magic = "zopentracker-control-store";

const magic_key = [_]u8{ 0, 0, 'm' };
const format_key = [_]u8{ 0, 0, 'v' };
const created_key = [_]u8{ 0, 0, 'c' };

pub const OpenMode = enum {
    /// Create a new, empty store; fails if the file already holds data.
    create,
    /// Open an existing store read-write.
    existing,
    /// Like `existing`, but only while no other process has the store open.
    exclusive,
    /// Open an existing store read-only; refuses stores that need upgrade.
    read_only,
    /// Like `read_only`, for a file that nobody else uses. libmdbx opens a
    /// file on a network drive only this way.
    exclusive_read_only,
    /// Like `create`, for a file that can be made again: commits do not wait
    /// for the drive. `sync` does, once, at the end.
    build,

    fn creates(mode: OpenMode) bool {
        return mode == .create or mode == .build;
    }

    fn readsOnly(mode: OpenMode) bool {
        return mode == .read_only or mode == .exclusive_read_only;
    }
};

const Shared = struct {
    path: []u8,
    env: mdbx.Env,
    dbi: mdbx.Dbi,
    read_only: bool,
    references: usize,
    next: ?*Shared,
};

/// Process-wide registry: libmdbx forbids opening one file twice per
/// process, so handles to the same path share one environment.
var registry_lock: std.atomic.Value(bool) = .init(false);
var registry: ?*Shared = null;

fn lockRegistry() void {
    while (registry_lock.cmpxchgWeak(false, true, .acquire, .monotonic) != null)
        std.atomic.spinLoopHint();
}

fn unlockRegistry() void {
    registry_lock.store(false, .release);
}

/// The bounds of a file. Those that are not given stay as they are in it.
const Geometry = struct {
    maximum_size_gib: ?u32 = null,
    growth_step: isize = 16 << 20,

    /// For one of many files that share the space of the site. They grow in
    /// small steps, as each step counts so many times.
    fn partition(site_maximum_gib: u32) Geometry {
        return .{ .maximum_size_gib = @max(site_maximum_gib / 16, 1), .growth_step = 1 << 20 };
    }
};

pub const Store = struct {
    allocator: std.mem.Allocator,
    shared: *Shared,
    /// When set, `write` waits at most this long for the single writer slot
    /// and then fails with error.DatabaseBusy instead of blocking. The
    /// accounting pipeline uses it so a stalled writer degrades admission
    /// instead of stalling the commit loop (docs/storage.md).
    busy_timeout: ?BusyTimeout = null,
    /// Which numbers new rows take when several stores share one sequence.
    numbering: Tx.Numbering = .{},

    pub const BusyTimeout = struct {
        io: std.Io,
        milliseconds: u32,
    };

    pub fn initialize(allocator: std.mem.Allocator, path: []const u8, now: i64) !Store {
        var store = try acquire(allocator, path, .create, .{});
        errdefer store.close();
        var tx = try store.write();
        defer tx.deinit();
        if (try tx.getRaw(&magic_key) != null) return error.DatabaseAlreadyInitialized;
        var it = try tx.txn.cursor(tx.dbi);
        defer it.close();
        if (try it.first() != null) return error.DatabaseNotEmpty;
        try writeInitialFormat(&tx, now);
        try tx.commit();
        return store;
    }

    /// Fault-injection hook for tools/storage_fault.zig: creates a store,
    /// writes the whole initialization transaction and exits the process
    /// with `exit_code` before committing, as a crash would.
    pub fn crashDuringInitialization(allocator: std.mem.Allocator, path: []const u8, exit_code: u8) !noreturn {
        var store = try acquire(allocator, path, .create, .{});
        var tx = try store.write();
        try writeInitialFormat(&tx, 0);
        std.process.exit(exit_code);
    }

    /// Opens an existing store writable. A file whose initialization
    /// transaction never committed holds no keys at all; it is completed
    /// here with the current format and default policy rows (no
    /// administrator, matching the state an interrupted SQLite migration
    /// used to leave). Any other store without the magic is refused.
    pub fn migrate(allocator: std.mem.Allocator, path: []const u8, now: i64) !Store {
        var store = try acquire(allocator, path, .existing, .{});
        errdefer store.close();
        {
            var tx = try store.write();
            defer tx.deinit();
            var it = try tx.txn.cursor(tx.dbi);
            const empty = (try it.first()) == null;
            it.close();
            if (empty) {
                try writeInitialFormat(&tx, now);
                try tx.commit();
            }
        }
        try store.checkFormat();
        return store;
    }

    /// Opens an existing store in the current format. `upgrade.zig` brings an
    /// older one there.
    pub fn open(allocator: std.mem.Allocator, path: []const u8, read_only: bool) !Store {
        return openWithLimit(allocator, path, read_only, null);
    }

    /// `open` with an upper bound for the file size, in GiB. Null keeps the
    /// bound stored in the file, so that a command run beside the tracker does
    /// not change it. The first handle to a file decides for all others of the
    /// process.
    pub fn openWithLimit(
        allocator: std.mem.Allocator,
        path: []const u8,
        read_only: bool,
        maximum_size_gib: ?u32,
    ) !Store {
        if (!read_only) try leaveOlderAlone(allocator, path);
        var store = try acquire(allocator, path, if (read_only) .read_only else .existing, .{ .maximum_size_gib = maximum_size_gib });
        errdefer store.close();
        try store.checkFormat();
        return store;
    }

    /// libmdbx writes to a file as soon as it opens it for writing. One of an
    /// older format must stay as it is.
    fn leaveOlderAlone(allocator: std.mem.Allocator, path: []const u8) !void {
        var store = openAnyFormat(allocator, path) catch |err| {
            // The open that follows lowers a bound that is too high to map.
            return if (mdbx.lastWasAddressSpace()) {} else err;
        };
        defer store.close();
        store.checkFormat() catch |err| if (err == error.SchemaUpgradeRequired) return err;
    }

    /// Opens an existing store for writing and keeps every other process
    /// out. error.Busy when one, such as a running tracker, has it open.
    pub fn openExclusive(allocator: std.mem.Allocator, path: []const u8) !Store {
        try leaveOlderAlone(allocator, path);
        var store = try acquire(allocator, path, .exclusive, .{});
        errdefer store.close();
        try store.checkFormat();
        return store;
    }

    /// The source of an upgrade, in whatever format it is. Nobody else can open
    /// the file meanwhile, and nothing changes it. error.Busy when another
    /// process has it open.
    pub fn openSource(allocator: std.mem.Allocator, path: []const u8) !Store {
        return acquire(allocator, path, .exclusive_read_only, .{});
    }

    /// Read-only, also beside a running tracker, in whatever format it is.
    pub fn openAnyFormat(allocator: std.mem.Allocator, path: []const u8) !Store {
        return acquire(allocator, path, .read_only, .{});
    }

    /// To prepare an older file.
    pub fn openForTest(allocator: std.mem.Allocator, path: []const u8) !Store {
        if (!@import("builtin").is_test) @compileError("only for tests");
        return acquire(allocator, path, .existing, .{});
    }

    /// An empty file without a format, for an upgrade.
    pub fn createForUpgrade(allocator: std.mem.Allocator, path: []const u8) !Store {
        return acquire(allocator, path, .build, .{});
    }

    /// One of the files with the records of users, see partitions.zig.
    pub fn openPartition(allocator: std.mem.Allocator, path: []const u8, access: enum { write, read, exclusive_read }, site_maximum_gib: ?u32) !Store {
        var store = try acquire(
            allocator,
            path,
            switch (access) {
                .write => .existing,
                .read => .read_only,
                .exclusive_read => .exclusive_read_only,
            },
            if (site_maximum_gib) |gib| .partition(gib) else .{},
        );
        errdefer store.close();
        try store.checkFormat();
        return store;
    }

    /// Like `createForUpgrade`.
    pub fn createPartition(allocator: std.mem.Allocator, path: []const u8) !Store {
        return acquire(allocator, path, .build, .partition(1024));
    }

    /// Another handle to the same file.
    pub fn another(self: *Store) Store {
        lockRegistry();
        defer unlockRegistry();
        self.shared.references += 1;
        return .{ .allocator = self.allocator, .shared = self.shared, .numbering = self.numbering };
    }

    pub fn close(self: *Store) void {
        lockRegistry();
        defer unlockRegistry();
        self.shared.references -= 1;
        if (self.shared.references == 0) {
            var link = &registry;
            while (link.*) |entry| : (link = &entry.next) {
                if (entry == self.shared) {
                    link.* = entry.next;
                    break;
                }
            }
            self.shared.env.close();
            std.heap.page_allocator.free(self.shared.path);
            std.heap.page_allocator.destroy(self.shared);
        }
        self.* = undefined;
    }

    fn acquire(
        allocator: std.mem.Allocator,
        path: []const u8,
        mode: OpenMode,
        geometry: Geometry,
    ) !Store {
        if (path.len == 0) return error.InvalidDatabasePath;
        lockRegistry();
        defer unlockRegistry();
        var cursor = registry;
        while (cursor) |entry| : (cursor = entry.next) {
            if (std.mem.eql(u8, entry.path, path)) {
                if (mode.creates()) return error.DatabaseAlreadyOpen;
                if (mode == .exclusive or mode == .exclusive_read_only) return error.Busy;
                if (entry.read_only and mode != .read_only) return error.DatabaseOpenReadOnly;
                entry.references += 1;
                return .{ .allocator = allocator, .shared = entry };
            }
        }
        if (!mode.creates() and isLegacySqlite(path)) return error.LegacySqliteDatabase;
        if (mode == .existing or mode == .exclusive) {
            // libmdbx creates missing files on read-write open; probe with
            // a read-only open first so a missing store is an error.
            if (mdbx.Env.open(path, .{ .read_only = true })) |opened| {
                var probe = opened;
                probe.close();
            } else |err| switch (err) {
                error.FileNotFound => return error.DatabaseNotFound,
                // A file from a machine with more address space may have a
                // bound this one cannot map. The open below lowers it.
                else => if (!mdbx.lastWasAddressSpace()) return err,
            }
        }
        const shared = try std.heap.page_allocator.create(Shared);
        errdefer std.heap.page_allocator.destroy(shared);
        shared.* = .{
            .path = try std.heap.page_allocator.dupe(u8, path),
            .env = undefined,
            .dbi = 0,
            .read_only = mode.readsOnly(),
            .references = 1,
            .next = registry,
        };
        errdefer std.heap.page_allocator.free(shared.path);
        const size_upper: ?isize = if (@bitSizeOf(usize) < 64)
            mdbx.default_size_upper
        else if (geometry.maximum_size_gib) |gib|
            @intCast(@as(i64, gib) << 30)
        else if (mode.creates())
            mdbx.default_size_upper
        else
            null;
        shared.env = mdbx.Env.open(path, .{
            .read_only = mode.readsOnly(),
            .create = mode.creates(),
            .durability = if (mode == .build) .safe_nosync else .durable,
            .exclusive = mode == .exclusive or mode == .exclusive_read_only,
            .size_upper = size_upper,
            .growth_step = geometry.growth_step,
            .shrink_threshold = 4 * geometry.growth_step,
        }) catch |err| switch (err) {
            error.FileNotFound => return if (mode.creates()) err else error.DatabaseNotFound,
            else => return err,
        };
        errdefer shared.env.close();
        {
            var txn = try shared.env.begin(mode.readsOnly());
            // The unnamed main map holds every key space. A commit ends the
            // transaction even if it fails, so only this may abort it.
            shared.dbi = txn.openDbi(null, false) catch |err| {
                txn.abort();
                return err;
            };
            if (mode.readsOnly()) txn.abort() else try txn.commit();
        }
        registry = shared;
        return .{ .allocator = allocator, .shared = shared };
    }

    fn checkFormat(self: *Store) !void {
        const version = try self.formatVersion();
        if (version > current_format) return error.SchemaTooNew;
        if (version < current_format) return error.SchemaUpgradeRequired;
    }

    pub fn read(self: *Store) !Tx {
        return .{
            .txn = try self.shared.env.begin(true),
            .dbi = self.shared.dbi,
            .arena = .init(self.allocator),
        };
    }

    pub fn write(self: *Store) !Tx {
        if (self.shared.read_only) return error.DatabaseReadOnly;
        const txn = if (self.busy_timeout) |limit|
            try self.beginWriteWithin(limit)
        else
            try self.shared.env.begin(false);
        return .{
            .txn = txn,
            .dbi = self.shared.dbi,
            .arena = .init(self.allocator),
            .numbering = self.numbering,
        };
    }

    /// Like `write`, but waits at most `milliseconds` for the writer slot
    /// regardless of `busy_timeout`, then fails with error.DatabaseBusy.
    /// Request and control paths use this so they never block indefinitely
    /// behind another writer (thread or process).
    pub fn writeWithin(self: *Store, io: std.Io, milliseconds: u32) !Tx {
        if (self.shared.read_only) return error.DatabaseReadOnly;
        return .{
            .txn = try self.beginWriteWithin(.{ .io = io, .milliseconds = milliseconds }),
            .dbi = self.shared.dbi,
            .arena = .init(self.allocator),
            .numbering = self.numbering,
        };
    }

    fn beginWriteWithin(self: *Store, limit: BusyTimeout) !mdbx.Txn {
        const clock: std.Io.Clock = .awake;
        const deadline = clock.now(limit.io).addDuration(.fromMilliseconds(limit.milliseconds));
        while (true) {
            return self.shared.env.tryBeginWrite() catch |err| switch (err) {
                error.Busy => {
                    if (clock.now(limit.io).nanoseconds >= deadline.nanoseconds)
                        return error.DatabaseBusy;
                    limit.io.sleep(.fromMilliseconds(1), .awake) catch {
                        // Delivered only once; the caller must see it too.
                        limit.io.recancel();
                        return error.DatabaseBusy;
                    };
                    continue;
                },
                else => return err,
            };
        }
    }

    /// A savepoint inside the write transaction `parent`: `commit` keeps its
    /// changes in the parent, `abort` undoes only them. End it before using
    /// the parent again.
    pub fn savepoint(self: *Store, parent: *Tx) !Tx {
        return .{
            .txn = try self.shared.env.beginChild(parent.txn),
            .dbi = self.shared.dbi,
            .arena = .init(self.allocator),
            .numbering = parent.numbering,
        };
    }

    /// error.SchemaNotInitialized if this is no store of ours.
    pub fn formatVersion(self: *Store) !u32 {
        var tx = try self.read();
        defer tx.deinit();
        const stored_magic = try tx.getRaw(&magic_key) orelse return error.SchemaNotInitialized;
        if (!std.mem.eql(u8, stored_magic, magic)) return error.SchemaNotInitialized;
        return readFormat(&tx);
    }

    /// Kept for callers that report a schema number.
    pub fn schemaVersion(self: *Store, allocator: std.mem.Allocator) !i64 {
        _ = allocator;
        return try self.formatVersion();
    }

    pub fn sync(self: *Store) !void {
        try self.shared.env.sync();
    }

    pub fn info(self: *Store) !mdbx.Env.Info {
        return self.shared.env.info();
    }

    /// Walks every key space: record decoding, CHECK constraints, and the
    /// bidirectional consistency of every secondary index.
    pub fn integrityCheck(self: *Store, allocator: std.mem.Allocator) !void {
        _ = allocator;
        var tx = try self.read();
        defer tx.deinit();
        if (try readFormat(&tx) != current_format) return error.IntegrityCheckFailed;
        inline for (model.all_tables) |T| {
            _ = T.verify(&tx) catch return error.IntegrityCheckFailed;
        }
        // Every key must belong to the meta space or a declared table.
        var cursor = try tx.txn.cursor(tx.dbi);
        defer cursor.close();
        var entry = try cursor.first();
        while (entry) |current| : (entry = try cursor.next()) {
            if (current.key.len < 3) return error.IntegrityCheckFailed;
            const space = std.mem.readInt(u16, current.key[0..2], .big);
            if (space == 0) continue;
            var known = false;
            inline for (model.all_tables) |T| {
                if (T.space == space and (current.key[2] != 0 or T.owns(current.key))) known = true;
            }
            if (!known) return error.IntegrityCheckFailed;
        }
    }

    /// Consistent online copy (compacted) to a path that must not exist.
    pub fn backupTo(self: *Store, destination: []const u8) !void {
        var tx = try self.read();
        defer tx.deinit();
        try copyTo(&tx, destination);
    }

    /// What the read transaction `tx` sees.
    pub fn copyTo(tx: *Tx, destination: []const u8) !void {
        if (destination.len == 0) return error.InvalidBackupPath;
        tx.txn.copyTo(destination) catch |err| switch (err) {
            error.FileExists => return error.BackupAlreadyExists,
            else => return err,
        };
    }

    pub fn verifyBackup(allocator: std.mem.Allocator, path: []const u8) !void {
        var backup = try acquire(allocator, path, .exclusive_read_only, .{});
        defer backup.close();
        try backup.checkFormat();
        try backup.integrityCheck(allocator);
    }

    pub fn createFirstAdmin(
        self: *Store,
        allocator: std.mem.Allocator,
        name: []const u8,
        token_digest: [32]u8,
        now: i64,
    ) !i64 {
        _ = allocator;
        if (name.len == 0 or name.len > 128) return error.InvalidAdminName;
        var tx = try self.write();
        defer tx.deinit();
        var existing = try model.Admins.scan(&tx, .{}, .{});
        defer existing.deinit();
        if (try existing.nextEntry() != null) return error.AdminAlreadyExists;
        const admin = try model.Admins.insert(&tx, .{ .name = name, .created_at = now });
        _ = try model.AdminTokens.insert(&tx, .{
            .admin_id = admin.id,
            .digest = token_digest,
            .created_at = now,
            .label = "bootstrap",
        });
        _ = try model.Audit.insert(&tx, .{
            .occurred_at = now,
            .admin_id = admin.id,
            .operation = "admin.bootstrap",
            .target_type = "admin",
            .target_id = admin.id,
            .success = true,
            .detail_json = "{}",
        });
        try tx.commit();
        return admin.id;
    }
};

/// True when `path` starts with the SQLite header, i.e. a store written by
/// a pre-libmdbx build. Checked before libmdbx touches the file so such a
/// file is reported clearly and left byte-for-byte (and lock-file) intact.
/// SQLite stores cannot be imported; see docs/storage.md.
fn isLegacySqlite(path: []const u8) bool {
    var path_buffer: [std.fs.max_path_bytes + 1]u8 = undefined;
    if (path.len >= path_buffer.len) return false;
    @memcpy(path_buffer[0..path.len], path);
    path_buffer[path.len] = 0;
    const file = std.c.fopen(@ptrCast(&path_buffer), "rb") orelse return false;
    defer _ = std.c.fclose(file);
    var header: [16]u8 = undefined;
    if (std.c.fread(&header, 1, header.len, file) != header.len) return false;
    return std.mem.eql(u8, &header, "SQLite format 3\x00");
}

fn writeInitialFormat(tx: *Tx, now: i64) !void {
    try writeFormat(tx, now);
    try seedDefaults(tx, now);
}

/// Makes an empty file a store without any rows.
pub fn writeFormat(tx: *Tx, created_at: i64) !void {
    try tx.putRaw(&magic_key, magic);
    var version: [4]u8 = undefined;
    std.mem.writeInt(u32, &version, current_format, .little);
    try tx.putRaw(&format_key, &version);
    var created: [8]u8 = undefined;
    std.mem.writeInt(i64, &created, created_at, .little);
    try tx.putRaw(&created_key, &created);
}

pub fn createdAt(tx: *Tx) !i64 {
    const raw = try tx.getRaw(&created_key) orelse return 0;
    if (raw.len != 8) return error.CorruptRecord;
    return std.mem.readInt(i64, raw[0..8], .little);
}

fn readFormat(tx: *Tx) !u32 {
    const raw = try tx.getRaw(&format_key) orelse return error.SchemaNotInitialized;
    if (raw.len != 4) return error.SchemaNotInitialized;
    return std.mem.readInt(u32, raw[0..4], .little);
}

fn seedDefaults(tx: *Tx, now: i64) !void {
    _ = try model.RatioPolicies.insert(tx, .{
        .name = "default",
        .minimum_ratio_bp = 0,
        .grace_download_bytes = 0,
        .grace_seconds = 0,
    });
    _ = try model.BonusPolicies.insert(tx, .{ .updated_at = now });
    _ = try model.LimitPolicies.insert(tx, .{ .updated_at = now });
    _ = try model.AnomalyPolicies.insert(tx, .{ .updated_at = now });
    _ = try model.ResponsePolicies.insert(tx, .{ .updated_at = now });
    for (model.anomaly_kinds) |kind|
        _ = try model.KindPolicies.insert(tx, .{ .kind = kind, .updated_at = now });
}

// ---------------------------------------------------------------- testing

/// A store in a fresh temporary directory, for tests.
pub const TestStore = struct {
    directory: std.testing.TmpDir,
    path: []u8,
    store: Store,

    pub fn init(allocator: std.mem.Allocator) !TestStore {
        var directory = std.testing.tmpDir(.{});
        errdefer directory.cleanup();
        const path = try std.fmt.allocPrint(
            allocator,
            ".zig-cache/tmp/{s}/control.db",
            .{&directory.sub_path},
        );
        errdefer allocator.free(path);
        return .{
            .directory = directory,
            .path = path,
            .store = try Store.initialize(allocator, path, 1),
        };
    }

    pub fn deinit(self: *TestStore, allocator: std.mem.Allocator) void {
        self.store.close();
        allocator.free(self.path);
        self.directory.cleanup();
        self.* = undefined;
    }

    pub fn sibling(self: *const TestStore, allocator: std.mem.Allocator, name: []const u8) ![]u8 {
        return std.fmt.allocPrint(
            allocator,
            ".zig-cache/tmp/{s}/{s}",
            .{ &self.directory.sub_path, name },
        );
    }
};

test "store initializes, seeds defaults, verifies and refuses reinitialization" {
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    try std.testing.expectEqual(current_format, try fixture.store.formatVersion());
    try fixture.store.integrityCheck(std.testing.allocator);
    var tx = try fixture.store.read();
    defer tx.deinit();
    try std.testing.expectEqual(@as(u64, model.anomaly_kinds.len), try model.KindPolicies.count(&tx));
    try std.testing.expect((try model.LimitPolicies.get(&tx, .{@as(i64, 1)})) != null);
    try std.testing.expectError(
        error.DatabaseAlreadyOpen,
        Store.initialize(std.testing.allocator, fixture.path, 1),
    );
}

test "unique indexes, null-tolerant uniqueness and checks are enforced" {
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    var tx = try fixture.store.write();
    defer tx.deinit();
    const alice = try model.Users.insert(&tx, .{ .name = "alice", .created_at = 1 });
    try std.testing.expectEqual(@as(i64, 1), alice.id);
    try std.testing.expectError(
        error.UniqueViolation,
        model.Users.insert(&tx, .{ .name = "alice", .created_at = 2 }),
    );
    _ = try model.Groups.insert(&tx, .{ .name = "a" });
    _ = try model.Groups.insert(&tx, .{ .name = "b" });
    _ = try model.Groups.insert(&tx, .{ .name = "c", .hot_slot = 3 });
    try std.testing.expectError(
        error.UniqueViolation,
        model.Groups.insert(&tx, .{ .name = "d", .hot_slot = 3 }),
    );
    try std.testing.expectError(
        error.ConstraintViolation,
        model.Groups.insert(&tx, .{ .name = "e", .hot_slot = 64 }),
    );
    var renamed = alice;
    renamed.name = "alicia";
    try model.Users.update(&tx, renamed);
    try std.testing.expect((try model.Users.getUnique(&tx, 0, .{"alice"})) == null);
    try std.testing.expectEqual(alice.id, (try model.Users.getUnique(&tx, 0, .{"alicia"})).?.id);
    try tx.commit();
    try fixture.store.integrityCheck(std.testing.allocator);
}

test "readers keep their snapshot while a writer commits" {
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    var reader = try fixture.store.read();
    defer reader.deinit();
    {
        var writer = try fixture.store.write();
        defer writer.deinit();
        _ = try model.Users.insert(&writer, .{ .name = "bob", .created_at = 1 });
        try writer.commit();
    }
    try std.testing.expectEqual(@as(u64, 0), try model.Users.count(&reader));
    var fresh = try fixture.store.read();
    defer fresh.deinit();
    try std.testing.expectEqual(@as(u64, 1), try model.Users.count(&fresh));
}

test "backup is a verified compact copy and never overwrites" {
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    {
        var tx = try fixture.store.write();
        defer tx.deinit();
        _ = try model.Users.insert(&tx, .{ .name = "backup-user", .created_at = 100 });
        try tx.commit();
    }
    const backup_path = try fixture.sibling(std.testing.allocator, "backup.db");
    defer std.testing.allocator.free(backup_path);
    try fixture.store.backupTo(backup_path);
    try Store.verifyBackup(std.testing.allocator, backup_path);
    try std.testing.expectError(
        error.BackupAlreadyExists,
        fixture.store.backupTo(backup_path),
    );
    var backup = try Store.open(std.testing.allocator, backup_path, true);
    defer backup.close();
    var tx = try backup.read();
    defer tx.deinit();
    try std.testing.expect((try model.Users.getUnique(&tx, 0, .{"backup-user"})) != null);
}

test "first administrator bootstrap stores only the digest once" {
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const digest: [32]u8 = @splat(0x5a);
    try std.testing.expectEqual(@as(i64, 1), try fixture.store.createFirstAdmin(std.testing.allocator, "root", digest, 1234));
    try std.testing.expectError(error.AdminAlreadyExists, fixture.store.createFirstAdmin(std.testing.allocator, "second", digest, 1235));
    var tx = try fixture.store.read();
    defer tx.deinit();
    const token = (try model.AdminTokens.getUnique(&tx, 0, .{digest})).?;
    try std.testing.expectEqual(@as(i64, 1), token.admin_id);
}

test "missing stores are reported and newer formats fail closed" {
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const missing = try fixture.sibling(std.testing.allocator, "missing.db");
    defer std.testing.allocator.free(missing);
    try std.testing.expectError(error.DatabaseNotFound, Store.open(std.testing.allocator, missing, false));
    {
        var tx = try fixture.store.write();
        defer tx.deinit();
        var out: [4]u8 = undefined;
        std.mem.writeInt(u32, &out, current_format + 1, .little);
        try tx.putRaw(&format_key, &out);
        try tx.commit();
    }
    try std.testing.expectError(error.SchemaTooNew, fixture.store.checkFormat());
}

test "explicit migrate completes an interrupted initialization only" {
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const path = try fixture.sibling(std.testing.allocator, "interrupted.db");
    defer std.testing.allocator.free(path);
    {
        // The environment exists but the initialization transaction never
        // committed, as after a crash inside `initialize`.
        var bare = try Store.acquire(std.testing.allocator, path, .create, .{});
        bare.close();
    }
    try std.testing.expectError(error.SchemaNotInitialized, Store.open(std.testing.allocator, path, false));
    var store = try Store.migrate(std.testing.allocator, path, 77);
    defer store.close();
    try std.testing.expectEqual(current_format, try store.formatVersion());
    try store.integrityCheck(std.testing.allocator);
    {
        var tx = try store.read();
        defer tx.deinit();
        try std.testing.expectEqual(@as(u64, 0), try model.Admins.count(&tx));
    }
    // A populated store is never re-seeded.
    var again = try Store.migrate(std.testing.allocator, fixture.path, 78);
    again.close();
}

test "pre-libmdbx SQLite stores are refused without being touched" {
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const path = try fixture.sibling(std.testing.allocator, "legacy.db");
    defer std.testing.allocator.free(path);
    var contents: [4096]u8 = @splat(0);
    @memcpy(contents[0..16], "SQLite format 3\x00");
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{ .sub_path = path, .data = &contents });
    try std.testing.expectError(error.LegacySqliteDatabase, Store.open(std.testing.allocator, path, true));
    try std.testing.expectError(error.LegacySqliteDatabase, Store.open(std.testing.allocator, path, false));
    try std.testing.expectError(error.LegacySqliteDatabase, Store.migrate(std.testing.allocator, path, 1));
    const lock = try fixture.sibling(std.testing.allocator, "legacy.db-lck");
    defer std.testing.allocator.free(lock);
    try std.testing.expectError(error.FileNotFound, std.Io.Dir.cwd().statFile(std.testing.io, lock, .{}));
}

test "a stop request during a wait for the writer reaches the caller" {
    const io = std.testing.io;
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    var holder = try fixture.store.write();
    defer holder.deinit();
    const Waiter = struct {
        fn run(store: *Store, started: *std.Io.Event) anyerror!void {
            started.set(std.testing.io);
            if (store.writeWithin(std.testing.io, 10_000)) |tx| {
                var unexpected = tx;
                unexpected.deinit();
                return error.WriterWasFree;
            } else |err| if (err != error.DatabaseBusy) return err;
            try std.testing.io.checkCancel();
        }
    };
    var started: std.Io.Event = .unset;
    var waiter = try io.concurrent(Waiter.run, .{ &fixture.store, &started });
    started.waitUncancelable(io);
    try std.testing.expectError(error.Canceled, waiter.cancel(io));
}

test "bounded writes fail with DatabaseBusy while another writer holds the slot" {
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    var holder = try fixture.store.write();
    const Waiter = struct {
        fn run(store: *Store, result: *?anyerror) void {
            var tx = store.writeWithin(std.testing.io, 50) catch |err| {
                result.* = err;
                return;
            };
            tx.deinit();
            result.* = null;
        }
    };
    var result: ?anyerror = null;
    // A different thread: libmdbx's writer slot is per environment.
    const thread = try std.Thread.spawn(.{}, Waiter.run, .{ &fixture.store, &result });
    thread.join();
    try std.testing.expectEqual(@as(?anyerror, error.DatabaseBusy), result);
    // Readers never wait on the writer.
    {
        var reader = try fixture.store.read();
        reader.deinit();
    }
    holder.deinit();
    var after = try fixture.store.writeWithin(std.testing.io, 50);
    after.deinit();
}

test "an existing store takes over a new size limit and keeps it" {
    if (@bitSizeOf(usize) < 64) return error.SkipZigTest;
    var fixture = try TestStore.init(std.testing.allocator);
    defer fixture.deinit(std.testing.allocator);
    const created = (try fixture.store.info()).map_size;
    try std.testing.expect(created >= 64 << 30);
    for ([_]?u32{ 64, null, 8192, null }, [_]u64{ 64, 64, 8192, 8192 }) |gib, expected| {
        fixture.store.close();
        fixture.store = try Store.openWithLimit(std.testing.allocator, fixture.path, false, gib);
        const size = (try fixture.store.info()).map_size;
        // Systems with little address space get less than they ask for.
        try std.testing.expect(size == expected << 30 or size <= created);
        try fixture.store.integrityCheck(std.testing.allocator);
    }
}
