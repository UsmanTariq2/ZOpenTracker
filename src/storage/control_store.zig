const std = @import("std");
const schema = @import("schema.zig");

const sqlite = @import("sqlite");
extern fn zot_bind_text(*sqlite.sqlite3_stmt, c_int, [*]const u8, c_int) c_int;
extern fn zot_bind_blob(*sqlite.sqlite3_stmt, c_int, [*]const u8, c_int) c_int;

pub const OpenMode = enum {
    create,
    existing,
    read_only,
};

pub const Database = struct {
    handle: *sqlite.sqlite3,

    pub fn open(
        allocator: std.mem.Allocator,
        path: []const u8,
        mode: OpenMode,
    ) !Database {
        const path_z = try allocator.dupeSentinel(u8, path, 0);
        defer allocator.free(path_z);

        const flags: c_int = switch (mode) {
            .create => sqlite.SQLITE_OPEN_READWRITE |
                sqlite.SQLITE_OPEN_CREATE |
                sqlite.SQLITE_OPEN_FULLMUTEX,
            .existing => sqlite.SQLITE_OPEN_READWRITE |
                sqlite.SQLITE_OPEN_FULLMUTEX,
            .read_only => sqlite.SQLITE_OPEN_READONLY |
                sqlite.SQLITE_OPEN_FULLMUTEX,
        };
        var raw: ?*sqlite.sqlite3 = null;
        const result = sqlite.sqlite3_open_v2(path_z.ptr, &raw, flags, null);
        if (result != sqlite.SQLITE_OK) {
            if (raw) |opened| _ = sqlite.sqlite3_close_v2(opened);
            return error.DatabaseOpenFailed;
        }
        return .{ .handle = raw orelse return error.DatabaseOpenFailed };
    }

    pub fn close(self: *Database) void {
        const result = sqlite.sqlite3_close_v2(self.handle);
        std.debug.assert(result == sqlite.SQLITE_OK);
        self.* = undefined;
    }

    pub fn lastError(self: *const Database) []const u8 {
        return std.mem.span(sqlite.sqlite3_errmsg(self.handle));
    }

    pub fn exec(
        self: *Database,
        allocator: std.mem.Allocator,
        sql: []const u8,
    ) !void {
        const sql_z = try allocator.dupeSentinel(u8, sql, 0);
        defer allocator.free(sql_z);
        var message: [*c]u8 = null;
        const result = sqlite.sqlite3_exec(
            self.handle,
            sql_z.ptr,
            null,
            null,
            &message,
        );
        if (message != null) sqlite.sqlite3_free(message);
        if (result != sqlite.SQLITE_OK) return error.DatabaseError;
    }

    pub fn queryInt(
        self: *Database,
        allocator: std.mem.Allocator,
        sql: []const u8,
    ) !i64 {
        var statement = try self.prepare(allocator, sql);
        defer statement.finalize();
        try statement.stepRow();
        return statement.columnInt(0);
    }

    pub fn queryTextAlloc(
        self: *Database,
        allocator: std.mem.Allocator,
        sql: []const u8,
    ) ![]u8 {
        var statement = try self.prepare(allocator, sql);
        defer statement.finalize();
        try statement.stepRow();
        return allocator.dupe(u8, try statement.columnText(0));
    }

    pub fn prepare(
        self: *Database,
        allocator: std.mem.Allocator,
        sql: []const u8,
    ) !Statement {
        const sql_z = try allocator.dupeSentinel(u8, sql, 0);
        defer allocator.free(sql_z);
        var statement: ?*sqlite.sqlite3_stmt = null;
        const result = sqlite.sqlite3_prepare_v2(
            self.handle,
            sql_z.ptr,
            @intCast(sql.len),
            &statement,
            null,
        );
        if (result != sqlite.SQLITE_OK) return error.DatabaseQueryFailed;
        return .{ .handle = statement orelse return error.DatabaseQueryFailed };
    }

    pub fn lastInsertRowId(self: *const Database) i64 {
        return sqlite.sqlite3_last_insert_rowid(self.handle);
    }

    pub fn changes(self: *const Database) usize {
        return @intCast(sqlite.sqlite3_changes(self.handle));
    }
};

pub const Statement = struct {
    handle: *sqlite.sqlite3_stmt,

    pub const Step = enum {
        row,
        done,
    };

    pub fn finalize(self: *Statement) void {
        _ = sqlite.sqlite3_finalize(self.handle);
        self.* = undefined;
    }

    pub fn bindInt(self: *Statement, index: c_int, value: i64) !void {
        if (sqlite.sqlite3_bind_int64(self.handle, index, value) != sqlite.SQLITE_OK)
            return error.DatabaseBindFailed;
    }

    pub fn bindText(self: *Statement, index: c_int, value: []const u8) !void {
        if (zot_bind_text(
            self.handle,
            index,
            value.ptr,
            @intCast(value.len),
        ) != sqlite.SQLITE_OK) return error.DatabaseBindFailed;
    }

    pub fn bindBlob(self: *Statement, index: c_int, value: []const u8) !void {
        if (zot_bind_blob(
            self.handle,
            index,
            value.ptr,
            @intCast(value.len),
        ) != sqlite.SQLITE_OK) return error.DatabaseBindFailed;
    }

    pub fn bindNull(self: *Statement, index: c_int) !void {
        if (sqlite.sqlite3_bind_null(self.handle, index) != sqlite.SQLITE_OK)
            return error.DatabaseBindFailed;
    }

    pub fn stepDone(self: *Statement) !void {
        if (sqlite.sqlite3_step(self.handle) != sqlite.SQLITE_DONE)
            return error.DatabaseConstraintOrWriteFailed;
    }

    pub fn step(self: *Statement) !Step {
        return switch (sqlite.sqlite3_step(self.handle)) {
            sqlite.SQLITE_ROW => .row,
            sqlite.SQLITE_DONE => .done,
            else => error.DatabaseQueryFailed,
        };
    }

    pub fn stepRow(self: *Statement) !void {
        if (sqlite.sqlite3_step(self.handle) != sqlite.SQLITE_ROW)
            return error.DatabaseQueryFailed;
    }

    pub fn columnInt(self: *const Statement, index: c_int) i64 {
        return sqlite.sqlite3_column_int64(self.handle, index);
    }

    pub fn columnText(self: *const Statement, index: c_int) ![]const u8 {
        const text = sqlite.sqlite3_column_text(self.handle, index) orelse
            return error.DatabaseQueryFailed;
        const len: usize = @intCast(sqlite.sqlite3_column_bytes(
            self.handle,
            index,
        ));
        return text[0..len];
    }

    pub fn columnBlob(self: *const Statement, index: c_int) ![]const u8 {
        const len: usize = @intCast(sqlite.sqlite3_column_bytes(
            self.handle,
            index,
        ));
        if (len == 0) return &.{};
        const raw = sqlite.sqlite3_column_blob(self.handle, index) orelse
            return error.DatabaseQueryFailed;
        const bytes: [*]const u8 = @ptrCast(raw);
        return bytes[0..len];
    }

    pub fn columnIsNull(self: *const Statement, index: c_int) bool {
        return sqlite.sqlite3_column_type(self.handle, index) == sqlite.SQLITE_NULL;
    }
};

pub const Transaction = struct {
    database: *Database,
    allocator: std.mem.Allocator,
    active: bool = true,

    pub fn begin(
        database: *Database,
        allocator: std.mem.Allocator,
    ) !Transaction {
        try database.exec(allocator, "BEGIN IMMEDIATE;");
        return .{
            .database = database,
            .allocator = allocator,
        };
    }

    pub fn commit(self: *Transaction) !void {
        if (!self.active) return error.TransactionFinished;
        try self.database.exec(self.allocator, "COMMIT;");
        self.active = false;
    }

    pub fn rollback(self: *Transaction) !void {
        if (!self.active) return error.TransactionFinished;
        try self.database.exec(self.allocator, "ROLLBACK;");
        self.active = false;
    }

    pub fn deinit(self: *Transaction) void {
        if (self.active) self.rollback() catch {};
        self.* = undefined;
    }
};

pub const Checkpoint = struct {
    log_frames: i32,
    checkpointed_frames: i32,
    busy: bool,
};

pub const ControlStore = struct {
    database: Database,

    pub fn initialize(
        allocator: std.mem.Allocator,
        path: []const u8,
    ) !ControlStore {
        var database = try Database.open(allocator, path, .create);
        errdefer database.close();
        try configure(&database, allocator, true);
        try migrate(&database, allocator);
        try verifySchema(&database, allocator);
        return .{ .database = database };
    }

    pub fn migrateExisting(
        allocator: std.mem.Allocator,
        path: []const u8,
    ) !ControlStore {
        var database = try Database.open(allocator, path, .existing);
        errdefer database.close();
        try configure(&database, allocator, true);
        try migrate(&database, allocator);
        try verifySchema(&database, allocator);
        return .{ .database = database };
    }

    pub fn open(
        allocator: std.mem.Allocator,
        path: []const u8,
        read_only: bool,
    ) !ControlStore {
        var database = try Database.open(
            allocator,
            path,
            if (read_only) .read_only else .existing,
        );
        errdefer database.close();
        try configure(&database, allocator, !read_only);
        try verifySchema(&database, allocator);
        return .{ .database = database };
    }

    pub fn close(self: *ControlStore) void {
        self.database.close();
        self.* = undefined;
    }

    pub fn integrityCheck(
        self: *ControlStore,
        allocator: std.mem.Allocator,
    ) !void {
        const result = try self.database.queryTextAlloc(
            allocator,
            "PRAGMA integrity_check;",
        );
        defer allocator.free(result);
        if (!std.mem.eql(u8, result, "ok")) return error.IntegrityCheckFailed;
    }

    pub fn checkpoint(self: *ControlStore) !Checkpoint {
        return self.checkpointWithMode(sqlite.SQLITE_CHECKPOINT_PASSIVE);
    }

    /// Checkpoints all WAL frames and truncates the WAL file on success.
    /// SQLite waits only for the connection's configured busy timeout.
    pub fn checkpointTruncate(self: *ControlStore) !Checkpoint {
        return self.checkpointWithMode(sqlite.SQLITE_CHECKPOINT_TRUNCATE);
    }

    fn checkpointWithMode(
        self: *ControlStore,
        mode: c_int,
    ) !Checkpoint {
        var log_frames: c_int = 0;
        var checkpointed_frames: c_int = 0;
        const result = sqlite.sqlite3_wal_checkpoint_v2(
            self.database.handle,
            null,
            mode,
            &log_frames,
            &checkpointed_frames,
        );
        if (result != sqlite.SQLITE_OK and result != sqlite.SQLITE_BUSY)
            return error.CheckpointFailed;
        return .{
            .log_frames = log_frames,
            .checkpointed_frames = checkpointed_frames,
            .busy = result == sqlite.SQLITE_BUSY,
        };
    }

    pub fn backupTo(
        self: *ControlStore,
        allocator: std.mem.Allocator,
        destination_path: []const u8,
    ) !void {
        var destination = try Database.open(
            allocator,
            destination_path,
            .create,
        );
        defer destination.close();
        const backup = sqlite.sqlite3_backup_init(
            destination.handle,
            "main",
            self.database.handle,
            "main",
        ) orelse return error.BackupInitializeFailed;
        const step_result = sqlite.sqlite3_backup_step(backup, -1);
        const finish_result = sqlite.sqlite3_backup_finish(backup);
        if (step_result != sqlite.SQLITE_DONE or finish_result != sqlite.SQLITE_OK)
            return error.BackupFailed;
    }

    pub fn verifyBackup(
        allocator: std.mem.Allocator,
        path: []const u8,
    ) !void {
        var backup = try ControlStore.open(allocator, path, true);
        defer backup.close();
        try backup.integrityCheck(allocator);
    }

    pub fn schemaVersion(
        self: *ControlStore,
        allocator: std.mem.Allocator,
    ) !i64 {
        return self.database.queryInt(allocator, "PRAGMA user_version;");
    }

    pub fn createFirstAdmin(
        self: *ControlStore,
        allocator: std.mem.Allocator,
        name: []const u8,
        token_digest: [32]u8,
        now: i64,
    ) !i64 {
        if (name.len == 0 or name.len > 128) return error.InvalidAdminName;
        if (try self.database.queryInt(
            allocator,
            "SELECT count(*) FROM admins;",
        ) != 0) return error.AdminAlreadyExists;

        var transaction = try Transaction.begin(&self.database, allocator);
        defer transaction.deinit();

        var admin = try self.database.prepare(
            allocator,
            "INSERT INTO admins(name, created_at) VALUES(?1, ?2);",
        );
        defer admin.finalize();
        try admin.bindText(1, name);
        try admin.bindInt(2, now);
        try admin.stepDone();
        const admin_id = self.database.lastInsertRowId();

        var token = try self.database.prepare(
            allocator,
            "INSERT INTO admin_tokens(admin_id, digest, created_at, label) " ++
                "VALUES(?1, ?2, ?3, 'bootstrap');",
        );
        defer token.finalize();
        try token.bindInt(1, admin_id);
        try token.bindBlob(2, &token_digest);
        try token.bindInt(3, now);
        try token.stepDone();

        var audit = try self.database.prepare(
            allocator,
            "INSERT INTO audit_log(" ++
                "occurred_at, admin_id, operation, target_type, target_id, " ++
                "success, detail_json" ++
                ") VALUES(?1, ?2, 'admin.bootstrap', 'admin', ?2, 1, '{}');",
        );
        defer audit.finalize();
        try audit.bindInt(1, now);
        try audit.bindInt(2, admin_id);
        try audit.stepDone();

        try transaction.commit();
        return admin_id;
    }
};

fn configure(
    database: *Database,
    allocator: std.mem.Allocator,
    writable: bool,
) !void {
    try database.exec(allocator, "PRAGMA foreign_keys=ON;");
    try database.exec(allocator, "PRAGMA trusted_schema=OFF;");
    try database.exec(allocator, "PRAGMA busy_timeout=5000;");
    if (writable) {
        try database.exec(allocator, "PRAGMA journal_mode=WAL;");
        try database.exec(allocator, "PRAGMA synchronous=NORMAL;");
        try database.exec(allocator, "PRAGMA wal_autocheckpoint=1000;");
    }
}

fn migrate(database: *Database, allocator: std.mem.Allocator) !void {
    var version = try database.queryInt(allocator, "PRAGMA user_version;");
    if (version > schema.current_version) return error.SchemaTooNew;
    if (version > 0)
        try verifyMigrationChecksums(database, allocator, version);
    while (version < schema.current_version) {
        const next = version + 1;
        const sql = migrationSql(next) orelse
            return error.UnsupportedSchemaVersion;
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(sql, &digest, .{});
        const digest_hex = std.fmt.bytesToHex(digest, .lower);
        const finish = try std.fmt.allocPrint(
            allocator,
            "INSERT INTO schema_migrations(version, applied_at, checksum) " ++
                "VALUES({d}, unixepoch(), '{s}'); PRAGMA user_version={d};",
            .{ next, &digest_hex, next },
        );
        defer allocator.free(finish);

        var transaction = try Transaction.begin(database, allocator);
        defer transaction.deinit();
        try database.exec(allocator, sql);
        try database.exec(allocator, finish);
        try transaction.commit();
        version = next;
    }
}

fn verifySchema(database: *Database, allocator: std.mem.Allocator) !void {
    const version = try database.queryInt(allocator, "PRAGMA user_version;");
    if (version > schema.current_version) return error.SchemaTooNew;
    if (version != schema.current_version) return error.SchemaNotInitialized;

    try verifyMigrationChecksums(database, allocator, version);
}

fn verifyMigrationChecksums(
    database: *Database,
    allocator: std.mem.Allocator,
    through_version: i64,
) !void {
    var version: i64 = 1;
    while (version <= through_version) : (version += 1) {
        const sql = migrationSql(version) orelse
            return error.UnsupportedSchemaVersion;
        var expected_bytes: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(sql, &expected_bytes, .{});
        const expected = std.fmt.bytesToHex(expected_bytes, .lower);
        const query = try std.fmt.allocPrint(
            allocator,
            "SELECT checksum FROM schema_migrations WHERE version={d};",
            .{version},
        );
        defer allocator.free(query);
        const actual = database.queryTextAlloc(allocator, query) catch
            return error.SchemaChecksumMismatch;
        defer allocator.free(actual);
        if (!std.mem.eql(u8, actual, &expected))
            return error.SchemaChecksumMismatch;
    }
}

fn migrationSql(version: i64) ?[]const u8 {
    return switch (version) {
        1 => schema.migration_1,
        2 => schema.migration_2,
        3 => schema.migration_3,
        4 => schema.migration_4,
        5 => schema.migration_5,
        6 => schema.migration_6,
        7 => schema.migration_7,
        8 => schema.migration_8,
        9 => schema.migration_9,
        10 => schema.migration_10,
        11 => schema.migration_11,
        else => null,
    };
}

test "linked SQLite version matches the pinned amalgamation" {
    try std.testing.expectEqual(@as(c_int, 3_055_000), sqlite.sqlite3_libversion_number());
    try std.testing.expectEqual(sqlite.SQLITE_VERSION_NUMBER, sqlite.sqlite3_libversion_number());
}

test "control store creates and verifies the complete schema" {
    var store = try ControlStore.initialize(std.testing.allocator, ":memory:");
    defer store.close();

    try std.testing.expectEqual(
        schema.current_version,
        try store.schemaVersion(std.testing.allocator),
    );
    try store.integrityCheck(std.testing.allocator);
    try std.testing.expect(
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM sqlite_master WHERE type='table';",
        ) >= 20,
    );
}

test "schema checksum corruption and newer versions fail closed" {
    var database = try Database.open(std.testing.allocator, ":memory:", .create);
    defer database.close();
    try configure(&database, std.testing.allocator, true);
    try migrate(&database, std.testing.allocator);

    try database.exec(
        std.testing.allocator,
        "UPDATE schema_migrations SET checksum=printf('%064d', 0);",
    );
    try std.testing.expectError(
        error.SchemaChecksumMismatch,
        verifySchema(&database, std.testing.allocator),
    );

    try database.exec(std.testing.allocator, "PRAGMA user_version=12;");
    try std.testing.expectError(
        error.SchemaTooNew,
        verifySchema(&database, std.testing.allocator),
    );
}

test "version one databases upgrade transactionally through version eleven" {
    var database = try Database.open(std.testing.allocator, ":memory:", .create);
    defer database.close();
    try configure(&database, std.testing.allocator, true);
    try database.exec(std.testing.allocator, schema.migration_1);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(schema.migration_1, &digest, .{});
    const encoded = std.fmt.bytesToHex(digest, .lower);
    const finish = try std.fmt.allocPrint(
        std.testing.allocator,
        "INSERT INTO schema_migrations(version,applied_at,checksum) " ++
            "VALUES(1,1,'{s}'); PRAGMA user_version=1;",
        .{&encoded},
    );
    defer std.testing.allocator.free(finish);
    try database.exec(std.testing.allocator, finish);

    try migrate(&database, std.testing.allocator);
    try verifySchema(&database, std.testing.allocator);
    try std.testing.expectEqual(
        @as(i64, 1),
        try database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM pragma_table_info('audit_log') " ++
                "WHERE name='admin_token_id';",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 3),
        try database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM pragma_table_info('ratio_policies') " ++
                "WHERE name IN ('maximum_hit_and_runs'," ++
                "'restriction_seconds','seed_only_recovery');",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 5),
        try database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM pragma_table_info('snatches') " ++
                "WHERE name IN ('required_seed_seconds'," ++
                "'required_ratio_bp','grace_until','policy_generation'," ++
                "'allowed_active_violations');",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 2),
        try database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM pragma_table_info('seed_policies') " ++
                "WHERE name IN ('completion_grace_seconds'," ++
                "'allowed_active_violations');",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 4),
        try database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM pragma_table_info('accounting_sessions') " ++
                "WHERE name IN ('session_incarnation'," ++
                "'last_monotonic_seconds','completed_in_epoch'," ++
                "'epoch_downloaded');",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 1),
        try database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM sqlite_schema " ++
                "WHERE type='table' AND name='accounting_incidents';",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 3),
        try database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM sqlite_schema WHERE type='table' " ++
                "AND name IN ('bonus_policies','bonus_accrual_state'," ++
                "'bonus_accrual_sources');",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 1),
        try database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM sqlite_schema " ++
                "WHERE type='table' AND name='limit_policies';",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 3),
        try database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM pragma_table_info(" ++
                "'user_limit_overrides') WHERE name IN (" ++
                "'requests_per_second','request_burst'," ++
                "'minimum_announce_interval_seconds');",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 1),
        try database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM sqlite_schema " ++
                "WHERE type='table' AND name='anomaly_policies';",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 4),
        try database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM sqlite_schema WHERE type='table' " ++
                "AND name IN ('anomaly_response_policies'," ++
                "'anomaly_kind_policies','anomaly_score_contributions'," ++
                "'user_anomaly_scores');",
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 22),
        try database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM anomaly_kind_policies;",
        ),
    );
}

test "identity constraints and automatic totals are transactional" {
    var store = try ControlStore.initialize(std.testing.allocator, ":memory:");
    defer store.close();

    try store.database.exec(
        std.testing.allocator,
        "INSERT INTO users(name, created_at) VALUES('alice', 100);",
    );
    try std.testing.expectEqual(
        @as(i64, 1),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM user_totals;",
        ),
    );
    try std.testing.expectError(
        error.DatabaseError,
        store.database.exec(
            std.testing.allocator,
            "INSERT INTO users(name, created_at) VALUES('alice', 101);",
        ),
    );
}

test "first administrator bootstrap stores only the digest" {
    var store = try ControlStore.initialize(std.testing.allocator, ":memory:");
    defer store.close();

    const digest: [32]u8 = @splat(0x5a);
    try std.testing.expectEqual(
        @as(i64, 1),
        try store.createFirstAdmin(
            std.testing.allocator,
            "root",
            digest,
            1234,
        ),
    );
    try std.testing.expectEqual(
        @as(i64, 1),
        try store.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM admin_tokens " ++
                "WHERE length(digest)=32 AND hex(digest)=" ++
                "'5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A" ++
                "5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A';",
        ),
    );
    try std.testing.expectError(
        error.AdminAlreadyExists,
        store.createFirstAdmin(
            std.testing.allocator,
            "second",
            digest,
            1235,
        ),
    );
}

test "online backup verifies and reconciles on disk" {
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const source_path = try std.fmt.allocPrint(
        std.testing.allocator,
        ".zig-cache/tmp/{s}/source.db",
        .{&temporary.sub_path},
    );
    defer std.testing.allocator.free(source_path);
    const backup_path = try std.fmt.allocPrint(
        std.testing.allocator,
        ".zig-cache/tmp/{s}/backup.db",
        .{&temporary.sub_path},
    );
    defer std.testing.allocator.free(backup_path);

    var store = try ControlStore.initialize(
        std.testing.allocator,
        source_path,
    );
    defer store.close();
    try store.database.exec(
        std.testing.allocator,
        "INSERT INTO users(name, created_at) VALUES('backup-user', 100);",
    );
    const checkpoint = try store.checkpoint();
    try std.testing.expect(checkpoint.log_frames >= 0);
    try std.testing.expect(checkpoint.checkpointed_frames >= 0);
    try store.backupTo(std.testing.allocator, backup_path);
    try ControlStore.verifyBackup(std.testing.allocator, backup_path);

    var backup = try ControlStore.open(
        std.testing.allocator,
        backup_path,
        true,
    );
    defer backup.close();
    try std.testing.expectEqual(
        @as(i64, 1),
        try backup.database.queryInt(
            std.testing.allocator,
            "SELECT count(*) FROM users WHERE name='backup-user';",
        ),
    );
}
