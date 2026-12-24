const std = @import("std");
const policy = @import("../core/policy.zig");
const control_store = @import("../storage/control_store.zig");
const partitions = control_store.partitions;

pub const Options = struct {
    data_dir: []const u8,
    admin_name: []const u8 = "admin",
    plaintext: bool = false,
    local_only: bool = false,
    /// Plain HTTP and UDP for the whole local network, found by name.
    lan: bool = false,
    /// Loopback plaintext tracker on ephemeral ports with no management
    /// listener, for applications that manage the service in-process.
    embedded: bool = false,
    /// Tracker TCP and UDP port written for `embedded`.
    tracker_port: u16 = 6969,
};

pub const Result = struct {
    admin_id: i64,
    credential: policy.GeneratedPasskey,
};

pub fn initialize(
    io: std.Io,
    allocator: std.mem.Allocator,
    options: Options,
    now: i64,
) !Result {
    if (options.data_dir.len == 0) return error.InvalidDataDirectory;
    if (options.admin_name.len == 0 or options.admin_name.len > 128)
        return error.InvalidAdminName;

    const cwd = std.Io.Dir.cwd();
    const status = try cwd.createDirPathStatus(
        io,
        options.data_dir,
        .default_dir,
    );
    var data_dir = try cwd.openDir(io, options.data_dir, .{ .iterate = true });
    defer data_dir.close(io);
    if (status == .existed) {
        var iterator = data_dir.iterate();
        if (try iterator.next(io) != null) return error.DataDirectoryNotEmpty;
    }
    if (!options.plaintext and !options.embedded) {
        _ = try data_dir.createDirPathStatus(io, "tls", .default_dir);
    }

    const database_path = try std.fs.path.join(
        allocator,
        &.{ options.data_dir, "zopentracker.db" },
    );
    defer allocator.free(database_path);
    const output_config = try std.fs.path.join(
        allocator,
        &.{ options.data_dir, "zopentracker.json" },
    );
    defer allocator.free(output_config);

    var generated = try policy.generatePasskey(io);
    defer std.crypto.secureZero(u8, &generated.token);
    const digest = try policy.decodeHex(32, &generated.digest);

    var store = try control_store.ControlStore.initialize(
        allocator,
        database_path,
        now,
    );
    defer store.close();
    const admin_id = try store.createFirstAdmin(
        allocator,
        options.admin_name,
        digest,
        now,
    );
    try store.integrityCheck(allocator);

    var embedded_buffer: [embedded_config.len + 16]u8 = undefined;
    const embedded_text = if (options.embedded) blk: {
        if (options.tracker_port == 0) return error.InvalidTrackerPort;
        break :blk try std.fmt.bufPrint(
            &embedded_buffer,
            embedded_config,
            .{ options.tracker_port, options.tracker_port },
        );
    } else "";
    try cwd.writeFile(io, .{
        .sub_path = output_config,
        .data = if (options.embedded) embedded_text else if (options.lan) lan_config else if (options.local_only) local_config else if (options.plaintext) plaintext_config else tls_config,
        .flags = .{ .exclusive = true },
    });
    // The files themselves are on the drive, but not yet their names.
    syncDirectory(io, database_path);
    return .{
        .admin_id = admin_id,
        .credential = generated,
    };
}

pub fn check(
    io: std.Io,
    allocator: std.mem.Allocator,
    data_dir: []const u8,
) !i64 {
    const database_path = try std.fs.path.join(
        allocator,
        &.{ data_dir, "zopentracker.db" },
    );
    defer allocator.free(database_path);
    var store = try control_store.ControlStore.open(
        allocator,
        database_path,
        true,
    );
    defer store.close();
    try store.integrityCheck(allocator);
    try checkPartitions(io, allocator, &store, database_path, .{ .read_only = true });
    return store.schemaVersion(allocator);
}

pub fn migrate(
    io: std.Io,
    allocator: std.mem.Allocator,
    data_dir: []const u8,
) !i64 {
    const database_path = try std.fs.path.join(
        allocator,
        &.{ data_dir, "zopentracker.db" },
    );
    defer allocator.free(database_path);
    _ = try control_store.upgrade.run(io, allocator, database_path, .{});
    // Also completes an initialization that crashed before its first commit
    // (docs/storage.md).
    var store = try control_store.ControlStore.migrate(
        allocator,
        database_path,
        0,
    );
    defer store.close();
    try store.integrityCheck(allocator);
    try checkPartitions(io, allocator, &store, database_path, .{ .read_only = true });
    return store.schemaVersion(allocator);
}

/// Copies the database, also while the tracker uses it, to a new file that
/// only its owner may read. The copy has a temporary name until it is complete
/// and checked, and it never replaces a file.
pub fn backup(
    io: std.Io,
    allocator: std.mem.Allocator,
    database_path: []const u8,
    output_path: []const u8,
) !void {
    var store = try control_store.ControlStore.open(allocator, database_path, true);
    defer store.close();
    var set = try partitions.Set.open(io, allocator, &store, database_path, .{ .read_only = true });
    defer set.close();
    try backupStore(io, allocator, &store, &set, output_path);
}

/// The files of a split site, `set`, get the name `output_path` with their
/// number. The one without a number comes last: without it there is no backup.
pub fn backupStore(
    io: std.Io,
    allocator: std.mem.Allocator,
    store: *control_store.ControlStore,
    set: *partitions.Set,
    output_path: []const u8,
) !void {
    if (output_path.len == 0) return error.InvalidBackupPath;
    const cwd = std.Io.Dir.cwd();
    var arena_state: std.heap.ArenaAllocator = .init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const File = struct { source: *control_store.Store, name: []const u8, partial: []const u8, lock: []const u8 };
    const files = try arena.alloc(File, set.files.len + 1);
    for (files, 0..) |*file, number| {
        const main = number == set.files.len;
        const suffix = partitions.suffix(if (main) 0 else @intCast(number));
        const end: []const u8 = if (main) "" else &suffix;
        file.* = .{
            .source = if (main) store else &set.files[number],
            .name = try std.mem.concat(arena, u8, &.{ output_path, end }),
            .partial = try std.mem.concat(arena, u8, &.{ output_path, partial_suffix, end }),
            .lock = try std.mem.concat(arena, u8, &.{ output_path, partial_suffix, end, "-lck" }),
        };
    }
    const main = files[files.len - 1];
    if (try isTaken(io, main.name)) return error.BackupAlreadyExists;
    for (files) |file| for ([_][]const u8{ file.name, file.partial, file.lock }) |name|
        if (try isTaken(io, name)) return error.BackupIncomplete;

    var copied: usize = 0;
    var named: usize = 0;
    errdefer {
        for (files[named..copied]) |file| cwd.deleteFile(io, file.partial) catch {};
        for (files[0..named]) |file| cwd.deleteFile(io, file.name) catch {};
    }
    {
        const states = try arena.alloc(control_store.Tx, files.len);
        try startTogether(io, store, set, states);
        defer for (states) |*state| state.deinit();
        // libmdbx creates copies that the group can read.
        const old_mask = if (is_windows) {} else std.c.umask(0o077);
        defer if (!is_windows) {
            _ = std.c.umask(old_mask);
        };
        for (files, states) |file, *state| {
            control_store.Store.copyTo(state, file.partial) catch |err|
                return if (err == error.BackupAlreadyExists) error.BackupIncomplete else err;
            copied += 1;
        }
    }
    {
        defer for (files) |file| cwd.deleteFile(io, file.lock) catch {};
        verifyBackup(io, allocator, main.partial) catch |err| switch (err) {
            error.Corrupted,
            error.IntegrityCheckFailed,
            error.SchemaNotInitialized,
            error.PartitionMissing,
            error.PartitionForeign,
            error.PartitionNewer,
            error.PartitionOlder,
            error.PartitionListDamaged,
            => return error.BackupDamaged,
            else => return err,
        };
    }
    for (files) |file| {
        // Take the name first: renaming alone could replace a file that somebody
        // created meanwhile, and not every file system can rename without that.
        const reserved = cwd.createFile(io, file.name, .{ .exclusive = true, .permissions = privateKeyPermissions() }) catch |err|
            return if (err == error.PathAlreadyExists) error.BackupAlreadyExists else err;
        reserved.close(io);
        cwd.rename(file.partial, cwd, file.name, io) catch |err| {
            cwd.deleteFile(io, file.name) catch {};
            return err;
        };
        named += 1;
        // All the others are there for good before the last one appears.
        if (named + 1 >= files.len) syncDirectory(io, output_path);
    }
}

fn isTaken(io: std.Io, path: []const u8) !bool {
    _ = std.Io.Dir.cwd().statFile(io, path, .{ .follow_symlinks = false }) catch |err|
        return if (err == error.FileNotFound) false else err;
    return true;
}

/// Read transactions on all files, the main one last, that belong together. The
/// tracker goes on writing: only a change to the main file while they start
/// means another try. A partition may be ahead of the main file, as after a
/// crash, but it never knows a user or a torrent that the main file does not.
fn startTogether(io: std.Io, store: *control_store.Store, set: *partitions.Set, states: []control_store.Tx) !void {
    for (0..1000) |_| {
        const last = states.len - 1;
        states[last] = try store.read();
        var started: usize = 0;
        errdefer {
            for (states[0..started]) |*state| state.deinit();
            states[last].deinit();
        }
        for (set.files, states[0..last]) |*file, *state| {
            state.* = try file.read();
            started += 1;
        }
        if (last == 0) return;
        {
            var now = try store.read();
            defer now.deinit();
            if (now.txn.number() == states[last].txn.number()) return;
        }
        try io.sleep(.fromMilliseconds(1), .awake);
        for (states) |*state| state.deinit();
    }
    return error.Busy;
}

pub const partial_suffix = ".incomplete";
const is_windows = @import("builtin").os.tag == .windows;

/// Makes the new name in the directory of `path` survive a power cut, where
/// the system can do that.
pub fn syncDirectory(io: std.Io, path: []const u8) void {
    if (is_windows) return;
    const directory = std.Io.Dir.cwd().openFile(io, std.fs.path.dirname(path) orelse ".", .{}) catch return;
    defer directory.close(io);
    directory.sync(io) catch {};
}

pub fn verifyBackup(io: std.Io, allocator: std.mem.Allocator, path: []const u8) !void {
    try control_store.ControlStore.verifyBackup(allocator, path);
    var store = try control_store.Store.openSource(allocator, path);
    defer store.close();
    try checkPartitions(io, allocator, &store, path, .{ .read_only = true, .exclusive = true });
}

fn checkPartitions(
    io: std.Io,
    allocator: std.mem.Allocator,
    store: *control_store.Store,
    path: []const u8,
    access: partitions.Access,
) !void {
    var set = try partitions.Set.open(io, allocator, store, path, access);
    defer set.close();
    try set.check(store);
}

const tls_config =
    \\{
    \\  "version": 2,
    \\  "data": {
    \\    "database_file": "zopentracker.db"
    \\  },
    \\  "accounting": {
    \\    "enabled": true,
    \\    "history_key_file": "accounting-history.key",
    \\    "queue_capacity": 16384,
    \\    "maximum_batch": 4096,
    \\    "commit_interval_milliseconds": 5000,
    \\    "database_busy_timeout_milliseconds": 100,
    \\    "seed_grace_seconds": 120,
    \\    "wal_checkpoint_bytes": 67108864,
    \\    "wal_checkpoint_interval_seconds": 60
    \\  },
    \\  "reachability": {
    \\    "enabled": false,
    \\    "queue_capacity_per_worker": 64,
    \\    "workers": 2,
    \\    "connect_timeout_milliseconds": 1500,
    \\    "prefix_interval_seconds": 300,
    \\    "max_prefixes": 16384
    \\  },
    \\  "network": {
    \\    "mode": "dual_stack",
    \\    "bind": "::",
    \\    "tracker_tcp_port": 6969,
    \\    "tracker_udp_port": 6969
    \\  },
    \\  "tracker_tcp": {
    \\    "transport": "tls",
    \\    "tls": {
    \\      "certificate_chain_file": "tls/tracker-chain.pem",
    \\      "private_key_file": "tls/tracker-key.pem",
    \\      "minimum_version": "tls1_2",
    \\      "handshake_timeout_seconds": 5
    \\    }
    \\  },
    \\  "private": {
    \\    "enabled": false,
    \\    "allow_insecure_plaintext": false,
    \\    "allow_udp_bep41_announce": false
    \\  }
    \\}
    \\
;

const plaintext_config =
    \\{
    \\  "version": 2,
    \\  "data": {
    \\    "database_file": "zopentracker.db"
    \\  },
    \\  "accounting": {
    \\    "enabled": true,
    \\    "history_key_file": "accounting-history.key",
    \\    "queue_capacity": 16384,
    \\    "maximum_batch": 4096,
    \\    "commit_interval_milliseconds": 5000,
    \\    "database_busy_timeout_milliseconds": 100,
    \\    "seed_grace_seconds": 120,
    \\    "wal_checkpoint_bytes": 67108864,
    \\    "wal_checkpoint_interval_seconds": 60
    \\  },
    \\  "reachability": {
    \\    "enabled": false,
    \\    "queue_capacity_per_worker": 64,
    \\    "workers": 2,
    \\    "connect_timeout_milliseconds": 1500,
    \\    "prefix_interval_seconds": 300,
    \\    "max_prefixes": 16384
    \\  },
    \\  "network": {
    \\    "mode": "dual_stack",
    \\    "bind": "::",
    \\    "tracker_tcp_port": 6969,
    \\    "tracker_udp_port": 6969
    \\  },
    \\  "tracker_tcp": {
    \\    "transport": "plaintext"
    \\  },
    \\  "private": {
    \\    "enabled": false,
    \\    "allow_insecure_plaintext": false,
    \\    "allow_udp_bep41_announce": false
    \\  }
    \\}
    \\
;

test "initialization creates TLS-default database and rejects reuse" {
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const path = try std.fmt.allocPrint(
        std.testing.allocator,
        ".zig-cache/tmp/{s}/data",
        .{&temporary.sub_path},
    );
    defer std.testing.allocator.free(path);

    const result = try initialize(
        std.testing.io,
        std.testing.allocator,
        .{ .data_dir = path, .admin_name = "operator" },
        1234,
    );
    try std.testing.expectEqual(@as(i64, 1), result.admin_id);
    try std.testing.expectEqual(@as(i64, control_store.current_format), try check(
        std.testing.io,
        std.testing.allocator,
        path,
    ));

    const output_config = try std.fs.path.join(
        std.testing.allocator,
        &.{ path, "zopentracker.json" },
    );
    defer std.testing.allocator.free(output_config);
    const config = try std.Io.Dir.cwd().readFileAlloc(
        std.testing.io,
        output_config,
        std.testing.allocator,
        .limited(64 * 1024),
    );
    defer std.testing.allocator.free(config);
    try std.testing.expect(std.mem.find(
        u8,
        config,
        "\"transport\": \"tls\"",
    ) != null);
    // Left out, so that it follows the number of connections.
    try std.testing.expect(std.mem.find(u8, config, "max_concurrent_handshakes") == null);
    const tls_path = try std.fs.path.join(
        std.testing.allocator,
        &.{ path, "tls" },
    );
    defer std.testing.allocator.free(tls_path);
    var tls_directory = try std.Io.Dir.cwd().openDir(
        std.testing.io,
        tls_path,
        .{},
    );
    tls_directory.close(std.testing.io);

    try std.testing.expectError(
        error.DataDirectoryNotEmpty,
        initialize(
            std.testing.io,
            std.testing.allocator,
            .{ .data_dir = path },
            1235,
        ),
    );
}

test "explicit plaintext initialization never pretends to be TLS" {
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const path = try std.fmt.allocPrint(
        std.testing.allocator,
        ".zig-cache/tmp/{s}/plain",
        .{&temporary.sub_path},
    );
    defer std.testing.allocator.free(path);

    _ = try initialize(
        std.testing.io,
        std.testing.allocator,
        .{ .data_dir = path, .plaintext = true },
        1234,
    );
    const output_config = try std.fs.path.join(
        std.testing.allocator,
        &.{ path, "zopentracker.json" },
    );
    defer std.testing.allocator.free(output_config);
    const config = try std.Io.Dir.cwd().readFileAlloc(
        std.testing.io,
        output_config,
        std.testing.allocator,
        .limited(64 * 1024),
    );
    defer std.testing.allocator.free(config);
    try std.testing.expect(std.mem.find(
        u8,
        config,
        "\"transport\": \"plaintext\"",
    ) != null);
    try std.testing.expect(std.mem.find(u8, config, "\"tls\"") == null);
    const tls_path = try std.fs.path.join(
        std.testing.allocator,
        &.{ path, "tls" },
    );
    defer std.testing.allocator.free(tls_path);
    try std.testing.expectError(
        error.FileNotFound,
        std.Io.Dir.cwd().openDir(std.testing.io, tls_path, .{}),
    );
}

test "bootstrap backup is verified and never overwrites" {
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const path = try std.fmt.allocPrint(
        std.testing.allocator,
        ".zig-cache/tmp/{s}/backup-source",
        .{&temporary.sub_path},
    );
    defer std.testing.allocator.free(path);
    const output = try std.fmt.allocPrint(
        std.testing.allocator,
        ".zig-cache/tmp/{s}/control.backup",
        .{&temporary.sub_path},
    );
    defer std.testing.allocator.free(output);

    _ = try initialize(
        std.testing.io,
        std.testing.allocator,
        .{ .data_dir = path },
        1234,
    );
    const database = try std.fs.path.join(std.testing.allocator, &.{ path, "zopentracker.db" });
    defer std.testing.allocator.free(database);
    const io = std.testing.io;
    const partial = try std.mem.concat(std.testing.allocator, u8, &.{ output, partial_suffix });
    defer std.testing.allocator.free(partial);
    // What an interrupted backup left is not touched.
    try temporary.dir.writeFile(io, .{ .sub_path = "control.backup" ++ partial_suffix, .data = "left" });
    try std.testing.expectError(error.BackupIncomplete, backup(io, std.testing.allocator, database, output));
    try temporary.dir.deleteFile(io, "control.backup" ++ partial_suffix);

    try backup(io, std.testing.allocator, database, output);
    try std.testing.expectError(error.BackupAlreadyExists, backup(io, std.testing.allocator, database, output));
    // Nothing else stays behind.
    for ([_][]const u8{ partial_suffix, partial_suffix ++ "-lck" }) |suffix| {
        const left = try std.mem.concat(std.testing.allocator, u8, &.{ output, suffix });
        defer std.testing.allocator.free(left);
        try std.testing.expectError(error.FileNotFound, std.Io.Dir.cwd().access(io, left, .{}));
    }
    if (!is_windows) {
        const stat = try std.Io.Dir.cwd().statFile(io, output, .{});
        try std.testing.expectEqual(0o600, stat.permissions.toMode() & 0o777);
    }
    try verifyBackup(io, std.testing.allocator, output);

    // The same for a site with many files.
    try control_store.split.run(io, std.testing.allocator, database, .{});
    const second = try std.mem.concat(std.testing.allocator, u8, &.{ output, "2" });
    defer std.testing.allocator.free(second);
    try temporary.dir.writeFile(io, .{ .sub_path = "control.backup2.p07", .data = "left" });
    try std.testing.expectError(error.BackupIncomplete, backup(io, std.testing.allocator, database, second));
    try temporary.dir.deleteFile(io, "control.backup2.p07");
    try backup(io, std.testing.allocator, database, second);
    try std.testing.expectError(error.BackupAlreadyExists, backup(io, std.testing.allocator, database, second));
    try verifyBackup(io, std.testing.allocator, second);
    var folder = try temporary.dir.openDir(io, ".", .{ .iterate = true });
    defer folder.close(io);
    var entries = folder.iterate();
    var found: usize = 0;
    while (try entries.next(io)) |entry| {
        if (!std.mem.startsWith(u8, entry.name, "control.backup2")) continue;
        try std.testing.expect(std.mem.find(u8, entry.name, partial_suffix) == null);
        // The check above made lock files.
        if (!std.mem.endsWith(u8, entry.name, "-lck")) found += 1;
    }
    try std.testing.expectEqual(partitions.count + 1, found);
    try temporary.dir.deleteFile(io, "control.backup2.p07");
    try std.testing.expectError(error.PartitionMissing, verifyBackup(io, std.testing.allocator, second));
}

fn formatCertificateTime(seconds: u64) ![15:0]u8 {
    const epoch = std.time.epoch.EpochSeconds{ .secs = seconds };
    const year_day = epoch.getEpochDay().calculateYearDay();
    if (year_day.year > 9999) return error.InvalidCertificateTime;
    const month_day = year_day.calculateMonthDay();
    const day_seconds = epoch.getDaySeconds();
    var result: [15:0]u8 = @splat(0);
    const formatted = try std.fmt.bufPrint(
        result[0..14],
        "{d:0>4}{d:0>2}{d:0>2}{d:0>2}{d:0>2}{d:0>2}",
        .{
            year_day.year,
            month_day.month.numeric(),
            @as(u8, month_day.day_index) + 1,
            day_seconds.getHoursIntoDay(),
            day_seconds.getMinutesIntoHour(),
            day_seconds.getSecondsIntoMinute(),
        },
    );
    if (formatted.len != 14) return error.InvalidCertificateTime;
    return result;
}

pub fn privateKeyPermissions() std.Io.File.Permissions {
    if (comptime @import("builtin").os.tag == .windows)
        return .default_file;
    return std.Io.File.Permissions.fromMode(0o600);
}

fn writeGeneratedPair(
    io: std.Io,
    public_path: []const u8,
    public_bytes: []const u8,
    private_path: []const u8,
    private_bytes: []const u8,
) !void {
    if (std.mem.eql(u8, public_path, private_path))
        return error.OutputPathsMustDiffer;
    const cwd = std.Io.Dir.cwd();
    var private_atomic = try cwd.createFileAtomic(io, private_path, .{
        .permissions = privateKeyPermissions(),
    });
    defer private_atomic.deinit(io);
    var public_atomic = try cwd.createFileAtomic(io, public_path, .{});
    defer public_atomic.deinit(io);

    try private_atomic.file.writeStreamingAll(io, private_bytes);
    try private_atomic.file.sync(io);
    try public_atomic.file.writeStreamingAll(io, public_bytes);
    try public_atomic.file.sync(io);

    try private_atomic.link(io);
    public_atomic.link(io) catch |err| {
        cwd.deleteFile(io, private_path) catch {};
        return err;
    };
}

// A format string: braces are doubled.
const embedded_config =
    \\{{
    \\  "version": 2,
    \\  "data": {{"database_file": "zopentracker.db"}},
    \\  "network": {{"mode": "ipv6_only", "bind": "::1",
    \\    "tracker_tcp_port": {d}, "tracker_udp_port": {d}, "tcp_workers": 2}},
    \\  "udp": {{"workers": 1}},
    \\  "tracker_tcp": {{"transport": "plaintext"}},
    \\  "private": {{"enabled": false}},
    \\  "admin": {{"enabled": false}},
    \\  "management": {{"remote_enabled": false}},
    \\  "accounting": {{"enabled": true, "history_key_file": "accounting-history.key"}}
    \\}}
    \\
;

pub const staging = ".tracker-data.initializing";
pub const config_path = "tracker-data/zopentracker.json";
const local_config =
    \\{
    \\  "version": 2,
    \\  "data": {"database_file": "zopentracker.db"},
    \\  "network": {"mode": "ipv6_only", "bind": "::1"},
    \\  "tracker": {"auto_register_public": false},
    \\  "tracker_tcp": {"transport": "tls", "tls": {
    \\    "certificate_chain_file": "tls/tracker-chain.pem",
    \\    "private_key_file": "tls/tracker-key.pem"
    \\  }},
    \\  "private": {"enabled": false},
    \\  "admin": {"enabled": true, "bind": "::1", "port": 9090},
    \\  "management": {"remote_enabled": false},
    \\  "accounting": {"enabled": true, "history_key_file": "accounting-history.key"}
    \\}
;

/// `ZOPENTRACKER_SETUP=lan` (docs/local-networks.md). The rate limits count
/// each IPv6 /64 as one client, and here that is everybody.
const lan_config =
    \\{
    \\  "version": 2,
    \\  "data": {"database_file": "zopentracker.db"},
    \\  "network": {"mode": "dual_stack", "bind": "::", "tracker_tcp_port": 6969, "tracker_udp_port": 6969},
    \\  "tracker": {"auto_register_public": true, "announce_interval_seconds": 300, "peer_timeout_seconds": 900},
    \\  "tracker_tcp": {"transport": "plaintext"},
    \\  "local_network": {"enabled": true, "restrict": true, "mdns": true, "mdns_name": "zopentracker", "sites": []},
    \\  "rate_limits": {"requests_per_second": 2000, "burst": 10000},
    \\  "private": {"enabled": false},
    \\  "admin": {"enabled": true, "bind": "::1", "port": 9090},
    \\  "management": {"remote_enabled": false},
    \\  "accounting": {"enabled": true, "history_key_file": "accounting-history.key"}
    \\}
    \\
;

test "the LAN configuration is valid" {
    const config = @import("../config.zig");
    const parsed = try std.json.parseFromSlice(config.Config, std.testing.allocator, lan_config, .{ .ignore_unknown_fields = false });
    defer parsed.deinit();
    try parsed.value.validate();
    try std.testing.expect(parsed.value.local_network.mdns and parsed.value.local_network.restrict);
}

/// Create only an entirely new workspace. An incomplete existing workspace
/// must be recovered by the operator. Never replace it or reissue credentials.
pub fn ensureLocal(io: std.Io, allocator: std.mem.Allocator, lan: bool) !bool {
    const cwd = std.Io.Dir.cwd();
    if (cwd.statFile(io, "tracker-data", .{ .follow_symlinks = false })) |stat| {
        if (stat.kind != .directory) return error.InvalidDataDirectory;
        return false;
    } else |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    }
    if (comptime @import("builtin").os.tag == .windows) {
        try createPrivateWindowsDirectory();
    } else {
        cwd.createDir(io, staging, .fromMode(0o700)) catch |err|
            return if (err == error.PathAlreadyExists) error.FirstStartUnfinished else err;
    }
    // Only the process that created this directory can populate or clean it.
    errdefer cwd.deleteTree(io, staging) catch {};
    const seconds = std.Io.Clock.real.now(io).toSeconds();
    if (seconds < 0) return error.InvalidCertificateTime;
    var result = try initialize(io, allocator, .{ .data_dir = staging, .local_only = true, .lan = lan, .plaintext = lan }, seconds);
    defer std.crypto.secureZero(u8, &result.credential.token);
    if (!lan) try generateCertificate(io, allocator, @intCast(seconds));
    try cwd.writeFile(io, .{
        .sub_path = staging ++ "/initial-admin.token",
        .data = &result.credential.token,
        .flags = .{ .exclusive = true, .permissions = privateKeyPermissions() },
    });
    try cwd.renamePreserve(staging, cwd, "tracker-data", io);
    return true;
}

fn generateCertificate(io: std.Io, allocator: std.mem.Allocator, now: u64) !void {
    const start = try formatCertificateTime(now -| 60);
    const end = try formatCertificateTime(now + 365 * std.time.s_per_day);
    const tls = @import("../tls/mbedtls.zig");
    var cert: [8192]u8 = undefined;
    var key: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &key);
    var diagnostic: [tls.error_buffer_length]u8 = @splat(0);
    const pair = try tls.generateSelfSigned(allocator, "localhost", &start, &end, &cert, &key, &diagnostic);
    try writeGeneratedPair(io, staging ++ "/tls/tracker-chain.pem", pair.certificate, staging ++ "/tls/tracker-key.pem", pair.private_key);
}

fn createPrivateWindowsDirectory() !void {
    const win = struct {
        const Attributes = extern struct { size: u32, descriptor: ?*anyopaque, inherit: i32 };
        extern "advapi32" fn ConvertStringSecurityDescriptorToSecurityDescriptorW([*:0]const u16, u32, *?*anyopaque, ?*u32) callconv(.winapi) i32;
        extern "kernel32" fn LocalFree(?*anyopaque) callconv(.winapi) ?*anyopaque;
        extern "kernel32" fn CreateDirectoryW([*:0]const u16, *const Attributes) callconv(.winapi) i32;
        extern "kernel32" fn GetLastError() callconv(.winapi) u32;
    };
    // Protected DACL. Only the owner and SYSTEM inherit access to the files.
    const sddl = std.unicode.utf8ToUtf16LeStringLiteral("D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)");
    var attrs = win.Attributes{ .size = @sizeOf(win.Attributes), .descriptor = null, .inherit = 0 };
    if (win.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, &attrs.descriptor, null) == 0)
        return error.CannotProtectDataDirectory;
    defer _ = win.LocalFree(attrs.descriptor);
    if (win.CreateDirectoryW(std.unicode.utf8ToUtf16LeStringLiteral(staging), &attrs) == 0)
        return switch (win.GetLastError()) {
            5 => error.AccessDenied,
            19 => error.ReadOnlyFileSystem,
            112 => error.NoSpaceLeft,
            183 => error.FirstStartUnfinished,
            else => error.CannotCreateDataDirectory,
        };
}
