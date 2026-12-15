const std = @import("std");
const policy = @import("../core/policy.zig");
const control_store = @import("../storage/control_store.zig");

pub const Options = struct {
    data_dir: []const u8,
    admin_name: []const u8 = "admin",
    plaintext: bool = false,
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
    if (!options.plaintext) {
        _ = try data_dir.createDirPathStatus(io, "tls", .default_dir);
    }

    const database_path = try std.fs.path.join(
        allocator,
        &.{ options.data_dir, "zopentracker.db" },
    );
    defer allocator.free(database_path);
    const config_path = try std.fs.path.join(
        allocator,
        &.{ options.data_dir, "zopentracker.json" },
    );
    defer allocator.free(config_path);

    const generated = try policy.generatePasskey(io);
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

    try cwd.writeFile(io, .{
        .sub_path = config_path,
        .data = if (options.plaintext) plaintext_config else tls_config,
        .flags = .{ .exclusive = true },
    });
    return .{
        .admin_id = admin_id,
        .credential = generated,
    };
}

pub fn check(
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
    return store.schemaVersion(allocator);
}

pub fn migrate(
    allocator: std.mem.Allocator,
    data_dir: []const u8,
) !i64 {
    const database_path = try std.fs.path.join(
        allocator,
        &.{ data_dir, "zopentracker.db" },
    );
    defer allocator.free(database_path);
    // Writable opens migrate on open; `migrate` additionally completes an
    // initialization that crashed before its first commit (docs/storage.md).
    var store = try control_store.ControlStore.migrate(
        allocator,
        database_path,
        0,
    );
    defer store.close();
    try store.integrityCheck(allocator);
    return store.schemaVersion(allocator);
}

pub fn backup(
    io: std.Io,
    allocator: std.mem.Allocator,
    data_dir: []const u8,
    output_path: []const u8,
) !void {
    if (output_path.len == 0) return error.InvalidBackupPath;
    if (std.Io.Dir.cwd().statFile(io, output_path, .{})) |_| {
        return error.BackupAlreadyExists;
    } else |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    }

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
    try store.backupTo(allocator, output_path);
    try control_store.ControlStore.verifyBackup(allocator, output_path);
}

pub fn verifyBackup(
    allocator: std.mem.Allocator,
    path: []const u8,
) !void {
    try control_store.ControlStore.verifyBackup(allocator, path);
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
    \\    "queue_capacity": 4096,
    \\    "maximum_batch": 4096,
    \\    "commit_interval_milliseconds": 100,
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
    \\      "handshake_timeout_seconds": 5,
    \\      "max_concurrent_handshakes": 512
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
    \\    "queue_capacity": 4096,
    \\    "maximum_batch": 4096,
    \\    "commit_interval_milliseconds": 100,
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
        std.testing.allocator,
        path,
    ));

    const config_path = try std.fs.path.join(
        std.testing.allocator,
        &.{ path, "zopentracker.json" },
    );
    defer std.testing.allocator.free(config_path);
    const config = try std.Io.Dir.cwd().readFileAlloc(
        std.testing.io,
        config_path,
        std.testing.allocator,
        .limited(64 * 1024),
    );
    defer std.testing.allocator.free(config);
    try std.testing.expect(std.mem.find(
        u8,
        config,
        "\"transport\": \"tls\"",
    ) != null);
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
    const config_path = try std.fs.path.join(
        std.testing.allocator,
        &.{ path, "zopentracker.json" },
    );
    defer std.testing.allocator.free(config_path);
    const config = try std.Io.Dir.cwd().readFileAlloc(
        std.testing.io,
        config_path,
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
    try backup(
        std.testing.io,
        std.testing.allocator,
        path,
        output,
    );
    try verifyBackup(std.testing.allocator, output);
    try std.testing.expectError(
        error.BackupAlreadyExists,
        backup(
            std.testing.io,
            std.testing.allocator,
            path,
            output,
        ),
    );
}
