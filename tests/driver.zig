//! Integration-only harness for offline fixture operations. It never talks
//! to a running tracker: tests drive management through the HTTP API.
//! Never imported by the tracker executable or by the embedded API.
const std = @import("std");
const builtin = @import("builtin");
const zt = @import("zopentracker");
const log = zt.logging;

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const allocator = std.heap.smp_allocator;
    const args = try init.minimal.args.toSlice(arena);
    log.configure(std.Io.File.stderr().isTty(init.io) catch false, false);

    if (args.len == 1) return error.MissingTestOperation;
    if (std.mem.eql(u8, args[1], "init")) return runInit(init, allocator, args);
    if (std.mem.eql(u8, args[1], "database")) return runDatabase(init.io, allocator, args);
    if (std.mem.eql(u8, args[1], "backup")) return runBackup(init.io, allocator, args);
    if (std.mem.eql(u8, args[1], "break-evaluation")) return breakEvaluation(allocator, args);
    if (std.mem.eql(u8, args[1], "tls")) return runTls(init.io, allocator, args);

    if (std.mem.eql(u8, args[1], "local-network")) {
        if (comptime builtin.os.tag != .linux) return error.LinuxOnly;
        return @import("local_network.zig").run(init, args);
    }

    var check_only = false;
    var config_path: ?[]const u8 = null;
    var i: usize = 1;
    if (std.mem.eql(u8, args[i], "check-config")) {
        check_only = true;
        i += 1;
    }
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--config") and i + 1 < args.len) {
            i += 1;
            config_path = args[i];
        } else {
            log.err("unknown or incomplete command-line argument", .{});
            return error.InvalidArguments;
        }
    }
    const path = config_path orelse return error.MissingConfigPath;
    if (check_only) return if (zt.commands.check(init.io, arena, path, args)) {} else error.ProblemsFound;
    try zt.tls.useOwnMemory();
    return zt.serve(init, path);
}

fn runInit(
    init: std.process.Init,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    var data_dir: ?[]const u8 = null;
    var admin_name: []const u8 = "admin";
    var plaintext = false;
    var i: usize = 2;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--data-dir") and i + 1 < args.len) {
            i += 1;
            data_dir = args[i];
        } else if (std.mem.eql(u8, args[i], "--admin-name") and i + 1 < args.len) {
            i += 1;
            admin_name = args[i];
        } else if (std.mem.eql(u8, args[i], "--plaintext")) {
            plaintext = true;
        } else {
            return error.InvalidInitArgument;
        }
    }
    const directory = data_dir orelse return error.MissingDataDirectory;
    const result = try zt.bootstrap.initialize(
        init.io,
        allocator,
        .{
            .data_dir = directory,
            .admin_name = admin_name,
            .plaintext = plaintext,
        },
        zt.server.realNowSeconds(init.io),
    );
    std.debug.print(
        \\initialized ZOpenTracker data at: {s}
        \\administrator: {s} (id {d})
        \\admin token (show once): {s}
        \\configuration transport: {s}
        \\
    , .{
        directory,
        admin_name,
        result.admin_id,
        &result.credential.token,
        if (plaintext) "plaintext (explicit)" else "TLS (default)",
    });
    if (!plaintext) {
        std.debug.print(
            "install the configured certificate and private key before serving\n",
            .{},
        );
    }
}

fn runDatabase(
    io: std.Io,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 3) return error.MissingDatabaseCommand;
    const command = args[2];
    var data_dir: ?[]const u8 = null;
    var i: usize = 3;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--data-dir") and i + 1 < args.len) {
            i += 1;
            data_dir = args[i];
        } else {
            return error.InvalidDatabaseArgument;
        }
    }
    const directory = data_dir orelse return error.MissingDataDirectory;
    const version = if (std.mem.eql(u8, command, "check"))
        try zt.bootstrap.check(io, allocator, directory)
    else if (std.mem.eql(u8, command, "migrate"))
        try zt.bootstrap.migrate(io, allocator, directory)
    else
        return error.UnknownDatabaseCommand;
    std.debug.print(
        "database {s} succeeded: schema version {d}\n",
        .{ command, version },
    );
}

/// Stores an anomaly of an unknown kind, which the heuristic evaluation of a
/// running tracker cannot process.
fn breakEvaluation(allocator: std.mem.Allocator, args: []const []const u8) !void {
    if (args.len != 3) return error.MissingDatabasePath;
    var store = try zt.control_store.Store.open(allocator, args[2], false);
    defer store.close();
    var tx = try store.write();
    defer tx.deinit();
    _ = try zt.control_store.model.Anomalies.insert(&tx, .{
        .user_id = 1,
        .kind = "unknown",
        .severity = 1,
        .evidence_json = "{}",
        .first_seen_at = 1,
        .last_seen_at = 1,
        .state = .open,
    });
    try tx.commit();
}

fn runBackup(
    io: std.Io,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 3) return error.MissingBackupCommand;
    if (std.mem.eql(u8, args[2], "verify")) {
        if (args.len != 4) return error.InvalidBackupArgument;
        try zt.bootstrap.verifyBackup(io, allocator, args[3]);
        std.debug.print("backup verified: {s}\n", .{args[3]});
        return;
    }
    if (!std.mem.eql(u8, args[2], "create"))
        return error.UnknownBackupCommand;
    var data_dir: ?[]const u8 = null;
    var output: ?[]const u8 = null;
    var i: usize = 3;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--data-dir") and i + 1 < args.len) {
            i += 1;
            data_dir = args[i];
        } else if (std.mem.eql(u8, args[i], "--out") and i + 1 < args.len) {
            i += 1;
            output = args[i];
        } else {
            return error.InvalidBackupArgument;
        }
    }
    const directory = data_dir orelse return error.MissingDataDirectory;
    const path = output orelse return error.MissingBackupPath;
    const database = try std.fs.path.join(allocator, &.{ directory, "zopentracker.db" });
    defer allocator.free(database);
    try zt.bootstrap.backup(io, allocator, database, path);
    std.debug.print("backup created and verified: {s}\n", .{path});
}

fn runTls(
    io: std.Io,
    allocator: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len < 3) return error.MissingTlsCommand;
    const command = args[2];
    var certificate: ?[]const u8 = null;
    var private_key: ?[]const u8 = null;
    var hostname: ?[]const u8 = null;
    var output_path: ?[]const u8 = null;
    var key_output_path: ?[]const u8 = null;
    var days: ?u16 = null;
    var i: usize = 3;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--cert") and i + 1 < args.len) {
            i += 1;
            certificate = args[i];
        } else if (std.mem.eql(u8, args[i], "--key") and i + 1 < args.len) {
            i += 1;
            private_key = args[i];
        } else if (std.mem.eql(u8, args[i], "--hostname") and i + 1 < args.len) {
            i += 1;
            hostname = args[i];
        } else if (std.mem.eql(u8, args[i], "--out") and i + 1 < args.len) {
            i += 1;
            output_path = args[i];
        } else if (std.mem.eql(u8, args[i], "--cert-out") and i + 1 < args.len) {
            i += 1;
            output_path = args[i];
        } else if (std.mem.eql(u8, args[i], "--key-out") and i + 1 < args.len) {
            i += 1;
            key_output_path = args[i];
        } else if (std.mem.eql(u8, args[i], "--days") and i + 1 < args.len) {
            i += 1;
            days = std.fmt.parseInt(u16, args[i], 10) catch
                return error.InvalidCertificateLifetime;
        } else {
            return error.InvalidTlsArgument;
        }
    }
    var error_buffer: [zt.tls.error_buffer_length]u8 = @splat(0);
    if (std.mem.eql(u8, command, "generate-self-signed")) {
        if (certificate != null or private_key != null)
            return error.InvalidTlsArgument;
        const lifetime_days = days orelse
            return error.MissingCertificateLifetime;
        if (lifetime_days == 0 or lifetime_days > 3650)
            return error.InvalidCertificateLifetime;
        const real_seconds = std.Io.Clock.real.now(io).toSeconds();
        if (real_seconds < 0) return error.InvalidCertificateTime;
        const now: u64 = @intCast(real_seconds);
        const lifetime_seconds = @as(u64, lifetime_days) * 24 * 60 * 60;
        const expires = std.math.add(u64, now, lifetime_seconds) catch
            return error.InvalidCertificateLifetime;
        var not_before = try formatCertificateTime(now);
        var not_after = try formatCertificateTime(expires);
        var cert: [8192]u8 = undefined;
        var key: [4096]u8 = undefined;
        const generated = zt.tls.generateSelfSigned(
            allocator,
            hostname orelse return error.MissingHostname,
            &not_before,
            &not_after,
            &cert,
            &key,
            &error_buffer,
        ) catch |err| {
            log.err(
                "self-signed certificate generation failed: {s}: {s}",
                .{ @errorName(err), std.mem.sliceTo(&error_buffer, 0) },
            );
            return err;
        };
        const certificate_path = output_path orelse
            return error.MissingCertificateOutputPath;
        const key_path = key_output_path orelse
            return error.MissingPrivateKeyOutputPath;
        try writeGeneratedPair(
            io,
            certificate_path,
            generated.certificate,
            key_path,
            generated.private_key,
        );
        std.debug.print(
            "self-signed certificate written to {s}\nprivate key written to {s}\n",
            .{ certificate_path, key_path },
        );
        return;
    }
    return error.UnknownTlsCommand;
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

fn privateKeyPermissions() std.Io.File.Permissions {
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
