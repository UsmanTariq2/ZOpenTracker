//! Keeps a second tracker away from a database that one uses already.
//!
//! The tracker holds an exclusive lock on a file beside the database for as
//! long as it runs. The commands that need the database for themselves see a
//! tracker by libmdbx's own locks (`Store.openExclusive`). A start cannot do
//! that: a backup would stop it, and two starts at once could both pass before
//! either opens the database. Like those locks, this one belongs to the open
//! file, so it works between containers that share a folder, and the system
//! releases it however the process ends. The file itself stays: deleting it
//! would let a start lock a file that the next one cannot see.
const std = @import("std");
const log = @import("../logging.zig");
const upgrade = @import("../storage/control_store.zig").upgrade;
const reasonFor = @import("commands.zig").reasonFor;

pub const suffix = ".running-lck";
/// A tracker that is just ending gets this long.
const patience_milliseconds = 2000;

/// Null where the file system has no locks. Reports a problem itself.
pub fn acquire(io: std.Io, allocator: std.mem.Allocator, database: []const u8) !?std.Io.File {
    var arena_state: std.heap.ArenaAllocator = .init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    // Beside the file itself, if `database` is a link.
    const names = try upgrade.Names.with(io, arena, database, "", "");
    const path = try std.mem.concat(arena, u8, &.{ if (names) |found| found.database else database, suffix });
    var waited: u32 = 0;
    while (true) : (waited += 100) {
        return lock(io, path) catch |err| switch (err) {
            error.WouldBlock => {
                if (waited < patience_milliseconds) {
                    try std.Io.sleep(io, .fromMilliseconds(100), .awake);
                    continue;
                }
                log.err("A tracker is already running in the folder {s} with the database {s}. Two trackers cannot share one. Stop that one first, or start this one in a folder of its own.", .{ folderOf(io, arena, path), std.fs.path.basename(database) });
                return error.AlreadyRunning;
            },
            error.FileLocksUnsupported => {
                log.warn("The file system of {s} has no locks, so nothing stops a second tracker with the same database. Never start one.", .{path});
                return null;
            },
            error.SymLinkLoop => {
                log.err("The lock file {s} is a link, which the tracker does not follow. Find out who made it, then delete the link.", .{path});
                return err;
            },
            error.FileNotFound => {
                log.err("The folder {s} for the database does not exist. Correct data.database_file in the settings, or put the folder back.", .{std.fs.path.dirname(path) orelse "."});
                return err;
            },
            else => {
                log.err("Cannot write to {s} in the folder of the database: {s}.", .{ path, reasonFor(err) });
                return err;
            },
        };
    }
}

/// Never follows a link: root would create a file wherever it leads.
fn lock(io: std.Io, path: []const u8) !std.Io.File {
    const cwd = std.Io.Dir.cwd();
    while (true) {
        return cwd.openFile(io, path, .{
            .mode = .read_write,
            .lock = .exclusive,
            .lock_nonblocking = true,
            .follow_symlinks = false,
        }) catch |err| {
            if (err != error.FileNotFound) return err;
            return cwd.createFile(io, path, .{
                .exclusive = true,
                .truncate = false,
                .lock = .exclusive,
                .lock_nonblocking = true,
                .permissions = @import("../admin/bootstrap.zig").privateKeyPermissions(),
            }) catch |failure| {
                // Another start was faster.
                if (failure == error.PathAlreadyExists) continue;
                return failure;
            };
        };
    }
}

/// The whole path, so that it is clear which folder is meant.
pub fn folderOf(io: std.Io, arena: std.mem.Allocator, path: []const u8) []const u8 {
    const folder = std.fs.path.dirname(path) orelse ".";
    return std.Io.Dir.cwd().realPathFileAlloc(io, folder, arena) catch folder;
}

test "one lock at a time, and never through a link" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [128]u8 = undefined;
    const path = try std.fmt.bufPrint(&buffer, ".zig-cache/tmp/{s}/a.db" ++ suffix, .{tmp.sub_path});
    const first = try lock(io, path);
    try std.testing.expectError(error.WouldBlock, lock(io, path));
    first.close(io);
    const second = try lock(io, path);
    second.close(io);
    if (@import("builtin").os.tag == .windows) return;
    try tmp.dir.symLink(io, "elsewhere", "b.db" ++ suffix, .{});
    const linked = try std.fmt.bufPrint(&buffer, ".zig-cache/tmp/{s}/b.db" ++ suffix, .{tmp.sub_path});
    try std.testing.expectError(error.SymLinkLoop, lock(io, linked));
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "elsewhere", .{}));
}
