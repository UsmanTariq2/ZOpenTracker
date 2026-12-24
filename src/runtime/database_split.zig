//! `zopentracker database split`, and how the tracker and the other commands
//! open the files of a split site. Everything here reports a problem itself.
const std = @import("std");
const log = @import("../logging.zig");
const storage = @import("../storage/control_store.zig");
const upgrade = storage.upgrade;
const split = storage.split;
const partitions = storage.partitions;
const reasonFor = @import("commands.zig").reasonFor;
const duration = @import("database_upgrade.zig").duration;

/// What the messages name.
const Names = struct {
    database: []const u8,
};

/// `path` opens the database, and `shown` is its name for messages.
pub fn run(io: std.Io, allocator: std.mem.Allocator, path: []const u8, shown: []const u8) bool {
    if (@sizeOf(usize) < 8) {
        log.err("This is a 32-bit program, which has not enough addresses for {d} databases. Nothing was changed.", .{partitions.count});
        return false;
    }
    var names: Names = .{ .database = shown };
    split.run(io, allocator, path, .{
        .context = @ptrCast(&names),
        .started = started,
        .progress = progress,
        .finished = finished,
    }) catch |err| {
        explain(shown, err);
        return false;
    };
    return true;
}

fn started(context: ?*anyopaque, start: upgrade.Start) void {
    const names: *Names = @ptrCast(@alignCast(context.?));
    if (start.resumes) {
        log.info("Finishing the split of the database {s}.", .{names.database});
        return;
    }
    log.title("Splitting the database {s} into {d} files for the users and one for the rest.", .{ names.database, partitions.count });
    log.field("Old database", "{Bi:.1}. It is not changed, and kept as {s}{s}", .{ start.old_size, std.fs.path.basename(names.database), split.kept_suffix });
    if (start.free) |free|
        log.field("New files", "need up to {Bi:.1}, and {Bi:.1} are free", .{ start.needed, free })
    else
        log.field("New files", "need up to {Bi:.1}", .{start.needed});
    log.field("", "You can stop it at any time. The tracker then starts with the old database.", .{});
    log.gap();
}

fn progress(_: ?*anyopaque, now: upgrade.Progress) void {
    const step = switch (now.phase) {
        .convert => "Splitting",
        .verify => "Checking the new files",
    };
    var buffer: [48]u8 = undefined;
    if (now.seconds_left) |seconds|
        log.info("{s}: {d} %, about {s} left.", .{ step, now.percent, duration(&buffer, seconds) })
    else
        log.info("{s}: {d} %.", .{ step, now.percent });
}

fn finished(context: ?*anyopaque, end: upgrade.Finish) void {
    const names: *Names = @ptrCast(@alignCast(context.?));
    const base = std.fs.path.basename(names.database);
    var buffer: [48]u8 = undefined;
    log.title("The database was split in {s}.", .{duration(&buffer, end.seconds)});
    log.field("New files", "{s} and {s}.p00 to .p{d}, {Bi:.1} together", .{ base, base, partitions.count - 1, end.new_size });
    log.field("", "They belong together. The tracker starts only with all of them.", .{});
    log.field("Old database", "{s}{s}", .{ names.database, split.kept_suffix });
    log.field("", "Delete it when the tracker runs well. Until then it is the way back, without anything that happens from now on.", .{});
    log.field("Next", "Start the tracker again. Make backups with zopentracker backup.", .{});
    log.gap();
}

fn explain(path: []const u8, err: anyerror) void {
    switch (err) {
        error.AlreadySplit => log.err("The database {s} is split already. Nothing was changed.", .{path}),
        error.DatabaseNotFound => log.err("Cannot use the database {s}: it does not exist. Put it back from your backup.", .{path}),
        error.SchemaUpgradeRequired => log.err("The database {s} is from an older version. Start this version once to convert it, then stop it and split the database. Nothing was changed.", .{path}),
        error.SchemaTooNew => log.err("The database {s} is from a newer version of ZOpenTracker. Use that version. Nothing was changed.", .{path}),
        error.Busy => log.err("The tracker is running, or another command uses the database. Stop it first. Nothing was changed.", .{}),
        error.NoSpaceForUpgrade => {
            const space = upgrade.last_space;
            const free = space.free orelse 0;
            log.err("The new files need up to {Bi:.1} in the folder of {s}, and only {Bi:.1} are free. Free another {Bi:.1} and try again. Nothing was changed.", .{ space.needed, path, free, space.needed -| free });
        },
        error.UpgradeDriveFull => log.err("The drive became full while the database {s} was split. The unfinished new files were deleted, and the old one was not changed. Free some space and try again.", .{path}),
        error.SplitWriteFailed => {
            // libmdbx keeps the reason to itself when a file could not grow.
            const known = storage.mdbx.last_code != storage.mdbx.c.MDBX_PANIC;
            log.err("A new file could not be written{s}{s}. Most likely there is no space left, or a quota is used up. The unfinished new files were deleted. The old database {s} is fine and was not changed. Free some space and try again.", .{ if (known) ": " else "", if (known) storage.mdbx.lastErrorText() else "", path });
        },
        error.SplitKeptFileExists => log.err("The old database is kept as {s}{s}, but that file exists already. It is never replaced. Move it to another folder, or delete it if you do not need it, and try again. Nothing was changed.", .{ path, split.kept_suffix }),
        error.SplitFileInTheWay => log.err("The new database needs the name {s}{s}, but another file has it. Move that one away and try again. Nothing was changed.", .{ path, split.unfinished_suffix }),
        error.PartitionInTheWay => log.err("A new file needs the name {s}{s}, but another one has it. It may be from a database that was split before. Move all such files away and try again. Nothing was changed.", .{ path, &partitions.suffix(partitions.problem orelse 0) }),
        error.SplitSourceDamaged, error.Corrupted => log.err("The database {s} is damaged: a record cannot be read. Nothing was changed. Run zopentracker check, or put the database back from your backup.", .{path}),
        error.SplitCheckFailed => log.err("The new files did not match the old database {s}, so they were deleted. Nothing else was changed. The tracker can go on with one file. Please report this.", .{path}),
        else => log.err("Cannot split the database {s}: {s}. The old one was not changed.", .{ path, reasonFor(err) }),
    }
}

/// Completes a split that was interrupted at its last step. For the start of
/// the tracker, before it opens the database.
pub fn finish(io: std.Io, allocator: std.mem.Allocator, path: []const u8) !void {
    const done = split.finish(io, allocator, path) catch |err| {
        explain(path, err);
        return err;
    };
    if (done) log.info("The split of the database {s} was interrupted and is complete now. The old one is {s}{s}.", .{ path, path, split.kept_suffix });
}

/// The other files of the database `main`, which `path` opens.
pub fn open(io: std.Io, allocator: std.mem.Allocator, main: *storage.Store, path: []const u8, shown: []const u8, access: partitions.Access) !partitions.Set {
    return partitions.Set.open(io, allocator, main, path, access) catch |err| {
        explainFiles(shown, err);
        return err;
    };
}

/// Warns of files beside the database that look like a part of it. `path` and
/// `shown` are as for `open`.
pub fn warnOfExtra(io: std.Io, allocator: std.mem.Allocator, path: []const u8, shown: []const u8, own: usize) void {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const extra = (partitions.findExtra(io, arena.allocator(), path, own) catch return) orelse return;
    var buffer: [40]u8 = undefined;
    const more = if (extra.count == 1) "" else std.fmt.bufPrint(&buffer, " and {d} more like it", .{extra.count - 1}) catch "";
    if (own != 0)
        log.warn("{s}{s}{s}: not a part of the database, which has the files .p00 to .p{d}. Nothing uses it. Move it to another folder.", .{ shown, extra.first, more, own - 1 })
    else if (split.isUnfinished(io, arena.allocator(), path))
        log.warn("{s}{s}{s}: left by a split that was interrupted. The database is still in one file and complete. The next zopentracker database split replaces these files.", .{ shown, extra.first, more })
    else
        log.warn("{s}{s}{s}: named like a part of a split database, but {s} is not split, so nothing uses it. If this site was split before, {s} is an old copy that was restored alone: stop the tracker and restore all files of one backup. Otherwise move it to another folder.", .{ shown, extra.first, more, shown, shown });
}

/// For the errors of `partitions.Set`.
pub fn explainFiles(path: []const u8, err: anyerror) void {
    const number = partitions.problem orelse {
        log.err("Cannot use the database {s}: {s}.", .{ path, switch (err) {
            error.PartitionListDamaged, error.IntegrityCheckFailed, error.CorruptRecord, error.Corrupted => "it is damaged. Put it back from your backup, with all of its files",
            else => reasonFor(err),
        } });
        return;
    };
    const suffix = partitions.suffix(number);
    switch (err) {
        error.PartitionMissing => log.err("The database {s} is split, and its file {s}{s} is missing. The accounts of some users are in it, so nothing works without it. If it was moved, put it back. Otherwise restore all files of the database from one backup.", .{ path, path, &suffix }),
        error.PartitionForeign => log.err("The file {s}{s} does not belong to the database {s}, or it has the name of another one. Put the right one back, or restore all files of the database from one backup.", .{ path, &suffix, path }),
        error.PartitionNewer => log.err("The file {s}{s} is newer than {s}: one of them was restored alone. Restore all files of the database from one backup.", .{ path, &suffix, path }),
        error.PartitionOlder => log.err("The file {s}{s} is older than {s}: one of them was restored alone. Going on would lose accounts for good. Put the newer file back, or restore all files of the database from one backup.", .{ path, &suffix, path }),
        error.IntegrityCheckFailed, error.CorruptRecord, error.CorruptIndex, error.Corrupted, error.SchemaNotInitialized => log.err("The file {s}{s} is damaged. Restore all files of the database from one backup.", .{ path, &suffix }),
        error.LockFileIsLink => log.err("The lock file {s}{s}-lck is a link, which root does not follow. Find out who made it, then delete the link while the tracker is stopped.", .{ path, &suffix }),
        else => log.err("Cannot use {s}{s}, a file of the database: {s}.", .{ path, &suffix, reasonFor(err) }),
    }
}
