//! Converts a database of an older version at the start, and says so.
const std = @import("std");
const log = @import("../logging.zig");
const storage = @import("../storage/control_store.zig");
const upgrade = storage.upgrade;
const reasonFor = @import("commands.zig").reasonFor;

/// Returns at once if the database at `path` needs no conversion. Reports a
/// problem itself.
pub fn run(io: std.Io, allocator: std.mem.Allocator, path: []const u8) !void {
    var name = path;
    _ = upgrade.run(io, allocator, path, .{
        .context = @ptrCast(&name),
        .started = started,
        .progress = progress,
        .finished = finished,
    }) catch |err| {
        explain(path, err);
        return err;
    };
}

fn started(context: ?*anyopaque, start: upgrade.Start) void {
    const path: *[]const u8 = @ptrCast(@alignCast(context.?));
    if (start.resumes) {
        log.info("Finishing the conversion of the database {s}.", .{path.*});
        return;
    }
    log.title("This version stores its database in a new format. Converting {s}.", .{path.*});
    log.field("Old database", "{Bi:.1}. It is not changed, and kept as {s}{s}", .{ start.old_size, std.fs.path.basename(path.*), upgrade.kept_suffix });
    if (start.free) |free|
        log.field("New database", "needs up to {Bi:.1}, and {Bi:.1} are free", .{ start.needed, free })
    else
        log.field("New database", "needs up to {Bi:.1}", .{start.needed});
    log.field("", "You can stop it at any time. The next start begins again.", .{});
    log.gap();
    log.record("Converting the database {s} ({Bi:.1}) to the format of this version. The new file needs up to {Bi:.1}. The old one is not changed, and kept as {s}{s}.", .{ path.*, start.old_size, start.needed, path.*, upgrade.kept_suffix });
}

fn progress(_: ?*anyopaque, now: upgrade.Progress) void {
    const step = switch (now.phase) {
        .convert => "Converting",
        .verify => "Checking the new database",
    };
    var buffer: [48]u8 = undefined;
    if (now.seconds_left) |seconds|
        log.info("{s}: {d} %, about {s} left.", .{ step, now.percent, duration(&buffer, seconds) })
    else
        log.info("{s}: {d} %.", .{ step, now.percent });
}

fn finished(_: ?*anyopaque, end: upgrade.Finish) void {
    var buffer: [48]u8 = undefined;
    log.title("The database was converted in {s}.", .{duration(&buffer, end.seconds)});
    log.field("New database", "{Bi:.1}", .{end.new_size});
    log.field("Old database", "{s}", .{end.kept});
    log.field("", "Delete it when you are sure that you keep this version. Until then it is the way back, without anything that happens from now on.", .{});
    log.gap();
    log.record("The database was converted in {s}. The new one has {Bi:.1}. The old one is {s}; delete it when you are sure that you keep this version.", .{ duration(&buffer, end.seconds), end.new_size, end.kept });
    if (end.restored != 0)
        log.warn("The old database had {d} damaged totals. They were worked out again from the history.", .{end.restored});
    if (end.left_out != 0)
        log.warn("The old database had {d} damaged records, such as sessions or completions. They could not be read and are missing in the new one.", .{end.left_out});
}

pub fn explain(path: []const u8, err: anyerror) void {
    switch (err) {
        error.NoSpaceForUpgrade => {
            const space = upgrade.last_space;
            const free = space.free orelse 0;
            log.err("This version must convert the database {s}, and the new file needs up to {Bi:.1} in the same folder. Only {Bi:.1} are free. Free another {Bi:.1} and start again. Nothing was changed.", .{ path, space.needed, free, space.needed -| free });
        },
        error.UpgradeDriveFull => log.err("The drive became full while the database {s} was converted. The unfinished new file was deleted, and the old one was not changed. Free some space and start again.", .{path}),
        error.Busy => log.err("This version must convert the database {s}, but another program has it open. If an older tracker still runs, stop it and start again. Nothing was changed.", .{path}),
        error.UpgradeKeptFileExists => log.err("This version must convert the database {s} and keep the old one as {s}{s}, but that file exists already. It is never replaced. Move it to another folder, or delete it if you do not need it, and start again.", .{ path, path, upgrade.kept_suffix }),
        error.UpgradeFileInTheWay => log.err("This version must convert the database {s} and needs the name {s}{s} for the new file, but another database has it. Move that one away and start again. Nothing was changed.", .{ path, path, upgrade.unfinished_suffix }),
        error.UpgradeSourceDamaged, error.Corrupted => log.err("The database {s} is damaged and cannot be converted: a part that the tracker cannot do without is not readable. Nothing was changed. Put it back from your backup.", .{path}),
        error.UpgradeCheckFailed => log.err("The new database did not match the old one {s}, so it was deleted. Nothing else was changed. Go on with the version you had, and please report this.", .{path}),
        else => log.err("Cannot convert the database {s} for this version: {s}. The old one was not changed.", .{ path, reasonFor(err) }),
    }
}

pub fn duration(buffer: []u8, seconds: u64) []const u8 {
    const number, const unit = if (seconds < 90)
        .{ @max(seconds, 1), "second" }
    else if (seconds < 90 * 60)
        .{ (seconds + 30) / 60, "minute" }
    else
        .{ (seconds + 1800) / 3600, "hour" };
    return std.fmt.bufPrint(buffer, "{d} {s}{s}", .{ number, unit, if (number == 1) "" else "s" }) catch unreachable;
}

test "durations" {
    var buffer: [48]u8 = undefined;
    try std.testing.expectEqualStrings("1 second", duration(&buffer, 0));
    try std.testing.expectEqualStrings("89 seconds", duration(&buffer, 89));
    try std.testing.expectEqualStrings("2 minutes", duration(&buffer, 90));
    try std.testing.expectEqualStrings("2 hours", duration(&buffer, 5400));
    _ = duration(&buffer, std.math.maxInt(u64) - 1800);
}
