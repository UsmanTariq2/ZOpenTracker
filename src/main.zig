//! Standalone, zero-argument service. Management is available via the UI/API.
const std = @import("std");
const builtin = @import("builtin");
const zt = @import("zopentracker");

/// `std.log` output takes the same form as every other log line.
pub const std_options: std.Options = .{ .logFn = stdLog };

fn stdLog(
    comptime level: std.log.Level,
    comptime _: @EnumLiteral(),
    comptime format: []const u8,
    args: anytype,
) void {
    switch (level) {
        .err => zt.logging.err(format, args),
        .warn => zt.logging.warn(format, args),
        .info => zt.logging.info(format, args),
        .debug => zt.logging.debug(format, args),
    }
}

pub fn main(init: std.process.Init) u8 {
    configureLogging(init);
    run(init) catch |err| {
        switch (err) {
            error.ArgumentsUnsupported => zt.logging.err("ZOpenTracker takes no command-line arguments. Its settings are in {s}, which the first start creates.", .{zt.bootstrap.config_path}),
            error.InvalidDataDirectory => zt.logging.err("tracker-data must be a directory, but something else has that name here. Rename or move it.", .{}),
            error.UnknownSetup => zt.logging.err("The environment variable ZOPENTRACKER_SETUP can only be \"lan\". Correct it or leave it out.", .{}),
            else => {},
        }
        zt.logging.err("ZOpenTracker {s} ({s}).", .{
            if (zt.logging.isRunning()) "stopped because of an error" else "did not start",
            @errorName(err),
        });
        if (builtin.mode == .debug) if (@errorReturnTrace()) |trace| std.debug.dumpErrorReturnTrace(trace);
        return 1;
    };
    return 0;
}

fn run(init: std.process.Init) !void {
    if ((try init.minimal.args.toSlice(init.arena.allocator())).len != 1)
        return error.ArgumentsUnsupported;
    const lan = if (init.environ_map.get("ZOPENTRACKER_SETUP")) |setup| blk: {
        if (!std.mem.eql(u8, setup, "lan")) return error.UnknownSetup;
        break :blk true;
    } else false;
    if (try zt.bootstrap.ensureLocal(init.io, std.heap.smp_allocator, lan)) {
        // The start-up screen names the token's file itself.
        const created = if (lan) "settings for the local network and an administrator token" else "settings, a test certificate and an administrator token";
        zt.logging.screen("First start: created tracker-data with {s}.", .{created});
        zt.logging.record("First start: created tracker-data with {s}. The token is in tracker-data/initial-admin.token; save it in a password manager, then delete the file.", .{created});
    } else if (lan) {
        zt.logging.info("ZOPENTRACKER_SETUP has no effect: tracker-data already exists, and its settings are used.", .{});
    }
    try zt.serve(init, zt.bootstrap.config_path, false);
}

/// Readable lines on a terminal, JSON for everything else.
fn configureLogging(init: std.process.Init) void {
    const stderr = std.Io.File.stderr();
    var selected = zt.logging.choosePresentation(
        stderr.isTty(init.io) catch false,
        init.environ_map.get("NO_COLOR"),
        init.environ_map.get("TERM"),
    );
    // A Windows console may need escape sequences switched on first.
    if (selected == .human_color)
        stderr.enableAnsiEscapeCodes(init.io) catch {
            selected = .human_plain;
        };
    if (comptime builtin.os.tag == .windows) {
        // The console decodes output with its own code page; messages can
        // hold file names in UTF-8.
        if (selected != .structured) _ = SetConsoleOutputCP(65001);
    }
    zt.logging.setPresentation(selected);
    zt.logging.addTime();
}

extern "kernel32" fn SetConsoleOutputCP(code_page: c_uint) callconv(.winapi) c_int;
