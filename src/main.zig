//! The standalone tracker: without arguments the service itself, otherwise one
//! of the commands in runtime/commands.zig.
const std = @import("std");
const builtin = @import("builtin");
const zt = @import("zopentracker");

pub const std_options: std.Options = .{
    // `std.log` output takes the same form as every other log line.
    .logFn = stdLog,
    // Every thread has this for a crash after a stack overflow, in builds with
    // safety checks. A stripped build prints one line then and needs no more; a
    // stack trace needs far more. macOS accepts no less than 32 KiB.
    .signal_stack_size = if (!std.debug.default_enable_segfault_handler)
        null
    else if (!builtin.strip_debug_info)
        256 * 1024
    else if (builtin.os.tag.isDarwin()) 32 * 1024 else 16 * 1024,
};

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
    const args = init.minimal.args.toSlice(init.arena.allocator()) catch return 1;
    var buffer: [512]u8 = undefined;
    const parsed = zt.commands.parse(args[@min(1, args.len)..], &buffer);
    const serving = parsed == .command and parsed.command == .serve;
    configureLogging(init, serving);
    if (!serving) return command(init, parsed, args);
    run(init) catch |err| {
        switch (err) {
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

/// The exit status: 1 for a failure or a problem found, 2 for a wrong command line.
fn command(init: std.process.Init, parsed: zt.commands.Parsed, args: []const [:0]const u8) u8 {
    const arena = init.arena.allocator();
    const path = zt.bootstrap.config_path;
    const text = switch (parsed) {
        .invalid => |reason| {
            zt.logging.err("{s}", .{reason});
            return 2;
        },
        .command => |selected| switch (selected) {
            .serve => unreachable,
            .check => return @intFromBool(!zt.commands.check(init.io, arena, path, args)),
            .backup => |output| return @intFromBool(!zt.commands.backup(init.io, arena, path, output, args)),
            .reset_admin => |name| return @intFromBool(!zt.commands.resetAdmin(init.io, arena, path, name, args)),
            .database_split => return @intFromBool(!zt.commands.splitDatabase(init.io, arena, path, args)),
            .help => zt.commands.help,
            .version => "zopentracker " ++ zt.version.string ++ "\n",
        },
    };
    std.Io.File.stdout().writeStreamingAll(init.io, text) catch return 1;
    return 0;
}

fn run(init: std.process.Init) !void {
    try zt.tls.useOwnMemory();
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
    try zt.serve(init, zt.bootstrap.config_path);
}

/// Readable lines on a terminal. Elsewhere JSON for the service, which a log
/// collector reads, and plain text for a command.
fn configureLogging(init: std.process.Init, serving: bool) void {
    const stderr = std.Io.File.stderr();
    var selected = zt.logging.choosePresentation(
        stderr.isTty(init.io) catch false,
        init.environ_map.get("NO_COLOR"),
        init.environ_map.get("TERM"),
    );
    if (!serving and selected == .structured) selected = .human_plain;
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
