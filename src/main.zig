//! Standalone, zero-argument service. Management is available via the UI/API.
const std = @import("std");
const builtin = @import("builtin");
const zt = @import("zopentracker");

/// `std.log` output, including the error that Zig's start code reports when
/// `main` fails, takes the same form as every other log line.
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

pub fn main(init: std.process.Init) !void {
    configureLogging(init);
    if ((try init.minimal.args.toSlice(init.arena.allocator())).len != 1)
        return error.ArgumentsUnsupported;
    if (try zt.bootstrap.ensureLocal(init.io, std.heap.smp_allocator)) {
        zt.logging.info("Local setup complete. Store the credential from tracker-data/initial-admin.token securely and remove that file.", .{});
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
        // The console decodes output with its own code page; the symbols are
        // UTF-8.
        if (selected != .structured) _ = SetConsoleOutputCP(65001);
    }
    zt.logging.setPresentation(selected);
}

extern "kernel32" fn SetConsoleOutputCP(code_page: c_uint) callconv(.winapi) c_int;
