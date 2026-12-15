const std = @import("std");
const builtin = @import("builtin");

var requested: std.atomic.Value(bool) = .init(false);

pub fn install() !void {
    requested.store(false, .release);
    if (comptime builtin.os.tag == .windows) {
        if (SetConsoleCtrlHandler(windowsHandler, 1) == 0)
            return error.ConsoleControlHandlerFailed;
    } else if (comptime std.posix.Sigaction != void) {
        const action: std.posix.Sigaction = .{
            .handler = .{ .handler = posixHandler },
            .mask = std.posix.sigemptyset(),
            .flags = 0,
        };
        std.posix.sigaction(.INT, &action, null);
        std.posix.sigaction(.TERM, &action, null);
    }
}

/// Clears a previous request without touching process signal handlers.
pub fn reset() void {
    requested.store(false, .release);
}

pub fn isRequested() bool {
    return requested.load(.acquire);
}

pub fn request() void {
    requested.store(true, .release);
}

fn posixHandler(_: std.posix.SIG) callconv(.c) void {
    requested.store(true, .release);
}

fn windowsHandler(control_type: u32) callconv(.winapi) c_int {
    return switch (control_type) {
        0, // CTRL_C_EVENT
        1, // CTRL_BREAK_EVENT
        2, // CTRL_CLOSE_EVENT
        5, // CTRL_LOGOFF_EVENT
        6, // CTRL_SHUTDOWN_EVENT
        => blk: {
            requested.store(true, .release);
            break :blk 1;
        },
        else => 0,
    };
}

extern "kernel32" fn SetConsoleCtrlHandler(
    handler: ?*const fn (u32) callconv(.winapi) c_int,
    add: c_int,
) callconv(.winapi) c_int;

test "shutdown request is observable" {
    requested.store(false, .release);
    try std.testing.expect(!isRequested());
    request();
    try std.testing.expect(isRequested());
    requested.store(false, .release);
}
