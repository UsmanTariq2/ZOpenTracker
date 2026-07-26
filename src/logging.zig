const std = @import("std");

pub fn err(comptime format: []const u8, args: anytype) void {
    write("error", format, args);
}

pub fn warn(comptime format: []const u8, args: anytype) void {
    write("warning", format, args);
}

pub fn info(comptime format: []const u8, args: anytype) void {
    write("info", format, args);
}

pub fn debug(comptime format: []const u8, args: anytype) void {
    if (@import("builtin").mode == .Debug)
        write("debug", format, args);
}

fn write(
    comptime level: []const u8,
    comptime format: []const u8,
    args: anytype,
) void {
    var message_buffer: [1024]u8 = undefined;
    const message = std.fmt.bufPrint(&message_buffer, format, args) catch
        "log message exceeded fixed buffer";
    var line_buffer: [8192]u8 = undefined;
    const line = render(&line_buffer, level, message) catch return;

    var stderr_buffer: [8192]u8 = undefined;
    const locked = std.debug.lockStderr(&stderr_buffer);
    defer std.debug.unlockStderr();
    locked.file_writer.interface.writeAll(line) catch {};
}

fn render(
    out: []u8,
    level: []const u8,
    message: []const u8,
) ![]const u8 {
    return std.fmt.bufPrint(
        out,
        "{{\"level\":{f},\"message\":{f}}}\n",
        .{
            std.json.fmt(level, .{}),
            std.json.fmt(message, .{}),
        },
    );
}

test "structured logger output is bounded JSON with escaped message data" {
    var output: [256]u8 = undefined;
    const line = try render(&output, "error", "bad \"value\"\nnext");
    try std.testing.expectEqualStrings(
        "{\"level\":\"error\",\"message\":\"bad \\\"value\\\"\\nnext\"}\n",
        line,
    );
    var too_small: [8]u8 = undefined;
    try std.testing.expectError(
        error.NoSpaceLeft,
        render(&too_small, "info", "message"),
    );
}
