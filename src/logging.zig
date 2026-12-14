const std = @import("std");

const Presentation = enum(u8) {
    structured,
    human_plain,
    human_color,
};

var presentation: std.atomic.Value(u8) = .init(
    @backingInt(Presentation.structured),
);

pub fn configure(human: bool, color: bool) void {
    const selected: Presentation = if (!human)
        .structured
    else if (color)
        .human_color
    else
        .human_plain;
    presentation.store(@backingInt(selected), .release);
}

pub fn err(comptime format: []const u8, args: anytype) void {
    write("error", format, args);
}

pub fn warn(comptime format: []const u8, args: anytype) void {
    write("warning", format, args);
}

pub fn info(comptime format: []const u8, args: anytype) void {
    write("info", format, args);
}

pub fn success(comptime format: []const u8, args: anytype) void {
    writeWithLevels("info", "success", format, args);
}

pub fn debug(comptime format: []const u8, args: anytype) void {
    if (@import("builtin").mode == .debug)
        write("debug", format, args);
}

fn write(
    comptime level: []const u8,
    comptime format: []const u8,
    args: anytype,
) void {
    writeWithLevels(level, level, format, args);
}

fn writeWithLevels(
    comptime structured_level: []const u8,
    comptime human_level: []const u8,
    comptime format: []const u8,
    args: anytype,
) void {
    var message_buffer: [1024]u8 = undefined;
    const message = std.fmt.bufPrint(&message_buffer, format, args) catch
        "log message exceeded fixed buffer";
    var line_buffer: [8192]u8 = undefined;
    const selected: Presentation = @fromBackingInt(@intCast(
        presentation.load(.acquire),
    ));
    const line = switch (selected) {
        .structured => render(&line_buffer, structured_level, message),
        .human_plain => renderHuman(
            &line_buffer,
            human_level,
            message,
            false,
        ),
        .human_color => renderHuman(
            &line_buffer,
            human_level,
            message,
            true,
        ),
    } catch return;

    var stderr_buffer: [8192]u8 = undefined;
    const locked = std.debug.lockStderr(&stderr_buffer);
    defer std.debug.unlockStderr();
    locked.file_writer.interface.writeAll(line) catch {};
}

fn renderHuman(
    out: []u8,
    level: []const u8,
    message: []const u8,
    color: bool,
) ![]const u8 {
    const reset = if (color) "\x1b[0m" else "";
    if (std.mem.eql(u8, level, "success")) {
        const style = if (color) "\x1b[1;38;2;72;201;120m" else "";
        return std.fmt.bufPrint(
            out,
            "\n{s}✓  SUCCESS{s}\n{s}   {s}{s}\n\n",
            .{ style, reset, style, message, reset },
        );
    }
    if (std.mem.eql(u8, level, "error")) {
        const style = if (color) "\x1b[1;38;2;255;99;99m" else "";
        return std.fmt.bufPrint(
            out,
            "{s}✕  Error{s}  {s}\n",
            .{ style, reset, message },
        );
    }
    if (std.mem.eql(u8, level, "warning")) {
        const style = if (color) "\x1b[1;38;2;255;193;7m" else "";
        return std.fmt.bufPrint(
            out,
            "{s}⚠  Warning{s}  {s}\n",
            .{ style, reset, message },
        );
    }
    if (std.mem.eql(u8, level, "debug")) {
        const style = if (color) "\x1b[2;38;2;148;163;184m" else "";
        return std.fmt.bufPrint(
            out,
            "{s}·  Debug{s}  {s}\n",
            .{ style, reset, message },
        );
    }
    const style = if (color) "\x1b[1;38;2;56;189;248m" else "";
    return std.fmt.bufPrint(
        out,
        "{s}•{s}  {s}\n",
        .{ style, reset, message },
    );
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

test "human logger output uses UTF-8 descriptions without JSON fields" {
    var output: [256]u8 = undefined;
    const line = try renderHuman(
        &output,
        "success",
        "ZOpenTracker is ready.",
        false,
    );
    try std.testing.expectEqualStrings(
        "\n✓  SUCCESS\n   ZOpenTracker is ready.\n\n",
        line,
    );
    try std.testing.expect(std.mem.find(u8, line, "\"level\"") == null);
}

test "colored human logger output uses true-color terminal sequences" {
    var output: [256]u8 = undefined;
    const line = try renderHuman(
        &output,
        "warning",
        "Private UDP is enabled.",
        true,
    );
    try std.testing.expect(std.mem.startsWith(
        u8,
        line,
        "\x1b[1;38;2;255;193;7m⚠",
    ));
    try std.testing.expect(std.mem.endsWith(
        u8,
        line,
        "Private UDP is enabled.\n",
    ));
}
