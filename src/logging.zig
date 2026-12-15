const std = @import("std");

pub const Presentation = enum(u8) {
    structured,
    human_plain,
    human_color,
};

var presentation: std.atomic.Value(u8) = .init(
    @backingInt(Presentation.structured),
);

pub fn configure(human: bool, color: bool) void {
    setPresentation(if (!human)
        .structured
    else if (color)
        .human_color
    else
        .human_plain);
}

pub fn setPresentation(selected: Presentation) void {
    presentation.store(@backingInt(selected), .release);
}

/// JSON unless standard error is a terminal. Color also needs NO_COLOR to be
/// unset or empty and TERM to be anything but "dumb".
pub fn choosePresentation(
    is_terminal: bool,
    no_color: ?[]const u8,
    term: ?[]const u8,
) Presentation {
    if (!is_terminal) return .structured;
    if (no_color) |value| if (value.len != 0) return .human_plain;
    if (term) |value| if (std.mem.eql(u8, value, "dumb")) return .human_plain;
    return .human_color;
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

/// Log text for a terminal. Configuration, certificates and peers can supply
/// parts of a message, so control characters, bidirectional overrides and
/// invalid UTF-8 are printed as escapes instead of reaching the terminal.
const TerminalText = struct {
    bytes: []const u8,

    pub fn format(self: TerminalText, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        var i: usize = 0;
        while (i < self.bytes.len) {
            const rest = self.bytes[i..];
            const len = std.unicode.utf8ByteSequenceLength(rest[0]) catch 0;
            const codepoint: ?u21 = if (len == 0 or len > rest.len)
                null
            else
                std.unicode.utf8Decode(rest[0..len]) catch null;
            const value = codepoint orelse {
                try writer.print("\\x{x:0>2}", .{rest[0]});
                i += 1;
                continue;
            };
            switch (value) {
                0...0x1f, 0x7f => try writer.print("\\x{x:0>2}", .{value}),
                // C1 controls (0x9b is a one-character CSI), line separators
                // and bidirectional formatting.
                0x80...0x9f,
                0x061c,
                0x200e...0x200f,
                0x2028...0x202e,
                0x2066...0x2069,
                => try writer.print("\\u{{{x}}}", .{value}),
                else => try writer.writeAll(rest[0..len]),
            }
            i += len;
        }
    }
};

fn renderHuman(
    out: []u8,
    level: []const u8,
    text: []const u8,
    color: bool,
) ![]const u8 {
    const message: TerminalText = .{ .bytes = text };
    const reset = if (color) "\x1b[0m" else "";
    if (std.mem.eql(u8, level, "success")) {
        const style = if (color) "\x1b[1;38;2;72;201;120m" else "";
        return std.fmt.bufPrint(
            out,
            "\n{s}✓  SUCCESS{s}\n{s}   {f}{s}\n\n",
            .{ style, reset, style, message, reset },
        );
    }
    if (std.mem.eql(u8, level, "error")) {
        const style = if (color) "\x1b[1;38;2;255;99;99m" else "";
        return std.fmt.bufPrint(
            out,
            "{s}✕  Error{s}  {f}\n",
            .{ style, reset, message },
        );
    }
    if (std.mem.eql(u8, level, "warning")) {
        const style = if (color) "\x1b[1;38;2;255;193;7m" else "";
        return std.fmt.bufPrint(
            out,
            "{s}⚠  Warning{s}  {f}\n",
            .{ style, reset, message },
        );
    }
    if (std.mem.eql(u8, level, "debug")) {
        const style = if (color) "\x1b[2;38;2;148;163;184m" else "";
        return std.fmt.bufPrint(
            out,
            "{s}·  Debug{s}  {f}\n",
            .{ style, reset, message },
        );
    }
    const style = if (color) "\x1b[1;38;2;56;189;248m" else "";
    return std.fmt.bufPrint(
        out,
        "{s}•{s}  {f}\n",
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

test "presentation follows the terminal, NO_COLOR and TERM" {
    const cases = [_]struct { bool, ?[]const u8, ?[]const u8, Presentation }{
        .{ false, null, "xterm-256color", .structured },
        .{ false, "1", "dumb", .structured },
        .{ true, null, "xterm-256color", .human_color },
        .{ true, null, null, .human_color },
        .{ true, "", "xterm-256color", .human_color },
        .{ true, "1", "xterm-256color", .human_plain },
        .{ true, "0", null, .human_plain },
        .{ true, null, "dumb", .human_plain },
        .{ true, "", "dumb", .human_plain },
    };
    for (cases) |case|
        try std.testing.expectEqual(case[3], choosePresentation(case[0], case[1], case[2]));
}

test "human logger output escapes terminal control data in messages" {
    const hostile = "a\x1b[2J\x07\r\nb\x7f\u{9b}31m\u{202e}\xff é✓";
    for ([_][]const u8{ "info", "warning", "error", "success", "debug" }) |level| {
        var output: [512]u8 = undefined;
        const line = try renderHuman(&output, level, hostile, false);
        try std.testing.expect(std.mem.find(
            u8,
            line,
            "a\\x1b[2J\\x07\\x0d\\x0ab\\x7f\\u{9b}31m\\u{202e}\\xff é✓\n",
        ) != null);
        try std.testing.expect(std.mem.findScalar(u8, line, 0x1b) == null);
    }
    // A full-size message still fits the line buffer when every byte is escaped.
    const controls: [1024]u8 = @splat(0x1b);
    var output: [8192]u8 = undefined;
    const line = try renderHuman(&output, "success", &controls, true);
    try std.testing.expect(std.mem.endsWith(u8, line, "\\x1b\x1b[0m\n\n"));
}
