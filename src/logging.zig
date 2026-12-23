const std = @import("std");
const builtin = @import("builtin");

pub const Presentation = enum(u8) {
    structured,
    human_plain,
    human_color,
};

var presentation: std.atomic.Value(u8) = .init(
    @backingInt(Presentation.structured),
);
var running: std.atomic.Value(bool) = .init(false);
var json_time = false;
var repeated: Repeated = .{};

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

/// For the program itself, not for embedded use: adds the time to JSON lines.
pub fn addTime() void {
    json_time = true;
}

pub fn err(comptime format: []const u8, args: anytype) void {
    write(.err, "", format, args);
}

pub fn warn(comptime format: []const u8, args: anytype) void {
    write(.warning, "", format, args);
}

pub fn info(comptime format: []const u8, args: anytype) void {
    write(.info, "", format, args);
}

pub fn debug(comptime format: []const u8, args: anytype) void {
    if (builtin.mode == .debug) write(.debug, "", format, args);
}

/// Technical detail for log collectors. A terminal does not show it.
pub fn record(comptime format: []const u8, args: anytype) void {
    if (!isHuman()) write(.info, "", format, args);
}

/// The counterpart of `record`: terminals only, never in JSON.
pub fn screen(comptime format: []const u8, args: anytype) void {
    if (isHuman()) write(.info, "", format, args);
}

/// Terminals only: a line set off by blank lines, then `field` lines.
pub fn title(comptime format: []const u8, args: anytype) void {
    if (isHuman()) write(.title, "", format, args);
}

/// Terminals only. An empty label continues the field above.
pub fn field(label: []const u8, comptime format: []const u8, args: anytype) void {
    if (isHuman()) write(.field, label, format, args);
}

/// Terminals only: a blank line.
pub fn gap() void {
    if (isHuman()) write(.gap, "", "", .{});
}

/// Start-up is over: on a terminal, every later line has a time and a level.
pub fn startupDone() void {
    gap();
    running.store(true, .release);
}

pub fn isRunning() bool {
    return running.load(.acquire);
}

pub fn isHuman() bool {
    return selectedPresentation() != .structured;
}

fn selectedPresentation() Presentation {
    return @fromBackingInt(@intCast(presentation.load(.acquire)));
}

const Kind = enum { info, warning, err, debug, title, field, gap };

const Line = struct {
    kind: Kind,
    label: []const u8 = "",
    message: []const u8,
    /// Local time on a terminal, UTC in JSON.
    time: ?[]const u8 = null,
    /// How often this line was left out since it was last printed.
    repeats: u32 = 0,
    color: bool = false,
    /// Terminal columns; 0 if unknown.
    width: usize = 0,
};

/// Every message has code of its own, so this only says how to print it. The
/// rest is in `writeWith`, once.
fn write(kind: Kind, label: []const u8, comptime format: []const u8, args: anytype) void {
    const Args = @TypeOf(args);
    const print = struct {
        fn print(context: *const anyopaque, writer: *std.Io.Writer) std.Io.Writer.Error!void {
            const values: *const Args = @ptrCast(@alignCast(context));
            return writer.print(format, values.*);
        }
    }.print;
    writeWith(kind, label, &args, print);
}

noinline fn writeWith(
    kind: Kind,
    label: []const u8,
    context: *const anyopaque,
    print: *const fn (*const anyopaque, *std.Io.Writer) std.Io.Writer.Error!void,
) void {
    var buffer: [1024]u8 = undefined;
    var message: std.Io.Writer = .fixed(&buffer);
    print(context, &message) catch {
        message.end = markCut(&buffer);
    };
    emit(kind, label, message.buffered());
}

/// Ends a message that was too long with "...", without splitting a
/// character. Returns its length.
fn markCut(buffer: []u8) usize {
    var end = buffer.len - 3;
    for (0..3) |_| {
        if (buffer[end] & 0xc0 != 0x80) break;
        end -= 1;
    }
    buffer[end..][0..3].* = "...".*;
    return end + 3;
}

fn emit(kind: Kind, label: []const u8, message: []const u8) void {
    const io = std.Options.debug_io;
    // Leaves a cancellation of this task for its next real operation.
    const protection = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(protection);
    const selected = selectedPresentation();
    var line: Line = .{ .kind = kind, .label = label, .message = message, .color = selected == .human_color };
    const seconds = std.Io.Clock.real.now(io).toSeconds();
    var time_buffer: [32]u8 = undefined;
    var stderr_buffer: [4096]u8 = undefined;
    const locked = std.debug.lockStderr(&stderr_buffer);
    defer std.debug.unlockStderr();
    const writer = &locked.file_writer.interface;
    if (selected == .structured) {
        if (json_time) line.time = utcTime(&time_buffer, seconds);
        renderJson(writer, line) catch {};
        return;
    }
    if (isRunning()) {
        if (kind == .warning or kind == .err)
            line.repeats = repeated.admit(message, std.Io.Clock.awake.now(io).toSeconds()) orelse return;
        line.time = localTime(&time_buffer, seconds);
    }
    line.width = terminalWidth(io);
    renderHuman(writer, line) catch {};
}

/// Prints the same warning or error once a minute. Guarded by the lock on
/// standard error.
const Repeated = struct {
    const Entry = struct { hash: u64 = 0, printed: i64 = 0, dropped: u32 = 0 };

    entries: [8]Entry = @splat(.{}),

    /// Null to leave the line out, otherwise how often it was left out.
    fn admit(self: *Repeated, message: []const u8, now: i64) ?u32 {
        const hash = std.hash.Wyhash.hash(1, message);
        var oldest = &self.entries[0];
        for (&self.entries) |*entry| {
            if (entry.hash == hash) {
                if (now - entry.printed < 60) {
                    entry.dropped +|= 1;
                    return null;
                }
                defer entry.* = .{ .hash = hash, .printed = now };
                return entry.dropped;
            }
            if (entry.printed < oldest.printed) oldest = entry;
        }
        oldest.* = .{ .hash = hash, .printed = now };
        return 0;
    }
};

fn utcTime(buffer: []u8, seconds: i64) ?[]const u8 {
    const epoch: std.time.epoch.EpochSeconds = .{ .secs = std.math.cast(u64, seconds) orelse return null };
    const year_day = epoch.getEpochDay().calculateYearDay();
    const month_day = year_day.calculateMonthDay();
    const day = epoch.getDaySeconds();
    return std.fmt.bufPrint(buffer, "{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}Z", .{
        year_day.year,         month_day.month.numeric(), month_day.day_index + 1,
        day.getHoursIntoDay(), day.getMinutesIntoHour(),  day.getSecondsIntoMinute(),
    }) catch null;
}

/// The start of C's `struct tm`; the rest differs between systems.
const Tm = extern struct {
    second: c_int,
    minute: c_int,
    hour: c_int,
    day: c_int,
    month: c_int,
    year: c_int,
    rest: [64]u8 align(8),
};

fn localTime(buffer: []u8, seconds: i64) ?[]const u8 {
    var tm: Tm = undefined;
    if (comptime builtin.os.tag == .windows) {
        if (_localtime64_s(&tm, &seconds) != 0) return null;
    } else {
        const time = std.math.cast(c_long, seconds) orelse return null;
        if (localtime_r(&time, &tm) == null) return null;
    }
    return clockText(buffer, tm);
}

fn clockText(buffer: []u8, tm: Tm) ?[]const u8 {
    const month = std.math.cast(usize, tm.month) orelse return null;
    if (month > 11) return null;
    return std.fmt.bufPrint(buffer, "{d:0>2} {s} {d:0>2}:{d:0>2}:{d:0>2}", .{
        @as(u8, @intCast(tm.day)),    "JanFebMarAprMayJunJulAugSepOctNovDec"[month * 3 ..][0..3],
        @as(u8, @intCast(tm.hour)),   @as(u8, @intCast(tm.minute)),
        @as(u8, @intCast(tm.second)),
    }) catch null;
}

extern "c" fn localtime_r(time: *const c_long, result: *Tm) ?*Tm;
extern "c" fn _localtime64_s(result: *Tm, time: *const i64) c_int;

fn terminalWidth(io: std.Io) usize {
    const file = std.Io.File.stderr();
    if (comptime builtin.os.tag == .windows) {
        var screen_info = std.os.windows.CONSOLE.USER_IO.GET_SCREEN_BUFFER_INFO;
        const status = screen_info.operate(io, file) catch return 0;
        return if (status == .SUCCESS) @intCast(@max(0, screen_info.Data.dwWindowSize.X)) else 0;
    }
    var size: std.posix.winsize = .{ .row = 0, .col = 0, .xpixel = 0, .ypixel = 0 };
    const result = io.operate(.{ .device_io_control = .{
        .file = file,
        .code = std.posix.T.IOCGWINSZ,
        .arg = &size,
    } }) catch return 0;
    return if (result.device_io_control >= 0) size.col else 0;
}

/// The character `bytes` starts with, or null if that is not valid UTF-8.
fn firstCharacter(bytes: []const u8) ?struct { len: u3, value: u21 } {
    const len = std.unicode.utf8ByteSequenceLength(bytes[0]) catch return null;
    if (len > bytes.len) return null;
    return .{ .len = len, .value = std.unicode.utf8Decode(bytes[0..len]) catch return null };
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
            const character = firstCharacter(rest) orelse {
                try writer.print("\\x{x:0>2}", .{rest[0]});
                i += 1;
                continue;
            };
            switch (character.value) {
                0...0x1f, 0x7f => |value| try writer.print("\\x{x:0>2}", .{value}),
                // C1 controls (0x9b is a one-character CSI), line separators
                // and bidirectional formatting.
                0x80...0x9f,
                0x061c,
                0x200e...0x200f,
                0x2028...0x202e,
                0x2066...0x2069,
                => |value| try writer.print("\\u{{{x}}}", .{value}),
                else => try writer.writeAll(rest[0..character.len]),
            }
            i += character.len;
        }
    }
};

const time_width = "31 Dec 23:59:59  ".len;
const level_width = "Warning  ".len;
const label_width = 17;

/// One message. Long ones continue on lines of their own, below the start of
/// the text or, in a narrow window, slightly indented.
fn renderHuman(writer: *std.Io.Writer, line: Line) std.Io.Writer.Error!void {
    const word, const style = switch (line.kind) {
        .info => .{ "Info", "" },
        .warning => .{ "Warning", "\x1b[1;33m" },
        .err => .{ "Error", "\x1b[1;31m" },
        .debug => .{ "Debug", "\x1b[2m" },
        .title => .{ "", "\x1b[1m" },
        .field => .{ line.label, "" },
        .gap => return writer.writeByte('\n'),
    };
    // An indented message belongs to the line above it.
    const continues = std.mem.startsWith(u8, line.message, " ");
    var column: usize = 0;
    if (line.kind == .title) {
        try writer.writeByte('\n');
        if (line.color) try writer.writeAll(style);
    } else if (line.kind == .field) {
        try writer.print("  {s: <15}", .{word});
        column = label_width;
    } else {
        if (line.time) |time| {
            if (continues)
                try writer.splatByteAll(' ', time_width)
            else if (line.color)
                try writer.print("\x1b[2m{s}\x1b[0m  ", .{time})
            else
                try writer.print("{s}  ", .{time});
            column = time_width;
        }
        // While starting, only warnings and errors need a level.
        if (line.time != null or line.kind != .info) {
            const colored = line.color and style.len != 0 and !continues;
            if (colored) try writer.writeAll(style);
            try writer.print("{s: <7}", .{if (continues) "" else word});
            if (colored) try writer.writeAll("\x1b[0m");
            try writer.writeAll("  ");
            column += level_width;
        }
    }

    // Leaves the last column free: some terminals wrap when it is filled.
    const limit = if (line.width < 20) std.math.maxInt(usize) else line.width - 1;
    const indent = if (limit < column + 30) 4 else column;
    try writeWords(writer, line.message, &column, limit, indent);
    if (line.repeats != 0) {
        var buffer: [64]u8 = undefined;
        const text = std.fmt.bufPrint(&buffer, " (repeated {d} more times since the last report)", .{line.repeats}) catch "";
        try writeWords(writer, text, &column, limit, indent);
    }
    if (line.kind == .title and line.color) try writer.writeAll("\x1b[0m");
    try writer.writeAll(if (line.kind == .title) "\n\n" else "\n");
}

fn writeWords(writer: *std.Io.Writer, message: []const u8, column: *usize, limit: usize, indent: usize) !void {
    var words = std.mem.splitScalar(u8, message, ' ');
    var first = true;
    while (words.next()) |bytes| {
        const text: TerminalText = .{ .bytes = bytes };
        const len: usize = @intCast(std.fmt.count("{f}", .{text}));
        if (!first) {
            if (len != 0 and column.* + 1 + len > limit) {
                try writer.writeByte('\n');
                try writer.splatByteAll(' ', indent);
                column.* = indent;
            } else {
                try writer.writeByte(' ');
                column.* += 1;
            }
        }
        first = false;
        try text.format(writer);
        column.* += len;
    }
}

fn renderJson(writer: *std.Io.Writer, line: Line) std.Io.Writer.Error!void {
    const level = switch (line.kind) {
        .err => "error",
        .warning => "warning",
        .debug => "debug",
        else => "info",
    };
    try writer.print("{{\"level\":\"{s}\",\"message\":\"", .{level});
    // `std.json` writes text that is not UTF-8 as an array of numbers.
    var rest = line.message;
    while (rest.len != 0) {
        if (firstCharacter(rest)) |character| {
            try std.json.Stringify.encodeJsonStringChars(rest[0..character.len], .{}, writer);
            rest = rest[character.len..];
        } else {
            try writer.writeAll("\u{fffd}");
            rest = rest[1..];
        }
    }
    try writer.writeByte('"');
    if (line.time) |time| try writer.print(",\"time\":\"{s}\"", .{time});
    try writer.writeAll("}\n");
}

fn expectHuman(expected: []const u8, line: Line) !void {
    var output: [8192]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&output);
    try renderHuman(&writer, line);
    try std.testing.expectEqualStrings(expected, writer.buffered());
}

test "JSON lines keep level and message first and may add the time" {
    var output: [256]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&output);
    try renderJson(&writer, .{ .kind = .err, .message = "bad \"value\"\nnext" });
    try std.testing.expectEqualStrings(
        "{\"level\":\"error\",\"message\":\"bad \\\"value\\\"\\nnext\"}\n",
        writer.buffered(),
    );
    writer.end = 0;
    var time: [32]u8 = undefined;
    try renderJson(&writer, .{ .kind = .info, .message = "x", .time = utcTime(&time, 1798000000) });
    try std.testing.expectEqualStrings(
        "{\"level\":\"info\",\"message\":\"x\",\"time\":\"2026-12-23T04:26:40Z\"}\n",
        writer.buffered(),
    );
}

test "JSON messages are always text, whatever the bytes" {
    var output: [256]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&output);
    try renderJson(&writer, .{ .kind = .info, .message = "a\xffb \u{fc}\"\xc3" });
    try std.testing.expectEqualStrings(
        "{\"level\":\"info\",\"message\":\"a\u{fffd}b \u{fc}\\\"\u{fffd}\"}\n",
        writer.buffered(),
    );
}

test "a long message is cut between characters" {
    for ([_]struct { []const u8, []const u8 }{
        .{ "abcdefgh", "abcde..." },
        .{ "abcd\u{e9}gh", "abcd..." },
        .{ "abc\u{20ac}gh", "abc..." },
        .{ "ab\u{1f600}gh", "ab..." },
        .{ "abc\u{e9}fgh", "abc\u{e9}..." },
        .{ "\x80\x80\x80\x80\x80\x80\x80\x80", "\x80\x80..." },
    }) |case| {
        var buffer: [8]u8 = case[0][0..8].*;
        try std.testing.expectEqualStrings(case[1], buffer[0..markCut(&buffer)]);
    }
}

test "terminal lines line up, before and after start-up" {
    const time = "22 Dec 14:03:07";
    try expectHuman("Starting.\n", .{ .kind = .info, .message = "Starting." });
    try expectHuman("Warning  Careful.\n", .{ .kind = .warning, .message = "Careful." });
    try expectHuman("Error    Broken.\n", .{ .kind = .err, .message = "Broken." });
    try expectHuman("\nRunning.\n\n", .{ .kind = .title, .message = "Running." });
    try expectHuman("  Console        http://[::1]:9090/\n", .{ .kind = .field, .label = "Console", .message = "http://[::1]:9090/" });
    try expectHuman("                 more\n", .{ .kind = .field, .message = "more" });
    try expectHuman("22 Dec 14:03:07  Info     List:\n", .{ .kind = .info, .message = "List:", .time = time });
    try expectHuman("                            item\n", .{ .kind = .info, .message = "  item", .time = time });
    try expectHuman("22 Dec 14:03:07  Error    Broken. (repeated 3 more times since the last report)\n", .{ .kind = .err, .message = "Broken.", .time = time, .repeats = 3 });
    var buffer: [32]u8 = undefined;
    try std.testing.expectEqualStrings(time, clockText(&buffer, .{ .second = 7, .minute = 3, .hour = 14, .day = 22, .month = 11, .year = 126, .rest = undefined }).?);
}

test "long terminal lines wrap between words" {
    const message = "TCP port 6969 is in use at https://[2001:db8::20]:6969/announce now";
    // Below the start of the text.
    try expectHuman(
        \\Warning  TCP port 6969 is in use at
        \\         https://[2001:db8::20]:6969/announce
        \\         now
        \\
    , .{ .kind = .warning, .message = message, .width = 49 });
    // Too narrow for that; an address is never split.
    try expectHuman(
        \\22 Dec 14:03:07  Warning  TCP
        \\    port 6969 is in use at
        \\    https://[2001:db8::20]:6969/announce
        \\    now
        \\
    , .{ .kind = .warning, .message = message, .time = "22 Dec 14:03:07", .width = 32 });
    // The count wraps too.
    try expectHuman(
        \\Error    Broken. (repeated 12 more times
        \\         since the last report)
        \\
    , .{ .kind = .err, .message = "Broken.", .repeats = 12, .width = 44 });
    // Unknown width: one line.
    try expectHuman("Warning  " ++ message ++ "\n", .{ .kind = .warning, .message = message });
}

test "color marks the level and the title only" {
    try expectHuman("\x1b[2mT\x1b[0m  \x1b[1;33mWarning\x1b[0m  Careful.\n", .{ .kind = .warning, .message = "Careful.", .time = "T", .color = true });
    try expectHuman("\n\x1b[1mRunning.\x1b[0m\n\n", .{ .kind = .title, .message = "Running.", .color = true });
    try expectHuman("Starting.\n", .{ .kind = .info, .message = "Starting.", .color = true });
}

test "a repeated warning is printed once a minute with a count" {
    var state: Repeated = .{};
    try std.testing.expectEqual(0, state.admit("a", 5));
    try std.testing.expectEqual(null, state.admit("a", 6));
    try std.testing.expectEqual(0, state.admit("b", 6));
    try std.testing.expectEqual(null, state.admit("a", 64));
    try std.testing.expectEqual(2, state.admit("a", 65));
    try std.testing.expectEqual(null, state.admit("a", 66));
    try std.testing.expectEqual(0, state.admit("b", 66));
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

test "terminal lines escape control data in messages" {
    const hostile = "a\x1b[2J\x07\r\nb\x7f\u{9b}31m\u{202e}\xff é✓";
    for ([_]Kind{ .info, .warning, .err, .title, .field, .debug }) |kind| for ([_]usize{ 0, 24 }) |width| {
        var output: [512]u8 = undefined;
        var writer: std.Io.Writer = .fixed(&output);
        try renderHuman(&writer, .{ .kind = kind, .message = hostile, .width = width });
        const line = writer.buffered();
        try std.testing.expect(std.mem.find(u8, line, "a\\x1b[2J\\x07\\x0d\\x0ab\\x7f\\u{9b}31m\\u{202e}\\xff") != null);
        try std.testing.expect(std.mem.find(u8, line, "é✓\n") != null);
        try std.testing.expect(std.mem.findScalar(u8, line, 0x1b) == null);
    };
}
