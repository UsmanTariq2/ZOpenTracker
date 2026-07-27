const std = @import("std");

pub const Mode = enum {
    human,
    plain,
    json,
};

pub const Color = enum {
    auto,
    always,
    never,
};

pub const Options = struct {
    mode: Mode = .human,
    color: Color = .auto,
    use_color: bool = false,
};

const ansi = struct {
    const reset = "\x1b[0m";
    const bold = "\x1b[1m";
    const cyan = "\x1b[36m";
    const green = "\x1b[32m";
    const yellow = "\x1b[33m";
    const red = "\x1b[31m";
    const dim = "\x1b[2m";
};

pub fn resolveColor(
    io: std.Io,
    environ: *const std.process.Environ.Map,
    choice: Color,
) bool {
    return resolveColorForFile(
        io,
        environ,
        choice,
        std.Io.File.stdout(),
    );
}

pub fn resolveColorForFile(
    io: std.Io,
    environ: *const std.process.Environ.Map,
    choice: Color,
    file: std.Io.File,
) bool {
    return switch (choice) {
        .always => blk: {
            file.enableAnsiEscapeCodes(io) catch {};
            break :blk true;
        },
        .never => false,
        .auto => blk: {
            if (environ.get("NO_COLOR")) |value|
                if (value.len != 0) break :blk false;
            if (environ.get("TERM")) |value|
                if (std.mem.eql(u8, value, "dumb")) break :blk false;
            if (!(file.isTty(io) catch false)) break :blk false;
            if (file.supportsAnsiEscapeCodes(io) catch false)
                break :blk true;
            file.enableAnsiEscapeCodes(io) catch break :blk false;
            break :blk true;
        },
    };
}

pub fn render(
    allocator: std.mem.Allocator,
    body: []const u8,
    options: Options,
) ![]u8 {
    if (options.mode == .json)
        return allocator.dupe(u8, body);

    var parsed = std.json.parseFromSlice(
        std.json.Value,
        allocator,
        body,
        .{},
    ) catch return allocator.dupe(u8, body);
    defer parsed.deinit();

    var output: std.Io.Writer.Allocating = .init(allocator);
    errdefer output.deinit();
    try renderValue(
        &output.writer,
        parsed.value,
        0,
        options.mode == .human and options.use_color,
        null,
    );
    return output.toOwnedSlice();
}

fn renderValue(
    writer: *std.Io.Writer,
    value: std.json.Value,
    depth: usize,
    color: bool,
    field_name: ?[]const u8,
) anyerror!void {
    switch (value) {
        .object => |object| try renderObject(
            writer,
            object,
            depth,
            color,
        ),
        .array => |array| try renderArray(
            writer,
            array.items,
            depth,
            color,
            field_name,
        ),
        else => {
            try writeIndent(writer, depth);
            try writeScalar(writer, value, color, field_name);
            try writer.writeByte('\n');
        },
    }
}

fn renderObject(
    writer: *std.Io.Writer,
    object: std.json.ObjectMap,
    depth: usize,
    color: bool,
) anyerror!void {
    var deferred: std.ArrayList(struct {
        name: []const u8,
        value: std.json.Value,
    }) = .empty;
    defer deferred.deinit(std.heap.page_allocator);

    var iterator = object.iterator();
    while (iterator.next()) |entry| {
        const name = entry.key_ptr.*;
        const value = entry.value_ptr.*;
        if (std.mem.eql(u8, name, "ok") and value == .bool and value.bool)
            continue;
        switch (value) {
            .object, .array => try deferred.append(
                std.heap.page_allocator,
                .{ .name = name, .value = value },
            ),
            else => {
                try writeIndent(writer, depth);
                try writeLabel(writer, name, color);
                try writer.writeAll(": ");
                try writeScalar(writer, value, color, name);
                try writer.writeByte('\n');
            },
        }
    }

    for (deferred.items, 0..) |entry, index| {
        if (index != 0 or object.count() != deferred.items.len)
            try writer.writeByte('\n');
        try writeIndent(writer, depth);
        if (color) try writer.writeAll(ansi.bold ++ ansi.cyan);
        try writeHumanized(writer, entry.name);
        if (entry.value == .array)
            try writer.print(" ({d})", .{entry.value.array.items.len});
        if (color) try writer.writeAll(ansi.reset);
        try writer.writeByte('\n');
        try renderValue(
            writer,
            entry.value,
            depth + 1,
            color,
            entry.name,
        );
    }
}

fn renderArray(
    writer: *std.Io.Writer,
    items: []const std.json.Value,
    depth: usize,
    color: bool,
    field_name: ?[]const u8,
) anyerror!void {
    if (items.len == 0) {
        try writeIndent(writer, depth);
        if (color) try writer.writeAll(ansi.dim);
        try writer.writeAll("No items.");
        if (color) try writer.writeAll(ansi.reset);
        try writer.writeByte('\n');
        return;
    }
    for (items, 0..) |item, index| {
        try writeIndent(writer, depth);
        if (color) try writer.writeAll(ansi.bold);
        try writer.print("[{d}]", .{index + 1});
        if (color) try writer.writeAll(ansi.reset);
        switch (item) {
            .object => |object| {
                try writer.writeByte('\n');
                try renderObject(writer, object, depth + 1, color);
            },
            .array => {
                try writer.writeByte('\n');
                try renderValue(
                    writer,
                    item,
                    depth + 1,
                    color,
                    field_name,
                );
            },
            else => {
                try writer.writeByte(' ');
                try writeScalar(writer, item, color, field_name);
                try writer.writeByte('\n');
            },
        }
        if (index + 1 != items.len) try writer.writeByte('\n');
    }
}

fn writeLabel(
    writer: *std.Io.Writer,
    name: []const u8,
    color: bool,
) !void {
    if (color) try writer.writeAll(ansi.cyan);
    try writeHumanized(writer, name);
    if (color) try writer.writeAll(ansi.reset);
}

fn writeHumanized(writer: *std.Io.Writer, name: []const u8) !void {
    for (name, 0..) |byte, index| {
        const value = if (byte == '_') ' ' else if (index == 0)
            std.ascii.toUpper(byte)
        else
            byte;
        try writer.writeByte(value);
    }
}

fn writeScalar(
    writer: *std.Io.Writer,
    value: std.json.Value,
    color: bool,
    field_name: ?[]const u8,
) !void {
    const style = if (color) scalarStyle(value, field_name) else "";
    if (style.len != 0) try writer.writeAll(style);
    switch (value) {
        .null => try writer.writeAll("—"),
        .bool => |inner| try writer.writeAll(if (inner) "yes" else "no"),
        .integer => |inner| try writer.print("{d}", .{inner}),
        .float => |inner| try writer.print("{d}", .{inner}),
        .number_string => |inner| try writer.writeAll(inner),
        .string => |inner| try writer.writeAll(inner),
        .array, .object => unreachable,
    }
    if (style.len != 0) try writer.writeAll(ansi.reset);
}

fn scalarStyle(
    value: std.json.Value,
    field_name: ?[]const u8,
) []const u8 {
    if (field_name) |name| {
        if (containsIgnoreCase(name, "passkey") or
            containsIgnoreCase(name, "token") or
            containsIgnoreCase(name, "secret"))
            return ansi.bold ++ ansi.yellow;
    }
    return switch (value) {
        .bool => |inner| if (inner) ansi.green else ansi.yellow,
        .string => |inner| if (equalsAnyIgnoreCase(
            inner,
            &.{ "ok", "healthy", "ready", "enabled", "success" },
        ))
            ansi.green
        else if (equalsAnyIgnoreCase(
            inner,
            &.{ "error", "failed", "disabled", "denied", "revoked" },
        ))
            ansi.red
        else if (equalsAnyIgnoreCase(
            inner,
            &.{ "warning", "degraded", "pending" },
        ))
            ansi.yellow
        else
            "",
        else => "",
    };
}

fn equalsAnyIgnoreCase(
    value: []const u8,
    candidates: []const []const u8,
) bool {
    for (candidates) |candidate|
        if (std.ascii.eqlIgnoreCase(value, candidate)) return true;
    return false;
}

fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0) return true;
    if (needle.len > haystack.len) return false;
    var index: usize = 0;
    while (index + needle.len <= haystack.len) : (index += 1)
        if (std.ascii.eqlIgnoreCase(
            haystack[index .. index + needle.len],
            needle,
        )) return true;
    return false;
}

fn writeIndent(writer: *std.Io.Writer, depth: usize) !void {
    for (0..depth) |_| try writer.writeAll("  ");
}

test "human output renders fields and nested lists without raw JSON" {
    const rendered = try render(
        std.testing.allocator,
        "{\"ok\":true,\"generation\":4,\"users\":[{\"id\":1,\"name\":\"alice\",\"enabled\":true}]}",
        .{ .mode = .human, .color = .never, .use_color = false },
    );
    defer std.testing.allocator.free(rendered);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "Generation: 4") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "Users (1)") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "Name: alice") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "{\"ok\"") == null);
}

test "json output remains byte-for-byte stable" {
    const body = "{\"ok\":true,\"value\":1}";
    const rendered = try render(
        std.testing.allocator,
        body,
        .{ .mode = .json },
    );
    defer std.testing.allocator.free(rendered);
    try std.testing.expectEqualStrings(body, rendered);
}

test "non-json output passes through unchanged" {
    const body = "zopentracker_metric 1\n";
    const rendered = try render(
        std.testing.allocator,
        body,
        .{ .mode = .human },
    );
    defer std.testing.allocator.free(rendered);
    try std.testing.expectEqualStrings(body, rendered);
}
