const std = @import("std");
const builtin = @import("builtin");

pub const Key = [16]u8;
const key_length = @sizeOf(Key);

pub fn loadOrCreate(
    io: std.Io,
    allocator: std.mem.Allocator,
    path: []const u8,
) !Key {
    if (path.len == 0) return error.InvalidHistoryKeyPath;
    return load(io, allocator, path) catch |err| switch (err) {
        error.FileNotFound => create(io, allocator, path),
        else => err,
    };
}

pub fn load(
    io: std.Io,
    allocator: std.mem.Allocator,
    path: []const u8,
) !Key {
    const bytes = try std.Io.Dir.cwd().readFileAlloc(
        io,
        path,
        allocator,
        .limited(key_length + 1),
    );
    defer {
        @memset(bytes, 0);
        allocator.free(bytes);
    }
    if (bytes.len != key_length) return error.InvalidHistoryKey;
    return bytes[0..key_length].*;
}

fn create(
    io: std.Io,
    allocator: std.mem.Allocator,
    path: []const u8,
) !Key {
    if (std.fs.path.dirname(path)) |directory|
        try std.Io.Dir.cwd().createDirPath(io, directory);
    var key: Key = undefined;
    errdefer @memset(&key, 0);
    try io.randomSecure(&key);
    var atomic = try std.Io.Dir.cwd().createFileAtomic(io, path, .{
        .permissions = privateFilePermissions(),
    });
    defer atomic.deinit(io);
    try atomic.file.writeStreamingAll(io, &key);
    try atomic.file.sync(io);
    atomic.link(io) catch |err| switch (err) {
        error.PathAlreadyExists => {
            @memset(&key, 0);
            return load(io, allocator, path);
        },
        else => return err,
    };
    return key;
}

fn privateFilePermissions() std.Io.File.Permissions {
    if (comptime builtin.os.tag == .windows)
        return .default_file;
    return std.Io.File.Permissions.fromMode(0o600);
}

test "history key is stable and rejects corrupt files" {
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const path = try std.fmt.allocPrint(
        std.testing.allocator,
        ".zig-cache/tmp/{s}/accounting-history.key",
        .{&temporary.sub_path},
    );
    defer std.testing.allocator.free(path);
    const first = try loadOrCreate(
        std.testing.io,
        std.testing.allocator,
        path,
    );
    const second = try loadOrCreate(
        std.testing.io,
        std.testing.allocator,
        path,
    );
    try std.testing.expectEqual(first, second);

    const corrupt_path = try std.fmt.allocPrint(
        std.testing.allocator,
        ".zig-cache/tmp/{s}/corrupt.key",
        .{&temporary.sub_path},
    );
    defer std.testing.allocator.free(corrupt_path);
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = corrupt_path,
        .data = "short",
    });
    try std.testing.expectError(
        error.InvalidHistoryKey,
        loadOrCreate(
            std.testing.io,
            std.testing.allocator,
            corrupt_path,
        ),
    );
}
