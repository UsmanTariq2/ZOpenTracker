const std = @import("std");
const policy = @import("../core/policy.zig");
const client = @import("client.zig");

const document_version: u16 = 1;
const max_profile_bytes: usize = 4096;

const Document = struct {
    version: u16 = document_version,
    endpoint: []const u8,
    token: []const u8,
    ca_file: ?[]const u8 = null,
};

pub const Loaded = struct {
    allocator: std.mem.Allocator,
    endpoint: []u8,
    token: []u8,
    ca_file: ?[]u8,

    pub fn deinit(self: *Loaded) void {
        self.allocator.free(self.endpoint);
        @memset(self.token, 0);
        self.allocator.free(self.token);
        if (self.ca_file) |path| self.allocator.free(path);
        self.* = undefined;
    }
};

pub fn save(
    io: std.Io,
    allocator: std.mem.Allocator,
    directory_path: []const u8,
    name: []const u8,
    endpoint: []const u8,
    token: []const u8,
    ca_file: ?[]const u8,
) !void {
    try validateName(name);
    try client.validateEndpoint(endpoint);
    try policy.validateToken(token);
    if (ca_file) |path| {
        if (!std.fs.path.isAbsolute(path))
            return error.ManagementCaPathMustBeAbsolute;
        var file = try std.Io.Dir.openFileAbsolute(io, path, .{});
        file.close(io);
    }
    const cwd = std.Io.Dir.cwd();
    try cwd.createDirPath(io, directory_path);
    if (comptime @import("builtin").os.tag != .windows) {
        try cwd.setFilePermissions(
            io,
            directory_path,
            privateDirectoryPermissions(),
            .{},
        );
    }
    const path = try profilePath(allocator, directory_path, name);
    defer allocator.free(path);
    const document = try std.json.Stringify.valueAlloc(
        allocator,
        Document{
            .endpoint = endpoint,
            .token = token,
            .ca_file = ca_file,
        },
        .{ .whitespace = .indent_2 },
    );
    defer {
        @memset(document, 0);
        allocator.free(document);
    }
    var atomic = try cwd.createFileAtomic(io, path, .{
        .permissions = privateFilePermissions(),
    });
    defer atomic.deinit(io);
    try atomic.file.writeStreamingAll(io, document);
    try atomic.file.sync(io);
    atomic.link(io) catch |err| switch (err) {
        error.PathAlreadyExists => return error.ProfileAlreadyExists,
        else => return err,
    };
}

pub fn load(
    io: std.Io,
    allocator: std.mem.Allocator,
    directory_path: []const u8,
    name: []const u8,
) !Loaded {
    try validateName(name);
    const path = try profilePath(allocator, directory_path, name);
    defer allocator.free(path);
    const bytes = try std.Io.Dir.cwd().readFileAlloc(
        io,
        path,
        allocator,
        .limited(max_profile_bytes),
    );
    defer {
        @memset(bytes, 0);
        allocator.free(bytes);
    }
    const parsed = try std.json.parseFromSlice(
        Document,
        allocator,
        bytes,
        .{
            .ignore_unknown_fields = false,
            .duplicate_field_behavior = .@"error",
        },
    );
    defer parsed.deinit();
    if (parsed.value.version != document_version)
        return error.UnsupportedProfileVersion;
    try client.validateEndpoint(parsed.value.endpoint);
    try policy.validateToken(parsed.value.token);
    if (parsed.value.ca_file) |ca_file|
        if (!std.fs.path.isAbsolute(ca_file))
            return error.ManagementCaPathMustBeAbsolute;
    return .{
        .allocator = allocator,
        .endpoint = try allocator.dupe(u8, parsed.value.endpoint),
        .token = try allocator.dupe(u8, parsed.value.token),
        .ca_file = if (parsed.value.ca_file) |ca_path|
            try allocator.dupe(u8, ca_path)
        else
            null,
    };
}

pub fn remove(
    io: std.Io,
    allocator: std.mem.Allocator,
    directory_path: []const u8,
    name: []const u8,
) !void {
    try validateName(name);
    const path = try profilePath(allocator, directory_path, name);
    defer allocator.free(path);
    try std.Io.Dir.cwd().deleteFile(io, path);
}

fn validateName(name: []const u8) !void {
    if (name.len == 0 or name.len > 64) return error.InvalidProfileName;
    for (name) |byte| switch (byte) {
        'a'...'z', 'A'...'Z', '0'...'9', '-', '_' => {},
        else => return error.InvalidProfileName,
    };
}

fn profilePath(
    allocator: std.mem.Allocator,
    directory_path: []const u8,
    name: []const u8,
) ![]u8 {
    const file_name = try std.fmt.allocPrint(allocator, "{s}.json", .{name});
    defer allocator.free(file_name);
    return std.fs.path.join(allocator, &.{ directory_path, file_name });
}

fn privateDirectoryPermissions() std.Io.File.Permissions {
    if (comptime @import("builtin").os.tag == .windows)
        return .default_dir;
    return std.Io.File.Permissions.fromMode(0o700);
}

fn privateFilePermissions() std.Io.File.Permissions {
    if (comptime @import("builtin").os.tag == .windows)
        return .default_file;
    return std.Io.File.Permissions.fromMode(0o600);
}

test "profiles round-trip and refuse overwrite or traversal names" {
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const directory = try std.fmt.allocPrint(
        std.testing.allocator,
        ".zig-cache/tmp/{s}/profiles",
        .{&temporary.sub_path},
    );
    defer std.testing.allocator.free(directory);
    const token = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" ++
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    try save(
        std.testing.io,
        std.testing.allocator,
        directory,
        "production",
        "http://[::1]:9090",
        token,
        null,
    );
    var loaded = try load(
        std.testing.io,
        std.testing.allocator,
        directory,
        "production",
    );
    defer loaded.deinit();
    try std.testing.expectEqualStrings("http://[::1]:9090", loaded.endpoint);
    try std.testing.expectEqualStrings(token, loaded.token);
    try std.testing.expectError(
        error.ProfileAlreadyExists,
        save(
            std.testing.io,
            std.testing.allocator,
            directory,
            "production",
            "http://[::1]:9090",
            token,
            null,
        ),
    );
    try std.testing.expectError(
        error.InvalidProfileName,
        load(
            std.testing.io,
            std.testing.allocator,
            directory,
            "../escape",
        ),
    );
}
