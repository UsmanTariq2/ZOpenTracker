//! Where all tests put their files: in memory where there is any, to spare the
//! drive. libmdbx syncs every commit, so a run of the unit tests used to write
//! gigabytes. The setting ZOT_TEST_DIR decides otherwise: the path of a folder,
//! or "drive" for the folders that tests normally use.
const std = @import("std");
const builtin = @import("builtin");

pub const setting = "ZOT_TEST_DIR";

/// Containers often have a /dev/shm of 64 MB, which is too small.
const enough_bytes = 1 << 30;

/// A folder that exists, without a slash at the end. Null if there is no
/// memory for files, or the drive is asked for.
pub fn preferred(allocator: std.mem.Allocator, environ: std.process.Environ) !?[]const u8 {
    const wanted = try variable(allocator, environ, setting);
    defer if (wanted) |path| allocator.free(path);
    const temporary = try variable(allocator, environ, "TMPDIR");
    defer if (temporary) |path| allocator.free(path);
    return if (choose(wanted, temporary)) |path| try allocator.dupe(u8, path) else null;
}

fn choose(wanted: ?[]const u8, temporary: ?[]const u8) ?[]const u8 {
    if (wanted) |path| return if (std.mem.eql(u8, path, "drive")) null else path;
    if (builtin.os.tag != .linux) return null;
    for ([_]?[]const u8{ temporary, "/tmp", "/dev/shm" }) |candidate| {
        const path = candidate orelse continue;
        if (inMemory(path)) return path;
    }
    return null;
}

/// For the live suites, which always had a folder outside of the project.
pub fn base(allocator: std.mem.Allocator, environ: std.process.Environ) ![]const u8 {
    if (try preferred(allocator, environ)) |path| return path;
    const names: []const []const u8 = if (builtin.os.tag == .windows) &.{ "TEMP", "TMP" } else &.{"TMPDIR"};
    for (names) |name| if (try variable(allocator, environ, name)) |path| return path;
    return allocator.dupe(u8, if (builtin.os.tag == .windows) "C:\\Windows\\Temp" else "/tmp");
}

fn variable(allocator: std.mem.Allocator, environ: std.process.Environ, name: []const u8) !?[]const u8 {
    const value = environ.getAlloc(allocator, name) catch |err| return if (err == error.OutOfMemory) error.OutOfMemory else null;
    defer allocator.free(value);
    const path = std.mem.trimEnd(u8, value, if (builtin.os.tag == .windows) "/\\" else "/");
    return if (path.len == 0) null else try allocator.dupe(u8, path);
}

/// Whether `path` is a tmpfs with enough room where this user may write.
fn inMemory(path: []const u8) bool {
    const linux = std.os.linux;
    const Statfs = extern struct { type: i64, block_size: i64, blocks: u64, free: u64, available: u64, rest: [10]u64 };
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const name = std.fmt.bufPrintSentinel(&buffer, "{s}", .{path}, 0) catch return false;
    var found: Statfs = undefined;
    if (linux.errno(linux.syscall2(.statfs, @intFromPtr(name.ptr), @intFromPtr(&found))) != .SUCCESS) return false;
    if (linux.errno(linux.access(name, linux.W_OK | linux.X_OK)) != .SUCCESS) return false;
    const tmpfs = 0x01021994;
    return found.type == tmpfs and found.available *| @as(u64, @intCast(found.block_size)) >= enough_bytes;
}

/// Like `std.testing.TmpDir`, but where `preferred` says.
pub const TmpDir = struct {
    dir: std.Io.Dir,
    /// The whole path, or one relative to the working folder.
    name_buffer: [512]u8,
    name_length: usize,

    pub fn cleanup(self: *TmpDir) void {
        const io = std.testing.io;
        self.dir.close(io);
        std.Io.Dir.cwd().deleteTree(io, self.name()) catch {};
        self.* = undefined;
    }

    pub fn name(self: *const TmpDir) []const u8 {
        return self.name_buffer[0..self.name_length];
    }

    /// The path of a file in this folder.
    pub fn path(self: *const TmpDir, allocator: std.mem.Allocator, file: []const u8) ![]u8 {
        return std.fmt.allocPrint(allocator, "{s}/{s}", .{ self.name(), file });
    }

    pub fn bufPath(self: *const TmpDir, buffer: []u8, file: []const u8) ![:0]u8 {
        return std.fmt.bufPrintSentinel(buffer, "{s}/{s}", .{ self.name(), file }, 0);
    }
};

/// Long enough for the path of a file in a `TmpDir`.
pub const path_length = 600;

/// A new folder for one test.
pub fn tmpDir(options: std.Io.Dir.OpenOptions) TmpDir {
    const io = std.testing.io;
    var arena: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
    defer arena.deinit();
    const parent = (preferred(arena.allocator(), std.testing.environ) catch @panic("out of memory")) orelse ".zig-cache/tmp";
    var random: [8]u8 = undefined;
    io.random(&random);
    var result: TmpDir = .{ .dir = undefined, .name_buffer = undefined, .name_length = 0 };
    result.name_length = (std.fmt.bufPrint(&result.name_buffer, "{s}/zot-unit-{x}", .{ parent, &random }) catch @panic("the path of the folder for tests is too long")).len;
    result.dir = std.Io.Dir.cwd().createDirPathOpen(io, result.name(), .{ .open_options = options }) catch |err|
        std.debug.panic("cannot create the folder {s} for a test: {t}", .{ result.name(), err });
    return result;
}

test "the setting decides where tests put their files" {
    const allocator = std.testing.allocator;
    var tmp = tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "file", .data = "" });
    var buffer: [path_length]u8 = undefined;
    try std.Io.Dir.cwd().access(std.testing.io, try tmp.bufPath(&buffer, "file"), .{});
    const wanted = try preferred(allocator, std.testing.environ);
    defer if (wanted) |path| allocator.free(path);
    try std.testing.expect(std.mem.startsWith(u8, tmp.name(), wanted orelse ".zig-cache/tmp"));

    try std.testing.expectEqual(null, choose("drive", "/tmp"));
    try std.testing.expectEqualStrings("some/folder", choose("some/folder", "/tmp").?);
    // Without a setting it depends on the machine, but is never a drive.
    if (choose(null, ".")) |path| try std.testing.expect(inMemory(path));
}
