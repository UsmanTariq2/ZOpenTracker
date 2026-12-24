//! Release version and on-disk format versions of this build.
//!
//! The release version comes from `build.zig.zon` `.version`, resolved by
//! build.zig (git describe, `-Dversion`) into the `build_version` options
//! module. See docs/releasing.md for the rules.
const std = @import("std");
const builtin = @import("builtin");
const options = @import("build_version");

/// Full semantic version, e.g. "0.3.0", "0.3.0-dev.4+g1a2b3c4d5e6f" or
/// "0.3.0-rc.1".
pub const string: []const u8 = options.string;
/// `string`, NUL-terminated for the C ABI.
pub const c_string: [:0]const u8 = std.fmt.comptimePrint("{s}", .{options.string});
/// Parsed `string`; build.zig has already validated it.
pub const semantic: std.SemanticVersion = blk: {
    @setEvalBranchQuota(10_000);
    break :blk std.SemanticVersion.parse(options.string) catch
        @compileError("build_version.string is not a semantic version: " ++ options.string);
};
pub const major: u32 = @intCast(semantic.major);
pub const minor: u32 = @intCast(semantic.minor);
pub const patch: u32 = @intCast(semantic.patch);
/// Abbreviated git commit the build was made from; empty without git.
pub const commit: []const u8 = options.commit;
/// Zig compiler that produced this build.
pub const zig: []const u8 = builtin.zig_version_string;

/// Version of the `zopentracker.json` schema (the top-level `"version"`
/// field). Independent of the release version: a change that makes older
/// files invalid bumps it and is a breaking release.
pub const config_format: u16 = 2;
/// On-disk format of the control store. Opening refuses an older and a newer
/// store. The tracker converts an older one at the start, into a new file, and
/// keeps the old file (storage/upgrade.zig).
pub const storage_format: u32 = @import("storage/store.zig").current_format;

test "version string is consistent with its parsed parts" {
    try std.testing.expect(string.len > 0);
    try std.testing.expectEqualStrings(string, c_string);
    var buffer: [32]u8 = undefined;
    const core = try std.fmt.bufPrint(&buffer, "{d}.{d}.{d}", .{ major, minor, patch });
    try std.testing.expect(std.mem.startsWith(u8, string, core));
}

test "config_format is the configuration version the loader accepts" {
    const config = @import("config.zig");
    var buffer: [256]u8 = undefined;
    const document = try std.fmt.bufPrint(
        &buffer,
        \\{{"version":{d},"network":{{"mode":"dual_stack","bind":"::"}},"tracker_tcp":{{"transport":"plaintext"}}}}
    ,
        .{config_format},
    );
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const parsed = try std.json.parseFromSliceLeaky(config.Config, arena.allocator(), document, .{});
    try std.testing.expectEqual(config_format, parsed.version);
    try parsed.validate();
}
