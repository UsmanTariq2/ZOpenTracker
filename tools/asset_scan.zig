//! Usage: asset-scan absent|present <binary> <asset>...
//! Checks whether any WebUI asset is embedded in a built artifact. A
//! 64-byte window from the start, middle and end of each asset is searched.
const std = @import("std");

pub fn main(init: std.process.Init) !void {
    const allocator = init.arena.allocator();
    const args = try init.minimal.args.toSlice(allocator);
    if (args.len < 4) return error.Usage;
    const expect_present = if (std.mem.eql(u8, args[1], "present"))
        true
    else if (std.mem.eql(u8, args[1], "absent"))
        false
    else
        return error.Usage;
    const cwd = std.Io.Dir.cwd();
    const binary = try cwd.readFileAlloc(init.io, args[2], allocator, .unlimited);
    var found: usize = 0;
    var windows: usize = 0;
    for (args[3..]) |path| {
        const asset = try cwd.readFileAlloc(init.io, path, allocator, .limited(1 << 24));
        const width = @min(asset.len, 64);
        for ([_]usize{ 0, (asset.len - width) / 2, asset.len - width }) |start| {
            windows += 1;
            if (std.mem.find(u8, binary, asset[start..][0..width]) != null) found += 1;
        }
    }
    const ok = if (expect_present) found == windows else found == 0;
    std.debug.print("{s}: {d}/{d} WebUI marker windows found (expected {s})\n", .{
        std.fs.path.basename(args[2]), found, windows, args[1],
    });
    if (!ok) return error.AssetExpectationFailed;
}
