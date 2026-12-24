//! CPUs and memory this process may actually use: the scheduler affinity mask
//! (which `std.Thread.getCpuCount` reads on Linux) and the memory of the
//! machine, further limited by cgroup v2 (`cpu.max`, `memory.max`) on the
//! process's cgroup or any ancestor. Containers often expose the whole host
//! but grant only a part of it.
const std = @import("std");
const builtin = @import("builtin");

pub fn usable(io: std.Io) usize {
    const affinity = std.Thread.getCpuCount() catch 1;
    if (comptime builtin.os.tag != .linux) return @max(affinity, 1);
    const quota = tightest(io, "cpu.max", parseCpuMax) orelse return @max(affinity, 1);
    return @intCast(@max(@min(affinity, quota), 1));
}

/// In bytes; null when unknown.
pub fn memory(io: std.Io) ?u64 {
    const all: ?u64 = std.process.totalSystemMemory() catch null;
    if (comptime builtin.os.tag != .linux) return all;
    const granted = tightest(io, "memory.max", parseBytes) orelse return all;
    return @min(granted, all orelse granted);
}

/// The lowest limit in `name` from the process's cgroup up to the root; null
/// when unlimited or unreadable.
fn tightest(io: std.Io, name: []const u8, parse: *const fn ([]const u8) ?u64) ?u64 {
    var membership_buffer: [1024]u8 = undefined;
    const membership = readSmall(io, "/proc/self/cgroup", &membership_buffer) orelse return null;
    // cgroup v2 entry: "0::/path".
    var lines = std.mem.splitScalar(u8, membership, '\n');
    const relative = while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, "0::")) break line[3..];
    } else return null;
    var path_buffer: [std.fs.max_path_bytes]u8 = undefined;
    var lowest: ?u64 = null;
    var current = std.mem.trimEnd(u8, relative, "/");
    while (true) {
        const path = std.fmt.bufPrint(&path_buffer, "/sys/fs/cgroup{s}/{s}", .{ current, name }) catch return lowest;
        var value_buffer: [64]u8 = undefined;
        if (readSmall(io, path, &value_buffer)) |text| {
            if (parse(text)) |value| lowest = @min(lowest orelse value, value);
        }
        if (current.len == 0) break;
        current = current[0 .. std.mem.findScalarLast(u8, current, '/') orelse 0];
    }
    return lowest;
}

fn readSmall(io: std.Io, path: []const u8, buffer: []u8) ?[]const u8 {
    const file = std.Io.Dir.openFileAbsolute(io, path, .{}) catch return null;
    defer file.close(io);
    const amount = file.readPositionalAll(io, buffer, 0) catch return null;
    return buffer[0..amount];
}

/// "max 100000" is unlimited; "150000 100000" is 1.5 CPUs, rounded up to 2.
fn parseCpuMax(text: []const u8) ?u64 {
    var fields = std.mem.tokenizeAny(u8, text, " \n");
    const quota_text = fields.next() orelse return null;
    const period_text = fields.next() orelse return null;
    if (std.mem.eql(u8, quota_text, "max")) return null;
    const quota = std.fmt.parseInt(u64, quota_text, 10) catch return null;
    const period = std.fmt.parseInt(u64, period_text, 10) catch return null;
    if (quota == 0 or period == 0) return null;
    return @max(1, std.math.divCeil(u64, quota, period) catch return null);
}

/// "max" is unlimited.
fn parseBytes(text: []const u8) ?u64 {
    return std.fmt.parseInt(u64, std.mem.trimEnd(u8, text, "\n"), 10) catch null;
}

test "cgroup cpu.max parsing" {
    try std.testing.expectEqual(@as(?u64, null), parseCpuMax("max 100000\n"));
    try std.testing.expectEqual(@as(?u64, 2), parseCpuMax("150000 100000\n"));
    try std.testing.expectEqual(@as(?u64, 1), parseCpuMax("50000 100000"));
    try std.testing.expectEqual(@as(?u64, 4), parseCpuMax("400000 100000"));
    try std.testing.expectEqual(@as(?u64, null), parseCpuMax("garbage"));
}

test "usable CPUs is at least one and at most the affinity count" {
    const count = usable(std.testing.io);
    try std.testing.expect(count >= 1);
    try std.testing.expect(count <= @max(std.Thread.getCpuCount() catch 1, 1));
}

test "usable memory" {
    try std.testing.expectEqual(null, parseBytes("max\n"));
    try std.testing.expectEqual(1 << 30, parseBytes("1073741824\n"));
    const all = try std.process.totalSystemMemory();
    const usable_memory = memory(std.testing.io).?;
    try std.testing.expect(usable_memory > 0 and usable_memory <= all);
}
