//! Compile with the direct module command in docs/data-plane-scaling.md.
const std = @import("std");
const zt = @import("zopentracker");
const Tokens = zt.connection_token.ConnectionTokens;
const Case = struct { source: zt.types.IpAddress, token: u64 };
const Action = enum { issue, current, previous, invalid };
const operations = 500_000;

pub fn main(init: std.process.Init) !void {
    const tokens = Tokens.init(@splat(0x63), 60);
    var cases: [512]Case = undefined;
    for (&cases, 0..) |*c, i| {
        const hi: u8 = @truncate(i >> 8);
        const lo: u8 = @truncate(i);
        c.source = if (i & 1 == 0)
            .{ .v4 = .{ 192, 0, hi, lo } }
        else
            .{ .v6 = .{ 0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, hi, lo } };
        c.token = tokens.issue(c.source, 120);
    }
    std.debug.print("state_bytes {d}\n", .{@sizeOf(Tokens)});
    inline for (.{ Action.issue, Action.current, Action.previous, Action.invalid }) |action| {
        const start = std.Io.Clock.awake.now(init.io).nanoseconds;
        const sum = run(&tokens, &cases, action, 0);
        const elapsed = std.Io.Clock.awake.now(init.io).nanoseconds - start;
        if (action != .issue and sum != @as(u64, if (action == .invalid) 0 else operations)) return error.BadCount;
        std.debug.print("{s} {d} {x}\n", .{ @tagName(action), elapsed, sum });
    }
    var counts: [8]u64 = undefined;
    var tasks: std.Io.Group = .init;
    errdefer tasks.cancel(init.io);
    const start = std.Io.Clock.awake.now(init.io).nanoseconds;
    for (&counts, 0..) |*count, i| try tasks.concurrent(init.io, worker, .{ &tokens, &cases, count, i });
    try tasks.await(init.io);
    const elapsed = std.Io.Clock.awake.now(init.io).nanoseconds - start;
    for (counts) |count| if (count != operations) return error.BadCount;
    std.debug.print("current8 {d} {x}\n", .{ elapsed, operations * counts.len });
}

fn worker(tokens: *const Tokens, cases: *const [512]Case, count: *u64, offset: usize) std.Io.Cancelable!void {
    count.* = run(tokens, cases, .current, offset);
}

fn run(tokens: *const Tokens, cases: *const [512]Case, comptime action: Action, offset: usize) u64 {
    var sum: u64 = 0;
    for (0..operations) |i| {
        const c = &cases[(i + offset) % cases.len];
        sum +%= switch (action) {
            .issue => tokens.issue(c.source, i),
            .current => @intFromBool(tokens.validate(c.token, c.source, 179)),
            .previous => @intFromBool(tokens.validate(c.token, c.source, 180)),
            .invalid => @intFromBool(tokens.validate(c.token ^ 1, c.source, 180)),
        };
    }
    return sum;
}
