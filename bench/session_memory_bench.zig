const std = @import("std");
const zt = @import("zopentracker");

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var sessions: usize = 100_000;
    var endpoints_per_session: usize = 1;
    var i: usize = 1;
    while (i < args.len) : (i += 2) {
        if (i + 1 >= args.len) return error.InvalidArguments;
        if (std.mem.eql(u8, args[i], "--sessions"))
            sessions = try std.fmt.parseInt(usize, args[i + 1], 10)
        else if (std.mem.eql(u8, args[i], "--endpoints"))
            endpoints_per_session =
                try std.fmt.parseInt(usize, args[i + 1], 10)
        else
            return error.InvalidArguments;
    }
    if (sessions == 0 or endpoints_per_session == 0 or
        endpoints_per_session > zt.session_set.max_endpoints_per_session)
        return error.InvalidArguments;

    var tracked: std.heap.DebugAllocator(.{
        .enable_memory_limit = true,
        .stack_trace_frames = 0,
    }) = .{};
    defer _ = tracked.deinit();
    const allocator = tracked.allocator();
    var set: zt.session_set.SessionSet = .{};
    defer set.deinit(allocator);

    const started = std.Io.Clock.awake.now(init.io).nanoseconds;
    for (0..sessions) |session_index| {
        var tag: zt.session_set.SessionTag = @splat(0);
        std.mem.writeInt(u64, tag[0..8], @intCast(session_index), .little);
        for (0..endpoints_per_session) |endpoint_index| {
            _ = try set.upsert(
                allocator,
                tag,
                endpoint(session_index, endpoint_index),
                endpoint_index + 1,
                false,
                false,
                false,
                0,
            );
        }
    }
    const elapsed =
        std.Io.Clock.awake.now(init.io).nanoseconds - started;
    const requested = tracked.total_requested_bytes;
    std.debug.print(
        \\ZOpenTracker logical-session memory benchmark
        \\population: {d} sessions, {d} endpoints/session, {d} endpoints
        \\allocator-requested bytes: {d}
        \\requested bytes/session: {d:.2}
        \\construction: {d:.0} sessions/s
        \\
    , .{
        sessions,
        endpoints_per_session,
        set.endpointCount(),
        requested,
        @as(f64, @floatFromInt(requested)) /
            @as(f64, @floatFromInt(sessions)),
        @as(f64, @floatFromInt(sessions)) *
            @as(f64, std.time.ns_per_s) /
            @as(f64, @floatFromInt(elapsed)),
    });
}

fn endpoint(session_index: usize, endpoint_index: usize) zt.types.Endpoint {
    return switch (endpoint_index) {
        0, 1 => .{
            .address = .{ .v6 = .{
                0x20,
                1,
                0x0d,
                0xb8,
                @truncate(session_index >> 24),
                @truncate(session_index >> 16),
                @truncate(session_index >> 8),
                @truncate(session_index),
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                @intCast(endpoint_index + 1),
            } },
            .port = @intCast(6000 + endpoint_index),
        },
        2, 3 => .{
            .address = .{ .v4 = .{
                192,
                0,
                @truncate(session_index >> 8),
                @truncate(session_index + endpoint_index),
            } },
            .port = @intCast(6000 + endpoint_index),
        },
        else => unreachable,
    };
}
