const std = @import("std");
const zt = @import("zopentracker");

const Set = zt.peer_set.PeerSet(6);
const sizes = [_]usize{ 8, 16, 32, 40, 48, 56, 63, 64, 128, 1024, 8192 };

pub fn main(init: std.process.Init) !void {
    const allocator = std.heap.smp_allocator;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const operations = if (args.len == 3 and
        std.mem.eql(u8, args[1], "--operations"))
        try std.fmt.parseInt(usize, args[2], 10)
    else if (args.len == 1)
        1_000_000
    else
        return error.InvalidArguments;
    if (operations == 0) return error.InvalidArguments;

    std.debug.print(
        "ZOpenTracker peer-set benchmark ({d} renews, {d} samples/size)\n",
        .{ operations, @max(10_000, operations / 10) },
    );
    std.debug.print(
        "size\tindexed\trenew ns/op\tsample(50) ns/op\tchecksum\n",
        .{},
    );
    for (sizes) |size| {
        var set: Set = .{};
        defer set.deinit(allocator);
        for (0..size) |i| {
            _ = try set.upsert(allocator, keyFor(i), 1, i & 1 == 0, false);
        }

        var state: u64 = 0xd1b5_4a32_d192_ed03;
        var checksum: u64 = 0;
        const renew_start = std.Io.Clock.awake.now(init.io).nanoseconds;
        for (0..operations) |operation| {
            state = next(state);
            const index: usize = @intCast(state % size);
            const update = try set.upsert(
                allocator,
                keyFor(index),
                operation + 2,
                index & 1 == 0,
                false,
            );
            checksum +%= @intFromBool(update.inserted);
            checksum +%= set.seed_count;
        }
        const renew_elapsed =
            std.Io.Clock.awake.now(init.io).nanoseconds - renew_start;

        const sample_operations = @max(10_000, operations / 10);
        var sample: [50][6]u8 = undefined;
        const sample_start = std.Io.Clock.awake.now(init.io).nanoseconds;
        for (0..sample_operations) |_| {
            state = next(state);
            const count = set.sample(&sample, null, state);
            checksum +%= count;
            if (count != 0) checksum +%= sample[0][3];
        }
        const sample_elapsed =
            std.Io.Clock.awake.now(init.io).nanoseconds - sample_start;

        std.debug.print(
            "{d}\t{s}\t{d:.1}\t\t{d:.1}\t\t{x}\n",
            .{
                size,
                if (set.index != null) "yes" else "no",
                nanosPerOperation(operations, renew_elapsed),
                nanosPerOperation(sample_operations, sample_elapsed),
                checksum,
            },
        );
    }
}

fn keyFor(index: usize) [6]u8 {
    var key: [6]u8 = @splat(0);
    std.mem.writeInt(u32, key[0..4], @intCast(index), .big);
    std.mem.writeInt(u16, key[4..6], @intCast(1024 + index % 60_000), .big);
    return key;
}

fn next(value: u64) u64 {
    var state = value;
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    return state;
}

fn nanosPerOperation(operations: usize, elapsed_nanoseconds: i96) f64 {
    return @as(f64, @floatFromInt(elapsed_nanoseconds)) /
        @as(f64, @floatFromInt(operations));
}
