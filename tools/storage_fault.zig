//! Out-of-process fault helper for the storage fault and management
//! integration tests. Each command opens the libmdbx control store the way
//! a second process would and either crashes mid-transaction or asserts
//! durable state after one.
const std = @import("std");
const zt = @import("zopentracker");
const control_store = zt.control_store;
const model = control_store.model;

pub fn main(init: std.process.Init) !void {
    const allocator = init.arena.allocator();
    const args = try init.minimal.args.toSlice(allocator);
    if (args.len == 5 and
        std.mem.eql(u8, args[1], "assert-latest-session-counters"))
    {
        const expected_uploaded = try std.fmt.parseInt(i64, args[3], 10);
        const expected_downloaded = try std.fmt.parseInt(i64, args[4], 10);
        var store = try control_store.Store.open(allocator, args[2], true);
        defer store.close();
        var tx = try store.read();
        defer tx.deinit();
        var sessions = try model.Clients.scanIndex(&tx, 0, .{}, .{ .reverse = true });
        defer sessions.deinit();
        const latest = (try sessions.next() orelse return error.UnexpectedAccountingCounters).latest();
        if (latest.last_uploaded != expected_uploaded or
            latest.last_downloaded != expected_downloaded)
            return error.UnexpectedAccountingCounters;
        return;
    }
    if (args.len == 5 and std.mem.eql(u8, args[1], "hold-write-lock")) {
        const path = args[2];
        const ready_path = args[3];
        const milliseconds = try std.fmt.parseInt(u32, args[4], 10);
        if (milliseconds == 0 or milliseconds > 30_000)
            return error.InvalidHoldDuration;
        var store = try control_store.Store.open(allocator, path, false);
        defer store.close();
        // libmdbx has a single writer slot shared across processes.
        var tx = try store.write();
        defer tx.deinit();
        try std.Io.Dir.cwd().writeFile(init.io, .{
            .sub_path = ready_path,
            .data = "ready\n",
        });
        try init.io.sleep(.fromMilliseconds(milliseconds), .awake);
        return; // tx.deinit aborts
    }
    if (args.len == 4 and std.mem.eql(u8, args[1], "seed-udp-benchmark")) {
        // `zig build bench-private-accounting`: one user with a UDP passkey in a
        // hot-slot group that may access one private torrent.
        const digest = try zt.policy.decodeHex(32, args[3]);
        var store = try control_store.Store.open(allocator, args[2], false);
        defer store.close();
        var tx = try store.write();
        defer tx.deinit();
        _ = try model.createUser(&tx, .{ .id = 1, .name = "benchmark", .created_at = 1 });
        _ = try model.Credentials.insert(&tx, .{
            .id = 1,
            .user_id = 1,
            .scope = .udp_tracker,
            .digest = digest,
            .created_at = 1,
            .not_before = 1,
        });
        _ = try model.Groups.insert(&tx, .{ .id = 1, .name = "benchmark", .hot_slot = 0 });
        _ = try model.UserGroups.insert(&tx, .{ .user_id = 1, .group_id = 1 });
        _ = try model.Torrents.insert(&tx, .{
            .id = 1,
            .info_hash = @splat(0),
            .size_bytes = 1,
            .access = .private,
            .created_at = 1,
            .updated_at = 1,
        });
        _ = try model.TorrentGroups.insert(&tx, .{ .torrent_id = 1, .group_id = 1 });
        try tx.commit();
        return;
    }
    if (args.len == 3 and std.mem.eql(u8, args[1], "accounting-counts")) {
        // Prints "<announces accounted for> <incident count sum>" for
        // benchmarks. A session's sequence number counts its announces.
        var store = try control_store.Store.open(allocator, args[2], true);
        defer store.close();
        var tx = try store.read();
        defer tx.deinit();
        var incidents: i64 = 0;
        for (try model.Incidents.collect(&tx, .{})) |incident| incidents += incident.count;
        var announces: u64 = 0;
        var sessions = try model.Clients.scan(&tx, .{}, .{});
        defer sessions.deinit();
        while (try sessions.next()) |session| for (session.keys) |key| {
            announces += key.last_sequence;
        };
        var buffer: [64]u8 = undefined;
        var stdout = std.Io.File.stdout().writer(init.io, &buffer);
        try stdout.interface.print("{d} {d}\n", .{ announces, incidents });
        try stdout.interface.flush();
        return;
    }
    if (args.len != 3) return error.InvalidArguments;
    const command = args[1];
    const path = args[2];

    if (std.mem.eql(u8, command, "interrupt-migration")) {
        // Crash inside the initialization transaction: format record and
        // defaults are written but never committed.
        try control_store.Store.crashDuringInitialization(allocator, path, 91);
    }
    if (std.mem.eql(u8, command, "interrupt-write")) {
        var store = try control_store.Store.open(allocator, path, false);
        defer store.close();
        var tx = try store.write();
        defer tx.deinit();
        _ = try model.createUser(&tx, .{ .name = "crash-user", .created_at = 999 });
        std.process.exit(92);
    }
    if (std.mem.eql(u8, command, "assert-no-crash-user")) {
        var store = try control_store.Store.open(allocator, path, true);
        defer store.close();
        var tx = try store.read();
        defer tx.deinit();
        if (try model.Users.getUnique(&tx, 0, .{@as([]const u8, "crash-user")}) != null)
            return error.UncommittedWriteSurvived;
        return;
    }
    return error.UnknownCommand;
}
