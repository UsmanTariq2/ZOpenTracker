const std = @import("std");
const store_mod = @import("core/store.zig");
const types = @import("types.zig");

const magic = "ZOTSTATE";
const version: u16 = 2;
const header_len = 8 + 2 + 8;
const record_len = 20 + 1 + 1 + 8 + 8;
const checksum_len = 32;

pub fn save(
    io: std.Io,
    allocator: std.mem.Allocator,
    tracker_store: *store_mod.Store,
    path: []const u8,
) !void {
    var records = try tracker_store.snapshotRecords(allocator);
    defer records.deinit(allocator);

    const temporary = try std.fmt.allocPrint(allocator, "{s}.tmp", .{path});
    defer allocator.free(temporary);
    const cwd = std.Io.Dir.cwd();
    var file = try cwd.createFile(io, temporary, .{});
    var file_open = true;
    errdefer if (file_open) file.close(io);
    var writer_buffer: [64 * 1024]u8 = undefined;
    var writer = file.writerStreaming(io, &writer_buffer);
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});

    var header: [header_len]u8 = undefined;
    @memcpy(header[0..8], magic);
    std.mem.writeInt(u16, header[8..10], version, .big);
    std.mem.writeInt(u64, header[10..18], @intCast(records.items.len), .big);
    hasher.update(&header);
    try writer.interface.writeAll(&header);

    var encoded: [record_len]u8 = undefined;
    for (records.items) |record| {
        @memcpy(encoded[0..20], &record.info_hash);
        encoded[20] = @intFromEnum(record.access);
        encoded[21] = @intFromBool(record.registered);
        std.mem.writeInt(u64, encoded[22..30], record.groups, .big);
        std.mem.writeInt(u64, encoded[30..38], record.completed, .big);
        hasher.update(&encoded);
        try writer.interface.writeAll(&encoded);
    }
    var digest: [checksum_len]u8 = undefined;
    hasher.final(&digest);
    try writer.interface.writeAll(&digest);
    try writer.interface.flush();
    try file.sync(io);
    file.close(io);
    file_open = false;
    try cwd.rename(temporary, cwd, path, io);
}

pub fn restore(
    io: std.Io,
    allocator: std.mem.Allocator,
    tracker_store: *store_mod.Store,
    path: []const u8,
    now_seconds: u64,
) !usize {
    const configured_limit = std.math.add(
        usize,
        header_len + checksum_len,
        std.math.mul(
            usize,
            tracker_store.options.max_swarms,
            record_len,
        ) catch std.math.maxInt(usize),
    ) catch std.math.maxInt(usize);
    const bytes = std.Io.Dir.cwd().readFileAlloc(
        io,
        path,
        allocator,
        .limited(@min(configured_limit, 1024 * 1024 * 1024)),
    ) catch |err| switch (err) {
        error.FileNotFound => return 0,
        else => return err,
    };
    defer allocator.free(bytes);
    if (bytes.len < header_len + checksum_len) return error.InvalidSnapshot;
    if (!std.mem.eql(u8, bytes[0..8], magic)) return error.InvalidSnapshot;
    if (std.mem.readInt(u16, bytes[8..10], .big) != version) return error.UnsupportedSnapshot;
    const count = std.mem.readInt(u64, bytes[10..18], .big);
    const count_usize = std.math.cast(usize, count) orelse return error.InvalidSnapshot;
    if (count_usize > tracker_store.options.max_swarms)
        return error.InvalidSnapshot;
    const payload_len = std.math.add(
        usize,
        header_len,
        std.math.mul(usize, count_usize, record_len) catch return error.InvalidSnapshot,
    ) catch return error.InvalidSnapshot;
    if (payload_len + checksum_len != bytes.len) return error.InvalidSnapshot;
    var expected: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes[0..payload_len], &expected, .{});
    const actual: [32]u8 = bytes[payload_len..][0..32].*;
    if (!std.crypto.timing_safe.eql([32]u8, expected, actual)) return error.InvalidSnapshot;

    var records: std.ArrayList(store_mod.SnapshotRecord) = .empty;
    defer records.deinit(allocator);
    try records.ensureTotalCapacity(allocator, count_usize);
    var cursor: usize = header_len;
    for (0..count_usize) |_| {
        const info_hash: types.InfoHash = bytes[cursor..][0..20].*;
        cursor += 20;
        const access = std.enums.fromInt(types.Access, bytes[cursor]) orelse
            return error.InvalidSnapshot;
        cursor += 1;
        const registered = switch (bytes[cursor]) {
            0 => false,
            1 => true,
            else => return error.InvalidSnapshot,
        };
        cursor += 1;
        const groups = std.mem.readInt(u64, bytes[cursor..][0..8], .big);
        cursor += 8;
        const completed = std.mem.readInt(u64, bytes[cursor..][0..8], .big);
        cursor += 8;
        switch (access) {
            .public => if (groups != 0) return error.InvalidSnapshot,
            .private => if (!registered or groups == 0)
                return error.InvalidSnapshot,
            .denied => return error.InvalidSnapshot,
        }
        records.appendAssumeCapacity(.{
            .info_hash = info_hash,
            .access = access,
            .groups = groups,
            .completed = completed,
            .registered = registered,
        });
    }
    std.mem.sort(store_mod.SnapshotRecord, records.items, {}, recordLessThan);
    if (records.items.len > 1) {
        for (records.items[1..], records.items[0 .. records.items.len - 1]) |current, previous| {
            if (std.mem.eql(u8, &current.info_hash, &previous.info_hash))
                return error.InvalidSnapshot;
        }
    }
    for (records.items) |record|
        try tracker_store.restoreRecord(record, now_seconds);
    return count_usize;
}

fn recordLessThan(
    _: void,
    left: store_mod.SnapshotRecord,
    right: store_mod.SnapshotRecord,
) bool {
    return std.mem.order(u8, &left.info_hash, &right.info_hash) == .lt;
}

test "snapshot round-trips one aggregate completion count" {
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    var path_buffer: [256]u8 = undefined;
    const path = try std.fmt.bufPrint(
        &path_buffer,
        ".zig-cache/tmp/{s}/state.bin",
        .{&temporary.sub_path},
    );

    var source = try store_mod.Store.init(
        std.testing.io,
        std.testing.allocator,
        .{ .shard_count = 4 },
    );
    defer source.deinit();
    const hash: types.InfoHash = @splat(0x44);
    var result: types.AnnounceResult = .{};
    try source.announce(.{
        .info_hash = hash,
        .source = .{ .v4 = .{ 10, 0, 0, 1 } },
        .port = 6881,
        .left = 0,
        .event = .completed,
        .now_seconds = 100,
    }, &result);
    try std.testing.expectEqual(@as(u64, 1), result.downloaded);
    try save(std.testing.io, std.testing.allocator, &source, path);
    // Replacement of an existing snapshot must be atomic and supported on
    // Windows as well as POSIX.
    try save(std.testing.io, std.testing.allocator, &source, path);
    const golden = try std.Io.Dir.cwd().readFileAlloc(
        std.testing.io,
        path,
        std.testing.allocator,
        .limited(4096),
    );
    defer std.testing.allocator.free(golden);
    try std.testing.expectEqual(@as(usize, header_len + record_len + checksum_len), golden.len);
    try std.testing.expectEqualSlices(u8, magic, golden[0..8]);
    try std.testing.expectEqual(version, std.mem.readInt(u16, golden[8..10], .big));
    try std.testing.expectEqual(@as(u64, 1), std.mem.readInt(u64, golden[10..18], .big));
    try std.testing.expectEqualSlices(u8, &hash, golden[18..38]);
    try std.testing.expectEqual(@intFromEnum(types.Access.public), golden[38]);
    try std.testing.expectEqual(@as(u8, 0), golden[39]);
    try std.testing.expectEqual(@as(u64, 0), std.mem.readInt(u64, golden[40..48], .big));
    try std.testing.expectEqual(@as(u64, 1), std.mem.readInt(u64, golden[48..56], .big));

    var restored = try store_mod.Store.init(
        std.testing.io,
        std.testing.allocator,
        .{ .shard_count = 4 },
    );
    defer restored.deinit();
    try std.testing.expectEqual(
        @as(usize, 1),
        try restore(std.testing.io, std.testing.allocator, &restored, path, 200),
    );
    const stats = restored.scrape(hash, .public).?;
    try std.testing.expectEqual(@as(u64, 1), stats.downloaded);
    try std.testing.expectEqual(@as(u32, 0), stats.complete);
}

test "truncated snapshots fail before mutating the store" {
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    var path_buffer: [256]u8 = undefined;
    const path = try std.fmt.bufPrint(
        &path_buffer,
        ".zig-cache/tmp/{s}/invalid-state.bin",
        .{&temporary.sub_path},
    );
    var file = try std.Io.Dir.cwd().createFile(std.testing.io, path, .{});
    try file.writeStreamingAll(std.testing.io, "ZOTSTATE");
    file.close(std.testing.io);

    var store = try store_mod.Store.init(
        std.testing.io,
        std.testing.allocator,
        .{ .shard_count = 4 },
    );
    defer store.deinit();
    try std.testing.expectError(
        error.InvalidSnapshot,
        restore(
            std.testing.io,
            std.testing.allocator,
            &store,
            path,
            1,
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), store.swarm_count.load(.monotonic));
}

test "semantic snapshot validation completes before store mutation" {
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    var path_buffer: [256]u8 = undefined;
    const path = try std.fmt.bufPrint(
        &path_buffer,
        ".zig-cache/tmp/{s}/semantic-invalid-state.bin",
        .{&temporary.sub_path},
    );

    var source = try store_mod.Store.init(
        std.testing.io,
        std.testing.allocator,
        .{ .shard_count = 4 },
    );
    defer source.deinit();
    var result: types.AnnounceResult = .{};
    for ([_]u8{ 0x81, 0x82 }) |byte| {
        try source.announce(.{
            .info_hash = @splat(byte),
            .source = .{ .v4 = .{ 10, 8, 0, byte } },
            .port = 6881,
            .left = 1,
            .now_seconds = 1,
        }, &result);
    }
    try save(std.testing.io, std.testing.allocator, &source, path);

    const cwd = std.Io.Dir.cwd();
    const bytes = try cwd.readFileAlloc(
        std.testing.io,
        path,
        std.testing.allocator,
        .limited(4096),
    );
    defer std.testing.allocator.free(bytes);
    const second_access = header_len + record_len + 20;
    bytes[second_access] = 0xff;
    var digest: [checksum_len]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(
        bytes[0 .. bytes.len - checksum_len],
        &digest,
        .{},
    );
    @memcpy(bytes[bytes.len - checksum_len ..], &digest);
    var file = try cwd.createFile(std.testing.io, path, .{});
    try file.writeStreamingAll(std.testing.io, bytes);
    file.close(std.testing.io);

    var target = try store_mod.Store.init(
        std.testing.io,
        std.testing.allocator,
        .{ .shard_count = 4 },
    );
    defer target.deinit();
    try std.testing.expectError(
        error.InvalidSnapshot,
        restore(
            std.testing.io,
            std.testing.allocator,
            &target,
            path,
            2,
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), target.swarm_count.load(.monotonic));
}

test "failed snapshot write leaves announces and scrape available" {
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    var path_buffer: [256]u8 = undefined;
    const path = try std.fmt.bufPrint(
        &path_buffer,
        ".zig-cache/tmp/{s}/missing-parent/state.bin",
        .{&temporary.sub_path},
    );

    var store = try store_mod.Store.init(
        std.testing.io,
        std.testing.allocator,
        .{ .shard_count = 4 },
    );
    defer store.deinit();
    const hash: types.InfoHash = @splat(0x91);
    const request: types.AnnounceRequest = .{
        .info_hash = hash,
        .source = .{ .v6 = @splat(0x22) },
        .port = 6881,
        .left = 1,
        .now_seconds = 10,
    };
    var result: types.AnnounceResult = .{};
    try store.announce(request, &result);

    var save_failed = false;
    save(std.testing.io, std.testing.allocator, &store, path) catch {
        save_failed = true;
    };
    try std.testing.expect(save_failed);

    var renewal = request;
    renewal.now_seconds = 11;
    try store.announce(renewal, &result);
    const stats = store.scrape(hash, .public).?;
    try std.testing.expectEqual(@as(u32, 1), stats.incomplete);
    try std.testing.expectEqual(@as(u32, 0), stats.complete);
}
