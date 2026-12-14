const std = @import("std");
const zt = @import("zopentracker-core");

pub fn main(init: std.process.Init) !void {
    var tracker = try zt.Tracker.init(init.io, init.gpa, .{
        .store = .{ .shard_count = 8, .auto_register_public = false },
    });
    defer tracker.deinit();

    const hash = "abcdefghijklmnopqrst".*;
    try tracker.register(hash, .public, 0);
    var result: zt.AnnounceResult = .{};
    _ = try tracker.announce(.{
        .info_hash = hash,
        .peer_id = "ABCDEFGHIJKLMNOPQRST".*,
        .source = .{ .v4 = .{ 192, 0, 2, 1 } },
        .port = 6881,
        .left = 0,
        .now_seconds = tracker.now(),
    }, &result);

    var buffer: zt.HttpBuffer = undefined;
    const reply = try tracker.handleHttp(
        .{ .v4 = .{ 192, 0, 2, 2 } },
        "GET /scrape?info_hash=abcdefghijklmnopqrst HTTP/1.1\r\nHost: example.test\r\n\r\n",
        &buffer,
    );
    if (tracker.scrape(hash, .public).?.complete != 1) return error.MissingSeed;
    std.debug.print("{s}\n", .{reply});
    _ = tracker.maintain(tracker.now(), 128);
}
