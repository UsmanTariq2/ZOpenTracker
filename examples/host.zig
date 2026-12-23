//! Runs the full service inside this process and manages it through the
//! in-process API: no WebUI and no management socket.
const std = @import("std");
const zt = @import("zopentracker");

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const allocator = init.gpa;
    var random: [8]u8 = undefined;
    io.random(&random);
    const data_dir = try std.fmt.allocPrint(
        allocator,
        ".zig-cache/tmp/embedded-host-{x}",
        .{&random},
    );
    defer allocator.free(data_dir);
    defer std.Io.Dir.cwd().deleteTree(io, data_dir) catch {};

    var token = try zt.host.initialize(io, allocator, data_dir, "operator", try freePort(io));
    defer std.crypto.secureZero(u8, &token);
    const config_path = try std.fs.path.join(allocator, &.{ data_dir, "zopentracker.json" });
    defer allocator.free(config_path);

    var host = zt.host.Host.init(io);
    var service = try io.concurrent(zt.host.Host.run, .{ &host, allocator, config_path });
    defer service.cancel(io) catch {};
    host.waitReady(.fromSeconds(10)) catch |err| {
        service.await(io) catch |cause| std.debug.print("service failed: {s}\n", .{@errorName(cause)});
        return err;
    };

    var whoami = try host.manage(allocator, .{ .path = "whoami", .token = &token });
    defer whoami.deinit(allocator);
    if (whoami.status != 200 or std.mem.find(u8, whoami.body, "\"operator\"") == null)
        return error.UnexpectedIdentity;

    var created = try host.manage(allocator, .{
        .method = .POST,
        .path = "users",
        .token = &token,
        .idempotency_key = "example-user",
        .body = "{\"name\":\"alice\"}",
    });
    defer created.deinit(allocator);
    if (created.status != 201) {
        std.debug.print("unexpected reply {d}: {s}\n", .{ created.status, created.body });
        return error.UserNotCreated;
    }

    var users = try host.manage(allocator, .{ .path = "users?limit=10", .token = &token });
    defer users.deinit(allocator);
    if (std.mem.find(u8, users.body, "\"alice\"") == null) return error.UserNotListed;

    const wrong: [64]u8 = @splat('0');
    var denied = try host.manage(allocator, .{ .path = "users", .token = &wrong });
    defer denied.deinit(allocator);
    if (denied.status != 401) return error.UnauthenticatedAccepted;

    var assets = try host.manage(allocator, .{ .path = "/admin/", .token = &token });
    defer assets.deinit(allocator);
    if (assets.status != 404) return error.WebUiPresent;

    var stopped = try host.manage(allocator, .{
        .method = .POST,
        .path = "shutdown",
        .token = &token,
        .idempotency_key = "example-shutdown",
    });
    defer stopped.deinit(allocator);
    try service.await(io);
    std.debug.print("embedded host: managed in-process ({s})\n", .{users.body});
}

/// An unused loopback port for this demonstration. A real host uses its
/// own configured port.
fn freePort(io: std.Io) !u16 {
    const any = try std.Io.net.IpAddress.parseIp6("::1", 0);
    var server = try any.listen(io, .{});
    defer server.deinit(io);
    return server.socket.address.getPort();
}
