//! Which memory an embedded service uses. A host may use Mbed TLS itself, so
//! its allocator functions, global to the process, stay as they are until the
//! host asks for ours. With the argument "late" it asks too late.
const std = @import("std");
const zt = @import("zopentracker");

extern fn mbedtls_calloc(count: usize, size: usize) ?*anyopaque;
extern fn mbedtls_free(pointer: ?*anyopaque) void;
extern fn psa_crypto_init() i32;

const mbedtls = !zt.tls.is_openssl;

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const allocator = init.gpa;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len > 1 and std.mem.eql(u8, args[1], "late")) return late();
    var random: [8]u8 = undefined;
    io.random(&random);
    const base = try @import("test_folder").base(allocator, init.minimal.environ);
    defer allocator.free(base);
    const data_dir = try std.fmt.allocPrint(allocator, "{s}/zot-host-memory-{x}", .{ base, &random });
    defer allocator.free(data_dir);
    defer std.Io.Dir.cwd().deleteTree(io, data_dir) catch {};

    // The host's own, from before the service.
    const early = if (mbedtls) mbedtls_calloc(1, 100) orelse return error.OutOfMemory;

    var token = try zt.host.initialize(io, allocator, data_dir, "operator", try freePort(io));
    defer std.crypto.secureZero(u8, &token);
    const config_path = try std.fs.path.join(allocator, &.{ data_dir, "zopentracker.json" });
    defer allocator.free(config_path);
    var host = zt.host.Host.init(io);
    var service = try io.concurrent(zt.host.Host.run, .{ &host, allocator, config_path });
    defer service.cancel(io) catch {};
    try host.waitReady(.fromSeconds(10));

    if (host.server.?.allocator.vtable != zt.heap.allocator.vtable) return error.OtherAllocator;
    var whoami = try host.manage(allocator, .{ .path = "whoami", .token = &token });
    defer whoami.deinit(allocator);
    if (whoami.status != 200) return error.UnexpectedReply;

    if (mbedtls) {
        // libc can still free what Mbed TLS gives, and the other way round.
        std.c.free(mbedtls_calloc(1, 100) orelse return error.OutOfMemory);
        mbedtls_free(early);
    }
    host.stop();
    try service.await(io);

    if (mbedtls) {
        try zt.tls.useOwnMemory();
        zt.heap.c.free(mbedtls_calloc(1, 100) orelse return error.OutOfMemory);
        // Again is fine, also when PSA is in use.
        if (psa_crypto_init() != 0) return error.PsaFailed;
        try zt.tls.useOwnMemory();
    }
    std.debug.print("embedded memory: as documented\n", .{});
}

fn late() !void {
    if (!mbedtls) return zt.tls.useOwnMemory();
    if (psa_crypto_init() != 0) return error.PsaFailed;
    if (zt.tls.useOwnMemory()) |_| return error.LateCallAccepted else |err| switch (err) {
        error.TooLate => {},
    }
    // Nothing has changed.
    std.c.free(mbedtls_calloc(1, 100) orelse return error.OutOfMemory);
}

fn freePort(io: std.Io) !u16 {
    const any = try std.Io.net.IpAddress.parseIp6("::1", 0);
    var server = try any.listen(io, .{});
    defer server.deinit(io);
    return server.socket.address.getPort();
}
