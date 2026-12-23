//! Exercises the C ABI exactly as a C host sees it: the functions come from
//! `include/zopentracker.h` (translated by the build) and resolve against
//! `libzopentracker.a`, proving the header and the Zig exports agree.
const std = @import("std");
const c = @import("zopentracker_h");
const build_version = @import("build_version");

// The hand-written header's version macros must track build.zig.zon; this
// fails every build (native or cross) that includes test-embedded or check.
comptime {
    const v = std.SemanticVersion.parse(build_version.string) catch unreachable;
    if (c.ZT_VERSION_MAJOR != v.major or c.ZT_VERSION_MINOR != v.minor or c.ZT_VERSION_PATCH != v.patch)
        @compileError("include/zopentracker.h ZT_VERSION_* does not match build.zig.zon " ++ build_version.string);
    const core = std.fmt.comptimePrint("{d}.{d}.{d}", .{ v.major, v.minor, v.patch });
    if (!std.mem.eql(u8, c.ZT_VERSION_STRING, core))
        @compileError("include/zopentracker.h ZT_VERSION_STRING is not " ++ core);
}

const Service = struct {
    host: *c.zt_host,
    path: [*:0]const u8,
    status: c_int = c.ZT_ERROR_NOT_RUNNING,

    fn run(self: *Service) void {
        @atomicStore(c_int, &self.status, c.zt_host_run(self.host, self.path), .release);
    }
};

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    var random: [8]u8 = undefined;
    io.random(&random);
    var dir_buffer: [96]u8 = undefined;
    const dir = try std.fmt.bufPrintSentinel(&dir_buffer, ".zig-cache/tmp/embedded-c-abi-{x}", .{&random}, 0);
    defer std.Io.Dir.cwd().deleteTree(io, dir) catch {};

    // Nothing here has used Mbed TLS yet.
    if (c.zt_use_own_tls_memory() != c.ZT_OK) return error.TlsMemoryRefused;
    var token: [65]u8 = undefined;
    defer std.crypto.secureZero(u8, &token);
    if (c.zt_initialize(dir.ptr, "operator", try freePort(io), &token) != c.ZT_OK)
        return error.InitializeFailed;
    var path_buffer: [128]u8 = undefined;
    const path = try std.fmt.bufPrintSentinel(&path_buffer, "{s}/zopentracker.json", .{dir}, 0);

    const library_version = std.mem.span(c.zt_version());
    if (!std.mem.startsWith(u8, library_version, c.ZT_VERSION_STRING)) return error.VersionMismatch;

    const host = c.zt_host_create() orelse return error.OutOfMemory;
    var service: Service = .{ .host = host, .path = path.ptr };
    const thread = try std.Thread.spawn(.{}, Service.run, .{&service});
    if (c.zt_host_wait_ready(host, 10_000) != c.ZT_OK) return error.NotReady;

    var out: [64 * 1024]u8 = undefined;
    var out_len: usize = 0;
    var status: c_int = 0;
    const body = "{\"name\":\"members\"}";
    if (c.zt_host_manage(host, "POST", "groups", &token, "c-group", body, body.len, &out, out.len, &out_len, &status) != c.ZT_OK or status != 201)
        return error.GroupNotCreated;
    if (c.zt_host_manage(host, "GET", "groups", &token, null, null, 0, &out, out.len, &out_len, &status) != c.ZT_OK or status != 200)
        return error.GroupsUnavailable;
    if (std.mem.find(u8, out[0..out_len], "\"members\"") == null) return error.GroupNotListed;
    var tiny: [4]u8 = undefined;
    if (c.zt_host_manage(host, "GET", "groups", &token, null, null, 0, &tiny, tiny.len, &out_len, &status) != c.ZT_ERROR_BUFFER_TOO_SMALL)
        return error.BufferBoundIgnored;

    // A one-time secret survives a buffer that was too small.
    const user = "{\"name\":\"alice\",\"issue_http_passkey\":true}";
    if (c.zt_host_manage(host, "POST", "users", &token, "c-user", user, user.len, &tiny, tiny.len, &out_len, &status) != c.ZT_ERROR_BUFFER_TOO_SMALL)
        return error.BufferBoundIgnored;
    const needed = out_len;
    if (c.zt_host_manage(host, "POST", "users", &token, "c-user", user, user.len, &out, out.len, &out_len, &status) != c.ZT_OK or
        status != 201 or out_len != needed or std.mem.find(u8, out[0..out_len], "passkey") == null)
        return error.SecretLost;

    c.zt_host_stop(host);
    thread.join();
    c.zt_host_destroy(host);
    if (service.status != c.ZT_OK) return error.ServiceFailed;
    // A stop that comes before the service has started is not lost.
    const early = c.zt_host_create() orelse return error.OutOfMemory;
    var second: Service = .{ .host = early, .path = path.ptr };
    c.zt_host_stop(early);
    const second_thread = try std.Thread.spawn(.{}, Service.run, .{&second});
    if (c.zt_host_wait_ready(early, 10_000) == c.ZT_OK)
        try io.sleep(.fromMilliseconds(3000), .awake);
    if (@atomicLoad(c_int, &second.status, .acquire) != c.ZT_OK) return error.EarlyStopLost;
    second_thread.join();
    c.zt_host_destroy(early);
    std.debug.print("embedded C ABI: managed in-process ({d} byte group list)\n", .{out_len});
}

fn freePort(io: std.Io) !u16 {
    const any = try std.Io.net.IpAddress.parseIp6("::1", 0);
    var server = try any.listen(io, .{});
    defer server.deinit(io);
    return server.socket.address.getPort();
}
