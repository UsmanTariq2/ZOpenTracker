//! What a terminal shows once the tracker is running: the addresses that
//! people need first, technical detail last. JSON logs have `log.record` lines
//! instead.
const std = @import("std");
const features = @import("features");
const log = @import("../logging.zig");
const config_mod = @import("../config.zig");
const Store = @import("../storage/control_store.zig").ControlStore;
const Service = @import("../management/service.zig").Service;

pub fn show(io: std.Io, config: config_mod.Config, udp: config_mod.UdpPlan, http3: bool) void {
    if (!log.isHuman()) return;
    const network = config.network;
    const tcp_port = config.trackerTcpPort();
    const udp_port = config.trackerUdpPort();
    const scheme = if (config.tcpTransport() == .tls) "https" else "http";
    var host_buffer: [64]u8 = undefined;
    const host = hostName(&host_buffer, network.bind);

    log.title("ZOpenTracker is running. Press Ctrl+C to stop it.", .{});
    const listed = config.local_network.enabled;
    if (listed) {
        log.field("Announce URLs", "in the list of addresses below", .{});
    } else {
        log.field("Announce URLs", "{s}://{s}:{d}/announce", .{ scheme, host, tcp_port });
        log.field("", "udp://{s}:{d}/announce", .{ host, udp_port });
    }
    if (config.private.enabled)
        log.field("Private URL", "{s}://{s}:{d}/PASSKEY/announce", .{ scheme, host, tcp_port });
    if (std.mem.eql(u8, host, any_host) and (!listed or config.private.enabled))
        log.field("", "Replace " ++ any_host ++ " with the name or address of this computer.", .{});
    if (isAddress(network.bind, .loopback(0))) {
        log.field("Open to", "this computer only (network.bind is \"{s}\")", .{network.bind});
    } else {
        var port_buffer: [8]u8 = undefined;
        const restricted = config.local_network.restrict;
        log.field("Open to", "{s}, if the firewall allows TCP {d} and UDP {d}{s}{s}", .{
            if (restricted) "computers in your networks" else "other computers",
            tcp_port,
            udp_port,
            if (http3) std.fmt.bufPrint(&port_buffer, ", {d}", .{config.http3Port()}) catch "" else "",
            if (restricted) " (local_network.restrict is true)" else "",
        });
    }
    log.field("Torrents", "{s}", .{if (config.tracker.auto_register_public)
        "any public torrent"
    else
        "only those you add (tracker.auto_register_public is false)"});
    const page = if (features.webui) "/admin/" else "/admin/v1/";
    if (config.admin.enabled)
        log.field(if (features.webui) "Admin console" else "Admin API", "http://[{s}]:{d}{s}", .{ config.admin.bind, config.admin.port, page });
    if (config.management.remote_enabled)
        log.field("Remote admin", "https://{s}:{d}{s}", .{ hostName(&host_buffer, config.management.bind), config.management.port, page });
    showToken(io, config.data.database_file);
    log.field("Details", "{s}; {d} TCP and {d} UDP workers; UDP {s}, batch {d}, {s}{s}", .{
        if (network.mode == .dual_stack) "IPv4 and IPv6" else "IPv6 only",
        network.tcp_workers,
        config.udp.workers,
        @tagName(udp.io_backend),
        udp.batch_size,
        if (udp.socket_mode == .reuseport) "a socket per worker" else "one socket",
        if (http3) "; HTTP/3" else "",
    });
}

/// Reminds of an administrator token in a file until that is deleted. Names
/// the file, never the token.
fn showToken(io: std.Io, database_file: []const u8) void {
    var buffer: [512]u8 = undefined;
    const path = findToken(io, database_file, &buffer) orelse return;
    log.field("Admin token", "in the file {s}", .{path});
    log.field("", "Save it in a password manager, then delete the file.", .{});
}

/// The file with an administrator token that works.
fn findToken(io: std.Io, database_file: []const u8, buffer: []u8) ?[]const u8 {
    const allocator = std.heap.smp_allocator;
    // The tracker has it open already, so this only adds a reference.
    var store = Store.open(allocator, database_file, true) catch return null;
    defer store.close();
    var service: Service = .{ .io = io, .allocator = allocator, .store = &store };
    const now = std.Io.Clock.real.now(io).toSeconds();
    for ([_][]const u8{ "reset-admin.token", "initial-admin.token" }) |name| {
        const path = std.fmt.bufPrint(buffer, "{s}{c}{s}", .{
            std.fs.path.dirname(database_file) orelse ".",
            std.fs.path.sep,
            name,
        }) catch return null;
        if (service.tokenFileWorks(path, now)) return path;
    }
    return null;
}

const any_host = "SERVER";

fn hostName(buffer: []u8, bind: []const u8) []const u8 {
    if (isAddress(bind, .unspecified(0))) return any_host;
    return std.fmt.bufPrint(buffer, "[{s}]", .{bind}) catch any_host;
}

fn isAddress(text: []const u8, address: std.Io.net.Ip6Address) bool {
    const parsed = std.Io.net.IpAddress.parseIp6(text, 0) catch return false;
    return std.mem.eql(u8, &parsed.ip6.bytes, &address.bytes);
}

test "announce URLs name the address, or a placeholder when there are many" {
    var buffer: [64]u8 = undefined;
    try std.testing.expectEqualStrings("[::1]", hostName(&buffer, "::1"));
    try std.testing.expectEqualStrings("[2001:db8::20]", hostName(&buffer, "2001:db8::20"));
    try std.testing.expectEqualStrings("SERVER", hostName(&buffer, "::"));
    try std.testing.expectEqualStrings("SERVER", hostName(&buffer, "0:0:0:0:0:0:0:0"));
    try std.testing.expect(isAddress("0:0::1", .loopback(0)));
    try std.testing.expect(!isAddress("::", .loopback(0)));
}

test "only a token that works is pointed out" {
    const bootstrap = @import("../admin/bootstrap.zig");
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const directory = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}/data", .{&temporary.sub_path});
    defer allocator.free(directory);
    const created = try bootstrap.initialize(io, allocator, .{ .data_dir = directory, .plaintext = true }, 1);
    const database = try std.fs.path.join(allocator, &.{ directory, "zopentracker.db" });
    defer allocator.free(database);
    var buffer: [512]u8 = undefined;
    try std.testing.expectEqual(null, findToken(io, database, &buffer));

    try temporary.dir.writeFile(io, .{ .sub_path = "data/initial-admin.token", .data = &created.credential.token });
    // An aborted reset left one that was never valid.
    try temporary.dir.writeFile(io, .{ .sub_path = "data/reset-admin.token", .data = &@as([64]u8, @splat('0')) });
    try std.testing.expect(std.mem.endsWith(u8, findToken(io, database, &buffer).?, "initial-admin.token"));

    var store = try Store.open(allocator, database, false);
    defer store.close();
    var service: Service = .{ .io = io, .allocator = allocator, .store = &store };
    const token: [64]u8 = @splat('1');
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&token, &digest, .{});
    _ = try service.resetAdmin("admin", digest, 2);
    // The first token is revoked.
    try std.testing.expectEqual(null, findToken(io, database, &buffer));
    try temporary.dir.writeFile(io, .{ .sub_path = "data/reset-admin.token", .data = &token });
    try std.testing.expect(std.mem.endsWith(u8, findToken(io, database, &buffer).?, "reset-admin.token"));
}
