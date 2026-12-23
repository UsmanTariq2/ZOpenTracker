//! Local network support (docs/local-networks.md): follows the host's
//! addresses and keeps the site table, the announce URLs and the mDNS
//! responder up to date. Exists only when `local_network.enabled` is set.
const std = @import("std");
const config_mod = @import("../config.zig");
const policy_mod = @import("../core/policy.zig");
const locality = @import("../core/locality.zig");
const store_mod = @import("../core/store.zig");
const types = @import("../types.zig");
const address_boundary = @import("address.zig");
const interfaces = @import("interfaces.zig");
const log = @import("../logging.zig");
const mdns = @import("mdns.zig");

/// Addresses are polled: it takes microseconds, works the same on every
/// system, and needs no permission.
const refresh_milliseconds = 2000;
/// Longest wait before noticing a stop request.
const idle_milliseconds = 100;
const max_hosts = 8;
const max_url = 96;
/// Longest text that `UrlsField` writes: two names and `max_hosts` addresses
/// with two URLs each.
pub const max_urls_json = 32 + (max_hosts + 1) * 2 * (max_url + 3);

pub const Manager = struct {
    io: std.Io,
    config: config_mod.Config,
    policy: *policy_mod.Policy,
    /// What `local_network.sites` says.
    configured: locality.Table,
    /// `configured` plus the host's own networks. Read under the shared
    /// policy gate, changed under the exclusive one.
    table: locality.Table,
    /// The last addresses seen. Only `refresh` uses it, and `urls` under
    /// `mutex`.
    addresses: interfaces.List = .{},
    refused_logged_at: std.atomic.Value(i64) = .init(0),
    /// The last attempt to read the interfaces failed, and was reported.
    unreadable: bool = false,
    /// Names in `local_network.interfaces` that were reported as not found.
    missing: u64 = 0,
    /// Hash of the URLs last logged.
    logged: ?u64 = null,

    mutex: std.Io.Mutex = .init,
    /// The claimed mDNS name, without ".local".
    name: [mdns.max_name + 12]u8 = undefined,
    name_len: usize = 0,

    /// Reads the interfaces once, so that the first announce finds them.
    pub fn init(self: *Manager, io: std.Io, config: config_mod.Config, policy: *policy_mod.Policy, store: *store_mod.Store) !void {
        const configured = try locality.Table.init(config.local_network.sites);
        self.* = .{ .io = io, .config = config, .policy = policy, .configured = configured, .table = configured };
        store.locality = &self.table;
        _ = self.refresh();
        if (self.config.local_network.mdns and !mdns.supported)
            log.warn("local_network.mdns works on Linux only. Use this computer's own name instead, as in {s}://NAME.local:{d}/announce.", .{ self.tcpScheme(), config.trackerTcpPort() });
    }

    fn milliseconds(self: *const Manager) i64 {
        return std.Io.Clock.awake.now(self.io).toMilliseconds();
    }

    /// Whether `restrict` lets this source in.
    pub fn admits(self: *Manager, source: types.IpAddress) bool {
        if (!self.config.local_network.restrict) return true;
        // Only global addresses depend on the table and need its lock.
        const admitted = if (source.scope() != .global) self.configured.admits(source) else blk: {
            self.policy.lockShared();
            defer self.policy.unlockShared();
            break :blk self.table.admits(source);
        };
        if (admitted) return true;
        // One line a minute is enough to notice a forgotten prefix.
        const now = self.milliseconds();
        const last = self.refused_logged_at.load(.monotonic);
        if ((last == 0 or now - last > 60_000) and
            self.refused_logged_at.cmpxchgStrong(last, @max(now, 1), .monotonic, .monotonic) == null)
        {
            log.warn("Refused {f}, which is in no known network. If it belongs to yours, add its prefix to local_network.sites.", .{
                address_boundary.toSocket(source, 0),
            });
        }
        return false;
    }

    /// True if the addresses changed.
    fn refresh(self: *Manager) bool {
        const found = interfaces.collect(self.io, self.config.local_network.interfaces) catch |err| {
            // `run` looks for the cancellation itself.
            if (err == error.Canceled) self.io.recancel() else if (!self.unreadable)
                log.warn("The network interfaces cannot be read ({s}), so this computer's own networks are unknown. Add their prefixes to local_network.sites.", .{@errorName(err)});
            self.unreadable = err != error.Canceled;
            return false;
        };
        self.unreadable = false;
        for (self.config.local_network.interfaces[0..@min(self.config.local_network.interfaces.len, 64)], 0..) |name, i| {
            // Once, and again if it was there in between.
            if ((found.missing & ~self.missing) >> @intCast(i) & 1 != 0)
                log.warn("This computer has no network interface \"{s}\", which local_network.interfaces names. Check its spelling. If it appears later, it is used then.", .{name});
        }
        self.missing = found.missing;
        if (found.eql(&self.addresses)) return false;
        var on_link: [locality.max_detected]locality.OnLink = undefined;
        var count: usize = 0;
        for (found.slice()) |entry| {
            if (count == on_link.len) break;
            // Single addresses (DHCPv6 gives a /128) share the usual /64.
            const prefix: u8 = if (entry.address == .v4) @max(entry.prefix, 8) else std.math.clamp(entry.prefix, 48, 64);
            const item: locality.OnLink = .{ .prefix = .init(entry.address, prefix), .interface = entry.interface };
            for (on_link[0..count]) |other| {
                if (std.meta.eql(other, item)) break;
            } else {
                on_link[count] = item;
                count += 1;
            }
        }
        var table = self.configured;
        table.addDetected(on_link[0..count]);
        {
            self.policy.gate.lockUncancelable(self.io);
            defer self.policy.gate.unlock(self.io);
            self.table = table;
        }
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.addresses = found;
        return true;
    }

    /// Whether other machines can reach the tracker at this address for as
    /// long as the network stays as it is.
    fn advertised(self: *const Manager, entry: interfaces.Address) bool {
        if (!entry.stable) return false;
        if (entry.address == .v4) return self.config.network.mode == .dual_stack;
        const bind = std.Io.net.IpAddress.parseIp6(self.config.network.bind, 0) catch return false;
        return std.mem.allEqual(u8, &bind.ip6.bytes, 0) or std.mem.eql(u8, &bind.ip6.bytes, &entry.address.v6);
    }

    fn tcpScheme(self: *const Manager) []const u8 {
        return if (self.config.tcpTransport() == .tls) "https" else "http";
    }

    /// Announce URLs for other machines, best first: the name, unique local
    /// addresses (they outlive a change of provider), global ones, IPv4.
    /// `writeUrl` is called with each.
    pub fn urls(self: *Manager, context: anytype, comptime writeUrl: fn (@TypeOf(context), []const u8) anyerror!void) !void {
        const erased = struct {
            fn write(pointer: *anyopaque, url: []const u8) anyerror!void {
                return writeUrl(@ptrCast(@alignCast(pointer)), url);
            }
        };
        return self.eachUrl(context, erased.write);
    }

    /// Not generic, so that the program has it once and not once per caller.
    noinline fn eachUrl(self: *Manager, context: *anyopaque, writeUrl: *const fn (*anyopaque, []const u8) anyerror!void) !void {
        const tcp = self.tcpScheme();
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        var buffer: [max_url]u8 = undefined;
        if (self.name_len != 0) {
            const name = self.name[0..self.name_len];
            try writeUrl(context, try std.fmt.bufPrint(&buffer, "{s}://{s}.local:{d}/announce", .{ tcp, name, self.config.trackerTcpPort() }));
            try writeUrl(context, try std.fmt.bufPrint(&buffer, "udp://{s}.local:{d}/announce", .{ name, self.config.trackerUdpPort() }));
        }
        var written: usize = 0;
        for ([_]types.AddressScope{ .ula, .global, .private }) |scope| for (self.addresses.slice()) |entry| {
            if (entry.address.scope() != scope or !self.advertised(entry) or written == max_hosts) continue;
            written += 1;
            var tcp_address = address_boundary.toSocket(entry.address, self.config.trackerTcpPort());
            if (entry.address == .v4) tcp_address = .fromIp6(tcp_address.ip6);
            var udp_address = tcp_address;
            udp_address.setPort(self.config.trackerUdpPort());
            try writeUrl(context, try std.fmt.bufPrint(&buffer, "{s}://{f}/announce", .{ tcp, tcp_address }));
            try writeUrl(context, try std.fmt.bufPrint(&buffer, "udp://{f}/announce", .{udp_address}));
        };
    }

    fn hashUrl(hasher: *std.hash.Wyhash, url: []const u8) anyerror!void {
        hasher.update(url);
    }

    fn logUrl(count: *usize, url: []const u8) anyerror!void {
        if (count.* == 0) log.info("Announce URLs for other computers:", .{});
        count.* += 1;
        log.info("  {s}", .{url});
    }

    /// Logs the URLs unless they are the ones last logged: temporary
    /// addresses come and go, and anyone on the link can make the responder
    /// check its name again. Returns whether it did.
    fn logUrls(self: *Manager) bool {
        var hasher: std.hash.Wyhash = .init(0);
        self.urls(&hasher, hashUrl) catch {};
        const hash = hasher.final();
        if (self.logged == hash) return false;
        self.logged = hash;
        var count: usize = 0;
        self.urls(&count, logUrl) catch {};
        // A name that was not found has its own warning.
        if (count == 0 and self.missing == 0)
            log.warn("Other computers cannot use this tracker yet, because this computer has no suitable network address. Link-local IPv6 addresses (fe80::) are not enough for BitTorrent. Let the router announce a unique local prefix (fd..::/64).", .{});
        return true;
    }

    /// Runs until the server stops or cancels it, then withdraws the mDNS
    /// name.
    pub fn run(self: *Manager, stopping: *const std.atomic.Value(bool)) std.Io.Cancelable!void {
        // `mdns.Socket` does not compile elsewhere.
        if (comptime mdns.supported) {
            if (self.config.local_network.mdns) return self.runMdns(stopping);
        }
        while (!stopping.load(.acquire)) {
            _ = self.refresh();
            // Lists them at the start, then only when they changed.
            _ = self.logUrls();
            try self.io.sleep(.fromMilliseconds(refresh_milliseconds), .awake);
        }
    }

    fn runMdns(self: *Manager, stopping: *const std.atomic.Value(bool)) std.Io.Cancelable!void {
        var seed: u64 = undefined;
        self.io.random(std.mem.asBytes(&seed));
        var responder: mdns.Responder = .init(.{
            .name = self.config.local_network.mdns_name,
            .tcp_port = self.config.trackerTcpPort(),
            .udp_port = self.config.trackerUdpPort(),
            .https = self.config.tcpTransport() == .tls,
        }, seed);
        var socket: ?mdns.Socket = null;
        defer if (socket) |open| {
            var buffer: [mdns.max_packet]u8 = undefined;
            for (0..responder.links_len) |i| {
                if (responder.goodbye(i, &buffer)) |out| open.send(out) catch {};
            }
            open.close();
        };
        // With an address, the list waits a second for the name.
        const waits = for (self.addresses.slice()) |entry| {
            if (self.advertised(entry)) break true;
        } else false;
        if (!waits) _ = self.logUrls();
        var warned = false;
        var pace: mdns.Pace = .{};
        var next_refresh = self.milliseconds();
        while (!stopping.load(.acquire)) {
            // Nothing below waits in a way that notices a cancelled start.
            try self.io.checkCancel();
            var now = self.milliseconds();
            if (now >= next_refresh) {
                next_refresh = now + refresh_milliseconds;
                const changed = self.refresh();
                var opened = false;
                if (socket == null) {
                    if (mdns.Socket.open()) |open| {
                        socket = open;
                        opened = true;
                    } else |err| if (!warned) {
                        warned = true;
                        log.warn("The name {s}.local does not work yet, because UDP port {d} cannot be opened ({s}). Use an address instead. ZOpenTracker keeps trying.", .{ self.config.local_network.mdns_name, mdns.port, @errorName(err) });
                        _ = self.logUrls();
                    }
                }
                if (socket) |open| if (changed or opened) self.updateLinks(&responder, open, now);
                // While the name is being checked, the list waits for it.
                if (changed and (socket == null or responder.links_len == 0 or responder.claimed())) _ = self.logUrls();
            }
            const open = socket orelse {
                try self.io.sleep(.fromMilliseconds(idle_milliseconds), .awake);
                continue;
            };
            var buffer: [mdns.max_packet]u8 = undefined;
            while (responder.poll(now, &buffer)) |out| open.send(out) catch {};
            self.updateName(&responder);
            const due = @min(next_refresh, responder.deadline() orelse next_refresh);
            const wait: i32 = @intCast(std.math.clamp(due - now, 0, idle_milliseconds));
            // Larger than any packet this responder must understand.
            var packet: [9000]u8 = undefined;
            if (open.receive(&packet, wait)) |received| {
                const incoming = received orelse continue;
                now = self.milliseconds();
                if (responder.receive(now, incoming.link, incoming.source, incoming.bytes, &buffer)) |out| open.send(out) catch {};
            } else |err| if (err != error.NotForGroup) {
                log.debug("mDNS receive failed: {s}", .{@errorName(err)});
                try self.io.sleep(.fromMilliseconds(idle_milliseconds), .awake);
                continue;
            }
            const pause = pace.count(self.milliseconds());
            if (pause != 0) try self.io.sleep(.fromMilliseconds(pause), .awake);
        }
    }

    fn updateLinks(self: *Manager, responder: *mdns.Responder, socket: mdns.Socket, now: i64) void {
        var links: [mdns.max_links]mdns.LinkInfo = undefined;
        var len: usize = 0;
        for ([_]types.AddressScope{ .ula, .global, .private }) |scope| for (self.addresses.slice()) |entry| {
            if (entry.address.scope() != scope or !self.advertised(entry)) continue;
            const link = for (links[0..len]) |*link| {
                if (link.index == entry.interface) break link;
            } else blk: {
                if (len == links.len) continue;
                socket.join(entry.interface) catch |err| {
                    log.warn("The name {s}.local does not work on network interface {d} ({s}). Use an address there.", .{ self.config.local_network.mdns_name, entry.interface, @errorName(err) });
                    continue;
                };
                links[len] = .{ .index = entry.interface };
                len += 1;
                break :blk &links[len - 1];
            };
            switch (entry.address) {
                .v4 => |bytes| link.ipv4 = link.ipv4 orelse bytes,
                .v6 => |bytes| if (link.addresses_len < link.addresses.len) {
                    link.addresses[link.addresses_len] = bytes;
                    link.addresses_len += 1;
                },
            }
        };
        responder.setLinks(now, links[0..len], self.addresses.own[0..self.addresses.own_len]);
    }

    fn updateName(self: *Manager, responder: *const mdns.Responder) void {
        var buffer: [mdns.max_name + 12]u8 = undefined;
        const name = if (responder.claimed()) responder.label(&buffer) else "";
        if (std.mem.eql(u8, name, self.name[0..self.name_len])) return;
        {
            self.mutex.lockUncancelable(self.io);
            defer self.mutex.unlock(self.io);
            @memcpy(self.name[0..name.len], name);
            self.name_len = name.len;
        }
        if (name.len == 0) return;
        if (self.logUrls() and responder.suffix != 0)
            log.warn("Another computer on this network already uses the name {s}.local. This tracker uses {s}.local instead.", .{ self.config.local_network.mdns_name, name });
    }
};

/// `,"announce_urls":[...]` for the status reply, or nothing when local
/// network support is off.
pub const UrlsField = struct {
    manager: ?*Manager,

    pub fn format(self: UrlsField, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        const manager = self.manager orelse return;
        try writer.writeAll(",\"announce_urls\":[");
        var list: Json = .{ .writer = writer };
        manager.urls(&list, Json.add) catch return error.WriteFailed;
        try writer.writeByte(']');
    }

    const Json = struct {
        writer: *std.Io.Writer,
        first: bool = true,

        // URLs contain nothing that JSON escapes: names are checked by
        // `mdns.validName` and addresses are numbers.
        fn add(self: *Json, url: []const u8) anyerror!void {
            if (!self.first) try self.writer.writeByte(',');
            self.first = false;
            try self.writer.print("\"{s}\"", .{url});
        }
    };
};

test "announce URLs: order, limits and JSON" {
    var manager: Manager = undefined;
    manager.io = std.testing.io;
    manager.config = .{ .version = 2, .tracker_tcp = .{ .transport = .plaintext } };
    manager.mutex = .init;
    manager.name_len = 0;
    manager.addresses = .{};
    const add = struct {
        fn add(list: *interfaces.List, text: []const u8, stable: bool) void {
            list.items[list.len] = .{
                .interface = 2,
                .address = address_boundary.fromSocket(std.Io.net.IpAddress.parse(text, 0) catch unreachable),
                .prefix = 64,
                .stable = stable,
            };
            list.len += 1;
        }
    }.add;
    add(&manager.addresses, "192.168.1.2", true);
    add(&manager.addresses, "2001:db8::2", true);
    add(&manager.addresses, "fd00::99", false);
    add(&manager.addresses, "fd00::2", true);
    var buffer: [max_urls_json]u8 = undefined;
    try std.testing.expectEqualStrings(
        ",\"announce_urls\":[\"http://[fd00::2]:6969/announce\",\"udp://[fd00::2]:6969/announce\"," ++
            "\"http://[2001:db8::2]:6969/announce\",\"udp://[2001:db8::2]:6969/announce\"," ++
            "\"http://192.168.1.2:6969/announce\",\"udp://192.168.1.2:6969/announce\"]",
        try std.fmt.bufPrint(&buffer, "{f}", .{UrlsField{ .manager = &manager }}),
    );
    // One bound address, IPv6 only, and a name.
    manager.config.network = .{ .mode = .ipv6_only, .bind = "2001:db8::2", .tracker_udp_port = 6970 };
    manager.name[0..2].* = "zt".*;
    manager.name_len = 2;
    try std.testing.expectEqualStrings(
        ",\"announce_urls\":[\"http://zt.local:6969/announce\",\"udp://zt.local:6970/announce\"," ++
            "\"http://[2001:db8::2]:6969/announce\",\"udp://[2001:db8::2]:6970/announce\"]",
        try std.fmt.bufPrint(&buffer, "{f}", .{UrlsField{ .manager = &manager }}),
    );
    try std.testing.expectEqualStrings("", try std.fmt.bufPrint(&buffer, "{f}", .{UrlsField{ .manager = null }}));
    // The longest list fits.
    manager.config.network = .{ .tracker_tcp_port = 65535, .tracker_udp_port = 65535 };
    manager.config.tracker_tcp.transport = .tls;
    manager.name = @splat('a');
    manager.name_len = manager.name.len;
    manager.addresses = .{};
    for (0..20) |_| add(&manager.addresses, "fd00:1111:2222:3333:4444:5555:6666:7777", true);
    const longest = try std.fmt.bufPrint(&buffer, "{f}", .{UrlsField{ .manager = &manager }});
    try std.testing.expectEqual(@as(usize, 18), std.mem.count(u8, longest, "/announce"));
}
