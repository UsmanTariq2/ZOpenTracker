//! The host's addresses on ordinary networks: up, with multicast, and neither
//! loopback nor point-to-point.
const std = @import("std");
const builtin = @import("builtin");
const types = @import("../types.zig");

pub const Address = struct {
    interface: u32,
    address: types.IpAddress,
    prefix: u8,
    /// Worth telling others about: not temporary and not about to go away.
    stable: bool,
};

pub const List = struct {
    items: [128]Address = undefined,
    len: usize = 0,
    /// Every address of this host, IPv4 in its mapped form, also those left
    /// out above. Linux only.
    own: [256][16]u8 = undefined,
    own_len: usize = 0,
    /// Which of the first 64 wanted names no interface has.
    missing: u64 = 0,

    pub fn slice(self: *const List) []const Address {
        return self.items[0..self.len];
    }

    /// Only ULA, GUA and IPv4 addresses that others can use are kept.
    fn add(self: *List, address: Address) void {
        if (self.len == self.items.len or !address.address.scope().publishable()) return;
        self.items[self.len] = address;
        self.len += 1;
    }

    fn addOwn(self: *List, address: [16]u8) void {
        if (self.own_len == self.own.len) return;
        self.own[self.own_len] = address;
        self.own_len += 1;
    }

    pub fn eql(a: *const List, b: *const List) bool {
        if (a.len != b.len or a.own_len != b.own_len) return false;
        for (a.own[0..a.own_len], b.own[0..b.own_len]) |x, y| if (!std.mem.eql(u8, &x, &y)) return false;
        for (a.slice(), b.slice()) |x, y| {
            if (x.interface != y.interface or x.prefix != y.prefix or x.stable != y.stable or
                !x.address.eql(y.address)) return false;
        }
        return true;
    }
};

/// `names` limits the result to those interfaces; empty means all.
/// Sorted, because the kernel's order can change between starts.
pub fn collect(io: std.Io, names: []const []const u8) !List {
    var list: List = switch (builtin.os.tag) {
        .linux => try linux.collect(io, names),
        .windows => try windows.collect(names),
        else => .{},
    };
    // At most 128. `std.mem.sort` would add 10 KB to the program.
    std.sort.insertion(Address, list.items[0..list.len], {}, lessThan);
    return list;
}

fn lessThan(_: void, a: Address, b: Address) bool {
    if (a.interface != b.interface) return a.interface < b.interface;
    if (a.address.family() != b.address.family()) return a.address == .v6;
    return switch (a.address) {
        .v4 => |bytes| std.mem.lessThan(u8, &bytes, &b.address.v4),
        .v6 => |bytes| std.mem.lessThan(u8, &bytes, &b.address.v6),
    };
}

/// Whether the kernel has a choice of source address in some family: more
/// than one address besides loopback and IPv6 link-local ones. Also true if
/// that cannot be read. Linux only.
pub fn severalAddresses(io: std.Io, ipv4: bool) bool {
    if (comptime builtin.os.tag != .linux) return true;
    return linux.several(io, ipv4) catch |err| {
        // The caller's next wait has to see the cancellation.
        if (err == error.Canceled) io.recancel();
        return true;
    };
}

fn wanted(names: []const []const u8, name: []const u8) bool {
    if (names.len == 0) return true;
    for (names) |candidate| if (std.mem.eql(u8, candidate, name)) return true;
    return false;
}

const linux = struct {
    const os = std.os.linux;

    fn collect(io: std.Io, names: []const []const u8) !List {
        var list: List = .{};
        // An IPv6 socket knows no IPv4 netmasks.
        const rc = os.socket(os.AF.INET, os.SOCK.DGRAM | os.SOCK.CLOEXEC, 0);
        if (os.errno(rc) != .SUCCESS) return error.SocketFailed;
        const fd: i32 = @intCast(rc);
        defer _ = os.close(fd);
        for (names[0..@min(names.len, 64)], 0..) |name, i| {
            if (interfaceIndex(fd, name) == null) list.missing |= @as(u64, 1) << @intCast(i);
        }

        var buffer: [16 * 1024]u8 = undefined;
        const text = try std.Io.Dir.cwd().readFile(io, "/proc/net/if_inet6", &buffer);
        var lines = std.mem.splitScalar(u8, text, '\n');
        while (lines.next()) |line| {
            // Ours too while the kernel still checks that it is unique.
            list.addOwn(lineAddress(line) orelse continue);
            // A line cut off by the buffer has no newline and no name.
            const entry = parseLine(line) orelse continue;
            if (wanted(names, entry.name) and usable(fd, entry.name)) list.add(entry.address);
        }

        var requests: [64]os.ifreq = undefined;
        for (listIpv4(fd, &requests) catch return list) |*entry| {
            // "eth0:1" is an extra address of eth0.
            const name = std.mem.sliceTo(std.mem.sliceTo(&entry.ifrn.name, 0), ':');
            const address: *align(1) const os.sockaddr.in = @ptrCast(&entry.ifru.addr);
            if (address.family != os.AF.INET) continue;
            const bytes: [4]u8 = @bitCast(address.addr);
            list.addOwn(.{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff } ++ bytes);
            if (!wanted(names, name) or !usable(fd, name)) continue;
            const number = interfaceIndex(fd, name) orelse continue;
            if (os.errno(os.ioctl(fd, os.SIOCGIFNETMASK, @intFromPtr(entry))) != .SUCCESS) continue;
            const mask: u32 = address.addr;
            list.add(.{
                .interface = number,
                .address = .{ .v4 = bytes },
                .prefix = @popCount(mask),
                .stable = true,
            });
        }
        return list;
    }

    /// The old call returns IPv4 only, which is what `if_inet6` lacks.
    fn listIpv4(fd: i32, requests: *[64]os.ifreq) ![]os.ifreq {
        var request = extern struct { len: c_int, list: [*]os.ifreq }{ .len = @sizeOf(@TypeOf(requests.*)), .list = requests };
        if (os.errno(os.ioctl(fd, os.SIOCGIFCONF, @intFromPtr(&request))) != .SUCCESS) return error.InterfacesUnavailable;
        return requests[0 .. @as(usize, @intCast(request.len)) / @sizeOf(os.ifreq)];
    }

    fn several(io: std.Io, ipv4: bool) !bool {
        var buffer: [16 * 1024]u8 = undefined;
        const text = try std.Io.Dir.cwd().readFile(io, "/proc/net/if_inet6", &buffer);
        if (text.len == buffer.len or severalIn(text)) return true;
        if (!ipv4) return false;
        const rc = os.socket(os.AF.INET, os.SOCK.DGRAM | os.SOCK.CLOEXEC, 0);
        if (os.errno(rc) != .SUCCESS) return error.SocketFailed;
        const fd: i32 = @intCast(rc);
        defer _ = os.close(fd);
        var requests: [64]os.ifreq = undefined;
        var found: usize = 0;
        for (try listIpv4(fd, &requests)) |*entry| {
            const address: *align(1) const os.sockaddr.in = @ptrCast(&entry.ifru.addr);
            const bytes: [4]u8 = @bitCast(address.addr);
            found += @intFromBool(address.family == os.AF.INET and bytes[0] != 127);
        }
        return found > 1;
    }

    fn severalIn(text: []const u8) bool {
        var found: usize = 0;
        var lines = std.mem.splitScalar(u8, text, '\n');
        while (lines.next()) |line| {
            const entry = parseLine(line) orelse continue;
            found += switch (entry.address.address.scope()) {
                .loopback, .link_local => 0,
                else => 1,
            };
        }
        return found > 1;
    }

    fn interfaceIndex(fd: i32, name: []const u8) ?u32 {
        if (name.len >= os.IFNAMESIZE) return null;
        var request: os.ifreq = undefined;
        setName(&request, name);
        if (os.errno(os.ioctl(fd, os.SIOCGIFINDEX, @intFromPtr(&request))) != .SUCCESS) return null;
        return @intCast(request.ifru.ivalue);
    }

    fn setName(request: *os.ifreq, name: []const u8) void {
        request.ifrn.name = @splat(0);
        @memcpy(request.ifrn.name[0..name.len], name);
    }

    fn usable(fd: i32, name: []const u8) bool {
        if (name.len >= os.IFNAMESIZE) return false;
        var request: os.ifreq = undefined;
        setName(&request, name);
        if (os.errno(os.ioctl(fd, os.SIOCGIFFLAGS, @intFromPtr(&request))) != .SUCCESS) return false;
        const flags = request.ifru.flags;
        const multicast = @as(u16, @bitCast(flags)) & 0x1000 != 0; // not named in std
        return flags.UP and flags.RUNNING and multicast and !flags.LOOPBACK and !flags.POINTOPOINT;
    }

    fn lineAddress(line: []const u8) ?[16]u8 {
        var bytes: [16]u8 = undefined;
        if (line.len < 32) return null;
        _ = std.fmt.hexToBytes(&bytes, line[0..32]) catch return null;
        return bytes;
    }

    /// Address, interface, prefix length, scope and flags in hexadecimal, and
    /// the interface name.
    fn parseLine(line: []const u8) ?struct { name: []const u8, address: Address } {
        var fields = std.mem.tokenizeScalar(u8, line, ' ');
        if ((fields.next() orelse return null).len != 32) return null;
        const bytes = lineAddress(line) orelse return null;
        const interface = std.fmt.parseInt(u32, fields.next() orelse return null, 16) catch return null;
        const prefix = std.fmt.parseInt(u8, fields.next() orelse return null, 16) catch return null;
        _ = fields.next() orelse return null;
        const flags = std.fmt.parseInt(u32, fields.next() orelse return null, 16) catch return null;
        const name = fields.next() orelse return null;
        const temporary = 0x01;
        const duplicate = 0x08;
        const deprecated = 0x20;
        const tentative = 0x40;
        if (prefix > 128 or flags & (duplicate | tentative) != 0) return null;
        return .{ .name = name, .address = .{
            .interface = interface,
            .address = .{ .v6 = bytes },
            .prefix = prefix,
            .stable = flags & (temporary | deprecated) == 0,
        } };
    }
};

/// GetAdaptersAddresses, looked up at run time so that programs that embed
/// the library need no further import library.
const windows = struct {
    const SocketAddress = extern struct { pointer: ?[*]const u8, len: c_int };

    const Unicast = extern struct {
        length: u32,
        flags: u32,
        next: ?*const Unicast,
        address: SocketAddress,
        prefix_origin: c_int,
        suffix_origin: c_int,
        dad_state: c_int,
        valid_lifetime: u32,
        preferred_lifetime: u32,
        lease_lifetime: u32,
        prefix_length: u8,
    };

    const Adapter = extern struct {
        length: u32,
        ipv4_index: u32,
        next: ?*const Adapter,
        name: ?*anyopaque,
        unicast: ?*const Unicast,
        anycast: ?*anyopaque,
        multicast: ?*anyopaque,
        dns_servers: ?*anyopaque,
        dns_suffix: ?*anyopaque,
        description: ?*anyopaque,
        friendly_name: ?[*:0]const u16,
        physical_address: [8]u8,
        physical_address_len: u32,
        flags: u32,
        mtu: u32,
        type: u32,
        status: c_int,
        ipv6_index: u32,
    };

    const GetAdaptersAddresses = fn (u32, u32, ?*anyopaque, *align(8) anyopaque, *u32) callconv(.winapi) u32;
    extern "kernel32" fn LoadLibraryExW([*:0]const u16, ?*anyopaque, u32) callconv(.winapi) ?*anyopaque;
    extern "kernel32" fn GetProcAddress(*anyopaque, [*:0]const u8) callconv(.winapi) ?*const anyopaque;

    fn collect(names: []const []const u8) !List {
        const system32 = 0x800;
        const library = LoadLibraryExW(std.unicode.utf8ToUtf16LeStringLiteral("iphlpapi.dll"), null, system32) orelse
            return error.AdaptersUnavailable;
        const symbol = GetProcAddress(library, "GetAdaptersAddresses") orelse return error.AdaptersUnavailable;
        const call: *const GetAdaptersAddresses = @ptrCast(@alignCast(symbol));
        const buffer = try std.heap.smp_allocator.alignedAlloc(u8, .@"8", 256 * 1024);
        defer std.heap.smp_allocator.free(buffer);
        var size: u32 = @intCast(buffer.len);
        const skip_anycast_multicast_dns = 0x02 | 0x04 | 0x08;
        const no_data = 232;
        return switch (call(0, skip_anycast_multicast_dns, null, buffer.ptr, &size)) {
            0 => walk(@ptrCast(buffer.ptr), names),
            no_data => .{},
            else => error.AdaptersUnavailable,
        };
    }

    fn walk(first: *const Adapter, names: []const []const u8) List {
        var list: List = .{};
        for (0..@min(names.len, 64)) |i| list.missing |= @as(u64, 1) << @intCast(i);
        var next: ?*const Adapter = first;
        while (next) |adapter| : (next = adapter.next) {
            const up = 1;
            const no_multicast = 0x10;
            const point_to_point = 23;
            const loopback = 24;
            const tunnel = 131;
            var buffer: [256 * 3]u8 = undefined;
            const name = if (adapter.friendly_name) |pointer| blk: {
                const wide = std.mem.sliceTo(pointer, 0);
                break :blk buffer[0 .. std.unicode.utf16LeToUtf8(&buffer, wide[0..@min(wide.len, 256)]) catch 0];
            } else "";
            for (names[0..@min(names.len, 64)], 0..) |candidate, i| {
                if (std.mem.eql(u8, candidate, name)) list.missing &= ~(@as(u64, 1) << @intCast(i));
            }
            if (adapter.status != up or adapter.flags & no_multicast != 0) continue;
            if (adapter.type == point_to_point or adapter.type == loopback or adapter.type == tunnel) continue;
            if (!wanted(names, name)) continue;
            var entry = adapter.unicast;
            while (entry) |unicast| : (entry = unicast.next) {
                const random = 5;
                const deprecated = 3;
                const preferred = 4;
                if (unicast.dad_state != deprecated and unicast.dad_state != preferred) continue;
                const bytes = unicast.address.pointer orelse continue;
                const family = std.mem.readInt(u16, bytes[0..2], .native);
                const address: types.IpAddress = switch (family) {
                    2 => .{ .v4 = bytes[4..8].* },
                    23 => .{ .v6 = bytes[8..24].* },
                    else => continue,
                };
                list.add(.{
                    .interface = if (address == .v6) adapter.ipv6_index else adapter.ipv4_index,
                    .address = address,
                    .prefix = unicast.prefix_length,
                    .stable = unicast.dad_state == preferred and (address == .v4 or unicast.suffix_origin != random),
                });
            }
        }
        return list;
    }
};

test "interface lines: usable addresses and their flags" {
    const line = "fd0000010001000100000000000000aa 03 40 00 80     eth0";
    const entry = linux.parseLine(line).?;
    try std.testing.expectEqualStrings("eth0", entry.name);
    try std.testing.expectEqual(@as(u32, 3), entry.address.interface);
    try std.testing.expectEqual(@as(u8, 64), entry.address.prefix);
    try std.testing.expect(entry.address.stable);
    try std.testing.expect(!linux.parseLine("fd0000010001000100000000000000aa 03 40 00 01 eth0").?.address.stable);
    try std.testing.expect(!linux.parseLine("fd0000010001000100000000000000aa 03 40 00 20 eth0").?.address.stable);
    for ([_][]const u8{
        "",                                                      "junk",
        "fd0000010001000100000000000000aa 03 40 00 40     eth0", "fd0000010001000100000000000000aa 03 40 00 08     eth0",
        "fd0000010001000100000000000000aa 03 81 00 80     eth0", "fd0000010001000100000000000000aa 03 40 00 80",
        "fd0000010001000100000000000000a 03 40 00 80      eth0", "zz0000010001000100000000000000aa 03 40 00 80     eth0",
    }) |bad| try std.testing.expect(linux.parseLine(bad) == null);
    // Not usable yet, but this host's own.
    try std.testing.expectEqual(entry.address.address.v6, linux.lineAddress("fd0000010001000100000000000000aa 03 40 00 40     eth0").?);
}

test "several addresses: loopback and link-local ones do not count" {
    const loopback = "00000000000000000000000000000001 01 80 10 80       lo\n";
    const link_local = "fe800000000000000000000000000001 02 40 20 80     eth0\n";
    const global = "20010db8000000000000000000000001 02 40 00 80     eth0\n";
    const ula = "fd000000000000000000000000000001 03 40 00 80     eth1\n";
    try std.testing.expect(!linux.severalIn(""));
    try std.testing.expect(!linux.severalIn(loopback ++ link_local ++ global));
    try std.testing.expect(linux.severalIn(loopback ++ link_local ++ global ++ ula));
}

test "this host's interfaces can be read" {
    if (builtin.os.tag != .linux and builtin.os.tag != .windows) return error.SkipZigTest;
    const list = try collect(std.testing.io, &.{});
    for (list.slice()) |entry| {
        try std.testing.expect(entry.interface != 0 and entry.address.scope().publishable());
        try std.testing.expect(entry.prefix <= if (entry.address == .v4) @as(u8, 32) else 128);
    }
    const none = try collect(std.testing.io, &.{ "no such interface", if (builtin.os.tag == .linux) "lo" else "neither" });
    try std.testing.expectEqual(@as(usize, 0), none.len);
    try std.testing.expectEqual(@as(u64, if (builtin.os.tag == .linux) 0b01 else 0b11), none.missing);
    // This host's own addresses do not depend on the names.
    if (builtin.os.tag == .linux) {
        const loopback: [16]u8 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1 };
        for (none.own[0..none.own_len]) |address| {
            if (std.mem.eql(u8, &address, &loopback)) break;
        } else return error.OwnAddressMissing;
    }
}

// The list Windows returns, built by hand: the call itself needs Windows.
test "Windows adapter list: which addresses are kept" {
    var v6: [28]u8 = @splat(0);
    std.mem.writeInt(u16, v6[0..2], 23, .native);
    v6[8] = 0xfd;
    v6[23] = 1;
    var v4: [16]u8 = @splat(0);
    std.mem.writeInt(u16, v4[0..2], 2, .native);
    v4[4..8].* = .{ 192, 168, 1, 2 };
    var third = std.mem.zeroes(windows.Unicast);
    third.address.pointer = &v4;
    third.dad_state = 4;
    third.prefix_length = 24;
    var second = third;
    second.next = &third;
    second.address.pointer = &v6;
    second.suffix_origin = 5; // temporary
    second.prefix_length = 64;
    var first = second;
    first.next = &second;
    first.suffix_origin = 4;
    var loopback = std.mem.zeroes(windows.Adapter);
    loopback.status = 1;
    loopback.type = 24;
    loopback.unicast = &first;
    var ethernet = loopback;
    ethernet.type = 6;
    ethernet.ipv4_index = 7;
    ethernet.ipv6_index = 8;
    ethernet.friendly_name = std.unicode.utf8ToUtf16LeStringLiteral("Büro");
    ethernet.next = &loopback;
    const list = windows.walk(&ethernet, &.{});
    try std.testing.expectEqual(@as(usize, 3), list.len);
    try std.testing.expect(list.items[0].stable and !list.items[1].stable and list.items[2].stable);
    try std.testing.expectEqual(@as(u32, 8), list.items[0].interface);
    try std.testing.expectEqual(@as(u32, 7), list.items[2].interface);
    try std.testing.expectEqual(@as(usize, 3), windows.walk(&ethernet, &.{"Büro"}).len);
    try std.testing.expectEqual(@as(usize, 0), windows.walk(&ethernet, &.{"eth0"}).len);
    try std.testing.expectEqual(@as(u64, 0b10), windows.walk(&ethernet, &.{ "Büro", "eth0" }).missing);
}

test "a stop request during the address check is not lost" {
    if (comptime builtin.os.tag != .linux) return;
    const io = std.testing.io;
    const Checker = struct {
        fn run(checker_io: std.Io) std.Io.Cancelable!void {
            const end = std.Io.Clock.awake.now(checker_io).toSeconds() + 5;
            while (std.Io.Clock.awake.now(checker_io).toSeconds() < end) {
                _ = severalAddresses(checker_io, true);
                try checker_io.checkCancel();
            }
        }
    };
    for (0..20) |_| {
        var checker = try io.concurrent(Checker.run, .{io});
        try io.sleep(.fromMilliseconds(2), .awake);
        try std.testing.expectError(error.Canceled, checker.cancel(io));
    }
}
