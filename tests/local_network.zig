//! `zopentracker-test-driver local-network DIRECTORY`: the tracker on small
//! networks made of Linux network namespaces. `integration` runs it inside
//! `unshare`, so nothing here needs root or reaches a real network.
//!
//! The initial namespace holds two bridges and is the router between them.
//! Each `Node` is a namespace with one interface on a bridge.
const std = @import("std");
const linux = std.os.linux;

const Ip = [16]u8;
const ipv6 = linux.IPPROTO.IPV6;
const tracker_port = 6969;

pub fn run(init: std.process.Init, args: []const []const u8) !void {
    if (args.len != 3) return error.InvalidArguments;
    var lab: Lab = .{ .io = init.io, .gpa = init.arena.allocator(), .driver = args[0], .directory = args[2] };
    lab.home = try lab.namespace();
    for ([_][]const u8{ "lo", "net1", "net2" }) |name| {
        if (name[0] == 'n') try lab.ip("link add {s} type bridge mcast_snooping 0", .{name});
        try lab.ip("link set {s} up", .{name});
    }
    const scenarios = [_]struct { name: []const u8, run: *const fn (*Lab) anyerror!void }{
        .{ .name = "unique local addresses only", .run = ulaOnly },
        .{ .name = "global addresses only", .run = guaOnly },
        .{ .name = "unique local and global addresses", .run = ulaAndGua },
        .{ .name = "two networks behind a router", .run = routed },
        .{ .name = "a tracker with several addresses", .run = severalAddresses },
        .{ .name = "a tracker gains and loses an address", .run = secondAddress },
        .{ .name = "the prefix changes", .run = prefixChange },
        .{ .name = "mDNS: taken names and goodbye", .run = names },
        .{ .name = "mDNS: another responder on the same machine", .run = sameMachine },
        .{ .name = "settings without effect", .run = uselessSettings },
        .{ .name = "off by default", .run = silent },
    };
    for (scenarios) |scenario| {
        scenario.run(&lab) catch |err| {
            std.debug.print("FAILED: {s}: {t}\n{s}\n", .{ scenario.name, err, lab.log() });
            return err;
        };
        lab.reset();
        std.debug.print("ok: {s}\n", .{scenario.name});
    }
}

const Lab = struct {
    io: std.Io,
    gpa: std.mem.Allocator,
    driver: []const u8,
    directory: []const u8,
    home: i32 = -1,
    nodes: u16 = 0,
    removed: u16 = 0,
    starts: usize = 0,
    trackers: [2]std.process.Child = undefined,
    running: usize = 0,

    fn fmt(self: *Lab, comptime format: []const u8, values: anytype) []const u8 {
        return std.fmt.allocPrint(self.gpa, format, values) catch @panic("out of memory");
    }

    fn sleep(self: *Lab, milliseconds: i64) void {
        self.io.sleep(.fromMilliseconds(milliseconds), .awake) catch {};
    }

    /// The calling thread's network namespace.
    fn namespace(_: *Lab) !i32 {
        return descriptor(linux.open("/proc/thread-self/ns/net", .{ .CLOEXEC = true }, 0));
    }

    fn enter(_: *Lab, fd: i32) void {
        if (linux.errno(linux.setns(fd, linux.CLONE.NEWNET)) != .SUCCESS) @panic("setns failed");
    }

    /// Runs `ip` in the current namespace.
    fn ip(self: *Lab, comptime format: []const u8, values: anytype) !void {
        var argv: std.ArrayList([]const u8) = .empty;
        try argv.append(self.gpa, "ip");
        var words = std.mem.tokenizeScalar(u8, self.fmt(format, values), ' ');
        while (words.next()) |word| try argv.append(self.gpa, word);
        const result = try std.process.run(self.gpa, self.io, .{ .argv = argv.items });
        if (!result.term.success()) {
            std.debug.print("ip {s}: {s}\n", .{ self.fmt(format, values), result.stderr });
            return error.IpFailed;
        }
    }

    /// A machine on bridge `net1` or `net2`.
    fn node(self: *Lab, bridge: []const u8, addresses: []const []const u8) !Node {
        self.nodes += 1;
        if (linux.errno(linux.unshare(linux.CLONE.NEWNET)) != .SUCCESS) return error.NamespaceUnavailable;
        const new: Node = .{ .lab = self, .fd = try self.namespace(), .id = self.nodes };
        defer self.enter(self.home);
        try self.ip("link set lo up", .{});
        try self.ip("link add eth0 type veth peer name v{d} netns /proc/{d}/fd/{d}", .{ new.id, linux.getpid(), self.home });
        self.enter(self.home);
        try self.ip("link set v{d} master {s} up", .{ new.id, bridge });
        self.enter(new.fd);
        try self.ip("link set eth0 up", .{});
        for (addresses) |address| {
            const flag = if (std.mem.findScalar(u8, address, ':') != null) " nodad" else "";
            try self.ip("addr add {s} dev eth0{s}", .{ address, flag });
        }
        return new;
    }

    /// Starts a tracker on `node` and waits until it answers.
    fn start(self: *Lab, where: Node, comptime extra: []const u8) !void {
        self.starts += 1;
        const directory = self.fmt("{s}/{d}", .{ self.directory, self.starts });
        const prepared = try std.process.run(self.gpa, self.io, .{ .argv = &.{ self.driver, "init", "--data-dir", directory, "--plaintext" } });
        if (!prepared.term.success()) return error.InitFailed;
        const config = self.fmt("{s}/lab.json", .{directory});
        try std.Io.Dir.cwd().writeFile(self.io, .{ .sub_path = config, .data = "{\"version\":2,\"tracker_tcp\":{\"transport\":\"plaintext\"},\"admin\":{\"enabled\":false}," ++
            "\"network\":{\"tcp_workers\":1},\"tracker\":{\"shards\":16},\"accounting\":{\"enabled\":false}" ++ extra ++ "}" });
        const output = try std.Io.Dir.cwd().createFile(self.io, self.fmt("{s}/log", .{self.directory}), .{ .truncate = false });
        defer output.close(self.io);
        {
            self.enter(where.fd);
            defer self.enter(self.home);
            self.trackers[self.running] = try std.process.spawn(self.io, .{
                .argv = &.{ self.driver, "--config", config },
                .stdin = .ignore,
                .stdout = .ignore,
                .stderr = .{ .file = output },
            });
            self.running += 1;
        }
        for (0..100) |_| {
            if (where.udp("::1", "::1", "ready")) |_| return else |_| {}
            self.sleep(50);
        }
        return error.TrackerNotReady;
    }

    fn stop(self: *Lab) void {
        self.running -= 1;
        const child = &self.trackers[self.running];
        std.posix.kill(child.id.?, .TERM) catch {};
        _ = child.wait(self.io) catch {};
    }

    fn reset(self: *Lab) void {
        while (self.running != 0) self.stop();
        // The next scenario uses the same addresses.
        while (self.removed != self.nodes) {
            self.removed += 1;
            self.ip("link del v{d}", .{self.removed}) catch {};
        }
        for ([_][]const u8{ "net1", "net2" }) |name| self.ip("addr flush dev {s} scope global", .{name}) catch {};
        std.Io.Dir.cwd().deleteFile(self.io, self.fmt("{s}/log", .{self.directory})) catch {};
    }

    fn log(self: *Lab) []const u8 {
        return std.Io.Dir.cwd().readFileAlloc(self.io, self.fmt("{s}/log", .{self.directory}), self.gpa, .limited(1 << 20)) catch "";
    }

    fn logged(self: *Lab, text: []const u8) !void {
        if (std.mem.find(u8, self.log(), text) == null) return error.NotLogged;
    }
};

const Reply = struct {
    from: Ip,
    peers: []const Ip,

    fn expect(self: Reply, comptime wanted: []const []const u8) !void {
        if (self.peers.len == wanted.len) for (wanted) |text| {
            const address = parse(text);
            for (self.peers) |peer| {
                if (std.mem.eql(u8, &peer, &address)) break;
            } else break;
        } else return;
        std.debug.print("expected {d} peers:", .{wanted.len});
        for (wanted) |text| std.debug.print(" {s}", .{text});
        std.debug.print("\ngot {d}:", .{self.peers.len});
        for (self.peers) |peer| std.debug.print(" {x}", .{peer});
        std.debug.print("\n", .{});
        return error.WrongPeers;
    }
};

const Node = struct {
    lab: *Lab,
    fd: i32,
    id: u16,

    fn socket(self: Node, kind: u32) !i32 {
        self.lab.enter(self.fd);
        defer self.lab.enter(self.lab.home);
        return descriptor(linux.socket(linux.AF.INET6, kind | linux.SOCK.CLOEXEC, 0));
    }

    fn ip(self: Node, comptime format: []const u8, values: anytype) !void {
        self.lab.enter(self.fd);
        defer self.lab.enter(self.lab.home);
        try self.lab.ip(format, values);
    }

    /// A BEP 15 announce to `target` from `source`, as the client at this
    /// node. Fails unless the reply comes from `target`.
    fn udp(self: Node, source: []const u8, target: []const u8, torrent: []const u8) !Reply {
        const fd = try self.socket(linux.SOCK.DGRAM);
        defer _ = linux.close(fd);
        try bind(fd, parse(source), 0);
        var packet: [98]u8 = @splat(0);
        std.mem.writeInt(u64, packet[0..8], 0x41727101980, .big);
        var answer: [2048]u8 = undefined;
        try send(fd, parse(target), tracker_port, 0, packet[0..16]);
        var reply = try receive(fd, &answer, 500);
        if (!std.mem.eql(u8, &reply.source.addr, &parse(target))) return error.WrongReplySource;
        if (reply.len != 16) return error.BadConnectReply;
        packet[0..8].* = answer[8..16].*;
        packet[11] = 1; // announce
        @memcpy(packet[16..][0..torrent.len], torrent);
        std.mem.writeInt(u16, packet[36..38], self.id, .big); // peer ID
        packet[71] = 1; // left
        packet[83] = 2; // started
        std.mem.writeInt(u32, packet[88..92], self.id, .big); // key
        std.mem.writeInt(i32, packet[92..96], -1, .big);
        std.mem.writeInt(u16, packet[96..98], 5000, .big);
        try send(fd, parse(target), tracker_port, 0, &packet);
        reply = try receive(fd, &answer, 500);
        if (!std.mem.eql(u8, &reply.source.addr, &parse(target))) return error.WrongReplySource;
        if (reply.len < 20 or answer[3] != 1) return error.BadAnnounceReply;
        const mapped = std.mem.startsWith(u8, &parse(source), &ipv4_prefix);
        const stride: usize = if (mapped) 6 else 18;
        const peers = try self.lab.gpa.alloc(Ip, (reply.len - 20) / stride);
        for (peers, 0..) |*peer, i| {
            const bytes = answer[20 + i * stride ..];
            if (mapped) peer.* = ipv4_prefix ++ bytes[0..4].* else peer.* = bytes[0..16].*;
        }
        return .{ .from = reply.source.addr, .peers = peers };
    }

    /// Whether the tracker closes a TCP connection from `source` at once.
    fn refusedTcp(self: Node, source: []const u8, target: []const u8) !bool {
        const fd = try self.socket(linux.SOCK.STREAM);
        defer _ = linux.close(fd);
        try bind(fd, parse(source), 0);
        const address = socketAddress(parse(target), tracker_port, 0);
        if (linux.errno(linux.connect(fd, &address, @sizeOf(linux.sockaddr.in6))) != .SUCCESS) return error.ConnectFailed;
        var waiting = [1]std.posix.pollfd{.{ .fd = fd, .events = std.posix.POLL.IN, .revents = 0 }};
        return try std.posix.poll(&waiting, 400) != 0;
    }

    /// Asks the link for the AAAA records of `name`.local, as an ordinary
    /// DNS program would. Returns the first address.
    fn resolve(self: Node, comptime name: []const u8) !?Ip {
        const fd = try self.socket(linux.SOCK.DGRAM);
        defer _ = linux.close(fd);
        try bind(fd, @splat(0), 0);
        const query = "\x12\x34\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00" ++ [_]u8{name.len} ++ name ++ "\x05local\x00\x00\x1c\x00\x01";
        var group: Ip = @splat(0);
        group[0] = 0xff;
        group[1] = 0x02;
        group[15] = 0xfb;
        try send(fd, group, 5353, try self.interface(fd), query);
        var answer: [2048]u8 = undefined;
        const reply = receive(fd, &answer, 400) catch return null;
        // Header and question come back, then the first record: the name,
        // type AAAA, class, TTL, length and the address.
        const record = query.len + name.len + 8;
        if (reply.len < record + 26 or answer[record + 1] != 28) return error.BadDnsReply;
        return answer[record + 10 ..][0..16].*;
    }

    fn linkLocal(self: Node) !Ip {
        self.lab.enter(self.fd);
        defer self.lab.enter(self.lab.home);
        const result = try std.process.run(self.lab.gpa, self.lab.io, .{ .argv = &.{ "ip", "-6", "-o", "addr", "show", "dev", "eth0", "scope", "link" } });
        const start = std.mem.find(u8, result.stdout, "fe80") orelse return error.NoLinkLocalAddress;
        const end = std.mem.findScalarPos(u8, result.stdout, start, '/') orelse return error.NoLinkLocalAddress;
        return parse(result.stdout[start..end]);
    }

    /// Announces `name` with this machine's link-local address, as another
    /// mDNS responder here would.
    fn claim(self: Node, comptime name: []const u8) !void {
        const fd = try self.socket(linux.SOCK.DGRAM);
        defer _ = linux.close(fd);
        const yes: c_int = 1;
        try std.posix.setsockopt(fd, linux.SOL.SOCKET, linux.SO.REUSEADDR, std.mem.asBytes(&yes));
        try bind(fd, @splat(0), 5353);
        const own = try self.linkLocal();
        const record = "\x00\x00\x84\x00\x00\x00\x00\x01\x00\x00\x00\x00" ++ [_]u8{name.len} ++ name ++ "\x05local\x00\x00\x1c\x80\x01\x00\x00\x00\x78\x00\x10";
        var group: Ip = @splat(0);
        group[0] = 0xff;
        group[1] = 0x02;
        group[15] = 0xfb;
        try send(fd, group, 5353, try self.interface(fd), record ++ own);
    }

    fn interface(_: Node, fd: i32) !u32 {
        var request: linux.ifreq = undefined;
        request.ifrn.name = @splat(0);
        request.ifrn.name[0..4].* = "eth0".*;
        if (linux.errno(linux.ioctl(fd, linux.SIOCGIFINDEX, @intFromPtr(&request))) != .SUCCESS) return error.NoInterface;
        return @intCast(request.ifru.ivalue);
    }

    /// Waits until `name` is claimed. The name needs about a second.
    fn find(self: Node, comptime name: []const u8, address: []const u8) !void {
        for (0..20) |_| {
            if (try self.resolve(name)) |found| if (std.mem.eql(u8, &found, &parse(address))) return;
            self.lab.sleep(100);
        }
        return error.NameNotFound;
    }
};

const ipv4_prefix = [12]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };

fn parse(text: []const u8) Ip {
    return switch (std.Io.net.IpAddress.parse(text, 0) catch unreachable) {
        .ip4 => |ip4| ipv4_prefix ++ ip4.bytes,
        .ip6 => |ip6| ip6.bytes,
    };
}

fn descriptor(rc: usize) !i32 {
    if (linux.errno(rc) != .SUCCESS) return error.SystemCallFailed;
    return @intCast(rc);
}

fn socketAddress(address: Ip, port: u16, scope: u32) linux.sockaddr.in6 {
    return .{ .port = std.mem.nativeToBig(u16, port), .flowinfo = 0, .addr = address, .scope_id = scope };
}

fn bind(fd: i32, address: Ip, port: u16) !void {
    const off: c_int = 0;
    _ = linux.setsockopt(fd, ipv6, linux.IPV6.V6ONLY, std.mem.asBytes(&off), @sizeOf(c_int));
    const local = socketAddress(address, port, 0);
    if (linux.errno(linux.bind(fd, @ptrCast(&local), @sizeOf(linux.sockaddr.in6))) != .SUCCESS) return error.BindFailed;
}

fn send(fd: i32, to: Ip, port: u16, scope: u32, bytes: []const u8) !void {
    const address = socketAddress(to, port, scope);
    const rc = linux.sendto(fd, bytes.ptr, bytes.len, 0, @ptrCast(&address), @sizeOf(linux.sockaddr.in6));
    if (linux.errno(rc) != .SUCCESS) return error.SendFailed;
}

fn receive(fd: i32, buffer: []u8, milliseconds: i32) !struct { len: usize, source: linux.sockaddr.in6 } {
    var waiting = [1]std.posix.pollfd{.{ .fd = fd, .events = std.posix.POLL.IN, .revents = 0 }};
    if (try std.posix.poll(&waiting, milliseconds) == 0) return error.NoReply;
    var source: linux.sockaddr.in6 = undefined;
    var len: linux.socklen_t = @sizeOf(linux.sockaddr.in6);
    const rc = linux.recvfrom(fd, buffer.ptr, buffer.len, 0, @ptrCast(&source), &len);
    if (linux.errno(rc) != .SUCCESS) return error.NoReply;
    return .{ .len = rc, .source = source };
}

const on = ",\"local_network\":{\"enabled\":true,\"mdns\":true,\"restrict\":true}";

fn ulaOnly(lab: *Lab) !void {
    const tracker = try lab.node("net1", &.{"fd00:1:1:1::1/64"});
    const a = try lab.node("net1", &.{"fd00:1:1:1::a/64"});
    const b = try lab.node("net1", &.{"fd00:1:1:1::b/64"});
    try lab.start(tracker, on);
    try a.find("zopentracker", "fd00:1:1:1::1");
    try (try a.udp("fd00:1:1:1::a", "fd00:1:1:1::1", "t")).expect(&.{});
    try (try b.udp("fd00:1:1:1::b", "fd00:1:1:1::1", "t")).expect(&.{"fd00:1:1:1::a"});
    try (try a.udp("fd00:1:1:1::a", "fd00:1:1:1::1", "t")).expect(&.{"fd00:1:1:1::b"});
    try lab.logged("http://zopentracker.local:6969/announce");
    try lab.logged("udp://[fd00:1:1:1::1]:6969/announce");
}

fn guaOnly(lab: *Lab) !void {
    const tracker = try lab.node("net1", &.{"2001:db8:1:1::1/64"});
    const a = try lab.node("net1", &.{"2001:db8:1:1::a/64"});
    const b = try lab.node("net1", &.{"2001:db8:1:1::b/64"});
    try lab.start(tracker, on);
    try a.find("zopentracker", "2001:db8:1:1::1");
    _ = try a.udp("2001:db8:1:1::a", "2001:db8:1:1::1", "t");
    try (try b.udp("2001:db8:1:1::b", "2001:db8:1:1::1", "t")).expect(&.{"2001:db8:1:1::a"});
}

/// libtorrent announces from every address, Transmission from one.
fn ulaAndGua(lab: *Lab) !void {
    const tracker = try lab.node("net1", &.{ "fd00:1:1:1::1/64", "2001:db8:1:1::1/64" });
    const both = try lab.node("net1", &.{ "fd00:1:1:1::a/64", "2001:db8:1:1::a/64", "fd00:1:1:1::aa/64" });
    const ula = try lab.node("net1", &.{"fd00:1:1:1::b/64"});
    const gua = try lab.node("net1", &.{"2001:db8:1:1::c/64"});
    try lab.start(tracker, on);
    try gua.find("zopentracker", "fd00:1:1:1::1");
    for ([_][]const u8{ "fd00:1:1:1::a", "fd00:1:1:1::aa" }) |source|
        _ = try both.udp(source, "fd00:1:1:1::1", "t");
    _ = try both.udp("2001:db8:1:1::a", "2001:db8:1:1::1", "t");
    _ = try ula.udp("fd00:1:1:1::b", "fd00:1:1:1::1", "t");
    // The GUA client gets the GUA of `both`, and `ula` although it has no GUA.
    try (try gua.udp("2001:db8:1:1::c", "2001:db8:1:1::1", "t")).expect(&.{ "2001:db8:1:1::a", "fd00:1:1:1::b" });
    const reply = try ula.udp("fd00:1:1:1::b", "fd00:1:1:1::1", "t");
    if (reply.peers.len != 2) return error.WrongPeers;
}

fn routed(lab: *Lab) !void {
    const sysctl = try std.Io.Dir.cwd().openFile(lab.io, "/proc/sys/net/ipv6/conf/all/forwarding", .{ .mode = .write_only });
    try sysctl.writeStreamingAll(lab.io, "1");
    sysctl.close(lab.io);
    for ([_][]const u8{
        "fd00:1:1:1::ff/64 dev net1", "2001:db8:1:1::ff/64 dev net1",
        "fd00:1:1:2::ff/64 dev net2", "2001:db8:1:2::ff/64 dev net2",
        "fd00:2:2:2::ff/64 dev net2", "2001:db8:9:9::ff/64 dev net2",
    }) |address| try lab.ip("addr add {s} nodad", .{address});
    const tracker = try lab.node("net1", &.{ "fd00:1:1:1::1/64", "2001:db8:1:1::1/64" });
    const near = try lab.node("net1", &.{"fd00:1:1:1::a/64"});
    const far = try lab.node("net2", &.{"fd00:1:1:2::b/64"});
    const merged = try lab.node("net2", &.{"fd00:2:2:2::c/64"});
    const stranger = try lab.node("net2", &.{"2001:db8:9:9::d/64"});
    for ([_]Node{ tracker, near }) |one| try one.ip("-6 route add default via fd00:1:1:1::ff", .{});
    try far.ip("-6 route add default via fd00:1:1:2::ff", .{});
    try merged.ip("-6 route add default via fd00:2:2:2::ff", .{});
    try stranger.ip("-6 route add default via 2001:db8:9:9::ff", .{});

    // One ULA /48 is one site without configuration.
    try lab.start(tracker, ",\"local_network\":{\"enabled\":true,\"mdns\":true}");
    try near.find("zopentracker", "fd00:1:1:1::1");
    if (try far.resolve("zopentracker") != null) return error.MulticastCrossedRouter;
    _ = try near.udp("fd00:1:1:1::a", "fd00:1:1:1::1", "t");
    try (try far.udp("fd00:1:1:2::b", "fd00:1:1:1::1", "t")).expect(&.{"fd00:1:1:1::a"});
    try (try near.udp("fd00:1:1:1::a", "fd00:1:1:1::1", "t")).expect(&.{"fd00:1:1:2::b"});
    // Another /48 and a public address see no ULA of this site.
    try (try merged.udp("fd00:2:2:2::c", "fd00:1:1:1::1", "t")).expect(&.{});
    try (try stranger.udp("2001:db8:9:9::d", "2001:db8:1:1::1", "t")).expect(&.{});
    lab.stop();

    // The second /48 joins by configuration; the stranger stays out.
    try lab.start(tracker, ",\"local_network\":{\"enabled\":true,\"restrict\":true,\"sites\":[[\"fd00:1:1::/48\",\"fd00:2:2::/48\"]]}");
    _ = try near.udp("fd00:1:1:1::a", "fd00:1:1:1::1", "t");
    try (try merged.udp("fd00:2:2:2::c", "fd00:1:1:1::1", "t")).expect(&.{"fd00:1:1:1::a"});
    if (stranger.udp("2001:db8:9:9::d", "2001:db8:1:1::1", "t")) |_| return error.StrangerAdmitted else |err| if (err != error.NoReply) return err;
    if (!try stranger.refusedTcp("2001:db8:9:9::d", "2001:db8:1:1::1")) return error.StrangerAdmitted;
    if (try near.refusedTcp("fd00:1:1:1::a", "fd00:1:1:1::1")) return error.NeighbourRefused;
    try lab.logged("Refused [2001:db8:9:9::d]");
}

fn severalAddresses(lab: *Lab) !void {
    const addresses = [_][]const u8{ "fd00:1:1:1::1", "fd00:1:1:1::2", "2001:db8:1:1::1", "2001:db8:1:1::2", "192.168.2.1", "192.168.2.2" };
    const sources = [_][]const u8{ "fd00:1:1:1::a", "fd00:1:1:1::a", "2001:db8:1:1::a", "2001:db8:1:1::a", "192.168.2.10", "192.168.2.10" };
    const tracker = try lab.node("net1", &.{ "fd00:1:1:1::1/64", "fd00:1:1:1::2/64", "2001:db8:1:1::1/64", "2001:db8:1:1::2/64", "192.168.2.1/24", "192.168.2.2/24" });
    const client = try lab.node("net1", &.{ "fd00:1:1:1::a/64", "2001:db8:1:1::a/64", "192.168.2.10/24" });
    // `udp` fails if the reply comes from another address than it asked.
    inline for (.{ "blocking", "mmsg", "uring" }) |backend| {
        const udp = ",\"udp\":{\"io_backend\":\"" ++ backend ++ "\"}";
        lab.start(tracker, udp ++ on) catch |err| if (comptime std.mem.eql(u8, backend, "uring")) {
            // Some kernels and containers forbid io_uring.
            std.debug.print("skipped io_uring: {t}\n", .{err});
            return;
        } else return err;
        for (addresses, sources) |address, source| _ = try client.udp(source, address, "t");
        try client.find("zopentracker", "fd00:1:1:1::1");
        try lab.logged("udp://192.168.2.2:6969/announce");
        lab.stop();
    }
}

/// Replies name their source address only while there is a choice. Without
/// `local_network`: this concerns every tracker that listens on `::`.
fn secondAddress(lab: *Lab) !void {
    const tracker = try lab.node("net1", &.{ "fd00:1:1:1::5/64", "192.168.2.5/24" });
    const client = try lab.node("net1", &.{ "fd00:1:1:1::a/64", "192.168.2.10/24" });
    inline for (.{ "blocking", "mmsg", "uring" }) |backend| {
        lab.start(tracker, ",\"udp\":{\"io_backend\":\"" ++ backend ++ "\"}") catch |err|
            if (comptime std.mem.eql(u8, backend, "uring")) return else return err;
        for (0..2) |_| {
            _ = try client.udp("fd00:1:1:1::a", "fd00:1:1:1::5", "t");
            _ = try client.udp("192.168.2.10", "192.168.2.5", "t");
            // The kernel prefers one of them, whichever it is.
            const added = [_][]const u8{ "fd00:1:1:1::4", "fd00:1:1:1::6" };
            for (added) |address| try tracker.ip("addr add {s}/64 dev eth0 nodad", .{address});
            lab.sleep(1500); // checked every second
            for (added ++ .{"fd00:1:1:1::5"}) |address| _ = try client.udp("fd00:1:1:1::a", address, "t");
            _ = try client.udp("192.168.2.10", "192.168.2.5", "t");
            for (added) |address| try tracker.ip("addr del {s}/64 dev eth0", .{address});
            lab.sleep(1500);
        }
        lab.stop();
    }
}

fn prefixChange(lab: *Lab) !void {
    const tracker = try lab.node("net1", &.{"2001:db8:1:1::1/64"});
    const client = try lab.node("net1", &.{ "2001:db8:1:1::a/64", "2001:db8:2:2::a/64" });
    try lab.start(tracker, on);
    try client.find("zopentracker", "2001:db8:1:1::1");
    _ = try client.udp("2001:db8:1:1::a", "2001:db8:1:1::1", "t");
    try tracker.ip("addr add 2001:db8:2:2::1/64 dev eth0 nodad", .{});
    try tracker.ip("addr del 2001:db8:1:1::1/64 dev eth0", .{});
    for (0..40) |_| {
        if (try client.resolve("zopentracker")) |found| if (std.mem.eql(u8, &found, &parse("2001:db8:2:2::1"))) break;
        lab.sleep(100);
    } else return error.OldAddressStays;
    // The new prefix is admitted too.
    _ = try client.udp("2001:db8:2:2::a", "2001:db8:2:2::1", "t");
}

fn names(lab: *Lab) !void {
    const first = try lab.node("net1", &.{"fd00:1:1:1::1/64"});
    const second = try lab.node("net1", &.{"fd00:1:1:1::2/64"});
    const client = try lab.node("net1", &.{"fd00:1:1:1::a/64"});
    try lab.start(first, on);
    try client.find("zopentracker", "fd00:1:1:1::1");
    try lab.start(second, on);
    try client.find("zopentracker-2", "fd00:1:1:1::2");
    try client.find("zopentracker", "fd00:1:1:1::1");
    lab.stop();
    if (try client.resolve("zopentracker-2") != null) return error.NameOutlivesTracker;
}

/// systemd-resolved and avahi publish this machine's link-local address under
/// its host name, which may be the tracker's name too. That is no conflict;
/// the same from another machine is.
fn sameMachine(lab: *Lab) !void {
    const tracker = try lab.node("net1", &.{"fd00:1:1:1::1/64"});
    const client = try lab.node("net1", &.{"fd00:1:1:1::a/64"});
    try lab.start(tracker, on);
    try client.find("zopentracker", "fd00:1:1:1::1");
    for ([_]Node{ tracker, client }) |sender| {
        for (0..2) |_| {
            try sender.claim("zopentracker");
            lab.sleep(400);
        }
        lab.sleep(1500);
        if (sender.fd == tracker.fd) try client.find("zopentracker", "fd00:1:1:1::1");
    }
    try client.find("zopentracker-2", "fd00:1:1:1::1");
}

/// Settings that do nothing are named, and so is an interface that does not
/// exist.
fn uselessSettings(lab: *Lab) !void {
    const tracker = try lab.node("net1", &.{"fd00:1:1:1::1/64"});
    try lab.start(tracker, ",\"local_network\":{\"sites\":[[\"fd00:1:1::/48\"]],\"interfaces\":[\"eth0\"]}");
    try lab.logged("local_network.enabled is false: sites, interfaces.");
    lab.stop();
    try lab.start(tracker, ",\"local_network\":{\"enabled\":true,\"interfaces\":[\"eht0\"]}");
    lab.sleep(1500);
    try lab.logged("no network interface \\\"eht0\\\"");
    if (std.mem.count(u8, lab.log(), "eht0") != 1 or std.mem.find(u8, lab.log(), "no suitable network address") != null)
        return error.MisleadingLog;
}

/// Without the setting, a tracker with the same addresses stays silent: it
/// joins no mDNS group and answers no query.
fn silent(lab: *Lab) !void {
    const tracker = try lab.node("net1", &.{"fd00:1:1:1::1/64"});
    const client = try lab.node("net1", &.{"fd00:1:1:1::a/64"});
    try lab.start(tracker, "");
    lab.sleep(1500);
    if (try client.resolve("zopentracker") != null) return error.UnexpectedMulticast;
    lab.enter(tracker.fd);
    defer lab.enter(lab.home);
    const groups = try std.Io.Dir.cwd().readFileAlloc(lab.io, "/proc/thread-self/net/igmp6", lab.gpa, .limited(1 << 16));
    if (std.mem.find(u8, groups, "ff0200000000000000000000000000fb") != null) return error.UnexpectedMembership;
    if (std.mem.find(u8, lab.log(), "Announce URLs") != null) return error.UnexpectedLog;
}
