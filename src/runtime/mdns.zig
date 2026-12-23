//! Multicast DNS responder for the tracker's name (RFC 6762) and its DNS-SD
//! records (RFC 6763), over IPv6 (docs/local-networks.md).
//!
//! `Responder` is the protocol without sockets or clocks: the caller passes
//! packets and the time in, and sends what comes out. `Socket` is the Linux
//! transport. Everything a packet can influence has a fixed size.
const std = @import("std");
const builtin = @import("builtin");
const listener = @import("listener.zig");

const Writer = std.Io.Writer;

pub const port = 5353;
/// ff02::fb, the link-local mDNS group.
pub const group: [16]u8 = .{ 0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb };
/// One unfragmented packet on an ordinary link. The longest reply is smaller.
pub const max_packet = 1440;
pub const max_links = 16;
pub const max_addresses = 4;
pub const max_name = 32;

const class_in = 1;
const class_any = 255;
/// Cache-flush in records, "unicast reply please" in questions.
const class_flag = 0x8000;
const type_a = 1;
const type_ptr = 12;
const type_txt = 16;
const type_aaaa = 28;
const type_srv = 33;
const type_nsec = 47;
const type_any = 255;
const flag_response = 0x8400; // QR and AA
const flag_truncated = 0x0200;

const host_ttl = 120;
const other_ttl = 4500;
const legacy_ttl = 10;

const max_questions = 32;
const max_records = 128;
const unicast_replies_per_second = 50;

/// After this long without a conflict, earlier ones no longer count.
const conflict_memory = 60_000;
/// How long to keep a replacement name before asking for the wanted one.
const return_after = 10 * 60_000;
/// Unanswered questions, a second apart, that show a name is free.
const return_questions = 3;

const Service = enum { tcp, udp };

const Record = enum {
    host_aaaa,
    host_a,
    host_nsec,
    tcp_srv,
    tcp_txt,
    tcp_ptr,
    tcp_type,
    udp_srv,
    udp_txt,
    udp_ptr,
    udp_type,

    /// Several responders may hold these, so answers wait a random moment.
    fn shared(self: Record) bool {
        return switch (self) {
            .tcp_ptr, .tcp_type, .udp_ptr, .udp_type => true,
            else => false,
        };
    }

    fn ttl(self: Record) u32 {
        return switch (self) {
            .host_aaaa, .host_a, .host_nsec, .tcp_srv, .udp_srv => host_ttl,
            else => other_ttl,
        };
    }
};

const Records = std.EnumSet(Record);
const everything = Records.full;

/// A domain name in wire format, lower case, without compression.
const Name = struct {
    bytes: [255]u8 = undefined,
    len: u8 = 0,

    fn append(self: *Name, label: []const u8) void {
        self.bytes[self.len] = @intCast(label.len);
        for (label, self.bytes[self.len + 1 ..][0..label.len]) |byte, *out| out.* = std.ascii.toLower(byte);
        self.len += @intCast(1 + label.len);
    }

    fn slice(self: *const Name) []const u8 {
        return self.bytes[0..self.len];
    }

    fn eql(self: *const Name, other: Name) bool {
        return std.mem.eql(u8, self.slice(), other.slice());
    }
};

/// One resource record: ours, or one decoded from a packet. Names inside the
/// data are expanded, so equal records have equal bytes.
const Resource = struct {
    name: Name,
    type: u16,
    class: u16 = class_in,
    ttl: u32,
    data: [264]u8 = undefined,
    data_len: usize = 0,

    fn bytes(self: *const Resource) []const u8 {
        return self.data[0..self.data_len];
    }

    fn set(self: *Resource, parts: []const []const u8) void {
        self.data_len = 0;
        for (parts) |part| {
            @memcpy(self.data[self.data_len..][0..part.len], part);
            self.data_len += part.len;
        }
    }

    fn same(a: *const Resource, b: *const Resource) bool {
        return a.type == b.type and std.mem.eql(u8, a.bytes(), b.bytes()) and a.name.eql(b.name);
    }

    /// RFC 6762 section 8.2: class, then type, then data.
    fn order(a: Resource, b: Resource) std.math.Order {
        const class = std.math.order(a.class & ~@as(u16, class_flag), b.class & ~@as(u16, class_flag));
        if (class != .eq) return class;
        if (a.type != b.type) return std.math.order(a.type, b.type);
        return std.mem.order(u8, a.bytes(), b.bytes());
    }

    fn lessThan(_: void, a: Resource, b: Resource) bool {
        return order(a, b) == .lt;
    }
};

const Parser = struct {
    packet: []const u8,
    position: usize = 0,

    fn take(self: *Parser, count: usize) ![]const u8 {
        if (self.packet.len - self.position < count) return error.Malformed;
        defer self.position += count;
        return self.packet[self.position..][0..count];
    }

    fn int(self: *Parser, comptime T: type) !T {
        return std.mem.readInt(T, (try self.take(@sizeOf(T)))[0..@sizeOf(T)], .big);
    }

    /// Follows compression pointers, which must lead strictly backwards: a
    /// packet cannot make this loop.
    fn name(self: *Parser) !Name {
        var result: Name = .{};
        var cursor = self.position;
        var earliest = cursor;
        var jumped = false;
        while (true) {
            if (cursor >= self.packet.len) return error.Malformed;
            const length = self.packet[cursor];
            if (length & 0xc0 == 0xc0) {
                if (cursor + 1 >= self.packet.len) return error.Malformed;
                const target = @as(usize, length & 0x3f) << 8 | self.packet[cursor + 1];
                if (!jumped) self.position = cursor + 2;
                jumped = true;
                if (target >= earliest) return error.Malformed;
                earliest = target;
                cursor = target;
                continue;
            }
            if (length > 63 or cursor + 1 + length > self.packet.len) return error.Malformed;
            if (@as(usize, result.len) + 1 + length > result.bytes.len) return error.Malformed;
            result.append(self.packet[cursor + 1 ..][0..length]);
            cursor += 1 + @as(usize, length);
            if (length == 0) {
                if (!jumped) self.position = cursor;
                return result;
            }
        }
    }

    const Question = struct { name: Name, type: u16, class: u16 };

    fn question(self: *Parser) !Question {
        return .{ .name = try self.name(), .type = try self.int(u16), .class = try self.int(u16) };
    }

    fn resource(self: *Parser) !Resource {
        var result: Resource = .{
            .name = try self.name(),
            .type = try self.int(u16),
            .class = try self.int(u16),
            .ttl = try self.int(u32),
        };
        const length = try self.int(u16);
        const data = try self.take(length);
        const end = self.position;
        const fixed: usize = switch (result.type) {
            type_srv => 6,
            type_ptr => 0,
            else => {
                // Only compared with our own short data: longer never matches.
                result.set(&.{data[0..@min(data.len, result.data.len)]});
                return result;
            },
        };
        if (length <= fixed) return error.Malformed;
        self.position = end - length + fixed;
        const target = try self.name();
        if (self.position != end) return error.Malformed;
        result.set(&.{ data[0..fixed], target.slice() });
        return result;
    }
};

pub const Options = struct {
    /// Wanted host label, as checked by `validName`.
    name: []const u8,
    tcp_port: u16,
    udp_port: u16,
    https: bool,
};

/// A host label that is also valid in a URL.
pub fn validName(name: []const u8) bool {
    if (name.len == 0 or name.len > max_name or name[0] == '-' or name[name.len - 1] == '-') return false;
    for (name) |byte| switch (byte) {
        'a'...'z', '0'...'9', '-' => {},
        else => return false,
    };
    return true;
}

/// One interface as the caller sees it.
pub const LinkInfo = struct {
    index: u32,
    /// Published addresses: stable ULA and GUA, never link-local.
    addresses: [max_addresses][16]u8 = undefined,
    addresses_len: u8 = 0,
    /// Published too, when the tracker serves IPv4.
    ipv4: ?[4]u8 = null,

    fn holds(self: *const LinkInfo, address: [16]u8) bool {
        if (address[0] == 0xfe and address[1] & 0xc0 == 0x80) return true;
        for (self.addresses[0..self.addresses_len]) |own|
            if (std.mem.eql(u8, own[0..8], address[0..8])) return true;
        return false;
    }

    fn eql(a: LinkInfo, b: LinkInfo) bool {
        if (a.index != b.index or a.addresses_len != b.addresses_len) return false;
        for (a.addresses[0..a.addresses_len], b.addresses[0..b.addresses_len]) |x, y|
            if (!std.mem.eql(u8, &x, &y)) return false;
        if (a.ipv4 == null or b.ipv4 == null) return a.ipv4 == null and b.ipv4 == null;
        return std.mem.eql(u8, &a.ipv4.?, &b.ipv4.?);
    }
};

/// Limits how many packets are handled, so that a flood cannot take a whole
/// processor. The kernel drops what does not fit in its buffer meanwhile.
pub const Pace = struct {
    const window = 100;
    const packets = 50;

    ends: i64 = 0,
    used: u32 = 0,

    /// Counts one packet. Returns how many milliseconds to wait before the
    /// next one.
    pub fn count(self: *Pace, now: i64) i64 {
        if (now >= self.ends) self.* = .{ .ends = now + window };
        self.used += 1;
        return if (self.used < packets) 0 else self.ends - now;
    }
};

/// A packet to send on `link`: to the group, or to one querier.
pub const Outgoing = struct {
    link: u32,
    to: ?Source = null,
    bytes: []const u8,
};

pub const Source = struct { address: [16]u8, port: u16 };

pub const Responder = struct {
    options: Options,
    random: std.Random.DefaultPrng,
    /// 0 for the wanted name, then "-2", "-3" and so on.
    suffix: u32 = 0,
    conflicts: u32 = 0,
    last_conflict: i64 = 0,
    /// With a suffix: when to ask next whether the wanted name is free, and
    /// how many packets of that have gone out.
    return_at: i64 = 0,
    return_step: usize = 0,
    links: [max_links]Link = undefined,
    links_len: usize = 0,
    /// Every address of this host. Another responder here may publish them
    /// under the same name, which is no conflict.
    own: [256][16]u8 = undefined,
    own_len: usize = 0,
    unicast_second: i64 = 0,
    unicast_sent: u32 = 0,

    const Link = struct {
        info: LinkInfo,
        state: enum { probing, announcing, running } = .probing,
        step: u8 = 0,
        /// When `state` acts next.
        next: i64,
        pending: Records = .empty,
        pending_at: i64 = 0,
        /// Whose further known answers may shrink `pending`.
        pending_from: [16]u8 = @splat(0),
        /// Answering a probe: a shorter repeat limit applies.
        defending: bool = false,
        multicast_at: std.EnumArray(Record, i64) = .initFill(std.math.minInt(i32)),
    };

    pub fn init(options: Options, seed: u64) Responder {
        std.debug.assert(validName(options.name));
        return .{ .options = options, .random = .init(seed) };
    }

    /// The current host label.
    pub fn label(self: *const Responder, buffer: *[max_name + 12]u8) []const u8 {
        if (self.suffix == 0) return std.fmt.bufPrint(buffer, "{s}", .{self.options.name}) catch unreachable;
        return std.fmt.bufPrint(buffer, "{s}-{d}", .{ self.options.name, self.suffix + 1 }) catch unreachable;
    }

    /// Whether the name has been claimed on some link.
    pub fn claimed(self: *const Responder) bool {
        for (self.links[0..self.links_len]) |link| if (link.state != .probing) return true;
        return false;
    }

    pub fn setLinks(self: *Responder, now: i64, infos: []const LinkInfo, own: []const [16]u8) void {
        self.own_len = @min(own.len, self.own.len);
        @memcpy(self.own[0..self.own_len], own[0..self.own_len]);
        var next: [max_links]Link = undefined;
        const count = @min(infos.len, max_links);
        for (infos[0..count], next[0..count]) |info, *link| {
            if (self.find(info.index)) |current| {
                link.* = current.*;
                if (link.info.eql(info)) continue;
                link.info = info;
                // The cache-flush bit replaces the old addresses everywhere.
                if (link.state != .probing) {
                    link.state = .announcing;
                    link.step = 0;
                    link.next = now;
                }
            } else link.* = .{ .info = info, .next = now + self.between(0, 250) };
        }
        self.links = next;
        self.links_len = count;
        self.return_step = 0;
    }

    /// Whether the name is claimed on every link.
    fn settled(self: *const Responder) bool {
        for (self.links[0..self.links_len]) |link| if (link.state != .running) return false;
        return self.links_len != 0;
    }

    fn find(self: *Responder, index: u32) ?*Link {
        for (self.links[0..self.links_len]) |*link| if (link.info.index == index) return link;
        return null;
    }

    fn between(self: *Responder, low: i64, high: i64) i64 {
        return self.random.random().intRangeAtMost(i64, low, high);
    }

    /// When `poll` has something to do, in the caller's milliseconds.
    pub fn deadline(self: *const Responder) ?i64 {
        var result: ?i64 = if (self.suffix != 0 and self.settled()) self.return_at else null;
        for (self.links[0..self.links_len]) |link| {
            if (link.state != .running) result = @min(result orelse link.next, link.next);
            if (link.pending.count() != 0) result = @min(result orelse link.pending_at, link.pending_at);
        }
        return result;
    }

    /// The next packet that is due, or null. Call until it returns null.
    pub fn poll(self: *Responder, now: i64, buffer: *[max_packet]u8) ?Outgoing {
        for (self.links[0..self.links_len]) |*link| {
            if (link.state != .running and link.next <= now) {
                if (link.state == .probing and link.step == 3) {
                    link.state = .announcing;
                    link.step = 0;
                }
                link.step += 1;
                if (link.state == .probing) {
                    link.next = now + 250;
                    return .{ .link = link.info.index, .bytes = self.probe(link, buffer) };
                }
                link.next = now + 1000;
                if (link.step == 2) link.state = .running;
                return self.multicast(link, now, everything, buffer);
            }
            if (link.pending.count() != 0 and link.pending_at <= now) {
                // A record goes out at most once a second, or four times a
                // second against probes.
                const pause: i64 = if (link.defending) 250 else 1000;
                var ready: Records = .empty;
                var wait: i64 = std.math.maxInt(i64);
                var records = link.pending.iterator();
                while (records.next()) |record| {
                    const allowed = link.multicast_at.get(record) + pause;
                    if (allowed <= now) ready.insert(record) else wait = @min(wait, allowed);
                }
                link.pending = link.pending.differenceWith(ready);
                link.pending_at = wait;
                if (link.pending.count() == 0) link.defending = false;
                if (ready.count() != 0) return self.multicast(link, now, ready, buffer);
            }
        }
        if (self.suffix != 0 and self.settled() and self.return_at <= now) return self.seekWanted(now, buffer);
        return null;
    }

    /// The next packet on the way back to the wanted name: questions on every
    /// link and, if nobody answers, a goodbye for the present name. Then the
    /// wanted name is probed like a new one.
    fn seekWanted(self: *Responder, now: i64, buffer: *[max_packet]u8) ?Outgoing {
        const link = &self.links[self.return_step % self.links_len];
        const round = self.return_step / self.links_len;
        self.return_step += 1;
        const last = self.return_step % self.links_len == 0;
        if (round < return_questions) {
            if (last) self.return_at = now + 1000;
            const present = self.suffix;
            defer self.suffix = present;
            self.suffix = 0;
            return .{ .link = link.info.index, .bytes = self.inquiry(buffer).buffered() };
        }
        const out = self.goodbye(self.return_step - 1 - round * self.links_len, buffer);
        if (last) {
            self.suffix = 0;
            self.return_step = 0;
            for (self.links[0..self.links_len]) |*other| other.* = .{ .info = other.info, .next = now + self.between(0, 250) };
        }
        return out;
    }

    /// Whether a record shows that someone else has the wanted name, while
    /// this responder uses another.
    fn wantedTaken(self: *Responder, link: *const Link, theirs: *const Resource) bool {
        const present = self.suffix;
        if (present == 0) return false;
        defer self.suffix = present;
        self.suffix = 0;
        return self.contradicts(link, theirs);
    }

    /// Withdraws the records of link number `index`, for a clean stop.
    pub fn goodbye(self: *Responder, index: usize, buffer: *[max_packet]u8) ?Outgoing {
        const link = &self.links[index];
        if (link.state == .probing) return null;
        var records = everything;
        records.remove(.host_nsec);
        return .{ .link = link.info.index, .bytes = self.reply(link, null, records, .goodbye, buffer) };
    }

    /// Handles one packet that was sent to the group. Returns a packet to
    /// send at once; answers to the group come from `poll`.
    pub fn receive(self: *Responder, now: i64, index: u32, source: Source, packet: []const u8, buffer: *[max_packet]u8) ?Outgoing {
        const link = self.find(index) orelse return null;
        return self.handle(now, link, source, packet, buffer) catch null;
    }

    const Header = struct { id: u16, flags: u16, questions: u16, answers: u16, authorities: u16, additionals: u16 };

    fn handle(self: *Responder, now: i64, link: *Link, source: Source, packet: []const u8, buffer: *[max_packet]u8) !?Outgoing {
        var parser: Parser = .{ .packet = packet };
        var header: Header = undefined;
        inline for (comptime std.meta.fieldNames(Header)) |field| @field(header, field) = try parser.int(u16);
        // Opcode and response code must be zero (sections 18.3 and 18.11).
        if (header.flags & 0x780f != 0) return null;
        if (header.flags & 0x8000 != 0) {
            // A response: look for records that contradict ours. Queries from
            // other ports are not mDNS and neither are their responses.
            if (source.port != port) return null;
            for (0..@min(header.questions, max_questions)) |_| _ = try parser.question();
            const total = @as(usize, header.answers) + header.authorities + header.additionals;
            for (0..@min(total, max_records)) |_| {
                const resource = try parser.resource();
                if (self.wantedTaken(link, &resource)) {
                    self.return_at = now + return_after;
                    self.return_step = 0;
                }
                if (self.contradicts(link, &resource)) {
                    self.conflict(link, now);
                    break;
                }
            }
            return null;
        }

        var wanted: Records = .empty;
        var unicast = true;
        if (header.questions > max_questions) return null;
        for (0..header.questions) |_| {
            const question = try parser.question();
            const class = question.class & ~@as(u16, class_flag);
            if (class != class_in and class != class_any) continue;
            const matched = self.match(link, &question.name, question.type);
            if (matched.count() != 0 and question.class & class_flag == 0) unicast = false;
            wanted.setUnion(matched);
        }
        const questions_end = parser.position;

        const follow_up = header.questions == 0 and link.pending.count() != 0 and
            std.mem.eql(u8, &link.pending_from, &source.address);
        var known: std.EnumArray(Record, u8) = .initFill(0);
        const suppressed = if (follow_up) link.pending else wanted;
        if (header.answers > max_records) return null;
        for (0..header.answers) |_| {
            const resource = try parser.resource();
            self.noteKnown(link, &resource, suppressed, &known);
        }
        var records = suppressed.iterator();
        while (records.next()) |record| {
            const all = (@as(u16, 1) << @intCast(self.entryCount(link, record))) - 1;
            if (all == 0 or known.get(record) != all) continue;
            wanted.remove(record);
            if (follow_up) link.pending.remove(record);
        }

        if (link.state == .probing) {
            if (header.authorities != 0 and header.authorities <= max_records and
                try self.losesTo(link, &parser, header.authorities))
            {
                link.step = 0;
                link.next = now + 1000;
            }
            return null;
        }
        if (wanted.count() == 0) return null;

        const recently = blk: {
            var iterator = wanted.iterator();
            while (iterator.next()) |record| {
                if (now - link.multicast_at.get(record) > @as(i64, record.ttl()) * 250) break :blk false;
            }
            break :blk true;
        };
        const legacy = source.port != port;
        // A unicast reply must not leave the link (section 11), or a forged
        // source address could aim replies at someone else.
        const on_link = link.info.holds(source.address);
        if (legacy and !on_link) return null;
        if (legacy or (unicast and recently and on_link)) {
            const second = @divFloor(now, 1000);
            if (second != self.unicast_second) {
                self.unicast_second = second;
                self.unicast_sent = 0;
            }
            if (self.unicast_sent == unicast_replies_per_second) return null;
            self.unicast_sent += 1;
            if (legacy and questions_end > 512) return null;
            return .{
                .link = link.info.index,
                .to = source,
                // An ordinary DNS client expects its ID and question back.
                // Pointers inside the question stay valid: it does not move.
                .bytes = self.reply(
                    link,
                    if (legacy) .{ .id = header.id, .count = header.questions, .bytes = packet[12..questions_end] } else null,
                    wanted,
                    if (legacy) .legacy else .normal,
                    buffer,
                ),
            };
        }

        const probe_of_another = header.authorities != 0;
        const delay: i64 = if (probe_of_another)
            0
        else if (header.flags & flag_truncated != 0)
            self.between(400, 500)
        else blk: {
            var iterator = wanted.iterator();
            while (iterator.next()) |record| if (record.shared()) break :blk self.between(20, 120);
            break :blk 0;
        };
        link.pending_at = if (link.pending.count() == 0) now + delay else @min(link.pending_at, now + delay);
        link.pending.setUnion(wanted);
        link.pending_from = source.address;
        if (probe_of_another) link.defending = true;
        return null;
    }

    fn match(self: *const Responder, link: *const Link, name: *const Name, qtype: u16) Records {
        var result: Records = .empty;
        const any = qtype == type_any;
        if (name.eql(self.hostName())) {
            if ((any or qtype == type_aaaa) and link.info.addresses_len != 0) result.insert(.host_aaaa);
            if ((any or qtype == type_a) and link.info.ipv4 != null) result.insert(.host_a);
            // Say what does not exist, so that nobody waits for it.
            if (result.count() == 0) result.insert(.host_nsec);
            return result;
        }
        inline for (.{ Service.tcp, Service.udp }) |service| {
            const prefix = @tagName(service);
            if (name.eql(self.instanceName(service))) {
                if (any or qtype == type_srv) result.insert(@field(Record, prefix ++ "_srv"));
                if (any or qtype == type_txt) result.insert(@field(Record, prefix ++ "_txt"));
            }
            if (any or qtype == type_ptr) {
                if (name.eql(serviceName(service))) result.insert(@field(Record, prefix ++ "_ptr"));
                if (name.eql(enumerationName())) result.insert(@field(Record, prefix ++ "_type"));
            }
        }
        return result;
    }

    fn noteKnown(self: *const Responder, link: *const Link, theirs: *const Resource, records: Records, known: *std.EnumArray(Record, u8)) void {
        var iterator = records.iterator();
        while (iterator.next()) |record| for (0..self.entryCount(link, record)) |i| {
            const ours = self.entry(link, record, i);
            if (ours.same(theirs) and theirs.ttl >= ours.ttl / 2) known.getPtr(record).* |= @as(u8, 1) << @intCast(i);
        };
    }

    fn contradicts(self: *const Responder, link: *const Link, theirs: *const Resource) bool {
        if (theirs.ttl == 0 or theirs.class & ~@as(u16, class_flag) != class_in) return false;
        if (theirs.type == type_srv) {
            for ([_]Record{ .tcp_srv, .udp_srv }) |record| {
                const ours = self.entry(link, record, 0);
                if (theirs.name.eql(ours.name)) return !ours.same(theirs);
            }
            return false;
        }
        if (theirs.type != type_aaaa and theirs.type != type_a) return false;
        if (!theirs.name.eql(self.hostName())) return false;
        var address: [16]u8 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0 };
        const expected: usize = if (theirs.type == type_a) 4 else 16;
        if (theirs.data_len != expected) return false;
        @memcpy(address[16 - expected ..], theirs.bytes());
        for (self.own[0..self.own_len]) |own| if (std.mem.eql(u8, &own, &address)) return false;
        return true;
    }

    /// Someone else uses the name. A claimed name is probed again first; if
    /// the other one defends it, take the next name (section 9).
    fn conflict(self: *Responder, link: *Link, now: i64) void {
        if (now - self.last_conflict > conflict_memory) self.conflicts = 0;
        self.last_conflict = now;
        self.return_at = now + return_after;
        self.return_step = 0;
        // After 15 conflicts, slow down until they stop (section 8.1).
        const pause: i64 = if (self.conflicts >= 15) 5000 else self.between(0, 250);
        if (link.state != .probing) {
            link.* = .{ .info = link.info, .next = now + pause, .multicast_at = link.multicast_at };
            return;
        }
        self.conflicts +|= 1;
        self.suffix = if (self.suffix < 99_999) self.suffix + 1 else 0;
        for (self.links[0..self.links_len]) |*other| other.* = .{ .info = other.info, .next = now + pause };
    }

    /// Two hosts probe for one name at the same moment: the greater records
    /// win (section 8.2).
    fn losesTo(self: *const Responder, link: *const Link, parser: *Parser, authorities: u16) !bool {
        const capacity = 16;
        const names = [_]Name{ self.hostName(), self.instanceName(.tcp), self.instanceName(.udp) };
        var theirs: [names.len][capacity]Resource = undefined;
        var theirs_len: [names.len]usize = @splat(0);
        for (0..authorities) |_| {
            const resource = try parser.resource();
            for (names, &theirs, &theirs_len) |name, *list, *len| {
                if (!resource.name.eql(name) or len.* == capacity) continue;
                list[len.*] = resource;
                len.* += 1;
            }
        }
        for (names, &theirs, theirs_len) |name, *list, len| {
            if (len == 0) continue;
            var ours: [capacity]Resource = undefined;
            var ours_len: usize = 0;
            var records = probed.iterator();
            while (records.next()) |record| for (0..self.entryCount(link, record)) |i| {
                const resource = self.entry(link, record, i);
                if (!resource.name.eql(name)) continue;
                ours[ours_len] = resource;
                ours_len += 1;
            };
            // At most `capacity`, whatever the network sends.
            std.sort.insertion(Resource, list[0..len], {}, Resource.lessThan);
            std.sort.insertion(Resource, ours[0..ours_len], {}, Resource.lessThan);
            for (ours[0..@min(ours_len, len)], list[0..@min(ours_len, len)]) |a, b| switch (Resource.order(a, b)) {
                .lt => return true,
                .gt => return false,
                .eq => {},
            };
            if (ours_len != len) return ours_len < len;
        }
        return false;
    }

    // ------------------------------------------------------------- our records

    const probed = Records.initMany(&.{ .host_aaaa, .host_a, .tcp_srv, .tcp_txt, .udp_srv, .udp_txt });

    fn hostName(self: *const Responder) Name {
        var buffer: [max_name + 12]u8 = undefined;
        var name: Name = .{};
        name.append(self.label(&buffer));
        name.append("local");
        name.append("");
        return name;
    }

    /// The type BEP 22 uses. It is longer than RFC 6335 allows for a
    /// registered name, which resolvers do not mind.
    fn serviceName(service: Service) Name {
        var name: Name = .{};
        name.append("_bittorrent-tracker");
        name.append(if (service == .tcp) "_tcp" else "_udp");
        name.append("local");
        name.append("");
        return name;
    }

    fn instanceName(self: *const Responder, service: Service) Name {
        var buffer: [max_name + 12]u8 = undefined;
        var name: Name = .{};
        name.append(self.label(&buffer));
        const parent = serviceName(service);
        @memcpy(name.bytes[name.len..][0..parent.len], parent.slice());
        name.len += parent.len;
        return name;
    }

    fn enumerationName() Name {
        var name: Name = .{};
        for ([_][]const u8{ "_services", "_dns-sd", "_udp", "local", "" }) |part| name.append(part);
        return name;
    }

    /// How many resource records `record` stands for on this link.
    fn entryCount(_: *const Responder, link: *const Link, record: Record) usize {
        return switch (record) {
            .host_aaaa => link.info.addresses_len,
            .host_a => @intFromBool(link.info.ipv4 != null),
            else => 1,
        };
    }

    fn entry(self: *const Responder, link: *const Link, record: Record, i: usize) Resource {
        var result: Resource = .{ .name = undefined, .type = undefined, .ttl = record.ttl() };
        switch (record) {
            .host_aaaa => {
                result.name = self.hostName();
                result.type = type_aaaa;
                result.set(&.{&link.info.addresses[i]});
            },
            .host_a => {
                result.name = self.hostName();
                result.type = type_a;
                result.set(&.{&link.info.ipv4.?});
            },
            .host_nsec => {
                result.name = self.hostName();
                result.type = type_nsec;
                // Types that exist: A (bit 1) and AAAA (bit 28). The bitmap
                // ends with its last byte that is not zero.
                const a: u8 = if (link.info.ipv4 != null) 0x40 else 0;
                const bitmap = [_]u8{ 0, 4, a, 0, 0, 0x08 };
                const only_a = [_]u8{ 0, 1, a };
                result.set(&.{ result.name.slice(), if (link.info.addresses_len != 0) &bitmap else &only_a });
            },
            .tcp_srv, .udp_srv => {
                const tcp = record == .tcp_srv;
                result.name = self.instanceName(if (tcp) .tcp else .udp);
                result.type = type_srv;
                var fixed: [6]u8 = @splat(0); // priority, weight, port
                std.mem.writeInt(u16, fixed[4..6], if (tcp) self.options.tcp_port else self.options.udp_port, .big);
                const host = self.hostName();
                result.set(&.{ &fixed, host.slice() });
            },
            .tcp_txt, .udp_txt => {
                const tcp = record == .tcp_txt;
                result.name = self.instanceName(if (tcp) .tcp else .udp);
                result.type = type_txt;
                const scheme = if (!tcp) "\x0ascheme=udp" else if (self.options.https) "\x0cscheme=https" else "\x0bscheme=http";
                result.set(&.{ "\x09txtvers=1\x0epath=/announce", scheme });
            },
            .tcp_ptr, .udp_ptr, .tcp_type, .udp_type => {
                const service: Service = if (record == .tcp_ptr or record == .tcp_type) .tcp else .udp;
                const instance = record == .tcp_ptr or record == .udp_ptr;
                result.name = if (instance) serviceName(service) else enumerationName();
                result.type = type_ptr;
                const target = if (instance) self.instanceName(service) else serviceName(service);
                result.set(&.{target.slice()});
            },
        }
        return result;
    }

    // ---------------------------------------------------------------- packets

    const Style = enum { normal, legacy, goodbye };
    const Echo = struct { id: u16, count: u16, bytes: []const u8 };

    fn multicast(self: *Responder, link: *Link, now: i64, records: Records, buffer: *[max_packet]u8) Outgoing {
        var iterator = records.iterator();
        while (iterator.next()) |record| link.multicast_at.set(record, now);
        return .{ .link = link.info.index, .bytes = self.reply(link, null, records, .normal, buffer) };
    }

    /// Records a resolver will ask for next.
    fn related(link: *const Link, answers: Records) Records {
        // The other kind of address, or that there is none.
        const address: Record = if (link.info.ipv4 != null and link.info.addresses_len != 0) .host_a else .host_nsec;
        var result: Records = .empty;
        if (answers.contains(.tcp_ptr)) result.setUnion(.initMany(&.{ .tcp_srv, .tcp_txt, .host_aaaa, address }));
        if (answers.contains(.udp_ptr)) result.setUnion(.initMany(&.{ .udp_srv, .udp_txt, .host_aaaa, address }));
        if (answers.contains(.tcp_srv) or answers.contains(.udp_srv) or answers.contains(.host_a) or answers.contains(.host_nsec))
            result.setUnion(.initMany(&.{ .host_aaaa, address }));
        if (answers.contains(.host_aaaa)) result.insert(address);
        if (link.info.ipv4 != null and result.contains(.host_nsec)) result.insert(.host_a);
        return result.differenceWith(answers);
    }

    fn reply(self: *const Responder, link: *const Link, echo: ?Echo, answers: Records, style: Style, buffer: *[max_packet]u8) []const u8 {
        var writer: Writer = .fixed(buffer);
        writer.splatByteAll(0, 12) catch unreachable;
        if (echo) |value| writer.writeAll(value.bytes) catch unreachable;
        const answer_count = self.writeRecords(&writer, link, answers, style, false);
        const additional = if (style == .goodbye) Records.empty else related(link, answers);
        const additional_count = self.writeRecords(&writer, link, additional, style, false);
        const counts = [6]u16{
            if (echo) |value| value.id else 0,    flag_response,
            if (echo) |value| value.count else 0, answer_count,
            0,                                    additional_count,
        };
        for (counts, 0..) |value, i| std.mem.writeInt(u16, buffer[i * 2 ..][0..2], value, .big);
        return writer.buffered();
    }

    fn probe(self: *const Responder, link: *const Link, buffer: *[max_packet]u8) []const u8 {
        var writer = self.inquiry(buffer);
        std.mem.writeInt(u16, buffer[8..10], self.writeRecords(&writer, link, probed, .normal, true), .big);
        return writer.buffered();
    }

    /// Asks who has the current name.
    fn inquiry(self: *const Responder, buffer: *[max_packet]u8) Writer {
        var writer: Writer = .fixed(buffer);
        writer.splatByteAll(0, 12) catch unreachable;
        // Not asking for unicast replies: they reach only one of the programs
        // that share port 5353 (section 15.1).
        const names = [_]Name{ self.hostName(), self.instanceName(.tcp), self.instanceName(.udp) };
        for (names) |name| {
            writer.writeAll(name.slice()) catch unreachable;
            writer.writeInt(u16, type_any, .big) catch unreachable;
            writer.writeInt(u16, class_in, .big) catch unreachable;
        }
        std.mem.writeInt(u16, buffer[4..6], names.len, .big);
        return writer;
    }

    /// Returns how many records were written. One that does not fit is left
    /// out, which the size test shows does not happen.
    fn writeRecords(self: *const Responder, writer: *Writer, link: *const Link, records: Records, style: Style, proposal: bool) u16 {
        var written: u16 = 0;
        var iterator = records.iterator();
        while (iterator.next()) |record| for (0..self.entryCount(link, record)) |i| {
            const resource = self.entry(link, record, i);
            if (writer.unusedCapacityLen() < resource.name.len + 10 + resource.data_len) return written;
            const flush = style != .legacy and !proposal and !record.shared();
            writer.writeAll(resource.name.slice()) catch unreachable;
            writer.writeInt(u16, resource.type, .big) catch unreachable;
            writer.writeInt(u16, if (flush) class_in | class_flag else class_in, .big) catch unreachable;
            writer.writeInt(u32, switch (style) {
                .normal => resource.ttl,
                .legacy => legacy_ttl,
                .goodbye => 0,
            }, .big) catch unreachable;
            writer.writeInt(u16, @intCast(resource.data_len), .big) catch unreachable;
            writer.writeAll(resource.bytes()) catch unreachable;
            written += 1;
        };
        return written;
    }
};

/// Whether this build can run the responder. Windows answers for
/// `<computer name>.local` itself.
pub const supported = builtin.os.tag == .linux;

/// UDP port 5353 over IPv6, shared with any other responder on this host.
pub const Socket = struct {
    const linux = std.os.linux;
    const ipv6 = linux.IPPROTO.IPV6;

    fd: std.posix.fd_t,

    pub const Incoming = struct { link: u32, source: Source, bytes: []const u8 };

    pub fn open() !Socket {
        const rc = linux.socket(linux.AF.INET6, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, linux.IPPROTO.UDP);
        if (linux.errno(rc) != .SUCCESS) return error.SocketFailed;
        const self: Socket = .{ .fd = @intCast(rc) };
        errdefer self.close();
        try self.set(linux.SOL.SOCKET, linux.SO.REUSEADDR, 1);
        try self.set(ipv6, linux.IPV6.V6ONLY, 1);
        try self.set(ipv6, linux.IPV6.MULTICAST_HOPS, 255);
        try self.set(ipv6, linux.IPV6.UNICAST_HOPS, 255);
        // Other programs on this host should hear us too.
        try self.set(ipv6, linux.IPV6.MULTICAST_LOOP, 1);
        // Only the groups joined here, not those of every program.
        try self.set(ipv6, 29, 0); // IPV6_MULTICAST_ALL
        try self.set(ipv6, linux.IPV6.RECVPKTINFO, 1);
        const address: linux.sockaddr.in6 = .{
            .port = std.mem.nativeToBig(u16, port),
            .flowinfo = 0,
            .addr = @splat(0),
            .scope_id = 0,
        };
        return switch (linux.errno(linux.bind(self.fd, @ptrCast(&address), @sizeOf(linux.sockaddr.in6)))) {
            .SUCCESS => self,
            .ADDRINUSE => error.AddressInUse,
            else => error.BindFailed,
        };
    }

    pub fn close(self: Socket) void {
        _ = linux.close(self.fd);
    }

    fn set(self: Socket, level: i32, option: u32, value: c_int) !void {
        try std.posix.setsockopt(self.fd, level, option, std.mem.asBytes(&value));
    }

    /// Joining twice is harmless. Leaving is not needed: a removed interface
    /// takes its membership along, and packets from a link that is no longer
    /// served are ignored.
    pub fn join(self: Socket, link: u32) !void {
        const request = extern struct { group: [16]u8, interface: c_uint }{ .group = group, .interface = link };
        const rc = linux.setsockopt(self.fd, ipv6, linux.IPV6.ADD_MEMBERSHIP, std.mem.asBytes(&request), @sizeOf(@TypeOf(request)));
        switch (linux.errno(rc)) {
            .SUCCESS, .ADDRINUSE => {},
            else => return error.JoinFailed,
        }
    }

    /// Waits up to `milliseconds` for a packet to the group. Any other packet
    /// is error.NotForGroup: one sent to this host directly may come from off
    /// the link.
    pub fn receive(self: Socket, buffer: []u8, milliseconds: i32) !?Incoming {
        var descriptor = [1]std.posix.pollfd{.{ .fd = self.fd, .events = std.posix.POLL.IN, .revents = 0 }};
        if (try std.posix.poll(&descriptor, milliseconds) == 0) return null;
        var source: linux.sockaddr.in6 = undefined;
        var control: listener.PacketInfo = undefined;
        var vector: [1]std.posix.iovec = .{.{ .base = buffer.ptr, .len = buffer.len }};
        var message: linux.msghdr = .{
            .name = @ptrCast(&source),
            .namelen = @sizeOf(linux.sockaddr.in6),
            .iov = &vector,
            .iovlen = 1,
            .control = &control,
            .controllen = @sizeOf(listener.PacketInfo),
            .flags = 0,
        };
        const rc = linux.recvmsg(self.fd, &message, linux.MSG.DONTWAIT);
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .AGAIN, .INTR => return null,
            else => return error.ReceiveFailed,
        }
        if (message.namelen < @sizeOf(linux.sockaddr.in6) or message.flags & linux.MSG.TRUNC != 0) return error.NotForGroup;
        const to = control.destination(message.controllen) orelse return error.NotForGroup;
        if (!std.mem.eql(u8, &to, &group)) return error.NotForGroup;
        return .{
            .link = control.interface,
            .source = .{ .address = source.addr, .port = std.mem.bigToNative(u16, source.port) },
            .bytes = buffer[0..rc],
        };
    }

    pub fn send(self: Socket, outgoing: Outgoing) !void {
        const to: Source = outgoing.to orelse .{ .address = group, .port = port };
        const address: linux.sockaddr.in6 = .{
            .port = std.mem.nativeToBig(u16, to.port),
            .flowinfo = 0,
            .addr = to.address,
            .scope_id = outgoing.link,
        };
        const rc = linux.sendto(
            self.fd,
            outgoing.bytes.ptr,
            outgoing.bytes.len,
            linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL,
            @ptrCast(&address),
            @sizeOf(linux.sockaddr.in6),
        );
        if (linux.errno(rc) != .SUCCESS) return error.SendFailed;
    }
};

// ------------------------------------------------------------------- tests

const testing = std.testing;
const querier: Source = .{ .address = testAddress(0xfe, 0x80, 9), .port = port };
const test_options: Options = .{ .name = "zopentracker", .tcp_port = 6969, .udp_port = 6970, .https = false };

fn testAddress(first: u8, second: u8, last: u8) [16]u8 {
    var address: [16]u8 = @splat(0);
    address[0] = first;
    address[1] = second;
    address[15] = last;
    return address;
}

fn testLink(index: u32, last: u8) LinkInfo {
    var info: LinkInfo = .{ .index = index, .addresses_len = 2 };
    info.addresses[0] = testAddress(0xfd, 0, last);
    info.addresses[1] = testAddress(0x20, 1, last);
    return info;
}

const Decoded = struct {
    header: [6]u16,
    questions: usize = 0,
    resources: [24]Resource = undefined,
    len: usize = 0,

    fn init(packet: []const u8) !Decoded {
        var parser: Parser = .{ .packet = packet };
        var self: Decoded = .{ .header = undefined };
        for (&self.header) |*value| value.* = try parser.int(u16);
        for (0..self.header[2]) |_| _ = try parser.question();
        self.questions = self.header[2];
        for (0..@as(usize, self.header[3]) + self.header[4] + self.header[5]) |_| {
            self.resources[self.len] = try parser.resource();
            self.len += 1;
        }
        try testing.expectEqual(packet.len, parser.position);
        return self;
    }

    fn has(self: *const Decoded, kind: u16) usize {
        var found: usize = 0;
        for (self.resources[0..self.len]) |resource| found += @intFromBool(resource.type == kind);
        return found;
    }
};

const TestQuestion = struct { name: Name, type: u16, unicast: bool = false };

fn testQuery(buffer: []u8, id: u16, flags: u16, questions: []const TestQuestion, known: []const Resource, authorities: []const Resource) []const u8 {
    var writer: Writer = .fixed(buffer);
    for ([_]u16{ id, flags, @intCast(questions.len), @intCast(known.len), @intCast(authorities.len), 0 }) |value|
        writer.writeInt(u16, value, .big) catch unreachable;
    for (questions) |question| {
        writer.writeAll(question.name.slice()) catch unreachable;
        writer.writeInt(u16, question.type, .big) catch unreachable;
        writer.writeInt(u16, if (question.unicast) class_in | class_flag else class_in, .big) catch unreachable;
    }
    for ([_][]const Resource{ known, authorities }) |list| for (list) |resource| {
        writer.writeAll(resource.name.slice()) catch unreachable;
        writer.writeInt(u16, resource.type, .big) catch unreachable;
        writer.writeInt(u16, resource.class, .big) catch unreachable;
        writer.writeInt(u32, resource.ttl, .big) catch unreachable;
        writer.writeInt(u16, @intCast(resource.data_len), .big) catch unreachable;
        writer.writeAll(resource.bytes()) catch unreachable;
    };
    return writer.buffered();
}

/// A responder that has claimed its name on link 2, at time 10,000.
fn testRunning() !Responder {
    var responder: Responder = .init(test_options, 1);
    const info = testLink(2, 1);
    responder.setLinks(0, &.{info}, info.addresses[0..2]);
    var buffer: [max_packet]u8 = undefined;
    var now: i64 = 0;
    while (now < 10_000) : (now += 10) while (responder.poll(now, &buffer)) |_| {};
    try testing.expect(responder.claimed() and responder.links[0].state == .running);
    return responder;
}

test "mDNS: three probes, then two announcements a second apart" {
    var responder: Responder = .init(test_options, 7);
    const info = testLink(2, 1);
    responder.setLinks(0, &.{info}, &.{});
    var buffer: [max_packet]u8 = undefined;
    var times: [8]i64 = undefined;
    var count: usize = 0;
    var now: i64 = 0;
    while (now < 60_000) : (now += 1) while (responder.poll(now, &buffer)) |out| {
        const packet = try Decoded.init(out.bytes);
        try testing.expect(out.to == null and out.link == 2);
        if (count < 3) {
            try testing.expect(!responder.claimed());
            try testing.expectEqual(@as(u16, 0), packet.header[1]);
            try testing.expectEqual(@as(usize, 3), packet.questions);
            try testing.expectEqual(@as(u16, 6), packet.header[4]);
            for (packet.resources[0..packet.len]) |resource| try testing.expectEqual(@as(u16, class_in), resource.class);
        } else {
            try testing.expectEqual(@as(u16, flag_response), packet.header[1]);
            try testing.expectEqual(@as(usize, 2), packet.has(type_aaaa));
            try testing.expectEqual(@as(usize, 4), packet.has(type_ptr));
            for (packet.resources[0..packet.len]) |resource|
                try testing.expectEqual(resource.type != type_ptr, resource.class & class_flag != 0);
        }
        times[count] = now;
        count += 1;
    };
    // Nothing is sent without a reason afterwards.
    try testing.expectEqual(@as(usize, 5), count);
    try testing.expectEqual(@as(?i64, null), responder.deadline());
    try testing.expect(times[0] <= 250);
    try testing.expectEqualSlices(i64, &.{ 250, 250, 250, 1000 }, &.{ times[1] - times[0], times[2] - times[1], times[3] - times[2], times[4] - times[3] });

    // A changed address is announced; a removed link is forgotten.
    responder.setLinks(60_000, &.{testLink(2, 5)}, &.{});
    const out = responder.poll(60_000, &buffer) orelse return error.NotAnnounced;
    try testing.expectEqual(@as(usize, 2), (try Decoded.init(out.bytes)).has(type_aaaa));
    responder.setLinks(60_001, &.{}, &.{});
    try testing.expect(responder.poll(99_999, &buffer) == null and !responder.claimed());
}

test "mDNS: queries get the right records at the right time" {
    var responder = try testRunning();
    var packet: [max_packet]u8 = undefined;
    var buffer: [max_packet]u8 = undefined;
    const host = responder.hostName();
    const link = &responder.links[0];

    // A unique record is answered at once, with the missing family as NSEC.
    var query = testQuery(&packet, 0, 0, &.{.{ .name = host, .type = type_aaaa }}, &.{}, &.{});
    try testing.expect(responder.receive(20_000, 2, querier, query, &buffer) == null);
    var answer = try Decoded.init((responder.poll(20_000, &buffer) orelse return error.NoAnswer).bytes);
    try testing.expectEqual(@as(u16, 2), answer.header[3]);
    try testing.expectEqual(@as(usize, 2), answer.has(type_aaaa));
    try testing.expectEqual(@as(usize, 1), answer.has(type_nsec));
    // The same again within a second waits for the second to pass.
    _ = responder.receive(20_100, 2, querier, query, &buffer);
    try testing.expect(responder.poll(20_100, &buffer) == null);
    try testing.expectEqual(@as(?i64, 21_000), responder.deadline());
    try testing.expect(responder.poll(21_000, &buffer) != null);
    try testing.expect(responder.poll(21_000, &buffer) == null);

    // A does not exist: say so. Other links and other names get nothing.
    query = testQuery(&packet, 0, 0, &.{.{ .name = host, .type = type_a }}, &.{}, &.{});
    _ = responder.receive(30_000, 2, querier, query, &buffer);
    answer = try Decoded.init((responder.poll(30_000, &buffer) orelse return error.NoAnswer).bytes);
    try testing.expectEqual(@as(u16, type_nsec), answer.resources[0].type);
    _ = responder.receive(30_000, 3, querier, query, &buffer);
    var other: Name = .{};
    for ([_][]const u8{ "printer", "local", "" }) |part| other.append(part);
    _ = responder.receive(30_000, 2, querier, testQuery(&packet, 0, 0, &.{.{ .name = other, .type = type_any }}, &.{}, &.{}), &buffer);
    try testing.expectEqual(@as(?i64, null), responder.deadline());

    // Browsing is a shared question: a random delay, then everything needed.
    query = testQuery(&packet, 0, 0, &.{.{ .name = Responder.serviceName(.udp), .type = type_ptr }}, &.{}, &.{});
    _ = responder.receive(40_000, 2, querier, query, &buffer);
    const due = responder.deadline().?;
    try testing.expect(due >= 40_020 and due <= 40_120);
    answer = try Decoded.init((responder.poll(due, &buffer) orelse return error.NoAnswer).bytes);
    try testing.expect(answer.has(type_ptr) == 1 and answer.has(type_srv) == 1 and answer.has(type_txt) == 1 and answer.has(type_aaaa) == 2);

    // Known answers, here and in a following packet, cancel the reply.
    var known = responder.entry(link, .udp_ptr, 0);
    query = testQuery(&packet, 0, 0, &.{.{ .name = Responder.serviceName(.udp), .type = type_ptr }}, &.{known}, &.{});
    _ = responder.receive(50_000, 2, querier, query, &buffer);
    try testing.expectEqual(@as(?i64, null), responder.deadline());
    known.ttl = other_ttl / 2 - 1; // about to expire: refresh it
    query = testQuery(&packet, 0, 0, &.{.{ .name = Responder.serviceName(.udp), .type = type_ptr }}, &.{known}, &.{});
    _ = responder.receive(50_000, 2, querier, query, &buffer);
    try testing.expect(responder.poll(responder.deadline().?, &buffer) != null);
    known.ttl = other_ttl;
    query = testQuery(&packet, 0, flag_truncated, &.{.{ .name = Responder.serviceName(.udp), .type = type_ptr }}, &.{}, &.{});
    _ = responder.receive(60_000, 2, querier, query, &buffer);
    try testing.expect(responder.deadline().? >= 60_400);
    _ = responder.receive(60_010, 2, querier, testQuery(&packet, 0, 0, &.{}, &.{known}, &.{}), &buffer);
    try testing.expectEqual(@as(?i64, null), responder.deadline());
}

test "mDNS: unicast replies, ordinary DNS clients and their limits" {
    var responder = try testRunning();
    var packet: [max_packet]u8 = undefined;
    var buffer: [max_packet]u8 = undefined;
    const host = responder.hostName();
    const query = testQuery(&packet, 77, 0, &.{.{ .name = host, .type = type_aaaa, .unicast = true }}, &.{}, &.{});
    // Announced moments ago: reply to the querier alone.
    var out = responder.receive(10_000, 2, querier, query, &buffer) orelse return error.NoAnswer;
    try testing.expectEqual(querier, out.to.?);
    try testing.expectEqual(@as(u16, 0), (try Decoded.init(out.bytes)).header[0]);
    // Long ago: refresh every cache.
    try testing.expect(responder.receive(200_000, 2, querier, query, &buffer) == null);
    try testing.expect((responder.poll(200_000, &buffer) orelse return error.NoAnswer).to == null);

    const client: Source = .{ .address = querier.address, .port = 40_000 };
    out = responder.receive(300_000, 2, client, query, &buffer) orelse return error.NoAnswer;
    try testing.expectEqual(client, out.to.?);
    const answer = try Decoded.init(out.bytes);
    try testing.expectEqual(@as(u16, 77), answer.header[0]);
    try testing.expectEqual(@as(usize, 1), answer.questions);
    for (answer.resources[0..answer.len]) |resource| {
        try testing.expect(resource.ttl <= legacy_ttl);
        try testing.expectEqual(@as(u16, class_in), resource.class);
    }
    const stranger: Source = .{ .address = testAddress(0x20, 2, 1), .port = 40_000 };
    try testing.expect(responder.receive(300_000, 2, stranger, query, &buffer) == null);
    var sent: usize = 1;
    for (0..500) |_| sent += @intFromBool(responder.receive(300_500, 2, client, query, &buffer) != null);
    try testing.expectEqual(@as(usize, unicast_replies_per_second), sent);
}

test "mDNS: conflicts move to the next name, our own addresses do not" {
    var responder = try testRunning();
    var packet: [max_packet]u8 = undefined;
    var buffer: [max_packet]u8 = undefined;
    const link = &responder.links[0];
    const ours = responder.entry(link, .host_aaaa, 0);
    _ = responder.receive(20_000, 2, querier, testQuery(&packet, 0, flag_response, &.{}, &.{ours}, &.{}), &buffer);
    try testing.expect(link.state == .running);

    var theirs = ours;
    theirs.data[15] = 99;
    const clash = testQuery(&packet, 0, flag_response, &.{}, &.{theirs}, &.{});
    // A claimed name is checked again before it is given up.
    _ = responder.receive(20_000, 2, querier, clash, &buffer);
    try testing.expect(link.state == .probing and responder.suffix == 0);
    _ = responder.receive(20_300, 2, querier, clash, &buffer);
    try testing.expectEqual(@as(u32, 1), responder.suffix);
    var label_buffer: [max_name + 12]u8 = undefined;
    try testing.expectEqualStrings("zopentracker-2", responder.label(&label_buffer));
    // The old name no longer concerns us.
    _ = responder.receive(20_400, 2, querier, clash, &buffer);
    try testing.expectEqual(@as(u32, 1), responder.suffix);

    // Another tracker on this host: same addresses, another port.
    var second = try testRunning();
    var service = second.entry(&second.links[0], .tcp_srv, 0);
    service.data[5] +%= 1;
    for (0..2) |i| _ = second.receive(20_000 + @as(i64, @intCast(i)) * 300, 2, querier, testQuery(&packet, 0, flag_response, &.{}, &.{service}, &.{}), &buffer);
    try testing.expectEqual(@as(u32, 1), second.suffix);
}

/// Sends what is due, answering as `neighbour` would, until `end`.
fn testRun(responder: *Responder, from: i64, end: i64, neighbour: ?*Responder) usize {
    var buffer: [max_packet]u8 = undefined;
    var reply_buffer: [max_packet]u8 = undefined;
    var sent: usize = 0;
    var now = from;
    while (now < end) : (now += 10) {
        while (responder.poll(now, &buffer)) |out| {
            sent += 1;
            if (neighbour) |other| _ = other.receive(now, 2, querier, out.bytes, &reply_buffer);
        }
        if (neighbour) |other| while (other.poll(now, &buffer)) |out| {
            _ = responder.receive(now, 2, querier, out.bytes, &reply_buffer);
        };
    }
    return sent;
}

test "mDNS: back to the wanted name once nobody else has it" {
    var owner = try testRunning();
    const theirs: LinkInfo = testLink(2, 9);
    owner.links[0].info = theirs;
    owner.setLinks(10_000, &.{theirs}, theirs.addresses[0..2]);
    _ = testRun(&owner, 10_000, 13_000, null);

    var responder = try testRunning();
    responder.setLinks(10_000, &.{ responder.links[0].info, testLink(3, 1) }, responder.links[0].info.addresses[0..2]);
    responder.suffix = 1;
    responder.return_at = 20_000;
    // The owner answers, so the replacement stays, and stays announced.
    _ = testRun(&responder, 13_000, 19_990, &owner);
    try testing.expect(testRun(&responder, 19_990, 30_000, &owner) <= 2);
    try testing.expectEqual(@as(u32, 1), responder.suffix);
    try testing.expect(responder.settled());
    try testing.expect(responder.return_at >= 20_000 + return_after);
    const next = responder.return_at;
    // Nothing is asked before that.
    try testing.expectEqual(@as(usize, 0), testRun(&responder, 30_000, next, null));
    // The owner is gone: three rounds of questions, a goodbye for the old
    // name, three probes and two announcements, on both links.
    try testing.expectEqual(@as(usize, 2 * (3 + 1 + 3 + 2)), testRun(&responder, next, next + 10_000, null));
    try testing.expectEqual(@as(u32, 0), responder.suffix);
    try testing.expect(responder.settled());
    try testing.expectEqual(@as(?i64, null), responder.deadline());
}

test "mDNS: the pause after many conflicts ends with them" {
    var responder = try testRunning();
    const link = &responder.links[0];
    link.state = .probing;
    for (0..16) |i| responder.conflict(link, 20_000 + @as(i64, @intCast(i)));
    try testing.expectEqual(@as(i64, 20_015 + 5000), link.next);
    // The attacker keeps going: so does the pause.
    responder.conflict(link, 25_100);
    try testing.expectEqual(@as(i64, 25_100 + 5000), link.next);
    responder.conflict(link, 25_100 + conflict_memory + 1);
    try testing.expect(link.next <= 25_100 + conflict_memory + 1 + 250);
}

test "mDNS: with IPv4 only, the records do not promise an IPv6 address" {
    var responder: Responder = .init(test_options, 1);
    responder.setLinks(0, &.{.{ .index = 2, .ipv4 = .{ 10, 0, 0, 1 } }}, &.{});
    _ = testRun(&responder, 0, 10_000, null);
    var packet: [max_packet]u8 = undefined;
    var buffer: [max_packet]u8 = undefined;
    const host = responder.hostName();
    for ([_]u16{ type_aaaa, type_a, type_any }, 1..) |kind, i| {
        const now = @as(i64, @intCast(i)) * 20_000;
        _ = responder.receive(now, 2, querier, testQuery(&packet, 0, 0, &.{.{ .name = host, .type = kind }}, &.{}, &.{}), &buffer);
        const answer = try Decoded.init((responder.poll(now, &buffer) orelse return error.NoAnswer).bytes);
        try testing.expectEqual(@as(u16, 1), answer.header[3]);
        try testing.expectEqual(@as(u16, if (kind == type_aaaa) type_nsec else type_a), answer.resources[0].type);
        try testing.expectEqual(@as(usize, 1), answer.has(type_a));
        for (answer.resources[0..answer.len]) |resource| if (resource.type == type_nsec)
            try testing.expectEqualSlices(u8, &.{ 0, 1, 0x40 }, resource.bytes()[host.len..]);
        try testing.expectEqual(@as(usize, 1), answer.has(type_nsec));
    }
}

test "mDNS: a flood is handled at a limited pace" {
    var pace: Pace = .{};
    var handled: usize = 0;
    var now: i64 = 5;
    while (now < 1005) {
        handled += 1;
        now += pace.count(now);
    }
    try testing.expectEqual(@as(usize, 500), handled);
    // Ordinary traffic never waits.
    for (0..100) |i| try testing.expectEqual(@as(i64, 0), pace.count(2000 + @as(i64, @intCast(i)) * 5));
}

test "mDNS: two hosts probing together settle on one owner" {
    var low: Responder = .init(test_options, 1);
    var high: Responder = .init(test_options, 2);
    low.setLinks(0, &.{testLink(2, 1)}, &.{ testLink(2, 1).addresses[0], testLink(2, 1).addresses[1] });
    high.setLinks(0, &.{testLink(2, 2)}, &.{ testLink(2, 2).addresses[0], testLink(2, 2).addresses[1] });
    const hosts = [_]*Responder{ &low, &high };
    var now: i64 = 0;
    while (now < 20_000) : (now += 1) for (hosts, 0..) |host, i| {
        var buffer: [max_packet]u8 = undefined;
        var reply_buffer: [max_packet]u8 = undefined;
        while (host.poll(now, &buffer)) |out| {
            // Multicast comes back to the sender as well.
            for (hosts) |receiver| _ = receiver.receive(now, 2, .{
                .address = testAddress(0xfe, 0x80, @intCast(i + 1)),
                .port = port,
            }, out.bytes, &reply_buffer);
        }
    };
    try testing.expect(low.claimed() and high.claimed());
    try testing.expectEqual(@as(u32, 1), low.suffix + high.suffix);
}

test "mDNS: the longest name fits one packet, and a goodbye withdraws it" {
    var options = test_options;
    options.name = &@as([max_name]u8, @splat('a'));
    options.https = true;
    var responder: Responder = .init(options, 1);
    var info: LinkInfo = .{ .index = 2, .addresses_len = max_addresses, .ipv4 = .{ 10, 0, 0, 1 } };
    for (&info.addresses, 0..) |*address, i| address.* = @splat(@intCast(i + 1));
    responder.setLinks(0, &.{info}, &.{});
    responder.suffix = 99_998;
    responder.return_at = return_after;
    var buffer: [max_packet]u8 = undefined;
    try testing.expectEqual(@as(?Outgoing, null), responder.goodbye(0, &buffer));
    var announced: usize = 0;
    var now: i64 = 0;
    while (now < 5000) : (now += 10) while (responder.poll(now, &buffer)) |out| {
        const packet = try Decoded.init(out.bytes);
        if (packet.header[1] != flag_response) continue;
        try testing.expectEqual(@as(usize, max_addresses + 2 + 8), packet.len);
        announced += 1;
    };
    try testing.expectEqual(@as(usize, 2), announced);
    const packet = try Decoded.init(responder.goodbye(0, &buffer).?.bytes);
    try testing.expectEqual(@as(usize, max_addresses + 1 + 8), packet.len);
    for (packet.resources[0..packet.len]) |resource| try testing.expectEqual(@as(u32, 0), resource.ttl);
}

test "mDNS: names cannot loop, overflow or run past the packet" {
    var long: [257]u8 = @splat('a');
    for (0..4) |i| long[i * 64] = 63;
    long[256] = 0;
    const bad = [_][]const u8{
        &.{},
        &.{5},
        &.{ 3, 'a', 'b' },
        &.{0xc0},
        &.{ 0xc0, 0 }, // itself
        &.{ 1, 'a', 0xc0, 0 }, // backwards, round and round
        &.{ 0xc0, 4, 0, 0, 0 }, // forwards
        &.{0x40},
        &long,
    };
    for (bad) |bytes| {
        var parser: Parser = .{ .packet = bytes };
        try testing.expectError(error.Malformed, parser.name());
    }
    var parser: Parser = .{ .packet = &.{ 1, 'a', 0, 1, 'B', 0xc0, 0, 9 }, .position = 3 };
    const name = try parser.name();
    try testing.expectEqualStrings("\x01b\x01a\x00", name.slice());
    try testing.expectEqual(@as(usize, 7), parser.position);
}

test "mDNS: hostile packets are ignored" {
    var prng: std.Random.DefaultPrng = .init(0x5353);
    const random = prng.random();
    var responder = try testRunning();
    var seed_buffer: [4][max_packet]u8 = undefined;
    var buffer: [max_packet]u8 = undefined;
    const link = &responder.links[0];
    const host = responder.hostName();
    var theirs = responder.entry(link, .tcp_srv, 0);
    theirs.data[5] +%= 1;
    const seeds = [_][]const u8{
        testQuery(&seed_buffer[0], 1, 0, &.{ .{ .name = host, .type = type_any, .unicast = true }, .{ .name = Responder.enumerationName(), .type = type_ptr } }, &.{responder.entry(link, .udp_ptr, 0)}, &.{}),
        testQuery(&seed_buffer[1], 1, 0, &.{.{ .name = host, .type = type_any }}, &.{}, &.{ theirs, responder.entry(link, .host_aaaa, 1) }),
        testQuery(&seed_buffer[2], 0, flag_response, &.{}, &.{theirs}, &.{}),
        responder.reply(link, null, everything, .normal, &seed_buffer[3]),
    };
    var now: i64 = 10_000;
    for (0..60_000) |_| {
        var packet: [max_packet]u8 = undefined;
        const seed = seeds[random.uintLessThan(usize, seeds.len)];
        @memcpy(packet[0..seed.len], seed);
        for (0..random.uintLessThan(usize, 6)) |_| packet[random.uintLessThan(usize, seed.len)] = switch (random.uintLessThan(u8, 4)) {
            0 => 0xc0,
            1 => 0xff,
            else => random.int(u8),
        };
        const length = if (random.boolean()) seed.len else random.uintAtMost(usize, seed.len);
        const source: Source = .{ .address = querier.address, .port = if (random.boolean()) port else 1000 };
        if (responder.receive(now, 2, source, packet[0..length], &buffer)) |out| _ = try Decoded.init(out.bytes);
        while (responder.poll(now, &buffer)) |out| _ = try Decoded.init(out.bytes);
        now += random.uintLessThan(u8, 40);
    }
    // Still alive, and it settles once the noise stops.
    for (0..2000) |_| {
        now += 10;
        while (responder.poll(now, &buffer)) |_| {}
    }
    try testing.expect(responder.claimed());
}
