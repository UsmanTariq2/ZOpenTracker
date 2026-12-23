//! Which addresses are near each other: the same link, the same site, or
//! neither. Peer selection uses it to prefer nearby peers and to decide who
//! may see a unique local address (docs/local-networks.md).
//!
//! A `Table` holds the known prefixes: `local_network.sites` plus the
//! prefixes of the tracker's own interfaces. A `View` is
//! that table as seen by one requester, built once per announce.
const std = @import("std");
const types = @import("../types.zig");

pub const max_sites = 16;
pub const max_configured = 64;
pub const max_detected = 64;

pub const Distance = enum(u2) { elsewhere, site, link };

/// An address prefix over IPv6; IPv4 uses its mapped form (::ffff:0:0/96).
pub const Prefix = struct {
    value: u128,
    mask: u128,

    pub fn init(address: types.IpAddress, length: u8) Prefix {
        const bits: u8 = if (address == .v4) length + 96 else length;
        const mask: u128 = if (bits == 0) 0 else @as(u128, std.math.maxInt(u128)) << @intCast(128 - bits);
        return .{ .value = number(address) & mask, .mask = mask };
    }

    pub fn contains(self: Prefix, value: u128) bool {
        return (value ^ self.value) & self.mask == 0;
    }

    fn overlaps(a: Prefix, b: Prefix) bool {
        return (a.value ^ b.value) & a.mask & b.mask == 0;
    }

    /// "fd12:3456:789a::/48" or "10.0.0.0/8". Refuses prefixes that are no
    /// part of a site: too wide, link-local, loopback or multicast.
    pub fn parse(text: []const u8) !Prefix {
        const slash = std.mem.findScalar(u8, text, '/') orelse return error.InvalidPrefix;
        const length = std.fmt.parseInt(u8, text[slash + 1 ..], 10) catch return error.InvalidPrefix;
        const parsed = std.Io.net.IpAddress.parse(text[0..slash], 0) catch return error.InvalidPrefix;
        const address: types.IpAddress = switch (parsed) {
            .ip4 => |ip4| .{ .v4 = ip4.bytes },
            .ip6 => |ip6| .{ .v6 = ip6.bytes },
        };
        const valid = switch (address) {
            .v4 => length >= 8 and length <= 32,
            .v6 => length >= 16 and length <= 64,
        };
        if (!valid or !address.scope().publishable()) return error.InvalidPrefix;
        const prefix = init(address, length);
        // Host bits are more likely a typing mistake than an intention.
        if (prefix.value != number(address)) return error.InvalidPrefix;
        return prefix;
    }
};

fn number(address: types.IpAddress) u128 {
    return switch (address) {
        .v4 => |bytes| 0xffff_0000_0000 | @as(u128, std.mem.readInt(u32, &bytes, .big)),
        .v6 => |bytes| std.mem.readInt(u128, &bytes, .big),
    };
}

/// A prefix on one of the tracker's interfaces.
pub const OnLink = struct { prefix: Prefix, interface: u32 };

pub const Table = struct {
    const Entry = struct {
        prefix: Prefix,
        site: u16,
        /// Interface index, or 0 for a configured prefix.
        link: u32,
    };

    entries: [max_configured + max_detected]Entry = undefined,
    len: usize = 0,

    fn add(self: *Table, entry: Entry) void {
        if (self.len == self.entries.len) return;
        self.entries[self.len] = entry;
        self.len += 1;
    }

    pub fn slice(self: *const Table) []const Entry {
        return self.entries[0..self.len];
    }

    /// The configured sites, as checked by `Config.validate`.
    pub fn init(sites: []const []const []const u8) !Table {
        if (sites.len > max_sites) return error.TooManyPrefixes;
        var self: Table = .{};
        for (sites, 0..) |site, index| for (site) |text| {
            const prefix = try Prefix.parse(text);
            for (self.slice()) |entry| {
                if (entry.site != index and entry.prefix.overlaps(prefix)) return error.SitesOverlap;
            }
            if (self.len == max_configured) return error.TooManyPrefixes;
            self.add(.{ .prefix = prefix, .site = @intCast(index), .link = 0 });
        };
        return self;
    }

    /// Adds the tracker's interfaces. The prefixes on one interface form one
    /// site, which is the configured site if one of them belongs to it.
    /// Interfaces are not joined otherwise: one may face the internet.
    pub fn addDetected(self: *Table, found: []const OnLink) void {
        const configured = self.len;
        for (found, 0..) |item, index| {
            const site: u16 = blk: {
                if (siteOf(self.entries[0..configured], item.prefix.value)) |site| break :blk site;
                for (found) |other| {
                    if (other.interface != item.interface) continue;
                    if (siteOf(self.entries[0..configured], other.prefix.value)) |site| break :blk site;
                }
                for (found, 0..) |other, first| {
                    if (other.interface == item.interface) break :blk @intCast(max_sites + first);
                }
                break :blk @intCast(max_sites + index);
            };
            self.add(.{ .prefix = item.prefix, .site = site, .link = item.interface });
        }
    }

    fn siteOf(entries: []const Entry, value: u128) ?u16 {
        for (entries) |entry| if (entry.prefix.contains(value)) return entry.site;
        return null;
    }

    /// Whether `source` is on this network: in a known prefix, or with an
    /// address that cannot come from the internet.
    pub fn admits(self: *const Table, source: types.IpAddress) bool {
        return switch (source.scope()) {
            .ula, .private, .link_local, .loopback => true,
            .unspecified, .multicast => false,
            .global => siteOf(self.slice(), number(source)) != null,
        };
    }

    pub fn view(self: *const Table, requester: types.IpAddress) View {
        const own = number(requester);
        var result: View = .{
            .table = self,
            .own_link = Prefix.init(requester, if (requester == .v4) 24 else 64),
            .own_site = switch (requester) {
                // Private IPv4 has no site boundary; public IPv4 has no site.
                .v4 => |bytes| Prefix.init(requester, if (requester.scope() != .private) 24 else switch (bytes[0]) {
                    10 => 8,
                    172 => 12,
                    else => 16,
                }),
                .v6 => Prefix.init(requester, 48),
            },
            .site = siteOf(self.slice(), own),
        };
        const site = result.site orelse return result;
        for (self.slice(), 0..) |entry, i| {
            if (entry.site == site) {
                result.members[result.members_len] = @intCast(i);
                result.members_len += 1;
            }
            if (result.link == 0 and entry.link != 0 and entry.prefix.contains(own)) result.link = entry.link;
        }
        return result;
    }
};

/// The table as seen by one requester.
pub const View = struct {
    table: *const Table,
    own_link: Prefix,
    own_site: Prefix,
    site: ?u16,
    /// The tracker's interface that the requester is on, or 0.
    link: u32 = 0,
    /// The table's entries that belong to `site`, looked up once so that
    /// peers are not compared with the prefixes of other sites.
    members: [max_configured + max_detected]u8 = undefined,
    members_len: usize = 0,

    pub fn distance(self: *const View, address: types.IpAddress) Distance {
        const value = number(address);
        if (self.own_link.contains(value)) return .link;
        var result: Distance = if (self.own_site.contains(value)) .site else .elsewhere;
        for (self.members[0..self.members_len]) |i| {
            const entry = &self.table.entries[i];
            if (!entry.prefix.contains(value)) continue;
            if (entry.link != 0 and entry.link == self.link) return .link;
            result = .site;
        }
        return result;
    }

    /// How far away an address is, or null if the requester cannot use it.
    /// `types.IpAddress.canReachScoped`, with sites: a unique local address is
    /// shown to its own site and nobody else.
    pub fn reach(
        self: *const View,
        requester: types.IpAddress,
        requester_scope: types.AddressScope,
        candidate: types.IpAddress,
        candidate_scope: types.AddressScope,
    ) ?Distance {
        if (candidate_scope != .ula and
            !types.IpAddress.canReachScoped(requester, requester_scope, candidate, candidate_scope)) return null;
        const result = self.distance(candidate);
        return if (candidate_scope == .ula and result == .elsewhere) null else result;
    }
};

fn testAddress(text: []const u8) types.IpAddress {
    return switch (std.Io.net.IpAddress.parse(text, 0) catch unreachable) {
        .ip4 => |ip4| .{ .v4 = ip4.bytes },
        .ip6 => |ip6| .{ .v6 = ip6.bytes },
    };
}

fn expectDistance(expected: Distance, table: *const Table, requester: []const u8, candidate: []const u8) !void {
    const view = table.view(testAddress(requester));
    try std.testing.expectEqual(expected, view.distance(testAddress(candidate)));
}

fn expectReach(expected: bool, table: *const Table, requester: []const u8, candidate: []const u8) !void {
    const a = testAddress(requester);
    const b = testAddress(candidate);
    const view = table.view(a);
    try std.testing.expectEqual(expected, view.reach(a, a.scope(), b, b.scope()) != null);
}

test "without configured or detected prefixes: /64 is the link, /48 the site" {
    const table: Table = .{};
    try expectDistance(.link, &table, "2001:db8:1:1::1", "2001:db8:1:1::2");
    try expectDistance(.site, &table, "2001:db8:1:1::1", "2001:db8:1:2::2");
    try expectDistance(.elsewhere, &table, "2001:db8:1:1::1", "2001:db8:2:1::2");
    try expectDistance(.link, &table, "192.168.1.5", "192.168.1.9");
    try expectDistance(.site, &table, "192.168.1.5", "192.168.2.9");
    try expectDistance(.elsewhere, &table, "192.168.1.5", "10.0.0.1");
    try expectDistance(.elsewhere, &table, "198.51.100.1", "198.51.101.1");
    // Reachability is exactly types.IpAddress.canReach.
    const addresses = [_][]const u8{
        "2001:db8:1:1::1", "fd00:1:1:1::1", "fd00:1:1:2::1", "fd00:1:2:1::1", "fe80::1",
        "::1",             "192.168.1.5",   "10.0.0.1",      "198.51.100.1",  "ff02::1",
    };
    for (addresses) |a| for (addresses) |b|
        try expectReach(types.IpAddress.canReach(testAddress(a), testAddress(b)), &table, a, b);
}

test "a configured site joins ULA and GUA prefixes and keeps others out" {
    const table = try Table.init(&.{
        &.{ "fd00:1:1::/48", "fd00:1:2::/48", "2001:db8:a::/48" },
        &.{ "fd00:2:1::/48", "2001:db8:b::/48" },
    });
    // Two /48s of one company, and a GUA requester who may see ULA peers.
    try expectReach(true, &table, "fd00:1:1:1::1", "fd00:1:2:1::1");
    try expectReach(true, &table, "2001:db8:a:1::1", "fd00:1:2:1::1");
    try expectDistance(.site, &table, "2001:db8:a:1::1", "fd00:1:2:1::1");
    // The other site, and the internet.
    try expectReach(false, &table, "2001:db8:b:1::1", "fd00:1:1:1::1");
    try expectReach(false, &table, "fd00:2:1:1::1", "fd00:1:1:1::1");
    try expectReach(false, &table, "2001:db8:c::1", "fd00:1:1:1::1");
    // Private IPv4 keeps its own rule.
    try expectReach(false, &table, "2001:db8:a:1::1", "10.0.0.1");
    try std.testing.expect(table.admits(testAddress("2001:db8:a:9::1")));
    try std.testing.expect(table.admits(testAddress("fd99::1")));
    try std.testing.expect(table.admits(testAddress("192.168.0.1")));
    try std.testing.expect(table.admits(testAddress("fe80::1")));
    try std.testing.expect(!table.admits(testAddress("2001:db8:c::1")));
    try std.testing.expect(!table.admits(testAddress("198.51.100.1")));
}

test "detected interfaces: one link is one site, two links are not joined" {
    const lan_ula: OnLink = .{ .prefix = try .parse("fd00:1:1:1::/64"), .interface = 2 };
    const lan_gua: OnLink = .{ .prefix = try .parse("2001:db8:a:1::/64"), .interface = 2 };
    const wan: OnLink = .{ .prefix = try .parse("2001:db8:f:1::/64"), .interface = 3 };
    var table: Table = .{};
    table.addDetected(&.{ lan_ula, wan, lan_gua });
    try expectReach(true, &table, "2001:db8:a:1::1", "fd00:1:1:1::1");
    try expectDistance(.link, &table, "2001:db8:a:1::1", "fd00:1:1:1::1");
    try expectReach(false, &table, "2001:db8:f:1::1", "fd00:1:1:1::1");
    // Another /64 of the same GUA /48 is nearby, but was not seen on a link
    // with that ULA.
    try expectReach(false, &table, "2001:db8:a:2::1", "fd00:1:1:1::1");

    // A configured prefix on the interface joins its site.
    var joined = try Table.init(&.{&.{ "fd00:1:1::/48", "2001:db8:b::/48" }});
    joined.addDetected(&.{ lan_gua, lan_ula, wan });
    try expectReach(true, &joined, "2001:db8:a:1::1", "fd00:1:1:7::1");
    try expectReach(true, &joined, "2001:db8:b:1::1", "fd00:1:1:1::1");
    try expectReach(false, &joined, "2001:db8:f:1::1", "fd00:1:1:1::1");
}

test "site prefixes: text, bounds and overlap" {
    for ([_][]const u8{
        "fd00::",         "fd00::/8",   "fd00::/65", "fe80::/64", "::1/64",         "ff02::/16",
        "fd00:1:1::1/48", "10.0.0.0/4", "nonsense",  "fd00::/x",  "169.254.0.0/16",
    }) |text| try std.testing.expectError(error.InvalidPrefix, Prefix.parse(text));
    _ = try Prefix.parse("10.0.0.0/8");
    try std.testing.expectError(error.SitesOverlap, Table.init(&.{ &.{"fd00:1::/32"}, &.{"fd00:1:1::/48"} }));
    _ = try Table.init(&.{&.{ "fd00:1::/32", "fd00:1:1::/48" }});
    const full: [max_configured + 1][]const u8 = @splat("fd00:1:1::/48");
    try std.testing.expectError(error.TooManyPrefixes, Table.init(&.{&full}));
    // A full table drops further interfaces.
    var table = try Table.init(&.{full[0..max_configured]});
    const found: [max_detected]OnLink = @splat(.{ .prefix = try .parse("fd00:1:1:1::/64"), .interface = 2 });
    table.addDetected(&found);
    table.addDetected(&found);
    try expectDistance(.link, &table, "fd00:1:1:1::1", "fd00:1:1:1::2");
}
