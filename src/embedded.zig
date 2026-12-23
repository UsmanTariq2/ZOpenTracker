//! In-memory tracker for a host that owns I/O, identity, and maintenance.
//! The module has no dependency on the process entry point, storage or TLS.
const std = @import("std");
const store = @import("core/store.zig");
const passkey = @import("core/passkey.zig");
const RateLimiter = @import("rate_limit.zig").RateLimiter;
const ConnectionTokens = @import("protocol/connection_token.zig").ConnectionTokens;
const http = @import("protocol/http.zig");
const udp = @import("protocol/udp.zig");
const bencode = @import("protocol/bencode.zig");
const address = @import("runtime/address.zig");
pub const types = @import("types.zig");
pub const fromSocket = address.fromSocket;
pub const AnnounceRequest = types.AnnounceRequest;
pub const AnnounceResult = types.AnnounceResult;
pub const Transition = store.AnnounceTransition;
pub const PublicEntry = store.PublicScrapeEntry;
pub const HttpBuffer = [8192]u8;
pub const UdpBuffer = [udp.max_response_datagram]u8;

pub const Registration = struct {
    info_hash: types.InfoHash,
    access: types.Access,
    groups: u64 = 0,
    completed: u64 = 0,
};

pub const Counts = struct {
    swarms: usize,
    endpoints: usize,
    sessions: usize,
    seeds: usize,
    multi_endpoint_sessions: usize,
};

pub const PublicCursor = struct {
    shard: usize = 0,
    offset: usize = 0,
    done: bool = false,
};

pub const Options = struct {
    store: store.Options = .{},
    /// Prefix limits for wire requests. Hosts police trusted typed calls.
    rate: ?Rate = .{},
    /// Private HTTP is unavailable without a host-supplied resolver.
    resolver: ?Resolver = null,
    allow_private_udp: bool = false,

    pub const Rate = struct {
        requests_per_second: u32 = 20,
        burst: u32 = 80,
        max_prefixes: usize = 100_000,
    };
};

pub const Identity = struct {
    principal: types.Principal,
    limits: types.PrincipalLimits = .{},
};

/// The host checks the credential for this channel. Never retain the borrowed token.
pub const Resolver = struct {
    context: *anyopaque,
    resolve: *const fn (*anyopaque, Channel, []const u8) ?Identity,

    pub const Channel = enum { http, udp };
};

/// A stranger must not learn from the reason which torrents exist.
fn refusal(err: anyerror, is_user: bool) []const u8 {
    if (is_user) switch (err) {
        error.SwarmNotFound => return "unregistered torrent",
        error.AccessDenied => return "not permitted",
        else => {},
    };
    return "request denied";
}

fn canonical(source: types.IpAddress) types.IpAddress {
    return switch (source) {
        .v4 => source,
        .v6 => fromSocket(address.toSocket(source, 0)),
    };
}

pub const ManagementEntry = store.ManagementEntry;
pub const ManagementCursor = struct {
    shard: usize = 0,
    offset: usize = 0,
    done: bool = false,
};

/// Trusted parent-only control surface. This is a borrowed capability, not
/// an authorization check. Never route untrusted client calls into it.
pub const Management = struct {
    tracker: *Tracker,

    pub fn upsert(self: Management, entry: Registration) !void {
        const t = self.tracker;
        t.registrations.lockUncancelable(t.state.io);
        defer t.registrations.unlock(t.state.io);
        try t.state.registerManaged(entry.info_hash, .{
            .access = entry.access,
            .groups = entry.groups,
            .completed = entry.completed,
        }, t.now());
    }

    pub fn deny(self: Management, hash: types.InfoHash) !void {
        try self.upsert(.{ .info_hash = hash, .access = .denied });
    }

    /// Erases the swarm. In open mode the next public announce may recreate it.
    pub fn remove(self: Management, hash: types.InfoHash) bool {
        const t = self.tracker;
        t.registrations.lockUncancelable(t.state.io);
        defer t.registrations.unlock(t.state.io);
        return t.state.removeManaged(hash);
    }

    pub fn replace(self: Management, entries: []const Registration) !void {
        try self.tracker.replaceRegistrations(entries);
    }

    pub fn get(self: Management, hash: types.InfoHash) ?ManagementEntry {
        return self.tracker.state.lookupManaged(hash);
    }

    /// At most one shard. Keep calling through empty results until cursor.done.
    pub fn list(self: Management, cursor: *ManagementCursor, out: []ManagementEntry, budget: usize) []ManagementEntry {
        if (cursor.done or out.len == 0 or budget == 0) return out[0..0];
        const state = &self.tracker.state;
        const batch = state.managedBatch(cursor.shard, cursor.offset, out[0..@min(budget, out.len)]);
        if (batch.done) {
            cursor.shard +|= 1;
            cursor.offset = 0;
            cursor.done = cursor.shard >= state.shardCount();
        } else cursor.offset += batch.visited;
        return out[0..batch.written];
    }

    pub fn counts(self: Management) Counts {
        return self.tracker.counts();
    }
    pub fn limits(self: Management) store.Options {
        return self.tracker.state.options;
    }
    pub fn maintain(self: Management, now_seconds: u64, budget: usize) usize {
        return self.tracker.maintain(now_seconds, budget);
    }
};

pub const Tracker = struct {
    state: store.Store,
    tokens: ConnectionTokens,
    limiter: ?RateLimiter,
    resolver: ?Resolver,
    allow_private_udp: bool,
    // Prevent concurrent registration writers from invalidating the store's
    // preallocated staging capacity. Announce and scrape take no extra lock.
    registrations: std.Io.Mutex = .init,

    /// Default to an allowlist even when passed the general-purpose options.
    pub fn initManaged(io: std.Io, allocator: std.mem.Allocator, options: Options) !Tracker {
        var managed = options;
        managed.store.auto_register_public = false;
        return init(io, allocator, managed);
    }

    pub fn management(self: *Tracker) Management {
        return .{ .tracker = self };
    }

    pub fn init(io: std.Io, allocator: std.mem.Allocator, options: Options) !Tracker {
        const opts = options.store;
        if (opts.max_swarms == 0 or opts.max_peers == 0 or opts.max_peers_per_swarm == 0 or
            opts.max_sessions == 0 or opts.max_sessions_per_swarm == 0)
            return error.InvalidCapacity;
        if (opts.max_numwant == 0 or opts.max_numwant > types.max_numwant)
            return error.InvalidNumwant;
        if (opts.announce_interval_seconds == 0 or opts.empty_swarm_timeout_seconds == 0 or
            opts.peer_timeout_seconds < opts.announce_interval_seconds)
            return error.InvalidTimeout;
        if (options.allow_private_udp and options.resolver == null)
            return error.MissingResolver;
        if (options.rate) |rate| {
            if (rate.burst == 0 or rate.requests_per_second == 0 or rate.max_prefixes == 0)
                return error.InvalidRateLimit;
        }
        const tokens = try ConnectionTokens.random(io, 60);
        return .{
            .state = try store.Store.init(io, allocator, opts),
            .tokens = tokens,
            .limiter = if (options.rate) |rate| RateLimiter.init(
                io,
                allocator,
                rate.requests_per_second,
                rate.burst,
                rate.max_prefixes,
            ) else null,
            .resolver = options.resolver,
            .allow_private_udp = options.allow_private_udp,
        };
    }

    /// Stop all callers first. Never copy a live Tracker.
    pub fn deinit(self: *Tracker) void {
        if (self.limiter) |*limiter| limiter.deinit();
        self.tokens.deinit();
        self.state.deinit();
        self.* = undefined;
    }

    pub fn now(self: *const Tracker) u64 {
        return @intCast(@max(0, std.Io.Clock.awake.now(self.state.io).toSeconds()));
    }

    /// Change one registration. Changing trust domain evicts its live peers.
    pub fn register(self: *Tracker, hash: types.InfoHash, access: types.Access, groups: u64) !void {
        try self.management().upsert(.{ .info_hash = hash, .access = access, .groups = groups });
    }

    /// Atomically replace *registered* swarms. Omitted registrations are removed.
    /// Auto-created public swarms remain. Duplicate hashes reject the whole batch.
    pub fn replaceRegistrations(self: *Tracker, entries: []const Registration) !void {
        if (entries.len > self.state.options.max_swarms) return error.CapacityExceeded;
        const allocator = self.state.allocator;
        var candidate: std.AutoHashMapUnmanaged(types.InfoHash, store.PolicyRule) = .empty;
        defer candidate.deinit(allocator);
        for (entries) |entry| {
            const slot = try candidate.getOrPut(allocator, entry.info_hash);
            if (slot.found_existing) return error.DuplicateHash;
            slot.value_ptr.* = .{
                .access = entry.access,
                .groups = entry.groups,
                .completed = entry.completed,
            };
        }
        self.registrations.lockUncancelable(self.state.io);
        defer self.registrations.unlock(self.state.io);
        try self.state.applyPolicy(allocator, &candidate, self.now());
    }

    /// Caller supplies trusted request_class, limits, source and monotonic time.
    pub fn announce(self: *Tracker, request: AnnounceRequest, result: *AnnounceResult) store.StoreError!?Transition {
        if (request.request_class == .private and request.request_class.private.id == 0) {
            result.reset();
            return error.InvalidPrincipal;
        }
        var normalized = request;
        normalized.source = canonical(request.source);
        var transition: ?Transition = null;
        try self.state.announceWithTransition(normalized, result, &transition);
        return transition;
    }

    pub fn scrape(self: *Tracker, hash: types.InfoHash, class: types.RequestClass) ?types.ScrapeStats {
        if (class == .private and class.private.id == 0) return null;
        return self.state.scrape(hash, class);
    }

    /// One shard per call. Continue until cursor.done even after an empty page.
    pub fn publicPage(self: *Tracker, cursor: *PublicCursor, out: []PublicEntry, budget: usize) []PublicEntry {
        if (cursor.done or out.len == 0 or budget == 0) return out[0..0];
        const batch = self.state.publicScrapeBatch(cursor.shard, cursor.offset, out, budget);
        if (batch.done) {
            cursor.shard +|= 1;
            cursor.offset = 0;
            cursor.done = cursor.shard >= self.state.shardCount();
        } else {
            cursor.offset += batch.visited;
        }
        return out[0..batch.written];
    }

    /// Independent atomic gauges, not a transactionally consistent snapshot.
    pub fn counts(self: *const Tracker) Counts {
        return .{
            .swarms = self.state.swarm_count.load(.monotonic),
            .endpoints = self.state.peer_count.load(.monotonic),
            .sessions = self.state.session_count.load(.monotonic),
            .seeds = self.state.seed_count.load(.monotonic),
            .multi_endpoint_sessions = self.state.multi_endpoint_session_count.load(.monotonic),
        };
    }

    /// Schedule periodically. Each sweep has its own work budget.
    pub fn maintain(self: *Tracker, now_seconds: u64, budget: usize) usize {
        if (self.limiter) |*limiter| _ = limiter.prune(now_seconds -| 600, budget);
        return self.state.expire(now_seconds, budget);
    }

    fn authenticate(self: *Tracker, channel: Resolver.Channel, token: []const u8) ?Identity {
        const resolver = self.resolver orelse return null;
        const identity = resolver.resolve(resolver.context, channel, token) orelse return null;
        return if (identity.principal.id == 0) null else identity;
    }

    fn admit(self: *Tracker, source: types.IpAddress, seconds: u64) bool {
        return if (self.limiter) |*limiter| limiter.allow(source, seconds) else true;
    }

    /// Supply exactly one complete GET request head, including the final CRLF pair.
    /// Returns a bencoded body borrowing out. The host supplies HTTP framing.
    pub fn handleHttp(self: *Tracker, raw_source: types.IpAddress, head: []const u8, out: *HttpBuffer) ![]const u8 {
        const source = canonical(raw_source);
        const seconds = self.now();
        if (!self.admit(source, seconds)) return error.RateLimited;
        const request = try http.parseHead(head);
        const route = switch (request) {
            .announce => |a| a.route_class,
            .scrape => |s| s.route_class,
            .metrics, .health => return error.InvalidPath,
        };
        const identity: ?Identity = switch (route) {
            .public => null,
            .private => |token| self.authenticate(.http, token) orelse
                return bencode.failure(out, "request denied"),
        };
        const class: types.RequestClass = if (identity) |id| .{ .private = id.principal } else .public;
        switch (request) {
            .announce => |a| {
                var result: AnnounceResult = .{};
                _ = self.announce(.{
                    .info_hash = a.info_hash,
                    .peer_id = a.peer_id,
                    .source = source,
                    .port = a.port,
                    .event = a.event,
                    .left = a.left,
                    .downloaded = a.downloaded,
                    .uploaded = a.uploaded,
                    .key = a.key,
                    .key_present = a.key_present,
                    .numwant = a.numwant,
                    .request_class = class,
                    .principal_limits = if (identity) |id| id.limits else .{},
                    .now_seconds = seconds,
                }, &result) catch |err| return bencode.failure(out, refusal(err, identity != null));
                return bencode.announce(out, &result);
            },
            .scrape => |s| {
                if (s.full) return bencode.failure(out, "full scrape disabled");
                var stats: [http.max_scrape_hashes]?types.ScrapeStats = undefined;
                const hashes = s.hashes[0..s.hashes_len];
                for (hashes, 0..) |hash, i| stats[i] = self.scrape(hash, class);
                return bencode.scrape(out, hashes, stats[0..hashes.len]);
            },
            else => unreachable,
        }
    }

    /// A null response means drop the datagram. The returned slice borrows out.
    pub fn handleUdp(self: *Tracker, raw_source: types.IpAddress, packet: []const u8, out: *UdpBuffer) !?[]const u8 {
        const source = canonical(raw_source);
        const seconds = self.now();
        var scratch: udp.Scratch = undefined;
        const request = udp.parse(packet, &scratch) catch return null;
        const header = switch (request) {
            .connect => |c| return if (!self.admit(source, seconds)) null else try udp.encodeConnect(out, c.transaction_id, self.tokens.issue(source, seconds)),
            .announce => |a| a.header,
            .scrape => |s| s.header,
        };
        // Forged IDs must not spend the real source's tokens.
        if (!self.tokens.validate(header.connection_id, source, seconds)) return null;
        if (!self.admit(source, seconds)) return null;
        const tx = header.transaction_id;
        switch (request) {
            .connect => unreachable,
            .announce => |a| {
                const path = a.url_data;
                var identity: ?Identity = null;
                if (path.len != 0 and !std.mem.eql(u8, path, "/announce")) {
                    const route = passkey.parsePath(path);
                    if (!self.allow_private_udp or route == null or route.?.action != .announce)
                        return try udp.encodeError(out, tx, "request denied");
                    identity = self.authenticate(.udp, route.?.key) orelse
                        return try udp.encodeError(out, tx, "request denied");
                }
                var result: AnnounceResult = .{};
                _ = self.announce(.{
                    .info_hash = a.info_hash,
                    .peer_id = a.peer_id,
                    .source = source,
                    .port = a.port,
                    .event = a.event,
                    .left = a.left,
                    .downloaded = a.downloaded,
                    .uploaded = a.uploaded,
                    .key = a.key,
                    .key_present = true,
                    .numwant = udp.boundedNumwant(source.family(), a.numwant, self.state.options.max_numwant),
                    .request_class = if (identity) |id| .{ .private = id.principal } else .public,
                    .principal_limits = if (identity) |id| id.limits else .{},
                    .response_mode = .same_family,
                    .now_seconds = seconds,
                }, &result) catch |err| return try udp.encodeError(out, tx, refusal(err, identity != null));
                return try udp.encodeAnnounce(out, tx, &result, source.family());
            },
            .scrape => |s| {
                var stats: [udp.max_scrape_hashes]types.ScrapeStats = undefined;
                for (s.hashes, 0..) |hash, i| {
                    stats[i] = self.scrape(hash, .public) orelse .{ .complete = 0, .incomplete = 0, .downloaded = 0 };
                }
                return try udp.encodeScrape(out, tx, stats[0..s.hashes.len]);
            },
        }
    }
};

const test_source = types.IpAddress{ .v4 = .{ 192, 0, 2, 9 } };
const test_hash = "abcdefghijklmnopqrst".*;
const test_token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const test_query = "/announce?info_hash=abcdefghijklmnopqrst&peer_id=ABCDEFGHIJKLMNOPQRST&port=6881&uploaded=0&downloaded=0&left=10 HTTP/1.0\r\n\r\n";

test "embedded lifecycle, registration rollback, transition, bounded paging and expiry" {
    var tracker = try Tracker.init(std.testing.io, std.testing.allocator, .{
        .store = .{ .shard_count = 2, .auto_register_public = false },
    });
    defer tracker.deinit();
    const entry = Registration{ .info_hash = test_hash, .access = .public, .completed = 20 };
    try tracker.replaceRegistrations(&.{ entry, .{ .info_hash = @splat(1), .access = .denied } });
    try std.testing.expectError(error.DuplicateHash, tracker.replaceRegistrations(&.{ entry, entry }));
    try std.testing.expectEqual(2, tracker.counts().swarms);
    var result: AnnounceResult = .{};
    const request: AnnounceRequest = .{
        .info_hash = test_hash,
        .source = test_source,
        .port = 6881,
        .left = 2,
        .now_seconds = 4000,
    };
    const transition = try tracker.announce(request, &result);
    try std.testing.expect(transition.?.inserted_session);
    try std.testing.expectEqual(1, tracker.counts().sessions);
    var cursor: PublicCursor = .{};
    var page: [1]PublicEntry = undefined;
    var count: usize = 0;
    while (!cursor.done) {
        for (tracker.publicPage(&cursor, &page, 1)) |item| {
            try std.testing.expectEqual(test_hash, item.info_hash);
            try std.testing.expectEqual(20, item.stats.downloaded);
            try std.testing.expectEqual(1, item.stats.incomplete);
            count += 1;
        }
    }
    try std.testing.expectEqual(1, count);
    try std.testing.expectEqual(1, tracker.maintain(7000, 128));
    try std.testing.expectEqual(0, tracker.counts().endpoints);
    try tracker.replaceRegistrations(&.{});
    try std.testing.expectError(error.SwarmNotFound, tracker.announce(request, &result));
}

test "embedded wire rate limits apply to the canonical address across transports" {
    try std.testing.expectError(error.InvalidRateLimit, Tracker.init(std.testing.io, std.testing.allocator, .{
        .rate = .{ .burst = 0 },
    }));
    var tracker = try Tracker.init(std.testing.io, std.testing.allocator, .{
        .store = .{ .shard_count = 1 },
        .rate = .{ .burst = 1 },
    });
    defer tracker.deinit();
    const mapped: types.IpAddress = .{ .v6 = address.toSocket(test_source, 0).ip6.bytes };
    try std.testing.expect(tracker.admit(canonical(mapped), 50));
    try std.testing.expect(!tracker.admit(test_source, 50));
    try std.testing.expect(tracker.admit(test_source, 51));
    // Reserve at a later second so clock rollover cannot refill this bucket.
    try std.testing.expect(tracker.admit(test_source, tracker.now() + 120));
    var http_out: HttpBuffer = undefined;
    try std.testing.expectError(error.RateLimited, tracker.handleHttp(mapped, "GET " ++ test_query, &http_out));
    var udp_out: UdpBuffer = undefined;
    var connect: [16]u8 = @splat(0);
    std.mem.writeInt(u64, connect[0..8], udp.protocol_id, .big);
    try std.testing.expect(tracker.admit(test_source, tracker.now() + 120));
    try std.testing.expect((try tracker.handleUdp(test_source, &connect, &udp_out)) == null);
}

test "embedded UDP: forged connection IDs do not spend the source's rate limit" {
    var tracker = try Tracker.init(std.testing.io, std.testing.allocator, .{
        .store = .{ .shard_count = 1 },
        .rate = .{ .requests_per_second = 1, .burst = 1 },
    });
    defer tracker.deinit();
    var out: UdpBuffer = undefined;
    var scrape: [36]u8 = @splat(0);
    std.mem.writeInt(u32, scrape[8..12], 2, .big);
    const genuine = tracker.tokens.issue(test_source, tracker.now());
    std.mem.writeInt(u64, scrape[0..8], genuine ^ 2, .big);
    for (0..50) |_| try std.testing.expect(try tracker.handleUdp(test_source, &scrape, &out) == null);
    try std.testing.expectEqual(@as(usize, 0), tracker.limiter.?.bucket_count.load(.monotonic));
    std.mem.writeInt(u64, scrape[0..8], genuine, .big);
    try std.testing.expect(try tracker.handleUdp(test_source, &scrape, &out) != null);
}

test "embedded HTTP denies unknown identities and enforces private membership" {
    const Auth = struct {
        fn resolve(ctx: *anyopaque, channel: Resolver.Channel, token: []const u8) ?Identity {
            const groups: *u8 = @ptrCast(ctx);
            if (channel != .http or !std.mem.eql(u8, test_token, token)) return null;
            return .{ .principal = .{ .id = 7, .groups = groups.* } };
        }
    };
    var groups: u8 = 2;
    var tracker = try Tracker.init(std.testing.io, std.testing.allocator, .{
        .store = .{ .shard_count = 1 },
        .resolver = .{ .context = &groups, .resolve = Auth.resolve },
    });
    defer tracker.deinit();
    try tracker.register(test_hash, .private, 1);
    var out: HttpBuffer = undefined;
    const private = "GET /" ++ test_token ++ test_query;
    const failed = "d14:failure reason14:request denied";
    // The user is known and belongs to another group.
    try std.testing.expectEqualStrings("d14:failure reason13:not permittede", try tracker.handleHttp(test_source, private, &out));
    for ([_][]const u8{ "GET " ++ test_query, "GET /" ++ "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff" ++ test_query }) |head| {
        const body = try tracker.handleHttp(test_source, head, &out);
        try std.testing.expect(std.mem.startsWith(u8, body, failed));
    }
    try std.testing.expectEqual(0, tracker.counts().sessions);
    groups = 1;
    const body = try tracker.handleHttp(test_source, private, &out);
    try std.testing.expect(std.mem.startsWith(u8, body, "d8:completei0e"));
    try std.testing.expect(tracker.scrape(test_hash, .public) == null);
    try std.testing.expect(tracker.scrape(test_hash, .{ .private = .{ .id = 0, .groups = 1 } }) == null);
    try std.testing.expectEqual(1, tracker.counts().sessions);
    try tracker.register(test_hash, .public, 0);
    try std.testing.expectEqual(0, tracker.counts().sessions);
    try std.testing.expectError(error.InvalidPath, tracker.handleHttp(test_source, "GET /metrics HTTP/1.0\r\n\r\n", &out));
}

test "embedded UDP validates connection before announce or scrape and rejects private URL by default" {
    var tracker = try Tracker.init(std.testing.io, std.testing.allocator, .{ .store = .{ .shard_count = 1 } });
    defer tracker.deinit();
    var out: UdpBuffer = undefined;
    var packet: [256]u8 = @splat(0);
    std.mem.writeInt(u64, packet[0..8], udp.protocol_id, .big);
    std.mem.writeInt(u32, packet[12..16], 42, .big);
    const connect = (try tracker.handleUdp(test_source, packet[0..16], &out)).?;
    try std.testing.expectEqual(16, connect.len);
    @memcpy(packet[0..8], connect[8..16]);
    std.mem.writeInt(u32, packet[8..12], 1, .big);
    @memcpy(packet[16..36], &test_hash);
    std.mem.writeInt(u16, packet[96..98], 6881, .big);
    try std.testing.expect(try tracker.handleUdp(.{ .v4 = .{ 203, 0, 113, 1 } }, packet[0..98], &out) == null);
    try std.testing.expect(try tracker.handleUdp(test_source, packet[0..12], &out) == null);
    const path = "/" ++ test_token ++ "/announce";
    packet[98] = 2;
    packet[99] = path.len;
    @memcpy(packet[100..][0..path.len], path);
    const denied = (try tracker.handleUdp(test_source, packet[0 .. 100 + path.len], &out)).?;
    try std.testing.expectEqual(3, std.mem.readInt(u32, denied[0..4], .big));
    try std.testing.expectEqual(0, tracker.counts().sessions);
    const announce_reply = (try tracker.handleUdp(test_source, packet[0..98], &out)).?;
    try std.testing.expectEqual(1, std.mem.readInt(u32, announce_reply[0..4], .big));
    try std.testing.expectEqual(42, std.mem.readInt(u32, announce_reply[4..8], .big));
    std.mem.writeInt(u32, packet[8..12], 2, .big);
    const scrape_reply = (try tracker.handleUdp(test_source, packet[0..36], &out)).?;
    try std.testing.expectEqual(2, std.mem.readInt(u32, scrape_reply[0..4], .big));
    try std.testing.expectEqual(1, std.mem.readInt(u32, scrape_reply[8..12], .big));
}

test "embedded private UDP opt-in authenticates its own channel and keeps scrape public" {
    const Auth = struct {
        fn resolve(_: *anyopaque, channel: Resolver.Channel, token: []const u8) ?Identity {
            if (channel != .udp or (!std.mem.eql(u8, test_token, token) and !std.mem.eql(u8, test_token[0..32], token))) return null;
            return .{ .principal = .{ .id = 21, .groups = 1 } };
        }
    };
    var context: u8 = 0;
    var tracker = try Tracker.init(std.testing.io, std.testing.allocator, .{
        .store = .{ .shard_count = 1, .auto_register_public = false },
        .allow_private_udp = true,
        .resolver = .{ .context = &context, .resolve = Auth.resolve },
    });
    defer tracker.deinit();
    try tracker.register(test_hash, .private, 1);
    var out: UdpBuffer = undefined;
    const path = "/" ++ test_token ++ "/announce";
    var packet: [100 + path.len]u8 = @splat(0);
    std.mem.writeInt(u64, packet[0..8], tracker.tokens.issue(test_source, tracker.now()), .big);
    std.mem.writeInt(u32, packet[8..12], 1, .big);
    @memcpy(packet[16..36], &test_hash);
    std.mem.writeInt(u16, packet[96..98], 6881, .big);
    packet[98] = 2;
    packet[99] = path.len;
    @memcpy(packet[100..], path);
    const reply = (try tracker.handleUdp(test_source, &packet, &out)).?;
    try std.testing.expectEqual(1, std.mem.readInt(u32, reply[0..4], .big));
    try std.testing.expectEqual(1, tracker.counts().seeds);
    // A passkey from another tracker, in the URL form of UNIT3D.
    const other = "/announce/" ++ test_token[0..32];
    packet[99] = other.len;
    @memcpy(packet[100..][0..other.len], other);
    const second = (try tracker.handleUdp(test_source, packet[0 .. 100 + other.len], &out)).?;
    try std.testing.expectEqual(1, std.mem.readInt(u32, second[0..4], .big));
    std.mem.writeInt(u32, packet[8..12], 2, .big);
    const scrape_reply = (try tracker.handleUdp(test_source, packet[0..36], &out)).?;
    try std.testing.expect(std.mem.allEqual(u8, scrape_reply[8..], 0));
}

test "trusted host lists private and denied records without widening public visibility" {
    var tracker = try Tracker.initManaged(std.testing.io, std.testing.allocator, .{ .store = .{ .shard_count = 1, .max_swarms = 3 } });
    defer tracker.deinit();
    const admin = tracker.management();
    try std.testing.expect(!admin.limits().auto_register_public);
    try admin.replace(&.{
        .{ .info_hash = test_hash, .access = .private, .groups = 1, .completed = 9 },
        .{ .info_hash = @splat(1), .access = .public },
    });
    try admin.deny(@splat(2));
    try std.testing.expectError(error.CapacityExceeded, admin.deny(@splat(3)));
    var cursor: ManagementCursor = .{};
    var records: [3]ManagementEntry = undefined;
    try std.testing.expectEqual(0, admin.list(&cursor, &records, 0).len);
    try std.testing.expect(!cursor.done);
    var total: usize = 0;
    while (!cursor.done) {
        const page = admin.list(&cursor, &records, 1);
        try std.testing.expectEqual(1, page.len);
        try std.testing.expectEqualDeep(page[0], admin.get(page[0].info_hash).?);
        total += page.len;
    }
    try std.testing.expectEqual(3, total);
    var public_cursor: PublicCursor = .{};
    var public: [3]PublicEntry = undefined;
    try std.testing.expectEqual(1, tracker.publicPage(&public_cursor, &public, 3).len);
    try std.testing.expect(tracker.scrape(test_hash, .public) == null);
    var result: AnnounceResult = .{};
    const req: AnnounceRequest = .{
        .info_hash = test_hash,
        .source = test_source,
        .port = 6881,
        .left = 0,
        .request_class = .{ .private = .{ .id = 9, .groups = 3 } },
        .principal_limits = .{ .max_sessions = 1 },
        .now_seconds = tracker.now(),
    };
    _ = try tracker.announce(req, &result);
    try admin.upsert(.{ .info_hash = test_hash, .access = .private, .groups = 1, .completed = 2 });
    const saved = admin.get(test_hash).?;
    try std.testing.expectEqual(9, saved.completed);
    try std.testing.expectEqual(1, saved.sessions);
    try std.testing.expectEqual(1, saved.seeds);
    try admin.upsert(.{ .info_hash = test_hash, .access = .private, .groups = 2 });
    try std.testing.expectEqual(0, admin.counts().sessions);
    _ = try tracker.announce(req, &result);
    try std.testing.expect(admin.remove(test_hash));
    try std.testing.expect(!admin.remove(test_hash));
    try std.testing.expect(admin.get(test_hash) == null);
    try std.testing.expectEqual(0, admin.counts().endpoints);
    try std.testing.expectEqual(0, admin.counts().seeds);
    try admin.upsert(.{ .info_hash = test_hash, .access = .private, .groups = 1 });
    _ = try tracker.announce(req, &result);
    try admin.deny(test_hash);
    try std.testing.expectEqual(0, admin.get(test_hash).?.sessions);
    try std.testing.expectError(error.AccessDenied, tracker.announce(req, &result));
    try std.testing.expectEqual(0, admin.maintain(tracker.now(), 100));
}

test "open mode host can distinguish and deny auto-registered swarms" {
    var tracker = try Tracker.init(std.testing.io, std.testing.allocator, .{ .store = .{ .shard_count = 2 } });
    defer tracker.deinit();
    const admin = tracker.management();
    var result: AnnounceResult = .{};
    const request: AnnounceRequest = .{ .info_hash = test_hash, .source = test_source, .port = 6881, .left = 1, .now_seconds = tracker.now() };
    _ = try tracker.announce(request, &result);
    try std.testing.expect(!admin.get(test_hash).?.registered);
    try std.testing.expect(admin.remove(test_hash));
    _ = try tracker.announce(request, &result);
    try admin.deny(test_hash);
    try std.testing.expect(admin.get(test_hash).?.registered);
    try std.testing.expectError(error.AccessDenied, tracker.announce(request, &result));
}
