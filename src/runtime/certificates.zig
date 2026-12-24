//! One certificate and key pair that can be replaced while it is in use.
//! Whoever holds a `SharedServer` keeps the old pair until it lets go.
const std = @import("std");
const config_mod = @import("../config.zig");
const log = @import("../logging.zig");
const tls = @import("../tls/mbedtls.zig");

const is_test = @import("builtin").is_test;
const day = std.time.s_per_day;
const maximum_file = 1024 * 1024;
const Digest = [32]u8;

pub const Lifetime = struct {
    starts: i64,
    ends: i64,

    /// 14 days ahead, or a third of the lifetime for certificates that only
    /// live for days or weeks: those are renewed late by design.
    pub fn warnFrom(self: Lifetime) i64 {
        return self.ends - @min(14 * day, @divFloor(self.ends -| self.starts, 3));
    }
};

pub const Pair = struct {
    server: *tls.SharedServer,
    /// What the files held just before they were loaded.
    digest: ?Digest,
    /// Null when the certificate uses something only the TLS library knows.
    lifetime: ?Lifetime,
};

pub const Check = enum { unchanged, installed, refused };

pub const Slot = struct {
    /// "tracker" or "remote management", for messages.
    name: []const u8,
    gate: std.Io.RwLock = .init,
    pair: ?Pair = null,
    generation: std.atomic.Value(u64) = .init(0),
    /// Used by the checking task only.
    refused: ?Digest = null,
    unreadable: bool = false,
    warned_at: i64 = std.math.minInt(i64),

    /// The server for a new connection. The caller releases it.
    pub fn acquire(self: *Slot, io: std.Io) ?*tls.SharedServer {
        self.gate.lockSharedUncancelable(io);
        defer self.gate.unlockShared(io);
        const pair = self.pair orelse return null;
        pair.server.acquire();
        return pair.server;
    }

    pub fn lifetime(self: *Slot, io: std.Io) ?Lifetime {
        self.gate.lockSharedUncancelable(io);
        defer self.gate.unlockShared(io);
        return if (self.pair) |pair| pair.lifetime else null;
    }

    /// Takes over the reference in `pair`.
    pub fn install(self: *Slot, io: std.Io, pair: ?Pair) void {
        self.gate.lockUncancelable(io);
        const old = self.pair;
        self.pair = pair;
        if (pair != null) _ = self.generation.fetchAdd(1, .acq_rel);
        self.gate.unlock(io);
        if (old) |value| value.server.release();
    }

    /// Installs the files if they changed and are usable. A pair that is not
    /// usable, such as one that is only half written, is tried again each
    /// time: the cause can also be passing, such as too little memory. It is
    /// reported and returned as `refused` once, or whenever `requested`.
    pub fn check(self: *Slot, io: std.Io, allocator: std.mem.Allocator, config: config_mod.Tls, now: i64, requested: bool) std.Io.Cancelable!Check {
        const seen = readFiles(io, allocator, config) catch |err| {
            if (err == error.Canceled) return error.Canceled;
            if (self.unreadable and !requested) return .unchanged;
            self.unreadable = true;
            var reason: [tls.error_buffer_length]u8 = @splat(0);
            _ = explainUnreadable(io, config, &reason);
            const text = std.mem.sliceTo(&reason, 0);
            if (!is_test) log.warn("The TLS certificate files for {s} cannot be read ({s}), so the current certificate stays in use. Check {s} and {s}.", .{ self.name, if (text.len != 0) text else @errorName(err), config.certificate_chain_file, config.private_key_file });
            return .refused;
        };
        self.unreadable = false;
        self.gate.lockSharedUncancelable(io);
        const current = self.pair;
        self.gate.unlockShared(io);
        if (current) |pair| if (pair.digest) |digest| if (std.mem.eql(u8, &digest, &seen.digest)) {
            self.refused = null;
            return .unchanged;
        };
        var error_buffer: [tls.error_buffer_length]u8 = @splat(0);
        const reason = refuse: {
            if (seen.lifetime) |life| if (life.ends <= now) {
                const still_valid = if (current) |pair| if (pair.lifetime) |old| old.ends > now else false else false;
                if (still_valid) break :refuse "it has expired";
            };
            const pair = load(allocator, config, seen, &error_buffer) catch |err| {
                const text = std.mem.sliceTo(&error_buffer, 0);
                break :refuse if (text.len != 0) text else @errorName(err);
            };
            self.install(io, pair);
            self.refused = null;
            self.warned_at = std.math.minInt(i64);
            return .installed;
        };
        if (self.refused) |digest| if (!requested and std.mem.eql(u8, &digest, &seen.digest)) return .unchanged;
        self.refused = seen.digest;
        if (!is_test) log.warn("The changed TLS certificate for {s} was not accepted, so the current one stays in use: {s}. Correct the files unless they are being replaced right now.", .{ self.name, reason });
        return .refused;
    }

    /// At most one warning a day. Returns whether there was one.
    pub fn warnExpiry(self: *Slot, io: std.Io, now: i64) bool {
        const life = self.lifetime(io) orelse return false;
        if (now < life.warnFrom() or now < self.warned_at +| day) return false;
        self.warned_at = now;
        if (is_test) return true;
        const left = life.ends - now;
        if (left <= 0)
            log.err("The TLS certificate for {s} has expired, so clients refuse to connect. Renew it now.", .{self.name})
        else if (left < 2 * day)
            log.warn("The TLS certificate for {s} expires in {d} hours. After that clients refuse to connect. Renew it now.", .{ self.name, @divFloor(left, 3600) })
        else
            log.warn("The TLS certificate for {s} expires in {d} days. After that clients refuse to connect. Renew it before then.", .{ self.name, @divFloor(left, day) });
        return true;
    }
};

const Seen = struct { digest: Digest, lifetime: ?Lifetime };

/// Says which file cannot be read. The TLS libraries only say that one cannot.
fn explainUnreadable(io: std.Io, config: config_mod.Tls, buffer: *[tls.error_buffer_length]u8) ?anyerror {
    for ([_][]const u8{ config.certificate_chain_file, config.private_key_file }, [_][]const u8{ "certificate", "key" }) |path, what| {
        const file = std.Io.Dir.cwd().openFile(io, path, .{ .allow_directory = false }) catch |err| {
            const reason = switch (err) {
                error.FileNotFound => "does not exist",
                error.IsDir => "is a folder",
                error.AccessDenied, error.PermissionDenied => "cannot be read: permission denied",
                else => continue,
            };
            _ = std.fmt.bufPrintSentinel(buffer, "the {s} file {s}", .{ what, reason }, 0) catch unreachable;
            return err;
        };
        file.close(io);
    }
    return null;
}

fn readFiles(io: std.Io, allocator: std.mem.Allocator, config: config_mod.Tls) !Seen {
    const cwd = std.Io.Dir.cwd();
    const chain = try cwd.readFileAlloc(io, config.certificate_chain_file, allocator, .limited(maximum_file));
    defer allocator.free(chain);
    const key = try cwd.readFileAlloc(io, config.private_key_file, allocator, .limited(maximum_file));
    defer {
        std.crypto.secureZero(u8, key);
        allocator.free(key);
    }
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    var length: [8]u8 = undefined;
    std.mem.writeInt(u64, &length, chain.len, .little);
    hasher.update(&length);
    hasher.update(chain);
    hasher.update(key);
    return .{ .digest = hasher.finalResult(), .lifetime = try leafLifetime(allocator, chain) };
}

/// Reads and checks the pair. `error_buffer` explains a failure.
pub fn open(
    io: std.Io,
    allocator: std.mem.Allocator,
    config: config_mod.Tls,
    error_buffer: *[tls.error_buffer_length]u8,
) !Pair {
    if (explainUnreadable(io, config, error_buffer)) |err| return err;
    // The TLS library reports any other problem in its own words.
    const seen: ?Seen = readFiles(io, allocator, config) catch |err|
        if (err == error.Canceled) return error.Canceled else null;
    return load(allocator, config, seen, error_buffer);
}

fn load(
    allocator: std.mem.Allocator,
    config: config_mod.Tls,
    seen: ?Seen,
    error_buffer: *[tls.error_buffer_length]u8,
) !Pair {
    const chain = try allocator.dupeSentinel(u8, config.certificate_chain_file, 0);
    defer allocator.free(chain);
    const key = try allocator.dupeSentinel(u8, config.private_key_file, 0);
    defer allocator.free(key);
    return .{
        .server = try tls.SharedServer.create(allocator, chain, key, switch (config.minimum_version) {
            .tls1_2 => .tls1_2,
            .tls1_3 => .tls1_3,
        }, error_buffer),
        .digest = if (seen) |value| value.digest else null,
        .lifetime = if (seen) |value| value.lifetime else null,
    };
}

/// Validity of the first certificate in a PEM file: the server's own.
fn leafLifetime(allocator: std.mem.Allocator, pem: []const u8) error{OutOfMemory}!?Lifetime {
    const begin = "-----BEGIN CERTIFICATE-----";
    const start = (std.mem.find(u8, pem, begin) orelse return null) + begin.len;
    const length = std.mem.find(u8, pem[start..], "-----END CERTIFICATE-----") orelse return null;
    const der = try allocator.alloc(u8, length);
    defer allocator.free(der);
    const decoder = std.base64.standard.decoderWithIgnore(" \t\r\n");
    const size = decoder.decode(der, pem[start..][0..length]) catch return null;
    const certificate: std.crypto.Certificate = .{ .buffer = der[0..size], .index = 0 };
    const parsed = certificate.parse() catch return null;
    return .{
        .starts = std.math.cast(i64, parsed.validity.not_before) orelse return null,
        .ends = std.math.cast(i64, parsed.validity.not_after) orelse return null,
    };
}

test "expiry warnings start 14 days ahead, later for short-lived certificates" {
    const year: Lifetime = .{ .starts = 0, .ends = 365 * day };
    try std.testing.expectEqual(351 * day, year.warnFrom());
    const six_days: Lifetime = .{ .starts = 0, .ends = 6 * day };
    try std.testing.expectEqual(4 * day, six_days.warnFrom());
}

const Files = struct {
    arena: std.heap.ArenaAllocator,
    tmp: std.testing.TmpDir,
    config: config_mod.Tls,

    fn init() !Files {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        const tmp = std.testing.tmpDir(.{});
        return .{
            .tmp = tmp,
            .config = .{
                .certificate_chain_file = try std.fmt.allocPrint(arena.allocator(), ".zig-cache/tmp/{s}/chain.pem", .{tmp.sub_path}),
                .private_key_file = try std.fmt.allocPrint(arena.allocator(), ".zig-cache/tmp/{s}/key.pem", .{tmp.sub_path}),
            },
            .arena = arena,
        };
    }

    fn deinit(self: *Files) void {
        self.tmp.cleanup();
        self.arena.deinit();
    }

    /// Certificate and key in PEM.
    fn generate(self: *Files, from: *const [15:0]u8, to: *const [15:0]u8) ![2][]const u8 {
        const allocator = self.arena.allocator();
        const cert = try allocator.alloc(u8, 8192);
        const key = try allocator.alloc(u8, 4096);
        var message: [tls.error_buffer_length]u8 = @splat(0);
        const pair = try tls.generateSelfSigned(allocator, "localhost", from, to, cert, key, &message);
        return .{ pair.certificate, pair.private_key };
    }

    fn write(self: *Files, chain: []const u8, key: []const u8) !void {
        try self.tmp.dir.writeFile(std.testing.io, .{ .sub_path = "chain.pem", .data = chain });
        try self.tmp.dir.writeFile(std.testing.io, .{ .sub_path = "key.pem", .data = key });
    }
};

test "changed files are installed once they form a usable pair" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var files = try Files.init();
    defer files.deinit();
    const first = try files.generate("20260101000000\x00", "20270101000000\x00");
    const second = try files.generate("20260601000000\x00", "20280101000000\x00");
    const expired = try files.generate("20250101000000\x00", "20250201000000\x00");
    const now = 1_782_000_000; // June 2026

    try files.write(first[0], first[1]);
    var message: [tls.error_buffer_length]u8 = @splat(0);
    var slot: Slot = .{ .name = "test" };
    defer slot.install(io, null);
    slot.install(io, try open(io, allocator, files.config, &message));
    try std.testing.expectEqual(1_798_761_600, slot.lifetime(io).?.ends);
    try std.testing.expectEqual(.unchanged, try slot.check(io, allocator, files.config, now, false));

    // A connection keeps the pair it started with.
    const held = slot.acquire(io).?;
    defer held.release();

    // The new certificate is there and its key is not yet.
    try files.write(second[0], first[1]);
    try std.testing.expectEqual(.refused, try slot.check(io, allocator, files.config, now, false));
    try std.testing.expectEqual(.unchanged, try slot.check(io, allocator, files.config, now, false));
    try files.write(second[0][0 .. second[0].len / 2], second[1]);
    try std.testing.expectEqual(.refused, try slot.check(io, allocator, files.config, now, false));
    try files.tmp.dir.deleteFile(io, "key.pem");
    try std.testing.expectEqual(.refused, try slot.check(io, allocator, files.config, now, false));
    try std.testing.expectEqual(1, slot.generation.load(.acquire));

    try files.write(second[0], second[1]);
    try std.testing.expectEqual(.installed, try slot.check(io, allocator, files.config, now, false));
    try std.testing.expectEqual(.unchanged, try slot.check(io, allocator, files.config, now, false));
    try std.testing.expectEqual(2, slot.generation.load(.acquire));
    try std.testing.expectEqual(1_830_297_600, slot.lifetime(io).?.ends);
    const next = slot.acquire(io).?;
    defer next.release();
    try std.testing.expect(next != held);

    // Near its end: one warning a day.
    const late = slot.lifetime(io).?.ends - 14 * day;
    try std.testing.expect(!slot.warnExpiry(io, late - 1));
    try std.testing.expect(slot.warnExpiry(io, late));
    try std.testing.expect(!slot.warnExpiry(io, late + day - 1));
    try std.testing.expect(slot.warnExpiry(io, late + day));

    // Never trade a valid certificate for an expired one.
    try files.write(expired[0], expired[1]);
    try std.testing.expectEqual(.refused, try slot.check(io, allocator, files.config, now, false));
    try std.testing.expectEqual(2, slot.generation.load(.acquire));
}

test "the same files are tried again after a passing failure, and on request" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var files = try Files.init();
    defer files.deinit();
    const good = try files.generate("20260101000000\x00", "20270101000000\x00");
    const other = try files.generate("20260101000000\x00", "20270101000000\x00");
    const now = 1_782_000_000;
    var slot: Slot = .{ .name = "test" };
    defer slot.install(io, null);

    // Too little memory, at every point where memory is asked for.
    try files.write(good[0], good[1]);
    for (0..64) |fail_index| {
        var failing: std.testing.FailingAllocator = .init(allocator, .{ .fail_index = fail_index });
        slot.install(io, null);
        if (try slot.check(io, failing.allocator(), files.config, now, false) == .installed) break;
        try std.testing.expectEqual(.installed, try slot.check(io, allocator, files.config, now, false));
        try std.testing.expectEqual(1_798_761_600, slot.lifetime(io).?.ends);
    } else return error.NeverInstalled;

    // Bad files are reported once, and again when asked for.
    try files.write(good[0], other[1]);
    for ([_]bool{ false, false, true, false }, [_]Check{ .refused, .unchanged, .refused, .unchanged }) |requested, expected|
        try std.testing.expectEqual(expected, try slot.check(io, allocator, files.config, now, requested));
    try files.tmp.dir.deleteFile(io, "key.pem");
    for ([_]bool{ false, false, true, false }, [_]Check{ .refused, .unchanged, .refused, .unchanged }) |requested, expected|
        try std.testing.expectEqual(expected, try slot.check(io, allocator, files.config, now, requested));
}
