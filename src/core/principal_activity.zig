const std = @import("std");
const types = @import("../types.zig");

pub const PrefixKey = [9]u8;
pub const Limits = types.PrincipalLimits;

pub const Rejection = enum {
    session_limit,
    leech_torrent_limit,
    seed_torrent_limit,
    sessions_per_torrent_limit,
    source_prefix_limit,
};

pub const Change = struct {
    info_hash: types.InfoHash,
    session_delta: i8 = 0,
    leech_session_delta: i8 = 0,
    seed_session_delta: i8 = 0,
    source_prefix: ?PrefixKey = null,
    prefix_endpoint_delta: i8 = 0,
    replaced_source_prefix: ?PrefixKey = null,
    stopped: bool = false,
    seed_recovery: bool = false,
};

pub const Counts = struct {
    sessions: u32 = 0,
    leech_torrents: u32 = 0,
    seed_torrents: u32 = 0,
    source_prefixes: u32 = 0,
};

pub const RateReservation = struct {
    tokens: u32,
    last_seconds: u64,
};

const TorrentActivity = struct {
    sessions: u32 = 0,
    leech_sessions: u32 = 0,
    seed_sessions: u32 = 0,
};

/// Mutable per-principal activity. A concurrent owner must hold its principal
/// stripe lock across `check`, the corresponding store mutation, and `apply`.
/// This keeps reserve-before-mutate semantics without introducing a reverse
/// store-shard -> principal-lock path.
pub const State = struct {
    torrents: std.AutoHashMapUnmanaged(
        types.InfoHash,
        TorrentActivity,
    ) = .empty,
    prefix_endpoints: std.AutoHashMapUnmanaged(PrefixKey, u32) = .empty,
    counts: Counts = .{},
    rate_tokens: u32 = 0,
    rate_last_seconds: u64 = 0,
    rate_initialized: bool = false,

    pub fn deinit(self: *State, allocator: std.mem.Allocator) void {
        self.torrents.deinit(allocator);
        self.prefix_endpoints.deinit(allocator);
        self.* = .{};
    }

    pub fn empty(self: *const State) bool {
        return self.counts.sessions == 0 and
            self.counts.source_prefixes == 0 and
            self.torrents.count() == 0 and
            self.prefix_endpoints.count() == 0 and
            !self.rate_initialized;
    }

    pub fn reserveRate(
        self: *State,
        limits: Limits,
        now_seconds: u64,
    ) ?RateReservation {
        if (limits.requests_per_second == 0) {
            self.rate_initialized = false;
            self.rate_tokens = 0;
            self.rate_last_seconds = 0;
            return .{ .tokens = 0, .last_seconds = 0 };
        }
        var tokens = if (self.rate_initialized)
            self.rate_tokens
        else
            limits.request_burst;
        var last_seconds = if (self.rate_initialized)
            self.rate_last_seconds
        else
            now_seconds;
        if (now_seconds > last_seconds) {
            const elapsed = now_seconds - last_seconds;
            const replenished = @min(
                @as(u64, limits.request_burst),
                @as(u64, tokens) +
                    @as(u64, limits.requests_per_second) *| elapsed,
            );
            tokens = @intCast(replenished);
            last_seconds = now_seconds;
        }
        if (tokens == 0) return null;
        return .{
            .tokens = tokens - 1,
            .last_seconds = last_seconds,
        };
    }

    pub fn commitRate(
        self: *State,
        limits: Limits,
        reservation: RateReservation,
    ) void {
        if (limits.requests_per_second == 0) return;
        self.rate_initialized = true;
        self.rate_tokens = reservation.tokens;
        self.rate_last_seconds = reservation.last_seconds;
    }

    pub fn reserveCapacity(
        self: *State,
        allocator: std.mem.Allocator,
        change: Change,
    ) !void {
        try validateChange(change);
        if (change.session_delta > 0 and
            !self.torrents.contains(change.info_hash))
            try self.torrents.ensureUnusedCapacity(allocator, 1);
        if (change.source_prefix) |prefix| {
            if (change.prefix_endpoint_delta > 0 and
                !self.prefix_endpoints.contains(prefix))
                try self.prefix_endpoints.ensureUnusedCapacity(allocator, 1);
        }
    }

    pub fn check(
        self: *const State,
        limits: Limits,
        change: Change,
    ) !?Rejection {
        try validateChange(change);
        // Authenticated cleanup must never be trapped by a newer limit.
        if (change.stopped) return null;

        const next_sessions = try addDelta(
            self.counts.sessions,
            change.session_delta,
        );
        if (change.session_delta > 0 and next_sessions > limits.max_sessions)
            return .session_limit;

        const current_torrent =
            self.torrents.get(change.info_hash) orelse TorrentActivity{};
        const next_torrent: TorrentActivity = .{
            .sessions = try addDelta(
                current_torrent.sessions,
                change.session_delta,
            ),
            .leech_sessions = try addDelta(
                current_torrent.leech_sessions,
                change.leech_session_delta,
            ),
            .seed_sessions = try addDelta(
                current_torrent.seed_sessions,
                change.seed_session_delta,
            ),
        };
        if (change.session_delta > 0 and
            next_torrent.sessions > limits.max_sessions_per_torrent)
            return .sessions_per_torrent_limit;

        const next_leech_torrents = try categoryCountAfter(
            self.counts.leech_torrents,
            current_torrent.leech_sessions,
            next_torrent.leech_sessions,
        );
        if (next_leech_torrents > self.counts.leech_torrents and
            next_leech_torrents > limits.max_leech_torrents)
            return .leech_torrent_limit;

        const next_seed_torrents = try categoryCountAfter(
            self.counts.seed_torrents,
            current_torrent.seed_sessions,
            next_torrent.seed_sessions,
        );
        if (!change.seed_recovery and
            next_seed_torrents > self.counts.seed_torrents and
            next_seed_torrents > limits.max_seed_torrents)
            return .seed_torrent_limit;

        if (change.replaced_source_prefix) |removed_prefix| {
            const added_prefix = change.source_prefix orelse
                return error.InvalidActivityChange;
            if (change.prefix_endpoint_delta != 1)
                return error.InvalidActivityChange;
            const removed_refs =
                self.prefix_endpoints.get(removed_prefix) orelse 0;
            if (removed_refs == 0) return error.InvalidActivityChange;
            const added_refs = self.prefix_endpoints.get(added_prefix) orelse 0;
            const next_prefixes =
                if (std.mem.eql(u8, &removed_prefix, &added_prefix))
                    self.counts.source_prefixes
                else
                    self.counts.source_prefixes -
                        @as(u32, @intFromBool(removed_refs == 1)) +
                        @as(u32, @intFromBool(added_refs == 0));
            if (next_prefixes > self.counts.source_prefixes and
                next_prefixes > limits.max_source_prefixes)
                return .source_prefix_limit;
        } else if (change.source_prefix) |prefix| {
            const current_refs = self.prefix_endpoints.get(prefix) orelse 0;
            const next_refs = try addDelta(
                current_refs,
                change.prefix_endpoint_delta,
            );
            const next_prefixes = try categoryCountAfter(
                self.counts.source_prefixes,
                current_refs,
                next_refs,
            );
            if (next_prefixes > self.counts.source_prefixes and
                next_prefixes > limits.max_source_prefixes)
                return .source_prefix_limit;
        } else if (change.prefix_endpoint_delta != 0) {
            return error.InvalidActivityChange;
        }
        return null;
    }

    pub fn apply(
        self: *State,
        allocator: std.mem.Allocator,
        change: Change,
    ) !void {
        try validateChange(change);
        const current_torrent =
            self.torrents.get(change.info_hash) orelse TorrentActivity{};
        const next_torrent: TorrentActivity = .{
            .sessions = try addDelta(
                current_torrent.sessions,
                change.session_delta,
            ),
            .leech_sessions = try addDelta(
                current_torrent.leech_sessions,
                change.leech_session_delta,
            ),
            .seed_sessions = try addDelta(
                current_torrent.seed_sessions,
                change.seed_session_delta,
            ),
        };
        if (next_torrent.leech_sessions + next_torrent.seed_sessions !=
            next_torrent.sessions)
            return error.InvalidActivityChange;
        var next_counts: Counts = self.counts;
        next_counts.sessions = try addDelta(
            self.counts.sessions,
            change.session_delta,
        );
        next_counts.leech_torrents = try categoryCountAfter(
            self.counts.leech_torrents,
            current_torrent.leech_sessions,
            next_torrent.leech_sessions,
        );
        next_counts.seed_torrents = try categoryCountAfter(
            self.counts.seed_torrents,
            current_torrent.seed_sessions,
            next_torrent.seed_sessions,
        );
        if (current_torrent.sessions == 0 and next_torrent.sessions != 0)
            try self.torrents.ensureUnusedCapacity(allocator, 1);
        var current_prefix_refs: u32 = 0;
        var next_prefix_refs: u32 = 0;
        var replaced_prefix_refs: u32 = 0;
        if (change.source_prefix) |prefix| {
            current_prefix_refs = self.prefix_endpoints.get(prefix) orelse 0;
            if (change.replaced_source_prefix) |removed_prefix| {
                if (change.prefix_endpoint_delta != 1)
                    return error.InvalidActivityChange;
                replaced_prefix_refs =
                    self.prefix_endpoints.get(removed_prefix) orelse 0;
                if (replaced_prefix_refs == 0)
                    return error.InvalidActivityChange;
                next_prefix_refs = if (std.mem.eql(
                    u8,
                    &removed_prefix,
                    &prefix,
                ))
                    current_prefix_refs
                else
                    try addDelta(current_prefix_refs, 1);
                next_counts.source_prefixes =
                    if (std.mem.eql(u8, &removed_prefix, &prefix))
                        self.counts.source_prefixes
                    else
                        self.counts.source_prefixes -
                            @as(u32, @intFromBool(
                                replaced_prefix_refs == 1,
                            )) +
                            @as(u32, @intFromBool(
                                current_prefix_refs == 0,
                            ));
            } else {
                next_prefix_refs = try addDelta(
                    current_prefix_refs,
                    change.prefix_endpoint_delta,
                );
                next_counts.source_prefixes = try categoryCountAfter(
                    self.counts.source_prefixes,
                    current_prefix_refs,
                    next_prefix_refs,
                );
            }
            if (current_prefix_refs == 0 and next_prefix_refs != 0)
                try self.prefix_endpoints.ensureUnusedCapacity(allocator, 1);
        } else if (change.prefix_endpoint_delta != 0) {
            return error.InvalidActivityChange;
        }

        self.counts = next_counts;
        if (next_torrent.sessions == 0) {
            _ = self.torrents.remove(change.info_hash);
        } else if (self.torrents.getPtr(change.info_hash)) |activity| {
            activity.* = next_torrent;
        } else {
            self.torrents.putAssumeCapacity(
                change.info_hash,
                next_torrent,
            );
        }

        if (change.source_prefix) |prefix| {
            if (change.replaced_source_prefix) |removed_prefix| {
                if (!std.mem.eql(u8, &removed_prefix, &prefix)) {
                    if (replaced_prefix_refs == 1) {
                        _ = self.prefix_endpoints.remove(removed_prefix);
                    } else {
                        self.prefix_endpoints.getPtr(removed_prefix).?.* =
                            replaced_prefix_refs - 1;
                    }
                }
            }
            if (next_prefix_refs == 0) {
                _ = self.prefix_endpoints.remove(prefix);
            } else if (self.prefix_endpoints.getPtr(prefix)) |refs| {
                refs.* = next_prefix_refs;
            } else {
                self.prefix_endpoints.putAssumeCapacity(
                    prefix,
                    next_prefix_refs,
                );
            }
        }
    }
};

const manager_shard_count = 64;

const ManagerShard = struct {
    // Writers hold the stripe mutex. A zero lets an unchanged, unmetered
    // renewal avoid the mutex without forgetting to reset a prior bucket.
    initialized_rates: std.atomic.Value(usize) = .init(0),
    mutex: std.Io.Mutex = .init,
    states: std.AutoHashMapUnmanaged(u64, State) = .empty,
};

pub const Manager = struct {
    io: std.Io,
    allocator: std.mem.Allocator,
    max_states: usize,
    state_count: std.atomic.Value(usize) = .init(0),
    shards: [manager_shard_count]ManagerShard = @splat(.{}),

    pub fn init(
        io: std.Io,
        allocator: std.mem.Allocator,
        max_states: usize,
    ) Manager {
        return .{
            .io = io,
            .allocator = allocator,
            .max_states = max_states,
        };
    }

    pub fn deinit(self: *Manager) void {
        for (&self.shards) |*shard| {
            var iterator = shard.states.valueIterator();
            while (iterator.next()) |state| state.deinit(self.allocator);
            shard.states.deinit(self.allocator);
        }
        self.* = undefined;
    }

    pub fn needsRateReset(self: *const Manager, user_id: u64) bool {
        return self.shards[@intCast(user_id % manager_shard_count)].initialized_rates.load(.acquire) != 0;
    }

    pub fn lock(self: *Manager, user_id: u64) !Guard {
        if (user_id == 0) return error.InvalidPrincipal;
        const shard = &self.shards[@intCast(user_id % manager_shard_count)];
        shard.mutex.lockUncancelable(self.io);
        errdefer shard.mutex.unlock(self.io);
        if (shard.states.getPtr(user_id)) |state| {
            return .{
                .manager = self,
                .shard = shard,
                .user_id = user_id,
                .state = state,
            };
        }
        if (!reserveState(&self.state_count, self.max_states))
            return error.ActivityCapacityExceeded;
        errdefer _ = self.state_count.fetchSub(1, .monotonic);
        const entry = try shard.states.getOrPut(self.allocator, user_id);
        std.debug.assert(!entry.found_existing);
        entry.value_ptr.* = .{};
        return .{
            .manager = self,
            .shard = shard,
            .user_id = user_id,
            .state = entry.value_ptr,
        };
    }

    pub fn lockExisting(self: *Manager, user_id: u64) ?Guard {
        if (user_id == 0) return null;
        const shard = &self.shards[@intCast(user_id % manager_shard_count)];
        shard.mutex.lockUncancelable(self.io);
        const state = shard.states.getPtr(user_id) orelse {
            shard.mutex.unlock(self.io);
            return null;
        };
        return .{
            .manager = self,
            .shard = shard,
            .user_id = user_id,
            .state = state,
        };
    }

    pub fn counts(self: *Manager, user_id: u64) ?Counts {
        const shard = &self.shards[@intCast(user_id % manager_shard_count)];
        shard.mutex.lockUncancelable(self.io);
        defer shard.mutex.unlock(self.io);
        return if (shard.states.get(user_id)) |state| state.counts else null;
    }

    pub const Guard = struct {
        manager: *Manager,
        shard: *ManagerShard,
        user_id: u64,
        state: *State,
        released: bool = false,

        pub fn reserve(
            self: *Guard,
            limits: Limits,
            change: Change,
        ) !?Rejection {
            if (try self.state.check(limits, change)) |rejection|
                return rejection;
            try self.state.reserveCapacity(self.manager.allocator, change);
            return null;
        }

        pub fn commit(self: *Guard, change: Change) void {
            self.state.apply(self.manager.allocator, change) catch
                @panic("principal activity invariant violated");
        }

        pub fn reserveRate(
            self: *Guard,
            limits: Limits,
            now_seconds: u64,
        ) ?RateReservation {
            const was_initialized = self.state.rate_initialized;
            const reservation = self.state.reserveRate(limits, now_seconds);
            if (was_initialized and !self.state.rate_initialized) {
                _ = self.shard.initialized_rates.fetchSub(1, .release);
            }
            return reservation;
        }

        pub fn commitRate(
            self: *Guard,
            limits: Limits,
            reservation: RateReservation,
        ) void {
            const was_initialized = self.state.rate_initialized;
            self.state.commitRate(limits, reservation);
            if (!was_initialized and self.state.rate_initialized) {
                _ = self.shard.initialized_rates.fetchAdd(1, .release);
            }
        }

        pub fn deinit(self: *Guard) void {
            if (self.released) return;
            if (self.state.empty()) {
                const removed = self.shard.states.fetchRemove(self.user_id).?;
                var state = removed.value;
                state.deinit(self.manager.allocator);
                _ = self.manager.state_count.fetchSub(1, .monotonic);
            }
            self.shard.mutex.unlock(self.manager.io);
            self.released = true;
        }
    };
};

fn reserveState(counter: *std.atomic.Value(usize), limit: usize) bool {
    var current = counter.load(.monotonic);
    while (current < limit) {
        if (counter.cmpxchgWeak(
            current,
            current + 1,
            .monotonic,
            .monotonic,
        )) |observed| {
            current = observed;
        } else {
            return true;
        }
    }
    return false;
}

/// Canonical anti-sharing/concurrency prefix: IPv4 /24 and IPv6 /64.
pub fn prefixKey(address: types.IpAddress) PrefixKey {
    var key: PrefixKey = @splat(0);
    switch (address) {
        .v4 => |bytes| {
            key[0] = 4;
            @memcpy(key[1..4], bytes[0..3]);
        },
        .v6 => |bytes| {
            key[0] = 6;
            @memcpy(key[1..9], bytes[0..8]);
        },
    }
    return key;
}

fn validateChange(change: Change) !void {
    for ([_]i8{
        change.session_delta,
        change.leech_session_delta,
        change.seed_session_delta,
        change.prefix_endpoint_delta,
    }) |delta| {
        if (delta < -1 or delta > 1) return error.InvalidActivityChange;
    }
    if (change.leech_session_delta + change.seed_session_delta !=
        change.session_delta)
        return error.InvalidActivityChange;
    if (change.replaced_source_prefix != null and
        (change.source_prefix == null or change.prefix_endpoint_delta != 1))
        return error.InvalidActivityChange;
}

fn addDelta(current: u32, delta: i8) !u32 {
    if (delta >= 0)
        return std.math.add(u32, current, @intCast(delta)) catch
            error.InvalidActivityChange;
    return std.math.sub(u32, current, @intCast(-delta)) catch
        error.InvalidActivityChange;
}

fn categoryCountAfter(
    current_categories: u32,
    current_members: u32,
    next_members: u32,
) !u32 {
    if (current_members == 0 and next_members != 0)
        return std.math.add(u32, current_categories, 1) catch
            error.InvalidActivityChange;
    if (current_members != 0 and next_members == 0)
        return std.math.sub(u32, current_categories, 1) catch
            error.InvalidActivityChange;
    return current_categories;
}

test "principal activity enforces only new excess state" {
    var state: State = .{};
    defer state.deinit(std.testing.allocator);
    const limits: Limits = .{
        .max_sessions = 2,
        .max_leech_torrents = 1,
        .max_seed_torrents = 0,
        .max_sessions_per_torrent = 1,
        .max_source_prefixes = 1,
    };
    const prefix = prefixKey(.{ .v6 = .{
        0x20, 1, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    } });
    const first: Change = .{
        .info_hash = @splat(0x10),
        .session_delta = 1,
        .leech_session_delta = 1,
        .source_prefix = prefix,
        .prefix_endpoint_delta = 1,
    };
    try std.testing.expectEqual(@as(?Rejection, null), try state.check(limits, first));
    try state.apply(std.testing.allocator, first);
    try std.testing.expectEqual(@as(u32, 1), state.counts.sessions);
    try std.testing.expectEqual(
        Rejection.sessions_per_torrent_limit,
        (try state.check(limits, first)).?,
    );
    // A renewal creates no new state and remains valid at every limit.
    try std.testing.expectEqual(
        @as(?Rejection, null),
        try state.check(limits, .{ .info_hash = @splat(0x10) }),
    );
    // An established leecher may become a seeder for recovery even when the
    // configured new-seed-torrent limit is zero.
    const recovery: Change = .{
        .info_hash = @splat(0x10),
        .leech_session_delta = -1,
        .seed_session_delta = 1,
        .seed_recovery = true,
    };
    try std.testing.expectEqual(
        @as(?Rejection, null),
        try state.check(limits, recovery),
    );
    try state.apply(std.testing.allocator, recovery);
    try std.testing.expectEqual(@as(u32, 0), state.counts.leech_torrents);
    try std.testing.expectEqual(@as(u32, 1), state.counts.seed_torrents);
    // Cleanup remains valid and releases all activity.
    const stop: Change = .{
        .info_hash = @splat(0x10),
        .session_delta = -1,
        .seed_session_delta = -1,
        .source_prefix = prefix,
        .prefix_endpoint_delta = -1,
        .stopped = true,
    };
    try std.testing.expectEqual(@as(?Rejection, null), try state.check(limits, stop));
    try state.apply(std.testing.allocator, stop);
    try std.testing.expectEqual(Counts{}, state.counts);
}

test "principal prefixes coalesce IPv4 /24 and IPv6 /64" {
    try std.testing.expectEqual(
        prefixKey(.{ .v4 = .{ 192, 0, 2, 1 } }),
        prefixKey(.{ .v4 = .{ 192, 0, 2, 250 } }),
    );
    try std.testing.expectEqual(
        prefixKey(.{ .v6 = .{
            0xfd, 1, 2, 3, 4, 5, 6, 7, 0, 0, 0, 0, 0, 0, 0, 1,
        } }),
        prefixKey(.{ .v6 = .{
            0xfd, 1, 2, 3, 4, 5, 6, 7, 9, 9, 9, 9, 9, 9, 9, 9,
        } }),
    );
}

test "manager guard reserves atomically and removes empty principals" {
    var manager = Manager.init(std.testing.io, std.testing.allocator, 16);
    defer manager.deinit();
    const change: Change = .{
        .info_hash = @splat(0x33),
        .session_delta = 1,
        .leech_session_delta = 1,
    };
    {
        var guard = try manager.lock(7);
        defer guard.deinit();
        try std.testing.expectEqual(
            @as(?Rejection, null),
            try guard.reserve(.{ .max_sessions = 1 }, change),
        );
        guard.commit(change);
    }
    try std.testing.expectEqual(@as(u32, 1), manager.counts(7).?.sessions);
    {
        var guard = try manager.lock(7);
        defer guard.deinit();
        const stop: Change = .{
            .info_hash = @splat(0x33),
            .session_delta = -1,
            .leech_session_delta = -1,
            .stopped = true,
        };
        try std.testing.expectEqual(
            @as(?Rejection, null),
            try guard.reserve(.{}, stop),
        );
        guard.commit(stop);
    }
    try std.testing.expectEqual(@as(?Counts, null), manager.counts(7));
}

test "10000 mixed principal transitions agree with an independent model" {
    const RefSession = struct {
        active: bool = false,
        seeder: bool = false,
        torrent: u8 = 0,
        prefix: u8 = 0,
    };
    const limits: Limits = .{
        .max_sessions = 20,
        .max_leech_torrents = 5,
        .max_seed_torrents = 4,
        .max_sessions_per_torrent = 3,
        .max_source_prefixes = 6,
    };
    var state: State = .{};
    defer state.deinit(std.testing.allocator);
    var model: [64]RefSession = @splat(.{});
    var random: u64 = 0x243f_6a88_85a3_08d3;

    for (0..10_000) |_| {
        random = activityRandom(random);
        const index: usize = @intCast(random % model.len);
        random = activityRandom(random);
        const operation = random % 5;
        const before = referenceCounts(&model);
        var candidate = model;
        var change: Change = .{
            .info_hash = activityInfoHash(model[index].torrent),
        };

        if (!model[index].active) {
            const torrent: u8 = @intCast((random >> 8) % 12);
            const prefix: u8 = @intCast((random >> 16) % 12);
            const seeder = (random & 1) != 0;
            change = .{
                .info_hash = activityInfoHash(torrent),
                .session_delta = 1,
                .leech_session_delta = if (seeder) 0 else 1,
                .seed_session_delta = if (seeder) 1 else 0,
                .source_prefix = activityPrefix(prefix),
                .prefix_endpoint_delta = 1,
            };
            candidate[index] = .{
                .active = true,
                .seeder = seeder,
                .torrent = torrent,
                .prefix = prefix,
            };
        } else switch (operation) {
            0 => {},
            1 => {
                const next_seeder = !model[index].seeder;
                change.leech_session_delta = if (next_seeder) -1 else 1;
                change.seed_session_delta = if (next_seeder) 1 else -1;
                change.seed_recovery = next_seeder and
                    (random & 0x20) != 0;
                candidate[index].seeder = next_seeder;
            },
            2 => {
                var next_prefix: u8 = @intCast((random >> 24) % 12);
                if (next_prefix == model[index].prefix)
                    next_prefix = (next_prefix + 1) % 12;
                change.source_prefix = activityPrefix(next_prefix);
                change.prefix_endpoint_delta = 1;
                change.replaced_source_prefix =
                    activityPrefix(model[index].prefix);
                candidate[index].prefix = next_prefix;
            },
            3 => {
                change.session_delta = -1;
                change.leech_session_delta =
                    if (model[index].seeder) 0 else -1;
                change.seed_session_delta =
                    if (model[index].seeder) -1 else 0;
                change.source_prefix = activityPrefix(model[index].prefix);
                change.prefix_endpoint_delta = -1;
                change.stopped = true;
                candidate[index].active = false;
            },
            else => {},
        }
        const after = referenceCounts(&candidate);
        const expected: ?Rejection =
            referenceRejection(
                before,
                after,
                referenceTorrentSessions(
                    &candidate,
                    activityTorrentIndex(change.info_hash),
                ),
                limits,
                change,
            );
        try std.testing.expectEqual(expected, try state.check(limits, change));
        if (expected == null) {
            try state.reserveCapacity(std.testing.allocator, change);
            try state.apply(std.testing.allocator, change);
            model = candidate;
        }

        const actual_reference = referenceCounts(&model);
        try std.testing.expectEqual(actual_reference.counts, state.counts);
        try std.testing.expectEqual(
            @as(u32, @intCast(state.torrents.count())),
            actual_reference.active_torrents,
        );
        try std.testing.expectEqual(
            @as(u32, @intCast(state.prefix_endpoints.count())),
            actual_reference.counts.source_prefixes,
        );
        for (0..12) |torrent_index| {
            const activity = state.torrents.get(
                activityInfoHash(@intCast(torrent_index)),
            ) orelse TorrentActivity{};
            const expected_activity = referenceTorrentActivity(
                &model,
                @intCast(torrent_index),
            );
            try std.testing.expectEqual(
                expected_activity.sessions,
                activity.sessions,
            );
            try std.testing.expectEqual(
                expected_activity.leech_sessions,
                activity.leech_sessions,
            );
            try std.testing.expectEqual(
                expected_activity.seed_sessions,
                activity.seed_sessions,
            );
        }
    }
}

const ReferenceCounts = struct {
    counts: Counts,
    active_torrents: u32,
};

fn referenceCounts(model: anytype) ReferenceCounts {
    var torrent_sessions: [12]u32 = @splat(0);
    var leech_sessions: [12]u32 = @splat(0);
    var seed_sessions: [12]u32 = @splat(0);
    var prefix_refs: [12]u32 = @splat(0);
    var sessions: u32 = 0;
    for (model) |session| {
        if (!session.active) continue;
        sessions += 1;
        torrent_sessions[session.torrent] += 1;
        if (session.seeder)
            seed_sessions[session.torrent] += 1
        else
            leech_sessions[session.torrent] += 1;
        prefix_refs[session.prefix] += 1;
    }
    var result: ReferenceCounts = .{
        .counts = .{ .sessions = sessions },
        .active_torrents = 0,
    };
    for (torrent_sessions, 0..) |count, index| {
        result.active_torrents += @intFromBool(count != 0);
        result.counts.leech_torrents +=
            @intFromBool(leech_sessions[index] != 0);
        result.counts.seed_torrents +=
            @intFromBool(seed_sessions[index] != 0);
    }
    for (prefix_refs) |count|
        result.counts.source_prefixes += @intFromBool(count != 0);
    return result;
}

fn referenceTorrentActivity(model: anytype, torrent: u8) TorrentActivity {
    var result: TorrentActivity = .{};
    for (model) |session| {
        if (!session.active or session.torrent != torrent) continue;
        result.sessions += 1;
        if (session.seeder)
            result.seed_sessions += 1
        else
            result.leech_sessions += 1;
    }
    return result;
}

fn referenceTorrentSessions(model: anytype, torrent: u8) u32 {
    return referenceTorrentActivity(model, torrent).sessions;
}

fn referenceRejection(
    before: ReferenceCounts,
    after: ReferenceCounts,
    after_torrent_sessions: u32,
    limits: Limits,
    change: Change,
) ?Rejection {
    if (change.stopped) return null;
    if (change.session_delta > 0 and
        after.counts.sessions > limits.max_sessions)
        return .session_limit;
    if (change.session_delta > 0 and
        after_torrent_sessions > limits.max_sessions_per_torrent)
        return .sessions_per_torrent_limit;
    if (after.counts.leech_torrents > before.counts.leech_torrents and
        after.counts.leech_torrents > limits.max_leech_torrents)
        return .leech_torrent_limit;
    if (!change.seed_recovery and
        after.counts.seed_torrents > before.counts.seed_torrents and
        after.counts.seed_torrents > limits.max_seed_torrents)
        return .seed_torrent_limit;
    if (after.counts.source_prefixes > before.counts.source_prefixes and
        after.counts.source_prefixes > limits.max_source_prefixes)
        return .source_prefix_limit;
    return null;
}

fn activityInfoHash(torrent: u8) types.InfoHash {
    return @splat(torrent + 1);
}

fn activityTorrentIndex(info_hash: types.InfoHash) u8 {
    return info_hash[0] - 1;
}

fn activityPrefix(prefix: u8) PrefixKey {
    var result: PrefixKey = @splat(0);
    result[0] = 6;
    result[1] = prefix;
    return result;
}

fn activityRandom(value: u64) u64 {
    var result = value;
    result ^= result << 13;
    result ^= result >> 7;
    result ^= result << 17;
    return result;
}
