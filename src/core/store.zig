const std = @import("std");
const types = @import("../types.zig");
const principal_activity = @import("principal_activity.zig");
const session_set = @import("session_set.zig");
const maintenance = @import("maintenance.zig");
const locality = @import("locality.zig");

pub const StoreError = error{
    SwarmNotFound,
    AccessDenied,
    ActivityCapacityExceeded,
    InvalidCompletion,
    InvalidPrincipal,
    InvalidPort,
    CapacityExceeded,
    SessionOwnerMismatch,
    SessionIncarnationExhausted,
    PrincipalSessionLimit,
    PrincipalLeechTorrentLimit,
    PrincipalSeedTorrentLimit,
    PrincipalRateLimit,
    PrincipalMinimumInterval,
    PrincipalTorrentSessionLimit,
    PrincipalSourcePrefixLimit,
    HeuristicQuarantine,
} || std.mem.Allocator.Error;

pub const Options = struct {
    shard_count: usize = 1024,
    max_swarms: usize = 2_000_000,
    max_peers: usize = 20_000_000,
    max_peers_per_swarm: usize = 200_000,
    max_sessions: usize = 20_000_000,
    max_sessions_per_swarm: usize = 200_000,
    max_endpoints_per_session: u8 = 4,
    max_endpoints_per_family: u8 = 2,
    max_numwant: u16 = 200,
    auto_register_public: bool = true,
    announce_interval_seconds: u32 = 1800,
    peer_timeout_seconds: u64 = 2700,
    empty_swarm_timeout_seconds: u64 = 86_400,
};

pub const SnapshotRecord = struct {
    info_hash: types.InfoHash,
    access: types.Access,
    groups: u64,
    completed: u64,
    registered: bool,
};

pub const PolicyRule = struct {
    access: types.Access,
    groups: u64,
    completed: u64 = 0,
};

/// A copy for the trusted owner. Includes private and denied registrations.
pub const ManagementEntry = struct {
    info_hash: types.InfoHash,
    access: types.Access,
    groups: u64,
    completed: u64,
    registered: bool,
    endpoints: usize,
    sessions: usize,
    seeds: usize,

    fn copy(hash: types.InfoHash, swarm: *const Swarm) ManagementEntry {
        return .{
            .info_hash = hash,
            .access = swarm.access,
            .groups = swarm.groups,
            .completed = swarm.completed,
            .registered = swarm.registered,
            .endpoints = swarm.peerCount(),
            .sessions = swarm.sessionCount(),
            .seeds = swarm.seedCount(),
        };
    }
};

pub const PublicScrapeEntry = struct {
    info_hash: types.InfoHash,
    stats: types.ScrapeStats,
};

pub const PublicScrapeBatch = struct {
    written: usize,
    visited: usize,
    done: bool,
};

/// Metadata produced by the exact locked session mutation. Accounting code
/// consumes this value instead of re-deriving identity or sequence after the
/// shard lock has been released.
pub const AnnounceTransition = struct {
    session_tag: session_set.SessionTag,
    session_sequence: u64,
    session_incarnation: u64,
    event: types.Event,
    inserted_session: bool = false,
    inserted_endpoint: bool = false,
    endpoint_retention_skipped: bool = false,
    removed_endpoint: bool = false,
    removed_session: bool = false,
    completion_transition: bool = false,
    seeder_after: bool = false,
};

pub const ExpireShard = struct {
    removed_endpoints: usize = 0,
    /// Due swarms visited plus endpoints checked.
    work: usize = 0,
    /// False when the budget ran out. Call again to continue.
    done: bool = false,
};

/// Work under one shard lock, plus at most about 200 sessions.
const lock_quantum = 256;
const sweep_group = 64;
const never = std.math.maxInt(u64);

const Swarm = struct {
    info_hash: types.InfoHash,
    access: types.Access,
    groups: u64,
    completed: u64 = 0,
    last_activity_seconds: u64,
    registered: bool,
    sweep_index: usize,
    sessions: session_set.SessionSet = .{},

    fn deinit(self: *Swarm, allocator: std.mem.Allocator) void {
        self.sessions.deinit(allocator);
    }

    fn peerCount(self: *const Swarm) usize {
        return self.sessions.endpointCount();
    }

    fn sessionCount(self: *const Swarm) usize {
        return self.sessions.count();
    }

    fn visibleSessionCount(self: *const Swarm) usize {
        return self.sessions.visibleCount();
    }

    fn seedCount(self: *const Swarm) usize {
        return self.sessions.seed_count;
    }

    fn clearPeers(
        self: *Swarm,
        allocator: std.mem.Allocator,
        observer: ?session_set.RemovalObserver,
    ) ClearCounts {
        const counts: ClearCounts = .{
            .endpoints = self.peerCount(),
            .sessions = self.sessionCount(),
            .seeds = self.seedCount(),
            .multi_endpoint_sessions = self.sessions.multiEndpointCount(),
        };
        if (observer) |value| self.sessions.notifyAllRemovals(value);
        self.sessions.deinit(allocator);
        self.sessions = .{};
        return counts;
    }
};

const RemovalContext = struct {
    store: *Store,
    info_hash: types.InfoHash,
};

fn observeRemoval(context: *anyopaque, removal: session_set.Removal) void {
    if (removal.owner_id == 0) return;
    const removal_context: *RemovalContext = @ptrCast(@alignCast(context));
    var guard = removal_context.store.activity.lockExisting(
        removal.owner_id,
    ) orelse @panic("missing principal activity during session removal");
    defer guard.deinit();
    const change = removalChange(removal_context.info_hash, removal);
    guard.commit(change);
}

fn removalChange(
    info_hash: types.InfoHash,
    removal: session_set.Removal,
) principal_activity.Change {
    return .{
        .info_hash = info_hash,
        .session_delta = if (removal.removed_session) -1 else 0,
        .leech_session_delta = if (removal.removed_session and
            !removal.seeder) -1 else 0,
        .seed_session_delta = if (removal.removed_session and
            removal.seeder) -1 else 0,
        .source_prefix = principal_activity.prefixKey(removal.address),
        .prefix_endpoint_delta = -1,
        .stopped = true,
    };
}

fn upsertActivityChange(
    info_hash: types.InfoHash,
    inspection: session_set.ActivityInspection,
    address: types.IpAddress,
    seeder: bool,
) principal_activity.Change {
    var change: principal_activity.Change = .{ .info_hash = info_hash };
    switch (inspection.preview) {
        .insert_session => {
            change.session_delta = 1;
            if (seeder)
                change.seed_session_delta = 1
            else
                change.leech_session_delta = 1;
            change.source_prefix = principal_activity.prefixKey(address);
            change.prefix_endpoint_delta = 1;
        },
        .insert_endpoint => {
            change.source_prefix = principal_activity.prefixKey(address);
            change.prefix_endpoint_delta = 1;
        },
        .replace_stale_endpoint => {
            change.source_prefix = principal_activity.prefixKey(address);
            change.prefix_endpoint_delta = 1;
            change.replaced_source_prefix = principal_activity.prefixKey(
                inspection.replaced_address.?,
            );
        },
        .renewal, .session_only_renewal => {},
    }
    if (inspection.seeder_before) |was_seeder| {
        if (was_seeder != seeder) {
            change.leech_session_delta = if (seeder) -1 else 1;
            change.seed_session_delta = if (seeder) 1 else -1;
            change.seed_recovery = seeder;
        }
    }
    return change;
}

fn limitError(rejection: principal_activity.Rejection) StoreError {
    return switch (rejection) {
        .session_limit => error.PrincipalSessionLimit,
        .leech_torrent_limit => error.PrincipalLeechTorrentLimit,
        .seed_torrent_limit => error.PrincipalSeedTorrentLimit,
        .sessions_per_torrent_limit => error.PrincipalTorrentSessionLimit,
        .source_prefix_limit => error.PrincipalSourcePrefixLimit,
    };
}

fn reserveActivity(
    guard: *principal_activity.Manager.Guard,
    limits: types.PrincipalLimits,
    change: principal_activity.Change,
) StoreError!?principal_activity.Rejection {
    return guard.reserve(limits, change) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidActivityChange => @panic("invalid principal activity reservation"),
    };
}

const ClearCounts = struct {
    endpoints: usize = 0,
    sessions: usize = 0,
    seeds: usize = 0,
    multi_endpoint_sessions: usize = 0,

    fn add(self: *ClearCounts, other: ClearCounts) void {
        self.endpoints += other.endpoints;
        self.sessions += other.sessions;
        self.seeds += other.seeds;
        self.multi_endpoint_sessions += other.multi_endpoint_sessions;
    }
};

const Shard = struct {
    mutex: std.Io.Mutex = .init,
    swarms: std.AutoHashMapUnmanaged(types.InfoHash, *Swarm) = .empty,
    removals: maintenance.Removals = .{},
    /// Every swarm, in no particular order. `sweep_index` points back.
    sweep: std.ArrayList(Scheduled) = .empty,
    /// The earliest `due` in each run of `sweep_group` entries, or earlier.
    sweep_groups: std.ArrayList(u64) = .empty,

    /// `due` is never later than the first moment at which the swarm can have
    /// something to clean up. It may be earlier: renewals do not touch it.
    const Scheduled = struct { due: u64, swarm: *Swarm };

    fn ensureUnused(self: *Shard, allocator: std.mem.Allocator, additional: usize) !void {
        try self.sweep.ensureUnusedCapacity(allocator, additional);
        try self.sweep_groups.ensureUnusedCapacity(allocator, additional / sweep_group + 1);
    }

    fn appendAssumeCapacity(self: *Shard, swarm: *Swarm, due: u64) void {
        swarm.sweep_index = self.sweep.items.len;
        self.sweep.appendAssumeCapacity(.{ .due = due, .swarm = swarm });
        if (swarm.sweep_index % sweep_group == 0)
            self.sweep_groups.appendAssumeCapacity(never);
        self.scheduleBy(swarm, due);
    }

    /// Moves a swarm's due time forward if it is later than `due`.
    fn scheduleBy(self: *Shard, swarm: *const Swarm, due: u64) void {
        const entry = &self.sweep.items[swarm.sweep_index];
        entry.due = @min(entry.due, due);
        const group = &self.sweep_groups.items[swarm.sweep_index / sweep_group];
        group.* = @min(group.*, entry.due);
    }

    /// Unlinks a swarm. The caller still owns its peers and memory.
    fn remove(self: *Shard, hash: types.InfoHash) ?*Swarm {
        const swarm = (self.swarms.fetchRemove(hash) orelse return null).value;
        self.removals.note(&self.swarms, std.hash_map.AutoContext(types.InfoHash){});
        const last_index = self.sweep.items.len - 1;
        _ = self.sweep.swapRemove(swarm.sweep_index);
        if (last_index % sweep_group == 0) _ = self.sweep_groups.pop();
        if (swarm.sweep_index != last_index) {
            const moved = self.sweep.items[swarm.sweep_index];
            moved.swarm.sweep_index = swarm.sweep_index;
            self.scheduleBy(moved.swarm, moved.due);
        }
        return swarm;
    }
};

pub const Store = struct {
    io: std.Io,
    allocator: std.mem.Allocator,
    shards: []Shard,
    shard_seed: u64,
    session_secret: [16]u8,
    options: Options,
    swarm_count: std.atomic.Value(usize) = .init(0),
    peer_count: std.atomic.Value(usize) = .init(0),
    session_count: std.atomic.Value(usize) = .init(0),
    multi_endpoint_session_count: std.atomic.Value(usize) = .init(0),
    seed_count: std.atomic.Value(usize) = .init(0),
    sweep_cursor: std.atomic.Value(usize) = .init(0),
    activity: principal_activity.Manager,
    /// Sites and links for peer selection (docs/local-networks.md); null
    /// picks peers at random. The owner changes it only while no announce
    /// runs: the server holds the exclusive policy gate.
    locality: ?*const locality.Table = null,

    pub fn init(io: std.Io, allocator: std.mem.Allocator, options: Options) !Store {
        if (!std.math.isPowerOfTwo(options.shard_count)) return error.InvalidShardCount;
        if (options.max_endpoints_per_session == 0 or
            options.max_endpoints_per_session >
                session_set.max_endpoints_per_session or
            options.max_endpoints_per_family == 0 or
            options.max_endpoints_per_family >
                options.max_endpoints_per_session or
            options.max_endpoints_per_family >
                session_set.max_endpoints_per_family)
            return error.InvalidEndpointLimit;
        const shards = try allocator.alloc(Shard, options.shard_count);
        for (shards) |*shard| shard.* = .{};
        var shard_seed: u64 = undefined;
        io.random(std.mem.asBytes(&shard_seed));
        var session_secret: [16]u8 = undefined;
        io.random(&session_secret);
        return .{
            .io = io,
            .allocator = allocator,
            .shards = shards,
            .shard_seed = shard_seed,
            .session_secret = session_secret,
            .options = options,
            .activity = principal_activity.Manager.init(
                io,
                allocator,
                options.max_sessions,
            ),
        };
    }

    pub fn deinit(self: *Store) void {
        for (self.shards) |*shard| {
            var iterator = shard.swarms.valueIterator();
            while (iterator.next()) |swarm_ptr| {
                const swarm = swarm_ptr.*;
                swarm.deinit(self.allocator);
                self.allocator.destroy(swarm);
            }
            shard.swarms.deinit(self.allocator);
            shard.sweep.deinit(self.allocator);
            shard.sweep_groups.deinit(self.allocator);
        }
        self.allocator.free(self.shards);
        self.activity.deinit();
        self.* = undefined;
    }

    fn shardFor(self: *Store, hash: types.InfoHash) *Shard {
        return &self.shards[self.shardIndex(hash)];
    }

    fn reserve(counter: *std.atomic.Value(usize), limit: usize) bool {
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

    fn adjustSeedCount(self: *Store, before: u32, after: u32) void {
        if (after > before) {
            _ = self.seed_count.fetchAdd(@as(usize, after - before), .monotonic);
        } else if (before > after) {
            _ = self.seed_count.fetchSub(@as(usize, before - after), .monotonic);
        }
    }

    pub fn registerSwarm(
        self: *Store,
        hash: types.InfoHash,
        access: types.Access,
        groups: u64,
        now_seconds: u64,
    ) !void {
        try self.registerManaged(hash, .{ .access = access, .groups = groups }, now_seconds);
    }

    /// Also used on removal so session, quota and endpoint counters stay paired.
    fn evictLocked(self: *Store, hash: types.InfoHash, swarm: *Swarm) void {
        var ctx: RemovalContext = .{ .store = self, .info_hash = hash };
        const old = swarm.clearPeers(self.allocator, .{ .context = &ctx, .on_removal = observeRemoval });
        _ = self.peer_count.fetchSub(old.endpoints, .monotonic);
        _ = self.session_count.fetchSub(old.sessions, .monotonic);
        _ = self.seed_count.fetchSub(old.seeds, .monotonic);
        _ = self.multi_endpoint_session_count.fetchSub(old.multi_endpoint_sessions, .monotonic);
    }

    pub fn registerManaged(self: *Store, hash: types.InfoHash, rule: PolicyRule, now_seconds: u64) !void {
        const shard = self.shardFor(hash);
        shard.mutex.lockUncancelable(self.io);
        defer shard.mutex.unlock(self.io);
        const swarm = shard.swarms.get(hash) orelse try self.createSwarmLocked(
            shard,
            hash,
            rule.access,
            rule.groups,
            now_seconds,
            true,
        );
        if (swarm.access != rule.access or (rule.access == .private and swarm.groups != rule.groups))
            self.evictLocked(hash, swarm);
        swarm.access = rule.access;
        swarm.groups = rule.groups;
        swarm.completed = @max(swarm.completed, rule.completed);
        swarm.registered = true;
    }

    pub fn removeManaged(self: *Store, hash: types.InfoHash) bool {
        const shard = self.shardFor(hash);
        shard.mutex.lockUncancelable(self.io);
        defer shard.mutex.unlock(self.io);
        const swarm = shard.remove(hash) orelse return false;
        self.evictLocked(hash, swarm);
        self.allocator.destroy(swarm);
        _ = self.swarm_count.fetchSub(1, .monotonic);
        return true;
    }

    pub fn lookupManaged(self: *Store, hash: types.InfoHash) ?ManagementEntry {
        const shard = self.shardFor(hash);
        shard.mutex.lockUncancelable(self.io);
        defer shard.mutex.unlock(self.io);
        return ManagementEntry.copy(hash, shard.swarms.get(hash) orelse return null);
    }

    pub fn managedBatch(self: *Store, index: usize, skip: usize, out: []ManagementEntry) PublicScrapeBatch {
        if (index >= self.shards.len) return .{ .written = 0, .visited = 0, .done = true };
        const shard = &self.shards[index];
        shard.mutex.lockUncancelable(self.io);
        defer shard.mutex.unlock(self.io);
        const remaining = shard.sweep.items.len -| skip;
        const n = @min(out.len, remaining);
        for (out[0..n], 0..) |*item, i| {
            const swarm = shard.sweep.items[skip + i].swarm;
            item.* = ManagementEntry.copy(swarm.info_hash, swarm);
        }
        return .{ .written = n, .visited = n, .done = n == remaining };
    }

    pub fn applyPolicy(
        self: *Store,
        scratch: std.mem.Allocator,
        candidate: *const std.AutoHashMapUnmanaged(types.InfoHash, PolicyRule),
        now_seconds: u64,
    ) !void {
        const Stage = struct {
            hash: types.InfoHash,
            rule: PolicyRule,
            node: ?*Swarm = null,
            inserted: bool = false,
        };

        var stages: std.ArrayList(Stage) = .empty;
        defer {
            for (stages.items) |stage| {
                if (!stage.inserted) {
                    if (stage.node) |node| self.allocator.destroy(node);
                }
            }
            stages.deinit(scratch);
        }
        try stages.ensureTotalCapacity(scratch, candidate.count());
        var candidate_iterator = candidate.iterator();
        while (candidate_iterator.next()) |entry| {
            const rule = entry.value_ptr.*;
            stages.appendAssumeCapacity(.{
                .hash = entry.key_ptr.*,
                .rule = rule,
            });
        }

        var remove_hashes: std.ArrayList(types.InfoHash) = .empty;
        defer remove_hashes.deinit(scratch);
        try remove_hashes.ensureTotalCapacity(
            scratch,
            self.swarm_count.load(.monotonic),
        );
        const missing_per_shard = try scratch.alloc(usize, self.shards.len);
        defer scratch.free(missing_per_shard);
        @memset(missing_per_shard, 0);

        for (self.shards) |*shard| shard.mutex.lockUncancelable(self.io);
        defer {
            var i = self.shards.len;
            while (i != 0) {
                i -= 1;
                self.shards[i].mutex.unlock(self.io);
            }
        }

        for (self.shards) |*shard| {
            var iterator = shard.swarms.iterator();
            while (iterator.next()) |entry| {
                const swarm = entry.value_ptr.*;
                if (swarm.registered and !candidate.contains(entry.key_ptr.*))
                    remove_hashes.appendAssumeCapacity(entry.key_ptr.*);
            }
        }
        var missing: usize = 0;
        for (stages.items) |stage| {
            const shard_index = self.shardIndex(stage.hash);
            if (!self.shards[shard_index].swarms.contains(stage.hash)) {
                missing += 1;
                missing_per_shard[shard_index] += 1;
            }
        }

        const current = self.swarm_count.load(.monotonic);
        const retained = current - remove_hashes.items.len;
        const effective = try std.math.add(usize, retained, missing);
        if (effective > self.options.max_swarms) return error.CapacityExceeded;
        for (self.shards, missing_per_shard) |*shard, additional| {
            if (additional != 0) {
                try shard.swarms.ensureUnusedCapacity(
                    self.allocator,
                    @intCast(additional),
                );
                try shard.ensureUnused(self.allocator, additional);
            }
        }
        for (stages.items) |*stage| {
            const shard = &self.shards[self.shardIndex(stage.hash)];
            if (shard.swarms.contains(stage.hash)) continue;
            const node = try self.allocator.create(Swarm);
            node.* = .{
                .info_hash = stage.hash,
                .access = stage.rule.access,
                .groups = stage.rule.groups,
                .completed = stage.rule.completed,
                .last_activity_seconds = now_seconds,
                .registered = true,
                .sweep_index = 0,
            };
            stage.node = node;
        }

        var cleared: ClearCounts = .{};
        for (remove_hashes.items) |hash| {
            const shard = &self.shards[self.shardIndex(hash)];
            const removed = shard.remove(hash).?;
            var removal_context: RemovalContext = .{
                .store = self,
                .info_hash = hash,
            };
            cleared.add(removed.clearPeers(self.allocator, .{
                .context = &removal_context,
                .on_removal = observeRemoval,
            }));
            self.allocator.destroy(removed);
        }

        for (stages.items) |*stage| {
            const shard = &self.shards[self.shardIndex(stage.hash)];
            if (shard.swarms.get(stage.hash)) |swarm| {
                if (swarm.access != stage.rule.access or
                    (stage.rule.access == .private and
                        swarm.groups != stage.rule.groups))
                {
                    var removal_context: RemovalContext = .{
                        .store = self,
                        .info_hash = stage.hash,
                    };
                    cleared.add(swarm.clearPeers(self.allocator, .{
                        .context = &removal_context,
                        .on_removal = observeRemoval,
                    }));
                }
                swarm.access = stage.rule.access;
                swarm.groups = stage.rule.groups;
                swarm.completed = @max(swarm.completed, stage.rule.completed);
                swarm.registered = true;
            } else {
                const node = stage.node.?;
                shard.appendAssumeCapacity(node, self.nextDue(node));
                shard.swarms.putAssumeCapacity(stage.hash, node);
                stage.inserted = true;
            }
        }
        if (cleared.endpoints != 0)
            _ = self.peer_count.fetchSub(cleared.endpoints, .monotonic);
        if (cleared.sessions != 0)
            _ = self.session_count.fetchSub(cleared.sessions, .monotonic);
        if (cleared.seeds != 0)
            _ = self.seed_count.fetchSub(cleared.seeds, .monotonic);
        if (cleared.multi_endpoint_sessions != 0)
            _ = self.multi_endpoint_session_count.fetchSub(
                cleared.multi_endpoint_sessions,
                .monotonic,
            );
        if (missing > remove_hashes.items.len) {
            _ = self.swarm_count.fetchAdd(
                missing - remove_hashes.items.len,
                .monotonic,
            );
        } else if (remove_hashes.items.len > missing) {
            _ = self.swarm_count.fetchSub(
                remove_hashes.items.len - missing,
                .monotonic,
            );
        }
    }

    pub fn shardIndex(self: *const Store, hash: types.InfoHash) usize {
        const hashed = std.hash.Wyhash.hash(self.shard_seed, &hash);
        return @as(usize, @truncate(hashed)) & (self.shards.len - 1);
    }

    fn createSwarmLocked(
        self: *Store,
        shard: *Shard,
        hash: types.InfoHash,
        access: types.Access,
        groups: u64,
        now_seconds: u64,
        registered: bool,
    ) !*Swarm {
        if (!reserve(&self.swarm_count, self.options.max_swarms))
            return error.CapacityExceeded;
        errdefer _ = self.swarm_count.fetchSub(1, .monotonic);
        const swarm = try self.allocator.create(Swarm);
        errdefer self.allocator.destroy(swarm);
        swarm.* = .{
            .info_hash = hash,
            .access = access,
            .groups = groups,
            .last_activity_seconds = now_seconds,
            .registered = registered,
            .sweep_index = 0,
        };
        try shard.ensureUnused(self.allocator, 1);
        try shard.swarms.put(self.allocator, hash, swarm);
        shard.appendAssumeCapacity(swarm, self.nextDue(swarm));
        return swarm;
    }

    fn authorize(swarm: *const Swarm, class: types.RequestClass) bool {
        return switch (class) {
            .public => swarm.access == .public,
            .private => |principal| swarm.access == .private and
                swarm.groups != 0 and
                (swarm.groups & principal.groups) != 0,
        };
    }

    pub fn announce(
        self: *Store,
        request: types.AnnounceRequest,
        result: *types.AnnounceResult,
    ) StoreError!void {
        var ignored: ?AnnounceTransition = null;
        return self.announceWithTransition(request, result, &ignored);
    }

    pub fn announceWithTransition(
        self: *Store,
        request: types.AnnounceRequest,
        result: *types.AnnounceResult,
        transition: *?AnnounceTransition,
    ) StoreError!void {
        return self.announceImpl(request, result, transition, true);
    }

    fn announceImpl(
        self: *Store,
        request: types.AnnounceRequest,
        result: *types.AnnounceResult,
        transition: *?AnnounceTransition,
        comptime shortcut_renewals: bool,
    ) StoreError!void {
        transition.* = null;
        result.reset();
        if (request.port == 0) return error.InvalidPort;
        if (request.event == .completed and request.left != 0) return error.InvalidCompletion;

        // Only immutable store configuration and request data are needed
        // for these hashes. Keep them out of the shared critical section.
        const wanted: usize = if (request.event == .stopped)
            0
        else
            @min(
                @min(request.numwant, self.options.max_numwant),
                types.max_numwant,
            );
        const random_seed = if (wanted == 0) 0 else self.sampleSeed(request);
        const session_tag = session_set.deriveTag(self.session_secret, request);
        const nearby: ?locality.View = if (self.locality) |table|
            (if (wanted != 0) table.view(request.source) else null)
        else
            null;

        const shard = self.shardFor(request.info_hash);
        shard.mutex.lockUncancelable(self.io);
        defer shard.mutex.unlock(self.io);

        var swarm = shard.swarms.get(request.info_hash) orelse blk: {
            if (request.request_class != .public or !self.options.auto_register_public)
                return error.SwarmNotFound;
            break :blk try self.createSwarmLocked(
                shard,
                request.info_hash,
                .public,
                0,
                request.now_seconds,
                false,
            );
        };
        if (!authorize(swarm, request.request_class)) return error.AccessDenied;
        if (swarm.access == .denied) return error.AccessDenied;

        swarm.last_activity_seconds = request.now_seconds;
        // True for the first peer of an empty swarm, or after a clock step.
        const oldest_before = swarm.sessions.oldest;
        defer if (swarm.sessions.oldest < oldest_before)
            shard.scheduleBy(swarm, self.nextDue(swarm));
        const seeder = request.left == 0;
        const completed = request.event == .completed;
        const replacement_cutoff =
            request.now_seconds -| self.options.peer_timeout_seconds;
        const endpoint: types.Endpoint = .{
            .address = request.source,
            .port = request.port,
        };
        const owner_id: u64 = switch (request.request_class) {
            .public => 0,
            .private => |principal| principal.id,
        };
        if (request.event == .stopped) {
            var activity_guard: ?principal_activity.Manager.Guard = null;
            defer if (activity_guard) |*guard| guard.deinit();
            var activity_change: ?principal_activity.Change = null;
            if (request.request_class == .private) {
                const principal = request.request_class.private;
                if (swarm.sessions.inspectStop(
                    session_tag,
                    request.source,
                )) |removal| {
                    if (removal.owner_id != principal.id)
                        return error.SessionOwnerMismatch;
                    activity_change = removalChange(
                        request.info_hash,
                        removal,
                    );
                    activity_guard = try self.activity.lock(principal.id);
                    if (try reserveActivity(
                        &activity_guard.?,
                        request.principal_limits,
                        activity_change.?,
                    )) |rejection| return limitError(rejection);
                }
            }
            const seeds_before = swarm.sessions.seed_count;
            var stopped = swarm.sessions.stop(
                self.allocator,
                session_tag,
                request.source,
            );
            if (!stopped.removed_endpoint and request.key_present) {
                stopped = try swarm.sessions.observeSessionOnlyStop(
                    session_tag,
                    owner_id,
                );
            }
            if (stopped.removed_endpoint and activity_change != null)
                activity_guard.?.commit(activity_change.?);
            if (stopped.removed_endpoint)
                _ = self.peer_count.fetchSub(1, .monotonic);
            if (stopped.removed_session) {
                _ = self.session_count.fetchSub(1, .monotonic);
                if (swarm.peerCount() == 0)
                    shard.scheduleBy(swarm, self.nextDue(swarm));
            }
            if (stopped.ceased_multi_endpoint)
                _ = self.multi_endpoint_session_count.fetchSub(
                    1,
                    .monotonic,
                );
            self.adjustSeedCount(seeds_before, swarm.sessions.seed_count);
            if (stopped.observed_session) {
                transition.* = .{
                    .session_tag = session_tag,
                    .session_sequence = stopped.announce_sequence,
                    .session_incarnation = stopped.session_incarnation,
                    .event = .stopped,
                    .removed_endpoint = stopped.removed_endpoint,
                    .removed_session = stopped.removed_session,
                    .seeder_after = stopped.was_seeder and
                        !stopped.removed_session,
                };
            }
        } else {
            const inspection = swarm.sessions.inspectUpsertWithLimits(
                session_tag,
                request.source,
                replacement_cutoff,
                self.options.max_endpoints_per_session,
                self.options.max_endpoints_per_family,
            );
            const preview = inspection.preview;
            if (request.quarantine_new_endpoints and
                preview != .renewal and preview != .session_only_renewal)
                return error.HeuristicQuarantine;
            if (preview == .renewal and request.event == .none and
                request.principal_limits.minimum_announce_interval_seconds !=
                    0 and
                request.now_seconds -| inspection.last_seen_seconds <
                    request.principal_limits.minimum_announce_interval_seconds)
                return error.PrincipalMinimumInterval;
            const inserting_session = preview == .insert_session;
            const inserting_endpoint =
                preview == .insert_session or preview == .insert_endpoint;
            if (inserting_session and
                swarm.sessionCount() >= self.options.max_sessions_per_swarm)
                return error.CapacityExceeded;
            if (inserting_endpoint and
                swarm.peerCount() >= self.options.max_peers_per_swarm)
                return error.CapacityExceeded;
            if (inserting_session and
                !reserve(&self.session_count, self.options.max_sessions))
                return error.CapacityExceeded;
            errdefer {
                if (inserting_session)
                    _ = self.session_count.fetchSub(1, .monotonic);
            }
            if (inserting_endpoint and
                !reserve(&self.peer_count, self.options.max_peers))
            {
                return error.CapacityExceeded;
            }
            errdefer {
                if (inserting_endpoint)
                    _ = self.peer_count.fetchSub(1, .monotonic);
            }
            var activity_guard: ?principal_activity.Manager.Guard = null;
            defer if (activity_guard) |*guard| guard.deinit();
            var activity_change: ?principal_activity.Change = null;
            var rate_reservation: ?principal_activity.RateReservation = null;
            if (request.request_class == .private) {
                if (!inserting_session and inspection.owner_id != owner_id)
                    return error.SessionOwnerMismatch;
                // Quotas constrain growth only. Unchanged renewals have
                // no torrent, session, role or source prefix delta. Rate
                // admission and a previous bucket reset still take the lock.
                const unchanged = shortcut_renewals and (preview == .renewal or preview == .session_only_renewal) and
                    inspection.seeder_before == seeder;
                if (!unchanged or request.principal_limits.requests_per_second != 0 or
                    self.activity.needsRateReset(owner_id))
                {
                    activity_guard = try self.activity.lock(owner_id);
                    rate_reservation = activity_guard.?.reserveRate(
                        request.principal_limits,
                        request.now_seconds,
                    ) orelse return error.PrincipalRateLimit;
                    if (!unchanged) {
                        activity_change = upsertActivityChange(
                            request.info_hash,
                            inspection,
                            request.source,
                            seeder,
                        );
                        if (try reserveActivity(
                            &activity_guard.?,
                            request.principal_limits,
                            activity_change.?,
                        )) |rejection| return limitError(rejection);
                    }
                }
            }
            const seeds_before = swarm.sessions.seed_count;
            const update = try swarm.sessions.upsertOwnedWithLimits(
                self.allocator,
                session_tag,
                endpoint,
                request.now_seconds,
                seeder,
                completed,
                request.event == .started and !seeder,
                replacement_cutoff,
                self.options.max_endpoints_per_session,
                self.options.max_endpoints_per_family,
                owner_id,
            );
            if (activity_change) |change|
                activity_guard.?.commit(change);
            if (rate_reservation) |reservation|
                activity_guard.?.commitRate(
                    request.principal_limits,
                    reservation,
                );
            if (inspection.visible != request.visible) {
                _ = swarm.sessions.setVisibility(session_tag, request.visible);
            }
            std.debug.assert(
                update.inserted_session == inserting_session and
                    update.inserted_endpoint == inserting_endpoint,
            );
            if (update.completion_transition) swarm.completed += 1;
            if (update.became_multi_endpoint)
                _ = self.multi_endpoint_session_count.fetchAdd(
                    1,
                    .monotonic,
                );
            self.adjustSeedCount(seeds_before, swarm.sessions.seed_count);
            transition.* = .{
                .session_tag = session_tag,
                .session_sequence = update.announce_sequence,
                .session_incarnation = update.session_incarnation,
                .event = request.event,
                .inserted_session = update.inserted_session,
                .inserted_endpoint = update.inserted_endpoint,
                .endpoint_retention_skipped = update.endpoint_retention_skipped,
                .completion_transition = update.completion_transition,
                .seeder_after = seeder,
            };
        }

        result.complete = @intCast(@min(
            @as(u64, swarm.sessions.seed_count),
            std.math.maxInt(u32),
        ));
        const total = swarm.visibleSessionCount();
        result.incomplete = @intCast(@min(total - result.complete, std.math.maxInt(u32)));
        result.downloaded = swarm.completed;
        result.interval_seconds = self.options.announce_interval_seconds;

        // Clean-up may lag behind the timeout. Replies do not.
        if (wanted != 0) swarm.sessions.sampleLive(
            result,
            wanted,
            session_tag,
            request.source,
            if (request.response_mode == .same_family) request.source.family() else null,
            random_seed,
            replacement_cutoff,
            if (nearby) |*view| view else null,
        );
    }

    fn sampleSeed(self: *const Store, request: types.AnnounceRequest) u64 {
        var endpoint_material: [18]u8 = undefined;
        const endpoint_len: usize = switch (request.source) {
            .v4 => |address| blk: {
                @memcpy(endpoint_material[0..4], &address);
                std.mem.writeInt(u16, endpoint_material[4..6], request.port, .big);
                break :blk 6;
            },
            .v6 => |address| blk: {
                @memcpy(endpoint_material[0..16], &address);
                std.mem.writeInt(u16, endpoint_material[16..18], request.port, .big);
                break :blk 18;
            },
        };
        return std.hash.Wyhash.hash(
            self.shard_seed ^ request.now_seconds,
            &request.info_hash,
        ) ^ std.hash.Wyhash.hash(
            self.shard_seed ^ request.key,
            endpoint_material[0..endpoint_len],
        );
    }

    pub fn scrape(
        self: *Store,
        hash: types.InfoHash,
        class: types.RequestClass,
    ) ?types.ScrapeStats {
        const shard = self.shardFor(hash);
        shard.mutex.lockUncancelable(self.io);
        defer shard.mutex.unlock(self.io);
        const swarm = shard.swarms.get(hash) orelse return null;
        if (!authorize(swarm, class) or swarm.access == .denied) return null;
        const complete: u32 = @intCast(@min(
            @as(u64, swarm.sessions.seed_count),
            std.math.maxInt(u32),
        ));
        return .{
            .complete = complete,
            .incomplete = @intCast(@min(
                swarm.visibleSessionCount() - complete,
                std.math.maxInt(u32),
            )),
            .downloaded = swarm.completed,
        };
    }

    pub fn shardCount(self: *const Store) usize {
        return self.shards.len;
    }

    pub fn publicScrapeBatch(
        self: *Store,
        shard_index: usize,
        skip: usize,
        out: []PublicScrapeEntry,
        max_examined: usize,
    ) PublicScrapeBatch {
        if (shard_index >= self.shards.len or out.len == 0 or max_examined == 0)
            return .{ .written = 0, .visited = 0, .done = true };
        const shard = &self.shards[shard_index];
        shard.mutex.lockUncancelable(self.io);
        defer shard.mutex.unlock(self.io);

        const initial_count = shard.sweep.items.len;
        if (skip >= initial_count)
            return .{ .written = 0, .visited = 0, .done = true };
        var visited: usize = 0;
        var written: usize = 0;
        while (skip + visited < initial_count and
            visited < max_examined and
            written < out.len)
        {
            const swarm = shard.sweep.items[skip + visited].swarm;
            visited += 1;
            if (swarm.access != .public) continue;
            const complete: u32 = @intCast(@min(
                @as(u64, swarm.sessions.seed_count),
                std.math.maxInt(u32),
            ));
            out[written] = .{
                .info_hash = swarm.info_hash,
                .stats = .{
                    .complete = complete,
                    .incomplete = @intCast(@min(
                        swarm.visibleSessionCount() - complete,
                        std.math.maxInt(u32),
                    )),
                    .downloaded = swarm.completed,
                },
            };
            written += 1;
        }
        return .{
            .written = written,
            .visited = visited,
            .done = skip + visited >= initial_count,
        };
    }

    /// Cleans every shard, stopping early once `budget` is spent. The next
    /// call continues at the shard where this one stopped. One unit pays for
    /// visiting a swarm that has something due or for checking one endpoint;
    /// a call can exceed its budget by about 200 sessions. Returns the
    /// number of endpoints removed. Safe to call from several threads.
    pub fn expire(self: *Store, now_seconds: u64, budget: usize) usize {
        var removed: usize = 0;
        var left = budget;
        for (0..self.shards.len) |_| {
            if (left == 0) break;
            const cursor = self.sweep_cursor.load(.monotonic);
            const result = self.expireShard(cursor % self.shards.len, now_seconds, left);
            removed += result.removed_endpoints;
            left -|= result.work;
            if (!result.done) break;
            _ = self.sweep_cursor.cmpxchgStrong(cursor, cursor +% 1, .monotonic, .monotonic);
        }
        return removed;
    }

    /// Cleans one shard within `budget`, which must not be zero. The lock is
    /// released after at most `lock_quantum` units, so announces get through.
    pub fn expireShard(self: *Store, index: usize, now_seconds: u64, budget: usize) ExpireShard {
        const shard = &self.shards[index];
        var total: ExpireShard = .{};
        var group: usize = 0;
        while (!total.done and total.work < budget) {
            var cleared: ClearCounts = .{};
            var removed_swarms: usize = 0;
            shard.mutex.lockUncancelable(self.io);
            const quantum = @min(budget - total.work, lock_quantum);
            var unused: session_set.SessionSet.Unused = .{};
            const work = self.expireLocked(shard, now_seconds, quantum, &group, &cleared, &removed_swarms, &unused);
            total.done = group >= shard.sweep_groups.items.len;
            maintenance.unlockForOthers(&shard.mutex, self.io);
            unused.release(self.allocator);
            total.work += work;
            total.removed_endpoints += cleared.endpoints;
            if (cleared.endpoints != 0) {
                _ = self.peer_count.fetchSub(cleared.endpoints, .monotonic);
                _ = self.session_count.fetchSub(cleared.sessions, .monotonic);
                _ = self.seed_count.fetchSub(cleared.seeds, .monotonic);
                _ = self.multi_endpoint_session_count.fetchSub(cleared.multi_endpoint_sessions, .monotonic);
            }
            if (removed_swarms != 0)
                _ = self.swarm_count.fetchSub(removed_swarms, .monotonic);
        }
        return total;
    }

    /// Advances `group` past every group that has nothing left to do.
    fn expireLocked(
        self: *Store,
        shard: *Shard,
        now_seconds: u64,
        quantum: usize,
        group: *usize,
        cleared: *ClearCounts,
        removed_swarms: *usize,
        unused: *session_set.SessionSet.Unused,
    ) usize {
        const cutoff = now_seconds -| self.options.peer_timeout_seconds;
        var work: usize = 0;
        while (group.* < shard.sweep_groups.items.len) : (group.* += 1) {
            if (shard.sweep_groups.items[group.*] > now_seconds) continue;
            var earliest: u64 = never;
            var i = group.* * sweep_group;
            while (i < @min((group.* + 1) * sweep_group, shard.sweep.items.len)) {
                const entry = &shard.sweep.items[i];
                if (entry.due > now_seconds) {
                    earliest = @min(earliest, entry.due);
                    i += 1;
                    continue;
                }
                if (work >= quantum) return work;
                work += 1;
                const swarm = entry.swarm;
                if (swarm.peerCount() != 0) {
                    const seeds_before = swarm.sessions.seed_count;
                    var context: RemovalContext = .{ .store = self, .info_hash = swarm.info_hash };
                    const expired = swarm.sessions.expireBeforeObserved(
                        self.allocator,
                        cutoff,
                        @max(quantum -| work, 1),
                        .{ .context = &context, .on_removal = observeRemoval },
                    );
                    work += expired.examined_endpoints;
                    cleared.add(.{
                        .endpoints = expired.removed_endpoints,
                        .sessions = expired.removed_sessions,
                        .seeds = seeds_before - swarm.sessions.seed_count,
                        .multi_endpoint_sessions = expired.ceased_multi_endpoint_sessions,
                    });
                    if (!expired.done) return work;
                }
                var freed = swarm.sessions.compact(self.allocator);
                entry.due = self.nextDue(swarm);
                if (swarm.peerCount() == 0 and entry.due <= now_seconds) {
                    // The last swarm moves to `i`, so do not advance.
                    _ = shard.remove(swarm.info_hash);
                    swarm.deinit(self.allocator);
                    self.allocator.destroy(swarm);
                    removed_swarms.* += 1;
                }
                if (freed.large()) {
                    unused.* = freed;
                    return work;
                }
                freed.release(self.allocator);
            }
            if (group.* < shard.sweep_groups.items.len)
                shard.sweep_groups.items[group.*] = earliest;
        }
        return work;
    }

    /// When `expireLocked` next has to look at this swarm, or earlier.
    fn nextDue(self: *const Store, swarm: *const Swarm) u64 {
        if (swarm.peerCount() != 0)
            return swarm.sessions.oldest +| self.options.peer_timeout_seconds +| 1;
        if (swarm.registered) return never;
        return swarm.last_activity_seconds +| self.options.empty_swarm_timeout_seconds;
    }

    pub fn snapshotRecords(
        self: *Store,
        allocator: std.mem.Allocator,
    ) !std.ArrayList(SnapshotRecord) {
        var records: std.ArrayList(SnapshotRecord) = .empty;
        errdefer records.deinit(allocator);
        try records.ensureTotalCapacity(allocator, self.swarm_count.load(.monotonic));
        for (self.shards) |*shard| {
            shard.mutex.lockUncancelable(self.io);
            defer shard.mutex.unlock(self.io);
            var iterator = shard.swarms.iterator();
            while (iterator.next()) |entry| {
                const swarm = entry.value_ptr.*;
                if (swarm.access == .denied) continue;
                try records.append(allocator, .{
                    .info_hash = entry.key_ptr.*,
                    .access = swarm.access,
                    .groups = swarm.groups,
                    .completed = swarm.completed,
                    .registered = swarm.registered,
                });
            }
        }
        return records;
    }

    pub fn restoreRecord(
        self: *Store,
        record: SnapshotRecord,
        now_seconds: u64,
    ) !void {
        const shard = self.shardFor(record.info_hash);
        shard.mutex.lockUncancelable(self.io);
        defer shard.mutex.unlock(self.io);
        const swarm = shard.swarms.get(record.info_hash) orelse
            if (record.access == .public and
                !record.registered and
                self.options.auto_register_public)
                try self.createSwarmLocked(
                    shard,
                    record.info_hash,
                    record.access,
                    record.groups,
                    now_seconds,
                    false,
                )
            else
                return;
        // Current policy is authoritative when it already registered the
        // swarm; persisted state can restore counters but cannot change class.
        if (swarm.access != record.access) return;
        swarm.completed = @max(swarm.completed, record.completed);
    }
};

test "public announce, self exclusion, completion, and scrape" {
    var store = try Store.init(std.testing.io, std.testing.allocator, .{ .shard_count = 8 });
    defer store.deinit();
    const hash: types.InfoHash = @splat(7);

    var first: types.AnnounceResult = .{};
    try store.announce(.{
        .info_hash = hash,
        .source = .{ .v4 = .{ 10, 0, 0, 1 } },
        .port = 6881,
        .left = 10,
        .numwant = 50,
        .now_seconds = 100,
    }, &first);
    try std.testing.expectEqual(@as(usize, 0), first.totalPeers());

    var second: types.AnnounceResult = .{};
    try store.announce(.{
        .info_hash = hash,
        .source = .{ .v4 = .{ 10, 0, 0, 2 } },
        .port = 6882,
        .left = 0,
        .event = .completed,
        .numwant = 50,
        .now_seconds = 101,
    }, &second);
    try std.testing.expectEqual(@as(usize, 1), second.totalPeers());
    try std.testing.expectEqual(@as(u32, 1), second.complete);
    try std.testing.expectEqual(@as(u32, 1), second.incomplete);
    try std.testing.expectEqual(@as(u64, 1), second.downloaded);

    const stats = store.scrape(hash, .public).?;
    try std.testing.expectEqual(@as(u64, 1), stats.downloaded);
}

test "multi-address announces with distinct tracker keys are one logical session" {
    var store = try Store.init(
        std.testing.io,
        std.testing.allocator,
        .{ .shard_count = 8 },
    );
    defer store.deinit();
    const hash: types.InfoHash = @splat(0x31);
    const peer_id: types.PeerId = @splat(0x41);
    var result: types.AnnounceResult = .{};
    const base: types.AnnounceRequest = .{
        .info_hash = hash,
        .peer_id = peer_id,
        .source = .{ .v6 = @splat(1) },
        .port = 6881,
        .event = .started,
        .left = 10,
        .key = 0,
        .key_present = true,
        .now_seconds = 1,
    };
    var first_transition: ?AnnounceTransition = null;
    try store.announceWithTransition(base, &result, &first_transition);
    try std.testing.expectEqual(@as(u64, 1), first_transition.?.session_sequence);
    try std.testing.expect(first_transition.?.inserted_session);
    var second_address = base;
    second_address.source = .{ .v4 = .{ 192, 0, 2, 1 } };
    second_address.port = 6882;
    // qBittorrent/libtorrent may issue a different tracker key from each
    // local listen socket. The shared peer ID must still describe one
    // logical torrent session.
    second_address.key = 0xa5a5_1234;
    second_address.event = .completed;
    second_address.left = 0;
    second_address.now_seconds = 2;
    var second_transition: ?AnnounceTransition = null;
    try store.announceWithTransition(
        second_address,
        &result,
        &second_transition,
    );
    try std.testing.expectEqual(
        first_transition.?.session_tag,
        second_transition.?.session_tag,
    );
    try std.testing.expectEqual(
        @as(u64, 2),
        second_transition.?.session_sequence,
    );
    try std.testing.expect(second_transition.?.inserted_endpoint);
    try std.testing.expect(second_transition.?.completion_transition);
    try std.testing.expectEqual(
        @as(usize, 1),
        store.session_count.load(.monotonic),
    );
    try std.testing.expectEqual(
        @as(usize, 2),
        store.peer_count.load(.monotonic),
    );
    try std.testing.expectEqual(
        @as(usize, 1),
        store.multi_endpoint_session_count.load(.monotonic),
    );
    try std.testing.expectEqual(@as(u64, 1), result.downloaded);
    try std.testing.expectEqual(@as(u32, 1), result.complete);

    var observer = base;
    observer.peer_id = @splat(0x42);
    observer.key = 1;
    observer.event = .started;
    observer.now_seconds = 3;
    try store.announce(observer, &result);
    try std.testing.expectEqual(@as(usize, 1), result.totalPeers());

    var repeated = base;
    repeated.event = .completed;
    repeated.left = 0;
    repeated.now_seconds = 4;
    try store.announce(repeated, &result);
    try std.testing.expectEqual(@as(u64, 1), result.downloaded);

    second_address.event = .stopped;
    second_address.now_seconds = 5;
    var stop_transition: ?AnnounceTransition = null;
    try store.announceWithTransition(
        second_address,
        &result,
        &stop_transition,
    );
    try std.testing.expectEqual(@as(usize, 0), result.totalPeers());
    try std.testing.expectEqual(
        first_transition.?.session_tag,
        stop_transition.?.session_tag,
    );
    try std.testing.expectEqual(
        @as(u64, 4),
        stop_transition.?.session_sequence,
    );
    try std.testing.expect(stop_transition.?.removed_endpoint);
    try std.testing.expect(!stop_transition.?.removed_session);
    try std.testing.expectEqual(
        @as(usize, 2),
        store.session_count.load(.monotonic),
    );
    try std.testing.expectEqual(
        @as(usize, 2),
        store.peer_count.load(.monotonic),
    );
    try std.testing.expectEqual(
        @as(usize, 0),
        store.multi_endpoint_session_count.load(.monotonic),
    );

    var restart = base;
    restart.now_seconds = 6;
    try store.announce(restart, &result);
    repeated.now_seconds = 7;
    try store.announce(repeated, &result);
    try std.testing.expectEqual(@as(u64, 2), result.downloaded);
}

test "endpoint overflow renews one session while retaining two IPv6 addresses" {
    var store = try Store.init(
        std.testing.io,
        std.testing.allocator,
        .{ .shard_count = 8 },
    );
    defer store.deinit();
    const hash: types.InfoHash = @splat(0x33);
    const peer_id: types.PeerId = @splat(0x43);
    var result: types.AnnounceResult = .{};
    for (1..6) |index| {
        var address: [16]u8 = @splat(0);
        address[0] = 0x20;
        address[1] = 0x01;
        address[15] = @intCast(index);
        try store.announce(.{
            .info_hash = hash,
            .peer_id = peer_id,
            .source = .{ .v6 = address },
            .port = @intCast(6880 + index),
            .event = if (index == 1)
                .started
            else if (index == 5)
                .completed
            else
                .none,
            .left = if (index == 5) 0 else 10,
            .key = @intCast(index),
            .key_present = true,
            .now_seconds = index,
        }, &result);
    }
    const stats = store.scrape(hash, .public).?;
    try std.testing.expectEqual(@as(u32, 1), stats.complete);
    try std.testing.expectEqual(@as(u64, 1), stats.downloaded);
    try std.testing.expectEqual(@as(usize, 1), store.session_count.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 2), store.peer_count.load(.monotonic));
}

test "private endpoint overflow renews accounting session without rejection" {
    var store = try Store.init(
        std.testing.io,
        std.testing.allocator,
        .{
            .shard_count = 8,
            .max_endpoints_per_session = 2,
            .max_endpoints_per_family = 2,
        },
    );
    defer store.deinit();
    const hash: types.InfoHash = @splat(0x34);
    try store.registerSwarm(hash, .private, 1, 1);
    var result: types.AnnounceResult = .{};
    var last_transition: ?AnnounceTransition = null;
    for (1..4) |index| {
        var address: [16]u8 = @splat(0);
        address[0] = 0x20;
        address[1] = 0x01;
        address[15] = @intCast(index);
        try store.announceWithTransition(.{
            .info_hash = hash,
            .peer_id = @splat(0x44),
            .source = .{ .v6 = address },
            .port = @intCast(6880 + index),
            .event = if (index == 3) .completed else .none,
            .left = if (index == 3) 0 else 10,
            .key = @intCast(index),
            .key_present = true,
            .request_class = .{ .private = .{ .id = 7, .groups = 1 } },
            .now_seconds = index,
        }, &result, &last_transition);
    }
    try std.testing.expect(last_transition.?.endpoint_retention_skipped);
    try std.testing.expect(last_transition.?.completion_transition);
    try std.testing.expectEqual(@as(u64, 3), last_transition.?.session_sequence);
    try std.testing.expectEqual(@as(usize, 1), store.session_count.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 2), store.peer_count.load(.monotonic));
    try std.testing.expectEqual(@as(u32, 1), result.complete);
    try std.testing.expectEqual(@as(u64, 1), result.downloaded);

    var stopped_address: [16]u8 = @splat(0);
    stopped_address[0] = 0x20;
    stopped_address[1] = 0x01;
    stopped_address[15] = 3;
    const private_shard = store.shardFor(hash);
    const private_swarm = private_shard.swarms.get(hash).?;
    try std.testing.expect(
        private_swarm.sessions.inspectStop(
            last_transition.?.session_tag,
            .{ .v6 = stopped_address },
        ) == null,
    );
    try store.announceWithTransition(.{
        .info_hash = hash,
        .peer_id = @splat(0x44),
        .source = .{ .v6 = stopped_address },
        .port = 6883,
        .event = .stopped,
        .left = 0,
        .key = 3,
        .key_present = true,
        .request_class = .{ .private = .{ .id = 7, .groups = 1 } },
        .now_seconds = 4,
    }, &result, &last_transition);
    try std.testing.expectEqual(@as(u64, 4), last_transition.?.session_sequence);
    try std.testing.expect(!last_transition.?.removed_endpoint);
    try std.testing.expect(!last_transition.?.removed_session);
    try std.testing.expectEqual(@as(usize, 1), store.session_count.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 2), store.peer_count.load(.monotonic));
}

test "private principal is part of logical session identity" {
    var store = try Store.init(
        std.testing.io,
        std.testing.allocator,
        .{ .shard_count = 8 },
    );
    defer store.deinit();
    const hash: types.InfoHash = @splat(0x51);
    try store.registerSwarm(hash, .private, 1, 1);
    var request: types.AnnounceRequest = .{
        .info_hash = hash,
        .peer_id = @splat(0x61),
        .source = .{ .v6 = @splat(3) },
        .port = 6881,
        .left = 1,
        .key = 9,
        .key_present = true,
        .request_class = .{ .private = .{ .id = 1, .groups = 1 } },
        .now_seconds = 2,
    };
    var result: types.AnnounceResult = .{};
    try store.announce(request, &result);
    request.request_class = .{ .private = .{ .id = 2, .groups = 1 } };
    request.source = .{ .v4 = .{ 192, 0, 2, 2 } };
    request.now_seconds = 3;
    try store.announce(request, &result);
    try std.testing.expectEqual(
        @as(usize, 2),
        store.session_count.load(.monotonic),
    );
    try std.testing.expectEqual(@as(u32, 2), result.incomplete);
}

test "private swarms never admit public requests" {
    var store = try Store.init(std.testing.io, std.testing.allocator, .{ .shard_count = 4 });
    defer store.deinit();
    const hash: types.InfoHash = @splat(9);
    try store.registerSwarm(hash, .private, 0b10, 1);

    var result: types.AnnounceResult = .{};
    const request: types.AnnounceRequest = .{
        .info_hash = hash,
        .source = .{ .v6 = @splat(0) },
        .port = 6969,
        .left = 1,
        .now_seconds = 2,
    };
    try std.testing.expectError(error.AccessDenied, store.announce(request, &result));

    var private_request = request;
    private_request.request_class = .{ .private = .{ .id = 1, .groups = 0b10 } };
    try store.announce(private_request, &result);
    try std.testing.expectEqual(@as(usize, 1), store.peer_count.load(.monotonic));
}

test "private session limits reject new state and stop releases capacity" {
    var store = try Store.init(
        std.testing.io,
        std.testing.allocator,
        .{ .shard_count = 4 },
    );
    defer store.deinit();
    const hash: types.InfoHash = @splat(0x81);
    try store.registerSwarm(hash, .private, 1, 1);
    const limits: types.PrincipalLimits = .{ .max_sessions = 1 };
    var request: types.AnnounceRequest = .{
        .info_hash = hash,
        .peer_id = @splat(1),
        .source = .{ .v6 = @splat(1) },
        .port = 6881,
        .left = 1,
        .key = 1,
        .key_present = true,
        .request_class = .{ .private = .{ .id = 7, .groups = 1 } },
        .principal_limits = limits,
        .now_seconds = 2,
    };
    var result: types.AnnounceResult = .{};
    try store.announce(request, &result);
    request.now_seconds = 3;
    try store.announce(request, &result);

    var second = request;
    second.peer_id = @splat(2);
    second.source = .{ .v6 = @splat(2) };
    second.key = 2;
    try std.testing.expectError(
        error.PrincipalSessionLimit,
        store.announce(second, &result),
    );

    request.event = .stopped;
    request.now_seconds = 4;
    try store.announce(request, &result);
    second.now_seconds = 5;
    try store.announce(second, &result);
    try std.testing.expectEqual(
        @as(u32, 1),
        store.activity.counts(7).?.sessions,
    );
}

test "private torrent seed and IPv6 prefix limits use logical sessions" {
    var store = try Store.init(
        std.testing.io,
        std.testing.allocator,
        .{ .shard_count = 4 },
    );
    defer store.deinit();
    const first_hash: types.InfoHash = @splat(0x82);
    const second_hash: types.InfoHash = @splat(0x83);
    try store.registerSwarm(first_hash, .private, 1, 1);
    try store.registerSwarm(second_hash, .private, 1, 1);
    const limits: types.PrincipalLimits = .{
        .max_leech_torrents = 1,
        .max_seed_torrents = 0,
        .max_source_prefixes = 1,
    };
    var first_address: [16]u8 = @splat(0);
    first_address[0] = 0x20;
    first_address[1] = 0x01;
    first_address[7] = 1;
    first_address[15] = 1;
    var request: types.AnnounceRequest = .{
        .info_hash = first_hash,
        .peer_id = @splat(1),
        .source = .{ .v6 = first_address },
        .port = 6881,
        .left = 1,
        .key = 1,
        .key_present = true,
        .request_class = .{ .private = .{ .id = 8, .groups = 1 } },
        .principal_limits = limits,
        .now_seconds = 2,
    };
    var result: types.AnnounceResult = .{};
    try store.announce(request, &result);

    // A temporary address in the same /64 is the same source prefix.
    var same_prefix = request;
    same_prefix.peer_id = @splat(2);
    same_prefix.key = 2;
    same_prefix.source.v6[15] = 2;
    try store.announce(same_prefix, &result);

    var other_prefix = request;
    other_prefix.peer_id = @splat(3);
    other_prefix.key = 3;
    other_prefix.source.v6[7] = 2;
    try std.testing.expectError(
        error.PrincipalSourcePrefixLimit,
        store.announce(other_prefix, &result),
    );

    var other_torrent = request;
    other_torrent.info_hash = second_hash;
    other_torrent.peer_id = @splat(4);
    other_torrent.key = 4;
    try std.testing.expectError(
        error.PrincipalLeechTorrentLimit,
        store.announce(other_torrent, &result),
    );

    // Completion is recovery of an established session, not a new seed slot.
    request.left = 0;
    request.event = .completed;
    request.now_seconds = 3;
    try store.announce(request, &result);
    try std.testing.expectEqual(
        @as(u32, 1),
        store.activity.counts(8).?.seed_torrents,
    );

    var new_seed = request;
    new_seed.info_hash = second_hash;
    new_seed.peer_id = @splat(5);
    new_seed.key = 5;
    try std.testing.expectError(
        error.PrincipalSeedTorrentLimit,
        store.announce(new_seed, &result),
    );
}

test "private expiry releases principal capacity" {
    var store = try Store.init(
        std.testing.io,
        std.testing.allocator,
        .{
            .shard_count = 4,
            .peer_timeout_seconds = 10,
        },
    );
    defer store.deinit();
    const hash: types.InfoHash = @splat(0x84);
    try store.registerSwarm(hash, .private, 1, 1);
    var request: types.AnnounceRequest = .{
        .info_hash = hash,
        .peer_id = @splat(1),
        .source = .{ .v6 = @splat(1) },
        .port = 6881,
        .left = 1,
        .key = 1,
        .key_present = true,
        .request_class = .{ .private = .{ .id = 9, .groups = 1 } },
        .principal_limits = .{ .max_sessions = 1 },
        .now_seconds = 1,
    };
    var result: types.AnnounceResult = .{};
    try store.announce(request, &result);
    _ = store.expire(100, 100);
    try std.testing.expect(store.activity.counts(9) == null);
    request.peer_id = @splat(2);
    request.key = 2;
    request.now_seconds = 101;
    try store.announce(request, &result);
}

test "private principal rate and minimum interval are deterministic" {
    var store = try Store.init(
        std.testing.io,
        std.testing.allocator,
        .{ .shard_count = 4 },
    );
    defer store.deinit();
    const hash: types.InfoHash = @splat(0x85);
    try store.registerSwarm(hash, .private, 1, 1);
    const request: types.AnnounceRequest = .{
        .info_hash = hash,
        .peer_id = @splat(1),
        .source = .{ .v6 = @splat(1) },
        .port = 6881,
        .left = 1,
        .key = 1,
        .key_present = true,
        .request_class = .{ .private = .{ .id = 10, .groups = 1 } },
        .principal_limits = .{
            .requests_per_second = 2,
            .request_burst = 2,
        },
        .now_seconds = 1,
    };
    var result: types.AnnounceResult = .{};
    try store.announce(request, &result);
    var second = request;
    second.peer_id = @splat(2);
    second.key = 2;
    try store.announce(second, &result);
    var third = request;
    third.peer_id = @splat(3);
    third.key = 3;
    try std.testing.expectError(
        error.PrincipalRateLimit,
        store.announce(third, &result),
    );
    third.now_seconds = 2;
    try store.announce(third, &result);

    var interval_request = request;
    interval_request.principal_limits = .{
        .minimum_announce_interval_seconds = 10,
    };
    interval_request.now_seconds = 3;
    try std.testing.expectError(
        error.PrincipalMinimumInterval,
        store.announce(interval_request, &result),
    );
    interval_request.event = .started;
    try store.announce(interval_request, &result);
}

test "heuristic quarantine permits renewal and stop but no new endpoint" {
    var store = try Store.init(
        std.testing.io,
        std.testing.allocator,
        .{ .shard_count = 4 },
    );
    defer store.deinit();
    const hash: types.InfoHash = @splat(0x86);
    try store.registerSwarm(hash, .private, 1, 1);
    var request: types.AnnounceRequest = .{
        .info_hash = hash,
        .peer_id = @splat(1),
        .source = .{ .v6 = @splat(1) },
        .port = 6881,
        .left = 1,
        .key = 1,
        .key_present = true,
        .request_class = .{ .private = .{ .id = 11, .groups = 1 } },
        .now_seconds = 1,
    };
    var result: types.AnnounceResult = .{};
    try store.announce(request, &result);

    request.quarantine_new_endpoints = true;
    request.now_seconds = 2;
    try store.announce(request, &result);
    var new_endpoint = request;
    new_endpoint.source = .{ .v6 = @splat(2) };
    try std.testing.expectError(
        error.HeuristicQuarantine,
        store.announce(new_endpoint, &result),
    );
    request.event = .stopped;
    request.now_seconds = 3;
    try store.announce(request, &result);
    try std.testing.expectEqual(
        @as(usize, 0),
        store.peer_count.load(.monotonic),
    );
}

test "global capacity reservations cannot overshoot across shards" {
    var store = try Store.init(std.testing.io, std.testing.allocator, .{
        .shard_count = 16,
        .max_swarms = 10,
        .max_peers = 10,
    });
    defer store.deinit();

    var successes: std.atomic.Value(usize) = .init(0);
    var tasks: std.Io.Group = .init;
    for (0..128) |i| {
        try tasks.concurrent(std.testing.io, capacityInsertTask, .{
            &store,
            &successes,
            i,
        });
    }
    try tasks.await(std.testing.io);
    try std.testing.expect(store.swarm_count.load(.monotonic) <= 10);
    try std.testing.expect(store.peer_count.load(.monotonic) <= 10);
    try std.testing.expect(successes.load(.monotonic) <= 10);
    try std.testing.expectEqual(
        store.peer_count.load(.monotonic),
        successes.load(.monotonic),
    );
}

fn capacityInsertTask(
    store: *Store,
    successes: *std.atomic.Value(usize),
    i: usize,
) std.Io.Cancelable!void {
    var hash: types.InfoHash = @splat(0);
    std.mem.writeInt(u64, hash[0..8], @intCast(i), .little);
    const source = types.IpAddress{ .v6 = hash[0..16].* };
    var result: types.AnnounceResult = .{};
    store.announce(.{
        .info_hash = hash,
        .source = source,
        .port = @intCast(1024 + i),
        .left = 1,
        .now_seconds = 1,
    }, &result) catch return;
    _ = successes.fetchAdd(1, .monotonic);
}

test "expiry reclaims only empty auto-created public swarms" {
    var store = try Store.init(std.testing.io, std.testing.allocator, .{
        .shard_count = 4,
        .peer_timeout_seconds = 10,
        .empty_swarm_timeout_seconds = 20,
    });
    defer store.deinit();

    const automatic: types.InfoHash = @splat(0x11);
    const registered: types.InfoHash = @splat(0x22);
    try store.registerSwarm(registered, .public, 0, 1);

    var result: types.AnnounceResult = .{};
    try store.announce(.{
        .info_hash = automatic,
        .source = .{ .v4 = .{ 10, 0, 0, 1 } },
        .port = 6881,
        .left = 1,
        .now_seconds = 1,
    }, &result);
    try store.announce(.{
        .info_hash = automatic,
        .source = .{ .v4 = .{ 10, 0, 0, 1 } },
        .port = 6881,
        .event = .stopped,
        .left = 1,
        .now_seconds = 2,
    }, &result);

    _ = store.expire(100, 100);
    try std.testing.expect(store.scrape(automatic, .public) == null);
    try std.testing.expect(store.scrape(registered, .public) != null);
    try std.testing.expectEqual(@as(usize, 1), store.swarm_count.load(.monotonic));
}

test "full scrape batches expose only public swarms" {
    var store = try Store.init(std.testing.io, std.testing.allocator, .{
        .shard_count = 4,
    });
    defer store.deinit();
    try store.registerSwarm(@splat(1), .public, 0, 1);
    try store.registerSwarm(@splat(2), .private, 1, 1);
    try store.registerSwarm(@splat(3), .denied, 0, 1);

    var found_public = false;
    var batch_entries: [2]PublicScrapeEntry = undefined;
    for (0..store.shardCount()) |shard_index| {
        var skip: usize = 0;
        while (true) {
            const batch = store.publicScrapeBatch(
                shard_index,
                skip,
                &batch_entries,
                1,
            );
            for (batch_entries[0..batch.written]) |entry| {
                try std.testing.expectEqualSlices(u8, &@as(types.InfoHash, @splat(1)), &entry.info_hash);
                found_public = true;
            }
            skip += batch.visited;
            if (batch.done) break;
        }
    }
    try std.testing.expect(found_public);
}

test "policy replacement evicts transitioned peers and removes old registration" {
    var store = try Store.init(std.testing.io, std.testing.allocator, .{
        .shard_count = 4,
    });
    defer store.deinit();
    const transitioned: types.InfoHash = @splat(0x31);
    const removed: types.InfoHash = @splat(0x32);
    const automatic: types.InfoHash = @splat(0x33);
    try store.registerSwarm(transitioned, .public, 0, 1);
    try store.registerSwarm(removed, .public, 0, 1);
    var result: types.AnnounceResult = .{};
    try store.announce(.{
        .info_hash = transitioned,
        .source = .{ .v4 = .{ 10, 0, 0, 1 } },
        .port = 6881,
        .left = 0,
        .now_seconds = 2,
    }, &result);
    try store.announce(.{
        .info_hash = automatic,
        .source = .{ .v4 = .{ 10, 0, 0, 2 } },
        .port = 6882,
        .left = 1,
        .now_seconds = 2,
    }, &result);

    var candidate: std.AutoHashMapUnmanaged(types.InfoHash, PolicyRule) = .empty;
    defer candidate.deinit(std.testing.allocator);
    try candidate.put(std.testing.allocator, transitioned, .{
        .access = .private,
        .groups = 1,
    });
    try store.applyPolicy(std.testing.allocator, &candidate, 3);

    try std.testing.expect(store.scrape(transitioned, .public) == null);
    const private_stats = store.scrape(
        transitioned,
        .{ .private = .{ .id = 1, .groups = 1 } },
    ).?;
    try std.testing.expectEqual(@as(u32, 0), private_stats.incomplete);
    try std.testing.expect(store.scrape(removed, .public) == null);
    try std.testing.expect(store.scrape(automatic, .public) != null);
    try std.testing.expectEqual(@as(usize, 1), store.peer_count.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 0), store.seed_count.load(.monotonic));

    try store.announce(.{
        .info_hash = transitioned,
        .source = .{ .v4 = .{ 10, 0, 0, 9 } },
        .port = 6889,
        .left = 1,
        .request_class = .{ .private = .{ .id = 1, .groups = 1 } },
        .now_seconds = 4,
    }, &result);
    try candidate.put(std.testing.allocator, transitioned, .{
        .access = .private,
        .groups = 2,
    });
    try store.applyPolicy(std.testing.allocator, &candidate, 5);
    const changed_group_stats = store.scrape(
        transitioned,
        .{ .private = .{ .id = 2, .groups = 2 } },
    ).?;
    try std.testing.expectEqual(@as(u32, 0), changed_group_stats.incomplete);
    try std.testing.expectEqual(@as(usize, 1), store.peer_count.load(.monotonic));
    try std.testing.expect(store.activity.counts(1) == null);
}

test "failed policy replacement leaves the store unchanged" {
    var store = try Store.init(std.testing.io, std.testing.allocator, .{
        .shard_count = 4,
        .max_swarms = 1,
    });
    defer store.deinit();
    const automatic: types.InfoHash = @splat(0x41);
    var result: types.AnnounceResult = .{};
    try store.announce(.{
        .info_hash = automatic,
        .source = .{ .v6 = @splat(1) },
        .port = 6881,
        .left = 1,
        .now_seconds = 1,
    }, &result);

    var candidate: std.AutoHashMapUnmanaged(types.InfoHash, PolicyRule) = .empty;
    defer candidate.deinit(std.testing.allocator);
    try candidate.put(std.testing.allocator, @splat(0x42), .{
        .access = .private,
        .groups = 1,
    });
    try std.testing.expectError(
        error.CapacityExceeded,
        store.applyPolicy(std.testing.allocator, &candidate, 2),
    );
    try std.testing.expect(store.scrape(automatic, .public) != null);
    try std.testing.expectEqual(@as(usize, 1), store.swarm_count.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 1), store.peer_count.load(.monotonic));
}

test "existing policy transition needs no swarm-node allocation" {
    var store = try Store.init(std.testing.io, std.testing.allocator, .{
        .shard_count = 4,
    });
    defer store.deinit();
    const hash: types.InfoHash = @splat(0x5d);
    var candidate: std.AutoHashMapUnmanaged(types.InfoHash, PolicyRule) = .empty;
    defer candidate.deinit(std.testing.allocator);
    try candidate.put(std.testing.allocator, hash, .{
        .access = .public,
        .groups = 0,
    });
    try store.applyPolicy(std.testing.allocator, &candidate, 1);
    var result: types.AnnounceResult = .{};
    try store.announce(.{
        .info_hash = hash,
        .source = .{ .v4 = .{ 10, 0, 0, 9 } },
        .port = 6881,
        .left = 1,
        .now_seconds = 2,
    }, &result);

    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{
        .fail_index = 0,
        .resize_fail_index = 0,
    });
    store.allocator = failing.allocator();
    defer store.allocator = std.testing.allocator;
    candidate.getPtr(hash).?.* = .{ .access = .denied, .groups = 0 };
    try store.applyPolicy(std.testing.allocator, &candidate, 3);
    try std.testing.expectEqual(@as(usize, 0), store.peer_count.load(.monotonic));
    try std.testing.expect(store.scrape(hash, .public) == null);
}

test "unassigned private policy is staged but denies every principal" {
    var store = try Store.init(std.testing.io, std.testing.allocator, .{
        .shard_count = 1,
    });
    defer store.deinit();
    const hash: types.InfoHash = @splat(0x5e);
    var candidate: std.AutoHashMapUnmanaged(types.InfoHash, PolicyRule) = .empty;
    defer candidate.deinit(std.testing.allocator);
    try candidate.put(std.testing.allocator, hash, .{
        .access = .private,
        .groups = 0,
    });
    try store.applyPolicy(std.testing.allocator, &candidate, 1);
    var result: types.AnnounceResult = .{};
    try std.testing.expectError(
        error.AccessDenied,
        store.announce(.{
            .info_hash = hash,
            .source = .{ .v6 = @splat(1) },
            .port = 6881,
            .left = 1,
            .now_seconds = 2,
            .request_class = .{ .private = .{
                .id = 1,
                .groups = std.math.maxInt(u64),
            } },
        }, &result),
    );
    try std.testing.expectEqual(
        @as(usize, 0),
        store.peer_count.load(.monotonic),
    );
}

test "announce transition table preserves counts and validates completion" {
    var store = try Store.init(std.testing.io, std.testing.allocator, .{
        .shard_count = 4,
    });
    defer store.deinit();
    const hash: types.InfoHash = @splat(0x51);
    const base: types.AnnounceRequest = .{
        .info_hash = hash,
        .source = .{ .v4 = .{ 192, 0, 2, 1 } },
        .port = 6881,
        .left = 10,
        .now_seconds = 1,
    };
    var result: types.AnnounceResult = .{};

    try store.announce(base, &result);
    try std.testing.expectEqual(@as(u32, 0), result.complete);
    try std.testing.expectEqual(@as(u32, 1), result.incomplete);
    try std.testing.expectEqual(@as(usize, 0), store.seed_count.load(.monotonic));

    var completed = base;
    completed.event = .completed;
    completed.left = 0;
    completed.now_seconds = 2;
    try store.announce(completed, &result);
    try std.testing.expectEqual(@as(u32, 1), result.complete);
    try std.testing.expectEqual(@as(u32, 0), result.incomplete);
    try std.testing.expectEqual(@as(u64, 1), result.downloaded);
    try std.testing.expectEqual(@as(usize, 1), store.seed_count.load(.monotonic));

    completed.now_seconds = 3;
    try store.announce(completed, &result);
    try std.testing.expectEqual(@as(u64, 1), result.downloaded);
    try std.testing.expectEqual(@as(usize, 1), store.seed_count.load(.monotonic));

    var invalid = completed;
    invalid.left = 1;
    invalid.now_seconds = 4;
    try std.testing.expectError(
        error.InvalidCompletion,
        store.announce(invalid, &result),
    );
    const after_invalid = store.scrape(hash, .public).?;
    try std.testing.expectEqual(@as(u64, 1), after_invalid.downloaded);
    try std.testing.expectEqual(@as(u32, 1), after_invalid.complete);

    var stopped = completed;
    stopped.event = .stopped;
    stopped.now_seconds = 5;
    try store.announce(stopped, &result);
    try std.testing.expectEqual(@as(usize, 0), store.peer_count.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 0), store.seed_count.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 1), result.downloaded);
}

test "established announce succeeds when every allocation would fail" {
    var store = try Store.init(std.testing.io, std.testing.allocator, .{
        .shard_count = 4,
    });
    defer store.deinit();
    const request_value: types.AnnounceRequest = .{
        .info_hash = @splat(0x61),
        .source = .{ .v6 = @splat(0x20) },
        .port = 6881,
        .left = 1,
        .numwant = 50,
        .now_seconds = 1,
    };
    var result: types.AnnounceResult = .{};
    try store.announce(request_value, &result);

    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{
        .fail_index = 0,
        .resize_fail_index = 0,
    });
    store.allocator = failing.allocator();
    defer store.allocator = std.testing.allocator;
    var renewal = request_value;
    renewal.now_seconds = 2;
    try store.announce(renewal, &result);
    try std.testing.expectEqual(@as(usize, 1), store.peer_count.load(.monotonic));
}

test "randomized announce model agrees across families and events" {
    const ModelPeer = struct {
        present: bool = false,
        seeder: bool = false,
        completed_reported: bool = false,
    };
    var model4: [64]ModelPeer = @splat(.{});
    var model6: [64]ModelPeer = @splat(.{});
    var model_completed: u64 = 0;
    var state: u64 = 0xa076_1d64_78bd_642f;

    var store = try Store.init(std.testing.io, std.testing.allocator, .{
        .shard_count = 8,
    });
    defer store.deinit();
    const hash: types.InfoHash = @splat(0x71);
    var result: types.AnnounceResult = .{};

    for (0..10_000) |operation| {
        state = modelRandom(state);
        const use_v6 = state & 1 != 0;
        const index: usize = @intCast((state >> 8) % 64);
        state = modelRandom(state);
        const event_roll = state % 16;
        const event: types.Event = if (event_roll == 0)
            .stopped
        else if (event_roll == 1)
            .completed
        else
            .none;
        const left: u64 = if (event == .completed) 0 else (state >> 16) & 1;
        const seeder = left == 0;
        const model_peer = if (use_v6) &model6[index] else &model4[index];

        if (event == .stopped) {
            model_peer.* = .{};
        } else if (model_peer.present) {
            if (event == .completed and !model_peer.completed_reported) {
                model_completed += 1;
                model_peer.completed_reported = true;
            }
            model_peer.seeder = seeder;
        } else {
            model_peer.* = .{
                .present = true,
                .seeder = seeder,
                .completed_reported = event == .completed,
            };
            if (event == .completed) model_completed += 1;
        }

        var address6: [16]u8 = @splat(0);
        address6[0] = 0x20;
        address6[1] = 0x01;
        address6[15] = @intCast(index);
        try store.announce(.{
            .info_hash = hash,
            .source = if (use_v6)
                .{ .v6 = address6 }
            else
                .{ .v4 = .{ 10, 0, 0, @intCast(index) } },
            .port = @intCast(6000 + index),
            .event = event,
            .left = left,
            .numwant = 50,
            .now_seconds = operation + 1,
        }, &result);

        var expected_complete: usize = 0;
        var expected_incomplete: usize = 0;
        for (model4 ++ model6) |peer| {
            if (!peer.present) continue;
            if (peer.seeder) expected_complete += 1 else expected_incomplete += 1;
        }
        const actual = store.scrape(hash, .public).?;
        try std.testing.expectEqual(@as(u32, @intCast(expected_complete)), actual.complete);
        try std.testing.expectEqual(@as(u32, @intCast(expected_incomplete)), actual.incomplete);
        try std.testing.expectEqual(model_completed, actual.downloaded);
        try std.testing.expectEqual(
            expected_complete + expected_incomplete,
            store.peer_count.load(.monotonic),
        );
        try std.testing.expectEqual(
            expected_complete,
            store.seed_count.load(.monotonic),
        );

        if (operation % 100 == 0) {
            try expectUniqueSamples(&result);
        }
    }
}

fn modelRandom(value: u64) u64 {
    var result = value;
    result ^= result << 13;
    result ^= result >> 7;
    result ^= result << 17;
    return result;
}

fn expectUniqueSamples(result: *const types.AnnounceResult) !void {
    for (result.peers_v4[0..result.peers_v4_len], 0..) |peer, i| {
        for (result.peers_v4[i + 1 .. result.peers_v4_len]) |other|
            try std.testing.expect(!std.mem.eql(u8, &peer, &other));
    }
    for (result.peers_v6[0..result.peers_v6_len], 0..) |peer, i| {
        for (result.peers_v6[i + 1 .. result.peers_v6_len]) |other|
            try std.testing.expect(!std.mem.eql(u8, &peer, &other));
    }
}

test "small expiry budgets eventually visit every swarm" {
    var store = try Store.init(std.testing.io, std.testing.allocator, .{
        .shard_count = 4,
        .peer_timeout_seconds = 10,
        .empty_swarm_timeout_seconds = 10_000,
    });
    defer store.deinit();
    var result: types.AnnounceResult = .{};
    for (0..128) |i| {
        var hash: types.InfoHash = @splat(0);
        std.mem.writeInt(u64, hash[0..8], @intCast(i), .little);
        try store.announce(.{
            .info_hash = hash,
            .source = .{ .v4 = .{ 10, 1, 0, @intCast(i) } },
            .port = @intCast(6000 + i),
            .left = if (i % 2 == 0) 0 else 1,
            .now_seconds = 1,
        }, &result);
    }
    try std.testing.expectEqual(@as(usize, 64), store.seed_count.load(.monotonic));
    var removed: usize = 0;
    for (0..256) |_| removed += store.expire(100, 5);
    try std.testing.expectEqual(@as(usize, 128), removed);
    try std.testing.expectEqual(@as(usize, 0), store.peer_count.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 0), store.seed_count.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 128), store.swarm_count.load(.monotonic));
}

test "configured numwant cap applies inside the store" {
    var store = try Store.init(std.testing.io, std.testing.allocator, .{
        .shard_count = 4,
        .max_numwant = 2,
    });
    defer store.deinit();
    const hash: types.InfoHash = @splat(0x72);
    var result: types.AnnounceResult = .{};
    for (0..6) |i| {
        try store.announce(.{
            .info_hash = hash,
            .source = .{ .v4 = .{ 10, 2, 0, @intCast(i) } },
            .port = @intCast(6000 + i),
            .left = 1,
            .numwant = 200,
            .now_seconds = i + 1,
        }, &result);
        try std.testing.expect(result.totalPeers() <= 2);
    }
}

test "per-swarm capacity rejects new endpoints but permits renew and removal" {
    var store = try Store.init(std.testing.io, std.testing.allocator, .{
        .shard_count = 4,
        .max_peers = 10,
        .max_peers_per_swarm = 2,
    });
    defer store.deinit();
    const hash: types.InfoHash = @splat(0x75);
    var result: types.AnnounceResult = .{};
    for (0..2) |i| {
        try store.announce(.{
            .info_hash = hash,
            .source = .{ .v4 = .{ 10, 3, 0, @intCast(i + 1) } },
            .port = @intCast(6000 + i),
            .left = 1,
            .now_seconds = i + 1,
        }, &result);
    }
    try std.testing.expectEqual(@as(usize, 2), store.peer_count.load(.monotonic));

    try std.testing.expectError(error.CapacityExceeded, store.announce(.{
        .info_hash = hash,
        .source = .{ .v6 = @splat(0x20) },
        .port = 7000,
        .left = 1,
        .now_seconds = 3,
    }, &result));
    try std.testing.expectEqual(@as(usize, 2), store.peer_count.load(.monotonic));

    try store.announce(.{
        .info_hash = hash,
        .source = .{ .v4 = .{ 10, 3, 0, 1 } },
        .port = 6000,
        .left = 0,
        .now_seconds = 4,
    }, &result);
    try std.testing.expectEqual(@as(u32, 1), result.complete);
    try std.testing.expectEqual(@as(usize, 2), store.peer_count.load(.monotonic));

    try store.announce(.{
        .info_hash = hash,
        .source = .{ .v4 = .{ 10, 3, 0, 2 } },
        .port = 6001,
        .event = .stopped,
        .left = 1,
        .now_seconds = 5,
    }, &result);
    try store.announce(.{
        .info_hash = hash,
        .source = .{ .v6 = @splat(0x20) },
        .port = 7000,
        .left = 1,
        .now_seconds = 6,
    }, &result);
    try std.testing.expectEqual(@as(usize, 2), store.peer_count.load(.monotonic));
}

test "restore cannot resurrect a removed registered public swarm" {
    var store = try Store.init(std.testing.io, std.testing.allocator, .{
        .shard_count = 4,
    });
    defer store.deinit();
    const removed_registered: types.InfoHash = @splat(0x73);
    try store.restoreRecord(.{
        .info_hash = removed_registered,
        .access = .public,
        .groups = 0,
        .completed = 99,
        .registered = true,
    }, 1);
    try std.testing.expect(store.scrape(removed_registered, .public) == null);

    const automatic: types.InfoHash = @splat(0x74);
    try store.restoreRecord(.{
        .info_hash = automatic,
        .access = .public,
        .groups = 0,
        .completed = 7,
        .registered = false,
    }, 1);
    const restored = store.scrape(automatic, .public).?;
    try std.testing.expectEqual(@as(u64, 7), restored.downloaded);
}

test "concurrent announces and trust transitions remain bounded and leak no peers" {
    var store = try Store.init(std.testing.io, std.testing.allocator, .{
        .shard_count = 16,
        .max_swarms = 64,
        .max_peers = 256,
        .max_peers_per_swarm = 64,
    });
    defer store.deinit();
    const hash: types.InfoHash = @splat(0x76);
    var candidate: std.AutoHashMapUnmanaged(types.InfoHash, PolicyRule) = .empty;
    defer candidate.deinit(std.testing.allocator);
    try candidate.put(std.testing.allocator, hash, .{
        .access = .public,
        .groups = 0,
    });
    try store.applyPolicy(std.testing.allocator, &candidate, 1);

    var unexpected: std.atomic.Value(usize) = .init(0);
    var ready: std.atomic.Value(usize) = .init(0);
    var start: std.atomic.Value(bool) = .init(false);
    var transitions_started: std.atomic.Value(bool) = .init(false);
    var successes: std.atomic.Value(usize) = .init(0);
    var denials: std.atomic.Value(usize) = .init(0);
    var threads: [16]std.Thread = undefined;
    for (&threads, 0..) |*thread, worker| {
        thread.* = try std.Thread.spawn(.{}, transitionAnnounceTask, .{
            &store,
            hash,
            worker,
            &unexpected,
            &ready,
            &start,
            &transitions_started,
            &successes,
            &denials,
        });
    }
    while (ready.load(.acquire) != 16) std.atomic.spinLoopHint();
    start.store(true, .release);
    while (successes.load(.acquire) != 16) std.atomic.spinLoopHint();

    candidate.getPtr(hash).?.* = .{ .access = .private, .groups = 1 };
    try store.applyPolicy(std.testing.allocator, &candidate, 2);
    transitions_started.store(true, .release);
    for (1..200) |generation| {
        const rule = candidate.getPtr(hash).?;
        rule.* = switch (generation % 3) {
            0 => .{ .access = .private, .groups = 1 },
            1 => .{ .access = .denied, .groups = 0 },
            else => .{ .access = .public, .groups = 0 },
        };
        try store.applyPolicy(
            std.testing.allocator,
            &candidate,
            generation + 3,
        );
    }
    for (threads) |thread| thread.join();
    try std.testing.expectEqual(@as(usize, 0), unexpected.load(.monotonic));
    try std.testing.expect(successes.load(.monotonic) >= 16);
    try std.testing.expect(denials.load(.monotonic) != 0);
    try std.testing.expect(store.peer_count.load(.monotonic) <= 16);

    candidate.getPtr(hash).?.* = .{ .access = .denied, .groups = 0 };
    try store.applyPolicy(std.testing.allocator, &candidate, 1000);
    try std.testing.expectEqual(@as(usize, 0), store.peer_count.load(.monotonic));
    try std.testing.expect(store.scrape(hash, .public) == null);
}

fn transitionAnnounceTask(
    store: *Store,
    hash: types.InfoHash,
    worker: usize,
    unexpected: *std.atomic.Value(usize),
    ready: *std.atomic.Value(usize),
    start: *std.atomic.Value(bool),
    transitions_started: *std.atomic.Value(bool),
    successes: *std.atomic.Value(usize),
    denials: *std.atomic.Value(usize),
) void {
    var result: types.AnnounceResult = .{};
    _ = ready.fetchAdd(1, .release);
    while (!start.load(.acquire)) std.atomic.spinLoopHint();
    for (0..2000) |operation| {
        store.announce(.{
            .info_hash = hash,
            .source = .{ .v4 = .{
                10,
                7,
                @truncate(worker >> 8),
                @truncate(worker),
            } },
            .port = @intCast(6000 + worker),
            .left = 1,
            .now_seconds = operation + 1,
        }, &result) catch |err| switch (err) {
            error.AccessDenied => {
                _ = denials.fetchAdd(1, .monotonic);
                continue;
            },
            else => {
                _ = unexpected.fetchAdd(1, .monotonic);
                return;
            },
        };
        _ = successes.fetchAdd(1, .monotonic);
        if (operation == 0)
            while (!transitions_started.load(.acquire))
                std.atomic.spinLoopHint();
    }
}

test "hidden inserts and visibility changes update scrape and sample together" {
    var store = try Store.init(std.testing.io, std.testing.allocator, .{ .shard_count = 8 });
    defer store.deinit();
    var peer: types.AnnounceRequest = .{
        .info_hash = @splat(13),
        .source = .{ .v4 = .{ 10, 0, 0, 1 } },
        .port = 6881,
        .left = 0,
        .numwant = 0,
        .now_seconds = 100,
    };
    var observer = peer;
    observer.port += 1;
    observer.left = 1;
    observer.numwant = 50;
    var result: types.AnnounceResult = .{};
    for ([_]bool{ false, false, true, true, false }) |visible| {
        peer.visible = visible;
        try store.announce(peer, &result);
        try std.testing.expectEqual(@as(usize, 0), result.totalPeers());
        const stats = store.scrape(peer.info_hash, .public).?;
        try std.testing.expectEqual(@as(u32, @intFromBool(visible)), stats.complete);
        try store.announce(observer, &result);
        try std.testing.expectEqual(@as(usize, @intFromBool(visible)), result.totalPeers());
        try std.testing.expectEqual(@as(u32, 1), result.incomplete);
        peer.now_seconds += 1;
        observer.now_seconds += 1;
    }
}

test "same-family announce returns only an eligible sibling across stop and policy eviction" {
    var store = try Store.init(std.testing.io, std.testing.allocator, .{ .shard_count = 4 });
    defer store.deinit();
    var result: types.AnnounceResult = .{};
    const own: types.AnnounceRequest = .{
        .info_hash = @splat(5),
        .source = .{ .v4 = .{ 192, 0, 2, 8 } },
        .port = 6000,
        .left = 5,
        .now_seconds = 1,
        .response_mode = .same_family,
    };
    var other = own;
    other.source = .{ .v6 = @splat(0x20) };
    for (0..64) |i| {
        other.port = @intCast(6001 + i);
        try store.announce(other, &result);
    }
    try store.announce(own, &result);
    try std.testing.expectEqual(@as(usize, 0), result.totalPeers());
    var sibling = own;
    sibling.port += 1;
    try store.announce(sibling, &result);
    try store.announce(own, &result);
    try std.testing.expectEqual(@as(u16, 1), result.peers_v4_len);
    sibling.event = .stopped;
    try store.announce(sibling, &result);
    try store.announce(own, &result);
    try std.testing.expectEqual(@as(usize, 0), result.totalPeers());
    try store.registerSwarm(own.info_hash, .denied, 0, 2);
    try store.registerSwarm(own.info_hash, .public, 0, 3);
    try store.announce(own, &result);
    try std.testing.expectEqual(@as(u32, 1), result.incomplete);
    try std.testing.expectEqual(@as(usize, 0), result.totalPeers());
}

test "a live swarm cannot starve an expired one of a small budget" {
    var store = try Store.init(std.testing.io, std.testing.allocator, .{
        .shard_count = 1,
        .peer_timeout_seconds = 10,
        .empty_swarm_timeout_seconds = 1000,
    });
    defer store.deinit();
    var result: types.AnnounceResult = .{};
    var req: types.AnnounceRequest = .{
        .info_hash = @splat(1),
        .source = .{ .v4 = .{ 192, 0, 2, 4 } },
        .port = 6000,
        .left = 1,
        .now_seconds = 100,
        .numwant = 0,
    };
    for (0..64) |i| {
        req.port = @intCast(6000 + i);
        try store.announce(req, &result);
    }
    req.info_hash = @splat(2);
    req.now_seconds = 1;
    req.left = 0;
    req.request_class = .{ .private = .{ .id = 7, .groups = 1 } };
    try store.registerSwarm(req.info_hash, .private, 1, 1);
    try store.announce(req, &result);
    // The live swarm has nothing due, so it cannot use up the budget.
    try std.testing.expectEqual(1, store.expire(101, 2));
    try std.testing.expectEqual(64, store.peer_count.load(.monotonic));
    try std.testing.expectEqual(0, store.seed_count.load(.monotonic));
    try std.testing.expect(store.activity.counts(7) == null);
}

test "only due singletons are charged, one unit per visit and per endpoint" {
    var store = try Store.init(std.testing.io, std.testing.allocator, .{
        .shard_count = 1,
        .peer_timeout_seconds = 10,
        .empty_swarm_timeout_seconds = 1000,
    });
    defer store.deinit();
    var result: types.AnnounceResult = .{};
    for (0..8) |i| try store.announce(.{
        .info_hash = @splat(@intCast(i)),
        .source = .{ .v4 = .{ 192, 0, 2, 4 } },
        .port = 6000,
        .left = 1,
        .now_seconds = if (i % 2 == 0) 100 else 1,
    }, &result);
    try std.testing.expectEqual(0, store.expire(101, 0));
    try std.testing.expectEqual(2, store.expire(101, 4));
    try std.testing.expectEqual(1, store.expire(101, 2));
    // A visit always checks at least one group, even for a budget of one.
    try std.testing.expectEqual(1, store.expire(101, 1));
    try std.testing.expectEqual(0, store.expire(101, 100));
    try std.testing.expectEqual(4, store.session_count.load(.monotonic));
    try std.testing.expectEqual(0, store.expire(110, 32));
    try std.testing.expectEqual(4, store.expire(111, 32));
}

const RateStateForTest = struct {
    tokens: u32,
    last: u64,
    initialized: bool,

    fn read(store: *Store, id: u64) ?RateStateForTest {
        var guard = store.activity.lockExisting(id) orelse return null;
        defer guard.deinit();
        return .{
            .tokens = guard.state.rate_tokens,
            .last = guard.state.rate_last_seconds,
            .initialized = guard.state.rate_initialized,
        };
    }
};

test "private renewals match full accounting under quota and rate policy changes" {
    const options: Options = .{ .shard_count = 4, .peer_timeout_seconds = 10 };
    var reference = try Store.init(std.testing.io, std.testing.allocator, options);
    defer reference.deinit();
    var optimized = try Store.init(std.testing.io, std.testing.allocator, options);
    defer optimized.deinit();
    optimized.session_secret = reference.session_secret;
    optimized.shard_seed = reference.shard_seed;
    const hash: types.InfoHash = @splat(81);
    for ([_]*Store{ &reference, &optimized }) |store| try store.registerSwarm(hash, .private, 1, 0);
    var req: types.AnnounceRequest = .{
        .info_hash = hash,
        .source = .{ .v4 = .{ 192, 0, 2, 9 } },
        .port = 6881,
        .left = 1,
        .now_seconds = 100,
        .key_present = true,
        .key = 1,
        .request_class = .{ .private = .{ .id = 1, .groups = 1 } },
    };
    var rng: u64 = 0x812094ca7815;
    for (0..2000) |i| {
        rng = modelRandom(rng);
        const user: u64 = if (rng & 1 == 0) 1 else 65; // same principal stripe
        req.request_class.private.id = user;
        req.peer_id = @splat(@truncate((rng >> 1) % 3));
        req.left = @intFromBool(rng & 8 != 0);
        req.visible = rng & 16 != 0;
        req.source.v4[2] = @truncate((rng >> 5) % 3);
        req.event = if (i % 19 == 0) .stopped else if (req.left == 0 and i % 13 == 0) .completed else .none;
        req.now_seconds = 100 + i / 10 - @as(usize, @intFromBool(i % 7 == 0));
        req.quarantine_new_endpoints = i % 11 == 0;
        req.principal_limits = .{
            .requests_per_second = if (i % 9 < 5) 1 else 0,
            .request_burst = 2,
            .minimum_announce_interval_seconds = if (i % 5 == 0) 2 else 0,
            .max_sessions = if (i % 4 == 0) 1 else 3,
            .max_source_prefixes = if (i % 6 == 0) 1 else 2,
            .max_leech_torrents = if (i % 8 == 0) 0 else 1,
        };
        var slow: types.AnnounceResult = .{};
        var fast: types.AnnounceResult = .{};
        var a: ?AnnounceTransition = null;
        var b: ?AnnounceTransition = null;
        const e1: ?StoreError = if (reference.announceImpl(req, &slow, &a, false)) null else |err| err;
        const e2: ?StoreError = if (optimized.announceWithTransition(req, &fast, &b)) null else |err| err;
        try std.testing.expectEqual(e1, e2);
        try std.testing.expectEqualDeep(a, b);
        try std.testing.expectEqual(slow.complete, fast.complete);
        try std.testing.expectEqual(slow.incomplete, fast.incomplete);
        try std.testing.expectEqual(slow.downloaded, fast.downloaded);
        try std.testing.expectEqualSlices(types.CompactV4, slow.peers_v4[0..slow.peers_v4_len], fast.peers_v4[0..fast.peers_v4_len]);
        inline for (.{ "session_count", "peer_count", "seed_count", "multi_endpoint_session_count" }) |name|
            try std.testing.expectEqual(@field(reference, name).load(.monotonic), @field(optimized, name).load(.monotonic));
        for ([_]u64{ 1, 65 }) |id| {
            try std.testing.expectEqualDeep(reference.activity.counts(id), optimized.activity.counts(id));
            try std.testing.expectEqualDeep(RateStateForTest.read(&reference, id), RateStateForTest.read(&optimized, id));
        }
    }
}

test "quarantine preserves existing private sessions above large swarm threshold" {
    var store = try Store.init(std.testing.io, std.testing.allocator, .{ .shard_count = 4 });
    defer store.deinit();
    const hash: types.InfoHash = @splat(17);
    try store.registerSwarm(hash, .private, 1, 0);
    var req: types.AnnounceRequest = .{
        .info_hash = hash,
        .source = .{ .v4 = .{ 192, 0, 2, 9 } },
        .port = 6881,
        .left = 1,
        .now_seconds = 100,
        .numwant = 0,
        .key_present = true,
        .request_class = .{ .private = .{ .id = 1, .groups = 1 } },
    };
    var result: types.AnnounceResult = .{};
    for (0..600) |i| {
        std.mem.writeInt(u64, req.peer_id[0..8], @intCast(i), .little);
        try store.announce(req, &result);
    }
    req.quarantine_new_endpoints = true;
    req.principal_limits.max_sessions = 1;
    req.numwant = 50;
    try store.announce(req, &result);
    try std.testing.expectEqual(600, result.incomplete);
    req.source = .{ .v6 = @splat(0x20) };
    try std.testing.expectError(error.HeuristicQuarantine, store.announce(req, &result));
    try std.testing.expectEqual(600, store.activity.counts(1).?.sessions);
    try store.registerSwarm(hash, .denied, 0, 101);
    try std.testing.expect(store.activity.counts(1) == null);
    try std.testing.expectEqual(0, store.session_count.load(.monotonic));
}

test "concurrent private rate toggles preserve one activity per swarm and release after reset" {
    var store = try Store.init(std.testing.io, std.testing.allocator, .{ .shard_count = 64, .max_sessions = 8, .max_peers = 8 });
    defer store.deinit();
    var requests: [8]types.AnnounceRequest = undefined;
    var result: types.AnnounceResult = .{};
    for (&requests, 0..) |*req, i| {
        req.* = .{
            .info_hash = @splat(@intCast(i)),
            .source = .{ .v4 = .{ 192, 0, 2, 9 } },
            .port = 6881,
            .left = 1,
            .now_seconds = 100,
            .numwant = 0,
            .request_class = .{ .private = .{ .id = 1, .groups = 1 } },
        };
        try store.registerSwarm(req.info_hash, .private, 1, 1);
        try store.announce(req.*, &result);
    }
    var group: std.Io.Group = .init;
    errdefer group.cancel(std.testing.io);
    var unexpected: std.atomic.Value(usize) = .init(0);
    for (requests, 0..) |req, i| {
        try group.concurrent(std.testing.io, renewalLimitTask, .{ &store, req, i, &unexpected });
    }
    try group.await(std.testing.io);
    try std.testing.expectEqual(0, unexpected.load(.monotonic));
    try std.testing.expectEqual(8, store.activity.counts(1).?.sessions);
    try std.testing.expectEqual(8, store.session_count.load(.monotonic));
    try std.testing.expectEqual(8, store.peer_count.load(.monotonic));
    try std.testing.expectEqual(0, store.seed_count.load(.monotonic));
    try store.announce(requests[0], &result);
    try std.testing.expect(!store.activity.needsRateReset(1));
    for (requests) |req| {
        var stop = req;
        stop.event = .stopped;
        try store.announce(stop, &result);
    }
    try std.testing.expect(store.activity.counts(1) == null);
    try std.testing.expectEqual(0, store.activity.state_count.load(.monotonic));
    try std.testing.expectEqual(0, store.session_count.load(.monotonic));
    try std.testing.expectEqual(0, store.peer_count.load(.monotonic));
}

fn renewalLimitTask(store: *Store, initial: types.AnnounceRequest, worker: usize, unexpected: *std.atomic.Value(usize)) std.Io.Cancelable!void {
    var req = initial;
    var result: types.AnnounceResult = .{};
    for (0..1024) |i| {
        req.principal_limits = .{
            .max_sessions = if ((worker + i) % 2 == 0) 1 else 8,
            .requests_per_second = if ((worker + i) % 3 == 0) 0 else 1,
            .request_burst = 1,
        };
        req.now_seconds = 100 + i / 10;
        store.announce(req, &result) catch |err| {
            if (err != error.PrincipalRateLimit or req.principal_limits.requests_per_second == 0)
                _ = unexpected.fetchAdd(1, .monotonic);
        };
    }
}
