const std = @import("std");
const types = @import("../types.zig");
const peer_set = @import("peer_set.zig");

const PeerSet4 = peer_set.PeerSet(6);
const PeerSet6 = peer_set.PeerSet(18);

pub const StoreError = error{
    SwarmNotFound,
    AccessDenied,
    InvalidCompletion,
    InvalidPort,
    CapacityExceeded,
} || std.mem.Allocator.Error;

pub const Options = struct {
    shard_count: usize = 1024,
    max_swarms: usize = 2_000_000,
    max_peers: usize = 20_000_000,
    max_peers_per_swarm: usize = 200_000,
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

pub const PublicScrapeEntry = struct {
    info_hash: types.InfoHash,
    stats: types.ScrapeStats,
};

pub const PublicScrapeBatch = struct {
    written: usize,
    visited: usize,
    done: bool,
};

const Swarm = struct {
    access: types.Access,
    groups: u64,
    completed: u64 = 0,
    last_activity_seconds: u64,
    registered: bool,
    sweep_index: usize,
    peers4: PeerSet4 = .{},
    peers6: PeerSet6 = .{},

    fn deinit(self: *Swarm, allocator: std.mem.Allocator) void {
        self.peers4.deinit(allocator);
        self.peers6.deinit(allocator);
    }

    fn peerCount(self: *const Swarm) usize {
        return self.peers4.count() + self.peers6.count();
    }

    fn seedCount(self: *const Swarm) usize {
        return @as(usize, self.peers4.seed_count) + @as(usize, self.peers6.seed_count);
    }

    fn clearPeers(self: *Swarm, allocator: std.mem.Allocator) usize {
        const old_peers = self.peerCount();
        self.peers4.deinit(allocator);
        self.peers6.deinit(allocator);
        self.peers4 = .{};
        self.peers6 = .{};
        return old_peers;
    }
};

const Shard = struct {
    mutex: std.Io.Mutex = .init,
    swarms: std.AutoHashMapUnmanaged(types.InfoHash, *Swarm) = .empty,
    sweep_keys: std.ArrayList(types.InfoHash) = .empty,
    sweep_cursor: usize = 0,
};

pub const Store = struct {
    io: std.Io,
    allocator: std.mem.Allocator,
    shards: []Shard,
    shard_seed: u64,
    options: Options,
    swarm_count: std.atomic.Value(usize) = .init(0),
    peer_count: std.atomic.Value(usize) = .init(0),
    seed_count: std.atomic.Value(usize) = .init(0),
    sweep_cursor: std.atomic.Value(usize) = .init(0),

    pub fn init(io: std.Io, allocator: std.mem.Allocator, options: Options) !Store {
        if (!std.math.isPowerOfTwo(options.shard_count)) return error.InvalidShardCount;
        const shards = try allocator.alloc(Shard, options.shard_count);
        for (shards) |*shard| shard.* = .{};
        var shard_seed: u64 = undefined;
        io.random(std.mem.asBytes(&shard_seed));
        return .{
            .io = io,
            .allocator = allocator,
            .shards = shards,
            .shard_seed = shard_seed,
            .options = options,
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
            shard.sweep_keys.deinit(self.allocator);
        }
        self.allocator.free(self.shards);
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
        const shard = self.shardFor(hash);
        shard.mutex.lockUncancelable(self.io);
        defer shard.mutex.unlock(self.io);

        if (shard.swarms.get(hash)) |swarm| {
            if (swarm.access != access or
                (access == .private and swarm.groups != groups))
            {
                const old_seeds = swarm.seedCount();
                const old_peers = swarm.clearPeers(self.allocator);
                _ = self.peer_count.fetchSub(old_peers, .monotonic);
                _ = self.seed_count.fetchSub(old_seeds, .monotonic);
            }
            swarm.access = access;
            swarm.groups = groups;
            swarm.registered = true;
            return;
        }
        _ = try self.createSwarmLocked(
            shard,
            hash,
            access,
            groups,
            now_seconds,
            true,
        );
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
            if (rule.access == .private and rule.groups == 0)
                return error.PrivateTorrentHasNoGroups;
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
                try shard.sweep_keys.ensureUnusedCapacity(
                    self.allocator,
                    additional,
                );
            }
        }
        for (stages.items) |*stage| {
            const shard = &self.shards[self.shardIndex(stage.hash)];
            if (shard.swarms.contains(stage.hash)) continue;
            const node = try self.allocator.create(Swarm);
            node.* = .{
                .access = stage.rule.access,
                .groups = stage.rule.groups,
                .completed = stage.rule.completed,
                .last_activity_seconds = now_seconds,
                .registered = true,
                .sweep_index = 0,
            };
            stage.node = node;
        }

        var removed_peers: usize = 0;
        var removed_seeds: usize = 0;
        for (remove_hashes.items) |hash| {
            const shard = &self.shards[self.shardIndex(hash)];
            const removed = removeSwarmLocked(shard, hash).?;
            removed_seeds += removed.seedCount();
            removed_peers += removed.clearPeers(self.allocator);
            self.allocator.destroy(removed);
        }

        for (stages.items) |*stage| {
            const shard = &self.shards[self.shardIndex(stage.hash)];
            if (shard.swarms.get(stage.hash)) |swarm| {
                if (swarm.access != stage.rule.access or
                    (stage.rule.access == .private and
                        swarm.groups != stage.rule.groups))
                {
                    removed_seeds += swarm.seedCount();
                    removed_peers += swarm.clearPeers(self.allocator);
                }
                swarm.access = stage.rule.access;
                swarm.groups = stage.rule.groups;
                swarm.completed = @max(swarm.completed, stage.rule.completed);
                swarm.registered = true;
            } else {
                const node = stage.node.?;
                node.sweep_index = shard.sweep_keys.items.len;
                shard.sweep_keys.appendAssumeCapacity(stage.hash);
                shard.swarms.putAssumeCapacity(stage.hash, node);
                stage.inserted = true;
            }
        }
        if (removed_peers != 0)
            _ = self.peer_count.fetchSub(removed_peers, .monotonic);
        if (removed_seeds != 0)
            _ = self.seed_count.fetchSub(removed_seeds, .monotonic);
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

    fn shardIndex(self: *const Store, hash: types.InfoHash) usize {
        const hashed = std.hash.Wyhash.hash(self.shard_seed, &hash);
        return @as(usize, @intCast(hashed)) & (self.shards.len - 1);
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
            .access = access,
            .groups = groups,
            .last_activity_seconds = now_seconds,
            .registered = registered,
            .sweep_index = shard.sweep_keys.items.len,
        };
        try shard.sweep_keys.append(self.allocator, hash);
        errdefer _ = shard.sweep_keys.pop();
        try shard.swarms.put(self.allocator, hash, swarm);
        return swarm;
    }

    fn authorize(swarm: *const Swarm, class: types.RequestClass) bool {
        return switch (class) {
            .public => swarm.access == .public,
            .private => |principal| swarm.access == .private and
                (swarm.groups == 0 or (swarm.groups & principal.groups) != 0),
        };
    }

    pub fn announce(
        self: *Store,
        request: types.AnnounceRequest,
        result: *types.AnnounceResult,
    ) StoreError!void {
        result.reset();
        if (request.port == 0) return error.InvalidPort;
        if (request.event == .completed and request.left != 0) return error.InvalidCompletion;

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
        const seeder = request.left == 0;
        const completed = request.event == .completed;
        const wanted: usize = @min(
            @min(request.numwant, self.options.max_numwant),
            types.max_numwant,
        );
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
        const random_seed = std.hash.Wyhash.hash(
            self.shard_seed ^ request.now_seconds,
            &request.info_hash,
        ) ^ std.hash.Wyhash.hash(
            self.shard_seed ^ request.key,
            endpoint_material[0..endpoint_len],
        );

        var exclude4: ?types.CompactV4 = null;
        var exclude6: ?types.CompactV6 = null;
        switch (request.source) {
            .v4 => {
                const endpoint = types.Endpoint{ .address = request.source, .port = request.port };
                const key = endpoint.compactV4().?;
                exclude4 = key;
                const seeds_before = swarm.peers4.seed_count;
                if (request.event == .stopped) {
                    if (swarm.peers4.remove(self.allocator, key)) {
                        _ = self.peer_count.fetchSub(1, .monotonic);
                    }
                } else {
                    const inserting = swarm.peers4.findIndex(key) == null;
                    if (inserting and swarm.peerCount() >= self.options.max_peers_per_swarm)
                        return error.CapacityExceeded;
                    if (inserting and !reserve(&self.peer_count, self.options.max_peers))
                        return error.CapacityExceeded;
                    errdefer if (inserting) {
                        _ = self.peer_count.fetchSub(1, .monotonic);
                    };
                    const update = try swarm.peers4.upsert(
                        self.allocator,
                        key,
                        request.now_seconds,
                        seeder,
                        completed,
                    );
                    std.debug.assert(update.inserted == inserting);
                    if (update.completion_transition) swarm.completed += 1;
                }
                self.adjustSeedCount(seeds_before, swarm.peers4.seed_count);
            },
            .v6 => {
                const endpoint = types.Endpoint{ .address = request.source, .port = request.port };
                const key = endpoint.compactV6().?;
                exclude6 = key;
                const seeds_before = swarm.peers6.seed_count;
                if (request.event == .stopped) {
                    if (swarm.peers6.remove(self.allocator, key)) {
                        _ = self.peer_count.fetchSub(1, .monotonic);
                    }
                } else {
                    const inserting = swarm.peers6.findIndex(key) == null;
                    if (inserting and swarm.peerCount() >= self.options.max_peers_per_swarm)
                        return error.CapacityExceeded;
                    if (inserting and !reserve(&self.peer_count, self.options.max_peers))
                        return error.CapacityExceeded;
                    errdefer if (inserting) {
                        _ = self.peer_count.fetchSub(1, .monotonic);
                    };
                    const update = try swarm.peers6.upsert(
                        self.allocator,
                        key,
                        request.now_seconds,
                        seeder,
                        completed,
                    );
                    std.debug.assert(update.inserted == inserting);
                    if (update.completion_transition) swarm.completed += 1;
                }
                self.adjustSeedCount(seeds_before, swarm.peers6.seed_count);
            },
        }

        result.complete = @intCast(@min(
            @as(u64, swarm.peers4.seed_count) + @as(u64, swarm.peers6.seed_count),
            std.math.maxInt(u32),
        ));
        const total = swarm.peerCount();
        result.incomplete = @intCast(@min(total - result.complete, std.math.maxInt(u32)));
        result.downloaded = swarm.completed;
        result.interval_seconds = self.options.announce_interval_seconds;

        switch (request.response_mode) {
            .same_family => switch (request.source) {
                .v4 => self.fillPeers4(swarm, result, wanted, exclude4, random_seed),
                .v6 => self.fillPeers6(swarm, result, wanted, exclude6, random_seed),
            },
            .mixed => self.fillMixed(
                swarm,
                result,
                wanted,
                exclude4,
                exclude6,
                random_seed,
            ),
        }
    }

    fn fillPeers4(
        self: *Store,
        swarm: *const Swarm,
        result: *types.AnnounceResult,
        wanted: usize,
        exclude: ?types.CompactV4,
        seed: u64,
    ) void {
        _ = self;
        const remaining = wanted -| result.totalPeers();
        if (remaining == 0) return;
        const count = swarm.peers4.sample(
            result.peers_v4[0..remaining],
            exclude,
            seed,
        );
        result.peers_v4_len = @intCast(count);
    }

    fn fillPeers6(
        self: *Store,
        swarm: *const Swarm,
        result: *types.AnnounceResult,
        wanted: usize,
        exclude: ?types.CompactV6,
        seed: u64,
    ) void {
        _ = self;
        const remaining = wanted -| result.totalPeers();
        if (remaining == 0) return;
        const count = swarm.peers6.sample(
            result.peers_v6[0..remaining],
            exclude,
            seed,
        );
        result.peers_v6_len = @intCast(count);
    }

    fn fillMixed(
        self: *Store,
        swarm: *const Swarm,
        result: *types.AnnounceResult,
        wanted: usize,
        exclude4: ?types.CompactV4,
        exclude6: ?types.CompactV6,
        seed: u64,
    ) void {
        _ = self;
        const available4 = swarm.peers4.count() -
            @intFromBool(exclude4 != null and swarm.peers4.findIndex(exclude4.?) != null);
        const available6 = swarm.peers6.count() -
            @intFromBool(exclude6 != null and swarm.peers6.findIndex(exclude6.?) != null);
        var target4 = @min(available4, (wanted + 1) / 2);
        var target6 = @min(available6, wanted - target4);
        var remaining = wanted - target4 - target6;
        const extra4 = @min(available4 - target4, remaining);
        target4 += extra4;
        remaining -= extra4;
        target6 += @min(available6 - target6, remaining);

        const count4 = swarm.peers4.sample(
            result.peers_v4[0..target4],
            exclude4,
            seed ^ 0x5a5a5a5a,
        );
        const count6 = swarm.peers6.sample(
            result.peers_v6[0..target6],
            exclude6,
            seed ^ 0xa5a5a5a5,
        );
        result.peers_v4_len = @intCast(count4);
        result.peers_v6_len = @intCast(count6);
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
            @as(u64, swarm.peers4.seed_count) + @as(u64, swarm.peers6.seed_count),
            std.math.maxInt(u32),
        ));
        return .{
            .complete = complete,
            .incomplete = @intCast(@min(swarm.peerCount() - complete, std.math.maxInt(u32))),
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

        const initial_count = shard.sweep_keys.items.len;
        if (skip >= initial_count)
            return .{ .written = 0, .visited = 0, .done = true };
        var visited: usize = 0;
        var written: usize = 0;
        while (skip + visited < initial_count and
            visited < max_examined and
            written < out.len)
        {
            const hash = shard.sweep_keys.items[skip + visited];
            const swarm = shard.swarms.get(hash).?;
            visited += 1;
            if (swarm.access != .public) continue;
            const complete: u32 = @intCast(@min(
                @as(u64, swarm.peers4.seed_count) + @as(u64, swarm.peers6.seed_count),
                std.math.maxInt(u32),
            ));
            out[written] = .{
                .info_hash = hash,
                .stats = .{
                    .complete = complete,
                    .incomplete = @intCast(@min(
                        swarm.peerCount() - complete,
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

    pub fn expire(self: *Store, now_seconds: u64, budget: usize) usize {
        if (budget == 0 or self.shards.len == 0) return 0;
        const cutoff = now_seconds -| self.options.peer_timeout_seconds;
        const empty_cutoff = now_seconds -| self.options.empty_swarm_timeout_seconds;
        var removed: usize = 0;
        var removed_seeds: usize = 0;
        var removed_swarms: usize = 0;
        var examined: usize = 0;
        const start = self.sweep_cursor.fetchAdd(1, .monotonic) % self.shards.len;
        for (0..self.shards.len) |offset| {
            if (examined >= budget) break;
            const shard = &self.shards[(start + offset) % self.shards.len];
            shard.mutex.lockUncancelable(self.io);
            const maximum_visits = @min(
                shard.sweep_keys.items.len,
                budget - examined,
            );
            var visits: usize = 0;
            while (visits < maximum_visits and
                shard.sweep_keys.items.len != 0 and
                examined < budget)
            {
                if (shard.sweep_cursor >= shard.sweep_keys.items.len)
                    shard.sweep_cursor = 0;
                const hash = shard.sweep_keys.items[shard.sweep_cursor];
                const swarm = shard.swarms.get(hash).?;
                visits += 1;
                examined += 1;
                const v4_seeds_before = swarm.peers4.seed_count;
                const v4 = swarm.peers4.expireBefore(
                    self.allocator,
                    cutoff,
                    @min(64, budget - examined),
                );
                examined += v4.examined;
                removed += v4.removed;
                removed_seeds += v4_seeds_before - swarm.peers4.seed_count;
                if (examined < budget) {
                    const v6_seeds_before = swarm.peers6.seed_count;
                    const v6 = swarm.peers6.expireBefore(
                        self.allocator,
                        cutoff,
                        @min(64, budget - examined),
                    );
                    examined += v6.examined;
                    removed += v6.removed;
                    removed_seeds += v6_seeds_before - swarm.peers6.seed_count;
                }

                if (!swarm.registered and swarm.peerCount() == 0 and
                    swarm.last_activity_seconds <= empty_cutoff)
                {
                    const removed_swarm = removeSwarmLocked(shard, hash).?;
                    removed_swarm.deinit(self.allocator);
                    self.allocator.destroy(removed_swarm);
                    removed_swarms += 1;
                } else {
                    shard.sweep_cursor += 1;
                }
            }
            shard.mutex.unlock(self.io);
        }
        if (removed != 0) _ = self.peer_count.fetchSub(removed, .monotonic);
        if (removed_seeds != 0)
            _ = self.seed_count.fetchSub(removed_seeds, .monotonic);
        if (removed_swarms != 0)
            _ = self.swarm_count.fetchSub(removed_swarms, .monotonic);
        return removed;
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

fn removeSwarmLocked(shard: *Shard, hash: types.InfoHash) ?*Swarm {
    const removed = shard.swarms.fetchRemove(hash) orelse return null;
    const index = removed.value.sweep_index;
    const last_index = shard.sweep_keys.items.len - 1;
    const moved_hash = shard.sweep_keys.items[last_index];
    _ = shard.sweep_keys.swapRemove(index);
    if (index != last_index) {
        shard.swarms.get(moved_hash).?.sweep_index = index;
    }
    if (shard.sweep_cursor > shard.sweep_keys.items.len)
        shard.sweep_cursor = shard.sweep_keys.items.len;
    return removed.value;
}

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
