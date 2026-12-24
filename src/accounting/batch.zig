//! Announces that are reduced but not written yet.
//!
//! One reducer thread owns a batch. It loads what it needs about a user and
//! torrent on first use, applies the rules in memory, and passes the whole batch
//! to the committer. Totals are kept as differences, because administrators and
//! the bonus change them too. The client records belong to the reducer alone.
const std = @import("std");
const observation_mod = @import("observation.zig");
const reducer = @import("reducer.zig");
const storage = @import("../storage/control_store.zig");
const model = storage.model;
const Tx = storage.Tx;
const Observation = observation_mod.Observation;

/// The parts of the policies that matter when an announce arrives.
pub const Policy = struct {
    evidence: Evidence,
    /// A bonus policy is on, so credited seeding is listed for it.
    bonus: bool,

    pub const Evidence = struct {
        maximum_upload_bytes_per_second: u64,
        maximum_download_bytes_per_second: u64,
        large_baseline_bytes: u64,
        identity_window_seconds: i64,
        maximum_keys_per_peer: usize,
        maximum_sources_per_credential: usize,
    };

    pub fn load(tx: *Tx) !Policy {
        const anomaly = try model.AnomalyPolicies.get(tx, .{@as(i64, 1)}) orelse
            return error.AnomalyPolicyNotFound;
        const bonus = try model.BonusPolicies.get(tx, .{@as(i64, 1)}) orelse
            return error.BonusPolicyMissing;
        return .{
            .evidence = .{
                .maximum_upload_bytes_per_second = try fromI64(anomaly.maximum_upload_bytes_per_second),
                .maximum_download_bytes_per_second = try fromI64(anomaly.maximum_download_bytes_per_second),
                .large_baseline_bytes = try fromI64(anomaly.large_baseline_bytes),
                .identity_window_seconds = anomaly.identity_window_seconds,
                .maximum_keys_per_peer = @intCast(try fromI64(anomaly.maximum_keys_per_peer)),
                .maximum_sources_per_credential = @intCast(try fromI64(anomaly.maximum_sources_per_credential)),
            },
            .bonus = bonus.enabled and bonus.micropoints_per_seed_hour != 0,
        };
    }
};

/// Where a batch finds what it has not loaded yet.
pub const Source = struct {
    /// The batch being written. The snapshots may or may not contain it.
    earlier: ?*const Batch = null,
    /// Snapshot of the file with the users' records.
    records: *Tx,
    /// Snapshot of the main file. The same transaction unless the site is split.
    main: *Tx,
};

pub const Amounts = struct {
    raw_uploaded: u64 = 0,
    raw_downloaded: u64 = 0,
    credited_uploaded: u64 = 0,
    charged_downloaded: u64 = 0,
    seed_seconds: u64 = 0,
    snatches: u64 = 0,

    pub fn add(self: *Amounts, other: Amounts) void {
        inline for (@typeInfo(Amounts).@"struct".field_names) |name|
            @field(self, name) +|= @field(other, name);
    }

    /// Adds to a row of totals. They stop at the largest value they can hold.
    /// True if one did.
    pub fn addTo(self: Amounts, row: anytype) bool {
        var reached = false;
        inline for (@typeInfo(Amounts).@"struct".field_names) |name| {
            @field(row, name) +|= std.math.cast(i64, @field(self, name)) orelse std.math.maxInt(i64);
            reached = reached or @field(row, name) == std.math.maxInt(i64);
        }
        return reached;
    }
};

pub const Completion = struct {
    number: i64,
    completed_at: i64,
    downloaded: u64,
    policy_generation: u64,
    seed_seconds: u64 = 0,
};

pub const Held = struct {
    observation_id: observation_mod.ObservationId,
    amount: u64,
    policy_generation: u64,
    held_at: i64,
};

pub const Interval = struct { ended_at: i64, seconds: u64 };

pub const Client = struct {
    fingerprint: [16]u8,
    /// Nearly every client has one key, so the lists are exactly as long as
    /// needed.
    keys: std.ArrayList(model.ClientKey) = .empty,
    former_keys: std.ArrayList(model.FormerKey) = .empty,
    /// Number of the newest completion.
    completion: i64 = 0,
    /// Seeding since `earlier_completion`, which an earlier batch wrote.
    earlier_completion: i64 = 0,
    earlier_seconds: u64 = 0,
    /// Completions of this batch. The last one is the newest.
    completions: std.ArrayList(Completion) = .empty,
    changed: bool = false,

    fn deinit(self: *Client, allocator: std.mem.Allocator) void {
        self.keys.deinit(allocator);
        self.former_keys.deinit(allocator);
        self.completions.deinit(allocator);
    }
};

pub const PairKey = struct { user_id: i64, torrent_id: i64 };

/// Everything new about one user on one torrent.
pub const Pair = struct {
    key: PairKey,
    amounts: Amounts = .{},
    last_activity_at: i64 = 0,
    last_completion: i64 = 0,
    seeding_epoch: u64 = 0,
    seeding: std.ArrayList(model.SeedingSpan) = .empty,
    clients: std.ArrayList(Client) = .empty,
    /// Where each client is, once there are more than `searched_clients`.
    places: std.AutoHashMapUnmanaged([16]u8, u32) = .empty,
    held: std.ArrayList(Held) = .empty,
    /// Credited seeding for the bonus.
    intervals: std.ArrayList(Interval) = .empty,
    observations: usize = 0,
    /// Whether the file or the batch before has a record of it.
    known: bool = false,
    changed: bool = false,
    urgent: bool = false,

    fn destroy(self: *Pair, allocator: std.mem.Allocator) void {
        for (self.clients.items) |*client| client.deinit(allocator);
        self.clients.deinit(allocator);
        self.places.deinit(allocator);
        self.seeding.deinit(allocator);
        self.held.deinit(allocator);
        self.intervals.deinit(allocator);
        allocator.destroy(self);
    }

    /// Nearly every pair has one client, so few are simply searched.
    const searched_clients = 16;

    fn find(self: *const Pair, fingerprint: [16]u8) ?*Client {
        if (self.places.size != 0)
            return if (self.places.get(fingerprint)) |place| &self.clients.items[place] else null;
        for (self.clients.items) |*client|
            if (std.mem.eql(u8, &client.fingerprint, &fingerprint)) return client;
        return null;
    }

    /// `client` is not in the list yet.
    fn add(self: *Pair, allocator: std.mem.Allocator, client: Client) !*Client {
        const place = self.clients.items.len;
        if (place < searched_clients) {
            try self.clients.ensureTotalCapacityPrecise(allocator, place + 1);
        } else {
            try self.clients.ensureUnusedCapacity(allocator, 1);
            const first: usize = if (self.places.size == 0) 0 else place;
            try self.places.ensureUnusedCapacity(allocator, @intCast(place + 1 - first));
            for (self.clients.items[first..], first..) |old, index|
                self.places.putAssumeCapacity(old.fingerprint, @intCast(index));
            self.places.putAssumeCapacity(client.fingerprint, @intCast(place));
        }
        self.clients.appendAssumeCapacity(client);
        return &self.clients.items[place];
    }

    /// Everything that grows with the number of announces.
    fn listed(self: *const Pair) usize {
        var total = self.held.items.len + self.intervals.items.len;
        for (self.clients.items) |client| total += client.completions.items.len;
        return total;
    }
};

pub const Kind = enum {
    counter_reset,
    monotonic_time_regression,
    stale_sequence,
    client_claim_warning,
    large_baseline,
    unexpected_started,
    duplicate_completion,
    ghost_reappearance,
    left_counter_mismatch,
    upload_speed_envelope,
    download_speed_envelope,
    peer_key_churn,
    credential_source_churn,
    principal_session_limit,
    principal_leech_torrent_limit,
    principal_seed_torrent_limit,
    principal_torrent_session_limit,
    principal_source_prefix_limit,
    principal_rate_limit,
    principal_minimum_interval,
    invalid_completion,

    pub fn severity(kind: Kind) i64 {
        return switch (kind) {
            .client_claim_warning, .unexpected_started, .duplicate_completion => 10,
            .stale_sequence, .principal_minimum_interval, .principal_rate_limit => 15,
            .monotonic_time_regression,
            .large_baseline,
            .left_counter_mismatch,
            .invalid_completion,
            .principal_session_limit,
            .principal_leech_torrent_limit,
            .principal_seed_torrent_limit,
            .principal_torrent_session_limit,
            => 20,
            .ghost_reappearance, .peer_key_churn, .principal_source_prefix_limit => 25,
            .counter_reset, .credential_source_churn => 30,
            .upload_speed_envelope, .download_speed_envelope => 35,
        };
    }

    pub fn evidence(kind: Kind) []const u8 {
        return switch (kind) {
            .counter_reset => "{\"detail\":\"counter_reset\"}",
            .monotonic_time_regression => "{\"detail\":\"monotonic_time_regression\"}",
            .stale_sequence => "{\"detail\":\"stale_session_sequence\"}",
            .client_claim_warning => "{\"detail\":\"spoofable_client_claim\"}",
            .large_baseline => "{\"detail\":\"large_uncredited_baseline\"}",
            .unexpected_started => "{\"detail\":\"started_while_session_active\"}",
            .duplicate_completion => "{\"detail\":\"completion_already_recorded\"}",
            .ghost_reappearance => "{\"detail\":\"stopped_session_reappeared\"}",
            .left_counter_mismatch => "{\"detail\":\"left_increased_with_download\"}",
            .upload_speed_envelope => "{\"detail\":\"upload_delta_above_envelope\"}",
            .download_speed_envelope => "{\"detail\":\"download_delta_above_envelope\"}",
            .peer_key_churn => "{\"detail\":\"peer_exceeded_distinct_key_window\"}",
            .credential_source_churn => "{\"detail\":\"credential_exceeded_source_window\"}",
            .principal_session_limit => "{\"detail\":\"principal_session_limit_rejected\"}",
            .principal_leech_torrent_limit => "{\"detail\":\"principal_leech_torrent_limit_rejected\"}",
            .principal_seed_torrent_limit => "{\"detail\":\"principal_seed_torrent_limit_rejected\"}",
            .principal_torrent_session_limit => "{\"detail\":\"principal_torrent_session_limit_rejected\"}",
            .principal_source_prefix_limit => "{\"detail\":\"principal_source_prefix_limit_rejected\"}",
            .principal_rate_limit => "{\"detail\":\"principal_rate_limit_rejected\"}",
            .principal_minimum_interval => "{\"detail\":\"principal_minimum_interval_rejected\"}",
            .invalid_completion => "{\"detail\":\"completed_event_with_nonzero_left_rejected\"}",
        };
    }
};

pub const EventKey = struct {
    user_id: i64,
    torrent_id: i64,
    /// Null for announces that were refused before they had a session.
    client: ?[16]u8,
    kind: Kind,
};

pub const Event = struct { first_seen_at: i64, last_seen_at: i64, count: i64 = 1 };

pub const AddressKey = struct { user_id: i64, credential_id: i64, fingerprint: [16]u8 };

pub const Address = struct { family: u8, first_seen_at: i64, last_seen_at: i64 };

/// The addresses of one passkey and when each was last seen.
const Window = std.AutoHashMapUnmanaged([16]u8, i64);

pub const Applied = enum { stale, baseline, update, snatch, reset, evidence };

pub const Batch = struct {
    allocator: std.mem.Allocator,
    pairs: std.AutoHashMapUnmanaged(PairKey, *Pair) = .empty,
    addresses: std.AutoHashMapUnmanaged(AddressKey, Address) = .empty,
    events: std.AutoArrayHashMapUnmanaged(EventKey, Event) = .empty,
    evidence: std.ArrayList(model.EvidenceEvent) = .empty,
    /// Only filled while the policy limits addresses per passkey.
    windows: std.AutoHashMapUnmanaged(i64, Window) = .empty,
    /// Pairs with a stop or completion, which should not wait for the next full
    /// batch.
    urgent: std.ArrayList(PairKey) = .empty,
    /// Over all pairs: their clients, and what `Pair.listed` counts.
    clients: usize = 0,
    listed: usize = 0,

    pub fn deinit(self: *Batch) void {
        const allocator = self.allocator;
        var pairs = self.pairs.valueIterator();
        while (pairs.next()) |pair| pair.*.destroy(allocator);
        self.pairs.deinit(allocator);
        self.addresses.deinit(allocator);
        self.events.deinit(allocator);
        self.evidence.deinit(allocator);
        var windows = self.windows.valueIterator();
        while (windows.next()) |window| window.deinit(allocator);
        self.windows.deinit(allocator);
        self.urgent.deinit(allocator);
        self.* = .{ .allocator = allocator };
    }

    pub fn isEmpty(self: *const Batch) bool {
        return self.pairs.count() == 0 and self.evidence.items.len == 0 and
            self.addresses.count() == 0 and self.events.count() == 0;
    }

    /// How large it is, in units of a pair with one client. Whatever a member
    /// can make grow counts, so no list grows without limit while the store
    /// cannot be written to.
    pub fn size(self: *const Batch) usize {
        return @max(self.pairs.count(), self.clients, self.listed, self.addresses.count(), self.events.count()) +
            self.evidence.items.len;
    }

    /// Moves the urgent pairs into a batch of their own.
    pub fn takeUrgent(self: *Batch) !Batch {
        var taken: Batch = .{ .allocator = self.allocator };
        errdefer taken.pairs.deinit(self.allocator);
        try taken.pairs.ensureTotalCapacity(self.allocator, @intCast(self.urgent.items.len));
        for (self.urgent.items) |key| {
            const entry = self.pairs.fetchRemove(key) orelse continue;
            taken.pairs.putAssumeCapacity(key, entry.value);
            taken.clients += entry.value.clients.items.len;
            taken.listed += entry.value.listed();
        }
        self.clients -= taken.clients;
        self.listed -= taken.listed;
        self.urgent.clearRetainingCapacity();
        return taken;
    }

    /// The pairs in the order of their keys in the file. The caller frees it.
    pub fn sorted(self: *const Batch, allocator: std.mem.Allocator) ![]*Pair {
        const pairs = try allocator.alloc(*Pair, self.pairs.count());
        var it = self.pairs.valueIterator();
        for (pairs) |*slot| slot.* = it.next().?.*;
        std.mem.sortUnstable(*Pair, pairs, {}, struct {
            fn lessThan(_: void, a: *Pair, b: *Pair) bool {
                if (a.key.user_id != b.key.user_id) return a.key.user_id < b.key.user_id;
                return a.key.torrent_id < b.key.torrent_id;
            }
        }.lessThan);
        return pairs;
    }

    /// Applies one announce. After an error nothing has changed. The caller
    /// checks `reducer.usableCounters` first.
    pub fn apply(
        self: *Batch,
        source: Source,
        policy: Policy,
        options: reducer.Options,
        observation: Observation,
    ) !Applied {
        const key: PairKey = .{
            .user_id = try toI64(observation.principal_id),
            .torrent_id = try toI64(observation.torrent_id),
        };
        if (observation.flags.direct_evidence != .none) {
            try self.addEvidence(source, key, observation);
            return .evidence;
        }
        const pair = try self.loadPair(source, key);
        const client = try self.loadClient(source, pair, observation.peer_fingerprint);

        var own: ?usize = null;
        for (client.keys.items, 0..) |stored, index| {
            if (stored.announce_key == observation.announce_key) own = index;
        }
        // A client with too many keys forgets the one it used longest ago.
        const slot = own orelse if (client.keys.items.len == model.Client.maximum_keys)
            oldestKey(client.keys.items)
        else
            client.keys.items.len;
        var siblings: [model.Client.maximum_keys]reducer.SessionState = undefined;
        var sibling_count: usize = 0;
        for (client.keys.items, 0..) |stored, index| {
            if (index == slot) continue;
            siblings[sibling_count] = stateOf(stored, observation.session_tag);
            sibling_count += 1;
        }
        const previous: ?reducer.SessionState = if (own) |index|
            stateOf(client.keys.items[index], observation.session_tag)
        else
            null;
        const reduction = try reducer.reduceShared(
            previous,
            if (own) |index| client.keys.items[index].first_seen_at else 0,
            siblings[0..sibling_count],
            observation,
            options,
        );
        const stale = reduction.disposition == .stale;
        const coverage: Coverage = if (reduction.seed_seconds_delta == 0)
            .{}
        else
            try cover(pair, observation, reduction.seed_seconds_delta);
        const held = observation.flags.hold_credit and reduction.credited_upload_delta != 0;

        // Everything that can fail comes before the first change.
        const allocator = self.allocator;
        if (slot == client.keys.items.len)
            try client.keys.ensureTotalCapacityPrecise(allocator, slot + 1);
        const forgets = own == null and slot < client.keys.items.len and
            policy.evidence.maximum_keys_per_peer != 0;
        if (forgets) try client.former_keys.ensureUnusedCapacity(allocator, 1);
        if (coverage.seconds != 0) try pair.seeding.ensureTotalCapacityPrecise(allocator, pair.seeding.items.len + 1);
        if (reduction.snatch) try client.completions.ensureTotalCapacityPrecise(allocator, client.completions.items.len + 1);
        if (held) try pair.held.ensureUnusedCapacity(allocator, 1);
        const listed = policy.bonus and coverage.credited != 0;
        if (listed) try pair.intervals.ensureUnusedCapacity(allocator, 1);
        try self.urgent.ensureUnusedCapacity(allocator, 1);
        try self.events.ensureUnusedCapacity(allocator, @typeInfo(Kind).@"enum".field_names.len);
        const window: ?*Window = if (policy.evidence.maximum_sources_per_credential != 0)
            try self.loadWindow(source, key.user_id, try toI64(observation.credential_id), observation.source_fingerprint)
        else
            null;
        try self.addAddress(key.user_id, observation);

        const wall = observation.observed_wall_seconds;
        const cutoff = wall -| policy.evidence.identity_window_seconds;
        pair.observations += 1;
        if (!stale) {
            pair.changed = true;
            pair.last_activity_at = @max(pair.last_activity_at, wall);
            client.changed = true;
            const next = keyOf(
                reduction.next,
                observation.announce_key,
                if (own) |index| client.keys.items[index].first_seen_at else reduction.next.last_wall_seconds,
            );
            if (slot == client.keys.items.len) {
                client.keys.appendAssumeCapacity(next);
            } else {
                if (forgets) {
                    const former = client.keys.items[slot];
                    client.former_keys.appendAssumeCapacity(.{
                        .announce_key = former.announce_key,
                        .last_seen_at = former.last_seen_at,
                    });
                }
                client.keys.items[slot] = next;
            }
            if (client.former_keys.items.len != 0)
                pruneFormerKeys(client, observation.announce_key, cutoff, policy.evidence.maximum_keys_per_peer);
            if (coverage.seconds != 0) applyCoverage(
                pair,
                observation,
                coverage,
                2 *| (options.announce_interval_seconds +| options.seed_grace_seconds),
            );

            var amounts: Amounts = .{
                .raw_uploaded = reduction.raw_upload_delta,
                .raw_downloaded = reduction.raw_download_delta,
                .credited_uploaded = reduction.credited_upload_delta,
                .charged_downloaded = reduction.charged_download_delta,
                .seed_seconds = coverage.credited,
                .snatches = @intFromBool(reduction.snatch),
            };
            if (held) {
                pair.held.appendAssumeCapacity(.{
                    .observation_id = observation.observation_id,
                    .amount = amounts.credited_uploaded,
                    .policy_generation = observation.policy_generation,
                    .held_at = wall,
                });
                amounts.credited_uploaded = 0;
            }
            pair.amounts.add(amounts);
            self.listed += @as(usize, @intFromBool(held)) + @intFromBool(listed) + @intFromBool(reduction.snatch);
            if (listed) pair.intervals.appendAssumeCapacity(.{ .ended_at = wall, .seconds = coverage.credited });
            if (reduction.snatch) {
                if (client.completions.items.len == 0) client.earlier_completion = client.completion;
                pair.last_completion += 1;
                client.completion = pair.last_completion;
                client.completions.appendAssumeCapacity(.{
                    .number = client.completion,
                    .completed_at = wall,
                    .downloaded = reduction.next.epoch_downloaded,
                    .policy_generation = observation.policy_generation,
                });
            }
            // The client's newest completion accrues its seeding, whichever of
            // its keys reported the completion.
            const seeded = reduction.seed_seconds_delta - reduction.repeated_seed_seconds;
            const completions = client.completions.items;
            if (completions.len != 0) {
                completions[completions.len - 1].seed_seconds +|= seeded;
            } else if (client.completion != 0) {
                client.earlier_completion = client.completion;
                client.earlier_seconds +|= seeded;
            }
            if ((reduction.snatch or reduction.next.stopped) and !pair.urgent) {
                pair.urgent = true;
                self.urgent.appendAssumeCapacity(key);
            }
        }
        self.addEvents(key, client, observation, previous, reduction, policy.evidence, cutoff, window);
        return switch (reduction.disposition) {
            .stale => .stale,
            .baseline => .baseline,
            .update => if (reduction.snatch) .snatch else .update,
            .counter_reset => .reset,
        };
    }

    fn loadPair(self: *Batch, source: Source, key: PairKey) !*Pair {
        if (self.pairs.get(key)) |pair| return pair;
        const allocator = self.allocator;
        try self.pairs.ensureUnusedCapacity(allocator, 1);
        const pair = try allocator.create(Pair);
        pair.* = .{ .key = key };
        errdefer pair.destroy(allocator);
        const earlier: ?*const Pair = if (source.earlier) |batch| batch.pairs.get(key) else null;
        if (earlier != null and (earlier.?.known or earlier.?.changed)) {
            pair.known = true;
            pair.last_completion = earlier.?.last_completion;
            pair.seeding_epoch = earlier.?.seeding_epoch;
            try pair.seeding.appendSlice(allocator, earlier.?.seeding.items);
        } else if (try model.UserTorrentTotalsTable.get(source.records, .{ key.user_id, key.torrent_id })) |stored| {
            stored.validate() catch return error.InvalidStoredAccountingValue;
            pair.known = true;
            pair.last_completion = stored.last_completion;
            pair.seeding_epoch = stored.seeding_epoch;
            try pair.seeding.appendSlice(allocator, stored.seeding);
        } else try requireIdentity(source.main, key);
        self.pairs.putAssumeCapacity(key, pair);
        return pair;
    }

    fn loadClient(self: *Batch, source: Source, pair: *Pair, fingerprint: [16]u8) !*Client {
        if (pair.find(fingerprint)) |client| return client;
        const allocator = self.allocator;
        var client: Client = .{ .fingerprint = fingerprint };
        errdefer client.deinit(allocator);
        const earlier: ?*const Client = if (source.earlier) |batch|
            if (batch.pairs.get(pair.key)) |old| old.find(fingerprint) else null
        else
            null;
        if (earlier != null and earlier.?.keys.items.len != 0) {
            client.completion = earlier.?.completion;
            try copyExactly(model.ClientKey, allocator, &client.keys, earlier.?.keys.items);
            try copyExactly(model.FormerKey, allocator, &client.former_keys, earlier.?.former_keys.items);
        } else if (pair.known) {
            if (try model.Clients.get(source.records, .{ pair.key.user_id, pair.key.torrent_id, fingerprint })) |stored| {
                stored.validate() catch return error.InvalidStoredAccountingValue;
                client.completion = stored.completion;
                try copyExactly(model.ClientKey, allocator, &client.keys, stored.keys);
                try copyExactly(model.FormerKey, allocator, &client.former_keys, stored.former_keys);
            }
        }
        const added = try pair.add(allocator, client);
        self.clients += 1;
        return added;
    }

    fn addAddress(self: *Batch, user_id: i64, observation: Observation) !void {
        const entry = try self.addresses.getOrPut(self.allocator, .{
            .user_id = user_id,
            .credential_id = try toI64(observation.credential_id),
            .fingerprint = observation.source_fingerprint,
        });
        const wall = observation.observed_wall_seconds;
        if (entry.found_existing) {
            entry.value_ptr.first_seen_at = @min(entry.value_ptr.first_seen_at, wall);
            entry.value_ptr.last_seen_at = @max(entry.value_ptr.last_seen_at, wall);
        } else entry.value_ptr.* = .{
            .family = if (observation.source_family == .v4) 4 else 6,
            .first_seen_at = wall,
            .last_seen_at = wall,
        };
    }

    /// The addresses of a passkey, with room for one more.
    fn loadWindow(self: *Batch, source: Source, user_id: i64, credential_id: i64, fingerprint: [16]u8) !*Window {
        const allocator = self.allocator;
        const entry = try self.windows.getOrPut(allocator, credential_id);
        if (!entry.found_existing) {
            errdefer self.windows.removeByPtr(entry.key_ptr);
            entry.value_ptr.* = .empty;
            errdefer entry.value_ptr.deinit(allocator);
            var rows = try model.SourceAddresses.scan(source.records, .{ user_id, credential_id }, .{});
            defer rows.deinit();
            while (try rows.next()) |row| try entry.value_ptr.put(allocator, row.address_fingerprint, row.last_seen_at);
            if (source.earlier) |batch| if (batch.windows.getPtr(credential_id)) |earlier| {
                var seen = earlier.iterator();
                while (seen.next()) |item| try entry.value_ptr.put(allocator, item.key_ptr.*, item.value_ptr.*);
            };
        }
        if (!entry.value_ptr.contains(fingerprint)) try entry.value_ptr.ensureUnusedCapacity(allocator, 1);
        return entry.value_ptr;
    }

    fn addEvidence(self: *Batch, source: Source, key: PairKey, observation: Observation) !void {
        try requireIdentity(source.main, key);
        const tag = @tagName(observation.flags.direct_evidence);
        const allocator = self.allocator;
        try self.events.ensureUnusedCapacity(allocator, 1);
        try self.evidence.append(allocator, .{
            .observation_id = observation.observation_id,
            .user_id = key.user_id,
            .torrent_id = key.torrent_id,
            .credential_id = try toI64(observation.credential_id),
            .kind = std.meta.stringToEnum(model.EvidenceKind, tag) orelse return error.InvalidEvidenceKind,
            .peer_fingerprint = observation.peer_fingerprint,
            .source_fingerprint = observation.source_fingerprint,
            .observed_at = observation.observed_wall_seconds,
            .policy_generation = try toI64(observation.policy_generation),
        });
        self.note(key, null, observation, std.meta.stringToEnum(Kind, tag).?);
    }

    /// Coalesced, because any user can send many of these. The caller has made
    /// room.
    fn note(self: *Batch, key: PairKey, client: ?[16]u8, observation: Observation, kind: Kind) void {
        const wall = observation.observed_wall_seconds;
        const entry = self.events.getOrPutAssumeCapacity(.{
            .user_id = key.user_id,
            .torrent_id = key.torrent_id,
            .client = client,
            .kind = kind,
        });
        if (entry.found_existing) {
            entry.value_ptr.first_seen_at = @min(entry.value_ptr.first_seen_at, wall);
            entry.value_ptr.last_seen_at = @max(entry.value_ptr.last_seen_at, wall);
            entry.value_ptr.count +|= 1;
        } else entry.value_ptr.* = .{ .first_seen_at = wall, .last_seen_at = wall };
    }

    fn addEvents(
        self: *Batch,
        key: PairKey,
        client: *const Client,
        observation: Observation,
        previous: ?reducer.SessionState,
        reduction: reducer.Reduction,
        policy: Policy.Evidence,
        cutoff: i64,
        window: ?*Window,
    ) void {
        var kinds: std.EnumSet(Kind) = .empty;
        if (reduction.counter_reset_anomaly) kinds.insert(.counter_reset);
        if (reduction.time_regression_anomaly) kinds.insert(.monotonic_time_regression);
        if (reduction.disposition == .stale) kinds.insert(.stale_sequence);
        if (observation.client_classification == .warned) kinds.insert(.client_claim_warning);
        if (policy.large_baseline_bytes != 0 and reduction.disposition == .baseline and
            (observation.uploaded >= policy.large_baseline_bytes or
                observation.downloaded >= policy.large_baseline_bytes)) kinds.insert(.large_baseline);
        if (previous) |prior| {
            if (observation.event == .started and !prior.stopped) kinds.insert(.unexpected_started);
            if (observation.event == .completed and prior.completed_in_epoch and !reduction.snatch)
                kinds.insert(.duplicate_completion);
            if (prior.stopped and observation.event != .started and observation.event != .stopped)
                kinds.insert(.ghost_reappearance);
            if (reduction.disposition == .update and reduction.raw_download_delta != 0 and
                observation.left > prior.last_left) kinds.insert(.left_counter_mismatch);
        }
        if (reduction.disposition == .update) {
            // Reports of two sockets can overtake each other on the way here.
            const socket_delay_seconds = 60;
            const elapsed = if (reduction.counted_from_seconds) |from|
                observation.observed_monotonic_seconds -| from +| socket_delay_seconds
            else if (previous) |prior|
                observation.observed_monotonic_seconds -| prior.last_monotonic_seconds
            else
                0;
            if (exceedsRate(reduction.raw_upload_delta, elapsed, policy.maximum_upload_bytes_per_second))
                kinds.insert(.upload_speed_envelope);
            if (exceedsRate(reduction.raw_download_delta, elapsed, policy.maximum_download_bytes_per_second))
                kinds.insert(.download_speed_envelope);
        }
        if (policy.maximum_keys_per_peer != 0 and observation.flags.inserted_session) {
            var recent: usize = 0;
            for (client.keys.items) |stored| recent += @intFromBool(stored.last_seen_at >= cutoff);
            for (client.former_keys.items) |former| recent += @intFromBool(former.last_seen_at >= cutoff);
            if (recent > policy.maximum_keys_per_peer) kinds.insert(.peer_key_churn);
        }
        if (window) |sources| {
            const seen = sources.getOrPutAssumeCapacity(observation.source_fingerprint);
            const wall = observation.observed_wall_seconds;
            seen.value_ptr.* = if (seen.found_existing) @max(seen.value_ptr.*, wall) else wall;
            var recent: usize = 0;
            var it = sources.valueIterator();
            while (it.next()) |last_seen_at| recent += @intFromBool(last_seen_at.* >= cutoff);
            if (recent > policy.maximum_sources_per_credential) kinds.insert(.credential_source_churn);
        }
        var it = kinds.iterator();
        while (it.next()) |kind| self.note(key, observation.peer_fingerprint, observation, kind);
    }
};

/// Every accounting record belongs to an existing user and torrent.
fn requireIdentity(tx: *Tx, key: PairKey) !void {
    if (!try model.Users.exists(tx, .{key.user_id}) or
        !try model.Torrents.exists(tx, .{key.torrent_id})) return error.ForeignKeyViolation;
}

fn copyExactly(comptime T: type, allocator: std.mem.Allocator, list: *std.ArrayList(T), items: []const T) !void {
    try list.ensureTotalCapacityPrecise(allocator, items.len);
    list.appendSliceAssumeCapacity(items);
}

fn oldestKey(keys: []const model.ClientKey) usize {
    var oldest: usize = 0;
    for (keys, 0..) |key, index| {
        if (key.last_seen_at < keys[oldest].last_seen_at) oldest = index;
    }
    return oldest;
}

/// The check needs one key more than the policy allows, and only recent ones.
fn pruneFormerKeys(client: *Client, current: u32, cutoff: i64, maximum: usize) void {
    const items = client.former_keys.items;
    var kept: usize = 0;
    for (items, 0..) |former, index| {
        if (former.announce_key == current or former.last_seen_at < cutoff or
            items.len - index > maximum) continue;
        items[kept] = former;
        kept += 1;
    }
    client.former_keys.shrinkRetainingCapacity(kept);
}

/// `tag` stands for the announce key, which already names the state.
fn stateOf(key: model.ClientKey, tag: [16]u8) reducer.SessionState {
    return .{
        .process_epoch = key.process_epoch,
        .session_tag = tag,
        .session_incarnation = key.session_incarnation,
        .last_sequence = key.last_sequence,
        .counter_epoch = key.counter_epoch,
        .last_uploaded = key.last_uploaded,
        .last_downloaded = key.last_downloaded,
        .last_left = key.last_left,
        .last_monotonic_seconds = key.last_monotonic_seconds,
        .last_wall_seconds = key.last_seen_at,
        .completed_in_epoch = key.completed_in_epoch,
        .epoch_downloaded = key.epoch_downloaded,
        .stopped = key.stopped,
    };
}

fn keyOf(state: reducer.SessionState, announce_key: u32, first_seen_at: i64) model.ClientKey {
    return .{
        .announce_key = announce_key,
        .first_seen_at = first_seen_at,
        .last_seen_at = state.last_wall_seconds,
        .process_epoch = state.process_epoch,
        .session_incarnation = state.session_incarnation,
        .last_sequence = state.last_sequence,
        .counter_epoch = state.counter_epoch,
        .last_uploaded = state.last_uploaded,
        .last_downloaded = state.last_downloaded,
        .last_left = state.last_left,
        .last_monotonic_seconds = state.last_monotonic_seconds,
        .epoch_downloaded = state.epoch_downloaded,
        .completed_in_epoch = state.completed_in_epoch,
        .stopped = state.stopped,
    };
}

/// How a client's seeding time adds to what the user's other clients already
/// covered on this torrent.
const Coverage = struct {
    /// Start of the time this announce adds. It ends with the announce.
    from: u64 = 0,
    /// Together with the spans it touches.
    start: u64 = 0,
    seconds: u64 = 0,
    /// The part nobody covered before.
    credited: u64 = 0,
};

fn cover(pair: *const Pair, observation: Observation, seconds: u64) !Coverage {
    const end = observation.observed_monotonic_seconds;
    if (seconds > end) return error.InvalidSeedInterval;
    var start = end - seconds;
    var merged_end = end;
    var covered: u64 = 0;
    if (pair.seeding_epoch == epochOf(observation)) for (pair.seeding.items) |span| {
        if (!touches(span, end - seconds, end)) continue;
        covered += span.seconds;
        start = @min(start, span.start);
        merged_end = @max(merged_end, span.start + span.seconds);
    };
    const merged = merged_end - start;
    if (covered > merged) return error.InvalidStoredSeedCoverage;
    return .{ .from = end - seconds, .start = start, .seconds = merged, .credited = merged - covered };
}

fn touches(span: model.SeedingSpan, start: u64, end: u64) bool {
    return span.start + span.seconds >= start and span.start <= end;
}

/// Replaces the spans that `coverage` merges, and drops those that ended more
/// than `memory` seconds ago. A new span is at most half as long, so it cannot
/// touch them. The caller has made room.
fn applyCoverage(pair: *Pair, observation: Observation, coverage: Coverage, memory: u64) void {
    const epoch = epochOf(observation);
    const now = observation.observed_monotonic_seconds;
    const items = pair.seeding.items;
    var kept: usize = 0;
    if (pair.seeding_epoch == epoch) for (items) |span| {
        if (touches(span, coverage.from, now) or
            span.start + span.seconds +| memory < now) continue;
        items[kept] = span;
        kept += 1;
    };
    pair.seeding.shrinkRetainingCapacity(kept);
    pair.seeding.appendAssumeCapacity(.{ .start = coverage.start, .seconds = coverage.seconds });
    pair.seeding_epoch = epoch;
}

fn epochOf(observation: Observation) u64 {
    return std.mem.readInt(u64, observation.observation_id[0..8], .big);
}

fn exceedsRate(delta: u64, elapsed: u64, maximum: u64) bool {
    return maximum != 0 and elapsed != 0 and delta > elapsed *| maximum;
}

pub fn toI64(value: u64) !i64 {
    return std.math.cast(i64, value) orelse error.AccountingValueOutOfRange;
}

fn fromI64(value: i64) !u64 {
    return std.math.cast(u64, value) orelse error.InvalidStoredAccountingValue;
}
