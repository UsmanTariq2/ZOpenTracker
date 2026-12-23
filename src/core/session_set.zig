const std = @import("std");
const types = @import("../types.zig");
const TagIndex = @import("tag_index.zig").TagIndex;
const locality = @import("locality.zig");

pub const SessionTag = [16]u8;
pub const max_endpoints_per_session: usize = 4;
pub const max_endpoints_per_family: usize = 2;
const index_upgrade_threshold = 48;
const index_downgrade_threshold = 24;
/// Sessions that share one expiry lower bound. Also the smallest unit of work
/// that clean-up does in one call.
pub const group_size = 64;
const never = std.math.maxInt(u64);
/// Expired sessions one announce may skip while it picks peers. Only reached
/// when a large part of a swarm vanished since the last clean-up.
const max_expired_skips = 512;
const SipHash = std.crypto.auth.siphash.SipHash128(2, 4);

pub const EndpointRecord = struct {
    address: types.IpAddress,
    scope: types.AddressScope,
    port: u16,
    last_seen_seconds: u64,
};

const Overflow = struct {
    endpoints: [max_endpoints_per_session - 1]EndpointRecord = undefined,
};

const Record = struct {
    tag: SessionTag,
    owner_id: u64,
    incarnation: u64,
    seeder: bool,
    visible: bool,
    completed_reported: bool,
    first_seen_seconds: u64,
    last_seen_seconds: u64,
    announce_sequence: u64,
    endpoint_count: u8,
    inline_endpoint: EndpointRecord,
    overflow: ?*Overflow = null,
};

pub const Update = struct {
    inserted_session: bool = false,
    inserted_endpoint: bool = false,
    replaced_stale_endpoint: bool = false,
    endpoint_retention_skipped: bool = false,
    became_multi_endpoint: bool = false,
    completion_transition: bool = false,
    announce_sequence: u64 = 0,
    session_incarnation: u64 = 0,
};

pub const StopResult = struct {
    observed_session: bool = false,
    removed_endpoint: bool = false,
    removed_session: bool = false,
    ceased_multi_endpoint: bool = false,
    announce_sequence: u64 = 0,
    session_incarnation: u64 = 0,
    was_seeder: bool = false,
};

pub const ExpireResult = struct {
    examined_endpoints: usize = 0,
    removed_endpoints: usize = 0,
    removed_sessions: usize = 0,
    ceased_multi_endpoint_sessions: usize = 0,
    /// False when the budget ran out. Call again to continue.
    done: bool = false,
};

pub const Sample = struct {
    tag: SessionTag,
    endpoint: EndpointRecord,
    seeder: bool,
};

pub const Preview = enum {
    renewal,
    insert_session,
    insert_endpoint,
    replace_stale_endpoint,
    session_only_renewal,
};

pub const ActivityInspection = struct {
    // A newly inserted session starts visible.
    visible: bool = true,
    preview: Preview,
    owner_id: u64 = 0,
    seeder_before: ?bool = null,
    endpoint_count: u8 = 0,
    last_seen_seconds: u64 = 0,
    replaced_address: ?types.IpAddress = null,
};

pub const Removal = struct {
    owner_id: u64,
    address: types.IpAddress,
    seeder: bool,
    removed_session: bool,
};

pub const RemovalObserver = struct {
    context: *anyopaque,
    on_removal: *const fn (*anyopaque, Removal) void,
};

// Large swarms can have very few eligible addresses. Reject impossible
// candidates from a byte per record and leave exact realm checks to chooseEndpoint.
// The side index is optional, maintained under the existing shard lock.
const Filter = struct {
    const threshold = 512;
    const v4: u8 = 1;
    const v6: u8 = 2;
    const private: u8 = 4;
    const ula: u8 = 8;

    // XOR recovers the sole index when exactly one membership remains.
    const Bin = struct { count: usize = 0, xor: usize = 0 };
    masks: []u8,
    bins: [4]Bin = @splat(.{}),

    fn mask(record: *const Record) u8 {
        if (!record.visible) return 0;
        var bits: u8 = 0;
        for (0..record.endpoint_count) |i| {
            const e = endpointAt(record, i);
            bits |= switch (e.scope) {
                .global => if (e.address == .v4) v4 else v6,
                .private => private,
                .ula => ula,
                else => 0,
            };
        }
        return bits;
    }

    fn requested(scope: types.AddressScope, family: ?types.AddressFamily) u8 {
        var bits: u8 = 0;
        if (family != .v6) bits |= if (scope == .private) v4 | private else v4;
        if (family != .v4) bits |= if (scope == .ula) v6 | ula else v6;
        return bits;
    }

    fn replace(self: *Filter, i: usize, bits: u8) void {
        var changes = self.masks[i] ^ bits;
        self.masks[i] = bits;
        while (changes != 0) : (changes &= changes - 1) {
            const bin = &self.bins[@ctz(changes)];
            if (changes & (0 -% changes) & bits != 0) {
                bin.count += 1;
            } else {
                bin.count -= 1;
            }
            bin.xor ^= i;
        }
    }

    fn include(self: *Filter, i: usize, record: *const Record) void {
        self.masks[i] = 0;
        self.replace(i, mask(record));
    }

    fn deinit(self: *Filter, allocator: std.mem.Allocator) void {
        allocator.free(self.masks);
        allocator.destroy(self);
    }
};

pub const SessionSet = struct {
    records: std.ArrayList(Record) = .empty,
    index: ?TagIndex = null,
    seed_count: u32 = 0,
    visible_count: usize = 0,
    endpoint_count: usize = 0,
    // Includes hidden and non-publishable addresses, just like endpoint_count.
    ipv6_endpoint_count: usize = 0,
    // No endpoint was last seen before `oldest`. `groups` holds the same bound
    // for each run of `group_size` records and stays empty until the set
    // outgrows one group. A renewal leaves the bounds alone (a later time
    // keeps them valid), so clean-up looks at a group again only once its
    // bound is past the timeout.
    oldest: u64 = never,
    groups: std.ArrayList(u64) = .empty,
    // Progress of a clean-up pass that spans several calls: the next group,
    // and the bound over everything before it.
    pass_group: usize = 0,
    pass_oldest: u64 = never,
    filter: ?*Filter = null,
    next_incarnation: u64 = 1,

    pub fn deinit(self: *SessionSet, allocator: std.mem.Allocator) void {
        for (self.records.items) |record| {
            if (record.overflow) |overflow| allocator.destroy(overflow);
        }
        if (self.filter) |filter| filter.deinit(allocator);
        self.records.deinit(allocator);
        self.groups.deinit(allocator);
        if (self.index) |*index| index.deinit(allocator);
        self.* = .{};
    }

    pub fn count(self: *const SessionSet) usize {
        return self.records.items.len;
    }

    pub fn endpointCount(self: *const SessionSet) usize {
        return self.endpoint_count;
    }

    fn retainEndpoint(self: *SessionSet, address: types.IpAddress) void {
        self.endpoint_count += 1;
        self.ipv6_endpoint_count += @intFromBool(address == .v6);
    }

    fn releaseEndpoint(self: *SessionSet, address: types.IpAddress) void {
        self.endpoint_count -= 1;
        self.ipv6_endpoint_count -= @intFromBool(address == .v6);
    }

    fn dropFilter(self: *SessionSet, allocator: std.mem.Allocator) void {
        self.filter.?.deinit(allocator);
        self.filter = null;
    }

    fn appendFilter(self: *SessionSet, allocator: std.mem.Allocator) void {
        const n = self.count();
        if (self.filter) |filter| {
            if (n > filter.masks.len) {
                filter.masks = allocator.realloc(filter.masks, n * 2) catch
                    return self.dropFilter(allocator);
            }
            filter.include(n - 1, &self.records.items[n - 1]);
        } else if (n >= Filter.threshold and std.math.isPowerOfTwo(n) and self.index != null) {
            // Only retry an optional allocation at geometric growth boundaries.
            const filter = allocator.create(Filter) catch return;
            const masks = allocator.alloc(u8, n * 2) catch {
                allocator.destroy(filter);
                return;
            };
            filter.* = .{ .masks = masks };
            for (self.records.items, 0..) |*record, i| filter.include(i, record);
            self.filter = filter;
        }
    }

    fn updateFilter(self: *SessionSet, i: usize) void {
        if (self.filter) |filter| filter.replace(i, Filter.mask(&self.records.items[i]));
    }

    fn removeFilter(self: *SessionSet, allocator: std.mem.Allocator, i: usize) void {
        const filter = self.filter orelse return;
        const n = self.count(); // swapRemove already moved the last record to i
        if (n < Filter.threshold / 2) return self.dropFilter(allocator);
        if (i != n) filter.replace(i, filter.masks[n]);
        filter.replace(n, 0);
        if (n < filter.masks.len / 4) {
            filter.masks = allocator.realloc(filter.masks, n * 2) catch
                return self.dropFilter(allocator);
        }
    }

    fn lowerBound(self: *SessionSet, i: usize, seen: u64) void {
        self.oldest = @min(self.oldest, seen);
        self.pass_oldest = @min(self.pass_oldest, seen);
        if (self.groups.items.len != 0) {
            const group = &self.groups.items[i / group_size];
            group.* = @min(group.*, seen);
        }
    }

    /// Call after appending a record. `groups` must have room for two.
    fn appendBound(self: *SessionSet, seen: u64) void {
        const i = self.count() - 1;
        if (i >= group_size) {
            if (self.groups.items.len == 0)
                self.groups.appendAssumeCapacity(self.oldest);
            if (i / group_size == self.groups.items.len)
                self.groups.appendAssumeCapacity(never);
        }
        self.lowerBound(i, seen);
    }

    pub fn visibleCount(self: *const SessionSet) usize {
        return self.visible_count;
    }

    pub fn multiEndpointCount(self: *const SessionSet) usize {
        var count_value: usize = 0;
        for (self.records.items) |record| {
            if (record.endpoint_count > 1) count_value += 1;
        }
        return count_value;
    }

    pub fn findIndex(self: *const SessionSet, tag: SessionTag) ?usize {
        if (self.index) |index| {
            return index.find(self.records.items, tag);
        }
        for (self.records.items, 0..) |record, i| {
            if (std.mem.eql(u8, &record.tag, &tag)) return i;
        }
        return null;
    }

    pub fn previewUpsert(
        self: *const SessionSet,
        tag: SessionTag,
        address: types.IpAddress,
        replace_before_seconds: u64,
    ) Preview {
        return self.previewUpsertWithLimits(
            tag,
            address,
            replace_before_seconds,
            max_endpoints_per_session,
            max_endpoints_per_family,
        );
    }

    pub fn previewUpsertWithLimits(
        self: *const SessionSet,
        tag: SessionTag,
        address: types.IpAddress,
        replace_before_seconds: u64,
        max_endpoints: usize,
        max_per_family: usize,
    ) Preview {
        return self.inspectUpsertWithLimits(
            tag,
            address,
            replace_before_seconds,
            max_endpoints,
            max_per_family,
        ).preview;
    }

    pub fn inspectUpsertWithLimits(
        self: *const SessionSet,
        tag: SessionTag,
        address: types.IpAddress,
        replace_before_seconds: u64,
        max_endpoints: usize,
        max_per_family: usize,
    ) ActivityInspection {
        const record_index = self.findIndex(tag) orelse
            return .{ .preview = .insert_session };
        const record = &self.records.items[record_index];
        var inspection: ActivityInspection = .{
            .preview = .renewal,
            .visible = record.visible,
            .owner_id = record.owner_id,
            .seeder_before = record.seeder,
            .endpoint_count = record.endpoint_count,
            .last_seen_seconds = record.last_seen_seconds,
        };
        for (0..record.endpoint_count) |i| {
            if (endpointAt(record, i).address.eql(address)) return inspection;
        }
        if (record.endpoint_count < max_endpoints and
            familyCount(record, address.family()) < max_per_family)
        {
            inspection.preview = .insert_endpoint;
        } else if (findReplacement(
            record,
            address,
            replace_before_seconds,
            max_per_family,
        )) |index_value| {
            inspection.preview = .replace_stale_endpoint;
            inspection.replaced_address = endpointAt(record, index_value).address;
        } else {
            inspection.preview = .session_only_renewal;
        }
        return inspection;
    }

    pub fn inspectStop(
        self: *const SessionSet,
        tag: SessionTag,
        source: types.IpAddress,
    ) ?Removal {
        const record_index = self.findIndex(tag) orelse return null;
        const record = &self.records.items[record_index];
        for (0..record.endpoint_count) |endpoint_index| {
            const endpoint = endpointAt(record, endpoint_index);
            if (!endpoint.address.eql(source)) continue;
            return .{
                .owner_id = record.owner_id,
                .address = endpoint.address,
                .seeder = record.seeder,
                .removed_session = record.endpoint_count == 1,
            };
        }
        return null;
    }

    fn buildIndex(
        self: *SessionSet,
        allocator: std.mem.Allocator,
    ) !void {
        if (self.index != null or
            self.records.items.len < index_upgrade_threshold)
            return;
        self.index = try self.indexFor(allocator, self.count());
    }

    fn indexFor(self: *const SessionSet, allocator: std.mem.Allocator, capacity: usize) !TagIndex {
        var index: TagIndex = try .init(allocator, capacity);
        for (self.records.items, 0..) |record, i|
            index.insert(allocator, record.tag, i) catch unreachable;
        return index;
    }

    pub fn upsert(
        self: *SessionSet,
        allocator: std.mem.Allocator,
        tag: SessionTag,
        endpoint: types.Endpoint,
        now_seconds: u64,
        seeder: bool,
        completed: bool,
        reset_completion: bool,
        replace_before_seconds: u64,
    ) !Update {
        return self.upsertWithLimits(
            allocator,
            tag,
            endpoint,
            now_seconds,
            seeder,
            completed,
            reset_completion,
            replace_before_seconds,
            max_endpoints_per_session,
            max_endpoints_per_family,
        );
    }

    pub fn upsertWithLimits(
        self: *SessionSet,
        allocator: std.mem.Allocator,
        tag: SessionTag,
        endpoint: types.Endpoint,
        now_seconds: u64,
        seeder: bool,
        completed: bool,
        reset_completion: bool,
        replace_before_seconds: u64,
        max_endpoints: usize,
        max_per_family: usize,
    ) !Update {
        return self.upsertOwnedWithLimits(
            allocator,
            tag,
            endpoint,
            now_seconds,
            seeder,
            completed,
            reset_completion,
            replace_before_seconds,
            max_endpoints,
            max_per_family,
            0,
        );
    }

    pub fn upsertOwnedWithLimits(
        self: *SessionSet,
        allocator: std.mem.Allocator,
        tag: SessionTag,
        endpoint: types.Endpoint,
        now_seconds: u64,
        seeder: bool,
        completed: bool,
        reset_completion: bool,
        replace_before_seconds: u64,
        max_endpoints: usize,
        max_per_family: usize,
        owner_id: u64,
    ) !Update {
        if (self.findIndex(tag)) |record_index| {
            const record = &self.records.items[record_index];
            if (record.owner_id != owner_id)
                return error.SessionOwnerMismatch;
            // Only a caller whose clock reads earlier can get here.
            if (now_seconds < record.last_seen_seconds)
                self.lowerBound(record_index, now_seconds);
            if (reset_completion) record.completed_reported = false;
            var endpoint_index: usize = 0;
            while (endpoint_index < record.endpoint_count) : (endpoint_index += 1) {
                const existing = endpointAt(record, endpoint_index);
                if (existing.address.eql(endpoint.address)) {
                    const completion_transition =
                        completed and !record.completed_reported;
                    adjustSeeder(self, record, seeder);
                    const slot = endpointAtPtr(record, endpoint_index);
                    slot.port = endpoint.port;
                    slot.scope = endpoint.address.scope();
                    slot.last_seen_seconds = now_seconds;
                    record.last_seen_seconds = now_seconds;
                    record.completed_reported =
                        record.completed_reported or completed;
                    record.announce_sequence +|= 1;
                    return .{
                        .completion_transition = completion_transition,
                        .announce_sequence = record.announce_sequence,
                        .session_incarnation = record.incarnation,
                    };
                }
            }

            const replacement = findReplacement(
                record,
                endpoint.address,
                replace_before_seconds,
                max_per_family,
            );
            if (record.endpoint_count >= max_endpoints or
                familyCount(record, endpoint.address.family()) >=
                    max_per_family)
            {
                const completion_transition =
                    completed and !record.completed_reported;
                adjustSeeder(self, record, seeder);
                const replace_index = replacement orelse {
                    // The logical session remains authoritative even when
                    // its bounded endpoint set is full. Accept this announce
                    // as session state without retaining another address.
                    record.last_seen_seconds = now_seconds;
                    record.completed_reported =
                        record.completed_reported or completed;
                    record.announce_sequence +|= 1;
                    return .{
                        .endpoint_retention_skipped = true,
                        .completion_transition = completion_transition,
                        .announce_sequence = record.announce_sequence,
                        .session_incarnation = record.incarnation,
                    };
                };
                const slot = endpointAtPtr(record, replace_index);
                self.releaseEndpoint(slot.address);
                self.retainEndpoint(endpoint.address);
                slot.* = .{
                    .address = endpoint.address,
                    .scope = endpoint.address.scope(),
                    .port = endpoint.port,
                    .last_seen_seconds = now_seconds,
                };
                self.updateFilter(record_index);
                record.last_seen_seconds = now_seconds;
                record.completed_reported =
                    record.completed_reported or completed;
                record.announce_sequence +|= 1;
                return .{
                    .replaced_stale_endpoint = true,
                    .completion_transition = completion_transition,
                    .announce_sequence = record.announce_sequence,
                    .session_incarnation = record.incarnation,
                };
            }

            if (record.overflow == null) {
                const overflow = try allocator.create(Overflow);
                overflow.* = .{};
                record.overflow = overflow;
            }
            const slot = endpointAtPtr(record, record.endpoint_count);
            const became_multi_endpoint = record.endpoint_count == 1;
            slot.* = .{
                .address = endpoint.address,
                .scope = endpoint.address.scope(),
                .port = endpoint.port,
                .last_seen_seconds = now_seconds,
            };
            record.endpoint_count += 1;
            self.retainEndpoint(endpoint.address);
            self.updateFilter(record_index);
            const completion_transition =
                completed and !record.completed_reported;
            adjustSeeder(self, record, seeder);
            record.last_seen_seconds = now_seconds;
            record.completed_reported = record.completed_reported or completed;
            record.announce_sequence +|= 1;
            return .{
                .inserted_endpoint = true,
                .became_multi_endpoint = became_multi_endpoint,
                .completion_transition = completion_transition,
                .announce_sequence = record.announce_sequence,
                .session_incarnation = record.incarnation,
            };
        }

        if (self.next_incarnation == std.math.maxInt(u64))
            return error.SessionIncarnationExhausted;
        const incarnation = self.next_incarnation;
        if (self.count() >= group_size)
            try self.groups.ensureUnusedCapacity(allocator, 2);
        try self.records.append(allocator, .{
            .tag = tag,
            .owner_id = owner_id,
            .incarnation = incarnation,
            .seeder = seeder,
            .visible = true,
            .completed_reported = completed,
            .first_seen_seconds = now_seconds,
            .last_seen_seconds = now_seconds,
            .announce_sequence = 1,
            .endpoint_count = 1,
            .inline_endpoint = .{
                .address = endpoint.address,
                .scope = endpoint.address.scope(),
                .port = endpoint.port,
                .last_seen_seconds = now_seconds,
            },
        });
        if (self.index) |*index| {
            index.insert(allocator, tag, self.records.items.len - 1) catch |err| {
                _ = self.records.pop();
                return err;
            };
        } else {
            self.buildIndex(allocator) catch {};
        }
        self.appendFilter(allocator);
        self.appendBound(now_seconds);
        self.next_incarnation += 1;
        self.retainEndpoint(endpoint.address);
        self.visible_count += 1;
        if (seeder) self.seed_count += 1;
        return .{
            .inserted_session = true,
            .inserted_endpoint = true,
            .completion_transition = completed,
            .announce_sequence = 1,
            .session_incarnation = incarnation,
        };
    }

    /// Changes whether a logical session participates in scrape counts and
    /// peer sampling. Accounting/session sequencing remains intact.
    pub fn setVisibility(
        self: *SessionSet,
        tag: SessionTag,
        visible: bool,
    ) bool {
        const index_value = self.findIndex(tag) orelse return false;
        const record = &self.records.items[index_value];
        if (record.visible == visible) return false;
        if (visible) {
            self.visible_count += 1;
            if (record.seeder) self.seed_count += 1;
        } else {
            self.visible_count -= 1;
            if (record.seeder) self.seed_count -= 1;
        }
        record.visible = visible;
        self.updateFilter(index_value);
        return true;
    }

    pub fn stop(
        self: *SessionSet,
        allocator: std.mem.Allocator,
        tag: SessionTag,
        source: types.IpAddress,
    ) StopResult {
        const record_index = self.findIndex(tag) orelse return .{};
        const record = &self.records.items[record_index];
        var endpoint_index: usize = 0;
        while (endpoint_index < record.endpoint_count) : (endpoint_index += 1) {
            if (!endpointAt(record, endpoint_index).address.eql(source))
                continue;
            record.announce_sequence +|= 1;
            const announce_sequence = record.announce_sequence;
            const session_incarnation = record.incarnation;
            const was_seeder = record.seeder;
            const ceased_multi_endpoint = record.endpoint_count == 2;
            removeEndpointAt(self, allocator, record, endpoint_index);
            if (record.endpoint_count == 0) {
                self.removeSessionAt(allocator, record_index);
                // The last record moved here, perhaps from another group.
                if (record_index < self.count())
                    self.lowerBound(record_index, oldestEndpointTime(&self.records.items[record_index]));
                return .{
                    .observed_session = true,
                    .removed_endpoint = true,
                    .removed_session = true,
                    .ceased_multi_endpoint = ceased_multi_endpoint,
                    .announce_sequence = announce_sequence,
                    .session_incarnation = session_incarnation,
                    .was_seeder = was_seeder,
                };
            }
            self.updateFilter(record_index);
            record.last_seen_seconds = newestEndpointTime(record);
            return .{
                .observed_session = true,
                .removed_endpoint = true,
                .ceased_multi_endpoint = ceased_multi_endpoint,
                .announce_sequence = announce_sequence,
                .session_incarnation = session_incarnation,
                .was_seeder = was_seeder,
            };
        }
        return .{};
    }

    /// Records a stopped announce from a correlated source which was not
    /// retained because the session's endpoint set was already full. It
    /// advances accounting sequence state without removing a sibling.
    pub fn observeSessionOnlyStop(
        self: *SessionSet,
        tag: SessionTag,
        owner_id: u64,
    ) !StopResult {
        const record_index = self.findIndex(tag) orelse return .{};
        const record = &self.records.items[record_index];
        if (record.owner_id != owner_id) return error.SessionOwnerMismatch;
        record.announce_sequence +|= 1;
        return .{
            .observed_session = true,
            .announce_sequence = record.announce_sequence,
            .session_incarnation = record.incarnation,
            .was_seeder = record.seeder,
        };
    }

    /// The caller covers the record that moves to `index_value` with
    /// `lowerBound`, or by looking at it next.
    fn removeSessionAt(
        self: *SessionSet,
        allocator: std.mem.Allocator,
        index_value: usize,
    ) void {
        const last_index = self.records.items.len - 1;
        const removed = self.records.items[index_value];
        const moved_tag = self.records.items[last_index].tag;
        if (removed.visible) {
            self.visible_count -= 1;
            if (removed.seeder) self.seed_count -= 1;
        }
        // Both stop and expiry release the final endpoint before removal.
        std.debug.assert(removed.endpoint_count == 0);
        if (removed.overflow) |overflow| allocator.destroy(overflow);
        _ = self.records.swapRemove(index_value);
        self.removeFilter(allocator, index_value);
        if (self.index) |*index| {
            index.remove(removed.tag, index_value);
            if (index_value != last_index)
                index.move(moved_tag, last_index, index_value);
            // `compact` frees a large index outside the lock.
            if (self.records.items.len < index_downgrade_threshold and index.slots.len <= 4096) {
                index.deinit(allocator);
                self.index = null;
            }
        }
        if (self.groups.items.len != 0 and last_index % group_size == 0)
            _ = self.groups.pop();
        if (last_index == 0) {
            self.oldest = never;
            self.pass_group = 0;
            self.pass_oldest = never;
        }
    }

    pub fn expireBefore(
        self: *SessionSet,
        allocator: std.mem.Allocator,
        cutoff_seconds: u64,
        endpoint_budget: usize,
    ) ExpireResult {
        return self.expireBeforeObserved(
            allocator,
            cutoff_seconds,
            endpoint_budget,
            null,
        );
    }

    /// Removes endpoints last seen before `cutoff_seconds`. Looks only at
    /// groups whose bound is past the cutoff, and always at one of them, so a
    /// call can exceed its budget by a few hundred endpoints. Once `done`, `oldest` is the
    /// bound over everything that remains.
    pub fn expireBeforeObserved(
        self: *SessionSet,
        allocator: std.mem.Allocator,
        cutoff_seconds: u64,
        endpoint_budget: usize,
        observer: ?RemovalObserver,
    ) ExpireResult {
        var result: ExpireResult = .{};
        var skipped: usize = 0;
        while (self.pass_group * group_size < self.count()) {
            // Reading a bound is far cheaper than looking at an endpoint.
            if (result.examined_endpoints + skipped / 32 >= endpoint_budget) return result;
            const group = self.pass_group;
            var bound = if (self.groups.items.len == 0) self.oldest else self.groups.items[group];
            if (bound < cutoff_seconds) {
                bound = self.expireGroup(allocator, group, cutoff_seconds, observer, &result);
                if (group < self.groups.items.len) self.groups.items[group] = bound;
                // Expired records moved in from the end. Stay here.
                if (bound < cutoff_seconds) continue;
            } else skipped += 1;
            self.pass_oldest = @min(self.pass_oldest, bound);
            self.pass_group += 1;
        }
        self.oldest = self.pass_oldest;
        self.pass_group = 0;
        self.pass_oldest = never;
        result.done = true;
        return result;
    }

    /// Checks each record of a group, and those that move in from the end of
    /// the set until `checks` runs out. Returns the oldest time that is left.
    fn expireGroup(
        self: *SessionSet,
        allocator: std.mem.Allocator,
        group: usize,
        cutoff_seconds: u64,
        observer: ?RemovalObserver,
        result: *ExpireResult,
    ) u64 {
        var oldest: u64 = never;
        var checks: usize = group_size * 2;
        const first = group * group_size;
        var i = @min(first + group_size, self.count());
        while (i > first) {
            i -= 1;
            while (i < self.count()) {
                if (checks != 0 and self.expireRecord(allocator, i, cutoff_seconds, observer, result)) {
                    checks -= 1;
                    continue; // The last record moved to `i`, if any is left.
                }
                oldest = @min(oldest, oldestEndpointTime(&self.records.items[i]));
                break;
            }
        }
        return oldest;
    }

    /// True if the record lost its last endpoint and is gone.
    fn expireRecord(
        self: *SessionSet,
        allocator: std.mem.Allocator,
        i: usize,
        cutoff_seconds: u64,
        observer: ?RemovalObserver,
        result: *ExpireResult,
    ) bool {
        const record = &self.records.items[i];
        var endpoint_index: usize = 0;
        while (endpoint_index < record.endpoint_count) {
            const endpoint = endpointAt(record, endpoint_index);
            result.examined_endpoints += 1;
            if (endpoint.last_seen_seconds >= cutoff_seconds) {
                endpoint_index += 1;
                continue;
            }
            if (observer) |value| value.on_removal(value.context, .{
                .owner_id = record.owner_id,
                .address = endpoint.address,
                .seeder = record.seeder,
                .removed_session = record.endpoint_count == 1,
            });
            if (record.endpoint_count == 2)
                result.ceased_multi_endpoint_sessions += 1;
            removeEndpointAt(self, allocator, record, endpoint_index);
            result.removed_endpoints += 1;
            if (record.endpoint_count == 0) {
                self.removeSessionAt(allocator, i);
                result.removed_sessions += 1;
                return true;
            }
            self.updateFilter(i);
            record.last_seen_seconds = newestEndpointTime(record);
        }
        return false;
    }

    const shrink_step = 1024 * 1024;

    /// Memory that `compact` replaced. Release it after unlocking: returning
    /// a large block to the system can take milliseconds.
    pub const Unused = struct {
        records: []Record = &.{},
        index: TagIndex = .{},

        pub fn large(self: *const Unused) bool {
            return self.records.len * @sizeOf(Record) + self.index.slots.len * 8 > 64 * 1024;
        }

        pub fn release(self: *Unused, allocator: std.mem.Allocator) void {
            freeInSteps(allocator, self.records);
            freeInSteps(allocator, self.index.slots);
            self.* = .{};
        }

        /// Unmapping one large block makes every thread that needs new
        /// memory wait until it is done.
        fn freeInSteps(allocator: std.mem.Allocator, block: anytype) void {
            var left = block;
            const step = shrink_step / @sizeOf(@typeInfo(@TypeOf(block)).pointer.child);
            while (left.len > step) left = allocator.remap(left, left.len - step) orelse break;
            allocator.free(left);
        }
    };

    /// Gives up memory that a shrunken set no longer needs. One call copies
    /// at most 1,024 records or returns at most 1 MiB in place, so that it
    /// stays short under a lock. A larger set shrinks over several calls.
    pub fn compact(self: *SessionSet, allocator: std.mem.Allocator) Unused {
        var unused: Unused = .{};
        const n = self.count();
        if (n == 0) {
            unused.records = self.records.allocatedSlice();
            self.records = .empty;
            self.groups.clearAndFree(allocator);
            if (self.index) |index| unused.index = index;
            self.index = null;
            return unused;
        }
        const old = self.records.allocatedSlice();
        if (old.len >= n * 4 and old.len > 8) {
            if (n > 1024) {
                const capacity = @max(n * 2, old.len -| shrink_step / @sizeOf(Record));
                if (allocator.remap(old, capacity)) |memory| {
                    self.records.items.ptr = memory.ptr;
                    self.records.capacity = capacity;
                }
            } else if (allocator.alloc(Record, n * 2)) |memory| {
                @memcpy(memory[0..n], self.records.items);
                self.records.items = memory[0..n];
                self.records.capacity = memory.len;
                unused.records = old;
            } else |_| {}
        }
        if (self.index) |index| {
            if (n < index_downgrade_threshold) {
                unused.index = index;
                self.index = null;
            } else if (n <= 1024 and index.slots.len >= n * 8) {
                if (self.indexFor(allocator, n * 2)) |smaller| {
                    unused.index = index;
                    self.index = smaller;
                } else |_| {}
            }
        }
        return unused;
    }

    /// Reports every endpoint which will be discarded by `deinit`. The
    /// observer is invoked while records are still valid; it must not mutate
    /// this set.
    pub fn notifyAllRemovals(
        self: *const SessionSet,
        observer: RemovalObserver,
    ) void {
        for (self.records.items) |*record| {
            for (0..record.endpoint_count) |endpoint_index| {
                observer.on_removal(observer.context, .{
                    .owner_id = record.owner_id,
                    .address = endpointAt(record, endpoint_index).address,
                    .seeder = record.seeder,
                    .removed_session = endpoint_index + 1 == record.endpoint_count,
                });
            }
        }
    }

    pub fn sample(
        self: *const SessionSet,
        output: []Sample,
        exclude: ?SessionTag,
        requester: types.IpAddress,
        required_family: ?types.AddressFamily,
        random_seed: u64,
    ) usize {
        return self.sampleInto(output, output.len, exclude, requester, required_family, random_seed, 0, null);
    }

    /// Write peers directly into an announce result, preserving its statistics.
    pub fn sampleCompact(
        self: *const SessionSet,
        result: *types.AnnounceResult,
        wanted: usize,
        exclude: ?SessionTag,
        requester: types.IpAddress,
        required_family: ?types.AddressFamily,
        random_seed: u64,
    ) void {
        self.sampleLive(result, wanted, exclude, requester, required_family, random_seed, 0, null);
    }

    /// `sampleCompact` without endpoints last seen before `cutoff_seconds`,
    /// which clean-up has not removed yet. With `nearby`, peers near the
    /// requester come first (`sampleNear`).
    pub fn sampleLive(
        self: *const SessionSet,
        result: *types.AnnounceResult,
        wanted: usize,
        exclude: ?SessionTag,
        requester: types.IpAddress,
        required_family: ?types.AddressFamily,
        random_seed: u64,
        cutoff_seconds: u64,
        nearby: ?*const locality.View,
    ) void {
        result.peers_v4_len = 0;
        result.peers_v6_len = 0;
        _ = self.sampleInto(result, @min(wanted, types.max_numwant), exclude, requester, required_family, random_seed, cutoff_seconds, nearby);
    }

    // At most one returned peer per eligible endpoint. Hidden sessions,
    // duplicate families and incompatible scopes can only lower this bound.
    fn familyLimit(
        self: *const SessionSet,
        requested: usize,
        exclude: ?SessionTag,
        family: types.AddressFamily,
    ) usize {
        const total = switch (family) {
            .v4 => self.endpoint_count - self.ipv6_endpoint_count,
            .v6 => self.ipv6_endpoint_count,
        };
        if (total == 0) return 0;
        if (total -| max_endpoints_per_session >= requested) return requested;
        if (exclude) |tag| {
            // Only pay for a linear lookup when the requester might own
            // the whole family. Skip it if a large set failed to build its index.
            if (self.index != null or (total <= max_endpoints_per_session and self.count() < index_upgrade_threshold)) {
                if (self.findIndex(tag)) |index| {
                    const own = familyCount(&self.records.items[index], family);
                    return @min(requested, total - own);
                }
            }
        }
        return @min(requested, total);
    }

    fn sampleInto(
        self: *const SessionSet,
        output: anytype,
        limit: usize,
        exclude: ?SessionTag,
        requester: types.IpAddress,
        required_family: ?types.AddressFamily,
        random_seed: u64,
        cutoff_seconds: u64,
        nearby: ?*const locality.View,
    ) usize {
        if (self.visible_count == 0 or limit == 0) return 0;
        const wanted = if (required_family) |family| self.familyLimit(limit, exclude, family) else limit;
        if (wanted == 0) return 0;
        if (nearby) |view| return self.sampleNear(output, @min(wanted, types.max_numwant), exclude, requester, view, required_family, random_seed, cutoff_seconds);
        const requester_scope = requester.scope();
        if (self.filter) |filter| {
            const bits = Filter.requested(requester_scope, required_family);
            var remaining = bits;
            var candidates: Filter.Bin = .{};
            while (remaining != 0) : (remaining &= remaining - 1) {
                const bin = filter.bins[@ctz(remaining)];
                candidates.count += bin.count;
                candidates.xor ^= bin.xor;
            }
            // A multi-address session can contribute to multiple bins.
            // Membership count is an upper bound, never a visibility decision.
            if (candidates.count < self.count() / 4) {
                if (candidates.count == 0) return 0;
                if (exclude) |tag| {
                    if (candidates.count -| 2 < limit) {
                        if (self.findIndex(tag)) |i| {
                            const own = @popCount(filter.masks[i] & bits);
                            candidates.count -= own;
                            if (own & 1 != 0) candidates.xor ^= i;
                        }
                    }
                }
                if (candidates.count == 0) return 0;
                if (candidates.count == 1) {
                    const i = candidates.xor;
                    const record = &self.records.items[i];
                    if (chooseEndpoint(record, requester, requester_scope, required_family, random_seed ^ i, cutoff_seconds)) |endpoint| {
                        emit(output, 0, record, endpoint);
                        return 1;
                    }
                    return 0;
                }
                return self.walk(output, @min(limit, candidates.count), exclude, requester, requester_scope, required_family, random_seed, cutoff_seconds, true, bits);
            }
        }
        return self.walk(output, wanted, exclude, requester, requester_scope, required_family, random_seed, cutoff_seconds, false, 0);
    }

    inline fn walk(
        self: *const SessionSet,
        output: anytype,
        wanted: usize,
        exclude: ?SessionTag,
        requester: types.IpAddress,
        requester_scope: types.AddressScope,
        required_family: ?types.AddressFamily,
        random_seed: u64,
        cutoff_seconds: u64,
        comptime filtered: bool,
        bits: u8,
    ) usize {
        const count_value = self.records.items.len;
        const stride = walkStride(random_seed, count_value);
        var cursor: usize = @intCast(random_seed % count_value);
        var visited: usize = 0;
        var written: usize = 0;
        var expired: usize = 0;
        while (visited < count_value and written < wanted) : (visited += 1) {
            if (filtered) {
                if (self.filter.?.masks[cursor] & bits == 0) {
                    cursor += stride;
                    if (cursor >= count_value) cursor -= count_value;
                    continue;
                }
            }
            const record = &self.records.items[cursor];
            if (record.last_seen_seconds < cutoff_seconds) {
                expired += 1;
                if (expired == max_expired_skips) break;
            } else if (record.visible and (exclude == null or
                !std.mem.eql(u8, &record.tag, &exclude.?)))
            {
                if (chooseEndpoint(
                    record,
                    requester,
                    requester_scope,
                    required_family,
                    random_seed ^ cursor,
                    cutoff_seconds,
                )) |endpoint| {
                    emit(output, written, record, endpoint);
                    written += 1;
                }
            }
            // Both operands are below count_value (stride can equal 1 for
            // a singleton), so one subtraction replaces a runtime division.
            cursor += stride;
            if (cursor >= count_value) cursor -= count_value;
        }
        return written;
    }

    /// Sessions examined after enough peers are found, in search of nearer
    /// ones. Bounds the time under the shard lock in large swarms.
    const near_search = 1024;
    /// Limits that also hold when too few peers were found: sessions examined,
    /// and sessions passed over in total. The filter skips most of the
    /// unusable ones, which costs far less than examining them. In a larger
    /// swarm where few of the examined ones can be used, a reply can be
    /// shorter than it could be, and the next one looks elsewhere.
    const near_examined = 4096;
    const near_visited = 65_536;

    /// Like `walk`, but up to half the peers share the requester's link, up
    /// to three quarters its link or site, and the rest come from elsewhere,
    /// so that a swarm does not split into islands. Shares that cannot be
    /// filled go to whatever is available, nearest first. Not inlined, so that
    /// its size does not slow down `walk`.
    noinline fn sampleNear(
        self: *const SessionSet,
        output: anytype,
        wanted: usize,
        exclude: ?SessionTag,
        requester: types.IpAddress,
        view: *const locality.View,
        required_family: ?types.AddressFamily,
        random_seed: u64,
        cutoff_seconds: u64,
    ) usize {
        const Pick = struct { record: u32, endpoint: u8 };
        const requester_scope = requester.scope();
        const distances = std.enums.values(locality.Distance).len;
        // Indexed by distance. The picks are in random order.
        var picks: [distances][types.max_numwant]Pick = undefined;
        var found: [distances]usize = @splat(0);
        const elsewhere = wanted / 4;
        const site = wanted - elsewhere - (wanted + 1) / 2;
        const shares = [distances]usize{ elsewhere, site, (wanted + 1) / 2 };

        // A site may show unique local addresses to other kinds of requester.
        const bits = Filter.requested(requester_scope, required_family) |
            if (view.site != null and required_family != .v4) Filter.ula else 0;
        if (self.filter) |filter| {
            var members: usize = 0;
            var remaining = bits;
            while (remaining != 0) : (remaining &= remaining - 1) members += filter.bins[@ctz(remaining)].count;
            if (members == 0) return 0;
        }
        const count_value = self.records.items.len;
        const stride = walkStride(random_seed, count_value);
        var cursor: usize = @intCast(random_seed % count_value);
        var expired: usize = 0;
        var examined: usize = 0;
        for (0..@min(count_value, near_visited)) |visited| {
            const total = found[0] + found[1] + found[2];
            // Distant peers are not searched for: if they are rare, a reply
            // has at least as many as a random choice would.
            if (total >= wanted and (visited >= near_search or
                (found[2] >= shares[2] and found[2] + found[1] >= shares[2] + shares[1])))
                break;
            defer {
                cursor += stride;
                if (cursor >= count_value) cursor -= count_value;
            }
            if (self.filter) |filter| if (filter.masks[cursor] & bits == 0) continue;
            if (examined == near_examined) break;
            examined += 1;
            const record = &self.records.items[cursor];
            if (record.last_seen_seconds < cutoff_seconds) {
                expired += 1;
                if (expired == max_expired_skips) break;
                continue;
            }
            if (!record.visible) continue;
            if (exclude) |tag| if (std.mem.eql(u8, &record.tag, &tag)) continue;
            const choice = chooseNearest(record, requester, requester_scope, view, required_family, cutoff_seconds) orelse continue;
            const tier = @backingInt(choice.distance);
            if (found[tier] == wanted) continue;
            picks[tier][found[tier]] = .{ .record = @intCast(cursor), .endpoint = choice.endpoint };
            found[tier] += 1;
        }

        var take: [distances]usize = undefined;
        var left = wanted;
        for (&take, found, shares) |*amount, have, share| {
            amount.* = @min(have, share);
            left -= amount.*;
        }
        var written: usize = 0;
        var tier: usize = distances;
        while (tier != 0) {
            tier -= 1;
            const extra = @min(left, found[tier] - take[tier]);
            left -= extra;
            for (picks[tier][0 .. take[tier] + extra]) |pick| {
                const record = &self.records.items[pick.record];
                emit(output, written, record, endpointAt(record, pick.endpoint));
                written += 1;
            }
        }
        return written;
    }
};

/// A step that visits every one of `count` records once, in an order that
/// depends on the seed.
inline fn walkStride(random_seed: u64, count: usize) usize {
    var stride: usize = @intCast((random_seed >> 32) % count);
    stride |= 1;
    if (stride >= count) stride = 1;
    while (greatestCommonDivisor(stride, count) != 1) {
        stride += 2;
        if (stride >= count) stride = 1;
    }
    return stride;
}

inline fn emit(output: anytype, written: usize, record: *const Record, endpoint: EndpointRecord) void {
    if (@TypeOf(output) == *types.AnnounceResult) {
        const peer: types.Endpoint = .{ .address = endpoint.address, .port = endpoint.port };
        switch (peer.address) {
            .v4 => {
                output.peers_v4[output.peers_v4_len] = peer.compactV4().?;
                output.peers_v4_len += 1;
            },
            .v6 => {
                output.peers_v6[output.peers_v6_len] = peer.compactV6().?;
                output.peers_v6_len += 1;
            },
        }
    } else {
        output[written] = .{
            .tag = record.tag,
            .endpoint = endpoint,
            .seeder = record.seeder,
        };
    }
}

pub fn deriveTag(
    secret: [16]u8,
    request: types.AnnounceRequest,
) SessionTag {
    var material: [1 + 8 + 20 + 20 + 19]u8 = undefined;
    var length: usize = 0;
    switch (request.request_class) {
        .public => {
            material[length] = 0;
            length += 1;
        },
        .private => |principal| {
            material[length] = 1;
            length += 1;
            std.mem.writeInt(
                u64,
                material[length..][0..8],
                principal.id,
                .big,
            );
            length += 8;
        },
    }
    @memcpy(material[length..][0..20], &request.info_hash);
    length += 20;
    @memcpy(material[length..][0..20], &request.peer_id);
    length += 20;
    // A multi-homed client may generate a tracker key per local listen
    // socket. `peer_id` is the stable torrent-session identity that lets all
    // of those source-observed endpoints share one logical session. Clients
    // that omit the optional HTTP key use a conservative endpoint fallback.
    if (!request.key_present) {
        length += writeEndpointMaterial(
            material[length..],
            .{ .address = request.source, .port = request.port },
        );
    }
    var tag: SessionTag = undefined;
    SipHash.create(&tag, material[0..length], &secret);
    return tag;
}

fn writeEndpointMaterial(output: []u8, endpoint: types.Endpoint) usize {
    return switch (endpoint.address) {
        .v4 => |address| blk: {
            output[0] = 4;
            @memcpy(output[1..5], &address);
            std.mem.writeInt(u16, output[5..7], endpoint.port, .big);
            break :blk 7;
        },
        .v6 => |address| blk: {
            output[0] = 6;
            @memcpy(output[1..17], &address);
            std.mem.writeInt(u16, output[17..19], endpoint.port, .big);
            break :blk 19;
        },
    };
}

fn endpointAt(record: *const Record, index: usize) EndpointRecord {
    std.debug.assert(index < record.endpoint_count);
    return if (index == 0)
        record.inline_endpoint
    else
        record.overflow.?.endpoints[index - 1];
}

fn endpointAtPtr(record: *Record, index: usize) *EndpointRecord {
    std.debug.assert(index < max_endpoints_per_session);
    return if (index == 0)
        &record.inline_endpoint
    else
        &record.overflow.?.endpoints[index - 1];
}

fn familyCount(record: *const Record, family: types.AddressFamily) usize {
    var count_value: usize = 0;
    for (0..record.endpoint_count) |i| {
        if (endpointAt(record, i).address.family() == family)
            count_value += 1;
    }
    return count_value;
}

/// An endpoint that may give way although it is recent. Clients announce from
/// every address they have, in any order: keeping two ULAs and dropping the
/// GUA would hide the peer from half the network, and a link-local address can
/// never be handed out. So a new kind of address replaces an unusable one, or
/// the older of two of one kind. IPv4 hosts rarely have two kinds.
fn findRedundant(record: *const Record, address: types.IpAddress) ?usize {
    if (address == .v4) return null;
    const new_scope = address.scope();
    if (!new_scope.publishable()) return null;
    var selected: ?usize = null;
    var selected_time: u64 = std.math.maxInt(u64);
    for (0..record.endpoint_count) |i| {
        const current = endpointAt(record, i);
        if (current.address.family() != address.family()) continue;
        if (current.scope == new_scope) return null;
        var replaceable = !current.scope.publishable();
        for (0..record.endpoint_count) |other_index| {
            const other = endpointAt(record, other_index);
            if (other_index != i and other.scope == current.scope and
                other.address.family() == address.family()) replaceable = true;
        }
        if (replaceable and current.last_seen_seconds < selected_time) {
            selected = i;
            selected_time = current.last_seen_seconds;
        }
    }
    return selected;
}

fn findReplacement(
    record: *const Record,
    address: types.IpAddress,
    replace_before_seconds: u64,
    max_per_family: usize,
) ?usize {
    const new_family = address.family();
    const family_full =
        familyCount(record, new_family) >= max_per_family;
    var selected: ?usize = null;
    var selected_time: u64 = std.math.maxInt(u64);
    for (0..record.endpoint_count) |i| {
        const endpoint = endpointAt(record, i);
        if (endpoint.last_seen_seconds > replace_before_seconds)
            continue;
        if (family_full and endpoint.address.family() != new_family)
            continue;
        if (endpoint.last_seen_seconds < selected_time) {
            selected = i;
            selected_time = endpoint.last_seen_seconds;
        }
    }
    if (selected == null and family_full) return findRedundant(record, address);
    return selected;
}

fn adjustSeeder(
    self: *SessionSet,
    record: *Record,
    seeder: bool,
) void {
    if (record.seeder == seeder) return;
    if (record.visible) {
        if (seeder)
            self.seed_count += 1
        else
            self.seed_count -= 1;
    }
    record.seeder = seeder;
}

fn removeEndpointAt(
    self: *SessionSet,
    allocator: std.mem.Allocator,
    record: *Record,
    index: usize,
) void {
    self.releaseEndpoint(endpointAt(record, index).address);
    const last_index: usize = record.endpoint_count - 1;
    if (index != last_index)
        endpointAtPtr(record, index).* = endpointAt(record, last_index);
    record.endpoint_count -= 1;
    if (record.endpoint_count == 1) {
        const overflow = record.overflow.?;
        allocator.destroy(overflow);
        record.overflow = null;
    }
}

fn newestEndpointTime(record: *const Record) u64 {
    var newest: u64 = 0;
    for (0..record.endpoint_count) |i|
        newest = @max(newest, endpointAt(record, i).last_seen_seconds);
    return newest;
}

fn oldestEndpointTime(record: *const Record) u64 {
    var oldest: u64 = never;
    for (0..record.endpoint_count) |i|
        oldest = @min(oldest, endpointAt(record, i).last_seen_seconds);
    return oldest;
}

/// Inlined so that the sampling loop does not branch on the address family of
/// each peer; that branch is unpredictable in a mixed swarm.
inline fn chooseEndpoint(
    record: *const Record,
    requester: types.IpAddress,
    requester_scope: types.AddressScope,
    required_family: ?types.AddressFamily,
    rotation_seed: u64,
    cutoff_seconds: u64,
) ?EndpointRecord {
    if (record.endpoint_count == 1) {
        const endpoint = record.inline_endpoint;
        if (endpoint.last_seen_seconds < cutoff_seconds) return null;
        if (required_family) |family| {
            if (endpoint.address.family() != family) return null;
        }
        return if (types.IpAddress.canReachScoped(
            requester,
            requester_scope,
            endpoint.address,
            endpoint.scope,
        )) endpoint else null;
    }
    const preferred_family = requester.family();
    var chosen: ?EndpointRecord = null;
    var equivalent: usize = 0;
    for (0..record.endpoint_count) |i| {
        const endpoint = endpointAt(record, i);
        if (endpoint.last_seen_seconds < cutoff_seconds) continue;
        if (!types.IpAddress.canReachScoped(
            requester,
            requester_scope,
            endpoint.address,
            endpoint.scope,
        ))
            continue;
        if (required_family) |family| {
            if (endpoint.address.family() != family) continue;
        }
        const preferred = endpoint.address.family() == preferred_family;
        if (chosen) |current| {
            const current_preferred =
                current.address.family() == preferred_family;
            if (preferred != current_preferred) {
                if (preferred) {
                    chosen = endpoint;
                    equivalent = 1;
                }
                continue;
            }
            if (endpoint.last_seen_seconds > current.last_seen_seconds) {
                chosen = endpoint;
                equivalent = 1;
            } else if (endpoint.last_seen_seconds ==
                current.last_seen_seconds)
            {
                equivalent += 1;
                if (rotation_seed % equivalent == 0) chosen = endpoint;
            }
        } else {
            chosen = endpoint;
            equivalent = 1;
        }
    }
    return chosen;
}

/// The session's address nearest to the requester. Then the requester's
/// family, its kind of address (which its routing already favours), and the
/// most recent one decide.
fn chooseNearest(
    record: *const Record,
    requester: types.IpAddress,
    requester_scope: types.AddressScope,
    view: *const locality.View,
    required_family: ?types.AddressFamily,
    cutoff_seconds: u64,
) ?struct { distance: locality.Distance, endpoint: u8 } {
    const Rank = struct { distance: u2, family: bool, scope: bool, seen: u64 };
    var best: ?Rank = null;
    var chosen: u8 = 0;
    for (0..record.endpoint_count) |i| {
        const endpoint = endpointAt(record, i);
        if (endpoint.last_seen_seconds < cutoff_seconds) continue;
        if (required_family) |family| if (endpoint.address.family() != family) continue;
        const distance = view.reach(requester, requester_scope, endpoint.address, endpoint.scope) orelse continue;
        const rank: Rank = .{
            .distance = @backingInt(distance),
            .family = endpoint.address.family() == requester.family(),
            .scope = endpoint.scope == requester_scope,
            .seen = endpoint.last_seen_seconds,
        };
        if (best) |current| {
            const better = if (rank.distance != current.distance)
                rank.distance > current.distance
            else if (rank.family != current.family)
                rank.family
            else if (rank.scope != current.scope)
                rank.scope
            else
                rank.seen > current.seen;
            if (!better) continue;
        }
        best = rank;
        chosen = @intCast(i);
    }
    const rank = best orelse return null;
    return .{ .distance = @fromBackingInt(@intCast(rank.distance)), .endpoint = chosen };
}

fn greatestCommonDivisor(a_value: usize, b_value: usize) usize {
    var a = a_value;
    var b = b_value;
    while (b != 0) {
        const next = a % b;
        a = b;
        b = next;
    }
    return a;
}

test "one logical session owns bounded multi-address endpoints" {
    var set: SessionSet = .{};
    defer set.deinit(std.testing.allocator);
    const tag: SessionTag = @splat(1);
    const addresses = [_]types.IpAddress{
        .{ .v6 = .{ 0x20, 1, 0xdb, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } },
        .{ .v6 = .{ 0x20, 1, 0xdb, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 } },
        .{ .v4 = .{ 192, 0, 2, 1 } },
        .{ .v4 = .{ 192, 0, 2, 2 } },
    };
    for (addresses, 0..) |address, i| {
        const update = try set.upsert(
            std.testing.allocator,
            tag,
            .{ .address = address, .port = @intCast(6000 + i) },
            100 + i,
            false,
            i >= 2,
            false,
            0,
        );
        try std.testing.expectEqual(i == 0, update.inserted_session);
        try std.testing.expect(update.inserted_endpoint);
        try std.testing.expectEqual(i == 2, update.completion_transition);
    }
    try std.testing.expectEqual(@as(usize, 1), set.count());
    try std.testing.expectEqual(@as(usize, 4), set.endpointCount());
    try std.testing.expectEqual(@as(u32, 0), set.seed_count);
    var output: [4]Sample = undefined;
    const sampled = set.sample(
        &output,
        null,
        addresses[0],
        null,
        42,
    );
    try std.testing.expectEqual(@as(usize, 1), sampled);
    try std.testing.expectEqual(types.AddressFamily.v6, output[0].endpoint.address.family());
}

test "hidden logical session retains sequencing but is not sampled or counted" {
    var set: SessionSet = .{};
    defer set.deinit(std.testing.allocator);
    const tag: SessionTag = @splat(9);
    const address: types.IpAddress = .{
        .v6 = .{ 0x20, 1, 0xdb, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9 },
    };
    _ = try set.upsert(
        std.testing.allocator,
        tag,
        .{ .address = address, .port = 6009 },
        100,
        false,
        false,
        false,
        0,
    );
    try std.testing.expect(set.setVisibility(tag, false));
    try std.testing.expectEqual(@as(usize, 1), set.count());
    try std.testing.expectEqual(@as(usize, 0), set.visibleCount());
    var samples: [1]Sample = undefined;
    try std.testing.expectEqual(
        @as(usize, 0),
        set.sample(&samples, null, address, null, 1),
    );
    const renewal = try set.upsert(
        std.testing.allocator,
        tag,
        .{ .address = address, .port = 6010 },
        101,
        true,
        false,
        false,
        0,
    );
    try std.testing.expectEqual(@as(u64, 2), renewal.announce_sequence);
    try std.testing.expectEqual(@as(u32, 0), set.seed_count);
    try std.testing.expect(set.setVisibility(tag, true));
    try std.testing.expectEqual(@as(usize, 1), set.visibleCount());
    try std.testing.expectEqual(@as(u32, 1), set.seed_count);
}

test "stop and expiry remove endpoints independently" {
    var set: SessionSet = .{};
    defer set.deinit(std.testing.allocator);
    const tag: SessionTag = @splat(2);
    const stable = types.IpAddress{ .v6 = @splat(1) };
    const temporary = types.IpAddress{ .v6 = @splat(2) };
    const first = try set.upsert(
        std.testing.allocator,
        tag,
        .{ .address = stable, .port = 1 },
        100,
        true,
        false,
        false,
        0,
    );
    const second = try set.upsert(
        std.testing.allocator,
        tag,
        .{ .address = temporary, .port = 2 },
        200,
        true,
        false,
        false,
        0,
    );
    try std.testing.expectEqual(
        first.session_incarnation,
        second.session_incarnation,
    );
    const stopped = set.stop(std.testing.allocator, tag, temporary);
    try std.testing.expect(stopped.removed_endpoint);
    try std.testing.expect(!stopped.removed_session);
    try std.testing.expectEqual(@as(u64, 3), stopped.announce_sequence);
    try std.testing.expect(stopped.was_seeder);
    try std.testing.expectEqual(@as(usize, 1), set.count());
    const expired = set.expireBefore(std.testing.allocator, 150, 4);
    try std.testing.expectEqual(@as(usize, 1), expired.removed_endpoints);
    try std.testing.expectEqual(@as(usize, 1), expired.removed_sessions);
    try std.testing.expectEqual(@as(usize, 0), set.endpointCount());
    const restarted = try set.upsert(
        std.testing.allocator,
        tag,
        .{ .address = stable, .port = 3 },
        300,
        false,
        false,
        false,
        0,
    );
    try std.testing.expect(
        restarted.session_incarnation > first.session_incarnation,
    );
}

test "configured family capacity preserves fresh endpoints and replaces only stale ones" {
    var set: SessionSet = .{};
    defer set.deinit(std.testing.allocator);
    const tag: SessionTag = @splat(7);
    const first = types.IpAddress{ .v6 = @splat(1) };
    const second = types.IpAddress{ .v6 = @splat(2) };
    const third = types.IpAddress{ .v6 = @splat(3) };
    _ = try set.upsert(
        std.testing.allocator,
        tag,
        .{ .address = first, .port = 1 },
        10,
        false,
        false,
        false,
        0,
    );
    _ = try set.upsert(
        std.testing.allocator,
        tag,
        .{ .address = second, .port = 2 },
        20,
        false,
        false,
        false,
        0,
    );
    try std.testing.expectEqual(
        Preview.session_only_renewal,
        set.previewUpsertWithLimits(tag, third, 9, 2, 2),
    );
    const session_only = try set.upsertWithLimits(
        std.testing.allocator,
        tag,
        .{ .address = third, .port = 3 },
        30,
        false,
        false,
        false,
        9,
        2,
        2,
    );
    try std.testing.expect(session_only.endpoint_retention_skipped);
    try std.testing.expectEqual(@as(usize, 1), set.count());
    try std.testing.expectEqual(@as(usize, 2), set.endpointCount());
    try std.testing.expectEqual(
        Preview.replace_stale_endpoint,
        set.previewUpsertWithLimits(tag, third, 15, 2, 2),
    );
    const replaced = try set.upsertWithLimits(
        std.testing.allocator,
        tag,
        .{ .address = third, .port = 3 },
        30,
        false,
        false,
        false,
        15,
        2,
        2,
    );
    try std.testing.expect(replaced.replaced_stale_endpoint);
    try std.testing.expectEqual(@as(usize, 2), set.endpointCount());

    const renewed = try set.upsertWithLimits(
        std.testing.allocator,
        tag,
        .{ .address = third, .port = 99 },
        40,
        false,
        false,
        false,
        0,
        2,
        2,
    );
    try std.testing.expect(!renewed.inserted_endpoint);
    try std.testing.expectEqual(@as(usize, 2), set.endpointCount());
}

test "configured family replacement does not evict another address family" {
    var set: SessionSet = .{};
    defer set.deinit(std.testing.allocator);
    const tag: SessionTag = @splat(0x17);
    const old_v6 = types.IpAddress{ .v6 = @splat(1) };
    const new_v6 = types.IpAddress{ .v6 = @splat(2) };
    const v4 = types.IpAddress{ .v4 = .{ 192, 0, 2, 1 } };
    _ = try set.upsertWithLimits(
        std.testing.allocator,
        tag,
        .{ .address = old_v6, .port = 1 },
        20,
        false,
        false,
        false,
        0,
        4,
        1,
    );
    _ = try set.upsertWithLimits(
        std.testing.allocator,
        tag,
        .{ .address = v4, .port = 2 },
        10,
        false,
        false,
        false,
        0,
        4,
        1,
    );
    const replaced = try set.upsertWithLimits(
        std.testing.allocator,
        tag,
        .{ .address = new_v6, .port = 3 },
        30,
        false,
        false,
        false,
        30,
        4,
        1,
    );
    try std.testing.expect(replaced.replaced_stale_endpoint);
    try std.testing.expect(set.inspectStop(tag, old_v6) == null);
    try std.testing.expect(set.inspectStop(tag, new_v6) != null);
    try std.testing.expect(set.inspectStop(tag, v4) != null);
    try std.testing.expectEqual(@as(usize, 1), set.ipv6_endpoint_count);
}

test "second endpoint allocation failure leaves the session unchanged" {
    var set: SessionSet = .{};
    defer set.deinit(std.testing.allocator);
    const tag: SessionTag = @splat(8);
    _ = try set.upsert(
        std.testing.allocator,
        tag,
        .{ .address = .{ .v6 = @splat(1) }, .port = 1 },
        1,
        false,
        false,
        false,
        0,
    );
    var failing = std.testing.FailingAllocator.init(
        std.testing.allocator,
        .{ .fail_index = 0 },
    );
    try std.testing.expectError(
        error.OutOfMemory,
        set.upsert(
            failing.allocator(),
            tag,
            .{ .address = .{ .v4 = .{ 192, 0, 2, 1 } }, .port = 2 },
            2,
            false,
            false,
            false,
            0,
        ),
    );
    try std.testing.expectEqual(@as(usize, 1), set.count());
    try std.testing.expectEqual(@as(usize, 1), set.endpointCount());
    try std.testing.expectEqual(@as(usize, 1), set.ipv6_endpoint_count);
}

test "sampling never leaks ULA realms or nonpublishable endpoints" {
    var set: SessionSet = .{};
    defer set.deinit(std.testing.allocator);
    const requester = types.IpAddress{ .v6 = .{
        0xfd, 1, 2, 3, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    } };
    const same_realm = types.IpAddress{ .v6 = .{
        0xfd, 1, 2, 3, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
    } };
    const other_realm = types.IpAddress{ .v6 = .{
        0xfd, 1, 2, 3, 4, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3,
    } };
    for ([_]types.IpAddress{
        same_realm,
        other_realm,
        .{ .v6 = @splat(0) },
    }, 0..) |address, i| {
        _ = try set.upsert(
            std.testing.allocator,
            @splat(@as(u8, @intCast(i + 1))),
            .{ .address = address, .port = @intCast(6000 + i) },
            1,
            false,
            false,
            false,
            0,
        );
    }
    var output: [4]Sample = undefined;
    const count_value = set.sample(
        &output,
        null,
        requester,
        null,
        7,
    );
    try std.testing.expectEqual(@as(usize, 1), count_value);
    try std.testing.expect(output[0].endpoint.address.eql(same_realm));
}

test "stopped source cannot remove a fresh sibling endpoint" {
    var set: SessionSet = .{};
    defer set.deinit(std.testing.allocator);
    const tag: SessionTag = @splat(0x44);
    const first = types.IpAddress{ .v6 = @splat(1) };
    const second = types.IpAddress{ .v4 = .{ 192, 0, 2, 2 } };
    _ = try set.upsert(
        std.testing.allocator,
        tag,
        .{ .address = first, .port = 1 },
        1,
        false,
        false,
        false,
        0,
    );
    _ = try set.upsert(
        std.testing.allocator,
        tag,
        .{ .address = second, .port = 2 },
        2,
        false,
        false,
        false,
        0,
    );
    const forged = set.stop(
        std.testing.allocator,
        tag,
        .{ .v4 = .{ 192, 0, 2, 99 } },
    );
    try std.testing.expect(!forged.removed_endpoint);
    try std.testing.expectEqual(@as(usize, 2), set.endpointCount());
    const stopped = set.stop(std.testing.allocator, tag, second);
    try std.testing.expect(stopped.removed_endpoint);
    try std.testing.expect(!stopped.removed_session);
    try std.testing.expectEqual(@as(usize, 1), set.endpointCount());
}

test "session tag ignores per-endpoint keys and falls back without HTTP key" {
    const secret: [16]u8 = @splat(9);
    var request: types.AnnounceRequest = .{
        .info_hash = @splat(3),
        .peer_id = @splat(4),
        .source = .{ .v6 = @splat(5) },
        .port = 6000,
        .left = 1,
        .key = 0,
        .key_present = true,
        .request_class = .{ .private = .{ .id = 1, .groups = 1 } },
        .now_seconds = 1,
    };
    const first = deriveTag(secret, request);
    request.source = .{ .v4 = .{ 192, 0, 2, 1 } };
    request.key = 0xa5a5_1234;
    try std.testing.expectEqualSlices(u8, &first, &deriveTag(secret, request));
    request.request_class = .{ .private = .{ .id = 2, .groups = 1 } };
    try std.testing.expect(!std.mem.eql(
        u8,
        &first,
        &deriveTag(secret, request),
    ));
    request.request_class = .public;
    request.key_present = false;
    const fallback_v4 = deriveTag(secret, request);
    request.source = .{ .v6 = @splat(5) };
    try std.testing.expect(!std.mem.eql(
        u8,
        &fallback_v4,
        &deriveTag(secret, request),
    ));
}

test "randomized session state agrees with a bounded reference model" {
    const ModelSession = struct {
        present: bool = false,
        seeder: bool = false,
        completed_reported: bool = false,
        endpoint_count: usize = 0,
        endpoints: [4]?types.IpAddress = @splat(null),
    };
    var set: SessionSet = .{};
    defer set.deinit(std.testing.allocator);
    var model: [16]ModelSession = @splat(.{});
    var random: u64 = 0x6a09_e667_f3bc_c909;
    for (0..10_000) |operation| {
        random = sessionRandom(random);
        const session_index: usize = @intCast(random % model.len);
        random = sessionRandom(random);
        const address_index: usize = @intCast((random >> 8) % 4);
        const address = modelAddress(session_index, address_index);
        var tag: SessionTag = @splat(0);
        tag[0] = @intCast(session_index);
        const should_stop = (random & 7) == 0;
        if (should_stop) {
            const actual = set.stop(std.testing.allocator, tag, address);
            var expected_removed = false;
            var expected_session = false;
            const session = &model[session_index];
            if (session.present) {
                var found: ?usize = null;
                for (0..session.endpoint_count) |i| {
                    if (session.endpoints[i].?.eql(address)) {
                        found = i;
                        break;
                    }
                }
                if (found) |index| {
                    expected_removed = true;
                    session.endpoint_count -= 1;
                    session.endpoints[index] =
                        session.endpoints[session.endpoint_count];
                    session.endpoints[session.endpoint_count] = null;
                    if (session.endpoint_count == 0) {
                        expected_session = true;
                        session.* = .{};
                    }
                }
            }
            try std.testing.expectEqual(
                expected_removed,
                actual.removed_endpoint,
            );
            try std.testing.expectEqual(
                expected_session,
                actual.removed_session,
            );
        } else {
            const seeder = (random & 1) != 0;
            const completed = (random & 2) != 0;
            const reset_completion = (random & 4) != 0;
            const session = &model[session_index];
            var expected_transition = completed;
            if (!session.present) {
                session.* = .{
                    .present = true,
                    .seeder = seeder,
                    .completed_reported = completed,
                    .endpoint_count = 1,
                };
                session.endpoints[0] = address;
            } else {
                if (reset_completion)
                    session.completed_reported = false;
                expected_transition =
                    completed and !session.completed_reported;
                var found = false;
                for (0..session.endpoint_count) |i| {
                    if (session.endpoints[i].?.eql(address)) {
                        found = true;
                        break;
                    }
                }
                if (!found) {
                    session.endpoints[session.endpoint_count] = address;
                    session.endpoint_count += 1;
                }
                session.seeder = seeder;
                session.completed_reported =
                    session.completed_reported or completed;
            }
            const actual = try set.upsert(
                std.testing.allocator,
                tag,
                .{
                    .address = address,
                    .port = @intCast(1024 + operation % 60_000),
                },
                operation + 1,
                seeder,
                completed,
                reset_completion,
                0,
            );
            try std.testing.expectEqual(
                expected_transition,
                actual.completion_transition,
            );
        }

        var expected_sessions: usize = 0;
        var expected_endpoints: usize = 0;
        var expected_v6: usize = 0;
        var expected_seeds: u32 = 0;
        var expected_multi: usize = 0;
        for (model) |session| {
            if (!session.present) continue;
            expected_sessions += 1;
            expected_endpoints += session.endpoint_count;
            for (session.endpoints[0..session.endpoint_count]) |endpoint| {
                expected_v6 += @intFromBool(endpoint.? == .v6);
            }
            expected_seeds += @intFromBool(session.seeder);
            expected_multi += @intFromBool(session.endpoint_count > 1);
        }
        try std.testing.expectEqual(expected_sessions, set.count());
        try std.testing.expectEqual(expected_endpoints, set.endpointCount());
        try std.testing.expectEqual(expected_v6, set.ipv6_endpoint_count);
        try std.testing.expectEqual(expected_seeds, set.seed_count);
        try std.testing.expectEqual(expected_multi, set.multiEndpointCount());
    }
}

fn sessionRandom(value: u64) u64 {
    var result = value;
    result ^= result << 13;
    result ^= result >> 7;
    result ^= result << 17;
    return result;
}

fn modelAddress(
    session_index: usize,
    address_index: usize,
) types.IpAddress {
    return switch (address_index) {
        0, 1 => .{ .v6 = .{
            0x20,
            1,
            0x0d,
            0xb8,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            @intCast(session_index),
            @intCast(address_index + 1),
        } },
        2, 3 => .{ .v4 = .{
            192,
            0,
            @intCast(session_index),
            @intCast(address_index + 1),
        } },
        else => unreachable,
    };
}

test "compact sampler matches rich samples across wrap, visibility, scope and family filters" {
    var set: SessionSet = .{};
    defer set.deinit(std.testing.allocator);
    const requester: types.IpAddress = .{ .v4 = .{ 192, 0, 2, 250 } };
    const exclude: SessionTag = @splat(2);
    var result: types.AnnounceResult = .{ .downloaded = 123 };
    var samples: [60]Sample = undefined;
    for (0..60) |i| {
        const id: u8 = @intCast(i);
        const tag: SessionTag = @splat(id);
        const address: types.IpAddress = switch (i % 3) {
            0 => .{ .v4 = .{ 192, 0, 2, id } },
            1 => .{ .v4 = .{ 10, 0, 0, id } },
            else => .{ .v6 = .{ 0x20, 1, 0xdb, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, id } },
        };
        _ = try set.upsert(std.testing.allocator, tag, .{ .address = address, .port = 6000 }, 100, false, false, false, 0);
        if (i == 3) try std.testing.expect(set.setVisibility(tag, false));
        if (i == 4) {
            _ = try set.upsert(std.testing.allocator, tag, .{ .address = requester, .port = 6001 }, 101, false, false, false, 0);
        }
    }

    for ([_]?types.AddressFamily{ null, .v4, .v6 }) |family| {
        for ([_]u64{ 0, 59, 0x0000_000f_1234_5678, std.math.maxInt(u64) }) |seed| {
            for ([_]usize{ 0, 1, 17, 60 }) |wanted| {
                const n = set.sample(samples[0..wanted], exclude, requester, family, seed);
                const eligible: usize = if (family == null) 39 else if (family.? == .v4) 20 else 19;
                try std.testing.expectEqual(@min(wanted, eligible), n);
                set.sampleCompact(&result, wanted, exclude, requester, family, seed);
                try std.testing.expectEqual(@as(u64, 123), result.downloaded);
                try std.testing.expectEqual(n, result.totalPeers());
                var seen: [60]bool = @splat(false);
                var v4: usize = 0;
                var v6: usize = 0;
                for (samples[0..n]) |sample| {
                    const id = sample.tag[0];
                    try std.testing.expect(!seen[id] and id != 2 and id != 3);
                    seen[id] = true;
                    const peer: types.Endpoint = .{ .address = sample.endpoint.address, .port = sample.endpoint.port };
                    try std.testing.expect(requester.canReach(peer.address));
                    switch (peer.address) {
                        .v4 => {
                            try std.testing.expectEqual(peer.compactV4().?, result.peers_v4[v4]);
                            v4 += 1;
                        },
                        .v6 => {
                            try std.testing.expectEqual(peer.compactV6().?, result.peers_v6[v6]);
                            v6 += 1;
                        },
                    }
                }
                try std.testing.expectEqual(v4, result.peers_v4_len);
                try std.testing.expectEqual(v6, result.peers_v6_len);
            }
        }
    }
}

// Use the original full permutation with modulo and no family aggregate.
// Check both the ordered tags and the compact bytes against this walk.
fn expectFamilyParity(set: *const SessionSet, requester: types.IpAddress, exclude: ?SessionTag) !void {
    const family = requester.family();
    var result: types.AnnounceResult = .{ .peers_v4_len = 1, .peers_v6_len = 1 };
    var samples: [types.max_numwant]Sample = undefined;
    const n = set.count();
    var seed: u64 = 0x86f1_12c8_aee9_cdb3;
    for (0..12) |_| {
        seed = sessionRandom(seed);
        var stride: usize = @intCast((seed >> 32) % n);
        stride |= 1;
        if (stride >= n) stride = 1;
        while (greatestCommonDivisor(stride, n) != 1) {
            stride += 2;
            if (stride >= n) stride = 1;
        }
        for ([_]usize{ 0, 1, 50, types.max_numwant }) |wanted| {
            const actual = set.sample(samples[0..wanted], exclude, requester, family, seed);
            set.sampleCompact(&result, wanted, exclude, requester, family, seed);
            var expected: usize = 0;
            for (0..n) |i| {
                if (expected == wanted) break;
                const cursor: usize = @intCast((seed % n + i * stride) % n);
                const record = &set.records.items[cursor];
                if (!record.visible or (exclude != null and std.mem.eql(u8, &record.tag, &exclude.?))) continue;
                const slot = chooseEndpoint(record, requester, requester.scope(), family, seed ^ cursor, 0) orelse continue;
                try std.testing.expect(expected < actual);
                try std.testing.expectEqual(record.tag, samples[expected].tag);
                try std.testing.expectEqual(slot, samples[expected].endpoint);
                const peer: types.Endpoint = .{ .address = slot.address, .port = slot.port };
                switch (family) {
                    .v4 => try std.testing.expectEqual(peer.compactV4().?, result.peers_v4[expected]),
                    .v6 => try std.testing.expectEqual(peer.compactV6().?, result.peers_v6[expected]),
                }
                expected += 1;
            }
            try std.testing.expectEqual(expected, actual);
            try std.testing.expectEqual(expected, result.totalPeers());
        }
    }
}

test "same-family bounds preserve the full permutation across index transitions and requester exclusions" {
    for ([_]usize{ 0, 2 }) |majority| {
        var set: SessionSet = .{};
        defer set.deinit(std.testing.allocator);
        const own: SessionTag = @splat(100);
        const requester = modelAddress(100, 2 - majority);
        for (0..64) |i| {
            const tag: SessionTag = @splat(@intCast(i));
            _ = try set.upsert(std.testing.allocator, tag, .{ .address = modelAddress(i, majority), .port = 6010 }, 1, false, false, false, 0);
        }
        try std.testing.expect(set.index != null);
        try std.testing.expectEqual(@as(usize, 0), set.familyLimit(50, own, requester.family()));
        try expectFamilyParity(&set, requester, own);
        for (0..2) |i| {
            _ = try set.upsert(std.testing.allocator, own, .{ .address = modelAddress(100, 2 - majority + i), .port = 6011 }, 2, false, false, false, 0);
            try std.testing.expectEqual(@as(usize, 0), set.familyLimit(50, own, requester.family()));
            try expectFamilyParity(&set, requester, own);
        }
        try expectFamilyParity(&set, requester, null);
        try expectFamilyParity(&set, requester, @splat(199));
        try std.testing.expect(set.setVisibility(own, false));
        for (64..70) |i| {
            _ = try set.upsert(std.testing.allocator, @splat(@intCast(i)), .{ .address = modelAddress(i, 2 - majority), .port = 6012 }, 3, false, false, false, 0);
        }
        try expectFamilyParity(&set, requester, own);
        try expectFamilyParity(&set, modelAddress(0, majority), null);
        for (0..50) |i| {
            const removed = set.stop(std.testing.allocator, @splat(@intCast(i)), modelAddress(i, majority));
            try std.testing.expect(removed.removed_session);
        }
        try std.testing.expect(set.index == null);
        try expectFamilyParity(&set, requester, own);
        try expectFamilyParity(&set, modelAddress(0, majority), null);
    }
}

test "family counts follow cross-family stale replacement, expiry swap and overflow collapse" {
    var set: SessionSet = .{};
    defer set.deinit(std.testing.allocator);
    const tag: SessionTag = @splat(7);
    for ([_]usize{ 0, 1, 2 }, 0..) |index, i| {
        const update = try set.upsertWithLimits(std.testing.allocator, tag, .{ .address = modelAddress(7, index), .port = 6000 }, i + 1, false, false, false, 1, 2, 2);
        try std.testing.expectEqual(i == 2, update.replaced_stale_endpoint);
    }
    try std.testing.expectEqual(@as(usize, 1), set.ipv6_endpoint_count);
    const expired = set.expireBefore(std.testing.allocator, 3, 4);
    try std.testing.expectEqual(@as(usize, 1), expired.removed_endpoints);
    try std.testing.expectEqual(@as(usize, 0), set.ipv6_endpoint_count);
    try std.testing.expectEqual(@as(usize, 1), set.endpointCount());
    _ = set.expireBefore(std.testing.allocator, 4, 4);
    try std.testing.expectEqual(@as(usize, 0), set.endpointCount());
}

fn testIp(text: []const u8) types.IpAddress {
    return switch (std.Io.net.IpAddress.parse(text, 0) catch unreachable) {
        .ip4 => |ip4| .{ .v4 = ip4.bytes },
        .ip6 => |ip6| .{ .v6 = ip6.bytes },
    };
}

fn testAdd(set: *SessionSet, id: usize, address: types.IpAddress, now: u64) !Update {
    var tag: SessionTag = @splat(0);
    std.mem.writeInt(u64, tag[0..8], id, .little);
    return set.upsert(std.testing.allocator, tag, .{ .address = address, .port = 6881 }, now, false, false, false, 0);
}

test "nearby peers come first, but a quarter comes from elsewhere" {
    var set: SessionSet = .{};
    defer set.deinit(std.testing.allocator);
    const table: locality.Table = .{};
    const requester = testIp("2001:db8:1:1::ffff");
    const view = table.view(requester);
    // 600 sessions: 60 on the link, 60 on the site, 480 elsewhere.
    for (0..600) |i| {
        var address = testIp("2001:db8:2:1::");
        if (i % 10 == 0) address = testIp("2001:db8:1:1::");
        if (i % 10 == 1) address = testIp("2001:db8:1:2::");
        std.mem.writeInt(u32, address.v6[12..16], @intCast(i), .big);
        _ = try testAdd(&set, i, address, 1);
    }
    try std.testing.expect(set.filter != null);
    var output: [200]Sample = undefined;
    for (0..50) |seed| {
        const random = sessionRandom(seed);
        const count = set.sampleInto(&output, 40, null, requester, .v6, random, 0, &view);
        try std.testing.expectEqual(@as(usize, 40), count);
        var by_distance: [3]usize = @splat(0);
        for (output[0..count], 0..) |sample, i| {
            by_distance[@backingInt(view.distance(sample.endpoint.address))] += 1;
            for (output[0..i]) |other| try std.testing.expect(!std.mem.eql(u8, &other.tag, &sample.tag));
        }
        try std.testing.expectEqual(@as(usize, 10), by_distance[0]);
        try std.testing.expect(by_distance[2] >= 20);
        // The nearest come first, for clients that only use the start.
        try std.testing.expectEqual(locality.Distance.link, view.distance(output[0].endpoint.address));
        // More wanted than the near ones can fill.
        try std.testing.expectEqual(@as(usize, 200), set.sampleInto(&output, 200, null, requester, .v6, random, 0, &view));
    }
    // Nobody near: the reply is as full as it is without the preference.
    const far = testIp("2001:db8:9::1");
    const far_view = table.view(far);
    try std.testing.expectEqual(@as(usize, 50), set.sampleInto(&output, 50, null, far, .v6, 7, 0, &far_view));
    // A single request still gets a peer, and the family is respected.
    try std.testing.expectEqual(@as(usize, 1), set.sampleInto(&output, 1, null, requester, null, 7, 0, &view));
    try std.testing.expectEqual(@as(usize, 0), set.sampleInto(&output, 50, null, requester, .v4, 7, 0, &view));
}

test "the preference changes who comes first, not who is eligible" {
    const table = try locality.Table.init(&.{&.{ "fd00:1:1::/48", "2001:db8:1::/48" }});
    const kinds = [_][]const u8{ "192.168.1.0", "10.1.0.0", "198.51.100.0", "fd00:1:1:1::", "fd00:9:9:1::", "2001:db8:1:1::", "2001:db8:9:1::", "fe80::" };
    // Below and above the size that has a filter.
    for ([_]usize{ 80, 1200 }) |total| {
        var set: SessionSet = .{};
        defer set.deinit(std.testing.allocator);
        for (0..total) |i| {
            var address = testIp(kinds[i % kinds.len]);
            const last: [2]u8 = .{ @intCast(i / kinds.len / 200), @intCast(i / kinds.len % 200 + 1) };
            switch (address) {
                .v4 => |*bytes| bytes[3] = last[1],
                .v6 => |*bytes| bytes[14..16].* = last,
            }
            _ = try testAdd(&set, i, address, 1);
        }
        try std.testing.expectEqual(total >= Filter.threshold, set.filter != null);
        const each = total / kinds.len;
        const Case = struct { requester: []const u8, kinds: usize, near: bool = true };
        for ([_]Case{
            // Its own private range and public IPv4; global IPv6 (two kinds).
            .{ .requester = "192.168.1.250", .kinds = 4 },
            .{ .requester = "198.51.100.250", .kinds = 3 },
            .{ .requester = "fd00:1:1:2::1", .kinds = 4 },
            // A member of the site sees its ULAs, an outsider does not.
            .{ .requester = "2001:db8:1:2::1", .kinds = 4 },
            .{ .requester = "2001:db8:8::1", .kinds = 3, .near = false },
        }) |case| {
            const requester = testIp(case.requester);
            const view = table.view(requester);
            var output: [types.max_numwant]Sample = undefined;
            const count = set.sampleInto(&output, output.len, null, requester, null, 7, 0, &view);
            try std.testing.expectEqual(@min(case.kinds * each, output.len), count);
            var own: usize = 0;
            for (output[0..count]) |sample| own += @intFromBool(view.distance(sample.endpoint.address) != .elsewhere);
            // Half of a full reply, as there are enough near ones.
            try std.testing.expect(if (case.near) own >= @min(each, output.len / 2) else own == 0);
        }
        // The same set without the site: nothing changes but the order.
        const plain: locality.Table = .{};
        for (kinds) |text| {
            const requester = testIp(text);
            const view = plain.view(requester);
            for ([_]?types.AddressFamily{ null, .v4, .v6 }) |family| {
                var near: [types.max_numwant]Sample = undefined;
                var random: [types.max_numwant]Sample = undefined;
                try std.testing.expectEqual(
                    set.sampleInto(&random, random.len, null, requester, family, 7, 0, null),
                    set.sampleInto(&near, near.len, null, requester, family, 7, 0, &view),
                );
            }
        }
    }
}

test "the search for nearer peers is bounded in a large swarm" {
    var set: SessionSet = .{};
    defer set.deinit(std.testing.allocator);
    const table: locality.Table = .{};
    const requester = testIp("2001:db8:1:1::ffff");
    const view = table.view(requester);
    for (0..20_000) |i| {
        var address = testIp(if (i % 100 == 0) "2001:db8:1:1::" else "2001:db8:2:1::");
        std.mem.writeInt(u32, address.v6[12..16], @intCast(i), .big);
        _ = try testAdd(&set, i, address, 1);
    }
    var near: usize = 0;
    var output: [50]Sample = undefined;
    for (0..40) |seed| {
        const count = set.sampleInto(&output, 50, null, requester, .v6, sessionRandom(seed), 0, &view);
        try std.testing.expectEqual(@as(usize, 50), count);
        for (output[0..count]) |sample| near += @intFromBool(view.distance(sample.endpoint.address) == .link);
    }
    // 1% of 1,024 examined is about 10 for each reply; random picks give 0.5.
    try std.testing.expect(near > 40 * 5 and near < 40 * 25);
}

test "the search for nearer peers is bounded when few peers can be used" {
    const table = try locality.Table.init(&.{&.{ "fd00:1:1::/48", "2001:db8:1::/48" }});
    const requester = testIp("2001:db8:1:1::ffff");
    const view = table.view(requester);
    var output: [50]Sample = undefined;

    // One usable peer in 1,000; the rest have unique local addresses of
    // other sites, which the filter cannot tell from those of this site.
    var foreign: SessionSet = .{};
    defer foreign.deinit(std.testing.allocator);
    // One IPv4 peer in 500, which the filter finds.
    var rare: SessionSet = .{};
    defer rare.deinit(std.testing.allocator);
    for (0..20_000) |i| {
        var address = testIp(if (i % 1000 == 0) "2001:db8:1:1::" else "fd00:9:9:1::");
        std.mem.writeInt(u32, address.v6[12..16], @intCast(i), .big);
        _ = try testAdd(&foreign, i, address, 1);
        address = testIp("2001:db8:2:1::");
        std.mem.writeInt(u32, address.v6[12..16], @intCast(i), .big);
        if (i % 500 == 0) address = .{ .v4 = .{ 198, 51, 100, @intCast(i / 500 + 1) } };
        _ = try testAdd(&rare, i, address, 1);
    }
    var total: usize = 0;
    for (0..40) |seed| {
        const count = foreign.sampleInto(&output, 50, null, requester, .v6, sessionRandom(seed), 0, &view);
        try std.testing.expect(count < 20);
        total += count;
    }
    // 20 of them in 20,000, so 4,096 examined ones hold about 4.
    try std.testing.expect(total > 40 * 2 and total < 40 * 7);
    const other = testIp("198.51.101.1");
    const other_view = table.view(other);
    try std.testing.expectEqual(@as(usize, 40), rare.sampleInto(&output, 50, null, other, .v4, 7, 0, &other_view));
}

test "a site hands out the nearest usable address, and its ULAs to nobody else" {
    var set: SessionSet = .{};
    defer set.deinit(std.testing.allocator);
    const table = try locality.Table.init(&.{&.{ "fd00:1:1::/48", "2001:db8:1::/48" }});
    // One peer with both kinds of address, one with a ULA only.
    _ = try testAdd(&set, 1, testIp("2001:db8:1:5::1"), 1);
    _ = try testAdd(&set, 1, testIp("fd00:1:1:1::1"), 1);
    _ = try testAdd(&set, 2, testIp("fd00:1:1:1::2"), 1);
    const Case = struct { requester: []const u8, peers: []const []const u8 };
    for ([_]Case{
        // Same ULA /64: the ULA, although the GUA is just as recent.
        .{ .requester = "fd00:1:1:1::9", .peers = &.{ "fd00:1:1:1::1", "fd00:1:1:1::2" } },
        // GUA requester of the site: same GUA /64 first, and the ULA-only peer.
        .{ .requester = "2001:db8:1:5::9", .peers = &.{ "2001:db8:1:5::1", "fd00:1:1:1::2" } },
        // Both addresses are equally far: prefer the requester's own kind.
        .{ .requester = "2001:db8:1:6::9", .peers = &.{ "2001:db8:1:5::1", "fd00:1:1:1::2" } },
        .{ .requester = "2001:db8:9::1", .peers = &.{"2001:db8:1:5::1"} },
        .{ .requester = "fd00:9:9::1", .peers = &.{"2001:db8:1:5::1"} },
    }) |case| {
        const requester = testIp(case.requester);
        const view = table.view(requester);
        var output: [10]Sample = undefined;
        for (0..4) |seed| {
            const count = set.sampleInto(&output, 10, null, requester, .v6, seed, 0, &view);
            try std.testing.expectEqual(case.peers.len, count);
            for (case.peers) |expected| {
                for (output[0..count]) |sample| {
                    if (sample.endpoint.address.eql(testIp(expected))) break;
                } else return error.PeerMissing;
            }
        }
    }
}

test "a session keeps one address of each kind, in whatever order they arrive" {
    const ula = [_][]const u8{ "fd00:1:1:1::1", "fd00:1:1:1::2" };
    const gua = [_][]const u8{ "2001:db8:1:1::1", "2001:db8:1:1::2" };
    for ([_][5][]const u8{
        .{ ula[0], ula[1], gua[0], gua[1], "fe80::1" },
        .{ gua[0], gua[1], "fe80::1", ula[0], ula[1] },
        .{ "fe80::1", "fe80::2", gua[0], gua[1], ula[0] },
        .{ "fe80::1", ula[0], ula[1], gua[0], gua[1] },
    }) |order| {
        var set: SessionSet = .{};
        defer set.deinit(std.testing.allocator);
        for (order) |text| _ = try testAdd(&set, 1, testIp(text), 10);
        const record = &set.records.items[0];
        try std.testing.expectEqual(@as(u8, 2), record.endpoint_count);
        try std.testing.expect(endpointAt(record, 0).scope != endpointAt(record, 1).scope);
        try std.testing.expect(endpointAt(record, 0).scope.publishable() and endpointAt(record, 1).scope.publishable());
        // Once both kinds are held, further announces change nothing.
        const held = [2]types.IpAddress{ endpointAt(record, 0).address, endpointAt(record, 1).address };
        for (order) |text| try std.testing.expect(!(try testAdd(&set, 1, testIp(text), 11)).replaced_stale_endpoint);
        for (held, 0..) |address, i| try std.testing.expect(endpointAt(record, i).address.eql(address));
        try std.testing.expectEqual(@as(usize, 2), set.endpointCount());
    }
}

test "nearby sampling never returns expired peers, and stops skipping them" {
    var set: SessionSet = .{};
    defer set.deinit(std.testing.allocator);
    const table = try locality.Table.init(&.{&.{ "fd00:1:1::/48", "2001:db8:1::/48" }});
    const requester = testIp("2001:db8:1:1::ffff");
    const view = table.view(requester);
    // The nearest peers vanished: last seen at 10, with a cutoff of 100.
    for (0..100) |i| {
        var address = testIp(if (i < 60) "2001:db8:1:1::" else "2001:db8:9:1::");
        std.mem.writeInt(u32, address.v6[12..16], @intCast(i), .big);
        _ = try testAdd(&set, i, address, if (i < 60) 10 else 100);
    }
    // Present by its ULA only: its nearer address is out of date.
    _ = try testAdd(&set, 200, testIp("2001:db8:1:1::200"), 10);
    _ = try testAdd(&set, 200, testIp("fd00:1:1:1::200"), 100);
    var output: [200]Sample = undefined;
    for (0..20) |seed| {
        const count = set.sampleInto(&output, 200, null, requester, .v6, sessionRandom(seed), 100, &view);
        try std.testing.expectEqual(@as(usize, 41), count);
        for (output[0..count]) |sample| try std.testing.expect(sample.endpoint.last_seen_seconds >= 100);
        try std.testing.expect(output[0].endpoint.address.eql(testIp("fd00:1:1:1::200")));
    }

    // After most of a large swarm vanished at once, the walk gives up after
    // `max_expired_skips` instead of passing over all of it.
    for (1000..21_000) |i| {
        var address = testIp("2001:db8:1:1::");
        std.mem.writeInt(u32, address.v6[12..16], @intCast(i), .big);
        _ = try testAdd(&set, i, address, 10);
    }
    var total: usize = 0;
    for (0..20) |seed| total += set.sampleInto(&output, 200, null, requester, .v6, sessionRandom(seed), 100, &view);
    // 41 live ones in 20,101: 512 skips meet about one.
    try std.testing.expect(total < 20 * 10);
}
