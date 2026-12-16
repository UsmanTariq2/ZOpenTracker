//! Finds a session by its tag in the dense record array of a large swarm.
//!
//! Open addressing with linear probing. A slot holds only 32 hash bits and the
//! record number; the caller compares the full tag with the record. Removal
//! shifts later entries back instead of leaving a tombstone, so constant
//! turnover never slows lookups down and never needs a pause to rehash.
const std = @import("std");

pub const Tag = [16]u8;

pub const TagIndex = struct {
    slots: []Slot = &.{},
    count: usize = 0,

    const Slot = struct { hash: u32, record: u32 };
    const empty = std.math.maxInt(u32);

    fn hashOf(tag: Tag) u32 {
        const mixed = (std.mem.readInt(u64, tag[0..8], .little) ^
            std.math.rotl(u64, std.mem.readInt(u64, tag[8..16], .little), 23)) *%
            0x9e37_79b9_7f4a_7c15;
        return @truncate(mixed >> 32);
    }

    /// At most four fifths of the slots are ever used.
    fn capacityFor(records: usize) !usize {
        return std.math.ceilPowerOfTwo(usize, @max(records + records / 4 + 1, 8)) catch error.OutOfMemory;
    }

    pub fn init(allocator: std.mem.Allocator, records: usize) !TagIndex {
        const slots = try allocator.alloc(Slot, try capacityFor(records));
        @memset(slots, .{ .hash = 0, .record = empty });
        return .{ .slots = slots };
    }

    pub fn deinit(self: *TagIndex, allocator: std.mem.Allocator) void {
        allocator.free(self.slots);
        self.* = .{};
    }

    /// `records` is a slice of structs with a `tag` field.
    pub fn find(self: *const TagIndex, records: anytype, tag: Tag) ?usize {
        const hash = hashOf(tag);
        const mask = self.slots.len - 1;
        var i = hash & mask;
        while (self.slots[i].record != empty) : (i = (i + 1) & mask) {
            const slot = self.slots[i];
            if (slot.hash == hash and std.mem.eql(u8, &records[slot.record].tag, &tag))
                return slot.record;
        }
        return null;
    }

    /// `tag` must not be present.
    pub fn insert(self: *TagIndex, allocator: std.mem.Allocator, tag: Tag, record: usize) !void {
        if (record >= empty) return error.OutOfMemory;
        if (try capacityFor(self.count + 1) > self.slots.len) {
            var larger = try init(allocator, self.count + 1);
            for (self.slots) |slot| {
                if (slot.record != empty) larger.place(slot);
            }
            self.deinit(allocator);
            self.* = larger;
        }
        self.place(.{ .hash = hashOf(tag), .record = @intCast(record) });
    }

    fn place(self: *TagIndex, slot: Slot) void {
        const mask = self.slots.len - 1;
        var i = slot.hash & mask;
        while (self.slots[i].record != empty) i = (i + 1) & mask;
        self.slots[i] = slot;
        self.count += 1;
    }

    fn position(self: *const TagIndex, tag: Tag, record: usize) usize {
        const mask = self.slots.len - 1;
        var i = hashOf(tag) & mask;
        while (self.slots[i].record != record) {
            std.debug.assert(self.slots[i].record != empty);
            i = (i + 1) & mask;
        }
        return i;
    }

    /// The record with this tag moved within the array.
    pub fn move(self: *TagIndex, tag: Tag, from: usize, to: usize) void {
        self.slots[self.position(tag, from)].record = @intCast(to);
    }

    pub fn remove(self: *TagIndex, tag: Tag, record: usize) void {
        const mask = self.slots.len - 1;
        var hole = self.position(tag, record);
        var i = hole;
        while (true) {
            i = (i + 1) & mask;
            const slot = self.slots[i];
            if (slot.record == empty) break;
            // An entry may fill the hole only if its search starts at or
            // before the hole.
            if ((i -% (slot.hash & mask)) & mask < (i -% hole) & mask) continue;
            self.slots[hole] = slot;
            hole = i;
        }
        self.slots[hole].record = empty;
        self.count -= 1;
    }
};

test "index agrees with a linear search under churn, collisions and growth" {
    const gpa = std.testing.allocator;
    const Record = struct { tag: Tag };
    var records: std.ArrayList(Record) = .empty;
    defer records.deinit(gpa);
    var index: TagIndex = try .init(gpa, 0);
    defer index.deinit(gpa);
    var rng = std.Random.DefaultPrng.init(0x51a7);
    const random = rng.random();
    for (0..40_000) |step| {
        var tag: Tag = @splat(0);
        std.mem.writeInt(u16, tag[0..2], random.uintLessThan(u16, 1500), .little);
        const expected = for (records.items, 0..) |record, i| {
            if (std.mem.eql(u8, &record.tag, &tag)) break i;
        } else null;
        try std.testing.expectEqual(expected, index.find(records.items, tag));
        // Grow for a while, then shrink, then turn over at a steady size.
        const add = if (step < 10_000) step % 4 != 0 else if (step < 20_000) step % 4 == 0 else step % 2 == 0;
        if (expected) |i| {
            if (add) continue;
            const last = records.items.len - 1;
            index.remove(tag, i);
            if (i != last) index.move(records.items[last].tag, last, i);
            _ = records.swapRemove(i);
        } else if (add) {
            try records.append(gpa, .{ .tag = tag });
            try index.insert(gpa, tag, records.items.len - 1);
        }
        try std.testing.expectEqual(records.items.len, index.count);
        try std.testing.expect(index.count < index.slots.len);
    }
}
