//! Helpers for clean-up that shares locks and tables with announces.
const std = @import("std");

/// Unlocks between two steps of a long clean-up and lets a waiting thread go
/// first. A plain unlock is not enough: the mutex goes to whoever asks first,
/// and this thread would ask again before the waiter has woken up.
pub fn unlockForOthers(mutex: *std.Io.Mutex, io: std.Io) void {
    const contended = mutex.state.load(.monotonic) == .contended;
    mutex.unlock(io);
    if (!contended) return;
    // Bounded: the waiter may have been served and gone already.
    for (0..200) |_| {
        for (0..32) |_| {
            if (mutex.state.load(.monotonic) != .unlocked) return;
            std.atomic.spinLoopHint();
        }
        std.Thread.yield() catch {};
    }
}

/// `std.HashMapUnmanaged` marks removed slots with tombstones and never turns
/// them back into free slots, and only a free slot ends the search for a
/// missing key. A table whose entries keep being replaced therefore ends up
/// scanning itself completely for every new key. `Removals` counts removals
/// and rehashes in place once they could fill a quarter of the table. That is
/// a constant cost per removal, and one rehash takes no longer than the
/// rehash that grew the table to its size.
pub const Removals = struct {
    count: u32 = 0,

    /// Call after every removal from `map`. Invalidates pointers into it.
    pub fn note(self: *Removals, map: anytype, context: anytype) void {
        self.count += 1;
        if (@as(u64, self.count) * 4 < map.capacity()) return;
        map.rehash(context);
        self.count = 0;
    }
};

test "a churned table keeps free slots and loses no entry" {
    var map: std.AutoHashMapUnmanaged(u64, u64) = .empty;
    defer map.deinit(std.testing.allocator);
    var removals: Removals = .{};
    const population = 700;
    for (0..population) |i| try map.put(std.testing.allocator, i, i);
    const capacity = map.capacity();
    for (0..20_000) |i| {
        try std.testing.expect(map.remove(i));
        removals.note(&map, std.hash_map.AutoContext(u64){});
        try map.put(std.testing.allocator, i + population, i);
    }
    try std.testing.expectEqual(capacity, map.capacity());
    try std.testing.expectEqual(population, map.count());
    for (20_000..20_000 + population) |i|
        try std.testing.expectEqual(i - population, map.get(i).?);
    var free: usize = 0;
    for (map.metadata.?[0..capacity]) |slot| free += @intFromBool(slot.isFree());
    try std.testing.expect(free != 0);
}
