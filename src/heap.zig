//! The allocator of the running tracker. It has size classes and one set of
//! free lists per CPU, like `std.heap.smp_allocator`, but it looks through all
//! of them before it asks the system for memory. The one in std looks at one
//! other and then moves on to it, so a thread that repeats the same few steps
//! can leave free blocks behind faster than it finds them, without end.
//!
//! Memory in use never exceeds what its size class needed at its peak, plus
//! one slab per class and CPU. Blocks up to 32 KiB stay with the process;
//! larger ones go back to the system.
const std = @import("std");
const math = std.math;
const Allocator = std.mem.Allocator;
const Alignment = std.mem.Alignment;
const PageAllocator = std.heap.PageAllocator;

pub const allocator: Allocator = .{ .ptr = &global, .vtable = &vtable };

var global: Heap = .{};
threadlocal var thread_slot: u32 = 0;

const max_slots = 128;
const slab_len: usize = @max(std.heap.page_size_max, 64 * 1024);
/// A free block holds the address of the next one.
const min_class = math.log2(@sizeOf(usize));
const class_count = math.log2(slab_len) - min_class;

const vtable: Allocator.VTable = .{ .alloc = alloc, .resize = resize, .remap = remap, .free = free };

const Slot = struct {
    /// Keeps slots off each other's cache lines.
    mutex: std.atomic.Mutex align(std.atomic.cache_line) = .unlocked,
    /// The first free block of each class, 0 if there is none.
    free: [class_count]usize = @splat(0),
    /// The unused rest of the newest slab of each class starts here. A
    /// multiple of `slab_len` means that nothing is left.
    fresh: [class_count]usize = @splat(0),

    /// Atomic because `takeList` looks without the lock.
    fn setFree(slot: *Slot, class: usize, block: usize) void {
        @atomicStore(usize, &slot.free[class], block, .monotonic);
    }

    fn take(slot: *Slot, class: usize) ?[*]u8 {
        const block = slot.free[class];
        if (block != 0) {
            @branchHint(.likely);
            slot.setFree(class, @as(*const usize, @ptrFromInt(block)).*);
            return @ptrFromInt(block);
        }
        const fresh = slot.fresh[class];
        if (fresh % slab_len == 0) return null;
        slot.fresh[class] = fresh + blockSize(class);
        return @ptrFromInt(fresh);
    }

    /// Adds a list of free blocks. Finding its end is only needed if other
    /// threads have used this slot meanwhile.
    fn give(slot: *Slot, class: usize, list: usize) void {
        if (list == 0) return;
        if (slot.free[class] != 0) {
            var last: *usize = @ptrFromInt(list);
            while (last.* != 0) last = @ptrFromInt(last.*);
            last.* = slot.free[class];
        }
        slot.setFree(class, list);
    }
};

const Heap = struct {
    slots: [max_slots]Slot = @splat(.{}),
    slot_count: std.atomic.Value(u32) = .init(0),
    slabs: std.atomic.Value(usize) = .init(0),

    fn slotCount(heap: *Heap) u32 {
        const known = heap.slot_count.load(.monotonic);
        if (known != 0) return known;
        const found: u32 = @intCast(math.clamp(std.Thread.getCpuCount() catch max_slots, 1, max_slots));
        return heap.slot_count.cmpxchgStrong(0, found, .monotonic, .monotonic) orelse found;
    }

    /// This thread's slot, or another one if that is busy.
    fn lock(heap: *Heap) *Slot {
        if (thread_slot < max_slots and heap.slots[thread_slot].mutex.tryLock()) {
            @branchHint(.likely);
            return &heap.slots[thread_slot];
        }
        const count = heap.slotCount();
        while (true) {
            thread_slot = (thread_slot + 1) % count;
            if (heap.slots[thread_slot].mutex.tryLock()) return &heap.slots[thread_slot];
        }
    }

    fn allocClass(heap: *Heap, class: usize) ?[*]u8 {
        {
            const slot = heap.lock();
            defer slot.mutex.unlock();
            if (slot.take(class)) |block| {
                @branchHint(.likely);
                return block;
            }
        }
        // Never holds two locks at once.
        const found = heap.takeList(class);
        const slot = heap.lock();
        defer slot.mutex.unlock();
        if (found != 0) {
            slot.give(class, @as(*const usize, @ptrFromInt(found)).*);
            return @ptrFromInt(found);
        }
        if (slot.take(class)) |block| return block;
        const slab = PageAllocator.map(slab_len, .fromByteUnits(slab_len)) orelse return null;
        _ = heap.slabs.fetchAdd(1, .monotonic);
        slot.fresh[class] = @intFromPtr(slab) + blockSize(class);
        return slab;
    }

    /// All free blocks of `class` from the next slot that has any.
    fn takeList(heap: *Heap, class: usize) usize {
        const count = heap.slotCount();
        for (1..count + 1) |distance| {
            const slot = &heap.slots[(thread_slot + distance) % count];
            // A look without the lock may be out of date, which does no harm.
            if (@atomicLoad(usize, &slot.free[class], .monotonic) == 0 or !slot.mutex.tryLock()) continue;
            defer slot.mutex.unlock();
            const list = slot.free[class];
            if (list == 0) continue;
            slot.setFree(class, 0);
            return list;
        }
        return 0;
    }
};

fn alloc(context: *anyopaque, len: usize, alignment: Alignment, _: usize) ?[*]u8 {
    const heap: *Heap = @ptrCast(@alignCast(context));
    const class = classOf(len, alignment);
    if (class >= class_count) return PageAllocator.map(len, alignment);
    return heap.allocClass(class);
}

fn resize(_: *anyopaque, memory: []u8, alignment: Alignment, new_len: usize, _: usize) bool {
    const class = classOf(memory.len, alignment);
    const new_class = classOf(new_len, alignment);
    if (class < class_count) return new_class == class;
    return new_class >= class_count and PageAllocator.realloc(memory, alignment, new_len, false) != null;
}

fn remap(_: *anyopaque, memory: []u8, alignment: Alignment, new_len: usize, _: usize) ?[*]u8 {
    const class = classOf(memory.len, alignment);
    const new_class = classOf(new_len, alignment);
    if (class < class_count) return if (new_class == class) memory.ptr else null;
    return if (new_class >= class_count) PageAllocator.realloc(memory, alignment, new_len, true) else null;
}

fn free(context: *anyopaque, memory: []u8, alignment: Alignment, _: usize) void {
    const heap: *Heap = @ptrCast(@alignCast(context));
    const class = classOf(memory.len, alignment);
    if (class >= class_count) return PageAllocator.unmap(@alignCast(memory));
    const block: *usize = @ptrCast(@alignCast(memory.ptr));
    const slot = heap.lock();
    defer slot.mutex.unlock();
    block.* = slot.free[class];
    slot.setFree(class, @intFromPtr(block));
}

fn classOf(len: usize, alignment: Alignment) usize {
    return @max(@bitSizeOf(usize) - @clz(len - 1), @backingInt(alignment), min_class) - min_class;
}

fn blockSize(class: usize) usize {
    return @as(usize, 1) << @intCast(class + min_class);
}

test "a repeated cycle of steps needs no more memory over time" {
    // The steps of one HTTP/3 request with 4 KiB of headers. They made
    // std.heap.smp_allocator grow by 24 KiB each time.
    var heap: Heap = .{ .slot_count = .init(16) };
    const a: Allocator = .{ .ptr = &heap, .vtable = &vtable };
    const Step = struct { u8, usize };
    const steps = [_]Step{
        .{ 0, 184 },  .{ 1, 144 }, .{ 2, 146 },  .{ 3, 143 }, .{ 4, 948 }, .{ 3, 0 },    .{ 5, 1715 }, .{ 4, 0 },
        .{ 6, 3248 }, .{ 5, 0 },   .{ 7, 5547 }, .{ 6, 0 },   .{ 8, 134 }, .{ 9, 6387 }, .{ 8, 0 },    .{ 10, 302 },
        .{ 11, 126 }, .{ 10, 0 },  .{ 9, 0 },    .{ 11, 0 },  .{ 2, 0 },   .{ 1, 0 },    .{ 7, 0 },
    };
    var blocks: [12]?[]u8 = @splat(null);
    defer if (blocks[0]) |block| a.free(block);
    var early: usize = 0;
    for (0..20_000) |cycle| {
        if (blocks[0]) |block| a.free(block);
        for (steps) |step| {
            const index, const len = step;
            if (len == 0) a.free(blocks[index].?) else blocks[index] = try a.alloc(u8, len);
        }
        if (cycle == 100) early = heap.slabs.load(.monotonic);
    }
    try std.testing.expectEqual(early, heap.slabs.load(.monotonic));
    try std.testing.expect(early <= class_count);
}

test "blocks that another thread frees are used again" {
    const Relay = struct {
        const Relay = @This();
        a: Allocator,
        box: std.atomic.Value(?*[100]u8) = .init(null),
        done: std.atomic.Value(bool) = .init(false),

        fn consume(self: *Relay) void {
            thread_slot = 7;
            while (true) {
                if (self.box.swap(null, .acquire)) |block| self.a.destroy(block) else if (self.done.load(.acquire)) return;
                std.atomic.spinLoopHint();
            }
        }
    };
    var heap: Heap = .{ .slot_count = .init(16) };
    var relay: Relay = .{ .a = .{ .ptr = &heap, .vtable = &vtable } };
    const consumer = try std.Thread.spawn(.{}, Relay.consume, .{&relay});
    for (0..50_000) |_| {
        const block = try relay.a.create([100]u8);
        block.* = @splat(1);
        while (relay.box.load(.monotonic) != null) std.atomic.spinLoopHint();
        relay.box.store(block, .release);
    }
    relay.done.store(true, .release);
    consumer.join();
    // 50,000 blocks of 128 bytes would be 97 slabs.
    try std.testing.expect(heap.slabs.load(.monotonic) <= 4);
}

test "many threads never share a block" {
    const Worker = struct {
        fn run(a: Allocator, seed: u64, failed: *std.atomic.Value(bool)) void {
            var random: std.Random.DefaultPrng = .init(seed);
            const r = random.random();
            var blocks: [32][]u8 = @splat(&.{});
            for (0..20_000) |_| {
                const block = &blocks[r.uintLessThan(usize, blocks.len)];
                for (block.*) |byte| if (byte != @as(u8, @truncate(seed))) return failed.store(true, .monotonic);
                a.free(block.*);
                const len = @as(usize, 1) << r.uintLessThan(u6, 12);
                block.* = a.alloc(u8, r.intRangeAtMost(usize, 1, len)) catch return failed.store(true, .monotonic);
                @memset(block.*, @truncate(seed));
            }
            for (blocks) |block| a.free(block);
        }
    };
    var heap: Heap = .{ .slot_count = .init(3) };
    const a: Allocator = .{ .ptr = &heap, .vtable = &vtable };
    var failed: std.atomic.Value(bool) = .init(false);
    var threads: [8]std.Thread = undefined;
    for (&threads, 1..) |*thread, seed| thread.* = try .spawn(.{}, Worker.run, .{ a, seed, &failed });
    for (threads) |thread| thread.join();
    try std.testing.expect(!failed.load(.monotonic));
}

test allocator {
    try std.heap.testAllocator(allocator);
    try std.heap.testAllocatorAligned(allocator);
    try std.heap.testAllocatorLargeAlignment(allocator);
    try std.heap.testAllocatorAlignedShrink(allocator);
}
