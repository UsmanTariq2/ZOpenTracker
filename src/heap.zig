//! The allocator of the running tracker. Like `std.heap.smp_allocator` it has
//! size classes and one set of free lists per CPU. The one in std looks at one
//! other CPU's list and then maps memory, so a thread that repeats the same few
//! steps can leave free blocks behind faster than it finds them, without end.
//!
//! This one maps memory for a class only while every block of that class is in
//! use. So a class never holds more than was in use at its busiest moment, plus
//! one slab of 64 KiB, however many threads there are. Sizes count as rounded up
//! to a power of two. Blocks up to 32 KiB stay with the process, and serve only
//! their own class; larger ones come from the system and go back to it.
//!
//! Safe builds also keep one byte per 16 bytes about what is in use. Freeing
//! or resizing a block with a wrong size class or address, or after it was
//! freed, stops the program, unless the block was handed out again meanwhile.
//! Lengths over 32 KiB are not checked: neither blocks of that size, nor a small
//! block that is freed with such a length by mistake.
const std = @import("std");
const builtin = @import("builtin");
const math = std.math;
const Allocator = std.mem.Allocator;
const Alignment = std.mem.Alignment;
const PageAllocator = std.heap.PageAllocator;

pub const allocator: Allocator = .{ .ptr = &global, .vtable = &vtable };

var global: Heap = .{};
/// Counts up from a different number in each thread.
threadlocal var thread_slot: ?u32 = null;

const safety = std.debug.runtime_safety;
const max_slots = 128;
const slab_len: usize = @max(std.heap.page_size_max, 64 * 1024);
/// Slabs are cut from chunks. In safe builds the first slab of a chunk holds
/// the state of its blocks.
const chunk_len = 16 * slab_len;
const min_class = 4;
const class_count = math.log2(slab_len) - min_class;

comptime {
    std.debug.assert(!builtin.single_threaded);
    std.debug.assert(chunk_len >> min_class == slab_len);
}

const vtable: Allocator.VTable = .{ .alloc = alloc, .resize = resize, .remap = remap, .free = free };

/// State of a block, next to 0 for one never used and its class + 1 in use.
const state_free: u8 = 0xff;
const poison: u8 = 0xaa;

/// Slabs that were mapped alone, because there was no room for a chunk, and the
/// state of their blocks. Only grows.
const Lone = struct {
    const max = 64;
    count: std.atomic.Value(u32) align(std.atomic.cache_line) = .init(0),
    mutex: std.Io.Mutex = .init,
    slabs: [max]usize = @splat(0),
    states: [max][slab_len >> min_class]u8 = @splat(@splat(0)),

    /// False if there is no room for another. Whoever gets a block of the slab
    /// also sees it here.
    fn add(self: *Lone, slab: usize) bool {
        self.mutex.lockUncancelable(waiting());
        defer self.mutex.unlock(waiting());
        const index = self.count.load(.monotonic);
        if (index == max) return false;
        self.slabs[index] = slab;
        self.count.store(index + 1, .release);
        return true;
    }

    fn stateOf(self: *Lone, block: usize) ?*u8 {
        const known = self.count.load(.acquire);
        if (known == 0) {
            @branchHint(.likely);
            return null;
        }
        const slab = block & ~(slab_len - 1);
        const index = std.mem.findScalar(usize, self.slabs[0..known], slab) orelse return null;
        return &self.states[index][(block - slab) >> min_class];
    }
};

/// Shared by all heaps, because a block does not tell which one it is from.
var lone: Lone = .{};

fn stateOf(block: usize) *u8 {
    if (lone.stateOf(block)) |state| return state;
    const chunk = block & ~@as(usize, chunk_len - 1);
    return @ptrFromInt(chunk + ((block - chunk) >> min_class));
}

const Slot = struct {
    /// Keeps slots off each other's cache lines.
    mutex: std.Io.Mutex align(std.atomic.cache_line) = .init,
    /// The first free block of each class, 0 if there is none. A free block
    /// holds the address of the next one.
    free: [class_count]usize = @splat(0),
    /// The unused rest of the newest slab of each class starts here. A
    /// multiple of `slab_len` means that nothing is left.
    fresh: [class_count]usize = @splat(0),

    /// Atomic because `gather` looks without the lock.
    fn setFree(slot: *Slot, class: usize, block: usize) void {
        @atomicStore(usize, &slot.free[class], block, .monotonic);
    }

    fn take(slot: *Slot, class: usize) ?[*]u8 {
        const block = slot.free[class];
        if (block != 0) {
            @branchHint(.likely);
            if (safety) {
                const state = stateOf(block);
                if (@atomicLoad(u8, state, .monotonic) != state_free) @panic("a list of free memory was overwritten");
                @atomicStore(u8, state, @intCast(class + 1), .monotonic);
            }
            slot.setFree(class, @as(*const usize, @ptrFromInt(block)).*);
            const bytes: [*]u8 = @ptrFromInt(block);
            if (builtin.is_test and !std.mem.allEqual(u8, bytes[@sizeOf(usize)..blockSize(class)], poison))
                @panic("memory was written to after it was freed");
            return bytes;
        }
        const fresh = slot.fresh[class];
        if (fresh % slab_len == 0) return null;
        slot.fresh[class] = fresh + blockSize(class);
        if (safety) @atomicStore(u8, stateOf(fresh), @intCast(class + 1), .monotonic);
        return @ptrFromInt(fresh);
    }

    fn unlock(slot: *Slot) void {
        slot.mutex.unlock(waiting());
    }
};

/// Only used to sleep until a lock is free, which needs no memory.
fn waiting() std.Io {
    return std.Io.Threaded.global_single_threaded.io();
}

const Heap = struct {
    slots: [max_slots]Slot = @splat(.{}),
    slot_count: std.atomic.Value(u32) = .init(0),
    threads: std.atomic.Value(u32) = .init(0),
    /// Held by the one thread that may hold more than one slot and wait.
    grow_mutex: std.Io.Mutex align(std.atomic.cache_line) = .init,
    /// The next slab of the newest chunk. A multiple of `chunk_len` means that
    /// it is used up.
    next_slab: usize = 0,
    slabs: std.atomic.Value(usize) = .init(0),
    /// How often tests let the system give memory, and how much at once.
    largest_map: if (builtin.is_test) usize else void = if (builtin.is_test) math.maxInt(usize) else {},
    maps_left: if (builtin.is_test) std.atomic.Value(usize) else void = if (builtin.is_test) .init(math.maxInt(usize)) else {},

    fn slotCount(heap: *Heap) u32 {
        const known = heap.slot_count.load(.monotonic);
        if (known != 0) return known;
        const found: u32 = @intCast(math.clamp(std.Thread.getCpuCount() catch max_slots, 1, max_slots));
        return heap.slot_count.cmpxchgStrong(0, found, .monotonic, .monotonic) orelse found;
    }

    fn ownIndex(heap: *Heap) u32 {
        const number = thread_slot orelse new: {
            const number = heap.threads.fetchAdd(1, .monotonic);
            thread_slot = number;
            break :new number;
        };
        return number % heap.slotCount();
    }

    /// This thread's slot, or another one if that is busy.
    fn lock(heap: *Heap) *Slot {
        const own = heap.ownIndex();
        if (heap.slots[own].mutex.tryLock()) {
            @branchHint(.likely);
            return &heap.slots[own];
        }
        const count = heap.slotCount();
        for (1..count) |distance| {
            const index: u32 = @intCast((own + distance) % count);
            if (heap.slots[index].mutex.tryLock()) {
                thread_slot = index;
                return &heap.slots[index];
            }
        }
        // More threads want memory than there are CPUs.
        heap.slots[own].mutex.lockUncancelable(waiting());
        return &heap.slots[own];
    }

    fn allocClass(heap: *Heap, class: usize) ?[*]u8 {
        if (heap.reuse(class)) |block| {
            @branchHint(.likely);
            return block;
        }
        heap.grow_mutex.lockUncancelable(waiting());
        defer heap.grow_mutex.unlock(waiting());
        // Another thread may have mapped a slab while this one waited.
        return heap.reuse(class) orelse heap.grow(class);
    }

    fn reuse(heap: *Heap, class: usize) ?[*]u8 {
        const slot = heap.lock();
        defer slot.unlock();
        if (slot.take(class)) |block| {
            @branchHint(.likely);
            return block;
        }
        heap.gather(slot, class);
        return slot.take(class);
    }

    /// Moves all free blocks of the next slot that has any to `slot`, which
    /// has none. Skips slots that are busy: waiting for one while holding
    /// another could go on forever.
    fn gather(heap: *Heap, slot: *Slot, class: usize) void {
        const count = heap.slotCount();
        const own = slot - &heap.slots[0];
        for (1..count) |distance| {
            const other = &heap.slots[(own + distance) % count];
            // A look without the lock may be out of date, which does no harm.
            if (@atomicLoad(usize, &other.free[class], .monotonic) == 0 or !other.mutex.tryLock()) continue;
            defer other.unlock();
            const list = other.free[class];
            if (list == 0) continue;
            other.setFree(class, 0);
            return slot.setFree(class, list);
        }
    }

    /// With all slots locked nothing can be missed, so a slab is only added
    /// if every block of the class is in use. This cannot deadlock: only one
    /// thread at a time gets here, without a slot, and a thread that holds a
    /// slot never waits for another.
    fn grow(heap: *Heap, class: usize) ?[*]u8 {
        const slots = heap.slots[0..heap.slotCount()];
        for (slots) |*slot| slot.mutex.lockUncancelable(waiting());
        defer for (slots) |*slot| slot.unlock();
        const own = &slots[heap.ownIndex()];
        if (own.take(class)) |block| return block;
        for (slots) |*slot| {
            if (slot.free[class] == 0 and slot.fresh[class] % slab_len == 0) continue;
            own.setFree(class, slot.free[class]);
            own.fresh[class] = slot.fresh[class];
            slot.setFree(class, 0);
            slot.fresh[class] = 0;
            return own.take(class);
        }
        const slab = heap.nextSlab() orelse return null;
        own.fresh[class] = slab + blockSize(class);
        if (safety) @atomicStore(u8, stateOf(slab), @intCast(class + 1), .monotonic);
        return @ptrFromInt(slab);
    }

    fn nextSlab(heap: *Heap) ?usize {
        if (heap.next_slab % chunk_len == 0) {
            const chunk = heap.map(chunk_len, .fromByteUnits(chunk_len)) orelse return heap.loneSlab();
            heap.next_slab = @intFromPtr(chunk) + if (safety) slab_len else 0;
        }
        defer heap.next_slab += slab_len;
        _ = heap.slabs.fetchAdd(1, .monotonic);
        return heap.next_slab;
    }

    /// A chunk needs almost 2 MiB of addresses to be aligned. The last bit of
    /// memory may still have room for a slab.
    fn loneSlab(heap: *Heap) ?usize {
        const slab = heap.map(slab_len, .fromByteUnits(slab_len)) orelse return null;
        if (safety and !lone.add(@intFromPtr(slab))) {
            PageAllocator.unmap(@alignCast(slab[0..slab_len]));
            return null;
        }
        _ = heap.slabs.fetchAdd(1, .monotonic);
        return @intFromPtr(slab);
    }

    fn map(heap: *Heap, len: usize, alignment: Alignment) ?[*]u8 {
        if (builtin.is_test) {
            if (len > heap.largest_map or heap.maps_left.load(.monotonic) == 0) return null;
            _ = heap.maps_left.fetchSub(1, .monotonic);
        }
        if (builtin.os.tag == .windows and alignment.toByteUnits() > windows_granularity) return mapAlignedWindows(len, alignment);
        return PageAllocator.map(len, alignment);
    }
};

/// Windows aligns whatever it maps to this.
const windows_granularity = 64 * 1024;

/// `PageAllocator` uses placeholders for this, in ways that Microsoft does not
/// document as valid. This finds a place that is large enough, frees it, and
/// maps the aligned part. Another thread may take the place in between.
fn mapAlignedWindows(len: usize, alignment: Alignment) ?[*]u8 {
    const windows = std.os.windows;
    const ntdll = windows.ntdll;
    const process = windows.GetCurrentProcess();
    for (0..100) |_| {
        var base: ?*anyopaque = null;
        var size: windows.SIZE_T = math.add(usize, len, alignment.toByteUnits() - windows_granularity) catch return null;
        if (ntdll.NtAllocateVirtualMemory(process, @ptrCast(&base), 0, &size, .{ .RESERVE = true }, .{ .NOACCESS = true }) != .SUCCESS) return null;
        const start = alignment.forward(@intFromPtr(base));
        size = 0;
        _ = ntdll.NtFreeVirtualMemory(process, @ptrCast(&base), &size, .{ .RELEASE = true });
        base = @ptrFromInt(start);
        size = len;
        switch (ntdll.NtAllocateVirtualMemory(process, @ptrCast(&base), 0, &size, .{ .RESERVE = true, .COMMIT = true }, .{ .READWRITE = true })) {
            .SUCCESS => return @ptrCast(base),
            .CONFLICTING_ADDRESSES => {}, // Another thread was faster.
            else => return null,
        }
    }
    return null;
}

/// What is wrong with a block that comes back in `state`, if anything.
fn fault(block: usize, class: usize, state: u8) ?[]const u8 {
    if (block % blockSize(class) == 0 and state == class + 1) {
        @branchHint(.likely);
        return null;
    }
    return if (block % (1 << min_class) == 0 and state == state_free) "memory was freed twice" else "memory was freed or resized with a wrong size, alignment or address";
}

fn check(memory: []u8, class: usize) void {
    if (!safety) return;
    const block = @intFromPtr(memory.ptr);
    if (fault(block, class, @atomicLoad(u8, stateOf(block), .monotonic))) |message| @panic(message);
}

/// Marks a block as free. Of two threads that free it at once, one sees that
/// it is free already.
fn retire(block: usize, class: usize) ?[]const u8 {
    if (!safety) return null;
    return fault(block, class, @atomicRmw(u8, stateOf(block), .Xchg, state_free, .monotonic));
}

fn alloc(context: *anyopaque, len: usize, alignment: Alignment, _: usize) ?[*]u8 {
    const heap: *Heap = @ptrCast(@alignCast(context));
    const class = classOf(len, alignment);
    if (class >= class_count) return heap.map(len, alignment);
    return heap.allocClass(class);
}

fn resize(_: *anyopaque, memory: []u8, alignment: Alignment, new_len: usize, _: usize) bool {
    const class = classOf(memory.len, alignment);
    const new_class = classOf(new_len, alignment);
    if (class < class_count) {
        check(memory, class);
        return new_class == class;
    }
    return new_class >= class_count and PageAllocator.realloc(memory, alignment, new_len, false) != null;
}

fn remap(_: *anyopaque, memory: []u8, alignment: Alignment, new_len: usize, _: usize) ?[*]u8 {
    const class = classOf(memory.len, alignment);
    const new_class = classOf(new_len, alignment);
    if (class < class_count) {
        check(memory, class);
        return if (new_class == class) memory.ptr else null;
    }
    return if (new_class >= class_count) PageAllocator.realloc(memory, alignment, new_len, true) else null;
}

fn free(context: *anyopaque, memory: []u8, alignment: Alignment, _: usize) void {
    const heap: *Heap = @ptrCast(@alignCast(context));
    const class = classOf(memory.len, alignment);
    if (class >= class_count) return PageAllocator.unmap(@alignCast(memory));
    const block = @intFromPtr(memory.ptr);
    if (retire(block, class)) |message| @panic(message);
    if (builtin.is_test) @memset(memory.ptr[0..blockSize(class)], poison);
    const slot = heap.lock();
    defer slot.unlock();
    @as(*usize, @ptrFromInt(block)).* = slot.free[class];
    slot.setFree(class, block);
}

fn classOf(len: usize, alignment: Alignment) usize {
    return @max(@bitSizeOf(usize) - @clz(len -| 1), @backingInt(alignment), min_class) - min_class;
}

fn blockSize(class: usize) usize {
    return @as(usize, 1) << @intCast(class + min_class);
}

/// `calloc` and `free` for C libraries that let us choose. A block starts with
/// its length, which C does not give back.
pub const c = struct {
    const header = 16;

    pub fn calloc(count: usize, size: usize) callconv(.c) ?*anyopaque {
        const len = math.add(usize, header, math.mul(usize, count, size) catch return null) catch return null;
        const block = allocator.alignedAlloc(u8, .fromByteUnits(header), len) catch return null;
        @memset(block, 0);
        std.mem.writeInt(usize, block[0..@sizeOf(usize)], len, builtin.cpu.arch.endian());
        return block.ptr + header;
    }

    pub fn free(pointer: ?*anyopaque) callconv(.c) void {
        const start = @as([*]align(header) u8, @ptrCast(@alignCast(pointer orelse return))) - header;
        const block: [*]align(header) u8 = @alignCast(start);
        allocator.free(block[0..std.mem.readInt(usize, block[0..@sizeOf(usize)], builtin.cpu.arch.endian())]);
    }
};

test c {
    try std.testing.expectEqual(null, c.calloc(math.maxInt(usize), 2));
    try std.testing.expectEqual(null, c.calloc(1, math.maxInt(usize)));
    c.free(null);
    for ([_]usize{ 0, 1, 100, 4096 - c.header, 4096, 32 * 1024, 100_000 }) |len| for (0..2) |_| {
        const bytes: [*]u8 = @ptrCast(c.calloc(len, 1).?);
        try std.testing.expect(@intFromPtr(bytes) % c.header == 0);
        // Also if the block was used before.
        try std.testing.expect(std.mem.allEqual(u8, bytes[0..len], 0));
        @memset(bytes[0..len], 7);
        c.free(bytes);
    };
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

test "many threads share memory without mixing it up" {
    const Shared = struct {
        const Shared = @This();
        a: Allocator,
        failed: std.atomic.Value(bool) = .init(false),
        /// Blocks on their way to another thread. The first byte is the fill.
        boxes: [64]std.atomic.Value(?*Block) = @splat(.init(null)),
        const Block = struct { bytes: []u8, fill: u8 };

        fn run(self: *Shared, seed: u64) void {
            self.work(seed) catch self.failed.store(true, .monotonic);
        }

        fn work(self: *Shared, seed: u64) !void {
            var random: std.Random.DefaultPrng = .init(seed);
            const r = random.random();
            for (0..20_000) |_| {
                const block = try self.a.create(Block);
                const len = @as(usize, 1) << r.uintLessThan(u6, 17);
                block.* = .{ .bytes = try self.a.alloc(u8, r.intRangeAtMost(usize, 1, len)), .fill = r.int(u8) };
                @memset(block.bytes, block.fill);
                const old = self.boxes[r.uintLessThan(usize, self.boxes.len)].swap(block, .acq_rel) orelse continue;
                try self.finish(old, r.uintLessThan(usize, 5000));
            }
        }

        fn finish(self: *Shared, block: *Block, new_len: usize) !void {
            if (!std.mem.allEqual(u8, block.bytes, block.fill)) return error.Mixed;
            const kept = @min(new_len, block.bytes.len);
            block.bytes = try self.a.realloc(block.bytes, new_len);
            if (!std.mem.allEqual(u8, block.bytes[0..kept], block.fill)) return error.Mixed;
            self.a.free(block.bytes);
            self.a.destroy(block);
        }
    };
    var heap: Heap = .{ .slot_count = .init(3) };
    var shared: Shared = .{ .a = .{ .ptr = &heap, .vtable = &vtable } };
    var threads: [8]std.Thread = undefined;
    for (&threads, 1..) |*thread, seed| thread.* = try .spawn(.{}, Shared.run, .{ &shared, seed });
    for (threads) |thread| thread.join();
    for (&shared.boxes) |*box| if (box.load(.acquire)) |block| try shared.finish(block, 1);
    try std.testing.expect(!shared.failed.load(.monotonic));
}

test "memory held stays within the most that was in use" {
    const Worker = struct {
        const kept = 40;
        fn run(a: Allocator, seed: u64) void {
            var random: std.Random.DefaultPrng = .init(seed);
            const r = random.random();
            var blocks: [kept]?*[1024]u8 = @splat(null);
            for (0..100_000) |_| {
                const block = &blocks[r.uintLessThan(usize, kept)];
                if (block.*) |old| {
                    a.destroy(old);
                    block.* = null;
                } else block.* = a.create([1024]u8) catch null;
            }
            for (blocks) |block| if (block) |old| a.destroy(old);
        }
    };
    var heap: Heap = .{ .slot_count = .init(16) };
    const a: Allocator = .{ .ptr = &heap, .vtable = &vtable };
    // Many more threads than slots, so that slots are often busy.
    var threads: [40]std.Thread = undefined;
    for (&threads, 0..) |*thread, seed| thread.* = try .spawn(.{}, Worker.run, .{ a, seed });
    for (threads) |thread| thread.join();
    try std.testing.expect(heap.slabs.load(.monotonic) <= threads.len * Worker.kept * 1024 / slab_len + 1);
}

test "free blocks of a busy slot are waited for" {
    const Worker = struct {
        fn run(a: Allocator, got: *?[]u8) void {
            thread_slot = 0;
            got.* = a.alloc(u8, 1024) catch null;
        }
    };
    var heap: Heap = .{ .slot_count = .init(2) };
    const a: Allocator = .{ .ptr = &heap, .vtable = &vtable };
    defer thread_slot = null;
    thread_slot = 1;
    const block = try a.alloc(u8, 1024);
    // First slot 1 has the rest of a new slab, then only freed blocks.
    var others: [63][]u8 = undefined;
    for (0..2) |round| {
        if (round == 1) {
            for (&others) |*other| other.* = try a.alloc(u8, 1024);
            thread_slot = 1;
            for (others) |other| a.free(other);
        }
        try std.testing.expect(heap.slots[1].mutex.tryLock());
        var got: ?[]u8 = null;
        const thread = std.Thread.spawn(.{}, Worker.run, .{ a, &got }) catch |err| {
            heap.slots[1].unlock();
            return err;
        };
        while (heap.grow_mutex.state.load(.monotonic) == .unlocked) try std.Thread.yield();
        heap.slots[1].unlock();
        thread.join();
        a.free(got.?);
        try std.testing.expectEqual(1, heap.slabs.load(.monotonic));
    }
    a.free(block);
}

test "1024 threads can allocate at once" {
    const Worker = struct {
        fn run(a: Allocator, gate: *std.atomic.Value(u32), failed: *std.atomic.Value(bool)) void {
            while (gate.load(.acquire) == 0) waiting().futexWaitUncancelable(u32, &gate.raw, 0);
            for (0..200) |i| {
                const block = a.alloc(u8, 1 + i * 7) catch return failed.store(true, .monotonic);
                a.free(block);
            }
        }
    };
    var heap: Heap = .{ .slot_count = .init(16) };
    const a: Allocator = .{ .ptr = &heap, .vtable = &vtable };
    var gate: std.atomic.Value(u32) = .init(0);
    var failed: std.atomic.Value(bool) = .init(false);
    var threads: [1024]std.Thread = undefined;
    var started: usize = 0;
    defer for (threads[0..started]) |thread| thread.join();
    defer {
        gate.store(1, .release);
        waiting().futexWake(u32, &gate.raw, math.maxInt(u32));
    }
    for (&threads) |*thread| {
        thread.* = std.Thread.spawn(.{ .stack_size = 1024 * 1024 }, Worker.run, .{ a, &gate, &failed }) catch return error.SkipZigTest;
        started += 1;
    }
    gate.store(1, .release);
    waiting().futexWake(u32, &gate.raw, math.maxInt(u32));
    for (threads) |thread| thread.join();
    started = 0;
    try std.testing.expect(!failed.load(.monotonic));
    // At most 1024 blocks of each class were in use.
    try std.testing.expect(heap.slabs.load(.monotonic) <= class_count + 1024 * 4096 / slab_len);
}

test "sizes around every class boundary keep their content" {
    var heap: Heap = .{ .slot_count = .init(2) };
    const a: Allocator = .{ .ptr = &heap, .vtable = &vtable };
    for (0..18) |bits| for ([_]isize{ -1, 0, 1 }) |offset| {
        const len: usize = @intCast(@max(1, (@as(isize, 1) << @intCast(bits)) + offset));
        for ([_]isize{ -1, 0, 1 }) |change| {
            const new_len: usize = @intCast(@max(1, @as(isize, @intCast(len)) * 2 + change));
            const neighbour = try a.alloc(u8, len);
            @memset(neighbour, 1);
            var block = try a.alloc(u8, len);
            for (block, 0..) |*byte, i| byte.* = @truncate(i *% 7);
            if (a.resize(block, new_len)) block.len = new_len else block = try a.realloc(block, new_len);
            @memset(block[@min(len, new_len)..], 9);
            for (block[0..@min(len, new_len)], 0..) |byte, i| try std.testing.expectEqual(@as(u8, @truncate(i *% 7)), byte);
            if (a.remap(block, len)) |smaller| block = smaller else block = try a.realloc(block, len);
            for (block, 0..) |byte, i| try std.testing.expectEqual(@as(u8, @truncate(i *% 7)), byte);
            try std.testing.expect(std.mem.allEqual(u8, neighbour, 1));
            a.free(block);
            a.free(neighbour);
        }
    };
}

test "alignment above the size is kept" {
    var heap: Heap = .{ .slot_count = .init(2) };
    const a: Allocator = .{ .ptr = &heap, .vtable = &vtable };
    inline for (0..19) |bits| {
        const alignment: Alignment = @fromBackingInt(bits);
        var blocks: [3][]align(alignment.toByteUnits()) u8 = undefined;
        for (&blocks, 0..) |*block, i| {
            block.* = try a.alignedAlloc(u8, alignment, 3);
            try std.testing.expect(alignment.check(@intFromPtr(block.ptr)));
            @memset(block.*, @intCast(i));
        }
        for (blocks, 0..) |block, i| try std.testing.expect(std.mem.allEqual(u8, block, @intCast(i)));
        for (blocks) |block| a.free(block);
    }
}

test "a failed mapping is an error and leaves the heap usable" {
    var heap: Heap = .{ .slot_count = .init(2), .maps_left = .init(0) };
    const a: Allocator = .{ .ptr = &heap, .vtable = &vtable };
    for ([_]usize{ 1, 100, 32 * 1024, 32 * 1024 + 1, 1 << 20 }) |len| try std.testing.expectError(error.OutOfMemory, a.alloc(u8, len));
    heap.maps_left.store(1, .monotonic);
    // One chunk, less the slab that safe builds use themselves.
    var blocks: [32][]u8 = undefined;
    var count: usize = 0;
    while (a.alloc(u8, 32 * 1024)) |block| : (count += 1) blocks[count] = block else |_| {}
    try std.testing.expectEqual(if (safety) 30 else 32, count);
    try std.testing.expectError(error.OutOfMemory, a.realloc(blocks[0], 40 * 1024));
    try std.testing.expectError(error.OutOfMemory, a.alloc(u8, 1));
    a.free(blocks[0]);
    blocks[0] = try a.alloc(u8, 32 * 1024);
    heap.maps_left.store(1, .monotonic);
    a.free(try a.alloc(u8, 1));
    for (blocks[0..count]) |block| a.free(block);
}

test "small blocks can take much more than the single slabs hold" {
    var heap: Heap = .{ .slot_count = .init(2) };
    const a: Allocator = .{ .ptr = &heap, .vtable = &vtable };
    const single = lone.count.load(.monotonic);
    // Four times as much, so chunks have to work.
    const blocks = try std.testing.allocator.alloc(*[1024]u8, 4 * Lone.max * slab_len / 1024);
    defer std.testing.allocator.free(blocks);
    for (blocks, 0..) |*block, i| {
        block.* = try a.create([1024]u8);
        block.*.* = @splat(@truncate(i));
    }
    for (blocks, 0..) |block, i| try std.testing.expect(std.mem.allEqual(u8, block, @truncate(i)));
    for (blocks) |block| a.destroy(block);
    try std.testing.expectEqual(single, lone.count.load(.monotonic));
}

test "slabs are mapped alone when there is no room for a chunk" {
    var heap: Heap = .{ .slot_count = .init(2), .largest_map = slab_len, .maps_left = .init(3) };
    const a: Allocator = .{ .ptr = &heap, .vtable = &vtable };
    var blocks: [3 * 16][]u8 = undefined;
    for (&blocks, 0..) |*block, i| {
        block.* = try a.alloc(u8, 4096);
        @memset(block.*, @intCast(i));
    }
    try std.testing.expectError(error.OutOfMemory, a.alloc(u8, 4096));
    for (blocks, 0..) |block, i| try std.testing.expect(std.mem.allEqual(u8, block, @intCast(i)));
    const class = classOf(4096, .@"1");
    const address = @intFromPtr(blocks[20].ptr);
    for (blocks) |block| a.free(block);
    if (safety) try std.testing.expectEqualStrings("memory was freed twice", retire(address, class).?);
    for (&blocks) |*block| block.* = try a.alloc(u8, 4096);
    // Chunks are used again once there is room.
    heap.largest_map = math.maxInt(usize);
    heap.maps_left.store(1, .monotonic);
    const more = try a.alloc(u8, 4096);
    a.free(more);
    for (blocks) |block| a.free(block);
}

test "several heaps can add slabs to the shared list at once" {
    const Adder = struct {
        fn run(list: *Lone, gate: *std.atomic.Value(bool), first: usize) void {
            while (!gate.load(.acquire)) std.atomic.spinLoopHint();
            for (0..Lone.max / 4) |i| _ = list.add((first + i) * slab_len);
        }
    };
    const list = try std.testing.allocator.create(Lone);
    defer std.testing.allocator.destroy(list);
    for (0..200) |_| {
        list.* = .{};
        var gate: std.atomic.Value(bool) = .init(false);
        var threads: [4]std.Thread = undefined;
        for (&threads, 0..) |*thread, i| thread.* = try .spawn(.{}, Adder.run, .{ list, &gate, 1 + i * Lone.max / 4 });
        gate.store(true, .release);
        for (threads) |thread| thread.join();
        for (1..Lone.max + 1) |i| try std.testing.expect(list.stateOf(i * slab_len + 32) != null);
        try std.testing.expect(!list.add((Lone.max + 1) * slab_len));
    }
}

test "mistakes with a block are noticed" {
    if (!safety) return error.SkipZigTest;
    var heap: Heap = .{ .slot_count = .init(2) };
    const a: Allocator = .{ .ptr = &heap, .vtable = &vtable };
    const block = try a.alignedAlloc(u8, .@"8", 100);
    const address = @intFromPtr(block.ptr);
    const class = classOf(100, .@"8");
    const now = struct {
        fn faultNow(at: usize, wanted: usize) ?[]const u8 {
            return fault(at, wanted, stateOf(at).*);
        }
    }.faultNow;
    try std.testing.expectEqual(null, now(address, class));
    try std.testing.expect(now(address, classOf(64, .@"8")) != null);
    try std.testing.expect(now(address, classOf(129, .@"8")) != null);
    try std.testing.expect(now(address, classOf(100, .fromByteUnits(256))) != null);
    for ([_]usize{ 1, 8, 16, 64 }) |offset| try std.testing.expect(now(address + offset, class) != null);
    try std.testing.expect(now(address + 128, class) != null);
    a.free(block);
    try std.testing.expectEqualStrings("memory was freed twice", now(address, class).?);
    // Freed memory does not keep what was in it.
    try std.testing.expect(std.mem.allEqual(u8, @as([*]const u8, @ptrFromInt(address))[8..128], poison));
    const again = try a.alignedAlloc(u8, .@"8", 100);
    try std.testing.expectEqual(address, @intFromPtr(again.ptr));
    try std.testing.expectEqual(null, now(address, class));
    a.free(again);
    // The first of two frees wins, also if both come at once.
    const other = try a.alignedAlloc(u8, .@"8", 100);
    try std.testing.expectEqual(null, retire(@intFromPtr(other.ptr), class));
    try std.testing.expectEqualStrings("memory was freed twice", retire(@intFromPtr(other.ptr), class).?);
}

test allocator {
    try std.heap.testAllocator(allocator);
    try std.heap.testAllocatorAligned(allocator);
    try std.heap.testAllocatorLargeAlignment(allocator);
    try std.heap.testAllocatorAlignedShrink(allocator);
}
