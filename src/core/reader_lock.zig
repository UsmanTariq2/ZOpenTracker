//! A lock for data that every request reads and hardly anything changes.
const std = @import("std");
const features = @import("features");

/// Like `std.Io.RwLock`, but a reader counts itself in a cache line that is
/// normally its own, so readers on many cores do not slow each other down. The
/// price is a writer that looks at every slot.
///
/// A waiting writer keeps new readers out. So a thread must not take the lock
/// again while it reads.
pub const ReaderLock = struct {
    slots: [slot_count]Slot = @splat(.{}),
    /// 1 while a writer waits or works. Readers only read it.
    writing: std.atomic.Value(u32) align(std.atomic.cache_line) = .init(0),
    writers: std.Io.Mutex align(std.atomic.cache_line) = .init,

    const slot_count = if (features.embedded) 16 else 512;
    const Slot = struct { readers: std.atomic.Value(u32) align(std.atomic.cache_line) = .init(0) };

    /// Threads that start together have consecutive numbers and so different
    /// slots. Sharing one only costs time.
    fn slot(self: *ReaderLock) *std.atomic.Value(u32) {
        return &self.slots[@as(usize, @intCast(std.Thread.getCurrentId())) % slot_count].readers;
    }

    pub fn lockShared(self: *ReaderLock, io: std.Io) void {
        const readers = self.slot();
        while (true) {
            // Either this reader sees the writer or the writer sees this
            // reader: both store first and then load, all `seq_cst`.
            _ = readers.fetchAdd(1, .seq_cst);
            if (self.writing.load(.seq_cst) == 0) return;
            self.leave(io, readers);
            io.futexWaitUncancelable(u32, &self.writing.raw, 1);
        }
    }

    /// By the thread that locked.
    pub fn unlockShared(self: *ReaderLock, io: std.Io) void {
        self.leave(io, self.slot());
    }

    fn leave(self: *ReaderLock, io: std.Io, readers: *std.atomic.Value(u32)) void {
        if (readers.fetchSub(1, .seq_cst) == 1 and self.writing.load(.seq_cst) != 0)
            io.futexWake(u32, &readers.raw, 1);
    }

    pub fn lock(self: *ReaderLock, io: std.Io) void {
        self.writers.lockUncancelable(io);
        self.writing.store(1, .seq_cst);
        for (&self.slots) |*item| while (true) {
            const readers = item.readers.load(.seq_cst);
            if (readers == 0) break;
            io.futexWaitUncancelable(u32, &item.readers.raw, readers);
        };
    }

    pub fn unlock(self: *ReaderLock, io: std.Io) void {
        self.writing.store(0, .seq_cst);
        io.futexWake(u32, &self.writing.raw, std.math.maxInt(u32));
        self.writers.unlock(io);
    }
};

test "reader lock: readers share, and a writer is alone" {
    const io = std.testing.io;
    const Shared = struct {
        lock: ReaderLock = .{},
        // Plain memory: a reader inside a write would see them differ.
        values: [2]u64 = @splat(0),
        torn: std.atomic.Value(bool) = .init(false),

        fn read(self: *@This()) std.Io.Cancelable!void {
            for (0..5_000) |_| {
                self.lock.lockShared(std.testing.io);
                defer self.lock.unlockShared(std.testing.io);
                if (self.values[0] != self.values[1]) self.torn.store(true, .monotonic);
            }
        }

        fn write(self: *@This()) std.Io.Cancelable!void {
            for (0..500) |_| {
                self.lock.lock(std.testing.io);
                defer self.lock.unlock(std.testing.io);
                self.values[0] += 1;
                std.Thread.yield() catch {};
                self.values[1] += 1;
            }
        }
    };
    const shared = try std.testing.allocator.create(Shared);
    defer std.testing.allocator.destroy(shared);
    shared.* = .{};
    var tasks: std.Io.Group = .init;
    errdefer tasks.cancel(io);
    for (0..6) |_| try tasks.concurrent(io, Shared.read, .{shared});
    for (0..2) |_| try tasks.concurrent(io, Shared.write, .{shared});
    try tasks.await(io);
    try std.testing.expect(!shared.torn.load(.monotonic));
    try std.testing.expectEqual([2]u64{ 1000, 1000 }, shared.values);
}

test "reader lock: a second reader does not wait for the first" {
    const io = std.testing.io;
    var lock: ReaderLock = .{};
    lock.lockShared(io);
    defer lock.unlockShared(io);
    var other = try io.concurrent(struct {
        fn run(shared: *ReaderLock) void {
            shared.lockShared(std.testing.io);
            shared.unlockShared(std.testing.io);
        }
    }.run, .{&lock});
    other.await(io);
}
