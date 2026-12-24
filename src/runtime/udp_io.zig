//! UDP worker I/O backends. The tracker logic sees one interface: a handler
//! is called for every received datagram with a `Sink` for its replies.
//!
//! - `blocking`: one recvfrom/sendto per datagram (every platform).
//! - `mmsg`: recvmmsg + sendmmsg batches (Linux).
//! - `uring`: one io_uring per worker with multishot recvmsg into a provided
//!   buffer ring; replies are SENDMSG SQEs submitted with the next wait, so
//!   one io_uring_enter both sends and receives (Linux).
//!
//! See docs/udp-architecture.md for selection rules and sizing.
const std = @import("std");
const builtin = @import("builtin");
const listener = @import("listener.zig");

const is_linux = builtin.os.tag == .linux;
const linux = std.os.linux;

pub const Backend = enum { blocking, mmsg, uring };

/// Called once per received datagram. `datagram` is null for a datagram the
/// backend could not decode (truncated, bad source address).
pub const Handler = struct {
    context: *anyopaque,
    handle: *const fn (
        context: *anyopaque,
        sink: Sink,
        worker_index: usize,
        datagram: ?listener.IncomingDatagram,
    ) void,
    /// Replies the backend could not send (full send buffer, no free slot).
    dropped: *const fn (context: *anyopaque, worker_index: usize, count: usize) void,
    /// io_uring receive buffer exhaustion (ENOBUFS); datagrams stay queued in
    /// the socket until buffers return, or are dropped by the kernel.
    buffers_exhausted: *const fn (context: *anyopaque, worker_index: usize) void,
    stopping: *const std.atomic.Value(bool),
};

/// Where a reply goes. `send` copies `bytes`; the caller's buffer may be
/// reused at once.
pub const Sink = struct {
    socket: listener.UdpSocket,
    /// Source address for replies: where the request was sent.
    from: ?[16]u8 = null,
    target: union(enum) {
        direct,
        mmsg: *listener.LinuxSendBatch,
        uring: *UringWorker,
    } = .direct,

    pub fn send(
        self: Sink,
        io: std.Io,
        destination: *const std.Io.net.IpAddress,
        bytes: []const u8,
    ) !void {
        switch (self.target) {
            .direct => return self.socket.sendFrom(io, self.from, destination, bytes),
            .mmsg => |batch| if (comptime is_linux) {
                batch.unreported_drops += try batch.queue(self.socket, self.from, destination.*, bytes);
            } else unreachable,
            .uring => |worker| if (comptime is_linux) {
                try worker.queueSend(self.from, destination.*, bytes);
            } else unreachable,
        }
    }
};

/// What one worker receives into and answers from.
pub const WorkerMemory = if (is_linux) struct {
    batch: listener.LinuxBatch,
    replies: listener.LinuxSendBatch,

    /// For all workers at once, before they start: hundreds of threads that
    /// allocate at the same time wait for each other for seconds.
    pub fn alloc(allocator: std.mem.Allocator, workers: usize) ![]WorkerMemory {
        // Safe builds fill what `Allocator.alloc` returns. This leaves the
        // pages untouched, and so unused, until datagrams arrive.
        const bytes = allocator.rawAlloc(workers * @sizeOf(WorkerMemory), .of(WorkerMemory), @returnAddress()) orelse return error.OutOfMemory;
        const all: [*]WorkerMemory = @ptrCast(@alignCast(bytes));
        return all[0..workers];
    }

    pub fn free(allocator: std.mem.Allocator, all: []WorkerMemory) void {
        allocator.rawFree(@ptrCast(all), .of(WorkerMemory), @returnAddress());
    }
} else struct {
    pub fn alloc(allocator: std.mem.Allocator, workers: usize) ![]WorkerMemory {
        return allocator.alloc(WorkerMemory, workers);
    }

    pub fn free(allocator: std.mem.Allocator, all: []WorkerMemory) void {
        allocator.free(all);
    }
};

pub const WorkerOptions = struct {
    memory: *WorkerMemory,
    backend: Backend,
    batch_size: u8,
    worker_index: usize,
    /// Receive buffer ring entries for `uring` (power of two).
    uring_buffers: u16 = 256,
};

/// Runs one worker until `handler.stopping`. Allocates its ring
/// memory from `allocator` (heap, not the thread stack).
pub fn runWorker(
    allocator: std.mem.Allocator,
    io: std.Io,
    socket: listener.UdpSocket,
    options: WorkerOptions,
    handler: Handler,
) void {
    switch (options.backend) {
        .blocking => runBlocking(io, socket, options.worker_index, handler),
        .mmsg => if (comptime is_linux) {
            runMmsgOrBlocking(io, socket, options, handler);
        } else runBlocking(io, socket, options.worker_index, handler),
        .uring => if (comptime is_linux) {
            runUring(allocator, io, socket, options, handler) catch |err| {
                std.log.scoped(.udp).warn(
                    "UDP worker {d}: io_uring stopped ({s}); continuing with recvmmsg",
                    .{ options.worker_index, @errorName(err) },
                );
                runMmsgOrBlocking(io, socket, options, handler);
            };
        } else runBlocking(io, socket, options.worker_index, handler),
    }
}

fn runMmsgOrBlocking(
    io: std.Io,
    socket: listener.UdpSocket,
    options: WorkerOptions,
    handler: Handler,
) void {
    runMmsg(io, socket, options, handler) catch |err| {
        std.log.scoped(.udp).warn(
            "UDP worker {d}: recvmmsg stopped ({s}); continuing with one datagram per call",
            .{ options.worker_index, @errorName(err) },
        );
        runBlocking(io, socket, options.worker_index, handler);
    };
}

fn runBlocking(io: std.Io, socket: listener.UdpSocket, worker_index: usize, handler: Handler) void {
    var buffer: [2048]u8 = undefined;
    var sink: Sink = .{ .socket = socket };
    while (!handler.stopping.load(.acquire)) {
        const incoming = socket.receiveTimeout(io, &buffer, 100) catch |err| switch (err) {
            error.ReceiveTimeout => continue,
            else => {
                handler.handle(handler.context, sink, worker_index, null);
                continue;
            },
        } orelse continue;
        sink.from = incoming.to;
        handler.handle(handler.context, sink, worker_index, if (incoming.truncated) null else incoming);
    }
}

fn runMmsg(
    io: std.Io,
    socket: listener.UdpSocket,
    options: WorkerOptions,
    handler: Handler,
) !void {
    if (comptime !is_linux) unreachable;
    const batch = &options.memory.batch;
    const replies = &options.memory.replies;
    batch.init(@max(options.batch_size, 2));
    replies.init();
    var sink: Sink = .{ .socket = socket, .target = .{ .mmsg = replies } };
    _ = io;
    while (!handler.stopping.load(.acquire)) {
        // A host that refuses recvmmsg (seccomp) falls back to blocking.
        const n = try batch.receive(socket);
        for (0..n) |i| {
            const incoming = batch.at(i);
            sink.from = if (incoming) |datagram| datagram.to else null;
            handler.handle(handler.context, sink, options.worker_index, incoming);
        }
        const dropped = replies.flush(socket) + replies.unreported_drops;
        replies.unreported_drops = 0;
        if (dropped != 0) handler.dropped(handler.context, options.worker_index, dropped);
    }
}

// ---------------------------------------------------------------- io_uring

const user_data_receive: u64 = 1;
const user_data_timeout: u64 = 2;
const user_data_cancel: u64 = 3;
const user_data_send_base: u64 = 1 << 32;
const buffer_group: u16 = 0;
const receive_slot_bytes = 2048;
const ring_entries = 128;
/// SQEs replies may not take, so re-arming the receive and the tick, or
/// cancelling at shutdown, always finds room.
const reserved_entries = 4;
/// Replies in flight per ring; one pass reaps at most `ring_entries`
/// receives, so this covers a full pass with headroom.
const send_slots = 256;

/// Whether this kernel and sandbox allow the `uring` backend, with a reason
/// when not. Creates and frees a throwaway ring with the worker's setup
/// flags and checks the opcodes and a provided buffer ring.
pub fn probeUring() ?[]const u8 {
    if (comptime !is_linux) return "io_uring is Linux-only";
    var ring = createRing() catch |err| return switch (err) {
        error.PermissionDenied => "io_uring is blocked (kernel.io_uring_disabled or a seccomp profile)",
        error.SystemOutdated => "io_uring_setup is not available",
        error.ArgumentsInvalid => "io_uring rejected SINGLE_ISSUER/DEFER_TASKRUN/COOP_TASKRUN",
        else => "io_uring setup failed",
    };
    defer ring.deinit();
    const probe = ring.get_probe() catch return "io_uring opcode probe failed";
    for ([_]linux.IORING_OP{ .RECVMSG, .SENDMSG, .TIMEOUT, .ASYNC_CANCEL }) |op| {
        if (!probe.is_supported(op)) return "io_uring lacks RECVMSG/SENDMSG/TIMEOUT/ASYNC_CANCEL";
    }
    const br = linux.IoUring.setup_buf_ring(ring.fd, 32, buffer_group, .{ .inc = false }) catch
        return "io_uring provided buffer rings are unavailable";
    linux.IoUring.free_buf_ring(ring.fd, br, 32, buffer_group);
    return null;
}

fn createRing() !linux.IoUring {
    var params = std.mem.zeroInit(linux.io_uring_params, .{
        .flags = linux.IORING_SETUP_SINGLE_ISSUER |
            linux.IORING_SETUP_DEFER_TASKRUN |
            linux.IORING_SETUP_COOP_TASKRUN |
            linux.IORING_SETUP_SUBMIT_ALL |
            linux.IORING_SETUP_CQSIZE,
        .cq_entries = ring_entries * 2,
    });
    return linux.IoUring.init_params(ring_entries, &params);
}

/// Receive buffer ring entries: half the socket receive buffer in 2 KiB
/// slots, between 32 and 1024, as a power of two (4 MiB SO_RCVBUF: 1024
/// entries, 2 MiB per worker; 256 KiB: 64 entries).
pub fn uringBufferCount(receive_buffer_bytes: u32) u16 {
    const wanted: u32 = receive_buffer_bytes / 2 / receive_slot_bytes;
    const clamped = std.math.clamp(wanted, 32, 1024);
    return @intCast(std.math.floorPowerOfTwo(u32, clamped));
}

const SendSlot = struct {
    message: linux.msghdr_const,
    vector: std.posix.iovec_const,
    destination: linux.sockaddr.in6,
    control: listener.PacketInfo,
    bytes: [listener.LinuxSendBatch.max_datagram]u8,
};

const tick: linux.kernel_timespec = .{ .sec = 0, .nsec = 100 * std.time.ns_per_ms };

pub const UringWorker = struct {
    ring: linux.IoUring,
    buffers: []align(std.heap.page_size_min) u8,
    buffer_ring: *align(std.heap.page_size_min) linux.io_uring_buf_ring,
    buffer_count: u16,
    receive_template: linux.msghdr,
    slots: []SendSlot,
    free_slots: []u16,
    free_len: usize,
    dropped_sends: usize = 0,
    receive_armed: bool = false,
    tick_armed: bool = false,
    socket: listener.UdpSocket,
    /// Overflow path when no send slot or SQE is free.
    direct: *listener.LinuxSendBatch,

    fn queueSend(self: *UringWorker, from: ?[16]u8, destination: std.Io.net.IpAddress, bytes: []const u8) !void {
        const ip6 = switch (destination) {
            .ip6 => |value| value,
            .ip4 => return error.Ipv6AddressRequired,
        };
        if (bytes.len > listener.LinuxSendBatch.max_datagram) return error.MessageOversize;
        // Out of send slots (more replies than one ring pass reaps) or SQ
        // full: send this one with a plain nonblocking sendmsg instead of
        // dropping it.
        if (self.free_len == 0 or self.ring.sq_ready() + reserved_entries >= self.ring.sq.sqes.len) {
            self.dropped_sends += self.direct.queue(self.socket, from, destination, bytes) catch 1;
            return;
        }
        self.free_len -= 1;
        const index = self.free_slots[self.free_len];
        const slot = &self.slots[index];
        @memcpy(slot.bytes[0..bytes.len], bytes);
        slot.destination = .{
            .port = std.mem.nativeToBig(u16, ip6.port),
            .flowinfo = ip6.flow,
            .addr = ip6.bytes,
            .scope_id = ip6.interface.index,
        };
        slot.vector = .{ .base = &slot.bytes, .len = bytes.len };
        if (from) |address| slot.control = .from(address);
        slot.message = .{
            .name = @ptrCast(&slot.destination),
            .namelen = @sizeOf(linux.sockaddr.in6),
            .iov = @ptrCast(&slot.vector),
            .iovlen = 1,
            .control = if (from != null) &slot.control else null,
            .controllen = if (from != null) @sizeOf(listener.PacketInfo) else 0,
            .flags = 0,
        };
        const sqe = self.ring.sendmsg(user_data_send_base + index, 0, &slot.message, linux.MSG.NOSIGNAL) catch unreachable;
        sqe.flags |= linux.IOSQE_FIXED_FILE;
    }

    fn armReceive(self: *UringWorker) !void {
        const sqe = try self.ring.get_sqe();
        sqe.prep_recvmsg_multishot(0, &self.receive_template, linux.MSG.TRUNC);
        sqe.flags |= linux.IOSQE_FIXED_FILE | linux.IOSQE_BUFFER_SELECT;
        sqe.buf_index = buffer_group;
        sqe.user_data = user_data_receive;
        self.receive_armed = true;
    }

    fn armTick(self: *UringWorker) !void {
        _ = try self.ring.timeout(user_data_timeout, &tick, 0, 0);
        self.tick_armed = true;
    }

    fn finishSend(self: *UringWorker, cqe: linux.io_uring_cqe) void {
        if (cqe.res < 0) self.dropped_sends += 1;
        self.free_slots[self.free_len] = @intCast(cqe.user_data - user_data_send_base);
        self.free_len += 1;
    }

    /// Cancels the receive and the tick, waits until the kernel holds
    /// neither the send slots nor the buffers, and drops the ring's
    /// reference to the socket. The kernel tears a closed ring down
    /// asynchronously: without this the port stays bound after the process
    /// has closed the socket (or exited), and a restart fails with
    /// AddressInUse.
    fn quiesce(self: *UringWorker) void {
        if (self.ring.get_sqe()) |sqe| {
            sqe.prep_cancel(0, linux.IORING_ASYNC_CANCEL_ANY | linux.IORING_ASYNC_CANCEL_ALL);
            sqe.user_data = user_data_cancel;
        } else |_| {}
        var cqes: [ring_entries]linux.io_uring_cqe = undefined;
        while (self.receive_armed or self.tick_armed or self.free_len < send_slots) {
            _ = self.ring.submit_and_wait(1) catch |err| switch (err) {
                error.SignalInterrupt, error.CompletionQueueOvercommitted => {},
                else => break,
            };
            const count = self.ring.copy_cqes(&cqes, 0) catch break;
            for (cqes[0..count]) |cqe| switch (cqe.user_data) {
                user_data_receive => if (cqe.flags & linux.IORING_CQE_F_MORE == 0) {
                    self.receive_armed = false;
                },
                user_data_timeout => self.tick_armed = false,
                user_data_cancel => {},
                else => self.finishSend(cqe),
            };
        }
        self.ring.unregister_files() catch {};
    }

    fn returnBuffer(self: *UringWorker, id: u16) void {
        const start = @as(usize, id) * receive_slot_bytes;
        linux.IoUring.buf_ring_add(
            self.buffer_ring,
            self.buffers[start..][0..receive_slot_bytes],
            id,
            linux.IoUring.buf_ring_mask(self.buffer_count),
            0,
        );
        linux.IoUring.buf_ring_advance(self.buffer_ring, 1);
    }

    /// Decodes one multishot recvmsg buffer: header, name, control, payload.
    fn datagram(self: *UringWorker, id: u16, length: usize) ?listener.IncomingDatagram {
        const start = @as(usize, id) * receive_slot_bytes;
        const buffer = self.buffers[start..][0..length];
        const header_len = @sizeOf(linux.io_uring_recvmsg_out);
        const name_len = self.receive_template.namelen;
        const payload_start = header_len + name_len + self.receive_template.controllen;
        if (buffer.len < payload_start) return null;
        const out: *align(1) const linux.io_uring_recvmsg_out = @ptrCast(buffer.ptr);
        if (out.namelen < @sizeOf(linux.sockaddr.in6) or out.flags & linux.MSG.TRUNC != 0)
            return null;
        const source: *align(1) const linux.sockaddr.in6 = @ptrCast(buffer.ptr + header_len);
        if (source.family != linux.AF.INET6) return null;
        const control: *align(1) const listener.PacketInfo = @ptrCast(buffer.ptr + header_len + name_len);
        const payload_len = @min(out.payloadlen, buffer.len - payload_start);
        return .{
            .from = .{ .ip6 = .{
                .port = std.mem.bigToNative(u16, source.port),
                .bytes = source.addr,
                .flow = source.flowinfo,
                .interface = .{ .index = source.scope_id },
            } },
            .data = buffer[payload_start..][0..payload_len],
            .truncated = false,
            .to = control.destination(out.controllen),
        };
    }
};

fn runUring(
    allocator: std.mem.Allocator,
    io: std.Io,
    socket: listener.UdpSocket,
    options: WorkerOptions,
    handler: Handler,
) !void {
    if (comptime !is_linux) unreachable;
    _ = io;
    // SINGLE_ISSUER: the ring belongs to this thread from creation on.
    var worker: UringWorker = undefined;
    worker.ring = try createRing();
    defer worker.ring.deinit();
    try worker.ring.register_files(&.{socket.handle.standard.handle});

    worker.buffer_count = options.uring_buffers;
    worker.buffers = try allocator.alignedAlloc(
        u8,
        .fromByteUnits(std.heap.page_size_min),
        @as(usize, worker.buffer_count) * receive_slot_bytes,
    );
    defer allocator.free(worker.buffers);
    worker.buffer_ring = try linux.IoUring.setup_buf_ring(worker.ring.fd, worker.buffer_count, buffer_group, .{ .inc = false });
    defer linux.IoUring.free_buf_ring(worker.ring.fd, worker.buffer_ring, worker.buffer_count, buffer_group);
    linux.IoUring.buf_ring_init(worker.buffer_ring);
    for (0..worker.buffer_count) |i| {
        const id: u16 = @intCast(i);
        linux.IoUring.buf_ring_add(
            worker.buffer_ring,
            worker.buffers[i * receive_slot_bytes ..][0..receive_slot_bytes],
            id,
            linux.IoUring.buf_ring_mask(worker.buffer_count),
            id,
        );
    }
    linux.IoUring.buf_ring_advance(worker.buffer_ring, worker.buffer_count);

    worker.slots = try allocator.alloc(SendSlot, send_slots);
    defer allocator.free(worker.slots);
    worker.free_slots = try allocator.alloc(u16, send_slots);
    defer allocator.free(worker.free_slots);
    for (worker.free_slots, 0..) |*slot, i| slot.* = @intCast(i);
    worker.free_len = send_slots;
    worker.socket = socket;
    worker.direct = &options.memory.replies;
    worker.direct.init();
    worker.dropped_sends = 0;
    worker.receive_template = std.mem.zeroes(linux.msghdr);
    worker.receive_template.namelen = @sizeOf(linux.sockaddr.in6);
    worker.receive_template.controllen = @sizeOf(listener.PacketInfo);

    var sink: Sink = .{ .socket = socket, .target = .{ .uring = &worker } };
    worker.receive_armed = false;
    worker.tick_armed = false;
    defer worker.quiesce();
    try worker.armReceive();
    try worker.armTick();

    var cqes: [ring_entries]linux.io_uring_cqe = undefined;
    while (!handler.stopping.load(.acquire)) {
        // Submits queued replies and re-arms, then waits for at least one
        // completion: a datagram, a finished send or the 100 ms tick.
        _ = worker.ring.submit_and_wait(1) catch |err| switch (err) {
            // Overcommitted: reap completions below, then submit again.
            error.SignalInterrupt, error.CompletionQueueOvercommitted => {},
            else => return err,
        };
        const count = try worker.ring.copy_cqes(&cqes, 0);
        for (cqes[0..count]) |cqe| {
            switch (cqe.user_data) {
                user_data_receive => {
                    if (cqe.res >= 0 and cqe.flags & linux.IORING_CQE_F_BUFFER != 0) {
                        const id = try cqe.buffer_id();
                        const incoming = worker.datagram(id, @intCast(cqe.res));
                        sink.from = if (incoming) |datagram| datagram.to else null;
                        handler.handle(handler.context, sink, options.worker_index, incoming);
                        worker.returnBuffer(id);
                    } else if (cqe.err() == .NOBUFS) {
                        handler.buffers_exhausted(handler.context, options.worker_index);
                    } else if (cqe.res < 0) {
                        handler.handle(handler.context, sink, options.worker_index, null);
                    }
                    // Multishot ended (buffers ran out, error, overflow): re-arm.
                    if (cqe.flags & linux.IORING_CQE_F_MORE == 0) {
                        worker.receive_armed = false;
                        try worker.armReceive();
                    }
                },
                user_data_timeout => {
                    worker.tick_armed = false;
                    try worker.armTick();
                },
                else => worker.finishSend(cqe),
            }
        }
        worker.dropped_sends += worker.direct.flush(socket);
        if (worker.dropped_sends != 0) {
            handler.dropped(handler.context, options.worker_index, worker.dropped_sends);
            worker.dropped_sends = 0;
        }
    }
}

test "uring buffer count sizing" {
    try std.testing.expectEqual(@as(u16, 1024), uringBufferCount(4 * 1024 * 1024));
    try std.testing.expectEqual(@as(u16, 64), uringBufferCount(256 * 1024));
    try std.testing.expectEqual(@as(u16, 32), uringBufferCount(64 * 1024));
    try std.testing.expectEqual(@as(u16, 1024), uringBufferCount(64 * 1024 * 1024));
}

const EchoTest = struct {
    stopping: std.atomic.Value(bool) = .init(false),
    io: std.Io,
    dropped: std.atomic.Value(usize) = .init(0),

    fn handle(context: *anyopaque, sink: Sink, _: usize, datagram: ?listener.IncomingDatagram) void {
        const self: *EchoTest = @ptrCast(@alignCast(context));
        const incoming = datagram orelse return;
        sink.send(self.io, &incoming.from, incoming.data) catch {
            _ = self.dropped.fetchAdd(1, .monotonic);
        };
    }
    fn drop(context: *anyopaque, _: usize, count: usize) void {
        const self: *EchoTest = @ptrCast(@alignCast(context));
        _ = self.dropped.fetchAdd(count, .monotonic);
    }
    fn exhausted(_: *anyopaque, _: usize) void {}

    fn run(self: *EchoTest, socket: listener.UdpSocket, backend: Backend) void {
        const memory = WorkerMemory.alloc(std.testing.allocator, 1) catch unreachable;
        defer WorkerMemory.free(std.testing.allocator, memory);
        runWorker(std.heap.page_allocator, self.io, socket, .{
            .memory = &memory[0],
            .backend = backend,
            .batch_size = 16,
            .worker_index = 0,
            .uring_buffers = 32,
        }, .{
            .context = self,
            .handle = handle,
            .dropped = drop,
            .buffers_exhausted = exhausted,
            .stopping = &self.stopping,
        });
    }
};

test "every backend answers bursts and releases the port on shutdown" {
    if (comptime !is_linux) return error.SkipZigTest;
    const io = std.testing.io;
    for ([_]Backend{ .blocking, .mmsg, .uring }) |backend| {
        if (backend == .uring and probeUring() != null) continue;
        var port: u16 = 0;
        // Rebinding the same port at once, without address reuse, is what a
        // tracker restart does.
        for (0..20) |_| {
            var server = try listener.bindUdp(io, .{ .ip6 = .loopback(port) }, true);
            port = try listener.boundPort(server.raw());
            try server.setReceiveTimeoutMilliseconds(100);
            var client = listener.bindUdp(io, .{ .ip6 = .loopback(0) }, true) catch |err| {
                server.close(io);
                return err;
            };
            defer client.close(io);
            var echo: EchoTest = .{ .io = io };
            const thread = std.Thread.spawn(.{}, EchoTest.run, .{ &echo, server, backend }) catch |err| {
                server.close(io);
                return err;
            };
            defer {
                echo.stopping.store(true, .release);
                thread.join();
                server.close(io);
            }
            // More datagrams than buffer ring entries (32).
            const destination: std.Io.net.IpAddress = .{ .ip6 = .loopback(port) };
            for (0..100) |i| try client.send(io, &destination, &.{ @intCast(i), 0xee });
            var seen: [100]bool = @splat(false);
            var buffer: [64]u8 = undefined;
            for (0..100) |_| {
                const reply = (try client.receiveTimeout(io, &buffer, 2000)) orelse return error.ReplyLost;
                try std.testing.expectEqual(@as(usize, 2), reply.data.len);
                seen[reply.data[0]] = true;
            }
            try std.testing.expect(std.mem.allEqual(bool, &seen, true));
            try std.testing.expectEqual(@as(usize, 0), echo.dropped.load(.monotonic));
        }
    }
}
