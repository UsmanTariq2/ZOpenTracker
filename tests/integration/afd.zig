//! Socket receives with a deadline on Windows.
//!
//! std.Io.Threaded refuses to run `.net_read` and `.net_receive` with a
//! timeout there (error.ConcurrencyUnavailable). Sending the same AFD request
//! through `.device_io_control` does not help: `Io.operateTimeout` returns on
//! timeout without cancelling the request, whose buffers and status block are
//! on the stack, and `Io.Batch.cancel` waits for a completion before it asks
//! for cancellation, so a silent peer blocks it forever.
//!
//! These requests mirror std's netReadWindows and netReceiveOneWindows, but
//! complete through an event. A request is always finished before its
//! function returns.
const std = @import("std");
const Io = std.Io;
const windows = std.os.windows;
const ntdll = windows.ntdll;
const AFD = windows.AFD;

pub const Error = error{
    Timeout,
    ConnectionResetByPeer,
    ConnectionTimedOut,
    MessageOversize,
    PortUnreachable,
    SystemResources,
    Unexpected,
};

/// Reads from a connected stream socket; 0 means the peer closed it.
pub fn read(io: Io, socket: windows.HANDLE, data: []const []u8, deadline: Io.Clock.Timestamp) Error!usize {
    var buffers: [8]AFD.WSABUF(.@"var") = undefined;
    var count: u32 = 0;
    for (data) |bytes| {
        if (bytes.len == 0) continue;
        if (count == buffers.len) break;
        buffers[count] = .{ .len = @intCast(bytes.len), .buf = bytes.ptr };
        count += 1;
    }
    const info: AFD.RECV_INFO = .{
        .BufferArray = &buffers,
        .BufferCount = count,
        .AfdFlags = .{ .NO_FAST_IO = true, .OVERLAPPED = true },
        .TdiFlags = .{ .NORMAL = true },
    };
    return request(io, socket, windows.IOCTL.AFD.RECEIVE, std.mem.asBytes(&info), deadline);
}

/// Receives one datagram and returns its length.
pub fn receive(io: Io, socket: windows.HANDLE, buffer: []u8, deadline: Io.Clock.Timestamp) Error!usize {
    const buffers: [1]AFD.WSABUF(.@"var") = .{.{ .len = @intCast(buffer.len), .buf = buffer.ptr }};
    while (true) {
        var source: Io.Threaded.PosixAddress = undefined;
        var source_len: windows.ULONG = @sizeOf(Io.Threaded.PosixAddress);
        const info: AFD.RECV_DATAGRAM_INFO = .{
            .BufferArray = &buffers,
            .BufferCount = buffers.len,
            .AfdFlags = .{ .NO_FAST_IO = true, .OVERLAPPED = true },
            .TdiFlags = .{ .NORMAL = true },
            .Address = &source,
            .AddressLength = &source_len,
        };
        return request(io, socket, windows.IOCTL.AFD.RECEIVE_DATAGRAM, std.mem.asBytes(&info), deadline) catch |err| switch (err) {
            // An earlier send reached a closed port. POSIX does not report
            // that on an unconnected socket, so keep waiting here too.
            error.PortUnreachable => if (remainingNs(io, deadline) > 0) continue else error.Timeout,
            else => err,
        };
    }
}

fn remainingNs(io: Io, deadline: Io.Clock.Timestamp) i96 {
    return @max(deadline.durationFromNow(io).raw.nanoseconds, 0);
}

fn request(io: Io, socket: windows.HANDLE, code: windows.CTL_CODE, info: []const u8, deadline: Io.Clock.Timestamp) Error!usize {
    var event: windows.HANDLE = undefined;
    switch (ntdll.NtCreateEvent(&event, windows.ACCESS_MASK.Specific.Event.ALL_ACCESS, null, .Notification, .FALSE)) {
        .SUCCESS => {},
        else => |status| return windows.unexpectedStatus(status),
    }
    defer windows.CloseHandle(event);

    var iosb: windows.IO_STATUS_BLOCK = undefined;
    var status = ntdll.NtDeviceIoControlFile(socket, event, null, null, &iosb, code, info.ptr, @intCast(info.len), null, 0);
    if (status == .PENDING) {
        // Negative intervals are relative, in units of 100 ns.
        const interval: windows.LARGE_INTEGER = @intCast(-@divTrunc(remainingNs(io, deadline), 100));
        if (ntdll.NtWaitForSingleObject(event, .FALSE, &interval) != .SUCCESS) {
            // The kernel owns the buffers and `iosb` until the request
            // completes, so cancel it and wait for that. It may still have
            // completed normally just before; its data is then returned.
            var cancel_iosb: windows.IO_STATUS_BLOCK = undefined;
            _ = ntdll.NtCancelIoFileEx(socket, &iosb, &cancel_iosb);
            if (ntdll.NtWaitForSingleObject(event, .FALSE, null) != .SUCCESS)
                @panic("cannot wait for a cancelled socket request");
        }
        status = iosb.u.Status;
    }
    return switch (status) {
        .SUCCESS => iosb.Information,
        .CANCELLED => error.Timeout, // only the deadline above cancels
        .CONNECTION_RESET,
        .CONNECTION_ABORTED,
        .CONNECTION_DISCONNECTED,
        .REMOTE_DISCONNECT,
        .LOCAL_DISCONNECT,
        => error.ConnectionResetByPeer,
        .IO_TIMEOUT => error.ConnectionTimedOut,
        .BUFFER_OVERFLOW => error.MessageOversize,
        .PORT_UNREACHABLE => error.PortUnreachable,
        .INSUFFICIENT_RESOURCES => error.SystemResources,
        else => windows.unexpectedStatus(status),
    };
}
