const std = @import("std");
const builtin = @import("builtin");

const native_windows = builtin.os.tag == .windows;

const WinSock = struct {
    const Socket = usize;
    const invalid_socket = std.math.maxInt(Socket);
    const socket_error = -1;
    const af_inet6 = 23;
    const sock_stream = 1;
    const sock_dgram = 2;
    const ipproto_tcp = 6;
    const ipproto_udp = 17;
    const ipproto_ipv6 = 41;
    const ipv6_v6only = 27;
    const sol_socket = 0xffff;
    const so_exclusiveaddruse: c_int = -5;
    const so_sndbuf = 0x1001;
    const so_rcvbuf = 0x1002;
    const so_rcvtimeo = 0x1006;
    const tcp_nodelay = 1;
    const wsa_flag_overlapped = 1;
    const wsa_flag_no_handle_inherit = 0x80;
    const handle_flag_inherit = 1;
    const poll_read_normal = 0x0100;
    const poll_write_normal = 0x0010;
    const msg_peek = 2;
    const fionbio: c_long = @bitCast(@as(c_ulong, 0x8004667e));
    const wsae_would_block = 10035;
    const wsae_connection_reset = 10054;
    const wsae_timed_out = 10060;

    const WsaPollFd = extern struct {
        socket: Socket,
        events: i16,
        revents: i16,
    };

    const Address6 = extern struct {
        family: u16 = af_inet6,
        port: u16,
        flow_info: u32 = 0,
        bytes: [16]u8,
        scope_id: u32 = 0,
    };

    extern "ws2_32" fn WSAStartup(version: u16, data: *anyopaque) callconv(.winapi) c_int;
    extern "ws2_32" fn WSASocketW(
        af: c_int,
        socket_type: c_int,
        protocol: c_int,
        protocol_info: ?*anyopaque,
        group: u32,
        flags: u32,
    ) callconv(.winapi) Socket;
    extern "ws2_32" fn setsockopt(
        socket: Socket,
        level: c_int,
        option_name: c_int,
        option_value: [*]const u8,
        option_length: c_int,
    ) callconv(.winapi) c_int;
    extern "ws2_32" fn getsockopt(
        socket: Socket,
        level: c_int,
        option_name: c_int,
        option_value: [*]u8,
        option_length: *c_int,
    ) callconv(.winapi) c_int;
    extern "ws2_32" fn bind(
        socket: Socket,
        address: *const anyopaque,
        address_length: c_int,
    ) callconv(.winapi) c_int;
    extern "ws2_32" fn getsockname(socket: Socket, address: *anyopaque, address_length: *c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn listen(socket: Socket, backlog: c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn accept(
        socket: Socket,
        address: *anyopaque,
        address_length: *c_int,
    ) callconv(.winapi) Socket;
    extern "ws2_32" fn recv(
        socket: Socket,
        buffer: [*]u8,
        length: c_int,
        flags: c_int,
    ) callconv(.winapi) c_int;
    extern "ws2_32" fn send(
        socket: Socket,
        buffer: [*]const u8,
        length: c_int,
        flags: c_int,
    ) callconv(.winapi) c_int;
    extern "ws2_32" fn recvfrom(
        socket: Socket,
        buffer: [*]u8,
        length: c_int,
        flags: c_int,
        source: *anyopaque,
        source_length: *c_int,
    ) callconv(.winapi) c_int;
    extern "ws2_32" fn sendto(
        socket: Socket,
        buffer: [*]const u8,
        length: c_int,
        flags: c_int,
        destination: *const anyopaque,
        destination_length: c_int,
    ) callconv(.winapi) c_int;
    extern "ws2_32" fn shutdown(socket: Socket, how: c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn ioctlsocket(socket: Socket, command: c_long, argument: *c_ulong) callconv(.winapi) c_int;
    extern "ws2_32" fn closesocket(socket: Socket) callconv(.winapi) c_int;
    extern "ws2_32" fn WSAIoctl(
        socket: Socket,
        control_code: u32,
        in_buffer: ?*const anyopaque,
        in_size: u32,
        out_buffer: ?*anyopaque,
        out_size: u32,
        returned: *u32,
        overlapped: ?*anyopaque,
        completion: ?*anyopaque,
    ) callconv(.winapi) c_int;
    /// _WSAIOW(IOC_VENDOR, 12) and _WSAIOW(IOC_VENDOR, 15)
    const sio_udp_connreset: u32 = 0x9800000C;
    const sio_udp_netreset: u32 = 0x9800000F;

    /// Without this, an ICMP port- or network-unreachable (which a spoofed
    /// request can provoke) makes the next recvfrom on the shared socket
    /// fail with WSAECONNRESET or WSAENETRESET.
    fn disableUdpConnectionReset(socket: Socket) !void {
        for ([_]u32{ sio_udp_connreset, sio_udp_netreset }) |code| {
            const enabled: u32 = 0;
            var returned: u32 = 0;
            if (WSAIoctl(
                socket,
                code,
                &enabled,
                @sizeOf(u32),
                null,
                0,
                &returned,
                null,
                null,
            ) == socket_error) return error.WinSockIoctlFailed;
        }
    }
    extern "ws2_32" fn WSAGetLastError() callconv(.winapi) c_int;
    extern "ws2_32" fn WSAPoll(
        descriptors: [*]WsaPollFd,
        count: u32,
        timeout_milliseconds: c_int,
    ) callconv(.winapi) c_int;

    extern "kernel32" fn SetHandleInformation(object: Socket, mask: u32, flags: u32) callconv(.winapi) c_int;

    /// Keeps child processes from getting the socket. `accept` has no flag for
    /// it. A failure does no harm to the client, so it is not refused.
    fn disableInheritance(socket: Socket) void {
        _ = SetHandleInformation(socket, handle_flag_inherit, 0);
    }

    fn setNonblocking(socket: Socket) !void {
        var enabled: c_ulong = 1;
        if (ioctlsocket(socket, fionbio, &enabled) == socket_error) return error.WinSockIoctlFailed;
    }

    fn initialize() !void {
        var data: [512]u8 align(@alignOf(usize)) = undefined;
        if (WSAStartup(0x0202, &data) != 0) return error.WinSockStartupFailed;
    }

    fn create(
        address: std.Io.net.IpAddress,
        ipv6_only: bool,
        socket_type: c_int,
        protocol: c_int,
    ) !Socket {
        try initialize();
        const ip6 = switch (address) {
            .ip6 => |value| value,
            .ip4 => return error.Ipv6AddressRequired,
        };
        const socket = WSASocketW(
            af_inet6,
            socket_type,
            protocol,
            null,
            0,
            wsa_flag_overlapped | wsa_flag_no_handle_inherit,
        );
        if (socket == invalid_socket) return error.WinSockSocketFailed;
        errdefer _ = closesocket(socket);

        var only: c_int = @intFromBool(ipv6_only);
        if (setsockopt(
            socket,
            ipproto_ipv6,
            ipv6_v6only,
            @ptrCast(&only),
            @sizeOf(c_int),
        ) == socket_error) return error.WinSockSetOptionFailed;
        var applied: [@sizeOf(c_int)]u8 = @splat(0);
        var applied_len: c_int = applied.len;
        if (getsockopt(
            socket,
            ipproto_ipv6,
            ipv6_v6only,
            &applied,
            &applied_len,
        ) == socket_error)
            return error.WinSockGetOptionFailed;
        if (applied_len <= 0 or applied_len > applied.len)
            return error.WinSockOptionLengthMismatch;
        var applied_enabled = false;
        for (applied[0..@intCast(applied_len)]) |byte|
            applied_enabled = applied_enabled or byte != 0;
        if (applied_enabled != ipv6_only)
            return error.WinSockOptionVerificationFailed;
        var exclusive: c_int = 1;
        if (setsockopt(
            socket,
            sol_socket,
            so_exclusiveaddruse,
            @ptrCast(&exclusive),
            @sizeOf(c_int),
        ) == socket_error) return error.WinSockSetOptionFailed;

        const socket_address: Address6 = .{
            .port = std.mem.nativeToBig(u16, ip6.port),
            .bytes = ip6.bytes,
            .scope_id = ip6.interface.index,
        };
        if (bind(socket, &socket_address, @sizeOf(Address6)) == socket_error)
            return error.WinSockBindFailed;
        return socket;
    }

    fn toIpAddress(address: Address6) std.Io.net.IpAddress {
        return .{ .ip6 = .{
            .port = std.mem.bigToNative(u16, address.port),
            .bytes = address.bytes,
            .flow = address.flow_info,
            .interface = .{ .index = address.scope_id },
        } };
    }

    fn fromIpAddress(address: std.Io.net.IpAddress) !Address6 {
        const ip6 = switch (address) {
            .ip6 => |value| value,
            .ip4 => return error.Ipv6AddressRequired,
        };
        return .{
            .port = std.mem.nativeToBig(u16, ip6.port),
            .bytes = ip6.bytes,
            .flow_info = ip6.flow,
            .scope_id = ip6.interface.index,
        };
    }
};

fn bindLinux(
    address: std.Io.net.IpAddress,
    ipv6_only: bool,
    socket_type: u32,
    protocol: u32,
    reuse_port: bool,
) !std.Io.net.Socket {
    if (comptime builtin.os.tag != .linux) unreachable;
    const ip6 = switch (address) {
        .ip6 => |value| value,
        .ip4 => return error.Ipv6AddressRequired,
    };
    const raw = std.posix.system.socket(
        std.posix.AF.INET6,
        socket_type | std.posix.SOCK.CLOEXEC,
        protocol,
    );
    const fd: std.posix.fd_t = switch (std.posix.errno(raw)) {
        .SUCCESS => @intCast(raw),
        .AFNOSUPPORT => return error.AddressFamilyUnsupported,
        .MFILE => return error.ProcessFdQuotaExceeded,
        .NFILE => return error.SystemFdQuotaExceeded,
        .NOBUFS, .NOMEM => return error.SystemResources,
        else => return error.PosixSocketFailed,
    };
    errdefer _ = std.posix.system.close(fd);

    // TCP only. On UDP, SO_REUSEADDR lets unrelated sockets bind the same
    // port: another process could bind the tracker's port and receive part
    // of its traffic, and ephemeral binds can collide.
    if (protocol == std.posix.IPPROTO.TCP) {
        var reuse: c_int = 1;
        try std.posix.setsockopt(
            fd,
            std.posix.SOL.SOCKET,
            std.posix.SO.REUSEADDR,
            std.mem.asBytes(&reuse),
        );
    }
    if (reuse_port) {
        var reuse: c_int = 1;
        try std.posix.setsockopt(
            fd,
            std.posix.SOL.SOCKET,
            std.posix.SO.REUSEPORT,
            std.mem.asBytes(&reuse),
        );
    }
    var only: c_int = @intFromBool(ipv6_only);
    try std.posix.setsockopt(
        fd,
        std.posix.IPPROTO.IPV6,
        std.posix.IPV6.V6ONLY,
        std.mem.asBytes(&only),
    );
    var applied: c_int = -1;
    var applied_len: std.posix.socklen_t = @sizeOf(c_int);
    const get_result = std.posix.system.getsockopt(
        fd,
        std.posix.IPPROTO.IPV6,
        std.posix.IPV6.V6ONLY,
        @ptrCast(&applied),
        &applied_len,
    );
    if (std.posix.errno(get_result) != .SUCCESS or
        applied_len != @sizeOf(c_int) or
        applied != only)
        return error.PosixOptionVerificationFailed;

    var socket_address: std.posix.sockaddr.in6 = .{
        .port = std.mem.nativeToBig(u16, ip6.port),
        .flowinfo = ip6.flow,
        .addr = ip6.bytes,
        .scope_id = ip6.interface.index,
    };
    const bind_result = std.posix.system.bind(
        fd,
        @ptrCast(&socket_address),
        @sizeOf(std.posix.sockaddr.in6),
    );
    return switch (std.posix.errno(bind_result)) {
        .SUCCESS => .{ .handle = fd, .address = address },
        .ADDRINUSE => error.AddressInUse,
        .ADDRNOTAVAIL => error.AddressUnavailable,
        .ACCES => error.AccessDenied,
        else => error.PosixBindFailed,
    };
}

pub const Readiness = enum { read, write };
pub const RawSocket = if (native_windows) WinSock.Socket else std.posix.fd_t;
pub const PollFd = if (native_windows) WinSock.WsaPollFd else std.posix.pollfd;

pub fn pollFd(socket: RawSocket, readiness: Readiness) PollFd {
    return if (comptime native_windows) .{
        .socket = socket,
        .events = if (readiness == .read) WinSock.poll_read_normal else WinSock.poll_write_normal,
        .revents = 0,
    } else .{
        .fd = socket,
        .events = if (readiness == .read) std.posix.POLL.IN else std.posix.POLL.OUT,
        .revents = 0,
    };
}

/// The number of sockets that are ready or broken.
pub fn poll(descriptors: []PollFd, timeout_milliseconds: u31) !usize {
    if (comptime !native_windows) return std.posix.poll(descriptors, timeout_milliseconds);
    const result = WinSock.WSAPoll(descriptors.ptr, @intCast(descriptors.len), timeout_milliseconds);
    return if (result == WinSock.socket_error) error.WinSockPollFailed else @intCast(result);
}

fn waitReady(socket: RawSocket, readiness: Readiness, timeout_milliseconds: u31) !bool {
    var descriptor = [1]PollFd{pollFd(socket, readiness)};
    return try poll(&descriptor, timeout_milliseconds) != 0;
}

pub const TcpStream = struct {
    source_address: std.Io.net.IpAddress,
    handle: union(enum) {
        standard: std.Io.net.Stream,
        windows: WinSock.Socket,
    },

    /// Every operation returns `error.WouldBlock` instead of waiting.
    const posix_flags = if (native_windows) {} else std.posix.MSG.DONTWAIT |
        (if (@hasDecl(std.posix.MSG, "NOSIGNAL")) std.posix.MSG.NOSIGNAL else 0);

    /// Reads what has arrived; 0 is the end of the stream.
    pub fn read(self: TcpStream, buffer: []u8) !usize {
        return self.receive(buffer, false);
    }

    /// Whether something has arrived, without taking it.
    pub fn hasInput(self: TcpStream) !bool {
        var byte: [1]u8 = undefined;
        _ = self.receive(&byte, true) catch |err|
            return if (err == error.WouldBlock) false else err;
        return true;
    }

    fn receive(self: TcpStream, buffer: []u8, peek: bool) !usize {
        if (comptime native_windows) {
            const amount = WinSock.recv(
                self.handle.windows,
                buffer.ptr,
                @intCast(@min(buffer.len, std.math.maxInt(c_int))),
                if (peek) WinSock.msg_peek else 0,
            );
            if (amount != WinSock.socket_error) return @intCast(amount);
            return if (WinSock.WSAGetLastError() == WinSock.wsae_would_block) error.WouldBlock else error.WinSockReceiveFailed;
        }
        while (true) {
            const result = std.posix.system.recvfrom(
                self.handle.standard.socket.handle,
                buffer.ptr,
                buffer.len,
                posix_flags | if (peek) @as(u32, std.posix.MSG.PEEK) else 0,
                null,
                null,
            );
            switch (std.posix.errno(result)) {
                .SUCCESS => return @intCast(result),
                .INTR => continue,
                .AGAIN => return error.WouldBlock,
                .CONNRESET => return error.ConnectionResetByPeer,
                .NOBUFS, .NOMEM => return error.SystemResources,
                .NOTCONN => return error.SocketUnconnected,
                else => return error.PosixReceiveFailed,
            }
        }
    }

    /// Writes what the socket takes now, at least one byte.
    pub fn write(self: TcpStream, bytes: []const u8) !usize {
        if (comptime native_windows) {
            const amount = WinSock.send(
                self.handle.windows,
                bytes.ptr,
                @intCast(@min(bytes.len, 1024 * 1024)),
                0,
            );
            if (amount > 0) return @intCast(amount);
            return if (WinSock.WSAGetLastError() == WinSock.wsae_would_block) error.WouldBlock else error.WinSockSendFailed;
        }
        while (true) {
            const result = std.posix.system.sendto(
                self.handle.standard.socket.handle,
                bytes.ptr,
                bytes.len,
                posix_flags,
                null,
                0,
            );
            switch (std.posix.errno(result)) {
                .SUCCESS => return if (result == 0) error.EndOfStream else @intCast(result),
                .INTR => continue,
                .AGAIN => return error.WouldBlock,
                .CONNRESET => return error.ConnectionResetByPeer,
                .PIPE => return error.BrokenPipe,
                .NOBUFS, .NOMEM => return error.SystemResources,
                .NOTCONN => return error.SocketUnconnected,
                else => return error.PosixSendFailed,
            }
        }
    }

    pub fn raw(self: TcpStream) RawSocket {
        return if (comptime native_windows) self.handle.windows else self.handle.standard.socket.handle;
    }

    /// Ends the connection but keeps the socket. Whoever waits for it is told.
    pub fn shutdown(self: TcpStream) void {
        _ = if (comptime native_windows)
            WinSock.shutdown(self.handle.windows, 2)
        else
            std.posix.system.shutdown(self.handle.standard.socket.handle, std.posix.SHUT.RDWR);
    }

    /// For a thread that serves only this connection.
    pub fn waitFor(self: TcpStream, readiness: Readiness, timeout_milliseconds: u31) !void {
        _ = try waitReady(self.raw(), readiness, timeout_milliseconds);
    }

    /// Without it answers are only slower. It fails if the client has left, and
    /// reading tells that too.
    fn setNoDelay(self: TcpStream) void {
        const enabled: c_int = 1;
        switch (self.handle) {
            .standard => |stream| if (comptime !native_windows) {
                _ = std.posix.system.setsockopt(
                    stream.socket.handle,
                    std.posix.IPPROTO.TCP,
                    std.posix.TCP.NODELAY,
                    @ptrCast(&enabled),
                    @sizeOf(c_int),
                );
            } else unreachable,
            .windows => |socket| if (comptime native_windows) {
                _ = WinSock.setsockopt(
                    socket,
                    WinSock.ipproto_tcp,
                    WinSock.tcp_nodelay,
                    @ptrCast(&enabled),
                    @sizeOf(c_int),
                );
            } else unreachable,
        }
    }

    pub fn close(self: TcpStream, io: std.Io) void {
        switch (self.handle) {
            .standard => |stream| stream.close(io),
            .windows => |socket| if (comptime native_windows) {
                _ = WinSock.closesocket(socket);
            } else unreachable,
        }
    }
};

/// `-Dpoll` tests on Linux what macOS has to use.
const have_accept4 = builtin.os.tag == .linux and !@import("transport_options").poll;

fn setFlag(fd: std.posix.fd_t, command: c_int, value: usize) !void {
    if (std.posix.errno(std.posix.system.fcntl(fd, command, value)) != .SUCCESS) return error.SocketFlagsFailed;
}

fn setNonblocking(fd: std.posix.fd_t) !void {
    return setFlag(fd, std.posix.F.SETFL, @as(u32, @bitCast(std.posix.O{ .NONBLOCK = true })));
}

pub const TcpServer = struct {
    handle: union(enum) {
        standard: std.Io.net.Server,
        windows: WinSock.Socket,
    },

    /// The next connection, or `error.WouldBlock`.
    pub fn accept(self: *TcpServer) !TcpStream {
        var stream: TcpStream = switch (self.handle) {
            .standard => |server| if (comptime !native_windows) blk: {
                var source: std.posix.sockaddr.in6 = undefined;
                var length: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.in6);
                const listening = server.socket.handle;
                const result = if (comptime have_accept4)
                    std.posix.system.accept4(listening, @ptrCast(&source), &length, std.posix.SOCK.NONBLOCK | std.posix.SOCK.CLOEXEC)
                else
                    std.posix.system.accept(listening, @ptrCast(&source), &length);
                switch (std.posix.errno(result)) {
                    .SUCCESS => {},
                    // The client has left already.
                    .INTR, .AGAIN, .CONNABORTED, .PROTO => return error.WouldBlock,
                    .MFILE => return error.ProcessFdQuotaExceeded,
                    .NFILE => return error.SystemFdQuotaExceeded,
                    .NOBUFS, .NOMEM => return error.SystemResources,
                    else => return error.AcceptFailed,
                }
                const fd: std.posix.fd_t = @intCast(result);
                if (comptime !have_accept4) {
                    errdefer _ = std.posix.system.close(fd);
                    try setFlag(fd, std.posix.F.SETFD, std.posix.FD_CLOEXEC);
                    // macOS ignores MSG_DONTWAIT when sending.
                    try setNonblocking(fd);
                }
                const address: std.Io.net.IpAddress = .{ .ip6 = .{
                    .port = std.mem.bigToNative(u16, source.port),
                    .bytes = source.addr,
                    .flow = source.flowinfo,
                    .interface = .{ .index = source.scope_id },
                } };
                break :blk .{
                    .source_address = address,
                    .handle = .{ .standard = .{ .socket = .{ .handle = fd, .address = address } } },
                };
            } else unreachable,
            .windows => |listening| if (comptime native_windows) blk: {
                var source: WinSock.Address6 = undefined;
                var source_len: c_int = @sizeOf(WinSock.Address6);
                const accepted = WinSock.accept(listening, &source, &source_len);
                if (accepted == WinSock.invalid_socket) return switch (WinSock.WSAGetLastError()) {
                    // The client has left already.
                    WinSock.wsae_would_block, WinSock.wsae_connection_reset => error.WouldBlock,
                    else => error.WinSockAcceptFailed,
                };
                errdefer _ = WinSock.closesocket(accepted);
                WinSock.disableInheritance(accepted);
                try WinSock.setNonblocking(accepted);
                break :blk .{
                    .source_address = WinSock.toIpAddress(source),
                    .handle = .{ .windows = accepted },
                };
            } else unreachable,
        };
        stream.setNoDelay();
        return stream;
    }

    pub fn raw(self: *const TcpServer) RawSocket {
        return if (comptime native_windows) self.handle.windows else self.handle.standard.socket.handle;
    }

    pub fn deinit(self: *TcpServer, io: std.Io) void {
        switch (self.handle) {
            .standard => |*server| server.deinit(io),
            .windows => |socket| if (comptime native_windows) {
                _ = WinSock.closesocket(socket);
            } else unreachable,
        }
        self.* = undefined;
    }
};

pub const IncomingDatagram = struct {
    from: std.Io.net.IpAddress,
    data: []u8,
    truncated: bool,
    /// The local address the datagram was sent to, with
    /// `UdpSocket.reportDestination` (Linux). A reply must come from it: a host with several addresses may
    /// otherwise answer from another one, and clients drop that.
    to: ?[16]u8 = null,
};

/// One IPV6_PKTINFO control message. IPv4 addresses are in mapped form, for
/// IPv4 datagrams on a dual-stack socket too.
pub const PacketInfo = extern struct {
    len: usize = @offsetOf(PacketInfo, "padding"),
    level: c_int = 41, // IPPROTO_IPV6
    type: c_int = pktinfo,
    address: [16]u8 = @splat(0),
    /// 0 when sending: the routing table chooses.
    interface: c_uint = 0,
    padding: u32 = 0,

    const pktinfo = 50; // IPV6_PKTINFO
    const receive = 49; // IPV6_RECVPKTINFO

    pub fn from(address: [16]u8) PacketInfo {
        return .{ .address = address };
    }

    /// `length` is the control length the kernel reported. PKTINFO is the
    /// only control message these sockets ask for.
    pub fn destination(self: *align(1) const PacketInfo, length: usize) ?[16]u8 {
        const expected: PacketInfo = .{};
        if (length < expected.len or self.len != expected.len or
            self.level != expected.level or self.type != expected.type) return null;
        return self.address;
    }
};

/// One instance per UDP worker. The iovecs point into this object, so
/// initialize in place and never move it while receiving.
pub const LinuxBatch = struct {
    const linux = std.os.linux;
    buffers: [16][2048]u8 = undefined,
    sources: [16]linux.sockaddr.in6 = undefined,
    vectors: [16]std.posix.iovec = undefined,
    controls: [16]PacketInfo = undefined,
    messages: [16]linux.mmsghdr = undefined,
    size: u8,

    pub fn init(self: *LinuxBatch, size: u8) void {
        std.debug.assert(size >= 2 and size <= self.messages.len);
        self.size = size;
        for (0..size) |i| {
            self.vectors[i] = .{ .base = &self.buffers[i], .len = self.buffers[i].len };
            self.messages[i] = .{ .len = 0, .hdr = .{
                .name = @ptrCast(&self.sources[i]),
                .namelen = @sizeOf(linux.sockaddr.in6),
                .iov = self.vectors[i..].ptr,
                .iovlen = 1,
                .control = &self.controls[i],
                .controllen = @sizeOf(PacketInfo),
                .flags = 0,
            } };
        }
    }

    pub fn receive(self: *LinuxBatch, socket: UdpSocket) !usize {
        // MSG_WAITFORONE only waits for the first datagram, bounded by the
        // socket's existing SO_RCVTIMEO. Subsequent reads are nonblocking.
        const n = linux.recvmmsg(socket.handle.standard.handle, &self.messages, self.size, linux.MSG.WAITFORONE | linux.MSG.TRUNC, null);
        switch (linux.errno(n)) {
            .SUCCESS => return n,
            .INTR, .AGAIN => return 0,
            else => return error.BatchReceiveFailed,
        }
    }

    pub fn at(self: *LinuxBatch, i: usize) ?IncomingDatagram {
        const source = self.sources[i];
        const msg = &self.messages[i];
        const len = msg.hdr.namelen;
        const control_len = msg.hdr.controllen;
        msg.hdr.namelen = @sizeOf(linux.sockaddr.in6);
        msg.hdr.controllen = @sizeOf(PacketInfo);
        if (len < @sizeOf(linux.sockaddr.in6) or source.family != linux.AF.INET6)
            return null;
        return .{
            .from = .{ .ip6 = .{
                .port = std.mem.bigToNative(u16, source.port),
                .bytes = source.addr,
                .flow = source.flowinfo,
                .interface = .{ .index = source.scope_id },
            } },
            .data = self.buffers[i][0..@min(msg.len, self.buffers[i].len)],
            .truncated = msg.len > self.buffers[i].len or msg.hdr.flags & linux.MSG.TRUNC != 0,
            .to = self.controls[i].destination(control_len),
        };
    }
};

/// Queued replies for one UDP worker, sent with one sendmmsg per batch.
/// The iovecs point into this object, so initialize in place and never move
/// it while replies are queued.
/// How long a UDP bind waits for a killed process's io_uring to let go of
/// the port. The kernel frees a dead ring asynchronously and the ring holds
/// the socket: measured up to 55 ms after SIGKILL, so this is about 4x that
/// (docs/udp-architecture.md).
pub const udp_bind_retry_milliseconds = 250;
const udp_bind_retry_step_milliseconds = 5;

pub const UdpBind = struct { socket: UdpSocket, waited_milliseconds: u64 };

/// Binds a UDP socket, retrying AddressInUse for at most
/// `budget_milliseconds`. A port another process really holds still fails
/// with AddressInUse; no address reuse is involved.
pub fn bindUdpRetry(
    io: std.Io,
    address: std.Io.net.IpAddress,
    ipv6_only: bool,
    budget_milliseconds: u64,
) !UdpBind {
    const started = std.Io.Clock.awake.now(io).nanoseconds;
    while (true) {
        const result = bindUdp(io, address, ipv6_only);
        const waited: u64 = @intCast(@divTrunc(
            std.Io.Clock.awake.now(io).nanoseconds - started,
            std.time.ns_per_ms,
        ));
        if (result) |socket| {
            return .{ .socket = socket, .waited_milliseconds = waited };
        } else |err| {
            if (err != error.AddressInUse or waited >= budget_milliseconds) return err;
        }
        try io.sleep(.fromMilliseconds(udp_bind_retry_step_milliseconds), .awake);
    }
}

pub const LinuxSendBatch = struct {
    const linux = std.os.linux;
    pub const capacity = 16;
    pub const max_datagram = 1472;
    buffers: [capacity][max_datagram]u8 = undefined,
    destinations: [capacity]linux.sockaddr.in6 = undefined,
    vectors: [capacity]std.posix.iovec = undefined,
    controls: [capacity]PacketInfo = undefined,
    messages: [capacity]linux.mmsghdr = undefined,
    len: usize = 0,
    /// Drops from flushes inside `queue`, until the worker counts them.
    unreported_drops: usize = 0,

    pub fn init(self: *LinuxSendBatch) void {
        self.len = 0;
        self.unreported_drops = 0;
        for (0..capacity) |i| {
            self.vectors[i] = .{ .base = &self.buffers[i], .len = 0 };
            self.messages[i] = .{ .len = 0, .hdr = .{
                .name = @ptrCast(&self.destinations[i]),
                .namelen = @sizeOf(linux.sockaddr.in6),
                .iov = self.vectors[i..].ptr,
                .iovlen = 1,
                .control = null,
                .controllen = 0,
                .flags = 0,
            } };
        }
    }

    /// Copies one reply, flushing first when full. Returns how many
    /// datagrams that flush dropped.
    pub fn queue(
        self: *LinuxSendBatch,
        socket: UdpSocket,
        from: ?[16]u8,
        destination: std.Io.net.IpAddress,
        bytes: []const u8,
    ) !usize {
        const ip6 = switch (destination) {
            .ip6 => |value| value,
            .ip4 => return error.Ipv6AddressRequired,
        };
        if (bytes.len > max_datagram) return error.MessageOversize;
        const dropped = if (self.len == capacity) self.flush(socket) else 0;
        const i = self.len;
        @memcpy(self.buffers[i][0..bytes.len], bytes);
        self.vectors[i].len = bytes.len;
        self.destinations[i] = .{
            .port = std.mem.nativeToBig(u16, ip6.port),
            .flowinfo = ip6.flow,
            .addr = ip6.bytes,
            .scope_id = ip6.interface.index,
        };
        const header = &self.messages[i].hdr;
        if (from) |address| {
            self.controls[i] = .from(address);
            header.control = &self.controls[i];
            header.controllen = @sizeOf(PacketInfo);
        } else {
            header.control = null;
            header.controllen = 0;
        }
        self.len += 1;
        return dropped;
    }

    /// Sends everything queued without blocking, retrying after partial
    /// sends. Returns how many datagrams were dropped (full send buffer or a
    /// per-destination error), like the single-send path, which also drops
    /// on EAGAIN.
    pub fn flush(self: *LinuxSendBatch, socket: UdpSocket) usize {
        if (comptime builtin.os.tag != .linux) unreachable;
        var dropped: usize = 0;
        var start: usize = 0;
        while (start < self.len) {
            const rc = linux.sendmmsg(
                socket.handle.standard.handle,
                self.messages[start..].ptr,
                @intCast(self.len - start),
                linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL,
            );
            switch (linux.errno(rc)) {
                .SUCCESS => {
                    if (rc == 0) {
                        dropped += self.len - start;
                        break;
                    }
                    start += rc;
                },
                .INTR => continue,
                // Send buffer full: drop the rest rather than spin.
                .AGAIN => {
                    dropped += self.len - start;
                    break;
                },
                // The first unsent datagram failed (for example an
                // unreachable destination): skip it, send the rest.
                else => {
                    dropped += 1;
                    start += 1;
                },
            }
        }
        self.len = 0;
        return dropped;
    }
};

fn receiveLinuxTimed(
    socket: std.Io.net.Socket,
    buffer: []u8,
    flags: u32,
) !?IncomingDatagram {
    if (comptime builtin.os.tag != .linux) unreachable;

    var source: std.posix.sockaddr.in6 = undefined;
    var control: PacketInfo = undefined;
    var vector: [1]std.posix.iovec = .{.{ .base = buffer.ptr, .len = buffer.len }};
    while (true) {
        var message: std.os.linux.msghdr = .{
            .name = @ptrCast(&source),
            .namelen = @sizeOf(std.posix.sockaddr.in6),
            .iov = &vector,
            .iovlen = 1,
            .control = &control,
            .controllen = @sizeOf(PacketInfo),
            .flags = 0,
        };
        const result = std.os.linux.recvmsg(socket.handle, &message, std.posix.MSG.TRUNC | flags);
        switch (std.os.linux.errno(result)) {
            .SUCCESS => {
                if (message.namelen < @sizeOf(std.posix.sockaddr.in6) or
                    source.family != std.posix.AF.INET6)
                    return error.InvalidSourceAddress;
                const amount: usize = @intCast(result);
                return .{
                    .from = .{ .ip6 = .{
                        .port = std.mem.bigToNative(u16, source.port),
                        .bytes = source.addr,
                        .flow = source.flowinfo,
                        .interface = .{ .index = source.scope_id },
                    } },
                    .data = buffer[0..@min(amount, buffer.len)],
                    .truncated = amount > buffer.len,
                    .to = control.destination(message.controllen),
                };
            },
            .INTR => continue,
            // SO_RCVTIMEO bounds the blocking call and reports expiry as
            // EAGAIN. Multiple workers block safely on the same socket.
            .AGAIN => return null,
            .NOBUFS, .NOMEM => return error.SystemResources,
            .NOTCONN => return error.SocketUnconnected,
            .MSGSIZE => return error.MessageOversize,
            .CONNRESET => return error.ConnectionResetByPeer,
            .NETDOWN => return error.NetworkDown,
            else => return error.PosixReceiveFailed,
        }
    }
}

fn sendLinuxNonBlocking(
    socket: std.Io.net.Socket,
    from: ?[16]u8,
    destination: std.Io.net.IpAddress,
    bytes: []const u8,
) !void {
    if (comptime builtin.os.tag != .linux) unreachable;
    const ip6 = switch (destination) {
        .ip6 => |value| value,
        .ip4 => return error.Ipv6AddressRequired,
    };
    const address: std.posix.sockaddr.in6 = .{
        .port = std.mem.nativeToBig(u16, ip6.port),
        .flowinfo = ip6.flow,
        .addr = ip6.bytes,
        .scope_id = ip6.interface.index,
    };
    const control: PacketInfo = .from(from orelse @splat(0));
    const vector: [1]std.posix.iovec_const = .{.{ .base = bytes.ptr, .len = bytes.len }};
    const message: std.os.linux.msghdr_const = .{
        .name = @ptrCast(&address),
        .namelen = @sizeOf(std.posix.sockaddr.in6),
        .iov = &vector,
        .iovlen = 1,
        .control = if (from != null) &control else null,
        .controllen = if (from != null) @sizeOf(PacketInfo) else 0,
        .flags = 0,
    };
    while (true) {
        const result = std.os.linux.sendmsg(
            socket.handle,
            &message,
            std.posix.MSG.DONTWAIT | std.posix.MSG.NOSIGNAL,
        );
        switch (std.os.linux.errno(result)) {
            .SUCCESS => {
                if (result != bytes.len) return error.MessageOversize;
                return;
            },
            .INTR => continue,
            .AGAIN => return error.SendWouldBlock,
            .ACCES => return error.AccessDenied,
            .CONNRESET => return error.ConnectionResetByPeer,
            .MSGSIZE => return error.MessageOversize,
            .NOBUFS, .NOMEM => return error.SystemResources,
            .HOSTUNREACH => return error.HostUnreachable,
            .NETUNREACH => return error.NetworkUnreachable,
            .NETDOWN => return error.NetworkDown,
            else => return error.PosixSendFailed,
        }
    }
}

pub const UdpSocket = struct {
    handle: union(enum) {
        standard: std.Io.net.Socket,
        windows: WinSock.Socket,
    },
    /// The SO_RCVTIMEO applied through `setReceiveTimeoutMilliseconds`
    /// (0: none). On Linux, `receiveTimeout` with the same value costs one
    /// blocking call; any other value is honoured with poll.
    receive_timeout_milliseconds: u32 = 0,

    pub fn receive(
        self: UdpSocket,
        io: std.Io,
        buffer: []u8,
    ) anyerror!IncomingDatagram {
        return switch (self.handle) {
            .standard => |socket| blk: {
                if (comptime builtin.os.tag == .linux)
                    break :blk (try receiveLinuxTimed(socket, buffer, 0)) orelse
                        error.ReceiveTimeout;
                const incoming = try socket.receive(io, buffer);
                break :blk .{
                    .from = incoming.from,
                    .data = incoming.data,
                    .truncated = incoming.flags.trunc,
                };
            },
            .windows => |socket| if (comptime native_windows) blk: {
                var source: WinSock.Address6 = undefined;
                var source_len: c_int = @sizeOf(WinSock.Address6);
                const amount = WinSock.recvfrom(
                    socket,
                    buffer.ptr,
                    @intCast(@min(buffer.len, std.math.maxInt(c_int))),
                    0,
                    &source,
                    &source_len,
                );
                if (amount == WinSock.socket_error) {
                    return switch (WinSock.WSAGetLastError()) {
                        WinSock.wsae_would_block,
                        WinSock.wsae_timed_out,
                        => error.ReceiveTimeout,
                        else => error.WinSockReceiveFailed,
                    };
                }
                break :blk .{
                    .from = WinSock.toIpAddress(source),
                    .data = buffer[0..@intCast(amount)],
                    .truncated = false,
                };
            } else unreachable,
        };
    }

    pub fn setReceiveTimeoutMilliseconds(
        self: *UdpSocket,
        milliseconds: u32,
    ) !void {
        defer self.receive_timeout_milliseconds = milliseconds;
        switch (self.handle) {
            .standard => |socket| if (comptime !native_windows) {
                const timeout: std.posix.timeval = .{
                    .sec = @intCast(milliseconds / std.time.ms_per_s),
                    .usec = @intCast(
                        (milliseconds % std.time.ms_per_s) *
                            std.time.us_per_ms,
                    ),
                };
                try std.posix.setsockopt(
                    socket.handle,
                    std.posix.SOL.SOCKET,
                    std.posix.SO.RCVTIMEO,
                    std.mem.asBytes(&timeout),
                );
            } else unreachable,
            .windows => |socket| if (comptime native_windows) {
                if (WinSock.setsockopt(
                    socket,
                    WinSock.sol_socket,
                    WinSock.so_rcvtimeo,
                    @ptrCast(&milliseconds),
                    @sizeOf(u32),
                ) == WinSock.socket_error) return error.WinSockSetOptionFailed;
            } else unreachable,
        }
    }

    pub fn setBufferSizes(
        self: UdpSocket,
        receive_bytes: u32,
        send_bytes: u32,
    ) !void {
        switch (self.handle) {
            .standard => |socket| if (comptime !native_windows) {
                var receive_size: c_int = @intCast(receive_bytes);
                var send_size: c_int = @intCast(send_bytes);
                try std.posix.setsockopt(
                    socket.handle,
                    std.posix.SOL.SOCKET,
                    std.posix.SO.RCVBUF,
                    std.mem.asBytes(&receive_size),
                );
                try std.posix.setsockopt(
                    socket.handle,
                    std.posix.SOL.SOCKET,
                    std.posix.SO.SNDBUF,
                    std.mem.asBytes(&send_size),
                );
            } else unreachable,
            .windows => |socket| if (comptime native_windows) {
                const receive_size: c_int = @intCast(receive_bytes);
                const send_size: c_int = @intCast(send_bytes);
                if (WinSock.setsockopt(
                    socket,
                    WinSock.sol_socket,
                    WinSock.so_rcvbuf,
                    @ptrCast(&receive_size),
                    @sizeOf(c_int),
                ) == WinSock.socket_error) return error.WinSockSetOptionFailed;
                if (WinSock.setsockopt(
                    socket,
                    WinSock.sol_socket,
                    WinSock.so_sndbuf,
                    @ptrCast(&send_size),
                    @sizeOf(c_int),
                ) == WinSock.socket_error) return error.WinSockSetOptionFailed;
            } else unreachable,
        }
    }

    pub const BufferSizes = struct { receive: u32, send: u32 };

    /// The socket buffer sizes in effect, comparable with what was
    /// requested: Linux reports double the usable value (bookkeeping
    /// overhead) and silently clamps to net.core.rmem_max/wmem_max.
    pub fn bufferSizes(self: UdpSocket) !BufferSizes {
        switch (self.handle) {
            .standard => |socket| if (comptime !native_windows) {
                var sizes: [2]c_int = .{ 0, 0 };
                for ([_]u32{ std.posix.SO.RCVBUF, std.posix.SO.SNDBUF }, &sizes) |option, *size| {
                    var len: std.posix.socklen_t = @sizeOf(c_int);
                    if (std.posix.errno(std.posix.system.getsockopt(
                        socket.handle,
                        std.posix.SOL.SOCKET,
                        option,
                        @ptrCast(size),
                        &len,
                    )) != .SUCCESS) return error.GetSocketOptionFailed;
                }
                const divisor: c_int = if (comptime builtin.os.tag == .linux) 2 else 1;
                return .{
                    .receive = @intCast(@divTrunc(@max(sizes[0], 0), divisor)),
                    .send = @intCast(@divTrunc(@max(sizes[1], 0), divisor)),
                };
            } else unreachable,
            .windows => |socket| if (comptime native_windows) {
                var sizes: [2]c_int = .{ 0, 0 };
                for ([_]c_int{ WinSock.so_rcvbuf, WinSock.so_sndbuf }, &sizes) |option, *size| {
                    var bytes: [@sizeOf(c_int)]u8 = @splat(0);
                    var len: c_int = bytes.len;
                    if (WinSock.getsockopt(socket, WinSock.sol_socket, option, &bytes, &len) == WinSock.socket_error)
                        return error.WinSockGetOptionFailed;
                    size.* = std.mem.readInt(c_int, &bytes, .little);
                }
                return .{ .receive = @intCast(@max(sizes[0], 0)), .send = @intCast(@max(sizes[1], 0)) };
            } else unreachable,
        }
    }

    pub fn raw(self: UdpSocket) RawSocket {
        return if (comptime native_windows) self.handle.windows else self.handle.standard.handle;
    }

    pub fn receiveTimeout(
        self: UdpSocket,
        io: std.Io,
        buffer: []u8,
        timeout_milliseconds: u31,
    ) !?IncomingDatagram {
        return switch (self.handle) {
            .standard => |socket| blk: {
                if (comptime builtin.os.tag == .linux) {
                    if (timeout_milliseconds != 0 and
                        self.receive_timeout_milliseconds == timeout_milliseconds)
                        break :blk try receiveLinuxTimed(socket, buffer, 0);
                    const nonblocking = std.posix.MSG.DONTWAIT;
                    if (try receiveLinuxTimed(socket, buffer, nonblocking)) |incoming|
                        break :blk incoming;
                    if (!try waitReady(self.raw(), .read, timeout_milliseconds))
                        break :blk null;
                    break :blk try receiveLinuxTimed(socket, buffer, nonblocking);
                }
                if (!try waitReady(self.raw(), .read, timeout_milliseconds)) break :blk null;
                break :blk try self.receive(io, buffer);
            },
            .windows => blk: {
                if (!try waitReady(self.raw(), .read, timeout_milliseconds)) break :blk null;
                break :blk try self.receive(io, buffer);
            },
        };
    }

    pub fn send(
        self: UdpSocket,
        io: std.Io,
        destination: *const std.Io.net.IpAddress,
        bytes: []const u8,
    ) !void {
        return self.sendFrom(io, null, destination, bytes);
    }

    /// Whether the kernel reports `IncomingDatagram.to`. It and the reply
    /// from that address cost about 60 ns for each datagram, so the server
    /// turns it off while the host has only one address. Linux only; may be
    /// called while other threads use the socket.
    pub fn reportDestination(self: UdpSocket, enabled: bool) !void {
        if (comptime builtin.os.tag != .linux) return;
        const value: c_int = @intFromBool(enabled);
        try std.posix.setsockopt(self.handle.standard.handle, std.posix.IPPROTO.IPV6, PacketInfo.receive, std.mem.asBytes(&value));
    }

    /// Sends from the local address `from` (`IncomingDatagram.to`). Only
    /// Linux honours it.
    pub fn sendFrom(
        self: UdpSocket,
        io: std.Io,
        from: ?[16]u8,
        destination: *const std.Io.net.IpAddress,
        bytes: []const u8,
    ) !void {
        switch (self.handle) {
            .standard => |socket| {
                if (comptime builtin.os.tag == .linux)
                    return sendLinuxNonBlocking(socket, from, destination.*, bytes);
                try socket.send(io, destination, bytes);
            },
            .windows => |socket| if (comptime native_windows) {
                const address = try WinSock.fromIpAddress(destination.*);
                const amount = WinSock.sendto(
                    socket,
                    bytes.ptr,
                    @intCast(@min(bytes.len, std.math.maxInt(c_int))),
                    0,
                    &address,
                    @sizeOf(WinSock.Address6),
                );
                if (amount == WinSock.socket_error or amount != bytes.len)
                    return error.WinSockSendFailed;
            } else unreachable,
        }
    }

    pub fn close(self: UdpSocket, io: std.Io) void {
        switch (self.handle) {
            .standard => |socket| socket.close(io),
            .windows => |socket| if (comptime native_windows) {
                _ = WinSock.closesocket(socket);
            } else unreachable,
        }
    }
};

pub fn bindUdp(
    io: std.Io,
    address: std.Io.net.IpAddress,
    ipv6_only: bool,
) !UdpSocket {
    return bindUdpOptions(io, address, ipv6_only, false);
}

/// Whether this target can build `joinUdpPort`. Whether the running
/// system accepts it (seccomp, sandboxes) is found by binding the real
/// sockets: the server falls back to one shared socket if the second fails.
pub const udp_reuse_port_supported = builtin.os.tag == .linux;

/// Linux only: binds one more socket to the port of `first`, each with its own
/// receive queue. `first` was bound without SO_REUSEPORT, which proves that
/// nobody else has the port, and gets it here. The kernel only lets sockets of
/// the same effective user join and spreads datagrams across them by a hash of
/// source address and port.
pub fn joinUdpPort(
    io: std.Io,
    first: UdpSocket,
    address: std.Io.net.IpAddress,
    ipv6_only: bool,
) !UdpSocket {
    if (comptime !udp_reuse_port_supported) return error.ReusePortUnsupported;
    const reuse: c_int = 1;
    try std.posix.setsockopt(first.raw(), std.posix.SOL.SOCKET, std.posix.SO.REUSEPORT, std.mem.asBytes(&reuse));
    return bindUdpOptions(io, address, ipv6_only, true);
}

/// The local port the system assigned.
pub fn boundPort(socket: RawSocket) !u16 {
    if (comptime native_windows) {
        var bound: WinSock.Address6 = undefined;
        var length: c_int = @sizeOf(WinSock.Address6);
        if (WinSock.getsockname(socket, &bound, &length) == WinSock.socket_error)
            return error.WinSockGetOptionFailed;
        return std.mem.bigToNative(u16, bound.port);
    }
    var address: std.posix.sockaddr.in6 = undefined;
    var len: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.in6);
    if (std.posix.errno(std.posix.system.getsockname(
        socket,
        @ptrCast(&address),
        &len,
    )) != .SUCCESS) return error.GetSockNameFailed;
    return std.mem.bigToNative(u16, address.port);
}

fn bindUdpOptions(
    io: std.Io,
    address: std.Io.net.IpAddress,
    ipv6_only: bool,
    reuse_port: bool,
) !UdpSocket {
    if (address != .ip6) return error.Ipv6AddressRequired;
    if (comptime native_windows) {
        // WinSock.create also sets SO_EXCLUSIVEADDRUSE: no other socket can
        // bind this port.
        const socket = try WinSock.create(
            address,
            ipv6_only,
            WinSock.sock_dgram,
            WinSock.ipproto_udp,
        );
        errdefer _ = WinSock.closesocket(socket);
        try WinSock.disableUdpConnectionReset(socket);
        return .{ .handle = .{ .windows = socket } };
    } else if (comptime builtin.os.tag == .linux) {
        const socket = try bindLinux(
            address,
            ipv6_only,
            std.posix.SOCK.DGRAM,
            std.posix.IPPROTO.UDP,
            reuse_port,
        );
        errdefer socket.close(io);
        const result: UdpSocket = .{ .handle = .{ .standard = socket } };
        // A specific address is already the only possible reply source.
        if (std.mem.allEqual(u8, &address.ip6.bytes, 0)) try result.reportDestination(true);
        return result;
    } else {
        return .{ .handle = .{ .standard = try address.bind(io, .{
            .ip6_only = ipv6_only,
            .mode = .dgram,
            .protocol = .udp,
        }) } };
    }
}

pub fn listenTcp(
    io: std.Io,
    address: std.Io.net.IpAddress,
    ipv6_only: bool,
    backlog: u31,
) !TcpServer {
    if (address != .ip6) return error.Ipv6AddressRequired;
    if (comptime native_windows) {
        const socket = try WinSock.create(
            address,
            ipv6_only,
            WinSock.sock_stream,
            WinSock.ipproto_tcp,
        );
        errdefer _ = WinSock.closesocket(socket);
        if (WinSock.listen(socket, @intCast(backlog)) == WinSock.socket_error)
            return error.WinSockListenFailed;
        // Or `accept` waits if the client has left in the meantime.
        try WinSock.setNonblocking(socket);
        return .{ .handle = .{ .windows = socket } };
    } else {
        const socket = if (comptime builtin.os.tag == .linux)
            try bindLinux(
                address,
                ipv6_only,
                std.posix.SOCK.STREAM | std.posix.SOCK.NONBLOCK,
                std.posix.IPPROTO.TCP,
                false,
            )
        else
            try address.bind(io, .{
                .ip6_only = ipv6_only,
                .mode = .stream,
                .protocol = .tcp,
            });
        errdefer socket.close(io);
        if (comptime builtin.os.tag != .linux) try setNonblocking(socket.handle);
        while (true) switch (std.posix.errno(std.posix.system.listen(socket.handle, backlog))) {
            .SUCCESS => break,
            .INTR => continue,
            .ADDRINUSE => return error.AddressInUse,
            else => return error.ListenFailed,
        };
        return .{ .handle = .{ .standard = .{ .socket = socket, .options = undefined } } };
    }
}

test "UDP port cannot be shared: no SO_REUSEADDR on datagram sockets" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const io = std.testing.io;
    const loopback = std.Io.net.IpAddress{ .ip6 = .loopback(0) };
    const tracker = try bindUdp(io, loopback, true);
    defer tracker.close(io);
    var taken = loopback;
    taken.setPort(try boundPort(tracker.raw()));
    // A second bind of the tracker's port, as another process would try.
    try std.testing.expectError(error.AddressInUse, bindUdp(io, taken, true));
    var reuse: c_int = 0;
    var len: std.posix.socklen_t = @sizeOf(c_int);
    try std.testing.expectEqual(std.posix.E.SUCCESS, std.posix.errno(std.posix.system.getsockopt(
        tracker.handle.standard.handle,
        std.posix.SOL.SOCKET,
        std.posix.SO.REUSEADDR,
        @ptrCast(&reuse),
        &len,
    )));
    try std.testing.expectEqual(@as(c_int, 0), reuse);

    // Ephemeral binds never hand out a port twice.
    var sockets: [256]UdpSocket = undefined;
    var bound: usize = 0;
    defer for (sockets[0..bound]) |socket| socket.close(io);
    var ports: std.AutoHashMapUnmanaged(u16, void) = .empty;
    defer ports.deinit(std.testing.allocator);
    while (bound < sockets.len) : (bound += 1) {
        sockets[bound] = try bindUdp(io, loopback, true);
        const entry = try ports.getOrPut(std.testing.allocator, try boundPort(sockets[bound].raw()));
        try std.testing.expect(!entry.found_existing);
    }
}

test "accepting and reading never wait" {
    const io = std.testing.io;
    var server = try listenTcp(io, .{ .ip6 = .loopback(0) }, true, 8);
    defer server.deinit(io);
    try std.testing.expectError(error.WouldBlock, server.accept());
    const target: std.Io.net.IpAddress = .{ .ip6 = .loopback(try boundPort(server.raw())) };
    const client = try target.connect(io, .{ .mode = .stream });
    defer client.close(io);
    const accepted = while (true) {
        break server.accept() catch |err| if (err == error.WouldBlock) continue else return err;
    };
    defer accepted.close(io);
    var buffer: [64 * 1024]u8 = @splat(0);
    try std.testing.expectError(error.WouldBlock, accepted.read(&buffer));
    // The client reads nothing, so the socket fills up.
    while (accepted.write(&buffer)) |_| {} else |err| try std.testing.expectEqual(error.WouldBlock, err);
}

test "Linux UdpSocket.receiveTimeout honours its argument" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const io = std.testing.io;
    var socket = try bindUdp(io, .{ .ip6 = .loopback(0) }, true);
    defer socket.close(io);
    var buffer: [64]u8 = undefined;
    // Without SO_RCVTIMEO the call used to block forever.
    var started = std.Io.Clock.awake.now(io).nanoseconds;
    try std.testing.expect((try socket.receiveTimeout(io, &buffer, 30)) == null);
    var waited = std.Io.Clock.awake.now(io).nanoseconds - started;
    try std.testing.expect(waited >= 25 * std.time.ns_per_ms and waited < 2 * std.time.ns_per_s);
    // A configured SO_RCVTIMEO that differs from the argument is not used.
    try socket.setReceiveTimeoutMilliseconds(5000);
    started = std.Io.Clock.awake.now(io).nanoseconds;
    try std.testing.expect((try socket.receiveTimeout(io, &buffer, 20)) == null);
    waited = std.Io.Clock.awake.now(io).nanoseconds - started;
    try std.testing.expect(waited < 2 * std.time.ns_per_s);
    // Matching values use the single blocking call and still time out.
    try socket.setReceiveTimeoutMilliseconds(20);
    try std.testing.expect((try socket.receiveTimeout(io, &buffer, 20)) == null);

    // Data that is already queued is returned at once.
    var sender = try bindUdp(io, .{ .ip6 = .loopback(0) }, true);
    defer sender.close(io);
    var destination: std.Io.net.IpAddress = .{ .ip6 = .loopback(0) };
    destination.setPort(try boundPort(socket.raw()));
    try sender.send(io, &destination, "ping");
    const incoming = (try socket.receiveTimeout(io, &buffer, 1000)) orelse return error.MissingDatagram;
    try std.testing.expectEqualStrings("ping", incoming.data);
}

test "Linux UDP: reuse-port sockets share a port and sendmmsg batches deliver in order" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const io = std.testing.io;
    const loopback = std.Io.net.IpAddress{ .ip6 = .loopback(0) };
    const first = try bindUdp(io, loopback, true);
    defer first.close(io);
    const port = try boundPort(first.raw());
    var shared = loopback;
    shared.setPort(port);
    const second = try joinUdpPort(io, first, shared, true);
    defer second.close(io);
    // A socket without SO_REUSEPORT still cannot join the group.
    try std.testing.expectError(error.AddressInUse, bindUdp(io, shared, true));

    var receiver = try bindUdp(io, loopback, true);
    defer receiver.close(io);
    var destination = loopback;
    destination.setPort(try boundPort(receiver.raw()));
    const batch = try std.testing.allocator.create(LinuxSendBatch);
    defer std.testing.allocator.destroy(batch);
    batch.init();
    const count = LinuxSendBatch.capacity + 3; // forces a flush while queueing
    var dropped: usize = 0;
    for (0..count) |i| {
        const payload = [_]u8{ 'z', @intCast(i) };
        dropped += try batch.queue(second, null, destination, &payload);
    }
    dropped += batch.flush(second);
    try std.testing.expectEqual(@as(usize, 0), dropped);
    var buffer: [64]u8 = undefined;
    for (0..count) |i| {
        const incoming = (try receiver.receiveTimeout(io, &buffer, 1000)) orelse
            return error.MissingDatagram;
        try std.testing.expectEqualSlices(u8, &.{ 'z', @intCast(i) }, incoming.data);
        try std.testing.expectEqual(port, incoming.from.ip6.port);
    }
}

test "Linux sendmmsg: a partial send skips only the failing datagram" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const io = std.testing.io;
    const loopback = std.Io.net.IpAddress{ .ip6 = .loopback(0) };
    const sender = try bindUdp(io, loopback, true);
    defer sender.close(io);
    var receiver = try bindUdp(io, loopback, true);
    defer receiver.close(io);
    var destination = loopback;
    destination.setPort(try boundPort(receiver.raw()));
    const batch = try std.testing.allocator.create(LinuxSendBatch);
    defer std.testing.allocator.destroy(batch);
    batch.init();
    // Port 0 is refused with EINVAL, so sendmmsg stops early at 0, 4 and 5.
    for (0..9) |i| {
        const target = if (i == 0 or i == 4 or i == 5) loopback else destination;
        _ = try batch.queue(sender, null, target, &.{@intCast(i)});
    }
    try std.testing.expectEqual(@as(usize, 3), batch.flush(sender));
    try std.testing.expectEqual(@as(usize, 0), batch.len);
    var buffer: [16]u8 = undefined;
    for ([_]u8{ 1, 2, 3, 6, 7, 8 }) |expected| {
        const incoming = (try receiver.receiveTimeout(io, &buffer, 1000)) orelse
            return error.MissingDatagram;
        try std.testing.expectEqualSlices(u8, &.{expected}, incoming.data);
    }
}

test "UDP bind retry waits for a released port but not for a held one" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const io = std.testing.io;
    const holder = try bindUdp(io, .{ .ip6 = .loopback(0) }, true);
    const address: std.Io.net.IpAddress = .{ .ip6 = .loopback(try boundPort(holder.raw())) };
    // Held throughout: refused once the budget is spent.
    const started = std.Io.Clock.awake.now(io).nanoseconds;
    try std.testing.expectError(error.AddressInUse, bindUdpRetry(io, address, true, 30));
    try std.testing.expect(std.Io.Clock.awake.now(io).nanoseconds - started >= 30 * std.time.ns_per_ms);
    const Release = struct {
        fn run(socket: UdpSocket, socket_io: std.Io) void {
            socket_io.sleep(.fromMilliseconds(40), .awake) catch {};
            socket.close(socket_io);
        }
    };
    const thread = try std.Thread.spawn(.{}, Release.run, .{ holder, io });
    defer thread.join();
    const bound = try bindUdpRetry(io, address, true, 5000);
    defer bound.socket.close(io);
    try std.testing.expect(bound.waited_milliseconds >= 20);
}
