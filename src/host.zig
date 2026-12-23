//! In-process hosting of the full service for embedding applications.
//!
//! `Host.run` serves the configured tracker (store, accounting, TLS, UDP)
//! on the calling thread without installing signal handlers. While it runs,
//! any other thread can call `Host.manage` to execute a management API
//! request in-process: the same authenticated `/admin/v1/*` dispatcher, with
//! idempotency, audit and validation, but no socket. A management listener
//! exists only if the configuration enables `admin` or remote `management`.
//! Only one service may run per process (shutdown is process-wide).
const std = @import("std");
const serve_mod = @import("runtime/serve.zig");
const server_mod = @import("server.zig");
const transport = @import("runtime/transport.zig");
const shutdown = @import("runtime/shutdown.zig");
const protocol = @import("management/protocol.zig");
const bootstrap = @import("admin/bootstrap.zig");

/// Version of the embedded service (`version.string`, `version.major`, ...).
pub const version = @import("version.zig");

/// Creates a new data directory for an embedded service: durable store,
/// first administrator and `zopentracker.json` with a loopback plaintext
/// tracker on `tracker_port` (TCP and UDP) and no management listener. Returns the
/// administrator token (64 hex characters); store it, it is shown once.
/// Refuses a non-empty directory. Edit the configuration before `run` to
/// choose ports, TLS or private operation.
pub fn initialize(
    io: std.Io,
    allocator: std.mem.Allocator,
    data_dir: []const u8,
    admin_name: []const u8,
    tracker_port: u16,
) ![64]u8 {
    const seconds = std.Io.Clock.real.now(io).toSeconds();
    var result = try bootstrap.initialize(io, allocator, .{
        .data_dir = data_dir,
        .admin_name = admin_name,
        .plaintext = true,
        .embedded = true,
        .tracker_port = tracker_port,
    }, seconds);
    defer std.crypto.secureZero(u8, &result.credential.token);
    return result.credential.token;
}

pub const Method = enum { GET, POST };

pub const Request = struct {
    method: Method = .GET,
    /// A route such as `users` or a full path such as `/admin/v1/users?limit=5`.
    path: []const u8,
    /// The administrator bearer token (64 lowercase hex characters).
    token: []const u8,
    /// Required for POST; reuse only when retrying the identical request.
    idempotency_key: ?[]const u8 = null,
    /// JSON body for POST (`{}` when empty).
    body: []const u8 = "",
};

pub const Response = struct {
    status: u16,
    content_type: []const u8,
    /// Owned by the allocator passed to `manage`.
    body: []u8,

    pub fn deinit(self: *Response, allocator: std.mem.Allocator) void {
        std.crypto.secureZero(u8, self.body);
        allocator.free(self.body);
        self.* = undefined;
    }
};

/// Upper bound of one in-process management response.
pub const max_response_bytes: usize = 1024 * 1024;

pub const Host = struct {
    io: std.Io,
    lock: std.Io.RwLock = .init,
    server: ?*server_mod.Server = null,
    running: std.atomic.Value(bool) = .init(false),
    exited: std.atomic.Value(bool) = .init(false),
    stop_requested: std.atomic.Value(bool) = .init(false),

    pub fn init(io: std.Io) Host {
        return .{ .io = io };
    }

    /// Serves `config_path` until `stop` or an authenticated
    /// `POST shutdown`. Blocks; run it on a host-owned thread. `allocator`
    /// holds the configuration; the service has its own (heap.zig).
    pub fn run(
        self: *Host,
        allocator: std.mem.Allocator,
        config_path: []const u8,
    ) !void {
        self.exited.store(false, .release);
        self.running.store(true, .release);
        defer {
            self.running.store(false, .release);
            self.stop_requested.store(false, .release);
            self.exited.store(true, .release);
        }
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();
        return serve_mod.serveWith(
            self.io,
            arena.allocator(),
            config_path,
            .{ .context = self, .attach = attach },
        );
    }

    fn attach(context: *anyopaque, server: ?*server_mod.Server) void {
        const self: *Host = @ptrCast(@alignCast(context));
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        self.server = server;
        // Starting cleared the process-wide request; ours still counts.
        if (server != null and self.stop_requested.load(.acquire)) shutdown.request();
    }

    /// Waits until every listener and worker has started.
    pub fn waitReady(self: *Host, timeout: std.Io.Duration) !void {
        const deadline = std.Io.Clock.awake.now(self.io).addDuration(timeout);
        while (true) {
            if (self.isReady()) return;
            if (self.exited.load(.acquire)) return error.ServiceExited;
            if (std.Io.Clock.awake.now(self.io).nanoseconds >= deadline.nanoseconds)
                return error.Timeout;
            try self.io.sleep(.fromMilliseconds(5), .awake);
        }
    }

    pub fn isReady(self: *Host) bool {
        self.lock.lockSharedUncancelable(self.io);
        defer self.lock.unlockShared(self.io);
        const server = self.server orelse return false;
        return server.ready.load(.acquire);
    }

    /// Requests a bounded graceful shutdown; `run` then returns. Before or
    /// during the start of `run`, it ends the service as soon as it is up.
    pub fn stop(self: *Host) void {
        if (!self.exited.load(.acquire)) self.stop_requested.store(true, .release);
        shutdown.request();
    }

    /// Executes one management API request in-process.
    pub fn manage(
        self: *Host,
        allocator: std.mem.Allocator,
        request: Request,
    ) !Response {
        const message = try render(allocator, request);
        defer {
            std.crypto.secureZero(u8, message);
            allocator.free(message);
        }
        self.lock.lockSharedUncancelable(self.io);
        defer self.lock.unlockShared(self.io);
        const server = self.server orelse return error.ServiceNotRunning;
        var exchange: transport.Exchange = .{
            .allocator = allocator,
            .request = message,
            .source = std.Io.net.IpAddress.parseIp6("::1", 0) catch unreachable,
            .response_limit = max_response_bytes,
        };
        defer {
            std.crypto.secureZero(u8, exchange.response.items);
            exchange.deinit();
        }
        try server.handleManagementExchange(&exchange);
        return parseResponse(allocator, exchange.response.items);
    }
};

fn render(allocator: std.mem.Allocator, request: Request) ![]u8 {
    if (request.path.len == 0 or request.path.len > 1024) return error.InvalidPath;
    for (request.path) |byte| if (byte <= ' ' or byte >= 0x7f) return error.InvalidPath;
    try checkHeaderValue(request.token, protocol.max_bearer_bytes);
    if (request.idempotency_key) |key|
        try checkHeaderValue(key, protocol.max_idempotency_key_bytes);
    const prefix = if (request.path[0] == '/') "" else "/admin/v1/";
    var out: std.Io.Writer.Allocating = .init(allocator);
    errdefer out.deinit();
    const writer = &out.writer;
    try writer.print("{s} {s}{s} HTTP/1.1\r\nHost: embedded\r\n", .{
        @tagName(request.method), prefix, request.path,
    });
    try writer.print("Authorization: Bearer {s}\r\n", .{request.token});
    if (request.method == .POST) {
        const key = request.idempotency_key orelse return error.IdempotencyKeyRequired;
        const body = if (request.body.len == 0) "{}" else request.body;
        try writer.print(
            "Idempotency-Key: {s}\r\nContent-Type: application/json\r\nContent-Length: {d}\r\n\r\n{s}",
            .{ key, body.len, body },
        );
    } else {
        if (request.body.len != 0) return error.BodyNotAllowed;
        try writer.writeAll("\r\n");
    }
    return out.toOwnedSlice();
}

fn checkHeaderValue(value: []const u8, limit: usize) !void {
    if (value.len == 0 or value.len > limit) return error.InvalidHeaderValue;
    for (value) |byte| if (byte < 0x21 or byte > 0x7e) return error.InvalidHeaderValue;
}

fn parseResponse(allocator: std.mem.Allocator, bytes: []const u8) !Response {
    const head_end = std.mem.find(u8, bytes, "\r\n\r\n") orelse
        return error.MalformedResponse;
    const head = bytes[0..head_end];
    if (head.len < 12 or !std.mem.startsWith(u8, head, "HTTP/1.1 "))
        return error.MalformedResponse;
    const status = std.fmt.parseInt(u16, head[9..12], 10) catch
        return error.MalformedResponse;
    var content_type: []const u8 = "";
    var lines = std.mem.splitSequence(u8, head, "\r\n");
    _ = lines.next();
    while (lines.next()) |line| {
        const colon = std.mem.findScalar(u8, line, ':') orelse continue;
        if (std.ascii.eqlIgnoreCase(line[0..colon], "content-type")) {
            const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
            content_type = if (std.mem.startsWith(u8, value, "application/json"))
                "application/json"
            else if (std.mem.startsWith(u8, value, "text/plain"))
                "text/plain"
            else
                "application/octet-stream";
        }
    }
    return .{
        .status = status,
        .content_type = content_type,
        .body = try allocator.dupe(u8, bytes[head_end + 4 ..]),
    };
}

test "requests render as bounded HTTP/1.1 management messages" {
    const allocator = std.testing.allocator;
    const token_bytes: [64]u8 = @splat('a');
    const token: []const u8 = &token_bytes;
    const get = try render(allocator, .{ .path = "users?limit=2", .token = token });
    defer allocator.free(get);
    try std.testing.expectEqualStrings(
        "GET /admin/v1/users?limit=2 HTTP/1.1\r\nHost: embedded\r\nAuthorization: Bearer " ++ token_bytes ++ "\r\n\r\n",
        get,
    );
    const parsed = try protocol.parse(get);
    try std.testing.expectEqual(protocol.Method.get, parsed.method);
    const post = try render(allocator, .{
        .method = .POST,
        .path = "/admin/v1/groups",
        .token = token,
        .idempotency_key = "k1",
        .body = "{\"name\":\"g\"}",
    });
    defer allocator.free(post);
    const posted = try protocol.parse(post);
    try std.testing.expectEqualStrings("{\"name\":\"g\"}", posted.body);
    try std.testing.expectError(error.IdempotencyKeyRequired, render(allocator, .{
        .method = .POST,
        .path = "groups",
        .token = token,
    }));
    try std.testing.expectError(error.InvalidPath, render(allocator, .{
        .path = "users\r\nX: y",
        .token = token,
    }));
}

test "responses expose status, media type and an owned body" {
    var response = try parseResponse(
        std.testing.allocator,
        "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
    );
    defer response.deinit(std.testing.allocator);
    try std.testing.expectEqual(201, response.status);
    try std.testing.expectEqualStrings("application/json", response.content_type);
    try std.testing.expectEqualStrings("{}", response.body);
}
