//! C ABI for the embedded profile (`include/zopentracker.h`). Every call is
//! thread-safe except `zt_host_destroy`, which must follow the return of
//! `zt_host_run`. Errors are negative `zt_status` values.
const std = @import("std");
const zt = @import("zopentracker");

const allocator = zt.heap.allocator;

const Handle = struct {
    threaded: std.Io.Threaded,
    host: zt.host.Host,
    kept_lock: std.Io.Mutex = .init,
    kept: ?Kept = null,

    /// The response of a POST that did not fit the caller's buffer. It may
    /// hold a passkey or token that is shown only once, so the same call with
    /// a larger buffer gets it instead of running again.
    const Kept = struct {
        call: [32]u8,
        response: zt.host.Response,
    };

    fn takeKept(self: *Handle, call: [32]u8) ?zt.host.Response {
        const io = self.threaded.io();
        self.kept_lock.lockUncancelable(io);
        defer self.kept_lock.unlock(io);
        const kept = self.kept orelse return null;
        if (!std.mem.eql(u8, &kept.call, &call)) return null;
        self.kept = null;
        return kept.response;
    }

    fn keep(self: *Handle, call: [32]u8, response: zt.host.Response) void {
        const io = self.threaded.io();
        self.kept_lock.lockUncancelable(io);
        defer self.kept_lock.unlock(io);
        if (self.kept) |*previous| previous.response.deinit(allocator);
        self.kept = .{ .call = call, .response = response };
    }
};

fn callDigest(parts: []const []const u8) [32]u8 {
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    for (parts) |part| {
        hash.update(std.mem.asBytes(&@as(u64, part.len)));
        hash.update(part);
    }
    return hash.finalResult();
}

const ok: c_int = 0;
const error_invalid_argument: c_int = -1;
const error_out_of_memory: c_int = -2;
const error_not_running: c_int = -3;
const error_buffer_too_small: c_int = -4;
const error_timeout: c_int = -5;
const error_service: c_int = -6;
const error_too_late: c_int = -7;

/// Full semantic version of the library, e.g. "0.3.0" or
/// "0.3.0-dev.4+g1a2b3c4d5e6f". Static storage; never NULL. Its
/// MAJOR.MINOR.PATCH equals the header's ZT_VERSION_* macros.
export fn zt_version() [*:0]const u8 {
    return zt.version.c_string.ptr;
}

/// Lets Mbed TLS use the library's allocator instead of libc, for the whole
/// process. Only before anything in the process has used Mbed TLS.
export fn zt_use_own_tls_memory() c_int {
    zt.tls.useOwnMemory() catch return error_too_late;
    return ok;
}

/// Creates `data_dir` with an embedded configuration and writes the
/// one-time administrator token (64 hex characters plus NUL) to `token_out`.
export fn zt_initialize(
    data_dir: ?[*:0]const u8,
    admin_name: ?[*:0]const u8,
    tracker_port: u16,
    token_out: ?*[65]u8,
) c_int {
    const directory = data_dir orelse return error_invalid_argument;
    const out = token_out orelse return error_invalid_argument;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    var token = zt.host.initialize(
        threaded.io(),
        allocator,
        std.mem.span(directory),
        if (admin_name) |name| std.mem.span(name) else "admin",
        tracker_port,
    ) catch |err| return switch (err) {
        error.OutOfMemory => error_out_of_memory,
        else => error_service,
    };
    defer std.crypto.secureZero(u8, &token);
    out[0..64].* = token;
    out[64] = 0;
    return ok;
}

export fn zt_host_create() ?*Handle {
    const handle = allocator.create(Handle) catch return null;
    handle.threaded = std.Io.Threaded.init(allocator, .{});
    handle.host = zt.host.Host.init(handle.threaded.io());
    handle.kept_lock = .init;
    handle.kept = null;
    return handle;
}

export fn zt_host_destroy(handle: ?*Handle) void {
    const h = handle orelse return;
    if (h.kept) |*kept| kept.response.deinit(allocator);
    h.threaded.deinit();
    allocator.destroy(h);
}

export fn zt_host_run(handle: ?*Handle, config_path: ?[*:0]const u8) c_int {
    const h = handle orelse return error_invalid_argument;
    const path = config_path orelse return error_invalid_argument;
    h.host.run(allocator, std.mem.span(path)) catch |err| {
        zt.logging.err("The embedded tracker stopped because of an error: {s}.", .{@errorName(err)});
        return error_service;
    };
    return ok;
}

export fn zt_host_wait_ready(handle: ?*Handle, timeout_ms: u32) c_int {
    const h = handle orelse return error_invalid_argument;
    h.host.waitReady(.fromMilliseconds(timeout_ms)) catch |err| return switch (err) {
        error.Timeout => error_timeout,
        error.ServiceExited => error_not_running,
        else => error_service,
    };
    return ok;
}

export fn zt_host_stop(handle: ?*Handle) void {
    if (handle) |h| h.host.stop();
}

export fn zt_host_manage(
    handle: ?*Handle,
    method: ?[*:0]const u8,
    path: ?[*:0]const u8,
    token: ?[*:0]const u8,
    idempotency_key: ?[*:0]const u8,
    body: ?[*]const u8,
    body_len: usize,
    out: ?[*]u8,
    out_capacity: usize,
    out_len: ?*usize,
    http_status: ?*c_int,
) c_int {
    const h = handle orelse return error_invalid_argument;
    const method_text = std.mem.span(method orelse return error_invalid_argument);
    const parsed_method: zt.host.Method = if (std.mem.eql(u8, method_text, "GET"))
        .GET
    else if (std.mem.eql(u8, method_text, "POST"))
        .POST
    else
        return error_invalid_argument;
    const request: zt.host.Request = .{
        .method = parsed_method,
        .path = std.mem.span(path orelse return error_invalid_argument),
        .token = std.mem.span(token orelse return error_invalid_argument),
        .idempotency_key = if (idempotency_key) |key| std.mem.span(key) else null,
        .body = if (body) |bytes| bytes[0..body_len] else "",
    };
    const call = callDigest(&.{ request.path, request.token, request.idempotency_key orelse "", request.body });
    const kept = if (parsed_method == .POST) h.takeKept(call) else null;
    var response = kept orelse h.host.manage(allocator, request) catch |err| return switch (err) {
        error.OutOfMemory => error_out_of_memory,
        error.ServiceNotRunning => error_not_running,
        error.InvalidPath,
        error.InvalidHeaderValue,
        error.IdempotencyKeyRequired,
        error.BodyNotAllowed,
        => error_invalid_argument,
        else => error_service,
    };
    var retained = false;
    defer if (!retained) response.deinit(allocator);
    if (http_status) |status| status.* = response.status;
    if (out_len) |len| len.* = response.body.len;
    if (response.body.len > out_capacity) {
        if (parsed_method == .POST) {
            h.keep(call, response);
            retained = true;
        }
        return error_buffer_too_small;
    }
    if (response.body.len != 0) {
        const destination = out orelse return error_invalid_argument;
        @memcpy(destination[0..response.body.len], response.body);
    }
    return ok;
}
