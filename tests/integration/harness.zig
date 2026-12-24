//! Cross-platform integration harness for the live tracker process.
//!
//! Every test owns a `Harness`: an isolated temporary root, free loopback
//! ports, spawned processes whose output goes to per-process log files, and
//! small HTTP, TLS, BEP 15 UDP and management API clients built on `std.Io`.
//! Executables under test arrive through the `integration_options` module
//! that build.zig generates.
const std = @import("std");
const builtin = @import("builtin");
pub const options = @import("integration_options");
const afd = @import("afd.zig");

const Io = std.Io;
const net = Io.net;
const Allocator = std.mem.Allocator;

pub const is_windows = builtin.os.tag == .windows;
pub const is_linux = builtin.os.tag == .linux;
pub const protocol_id: u64 = 0x41727101980;

pub const Family = enum { ip4, ip6 };

pub fn loopback(family: Family, port: u16) net.IpAddress {
    return switch (family) {
        .ip4 => .{ .ip4 = .loopback(port) },
        .ip6 => .{ .ip6 = .loopback(port) },
    };
}

pub fn timeoutMs(ms: i64) Io.Timeout {
    return .{ .duration = .{ .raw = .fromMilliseconds(ms), .clock = .awake } };
}

pub fn deadlineMs(io: Io, ms: i64) Io.Clock.Timestamp {
    return .fromNow(io, .{ .raw = .fromMilliseconds(ms), .clock = .awake });
}

pub fn nowMs(io: Io) i64 {
    return Io.Timestamp.now(io, .awake).toMilliseconds();
}

pub fn nowNs(io: Io) i96 {
    return Io.Timestamp.now(io, .awake).nanoseconds;
}

pub fn sleepMs(io: Io, ms: i64) void {
    io.sleep(.fromMilliseconds(ms), .awake) catch {};
}

/// Fails the current test with a formatted reason.
pub fn fail(comptime fmt: []const u8, args: anytype) error{TestFailed} {
    std.debug.print("integration failure: " ++ fmt ++ "\n", args);
    return error.TestFailed;
}

pub fn check(condition: bool, comptime fmt: []const u8, args: anytype) error{TestFailed}!void {
    if (!condition) return fail(fmt, args);
}

pub fn contains(haystack: []const u8, needle: []const u8) bool {
    return std.mem.find(u8, haystack, needle) != null;
}

pub fn startsWith(haystack: []const u8, prefix: []const u8) bool {
    return std.mem.startsWith(u8, haystack, prefix);
}

fn clip(bytes: []const u8) []const u8 {
    return bytes[0..@min(bytes.len, 400)];
}

// ---------------------------------------------------------------------------
// Pattern matching. `#` matches one or more decimal digits, `%` one or more
// lowercase hex digits (both captured), `*` any run of bytes (lazy, not
// captured). Everything else matches literally.

pub const max_captures = 6;
pub const Captures = struct {
    items: [max_captures][]const u8 = undefined,
    len: usize = 0,

    pub fn get(c: Captures, index: usize) []const u8 {
        std.debug.assert(index < c.len);
        return c.items[index];
    }

    pub fn int(c: Captures, index: usize) u64 {
        return std.fmt.parseInt(u64, c.get(index), 10) catch unreachable;
    }
};

fn matchHere(text: []const u8, pattern: []const u8, captures: *Captures) bool {
    if (pattern.len == 0) return true;
    switch (pattern[0]) {
        '#', '%' => {
            const hex = pattern[0] == '%';
            var n: usize = 0;
            while (n < text.len and (std.ascii.isDigit(text[n]) or
                (hex and text[n] >= 'a' and text[n] <= 'f'))) n += 1;
            if (n == 0) return false;
            // Greedy with backtracking.
            const slot = captures.len;
            while (n > 0) : (n -= 1) {
                captures.len = slot + 1;
                captures.items[slot] = text[0..n];
                if (matchHere(text[n..], pattern[1..], captures)) return true;
            }
            captures.len = slot;
            return false;
        },
        '*' => {
            var n: usize = 0;
            while (n <= text.len) : (n += 1) {
                const saved = captures.len;
                if (matchHere(text[n..], pattern[1..], captures)) return true;
                captures.len = saved;
            }
            return false;
        },
        else => {
            if (text.len == 0 or text[0] != pattern[0]) return false;
            return matchHere(text[1..], pattern[1..], captures);
        },
    }
}

/// Finds the first position where `pattern` matches.
pub fn find(text: []const u8, pattern: []const u8) ?Captures {
    var start: usize = 0;
    while (start <= text.len) : (start += 1) {
        var captures: Captures = .{};
        if (matchHere(text[start..], pattern, &captures)) return captures;
    }
    return null;
}

pub fn expectFind(text: []const u8, pattern: []const u8) !Captures {
    return find(text, pattern) orelse
        fail("pattern {s} not found in: {s}", .{ pattern, clip(text) });
}

pub fn expectContains(text: []const u8, needle: []const u8) !void {
    if (!contains(text, needle))
        return fail("expected {s} in: {s}", .{ needle, clip(text) });
}

pub fn expectNotContains(text: []const u8, needle: []const u8) !void {
    if (contains(text, needle))
        return fail("unexpected {s} in: {s}", .{ needle, clip(text) });
}

/// Value of one Prometheus sample line `name value`.
pub fn metric(text: []const u8, name: []const u8) ?u64 {
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trimEnd(u8, raw, "\r");
        if (line.len > name.len + 1 and startsWith(line, name) and line[name.len] == ' ')
            return std.fmt.parseInt(u64, line[name.len + 1 ..], 10) catch null;
    }
    return null;
}

pub fn expectMetric(text: []const u8, name: []const u8) !u64 {
    return metric(text, name) orelse fail("metrics omitted {s}", .{name});
}

// ---------------------------------------------------------------------------
// HTTP responses.

pub const Response = struct {
    raw: []const u8,
    status: u16,
    head: []const u8,
    body: []const u8,

    pub fn parse(raw: []const u8) !Response {
        const end = std.mem.find(u8, raw, "\r\n\r\n") orelse
            return fail("malformed HTTP response: {s}", .{clip(raw)});
        if (raw.len < 12 or !startsWith(raw, "HTTP/1.1 "))
            return fail("malformed HTTP status line: {s}", .{clip(raw)});
        const status = std.fmt.parseInt(u16, raw[9..12], 10) catch
            return fail("malformed HTTP status: {s}", .{clip(raw)});
        return .{ .raw = raw, .status = status, .head = raw[0..end], .body = raw[end + 4 ..] };
    }

    pub fn header(r: Response, name: []const u8) ?[]const u8 {
        var lines = std.mem.splitSequence(u8, r.head, "\r\n");
        _ = lines.next();
        while (lines.next()) |line| {
            const colon = std.mem.findScalar(u8, line, ':') orelse continue;
            if (std.ascii.eqlIgnoreCase(line[0..colon], name))
                return std.mem.trim(u8, line[colon + 1 ..], " \t");
        }
        return null;
    }
};

fn contentLength(head: []const u8) ?usize {
    var lines = std.mem.splitSequence(u8, head, "\r\n");
    while (lines.next()) |line| {
        const colon = std.mem.findScalar(u8, line, ':') orelse continue;
        if (std.ascii.eqlIgnoreCase(line[0..colon], "content-length"))
            return std.fmt.parseInt(usize, std.mem.trim(u8, line[colon + 1 ..], " \t"), 10) catch null;
    }
    return null;
}

/// Reads one HTTP response: the header block plus Content-Length bytes, or
/// everything until the peer closes. A timeout or reset returns what arrived;
/// any other read error is reported. `tls` is set when `reader` is its
/// plaintext side.
fn readHttp(gpa: Allocator, reader: *Io.Reader, socket: *const TimedReader, tls: ?*const std.crypto.tls.Client) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    var want: ?usize = null;
    while (true) {
        if (want) |n| if (out.items.len >= n) break;
        const chunk = reader.peekGreedy(1) catch |err| switch (err) {
            error.EndOfStream => break,
            error.ReadFailed => {
                try socket.checkError();
                if (tls) |client| if (client.read_err) |cause| return unexpectedRead(cause);
                break;
            },
        };
        try out.appendSlice(gpa, chunk);
        reader.toss(chunk.len);
        if (want == null) {
            if (std.mem.find(u8, out.items, "\r\n\r\n")) |end| {
                if (contentLength(out.items[0..end])) |length| want = end + 4 + length;
            }
        }
    }
    return out.items;
}

fn unexpectedRead(cause: anyerror) error{UnexpectedReadError} {
    std.debug.print("integration failure: unexpected read error: {t}\n", .{cause});
    return error.UnexpectedReadError;
}

/// For probes and refusal checks, where a failed exchange is a valid outcome:
/// passes on the one error that never is.
pub fn tolerate(err: anyerror) error{UnexpectedReadError}!void {
    if (err == error.UnexpectedReadError) return error.UnexpectedReadError;
}

/// `std.Io.Reader` over a stream in which every read honours one deadline.
pub const TimedReader = struct {
    io: Io,
    stream: net.Stream,
    deadline: Io.Clock.Timestamp,
    interface: Io.Reader,
    err: ?anyerror = null,

    pub fn init(stream: net.Stream, io: Io, buffer: []u8, deadline: Io.Clock.Timestamp) TimedReader {
        return .{
            .io = io,
            .stream = stream,
            .deadline = deadline,
            .interface = .{
                .vtable = &.{ .stream = streamImpl, .readVec = readVec },
                .buffer = buffer,
                .seek = 0,
                .end = 0,
            },
        };
    }

    /// After a failed read: fails unless its cause was the deadline or a reset.
    pub fn checkError(r: *const TimedReader) error{UnexpectedReadError}!void {
        const cause = r.err orelse return;
        switch (cause) {
            error.Timeout, error.ConnectionResetByPeer => {},
            else => return unexpectedRead(cause),
        }
    }

    fn streamImpl(io_r: *Io.Reader, io_w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const dest = limit.slice(try io_w.writableSliceGreedy(1));
        var data: [1][]u8 = .{dest};
        const n = try readVec(io_r, &data);
        io_w.advance(n);
        return n;
    }

    fn readVec(io_r: *Io.Reader, data: [][]u8) Io.Reader.Error!usize {
        const r: *TimedReader = @alignCast(@fieldParentPtr("interface", io_r));
        var iovecs: [8][]u8 = undefined;
        const dest_n, const data_size = try io_r.writableVector(&iovecs, data);
        r.err = null;
        const n = r.receive(iovecs[0..dest_n]) catch |err| {
            r.err = err;
            return error.ReadFailed;
        };
        if (n == 0) return error.EndOfStream;
        if (n > data_size) {
            io_r.end += n - data_size;
            return data_size;
        }
        return n;
    }

    fn receive(r: *TimedReader, data: [][]u8) !usize {
        const handle = r.stream.socket.handle;
        if (comptime is_windows) return afd.read(r.io, handle, data, r.deadline);
        const result = try r.io.operateTimeout(.{ .net_read = .{
            .socket_handle = handle,
            .data = data,
        } }, .{ .deadline = r.deadline });
        return (try result.net_read).data_len;
    }
};

// ---------------------------------------------------------------------------
// Processes.

pub const Process = struct {
    h: *Harness,
    name: []const u8,
    log_path: []const u8,
    child: std.process.Child,
    os_id: std.process.Child.Id,
    waiter: ?std.Thread = null,
    done: std.atomic.Value(bool) = .init(false),
    term: std.process.Child.Term = .{ .unknown = 0 },

    fn waiterMain(p: *Process) void {
        p.term = p.child.wait(p.h.io) catch .{ .unknown = 0 };
        p.done.store(true, .release);
    }

    pub fn exited(p: *Process) bool {
        return p.done.load(.acquire);
    }

    /// Waits up to `ms` for exit; null when still running.
    pub fn waitFor(p: *Process, ms: i64) ?std.process.Child.Term {
        const deadline = nowMs(p.h.io) + ms;
        while (!p.exited()) {
            if (nowMs(p.h.io) >= deadline) return null;
            sleepMs(p.h.io, 10);
        }
        if (p.waiter) |thread| {
            thread.join();
            p.waiter = null;
        }
        return p.term;
    }

    pub fn pid(p: *Process) std.process.Child.Id {
        return p.os_id;
    }

    /// POSIX signal delivery. Windows has no signals; callers gate on that.
    pub fn signal(p: *Process, sig: std.posix.SIG) void {
        if (comptime is_windows) @compileError("signals are POSIX-only");
        if (!p.exited()) std.posix.kill(p.os_id, sig) catch {};
    }

    pub fn forceKill(p: *Process) void {
        if (p.exited()) {
            _ = p.waitFor(0);
            return;
        }
        if (comptime is_windows) {
            const windows = std.os.windows;
            _ = windows.ntdll.NtTerminateProcess(p.os_id, @fromBackingInt(@as(u32, 1)));
        } else {
            std.posix.kill(p.os_id, .KILL) catch {};
        }
        _ = p.waitFor(10_000);
    }

    /// Asks the process to stop (SIGTERM on POSIX, termination on Windows),
    /// escalating to a hard kill after `grace_ms`.
    pub fn stop(p: *Process, grace_ms: i64) void {
        if (p.exited()) {
            _ = p.waitFor(0);
            return;
        }
        if (comptime !is_windows) {
            p.signal(.TERM);
            if (p.waitFor(grace_ms) != null) return;
        }
        p.forceKill();
    }

    /// Requires exit within `ms` with status zero.
    pub fn expectCleanExit(p: *Process, ms: i64) !void {
        const term = p.waitFor(ms) orelse
            return fail("{s} did not exit within {d} ms", .{ p.name, ms });
        if (!term.success()) return fail("{s} {f}", .{ p.name, term });
    }

    pub fn log(p: *Process) []const u8 {
        return p.h.readFile(p.log_path) catch "";
    }

    /// Resident and peak resident set sizes in KiB.
    pub fn memoryKib(p: *Process) !struct { rss: u64, hwm: u64 } {
        if (comptime is_linux) {
            var path_buf: [64]u8 = undefined;
            const path = try std.fmt.bufPrint(&path_buf, "/proc/{d}/status", .{p.os_id});
            // procfs reports size 0, so read it as a stream.
            const file = try Io.Dir.cwd().openFile(p.h.io, path, .{});
            defer file.close(p.h.io);
            var status_buf: [8192]u8 = undefined;
            var status_len: usize = 0;
            while (status_len < status_buf.len) {
                const n = file.readStreaming(p.h.io, &.{status_buf[status_len..]}) catch |err| switch (err) {
                    error.EndOfStream => break,
                    else => return err,
                };
                if (n == 0) break;
                status_len += n;
            }
            const status = status_buf[0..status_len];
            var rss: u64 = 0;
            var hwm: u64 = 0;
            var lines = std.mem.splitScalar(u8, status, '\n');
            while (lines.next()) |line| {
                const colon = std.mem.findScalar(u8, line, ':') orelse continue;
                var words = std.mem.tokenizeAny(u8, line[colon + 1 ..], " \t");
                const value = std.fmt.parseInt(u64, words.next() orelse continue, 10) catch continue;
                if (std.mem.eql(u8, line[0..colon], "VmRSS")) rss = value;
                if (std.mem.eql(u8, line[0..colon], "VmHWM")) hwm = value;
            }
            if (rss == 0 or hwm == 0) return fail("could not read VmRSS/VmHWM from {s}", .{path});
            return .{ .rss = rss, .hwm = hwm };
        } else if (comptime is_windows) {
            const windows = std.os.windows;
            var counters: windows.PROCESS.VM_COUNTERS = undefined;
            switch (windows.ntdll.NtQueryInformationProcess(
                p.os_id,
                .VmCounters,
                &counters,
                @sizeOf(windows.PROCESS.VM_COUNTERS),
                null,
            )) {
                .SUCCESS => return .{
                    .rss = counters.WorkingSetSize / 1024,
                    .hwm = counters.PeakWorkingSetSize / 1024,
                },
                else => return error.Unexpected,
            }
        } else {
            return error.SkipZigTest;
        }
    }
};

pub const SpawnOptions = struct {
    cwd: ?[]const u8 = null,
    environ_map: ?*const std.process.Environ.Map = null,
    stdin_data: ?[]const u8 = null,
};

pub const RunResult = struct {
    term: std.process.Child.Term,
    output: []const u8,

    pub fn ok(r: RunResult) bool {
        return r.term.success();
    }

    pub fn code(r: RunResult) ?u8 {
        return switch (r.term) {
            .exited => |c| c,
            else => null,
        };
    }
};

// ---------------------------------------------------------------------------
// The harness.

pub const Harness = struct {
    arena_state: std.heap.ArenaAllocator,
    gpa: Allocator,
    io: Io,
    environ: std.process.Environ,
    root: []const u8,
    /// Absolute paths of the executables under test (build options are
    /// relative to the build root, and some tests change directory).
    driver: []const u8 = "",
    /// The driver that waits for connections with poll on Linux, too.
    poll_driver: []const u8 = "",
    use_poll: bool = false,
    tracker: []const u8 = "",
    storage_fault: []const u8 = "",
    loadgen: []const u8 = "",
    source_root: []const u8 = "",
    processes: std.ArrayList(*Process) = .empty,
    ports: std.ArrayList(u16) = .empty,
    spawn_count: usize = 0,

    /// Test entry point: uses the test runner's Io and environment.
    pub fn create(name: []const u8) !*Harness {
        return createWith(std.testing.io, std.testing.environ, name);
    }

    pub fn createWith(io: Io, environ: std.process.Environ, name: []const u8) !*Harness {
        var arena_state = std.heap.ArenaAllocator.init(std.heap.page_allocator);
        const h = try arena_state.allocator().create(Harness);
        h.* = .{ .arena_state = arena_state, .gpa = undefined, .io = io, .environ = environ, .root = undefined };
        h.gpa = h.arena_state.allocator();
        var random: [8]u8 = undefined;
        h.io.random(&random);
        const base = tempBase(h.gpa, environ);
        h.root = try std.fmt.allocPrint(h.gpa, "{s}{c}zot-{s}-{x}", .{
            base, std.fs.path.sep, name, std.mem.readInt(u64, &random, .little),
        });
        try Io.Dir.cwd().createDirPath(h.io, h.root);
        const cwd = try std.process.currentPathAlloc(io, h.gpa);
        h.driver = try std.fs.path.resolve(h.gpa, &.{ cwd, options.driver });
        h.poll_driver = try std.fs.path.resolve(h.gpa, &.{ cwd, options.poll_driver });
        h.tracker = try std.fs.path.resolve(h.gpa, &.{ cwd, options.tracker });
        h.storage_fault = try std.fs.path.resolve(h.gpa, &.{ cwd, options.storage_fault });
        h.loadgen = try std.fs.path.resolve(h.gpa, &.{ cwd, options.loadgen });
        h.source_root = try std.fs.path.resolve(h.gpa, &.{ cwd, options.source_root });
        return h;
    }

    fn tempBase(gpa: Allocator, environ: std.process.Environ) []const u8 {
        const names: []const []const u8 = if (is_windows) &.{ "TEMP", "TMP" } else &.{"TMPDIR"};
        for (names) |name| {
            const value = environ.getAlloc(gpa, name) catch continue;
            if (value.len != 0) return std.mem.trimEnd(u8, value, "/\\");
        }
        return if (is_windows) "C:\\Windows\\Temp" else "/tmp";
    }

    pub fn destroy(h: *Harness) void {
        for (h.processes.items) |p| p.forceKill();
        const keep = h.environ.containsUnempty(h.gpa, "ZOT_KEEP_TEST_ROOT") catch false;
        if (keep) {
            std.debug.print("kept integration root {s}\n", .{h.root});
        } else {
            var attempt: usize = 0;
            while (attempt < 40) : (attempt += 1) {
                Io.Dir.cwd().deleteTree(h.io, h.root) catch {
                    sleepMs(h.io, 50);
                    continue;
                };
                break;
            }
        }
        var arena_state = h.arena_state;
        arena_state.deinit();
    }

    /// Prints every process log; meant for `errdefer`.
    pub fn dumpLogs(h: *Harness) void {
        for (h.processes.items) |p| {
            const text = p.log();
            const tail = text[text.len -| 8192..];
            std.debug.print("--- {s} log ({s}) ---\n{s}\n", .{ p.name, p.log_path, tail });
        }
    }

    pub fn fmt(h: *Harness, comptime format: []const u8, args: anytype) []const u8 {
        return std.fmt.allocPrint(h.gpa, format, args) catch @panic("out of memory");
    }

    pub fn path(h: *Harness, name: []const u8) []const u8 {
        return std.fs.path.join(h.gpa, &.{ h.root, name }) catch @panic("out of memory");
    }

    pub fn mkdir(h: *Harness, name: []const u8) ![]const u8 {
        const full = h.path(name);
        try Io.Dir.cwd().createDirPath(h.io, full);
        return full;
    }

    pub fn writeFile(h: *Harness, file_path: []const u8, data: []const u8) !void {
        try Io.Dir.cwd().writeFile(h.io, .{ .sub_path = file_path, .data = data });
    }

    pub fn readFile(h: *Harness, file_path: []const u8) ![]u8 {
        return Io.Dir.cwd().readFileAlloc(h.io, file_path, h.gpa, .limited(64 * 1024 * 1024));
    }

    pub fn exists(h: *Harness, file_path: []const u8) bool {
        Io.Dir.cwd().access(h.io, file_path, .{}) catch return false;
        return true;
    }

    pub fn copyFile(h: *Harness, from: []const u8, to: []const u8) !void {
        const data = try h.readFile(from);
        try h.writeFile(to, data);
    }

    pub fn deleteFile(h: *Harness, file_path: []const u8) !void {
        try Io.Dir.cwd().deleteFile(h.io, file_path);
    }

    pub fn randomHex(h: *Harness, comptime bytes: usize) []const u8 {
        var random: [bytes]u8 = undefined;
        h.io.random(&random);
        const out = h.gpa.alloc(u8, bytes * 2) catch @panic("out of memory");
        const digits = "0123456789abcdef";
        for (random, 0..) |byte, i| {
            out[2 * i] = digits[byte >> 4];
            out[2 * i + 1] = digits[byte & 15];
        }
        return out;
    }

    // -- JSON ---------------------------------------------------------------

    pub fn json(h: *Harness, value: anytype) []const u8 {
        return std.json.Stringify.valueAlloc(h.gpa, value, .{}) catch @panic("out of memory");
    }

    pub fn writeJson(h: *Harness, file_path: []const u8, value: anytype) !void {
        const text = std.json.Stringify.valueAlloc(h.gpa, value, .{ .whitespace = .indent_2 }) catch
            @panic("out of memory");
        try h.writeFile(file_path, text);
    }

    pub fn parseJson(h: *Harness, text: []const u8) !std.json.Value {
        return std.json.parseFromSliceLeaky(std.json.Value, h.gpa, text, .{}) catch
            fail("invalid JSON: {s}", .{clip(text)});
    }

    pub fn loadJson(h: *Harness, file_path: []const u8) !std.json.Value {
        return h.parseJson(try h.readFile(file_path));
    }

    /// Converts any serializable value to a dynamic JSON value.
    pub fn toValue(h: *Harness, value: anytype) std.json.Value {
        const T = @TypeOf(value);
        if (T == std.json.Value) return value;
        const text = h.json(value);
        return std.json.parseFromSliceLeaky(std.json.Value, h.gpa, text, .{}) catch unreachable;
    }

    /// Sets a dotted path (`network.mode`) in an object tree, creating
    /// intermediate objects.
    pub fn setJson(h: *Harness, root: *std.json.Value, dotted: []const u8, value: anytype) void {
        var node = root;
        var parts = std.mem.splitScalar(u8, dotted, '.');
        var key = parts.next().?;
        while (parts.next()) |next| {
            const entry = node.object.getOrPut(h.gpa, key) catch @panic("out of memory");
            if (!entry.found_existing or entry.value_ptr.* != .object)
                entry.value_ptr.* = .{ .object = .empty };
            node = entry.value_ptr;
            key = next;
        }
        node.object.put(h.gpa, key, h.toValue(value)) catch @panic("out of memory");
    }

    pub fn writeJsonValue(h: *Harness, file_path: []const u8, value: std.json.Value) !void {
        try h.writeJson(file_path, value);
    }

    // -- Ports --------------------------------------------------------------

    /// A port free for TCP and UDP on both loopback families.
    pub fn freePort(h: *Harness) !u16 {
        var attempts: usize = 0;
        while (attempts < 200) : (attempts += 1) {
            // Below every platform's ephemeral range, so outgoing sockets
            // (curl, probes, other programs) cannot take the port between
            // this check and the tracker's bind.
            var random: [2]u8 = undefined;
            h.io.random(&random);
            const port = 20_000 + std.mem.readInt(u16, &random, .little) % 12_000;
            if (std.mem.findScalar(u16, h.ports.items, port) != null) continue;
            if (!h.portFree(port)) continue;
            try h.ports.append(h.gpa, port);
            return port;
        }
        return fail("no free loopback port", .{});
    }

    pub fn portFree(h: *Harness, port: u16) bool {
        const wildcard: net.IpAddress = .{ .ip6 = .unspecified(port) };
        const any = wildcard.bind(h.io, .{ .mode = .dgram }) catch return false;
        any.close(h.io);
        for ([_]Family{ .ip6, .ip4 }) |family| {
            const address = loopback(family, port);
            // POSIX: like the tracker, ignore connections left in TIME_WAIT by an
            // earlier run; a live listener still fails. On Windows the option
            // would let this probe share a port that is in use.
            var server = address.listen(h.io, .{ .reuse_address = !is_windows }) catch return false;
            server.deinit(h.io);
            const udp = address.bind(h.io, .{ .mode = .dgram, .ip6_only = if (family == .ip6) true else null }) catch
                return false;
            udp.close(h.io);
        }
        return true;
    }

    pub fn freePorts(h: *Harness, comptime n: usize) ![n]u16 {
        var out: [n]u16 = undefined;
        for (&out) |*port| port.* = try h.freePort();
        return out;
    }

    // -- Processes ----------------------------------------------------------

    /// Runs a command to completion with a deadline, capturing output.
    pub fn run(h: *Harness, argv: []const []const u8, timeout_ms: i64) !RunResult {
        const result = std.process.run(h.gpa, h.io, .{
            .argv = argv,
            .timeout = timeoutMs(timeout_ms),
        }) catch |err| return fail("{s} failed to run: {t}", .{ argv[0], err });
        const output = try std.mem.concat(h.gpa, u8, &.{ result.stdout, result.stderr });
        return .{ .term = result.term, .output = output };
    }

    pub fn runOk(h: *Harness, argv: []const []const u8, timeout_ms: i64) ![]const u8 {
        const result = try h.run(argv, timeout_ms);
        if (!result.ok()) {
            const joined = std.mem.join(h.gpa, " ", argv) catch "";
            return fail("`{s}` {f}: {s}", .{ joined, result.term, clip(result.output) });
        }
        return result.output;
    }

    pub fn spawn(h: *Harness, name: []const u8, argv: []const []const u8, spawn_options: SpawnOptions) !*Process {
        h.spawn_count += 1;
        for (argv, 0..) |arg, index| {
            if (std.mem.eql(u8, arg, "--config") and index + 1 < argv.len) try h.applyUdpOverrides(argv[index + 1]);
        }
        const log_path = h.path(h.fmt("{s}-{d}.log", .{ name, h.spawn_count }));
        const log_file = try Io.Dir.cwd().createFile(h.io, log_path, .{});
        defer log_file.close(h.io);
        const p = try h.gpa.create(Process);
        const child = std.process.spawn(h.io, .{
            .argv = argv,
            .cwd = if (spawn_options.cwd) |dir| .{ .path = dir } else .inherit,
            .environ_map = spawn_options.environ_map,
            .stdin = if (spawn_options.stdin_data != null) .pipe else .ignore,
            .stdout = .{ .file = log_file },
            .stderr = .{ .file = log_file },
            .create_no_window = true,
        }) catch |err| return fail("cannot spawn {s}: {t}", .{ argv[0], err });
        p.* = .{ .h = h, .name = name, .log_path = log_path, .child = child, .os_id = child.id.? };
        if (spawn_options.stdin_data) |data| {
            if (p.child.stdin) |stdin| {
                stdin.writeStreamingAll(h.io, data) catch {};
                stdin.close(h.io);
                p.child.stdin = null;
            }
        }
        p.waiter = try std.Thread.spawn(.{}, Process.waiterMain, .{p});
        try h.processes.append(h.gpa, p);
        return p;
    }

    /// The forced udp.io_backend / udp.socket_mode, if any (environment
    /// first, then the -Dudp-io-backend / -Dudp-socket-mode build options).
    pub fn udpOverride(h: *Harness, comptime key: enum { io_backend, socket_mode }) ?[]const u8 {
        const env_name, const built = switch (key) {
            .io_backend => .{ "ZOT_UDP_IO_BACKEND", options.udp_io_backend },
            .socket_mode => .{ "ZOT_UDP_SOCKET_MODE", options.udp_socket_mode },
        };
        const value = h.env(env_name) orelse built;
        return if (value.len == 0) null else value;
    }

    /// Writes the forced UDP backend settings into a tracker config file.
    fn applyUdpOverrides(h: *Harness, config_path: []const u8) !void {
        const backend = h.udpOverride(.io_backend);
        const mode = h.udpOverride(.socket_mode);
        if (backend == null and mode == null) return;
        var config = try h.loadJson(config_path);
        if (backend) |value| h.setJson(&config, "udp.io_backend", value);
        if (mode) |value| h.setJson(&config, "udp.socket_mode", value);
        try h.writeJsonValue(config_path, config);
    }

    // -- Tracker fixtures -----------------------------------------------------

    /// Runs `init` and returns the one-time administrator token.
    pub fn bootstrap(h: *Harness, data_dir: []const u8, admin_name: ?[]const u8) ![]const u8 {
        var argv: std.ArrayList([]const u8) = .empty;
        try argv.appendSlice(h.gpa, &.{ h.driver, "init", "--data-dir", data_dir });
        if (admin_name) |name| try argv.appendSlice(h.gpa, &.{ "--admin-name", name });
        try argv.append(h.gpa, "--plaintext");
        const output = try h.runOk(argv.items, 30_000);
        const captures = try expectFind(output, "admin token (show once): %");
        const token = captures.get(0);
        try check(token.len == 64, "bootstrap token was not 64 hex digits", .{});
        return token;
    }

    pub fn driverOk(h: *Harness, args: []const []const u8) ![]const u8 {
        var argv: std.ArrayList([]const u8) = .empty;
        try argv.append(h.gpa, h.driver);
        try argv.appendSlice(h.gpa, args);
        return h.runOk(argv.items, 60_000);
    }

    pub fn selfSigned(h: *Harness, hostname: []const u8, days: []const u8, cert: []const u8, key: []const u8) !void {
        _ = try h.driverOk(&.{
            "tls",        "generate-self-signed", "--hostname", hostname, "--days", days,
            "--cert-out", cert,                   "--key-out",  key,
        });
    }

    pub fn startTracker(h: *Harness, name: []const u8, config_path: []const u8) !*Process {
        return h.spawn(name, &.{ if (h.use_poll) h.poll_driver else h.driver, "--config", config_path }, .{});
    }

    /// Readiness probe used by the tracker tests: the public listener answers
    /// `GET /metrics` with 404 on IPv6 loopback.
    pub fn waitTracker404(h: *Harness, p: *Process, port: u16) !void {
        const deadline = nowMs(h.io) + 8000;
        while (nowMs(h.io) < deadline) {
            if (p.exited()) return fail("{s} exited during startup: {f}", .{ p.name, p.term });
            const raw = h.httpRaw(.ip6, port, "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", 500) catch |err| {
                try tolerate(err);
                sleepMs(h.io, 50);
                continue;
            };
            if (startsWith(raw, "HTTP/1.1 404 Not Found")) return;
            sleepMs(h.io, 50);
        }
        return fail("{s} did not become ready within 8 seconds", .{p.name});
    }

    /// Readiness probe for an authenticated plaintext management listener.
    pub fn waitHealthy(h: *Harness, p: *Process, api: Api) !void {
        const deadline = nowMs(h.io) + 10_000;
        while (nowMs(h.io) < deadline) {
            if (p.exited()) return fail("{s} exited during startup: {f}", .{ p.name, p.term });
            // `health` answers a moment earlier, while workers still start.
            if (api.call("GET", "ready", null, null)) |response| {
                if (response.status == 200) return;
            } else |err| try tolerate(err);
            sleepMs(h.io, 50);
        }
        return fail("{s} management did not become ready", .{p.name});
    }

    /// Polls a UDP BEP 15 connect until the tracker answers.
    pub fn waitUdp(h: *Harness, p: *Process, port: u16) !void {
        var udp = try Udp.open(h, .ip6);
        defer udp.close();
        const deadline = nowMs(h.io) + 8000;
        while (nowMs(h.io) < deadline) {
            if (p.exited()) return fail("{s} exited during startup: {f}", .{ p.name, p.term });
            if (udp.connectTimeout(port, 0x12345678, 250)) |_| return else |err| try tolerate(err);
        }
        return fail("{s} did not answer BEP 15 connect within 8 seconds", .{p.name});
    }

    // -- Plain TCP / HTTP -----------------------------------------------------

    /// Loopback connects complete or fail immediately; std's connect
    /// timeout is not implemented on every backend, so none is passed.
    pub fn tcpConnect(h: *Harness, family: Family, port: u16, timeout_ms: i64) !net.Stream {
        _ = timeout_ms;
        const address = loopback(family, port);
        return address.connect(h.io, .{ .mode = .stream });
    }

    /// Sends raw bytes and returns one HTTP response (or whatever arrived
    /// before close or the deadline).
    pub fn httpRaw(h: *Harness, family: Family, port: u16, request: []const u8, timeout_ms: i64) ![]u8 {
        const stream = try h.tcpConnect(family, port, timeout_ms);
        defer stream.close(h.io);
        var write_buffer: [1024]u8 = undefined;
        var writer = stream.writer(h.io, &write_buffer);
        try writer.interface.writeAll(request);
        try writer.interface.flush();
        var read_buffer: [16 * 1024]u8 = undefined;
        var reader: TimedReader = .init(stream, h.io, &read_buffer, deadlineMs(h.io, timeout_ms));
        return readHttp(h.gpa, &reader.interface, &reader, null);
    }

    pub fn http(h: *Harness, family: Family, port: u16, request: []const u8) !Response {
        return Response.parse(try h.httpRaw(family, port, request, 5000));
    }

    pub fn httpGet(h: *Harness, family: Family, port: u16, target: []const u8, extra_headers: []const u8) !Response {
        return h.http(family, port, h.fmt(
            "GET {s} HTTP/1.1\r\nHost: localhost\r\n{s}Connection: close\r\n\r\n",
            .{ target, extra_headers },
        ));
    }

    // -- TLS ------------------------------------------------------------------

    pub fn tlsRaw(h: *Harness, port: u16, ca: ?[]const u8, request: []const u8, timeout_ms: i64) ![]u8 {
        var session = try TlsSession.open(h, port, ca, timeout_ms);
        defer session.close();
        return session.exchange(request);
    }

    pub fn tlsGet(h: *Harness, port: u16, ca: ?[]const u8, target: []const u8, token: ?[]const u8) !Response {
        const auth = if (token) |t| h.fmt("Authorization: Bearer {s}\r\n", .{t}) else "";
        return Response.parse(try h.tlsRaw(port, ca, h.fmt(
            "GET {s} HTTP/1.1\r\nHost: localhost\r\n{s}Connection: close\r\n\r\n",
            .{ target, auth },
        ), 5000));
    }

    // -- Tools ----------------------------------------------------------------

    /// Locates an executable on PATH.
    pub fn findTool(h: *Harness, name: []const u8) ?[]const u8 {
        const path_value = h.environ.getAlloc(h.gpa, "PATH") catch return null;
        const delimiter: u8 = if (is_windows) ';' else ':';
        var entries = std.mem.splitScalar(u8, path_value, delimiter);
        while (entries.next()) |dir| {
            if (dir.len == 0) continue;
            const candidates: []const []const u8 = if (is_windows)
                &.{ h.fmt("{s}.exe", .{name}), name }
            else
                &.{name};
            for (candidates) |candidate| {
                const full = std.fs.path.join(h.gpa, &.{ dir, candidate }) catch continue;
                const stat = Io.Dir.cwd().statFile(h.io, full, .{}) catch continue;
                if (stat.kind == .file) return full;
            }
        }
        return null;
    }

    pub fn requireTool(h: *Harness, name: []const u8) ![]const u8 {
        return h.findTool(name) orelse {
            std.debug.print("skipping: {s} is not on PATH\n", .{name});
            return error.SkipZigTest;
        };
    }

    /// For what this system does not allow, with the output that shows it.
    pub fn skip(what: []const u8, output: []const u8) error{SkipZigTest} {
        std.debug.print("skipping: {s}: {s}\n", .{ what, std.mem.trim(u8, output, " \n") });
        return error.SkipZigTest;
    }

    /// Skips the test, with the reason, unless `argv` succeeds. It does exactly
    /// what the test needs from this system, and nothing with the tracker, so
    /// every failure after it is a real one. `what` is what is missing then.
    pub fn requireSystem(h: *Harness, what: []const u8, argv: []const []const u8) !void {
        _ = try h.requireTool(argv[0]);
        const result = try h.run(argv, 10_000);
        if (result.ok()) return;
        std.debug.print("skipping: {s}: {s}\n", .{ what, std.mem.trim(u8, result.output, " \n") });
        return error.SkipZigTest;
    }

    /// For tests in which strace makes system calls fail.
    pub fn requireStrace(h: *Harness) !void {
        try h.requireSystem("strace may not trace or inject errors", &.{
            "strace", "-f", "-o", "/dev/null", "-e", "trace=fchdir", "-e", "inject=fchdir:error=EIO:when=1", "true",
        });
    }

    pub fn env(h: *Harness, name: []const u8) ?[]const u8 {
        const value = h.environ.getAlloc(h.gpa, name) catch return null;
        return if (value.len == 0) null else value;
    }
};

// ---------------------------------------------------------------------------
// TLS client sessions (std.crypto.tls).

fn setSocketOption(io: Io, stream: net.Stream, level: i32, option: u32, value: c_int) void {
    var bytes = std.mem.toBytes(value);
    if (comptime is_windows) {
        // std.Io sockets are AFD handles, which ws2_32 does not know.
        const windows = std.os.windows;
        _ = io.operate(.{ .device_io_control = .{
            .file = .{ .handle = stream.socket.handle, .flags = .{ .nonblocking = true } },
            .code = windows.IOCTL.AFD.SOCKOPT,
            .in = @ptrCast(&windows.AFD.SOCKOPT_INFO{
                .mode = .set,
                .level = level,
                .optname = option,
                .optval = &bytes,
                .optlen = bytes.len,
            }),
        } }) catch {};
    } else {
        std.posix.setsockopt(stream.socket.handle, level, option, &bytes) catch {};
    }
}

pub fn disableNagle(io: Io, stream: net.Stream) void {
    setSocketOption(io, stream, 6, 1, 1); // IPPROTO_TCP, TCP_NODELAY everywhere
}

/// Shrinks a connected socket's receive buffer so the peer's writes stall.
pub fn shrinkReceiveBuffer(io: Io, stream: net.Stream, bytes: u31) void {
    if (comptime is_windows)
        setSocketOption(io, stream, 0xffff, 0x1002, bytes) // SOL_SOCKET, SO_RCVBUF
    else
        setSocketOption(io, stream, std.posix.SOL.SOCKET, std.posix.SO.RCVBUF, bytes);
}

pub const TlsSession = struct {
    h: *Harness,
    stream: net.Stream,
    socket_reader: TimedReader,
    socket_writer: net.Stream.Writer,
    client: std.crypto.tls.Client,
    bundle: std.crypto.Certificate.Bundle,
    lock: std.Io.RwLock,
    buffers: []u8,
    entropy: [std.crypto.tls.Client.Options.entropy_len]u8,
    /// Duration of the TLS handshake alone (no TCP connect, no CA loading).
    handshake_ns: u64,

    pub fn open(h: *Harness, port: u16, ca: ?[]const u8, timeout_ms: i64) !*TlsSession {
        const s = try h.gpa.create(TlsSession);
        s.h = h;
        s.stream = try h.tcpConnect(.ip6, port, timeout_ms);
        errdefer s.stream.close(h.io);
        const min = std.crypto.tls.Client.min_buffer_len;
        s.buffers = try h.gpa.alloc(u8, 3 * min + std.crypto.tls.max_ciphertext_record_len);
        s.socket_reader = .init(s.stream, h.io, s.buffers[0..min], deadlineMs(h.io, timeout_ms));
        s.socket_writer = s.stream.writer(h.io, s.buffers[min .. 2 * min]);
        h.io.random(&s.entropy);
        const now = Io.Clock.real.now(h.io);
        s.bundle = .empty;
        s.lock = .init;
        if (ca) |ca_path| try s.bundle.addCertsFromFilePathAbsolute(h.gpa, h.io, now, ca_path);
        disableNagle(h.io, s.stream);
        const handshake_started = nowNs(h.io);
        s.client = std.crypto.tls.Client.init(
            &s.socket_reader.interface,
            &s.socket_writer.interface,
            .{
                .host = if (ca == null) .no_verification else .{ .explicit = "localhost" },
                .ca = if (ca == null) .no_verification else .{ .bundle = .{
                    .gpa = h.gpa,
                    .io = h.io,
                    .lock = &s.lock,
                    .bundle = &s.bundle,
                } },
                .read_buffer = s.buffers[2 * min .. 3 * min],
                .write_buffer = s.buffers[3 * min ..],
                .entropy = &s.entropy,
                .realtime_now = now,
                .allow_truncation_attacks = true,
            },
        ) catch |err| {
            try s.socket_reader.checkError();
            return err;
        };
        s.handshake_ns = @intCast(nowNs(h.io) - handshake_started);
        return s;
    }

    /// Extends the read deadline (e.g. for held sessions).
    pub fn setDeadline(s: *TlsSession, timeout_ms: i64) void {
        s.socket_reader.deadline = deadlineMs(s.h.io, timeout_ms);
    }

    pub fn exchange(s: *TlsSession, request: []const u8) ![]u8 {
        try s.client.writer.writeAll(request);
        try s.client.writer.flush();
        try s.socket_writer.interface.flush();
        return readHttp(s.h.gpa, &s.client.reader, &s.socket_reader, &s.client);
    }

    pub fn close(s: *TlsSession) void {
        s.stream.close(s.h.io);
    }
};

// ---------------------------------------------------------------------------
// BEP 15 UDP client.

pub const AnnounceOptions = struct {
    info_hash: [20]u8,
    peer_id: [20]u8,
    downloaded: u64 = 0,
    left: u64 = 1,
    uploaded: u64 = 0,
    event: u32 = 0,
    key: ?u32 = null,
    num_want: i32 = -1,
    port: u16 = 6881,
    url_data: []const u8 = "",
};

pub const Udp = struct {
    h: *Harness,
    socket: net.Socket,
    family: Family,

    pub fn open(h: *Harness, family: Family) !Udp {
        const address = loopback(family, 0);
        const socket = try address.bind(h.io, .{
            .mode = .dgram,
            .ip6_only = if (family == .ip6) true else null,
        });
        return .{ .h = h, .socket = socket, .family = family };
    }

    pub fn close(u: *Udp) void {
        u.socket.close(u.h.io);
    }

    pub fn send(u: *Udp, port: u16, data: []const u8) !void {
        const dest = loopback(u.family, port);
        try u.socket.send(u.h.io, &dest, data);
    }

    pub fn receive(u: *Udp, buffer: []u8, timeout_ms: i64) ![]u8 {
        return u.receiveInner(buffer, timeout_ms) catch |err| switch (err) {
            error.Timeout => error.Timeout,
            else => unexpectedRead(err),
        };
    }

    fn receiveInner(u: *Udp, buffer: []u8, timeout_ms: i64) ![]u8 {
        const io = u.h.io;
        if (comptime is_windows)
            return buffer[0..try afd.receive(io, u.socket.handle, buffer, deadlineMs(io, timeout_ms))];
        const message = try u.socket.receiveTimeout(io, buffer, timeoutMs(timeout_ms));
        return message.data;
    }

    pub fn connectTimeout(u: *Udp, port: u16, transaction: u32, timeout_ms: i64) !u64 {
        var packet: [16]u8 = undefined;
        std.mem.writeInt(u64, packet[0..8], protocol_id, .big);
        std.mem.writeInt(u32, packet[8..12], 0, .big);
        std.mem.writeInt(u32, packet[12..16], transaction, .big);
        try u.send(port, &packet);
        var buffer: [2048]u8 = undefined;
        const deadline = nowMs(u.h.io) + timeout_ms;
        while (true) {
            const remaining = deadline - nowMs(u.h.io);
            if (remaining <= 0) return error.Timeout;
            const response = try u.receive(&buffer, remaining);
            if (response.len != 16) return fail("invalid UDP connect length {d}", .{response.len});
            const action = std.mem.readInt(u32, response[0..4], .big);
            const echoed = std.mem.readInt(u32, response[4..8], .big);
            if (echoed != transaction) continue; // stale reply from an earlier probe
            try check(action == 0, "invalid UDP connect action {d}", .{action});
            return std.mem.readInt(u64, response[8..16], .big);
        }
    }

    pub fn connect(u: *Udp, port: u16, transaction: u32) !u64 {
        return u.connectTimeout(port, transaction, 3000);
    }

    pub fn announcePacket(buffer: []u8, connection_id: u64, transaction: u32, o: AnnounceOptions) ![]u8 {
        try check(o.url_data.len <= 255, "BEP 41 URLData chunk is too long", .{});
        const len: usize = 98 + if (o.url_data.len == 0) 0 else 3 + o.url_data.len;
        const packet = buffer[0..len];
        std.mem.writeInt(u64, packet[0..8], connection_id, .big);
        std.mem.writeInt(u32, packet[8..12], 1, .big);
        std.mem.writeInt(u32, packet[12..16], transaction, .big);
        @memcpy(packet[16..36], &o.info_hash);
        @memcpy(packet[36..56], &o.peer_id);
        std.mem.writeInt(u64, packet[56..64], o.downloaded, .big);
        std.mem.writeInt(u64, packet[64..72], o.left, .big);
        std.mem.writeInt(u64, packet[72..80], o.uploaded, .big);
        std.mem.writeInt(u32, packet[80..84], o.event, .big);
        std.mem.writeInt(u32, packet[84..88], 0, .big);
        std.mem.writeInt(u32, packet[88..92], o.key orelse transaction, .big);
        std.mem.writeInt(i32, packet[92..96], o.num_want, .big);
        std.mem.writeInt(u16, packet[96..98], o.port, .big);
        if (o.url_data.len != 0) {
            packet[98] = 2;
            packet[99] = @intCast(o.url_data.len);
            @memcpy(packet[100..][0..o.url_data.len], o.url_data);
            packet[len - 1] = 0;
        }
        return packet;
    }

    /// Sends one announce and returns the raw reply (any action).
    pub fn announceRaw(u: *Udp, port: u16, connection_id: u64, transaction: u32, o: AnnounceOptions) ![]u8 {
        var buffer: [512]u8 = undefined;
        try u.send(port, try announcePacket(&buffer, connection_id, transaction, o));
        var reply: [4096]u8 = undefined;
        const response = try u.receive(&reply, 3000);
        return u.h.gpa.dupe(u8, response);
    }

    /// Successful announce: action 1, transaction echoed, at least 20 bytes.
    pub fn announce(u: *Udp, port: u16, connection_id: u64, transaction: u32, o: AnnounceOptions) ![]u8 {
        const response = try u.announceRaw(port, connection_id, transaction, o);
        try check(response.len >= 20, "truncated UDP announce response", .{});
        const action = std.mem.readInt(u32, response[0..4], .big);
        const echoed = std.mem.readInt(u32, response[4..8], .big);
        try check(action == 1 and echoed == transaction, "invalid UDP announce response (action {d})", .{action});
        return response;
    }

    /// Connect plus announce on a fresh socket; returns the reply action.
    pub fn policyAnnounce(h: *Harness, family: Family, port: u16, o: AnnounceOptions) !u32 {
        var u = try Udp.open(h, family);
        defer u.close();
        const connection_id = try u.connect(port, 0x01020304);
        const response = try u.announceRaw(port, connection_id, 0x11223344, o);
        try check(response.len >= 8, "truncated UDP policy reply", .{});
        return std.mem.readInt(u32, response[0..4], .big);
    }

    pub fn scrape(u: *Udp, port: u16, connection_id: u64, info_hash: [20]u8) ![]u8 {
        var packet: [36]u8 = undefined;
        std.mem.writeInt(u64, packet[0..8], connection_id, .big);
        std.mem.writeInt(u32, packet[8..12], 2, .big);
        std.mem.writeInt(u32, packet[12..16], 0x22334455, .big);
        @memcpy(packet[16..36], &info_hash);
        try u.send(port, &packet);
        var reply: [512]u8 = undefined;
        return u.h.gpa.dupe(u8, try u.receive(&reply, 3000));
    }
};

pub fn bytes20(text: []const u8) [20]u8 {
    std.debug.assert(text.len == 20);
    return text[0..20].*;
}

pub fn hex20(text: []const u8) [20]u8 {
    var out: [20]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, text) catch unreachable;
    return out;
}

pub fn filled20(byte: u8) [20]u8 {
    return @splat(byte);
}

/// Percent-encodes every byte.
pub fn percentAll(h: *Harness, data: []const u8) []const u8 {
    var out: std.ArrayList(u8) = .empty;
    for (data) |byte| out.print(h.gpa, "%{X:0>2}", .{byte}) catch @panic("out of memory");
    return out.items;
}

// ---------------------------------------------------------------------------
// Management API client. Routes without a leading slash are under /admin/v1/.

pub const Api = struct {
    h: *Harness,
    port: u16,
    token: []const u8,
    /// When set, the API is reached over TLS and this CA must validate it.
    ca: ?[]const u8 = null,
    family: Family = .ip6,

    pub fn withToken(api: Api, token: []const u8) Api {
        var copy = api;
        copy.token = token;
        return copy;
    }

    fn target(api: Api, route: []const u8) []const u8 {
        return if (route.len != 0 and route[0] == '/') route else api.h.fmt("/admin/v1/{s}", .{route});
    }

    pub fn request(api: Api, method: []const u8, route: []const u8, body: ?[]const u8, key: ?[]const u8) []const u8 {
        const h = api.h;
        var text: std.ArrayList(u8) = .empty;
        text.print(h.gpa, "{s} {s} HTTP/1.1\r\nHost: localhost\r\n", .{ method, api.target(route) }) catch @panic("oom");
        if (api.token.len != 0) text.print(h.gpa, "Authorization: Bearer {s}\r\n", .{api.token}) catch @panic("oom");
        if (std.mem.eql(u8, method, "POST")) {
            text.print(h.gpa, "Idempotency-Key: {s}\r\n", .{key orelse h.randomHex(16)}) catch @panic("oom");
        }
        if (body) |b| {
            text.print(h.gpa, "Content-Type: application/json\r\nContent-Length: {d}\r\n", .{b.len}) catch @panic("oom");
        } else if (std.mem.eql(u8, method, "POST")) {
            text.appendSlice(h.gpa, "Content-Length: 0\r\n") catch @panic("oom");
        }
        text.appendSlice(h.gpa, "Connection: close\r\n\r\n") catch @panic("oom");
        if (body) |b| text.appendSlice(h.gpa, b) catch @panic("oom");
        return text.items;
    }

    /// One request on one connection. Transport errors surface as errors.
    pub fn call(api: Api, method: []const u8, route: []const u8, body: ?[]const u8, key: ?[]const u8) !Response {
        const bytes = api.request(method, route, body, key);
        const raw = if (api.ca) |ca|
            try api.h.tlsRaw(api.port, ca, bytes, 15_000)
        else
            try api.h.httpRaw(api.family, api.port, bytes, 15_000);
        return Response.parse(raw);
    }

    /// Status of a request; 0 when the transport failed.
    pub fn status(api: Api, method: []const u8, route: []const u8, body: ?[]const u8, key: ?[]const u8) u16 {
        const response = api.call(method, route, body, key) catch return 0;
        return response.status;
    }

    fn expect2xx(api: Api, method: []const u8, route: []const u8, response: Response) ![]const u8 {
        _ = api;
        if (response.status < 200 or response.status >= 300)
            return fail("management {s} {s} failed ({d}): {s}", .{ method, route, response.status, clip(response.body) });
        return response.body;
    }

    pub fn get(api: Api, route: []const u8) ![]const u8 {
        return api.expect2xx("GET", route, try api.call("GET", route, null, null));
    }

    /// POST with a JSON body (any serializable value or a JSON string).
    pub fn post(api: Api, route: []const u8, body: anytype, key: ?[]const u8) ![]const u8 {
        const text = api.bodyText(body);
        return api.expect2xx("POST", route, try api.call("POST", route, text, key));
    }

    pub fn postStatus(api: Api, route: []const u8, body: anytype, key: ?[]const u8) !Response {
        return api.call("POST", route, api.bodyText(body), key);
    }

    fn bodyText(api: Api, body: anytype) []const u8 {
        const T = @TypeOf(body);
        if (comptime isString(T)) return body;
        return std.json.Stringify.valueAlloc(api.h.gpa, body, .{}) catch @panic("oom");
    }
};

fn isString(comptime T: type) bool {
    return switch (@typeInfo(T)) {
        .pointer => |p| switch (p.size) {
            .slice => p.child == u8,
            .one => switch (@typeInfo(p.child)) {
                .array => |a| a.child == u8,
                else => false,
            },
            else => false,
        },
        else => false,
    };
}

/// A tracker bootstrapped with `init` whose generated configuration is
/// edited in place, then started with local plaintext management.
pub const Managed = struct {
    h: *Harness,
    data: []const u8,
    config_path: []const u8,
    config: std.json.Value,
    token: []const u8,
    tracker_port: u16,
    admin_port: u16,
    process: ?*Process = null,

    pub fn init(h: *Harness, admin_name: []const u8) !Managed {
        const data = h.path("data");
        const token = try h.bootstrap(data, admin_name);
        const ports = try h.freePorts(2);
        const config_path = h.path("data/zopentracker.json");
        return .{
            .h = h,
            .data = data,
            .config_path = config_path,
            .config = try h.loadJson(config_path),
            .token = token,
            .tracker_port = ports[0],
            .admin_port = ports[1],
        };
    }

    pub fn set(m: *Managed, dotted: []const u8, value: anytype) void {
        m.h.setJson(&m.config, dotted, value);
    }

    pub fn api(m: *const Managed) Api {
        return .{ .h = m.h, .port = m.admin_port, .token = m.token };
    }

    pub fn start(m: *Managed, name: []const u8) !*Process {
        try m.h.writeJsonValue(m.config_path, m.config);
        const p = try m.h.startTracker(name, m.config_path);
        m.process = p;
        try m.h.waitHealthy(p, m.api());
        return p;
    }
};

/// Authenticated graceful shutdown through the management API.
pub fn apiShutdown(api: Api, p: *Process, deadline_ms: i64) !void {
    const response = try api.call("POST", "shutdown", "{}", api.h.randomHex(8));
    try check(response.status == 202 and startsWith(response.raw, "HTTP/1.1 202 Accepted"), "authenticated graceful shutdown was not accepted: {s}", .{response.raw[0..@min(response.raw.len, 120)]});
    try p.expectCleanExit(deadline_ms);
}

/// SIGTERM on POSIX (exit 0 within 8 s); the API shutdown on Windows.
pub fn stopGraceful(api: Api, p: *Process) !void {
    if (comptime is_windows) return apiShutdown(api, p, 8000);
    p.signal(.TERM);
    try p.expectCleanExit(8000);
}

pub fn v2InfoHash(h: *Harness) []const u8 {
    const info = "d9:file treed5:a.txtd0:d6:lengthi5eeee12:meta versioni2e4:name1:xe";
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(info, &digest, .{});
    const hex = std.fmt.bytesToHex(digest[0..20].*, .lower);
    return h.gpa.dupe(u8, &hex) catch @panic("out of memory");
}

test "pattern matcher" {
    const c = find("x \"token\":{\"id\":12,\"value\":\"abc0\"} y", "\"token\":{\"id\":#,\"value\":\"%\"").?;
    try std.testing.expectEqualStrings("12", c.get(0));
    try std.testing.expectEqualStrings("abc0", c.get(1));
    try std.testing.expect(find("\"id\":7,\"x\":1,\"revoked_at\":9", "\"id\":7*\"revoked_at\":#") != null);
    try std.testing.expect(find("abc", "#") == null);
    try std.testing.expectEqual(@as(?u64, 3), metric("a 1\nzopentracker_x 3\r\n", "zopentracker_x"));
}

test "stream reads honour their deadline" {
    const io = std.testing.io;
    const address = loopback(.ip4, 0);
    var server = try address.listen(io, .{});
    defer server.deinit(io);
    const client = try server.socket.address.connect(io, .{ .mode = .stream });
    defer client.close(io);
    const peer = try server.accept(io);
    defer peer.close(io);

    // A silent peer: the read ends at the deadline and leaves no request
    // behind that could take the bytes sent next.
    var buffer: [16]u8 = undefined;
    var reader: TimedReader = .init(client, io, &buffer, deadlineMs(io, 100));
    const started = nowMs(io);
    try std.testing.expectError(error.ReadFailed, reader.interface.takeByte());
    try std.testing.expectEqual(@as(?anyerror, error.Timeout), reader.err);
    try reader.checkError();
    const elapsed = nowMs(io) - started;
    try std.testing.expect(elapsed >= 50 and elapsed < 5000);

    var writer = peer.writer(io, &.{});
    try writer.interface.writeAll("ok");
    reader.deadline = deadlineMs(io, 5000);
    try std.testing.expectEqualStrings("ok", try reader.interface.take(2));
}

test "datagram receives honour their deadline" {
    const io = std.testing.io;
    var h: Harness = undefined;
    h.io = io;
    var client: Udp = try .open(&h, .ip4);
    defer client.close();
    var peer: Udp = try .open(&h, .ip4);
    defer peer.close();

    var buffer: [16]u8 = undefined;
    try std.testing.expectError(error.Timeout, client.receive(&buffer, 100));
    try peer.send(client.socket.address.getPort(), "ok");
    try std.testing.expectEqualStrings("ok", try client.receive(&buffer, 5000));
}
