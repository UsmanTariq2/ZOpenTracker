//! Thin, allocation-free Zig wrapper over the vendored libmdbx C API.
//! Only the subset used by the control store is exposed.
const std = @import("std");
const test_folder = @import("test_folder");
const builtin = @import("builtin");
pub const c = @import("mdbx");

pub const Error = error{
    NotFound,
    KeyExists,
    MapFull,
    Busy,
    Corrupted,
    Incompatible,
    ReadOnly,
    InvalidArgument,
    FileExists,
    FileNotFound,
    StorageFailure,
};

/// Last non-trivial libmdbx return code observed by this thread, for logs.
pub threadlocal var last_code: c_int = 0;

pub fn check(rc: c_int) Error!void {
    if (rc == c.MDBX_SUCCESS or rc == c.MDBX_RESULT_TRUE) return;
    last_code = rc;
    // Windows has a code of its own for a missing folder.
    const path_not_found = 3;
    if (builtin.os.tag == .windows and rc == path_not_found) return error.FileNotFound;
    return switch (rc) {
        c.MDBX_NOTFOUND => error.NotFound,
        c.MDBX_KEYEXIST => error.KeyExists,
        c.MDBX_MAP_FULL => error.MapFull,
        c.MDBX_BUSY => error.Busy,
        c.MDBX_CORRUPTED, c.MDBX_PANIC, c.MDBX_PAGE_NOTFOUND, c.MDBX_WANNA_RECOVERY, c.MDBX_INVALID => error.Corrupted,
        c.MDBX_VERSION_MISMATCH, c.MDBX_INCOMPATIBLE => error.Incompatible,
        c.MDBX_EACCESS => error.ReadOnly,
        c.MDBX_EINVAL => error.InvalidArgument,
        c.MDBX_EEXIST => error.FileExists,
        c.MDBX_ENOFILE => error.FileNotFound,
        else => error.StorageFailure,
    };
}

/// Whether the last error says that the file's size limit does not fit into the
/// address space.
pub fn lastWasAddressSpace() bool {
    return switch (last_code) {
        c.MDBX_ENOMEM, c.MDBX_TOO_LARGE, c.MDBX_UNABLE_EXTEND_MAPSIZE => true,
        else => false,
    };
}

/// Valid until the next call in this thread.
pub fn lastErrorText() []const u8 {
    const text = std.mem.span(c.mdbx_strerror(last_code));
    return std.fmt.bufPrint(&text_buffer, "{s} (error {d})", .{ text, last_code }) catch text;
}

threadlocal var text_buffer: [256]u8 = undefined;

fn val(bytes: []const u8) c.MDBX_val {
    return .{ .iov_base = @ptrCast(@constCast(bytes.ptr)), .iov_len = bytes.len };
}

fn slice(v: c.MDBX_val) []const u8 {
    if (v.iov_len == 0) return &.{};
    const p: [*]const u8 = @ptrCast(v.iov_base.?);
    return p[0..v.iov_len];
}

pub const Durability = enum {
    /// fsync on every commit (default; strongest).
    durable,
    /// No fsync per commit; the database stays consistent, but the most
    /// recent commits may be lost on power failure until `sync()`.
    safe_nosync,
};

/// 32-bit targets map the whole file into a 2-4 GiB address space: libmdbx
/// caps them at MAX_MAPSIZE32 (0x7f000000, or 0x38000000 = 896 MiB on 32-bit
/// Windows), so they get 768 MiB, which fits both limits with room for the
/// process.
pub const default_size_upper: isize = if (@bitSizeOf(usize) >= 64)
    1024 * 1024 * 1024 * 1024
else
    768 * 1024 * 1024;

pub const OpenOptions = struct {
    read_only: bool = false,
    create: bool = false,
    /// Fails with error.Busy while any other process has the file open, and
    /// keeps others out until the environment is closed.
    exclusive: bool = false,
    durability: Durability = .durable,
    /// Hard upper bound of the data file. It reserves address space, not
    /// memory or disk, and is stored in the file. Null keeps the bound an
    /// existing file has.
    size_upper: ?isize = default_size_upper,
    growth_step: isize = 16 * 1024 * 1024,
    shrink_threshold: isize = 64 * 1024 * 1024,
    max_readers: u64 = 256,
};

pub const Env = struct {
    handle: *c.MDBX_env,

    /// Some systems have too little address space for a large bound, such as
    /// 64-bit RISC-V with 39-bit addresses. Those get the largest half,
    /// quarter and so on that can be mapped, down to 64 GiB.
    pub fn open(path: []const u8, options: OpenOptions) !Env {
        var attempt = options;
        while (true) {
            return openOnce(path, attempt) catch |err| {
                const size: i64 = attempt.size_upper orelse return err;
                if (!lastWasAddressSpace() or options.read_only or size <= 64 << 30)
                    return err;
                attempt.size_upper = @intCast(@divTrunc(size, 2));
                continue;
            };
        }
    }

    fn openOnce(path: []const u8, options: OpenOptions) !Env {
        quietLogging();
        var raw: ?*c.MDBX_env = null;
        try check(c.mdbx_env_create(&raw));
        const env = raw.?;
        errdefer _ = c.mdbx_env_close_ex(env, true);
        try check(c.mdbx_env_set_option(env, c.MDBX_opt_max_db, 4));
        try check(c.mdbx_env_set_option(env, c.MDBX_opt_max_readers, options.max_readers));
        if (!options.read_only) if (options.size_upper) |size_upper|
            try check(c.mdbx_env_set_geometry(
                env,
                -1,
                -1,
                size_upper,
                options.growth_step,
                options.shrink_threshold,
                -1,
            ));
        var flags: c.MDBX_env_flags_t = c.MDBX_NOSUBDIR | c.MDBX_NOSTICKYTHREADS |
            c.MDBX_LIFORECLAIM;
        if (options.read_only) flags |= c.MDBX_RDONLY;
        if (options.exclusive) flags |= c.MDBX_EXCLUSIVE;
        if (options.durability == .safe_nosync and !options.read_only)
            flags |= c.MDBX_SAFE_NOSYNC;
        var path_buffer: [std.fs.max_path_bytes + 1]u8 = undefined;
        if (path.len >= path_buffer.len) return error.InvalidArgument;
        @memcpy(path_buffer[0..path.len], path);
        path_buffer[path.len] = 0;
        if (builtin.os.tag == .windows) {
            var wide: [std.fs.max_path_bytes + 1]u16 = undefined;
            const n = std.unicode.utf8ToUtf16Le(&wide, path) catch return error.InvalidArgument;
            wide[n] = 0;
            try checkOpen(c.mdbx_env_openW(env, @ptrCast(&wide), flags, 0o600));
        } else {
            if (builtin.os.tag == .linux) try reserveLockFile(path_buffer[0..path.len :0]);
            try checkOpen(c.mdbx_env_open(env, @ptrCast(&path_buffer), flags, 0o600));
        }
        return .{ .handle = env };
    }

    const OpenError = Error || if (builtin.is_test) error{SkipZigTest} else error{};

    fn checkOpen(rc: c_int) OpenError!void {
        check(rc) catch |err| {
            if (isHeld(builtin.os.tag, rc)) return error.Busy;
            if (builtin.is_test and rc == no_system_call and emulatorLacksLocks()) {
                std.debug.print("skipping: this emulator has no robust locks, which libmdbx needs\n", .{});
                return error.SkipZigTest;
            }
            // A test shows only the name of the error, which says little here.
            if (builtin.is_test and err == error.StorageFailure)
                std.debug.print("mdbx_env_open: {s}\n", .{lastErrorText()});
            return err;
        };
    }

    const no_system_call = if (builtin.os.tag == .linux) @backingInt(std.os.linux.E.NOSYS) else -1;

    /// The user mode of QEMU does not have the system call that musl asks
    /// before it makes a lock that survives the death of its owner. Every real
    /// kernel has it, so there a failed open stays an error.
    fn emulatorLacksLocks() bool {
        if (comptime !(builtin.os.tag == .linux and builtin.abi.isMusl() and @import("features").foreign)) return false;
        const linux = std.os.linux;
        var head: usize = undefined;
        var length: usize = undefined;
        return linux.errno(linux.syscall3(.get_robust_list, 0, @intFromPtr(&head), @intFromPtr(&length))) == .NOSYS;
    }

    /// Another process has the file open in a way that keeps this one out. On
    /// Linux that is one in another PID namespace, as in a container.
    fn isHeld(os: std.Target.Os.Tag, rc: c_int) bool {
        const sharing_violation = 32;
        const lock_violation = 33;
        return if (os == .windows)
            rc == sharing_violation or rc == lock_violation
        else
            rc == @backingInt(std.posix.E.AGAIN);
    }

    /// libmdbx writes to its lock file through a memory map. On a full disk
    /// that kills the process, so get the space first, where there is an error
    /// to return. Whatever else is wrong, libmdbx reports itself.
    fn reserveLockFile(path: [:0]const u8) !void {
        const linux = std.os.linux;
        var buffer: [std.fs.max_path_bytes + 5]u8 = undefined;
        const lock_path = std.fmt.bufPrintSentinel(&buffer, "{s}-lck", .{path}, 0) catch return;
        // libmdbx empties the lock file. Root must not do that to whatever
        // file of the system the owner of the folder made a link to.
        if (linux.geteuid() == 0 and isLink(lock_path)) return error.LockFileIsLink;
        // libmdbx explains a missing database, and creates a new one, itself.
        if (linux.errno(linux.access(path, linux.F_OK)) != .SUCCESS) return;
        const opened = linux.open(lock_path, .{ .ACCMODE = .RDWR, .CREAT = true, .CLOEXEC = true }, 0o600);
        if (linux.errno(opened) != .SUCCESS) {
            if (linux.errno(opened) == .NOSPC) return noSpace();
            return;
        }
        const fd: linux.fd_t = @intCast(opened);
        defer _ = linux.close(fd);
        // More than 256 readers need. Does not change the size of the file.
        const keep_size = 1;
        switch (linux.errno(linux.fallocate(fd, keep_size, 0, 32 * 1024))) {
            .NOSPC, .DQUOT => return noSpace(),
            else => {},
        }
    }

    fn isLink(path: [:0]const u8) bool {
        const linux = std.os.linux;
        var stat: linux.Statx = undefined;
        const rc = linux.statx(linux.AT.FDCWD, path, linux.AT.SYMLINK_NOFOLLOW, .{ .TYPE = true }, &stat);
        return linux.errno(rc) == .SUCCESS and linux.S.ISLNK(stat.mode);
    }

    fn noSpace() Error {
        last_code = @backingInt(std.os.linux.E.NOSPC);
        return error.StorageFailure;
    }

    pub fn close(self: *Env) void {
        _ = c.mdbx_env_close_ex(self.handle, false);
        self.* = undefined;
    }

    /// Flushes commits to stable storage. Non-blocking: error.Busy when the
    /// flush would have to wait for another writer.
    pub fn sync(self: *Env) !void {
        try check(c.mdbx_env_sync_ex(self.handle, true, true));
    }

    /// For tests that commit thousands of times and check only the records.
    pub fn stopSyncing(self: *Env) !void {
        if (!builtin.is_test) @compileError("only for tests");
        try check(c.mdbx_env_set_flags(self.handle, c.MDBX_SAFE_NOSYNC, true));
    }

    pub fn begin(self: *Env, read_only: bool) !Txn {
        var raw: ?*c.MDBX_txn = null;
        try check(c.mdbx_txn_begin_ex(
            self.handle,
            null,
            if (read_only) c.MDBX_TXN_RDONLY else c.MDBX_TXN_READWRITE,
            &raw,
            null,
        ));
        return .{ .handle = raw.?, .read_only = read_only };
    }

    /// Starts a write transaction without blocking; error.Busy when another
    /// thread or process holds the single writer slot.
    pub fn tryBeginWrite(self: *Env) !Txn {
        var raw: ?*c.MDBX_txn = null;
        try check(c.mdbx_txn_begin_ex(self.handle, null, c.MDBX_TXN_TRY, &raw, null));
        return .{ .handle = raw.?, .read_only = false };
    }

    /// Starts a write transaction inside `parent`, which must not be used until
    /// the child ends. Aborting the child undoes only the child's changes.
    pub fn beginChild(self: *Env, parent: Txn) !Txn {
        var raw: ?*c.MDBX_txn = null;
        try check(c.mdbx_txn_begin_ex(self.handle, parent.handle, c.MDBX_TXN_READWRITE, &raw, null));
        return .{ .handle = raw.?, .read_only = false };
    }

    pub const Info = struct {
        map_size: u64,
        last_txn_id: u64,
        readers_in_use: u32,
        /// Current size of the data file.
        file_size: u64,
        /// Bytes committed but not yet fsynced (only non-zero in
        /// `safe_nosync` mode).
        unsynced_bytes: u64,
    };

    pub fn info(self: *Env) !Info {
        var raw: c.MDBX_envinfo = undefined;
        try check(c.mdbx_env_info_ex(self.handle, null, &raw, @sizeOf(c.MDBX_envinfo)));
        return .{
            .map_size = raw.mi_mapsize,
            .last_txn_id = raw.mi_recent_txnid,
            .readers_in_use = raw.mi_numreaders,
            .file_size = raw.mi_dxb_fsize,
            .unsynced_bytes = raw.mi_unsync_volume,
        };
    }
};

pub const Dbi = c.MDBX_dbi;

var logging_configured: std.atomic.Value(bool) = .init(false);

/// libmdbx logs notices to stderr by default; keep only errors (fatal
/// conditions are still reported through return codes).
fn quietLogging() void {
    if (logging_configured.swap(true, .acq_rel)) return;
    _ = c.mdbx_setup_debug(c.MDBX_LOG_ERROR, c.MDBX_DBG_DONTCHANGE, null);
}

/// For callers that explain every failure themselves.
pub fn silence() void {
    logging_configured.store(true, .release);
    _ = c.mdbx_setup_debug(c.MDBX_LOG_FATAL, c.MDBX_DBG_DONTCHANGE, null);
}

pub const Txn = struct {
    handle: *c.MDBX_txn,
    read_only: bool,

    /// Which state of the file a read transaction sees. Every commit counts up.
    pub fn number(self: Txn) u64 {
        return c.mdbx_txn_id(self.handle);
    }

    /// Writes the state that a read transaction sees to a new file, with its
    /// pages packed densely.
    pub fn copyTo(self: Txn, destination: []const u8) !void {
        var path_buffer: [std.fs.max_path_bytes + 1]u8 = undefined;
        if (destination.len >= path_buffer.len) return error.InvalidArgument;
        @memcpy(path_buffer[0..destination.len], destination);
        path_buffer[destination.len] = 0;
        if (builtin.os.tag == .windows) {
            var wide: [std.fs.max_path_bytes + 1]u16 = undefined;
            const n = std.unicode.utf8ToUtf16Le(&wide, destination) catch return error.InvalidArgument;
            wide[n] = 0;
            try check(c.mdbx_txn_copy2pathnameW(self.handle, @ptrCast(&wide), c.MDBX_CP_COMPACT));
        } else {
            try check(c.mdbx_txn_copy2pathname(self.handle, @ptrCast(&path_buffer), c.MDBX_CP_COMPACT));
        }
    }

    pub fn commit(self: *Txn) !void {
        const rc = c.mdbx_txn_commit_ex(self.handle, null);
        self.* = undefined;
        try check(rc);
    }

    pub fn abort(self: *Txn) void {
        _ = c.mdbx_txn_abort(self.handle);
        self.* = undefined;
    }

    /// `name == null` opens the unnamed main map.
    pub fn openDbi(self: *Txn, name: ?[:0]const u8, create: bool) !Dbi {
        var dbi: Dbi = 0;
        try check(c.mdbx_dbi_open(
            self.handle,
            if (name) |text| text.ptr else null,
            if (create) c.MDBX_CREATE else c.MDBX_DB_DEFAULTS,
            &dbi,
        ));
        return dbi;
    }

    /// Returned bytes point into the memory map and are valid only until
    /// the transaction ends or the same key is modified.
    pub fn get(self: *Txn, dbi: Dbi, key: []const u8) !?[]const u8 {
        var k = val(key);
        var v: c.MDBX_val = undefined;
        const rc = c.mdbx_get(self.handle, dbi, &k, &v);
        if (rc == c.MDBX_NOTFOUND) return null;
        try check(rc);
        return slice(v);
    }

    pub fn put(self: *Txn, dbi: Dbi, key: []const u8, value: []const u8) !void {
        var k = val(key);
        var v = val(value);
        try check(c.mdbx_put(self.handle, dbi, &k, &v, c.MDBX_UPSERT));
    }

    /// Fails with error.KeyExists when the key is present.
    pub fn insert(self: *Txn, dbi: Dbi, key: []const u8, value: []const u8) !void {
        var k = val(key);
        var v = val(value);
        try check(c.mdbx_put(self.handle, dbi, &k, &v, c.MDBX_NOOVERWRITE));
    }

    /// Returns false when the key was absent.
    pub fn del(self: *Txn, dbi: Dbi, key: []const u8) !bool {
        var k = val(key);
        const rc = c.mdbx_del(self.handle, dbi, &k, null);
        if (rc == c.MDBX_NOTFOUND) return false;
        try check(rc);
        return true;
    }

    pub fn cursor(self: *Txn, dbi: Dbi) !Cursor {
        var raw: ?*c.MDBX_cursor = null;
        try check(c.mdbx_cursor_open(self.handle, dbi, &raw));
        return .{ .handle = raw.? };
    }

    pub fn sequence(self: *Txn, dbi: Dbi, increment: u64) !u64 {
        var result: u64 = 0;
        try check(c.mdbx_dbi_sequence(self.handle, dbi, &result, increment));
        return result;
    }
};

pub const Entry = struct {
    key: []const u8,
    value: []const u8,
};

pub const Cursor = struct {
    handle: *c.MDBX_cursor,

    pub fn close(self: *Cursor) void {
        c.mdbx_cursor_close(self.handle);
        self.* = undefined;
    }

    fn op(self: *Cursor, key: ?[]const u8, operation: c.MDBX_cursor_op) !?Entry {
        var k: c.MDBX_val = if (key) |bytes| val(bytes) else .{ .iov_base = null, .iov_len = 0 };
        var v: c.MDBX_val = .{ .iov_base = null, .iov_len = 0 };
        const rc = c.mdbx_cursor_get(self.handle, &k, &v, operation);
        if (rc == c.MDBX_NOTFOUND or rc == c.MDBX_ENODATA) return null;
        try check(rc);
        return .{ .key = slice(k), .value = slice(v) };
    }

    /// First entry with key >= `key`.
    pub fn seek(self: *Cursor, key: []const u8) !?Entry {
        return self.op(key, c.MDBX_SET_RANGE);
    }

    pub fn first(self: *Cursor) !?Entry {
        return self.op(null, c.MDBX_FIRST);
    }

    pub fn last(self: *Cursor) !?Entry {
        return self.op(null, c.MDBX_LAST);
    }

    pub fn next(self: *Cursor) !?Entry {
        return self.op(null, c.MDBX_NEXT);
    }

    pub fn prev(self: *Cursor) !?Entry {
        return self.op(null, c.MDBX_PREV);
    }

    /// Deletes the entry under the cursor; the cursor then points at the
    /// following entry for `current()`/`next()` semantics per libmdbx.
    pub fn delCurrent(self: *Cursor) !void {
        try check(c.mdbx_cursor_del(self.handle, c.MDBX_CURRENT));
    }

    pub fn current(self: *Cursor) !?Entry {
        return self.op(null, c.MDBX_GET_CURRENT);
    }
};

pub fn version() []const u8 {
    return std.mem.span(c.mdbx_version.git.describe);
}

test "a file that another process keeps open is busy, not broken" {
    try std.testing.expect(Env.isHeld(.windows, 32));
    try std.testing.expect(!Env.isHeld(.windows, 5));
    try std.testing.expect(Env.isHeld(.linux, @backingInt(std.posix.E.AGAIN)));
    try std.testing.expect(!Env.isHeld(.linux, 32));
}

test "a link in place of the lock file is recognized" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const io = std.testing.io;
    var tmp = test_folder.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [test_folder.path_length]u8 = undefined;
    const path = try tmp.bufPath(&buffer, "a.db-lck");
    try std.testing.expect(!Env.isLink(path));
    try tmp.dir.writeFile(io, .{ .sub_path = "a.db-lck", .data = "" });
    try std.testing.expect(!Env.isLink(path));
    try tmp.dir.deleteFile(io, "a.db-lck");
    // Also one that leads nowhere: opening it would create the file.
    try tmp.dir.symLink(io, "missing", "a.db-lck", .{});
    try std.testing.expect(Env.isLink(path));
}
