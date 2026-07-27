const std = @import("std");
const zt = @import("zopentracker");

pub fn main(init: std.process.Init) !void {
    const allocator = init.arena.allocator();
    const args = try init.minimal.args.toSlice(allocator);
    if (args.len == 5 and
        std.mem.eql(u8, args[1], "assert-latest-session-counters"))
    {
        const expected_uploaded = try std.fmt.parseInt(i64, args[3], 10);
        const expected_downloaded = try std.fmt.parseInt(i64, args[4], 10);
        var store = try zt.control_store.ControlStore.open(
            allocator,
            args[2],
            true,
        );
        defer store.close();
        var query = try store.database.prepare(
            allocator,
            "SELECT last_uploaded,last_downloaded " ++
                "FROM accounting_sessions ORDER BY id DESC LIMIT 1;",
        );
        defer query.finalize();
        try query.stepRow();
        if (query.columnInt(0) != expected_uploaded or
            query.columnInt(1) != expected_downloaded)
            return error.UnexpectedAccountingCounters;
        return;
    }
    if (args.len == 5 and std.mem.eql(u8, args[1], "hold-write-lock")) {
        const path = args[2];
        const ready_path = args[3];
        const milliseconds = try std.fmt.parseInt(u32, args[4], 10);
        if (milliseconds == 0 or milliseconds > 30_000)
            return error.InvalidHoldDuration;
        var store = try zt.control_store.ControlStore.open(
            allocator,
            path,
            false,
        );
        defer store.close();
        var transaction = try zt.control_store.Transaction.begin(
            &store.database,
            allocator,
        );
        defer transaction.deinit();
        try std.Io.Dir.cwd().writeFile(init.io, .{
            .sub_path = ready_path,
            .data = "ready\n",
        });
        try init.io.sleep(.fromMilliseconds(milliseconds), .awake);
        try transaction.rollback();
        return;
    }
    if (args.len != 3) return error.InvalidArguments;
    const command = args[1];
    const path = args[2];

    if (std.mem.eql(u8, command, "interrupt-migration")) {
        var database = try zt.control_store.Database.open(
            allocator,
            path,
            .create,
        );
        defer database.close();
        try database.exec(allocator, "PRAGMA journal_mode=WAL;");
        var transaction = try zt.control_store.Transaction.begin(
            &database,
            allocator,
        );
        defer transaction.deinit();
        try database.exec(allocator, zt.control_schema.migration_1);
        std.process.exit(91);
    }
    if (std.mem.eql(u8, command, "interrupt-write")) {
        var store = try zt.control_store.ControlStore.open(
            allocator,
            path,
            false,
        );
        defer store.close();
        var transaction = try zt.control_store.Transaction.begin(
            &store.database,
            allocator,
        );
        defer transaction.deinit();
        try store.database.exec(
            allocator,
            "INSERT INTO users(name,created_at) VALUES('crash-user',999);",
        );
        std.process.exit(92);
    }
    if (std.mem.eql(u8, command, "assert-no-crash-user")) {
        var store = try zt.control_store.ControlStore.open(
            allocator,
            path,
            true,
        );
        defer store.close();
        const count = try store.database.queryInt(
            allocator,
            "SELECT count(*) FROM users WHERE name='crash-user';",
        );
        if (count != 0) return error.UncommittedWriteSurvived;
        return;
    }
    return error.UnknownCommand;
}
