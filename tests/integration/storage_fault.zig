//! `zig build storage-fault`: interrupted migration and write recovery,
//! then a verified backup of the recovered store.
//! Ported from tests/posix_storage_fault.py and tests/windows_storage_fault.ps1.
const std = @import("std");
const t = @import("harness");

fn expectCode(result: t.RunResult, code: u8, comptime what: []const u8) !void {
    const actual = result.code();
    if (actual == null or actual.? != code)
        return t.fail(what ++ " ended with {f} instead of exit code {d}: {s}", .{ result.term, code, result.output });
}

test "migration and write interruption recovery with backup" {
    const h = try t.Harness.create("storage-fault");
    defer h.destroy();
    errdefer h.dumpLogs();
    const database = h.path("zopentracker.db");
    const backup = h.path("verified.backup");
    try expectCode(try h.run(&.{ h.storage_fault, "interrupt-migration", database }, 60_000), 91, "migration fault helper");
    _ = try h.driverOk(&.{ "database", "migrate", "--data-dir", h.root });
    _ = try h.driverOk(&.{ "database", "check", "--data-dir", h.root });
    try expectCode(try h.run(&.{ h.storage_fault, "interrupt-write", database }, 60_000), 92, "write fault helper");
    try expectCode(try h.run(&.{ h.storage_fault, "assert-no-crash-user", database }, 60_000), 0, "uncommitted write check");
    _ = try h.driverOk(&.{ "backup", "create", "--data-dir", h.root, "--out", backup });
    _ = try h.driverOk(&.{ "backup", "verify", backup });
}
