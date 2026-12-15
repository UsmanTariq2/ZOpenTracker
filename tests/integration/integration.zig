//! `zig build integration`: the core end-to-end suite.
const t = @import("harness");

comptime {
    _ = @import("network.zig");
    _ = @import("management.zig");
    _ = @import("policy.zig");
    _ = @import("remote_management.zig");
}

test "embedded WebUI and zero-argument bootstrap" {
    const h = try t.Harness.create("webui");
    defer h.destroy();
    errdefer h.dumpLogs();
    if (!t.options.webui) return error.SkipZigTest;
    try @import("webui_flow.zig").run(h, null);
}
