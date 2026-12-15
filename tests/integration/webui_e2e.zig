//! `zig build webui-e2e`: the WebUI flow plus the real-browser Playwright
//! script webui/browser.test.ts. Skips unless ZOT_BROWSER names a Chromium
//! executable and `node` is installed.
const std = @import("std");
const t = @import("harness");
const webui = @import("webui_flow.zig");

test "WebUI in a real browser" {
    const h = try t.Harness.create("webui-e2e");
    defer h.destroy();
    errdefer h.dumpLogs();
    if (!t.options.webui) {
        std.debug.print("skipping: built without the WebUI\n", .{});
        return error.SkipZigTest;
    }
    if (h.env("ZOT_BROWSER") == null) {
        std.debug.print("skipping: ZOT_BROWSER is not set\n", .{});
        return error.SkipZigTest;
    }
    try webui.run(h, .{ .node = try h.requireTool("node") });
}
