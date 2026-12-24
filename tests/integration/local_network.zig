//! Local network support on small networks of Linux network namespaces. The
//! scenarios are in tests/local_network.zig; they need `unshare` and `ip`,
//! but no root.
const t = @import("harness");

test "local networks: discovery, peers and reply addresses" {
    if (comptime !t.is_linux) return error.SkipZigTest;
    const h = try t.Harness.create("lan");
    defer h.destroy();
    _ = try h.requireTool("unshare");
    _ = try h.requireTool("ip");
    const isolated = [_][]const u8{ "unshare", "--user", "--map-root-user", "--net", "--mount", "--pid", "--fork", "--kill-child", "--mount-proc" };
    // Also tries what the scenarios need most, such as bridges.
    const probe = try h.run(&(isolated ++ [_][]const u8{ "ip", "link", "add", "net1", "type", "bridge" }), 10_000);
    if (!probe.ok()) return t.Harness.skip("no network in a user namespace", probe.output);
    const result = try h.run(&(isolated ++ [_][]const u8{ h.driver, "local-network", try h.mkdir("lan") }), 120_000);
    // The reason is at the end, after the tracker's log.
    if (!result.ok()) return t.fail("{f}: {s}", .{ result.term, result.output[result.output.len -| 8000..] });
}
