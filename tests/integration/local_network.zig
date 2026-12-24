//! Local network support on small networks of Linux network namespaces. The
//! scenarios are in tests/local_network.zig; they need `unshare` and `ip`,
//! but no root.
const t = @import("harness");

test "local networks: discovery, peers and reply addresses" {
    if (comptime !t.is_linux) return error.SkipZigTest;
    const h = try t.Harness.create("lan");
    defer h.destroy();
    _ = try h.requireTool("ip");
    const isolated = [_][]const u8{ "unshare", "--user", "--map-root-user", "--net", "--mount", "--pid", "--fork", "--kill-child", "--mount-proc" };
    try h.requireSystem("no networks in a user namespace", &(isolated ++ [_][]const u8{
        "sh", "-c",
        \\set -e; ip link add net1 type bridge; ip addr add fd00::1/64 dev net1 nodad
        \\ip link add eth0 type veth peer name v1; ip link set v1 master net1 up
        \\echo 1 > /proc/sys/net/ipv6/conf/all/forwarding; unshare --net ip link set lo up
        ,
    }));
    const result = try h.run(&(isolated ++ [_][]const u8{ h.driver, "local-network", try h.mkdir("lan") }), 120_000);
    // The reason is at the end, after the tracker's log.
    if (!result.ok()) return t.fail("{f}: {s}", .{ result.term, result.output[result.output.len -| 8000..] });
}
