//! Standalone, zero-argument service. Management is available via the UI/API.
const std = @import("std");
const zt = @import("zopentracker");

pub fn main(init: std.process.Init) !void {
    if ((try init.minimal.args.toSlice(init.arena.allocator())).len != 1)
        return error.ArgumentsUnsupported;
    zt.logging.configure(false, false);
    if (try zt.bootstrap.ensureLocal(init.io, std.heap.smp_allocator)) {
        zt.logging.info("Local setup complete. Store the credential from tracker-data/initial-admin.token securely and remove that file.", .{});
    }
    try zt.serve(init, zt.bootstrap.config_path, false);
}
