const std = @import("std");

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var port: u16 = 6969;
    var hold_ms: u32 = 0;
    var ca_path: ?[]const u8 = null;
    var request_path: []const u8 = "/healthz";
    var expected_status: u16 = 404;
    var declared_body_bytes: ?usize = null;
    var i: usize = 1;
    while (i < args.len) : (i += 2) {
        if (i + 1 >= args.len) return error.InvalidArguments;
        if (std.mem.eql(u8, args[i], "--port")) {
            port = try std.fmt.parseInt(u16, args[i + 1], 10);
        } else if (std.mem.eql(u8, args[i], "--hold-ms")) {
            hold_ms = try std.fmt.parseInt(u32, args[i + 1], 10);
        } else if (std.mem.eql(u8, args[i], "--ca")) {
            ca_path = args[i + 1];
        } else if (std.mem.eql(u8, args[i], "--path")) {
            request_path = args[i + 1];
        } else if (std.mem.eql(u8, args[i], "--expect-status")) {
            expected_status = try std.fmt.parseInt(
                u16,
                args[i + 1],
                10,
            );
        } else if (std.mem.eql(u8, args[i], "--declared-body-bytes")) {
            declared_body_bytes = try std.fmt.parseInt(
                usize,
                args[i + 1],
                10,
            );
        } else {
            return error.InvalidArguments;
        }
    }

    const allocator = std.heap.smp_allocator;
    const address: std.Io.net.IpAddress = .{ .ip6 = .loopback(port) };
    var stream = try address.connect(init.io, .{ .mode = .stream });
    defer stream.close(init.io);

    var socket_read_buffer: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
    var socket_write_buffer: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
    var tls_read_buffer: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
    var tls_write_buffer: [std.crypto.tls.max_ciphertext_record_len]u8 = undefined;
    var stream_reader = stream.reader(init.io, &socket_read_buffer);
    var stream_writer = stream.writer(init.io, &socket_write_buffer);
    var entropy: [std.crypto.tls.Client.Options.entropy_len]u8 = undefined;
    init.io.random(&entropy);
    const now = std.Io.Clock.real.now(init.io);
    var ca_bundle = std.crypto.Certificate.Bundle.empty;
    defer ca_bundle.deinit(allocator);
    var ca_lock: std.Io.RwLock = .init;
    if (ca_path) |path|
        try ca_bundle.addCertsFromFilePathAbsolute(
            allocator,
            init.io,
            now,
            path,
        );
    var client = try std.crypto.tls.Client.init(
        &stream_reader.interface,
        &stream_writer.interface,
        .{
            .host = if (ca_path == null)
                .no_verification
            else
                .{ .explicit = "localhost" },
            .ca = if (ca_path == null)
                .no_verification
            else
                .{ .bundle = .{
                    .gpa = allocator,
                    .io = init.io,
                    .lock = &ca_lock,
                    .bundle = &ca_bundle,
                } },
            .write_buffer = &tls_write_buffer,
            .read_buffer = &tls_read_buffer,
            .entropy = &entropy,
            .realtime_now = now,
            .allow_truncation_attacks = true,
        },
    );
    if (hold_ms != 0) {
        std.debug.print("TLS handshake ready\n", .{});
        try init.io.sleep(.fromMilliseconds(hold_ms), .awake);
    }
    if (!std.mem.startsWith(u8, request_path, "/") or
        std.mem.indexOfAny(u8, request_path, "\r\n") != null)
        return error.InvalidRequestPath;
    var request_buffer: [2048]u8 = undefined;
    const request = if (declared_body_bytes) |body_bytes|
        try std.fmt.bufPrint(
            &request_buffer,
            "POST {s} HTTP/1.1\r\n" ++
                "Host: localhost\r\n" ++
                "Content-Type: application/json\r\n" ++
                "Content-Length: {d}\r\n" ++
                "Connection: close\r\n\r\n",
            .{ request_path, body_bytes },
        )
    else
        try std.fmt.bufPrint(
            &request_buffer,
            "GET {s} HTTP/1.1\r\n" ++
                "Host: localhost\r\n" ++
                "Connection: close\r\n\r\n",
            .{request_path},
        );
    try client.writer.writeAll(request);
    try client.writer.flush();
    try stream_writer.interface.flush();
    var response: [4096]u8 = undefined;
    const read = try client.reader.readSliceShort(&response);
    var expected_prefix_buffer: [32]u8 = undefined;
    const expected_prefix = try std.fmt.bufPrint(
        &expected_prefix_buffer,
        "HTTP/1.1 {d} ",
        .{expected_status},
    );
    if (!std.mem.startsWith(u8, response[0..read], expected_prefix))
        return error.UnexpectedResponse;
    std.debug.print(
        "independent Zig TLS client received expected HTTP {d} over {s}\n",
        .{ expected_status, @tagName(client.tls_version) },
    );
}
