const std = @import("std");
const types = @import("../types.zig");
const query = @import("query.zig");

pub const max_scrape_hashes = 64;

pub const RouteClass = union(enum) {
    public,
    private: []const u8,
};

pub const Announce = struct {
    route_class: RouteClass,
    info_hash: types.InfoHash,
    peer_id: types.PeerId,
    port: u16,
    uploaded: u64,
    downloaded: u64,
    left: u64,
    event: types.Event,
    numwant: u16,
    key: u32,
    key_present: bool,
    user_agent: ?[]const u8 = null,
};

pub const Scrape = struct {
    route_class: RouteClass,
    hashes: [max_scrape_hashes]types.InfoHash = undefined,
    hashes_len: u8 = 0,
    full: bool = false,
    user_agent: ?[]const u8 = null,
};

pub const Request = union(enum) {
    announce: Announce,
    scrape: Scrape,
    health,
    metrics,
};

pub const ParseError = error{
    HeaderTooLarge,
    Incomplete,
    InvalidRequestLine,
    UnsupportedMethod,
    UnsupportedVersion,
    InvalidPath,
    InvalidQuery,
    DuplicateField,
    MissingField,
    InvalidInteger,
    TooManyHashes,
    MalformedHeader,
    BodyNotAllowed,
} || query.DecodeError;

pub fn parseHead(head: []const u8) ParseError!Request {
    if (head.len > 8192) return error.HeaderTooLarge;
    if (std.mem.findScalar(u8, head, 0) != null) return error.InvalidRequestLine;
    if (!std.mem.endsWith(u8, head, "\r\n\r\n")) return error.Incomplete;
    const line_end = std.mem.find(u8, head, "\r\n") orelse return error.Incomplete;
    const line = head[0..line_end];
    var parts = std.mem.splitScalar(u8, line, ' ');
    const method = parts.next() orelse return error.InvalidRequestLine;
    const target = parts.next() orelse return error.InvalidRequestLine;
    const version = parts.next() orelse return error.InvalidRequestLine;
    if (parts.next() != null) return error.InvalidRequestLine;
    if (!std.mem.eql(u8, method, "GET")) return error.UnsupportedMethod;
    if (!std.mem.eql(u8, version, "HTTP/1.0") and !std.mem.eql(u8, version, "HTTP/1.1"))
        return error.UnsupportedVersion;
    const user_agent = try parseHeaders(head[line_end + 2 .. head.len - 2]);

    const question = std.mem.findScalar(u8, target, '?') orelse target.len;
    const path = target[0..question];
    const encoded_query = if (question == target.len) &.{} else target[question + 1 ..];
    if (std.mem.eql(u8, path, "/healthz")) return .health;
    if (std.mem.eql(u8, path, "/metrics")) return .metrics;

    const route = try classifyRoute(path);
    return switch (route.action) {
        .announce => .{
            .announce = try parseAnnounce(
                route.class,
                encoded_query,
                user_agent,
            ),
        },
        .scrape => .{
            .scrape = try parseScrape(
                route.class,
                encoded_query,
                user_agent,
            ),
        },
    };
}

fn parseHeaders(headers: []const u8) ParseError!?[]const u8 {
    var user_agent: ?[]const u8 = null;
    var lines = std.mem.splitSequence(u8, headers, "\r\n");
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        if (line[0] == ' ' or line[0] == '\t') return error.MalformedHeader;
        const colon = std.mem.findScalar(u8, line, ':') orelse return error.MalformedHeader;
        if (colon == 0) return error.MalformedHeader;
        const name = line[0..colon];
        for (name) |byte| {
            if (!isHeaderToken(byte)) return error.MalformedHeader;
        }
        const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (std.ascii.eqlIgnoreCase(name, "transfer-encoding") or
            std.ascii.eqlIgnoreCase(name, "expect"))
            return error.BodyNotAllowed;
        if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            const length = parseUnsigned(u64, value) catch return error.MalformedHeader;
            if (length != 0) return error.BodyNotAllowed;
        }
        if (std.ascii.eqlIgnoreCase(name, "user-agent")) {
            if (user_agent != null) return error.DuplicateField;
            if (value.len > 512) return error.MalformedHeader;
            user_agent = value;
        }
    }
    return user_agent;
}

fn isHeaderToken(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte) or switch (byte) {
        '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~' => true,
        else => false,
    };
}

const Classified = struct {
    class: RouteClass,
    action: enum { announce, scrape },
};

fn classifyRoute(path: []const u8) ParseError!Classified {
    if (std.mem.eql(u8, path, "/announce"))
        return .{ .class = .public, .action = .announce };
    if (std.mem.eql(u8, path, "/scrape"))
        return .{ .class = .public, .action = .scrape };
    if (path.len != 1 + 64 + "/announce".len and path.len != 1 + 64 + "/scrape".len)
        return error.InvalidPath;
    if (path[0] != '/') return error.InvalidPath;
    const token = path[1..65];
    for (token) |byte| switch (byte) {
        '0'...'9', 'a'...'f' => {},
        else => return error.InvalidPath,
    };
    if (std.mem.eql(u8, path[65..], "/announce"))
        return .{ .class = .{ .private = token }, .action = .announce };
    if (std.mem.eql(u8, path[65..], "/scrape"))
        return .{ .class = .{ .private = token }, .action = .scrape };
    return error.InvalidPath;
}

fn parseAnnounce(
    class: RouteClass,
    encoded_query: []const u8,
    user_agent: ?[]const u8,
) ParseError!Announce {
    var result: Announce = .{
        .route_class = class,
        .info_hash = undefined,
        .peer_id = undefined,
        .port = 0,
        .uploaded = 0,
        .downloaded = 0,
        .left = 0,
        .event = .none,
        .numwant = 50,
        .key = 0,
        .key_present = false,
        .user_agent = user_agent,
    };
    var seen: packed struct(u16) {
        info_hash: bool = false,
        peer_id: bool = false,
        port: bool = false,
        uploaded: bool = false,
        downloaded: bool = false,
        left: bool = false,
        event: bool = false,
        numwant: bool = false,
        key: bool = false,
        compact: bool = false,
        _: u6 = 0,
    } = .{};

    var fields: query.FieldIterator = .{ .remaining = encoded_query };
    while (fields.next()) |field| {
        if (std.mem.eql(u8, field.name, "info_hash")) {
            if (seen.info_hash) return error.DuplicateField;
            seen.info_hash = true;
            result.info_hash = try query.percentDecodeExact(20, field.value);
        } else if (std.mem.eql(u8, field.name, "peer_id")) {
            if (seen.peer_id) return error.DuplicateField;
            seen.peer_id = true;
            result.peer_id = try query.percentDecodeExact(20, field.value);
        } else if (std.mem.eql(u8, field.name, "port")) {
            if (seen.port) return error.DuplicateField;
            seen.port = true;
            result.port = parseUnsigned(u16, field.value) catch return error.InvalidInteger;
            if (result.port == 0) return error.InvalidInteger;
        } else if (std.mem.eql(u8, field.name, "uploaded")) {
            if (seen.uploaded) return error.DuplicateField;
            seen.uploaded = true;
            result.uploaded = parseUnsigned(u64, field.value) catch return error.InvalidInteger;
        } else if (std.mem.eql(u8, field.name, "downloaded")) {
            if (seen.downloaded) return error.DuplicateField;
            seen.downloaded = true;
            result.downloaded = parseUnsigned(u64, field.value) catch return error.InvalidInteger;
        } else if (std.mem.eql(u8, field.name, "left")) {
            if (seen.left) return error.DuplicateField;
            seen.left = true;
            const left = parseUnsigned(u64, field.value) catch return error.InvalidInteger;
            // Clients that do not know the size yet (magnet links) send huge
            // values. Only zero or not zero matters, and i64 can be stored.
            result.left = @min(left, std.math.maxInt(i64));
        } else if (std.mem.eql(u8, field.name, "event")) {
            if (seen.event) return error.DuplicateField;
            seen.event = true;
            result.event = types.Event.fromHttp(field.value) catch return error.InvalidQuery;
        } else if (std.mem.eql(u8, field.name, "numwant")) {
            if (seen.numwant) return error.DuplicateField;
            seen.numwant = true;
            const wanted = parseUnsigned(u16, field.value) catch return error.InvalidInteger;
            result.numwant = @min(wanted, types.max_numwant);
        } else if (std.mem.eql(u8, field.name, "key")) {
            if (seen.key) return error.DuplicateField;
            seen.key = true;
            result.key = parseUnsigned(u32, field.value) catch
                @truncate(std.hash.Wyhash.hash(0, field.value));
            result.key_present = true;
        } else if (std.mem.eql(u8, field.name, "compact")) {
            if (seen.compact) return error.DuplicateField;
            seen.compact = true;
        }
    }
    if (!seen.info_hash or !seen.peer_id or !seen.port or !seen.uploaded or
        !seen.downloaded or !seen.left)
        return error.MissingField;
    return result;
}

fn parseScrape(
    class: RouteClass,
    encoded_query: []const u8,
    user_agent: ?[]const u8,
) ParseError!Scrape {
    var result: Scrape = .{
        .route_class = class,
        .user_agent = user_agent,
    };
    var fields: query.FieldIterator = .{ .remaining = encoded_query };
    while (fields.next()) |field| {
        if (!std.mem.eql(u8, field.name, "info_hash")) continue;
        if (result.hashes_len == max_scrape_hashes) return error.TooManyHashes;
        result.hashes[result.hashes_len] = try query.percentDecodeExact(20, field.value);
        result.hashes_len += 1;
    }
    if (result.hashes_len == 0) {
        if (class != .public) return error.MissingField;
        result.full = true;
    }
    return result;
}

fn parseUnsigned(comptime T: type, bytes: []const u8) !T {
    if (bytes.len == 0 or bytes[0] == '+' or bytes[0] == '-') return error.InvalidCharacter;
    return std.fmt.parseInt(T, bytes, 10);
}

test "parse canonical public announce" {
    const head =
        "GET /announce?info_hash=abcdefghijklmnopqrst&peer_id=ABCDEFGHIJKLMNOPQRST" ++
        "&port=6881&uploaded=0&downloaded=0&left=10&compact=1&numwant=250 HTTP/1.1\r\nHost: x\r\n\r\n";
    const request = try parseHead(head);
    try std.testing.expectEqual(@as(u16, 6881), request.announce.port);
    try std.testing.expectEqual(@as(u16, 200), request.announce.numwant);
}

test "a libtorrent partial seed announces with event=paused (BEP 21)" {
    // The query as libtorrent RC_2_0 writes it (http_tracker_connection.cpp).
    const format = "GET /announce?info_hash=%aa%bb%cc%dd%ee%ff%00%11%22%33%44%55%66%77%88%99%aa%bb%cc%dd" ++
        "&peer_id=-LT20B0-abcdefghijkl&port=6881&uploaded=700&downloaded=500&left=300&corrupt=0&key=0A1B2C3D" ++
        "{s}&numwant=200&compact=1&no_peer_id=1&supportcrypto=1&redundant=0 HTTP/1.1\r\nHost: x\r\n" ++
        "User-Agent: libtorrent/2.0.11.0\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n";
    inline for (.{
        .{ "&event=paused", types.Event.none },
        .{ "&event=some_later_event", types.Event.none },
        .{ "", types.Event.none },
        .{ "&event=stopped", types.Event.stopped },
        .{ "&event=completed", types.Event.completed },
        .{ "&event=started", types.Event.started },
    }) |case| {
        const announce = (try parseHead(std.fmt.comptimePrint(format, .{case[0]}))).announce;
        try std.testing.expectEqual(case[1], announce.event);
        try std.testing.expectEqual(@as(u64, 300), announce.left);
        try std.testing.expectEqual(@as(u64, 700), announce.uploaded);
    }
}

test "private route is exact and duplicate fields fail" {
    const token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const target = "GET /" ++ token ++
        "/scrape?info_hash=abcdefghijklmnopqrst&info_hash=ABCDEFGHIJKLMNOPQRST HTTP/1.0\r\n\r\n";
    const request = try parseHead(target);
    try std.testing.expectEqual(@as(u8, 2), request.scrape.hashes_len);

    const duplicate =
        "GET /announce?info_hash=abcdefghijklmnopqrst&info_hash=ABCDEFGHIJKLMNOPQRST" ++
        "&peer_id=ABCDEFGHIJKLMNOPQRST&port=1&uploaded=0&downloaded=0&left=1 HTTP/1.1\r\n\r\n";
    try std.testing.expectError(error.DuplicateField, parseHead(duplicate));
}

test "body-bearing and malformed HTTP requests are rejected" {
    const query_string =
        "/announce?info_hash=abcdefghijklmnopqrst&peer_id=ABCDEFGHIJKLMNOPQRST" ++
        "&port=6881&uploaded=0&downloaded=0&left=10";
    try std.testing.expectError(
        error.BodyNotAllowed,
        parseHead(
            "GET " ++ query_string ++
                " HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\n\r\n",
        ),
    );
    try std.testing.expectError(
        error.BodyNotAllowed,
        parseHead(
            "GET " ++ query_string ++
                " HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n",
        ),
    );
    try std.testing.expectError(
        error.MalformedHeader,
        parseHead("GET " ++ query_string ++ " HTTP/1.1\r\nbroken\r\n\r\n"),
    );
    try std.testing.expectError(
        error.Incomplete,
        parseHead("GET " ++ query_string ++ " HTTP/1.1\r\nHost: x\r\n"),
    );
}

test "empty public scrape is full scrape but private full scrape is rejected" {
    const public = try parseHead("GET /scrape HTTP/1.1\r\nHost: x\r\n\r\n");
    try std.testing.expect(public.scrape.full);

    const token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    try std.testing.expectError(
        error.MissingField,
        parseHead("GET /" ++ token ++ "/scrape HTTP/1.1\r\nHost: x\r\n\r\n"),
    );
}

test "HTTP route and request rejection matrix" {
    const query_string =
        "?info_hash=abcdefghijklmnopqrst&peer_id=ABCDEFGHIJKLMNOPQRST" ++
        "&port=6881&uploaded=0&downloaded=0&left=10";
    const canonical = "GET /announce" ++ query_string ++
        " HTTP/1.1\r\nHost: x\r\n\r\n";
    for (0..canonical.len) |len| {
        try std.testing.expectError(error.Incomplete, parseHead(canonical[0..len]));
    }
    try std.testing.expectError(
        error.UnsupportedMethod,
        parseHead("POST /announce" ++ query_string ++ " HTTP/1.1\r\nHost: x\r\n\r\n"),
    );
    try std.testing.expectError(
        error.InvalidPath,
        parseHead("GET /announce/" ++ query_string ++ " HTTP/1.1\r\nHost: x\r\n\r\n"),
    );
    try std.testing.expectError(
        error.InvalidPath,
        parseHead("GET /tracker/announce" ++ query_string ++ " HTTP/1.1\r\nHost: x\r\n\r\n"),
    );
    try std.testing.expectError(
        error.InvalidInteger,
        parseHead(
            "GET /announce?info_hash=abcdefghijklmnopqrst" ++
                "&peer_id=ABCDEFGHIJKLMNOPQRST&port=999999" ++
                "&uploaded=0&downloaded=0&left=10 HTTP/1.1\r\nHost: x\r\n\r\n",
        ),
    );
    try std.testing.expectError(
        error.InvalidRequestLine,
        parseHead(
            "GET /announce?info_hash=abcdefghijklmnopqrst\x00" ++
                "&peer_id=ABCDEFGHIJKLMNOPQRST&port=1" ++
                "&uploaded=0&downloaded=0&left=10 HTTP/1.1\r\nHost: x\r\n\r\n",
        ),
    );
}

test "announce field and duplicate matrix" {
    const complete =
        "GET /announce?info_hash=abcdefghijklmnopqrst" ++
        "&peer_id=ABCDEFGHIJKLMNOPQRST&port=65535" ++
        "&uploaded=18446744073709551615&downloaded=7&left=0" ++
        "&event=completed&numwant=0&compact=banana&key=4294967295" ++
        "&unknown=ignored HTTP/1.0\r\nX-Test: value\r\n\r\n";
    const parsed = (try parseHead(complete)).announce;
    try std.testing.expectEqual(@as(u16, 65535), parsed.port);
    try std.testing.expectEqual(std.math.maxInt(u64), parsed.uploaded);
    try std.testing.expectEqual(@as(u64, 7), parsed.downloaded);
    try std.testing.expectEqual(@as(u64, 0), parsed.left);
    try std.testing.expectEqual(types.Event.completed, parsed.event);
    try std.testing.expectEqual(@as(u16, 0), parsed.numwant);
    try std.testing.expectEqual(std.math.maxInt(u32), parsed.key);
    try std.testing.expect(parsed.key_present);

    const base =
        "GET /announce?info_hash=abcdefghijklmnopqrst" ++
        "&peer_id=ABCDEFGHIJKLMNOPQRST&port=1" ++
        "&uploaded=0&downloaded=0&left=1";
    const without_key = (try parseHead(
        base ++ " HTTP/1.1\r\nHost: x\r\n\r\n",
    )).announce;
    try std.testing.expect(!without_key.key_present);
    const duplicates = [_][]const u8{
        "info_hash=ABCDEFGHIJKLMNOPQRST",
        "peer_id=abcdefghijklmnopqrst",
        "port=2",
        "uploaded=1",
        "downloaded=1",
        "left=0",
        "event=started&event=stopped",
        "numwant=1&numwant=2",
        "compact=0&compact=1",
        "key=1&key=2",
    };
    for (duplicates) |duplicate| {
        var buffer: [1024]u8 = undefined;
        const request = try std.fmt.bufPrint(
            &buffer,
            "{s}&{s} HTTP/1.1\r\nHost: x\r\n\r\n",
            .{ base, duplicate },
        );
        try std.testing.expectError(error.DuplicateField, parseHead(request));
    }
}

test "announce numeric percent and private path edge matrix" {
    const prefix =
        "GET /announce?info_hash=abcdefghijklmnopqrst" ++
        "&peer_id=ABCDEFGHIJKLMNOPQRST";
    const suffix = " HTTP/1.1\r\nHost: x\r\n\r\n";
    const invalid_fields = [_][]const u8{
        "&port=0&uploaded=0&downloaded=0&left=1",
        "&port=65536&uploaded=0&downloaded=0&left=1",
        "&port=1&uploaded=18446744073709551616&downloaded=0&left=1",
        "&port=1&uploaded=0&downloaded=-1&left=1",
        "&port=1&uploaded=0&downloaded=0&left=+1",
        "&port=1&uploaded=0&downloaded=0&left=1&numwant=65536",
    };
    for (invalid_fields) |fields| {
        var buffer: [1024]u8 = undefined;
        const request = try std.fmt.bufPrint(
            &buffer,
            "{s}{s}{s}",
            .{ prefix, fields, suffix },
        );
        try std.testing.expectError(error.InvalidInteger, parseHead(request));
    }

    try std.testing.expectError(
        error.InvalidEscape,
        parseHead(
            "GET /announce?info_hash=%ggabcdefghijklmnopqr" ++
                "&peer_id=ABCDEFGHIJKLMNOPQRST&port=1" ++
                "&uploaded=0&downloaded=0&left=1 HTTP/1.1\r\n\r\n",
        ),
    );
    try std.testing.expectError(
        error.InvalidLength,
        parseHead(
            "GET /announce?info_hash=short" ++
                "&peer_id=ABCDEFGHIJKLMNOPQRST&port=1" ++
                "&uploaded=0&downloaded=0&left=1 HTTP/1.1\r\n\r\n",
        ),
    );

    const token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const invalid_paths = [_][]const u8{
        "GET //announce HTTP/1.1\r\n\r\n",
        "GET /%30/announce HTTP/1.1\r\n\r\n",
        "GET /0123456789abcdef/announce HTTP/1.1\r\n\r\n",
        "GET /0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeg/announce HTTP/1.1\r\n\r\n",
        "GET /0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/announce/ HTTP/1.1\r\n\r\n",
    };
    for (invalid_paths) |request|
        try std.testing.expectError(error.InvalidPath, parseHead(request));

    const valid_private = "GET /" ++ token ++
        "/announce?info_hash=abcdefghijklmnopqrst" ++
        "&peer_id=ABCDEFGHIJKLMNOPQRST&port=1" ++
        "&uploaded=0&downloaded=0&left=1 HTTP/1.1\r\n\r\n";
    try std.testing.expect((try parseHead(valid_private)) == .announce);
}

test "header names and total head size are bounded" {
    const target =
        "/announce?info_hash=abcdefghijklmnopqrst&peer_id=ABCDEFGHIJKLMNOPQRST" ++
        "&port=1&uploaded=0&downloaded=0&left=1";
    try std.testing.expectError(
        error.MalformedHeader,
        parseHead("GET " ++ target ++ " HTTP/1.1\r\nBad Name: value\r\n\r\n"),
    );
    try std.testing.expectError(
        error.MalformedHeader,
        parseHead("GET " ++ target ++ " HTTP/1.1\r\n\x01name: value\r\n\r\n"),
    );
    var oversized: [8193]u8 = @splat('x');
    @memcpy(oversized[0..4], "GET ");
    @memcpy(oversized[oversized.len - 4 ..], "\r\n\r\n");
    try std.testing.expectError(error.HeaderTooLarge, parseHead(&oversized));
}

test "fuzz bounded HTTP parser" {
    try std.testing.fuzz({}, fuzzOneHttpHead, .{});
}

fn fuzzOneHttpHead(_: void, smith: *std.testing.Smith) !void {
    var bytes: [8192]u8 = undefined;
    const len: usize = smith.valueRangeAtMost(u16, 0, bytes.len);
    smith.bytes(bytes[0..len]);
    _ = parseHead(bytes[0..len]) catch return;
}
