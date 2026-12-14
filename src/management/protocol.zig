const std = @import("std");

const paging = @import("page.zig");

pub const max_header_bytes: usize = 16 * 1024;
pub const max_body_bytes: usize = 64 * 1024;
pub const max_request_bytes: usize = max_header_bytes + max_body_bytes;
pub const max_headers: usize = 64;
pub const max_bearer_bytes: usize = 128;
pub const max_idempotency_key_bytes: usize = 128;

pub const Method = enum {
    get,
    post,
    put,
    patch,
    delete,
};

pub const Request = struct {
    method: Method,
    path: []const u8,
    page: paging.Page = .{},
    authorization: ?[]const u8,
    idempotency_key: ?[]const u8,
    content_type_json: bool,
    body: []const u8,
};

pub const HeaderState = struct {
    header_end: usize,
    total_length: usize,
};

pub fn requiredLength(bytes: []const u8) !?HeaderState {
    if (bytes.len > max_request_bytes) return error.RequestTooLarge;
    const marker = std.mem.find(u8, bytes, "\r\n\r\n") orelse {
        if (bytes.len >= max_header_bytes) return error.HeadersTooLarge;
        return null;
    };
    const header_end = marker + 4;
    if (header_end > max_header_bytes) return error.HeadersTooLarge;
    var content_length: usize = 0;
    var found_content_length = false;
    var lines = std.mem.splitSequence(u8, bytes[0..marker], "\r\n");
    _ = lines.next() orelse return error.MalformedRequest;
    var count: usize = 0;
    while (lines.next()) |line| {
        count += 1;
        if (count > max_headers) return error.TooManyHeaders;
        const separator = std.mem.findScalar(u8, line, ':') orelse
            return error.MalformedHeader;
        const name = std.mem.trim(u8, line[0..separator], " \t");
        const value = std.mem.trim(u8, line[separator + 1 ..], " \t");
        if (std.ascii.eqlIgnoreCase(name, "transfer-encoding"))
            return error.TransferEncodingUnsupported;
        if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            if (found_content_length) return error.DuplicateContentLength;
            found_content_length = true;
            content_length = std.fmt.parseInt(usize, value, 10) catch
                return error.InvalidContentLength;
            if (content_length > max_body_bytes) return error.BodyTooLarge;
        }
    }
    return .{
        .header_end = header_end,
        .total_length = std.math.add(
            usize,
            header_end,
            content_length,
        ) catch return error.RequestTooLarge,
    };
}

pub fn parse(bytes: []const u8) !Request {
    const state = (try requiredLength(bytes)) orelse
        return error.IncompleteRequest;
    if (bytes.len < state.total_length) return error.IncompleteRequest;
    if (bytes.len != state.total_length) return error.TrailingRequestData;

    const marker = state.header_end - 4;
    var lines = std.mem.splitSequence(u8, bytes[0..marker], "\r\n");
    const request_line = lines.next() orelse return error.MalformedRequest;
    var pieces = std.mem.splitScalar(u8, request_line, ' ');
    const method_text = pieces.next() orelse return error.MalformedRequestLine;
    const target = pieces.next() orelse return error.MalformedRequestLine;
    const version = pieces.next() orelse return error.MalformedRequestLine;
    if (pieces.next() != null or
        !std.mem.eql(u8, version, "HTTP/1.1") or
        target.len == 0 or target[0] != '/' or
        std.mem.findAny(u8, target, "#\r\n") != null)
        return error.MalformedRequestLine;
    const method: Method = if (std.mem.eql(u8, method_text, "GET"))
        .get
    else if (std.mem.eql(u8, method_text, "POST"))
        .post
    else if (std.mem.eql(u8, method_text, "PUT"))
        .put
    else if (std.mem.eql(u8, method_text, "PATCH"))
        .patch
    else if (std.mem.eql(u8, method_text, "DELETE"))
        .delete
    else
        return error.MethodNotAllowed;

    var path = target;
    var page: paging.Page = .{};
    if (std.mem.findScalar(u8, target, '?')) |pos| {
        if (method != .get) return error.InvalidPage;
        path = target[0..pos];
        const resource = paging.Resource.fromPath(path) orelse return error.InvalidPage;
        page = try paging.Page.parse(resource, target[pos + 1 ..]);
    }

    var authorization: ?[]const u8 = null;
    var idempotency_key: ?[]const u8 = null;
    var content_type_json = false;
    var content_length: ?usize = null;
    while (lines.next()) |line| {
        const separator = std.mem.findScalar(u8, line, ':') orelse
            return error.MalformedHeader;
        const name = std.mem.trim(u8, line[0..separator], " \t");
        const value = std.mem.trim(u8, line[separator + 1 ..], " \t");
        if (std.ascii.eqlIgnoreCase(name, "authorization")) {
            if (authorization != null) return error.DuplicateAuthorization;
            if (value.len > max_bearer_bytes) return error.AuthorizationTooLarge;
            authorization = value;
        } else if (std.ascii.eqlIgnoreCase(name, "idempotency-key")) {
            if (idempotency_key != null) return error.DuplicateIdempotencyKey;
            if (value.len == 0 or value.len > max_idempotency_key_bytes)
                return error.InvalidIdempotencyKey;
            for (value) |byte| {
                if (byte < 0x21 or byte > 0x7e)
                    return error.InvalidIdempotencyKey;
            }
            idempotency_key = value;
        } else if (std.ascii.eqlIgnoreCase(name, "content-type")) {
            if (content_type_json) return error.DuplicateContentType;
            content_type_json = std.ascii.eqlIgnoreCase(
                value,
                "application/json",
            );
            if (!content_type_json) return error.UnsupportedContentType;
        } else if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            content_length = std.fmt.parseInt(usize, value, 10) catch
                return error.InvalidContentLength;
        } else if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
            return error.TransferEncodingUnsupported;
        }
    }
    const body = bytes[state.header_end..state.total_length];
    if (body.len != (content_length orelse 0))
        return error.InvalidContentLength;
    if (body.len != 0 and !content_type_json)
        return error.ContentTypeRequired;
    if (method != .get and method != .delete and content_length == null)
        return error.ContentLengthRequired;
    return .{
        .method = method,
        .path = path,
        .page = page,
        .authorization = authorization,
        .idempotency_key = idempotency_key,
        .content_type_json = content_type_json,
        .body = body,
    };
}

pub fn bearerToken(header: ?[]const u8) ?[]const u8 {
    const value = header orelse return null;
    const prefix = "Bearer ";
    if (!std.mem.startsWith(u8, value, prefix)) return null;
    const token = value[prefix.len..];
    if (token.len != 64) return null;
    for (token) |byte| switch (byte) {
        '0'...'9', 'a'...'f' => {},
        else => return null,
    };
    return token;
}

test "bounded request parser accepts canonical JSON and bearer headers" {
    const token = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" ++
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const bytes =
        "POST /admin/v1/users HTTP/1.1\r\n" ++
        "Host: [::1]\r\n" ++
        "Authorization: Bearer " ++ token ++ "\r\n" ++
        "Idempotency-Key: request-1\r\n" ++
        "Content-Type: application/json\r\n" ++
        "Content-Length: 16\r\n\r\n" ++
        "{\"name\":\"alice\"}";
    const state = (try requiredLength(bytes)) orelse unreachable;
    try std.testing.expectEqual(bytes.len, state.total_length);
    const request = try parse(bytes);
    try std.testing.expectEqual(Method.post, request.method);
    try std.testing.expectEqualStrings("/admin/v1/users", request.path);
    try std.testing.expectEqualStrings(
        token,
        bearerToken(request.authorization).?,
    );
    try std.testing.expectEqualStrings("request-1", request.idempotency_key.?);
}

test "parser rejects smuggling, ambiguity, and unbounded inputs" {
    const token_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" ++
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const token_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" ++
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    try std.testing.expectError(
        error.TransferEncodingUnsupported,
        requiredLength(
            "POST /admin/v1/users HTTP/1.1\r\n" ++
                "Transfer-Encoding: chunked\r\n\r\n",
        ),
    );
    try std.testing.expectError(
        error.DuplicateContentLength,
        requiredLength(
            "POST /admin/v1/users HTTP/1.1\r\n" ++
                "Content-Length: 0\r\nContent-Length: 0\r\n\r\n",
        ),
    );
    try std.testing.expectError(
        error.DuplicateAuthorization,
        parse(
            "GET /admin/v1/health HTTP/1.1\r\n" ++
                "Authorization: Bearer " ++ token_a ++ "\r\n" ++
                "Authorization: Bearer " ++ token_b ++ "\r\n\r\n",
        ),
    );
    try std.testing.expect(bearerToken("Basic abc") == null);
    try std.testing.expect(bearerToken("Bearer short") == null);
}

test "only bounded list requests accept query parameters" {
    const page = (try parse("GET /admin/v1/audit?limit=25&cursor=92 HTTP/1.1\r\n\r\n")).page;
    try std.testing.expectEqual(25, page.limit);
    try std.testing.expectEqual(92, page.id.?);
    const settings = try parse("GET /admin/v1/settings?cursor=ratio.a1 HTTP/1.1\r\n\r\n");
    try std.testing.expectEqualStrings("ratio.a1", settings.page.key);
    for ([_][]const u8{
        "GET /admin/v1/users?cursor=0",
        "GET /admin/v1/users?cursor=9223372036854775808",
        "GET /admin/v1/users?limit=101",
        "GET /admin/v1/users?limit=2&limit=1",
        "GET /admin/v1/users?token=123",
        "GET /admin/v1/settings?cursor=foo%20",
        "GET /admin/v1/status?limit=1",
        "POST /admin/v1/users?limit=1",
    }) |line| {
        var buf: [128]u8 = undefined;
        try std.testing.expectError(error.InvalidPage, parse(
            try std.fmt.bufPrint(&buf, "{s} HTTP/1.1\r\n\r\n", .{line}),
        ));
    }
}
