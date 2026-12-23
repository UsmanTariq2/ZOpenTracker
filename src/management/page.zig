const std = @import("std");

pub const Resource = enum {
    admins,
    @"admin-tokens",
    users,
    @"user-passkeys",
    groups,
    audit,
    torrents,
    bans,
    @"client-rules",
    anomalies,
    @"held-credits",
    @"accounting/sessions",
    @"accounting/snatches",

    pub fn fromPath(path: []const u8) ?Resource {
        const prefix = "/admin/v1/";
        if (!std.mem.startsWith(u8, path, prefix)) return null;
        return std.meta.stringToEnum(Resource, path[prefix.len..]);
    }
};

pub const Page = struct {
    limit: u8 = 100,
    id: ?i64 = null,

    pub fn parse(params: []const u8) !Page {
        var result: Page = .{};
        var limit_seen = false;
        var fields = std.mem.splitScalar(u8, params, '&');
        while (fields.next()) |field| {
            if (std.mem.startsWith(u8, field, "limit=") and !limit_seen) {
                limit_seen = true;
                const n = try positiveDecimal(field["limit=".len..]);
                if (n > 100) return error.InvalidPage;
                result.limit = @intCast(n);
            } else if (std.mem.startsWith(u8, field, "cursor=") and result.id == null) {
                result.id = try positiveDecimal(field["cursor=".len..]);
            } else return error.InvalidPage;
        }
        return result;
    }

    fn positiveDecimal(s: []const u8) !i64 {
        if (s.len == 0 or s.len > 19 or s[0] == '0') return error.InvalidPage;
        for (s) |c| if (!std.ascii.isDigit(c)) return error.InvalidPage;
        return std.fmt.parseInt(i64, s, 10) catch error.InvalidPage;
    }
};
