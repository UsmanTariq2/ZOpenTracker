//! Explains why a start failed: the field and line in the configuration file,
//! or the address that could not be opened.
const std = @import("std");
const config_mod = @import("config.zig");
const Config = config_mod.Config;

const Place = struct {
    /// Dotted path such as `network.bind`; empty for the whole file.
    field: []const u8,
    line: u64,
};

const Goal = union(enum) {
    field: []const u8,
    /// The first token that ends here or later.
    offset: u64,
};

/// The settings in `path` could not be read.
pub fn describeUnreadable(io: std.Io, allocator: std.mem.Allocator, path: []const u8, err: anyerror) ![]const u8 {
    const folder = std.fs.path.dirname(path) orelse ".";
    return switch (err) {
        error.FileNotFound => if (isEmpty(io, folder))
            std.fmt.allocPrint(allocator, "The folder {s} is empty, so there are no settings. Delete it, and the next start creates a new one. If your data was in it, put that back from your backup instead.", .{folder})
        else
            std.fmt.allocPrint(allocator, "The settings file {s} does not exist. Put it back from your backup.", .{path}),
        error.AccessDenied, error.PermissionDenied => std.fmt.allocPrint(allocator, "Cannot read the settings file {s}: permission denied. Start the tracker as the user that owns the file.", .{path}),
        error.StreamTooLong => std.fmt.allocPrint(allocator, "The settings file {s} is larger than 1 MB, so it is something else.", .{path}),
        else => std.fmt.allocPrint(allocator, "Cannot read the settings file {s}: {s}.", .{ path, @errorName(err) }),
    };
}

fn isEmpty(io: std.Io, path: []const u8) bool {
    var folder = std.Io.Dir.cwd().openDir(io, path, .{ .iterate = true }) catch return false;
    defer folder.close(io);
    var entries = folder.iterate();
    return (entries.next(io) catch return false) == null;
}

/// `bytes` could not be parsed; the parser stopped at `offset`.
pub fn describeParse(
    allocator: std.mem.Allocator,
    path: []const u8,
    bytes: []const u8,
    offset: u64,
    err: anyerror,
) ![]const u8 {
    switch (err) {
        error.SyntaxError, error.UnexpectedEndOfInput => {
            const before = bytes[0..@intCast(@min(offset, bytes.len))];
            const line = 1 + std.mem.countScalar(u8, before, '\n');
            const start = if (std.mem.findScalarLast(u8, before, '\n')) |at| at + 1 else 0;
            return std.fmt.allocPrint(
                allocator,
                "{s} line {d}, column {d}: not valid JSON. Look for a missing or extra comma, quote or brace here or just before.",
                .{ path, line, before.len - start + 1 },
            );
        },
        else => {},
    }
    const place = try find(allocator, bytes, .{ .offset = offset }) orelse
        return std.fmt.allocPrint(allocator, "{s}: {s}.", .{ path, @errorName(err) });
    if (err == error.MissingField) {
        // The only fields without a default.
        const required = if (place.field.len == 0)
            "\"version\""
        else
            "\"certificate_chain_file\" and \"private_key_file\"";
        return std.fmt.allocPrint(
            allocator,
            "{s} line {d}: a required field is missing before this line: {s}{s}{s}{s}.",
            .{ path, place.line, required, if (place.field.len == 0) "" else " in \"", place.field, if (place.field.len == 0) "" else "\"" },
        );
    }
    return std.fmt.allocPrint(allocator, "{s} line {d}: \"{s}\" {s}.", .{
        path,
        place.line,
        place.field,
        switch (err) {
            error.UnknownField => "is not a known field. Check its spelling and the block it is in",
            error.DuplicateField => "is given twice",
            error.InvalidEnumTag => "is not one of the allowed choices",
            error.Overflow => "is too large or too small a number",
            error.UnexpectedToken, error.InvalidCharacter, error.InvalidNumber => "has the wrong type of value",
            else => @errorName(err),
        },
    });
}

/// `config`, parsed from `bytes`, failed `validate` with `err`.
pub fn describeInvalid(
    allocator: std.mem.Allocator,
    path: []const u8,
    bytes: []const u8,
    config: Config,
    err: anyerror,
) ![]const u8 {
    if (err == error.SeedGraceTooLong) {
        const place = try find(allocator, bytes, .{ .field = "accounting.seed_grace_seconds" });
        return std.fmt.allocPrint(
            allocator,
            "{s} line {d}: \"accounting.seed_grace_seconds\" is {d}, but it cannot be more than \"tracker.announce_interval_seconds\", which is {d}. Lower it, or remove it to let it follow the interval.",
            .{ path, if (place) |found| found.line else 1, config.seedGrace(), config.tracker.announce_interval_seconds },
        );
    }
    const hint = rule(err);
    const field = culprit(config, err) orelse
        return std.fmt.allocPrint(allocator, "{s}: {s}. {s}.", .{ path, @errorName(err), hint });
    // A field left out of the file has its enclosing block's line.
    var parent = field;
    while (true) {
        if (try find(allocator, bytes, .{ .field = parent })) |place|
            return std.fmt.allocPrint(
                allocator,
                "{s} line {d}: \"{s}\" is not accepted ({s}). {s}.",
                .{ path, place.line, field, @errorName(err), hint },
            );
        parent = parent[0 .. std.mem.findScalarLast(u8, parent, '.') orelse break];
    }
    return std.fmt.allocPrint(
        allocator,
        "{s}: \"{s}\" is not accepted ({s}). {s}.",
        .{ path, field, @errorName(err), hint },
    );
}

fn rule(err: anyerror) []const u8 {
    return switch (err) {
        error.UnsupportedVersion => "It must be 2",
        error.InvalidTrackerPort => "Tracker ports cannot be 0",
        error.DualStackRequiresWildcard => "\"dual_stack\" needs network.bind \"::\"; use \"ipv6_only\" to listen on one address",
        error.ManagementDualStackRequiresWildcard => "\"dual_stack\" needs management.bind \"::\"; use \"ipv6_only\" to listen on one address",
        error.InvalidTrackerBind, error.InvalidAdminBind, error.InvalidManagementBind => "It must be an IPv6 address such as \"::\" or \"::1\"",
        error.InvalidShardCount => "It must be a power of two from 4 through 65536",
        error.PeerTimeoutTooShort => "peer_timeout_seconds cannot be shorter than announce_interval_seconds",
        error.ShutdownDeadlineTooShort => "The header and write timeouts cannot be longer than shutdown_grace_seconds",
        error.MissingTlsConfiguration => "TLS needs a \"tls\" block with the certificate and key files; set tracker_tcp.transport to \"plaintext\" to go without",
        error.TlsFieldsRequireTlsTransport => "A \"tls\" block needs tracker_tcp.transport \"tls\"",
        error.PrivatePlaintextRequiresAcknowledgement => "Private tracking without TLS needs private.allow_insecure_plaintext true",
        error.PrivateAccountingRequired => "Private tracking needs accounting.enabled true",
        error.ReachabilityRequiresPrivateAccounting => "It needs private.enabled and accounting.enabled true",
        error.InvalidAdminPort => "It cannot be 0 or the tracker's TCP port",
        error.UnprotectedAdminBind => "It must be \"::1\". Use the \"management\" block for access from other machines",
        error.InvalidManagementPort => "It cannot be 0 or a port that another listener uses",
        error.MissingManagementTlsConfiguration => "Remote management needs a \"tls\" block with the certificate and key files",
        error.ManagementTlsRequiresRemoteListener => "The \"tls\" block needs management.remote_enabled true",
        error.UdpModeRequiresLinux => "This choice exists on Linux only",
        error.InvalidLocalNetworkPrefix => "Each prefix must look like \"fd12:3456:789a::/48\", with only zeros after the prefix length. Link-local prefixes (fe80::) cannot be used",
        error.LocalNetworkSitesOverlap => "A prefix can belong to one site only. Put prefixes that contain each other in the same site",
        error.TooManyLocalNetworkPrefixes => "There can be up to 16 sites and 64 prefixes in all",
        error.InvalidMdnsName => "It must have 1 to 32 lower-case letters, digits and hyphens, without \".local\"",
        error.LocalNetworkNotEnabled => "It needs local_network.enabled true",
        else => "The allowed values are in the administrator guide, section 3",
    };
}

/// The field behind `err`: one that alone brings it about, or one whose
/// default value alone cures it. Null when several fields are wrong together.
fn culprit(config: Config, err: anyerror) ?[]const u8 {
    const defaults: Config = .{ .version = 2, .tracker_tcp = .{ .transport = .plaintext } };
    inline for (.{ Probe.provoke, Probe.cure }) |probe| {
        var trial = if (probe == .provoke) defaults else config;
        const other = if (probe == .provoke) config else defaults;
        if (search(Config, "", &trial, &trial, &other, probe, err)) |field| return field;
    }
    return null;
}

const Probe = enum { provoke, cure };

fn search(
    comptime T: type,
    comptime prefix: []const u8,
    root: *Config,
    part: *T,
    other: *const T,
    comptime probe: Probe,
    err: anyerror,
) ?[]const u8 {
    inline for (comptime std.meta.fieldNames(T)) |name| {
        const F = @FieldType(T, name);
        const path = prefix ++ name;
        const target = &@field(part, name);
        const saved = target.*;
        switch (@typeInfo(F)) {
            .@"struct" => {
                if (search(F, path ++ ".", root, target, &@field(other, name), probe, err)) |field| return field;
                continue;
            },
            .optional => |optional| if (@typeInfo(optional.child) == .@"struct" and probe == .cure) {
                // Fields inside the block; a file name has no default.
                if (target.*) |*inner| {
                    const usable: optional.child = .{ .certificate_chain_file = "x", .private_key_file = "x" };
                    if (search(optional.child, path ++ ".", root, inner, &usable, probe, err)) |field|
                        return field;
                }
            },
            else => {},
        }
        target.* = @field(other, name);
        const found = if (check(root)) |_| probe == .cure else |seen| probe == .provoke and seen == err;
        target.* = saved;
        if (found) return path;
    }
    return null;
}

/// `validate` takes the configuration by value. This keeps that copy in one
/// place instead of once per field in `search`, which adds 240 KB.
noinline fn check(config: *const Config) anyerror!void {
    return config.validate();
}

fn find(allocator: std.mem.Allocator, bytes: []const u8, goal: Goal) !?Place {
    var scanner = std.json.Scanner.initCompleteInput(allocator, bytes);
    defer scanner.deinit();
    var diagnostics: std.json.Diagnostics = .{};
    scanner.enableDiagnostics(&diagnostics);
    // Names of the open fields, and whether each open bracket is an object.
    var names: std.ArrayList([]const u8) = .empty;
    var objects: std.ArrayList(bool) = .empty;
    var key_next = false;
    while (true) {
        const token = scanner.nextAlloc(allocator, .alloc_always) catch return null;
        const is_key = key_next and token == .allocated_string;
        switch (token) {
            .end_of_document => return null,
            .object_end, .array_end => _ = objects.pop(),
            .allocated_string => |text| if (is_key) try names.append(allocator, text),
            else => {},
        }
        const place: Place = .{
            .field = try std.mem.join(allocator, ".", names.items),
            .line = diagnostics.getLine(),
        };
        switch (goal) {
            .field => |wanted| if (is_key and std.mem.eql(u8, wanted, place.field)) return place,
            .offset => |offset| if (diagnostics.getByteOffset() >= offset) return place,
        }
        switch (token) {
            .object_begin, .array_begin => {
                try objects.append(allocator, token == .object_begin);
                key_next = token == .object_begin;
            },
            else => if (is_key) {
                key_next = false;
            } else {
                key_next = objects.getLastOrNull() orelse false;
                if (key_next) _ = names.pop();
            },
        }
    }
}

/// `what` could not be opened on `[bind]:port`.
pub fn describeListen(
    buffer: []u8,
    what: []const u8,
    bind: []const u8,
    port: u16,
    err: anyerror,
) []const u8 {
    // Every system with IPv6 has both of these addresses.
    const everywhere = std.mem.eql(u8, bind, "::1") or std.mem.eql(u8, bind, "::");
    const reason = switch (err) {
        error.AddressInUse => "another program, or another ZOpenTracker, already uses this port. Stop it, or change the port in the settings",
        error.AddressFamilyUnsupported => no_ipv6,
        error.AddressUnavailable => if (everywhere) no_ipv6 else "no network interface of this machine has this address",
        error.AccessDenied => "permission denied; ports below 1024 usually need extra rights",
        else => @errorName(err),
    };
    return std.fmt.bufPrint(buffer, "Cannot open the {s} on [{s}]:{d}: {s}.", .{ what, bind, port, reason }) catch
        "Cannot open a listener: its address is too long.";
}

const no_ipv6 = "IPv6 is not available here. ZOpenTracker needs it, also to serve IPv4 clients. " ++
    "On Linux, set the sysctls net.ipv6.conf.all.disable_ipv6 and net.ipv6.conf.lo.disable_ipv6 to 0, " ++
    "and remove ipv6.disable=1 from the kernel command line if it is there. For a container, enable IPv6 in its network settings";

fn expectLoadError(text: []const u8, expected: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var scanner = std.json.Scanner.initCompleteInput(allocator, text);
    var diagnostics: std.json.Diagnostics = .{};
    scanner.enableDiagnostics(&diagnostics);
    const message = if (std.json.parseFromTokenSourceLeaky(Config, allocator, &scanner, .{
        .duplicate_field_behavior = .@"error",
        .allocate = .alloc_always,
    })) |config|
        if (config.validate()) |_|
            return error.ConfigurationAccepted
        else |err|
            try describeInvalid(allocator, "c.json", text, config, err)
    else |err|
        try describeParse(allocator, "c.json", text, diagnostics.getByteOffset(), err);
    if (std.mem.find(u8, message, expected) == null) {
        std.debug.print("expected: {s}\nactual:   {s}\n", .{ expected, message });
        return error.WrongMessage;
    }
}

test "configuration errors name the field and its line" {
    const plain = "{\n\"version\": 2,\n\"tracker_tcp\": {\"transport\": \"plaintext\"},\n";
    const tls = "{\n\"version\": 2,\n\"tracker_tcp\": {\"tls\": {\n\"certificate_chain_file\": \"c\",\n\"private_key_file\": \"k\"";
    for ([_][2][]const u8{
        // Parsing.
        .{ plain ++ "\"network\": {\n\"bnd\": \"::\"}}", "line 5: \"network.bnd\" is not a known field" },
        .{ plain ++ "\"version\": 2}", "line 4: \"version\" is given twice" },
        .{ plain ++ "\"admin\": {\n\"port\": \"x\"}}", "line 5: \"admin.port\" has the wrong type" },
        .{ plain ++ "\"admin\": {\n\"port\": 70000}}", "line 5: \"admin.port\" is too large" },
        .{ plain ++ "\"admin\": 7}", "line 4: \"admin\" has the wrong type" },
        .{ plain ++ "\"network\": {\"mode\": \"ipv4\"}}", "line 4: \"network.mode\" is not one of the allowed" },
        .{ plain ++ "\"admin\": {}\n\"udp\": {}}", "line 5, column 1: not valid JSON" },
        .{ plain, "not valid JSON" },
        .{ "{}", "required field is missing before this line: \"version\"" },
        .{ "{\"version\":2,\n\"tracker_tcp\": {\"tls\": {\n\"private_key_file\": \"k\"}}}", "line 3: a required field is missing before this line: \"certificate_chain_file\" and \"private_key_file\" in \"tracker_tcp.tls\"" },
        // One wrong value.
        .{ "{\n\"version\": 1}", "line 2: \"version\" is not accepted (UnsupportedVersion). It must be 2" },
        .{ plain ++ "\"admin\": {\n\"port\": 0}}", "line 5: \"admin.port\" is not accepted (InvalidAdminPort)" },
        .{ plain ++ "\"network\": {\n\"tcp_workers\": 4,\n\"tcp_backlog\": 0}}", "line 6: \"network.tcp_backlog\" is not accepted (InvalidNetworkLimit)" },
        .{ plain ++ "\"tracker\": {\"full_scrape\": {\n\"max_concurrent\": 0}}}", "line 5: \"tracker.full_scrape.max_concurrent\"" },
        .{ tls ++ ",\n\"max_concurrent_handshakes\": 0}}}", "line 6: \"tracker_tcp.tls.max_concurrent_handshakes\" is not accepted (InvalidTlsLimit)" },
        .{ tls ++ "}},\n\"http3\": {\n\"max_connections\": 0}}", "line 7: \"http3.max_connections\" is not accepted (InvalidHttp3Config)" },
        // Fields that do not fit together, also with a value left out.
        .{ plain ++ "\"tracker\": {\n\"peer_timeout_seconds\": 60}}", "line 5: \"tracker.peer_timeout_seconds\" is not accepted (PeerTimeoutTooShort)" },
        .{ plain ++ "\"tracker\": {\"announce_interval_seconds\": 60},\n\"accounting\": {\n\"seed_grace_seconds\": 120}}", "line 6: \"accounting.seed_grace_seconds\" is 120, but it cannot be more than \"tracker.announce_interval_seconds\", which is 60" },
        .{ plain ++ "\"network\": {\n\"tracker_tcp_port\": 7000},\n\"admin\": {\n\"port\": 7000}}", "\" is not accepted (InvalidAdminPort)" },
        .{ plain ++ "\"private\": {\n\"enabled\": true}}", "line 5: \"private.enabled\" is not accepted (PrivatePlaintext" },
        .{ "{\"version\": 2,\n\"tracker_tcp\": {}}", "line 2: \"tracker_tcp.transport\" is not accepted (MissingTlsConfiguration)" },
        .{ plain ++ "\"local_network\": {\n\"mdns\": true}}", "line 5: \"local_network.mdns\" is not accepted (LocalNetworkNotEnabled). It needs" },
        .{ plain ++ "\"local_network\": {\n\"enabled\": true,\n\"sites\": [[\"fd00::1/48\"]]}}", "line 6: \"local_network.sites\" is not accepted (InvalidLocalNetworkPrefix)" },
        .{ plain ++ "\"local_network\": {\n\"mdns_name\": \"a.local\"}}", "line 5: \"local_network.mdns_name\" is not accepted (InvalidMdnsName)" },
        .{ plain ++ "\"management\": {\n\"remote_enabled\": true}}", "line 5: \"management.remote_enabled\" is not accepted (MissingManagementTls" },
    }) |case| try expectLoadError(case[0], case[1]);
}

test "two independent mistakes never blame an innocent field" {
    // The first error is about the ports; the timeout is a later one.
    try expectLoadError(
        "{\"version\": 2,\n\"tracker_tcp\": {\"transport\": \"plaintext\"},\n" ++
            "\"network\": {\"tracker_tcp_port\": 0},\n\"tracker\": {\"max_numwant\": 0}}",
        "line 3: \"network.tracker_tcp_port\" is not accepted (InvalidTrackerPort)",
    );
}

test "listener errors name the address and explain missing IPv6" {
    var buffer: [768]u8 = undefined;
    const Case = struct { bind: []const u8, err: anyerror, expected: []const u8 };
    for ([_]Case{
        .{ .bind = "::1", .err = error.AddressUnavailable, .expected = "[::1]:6969: IPv6 is not available here" },
        .{ .bind = "::", .err = error.AddressFamilyUnsupported, .expected = "[::]:6969: IPv6 is not available here" },
        .{ .bind = "2001:db8::1", .err = error.AddressUnavailable, .expected = "[2001:db8::1]:6969: no network interface" },
        .{ .bind = "::", .err = error.AddressInUse, .expected = "[::]:6969: another program" },
    }) |case| {
        const message = describeListen(&buffer, "TCP tracker", case.bind, 6969, case.err);
        try std.testing.expect(std.mem.find(u8, message, case.expected) != null);
    }
}
