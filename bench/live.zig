//! Live benchmarks: they start real server processes and drive them over
//! loopback sockets. `zig build bench-<command> -Doptimize=fast -- OPTIONS`.
//! See bench/README.md. Replaces compare_udp.py, compare_http.py,
//! private_accounting_udp.py, remote_management.py, udp_batch.py and
//! udp_scaling.sh.
const std = @import("std");
const t = @import("harness");

const Allocator = std.mem.Allocator;
const Harness = t.Harness;
const Io = std.Io;

const commands = .{
    .{ "compare-udp", compareUdp },
    .{ "compare-http", compareHttp },
    .{ "private-accounting", privateAccounting },
    .{ "remote-management", remoteManagement },
    .{ "udp-batch", udpBatch },
    .{ "udp-scaling", udpScaling },
};

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const name = if (args.len > 1) args[1] else "";
    inline for (commands) |command| {
        if (std.mem.eql(u8, command[0], name)) {
            const h = try Harness.createWith(init.io, init.minimal.environ, "bench");
            const result = command[1](h, args[2..]);
            result catch |err| {
                h.dumpLogs();
                h.destroy();
                std.debug.print("bench {s} failed: {t}\n", .{ name, err });
                std.process.exit(1);
            };
            h.destroy();
            return;
        }
    }
    std.debug.print("usage: zopentracker-live-bench COMMAND [OPTIONS]; commands:", .{});
    inline for (commands) |command| std.debug.print(" {s}", .{command[0]});
    std.debug.print("\n", .{});
    std.process.exit(2);
}

// ---------------------------------------------------------------------------
// Shared pieces.

/// Fills `options` from `--field-name value` pairs; bool fields are flags.
fn parse(comptime Options: type, args: []const []const u8) !Options {
    const info = @typeInfo(Options).@"struct";
    var options: Options = .{};
    var i: usize = 0;
    next: while (i < args.len) : (i += 1) {
        inline for (info.field_names, info.field_types) |field, Field| {
            if (args[i].len == field.len + 2 and std.mem.startsWith(u8, args[i], "--") and optionMatches(args[i][2..], field)) {
                if (Field == bool) {
                    @field(options, field) = true;
                    continue :next;
                }
                i += 1;
                if (i == args.len) return t.fail("{s} needs a value", .{args[i - 1]});
                @field(options, field) = switch (Field) {
                    []const u8, ?[]const u8 => args[i],
                    else => std.fmt.parseInt(Field, args[i], 10) catch return t.fail("invalid {s} value {s}", .{ args[i - 1], args[i] }),
                };
                continue :next;
            }
        }
        return t.fail("unknown option {s}", .{args[i]});
    }
    return options;
}

fn optionMatches(arg: []const u8, field: []const u8) bool {
    for (arg, field) |a, f| if (a != f and !(a == '-' and f == '_')) return false;
    return true;
}

fn requirePositive(options: anytype, comptime fields: []const []const u8) !void {
    inline for (fields) |field| if (@field(options, field) == 0) return t.fail("--{s} must be positive", .{field});
}

fn print(h: *Harness, comptime format: []const u8, args: anytype) !void {
    try Io.File.stdout().writeStreamingAll(h.io, h.fmt(format, args));
}

fn printJson(h: *Harness, value: anytype) !void {
    const text = try std.json.Stringify.valueAlloc(h.gpa, value, .{ .whitespace = .indent_2 });
    try print(h, "{s}\n", .{text});
}

fn number(h: *Harness, value: anytype) []const u8 {
    return h.fmt("{d}", .{value});
}

/// Caller-supplied executables are resolved so a changed cwd cannot matter.
fn executable(h: *Harness, override: ?[]const u8, default: []const u8) ![]const u8 {
    const path = override orelse default;
    if (!h.exists(path)) return t.fail("executable not found: {s}", .{path});
    return path;
}

fn sorted(comptime T: type, h: *Harness, values: []const T) []T {
    const copy = h.gpa.dupe(T, values) catch @panic("out of memory");
    std.mem.sort(T, copy, {}, std.sort.asc(T));
    return copy;
}

/// The mean of the middle two for an even count.
fn median(comptime T: type, h: *Harness, values: []const T) f64 {
    const s = sorted(T, h, values);
    const high = toFloat(s[s.len / 2]);
    return if (s.len % 2 == 1) high else (toFloat(s[s.len / 2 - 1]) + high) / 2;
}

fn toFloat(value: anytype) f64 {
    return if (@TypeOf(value) == f64) value else @floatFromInt(value);
}

fn percentile(sorted_values: []const u64, percent: f64) u64 {
    const rank: usize = @intFromFloat(@as(f64, @floatFromInt(sorted_values.len)) * percent);
    return sorted_values[@min(sorted_values.len - 1, rank -| 1)];
}

const Stop = enum { term, int };

/// Graceful stop by signal with a clean exit; Windows has no signals, and
/// these servers run without an admin listener, so it terminates them.
fn stopServer(p: *t.Process, how: Stop) !void {
    if (p.exited()) return t.fail("{s} exited early: {f}", .{ p.name, p.term });
    if (comptime t.is_windows) {
        p.forceKill();
    } else {
        p.signal(if (how == .term) .TERM else .INT);
        try p.expectCleanExit(12_000);
    }
}

const Load = struct {
    port: u16,
    requests: usize,
    swarms: usize,
    peers: usize,
    start: usize = 0,
    window: usize,
    url_data: ?[]const u8 = null,
    sockets: usize = 1,
    source: ?usize = null,

    fn argv(load: Load, h: *Harness, loadgen: []const u8) ![]const []const u8 {
        var list: std.ArrayList([]const u8) = .empty;
        try list.appendSlice(h.gpa, &.{
            loadgen,                "--port",                 number(h, load.port),
            "--requests",           number(h, load.requests), "--swarms",
            number(h, load.swarms), "--peers",                number(h, load.peers),
            "--start",              number(h, load.start),    "--window",
            number(h, load.window),
        });
        if (load.url_data) |data| try list.appendSlice(h.gpa, &.{ "--url-data", data });
        if (load.sockets != 1) try list.appendSlice(h.gpa, &.{ "--sockets", number(h, load.sockets) });
        if (load.source) |source| try list.appendSlice(h.gpa, &.{ "--source", number(h, source) });
        return list.items;
    }
};

fn loadRate(output: []const u8) !u64 {
    return (try t.expectFind(output, "(#/s)")).int(0);
}

fn finishLoad(p: *t.Process, timeout_ms: i64) !u64 {
    const term = p.waitFor(timeout_ms) orelse return t.fail("load generator exceeded {d} ms", .{timeout_ms});
    if (!term.success()) return t.fail("load generator {f}: {s}", .{ term, p.log() });
    return loadRate(p.log());
}

/// The summed rate of `clients` identical concurrent load generators.
fn runLoad(h: *Harness, loadgen: []const u8, load: Load, clients: usize) !u64 {
    const argv = try load.argv(h, loadgen);
    const processes = try h.gpa.alloc(*t.Process, clients);
    for (processes) |*p| p.* = try h.spawn("loadgen", argv, .{});
    var total: u64 = 0;
    for (processes) |p| total += try finishLoad(p, 45_000);
    return total;
}

const PublicConfig = struct {
    port: u16,
    workers: usize,
    max_swarms: u32,
    max_peers: u32,
    max_peers_per_swarm: u32,
    tcp_backlog: u32 = 128,
    max_connections: u32 = 64,
    timeout_seconds: u32 = 2,
    batch: ?u32 = null,
};

/// A fresh data directory and a public, unlimited, IPv6-only config.
fn publicTracker(h: *Harness, name: []const u8, tracker: []const u8, o: PublicConfig) ![]const u8 {
    const root = h.path(name);
    _ = try h.runOk(&.{ tracker, "init", "--data-dir", root, "--plaintext" }, 15_000);
    var config = h.toValue(.{
        .version = 2,
        .data = .{ .database_file = h.fmt("{s}/zopentracker.db", .{root}) },
        .network = .{
            .mode = "ipv6_only",
            .bind = "::1",
            .tracker_tcp_port = o.port,
            .tracker_udp_port = o.port,
            .tcp_backlog = o.tcp_backlog,
            .max_connections = o.max_connections,
            .header_timeout_seconds = o.timeout_seconds,
            .write_timeout_seconds = o.timeout_seconds,
            .shutdown_grace_seconds = 4,
        },
        .tracker_tcp = .{ .transport = "plaintext" },
        .tracker = .{
            .shards = 64,
            .max_swarms = o.max_swarms,
            .max_peers = o.max_peers,
            .max_peers_per_swarm = o.max_peers_per_swarm,
            .max_numwant = 50,
            .announce_interval_seconds = 1800,
            .peer_timeout_seconds = 2700,
            .empty_swarm_timeout_seconds = 86400,
            .auto_register_public = true,
        },
        .private = .{ .enabled = false },
        .udp = .{
            .connection_slice_seconds = 60,
            .workers = o.workers,
            .receive_buffer_bytes = 4 * 1024 * 1024,
            .send_buffer_bytes = 4 * 1024 * 1024,
        },
        .admin = .{ .enabled = false },
        .rate_limits = .{ .enabled = false },
        .accounting = .{ .enabled = true, .history_key_file = h.fmt("{s}/accounting-history.key", .{root}) },
    });
    if (o.batch) |size| h.setJson(&config, "udp.receive_batch_size", size);
    const path = h.fmt("{s}/bench.json", .{root});
    try h.writeJsonValue(path, config);
    return path;
}

// ---------------------------------------------------------------------------
// compare-udp and udp-batch.

const UdpWorkload = struct {
    runs: usize = 5,
    population: usize = 32_768,
    requests: usize = 131_072,
    swarms: usize = 2048,
    peers: usize = 32_768,
    window: usize = 64,
    clients: usize = 1,
};

const UdpResult = struct {
    population_rate: u64,
    renewal_rates: []const u64,
    median_rate: u64,
    min_rate: u64,
    max_rate: u64,
    rss_kib: u64,
    high_water_kib: u64,
};

fn benchmarkUdp(h: *Harness, name: []const u8, argv: []const []const u8, loadgen: []const u8, port: u16, w: UdpWorkload, stop: Stop) !UdpResult {
    const p = try h.spawn(name, argv, .{});
    try h.waitUdp(p, port);
    var load: Load = .{ .port = port, .requests = w.population, .swarms = w.swarms, .peers = w.peers, .window = w.window };
    const population_rate = try runLoad(h, loadgen, load, 1);
    load.requests = w.requests;
    const rates = try h.gpa.alloc(u64, w.runs);
    for (rates) |*rate| rate.* = try runLoad(h, loadgen, load, w.clients);
    const memory = try p.memoryKib();
    try stopServer(p, stop);
    const ordered = sorted(u64, h, rates);
    return .{
        .population_rate = population_rate,
        .renewal_rates = rates,
        .median_rate = ordered[ordered.len / 2],
        .min_rate = ordered[0],
        .max_rate = ordered[ordered.len - 1],
        .rss_kib = memory.rss,
        .high_water_kib = memory.hwm,
    };
}

/// Matched UDP benchmark of ZOpenTracker and C opentracker.
fn compareUdp(h: *Harness, args: []const []const u8) !void {
    const o = try parse(struct {
        zig: ?[]const u8 = null,
        c: ?[]const u8 = null,
        loadgen: ?[]const u8 = null,
        runs: usize = 5,
        population: usize = 32_768,
        requests: usize = 131_072,
        swarms: usize = 2048,
        peers: usize = 32_768,
        window: usize = 64,
        workers: usize = 4,
        clients: usize = 1,
    }, args);
    try requirePositive(o, &.{ "runs", "population", "requests", "swarms", "peers", "window", "workers", "clients" });
    const tracker = try executable(h, o.zig, h.driver);
    const loadgen = try executable(h, o.loadgen, h.loadgen);
    const c = try executable(h, o.c orelse return t.fail("--c PATH (a C opentracker executable) is required", .{}), "");
    const ports = try h.freePorts(2);
    const config = try publicTracker(h, "zig", tracker, .{
        .port = ports[0],
        .workers = o.workers,
        .max_swarms = 10_000,
        .max_peers = 100_000,
        .max_peers_per_swarm = 1000,
    });
    const c_config = h.path("opentracker.conf");
    try h.writeFile(c_config, h.fmt("listen.udp.workers {d}\nlisten.udp [::1]:{d}\n", .{ o.workers, ports[1] }));
    const workload: UdpWorkload = .{
        .runs = o.runs,
        .population = o.population,
        .requests = o.requests,
        .swarms = o.swarms,
        .peers = o.peers,
        .window = o.window,
        .clients = o.clients,
    };
    const zig = try benchmarkUdp(h, "ZOpenTracker", &.{ tracker, "--config", config }, loadgen, ports[0], workload, .term);
    const reference = try benchmarkUdp(h, "C-opentracker", &.{ c, "-f", c_config }, loadgen, ports[1], workload, .int);
    try printJson(h, .{
        .workload = .{
            .runs = o.runs,
            .population = o.population,
            .requests_per_run = o.requests,
            .swarms = o.swarms,
            .peer_port_space = o.peers,
            .window = o.window,
            .workers = o.workers,
            .clients = o.clients,
            .address_family = "IPv6 loopback",
        },
        .zig = zig,
        .c = reference,
    });
}

/// UDP receive batch sizes 1 and 8 in isolated, alternating runs.
fn udpBatch(h: *Harness, args: []const []const u8) !void {
    const o = try parse(struct {
        tracker: ?[]const u8 = null,
        loadgen: ?[]const u8 = null,
        runs: usize = 5,
        requests: usize = 200_000,
        workers: usize = 4,
    }, args);
    try requirePositive(o, &.{ "runs", "requests", "workers" });
    const tracker = try executable(h, o.tracker, h.driver);
    const loadgen = try executable(h, o.loadgen, h.loadgen);
    const sizes = [2]u32{ 1, 8 };
    const rates = [2][]u64{ try h.gpa.alloc(u64, o.runs), try h.gpa.alloc(u64, o.runs) };
    for (0..o.runs) |run| for (0..2) |turn| {
        const index = (run + turn) % 2;
        const port = try h.freePort();
        const config = try publicTracker(h, h.fmt("batch-{d}-{d}", .{ sizes[index], run }), tracker, .{
            .port = port,
            .workers = o.workers,
            .max_swarms = 10_000,
            .max_peers = 100_000,
            .max_peers_per_swarm = 1000,
            .batch = sizes[index],
        });
        const result = try benchmarkUdp(h, "batch", &.{ tracker, "--config", config }, loadgen, port, .{
            .runs = 1,
            .requests = o.requests,
            .swarms = 1024,
        }, .term);
        rates[index][run] = result.median_rate;
        try print(h, "batch {d}: {d}/s, population {d}/s, RSS {d} KiB, HWM {d} KiB\n", .{ sizes[index], result.median_rate, result.population_rate, result.rss_kib, result.high_water_kib });
    };
    for (sizes, rates) |size, samples| try print(h, "batch {d}: {any} median {d:.0}/s\n", .{ size, samples, median(u64, h, samples) });
}

// ---------------------------------------------------------------------------
// compare-http (drives both trackers with wrk).

const announce_target = "/announce?info_hash=AAAAAAAAAAAAAAAAAAAA&peer_id={s}&port=6881&uploaded=0&downloaded=0&left=1&compact=1&numwant=0";

fn waitHttp(h: *Harness, p: *t.Process, port: u16) !void {
    const request = h.fmt("GET " ++ announce_target ++ " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", .{"-ZO0001-HTTP-WARMUP1"});
    const deadline = t.nowMs(h.io) + 8000;
    while (t.nowMs(h.io) < deadline) {
        if (p.exited()) return t.fail("{s} exited during startup: {f}", .{ p.name, p.term });
        if (h.httpRaw(.ip6, port, request, 500)) |raw| {
            if (t.startsWith(raw, "HTTP/1.1 200 OK")) return;
        } else |err| try t.tolerate(err);
        t.sleepMs(h.io, 50);
    }
    return t.fail("{s} did not answer an HTTP announce within 8 seconds", .{p.name});
}

const WrkSample = struct { rate: f64, p99_us: f64 };

fn parseWrk(output: []const u8) !WrkSample {
    var rate: ?f64 = null;
    var p99: ?f64 = null;
    var lines = std.mem.splitScalar(u8, output, '\n');
    while (lines.next()) |line| {
        var words = std.mem.tokenizeAny(u8, line, " \t\r");
        const first = words.next() orelse continue;
        if (std.mem.eql(u8, first, "Requests/sec:")) {
            rate = std.fmt.parseFloat(f64, words.next() orelse "") catch null;
        } else if (std.mem.eql(u8, first, "99%")) {
            const value = words.next() orelse continue;
            const digits = std.mem.trimEnd(u8, value, "mus");
            const scale: f64 = if (std.mem.endsWith(u8, value, "us")) 1 else if (std.mem.endsWith(u8, value, "ms")) 1000 else 1_000_000;
            p99 = (std.fmt.parseFloat(f64, digits) catch continue) * scale;
        } else if (std.mem.eql(u8, first, "Non-2xx") or std.mem.eql(u8, first, "Socket")) {
            // "Non-2xx or 3xx responses: N". Socket errors only show as a
            // lower rate, as before.
            if (first[0] == 'N') return t.fail("wrk observed unsuccessful responses:\n{s}", .{output});
        }
    }
    return .{
        .rate = rate orelse return t.fail("could not parse wrk output:\n{s}", .{output}),
        .p99_us = p99 orelse return t.fail("could not parse wrk p99 latency:\n{s}", .{output}),
    };
}

const HttpResult = struct {
    rates: []const f64,
    median_rate: f64,
    min_rate: f64,
    max_rate: f64,
    p99_microseconds: []const f64,
    median_p99_microseconds: f64,
    min_p99_microseconds: f64,
    max_p99_microseconds: f64,
    rss_kib: u64,
    high_water_kib: u64,
};

const Wrk = struct { path: []const u8, threads: usize, connections: usize, duration: usize, runs: usize };

fn runWrk(h: *Harness, wrk: Wrk, port: u16, seconds: usize) !WrkSample {
    const url = h.fmt("http://[::1]:{d}" ++ announce_target, .{ port, "-ZO0001-HTTP-BENCH01" });
    return parseWrk(try h.runOk(&.{
        wrk.path,                  "--threads",                number(h, wrk.threads),
        "--connections",           number(h, wrk.connections), "--duration",
        h.fmt("{d}s", .{seconds}), "--latency",                url,
    }, @intCast((seconds + 15) * 1000)));
}

fn benchmarkHttp(h: *Harness, name: []const u8, argv: []const []const u8, wrk: Wrk, port: u16, stop: Stop) !HttpResult {
    const p = try h.spawn(name, argv, .{});
    try waitHttp(h, p, port);
    _ = try runWrk(h, wrk, port, 2);
    const rates = try h.gpa.alloc(f64, wrk.runs);
    const p99s = try h.gpa.alloc(f64, wrk.runs);
    for (rates, p99s) |*rate, *p99| {
        const sample = try runWrk(h, wrk, port, wrk.duration);
        rate.* = sample.rate;
        p99.* = sample.p99_us;
    }
    const memory = try p.memoryKib();
    try stopServer(p, stop);
    const ordered = sorted(f64, h, rates);
    const ordered_p99 = sorted(f64, h, p99s);
    return .{
        .rates = rates,
        .median_rate = ordered[ordered.len / 2],
        .min_rate = ordered[0],
        .max_rate = ordered[ordered.len - 1],
        .p99_microseconds = p99s,
        .median_p99_microseconds = ordered_p99[ordered_p99.len / 2],
        .min_p99_microseconds = ordered_p99[0],
        .max_p99_microseconds = ordered_p99[ordered_p99.len - 1],
        .rss_kib = memory.rss,
        .high_water_kib = memory.hwm,
    };
}

/// Matched HTTP announce benchmark of ZOpenTracker and C opentracker.
fn compareHttp(h: *Harness, args: []const []const u8) !void {
    const o = try parse(struct {
        zig: ?[]const u8 = null,
        c: ?[]const u8 = null,
        runs: usize = 5,
        duration: usize = 5,
        threads: usize = 8,
        connections: usize = 64,
    }, args);
    try requirePositive(o, &.{ "runs", "duration", "threads", "connections" });
    const tracker = try executable(h, o.zig, h.driver);
    const c = try executable(h, o.c orelse return t.fail("--c PATH (a C opentracker executable) is required", .{}), "");
    const wrk: Wrk = .{
        .path = h.findTool("wrk") orelse return t.fail("required command not found: wrk", .{}),
        .threads = o.threads,
        .connections = o.connections,
        .duration = o.duration,
        .runs = o.runs,
    };
    const ports = try h.freePorts(2);
    const config = try publicTracker(h, "zig", tracker, .{
        .port = ports[0],
        .workers = 1,
        .max_swarms = 1000,
        .max_peers = 1000,
        .max_peers_per_swarm = 100,
        .tcp_backlog = 4096,
        .max_connections = 256,
        .timeout_seconds = 3,
    });
    const c_config = h.path("opentracker.conf");
    try h.writeFile(c_config, h.fmt("listen.tcp [::1]:{d}\n", .{ports[1]}));
    const zig = try benchmarkHttp(h, "ZOpenTracker", &.{ tracker, "--config", config }, wrk, ports[0], .term);
    const reference = try benchmarkHttp(h, "C-opentracker", &.{ c, "-f", c_config }, wrk, ports[1], .int);
    try printJson(h, .{
        .workload = .{
            .runs = o.runs,
            .seconds_per_run = o.duration,
            .threads = o.threads,
            .connections = o.connections,
            .address_family = "IPv6 loopback",
            .request = "public announce renewal, compact=1, numwant=0",
        },
        .zig = zig,
        .c = reference,
    });
}

// ---------------------------------------------------------------------------
// private-accounting.

const passkey: [64]u8 = @splat('1');

const AccountingCounts = struct { announces: u64, incidents: u64 };

fn accountingCounts(h: *Harness, helper: []const u8, database: []const u8) !AccountingCounts {
    const output = try h.runOk(&.{ helper, "accounting-counts", database }, 15_000);
    var words = std.mem.tokenizeAny(u8, output, " \r\n");
    return .{
        .announces = try std.fmt.parseInt(u64, words.next() orelse "", 10),
        .incidents = try std.fmt.parseInt(u64, words.next() orelse "", 10),
    };
}

fn waitDurable(h: *Harness, p: *t.Process, helper: []const u8, database: []const u8, target: u64) !void {
    const deadline = t.nowMs(h.io) + 20_000;
    var durable: u64 = 0;
    while (t.nowMs(h.io) < deadline) {
        if (p.exited()) return t.fail("tracker exited while draining: {f}", .{p.term});
        durable = (try accountingCounts(h, helper, database)).announces;
        if (durable >= target) return;
        t.sleepMs(h.io, 20);
    }
    return t.fail("durable announces did not reach {d}; got {d}", .{ target, durable });
}

/// Live private UDP announces with durable accounting.
fn privateAccounting(h: *Harness, args: []const []const u8) !void {
    const o = try parse(struct {
        tracker: ?[]const u8 = null,
        loadgen: ?[]const u8 = null,
        storage_helper: ?[]const u8 = null,
        requests: usize = 100_000,
        peers: usize = 32_768,
        /// UDP admission outruns durable commits, and a full queue rejects
        /// announces, so the defaults stay below that point.
        window: usize = 1,
        workers: usize = 1,
        queue_capacity: usize = 65_536,
        runs: usize = 5,
        /// The tracker's PID, published while it runs (for profilers).
        pid_file: ?[]const u8 = null,
    }, args);
    if (o.requests < 1 or o.requests > 1_000_000 or o.peers < 1 or o.peers > 64_000 or
        o.window < 1 or o.window > 256 or o.workers < 1 or o.workers > 64 or
        o.queue_capacity < 64 or o.queue_capacity > 65_536 or !std.math.isPowerOfTwo(o.queue_capacity) or
        o.runs < 1 or o.runs > 15) return t.fail("invalid bounded benchmark argument", .{});
    const tracker = try executable(h, o.tracker, h.driver);
    const loadgen = try executable(h, o.loadgen, h.loadgen);
    const helper = try executable(h, o.storage_helper, h.storage_fault);
    const port = try h.freePort();
    const data = h.path("data");
    const config_path = h.path("data/zopentracker.json");
    const database = h.path("data/zopentracker.db");
    _ = try h.runOk(&.{ tracker, "init", "--data-dir", data, "--plaintext" }, 15_000);
    var config = try h.loadJson(config_path);
    h.setJson(&config, "network", .{
        .mode = "ipv6_only",
        .bind = "::1",
        .tracker_tcp_port = port,
        .tracker_udp_port = port,
        .tcp_backlog = 128,
        .tcp_workers = 1,
        .max_connections = 128,
        .header_timeout_seconds = 2,
        .write_timeout_seconds = 2,
        .shutdown_grace_seconds = 10,
    });
    h.setJson(&config, "tracker", .{
        .shards = 64,
        .max_swarms = 16,
        .max_peers = 100_000,
        .max_peers_per_swarm = 64_000,
        .max_sessions = 100_000,
        .max_sessions_per_swarm = 64_000,
        .max_endpoints_per_session = 4,
        .max_endpoints_per_family = 2,
        .max_numwant = 1,
        .announce_interval_seconds = 1800,
        .peer_timeout_seconds = 2700,
        .empty_swarm_timeout_seconds = 86400,
        .auto_register_public = false,
    });
    h.setJson(&config, "private", .{ .enabled = true, .allow_insecure_plaintext = true, .allow_udp_bep41_announce = true });
    h.setJson(&config, "udp", .{
        .connection_slice_seconds = 60,
        .workers = o.workers,
        .receive_buffer_bytes = 4 * 1024 * 1024,
        .send_buffer_bytes = 4 * 1024 * 1024,
    });
    h.setJson(&config, "admin", .{ .enabled = false });
    h.setJson(&config, "rate_limits", .{ .enabled = false });
    h.setJson(&config, "accounting.queue_capacity", o.queue_capacity);
    h.setJson(&config, "accounting.maximum_batch", 4096);
    h.setJson(&config, "accounting.commit_interval_milliseconds", 100);
    h.setJson(&config, "accounting.database_busy_timeout_milliseconds", 100);
    h.setJson(&config, "accounting.wal_checkpoint_bytes", 64 * 1024 * 1024);
    h.setJson(&config, "accounting.wal_checkpoint_interval_seconds", 60);
    try h.writeJsonValue(config_path, config);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&passkey, &digest, .{});
    _ = try h.runOk(&.{ helper, "seed-udp-benchmark", database, &std.fmt.bytesToHex(digest, .lower) }, 15_000);

    const p = try h.spawn("tracker", &.{ tracker, "--config", config_path }, .{});
    if (o.pid_file) |path| try h.writeFile(path, h.fmt("{d}\n", .{processNumber(p)}));
    defer if (o.pid_file) |path| h.deleteFile(path) catch {};
    try h.waitUdp(p, port);
    var load: Load = .{
        .port = port,
        .requests = o.peers,
        .swarms = 1,
        .peers = o.peers,
        .window = o.window,
        .url_data = h.fmt("/{s}/announce", .{passkey}),
    };
    _ = try h.runOk(try load.argv(h, loadgen), 45_000);
    var expected: u64 = o.peers;
    try waitDurable(h, p, helper, database, expected);
    load.start = o.peers;
    load.requests = o.requests;
    var samples: [5][]u64 = undefined; // rate, durable, p50, p95, p99
    for (&samples) |*column| column.* = try h.gpa.alloc(u64, o.runs);
    for (0..o.runs) |run| {
        const started = t.nowNs(h.io);
        const output = try h.runOk(try load.argv(h, loadgen), 45_000);
        const row = try t.expectFind(output, "(#/s), p50<=#us p95<=#us p99<=#us");
        expected += o.requests;
        try waitDurable(h, p, helper, database, expected);
        const elapsed: f64 = @floatFromInt(t.nowNs(h.io) - started);
        const durable: u64 = @intFromFloat(@as(f64, @floatFromInt(o.requests)) * std.time.ns_per_s / elapsed);
        for (&samples, [_]u64{ row.int(0), durable, row.int(1), row.int(2), row.int(3) }) |column, value| column[run] = value;
        try print(h, "run {d}: {s}; durable={d}/s\n", .{ run + 1, std.mem.trim(u8, output, " \r\n"), durable });
        load.start += o.requests;
    }
    try stopServer(p, .term);
    const incidents = (try accountingCounts(h, helper, database)).incidents;
    try print(h, "median: accepted={d:.0}/s durable={d:.0}/s p50<={d:.0}us p95<={d:.0}us p99<={d:.0}us\naccounting incidents={d}\n", .{
        median(u64, h, samples[0]), median(u64, h, samples[1]), median(u64, h, samples[2]),
        median(u64, h, samples[3]), median(u64, h, samples[4]), incidents,
    });
    if (incidents != 0) return t.fail("benchmark encountered accounting loss incidents", .{});
}

extern "kernel32" fn GetProcessId(process: std.os.windows.HANDLE) callconv(.winapi) u32;

fn processNumber(p: *t.Process) usize {
    if (comptime t.is_windows) return GetProcessId(p.pid());
    return @intCast(p.pid());
}

// ---------------------------------------------------------------------------
// remote-management.

fn rssMedian(h: *Harness, p: *t.Process) !u64 {
    t.sleepMs(h.io, 250);
    var samples: [5]u64 = undefined;
    for (&samples) |*sample| {
        sample.* = (try p.memoryKib()).rss;
        t.sleepMs(h.io, 50);
    }
    return @intFromFloat(median(u64, h, &samples));
}

/// Remote-management TLS and request latency, and RSS with every
/// connection slot held.
fn remoteManagement(h: *Harness, args: []const []const u8) !void {
    const o = try parse(struct {
        tracker: ?[]const u8 = null,
        requests: usize = 500,
        connections: usize = 32,
    }, args);
    if (o.requests < 50 or o.requests > 100_000) return t.fail("--requests must be between 50 and 100000", .{});
    if (o.connections < 4 or o.connections > 256) return t.fail("--connections must be between 4 and 256", .{});
    h.driver = try executable(h, o.tracker, h.driver);
    var m = try t.Managed.init(h, "benchmark-admin");
    const certificate = h.path("management-chain.pem");
    const private_key = h.path("management-key.pem");
    try h.selfSigned("localhost", "2", certificate, private_key);
    const port = try h.freePort();
    m.set("network.mode", "ipv6_only");
    m.set("network.bind", "::1");
    m.set("network.tracker_tcp_port", m.tracker_port);
    m.set("network.tracker_udp_port", m.tracker_port);
    m.set("network.tcp_workers", 2);
    m.set("admin", .{ .enabled = true, .bind = "::1", .port = m.admin_port });
    m.set("management", .{
        .remote_enabled = true,
        .bind = "::1",
        .port = port,
        .network_mode = "ipv6_only",
        .tcp_backlog = o.connections,
        .workers = 4,
        .max_connections = o.connections,
        .header_timeout_seconds = 10,
        .write_timeout_seconds = 5,
        .requests_per_second = 100_000,
        .burst = 100_000,
        .max_source_prefixes = 64,
        .principal_requests_per_second = 100_000,
        .principal_burst = 100_000,
        .max_principals = 64,
        .tls = .{
            .certificate_chain_file = certificate,
            .private_key_file = private_key,
            .minimum_version = "tls1_2",
            .handshake_timeout_seconds = 5,
            .max_concurrent_handshakes = 4,
        },
    });
    const p = try m.start("management-bench");
    const local = m.api();
    const remote: t.Api = .{ .h = h, .port = port, .token = m.token, .ca = certificate };
    {
        const deadline = t.nowMs(h.io) + 10_000;
        while (true) {
            if (p.exited()) return t.fail("tracker exited during startup: {f}", .{p.term});
            if (h.tlsGet(port, certificate, "/admin/v1/health", null)) |response| {
                if (response.status == 401) break;
            } else |_| {}
            if (t.nowMs(h.io) > deadline) return t.fail("remote management did not become ready", .{});
            t.sleepMs(h.io, 50);
        }
    }
    const request = remote.request("GET", "health", null, null);
    const handshakes = try h.gpa.alloc(u64, o.requests);
    const requests = try h.gpa.alloc(u64, o.requests);
    // Each exchange allocates TLS buffers from a scratch arena, so a long
    // run does not grow this process.
    var scratch = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer scratch.deinit();
    var client = h.*;
    client.gpa = scratch.allocator();
    for (0..20) |_| _ = try timedRequest(&client, port, certificate, request);
    const idle = try rssMedian(h, p);
    for (handshakes, requests) |*handshake, *exchange| {
        _ = scratch.reset(.retain_capacity);
        const sample = try timedRequest(&client, port, certificate, request);
        handshake.* = sample[0];
        exchange.* = sample[1];
    }
    const held = try h.gpa.alloc(*t.TlsSession, o.connections);
    var opened: usize = 0;
    errdefer for (held[0..opened]) |session| session.close();
    for (held) |*session| {
        session.* = try t.TlsSession.open(h, port, certificate, 5000);
        opened += 1;
    }
    const saturated = try rssMedian(h, p);
    const active = try t.expectMetric(try local.get("metrics"), "zopentracker_management_active_connections");
    try t.check(active == o.connections, "management connection capacity was not occupied ({d} of {d})", .{ active, o.connections });

    const handshake_us = summary(h, handshakes);
    const request_us = summary(h, requests);
    try printJson(h, .{
        .authenticated_request_microseconds = request_us,
        .connections = o.connections,
        .requests = o.requests,
        .rss_kib = .{
            .idle_median = idle,
            .saturated_delta = @as(i64, @intCast(saturated)) - @as(i64, @intCast(idle)),
            .saturated_median = saturated,
            .upper_bound_per_connection_bytes = (saturated -| idle) * 1024 / o.connections,
        },
        .tls_handshake_microseconds = handshake_us,
    });
    for (held) |session| session.close();
    opened = 0;
    try t.apiShutdown(local, p, 10_000);
}

const Latency = struct { p50: u64, p95: u64, p99: u64 };

fn summary(h: *Harness, nanoseconds: []const u64) Latency {
    const s = sorted(u64, h, nanoseconds);
    return .{ .p50 = percentile(s, 0.50) / 1000, .p95 = percentile(s, 0.95) / 1000, .p99 = percentile(s, 0.99) / 1000 };
}

fn timedRequest(h: *Harness, port: u16, ca: []const u8, request: []const u8) ![2]u64 {
    const session = try t.TlsSession.open(h, port, ca, 5000);
    defer session.close();
    const started = t.nowNs(h.io);
    const response = try t.Response.parse(try session.exchange(request));
    const elapsed: u64 = @intCast(t.nowNs(h.io) - started);
    if (response.status != 200) return t.fail("authenticated TLS request failed: {d}", .{response.status});
    return .{ session.handshake_ns, elapsed };
}

// ---------------------------------------------------------------------------
// udp-scaling.

/// Pins the calling thread, which the next spawned process inherits; null
/// restores the original mask. Linux only.
const Affinity = struct {
    const linux = std.os.linux;
    const Mask = if (t.is_linux) linux.cpu_set_t else void;
    original: Mask,

    fn init() Affinity {
        if (comptime !t.is_linux) return .{ .original = {} };
        var mask: Mask = @splat(0);
        _ = linux.sched_getaffinity(0, @sizeOf(Mask), &mask);
        return .{ .original = mask };
    }

    fn pin(a: *const Affinity, list: ?[]const u8) !void {
        if (comptime !t.is_linux) {
            if (list != null) return t.fail("CPU pinning is Linux-only", .{});
            return;
        } else {
            const mask = if (list) |text| try parseList(text) else a.original;
            linux.sched_setaffinity(0, &mask) catch |err|
                return t.fail("cannot pin to CPUs {s}: {t}", .{ list orelse "(all)", err });
        }
    }

    /// A taskset-style list such as 0-3,8.
    fn parseList(text: []const u8) !Mask {
        var mask: Mask = @splat(0);
        var ranges = std.mem.splitScalar(u8, text, ',');
        while (ranges.next()) |range| {
            var ends = std.mem.splitScalar(u8, range, '-');
            const first = std.fmt.parseInt(usize, ends.first(), 10) catch return t.fail("invalid CPU list {s}", .{text});
            const last = if (ends.next()) |end| std.fmt.parseInt(usize, end, 10) catch return t.fail("invalid CPU list {s}", .{text}) else first;
            if (last < first or last >= linux.CPU_SETSIZE * 8) return t.fail("invalid CPU list {s}", .{text});
            for (first..last + 1) |cpu| mask[cpu / @bitSizeOf(usize)] |= @as(usize, 1) << @intCast(cpu % @bitSizeOf(usize));
        }
        return mask;
    }
};

/// User plus system CPU time of a process in nanoseconds; null where /proc
/// is missing. Network softirq work is mostly charged elsewhere.
fn processCpuNs(h: *Harness, p: *t.Process) ?u64 {
    if (comptime !t.is_linux) return null;
    var buffer: [1024]u8 = undefined;
    const file = std.Io.Dir.openFileAbsolute(h.io, h.fmt("/proc/{d}/stat", .{p.pid()}), .{}) catch return null;
    defer file.close(h.io);
    const text = buffer[0 .. file.readPositionalAll(h.io, &buffer, 0) catch return null];
    return parseCpuNs(text);
}

/// Fields 14 and 15 (utime, stime) in USER_HZ ticks, which is 100 on every
/// supported architecture. The name in field 2 may contain spaces.
fn parseCpuNs(text: []const u8) ?u64 {
    const name_end = std.mem.findScalarLast(u8, text, ')') orelse return null;
    var fields = std.mem.tokenizeScalar(u8, text[name_end + 1 ..], ' ');
    for (0..11) |_| _ = fields.next() orelse return null;
    const user = std.fmt.parseInt(u64, fields.next() orelse return null, 10) catch return null;
    const system = std.fmt.parseInt(u64, fields.next() orelse return null, 10) catch return null;
    return (user + system) * (std.time.ns_per_s / 100);
}

test "process CPU time parsing" {
    const stat = "42 (a b) c) S 1 2 3 4 5 6 7 8 9 10 150 50 0 0 20 0";
    try std.testing.expectEqual(2 * std.time.ns_per_s, parseCpuNs(stat).?);
}

/// Aggregate UDP announce rate of N load-generator processes against one
/// tracker, with optional CPU pinning and a chosen UDP backend.
fn udpScaling(h: *Harness, args: []const []const u8) !void {
    const o = try parse(struct {
        tracker: ?[]const u8 = null,
        loadgen: ?[]const u8 = null,
        server_cpus: ?[]const u8 = null,
        client_cpus: ?[]const u8 = null,
        clients: usize = 8,
        workers: usize = 4,
        /// Announces per client process.
        requests: usize = 200_000,
        /// Announces in flight per socket.
        window: usize = 16,
        /// Sockets per client process, each its own flow.
        sockets: usize = 1,
        /// Every socket gets its own IPv4 loopback source 127.a.b.c and the
        /// tracker runs dual-stack on [::]; otherwise all come from ::1.
        sources: bool = false,
        mode: ?[]const u8 = null,
        backend: ?[]const u8 = null,
        batch: ?[]const u8 = null,
        runs: usize = 1,
        /// Copies the tracker log here.
        keep_log: ?[]const u8 = null,
    }, args);
    try requirePositive(o, &.{ "clients", "workers", "requests", "window", "sockets", "runs" });
    const tracker = try executable(h, o.tracker, h.driver);
    const loadgen = try executable(h, o.loadgen, h.loadgen);
    const affinity: Affinity = .init();
    defer affinity.pin(null) catch {};
    const totals = try h.gpa.alloc(u64, o.runs);
    var ready_line: []const u8 = "";
    for (totals, 0..) |*total, run| {
        const port = try h.freePort();
        const data = h.path(h.fmt("data-{d}", .{run}));
        const config_path = h.fmt("{s}/zopentracker.json", .{data});
        _ = try h.runOk(&.{ tracker, "init", "--data-dir", data, "--admin-name", "bench", "--plaintext" }, 15_000);
        var config = try h.loadJson(config_path);
        h.setJson(&config, "network.mode", if (o.sources) "dual_stack" else "ipv6_only");
        h.setJson(&config, "network.bind", if (o.sources) "::" else "::1");
        h.setJson(&config, "network.tracker_tcp_port", port);
        h.setJson(&config, "network.tracker_udp_port", port);
        h.setJson(&config, "network.tcp_workers", 1);
        h.setJson(&config, "udp.workers", o.workers);
        h.setJson(&config, "udp.receive_buffer_bytes", 4 * 1024 * 1024);
        h.setJson(&config, "udp.send_buffer_bytes", 4 * 1024 * 1024);
        if (o.mode) |mode| h.setJson(&config, "udp.socket_mode", mode);
        if (o.backend) |backend| h.setJson(&config, "udp.io_backend", backend);
        if (o.batch) |batch| h.setJson(&config, "udp.receive_batch_size", std.fmt.parseInt(u32, batch, 10) catch return t.fail("invalid --batch value {s}", .{batch}));
        h.setJson(&config, "admin", .{ .enabled = false });
        h.setJson(&config, "rate_limits", .{ .enabled = false });
        h.setJson(&config, "tracker", .{
            .shards = 64,
            .max_swarms = 10_000,
            .max_peers = 4_000_000,
            .max_peers_per_swarm = 4000,
            .max_numwant = 50,
            .auto_register_public = true,
        });
        try h.writeJsonValue(config_path, config);
        try affinity.pin(o.server_cpus);
        const p = try h.spawn("tracker", &.{ tracker, "--config", config_path }, .{});
        try affinity.pin(null);
        try h.waitUdp(p, port);
        const cpu_before = processCpuNs(h, p);
        const clients = try h.gpa.alloc(*t.Process, o.clients);
        try affinity.pin(o.client_cpus);
        for (clients, 0..) |*client, index| {
            const load: Load = .{
                .port = port,
                .requests = o.requests,
                .swarms = 2048,
                .peers = 32_768,
                .start = index * o.requests,
                .window = o.window,
                .sockets = o.sockets,
                .source = if (o.sources) index * o.sockets else null,
            };
            client.* = try h.spawn("loadgen", try load.argv(h, loadgen), .{});
        }
        try affinity.pin(null);
        total.* = 0;
        for (clients) |client| total.* += try finishLoad(client, 120_000);
        const cpu_after = processCpuNs(h, p);
        try stopServer(p, .term);
        const log = p.log();
        if (o.keep_log) |path| try h.writeFile(path, log);
        if (std.mem.find(u8, log, "UDP tracker ready")) |at| {
            const rest = log[at..];
            ready_line = rest[0 .. std.mem.findAny(u8, rest, "\"\n") orelse rest.len];
        }
        if (cpu_before != null and cpu_after != null)
            try print(h, "{d} announces/s, {d} ns server CPU per announce\n", .{ total.*, (cpu_after.? - cpu_before.?) / (o.clients * o.requests) })
        else
            try print(h, "{d} announces/s\n", .{total.*});
    }
    if (o.runs > 1) {
        const ordered = sorted(u64, h, totals);
        try print(h, "median {d:.0}/s (min {d}, max {d})\n", .{ median(u64, h, totals), ordered[0], ordered[ordered.len - 1] });
    }
    try print(h, "{s}\n", .{ready_line});
}

test "wrk output parsing" {
    const sample = try parseWrk(
        \\  Latency Distribution
        \\     50%  153.00us
        \\     99%    1.25ms
        \\  1000 requests in 5.00s, 1MB read
        \\Requests/sec:  83121.52
    );
    try std.testing.expectEqual(1250, sample.p99_us);
    try std.testing.expectEqual(83121.52, sample.rate);
}
