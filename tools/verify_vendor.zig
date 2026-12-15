//! Verifies (or installs) vendor/ byte for byte against the pinned upstream
//! archives, offline:
//!
//!   zig build verify-vendor -- ARCHIVE_DIR [--install] [--only PACKAGE]...
//!
//! Each archive's SHA-256 is checked before it is parsed. --install creates
//! the pinned directories and refuses to replace existing ones. --only
//! limits the run to the named vendor directories. Pins match
//! .github/scripts/fetch-vendor-archives.sh, THIRD_PARTY_NOTICES.md and
//! docs/storage.md.
const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;

const Package = struct {
    /// Directory under vendor/ and the archive's top-level directory.
    name: []const u8,
    archive: []const u8,
    sha256: *const [64]u8,
    format: enum { gzip, bzip2, xz },
    included: *const fn (name: []const u8) bool,
    /// Exact member count when the whole list is fixed.
    member_count: ?usize = null,
};

const packages = [_]Package{
    .{
        // Tag archive of the amalgamated libmdbx release, from
        // https://github.com/Mithril-mine/libmdbx/archive/refs/tags/v0.14.4.tar.gz
        // (mirror of https://sourcecraft.dev/dqdkfa/libmdbx); see docs/storage.md.
        .name = "libmdbx-0.14.4",
        .archive = "libmdbx-v0.14.4.tar.gz",
        .sha256 = "fb53f23ae6d9ed219b09792b1687b2f48598b95cfd12afb437d9d5e953052c21",
        .format = .gzip,
        .included = libmdbxSource,
        .member_count = libmdbx_files.len,
    },
    .{
        .name = "mbedtls-4.3.0",
        .archive = "mbedtls-4.3.0.tar.bz2",
        .sha256 = "1c87cba094cb40f097ebe0eba440a74939b71dab4e1d0d566bc90749ff381d18",
        .format = .bzip2,
        .included = mbedtlsSource,
    },
    .{
        .name = "nghttp3-1.19.0",
        .archive = "nghttp3-1.19.0.tar.xz",
        .sha256 = "228e17f5cc3d4de7bfced9912bd09de30e7f45741cc47503cf88d3fa9209e155",
        .format = .xz,
        .included = nghttp3Source,
    },
};

const libmdbx_files = [_][]const u8{
    "mdbx.c", "mdbx.h", "mdbx-internals.h", "LICENSE", "NOTICE", "COPYRIGHT", "VERSION.json",
};
/// VERSION.json must name the reviewed upstream commit.
const libmdbx_commit = "716ce9d5ae5458fa1de44097dc6e8f80ed1e4809";

fn eql(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

fn startsWithAny(name: []const u8, prefixes: []const []const u8) bool {
    for (prefixes) |prefix| if (std.mem.startsWith(u8, name, prefix)) return true;
    return false;
}

fn isC(name: []const u8) bool {
    return std.mem.endsWith(u8, name, ".c") or std.mem.endsWith(u8, name, ".h");
}

fn libmdbxSource(name: []const u8) bool {
    for (libmdbx_files) |file| if (eql(file, name)) return true;
    return false;
}

fn mbedtlsSource(name: []const u8) bool {
    if (eql(name, "LICENSE") or eql(name, "tf-psa-crypto/LICENSE")) return true;
    if (!isC(name)) return false;
    if (startsWithAny(name, &.{ "include/", "library/", "tf-psa-crypto/drivers/pqcp/include/" })) return true;
    if (std.mem.find(u8, name, "/pqcp/") != null) return false;
    return startsWithAny(name, &.{
        "tf-psa-crypto/include/",  "tf-psa-crypto/core/",      "tf-psa-crypto/dispatch/", "tf-psa-crypto/extras/",
        "tf-psa-crypto/platform/", "tf-psa-crypto/utilities/", "tf-psa-crypto/drivers/",
    });
}

/// The library sources, public headers and both licence files.
fn nghttp3Source(name: []const u8) bool {
    if (eql(name, "COPYING") or eql(name, "lib/sfparse/COPYING")) return true;
    return std.mem.startsWith(u8, name, "lib/") and isC(name);
}

fn fatal(comptime format: []const u8, args: anytype) noreturn {
    std.debug.print("verify-vendor: " ++ format ++ "\n", args);
    std.process.exit(1);
}

const Sources = std.StringArrayHashMapUnmanaged([]const u8);

pub fn main(init: std.process.Init) !void {
    const gpa = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(gpa);
    var vendor_path: []const u8 = "vendor";
    var archives_path: ?[]const u8 = null;
    var install = false;
    var only: std.ArrayList([]const u8) = .empty;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (eql(arg, "--install")) {
            install = true;
        } else if (eql(arg, "--vendor") or eql(arg, "--only")) {
            i += 1;
            if (i == args.len) fatal("{s} needs a value", .{arg});
            if (eql(arg, "--vendor")) vendor_path = args[i] else try only.append(gpa, args[i]);
        } else if (archives_path == null and !std.mem.startsWith(u8, arg, "-")) {
            archives_path = arg;
        } else fatal("unexpected argument {s}", .{arg});
    }
    const archives = archives_path orelse
        fatal("usage: zig build verify-vendor -- ARCHIVE_DIR [--install] [--only PACKAGE]...", .{});
    for (only.items) |name| {
        for (packages) |package| {
            if (eql(package.name, name)) break;
        } else fatal("unknown package {s}", .{name});
    }
    var selected: std.ArrayList(Package) = .empty;
    for (packages) |package| {
        const wanted = only.items.len == 0 or for (only.items) |name| {
            if (eql(name, package.name)) break true;
        } else false;
        if (wanted) try selected.append(gpa, package);
    }

    var vendor = try Io.Dir.cwd().openDir(io, vendor_path, .{});
    defer vendor.close(io);
    // Check every digest, and refuse every existing destination, before
    // parsing an archive or writing a file.
    const compressed = try gpa.alloc([]u8, selected.items.len);
    for (selected.items, compressed) |package, *bytes| {
        const path = try std.fs.path.join(gpa, &.{ archives, package.archive });
        bytes.* = Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(256 << 20)) catch |err|
            fatal("cannot read {s}: {t}", .{ path, err });
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(bytes.*, &digest, .{});
        if (!eql(&std.fmt.bytesToHex(digest, .lower), package.sha256)) fatal("unexpected archive digest for {s}", .{path});
        if (install) {
            if (vendor.access(io, package.name, .{})) |_|
                fatal("refusing to replace existing vendor/{s}", .{package.name})
            else |err| if (err != error.FileNotFound) return err;
        }
    }
    for (selected.items, compressed) |package, bytes| {
        const tar = try decompress(gpa, package, bytes);
        const sources = try readTar(gpa, package, tar);
        if (eql(package.name, "libmdbx-0.14.4")) try checkLibmdbxCommit(gpa, sources);
        if (install) try installTree(io, vendor, package, sources);
        try verifyTree(gpa, io, vendor, package, sources);
        std.debug.print("{s} verified {d} files\n", .{ package.name, sources.count() });
    }
}

fn decompress(gpa: Allocator, package: Package, bytes: []const u8) ![]const u8 {
    const limit: Io.Limit = .limited(1 << 30);
    var input: Io.Reader = .fixed(bytes);
    switch (package.format) {
        .gzip => {
            const window = try gpa.alloc(u8, std.compress.flate.max_window_len);
            var stream: std.compress.flate.Decompress = .init(&input, .gzip, window);
            return stream.reader.allocRemaining(gpa, limit);
        },
        .xz => {
            var stream = try std.compress.xz.Decompress.init(&input, gpa, &.{});
            return stream.reader.allocRemaining(gpa, limit);
        },
        .bzip2 => return bzip2(gpa, bytes),
    }
}

fn readTar(gpa: Allocator, package: Package, tar: []const u8) !Sources {
    var sources: Sources = .empty;
    var reader: Io.Reader = .fixed(tar);
    var name_buffer: [std.fs.max_path_bytes]u8 = undefined;
    var link_buffer: [std.fs.max_path_bytes]u8 = undefined;
    var iterator: std.tar.Iterator = .init(&reader, .{ .file_name_buffer = &name_buffer, .link_name_buffer = &link_buffer });
    while (try iterator.next()) |file| {
        if (file.kind != .file) continue;
        if (!std.mem.startsWith(u8, file.name, package.name) or file.name.len <= package.name.len or
            file.name[package.name.len] != '/') continue;
        const name = file.name[package.name.len + 1 ..];
        if (!package.included(name)) continue;
        try checkMemberName(name);
        const entry = try sources.getOrPut(gpa, try gpa.dupe(u8, name));
        if (entry.found_existing) fatal("{s} contains {s} twice", .{ package.archive, name });
        var data: Io.Writer.Allocating = try .initCapacity(gpa, @intCast(file.size));
        try iterator.streamRemaining(file, &data.writer);
        entry.value_ptr.* = data.written();
    }
    if (sources.count() == 0) fatal("{s} has no expected sources", .{package.archive});
    if (package.member_count) |count| if (sources.count() != count)
        fatal("{s} has {d} of {d} expected files", .{ package.archive, sources.count(), count });
    return sources;
}

fn checkMemberName(name: []const u8) !void {
    if (name.len == 0 or name[0] == '/' or std.mem.findScalar(u8, name, '\\') != null or
        std.mem.findScalar(u8, name, ':') != null) fatal("invalid member {s}", .{name});
    var parts = std.mem.splitScalar(u8, name, '/');
    while (parts.next()) |part| {
        if (part.len == 0 or eql(part, ".") or eql(part, "..")) fatal("invalid member {s}", .{name});
    }
}

fn checkLibmdbxCommit(gpa: Allocator, sources: Sources) !void {
    const Version = struct { git_commit: []const u8 };
    const version = try std.json.parseFromSliceLeaky(Version, gpa, sources.get("VERSION.json").?, .{ .ignore_unknown_fields = true });
    if (!eql(version.git_commit, libmdbx_commit)) fatal("libmdbx VERSION.json names an unreviewed commit", .{});
}

fn installTree(io: Io, vendor: Io.Dir, package: Package, sources: Sources) !void {
    try vendor.createDir(io, package.name, .default_dir);
    var root = try vendor.openDir(io, package.name, .{});
    defer root.close(io);
    for (sources.keys(), sources.values()) |name, data| {
        if (std.fs.path.dirnamePosix(name)) |parent| try root.createDirPath(io, parent);
        try root.writeFile(io, .{ .sub_path = name, .data = data, .flags = .{ .exclusive = true } });
    }
}

/// Every source is present as a regular file with identical bytes, and the
/// directory holds nothing else.
fn verifyTree(gpa: Allocator, io: Io, vendor: Io.Dir, package: Package, sources: Sources) !void {
    var root = vendor.openDir(io, package.name, .{ .iterate = true, .follow_symlinks = false }) catch |err|
        fatal("cannot open vendor/{s}: {t}", .{ package.name, err });
    defer root.close(io);
    var found: usize = 0;
    var problems: usize = 0;
    var walker = try root.walk(gpa);
    defer walker.deinit();
    while (try walker.next(io)) |entry| {
        if (entry.kind == .directory) continue;
        const name = try gpa.dupe(u8, entry.path);
        std.mem.replaceScalar(u8, name, std.fs.path.sep, '/');
        const data = sources.get(name) orelse {
            std.debug.print("verify-vendor: unexpected vendor/{s}/{s}\n", .{ package.name, name });
            problems += 1;
            continue;
        };
        found += 1;
        const same = entry.kind == .file and
            eql(try root.readFileAlloc(io, entry.path, gpa, .limited(64 << 20)), data);
        if (!same) {
            std.debug.print("verify-vendor: modified vendor/{s}/{s}\n", .{ package.name, name });
            problems += 1;
        }
    }
    if (found != sources.count()) for (sources.keys()) |name| {
        root.access(io, name, .{}) catch {
            std.debug.print("verify-vendor: missing vendor/{s}/{s}\n", .{ package.name, name });
            problems += 1;
        };
    };
    if (problems != 0 or found != sources.count()) fatal("vendor/{s} does not match {s}", .{ package.name, package.archive });
}

// ---------------------------------------------------------------------------
// bzip2 decompression: std.compress has no bzip2.

const Bits = struct {
    data: []const u8,
    position: usize = 0,

    fn take(bits: *Bits, count: u6) !u32 {
        var value: u32 = 0;
        for (0..count) |_| {
            if (bits.position / 8 >= bits.data.len) return error.EndOfStream;
            const byte = bits.data[bits.position / 8];
            value = (value << 1) | ((byte >> @intCast(7 - bits.position % 8)) & 1);
            bits.position += 1;
        }
        return value;
    }
};

const bzip2_crc_table = blk: {
    @setEvalBranchQuota(10_000);
    var table: [256]u32 = undefined;
    for (&table, 0..) |*slot, index| {
        var c: u32 = @as(u32, index) << 24;
        for (0..8) |_| c = if (c & 0x8000_0000 != 0) (c << 1) ^ 0x04c1_1db7 else c << 1;
        slot.* = c;
    }
    break :blk table;
};

const Huffman = struct {
    limit: [21]i32 = @splat(-1),
    base: [21]i32 = @splat(0),
    symbols: [258]u16 = undefined,

    fn init(lengths: []const u8) Huffman {
        var h: Huffman = .{};
        var code: i32 = 0;
        var filled: usize = 0;
        for (1..21) |length| {
            h.base[length] = @as(i32, @intCast(filled)) - code;
            for (lengths, 0..) |l, symbol| if (l == length) {
                h.symbols[filled] = @intCast(symbol);
                filled += 1;
                code += 1;
            };
            h.limit[length] = code - 1;
            code <<= 1;
        }
        return h;
    }

    fn decode(h: *const Huffman, bits: *Bits, symbol_count: usize) !u16 {
        var code: i32 = 0;
        for (1..21) |length| {
            code = (code << 1) | @as(i32, @intCast(try bits.take(1)));
            if (code <= h.limit[length]) {
                const index = code + h.base[length];
                if (index < 0 or index >= symbol_count) return error.CorruptBzip2;
                return h.symbols[@intCast(index)];
            }
        }
        return error.CorruptBzip2;
    }
};

fn bzip2(gpa: Allocator, data: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    var bits: Bits = .{ .data = data };
    while (bits.position / 8 < data.len) { // concatenated streams
        if (try bits.take(24) != 0x425a68) return error.NotBzip2; // "BZh"
        const level = try bits.take(8);
        if (level < '1' or level > '9') return error.NotBzip2;
        const block_size: usize = (level - '0') * 100_000;
        const block = try gpa.alloc(u32, block_size);
        defer gpa.free(block);
        var combined: u32 = 0;
        while (true) {
            const high = try bits.take(24);
            const low = try bits.take(24);
            const stored_crc = try bits.take(32);
            if (high == 0x177245 and low == 0x385090) {
                if (stored_crc != combined) return error.CorruptBzip2;
                bits.position = std.mem.alignForward(usize, bits.position, 8);
                break;
            }
            if (high != 0x314159 or low != 0x265359) return error.CorruptBzip2;
            const start = out.items.len;
            try bzip2Block(gpa, &bits, block, &out);
            var crc: u32 = 0xffff_ffff;
            for (out.items[start..]) |byte| crc = (crc << 8) ^ bzip2_crc_table[@as(u8, @truncate(crc >> 24)) ^ byte];
            crc = ~crc;
            if (crc != stored_crc) return error.CorruptBzip2;
            combined = std.math.rotl(u32, combined, 1) ^ crc;
        }
    }
    return out.items;
}

fn bzip2Block(gpa: Allocator, bits: *Bits, block: []u32, out: *std.ArrayList(u8)) !void {
    if (try bits.take(1) != 0) return error.UnsupportedBzip2Randomised;
    const origin = try bits.take(24);
    // Symbol map.
    var used: [256]u8 = undefined;
    var used_count: usize = 0;
    const groups_used = try bits.take(16);
    for (0..16) |group| {
        if ((groups_used >> @intCast(15 - group)) & 1 == 0) continue;
        const members = try bits.take(16);
        for (0..16) |member| if ((members >> @intCast(15 - member)) & 1 != 0) {
            used[used_count] = @intCast(group * 16 + member);
            used_count += 1;
        };
    }
    if (used_count == 0) return error.CorruptBzip2;
    const symbol_count = used_count + 2;
    const tree_count = try bits.take(3);
    const selector_count = try bits.take(15);
    if (tree_count < 2 or tree_count > 6 or selector_count == 0) return error.CorruptBzip2;
    // Move-to-front coded selectors.
    const selectors = try gpa.alloc(u8, selector_count);
    defer gpa.free(selectors);
    var order = [6]u8{ 0, 1, 2, 3, 4, 5 };
    for (selectors) |*selector| {
        var j: usize = 0;
        while (try bits.take(1) == 1) {
            j += 1;
            if (j >= tree_count) return error.CorruptBzip2;
        }
        selector.* = moveToFront(&order, j);
    }
    // Delta coded Huffman lengths.
    var trees: [6]Huffman = undefined;
    for (trees[0..tree_count]) |*tree| {
        var lengths: [258]u8 = undefined;
        var length = try bits.take(5);
        for (lengths[0..symbol_count]) |*slot| {
            while (true) {
                if (length < 1 or length > 20) return error.CorruptBzip2;
                if (try bits.take(1) == 0) break;
                if (try bits.take(1) == 0) length += 1 else length -= 1;
            }
            slot.* = @intCast(length);
        }
        tree.* = .init(lengths[0..symbol_count]);
    }
    // Run-length and move-to-front coded symbols.
    var counts: [256]u32 = @splat(0);
    var length: usize = 0;
    var run: usize = 0;
    var run_bit: usize = 1;
    var decoded: usize = 0;
    while (true) : (decoded += 1) {
        if (decoded / 50 >= selectors.len) return error.CorruptBzip2;
        const symbol = try trees[selectors[decoded / 50]].decode(bits, symbol_count);
        if (symbol < 2) { // RUNA, RUNB
            if (run_bit > block.len) return error.CorruptBzip2;
            run += run_bit << @intCast(symbol);
            run_bit <<= 1;
            continue;
        }
        if (run != 0) {
            if (run > block.len - length) return error.CorruptBzip2;
            @memset(block[length..][0..run], used[0]);
            counts[used[0]] += @intCast(run);
            length += run;
            run = 0;
            run_bit = 1;
        }
        if (symbol == symbol_count - 1) break; // end of block
        if (length == block.len) return error.CorruptBzip2;
        const byte = moveToFront(used[0..used_count], symbol - 1);
        block[length] = byte;
        counts[byte] += 1;
        length += 1;
    }
    if (origin >= length) return error.CorruptBzip2;
    // Inverse Burrows-Wheeler transform: low 8 bits hold the byte, the
    // upper 24 the successor.
    var sum: u32 = 0;
    for (&counts) |*count| {
        const n = count.*;
        count.* = sum;
        sum += n;
    }
    for (0..length) |index| {
        const byte: u8 = @truncate(block[index]);
        block[counts[byte]] |= @as(u32, @intCast(index)) << 8;
        counts[byte] += 1;
    }
    // Undo the initial run-length coding (four equal bytes, then a count).
    var next = block[origin] >> 8;
    var repeats: usize = 0;
    var previous: ?u8 = null;
    for (0..length) |_| {
        const entry = block[next];
        next = entry >> 8;
        const byte: u8 = @truncate(entry);
        if (repeats == 4) {
            try out.appendNTimes(gpa, previous.?, byte);
            repeats = 0;
            previous = null;
            continue;
        }
        repeats = if (previous == byte) repeats + 1 else 1;
        previous = byte;
        try out.append(gpa, byte);
    }
}

fn moveToFront(list: []u8, index: usize) u8 {
    const value = list[index];
    std.mem.copyBackwards(u8, list[1 .. index + 1], list[0..index]);
    list[0] = value;
    return value;
}

test bzip2 {
    // printf 'aaaaaaaabbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbabcabcabc' | bzip2
    const compressed = [_]u8{ 0x42, 0x5a, 0x68, 0x39, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0xe4, 0x5b, 0xb2, 0xc4, 0x00, 0x00, 0x02, 0xd1, 0x00, 0x04, 0x00, 0x04, 0x00, 0x38, 0x00, 0x20, 0x00, 0x30, 0xcd, 0x01, 0x1e, 0xa6, 0x69, 0x2f, 0x88, 0xd1, 0x48, 0x61, 0x77, 0x24, 0x53, 0x85, 0x09, 0x0e, 0x45, 0xbb, 0x2c, 0x40 };
    const plain = "a" ++ "aaaaaaa" ++ "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" ++ "abcabcabc";
    const gpa = std.testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    try std.testing.expectEqualStrings(plain, try bzip2(arena.allocator(), &compressed));
    var corrupt = compressed;
    corrupt[10] ^= 1; // block CRC
    try std.testing.expectError(error.CorruptBzip2, bzip2(arena.allocator(), &corrupt));
}

test "member rules" {
    try std.testing.expect(mbedtlsSource("library/ssl_tls.c"));
    try std.testing.expect(mbedtlsSource("tf-psa-crypto/drivers/pqcp/include/a.h"));
    try std.testing.expect(!mbedtlsSource("tf-psa-crypto/drivers/pqcp/src/a.c"));
    try std.testing.expect(!mbedtlsSource("library/CMakeLists.txt"));
    try std.testing.expect(nghttp3Source("lib/sfparse/sfparse.c"));
    try std.testing.expect(!nghttp3Source("tests/main.c"));
}
