const std = @import("std");

/// Parses a non-negative decimal multiplier into integer basis points.
/// Four fractional digits are retained exactly; floating point is never used.
pub fn parseMultiplierBasisPoints(value: []const u8) !u32 {
    if (value.len == 0) return error.InvalidMultiplier;
    const separator = std.mem.indexOfScalar(u8, value, '.');
    const whole_text = if (separator) |index| value[0..index] else value;
    const fraction_text = if (separator) |index| value[index + 1 ..] else "";
    if (whole_text.len == 0) return error.InvalidMultiplier;
    if (separator != null and
        (fraction_text.len == 0 or fraction_text.len > 4))
        return error.InvalidMultiplier;
    if (separator) |index| {
        if (std.mem.indexOfScalar(u8, value[index + 1 ..], '.') != null)
            return error.InvalidMultiplier;
    }
    for (whole_text) |byte| {
        if (byte < '0' or byte > '9') return error.InvalidMultiplier;
    }
    for (fraction_text) |byte| {
        if (byte < '0' or byte > '9') return error.InvalidMultiplier;
    }
    const whole = std.fmt.parseInt(u32, whole_text, 10) catch
        return error.InvalidMultiplier;
    if (whole > 100) return error.InvalidMultiplier;
    var fraction: u32 = 0;
    if (fraction_text.len != 0) {
        fraction = std.fmt.parseInt(u32, fraction_text, 10) catch
            return error.InvalidMultiplier;
        var padding = fraction_text.len;
        while (padding < 4) : (padding += 1) fraction *= 10;
    }
    const result = whole * 10_000 + fraction;
    if (result > 1_000_000) return error.InvalidMultiplier;
    return result;
}

pub fn parseDurationSeconds(value: []const u8) !u64 {
    if (value.len < 2) return error.InvalidDuration;
    const unit = value[value.len - 1];
    const multiplier: u64 = switch (unit) {
        's' => 1,
        'm' => 60,
        'h' => 60 * 60,
        'd' => 24 * 60 * 60,
        'w' => 7 * 24 * 60 * 60,
        else => return error.InvalidDuration,
    };
    const number = value[0 .. value.len - 1];
    if (number.len == 0) return error.InvalidDuration;
    for (number) |byte| {
        if (byte < '0' or byte > '9') return error.InvalidDuration;
    }
    const amount = std.fmt.parseInt(u64, number, 10) catch
        return error.InvalidDuration;
    return std.math.mul(u64, amount, multiplier) catch
        return error.InvalidDuration;
}

/// Parses user-facing bonus points into integer micropoints.
/// One point is 1,000,000 micropoints and at most six fractional digits are
/// accepted, so management commands never depend on floating-point rounding.
pub fn parseBonusMicropoints(value: []const u8) !i64 {
    if (value.len == 0) return error.InvalidBonusPoints;
    const separator = std.mem.indexOfScalar(u8, value, '.');
    const whole_text = if (separator) |index| value[0..index] else value;
    const fraction_text = if (separator) |index| value[index + 1 ..] else "";
    if (whole_text.len == 0) return error.InvalidBonusPoints;
    if (separator != null and
        (fraction_text.len == 0 or fraction_text.len > 6))
        return error.InvalidBonusPoints;
    if (separator) |index| {
        if (std.mem.indexOfScalar(u8, value[index + 1 ..], '.') != null)
            return error.InvalidBonusPoints;
    }
    for (whole_text) |byte| {
        if (byte < '0' or byte > '9') return error.InvalidBonusPoints;
    }
    for (fraction_text) |byte| {
        if (byte < '0' or byte > '9') return error.InvalidBonusPoints;
    }
    const whole = std.fmt.parseInt(i64, whole_text, 10) catch
        return error.InvalidBonusPoints;
    const scaled = std.math.mul(i64, whole, 1_000_000) catch
        return error.InvalidBonusPoints;
    var fraction: i64 = 0;
    if (fraction_text.len != 0) {
        fraction = std.fmt.parseInt(i64, fraction_text, 10) catch
            return error.InvalidBonusPoints;
        var padding = fraction_text.len;
        while (padding < 6) : (padding += 1) fraction *= 10;
    }
    return std.math.add(i64, scaled, fraction) catch
        return error.InvalidBonusPoints;
}

test "multiplier factors convert exactly to bounded basis points" {
    try std.testing.expectEqual(
        @as(u32, 0),
        try parseMultiplierBasisPoints("0"),
    );
    try std.testing.expectEqual(
        @as(u32, 10_000),
        try parseMultiplierBasisPoints("1"),
    );
    try std.testing.expectEqual(
        @as(u32, 15_000),
        try parseMultiplierBasisPoints("1.5"),
    );
    try std.testing.expectEqual(
        @as(u32, 12_345),
        try parseMultiplierBasisPoints("1.2345"),
    );
    try std.testing.expectEqual(
        @as(u32, 1_000_000),
        try parseMultiplierBasisPoints("100.0000"),
    );
    for ([_][]const u8{
        "",
        ".5",
        "1.",
        "-1",
        "1.00001",
        "100.0001",
        "101",
        "1e2",
        "1.2.3",
    }) |invalid| {
        try std.testing.expectError(
            error.InvalidMultiplier,
            parseMultiplierBasisPoints(invalid),
        );
    }
}

test "management durations require explicit bounded units" {
    try std.testing.expectEqual(
        @as(u64, 90 * 60),
        try parseDurationSeconds("90m"),
    );
    try std.testing.expectEqual(
        @as(u64, 14 * 24 * 60 * 60),
        try parseDurationSeconds("14d"),
    );
    try std.testing.expectEqual(
        @as(u64, 0),
        try parseDurationSeconds("0s"),
    );
    for ([_][]const u8{ "", "1", "-1h", "1.5h", "1y", "h" }) |invalid| {
        try std.testing.expectError(
            error.InvalidDuration,
            parseDurationSeconds(invalid),
        );
    }
}

test "bonus points convert exactly to integer micropoints" {
    try std.testing.expectEqual(@as(i64, 1_000_000), try parseBonusMicropoints("1"));
    try std.testing.expectEqual(@as(i64, 1_500_000), try parseBonusMicropoints("1.5"));
    try std.testing.expectEqual(@as(i64, 1), try parseBonusMicropoints("0.000001"));
    try std.testing.expectEqual(@as(i64, 0), try parseBonusMicropoints("0"));
    for ([_][]const u8{
        "",
        ".5",
        "1.",
        "-1",
        "1.0000001",
        "1e3",
        "1.2.3",
    }) |invalid| {
        try std.testing.expectError(
            error.InvalidBonusPoints,
            parseBonusMicropoints(invalid),
        );
    }
}
