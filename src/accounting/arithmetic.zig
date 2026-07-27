const std = @import("std");

pub const basis_point_scale: u32 = 10_000;
pub const maximum_multiplier_basis_points: u32 = 1_000_000;

/// Applies a policy multiplier without floating point. The division rounds
/// down deliberately: accounting never grants a fractional byte.
pub fn applyBasisPoints(value: u64, basis_points: u32) !u64 {
    if (basis_points > maximum_multiplier_basis_points)
        return error.MultiplierOutOfRange;
    const product = @as(u128, value) * @as(u128, basis_points);
    const adjusted = product / basis_point_scale;
    if (adjusted > std.math.maxInt(u64))
        return error.AccountingOverflow;
    return @intCast(adjusted);
}

/// Compares numerator/denominator to a basis-point threshold exactly. A zero
/// denominator is the tracker's "unlimited" ratio and always satisfies a
/// finite policy, including when the numerator is also zero.
pub fn meetsRatio(
    numerator: u64,
    denominator: u64,
    minimum_basis_points: u32,
) bool {
    if (denominator == 0) return true;
    return @as(u128, numerator) * basis_point_scale >=
        @as(u128, denominator) * @as(u128, minimum_basis_points);
}

test "basis-point arithmetic is exact, bounded, and rounds down" {
    try std.testing.expectEqual(
        @as(u64, 0),
        try applyBasisPoints(9999, 0),
    );
    try std.testing.expectEqual(
        @as(u64, 1),
        try applyBasisPoints(3, 5000),
    );
    try std.testing.expectEqual(
        @as(u64, 2 * std.math.maxInt(u64) / 100),
        try applyBasisPoints(std.math.maxInt(u64), 200),
    );
    try std.testing.expectError(
        error.MultiplierOutOfRange,
        applyBasisPoints(1, maximum_multiplier_basis_points + 1),
    );
    try std.testing.expectError(
        error.AccountingOverflow,
        applyBasisPoints(std.math.maxInt(u64), maximum_multiplier_basis_points),
    );
}

test "ratio comparison uses exact rational boundaries" {
    try std.testing.expect(meetsRatio(0, 0, std.math.maxInt(u32)));
    try std.testing.expect(meetsRatio(1, 3, 3333));
    try std.testing.expect(!meetsRatio(1, 3, 3334));
    try std.testing.expect(meetsRatio(
        std.math.maxInt(u64),
        std.math.maxInt(u64),
        10_000,
    ));
    try std.testing.expect(!meetsRatio(
        std.math.maxInt(u64) - 1,
        std.math.maxInt(u64),
        10_000,
    ));
}
