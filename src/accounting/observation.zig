const std = @import("std");
const types = @import("../types.zig");
const store = @import("../core/store.zig");
const session_set = @import("../core/session_set.zig");

const SipHash = std.crypto.auth.siphash.SipHash128(2, 4);

pub const ObservationId = [16]u8;
pub const Fingerprint = [16]u8;

pub const ClientClassification = enum(u8) {
    none,
    allowed,
    warned,
};

pub const DirectEvidence = enum(u4) {
    none,
    principal_session_limit,
    principal_leech_torrent_limit,
    principal_seed_torrent_limit,
    principal_torrent_session_limit,
    principal_source_prefix_limit,
    principal_rate_limit,
    principal_minimum_interval,
    invalid_completion,
};

pub const Flags = packed struct(u8) {
    direct_evidence: DirectEvidence = .none,
    completion_transition: bool = false,
    inserted_session: bool = false,
    removed_session: bool = false,
    hold_credit: bool = false,
};

/// A pointer-free, fixed-size handoff from an announce worker to the
/// accounting reducer. It deliberately contains cumulative client counters.
/// Raw source addresses and peer IDs never cross this boundary.
pub const Observation = struct {
    observation_id: ObservationId,
    session_tag: session_set.SessionTag,
    info_hash: types.InfoHash,
    peer_fingerprint: Fingerprint,
    source_fingerprint: Fingerprint,
    session_sequence: u64,
    session_incarnation: u64,
    principal_id: u64,
    credential_id: u64,
    torrent_id: u64,
    uploaded: u64,
    downloaded: u64,
    left: u64,
    observed_monotonic_seconds: u64,
    observed_wall_seconds: i64,
    policy_generation: u64,
    announce_key: u32,
    upload_multiplier_bp: u32,
    download_multiplier_bp: u32,
    event: types.Event,
    source_family: types.AddressFamily,
    source_scope: types.AddressScope,
    client_classification: ClientClassification,
    flags: Flags = .{},

    pub const Input = struct {
        observation_id: ObservationId,
        transition: store.AnnounceTransition,
        request: types.AnnounceRequest,
        credential_id: u64,
        torrent_id: u64,
        observed_wall_seconds: i64,
        policy_generation: u64,
        upload_multiplier_bp: u32,
        download_multiplier_bp: u32,
        client_classification: ClientClassification = .none,
        hold_credit: bool = false,
        fingerprint_secret: [16]u8,
    };

    pub fn fromTransition(input: Input) !Observation {
        const principal_id = switch (input.request.request_class) {
            .public => return error.PrivatePrincipalRequired,
            .private => |principal| principal.id,
        };
        return .{
            .observation_id = input.observation_id,
            .session_tag = deriveAccountingSessionTag(
                input.fingerprint_secret,
                principal_id,
                input.torrent_id,
                input.request.peer_id,
                input.request.key,
                input.request.key_present,
            ),
            .info_hash = input.request.info_hash,
            .peer_fingerprint = fingerprintPeer(
                input.fingerprint_secret,
                input.request.peer_id,
            ),
            .source_fingerprint = fingerprintSource(
                input.fingerprint_secret,
                input.request.source,
            ),
            .session_sequence = input.transition.session_sequence,
            .session_incarnation = input.transition.session_incarnation,
            .principal_id = principal_id,
            .credential_id = input.credential_id,
            .torrent_id = input.torrent_id,
            .uploaded = input.request.uploaded,
            .downloaded = input.request.downloaded,
            .left = input.request.left,
            .observed_monotonic_seconds = input.request.now_seconds,
            .observed_wall_seconds = input.observed_wall_seconds,
            .policy_generation = input.policy_generation,
            .announce_key = input.request.key,
            .upload_multiplier_bp = input.upload_multiplier_bp,
            .download_multiplier_bp = input.download_multiplier_bp,
            .event = input.request.event,
            .source_family = input.request.source.family(),
            .source_scope = input.request.source.scope(),
            .client_classification = input.client_classification,
            .flags = .{
                .completion_transition = input.transition.completion_transition,
                .inserted_session = input.transition.inserted_session,
                .removed_session = input.transition.removed_session,
                .hold_credit = input.hold_credit,
            },
        };
    }

    pub const RejectionInput = struct {
        observation_id: ObservationId,
        request: types.AnnounceRequest,
        credential_id: u64,
        torrent_id: u64,
        observed_wall_seconds: i64,
        policy_generation: u64,
        evidence: DirectEvidence,
        fingerprint_secret: [16]u8,
    };

    pub fn fromRejection(input: RejectionInput) !Observation {
        if (input.evidence == .none) return error.DirectEvidenceRequired;
        const principal_id = switch (input.request.request_class) {
            .public => return error.PrivatePrincipalRequired,
            .private => |principal| principal.id,
        };
        return .{
            .observation_id = input.observation_id,
            .session_tag = deriveAccountingSessionTag(
                input.fingerprint_secret,
                principal_id,
                input.torrent_id,
                input.request.peer_id,
                input.request.key,
                input.request.key_present,
            ),
            .info_hash = input.request.info_hash,
            .peer_fingerprint = fingerprintPeer(
                input.fingerprint_secret,
                input.request.peer_id,
            ),
            .source_fingerprint = fingerprintSource(
                input.fingerprint_secret,
                input.request.source,
            ),
            .session_sequence = 0,
            .session_incarnation = 0,
            .principal_id = principal_id,
            .credential_id = input.credential_id,
            .torrent_id = input.torrent_id,
            .uploaded = input.request.uploaded,
            .downloaded = input.request.downloaded,
            .left = input.request.left,
            .observed_monotonic_seconds = input.request.now_seconds,
            .observed_wall_seconds = input.observed_wall_seconds,
            .policy_generation = input.policy_generation,
            .announce_key = input.request.key,
            .upload_multiplier_bp = 0,
            .download_multiplier_bp = 0,
            .event = input.request.event,
            .source_family = input.request.source.family(),
            .source_scope = input.request.source.scope(),
            .client_classification = .none,
            .flags = .{ .direct_evidence = input.evidence },
        };
    }
};

comptime {
    // Keep queue memory predictable. Changing this bound requires an explicit
    // capacity/footprint review rather than silently growing every worker.
    std.debug.assert(@sizeOf(Observation) <= 192);
}

pub const IdGenerator = struct {
    process_epoch: u64,
    next_sequence: std.atomic.Value(u64) = .init(1),

    pub fn init(io: std.Io) !IdGenerator {
        var epoch: u64 = 0;
        while (epoch == 0) {
            try io.randomSecure(std.mem.asBytes(&epoch));
            epoch &= std.math.maxInt(i64);
        }
        return .{ .process_epoch = epoch };
    }

    pub fn initDeterministic(process_epoch: u64) !IdGenerator {
        if (process_epoch == 0) return error.InvalidProcessEpoch;
        return .{ .process_epoch = process_epoch };
    }

    pub fn next(self: *IdGenerator) !ObservationId {
        const sequence = self.next_sequence.fetchAdd(1, .monotonic);
        if (sequence == 0 or sequence == std.math.maxInt(u64)) {
            _ = self.next_sequence.fetchSub(1, .monotonic);
            return error.ObservationSequenceExhausted;
        }
        var result: ObservationId = undefined;
        std.mem.writeInt(u64, result[0..8], self.process_epoch, .big);
        std.mem.writeInt(u64, result[8..16], sequence, .big);
        return result;
    }
};

pub fn fingerprintPeer(secret: [16]u8, peer_id: types.PeerId) Fingerprint {
    var result: Fingerprint = undefined;
    SipHash.create(&result, &peer_id, &secret);
    return result;
}

/// Stable private client identity used only by durable accounting. It is
/// independent of the tracker's ephemeral live-store secret and process
/// epoch, so the next cumulative announce can recover an uncommitted byte
/// delta after tracker restart. A stopped lifetime still establishes a fresh
/// reducer baseline before any later credit.
pub fn deriveAccountingSessionTag(
    secret: [16]u8,
    principal_id: u64,
    torrent_id: u64,
    peer_id: types.PeerId,
    announce_key: u32,
    key_present: bool,
) session_set.SessionTag {
    var material: [49]u8 = undefined;
    @memcpy(material[0..8], "ZT-ACC-1");
    std.mem.writeInt(u64, material[8..16], principal_id, .big);
    std.mem.writeInt(u64, material[16..24], torrent_id, .big);
    @memcpy(material[24..44], &peer_id);
    std.mem.writeInt(u32, material[44..48], announce_key, .big);
    material[48] = @intFromBool(key_present);
    var result: session_set.SessionTag = undefined;
    SipHash.create(&result, &material, &secret);
    return result;
}

pub fn fingerprintSource(
    secret: [16]u8,
    source: types.IpAddress,
) Fingerprint {
    var material: [17]u8 = undefined;
    const length: usize = switch (source) {
        .v4 => |address| blk: {
            material[0] = 4;
            @memcpy(material[1..5], &address);
            break :blk 5;
        },
        .v6 => |address| blk: {
            material[0] = 6;
            @memcpy(material[1..17], &address);
            break :blk 17;
        },
    };
    var result: Fingerprint = undefined;
    SipHash.create(&result, material[0..length], &secret);
    return result;
}

test "observation IDs are process-scoped and monotonic" {
    var generator = try IdGenerator.initDeterministic(0x0102_0304_0506_0708);
    const first = try generator.next();
    const second = try generator.next();
    try std.testing.expectEqual(
        @as(u64, 0x0102_0304_0506_0708),
        std.mem.readInt(u64, first[0..8], .big),
    );
    try std.testing.expectEqual(@as(u64, 1), std.mem.readInt(u64, first[8..16], .big));
    try std.testing.expectEqual(@as(u64, 2), std.mem.readInt(u64, second[8..16], .big));
}

test "observation is private-only and fingerprints rather than retaining addresses" {
    const secret: [16]u8 = @splat(0x5a);
    const request: types.AnnounceRequest = .{
        .info_hash = @splat(1),
        .peer_id = @splat(2),
        .source = .{ .v6 = @splat(3) },
        .port = 6881,
        .left = 4,
        .uploaded = 5,
        .downloaded = 6,
        .key = 7,
        .key_present = true,
        .request_class = .{ .private = .{ .id = 8, .groups = 1 } },
        .now_seconds = 9,
    };
    const transition: store.AnnounceTransition = .{
        .session_tag = @splat(10),
        .session_sequence = 11,
        .session_incarnation = 12,
        .event = .none,
        .inserted_session = true,
    };
    const observation = try Observation.fromTransition(.{
        .observation_id = @splat(13),
        .transition = transition,
        .request = request,
        .credential_id = 14,
        .torrent_id = 15,
        .observed_wall_seconds = 16,
        .policy_generation = 17,
        .upload_multiplier_bp = 20_000,
        .download_multiplier_bp = 0,
        .fingerprint_secret = secret,
    });
    try std.testing.expectEqual(@as(u64, 8), observation.principal_id);
    try std.testing.expectEqual(@as(u64, 11), observation.session_sequence);
    try std.testing.expectEqual(@as(u64, 12), observation.session_incarnation);
    try std.testing.expectEqual(
        deriveAccountingSessionTag(
            secret,
            8,
            15,
            request.peer_id,
            request.key,
            request.key_present,
        ),
        observation.session_tag,
    );
    try std.testing.expect(!std.mem.eql(
        u8,
        &transition.session_tag,
        &observation.session_tag,
    ));
    try std.testing.expectEqual(
        fingerprintSource(secret, request.source),
        observation.source_fingerprint,
    );
    try std.testing.expect(@sizeOf(Observation) <= 192);

    var public_request = request;
    public_request.request_class = .public;
    try std.testing.expectError(
        error.PrivatePrincipalRequired,
        Observation.fromTransition(.{
            .observation_id = @splat(0),
            .transition = transition,
            .request = public_request,
            .credential_id = 0,
            .torrent_id = 0,
            .observed_wall_seconds = 0,
            .policy_generation = 0,
            .upload_multiplier_bp = 10_000,
            .download_multiplier_bp = 10_000,
            .fingerprint_secret = secret,
        }),
    );
}
