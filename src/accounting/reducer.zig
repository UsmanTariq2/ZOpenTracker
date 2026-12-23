const std = @import("std");
const observation_mod = @import("observation.zig");
const arithmetic = @import("arithmetic.zig");
const Observation = observation_mod.Observation;

pub const Options = struct {
    announce_interval_seconds: u64,
    seed_grace_seconds: u64,
};

pub const SessionState = struct {
    process_epoch: u64,
    session_tag: [16]u8,
    session_incarnation: u64,
    last_sequence: u64,
    counter_epoch: u64,
    last_uploaded: u64,
    last_downloaded: u64,
    last_left: u64,
    last_monotonic_seconds: u64,
    last_wall_seconds: i64,
    completed_in_epoch: bool,
    epoch_downloaded: u64,
    stopped: bool,
};

pub const Disposition = enum {
    baseline,
    update,
    counter_reset,
    stale,
};

pub const Reduction = struct {
    disposition: Disposition,
    next: SessionState,
    raw_upload_delta: u64 = 0,
    raw_download_delta: u64 = 0,
    credited_upload_delta: u64 = 0,
    charged_download_delta: u64 = 0,
    seed_seconds_delta: u64 = 0,
    /// Part of `seed_seconds_delta` the client already reported under another
    /// key.
    repeated_seed_seconds: u64 = 0,
    /// Monotonic time of the report the deltas count from, when the client
    /// made it under another key.
    counted_from_seconds: ?u64 = null,
    snatch: bool = false,
    counter_reset_anomaly: bool = false,
    time_regression_anomaly: bool = false,
};

/// The same client seen under another announce `key`. Clients with several
/// listen sockets announce the same cumulative counters once per socket, and
/// libtorrent gives every socket its own key.
///
/// All keys of one client share a run number, `counter_epoch`. An update joins
/// the newest run; `started` or falling counters begin one, unless the counters
/// continue the newest run (the second socket of the same start). Only bytes
/// above what any key of the run already reported are new.
///
/// A key that joins a run in progress raises what the run has reported, so no
/// other key can earn that part later. It earns it itself. After a stop or a
/// long absence it earns nothing, like the first report of a single key.
pub fn reduceShared(
    previous: ?SessionState,
    /// When the previous state's key was first seen.
    first_seen_wall_seconds: i64,
    siblings: []const SessionState,
    current: Observation,
    options: Options,
) !Reduction {
    if (siblings.len == 0) return reduce(previous, current, options);
    var newest_run: u64 = 0;
    for (siblings) |sibling| newest_run = @max(newest_run, sibling.counter_epoch);
    var newest: Reported = .{};
    for (siblings) |sibling| {
        if (sibling.counter_epoch == newest_run) newest.include(sibling, current);
    }

    // A key's first announce continues the run of the client, so a client that
    // changes its key every time still earns what it moved.
    const prior: ?SessionState = previous orelse if (current.event == .started)
        null
    else adopted: {
        var state = newest.latest.?;
        state.session_tag = current.session_tag;
        state.last_sequence = 0;
        state.last_uploaded = @min(state.last_uploaded, current.uploaded);
        state.last_downloaded = @min(state.last_downloaded, current.downloaded);
        state.last_monotonic_seconds = @min(state.last_monotonic_seconds, current.observed_monotonic_seconds);
        break :adopted state;
    };
    var result = try reduce(prior, current, options);
    switch (result.disposition) {
        .stale => return result,
        .baseline, .counter_reset => {
            const own_run = if (previous) |own| own.counter_epoch else 0;
            // The tracker forgot the client, whose own counters did not fall.
            const returned = if (previous) |own|
                own_run == newest_run and current.event != .started and !own.stopped and
                    current.uploaded >= own.last_uploaded and
                    current.downloaded >= own.last_downloaded
            else
                false;
            const continues = returned or
                (current.uploaded >= newest.uploaded and
                    current.downloaded >= newest.downloaded and
                    (result.disposition == .baseline or own_run < newest_run));
            result.next.counter_epoch = if (continues)
                @max(newest_run, own_run, 1)
            else
                try incrementEpoch(@max(newest_run, own_run));
            if (continues and newest.completed) {
                result.snatch = false;
                result.next.completed_in_epoch = true;
            }
            if (continues and own_run <= newest_run and
                inProgress(newest.latest.?, current, options))
            {
                if (own_run == newest_run) if (previous) |own| newest.include(own, current);
                result.raw_upload_delta = current.uploaded -| newest.uploaded;
                result.raw_download_delta = current.downloaded -| newest.downloaded;
                if (result.raw_upload_delta != 0 or result.raw_download_delta != 0) {
                    result.disposition = .update;
                    result.next.epoch_downloaded = result.raw_download_delta;
                    result.credited_upload_delta = try adjusted(result.raw_upload_delta, current.upload_multiplier_bp);
                    result.charged_download_delta = try adjusted(result.raw_download_delta, current.download_multiplier_bp);
                    result.counted_from_seconds = reportTime(newest.latest.?, current);
                }
            }
        },
        .update => {
            var reported: Reported = .{};
            for (siblings) |sibling| {
                if (sibling.counter_epoch < prior.?.counter_epoch) continue;
                // Gone before this key appeared: another client run.
                if (previous != null and
                    sibling.last_wall_seconds < first_seen_wall_seconds) continue;
                reported.include(sibling, current);
            }
            result.raw_upload_delta = @min(result.raw_upload_delta, current.uploaded -| reported.uploaded);
            result.raw_download_delta = @min(result.raw_download_delta, current.downloaded -| reported.downloaded);
            result.credited_upload_delta = try adjusted(result.raw_upload_delta, current.upload_multiplier_bp);
            result.charged_download_delta = try adjusted(result.raw_download_delta, current.download_multiplier_bp);
            if (reported.seeding_until) |until|
                result.repeated_seed_seconds = result.seed_seconds_delta -|
                    (current.observed_monotonic_seconds -| until);
            if (reported.completed) {
                result.snatch = false;
                result.next.completed_in_epoch = true;
            }
            result.next.counter_epoch = @max(result.next.counter_epoch, newest_run);
            if (previous == null) result.counted_from_seconds = reportTime(newest.latest.?, current);
        },
    }
    return result;
}

/// Whether the client was active under another key up to about one announce
/// interval ago.
fn inProgress(latest: SessionState, current: Observation, options: Options) bool {
    const absence = current.observed_wall_seconds -| latest.last_wall_seconds;
    return !latest.stopped and
        absence <= options.announce_interval_seconds +| options.seed_grace_seconds;
}

/// Null when another process measured it, whose clock may differ.
fn reportTime(latest: SessionState, current: Observation) ?u64 {
    if (latest.process_epoch != std.mem.readInt(u64, current.observation_id[0..8], .big)) return null;
    return latest.last_monotonic_seconds;
}

const Reported = struct {
    uploaded: u64 = 0,
    downloaded: u64 = 0,
    completed: bool = false,
    seeding_until: ?u64 = null,
    latest: ?SessionState = null,

    fn include(self: *Reported, sibling: SessionState, current: Observation) void {
        self.uploaded = @max(self.uploaded, sibling.last_uploaded);
        self.downloaded = @max(self.downloaded, sibling.last_downloaded);
        self.completed = self.completed or sibling.completed_in_epoch;
        const epoch = std.mem.readInt(u64, current.observation_id[0..8], .big);
        if (sibling.process_epoch == epoch and sibling.last_left == 0)
            self.seeding_until = @max(self.seeding_until orelse 0, sibling.last_monotonic_seconds);
        const latest = self.latest orelse {
            self.latest = sibling;
            return;
        };
        if (sibling.last_wall_seconds > latest.last_wall_seconds or
            (sibling.last_wall_seconds == latest.last_wall_seconds and
                sibling.last_sequence > latest.last_sequence)) self.latest = sibling;
    }
};

/// Counters no real transfer reaches; clients that underflow report them.
/// They earn nothing and must not enter the ledger, whose values are i64.
pub fn usableCounters(current: Observation) bool {
    return current.uploaded <= std.math.maxInt(i64) and
        current.downloaded <= std.math.maxInt(i64) and
        current.left <= std.math.maxInt(i64);
}

/// The multiplied amount, at most what a ledger row can hold.
fn adjusted(bytes: u64, basis_points: u32) !u64 {
    const value = arithmetic.applyBasisPoints(bytes, basis_points) catch |err| switch (err) {
        error.AccountingOverflow => std.math.maxInt(u64),
        error.MultiplierOutOfRange => return err,
    };
    return @min(value, std.math.maxInt(i64));
}

pub fn reduce(
    previous: ?SessionState,
    current: Observation,
    options: Options,
) !Reduction {
    const process_epoch = std.mem.readInt(
        u64,
        current.observation_id[0..8],
        .big,
    );
    if (process_epoch == 0 or current.session_incarnation == 0 or
        current.session_sequence == 0)
        return error.InvalidObservationIdentity;
    if (process_epoch > std.math.maxInt(i64) or
        current.session_incarnation > std.math.maxInt(i64) or
        current.session_sequence > std.math.maxInt(i64) or
        current.principal_id > std.math.maxInt(i64) or
        current.credential_id > std.math.maxInt(i64) or
        current.torrent_id > std.math.maxInt(i64) or
        current.uploaded > std.math.maxInt(i64) or
        current.downloaded > std.math.maxInt(i64) or
        current.left > std.math.maxInt(i64) or
        current.observed_monotonic_seconds > std.math.maxInt(i64) or
        current.policy_generation > std.math.maxInt(i64) or
        current.observed_wall_seconds < 0)
        return error.AccountingValueOutOfRange;

    if (previous) |prior| {
        if (!std.mem.eql(u8, &prior.session_tag, &current.session_tag))
            return error.SessionIdentityMismatch;
        const restarted = prior.process_epoch != process_epoch;
        if (!restarted and
            prior.session_incarnation == current.session_incarnation and
            current.session_sequence <= prior.last_sequence)
        {
            return .{
                .disposition = .stale,
                .next = prior,
            };
        }

        if (current.event == .started or prior.stopped or
            (!restarted and
                prior.session_incarnation != current.session_incarnation))
        {
            return baseline(
                current,
                process_epoch,
                try incrementEpoch(prior.counter_epoch),
                false,
                0,
                .baseline,
            );
        }
        if (current.uploaded < prior.last_uploaded or
            current.downloaded < prior.last_downloaded)
        {
            var result = baseline(
                current,
                process_epoch,
                try incrementEpoch(prior.counter_epoch),
                false,
                0,
                .counter_reset,
            );
            result.counter_reset_anomaly = true;
            return result;
        }

        const upload_delta = current.uploaded - prior.last_uploaded;
        const download_delta = current.downloaded - prior.last_downloaded;
        const completion = !prior.completed_in_epoch and
            prior.last_left > 0 and current.left == 0;
        var seed_seconds: u64 = 0;
        var time_regression = false;
        if (!restarted and prior.last_left == 0 and current.left == 0) {
            if (current.observed_monotonic_seconds > prior.last_monotonic_seconds) {
                const elapsed = current.observed_monotonic_seconds -
                    prior.last_monotonic_seconds;
                const maximum = try std.math.add(
                    u64,
                    options.announce_interval_seconds,
                    options.seed_grace_seconds,
                );
                seed_seconds = @min(elapsed, maximum);
            } else if (current.observed_monotonic_seconds <
                prior.last_monotonic_seconds)
            {
                time_regression = true;
            }
        }
        var result: Reduction = .{
            .disposition = .update,
            .next = stateFrom(
                current,
                process_epoch,
                prior.counter_epoch,
                prior.completed_in_epoch or completion,
                @min(prior.epoch_downloaded +| download_delta, std.math.maxInt(i64)),
            ),
            .raw_upload_delta = upload_delta,
            .raw_download_delta = download_delta,
            .credited_upload_delta = try adjusted(
                upload_delta,
                current.upload_multiplier_bp,
            ),
            .charged_download_delta = try adjusted(
                download_delta,
                current.download_multiplier_bp,
            ),
            .seed_seconds_delta = seed_seconds,
            .snatch = completion,
            .time_regression_anomaly = time_regression,
        };
        if (time_regression) {
            result.next.last_monotonic_seconds =
                prior.last_monotonic_seconds;
        }
        result.next.last_wall_seconds = @max(
            prior.last_wall_seconds,
            current.observed_wall_seconds,
        );
        return result;
    }

    return baseline(
        current,
        process_epoch,
        1,
        current.left == 0 and current.flags.completion_transition,
        0,
        .baseline,
    );
}

fn baseline(
    current: Observation,
    process_epoch: u64,
    counter_epoch: u64,
    snatch: bool,
    epoch_downloaded: u64,
    disposition: Disposition,
) Reduction {
    return .{
        .disposition = disposition,
        .next = stateFrom(
            current,
            process_epoch,
            counter_epoch,
            snatch,
            epoch_downloaded,
        ),
        .snatch = snatch,
    };
}

fn stateFrom(
    current: Observation,
    process_epoch: u64,
    counter_epoch: u64,
    completed_in_epoch: bool,
    epoch_downloaded: u64,
) SessionState {
    return .{
        .process_epoch = process_epoch,
        .session_tag = current.session_tag,
        .session_incarnation = current.session_incarnation,
        .last_sequence = current.session_sequence,
        .counter_epoch = counter_epoch,
        .last_uploaded = current.uploaded,
        .last_downloaded = current.downloaded,
        .last_left = current.left,
        .last_monotonic_seconds = current.observed_monotonic_seconds,
        .last_wall_seconds = current.observed_wall_seconds,
        .completed_in_epoch = completed_in_epoch,
        .epoch_downloaded = epoch_downloaded,
        .stopped = current.flags.removed_session,
    };
}

fn incrementEpoch(value: u64) !u64 {
    return std.math.add(u64, value, 1) catch
        return error.CounterEpochExhausted;
}

fn fixture(sequence: u64) Observation {
    var id: observation_mod.ObservationId = @splat(0);
    std.mem.writeInt(u64, id[0..8], 99, .big);
    std.mem.writeInt(u64, id[8..16], sequence, .big);
    return .{
        .observation_id = id,
        .session_tag = @splat(1),
        .info_hash = @splat(2),
        .peer_fingerprint = @splat(3),
        .source_fingerprint = @splat(4),
        .session_sequence = sequence,
        .session_incarnation = 5,
        .principal_id = 6,
        .credential_id = 7,
        .torrent_id = 8,
        .uploaded = 100,
        .downloaded = 200,
        .left = 300,
        .observed_monotonic_seconds = 1000,
        .observed_wall_seconds = 2000,
        .policy_generation = 9,
        .announce_key = 10,
        .upload_multiplier_bp = 20_000,
        .download_multiplier_bp = 5_000,
        .event = .none,
        .source_family = .v6,
        .source_scope = .global,
        .client_classification = .none,
        .flags = .{},
    };
}

const test_options: Options = .{
    .announce_interval_seconds = 1800,
    .seed_grace_seconds = 120,
};

test "baseline grants no client-reported bytes and monotonic update applies exact multipliers" {
    const first = try reduce(null, fixture(1), test_options);
    try std.testing.expectEqual(Disposition.baseline, first.disposition);
    try std.testing.expectEqual(@as(u64, 0), first.raw_upload_delta);

    var next = fixture(2);
    next.uploaded = 125;
    next.downloaded = 240;
    next.observed_monotonic_seconds = 1010;
    const update = try reduce(first.next, next, test_options);
    try std.testing.expectEqual(@as(u64, 25), update.raw_upload_delta);
    try std.testing.expectEqual(@as(u64, 40), update.raw_download_delta);
    try std.testing.expectEqual(@as(u64, 50), update.credited_upload_delta);
    try std.testing.expectEqual(@as(u64, 20), update.charged_download_delta);
}

test "newer cumulative observation subsumes an out-of-order predecessor" {
    const first = try reduce(null, fixture(1), test_options);
    var third = fixture(3);
    third.uploaded = 160;
    const newest = try reduce(first.next, third, test_options);
    const stale = try reduce(newest.next, fixture(2), test_options);
    try std.testing.expectEqual(Disposition.stale, stale.disposition);
    try std.testing.expectEqual(@as(u64, 3), stale.next.last_sequence);
}

test "started and decreasing counters establish uncredited epochs" {
    const first = try reduce(null, fixture(1), test_options);
    var started = fixture(2);
    started.event = .started;
    started.uploaded = 10_000;
    const restarted = try reduce(first.next, started, test_options);
    try std.testing.expectEqual(Disposition.baseline, restarted.disposition);
    try std.testing.expectEqual(@as(u64, 2), restarted.next.counter_epoch);
    try std.testing.expectEqual(@as(u64, 0), restarted.raw_upload_delta);

    var reset = fixture(3);
    reset.uploaded = 1;
    const decreased = try reduce(restarted.next, reset, test_options);
    try std.testing.expectEqual(Disposition.counter_reset, decreased.disposition);
    try std.testing.expect(decreased.counter_reset_anomaly);
    try std.testing.expectEqual(@as(u64, 3), decreased.next.counter_epoch);
}

test "completion and bounded seed time occur once per counter epoch" {
    const first = try reduce(null, fixture(1), test_options);
    var completed = fixture(2);
    completed.left = 0;
    completed.flags.completion_transition = true;
    completed.observed_monotonic_seconds = 1100;
    const snatch = try reduce(first.next, completed, test_options);
    try std.testing.expect(snatch.snatch);

    var seeding = completed;
    seeding.session_sequence = 3;
    std.mem.writeInt(u64, seeding.observation_id[8..16], 3, .big);
    seeding.observed_monotonic_seconds = 5000;
    const seeded = try reduce(snatch.next, seeding, test_options);
    try std.testing.expect(!seeded.snatch);
    try std.testing.expectEqual(@as(u64, 1920), seeded.seed_seconds_delta);
}

test "stopping one endpoint does not stop a surviving logical session" {
    const first = try reduce(null, fixture(1), test_options);
    var endpoint_stop = fixture(2);
    endpoint_stop.event = .stopped;
    endpoint_stop.flags.removed_session = false;
    endpoint_stop.observed_monotonic_seconds = 1010;
    const partial = try reduce(first.next, endpoint_stop, test_options);
    try std.testing.expect(!partial.next.stopped);

    var final_stop = endpoint_stop;
    final_stop.session_sequence = 3;
    std.mem.writeInt(u64, final_stop.observation_id[8..16], 3, .big);
    final_stop.flags.removed_session = true;
    const stopped = try reduce(partial.next, final_stop, test_options);
    try std.testing.expect(stopped.next.stopped);
}

test "new process recovers cumulative bytes but never process downtime seed time" {
    var first_observation = fixture(1);
    first_observation.left = 0;
    const first = try reduce(null, first_observation, test_options);

    var after_restart = fixture(1);
    std.mem.writeInt(
        u64,
        after_restart.observation_id[0..8],
        100,
        .big,
    );
    after_restart.uploaded = 125;
    after_restart.downloaded = 240;
    after_restart.left = 0;
    after_restart.observed_monotonic_seconds = 10_000;
    const recovered = try reduce(first.next, after_restart, test_options);
    try std.testing.expectEqual(Disposition.update, recovered.disposition);
    try std.testing.expectEqual(@as(u64, 25), recovered.raw_upload_delta);
    try std.testing.expectEqual(@as(u64, 40), recovered.raw_download_delta);
    try std.testing.expectEqual(
        @as(u64, 0),
        recovered.seed_seconds_delta,
    );
    try std.testing.expectEqual(@as(u64, 100), recovered.next.process_epoch);

    var after_clean_stop = after_restart;
    after_clean_stop.event = .stopped;
    after_clean_stop.flags.removed_session = true;
    after_clean_stop.session_sequence = 2;
    std.mem.writeInt(u64, after_clean_stop.observation_id[8..16], 2, .big);
    const stopped = try reduce(recovered.next, after_clean_stop, test_options);
    var recreated = after_restart;
    std.mem.writeInt(u64, recreated.observation_id[0..8], 101, .big);
    recreated.uploaded = 1_000_000;
    const baseline_again = try reduce(
        stopped.next,
        recreated,
        test_options,
    );
    try std.testing.expectEqual(
        Disposition.baseline,
        baseline_again.disposition,
    );
    try std.testing.expectEqual(@as(u64, 0), baseline_again.raw_upload_delta);
}
