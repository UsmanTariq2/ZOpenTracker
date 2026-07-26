const std = @import("std");
const builtin = @import("builtin");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const mod = b.addModule("zopentracker", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    if (target.result.os.tag == .windows)
        mod.linkSystemLibrary("ws2_32", .{});

    const exe = b.addExecutable(.{
        .name = "zopentracker",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "zopentracker", .module = mod },
            },
        }),
    });
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();
    const run_step = b.step("run", "Run ZOpenTracker");
    run_step.dependOn(&run_cmd.step);

    const benchmark_mod = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = .ReleaseFast,
    });
    if (target.result.os.tag == .windows)
        benchmark_mod.linkSystemLibrary("ws2_32", .{});
    const benchmark = b.addExecutable(.{
        .name = "zopentracker-store-bench",
        .root_module = b.createModule(.{
            .root_source_file = b.path("bench/store_bench.zig"),
            .target = target,
            .optimize = .ReleaseFast,
            .imports = &.{
                .{ .name = "zopentracker", .module = benchmark_mod },
            },
        }),
    });
    const run_benchmark = b.addRunArtifact(benchmark);
    run_benchmark.addPassthruArgs();
    const benchmark_step = b.step(
        "bench-store",
        "Benchmark established store announces (always ReleaseFast)",
    );
    benchmark_step.dependOn(&run_benchmark.step);

    const peer_benchmark = b.addExecutable(.{
        .name = "zopentracker-peer-set-bench",
        .root_module = b.createModule(.{
            .root_source_file = b.path("bench/peer_set_bench.zig"),
            .target = target,
            .optimize = .ReleaseFast,
            .imports = &.{
                .{ .name = "zopentracker", .module = benchmark_mod },
            },
        }),
    });
    const run_peer_benchmark = b.addRunArtifact(peer_benchmark);
    run_peer_benchmark.addPassthruArgs();
    const peer_benchmark_step = b.step(
        "bench-peer-set",
        "Benchmark peer-set crossover sizes (always ReleaseFast)",
    );
    peer_benchmark_step.dependOn(&run_peer_benchmark.step);

    const hot_swarm_benchmark = b.addExecutable(.{
        .name = "zopentracker-hot-swarm-bench",
        .root_module = b.createModule(.{
            .root_source_file = b.path("bench/hot_swarm_bench.zig"),
            .target = target,
            .optimize = .ReleaseFast,
            .imports = &.{
                .{ .name = "zopentracker", .module = benchmark_mod },
            },
        }),
    });
    const run_hot_swarm_benchmark = b.addRunArtifact(hot_swarm_benchmark);
    run_hot_swarm_benchmark.addPassthruArgs();
    const hot_swarm_benchmark_step = b.step(
        "bench-hot-swarm",
        "Benchmark a contended large swarm (always ReleaseFast)",
    );
    hot_swarm_benchmark_step.dependOn(&run_hot_swarm_benchmark.step);

    const loadgen = b.addExecutable(.{
        .name = "zopentracker-loadgen",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/loadgen.zig"),
            .target = target,
            .optimize = .ReleaseFast,
            .imports = &.{
                .{ .name = "zopentracker", .module = benchmark_mod },
            },
        }),
    });
    const install_loadgen = b.addInstallArtifact(loadgen, .{});
    const install_loadgen_step = b.step(
        "install-loadgen",
        "Install the bounded UDP benchmark client",
    );
    install_loadgen_step.dependOn(&install_loadgen.step);

    const mod_tests = b.addTest(.{ .root_module = mod });
    const run_mod_tests = b.addRunArtifact(mod_tests);
    const test_step = b.step("test", "Run all unit and property tests");
    test_step.dependOn(&run_mod_tests.step);

    const fmt = b.addFmt(.{
        .paths = &.{
            b.path("build.zig"),
            b.path("build.zig.zon"),
            b.path("src"),
            b.path("bench"),
            b.path("tools"),
        },
        .check = true,
    });
    const check_step = b.step("check", "Check formatting, tests, and executable build");
    check_step.dependOn(&fmt.step);
    check_step.dependOn(&run_mod_tests.step);
    check_step.dependOn(b.getInstallStep());
    check_step.dependOn(&benchmark.step);
    check_step.dependOn(&peer_benchmark.step);
    check_step.dependOn(&hot_swarm_benchmark.step);
    check_step.dependOn(&loadgen.step);

    const windows_integration = b.step(
        "windows-integration",
        "Run live Windows TCP/UDP/private/lifecycle integration tests",
    );
    if (builtin.os.tag == .windows and target.result.os.tag == .windows) {
        const integration = b.addSystemCommand(&.{
            "pwsh",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        });
        integration.addFileArg(b.path("tests/windows_integration.ps1"));
        integration.step.dependOn(b.getInstallStep());
        windows_integration.dependOn(&integration.step);

        const soak = b.addSystemCommand(&.{
            "pwsh",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        });
        soak.addFileArg(b.path("tests/windows_soak.ps1"));
        soak.step.dependOn(b.getInstallStep());
        soak.step.dependOn(&install_loadgen.step);
        const windows_soak = b.step(
            "windows-soak",
            "Run bounded Windows UDP/RSS soak and renewal plateau test",
        );
        windows_soak.dependOn(&soak.step);
    } else {
        windows_integration.dependOn(&b.addFail(
            "windows-integration requires a native Windows build host and target",
        ).step);
        const windows_soak = b.step(
            "windows-soak",
            "Run bounded Windows UDP/RSS soak and renewal plateau test",
        );
        windows_soak.dependOn(&b.addFail(
            "windows-soak requires a native Windows build host and target",
        ).step);
    }

    const posix_integration = b.step(
        "posix-integration",
        "Run live POSIX TCP/UDP/socket-mode/lifecycle integration tests",
    );
    const posix_overload = b.step(
        "posix-overload",
        "Run bounded POSIX slow-client/UDP/reload/shutdown overload stress",
    );
    if (builtin.os.tag != .windows and target.result.os.tag == builtin.os.tag) {
        const integration = b.addSystemCommand(&.{
            "python3",
        });
        integration.addFileArg(b.path("tests/posix_integration.py"));
        integration.addArg("--executable");
        integration.addArtifactArg(exe);
        posix_integration.dependOn(&integration.step);

        const overload = b.addSystemCommand(&.{
            "python3",
        });
        overload.addFileArg(b.path("tests/posix_overload.py"));
        overload.addArg("--executable");
        overload.addArtifactArg(exe);
        overload.addArg("--loadgen");
        overload.addArtifactArg(loadgen);
        posix_overload.dependOn(&overload.step);
    } else {
        posix_integration.dependOn(&b.addFail(
            "posix-integration requires a native POSIX build host and target",
        ).step);
        posix_overload.dependOn(&b.addFail(
            "posix-overload requires a native POSIX build host and target",
        ).step);
    }
}
