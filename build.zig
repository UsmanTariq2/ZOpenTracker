const std = @import("std");
const builtin = @import("builtin");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const http3 = b.option(bool, "http3", "Enable native Linux HTTP/3 (OpenSSL 4.0+ QUIC)") orelse
        (target.query.isNative() and builtin.os.tag == .linux and hasQuicTls(b));
    if (http3 and target.result.os.tag != .linux)
        @panic("HTTP/3 requires a Linux target");
    const tls_backend = b.option(
        TlsBackend,
        "tls-backend",
        "TLS library: openssl (system, PQ hybrid X25519MLKEM768) or mbedtls (vendored, static, classical)",
    ) orelse if (http3) TlsBackend.openssl else TlsBackend.mbedtls;
    if (http3 and tls_backend != .openssl)
        @panic("-Dhttp3 requires -Dtls-backend=openssl (QUIC uses OpenSSL)");
    mbedtls_tls12 = b.option(
        bool,
        "tls12",
        "Compile TLS 1.2 server support into the Mbed TLS backend (default true; false makes Mbed TLS builds TLS 1.3 only)",
    ) orelse true;
    const profile = b.option(
        Profile,
        "profile",
        "standalone: zero-argument service executable with WebUI (default); embedded: static library + C header and Zig host API, no WebUI assets, no management listener unless configured",
    ) orelse .standalone;
    const strip = b.option(
        bool,
        "strip",
        "Strip debug information (default: true except in Debug builds)",
    ) orelse (optimize != .debug);
    const webui = b.option(
        bool,
        "webui",
        "Embed the browser console assets in the standalone service (default true; the embedded profile never includes them)",
    ) orelse (profile == .standalone);
    version_options = addVersionOptions(b);

    const core = b.addModule("zopentracker-core", .{
        .root_source_file = b.path("src/embedded.zig"),
        .target = target,
        .optimize = optimize,
    });
    const embedded = b.addExecutable(.{
        .name = "embedded-example",
        .root_module = b.createModule(.{
            .root_source_file = b.path("examples/embedded.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "zopentracker-core", .module = core }},
        }),
    });
    const example_step = b.step("example-embedded", "Run the socket-free tracker example");
    example_step.dependOn(&b.addRunArtifact(embedded).step);

    // Stripped builds cannot print stack traces, so their unwind tables are
    // dead weight (~200 KB on x86_64). Nothing in the service unwinds.
    const unwind_tables: ?std.builtin.UnwindTables = if (strip and target.result.os.tag != .windows) .none else null;
    const mod = b.addModule("zopentracker", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .unwind_tables = unwind_tables,
    });
    addStorage(b, mod, target, optimize);
    addTls(b, mod, target, optimize, tls_backend);
    addHttp3(b, mod, http3, tls_backend);
    addFeatures(b, mod, webui);
    if (target.result.os.tag == .windows)
        addWindowsSystemLibraries(mod);

    const exe = b.addExecutable(.{
        .name = "zopentracker",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .strip = strip,
            .unwind_tables = unwind_tables,
            .imports = &.{
                .{ .name = "zopentracker", .module = mod },
            },
        }),
    });
    if (profile == .standalone) b.installArtifact(exe);
    addProfileBuildSteps(b, target, http3, tls_backend, webui);
    const embedded_test = addEmbeddedSteps(b, target, optimize, http3, tls_backend, profile, exe, webui, strip);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();
    const run_step = b.step("run", "Run ZOpenTracker");
    run_step.dependOn(&run_cmd.step);

    const benchmark_mod = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = .fast,
    });
    addStorage(b, benchmark_mod, target, .fast);
    addMbedTls(b, benchmark_mod, target, .fast);
    addHttp3(b, benchmark_mod, false, .mbedtls);
    addFeatures(b, benchmark_mod, false);
    if (target.result.os.tag == .windows)
        addWindowsSystemLibraries(benchmark_mod);
    const benchmark = b.addExecutable(.{
        .name = "zopentracker-store-bench",
        .root_module = b.createModule(.{
            .root_source_file = b.path("bench/store_bench.zig"),
            .target = target,
            .optimize = .fast,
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

    const accounting_benchmark = b.addExecutable(.{
        .name = "zopentracker-accounting-pipeline-bench",
        .root_module = b.createModule(.{
            .root_source_file = b.path(
                "bench/accounting_pipeline_bench.zig",
            ),
            .target = target,
            .optimize = .fast,
            .imports = &.{
                .{ .name = "zopentracker", .module = benchmark_mod },
            },
        }),
    });
    const run_accounting_benchmark = b.addRunArtifact(
        accounting_benchmark,
    );
    run_accounting_benchmark.addPassthruArgs();
    const accounting_benchmark_step = b.step(
        "bench-accounting",
        "Benchmark durable private accounting (always ReleaseFast)",
    );
    accounting_benchmark_step.dependOn(&run_accounting_benchmark.step);
    const install_accounting_benchmark = b.addInstallArtifact(
        accounting_benchmark,
        .{},
    );
    const install_accounting_benchmark_step = b.step(
        "install-accounting-benchmark",
        "Install the durable accounting benchmark without running it",
    );
    install_accounting_benchmark_step.dependOn(
        &install_accounting_benchmark.step,
    );

    const peer_benchmark = b.addExecutable(.{
        .name = "zopentracker-peer-set-bench",
        .root_module = b.createModule(.{
            .root_source_file = b.path("bench/peer_set_bench.zig"),
            .target = target,
            .optimize = .fast,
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
            .optimize = .fast,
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

    const sparse_family_benchmark = b.addExecutable(.{
        .name = "zopentracker-sparse-family-bench",
        .root_module = b.createModule(.{
            .root_source_file = b.path("bench/sparse_family_bench.zig"),
            .target = target,
            .optimize = .fast,
            .imports = &.{.{ .name = "zopentracker", .module = benchmark_mod }},
        }),
    });
    const sparse_step = b.step("bench-sparse-family", "Measure sampling across IPv4 population densities");
    sparse_step.dependOn(&b.addRunArtifact(sparse_family_benchmark).step);

    const session_memory_benchmark = b.addExecutable(.{
        .name = "zopentracker-session-memory-bench",
        .root_module = b.createModule(.{
            .root_source_file = b.path("bench/session_memory_bench.zig"),
            .target = target,
            .optimize = .fast,
            .imports = &.{
                .{ .name = "zopentracker", .module = benchmark_mod },
            },
        }),
    });
    const run_session_memory_benchmark =
        b.addRunArtifact(session_memory_benchmark);
    run_session_memory_benchmark.addPassthruArgs();
    const session_memory_benchmark_step = b.step(
        "bench-session-memory",
        "Measure requested memory for bounded logical sessions",
    );
    session_memory_benchmark_step.dependOn(
        &run_session_memory_benchmark.step,
    );

    const reachability_benchmark = b.addExecutable(.{
        .name = "zopentracker-reachability-bench",
        .root_module = b.createModule(.{
            .root_source_file = b.path("bench/reachability_bench.zig"),
            .target = target,
            .optimize = .fast,
            .imports = &.{
                .{ .name = "zopentracker", .module = benchmark_mod },
            },
        }),
    });
    const run_reachability_benchmark =
        b.addRunArtifact(reachability_benchmark);
    run_reachability_benchmark.addPassthruArgs();
    const reachability_benchmark_step = b.step(
        "bench-reachability",
        "Measure bounded reachability admission and memory",
    );
    reachability_benchmark_step.dependOn(
        &run_reachability_benchmark.step,
    );

    const loadgen = b.addExecutable(.{
        .name = "zopentracker-loadgen",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/loadgen.zig"),
            .target = target,
            .optimize = .fast,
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

    const tls_probe = b.addExecutable(.{
        .name = "zopentracker-tls-probe",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/tls_probe.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    const install_tls_probe = b.addInstallArtifact(tls_probe, .{});
    const install_tls_probe_step = b.step(
        "install-tls-probe",
        "Install the independent Zig TLS interoperability probe",
    );
    install_tls_probe_step.dependOn(&install_tls_probe.step);

    const storage_fault_helper = b.addExecutable(.{
        .name = "zopentracker-storage-fault",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/storage_fault.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "zopentracker", .module = mod },
            },
        }),
    });
    const install_storage_fault_helper = b.addInstallArtifact(
        storage_fault_helper,
        .{},
    );
    const install_storage_fault_step = b.step(
        "install-storage-fault-helper",
        "Install the storage crash-interruption test helper",
    );
    install_storage_fault_step.dependOn(&install_storage_fault_helper.step);

    const mod_tests = b.addTest(.{ .root_module = mod });
    const run_mod_tests = b.addRunArtifact(mod_tests);
    const test_step = b.step("test", "Run all unit and property tests");
    test_step.dependOn(&run_mod_tests.step);
    const install_mod_tests = b.addInstallArtifact(mod_tests, .{
        .dest_sub_path = "zopentracker-tests",
    });
    const install_tests_step = b.step(
        "install-tests",
        "Install the unit/property test executable without running it",
    );
    install_tests_step.dependOn(&install_mod_tests.step);

    const fmt = b.addFmt(.{
        .paths = &.{
            b.path("build.zig"),
            b.path("build.zig.zon"),
            b.path("src"),
            b.path("bench"),
            b.path("examples/embedded.zig"),
            b.path("examples/host.zig"),
            b.path("examples/host_c_abi.zig"),
            b.path("tools"),
        },
        .check = true,
    });
    const check_step = b.step("check", "Check formatting, tests, and executable build");
    check_step.dependOn(&fmt.step);
    check_step.dependOn(&embedded.step);
    check_step.dependOn(embedded_test);
    check_step.dependOn(&run_mod_tests.step);
    check_step.dependOn(b.getInstallStep());
    check_step.dependOn(&benchmark.step);
    check_step.dependOn(&accounting_benchmark.step);
    check_step.dependOn(&peer_benchmark.step);
    check_step.dependOn(&hot_swarm_benchmark.step);
    check_step.dependOn(&session_memory_benchmark.step);
    check_step.dependOn(&sparse_family_benchmark.step);
    check_step.dependOn(&reachability_benchmark.step);
    check_step.dependOn(&loadgen.step);
    check_step.dependOn(&tls_probe.step);
    check_step.dependOn(&storage_fault_helper.step);

    // Offline fixture harness (bootstrap, certificates, database maintenance)
    // for integration tests. Management is exercised through the HTTP API.
    const test_driver = b.addExecutable(.{
        .name = "zopentracker-test-driver",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/driver.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "zopentracker", .module = mod }},
        }),
    });
    const install_driver = b.step("install-test-driver", "Install the offline integration fixture harness");
    install_driver.dependOn(&b.addInstallArtifact(test_driver, .{}).step);
    const windows_integration = b.step(
        "windows-integration",
        "Run live Windows TCP/UDP/private/lifecycle integration tests",
    );
    const windows_remote_management = b.step(
        "windows-remote-management",
        "Run Windows TLS-only remote management integration tests",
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
        integration.addArg("-Executable");
        integration.addArtifactArg(test_driver);
        windows_integration.dependOn(&integration.step);

        const operations = b.addSystemCommand(&.{"python"});
        operations.addFileArg(b.path("tests/management_operations.py"));
        operations.addArg("--executable");
        operations.addArtifactArg(test_driver);
        windows_integration.dependOn(&operations.step);

        const management_integration = b.addSystemCommand(&.{
            "pwsh",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        });
        management_integration.addFileArg(b.path(
            "tests/windows_management_torrent_integration.ps1",
        ));
        management_integration.addArg("-Executable");
        management_integration.addArtifactArg(test_driver);
        management_integration.addArg("-StorageFaultHelper");
        management_integration.addArtifactArg(storage_fault_helper);
        const windows_management_integration = b.step(
            "windows-management-integration",
            "Run Windows authenticated torrent-policy management tests",
        );
        windows_management_integration.dependOn(&management_integration.step);
        windows_integration.dependOn(&management_integration.step);

        const remote_management_integration = b.addSystemCommand(&.{
            "pwsh",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        });
        remote_management_integration.addFileArg(b.path(
            "tests/windows_remote_management_integration.ps1",
        ));
        remote_management_integration.addArg("-Executable");
        remote_management_integration.addArtifactArg(test_driver);
        remote_management_integration.addArg("-TlsProbe");
        remote_management_integration.addArtifactArg(tls_probe);
        windows_remote_management.dependOn(
            &remote_management_integration.step,
        );
        windows_integration.dependOn(
            &remote_management_integration.step,
        );

        const tls_reload_integration = b.addSystemCommand(&.{
            "pwsh",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        });
        tls_reload_integration.addFileArg(b.path(
            "tests/windows_tls_reload_integration.ps1",
        ));
        tls_reload_integration.addArg("-Executable");
        tls_reload_integration.addArtifactArg(test_driver);
        tls_reload_integration.addArg("-TlsProbe");
        tls_reload_integration.addArtifactArg(tls_probe);
        const windows_tls_reload = b.step(
            "windows-tls-reload",
            "Run bounded Windows live TLS certificate reload tests",
        );
        windows_tls_reload.dependOn(&tls_reload_integration.step);
        windows_integration.dependOn(&tls_reload_integration.step);

        const storage_fault = b.addSystemCommand(&.{
            "pwsh",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        });
        storage_fault.addFileArg(b.path("tests/windows_storage_fault.ps1"));
        storage_fault.addArg("-Executable");
        storage_fault.addArtifactArg(test_driver);
        storage_fault.addArg("-Helper");
        storage_fault.addArtifactArg(storage_fault_helper);
        const windows_storage_fault = b.step(
            "windows-storage-fault",
            "Run Windows storage migration/write interruption recovery tests",
        );
        windows_storage_fault.dependOn(&storage_fault.step);

        const soak = b.addSystemCommand(&.{
            "pwsh",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        });
        soak.addFileArg(b.path("tests/windows_soak.ps1"));
        soak.addArg("-Executable");
        soak.addArtifactArg(test_driver);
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
        windows_remote_management.dependOn(&b.addFail(
            "windows-remote-management requires a native Windows build host and target",
        ).step);
        const windows_soak = b.step(
            "windows-soak",
            "Run bounded Windows UDP/RSS soak and renewal plateau test",
        );
        windows_soak.dependOn(&b.addFail(
            "windows-soak requires a native Windows build host and target",
        ).step);
        const windows_storage_fault = b.step(
            "windows-storage-fault",
            "Run Windows storage migration/write interruption recovery tests",
        );
        windows_storage_fault.dependOn(&b.addFail(
            "windows-storage-fault requires a native Windows build host and target",
        ).step);
        const windows_management_integration = b.step(
            "windows-management-integration",
            "Run Windows authenticated torrent-policy management tests",
        );
        windows_management_integration.dependOn(&b.addFail(
            "windows-management-integration requires a native Windows build host and target",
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
    const posix_http3 = b.step(
        "posix-http3",
        "Run HTTP/3 (QUIC) + post-quantum TLS integration tests (needs curl with HTTP3)",
    );
    const posix_tls = b.step(
        "posix-tls",
        "Run POSIX native TLS 1.2/1.3 interoperability tests",
    );
    const posix_remote_management = b.step(
        "posix-remote-management",
        "Run POSIX TLS-only remote management integration tests",
    );
    if (builtin.os.tag != .windows and target.result.os.tag == builtin.os.tag) {
        const integration = b.addSystemCommand(&.{
            "python3",
        });
        integration.addFileArg(b.path("tests/posix_integration.py"));
        integration.addArg("--executable");
        integration.addArtifactArg(test_driver);
        posix_integration.dependOn(&integration.step);

        const remote_management = b.addSystemCommand(&.{
            "python3",
        });
        remote_management.addFileArg(b.path(
            "tests/posix_remote_management.py",
        ));
        remote_management.addArg("--executable");
        remote_management.addArtifactArg(test_driver);
        posix_remote_management.dependOn(&remote_management.step);
        posix_integration.dependOn(&remote_management.step);

        const operations = b.addSystemCommand(&.{"python3"});
        operations.addFileArg(b.path("tests/management_operations.py"));
        operations.addArg("--executable");
        operations.addArtifactArg(test_driver);
        posix_integration.dependOn(&operations.step);

        const overload = b.addSystemCommand(&.{
            "python3",
        });
        overload.addFileArg(b.path("tests/posix_overload.py"));
        overload.addArg("--executable");
        overload.addArtifactArg(test_driver);
        overload.addArg("--loadgen");
        overload.addArtifactArg(loadgen);
        posix_overload.dependOn(&overload.step);

        const tls_integration = b.addSystemCommand(&.{
            "python3",
        });
        tls_integration.addFileArg(b.path("tests/posix_tls_integration.py"));
        tls_integration.addArg("--executable");
        tls_integration.addArtifactArg(test_driver);
        posix_tls.dependOn(&tls_integration.step);
        const tls13_integration = b.addSystemCommand(&.{
            "python3",
        });
        tls13_integration.addFileArg(b.path(
            "tests/posix_tls_integration.py",
        ));
        tls13_integration.addArg("--executable");
        tls13_integration.addArtifactArg(test_driver);
        tls13_integration.addArgs(&.{
            "--port",
            "16970",
            "--admin-port",
            "19091",
            "--minimum-version",
            "tls1_3",
        });
        posix_tls.dependOn(&tls13_integration.step);
        if (http3) {
            const http3_integration = b.addSystemCommand(&.{"python3"});
            http3_integration.addFileArg(b.path("tests/posix_http3.py"));
            http3_integration.addArg("--executable");
            http3_integration.addArtifactArg(test_driver);
            posix_http3.dependOn(&http3_integration.step);
        } else {
            posix_http3.dependOn(&b.addFail("posix-http3 requires -Dhttp3=true").step);
        }

        const storage_fault = b.addSystemCommand(&.{
            "python3",
        });
        storage_fault.addFileArg(b.path("tests/posix_storage_fault.py"));
        storage_fault.addArg("--executable");
        storage_fault.addArtifactArg(test_driver);
        storage_fault.addArg("--helper");
        storage_fault.addArtifactArg(storage_fault_helper);
        const posix_storage_fault = b.step(
            "posix-storage-fault",
            "Run POSIX storage migration/write interruption recovery tests",
        );
        posix_storage_fault.dependOn(&storage_fault.step);
    } else {
        posix_integration.dependOn(&b.addFail(
            "posix-integration requires a native POSIX build host and target",
        ).step);
        posix_overload.dependOn(&b.addFail(
            "posix-overload requires a native POSIX build host and target",
        ).step);
        posix_http3.dependOn(&b.addFail(
            "posix-http3 requires a native POSIX build host and target",
        ).step);
        posix_tls.dependOn(&b.addFail(
            "posix-tls requires a native POSIX build host and target",
        ).step);
        posix_remote_management.dependOn(&b.addFail(
            "posix-remote-management requires a native POSIX build host and target",
        ).step);
        const posix_storage_fault = b.step(
            "posix-storage-fault",
            "Run POSIX storage migration/write interruption recovery tests",
        );
        posix_storage_fault.dependOn(&b.addFail(
            "posix-storage-fault requires a native POSIX build host and target",
        ).step);
    }
}

fn addProfileBuildSteps(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    http3: bool,
    tls_backend: TlsBackend,
    webui: bool,
) void {
    const profiles = [_]struct {
        step_name: []const u8,
        description: []const u8,
        optimize: std.lang.Optimize,
    }{
        .{
            .step_name = "debug",
            .description = "Build the debuggable ZOpenTracker profile",
            .optimize = .debug,
        },
        .{
            .step_name = "release-small",
            .description = "Build the size-optimized ZOpenTracker profile",
            .optimize = .small,
        },
        .{
            .step_name = "release-fast",
            .description = "Build the throughput-optimized ZOpenTracker profile",
            .optimize = .fast,
        },
    };
    const target_directory = b.fmt(
        "{s}-{s}",
        .{ @tagName(target.result.os.tag), @tagName(target.result.cpu.arch) },
    );

    for (profiles) |profile| {
        const profile_mod = b.createModule(.{
            .root_source_file = b.path("src/root.zig"),
            .target = target,
            .optimize = profile.optimize,
        });
        addStorage(b, profile_mod, target, profile.optimize);
        addTls(b, profile_mod, target, profile.optimize, tls_backend);
        addHttp3(b, profile_mod, http3, tls_backend);
        addFeatures(b, profile_mod, webui);
        if (target.result.os.tag == .windows)
            addWindowsSystemLibraries(profile_mod);

        const profile_exe = b.addExecutable(.{
            .name = "zopentracker",
            .root_module = b.createModule(.{
                .root_source_file = b.path("src/main.zig"),
                .target = target,
                .optimize = profile.optimize,
                .strip = profile.optimize != .debug,
                .imports = &.{
                    .{ .name = "zopentracker", .module = profile_mod },
                },
            }),
        });
        const destination = if (profile.optimize == .debug)
            b.fmt("debug/{s}/bin", .{target_directory})
        else
            b.fmt(
                "release/{s}/{s}/bin",
                .{ profile.step_name, target_directory },
            );
        const install = b.addInstallArtifact(profile_exe, .{
            .dest_dir = .{ .override = .{ .custom = destination } },
            .pdb_dir = if (profile.optimize == .debug and
                target.result.os.tag == .windows)
                .{ .override = .{ .custom = destination } }
            else
                .disabled,
        });
        const step = b.step(profile.step_name, profile.description);
        step.dependOn(&install.step);
    }
}

/// libmdbx 0.14.4 (Apache-2.0), the embedded control-plane store.
/// See docs/storage.md and tools/verify_vendor.py for provenance.
fn addStorage(
    b: *std.Build,
    module: *std.Build.Module,
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
) void {
    const mdbx_path = "vendor/libmdbx-0.14.4";
    const include = b.path(mdbx_path);
    // Zig's generic glibc headers expose sys/cachectl.h, which includes the
    // MIPS-only asm/cachectl.h. An empty shim keeps the upstream source
    // unmodified.
    const shim = b.path("src/storage/c");
    const translate = b.addTranslateC(.{
        .root_source_file = b.path(mdbx_path ++ "/mdbx.h"),
        .target = target,
        .optimize = optimize,
    });
    translate.addIncludePath(include);
    module.addImport("mdbx", translate.createModule());

    module.link_libc = true;
    module.addIncludePath(include);
    module.addIncludePath(shim);
    const base_flags = [_][]const u8{
        "-std=gnu11",
        "-DNDEBUG=1",
        "-DMDBX_DEBUG=0",
        "-DMDBX_BUILD_CXX=0",
        "-DMDBX_BUILD_SHARED_LIBRARY=0",
        "-DMDBX_BUILD_TIMESTAMP=\"unknown\"",
        "-DMDBX_BUILD_FLAGS=\"zig\"",
        "-DMDBX_BUILD_COMPILER=\"zig\"",
        "-DMDBX_BUILD_TARGET=\"zig\"",
        // libmdbx performs deliberate unaligned accesses on
        // architectures that allow them (MDBX_UNALIGNED_OK).
        "-fno-sanitize=alignment",
    };
    // Per-function sections let the release linker drop unused entry
    // points; Zig's self-hosted Debug linker drops the symbols instead.
    const section_flags: []const []const u8 = if (optimize == .debug)
        &base_flags
    else
        &(base_flags ++ [_][]const u8{ "-ffunction-sections", "-fdata-sections" });
    // libmdbx's fallback SEH for non-MSVC Windows compilers patches the x86
    // `Eip`/`Rip` context register and fails to compile for aarch64. Clang
    // implements `__try`/`__except` there, so use native SEH on that target.
    const flags: []const []const u8 = if (target.result.os.tag == .windows and
        target.result.cpu.arch == .aarch64)
        std.mem.concat(b.allocator, []const u8, &.{
            section_flags,
            &.{ "-DMDBX_NATIVE_SEH=1", "-fms-extensions" },
        }) catch @panic("OOM")
    else
        section_flags;
    module.addCSourceFile(.{
        .file = b.path(mdbx_path ++ "/mdbx.c"),
        .flags = flags,
    });
    if (target.result.os.tag == .windows) {
        module.linkSystemLibrary("ntdll", .{});
        module.linkSystemLibrary("advapi32", .{});
    }
}

fn addWindowsSystemLibraries(module: *std.Build.Module) void {
    module.linkSystemLibrary("ws2_32", .{});
    module.linkSystemLibrary("bcrypt", .{});
    module.linkSystemLibrary("advapi32", .{});
}

const TlsBackend = enum { mbedtls, openssl };

/// `-Dtls12`, read once in build() and applied by every addMbedTls call.
var mbedtls_tls12: bool = true;

fn addTls(
    b: *std.Build,
    module: *std.Build.Module,
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
    backend: TlsBackend,
) void {
    switch (backend) {
        .mbedtls => addMbedTls(b, module, target, optimize),
        .openssl => addOpenSslTls(b, module, target, optimize),
    }
}

/// System OpenSSL (3.5+, dynamically linked) behind the same zot_tls_* shim
/// API as Mbed TLS. Gives TCP TLS the X25519MLKEM768 hybrid group.
fn addOpenSslTls(
    b: *std.Build,
    module: *std.Build.Module,
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
) void {
    // Pure Zig backend (src/tls/openssl_shim.zig) over translate-c'd
    // OpenSSL headers; the include list is generated, no C file is kept.
    const headers = b.addWriteFiles().add("openssl_imports.h",
        \\#include <openssl/bio.h>
        \\#include <openssl/encoder.h>
        \\#include <openssl/err.h>
        \\#include <openssl/evp.h>
        \\#include <openssl/opensslv.h>
        \\#include <openssl/pem.h>
        \\#include <openssl/quic.h>
        \\#include <openssl/rand.h>
        \\#include <openssl/ssl.h>
        \\#include <openssl/x509.h>
        \\#include <openssl/x509v3.h>
        \\#include <sys/socket.h>
        \\
    );
    const translate = b.addTranslateC(.{
        .root_source_file = headers,
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    translate.defineCMacro("OPENSSL_NO_DEPRECATED_3_0", null);
    const openssl_c = translate.createModule();
    openssl_c.linkSystemLibrary("ssl", .{});
    openssl_c.linkSystemLibrary("crypto", .{});
    const backend = b.createModule(.{
        .root_source_file = b.path("src/tls/openssl_shim.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{.{ .name = "openssl_c", .module = openssl_c }},
    });
    backend.linkSystemLibrary("ssl", .{});
    backend.linkSystemLibrary("crypto", .{});
    module.addImport("tls_backend", backend);
    module.link_libc = true;
    module.linkSystemLibrary("pthread", .{});
    module.linkSystemLibrary("ssl", .{});
    module.linkSystemLibrary("crypto", .{});
}

fn addMbedTls(
    b: *std.Build,
    module: *std.Build.Module,
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
) void {
    const tls_path = "vendor/mbedtls-4.3.0";
    const vendor = b.path(tls_path);
    const shim_include = b.path("src/tls");
    const include = b.path(tls_path ++ "/include");
    const library = b.path(tls_path ++ "/library");
    const psa = b.path(tls_path ++ "/tf-psa-crypto");
    const psa_include = b.path(tls_path ++ "/tf-psa-crypto/include");
    const builtin_include = b.path(
        tls_path ++ "/tf-psa-crypto/drivers/builtin/include",
    );

    // The backend glue is Zig (src/tls/mbedtls_shim.zig); only the vendored
    // library is C. translate-c sees the same user config defines as the
    // library build so struct layouts agree.
    const headers = b.addWriteFiles().add("mbedtls_imports.h",
        \\#include "mbedtls/error.h"
        \\#include "mbedtls/net_sockets.h"
        \\#include "mbedtls/oid.h"
        \\#include "mbedtls/pk.h"
        \\#include "mbedtls/ssl.h"
        \\#include "mbedtls/ssl_ciphersuites.h"
        \\#include "mbedtls/version.h"
        \\#include "mbedtls/x509_crt.h"
        \\#include "psa/crypto.h"
        \\#include "tf-psa-crypto/build_info.h"
        \\
    );
    const translate = b.addTranslateC(.{
        .root_source_file = headers,
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    translate.addIncludePath(shim_include);
    translate.addIncludePath(include);
    translate.addIncludePath(psa_include);
    translate.addIncludePath(builtin_include);
    translate.addIncludePath(b.path(tls_path ++ "/tf-psa-crypto/drivers/pqcp/include"));
    translate.addIncludePath(b.path(tls_path ++ "/tf-psa-crypto/drivers/everest/include"));
    translate.defineCMacro("MBEDTLS_USER_CONFIG_FILE", "\"zopentracker_mbedtls_user_config.h\"");
    translate.defineCMacro("TF_PSA_CRYPTO_USER_CONFIG_FILE", "\"zopentracker_psa_crypto_user_config.h\"");
    if (!mbedtls_tls12) translate.defineCMacro("ZOT_TLS_NO_TLS12", null);
    module.addImport("tls_backend", b.createModule(.{
        .root_source_file = b.path("src/tls/mbedtls_shim.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{.{ .name = "mbedtls_c", .module = translate.createModule() }},
    }));

    module.link_libc = true;
    module.linkSystemLibrary("pthread", .{});
    module.addIncludePath(shim_include);
    module.addIncludePath(include);
    module.addIncludePath(library);
    module.addIncludePath(psa_include);
    module.addIncludePath(builtin_include);
    module.addIncludePath(b.path(tls_path ++ "/tf-psa-crypto/drivers/pqcp/include"));
    module.addIncludePath(b.path(
        tls_path ++ "/tf-psa-crypto/drivers/builtin/src",
    ));
    module.addIncludePath(b.path(
        tls_path ++ "/tf-psa-crypto/core",
    ));
    module.addIncludePath(b.path(
        tls_path ++ "/tf-psa-crypto/dispatch",
    ));
    module.addIncludePath(b.path(
        tls_path ++ "/tf-psa-crypto/drivers/everest/include",
    ));
    module.addIncludePath(b.path(
        tls_path ++ "/tf-psa-crypto/drivers/everest/include/tf-psa-crypto/private/everest",
    ));
    module.addIncludePath(b.path(
        tls_path ++ "/tf-psa-crypto/drivers/everest/include/tf-psa-crypto/private/everest/kremlib",
    ));
    module.addIncludePath(b.path(
        tls_path ++ "/tf-psa-crypto/drivers/p256-m",
    ));
    module.addIncludePath(b.path(
        tls_path ++ "/tf-psa-crypto/drivers/p256-m/p256-m",
    ));
    module.addIncludePath(b.path(
        tls_path ++ "/tf-psa-crypto/extras",
    ));
    module.addIncludePath(b.path(
        tls_path ++ "/tf-psa-crypto/platform",
    ));
    module.addIncludePath(b.path(
        tls_path ++ "/tf-psa-crypto/utilities",
    ));
    module.addIncludePath(psa);

    const base_flags = [_][]const u8{
        "-std=c99",
        "-DMBEDTLS_USER_CONFIG_FILE=\"zopentracker_mbedtls_user_config.h\"",
        "-DTF_PSA_CRYPTO_USER_CONFIG_FILE=\"zopentracker_psa_crypto_user_config.h\"",
        "-Wno-unused-function",
        "-Wno-unused-parameter",
        // One section per function/object so the linker's section GC drops
        // the many library entry points the tracker never calls.
        "-ffunction-sections",
        "-fdata-sections",
    };
    const flags: []const []const u8 = if (mbedtls_tls12)
        &base_flags
    else
        &(base_flags ++ [_][]const u8{"-DZOT_TLS_NO_TLS12"});
    module.addCSourceFiles(.{
        .root = vendor,
        .files = &.{
            "library/error.c",
            "library/mbedtls_config.c",
            "library/mps_reader.c",
            "library/mps_trace.c",
            "library/ssl_ciphersuites.c",
            "library/ssl_debug_helpers_generated.c",
            "library/ssl_msg.c",
            "library/ssl_tls.c",
            "library/ssl_tls12_server.c",
            "library/ssl_tls13_generic.c",
            "library/ssl_tls13_keys.c",
            "library/ssl_tls13_server.c",
            "library/x509_create.c",
            "library/x509_crt.c",
            "library/x509_oid.c",
            "library/x509.c",
            "library/x509write_crt.c",
            "library/x509write.c",
            "tf-psa-crypto/core/psa_crypto_client.c",
            "tf-psa-crypto/core/psa_crypto_driver_wrappers_no_static.c",
            "tf-psa-crypto/core/psa_crypto_random.c",
            "tf-psa-crypto/core/psa_crypto_slot_management.c",
            "tf-psa-crypto/core/psa_crypto_storage.c",
            "tf-psa-crypto/core/psa_its_file.c",
            "tf-psa-crypto/core/psa_crypto.c",
            "tf-psa-crypto/core/psa_util.c",
            "tf-psa-crypto/core/tf_psa_crypto_config.c",
            "tf-psa-crypto/drivers/builtin/src/aes.c",
            "tf-psa-crypto/drivers/builtin/src/aesce.c",
            "tf-psa-crypto/drivers/builtin/src/aesni.c",
            "tf-psa-crypto/drivers/builtin/src/bignum_core.c",
            "tf-psa-crypto/drivers/builtin/src/bignum_mod_raw.c",
            "tf-psa-crypto/drivers/builtin/src/bignum_mod.c",
            "tf-psa-crypto/drivers/builtin/src/bignum.c",
            "tf-psa-crypto/drivers/builtin/src/block_cipher.c",
            "tf-psa-crypto/drivers/builtin/src/chacha20_neon.c",
            "tf-psa-crypto/drivers/builtin/src/chacha20.c",
            "tf-psa-crypto/drivers/builtin/src/chachapoly.c",
            "tf-psa-crypto/drivers/builtin/src/cipher_wrap.c",
            "tf-psa-crypto/drivers/builtin/src/cipher.c",
            "tf-psa-crypto/drivers/builtin/src/ctr_drbg.c",
            "tf-psa-crypto/drivers/builtin/src/ecdsa.c",
            "tf-psa-crypto/drivers/builtin/src/ecp_curves.c",
            "tf-psa-crypto/drivers/builtin/src/ecp.c",
            "tf-psa-crypto/drivers/builtin/src/entropy_poll.c",
            "tf-psa-crypto/drivers/builtin/src/entropy.c",
            "tf-psa-crypto/drivers/builtin/src/gcm.c",
            "tf-psa-crypto/drivers/builtin/src/poly1305.c",
            "tf-psa-crypto/drivers/builtin/src/psa_crypto_aead.c",
            "tf-psa-crypto/drivers/builtin/src/psa_crypto_cipher.c",
            "tf-psa-crypto/drivers/builtin/src/psa_crypto_ecp.c",
            "tf-psa-crypto/drivers/builtin/src/psa_crypto_hash.c",
            "tf-psa-crypto/drivers/builtin/src/psa_crypto_mac.c",
            "tf-psa-crypto/drivers/builtin/src/psa_crypto_rsa.c",
            "tf-psa-crypto/drivers/builtin/src/psa_util_internal.c",
            "tf-psa-crypto/drivers/builtin/src/rsa_alt_helpers.c",
            "tf-psa-crypto/drivers/builtin/src/rsa.c",
            "tf-psa-crypto/drivers/builtin/src/sha1.c",
            "tf-psa-crypto/drivers/builtin/src/sha256.c",
            "tf-psa-crypto/drivers/builtin/src/sha512.c",
            "tf-psa-crypto/drivers/everest/library/Hacl_Curve25519_joined.c",
            "tf-psa-crypto/drivers/everest/library/x25519.c",
            "tf-psa-crypto/drivers/p256-m/p256-m_driver_entrypoints.c",
            "tf-psa-crypto/drivers/p256-m/p256-m/p256-m.c",
            "tf-psa-crypto/extras/md.c",
            "tf-psa-crypto/extras/pk_ecc.c",
            "tf-psa-crypto/extras/pk_rsa.c",
            "tf-psa-crypto/extras/pk_wrap.c",
            "tf-psa-crypto/extras/pk.c",
            "tf-psa-crypto/extras/pkparse.c",
            "tf-psa-crypto/extras/pkwrite.c",
            "tf-psa-crypto/platform/platform_util.c",
            "tf-psa-crypto/platform/platform.c",
            "tf-psa-crypto/platform/threading.c",
            "tf-psa-crypto/utilities/asn1parse.c",
            "tf-psa-crypto/utilities/asn1write.c",
            "tf-psa-crypto/utilities/base64.c",
            "tf-psa-crypto/utilities/constant_time.c",
            "tf-psa-crypto/utilities/oid.c",
            "tf-psa-crypto/utilities/pem.c",
        },
        .flags = flags,
    });
}

fn hasQuicTls(b: *std.Build) bool {
    var status: u8 = 0;
    _ = b.runAllowFail(&.{ "pkg-config", "--atleast-version=4.0.0", "openssl" }, &status, .ignore) catch return false;
    return true;
}

fn addHttp3(b: *std.Build, module: *std.Build.Module, enabled: bool, tls_backend: TlsBackend) void {
    const opts = b.addOptions();
    opts.addOption(bool, "http3", enabled);
    opts.addOption(bool, "tls_openssl", tls_backend == .openssl);
    module.addOptions("transport_options", opts);
    if (!enabled) return;
    const path = "vendor/nghttp3-1.19.0/lib";
    module.addIncludePath(b.path(path ++ "/includes"));
    // The HTTP/3 engine is Zig (src/runtime/http3.zig); only the vendored
    // nghttp3 library itself is C, consumed through translate-c.
    const translate = b.addTranslateC(.{
        .root_source_file = b.path(path ++ "/includes/nghttp3/nghttp3.h"),
        .target = module.resolved_target.?,
        .optimize = module.optimize.?,
        .link_libc = true,
    });
    translate.addIncludePath(b.path(path ++ "/includes"));
    translate.defineCMacro("NGHTTP3_STATICLIB", null);
    module.addImport("nghttp3_c", translate.createModule());
    module.addCSourceFiles(.{
        .root = b.path(path),
        .files = &.{
            "sfparse/sfparse.c",
            "nghttp3_balloc.c",
            "nghttp3_buf.c",
            "nghttp3_callbacks.c",
            "nghttp3_conn.c",
            "nghttp3_conv.c",
            "nghttp3_debug.c",
            "nghttp3_err.c",
            "nghttp3_frame.c",
            "nghttp3_gaptr.c",
            "nghttp3_http.c",
            "nghttp3_idtr.c",
            "nghttp3_ksl.c",
            "nghttp3_map.c",
            "nghttp3_mem.c",
            "nghttp3_objalloc.c",
            "nghttp3_opl.c",
            "nghttp3_pq.c",
            "nghttp3_qpack.c",
            "nghttp3_qpack_huffman.c",
            "nghttp3_qpack_huffman_data.c",
            "nghttp3_range.c",
            "nghttp3_ratelim.c",
            "nghttp3_rcbuf.c",
            "nghttp3_ringbuf.c",
            "nghttp3_settings.c",
            "nghttp3_str.c",
            "nghttp3_stream.c",
            "nghttp3_tnode.c",
            "nghttp3_unreachable.c",
            "nghttp3_vec.c",
            "nghttp3_version.c",
        },
        .flags = &.{ "-std=c11", "-DNGHTTP3_STATICLIB", "-DHAVE_ARPA_INET_H", "-DNDEBUG", "-ffunction-sections", "-fdata-sections" },
    });
}

const Profile = enum { standalone, embedded };

/// Compile-time features visible to the service as `@import("features")`.
fn addFeatures(b: *std.Build, module: *std.Build.Module, webui: bool) void {
    addFeatureOptions(b, module, webui, false);
}

/// `embedded`: the library profile, which keeps the UDP path minimal
/// (one blocking worker loop, no io_uring, no batching) unless configured.
fn addFeatureOptions(b: *std.Build, module: *std.Build.Module, webui: bool, embedded: bool) void {
    const options = b.addOptions();
    options.addOption(bool, "webui", webui);
    options.addOption(bool, "embedded", embedded);
    module.addOptions("features", options);
    module.addOptions("build_version", version_options.?);
}

// ---------------------------------------------------------------------------
// Versioning (docs/releasing.md). `build.zig.zon` `.version` is the single
// source of truth; the resolved version reaches the code as
// `@import("build_version")` and is read through src/version.zig.

const zon = @import("build.zig.zon");

/// The `build_version` options module, created once in build().
var version_options: ?*std.Build.Step.Options = null;

/// Resolves the full semantic version of this build:
///
/// * `-Dversion=X.Y.Z[-pre][+build]` wins. Its X.Y.Z must equal
///   build.zig.zon, so an override can only add pre-release or build
///   metadata (release builds pass the tag, CI may pass `-rc.N`).
/// * Otherwise, in a git checkout whose top level is this build root:
///   - on a clean `vX.Y.Z` tag equal to build.zig.zon: `X.Y.Z`;
///   - after the last release tag, with build.zig.zon already bumped:
///     `X.Y.Z-dev.N+gHASH` (N commits since that tag, or since the root
///     commit when there is no tag), which sorts before the release;
///   - after the tag of the same version (build.zig.zon not bumped yet):
///     `X.Y.Z+dev.N.gHASH`, which does not claim a pre-release;
///   - `.dirty` is appended to the build metadata for uncommitted changes.
/// * Without git (source archive, package cache): build.zig.zon verbatim.
fn addVersionOptions(b: *std.Build) *std.Build.Step.Options {
    const base = std.SemanticVersion.parse(zon.version) catch
        std.debug.panic("build.zig.zon .version \"{s}\" is not a semantic version", .{zon.version});
    if (base.pre != null or base.build != null)
        std.debug.panic("build.zig.zon .version must be plain X.Y.Z, found \"{s}\"", .{zon.version});

    const git = gitState(b);
    const override = b.option(
        []const u8,
        "version",
        "Override the reported version (semver; X.Y.Z must equal build.zig.zon, e.g. 0.3.0-rc.1+ci.42)",
    );
    const string: []const u8 = if (override) |text| blk: {
        const parsed = std.SemanticVersion.parse(text) catch
            std.debug.panic("-Dversion=\"{s}\" is not a semantic version", .{text});
        if (parsed.major != base.major or parsed.minor != base.minor or parsed.patch != base.patch)
            std.debug.panic(
                "-Dversion=\"{s}\" must keep build.zig.zon's {s}; bump build.zig.zon instead",
                .{ text, zon.version },
            );
        break :blk text;
    } else if (git) |state| blk: {
        const dirty: []const u8 = if (state.dirty) ".dirty" else "";
        if (state.tag) |tag| {
            const tag_version = std.SemanticVersion.parse(tag[1..]) catch break :blk zon.version;
            if (tag_version.order(base) == .eq) {
                if (state.distance == 0)
                    break :blk if (state.dirty) b.fmt("{s}+dirty", .{zon.version}) else zon.version;
                break :blk b.fmt("{s}+dev.{d}.g{s}{s}", .{ zon.version, state.distance, state.commit, dirty });
            }
        }
        break :blk b.fmt("{s}-dev.{d}+g{s}{s}", .{ zon.version, state.distance, state.commit, dirty });
    } else zon.version;
    // Re-validate the composed string; a bad hash or tag must not reach the binary.
    _ = std.SemanticVersion.parse(string) catch
        std.debug.panic("resolved version \"{s}\" is not a semantic version", .{string});

    const options = b.addOptions();
    options.addOption([]const u8, "string", string);
    options.addOption([]const u8, "commit", if (git) |state| state.commit else "");
    return options;
}

const GitState = struct {
    commit: []const u8,
    /// Nearest `vX.Y.Z` tag reachable from HEAD, if any.
    tag: ?[]const u8,
    /// Commits since `tag` (or since the root commit when there is none).
    distance: u64,
    dirty: bool,
};

fn gitState(b: *std.Build) ?GitState {
    const root = b.root.joinString(b.allocator, ".") catch @panic("OOM");
    // Only describe our own repository, never an enclosing one (for
    // example a host project that vendors this package as a subdirectory):
    // the prefix of the build root inside the work tree must be empty.
    const prefix = gitOutput(b, &.{ "git", "-C", root, "rev-parse", "--show-prefix" }) orelse return null;
    if (prefix.len != 0) return null;
    const commit = gitOutput(b, &.{ "git", "-C", root, "rev-parse", "--short=12", "HEAD" }) orelse return null;
    const dirty = if (gitOutput(b, &.{ "git", "-C", root, "status", "--porcelain", "--untracked-files=no" })) |out|
        out.len != 0
    else
        false;
    if (gitOutput(b, &.{ "git", "-C", root, "describe", "--tags", "--long", "--abbrev=12", "--match", "v[0-9]*.[0-9]*.[0-9]*" })) |describe| {
        // vX.Y.Z-N-gHASH
        var parts = std.mem.splitBackwardsScalar(u8, describe, '-');
        _ = parts.next(); // gHASH
        const count = parts.next() orelse return null;
        const tag = parts.rest();
        const distance = std.fmt.parseUnsigned(u64, count, 10) catch return null;
        return .{ .commit = commit, .tag = tag, .distance = distance, .dirty = dirty };
    }
    const count = gitOutput(b, &.{ "git", "-C", root, "rev-list", "--count", "HEAD" }) orelse return null;
    const distance = std.fmt.parseUnsigned(u64, count, 10) catch return null;
    return .{ .commit = commit, .tag = null, .distance = distance, .dirty = dirty };
}

fn gitOutput(b: *std.Build, argv: []const []const u8) ?[]const u8 {
    var code: u8 = 0;
    const out = b.runAllowFail(argv, &code, .ignore) catch return null;
    return std.mem.trim(u8, out, " \t\r\n");
}

/// The embedded profile: the full service (store, accounting, TLS tracker)
/// as a library whose management is reached in-process through
/// `zopentracker.host` (Zig) or `zopentracker.h` (C). It never contains the
/// WebUI assets and opens a management listener only if its configuration
/// enables one.
fn addEmbeddedSteps(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
    http3: bool,
    tls_backend: TlsBackend,
    profile: Profile,
    standalone: *std.Build.Step.Compile,
    webui: bool,
    strip: bool,
) *std.Build.Step {
    const host_mod = b.addModule("zopentracker-embedded", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    addStorage(b, host_mod, target, optimize);
    addTls(b, host_mod, target, optimize, tls_backend);
    addHttp3(b, host_mod, http3, tls_backend);
    addFeatureOptions(b, host_mod, false, true);
    if (target.result.os.tag == .windows)
        addWindowsSystemLibraries(host_mod);

    const library = b.addLibrary(.{
        .name = "zopentracker",
        .linkage = .static,
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/capi.zig"),
            .target = target,
            .optimize = optimize,
            .strip = strip,
            .imports = &.{.{ .name = "zopentracker", .module = host_mod }},
        }),
    });
    library.installHeader(b.path("include/zopentracker.h"), "zopentracker.h");
    const install_library = b.addInstallArtifact(library, .{});
    const library_step = b.step(
        "embedded",
        "Install the embedded static library and C header (no WebUI)",
    );
    library_step.dependOn(&install_library.step);
    if (profile == .embedded) b.getInstallStep().dependOn(&install_library.step);

    const host_example = b.addExecutable(.{
        .name = "embedded-host-example",
        .root_module = b.createModule(.{
            .root_source_file = b.path("examples/host.zig"),
            .target = target,
            .optimize = optimize,
            .strip = strip,
            .imports = &.{.{ .name = "zopentracker", .module = host_mod }},
        }),
    });
    const run_host = b.addRunArtifact(host_example);
    const host_step = b.step(
        "example-host",
        "Run the full service in-process and manage it through the host API",
    );
    host_step.dependOn(&run_host.step);

    // A C host's view: the translated header resolved against the library.
    const header = b.addTranslateC(.{
        .root_source_file = b.path("include/zopentracker.h"),
        .target = target,
        .optimize = optimize,
    });
    const c_example = b.addExecutable(.{
        .name = "embedded-c-abi-example",
        .root_module = b.createModule(.{
            .root_source_file = b.path("examples/host_c_abi.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "zopentracker_h", .module = header.createModule() },
                .{ .name = "build_version", .module = version_options.?.createModule() },
            },
        }),
    });
    c_example.root_module.linkLibrary(library);

    // Prove the embedded artifacts carry no WebUI bytes while the standalone
    // executable (built with -Dwebui, the default) still does.
    const scan = b.addExecutable(.{
        .name = "zopentracker-asset-scan",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/asset_scan.zig"),
            .target = b.graph.host,
            .optimize = .safe,
        }),
    });
    const test_step = b.step(
        "test-embedded",
        "Check the embedded profile excludes WebUI assets and host management works",
    );
    for ([_]*std.Build.Step.Compile{ library, host_example, c_example }) |artifact| {
        const absent = b.addRunArtifact(scan);
        absent.addArg("absent");
        absent.addArtifactArg(artifact);
        addAssetArgs(b, absent);
        test_step.dependOn(&absent.step);
    }
    if (webui) {
        const present = b.addRunArtifact(scan);
        present.addArg("present");
        present.addArtifactArg(standalone);
        addAssetArgs(b, present);
        test_step.dependOn(&present.step);
    }
    // Foreign targets are compiled and scanned; the hosts run natively only.
    if (target.query.isNative()) {
        test_step.dependOn(&run_host.step);
        test_step.dependOn(&b.addRunArtifact(c_example).step);
    }
    return test_step;
}

fn addAssetArgs(b: *std.Build, run: *std.Build.Step.Run) void {
    run.addFileArg(b.path("src/admin/index.html"));
    run.addFileArg(b.path("src/admin/app.css"));
    run.addFileArg(b.path("src/admin/app.bundle"));
}
