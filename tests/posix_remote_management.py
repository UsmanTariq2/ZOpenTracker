#!/usr/bin/env python3

import argparse
import concurrent.futures
import json
import os
import re
import socket
import ssl
import subprocess
import tempfile
import time
from pathlib import Path


def free_ipv6_port() -> int:
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as listener:
        listener.bind(("::1", 0))
        return int(listener.getsockname()[1])


def run_cli(
    executable: Path,
    arguments: list[str],
    environment: dict[str, str],
    *,
    token: str | None = None,
    expect_success: bool | None = True,
) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        [str(executable), *arguments, "--json"],
        input=None if token is None else token + "\n",
        text=True,
        capture_output=True,
        env=environment,
        timeout=15,
        check=False,
    )
    if expect_success is True and result.returncode != 0:
        raise AssertionError(
            f"CLI failed ({' '.join(arguments)}): "
            f"{result.stdout}\n{result.stderr}"
        )
    if expect_success is False and result.returncode == 0:
        raise AssertionError(
            f"CLI unexpectedly succeeded ({' '.join(arguments)}): "
            f"{result.stdout}"
        )
    return result


def cli_output(result: subprocess.CompletedProcess[str]) -> str:
    return result.stdout + result.stderr


def metric_value(text: str, name: str) -> int:
    match = re.search(rf"(?m)^{re.escape(name)} ([0-9]+)$", text)
    if match is None:
        raise AssertionError(f"remote metrics omitted {name}")
    return int(match.group(1))


def tls_get(
    port: int,
    path: str,
    ca_file: Path,
    token: str | None = None,
) -> tuple[int, bytes]:
    context = ssl.create_default_context(cafile=str(ca_file))
    with socket.create_connection(("::1", port), timeout=3) as plain:
        with context.wrap_socket(
            plain,
            server_hostname="localhost",
        ) as stream:
            authorization = (
                b""
                if token is None
                else f"Authorization: Bearer {token}\r\n".encode("ascii")
            )
            stream.sendall(
                b"GET "
                + path.encode("ascii")
                + b" HTTP/1.1\r\nHost: localhost\r\n"
                + authorization
                + b"Connection: close\r\n\r\n"
            )
            response = bytearray()
            while True:
                chunk = stream.recv(4096)
                if not chunk:
                    break
                response.extend(chunk)
    first_line = bytes(response).split(b"\r\n", 1)[0]
    match = re.fullmatch(rb"HTTP/1\.1 ([0-9]{3}) .+", first_line)
    if match is None:
        raise AssertionError(f"invalid management response: {first_line!r}")
    return int(match.group(1)), bytes(response)


def tls_oversized_body(port: int, ca_file: Path) -> int:
    context = ssl.create_default_context(cafile=str(ca_file))
    with socket.create_connection(("::1", port), timeout=3) as plain:
        with context.wrap_socket(
            plain,
            server_hostname="localhost",
        ) as stream:
            stream.sendall(
                b"POST /admin/v1/reload HTTP/1.1\r\n"
                b"Host: localhost\r\n"
                b"Content-Type: application/json\r\n"
                b"Content-Length: 65537\r\n"
                b"Connection: close\r\n\r\n"
            )
            response = bytearray()
            while True:
                chunk = stream.recv(4096)
                if not chunk:
                    break
                response.extend(chunk)
    first_line = bytes(response).split(b"\r\n", 1)[0]
    match = re.fullmatch(rb"HTTP/1\.1 ([0-9]{3}) .+", first_line)
    if match is None:
        raise AssertionError(f"invalid management response: {first_line!r}")
    return int(match.group(1))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--executable", required=True, type=Path)
    args = parser.parse_args()
    executable = args.executable.resolve()
    if not executable.is_file():
        raise SystemExit(f"tracker executable not found: {executable}")
    if os.name == "nt":
        raise SystemExit("POSIX remote management integration needs POSIX")

    with tempfile.TemporaryDirectory(
        prefix="zopentracker-remote-management-"
    ) as temporary:
        root = Path(temporary)
        data = root / "data"
        profiles = root / "profiles"
        certificate = root / "management-chain.pem"
        private_key = root / "management-key.pem"
        wrong_certificate = root / "wrong-chain.pem"
        wrong_key = root / "wrong-key.pem"
        environment = os.environ.copy()
        environment["XDG_CONFIG_HOME"] = str(profiles)

        initialized = run_cli(
            executable,
            [
                "init",
                "--data-dir",
                str(data),
                "--admin-name",
                "remote-primary",
                "--plaintext",
            ],
            environment,
        )
        token_match = re.search(
            r"admin token \(show once\): ([0-9a-f]{64})",
            cli_output(initialized),
        )
        if token_match is None:
            raise AssertionError("bootstrap omitted administrator token")
        primary_token = token_match.group(1)
        run_cli(
            executable,
            [
                "tls",
                "generate-self-signed",
                "--hostname",
                "localhost",
                "--days",
                "2",
                "--cert-out",
                str(certificate),
                "--key-out",
                str(private_key),
            ],
            environment,
        )
        run_cli(
            executable,
            [
                "tls",
                "generate-self-signed",
                "--hostname",
                "wrong.invalid",
                "--days",
                "2",
                "--cert-out",
                str(wrong_certificate),
                "--key-out",
                str(wrong_key),
            ],
            environment,
        )

        ports: set[int] = set()
        while len(ports) < 3:
            ports.add(free_ipv6_port())
        tracker_port, admin_port, management_port = ports
        config_path = data / "zopentracker.json"
        config = json.loads(config_path.read_text(encoding="utf-8"))
        config["network"].update(
            {
                "mode": "ipv6_only",
                "bind": "::1",
                "tracker_tcp_port": tracker_port,
                "tracker_udp_port": tracker_port,
                "tcp_workers": 2,
            }
        )
        config["admin"] = {
            "enabled": True,
            "bind": "::1",
            "port": admin_port,
        }
        config["management"] = {
            "remote_enabled": True,
            "bind": "::",
            "port": management_port,
            "network_mode": "dual_stack",
            "tcp_backlog": 16,
            "workers": 2,
            "max_connections": 2,
            "header_timeout_seconds": 2,
            "write_timeout_seconds": 2,
            "requests_per_second": 1,
            "burst": 64,
            "max_source_prefixes": 64,
            "principal_requests_per_second": 1,
            "principal_burst": 16,
            "max_principals": 64,
            "tls": {
                "certificate_chain_file": str(certificate),
                "private_key_file": str(private_key),
                "minimum_version": "tls1_2",
                "handshake_timeout_seconds": 2,
                "max_concurrent_handshakes": 2,
            },
        }
        config_path.write_text(
            json.dumps(config, indent=2),
            encoding="utf-8",
        )

        process = subprocess.Popen(
            [str(executable), "--config", str(config_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=environment,
        )
        try:
            for _ in range(80):
                if process.poll() is not None:
                    break
                try:
                    status, _ = tls_get(
                        management_port,
                        "/admin/v1/health",
                        certificate,
                    )
                    if status == 401:
                        break
                except (OSError, ssl.SSLError):
                    pass
                time.sleep(0.1)
            else:
                raise AssertionError("remote listener did not become ready")
            if process.poll() is not None:
                raise AssertionError(
                    "tracker exited during startup:\n"
                    + (process.stderr.read() if process.stderr else "")
                )

            assert tls_get(
                management_port,
                "/announce",
                certificate,
            )[0] == 404
            assert tls_get(
                management_port,
                "/metrics",
                certificate,
            )[0] == 404

            endpoint = f"https://localhost:{management_port}"
            local_endpoint = f"http://[::1]:{admin_port}"
            run_cli(
                executable,
                [
                    "auth",
                    "login",
                    "--endpoint",
                    local_endpoint,
                    "--token-stdin",
                    "--profile",
                    "local-primary",
                ],
                environment,
                token=primary_token,
            )
            slow_clients: list[socket.socket] = []
            try:
                for _ in range(2):
                    client = socket.socket(
                        socket.AF_INET6,
                        socket.SOCK_STREAM,
                    )
                    client.settimeout(3)
                    client.connect(("::1", management_port))
                    slow_clients.append(client)
                time.sleep(0.25)
                saturated = run_cli(
                    executable,
                    ["metrics", "--profile", "local-primary"],
                    environment,
                )
                saturated_text = cli_output(saturated)
                if (
                    metric_value(
                        saturated_text,
                        "zopentracker_management_active_connections",
                    )
                    != 2
                    or metric_value(
                        saturated_text,
                        "zopentracker_management_active_tls_handshakes",
                    )
                    != 2
                ):
                    raise AssertionError(
                        "slow TLS clients did not occupy the bounded workers"
                    )
                run_cli(
                    executable,
                    ["health", "--profile", "local-primary"],
                    environment,
                )
            finally:
                for client in slow_clients:
                    client.close()

            held_context = ssl.create_default_context(cafile=str(certificate))
            held_streams: list[ssl.SSLSocket] = []
            try:
                for _ in range(2):
                    plain = socket.create_connection(
                        ("::1", management_port),
                        timeout=3,
                    )
                    try:
                        held_streams.append(
                            held_context.wrap_socket(
                                plain,
                                server_hostname="localhost",
                            )
                        )
                    except BaseException:
                        plain.close()
                        raise
                time.sleep(0.1)
                held_metrics = cli_output(
                    run_cli(
                        executable,
                        ["metrics", "--profile", "local-primary"],
                        environment,
                    )
                )
                if (
                    metric_value(
                        held_metrics,
                        "zopentracker_management_active_connections",
                    )
                    != 2
                    or metric_value(
                        held_metrics,
                        "zopentracker_management_active_tls_handshakes",
                    )
                    != 0
                ):
                    raise AssertionError(
                        "established management connections did not "
                        "reach capacity"
                    )
                try:
                    tls_get(
                        management_port,
                        "/admin/v1/health",
                        certificate,
                    )
                except (OSError, ssl.SSLError):
                    pass
                else:
                    raise AssertionError(
                        "management accepted a connection above capacity"
                    )
                capacity_metrics = cli_output(
                    run_cli(
                        executable,
                        ["metrics", "--profile", "local-primary"],
                        environment,
                    )
                )
                if (
                    metric_value(
                        capacity_metrics,
                        "zopentracker_management_connection_rejected_total",
                    )
                    < 1
                ):
                    raise AssertionError(
                        "management capacity rejection was not counted"
                    )
            finally:
                for stream in held_streams:
                    stream.close()

            if tls_oversized_body(management_port, certificate) != 400:
                raise AssertionError(
                    "oversized remote management body did not fail closed"
                )

            try:
                tls_get(
                    management_port,
                    "/admin/v1/health",
                    wrong_certificate,
                )
            except ssl.SSLError:
                pass
            else:
                raise AssertionError("wrong CA was accepted")

            with socket.create_connection(
                ("::1", management_port),
                timeout=3,
            ) as plain:
                plain.sendall(
                    b"GET /admin/v1/health HTTP/1.1\r\n"
                    b"Host: localhost\r\nConnection: close\r\n\r\n"
                )
                plain.settimeout(3)
                try:
                    plaintext_response = plain.recv(64)
                except (ConnectionResetError, TimeoutError):
                    plaintext_response = b""
            if plaintext_response.startswith(b"HTTP/"):
                raise AssertionError("remote listener accepted plaintext")

            run_cli(
                executable,
                [
                    "auth",
                    "login",
                    "--endpoint",
                    endpoint,
                    "--ca",
                    str(certificate),
                    "--token-stdin",
                    "--profile",
                    "remote-primary",
                ],
                environment,
                token=primary_token,
            )
            run_cli(
                executable,
                ["health", "--profile", "remote-primary"],
                environment,
            )
            metrics = run_cli(
                executable,
                ["metrics", "--profile", "remote-primary"],
                environment,
            )
            if "zopentracker_uptime_seconds" not in cli_output(metrics):
                raise AssertionError("remote metrics unavailable")
            metrics_text = cli_output(metrics)
            expected_capacity = {
                "zopentracker_management_remote_enabled": 1,
                "zopentracker_management_workers": 2,
                "zopentracker_management_max_connections": 2,
                "zopentracker_management_max_tls_handshakes": 2,
            }
            for name, expected in expected_capacity.items():
                if metric_value(metrics_text, name) != expected:
                    raise AssertionError(
                        f"{name} did not match configured capacity"
                    )
            for name in (
                "zopentracker_management_requests_total",
                "zopentracker_management_auth_failures_total",
                "zopentracker_management_tls_handshakes_total",
                "zopentracker_management_tls_handshake_failures_total",
            ):
                if metric_value(metrics_text, name) < 1:
                    raise AssertionError(f"{name} did not observe live traffic")
            run_cli(
                executable,
                [
                    "reload",
                    "--profile",
                    "remote-primary",
                    "--idempotency-key",
                    "posix-service-reload",
                ],
                environment,
            )
            run_cli(
                executable,
                [
                    "reload",
                    "--profile",
                    "remote-primary",
                    "--idempotency-key",
                    "posix-service-reload",
                ],
                environment,
            )

            created = run_cli(
                executable,
                [
                    "admin",
                    "add",
                    "--name",
                    "remote-secondary",
                    "--expires",
                    "1h",
                    "--profile",
                    "remote-primary",
                    "--idempotency-key",
                    "posix-admin-add",
                ],
                environment,
            )
            secondary_match = re.search(
                r'"token":\{"id":([0-9]+),"value":"([0-9a-f]{64})"',
                cli_output(created),
            )
            if secondary_match is None:
                raise AssertionError("secondary token omitted")
            secondary_token_id = secondary_match.group(1)
            secondary_token = secondary_match.group(2)
            run_cli(
                executable,
                [
                    "auth",
                    "login",
                    "--endpoint",
                    endpoint,
                    "--ca",
                    str(certificate),
                    "--token-stdin",
                    "--profile",
                    "remote-secondary",
                ],
                environment,
                token=secondary_token,
            )
            run_cli(
                executable,
                ["health", "--profile", "remote-secondary"],
                environment,
            )
            run_cli(
                executable,
                [
                    "admin",
                    "token",
                    "revoke",
                    secondary_token_id,
                    "--profile",
                    "remote-primary",
                    "--idempotency-key",
                    "posix-token-revoke",
                ],
                environment,
            )
            run_cli(
                executable,
                ["health", "--profile", "remote-secondary"],
                environment,
                expect_success=False,
            )
            audit = run_cli(
                executable,
                ["audit", "list", "--profile", "remote-primary"],
                environment,
            )
            if re.search(
                r'"remote_source_fingerprint":"[0-9a-f]{32}"',
                cli_output(audit),
            ) is None:
                raise AssertionError("remote audit fingerprint omitted")

            def principal_request(_: int) -> int:
                return run_cli(
                    executable,
                    ["health", "--profile", "remote-primary"],
                    environment,
                    expect_success=None,
                ).returncode

            with concurrent.futures.ThreadPoolExecutor(
                max_workers=2
            ) as executor:
                principal_results = list(
                    executor.map(principal_request, range(30))
                )
            principal_limited = any(code != 0 for code in principal_results)
            if not principal_limited:
                raise AssertionError(
                    "administrator-token rate limit did not fail closed"
                )
            rate_metrics = cli_output(
                run_cli(
                    executable,
                    ["metrics", "--profile", "local-primary"],
                    environment,
                )
            )
            if (
                metric_value(
                    rate_metrics,
                    "zopentracker_management_principal_rate_limited_total",
                )
                < 1
            ):
                raise AssertionError(
                    "principal rate-limit counter omitted live rejection"
                )

            for _ in range(100):
                try:
                    with socket.socket(
                        socket.AF_INET6,
                        socket.SOCK_STREAM,
                    ) as source_client:
                        source_client.settimeout(1)
                        source_client.connect(("::1", management_port))
                except OSError:
                    pass
            time.sleep(0.5)
            source_metrics = cli_output(
                run_cli(
                    executable,
                    ["metrics", "--profile", "local-primary"],
                    environment,
                )
            )
            if (
                metric_value(
                    source_metrics,
                    "zopentracker_management_source_rate_limited_total",
                )
                < 1
            ):
                raise AssertionError(
                    "source-prefix rate limit did not fail closed"
                )
            time.sleep(2)

            run_cli(
                executable,
                [
                    "shutdown",
                    "--profile",
                    "remote-primary",
                    "--idempotency-key",
                    "posix-service-shutdown",
                ],
                environment,
            )
            if process.wait(timeout=10) != 0:
                raise AssertionError("clean remote shutdown failed")
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)

    print(
        "POSIX remote management integration passed: separate AF_INET6 "
        "TLS-only listener, certificate validation, authenticated CLI "
        "health/metrics, route isolation, equal admins, independent "
        "revocation, protected audit source fingerprint, idempotent reload, "
        "dedicated management counters/capacities, bounded oversized bodies, "
        "slow-handshake isolation, explicit connection-capacity rejection, "
        "source/principal throttling, and clean authenticated shutdown."
    )


if __name__ == "__main__":
    main()
