#!/usr/bin/env python3
"""Measure remote-management TLS/request latency and bounded process RSS."""

from __future__ import annotations

import argparse
import json
import re
import socket
import ssl
import statistics
import subprocess
import tempfile
import time
from pathlib import Path


def executable_path(value: str) -> Path:
    path = Path(value).resolve()
    if not path.is_file():
        raise argparse.ArgumentTypeError(f"executable not found: {path}")
    return path


def free_ipv6_port() -> int:
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as listener:
        listener.bind(("::1", 0))
        return int(listener.getsockname()[1])


def run_fixture(executable: Path, arguments: list[str]) -> str:
    result = subprocess.run(
        [str(executable), *arguments],
        text=True,
        capture_output=True,
        timeout=20,
        check=False,
    )
    if result.returncode != 0:
        raise AssertionError(
            f"CLI failed ({' '.join(arguments)}): "
            f"{result.stdout}\n{result.stderr}"
        )
    return result.stdout + result.stderr


def read_response(stream: socket.socket) -> bytes:
    response = bytearray()
    total_length: int | None = None
    while True:
        chunk = stream.recv(16 * 1024)
        if not chunk:
            return bytes(response)
        response.extend(chunk)
        if total_length is None:
            header_end = response.find(b"\r\n\r\n")
            if header_end >= 0:
                length_match = re.search(
                    rb"(?im)^Content-Length:\s*([0-9]+)\s*$",
                    response[:header_end],
                )
                if length_match is None:
                    raise AssertionError("HTTP response omitted Content-Length")
                total_length = header_end + 4 + int(length_match.group(1))
        if total_length is not None and len(response) >= total_length:
            return bytes(response[:total_length])


def disable_nagle(stream: socket.socket) -> None:
    stream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)


def request_bytes(
    method: str,
    path: str,
    token: str,
    *,
    body: bytes = b"",
    idempotency_key: str | None = None,
) -> bytes:
    headers = [
        f"{method} {path} HTTP/1.1",
        "Host: localhost",
        f"Authorization: Bearer {token}",
        "Connection: close",
    ]
    if body:
        headers.extend(
            [
                "Content-Type: application/json",
                f"Content-Length: {len(body)}",
            ]
        )
    if idempotency_key is not None:
        headers.append(f"Idempotency-Key: {idempotency_key}")
    return ("\r\n".join(headers) + "\r\n\r\n").encode("ascii") + body


def status_code(response: bytes) -> int:
    first_line = response.split(b"\r\n", 1)[0]
    match = re.fullmatch(rb"HTTP/1\.1 ([0-9]{3}) .+", first_line)
    if match is None:
        raise AssertionError(f"invalid HTTP response: {first_line!r}")
    return int(match.group(1))


def tls_request(
    context: ssl.SSLContext,
    port: int,
    request: bytes,
) -> tuple[int, int]:
    with socket.create_connection(("::1", port), timeout=5) as plain:
        disable_nagle(plain)
        handshake_started = time.perf_counter_ns()
        with context.wrap_socket(
            plain,
            server_hostname="localhost",
        ) as stream:
            handshake_ns = time.perf_counter_ns() - handshake_started
            request_started = time.perf_counter_ns()
            stream.sendall(request)
            response = read_response(stream)
            request_ns = time.perf_counter_ns() - request_started
    if status_code(response) != 200:
        raise AssertionError(f"authenticated TLS request failed: {response[:160]!r}")
    return handshake_ns, request_ns


def plain_request(port: int, request: bytes) -> bytes:
    with socket.create_connection(("::1", port), timeout=5) as stream:
        disable_nagle(stream)
        stream.sendall(request)
        return read_response(stream)


def rss_kib(pid: int) -> int:
    status = Path(f"/proc/{pid}/status").read_text(encoding="ascii")
    match = re.search(r"(?m)^VmRSS:\s+([0-9]+) kB$", status)
    if match is None:
        raise AssertionError("process RSS unavailable")
    return int(match.group(1))


def percentile(values: list[int], percent: float) -> int:
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, int(len(ordered) * percent) - 1))
    return ordered[index]


def wait_ready(
    process: subprocess.Popen[bytes],
    context: ssl.SSLContext,
    port: int,
) -> None:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise AssertionError(f"tracker exited during startup: {process.returncode}")
        try:
            with socket.create_connection(("::1", port), timeout=1) as plain:
                disable_nagle(plain)
                with context.wrap_socket(
                    plain,
                    server_hostname="localhost",
                ) as stream:
                    stream.sendall(
                        b"GET /admin/v1/health HTTP/1.1\r\n"
                        b"Host: localhost\r\nConnection: close\r\n\r\n"
                    )
                    if status_code(read_response(stream)) == 401:
                        return
        except (OSError, ssl.SSLError):
            pass
        time.sleep(0.05)
    raise AssertionError("remote management did not become ready")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tracker", required=True, type=executable_path)
    parser.add_argument("--requests", type=int, default=500)
    parser.add_argument("--connections", type=int, default=32)
    args = parser.parse_args()
    if args.requests < 50 or args.requests > 100_000:
        raise SystemExit("--requests must be between 50 and 100000")
    if args.connections < 4 or args.connections > 256:
        raise SystemExit("--connections must be between 4 and 256")

    with tempfile.TemporaryDirectory(
        prefix="zopentracker-management-bench-"
    ) as temporary:
        root = Path(temporary)
        data = root / "data"
        certificate = root / "management-chain.pem"
        private_key = root / "management-key.pem"
        initialized = run_fixture(
            args.tracker,
            [
                "init",
                "--data-dir",
                str(data),
                "--admin-name",
                "benchmark-admin",
                "--plaintext",
            ],
        )
        token_match = re.search(
            r"admin token \(show once\): ([0-9a-f]{64})",
            initialized,
        )
        if token_match is None:
            raise AssertionError("bootstrap omitted administrator token")
        token = token_match.group(1)
        run_fixture(
            args.tracker,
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
            "bind": "::1",
            "port": management_port,
            "network_mode": "ipv6_only",
            "tcp_backlog": args.connections,
            "workers": 4,
            "max_connections": args.connections,
            "header_timeout_seconds": 10,
            "write_timeout_seconds": 5,
            "requests_per_second": 100_000,
            "burst": 100_000,
            "max_source_prefixes": 64,
            "principal_requests_per_second": 100_000,
            "principal_burst": 100_000,
            "max_principals": 64,
            "tls": {
                "certificate_chain_file": str(certificate),
                "private_key_file": str(private_key),
                "minimum_version": "tls1_2",
                "handshake_timeout_seconds": 5,
                "max_concurrent_handshakes": 4,
            },
        }
        config_path.write_text(json.dumps(config, indent=2), encoding="utf-8")

        context = ssl.create_default_context(cafile=str(certificate))
        process = subprocess.Popen(
            [str(args.tracker), "--config", str(config_path)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        held: list[ssl.SSLSocket] = []
        try:
            wait_ready(process, context, management_port)
            health_request = request_bytes(
                "GET",
                "/admin/v1/health",
                token,
            )
            for _ in range(20):
                tls_request(context, management_port, health_request)

            time.sleep(0.25)
            idle_samples = []
            for _ in range(5):
                idle_samples.append(rss_kib(process.pid))
                time.sleep(0.05)

            handshakes: list[int] = []
            requests: list[int] = []
            for _ in range(args.requests):
                handshake_ns, request_ns = tls_request(
                    context,
                    management_port,
                    health_request,
                )
                handshakes.append(handshake_ns)
                requests.append(request_ns)

            for _ in range(args.connections):
                plain = socket.create_connection(
                    ("::1", management_port),
                    timeout=5,
                )
                disable_nagle(plain)
                try:
                    held.append(
                        context.wrap_socket(
                            plain,
                            server_hostname="localhost",
                        )
                    )
                except BaseException:
                    plain.close()
                    raise
            time.sleep(0.25)
            saturated_samples = []
            for _ in range(5):
                saturated_samples.append(rss_kib(process.pid))
                time.sleep(0.05)

            metrics_response = plain_request(
                admin_port,
                request_bytes(
                    "GET",
                    "/admin/v1/metrics",
                    token,
                ),
            )
            if status_code(metrics_response) != 200:
                raise AssertionError("local metrics failed during saturation")
            metrics_body = metrics_response.partition(b"\r\n\r\n")[2]
            active_match = re.search(
                rb"(?m)^zopentracker_management_active_connections "
                rb"([0-9]+)$",
                metrics_body,
            )
            if active_match is None or int(active_match.group(1)) != args.connections:
                raise AssertionError("management connection capacity was not occupied")

            idle_median = int(statistics.median(idle_samples))
            saturated_median = int(statistics.median(saturated_samples))
            result = {
                "requests": args.requests,
                "connections": args.connections,
                "tls_handshake_microseconds": {
                    "p50": percentile(handshakes, 0.50) // 1_000,
                    "p95": percentile(handshakes, 0.95) // 1_000,
                    "p99": percentile(handshakes, 0.99) // 1_000,
                },
                "authenticated_request_microseconds": {
                    "p50": percentile(requests, 0.50) // 1_000,
                    "p95": percentile(requests, 0.95) // 1_000,
                    "p99": percentile(requests, 0.99) // 1_000,
                },
                "rss_kib": {
                    "idle_median": idle_median,
                    "saturated_median": saturated_median,
                    "saturated_delta": saturated_median - idle_median,
                    "upper_bound_per_connection_bytes": (
                        max(0, saturated_median - idle_median)
                        * 1024
                        // args.connections
                    ),
                },
            }
            print(json.dumps(result, indent=2, sort_keys=True))
        finally:
            for stream in held:
                stream.close()
            if process.poll() is None:
                try:
                    shutdown = plain_request(
                        admin_port,
                        request_bytes(
                            "POST",
                            "/admin/v1/shutdown",
                            token,
                            body=b"{}",
                            idempotency_key="management-benchmark-shutdown",
                        ),
                    )
                    if status_code(shutdown) != 202:
                        raise AssertionError("benchmark shutdown failed")
                    process.wait(timeout=10)
                except BaseException:
                    process.kill()
                    process.wait(timeout=5)
                    raise


if __name__ == "__main__":
    main()
