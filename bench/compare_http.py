#!/usr/bin/env python3
"""Bounded matched HTTP announce benchmark for ZOpenTracker and C opentracker."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from compare_udp import (
    executable_path,
    force_cleanup,
    free_port,
    memory_kib,
    stop_server,
)


RATE_PATTERN = re.compile(r"Requests/sec:\s+([0-9.]+)")
ERROR_PATTERN = re.compile(r"Non-2xx or 3xx responses:\s+(\d+)")
P99_PATTERN = re.compile(r"^\s*99%\s+([0-9.]+)(us|ms|s)\s*$", re.MULTILINE)


def duration_microseconds(value: str, unit: str) -> float:
    multiplier = {"us": 1.0, "ms": 1_000.0, "s": 1_000_000.0}[unit]
    return float(value) * multiplier


def wait_http(process: subprocess.Popen[bytes], port: int) -> None:
    request = (
        b"GET /announce?info_hash=AAAAAAAAAAAAAAAAAAAA"
        b"&peer_id=-ZO0001-HTTP-WARMUP1&port=6881"
        b"&uploaded=0&downloaded=0&left=1&compact=1&numwant=0"
        b" HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"server exited during startup with {process.returncode}")
        try:
            with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as client:
                client.settimeout(0.5)
                client.connect(("::1", port))
                client.sendall(request)
                response = client.recv(256)
                if response.startswith(b"HTTP/1.1 200 OK"):
                    return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("server did not answer HTTP announce within 8 seconds")


def write_zig_config(path: Path, port: int) -> None:
    path.write_text(
        json.dumps(
            {
                "version": 2,
                "data": {
                    "database_file": str(path.parent / "zopentracker.db"),
                },
                "network": {
                    "mode": "ipv6_only",
                    "bind": "::1",
                    "tracker_tcp_port": port,
                    "tracker_udp_port": port,
                    "tcp_backlog": 4096,
                    "max_connections": 256,
                    "header_timeout_seconds": 3,
                    "write_timeout_seconds": 3,
                    "shutdown_grace_seconds": 5,
                },
                "tracker_tcp": {"transport": "plaintext"},
                "tracker": {
                    "shards": 64,
                    "max_swarms": 1000,
                    "max_peers": 1000,
                    "max_peers_per_swarm": 100,
                    "max_numwant": 50,
                    "announce_interval_seconds": 1800,
                    "peer_timeout_seconds": 2700,
                    "empty_swarm_timeout_seconds": 86400,
                    "auto_register_public": True,
                },
                "private": {"enabled": False},
                "udp": {"connection_slice_seconds": 60, "workers": 1},
                "admin": {"enabled": False},
                "rate_limits": {"enabled": False},
                "accounting": {
                    "enabled": True,
                    "history_key_file": str(
                        path.parent / "accounting-history.key"
                    ),
                },
            }
        ),
        encoding="utf-8",
    )


def write_c_config(path: Path, port: int) -> None:
    path.write_text(f"listen.tcp [::1]:{port}\n", encoding="ascii")


def run_wrk(
    wrk: str,
    port: int,
    threads: int,
    connections: int,
    duration: int,
) -> tuple[float, float]:
    url = (
        f"http://[::1]:{port}/announce?"
        "info_hash=AAAAAAAAAAAAAAAAAAAA"
        "&peer_id=-ZO0001-HTTP-BENCH01"
        "&port=6881&uploaded=0&downloaded=0&left=1"
        "&compact=1&numwant=0"
    )
    completed = subprocess.run(
        [
            wrk,
            "--threads",
            str(threads),
            "--connections",
            str(connections),
            "--duration",
            f"{duration}s",
            "--latency",
            url,
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=duration + 15.0,
        check=True,
    )
    output = completed.stdout.decode("utf-8", errors="replace")
    errors = ERROR_PATTERN.search(output)
    if errors is not None and int(errors.group(1)) != 0:
        raise RuntimeError(f"wrk observed unsuccessful responses:\n{output}")
    rate = RATE_PATTERN.search(output)
    if rate is None:
        raise RuntimeError(f"could not parse wrk output:\n{output}")
    p99 = P99_PATTERN.search(output)
    if p99 is None:
        raise RuntimeError(f"could not parse wrk p99 latency:\n{output}")
    return (
        float(rate.group(1)),
        duration_microseconds(p99.group(1), p99.group(2)),
    )


def benchmark(
    name: str,
    command: list[str],
    log_path: Path,
    wrk: str,
    port: int,
    threads: int,
    connections: int,
    duration: int,
    runs: int,
    stop_signal: signal.Signals,
) -> dict[str, object]:
    process = None
    rates: list[float] = []
    p99_microseconds: list[float] = []
    with log_path.open("wb") as log_file:
        try:
            process = subprocess.Popen(
                command,
                stdin=subprocess.DEVNULL,
                stdout=log_file,
                stderr=subprocess.STDOUT,
            )
            wait_http(process, port)
            run_wrk(wrk, port, threads, connections, 2)
            for _ in range(runs):
                rate, p99 = run_wrk(
                    wrk,
                    port,
                    threads,
                    connections,
                    duration,
                )
                rates.append(rate)
                p99_microseconds.append(p99)
            rss_kib, high_water_kib = memory_kib(process)
            stop_server(process, stop_signal)
        except BaseException:
            force_cleanup(process)
            print(f"--- {name} log ---")
            print(log_path.read_text(encoding="utf-8", errors="replace"))
            raise
    ordered = sorted(rates)
    ordered_p99 = sorted(p99_microseconds)
    return {
        "rates": rates,
        "median_rate": ordered[len(ordered) // 2],
        "min_rate": ordered[0],
        "max_rate": ordered[-1],
        "p99_microseconds": p99_microseconds,
        "median_p99_microseconds": ordered_p99[len(ordered_p99) // 2],
        "min_p99_microseconds": ordered_p99[0],
        "max_p99_microseconds": ordered_p99[-1],
        "rss_kib": rss_kib,
        "high_water_kib": high_water_kib,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--zig", required=True, type=executable_path)
    parser.add_argument("--c", required=True, type=executable_path)
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--duration", type=int, default=5)
    parser.add_argument("--threads", type=int, default=8)
    parser.add_argument("--connections", type=int, default=64)
    args = parser.parse_args()
    if (
        args.runs < 1
        or args.duration < 1
        or args.threads < 1
        or args.connections < 1
    ):
        raise SystemExit("all workload values must be positive")
    wrk = shutil.which("wrk")
    if wrk is None:
        raise SystemExit("required command not found: wrk")

    with tempfile.TemporaryDirectory(prefix="zopentracker-http-compare-") as temporary:
        root = Path(temporary)
        zig_port = free_port()
        c_port = free_port()
        while c_port == zig_port:
            c_port = free_port()
        zig_config = root / "zig.json"
        c_config = root / "opentracker.conf"
        subprocess.run(
            [
                str(args.zig),
                "init",
                "--data-dir",
                str(root),
                "--plaintext",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=15,
        )
        write_zig_config(zig_config, zig_port)
        write_c_config(c_config, c_port)
        common = {
            "wrk": wrk,
            "threads": args.threads,
            "connections": args.connections,
            "duration": args.duration,
            "runs": args.runs,
        }
        results = {
            "workload": {
                "runs": args.runs,
                "seconds_per_run": args.duration,
                "threads": args.threads,
                "connections": args.connections,
                "address_family": "IPv6 loopback",
                "request": "public announce renewal, compact=1, numwant=0",
            },
            "zig": benchmark(
                "ZOpenTracker",
                [str(args.zig), "--config", str(zig_config)],
                root / "zig.log",
                port=zig_port,
                stop_signal=signal.SIGTERM,
                **common,
            ),
            "c": benchmark(
                "C opentracker",
                [str(args.c), "-f", str(c_config)],
                root / "c.log",
                port=c_port,
                stop_signal=signal.SIGINT,
                **common,
            ),
        }
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
