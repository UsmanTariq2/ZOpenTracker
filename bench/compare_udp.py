#!/usr/bin/env python3
"""Bounded apples-to-apples UDP benchmark for ZOpenTracker and C opentracker."""

from __future__ import annotations

import argparse
import json
import re
import signal
import socket
import struct
import subprocess
import tempfile
import time
from pathlib import Path


PROTOCOL_ID = 0x41727101980
RATE_PATTERN = re.compile(r"\((\d+)/s\)")


def executable_path(value: str) -> Path:
    path = Path(value).resolve()
    if not path.is_file():
        raise argparse.ArgumentTypeError(f"executable not found: {path}")
    return path


def free_port() -> int:
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as tcp:
        tcp.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        tcp.bind(("::1", 0))
        port = int(tcp.getsockname()[1])
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as udp:
            udp.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            udp.bind(("::1", port))
        return port


def wait_udp(process: subprocess.Popen[bytes], port: int) -> None:
    packet = struct.pack(">QII", PROTOCOL_ID, 0, 0x12345678)
    deadline = time.monotonic() + 8.0
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as client:
        client.settimeout(0.25)
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError(f"server exited during startup with {process.returncode}")
            client.sendto(packet, ("::1", port))
            try:
                response, _ = client.recvfrom(64)
            except TimeoutError:
                continue
            if len(response) == 16 and response[:8] == struct.pack(">II", 0, 0x12345678):
                return
    raise RuntimeError("server did not answer BEP 15 connect within 8 seconds")


def memory_kib(process: subprocess.Popen[bytes]) -> tuple[int, int]:
    status = Path(f"/proc/{process.pid}/status").read_text(encoding="ascii")
    values: dict[str, int] = {}
    for line in status.splitlines():
        name, separator, rest = line.partition(":")
        if separator and name in {"VmRSS", "VmHWM"}:
            values[name] = int(rest.split()[0])
    return values.get("VmRSS", 0), values.get("VmHWM", 0)


def run_load(
    loadgen: Path,
    port: int,
    requests: int,
    swarms: int,
    peers: int,
    window: int,
    clients: int = 1,
) -> int:
    command = [
        str(loadgen),
        "--port",
        str(port),
        "--requests",
        str(requests),
        "--swarms",
        str(swarms),
        "--peers",
        str(peers),
        "--start",
        "0",
        "--window",
        str(window),
    ]
    processes = [
        subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        for _ in range(clients)
    ]
    aggregate_rate = 0
    try:
        for process in processes:
            output_bytes, _ = process.communicate(timeout=45.0)
            output = output_bytes.decode("utf-8", errors="replace").strip()
            if process.returncode != 0:
                raise RuntimeError(
                    f"load generator exited with {process.returncode}: {output!r}"
                )
            match = RATE_PATTERN.search(output)
            if match is None:
                raise RuntimeError(
                    f"could not parse load generator output: {output!r}"
                )
            aggregate_rate += int(match.group(1))
    finally:
        for process in processes:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=3.0)
    return aggregate_rate


def stop_server(process: subprocess.Popen[bytes], stop_signal: signal.Signals) -> None:
    if process.poll() is not None:
        raise RuntimeError(f"server exited early with {process.returncode}")
    process.send_signal(stop_signal)
    try:
        code = process.wait(timeout=8.0)
    except subprocess.TimeoutExpired as error:
        process.kill()
        process.wait(timeout=3.0)
        raise RuntimeError("server exceeded SIGTERM shutdown deadline") from error
    if code != 0:
        raise RuntimeError(f"server exited with {code}")


def force_cleanup(process: subprocess.Popen[bytes] | None) -> None:
    if process is None or process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=3.0)


def write_zig_config(path: Path, port: int, workers: int) -> None:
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
                    "tcp_backlog": 128,
                    "max_connections": 64,
                    "header_timeout_seconds": 2,
                    "write_timeout_seconds": 2,
                    "shutdown_grace_seconds": 4,
                },
                "tracker_tcp": {"transport": "plaintext"},
                "tracker": {
                    "shards": 64,
                    "max_swarms": 10000,
                    "max_peers": 100000,
                    "max_peers_per_swarm": 1000,
                    "max_numwant": 50,
                    "announce_interval_seconds": 1800,
                    "peer_timeout_seconds": 2700,
                    "empty_swarm_timeout_seconds": 86400,
                    "auto_register_public": True,
                },
                "private": {"enabled": False},
                "udp": {
                    "connection_slice_seconds": 60,
                    "workers": workers,
                    "receive_buffer_bytes": 4194304,
                    "send_buffer_bytes": 4194304,
                },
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


def write_c_config(path: Path, port: int, workers: int) -> None:
    path.write_text(
        f"listen.udp.workers {workers}\nlisten.udp [::1]:{port}\n",
        encoding="ascii",
    )


def benchmark(
    name: str,
    command: list[str],
    log_path: Path,
    loadgen: Path,
    port: int,
    population: int,
    requests: int,
    swarms: int,
    peers: int,
    window: int,
    runs: int,
    clients: int,
    stop_signal: signal.Signals,
) -> dict[str, object]:
    process = None
    rates: list[int] = []
    with log_path.open("wb") as log_file:
        try:
            process = subprocess.Popen(
                command,
                stdin=subprocess.DEVNULL,
                stdout=log_file,
                stderr=subprocess.STDOUT,
            )
            wait_udp(process, port)
            populate_rate = run_load(
                loadgen, port, population, swarms, peers, window
            )
            for _ in range(runs):
                rates.append(
                    run_load(
                        loadgen,
                        port,
                        requests,
                        swarms,
                        peers,
                        window,
                        clients,
                    )
                )
            rss_kib, high_water_kib = memory_kib(process)
            stop_server(process, stop_signal)
        except BaseException:
            force_cleanup(process)
            print(f"--- {name} log ---")
            print(log_path.read_text(encoding="utf-8", errors="replace"))
            raise
    ordered = sorted(rates)
    return {
        "population_rate": populate_rate,
        "renewal_rates": rates,
        "median_rate": ordered[len(ordered) // 2],
        "min_rate": ordered[0],
        "max_rate": ordered[-1],
        "rss_kib": rss_kib,
        "high_water_kib": high_water_kib,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--zig", required=True, type=executable_path)
    parser.add_argument("--c", required=True, type=executable_path)
    parser.add_argument("--loadgen", required=True, type=executable_path)
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--population", type=int, default=32768)
    parser.add_argument("--requests", type=int, default=131072)
    parser.add_argument("--swarms", type=int, default=2048)
    parser.add_argument("--peers", type=int, default=32768)
    parser.add_argument("--window", type=int, default=64)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--clients", type=int, default=1)
    args = parser.parse_args()
    if (
        args.runs < 1
        or args.population < 1
        or args.requests < 1
        or args.swarms < 1
        or args.peers < 1
        or args.window < 1
        or args.workers < 1
        or args.clients < 1
    ):
        raise SystemExit("all workload values must be positive")

    with tempfile.TemporaryDirectory(prefix="zopentracker-compare-") as temporary:
        root = Path(temporary)
        zig_port = free_port()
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
        write_zig_config(zig_config, zig_port, args.workers)
        write_c_config(c_config, c_port, args.workers)
        common = {
            "loadgen": args.loadgen,
            "population": args.population,
            "requests": args.requests,
            "swarms": args.swarms,
            "peers": args.peers,
            "window": args.window,
            "runs": args.runs,
            "clients": args.clients,
        }
        results = {
            "workload": {
                "runs": args.runs,
                "population": args.population,
                "requests_per_run": args.requests,
                "swarms": args.swarms,
                "peer_port_space": args.peers,
                "window": args.window,
                "workers": args.workers,
                "clients": args.clients,
                "address_family": "IPv6 loopback",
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
