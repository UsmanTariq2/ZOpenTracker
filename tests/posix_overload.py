#!/usr/bin/env python3
"""Bounded Linux slow-client, UDP-flood, reload, RSS, and shutdown stress."""

from __future__ import annotations

import argparse
import json
import re
import socket
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path


PROTOCOL_ID = 0x41727101980
METRIC_PATTERN = re.compile(rb"^([a-z_]+) ([0-9]+)$", re.MULTILINE)


def executable_path(value: str) -> Path:
    path = Path(value).resolve()
    if not path.is_file():
        raise argparse.ArgumentTypeError(f"executable not found: {path}")
    return path


def run_population(loadgen: Path, port: int) -> str:
    completed = subprocess.run(
        [
            str(loadgen),
            "--port",
            str(port),
            "--requests",
            "60000",
            "--swarms",
            "60000",
            "--peers",
            "60000",
            "--start",
            "0",
            "--window",
            "64",
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=20.0,
        check=True,
    )
    return completed.stdout.decode("utf-8", errors="replace").strip()


def free_port() -> int:
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as tcp:
        tcp.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        tcp.bind(("::1", 0))
        port = int(tcp.getsockname()[1])
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as udp:
            udp.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            udp.bind(("::1", port))
        return port


def tcp_request(port: int, request: bytes, timeout: float = 2.0) -> bytes:
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as client:
        client.settimeout(timeout)
        client.connect(("::1", port))
        client.sendall(request)
        chunks: list[bytes] = []
        while True:
            chunk = client.recv(4096)
            if not chunk:
                return b"".join(chunks)
            chunks.append(chunk)


def admin_request(port: int, method: str, path: str, token: str) -> bytes:
    body = "{}" if method == "POST" else ""
    idempotency = (
        f"Idempotency-Key: overload-{time.monotonic_ns()}\r\n"
        if method == "POST"
        else ""
    )
    return tcp_request(
        port,
        (
            f"{method} {path} HTTP/1.1\r\n"
            f"Host: localhost\r\nAuthorization: Bearer {token}\r\n"
            f"{idempotency}"
            f"{'Content-Type: application/json' + chr(13) + chr(10) if body else ''}"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n{body}"
        ).encode("ascii"),
    )


def metrics(port: int, token: str) -> dict[bytes, int]:
    response = admin_request(port, "GET", "/admin/v1/metrics", token)
    if not response.startswith(b"HTTP/1.1 200 OK"):
        raise AssertionError(f"metrics failed: {response[:120]!r}")
    return {name: int(value) for name, value in METRIC_PATTERN.findall(response)}


def wait_healthy(
    process: subprocess.Popen[bytes],
    port: int,
    token: str,
) -> None:
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise AssertionError(f"tracker exited during startup: {process.returncode}")
        try:
            if admin_request(port, "GET", "/admin/v1/health", token).startswith(
                b"HTTP/1.1 200 OK"
            ):
                return
        except OSError:
            time.sleep(0.05)
    raise AssertionError("tracker did not become healthy within 8 seconds")


def wait_active(
    port: int,
    expected: int,
    token: str,
    timeout: float = 5.0,
) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        active = metrics(port, token).get(b"zopentracker_active_connections", -1)
        if active == expected:
            return
        time.sleep(0.025)
    raise AssertionError(f"active TCP connections did not reach {expected}")


def memory_kib(process: subprocess.Popen[bytes]) -> tuple[int, int]:
    status = Path(f"/proc/{process.pid}/status").read_text(encoding="ascii")
    values: dict[str, int] = {}
    for line in status.splitlines():
        name, separator, rest = line.partition(":")
        if separator and name in {"VmRSS", "VmHWM"}:
            values[name] = int(rest.split()[0])
    return values.get("VmRSS", 0), values.get("VmHWM", 0)


def open_slow_headers(port: int, count: int) -> list[socket.socket]:
    clients: list[socket.socket] = []
    try:
        for _ in range(count):
            client = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            client.settimeout(1.0)
            client.connect(("::1", port))
            client.sendall(b"GET /announce?")
            clients.append(client)
        return clients
    except BaseException:
        for client in clients:
            client.close()
        raise


def close_clients(clients: list[socket.socket]) -> None:
    for client in clients:
        client.close()
    clients.clear()


def flood_worker(
    port: int,
    stop: threading.Event,
    totals: list[int],
    index: int,
) -> None:
    sent = 0
    transaction = index << 24
    packet_prefix = struct.pack(">QI", PROTOCOL_ID, 0)
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as client:
        client.setblocking(False)
        while not stop.is_set():
            transaction = (transaction + 1) & 0xFFFFFFFF
            try:
                client.sendto(
                    packet_prefix + struct.pack(">I", transaction),
                    ("::1", port),
                )
                sent += 1
            except (BlockingIOError, OSError):
                pass
    totals[index] = sent


def start_flood(port: int, workers: int = 4):
    stop = threading.Event()
    totals = [0] * workers
    threads = [
        threading.Thread(
            target=flood_worker,
            args=(port, stop, totals, index),
            daemon=True,
        )
        for index in range(workers)
    ]
    for thread in threads:
        thread.start()
    return stop, totals, threads


def stop_flood(
    stop: threading.Event,
    totals: list[int],
    threads: list[threading.Thread],
) -> int:
    stop.set()
    for thread in threads:
        thread.join(timeout=2.0)
        if thread.is_alive():
            raise AssertionError("UDP flood thread did not stop")
    return sum(totals)


def write_config(
    path: Path,
    tracker_port: int,
    admin_port: int,
) -> None:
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
                    "tracker_tcp_port": tracker_port,
                    "tracker_udp_port": tracker_port,
                    "tcp_backlog": 128,
                    "tcp_workers": 8,
                    "max_connections": 8,
                    "header_timeout_seconds": 3,
                    "write_timeout_seconds": 2,
                    "shutdown_grace_seconds": 4,
                },
                "tracker_tcp": {"transport": "plaintext"},
                "tracker": {
                    "shards": 64,
                    "max_swarms": 65536,
                    "max_peers": 65536,
                    "max_peers_per_swarm": 1024,
                    "max_numwant": 50,
                    "announce_interval_seconds": 1800,
                    "peer_timeout_seconds": 2700,
                    "empty_swarm_timeout_seconds": 86400,
                    "auto_register_public": True,
                    "full_scrape": {
                        "enabled": True,
                        "max_concurrent": 1,
                        "max_entries": 65536,
                        "max_response_bytes": 8 * 1024 * 1024,
                    },
                },
                "private": {"enabled": False},
                "udp": {
                    "connection_slice_seconds": 60,
                    "workers": 4,
                    "receive_buffer_bytes": 4 * 1024 * 1024,
                    "send_buffer_bytes": 4 * 1024 * 1024,
                },
                "admin": {
                    "enabled": True,
                    "bind": "::1",
                    "port": admin_port,
                },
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


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--executable", required=True, type=executable_path)
    parser.add_argument("--loadgen", required=True, type=executable_path)
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="zopentracker-overload-") as temporary:
        root = Path(temporary)
        tracker_port = free_port()
        admin_port = free_port()
        config_path = root / "tracker.json"
        log_path = root / "tracker.log"
        initialized = subprocess.run(
            [
                str(args.executable),
                "init",
                "--data-dir",
                str(root),
                "--plaintext",
            ],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=15,
        )
        token_match = re.search(
            r"admin token \(show once\): ([0-9a-f]{64})",
            initialized.stdout,
        )
        if token_match is None:
            raise AssertionError("bootstrap omitted administrator token")
        admin_token = token_match.group(1)
        write_config(config_path, tracker_port, admin_port)

        process = None
        slow_clients: list[socket.socket] = []
        flood = None
        with log_path.open("wb") as log_file:
            try:
                process = subprocess.Popen(
                    [str(args.executable), "--config", str(config_path)],
                    stdin=subprocess.DEVNULL,
                    stdout=log_file,
                    stderr=subprocess.STDOUT,
                )
                wait_healthy(process, admin_port, admin_token)
                baseline_rss, baseline_hwm = memory_kib(process)

                slow_clients = open_slow_headers(tracker_port, 8)
                wait_active(admin_port, 8, admin_token)
                flood = start_flood(tracker_port)
                flood_deadline = time.monotonic() + 1.5
                reloads = 0
                while time.monotonic() < flood_deadline:
                    response = admin_request(
                        admin_port,
                        "POST",
                        "/admin/v1/reload",
                        admin_token,
                    )
                    if not response.startswith(b"HTTP/1.1 200 OK"):
                        raise AssertionError(f"reload failed under flood: {response[:120]!r}")
                    reloads += 1
                    health = admin_request(
                        admin_port,
                        "GET",
                        "/admin/v1/health",
                        admin_token,
                    )
                    if not health.startswith(b"HTTP/1.1 200 OK"):
                        raise AssertionError("health failed under UDP/TCP saturation")
                flooded_packets = stop_flood(*flood)
                flood = None
                if flooded_packets < 10_000:
                    raise AssertionError(
                        f"UDP saturation was too small: {flooded_packets} packets"
                    )

                _, stressed_hwm = memory_kib(process)
                if stressed_hwm > max(baseline_hwm, baseline_rss) + 32 * 1024:
                    raise AssertionError(
                        "RSS grew beyond the 32 MiB overload allowance: "
                        f"baseline={baseline_rss} KiB HWM={stressed_hwm} KiB"
                    )

                close_clients(slow_clients)
                wait_active(admin_port, 0, admin_token)
                announce = tcp_request(
                    tracker_port,
                    (
                        b"GET /announce?info_hash=AAAAAAAAAAAAAAAAAAAA"
                        b"&peer_id=-ZO0001-OVERLOAD0001&port=6881"
                        b"&uploaded=0&downloaded=0&left=1"
                        b"&compact=1&numwant=0 HTTP/1.1\r\n"
                        b"Host: localhost\r\nConnection: close\r\n\r\n"
                    ),
                )
                if not announce.startswith(b"HTTP/1.1 200 OK"):
                    raise AssertionError("HTTP did not recover after saturation")

                population_result = run_population(
                    args.loadgen,
                    tracker_port,
                )
                population_rss, population_hwm = memory_kib(process)
                slow_scrape = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                try:
                    slow_scrape.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
                    slow_scrape.settimeout(1.0)
                    slow_scrape.connect(("::1", tracker_port))
                    slow_scrape.sendall(
                        b"GET /scrape HTTP/1.1\r\nHost: localhost\r\n"
                        b"Connection: close\r\n\r\n"
                    )
                    wait_active(admin_port, 1, admin_token)
                    wait_active(admin_port, 0, admin_token, timeout=6.0)
                finally:
                    slow_scrape.close()
                if not admin_request(
                    admin_port,
                    "GET",
                    "/admin/v1/health",
                    admin_token,
                ).startswith(b"HTTP/1.1 200 OK"):
                    raise AssertionError("health failed after slow full scrape")
                _, scrape_hwm = memory_kib(process)
                if scrape_hwm > max(population_hwm, population_rss) + 32 * 1024:
                    raise AssertionError(
                        "full-scrape backpressure exceeded the 32 MiB allowance: "
                        f"population={population_rss} KiB HWM={scrape_hwm} KiB"
                    )

                slow_clients = open_slow_headers(tracker_port, 8)
                wait_active(admin_port, 8, admin_token)
                flood = start_flood(tracker_port)
                shutdown_started = time.monotonic()
                shutdown = admin_request(
                    admin_port,
                    "POST",
                    "/admin/v1/shutdown",
                    admin_token,
                )
                if not shutdown.startswith(b"HTTP/1.1 202 Accepted"):
                    raise AssertionError("shutdown was not accepted under saturation")
                code = process.wait(timeout=7.0)
                shutdown_seconds = time.monotonic() - shutdown_started
                flooded_packets += stop_flood(*flood)
                flood = None
                if code != 0:
                    raise AssertionError(f"tracker exited with {code}")
                if shutdown_seconds > 6.0:
                    raise AssertionError(
                        f"bounded shutdown took {shutdown_seconds:.2f} seconds"
                    )

                print(
                    "POSIX overload passed: "
                    f"{flooded_packets} UDP packets, {reloads} live reloads, "
                    "8 slow readers, HTTP recovery, "
                    f"RSS {baseline_rss}->{stressed_hwm} KiB HWM, "
                    f"slow full scrape after {population_result}, "
                    f"population RSS/HWM {population_rss}/{population_hwm} KiB, "
                    f"scrape HWM {scrape_hwm} KiB, "
                    f"shutdown {shutdown_seconds:.2f}s."
                )
            except BaseException:
                if flood is not None:
                    stop_flood(*flood)
                if process is not None and process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=3.0)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=3.0)
                log_file.flush()
                print("--- tracker log ---")
                print(log_path.read_text(encoding="utf-8", errors="replace"))
                raise
            finally:
                close_clients(slow_clients)


if __name__ == "__main__":
    main()
