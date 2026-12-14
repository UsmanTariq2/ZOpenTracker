#!/usr/bin/env python3
"""Bounded live-kernel integration tests for ZOpenTracker on POSIX hosts."""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import struct
import sys
import subprocess
import tempfile
import time
import urllib.parse
from pathlib import Path


PROTOCOL_ID = 0x41727101980


def free_port() -> int:
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as probe:
        probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        probe.bind(("::1", 0))
        return int(probe.getsockname()[1])


def endpoint(family: int, port: int):
    if family == socket.AF_INET:
        return ("127.0.0.1", port)
    return ("::1", port, 0, 0)


def tcp_request(family: int, port: int, request: bytes, timeout: float = 2.0) -> bytes:
    with socket.socket(family, socket.SOCK_STREAM) as client:
        client.settimeout(timeout)
        client.connect(endpoint(family, port))
        client.sendall(request)
        chunks: list[bytes] = []
        while True:
            chunk = client.recv(4096)
            if not chunk:
                return b"".join(chunks)
            chunks.append(chunk)


def http_body(response: bytes) -> bytes:
    head, separator, body = response.partition(b"\r\n\r\n")
    if not separator or not head.startswith(b"HTTP/1.1 200 OK"):
        raise AssertionError(f"unexpected HTTP response: {response[:160]!r}")
    return body


def wait_ready(process: subprocess.Popen[bytes], tracker_port: int) -> None:
    request = (
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n"
        b"Connection: close\r\n\r\n"
    )
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise AssertionError(f"tracker exited during startup with {process.returncode}")
        try:
            if tcp_request(socket.AF_INET6, tracker_port, request, 0.5).startswith(
                b"HTTP/1.1 404 Not Found"
            ):
                return
        except OSError:
            time.sleep(0.05)
    raise AssertionError("tracker did not become ready within 8 seconds")


def check_public_metrics_absent(tracker_port: int) -> None:
    metrics_request = (
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    public_metrics = tcp_request(socket.AF_INET6, tracker_port, metrics_request)
    if not public_metrics.startswith(b"HTTP/1.1 404 Not Found"):
        raise AssertionError("public tracker listener exposed administrative metrics")


def announce_request(info_hash: bytes, peer_id: bytes, port: int) -> bytes:
    query = (
        "info_hash="
        + urllib.parse.quote_from_bytes(info_hash, safe="")
        + "&peer_id="
        + urllib.parse.quote_from_bytes(peer_id, safe="")
        + f"&port={port}&uploaded=0&downloaded=0&left=1&compact=1&numwant=20"
    )
    return (
        f"GET /announce?{query} HTTP/1.1\r\n"
        "Host: localhost\r\nConnection: close\r\n\r\n"
    ).encode("ascii")


def check_http_family(family: int, port: int, marker: int) -> None:
    info_hash = bytes([marker]) * 20
    first = http_body(
        tcp_request(
            family,
            port,
            announce_request(info_hash, b"-ZO0001-POSIX-PEER01", 6100 + marker),
        )
    )
    second = http_body(
        tcp_request(
            family,
            port,
            announce_request(info_hash, b"-ZO0001-POSIX-PEER02", 6200 + marker),
        )
    )
    if b"failure reason" in first or b"failure reason" in second:
        raise AssertionError("HTTP announce returned a tracker failure")
    expected = b"5:peers6:" if family == socket.AF_INET else b"6:peers618:"
    # Integration runs over loopback, which is intentionally retained for
    # announce accounting but never disclosed as a peer endpoint. Older
    # builds published it and exercised the compact stride here; current
    # builds must either provide the family stride for a publishable source or
    # return both compact families empty for this nonpublishable source.
    loopback_hidden = b"5:peers0:" in second and b"6:peers60:" in second
    if expected not in second and not loopback_hidden:
        raise AssertionError(
            f"HTTP compact peer stride did not match source family: {second!r}"
        )


def udp_connect(client: socket.socket, port: int, transaction: int) -> int:
    client.sendto(
        struct.pack(">QII", PROTOCOL_ID, 0, transaction),
        endpoint(client.family, port),
    )
    response, _ = client.recvfrom(2048)
    if len(response) != 16:
        raise AssertionError(f"invalid UDP connect length: {len(response)}")
    action, response_transaction, connection_id = struct.unpack(">IIQ", response)
    if action != 0 or response_transaction != transaction:
        raise AssertionError("invalid UDP connect response")
    return connection_id


def check_udp_burst(port: int) -> None:
    # Interleave different source sockets, a truncated frame and valid BEP 15
    # connects. Replies can arrive out of order across the four workers.
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as a, socket.socket(
        socket.AF_INET, socket.SOCK_DGRAM
    ) as b:
        for i in range(64):
            client = (a, b)[i % 2]
            target = endpoint(client.family, port)
            if i == 16:
                client.sendto(struct.pack(">QII", PROTOCOL_ID, 0, 999) + bytes(4096), target)
            client.sendto(struct.pack(">QII", PROTOCOL_ID, 0, i), target)
        for parity, client in enumerate((a, b)):
            client.settimeout(2)
            seen = set()
            for _ in range(32):
                action, transaction, _ = struct.unpack(">IIQ", client.recv(2048))
                assert action == 0
                seen.add(transaction)
            assert seen == set(range(parity, 64, 2)), seen


def udp_announce(
    client: socket.socket,
    port: int,
    connection_id: int,
    transaction: int,
    marker: int,
    announced_port: int,
    url_data: bytes = b"",
) -> bytes:
    if len(url_data) > 255:
        raise AssertionError("BEP 41 URLData chunk is too long")
    options = b"" if not url_data else bytes((2, len(url_data))) + url_data + b"\x00"
    packet = struct.pack(
        ">QII20s20sQQQIIIiH",
        connection_id,
        1,
        transaction,
        bytes([marker]) * 20,
        b"-ZO0001-POSIX-UDP001",
        0,
        1,
        0,
        0,
        0,
        transaction,
        -1,
        announced_port,
    ) + options
    client.sendto(packet, endpoint(client.family, port))
    response, _ = client.recvfrom(2048)
    if len(response) < 20:
        raise AssertionError("truncated UDP announce response")
    action, response_transaction = struct.unpack(">II", response[:8])
    if action != 1 or response_transaction != transaction:
        raise AssertionError("invalid UDP announce response")
    return response


def check_udp_family(family: int, port: int, marker: int) -> None:
    with socket.socket(family, socket.SOCK_DGRAM) as client:
        client.settimeout(2.0)
        client.bind(endpoint(family, 0))
        connection_id = udp_connect(client, port, 0x11000000 + marker)
        udp_announce(
            client,
            port,
            connection_id,
            0x22000000 + marker,
            marker,
            7000,
            b"/announce",
        )
        response = udp_announce(
            client,
            port,
            connection_id,
            0x33000000 + marker,
            marker,
            7001,
        )
        stride = 6 if family == socket.AF_INET else 18
        peer_bytes = len(response) - 20
        if peer_bytes != 0 and (
            peer_bytes < stride or peer_bytes % stride != 0
        ):
            raise AssertionError(
                "UDP compact peer stride did not match source family"
            )


def write_config(path: Path, mode: str, tracker_port: int, admin_port: int) -> None:
    path.write_text(
        json.dumps(
            {
                "version": 2,
                "data": {
                    "database_file": str(path.parent / "zopentracker.db"),
                },
                "network": {
                    "mode": mode,
                    "bind": "::",
                    "tracker_tcp_port": tracker_port,
                    "tracker_udp_port": tracker_port,
                    "tcp_backlog": 128,
                    "max_connections": 64,
                    "header_timeout_seconds": 2,
                    "write_timeout_seconds": 2,
                    "shutdown_grace_seconds": 4,
                },
                "tracker_tcp": {"transport": "plaintext"},
                "tracker": {
                    "shards": 16,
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
                "udp": {
                    "connection_slice_seconds": 60,
                    "workers": 4,
                    "receive_batch_size": 8 if mode == "dual_stack" and sys.platform == "linux" else 1,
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


def start_tracker(executable: Path, config: Path, log_file):
    process = subprocess.Popen(
        [str(executable), "--config", str(config)],
        stdin=subprocess.DEVNULL,
        stdout=log_file,
        stderr=subprocess.STDOUT,
    )
    return process


def stop_tracker(process: subprocess.Popen[bytes], admin_port: int) -> None:
    del admin_port
    process.send_signal(signal.SIGTERM)
    try:
        code = process.wait(timeout=8.0)
    except subprocess.TimeoutExpired as error:
        raise AssertionError("tracker exceeded graceful shutdown deadline") from error
    if code != 0:
        raise AssertionError(f"tracker exited with {code}")


def force_cleanup(process: subprocess.Popen[bytes] | None) -> None:
    if process is None or process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=3.0)


def run_dual_stack(executable: Path, root: Path, tracker_port: int, admin_port: int) -> None:
    config = root / "dual-stack.json"
    log_path = root / "dual-stack.log"
    write_config(config, "dual_stack", tracker_port, admin_port)
    process = None
    with log_path.open("wb") as log_file:
        try:
            process = start_tracker(executable, config, log_file)
            wait_ready(process, tracker_port)
            check_http_family(socket.AF_INET, tracker_port, 0x31)
            check_http_family(socket.AF_INET6, tracker_port, 0x32)
            check_udp_family(socket.AF_INET, tracker_port, 0x33)
            check_udp_family(socket.AF_INET6, tracker_port, 0x34)
            check_udp_burst(tracker_port)
            check_public_metrics_absent(tracker_port)
            stop_tracker(process, admin_port)
        finally:
            force_cleanup(process)


def run_ipv6_only(executable: Path, root: Path, tracker_port: int, admin_port: int) -> None:
    config = root / "ipv6-only.json"
    log_path = root / "ipv6-only.log"
    write_config(config, "ipv6_only", tracker_port, admin_port)
    process = None
    with log_path.open("wb") as log_file:
        try:
            process = start_tracker(executable, config, log_file)
            wait_ready(process, tracker_port)
            check_http_family(socket.AF_INET6, tracker_port, 0x41)
            try:
                tcp_request(
                    socket.AF_INET,
                    tracker_port,
                    announce_request(
                        bytes([0x42]) * 20,
                        b"-ZO0001-POSIX-PEER03",
                        6881,
                    ),
                    0.5,
                )
            except OSError:
                pass
            else:
                raise AssertionError("IPv6-only TCP listener accepted IPv4")

            check_udp_family(socket.AF_INET6, tracker_port, 0x43)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.settimeout(0.5)
                client.sendto(
                    struct.pack(">QII", PROTOCOL_ID, 0, 0x44000000),
                    endpoint(socket.AF_INET, tracker_port),
                )
                try:
                    client.recvfrom(2048)
                except OSError:
                    pass
                else:
                    raise AssertionError("IPv6-only UDP listener accepted IPv4")
            stop_tracker(process, admin_port)
        finally:
            force_cleanup(process)


def run_signal_and_restart(
    executable: Path,
    root: Path,
    tracker_port: int,
    admin_port: int,
) -> None:
    config = root / "signal.json"
    log_path = root / "signal.log"
    write_config(config, "dual_stack", tracker_port, admin_port)
    for iteration in range(2):
        process = None
        with log_path.open("ab") as log_file:
            try:
                process = start_tracker(executable, config, log_file)
                wait_ready(process, tracker_port)
                if iteration == 0:
                    process.send_signal(signal.SIGTERM)
                    try:
                        code = process.wait(timeout=8.0)
                    except subprocess.TimeoutExpired as error:
                        raise AssertionError("SIGTERM shutdown exceeded deadline") from error
                    if code != 0:
                        raise AssertionError(f"SIGTERM shutdown exited with {code}")
                else:
                    stop_tracker(process, admin_port)
            finally:
                force_cleanup(process)


def run_partial_startup_failure(
    executable: Path,
    root: Path,
    tracker_port: int,
    admin_port: int,
) -> None:
    config = root / "startup-failure.json"
    log_path = root / "startup-failure.log"
    write_config(config, "dual_stack", tracker_port, admin_port)

    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as blocker:
        blocker.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        blocker.bind(("::1", admin_port))
        blocker.listen(1)
        process = None
        with log_path.open("wb") as log_file:
            try:
                process = start_tracker(executable, config, log_file)
                try:
                    code = process.wait(timeout=5.0)
                except subprocess.TimeoutExpired as error:
                    raise AssertionError(
                        "tracker published readiness despite admin bind failure"
                    ) from error
                if code == 0:
                    raise AssertionError("tracker accepted a conflicting admin listener")
            finally:
                force_cleanup(process)

    # Public TCP/UDP were created before the admin bind. Reusing every port
    # proves that the partial-startup unwind closed them.
    process = None
    with log_path.open("ab") as log_file:
        try:
            process = start_tracker(executable, config, log_file)
            wait_ready(process, tracker_port)
            check_http_family(socket.AF_INET6, tracker_port, 0x51)
            check_udp_family(socket.AF_INET6, tracker_port, 0x52)
            stop_tracker(process, admin_port)
        finally:
            force_cleanup(process)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--executable", required=True, type=Path)
    args = parser.parse_args()
    executable = args.executable.resolve()
    if not executable.is_file():
        raise SystemExit(f"tracker executable not found: {executable}")
    if os.name == "nt":
        raise SystemExit("posix integration requires a POSIX host")

    with tempfile.TemporaryDirectory(prefix="zopentracker-posix-") as temporary:
        root = Path(temporary)
        subprocess.run(
            [
                str(executable),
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
        ports: set[int] = set()
        while len(ports) < 8:
            ports.add(free_port())
        (
            dual_tracker,
            dual_admin,
            v6_tracker,
            v6_admin,
            signal_tracker,
            signal_admin,
            failure_tracker,
            failure_admin,
        ) = ports
        try:
            run_dual_stack(executable, root, dual_tracker, dual_admin)
            run_ipv6_only(executable, root, v6_tracker, v6_admin)
            run_signal_and_restart(
                executable,
                root,
                signal_tracker,
                signal_admin,
            )
            run_partial_startup_failure(
                executable,
                root,
                failure_tracker,
                failure_admin,
            )
        except BaseException:
            for log_path in sorted(root.glob("*.log")):
                print(f"--- {log_path.name} ---")
                print(log_path.read_text(encoding="utf-8", errors="replace"))
            raise
    print(
        "POSIX integration passed: one-socket dual-stack/IPv6-only HTTP+UDP, "
        "public-route isolation, partial-startup unwind, restart, "
        "and SIGTERM."
    )


if __name__ == "__main__":
    main()
