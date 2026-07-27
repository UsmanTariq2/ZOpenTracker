#!/usr/bin/env python3
"""Bounded real-client HTTP and UDP interoperability test using Transmission."""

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


def executable_path(value: str) -> Path:
    path = Path(value).resolve()
    if not path.is_file():
        raise argparse.ArgumentTypeError(f"tracker executable not found: {path}")
    return path


def require_command(name: str) -> str:
    path = shutil.which(name)
    if path is None:
        raise SystemExit(f"required command not found: {name}")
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


def tcp_request(port: int, request: bytes, timeout: float = 1.0) -> bytes:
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


def body(response: bytes) -> bytes:
    head, separator, value = response.partition(b"\r\n\r\n")
    if not separator or not head.startswith(b"HTTP/1.1 200 OK"):
        raise RuntimeError(f"unexpected admin response: {response[:160]!r}")
    return value


def metrics(admin_port: int, token: str) -> dict[str, int]:
    request = (
        "GET /admin/v1/metrics HTTP/1.1\r\n"
        "Host: localhost\r\n"
        f"Authorization: Bearer {token}\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")
    response = tcp_request(
        admin_port,
        request,
    )
    result: dict[str, int] = {}
    for line in body(response).decode("ascii").splitlines():
        if not line or line.startswith("#"):
            continue
        name, value = line.split()
        result[name] = int(value)
    return result


def wait_ready(
    process: subprocess.Popen[bytes],
    admin_port: int,
    token: str,
) -> None:
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"tracker exited during startup with {process.returncode}")
        try:
            request = (
                "GET /admin/v1/health HTTP/1.1\r\n"
                "Host: localhost\r\n"
                f"Authorization: Bearer {token}\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii")
            response = tcp_request(admin_port, request, 0.5)
            if response.startswith(b"HTTP/1.1 200 OK"):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("tracker did not become ready within 8 seconds")


def stop_tracker(
    process: subprocess.Popen[bytes],
    admin_port: int,
    token: str,
) -> None:
    request = (
        "POST /admin/v1/shutdown HTTP/1.1\r\n"
        "Host: localhost\r\n"
        f"Authorization: Bearer {token}\r\n"
        "Idempotency-Key: transmission-shutdown\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: 2\r\nConnection: close\r\n\r\n{}"
    ).encode("ascii")
    response = tcp_request(
        admin_port,
        request,
    )
    if not response.startswith(b"HTTP/1.1 202 Accepted"):
        raise RuntimeError("tracker did not accept shutdown")
    try:
        code = process.wait(timeout=8.0)
    except subprocess.TimeoutExpired as error:
        process.kill()
        process.wait(timeout=3.0)
        raise RuntimeError("tracker exceeded shutdown deadline") from error
    if code != 0:
        raise RuntimeError(f"tracker exited with {code}")


def force_cleanup(process: subprocess.Popen[bytes] | None) -> None:
    if process is None or process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=3.0)


def write_config(path: Path, tracker_port: int, admin_port: int) -> None:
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
                    "max_connections": 64,
                    "header_timeout_seconds": 3,
                    "write_timeout_seconds": 3,
                    "shutdown_grace_seconds": 5,
                },
                "tracker_tcp": {"transport": "plaintext"},
                "tracker": {
                    "shards": 16,
                    "max_swarms": 100,
                    "max_peers": 100,
                    "max_peers_per_swarm": 50,
                    "max_numwant": 50,
                    "announce_interval_seconds": 60,
                    "peer_timeout_seconds": 120,
                    "empty_swarm_timeout_seconds": 600,
                    "auto_register_public": True,
                },
                "private": {"enabled": False},
                "udp": {"connection_slice_seconds": 60, "workers": 2},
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


def make_torrent(
    creator: str,
    root: Path,
    name: str,
    tracker_url: str,
) -> Path:
    payload = root / f"{name}.bin"
    payload.write_bytes((name.encode("ascii") + b"\n") * 1024)
    torrent = root / f"{name}.torrent"
    subprocess.run(
        [
            creator,
            "--anonymize",
            "--tracker",
            tracker_url,
            "--outfile",
            str(torrent),
            str(payload),
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=10.0,
        check=True,
    )
    return torrent


def run_client_until(
    transmission: str,
    torrent: Path,
    root: Path,
    admin_port: int,
    admin_token: str,
    metric_name: str,
    previous: int,
) -> None:
    config_dir = root / f"config-{torrent.stem}"
    download_dir = root / f"download-{torrent.stem}"
    config_dir.mkdir()
    download_dir.mkdir()
    log_path = root / f"{torrent.stem}.log"
    process = None
    with log_path.open("wb") as log_file:
        try:
            process = subprocess.Popen(
                [
                    transmission,
                    "--config-dir",
                    str(config_dir),
                    "--no-portmap",
                    "--no-blocklist",
                    "--download-dir",
                    str(download_dir),
                    str(torrent),
                ],
                stdin=subprocess.DEVNULL,
                stdout=log_file,
                stderr=subprocess.STDOUT,
            )
            deadline = time.monotonic() + 15.0
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError(
                        f"Transmission exited before {metric_name} advanced"
                    )
                if metrics(admin_port, admin_token).get(metric_name, 0) > previous:
                    process.send_signal(signal.SIGINT)
                    try:
                        process.wait(timeout=5.0)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=3.0)
                    return
                time.sleep(0.2)
            raise RuntimeError(f"Transmission did not advance {metric_name}")
        except BaseException:
            print(f"--- {torrent.stem} Transmission log ---")
            print(log_path.read_text(encoding="utf-8", errors="replace"))
            raise
        finally:
            force_cleanup(process)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--executable", required=True, type=executable_path)
    args = parser.parse_args()
    creator = require_command("transmission-create")
    transmission = require_command("transmission-cli")

    with tempfile.TemporaryDirectory(prefix="zopentracker-transmission-") as temporary:
        root = Path(temporary)
        tracker_port = free_port()
        admin_port = free_port()
        config = root / "zopentracker.json"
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
            raise RuntimeError("bootstrap omitted administrator token")
        admin_token = token_match.group(1)
        write_config(config, tracker_port, admin_port)
        http_torrent = make_torrent(
            creator,
            root,
            "http-client",
            f"http://[::1]:{tracker_port}/announce",
        )
        udp_torrent = make_torrent(
            creator,
            root,
            "udp-client",
            f"udp://[::1]:{tracker_port}/announce",
        )

        log_path = root / "tracker.log"
        tracker = None
        with log_path.open("wb") as log_file:
            try:
                tracker = subprocess.Popen(
                    [str(args.executable), "--config", str(config)],
                    stdin=subprocess.DEVNULL,
                    stdout=log_file,
                    stderr=subprocess.STDOUT,
                )
                wait_ready(tracker, admin_port, admin_token)
                before = metrics(admin_port, admin_token)
                run_client_until(
                    transmission,
                    http_torrent,
                    root,
                    admin_port,
                    admin_token,
                    "zopentracker_http_requests_total",
                    before.get("zopentracker_http_requests_total", 0),
                )
                after_http = metrics(admin_port, admin_token)
                run_client_until(
                    transmission,
                    udp_torrent,
                    root,
                    admin_port,
                    admin_token,
                    "zopentracker_udp_announces_total",
                    after_http.get("zopentracker_udp_announces_total", 0),
                )
                final = metrics(admin_port, admin_token)
                if final.get("zopentracker_swarms", 0) < 2:
                    raise RuntimeError("real clients did not create both swarms")
                stop_tracker(tracker, admin_port, admin_token)
            except BaseException:
                print("--- tracker log ---")
                print(log_path.read_text(encoding="utf-8", errors="replace"))
                raise
            finally:
                force_cleanup(tracker)

    print(
        "Transmission 4.1.1 interoperability passed: native-IPv6 "
        "HTTP and BEP 15 UDP announces."
    )


if __name__ == "__main__":
    main()
