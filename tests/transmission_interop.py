#!/usr/bin/env python3
"""Bounded real-client HTTP and UDP interoperability test using Transmission."""

from __future__ import annotations

import argparse
import json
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


def metrics(admin_port: int) -> dict[str, int]:
    response = tcp_request(
        admin_port,
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    result: dict[str, int] = {}
    for line in body(response).decode("ascii").splitlines():
        if not line or line.startswith("#"):
            continue
        name, value = line.split()
        result[name] = int(value)
    return result


def wait_ready(process: subprocess.Popen[bytes], admin_port: int) -> None:
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"tracker exited during startup with {process.returncode}")
        try:
            response = tcp_request(
                admin_port,
                b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n"
                b"Connection: close\r\n\r\n",
                0.5,
            )
            if response.startswith(b"HTTP/1.1 200 OK"):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("tracker did not become ready within 8 seconds")


def stop_tracker(process: subprocess.Popen[bytes], admin_port: int) -> None:
    response = tcp_request(
        admin_port,
        b"POST /shutdown HTTP/1.1\r\nHost: localhost\r\n"
        b"Content-Length: 0\r\nConnection: close\r\n\r\n",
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
                "version": 1,
                "network": {
                    "mode": "ipv6_only",
                    "bind": "::1",
                    "http_port": tracker_port,
                    "udp_port": tracker_port,
                    "tcp_backlog": 128,
                    "max_connections": 64,
                    "header_timeout_seconds": 3,
                    "write_timeout_seconds": 3,
                    "shutdown_grace_seconds": 5,
                },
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
                    "shutdown_enabled": True,
                },
                "persistence": {"enabled": False},
                "rate_limits": {"enabled": False},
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
                if metrics(admin_port).get(metric_name, 0) > previous:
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
                wait_ready(tracker, admin_port)
                before = metrics(admin_port)
                run_client_until(
                    transmission,
                    http_torrent,
                    root,
                    admin_port,
                    "zopentracker_http_requests_total",
                    before.get("zopentracker_http_requests_total", 0),
                )
                after_http = metrics(admin_port)
                run_client_until(
                    transmission,
                    udp_torrent,
                    root,
                    admin_port,
                    "zopentracker_udp_announces_total",
                    after_http.get("zopentracker_udp_announces_total", 0),
                )
                final = metrics(admin_port)
                if final.get("zopentracker_swarms", 0) < 2:
                    raise RuntimeError("real clients did not create both swarms")
                stop_tracker(tracker, admin_port)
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
