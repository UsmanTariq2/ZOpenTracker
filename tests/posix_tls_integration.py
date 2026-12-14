#!/usr/bin/env python3
"""Bounded native-TLS interoperability test for a ZOpenTracker executable."""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import pathlib
import shutil
import signal
import socket
import ssl
import subprocess
import tempfile
import time
import threading


def request(
    port: int, minimum: ssl.TLSVersion, maximum: ssl.TLSVersion
) -> tuple[bytes, str | None]:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = minimum
    context.maximum_version = maximum
    context.set_alpn_protocols(["http/1.1"])
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as raw:
        raw.settimeout(3)
        raw.connect(("::1", port))
        with context.wrap_socket(raw, server_hostname="localhost") as stream:
            selected_alpn = stream.selected_alpn_protocol()
            stream.sendall(
                b"GET /healthz HTTP/1.1\r\n"
                b"Host: localhost\r\n"
                b"Connection: close\r\n\r\n"
            )
            response = bytearray()
            while True:
                block = stream.recv(4096)
                if not block:
                    return bytes(response), selected_alpn
                response.extend(block)


def admin_health(port: int) -> bytes:
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as stream:
        stream.settimeout(2)
        stream.connect(("::1", port))
        stream.sendall(
            b"GET /healthz HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Connection: close\r\n\r\n"
        )
        return stream.recv(1024)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--executable", required=True)
    parser.add_argument("--port", type=int, default=16969)
    parser.add_argument("--admin-port", type=int, default=19090)
    parser.add_argument(
        "--minimum-version",
        choices=("tls1_2", "tls1_3"),
        default="tls1_2",
    )
    args = parser.parse_args()

    executable = pathlib.Path(args.executable).resolve()
    if not executable.is_file():
        raise RuntimeError(f"missing executable: {executable}")
    openssl = shutil.which("openssl")
    if openssl is None:
        raise RuntimeError("OpenSSL command is required")

    with tempfile.TemporaryDirectory(prefix="zopentracker-tls-") as raw_dir:
        directory = pathlib.Path(raw_dir)
        subprocess.run(
            [
                str(executable),
                "init",
                "--data-dir",
                str(directory),
                "--plaintext",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=15,
        )
        certificate = directory / "tracker-chain.pem"
        private_key = directory / "tracker-key.pem"
        subprocess.run(
            [
                openssl,
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-sha256",
                "-nodes",
                "-keyout",
                str(private_key),
                "-out",
                str(certificate),
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=DNS:localhost,IP:::1",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=15,
        )
        config = {
            "version": 2,
            "network": {
                "mode": "ipv6_only",
                "bind": "::1",
                "tracker_tcp_port": args.port,
                "tracker_udp_port": args.port,
                "tcp_workers": 4,
            },
            "tracker_tcp": {
                "transport": "tls",
                "tls": {
                    "certificate_chain_file": str(certificate),
                    "private_key_file": str(private_key),
                    "minimum_version": args.minimum_version,
                    "handshake_timeout_seconds": 2,
                    "max_concurrent_handshakes": 4,
                },
            },
            "admin": {
                "enabled": True,
                "bind": "::1",
                "port": args.admin_port,
            },
        }
        config_path = directory / "zopentracker.json"
        config_path.write_text(json.dumps(config), encoding="utf-8")
        process = subprocess.Popen(
            [str(executable), "--config", str(config_path)],
            cwd=directory,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            readiness_version = (
                ssl.TLSVersion.TLSv1_3
                if args.minimum_version == "tls1_3"
                else ssl.TLSVersion.TLSv1_2
            )
            deadline = time.monotonic() + 8
            while True:
                if process.poll() is not None:
                    _, stderr = process.communicate(timeout=1)
                    raise RuntimeError(f"tracker exited during startup:\n{stderr}")
                try:
                    response, readiness_alpn = request(
                        args.port,
                        readiness_version,
                        readiness_version,
                    )
                    break
                except (ConnectionError, OSError, ssl.SSLError):
                    if time.monotonic() >= deadline:
                        raise RuntimeError("TLS listener did not become ready")
                    time.sleep(0.05)

            if not response.startswith(b"HTTP/1.1 404 Not Found\r\n"):
                raise AssertionError(f"unexpected TLS response: {response!r}")
            if readiness_alpn != "http/1.1":
                raise AssertionError(
                    f"unexpected negotiated ALPN: {readiness_alpn!r}"
                )
            if args.minimum_version == "tls1_3":
                try:
                    request(
                        args.port,
                        ssl.TLSVersion.TLSv1_2,
                        ssl.TLSVersion.TLSv1_2,
                    )
                except (ssl.SSLError, ConnectionError, OSError):
                    pass
                else:
                    raise AssertionError(
                        "TLS 1.3 minimum accepted a TLS 1.2 client"
                    )
            response_13, alpn_13 = request(
                args.port,
                ssl.TLSVersion.TLSv1_3,
                ssl.TLSVersion.TLSv1_3,
            )
            if not response_13.startswith(b"HTTP/1.1 404 Not Found\r\n"):
                raise AssertionError(f"unexpected TLS 1.3 response: {response_13!r}")
            if alpn_13 != "http/1.1":
                raise AssertionError(f"unexpected TLS 1.3 ALPN: {alpn_13!r}")

            # Drive all four handshake workers through real key exchanges.
            # Repeated waves exercise the shared certificate and PSA key slots.
            barrier = threading.Barrier(4, timeout=10)

            def parallel_handshake(index: int) -> None:
                version = readiness_version if index % 2 == 0 else ssl.TLSVersion.TLSv1_3
                barrier.wait()
                body, alpn = request(args.port, version, version)
                if not body.startswith(b"HTTP/1.1 404 Not Found\r\n") or alpn != "http/1.1":
                    raise AssertionError(f"unexpected concurrent TLS response for {version}")

            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as workers:
                for _ in range(6):
                    list(workers.map(parallel_handshake, range(4)))

            slow_clients: list[socket.socket] = []
            try:
                for _ in range(4):
                    slow = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                    slow.settimeout(3)
                    slow.connect(("::1", args.port))
                    slow.sendall(b"\x16")
                    slow_clients.append(slow)
                time.sleep(0.1)
                started = time.monotonic()
                health = admin_health(args.admin_port)
                elapsed = time.monotonic() - started
                if not health.startswith(b"HTTP/1.1 404 Not Found\r\n"):
                    raise AssertionError(
                        "legacy admin route did not respond promptly and remain "
                        f"unpublished under TLS saturation: {health!r}"
                    )
                if elapsed >= 1:
                    raise AssertionError(
                        "legacy admin route took "
                        f"{elapsed:.3f}s under TLS saturation"
                    )
            finally:
                for slow in slow_clients:
                    slow.close()

            with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as plain:
                plain.settimeout(3)
                plain.connect(("::1", args.port))
                plain.sendall(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
                try:
                    plaintext_response = plain.recv(128)
                except ConnectionResetError:
                    plaintext_response = b""
                if plaintext_response.startswith(b"HTTP/"):
                    raise AssertionError("TLS listener accepted plaintext HTTP")
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGTERM)
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=2)
            stdout, stderr = process.communicate()
            if process.returncode not in (0, -signal.SIGTERM):
                raise RuntimeError(
                    f"tracker exited with {process.returncode}\n"
                    f"stdout:\n{stdout}\nstderr:\n{stderr}"
                )

    print(
        "POSIX native TLS interoperability, 24 concurrent client exchanges, version floor, ALPN, "
        f"and saturation isolation passed ({args.minimum_version})"
    )


if __name__ == "__main__":
    main()
