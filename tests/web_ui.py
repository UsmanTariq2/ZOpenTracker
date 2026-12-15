"""Exercise the embedded assets and authenticated API on isolated IPv6 loopback."""
import argparse
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import uuid
import time

from posix_integration import free_port, wait_ready
from posix_remote_management import tls_get


def run(executable, root):
    env = dict(os.environ, XDG_CONFIG_HOME=str(root / "config"))
    data = root / "tracker-data"
    path = data / "zopentracker.json"
    # A stale command must never start a listener or modify the directory.
    stale = subprocess.run([str(executable), "init"], cwd=root, timeout=5, capture_output=True)
    assert stale.returncode != 0 and not data.exists()
    damaged = root / "incomplete"
    (damaged / "tracker-data").mkdir(parents=True)
    marker = damaged / "tracker-data" / "keep"
    marker.write_text("preserve")
    refused = subprocess.run([str(executable)], cwd=damaged, timeout=5, capture_output=True)
    assert refused.returncode != 0 and list(marker.parent.iterdir()) == [marker]
    assert marker.read_text() == "preserve"

    initial = subprocess.Popen([str(executable)], cwd=root, env=env, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT)
    try:
        for _ in range(150):
            if initial.poll() is not None:
                raise RuntimeError("initial startup failed: " + initial.stdout.read().decode())
            if path.exists():
                config = json.loads(path.read_text())
                assert config["network"]["bind"] == "::1"
                assert config["admin"]["bind"] == "::1"
                assert not config["management"]["remote_enabled"]
                assert not config["tracker"]["auto_register_public"]
                assert config["tracker_tcp"]["transport"] == "tls"
                cert = data / "tls/tracker-chain.pem"
                keyfile = data / "tls/tracker-key.pem"
                token_file = data / "initial-admin.token"
                token = token_file.read_text()
                assert re.fullmatch(r"[0-9a-f]{64}", token)
                if os.name == "posix":
                    assert not (data.stat().st_mode & 0o077)
                    assert not (token_file.stat().st_mode & 0o077)
                    assert not (keyfile.stat().st_mode & 0o077)
                try:
                    # No credentials sent to default ports until the new process
                    # has answered on its own randomly keyed TLS tracker.
                    assert tls_get(6969, "/metrics", cert)[0] == 404
                    break
                except OSError:
                    pass
            time.sleep(0.05)
        else:
            raise AssertionError("initial tracker did not become ready")
    finally:
        initial.terminate()
        output = initial.communicate(timeout=10)[0]
    assert token.encode() not in output
    token_file.unlink()
    config["tracker_tcp"] = {"transport": "plaintext"}
    tracker, admin = free_port(), free_port()
    while tracker == admin:
        admin = free_port()
    config["network"].update(mode="ipv6_only", bind="::1", tracker_tcp_port=tracker,
                             tracker_udp_port=tracker, tcp_workers=2)
    config["admin"] = dict(enabled=True, bind="::1", port=admin)
    remote = free_port()
    while remote in (tracker, admin):
        remote = free_port()
    config["management"] = dict(remote_enabled=True, port=remote, bind="::1",
                                network_mode="ipv6_only", tls=dict(
                                    certificate_chain_file=str(cert),
                                    max_concurrent_handshakes=2, private_key_file=str(keyfile)))
    path.write_text(json.dumps(config))

    def request(resource, expected=200, *, port=admin, auth=True, payload=None, key=None):
        headers = {"Authorization": "Bearer " + token} if auth else {}
        if payload is not None:
            headers["Content-Type"] = "application/json"
            if key is not None:
                headers["Idempotency-Key"] = key
        conn = http.client.HTTPConnection("::1", port, timeout=5)
        try:
            conn.request("POST" if payload is not None else "GET", resource,
                         None if payload is None else json.dumps(payload), headers)
            response = conn.getresponse()
            body = response.read()
            assert response.status == expected, (resource, response.status, expected)
            assert token.encode() not in body
            if port == admin:
                assert response.headers["Cache-Control"] == "no-store"
                assert not response.headers.get("Access-Control-Allow-Origin")
            return body, response.headers
        finally:
            conn.close()

    def get(route):
        return json.loads(request("/admin/v1/" + route)[0])

    def post(route, payload, status=200, key=None):
        return json.loads(request("/admin/v1/" + route, status, payload=payload,
                                  key=key or uuid.uuid4().hex)[0])

    process = subprocess.Popen([str(executable)], cwd=root, env=env,
                               stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        wait_ready(process, tracker)
        for route, mime in [("/admin/", "text/html"), ("/admin/app.js", "text/javascript"),
                            ("/admin/app.css", "text/css")]:
            body, headers = request(route, auth=False)
            assert body and headers.get_content_type() == mime
            assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
            assert headers["X-Content-Type-Options"] == "nosniff"
            request(route, 400, port=tracker, auth=False)
            status, raw = tls_get(remote, route, cert)
            assert status == 200 and raw.endswith(body)
        assert tls_get(remote, "/admin/v1/users?limit=1", cert)[0] == 401
        assert tls_get(remote, "/admin/v1/users?limit=1", cert, token)[0] == 200
        request("/admin/v1/users?limit=1", 401, auth=False)
        request("/admin/v1/users?limit=101", 400)
        request("/admin/v1/users?token=no", 400)
        request("/admin/v1/users", 428, payload={"name": "one"})
        assert not token_file.exists()
        assert get("whoami")["admin"]["name"] == "admin"
        assert get("status")["ready"]
        for route in ("health", "ready", "tls-status", "ratio-policy", "bonus-policy",
                      "user-limits", "anomaly-policy", "heuristic-policy"):
            assert get(route)["ok"], route
        assert b"zopentracker_" in request("/admin/v1/metrics")[0]
        for route in ("admins", "admin-tokens", "users", "user-passkeys", "groups",
                      "settings", "audit", "torrents", "bans", "client-rules", "anomalies",
                      "held-credits", "accounting/sessions", "accounting/snatches"):
            assert "next_cursor" in get(route + "?limit=2"), route
        post("users", {"name": "one"}, 201, "same-key")
        post("users", {"name": "one"}, 201, "same-key")
        post("users", {"name": "two"}, 409, "same-key")
        post("users", {"name": "two"}, 201)
        first = get("users?limit=1")
        post("users", {"name": "three"}, 201)
        rest = get("users?limit=2&cursor=" + first["next_cursor"])
        assert [r["name"] for r in first["users"] + rest["users"]] == ["one", "two", "three"]
        assert rest["next_cursor"] is None
        post("groups", {"name": "members"}, 201)
        post("user-groups", {"user": "one", "group": "members", "action": "add"})
        post("torrents", {"info_hash": "a" * 40, "size_bytes": 1024, "access": "private"}, 201)
        post("torrent-groups", {"info_hash": "a" * 40, "group": "members", "action": "add"})
        result = post("user-passkeys", {"user": "one", "channel": "http"}, 201)
        assert result["passkey"] not in json.dumps(get("user-passkeys"))
        post("user-passkey-revoke", {"credential_id": result["credential"]["id"]})
        for key in ("z.test", "a.test"):
            post("settings", {"key": key, "value": "test"})
        first = get("settings?limit=1")
        rest = get("settings?cursor=" + first["next_cursor"])
        assert first["settings"][0]["key"] < rest["settings"][0]["key"]
        # Escaping quotes doubles the row size. The byte budget should split
        # the page before 100 rows without losing the continuation.
        for index in range(36):
            post("settings", {"key": f"big.{index:02d}", "value": '"' * 1024})
        first = get("settings")
        rest = get("settings?cursor=" + first["next_cursor"])
        keys = [r["key"] for r in first["settings"] + rest["settings"]]
        assert len([key for key in keys if key.startswith("big.")]) == 36
        assert keys == sorted(set(keys))
        first = get("audit?limit=2")
        post("user-state", {"user": "two", "state": "disabled"})
        rest = get("audit?cursor=" + first["next_cursor"])
        assert rest["events"][0]["id"] < first["events"][-1]["id"]
        assert result["passkey"] not in json.dumps(rest)
        if os.getenv("ZOT_BROWSER"):
            subprocess.run(["node", Path(__file__).resolve().parents[1] / "webui/browser.test.ts",
                            f"http://[::1]:{admin}/admin/"], input=token, text=True, check=True, timeout=60)
        print("WebUI assets, listener isolation, zero-argument bootstrap, 14 list routes, paging and mutations passed")
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


if __name__ == "__main__":
    args = argparse.ArgumentParser()
    args.add_argument("--executable", type=Path, required=True)
    with tempfile.TemporaryDirectory(prefix="zot-web-") as temp:
        run(args.parse_args().executable.resolve(), Path(temp))
