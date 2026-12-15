#!/usr/bin/env python3
"""Cross-platform coverage of every management operation through the HTTP API.

The tracker has no management CLI. This test drives the same authenticated
routes the WebUI and embedding hosts use: administrators and tokens,
settings, groups, users, passkeys, limits, torrents and their policies,
accounting reads and corrections, bonus, ratio and hit-and-run policy,
client rules, bans, TLS status, audit and idempotent replay.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from management_api import Client, Endpoint


def free_port() -> int:
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as listener:
        listener.bind(("::1", 0))
        return int(listener.getsockname()[1])


def check(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def run(executable: Path, root: Path) -> None:
    data = root / "data"
    initialized = subprocess.run(
        [str(executable), "init", "--data-dir", str(data),
         "--admin-name", "integration-admin", "--plaintext"],
        text=True, capture_output=True, timeout=30, check=True,
    )
    token = re.search(r"admin token \(show once\): ([0-9a-f]{64})",
                      initialized.stdout + initialized.stderr).group(1)
    tracker_port = free_port()
    admin_port = free_port()
    while admin_port == tracker_port:
        admin_port = free_port()
    config_path = data / "zopentracker.json"
    config = json.loads(config_path.read_text(encoding="utf-8"))
    config["network"].update(mode="ipv6_only", bind="::1",
                             tracker_tcp_port=tracker_port,
                             tracker_udp_port=tracker_port, tcp_workers=2)
    config["private"]["enabled"] = True
    config["private"]["allow_insecure_plaintext"] = True
    config["admin"] = {"enabled": True, "bind": "::1", "port": admin_port}
    config_path.write_text(json.dumps(config, indent=2), encoding="utf-8")

    log_path = root / "tracker.log"
    with log_path.open("wb") as log:
        process = subprocess.Popen([str(executable), "--config", str(config_path)],
                                   stdin=subprocess.DEVNULL, stdout=log,
                                   stderr=subprocess.STDOUT)
        try:
            api = Client(Endpoint("::1", admin_port), token)
            for _ in range(100):
                if process.poll() is not None:
                    raise AssertionError("tracker exited: " + log_path.read_text())
                try:
                    if api.raw("GET", "health").status == 200:
                        break
                except OSError:
                    pass
                time.sleep(0.1)
            else:
                raise AssertionError("management API did not become ready")
            exercise(api)
            api.post("shutdown", {}, "operations-shutdown")
            check(process.wait(timeout=15) == 0, "clean API shutdown failed")
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)


def exercise(api: Client) -> None:
    check(api.get("whoami").json()["admin"]["name"] == "integration-admin",
          "whoami returned the wrong administrator")
    unauthenticated = Client(api.endpoint, "0" * 64)
    check(unauthenticated.raw("GET", "health").status == 401,
          "an unknown token was accepted")
    for route in ("ready", "status", "tls-status"):
        api.get(route)
    check(b"zopentracker_" in api.get("metrics").body, "metrics omitted")

    # Administrators and tokens: equal-role admins, disable/enable,
    # rotation, issue and revocation all take effect immediately.
    created = api.post("admins", {"name": "operator", "expires_in_seconds": 3600},
                       "ops-admin").text
    match = re.search(r'"token":\{"id":([0-9]+),"value":"([0-9a-f]{64})"', created)
    check(match is not None, "admin creation omitted its token: " + created)
    operator_token_id = int(match.group(1))
    operator = Client(api.endpoint, match.group(2))
    operator.get("health")
    tokens = api.get("admin-tokens").text
    check('"value"' not in tokens and '"digest"' not in tokens,
          "token list exposed secret material")
    api.post("admin-state", {"name": "operator", "state": "disabled"}, "ops-disable")
    check(operator.raw("GET", "health").status == 401, "disabled admin still valid")
    api.post("admin-state", {"name": "operator", "state": "enabled"}, "ops-enable")
    operator.get("health")
    rotated = api.post("admin-token-rotate", {"token_id": operator_token_id},
                       "ops-rotate").text
    match = re.search(r'"rotation_parent_id":[0-9]+,"value":"([0-9a-f]{64})"', rotated)
    check(match is not None, "rotation omitted the new secret: " + rotated)
    check(operator.raw("GET", "health").status == 401, "rotated token still valid")
    Client(api.endpoint, match.group(1)).get("health")
    issued = api.post("admin-token-issue", {"admin": "operator", "label": "automation",
                                            "expires_in_seconds": 1800},
                      "ops-issue").text
    match = re.search(r'"token":\{"id":([0-9]+),"admin_id":[0-9]+,"value":"([0-9a-f]{64})"',
                      issued)
    check(match is not None, "issue omitted the secret: " + issued)
    automation = Client(api.endpoint, match.group(2))
    automation.get("health")
    api.post("admin-token-revoke", {"token_id": int(match.group(1))}, "ops-revoke")
    check(automation.raw("GET", "health").status == 401, "revoked token still valid")

    # Idempotency: the same key replays, a different body conflicts.
    first = api.post("settings", {"key": "ratio.minimum", "value": "0.75"}, "ops-setting")
    replay = api.post("settings", {"key": "ratio.minimum", "value": "0.75"}, "ops-setting")
    check(first.body == replay.body, "idempotent replay diverged")
    api.post("settings", {"key": "ratio.minimum", "value": "0.5"}, "ops-setting",
             expect=409)
    check("ratio.minimum" in api.get("settings").text, "setting not listed")
    check(api.raw("POST", "settings", {"key": "x", "value": "y"}, key=None).status in
          range(200, 300), "fresh idempotency keys should be accepted")

    # Groups, users, passkeys and limits.
    api.post("groups", {"name": "members"}, "ops-group")
    api.post("users", {"name": "alice", "issue_http_passkey": True}, "ops-user")
    api.post("user-groups", {"user": "alice", "group": "members", "action": "add"},
             "ops-user-group")
    rotated = api.post("user-passkey-rotate", {"user": "alice", "channel": "http",
                                               "grace_seconds": 600}, "ops-rotate-http").text
    check(re.search(r'"passkey":"[0-9a-f]{64}"', rotated) is not None,
          "passkey rotation omitted the new secret: " + rotated)
    issued = api.post("user-passkeys", {"user": "alice", "channel": "udp"},
                      "ops-passkey-udp").json()
    credential_id = issued["credential"]["id"]
    check(issued["passkey"] not in api.get("user-passkeys").text,
          "passkey list exposed a secret")
    api.post("user-passkey-expire", {"credential_id": credential_id,
                                     "expires_in_seconds": 600}, "ops-expire")
    api.post("user-passkey-revoke", {"credential_id": credential_id}, "ops-revoke-key")
    api.post("user-limits", {
        "action": "set", "user": "alice", "max_sessions": 4294967295,
        "max_leech_torrents": 4294967295, "max_seed_torrents": 4294967295,
        "max_sessions_per_torrent": 4294967295, "max_source_prefixes": 4294967295,
        "requests_per_second": 1, "request_burst": 2,
        "minimum_announce_interval_seconds": 0}, "ops-limits")
    api.post("user-limits", {
        "action": "clear", "user": "alice", "max_sessions": None,
        "max_leech_torrents": None, "max_seed_torrents": None,
        "max_sessions_per_torrent": None, "max_source_prefixes": None,
        "requests_per_second": None, "request_burst": None,
        "minimum_announce_interval_seconds": None}, "ops-limits-clear")
    check("alice" in api.get("users").text, "user list omitted alice")

    # Torrents and per-torrent policy.
    info_hash = "0123456789abcdef0123456789abcdef01234567"
    api.post("torrents", {"info_hash": info_hash, "size_bytes": 4294967296,
                          "access": "private"}, "ops-torrent")
    api.post("torrent-groups", {"info_hash": info_hash, "group": "members",
                                "action": "add"}, "ops-torrent-group")
    api.post("torrent-multipliers", {"info_hash": info_hash, "upload_bp": 25000,
                                     "download_bp": 0}, "ops-multiplier")
    api.post("torrent-seed-policy", {
        "info_hash": info_hash, "required_seed_seconds": 259200,
        "minimum_ratio_bp": 100000, "completion_grace_seconds": 86400,
        "deadline_seconds": 1209600, "allowed_active_violations": 2}, "ops-seed")
    shown = api.get("torrents/" + info_hash).text
    check('"configured_access":"private"' in shown and '"name":"members"' in shown,
          "torrent show omitted access or group: " + shown)
    api.post("torrent-access", {"info_hash": info_hash, "access": "denied"},
             "ops-access")
    check(info_hash in api.get("torrents").text, "torrent list omitted the hash")
    # A BitTorrent v2 info hash is the truncated SHA-256 of the info dictionary.
    v2_info = b"d9:file treed5:a.txtd0:d6:lengthi5eeee12:meta versioni2e4:name1:xe"
    v2_hash = hashlib.sha256(v2_info).hexdigest()[:40]
    api.post("torrents", {"info_hash": v2_hash, "size_bytes": 5, "access": "public"},
             "ops-v2")
    check('"size_bytes":5' in api.get("torrents/" + v2_hash).text, "v2 size lost")
    removed = api.post("torrent-remove", {"identifier": v2_hash}, "ops-v2-remove").text
    check('"enabled":false' in removed, "soft removal failed: " + removed)

    # Accounting reads, corrections, bonus, ratio and hit-and-run policy.
    for route in ("accounting/users/alice", "accounting/torrents/" + info_hash,
                  "accounting/user-torrents/alice/" + info_hash,
                  "accounting/sessions", "accounting/snatches",
                  "accounting/reconcile", "bonus/users/alice",
                  "ratio-policy/users/alice", "bonus-policy"):
        api.get(route)
    adjust = {"user": "alice", "torrent": info_hash, "upload_credit_delta": 15,
              "download_charge_delta": 5, "reason": "integration correction"}
    first = api.post("accounting/adjust", adjust, "ops-adjust")
    check(api.post("accounting/adjust", adjust, "ops-adjust").body == first.body,
          "adjustment replay diverged")
    pair = api.get("accounting/user-torrents/alice/" + info_hash).text
    check("15" in pair, "adjustment not visible: " + pair)
    for action, points, credit in (("grant", 2500000, None), ("deduct", 500000, None),
                                   ("redeem", 1000000, 256)):
        api.post("bonus", {"user": "alice", "action": action, "micropoints": points,
                           "upload_credit_bytes": credit,
                           "reason": "integration bonus " + action}, "ops-bonus-" + action)
    api.post("bonus-policy", {
        "enabled": False, "micropoints_per_seed_hour": 0,
        "maximum_credited_torrents": 1, "minimum_seed_seconds": 0,
        "balance_cap_micropoints": 100000000,
        "automatic_threshold_micropoints": None,
        "automatic_redemption_micropoints": None,
        "automatic_upload_credit_bytes": None}, "ops-bonus-policy")
    api.post("ratio-policy", {
        "user": "alice", "minimum_ratio_bp": 100000, "download_grace_bytes": 0,
        "account_age_grace_seconds": 0, "maximum_hit_and_runs": 4294967295,
        "restriction_seconds": None, "seed_only_recovery": True}, "ops-ratio")
    check('"minimum_ratio_bp":100000' in api.get("ratio-policy/users/alice").text,
          "ratio policy not stored")
    # No snatch exists yet, so hit-and-run actions must fail closed.
    check(api.raw("POST", "hit-and-run", {"snatch_id": 1, "action": "waive",
                                          "reason": "none"}).status >= 400,
          "hit-and-run action on a missing snatch succeeded")

    # Client rules and bans.
    rule = api.post("client-rules", {"action": "deny", "peer_id_prefix": "-XX",
                                     "user_agent_pattern": None,
                                     "reason": "blocked peer claim",
                                     "expires_in_seconds": None}, "ops-rule").json()
    rule_id = rule["client_rule"]["id"]
    check('"peer_id_prefix_hex":"2d5858"' in api.get("client-rules").text,
          "client rule not listed")
    api.post("client-rule-remove", {"rule_id": rule_id}, "ops-rule-remove")
    api.post("bans", {"subject_type": "ip", "subject": "2001:db8::1",
                      "reason": "fixture", "expires_in_seconds": None}, "ops-ban")
    bans = api.get("bans").text
    check("2001:db8:0:0:0:0:0:1" in bans, "ban not listed: " + bans)
    ban_id = int(re.search(r'"id":([0-9]+)', bans).group(1))
    api.post("ban-remove", {"ban_id": ban_id}, "ops-unban")

    api.post("group-delete", {"name": "members"}, "ops-group-delete")
    api.post("reload", {}, "ops-reload")
    audit = api.get("audit").text
    for action in ("admin", "torrent", "ban"):
        check(action in audit, "audit omitted " + action + " events")
    check(token_absent(audit, api.token), "audit leaked the administrator token")


def token_absent(text: str, token: str) -> bool:
    return token not in text


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--executable", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="zopentracker-operations-") as temporary:
        run(args.executable.resolve(), Path(temporary))
    print("Management API operations passed: admins/tokens, idempotency, settings, "
          "groups, users, passkeys, limits, torrents and policies, accounting, "
          "bonus, ratio, hit-and-run, client rules, bans, reload, audit, shutdown.")


if __name__ == "__main__":
    main()
