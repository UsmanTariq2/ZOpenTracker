# Getting started with ZOpenTracker

This guide takes a new installation from an empty directory to a working
public or private tracker. Replace
`.\zopentracker.exe` with `./zopentracker` on Linux.

## 1. Get the program

### Download a release

Each [release](https://github.com/UsmanTariq2/ZOpenTracker/releases/latest)
has one archive per system, named `zopentracker-<version>-<system>`:

| System | File |
| --- | --- |
| Linux, most distributions | `x86_64-linux-musl-standard` or `aarch64-linux-musl-standard` |
| Linux with OpenSSL 4, such as Fedora 45 (adds HTTP/3 and post-quantum TLS) | `x86_64-linux-gnu-standard` or `aarch64-linux-gnu-standard` |
| Linux on RISC-V | `riscv64-linux-musl-standard` |
| Windows 11 24H2 or Server 2025 | `x86_64-windows-gnu-standard` or `aarch64-windows-gnu-standard` |
| Smallest build, without the console, TLS 1.3 only | the `minimal` file for your system |
| Library and C header for embedding | the `embedded` file for your system |

`x86_64` is for Intel and AMD processors, `aarch64` for 64-bit Arm. If you are
unsure on Linux, take `x86_64-linux-musl-standard`. The Windows `aarch64` and
the RISC-V builds have not been run by the project yet.

Download the archive and `SHA256SUMS` into the same directory, check the
archive, unpack it and start the program from the directory where it should
keep its data. On Linux:

```sh
sha256sum -c --ignore-missing SHA256SUMS
tar xzf zopentracker-0.4.0-x86_64-linux-musl-standard.tar.gz
mkdir tracker && cd tracker
../zopentracker-0.4.0-x86_64-linux-musl-standard/bin/zopentracker
```

The check must print `OK` after the file name. On Windows, in PowerShell,
compare the hash with the line for your file in `SHA256SUMS`:

```powershell
Get-FileHash zopentracker-0.4.0-x86_64-windows-gnu-standard.zip -Algorithm SHA256
Expand-Archive zopentracker-0.4.0-x86_64-windows-gnu-standard.zip -DestinationPath .
mkdir tracker
cd tracker
..\zopentracker-0.4.0-x86_64-windows-gnu-standard\bin\zopentracker.exe
```

The archive also contains an example configuration,
`zopentracker.example.json`, and the license texts. You do not need to copy the
example: the first start writes its own configuration.

### Or build from source

With [Zig](https://ziglang.org/download/) 0.17.1, in a copy of the repository:

```sh
zig build release-fast     # for speed
zig build release-small    # for a small file, with all features
```

The programs are placed in `zig-out/release/release-fast/<os>-<arch>/bin/` and
`zig-out/release/release-small/<os>-<arch>/bin/`. libmdbx and Mbed TLS are
compiled in. `zig build` alone makes a debug build for diagnosis.

For a production tracker, put the program in a directory of its own and keep
its writable data directory separate from it. The commands below assume that
the program is in the current directory. Otherwise, write its path instead.

## 2. First start

Without arguments, the program runs the tracker. Create an empty working
directory for the service account and start the binary there:

```powershell
cd C:\ZOpenTracker
.\zopentracker.exe
```

Linux:

```sh
cd /var/lib/zopentracker && ./zopentracker
```

The first start creates `tracker-data/` atomically and then serves it:

- `tracker-data/zopentracker.json`, the runtime configuration (format version 2);
- `tracker-data/zopentracker.db`, the durable control and accounting store;
- `tracker-data/tls/`, a self-signed `localhost` tracker certificate and key;
- `tracker-data/initial-admin.token`, the first administrator token.

Every later start reuses `tracker-data/` and never reissues credentials (if you
lose them, see [`reset-admin`](administrator-guide.md#when-no-administrator-can-sign-in)). A
partial or damaged `tracker-data/` is refused rather than replaced.

Copy the token from `initial-admin.token` into a password manager and delete
the file. ZOpenTracker stores only its digest and cannot display it again.
On first startup, accounting also creates `accounting-history.key` to protect
accounting-history identity.

The generated configuration is loopback-only (`::1`), TLS for the TCP
tracker, allowlisted public torrents and the local management listener on
`[::1]:9090`.

## 3. Install a TLS certificate

The tracker reads its certificate from:

```text
tracker-data/tls/tracker-chain.pem
tracker-data/tls/tracker-key.pem
```

The generated pair is only suitable for local testing. Replace both files
with a certificate for your public hostname issued by your CA. Any standard
tool works, for example `openssl req -new -newkey ec -pkeyopt
ec_paramgen_curve:P-256 -nodes -keyout tracker-key.pem -out tracker.csr`.
Install the server certificate followed by its intermediates as
`tracker-chain.pem`. A running tracker uses the new pair within 15 seconds. If the
two files do not belong together, it logs a warning and keeps the old pair.

Protect the private key with filesystem permissions. Never place it in a
shared folder or source-control repository.

## 4. Review and validate configuration

The generated configuration is intentionally compact; omitted fields use the
validated defaults from the current runtime.

The generated file uses `"mode": "ipv6_only"` and `"bind": "::1"`, so only this
machine can connect. For a server that others can reach, these are the main
settings in `zopentracker.json`:

```json
{
  "version": 2,
  "network": {
    "mode": "dual_stack",
    "bind": "::",
    "tracker_tcp_port": 6969,
    "tracker_udp_port": 6969
  },
  "private": {
    "enabled": false,
    "allow_insecure_plaintext": false,
    "allow_udp_bep41_announce": false
  }
}
```

- `dual_stack` uses one IPv6 socket that also accepts IPv4-mapped traffic.
- `ipv6_only` uses the same single socket with IPv4 acceptance disabled.
- There is no separate IPv4 socket and no IPv4-only mode.
- Set `private.enabled` to `true` before serving private torrents.
- Leave private UDP disabled unless you deliberately accept plaintext UDP
  passkeys or place tracker UDP inside a trusted VPN.

The configuration is validated at every start. Unknown fields, duplicate
fields, invalid limits, unsafe management binding, missing TLS settings, and
contradictory security settings stop startup before any listener opens. The log
names the field and its line, for example `tracker-data/zopentracker.json line
12: "admin.port" is not accepted`. The tracker reads the file only when it starts, so
restart it after a change. `zopentracker check` tests the file before that.

## 5. Start the tracker

Start the binary from the directory that contains `tracker-data/`. In a
terminal it shows what you need once all configured listeners and worker groups
are ready. This is a new installation, with a native Linux build on a machine
with at least 8 CPUs:

```text
Starting ZOpenTracker 0.4.0 with the settings in tracker-data/zopentracker.json

ZOpenTracker is running. Press Ctrl+C to stop it.

  Announce URLs  https://[::1]:6969/announce
                 udp://[::1]:6969/announce
  Open to        this computer only (network.bind is "::1")
  Torrents       only those you add (tracker.auto_register_public is false)
  Admin console  http://[::1]:9090/admin/
  Admin token    in the file tracker-data/initial-admin.token
                 Save it in a password manager, then delete the file.
  Details        IPv6 only; 8 TCP and 8 UDP workers; UDP mmsg, batch 16, 1 socket; HTTP/3
```

The admin token lines disappear when you delete the file. If `network.bind` is
`::`, the URLs say `SERVER`: put the name or address of this computer there. With
`local_network`, the overview refers to the list of addresses that follows it.

Warnings and errors start with that word. Lines printed later also have the
local time:

```text
22 Dec 14:03:07  Info     The new TLS certificate for the tracker is in use.
```

A warning or error that repeats is printed once a minute at most, with a count.
Long messages wrap to the width of the window. Color only highlights; it is off
if `NO_COLOR` is set to a non-empty value or `TERM` is `dumb`.

If the start fails, the last line says so and gives the error's name, and the
lines above it explain the cause where ZOpenTracker knows more:

```text
Error    Cannot open the TCP tracker on [::1]:6969: another program, or another ZOpenTracker, already uses this port. Stop it, or change the port in the settings.
Error    ZOpenTracker did not start (AddressInUse).
```

When standard error goes to a file or a service manager, the log is JSON, one
object per line, with more technical detail and the time in UTC:

```text
{"level":"info","message":"TCP tracker ready on [::1]:6969 using HTTPS","time":"2026-12-22T09:03:07Z"}
{"level":"info","message":"ZOpenTracker started successfully and is ready to accept peers.","time":"2026-12-22T09:03:07Z"}
```

Builds from an untagged checkout report a longer version, such as
`0.4.0-dev.N+gHASH`. The first start also says that it created `tracker-data`.

The generated configuration opens these listeners:

| Purpose | Address |
|---|---|
| TCP tracker | `[::1]:6969`, TLS |
| UDP tracker | `[::1]:6969`, BEP 15 |
| HTTP/3 tracker, in builds that have it | `[::1]:6970` (UDP) |
| Local management | `[::1]:9090`, authenticated HTTP |
| Remote management | disabled |

To serve other machines, set `network.mode` to `dual_stack` and `network.bind`
to `::` as shown in step 4.

Allow inbound TCP 6969 and UDP 6969 (and UDP 6970 for HTTP/3) in the host
firewall if remote peers must reach the tracker. Do not expose port 9090; the runtime enforces `::1`
loopback binding for that listener.

### On a company or home network

For a tracker that machines on the same network find by name, over IPv6 alone
if need be, start it the first time with `ZOPENTRACKER_SETUP=lan`:

```sh
mkdir tracker && cd tracker
ZOPENTRACKER_SETUP=lan ./zopentracker
```

It then accepts any torrent over plain HTTP and UDP from the local network
only, answers for `zopentracker.local`, and logs the announce URLs to use.
[Local networks](local-networks.md) explains the settings and what clients
need.

## 6. Open the management WebUI

Keep the tracker running and open **http://[::1]:9090/admin/** in a browser on
the same host (use an SSH tunnel for a remote host). Paste the administrator
token. The console keeps it in memory for the tab only and every page uses
the authenticated [management API](web-api.md).

Automation uses the same API directly. Send the token as a bearer header and
never put it in a URL:

```sh
read -r -s ADMIN_TOKEN
curl -g -H "Authorization: Bearer $ADMIN_TOKEN" 'http://[::1]:9090/admin/v1/whoami'
```

Every write is a JSON `POST` with an `Idempotency-Key` header so a retry
cannot apply twice:

```sh
curl -g -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' -H "Idempotency-Key: $(uuidgen)" \
  --data '{"name":"alice","issue_http_passkey":true}' \
  'http://[::1]:9090/admin/v1/users'
```

The rest of this guide writes such requests as `POST /admin/v1/users
{"name":"alice"}`. The WebUI covers the common ones: creating users, groups and
torrents, connecting them, and issuing, rotating and revoking passkeys. The
[management API](web-api.md#coverage-and-outstanding-work) does the rest.

## 7. Confirm health and metrics

- `GET /admin/v1/health` answers whether the process and required
  background services work. `"healthy":false` means that policy could not be
  published or that accounting cannot write. The HTTP status stays 200.
- `GET /admin/v1/ready` answers whether the tracker is ready to admit
  requests.
- `GET /admin/v1/status` gives bounded operational state.
- `GET /admin/v1/metrics` returns Prometheus-compatible aggregate tracker,
  management, accounting, capacity, and uptime information.

The WebUI dashboard shows the same data. The public tracker listener
intentionally returns 404 for `/metrics`, `/healthz`, and HTML statistics
pages.

## 8. Run a public tracker

A new installation is reachable only from the same machine and accepts only
torrents you register. Set `network.mode` and `network.bind` as shown in step 4.
To accept any torrent, also set `tracker.auto_register_public` to `true`. Then
restart the tracker. A client can use:

```text
https://tracker.example.com:6969/announce
udp://tracker.example.com:6969/announce
```

For a literal IPv6 address, brackets are required:

```text
https://[2001:db8::20]:6969/announce
udp://[2001:db8::20]:6969/announce
```

With `tracker.auto_register_public=true`, an unknown hash may
create a public in-memory swarm on first announce unless the durable torrent
policy reserves or denies that hash. Set it to `false` when every torrent must
be explicitly registered or when hiding policy membership matters. The
generated local configuration sets it to `false`.

To register a known public torrent explicitly, supply its 40-character
tracker hash (the v1 SHA-1 info hash, or the first 20 bytes of the v2
SHA-256 info hash) and total size:

```text
POST /admin/v1/torrents {"info_hash":"<40 hex>","size_bytes":1048576,"access":"public"}
```

## 9. Run a private tracker

A private torrent admits the members of its groups and nobody else, so every
private tracker needs at least one group. The steps below set up one group for
all members.

Stop the process, set this in `zopentracker.json`, and restart:

```json
"private": {
  "enabled": true,
  "allow_insecure_plaintext": false,
  "allow_udp_bep41_announce": false
}
```

Create the group:

```text
POST /admin/v1/groups {"name":"members"}
```

Register the torrent and open it to the group. Repeat both for every torrent:

```text
POST /admin/v1/torrents {"info_hash":"<40 hex>","size_bytes":1048576,"access":"private"}
POST /admin/v1/torrent-groups {"info_hash":"<40 hex>","group":"members","action":"add"}
```

Create a user with an HTTP tracker passkey and add the user to the group.
Repeat both for every user:

```text
POST /admin/v1/users {"name":"alice","issue_http_passkey":true}
POST /admin/v1/user-groups {"user":"alice","group":"members","action":"add"}
```

A client shows why the tracker refused it:

| Message | Cause |
| --- | --- |
| `unregistered torrent` | The torrent is not registered |
| `not permitted` | The user and the torrent share no group, or a ban applies |
| `leeching disabled` | The user has to improve the ratio or seed what is owed first. Seeding still works |
| `try again later` | Accounting cannot record the announce at the moment |
| `request unavailable` | The passkey is wrong, revoked or expired, the user is disabled, or a limit was reached |

Without a valid passkey the answer is always `request unavailable`, so that
outsiders learn nothing about users and torrents.

The raw passkey in the response is shown once. Give Alice this tracker URL
through a confidential channel:

```text
https://tracker.example.com:6969/<64-lowercase-hex-passkey>/announce
```

The private scrape URL is:

```text
https://tracker.example.com:6969/<passkey>/scrape
```

Do your users come from another tracker? They
[can keep their passkeys](administrator-guide.md#moving-users-from-another-tracker).

To use private UDP, first understand that BEP 15/41 is not encrypted. Then set
`private.allow_udp_bep41_announce=true`, restart, and issue a separate UDP
passkey:

```text
POST /admin/v1/user-passkeys {"user":"alice","channel":"udp"}
```

The URL is:

```text
udp://tracker.example.com:6969/<udp-passkey>/announce
```

The client must support BEP 41 URLData. Private UDP scrape is unsupported
because the standard scrape packet has no credential channel.

Making the `.torrent` file private disables standard DHT/PEX behavior in
conforming clients, but that metainfo flag and ZOpenTracker access policy are
separate. You must configure both when you want a closed private swarm.

To give another user a private-torrent file, give them a copy whose
announce URL contains their own passkey. Do not distribute a file containing
another user's URL. Changing only the announce URL keeps the info-hash, so all
users remain in the same swarm. Any torrent editor can rewrite the announce
key; send the result only to its owner through a confidential channel.

## 10. Common administration

| Task | Request |
|---|---|
| List users, passkeys, torrents | `GET /admin/v1/users`, `/user-passkeys`, `/torrents` |
| Rotate an exposed HTTP passkey with a 24-hour transition | `POST /admin/v1/user-passkey-rotate {"user":"alice","channel":"http","grace_seconds":86400}` |
| Disable a user immediately | `POST /admin/v1/user-state {"user":"alice","state":"disabled"}` |
| Inspect accounting | `GET /admin/v1/accounting/users/alice`, `/accounting/sessions`, `/accounting/snatches` |
| Graceful shutdown | `POST /admin/v1/shutdown {}` |

`Ctrl+C`, SIGINT, and SIGTERM also request bounded graceful shutdown.

To back up the database, also while the tracker runs, use
`zopentracker backup FILE`. It lists the settings and key files to copy with it. Never
copy `zopentracker.db` itself while the tracker runs. The administrator guide shows
[backups every night and how to restore one](administrator-guide.md#back-up).

## 11. Remote administration

Enable the TLS remote-management listener in `zopentracker.json` (see the
[administrator guide](administrator-guide.md#5-local-and-remote-administration))
and open `https://admin.tracker.example.com:9443/admin/`. Scripts use the
same routes with `curl --cacert <management-ca.pem>` when the certificate
does not chain to a system-trusted CA.

## 12. Input formats used by the API

- Durations are integer seconds (`*_seconds` fields).
- Ratios and multipliers are basis points (`*_bp`): `10000` is a factor of 1.
- Bonus values are micropoints: `1000000` is one point.
- Tracker hashes are 40 hexadecimal characters because the tracker protocol
  key is 20 bytes, including the BEP 52 tracker hash used for v2 torrents.
- Writes require `Content-Type: application/json` and an `Idempotency-Key`
  of 1–128 visible ASCII characters. Reuse the key only when retrying the
  same operation; a different body under the same key returns 409.

Continue with the [administrator guide](administrator-guide.md) before
putting the tracker into production.
