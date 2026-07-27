# Getting started with ZOpenTracker

This guide takes a new installation from an empty directory to a working
public or private tracker. The examples use the release binary. Replace
`.\zopentracker.exe` with `./zopentracker` on Linux.

## 1. Choose a build

Prebuilt outputs in this source tree are organized as:

```text
zig-out/debug/<os>-<arch>/bin/
zig-out/release/release-small/<os>-<arch>/bin/
zig-out/release/release-fast/<os>-<arch>/bin/
```

- **ReleaseFast** prioritizes throughput.
- **ReleaseSmall** retains all features while minimizing file size.
- **Debug** includes debug information and is intended for diagnosis.

For a production tracker, copy either release binary to a dedicated program
directory. Keep its writable data directory separate from the binary.

If building from source:

```text
zig build release-small
zig build release-fast
```

The required source baseline is recorded in the repository README. The
release binaries include the pinned SQLite and Mbed TLS dependencies.

## 2. Initialize the data directory

Open PowerShell in the directory containing `zopentracker.exe`:

```powershell
.\zopentracker.exe init --data-dir C:\ZOpenTracker\data --admin-name operator
```

Linux:

```sh
./zopentracker init --data-dir /var/lib/zopentracker --admin-name operator
```

Initialization creates:

- `zopentracker.json`, the ZOpenTracker 0.2 runtime configuration;
- `zopentracker.db`, the SQLite control and accounting database;
- `tls/`, the directory for tracker and optional management TLS material;
- the first administrator record and administrator token.

On first startup, accounting also creates `accounting-history.key` in the data
directory to protect accounting-history identity.

The administrator token is printed once. Store it immediately in a password
manager. ZOpenTracker stores only its digest and cannot display the token
later. Initialization refuses to reuse a non-empty directory.

TLS is the default. For a local development or trusted-network experiment,
you may instead initialize explicit plaintext operation:

```powershell
.\zopentracker.exe init --data-dir C:\ZOpenTracker\test-data `
  --admin-name operator --plaintext
```

Plaintext exposes HTTP tracker traffic to anyone able to observe the network.
Do not use it for passkey-bearing private tracker traffic unless you understand
and explicitly accept that risk.

## 3. Install a TLS certificate

The generated TLS configuration expects:

```text
<data-directory>/tls/tracker-chain.pem
<data-directory>/tls/tracker-key.pem
```

TLS initialization creates the `tls` directory automatically.

For a short-lived test certificate:

```powershell
.\zopentracker.exe tls generate-self-signed `
  --hostname tracker.example.com `
  --days 365 `
  --cert-out C:\ZOpenTracker\data\tls\tracker-chain.pem `
  --key-out C:\ZOpenTracker\data\tls\tracker-key.pem
```

`--hostname` accepts either a DNS hostname or a literal IPv4/IPv6 address.
Literal addresses are encoded as IP-address subject alternative names, so they
can be used directly in tracker URLs.

For a certificate signed by your organization or a public CA:

```powershell
.\zopentracker.exe tls generate-csr `
  --hostname tracker.example.com `
  --out C:\ZOpenTracker\data\tls\tracker.csr `
  --key-out C:\ZOpenTracker\data\tls\tracker-key.pem
```

Submit the CSR to the CA, then install the returned server certificate and
intermediate certificates as `tracker-chain.pem`. Verify before startup:

```powershell
.\zopentracker.exe tls inspect `
  --cert C:\ZOpenTracker\data\tls\tracker-chain.pem

.\zopentracker.exe tls verify-pair `
  --cert C:\ZOpenTracker\data\tls\tracker-chain.pem `
  --key C:\ZOpenTracker\data\tls\tracker-key.pem
```

Protect the private key with filesystem permissions. Never place it in a
shared folder or source-control repository.

## 4. Review and validate configuration

The generated configuration is intentionally compact; omitted fields use the
validated defaults from the current runtime.

Important initial choices in `zopentracker.json`:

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

Validate without opening listeners:

```powershell
.\zopentracker.exe check-config `
  --config C:\ZOpenTracker\data\zopentracker.json
```

Unknown fields, duplicate fields, invalid limits, unsafe management binding,
missing TLS settings, and contradictory security settings are rejected.

## 5. Start the tracker

```powershell
.\zopentracker.exe --config C:\ZOpenTracker\data\zopentracker.json
```

Linux:

```sh
./zopentracker --config /var/lib/zopentracker/zopentracker.json
```

In an interactive terminal, startup is presented as readable UTF-8 status
lines with semantic color. The final success line appears only after all
configured listeners and worker groups are ready:

```text
•  Starting ZOpenTracker 0.2.0
•  TCP tracker ready on [::]:6969 using HTTPS
•  UDP tracker ready on [::]:6969 using BEP 15

✓  SUCCESS
   ZOpenTracker started successfully and is ready to accept peers.
```

Use `--plain` for the same human-readable output without color, or `--json`
for structured logs. When standard error is redirected or captured by a
service manager, JSON remains the automatic default.

UTF-8 controls how symbols and text are encoded; terminal color is a separate
capability implemented with ANSI/VT escape sequences. ZOpenTracker assumes a
modern UTF-8 terminal and automatically enables 24-bit RGB color only when
the terminal reports compatible ANSI support. `--no-color` disables color
without changing the UTF-8 text. On Windows, ZOpenTracker explicitly configures
its attached native console for UTF-8 so PowerShell's inherited console code
page cannot corrupt these symbols.

The default listeners are:

| Purpose | Default |
|---|---|
| TCP tracker | `[::]:6969`, TLS unless plaintext was explicitly selected |
| UDP tracker | `[::]:6969`, BEP 15 |
| Local management | `[::1]:9090`, authenticated HTTP |
| Remote management | disabled |

Allow inbound TCP 6969 and UDP 6969 in the host firewall if remote peers must
reach the tracker. Do not expose port 9090; the runtime enforces `::1`
loopback binding for that listener.

## 6. Connect the management CLI

Keep the tracker running and open a second terminal. Put the one-time token
from initialization into the CLI through standard input.

PowerShell:

```powershell
$token = Read-Host "Administrator token"
$token | .\zopentracker.exe auth login `
  --endpoint "http://[::1]:9090" `
  --token-stdin
$token = $null
```

Linux:

```sh
read -r -s ADMIN_TOKEN
printf '%s\n' "$ADMIN_TOKEN" |
  ./zopentracker auth login \
    --endpoint 'http://[::1]:9090' \
    --token-stdin
unset ADMIN_TOKEN
```

Login verifies `/admin/v1/whoami` before saving the profile. The default
profile is stored under:

- Windows: `%APPDATA%\ZOpenTracker\profiles\default.json`, falling back to
  `%LOCALAPPDATA%`;
- Linux: `$XDG_CONFIG_HOME/zopentracker/profiles/default.json`, or
  `~/.config/zopentracker/profiles/default.json`.

The profile contains a bearer token. Protect the operating-system account and
profile directory.

To store management credentials in a custom location instead of AppData or
the XDG configuration directory, pass an absolute directory explicitly:

```powershell
$profileDirectory = "E:\ZOpenTracker-admin\profiles"
$token = Read-Host "Administrator token"
$token | .\zopentracker.exe auth login `
  --endpoint "http://[::1]:9090" `
  --token-stdin `
  --profile-dir $profileDirectory
$token = $null

.\zopentracker.exe status --profile-dir $profileDirectory
.\zopentracker.exe console --profile-dir $profileDirectory
```

ZOpenTracker does not set or require an environment variable for this
override. Supply `--profile-dir` when starting a one-shot command or console
that uses the custom directory. The path must be absolute. Login still
refuses to overwrite an existing profile.

To remove the selected profile:

```powershell
.\zopentracker.exe auth logout --profile-dir $profileDirectory
```

## 7. Confirm health and metrics

```powershell
.\zopentracker.exe health
.\zopentracker.exe ready
.\zopentracker.exe status
.\zopentracker.exe metrics
```

Management JSON is rendered as readable labeled fields and item cards by
default. Use `--json` for the stable API representation, `--plain` for
uncolored human output, or `--color auto|always|never` to control terminal
color. Prometheus metrics remain Prometheus text.

For an ongoing administration session, open the interactive console:

```powershell
.\zopentracker.exe console
```

The console keeps the selected profile in memory for the session and provides
dashboard, user, torrent, group, ban, anomaly, audit, settings, and TLS menus.
It uses the same `/admin/v1` requests, authentication, idempotency, and audit
path as one-shot commands. Enter `q` at the main menu to disconnect.

- **health** answers whether the process and required background services are
  alive.
- **ready** answers whether the tracker is ready to admit requests.
- **status** gives bounded operational state.
- **metrics** returns Prometheus-compatible aggregate tracker, management,
  accounting, capacity, and uptime information, with readable descriptive
  comments.

The CLI also accepts `--format human` and `--format prometheus`; the current
output retains the same Prometheus-compatible numeric series and readable
comments in either form. The public tracker listener intentionally returns 404
for `/metrics`, `/healthz`, and HTML statistics pages.

## 8. Run a public tracker

Public operation is enabled by the initialized defaults. A client can use:

```text
https://tracker.example.com:6969/announce
udp://tracker.example.com:6969/announce
```

For a literal IPv6 address, brackets are required:

```text
https://[2001:db8::20]:6969/announce
udp://[2001:db8::20]:6969/announce
```

With `tracker.auto_register_public=true` (the default), an unknown hash may
create a public in-memory swarm on first announce unless the durable torrent
policy reserves or denies that hash. Set it to `false` when every torrent must
be explicitly registered or when hiding policy membership matters.

To register a known public torrent explicitly:

```powershell
.\zopentracker.exe torrent add `
  --torrent-file C:\Torrents\example.torrent `
  --access public
```

The CLI derives the tracker hash and total size from v1, v2, or hybrid
metainfo.

## 9. Run a private tracker

Stop the process, set this in `zopentracker.json`, validate, and restart:

```json
"private": {
  "enabled": true,
  "allow_insecure_plaintext": false,
  "allow_udp_bep41_announce": false
}
```

Register the torrent:

```powershell
.\zopentracker.exe torrent add `
  --torrent-file C:\Torrents\private-example.torrent `
  --access private
```

Create a user and issue an HTTP tracker passkey:

```powershell
.\zopentracker.exe user add --name alice --issue-http-passkey
```

The raw passkey in the response is shown once. Give Alice this tracker URL
through a confidential channel:

```text
https://tracker.example.com:6969/<64-lowercase-hex-passkey>/announce
```

The private scrape URL is:

```text
https://tracker.example.com:6969/<passkey>/scrape
```

To use private UDP, first understand that BEP 15/41 is not encrypted. Then set
`private.allow_udp_bep41_announce=true`, restart, and issue a separate UDP
passkey:

```powershell
.\zopentracker.exe user passkey issue alice --channel udp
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

To give another user a private-torrent file, create a separate copy containing
that user's passkey. Do not distribute a file containing another user's URL.
The administrator supplies the recipient passkey through standard input:

```powershell
$bobPasskey = Read-Host "Bob's HTTP tracker passkey"
$bobPasskey | .\zopentracker.exe torrent personalize `
  --torrent-file C:\Torrents\canonical.torrent `
  --tracker-base "https://tracker.example.com:6969" `
  --passkey-stdin `
  --out C:\Torrents\bob-private-example.torrent
$bobPasskey = $null
```

This changes only the tracker URL, not the info-hash, so Alice and Bob remain
in the same swarm. The output file contains Bob's bearer passkey; send it only
to Bob through a confidential channel.

## 10. Common administration

List users and torrents:

```powershell
.\zopentracker.exe user list
.\zopentracker.exe user passkey list
.\zopentracker.exe torrent list
```

Rotate a possibly exposed HTTP passkey while allowing a transition window:

```powershell
.\zopentracker.exe user passkey rotate alice `
  --channel http --grace 24h
```

Disable a user immediately:

```powershell
.\zopentracker.exe user disable alice
```

Inspect accounting:

```powershell
.\zopentracker.exe accounting user alice
.\zopentracker.exe accounting sessions
.\zopentracker.exe accounting snatches
```

Create and verify a consistent SQLite backup:

```powershell
.\zopentracker.exe backup create `
  --data-dir C:\ZOpenTracker\data `
  --out D:\Backups\zopentracker-2026-07-27.db

.\zopentracker.exe backup verify `
  D:\Backups\zopentracker-2026-07-27.db
```

Request a graceful authenticated shutdown:

```powershell
.\zopentracker.exe shutdown
```

`Ctrl+C`, SIGINT, and SIGTERM also request bounded graceful shutdown.

## 11. Multiple servers or profiles

Save a named profile:

```powershell
$token | .\zopentracker.exe auth login `
  --endpoint "https://admin.tracker.example.com:9443" `
  --token-stdin `
  --profile production `
  --ca C:\Certificates\tracker-management-ca.pem
```

Use it on commands:

```powershell
.\zopentracker.exe status --profile production
.\zopentracker.exe user list --profile production
```

Profile names accept letters, digits, `_`, and `-`. Login refuses to overwrite
an existing profile; log out that profile first when deliberately replacing
it.

## 12. Input formats used by the CLI

- Durations require an integer and unit: `30s`, `15m`, `24h`, `7d`, or `2w`.
- Ratios and multipliers are exact decimal factors, for example `0.75`,
  `1`, or `2.5`; up to four fractional digits are accepted.
- Bonus values accept up to six fractional digits.
- Tracker hashes are 40 hexadecimal characters because the tracker protocol
  key is 20 bytes, including the BEP 52 tracker hash used for v2 torrents.
- Destructive user/group operations require `--yes`.
- Mutating management commands generate an idempotency key automatically.
  Supply `--idempotency-key <stable-key>` when safely retrying the same
  external operation.

Continue with the [administrator guide](administrator-guide.md) before
putting the tracker into production.
