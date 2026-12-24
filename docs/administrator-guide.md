# ZOpenTracker administrator guide

This guide covers production operation of one ZOpenTracker process. Complete
feature and route inventories are in
[administrator-facing features](administrator-features.md). Management is
performed in the WebUI or through the authenticated
[management API](web-api.md); requests are written here as
`METHOD /admin/v1/<route> {json body}`.

## 1. Production model

One process owns:

- one AF_INET6 TCP tracker socket;
- one AF_INET6 UDP tracker socket;
- one authenticated AF_INET6 loopback management socket;
- optionally, one separate AF_INET6 TLS remote-management socket;
- an in-memory sharded live-peer store;
- one libmdbx control/accounting store and bounded accounting pipeline.

In `dual_stack` mode, the two tracker sockets accept both native IPv6 and
IPv4-mapped connections. In `ipv6_only` mode, they accept native IPv6 only.
ZOpenTracker does not create parallel IPv4 sockets.

Live peers are soft state and reannounce after restart. Users, passkeys,
torrent policy, groups, bans, accounting, enforcement state,
administrator identity, idempotency records, and audit records are durable.

## 2. Files and ownership

The service runs in a working directory containing `tracker-data/`, created on
first start. `zopentracker check`, run there, checks these files. That directory
contains:

| File | Purpose | Backup requirement |
|---|---|---|
| `zopentracker.json` | Static runtime configuration (format version 2) | Required |
| `zopentracker.db` | Durable control and accounting state | Required |
| `zopentracker.db.p00` to `.p63` | Accounts of a [split database](#split-a-very-large-database) | Required, all of them |
| `accounting-history.key` | Secret key for the fingerprints of clients and addresses in the accounts. Without it, they are all new to the tracker | Required and secret |
| `tls/tracker-chain.pem` | Tracker certificate chain | Required or reproducible |
| `tls/tracker-key.pem` | Tracker private key | Required and secret |
| The file named by `udp.connection_secret_file`, if set | Secret for UDP connection IDs | Optional, secret |
| `initial-admin.token`, `reset-admin.token` | An administrator token to save elsewhere | None. Delete it once you have the token |
| `zopentracker.db-lck` and others ending in `-lck` | Locks, without data | None. Created again |

If remote management uses different certificate paths, include those files as
well.

Only one tracker can use a database. While it runs it holds a lock on
`zopentracker.db.running-lck`, and a second one refuses to start, also from another
container that shares the folder. The system releases the lock when the process ends,
even after a crash, so there is nothing to clean up. Do not delete the file while a
tracker runs. Several trackers on one machine each need a folder and ports of their own.

Run ZOpenTracker under a dedicated unprivileged operating-system account. That
account needs:

- read access to configuration and certificate chain;
- private read access to TLS keys and the accounting history key;
- read/write/create access to the database directory (the store and its `-lck` file);
- permission to bind the configured non-privileged ports.

Do not give the tracker account interactive administrator privileges merely to
open firewall ports. Configure firewall and service supervision separately.

## 3. Static configuration reference

All paths in the JSON file are resolved relative to the configuration file
unless they are absolute. Unknown and duplicate fields are errors. A start that
fails on the configuration logs the field and its line.
The [complete checked-in example](../zopentracker.json)
spells out the normal production defaults; first start emits a smaller
loopback-only file and relies on validated defaults for omitted fields.

### `version`

Must be `2`. Runtime configuration version 1 is not accepted.

### `data`

| Field | Default | Meaning |
|---|---:|---|
| `database_file` | `zopentracker.db` | libmdbx control/accounting store |
| `maximum_size_gib` | `1024` | Largest size of that file, 64 to 8192. It reserves address space only, not memory or disk. When the file is full, private announces are refused |

### `network`

| Field | Default | Meaning |
|---|---:|---|
| `mode` | `dual_stack` | `dual_stack` or `ipv6_only` |
| `bind` | `::` | IPv6 bind address; dual-stack requires `::` |
| `tracker_tcp_port` | `6969` | HTTPS or explicit HTTP tracker port |
| `tracker_udp_port` | `6969` | BEP 15 UDP tracker port |
| `tcp_backlog` | `4096` | Kernel TCP listen backlog |
| `tcp_workers` | `0` | `0` chooses by the usable CPUs: see [large machines](#large-machines) |
| `max_connections` | `50000` | Bounded simultaneous tracker TCP connections |
| `header_timeout_seconds` | `10` | Complete-request-header deadline |
| `write_timeout_seconds` | `10` | Response write deadline |
| `shutdown_grace_seconds` | `20` | Maximum graceful drain interval. With private accounting, open connections get three quarters of it, and accounting that cannot be saved is tried again until 90 % of it is over |

A connection occupies a worker only while there is something to do for it.
Clients that are slow to send a request, to finish a TLS handshake or to take
their answer wait beside the workers, up to `max_connections`. Each has a fixed
time for that, however steadily single bytes arrive.

There are no limits per network while there is room. When all places are taken, a
new connection gets the place of another one that waits:

1. of one that has sent nothing for a tenth of a second, or else
2. of the oldest one of the network with the most connections. A network is an
   IPv4 `/24` or an IPv6 `/48`. Loopback, private, link-local and unique local
   addresses and `100.64.0.0/10` count one by one. IPv4 clients behind NAT64
   or SIIT (`64:ff9b::/96` and `64:ff9b:1::/48`) count by their IPv4 `/24`
   like others, here and in the rate limits. A translator with a prefix of its
   own is not recognized: all its clients share a network.

If no network has more than the one of the new connection, each keeps its
place for three seconds, or one second for a TLS handshake. Until then the new
connection is closed. So one network, or a few, cannot keep others out.

This protection has a limit. If an attack comes from more networks than there
are places, the tracker cannot tell its connections from those of clients. Many
clients are then refused and have to try again; the ones that get in are served.
UDP does not need these places and goes on. More `max_connections` help if the
memory allows it. Otherwise only a firewall or your provider can stop such an
attack before it reaches the tracker.

Up to about 5,000 networks at a time are counted almost always apart. With more, some
share one count, and their slow clients can lose their places to each other: at
10,000 networks an estimated 4 to 8 percent.

The same rules apply to `max_concurrent_handshakes` and to
remote management. With HTTPS, such an attack meets `max_concurrent_handshakes`
first, not `max_connections`. A handshake needs 50 to 60 KB of memory
([result](../bench/results/2026-12-24-published-build.md#tls-connections)). One in which
the client sends more than 32 KB is ended; honest ones need about 2 KB.

Waiting tracker connections together may hold a quarter of the memory that the system or
the container (cgroup v2, `MemoryMax` in systemd) allows, at least 16 MB and at most
1 GB. If they hold more, the network that holds most of it gives some back: its
oldest connection that holds any is closed.

A proxy that passes TCP on stands for all its clients, because the tracker sees
only the address of the proxy. In a flood, its slow or half-finished requests are
the first to be closed. Let the proxy collect whole requests, or keep the flood
away from it. The same is true of many clients behind one public address, as with
the NAT of a provider or a company: they share one place in the count.

HTTP/3 has a limit of its own, `http3.max_connections`, which also bounds the memory
of its handshakes: about 30 MB for 256 clients, the most it can be, in a test during
development.

`zopentracker_connection_rejected_total` counts every connection closed for lack of
room or memory.

Every connection is an open file. At start, ZOpenTracker raises its own limit as
far as the system allows. If that is not enough for `max_connections`, it says
so in the log and accepts fewer. The systemd unit in `deploy/` sets
`LimitNOFILE=65536`. A connection that waits needs about 1 KB, plus what it has sent
of its request, up to 16 KB. TLS adds 30 to 50 KB, or 50 to 60 KB during the
handshake, and at most 90 KB if the client sends an unusually large one. The system
needs memory of its own for each connection.

On Linux, the number of waiting connections has no effect on speed. Windows and
macOS look at all of them for each event, so there the tracker gets slower with
many thousands of slow connections. On macOS, no more than about 10,000 are
possible.

Explicit TCP worker counts may be 1–1024 and cannot exceed connection capacity.
The header, write, and TLS handshake timeouts must fit inside the shutdown
deadline.

### `tracker_tcp`

`transport` is `tls` by default and may be set to `plaintext`.

TLS fields:

| Field | Default | Meaning |
|---|---:|---|
| `certificate_chain_file` | required | PEM server certificate plus intermediates |
| `private_key_file` | required | Matching PEM private key |
| `minimum_version` | `tls1_2` | `tls1_2` or `tls1_3` |
| `handshake_timeout_seconds` | `5` | Bounded TLS handshake deadline |
| `max_concurrent_handshakes` | `max_connections`, at most 4096 | TLS handshakes at a time |
| `auto_reload` | `true` | Use changed certificate files without a restart |

`management.tls` has the same fields. There, `max_concurrent_handshakes` follows
`management.max_connections` if it is not set, and cannot be less than
`management.workers`. TLS failure never falls back to plaintext. Plaintext must be
explicit.

### `http3`

HTTP/3 needs a [build that has it](transport.md#summary) and
`tracker_tcp.transport` set to `tls`. Otherwise this block does nothing.

| Field | Default | Meaning |
|---|---:|---|
| `enabled` | `true` | Serve HTTP/3 next to HTTPS |
| `port` | see below | UDP port, different from `tracker_udp_port` |
| `max_connections` | `64` | Connections at a time, 1–256, for each listener |
| `idle_timeout_seconds` | `30` | Closes a connection that has had no request for this long, 1–600 |
| `alt_svc_max_age_seconds` | `86400` | How long clients may remember that HTTP/3 is available. `0` does not advertise it |
| `management` | `true` | Also serve remote management over HTTP/3, on UDP `management.port` |

Without `port`, it is `tracker_tcp_port` if UDP uses another port, and otherwise the
next one: 6970 by default. Open it for UDP in the firewall.
[Transport](transport.md#configuration) has the details.

### `tracker`

| Field | Default | Meaning |
|---|---:|---|
| `shards` | `1024` | Power-of-two swarm partitions |
| `max_swarms` | `2000000` | Process-wide live swarm capacity |
| `max_peers` | `20000000` | Process-wide endpoint capacity |
| `max_peers_per_swarm` | `200000` | Endpoint capacity for one swarm |
| `max_sessions` | `20000000` | Process-wide logical-session capacity |
| `max_sessions_per_swarm` | `200000` | Logical sessions for one swarm |
| `max_endpoints_per_session` | `4` | Addresses retained for one logical session |
| `max_endpoints_per_family` | `2` | Addresses retained per IP family |
| `max_numwant` | `200` | Maximum peers returned per announce |
| `announce_interval_seconds` | `1800` | Client reannounce interval |
| `peer_timeout_seconds` | `2700` | Live-peer expiry |
| `empty_swarm_timeout_seconds` | `86400` | Empty public swarm expiry |
| `auto_register_public` | `true` | Allow unknown public hashes to create swarms. With private torrents, set it to `false`: otherwise a public announce for one is refused while any other hash is accepted, which shows that the torrent exists |

`shards` must be a power of two from 4 through 65536.
`peer_timeout_seconds` cannot be shorter than the announce interval, and
`accounting.seed_grace_seconds` cannot be longer.

`full_scrape` is disabled by default:

| Field | Default | Meaning |
|---|---:|---|
| `enabled` | `false` | Permit public `GET /scrape` without hashes |
| `max_concurrent` | `1` | Concurrent streamed full scrapes |
| `max_entries` | `1000000` | Maximum public swarm entries per response |
| `max_response_bytes` | `134217728` | Maximum encoded response size |

Full scrape never exposes private swarms. It is rejected while torrent bans
make unrestricted enumeration unsafe.

### `private`

| Field | Default | Meaning |
|---|---:|---|
| `enabled` | `false` | Enable private users, passkeys, accounting, and policy |
| `allow_udp_bep41_announce` | `false` | Accept private UDP passkeys through BEP 41 |
| `allow_insecure_plaintext` | `false` | Explicitly acknowledge private HTTP without TLS |

Private operation requires accounting. Private plaintext needs both
`tracker_tcp.transport="plaintext"` and
`private.allow_insecure_plaintext=true`.

### `udp`

| Field | Default | Meaning |
|---|---:|---|
| `connection_secret_file` | generated in memory if absent | Optional persistent 32-byte secret for connection IDs |
| `connection_slice_seconds` | `60` | UDP connection-ID time slice, 10–600 seconds |
| `workers` | `0` | `0` chooses by the usable CPUs: see [large machines](#large-machines) |
| `socket_mode` | `"auto"` | `"auto"`, `"shared"` or `"reuseport"` (Linux) |
| `io_backend` | `"auto"` | `"auto"`, `"uring"`, `"mmsg"` (Linux) or `"blocking"` |
| `receive_batch_size` | `0` | Datagrams per `recvmmsg`/`sendmmsg`; `0` is automatic, 1–16 (above 1 Linux only) |
| `connect_limit_per_prefix` | `0` | Connects per second per /24 or /64; `0` uses `rate_limits.burst` |
| `connect_replies_per_second` | `0` | Connect replies per second for all clients together; `0` is 100,000, or 5,000 in the embedded library |
| `receive_buffer_bytes` | `4194304` | Requested kernel receive buffer |
| `send_buffer_bytes` | `4194304` | Requested kernel send buffer |

Explicit UDP worker counts may be 1–1024. UDP connection IDs are short-lived,
source-bound SipHash-2-4 MACs; they are not transport encryption. With
`reuseport`, or more than 8 workers on Linux, run the tracker under a dedicated
service user: any process with the same UID can join the port's socket group.
See [UDP architecture](udp-architecture.md).

### `admin`

| Field | Default | Meaning |
|---|---:|---|
| `enabled` | `true` | Enable local management |
| `bind` | `::1` | Must remain IPv6 loopback |
| `port` | `9090` | Local authenticated management port |

All local management resources require an administrator token. There are no
legacy unauthenticated health or metrics routes.

### `management`

Remote management is disabled by default. When enabled it is a separate
TLS-only listener.

| Field | Default | Meaning |
|---|---:|---|
| `remote_enabled` | `false` | Enable remote management |
| `bind` | `::` | AF_INET6 bind address |
| `port` | `9443` | Remote management port |
| `network_mode` | `dual_stack` | `dual_stack` or `ipv6_only` |
| `tcp_backlog` | `128` | Management listen backlog |
| `workers` | `2` | Management workers, maximum 16; with the local listener there is one more |
| `max_connections` | `64` | Management connection capacity, maximum 1024 |
| `header_timeout_seconds` | `5` | Request-header deadline |
| `write_timeout_seconds` | `5` | Response deadline |
| `requests_per_second` | `10` | Per-source-prefix management rate |
| `burst` | `40` | Per-source-prefix burst |
| `max_source_prefixes` | `4096` | Bounded source limiter state |
| `principal_requests_per_second` | `20` | Per-admin rate |
| `principal_burst` | `80` | Per-admin burst |
| `max_principals` | `1024` | Bounded principal limiter state |
| `tls` | required when enabled | Same TLS fields as tracker TLS |

Remote health and metrics are intentionally available to authenticated
administrators because they are part of the management API.

### `rate_limits`

| Field | Default | Meaning |
|---|---:|---|
| `enabled` | `true` | Enable early data-plane source limiting |
| `requests_per_second` | `20` | Sustained requests per source prefix |
| `burst` | `80` | Token-bucket burst |
| `max_prefixes` | `100000` | Bounded limiter cardinality |

IPv4 is grouped by `/24`; IPv6 is grouped by `/64`. These are anti-abuse and
bounded-state controls, not process-wide throughput limits. Raise them only
after observing legitimate-client behavior and memory use.

When `max_prefixes` networks are tracked, those keep their place. New networks
are still served and limited, in counters of a fixed size, and then also share
the limit of the wider network they belong to: 8 bursts per IPv6 `/48`, 128 per
IPv6 `/32` and 64 per IPv4 `/16`, in the time one burst takes to refill (4
seconds by default). Customers of a large provider can reach that together, but
only while the table is full.

### `accounting`

| Field | Default | Meaning |
|---|---:|---|
| `enabled` | `true` | Durable private accounting pipeline |
| `history_key_file` | `accounting-history.key` | Secret key for the fingerprints of clients and addresses in the accounts |
| `queue_capacity` | `16384` | Announces that can wait in each of a few shared queues, a power of two |
| `maximum_batch` | `4096` | How many announces are taken from the queues at once, up to 4096 |
| `commit_interval_milliseconds` | `5000` | How often announces are saved, up to 300000. A crash or power cut loses that much. Stops and completions are saved within about a second |
| `database_busy_timeout_milliseconds` | `100` | How long one try to save waits while something else writes to the database, up to 1000. After ten tries in a row, private announces are refused until one succeeds |
| `seed_grace_seconds` | automatic | How much later than the announce interval a client may announce and still get its seeding time in full. Without it, 120 or `tracker.announce_interval_seconds`, whichever is less. It cannot be more than that interval |
| `wal_checkpoint_bytes` | `67108864` | Kept for older settings files. Every save is synced to the drive already |
| `wal_checkpoint_interval_seconds` | `60` | The same |

`queue_capacity` is from 64 to 65536. If an announce cannot be recorded, the tracker
refuses it instead of losing it.

### `reachability`

Optional private-peer TCP reachability sampling is disabled by default.

| Field | Default | Meaning |
|---|---:|---|
| `enabled` | `false` | Probe observed private endpoints |
| `queue_capacity_per_worker` | `64` | Power-of-two queue per announce worker |
| `workers` | `2` | Probe workers, maximum 16 |
| `connect_timeout_milliseconds` | `1500` | Probe timeout |
| `prefix_interval_seconds` | `300` | Minimum probe interval per prefix |
| `max_prefixes` | `16384` | Bounded probe-prefix state |

Reachability requires both private operation and accounting. A failed probe is
evidence, not automatic proof that a user is malicious or unreachable.

### `local_network`

For trackers on a company or home network. Off by default; without it the
tracker sends nothing to a multicast address.
[Local networks](local-networks.md) explains the setup and the reasons.

| Field | Default | Meaning |
|---|---:|---|
| `enabled` | `false` | Prefer peers on the requester's link and site, read the machine's own networks every 2 seconds, list announce URLs |
| `sites` | `[]` | Lists of prefixes that reach each other, such as `[["fd12:3456:789a::/48", "2001:db8:1::/48"]]`. At most 16 sites and 64 prefixes; sites must not overlap |
| `restrict` | `false` | Ignore UDP, TCP and HTTP/3 requests from global addresses in no known site |
| `mdns` | `false` | Answer for `<mdns_name>.local` over IPv6 on Linux |
| `mdns_name` | `zopentracker` | 1–32 lower-case letters, digits and hyphens |
| `interfaces` | `[]` | Interface names to use; empty uses all suitable ones |

`restrict` and `mdns` require `enabled`. A unique local address (`fc00::/7`)
is only given to requesters in the same /48 or, with this block, the same
site. Do not enable `restrict` on a tracker that serves the
internet. While `enabled` is false, `sites`, `mdns_name` and `interfaces` do
nothing; the log says so at the start. It also names an interface that does not
exist.

## 4. Configuration change model

There are three different update paths:

1. **Management mutations** update the store transactionally and publish a new
   immutable control generation immediately.
2. **`POST /admin/v1/reload {}`** rebuilds and republishes control state from the
   existing database. It does not reread `zopentracker.json`.
3. **Static JSON changes** require a graceful process restart.

Certificate files are the exception. The tracker compares them with the ones in
use every 15 seconds and switches to a new pair as soon as it is complete, for
the tracker, remote management and HTTP/3. Open connections finish on the old
certificate. A pair that does not match, cannot be read or has expired is
reported once in the log, and the current one stays in use. It is tried again
every 15 seconds, so a passing failure, such as too little memory, needs no
action.

With `auto_reload` set to `false`, ask for it:

- SIGHUP checks the files of both listeners at once, and reports a pair that is
  still not usable again. This works for a service.
  A tracker started in a terminal takes SIGHUP as "the terminal was closed" and
  stops cleanly. Windows has no such signal.
- `POST /admin/v1/tls-reload {}` loads the tracker certificate and answers with
  the result.

During the last 14 days of a certificate, or the last third of a shorter life,
the log has a warning every day.

## 5. Local and remote administration

Prefer local administration over SSH or an equivalent secure host channel:

```text
http://[::1]:9090
```

The HTTP transport is acceptable here because the kernel loopback boundary is
local and the request is still bearer-token authenticated.

To enable remote management, add a complete `management` block:

```json
"management": {
  "remote_enabled": true,
  "bind": "::",
  "port": 9443,
  "network_mode": "dual_stack",
  "workers": 2,
  "max_connections": 64,
  "tls": {
    "certificate_chain_file": "tls/management-chain.pem",
    "private_key_file": "tls/management-key.pem",
    "minimum_version": "tls1_3",
    "handshake_timeout_seconds": 5,
    "max_concurrent_handshakes": 32
  }
}
```

Restart. Then open `https://admin.tracker.example.com:9443/admin/` or point
scripts at the same origin. Use `curl --cacert management-ca.pem` (or the
equivalent trust setting) only when the certificate does not chain to a CA
trusted by the operating system. Never put a token in a URL.

Restrict the remote-management port with a network firewall even though the
application also enforces authentication, connection caps, TLS handshake
caps, source-prefix limits, and administrator-principal limits.

### Startup output

The tracker logs to standard error:

- **In a terminal:** a short overview at the start, then lines with the local
  time and a level, `Info`, `Warning` or `Error`. The same warning or error
  appears once a minute at most, with a count. There is color unless `NO_COLOR`
  is set to a non-empty value or `TERM` is `dumb`. Control characters inside a
  message are shown as escapes such as `\x1b`.
- **Redirected**, for example to a file or a service manager: one bounded JSON
  object per line, with `level`, `message` and `time` (UTC). Repeated
  lines are all kept.
  The embedded library writes the same lines without `time`.

```text
{"level":"info","message":"ZOpenTracker started successfully and is ready to accept peers.","time":"2026-12-22T09:03:07Z"}
{"level":"error","message":"ZOpenTracker did not start (AddressInUse).","time":"2026-12-22T09:05:41Z"}
```

The first message is logged in JSON only after the configured tracker and management
listeners and their worker groups have started. An error that stops startup is
logged in the same form, after a line that names the configuration field, file
or address behind it, and the process exits with status 1.

## 6. Administrator and token lifecycle

Administrators are equal full administrators; there is no hidden higher role.
Use separate named administrators for human accountability:

| Action | Request |
|---|---|
| Add an administrator (returns its first token once) | `POST /admin/v1/admins {"name":"bob","expires_in_seconds":7776000}` |
| Issue another device token | `POST /admin/v1/admin-token-issue {"admin":"bob","label":"workstation","expires_in_seconds":7776000}` |
| List administrators and tokens (no secrets) | `GET /admin/v1/admins`, `GET /admin/v1/admin-tokens` |
| Disable a compromised administrator | `POST /admin/v1/admin-state {"name":"bob","state":"disabled"}` |
| Revoke one device token | `POST /admin/v1/admin-token-revoke {"token_id":7}` |
| Rotate a token | `POST /admin/v1/admin-token-rotate {"token_id":7}` |

Raw issued or rotated tokens are shown once. Store them securely.

Keep at least one token that never expires, such as the first one, and store it
safely. The last such token cannot be revoked, and its administrator cannot be
disabled: the answer is 409 `last_live_admin_token`. A token that expires does
not count as a replacement, because access would end with it. If every token
expires, the tracker warns at each start. Rotate one of them to get a token
that does not. If no token works any more, use
[`reset-admin`](#when-no-administrator-can-sign-in).

## 7. Users, passkeys, and groups

HTTP and UDP passkeys are distinct credential namespaces. A raw passkey is
64 lowercase hexadecimal characters and is shown only when issued or rotated.
Passkeys from another tracker can have 32.

| Action | Request |
|---|---|
| Create a user with an HTTP passkey | `POST /admin/v1/users {"name":"alice","issue_http_passkey":true}` |
| Issue a UDP passkey | `POST /admin/v1/user-passkeys {"user":"alice","channel":"udp"}` |
| List credentials (no secrets) | `GET /admin/v1/user-passkeys` |
| Rotate with a 24-hour grace period | `POST /admin/v1/user-passkey-rotate {"user":"alice","channel":"http","grace_seconds":86400}` |
| Revoke after confirmed disclosure | `POST /admin/v1/user-passkey-revoke {"credential_id":5}` |
| Create a group and grant it | `POST /admin/v1/groups {"name":"staff"}`, `POST /admin/v1/user-groups {"user":"alice","group":"staff","action":"add"}`, `POST /admin/v1/torrent-groups {"info_hash":"<hash>","group":"staff","action":"add"}` |

A private user must be enabled, have a valid channel passkey, and share a group
with the torrent. A private torrent without a group admits nobody. If everyone
may use everything, one group for all users and torrents is enough. There can be
64 groups. Public torrents do not require a user.

### Moving users from another tracker

Users can keep their torrent files and passkeys if the host name and port stay
the same. ZOpenTracker accepts these announce URLs, over HTTP and as the path of
a UDP URL, and the same with `scrape` over HTTP:

| URL | Used by |
|---|---|
| `/<passkey>/announce` | ZOpenTracker; Gazelle and Ocelot |
| `/announce/<passkey>` | UNIT3D |

URLs that carry the passkey in the query, as in NexusPHP, are not supported.
Create each user, then import the passkey:

```text
POST /admin/v1/user-passkeys {"user":"alice","channel":"http","passkey":"<32 lowercase hex>"}
```

The answer has the credential ID and does not repeat the passkey. These are
refused:

| Error | Cause |
|---|---|
| 422 `invalid_passkey` | Not exactly 32 characters of `0-9` and `a-f` |
| 422 `guessable_passkey` | A made-up pattern, such as a repeated or counting one |
| 409 `passkey_already_used` | In use or revoked, for any user on either channel |

A passkey works on one channel, so users who also announce over UDP need a
second one for that. Send the import over the local listener or TLS, from a
script that does not print the passkeys, and delete the exported list
afterwards. Old passkeys have 128 random bits, new ones 256. To replace one
later, rotate it with a grace period.

## 8. Torrent lifecycle

Register a torrent by its 20-byte tracker hash (40 hex characters: the v1
SHA-1 info hash, or the first 20 bytes of the v2 SHA-256 info hash) and
total size:

```text
POST /admin/v1/torrents {"info_hash":"<40 hex>","size_bytes":<bytes>,"access":"private"}
```

Access classes:

- `public`: available through public announce/scrape routes;
- `private`: passkey and membership in one of the torrent's groups required;
- `denied`: all tracker access refused.

A new private torrent has no group. Add one with `torrent-groups`
([section 7](#7-users-passkeys-and-groups)), or nobody can use it.

Changing access publishes policy atomically and evicts incompatible live
state. `POST /admin/v1/torrent-remove {"identifier":"<hash>"}` disables the torrent
and stops publishing it. Its accounting is kept.

## 9. Accounting and enforcement

ZOpenTracker records bounded private announce observations and reduces
monotonic client counters into:

- raw and credited upload;
- raw and charged download;
- seed time;
- the last counters of each client on each torrent;
- completed downloads/snatches;
- per-user, per-torrent, and user/torrent totals.

Torrent upload/download multipliers use exact decimal factors:

```text
POST /admin/v1/torrent-multipliers {"info_hash":"<hash>","upload_bp":20000,"download_bp":5000}
```

Ratio policies can be global or per-user and include download/account-age
grace, maximum hit-and-runs, temporary or until-recovered restriction, and
seed-only recovery.

Seed policies define minimum seed time or ratio, completion grace, obligation
deadline, and allowed active violations. Operators can inspect, waive, or
reset hit-and-run records with an audited reason.

Bonus policy can accrue points for qualifying seed time, cap balances, and
optionally perform automatic upload-credit redemption. Manual adjustment and
redemption are audited.

Use:

```text
GET /admin/v1/accounting/reconcile
```

to compare each user's totals with the sum over the torrents. It changes nothing.
An error that is in both numbers cannot be found.

**What is decided when.** Announces are saved every few seconds
(`accounting.commit_interval_milliseconds`), and every rule looks at what is saved:

- A ratio restriction, and the end of one, can come later by up to that interval.
- Whether an obligation is met or missed is decided for the time up to which
  announces are saved. A client that seeds until its deadline is not marked early.
- Points for seeding time come after about one announce interval, and then up to
  30 minutes later. They are calculated for half hours, so that a late announce
  can still count. `GET bonus/users/<user>` shows the balance and the sums, but not
  the single entries.

**What is deleted.** The record of a client goes when the tracker has run for 30 days
since its last announce, but never while it has an open or missed obligation. If it
returns later, it starts from its new counters. This time is fixed. Totals, completions, adjustments and
held credits are never deleted.

## 10. Access and abuse policy

Bans may target:

- user;
- IP address or network prefix;
- credential ID;
- torrent hash;
- client peer-ID prefix.

Client rules independently classify a peer-ID prefix and/or HTTP User-Agent
as `allow`, `deny`, or `warn`. Every rule and ban requires an operator reason
and may have an expiration.

Anomaly features provide:

- explicit plausible-rate and identity-cardinality limits;
- durable anomaly evidence;
- per-kind enablement, point values, and caps;
- decaying user evidence scores;
- staged warn, throttle, hold-credit, quarantine, and restrict-leech
  responses;
- manual review, resolution, dismissal, and held-credit restoration.

Automated evidence is bounded and reversible. Treat it as an operational aid,
not an infallible determination of abuse.

## 11. Monitoring

All operational reads are authenticated:

```text
GET /admin/v1/health
GET /admin/v1/ready
GET /admin/v1/status
GET /admin/v1/metrics
```

Health always answers 200 while the process runs. `"healthy":false` means that a
policy change could not be published or that accounting cannot write to the
store. Readiness answers 503 in those cases and during start and shutdown.

Status includes only logical `peers`, `seeds`, and `leechers`; it does not
expose retained, skipped, or multi-endpoint implementation details. Seed and
leecher totals never count multiple addresses from the same correlated client
session.

Metrics are Prometheus-compatible text with plain-English comments and a
human-readable uptime comment alongside numeric uptime seconds. They include:

- HTTP and UDP actions, failures, rates, and rate limiting;
- swarms, peers, sessions, seeders, and leechers;
- active and rejected connections and full scrapes;
- capacity ceilings and worker counts;
- control reload and TLS status;
- accounting queue/commit/recovery state;
- local and remote management authentication, overload, and request counters;
- reachability state when enabled.

With `local_network.enabled`, status also has `announce_urls`, the URLs other
machines can use, and `zopentracker_local_network_refused_total` counts
requests that `local_network.restrict` ignored.

No metric label contains passkeys, peer IDs, IP addresses, or torrent hashes.
There is no public `/stats` or HTML status page.

Six counters say why announces and scrapes were refused:

| Metric, with `zopentracker_` in front | The request |
|---|---|
| `malformed_rejected_total` | was not a valid tracker request |
| `unknown_user_rejected_total` | had a passkey that no enabled user has now |
| `unregistered_rejected_total` | named a torrent that is not registered |
| `not_permitted_rejected_total` | was for something this user, or the public, may not use |
| `banned_rejected_total` | met a ban, a suspension or a client rule |
| `accounting_unavailable_rejected_total` | came while accounting could not record it |

Capacity, activity limits and rate limits have their own counters. Within one
scrape, torrents that are left out of the answer are not counted.

Core tracker metrics come first, followed by an overall-statistics section
with version, uptime, worker counts, the last announce rates and the
configured maxima. `# TYPE` lines are left out on purpose; Prometheus still
accepts the series. Names are direct, such as `zopentracker_uptime_seconds`,
`zopentracker_max_peers` and `zopentracker_http_announces_per_second`. For
longer rate windows use the counters, for example
`rate(zopentracker_http_announces_total[5m])`.

Alert at minimum on:

- readiness becoming false;
- accounting queue saturation or writer failure;
- control publication/reload failure;
- capacity rejections;
- sustained rate limiting;
- TLS handshake or certificate reload failure;
- a certificate near its end:
  `zopentracker_tls_certificate_expiry_timestamp_seconds - time() < 7 * 86400`,
  and the same with `zopentracker_management_tls_...`. Each is there only while
  its listener uses TLS;
- remote-management authentication or connection-capacity spikes;
- disk space and store file growth (16 MiB steps).

## 12. Backups, migration, and recovery

Run the commands of this section in the folder that holds `tracker-data/`, as the
user that runs the tracker. With the systemd unit from `deploy/`, as root:

```sh
cd /var/lib/zopentracker
runuser -u zopentracker -- zopentracker check
```

On Linux, root is refused if `tracker-data/`, the database or its lock file
belongs to another user or is a link, or if anyone else, also a group or an
access control list, can write to the folder. Otherwise root could leave files
there that the tracker cannot open, or empty a file that such a link leads to.
Nothing is changed, and the message has the command to run instead. The tracker
itself, started as root, only refuses a lock file that is a link. macOS has
neither protection: never run the program as root there on another user's data.

Never run the tracker as root if another user can write to `tracker-data/`.

### Change the owner

If the tracker runs as root, as in a container, `tracker-data/` and what is in it
must belong to root. After a move to another user, or a restore, they must
belong to that user. Stop the tracker and every other process of the old owner,
who could otherwise make new links meanwhile: `ps -u OLDOWNER` should list
none. Then look for links before you change anything:

```sh
cd /var/lib/zopentracker
find tracker-data ! -type d \( ! -type f -o -links +1 \) -ls
```

This should print nothing. Otherwise find out who made each entry and where it
leads, and delete it: a link that becomes root's looks like one that root made.
Then give the folders and plain files, and nothing else, to the new owner:

```sh
find tracker-data \( -type d -o -type f -links 1 \) -execdir chown -h zopentracker:zopentracker {} +
```

### Back up

The user that runs the tracker must be able to write to the folder for the
backups. Create one for it, once, then make a backup:

```sh
install -d -m 700 -o zopentracker -g zopentracker /mnt/backup/zopentracker
cd /var/lib/zopentracker
runuser -u zopentracker -- zopentracker backup /mnt/backup/zopentracker/2026-12-22.db
```

This also works while the tracker runs. The copy holds the database as it was at
one moment, is checked before it gets its name, and is readable by its owner only.
An existing file is never replaced. The folder can be on a network drive; the
database itself cannot. As root, choose a folder where only root can write. While a
large database is copied, its file can grow, because changes made meanwhile need new
space.

The backup holds the database only. The command lists the files to copy with it:
the settings, the accounting key, the certificates with their keys and, if you use
one, the UDP secret. They change rarely. Never copy `zopentracker.db` itself
while the tracker runs.

`deploy/` has a [service](../deploy/zopentracker-backup.service) and a
[timer](../deploy/zopentracker-backup.timer) for systemd that make a backup every
night and delete old ones. Copy the result to another machine: a backup on the
same drive doesn't survive the drive.

A [split database](#split-a-very-large-database) becomes 65 files, here
`2026-12-22.db` and `2026-12-22.db.p00` to `.p63`. They are one backup. It is
complete if the file without a number is there. Keep, move and delete them together.

### Restore

1. Stop the tracker. Keep the failed `tracker-data/` under another name.
2. Create `tracker-data/` again, with mode 0700, from the files that you copied with
   the backup, and put the backup there as `zopentracker.db`. For a split database put
   all 65 files there, as `zopentracker.db` and `zopentracker.db.p00` to `.p63`. Never
   replace only some of them.
3. Give everything to the user that runs the tracker, as in
   [Change the owner](#change-the-owner), with mode 0600 for the database and
   the keys.
4. Run `zopentracker check` as that user, as above, then start the tracker.

Whatever changed after the backup is lost. Clients report running totals, so
much of their later traffic is counted at their next announce.

### Check

`zopentracker check` reads the settings, certificates, keys and every record in
the database, and names each problem. It changes nothing (libmdbx creates its
lock files, such as `zopentracker.db-lck`, if they are missing), opens no port and works
while the tracker runs. The exit status is 0 if the tracker can start and 1 if
there is a problem, so scripts can use it, for example after an edit of the
settings and before a restart:

```sh
cd /var/lib/zopentracker
runuser -u zopentracker -- zopentracker check && systemctl restart zopentracker
```

An expired certificate counts as a problem, one that expires soon is only a
warning. A file that the tracker could not write to, or one that is in the way of the
[conversion](#upgrade), is a problem too. Whether the ports are free is not checked. The messages go to standard
error.

### Upgrade

1. Stop the tracker and copy the whole folder `tracker-data/`. 0.3.x has no
   `zopentracker backup`, and its database can only be copied while it is stopped:

   ```sh
   systemctl stop zopentracker
   cd /var/lib/zopentracker
   install -d -m 700 /mnt/backup/zopentracker
   cp -a tracker-data /mnt/backup/zopentracker/before-upgrade
   ```

   From 0.4 on, you can instead make a [backup](#back-up) while it runs, and copy the
   other files.
2. Replace the program, and run `zopentracker check` with the new one, as the
   user that runs the tracker. If the database must be converted, it says how much
   free space that needs and whether there is enough.
3. Start it. It validates the settings and the database before opening
   listeners. If something is wrong, it says so and leaves the data untouched.
4. Verify health, readiness, status, and a test announce.

**From 0.3 to 0.4** the first start converts the database before it opens any
port. In a test during development, 2 million rows of history took about 10 seconds on
an NVMe drive. The log shows the progress and the time left every 5 seconds.

- The new file is built beside the old one as `zopentracker.db.upgrade`. It is
  usually much smaller. The space is checked first: if there is too little, the
  tracker says how much is missing and changes nothing.
- The old file is never changed. When the new one is complete and all totals
  match, the old one is renamed to `zopentracker.db.format1`. Delete it yourself
  when you are sure that you will not go back.
- Start only one tracker while it converts.
- You can stop or kill it at any time. The next start begins again, or finishes.
- If there is already a `zopentracker.db.format1`, the tracker does not start and
  asks you to move it, because it never replaces that file.
- Records that are damaged are left out, and damaged totals are worked out again
  from the history. The log says how many. If the file itself or an account is
  damaged, nothing is converted: restore your backup.
- Clients that are seeding lose the seeding time between their last announce
  before the stop and the first one after it, as at every restart.
- Settings made from the example file of 0.3 contain old defaults, which stay in
  force: `"max_concurrent_handshakes": 512`, `"queue_capacity": 4096` and
  `"commit_interval_milliseconds": 100`. Remove these lines to get the new ones.

### Split a very large database

`zopentracker database split` divides the database into one file for each 64th of the
users and one for the rest. Most sites never need it. The log suggests it when saving
the accounts takes more than half of the time between two saves for a minute. First try a longer
`accounting.commit_interval_milliseconds`, which has the same effect at that point
and can be undone.

```sh
systemctl stop zopentracker
cd /var/lib/zopentracker
runuser -u zopentracker -- zopentracker backup /mnt/backup/zopentracker/before-split.db
runuser -u zopentracker -- zopentracker database split
systemctl start zopentracker
```

- It needs a quarter more free space than the database has, plus 128 MB, and says how
  much before it begins.
- You can stop it at any time, also with `kill -9` or a power cut. The tracker then
  starts with the old database, or completes the last step itself.
- The old database stays as `zopentracker.db.unsplit`. Delete it when the tracker
  runs well.
- **The only way back is that old file**, without anything that happened since. Stop the
  tracker, move `zopentracker.db` and `zopentracker.db.p00` to `.p63` to another folder,
  rename `zopentracker.db.unsplit` to `zopentracker.db`, and start again.
- Afterwards the tracker starts only with all 65 files and names one that is missing.
- A tracker with a database from 0.3.x converts it at its first start. Split it after that.

[Technical details](storage-partitions.md)

### When no administrator can sign in

If every token is lost or has expired, or no enabled administrator is left:

```sh
cd /var/lib/zopentracker
systemctl stop zopentracker
runuser -u zopentracker -- zopentracker reset-admin admin
systemctl start zopentracker
```

- The new token is written to `tracker-data/reset-admin.token`, with mode 0600, and
  never shown. Save it in a password manager, then delete the file.
- Every older token of this administrator stops working. A lost token could be in
  the wrong hands. Programs that used one need a new one.
- If the administrator was disabled, it is enabled again.
- Other administrators keep their tokens.
- The audit log gets an entry `admin.reset` without an administrator, because
  whoever runs the command is not signed in.

If you don't know the name, enter any: the command lists the administrators that
exist, and changes nothing. If it cannot tell whether the new token was saved,
it says so and keeps the file: try that token before you delete it. While the
tracker, or anything else, has the database open, it refuses to work.

### Going back to 0.3.1 or 0.3.2

Older versions cannot read the new database and refuse to start with it. You can
only go back to the file as it was before the upgrade. **This loses everything
that happened since:**

- credit, seeding time, completions, obligations and points;
- new users, passkeys, groups, torrents and administrators, and every change to
  them. A passkey that was replaced since then works again, and the new one does
  not;
- bans, and also their removal, client rules, policies and adjustments;
- the audit log since then.

Clients that are still running report totals since their start, so most of their
traffic since the upgrade is counted at their next announce. That of clients
that were stopped meanwhile is lost.

1. Stop the tracker.
2. Keep the new database under another name and put the old one back:

   ```sh
   cd /var/lib/zopentracker/tracker-data
   mv zopentracker.db zopentracker.db.new
   rm -f zopentracker.db-lck
   mv zopentracker.db.format1 zopentracker.db
   ```
3. Older versions refuse settings they do not know. Remove these from
   `zopentracker.json`:
   - the whole `local_network` block, which `ZOPENTRACKER_SETUP=lan` also writes;
   - `auto_reload`, in `tracker_tcp.tls` and in `management.tls`;
   - `maximum_size_gib` in `data`.

   Lower a `commit_interval_milliseconds` above 5000 to 5000, and more than 64
   `workers` or `tcp_workers` to 64. If `max_connections` is below 512, set
   `max_concurrent_handshakes` to no more than that.
4. Start the older version.

If you update again later, the old database is converted anew. What is in
`zopentracker.db.new` cannot be merged with it.

Older versions do not accept passkeys of 32 characters. Users whose passkeys
were [imported](#moving-users-from-another-tracker) need a new announce URL there.
Older versions also do not notice renewed certificates by themselves,
and SIGHUP stops them.

## 13. Graceful shutdown and service supervision

Preferred shutdown is `POST /admin/v1/shutdown {}`.
The process clears
readiness, stops new admission, drains bounded work, flushes accounting, and
closes listeners within the configured grace interval. SIGINT, SIGTERM, and
Ctrl+C and Ctrl+Break in a Windows console request the same lifecycle.

Closing the console window, logging off and shutting Windows down also start it,
but Windows ends the process after about five seconds, finished or not. The
tracker waits for open connections first, up to three quarters of
`network.shutdown_grace_seconds` (20), and saves the last accounting after
that. To stop a private tracker on Windows, use the request above or Ctrl+C. If
it must survive a closed window, set `shutdown_grace_seconds` to 3, and with it
`header_timeout_seconds`, `write_timeout_seconds` and
`handshake_timeout_seconds`, which must not be longer. Slow clients then have
only that long at any time.

For Linux, [`deploy/`](../deploy) has examples to copy and adapt. Each explains
its setup in its first lines:

- [`zopentracker.service`](../deploy/zopentracker.service), a systemd unit that
  runs the tracker as its own user with access to nothing but its data
  directory. `systemctl reload` checks the certificate files at once;
- [`zopentracker-backup.service`](../deploy/zopentracker-backup.service) and
  [`zopentracker-backup.timer`](../deploy/zopentracker-backup.timer), a backup
  every night;
- [`Containerfile`](../deploy/Containerfile), for Podman or Docker;
- [`certbot-deploy-hook.sh`](../deploy/certbot-deploy-hook.sh), which hands a
  renewed certificate to the tracker without a restart.

**IPv6 in containers.** The tracker needs IPv6 switched on, also to serve only
IPv4 clients, and many container networks have none. Either share the network
of the host (`--network host`), where IPv6 must then be on, or create the
network with `--ipv6` and start the container with
`--sysctl net.ipv6.conf.all.disable_ipv6=0`. Sharing the host's network also
keeps the real addresses of the clients, which the tracker hands to other peers.

There is no Windows-service installer. There, and with other service managers,
use the platform's own means or an approved wrapper to:

- start the binary, without arguments, in the directory holding `tracker-data/`;
- run as the dedicated account;
- set the data directory as a stable local path;
- restart on unexpected failure with backoff;
- preserve stdout/stderr logs;
- send a graceful termination signal rather than killing immediately.

## 14. Performance and capacity

Start with automatic TCP/UDP workers. Increase explicit worker counts only
after measuring live throughput, latency, CPU distribution, and contention.

Capacity values are reservations and admission ceilings, not performance
targets. Large limits increase the possible memory footprint. Monitor actual
peer/session counts and leave headroom for hash-table growth, connection
buffers, TLS state, control generations, accounting queues, and the OS.

Planning figures. Those with a link to a result are measured, on a Ryzen 7 9700X; the
others are calculated from them:

- **Memory:** up to 370 bytes of resident memory per peer, with 1 million peers in
  100,000 swarms ([result](../bench/results/2026-12-24-published-build.md)).
  The default `max_peers` of 20,000,000 therefore needs an estimated 7.4 GB. That is
  cautious, because the 370 bytes include up to 27 MB of the idle tracker, which are
  needed only once. Without them it is 343 bytes per peer.
- **Memory of a private tracker:** 0.5 GB plus 1.25 GB for each million sessions,
  rounded up from [tests](storage.md#measurements) with a build for speed.
  A session is one client on one torrent. Of each 1.25 GB, about 0.35 GB is the peers and
  0.9 GB the database file, which is fastest when it fits in memory.
  - It also works with less: 2 million sessions kept up with 600 MB for the
    database part alone, but commits then took about 2 seconds instead of half a
    second ([test](storage.md#measurements)).
  - Below 0.5 GB plus 0.5 GB for each million the system may kill the tracker. A
    container limit counts too.
  - The tests ran for 40 seconds on a new database. The file grows with completed
    downloads, so watch its size. More than 2 million sessions were not tested.
- **Announce rate:** peers divided by `announce_interval_seconds`. 20 million
  peers at 1,800 seconds send about 11,000 announces per second.
- **UDP connects:** real clients usually connect again before each announce.
  `udp.connect_replies_per_second` (100,000 by default) therefore allows about
  180 million UDP announces per 1,800-second interval.
- **Source networks:** with rate limits on, new /24 and /64 networks share
  wider limits while `rate_limits.max_prefixes` (100,000) networks are tracked.
  Networks idle for 10 minutes are dropped within about another 4 minutes and
  20 seconds, whatever the size of the table. Set the limit above the number of
  networks you expect within 15 minutes, and watch
  `zopentracker_rate_limited_total`.
- **Expiry:** a client that vanishes without a `stopped` event is removed
  within about 30 seconds after `peer_timeout_seconds`, whatever the number of
  peers, swarms and shards. Replies leave it out as soon as the timeout has
  passed; scrape and status counts can include it for those 30 seconds. If very
  many peers vanish at once, add the time to remove them.
- **Cost of expiry:** one thread does it. Its work follows the number of
  announces, not the population.

Scaling properties:

- unrelated info hashes distribute across keyed store shards;
- TCP workers handle requests in parallel and do not wait for slow clients;
- up to 8 UDP workers share one socket; on Linux, more get one socket for every
  four, see [UDP architecture](udp-architecture.md);
- tracker requests perform no store query;
- management, accounting, reachability, and maintenance use bounded separate
  work;
- one extremely hot swarm still contends on its owning shard.

### Large machines

The automatic number of workers follows the usable CPUs, which are those that
the CPU affinity and the cgroup quota leave. TCP and UDP get this many each:

| Usable CPUs | 1–8 | 16 | 32 | 64 | 128 | 256 | 512 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Workers | one per CPU | 8 | 12 | 20 | 36 | 68 | 132 |

You can set up to 1,024 of each. The TCP workers cannot be more than
`network.max_connections`.

Measured with builds for Linux on a machine with 8 cores and 16 threads:

- Memory of the tracker itself after the start, without any peers, with the
  `linux-musl-standard` download. A build with OpenSSL needs about 8 MB more:

  | TCP + UDP workers | `accounting.enabled` is `true` (default) | `false` |
  |---|---:|---:|
  | 8 + 8 | 19 MB | 5 MB |
  | 512 + 512 | 36 MB | 22 MB |
  | 1,024 + 1,024 | 53 MB | 39 MB |

- With `udp.io_backend = "uring"`, each UDP worker needs up to 2.5 MB more: 2.5 GB for
  1,024. Most of it is half of `udp.receive_buffer_bytes`, at most 2 MB.
- The lock for the access rules, which every announce takes, is made so that
  threads do not wait for each other.
- More workers than CPUs cost speed. With 1,024 UDP workers on 8 busy CPUs,
  answers came too late for many clients.

Not measured, because we have no such machine: anything with more than 16
threads, more than one processor, or a fast network card. What we expect there:

- UDP grows with the number of workers until the network card or the kernel's
  network code is the limit.
- HTTP and HTTPS workers share one queue in the kernel, which is the first limit to
  expect for many short HTTP connections. TLS handshakes need far more CPU time than
  that queue.
- Private tracking is reduced by one thread and written to the database by another,
  whatever the number of workers. After a
  [split](#split-a-very-large-database) there are up to four such pairs, one for
  every two CPUs.
- On machines with several processors, memory of the other processor is slower to
  reach. The tracker does not take that into account.

Test with your own traffic before you rely on a large machine. If it does not get
faster with more workers, use fewer.

For scale beyond one process, ZOpenTracker currently provides no built-in
cluster replication. DNS or load balancing alone creates independent swarm
views and is not a transparent cluster. Treat multi-instance distribution as
an explicit architectural decision.

## 15. Troubleshooting checklist

### Tracker does not start

1. Read the logged startup error: configuration, schema and TLS validation
   all run before any listener opens.
2. Confirm that no other tracker runs in the same folder and that the configured
   ports are free.
3. Confirm the bind address exists and dual-stack uses `::`.
4. Check filesystem access to `tracker-data/`, the history key, and TLS key.
5. If a file such as `zopentracker.db.p05` is named as missing, older or newer: the
   database is split and needs all of its files. Put it back, or restore all of them
   from one backup.

### HTTPS tracker fails but UDP works

- Check certificate hostname, chain, expiry, and client trust.
- Confirm TCP 6969 is allowed through the firewall.
- Inspect TLS status and logs.
- Verify the client URL uses `https://`, not `http://`.

### Private HTTP says “tracker sent a failure message”

- Confirm `private.enabled=true`.
- Confirm the torrent is registered as private.
- Confirm the user and credential are enabled and unexpired.
- Confirm the URL contains the HTTP-channel passkey.
- Check user group, ban, ratio, session, and client-rule policy.
- Check accounting readiness and capacity.

### Private UDP fails

- Confirm the client supports BEP 41 URLData.
- Confirm `allow_udp_bep41_announce=true`.
- Use a UDP-channel passkey, not an HTTP passkey.
- Remember that private UDP scrape is unsupported.
- Check UDP firewall and IPv6 routing.

### Client finds peers but transfer is slow

The tracker only introduces peers; it does not relay payload data. Once peers
are discovered, transfer speed is primarily determined by the BitTorrent
clients, disk I/O, encryption, choking, piece availability, and network path.
Look for announce failures or constantly disappearing peers before treating
transfer speed as a tracker issue.

### Management API or WebUI cannot connect

- For local use, verify `[::1]:9090` and that the process is running.
- For remote use, verify management TLS trust, firewall, and port 9443.
- Confirm the administrator and token are enabled and unexpired.

### Readiness is false

Inspect status, metrics, and logs for control-publication, accounting,
database, TLS, or startup-component failure. Health can remain true while
readiness is false; that means the process is alive but should not receive new
tracker traffic.
