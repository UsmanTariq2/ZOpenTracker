# Administrator-facing features

This reference inventories the current operator-visible ZOpenTracker feature
set. For deployment procedures and policy guidance, see the
[administrator guide](administrator-guide.md).

Run:

```text
zopentracker --help
```

for the exact command synopsis built into a particular binary.

## 1. Runtime and offline commands

These commands do not require a management profile.

| Command | Purpose |
|---|---|
| `zopentracker --config <path>` | Validate configuration, open durable state, and serve |
| `zopentracker check-config --config <path>` | Strictly validate configuration-schema-2 JSON without serving |
| `zopentracker init --data-dir <path> [--admin-name <name>] [--plaintext]` | Create a new database, history key, configuration, first admin, and one-time token |
| `zopentracker database check --data-dir <path>` | Open read-only, run integrity checks, and report schema version |
| `zopentracker database migrate --data-dir <path>` | Transactionally migrate an existing database and verify it |
| `zopentracker backup create --data-dir <path> --out <path>` | Create and verify a new SQLite backup; refuses overwrite |
| `zopentracker backup verify <path>` | Verify a backup database |
| `zopentracker import-v1 --credentials <path> --torrents <path> --dry-run` | Read-only validation of legacy JSON files |
| `zopentracker generate-passkey` | Generate a standalone 64-hex token and SHA-256 digest |

`generate-passkey` is a low-level utility. Normal user and administrator
credentials should be created through authenticated management commands so
their identity, lifecycle, and audit records remain consistent.

## 2. Certificate tooling

| Command | Purpose |
|---|---|
| `tls inspect --cert <path>` | Parse and display certificate details |
| `tls verify-pair --cert <path> --key <path>` | Validate that certificate and private key match |
| `tls generate-csr --hostname <name-or-address> --out <csr> --key-out <key>` | Generate a private key and certificate-signing request |
| `tls generate-self-signed --hostname <name-or-address> --days <1..3650> --cert-out <cert> --key-out <key>` | Generate a bounded-lifetime test/internal certificate |
| `tls status [--profile <name>]` | Read current tracker TLS generation/status |
| `tls reload [--profile <name>] [--idempotency-key <key>]` | Transactionally validate and publish tracker certificate files |

Generated private-key output is created as a new file and should immediately
receive restrictive OS permissions.

Tracker TLS reload retains the old generation for in-flight connections and
rolls back automatically on validation failure. Remote-management TLS
certificate changes require process restart.

## 3. Management profiles and authentication

| Command | Purpose |
|---|---|
| `auth login --endpoint <http[s]://host:port> --token-stdin [--profile <name>] [--ca <file>] [--profile-dir <absolute-path>]` | Verify the token with `whoami`, then save a profile |
| `auth logout [--profile <name>] [--profile-dir <absolute-path>]` | Delete the selected profile |
| `console [--profile <name>] [--profile-dir <absolute-path>]` | Open a persistent interactive management menu |

Security behavior:

- tokens are accepted only through standard input during login;
- profile names are limited to letters, digits, `_`, and `-`;
- a custom profile directory is selected explicitly with `--profile-dir`,
  must be absolute, and does not require an environment variable;
- login refuses to overwrite an existing profile;
- custom CA paths must be absolute and are valid only with HTTPS;
- endpoint URLs cannot contain credentials, queries, fragments, or ambiguous
  paths;
- the profile stores the endpoint, bearer token, and optional CA path;
- Unix profile directories/files are created with private permissions;
- raw loaded tokens and response buffers are wiped where practical.

The default profile is named `default`. Authenticated commands use it unless
`--profile <name>` is supplied. AppData/XDG is used unless an explicit
`--profile-dir` accompanies the command or console session.

Management commands render human-readable fields and lists by default.
Global presentation options may appear anywhere in a command:

| Option | Behavior |
|---|---|
| `--json` | Preserve the stable JSON API response |
| `--plain` | Human-readable output without ANSI color |
| `--color auto\|always\|never` | Select terminal-color behavior |
| `--no-color` | Alias for `--color never` |

Automatic color is limited to an interactive terminal and honors the standard
`NO_COLOR` preference. Redirected output does not contain terminal control
sequences.

## 4. Operational reads and lifecycle

| Command | Purpose |
|---|---|
| `health` | Process and required-service liveness |
| `ready` | Admission readiness |
| `status` | Bounded service, TLS, control, and capacity status |
| `metrics [--format human\|prometheus]` | Prometheus-compatible metrics with readable comments |
| `reload [--idempotency-key <key>]` | Rebuild and publish control state from SQLite |
| `shutdown [--idempotency-key <key>]` | Begin bounded graceful shutdown |

`--format` currently selects an accepted presentation request but both forms
retain the same Prometheus-compatible numeric series and readable comments.
Static JSON configuration is not reread by `reload`.

All health and metrics access is authenticated and exists only in the
management API. Local and remote management expose the same resources.

## 5. Administrator management

| Command | Purpose |
|---|---|
| `admin add --name <name> [--expires <duration>]` | Create an administrator and show-once initial token; expiry applies to that token |
| `admin list` | List administrators and state |
| `admin enable <admin>` | Re-enable an administrator |
| `admin disable <admin>` | Disable all access for an administrator |
| `admin token list` | List token metadata without raw secrets |
| `admin token issue <admin> [--label <text>] [--expires <duration>]` | Issue one show-once token |
| `admin token revoke <token-id>` | Revoke one token |
| `admin token rotate <token-id>` | Replace one token and show the replacement once |

Administrators are equal full administrators. Every authenticated action is
attributed to both administrator and token. Remote requests also record a
protected source fingerprint rather than a raw source address.
The last enabled administrator cannot be disabled.

## 6. User lifecycle

| Command | Purpose |
|---|---|
| `user add --name <name> [--issue-http-passkey]` | Create an enabled tracker user, optionally with one HTTP passkey |
| `user list` | List users and state |
| `user enable <user>` | Re-enable a user |
| `user disable <user>` | Immediately deny that user’s private access |
| `user delete <user> --yes` | Soft-delete the user while preserving required history |
| `user group add <user> <group>` | Add membership |
| `user group remove <user> <group>` | Remove membership |

User identifiers accepted by management reads may be a numeric ID or display
name where the command supports either.

## 7. Tracker passkeys

| Command | Purpose |
|---|---|
| `user passkey issue <user> --channel http\|udp` | Issue a show-once channel-specific passkey |
| `user passkey list` | List credential IDs, user/channel, state, and expiry metadata |
| `user passkey rotate <user> --channel http\|udp --grace <duration>` | Issue a replacement and expire old channel credentials after grace |
| `user passkey revoke <credential-id>` | Revoke immediately |
| `user passkey expire <credential-id> --in <duration>` | Set bounded future expiry |

HTTP and UDP credentials have distinct scopes. Only digests are durable. A
token cannot be recovered after the issuance response is lost.

An explicitly retained `legacy_shared` scope can exist in upgraded databases;
operators should rotate it into separate HTTP and UDP credentials.

## 8. Per-user resource policy

| Command | Purpose |
|---|---|
| `user limits show` | Show default limits |
| `user limits show <user>` | Show one user’s effective/default and override values |
| `user limits set --default <all limit options>` | Replace defaults |
| `user limits set <user> <all limit options>` | Set a complete per-user override |
| `user limits clear <user>` | Remove override and return to defaults |

Set options:

```text
--max-sessions <count>
--max-leech-torrents <count>
--max-seed-torrents <count>
--max-sessions-per-torrent <count>
--max-source-prefixes <count>
--requests-per-second <count>
--request-burst <count>
--minimum-announce-interval <duration>
```

Numeric limits accept `unlimited`, represented by the bounded maximum integer
in policy state. The minimum interval requires `s`, `m`, `h`, `d`, or `w`.

Limits are applied in the announce hot path from an immutable control
generation and produce explicit low-cardinality rejection counters.

## 9. Groups

| Command | Purpose |
|---|---|
| `group add --name <name>` | Create a group |
| `group list` | List groups |
| `group delete <group> --yes` | Delete a group after safe membership/policy handling |
| `user group add\|remove <user> <group>` | Change user membership |
| `torrent group add\|remove <hash> <group>` | Change torrent authorization |

Groups provide scalable many-to-many private-torrent authorization. Group bit
positions are safely published and can be reused only after old state can no
longer grant access.

## 10. Torrent policy and lifecycle

| Command | Purpose |
|---|---|
| `torrent add --torrent-file <path> --access public\|private\|denied` | Derive hash and size from bounded v1/v2/hybrid metainfo |
| `torrent add --info-hash <hex> --size <bytes> --access <class>` | Register an explicit tracker hash and size |
| `torrent personalize --torrent-file <path> --tracker-base <url> --passkey-stdin --out <path>` | Write a recipient-specific private torrent without changing its tracker hash |
| `torrent list` | List durable torrent records |
| `torrent show <hash-or-id>` | Show full policy/lifecycle details |
| `torrent remove <hash-or-id>` | Soft-remove/disable a torrent |
| `torrent access set <hash> public\|private\|denied` | Atomically change access class |
| `torrent group add\|remove <hash> <group>` | Change private group policy |
| `torrent multiplier set <hash> --upload <factor> --download <factor>` | Set exact accounting multipliers |
| `torrent seed-policy set <hash> ...` | Set per-torrent seed obligation policy |

Seed-policy options:

```text
--minimum-seed <duration>
--minimum-ratio <factor>
--completion-grace <duration>
--deadline <duration>
--allowed-active-violations <count>
```

Access transitions evict incompatible live peer/session state before the new
generation becomes visible. Historical accounting is preserved.

## 11. Accounting queries and correction

| Command | Purpose |
|---|---|
| `accounting user <user>` | User totals, exact ratio, policy, and history summary |
| `accounting torrent <torrent>` | Torrent totals |
| `accounting user-torrent <user> <torrent>` | One user/torrent aggregate |
| `accounting sessions` | Bounded recent/current session history |
| `accounting snatches` | Bounded completion and obligation records |
| `accounting reconcile --dry-run` | Verify derived accounting consistency without writes |
| `accounting adjust <user> [--torrent <torrent>] [--upload-credit <signed-bytes>] [--download-charge <signed-bytes>] --reason <text>` | Audited manual correction |

Accounting features:

- bounded per-worker observation reservation;
- off-hot-path SQLite batching;
- monotonic counter-delta reduction;
- client counter reset handling;
- completion deduplication;
- raw and multiplier-adjusted totals;
- seed-time accumulation;
- durable sessions and snatches;
- history-key fingerprinting;
- WAL checkpoint policy;
- crash recovery and idempotent observation reduction;
- fail-closed behavior when a required private observation cannot be retained.

Manual adjustment never rewrites original observations; it adds an audited
correction.

## 12. Ratio enforcement

| Command | Purpose |
|---|---|
| `ratio policy show` | Show global policy |
| `ratio policy show --user <user>` | Show one user’s effective policy |
| `ratio policy set [--user <user>] ...` | Set global or per-user policy |

Required options:

```text
--minimum <factor>
--download-grace <bytes>
--account-age-grace <duration>
--maximum-hit-and-runs <count>
```

Restriction choice:

```text
--restriction <duration>
```

or:

```text
--until-recovered
```

Optional:

```text
--seed-only-recovery <true|false>
```

Enforcement is evaluated incrementally. It can restrict leeching while
allowing recovery behavior and stopped/cleanup state transitions.

## 13. Hit-and-run obligations

| Command | Purpose |
|---|---|
| `hit-and-run list` | List open, missed, satisfied, waived, and reset obligations |
| `hit-and-run waive <snatch-id> --reason <text>` | Audited waiver |
| `hit-and-run reset <snatch-id> --reason <text>` | Audited reset/re-evaluation |

Obligations are created from completion plus the torrent seed policy. Minimum
seed time, minimum ratio, grace, deadline, and allowed simultaneous violations
are evaluated without blocking announce workers on database I/O.

## 14. Bonus points

| Command | Purpose |
|---|---|
| `bonus show <user>` | Show point balance and bonus history summary |
| `bonus grant <user> <points> --reason <text>` | Audited manual grant |
| `bonus deduct <user> <points> --reason <text>` | Audited manual deduction |
| `bonus redeem <user> <points> --upload-credit <bytes> --reason <text>` | Convert points into upload credit |
| `bonus policy show` | Show accrual/redemption policy |
| `bonus policy set ...` | Replace bonus policy |

Required policy options:

```text
--enabled <true|false>
--points-per-seed-hour <points>
--maximum-credited-torrents <count>
--minimum-seed <duration>
--balance-cap <points>
```

Optional automatic redemption requires all three:

```text
--automatic-threshold <points>
--automatic-redeem <points>
--automatic-upload-credit <bytes>
```

Points use exact integer micropoints internally; the CLI accepts up to six
decimal places.

## 15. Bans

Create exactly one subject per command:

```text
ban add --user <name> --reason <text> [--expires <duration>]
ban add --ip <address-or-prefix> --reason <text> [--expires <duration>]
ban add --credential <id> --reason <text> [--expires <duration>]
ban add --torrent <hash> --reason <text> [--expires <duration>]
ban add --client-prefix <bytes> --reason <text> [--expires <duration>]
```

Other commands:

```text
ban list
ban remove <ban-id>
```

IPv4 and IPv6 single addresses and prefixes are canonicalized. Expired bans
fall out of published policy. Torrent bans prevent unsafe public full-scrape
enumeration.

## 16. Client rules

```text
client-rule add --allow|--deny|--warn \
  [--peer-prefix <bytes>] \
  [--user-agent <pattern>] \
  --reason <text> [--expires <duration>]

client-rule list
client-rule remove <rule-id>
```

A rule must contain a peer-ID prefix, User-Agent pattern, or both.

- `allow` explicitly permits a matching client unless a stronger independent
  policy denies it.
- `deny` refuses it.
- `warn` accepts it while recording classification/evidence.

UDP has peer ID but no HTTP User-Agent; HTTP may supply both.

## 17. Anomaly evidence policy

Global deterministic thresholds:

```text
anomaly policy show

anomaly policy set \
  --maximum-upload-bytes-per-second <bytes> \
  --maximum-download-bytes-per-second <bytes> \
  --large-baseline-bytes <bytes> \
  --identity-window <duration> \
  --maximum-keys-per-peer <count> \
  --maximum-sources-per-credential <count> \
  --retention <duration>
```

The policy detects bounded forms of:

- counter reset and monotonic-time regression;
- stale sequence and unexpected started events;
- duplicate completion and ghost reappearance;
- left-counter mismatch and invalid completion;
- implausible upload/download speed envelopes;
- large initial counter baseline;
- peer-key and credential-source churn;
- configured principal/session/rate/minimum-interval rejections;
- warned client claims;
- optional endpoint unreachability.

Evidence can be inspected and transitioned:

```text
anomaly list
anomaly show <id>
anomaly review <id> --reason <text>
anomaly resolve <id> --reason <text>
anomaly dismiss <id> --reason <text>
```

Transitions and reasons are durable and audited.

## 18. Heuristic response policy

The heuristic layer is disabled until explicitly configured:

```text
anomaly heuristic show

anomaly heuristic set \
  --enabled <bool> \
  --decay-interval <duration> \
  --decay-points <points> \
  --maximum-score <points> \
  --warn-threshold <points> \
  --throttle-threshold <points> \
  --hold-credit-threshold <points> \
  --quarantine-threshold <points> \
  --restrict-leech-threshold <points> \
  --response-duration <duration> \
  --throttle-rate <requests-per-second> \
  --throttle-burst <count> \
  --throttle-minimum-interval <duration>
```

Per-kind scoring:

```text
anomaly kind set <kind> \
  --enabled <bool> --points <points> --cap <points>
```

Known kinds:

- `counter_reset`;
- `monotonic_time_regression`;
- `stale_sequence`;
- `client_claim_warning`;
- `large_baseline`;
- `unexpected_started`;
- `duplicate_completion`;
- `ghost_reappearance`;
- `left_counter_mismatch`;
- `upload_speed_envelope`;
- `download_speed_envelope`;
- `peer_key_churn`;
- `credential_source_churn`;
- `principal_session_limit`;
- `principal_leech_torrent_limit`;
- `principal_seed_torrent_limit`;
- `principal_torrent_session_limit`;
- `principal_source_prefix_limit`;
- `principal_rate_limit`;
- `principal_minimum_interval`;
- `invalid_completion`;
- `unreachable_endpoint`.

Responses progress through observe, warn, throttle, hold credit, quarantine new
endpoints, and restrict leeching. Contributions decay and are capped per kind
so one repeating evidence record cannot grow without bound.

Held credits:

```text
anomaly held-credit list
anomaly held-credit restore <id> --reason <text>
```

Restoration creates an audited accounting adjustment rather than mutating
history.

## 19. Reachability

When enabled statically, ZOpenTracker can enqueue bounded TCP connection probes
to the source-observed listening endpoint of private announces.

Administrative properties:

- separate fixed workers;
- queue capacity per announce worker;
- per-prefix probe interval;
- bounded prefix state;
- fixed connection timeout;
- no tracker-shard lock held during a probe;
- failure becomes `unreachable_endpoint` evidence;
- the anomaly kind has zero score by default until deliberately enabled.

Reachability cannot prove NAT/firewall intent and should not be used as a sole
automatic ban signal.

## 20. Dynamic settings

```text
settings get
settings set <key> <value>
```

Settings are versioned UTF-8 key/value records published in the immutable
control snapshot and audited on mutation. Keys may use lowercase letters,
digits, `.`, `_`, and `-`, cannot begin/end with `.`, and cannot be the
reserved `control.generation`. Values are bounded non-empty printable UTF-8.

Settings are a durable extension/configuration namespace. Dedicated behavior
such as ratio, bonus, limits, and anomaly policy should be managed through its
typed command rather than inventing an unrelated setting key.

## 21. Audit

```text
audit list
```

The bounded newest-first response includes:

- event ID and time;
- administrator ID/name;
- administrator token ID;
- operation and target;
- idempotency request ID;
- success state and bounded detail;
- protected remote-source fingerprint when applicable.

Raw administrator tokens, tracker passkeys, peer IDs, source addresses, and
private keys are not included.

## 22. Idempotency and transactions

Every management mutation requires an idempotency key. The CLI generates a
cryptographically random key when the operator does not supply one.

Supplying the same key with the same authenticated administrator and request:

- returns the previously committed response;
- does not repeat the mutation.

Reusing the key for different request content produces an idempotency
conflict. Use a stable supplied key when an automation system retries an
operation after losing the response.

Control mutations:

1. authenticate the administrator token;
2. validate the complete bounded request;
3. execute one SQLite transaction;
4. append audit and idempotency state;
5. commit;
6. build and publish a complete immutable control generation.

If publication fails after commit, readiness is cleared rather than serving
known-stale private policy.

## 23. Management API behavior

The CLI uses the versioned `/admin/v1/*` HTTP/JSON API.

Properties:

- exact route matching;
- bearer authentication on every resource;
- bounded request line, headers, JSON body, and response;
- `GET` for reads and `POST` for mutations;
- `Idempotency-Key` required for mutation requests;
- local plaintext loopback and optional remote TLS use the same dispatcher;
- independent data-plane and remote-management counters and capacities;
- fixed management workers and no unbounded request queue;
- oversized or slow requests fail without consuming unlimited memory.

The CLI is the supported operator interface and handles authentication,
escaping, TLS verification, idempotency, and bounded response parsing.

## 24. Metrics and observability

ZOpenTracker exposes authenticated aggregate metrics for:

- build/version and uptime;
- health/readiness;
- HTTP announce, scrape, failure, and current rate;
- UDP connect, announce, scrape, error, and current rate;
- source-prefix rate limiting;
- swarms, endpoints, logical sessions, seeders, and leechers;
- live/capacity connection state;
- full scrape activity/rejection;
- control publication and reload;
- TLS handshakes, limits, and reload;
- accounting reservations, queue, batches, commits, rejection, and recovery;
- management requests, authentication failures, rate/capacity rejection, and
  active connections;
- reachability queues/results when enabled;
- configured capacity ceilings and resolved worker counts.

Prometheus series remain numeric. Human-readable comments describe each value,
including a formatted uptime alongside `zopentracker_uptime_seconds`.

Cardinality is intentionally bounded: no per-user, per-IP, per-peer,
per-passkey, or per-torrent labels.

## 25. Storage and durability

SQLite capabilities:

- strict schema with transactional numbered migrations;
- integrity checking;
- write-ahead logging;
- bounded busy timeout;
- bounded accounting batches;
- byte/time-triggered WAL checkpoints;
- online SQLite backup creation and verification;
- durable control, accounting, audit, enforcement, and idempotency state;
- crash-safe observation identifiers and reduction;
- no SQLite access from tracker announce workers.

Live swarms, sessions, and endpoints are intentionally not persisted. Clients
repopulate them through normal announce after restart.

## 26. Networking and scalability

Administrator-controlled performance features:

- one modern AF_INET6 socket per tracker protocol;
- dual-stack or IPv6-only mode;
- automatic or explicit fixed TCP/UDP workers;
- keyed power-of-two swarm sharding;
- bounded connection, handshake, swarm, endpoint, and session capacities;
- family-specific endpoint storage;
- logical multi-endpoint private sessions;
- dense peer storage with indexed upgrade for large swarms;
- no allocation on established normal announce paths;
- bounded peer sampling;
- incremental expiry;
- separate bounded accounting, maintenance, reachability, and management work;
- source-prefix and principal rate limiting.

ZOpenTracker is a high-performance single-node tracker. It has no built-in
cluster replication, consensus, or shared swarm-state protocol.

## 27. Security boundaries

Implemented:

- TLS-by-default tracker TCP;
- TLS-only remote management;
- explicit insecure-plaintext acknowledgement for private HTTP;
- separate HTTP and UDP passkey namespaces;
- source-bound short-lived HMAC UDP connection IDs;
- SHA-256 credential digests;
- authenticated and audited administration;
- transactionally published policy;
- generic private authorization failures;
- no public metrics/statistics page;
- bounded parsers, queues, tasks, and cardinality;
- passkey/IP/peer-ID-safe logs and metric labels.

Protocol limitations:

- BEP 15/41 private UDP is plaintext;
- tracker TLS does not encrypt peer-to-peer payload traffic;
- a tracker cannot force clients to obey the private metainfo DHT/PEX flag;
- public endpoint observations cannot prove physical-machine identity;
- ZOpenTracker does not provide application-level multi-node replication.
