# Administrator-facing features

This reference inventories the current operator-visible ZOpenTracker feature
set. For deployment procedures and policy guidance, see the
[administrator guide](administrator-guide.md).

Every operation below is a route of the authenticated
[management API](web-api.md) under `/admin/v1/`, written as `GET route` or
`POST route {body}`. The WebUI calls the same routes. Reads are `GET`;
writes are JSON `POST` requests with an `Idempotency-Key` header. Durations
are integer seconds, ratios and multipliers are basis points (`10000` = 1×)
and bonus points are micropoints (`1000000` = 1 point).

## 1. Service lifecycle

Without arguments, the program runs the tracker. In its working directory it either
creates `tracker-data/` atomically (configuration, durable store, self-signed
`localhost` certificate, first administrator and `initial-admin.token`) or
serves the existing one. Configuration, schema and TLS material are validated
before any listener opens; a damaged or partial `tracker-data/` is refused and
left untouched.

| Command | Purpose |
|---|---|
| `zopentracker check` | Check settings, certificates, keys and database; exit status 0 or 1 |
| `zopentracker backup FILE` | Consistent, checked copy of the database in a new file |
| `zopentracker database split` | Divides the database of a very large site into 65 files, once |
| `zopentracker reset-admin NAME` | New token for an administrator, in a file; only while the tracker is stopped |
| `zopentracker --version`, `--help` | Version, and this list |

`check` and `backup` work while the tracker runs. See the
[administrator guide](administrator-guide.md#12-backups-migration-and-recovery).
A wrong command line has exit status 2.

## 2. Certificate handling

| Request | Purpose |
|---|---|
| `GET tls-status` | Read the TLS state of the tracker (`tls`) and of remote management (`management_tls`): generation and `certificate_expires_at` in Unix time |
| `POST tls-reload {}` | Transactionally validate and publish the tracker certificate files |

Issue certificates and keys with standard tooling (for example OpenSSL) and
install them at the configured paths. The tracker, remote management and
HTTP/3 pick them up within 15 seconds, or at once on SIGHUP. Open connections
finish on the old certificate, and an invalid pair is not used. The request
above does the same for the tracker certificate alone and reports the result.
The log warns daily during the last 14 days of a certificate, or the last third
of a shorter life.

## 3. Authentication

Every request except the static WebUI shell carries
`Authorization: Bearer <64-hex administrator token>`. `GET whoami` returns the
authenticated administrator. The WebUI keeps the token in memory for one tab;
scripts should read it from a secret store and never place it in a URL or
command line visible to other users.

## 4. Operational reads and lifecycle

| Request | Purpose |
|---|---|
| `GET health` | Whether required services work; HTTP 200 either way |
| `GET ready` | Admission readiness |
| `GET status` | Bounded service, TLS, control, and capacity status; with `local_network.enabled` also `announce_urls` |
| `GET metrics` | Prometheus-compatible metrics with readable comments |
| `POST reload {}` | Rebuild and publish control state from the durable store |
| `POST shutdown {}` | Begin bounded graceful shutdown |

Static JSON configuration is not reread by `reload`.

All health and metrics access is authenticated and exists only in the
management API. Local and remote management expose the same resources.

## 5. Administrator management

| Request | Purpose |
|---|---|
| `POST admins {"name","expires_in_seconds"?}` | Create an administrator and show-once initial token; expiry applies to that token |
| `GET admins` | List administrators and state |
| `POST admin-state {"name","state":"enabled"\|"disabled"}` | Re-enable or disable all access for an administrator |
| `GET admin-tokens` | List token metadata without raw secrets |
| `POST admin-token-issue {"admin","label"?,"expires_in_seconds"?}` | Issue one show-once token |
| `POST admin-token-revoke {"token_id"}` | Revoke one token |
| `POST admin-token-rotate {"token_id"}` | Replace one token and show the replacement once |

Administrators are equal full administrators. Every authenticated action is
attributed to both administrator and token. Remote requests also record a
protected source fingerprint rather than a raw source address.
The last enabled administrator cannot be disabled. The last token that never
expires cannot be revoked, nor its administrator disabled.

## 6. User lifecycle

| Request | Purpose |
|---|---|
| `POST users {"name","issue_http_passkey"?}` | Create an enabled tracker user, optionally with one HTTP passkey |
| `GET users` | List users and state |
| `POST user-state {"user","state":"enabled"\|"disabled"\|"deleted"}` | Re-enable, immediately deny private access, or soft-delete while preserving required history |
| `POST user-groups {"user","group","action":"add"\|"remove"}` | Change membership |

User identifiers accepted by management reads may be a numeric ID or display
name where the command supports either.

## 7. Tracker passkeys

| Request | Purpose |
|---|---|
| `POST user-passkeys {"user","channel":"http"\|"udp"}` | Issue a show-once channel-specific passkey |
| `POST user-passkeys {"user","channel","passkey"}` | Take over a passkey of 32 lowercase hexadecimal characters from another tracker |
| `GET user-passkeys` | List credential IDs, user/channel, state, and expiry metadata |
| `POST user-passkey-rotate {"user","channel","grace_seconds"}` | Issue a replacement and expire old channel credentials after grace |
| `POST user-passkey-revoke {"credential_id"}` | Revoke immediately |
| `POST user-passkey-expire {"credential_id","expires_in_seconds"}` | Set bounded future expiry |

HTTP and UDP credentials have distinct scopes. Only digests are durable. A
token cannot be recovered after the issuance response is lost. An imported
passkey is not repeated in the response, the log, the audit log (operation
`credential.import`) or the stored result of a retry. The
[administrator guide](administrator-guide.md#moving-users-from-another-tracker)
shows how to move users.

An explicitly retained `legacy_shared` scope can exist in upgraded databases;
operators should rotate it into separate HTTP and UDP credentials.

## 8. Per-user resource policy

| Request | Purpose |
|---|---|
| `GET user-limits` | Show default limits |
| `GET user-limits/users/<user>` | Show one user’s effective/default and override values |
| `POST user-limits {"action":"set","user"?,...}` | Set defaults (no `user`) or a complete per-user override |
| `POST user-limits {"action":"clear","user",...null}` | Remove an override and return to defaults |

Limit fields: `max_sessions`, `max_leech_torrents`, `max_seed_torrents`,
`max_sessions_per_torrent`, `max_source_prefixes`, `requests_per_second`,
`request_burst`, `minimum_announce_interval_seconds`. Unlimited is the
maximum `u32` value, `4294967295`.

Limits are applied in the announce hot path from an immutable control
generation and produce explicit low-cardinality rejection counters.

## 9. Groups

| Request | Purpose |
|---|---|
| `POST groups {"name"}` | Create a group |
| `GET groups` | List groups |
| `POST group-delete {"name"}` | Delete a group after safe membership/policy handling |
| `POST user-groups {"user","group","action"}` | Change user membership |
| `POST torrent-groups {"info_hash","group","action"}` | Change torrent authorization |

Groups provide scalable many-to-many private-torrent authorization. Group bit
positions are safely published and can be reused only after old state can no
longer grant access.

## 10. Torrent policy and lifecycle

| Request | Purpose |
|---|---|
| `POST torrents {"info_hash","size_bytes","access":"public"\|"private"\|"denied"}` | Register an explicit tracker hash and size |
| `GET torrents` | List durable torrent records |
| `GET torrents/<hash-or-id>` | Show full policy/lifecycle details |
| `POST torrent-remove {"identifier"}` | Soft-remove/disable a torrent |
| `POST torrent-access {"info_hash","access"}` | Atomically change access class |
| `POST torrent-groups {"info_hash","group","action"}` | Change private group policy |
| `POST torrent-multipliers {"info_hash","upload_bp","download_bp"}` | Set exact accounting multipliers |
| `POST torrent-seed-policy {"info_hash","required_seed_seconds","minimum_ratio_bp","completion_grace_seconds","deadline_seconds","allowed_active_violations"}` | Set per-torrent seed obligation policy. `completion_grace_seconds` and `deadline_seconds` are at most ten years |

The tracker hash is the v1 SHA-1 info hash or the first 20 bytes of the v2
SHA-256 info hash, as 40 hexadecimal characters.

Access transitions evict incompatible live peer/session state before the new
generation becomes visible. Historical accounting is preserved.

## 11. Accounting queries and correction

| Request | Purpose |
|---|---|
| `GET accounting/users/<user>` | User totals, exact ratio, policy, and history summary |
| `GET accounting/torrents/<torrent>` | Torrent totals |
| `GET accounting/user-torrents/<user>/<torrent>` | One user/torrent aggregate |
| `GET accounting/sessions` | Bounded recent/current session history |
| `GET accounting/snatches` | Bounded completion and obligation records |
| `GET accounting/reconcile` | Verify derived accounting consistency without writes |
| `POST accounting/adjust {"user","torrent"?,"upload_credit_delta","download_charge_delta","reason"}` | Audited manual correction (signed byte deltas) |

Accounting features:

- bounded observation reservation in shared queues;
- off-hot-path batched store writes;
- monotonic counter-delta reduction;
- client counter reset handling;
- completion deduplication;
- raw and multiplier-adjusted totals;
- seed-time accumulation;
- durable sessions and snatches;
- history-key fingerprinting;
- periodic durable sync policy;
- crash recovery and idempotent observation reduction;
- fail-closed behavior when a required private observation cannot be retained.

Manual adjustment never rewrites original observations; it adds an audited
correction.

## 12. Ratio enforcement

| Request | Purpose |
|---|---|
| `GET ratio-policy` | Show global policy |
| `GET ratio-policy/users/<user>` | Show one user’s effective policy |
| `POST ratio-policy {"user"?,"minimum_ratio_bp","download_grace_bytes","account_age_grace_seconds","maximum_hit_and_runs","restriction_seconds","seed_only_recovery"}` | Set global or per-user policy; `restriction_seconds`, at most ten years, is explained below |

Enforcement is evaluated incrementally. It can restrict leeching while
allowing recovery behavior and stopped/cleanup state transitions.

`restriction_seconds` decides how long a restriction lasts:

- `null`: until the user meets the policy again. This needs
  `seed_only_recovery: true`.
- A number: for that many seconds at most. It ends sooner if the user meets the
  policy before then. It applies once and is not renewed, even if the ratio is
  still too low when it ends.

A user can be restricted again after meeting the policy once more, that is with
a sufficient ratio and few enough hit-and-runs, and then failing it again.
Changing `seed_only_recovery` also starts a new restriction for users who fail
the policy at that moment. Changing `restriction_seconds` alone does not affect
restrictions that already began.

## 13. Hit-and-run obligations

| Request | Purpose |
|---|---|
| `GET accounting/snatches` | List open, missed, satisfied, waived, and reset obligations |
| `POST hit-and-run {"snatch_id","action":"waive"\|"reset","reason"}` | Audited waiver or reset/re-evaluation |

Obligations are created from completion plus the torrent seed policy. Minimum
seed time, minimum ratio, grace, deadline, and allowed simultaneous violations
are evaluated without blocking announce workers on database I/O.

## 14. Bonus points

| Request | Purpose |
|---|---|
| `GET bonus/users/<user>` | Show point balance and bonus history summary |
| `POST bonus {"user","action":"grant"\|"deduct","micropoints","upload_credit_bytes":null,"reason"}` | Audited manual grant or deduction |
| `POST bonus {"user","action":"redeem","micropoints","upload_credit_bytes","reason"}` | Convert points into upload credit |
| `GET bonus-policy` | Show accrual/redemption policy |
| `POST bonus-policy {...}` | Replace bonus policy |

Policy fields: `enabled`, `micropoints_per_seed_hour`,
`maximum_credited_torrents`, `minimum_seed_seconds`, `balance_cap_micropoints`.
Optional automatic redemption requires all three of
`automatic_threshold_micropoints`, `automatic_redemption_micropoints` and
`automatic_upload_credit_bytes` (otherwise all `null`).

## 15. Bans

| Request | Purpose |
|---|---|
| `POST bans {"subject_type","subject","reason","expires_in_seconds"?}` | Ban one subject; `subject_type` is `user`, `ip`, `prefix`, `credential`, `torrent` or `client` |
| `GET bans` | List bans |
| `POST ban-remove {"ban_id"}` | Remove a ban |

IPv4 and IPv6 single addresses and prefixes are canonicalized. Expired bans
fall out of published policy. Torrent bans prevent unsafe public full-scrape
enumeration.

## 16. Client rules

| Request | Purpose |
|---|---|
| `POST client-rules {"action":"allow"\|"deny"\|"warn","peer_id_prefix"?,"user_agent_pattern"?,"reason","expires_in_seconds"?}` | Add a rule |
| `GET client-rules` | List rules |
| `POST client-rule-remove {"rule_id"}` | Remove a rule |

A rule must contain a peer-ID prefix, User-Agent pattern, or both.

- `allow` explicitly permits a matching client unless a stronger independent
  policy denies it.
- `deny` refuses it.
- `warn` accepts it while recording classification/evidence.

UDP has peer ID but no HTTP User-Agent; HTTP may supply both.

## 17. Anomaly evidence policy

Global deterministic thresholds are read with `GET anomaly-policy` and
replaced with `POST anomaly-policy` using the fields
`maximum_upload_bytes_per_second`, `maximum_download_bytes_per_second`,
`large_baseline_bytes`, `identity_window_seconds`, `maximum_keys_per_peer`,
`maximum_sources_per_credential` and `retention_seconds`.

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

Evidence is listed with `GET anomalies`, shown with `GET anomalies/<id>` and
transitioned with `POST anomalies {"id","action":"review"|"resolve"|"dismiss","reason"}`.

Transitions and reasons are durable and audited.

## 18. Heuristic response policy

The heuristic layer is disabled until explicitly configured with
`POST heuristic-policy` (read with `GET heuristic-policy`). Fields: `enabled`,
`decay_interval_seconds`, `decay_points`, `maximum_score`, `warn_threshold`,
`throttle_threshold`, `hold_credit_threshold`, `quarantine_threshold`,
`restrict_leech_threshold`, `response_duration_seconds`,
`throttle_requests_per_second`, `throttle_request_burst` and
`throttle_minimum_interval_seconds`.

Per-kind scoring uses
`POST anomaly-kind-policy {"kind","enabled","points","contribution_cap"}`.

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

Held credits are listed with `GET held-credits` and restored with
`POST held-credits/restore {"id","reason"}`.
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

## 20. Removed: dynamic settings

The free-form `settings` records of earlier versions had no effect and are gone.
Rows in an existing database are ignored.

## 21. Audit

`GET audit` returns events newest first.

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

Every management mutation requires an `Idempotency-Key` header (428 when
missing). The WebUI generates a random key per confirmed change and keeps it
for retries.

Supplying the same key with the same authenticated administrator and request:

- returns the previously committed response;
- does not repeat the mutation.

Reusing the key for different request content produces an idempotency
conflict. Use a stable supplied key when an automation system retries an
operation after losing the response.

Control mutations:

1. authenticate the administrator token;
2. validate the complete bounded request;
3. execute one store transaction;
4. append audit and idempotency state;
5. commit;
6. build and publish a complete immutable control generation.

If publication fails after commit, readiness is cleared rather than serving
known-stale private policy.

## 23. Management API behavior

The WebUI and automation use the versioned `/admin/v1/*` HTTP/JSON API.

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

The WebUI is the supported interactive operator interface. Automation
clients must handle authentication, TLS verification, idempotency, and
bounded response parsing themselves.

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
- TLS handshakes, limits, reload and certificate expiry;
- refused requests by reason;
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

libmdbx store capabilities (see [Storage](storage.md)):

- typed tables with explicit uniqueness, check and cascade rules;
- a format record, an upgrade into a new file and fail-closed newer formats;
- integrity checking of every row and index;
- copy-on-write MVCC: durable commits, no recovery step after a crash;
- a bounded writer wait for the accounting pipeline;
- bounded accounting batches;
- online, compacted backup creation and verification;
- durable control, accounting, audit, enforcement, and idempotency state;
- crash-safe observation identifiers and reduction;
- no storage access from tracker announce workers.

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
- source-bound short-lived SipHash-2-4 UDP connection IDs;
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
