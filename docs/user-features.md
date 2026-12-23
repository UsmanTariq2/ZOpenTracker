# User-facing features

This is the complete feature view for people using ZOpenTracker through a
BitTorrent client. Users never need access to the ZOpenTracker management console or API.
Their administrator supplies a tracker URL and, for private torrents, a
passkey-bearing URL.

## 1. Supported tracker transports

| Transport | Public | Private | Encryption |
|---|---:|---:|---|
| HTTPS announce | yes | yes | TLS 1.2 or TLS 1.3 |
| Explicit HTTP announce | yes | yes, only when operator acknowledges risk | none |
| HTTPS multi-scrape | yes | yes | TLS |
| Explicit HTTP multi-scrape | yes | yes, with the same plaintext warning | none |
| HTTP/3 announce and multi-scrape, in some builds | yes | yes | TLS 1.3 (QUIC) |
| BEP 15 UDP announce | yes | opt-in, client must support BEP 41 | none |
| BEP 15 UDP scrape | yes | no | none |

ZOpenTracker implements tracker-specific HTTP/1.0 and HTTP/1.1 GET requests.
It does not implement HTTP/2. HTTP/3 is available when the operator runs a
Linux build that uses the system's OpenSSL 4 and the tracker serves HTTPS. It
has its own UDP port, which HTTPS responses advertise with `Alt-Svc`. A client
needs HTTP/3 support of its own to use it. Other clients keep using the same
HTTPS URL.

UDP tracker traffic is never encrypted by BEP 15. A client’s “prefer
encrypted connections” option normally applies to peer-to-peer payload
connections, not communication with a UDP tracker.

## 2. Tracker URL formats

Public HTTPS:

```text
https://tracker.example.com:6969/announce
```

Public UDP:

```text
udp://tracker.example.com:6969/announce
```

Private HTTPS:

```text
https://tracker.example.com:6969/<http-passkey>/announce
```

Private UDP:

```text
udp://tracker.example.com:6969/<udp-passkey>/announce
```

Literal IPv6 addresses require brackets:

```text
https://[2001:db8::20]:6969/announce
udp://[2001:db8::20]:6969/announce
```

The HTTP and UDP private passkeys are separate. Do not substitute one for the
other.

## 3. IPv4 and IPv6

The operator chooses:

- **dual stack**, where the same tracker socket accepts native IPv6 and
  IPv4-mapped traffic; or
- **IPv6 only**, where only native IPv6 is accepted.

HTTP announce responses can return a mixed bounded sample containing both
IPv4 and IPv6 peers. UDP announce replies use the requesting address family,
as required for interoperable compact BEP 15 responses.

The tracker normalizes IPv4-mapped addresses into true IPv4 values internally.
It never treats an IPv4-mapped address as an unrelated native IPv6 peer.

For private torrents, a user identity can own a bounded logical session with
multiple observed endpoints. This reduces duplicate peer inflation when one
machine rotates among stable, temporary, SLAAC, DHCPv6, or IPv4 addresses.
Endpoints remain subject to scope and family limits. No tracker can perfectly
prove that arbitrary public addresses belong to the same physical machine, so
public tracking retains protocol-compatible endpoint identity.

## 4. Torrent compatibility

ZOpenTracker tracks the 20-byte hash used by the tracker protocol. That covers
BitTorrent v1, v2 and hybrid torrents. Administrators register torrents by this
hash. The tracker does not read `.torrent` files.

For v2 and hybrid torrents, the tracker hash is the BEP 52 20-byte tracker
identifier derived from the v2 info dictionary. The BitTorrent client handles
this automatically when it announces.

ZOpenTracker does not transfer `.torrent` metadata to a client. Magnet-link
metadata exchange occurs between peers through BitTorrent extension
protocols. If a client says “metadata not supported,” that is a peer/client
interoperability issue rather than a tracker content-transfer feature.

## 5. Public torrents

Public routes require no passkey:

```text
/announce
/scrape
```

Depending on operator policy:

- unknown hashes may automatically create an in-memory public swarm; or
- every hash may need explicit registration.

A public tracker response never exposes peers or counts from a private or
denied swarm. Knowing a private hash does not grant access.

## 6. Private torrents and accounts

A private request requires:

- private operation enabled on the server;
- a registered private torrent;
- an enabled user;
- an enabled, unexpired passkey for the chosen transport;
- any required group membership;
- no applicable user, credential, IP, client, or torrent ban;
- compliance with configured session/rate/accounting enforcement.

Private HTTP supports both announce and hash-specific scrape. A private scrape
without explicit hashes is rejected, so one user cannot enumerate all private
torrents.

Private UDP announce is deliberately disabled by default. If enabled, the
client must encode the private path with BEP 41 URLData. qBittorrent and other
clients may differ in their support; successful public UDP support alone does
not prove private BEP 41 support.

Private UDP scrape is not available because the standard BEP 15 scrape packet
has no interoperable passkey field.

## 7. Passkey lifecycle

Passkeys are high-entropy bearer secrets. Anyone who obtains one can attempt
to act as that user until it expires, is revoked, or another policy blocks it.

Users should:

- store private tracker URLs confidentially;
- avoid screenshots, logs, or public torrent files containing the URL;
- use HTTPS for the HTTP channel;
- avoid private UDP on untrusted networks;
- report a disclosed passkey promptly;
- update every client during a passkey rotation grace period.

The server stores a SHA-256 digest, not the raw passkey. Administrators cannot
recover a forgotten raw passkey; they issue or rotate one.

Rotation may keep the prior credential valid for a bounded grace interval.
Revocation is immediate.

## 8. Announce behavior

ZOpenTracker accepts standard tracker announce state:

- 20-byte info hash;
- 20-byte peer ID;
- listening port;
- uploaded, downloaded, and remaining byte counters;
- `started`, `completed`, `stopped`, or regular announce;
- client key when supplied;
- requested peer count;
- HTTP User-Agent where present.

The source IP is taken from the network connection or datagram, never trusted
from a client-supplied query parameter.

The response provides:

- reannounce interval;
- complete/seeder count;
- incomplete/leecher count;
- a compact bounded peer sample;
- IPv4 and/or IPv6 compact peer lists as appropriate.

The tracker excludes the announcing endpoint from its peer sample, avoids
duplicates, and caps the result at the server’s configured maximum.

`stopped` removes the client’s endpoint/session. Peers also expire
monotonically if they stop announcing.

## 9. Scrape behavior

Supported scrape modes:

- HTTP public multi-scrape;
- HTTP private hash-specific multi-scrape with a valid passkey;
- public UDP multi-scrape;
- optional public HTTP full scrape.

Full scrape is an operator-controlled, capacity-bounded feature. It streams
public swarm counts only and may be unavailable even when ordinary scrape
works.

Scrape statistics contain the standard complete, incomplete, and downloaded
values available for the authorized swarm.

## 10. Private accounting

For private torrents, ZOpenTracker durably accounts accepted announce
transitions. User-visible policy may include:

- uploaded and downloaded totals;
- credited upload and charged download after torrent multipliers;
- ratio;
- seed time;
- completed-download/snatch history;
- per-torrent accounting;
- hit-and-run obligations;
- bonus-point balance;
- manual audited credits or charges.

Client counters must be monotonic within a logical session. Counter reset,
impossible sequence, duplicate completion, implausible speed, rapid identity
churn, and related events may create anomaly evidence.

The tracker does not inspect payload data or verify pieces. It reasons from
bounded tracker announces, session state, and optional reachability evidence.

## 11. Ratio, seed, and bonus policy

An operator may configure:

- a global ratio rule;
- a per-user ratio override;
- download or account-age grace;
- temporary restriction or restriction until recovered;
- seed-only recovery;
- a maximum hit-and-run count;
- per-torrent upload/download multipliers;
- minimum seed time or ratio;
- completion grace and seed deadline;
- allowed simultaneous seed-policy violations;
- bonus points for qualifying seed time;
- manual or automatic bonus redemption into upload credit.

When leeching is restricted, the tracker may permit cleanup or seeding
announces while refusing peer discovery for new downloading. The client sees a
tracker failure such as `leeching disabled`.

## 12. Limits and anti-abuse behavior

Public requests may be limited by source prefix:

- IPv4 `/24`;
- IPv6 `/64`.

Private users may additionally have limits on:

- concurrent logical sessions;
- active leeching torrents;
- active seeding torrents;
- sessions per torrent;
- observed source prefixes;
- requests per second and burst;
- minimum announce interval.

These controls protect other users and bound tracker memory. A client that
announces far more frequently than instructed may receive rate-limit or
generic tracker failures.

Client policy can allow, warn, or deny a peer-ID prefix and/or HTTP User-Agent.
Warnings may be accounted without immediate denial. Explicit bans can target
user, credential, IP/prefix, torrent, or client prefix.

## 13. Anomaly responses

If enabled by the operator, durable anomaly evidence can contribute to a
decaying score and staged response:

1. observe;
2. warn;
3. throttle;
4. hold new upload credit;
5. quarantine new endpoints;
6. restrict leeching.

These responses are bounded and can expire or be reversed by an administrator.
Held credit can be restored after review. Not every recorded anomaly implies
malicious activity.

## 14. Privacy and information exposure

HTTPS protects tracker HTTP requests, including passkeys, from ordinary
on-path observation and modification. It does not hide:

- the tracker hostname/IP from the network path;
- traffic timing and approximate size;
- information deliberately visible to the tracker operator;
- peer-to-peer traffic after discovery.

UDP tracker traffic is plaintext. A VPN can provide an encrypted outer path,
but BEP 15 itself remains unencrypted.

Peer-to-peer encryption is negotiated between BitTorrent clients and is
independent of tracker TLS.

ZOpenTracker operational metrics do not publish per-user, passkey, IP, peer
ID, or torrent-hash labels. There is no public tracker HTML page, `/stats`
page, or unauthenticated metrics endpoint.

## 15. What ZOpenTracker does not provide

ZOpenTracker is a tracker, not a complete community website. It does not
provide:

- account signup, invitations, password login, or email;
- torrent browsing, comments, forums, or RSS;
- `.torrent` or magnet metadata hosting;
- web-based user dashboards;
- payload relay, caching, or content storage;
- DHT, PEX, or local peer discovery services;
- enforcement inside a BitTorrent client;
- private UDP encryption;
- HTTP/2 tracker service;
- built-in multi-node swarm replication.

The private flag in metainfo tells conforming clients to avoid DHT/PEX for
that torrent. ZOpenTracker cannot force a modified or nonconforming client to
obey that flag.

## 16. Common user troubleshooting

### “Tracker sent a failure message”

For a private tracker, ask the administrator to check the user, passkey
channel, torrent registration, group access, bans, ratio restriction, client
policy, and account limits. With a valid passkey the message says whether the
torrent is unregistered, not permitted for you, or to try again later. Any
other cause gives a generic failure, so that strangers learn nothing about
users and torrents.

### HTTP works but UDP fails

The UDP port may be blocked, private UDP may be disabled, the passkey may be
for the HTTP channel, or the client may not implement BEP 41 URLData.

### IPv6 URL does not parse

Use brackets around a literal address:

```text
https://[2001:db8::20]:6969/announce
```

### Peers appear but the download remains at metadata

The tracker has completed its role once it returns peers. Metadata exchange
requires a compatible peer that supports the extension and has the metadata.
Use a `.torrent` file if the client combination cannot exchange magnet
metadata.

### Local transfer speed varies

ZOpenTracker does not carry file data. Speed after discovery depends on client
choking, request pipelines, disk cache, piece verification, encryption,
network buffers, and peer behavior. Tracker metrics should be checked for
announce failures or peer expiry, but normal payload-speed variation is not
controlled by the tracker.
