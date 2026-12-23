# ZOpenTracker documentation

Use the operator guides to run a standalone service. For a host application,
start with the embedding guide. For browser integrations, start with the
management API and its listener requirements.

## Architecture and development

- [Architecture](architecture.md) describes ownership, concurrency and
  runtime boundaries.
- [UDP architecture](udp-architecture.md) describes sockets, I/O backends,
  connection IDs, the connect limiter, defaults and measurements.
- [Implementation guide](implementation.md) maps those decisions to code
  and verification steps.
- [Core review](core-review.md) covers the original performance goals,
  data structures, measured behavior and optimization priorities.
- [Core implementation](core-implementation.md) explains the swarm mutation
  sequence, sampling, quota boundaries and test strategy.
- [Embedding](embedding.md) explains the embedded profile (full service,
  in-process management from Zig or C, no WebUI), the socket-free core
  module, lifetime, host responsibilities and examples.
- [Binary size](binary-size.md) lists artifact sizes per profile and target
  and what each feature costs.
- [Web administration and management API](web-api.md) covers the browser
  console, HTTP contract, paging, route ownership, tests and extension plan.
- [Testing](testing.md) lists the live suites, their requirements and the
  cases each one covers.
- [Continuous integration](ci.md) explains the CI target and variant
  matrix, platform requirements and how to run the same builds locally.
- [Versioning and releasing](releasing.md) covers the version source of
  truth, compatibility rules for configuration, storage and the C ABI, and
  the release procedure.

## Operating the tracker

1. [Getting started](getting-started.md) — install, initialize, configure TLS,
   start the tracker, open the management WebUI, and exercise common public
   and private tracker workflows.
2. [Administrator guide](administrator-guide.md) — production configuration,
   security, lifecycle, backups, monitoring, remote management, capacity, and
   troubleshooting.
3. [Local networks](local-networks.md) — a tracker for a company or home
   network: finding it by name over IPv6, nearby peers, settings and what
   clients support.
4. [User-facing features](user-features.md) — everything a BitTorrent client
   user can use or observe.
5. [Administrator-facing features](administrator-features.md) — management
   API routes, account controls and policy features.

## Terminology

- **Tracker user** means a person or account using a BitTorrent client.
- **Administrator** means an authenticated operator of ZOpenTracker.
- **Public torrent** means no tracker passkey is required.
- **Private torrent** means the torrent is registered in ZOpenTracker and the
  announce or scrape request must carry a valid user passkey.
- **Denied torrent** means ZOpenTracker refuses tracker access for that hash.

The public tracker serves BitTorrent clients. Operators use the
browser console at `/admin/` on a management listener or call the
authenticated `/admin/v1/` API directly. The console has no public signup,
torrent hosting or public statistics pages.
