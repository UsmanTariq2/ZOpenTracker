# ZOpenTracker documentation

Use the operator guides to run a standalone service. For a host application,
start with the embedding guide. For browser integrations, start with the
management API and its listener requirements.

## Architecture and development

- [Architecture](architecture.md) describes ownership, concurrency and
  runtime boundaries.
- [Implementation guide](implementation.md) maps those decisions to code
  and verification steps.
- [Core review](core-review.md) covers the original performance goals,
  data structures, measured behavior and optimization priorities.
- [Core implementation](core-implementation.md) explains the swarm mutation
  sequence, sampling, quota boundaries and test strategy.
- [Embedding](embedding.md) explains the Zig module, lifetime, host
  responsibilities and examples.
- [Web administration and management API](web-api.md) covers the browser
  console, HTTP contract, paging, route ownership, tests and extension plan.

## Operating the tracker

1. [Getting started](getting-started.md) — install, initialize, configure TLS,
   start the tracker, connect the management CLI, and exercise common public
   and private tracker workflows.
2. [Administrator guide](administrator-guide.md) — production configuration,
   security, lifecycle, backups, monitoring, remote management, capacity, and
   troubleshooting.
3. [User-facing features](user-features.md) — everything a BitTorrent client
   user can use or observe.
4. [Administrator-facing features](administrator-features.md) — management
   commands, account controls and policy features.

## Terminology

- **Tracker user** means a person or account using a BitTorrent client.
- **Administrator** means an authenticated operator of ZOpenTracker.
- **Public torrent** means no tracker passkey is required.
- **Private torrent** means the torrent is registered in ZOpenTracker and the
  announce or scrape request must carry a valid user passkey.
- **Denied torrent** means ZOpenTracker refuses tracker access for that hash.
- **Management profile** means a local CLI file containing an administration
  endpoint, administrator token, and optional certificate-authority path.

The public tracker serves BitTorrent clients. Operators use the CLI or
the browser console at `/admin/` on a management listener. Both clients
use the authenticated `/admin/v1/` API. The console has no public signup,
torrent hosting or public statistics pages.
