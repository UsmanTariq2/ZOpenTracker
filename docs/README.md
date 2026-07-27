# ZOpenTracker user documentation

These guides describe the current ZOpenTracker 0.2 runtime and CLI.
They are intended for operators and tracker users, rather than developers
working on the source code.

## Guides

1. [Getting started](getting-started.md) — install, initialize, configure TLS,
   start the tracker, connect the management CLI, and exercise common public
   and private tracker workflows.
2. [Administrator guide](administrator-guide.md) — production configuration,
   security, lifecycle, backups, monitoring, remote management, capacity, and
   troubleshooting.
3. [User-facing features](user-features.md) — everything a BitTorrent client
   user can use or observe.
4. [Administrator-facing features](administrator-features.md) — complete
   management and policy feature reference, including the CLI command surface.

## Terminology

- **Tracker user** means a person or account using a BitTorrent client.
- **Administrator** means an authenticated operator of ZOpenTracker.
- **Public torrent** means no tracker passkey is required.
- **Private torrent** means the torrent is registered in ZOpenTracker and the
  announce or scrape request must carry a valid user passkey.
- **Denied torrent** means ZOpenTracker refuses tracker access for that hash.
- **Management profile** means a local CLI file containing an administration
  endpoint, administrator token, and optional certificate-authority path.

ZOpenTracker has no tracker website, user signup page, or public statistics
page. Tracker traffic uses the announce/scrape protocols; administration uses
the authenticated CLI and `/admin/v1/*` management API.
