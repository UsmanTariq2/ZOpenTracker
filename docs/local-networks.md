# Local networks

How ZOpenTracker behaves on a company or home network, why it works that way,
and how to set it up. IPv6 comes first: everything here works on a network with
no IPv4 at all.

- [Set it up](#set-it-up)
- [Settings](#settings)
- [What clients really support](#what-clients-really-support)
- [IPv6 facts that shaped the design](#ipv6-facts-that-shaped-the-design)
- [Design](#design)
- [Left out, and why](#left-out-and-why)
- [What was tested](#what-was-tested)

## Set it up

### One network, no DNS server

On the machine that will run the tracker, in an empty directory:

```sh
mkdir tracker && cd tracker
ZOPENTRACKER_SETUP=lan /path/to/zopentracker
```

On Windows, in PowerShell: `$env:ZOPENTRACKER_SETUP = "lan"`, then start
`zopentracker.exe`.

`ZOPENTRACKER_SETUP=lan` only matters on the very first start, when
`tracker-data/` is created. It writes this configuration instead of the
loopback-only one:

| Setting | Value | Why |
| --- | --- | --- |
| `network` | `dual_stack` on `::`, port 6969 for TCP and UDP | Every address of the machine, IPv4 too if there is any |
| `tracker_tcp.transport` | `plaintext` | Clients refuse self-signed certificates ([HTTPS](#https-with-local-names)) |
| `tracker.auto_register_public` | `true` | Any torrent works without registering it first |
| `tracker.announce_interval_seconds` / `peer_timeout_seconds` | `300` / `900` | New machines find each other within five minutes |
| `rate_limits` | 2,000 requests per second, burst 10,000 | The limit counts each IPv6 /64 as one client, and on a LAN that is everybody |
| `local_network` | `enabled`, `restrict` and `mdns` on | See [Settings](#settings) |
| `admin` | `[::1]:9090` | The console stays on this machine |

Below the overview, the start then lists the URLs to put in torrents, best
first. With the name, that takes about a second:

```text
22 Dec 14:03:08  Info     Announce URLs for other computers:
                            http://zopentracker.local:6969/announce
                            udp://zopentracker.local:6969/announce
                            http://[fd12:3456:789a:1::10]:6969/announce
                            udp://[fd12:3456:789a:1::10]:6969/announce
```

The console's dashboard and `GET /admin/v1/status` (`announce_urls`) show the
same list. Allow TCP and UDP 6969 in the firewall, and UDP 5353 for the name.

**Put two trackers in each torrent:** the name first, the unique local address
(`fd..`) second. A client that cannot resolve the name, or resolves it in a way
it cannot use ([below](#mdns-depends-on-the-operating-system)), then uses the
address. Both entries reach the same tracker, so peers are not split.

A network with only link-local addresses (`fe80::`) cannot work: BitTorrent
cannot hand those to other peers. Let the router announce a unique local prefix
(on most routers an "IPv6 ULA" setting), or run `radvd` on one machine.

### A company network

- Give the tracker a DNS name in the company DNS. mDNS stops at the first
  router, and Windows domain networks often block it.
- Use HTTPS with a certificate from the company's authority, or keep plain HTTP
  for public torrents only.
- Set `local_network.sites` when one site uses several prefixes, for example
  two ULA /48s or a ULA and a GUA prefix. Peers then prefer each other across
  those prefixes, and unique local addresses are shown across them.
- With `restrict`, requests from global addresses outside every known site are
  ignored. Turn it off for a tracker that also serves the internet.

An existing installation keeps its configuration. Add the `local_network`
block by hand (with the tracker stopped) and change `network`,
`tracker_tcp` and `rate_limits` as in the table above if needed.

## Settings

All optional. Without a `local_network` block nothing changes, and nothing is
sent to a multicast address.

| Field | Default | Meaning |
| --- | --- | --- |
| `enabled` | `false` | Prefer nearby peers, use the sites below and the machine's own networks, list the announce URLs |
| `sites` | `[]` | Up to 16 sites, 64 prefixes in all. Each site is a list of prefixes that reach each other, for example `[["fd12:3456:789a::/48", "2001:db8:1::/48"]]`. IPv4 prefixes are allowed. Sites must not overlap |
| `restrict` | `false` | Ignore requests from global addresses that are in no known site. Unique local, private IPv4, link-local and loopback addresses are always let in |
| `mdns` | `false` | Answer for `<mdns_name>.local` on the local links (Linux only) |
| `mdns_name` | `"zopentracker"` | 1 to 32 lower-case letters, digits and hyphens. If the name is taken, `-2`, `-3` and so on are added. Ten minutes after the last conflict, and every ten minutes from then on, the tracker asks whether the configured name is free and takes it back |
| `interfaces` | `[]` | Use only these interfaces, by name: `eth0` on Linux, the name Windows shows (such as `Ethernet`) on Windows. Empty means every interface that is up and can multicast, except loopback, point-to-point links and tunnels such as VPNs. The log names an interface that does not exist |

`restrict` and `mdns` need `enabled`. The other settings do nothing without it,
and the log says so at the start. The machine's own networks are read every
2 seconds; a new prefix from the router is used within that time.

On a machine that also runs containers or virtual machines, set `interfaces`
to the real network, such as `["eth0"]`. Otherwise addresses of virtual
bridges (`172.17.0.1`) can appear among the announce URLs.

`zopentracker_local_network_refused_total` counts requests that `restrict`
ignored. The log names the first refused address once a minute.
`restrict` looks at the source of each packet. Behind a proxy or address
translation (Docker's published ports, a port forward that rewrites sources)
every request looks local, so keep a firewall in front there.

## What clients really support

"Tested" means qBittorrent 5.2.4 with libtorrent 2.0.16, run in isolated
network namespaces in December 2026. Transmission was read, not run.

| Mechanism | Who uses it | Use it? |
| --- | --- | --- |
| Announce URL in the torrent | Every client | **Yes. This is the only way a client learns about a tracker.** The job is to make that URL short, stable and reachable |
| Company DNS name (`tracker.corp.example`) | Every client | **Yes, best for companies.** Works across subnets |
| mDNS name (`zopentracker.local`) | Every client whose operating system resolves `.local` ([details](#mdns-depends-on-the-operating-system)) | Yes, for one link without DNS |
| DNS-SD browsing for trackers (RFC 6763) | **No BitTorrent client.** Only people and scripts, with `avahi-browse` or `dns-sd` | Published because it costs a few records. Do not expect clients to use it |
| [BEP 22](https://www.bittorrent.org/beps/bep_0022.html), tracker from DNS SRV | µTorrent, behind the `isp.bep22` option. Status: Deferred. Needs reverse DNS of the *public* address | No |
| [BEP 26](https://www.bittorrent.org/beps/bep_0026.html), peers over DNS-SD | Deferred. It covers peers, and defines no tracker service | No |
| [BEP 14](https://www.bittorrent.org/beps/bep_0014.html), local peer discovery by multicast | libtorrent and Transmission, between clients | Leave it to the clients ([why](#left-out-and-why)) |

### How clients announce over IPv6

[BEP 7](https://www.bittorrent.org/beps/bep_0007.html) asks for one announce
from each local address. The tracker takes the peer address from the packet, so
**the source address the client used decides who can reach it**. The old
`&ipv6=` parameter is discouraged and is ignored here, because anyone could use
it to point peers at a victim.

| Client | Behaviour |
| --- | --- |
| libtorrent (tested) | One announce from **every** address: ULA, GUA, temporary and IPv4, with one key and peer ID. A host with two ULAs and two GUAs sends four IPv6 announces. Source and destination need not match: it announced from a ULA to the tracker's GUA and the other way round |
| libtorrent, UDP | [Drops a reply](https://github.com/arvidn/libtorrent/blob/RC_2_0/src/udp_tracker_connection.cpp) whose source is not the address it asked |
| Transmission 4 | One [HTTP](https://github.com/transmission/transmission/blob/main/libtransmission/announcer-http.cc) and one [UDP](https://github.com/transmission/transmission/blob/main/libtransmission/announcer-udp.cc) announce per family, to the first address the resolver returns. The system picks the source address |

Replies: [BEP 15](https://www.bittorrent.org/beps/bep_0015.html) gives an IPv6
requester 18-byte IPv6 peers and nothing else. [BEP 23](https://www.bittorrent.org/beps/bep_0023.html)
and BEP 7 carry the same 18 bytes in `peers6`. Neither format has room for an
interface, so **a link-local address can never be a usable peer**.
[BEP 24](https://www.bittorrent.org/beps/bep_0024.html) (external address) and
[BEP 32](https://www.bittorrent.org/beps/bep_0032.html) (IPv6 DHT) do not help
on a local network.

### mDNS depends on the operating system

| System | `.local` over IPv6 only |
| --- | --- |
| macOS, iOS | Built in (Bonjour) |
| Windows 10 1703 and later | [Built in](https://techcommunity.microsoft.com/blog/networkingblog/mdns-in-the-enterprise/3275777); Microsoft recommends blocking it on domain networks, so expect that in companies |
| Linux with `mdns4_minimal` in `/etc/nsswitch.conf` (the common default, including Fedora) | **Fails.** That module [only returns IPv4](https://github.com/avahi/nss-mdns). See below |
| Linux with systemd-resolved | Works once mDNS is on [globally and for the link](https://www.freedesktop.org/software/systemd/man/latest/resolved.conf.html). Tested: 2 ms |
| Windows tracker host | No responder in the tracker ([why](#left-out-and-why)). Where mDNS is allowed, Windows answers for its own computer name, so clients can use `<computer name>.local` |

On Linux with avahi, use this line in `/etc/nsswitch.conf`:

```text
hosts: files mdns6_minimal mdns4_minimal [NOTFOUND=return] resolve dns myhostname
```

`mdns_minimal` alone also works, but on a network without IPv4 every lookup
then waits 5 seconds for an IPv4 answer that never comes; avahi ignores the
tracker's "no IPv4" reply. With the line above a lookup takes 10 ms.

**libtorrent does not announce to a name resolved by nss-mdns 0.15.1** (the
version in Fedora 45 and others). That version returns unique local and
global addresses with an interface number attached, and libtorrent's
[`can_route`](https://github.com/arvidn/libtorrent/blob/RC_2_0/src/session_impl.cpp)
then finds no socket that may send there. qBittorrent shows no error and finds
no peers. nss-mdns has fixed this in its source
([`append_address_to_userdata`](https://github.com/avahi/nss-mdns/blob/master/src/util.c)
keeps the interface only for link-local addresses), not yet in a release.
systemd-resolved does not have the problem. Until then, put the numeric address
in the torrent as a second tracker.

mDNS stops at the router (`ff02::fb` is link scope). Larger networks need a
normal DNS record.

### HTTPS with local names

Clients check certificates. libtorrent and Transmission refuse a self-signed
one unless the user turns checking off
([`TR_CURL_SSL_NO_VERIFY`](https://github.com/transmission/transmission/blob/main/libtransmission/web.cc)
in Transmission). No public authority issues certificates for `.local`, a ULA or
an address you cannot prove you own. So there are two practical choices:

- **Plain HTTP and UDP** inside the network. This is the local setup's default.
  Torrent names and passkeys are readable by someone who can capture traffic.
- **A company name with a certificate** from the company's own authority, or
  from a public one by DNS validation. Use this for private torrents.

## IPv6 facts that shaped the design

| Fact | Consequence |
| --- | --- |
| A ULA site is a /48 ([RFC 4193](https://www.rfc-editor.org/rfc/rfc4193)). Merged companies have several that only share routes by configuration | The same /48 is one site by default. Anything else must be configured |
| ULA ranks **below** IPv4 and GUA in the default policy ([RFC 6724](https://www.rfc-editor.org/rfc/rfc6724)): `::/0` 40, IPv4 35, `fc00::/7` 3 | With both address types in DNS, single-announce clients arrive from their GUA. Peers known by ULA must still be visible to them |
| Temporary addresses are replaced about daily ([RFC 8981](https://www.rfc-editor.org/rfc/rfc8981)) and are preferred as source | The tracker never advertises its own temporary addresses. Peers' old ones expire normally |
| A host with several addresses answers from whichever the system prefers | UDP replies must name their source address |
| Link-local addresses need an interface ([RFC 4007](https://www.rfc-editor.org/rfc/rfc4007)) | Never advertised, never handed out. A client that reaches the tracker over one still gets peers but stays invisible to others |
| An IPv6 network has no NAT in front of it | A tracker on a LAN may be reachable from the internet. The local setup refuses other networks |

Preferring nearby peers is well studied. *Biased neighbour selection*
([Bindal et al., 2006](https://crypto.stanford.edu/~cao/biased-bt.html)) keeps
near-optimal speed as long as each client has most, **but not all**, of its
neighbours nearby.

## Design

Everything below is off until `local_network.enabled` is `true`, except two
corrections that apply to every installation: the UDP reply source, and which
addresses are kept for a client that has many.

1. **Reply from the address the client asked** (Linux). With a wildcard bind,
   UDP replies carry `IPV6_PKTINFO` while the machine has more than one address
   of a family, not counting loopback and link-local ones. The tracker checks
   that every second; with a single address it adds nothing. Measured before
   the change: a client asking `fd11:1:1::1` on a host that also had
   `fd11:1:1::6969` got its answer from the wrong one, which libtorrent drops.
   IPv4 had the same fault. An address that is routed to the machine but set on
   none of its interfaces is not counted; add it to `lo`.
2. **Keep one address of each kind.** A session keeps two IPv6 addresses. With
   four announces, both could be ULAs and the GUA was lost. A new kind of
   address now replaces a duplicate kind, and a usable one replaces a
   link-local one.
3. **Sites.** A site is a set of prefixes that can reach each other. Peers with
   a ULA are shown to requesters in the same /48 (as before) or the same site.
   Sites come from `local_network.sites` and from the tracker's own interfaces:
   the prefixes on one interface form one site. Two interfaces are never joined
   automatically, because one may face the internet.
4. **Nearby peers first.** Up to half the reply is from the requester's link (same
   /64, or another prefix of that link), up to three quarters from link and
   site together, and a quarter from elsewhere. Empty shares are filled with
   whatever is available, nearest first. For a client with several addresses,
   the nearest one is returned. The search looks at no more than 1,024 random
   sessions once it has enough peers, and examines no more than 4,096 in any
   case. So a reply can be shorter than possible in a swarm of more than 4,096
   clients in which fewer than about 1 in 80 can be used, for example because
   the others have unique local addresses of another site. Each reply searches
   another part of the swarm. It adds no memory per peer.
5. **Restrict to the network.** With `restrict`, the tracker ignores global
   addresses that belong to no known site.
6. **A name on the link.** With `mdns`, a small built-in responder answers for
   `zopentracker.local` over IPv6. It shares port 5353 with avahi or
   systemd-resolved, checks that the name is free, picks `zopentracker-2` if it
   is not, and withdraws the name on shutdown. It answers only packets sent to
   `ff02::fb`, sends unicast answers only to sources on its own links and at
   most 50 a second, handles at most 500 packets a second, and keeps no state
   per sender. Another responder on the same machine may use the same name for
   the machine's own addresses. It also publishes DNS-SD
   records (`_bittorrent-tracker._tcp` and `._udp`) for people and scripts.
   A fuzz test feeds it 60,000 damaged packets.
7. **Say what to use.** The start-up log, `GET /admin/v1/status` and the console
   list the announce URLs other machines can use.

The code is in [`core/locality.zig`](../src/core/locality.zig) (sites and
distance), [`runtime/local_network.zig`](../src/runtime/local_network.zig)
(detection, URLs), [`runtime/interfaces.zig`](../src/runtime/interfaces.zig) and
[`runtime/mdns.zig`](../src/runtime/mdns.zig).

## Left out, and why

- **Local peer discovery (BEP 14) in the tracker.** A receiver takes the peer's
  address from the packet source, so a tracker cannot announce anyone but
  itself. Listening would let anyone on the link feed it info hashes, and
  private torrents must not use it at all.
- **BEP 22 and unicast DNS-SD support.** No code is needed on the tracker; they
  are DNS records. No current client would look.
- **mDNS over IPv4.** An IPv6 responder covers the target networks. In
  dual-stack mode its answers include the IPv4 address.
- **Link-local peers.** The wire format cannot express them.
- **mDNS on Windows.** Windows has its own responder on port 5353, and the
  Zig standard library cannot wait for packets there with a timeout. Windows
  answers for the computer's own name where mDNS is allowed.
- **UDP reply addresses on Windows.** Not built, because it cannot be tested
  here. On a Windows machine with several addresses, use `ipv6_only` mode with
  `network.bind` set to the address in the announce URL.
- **HTTP/3 on several addresses.** The QUIC library chooses the reply address
  itself. No BitTorrent client uses HTTP/3, and browsers fall back to TCP.
- **An index of nearby peers.** It would cost memory for each peer. The bounded
  search finds every nearby peer in swarms of up to 1,024 clients and a fair
  share in larger ones.

## What was tested

All in unprivileged Linux network namespaces (`unshare`, veth pairs, a bridge,
a router namespace) with no IPv4 unless stated. Nothing reached the real
network.

`zig build integration` runs the repeatable part,
[`tests/local_network.zig`](../tests/local_network.zig). It skips without
`unshare` or `ip`. For each layout it starts the tracker, resolves its name with
an mDNS query, announces from several clients and checks the peers:

| Layout | Checked |
| --- | --- |
| ULA only | Name found; two clients get each other |
| GUA only | Same |
| ULA and GUA on one link | A client with both addresses and a ULA-only client are both shown to a GUA-only client |
| Two /64s behind a router | The name does not cross the router; the two links get each other; another ULA /48 and an outside GUA get no ULA peers until `sites` joins the /48; with `restrict` the outsider is refused over UDP and TCP and logged |
| A host with two ULAs, two GUAs and two IPv4 addresses, on the blocking, mmsg and io_uring backends | Every UDP reply comes from the address asked; IPv4 URLs are listed |
| `local_network` left out, on the same three backends | A tracker with one address gains two more and loses them again: from 1.5 seconds after each change, every reply comes from the address asked |
| Prefix change | The name moves to the new address within 4 seconds; the new prefix is let in |
| Two trackers on one link; stop | The second takes `zopentracker-2`; its name is gone after it stops |
| `local_network` left out | No answer to mDNS queries, no multicast group joined, no URL list |

By hand, with real software:

| Test | Result |
| --- | --- |
| qBittorrent 5.2.4, 300 MB private torrent, DHT, LSD and PeX off: ULA only over UDP, GUA only over HTTP, ULA seeder and GUA leecher, two /64s behind a router | Complete in 3 to 5 seconds each |
| avahi 0.9 and nss-mdns 0.15.1 as client, `mdns6_minimal` | Name resolves; HTTP and UDP announces work. `mdns4_minimal` fails |
| avahi running on the tracker's machine | Both answer; avahi keeps working |
| systemd-resolved 262 as client | Resolves in 2 ms |
| qBittorrent with **only** the `.local` URL, nss-mdns 0.15.1 | **Never announces** ([below](#mdns-depends-on-the-operating-system)). With a second, numeric URL it works |
| HTTP/3 on a host with several addresses | Answers only on the preferred address. Clients fall back to TCP |

Not tested: Windows (the interface reading and the warning when `mdns` is set),
macOS clients, Transmission (read, not run).

Speed, against the version before this feature (alternating runs, `-Doptimize=fast`; another run of the
same build differs by 1 to 2 percent):

| Case | Result |
| --- | --- |
| Peer sampling, feature off | No difference with the same benchmark source |
| UDP announces, bound to `::1` | 1 percent slower, within noise |
| UDP announces, bound to `::`, one address per family | 1 percent slower, within noise |
| UDP announces, bound to `::`, several addresses | IPv6 no measurable difference, IPv4 about 4 percent slower. In isolation, naming the address costs the kernel about 60 ns for each packet |
| Memory per peer | Unchanged |

With the feature on, one sample of 50 peers takes about 0.4 µs in a swarm of
32, 0.6 to 0.9 µs when all peers share the link, and 9 to 14 µs in swarms of
1,000 to 65,536 where only one peer in 100 is nearby (the search stops after
1,024 sessions).
