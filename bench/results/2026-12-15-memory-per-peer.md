# Memory per peer and UDP renewals at 1 million peers

Measured on 2026-12-15 at commit 1b2daf5. One population size only.

- **Host:** AMD Ryzen 7 9700X (8 cores, 16 threads), 30 GiB RAM, Fedora 45,
  Linux 7.3.8, Zig 0.17.1. A desktop session was open.
- **Tracker:** `zig build release-fast` (OpenSSL, HTTP/3), default limits and
  1,024 shards, `auto_register_public` on, rate limits off, 8 UDP workers,
  pinned to CPUs 0–7.
- **Clients:** 8 `zopentracker-loadgen` processes (`zig build install-loadgen`)
  over IPv6 loopback.

## Memory

Four fills, each with `--swarms S --peers P` and S × P announces, give a few
large swarms and many small ones. They overlap, so the totals are lower than
the sum.

| Swarms (S) | Peers in each (P) |
| ---: | ---: |
| 100,297 | 4 |
| 5,011 | 80 |
| 101 | 1,700 |
| 3 | 25,000 |

| | |
| --- | ---: |
| Swarms / peers reported by `/admin/v1/status` | 100,297 / 1,015,544 |
| Resident memory before the fill | 18,341,888 bytes |
| Resident memory after the fill | 331,767,808 bytes |
| **Per peer, whole process** | **326.7 bytes** |
| Per peer, without the idle process | 308.6 bytes |

Later runs of the same commit gave 320 to 333 bytes without the idle process, depending
on the order of the fills ([comparison](2026-12-24-published-build.md#memory)).

Resident memory did not change during the renewals below. Every peer had one
address. Peers with more than one address, and swarms with one or two peers,
need more memory per peer.

## UDP renewals of that population

Clients on CPUs 8–15 (SMT siblings of the server cores), 1,000,000 announces
per client, `--window 16 --sockets 128`, five runs. Figures are summed
announces per second.

| Peers requested | Minimum | Median | Maximum |
| ---: | ---: | ---: | ---: |
| 50 (load generator changed locally) | 1,544,840 | 1,565,806 | 1,573,205 |
| 0 (load generator as committed) | 1,763,547 | 1,780,327 | 1,785,603 |

**The replies contained no peer addresses in either case.** The tracker does
not hand out loopback addresses, which a direct check confirmed: the reply is
20 bytes even when other peers are present and 50 are requested. The first row
includes the search for peers but not the cost of a full reply.
