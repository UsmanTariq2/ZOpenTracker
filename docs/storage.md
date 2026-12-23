# Storage

ZOpenTracker keeps all durable control-plane and accounting state in
[libmdbx](https://sourcecraft.dev/dqdkfa/libmdbx) 0.14.4. libmdbx is an
embedded, memory-mapped, copy-on-write B+tree with MVCC. It replaced SQLite
3.55 in December 2026. This page covers why it was chosen, the on-disk layout,
the invariants the Zig code enforces, recovery and migration, and how the
vendored source is pinned.

**Upgrading from SQLite.** Before 1.0 there is no import path. Stores written
by the SQLite builds (`zopentracker.db` with `-wal`/`-shm` files) are not
readable by this build. Move the old `tracker-data/` away, start the tracker to
create a new one, then recreate administrators, users and policy through the management API. The
tracker checks for the SQLite header before libmdbx opens the file and
refuses it with `LegacySqliteDatabase`. The file is not modified and no lock
file is created next to it.

## Decision

The store needs:

- one writer (the accounting pipeline and management mutations share it) and
  many concurrent readers (snapshot builds, list endpoints);
- crash-safe, atomic multi-row transactions with no recovery step at startup;
- consistent online backups;
- a small, portable C footprint (Linux glibc and musl, Windows, aarch64)
  with no runtime services, threads or background compaction;
- a permissive licence and a source tree that can be pinned and verified
  offline.

SQL was not a requirement. Every query in the old code was a fixed, known
access path, so a typed key/value layer in Zig with explicit indexes replaces
the schema, triggers and planner.

| Engine (version) | Model | Concurrency | Footprint in tracker | Licence | Verdict |
| --- | --- | --- | ---: | --- | --- |
| **libmdbx 0.14.4** | mmap CoW B+tree, MVCC | 1 writer, wait-free readers, multi-process | ~358 KB `.text` (`-Os`, x86_64) | Apache-2.0 | **Chosen** |
| SQLite 3.55.0 (previous) | B-tree + WAL, SQL | 1 writer, WAL readers | ~700 KB (36% of the binary) | Public domain | Replaced: size, SQL layer unused beyond fixed queries, busy-timeout tuning |
| LMDB 1.0.x | mmap CoW B+tree | 1 writer, readers | ~100 KB | OpenLDAP | 1.0 breaks the 0.9 file format; open downstream breakage ([FreeBSD 296530](https://bugs.freebsd.org/bugzilla/show_bug.cgi?id=296530), [Postfix/FreeBSD 296531](https://bugs.freebsd.org/bugzilla/show_bug.cgi?id=296531)); no auto-growing geometry, no online compacting copy with checks |
| Turso v0.8.4 / libSQL | SQLite-compatible rewrite in Rust | MVCC experimental | ~+10.7 MB (Rust static lib) | MIT | Passed 197/200 of our SQL tests, but MVCC is not production-ready and the size is 15x SQLite |
| RocksDB v11.14.0 | LSM | Many writers, background compaction | several MB, C++ runtime | Apache-2.0 / GPLv2 | Background threads and compaction tuning are wrong for a small control store |
| LevelDB 1.23 | LSM | 1 process | ~300 KB, C++ | BSD-3 | Unmaintained feature-wise; C++ runtime; compaction threads |
| TidesDB v10.2.2 | LSM in C | Multi-writer | ~200 KB | MPL-2.0 | Young format, frequent major versions |
| WiredTiger | B-tree/LSM | Many | large | GPL-2/3 | Licence |
| DuckDB v2.0.1 | Columnar OLAP | Single writer | ~20 MB+ | MIT | Analytical engine; wrong workload |
| SurrealDB v4.0.2 | Multi-model server | n/a | very large | BSL 1.1 | Licence and size |
| redb 5.0.1, fjall 3.1.13, sled 0.34.7 | Rust B-tree / LSM / Bw-tree | — | Rust toolchain | MIT/Apache | Would add a Rust toolchain to a Zig build; sled is effectively unmaintained |
| TigerBeetle | Financial ledger DB (Zig) | Replicated cluster | separate service | Apache-2.0 | Service, fixed schema; not embeddable as a library |
| ObjectBox | Object store | — | closed core | proprietary core | Licence |

Sources: project release pages and changelogs for each version listed,
the libmdbx [README](https://sourcecraft.dev/dqdkfa/libmdbx) and
[API docs](https://libmdbx.dqdkfa.ru), the
[SQLite file format](https://sqlite.org/fileformat2.html) and
[WAL](https://sqlite.org/wal.html) documents, the
[LMDB 1.0 announcement](https://www.openldap.org/lists/openldap-announce/),
and the FreeBSD bug tracker entries linked above. Footprint figures for
libmdbx and SQLite were measured in this repository (see
[Binary size](binary-size.md)); Turso was measured by building it against our
test suite.

### Wider survey (2025–2026)

- **Zig-native engines.** Several hobby and research B-tree and LSM stores
  are written in Zig. None had a stable on-disk format, crash-recovery
  testing or a Windows port when this was evaluated, so all were rejected as
  experimental. "Nemo" could not be identified as a published engine.
- **FrankenSQLite, PowDB and similar SQLite rewrites** are early-stage; none
  offered a stable release with crash-consistency testing.
- **Log-structured and io_uring designs.** An append-only log with an
  in-memory index (Bitcask style) would fit the accounting ledger but needs
  compaction and a startup index rebuild. io_uring-based engines are
  Linux-only; the tracker also runs on Windows.
- **libSQL** (the Turso fork of SQLite) keeps SQLite's size and adds
  replication features the tracker does not use.

### Why libmdbx

- No recovery step: the file is always a consistent B-tree. A crash loses at
  most uncommitted transactions; durable commits survive power loss.
- Readers never block the writer and never block each other. List endpoints
  and snapshot builds run against an MVCC snapshot.
- Geometry grows and shrinks automatically within bounds, so no
  administrator sizing is needed.
- `mdbx_env_copy` gives a consistent, compacted online backup.
- A single amalgamated C file with no threads or global constructors. It
  builds unmodified with `zig cc` for every target the tracker ships.
- It saved 348–406 KB per binary, and the accounting pipeline was about 4.7x
  faster than with SQLite in the best case (numbers below).

Trade-offs accepted:

- One writer. Writes from the management API and the accounting pipeline
  serialise. Both use a bounded wait (see "Writer contention").
- The data file is pre-allocated in 16 MiB growth steps, so a small store
  occupies more disk than SQLite did.
- The upstream author distributes primary sources outside GitHub only
  (see "Supply chain").

## Measurements

Binary size, stripped, `-Doptimize=small -Dtls-backend=mbedtls
-Dhttp3=false`, same tree before and after:

| Target | SQLite | libmdbx | Saved |
| --- | ---: | ---: | ---: |
| x86_64-linux | 1,842,472 | 1,494,312 | 348,160 (18.9%) |
| aarch64-linux | 1,730,096 | 1,323,840 | 406,256 (23.5%) |
| x86_64-windows | 2,241,024 | 1,854,464 | 386,560 (17.2%) |

Accounting throughput, `zig build bench-accounting` (ReleaseFast). Every session
announces once per commit, so no two announces share a write, and every commit is
synced. Ryzen 7 9700X, WD Blue SN5000 NVMe drive, btrfs with zstd compression,
2026-12-22 and 23. Other work used the drive at the same time. Where there is a
range, it is the lowest and highest of several runs:

| Workload | 0.3.1, announces/s | Now, announces/s |
| --- | ---: | ---: |
| 100,000 sessions, 5,000 users, 10,000 torrents | 9,100 – 10,300 | 309,000 – 338,000 |
| The same with a bonus policy on | 7,300 – 10,100 | 256,000 – 262,000 |
| 500,000 sessions, 25,000 users, 50,000 torrents | 4,000 – 4,800 | 298,000 |
| 2,000,000 sessions | Not measured | 78,000 |

- These are upper limits. With 2 million sessions and one announce every 30 minutes,
  a tracker gets 1,111 announces per second.
- The benchmark covers the queue, reducer, database writes and the final drain.
  It excludes networking and TLS.

**Memory.** Sessions that announce every 30 minutes, for 40 seconds, with the
memory of the process limited (Linux cgroup, no swap) once all sessions exist. The
last column is the median time of a commit, as the upper bound of its bucket:

| Sessions | Announces/s | Limit | File | Result | Commit |
| ---: | ---: | ---: | ---: | --- | ---: |
| 1,000,000 | 556 | None | 687 MB | Keeps up | 0.26 s |
| 1,000,000 | 556 | 800 MB | 687 MB | Keeps up | 0.26 s |
| 1,000,000 | 556 | 400 MB | 687 MB | Keeps up | 0.26 s |
| 1,000,000 | 556 | 250 MB | 687 MB | Killed by the system | |
| 1,000,000 | 2,800 | 400 MB | 687 MB | Killed by the system | |
| 2,000,000 | 1,111 | None | 1,526 MB | Keeps up | 0.52 s |
| 2,000,000 | 1,111 | 600 MB | 1,526 MB | Keeps up | 2.1 s |

The process itself held about 300 MB here, from filling the database at full speed.
The rest of the limit is what remains for the file. The peer store is not part of
this test. The [administrator guide](administrator-guide.md#14-performance-and-capacity)
turns these numbers into a rule.

**Read-ahead** is left to libmdbx, which turns it off when the file is larger
than the free memory. libmdbx does not see the memory limit of a container, so
there it can stay on although the file does not fit.

## Layout

One file, `zopentracker.db` in the data directory, opened with
`MDBX_NOSUBDIR`. libmdbx keeps its reader table in `zopentracker.db-lck`
next to it. The lock file holds no data and is recreated if deleted while no
process has the store open.

Environment flags: `MDBX_NOSUBDIR | MDBX_NOSTICKYTHREADS | MDBX_LIFORECLAIM`.
Commits are durable (`fsync`) by default. Geometry: growth step 16 MiB, shrink
threshold 64 MiB, 256 reader slots.

**Size limit.** `data.maximum_size_gib` sets the upper bound of the file, 1,024
GiB by default. It reserves address space, not memory or disk. The tracker
applies it to an existing file at every start, so a file made by 0.3.1, which
stopped at 64 GiB, can grow further. The bound is stored in the file, and
commands such as `database migrate` leave it alone. If the system cannot map
that much, the tracker tries half, a quarter and so on, down to 64 GiB.

Everything lives in the unnamed main map. Keys start with a two-byte,
big-endian space id:

| Key | Value |
| --- | --- |
| `00 00 'm'` | Magic bytes identifying a ZOpenTracker store |
| `00 00 'v'` | Format version, u32 little-endian (currently 2) |
| `00 00 'u'` | What the upgrade made this file from, and whether it is complete |
| `00 00 'c'` | Creation time, i64 little-endian |
| `00 00 'b'` | Number of the last accounting batch |
| `space ++ 00 ++ pk` | A row |
| `space ++ (i+1) ++ index fields [++ pk]` | Secondary index `i`; the value is the encoded primary key |
| `00 32 00 ++ user ++ torrent ++ tag ++ rest of pk` | A row of the tables that share space 50, see below |
| `00 00 's' ++ space` | Auto-id sequence for the table |

Space ids are fixed in [`src/storage/model.zig`](../src/storage/model.zig).
There are 38 tables, for example users (4), credentials (5), torrents (8),
audit (26) and idempotency results (27).

**What a user has on a torrent is stored side by side**, so an announce changes
one or two pages of 4 KiB instead of about ten. Three tables share space 50:

| Tag | Table | One row is |
| ---: | --- | --- |
| 1 | `UserTorrentTotals` | The totals, the current seeding intervals and the bonus progress of a user on a torrent |
| 2 | `Clients` | One client, by its peer fingerprint: its session number and its nine newest announce keys, each with the counters it last reported |
| 3 | `Snatches` | One finished download and its seeding obligation |

Session and snatch numbers are part of the API. A small index finds a row by its
number and is written once per row.

**Key encoding** ([`codec.zig`](../src/storage/codec.zig)) preserves order:

- signed integers are big-endian with the sign bit flipped;
- byte strings escape `00` as `00 FF` and end with `00 00`;
- fixed `[N]u8` arrays (info hashes, digests) are written raw;
- optionals are `00` for null or `01` followed by the value;
- enums use their integer tag;
- the accounting tables (spaces 50 to 52) use short numbers instead: a length,
  then only the bytes that are needed, which sort the same way.

**Records** are a format byte followed by the fields in declaration order. Numbers
take one to ten bytes, depending on their size. Record format 1, with numbers of
fixed width, is still read. A record that ends early takes the declared defaults for
the missing trailing fields, so appending a field with a default needs no
migration.

## Invariants

SQLite enforced these with constraints and triggers. Each is now explicit
Zig in [`table.zig`](../src/storage/table.zig), the model, or the callers,
and covered by tests.

- **Uniqueness.** A unique index key omits the primary key, so a second row
  with the same values collides. All unique keys are checked before
  anything is written, so a failed insert leaves no partial index entries.
  As in SQL, an index value containing null never collides.
- **Partial indexes.** `indexFilter` keeps an index entry only for rows that
  match, for example downloads whose seeding obligation is undecided, or score
  contributions above zero.
- **CHECK constraints.** Each row type's `validate` runs on every insert and
  update (ranges, non-negative counters, all-or-none option groups).
- **Foreign keys** are checked at the insert sites that need them: the
  accounting writer refuses observations for missing torrents with
  `ForeignKeyViolation`.
- **Cascades** are explicit. Users, torrents, groups and administrators are
  disabled rather than deleted, as before, so the old `ON DELETE CASCADE`
  rules had no live path. The hard deletes that do have dependants handle
  them in the same transaction. For example, pruning an anomaly also removes
  its score contribution.
- **Reconciliation.** `reconcileAccounting` compares the totals of every user with
  the sum over the user's torrents, adjustments and bonus entries, and the number
  of completions with the completion records. All of them are sorted by user, so
  it reads the file once, keeps one user in memory, and refuses no announces
  meanwhile. It cannot find an error that is in both numbers.
- **Integrity check.** `Store.integrityCheck` (used by `database check`)
  verifies the format record, that every index entry points at a row whose
  re-encoded index key matches, and that no key belongs to an unknown space.

### What is kept, and for how long

There is no record of each announce.

| Data | Deleted | Why then |
| --- | --- | --- |
| Totals, completions, adjustments, held credits, bonus entries | Never | They are the accounts |
| Clients | 30 days after the last announce, unless the seeding obligation of the client's completion is open or missed | The next announce is credited against this row, and seeding time goes to the completion it names. The key-change check looks back 7 days at most |
| Announce keys of a client | When a tenth key appears, the one seen longest ago | The rules look at the newest key and eight others |
| Current seeding intervals in the totals | When they ended more than twice the announce interval plus grace ago, or belong to an earlier start of the tracker | A new interval is never longer than one announce interval plus grace, so it cannot overlap them |
| Seeding intervals for the bonus | When their points are settled. They exist only while a bonus policy is on | Settling reads them |
| Network addresses | After the retention time of the anomaly policy | The anomaly checks look no further back |

- A client that returns after more than 30 days with the same counters starts from
  the new values, so what it moved in between is not credited. It must have run
  for 30 days without reaching the tracker.
- The accounting writer deletes in short steps.
  `zopentracker_accounting_history_pruned_total` counts the removed rows.
- Automatic bonus points of one user and day share one entry.
- The file does not get smaller unless free space is at its end. New data
  reuses the space. A `zopentracker backup` copy is compact.

Errors keep their old HTTP mapping. Unique, duplicate and check violations
surface as `DatabaseConstraintOrWriteFailed` (409).

## Transactions and concurrency

- `Store.read()` opens an MVCC snapshot. Rows decoded from it live in the
  transaction's arena until `deinit`.
- `Store.write()` takes the single writer slot. Commit is atomic and durable.
  `deinit` without `commit` aborts.
- libmdbx forbids opening the same file twice in one process. A process-wide
  registry shares one environment between every `Store` handle for a path
  (the service, the pipeline and the snapshot builder), with reference
  counting.

### Writer contention

The writer slot is shared across processes as well as threads, so no request
or maintenance path waits for it without a limit:

- Reads (admin authentication, status, lists, snapshot builds) use one read
  transaction and take no lock that a writer holds.
- Management mutations wait at most 1 second, then fail with `DatabaseBusy`,
  which the API returns as `503`. Retry with the same idempotency key.
- The periodic evaluators first check for work in a read transaction. If there
  is any, they wait at most 100 ms and try again on the next tick.

The accounting pipeline waits `accounting.database_busy_timeout_milliseconds`
(default 100 ms) for the slot and tries up to ten times, so about a second by
default. Announces are accepted meanwhile and wait in memory. Only after that does
it count a commit failure and refuse private announces, until a commit succeeds.
The batch stays in memory and is written once the slot is free. The
private-tracking integration test (`zig build integration`) holds the slot from a
second process to prove this.

### Accounting batches

```text
announce workers → 4 shared queues → reducer thread → committer thread → zopentracker.db
```

1. A worker takes a place in a queue before it changes the swarm. If the queue is
   full, the announce is refused and nothing has changed. The user decides the
   queue. All workers share the four queues of `accounting.queue_capacity` places.
2. The reducer thread sorts what it takes by client and sequence, loads the row of a
   client on first use and applies the rules in memory
   ([`reducer.zig`](../src/accounting/reducer.zig)). A record that can never be
   stored is dropped, counted and audited here, without its neighbours.
3. Every 5 seconds (`accounting.commit_interval_milliseconds`, up to 5 minutes) it
   hands the changes to the committer and goes on with an empty batch. It then
   looks in the batch being written first, and in the file second.
4. The committer writes the changes in key order in one transaction with full sync.

- **Totals are written as differences**, because administrators and the bonus change
  them too. The difference of a user is the sum of the torrents in the same
  transaction, so every committed state reconciles.
- **Stops and completions are written within about a second**, with everything
  that waits for the same user and torrent.
- **Each transaction stores the number of its batch.** A batch whose number is
  already in the file is not applied again.
- **A record that fails while it is written**, for example of a user deleted a moment
  ago: the batch is redone with a savepoint for each user and torrent, and only the
  failing one is left out, counted and audited. An error of the store itself keeps
  the whole batch for another try.
- **Two workers can swap two announces of one client.** Within one round, sorting
  repairs that. Between rounds the later one counts and the earlier one is stale.
  Counters are running totals, so no credit is lost.
- A batch is written early once 262,144 users and torrents wait in it.

The `wal_checkpoint_*` accounting options are accepted for compatibility.
The periodic "checkpoint" now calls a non-blocking `mdbx_env_sync`, which is a
no-op with durable commits and is skipped while another writer is active. The
`wal_bytes` status field reports libmdbx's unsynced volume, which is 0 in the
default mode.

## Recovery

- **Crash during any write.** The transaction is lost and the previous
  commit is intact. No recovery runs at open. `zig build storage-fault` kills a
  helper inside a write and asserts the row is absent.
- **Crash during initialisation.** The file exists with no keys. A normal open
  refuses it (`SchemaNotInitialized`). `database migrate` in the test driver
  (`zig build install-test-driver`) completes it with
  the current format and default policy rows, but no administrator. A file
  that has any keys but no magic is never touched.
- **Accounting.**
  - Announces that wait in memory are lost in a crash, and nothing is counted
    twice: a batch is in the file with its number, or not at all.
  - Uploaded and downloaded bytes are not lost if the client keeps running. It
    reports running totals, and the next announce is compared with the counters in
    the file.
  - A client that stopped does not announce again, so its last second can be
    lost, or more while a large commit is running.
  - Seeding time is lost for what was not written, and for the time since each
    client's last announce.
  - A batch whose transaction fails left nothing behind and is tried again. If an error
    comes after the commit may have reached the disk, libmdbx refuses all
    further work until the tracker is restarted.
  - A stopped-cleanup transition that could not be persisted is recorded as
    an incident.
  - The seed-time union over coverage intervals keeps overlapping sessions
    from double-crediting.
- **Backup.** `zopentracker backup FILE`
  ([administrator guide](administrator-guide.md#12-backups-migration-and-recovery))
  makes a consistent copy with `mdbx_env_copy` and compaction while the tracker
  runs. The copy is called `FILE.incomplete` until it has passed the integrity
  check, so a file with the final name is always a complete backup. To restore,
  stop the tracker and put it in the place of `zopentracker.db`.

  A split database will keep this command and its meaning. `FILE` stays the
  copy of the main file, which holds the manifest, and each partition is copied to
  `FILE.pNN` beside it. All snapshots are opened during one short pause of the
  writers, and `FILE` gets its name last. It therefore still marks a complete
  backup, and the site ID and generation in each file show whether the
  files belong together. No target may exist beforehand.
- **Access from other processes.** `reset-admin` opens the file with
  `MDBX_EXCLUSIVE`. libmdbx then refuses while any other process has it open, and
  keeps a tracker from opening it until the change is done. The kernel releases the
  lock of a killed process, so a crash leaves no stale lock.
  A finished backup is verified with `MDBX_EXCLUSIVE | MDBX_RDONLY`, the only way
  in which libmdbx opens a file on a network drive.
- **Links.** libmdbx opens the lock file by name and empties it, also through a
  link. As root on Linux, `Env.open` refuses a lock file that is a link, and the
  commands also refuse a folder where anybody else can write. A tracker that
  runs as root in such a folder has no full protection: a link can appear
  between the check and the open.
- **Full disk.** libmdbx writes to its lock file through a memory map, which kills
  the process if there is no space. `Env.open` therefore reserves the space first
  (Linux).

## Format versions and migration

The format record is a u32 (currently `2`). On open:

| Stored format | Read-only open | Writable open |
| --- | --- | --- |
| No magic | `SchemaNotInitialized` | `SchemaNotInitialized` (`database migrate` completes an empty file only) |
| Older than current | `SchemaUpgradeRequired` | `SchemaUpgradeRequired`, before anything is written to the file |
| Current | Opened | Opened |
| Newer than current | `SchemaTooNew` | `SchemaTooNew` (fail closed) |

[`upgrade.zig`](../src/storage/upgrade.zig) converts format 1, that of 0.3,
before the tracker opens the database. It reads the old rows with
[`format1.zig`](../src/storage/format1.zig) and never writes to the old file:

1. Open the old file with `MDBX_EXCLUSIVE | MDBX_RDONLY`. Nobody else can open it
   meanwhile, and libmdbx writes nothing to it.
2. Count every row that will be converted, and ask for the space of the new
   records plus a quarter and 32 MiB. In tests that was 1.4 to 2.3 times of what
   the new file took.
3. Build `zopentracker.db.upgrade` without syncing, in transactions of about 50,000
   rows. The sessions of a user, torrent and peer fingerprint become one client
   with its nine newest announce keys. Totals are copied. Seeding time without
   points goes to the bonus lists.
4. Sync it, read every record and index entry back, and compare all totals of users
   and of torrents with the old file.
5. Mark it complete, with the transaction number, creation time and size of the
   old file, and sync again.
6. Rename the old file to `zopentracker.db.format1`, check that it is still the same,
   then rename the new one to `zopentracker.db`.

| Interrupted | At the next start |
| --- | --- |
| Before 5 is on the drive | The new file has no complete mark. It is deleted and built again |
| Between 5 and 6 | If the old file is still the one in the mark, only 6 is left. Otherwise the new one is built again |
| Between the two renames | The old name is missing, the other two files are there: the last rename follows |

A file with one of these names that no upgrade made is never touched. Every start
that must not convert, such as that of a command, refuses the old format.

Rules for changing the format:

- Appending a field with a default, adding a table, or adding an index on a
  new table needs no version bump.
- A new index on an existing table, a changed key encoding, or a renumbered
  enum or space needs a version bump and an upgrade step that rewrites the
  affected keys.
- Never reuse a space id or an enum tag.

## Supply chain

| Item | Value |
| --- | --- |
| Upstream | <https://sourcecraft.dev/dqdkfa/libmdbx> (primary), mirrors on GitFlic and <https://github.com/Mithril-mine/libmdbx> |
| Release | `v0.14.4`, amalgamated source |
| Tag object / commit / tree | `6dae84f6…` / `a032e40c…` / `30fe845a…` |
| `VERSION.json` source commit | `716ce9d5ae5458fa1de44097dc6e8f80ed1e4809` |
| Archive | `https://github.com/Mithril-mine/libmdbx/archive/refs/tags/v0.14.4.tar.gz` |
| Archive SHA-256 | `fb53f23ae6d9ed219b09792b1687b2f48598b95cfd12afb437d9d5e953052c21` |
| Release signing key | `F48187AAF3D97BEF93EAB607518BD10B927E8686` (signature not yet verified) |
| Vendored files | `mdbx.c`, `mdbx.h`, `mdbx-internals.h`, `LICENSE`, `NOTICE`, `COPYRIGHT`, `VERSION.json` in `vendor/libmdbx-0.14.4` |

`zig build verify-vendor -- ARCHIVE_DIR` checks the archive digest, checks
that `VERSION.json` names the reviewed commit, and compares every vendored
file byte for byte. It also fails if the vendor directory contains any extra
file. Run it on every update.

To update:

1. Download the new tag archive from the GitHub mirror and, independently,
   from the primary repository.
2. Check that both trees match.
3. Verify the signed tag with the key above.
4. Review the upstream ChangeLog.
5. Update the pinned values in `tools/verify_vendor.zig` and this page.
6. Run `zig build verify-vendor -- ARCHIVE_DIR --install` into an empty `vendor/libmdbx-<version>`.
7. Run all storage suites (`test`, `storage-fault`, `integration`) on Linux
   and Windows, and the cross-builds.

GitHub tag archives are generated on demand. If the archive digest ever
changes while the tag tree hash does not, verify the tree hash instead and
re-pin the archive digest.

### The glibc shim

`src/storage/c/asm/cachectl.h` is an empty header on the include path for
`mdbx.c`. Zig's generic glibc headers ship `sys/cachectl.h`, which includes
the MIPS-only `asm/cachectl.h`. libmdbx includes `sys/cachectl.h` when it
detects glibc, so the build fails without the shim. The empty header lets
the upstream source compile unmodified. It is the only C file in the tree
besides vendored code, and it holds no code.

## Design note: sharded ledger writers (not implemented)

libmdbx allows one writer per environment. If the accounting ledger ever
needs more than one core of write throughput, the planned design is:

- **N ledger environments** (`ledger-0.db` … `ledger-{N-1}.db`), sharded by
  `user_id % N`, each with its own writer thread and queue. The control
  store keeps users, credentials, torrents, policies and audit.
- Announce workers route observations by user to the shard's queue. Per-user
  ordering is preserved because one user maps to one shard.
- Each shard holds that user's sessions, ledger, snatches, per-torrent
  totals and seed coverage, so a batch commits in one shard transaction.
- Cross-user aggregates (torrent completion counts) become per-shard partial
  counts, summed when read.
- Reconciliation runs per shard. A global reconcile reads every shard under
  separate snapshots and reports per-shard drift.
- Backup copies each environment. A manifest records the shard count and
  each copy's last transaction id. Restoring needs a matching shard count.
  Resharding is an offline rewrite.

One writer saves about 5,000 announces per second with 500,000 sessions, far more
than they send. A more compact record layout comes first, because page writes and
not the processor are the limit.
