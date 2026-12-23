# Accounting storage, format 2

Design for 0.4.0. Not built yet: `storage.md` describes what runs today. The
numbers are at the end.

## The problem

An announce changes about ten places in the database file: the session and its
index, the totals, the network address and its two indexes, the history. Each
is on another 4 KiB page, and every commit writes all changed pages again. With
500,000 sessions libmdbx changes about 7 pages per announce when busy, and btrfs
writes 250 to 370 KB for them, because it rewrites larger blocks.

## Records

Everything about a user on a torrent is stored side by side, so an announce
changes one or two pages. Numbers have variable length.

| Key | Value | Size with key |
| --- | --- | ---: |
| user, torrent, `totals` | The six totals, last activity, number of completions, current seeding intervals | 52 bytes |
| user, torrent, `client`, peer fingerprint | One client: session number, first seen, its announce keys, newest completion | 68 bytes |
| user, torrent, `completion`, n | One finished download and its seeding obligation (the snatch) | 110 bytes |
| user, credential, network address | First and last seen | about 30 bytes |
| user | User totals, as today | 84 bytes |

- **A client** is one peer fingerprint. For each announce key it stores what the
  run rules in `reducer.zig` read: run number, reported counters, sequence, time of
  the last report and whether it was a stop. It keeps the nine most recent keys, as
  many as those rules look at today. The rules themselves stay as they are.
- **Session numbers stay.** The API lists sessions and completions by number, and
  anomalies refer to them. A small index, written once per session, finds the
  record. A client with several announce keys becomes one entry in that list.
- **A second index**, torrent to users, serves the torrent pages. Active clients
  are then counted from the client records.
- **Gone:** the history table with its rollup rows and four indexes, the record
  of credited bonus sources, and three of the four session indexes. Completions
  need no history row, because each one has a completion record.
- **Kept as they are:** adjustments, held credits, bonus entries of
  administrators, anomalies, evidence, incidents.

**Reconciliation** compares each user's totals with the sum over the user's
torrents, plus adjustments, bonus credit and released credit, and completion
counts with completion records. Both sides are sorted by user, so it reads the
file once in constant memory and no longer refuses announces meanwhile. It can't
find an error that is in both numbers. The history could, but it grew without
limit.

## Batches

1. The reducer thread takes announces from the queues and sorts what it took by
   client and sequence. It checks each one, loads the
   client's record on first use and applies the rules in memory. A record that
   can never be stored is dropped, counted and audited here, by itself.
2. Every 5 seconds (`commit_interval_milliseconds`, up to 5 minutes) it hands all
   changes to the committer and goes on with an empty set. While a commit runs,
   it looks in the set being written first, then in the file.
3. The committer sorts the changes by key and writes them in one transaction, with
   full sync.

- **Amounts are written as differences**, added to what the file holds, because
  administrators and the bonus change the same totals. The client record belongs
  to the reducer alone and is written whole.
- **The user's difference is the sum of the torrents written in the same
  transaction**, so every committed state reconciles.
- **Stops and completions are written within a second**, with everything pending
  for that user and torrent, and nothing else.
- **Memory:** about 1.6 KB per session waiting. At a fixed limit the batch is
  written early. If the drive can't follow, the queues fill and private announces
  are refused with "try again", as today.
- **Ratio, obligation and limit decisions** add what is still in memory. The batch
  number tells which part the database snapshot already contains.

**Queues.** There can be more than 2,000 announce workers. A queue for each would
need about 1.4 GB and be empty most of the time, so workers share a few queues:

- A site with one file has 4 queues of 16,384 announces (11 MB), a split site one
  of 4,096 per partition (44 MB). The user decides the queue, so all announces of
  a user reach the same reducer.
- A worker reserves its place before it changes the swarm and fills it afterwards,
  as today. A full queue refuses the announce before anything has changed.
- Two workers can still swap two announces of one client. Sorting repairs that
  within one round. Between rounds the later one counts and the earlier is stale,
  as today: counters are running totals, so no credit is lost.
- An idle reducer looks at 4 queues every few milliseconds instead of at one per
  worker.
- `queue_capacity` then means the size of one shared queue.

**Batch number.** Each transaction also stores its number. A batch whose number is
already in the file is never applied again. A failed batch stays in memory and is
retried with the same number. If the outcome of a commit is unknown, a partition
file is reopened and its number decides. In a one-file site, libmdbx then refuses
all work until a restart, as today.

**A bad record at commit time,** for example of a user deleted a moment ago: the
batch is redone with a savepoint per user and torrent, and only the failing one
is left out, counted and audited. Storage errors keep the batch.

### What a crash loses

| | Lost |
| --- | --- |
| Uploaded and downloaded bytes | Nothing if the client keeps running and announces again: it reports running totals, and the old counters are in the file |
| Final amounts of a client that stopped | The last second, or longer if a large commit is running |
| Seeding time | What was not committed, and the time since each client's last announce, as today |

Nothing is counted twice: either all of a batch is in the file, with its number,
or none of it.

**The setting.** The default of `commit_interval_milliseconds` becomes 5000 and the
maximum 300000. The settings file we shipped until now contains `100`, and it
keeps working: such a site commits ten times a second and gains less. The
changelog and the log at start will say so.

## Bonus

The rule needs single announces: a seeding interval counts unless the user seeded
enough torrents with lower numbers at the same moment. Totals can't answer that,
so the calculation stays and only its input shrinks:

- While a bonus policy is on, each batch adds the user's seeding intervals to one
  short list per user and half hour, 6 to 8 bytes each, in order of arrival.
- When the settlement time has passed, the same rule runs over the list, for all
  users that are due. The limit of 256 credits per second goes away.
- An interval is deleted once it and all earlier ones of the user are settled.
- Automatic credit goes into one bonus entry per user and day instead of one per
  announce. Redemptions keep their own entries.
- Qualification and remainders move into the totals record.

Points come out equal by construction. A test compares both calculations over
random histories, with caps, redemption, policy changes and late rows. If it finds
a difference, that will be reported before this is built.

## What is deleted, and which rule decides

| Data | Deleted | Decided by |
| --- | --- | --- |
| Client records | 30 days after the last announce, and only if the client's completion has no open or missed obligation | The client's next announce is credited against this record, and seeding time goes to the completion it names. The key-change check looks back 7 days at most. |
| Seeding intervals | When they ended more than twice the announce interval plus grace ago, or belong to an earlier start | A new interval is never longer than interval plus grace, so it can't overlap an older one |
| Announce keys of a client | When a tenth key appears, the one seen longest ago | The run rules look at the eight most recent others |
| Network addresses | After the retention time of the anomaly policy | As today |
| Bonus intervals | When settled | See above |
| Totals, completions, adjustments, held credits | Never | They are the accounts |

A client that returns after more than 30 days with the same counters starts from
its new values: what it moved in between is not credited. That needs a client
that kept running for 30 days without reaching the tracker. The time is fixed,
not a setting. Deletion runs in short steps, like history pruning today.

## Partitions

- **By user.** All records of a user are in one file, so each batch and each
  adjustment is one transaction. The partition is a fixed function of the user
  number.
- **One file by default.** Accounting then stays in `zopentracker.db`, and small
  sites notice nothing.
- **A split site has 64 partitions**, fixed for good at the split, each with its
  own batch number. The main file keeps users, passkeys, torrents, policies,
  audit and the manifest. Each file has one reducer and one committer; a few
  threads serve all of them.
- **On one drive a split buys little** (see the numbers): about three times the speed
  at 100,000 sessions, twice at 500,000, and nothing at 2 million, where the drive is
  the limit. Its other use is that a long commit no longer blocks administrators.
- **Splitting is a command**, `database split`, run while the tracker is stopped. It
  uses the machinery of the upgrade. The tracker suggests it in the log when it
  would help: when commits take more than half of the interval.
- **Manifest.** The main file lists for each partition its number, generation and
  location. Every partition file stores the site ID, its number and generation.
  At start all must be there and match; otherwise the tracker refuses to start and
  names the file. It never creates or replaces a partition by itself.
- **Prepared for several drives, not built:** the location field exists and
  accepts only the data folder.
- **Adjustments** store their request ID in the partition, so a retry after a crash
  between the two files changes nothing.
- **Torrent pages** ask every partition. Backup covers all files or fails.

## Upgrade

At the first start, or with `database migrate`:

1. Check free space. libmdbx estimates the number of entries per table without
   reading them; the check asks for that size plus a quarter. If it doesn't fit,
   the tracker stops, says how much is missing and changes nothing.
2. Hold the writer lock of the old file, so that nothing else changes it.
3. Build `zopentracker.db.upgrade`. Accounts and policies are copied. The sessions
   of one user, torrent and peer fingerprint become one client record: the nine
   most recent announce keys with their run numbers. Totals are copied, not
   recomputed. Uncredited seeding rows go into the bonus lists. History stays in
   the old file.
4. Compare totals per user, and the number of accounts, torrents, completions,
   adjustments and held credits, with the old file.
5. Mark the new file complete, together with the state number of the old file.
6. Rename the old file to `zopentracker.db.format1`, then the new one to
   `zopentracker.db`.

The log shows the step, percent and remaining time every 5 seconds.

| Interrupted | At the next start |
| --- | --- |
| Before 5 | Deletes the unfinished file, which carries our mark, and starts again |
| Between 5 and 6 | Checks that the old file is unchanged, then renames; otherwise builds again |
| Between the two renames | Finds the new file complete and the old one renamed, and finishes |

**The old file is never deleted.** The log and the guide say when it can go.

**Going back** means stopping the tracker and renaming the old file back. Lost is
everything since the upgrade: credit, completions and bonus, but also new users,
passkeys, bans and settings. Clients that are still running recover part of their
bytes, because they report running totals.

## Read-ahead

libmdbx turns read-ahead off when the file is larger than the free memory, but it
doesn't see the memory limit of a container. We turn it off if the file is larger
than that limit.

## Numbers

A prototype with the real key, the real run rules and all records above, against
the current writer (history pruning, 100 ms commits). Both got the same announces:
20 sessions per user, 10 per torrent, half of the clients finish a download, 2
percent of announces are stops. Ryzen 7 9700X, WD Blue SN5000 NVMe, btrfs with
zstd:1, 2026-12-22 and 23, commits every 5 seconds with full sync, runs of 20 to 60
seconds. The drive was shared, so results vary.

**Speed limit, announces per second, lowest and highest of two to seven runs:**

| Sessions | Now | New, no merging | New, merging | New, 8 files, no merging |
| ---: | ---: | ---: | ---: | ---: |
| 100,000 | 20,900 – 21,900 | 433,000 – 478,000 | 2,490,000 – 3,860,000 | 1,314,000 – 1,485,000 |
| 500,000 | 1,200 – 4,700 | 328,000 – 409,000 | 1,910,000 – 2,610,000 | 616,000 – 815,000 |
| 2,000,000 | 560 – 1,400 | 116,000 – 350,000 | 1,330,000 – 1,780,000 | 167,000 – 219,000 |
| 500,000 with a bonus policy | 1,300 – 2,700 | 105,000 – 144,000 | 2,280,000 – 2,690,000 | |

"No merging" is the fair column: every session announces once per commit, so every
announce is written. "Merging" sends announces as fast as possible, so each
session announces many times per commit, which real clients don't.

**At real load,** one announce per session in 30 minutes:

| | Now | New |
| --- | ---: | ---: |
| 500,000 sessions (278/s): drive writes, all programs | 125 MB/s | 8 MB/s |
| 500,000 sessions: processor, of one core | 8 % | 2 % |
| 2,000,000 sessions (1,111/s) | Fails: 502/s | Keeps up, 13 MB/s of pages |
| File, 500,000 / 2,000,000 sessions, freshly filled | 1,408 / 4,464 MB | 400 / 1,584 MB |

- **Limited memory** (700 MB, 2.7 GB file): 1,111/s holds, 5,000/s nearly, and about
  5,000/s is the limit. Each first use of a record then waits for the drive.
- **Commits** at real load take 24 ms with 500,000 sessions and 190 ms with 2 million.
  At the speed limit with 2 million a commit writes about 900 MB and takes 4 to 12
  seconds.
- **Same results:** 840 random traces from the reviewer's simulator (several sockets,
  lost and late stops, kills, new keys) gave the same totals, seeding time and number
  of completions as the current writer. In three traces a client that changed its key
  at every announce got more seeding time for its completion: the current writer
  forgets the completion after nine keys, the new record doesn't.
- **`kill -9`** during writes, 8 times: user totals matched the per-torrent totals each
  time.
- **Not measured:** the upgrade, a power cut, other drives and file systems, and the
  effect of the small session index.
