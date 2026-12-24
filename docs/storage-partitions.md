# A database in 65 files

A site has one database file until its operator runs `zopentracker database split`
([administrator guide](administrator-guide.md#split-a-very-large-database)). This
page describes what is in the files afterwards and how they stay together.
[Storage](storage.md) describes everything that is the same for both.

| File | Has |
| --- | --- |
| `zopentracker.db` | Users, passkeys, torrents, policies, anomalies and evidence, the audit log and the list of the other files |
| `zopentracker.db.p00` to `.p63` | All accounting records of the users whose number, divided by 64, leaves 0 to 63: totals, clients, completions, points, adjustments, held credits, addresses and seeding times |

- **By user.** Each batch and each adjustment is one transaction in one file.
- **64 for good.** The number never changes, so a user never moves. Row numbers count
  up in steps of 64, so no two files give the same one.
- **There is no way back** to one file, except the old database that the split keeps.
- **64-bit systems only.** Each file reserves addresses for a sixteenth of
  `data.maximum_size_gib`.

## They belong together

The main file lists the number, generation and location of each partition. Each
partition stores the ID of the site, its number and its generation. The location is
prepared for several drives, and only the folder of the database is accepted.

The tracker, `check` and `backup` refuse to go on, and name the file, if one

- is missing;
- belongs to another site, or is another partition under a wrong name;
- knows a user that the main file does not, because only one of them was restored;
- has not got a batch that the main file knows of, because an older copy of it was
  restored alone.

They never create or replace a partition. Always restore all files of one backup,
because two cases are not always noticed:

| Restored alone | Noticed if, since that copy | Otherwise |
| --- | --- | --- |
| An older partition | a batch of it left an anomaly or evidence in the main file | Its users have the accounts of that time |
| An older main file | a new user got a record in a partition | Users, passkeys, torrents, rules, anomalies and the audit log are those of that time |

## Accounting

Each file has its own queue, batches, batch number and running time. Up to four
pairs of a reducer and a committer thread share the files, one pair for every two
cores. A worker chooses the queue by the user.

| | One file | Split |
| --- | --- | --- |
| Queues | 4, each with `accounting.queue_capacity` places | 64, each with a quarter of that |
| A batch is written early at | 262,144 users and torrents | 8,192 in one file |

**Anomalies and evidence are in the main file**, so they are a second transaction after
the batch. The main file stores the number of the last batch of each partition with
them. A batch that is tried again is thus recognised in both files. A crash between the
two loses the evidence of that batch, never credit.

**At a stop**, the accounts of all files come first and evidence second. If something
is locked or cannot be written, the tracker tries again until 90 % of
`network.shutdown_grace_seconds` is over. Clients that are slow to finish get at most
three quarters of it, so that some time is always left for this. A partition that
fails until then loses its own last announces and costs the others nothing. A main
file that fails until then costs only evidence. The log says how much was lost.

## Changes by administrators

A change to the accounts of a user is two transactions:

1. In the partition: the change, with the ID of the request and its result.
2. In the main file: the audit entry, the generation and the answer.

If the tracker stops between them, the account has changed and the audit log does not
say so yet. The same request, sent again, finds its ID in the partition, changes
nothing there and completes the second part. A list of all sessions, completions or
held credits, and the page of a torrent, asks every file.

## The split

It uses the machinery of the [upgrade](storage.md#format-versions-and-migration):

1. It locks the database, checks the free space and copies the rest into
   `zopentracker.db.split` and the accounts into the partitions.
2. It reads everything back, compares the number of records and their checksums,
   and syncs. Only then does it mark `zopentracker.db.split` as complete.
3. `zopentracker.db` becomes `zopentracker.db.unsplit`, and `zopentracker.db.split`
   takes its place.

Until step 3 the old database is what the tracker starts with. If it is interrupted
between the two renames, the next start does the second one.

**Tested:**

- The command killed with `kill -9` at 1 to 3 random moments, 120 times with 5,000
  users. Every time the database opened with all of its records, before and after
  another `database split`.
- A power cut, by [replay](storage.md#recovery): 450 states that a drive may be left in,
  150 of them from the time of the renames. All were good. As a control, 31 of 40
  states were wrong when syncs were ignored.

## Backup

`FILE` is the copy of the main file, and `FILE.p00` to `FILE.p63` are the partitions.
None of the names may be taken.

- A read transaction starts on the main file, then on every partition. If the main
  file changed meanwhile, which takes well under a millisecond, all start again. So
  no partition knows a user or a torrent that the copy of the main file does not.
  Nothing is paused.
- A partition can be ahead of the main file by a batch or a change, as after a crash.
- The copies are called `FILE.incomplete` and `FILE.incomplete.pNN` until all have
  passed the check together. `FILE` gets its name last, so it marks a complete backup.

## What it is good for

More announces than one file can save. Median of five runs with the range, in announces
per second. Every session announces once per batch, so no two announces share a write,
and every commit is synced (`zopentracker-accounting-pipeline-bench`, with `--split`,
ReleaseSafe, Ryzen 7 9700X, WD Blue SN5000 NVMe drive, btrfs with zstd compression,
2026-12-24). Other programs used the computer at the same time, which slowed some runs:

| Sessions | One file | Split |
| ---: | ---: | ---: |
| 100,000 | 393,000 (364,000 – 433,000) | 1,018,000 (610,000 – 1,113,000) |
| 500,000 | 206,000 (143,000 – 287,000) | 1,254,000 (740,000 – 1,401,000) |
| 2,000,000 | 104,000 (80,000 – 124,000) | 554,000 (268,000 – 601,000) |

- Four files are written at a time, and each commit changes pages of a small file.
- The files together may hold back twice as many announces as one file.
- Few sites need this. With 2 million sessions and one announce every 30 minutes, a
  tracker gets 1,111 announces per second.
- A long commit in one file blocks nobody who works with another.
