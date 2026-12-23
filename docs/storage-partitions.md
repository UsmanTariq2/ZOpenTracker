# Several files for accounting

Design, not built yet. [Storage](storage.md) describes what runs today: one file
with one writer.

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
- **On one drive a split buys little.** In a prototype with 8 files it was about three
  times as fast at 100,000 sessions, twice at 500,000, and no faster at 2 million, where
  the drive is the limit. Its other use is that a long commit no longer blocks administrators.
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

