# Legacy policy import fixtures

These files exist only as input examples for the explicit, read-only migration
validator:

```text
zopentracker import-v1 \
  --credentials examples/import-v1/credentials.json \
  --torrents examples/import-v1/torrents.json \
  --dry-run
```

They are not ZOpenTracker runtime configuration. ZOpenTracker 0.2 uses SQLite-backed
management state and does not load policy or credential JSON files while
serving.
