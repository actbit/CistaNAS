# Private Linux V8 logical root-file deletion

This explicitly enabled **test mount** supports unlink of an initially named,
not-yet-renamed regular file at the volume root. There is no product startup,
UI, CLI or endpoint registration. It does not delete a directory, support
rename-replace, remove a renamed file, or unlink while its local mount has
an active handle. Known unfinished upload admissions also block the server
operation; an as-yet unsent remote write is not a global file-open lock.

Unlink verifies the exact owner-signed original opaque name and independent
unlink intent at the observed content generation. The short volume transaction
removes only the live name, records the terminal ID and exact signed history,
and advances the catalog once, without rewriting or deleting file body objects.
If the transaction fails, the old path remains. If a response is ambiguous the
client retries the frozen request once; an operator can remount a newly verified
catalog when a result cannot be resolved. Neither the retained file ID nor an
old upload can be reopened by ordinary reads or writes; recreating the path
allocates an independent ID. Bytes already read are not retroactively erased.

The old descriptor, save receipts and exact ciphertext remain available to
verify a quiesced offline paired backup. The prior pre-delete snapshot is
untouched. The post-delete pair independently verifies its retained objects,
tombstone and original save lineage while displaying no deleted path. This is
not physical deletion or a retention/GC policy. No worker or automatic
backup capture/restore is enabled.

The existing verified namespace cap is **32 entries**, including retained
terminal named descriptors within this isolated implementation. Do not infer
support for unlimited delete/recreate churn. Offline pair verification also
keeps its separate file, receipt and ciphertext limits, and depends on an
already quiesced exactly paired DB and object set.

QA used generated data only: actual Linux FUSE over local authenticated HTTPS
and migrated SQLite, and independent SQLite/real PostgreSQL 17.12 backup and
restore with copied local immutable objects. No production system, S3
restore, real user files, or production-scale workloads were exercised.
