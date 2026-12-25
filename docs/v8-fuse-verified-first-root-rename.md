# Private Linux V8 first root-file rename

The Linux QA-only owner mount may explicitly enable first-time, root-level file
rename with `RENAME_NOREPLACE`. It does not replace another file, rename a
directory, move a file between directories, or rename an open handle. An
already-renamed file needs a future history-aware mutation operation before
it can be renamed again. There is no product startup, CLI or UI mapping.

The client asks for a fresh verified namespace, keeps the file identity and
current content generation, and seals the new opaque name using the existing
V8 operation format and owner signing key. It retries the exact request once
after an ambiguous transport failure. Names and signed opaque frames are
held in memory by the mount; the server persists only opaque names and their
checked coordinates. Both names and file bytes are never staged as plain
files by the mount.

The writer locks the existing volume authority in a short DB transaction. It
checks the immutable original name commitment and initial save receipt,
currently committed content generation, and absence of a destination
collision. It then publishes the replacement opaque-name row, exact operation
receipt and next catalog revision together. There is no file body GET, PUT,
DELETE, new descriptor, or content-generation bump for rename. SQLite and
PostgreSQL receipt migrations were generated with `dotnet-ef 10.0.16`.
The old path remains on the mount until success; an unresolvable response
must be handled by reopening from a fresh verified namespace. The existing
name proof does not attest to whole-snapshot freshness against rollback.

The read snapshot validates both the original name and the new owner signature
while independently pinning the current file descriptor generation. The
offline paired-backup verifier can validate this first root rename in an
already-restored, quiesced database/object pair. It checks both owner-signed
name frames, preserves the immutable original name and save receipt, and
counts the rename as a catalog change, not as a new content generation.
Unsupported namespace mutations remain refused. This does not enable or
provide normal automatic backup capture or restore, and adds no worker or
schema changes.
