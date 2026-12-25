# Inspect a stopped local V8 indexed writer workspace

This offline command reports counts only. It does not start the server. Use it only on a designated, private SQLite/local-object work root with its original cooperating lease, after all writers and readers have stopped and drained. Keep a separate, earlier, independently verified archive with a normalized SQLite database and no journal sidecars. Obtain the expected revisions, owner identity and complete signing-key fingerprint independently; don't derive them from the work root being inspected.

```sh
dotnet CistaNAS.Web.dll --v8-inspect-stopped-indexed \
  --workspace /absolute/work \
  --archived-prior /absolute/prior \
  --fresh-export /absolute/new-export \
  --deployment DEPLOYMENT_UUID --volume VOLUME_UUID --epoch 1 \
  --current-revision CURRENT_REVISION --prior-revision PRIOR_REVISION \
  --owner-id OWNER_ID --owner-fingerprint FULL_64_HEX_FINGERPRINT \
  --confirm-stopped-and-drained
```

The export must be a fresh sibling directory. A busy or unavailable original lease, missing drain confirmation, or inconsistent snapshot is a refusal, not a result. On success the command emits JSON counts: `active`, `deadlineElapsed`, `expired`, and `completed`. A deadline elapsing does **not** persist expiry or authorize certification. Counts are informational and do not authorize deletion or quota credit.

Native SQLite export preserves the archive and committed work data; it does not checkpoint or remove source journals. SQLite may create ordinary coordination WAL/SHM files in the designated work root. The exercised fixture observed a new empty coordination WAL, not a preexisting nonempty WAL. This command is not a remote mode, a restore switch, or an enablement of the normal V8 writable server.

## Optional operation details

Add `--details` to print the bounded operation inventory instead of the original four counts. It reports non-secret file/save UUIDs, operation state, expected generation, number of **bound** ordinals, total ordinals, receipt completion generation, and current descriptor generation with a tombstone flag. A missing descriptor is `null`. A historical receipt and the current descriptor can legitimately have different generations; a tombstoned descriptor does not mean the path is readable. The current coordinate is a database observation, not verification of all current file bytes.

The archive summary confirms that the independently supplied exact prior revision and its signed paired data verified. A command refusal produces no partial inventory. The report does not authorize retry, expiry, certification, deletion or quota release. Generation and ordinal coordinates do not indicate possession of the original writable client draft.
