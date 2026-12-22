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
