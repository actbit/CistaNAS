# Isolated E2EE database authority rehearsal

This is not a production migration. Do not enable it on a live deployment or point it at live data.
The default server configuration still reads and writes the JSON catalog. Use disposable DB and
object-storage instances, stop every other test server that can write the same volume, verify the
shadow import against the ciphertext objects, then restart the isolated test server.

The rehearsal requires the ASP.NET Core environment `E2eeCatalogRehearsal`, a local SQLite or
PostgreSQL database, and an explicit test volume name and immutable ID
(`CistaNas:Database:E2eeRehearsalVolume` and `CistaNas:Database:E2eeRehearsalVolumeId`).
Any configured rehearsal outside that environment stops startup. A missing DB catalog, a DB
failure, or a mismatched mounted identity fails the request; it does not fall back to JSON.
The selected volume's legacy JSON and existing ciphertext objects are left in place. Physical
chunk cleanup, volume deletion, and automatic backup are disabled for rehearsal because
production recovery and retention procedures are not implemented yet.

A rehearsal finalize requires an authenticated lease, a stable `operationId`, and
`expectedContentGeneration`. On a lost transport response, repeat only the identical finalize
request with the same ID and do not resubmit the chunks. The atomic DB record binds the operation
to identity, volume, file and request parameters. The same ID with a conflicting request returns
a conflict; a successful replay returns the previously committed file generation. Normal
Prepublication staging cannot modify visible content or silently complete the save. For personal
E2EE, the shared native file handle negotiates the capability from the catalog response. After
an unknown finalize response, it retains the original request in memory, retries it on the next
flush or before further writes, and checks that the response echoes the save ID. Ordinary JSON
volumes are unaffected. V7 and other client paths still need separate end-to-end coverage.


## Verify an isolated restored pair

Restore the database and the ciphertext objects into separate disposable destinations. The
restored volume header must preserve the original immutable volume ID. Configure the same
rehearsal volume, and give the verifier the original provider recovery identity from the backup
manifest (not the identity of the replacement bucket). Run the executable with:

    --e2ee-catalog-verify-db-restore=<volume-name> --e2ee-catalog-restore-source-identity=<source-identity>

The process exits without starting HTTP. It resolves the committed chunk references from the
restored database instead of the old JSON. Missing objects, unexpected ciphertext lengths,
wrong SHA-256, or a different immutable volume ID cause failure. The verifier does not activate
the database on a production volume or change object contents. It rejects a catalog with
unfinished staging; take a quiesced snapshot for this rehearsal.

This was exercised with a PostgreSQL dump restored into a separate database and referenced
ciphertext copied into a separate RustFS bucket with no legacy JSON. Verification failed with a
deliberately missing chunk and passed after supplying the last referenced ciphertext object.
V7 native Dokan retry was also exercised through the real server before making that snapshot.


## Record a cutover on a stopped rehearsal host

Do not run this while another process can write the test volume. Verify the snapshot first, then
stop the test server and record the cutover with a new, randomly generated epoch. Set the explicit
rehearsal volume and immutable ID, and supply these startup options:

    --e2ee-catalog-record-rehearsal-cutover=<volume>
    --e2ee-catalog-cutover-epoch=<guid-without-dashes>
    --e2ee-catalog-cutover-baseline-revision=<verified-revision>
    --e2ee-catalog-cutover-baseline-sha256=<verified-legacy-catalog-sha256>

This does not start HTTP. The record in the DB is written before the object-store witness. If the
second write fails, the mount fails closed instead of choosing the retained JSON. Resume with
the original epoch and exact baseline, not a new epoch or a modified legacy catalog. A successful
rerun sees the same existing witness and leaves it unchanged. Do not manually remove either
record: a mismatch is an error on mount.

When the rehearsal advertises an authority epoch, the client includes it as
`expectedAuthorityEpoch` in finalize and retains it unchanged across retries. A request from a
different epoch receives `409 e2ee_save_authority_changed` without applying a new save. Clients
must not retry it with a newer epoch or delete the staged file in response; reopen the volume
and reconcile the edit first.

On a rehearsal mount, the approved epoch is pinned; a DB connection that returns a different
epoch cannot serve or save files. Dry-run collection includes both the legacy baseline and
visible/pending DB references. Actual object deletion and old-format backups remain blocked.
An old DB restore must not be pointed at a serving node without first reconciling and fencing
the restored authority epoch. Runtime production activation and coordinated backup retention
are not enabled by this procedure.


## Reopen a verified restore with a new epoch

Stop the isolated service first. Use a fresh epoch never used for this volume and the exact
verified catalog revision. Configure the rehearsal identity and run the app without serving HTTP:

    --e2ee-catalog-rehearse-recovery-epoch=<volume>
    --e2ee-catalog-recovery-previous-epoch=<epoch-before-restore>
    --e2ee-catalog-recovery-new-epoch=<new-epoch>
    --e2ee-catalog-recovery-revision=<verified-restored-revision>

The command verifies the ciphertext and records the new epoch before the restored volume is
served. A retry with the same plan is safe after either the DB update or the witness write.
An incompatible witness, an epoch belonging to another volume, and a changed revision prevent
activation. Existing file generations are not advanced as part of the recovery.

When rehearsing a restore into a new storage namespace, additionally pass the original
`--e2ee-catalog-restore-source-identity=<source-identity>`. This binds a separate DB catalog ID
to the target namespace, preserves the source DB graph, and does not copy its old save receipts
into the new catalog. A conflicting destination isn't overwritten. This serves only the explicitly
isolated rehearsal; if a frozen legacy JSON baseline is absent in a copied restore, GC fails
rather than treating every unlisted ciphertext object as removable.


## Explicit shared-PostgreSQL serving configuration

Once the DB catalog is active, chunk reads load only the selected file metadata and its chunk index, not the entire volume catalog. Each read still validates the pinned authority epoch.

Uncut volumes (including new volumes) still use JSON. When using shared PostgreSQL with
`CistaNas:Database:E2eeManualPairedBackups=true` and legacy automatic backup disabled, the
default after a recorded cutover is to select DB on mount only if the durable object-storage
witness and the matching DB row agree. The presence or absence of a legacy JSON file does not
choose authority. Startup EF schema migrations do not copy, cut over or remove legacy data.
A mismatched or half-recorded cutover refuses to mount. To require an explicit per-volume
binding even after a recorded cutover, set `CistaNas:Database:E2eeAutoSelectPreparedCatalogs=false`.
Explicit bindings still take precedence and additionally pin the expected epoch across restarts.
For automatic selection, every node must use the same PostgreSQL and storage namespace; stop all
nodes and rotate the recovery epoch before serving a restored pair, as in the recovery procedure.
Each explicitly bound serving node must use the exact `VolumeId` and
`Epoch` for the volume.

1. Stop every writer and serving process for the affected volume. Upgrade all nodes before
   enabling the binding; earlier binaries do not understand the authority witness.
2. Verify an independent matched DB/object backup. Record the authority witness and validate
   the expected immutable volume ID and epoch in both PostgreSQL and object storage.
3. Start the nodes with identical `CistaNas:Database:E2eeAuthoritativeVolumes` entries
   (each contains `Name`, `VolumeId`, and `Epoch`). Enable
   `CistaNas:Database:E2eeManualPairedBackups` only when an external paired backup procedure
   is in use, and turn off legacy automatic backups. Serving bindings are PostgreSQL-only.
4. Before accepting traffic, confirm every node advertises the expected epoch and agrees on
   the catalog revision. An invalid configured epoch stops startup; an updated node without
   a binding refuses to use marked volumes as legacy JSON.
5. Keep the legacy catalog and its referenced objects in place. Physical GC on a bound
   volume and legacy backups are deliberately blocked. Validated recovery is a cold operation:
   verify the restored pair, record a fresh epoch, and update all node configurations.
   Do not downgrade to an earlier binary or remove the marker to make a mount succeed.

The commands and evidence in this document use disposable systems. Do not point them at
existing production data while rehearsing these steps.
