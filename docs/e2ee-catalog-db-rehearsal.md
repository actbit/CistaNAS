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
