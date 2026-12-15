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
prepublication staging cannot modify the visible content or silently complete the save. This
mode does not yet wire native clients to generate and retain that stable ID automatically.
