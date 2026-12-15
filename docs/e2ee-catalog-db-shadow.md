# E2EE catalog database migration: shadow-import phase

The SQLite and PostgreSQL startup migrations add three shadow tables. This does **not** change the authoritative catalog: ordinary operation, client requests, cleanup and backups still use the existing JSON and chunk objects. No existing volume is imported automatically.

To rehearse a single volume against an isolated copy of its metadata and a disposable database:

    dotnet CistaNAS.Web.dll --e2ee-catalog-shadow-import=volume-name

Use the configured local or object metadata store for the fixture. The command exits without starting the HTTP service. It takes the same catalog lock as the E2EE writer, verifies the source shape, and writes the normalized committed entries and ciphertext chunk references in one DB transaction. Running it again against the exact same source verifies the stored rows. A different revision, pending writes, missing hashes, inconsistent encrypted lengths, or legacy volumes without a stable volume ID fail without replacing an import. The command does not persist plaintext, DEKs, or raw lease tokens, and does not delete or rewrite ciphertext objects. Pass --e2ee-catalog-shadow-verify-objects=true to also read and validate each ciphertext object before import (may make many storage requests). Use a local SQLite or PostgreSQL database; cloud SQLite does not support this rehearsal command. Import remains explicitly bounded to 16 MiB catalog input and 100,000 chunk rows per volume.

This phase is intentionally not a production conversion or backup replacement. Before a later cutover, validate ciphertext-object readback, coordinate garbage-collection references and DB/object backup and restore together, and implement transactional save-operation receipts. Do not remove the original JSON.
