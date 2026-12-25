# Server-volume password-wrap recovery qualification

This draft keeps canonical password-wrap lifecycle work out of ordinary serving until the writer and recovery contract is qualified. It does not change E2EE keys or V8 owner volumes. Do not use this candidate workflow against production data until the release gate is complete.

## Stopped, independent candidate workflow

1. Stop and drain every writer and storage operation. Retain a verified source DB/object pair, including any unrelated V8 or E2EE backup required by that deployment.
2. Restore an independent candidate using separate database and storage identities. The candidate DB must have the current schema. The retained database must be an independently readable same-schema copy; the stopped operator does not migrate it.
3. The normally configured `CistaNas` data root / database / storage identify **only the candidate**. The retained source is a separate existing local object-copy directory and a separate SQLite file or PostgreSQL database. The operator opens the retained SQLite read-only and requests read-only PostgreSQL transactions.
4. Use the stock Program's explicit offline configuration:

```text
--canonical-wrap-candidate-command=verify
--canonical-wrap-confirm-stopped-retained=true
--canonical-wrap-prior-provider=sqlite
--canonical-wrap-prior-storage-root=<absolute-retained-copy-directory>
--canonical-wrap-prior-connection=<retained-DB-connection-string>
```

For PostgreSQL, use `postgresql` and supply the independently restored, read-only database connection through secret configuration rather than logging a credential on a command line. The candidate storage may be local or the qualified S3-compatible provider; the retained object copy is local.

Only after verification, the same explicit command with `--canonical-wrap-candidate-command=import` imports legacy server password wraps into the candidate. It writes DB preparations before stripped headers, validates the exact stable owner and membership, and activates each completed lifecycle. Old server headers missing a stable ID are assigned one only in the independent candidate. All non-header ciphertext/catalog object digests must remain identical, and the retained source must still match the verified prior authority and object set.

A failure leaves an unqualified candidate; do not automatically overwrite, delete, or promote it. The retained original pair is not modified. Recreate a fresh independent candidate from the retained pair if necessary. Ordinary startup refuses canonical history until the serving gate is implemented and verified. The command rejects overlapping directories or database paths before service registration, and requires both verification copies to already have the current schema; it never runs schema migrations. Preserve the original backup separately when preparing verification copies of an older schema. Copies must have independent physical files and no hard links, symlinks or shared writable volumes.

## What the verifier proves

The bounded verifier compares exact scoped server-volume object sets and SHA-256 digests, owner and account IDs, password-wrap records and versions, lifecycle markers, and the account credential authority snapshot. Incomplete/retiring or divergent records are refused. It is not a live writer fence, a general-purpose backup command, a guarantee for unrelated V8/E2EE content, or a substitute for independently restoring the complete database dump and testing real file reads. Ordinary automatic backup stays fail-closed when canonical password authority exists.

For acceptance, require independently restored SQLite/local and PostgreSQL/SeaweedFS-source fixture evidence, old and new credential results over HTTPS, all file digest matches, grant/revoke, create and interrupted-retirement replay, and eventually stock normal-serving startup/restore and cross-process writer fencing.

For SQLite the retained verification DB must be stopped and checkpointed with no WAL, SHM, or journal sidecars. It is opened immutable/read-only so reading it does not create sidecars in the retained pair. If any sidecar remains, stop and prepare a verified checkpointed copy separately; never remove journals to force the command to run.

After import, stop the candidate, retain a second independently restored current canonical backup pair, and run the same stopped command with `--canonical-wrap-candidate-command=verify-canonical`. It requires exact pair authority and object hashes plus complete active canonical header/DB identity, rejecting a matching but still-legacy pair and any orphan or unfinished lifecycle. This is a readiness check only; it does not start the server or acquire a writer fence.

An independently verified canonical candidate can now be bound to its exact storage recovery identity in the database. The internal database admission holds a non-expiring writer token until the exact holder confirms all writers drained; a second admission, an active-writer stopped verification, wrong deployment/storage, or stale release is refused. It is deliberately not a full storage fence: do not enable ordinary serving or manually clear a crashed writer claim. The storage-side admission and explicit independently verified recovery contract remain required.

The bounded storage admission compare/exchange is dedicated to a fixed object and never deletes it or expires it. Local admission uses a persistent lock file during atomic replacement; S3 requires the already qualified immutable-provider gate plus conditional replacement and refuses unsupported providers. SeaweedFS tests use only a disposable generated fixture capability; this does not enable compatible endpoints in an ordinary deployment. The storage and DB admission pieces must be tied together and explicitly recovered before normal serving.

The stopped `prepare-serving` command joins the DB binding and a dedicated persistent storage marker on the candidate only, after an independent canonical pair has passed readiness. Ordinary startup still refuses it, including when pointed to the wrong or stale database. The joined claim opens database first, then storage with the exact same writer ID and revision; on drained shutdown it closes storage first, then releases the exact database claim. Any partial outcome stays blocked. A bound independent backup includes the exact closed storage marker alongside the DB state. A crashed/open pair cannot pass ordinary stopped verification and needs explicit separately verified recovery. No listener starts during this preparation.

The first explicit ordinary serving qualification is `CistaNas:Database:CanonicalServerPasswordWrapsEnabled=true` on a currently prepared, closed and bound local object store with SQLite or PostgreSQL, after stopped pair verification. Automatic backup must be disabled in this mode; preserve stopped independent DB/object pairs. No implicit migrations or legacy users.json import run during canonical startup. The server admits both durable claims before resolving the canonical volume service and accepts ordinary HTTPS/API requests only afterwards. On clean shutdown, all HTTP and V8 control requests, hosted services and mounted IO drain before the exact storage/DB claim release. Unknown startup/stop outcomes remain blocked. Do not use legacy file-backed encrypted volumes or ordinary compatible S3 endpoints in this first explicit mode; these and crashed-claim recovery are still release gates.

For a clean stopped bound pair restored to a different independent storage root, use `rebind-serving-candidate` with the same explicit retained-pair configuration. Both copies must first match the exact closed DB/marker and every scoped object. The candidate receives a new deployment identity and new physical storage binding; every account, wrap, volume object and retained source digest is rechecked. The original remains untouched. A crashed/open admission is not eligible for this clean-rebind command.

Existing ordinary mounting already refuses encrypted file-backed volume.dat and unauthenticated AES-XTS. Canonical preparation and readiness preserve that guard; they do not activate an old unmountable format or weaken authentication. Use a previously verified supported migration/export path with the original retained independently before preparing canonical serving.

The default legacy server no longer performs Identity-first password changes for accounts with existing server password wraps: it returns a specific migration-required conflict without changing either credential or wrap, preserving the old login and full data. Accounts with only independent E2EE or ECDH wraps can still change their login password without modifying those wraps. In canonical serving, lock affected server volumes before rotation; the API and clients surface this distinct conflict. This is an intentional safety behavior for unconverted legacy deployments, not silent data loss or automatic production migration.
