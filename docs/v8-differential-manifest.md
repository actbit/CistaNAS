# V8 bounded differential manifest (private integration stage)

This stage introduces immutable per-chunk references for one named file's
generation 2 to generation 3 transition. It does not activate a general
differential writer endpoint, change the default protocol, or enable production
writable mounts.

- The current descriptor points to an exact signed generation. Each manifest
  row binds ordinal, revision, immutable server-derived origin, ciphertext
  length and SHA-256. Unchanged chunks retain the original generation's
  objects. Changed existing chunks advance revision; newly grown ordinals
  begin at zero. The encrypted layout and owner signature bind the new
  generation and revisions.
- The authenticated client prepares only changed chunk ciphertext using the
  existing wrapped DEK and fresh nonces; plaintext buffers are cleared.
  This stage bounds logical length to 32 MiB, changed chunks to 16, and
  retains a separate capped admission budget. It is not unlimited streaming.
- Admission is durable before object writes. Immutable object readback checks
  exact bytes and hashes outside the publication transaction. A short
  authority-fenced transaction atomically publishes descriptor, catalog
  revision and operation receipt after checking the old generation and the
  exact admission. The same operation ID and intent can replay; a different
  intent cannot reuse that ID.
- The internal write service separates durable intent admission, individually
  streamed changed ciphertext ordinals, and finalization. Each stage request
  reads no more than the reserved chunk length plus one trailing-byte probe,
  rejects short, overlong or different content, and acknowledges only exact
  immutable readback. Independent database contexts can retry an acknowledged
  chunk or finalize the same operation. Missing chunks fail finalization without
  changing the visible generation. Publication rechecks all exact referenced
  bytes and the preserved file salt. The compatibility in-process writer
  uses the same staging primitives. This is server-side bounded staging;
  the current client preparation still retains bounded changed ciphertext and
  no new HTTP upload endpoint is exposed.
- The private owner and recipient HTTPS read paths use the signed generation
  and actual chunk revisions. Existing non-differential reads remain compatible.
- SQLite and PostgreSQL migrations add the same reference schema. The paired
  snapshot verifier rejects unfinished admissions and inconsistent reference
  anchors. Backup/restore inventories include the exact immutable referenced
  keys with their lengths and hashes. Ordinary object-only backup is not a
  substitute for a verified database/object pair. Old objects remain retained;
  no reclamation or quota credit is introduced.

The integration fixture grows a named file to 17 MiB + 37 bytes with four
reused chunks and fourteen changed/new chunks; it exercises interrupted
publication, exact replay, independent restoration and full plaintext SHA-256.
The HTTPS fixture additionally reads the independently restored generation as
both owner and recipient through the actual client and private server.

Remaining work includes general multi-generation revision lineage, streaming
changed chunk staging and durable network retries, capacity/reclamation
lifecycle, ordinary client mount integration and arbitrary file operations.
