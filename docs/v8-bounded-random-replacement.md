# V8 bounded random replacement (private candidate)

> **Scope:** This document records the primitive or earlier restricted profile, not the current product-wide capability. Later verified normal HTTPS writing, signed namespace operations and client mounts are described in [current V8 status (Japanese)](v8-current-status.ja.md). The safety constraints for this primitive remain applicable.

This first general-write step extends the existing explicitly authorized, exact-next-generation
private localhost FUSE writer. The ordinary signed read path and server publication format are
unchanged. The new path is opt-in and does not activate normal production mounts.

An O_RDWR handle reads the exact independently verified generation. Random writes patch 1 MiB
pages, fetching only the authenticated baseline bytes needed to complete a changed page. At most
four dirty pages (4 MiB) are held per single active private writer. A request that cannot fit all
its pages is rejected before modifying any page. Partial reads use a bounded staging buffer.
Truncating clears the dirty suffix and lowers the visible baseline end, so extending after a
truncate always returns zeros, not discarded content. Handle and path-based attributes, including
directory entry length, report the active local random handle size only inside this private mount;
they do not advance the authenticated catalog generation. Closing without fsync restores the
committed size. An explicit fsync freezes the logical
image and streams it forward through the existing immutable, exact-generation sequential
publisher. No disk spool, close-time upload, or new background job is introduced.

The existing private protocol still permits one exact next generation, a maximum 16 MiB logical
length, and a full-generation rewrite with a fresh file key. This is **not arbitrary-size
random write, chunk-reference reuse, repeated save on the same handle, append mode, ordinary
O_WRONLY random access, normal remote mounting, macOS or Dokan writable activation**. Closing
without fsync discards the changes. Once fsync starts the handle retains the same publication
task/receipt; an ambiguous result is not retried by constructing another ciphertext intent
with the same operation ID. Logout/close and completed publication wipe owned dirty pages.

The next protocol step must provide an authoritative per-chunk immutable reference/revision
manifest with a signed generation binding, durable stable operation receipts, atomic descriptor
CAS, and independent paired storage/database recovery. Unchanged ciphertext may only be reused
when its exact key/nonce domain, revision, hash, length and storage reference remain authenticated.
A changed chunk must have fresh encryption and a distinct revision (including truncate/extend
boundary changes). Server receipt resolution, capacity retention/reclamation and namespace
operations remain separate completion gates.
