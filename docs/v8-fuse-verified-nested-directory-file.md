# Private Linux V8 file creation under a nested directory

An explicitly enabled fixture mount supports file creation directly under
one verified child directory, for example `/root/child/report.bin`. The
root and child directories must already exist and carry the stable
owner-authenticated namespace records. File creation below that depth,
further mkdir, cross-directory move, rename/delete changes and unlimited
namespace scaling are not supported here.

This operation has an explicit named-deeper capability distinct from
existing root and one-level file saves. The client resolves both directory
coordinates from a current authenticated namespace and signs the exact
leaf and child directory ID. The canonical server publication transaction
checks the signed child and immutable root ancestor before committing the
name and descriptor. Existing-file overwrite still uses the normal signed
write and keeps the original name and parent lineage. No plaintext paths
are written to the server or staged on the mount.

Actual isolated Linux kernel, private HTTPS and SQLite QA exercised
directory creation, child-file writes across the 4096-byte boundary, an
identical fsync retry after dropping a successful response, overwrite, and
independent remount with full-file SHA-256. Offline staged SQLite capture
and PostgreSQL backup/restore of matching local immutable objects were
tested separately. No production route/CLI/UI startup, automatic capture,
new schema or worker. The existing 32-entry namespace bound remains.
