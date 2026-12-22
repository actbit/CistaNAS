# Private Linux V8 file creation inside a root folder

An explicitly enabled test mount can create a file immediately inside an
existing verified root directory, for example `/folder/report.bin`. The
existing root mkdir operation can prepare that folder. Creating a directory
inside a directory, creating deeper files, rename, and unlink are not
extended here. There is no production route registration, CLI, UI, or
automatic launch.

The client resolves the stable parent node from a fresh owner-verified
namespace. It signs the child leaf and exact parent ID into the existing
opaque-name record. The separate named-child save capability does not
change the earlier root-only wire contract. At publication the server checks
that the same parent is a valid signed immutable root directory in the
same volume/epoch, while holding the existing volume transaction fence.
The parent, child name, and saved descriptor are not supplied as plaintext
paths to the server. File data remains subject to the existing bounded,
explicit fsync workflow and local volatile staging. The name only appears
on the mount after a confirmed commit. On ambiguous transport failure the
next fsync reuses the same frozen operation; it does not republish under a
new identity. Existing signed overwrite preserves the original parent/name
lineage.

QA used a real Linux kernel FUSE mount, synthetic Kestrel HTTPS account,
and migrated SQLite with local immutable objects. It made a root folder,
created and wrote a child around the 4096-byte boundary, retried fsync after
a real successful response was deliberately discarded, reopened and
overwrote the child, then verified the full 4,133-byte SHA-256 after a real
remount. This is not PostgreSQL native-mount or production validation.
The existing 32-entry verified namespace cap remains.
