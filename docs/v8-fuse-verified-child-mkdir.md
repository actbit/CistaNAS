# Private Linux V8 nested empty mkdir

An explicitly opted-in fixture mount can create a child directory under an
existing authenticated immutable root directory, for example
`/root-folder/empty-child`. The separate test endpoint does not change
root mkdir. At write time the same-volume, same-epoch root parent is checked
with the owner signature under the short catalog transaction. The new
opaque signed directory is also the exact durable operation receipt;
replaying the request does not add a second name or advance the catalog.
The native map only exposes the name after a confirmed response. A lost
response retries the identical serialized request once.

The verified snapshot supports exactly one directory level below a root
folder and the offline paired verifier accounts for root and child
directories separately. It checks the signed root-parent relation and exact
object set for the other live files. Creating files below the newly nested
directory, further nesting, moving or deleting directories, and a change to
the 32-entry projection cap are outside this scope.

Synthetic QA used real Linux FUSE, private authenticated HTTPS and SQLite
for mkdir/retry/remount. Independent SQLite and PostgreSQL 17.12
backup/restores with matched local immutable objects preserved the empty
child and the full guard-file SHA-256. This does not enable normal server
routes, a Linux production mount, automatic backup/capture or purge. No
schema, worker, UI or CLI is added.
