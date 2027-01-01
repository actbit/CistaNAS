# V8 bounded differential manifest (private integration stage)

> **Scope:** This document records the primitive or earlier restricted profile, not the current product-wide capability. Later verified normal HTTPS writing, signed namespace operations and client mounts are described in [current V8 status (Japanese)](v8-current-status.ja.md). The safety constraints for this primitive remain applicable.

This stage introduces immutable per-chunk references for one named file's
consecutive transitions originating at generation 2. It provides an explicitly bound private HTTPS writer for one existing owner
file. It does not register it in normal Program, change the default protocol,
or enable production writable mounts.

- The current descriptor points to an exact signed generation. Each manifest
  row binds ordinal, revision, immutable server-derived origin, ciphertext
  length and SHA-256. Unchanged chunks retain the original generation's
  objects. G3 remains byte-compatible with its original revision rules.
  For each subsequent changed ordinal, revision = target generation minus 2;
  a removed and subsequently reintroduced ordinal receives a strictly higher
  revision without resetting its history. Unchanged ordinals keep their exact
  revision and immutable original storage origin. The encrypted layout and owner signature bind the new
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
  uses the same staging primitives. The compatibility signed-intent path
  still retains bounded changed ciphertext. The selected differential FUSE
  client uses a separate pre-admission: the server durably reserves the exact
  owner pin, predecessor, operation ID, geometry, changed ordinals and retained
  bytes before any changed plaintext is read. Each ordinal binds immutable
  revision, length and hash before external object I/O. The client retains
  one newly encrypted body until acknowledgement with exact-body retry, wipes
  it before the next plaintext, and signs the final layout only after all
  acknowledgements. The separate numeric-loopback owner binding remains private;
  logical, dirty-page, ordinal and retained-history bounds do not expand.
  The actual client independently verifies its ordinary signed namespace and
  pinned layout before requesting the predecessor operation-ID hint; the
  server rechecks the exact current predecessor on admission. The private route
  binds the selected owner and file, rejects receiver/mismatched scopes, and
  shares the writer drain. No normal Program registration is introduced.
  Lost pre-admission, stage and final acknowledgements repeat identical
  operations, not new encryption. Conversion to the signed admission transfers
  the retained charge in a short transaction; finalization verifies the exact
  immutable references before publication. Unfinished drafts block paired
  certification, rename/unlink and downgrade. Exhausted retry fails closed;
  there is no recreation of lost fresh-nonce ciphertext, disk cache, object
  deletion or capacity credit. The detached read host does not map the writer.
- The private owner and recipient HTTPS read paths use the signed generation
  and actual chunk revisions. Existing non-differential reads remain compatible.
- Each consecutive transition retains the previous signed metadata, exact
  predecessor operation ID and complete immutable reference mapping. Readers
  and the paired verifier reconstruct the entire bounded committed chain from
  G2, including all receipts and origins. The current reader still rejects a
  stale generation; replay of a historical save ID returns only its previously
  completed result without changing current state. The original per-volume
  retained changed-byte budget is unchanged; the private history cap is 32
  differential admissions per volume, never unlimited reclamation.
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

The repeated fixture upgrades a populated G3 database, shrinks G4 by two
ordinals without replacing unchanged ciphertext, then grows G5 and verifies
reintroduced ordinals at revision 3. Both G3 and G5 independent paired copies
are fully readable. The private Linux FUSE mount selects the separately verified differential
capability, and freezes its bounded dirty-page handle at explicit fsync.
It prepares only dirty, new, resized or discarded-then-reintroduced ordinals;
unchanged chunks are not read and resubmitted as a full sequential replacement.
Its file-size cap is 32 MiB, dirty-page cap 4 MiB, and changed ordinal cap 16
per save. The selected file can be reopened for its next verified generation;
O_APPEND on this selected private file chooses the current EOF under the
same handle gate as mutation and truncate, and publishes only on explicit
fsync. Once an explicit fsync is positively confirmed, the same open handle can
reacquire the independently verified next baseline and perform a second dirty
fsync with a new operation ID. A clean fsync is a no-op; an ambiguous result
stays frozen instead of rebasing or re-encrypting. Concurrent append handles
and general multi-file production mounting are not enabled.

The isolated product client publishes G3, G4 and G5 through real HTTPS,
including an intentionally lost stage response and final response; it
reacquires the signed current namespace and pinned layout between saves.
G5 private owner and recipient HTTPS reads verify the same full file hash
after independent stopped-pair restoration.

The first no-replacement root rename now validates the complete signed
differential lineage under the catalog authority lock, rejects pending
differential admissions, retains the exact original G1 signed name and
rename receipt, and leaves file bytes/keys/generation untouched. A later
differential publication validates that exact name history; ordinary owner and
recipient namespace projection and paired restoration verify the renamed
file. This does not enable arbitrary moves, rename replacement, recursive
directory mutation or object reclamation. The first root unlink of
an unrenamed differential file is a signed terminal tombstone: it rejects a
pending admission, removes only the live namespace entry and retains every
ciphertext object and receipt. Only the stopped paired verifier can verify
the hidden terminal file's original lineage; ordinary owner and recipient
reads remain denied. The first authenticated renamed differential root can also
be terminally unlinked after a later content save: the earlier signed name and
rename receipt remain retained under volume authority rather than the removed
live node. Both namespace projection and paired verifier check the exact
original name, first rename, terminal signature and ordered catalog revisions.
Downgrade is refused while a retained rename receipt has no live node. No
ciphertext deletion, capacity credit, repeated rename or directory move is added.

The compact draft final request sends the exact target and signed encrypted
layout header without an ordinal array. The server reconstructs unchanged
references from the independently verified predecessor and changed references
from its durable declarations, then rechecks the identical signed admission
under the catalog fence. A lost final response reuses the same signed header;
a changed header cannot reuse the operation ID. The full-intent wire remains
compatible. Current file and manifest limits remain unchanged.

Remaining work includes larger file/manifest geometry and revision history
with safe retention, terminal abandonment and capacity reclamation, ordinary
client mount integration and arbitrary file operations.

### Compact pinned descriptor transport

The existing authenticated owner and recipient pinned-read HTTPS route accepts
`application/vnd.cistanas.v8-pinned-manifest` for a strict `C8PR` v1 frame. The
bounded JSON header contains the existing exact scope, encrypted metadata and
DEK record; the remaining ordered fixed-width 40-byte rows carry revision,
ciphertext length and SHA-256 (ordinal is implicit). Header and record count
are explicit, limited to 8 KiB and 65,536 respectively; the exact body length
is known before parsing, with truncation, trailing data and invalid counts
rejected. The old JSON response remains available and its 128 KiB client
bound is unchanged. The compact descriptor is transport, not a new authority:
the client still verifies the independently authenticated encrypted layout's
ordered digest, exact generation and geometry before requesting any chunk;
lengths also must agree with that authenticated geometry. Each chunk route
still checks current access and exact generation and validates the stored
object before sending. No file body is stored on disk by the client. The
existing private writer/retention/geometry limitations are unchanged: a
multi-GiB *declared* manifest codec test is not proof of multi-GiB storage or
native write readiness.

### Compact sequential final

The private sequential writer now sends a bounded final header rather than
repeating every staged object declaration. It carries the exact reservation,
DEK envelope, encrypted layout, owner proof and SHA-256 of the original full
canonical sequential intent. The server reconstructs the full intent from
immutable, contiguous durable ordinal declarations, compares the client's
exact digest, then uses the established readiness/provider verification and
short authority-fenced publication. A lost reply uses the same header; a
mismatching digest cannot publish. The previous full-intent final remains
supported and uses the unchanged canonical receipt digest. The digest can now
be computed by streaming the same JSON into SHA-256, without allocating a
second full JSON buffer. No geometry, retained capacity, file visibility, or
ordinary startup changes are included in this transport step.


## Explicit private extended logical geometry

The existing default remains 32 MiB logical length, 16 changed ordinals,
4 MiB dirty FUSE RAM, 32 retained admissions and the original changed-body
quota. A trusted private host may explicitly admit files up to 64 GiB of
1 MiB authenticated ordinals (65,536). It must independently set a retained
manifest-row budget, at most 131,072 logical rows across retained admissions
and pre-admissions in the volume. The default is 1,024 rows. No capacity is
credited or reclaimed by this change. Existing exact reserved operations
retain their binding even if new admissions use a lower policy.

The isolated capability v2 returns its exact target and configured length;
the mount checks the signed predecessor independently. Old capability clients
remain at the old size bound. The compact final statement has an optional
canonical intent SHA-256 binding, required for new extended drafts; the server
reconstructs the entire ordered intent from immutable references and exact
declared hashes, checks that digest before converting the draft, and preserves
the existing canonical receipt digest. Legacy compact statements remain valid
for default-size geometry. Committed lineage keeps lightweight receipt
anchors rather than every earlier full manifest in memory; each retained step
is verified in order before the next. The SQLite and PostgreSQL migrations
extend only logical lengths and ordinals, guard incompatible downgrade before
schema changes, and preserve existing changed-body/revision constraints.

Extended geometry is still private single-file scope, not ordinary startup,
unbounded write staging, multi-file write admission, reclamation or a claim
that a 64 GiB file has been transferred. The qualification fixture writes a
96 MiB file, performs random cross-ordinal editing near 80 MiB, removes a
tail ordinal via truncate, appends it again, and checks exact independent
restore, retained-row limit and compact digest mismatch rejection.


## Private encrypted dirty page overlay

An additional explicit trusted-host candidate count (default OFF, hard 128
retained full-page ciphertext objects per volume) enables dirty-page eviction
without a client disk file or automatic publication. Before external immutable
IO, the server takes the existing catalog authority fence, verifies exact
owner/pin/current predecessor/save and durable candidate identity, and charges a
fixed 1 MiB + 28 byte body. Retrying an identical candidate uses the same
coordinate and hash; another encryption or another edit uses a distinct
candidate ID and independent retained charge. Temporary page encryption uses
a domain-separated file-DEK key derivation with exact target, predecessor,
save, ordinal and candidate AAD; the client verifies hash and strict AEAD on
readback, and wipes plaintext when no longer needed.

The FUSE handle retains at most four dirty pages. Eviction transfers an
encrypted candidate without changing the logical image or catalog. Rewrites
load the exact candidate, truncate records a valid prefix so discarded bytes
cannot reappear, and fsync freezes the existing differential draft. The
original canonical changed-chunk format and signed intent are generated from
the frozen logical image, including authenticated candidate readback; only the
existing short receipt transaction publishes. The same transaction records
the candidates as completed, retaining their charge (not as file references).
A pending candidate blocks other saves, rename/unlink and stopped-pair
certification. A completed candidate remains represented in the independently
verified DB pair and must bind its exact committed differential admission;
the paired current file object set does not include temporary candidates.
No physical removal, quota credit, or age-based terminal abandonment is
implemented. A pre-fsync interrupted overlay remains pending until explicit
stopped certification as described below.
This is still a private fixture, not normal startup. The changed-ordinal
ceiling remains 16 and the old changed-ciphertext quota remains unchanged.

Qualification covers six actual 1 MiB page edits, evicted page reread and
rewrite, retained dirty RAM <=4 MiB, lost-response exact candidate retry,
nonpublication before explicit fsync, prior G2 and G4 independent restores;
default/row/overlay quota, identifier/hash/AAD and downgrade rejection are
separate checks. No claim of general crash cleanup or unbounded writes.


## Stopped overlay-only terminal certification

This private operator cell is not a live close/cancel API. Stop all writers,
drain provider IO, keep them stopped, and retain the independent prior
DB/object pair. Verify the prior pair at the exact same catalog cut and
independently verify the source canonical object set; the prospective
check accepts only the proposed exact pending group and cannot copy a pair.
Refuse a different predecessor, owner, cut, inventory, draft, admission or
receipt for that save. The terminal marker records the cut, sorted exact
candidate inventory digest and prior reference-set digest on every row in
one authority-fenced transaction. Exact repeat at the same cut is idempotent.

An ordinary verifier must validate all retained candidates against their
terminal group, exact baseline receipt and absence of a matching admission
or receipt. At the certification cut the canonical reference digest must
match. A subsequent differential save at the same predecessor may proceed
with a fresh save ID; the abandoned ID and all of its candidates remain
permanently reserved and unreadable through the overlay API. Legacy or
sequential publication is not newly enabled on this file. A candidate that
was charged before a failed provider body transfer is also retained, not
counted free. The independent paired restore excludes temporary ciphertext
from the canonical file references, but includes all terminal metadata.
Neither a certificate nor an absent object grants deletion or capacity credit.

Qualification includes a staged present object and an interrupted exact
reservation with no body, same-cut independent restored G2 SHA, repeated
certification, wrong inventory and non-quiesced/same-database refusal,
terminal read and retry rejection, restored marker tampering rejection,
and a subsequent G3/G4 save and independent restore without releasing either
terminal row. Pending differential draft/admission termination, online
cancel, physical reclaim, general writes and normal activation remain separate.

### Stopped draft pre-admission termination

The same stopped certification cell also accepts an explicit draft inventory
digest (never inferred from an ordinary overlay request). Reconstruct the
exact reserved plan from the authenticated predecessor's retained length,
validate every changed ordinal, revision, charged length and bound or unbound
hash, and bind any same-save overlay inventory. The draft and overlay terminal
markers are installed in the same authority-fenced transaction; the old
catalog generation is unchanged. No matching signed admission or save receipt
may exist. The active draft unique index applies only to unterminated rows,
while all terminated plans and chunk rows continue to count against retained
byte, manifest and admission budgets.

The normal paired verifier independently revalidates retained draft geometry,
exact baseline receipt, immutable inventory and any associated overlay group.
The prior reference-set digest must agree at the terminal cut; a later
committed generation still retains every terminal row. An old save ID cannot
be restaged, thawed or finalized. A fresh differential operation can reserve
the same predecessor only with remaining trusted capacity. The fixture
covers one draft without overlay, another with overlay, bound present and
unbound absent declarations, stopped certification/independent restore,
replay and inventory tamper rejection, retained quota denial and a successor
G4 SHA match. The restored pair never uses the abandoned ciphertext as file
references. No deletion/credit, signed admission termination, normal online
cancel, or ordinary activation is introduced.

### Stopped signed admission termination

A signed differential admission with no completed receipt is a separate
terminal candidate. The stopped authority cell requires an explicit digest
of its exact retained signed intent and all ordinal origins, revisions,
lengths and hashes, plus optional same-save overlay inventory. Independently
verify the authenticated predecessor, including a historical G3+ step
captured from the complete verified committed lineage, and reconstruct and
verify the signed pending intent and exact origin references. Only the
proposed unpublished group can be checked prospectively; no normal backup
can omit pending rows. The same-cut prior and source proof, exact current
descriptor and absent receipt are prerequisites. Mark the admission and
overlay together; never mark a committed receipt abandoned.

Only nonterminal admissions participate in the unique predecessor index and
active staging paths. Every retained admission, including terminal ones,
continues to charge the volume's row and changed byte budgets. A terminal
save ID cannot load, stage, finalize, or be recycled; committed replay
remains separate. Ordinary paired verification validates terminal intent
and history separately from committed file references. No physical deletion,
capacity credit, automatic expiry, or normal online cancellation has been
introduced. Tests interrupt actual publication at a missing changed object
after standalone G2 admission and after G3 draft conversion with overlay,
verify independent old generations and successor full SHA, preserve all
retained source objects and reject altered restored metadata.

### Trusted expanded changed-ordinal policy

The private server's existing default remains 16 changed ordinals per save
and the existing retained changed-byte quota. An explicitly configured
trusted host may permit up to 128 changed ordinals, with a separate bounded
retained changed-byte allowance (hard maximum twice the supported per-save
bound), independent of logical length and manifest-row history. The v3
capability advertises this per-save limit; legacy capability responses
retain their old shape and newer clients fall back to 16. Exact existing
reservations and terminal/committed history remain verifiable even when
the current admission policy is lowered. Signed intent and compact final
canonical forms are unchanged. The FUSE dirty RAM limit stays at four
pages; encrypted candidate quota remains independent, and no flush or
publication occurs merely due to memory pressure. Only the streaming
preparation path may use the expanded limit; the buffered helper remains
at 16. Both provider schemas bound the larger reservation and reject unsafe
downgrades. No physical credit or normal activation is introduced.

### Explicit private volume-scoped differential writer

The isolated volume-scoped writer advertises its exact owner, deployment,
volume and key epoch separately from the legacy fixed-file capability.
Every capability, baseline, overlay, reservation, stage and final request
uses the selected file ID in its route. The client has to independently
verify its signed namespace entry and predecessor layout before selecting
the next generation. The server still binds each operation ID, signed
intent, candidate coordinate and immutable body to the exact file and
generation; the route cannot supply a storage key. A file-scoped request
never falls back to the ambiguous legacy volume-only file hint.

An explicit writable numeric-loopback mount can select the volume-scoped
writer; an ordinary read-only mount never probes it. Existing verified
G2+ files can be edited through two independently open existing-file
descriptors in the same mount. Each writer retains at most four dirty
MiB; the two-slot mount limit caps retained dirty pages at eight MiB.
Opens, reads, mutations, fsyncs and closes serialize through the mount-wide
lifecycle gate; each handle independently pins and commits its own file.
A second mutable handle for the same path (including aliases) is refused.
Read-only descriptors can use the same two-slot budget, but cannot open
the same path as a writer. Two distinct new names can also hold independent,
unlisted G1 images through the same two-slot budget. The mount reserves pending name slots
locally and rejects case aliases or a third handle before opening a save.
A confirmed G1 can rebase to G2/G3 while the other pending creation remains
unpublished; neither handle shares an image or save ID. Creation still
uses the bounded initial whole-image buffer. Rename/unlink/rmdir still
require no active handles. Missing capability or changed predecessor fails
closed; normal server activation and remote mount access are not added here.

The two-file fixture holds A and B open together, checks both dirty
images independently, commits A while B still exposes its old committed
generation to other clients, then commits B and edits A again. It rejects
a duplicate writer, verifies the aggregate dirty-page cap, rejects A's
reservation, staged body, overlay read/write and final statement on B's
route, and checks both old generations before fsync. It independently
restores both files (A G4, B G3) and compares every byte by SHA-256 via
owner and recipient reads. A separate SQLite/PostgreSQL+SeaweedFS paired
storage fixture exercises the same two-file lineage and exact retained
receipts. Existing sequential baseline quotas still limit how many G2
roots can be created; this does not claim unrestricted file creation.

### Scoped first-generation bootstrap and distinct retained roots

An explicitly configured private volume may map named sequential G2
bootstrap requests by file ID alongside its differential routes. The client
independently verifies the G1 name and pinned descriptor, streams the full
logical file and bounded dirty pages on the first explicit fsync, and uses
the confirmed G2 as the ordinary differential predecessor on the next
mutation. The same open handle can rebase after an acknowledged new G1
creation without an unscoped ordinary G2 replacement. Root creation uses
the existing bounded native creation coordinator; first bootstrap edits keep
four dirty pages and do not evict to new staging storage until G2. Append
chooses EOF under the same gate, and truncate/re-extension cannot revive
discarded bytes. Missing scoped capability fails closed; old fixed routes
are unchanged.

The trusted sequential policy keeps its default of two retained roots and
has a separate explicit maximum of 32 distinct initial named G2 roots
(namespace bound). All prior roots must be exact completed, independently
named anchors with owner/epoch, receipt and current canonical lineage;
no combination with stopped credit or the older same-file history mode is
allowed. Retained ciphertext-byte budget remains independent; exact pending
retries stay charged, and the paired verifier checks every signed manifest
and object in the independently restored set. This adds no deletion,
capacity release, unbounded history, ordinary Program binding, or
simultaneous writable handles.

### Bounded hierarchical creation

The private named-write profile can explicitly advertise
`owner-directory-v2-nested` and `owner-save-v6-named-nested`.
These permit mkdir and named initial file creation at a verified parent
within the existing 16-component namespace depth. Root and direct-child
routes retain their original scope. The server validates the bounded,
signed immutable parent-directory chain under the authority fence;
missing, cyclic, aliased, non-directory or wrong-scope parents fail closed.
The paired verifier applies the same topology rules to independently
restored signed records. Directory names remain encrypted on the server;
the FUSE projection resolves the canonical client-verified path.

The native qualification creates siblings and nested directories in one
mount, creates two files below them, and performs G1–G3 updates, followed
by independent restored owner/recipient full-byte hash comparisons and a
read-only remount. Storage tests exercise the depth-16 boundary and a
signed cyclic catalog rejection. This does not implement general rename,
move, directory deletion, concurrent mutable handles, capacity release
or normal Program activation.

### Separate an abandoned known-length write from a restorable pair

Declaring a known length can start the sequential HTTP begin before an
explicit fsync. Closing without fsync prevents publication, but it does
not guarantee the server never admitted the save: cancellation and the
durable begin may race. An acknowledged incomplete reservation remains
charged. A later save can complete without erasing it, and the default
two-reservation policy must refuse a third. A paired verifier must refuse
an incomplete, unterminated reservation rather than treating it as free.

The native qualification separates these cases: the ordinary two-file
restore fixture requires two complete distinct roots; a separate native
fixture deliberately waits for a durable begin, closes without fsync,
checks the unchanged G1, completes a different save, checks the third
begin is refused, and verifies that the incomplete pair cannot certify.
The previous independent G1 pair remains verifiable. No quota exception
or automatic abandonment credit is introduced.

### Repeated file moves in the bounded namespace

The opt-in private owner profile can advertise `owner-file-move-v1`
and accept `namespace/file-moves`. The existing first-root rename route
remains strict. No-replace file moves may change the leaf and/or the
verified immutable directory parent, including moving back to the original
path. An ordinary native rename to an unoccupied destination uses this
operation; a destination already occupied (including a folded alias) is
not overwritten. The file ID and content generation are preserved, and
the name revision advances by one. A move is not publication of file
content. An admitted unfinished save, a stale source frame or a missing
destination parent conflicts under the same authority fence.

The existing receipt key and unique node/revision index already permit
multiple ordered receipts. No schema loosening is needed. Each new move also signs the full SHA-256 of the exact previous opaque
name statement and signature, using a domain-separated linked name frame
stored as C8M v2 in the existing opaque column. Legacy C8M v1 names retain
their original bytes and signature domain. The earlier unlinked first-root
rename is accepted only as the legacy root-to-root revision 2 transition.
Each receipt retains the exact previous and next signed name, observed
file generation, operation ID and catalog revision. Independent verification walks the full
continuous per-file chain back to the G1 name hash and initial save receipt,
with strictly increasing name and catalog revisions and nondecreasing
content generations. A valid signature on a different historical frame
does not substitute for the exact preceding frame. Snapshot accounting
counts all receipts, not only renamed nodes. The bounded catalog history
limit remains in force; safe compaction and indefinite mutation are not
claimed. Clients verify the independently pinned current and initial
signed names and canonical file proof; the server and paired verifier
check every intervening receipt without expanding the namespace wire
response with the whole history.

Native qualification moves a G1 file, performs the first sequential G2
write, moves it across siblings, writes G3, and moves back to its original
path; it also moves an already-differential nested file twice. Independent
pair restore verifies owner and recipient full-byte hashes, including
read-only native remounts. Storage qualification independently restores a
depth-16 file that traversed G1/G2/G3 moves and rejects substitution of a
different valid signed intermediate frame. No overwrite, directory
move, general nested unlink, physical reclamation or normal Program
activation is included.

### Logical file unlink at any verified parent and generation

The private owner profile may explicitly advertise `owner-file-unlink-v2`
and accept `namespace/file-unlinks`. A new domain-separated signature
binds the exact live signed opaque name (including its linked predecessor),
observed current generation and fresh operation ID. The original root/v1
route and signature remain strict and cannot be used for arbitrary nested
unlink. Under the same owner catalog fence the server validates the
current name, immutable ancestor chain, exact signed rename history,
canonical descriptor and receipt; unfinished ordinary, sequential or
differential transfers conflict. Committing removes only the namespace
node and records the signed terminal tombstone in the same short
transaction. Exact replay validates the retained signed lineage and
does not increment the catalog or resurrect a name.

The existing tombstone storage remains compatible with both proof
domains; general terminal history may include repeated linked moves.
Online namespace projection and owner/recipient pinned access withhold
the hidden file at G1, sequential G2 or differential G3+. Only the
explicit stopped paired verifier can reconstruct the retained descriptor
and immutable object set to prove the storage pair. Re-creating a
deleted path requires a new file identity. Native tests unlink files
at all three generations, including a repeatedly moved nested file,
re-create a path, reject stale/receiver/legacy requests, and verify
independent restored owner/recipient listings and denied old pinned
handles while other file hashes match. Storage tests independently
verify retained ciphertext and synthetic plaintext SHA even after
unlink and reject substituted terminal signed frames.

This is not recursive directory deletion, physical object reclamation,
capacity credit, POSIX persistence of already-open reads after unlink,
or ordinary Program activation.

### Directory moves and empty-directory terminal removal

An explicit private `owner-directory-mutation-v1` capability permits
no-replace rename/move of an existing directory, including its subtree,
and separately signed removal of an empty directory. Directory identity
is stable and content generation remains zero. A move signs the complete
predecessor digest and advances the name revision; terminal removal has
its own signed previous frame, operation ID and terminal revision.
File-content receipts are not overloaded: the SQLite and PostgreSQL
migration adds a separate bounded, append-only directory mutation
receipt table. Upgrading an old schema preserves its existing namespace;
downgrade is refused once any new receipt exists.

The volume catalog authority fence checks exact current signed name
history, destination sibling token and the entire resulting graph,
including all descendant directory and file depths. A destination
inside its own subtree, a depth-17 descendant, a stale signed frame or
a non-empty removal is refused. Linked file and directory moves may
change the spelling of the same source node while retaining its own
case-folded lookup token. The full signed predecessor link is mandatory,
the old first-root rename stays strict, and any other sibling with that
token remains a collision; file identity, generations and subtree
contents are unchanged. The server cannot search the opaque
parent inside an unfinished initial file admission, so directory
mutations conservatively conflict while any initial admission in the
volume lacks its completed receipt. This does not release that charge.

FUSE validates all resulting canonical path lengths and aliases, updates
descendant directory/file paths and the verified file-ID map after the
confirmed receipt, and returns ENOTEMPTY for non-empty rmdir. Nested
creation and file moves use the verified current directory identity,
including moved ancestors. A removed directory identity cannot be
re-created; the old path may be created with a new node identity.

The online namespace and independently restored pair verify each live
directory's initial frame and every linked transition, and distinguish
signed terminal histories from missing live nodes. The online reading
projection also preserves the original authenticated, immutable revision-one
directory format with a distinct operation ID, only when it has no mutation
history. It does not qualify as a canonical mutable directory, a new signed
parent chain, or a paired restore. All directory creations, moves and
terminal removals in a qualified pair count towards the same catalog cut. Native qualification moves a non-empty subtree repeatedly, writes
an existing descendant and creates another under the moved parent,
rejects self-descendant moves, stale frames, occupied destinations and
non-empty deletion, removes/recreates empty directories, and restores
four file hashes. Storage qualification refuses a depth-overflow
descendant move, checks actual upgraded SQLite and PostgreSQL pairs,
and rejects tampered terminal signatures. No recursive directory
deletion, object credit, unbounded history or ordinary Program
activation is included.


### Opt-in atomic replacement of an existing file name

A separately negotiated numeric-loopback owner capability
`owner-file-replace-v1` accepts `namespace/file-replacements`. This is
intended for an editor saving a fresh G1 temporary file over an existing
G1 file as well as replacement of already edited files,
not for arbitrary directory replacement or exchange. `NOREPLACE`, folded
aliases and directory destinations remain conflicts. A writable private
mount requires no open file handles for this namespace mutation.

The compound proof covers the exact signed source frame, proposed linked
move and exact observed target file/generation and terminal signature.
The proposed move signs a distinct replacement domain (C8M v3, same
bounded frame length); the destination terminal proof has its own domain
and binds the exact move operation. Neither signed component may be
submitted through the ordinary standalone move or unlink route. The
owner's compound signature binds all three frames and both operations.
The two receipt columns are additive; downgrade refuses to discard either
half of a retained compound receipt. Previous namespace and unlink wire
shapes remain unchanged when the new fields are absent.

Under one short authority transaction the writer compares both live
names and generations, checks the history and outstanding saves, records
the destination terminal receipt and moves the source identity. Two
ordered catalog revisions are retained in the same transaction, never
visible separately. A stale source after a valid target check rolls back
the target step, and exact replay recognizes both committed receipts
without advancing the catalog, even after later legitimate source moves
or saves with verified retained lineage; it never resurrects the old path. Old target ciphertext, descriptors and
all save receipts remain retained; no physical removal or credit. The
paired verifier and authenticated namespace read reject missing, altered
or unpaired compound signatures. The source's subsequent ordinary move
retains the signed replacement history; pinned reads verify paired
proofs. No ordinary Program activation, arbitrary directory exchange or
same-file concurrent writing is included.


### Opt-in known-length large named G1 stream

A separate private numeric-loopback owner capability
`private-sequential-named-initial-v1` binds an explicit deployment, volume,
epoch and independently pinned enrolled owner. Both volume and file IDs
are present in the route; the signed initial frame is in the request. The
first increment allows one streamed initial file on this isolated volume
policy, with known length and the existing sequential byte bound. It is
not the old inline-image route with a larger RAM cap.

Before object staging, the initial owner signature, immutable coordinates,
parent and collision state are checked under the catalog authority fence.
The exact bounded opaque signed name is durably recorded with the
reservation. Every later stage and compact final matches those exact
bytes. Ordinary unresolved initial admissions persist only a digest, so
they cannot coexist with the new pending initial-name reservation. While
pending, this separate initial capability conservatively fences ordinary
new claims and namespace mutations; it neither expires the name nor grants
retained capacity credit. The source plaintext is processed a chunk at a
time; the old 4 MiB whole-image path, old digest domains and caps are not
changed. Immutable encrypted stage ordinals are verified before ready.

The separate initial marker C8Q v3 records generation one and the exact
ready digest bound to the initial name lineage. Publication inserts the
complete descriptor, signed live name, receipt and one catalog increment
in a single transaction. Before commit no file entry or G1 descriptor is
visible. Lost final acknowledgement retries the same compact proof; an
already committed exact digest returns its receipt without changing the
catalog. A different valid signed name for the same reservation is refused.
The independent signed pair verifies the initial ready binding, name,
receipt and every object SHA; a downgrade with a retained named initial
reservation is refused. Owner and recipient use the ordinary pinned
read/namespace routes; no special recipient plaintext path is added.

This isolated increment supports forward known-length creation only,
not unknown-length random new-file writes or G1-to-G2 rewriting of this
streamed lineage. The latter needs explicit retained initial-body proof,
paired restoration and safe stopped pending-reservation handling; no
unsafe abandonment, new physical deletion or normal Program activation
is included. The native qualification here is read-only remount of the
independent G1 restore, not a native writable G1 creation claim.


### Explicit G2 continuation of a streamed named G1

Before the exact G2 continuation of a streamed G1 may reserve or stage
bytes, the live independently verified G1 compact proof (signed metadata,
DEK envelope, signed initial name and intent SHA) is preserved immutably
under the same authority fence as the new reservation. Exact ciphertext
ordinals already belong to the G1 durable admission and are not duplicated
in the compact record. The previous four-MiB whole-image path is unchanged.
A distinct C8Q v4 G2 marker declares this streamed initial lineage even
if its historical admission fields are stripped or absent. The named G2
publisher and ordinary pinned reader verify the full retained
initial compact intent, original signed name hash and both receipts; a
missing or altered historical proof fails closed. The independent G2 pair
includes both the original streamed G1 ciphertext object set and the
current G2 objects, while its earlier independent G1 pair remains readable.
Downgrade cannot discard a retained historical proof.

This explicitly configured existing-file G2 capability can use the
previous private bounded random-write FUSE handle over the pinned G1
baseline. Changed plaintext is limited to its existing dirty-page bound,
and fsync streams the complete exact target to immutable staging. No
ordinary G2 admission may reinterpret this lineage. G3 differential,
unknown-length initial writes, wider initial dirty-page pressure and
stopped abandonment of named initial reservations remain separate gates;
no normal runtime activation or physical reclamation is included.

### Differential continuation of a streamed initial file

A completed G1 stream and G2 continuation may enter the bounded private differential
path. The current G2 reader must first authenticate the retained compact G1
proof and exact receipt. The differential C8D v2 marker and separate C8IDLT1
receipt domain bind the ready digest of the signed historical G1 to the usual
named differential intent; legacy C8D v1 receipts remain unchanged. Every
differential read or replay re-verifies the historical proof and marker version.
An ordinary extra sequential admission is still denied.

A signed independent G3 pair includes all current G3 objects plus every
historical G1 streamed ordinal; the already independently verified G2 pair
remains retained. The source provider retains prior objects, not storage credit.
The fixed private geometry and per-save RAM/changed-page limits do not change.
No normal runtime activation, unknown-length initial creation, physical deletion,
or live backup/retention guarantee is implied.

### Explicit multiple completed streamed roots

The private trusted policy may opt into two or more completed streamed initial
roots (default one; bounded by half the namespace-entry limit). It does not
share the older inline bootstrap allowance. Each file retains exactly its own
G1 and, if advanced, its G2 compact/receipt anchor. New starts verify each
completed canonical lineage; unrelated or pending sequential anchors cannot
be treated as another completed root. A pending signed initial still fences
other starts and namespace mutations, and the full retained byte charge stays
in place. The paired verifier groups exact file identities and verifies each
signed lineage independently, including historical G1 and current G2 or delta.
The fixed private G2 capability is still per file, not simultaneous writers
or a normal production mount. No expiry, deletion or credit is introduced.

### Unknown-length initial G1 draft and temporary pages

An explicitly enabled private owner/file/volume HTTPS capability reserves a signed
initial name, bounded maximum length, bounded candidate count and the full maximum
canonical/candidate ciphertext charge before provider I/O. Temporary pages use a
separate G1 draft key domain, independent from the final file DEK, binding draft,
save, candidate ID, ordinal, epoch and file. Rewrites create immutable new
candidate identities; retry uses the same authenticated declaration and bytes.
The reusable client random-write handle retains at most four dirty MiB, supports
holes, append and truncate/reextend without reviving discarded bytes, and freezes
the exact canonical length only at explicit fsync. No plaintext disk spool.

Freezing reserves the exact sequential G1 geometry and also leaves the original
maximum draft charge retained. The atomic publisher binds its exact signed-name
receipt to the retained candidate inventory under the C8Q v5 / C8IODR1 domain;
the draft terminal state, descriptor, name and receipt are committed in one
authority transaction. A pending draft denies a signed pair; a completed G1 can be
paired independently, copying only canonical bodies while preserving candidate
metadata and source provider objects. Downgrade with draft rows or a bound
admission is denied. An unrelated ordinary sequential initial and ordinary
namespace mutation remain fenced during the pending draft. No physical deletion,
capacity release, normal runtime activation or overlay-G1→G2 continuation is
introduced in this increment. The explicit private FUSE creation entry now allocates and signs its own file
identity, opens the bounded random draft, and exposes the name only after G1
fsync confirmation. Native write and independent read-only gates are required;
ordinary runtime activation and G2 continuation remain separate.

### Initial-overlay G2 continuation

The explicit exact-target G2 writer may now advance a completed G1 unknown-length
overlay file. Preserve its original compact signed G1 and retained overlay
inventory proof before accepting the G2 admission. A distinct C8Q v6 marker and
C8IOG21 receipt domain bind the G2 named receipt to the independently validated
historical G1 overlay receipt; the ordinary streamed C8Q v4 domain is unchanged.
Every current G2 read, exact replay and signed paired restore verifies the original
G1 proof, charged draft and candidate metadata. The independent G2 pair includes
all canonical G1 and G2 bodies; the prior independent G1 pair and old provider
objects remain retained. This does not introduce deletion, quota credit, normal
activation or overlay-origin G3. The differential capability and admission
explicitly decline overlay lineages until their own G3 retention proof exists.
