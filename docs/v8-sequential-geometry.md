# V8 sequential size and retained admission limits

The private sequential transport still uses immutable 1 MiB chunks, one
bounded in-flight body and an explicit fsync/finalize publication. The hard
logical geometry now matches the authenticated reader's 65,536 manifest rows
(64 GiB at this chunk size). Both database providers support this geometry;
downgrade refuses any retained coordinates not representable by the old
schema before changing it. This hard ceiling is not a promise of throughput
or capacity and does not itself grant admission.

The existing private default of 16 MiB per file and the original approximately
32 MiB retained sequential charge are unchanged. A trusted explicitly bound
private host can supply a larger logical and retained-byte policy; the
client obtains the named capability for the exact file generation. Each new
reservation charges the exact ciphertext geometry, including previously
retained rows, under the existing authority fence. Exact already-admitted
operations can retry without charging twice and remain bound to their
recorded coordinates. No extended-policy credit or automatic reclamation is
provided. The old named history-count limits remain. Known-length FUSE and
managed Dokan handles use the authorized maximum with the existing bounded
channel, not a whole-file allocation.

A configured extended write profile needs an explicit stopped verification
budget for large pairs; the default stopped backup limit does not silently
change. This is a private sequential replacement milestone, not general
random writes beyond the current differential geometry, arbitrary hierarchy,
or ordinary product startup activation. Those require further work.

### Scoped 4 GiB + 1 byte qualification (2027-01-02)

A later explicitly configured [native Linux FUSE/PG/S3 qualification](https://github.com/actbit/CistaNAS/actions/runs/53295591263) wrote 4,294,967,297 bytes (4097 logical pages at 1 MiB) and verified three complete native readbacks and independent retained G1–G3 full SHA values. This is evidence for that large-file profile, not a 64 GiB transfer, a default admission change, or a latency guarantee. See [current status](v8-current-status.ja.md) for timing and deployment constraints.

The [96 MiB page profile](https://github.com/actbit/CistaNAS/actions/runs/53311776312) verified native and independent G1–G3 SHA (100,663,296 bytes); fsync was 13.708/15.130/1.720 s. The G2 one-byte edit used 95 GETs (5.411 s) and 96 stages (7.953 s); the 4 GiB + 1 byte case used 4096 prior GETs (316.459 s), 4097 stages (516.210 s), and a 44.427 s final request. The G1→G2 scoped sequential bootstrap currently streams the whole authenticated predecessor; differential capability starts at G2 (target G3). Optimizing the first update requires preserving signed lineage, exact receipts, retained immutable objects and independent restore; no change to the writer gates or guarantee of throughput is implied.
