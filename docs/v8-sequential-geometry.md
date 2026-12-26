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
