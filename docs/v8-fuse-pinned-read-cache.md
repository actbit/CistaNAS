# Private Linux V8 pinned read handles and RAM cache

The opt-in verified owner mount obtains a generation-pinned descriptor for
read opens without opening a save coordinator or downloading the full
baseline. Reads remain within the existing authenticated read-at limits.
Read-only fsync and close do not publish. Write opens retain the existing
4,194,128-byte plaintext limit (four bounded ciphertext chunks): this is
not an enlargement of write admission or support for a streaming writer.

Only this private read path opts in to one authenticated plaintext chunk
at a time in RAM. A chunk never crosses a file, pinned generation, ordinal
or login context. At most 1 MiB is retained per handle and at most 32 MiB
across participating caches; temporary reader/crypto buffers, the caller,
and RSS are not included in these retained-byte caps. Cache policy uses
an absolute two-second monotonic lifetime, not time since last hit; also
clears on ordinal change, local logout, close, or disposal. No disk cache
is written. An already-open handle can still read authenticated cached
bytes until expiry; it does not re-query the server on a hit, so a remote
change/revocation is observed on the next miss or expiry, not immediately.
Local logout cancels and clears the in-memory cache immediately.

On the same isolated Linux FUSE/Kestrel TLS/SQLite generated 2,097,189-byte
read/seek/remount scenario, the uncached reader sent 517 chunk GETs and the
cached reader sent 6, including an extra TTL-expiry check. Open fetched
zero file-body chunks; the tail seek fetched only its ordinal and the
whole remounted SHA-256 matched. The cached run retained 1,048,532
plaintext bytes at the sampled cache high-water mark; this is not a
process memory benchmark. Synthetic only; no production routes,
automatic mount, client-wide cache default, or activation.
