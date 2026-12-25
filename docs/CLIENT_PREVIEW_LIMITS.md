# Client RAM preview limits

The RAMプレビュー設定 screen is available before login and from the connected client.
The four settings are per installation, not account/volume policy, and contain no credentials.
Windows, Linux and macOS desktop use a local JSON preference; Android uses its existing private settings.

* Encoded image: 0 retains existing 32 MiB ordinary and 8 MiB V8 defaults; 1–128 MiB sets both.
* Expanded image: 1–256 MiB, default 128 MiB (4 bytes per source pixel, max 64 Mi pixels).
* Encoded text: 0 retains 2 MiB ordinary and 64 KiB V8 defaults; 1–16384 KiB sets both.
* Aggregate app-owned buffered image/text memory: 8–1024 MiB; defaults 256 MiB desktop and 192 MiB Android.

File reservations are made before allocating/reading content. Text counts a conservative five times
encoded bytes for the UTF-16 output and decoding working buffers. Image decoding reserves the source
raster plus four scaled rasters; the view retains that reservation until its actual bitmap is disposed.
Output still has a longest-edge limit of 1600 pixels, and V8 accepts only PNG/JPEG or strict UTF-8 text.
Closing or invalidating a preview clears content and releases reservations. Lowering the aggregate setting
does not forcibly evict an active display; subsequent reservations fail until there is room.
Limits are accounting for app-owned buffers, not a guarantee about process RSS, codec internal allocations,
GC copies, renderer/GPU memory, operating-system paging or crash dumps. No plaintext/ciphertext disk cache
is introduced. Over-limit previews fail with explicit-save guidance, without silently saving anything.
Video and PDF retain their prior independent policies.
