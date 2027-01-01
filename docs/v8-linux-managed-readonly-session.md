# Packaged V8 managed Linux read-only session

> **Scope:** This document records the primitive or earlier restricted profile, not the current product-wide capability. Later verified normal HTTPS writing, signed namespace operations and client mounts are described in [current V8 status (Japanese)](v8-current-status.ja.md). The safety constraints for this primitive remain applicable.

This internal session is supported only on Linux x64 with the libfuse 3.14 runtime and matching official distro development headers. It is not enabled by server startup. The Linux owner window offers an explicit read-only action only when the qualified bridge has been staged and the existing login is on exact localhost HTTPS. The standalone interactive FUSE command is unchanged.

The existing Linux FUSE CI job uses Ubuntu 24.04 and its official `libfuse3-dev` package. To build the qualified bridge for an explicit package staging directory:

```sh
sh CistaNAS.FileSystem/Fuse/Native/publish-v8-fuse314-linux-x64.sh /absolute/package-root
```

The output sits at `runtimes/linux-x64/native/v8-fuse314-linux-x64.so` under the package root. The managed session loads only this exact app-relative artifact, with no search or ABI fallback. The native entry checks libfuse runtime version and callback-table size. Nothing is copied into the system library directories.

The session is read-only and owns its exact HTTPS localhost transport, using the existing fixed physical IPv4 loopback connection and platform certificate validation. It requires a current login, independently pinned owner identity and the correct selected owner volume. A remote endpoint, writable mount, or unattended credential storage is not supported. It waits for native shutdown before disposing callback roots or returning from cancellation. This does not promise a bounded return if the underlying native attach never returns.

[Integrated native QA](https://github.com/actbit/CistaNAS/actions/runs/51192844833) exercised a generated pair through real localhost Program startup and restart, three concurrent full-file reads and nested listing, explicit stop, login cancellation, pre-cancel, and cancellation immediately after the attach observation. Both ordinary unmounts and both cancellation paths were checked for no remaining mount. Cancellation while blocked inside native attach was not tested.

## Desktop owner window

After logging in to exact `https://localhost:<port>/`, independently verify the owner signing fingerprint, select the owner volume, then enter the absolute path of an existing empty private directory and the volume password. The password field is masked and cleared immediately when mounting starts. The window indicates when the native mount is ready. Use its unmount button to await release; closing the window or ending the login cancels the session. No writer or remote mode is exposed.

[Native Linux UI QA](https://github.com/actbit/CistaNAS/actions/runs/51200416502) staged the qualified package into the test app, exercised the visible owner window against an actual generated localhost Program, and verified nested listings, matching full hashes across restart, explicit unmount, and login cancellation. This does not publish the bridge to desktop releases or automatically mount a volume.
