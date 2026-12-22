# Packaged V8 managed Linux read-only session

This internal session is supported only on Linux x64 with the libfuse 3.14 runtime and matching official distro development headers. It is not enabled by desktop UI or normal startup. The standalone interactive FUSE command is unchanged.

The existing Linux FUSE CI job uses Ubuntu 24.04 and its official `libfuse3-dev` package. To build the qualified bridge for an explicit package staging directory:

```sh
sh CistaNAS.FileSystem/Fuse/Native/publish-v8-fuse314-linux-x64.sh /absolute/package-root
```

The output sits at `runtimes/linux-x64/native/v8-fuse314-linux-x64.so` under the package root. The managed session loads only this exact app-relative artifact, with no search or ABI fallback. The native entry checks libfuse runtime version and callback-table size. Nothing is copied into the system library directories.

The session is read-only and owns its exact HTTPS localhost transport, using the existing fixed physical IPv4 loopback connection and platform certificate validation. It requires a current login, independently pinned owner identity and the correct selected owner volume. A remote endpoint, writable mount, or unattended credential storage is not supported. It waits for native shutdown before disposing callback roots or returning from cancellation. This does not promise a bounded return if the underlying native attach never returns.

[Integrated native QA](https://github.com/actbit/CistaNAS/actions/runs/51192844833) exercised a generated pair through real localhost Program startup and restart, three concurrent full-file reads and nested listing, explicit stop, login cancellation, pre-cancel, and cancellation immediately after the attach observation. Both ordinary unmounts and both cancellation paths were checked for no remaining mount. Cancellation while blocked inside native attach was not tested.
