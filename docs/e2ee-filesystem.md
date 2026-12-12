# E2EE filesystem adapters

E2EE volumes are exposed through a client-side filesystem layer. The server
stores encrypted catalog fields and encrypted chunks only; it does not receive
the plaintext path, file name, or E2EE key.

## Architecture

`CistaNAS.FileSystem/E2eeFileSystem` is the shared implementation used by the
OS adapters. It owns:

- encrypted-name and encrypted-folder catalog resolution;
- v1 master-key and v2 GroupKey/DEK key selection;
- chunk range reads, read-modify-write, staged upload and atomic finalize;
- ciphertext SHA-256 verification before decryption;
- short-lived plaintext chunk caching with zeroization on eviction/unmount;
- write leases, local byte-range locks, revision conflicts, and crash-safe
  cleanup of unfinished uploads.

The initial filesystem contract intentionally rejects symlinks and hard links.
Path components are normalized to Unicode NFC and Windows-reserved names,
trailing dots, trailing spaces, traversal components, and NUL are rejected.

## Windows

`CistaNAS.Client/CistaNasE2eeDokanFileSystem` maps Dokan callbacks to the
shared layer. Mount setup in `MountService` constructs a fresh key ring and
zeroizes temporary exported key material after the adapter is created.

## Linux FUSE3

`CistaNAS.FileSystem/Fuse/LinuxE2eeFuseMountHost` uses `LTRData.FuseDotNet`
and libfuse3. SMB-like filesystem operations are translated by
`LinuxE2eeFuseOperations` into `E2eeFuseAdapter`; crypto and catalog code is
not duplicated in the callback layer. The host uses foreground and
single-threaded mode by default, does not pass `allow_other` unless explicitly
requested, and returns `ENOTSUP` for links and client-side ownership/permission
changes.

The target machine must provide a compatible FUSE3 runtime, kernel FUSE
support, and a permitted absolute mount point. FUSE itself is not bundled by
the .NET application.

## macFUSE

macFUSE uses the same `E2eeFuseAdapter` and `IE2eeFuseMountHost` boundary.
`MacFuseMountHost` contains the macFUSE/libfuse3 native callback table and
lifecycle bridge, while the adapter remains unchanged. It validates the
installed `libfuse3.dylib`, keeps delegates and the adapter alive until the
native mount returns, and uses the system unmount path during cleanup. The
Linux `LTRData.FuseDotNet` host is not selected on macOS. Both hosts pass
`allow_other` only after explicit user policy approval.

## Local SMB3 gateway

`E2eeSmb3Gateway` publishes the same shared layer through SMBLibrary inside the
client process. It binds to loopback by default, requires a password resolver,
rejects SMB1/SMB2 protocol modes, and requires an explicit remote-client policy
before LAN exposure is enabled. The server-side WebDAV/SMB paths continue to
reject E2EE volumes, so this gateway is the only SMB publication path for
E2EE data.

Signing and encryption cannot be disabled in the gateway options; clients and
deployment policy must still reject a negotiation that does not provide those
SMB3 protections. The gateway never forwards E2EE keys to the CistaNAS server.

## Verification

The common layer has unit coverage for v1/v2 name handling, empty and sparse
file lengths, directory revisions/conflicts, and SMB exposure policy. The
Windows client and Playwright suites exercise the existing client workflow;
Linux FUSE requires a Linux host with libfuse3 and an actual mount point for
native mount testing.
