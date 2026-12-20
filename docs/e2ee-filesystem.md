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
and libfuse3. Filesystem operations are translated by
`LinuxE2eeFuseOperations` into `E2eeFuseAdapter`; crypto and catalog code is
not duplicated in the callback layer. The Linux command runs in the
foreground and uses independent libfuse workers for unrelated operations.
The existing generic host uses single-threaded mode; it does not pass
`allow_other` unless explicitly requested. Links and client-side
ownership/permission changes are not supported.

The target machine must provide a compatible FUSE3 runtime, kernel FUSE
support, and a permitted absolute mount point. FUSE itself is not bundled by
the .NET application.

### Linux command (read-only by default)

`cistanas-fuse` is separate from the desktop viewer, which does not require
FUSE. The command mounts one personal or group E2EE volume as a normal Linux
directory. It does not support non-E2EE volumes. Other local users
are not granted access, and the mount is configured `noexec`, `nodev` and
`nosuid`.

On Debian/Ubuntu, install `fuse3` and `libfuse3-dev`. The host must expose
`/dev/fuse` to your user. Run the command as your regular user, not with
`sudo`, and use an empty directory you own:

```sh
mkdir -p "$HOME/cistanas-mount"
dotnet run --project CistaNAS.Fuse -- \
  https://nas.example.com alice my-volume "$HOME/cistanas-mount"
```

Enter the account, volume and (when required) E2EE sharing passwords at the
hidden prompts. The volume prompt defaults to the account password if left
empty. Passwords are not command-line arguments and the command does not
write them to disk. Use a trusted HTTPS endpoint; cleartext HTTP is only
accepted for a loopback server. The process runs in the foreground: press
Ctrl+C or run `fusermount3 -u "$HOME/cistanas-mount"` in another terminal.
Close any file manager or media player holding the mount open before
unmounting. If the server rejects the session (for example when the token
expires), the mount reports a permission error and the terminal tells you
to unmount and sign in again. It does not save credentials for automatic login.

The command decrypts reads locally and does not create a plaintext transfer
file. While a path is open, both its directory listing and attributes show
that version. If another client deletes it or replaces it with a file or
directory, reopening that path returns a busy error until the last old handle
closes. The listing then reflects the server catalog. The server may still expire old data, so
an already-open handle is not a guarantee of indefinite access.
The shared E2EE layer keeps a bounded RAM cache. By default Linux can
also use its page cache so applications that read with shared `mmap` work.
Pass `--direct-io` before the server URL to bypass Linux's file page cache;
some apps that need shared `mmap` will not work in that mode. Neither mode
prevents swap or another application from writing its own copy. The
Linux x64 CI artifact `cistanas-fuse-linux-x64` contains a framework-dependent
build (requires the .NET 10 runtime); run its `cistanas-fuse` executable with
the same four arguments.


### Opt in to Linux writes

Pass `--read-write` before the server URL to mount the same personal or group
E2EE volume read-write. This uses standard Linux FUSE3 and does not require
SMB, Samba or WSL. The mount remains private; `--read-write` always selects
direct I/O and does not create a plaintext transfer file. As with read-only
mounting, OS swap or another application's explicit copies are outside this
guarantee. Shared writable memory maps are not supported.

Individual HTTP requests on this writable mount time out after 60 seconds by
default (read-only remains 15 seconds). Set
`CISTANAS_FUSE_WRITE_TIMEOUT_SECONDS` to a whole number between 15 and 120
if the backend needs a different limit. A save may involve multiple requests;
a slow object store can still make a save take noticeably longer.

Uncommitted writes are held in RAM, not on disk. A single large save can use
memory comparable to its changed data; do not use the writable mount for
multi-gigabyte saves on memory-constrained machines.

File data stays staged until a successful `fsync` or FUSE flush (normally on
close). Applications that must detect save errors should check `fsync` before
closing. A failed write or flush invalidates that open handle; reopen the file
and retry rather than treating a later close as a saved write. If a save result
is uncertain after connection loss, first reread the committed file to
determine what was accepted. Save and close files before unmounting.
### Ordinary Linux writes (bounded profile)

For a server-encrypted or unencrypted volume, the separate
`cistanas-fuse --ordinary-read-write <server-url> <username> <volume> <mount-dir>`
mode enables small atomic file saves. It requires a server that implements
ordinary conditional PUT creation and returns the ETag of the exact committed
version. Existing default Linux behavior is unchanged. The mode uses no local
disk spool, and allows at most 8 MiB per writable handle and eight writable
handles per mount. Changing a file larger than 8 MiB requires deliberately
truncating it to start a replacement. Larger edits should use another client.

Read-only handles pin a strong content generation. Writable handles publish
once per dirty flush, with the original generation as a precondition, and
fail on a conflicting writer. Reopen after a failure. Directory creation,
removal, rename, shared mmap and names containing percent encoding are not
supported by this profile. Editors that save exclusively through an atomic
rename are therefore not supported. This ordinary mode is not E2EE; choose
`--read-write` on a personal or group E2EE volume for client-side encryption.

## macFUSE

macFUSE uses the same `E2eeFuseAdapter` and `IE2eeFuseMountHost` boundary.
`MacFuseMountHost` contains the macFUSE/libfuse3 native callback table and
lifecycle bridge, while the adapter remains unchanged. It validates the
installed `libfuse3.dylib`, keeps delegates and the adapter alive until the
native mount returns, and uses the system unmount path during cleanup. The
Linux `LTRData.FuseDotNet` host is not selected on macOS. Both hosts pass
`allow_other` only after explicit user policy approval.

## Verification

The common layer has unit coverage for v1/v2 name handling, empty and sparse
file lengths, and directory revisions/conflicts. The
Windows client and Playwright suites exercise the existing client workflow;
Linux FUSE requires a Linux host with libfuse3 and an actual mount point for
native mount testing.

### 失効した未確定アップロードの手動回収

クォータ未設定では、通信や認証の切断で中断された新規アップロードが未確定のまま残ることがあります。既存の孤児チャンク清掃は、カタログが参照している未確定アップロードを回収しません。

チャンク方式の従来型個人 E2EE ボリュームをマウントした所有者は、`POST /api/v1/e2ee/{volumeName}/gc/expired-uploads` で、自分が開始した未確定アップロードのうち、猶予期間（2 分）を過ぎて書き込みリースが失効したものを回収できます。書き込み中のデータ、確定済みファイル、他の所有者のデータは対象外です。グループボリュームや DB カタログ移行の対象ボリュームには使えません。自動清掃は追加されず、通常の保存時にこの処理は走りません。

一度に最大 16 件を確認します。レスポンスの `examinedCount` は確認件数、`removedCount` は回収件数です。削除件数が 0 件でも、`nextAfterFileId` が非 null なら、次の POST に `?afterFileId=<nextAfterFileId>` を付けて続けられます。null でその巡回は完了です。途中で状態が変わった項目を確認するには、カーソルなしで新しい巡回を開始してください。

ストレージで一部の削除が失敗すると、操作は HTTP 500 を返します。未確定の項目がすでにカタログから外れ、暗号化チャンクだけ残った場合は、ストレージ復旧後に既存の孤児チャンク清掃（`POST /api/v1/e2ee/{volumeName}/gc`）で確認・回収してください。既存の保留期間はそのまま適用されます。
