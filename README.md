# CistaNAS

> 🌐 English | [日本語](./README.ja.md)

> **E2EE requirement: viewing must not write plaintext files to local storage.** The built-in desktop and Android viewers also do not cache encrypted file contents on disk during normal viewing.

Encrypted NAS application built with .NET 10 + ASP.NET Core + Blazor Interactive Server rendering.

Volume-level encryption (server-side AES-XTS; personal E2EE AES-256-GCM; new V7 group E2EE ChaCha20-Poly1305), multi-user key management, journaling, media streaming, WebDAV, and a Dokan.NET client.

> **The web UI is not recommended beyond initial setup, initial administrator registration, and sign-in.** Existing web features remain available, but use the [desktop viewer](docs/desktop-viewer.md) or Android app for routine file operations and previews, especially for sensitive files.

## V8 status

New group-volume creation defaults to V8 in the desktop, Android and browser clients, including on an unprepared server. The client shows preparation guidance when V8 creation is unavailable; legacy creation requires an explicit separate choice. Existing V7 volumes remain usable on the same server without automatic migration. Prepared mixed-writer deployments expose signed V8 creation and ordinary HTTPS file writes. Standard SQLite/local and explicitly qualified PostgreSQL/S3 require different preparation and independent recovery checks. An unprepared deployment must not silently fall back to unsafe writes. Prepared Standard SQLite/local now permits signature registration, receiver-slot definition, signed edits to receiver-slot policies, including attached slots on retained-history-capable servers, and attachment creation/revocation through ordinary HTTPS subject to the active writer claim and both storage markers. Policy edits preserve the existing KEM key and require the exact current signed policy generation and digest. Desktop, Android and browser expose unused-slot editing when the authenticated server advertises the original capability, and active-slot editing only when the exact retained-history capability is also advertised. All updated owner pins must be independently reconfirmed; the existing slot password and KEM key are not rotated. The actual packaged Chromium setup, edit, signed readback and independent file restore passed in #500 (24/24 CI). Native Windows and Chromium both passed ordinary unused-slot edit, signed policy/KEM readback and independent restore in #502 (CI 24/24). The retained-policy server API keeps existing attachments tied to their exact signed historical generation when policy is edited; it refuses new grants or revoked replays under old policy. #505 verified the active edit and independent signed-policy/group-key/file restoration on native Windows and packaged Chromium (CI 24/24; browser 54/54). #504 merged the isolated unused-/active-slot Android test fixture after integrated CI 24/24 and both APK builds. [#524](https://github.com/actbit/CistaNAS/pull/524) then passed actual hosted Android emulator actions for both unused and attached slot edits, same KEM, signed readback, logout and three independent V7/V8 restore generations with exact current and retained policy signatures ([emulator 1/1](https://github.com/actbit/CistaNAS/actions/runs/53289152103), [CI 24/24](https://github.com/actbit/CistaNAS/actions/runs/53289192713)). The captured protected screens were black; visual layout and physical-device coverage remain separate. Policy edits do not revoke existing attachments; revoke explicitly. The new capacity must be at least the active attachment count. The prepared standard optional vault uses account-specific opt-in consent (off by default), opaque encrypted envelopes and manual unlock, with the same active claim and marker checks. Device-specific vault UI qualification and independent PG/S3 recovery activation remain work in progress.

HTTP-bound annotated request DTOs are validated by the .NET 10 Minimal API validation pipeline (#509); invalid declared values produce HTTP 400 before the handler. New credential creation/change retains explicit length limits; existing credentials are still verified using the existing authentication, authorization and unwrap paths so older accounts and volume contents remain accessible. This is not a change to the V8 writer admission or independent recovery requirements.

Successful authentication must also persist the failed-access counter reset before token issuance; otherwise normal and V3/V4 login refuse the request (#520). Native SQLite and PostgreSQL regression checks preserve existing lockout and security-stamp behavior. The dedicated Linux FUSE interruption test (#522) verifies that an unconfirmed handle write cannot replace confirmed contents after a forced process exit and remount. The prepared PostgreSQL/S3 Chromium receiver loop (#521) checks 50 PNG previews and 100 text previews with exact display checks, no writes/downloads during the loop, and an independent restore. The [seven-profile storage/recipient qualification](https://github.com/actbit/CistaNAS/actions/runs/53290816968) also passed real SQLite and PostgreSQL disk exhaustion, conditional S3 collisions, exact capacity boundaries, two independent authenticated sessions and independent restore. The [four-profile fault qualification](https://github.com/actbit/CistaNAS/actions/runs/53288677951) passed database/store faults and exact retry. These scoped checks are not full release qualification.

Further scoped checks passed [PG/S3 capacity competition](https://github.com/actbit/CistaNAS/actions/runs/53295597043), [SQLite](https://github.com/actbit/CistaNAS/actions/runs/53298516855) and [PG/S3](https://github.com/actbit/CistaNAS/actions/runs/53298511711) out-of-order saves, and [#526](https://github.com/actbit/CistaNAS/pull/526) actual [Linux FUSE](https://github.com/actbit/CistaNAS/actions/runs/53304962930) / [Windows Dokan](https://github.com/actbit/CistaNAS/actions/runs/53304962896) competing writes with independently restored G1–G3. A [4 GiB + 1 byte](https://github.com/actbit/CistaNAS/actions/runs/53295591263) Linux FUSE/PG/S3 file passed three generations and independent full SHA checks. This was an explicitly qualified large-file profile, not a default size or performance guarantee. The 4 GiB qualification observed long fsync and read times; see the current status.

Subsequent [PG/S3 root-boundary](https://github.com/actbit/CistaNAS/actions/runs/53308562109) and [SQLite pinned/replay](https://github.com/actbit/CistaNAS/actions/runs/53308568732) checks on `f859aa389` verified 64 roots with the 65th refused before a write, and retained G1/G2 reads, exact replay receipts and independent SHA. [S3 actual ENOSPC](https://github.com/actbit/CistaNAS/actions/runs/53311772158) preserved the prior committed state on both attempts; the first run failed on G2's immediate post-capacity-release HTTP 500, while the unmodified rerun completed exact ciphertext retry and independent G1/G2 plus current G3 verification. Recovery latency remains unqualified. The [96 MiB profile](https://github.com/actbit/CistaNAS/actions/runs/53311776312) also passed all three independent generation checks; the first update remains a full sequential bootstrap, not a differential save.

[Capacity retry diagnostics #529](https://github.com/actbit/CistaNAS/pull/529) change test code only, preserving the immediate retry and its HTTP 200 assertion. The [initial and update capacity test](https://github.com/actbit/CistaNAS/actions/runs/53322470137) passed 3/3 with both retries returning HTTP 200. The [four DB/S3 profiles on master `2b53b936`](https://github.com/actbit/CistaNAS/actions/runs/53329474144) passed 14/14 TRX results: actual SQLite pre/post-commit disconnection, read-only, lock and ENOSPC, PostgreSQL read-only and lost post-commit response, S3 ENOSPC and native GUI checks. Pre-commit failures preserved G1 without a receipt; committed response loss retained the same receipt; exact replay and independent restored hashes matched. The immediate S3 update retry returned HTTP 200 again. The new non-200 diagnostic was not exercised; the earlier failure cause and recovery latency remain unproven. No production retry, writer gate or recovery feature changed.

- [V8 design (Japanese)](docs/CistaNAS-v8-volume-slots-design.md)
- [Current capabilities, admission and recovery constraints (Japanese)](docs/v8-current-status.ja.md)
- [Documentation index](docs/README.md)

## E2EE: local storage rules

- **No implicit plaintext writes.** Opening or previewing an E2EE file in CistaNAS must not persist decrypted content to a local file, temporary directory, or disk cache. Performance and compatibility are not exceptions: if a viewer needs a plaintext file, that preview is unsupported.
- **No native disk cache for file contents.** During normal built-in viewing, the desktop and Android clients read file content on demand and buffer it in memory. Neither downloaded ciphertext nor decrypted file contents are cached on disk by the viewer. This applies to file contents, not saved app settings or protected key material.
- **Desktop preview read-ahead.** One RAM window (up to 128 KiB) coalesces small sequential reads regardless of file type. A seek or close discards it. Freshness defaults to 1 second from fetch. Set `CISTANAS_PREVIEW_READ_AHEAD_TTL_MS` (0 disables it; maximum 2000 ms); `CISTANAS_VIDEO_READ_AHEAD_TTL_MS` remains a fallback when the new variable is unset. Each refill checks the file version and authorization. No file content is persisted by the viewer.
- **Explicit saves and system limits.** A user can explicitly download or export a plaintext copy. After mounting, other apps can save their own copies or thumbnails. OS swap, hibernation, and crash dumps are outside CistaNAS's control. For sensitive viewing, use the [built-in desktop viewer without mounting](docs/desktop-viewer.md) or the Android app.

### Uploading from Android

Open a personal E2EE or V7 group folder, then tap **アップロード** and choose one file in the
Android document picker. CistaNAS streams the selected file, encrypts individual chunks in memory,
and adds it to the folder only after the server commits the entire upload. It neither creates a
plaintext staging file nor caches ciphertext on disk. The Android document provider manages
the original file and may use its own storage.

Upload does not overwrite existing files or folders. It requires a provider that reports a file size
and a server that supports staged E2EE uploads with catalog revision checks. Upload is not available
for server-encrypted volumes in this app: the existing server upload API can replace files.

## Features

- **Volume encryption** — Transparent sector-level encryption with AES-XTS (IEEE 1619). Unencrypted volumes can also be created
- **Chunk-based storage** — `volume.dat` is split into chunks and stored on S3/R2 etc., removing the need for local disk on the VPS. Supports both server-side encryption and E2EE
- **E2EE (End-to-End Encryption)** — Client-side chunk encryption: AES-256-GCM for personal E2EE, ChaCha20-Poly1305 for file contents in new V7 groups. The server stores encrypted file contents
- **Random master keys** — Each new encrypted volume gets a fresh master key from a cryptographically secure random number generator. The password derives a separate key-encryption key (KEK) to wrap the master key; reusing a password does not reuse a master key. Server-encrypted volumes generate it on the server; personal E2EE and V7 group owner keys are generated on the client. [Key generation details](docs/master-key-generation.md)
- **Multi-user key management** — Each user wraps the master key with an independent Argon2id+PBKDF2 → KEK. Password changes re-wrap only the target user's entry
- **Shared volumes** — Owners can grant/revoke access to other users, with group-level access control
- **Media streaming** — In-app media playback. Regular volumes support HTTP Range; browser E2EE previews are limited to audio and video supported by MediaSource
- **Clients** — Browser (Blazor + Web Crypto API), Windows (Dokan.NET virtual filesystem), Android, WebDAV (rclone / RCX)
- **Built-in viewers** — Windows previews mounted images and text in RAM. Android displays images, text, video, audio and PDF (Android 8+ for PDF), reading encrypted chunks or HTTP ranges on demand without decrypted file caches or external app sharing
- **Journaling** — Crash recovery for write operations
- **CistaNAS v7 group transport format** — Uses Camellia-256-CCM as a group-authorized client–server transport wrapper and stores the inner E2EE chunks unchanged in S3
- **WebDAV** — Direct access from external clients
- **REST API** — `/api/v1` provides volume, file, auth, E2EE, and streaming endpoints
- **Setup wizard** — Creates the admin user on first launch
- **Cloud-ready** — Containerized (Docker) + cloud storage (S3 / Azure Blob / GCS) + Kubernetes manifests

On Android, save several named server addresses on the connection screen. Use **Log out and change server** from the volume list to switch. Only the profile name and server origin are saved (HTTPS is recommended; URL paths are unsupported). Each connection requires a fresh sign-in, and switching clears local session keys. When unlocking a volume, enter any required volume or E2EE key password separately. On upgrade, the previously saved server address is imported as the first profile.

## Solution Structure

| Project | Role |
|---|---|
| `CistaNAS.AppHost` | .NET Aspire orchestration |
| `CistaNAS.Web` | Blazor WebUI + REST API + WebDAV (single process) |
| `CistaNAS.Client` | Dokan.NET Windows virtual filesystem client |
| `CistaNAS.Mobile.Core` | Platform-independent Android logic and streaming readers |
| `CistaNAS.Mobile` | Android client with built-in viewers and create-only E2EE upload |
| `CistaNAS.ServiceDefaults` | Aspire shared settings (telemetry, health checks) |
| `CistaNAS.Tests` | xUnit tests |

Linux and macOS: [mount-free desktop viewer](docs/desktop-viewer.md). Windows drive mounting still uses Dokan.

Optional: [read-only Linux FUSE mount](docs/e2ee-filesystem.md#read-only-linux-command) for E2EE volumes. The desktop viewer works without mounting.
Ordinary volumes can opt in to [bounded Linux FUSE writes](docs/e2ee-filesystem.md#ordinary-linux-writes-bounded-profile) for small files. Editors that save by renaming a temporary file are not supported by this profile.

## Storage Providers

The storage backend for metadata (volume headers, catalogs, journals) is swappable. User and group information is stored in a DB (SQLite / PostgreSQL).

### Volume data placement

| Storage mode | volume.dat location | Target |
|---|---|---|
| `local` (default) | Local disk | Optimal for AES-XTS random access |
| `chunk` | Split into chunks on S3/R2 | No local disk required; Range-capable streaming |

With `ChunkStorage: "auto"`, the system automatically switches to chunk mode when using a cloud storage provider such as S3/R2.

| Provider | Setting | Metadata backend |
|---|---|---|
| `local` (default) | `local` | Local filesystem (`DataRoot`) |
| S3 | `s3` | AWS S3 or S3-compatible (bundled option for new setups: SeaweedFS) |
| Azure Blob | `azureblob` | Azure Blob Storage |
| GCS | `gcs` | Google Cloud Storage (ADC auth) |

## Architecture

```
Pages (Blazor) / API Endpoints / WebDAV Handler
  └ Request handling & response
Services
  └ Business logic
      VolumeService          Volume create/mount/lock/access control (Singleton)
      FileService            File CRUD/listing/chunk storage (Scoped)
      E2eeFileService        Catalog & chunk management for E2EE volumes (Scoped)
      StreamingTokenService  Short-lived token for media streaming (Singleton)
      JournalService         Journaling & recovery (Scoped)
      AuthService            Auth & JWT issuance (Scoped)
      AccountService         User management (Scoped) — wraps ASP.NET Core Identity
      GroupService           Group management (Scoped) — uses EF Core
      InvitationService      Invitation code management (Singleton)
Crypto / Volume / Journal
  └ Low-level implementation
      AesXtsStream           AES-XTS seekable stream (for local volume.dat)
      AesXtsTransform        AES-XTS buffer-level transform (for chunk encryption)
      ChunkEncryptor         Per-chunk AES-XTS encrypt/decrypt helper
      E2eeCrypto             AES-256-GCM / ChaCha20-Poly1305 chunk encryption (Client)
      PasswordHasher         ASP.NET Identity password hashing (legacy PBKDF2 compat)
      KeyDerivation          Argon2id + PBKDF2 composite KEK derivation (RFC 9106)
Storage
  └ Storage abstraction
      IStorageProvider       Metadata backend (local / S3 / Azure Blob / GCS)
      IChunkStore            Chunk-based object storage (for chunk mode)
      S3ChunkStore           Chunk store implementation delegating to IStorageProvider
Helpers
  └ MediaHelper             MIME type & media kind detection
```

## Prerequisites

- .NET 10 SDK
- Dokan driver (only if using the Dokan.NET client)

## Run

```bash
dotnet run --project CistaNAS.AppHost
```

On first launch you will be redirected to `/setup` to create the admin user.

### Launch with SeaweedFS (optional S3 storage for new setups)

Local storage remains the default. For a fresh standalone S3 setup, use the SeaweedFS
Compose example below. With Aspire, set `SEAWEEDFS_ACCESS_KEY` and
`SEAWEEDFS_SECRET_KEY` to dedicated, randomly generated credentials, then run:

```bash
ENABLE_SEAWEEDFS=true dotnet run --project CistaNAS.AppHost
```

Aspire keeps SeaweedFS objects in `seaweedfs-data` and uses a separate
`data-seaweedfs` application state directory. Do not enable both bundled providers.

### Keep an existing RustFS deployment (legacy)

Keep the existing Compose overlay or Aspire flag when upgrading a RustFS setup.
Updating CistaNAS does not transfer or delete objects or change an existing endpoint.
Do not repoint an existing installation without making and verifying a separate migration.
External S3-compatible endpoints are still supported.

Setting the `ENABLE_RUSTFS=true` environment variable makes Aspire start a RustFS container and automatically switch the webfrontend to the S3 backend. The default (unset) uses local storage with no production impact.

Docker is required. Aspire pulls the official community image
[`rustfs/rustfs:1.0.7`](https://github.com/rustfs/rustfs) on first use. To use another pinned or
private image, set `RUSTFS_IMAGE` before starting the AppHost or the integration tests.

```bash
# Via environment variable
ENABLE_RUSTFS=true dotnet run --project CistaNAS.AppHost

# Or via command-line argument
dotnet run --project CistaNAS.AppHost -- --ENABLE_RUSTFS true
```

Open the RustFS console endpoint shown in the Aspire dashboard (credentials: `cistanas-dev-admin` / `cistanas-dev-secret-2026`). Set `RUSTFS_ACCESS_KEY` and `RUSTFS_SECRET_KEY` to replace these development credentials before exposing the service outside a trusted development environment.

Normal AppHost launches retain the `rustfs-data` Docker volume. Integration tests remove this mount
and use a disposable container layer, checking that their bucket starts empty. Historical test data
already in `rustfs-data` is retained; upgrading does not delete that volume or its objects. A legacy
S3-compatible service's on-disk volume is not automatically converted; migrate objects through the
S3 API before switching if existing data must be preserved.
Each fixture labels its own containers with a random identifier and removes those containers and
their anonymous volumes on teardown, including when Aspire leaves a session container running.

### Standalone launch (without Aspire)

```bash
dotnet run --project CistaNAS.Web
```

### Dokan.NET client

For Windows editor compatibility, see [atomic overwrite saves and limitations](docs/windows-dokan-save.md).

```bash
dotnet run --project CistaNAS.Client -- <serverUrl> <username> <password> <mountPoint> [volumeName]

# Example
dotnet run --project CistaNAS.Client -- https://localhost:5001 admin mypassword Z: my-e2ee-vol
```

Supports shared E2EE v2: members derive their ECDH identity key **deterministically** from
`username + E2EE Key Password + identity salt + derivation version` (P-256 scalar via
Argon2id/PBKDF2 KDF + HKDF domain separation + HMAC rejection sampling — see
`CistaNAS.Shared/Crypto/EcdhIdentityKey.cs`). The private key exists **only in RAM** for the
duration of the mount/unwrap operation and is zeroized afterwards; it is never persisted on
any client (no DPAPI blob, no localStorage, no secure store). The server stores only the
public key, the non-secret identity salt, and the derivation version. The client's share
dialog performs TOFU pin verification for ECDH grants and rotates the GroupKey as part of a
revoke. Users can be barred from sharing via the per-user/global `SharingEnabled` toggle
(revoke always remains possible); private E2EE volumes keep working when sharing is disabled.

## Configuration

Configure under the `CistaNas` section of `appsettings.json`.

```json
{
  "CistaNas": {
    "DataRoot": "data",
    "Database": {
      "Provider": "sqlite",
      "ConnectionString": null,
      "KeepAliveIntervalSeconds": 300,
      "BucketOrContainer": null,
      "RegionOrConnectionString": null,
      "EndpointOverride": null,
      "BlobKey": "cista.db"
    },
    "Storage": {
      "Provider": "local",
      "BucketOrContainer": null,
      "RegionOrConnectionString": null,
      "EndpointOverride": null,
      "PathPrefix": null,
      "S3ConditionalRequests": {
        "PutIfNoneMatch": true,
        "PutIfMatch": true,
        "DeleteIfMatch": true
      },
      "VolumeDataPath": null
    },
    "Jwt": {
      "Issuer": "CistaNAS",
      "Audience": "CistaNAS",
      "SigningKey": null,
      "AccessTokenMinutes": 60
    },
    "Auth": {
      "Pbkdf2Iterations": 210000
    },
    "V7": {
      "Enabled": true,
      "CamelliaCcmValidated": true,
      "SecretProtectorPurpose": "CistaNAS/v7/group-transport-key"
    },
    "Volume": {
      "SectorSize": 4096,
      "KdfIterations": 600000,
      "DefaultEncryptionMode": "server",
      "E2eeChunkSize": 1048576,
      "ChunkStorage": "local",
      "ServerChunkSize": 4194304
    },
    "Backup": {
      "Enabled": false,
      "DestinationPath": "/mnt/cistanas-backup",
      "IntervalHours": 24,
      "RetentionCount": 7,
      "IncludeDatabase": true,
      "VerifyAfterWrite": true
    }
  }
}
```

| Key | Description |
|---|---|
| `DataRoot` | Data location in local mode |
| `Database:Provider` | `"sqlite"` / `"postgresql"` / `"s3"` / `"azureblob"` / `"gcs"` |
| `Database:ConnectionString` | PostgreSQL: connection string. SQLite: file path (null → `DataRoot/cista.db`) |
| `Database:KeepAliveIntervalSeconds` | Interval for `SELECT 1` against PostgreSQL-compatible databases such as CockroachDB (default 300; `0` disables) |
| `Database:BucketOrContainer` | S3/Blob/GCS: bucket/container name |
| `Database:RegionOrConnectionString` | S3: region, Azure: connection string |
| `Database:EndpointOverride` | S3: endpoint override (for RustFS or another S3-compatible service) |
| `Database:BlobKey` | DB file path within object storage (default `cista.db`) |
| `Storage:Provider` | `"local"` / `"s3"` / `"azureblob"` / `"gcs"` |
| `Storage:BucketOrContainer` | S3: bucket name, Azure: container name, GCS: bucket name |
| `Storage:RegionOrConnectionString` | S3: region, Azure: connection string |
| `Storage:EndpointOverride` | S3: endpoint override (for RustFS / LocalStack) |
| `Storage:PathPrefix` | Path prefix within the bucket/container |
| `Storage:S3ConditionalRequests:PutIfNoneMatch` | `PUT If-None-Match: *` when acquiring an S3 lock. Default `true` |
| `Storage:S3ConditionalRequests:PutIfMatch` | `PUT If-Match: ETag` when renewing an S3 lock. Default `true` |
| `Storage:S3ConditionalRequests:DeleteIfMatch` | `DELETE If-Match: ETag` when releasing or removing an expired S3 lock. Default `true`; set to `false` for S3-compatible services with unknown support |
| `Storage:VolumeDataPath` | Local path for volume.dat (PV mount path on K8s). Defaults to `DataRoot` |
| `Jwt:SigningKey` | Randomly generated per launch if unset (tokens invalidated on restart) |
| `Jwt:AccessTokenMinutes` | Access token lifetime in minutes |
| `Auth:Argon2MemoryKiB` | Login hash Argon2id memory in KiB (default 65,536 = 64 MiB) |
| `Auth:Argon2TimeCost` | Login hash Argon2id passes (default 4) |
| `Auth:Argon2Parallelism` | Login hash Argon2id parallelism (default 4) |
| `Auth:Pbkdf2Iterations` | (Legacy) PBKDF2 iterations for old password hashes; new hashes use Argon2id |
| `V7:Enabled` | Enable the v7 hybrid-KEM group transport API (default `true`) |
| `V7:MaxConcurrentTransfers` | Concurrent v7 chunk transfers per server process (default 2) |
| `V7:MaxTransferMemoryMiB` | Server-side v7 transfer memory budget in MiB (default 512; minimum 256) |
| `V7:TransferWaitSeconds` | Maximum time to acquire a v7 transfer slot (default 5 seconds) |
| `V7:TransferTimeoutSeconds` | v7 transfer deadline including body I/O (default 120 seconds) |
| `V7:RestoreId` | External recovery GUID shared by all nodes after a v7 restore |
| `V7:CamelliaCcmValidated` | Enable client–server Camellia-256-CCM for v7 (default `true`) |
| `V7:SecretProtectorPurpose` | ASP.NET Data Protection purpose for server-protected v7 group transport keys |
| `Volume:SectorSize` | AES-XTS sector size (multiple of 16) |
| `Volume:KdfAlgorithm` | KEK derivation algorithm: `argon2id` (Argon2id+PBKDF2 composite, default) or `argon2id-raw` (Argon2id only, RFC 9106 standard composition) |
| `Volume:KdfMemoryKiB` | KEK derivation Argon2id memory in KiB (default 65,536 = 64 MiB) |
| `Volume:KdfTimeCost` | KEK derivation Argon2id passes (default 4) |
| `Volume:KdfParallelism` | KEK derivation Argon2id parallelism (default 4) |
| `Volume:KdfIterations` | PBKDF2 iterations for the second KDF stage (default 600,000; unused when `Volume:KdfAlgorithm` = `argon2id-raw`) |
| `Volume:DefaultEncryptionMode` | Default encryption mode (`server` / `e2ee` / `none`) |
| `Volume:E2eeChunkSize` | E2EE chunk size in bytes (default 1 MiB) |
| `Volume:ChunkStorage` | Chunk storage mode (`local` = always volume.dat / `auto` = auto-chunk on S3) |
| `Volume:ServerChunkSize` | Server-side chunk size in chunk mode (default 4 MiB) |
| `Volume:ChunkGcHoldHours` | Hold time before an orphan chunk becomes deletable (default 24 hours) |
| `Volume:ChunkGcIntervalMinutes` | Automatic orphan-chunk GC interval (default 60 minutes) |
| `Volume:ChunkGcEnabled` | Enable automatic orphan-chunk GC (default true) |
| `Volume:IntegrityAuditIntervalMinutes` | Background integrity-audit interval (default 15 minutes) |
| `Volume:IntegrityAuditBatchSize` | Files checked per background-audit cycle (default 32) |
| `Auth:JwtSecurityStampCacheSeconds` | JWT revocation checks the database on each request by default (0). A positive value is only used for single-process local SQLite; shared database providers ignore it. |
| `Backup:Enabled` | Enable generation-managed automatic backups (default false) |
| `Backup:DestinationPath` | Backup destination; relative paths are resolved from `DataRoot`. A separate disk/mount is recommended |
| `Backup:IntervalHours` | Automatic-backup interval in hours (default 24) |
| `Backup:RetentionCount` | Number of completed generations to keep (default 7) |
| `Backup:IncludeDatabase` | Include a consistent SQLite snapshot (default true); PostgreSQL still requires a separate `pg_dump` |
| `Backup:VerifyAfterWrite` | Read back and verify files with SHA-256 after writing (default true) |
| `Database:SyncFailureAlertThreshold` | Consecutive cloud-SQLite failures before a warning log (default 3) |
| `Database:SyncAlertWebhookUrl` | Optional HTTP(S) endpoint for cloud-SQLite failure/recovery notifications |
| `Database:SyncAlertWebhookTimeoutSeconds` | Webhook request timeout (default 10 seconds) |

### Data Protection key storage

The server stores its ASP.NET Core Data Protection key ring in the configured database. Keep that database across container replacement, and protect its contents and backups as secret material. The application does not encrypt newly stored key-ring XML itself; use database or filesystem encryption and restrict database access.

For upgrades, a readable key ring in ASP.NET Core's default filesystem location is imported when the table is empty. If the old deployment used a different directory, set `CistaNas:Database:LegacyDataProtectionKeysPath` to a directory containing the original key XML before starting the update (mount it read-only in Docker). Keep any original certificate or OS credentials needed to decrypt those XML files and remove the import setting after successful verification. Keys that only existed in a past process's memory cannot be recovered from encrypted records.

### Automatic backups

Set `Backup:Enabled=true` and `Backup:DestinationPath` to start scheduled backups after
server startup. Administrators can inspect the status and run a backup immediately from the
Settings page. Each generation is written to a staging directory and atomically published;
the generation contains a manifest with SHA-256 hashes for every stored object. SQLite is
snapshotted with the SQLite backup API, including WAL state, instead of copying a live DB file.

An abrupt server stop can leave a `.in-progress-*` directory in the backup destination.
It is not a completed generation: the backup list and retention policy ignore it. Do not
restore from it, even if it contains a manifest. Rerun the backup and verify the new
published generation. To reclaim space from an abandoned staging directory, first make
sure no server or backup job can still write to that destination, including on other hosts.
Only remove the confirmed abandoned staging directory, not any published generation.

Keeping the destination under `DataRoot` is supported, but it does not protect against a
failure of the same disk. Production deployments should use a separate disk, mount, or host.
PostgreSQL is not dumped by the application; schedule `pg_dump` separately.

The automatic backup currently performs hash verification but does not enable capacity-heavy
parity/Reed–Solomon error-correction data. If error correction is added, it will be an optional
per-backup-generation feature with a configurable storage overhead.

## How Encryption Works

### Server-side encryption (AES-XTS)

```
Login password
  └ Argon2id(password, SHA256(username) || salt, t=4, m=64MiB, p=4)   [RFC 9106]
      └ PBKDF2-SHA256(argon2out, SHA256(username) || salt, 600,000) → KEK
          └ AES-256-GCM unwraps the master key
          └ Master key (64B) encrypts/decrypts AES-XTS volume data
```

`Volume:KdfAlgorithm = "argon2id-raw"` switches new volume creation to the Argon2id-only
composition (`KEK = Argon2id(...)` directly, no PBKDF2 second stage). The KDF algorithm is
persisted per volume header, so existing volumes keep their original derivation either way.

#### Local mode (volume.dat)

An AES-XTS stream transparently seeks and writes encrypted data directly to volume.dat.

#### Chunk mode (S3/R2)

```
Upload → Split file into chunks (4 MiB default)
       → Encrypt each chunk with AES-XTS (nonce = chunkIndex × sectorsPerChunk)
       → IChunkStore → S3 PUT "{volume}/chunks/{file}/{index}"

Download → S3 GET → ChunkedReadStream (Seekable + Range support)
         → Lazy fetch + per-chunk decryption (only one chunk held in memory)
```

- Cross-chunk nonce uniqueness: `firstSectorIndex = chunkIndex × (chunkSize / sectorSize)`
- Sector indices never collide across the whole volume, so this is compatible with stream mode
- For E2EE volumes in chunk mode, the encrypted blob is stored on S3 as-is (no server-side encryption needed)

### E2EE (End-to-End Encryption)

The AES-256-GCM example below describes personal E2EE. Newly created V7 group volumes use ChaCha20-Poly1305 for file contents; see [V7 group sharing](#cistanas-v7-group-sharing).

```
User password
  └ Argon2id(password, SHA256(username) || salt, t=4, m=64MiB, p=4)   [RFC 9106]
      └ PBKDF2-SHA256(argon2out, SHA256(username) || salt, 600,000) → KEK (32B)
          └ AES-256-GCM wrap/unwrap of the master key
          └ Master key (32B) is generated and held only on the client

Per file:
  HKDF-SHA256(masterKey, fileSalt, "cista-file-key") → FileKey (32B)
    └ Per chunk:
        Nonce = 12 random bytes generated independently for each chunk encryption
        AES-256-GCM(plaintext, nonce, AAD=chunkIndex || revision) → Ciphertext + Tag
```

#### Chunk format

```
Chunk 0: [FileSalt (16B)] [Nonce (12B)] [Ciphertext] [Tag (16B)]
Chunk N: [Nonce (12B)] [Ciphertext] [Tag (16B)]
```

- Chunk size: 1 MiB (configurable)
- Streaming-friendly: read/write per chunk
- Filenames are also encrypted with AES-256-GCM (Base64 encoded)

#### E2EE security properties

- **Master key is generated only on the client** and never sent to the server
- **Each chunk stores an independent random nonce** — prevents nonce reuse across rewrites
- **Authenticated encryption** — integrity guaranteed via AES-256-GCM / ChaCha20-Poly1305
- **Safe even on server compromise** — only encrypted data and wrapped keys can leak
- **Unrecoverable if password is lost** — keys exist only on the client

### Shared E2EE (crypto format v2)

Single-owner E2EE volumes (above) can be upgraded to **shared v2** when the owner grants
access to another user. v2 introduces a GroupKey with epochs and per-file random DEKs
(`CryptoFormatVersion`-style discrimination: a file with `KeyEpoch == 0` is v1/masterKey
format, `KeyEpoch >= 1` is v2 format).

```
GroupKey (32B, one per epoch, generated on the client)
  └ ECIES (ECDH + HKDF + AES-256-GCM) wrap per member — using the member's public key
      └ Per file:
          DEK (32B, CSPRNG, one per file)
            └ AES-256-GCM wrap by the GroupKey of the file's epoch (WrappedFileKey)
                └ Per chunk:
                    Nonce = 12 random bytes generated independently for each chunk encryption
                    AES-256-GCM(plaintext, nonce,
                        AAD = "CISTAV2\x01" || volumeId || fileId || chunkIndex || revision || keyEpoch)
```

- **Filenames** are encrypted with the GroupKey of the file's epoch (not the master key)
- **AAD binding** — every v2 ciphertext binds `volumeId`, `fileId`, `chunkIndex`,
  `revision`, and `keyEpoch`, so ciphertexts cannot be replayed across files, chunks,
  revisions, or key generations. GroupKey wraps additionally bind `volumeId` and `username`
- **Epoch migration** — re-uploading a file re-wraps its DEK into the current GroupKey
  (chunk bodies are never re-encrypted for this)

#### Trust model (public key pinning, TOFU)

- Each user publishes an E2EE public key to the server; the server is an untrusted key directory
- The **first time** a client uses a user's public key it stores a trust anchor —
  `SHA-256(publicKeyRaw)` fingerprint — **locally only** (browser: IndexedDB,
  Desktop: `%APPDATA%/CistaNAS/ecdh_pins_<user>.json`; fingerprints are not secret so they are
  stored without encryption, but never sent to the server). The server never sees pins or
  fingerprints. The mobile app currently has no share UI and therefore performs no pin checks
- On every later use (share / rotate / wrap) the fingerprint is re-verified. On mismatch the
  operation is **aborted** and the user is warned: *"The encryption public key has changed from
  the one previously seen. This may indicate server compromise or a key rotation."*
- The client **never trusts a new key automatically**. Updating a pin requires an explicit
  user action ("trust new key"), and the interrupted operation is not silently retried

#### Membership changes

- **Grant (member added)** — the owner wraps the **current** epoch GroupKey for the new
  member. No rotation happens; the new member can read data of the current epoch and later,
  and cannot read files wrapped in older epochs
- **Revoke (member removed)** — the owner generates a **new GroupKey (epoch n+1)**, wraps it
  only for the remaining members, and the server atomically registers the new epoch and
  deletes every key entry of the removed user. File DEKs are re-wrapped to the new epoch
  (bodies unchanged); old epochs are retained so remaining members can still read older files

#### Revoke semantics (important)

- Revocation is **not retroactive**: a removed member may have already downloaded/decrypted
  data while they had access. CistaNAS cannot undo that
- The server denies the removed member further API access. A fresh file created with a new
  random DEK under the new GroupKey is cryptographically isolated from the removed member.
- **Re-wrapping is not file-key rotation.** Existing files keep the same DEK. A removed member
  who cached that DEK (or the old GroupKey and old file-key wrap) can still decrypt later
  ciphertext updates to that file if they obtain the ciphertext through another route.
  Changing the epoch/AAD or wrapping the same DEK again does not prevent this.
- To isolate later content, remaining members must create a **new file ID, random DEK and salt**,
  re-encrypt the entire file, and only remove the original after the new file is finalized and
  verified. Re-upload through the browser creates a new file identity;
  editing an existing file through Dokan does not replace its DEK. Legacy v1 volumes reuse the
  shared master key to derive file keys from public salts, so a fresh v1 upload is also readable with a cached
  master key: promote to shared v2 before uploading the replacement. Automatic atomic rekeying
  of existing files is not implemented. Cached plaintext and older ciphertext cannot be revoked.
- Remaining members **keep read access to pre-revocation files** (old epochs stay readable);
  this is intentional so a revoke never destroys the owner's history
- The `revoke` API alone (without rotation) only removes server-side key entries — on v2
  volumes the UI always performs a GroupKey rotation as part of a revoke

#### Server role in shared E2EE

The server stores only: public keys, wrapped GroupKeys / wrapped per-file DEKs, and encrypted
(ciphertext) data. It never holds plaintext GroupKeys, DEKs, private keys, filenames, or
content. E2EE volumes stay mounted with `masterKey: null` server-side.

### CistaNAS V7 group sharing

New V7 group volumes encrypt file contents with **ChaCha20-Poly1305** on the client. **Camellia-256-CCM** is the outer client–server transport layer; the server removes that layer before storing the inner E2EE chunks. Existing volumes are not re-encrypted in place.

V7 uses both sntrup761 and FrodoKEM-1344-SHAKE for transport keys and E2EE GroupKeys.
The separate V3 and V4 crypto APIs and the V5 and V6 group APIs are retired. Export existing data before upgrading. There is no automatic
conversion. Register V7 recipient keys and import into a new group volume.
See the [migration notes](docs/CistaNAS-v7-hybrid-kem.md).

v7 requires `expectedRevision` for commits, moves, deletions and other catalog changes. Missing revisions return HTTP 400 and conflicts return HTTP 409. Transport key rotation leaves previously distributed E2EE keys intact.

Clients retain the revision they reviewed. Only a server response with HTTP 409 and `v7_transport_epoch_changed` permits one retry after a membership check and key refresh. Uploads also check the stored revision and hash under the write lease.

Routine container replacement keeps the same [database and key ring](#data-protection-key-storage) and does not require a new `RestoreId`. For backup recovery, restore the database containing the original key ring at the same point in time as the protected V7 records.

Before restoring a backup, stop all nodes. Set a fresh `CistaNas__V7__RestoreId` GUID outside the backup on every node. After restoring, run `dotnet CistaNAS.Web.dll --v7-restore-keys=true` once against the restored store. Keep the ID configured and resume service only after successful completion.

[Group transport keys and storage details](docs/CistaNAS-v7-hybrid-kem.md)

## Media Streaming

Use the native clients for routine previews. The following describes the existing web preview.

### Regular volumes

1. After authentication, a short-lived streaming token (60s) is issued
2. The token-bearing URL is set as the `src` of `video`/`audio`/`img`
3. Native streaming with seek support via HTTP Range requests

### E2EE volumes

The web preview passes authenticated, decrypted chunks to MediaSource for supported video and audio. Images and unsupported formats direct users to a native client rather than falling back to a plaintext preview Blob. An explicit download still saves a plaintext file.

## API Endpoints

```
# Auth
POST   /api/v1/auth/setup             Create initial admin
POST   /api/v1/auth/login             Login
POST   /api/v1/auth/change-password   Change password

# Volumes
POST   /api/v1/volumes/               Create volume
GET    /api/v1/volumes/               List volumes
POST   /api/v1/volumes/{name}/mount   Mount
POST   /api/v1/volumes/{name}/lock    Lock
POST   /api/v1/volumes/{name}/grant   Grant access
POST   /api/v1/volumes/{name}/revoke  Revoke access

# Files
GET    /api/v1/files/{volume}/                         List files
POST   /api/v1/files/{volume}/{*path}                  Upload
GET    /api/v1/files/{volume}/{*path}                  Download
DELETE /api/v1/files/{volume}/{*path}                  Delete

# Media streaming
POST   /api/v1/stream/token                          Issue token
GET    /api/v1/stream/{volume}/{*path}?token=xxx      Stream

# E2EE
POST   /api/v1/e2ee/create-volume                     Create E2EE volume
POST   /api/v1/e2ee/{volume}/mount                    Mount
POST   /api/v1/e2ee/{volume}/create-file              Create file entry
POST   /api/v1/e2ee/{volume}/upload-chunk/{fileId}/{index}   Upload chunk
GET    /api/v1/e2ee/{volume}/download-chunk/{fileId}/{index}  Download chunk
PATCH  /api/v1/e2ee/{volume}/finalize-file/{fileId}           Finalize upload
DELETE /api/v1/e2ee/{volume}/files/{fileId}                   Delete file
GET    /api/v1/e2ee/{volume}/files                           List files
POST   /api/v1/e2ee/{volume}/add-wrapped-key                 Add shared key
GET    /api/v1/e2ee/{volume}/group-key-info                  GroupKey epochs + my wraps (v2)
POST   /api/v1/e2ee/{volume}/rotate-group-key                Rotate GroupKey (epoch n+1, revoke)
GET    /api/v1/e2ee/{volume}/member-public-keys              Remaining members' public keys (v2)
POST   /api/v1/e2ee/{volume}/rewrap-file-keys                Re-wrap file DEKs to current epoch

# Groups
GET    /api/v1/groups/                                List groups
POST   /api/v1/groups/                                Create group
DELETE /api/v1/groups/{name}                          Delete group
POST   /api/v1/groups/{name}/members                  Add member
DELETE /api/v1/groups/{name}/members/{username}       Remove member
```

E2EE `upload-chunk` requests include `X-CistaNAS-Write-Lease` and the
`X-Chunk-KeyEpoch` used to encrypt that chunk. The epoch header is required for
v2 uploads; v1 clients may omit it (epoch 0). The server records this encryption
epoch independently of the file's current DEK wrap epoch, so a concurrent key
rewrap cannot make the uploaded ciphertext unreadable. Update v2 clients along
with the server; uploads without the epoch header are rejected before storing
data. New files must use the volume's current epoch. Existing v1 files remain
readable and editable, but converting them to v2 requires re-encrypting their
contents; `rewrap-file-keys` accepts existing v2 files only.

### v7 API (group transport only)

Use `GET /api/v7/group-volumes` to list group volumes. The following paths are relative to `/api/v7/groups/{groupName}`.

| Method | Path | Operation |
|---|---|---|
| POST | `volume` | Create a volume |
| POST | `transport-key` | Exchange a hybrid public key for a wrapped transport key and epoch |
| GET | `entries` | List files and directories with the catalog revision |
| PUT / GET | `files/{fileId}/chunks/{chunkIndex}` | Write or read a chunk |
| PATCH | `files/{fileId}/finalize` | Commit a write |

Membership management stays under `/api/v1/groups`. Legacy E2EE, file, volume management, standard mount and streaming routes reject group volumes. The legacy group-volume creation endpoint returns `410 Gone`.

## WebDAV Access

WebDAV clients access `https://<host>/dav/<volume-name>/`.

Both Basic auth and JWT are supported.

E2EE volumes are not available through WebDAV because the server cannot decrypt their
filenames or content. Use a native client for E2EE file operations. External
encryption tools such as rclone crypt can be used with regular server-side encrypted volumes.

## Security Measures

- **Auth timing-attack mitigation** — Response time is uniform regardless of user existence (dummy Argon2id computation)
- **Path sanitizer** — Prevents directory traversal (both API and WebDAV)
- **Rate limiting** — Auth endpoints 10 req/min/IP, overall API 100 req/min/IP
- **Auth lockout** — Locks for 15 minutes after 5 failures (each attempt costs an Argon2id hash: 64 MiB / 4 passes)
- **Security headers** — CSP, HSTS, X-Content-Type-Options, X-Frame-Options, etc.
- **JWT signing key** — Must be ≥ 32 bytes in production (randomly generated in dev)
- **Streaming tokens** — 60s short-lived, URL-based access, max 10,000 tokens
- **Error messages** — No credential information leakage (details only in security logs)
- **Kestrel** — Request body limit 10 GiB, header timeout 30s
- **Key zeroing** — In-memory keys (master key, KEK) are wiped with `CryptographicOperations.ZeroMemory`

## Docker

```bash
# Build image
docker build -t cistanas .

# Launch in local mode
docker compose up

# Fresh SeaweedFS setup only, with dedicated SEAWEEDFS_ACCESS_KEY and SEAWEEDFS_SECRET_KEY set.
docker compose -p cistanas-seaweedfs -f docker-compose.yml -f docker-compose.seaweedfs.yml up -d

# Existing RustFS setup only: keep the same project name and settings.
docker compose --profile s3 -f docker-compose.yml -f docker-compose.s3.yml up
```

### Debian SSH deployment

`deploy/debian/Deploy.ps1` uses the same command for the first deployment and later updates. It builds the
Debian self-contained .NET distribution locally, transfers it over SSH, and starts it with systemd. The Debian
bootstrap is idempotent and configures nginx, UFW, and systemd on every run. The application origin is bound only to
`127.0.0.1:8080`; public ports 80/443 are allowed only from Cloudflare's published IP ranges.

Prepare a Debian user with SSH-key login and passwordless `sudo`, then create the untracked production
settings file. The settings file is not copied into the distribution: it is installed as the root-owned,
`cistanas`-group-readable `/etc/cistanas/appsettings.Production.json`. Application data is kept under
`/var/lib/cistanas/data`.

The tracked `CistaNAS.Web/appsettings.json` remains a shared default configuration. Do not put production
secrets there; keep them only in the ignored `deploy/debian/appsettings.json` file.

```powershell
Copy-Item deploy/debian/appsettings.json.example deploy/debian/appsettings.json
# Edit deploy/debian/appsettings.json and set AllowedHosts and
# CistaNas:Jwt:SigningKey (a random value of at least 32 UTF-8 bytes).
# Generate a JWT key with: [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(48))

.\deploy\debian\Deploy.ps1 `
  -HostName nas.example.com `
  -UserName deploy `
  -SshKeyPath "$env:USERPROFILE\.ssh\id_ed25519" `
  -SettingsFile .\deploy\debian\appsettings.json `
  -SshAllowFrom "203.0.113.10/32" `
  -OriginCertificateFile .\deploy\debian\cloudflare-origin.crt `
  -OriginKeyFile .\deploy\debian\cloudflare-origin.key
```

Use a Cloudflare Origin CA certificate and `Full (strict)` when possible. Without an origin certificate the
bootstrap falls back to HTTP between Cloudflare and nginx. SSH is kept separate from Cloudflare and is
restricted to the deployment source CIDR; the server's provider firewall/security group should apply the
same 80/443 and SSH restrictions.

### Automatic systemd package publishing from `release`

Merging into the `release` branch runs `.github/workflows/release.yml`, which:

1. Selects the first version as `v0.1.0`, then increments the patch number for later releases.
2. Builds self-contained `linux-x64` and `linux-arm64` .NET distributions.
3. Creates the version tag only after both builds succeed.
4. Attaches tarballs and SHA-256 checksums to the matching GitHub Release.

Re-running the workflow for the same commit reuses its existing version tag. The Debian-side update check runs only
when an administrator presses “Check for updates” in the CistaNAS admin Settings page; it does not install updates
automatically. An administrator can then explicitly request an update. A root-owned
systemd service then verifies the SHA-256 checksum, switches `/opt/cistanas/releases`, restarts systemd, and rolls back
when the health check fails. Use the existing SSH `Deploy.ps1` for the initial bootstrap and emergency manual deployment.

Public repositories need no additional update configuration. For a private repository, put a read-only GitHub
token in the root-only `/etc/cistanas/update.env` file:

```bash
sudoedit /etc/cistanas/update.env
# CISTANAS_GITHUB_REPOSITORY=actbit/CistaNAS
# CISTANAS_GITHUB_TOKEN=<read-only GitHub token>
sudo chmod 600 /etc/cistanas/update.env
# Version checks are started from the admin Settings page.
```

### Environment variables

| Variable | Description |
|---|---|
| `CistaNas__Database__Provider` | DB provider (`sqlite` / `postgresql` / `s3` / `azureblob` / `gcs`) |
| `CistaNas__Database__ConnectionString` | PostgreSQL: connection string |
| `CistaNas__Database__KeepAliveIntervalSeconds` | PostgreSQL-compatible DB keep-alive interval in seconds (`0` disables) |
| `CistaNas__Storage__Provider` | Storage provider (`local` / `s3` / `azureblob` / `gcs`) |
| `CistaNas__Storage__BucketOrContainer` | Bucket/container name |
| `CistaNas__Storage__RegionOrConnectionString` | S3: region, Azure: connection string |
| `CistaNas__Storage__EndpointOverride` | S3: endpoint URL for RustFS etc. |
| `CistaNas__Storage__VolumeDataPath` | Local path for volume.dat |
| `CistaNas__Backup__Enabled` | Enable generation-managed automatic backups |
| `CistaNas__Backup__DestinationPath` | Backup destination (relative paths use DataRoot as the base) |
| `CistaNas__Backup__IntervalHours` | Automatic-backup interval in hours |
| `CistaNas__Backup__RetentionCount` | Number of generations to keep |
| `CistaNas__Backup__IncludeDatabase` | Include the SQLite snapshot |
| `CistaNas__Volume__ChunkStorage` | `local` or `auto` (auto-chunk on S3) |
| `CistaNas__Volume__ServerChunkSize` | Server-side chunk size (bytes) |
| `CistaNas__Jwt__SigningKey` | JWT signing key (Base64) |
| `CistaNas__Auth__DefaultAdminPassword` | Legacy setting; not used to create the initial administrator |

## Kubernetes

Deployable to each cloud via Kustomize overlays.

```bash
# AWS EKS
kubectl apply -k deploy/k8s/overlays/aws

# Azure AKS
kubectl apply -k deploy/k8s/overlays/azure

# Google GKE
kubectl apply -k deploy/k8s/overlays/gcp
```

Set up Secrets before deploying.

```bash
kubectl create secret generic cistanas-secrets \
  --from-literal=CistaNas__Jwt__SigningKey=<base64-32-byte-key> \
  --from-literal=CistaNas__Storage__BucketOrContainer=<bucket-name> \
  -n cistanas
```

Overlay configuration:

| Overlay | PVC storage class | Storage provider | Ingress |
|---|---|---|---|
| `aws` | `gp3` (20Gi) | S3 | ALB |
| `azure` | `managed-premium` (20Gi) | Azure Blob | Application Gateway |
| `gcp` | `pd-ssd` (20Gi) | GCS | GCE (static IP) |

## Database recovery and update costs

Cloud SQLite is a **single-instance** configuration. Its local DB and WAL must be on a durable
`Storage:VolumeDataPath` volume. The server uploads a consistent SQLite backup (including committed
WAL data) every `Database:SyncIntervalSeconds` (default 30), retries failures, serializes uploads,
and resends an existing local DB after restart even without a further application write.
Downloaded DBs are installed atomically. Shutdown and disposal retain the local recovery copy.

Recovery files live at `<VolumeDataPath>/.cistanas-sqlite/<SHA-256 of destination and BlobKey>/database.sqlite`.
The temporary fallback uses the same isolation scheme. The actual provider, endpoint, bucket/container,
and prefix identify the destination; credentials are excluded, so rotating Azure keys or SAS credentials
alone does not change its recovery location. Cloud object names are not interpreted as local paths.

An existing legacy `<VolumeDataPath>/<BlobKey>` or DB/WAL/SHM directly under the temporary directory
has no destination binding. Legacy absolute or parent-relative BlobKey paths are also checked without
modifying their files. Startup stops with both old and new paths and retains the original files.
Before migration, stop the server, make a backup, and confirm that the old DB belongs to the current
destination. Move the DB and any `-wal`/`-shm` files to the indicated `database.sqlite`,
`database.sqlite-wal`, and `database.sqlite-shm` paths. Copying only a running DB can lose uncheckpointed
changes. Restart and verify the content and synchronization. Retain and check the previous recovery
copy when changing a destination or BlobKey as well.

The temporary-directory fallback cannot survive container/host replacement: losing the local
volume before a successful sync can still lose recent changes. Object storage is an asynchronous
replica, not a transactional database or an independent backup. Use PostgreSQL and separate backups
when stronger durability or multiple instances are needed; never start multiple writers on one
cloud SQLite object. The last attempt/success/failure timestamps and consecutive-failure count are
persisted beside the scoped recovery database and are exposed through the admin
`/api/v1/admin/storage/sqlite-sync` endpoint. A warning is logged after
`Database:SyncFailureAlertThreshold` consecutive failures. If
`Database:SyncAlertWebhookUrl` is configured, a threshold failure sends a JSON `failure` event
and the first successful sync after failures sends a `recovered` event. The payload contains only
the event, timestamps, failure count, and a generic error message; it does not contain DB contents,
paths, or credentials. Webhook failures are logged and do not change the sync result.

Local partial writes stage a complete file generation before publishing its catalog entry. Free
extents are reused and unused tails are truncated after successful publication/deletion, limiting
growth from repeated same-size updates. One unchanged-size file can still need roughly twice its
size during an update; fragmented free space and concurrent files can require more. Copying and
clearing remain proportional to full file size, so a one-byte PATCH has full-file I/O cost.
`FileServiceIntegrityTests.LargeLocalPartialUpdates_ReportCost_AndKeepStorageBounded` records elapsed
time and physical size for repeated 16 MiB updates without imposing hardware-dependent timing limits.
General online compaction and proportional-I/O local patches are not implemented.

In object-storage mode, replacing a pending E2EE chunk removes its superseded generation only
after the new catalog is saved. Published updates retry old-generation deletion independently of
request cancellation. Persistent deletion failures or a process crash can still leave orphan objects.
Owners can inspect candidates with `gc?dryRun=true` and collect them with `dryRun=false`; candidates
are held for `Volume:ChunkGcHoldHours` and are checked against visible catalogs, E2EE pending chunks,
and journals. `Volume:ChunkGcEnabled=true` runs the same reference-checked collection periodically
for every stored chunk volume, including volumes that are currently locked/unmounted.

Chunk integrity checks are separated from mount recovery. Mount validates the journal and catalog;
the background audit reads at most `Volume:IntegrityAuditBatchSize` files per cycle and persists its
cursor so it resumes after restart. E2EE chunk volumes can be audited even while locked because the
server checks ciphertext length and SHA-256 only; server-encrypted volumes still require a mount
because authenticated decryption needs the volume key. Detected damage keeps the file metadata and
sets `NeedsRepair`; owners can invoke the integrity and repair endpoints for a full scan or explicit
revalidation.

## Tests

The GitHub Actions workflow runs on PRs and master/release pushes: Windows service/client tests, Chromium
browser tests, Linux S3/PostgreSQL integration tests, and Android Debug x64/Release arm64 builds.
Test results are retained as TRX artifacts. Actual Dokan driver tests require a Windows host with
the driver installed and are excluded from hosted CI; native Android viewer tests require a device
or emulator (see `CistaNAS.Mobile/Testing/README.md`). CI builds test projects sequentially within
each checkout because the Web build publishes WASM into a shared output directory.

```bash
dotnet test
```

Includes encryption round-trip, E2EE chunk encrypt/decrypt, v3 key derivation and key separation,
v3 double encryption, random nonce/tag/AAD tampering, missing/truncated chunk rejection,
atomic chunk-write preservation, file operations, auth, WebDAV, volume lifecycle, path
sanitization, streaming tokens, etc.

## License

MIT

### Optional E2EE listing metadata cache

`CistaNas__E2eeCatalogCache__Mode` selects exactly one mode: `memory` (default), `redis`, or `none`. Redis requires `CistaNas__E2eeCatalogCache__RedisConnectionString`; use a private deployment-specific Redis and namespace. Set `CistaNas__E2eeCatalogCache__TtlMilliseconds` for the absolute listing freshness bound (default 1000, capped at 5000). RAM defaults to 1000 entries/32 MiB. Redis uses per-entry TTL and defaults to a 1 MiB entry limit; configure the Redis instance memory limit independently.

This is for personal E2EE file/directory listings only. The shared storage catalog is authoritative; writes, authorization and generation-sensitive reads do not use cached listings. A write publishes its new revision and hash only after durable commit. Redis failure does not enable RAM mode; listings read shared storage instead. A cache SHA-256 detects corrupted snapshot bytes, not freshness or authorization. No file contents or unwrapped keys are cached here.
