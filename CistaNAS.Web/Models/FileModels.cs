using System.ComponentModel.DataAnnotations;
using System.Text.Json.Serialization;
using CistaNAS.Web.Volume;

namespace CistaNAS.Web.Models;

/// <summary>ボリューム内のファイルメタデータ。</summary>
public sealed class FileMetadata
{
    public required string Name { get; set; }
    public long Offset { get; set; }
    public long Length { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ModifiedAt { get; set; }
    public Guid? ContentId { get; set; }

    // Unlike the ETag, this identity survives ordinary edits to the same
    // file. Rename transfers the source identity, not the old target ID.
    private Guid? _entryId;
    public Guid EntryId
    {
        get => _entryId ?? ContentId ?? new Guid(System.Security.Cryptography.SHA256.HashData(
            System.Text.Encoding.UTF8.GetBytes(FormattableString.Invariant($"{CreatedAt.UtcTicks}:{Offset}:{Length}:{Name}"))).AsSpan(0, 16));
        set => _entryId = value;
    }

    /// <summary>チャンクモード時のチャンク数。0 なら従来のシーケンシャル配置。</summary>
    public int ChunkCount { get; set; }

    /// <summary>チャンクモード時の各チャンクサイズ。ChunkCount と要素数が一致する。</summary>
    public List<int> ChunkSizes { get; set; } = [];

    /// <summary>チャンクモードで保存されているか。</summary>
    public bool IsChunked => ChunkCount > 0;

    /// <summary>チャンクの保存オブジェクト ID。旧カタログではファイル名を使用する。</summary>
    public string? ChunkObjectId { get; set; }

    /// <summary>
    /// サーバー側暗号化チャンクのファイルスコープ鍵導出用ソルト（base64 16 バイト）。
    /// chunkIndex はファイル相対のため、マスターキー直用だと別ファイル同一位置で
    /// XTS tweak が衝突する。これを防ぐため新規書き込み時に生成する。
    /// null は旧形式（レガシー: マスターキー直接使用）として復号する。
    /// </summary>
    public string? KeySalt { get; set; }

    /// <summary>
    /// 復旧時にチャンクの欠損が確認されたファイル。データを失わせないため、
    /// 復旧処理はこのエントリをカタログから削除せず、要修復として保持する。
    /// </summary>
    public bool NeedsRepair { get; set; }
}

public sealed record ListFilesResponse(IReadOnlyList<FileMetadata> Files);
public sealed record FileUploadRequest(string VolumeName, string FileName, Stream Content, long ContentLength);
public sealed record FileDownloadResponse(Stream Stream, string FileName, long Length, string? ContentType = null, string? EntityTag = null);

/// <summary>カタログとチャンクの整合性検査で検出した1ファイル分の異常。</summary>
public sealed record FileIntegrityIssue(
    string FileId,
    IReadOnlyList<int> MissingChunks,
    IReadOnlyList<int> InvalidChunks,
    string? Error = null);

/// <summary>カタログとチャンクの整合性検査結果。</summary>
public sealed record FileIntegrityReport(
    bool IsHealthy,
    IReadOnlyList<FileIntegrityIssue> Issues);

/// <summary>孤児チャンクGCの実行結果。</summary>
public sealed record ChunkGcReport(
    bool DryRun,
    int CandidateCount,
    int DeletedCount,
    IReadOnlyList<string> Candidates,
    IReadOnlyList<string> Failed);

/// <summary>ファイル操作の業務エラー。</summary>
public sealed class FileServiceException(string message) : Exception(message);

public sealed record MoveOrdinaryFileRequest(string Source, string Destination, bool Replace,
    Guid SourceEntryId, Guid DestinationEntryId);
internal sealed class FileMoveCollisionException() : IOException("The destination already exists.");
internal sealed class FileVersionConflictException() : IOException("The file changed before the replacement was committed.");

/// <summary>読み取り開始後に対象ファイルの確定世代が変わった場合の競合。</summary>
public sealed class E2eeReadIntegrityException(string message) : IOException(message);

/// <summary>クライアントが古いカタログリビジョンを使って更新した場合の競合。</summary>
public sealed class E2eeCatalogConflictException(string message) : Exception(message);

// ---- E2EE 関連モデル ----

/// <summary>E2EE ボリューム作成リクエスト（クライアントからラップ済み鍵を受け取る）。</summary>
/// <remarks>Username フィールドは互換性のために残しているが、サーバー側では使用しない（認証済みユーザーをオーナーとする）。</remarks>
public sealed record E2eeCreateVolumeRequest(
    [Required] [StringLength(64, MinimumLength = 1)] string VolumeName,
    [StringLength(128)] string? Username,
    [Required] VolumeHeader.UserWrappedKey WrappedMasterKey,
    [Range(4096, 67108864)] int ChunkSize = 1048576);

/// <summary>E2EE ファイルカタログエントリ。</summary>
public sealed class E2eeFileEntry
{
    public bool UploadPending { get; set; }
    public required string FileId { get; set; }
    public required string EncryptedName { get; set; }
    /// <summary>
    /// クライアント側で管理する親ディレクトリの不透明な ID。
    /// null はボリューム直下を表し、サーバーはこの値からフォルダ名や平文パスを復元できない。
    /// </summary>
    public string? ParentDirectoryId { get; set; }
    public long Offset { get; set; }
    public long EncryptedLength { get; set; }
    public int ChunkCount { get; set; }
    public List<int> ChunkSizes { get; set; } = [];

    /// <summary>各チャンクの暗号化データの SHA-256 ハッシュ（16進数文字列）。アップロード時に計算。</summary>
    public List<string> ChunkHashes { get; set; } = [];

    /// <summary>各チャンクの暗号化リビジョン。差分上書きで AES-GCM の nonce を一意に保つために使用。
    /// 0=初回。要素不足/空は 0 扱い。クライアントは復号時にこの revision を AAD 検証に使う。</summary>
    public List<int> ChunkRevisions { get; set; } = [];

    /// <summary>
    /// crypto format v2: 各チャンクを暗号化したときの keyEpoch。ChunkRevisions と対で復号時に使う
    /// （v2 チャンクの nonce / AAD は keyEpoch を bind するため、rotation 後の rewrap —
    /// entry.KeyEpoch のみ更新でチャンク本体不変 — でも旧チャンクを正しく復号できるようにする）。
    /// 要素不足は entry.KeyEpoch 扱い。v1 ファイル（KeyEpoch == 0）ではすべて 0。
    /// </summary>
    public List<int> ChunkKeyEpochs { get; set; } = [];

    /// <summary>各チャンクが参照する不変オブジェクトID。要素不足は旧形式の FileId を使用する。</summary>
    public List<string> ChunkObjectIds { get; set; } = [];

    /// <summary>
    /// ファイル単位の可視化（staged visibility）用の未確定チャンク。チャンクモードの差分上書き
    /// （replace=true）で書き込まれた新世代チャンクをここに退避し、FinalizeFileAsync の一括昇格で
    /// 初めて可視チャンク（ChunkObjectIds 等）に反映する。複数チャンクの差し替え中でも読み手は
    /// 常に完全な旧バージョンを見る（チャンク単位の断片公開 = 新旧混在読み取りを排除）。
    /// null = 未確定チャンクなし。WASM / Dokan / Mobile クライアントは未知フィールドを無視するため
    /// API レスポンスに含まれても影響しない。
    /// </summary>
    public Dictionary<int, E2eePendingChunk>? PendingChunks { get; set; }

    // Store a one-way identifier only, never the bearer token.
    public string? PendingLeaseHash { get; set; }

    /// <summary>
    /// このファイルの鍵 epoch。0 = v1 形式（masterKey 派生 fileKey、単独 E2EE）。
    /// ≥1 = crypto format v2（per-file DEK、強化 AAD）。共有 E2EE で新規作成されるファイルは
    /// ボリュームの現行 KeyEpoch で作成される。
    /// </summary>
    public int KeyEpoch { get; set; }

    /// <summary>
    /// ファイル内容の確定世代。チャンクの revision やカタログ全体の revision とは異なり、
    /// このファイルの内容が Finalize で公開されたときだけ増加する。旧カタログでは 0。
    /// </summary>
    public long ContentGeneration { get; set; }

    /// <summary>
    /// このファイルの鍵を最初に作成した GroupKey epoch。共有解除でこの値より新しい
    /// RevocationEpoch が設定された場合、同じ FileId の更新・再ラップを拒否する。
    /// 旧カタログでは 0 として扱う。
    /// </summary>
    public int CreatedKeyEpoch { get; set; }

    /// <summary>
    /// チャンク欠損または暗号文のハッシュ不一致が確認されたファイル。
    /// メタデータは保持し、専用の整合性検査・修復が成功するまで通常アクセスを拒否する。
    /// </summary>
    public bool NeedsRepair { get; set; }

    /// <summary>
    /// crypto format v2: per-file DEK（32B）を GroupKey[KeyEpoch] で AES-256-GCM ラップしたもの。
    /// AAD に volumeId / fileId / keyEpoch を bind 済み。KeyEpoch == 0 の場合は null。
    /// GroupKey ローテーション時はこの値の再ラップのみで移行する（チャンク本体は不変）。
    /// </summary>
    public VolumeHeader.WrappedKey? WrappedFileKey { get; set; }

    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ModifiedAt { get; set; }

    /// <summary>ファイルを作成したユーザー（JWT から抽出）。</summary>
    public string OwnerUsername { get; set; } = "";

    /// <summary>作成APIの応答でのみ返す初期書き込みリース。カタログには保存しない。</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? WriteLeaseToken { get; set; }
}

/// <summary>未確定（staged）チャンク 1 件分のメタデータ。FinalizeFileAsync の昇格時に
/// 可視フィールド（ChunkObjectIds / ChunkSizes / ChunkHashes / ChunkRevisions / ChunkKeyEpochs）へ移される。</summary>
public sealed class E2eePendingChunk
{
    public required string ObjectId { get; set; }
    public required int Size { get; set; }
    public required string Hash { get; set; }
    public required int Revision { get; set; }

    /// <summary>チャンクを暗号化した keyEpoch（再ラップ後の entry.KeyEpoch とは独立）。</summary>
    public required int KeyEpoch { get; set; }
}

/// <summary>E2EE カタログに保存される空フォルダのメタデータ。</summary>
public sealed class E2eeDirectoryEntry
{
    /// <summary>クライアントが生成する不透明な GUID (N形式)。</summary>
    public required string DirectoryId { get; set; }
    /// <summary>クライアント側の鍵で暗号化されたフォルダ名。</summary>
    public required string EncryptedName { get; set; }
    /// <summary>null はボリューム直下。それ以外は別の不透明な DirectoryId。</summary>
    public string? ParentDirectoryId { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ModifiedAt { get; set; }
    public string OwnerUsername { get; set; } = "";
}

public sealed record E2eeCreateFileRequest(
    [Required] [StringLength(4096, MinimumLength = 1)] string EncryptedName,
    [Range(0, long.MaxValue)] long EncryptedLength,
    [Range(1, 100000)] int ChunkCount,
    /// <summary>この新規ファイルの鍵 epoch（0 = v1）。ボリュームの現行 epoch と一致すること。</summary>
    int KeyEpoch = 0,
    /// <summary>crypto format v2: per-file DEK を GroupKey[KeyEpoch] でラップしたもの。KeyEpoch ≥ 1 で必須。</summary>
    VolumeHeader.WrappedKey? WrappedFileKey = null,
    /// <summary>
    /// crypto format v2: クライアント生成 fileId（GUID "N" 形式、任意）。
    /// v2 では WrappedFileKey の AAD に fileId が bind されるため、wrap を先に行えるよう
    /// クライアント側で fileId を決めて 1 リクエストで作成できる。未指定時はサーバー生成。
    /// </summary>
    string? FileId = null,
    bool StagedUpload = false,
    /// <summary>親ディレクトリの不透明な ID。null はボリューム直下。</summary>
    string? ParentDirectoryId = null);

/// <summary>暗号化されたフォルダを作成するリクエスト。</summary>
public sealed record E2eeCreateDirectoryRequest(
    [Required] [StringLength(4096, MinimumLength = 1)] string EncryptedName,
    [StringLength(64)] string? DirectoryId = null,
    [StringLength(64)] string? ParentDirectoryId = null,
    long? ExpectedRevision = null);

/// <summary>ファイルまたはフォルダの名前変更・移動リクエスト。</summary>
public sealed record E2eeMoveEntryRequest(
    [Required] [RegularExpression("file|directory")] string EntryType,
    [Required] [StringLength(64, MinimumLength = 1)] string EntryId,
    [Required] [StringLength(4096, MinimumLength = 1)] string EncryptedName,
    [StringLength(64)] string? ParentDirectoryId = null,
    long? ExpectedRevision = null);

/// <summary>crypto format v2: ファイル鍵の再ラップ（GroupKey ローテーション / epoch migration）。</summary>
public sealed record E2eeRewrapFileKeyEntry(
    [Required] [StringLength(64, MinimumLength = 1)] string FileId,
    [Range(1, int.MaxValue)] int KeyEpoch,
    [Required] VolumeHeader.WrappedKey WrappedFileKey);

public sealed record E2eeRewrapFileKeysRequest(
    [Required] [MaxLength(1024)] IReadOnlyList<E2eeRewrapFileKeyEntry> Rewraps, long? ExpectedRevision = null);

/// <summary>crypto format v2: GroupKey ローテーション（revoke によるメンバー縮小）。</summary>
public sealed record E2eeRotateGroupKeyRequest(
    [Range(1, int.MaxValue)] int NewEpoch,
    /// <summary>remaining members 宛てのラップ済み GroupKey（削除されたメンバーを含めてはならない）。</summary>
    [Required] [MaxLength(1024)] Dictionary<string, VolumeHeader.UserWrappedKey> WrappedGroupKeys,
    /// <summary>このローテーションで剥奪するユーザー（全 epoch の wraps と UserKeys から削除）。null 可（revoke 無しの再ラップ）。</summary>
    string? RemovedUsername = null);

/// <summary>crypto format v2: 自分宛てにラップされた GroupKey（epoch 単位）。</summary>
public sealed record GroupKeyWrapResponse(
    int Epoch,
    string WrapType,
    string WrappedKeyAlgorithm,
    string Nonce,
    string Ciphertext,
    string Tag,
    string? EphemeralPublicKey,
    string? KemCiphertext);

/// <summary>crypto format v2: 共有 v2 ボリュームの鍵状態（マウント時 / rotation 時に使用）。</summary>
public sealed record E2eeGroupKeyInfoResponse(
    string VolumeId,
    int KeyEpoch,
    IReadOnlyList<GroupKeyWrapResponse> MyGroupKeys,
    /// <summary>ボリューム内に現行 epoch 未満のファイルが残っているか（migration 未完了の目安）。</summary>
    bool HasLegacyFiles);

/// <summary>crypto format v2: remaining members と公開鍵（owner が rotation 用に取得）。</summary>
public sealed record E2eeMemberPublicKeyResponse(string Username, string? PublicKeyBase64, string? Algorithm = null);
public sealed record E2eeFinalizeFileRequest(
    [Range(0, long.MaxValue)] long ActualEncryptedLength,
    int? ChunkCount = null,
    long? ExpectedRevision = null,
    Guid? OperationId = null,
    long? ExpectedContentGeneration = null, Guid? ExpectedAuthorityEpoch = null);
public sealed record E2eeListFilesResponse(IReadOnlyList<E2eeFileEntry> Files, long Revision = 0);
public sealed record E2eeListEntriesResponse(
    IReadOnlyList<E2eeFileEntry> Files,
    IReadOnlyList<E2eeDirectoryEntry> Directories,
    long Revision);
public sealed record E2eeMountResponse(int ChunkSize, string EncryptionMode);

/// <summary>E2EE ボリュームの使用量統計。</summary>
public sealed record E2eeVolumeStats(
    long TotalUsedBytes,
    long UserUsedBytes,
    long UserQuotaBytes,
    int TotalFiles,
    int UserFiles);

/// <summary>ユーザークオータ設定リクエスト。</summary>
public sealed record E2eeSetQuotaRequest([Range(0, long.MaxValue)] long MaxBytes);

/// <summary>E2EE 共有時の鍵追加リクエスト。</summary>
public sealed record E2eeAddWrappedKeyRequest(
    [Required] [StringLength(128)] string Username,
    [Required] VolumeHeader.UserWrappedKey WrappedMasterKey, int? ExpectedKeyEpoch = null);

public sealed record E2eeLegacySaveReceipt(Guid Id, string Fingerprint, long Generation);

/// <summary>E2EE カタログ（永続化用）。</summary>
public sealed class E2eeCatalog
{
    public Dictionary<string, E2eeLegacySaveReceipt> LatestSaveReceipts { get; set; } = new(StringComparer.Ordinal);
    [JsonRequired]
    public Dictionary<string, E2eeFileEntry> Files { get; set; } = new(StringComparer.Ordinal);

    /// <summary>
    /// フォルダメタデータ。旧カタログには存在しないため、デシリアライズ時は空として扱う。
    /// </summary>
    public Dictionary<string, E2eeDirectoryEntry> Directories { get; set; } = new(StringComparer.Ordinal);

    /// <summary>カタログの単調増加リビジョン。クライアント側の競合検出に使う。</summary>
    public long Revision { get; set; }
}

// ---- ECDH 鍵交換・招待関連 DTO ----

public sealed record SetPublicKeyRequest(
    [Required] [StringLength(32768, MinimumLength = 1)] string PublicKey);
public sealed record CreateGroupE2eeVolumeRequest(
    [Required] [StringLength(64, MinimumLength = 1)] string GroupName,
    [Required] VolumeHeader.UserWrappedKey OwnerWrappedKey,
    [Range(4096, 67108864)] int ChunkSize = 1048576);
public sealed record AddE2eeWrappedKeysBatchRequest(
    [Required] [MaxLength(1024)] Dictionary<string, VolumeHeader.UserWrappedKey> WrappedKeys, int? ExpectedKeyEpoch = null);
public sealed record CreateInvitationRequest([Required] [StringLength(128)] string TargetUsername);
public sealed record AcceptInvitationRequest(
    [Required] [StringLength(Services.InvitationService.MaxEncryptedPublicKeyLength, MinimumLength = 1)] string EncryptedPublicKey,
    [Required] [StringLength(512, MinimumLength = 1)] string Nonce);
public sealed record InvitationResponse(string InvitationId, string InviterUsername, DateTimeOffset CreatedAt);

/// <summary>メディアストリーミングトークン発行リクエスト。</summary>
public sealed record StreamTokenRequest(
    [Required] [StringLength(64, MinimumLength = 1)] string VolumeName,
    [Required] [StringLength(4096, MinimumLength = 1)] string FileName);

/// <summary>ユーザー作成リクエスト (WASM 用)。</summary>
public sealed record CreateUserRequest(
    [Required] [StringLength(128, MinimumLength = 1)] string Username,
    [Required] [StringLength(256, MinimumLength = 8)] string Password,
    string? Role = "user");

/// <summary>ユーザー単位の共有有効フラグ変更リクエスト (admin 用)。</summary>
public sealed record SetUserSharingRequest(bool SharingEnabled);

/// <summary>サーバー全体の共有有効フラグ変更リクエスト (admin 用)。</summary>
public sealed record SetGlobalSharingRequest(bool Enabled);

/// <summary>
/// 暗号化設定更新リクエスト (WASM 用)。Kdf* は新規ボリュームの鍵導出スペック:
/// KdfAlgorithm=="argon2id"（既定）は Argon2id(MemoryKiB/TimeCost/Parallelism) + PBKDF2(Iterations) の合成 KDF、
/// "argon2id-raw" は Argon2id 単独（Iterations 不使用）。
/// </summary>
public sealed record UpdateEncryptionSettingsRequest(
    string DefaultEncryptionMode = "server",
    int E2eeChunkSize = 1048576,
    string KdfAlgorithm = "argon2id",
    int KdfIterations = 600_000,
    int KdfMemoryKiB = 65536,
    int KdfTimeCost = 4,
    int KdfParallelism = 4,
    int SectorSize = 4096);
