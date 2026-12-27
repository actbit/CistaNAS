using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Journal;
using CistaNAS.Web.Models;
using CistaNAS.Web.Services.Streams;
using CistaNAS.Web.Storage;
using CistaNAS.Web.Volume;
using Microsoft.Extensions.Options;

namespace CistaNAS.Web.Services;

/// <summary>
/// E2EE ボリュームのファイル管理。opaque blob としてチャンクストアに格納し、
/// catalog-e2ee.json に FileId ベースのメタデータを保持する。
/// 旧 volume.dat 形式は読み書きせず、再作成を要求する。
/// </summary>
public sealed class E2eeFileService
{
    /// <summary>チャンク先頭に付与される salt のサイズ（バイト）。</summary>
    public const int SaltSize = E2eeCrypto.SaltSize;

    /// <summary>AES-GCM 認証タグのサイズ（バイト）。</summary>
    public const int TagSize = E2eeCrypto.GcmTagSize;
    public const int NonceSize = E2eeCrypto.ChunkNonceSize;

    /// <summary>最大プレーンテキストサイズ（1PB）。整数オーバーフロー防止。</summary>
    public const long MaxPlainSize = 1L << 50; // 1PB = 1,125,899,906,842,624 bytes

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private readonly VolumeService _volumeService;
    private readonly IStorageProvider _storage;
    private readonly IChunkStore _chunkStore;
    private readonly E2eeWriteLeaseService _leases;
    private readonly E2eeCatalogSnapshots? _snapshots;
    private readonly E2eeCatalogDbRouter? _dbCatalog;
    private static readonly TimeSpan AbandonedUploadGrace = TimeSpan.FromMinutes(2);

    /// <summary>ファイル単位の読み書きゲート。ダウンロード中の上書き・削除を防止。</summary>
    private static readonly ConcurrentDictionary<(string Volume, string FileId), AsyncFileGate> _fileGates = new();
    private static readonly ConcurrentDictionary<string, SemaphoreSlim> _volumeGates = new(StringComparer.Ordinal);

    public E2eeFileService(VolumeService volumeService, IStorageProvider storage, IChunkStore chunkStore, IOptions<CistaNasOptions> options,
        E2eeCatalogSnapshots? snapshots = null, E2eeCatalogDbRouter? dbCatalog = null)
    {
        _volumeService = volumeService;
        _storage = storage;
        _chunkStore = chunkStore;
        _leases = new E2eeWriteLeaseService(storage);
        _ = options;
        _snapshots = snapshots;
        _dbCatalog = dbCatalog;
    }

    /// <summary>E2EE ボリュームのヘッダを取得。E2EE でなければ例外。</summary>
    public bool UsesSaveReceipts(string volumeName) => _dbCatalog?.Targets(volumeName) == true;
    public bool UsesPersonalApiSaveReceipts(string volumeName)
        => UsesSaveReceipts(volumeName) || (IsLegacyPersonalVolume(volumeName)
            && !string.IsNullOrEmpty(GetE2eeHeader(volumeName).VolumeId));

    private static bool IsLegacyPersonalVolume(string volumeName)
        => !volumeName.StartsWith(VolumeHeader.GroupPrefix, StringComparison.Ordinal);

    internal Guid? SaveAuthorityEpoch(string volumeName) => UsesSaveReceipts(volumeName) ? _dbCatalog!.MountedFence(volumeName).Epoch : null;

    private VolumeHeader GetE2eeHeader(string volumeName)
    {
        var (header, _) = _volumeService.GetMountedKeys(volumeName);
        if (!header.IsE2ee)
            throw new FileServiceException($"ボリューム '{volumeName}' は E2EE ボリュームではありません。");
        if (!string.Equals(header.StorageMode, "chunk", StringComparison.Ordinal))
            throw new FileServiceException(
                $"E2EE ボリューム '{volumeName}' は旧ストレージ形式です。新しいチャンク形式で再作成してください。");
        return header;
    }

    /// <summary>ファイルエントリを作成し、FileId を返す。</summary>
    public async Task<E2eeFileEntry> CreateFileAsync(string volumeName, E2eeCreateFileRequest request,
        string ownerUsername, CancellationToken ct = default, string? preallocatedFileId = null)
    {
        var header = GetE2eeHeader(volumeName);
        if (string.IsNullOrWhiteSpace(request.EncryptedName) || request.EncryptedName.Length > 4096)
            throw new FileServiceException("暗号化ファイル名が不正です。");
        if (request.EncryptedLength < 0 || request.ChunkCount is <= 0 or > 100_000)
            throw new FileServiceException("ファイルサイズまたはチャンク数が不正です。");

        ValidateDirectoryId(request.ParentDirectoryId, allowNull: true);

        // crypto format v2: KeyEpoch ≥ 1 は共有 v2 形式。ラップ済み DEK が必須で、
        // epoch はボリュームの現行 epoch と一致する（旧 epoch の GroupKey で新規ファイルを作成させない）。
        // KeyEpoch == 0 は v1 形式（単独 E2EE、masterKey 派生 fileKey）。
        if (request.KeyEpoch != header.KeyEpoch)
            throw new FileServiceException($"新規ファイルには現行の KeyEpoch {header.KeyEpoch} が必要です。鍵を再取得してください。");
        if (request.KeyEpoch >= 1)
        {
            if (request.WrappedFileKey is null)
                throw new FileServiceException("KeyEpoch ≥ 1 のファイルには WrappedFileKey が必要です。");
            if (header.GetGroupEpoch(request.KeyEpoch) is null)
                throw new FileServiceException($"GroupKey epoch {request.KeyEpoch} が存在しません。");
            ValidateWrappedFileKeyShape(request.WrappedFileKey);
        }

        long minimumEncryptedLength = checked((long)SaltSize + (long)request.ChunkCount * (NonceSize + TagSize));
        long maximumEncryptedLength = checked(minimumEncryptedLength
            + (long)request.ChunkCount * header.ChunkSize);
        if (request.EncryptedLength < minimumEncryptedLength
            || request.EncryptedLength > maximumEncryptedLength)
            throw new FileServiceException("暗号化後ファイルサイズがチャンク構成と一致しません。");

        // ファイルサイズ上限（Volume:MaxFileSizeBytes）。FileService（plain PUT/PATCH）と
        // 同じ不変条件を作成時点でも強制する。
        long plainSize = ComputePlainSize(request.EncryptedLength, request.ChunkCount);
        if (plainSize > _volumeService.MaxFileSizeBytes)
            throw new FileServiceException(
                $"ファイルサイズが上限 ({_volumeService.MaxFileSizeBytes:N0} バイト) を超えています。");

        if (header.UserQuotas.TryGetValue(ownerUsername, out long quota) && quota > 0)
            await ReclaimAbandonedUploadsAsync(volumeName, ownerUsername, preallocatedFileId, ct);

        var volGate = _volumeGates.GetOrAdd(volumeName, _ => new SemaphoreSlim(1, 1));
        await volGate.WaitAsync(ct);
        try
        {
            using var distributedCatalogLock = await AcquireCatalogLockAsync(volumeName, ct);
            var catalog = await LoadCatalogAsync(volumeName, ct);

            if (request.ParentDirectoryId is not null
                && !catalog.Directories.ContainsKey(request.ParentDirectoryId))
                throw new FileServiceException("親フォルダが見つかりません。");

            string fileId = preallocatedFileId ?? Guid.NewGuid().ToString("N");
            if (!Guid.TryParseExact(fileId, "N", out var parsedFileId)
                || !string.Equals(fileId, parsedFileId.ToString("N"), StringComparison.Ordinal))
                throw new FileServiceException("fileIdが不正です。");
            if (catalog.Files.ContainsKey(fileId))
                throw new FileServiceException("fileIdが重複しています。");

            var entry = new E2eeFileEntry
            {
                FileId = fileId,
                EncryptedName = request.EncryptedName,
                ParentDirectoryId = request.ParentDirectoryId,
                Offset = 0,
                EncryptedLength = request.EncryptedLength,
                ChunkCount = request.ChunkCount,
                UploadPending = request.StagedUpload,
                // Use the catalog revision that this entry will receive as a
                // unique generation token. This also prevents an old handle
                // from accepting a file recreated with the same FileId.
                ContentGeneration = request.StagedUpload ? 0 : checked(catalog.Revision + 1),
                KeyEpoch = request.KeyEpoch,
                CreatedKeyEpoch = request.KeyEpoch,
                WrappedFileKey = request.KeyEpoch >= 1 ? request.WrappedFileKey : null,
                CreatedAt = DateTimeOffset.UtcNow,
                ModifiedAt = DateTimeOffset.UtcNow,
                OwnerUsername = ownerUsername,
            };

            await EnsureQuotaAsync(volumeName, ownerUsername, entry,
                entry.EncryptedLength, entry.ChunkCount, ct);
            catalog.Files[fileId] = entry;
            await SaveCatalogAsync(volumeName, catalog, ct);

            _fileGates.GetOrAdd((volumeName, fileId), _ => new AsyncFileGate());
            return entry;
        }
        finally
        {
            volGate.Release();
        }
    }

    private static string? LeaseHash(string? token) => string.IsNullOrEmpty(token) ? null :
        Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(token)));

    /// <summary>チャンクをアップロードしてチャンクストアに書き込む。</summary>
    public async Task UploadChunkAsync(string volumeName, string fileId, int chunkIndex, Stream data, long dataLength,
        bool replace = false, CancellationToken ct = default, int? encryptionKeyEpoch = null,
        string? leaseToken = null, int? expectedRevision = null)
    {
        var header = GetE2eeHeader(volumeName);

        // ボリュームゲート: カタログ R-M-W (catalog-e2ee.json の Load→Modify→Save) を直列化。
        // 旧実装は per-file gate のみで catalog を更新しており、異なる fileId 間の
        // 並行アップロードで catalog 更新が後勝ちで消える競合があった (H-9)。
        var volGate = _volumeGates.GetOrAdd(volumeName, _ => new SemaphoreSlim(1, 1));
        await volGate.WaitAsync(ct);
        try
        {
            using var distributedCatalogLock = await AcquireCatalogLockAsync(volumeName, ct);
            var gate = _fileGates.GetOrAdd((volumeName, fileId), _ => new AsyncFileGate());
            using (await gate.EnterWriteAsync(ct))
            {
                var catalog = await LoadCatalogAsync(volumeName, ct);

                if (!catalog.Files.TryGetValue(fileId, out var entry))
                    throw new FileServiceException($"ファイル '{fileId}' が見つかりません。");

                EnsureFileCanBeUpdated(header, entry);

                if (chunkIndex < 0)
                    throw new FileServiceException($"チャンクインデックス {chunkIndex} は範囲外です。");
                string? leaseHash = LeaseHash(leaseToken);
                // A different writer never inherits abandoned staged objects. GC reclaims
                // the unreferenced versions after the catalog update commits.
                if (entry.PendingLeaseHash != leaseHash)
                {
                    entry.PendingChunks = null;
                    entry.PendingLeaseHash = null;
                }

                bool previouslyUploaded = (entry.PendingChunks is not null && entry.PendingChunks.ContainsKey(chunkIndex))
                    || (chunkIndex < entry.ChunkHashes.Count && !string.IsNullOrEmpty(entry.ChunkHashes[chunkIndex]));
                int newRevision;
                if (replace && previouslyUploaded)
                {
                    int baseRevision = entry.PendingChunks is not null && entry.PendingChunks.TryGetValue(chunkIndex, out var existingPending)
                        ? existingPending.Revision
                        : chunkIndex < entry.ChunkRevisions.Count ? entry.ChunkRevisions[chunkIndex] : 0;
                    newRevision = checked(baseRevision + 1);
                }
                else
                {
                    newRevision = 0; // 新規 / 末尾追記 / 未アップロード・チャンクへの初回書き込み
                }

                if (expectedRevision.HasValue && expectedRevision != newRevision)
                    throw new FileServiceException("チャンクの revision が一致しません。");

                // Rewrapping changes the DEK's wrap epoch, but an in-flight
                // ciphertext still binds the epoch used when it was encrypted.
                int chunkKeyEpoch = encryptionKeyEpoch ?? entry.KeyEpoch;
                if (entry.KeyEpoch == 0 ? chunkKeyEpoch != 0
                    : chunkKeyEpoch <= 0 || chunkKeyEpoch > header.KeyEpoch || header.GetGroupEpoch(chunkKeyEpoch) is null)
                    throw new FileServiceException("チャンクの暗号化 KeyEpoch が不正です。v2 アップロードには X-Chunk-KeyEpoch が必要です。");

                // ファイルサイズ上限（Volume:MaxFileSizeBytes）。round 5 ではこの上限が
                // plain 側（FileService）にしかなく、E2EE upload-chunk の replace=true による
                // 末尾追記（chunkIndex == ChunkCount）が無制限にディスクを消費できた（sparse-fill DoS）。
                // 保存済みチャンク長の合計に対して投影後の平文サイズで判定する。
                long storedSoFar = 0;
                for (int i = 0; i < entry.ChunkSizes.Count; i++)
                    storedSoFar = checked(storedSoFar + entry.ChunkSizes[i]);
                // （二重カウント気味になるが、DoS 防護としては過大評価側に倒すのが安全）。
                if (entry.PendingChunks is not null)
                {
                    foreach (var pending in entry.PendingChunks.Values)
                        storedSoFar = checked(storedSoFar + pending.Size);
                }
                long oldChunkLen = chunkIndex < entry.ChunkSizes.Count ? entry.ChunkSizes[chunkIndex] : 0;
                long projectedStored = Math.Max(0, checked(storedSoFar - oldChunkLen + dataLength));

                // 差分上書き（replace）か新規順次アップロードかで範囲チェックを切替。
                // replace=true: 既存チャンクの上書き、または末尾追記（可視 + 未確定の effective 数まで）を許可。
                //   既存チャンク上書きは revision を +1 して、旧バージョンの暗号文との
                //   混同を防ぐ（revision は AAD に bind される）。
                // replace=false: 従来の順次アップロード強制（新規ファイル作成用）。
                //
                // ファイル単位の可視化（staged visibility）: チャンクモードの replace は
                // PendingChunks に退避され、FinalizeFileAsync の一括昇格で初めて読み取り側に見える。
                // 排他の単位をチャンクでなくファイルにするため（昇格はカタログ R-M-W 1 回で完了し、
                // 複数チャンク差し替え中の読み手が新旧混在のファイルを読めない）。
                // 範囲チェックは可視 ChunkCount と未確定最大インデックスの effective 数に対して行う。
                int effectiveChunkCount = entry.ChunkCount;
                if (entry.PendingChunks is not null)
                {
                    foreach (int pendingIndex in entry.PendingChunks.Keys)
                        effectiveChunkCount = Math.Max(effectiveChunkCount, pendingIndex + 1);
                }
                int projectedChunkCount = Math.Max(effectiveChunkCount, replace ? chunkIndex + 1 : effectiveChunkCount);
                long projectedPlain = ComputePlainSize(projectedStored, projectedChunkCount);
                if (projectedPlain > _volumeService.MaxFileSizeBytes)
                    throw new FileServiceException(
                        $"ファイルサイズが上限 ({_volumeService.MaxFileSizeBytes:N0} バイト) を超えています。");

                if (replace)
                {
                    if (chunkIndex > effectiveChunkCount)
                        throw new FileServiceException($"チャンク {chunkIndex} は範囲外です（差分上書きは 0-{effectiveChunkCount}）。");
                }
                else
                {
                    if (chunkIndex >= entry.ChunkCount)
                        throw new FileServiceException($"チャンクインデックス {chunkIndex} は範囲外です（0-{entry.ChunkCount - 1}）。");

                    // 順不同アップロードの厳密検出: 現在のチャンクインデックスが、
                    // これまでにアップロード済みのチャンク数と一致しない場合は拒否。
                    // 同じ chunkIndex の二重アップロードもここで弾く。
                    if (entry.ChunkSizes.Count != chunkIndex)
                        throw new FileServiceException($"チャンク {chunkIndex} は順番にアップロードしてください（期待インデックス: {entry.ChunkSizes.Count}）。");
                }

                // Content-Length（クライアント設定で信頼できない）による巨大バッファ割り当て DoS を防ぐ。
                // E2EE チャンクの暗号文 = 平文チャンク + nonce(12) + tag(16) + salt(16, 先頭のみ)。
                long maxEncChunkBytes = (long)header.ChunkSize + NonceSize + TagSize
                    + (chunkIndex == 0 ? SaltSize : 0);
                if (dataLength < 0 || dataLength > maxEncChunkBytes)
                    throw new FileServiceException($"チャンクデータ長 ({dataLength}) が上限 ({maxEncChunkBytes} バイト) を超えています。");

                byte[] chunkData = new byte[checked((int)dataLength)];
                int totalRead = 0;
                while (totalRead < chunkData.Length)
                {
                    int read = await data.ReadAsync(chunkData.AsMemory(totalRead), ct);
                    if (read == 0) break;
                    totalRead += read;
                }
                if (totalRead != chunkData.Length)
                    throw new FileServiceException("リクエスト本文がContent-Lengthより短いです。");

                string hashHex = Convert.ToHexString(
                    System.Security.Cryptography.SHA256.HashData(chunkData));

                string newChunkObjectId = $"{fileId}/versions/{Guid.NewGuid():N}";
                string? supersededPendingId = replace && entry.PendingChunks is not null
                    && entry.PendingChunks.TryGetValue(chunkIndex, out var previousPending)
                    ? previousPending.ObjectId : null;

                using (var chunkStream = new MemoryStream(chunkData, writable: false))
                {
                    try
                    {
                        await _chunkStore.WriteChunkAsync(volumeName, newChunkObjectId, chunkIndex, chunkStream, ct);
                    }
                    catch
                    {
                        // A failed response can follow an accepted PUT. This generation
                        // has never been published, so attempt cleanup independently of ct.
                        try { await DeleteChunkObjectsUnlessRehearsingAsync(volumeName, newChunkObjectId, CancellationToken.None); }
                        catch { }
                        throw;
                    }
                }

                if (replace)
                {
                    // チャンクモードの差分上書き: ファイル単位の可視化（staged visibility）。
                    // 未確定チャンクとして PendingChunks に退避し、可視カタログ
                    // （ChunkObjectIds / Sizes / Hashes / Revisions / KeyEpochs / ChunkCount）は
                    // 一切更新しない。FinalizeFileAsync の一括昇格で初めて読み取り側に見えるため、
                    // 複数チャンクの差し替え中でも読み手は常に完全な旧バージョンを見る。
                    // 旧チャンクオブジェクトも昇格まで保持する（中途半端な状態で公開しない）。
                    // 新規順次アップロード（replace=false）は従来通り即時反映する
                    //（半完成の新ファイルは確定まで読めない方が自然だが、既存クライアントの
                    // アップロード途中リスト取得・レジューム動作を変えないため）。
                    entry.PendingLeaseHash = leaseHash;
                    entry.PendingChunks ??= [];
                    entry.PendingChunks[chunkIndex] = new E2eePendingChunk
                    {
                        ObjectId = newChunkObjectId,
                        Size = chunkData.Length,
                        Hash = hashHex,
                        Revision = newRevision,
                        KeyEpoch = chunkKeyEpoch,
                    };
                }
                else
                {
                    // 新規順次アップロードは staging しないため、従来通り即時反映する。
                    // 書き込みセッション間の排他は E2eeWriteLeaseService のファイル単位リースで
                    // 保証される。crypto format v2: チャンクを暗号化したときの keyEpoch を記録する。
                    if (chunkIndex == entry.ChunkCount)
                        entry.ChunkCount = chunkIndex + 1; // 末尾追記: チャンクを拡張
                    while (entry.ChunkSizes.Count <= chunkIndex)
                        entry.ChunkSizes.Add(0);
                    entry.ChunkSizes[chunkIndex] = chunkData.Length;

                    while (entry.ChunkHashes.Count <= chunkIndex)
                        entry.ChunkHashes.Add("");
                    entry.ChunkHashes[chunkIndex] = hashHex;

                    while (entry.ChunkRevisions.Count <= chunkIndex)
                        entry.ChunkRevisions.Add(0);
                    entry.ChunkRevisions[chunkIndex] = newRevision;

                    while (entry.ChunkKeyEpochs.Count <= chunkIndex)
                        entry.ChunkKeyEpochs.Add(entry.KeyEpoch);
                    entry.ChunkKeyEpochs[chunkIndex] = chunkKeyEpoch;

                    while (entry.ChunkObjectIds.Count <= chunkIndex)
                        entry.ChunkObjectIds.Add("");
                    entry.ChunkObjectIds[chunkIndex] = newChunkObjectId;
                }

                try
                {
                    await SaveCatalogAsync(volumeName, catalog, ct);
                }
                catch
                {
                    // WriteAtomicAsync は保存後に応答だけが失われても例外を返し得る。
                    // カタログを再読込して新オブジェクトへの参照がないと確定できた
                    // 場合だけ回収し、再読込不能時は孤児を許容して暗号文を保全する。
                    await DeleteChunkObjectIfUnreferencedAsync(volumeName, newChunkObjectId);
                    throw;
                }
                // Only retire the earlier pending generation after its replacement
                // is durable. Readers still own the visible generation until finalize.
                if (supersededPendingId is not null
                    && supersededPendingId.StartsWith(fileId + "/versions/", StringComparison.Ordinal)
                    && !entry.ChunkObjectIds.Contains(supersededPendingId, StringComparer.Ordinal)
                    && !entry.PendingChunks!.Values.Any(p => p.ObjectId == supersededPendingId))
                {
                    try { await DeleteChunkObjectsUnlessRehearsingAsync(volumeName, supersededPendingId, CancellationToken.None); }
                    catch { }
                }
            }
        }
        finally
        {
            volGate.Release();
        }
    }

    /// <summary>チャンクをダウンロード。revision と（v2 の場合）暗号化時の keyEpoch を返す。</summary>
    public async Task<(Stream Stream, long Length, int Revision, int KeyEpoch)> DownloadChunkAsync(
        string volumeName, string fileId, int chunkIndex, CancellationToken ct = default,
        long? expectedContentGeneration = null)
    {
        GetE2eeHeader(volumeName);

        var gate = _fileGates.GetOrAdd((volumeName, fileId), _ => new AsyncFileGate());
        var readLock = await gate.EnterReadAsync(ct);

        try
        {
            var catalog = await LoadCatalogAsync(volumeName, ct, fileId);

            if (!catalog.Files.TryGetValue(fileId, out var entry))
                throw new FileServiceException($"ファイル '{fileId}' が見つかりません。");

            if (entry.UploadPending)
                throw new FileServiceException("アップロードはまだ確定していません。");
            if (expectedContentGeneration is long expected && entry.ContentGeneration != expected)
                throw new E2eeReadIntegrityException("ファイルの確定内容が変更されました。読み取りをやり直してください。");

            if (chunkIndex < 0 || chunkIndex >= entry.ChunkCount)
                throw new FileServiceException($"チャンクインデックス {chunkIndex} は範囲外です。");
            if (entry.NeedsRepair)
                throw new FileServiceException($"ファイル '{fileId}' は要修復状態です。暗号文の整合性を確認してください。");

            int revision = chunkIndex < entry.ChunkRevisions.Count ? entry.ChunkRevisions[chunkIndex] : 0;
            int keyEpoch = chunkIndex < entry.ChunkKeyEpochs.Count ? entry.ChunkKeyEpochs[chunkIndex] : entry.KeyEpoch;

            string chunkObjectId = GetChunkObjectId(entry, chunkIndex);
            byte[]? chunkData = await _chunkStore.ReadChunkAsync(volumeName, chunkObjectId, chunkIndex, ct);
            if (chunkData is null)
                throw new FileServiceException($"チャンク {chunkIndex} が見つかりません。");
            return (new GateReadStream(new MemoryStream(chunkData), readLock), chunkData.Length, revision, keyEpoch);
        }
        catch
        {
            readLock.Dispose();
            throw;
        }
    }

    /// <summary>チャンクの事前計算ハッシュと revision を返す（カタログ参照のみ、データ読み取りなし）。</summary>
    public async Task<(string? Hash, int Revision)> GetChunkHashAsync(
        string volumeName, string fileId, int chunkIndex, CancellationToken ct = default,
        string? leaseToken = null, bool committedOnly = false, long? expectedContentGeneration = null)
    {
        var header = GetE2eeHeader(volumeName);

        // A single S3 catalog object is atomically published. Only a generation-pinned,
        // committed, personal v1 reader can use a fresh snapshot without the writer gate.
        // Unpinned, writer, group, DB-authoritative and other stores retain their gate.
        bool readSnapshot = committedOnly && string.IsNullOrEmpty(leaseToken)
            && expectedContentGeneration is > 0 && _storage is S3StorageProvider
            && IsLegacyPersonalVolume(volumeName) && !header.IsGroupE2ee && !header.RequiresGroupTransport
            && header.KeyEpoch == 0 && !string.IsNullOrEmpty(header.VolumeId)
            && _dbCatalog?.Targets(volumeName) != true;
        string? volumeId = header.VolumeId;
        var volGate = readSnapshot ? null : _volumeGates.GetOrAdd(volumeName, _ => new SemaphoreSlim(1, 1));
        if (volGate is not null) await volGate.WaitAsync(ct);
        try
        {
            var catalog = readSnapshot
                ? ParseCatalog(await ReadCatalogBytesAsync(volumeName, ct))
                : await LoadCatalogAsync(volumeName, ct, fileId);
            if (readSnapshot)
            {
                await ValidateLegacyReadAsync(volumeName, ct);
                var current = GetE2eeHeader(volumeName);
                if (!ReferenceEquals(header, current) || current.VolumeId != volumeId
                    || current.IsGroupE2ee || current.RequiresGroupTransport || current.KeyEpoch != 0
                    || _dbCatalog?.Targets(volumeName) == true)
                    throw new E2eeReadIntegrityException("The mounted personal volume changed while reading the committed snapshot.");
            }

            if (!catalog.Files.TryGetValue(fileId, out var entry))
                return (null, 0);

            if (expectedContentGeneration is long expected && entry.ContentGeneration != expected)
                throw new E2eeReadIntegrityException("ファイルの確定内容が変更されました。読み取りをやり直してください。");

            if (chunkIndex < 0)
                return (null, 0);

            // Only the active writer needs pending revisions for retries.
            if (!committedOnly && entry.PendingLeaseHash == LeaseHash(leaseToken)
                && entry.PendingChunks is not null && entry.PendingChunks.TryGetValue(chunkIndex, out var pending))
                return (pending.Hash, pending.Revision);

            if (chunkIndex >= entry.ChunkHashes.Count)
                return (null, 0);

            string hash = entry.ChunkHashes[chunkIndex];
            int revision = chunkIndex < entry.ChunkRevisions.Count ? entry.ChunkRevisions[chunkIndex] : 0;
            return string.IsNullOrEmpty(hash) ? (null, 0) : (hash, revision);
        }
        finally
        {
            volGate?.Release();
        }
    }

    /// <summary>アップロード完了を確定。</summary>
    public async Task<long> FinalizeFileAsync(string volumeName, string fileId, E2eeFinalizeFileRequest request, CancellationToken ct = default, string? leaseToken = null, string? actor = null)
    {
        var header = GetE2eeHeader(volumeName);
        // ボリュームゲートでカタログ R-M-W を直列化 (H-9)
        var volGate = _volumeGates.GetOrAdd(volumeName, _ => new SemaphoreSlim(1, 1));
        await volGate.WaitAsync(ct);
        try
        {
            using var distributedCatalogLock = await AcquireCatalogLockAsync(volumeName, ct);
            var gate = _fileGates.GetOrAdd((volumeName, fileId), _ => new AsyncFileGate());
            using (await gate.EnterWriteAsync(ct))
            {
                bool dbMode = _dbCatalog?.Targets(volumeName) == true;
                string? catalogId = null, requestSha = null;
                E2eeCatalogDbFence? fence = null;
                if (dbMode)
                {
                    if (request.OperationId is not Guid operation || operation == Guid.Empty
                        || request.ExpectedContentGeneration is not long generation || generation < 0
                        || string.IsNullOrEmpty(actor) || string.IsNullOrEmpty(leaseToken))
                        throw new FileServiceException("DB rehearsal requires a save ID, the expected file generation and an authenticated lease.");
                    catalogId = _dbCatalog!.RequireCatalogId(volumeName, header.VolumeId);
                    fence = _dbCatalog.MountedFence(volumeName);
                    if (request.ExpectedAuthorityEpoch != fence.Value.Epoch)
                        throw new E2eeSaveAuthorityChangedException();
                    requestSha = E2eeCatalogDbCommit.RequestFingerprint(_dbCatalog.RecoveryScope(fence.Value), catalogId,
                        fileId, actor, LeaseHash(leaseToken)!, generation, request.ActualEncryptedLength,
                        request.ChunkCount, request.ExpectedRevision);
                    long? recorded = await _dbCatalog.UseAsync(db => E2eeCatalogDbCommit.FindAsync(db,
                        catalogId, fileId, operation, generation, requestSha, ct, fence));
                    if (recorded.HasValue) return recorded.Value;
                }

                var catalog = await LoadCatalogAsync(volumeName, ct);
                bool legacyReceipt = !dbMode && IsLegacyPersonalVolume(volumeName) && request.OperationId.HasValue;
                if (legacyReceipt)
                {
                    if (request.OperationId == Guid.Empty || request.ExpectedContentGeneration is not long originalGeneration
                        || originalGeneration < 0 || string.IsNullOrEmpty(actor) || string.IsNullOrEmpty(leaseToken))
                        throw new FileServiceException("A save ID, expected file generation and authenticated lease are required.");
                    if (request.ExpectedAuthorityEpoch.HasValue || string.IsNullOrEmpty(header.VolumeId))
                        throw new E2eeSaveAuthorityChangedException();
                    requestSha = E2eeCatalogDbCommit.RequestFingerprint("legacy-personal", header.VolumeId,
                        fileId, actor, LeaseHash(leaseToken)!, originalGeneration, request.ActualEncryptedLength,
                        request.ChunkCount, request.ExpectedRevision);
                    if (catalog.LatestSaveReceipts.TryGetValue(fileId, out var receipt) && receipt.Id == request.OperationId)
                    {
                        if (receipt.Fingerprint != requestSha
                            || !catalog.Files.TryGetValue(fileId, out var current)
                            || current.ContentGeneration != receipt.Generation
                            || current.UploadPending || current.PendingChunks is { Count: > 0 })
                            throw new E2eeCatalogConflictException("The recorded save no longer matches this file.");
                        EnsureFileCanBeUpdated(header, current);
                        return receipt.Generation;
                    }
                }
                if (request.ExpectedRevision is long expected && expected != catalog.Revision)
                    throw new E2eeCatalogConflictException("カタログが変更されました。再読込してください。");
                if (!catalog.Files.TryGetValue(fileId, out var entry))
                    throw new FileServiceException($"ファイル '{fileId}' が見つかりません。");

                EnsureFileCanBeUpdated(header, entry);
                if ((dbMode || legacyReceipt) && entry.ContentGeneration != request.ExpectedContentGeneration)
                    throw new E2eeCatalogConflictException("The file generation changed before publication.");

                bool contentChanged = entry.UploadPending
                    || entry.PendingChunks is { Count: > 0 }
                    || (request.ChunkCount is int requestedCount && requestedCount != entry.ChunkCount)
                    || request.ActualEncryptedLength != entry.EncryptedLength;

                // ファイル単位の可視化: 未確定チャンク（replace 分）をここで一括昇格する。
                // 昇格はカタログ R-M-W 1 回で完了するため、読み手は常に完全な旧版か完全な新版の
                // どちらかを見る（チャンク単位の断片公開がない）。昇格前の可視 ObjectId は
                // 検証成功後（SaveCatalogAsync 後）にベストエフォートで削除する。検証失敗時は
                // 保存しないため未確定チャンクと旧データは無傷 — クライアントは再確定または
                // ファイル削除で回復できる。
                List<string> removedObjectIds = [];
                if (entry.PendingChunks is { Count: > 0 })
                {
                    if (entry.PendingLeaseHash != LeaseHash(leaseToken))
                        throw new FileServiceException("未確定チャンクの書き込みリースが一致しません。");
                    entry.PendingLeaseHash = null;
                    foreach (var (pendingIndex, pending) in entry.PendingChunks)
                    {
                        string? oldObjectId = pendingIndex < entry.ChunkObjectIds.Count ? entry.ChunkObjectIds[pendingIndex] : null;
                        while (entry.ChunkObjectIds.Count <= pendingIndex) entry.ChunkObjectIds.Add("");
                        while (entry.ChunkSizes.Count <= pendingIndex) entry.ChunkSizes.Add(0);
                        while (entry.ChunkHashes.Count <= pendingIndex) entry.ChunkHashes.Add("");
                        while (entry.ChunkRevisions.Count <= pendingIndex) entry.ChunkRevisions.Add(0);
                        while (entry.ChunkKeyEpochs.Count <= pendingIndex) entry.ChunkKeyEpochs.Add(pending.KeyEpoch);

                        if (!string.IsNullOrWhiteSpace(oldObjectId) && oldObjectId != fileId && oldObjectId != pending.ObjectId)
                            removedObjectIds.Add(oldObjectId);

                        entry.ChunkObjectIds[pendingIndex] = pending.ObjectId;
                        entry.ChunkSizes[pendingIndex] = pending.Size;
                        entry.ChunkHashes[pendingIndex] = pending.Hash;
                        entry.ChunkRevisions[pendingIndex] = pending.Revision;
                        entry.ChunkKeyEpochs[pendingIndex] = pending.KeyEpoch;
                    }
                    entry.ChunkCount = Math.Max(entry.ChunkCount, entry.PendingChunks.Keys.Max() + 1);
                    entry.PendingChunks = null;
                }

                int requestedChunkCount = request.ChunkCount ?? entry.ChunkCount;
                if (requestedChunkCount <= 0 || requestedChunkCount > entry.ChunkCount
                    || entry.ChunkSizes.Count < requestedChunkCount)
                    throw new FileServiceException("チャンク数が不正です。");
                long actualStoredLength = 0;
                for (int i = 0; i < requestedChunkCount; i++)
                    actualStoredLength = checked(actualStoredLength + entry.ChunkSizes[i]);
                if (request.ActualEncryptedLength != actualStoredLength)
                    throw new FileServiceException("暗号化後ファイルサイズが保存済みチャンク長と一致しません。");
                long plainLength = ComputePlainSize(actualStoredLength, requestedChunkCount);
                if (plainLength > MaxPlainSize)
                    throw new FileServiceException("ファイルサイズは1PB以下である必要があります。");
                await EnsureQuotaAsync(volumeName, entry.OwnerUsername, entry,
                    actualStoredLength, requestedChunkCount, ct);
                entry.EncryptedLength = actualStoredLength;
                entry.UploadPending = false;
                entry.ModifiedAt = DateTimeOffset.UtcNow;
                if (contentChanged)
                    entry.ContentGeneration = checked(catalog.Revision + 1);

                // ファイル長変更（縮小）時のチャンク数調整（論理切り詰め）。
                // チャンクモードの物理チャンク削除はベストエフォート（カタログ整合性を優先）。
                if (request.ChunkCount is int newCc && newCc >= 0 && newCc < entry.ChunkCount)
                {
                    for (int i = newCc; i < entry.ChunkObjectIds.Count; i++)
                    {
                        string objectId = entry.ChunkObjectIds[i];
                        if (!string.IsNullOrWhiteSpace(objectId) && objectId != fileId)
                            removedObjectIds.Add(objectId);
                    }
                    entry.ChunkCount = newCc;
                    if (entry.ChunkSizes.Count > newCc) entry.ChunkSizes.RemoveRange(newCc, entry.ChunkSizes.Count - newCc);
                    if (entry.ChunkHashes.Count > newCc) entry.ChunkHashes.RemoveRange(newCc, entry.ChunkHashes.Count - newCc);
                    if (entry.ChunkRevisions.Count > newCc) entry.ChunkRevisions.RemoveRange(newCc, entry.ChunkRevisions.Count - newCc);
                    if (entry.ChunkKeyEpochs.Count > newCc) entry.ChunkKeyEpochs.RemoveRange(newCc, entry.ChunkKeyEpochs.Count - newCc);
                    if (entry.ChunkObjectIds.Count > newCc) entry.ChunkObjectIds.RemoveRange(newCc, entry.ChunkObjectIds.Count - newCc);
                }

                if (dbMode)
                {
                    var replacement = E2eeCatalogDbSnapshot.EncodeFile(catalogId!, entry);
                    return await _dbCatalog!.UseAsync(db => E2eeCatalogDbCommit.PublishAsync(db,
                        catalogId!, fileId, request.OperationId!.Value, request.ExpectedContentGeneration!.Value,
                        requestSha!, replacement, ct, fence));
                }
                if (legacyReceipt)
                    catalog.LatestSaveReceipts[fileId] = new(request.OperationId!.Value, requestSha!, entry.ContentGeneration);
                else
                    catalog.LatestSaveReceipts.Remove(fileId);
                await SaveCatalogAsync(volumeName, catalog, ct);

                foreach (string objectId in removedObjectIds.Distinct(StringComparer.Ordinal))
                {
                    try { await DeleteChunkObjectsUnlessRehearsingAsync(volumeName, objectId, CancellationToken.None); }
                    catch { /* 切り詰めは公開済み。旧世代の削除はベストエフォート。 */ }
                }
                return entry.ContentGeneration;
            }
        }
        finally
        {
            volGate.Release();
        }
    }

    /// <summary>
    /// crypto format v2: ファイル鍵を新しい GroupKey epoch に再ラップする（GroupKey ローテーション後の
    /// epoch migration / 更新時 migration）。チャンク本体は不変 — WrappedFileKey と KeyEpoch のみ更新。
    /// オーナーまたは現行メンバーがクライアント側で DEK をアンラップ → 新 epoch の GroupKey で再ラップして送信。
    /// </summary>
    public async Task RewrapFileKeysAsync(string volumeName, E2eeRewrapFileKeysRequest request, string requesterUsername, CancellationToken ct = default)
    {
        if (request.Rewraps.Count > 1024)
            throw new FileServiceException("一度に再ラップできるファイル数が多すぎます。");
        var header = GetE2eeHeader(volumeName);
        if (string.IsNullOrEmpty(header.VolumeId))
            throw new FileServiceException("このボリュームは共有 v2 形式に移行されていません。");
        if (!header.HasUserAccess(requesterUsername))
            throw new FileServiceException("このボリュームへのアクセス権がありません。");

        var volGate = _volumeGates.GetOrAdd(volumeName, _ => new SemaphoreSlim(1, 1));
        await volGate.WaitAsync(ct);
        try
        {
            using var distributedCatalogLock = await AcquireCatalogLockAsync(volumeName, ct);
            var catalog = await LoadCatalogAsync(volumeName, ct);
            if (request.ExpectedRevision is long expected && expected != catalog.Revision)
                throw new E2eeCatalogConflictException("カタログが更新されました。");
            foreach (var rewrap in request.Rewraps)
            {
                if (!catalog.Files.TryGetValue(rewrap.FileId, out var entry))
                    throw new FileServiceException($"ファイル '{rewrap.FileId}' が見つかりません。");
                EnsureFileCanBeUpdated(header, entry);
                if (entry.KeyEpoch == 0)
                    throw new FileServiceException("v1 ファイルは鍵の再ラップだけでは v2 形式に変換できません。");
                // 再ラップ先 epoch は現行 epoch のみ（旧 epoch への巻き戻しを防止）。
                if (rewrap.KeyEpoch != header.KeyEpoch || header.GetGroupEpoch(rewrap.KeyEpoch) is null)
                    throw new FileServiceException($"KeyEpoch {rewrap.KeyEpoch} は不正です（現行: {header.KeyEpoch}）。");
                if (rewrap.KeyEpoch < entry.KeyEpoch)
                    throw new FileServiceException($"ファイル '{rewrap.FileId}' の KeyEpoch を巻き戻せません。");
                ValidateWrappedFileKeyShape(rewrap.WrappedFileKey);

                // Older catalogs infer missing chunk epochs from the file's
                // wrap epoch. Materialize that value before changing the wrap.
                while (entry.ChunkKeyEpochs.Count < entry.ChunkCount)
                    entry.ChunkKeyEpochs.Add(entry.KeyEpoch);
                entry.KeyEpoch = rewrap.KeyEpoch;
                entry.WrappedFileKey = rewrap.WrappedFileKey;
            }
            await SaveCatalogAsync(volumeName, catalog, ct);
        }
        finally
        {
            volGate.Release();
        }
    }

    /// <summary>WrappedFileKey の形状検証（algorithm / サイズ）。</summary>
    private static void ValidateWrappedFileKeyShape(VolumeHeader.WrappedKey wrapped)
    {
        if (!string.Equals(wrapped.Algorithm, "aes-256-gcm", StringComparison.Ordinal))
            throw new FileServiceException("WrappedFileKey のアルゴリズムは aes-256-gcm のみサポートです。");
        if (wrapped.Nonce.Length != E2eeCrypto.GcmNonceSize)
            throw new FileServiceException("WrappedFileKey の nonce サイズが不正です。");
        if (wrapped.Ciphertext.Length != E2eeCrypto.MasterKeySize)
            throw new FileServiceException("WrappedFileKey の ciphertext サイズが不正です。");
        if (wrapped.Tag.Length != E2eeCrypto.GcmTagSize)
            throw new FileServiceException("WrappedFileKey の tag サイズが不正です。");
    }

    private static string GetChunkObjectId(E2eeFileEntry entry, int chunkIndex)
        => chunkIndex < entry.ChunkObjectIds.Count && !string.IsNullOrWhiteSpace(entry.ChunkObjectIds[chunkIndex])
            ? entry.ChunkObjectIds[chunkIndex]
            : entry.FileId;

    private static void EnsureFileCanBeUpdated(VolumeHeader header, E2eeFileEntry entry)
    {
        if (entry.NeedsRepair)
            throw new FileServiceException(
                $"ファイル '{entry.FileId}' は要修復状態です。暗号文の整合性を確認してから更新してください。");
        if (header.RevocationEpoch > entry.CreatedKeyEpoch)
            throw new FileServiceException(
                "共有解除後の既存ファイルは更新できません。新しいファイルIDで再暗号化して再アップロードしてください。");
    }

    private async Task ReclaimAbandonedUploadsAsync(string volumeName, string username,
        string? creatingFileId, CancellationToken ct)
    {
        var snapshot = await LoadCatalogAsync(volumeName, ct);
        var cutoff = DateTimeOffset.UtcNow - AbandonedUploadGrace;
        foreach (var entry in snapshot.Files.Values)
        {
            if (!entry.UploadPending || entry.FileId == creatingFileId || entry.CreatedAt > cutoff
                || (!string.IsNullOrEmpty(entry.OwnerUsername) && entry.OwnerUsername != username)
                || !Guid.TryParseExact(entry.FileId, "N", out var id) || id.ToString("N") != entry.FileId)
                continue;

            // Lease guard before catalog lock, just as for file replacement.
            await _leases.RunIfInactiveAsync(volumeName, entry.FileId,
                () => DeleteCoreAsync(volumeName, entry.FileId, ct, null,
                    pendingOnly: true, abandonedBefore: cutoff), ct);
        }
    }

    internal async Task<(int ExaminedCount, int RemovedCount, string? NextAfterFileId)> ReclaimExpiredOwnerUploadsAsync(
        string volumeName, string username, string? afterFileId, CancellationToken ct)
    {
        var header = GetE2eeHeader(volumeName);
        if (!IsLegacyPersonalVolume(volumeName) || header.OwnerUser != username || UsesSaveReceipts(volumeName))
            throw new FileServiceException("Expired upload maintenance requires the owner of a mounted legacy personal volume.");
        if (afterFileId is not null && !IsCanonicalFileId(afterFileId))
            throw new FileServiceException("Invalid pending upload cursor.");
        var cutoff = DateTimeOffset.UtcNow - AbandonedUploadGrace;
        var snapshot = await LoadCatalogAsync(volumeName, ct);
        var (candidates, nextAfterFileId) = SelectExpiredOwnerUploadPage(
            snapshot.Files.Values, username, cutoff, afterFileId);

        int removed = 0;
        foreach (var entry in candidates)
        {
            // Keep the lease guard outside the catalog lock, consistent with
            // upload/finalize. A renewed or replaced entry must not be removed.
            await _leases.RunIfInactiveAsync(volumeName, entry.FileId, async () =>
            {
                if (await DeleteCoreAsync(volumeName, entry.FileId, ct, null, pendingOnly: true,
                    abandonedBefore: cutoff, expectedPendingOwner: username, expectedCreatedAt: entry.CreatedAt,
                    requirePhysicalDeletion: true))
                    removed++;
            }, ct);
        }

        return (candidates.Length, removed, nextAfterFileId);
    }

    private static bool IsCanonicalFileId(string fileId)
        => Guid.TryParseExact(fileId, "N", out var id) && id.ToString("N") == fileId;

    internal static (E2eeFileEntry[] Candidates, string? NextAfterFileId) SelectExpiredOwnerUploadPage(
        IEnumerable<E2eeFileEntry> entries, string username, DateTimeOffset cutoff, string? afterFileId)
    {
        const int pageSize = 16;
        var page = entries
            .Where(entry => entry.UploadPending && entry.CreatedAt <= cutoff
                && entry.OwnerUsername == username && IsCanonicalFileId(entry.FileId)
                && (afterFileId is null || StringComparer.Ordinal.Compare(entry.FileId, afterFileId) > 0))
            .OrderBy(entry => entry.FileId, StringComparer.Ordinal)
            .Take(pageSize + 1).ToArray();
        // A live lease can fill a page. The continuation must advance over
        // examined entries even when none was removed.
        return page.Length > pageSize
            ? (page[..pageSize], page[pageSize - 1].FileId)
            : (page, null);
    }

    private async Task EnsureQuotaAsync(string volumeName, string username, E2eeFileEntry current,
        long encryptedLength, int chunkCount, CancellationToken ct)
    {
        var (header, _) = _volumeService.GetMounted(volumeName);
        if (!header.UserQuotas.TryGetValue(username, out var quota) || quota <= 0)
            return;

        var catalog = await LoadCatalogAsync(volumeName, ct);
        long used = 0;
        foreach (var entry in catalog.Files.Values)
        {
            if (entry.FileId == current.FileId) continue;
            if (entry.OwnerUsername == username || string.IsNullOrEmpty(entry.OwnerUsername))
                used = checked(used + ComputePlainSize(entry.EncryptedLength, entry.ChunkCount));
        }

        long requested = ComputePlainSize(encryptedLength, chunkCount);
        if (checked(used + requested) > quota)
            throw new FileServiceException("ユーザーのクォータを超えています。");
    }

    /// <summary>ファイル一覧を返す。</summary>
    public async Task<E2eeListFilesResponse> ListFilesAsync(string volumeName, CancellationToken ct = default)
    {
        var header = GetE2eeHeader(volumeName);
        var catalog = await LoadCatalogForListingAsync(volumeName, header, ct);

        // Catalog absence does not mean a gate is idle: deletion and queued
        // downloads may still own it. Retain gates until volume cleanup so a
        // recreated file ID and older requests continue sharing the same gate.
        return new E2eeListFilesResponse(
            catalog.Files.Values.Where(f => !f.UploadPending).OrderBy(f => f.CreatedAt).ToList(),
            catalog.Revision);
    }

    /// <summary>
    /// ファイルとフォルダの暗号化カタログをまとめて返す。
    /// 平文名は含めず、フォルダ名・ファイル名の復号はクライアントだけが行う。
    /// </summary>
    public async Task<E2eeListEntriesResponse> ListEntriesAsync(string volumeName, CancellationToken ct = default)
    {
        var header = GetE2eeHeader(volumeName);
        var catalog = await LoadCatalogForListingAsync(volumeName, header, ct);
        return new E2eeListEntriesResponse(
            catalog.Files.Values.Where(f => !f.UploadPending).OrderBy(f => f.CreatedAt).ToArray(),
            catalog.Directories.Values.OrderBy(d => d.CreatedAt).ToArray(),
            catalog.Revision);
    }

    /// <summary>空フォルダを暗号化カタログへ追加する。</summary>
    public async Task<E2eeDirectoryEntry> CreateDirectoryAsync(
        string volumeName, E2eeCreateDirectoryRequest request, string ownerUsername,
        CancellationToken ct = default)
    {
        GetE2eeHeader(volumeName);
        if (string.IsNullOrWhiteSpace(request.EncryptedName) || request.EncryptedName.Length > 4096)
            throw new FileServiceException("暗号化フォルダ名が不正です。");
        ValidateDirectoryId(request.DirectoryId, allowNull: true);
        ValidateDirectoryId(request.ParentDirectoryId, allowNull: true);

        var volGate = _volumeGates.GetOrAdd(volumeName, _ => new SemaphoreSlim(1, 1));
        await volGate.WaitAsync(ct);
        try
        {
            using var distributedCatalogLock = await AcquireCatalogLockAsync(volumeName, ct);
            var catalog = await LoadCatalogAsync(volumeName, ct);
            if (request.ExpectedRevision is long expected && expected != catalog.Revision)
                throw new E2eeCatalogConflictException("カタログが変更されました。再読込してください。");
            if (request.ParentDirectoryId is not null
                && !catalog.Directories.ContainsKey(request.ParentDirectoryId))
                throw new FileServiceException("親フォルダが見つかりません。");

            string directoryId = request.DirectoryId ?? Guid.NewGuid().ToString("N");
            ValidateDirectoryId(directoryId, allowNull: false);
            if (catalog.Directories.ContainsKey(directoryId) || catalog.Files.ContainsKey(directoryId))
                throw new FileServiceException("フォルダIDが重複しています。");

            var entry = new E2eeDirectoryEntry
            {
                DirectoryId = directoryId,
                EncryptedName = request.EncryptedName,
                ParentDirectoryId = request.ParentDirectoryId,
                CreatedAt = DateTimeOffset.UtcNow,
                ModifiedAt = DateTimeOffset.UtcNow,
                OwnerUsername = ownerUsername,
            };
            catalog.Directories[directoryId] = entry;
            await SaveCatalogAsync(volumeName, catalog, ct);
            return entry;
        }
        finally
        {
            volGate.Release();
        }
    }

    /// <summary>空フォルダを削除する。子が残っている場合は削除しない。</summary>
    public async Task DeleteDirectoryAsync(
        string volumeName, string directoryId, long expectedRevision = 0,
        CancellationToken ct = default)
    {
        GetE2eeHeader(volumeName);
        ValidateDirectoryId(directoryId, allowNull: false);

        var volGate = _volumeGates.GetOrAdd(volumeName, _ => new SemaphoreSlim(1, 1));
        await volGate.WaitAsync(ct);
        try
        {
            using var distributedCatalogLock = await AcquireCatalogLockAsync(volumeName, ct);
            var catalog = await LoadCatalogAsync(volumeName, ct);
            EnsureExpectedRevision(catalog, expectedRevision, volumeName);
            if (!catalog.Directories.ContainsKey(directoryId))
                throw new FileServiceException("フォルダが見つかりません。");
            if (catalog.Directories.Values.Any(d => d.ParentDirectoryId == directoryId)
                || catalog.Files.Values.Any(f => f.ParentDirectoryId == directoryId))
                throw new FileServiceException("フォルダが空ではありません。");

            catalog.Directories.Remove(directoryId);
            await SaveCatalogAsync(volumeName, catalog, ct);
        }
        finally
        {
            volGate.Release();
        }
    }

    /// <summary>
    /// 暗号化名と不透明な親IDを一つのカタログ更新で変更する。
    /// サーバーは平文パスを受け取らず、期待リビジョンが古い場合は競合として拒否する。
    /// </summary>
    public Task MoveEntryAsync(string volumeName, E2eeMoveEntryRequest request, CancellationToken ct = default)
        => MoveCoreAsync(volumeName, request, null, ct);

    internal Task ReplaceFileAsync(string volumeName, E2eeMoveEntryRequest request,
        string targetId, E2eeWriteLeaseService leases, CancellationToken ct)
        => leases.RunReplacementAsync(volumeName, request.EntryId, targetId,
            () => MoveCoreAsync(volumeName, request, targetId, ct), ct);

    private async Task MoveCoreAsync(string volumeName, E2eeMoveEntryRequest request,
        string? targetId, CancellationToken ct)
    {
        var header = GetE2eeHeader(volumeName);
        if (string.IsNullOrWhiteSpace(request.EncryptedName) || request.EncryptedName.Length > 4096)
            throw new FileServiceException("暗号化エントリ名が不正です。");
        ValidateDirectoryId(request.EntryId, allowNull: false);
        ValidateDirectoryId(request.ParentDirectoryId, allowNull: true);

        var volGate = _volumeGates.GetOrAdd(volumeName, _ => new SemaphoreSlim(1, 1));
        await volGate.WaitAsync(ct);
        try
        {
            using var distributedCatalogLock = await AcquireCatalogLockAsync(volumeName, ct);
            using var targetGate = targetId is null ? null :
                await _fileGates.GetOrAdd((volumeName, targetId), _ => new AsyncFileGate()).EnterWriteAsync(ct);
            var catalog = await LoadCatalogAsync(volumeName, ct);
            EnsureExpectedRevision(catalog, request.ExpectedRevision ?? 0, volumeName);
            if (request.ParentDirectoryId is not null
                && !catalog.Directories.ContainsKey(request.ParentDirectoryId))
                throw new FileServiceException("移動先フォルダが見つかりません。");

            if (targetId is not null)
            {
                if (request.ExpectedRevision != catalog.Revision)
                    throw new E2eeCatalogConflictException("移動先が変更されました。");
                if (request.EntryType != "file" || targetId == request.EntryId ||
                    !catalog.Files.TryGetValue(targetId, out var target) || target.UploadPending ||
                    target.ParentDirectoryId != request.ParentDirectoryId)
                    throw new FileServiceException("置換先のファイルが不正です。");
                EnsureFileCanBeUpdated(header, target);
                // Only mutate this unpublished snapshot until both entries validate.
                catalog.Files.Remove(targetId);
            }

            if (string.Equals(request.EntryType, "file", StringComparison.Ordinal))
            {
                if (!catalog.Files.TryGetValue(request.EntryId, out var file) || file.UploadPending)
                    throw new FileServiceException("ファイルが見つかりません。");
                EnsureFileCanBeUpdated(header, file);
                file.EncryptedName = request.EncryptedName;
                file.ParentDirectoryId = request.ParentDirectoryId;
                file.ModifiedAt = DateTimeOffset.UtcNow;
            }
            else if (string.Equals(request.EntryType, "directory", StringComparison.Ordinal))
            {
                if (!catalog.Directories.TryGetValue(request.EntryId, out var directory))
                    throw new FileServiceException("フォルダが見つかりません。");
                if (string.Equals(request.ParentDirectoryId, request.EntryId, StringComparison.Ordinal))
                    throw new FileServiceException("フォルダを自分自身へ移動できません。");
                if (IsDescendant(catalog.Directories, request.ParentDirectoryId, request.EntryId))
                    throw new FileServiceException("子フォルダへ移動できません。");
                directory.EncryptedName = request.EncryptedName;
                directory.ParentDirectoryId = request.ParentDirectoryId;
                directory.ModifiedAt = DateTimeOffset.UtcNow;
            }
            else
            {
                throw new FileServiceException("エントリ種別が不正です。");
            }

            await SaveCatalogAsync(volumeName, catalog, ct);
            if (targetId is not null)
            {
                // The replacement is visible. Keep the catalog and file locks
                // until cleanup finishes so reuse of this ID cannot race it.
                try { await DeleteChunkObjectsUnlessRehearsingAsync(volumeName, targetId, CancellationToken.None); }
                catch (Exception ex) { System.Diagnostics.Trace.TraceWarning("Replaced file cleanup failed: {0}", ex.Message); }
            }
        }
        finally
        {
            volGate.Release();
        }
    }

    /// <summary>
    /// 未マウントのE2EEチャンクVolumeからファイルIDだけを列挙する。
    /// サーバーは秘密鍵を必要とせず、暗号化されたカタログの構造だけを扱う。
    /// </summary>
    public async Task<IReadOnlyList<string>> ListStoredFileIdsAsync(
        string volumeName, CancellationToken ct = default)
    {
        var header = await _volumeService.GetStoredHeaderAsync(volumeName, ct);
        EnsureE2eeChunkHeader(volumeName, header);
        var catalog = await LoadCatalogAsync(volumeName, ct);
        return catalog.Files.Keys.OrderBy(id => id, StringComparer.Ordinal).ToArray();
    }

    /// <summary>
    /// E2EE カタログに記録された全チャンクの存在・長さ・暗号文ハッシュを検査する。
    /// サーバーは平文を復号できないため、暗号文の完全性を検査し、認証付き復号は
    /// クライアント側の責務として分離する。
    /// </summary>
    public async Task<FileIntegrityReport> VerifyIntegrityAsync(
        string volumeName, string? fileId = null, CancellationToken ct = default)
    {
        GetE2eeHeader(volumeName);
        return await VerifyIntegrityCoreAsync(volumeName, fileId, ct);
    }

    /// <summary>
    /// 未マウントのE2EEチャンクVolumeを暗号文の長さ・SHA-256で検査する。
    /// E2EEではサーバーが平文鍵を持たないため、マウント不要の監査が可能である。
    /// </summary>
    public async Task<FileIntegrityReport> VerifyStoredIntegrityAsync(
        string volumeName, string? fileId = null, CancellationToken ct = default)
    {
        var header = await _volumeService.GetStoredHeaderAsync(volumeName, ct);
        EnsureE2eeChunkHeader(volumeName, header);
        return await VerifyIntegrityCoreAsync(volumeName, fileId, ct);
    }

    private async Task<FileIntegrityReport> VerifyIntegrityCoreAsync(
        string volumeName, string? fileId, CancellationToken ct)
    {
        var volGate = _volumeGates.GetOrAdd(volumeName, _ => new SemaphoreSlim(1, 1));
        await volGate.WaitAsync(ct);
        try
        {
            using var distributedCatalogLock = await AcquireCatalogLockAsync(volumeName, ct);
            var catalog = await LoadCatalogAsync(volumeName, ct);
            // In-progress uploads are intentionally incomplete; auditing them would mark
            // healthy uploads as damaged and prevent their finalization.
            IEnumerable<KeyValuePair<string, E2eeFileEntry>> entries = catalog.Files.Where(pair => !pair.Value.UploadPending);
            if (fileId is not null)
            {
                if (!catalog.Files.TryGetValue(fileId, out var entry) || entry.UploadPending)
                    throw new FileServiceException($"ファイル '{fileId}' が見つかりません。");
                entries = new[] { new KeyValuePair<string, E2eeFileEntry>(fileId, entry) };
            }

            var scan = await VerifyChunkEntriesAsync(volumeName, entries, ct);
            var issues = scan.Issues;
            bool changed = false;
            foreach (var ((legacyFileId, index), hash) in scan.LegacyHashes)
            {
                if (!catalog.Files.TryGetValue(legacyFileId, out var entry)) continue;
                while (entry.ChunkHashes.Count <= index) entry.ChunkHashes.Add("");
                if (string.IsNullOrWhiteSpace(entry.ChunkHashes[index]))
                {
                    entry.ChunkHashes[index] = hash;
                    changed = true;
                }
            }
            foreach (var issue in issues)
            {
                if (catalog.Files.TryGetValue(issue.FileId, out var entry) && !entry.NeedsRepair)
                {
                    entry.NeedsRepair = true;
                    changed = true;
                }
            }
            if (changed)
                await SaveCatalogAsync(volumeName, catalog, ct);

            return new FileIntegrityReport(issues.Count == 0, issues);
        }
        finally
        {
            volGate.Release();
        }
    }

    private static void EnsureE2eeChunkHeader(string volumeName, VolumeHeader header)
    {
        if (!header.IsE2ee)
            throw new FileServiceException($"ボリューム '{volumeName}' は E2EE ボリュームではありません。");
        if (!string.Equals(header.StorageMode, "chunk", StringComparison.Ordinal))
            throw new FileServiceException(
                $"E2EE ボリューム '{volumeName}' は旧ストレージ形式です。新しいチャンク形式で再作成してください。");
    }

    /// <summary>
    /// E2EE ファイルの全暗号文チャンクが検査に合格した場合だけ NeedsRepair を解除する。
    /// </summary>
    public async Task<FileIntegrityReport> RepairAsync(
        string volumeName, string fileId, CancellationToken ct = default, long? expectedRevision = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(fileId);
        GetE2eeHeader(volumeName);
        var volGate = _volumeGates.GetOrAdd(volumeName, _ => new SemaphoreSlim(1, 1));
        await volGate.WaitAsync(ct);
        try
        {
            using var distributedCatalogLock = await AcquireCatalogLockAsync(volumeName, ct);
            var gate = _fileGates.GetOrAdd((volumeName, fileId), _ => new AsyncFileGate());
            using (await gate.EnterWriteAsync(ct))
            {
                var catalog = await LoadCatalogAsync(volumeName, ct);
                if (expectedRevision is long expected && expected != catalog.Revision)
                    throw new E2eeCatalogConflictException("カタログが更新されました。");
                if (!catalog.Files.TryGetValue(fileId, out var entry))
                    throw new FileServiceException($"ファイル '{fileId}' が見つかりません。");

                if (entry.UploadPending)
                    throw new FileServiceException("アップロードはまだ確定していません。");

                var scan = await VerifyChunkEntriesAsync(
                    volumeName,
                    new[] { new KeyValuePair<string, E2eeFileEntry>(fileId, entry) },
                    ct);
                var issues = scan.Issues;
                bool hashChanged = false;
                foreach (var ((_, index), hash) in scan.LegacyHashes)
                {
                    while (entry.ChunkHashes.Count <= index) entry.ChunkHashes.Add("");
                    if (string.IsNullOrWhiteSpace(entry.ChunkHashes[index]))
                    {
                        entry.ChunkHashes[index] = hash;
                        hashChanged = true;
                    }
                }
                bool shouldRepair = issues.Count > 0;
                if (hashChanged || entry.NeedsRepair != shouldRepair)
                {
                    entry.NeedsRepair = shouldRepair;
                    await SaveCatalogAsync(volumeName, catalog, ct);
                }

                return new FileIntegrityReport(!shouldRepair, issues);
            }
        }
        finally
        {
            volGate.Release();
        }
    }

    /// <summary>マウント時のE2EE整合性監査。異常時もカタログエントリは保持する。</summary>
    public async Task RecoverAsync(string volumeName, CancellationToken ct = default)
    {
        var pending = await RecoverJournalCoreAsync(volumeName, ct, commitJournal: false);
        await VerifyIntegrityAsync(volumeName, ct: ct);
        if (pending.Count > 0)
            await new JournalService(_storage).CommitAllAsync(volumeName, ct);
    }

    /// <summary>
    /// マウント時のE2EEジャーナル復旧。暗号文全量監査はバックグラウンドへ分離し、
    /// 起動時はジャーナルとカタログの妥当性だけを確認する。
    /// </summary>
    public async Task RecoverJournalAsync(string volumeName, CancellationToken ct = default)
        => await RecoverJournalCoreAsync(volumeName, ct, commitJournal: true);

    private async Task<IReadOnlyList<JournalEntry>> RecoverJournalCoreAsync(
        string volumeName, CancellationToken ct, bool commitJournal)
    {
        // E2EE の通常書き込みは専用カタログを使うが、ボリュームジャーナルが
        // 壊れている場合は整合性監査より先に失敗させ、未確定状態を隠さない。
        var journal = new JournalService(_storage);
        var pending = await journal.RecoverAsync(volumeName, ct);

        var volGate = _volumeGates.GetOrAdd(volumeName, _ => new SemaphoreSlim(1, 1));
        await volGate.WaitAsync(ct);
        try
        {
            using var distributedCatalogLock = await AcquireCatalogLockAsync(volumeName, ct);
            var catalog = await LoadCatalogAsync(volumeName, ct);
            bool changed = false;
            foreach (var entry in pending)
            {
                if (entry.Operation == JournalOp.DeleteFile && catalog.Files.Remove(entry.Path))
                    changed = true;
            }

            if (changed)
                await SaveCatalogAsync(volumeName, catalog, ct);
            if (commitJournal && pending.Count > 0)
                await journal.CommitAllAsync(volumeName, ct);
            return pending;
        }
        finally
        {
            volGate.Release();
        }
    }

    /// <summary>指定した E2EE ファイルIDが現在のカタログに存在するか確認する。</summary>
    public async Task<bool> ExistsAsync(string volumeName, string fileId, CancellationToken ct = default)
    {
        GetE2eeHeader(volumeName);
        var catalog = await LoadCatalogAsync(volumeName, ct);
        return catalog.Files.ContainsKey(fileId);
    }

    /// <summary>ファイルを削除。</summary>
    public Task DeleteFileAsync(string volumeName, string fileId, CancellationToken ct = default, long? expectedRevision = null)
        => DeleteCoreAsync(volumeName, fileId, ct, expectedRevision, pendingOnly: false);

    internal Task AbortUploadAsync(string volumeName, string fileId, CancellationToken ct)
        => DeleteCoreAsync(volumeName, fileId, ct, null, pendingOnly: true);

    private async Task<bool> DeleteCoreAsync(string volumeName, string fileId, CancellationToken ct,
        long? expectedRevision, bool pendingOnly, DateTimeOffset? abandonedBefore = null,
        string? expectedPendingOwner = null, DateTimeOffset? expectedCreatedAt = null,
        bool requirePhysicalDeletion = false)
    {
        GetE2eeHeader(volumeName);
        // ボリュームゲートでカタログ R-M-W を直列化 (H-9)
        var volGate = _volumeGates.GetOrAdd(volumeName, _ => new SemaphoreSlim(1, 1));
        await volGate.WaitAsync(ct);
        try
        {
            using var distributedCatalogLock = await AcquireCatalogLockAsync(volumeName, ct);
            var gate = _fileGates.GetOrAdd((volumeName, fileId), _ => new AsyncFileGate());
            using (await gate.EnterWriteAsync(ct))
            {
                var catalog = await LoadCatalogAsync(volumeName, ct);
                if (expectedRevision is long expected && expected != catalog.Revision)
                    throw new E2eeCatalogConflictException("カタログが変更されました。再読込してください。");
                if (abandonedBefore is DateTimeOffset cutoff
                    && (!catalog.Files.TryGetValue(fileId, out var candidate)
                        || candidate.FileId != fileId || !candidate.UploadPending || candidate.CreatedAt > cutoff
                        || (expectedPendingOwner is not null && candidate.OwnerUsername != expectedPendingOwner)
                        || (expectedCreatedAt.HasValue && candidate.CreatedAt != expectedCreatedAt.Value)))
                    return false;
                if (pendingOnly && (!catalog.Files.TryGetValue(fileId, out var staged)
                    || staged.FileId != fileId || !staged.UploadPending))
                    throw new E2eeCatalogConflictException("未確定のアップロードだけを破棄できます。");
                if (!catalog.Files.Remove(fileId))
                    throw new FileServiceException($"ファイル '{fileId}' が見つかりません。");
                await SaveCatalogAsync(volumeName, catalog, ct);

                // Prefix deletion includes all chunk generations under this ID.
                // Keep both locks until it finishes; otherwise a new creation
                // can upload chunks that this older deletion then removes.
                if (requirePhysicalDeletion)
                    await _chunkStore.DeleteChunksWithRetryAsync(volumeName, fileId, ct, throwOnFailure: true);
                else
                    await DeleteChunkObjectsUnlessRehearsingAsync(volumeName, fileId, ct);
                return true;
            }
        }
        finally
        {
            volGate.Release();
        }
    }

    /// <summary>ボリューム削除時に対応するゲートを破棄。</summary>
    public void CleanupVolumeGates(string volumeName)
    {
        foreach (var key in _fileGates.Keys.Where(key => key.Volume == volumeName))
        {
            if (_fileGates.TryRemove(key, out var fileGate))
                fileGate.Dispose();
        }

        if (_volumeGates.TryRemove(volumeName, out var volGate))
            volGate.Dispose();
    }

    /// <summary>E2EE マウント情報を返す。</summary>
    public E2eeMountResponse GetMountInfo(string volumeName)
    {
        var header = GetE2eeHeader(volumeName);
        return new E2eeMountResponse(header.ChunkSize, header.EncryptionMode);
    }

    /// <summary>平文サイズを計算する（E2EE 暗号化フォーマット対応）。</summary>
    public static long ComputePlainSize(long encryptedLength, int chunkCount)
    {
        // フォーマット: salt(16) + [chunk0: nonce(12) + ciphertext + tag(16) | ...]
        // ciphertext = チャンクサイズ（最後のチャンクは実際のサイズ）
        // 平文 = encrypted - salt - chunkCount * (nonce + tag)
        long plain = encryptedLength - (long)SaltSize - (long)chunkCount * E2eeCrypto.ChunkOverhead;
        return Math.Max(0, plain);
    }

    /// <summary>ボリュームの使用量統計を返す。</summary>
    public async Task<E2eeVolumeStats> GetStatsAsync(string volumeName, string username, CancellationToken ct = default)
    {
        GetE2eeHeader(volumeName);
        var catalog = await LoadCatalogAsync(volumeName, ct);
        var (header, _) = _volumeService.GetMounted(volumeName);

        long totalUsed = catalog.Files.Values.Sum(f => ComputePlainSize(f.EncryptedLength, f.ChunkCount));
        long userUsed = catalog.Files.Values
            .Where(f => f.OwnerUsername == username || string.IsNullOrEmpty(f.OwnerUsername))
            .Sum(f => ComputePlainSize(f.EncryptedLength, f.ChunkCount));
        long quota = header.UserQuotas.TryGetValue(username, out var q) ? q : 0;
        int totalFiles = catalog.Files.Count;
        int userFiles = catalog.Files.Values
            .Count(f => f.OwnerUsername == username || string.IsNullOrEmpty(f.OwnerUsername));

        return new E2eeVolumeStats(totalUsed, userUsed, quota, totalFiles, userFiles);
    }

    // ---- 内部ヘルパー ----

    // Called after VolumeService has authorized the user and checked the E2EE header.
    internal async Task<bool> HasLegacyFilesAsync(string volumeName, CancellationToken ct)
        => (await LoadCatalogAsync(volumeName, ct)).Files.Values.Any(f => !f.UploadPending && f.KeyEpoch == 0);

    private string? SnapshotKey(string volumeName, VolumeHeader header)
    {
        if (_snapshots is null || header.IsGroupE2ee || header.RequiresGroupTransport
            || volumeName.StartsWith(VolumeHeader.GroupPrefix, StringComparison.Ordinal)
            || string.IsNullOrEmpty(header.VolumeId)) return null;
        try { return E2eeCatalogSnapshots.CacheKey(_storage.RecoveryIdentity, volumeName, header.VolumeId); }
        catch (NotSupportedException) { return null; }
    }

    private async Task<E2eeCatalog> LoadCatalogForListingAsync(string volumeName, VolumeHeader header, CancellationToken ct)
    {
        if (_dbCatalog?.Targets(volumeName) == true) return await LoadCatalogAsync(volumeName, ct);
        string? key = SnapshotKey(volumeName, header);
        if (key is null) return await LoadCatalogAsync(volumeName, ct);

        await ValidateLegacyReadAsync(volumeName, ct);
        E2eeCatalog? verified = null;
        var snapshot = await _snapshots!.ReadAsync(key, async deadline =>
        {
            byte[] json = await ReadCatalogBytesAsync(volumeName, deadline, authorityAlreadyChecked: true);
            return E2eeCatalogSnapshot.Create(ParseCatalog(json).Revision, json);
        }, candidate =>
        {
            try
            {
                var catalog = ParseCatalog(candidate.Json);
                if (catalog.Revision != candidate.Revision) return false;
                verified = catalog;
                return true;
            }
            catch (InvalidDataException) { return false; }
        }, ct);
        return verified ?? ParseCatalog(snapshot.Json);
    }

    private async Task<E2eeCatalog> LoadCatalogAsync(string volumeName, CancellationToken ct, string? fileId = null)
    {
        if (_dbCatalog?.Targets(volumeName) == true)
        {
            string id = _dbCatalog.RequireCatalogId(volumeName, GetE2eeHeader(volumeName).VolumeId);
            return await _dbCatalog.UseAsync(db => E2eeCatalogDbSnapshot.LoadAsync(db, id, ct,
                includeStaging: true, fence: _dbCatalog.MountedFence(volumeName), fileId: fileId));
        }
        return ParseCatalog(await ReadCatalogBytesAsync(volumeName, ct));
    }

    private async Task<byte[]> ReadCatalogBytesAsync(string volumeName, CancellationToken ct, bool authorityAlreadyChecked = false)
    {
        if (!authorityAlreadyChecked) await ValidateLegacyReadAsync(volumeName, ct);
        byte[]? data = await _storage.ReadAsync($"{volumeName}/catalog-e2ee.json", ct);
        if (data is null)
            throw new InvalidDataException(
                $"E2EE ボリューム '{volumeName}' のカタログが見つかりません。空カタログとして扱わず、バックアップから復元してください。");
        return data;
    }

    private Task ValidateLegacyReadAsync(string volumeName, CancellationToken ct)
        => _dbCatalog is not null && _volumeService.TryGetMountedHeader(volumeName) is { } header
            ? _dbCatalog.RequireLegacyAccessAsync(volumeName, header, ct) : Task.CompletedTask;

    private static E2eeCatalog ParseCatalog(byte[] data)
    {
        try
        {
            var catalog = JsonSerializer.Deserialize<E2eeCatalog>(data, JsonOptions);
            if (catalog?.Files is null || catalog.Files.Values.Any(file => file is null))
                throw new InvalidDataException("E2EE ファイルカタログが不正です。保存データを確認してください。");
            catalog.Directories ??= new Dictionary<string, E2eeDirectoryEntry>(StringComparer.Ordinal);
            return catalog;
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException("E2EE ファイルカタログが不正です。保存データを確認してください。", ex);
        }
    }

    private async Task SaveCatalogAsync(string volumeName, E2eeCatalog catalog, CancellationToken ct)
    {
        if (_dbCatalog?.Targets(volumeName) == true)
        {
            string id = _dbCatalog.RequireCatalogId(volumeName, GetE2eeHeader(volumeName).VolumeId);
            await _dbCatalog.UseAsync(async db =>
            {
                await E2eeCatalogDbStore.SaveAsync(db, id, catalog, ct, _dbCatalog.MountedFence(volumeName));
                return true;
            });
            return;
        }
        catalog.Revision = checked(catalog.Revision + 1);
        foreach (string fileId in catalog.LatestSaveReceipts.Keys.Where(id => !catalog.Files.ContainsKey(id)).ToArray())
            catalog.LatestSaveReceipts.Remove(fileId);
        using var ms = new MemoryStream();
        JsonSerializer.Serialize(ms, catalog, JsonOptions);
        // Object-storage SDKs may close an uploaded stream. Capture the owned bytes first.
        ReadOnlyMemory<byte> serialized = _snapshots is null
            ? ReadOnlyMemory<byte>.Empty
            : ms.GetBuffer().AsMemory(0, checked((int)ms.Length));
        ms.Position = 0;
        await _storage.WriteAtomicAsync($"{volumeName}/catalog-e2ee.json", ms, ct);

        // Cache work is post-commit. A cache outage must not fail a durable write.
        if (_snapshots is not null)
        {
            string? key = null;
            try { key = SnapshotKey(volumeName, GetE2eeHeader(volumeName)); }
            catch (VolumeException) { /* Volume locked after the durable catalog commit. */ }
            catch (FileServiceException) { /* Volume no longer supports this cache. */ }
            if (key is not null)
                await _snapshots.CommittedAsync(key, catalog.Revision, serialized);
        }
    }

    private static void ValidateDirectoryId(string? id, bool allowNull)
    {
        if (id is null)
        {
            if (allowNull) return;
            throw new FileServiceException("フォルダIDが必要です。");
        }

        if (!Guid.TryParseExact(id, "N", out var parsed)
            || !string.Equals(id, parsed.ToString("N"), StringComparison.Ordinal))
            throw new FileServiceException("フォルダIDが不正です。");
    }

    private static void EnsureExpectedRevision(E2eeCatalog catalog, long expectedRevision, string volumeName)
    {
        if ((expectedRevision > 0 || volumeName.StartsWith(VolumeHeader.GroupPrefix, StringComparison.Ordinal))
            && expectedRevision != catalog.Revision)
            throw new E2eeCatalogConflictException("E2EE カタログが別のクライアントによって更新されています。再読込してから再試行してください。");
    }

    private static bool IsDescendant(
        IReadOnlyDictionary<string, E2eeDirectoryEntry> directories,
        string? candidateParentId,
        string ancestorId)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        string? current = candidateParentId;
        while (current is not null && seen.Add(current))
        {
            if (string.Equals(current, ancestorId, StringComparison.Ordinal)) return true;
            if (!directories.TryGetValue(current, out var parent)) return false;
            current = parent.ParentDirectoryId;
        }
        return false;
    }

    private async Task<E2eeIntegrityScan> VerifyChunkEntriesAsync(
        string volumeName,
        IEnumerable<KeyValuePair<string, E2eeFileEntry>> entries,
        CancellationToken ct)
    {
        var issues = new List<FileIntegrityIssue>();
        var legacyHashes = new Dictionary<(string FileId, int Index), string>();

        foreach (var (fileId, entry) in entries)
        {
            var missing = new List<int>();
            var invalid = new List<int>();
            string? error = null;
            if (entry.ChunkCount < 0 || entry.ChunkCount > 100_000)
            {
                issues.Add(new FileIntegrityIssue(fileId, [], [-1], "カタログのチャンク数が不正です。"));
                continue;
            }

            var listedObjects = new Dictionary<string, IReadOnlySet<int>>(StringComparer.Ordinal);
            for (int index = 0; index < entry.ChunkCount; index++)
            {
                string objectId = GetChunkObjectId(entry, index);
                if (!listedObjects.ContainsKey(objectId))
                {
                    // 一時的な一覧取得失敗は欠損と断定せず、監査を中止する。
                    var listed = await _chunkStore.ListChunksAsync(volumeName, objectId, ct);
                    listedObjects[objectId] = listed.ToHashSet();
                }

                byte[]? chunk = await _chunkStore.ReadChunkAsync(volumeName, objectId, index, ct);
                if (chunk is null)
                {
                    missing.Add(index);
                    continue;
                }

                if (index >= entry.ChunkSizes.Count || entry.ChunkSizes[index] < 0)
                {
                    invalid.Add(index);
                    error ??= "カタログのチャンク長が不足または不正です。";
                    continue;
                }
                if (chunk.Length != entry.ChunkSizes[index])
                {
                    invalid.Add(index);
                    error ??= "保存済み暗号文チャンクの長さがカタログと一致しません。";
                }

                if (index < entry.ChunkHashes.Count
                    && !string.IsNullOrWhiteSpace(entry.ChunkHashes[index]))
                {
                    string actualHash = Convert.ToHexString(SHA256.HashData(chunk));
                    if (!string.Equals(actualHash, entry.ChunkHashes[index], StringComparison.OrdinalIgnoreCase))
                    {
                        invalid.Add(index);
                        error ??= "保存済み暗号文チャンクのSHA-256が一致しません。";
                    }
                }
                else if (chunk.Length == entry.ChunkSizes[index])
                {
                    // 旧カタログにはハッシュ列が無い場合がある。存在・長さ検査に
                    // 合格した暗号文を移行時の基準値として保存し、以後の監査で
                    // 改変を検出できるようにする。既存ハッシュは必ず照合する。
                    legacyHashes[(fileId, index)] = Convert.ToHexString(SHA256.HashData(chunk));
                }
            }

            if (missing.Count > 0 || invalid.Count > 0)
                issues.Add(new FileIntegrityIssue(fileId, missing, invalid, error));
        }

        return new E2eeIntegrityScan(issues, legacyHashes);
    }

    private sealed record E2eeIntegrityScan(
        List<FileIntegrityIssue> Issues,
        Dictionary<(string FileId, int Index), string> LegacyHashes);

    /// <summary>
    /// E2EE カタログ保存の結果が不明な場合の安全側の回収。
    /// 可視チャンクだけでなく PendingChunks も参照として扱う。
    /// </summary>
    private Task DeleteChunkObjectsUnlessRehearsingAsync(string volumeName, string objectId, CancellationToken ct)
        => _dbCatalog?.Targets(volumeName) == true ? Task.CompletedTask
            : _chunkStore.DeleteChunksWithRetryAsync(volumeName, objectId, ct);

    private async Task DeleteChunkObjectIfUnreferencedAsync(string volumeName, string objectId)
    {
        try
        {
            var catalog = await LoadCatalogAsync(volumeName, CancellationToken.None);
            bool referenced = catalog.Files.Values.Any(file =>
                file.ChunkObjectIds.Any(id => string.Equals(id, objectId, StringComparison.Ordinal))
                || (file.PendingChunks?.Values.Any(p =>
                    string.Equals(p.ObjectId, objectId, StringComparison.Ordinal)) ?? false));
            if (referenced) return;

            await DeleteChunkObjectsUnlessRehearsingAsync(volumeName, objectId, CancellationToken.None);
        }
        catch
        {
            // 保存結果または参照状態が不明なときは削除しない。孤児は参照検証付き
            // の後続GCで回収する。
        }
    }

    private async Task<IDisposable> AcquireCatalogLockAsync(string volumeName, CancellationToken ct)
    {
        var guard = await _storage.AcquireLockAsync($"catalog-e2ee/{Uri.EscapeDataString(volumeName)}", ct);
        try
        {
            if (_dbCatalog is not null)
                await _dbCatalog.RequireLegacyAccessAsync(volumeName, GetE2eeHeader(volumeName), ct);
            return guard;
        }
        catch
        {
            guard.Dispose();
            throw;
        }
    }

}
