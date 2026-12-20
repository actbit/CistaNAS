using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared;
using CistaNAS.Shared.Crypto;
using CistaNAS.Web.Journal;
using CistaNAS.Web.Models;
using CistaNAS.Web.Services.Streams;
using CistaNAS.Web.Storage;
using CistaNAS.Web.Volume;
using Microsoft.Extensions.Options;

namespace CistaNAS.Web.Services;

/// <summary>
/// マウント済みボリューム内のファイル読み書き・一覧・削除。Scoped 登録。
/// VolumeService（Singleton マウント状態）と JournalService に依存。
/// </summary>
/// <remarks>
/// <para>ボリューム内のファイル管理方式：</para>
/// <para>
/// - volume.dat の暗号化ストリーム内の空き領域に新しい世代を保存
/// - catalog.json（同じディレクトリに平文で保存、アクセス制御で保護）に
///   ファイル名→オフセット/長さのマッピングを保持
/// - ジャーナルで書き込み前後の一貫性を保証
/// </para>
/// </remarks>
public sealed partial class FileService
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
    // 注: 以下の static フィールドは意図的にプロセス全体で共有。
    // FileService は Scoped 登録だが、Singleton な VolumeService と相互作用し、
    // Scoped の寿命が終わっても別リクエストから参照される可能性があるため、
    // 状態 (catalog lock / stream lock / file gate) は static に保持する。
    // メモリリーク防止のため、DeleteVolumeAsync / CleanupVolumeGates で明示的に解放する。
    private static readonly ConcurrentDictionary<string, SemaphoreSlim> _catalogLocks = new(StringComparer.Ordinal);
    private static readonly ConcurrentDictionary<string, SemaphoreSlim> _streamLocks = new(StringComparer.Ordinal);

    /// <summary>ファイル単位の読み書きロック。ダウンロード中の上書き・削除を防止する。</summary>
    private static readonly ConcurrentDictionary<(string Volume, string File), AsyncFileGate> _fileGates = new();

    private readonly VolumeService _volumeService;
    private readonly JournalService _journalService;
    private readonly IStorageProvider _storage;
    private readonly IChunkStore _chunkStore;

    public FileService(
        VolumeService volumeService,
        JournalService journalService,
        IStorageProvider storage,
        IChunkStore chunkStore)
    {
        _volumeService = volumeService;
        _journalService = journalService;
        _storage = storage;
        _chunkStore = chunkStore;
    }

    /// <summary>ボリューム内の全ファイルを一覧。</summary>
    public async Task<ListFilesResponse> ListAsync(string volumeName, CancellationToken ct = default)
    {
        SemaphoreSlim catLock = _catalogLocks.GetOrAdd(volumeName, _ => new SemaphoreSlim(1, 1));
        await catLock.WaitAsync(ct);
        try
        {
            var catalog = await LoadCatalogAsync(volumeName, ct);
            return new ListFilesResponse(catalog.Files.Values.OrderBy(f => f.Name).ToList());
        }
        finally
        {
            catLock.Release();
        }
    }

    /// <summary>ファイルをアップロード（新規 or 上書き）。</summary>
    public Task<FileMetadata> UploadAsync(string volumeName, string fileName, Stream content, long contentLength, CancellationToken ct = default, Guid? expectedEntryId = null)
        => UploadCoreAsync(volumeName, fileName, content, contentLength, null, ct, expectedEntryId);

    internal Task<FileMetadata> ReplaceIfUnchangedAsync(string volumeName, string fileName, Stream content,
        long contentLength, string expectedEntityTag, CancellationToken ct = default, Guid? expectedEntryId = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(expectedEntityTag);
        return UploadCoreAsync(volumeName, fileName, content, contentLength, expectedEntityTag, ct, expectedEntryId);
    }

    private async Task<FileMetadata> UploadCoreAsync(string volumeName, string fileName, Stream content, long contentLength,
        string? expectedEntityTag, CancellationToken ct, Guid? expectedEntryId)
    {
        ArgumentException.ThrowIfNullOrEmpty(fileName);
        if (contentLength < 0) throw new ArgumentOutOfRangeException(nameof(contentLength));
        ValidateSizeBound(contentLength);

        if (_volumeService.IsChunkMode(volumeName))
            return await UploadChunkedAsync(volumeName, fileName, content, contentLength, expectedEntityTag, ct, expectedEntryId);

        // ロック順序: fileGate → catLock → streamLock（デッドロック防止）
        var gate = _fileGates.GetOrAdd((volumeName, fileName), _ => new AsyncFileGate());
        using (await gate.EnterWriteAsync(ct))
        {
            return await WriteLocalAsync(volumeName, fileName, 0, content, contentLength, patch: false, ct, expectedEntityTag, expectedEntryId: expectedEntryId);
        }
    }

    /// <summary>
    /// サイズ上限（Volume:MaxFileSizeBytes）の検査。
    /// 回帰 (High): PATCH の巨大 offset（上限なし）で新規ファイルへの sparse 埋めが
    /// 大量 I/O・ディスク枯渇を引き起こせていた。
    /// </summary>
    /// <remarks>
    /// オーバーフロー排除は呼び出し側の責務（<paramref name="endPosition"/> は
    /// checked 済みの末端位置）。単一の long への checked は決してスローしないため、
    /// ここでの try/catch はデッドコードになる（round 5 では捕捉できるように見える
    /// コメントが付いていた）。
    /// </remarks>
    private void ValidateSizeBound(long endPosition)
    {
        long max = _volumeService.MaxFileSizeBytes;
        if (endPosition > max)
            throw new FileServiceException(
                $"ファイルサイズが上限 ({max:N0} バイト) を超えています。末端位置: {endPosition:N0} バイト。");
    }

    /// <summary>ファイルの一部を書き込む（差分保存）。未変更の内容を保持し、必要に応じて拡張。</summary>
    public async Task<FileMetadata> PatchRangeAsync(string volumeName, string fileName, long offset, Stream content, long contentLength, CancellationToken ct = default, Guid? expectedEntryId = null, long? minimumExistingLength = null, long? expectedExistingLength = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(fileName);
        if (offset < 0) throw new ArgumentOutOfRangeException(nameof(offset));
        if (contentLength < 0) throw new ArgumentOutOfRangeException(nameof(contentLength));
        // offset + contentLength が末端位置。オーバーフローは上限拒否（400）へ変換する
        // （round 6: 生の OverflowException がハンドラをすり抜けて 500 になっていた）。
        long endPosition;
        try { endPosition = checked(offset + contentLength); }
        catch (OverflowException) { throw new FileServiceException("要求サイズが大きすぎます。"); }
        ValidateSizeBound(endPosition);

        if (_volumeService.IsChunkMode(volumeName))
        {
            if (contentLength > int.MaxValue)
                throw new FileServiceException("差分書き込みは2GiB以下である必要があります。");
            return await PatchChunkedAsync(volumeName, fileName, [new(offset, contentLength)], content, contentLength, ct, expectedEntryId, minimumExistingLength, expectedExistingLength);
        }

        // ロック順序: fileGate → catLock → streamLock（デッドロック防止）
        var gate = _fileGates.GetOrAdd((volumeName, fileName), _ => new AsyncFileGate());
        using (await gate.EnterWriteAsync(ct))
        {
            return await PatchInternalAsync(volumeName, fileName, offset, content, contentLength, ct, expectedEntryId, minimumExistingLength, expectedExistingLength);
        }
    }

    internal async Task<FileMetadata> PatchBatchAsync(string volumeName, string fileName,
        IReadOnlyList<FilePatchRange> ranges, Stream content, long contentLength, CancellationToken ct, Guid? expectedEntryId = null, long? minimumExistingLength = null, long? expectedExistingLength = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(fileName);
        long end = 0;
        long remaining = contentLength;
        if (ranges.Count is < 1 or > FilePatchBatch.MaxRanges || remaining <= 0)
            throw new FileServiceException("差分保存の範囲が不正です。");
        foreach (var range in ranges)
        {
            if (range.Offset < end || range.Length <= 0 || range.Length > remaining
                || range.Offset > long.MaxValue - range.Length)
                throw new FileServiceException("差分保存の範囲が不正です。");
            end = range.Offset + range.Length;
            remaining -= range.Length;
        }
        if (remaining != 0)
            throw new FileServiceException("差分保存の本文サイズが一致しません。");
        ValidateSizeBound(end);

        if (_volumeService.IsChunkMode(volumeName))
            return await PatchChunkedAsync(volumeName, fileName, ranges, content, contentLength, ct, expectedEntryId, minimumExistingLength, expectedExistingLength);

        var gate = _fileGates.GetOrAdd((volumeName, fileName), _ => new AsyncFileGate());
        using (await gate.EnterWriteAsync(ct))
            return await WriteLocalAsync(volumeName, fileName, 0, content, contentLength,
                patch: true, ct, batch: ranges, expectedEntryId: expectedEntryId, minimumExistingLength: minimumExistingLength, expectedExistingLength: expectedExistingLength);
    }

    /// <summary>非チャンクモードの部分書き込み本体。</summary>
    private Task<FileMetadata> PatchInternalAsync(string volumeName, string fileName, long offset, Stream content, long contentLength, CancellationToken ct, Guid? expectedEntryId, long? minimumExistingLength, long? expectedExistingLength)
        => WriteLocalAsync(volumeName, fileName, offset, content, contentLength, patch: true, ct, expectedEntryId: expectedEntryId, minimumExistingLength: minimumExistingLength, expectedExistingLength: expectedExistingLength);

    /// <summary>
    /// 新しい領域に完全な内容を構築し、フラッシュ後にカタログを切り替える。
    /// 空き領域はカタログから判定し、本文不足・キャンセル・保存失敗時にも既存領域は変更しない。
    /// PATCH の拡張が隣接ファイルを上書きしたり、その内容を隙間として公開することも防ぐ。
    /// </summary>
    private async Task<FileMetadata> WriteLocalAsync(string volumeName, string fileName, long offset,
        Stream content, long contentLength, bool patch, CancellationToken ct, string? expectedEntityTag = null,
        IReadOnlyList<FilePatchRange>? batch = null, Guid? expectedEntryId = null, long? minimumExistingLength = null, long? expectedExistingLength = null)
    {
        var (ioGuard, stream, _) = await _volumeService.GetMountedForIoAsync(volumeName, ct);
        using (ioGuard)
        {
            string opId = await _journalService.RecordAsync(volumeName, new JournalEntry
            {
                Operation = JournalOp.WriteFile,
                Path = fileName,
                Length = (int)Math.Min(contentLength, int.MaxValue),
            }, ct);

            var catLock = _catalogLocks.GetOrAdd(volumeName, _ => new SemaphoreSlim(1, 1));
            await catLock.WaitAsync(ct);
            try
            {
                using var distributedCatalogLock = await AcquireCatalogLockAsync(volumeName, ct);
                var catalog = await LoadCatalogAsync(volumeName, ct);
                catalog.Files.TryGetValue(fileName, out var existing);
                await VerifyExpectedEntryAsync(volumeName, opId, existing, expectedEntryId, ct);
                await VerifyPatchLengthAsync(volumeName, opId, minimumExistingLength, expectedExistingLength, existing, ct);
                await VerifyExpectedGenerationAsync(volumeName, opId, expectedEntityTag, existing, ct);
                if (patch && contentLength == 0 && existing is not null)
                {
                    await _journalService.CommitAsync(volumeName, opId, ct);
                    return existing;
                }

                var streamLock = _streamLocks.GetOrAdd(volumeName, _ => new SemaphoreSlim(1, 1));
                await streamLock.WaitAsync(ct);
                byte[] buffer = new byte[81920];
                long originalStreamLength = stream.Length;
                bool publicationStarted = false;
                try
                {
                    long oldLength = patch ? existing?.Length ?? 0 : 0;
                    long writeEnd = batch is null ? checked(offset + contentLength) : batch[^1].Offset + batch[^1].Length;
                    long newLength = contentLength == 0 ? 0 : Math.Max(oldLength, writeEnd);
                    // 現行カタログの全領域（置換対象も含む）を避け、空き領域に新世代を作る。
                    // 旧世代はカタログ公開まで保持するため、失敗時にも既存データを壊さない。
                    long newOffset = FindFreeLocalExtent(catalog, newLength);

                    // 同一ストリームなので読み取りと書き込みの位置を各回明示する。
                    for (long copied = 0; copied < oldLength;)
                    {
                        int count = (int)Math.Min(buffer.Length, oldLength - copied);
                        stream.Position = existing!.Offset + copied;
                        await stream.ReadExactlyAsync(buffer.AsMemory(0, count), ct);
                        stream.Position = newOffset + copied;
                        await stream.WriteAsync(buffer.AsMemory(0, count), ct);
                        copied += count;
                    }
                    if (contentLength > 0)
                    {
                        long initialized = oldLength;
                        foreach (var range in batch ?? [new FilePatchRange(offset, contentLength)])
                        {
                            if (range.Offset > initialized)
                                await ClearLocalRangeAsync(stream, newOffset + initialized, range.Offset - initialized, buffer, ct);

                            stream.Position = newOffset + range.Offset;
                            long remaining = range.Length;
                            while (remaining > 0)
                            {
                                int count = (int)Math.Min(buffer.Length, remaining);
                                int read = await content.ReadAsync(buffer.AsMemory(0, count), ct);
                                if (read == 0)
                                    throw new FileServiceException("リクエスト本文がContent-Lengthより短いです。");
                                await stream.WriteAsync(buffer.AsMemory(0, read), ct);
                                remaining -= read;
                            }
                            initialized = Math.Max(initialized, range.Offset + range.Length);
                        }
                    }
                    await stream.FlushAsync(ct);
                    // カタログが永続化される前に、新しいデータもディスクへ確定させる。
                    if (stream is FileStream file)
                        file.Flush(flushToDisk: true);
                    else if (stream is AesXtsStream xts)
                        xts.Flush(flushToDisk: true);

                    var meta = new FileMetadata
                    {
                        Name = fileName,
                        Offset = newOffset,
                        Length = newLength,
                        EntryId = existing?.EntryId ?? Guid.NewGuid(),
                        CreatedAt = existing?.CreatedAt ?? DateTimeOffset.UtcNow,
                        ModifiedAt = DateTimeOffset.UtcNow,
                        ContentId = Guid.NewGuid(),
                    };
                    catalog.Files[fileName] = meta;
                    publicationStarted = true;
                    await SaveCatalogAsync(volumeName, catalog, ct);

                    // 新世代の公開後にだけ旧領域を消去する。切り替え前の消去はデータ欠損になる。
                    if (existing is not null && existing.Length > 0)
                    {
                        try
                        {
                            await ClearLocalRangeAsync(stream, existing.Offset, existing.Length, buffer, CancellationToken.None);
                            await stream.FlushAsync(CancellationToken.None);
                        }
                        catch (IOException) { /* 新世代は保存済み。旧領域の消去はベストエフォート。 */ }
                    }
                    try { TrimLocalTail(stream, catalog); stream.Flush(); }
                    catch (IOException) { /* 保存は確定済み。容量回収は次回更新・削除でも行う。 */ }
                    await _journalService.CommitAsync(volumeName, opId, ct);
                    return meta;
                }
                catch
                {
                    // 本文受信中の失敗で伸びた領域を回収する。
                    // カタログ保存を開始した後は公開の成否が不明なため切り詰めない。
                    if (!publicationStarted)
                    {
                        try { stream.SetLength(originalStreamLength); stream.Flush(); }
                        catch (IOException) { /* 元の失敗を保持する。旧領域は変更していない。 */ }
                    }
                    throw;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(buffer);
                    streamLock.Release();
                }
            }
            finally
            {
                catLock.Release();
            }
        }
    }

    private static long FindFreeLocalExtent(FileCatalog catalog, long requiredLength)
    {
        long candidate = 0;
        foreach (var file in catalog.Files.Values.Where(f => f.Length > 0).OrderBy(f => f.Offset))
        {
            if (file.Offset < 0 || file.Length < 0)
                throw new FileServiceException("カタログのファイル領域が不正です。");
            if (file.Offset >= candidate && file.Offset - candidate >= requiredLength)
                return candidate;
            candidate = Math.Max(candidate, checked(file.Offset + file.Length));
        }
        return candidate;
    }

    private static void TrimLocalTail(Stream stream, FileCatalog catalog)
    {
        long lastUsed = catalog.Files.Values.Where(f => f.Length > 0)
            .Select(f => checked(f.Offset + f.Length)).DefaultIfEmpty(0).Max();
        if (lastUsed < stream.Length) stream.SetLength(lastUsed);
    }

    private static async Task ClearLocalRangeAsync(Stream stream, long offset, long length, byte[] buffer, CancellationToken ct)
    {
        Array.Clear(buffer);
        stream.Position = offset;
        while (length > 0)
        {
            int count = (int)Math.Min(buffer.Length, length);
            await stream.WriteAsync(buffer.AsMemory(0, count), ct);
            length -= count;
        }
    }

    /// <summary>チャンクモードの部分書き込み本体。該当チャンクを RMW（復号→部分更新→再暗号化）して S3 に上書き。</summary>
    private async Task<FileMetadata> PatchChunkedAsync(string volumeName, string fileName,
        IReadOnlyList<FilePatchRange> ranges, Stream content, long contentLength, CancellationToken ct, Guid? expectedEntryId = null, long? minimumExistingLength = null, long? expectedExistingLength = null)
    {
        var (ioGuard, header, masterKey) = await _volumeService.GetMountedKeysForIoAsync(volumeName, ct);
        using var trackedIo = ioGuard;
        int chunkSize = header.EffectiveServerChunkSize;
        int sectorSize = header.EffectiveSectorSize;
        var algorithm = header.EffectiveCipherAlgorithm;
        bool encrypted = header.Encrypted && masterKey is not null;

        var gate = _fileGates.GetOrAdd((volumeName, fileName), _ => new AsyncFileGate());
        using (await gate.EnterWriteAsync(ct))
        {
            string opId = await _journalService.RecordAsync(volumeName, new JournalEntry
            {
                Operation = JournalOp.WriteFile,
                Path = fileName,
                Length = checked((int)Math.Min(contentLength, int.MaxValue)),
            }, ct);

            SemaphoreSlim catLock = _catalogLocks.GetOrAdd(volumeName, _ => new SemaphoreSlim(1, 1));
            await catLock.WaitAsync(ct);
            string? newObjectId = null;
            bool catalogPublished = false;
            try
            {
                using var distributedCatalogLock = await AcquireCatalogLockAsync(volumeName, ct);
                var catalog = await LoadCatalogAsync(volumeName, ct);
                catalog.Files.TryGetValue(fileName, out var existing);
                await VerifyExpectedEntryAsync(volumeName, opId, existing, expectedEntryId, ct);
                await VerifyPatchLengthAsync(volumeName, opId, minimumExistingLength, expectedExistingLength, existing, ct);
                if (existing?.NeedsRepair == true)
                    throw new FileServiceException($"ファイル '{fileName}' は要修復状態です。自動上書きを拒否しました。");

                if (contentLength == 0)
                {
                    if (existing is not null)
                    {
                        await _journalService.CommitAsync(volumeName, opId, ct);
                        return existing;
                    }

                    newObjectId = $"{fileName}.patch-{Guid.NewGuid():N}";
                    var empty = new FileMetadata
                    {
                        Name = fileName,
                        Offset = 0,
                        Length = 0,
                        ChunkCount = 0,
                        ChunkSizes = [],
                        ChunkObjectId = newObjectId,
                        // 空ファイルでもここでソルトを確定させる。後続の PATCH がこのソルトで
                        // 暗号化し、全チャンクが一貫した鍵スコープに収まる。
                        KeySalt = encrypted ? Convert.ToBase64String(RandomNumberGenerator.GetBytes(16)) : null,
                        EntryId = Guid.NewGuid(),
                        CreatedAt = DateTimeOffset.UtcNow,
                        ModifiedAt = DateTimeOffset.UtcNow,
                        ContentId = Guid.NewGuid(),
                    };
                    catalog.Files[fileName] = empty;
                    await SaveCatalogAsync(volumeName, catalog, ct);
                    catalogPublished = true;
                    await _journalService.CommitAsync(volumeName, opId, ct);
                    return empty;
                }

                string oldObjectId = existing?.ChunkObjectId ?? fileName;
                newObjectId = $"{fileName}.patch-{Guid.NewGuid():N}";

                var chunkSizes = existing is null ? new List<int>() : new List<int>(existing.ChunkSizes);
                // 既存ファイルのソルトをそのまま使う（範囲外チャンクは暗号文のまま
                // コピーされるため、鍵スコープを跨いで混在させてはいけない）。
                // null は旧形式（レガシー: マスターキー直接使用）として透過的に扱う。
                // 新規ファイルはここで新しいソルトを生成する。生成しないと生マスターキーでの
                // 暗号化（レガシー形式）に永久固定され、別ファイル同一位置チャンクとの
                // XTS tweak 衝突（C⊕C = P⊕P 漏洩）が残る。Dokan クライアントの新規ファイル
                // 書き込みはこの PATCH 経路が主経路のため。
                byte[]? patchFileSalt = existing is not null
                    ? DecodeKeySalt(existing.KeySalt)
                    : encrypted ? RandomNumberGenerator.GetBytes(16) : null;
                long existingLength = existing?.Length ?? 0;
                long writeEnd = ranges[^1].Offset + ranges[^1].Length;
                long newLength = Math.Max(existingLength, writeEnd);
                int lastNeeded = checked((int)((newLength - 1) / chunkSize));
                int nextRange = 0;

                byte[]? patchScopedKey = patchFileSalt is null
                    ? null
                    : ChunkEncryptor.DeriveFileScopedKey(masterKey!, patchFileSalt, algorithm);

                try
                {
                    // 例外パスでも scoped key をゼロクリアする（ループ脱出の全経路をカバー）。
                    for (int ci = 0; ci <= lastNeeded; ci++)
                    {
                        long chunkStart = (long)ci * chunkSize;
                        int curPlainSize = (int)Math.Min(chunkSize, newLength - chunkStart);
                        long chunkEnd = chunkStart + curPlainSize;
                        bool inWriteRange = nextRange < ranges.Count && ranges[nextRange].Offset < chunkEnd;
                        bool isExisting = ci < chunkSizes.Count;
                        byte[]? oldStored = isExisting
                            ? await _chunkStore.ReadChunkAsync(volumeName, oldObjectId, ci, ct)
                            : null;
                        if (isExisting && oldStored is null)
                            throw new FileServiceException($"既存チャンク {ci} が見つかりません。");

                        // 新しいオブジェクトへ全チャンクをコピーしてからカタログを切り替える。
                        // 範囲外チャンクは暗号文のままコピーできる。
                        if (!inWriteRange && oldStored is not null && chunkSizes[ci] == curPlainSize)
                        {
                            using var copyStream = new MemoryStream(oldStored, writable: false);
                            await _chunkStore.WriteChunkAsync(volumeName, newObjectId, ci, copyStream, ct);
                            continue;
                        }

                        if (curPlainSize <= 0) break;

                        byte[] plain = new byte[curPlainSize];
                        try
                        {
                            if (oldStored is not null && chunkSizes[ci] > 0)
                            {
                                int origLen = Math.Min(chunkSizes[ci], curPlainSize);
                                byte[] previous = encrypted
                                    ? ChunkEncryptor.DecryptChunkWithScopedKey(masterKey!, patchScopedKey, algorithm, ci, sectorSize, chunkSize, oldStored, origLen)
                                    : oldStored;
                                try { Array.Copy(previous, plain, Math.Min(previous.Length, plain.Length)); }
                                finally { if (encrypted) CryptographicOperations.ZeroMemory(previous); }
                            }

                            // Sorted non-overlapping ranges consume the wire payload
                            // once, even when a range crosses several chunks.
                            while (nextRange < ranges.Count && ranges[nextRange].Offset < chunkEnd)
                            {
                                var range = ranges[nextRange];
                                long end = range.Offset + range.Length;
                                int startInChunk = (int)(Math.Max(chunkStart, range.Offset) - chunkStart);
                                int length = (int)(Math.Min(chunkEnd, end) - chunkStart) - startInChunk;
                                try { await content.ReadExactlyAsync(plain.AsMemory(startInChunk, length), ct); }
                                catch (EndOfStreamException)
                                {
                                    throw new FileServiceException("リクエスト本文がContent-Lengthより短いです。");
                                }
                                if (end > chunkEnd) break;
                                nextRange++;
                            }

                            byte[] stored = encrypted
                                ? ChunkEncryptor.EncryptChunkWithScopedKey(masterKey!, patchScopedKey, algorithm, ci, sectorSize, chunkSize, plain)
                                : plain;
                            using var ms = new MemoryStream(stored);
                            await _chunkStore.WriteChunkAsync(volumeName, newObjectId, ci, ms, ct);
                        }
                        finally { CryptographicOperations.ZeroMemory(plain); }

                        while (chunkSizes.Count <= ci) chunkSizes.Add(0);
                        chunkSizes[ci] = curPlainSize;
                    }
                }
                finally
                {
                    if (patchScopedKey is not null)
                        CryptographicOperations.ZeroMemory(patchScopedKey);
                }

                var meta = new FileMetadata
                {
                    Name = fileName,
                    Offset = 0,
                    Length = newLength,
                    ChunkCount = lastNeeded + 1,
                    ChunkSizes = chunkSizes,
                    ChunkObjectId = newObjectId,
                    KeySalt = patchFileSalt is null ? null : Convert.ToBase64String(patchFileSalt),
                    EntryId = existing?.EntryId ?? Guid.NewGuid(),
                    CreatedAt = existing?.CreatedAt ?? DateTimeOffset.UtcNow,
                    ModifiedAt = DateTimeOffset.UtcNow,
                    ContentId = Guid.NewGuid(),
                };
                catalog.Files[fileName] = meta;
                await SaveCatalogAsync(volumeName, catalog, ct);
                catalogPublished = true;

                try { await _journalService.CommitAsync(volumeName, opId, ct); }
                finally
                {
                    if (existing is not null)
                    {
                        try { await _chunkStore.DeleteChunksWithRetryAsync(volumeName, oldObjectId, CancellationToken.None); }
                        catch { /* カタログは新オブジェクトを参照済み。旧世代の削除はベストエフォート。 */ }
                    }
                }
                return meta;
            }
            catch
            {
                // WriteAtomicAsync は、オブジェクトを公開した後に応答だけが
                // 失われても例外を返し得る。未公開と断定して新世代を削除すると、
                // 参照中のチャンクを消してしまうため、同じロック下でカタログを
                // 再読込して参照の有無を確認する。再読込自体が失敗した場合も
                // 安全側（保持）に倒し、後続の監査・GCに委ねる。
                if (!catalogPublished && newObjectId is not null)
                {
                    await DeleteChunkObjectIfUnreferencedAsync(volumeName, newObjectId);
                }
                throw;
            }
            finally
            {
                catLock.Release();
            }
        }
    }

    /// <summary>チャンクモード: ファイルをチャンク分割して暗号化し S3 に保存。</summary>
    private async Task<FileMetadata> UploadChunkedAsync(string volumeName, string fileName, Stream content, long contentLength,
        string? expectedEntityTag, CancellationToken ct, Guid? expectedEntryId)
    {
        // Match PATCH and DELETE: register I/O before taking any per-file gate.
        var (ioGuard, header, masterKey) = await _volumeService.GetMountedKeysForIoAsync(volumeName, ct);
        using var trackedIo = ioGuard;
        // ロック順序: fileGate → catLock（デッドロック防止）
        var gate = _fileGates.GetOrAdd((volumeName, fileName), _ => new AsyncFileGate());
        using (await gate.EnterWriteAsync(ct))
        {
            return await UploadChunkedInternalAsync(volumeName, fileName, content, contentLength, expectedEntityTag, ct, expectedEntryId, header, masterKey);
        }
    }

    /// <summary>チャンクモードのアップロード本体。</summary>
    private async Task<FileMetadata> UploadChunkedInternalAsync(string volumeName, string fileName, Stream content, long contentLength,
        string? expectedEntityTag, CancellationToken ct, Guid? expectedEntryId, VolumeHeader header, byte[]? masterKey)
    {
        int chunkSize = header.EffectiveServerChunkSize;

        // ジャーナル: 書き込み前
        string opId = await _journalService.RecordAsync(volumeName, new JournalEntry
        {
            Operation = JournalOp.WriteFile,
            Path = fileName,
            Length = checked((int)Math.Min(contentLength, int.MaxValue)),
        }, ct);

        SemaphoreSlim catLock = _catalogLocks.GetOrAdd(volumeName, _ => new SemaphoreSlim(1, 1));
        await catLock.WaitAsync(ct);
        string? objectId = null;
        bool catalogPublished = false;
        try
        {
            using var distributedCatalogLock = await AcquireCatalogLockAsync(volumeName, ct);
            var catalog = await LoadCatalogAsync(volumeName, ct);
            catalog.Files.TryGetValue(fileName, out var existing);
            await VerifyExpectedEntryAsync(volumeName, opId, existing, expectedEntryId, ct);
            await VerifyExpectedGenerationAsync(volumeName, opId, expectedEntityTag, existing, ct);
            if (existing?.NeedsRepair == true)
                throw new FileServiceException($"ファイル '{fileName}' は要修復状態です。自動上書きを拒否しました。");
            // 新規アップロードは別オブジェクトへ書き込み、カタログ切り替えを
            // 最後に行う。既存ファイルの旧オブジェクトは失敗時も保持する。
            objectId = $"{fileName}.upload-{Guid.NewGuid():N}";

            var chunkSizes = new List<int>();
            byte[] buffer = new byte[chunkSize];
            int chunkIndex = 0;
            long remaining = contentLength;
            int sectorSize = header.EffectiveSectorSize;

            // 新規アップロードでは全チャンクを書き直すため新しいソルトを生成し、
            // ファイルスコープ鍵で別ファイル同一位置チャンクとの tweak 衝突を防ぐ。
            // （チャンクインデックスはファイル相対のためマスターキー直用は衝突する）
            byte[]? uploadFileSalt = header.Encrypted && masterKey is not null
                ? RandomNumberGenerator.GetBytes(16)
                : null;
            // ファイルスコープ鍵はループの前に一度だけ導出する（チャンクごとの HKDF 再導出を避ける）。
            byte[]? uploadScopedKey = uploadFileSalt is null
                ? null
                : ChunkEncryptor.DeriveFileScopedKey(masterKey!, uploadFileSalt, header.EffectiveCipherAlgorithm);

            try
            {
                // 例外パスでも scoped key をゼロクリアする（ループ脱出の全経路をカバー）。
                while (remaining > 0)
                {
                    int toRead = (int)Math.Min(buffer.Length, remaining);
                    // Stream.ReadAsync は EOF 以外でも短く返る。チャンク境界まで集める。
                    int read = await content.ReadAtLeastAsync(buffer.AsMemory(0, toRead), toRead,
                        throwOnEndOfStream: false, ct);
                    if (read != toRead)
                        throw new FileServiceException("リクエスト本文がContent-Lengthより短いです。");

                    byte[] chunkData = buffer[..read].ToArray();

                    // 暗号化ボリュームの場合はチャンク暗号化
                    if (header.Encrypted && masterKey is not null)
                    {
                        chunkData = ChunkEncryptor.EncryptChunkWithScopedKey(
                            masterKey, uploadScopedKey, header.EffectiveCipherAlgorithm,
                            chunkIndex, sectorSize, chunkSize, chunkData);
                    }

                    // S3 にチャンクを保存
                    using var ms = new MemoryStream(chunkData);
                    await _chunkStore.WriteChunkAsync(volumeName, objectId, chunkIndex, ms, ct);

                    chunkSizes.Add(read);
                    chunkIndex++;
                    remaining -= read;
                }
            }
            finally
            {
                if (uploadScopedKey is not null)
                    CryptographicOperations.ZeroMemory(uploadScopedKey);
            }

            var meta = new FileMetadata
            {
                Name = fileName,
                Offset = 0, // チャンクモードでは使用しない
                Length = contentLength,
                ChunkCount = chunkSizes.Count,
                ChunkSizes = chunkSizes,
                ChunkObjectId = objectId,
                KeySalt = uploadFileSalt is null ? null : Convert.ToBase64String(uploadFileSalt),
                EntryId = existing?.EntryId ?? Guid.NewGuid(),
                CreatedAt = existing?.CreatedAt ?? DateTimeOffset.UtcNow,
                ModifiedAt = DateTimeOffset.UtcNow,
                ContentId = Guid.NewGuid(),
            };
            catalog.Files[fileName] = meta;
            await SaveCatalogAsync(volumeName, catalog, ct);
            catalogPublished = true;

            try { await _journalService.CommitAsync(volumeName, opId, ct); }
            finally
            {
                if (existing is not null)
                {
                    string oldObjectId = existing.ChunkObjectId ?? fileName;
                    try { await _chunkStore.DeleteChunksWithRetryAsync(volumeName, oldObjectId, CancellationToken.None); }
                    catch (Exception) { /* ベストエフォート */ }
                }
            }
            return meta;
        }
        catch
        {
            // カタログ保存開始後の結果は、応答喪失により不明になり得る。
            // 参照確認に失敗した場合は孤児を許容してデータを保全する。
            if (!catalogPublished && objectId is not null)
            {
                await DeleteChunkObjectIfUnreferencedAsync(volumeName, objectId);
            }
            throw;
        }
        finally
        {
            catLock.Release();
        }
    }

    /// <summary>ファイルをダウンロード。</summary>
    public async Task<FileDownloadResponse> DownloadAsync(string volumeName, string fileName, CancellationToken ct = default)
    {
        // ロック順序: fileGate → catLock（デッドロック防止）
        var gate = _fileGates.GetOrAdd((volumeName, fileName), _ => new AsyncFileGate());
        var readLock = await gate.EnterReadAsync(ct);
        try
        {
            SemaphoreSlim catLock = _catalogLocks.GetOrAdd(volumeName, _ => new SemaphoreSlim(1, 1));
            await catLock.WaitAsync(ct);
            try
            {
                var catalog = await LoadCatalogAsync(volumeName, ct);
                if (!catalog.Files.TryGetValue(fileName, out var meta))
                    throw new FileServiceException($"ファイル '{fileName}' が見つかりません。");

                if (meta.NeedsRepair)
                    throw new FileServiceException($"ファイル '{fileName}' は要修復状態です。チャンク整合性を確認してください。");

                if (meta.IsChunked && _volumeService.IsChunkMode(volumeName))
                    return DownloadChunkedResponse(volumeName, fileName, meta, readLock);

                // ローカルモード: 従来のストリームベース
                var (ioGuard, stream, _) = await _volumeService.GetMountedForIoAsync(volumeName, ct);
                long offset = meta.Offset;
                long length = meta.Length;
                string name = meta.Name;
                var streamLock = _streamLocks.GetOrAdd(volumeName, _ => new SemaphoreSlim(1, 1));
                var inner = new FileSubStream(stream, offset, length, streamLock);
                return new FileDownloadResponse(new IoGuardReadStream(new GateReadStream(inner, readLock), ioGuard), name, length, EntityTag: DownloadEntityTag(meta));
            }
            finally
            {
                catLock.Release();
            }
        }
        catch
        {
            // ストリームが正常に返されなかった場合は読み取りゲートを解放
            readLock.Dispose();
            throw;
        }
    }

    // The callers already hold the write and catalog locks. Reject before
    // reading the replacement body or changing storage.
    private async Task VerifyExpectedGenerationAsync(string volumeName, string opId, string? expectedEntityTag,
        FileMetadata? existing, CancellationToken ct)
    {
        if (expectedEntityTag is null || (existing is not null
            && string.Equals(DownloadEntityTag(existing), expectedEntityTag, StringComparison.Ordinal)))
            return;
        await _journalService.CommitAsync(volumeName, opId, ct);
        throw new FileVersionConflictException();
    }

    // Check under the same catalog locks as publication. Equal-length edits
    // can compose; writes based on the prior EOF require an exact match.
    private async Task VerifyPatchLengthAsync(string volumeName, string opId, long? minimumExistingLength, long? expectedExistingLength,
        FileMetadata? existing, CancellationToken ct)
    {
        if ((expectedExistingLength is not long expected || existing?.Length == expected)
            && (minimumExistingLength is not long minimum || (existing is not null && existing.Length >= minimum)))
            return;
        await _journalService.CommitAsync(volumeName, opId, ct);
        throw new FileVersionConflictException();
    }

    internal static string DownloadEntityTag(FileMetadata meta)
        => CistaNAS.Shared.Crypto.OrdinaryFileEntityTag.Format(meta.ContentId, meta.CreatedAt, meta.ModifiedAt,
            meta.Offset, meta.Length, meta.ChunkObjectId);

    /// <summary>チャンクモード: チャンクを遅延取得して Seekable なストリームで返す。</summary>
    private FileDownloadResponse DownloadChunkedResponse(string volumeName, string fileName, FileMetadata meta, IDisposable readLock)
    {
        var (header, masterKey) = _volumeService.GetMountedKeys(volumeName);
        int sectorSize = header.EffectiveSectorSize;
        int chunkSize = header.EffectiveServerChunkSize;

        Stream chunkedStream;
        if (header.Encrypted && masterKey is not null)
        {
                chunkedStream = new ChunkedReadStream(
                    _chunkStore, volumeName, meta.ChunkObjectId ?? fileName, masterKey,
                header.EffectiveCipherAlgorithm,
                sectorSize, chunkSize, meta.ChunkSizes, DecodeKeySalt(meta.KeySalt));
        }
        else
        {
            // 非暗号化: ChunkedReadStream の代わりに MemoryChunkedStream を使用
            chunkedStream = new MemoryChunkedStream(_chunkStore, volumeName, meta.ChunkObjectId ?? fileName, meta.ChunkSizes);
        }

        return new FileDownloadResponse(new GateReadStream(chunkedStream, readLock), meta.Name, meta.Length, EntityTag: DownloadEntityTag(meta));
    }

    /// <summary>
    /// カタログに記録された全チャンクを検査する。ジャーナルが空でも実行できるため、
    /// マウント時の検査と管理者による手動監査の両方で使用する。
    /// </summary>
    public async Task<FileIntegrityReport> VerifyIntegrityAsync(
        string volumeName, string? fileName = null, CancellationToken ct = default)
    {
        if (!_volumeService.IsChunkMode(volumeName))
            return new FileIntegrityReport(true, []);

        SemaphoreSlim catLock = _catalogLocks.GetOrAdd(volumeName, _ => new SemaphoreSlim(1, 1));
        await catLock.WaitAsync(ct);
        try
        {
            using var distributedCatalogLock = await AcquireCatalogLockAsync(volumeName, ct);
            var catalog = await LoadCatalogAsync(volumeName, ct);
            IEnumerable<KeyValuePair<string, FileMetadata>> entries = catalog.Files;
            if (fileName is not null)
            {
                if (!catalog.Files.TryGetValue(fileName, out var entry))
                    throw new FileServiceException($"ファイル '{fileName}' が見つかりません。");
                entries = new[] { new KeyValuePair<string, FileMetadata>(fileName, entry) };
            }

            var issues = await VerifyChunkEntriesAsync(volumeName, entries, ct);
            bool changed = false;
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
            catLock.Release();
        }
    }

    /// <summary>
    /// 要修復ファイルの状態を検査し、全チャンクが正常な場合だけ NeedsRepair を解除する。
    /// </summary>
    public async Task<FileIntegrityReport> RepairAsync(
        string volumeName, string fileName, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(fileName);
        if (!_volumeService.IsChunkMode(volumeName))
            throw new FileServiceException("ローカルストレージのファイルはチャンク修復の対象外です。");

        var gate = _fileGates.GetOrAdd((volumeName, fileName), _ => new AsyncFileGate());
        using (await gate.EnterWriteAsync(ct))
        {
            SemaphoreSlim catLock = _catalogLocks.GetOrAdd(volumeName, _ => new SemaphoreSlim(1, 1));
            await catLock.WaitAsync(ct);
            try
            {
                using var distributedCatalogLock = await AcquireCatalogLockAsync(volumeName, ct);
                var catalog = await LoadCatalogAsync(volumeName, ct);
                if (!catalog.Files.TryGetValue(fileName, out var entry))
                    throw new FileServiceException($"ファイル '{fileName}' が見つかりません。");

                var issues = await VerifyChunkEntriesAsync(
                    volumeName,
                    new[] { new KeyValuePair<string, FileMetadata>(fileName, entry) },
                    ct);
                if (issues.Count == 0)
                {
                    if (entry.NeedsRepair)
                    {
                        entry.NeedsRepair = false;
                        await SaveCatalogAsync(volumeName, catalog, ct);
                    }
                }
                else if (!entry.NeedsRepair)
                {
                    entry.NeedsRepair = true;
                    await SaveCatalogAsync(volumeName, catalog, ct);
                }

                return new FileIntegrityReport(issues.Count == 0, issues);
            }
            finally
            {
                catLock.Release();
            }
        }
    }

    /// <summary>ファイルを削除。</summary>
    public async Task DeleteAsync(string volumeName, string fileName, CancellationToken ct = default)
    {
        bool isChunkMode = _volumeService.IsChunkMode(volumeName);
        // Register before the file and catalog gates, through final chunk cleanup.
        using var chunkIo = isChunkMode
            ? (await _volumeService.GetMountedKeysForIoAsync(volumeName, ct)).IoGuard
            : null;

        // ロック順序: fileGate → catLock（デッドロック防止）
        var gate = _fileGates.GetOrAdd((volumeName, fileName), _ => new AsyncFileGate());
        using (await gate.EnterWriteAsync(ct))
        {
            string opId = await _journalService.RecordAsync(volumeName, new JournalEntry
            {
                Operation = JournalOp.DeleteFile,
                Path = fileName,
            }, ct);

            SemaphoreSlim catLock = _catalogLocks.GetOrAdd(volumeName, _ => new SemaphoreSlim(1, 1));
            FileMetadata? existing = null;
            await catLock.WaitAsync(ct);
            try
            {
                using var distributedCatalogLock = await AcquireCatalogLockAsync(volumeName, ct);
                var catalog = await LoadCatalogAsync(volumeName, ct);
                if (!catalog.Files.TryGetValue(fileName, out existing)
                    || !catalog.Files.Remove(fileName))
                    throw new FileServiceException($"ファイル '{fileName}' が見つかりません。");

                await SaveCatalogAsync(volumeName, catalog, ct);
                if (!isChunkMode)
                {
                    var (ioGuard, stream, _) = await _volumeService.GetMountedForIoAsync(volumeName, ct);
                    using (ioGuard)
                    {
                        var streamLock = _streamLocks.GetOrAdd(volumeName, _ => new SemaphoreSlim(1, 1));
                        await streamLock.WaitAsync(ct);
                        try { TrimLocalTail(stream, catalog); stream.Flush(); }
                        finally { streamLock.Release(); }
                    }
                }
            }
            finally
            {
                catLock.Release();
            }

            // チャンクモード: S3 からチャンクを削除（リトライ付き）
            if (isChunkMode)
            {
                await _chunkStore.DeleteChunksWithRetryAsync(
                    volumeName, existing?.ChunkObjectId ?? fileName, ct);
            }

            await _journalService.CommitAsync(volumeName, opId, ct);
        }

        // 削除後も、待機中のリクエストや同名ファイルの再作成がこのゲートを使う。
        // ここで破棄すると SemaphoreSlim の待機者が永続的に停止したり、
        // 再作成側と古いリクエストが別ゲートで動作する。回収はボリューム削除時に行う。
    }

    /// <summary>
    /// クラッシュ復旧とチャンク監査を明示的に実行する。通常のマウント処理では
    /// 起動をブロックしないため <see cref="RecoverJournalAsync"/> のみを使用する。
    /// </summary>
    public async Task RecoverAsync(string volumeName, CancellationToken ct = default)
    {
        var pending = await _journalService.RecoverAsync(volumeName, ct);
        if (pending.Count == 0 && !_volumeService.IsChunkMode(volumeName)) return;

        SemaphoreSlim catLock = _catalogLocks.GetOrAdd(volumeName, _ => new SemaphoreSlim(1, 1));
        await catLock.WaitAsync(ct);
        try
        {
            using var distributedCatalogLock = await AcquireCatalogLockAsync(volumeName, ct);
            var catalog = await LoadCatalogAsync(volumeName, ct);
            foreach (var entry in pending)
            {
                if (entry.Operation == JournalOp.DeleteFile)
                    catalog.Files.Remove(entry.Path);
            }

            bool catalogChanged = pending.Any(entry => entry.Operation == JournalOp.DeleteFile);
            if (_volumeService.IsChunkMode(volumeName))
            {
                var issues = await VerifyChunkEntriesAsync(volumeName, catalog.Files, ct);
                foreach (var issue in issues)
                {
                    if (catalog.Files.TryGetValue(issue.FileId, out var meta) && !meta.NeedsRepair)
                    {
                        meta.NeedsRepair = true;
                        catalogChanged = true;
                    }
                }
            }

            if (catalogChanged)
                await SaveCatalogAsync(volumeName, catalog, ct);
            if (pending.Count > 0)
                await _journalService.CommitAllAsync(volumeName, ct);
        }
        finally
        {
            catLock.Release();
        }
    }

    /// <summary>
    /// マウント時のクラッシュ復旧。ジャーナルとカタログの妥当性だけを確認し、
    /// 全チャンク監査は行わないため、大容量ボリュームの起動を長時間ブロックしない。
    /// </summary>
    public async Task RecoverJournalAsync(string volumeName, CancellationToken ct = default)
    {
        var pending = await _journalService.RecoverAsync(volumeName, ct);
        // チャンクモードではジャーナルが空でもカタログの存在・形式を検証する。
        if (pending.Count == 0 && !_volumeService.IsChunkMode(volumeName)) return;

        SemaphoreSlim catLock = _catalogLocks.GetOrAdd(volumeName, _ => new SemaphoreSlim(1, 1));
        await catLock.WaitAsync(ct);
        try
        {
            using var distributedCatalogLock = await AcquireCatalogLockAsync(volumeName, ct);
            // 削除済みエントリはカタログから取り除く。チャンク本体の監査は
            // 後続のバックグラウンド監査へ分離する。
            var catalog = await LoadCatalogAsync(volumeName, ct);
            foreach (var entry in pending)
            {
                if (entry.Operation == JournalOp.DeleteFile)
                    catalog.Files.Remove(entry.Path);
            }

            if (pending.Any(entry => entry.Operation == JournalOp.DeleteFile))
                await SaveCatalogAsync(volumeName, catalog, ct);
            if (pending.Count > 0)
                await _journalService.CommitAllAsync(volumeName, ct);
        }
        finally
        {
            catLock.Release();
        }
    }

    /// <summary>ボリューム削除時に対応するカタログロックを破棄。</summary>
    public static void RemoveCatalogLock(string volumeName)
    {
        if (_catalogLocks.TryRemove(volumeName, out var gate))
            gate.Dispose();
        RemoveFileGatesForVolume(volumeName);
    }

    /// <summary>ボリューム削除時に対応するストリームロックを破棄。</summary>
    public static void RemoveStreamLock(string volumeName)
    {
        if (_streamLocks.TryRemove(volumeName, out var gate))
            gate.Dispose();
    }

    /// <summary>ボリュームに紐づく全ファイルの AsyncFileGate を破棄。</summary>
    private static void RemoveFileGatesForVolume(string volumeName)
    {
        foreach (var key in _fileGates.Keys)
        {
            if (key.Volume == volumeName && _fileGates.TryRemove(key, out var g))
                g.Dispose();
        }
    }

    // ---- カタログ ----

    private sealed class FileCatalog
    {
        [System.Text.Json.Serialization.JsonRequired]
        public Dictionary<string, FileMetadata> Files { get; set; } = new(StringComparer.Ordinal);
    }

    private async Task<FileCatalog> LoadCatalogAsync(string volumeName, CancellationToken ct)
    {
        byte[]? data = await _storage.ReadAsync($"{volumeName}/catalog.json", ct);
        if (data is null)
            throw new InvalidDataException(
                $"ボリューム '{volumeName}' のカタログが見つかりません。空カタログとして扱わず、バックアップから復元してください。");
        try
        {
            var catalog = JsonSerializer.Deserialize<FileCatalog>(data, JsonOptions);
            if (catalog?.Files is null || catalog.Files.Values.Any(file => file is null))
                throw new InvalidDataException("ファイルカタログが不正です。保存データを確認してください。");
            return catalog;
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException("ファイルカタログが不正です。保存データを確認してください。", ex);
        }
    }

    private async Task SaveCatalogAsync(string volumeName, FileCatalog catalog, CancellationToken ct)
    {
        using var ms = new MemoryStream();
        JsonSerializer.Serialize(ms, catalog, JsonOptions);
        ms.Position = 0;
        await _storage.WriteAtomicAsync($"{volumeName}/catalog.json", ms, ct);
    }

    private async Task<List<FileIntegrityIssue>> VerifyChunkEntriesAsync(
        string volumeName,
        IEnumerable<KeyValuePair<string, FileMetadata>> entries,
        CancellationToken ct)
    {
        var (header, masterKey) = _volumeService.GetMountedKeys(volumeName);
        var issues = new List<FileIntegrityIssue>();

        foreach (var (fileName, meta) in entries)
        {
            if (!meta.IsChunked) continue;

            var missing = new List<int>();
            var invalid = new List<int>();
            string? error = null;
            if (meta.ChunkCount < 0 || meta.ChunkCount > 100_000)
            {
                issues.Add(new FileIntegrityIssue(fileName, [], [-1], "カタログのチャンク数が不正です。"));
                continue;
            }

            // ListChunks の失敗は一時的なストレージ障害の可能性があるため、
            // 欠損とは断定せず例外をそのまま上位へ返し、復旧とジャーナル確定を止める。
            // 一覧取得はストレージ障害を検出するために行う。最終判定は
            // ReadChunk の結果で行い、一覧結果だけで欠損とは断定しない。
            _ = await _chunkStore.ListChunksAsync(
                volumeName, meta.ChunkObjectId ?? fileName, ct);
            for (int index = 0; index < meta.ChunkCount; index++)
            {
                byte[]? chunk = await _chunkStore.ReadChunkAsync(
                    volumeName, meta.ChunkObjectId ?? fileName, index, ct);
                if (chunk is null)
                {
                    // 一覧に無くても直接読み取りで見つかる実装があるため、
                    // 最終判定は ReadChunk の結果で行う。
                    missing.Add(index);
                    continue;
                }
                if (index >= meta.ChunkSizes.Count || meta.ChunkSizes[index] < 0)
                {
                    invalid.Add(index);
                    error ??= "カタログのチャンク長が不足または不正です。";
                    continue;
                }

                int expectedPlainLength = meta.ChunkSizes[index];
                try
                {
                    if (header.Encrypted && masterKey is not null)
                    {
                        byte[] plain = ChunkEncryptor.DecryptChunk(
                            masterKey,
                            header.EffectiveCipherAlgorithm,
                            index,
                            header.EffectiveSectorSize,
                            header.EffectiveServerChunkSize,
                            chunk,
                            expectedPlainLength,
                            DecodeKeySalt(meta.KeySalt) ?? []);
                        try
                        {
                            if (plain.Length != expectedPlainLength)
                                invalid.Add(index);
                        }
                        finally { CryptographicOperations.ZeroMemory(plain); }
                    }
                    else if (chunk.Length != expectedPlainLength)
                    {
                        invalid.Add(index);
                        error ??= "保存済みチャンクの長さがカタログと一致しません。";
                    }
                }
                catch (CryptographicException)
                {
                    invalid.Add(index);
                    error ??= "保存済みチャンクの認証に失敗しました。";
                }
                catch (InvalidDataException)
                {
                    invalid.Add(index);
                    error ??= "保存済みチャンクの形式または長さが不正です。";
                }
                catch (ArgumentException)
                {
                    invalid.Add(index);
                    error ??= "保存済みチャンクの暗号化パラメーターが不正です。";
                }
            }

            // ListChunks にはあるが ReadChunk が null の場合も欠損として扱う。
            // 上の直接読み取り結果を優先し、一覧の一時的不完全さだけでは隔離しない。
            if (missing.Count > 0 || invalid.Count > 0)
                issues.Add(new FileIntegrityIssue(fileName, missing, invalid, error));
        }

        return issues;
    }

    /// <summary>
    /// カタログ保存の結果が不明なときだけ使う安全側の一時オブジェクト回収。
    /// カタログを読めない場合は削除せず、孤児として残して後続の監査・GCに委ねる。
    /// </summary>
    private async Task DeleteChunkObjectIfUnreferencedAsync(string volumeName, string objectId)
    {
        try
        {
            var catalog = await LoadCatalogAsync(volumeName, CancellationToken.None);
            bool referenced = catalog.Files.Values.Any(file =>
                string.Equals(file.ChunkObjectId, objectId, StringComparison.Ordinal));
            if (referenced) return;

            await _chunkStore.DeleteChunksWithRetryAsync(volumeName, objectId, CancellationToken.None);
        }
        catch
        {
            // 保存結果・参照状態・削除結果のいずれかが不明な場合、データ保全を
            // 優先して削除しない。孤児は参照検証付きの後続GCで回収する。
        }
    }

    private Task<IDisposable> AcquireCatalogLockAsync(string volumeName, CancellationToken ct)
        => _storage.AcquireLockAsync($"catalog/{Uri.EscapeDataString(volumeName)}", ct);

    /// <summary>FileMetadata.KeySalt (base64) をデコードする。null/不正値はレガシー（ソルトなし）扱い。</summary>
    private static byte[]? DecodeKeySalt(string? keySalt)
    {
        if (string.IsNullOrEmpty(keySalt)) return null;
        try
        {
            byte[] salt = Convert.FromBase64String(keySalt);
            return salt.Length > 0 ? salt : null;
        }
        catch (FormatException)
        {
            return null;
        }
    }
}
