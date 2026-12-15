using CistaNAS.Shared.Crypto;
using System.Security.Cryptography;
using CistaNAS.Wasm.Models;
using Microsoft.JSInterop;

namespace CistaNAS.Wasm.Services;

/// <summary>共有 E2EE v2（GroupKey epoch モード）のアップロード用鍵コンテキスト。</summary>
/// <param name="VolumeId">ボリュームヘッダの VolumeId（GUID "N"。AAD bind 用）。</param>
/// <param name="KeyEpoch">書き込み先の GroupKey epoch（サーバー現行 epoch と一致させる）。</param>
/// <param name="GroupKeyB64">現行 epoch の GroupKey（base64 32B）。</param>
public sealed record E2eeV2KeyContext(string VolumeId, int KeyEpoch, string GroupKeyB64);

/// <summary>
/// E2EE ファイルの転送オーケストレーション（アップロード / ダウンロード / 削除）。
/// 書き込みリースの取得・更新・解放やロールバックなどビジネスロジックを担当し、
/// Blazor Pages からは委譲して使う（CLAUDE.md のレイヤー規約）。
/// 暗号化プリミティブはブラウザ側 JS（<see cref="E2eeInterop"/>）で実行する。
/// </summary>
public sealed class E2eeFileTransferService(E2eeApiClient api, E2eeInterop e2ee)
{
    /// <summary>E2EE ファイルをチャンク暗号化しながらアップロードする。
    /// 確定前の失敗では作成済みファイルを削除し、リースを解放する。</summary>
    public async Task UploadAsync(string volumeName, string fileName, Stream content,
        long totalSize, int chunkSize, string masterKeyHandle,
        IProgress<double>? progress = null, CancellationToken ct = default)
    {
        string encName = await e2ee.EncryptFilename(fileName, masterKeyHandle);
        string fileSaltB64 = await e2ee.GenerateFileSalt();

        int totalChunks = E2eeCrypto.ComputeChunkCount(totalSize, chunkSize);

        // 暗号化後サイズの推定 (salt 16 bytes + chunk ごとに tag 16 bytes)
        long estimatedLength = E2eeCrypto.ComputeEncryptedLength(totalSize, chunkSize);

        var entry = await api.CreateFileAsync(volumeName, encName, estimatedLength, totalChunks, ct);
        string writeLease = entry.WriteLeaseToken
            ?? throw new InvalidDataException("書き込みリースtokenがありません。");
        bool finalizeStarted = false;
        try
        {
            long bytesRemaining = totalSize;
            for (int i = 0; i < totalChunks; i++)
            {
                ct.ThrowIfCancellationRequested();
                int readLen = (int)Math.Min(chunkSize, bytesRemaining);
                byte[] buffer = new byte[readLen];
                try
                {
                    await content.ReadExactlyAsync(buffer, ct);
                    string encB64 = await e2ee.EncryptChunk(buffer, masterKeyHandle, i, fileSaltB64, isFirstChunk: i == 0, useChaCha20: GroupTransportRegistry.UsesChaCha20(volumeName));
                    byte[] encBytes = Convert.FromBase64String(encB64);
                    try
                    {
                        await api.UploadChunkAsync(volumeName, entry.FileId, i, encBytes, writeLease, ct);
                    }
                    finally { CryptographicOperations.ZeroMemory(encBytes); }
                }
                finally { CryptographicOperations.ZeroMemory(buffer); }
                bytesRemaining -= readLen;
                progress?.Report((double)(i + 1) / totalChunks * 100);
            }

            // chunkCount も確定させる（Mobile.Core と同じプロトコル。縮小確定に必要）。
            ct.ThrowIfCancellationRequested();
            long? revision = await CheckRootNameAsync(volumeName, fileName, masterKeyHandle,
                null, ct);
            finalizeStarted = true;
            await api.FinalizeNewFileAsync(volumeName, entry.FileId,
                E2eeCrypto.ComputeEncryptedLength(totalSize - bytesRemaining, chunkSize), writeLease, totalChunks, ct, revision, entry.SaveAuthorityEpoch);
        }
        catch (Exception ex)
        {
            try
            {
                if (!finalizeStarted || ex is HttpRequestException { StatusCode: System.Net.HttpStatusCode.Conflict })
                    await api.AbortUploadAsync(volumeName, entry.FileId, writeLease);
            }
            catch { }
            throw;
        }
        finally
        {
            try { await api.ReleaseWriteLeaseAsync(volumeName, entry.FileId, writeLease); }
            catch { }
        }
    }

    /// <summary>E2EE ファイルを全チャンクダウンロードして復号・結合した平文を返す。
    /// Dokan 差分保存で再暗号化されたチャンク (revision >= 1) にも対応。</summary>
    public Task<byte[]> DownloadAsync(string volumeName, string fileId,
        int chunkCount, string masterKeyHandle,
        IProgress<double>? progress = null, CancellationToken ct = default,
        long? contentGeneration = null)
        => DownloadChunksAsync(volumeName, fileId, chunkCount,
            (data, index, revision, epoch, salt) => e2ee.DecryptChunk(
                Convert.ToBase64String(data), masterKeyHandle, index, salt, revision, useChaCha20: GroupTransportRegistry.UsesChaCha20(volumeName)),
            null, progress, ct, contentGeneration);

    public Task<byte[]> DownloadAsync(string volumeName, E2eeFileEntry entry, string masterKeyHandle,
        IProgress<double>? progress = null, CancellationToken ct = default)
        => DownloadChunksAsync(volumeName, entry.FileId, entry.ChunkCount,
            (data, index, revision, epoch, salt) => e2ee.DecryptChunk(
                Convert.ToBase64String(data), masterKeyHandle, index, salt, revision, useChaCha20: GroupTransportRegistry.UsesChaCha20(volumeName)),
            GetPlainLength(entry), progress, ct, entry.ContentGeneration);

    // ---- crypto format v2（共有 GroupKey epoch / per-file DEK）----

    /// <summary>
    /// crypto format v2 でファイルをアップロードする（共有 GroupKey epoch モード）。
    /// per-file DEK (32B CSPRNG) を生成して GroupKey[epoch] でラップし、create-file に渡す。
    /// ファイル名も GroupKey で暗号化する（v2 メンバーは masterKey を持たない）。
    /// チャンク AAD には volumeId/fileId/chunkIndex/revision/keyEpoch が bind される。
    /// </summary>
    public async Task<E2eeFileEntry> UploadV2Async(string volumeName, string fileName, Stream content,
        long totalSize, int chunkSize, E2eeV2KeyContext keyContext,
        IProgress<double>? progress = null, CancellationToken ct = default,
        IReadOnlyDictionary<int, string>? groupKeysByEpoch = null, string? masterKeyHandle = null)
    {
        string fileKeyB64 = await e2ee.GenerateFileKeyV2();
        string groupKeyHandle = await e2ee.ImportKeyHandleFromB64(keyContext.GroupKeyB64);
        string encName;
        try
        {
            encName = await e2ee.EncryptFilename(fileName, groupKeyHandle);
        }
        finally
        {
            await e2ee.ClearKey(groupKeyHandle);
        }
        string fileSaltB64 = await e2ee.GenerateFileSalt();

        int totalChunks = E2eeCrypto.ComputeChunkCount(totalSize, chunkSize);
        long estimatedLength = E2eeCrypto.ComputeEncryptedLength(totalSize, chunkSize);

        // WrappedFileKey の AAD に fileId が bind されるため、fileId をクライアント側で
        // 確定させてから 1 リクエストで create-file する（カタログ状態を一貫させる）。
        string fileId = Guid.NewGuid().ToString("N");
        (string wNonce, string wCt, string wTag) = await e2ee.WrapFileKey(
            fileKeyB64, keyContext.GroupKeyB64, keyContext.VolumeId, fileId, keyContext.KeyEpoch);
        var wrappedFileKey = new WrappedAeadKeyParams
        {
            Algorithm = "aes-256-gcm",
            Nonce = Convert.FromBase64String(wNonce),
            Ciphertext = Convert.FromBase64String(wCt),
            Tag = Convert.FromBase64String(wTag),
        };

        var entry = await api.CreateFileAsync(volumeName, encName, estimatedLength, totalChunks,
            keyContext.KeyEpoch, wrappedFileKey, fileId, ct);
        string writeLease = entry.WriteLeaseToken
            ?? throw new InvalidDataException("書き込みリースtokenがありません。");
        bool finalizeStarted = false;
        try
        {
            long bytesRemaining = totalSize;
            for (int i = 0; i < totalChunks; i++)
            {
                ct.ThrowIfCancellationRequested();
                int readLen = (int)Math.Min(chunkSize, bytesRemaining);
                byte[] buffer = new byte[readLen];
                try
                {
                    await content.ReadExactlyAsync(buffer, ct);
                    string encB64 = await e2ee.EncryptChunkV2(buffer, fileKeyB64, i,
                        revision: 0, keyContext.KeyEpoch, keyContext.VolumeId, entry.FileId,
                        fileSaltB64, isFirstChunk: i == 0, useChaCha20: GroupTransportRegistry.UsesChaCha20(volumeName));
                    byte[] encBytes = Convert.FromBase64String(encB64);
                    try
                    {
                        await api.UploadChunkAsync(volumeName, entry.FileId, i, encBytes, writeLease, ct, keyContext.KeyEpoch);
                    }
                    finally { CryptographicOperations.ZeroMemory(encBytes); }
                }
                finally { CryptographicOperations.ZeroMemory(buffer); }
                bytesRemaining -= readLen;
                progress?.Report((double)(i + 1) / totalChunks * 100);
            }

            // chunkCount も確定させる（Mobile.Core と同じプロトコル。縮小確定に必要）。
            ct.ThrowIfCancellationRequested();
            long? revision = await CheckRootNameAsync(volumeName, fileName, masterKeyHandle,
                groupKeysByEpoch ?? new Dictionary<int, string> { [keyContext.KeyEpoch] = keyContext.GroupKeyB64 }, ct);
            finalizeStarted = true;
            await api.FinalizeNewFileAsync(volumeName, entry.FileId,
                E2eeCrypto.ComputeEncryptedLength(totalSize - bytesRemaining, chunkSize), writeLease, totalChunks, ct, revision, entry.SaveAuthorityEpoch);
            return entry;
        }
        catch (Exception ex)
        {
            try
            {
                if (!finalizeStarted || ex is HttpRequestException { StatusCode: System.Net.HttpStatusCode.Conflict })
                    await api.AbortUploadAsync(volumeName, entry.FileId, writeLease);
            }
            catch { }
            throw;
        }
        finally
        {
            try { await api.ReleaseWriteLeaseAsync(volumeName, entry.FileId, writeLease); }
            catch { }
        }
    }

    /// <summary>crypto format v2 ファイルをダウンロードして復号する。
    /// GroupKey は epoch → base64 の辞書で渡す（旧 epoch ファイルは旧 epoch GroupKey で復号）。
    /// v1 ファイル（KeyEpoch == 0）は masterKey 版 <see cref="DownloadAsync(string,string,int,string)"/> を使用。</summary>
    public async Task<byte[]> DownloadAsync(string volumeName, E2eeFileEntry entry, string volumeId,
        IReadOnlyDictionary<int, string> groupKeysByEpoch,
        IProgress<double>? progress = null, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        long expectedLength = GetPlainLength(entry);
        string fileKeyB64 = await UnwrapFileKeyAsync(volumeId, entry, groupKeysByEpoch);
        return await DownloadChunksAsync(volumeName, entry.FileId, entry.ChunkCount,
            (data, index, revision, epoch, salt) => e2ee.DecryptChunkV2(
                Convert.ToBase64String(data), fileKeyB64, index, revision,
                epoch > 0 ? epoch : entry.KeyEpoch, volumeId, entry.FileId, salt, useChaCha20: GroupTransportRegistry.UsesChaCha20(volumeName)),
            expectedLength, progress, ct, entry.ContentGeneration);
    }

    internal static long GetPlainLength(E2eeFileEntry entry)
    {
        if (entry.ChunkCount is <= 0 or > 100000
            || entry.EncryptedLength < E2eeCrypto.SaltSize + (long)entry.ChunkCount * E2eeCrypto.ChunkOverhead)
            throw new InvalidDataException("ファイルのサイズまたはチャンク数が不正です。");
        return entry.EncryptedLength - E2eeCrypto.SaltSize - (long)entry.ChunkCount * E2eeCrypto.ChunkOverhead;
    }

    private async Task<byte[]> DownloadChunksAsync(string volumeName, string fileId, int chunkCount,
        Func<byte[], int, int, int, string, Task<byte[]>> decrypt,
        long? expectedLength, IProgress<double>? progress, CancellationToken ct,
        long? contentGeneration = null)
    {
        ct.ThrowIfCancellationRequested();
        if (chunkCount is <= 0 or > 100000) throw new InvalidDataException("チャンク数が不正です。");
        var chunks = new List<byte[]>(chunkCount);
        string salt = "";
        long total = 0;
        try
        {
            for (int i = 0; i < chunkCount; i++)
            {
                ct.ThrowIfCancellationRequested();
                var (data, revision, epoch) = await api.DownloadChunkAsync(
                    volumeName, fileId, i, ct, contentGeneration);
                byte[] plain;
                try
                {
                    ct.ThrowIfCancellationRequested();
                    if (i == 0)
                    {
                        if (data.Length < E2eeCrypto.SaltSize + E2eeCrypto.ChunkOverhead)
                            throw new InvalidDataException("チャンク 0 が不正です（fileSalt を含みません）。");
                        salt = Convert.ToBase64String(data, 0, E2eeCrypto.SaltSize);
                    }
                    plain = await decrypt(data, i, revision, epoch, salt);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(data);
                }
                chunks.Add(plain);
                ct.ThrowIfCancellationRequested();
                total += plain.Length;
                if (expectedLength is long limit && total > limit)
                    throw new InvalidDataException("復号後のサイズがファイル情報を超えています。");
                progress?.Report((double)(i + 1) / chunkCount * 100);
            }
            ct.ThrowIfCancellationRequested();
            if (expectedLength is long expected && total != expected)
                throw new InvalidDataException("復号後のサイズがファイル情報と一致しません。");
            return CombineChunks(chunks);
        }
        finally
        {
            foreach (byte[] chunk in chunks) CryptographicOperations.ZeroMemory(chunk);
        }
    }

    /// <summary>v2: WrappedFileKey を GroupKey[entry.KeyEpoch] でアンラップして per-file DEK (base64) を返す。</summary>
    public async Task<string> UnwrapFileKeyAsync(string volumeId, E2eeFileEntry entry,
        IReadOnlyDictionary<int, string> groupKeysByEpoch)
    {
        if (!groupKeysByEpoch.TryGetValue(entry.KeyEpoch, out string? groupKeyB64))
            throw new InvalidOperationException(
                $"GroupKey epoch {entry.KeyEpoch} が利用できません（このファイルを読む権限がない可能性があります）。");
        var wfk = entry.WrappedFileKey
            ?? throw new InvalidOperationException($"ファイル '{entry.FileId}' に WrappedFileKey がありません。");
        return await e2ee.UnwrapFileKey(
            Convert.ToBase64String(wfk.Nonce), Convert.ToBase64String(wfk.Ciphertext), Convert.ToBase64String(wfk.Tag),
            groupKeyB64, volumeId, entry.FileId, entry.KeyEpoch);
    }

    /// <summary>
    /// v2: ファイル名を GroupKey で復号する（v1 ファイルは masterKey 版を使用）。
    /// ファイル名はアップロード時点の epoch の GroupKey で暗号化され、rotation + rewrap では
    /// 再暗号化されないため、まず entry.KeyEpoch で試し、失敗したら保持する他の epoch にフォールバックする
    /// （旧 epoch 鍵は旧ファイル readable 維持のために保持されている）。
    /// </summary>
    public async Task<string> DecryptFilenameV2Async(E2eeFileEntry entry, string volumeId,
        IReadOnlyDictionary<int, string> groupKeysByEpoch)
        => await DecryptNameAsync(entry.EncryptedName, entry.KeyEpoch, groupKeysByEpoch);

    private async Task<long?> CheckRootNameAsync(string volumeName, string name, string? masterKeyHandle,
        IReadOnlyDictionary<int, string>? keys, CancellationToken ct)
    {
        if (!E2eeApiClient.IsGroupVolume(volumeName)) return null;
        var catalog = await api.ListEntriesAsync(volumeName, ct);
        async Task Check(string encrypted, int epoch)
        {
            ct.ThrowIfCancellationRequested();
            string? plain = null;
            if (masterKeyHandle is not null && (epoch == 0 || keys is null))
            {
                try { plain = await e2ee.DecryptFilename(encrypted, masterKeyHandle); }
                catch (JSException) when (keys is not null) { }
            }
            if (plain is null && keys is not null) plain = await DecryptNameAsync(encrypted, epoch, keys);
            if (plain is null) throw new InvalidDataException("暗号化された名前を確認できません。");
            if (StringComparer.OrdinalIgnoreCase.Equals(plain, name))
                throw new IOException("同名のファイルまたはフォルダが既に存在します。");
        }
        foreach (var file in catalog.Files)
        {
            if (file.ParentDirectoryId is not null) continue;
            // Members cannot read pre-migration v1 names without a master key.
            // Check all readable names and retain the catalog revision guard.
            if (file.KeyEpoch == 0 && masterKeyHandle is null && keys is not null) continue;
            await Check(file.EncryptedName, file.KeyEpoch);
        }
        foreach (var directory in catalog.Directories)
            if (directory.ParentDirectoryId is null) await Check(directory.EncryptedName, 0);
        return catalog.Revision;
    }

    private async Task<string> DecryptNameAsync(string encryptedName, int preferredEpoch,
        IReadOnlyDictionary<int, string> groupKeysByEpoch)
    {
        if (groupKeysByEpoch.TryGetValue(preferredEpoch, out string? groupKeyB64))
        {
            string handle = await e2ee.ImportKeyHandleFromB64(groupKeyB64);
            try
            {
                return await e2ee.DecryptFilename(encryptedName, handle);
            }
            catch (JSException) { /* 旧 epoch の鍵で暗号化された可能性 → フォールバック */ }
            finally
            {
                await e2ee.ClearKey(handle);
            }
        }

        foreach (var (epoch, keyB64) in groupKeysByEpoch.OrderByDescending(kv => kv.Key))
        {
            if (epoch == preferredEpoch) continue;
            string handle = await e2ee.ImportKeyHandleFromB64(keyB64);
            try
            {
                return await e2ee.DecryptFilename(encryptedName, handle);
            }
            catch (JSException) { /* 次の epoch を試す */ }
            finally
            {
                await e2ee.ClearKey(handle);
            }
        }
        throw new InvalidOperationException(
            $"ファイル名を復号できる GroupKey がありません（epoch {preferredEpoch}。このファイルを読む権限がない可能性があります）。");
    }

    private static byte[] CombineChunks(List<byte[]> decryptedChunks)
    {
        int totalLength = 0;
        foreach (var chunk in decryptedChunks) totalLength = checked(totalLength + chunk.Length);

        byte[] combined = new byte[totalLength];
        int offset = 0;
        foreach (var chunk in decryptedChunks)
        {
            Buffer.BlockCopy(chunk, 0, combined, offset, chunk.Length);
            offset += chunk.Length;
        }
        return combined;
    }

    /// <summary>E2EE ファイルを削除する（書き込みリース取得 → 削除 → リース解放）。</summary>
    public async Task DeleteAsync(string volumeName, string fileId, CancellationToken ct = default, long? expectedRevision = null)
    {
        string writeLease = await api.AcquireWriteLeaseAsync(volumeName, fileId, ct);
        try
        {
            await api.DeleteFileAsync(volumeName, fileId, writeLease, ct, expectedRevision);
        }
        finally
        {
            try { await api.ReleaseWriteLeaseAsync(volumeName, fileId, writeLease); }
            catch { }
        }
    }
}
