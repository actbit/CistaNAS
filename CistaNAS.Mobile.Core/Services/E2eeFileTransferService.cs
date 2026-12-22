using System.Security.Cryptography;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto;
using CistaNAS.Mobile.Core.Security;

namespace CistaNAS.Mobile.Core.Services;

/// <summary>
/// E2EE ボリュームのファイル転送 (チャンク暗号化 / 復号 + write-lease 制御)。
/// 暗号化プロトコルは Shared.E2eeCrypto (WASM e2ee.js と相互運用) に一本化。
/// crypto format v2 (entry.KeyEpoch ≥ 1) は共有 GroupKey + per-file DEK パスに分岐する。
/// </summary>
public sealed class E2eeFileTransferService(CistaNasApiClient api, E2eeSession e2eeSession)
{
    /// <summary>画像・テキスト表示でRAM上に展開できるサイズ上限。</summary>
    public const long MaxInMemoryDownloadBytes = 50 * 1024 * 1024;

    /// <summary>
    /// E2EE ファイルを復号しながら <paramref name="output"/> へダウンロードする。
    /// v1: チャンク 0 の先頭 16B (fileSalt) から masterKey 派生の fileKey を導出する。
    /// v2: WrappedFileKey を GroupKey でアンラップした per-file DEK で復号する。
    /// </summary>
    public async Task DownloadAsync(string volumeName, E2eeFileEntry entry, Stream output,
        IProgress<double>? progress = null, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        string? transportVolumeId = await api.ResolveChunkVolumeIdentityAsync(volumeName,
            entry.KeyEpoch >= 1 ? e2eeSession.GetV2State(volumeName).VolumeIdString : null, ct);
        long originalPosition = output.CanSeek ? output.Position : -1;
        long originalLength = output.CanSeek ? output.Length : -1;
        try
        {
            // 先に全チャンクを復号・認証する。出力先へ書き始める前に失敗を確定させ、
            // 後続チャンクの認証失敗で部分的な保存結果を成功扱いにしない。
            if (entry.KeyEpoch >= 1)
                await DownloadV2Async(volumeName, transportVolumeId, entry, Stream.Null, progress: null, ct);
            else
                await DownloadV1Async(volumeName, transportVolumeId, entry, Stream.Null, progress: null, ct);

            if (entry.KeyEpoch >= 1)
                await DownloadV2Async(volumeName, transportVolumeId, entry, output, progress, ct);
            else
                await DownloadV1Async(volumeName, transportVolumeId, entry, output, progress, ct);
        }
        catch
        {
            if (output.CanSeek)
            {
                try
                {
                    output.Position = originalPosition;
                    output.SetLength(originalLength);
                }
                catch { /* 非対応の出力先では呼び出し元が破棄する。 */ }
            }
            throw;
        }
    }

    private async Task DownloadV1Async(string volumeName, string? transportVolumeId, E2eeFileEntry entry, Stream output,
        IProgress<double>? progress, CancellationToken ct)
    {
        long remaining = ValidatePlainLength(entry);
        long totalLength = remaining;
        int chunkSize = e2eeSession.GetChunkSize(volumeName);
        byte[] masterKey = e2eeSession.GetMasterKey(volumeName);

        // チャンク 0 から fileSalt を取得して fileKey を導出
        byte[] fileSalt = new byte[E2eeCrypto.SaltSize];
        byte[]? fileKey = null;
        try
        {
            (byte[] data0, int revision0, _) = await api.DownloadChunkForUnlockedVolumeAsync(
                volumeName, transportVolumeId, entry.FileId, 0, ct, contentGeneration: entry.ContentGeneration);
            try
            {
                if (data0.Length < E2eeCrypto.SaltSize + E2eeCrypto.ChunkOverhead)
                    throw new InvalidOperationException("チャンク 0 が不正です。");
                Buffer.BlockCopy(data0, 0, fileSalt, 0, E2eeCrypto.SaltSize);
                fileKey = E2eeCrypto.DeriveFileKey(masterKey, fileSalt);

            // revision はチャンクの AAD 検証に必要（Dokan 差分保存で revision >= 1 に上がる）。
                byte[] plain0 = E2eeCrypto.DecryptChunk(data0, fileKey, 0, fileSalt, revision0, algorithm: E2eeCrypto.ChunkAlgorithm(api.UsesChaCha20(volumeName)));
                ValidatePlainChunkLength(plain0, 0, totalLength, chunkSize);
                remaining = await WritePlainAsync(output, plain0, remaining, ct);
                progress?.Report(100.0 / entry.ChunkCount);
            }
            finally { CryptographicOperations.ZeroMemory(data0); }

            for (int i = 1; i < entry.ChunkCount; i++)
            {
                ct.ThrowIfCancellationRequested();
                (byte[] enc, int revision, _) = await api.DownloadChunkForUnlockedVolumeAsync(
                    volumeName, transportVolumeId, entry.FileId, i, ct, contentGeneration: entry.ContentGeneration);
                try
                {
                    byte[] plain = E2eeCrypto.DecryptChunk(enc, fileKey, i, fileSalt, revision, algorithm: E2eeCrypto.ChunkAlgorithm(api.UsesChaCha20(volumeName)));
                    ValidatePlainChunkLength(plain, i, totalLength, chunkSize);
                    remaining = await WritePlainAsync(output, plain, remaining, ct);
                    progress?.Report((double)(i + 1) / entry.ChunkCount * 100);
                }
                finally { CryptographicOperations.ZeroMemory(enc); }
            }
            ct.ThrowIfCancellationRequested();
            if (remaining != 0) throw new InvalidDataException("復号後のサイズがファイル情報と一致しません。");
        }
        finally
        {
            if (fileKey is not null) CryptographicOperations.ZeroMemory(fileKey);
            CryptographicOperations.ZeroMemory(fileSalt);
        }
    }

    /// <summary>crypto format v2 のダウンロード。チャンク復号にはチャンク固有 keyEpoch（アップロード時に刻印）を使う。</summary>
    private async Task DownloadV2Async(string volumeName, string? transportVolumeId, E2eeFileEntry entry, Stream output,
        IProgress<double>? progress, CancellationToken ct)
    {
        long remaining = ValidatePlainLength(entry);
        long totalLength = remaining;
        var v2 = e2eeSession.GetV2State(volumeName);
        string volumeId = v2.VolumeIdString;
        byte[] groupKey = v2.GetGroupKey(entry.KeyEpoch);
        // StoreKey が存在する v2 セッションでは、サーバーの wrapped-key 情報に
        // 依存せず、ログイン時に確定したボリュームのチャンクサイズを使う。
        // （テスト用／旧クライアントでは v2 state と StoreKey の登録順が異なる場合がある。）
        int chunkSize = e2eeSession.GetChunkSize(volumeName);

        if (entry.WrappedFileKey is null)
            throw new InvalidOperationException("v2 ファイルの WrappedFileKey がカタログにありません。");
        byte[]? fileKey = null;
        byte[] fileSalt = [];
        try
        {
            fileKey = E2eeV2.UnwrapFileKey(entry.WrappedFileKey.Nonce, entry.WrappedFileKey.Ciphertext,
                entry.WrappedFileKey.Tag, groupKey, volumeId, entry.FileId, entry.KeyEpoch);
            // チャンク 0 の先頭 16B (fileSalt) を取得
            (byte[] data0, int revision0, int epoch0) = await api.DownloadChunkForUnlockedVolumeAsync(
                volumeName, transportVolumeId, entry.FileId, 0, ct, contentGeneration: entry.ContentGeneration);
            try
            {
                if (data0.Length < E2eeCrypto.SaltSize + E2eeCrypto.ChunkOverhead)
                    throw new InvalidOperationException("チャンク 0 が不正です。");
                fileSalt = new byte[E2eeCrypto.SaltSize];
                Buffer.BlockCopy(data0, 0, fileSalt, 0, E2eeCrypto.SaltSize);

                var ctx0 = new E2eeChunkContext(volumeId, entry.FileId, 0, revision0,
                    epoch0 > 0 ? epoch0 : entry.KeyEpoch);
                byte[] plain0 = E2eeV2.DecryptChunk(data0, fileKey, ctx0, fileSalt, api.UsesChaCha20(volumeName));
                ValidatePlainChunkLength(plain0, 0, totalLength, chunkSize);
                remaining = await WritePlainAsync(output, plain0, remaining, ct);
                progress?.Report(100.0 / entry.ChunkCount);
            }
            finally { CryptographicOperations.ZeroMemory(data0); }

            for (int i = 1; i < entry.ChunkCount; i++)
            {
                ct.ThrowIfCancellationRequested();
                (byte[] enc, int revision, int chunkEpoch) = await api.DownloadChunkForUnlockedVolumeAsync(
                    volumeName, transportVolumeId, entry.FileId, i, ct, contentGeneration: entry.ContentGeneration);
                try
                {
                    var ctx = new E2eeChunkContext(volumeId, entry.FileId, i, revision,
                        chunkEpoch > 0 ? chunkEpoch : entry.KeyEpoch);
                    byte[] plain = E2eeV2.DecryptChunk(enc, fileKey, ctx, fileSalt, api.UsesChaCha20(volumeName));
                    ValidatePlainChunkLength(plain, i, totalLength, chunkSize);
                    remaining = await WritePlainAsync(output, plain, remaining, ct);
                    progress?.Report((double)(i + 1) / entry.ChunkCount * 100);
                }
                finally { CryptographicOperations.ZeroMemory(enc); }
            }
            ct.ThrowIfCancellationRequested();
            if (remaining != 0) throw new InvalidDataException("復号後のサイズがファイル情報と一致しません。");
        }
        finally
        {
            if (fileKey is not null) CryptographicOperations.ZeroMemory(fileKey);
            CryptographicOperations.ZeroMemory(fileSalt);
        }
    }

    /// <summary>復号済みバイト列でファイルを開く (画像 / テキスト表示用)。</summary>
    public async Task<MemoryStream> OpenDecryptedAsync(string volumeName, E2eeFileEntry entry,
        IProgress<double>? progress = null, CancellationToken ct = default)
    {
        long plainLen = ValidatePlainLength(entry);
        if (plainLen > MaxInMemoryDownloadBytes)
            throw new InvalidOperationException("ファイルが大きすぎてメモリに展開できません。");
        var ms = new MemoryStream((int)plainLen);
        try
        {
            await DownloadAsync(volumeName, entry, ms, progress, ct);
            ct.ThrowIfCancellationRequested();
            ms.Position = 0;
            return ms;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(ms.GetBuffer());
            ms.Dispose();
            throw;
        }
    }

    /// <summary>
    /// 平文ストリームを E2EE 暗号化してアップロードする。
    /// セッションに共有 v2 状態があれば v2 (per-file DEK + GroupKey wrap) で、なければ v1 で暗号化する。
    /// </summary>
    /// <returns>作成されたファイルのエントリ情報 (fileId / chunkCount)。</returns>
    public async Task<(string FileId, int ChunkCount)> UploadAsync(string volumeName, string fileName,
        Stream input, long plainLength, IProgress<double>? progress = null, CancellationToken ct = default,
        bool requireUniqueName = false, string? parentDirectoryId = null)
    {
        ct.ThrowIfCancellationRequested();
        requireUniqueName |= parentDirectoryId is not null;
        if (e2eeSession.TryGetV2State(volumeName, out var v2))
        {
            return await UploadV2Async(volumeName, v2!, fileName, input, plainLength, progress, ct, requireUniqueName, parentDirectoryId);
        }

        byte[] masterKey = e2eeSession.GetMasterKey(volumeName);
        int chunkSize = e2eeSession.GetChunkSize(volumeName);

        int chunkCount = E2eeCrypto.ComputeChunkCount(plainLength, chunkSize);
        long encryptedLength = E2eeCrypto.ComputeEncryptedLength(plainLength, chunkSize);
        byte[] fileSalt = E2eeCrypto.GenerateFileSalt();
        string encryptedName = E2eeCrypto.EncryptFilename(fileName, masterKey);
        byte[] fileKey = E2eeCrypto.DeriveFileKey(masterKey, fileSalt);
        try
        {
            if (requireUniqueName)
                await CheckUploadDestinationAsync(volumeName, fileName, masterKey, null, parentDirectoryId, ct);
            (string fileId, string lease) = await api.CreateFileAsync(volumeName, encryptedName, encryptedLength, chunkCount,
                keyEpoch: 0, wrappedFileKey: null, parentDirectoryId: parentDirectoryId);
            Guid? uploadAuthorityEpoch = api.GetSaveAuthorityEpoch(volumeName);
            bool finalizeStarted = false;
            try
            {
                using var secureBuffer = new SecureBuffer(chunkSize);
                var buffer = secureBuffer.Data;
                for (int i = 0; i < chunkCount; i++)
                {
                    ct.ThrowIfCancellationRequested();
                    int expected = (int)Math.Min(chunkSize, plainLength - (long)i * chunkSize);
                    int read = await ReadBlockAsync(input, buffer.AsMemory(0, expected), ct);
                    if (read != expected) throw new EndOfStreamException("アップロード元のファイルが途中で終了しました。");
                    // isFirstChunk: true で chunk 0 の先頭に fileSalt が平文埋め込みされる
                    byte[] block = read == buffer.Length ? buffer : buffer[..read];
                    byte[] enc;
                    try { enc = E2eeCrypto.EncryptChunk(block, fileKey, i, fileSalt, isFirstChunk: i == 0, algorithm: E2eeCrypto.ChunkAlgorithm(api.UsesChaCha20(volumeName))); }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(block);
                        if (!ReferenceEquals(block, buffer)) CryptographicOperations.ZeroMemory(buffer.AsSpan(0, read));
                    }
                    try { await api.UploadChunkAsync(volumeName, fileId, i, enc, lease); }
                    finally { CryptographicOperations.ZeroMemory(enc); }
                    progress?.Report((double)(i + 1) / chunkCount * 100);
                }
                if (requireUniqueName) await EnsureEndOfStreamAsync(input, buffer, ct);
                long? revision = requireUniqueName || api.IsGroupTransportVolume(volumeName)
                    ? await CheckUploadDestinationAsync(volumeName, fileName, masterKey, null, parentDirectoryId, ct)
                    : null;
                ct.ThrowIfCancellationRequested();
                finalizeStarted = true;
                await api.FinalizeNewFileAsync(volumeName, fileId, encryptedLength, lease, chunkCount, revision,
                    expectedAuthorityEpoch: uploadAuthorityEpoch);
                return (fileId, chunkCount);
            }
            catch (Exception ex)
            {
                if (!finalizeStarted || ex is HttpRequestException { StatusCode: System.Net.HttpStatusCode.Conflict })
                    await CleanupFailedUploadAsync(api, volumeName, fileId, lease);
                throw;
            }
            finally
            {
                try { await api.ReleaseWriteLeaseAsync(volumeName, fileId, lease); } catch { /* ベストエフォート */ }
            }
        }
        finally { CryptographicOperations.ZeroMemory(fileKey); }
    }

    /// <summary>crypto format v2 のアップロード。per-file DEK を生成して現行 epoch の GroupKey でラップする。</summary>
    private async Task<(string FileId, int ChunkCount)> UploadV2Async(string volumeName, E2eeV2VolumeState v2,
        string fileName, Stream input, long plainLength, IProgress<double>? progress, CancellationToken ct,
        bool requireUniqueName, string? parentDirectoryId)
    {
        string volumeId = v2.VolumeIdString;
        int keyEpoch = v2.CurrentEpoch;
        if (keyEpoch < 1)
            throw new InvalidOperationException("共有 v2 の GroupKey がありません（共有から削除された可能性があります）。");
        byte[] groupKey = v2.GetGroupKey(keyEpoch);
        int chunkSize = e2eeSession.GetChunkSize(volumeName);

        int chunkCount = E2eeCrypto.ComputeChunkCount(plainLength, chunkSize);
        long encryptedLength = E2eeCrypto.ComputeEncryptedLength(plainLength, chunkSize);
        byte[] fileSalt = E2eeV2.GenerateFileSalt();
        byte[] fileKey = E2eeV2.GenerateFileKey();
        // v2 のファイル名は GroupKey で暗号化する（v1 = masterKey）
        try
        {
            if (requireUniqueName)
                await CheckUploadDestinationAsync(volumeName, fileName, null, v2, parentDirectoryId, ct);
            string encryptedName = E2eeCrypto.EncryptFilename(fileName, groupKey);
            // fileId をクライアント側で先に決定する（WrappedFileKey の AAD に bind するため）。
            string fileId = Guid.NewGuid().ToString("N");
            var (nonce, ctBytes, tag) = E2eeV2.WrapFileKey(fileKey, groupKey, volumeId, fileId, keyEpoch);
            (fileId, string lease) = await api.CreateFileAsync(volumeName, encryptedName, encryptedLength, chunkCount,
                keyEpoch, new WrappedAeadKey
                {
                    Algorithm = "aes-256-gcm",
                    Nonce = nonce,
                    Ciphertext = ctBytes,
                    Tag = tag,
                }, fileId, parentDirectoryId);
            Guid? uploadAuthorityEpoch = api.GetSaveAuthorityEpoch(volumeName);
            bool finalizeStarted = false;
            try
            {
                using var secureBuffer = new SecureBuffer(chunkSize);
                var buffer = secureBuffer.Data;
                for (int i = 0; i < chunkCount; i++)
                {
                    ct.ThrowIfCancellationRequested();
                    int expected = (int)Math.Min(chunkSize, plainLength - (long)i * chunkSize);
                    int read = await ReadBlockAsync(input, buffer.AsMemory(0, expected), ct);
                    if (read != expected) throw new EndOfStreamException("アップロード元のファイルが途中で終了しました。");
                    var chunkCtx = new E2eeChunkContext(volumeId, fileId, i, Revision: 0, keyEpoch);
                    byte[] block = read == buffer.Length ? buffer : buffer[..read];
                    byte[] enc;
                    try { enc = E2eeV2.EncryptChunk(block, fileKey, chunkCtx, isFirstChunk: i == 0, fileSalt, api.UsesChaCha20(volumeName)); }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(block);
                        if (!ReferenceEquals(block, buffer)) CryptographicOperations.ZeroMemory(buffer.AsSpan(0, read));
                    }
                    try { await api.UploadChunkAsync(volumeName, fileId, i, enc, lease, keyEpoch: keyEpoch); }
                    finally { CryptographicOperations.ZeroMemory(enc); }
                    progress?.Report((double)(i + 1) / chunkCount * 100);
                }
                if (requireUniqueName) await EnsureEndOfStreamAsync(input, buffer, ct);
                long? revision = requireUniqueName || api.IsGroupTransportVolume(volumeName)
                    ? await CheckUploadDestinationAsync(volumeName, fileName, null, v2, parentDirectoryId, ct)
                    : null;
                ct.ThrowIfCancellationRequested();
                finalizeStarted = true;
                await api.FinalizeNewFileAsync(volumeName, fileId, encryptedLength, lease, chunkCount, revision,
                    expectedAuthorityEpoch: uploadAuthorityEpoch);
                return (fileId, chunkCount);
            }
            catch (Exception ex)
            {
                if (!finalizeStarted || ex is HttpRequestException { StatusCode: System.Net.HttpStatusCode.Conflict })
                    await CleanupFailedUploadAsync(api, volumeName, fileId, lease);
                throw;
            }
            finally
            {
                try { await api.ReleaseWriteLeaseAsync(volumeName, fileId, lease); } catch { /* ベストエフォート */ }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(fileKey);
        }
    }

    /// <summary>暗号化長から平文長を計算する (chunk 0 の salt 分 + チャンクごとの GCM tag 分を除く)。</summary>
    public static long ComputePlainLength(E2eeFileEntry entry) =>
        entry.EncryptedLength - E2eeCrypto.SaltSize - (long)E2eeCrypto.ChunkOverhead * entry.ChunkCount;

    /// <summary>
    /// 表示名を復号する。鍵は v1 では masterKey、v2 では GroupKey を渡す。
    /// 復号できない (他ユーザーの鍵で暗号化された等) 場合は null。
    /// </summary>
    public static string? TryDecryptName(string encryptedName, byte[] key)
    {
        try
        {
            return E2eeCrypto.DecryptFilename(encryptedName, key);
        }
        catch (System.Security.Cryptography.CryptographicException)
        {
            return null;
        }
    }

    private static async Task EnsureEndOfStreamAsync(Stream input, byte[] buffer, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        try
        {
            if (await ReadUploadSourceAsync(input, buffer.AsMemory(0, 1), ct) != 0)
                throw new InvalidDataException("アップロード元のファイルが申告サイズより大きくなっています。");
        }
        finally { buffer[0] = 0; }
        ct.ThrowIfCancellationRequested();
    }

    private async Task<long> CheckUploadDestinationAsync(string volumeName, string name, byte[]? masterKey,
        E2eeV2VolumeState? state, string? parentDirectoryId, CancellationToken ct)
    {
        E2eeListEntriesResponse catalog;
        try { catalog = await api.ListEntriesAsync(volumeName, ct); }
        catch (HttpRequestException ex) when (ex.StatusCode == System.Net.HttpStatusCode.NotFound)
        {
            throw new InvalidOperationException("このサーバーでは上書きしないアップロードを利用できません。", ex);
        }
        if (parentDirectoryId is not null && !catalog.Directories.Any(d => d.DirectoryId == parentDirectoryId))
            throw new IOException("アップロード先のフォルダが見つかりません。");
        void Check(string encrypted, int epoch)
        {
            ct.ThrowIfCancellationRequested();
            if (epoch == 0 && masterKey is null && e2eeSession.HasKey(volumeName))
                masterKey = e2eeSession.GetMasterKey(volumeName);
            string? plain = masterKey is null || epoch != 0 ? null : TryDecryptName(encrypted, masterKey);
            if (state is not null && plain is null)
            {
                if (state.HasEpoch(epoch)) plain = TryDecryptName(encrypted, state.GetGroupKey(epoch));
                if (plain is null)
                    foreach (int other in state.Epochs)
                        if (other != epoch && (plain = TryDecryptName(encrypted, state.GetGroupKey(other))) is not null) break;
            }
            if (plain is null) throw new InvalidDataException("暗号化された名前を確認できません。");
            if (StringComparer.OrdinalIgnoreCase.Equals(plain, name))
                throw new IOException("同名のファイルまたはフォルダが既に存在します。");
        }
        foreach (var file in catalog.Files)
            if (file.ParentDirectoryId == parentDirectoryId) Check(file.EncryptedName, file.KeyEpoch);
        foreach (var directory in catalog.Directories)
            if (directory.ParentDirectoryId == parentDirectoryId) Check(directory.EncryptedName, 0);
        return catalog.Revision;
    }

    private static async Task CleanupFailedUploadAsync(CistaNasApiClient api, string volumeName, string fileId, string lease)
    {
        try { await api.AbortUploadAsync(volumeName, fileId, lease); }
        catch { /* 削除できなかった未確定ファイルは非公開のまま残る。 */ }
    }

    private static long ValidatePlainLength(E2eeFileEntry entry)
    {
        if (entry.ChunkCount is <= 0 or > 100000
            || entry.EncryptedLength < E2eeCrypto.SaltSize + (long)entry.ChunkCount * E2eeCrypto.ChunkOverhead)
            throw new InvalidDataException("ファイルのサイズまたはチャンク数が不正です。");
        return ComputePlainLength(entry);
    }

    private static void ValidatePlainChunkLength(byte[] plain, int index, long totalLength, int chunkSize)
    {
        try
        {
            int expected = checked((int)Math.Min(chunkSize, totalLength - (long)index * chunkSize));
            if (expected < 0 || plain.Length != expected)
                throw new InvalidDataException($"チャンク {index} の復号後サイズが不正です。");
        }
        catch
        {
            CryptographicOperations.ZeroMemory(plain);
            throw;
        }
    }

    private static async Task<long> WritePlainAsync(Stream output, byte[] plain, long remaining, CancellationToken ct)
    {
        try
        {
            ct.ThrowIfCancellationRequested();
            if (plain.LongLength > remaining) throw new InvalidDataException("復号後のサイズがファイル情報を超えています。");
            await output.WriteAsync(plain, ct);
            ct.ThrowIfCancellationRequested();
            return remaining - plain.Length;
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    private static async ValueTask<int> ReadUploadSourceAsync(Stream input, Memory<byte> buffer, CancellationToken ct)
    {
        try { return await input.ReadAsync(buffer, ct); }
        catch (OperationCanceledException ex) when (!ct.IsCancellationRequested)
        {
            // A file provider can cancel its own read even though the upload is still active.
            throw new IOException("ファイルの読み取りが提供元で取り消されたため、アップロードできませんでした。", ex);
        }
    }

    private static async Task<int> ReadBlockAsync(Stream input, Memory<byte> buffer, CancellationToken ct)
    {
        int total = 0;
        while (total < buffer.Length)
        {
            int read = await ReadUploadSourceAsync(input, buffer[total..], ct);
            if (read == 0) break;
            total += read;
        }
        return total;
    }
}
