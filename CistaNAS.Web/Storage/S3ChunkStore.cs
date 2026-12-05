using System.Globalization;

namespace CistaNAS.Web.Storage;

/// <summary>
/// IStorageProvider 経由でチャンクを保存する IChunkStore 実装。
/// キーパターン: {volumeName}/chunks/{objectId}/{chunkIndex:00000}
/// chunkIndex は5桁ゼロ埋めでソート順を保証。
/// </summary>
public sealed class S3ChunkStore : IChunkStore
{
    private readonly IStorageProvider _storage;

    public S3ChunkStore(IStorageProvider storage)
    {
        _storage = storage;
    }

    private static string ChunkKey(string volumeName, string objectId, int chunkIndex)
        => $"{volumeName}/chunks/{objectId}/{chunkIndex.ToString("D5", CultureInfo.InvariantCulture)}";

    public Task WriteChunkAsync(string volumeName, string objectId, int chunkIndex, Stream data, CancellationToken ct = default)
        // チャンクは現行オブジェクトを部分書き込みで上書きしない。
        // LocalStorage では一時ファイルからの置換、オブジェクトストレージでは単一 PUT を使い、
        // 書き込み途中のプロセス終了で既存チャンクが切断状態になることを防ぐ。
        => _storage.WriteAtomicAsync(ChunkKey(volumeName, objectId, chunkIndex), data, ct);

    public Task<byte[]?> ReadChunkAsync(string volumeName, string objectId, int chunkIndex, CancellationToken ct = default)
        => _storage.ReadAsync(ChunkKey(volumeName, objectId, chunkIndex), ct);

    /// <summary>
    /// 同期読み込み。S3 プロバイダでは HTTP ブロッキングとなるが、
    /// Dokan コールバック（専用スレッド）からの呼び出しのみを想定。
    /// メインコードパスでは常に ReadChunkAsync を使用すること。
    /// </summary>
    public byte[]? ReadChunk(string volumeName, string objectId, int chunkIndex)
        => ReadChunkAsync(volumeName, objectId, chunkIndex).GetAwaiter().GetResult();

    public async Task<IReadOnlyList<int>> ListChunksAsync(string volumeName, string objectId, CancellationToken ct = default)
    {
        string prefix = $"{volumeName}/chunks/{objectId}/";
        var keys = await _storage.ListAsync(prefix, ct);
        var indices = new List<int>(keys.Count);
        foreach (var key in keys)
        {
            // ReadChunk が実際に参照する直下のキーだけを数える。
            // 子オブジェクトや versions 配下のチャンクを本体の存在証拠にしない。
            if (!key.StartsWith(prefix, StringComparison.Ordinal)) continue;
            string idxStr = key[prefix.Length..];
            if (int.TryParse(idxStr, NumberStyles.None, CultureInfo.InvariantCulture, out int idx)
                && idxStr == idx.ToString("D5", CultureInfo.InvariantCulture))
                indices.Add(idx);
        }
        indices.Sort();
        return indices;
    }

    public Task DeleteChunksAsync(string volumeName, string objectId, CancellationToken ct = default)
        => DeleteByPrefixAsync($"{volumeName}/chunks/{objectId}/", ct);

    public Task DeleteVolumeChunksAsync(string volumeName, CancellationToken ct = default)
        => DeleteByPrefixAsync($"{volumeName}/chunks/", ct);

    private async Task DeleteByPrefixAsync(string prefix, CancellationToken ct)
    {
        var keys = await _storage.ListAsync(prefix, ct);
        List<Exception> failures = [];
        foreach (var key in keys)
        {
            ct.ThrowIfCancellationRequested();
            try { await _storage.DeleteAsync(key, ct); }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex) { failures.Add(ex); }
        }
        if (failures.Count > 0)
            throw new IOException("一部のチャンクを削除できませんでした。", new AggregateException(failures));
    }
}
