using System.Text.Json;
using CistaNAS.Web.Volume;

namespace CistaNAS.Web.Storage;

/// <summary>IStorageProvider 経由で VolumeHeader を読み書きするヘルパー。</summary>
public sealed class VolumeMetadataStore(IStorageProvider storage)
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    /// <summary>基盤ストレージプロバイダへのアクセス（ロック解除等で使用）。</summary>
    public IStorageProvider Storage => storage;

    public async Task<VolumeHeader?> LoadAsync(string volumeName, CancellationToken ct = default)
    {
        byte[]? data = await storage.ReadAsync($"{volumeName}/{VolumeHeader.FileName}", ct);
        if (data is null) return null;
        return JsonSerializer.Deserialize<VolumeHeader>(data, JsonOptions);
    }

    public async Task SaveAsync(string volumeName, VolumeHeader header, CancellationToken ct = default)
    {
        // A RAM projection of canonical DB password wraps must never be
        // serialized into legacy volume.json by an unrelated metadata edit.
        if (header.ServerPasswordWrapAuthority is not null && header.UserKeys.Any(p => p.Value.WrapType != "ecdh"))
            throw new InvalidOperationException("Canonical password wraps cannot be written into volume.json.");
        using var ms = new MemoryStream();
        JsonSerializer.Serialize(ms, header, JsonOptions);
        ms.Position = 0;
        await storage.WriteAtomicAsync($"{volumeName}/{VolumeHeader.FileName}", ms, ct);
    }

    public async Task<bool> ExistsAsync(string volumeName, CancellationToken ct = default)
        => await storage.ExistsAsync($"{volumeName}/{VolumeHeader.FileName}", ct);

    public async Task<IReadOnlyList<string>> ListVolumeNamesAsync(CancellationToken ct = default)
    {
        var blobs = await storage.ListAsync(ct: ct);
        var volumes = new HashSet<string>(StringComparer.Ordinal);
        foreach (var blob in blobs)
        {
            int slash = blob.IndexOf('/');
            if (slash < 0) continue;
            string dir = blob[..slash];
            if (blob[slash..] == $"/{VolumeHeader.FileName}")
                volumes.Add(dir);
        }
        return volumes.ToList();
    }

    public async Task<IReadOnlyList<string>> ListV3VolumeNamesAsync(CancellationToken ct = default)
    {
        const string prefix = "v3/volumes/";
        var volumes = new HashSet<string>(StringComparer.Ordinal);
        foreach (string blob in await storage.ListAsync(prefix, ct))
        {
            if (!blob.StartsWith(prefix, StringComparison.Ordinal)
                || !blob.EndsWith(".json", StringComparison.Ordinal))
                continue;
            string hash = blob[prefix.Length..^5];
            if (hash.Length == 64 && hash.All(Uri.IsHexDigit))
                volumes.Add("v3-" + hash);
        }
        return volumes.OrderBy(name => name, StringComparer.Ordinal).ToArray();
    }

    public async Task<IReadOnlyList<string>> ListV4VolumeNamesAsync(CancellationToken ct = default)
    {
        const string prefix = "v4/volumes/";
        var volumes = new HashSet<string>(StringComparer.Ordinal);
        foreach (string blob in await storage.ListAsync(prefix, ct))
        {
            if (!blob.StartsWith(prefix, StringComparison.Ordinal)
                || !blob.EndsWith(".json", StringComparison.Ordinal))
                continue;
            string hash = blob[prefix.Length..^5];
            if (hash.Length == 64 && hash.All(Uri.IsHexDigit))
                volumes.Add("v4-" + hash);
        }
        return volumes.OrderBy(name => name, StringComparer.Ordinal).ToArray();
    }

    public async Task DeleteAsync(string volumeName, CancellationToken ct = default)
        => await storage.DeleteAsync($"{volumeName}/{VolumeHeader.FileName}", ct);

    /// <summary>ボリュームの全メタデータ（volume.json, catalog, journal 等）を削除。</summary>
    public async Task DeleteAllAsync(string volumeName, CancellationToken ct = default)
    {
        var blobs = await storage.ListAsync($"{volumeName}/", ct);
        // volume.json は最後に削除する。途中でストレージ障害が起きても
        // ヘッダが残っていれば所有者/管理者が再試行でき、データが消えたか
        // 分からない状態でアクセス不能な孤児ボリュームになるのを防げる。
        foreach (var blob in blobs
            .Where(blob => !string.Equals(blob, $"{volumeName}/{VolumeHeader.FileName}", StringComparison.Ordinal))
            .Append($"{volumeName}/{VolumeHeader.FileName}"))
            await storage.DeleteAsync(blob, ct);
    }
}
