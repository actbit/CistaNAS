using System.Text.Json;
using System.Security.Cryptography;
using System.Text;
using CistaNAS.Shared.Crypto.V3;
using CistaNAS.Shared.Crypto.V4;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Models;
using CistaNAS.Web.Services;
using CistaNAS.Web.Volume;
using Microsoft.Extensions.Options;

namespace CistaNAS.Web.Storage;

/// <summary>
/// カタログから参照されないチャンクを、保留期間と再参照確認付きで回収する。
/// カタログ・ジャーナル・候補台帳の読み取りに失敗した場合は削除を行わない。
/// </summary>
public sealed class ChunkGarbageCollector
{
    private const string CandidateFileName = "chunk-gc-candidates.json";
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private readonly VolumeService _volumeService;
    private readonly JournalService _journalService;
    private readonly IStorageProvider _storage;
    private readonly IChunkStore _chunkStore;
    private readonly TimeSpan _holdPeriod;
    private readonly string? _dbRehearsalVolume;
    private readonly E2eeCatalogDbRouter? _dbCatalog;

    public ChunkGarbageCollector(
        VolumeService volumeService,
        JournalService journalService,
        IStorageProvider storage,
        IChunkStore chunkStore,
        IOptions<CistaNasOptions> options, E2eeCatalogDbRouter? dbCatalog = null)
    {
        _volumeService = volumeService;
        _journalService = journalService;
        _storage = storage;
        _chunkStore = chunkStore;
        _holdPeriod = TimeSpan.FromHours(options.Value.Volume.ChunkGcHoldHours);
        _dbRehearsalVolume = options.Value.Database.E2eeRehearsalVolume;
        _dbCatalog = dbCatalog;
    }

    public async Task<ChunkGcReport> CollectAsync(
        string volumeName, bool dryRun = true, CancellationToken ct = default)
    {
        if (!dryRun && (_dbCatalog?.Targets(volumeName) == true
            || string.Equals(_dbRehearsalVolume, volumeName, StringComparison.Ordinal)))
            throw new FileServiceException("Chunk collection is unavailable during E2EE DB rehearsal.");
        if (IsV3VolumeName(volumeName))
            return await CollectV3Async(volumeName, dryRun, ct);
        if (IsV4VolumeName(volumeName))
            return await CollectV4Async(volumeName, dryRun, ct);

        // GCはカタログ・ジャーナル・チャンクストアだけを扱うため、
        // パスワードを要求するサーバー暗号化Volumeも、マウントせずに安全に実行できる。
        // ヘッダは保存先から取得し、存在しない／壊れている場合は削除を行わない。
        var header = await _volumeService.GetStoredHeaderAsync(volumeName, ct);
        if (!string.Equals(header.StorageMode, "chunk", StringComparison.Ordinal))
            throw new FileServiceException("ローカルストレージのボリュームは孤児チャンクGCの対象外です。");

        string catalogLockName = header.IsE2ee ? "catalog-e2ee" : "catalog";
        using var catalogLock = await _storage.AcquireLockAsync(
            $"{catalogLockName}/{Uri.EscapeDataString(volumeName)}", ct);

        // GC中に未完了のアップロードが存在する場合は、候補の確定・削除を行わない。
        if (await _journalService.HasPendingAsync(volumeName, ct))
            throw new FileServiceException("未完了のジャーナルがあるため、孤児チャンクGCを中止しました。");

        HashSet<string> referenced = await LoadReferencedObjectsAsync(volumeName, header, ct);
        var objectIds = await ListObjectIdsAsync(volumeName, ct);
        var now = DateTimeOffset.UtcNow;
        var ledger = await LoadLedgerAsync(volumeName, ct);

        foreach (string objectId in objectIds)
        {
            if (referenced.Contains(objectId))
                ledger.Remove(objectId);
            else
                ledger.TryAdd(objectId, now);
        }
        foreach (string objectId in ledger.Keys.Where(id => !objectIds.Contains(id, StringComparer.Ordinal)).ToList())
            ledger.Remove(objectId);

        var allCandidates = ledger
            .Where(pair => !referenced.Contains(pair.Key))
            .Select(pair => pair.Key)
            .OrderBy(id => id, StringComparer.Ordinal)
            .ToList();
        var candidates = allCandidates
            .Where(id => now - ledger[id] >= _holdPeriod)
            .ToList();

        if (dryRun)
            return new ChunkGcReport(true, allCandidates.Count, 0, allCandidates, []);

        // 候補確定直前にジャーナルを再確認する。アップロードがGCの最初の
        // チェック後に開始した場合でも、未完了操作の物理チャンクを保持する。
        if (await _journalService.HasPendingAsync(volumeName, ct))
            throw new FileServiceException("GC実行中に未完了のジャーナルが作成されたため、削除を中止しました。");

        // 同じ分散ロックを保持したままカタログを再読込し、公開直後の参照を保護する。
        referenced = await LoadReferencedObjectsAsync(volumeName, header, ct);
        var failed = new List<string>();
        int deleted = 0;
        foreach (string objectId in candidates)
        {
            if (referenced.Contains(objectId))
            {
                ledger.Remove(objectId);
                continue;
            }

            try
            {
                await DeleteWithRetryAsync(volumeName, objectId, ct);
                ledger.Remove(objectId);
                deleted++;
            }
            catch (OperationCanceledException) { throw; }
            catch
            {
                failed.Add(objectId);
            }
        }

        await SaveLedgerAsync(volumeName, ledger, ct);
        return new ChunkGcReport(false, candidates.Count, deleted, candidates, failed);
    }

    private async Task<ChunkGcReport> CollectV3Async(
        string volumeName, bool dryRun, CancellationToken ct)
    {
        string hash = volumeName[3..];
        if (hash.Length != 64 || hash.Any(ch => !Uri.IsHexDigit(ch)))
            throw new FileServiceException("v3 ボリューム名が不正です。");

        byte[] data = await _storage.ReadAsync($"v3/volumes/{hash}.json", ct)
            ?? throw new FileServiceException("v3 ボリューム暗号レコードが見つかりません。");
        var volume = JsonSerializer.Deserialize<V3VolumeCryptoRecord>(data, JsonOptions)
            ?? throw new InvalidDataException("v3 ボリューム暗号レコードが不正です。");
        string expectedHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(volume.VolumeId)));
        if (volume.CryptoFormatVersion != V3Constants.CryptoFormatVersion
            || !string.Equals(expectedHash, hash, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("v3 ボリューム識別子と保存先が一致しません。");

        // UploadInnerChunkAsync と同じロックを保持し、マニフェスト更新中の
        // 新規オブジェクトを孤児として確定しないようにする。
        using var volumeLock = await _storage.AcquireLockAsync(
            $"v3/mutations/volume/{hash}", ct);
        HashSet<string> referenced = await LoadReferencedV3ObjectsAsync(hash, volume.VolumeId, ct);
        var objectIds = await ListObjectIdsAsync(volumeName, ct);
        var now = DateTimeOffset.UtcNow;
        const string ledgerName = "v3-chunk-gc-candidates.json";
        var ledger = await LoadLedgerAsync(volumeName, ledgerName, ct);

        foreach (string objectId in objectIds)
        {
            if (referenced.Contains(objectId))
                ledger.Remove(objectId);
            else
                ledger.TryAdd(objectId, now);
        }
        foreach (string objectId in ledger.Keys
            .Where(id => !objectIds.Contains(id, StringComparer.Ordinal)).ToList())
            ledger.Remove(objectId);

        var allCandidates = ledger
            .Where(pair => !referenced.Contains(pair.Key))
            .Select(pair => pair.Key)
            .OrderBy(id => id, StringComparer.Ordinal)
            .ToList();
        var candidates = allCandidates
            .Where(id => now - ledger[id] >= _holdPeriod)
            .ToList();
        if (dryRun)
            return new ChunkGcReport(true, allCandidates.Count, 0, allCandidates, []);

        referenced = await LoadReferencedV3ObjectsAsync(hash, volume.VolumeId, ct);
        var failed = new List<string>();
        int deleted = 0;
        foreach (string objectId in candidates)
        {
            if (referenced.Contains(objectId))
            {
                ledger.Remove(objectId);
                continue;
            }
            try
            {
                await DeleteWithRetryAsync(volumeName, objectId, ct);
                ledger.Remove(objectId);
                deleted++;
            }
            catch (OperationCanceledException) { throw; }
            catch { failed.Add(objectId); }
        }

        await SaveLedgerAsync(volumeName, ledger, ledgerName, ct);
        return new ChunkGcReport(false, candidates.Count, deleted, candidates, failed);
    }

    private async Task<ChunkGcReport> CollectV4Async(
        string volumeName, bool dryRun, CancellationToken ct)
    {
        string hash = volumeName[3..];
        if (hash.Length != 64 || hash.Any(ch => !Uri.IsHexDigit(ch)))
            throw new FileServiceException("v4 ボリューム名が不正です。");

        byte[] data = await _storage.ReadAsync($"v4/volumes/{hash}.json", ct)
            ?? throw new FileServiceException("v4 ボリューム暗号レコードが見つかりません。");
        var volume = JsonSerializer.Deserialize<V4VolumeCryptoRecord>(data, JsonOptions)
            ?? throw new InvalidDataException("v4 ボリューム暗号レコードが不正です。");
        string expectedHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(volume.VolumeId)));
        if (volume.CryptoFormatVersion != V4Constants.CryptoFormatVersion
            || !string.Equals(expectedHash, hash, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("v4 ボリューム識別子と保存先が一致しません。");

        using var volumeLock = await _storage.AcquireLockAsync(
            $"v4/mutations/volume/{hash}", ct);
        HashSet<string> referenced = await LoadReferencedV4ObjectsAsync(hash, volume.VolumeId, ct);
        var objectIds = await ListObjectIdsAsync(volumeName, ct);
        var now = DateTimeOffset.UtcNow;
        const string ledgerName = "v4-chunk-gc-candidates.json";
        var ledger = await LoadLedgerAsync(volumeName, ledgerName, ct);

        foreach (string objectId in objectIds)
        {
            if (referenced.Contains(objectId))
                ledger.Remove(objectId);
            else
                ledger.TryAdd(objectId, now);
        }
        foreach (string objectId in ledger.Keys
            .Where(id => !objectIds.Contains(id, StringComparer.Ordinal)).ToList())
            ledger.Remove(objectId);

        var allCandidates = ledger
            .Where(pair => !referenced.Contains(pair.Key))
            .Select(pair => pair.Key)
            .OrderBy(id => id, StringComparer.Ordinal)
            .ToList();
        var candidates = allCandidates
            .Where(id => now - ledger[id] >= _holdPeriod)
            .ToList();
        if (dryRun)
            return new ChunkGcReport(true, allCandidates.Count, 0, allCandidates, []);

        referenced = await LoadReferencedV4ObjectsAsync(hash, volume.VolumeId, ct);
        var failed = new List<string>();
        int deleted = 0;
        foreach (string objectId in candidates)
        {
            if (referenced.Contains(objectId))
            {
                ledger.Remove(objectId);
                continue;
            }
            try
            {
                await DeleteWithRetryAsync(volumeName, objectId, ct);
                ledger.Remove(objectId);
                deleted++;
            }
            catch (OperationCanceledException) { throw; }
            catch { failed.Add(objectId); }
        }

        await SaveLedgerAsync(volumeName, ledger, ledgerName, ct);
        return new ChunkGcReport(false, candidates.Count, deleted, candidates, failed);
    }

    private static bool IsV3VolumeName(string volumeName)
        => volumeName.Length == 67
            && volumeName.StartsWith("v3-", StringComparison.Ordinal)
            && volumeName[3..].All(Uri.IsHexDigit);

    private static bool IsV4VolumeName(string volumeName)
        => volumeName.Length == 67
            && volumeName.StartsWith("v4-", StringComparison.Ordinal)
            && volumeName[3..].All(Uri.IsHexDigit);

    private async Task<HashSet<string>> LoadReferencedV3ObjectsAsync(
        string volumeHash, string volumeId, CancellationToken ct)
    {
        var result = new HashSet<string>(StringComparer.Ordinal);
        foreach (string path in await _storage.ListAsync($"v3/files/{volumeHash}/", ct))
        {
            if (!path.EndsWith(".json", StringComparison.Ordinal)) continue;
            byte[] data = await _storage.ReadAsync(path, ct)
                ?? throw new InvalidDataException("v3 ファイル暗号レコードが読み込めません。");
            var file = JsonSerializer.Deserialize<V3FileCryptoRecord>(data, JsonOptions)
                ?? throw new InvalidDataException("v3 ファイル暗号レコードが不正です。");
            if (file.CryptoFormatVersion != V3Constants.CryptoFormatVersion
                || !string.Equals(file.VolumeId, volumeId, StringComparison.Ordinal)
                || file.ChunkManifest is null)
                throw new InvalidDataException("v3 ファイル暗号レコードのボリューム識別子が一致しません。");
            foreach (V3ChunkManifestEntry entry in file.ChunkManifest.Values)
            {
                if (string.IsNullOrWhiteSpace(entry.StorageObjectId))
                    throw new InvalidDataException("v3 ファイルマニフェストに空のストレージオブジェクトがあります。");
                result.Add(entry.StorageObjectId);
            }
        }
        return result;
    }

    private async Task<HashSet<string>> LoadReferencedV4ObjectsAsync(
        string volumeHash, string volumeId, CancellationToken ct)
    {
        var result = new HashSet<string>(StringComparer.Ordinal);
        foreach (string path in await _storage.ListAsync($"v4/files/{volumeHash}/", ct))
        {
            if (!path.EndsWith(".json", StringComparison.Ordinal)) continue;
            byte[] data = await _storage.ReadAsync(path, ct)
                ?? throw new InvalidDataException("v4 ファイル暗号レコードが読み込めません。");
            var file = JsonSerializer.Deserialize<V4FileCryptoRecord>(data, JsonOptions)
                ?? throw new InvalidDataException("v4 ファイル暗号レコードが不正です。");
            if (file.CryptoFormatVersion != V4Constants.CryptoFormatVersion
                || !string.Equals(file.VolumeId, volumeId, StringComparison.Ordinal)
                || file.ChunkManifest is null)
                throw new InvalidDataException("v4 ファイル暗号レコードのボリューム識別子が一致しません。");
            foreach (V4ChunkManifestEntry entry in file.ChunkManifest.Values)
            {
                if (string.IsNullOrWhiteSpace(entry.StorageObjectId))
                    throw new InvalidDataException("v4 ファイルマニフェストに空のストレージオブジェクトがあります。");
                result.Add(entry.StorageObjectId);
            }
        }
        return result;
    }

    private async Task DeleteWithRetryAsync(string volumeName, string objectId, CancellationToken ct)
    {
        Exception? last = null;
        for (int attempt = 0; attempt < 3; attempt++)
        {
            try
            {
                await _chunkStore.DeleteChunksAsync(volumeName, objectId, ct);
                return;
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex)
            {
                last = ex;
                if (attempt < 2)
                    await Task.Delay(TimeSpan.FromMilliseconds(100 * (attempt + 1)), ct);
            }
        }
        throw new IOException($"孤児チャンク '{objectId}' の削除に失敗しました。", last);
    }

    private async Task<HashSet<string>> LoadReferencedObjectsAsync(
        string volumeName, VolumeHeader header, CancellationToken ct)
    {
        var result = new HashSet<string>(StringComparer.Ordinal);
        if (header.IsE2ee)
        {
            E2eeCatalog? dbCatalog = _dbCatalog is null ? null
                : await _dbCatalog.ReadDbGcCatalogUnderLockAsync(volumeName, header, ct);
            byte[]? data = await _storage.ReadAsync($"{volumeName}/catalog-e2ee.json", ct)
                ?? throw new InvalidDataException("E2EE カタログが見つからないため、GCを中止しました。");
            var catalog = JsonSerializer.Deserialize<E2eeCatalog>(data, JsonOptions)
                ?? throw new InvalidDataException("E2EE カタログが不正なため、GCを中止しました。");
            // Retain the rollback baseline as well as the active DB version.
            var referenced = E2eeReferencedObjects(catalog);
            if (dbCatalog is not null) referenced.UnionWith(E2eeReferencedObjects(dbCatalog));
            return referenced;
        }
        else
        {
            byte[]? data = await _storage.ReadAsync($"{volumeName}/catalog.json", ct)
                ?? throw new InvalidDataException("ファイルカタログが見つからないため、GCを中止しました。");
            var catalog = JsonSerializer.Deserialize<PlainCatalog>(data, JsonOptions)
                ?? throw new InvalidDataException("ファイルカタログが不正なため、GCを中止しました。");
            foreach (var entry in catalog.Files.Values)
            {
                if (entry.ChunkCount > 0)
                    result.Add(entry.ChunkObjectId ?? entry.Name);
            }
        }
        return result;
    }

    internal static HashSet<string> E2eeReferencedObjects(E2eeCatalog catalog)
    {
        var result = new HashSet<string>(StringComparer.Ordinal);
        foreach (var entry in catalog.Files.Values)
        {
            for (int i = 0; i < entry.ChunkCount; i++)
                result.Add(i < entry.ChunkObjectIds.Count && !string.IsNullOrWhiteSpace(entry.ChunkObjectIds[i])
                    ? entry.ChunkObjectIds[i] : entry.FileId);
            if (entry.PendingChunks is not null)
                foreach (var pending in entry.PendingChunks.Values)
                    result.Add(pending.ObjectId);
        }
        return result;
    }

    private async Task<HashSet<string>> ListObjectIdsAsync(string volumeName, CancellationToken ct)
    {
        string prefix = $"{volumeName}/chunks/";
        var result = new HashSet<string>(StringComparer.Ordinal);
        foreach (string key in await _storage.ListAsync(prefix, ct))
        {
            if (!key.StartsWith(prefix, StringComparison.Ordinal)) continue;
            string relative = key[prefix.Length..];
            int lastSlash = relative.LastIndexOf('/');
            if (lastSlash <= 0 || lastSlash == relative.Length - 1) continue;
            string index = relative[(lastSlash + 1)..];
            if (index.Length != 5 || !int.TryParse(index, out _)) continue;
            result.Add(relative[..lastSlash]);
        }
        return result;
    }

    private async Task<Dictionary<string, DateTimeOffset>> LoadLedgerAsync(
        string volumeName, CancellationToken ct)
        => await LoadLedgerAsync(volumeName, CandidateFileName, ct);

    private async Task<Dictionary<string, DateTimeOffset>> LoadLedgerAsync(
        string volumeName, string candidateFileName, CancellationToken ct)
    {
        byte[]? data = await _storage.ReadAsync($"{volumeName}/{candidateFileName}", ct);
        if (data is null) return new(StringComparer.Ordinal);
        return JsonSerializer.Deserialize<Dictionary<string, DateTimeOffset>>(data, JsonOptions)
            ?? throw new InvalidDataException("GC候補台帳が不正なため、GCを中止しました。");
    }

    private async Task SaveLedgerAsync(
        string volumeName, Dictionary<string, DateTimeOffset> ledger, CancellationToken ct)
        => await SaveLedgerAsync(volumeName, ledger, CandidateFileName, ct);

    private async Task SaveLedgerAsync(
        string volumeName, Dictionary<string, DateTimeOffset> ledger,
        string candidateFileName, CancellationToken ct)
    {
        using var ms = new MemoryStream();
        JsonSerializer.Serialize(ms, ledger, JsonOptions);
        ms.Position = 0;
        await _storage.WriteAtomicAsync($"{volumeName}/{candidateFileName}", ms, ct);
    }

    private sealed class PlainCatalog
    {
        public Dictionary<string, FileMetadata> Files { get; set; } = new(StringComparer.Ordinal);
    }
}
