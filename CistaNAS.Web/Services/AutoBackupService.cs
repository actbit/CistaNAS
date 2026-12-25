using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using CistaNAS.Web.Storage;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace CistaNAS.Web.Services;

/// <summary>
/// IStorageProvider の内容を世代管理付きのローカルスナップショットへ保存する。
///
/// バックアップ先は CistaNas:Backup:DestinationPath で指定する。相対パスは
/// DataRoot 基準で解決されるが、実運用では別ディスクまたは別マウントを指定する。
/// スナップショットは一時ディレクトリへ書き込んでから rename するため、途中の
/// バックアップを完成品として扱わない。
/// </summary>
public sealed class AutoBackupService : BackgroundService
{
    private const int ManifestVersion = 1;
    private const string BackupLockName = ".backup";
    private const string TemporaryPrefix = ".in-progress-";
    private const string V8PairRequiredMessage =
        "V8のボリュームデータには停止状態で検証したDB・オブジェクトのペアが必要です。通常バックアップは未完了です。";
    private sealed class V8PairRequiredException : InvalidOperationException
    {
        internal V8PairRequiredException() : base(V8PairRequiredMessage) { }
    }
    private const string CanonicalWrapPairRequiredMessage =
        "サーバー暗号化の鍵管理には停止状態で検証したDB・ボリュームのペアが必要です。通常バックアップは未完了です。";
    private sealed class CanonicalWrapPairRequiredException : InvalidOperationException
    {
        internal CanonicalWrapPairRequiredException() : base(CanonicalWrapPairRequiredMessage) { }
    }
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private readonly IStorageProvider _storage;
    private readonly VolumeService? _volumeService;
    private readonly CistaNasOptions _options;
    private readonly CloudSqliteSync? _cloudSqliteSync;
    private readonly ILogger<AutoBackupService> _logger;
    private readonly SemaphoreSlim _runGate = new(1, 1);
    private readonly object _statusLock = new();
    private readonly string _dataRoot;
    private readonly string _volumeDataRoot;
    private readonly string? _destination;
    private readonly string _statusPath;
    private readonly string? _excludedSourcePrefix;
    private readonly string? _volumeDataSourcePrefix;
    private readonly TimeSpan _interval;
    private readonly E2eeCatalogDbRouter? _dbCatalog;
    private readonly IServiceScopeFactory? _scopeFactory;

    private DateTimeOffset? _lastAttemptAt;
    private DateTimeOffset? _lastSuccessfulBackupAt;
    private DateTimeOffset? _lastFailureAt;
    private string? _lastError;
    private int _consecutiveFailures;
    private int? _lastObjectCount;
    private long? _lastBytes;
    private bool _lastDatabaseIncluded;
    private bool _isRunning;

    public AutoBackupService(
        IStorageProvider storage,
        IOptions<CistaNasOptions> options,
        IServiceProvider services,
        ILogger<AutoBackupService> logger)
    {
        _storage = storage;
        _options = options.Value;
        _cloudSqliteSync = services.GetService(typeof(CloudSqliteSync)) as CloudSqliteSync;
        _volumeService = services.GetService(typeof(VolumeService)) as VolumeService;
        _dbCatalog = services.GetService(typeof(E2eeCatalogDbRouter)) as E2eeCatalogDbRouter;
        _scopeFactory = services.GetService<IServiceScopeFactory>();
        _logger = logger;

        _dataRoot = Path.GetFullPath(_options.DataRoot);
        _volumeDataRoot = Path.GetFullPath(
            _options.Storage.VolumeDataPath ?? _options.DataRoot);
        _destination = ResolveDestination(_options.Backup.DestinationPath, _dataRoot);
        if (_destination is not null && PathsEqual(_dataRoot, _destination))
            throw new InvalidOperationException("バックアップ先は DataRoot 自体ではなく、その外部またはサブディレクトリを指定してください。");
        _statusPath = Path.Combine(_dataRoot, ".cistanas-backup-status.json");
        _interval = TimeSpan.FromHours(Math.Max(1, _options.Backup.IntervalHours));
        _excludedSourcePrefix = GetExcludedSourcePrefix(_dataRoot, _destination);
        _volumeDataSourcePrefix = string.Equals(_options.Storage.Provider, "local", StringComparison.OrdinalIgnoreCase)
            ? GetSourcePrefixAllowRoot(_dataRoot, _volumeDataRoot)
            : null;
        LoadStatus();
    }

    /// <summary>自動バックアップが設定上有効か。</summary>
    public bool IsEnabled => !E2eeCatalogDbRouter.Configured(_options.Database)
        && _options.Backup.Enabled && _destination is not null;

    /// <summary>管理画面/API向けの現在状態。</summary>
    public AutoBackupStatus GetStatus()
    {
        lock (_statusLock)
        {
            return new AutoBackupStatus(
                IsEnabled,
                _destination,
                _options.Backup.IntervalHours,
                _options.Backup.RetentionCount,
                _lastAttemptAt,
                _lastSuccessfulBackupAt,
                _lastFailureAt,
                _lastError,
                _consecutiveFailures,
                _isRunning,
                _lastObjectCount,
                _lastBytes,
                _lastDatabaseIncluded,
                GetSnapshotCount());
        }
    }

    /// <summary>設定されたバックアップを1回実行する。テスト・管理用。</summary>
    public async Task<AutoBackupStatus> RunOnceAsync(CancellationToken ct = default)
    {
        if (!IsEnabled)
            throw new InvalidOperationException(
                "自動バックアップは無効です。CistaNas:Backup:Enabled と DestinationPath を設定してください。");

        await _runGate.WaitAsync(ct);
        SetRunning(true);
        try
        {
            SetAttempt(DateTimeOffset.UtcNow);
            try
            {
                BackupResult result = await CreateSnapshotAsync(ct);
                SetSuccess(DateTimeOffset.UtcNow, result);
                return GetStatus();
            }
            catch (Exception error)
            {
                SetFailure(DateTimeOffset.UtcNow, error switch
                {
                    V8PairRequiredException => V8PairRequiredMessage,
                    CanonicalWrapPairRequiredException => CanonicalWrapPairRequiredMessage,
                    _ => null
                });
                throw;
            }
        }
        finally
        {
            SetRunning(false);
            _runGate.Release();
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!IsEnabled)
        {
            try { await Task.Delay(Timeout.InfiniteTimeSpan, stoppingToken); }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { }
            return;
        }

        try
        {
            // DB 初期化・マイグレーションと起動時の復旧処理が完了してから初回取得する。
            await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);
            await RunScheduledBackupAsync(stoppingToken);

            using var timer = new PeriodicTimer(_interval);
            while (await timer.WaitForNextTickAsync(stoppingToken))
                await RunScheduledBackupAsync(stoppingToken);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // 正常停止。
        }
    }

    private async Task RunScheduledBackupAsync(CancellationToken ct)
    {
        try
        {
            await RunOnceAsync(ct);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "自動バックアップに失敗しました。次回周期で再試行します。");
        }
    }

    private async Task<BackupResult> CreateSnapshotAsync(CancellationToken ct)
    {
        string destination = _destination
            ?? throw new InvalidOperationException("バックアップ先が設定されていません。");

        Directory.CreateDirectory(destination);
        string staging = Path.Combine(destination, TemporaryPrefix + Guid.NewGuid().ToString("N"));
        string finalName = DateTimeOffset.UtcNow.ToString("yyyyMMdd'T'HHmmss'Z'",
            System.Globalization.CultureInfo.InvariantCulture) + "-" + Guid.NewGuid().ToString("N");
        string finalPath = Path.Combine(destination, finalName);
        var entries = new List<BackupFileEntry>();
        int objectCount = 0;
        long totalBytes = 0;
        bool databaseIncluded = false;

        try
        {
            Directory.CreateDirectory(Path.Combine(staging, "objects"));
            Directory.CreateDirectory(Path.Combine(staging, "database"));

            // Cloud SQLite はローカルの dirty DB を先に cloud object へ反映してから
            // 一覧を取得する。反映できない場合はバックアップ全体を失敗扱いにする。
            string? cloudDatabaseBlob = _cloudSqliteSync is null
                ? null : NormalizeBlobPath(_cloudSqliteSync.DatabaseBlobKey);
            if (_cloudSqliteSync is not null && _options.Backup.IncludeDatabase)
                await _cloudSqliteSync.UploadIfDirtyAsync(ct);

            // ローカル volume.dat をコピーする間は、VolumeService のI/O追跡を使って
            // 書き込み途中のファイルを読み取らない。チャンクストレージでも同じ
            // 排他を使うため、手動バックアップとの実行順序が一定になる。
            using var volumeBackupLock = _volumeService is null
                ? null
                : await _volumeService.AcquireBackupLockAsync(ct);
            using var backupLock = await _storage.AcquireLockAsync(BackupLockName, ct);
            IReadOnlyList<string> blobs = await _storage.ListAsync(ct: ct);
            // Ordinary snapshots have no V8 paired-recovery receipt. Refuse
            // to publish or prune when either reference authority or ciphertext
            // exists, even for IncludeDatabase=false or an orphan/pending save.
            await RequireNoUnpairedV8Async(blobs, ct);
            await RequireNoUnpairedServerVolumeWrapsAsync(ct);
            if (blobs.Any(path => NormalizeBlobPath(path).EndsWith("/" + E2eeCatalogDbCutover.MarkerName,
                    StringComparison.Ordinal)))
                throw new InvalidOperationException("A DB E2EE catalog requires a verified database/object backup pair.");
            if (_dbCatalog is not null) await _dbCatalog.RequireLegacyBackupAsync(ct);
            string? localDatabasePath = GetLocalDatabasePath();
            string? localDatabaseRelativePath = GetLocalDatabaseRelativePath();

            foreach (string blob in blobs.OrderBy(path => path, StringComparer.Ordinal))
            {
                ct.ThrowIfCancellationRequested();
                string normalized = NormalizeBlobPath(blob);
                bool isCloudDatabase = string.Equals(normalized, cloudDatabaseBlob, StringComparison.Ordinal);
                if ((isCloudDatabase && !_options.Backup.IncludeDatabase)
                    || ShouldSkipBlob(normalized, localDatabaseRelativePath))
                    continue;

                string storedPath = Path.Combine("objects", normalized.Replace('/', Path.DirectorySeparatorChar));
                string absolute = ResolveUnderRoot(staging, storedPath);
                var (length, hash) = await WriteSnapshotFileAsync(absolute, async (destination, token) =>
                {
                    if (!await _storage.CopyToAsync(normalized, destination, token))
                        throw new IOException($"バックアップ中に保存オブジェクトが見つかりません: {normalized}");
                }, ct);
                entries.Add(new BackupFileEntry("storage", normalized, storedPath.Replace('\\', '/'), length, hash));
                objectCount++;
                totalBytes = checked(totalBytes + length);
                databaseIncluded |= isCloudDatabase;
            }

            IReadOnlyList<BackupFileEntry> volumeDataEntries =
                await CreateVolumeDataSnapshotsAsync(staging, ct);
            entries.AddRange(volumeDataEntries);
            objectCount += volumeDataEntries.Count;
            totalBytes = checked(totalBytes + volumeDataEntries.Sum(entry => entry.Length));

            if (localDatabasePath is not null && _options.Backup.IncludeDatabase)
            {
                BackupFileEntry? dbEntry = await CreateLocalDatabaseSnapshotAsync(
                    staging,
                    localDatabasePath,
                    localDatabaseRelativePath ?? Path.GetFileName(localDatabasePath),
                    ct);
                if (dbEntry is not null)
                {
                    entries.Add(dbEntry);
                    databaseIncluded = true;
                    totalBytes = checked(totalBytes + dbEntry.Length);
                }
            }
            else if (cloudDatabaseBlob is not null && _options.Backup.IncludeDatabase && !databaseIncluded)
            {
                _logger.LogWarning("クラウド SQLite の DB オブジェクトがスナップショットに含まれませんでした。");
            }
            else if (_options.Backup.IncludeDatabase
                && string.Equals(_options.Database.Provider, "postgresql", StringComparison.OrdinalIgnoreCase))
            {
                // PostgreSQL はアプリから pg_dump を実行せず、ボリュームのバックアップ
                // と外部DBバックアップを混同しないよう manifest/status で明示する。
                _logger.LogWarning(
                    "自動バックアップには PostgreSQL のデータベースが含まれません。pg_dump 等を別途設定してください。");
            }

            if (_options.Backup.VerifyAfterWrite)
                await VerifyFilesAsync(staging, entries, ct);

            var manifest = new BackupManifest(
                ManifestVersion,
                DateTimeOffset.UtcNow,
                _storage.RecoveryIdentity,
                _options.Database.Provider,
                databaseIncluded,
                objectCount,
                totalBytes,
                entries);
            await WriteManifestAsync(Path.Combine(staging, "manifest.json"), manifest, ct);

            ct.ThrowIfCancellationRequested();
            Directory.Move(staging, finalPath);
            await PruneSnapshotsAsync(destination, manifest.StorageIdentity, ct);

            return new BackupResult(objectCount, totalBytes, databaseIncluded, finalName);
        }
        finally
        {
            if (Directory.Exists(staging))
            {
                try { Directory.Delete(staging, recursive: true); }
                catch (Exception ex) { _logger.LogWarning(ex, "失敗した自動バックアップの一時領域を削除できません。"); }
            }
        }
    }

    private async Task RequireNoUnpairedV8Async(IReadOnlyList<string> blobs, CancellationToken ct)
    {
        foreach (string raw in blobs)
        {
            string key = NormalizeBlobPath(raw);
            if (key == "v8/objects" || key.StartsWith("v8/objects/", StringComparison.Ordinal)
                || key == "v8/sequential-objects" || key.StartsWith("v8/sequential-objects/", StringComparison.Ordinal)
                || key == "v8/delta-objects" || key.StartsWith("v8/delta-objects/", StringComparison.Ordinal))
                throw new V8PairRequiredException();
        }
        // Normal startup registers a scoped AppDbContext. Some storage-only
        // callers have no DB; their object-prefix guard still applies.
        // Check all authorities (even empty or retired) rather than infer
        // safety from a provider listing or the enrollment/consent flags.
        if (_scopeFactory is null) return;
        await using var scope = _scopeFactory.CreateAsyncScope();
        var db = scope.ServiceProvider.GetService<AppDbContext>();
        if (db is not null && await db.V8VolumeAuthorities.AsNoTracking().AnyAsync(ct))
            throw new V8PairRequiredException();
        // This is a fail-closed ordinary-backup guard, NOT a live writer fence.
        // A future V8 backup must establish independent paired verification and
        // all-writer quiescence instead of relying on this point-in-time check.
    }

    // The ordinary backup does not prove a matching canonical wrap DB/storage cut.
    // Even an orphan record or a marker with no corresponding object must block it.
    private async Task RequireNoUnpairedServerVolumeWrapsAsync(CancellationToken ct)
    {
        if (await ServerVolumeCanonicalRuntimeAdmission.ReadAsync(_storage, ct) is not null)
            throw new CanonicalWrapPairRequiredException();
        if (_scopeFactory is null) return;
        await using var scope = _scopeFactory.CreateAsyncScope();
        var db = scope.ServiceProvider.GetService<AppDbContext>();
        if (db is not null && (await db.Set<ServerVolumePasswordWrapImportMarker>().AsNoTracking().AnyAsync(ct)
            || await db.Set<ServerVolumePasswordWrapRecord>().AsNoTracking().AnyAsync(ct)
            || await db.Set<ServerVolumeCanonicalDeploymentRecord>().AsNoTracking().AnyAsync(ct)))
            throw new CanonicalWrapPairRequiredException();
    }

    private async Task<BackupFileEntry?> CreateLocalDatabaseSnapshotAsync(
        string staging, string source, string sourceLabel, CancellationToken ct)
    {
        if (!File.Exists(source))
            return null;

        const string storedPath = "database/database.sqlite";
        string destination = ResolveUnderRoot(staging, storedPath);
        Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
        string temporary = destination + ".tmp-" + Guid.NewGuid().ToString("N");
        try
        {
            await Task.Run(() => CreateSqliteSnapshot(source, temporary, ct), ct);
            var (length, hash) = await CopySnapshotFileAsync(temporary, destination, ct);
            return new BackupFileEntry("database", sourceLabel, storedPath, length, hash);
        }
        finally
        {
            try { File.Delete(temporary); } catch { /* best effort */ }
        }
    }

    private async Task<IReadOnlyList<BackupFileEntry>> CreateVolumeDataSnapshotsAsync(
        string staging, CancellationToken ct)
    {
        if (!Directory.Exists(_volumeDataRoot))
            return [];

        var entries = new List<BackupFileEntry>();
        foreach (string source in Directory.EnumerateFiles(_volumeDataRoot, "volume.dat", SearchOption.AllDirectories))
        {
            ct.ThrowIfCancellationRequested();
            if (_destination is not null && IsPathWithin(source, _destination))
                continue;

            string relative = Path.GetRelativePath(_volumeDataRoot, source)
                .Replace(Path.DirectorySeparatorChar, '/')
                .Replace(Path.AltDirectorySeparatorChar, '/');
            string storedPath = Path.Combine("volume-data", relative.Replace('/', Path.DirectorySeparatorChar));
            string destination = ResolveUnderRoot(staging, storedPath);
            var (length, hash) = await CopySnapshotFileAsync(source, destination, ct);
            entries.Add(new BackupFileEntry("volume-data", relative,
                storedPath.Replace('\\', '/'), length, hash));
        }
        return entries;
    }

    private static Task<(long Length, string Hash)> CopySnapshotFileAsync(
        string sourcePath, string destinationPath, CancellationToken ct)
        => WriteSnapshotFileAsync(destinationPath, async (destination, token) =>
        {
            // The mounted writer stays open; backup already holds the volume I/O gate.
            await using var source = new FileStream(sourcePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite,
                81920, FileOptions.Asynchronous | FileOptions.SequentialScan);
            await source.CopyToAsync(destination, token);
        }, ct);

    private static void CreateSqliteSnapshot(string sourcePath, string destinationPath, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        using var source = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = sourcePath,
            Mode = SqliteOpenMode.ReadOnly,
            Pooling = false,
        }.ToString());
        using var destination = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = destinationPath,
            Pooling = false,
        }.ToString());
        source.Open();
        destination.Open();
        source.BackupDatabase(destination);
        ct.ThrowIfCancellationRequested();
    }

    private async Task VerifyFilesAsync(string staging, IReadOnlyList<BackupFileEntry> entries, CancellationToken ct)
    {
        foreach (BackupFileEntry entry in entries)
        {
            ct.ThrowIfCancellationRequested();
            string path = ResolveUnderRoot(staging, entry.StoredPath);
            var info = new FileInfo(path);
            if (!info.Exists || info.Length != entry.Length)
                throw new IOException($"バックアップ検証に失敗しました: {entry.SourcePath}");

            await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read,
                FileShare.Read, 81920, FileOptions.Asynchronous | FileOptions.SequentialScan);
            byte[] hash = await SHA256.HashDataAsync(stream, ct);
            if (!CryptographicOperations.FixedTimeEquals(hash, Convert.FromHexString(entry.Sha256)))
                throw new IOException($"バックアップ検証に失敗しました: {entry.SourcePath}");
        }
    }

    private static async Task<(long Length, string Hash)> WriteSnapshotFileAsync(
        string path, Func<Stream, CancellationToken, Task> copy, CancellationToken ct)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        await using var destination = new FileStream(path, FileMode.CreateNew, FileAccess.Write,
            FileShare.None, 81920, FileOptions.Asynchronous | FileOptions.WriteThrough);
        using var hash = SHA256.Create();
        await using (var hashingStream = new CryptoStream(destination, hash, CryptoStreamMode.Write, leaveOpen: true))
        {
            await copy(hashingStream, ct);
            await hashingStream.FlushFinalBlockAsync(ct);
        }
        await destination.FlushAsync(ct);
        destination.Flush(flushToDisk: true);
        return (destination.Length, Convert.ToHexString(hash.Hash!));
    }

    private static async Task WriteManifestAsync(string path, BackupManifest manifest, CancellationToken ct)
    {
        await using var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write,
            FileShare.None, 81920, FileOptions.Asynchronous | FileOptions.WriteThrough);
        await JsonSerializer.SerializeAsync(stream, manifest, JsonOptions, ct);
        await stream.FlushAsync(ct);
        stream.Flush(flushToDisk: true);
    }

    private async Task PruneSnapshotsAsync(string destination, string storageIdentity, CancellationToken ct)
    {
        var snapshots = new List<(string Path, DateTimeOffset CreatedAt)>();
        foreach (string directory in Directory.EnumerateDirectories(destination))
        {
            ct.ThrowIfCancellationRequested();
            if (Path.GetFileName(directory).StartsWith(TemporaryPrefix, StringComparison.Ordinal))
                continue;

            string manifestPath = Path.Combine(directory, "manifest.json");
            if (!File.Exists(manifestPath))
                continue;
            try
            {
                await using var stream = File.OpenRead(manifestPath);
                var manifest = await JsonSerializer.DeserializeAsync<BackupManifest>(stream, JsonOptions, ct);
                // A restore may create an independent storage destination while reusing
                // the same backup directory. Retention cannot delete another store's history.
                if (manifest is not null
                    && manifest.FormatVersion == ManifestVersion
                    && string.Equals(manifest.StorageIdentity, storageIdentity, StringComparison.Ordinal))
                    snapshots.Add((directory, manifest.CreatedAt));
            }
            catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
            {
                _logger.LogWarning(ex, "バックアップ世代の manifest を読み込めないため保持します: {Path}", directory);
            }
        }

        int keep = Math.Max(1, _options.Backup.RetentionCount);
        foreach ((string path, _) in snapshots.OrderByDescending(item => item.CreatedAt).Skip(keep))
        {
            ct.ThrowIfCancellationRequested();
            try { Directory.Delete(path, recursive: true); }
            catch (Exception ex) { _logger.LogWarning(ex, "古いバックアップ世代を削除できません: {Path}", path); }
        }
    }

    private int GetSnapshotCount()
    {
        if (_destination is null || !Directory.Exists(_destination)) return 0;
        try
        {
            return Directory.EnumerateDirectories(_destination)
                .Count(path => !Path.GetFileName(path).StartsWith(TemporaryPrefix, StringComparison.Ordinal)
                    && File.Exists(Path.Combine(path, "manifest.json")));
        }
        catch { return 0; }
    }

    private bool ShouldSkipBlob(string blob, string? localDatabaseRelativePath)
    {
        if (blob.Equals(BackupLockName, StringComparison.Ordinal)
            || blob.Equals(".locks", StringComparison.Ordinal)
            || blob.StartsWith(".locks/", StringComparison.Ordinal))
            return true;
        if (_excludedSourcePrefix is not null
            && (blob.Equals(_excludedSourcePrefix, StringComparison.Ordinal)
                || blob.StartsWith(_excludedSourcePrefix + "/", StringComparison.Ordinal)))
            return true;
        if (IsLocalCatalogLock(blob))
            return true;
        if (IsVolumeDataBlob(blob))
            return true;
        if (blob.Contains(".tmp-", StringComparison.Ordinal)
            || blob.Contains(".snapshot-", StringComparison.Ordinal)
            || blob.Contains(".download-", StringComparison.Ordinal))
            return true;
        if (blob.Equals(".cistanas-backup-status.json", StringComparison.Ordinal))
            return true;
        if (localDatabaseRelativePath is not null)
        {
            if (blob.Equals(localDatabaseRelativePath, StringComparison.Ordinal)
                || blob.Equals(localDatabaseRelativePath + "-wal", StringComparison.Ordinal)
                || blob.Equals(localDatabaseRelativePath + "-shm", StringComparison.Ordinal)
                || blob.Equals(localDatabaseRelativePath + "-journal", StringComparison.Ordinal))
                return true;
        }
        return false;
    }

    private bool IsLocalCatalogLock(string blob)
    {
        if (_storage is not LocalStorageProvider)
            return false;

        // Legacy local catalog lock keys are empty files at catalog[-e2ee]/<volume>.
        // Do not change lock paths: older processes must still coordinate with this one.
        int slash = blob.IndexOf('/');
        if (slash <= 0 || slash != blob.LastIndexOf('/') || slash == blob.Length - 1)
            return false;
        if (blob[..slash] is not ("catalog" or "catalog-e2ee"))
            return false;

        // These names can also be actual volume metadata under a volume named catalog.
        if (blob[(slash + 1)..] is "volume.dat" or "volume.json" or "catalog.json" or "catalog-e2ee.json")
            return false;

        var file = new FileInfo(ResolveUnderRoot(_dataRoot, blob));
        return file.Exists && file.Length == 0;
    }

    private bool IsVolumeDataBlob(string blob)
    {
        if (_volumeDataSourcePrefix is null
            || !blob.EndsWith("/volume.dat", StringComparison.Ordinal))
            return false;
        return _volumeDataSourcePrefix.Length == 0
            || blob.StartsWith(_volumeDataSourcePrefix + "/", StringComparison.Ordinal);
    }

    private string? GetLocalDatabaseRelativePath()
    {
        // Remote object storage does not include files from the local data directory.
        if (!string.Equals(_options.Storage.Provider, "local", StringComparison.OrdinalIgnoreCase))
            return null;
        string? fullPath = GetLocalDatabasePath();
        if (fullPath is null)
            return null;

        string relative = Path.GetRelativePath(_dataRoot, fullPath);
        if (relative == "." || Path.IsPathRooted(relative)
            || relative == ".." || relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal))
            return null;
        return relative.Replace(Path.DirectorySeparatorChar, '/').Replace(Path.AltDirectorySeparatorChar, '/');
    }

    private string? GetLocalDatabasePath()
    {
        if (!string.Equals(_options.Database.Provider, "sqlite", StringComparison.OrdinalIgnoreCase))
            return null;

        string path = _options.Database.ConnectionString
            ?? Path.Combine(_dataRoot, "cista.db");
        return Path.GetFullPath(path);
    }

    private static string NormalizeBlobPath(string blob)
    {
        if (string.IsNullOrWhiteSpace(blob))
            throw new InvalidDataException("空の保存オブジェクト名はバックアップできません。");
        string normalized = blob.Replace('\\', '/').TrimStart('/');
        if (normalized.Length == 0 || normalized.Split('/').Any(segment => segment is "" or "." or ".."))
            throw new InvalidDataException($"保存オブジェクト名が不正です: {blob}");
        return normalized;
    }

    private static string ResolveUnderRoot(string root, string relativePath)
    {
        string normalized = relativePath.Replace('\\', '/').TrimStart('/');
        if (normalized.Length == 0 || normalized.Split('/').Any(segment => segment is "" or "." or ".."))
            throw new InvalidDataException($"バックアップ内パスが不正です: {relativePath}");

        string fullRoot = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        string full = Path.GetFullPath(Path.Combine(fullRoot, normalized.Replace('/', Path.DirectorySeparatorChar)));
        if (!full.StartsWith(fullRoot, OperatingSystem.IsWindows()
                ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
            throw new UnauthorizedAccessException("バックアップ内パスがルート外です。");
        return full;
    }

    private static string? ResolveDestination(string? configured, string dataRoot)
    {
        if (string.IsNullOrWhiteSpace(configured)) return null;
        return Path.GetFullPath(Path.IsPathRooted(configured)
            ? configured
            : Path.Combine(dataRoot, configured));
    }

    private static string? GetExcludedSourcePrefix(string dataRoot, string? destination)
    {
        if (destination is null) return null;
        string relative = Path.GetRelativePath(dataRoot, destination);
        if (relative == "." || Path.IsPathRooted(relative)
            || relative == ".." || relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal))
            return null;
        return relative.Replace(Path.DirectorySeparatorChar, '/').Replace(Path.AltDirectorySeparatorChar, '/');
    }

    private static string? GetSourcePrefixAllowRoot(string root, string path)
    {
        string relative = Path.GetRelativePath(root, path);
        if (relative == ".") return "";
        if (Path.IsPathRooted(relative)
            || relative == ".."
            || relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal))
            return null;
        return relative.Replace(Path.DirectorySeparatorChar, '/').Replace(Path.AltDirectorySeparatorChar, '/');
    }

    private static bool PathsEqual(string left, string right)
        => string.Equals(
            Path.TrimEndingDirectorySeparator(Path.GetFullPath(left)),
            Path.TrimEndingDirectorySeparator(Path.GetFullPath(right)),
            OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);

    private static bool IsPathWithin(string path, string root)
    {
        string fullPath = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        string fullRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root))
            + Path.DirectorySeparatorChar;
        return fullPath.StartsWith(fullRoot,
            OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
    }

    private void SetRunning(bool value)
    {
        lock (_statusLock) _isRunning = value;
    }

    private void SetAttempt(DateTimeOffset timestamp)
    {
        lock (_statusLock)
        {
            _lastAttemptAt = timestamp;
            PersistStatusLocked();
        }
    }

    private void SetSuccess(DateTimeOffset timestamp, BackupResult result)
    {
        lock (_statusLock)
        {
            _lastSuccessfulBackupAt = timestamp;
            _lastFailureAt = null;
            _lastError = null;
            _consecutiveFailures = 0;
            _lastObjectCount = result.ObjectCount;
            _lastBytes = result.TotalBytes;
            _lastDatabaseIncluded = result.DatabaseIncluded;
            PersistStatusLocked();
        }
        _logger.LogInformation(
            "自動バックアップを作成しました: {Snapshot} ({Objects} objects, {Bytes} bytes)",
            result.SnapshotName, result.ObjectCount, result.TotalBytes);
    }

    private void SetFailure(DateTimeOffset timestamp, string? safeReason)
    {
        lock (_statusLock)
        {
            _lastFailureAt = timestamp;
            _lastError = safeReason ?? "自動バックアップに失敗しました。ログを確認してください。";
            _consecutiveFailures++;
            PersistStatusLocked();
        }
    }

    private void LoadStatus()
    {
        try
        {
            if (!File.Exists(_statusPath)) return;
            string json = File.ReadAllText(_statusPath);
            var status = JsonSerializer.Deserialize<PersistedBackupStatus>(json);
            if (status is null) return;
            _lastAttemptAt = status.LastAttemptAt;
            _lastSuccessfulBackupAt = status.LastSuccessfulBackupAt;
            _lastFailureAt = status.LastFailureAt;
            _lastError = status.LastError;
            _consecutiveFailures = Math.Max(0, status.ConsecutiveFailures);
            _lastObjectCount = status.LastObjectCount;
            _lastBytes = status.LastBytes;
            _lastDatabaseIncluded = status.LastDatabaseIncluded;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "自動バックアップの状態を読み込めません。新しい状態として開始します。");
        }
    }

    private void PersistStatusLocked()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_statusPath)!);
            string temporary = _statusPath + ".tmp-" + Guid.NewGuid().ToString("N");
            try
            {
                var status = new PersistedBackupStatus(
                    _lastAttemptAt,
                    _lastSuccessfulBackupAt,
                    _lastFailureAt,
                    _lastError,
                    _consecutiveFailures,
                    _lastObjectCount,
                    _lastBytes,
                    _lastDatabaseIncluded);
                File.WriteAllText(temporary, JsonSerializer.Serialize(status, JsonOptions));
                File.Move(temporary, _statusPath, overwrite: true);
            }
            finally
            {
                try { File.Delete(temporary); } catch { /* best effort */ }
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "自動バックアップの状態を保存できません。");
        }
    }

    private sealed record BackupResult(int ObjectCount, long TotalBytes, bool DatabaseIncluded, string SnapshotName);

    private sealed record PersistedBackupStatus(
        DateTimeOffset? LastAttemptAt,
        DateTimeOffset? LastSuccessfulBackupAt,
        DateTimeOffset? LastFailureAt,
        string? LastError,
        int ConsecutiveFailures,
        int? LastObjectCount,
        long? LastBytes,
        bool LastDatabaseIncluded);
}

/// <summary>自動バックアップの管理/API向け状態。</summary>
public sealed record AutoBackupStatus(
    bool Enabled,
    string? DestinationPath,
    int IntervalHours,
    int RetentionCount,
    DateTimeOffset? LastAttemptAt,
    DateTimeOffset? LastSuccessfulBackupAt,
    DateTimeOffset? LastFailureAt,
    string? LastError,
    int ConsecutiveFailures,
    bool IsRunning,
    int? LastObjectCount,
    long? LastBytes,
    bool LastDatabaseIncluded,
    int SnapshotCount);

/// <summary>自動バックアップ manifest の形式。</summary>
public sealed record BackupManifest(
    int FormatVersion,
    DateTimeOffset CreatedAt,
    string StorageIdentity,
    string DatabaseProvider,
    bool DatabaseIncluded,
    int ObjectCount,
    long TotalBytes,
    IReadOnlyList<BackupFileEntry> Files);

/// <summary>バックアップ内の保存オブジェクトまたはDBスナップショット。</summary>
public sealed record BackupFileEntry(
    string Kind,
    string SourcePath,
    string StoredPath,
    long Length,
    string Sha256);
