using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto;

namespace CistaNAS.FileSystem;

/// <summary>
/// OS非依存のE2EEファイルシステム層。
/// Dokan/FUSE/SMBはこのクラスの操作へ変換し、鍵・パス・チャンク・リースの実装を共有する。
/// </summary>
public sealed class E2eeFileSystem : IDisposable, IAsyncDisposable
{
    private readonly CistaNasApiClient _api;
    private readonly string _volumeName;
    private readonly int _chunkSize;
    private readonly E2eeKeyRing _keys;
    private readonly E2eeFileSystemOptions _options;
    private readonly PlainChunkCache _chunkCache;
    private readonly ConcurrentDictionary<Guid, E2eeFileHandle> _handles = new();
    private readonly object _catalogLock = new();
    private FileSystemCatalog? _catalog;
    private long _catalogInvalidationVersion;
    private int _disposed;

    public E2eeFileSystem(CistaNasApiClient api, string volumeName, int chunkSize,
        E2eeKeyRing keys, E2eeFileSystemOptions? options = null)
    {
        _api = api ?? throw new ArgumentNullException(nameof(api));
        if (string.IsNullOrWhiteSpace(volumeName)) throw new ArgumentException("Volume name is required.", nameof(volumeName));
        if (chunkSize <= 0) throw new ArgumentOutOfRangeException(nameof(chunkSize));
        _volumeName = volumeName;
        _chunkSize = chunkSize;
        _keys = keys ?? throw new ArgumentNullException(nameof(keys));
        _options = options ?? new E2eeFileSystemOptions();
        if (_options.ChunkCacheBytes <= 0) throw new ArgumentOutOfRangeException(nameof(options), "Chunk cache size must be positive.");
        _chunkCache = new PlainChunkCache(_options.ChunkCacheBytes);
    }

    public string VolumeName => _volumeName;
    public int ChunkSize => _chunkSize;
    public E2eeFileSystemOptions Options => _options;

    public async Task<IReadOnlyList<E2eeFileSystemEntry>> ListDirectoryAsync(
        string path, CancellationToken ct = default)
    {
        string normalized = NormalizePath(path, _options);
        var catalog = await GetCatalogAsync(force: false, ct);
        var result = catalog.Entries.Values
            .Where(e => ParentPath(e.Path, _options) == normalized)
            .OrderBy(e => e.IsDirectory ? 0 : 1)
            .ThenBy(e => e.Name, StringComparer.OrdinalIgnoreCase)
            .ToArray();
        return result;
    }

    public async Task<E2eeFileSystemEntry?> GetEntryAsync(string path, CancellationToken ct = default)
    {
        string normalized = NormalizePath(path, _options);
        if (normalized.Length == 0)
            return new E2eeFileSystemEntry("", "", "", true, 0, DateTimeOffset.MinValue, DateTimeOffset.MinValue);
        var catalog = await GetCatalogAsync(force: false, ct);
        return catalog.Entries.TryGetValue(normalized, out var entry) ? entry : null;
    }

    public async Task<E2eeFileHandle> OpenFileAsync(
        string path,
        E2eeFileAccess access = E2eeFileAccess.Read,
        E2eeOpenDisposition disposition = E2eeOpenDisposition.Open,
        CancellationToken ct = default)
    {
        ThrowIfDisposed();
        string normalized = NormalizePath(path, _options);
        if (normalized.Length == 0) throw new IOException("ルートはファイルとして開けません。");

        string parentPath = ParentPath(normalized, _options);
        string name = NameOf(normalized);
        var catalog = await GetCatalogAsync(force: access == E2eeFileAccess.ReadWrite || disposition != E2eeOpenDisposition.Open, ct);
        E2eeFileSystemEntry? existing = catalog.Entries.TryGetValue(normalized, out var found) ? found : null;
        bool writable = access == E2eeFileAccess.ReadWrite;

        if (existing?.IsDirectory == true)
            throw new E2eePathIsDirectoryException();
        if (existing is not null && disposition == E2eeOpenDisposition.CreateNew)
            throw new IOException("ファイルが既に存在します。");
        if (existing is null && disposition is E2eeOpenDisposition.Open or E2eeOpenDisposition.Truncate)
            throw new FileNotFoundException("ファイルが見つかりません。", normalized);
        if (existing is not null && disposition == E2eeOpenDisposition.Truncate)
            writable = true;
        if (disposition is E2eeOpenDisposition.CreateAlways or E2eeOpenDisposition.CreateNew)
            writable = true;

        string? parentId = FindDirectoryId(catalog, parentPath);
        if (parentPath.Length > 0 && parentId is null)
            throw new DirectoryNotFoundException("親フォルダが見つかりません。");

        E2eeFileEntry? remote = existing is null ? null : catalog.FilesById[existing.Id];
        var handle = new E2eeFileHandle(this, normalized, name, parentId, remote, writable,
            disposition is E2eeOpenDisposition.CreateAlways or E2eeOpenDisposition.Truncate);
        if (writable && remote is not null)
        {
            try
            {
                await handle.AcquireLeaseAsync(ct);
            }
            catch
            {
                await handle.CloseAsync(flush: false);
                throw;
            }
        }

        if (existing is null || disposition is E2eeOpenDisposition.CreateAlways or E2eeOpenDisposition.Truncate)
            handle.MarkTruncatedAtOpen();

        _handles[handle.HandleId] = handle;
        return handle;
    }

    public async Task CreateDirectoryAsync(string path, CancellationToken ct = default)
    {
        ThrowIfDisposed();
        string normalized = NormalizePath(path, _options);
        if (normalized.Length == 0) throw new IOException("ルートは作成できません。");
        var catalog = await GetCatalogAsync(force: true, ct);
        if (catalog.Entries.ContainsKey(normalized)) throw new IOException("同名のエントリが既に存在します。");

        string parentPath = ParentPath(normalized, _options);
        string? parentId = FindDirectoryId(catalog, parentPath);
        if (parentPath.Length > 0 && parentId is null) throw new DirectoryNotFoundException("親フォルダが見つかりません。");
        string directoryId = Guid.NewGuid().ToString("N");
        await _api.CreateDirectoryAsync(_volumeName,
            new E2eeCreateDirectoryRequest(_keys.EncryptName(NameOf(normalized)), directoryId, parentId, catalog.Revision), ct);
        InvalidateCatalog();
    }

    public Task DeleteAsync(string path, CancellationToken ct = default)
        => DeleteCoreAsync(path, null, null, ct);

    public Task DeleteIfUnchangedAsync(string path, string expectedId, CancellationToken ct = default, long? confirmedRevision = null)
        => DeleteCoreAsync(path, expectedId, confirmedRevision, ct);

    private async Task DeleteCoreAsync(string path, string? expectedId, long? confirmedRevision, CancellationToken ct)
    {
        ThrowIfDisposed();
        string normalized = NormalizePath(path, _options);
        if (normalized.Length == 0) throw new IOException("ルートは削除できません。");
        lock (_catalogLock)
        {
            if (expectedId is null && _catalog is not null && _catalog.Entries.TryGetValue(normalized, out var cached))
            {
                expectedId = cached.Id;
                confirmedRevision = cached.CatalogRevision;
            }
        }
        var catalog = await GetCatalogAsync(force: true, ct);
        if (!catalog.Entries.TryGetValue(normalized, out var entry))
            throw new FileNotFoundException("エントリが見つかりません。", normalized);
        if (_api.IsGroupTransportVolume(_volumeName) && confirmedRevision.HasValue && confirmedRevision != catalog.Revision)
            throw new IOException("削除確認後にカタログが変更されました。");
        if (expectedId is not null && entry.Id != expectedId)
            throw new IOException("削除対象が変更されました。");

        try
        {
            if (entry.IsDirectory)
            {
                await _api.DeleteDirectoryAsync(_volumeName, entry.Id, catalog.Revision, ct);
                return;
            }

            string lease = await _api.AcquireWriteLeaseAsync(_volumeName, entry.Id);
            try
            {
                var current = await GetCatalogAsync(force: true, ct);
                if (current.Revision != catalog.Revision || !current.Entries.TryGetValue(normalized, out var file) || file.Id != entry.Id || file.IsDirectory)
                    throw new IOException("削除対象が変更されました。");
                await _api.DeleteFileAsync(_volumeName, entry.Id, lease, current.Revision);
                _chunkCache.RemoveFile(entry.Id);
            }
            finally
            {
                try { await _api.ReleaseWriteLeaseAsync(_volumeName, entry.Id, lease); }
                catch { }
            }
        }
        finally { InvalidateCatalog(); }
    }

    internal async Task<long> CheckNewPathAsync(string path, string? parentId, CancellationToken ct)
    {
        var catalog = await GetCatalogAsync(force: true, ct);
        string parent = ParentPath(path, _options);
        if (catalog.Entries.ContainsKey(path) || FindDirectoryId(catalog, parent) != parentId ||
            (parent.Length > 0 && parentId is null))
            throw new IOException("保存先の名前または親フォルダが変更されました。");
        return catalog.Revision;
    }

    public async Task MoveAsync(string sourcePath, string destinationPath, bool replace = false,
        CancellationToken ct = default, string? expectedSourceId = null,
        string? existingWriteLeaseToken = null)
    {
        ThrowIfDisposed();
        string source = NormalizePath(sourcePath, _options);
        string destination = NormalizePath(destinationPath, _options);
        if (source.Length == 0 || destination.Length == 0) throw new IOException("ルートは移動できません。");
        var catalog = await GetCatalogAsync(force: true, ct);
        if (!catalog.Entries.TryGetValue(source, out var entry))
            throw new FileNotFoundException("移動元が見つかりません。", source);
        if (expectedSourceId is not null && entry.Id != expectedSourceId)
            throw new IOException("移動元が変更されました。");
        if (entry.Path == destination) return;

        string? replaceId = null;
        if (catalog.Entries.TryGetValue(destination, out var target) && target.Id != entry.Id)
        {
            if (!replace) throw new IOException("移動先に同名のエントリがあります。");
            if (entry.IsDirectory || target.IsDirectory)
                throw new IOException("フォルダの上書き移動には対応していません。");
            replaceId = target.Id;
        }
        if (entry.IsDirectory && !Comparer(_options).Equals(source, destination)
            && IsSameOrDescendant(destination, source, _options))
            throw new IOException("フォルダを自分自身または子フォルダへ移動できません。");

        string parentPath = ParentPath(destination, _options);
        string? parentId = FindDirectoryId(catalog, parentPath);
        if (parentPath.Length > 0 && parentId is null) throw new DirectoryNotFoundException("移動先フォルダが見つかりません。");

        string lease = "";
        bool ownsLease = false;
        if (!entry.IsDirectory && replaceId is null)
        {
            lease = existingWriteLeaseToken
                ?? await _api.AcquireWriteLeaseAsync(_volumeName, entry.Id);
            ownsLease = existingWriteLeaseToken is null;
        }
        try
        {
            await _api.MoveEntryAsync(_volumeName,
                new E2eeMoveEntryRequest(entry.IsDirectory ? "directory" : "file", entry.Id,
                    _keys.EncryptName(NameOf(destination)), parentId, catalog.Revision), ct, replaceId);
        }
        finally
        {
            InvalidateCatalog();
            if (ownsLease && lease.Length > 0)
            {
                try { await _api.ReleaseWriteLeaseAsync(_volumeName, entry.Id, lease); }
                catch { }
            }
        }
        if (replaceId is not null) _chunkCache.RemoveFile(replaceId);
    }

    public async Task<IE2eeFileLock> LockAsync(E2eeFileHandle handle, long offset, long length,
        bool exclusive, CancellationToken ct = default)
    {
        ThrowIfDisposed();
        if (length <= 0 || offset < 0) throw new ArgumentOutOfRangeException();
        return await handle.AcquireRangeLockAsync(offset, length, exclusive, ct);
    }

    internal async Task<FileSystemCatalog> GetCatalogAsync(bool force, CancellationToken ct)
    {
        long requestInvalidationVersion;
        lock (_catalogLock)
        {
            if (!force && _catalog is not null && DateTimeOffset.UtcNow - _catalog.LoadedAt < _options.CatalogCacheDuration)
                return _catalog;
            requestInvalidationVersion = _catalogInvalidationVersion;
        }

        E2eeListEntriesResponse response = await _api.ListEntriesAsync(_volumeName, ct);
        var entries = new Dictionary<string, E2eeFileSystemEntry>(Comparer(_options));
        var filesById = response.Files.ToDictionary(f => f.FileId, StringComparer.Ordinal);
        var dirsById = response.Directories.ToDictionary(d => d.DirectoryId, StringComparer.Ordinal);
        var directoryPaths = new Dictionary<string, string>(StringComparer.Ordinal);

        string BuildDirectoryPath(string id, HashSet<string> stack)
        {
            if (directoryPaths.TryGetValue(id, out var known)) return known;
            if (!stack.Add(id) || !dirsById.TryGetValue(id, out var directory))
                throw new InvalidDataException("E2EEフォルダカタログの親関係が不正です。");
            if (!_keys.TryDecryptName(directory.EncryptedName, 0, out var plainName) || plainName is null)
                throw new E2eeIntegrityException("フォルダ名の認証に失敗しました。");
            ValidateComponent(plainName, _options);
            string parent = directory.ParentDirectoryId is null
                ? ""
                : BuildDirectoryPath(directory.ParentDirectoryId, stack);
            string path = Combine(parent, plainName);
            if (entries.ContainsKey(path))
            {
                string key = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(id)))[..16];
                path = Combine(parent, $"conflict-dir-{key}");
                for (int suffix = 1; entries.ContainsKey(path); suffix++)
                    path = Combine(parent, $"conflict-dir-{key}-{suffix}");
            }
            entries.Add(path, new E2eeFileSystemEntry(NameOf(path), path, id, true, 0,
                directory.CreatedAt, directory.ModifiedAt, response.Revision));
            directoryPaths[id] = path;
            stack.Remove(id);
            return path;
        }

        foreach (var directory in response.Directories.OrderBy(d => d.CreatedAt).ThenBy(d => d.DirectoryId, StringComparer.Ordinal))
            BuildDirectoryPath(directory.DirectoryId, new HashSet<string>(StringComparer.Ordinal));
        var conflicts = new List<(string Parent, E2eeFileEntry File)>();
        foreach (var file in response.Files.OrderBy(f => f.CreatedAt).ThenBy(f => f.FileId, StringComparer.Ordinal))
        {
            if (!_keys.TryDecryptName(file.EncryptedName, file.KeyEpoch, out var plainName) || plainName is null)
                throw new E2eeIntegrityException("ファイル名の認証に失敗しました。");
            ValidateComponent(plainName, _options);
            string parent = file.ParentDirectoryId is null
                ? ""
                : directoryPaths.TryGetValue(file.ParentDirectoryId, out var p)
                    ? p
                    : BuildDirectoryPath(file.ParentDirectoryId, new HashSet<string>(StringComparer.Ordinal));
            string path = Combine(parent, plainName);
            if (entries.ContainsKey(path))
            {
                conflicts.Add((parent, file));
                continue;
            }
            AddFile(path, file);
        }

        // Reserve real names first. Expose older duplicate uploads without changing remote metadata.
        foreach (var (parent, file) in conflicts)
        {
            string key = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(file.FileId)))[..16];
            string path = Combine(parent, $"conflict-{key}");
            for (int suffix = 1; entries.ContainsKey(path); suffix++)
                path = Combine(parent, $"conflict-{key}-{suffix}");
            AddFile(path, file);
        }

        void AddFile(string path, E2eeFileEntry file)
        {
            entries.Add(path, new E2eeFileSystemEntry(NameOf(path), path, file.FileId, false,
                ComputeValidatedPlainSize(file), file.CreatedAt, file.ModifiedAt, response.Revision));
        }

        var snapshot = new FileSystemCatalog(entries, filesById, response.Revision, DateTimeOffset.UtcNow);
        lock (_catalogLock)
        {
            // A slower request must not replace a newer response. An invalidation
            // that happened while this request was in flight also prevents stale
            // data from being repopulated into the cache.
            if (_catalog is not null && _catalog.Revision > snapshot.Revision)
                return _catalog;
            if (_catalogInvalidationVersion == requestInvalidationVersion)
                _catalog = snapshot;
        }
        return snapshot;
    }

    internal async Task<byte[]> LoadPlainChunkAsync(E2eeFileHandle handle, int index,
        byte[] fileKey, byte[] fileSalt, CancellationToken ct)
    {
        string fileId = handle.FileId ?? throw new IOException("The file ID is not available.");
        var (hash, _) = await GetChunkHashAsync(fileId, index, ct, handle.ContentGeneration);
        byte[]? cached = hash is null ? null : _chunkCache.TryGetVerifiedCopy(fileId, index, hash);
        if (cached is not null) return cached;

        // A writer needs a private, mutable copy.
        byte[] plain = await DownloadVerifiedPlainChunkAsync(handle, fileId, index, fileKey, fileSalt, hash, ct);
        try
        {
            _chunkCache.Put(fileId, index, plain, hash!);
            return plain;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(plain);
            throw;
        }
    }

    internal async Task ReadPlainChunkSliceAsync(E2eeFileHandle handle, int index, int chunkOffset,
        Memory<byte> destination, byte[] fileKey, byte[] fileSalt, CancellationToken ct)
    {
        string fileId = handle.FileId ?? throw new IOException("The file ID is not available.");
        var (hash, _) = await GetChunkHashAsync(fileId, index, ct, handle.ContentGeneration);
        ct.ThrowIfCancellationRequested();
        if (hash is not null && _chunkCache.TryCopyVerifiedSlice(fileId, index, hash, chunkOffset, destination.Span))
            return;

        byte[] plain = await DownloadVerifiedPlainChunkAsync(handle, fileId, index, fileKey, fileSalt, hash, ct);
        bool transferred = false;
        try
        {
            ct.ThrowIfCancellationRequested();
            CopyChunkSlice(plain, chunkOffset, destination.Span);
            // The cache exclusively owns this array after the copy; reading needs no cloned chunk.
            transferred = _chunkCache.TryTakeOwnership(fileId, index, plain, hash!);
        }
        finally
        {
            if (!transferred) CryptographicOperations.ZeroMemory(plain);
        }
    }

    private async Task<byte[]> DownloadVerifiedPlainChunkAsync(E2eeFileHandle handle, string fileId,
        int index, byte[] fileKey, byte[] fileSalt, string? hash, CancellationToken ct)
    {
        var (encrypted, revision, epoch) = await DownloadChunkAsync(fileId, index, ct,
            contentGeneration: handle.ContentGeneration);
        try
        {
            if (hash is null || !string.Equals(Convert.ToHexString(SHA256.HashData(encrypted)), hash, StringComparison.OrdinalIgnoreCase))
                throw new E2eeIntegrityException("Encrypted chunk hash verification failed.");
            int decryptEpoch = epoch > 0 ? epoch : handle.KeyEpoch;
            return _keys.DecryptChunk(encrypted, fileKey, fileId, index, revision, decryptEpoch, fileSalt);
        }
        finally { CryptographicOperations.ZeroMemory(encrypted); }
    }

    internal static void CopyChunkSlice(ReadOnlySpan<byte> chunk, int offset, Span<byte> destination)
    {
        int length = Math.Min(destination.Length, Math.Max(0, chunk.Length - offset));
        if (length > 0) chunk.Slice(offset, length).CopyTo(destination);
        destination[length..].Clear();
    }

    internal void InvalidateCatalog()
    {
        lock (_catalogLock)
        {
            _catalog = null;
            _catalogInvalidationVersion++;
        }
    }

    internal async Task<E2eeFileEntry?> FindRemoteFileAsync(string fileId, CancellationToken ct)
    {
        var catalog = await GetCatalogAsync(force: true, ct);
        return catalog.FilesById.TryGetValue(fileId, out var entry) ? entry : null;
    }

    internal async Task<(string? Hash, int Revision)> GetChunkHashAsync(string fileId, int index,
        CancellationToken ct, long? contentGeneration = null)
        => await _api.GetChunkHashAsync(_volumeName, fileId, index,
            contentGeneration: contentGeneration, ct: ct);

    internal E2eeKeyRing Keys => _keys;
    internal CistaNasApiClient Api => _api;
    internal int ChunkSizeValue => _chunkSize;
    internal Task<(byte[] Data, int Revision, int KeyEpoch)> DownloadChunkAsync(
        string fileId, int index, CancellationToken ct, long? contentGeneration)
        => _api.DownloadChunkForUnlockedVolumeAsync(_volumeName, _options.UnlockedV7VolumeId,
            fileId, index, ct, contentGeneration: contentGeneration);

    internal Task UploadChunkAsync(string fileId, int index, byte[] data, string lease,
        bool replace, int keyEpoch, int revision = 0)
        => _api.UploadChunkForUnlockedVolumeAsync(_volumeName, _options.UnlockedV7VolumeId,
            fileId, index, data, lease, replace, keyEpoch, revision);

    internal string VolumeNameValue => _volumeName;
    internal PlainChunkCache ChunkCache => _chunkCache;

    private string? FindDirectoryId(FileSystemCatalog catalog, string path)
        => path.Length == 0 ? null : catalog.Entries.TryGetValue(path, out var entry) && entry.IsDirectory ? entry.Id : null;

    private long ComputeValidatedPlainSize(E2eeFileEntry file)
    {
        if (file.ChunkCount <= 0 || file.ChunkCount > 100_000 || file.EncryptedLength < 0)
            throw new E2eeIntegrityException("E2EEファイルのチャンク構成が不正です。");

        long minimum = checked((long)E2eeCrypto.SaltSize
            + (long)file.ChunkCount * E2eeCrypto.ChunkOverhead);
        long maximum = checked(minimum + (long)file.ChunkCount * _chunkSize);
        if (file.EncryptedLength < minimum || file.EncryptedLength > maximum)
            throw new E2eeIntegrityException("E2EEファイルの暗号化長がチャンク構成と一致しません。");

        long plain = E2eeCrypto.ComputePlainSize(file.EncryptedLength, file.ChunkCount);
        if (E2eeCrypto.ComputeChunkCount(plain, _chunkSize) != file.ChunkCount
            || E2eeCrypto.ComputeEncryptedLength(plain, _chunkSize) != file.EncryptedLength)
            throw new E2eeIntegrityException("E2EEファイルの平文長がチャンク構成と一致しません。");
        return plain;
    }

    internal static string NormalizePath(string path, E2eeFileSystemOptions options)
    {
        ArgumentNullException.ThrowIfNull(path);
        path = path.Replace('\\', '/').Trim('/');
        if (path.Length == 0) return "";
        string[] components = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var normalized = new string[components.Length];
        for (int i = 0; i < components.Length; i++)
        {
            string component = components[i].Normalize(NormalizationForm.FormC);
            if (component is "." or ".." || component.IndexOf('\0') >= 0)
                throw new IOException("パスに使用できない要素があります。");
            ValidateComponent(component, options);
            normalized[i] = component;
        }
        return string.Join('/', normalized);
    }

    private static void ValidateComponent(string component, E2eeFileSystemOptions options)
    {
        if (string.IsNullOrWhiteSpace(component) || component.Length > 255)
            throw new IOException("ファイル名の長さが不正です。");
        if (component.EndsWith('.') || component.EndsWith(' '))
            throw new IOException("末尾のドットまたは空白は使用できません。");
        if (component.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
            throw new IOException("ファイル名に使用できない文字があります。");
        if (options.RejectWindowsReservedNames)
        {
            string stem = component.Split('.')[0];
            if (stem.Equals("CON", StringComparison.OrdinalIgnoreCase)
                || stem.Equals("PRN", StringComparison.OrdinalIgnoreCase)
                || stem.Equals("AUX", StringComparison.OrdinalIgnoreCase)
                || stem.Equals("NUL", StringComparison.OrdinalIgnoreCase)
                || (stem.Length == 4 && (stem.StartsWith("COM", StringComparison.OrdinalIgnoreCase)
                    || stem.StartsWith("LPT", StringComparison.OrdinalIgnoreCase)) && char.IsDigit(stem[3])))
                throw new IOException("Windows予約名は使用できません。");
        }
    }

    private static string ParentPath(string path, E2eeFileSystemOptions options)
    {
        int index = path.LastIndexOf('/');
        return index < 0 ? "" : path[..index];
    }

    private static string NameOf(string path)
    {
        int index = path.LastIndexOf('/');
        return index < 0 ? path : path[(index + 1)..];
    }

    private static string Combine(string parent, string name) => parent.Length == 0 ? name : $"{parent}/{name}";

    private static bool IsSameOrDescendant(string candidate, string ancestor, E2eeFileSystemOptions options)
    {
        string comparisonCandidate = options.CaseSensitive ? candidate : candidate.ToUpperInvariant();
        string comparisonAncestor = options.CaseSensitive ? ancestor : ancestor.ToUpperInvariant();
        return comparisonCandidate == comparisonAncestor || comparisonCandidate.StartsWith(comparisonAncestor + "/", StringComparison.Ordinal);
    }

    private static StringComparer Comparer(E2eeFileSystemOptions options)
        => options.CaseSensitive ? StringComparer.Ordinal : StringComparer.OrdinalIgnoreCase;

    private void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(_disposed != 0, this);

    internal void Unregister(E2eeFileHandle handle) => _handles.TryRemove(handle.HandleId, out _);

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        List<Exception> errors = [];
        foreach (var handle in _handles.Values)
        {
            try { handle.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
            catch (Exception ex) { errors.Add(ex); }
        }
        _handles.Clear();
        _chunkCache.Dispose();
        _keys.Dispose();
        if (errors.Count > 0) throw new AggregateException("E2EE ファイルの保存に失敗しました。", errors);
    }

    public ValueTask DisposeAsync()
    {
        Dispose();
        return ValueTask.CompletedTask;
    }

    internal sealed class PlainChunkCache : IDisposable
    {
        private readonly int _maxBytes;
        private readonly Dictionary<(string FileId, int Index), CacheEntry> _entries = new();
        private readonly LinkedList<(string FileId, int Index)> _lru = new();
        private readonly object _sync = new();
        private long _bytes;

        public PlainChunkCache(int maxBytes) => _maxBytes = maxBytes;

        private bool _disposed;

        public byte[]? TryGetVerifiedCopy(string fileId, int index, string hash)
        {
            lock (_sync)
            {
                var entry = GetVerifiedEntry(fileId, index, hash);
                return entry is null ? null : (byte[])entry.Data.Clone();
            }
        }

        public bool TryCopyVerifiedSlice(string fileId, int index, string hash, int offset, Span<byte> destination)
        {
            lock (_sync)
            {
                var entry = GetVerifiedEntry(fileId, index, hash);
                if (entry is null) return false;
                // Keep the lock through the bounded copy so eviction cannot wipe the source.
                CopyChunkSlice(entry.Data, offset, destination);
                return true;
            }
        }

        private CacheEntry? GetVerifiedEntry(string fileId, int index, string hash)
        {
            if (!_entries.TryGetValue((fileId, index), out var entry)
                || !string.Equals(entry.Hash, hash, StringComparison.OrdinalIgnoreCase)) return null;
            _lru.Remove(entry.Node);
            _lru.AddFirst(entry.Node);
            return entry;
        }

        public void Put(string fileId, int index, byte[] data, string hash)
        {
            if (data.Length > _maxBytes) return;
            byte[] copy = (byte[])data.Clone();
            bool transferred = false;
            try { transferred = TryTakeOwnership(fileId, index, copy, hash); }
            finally
            {
                if (!transferred) CryptographicOperations.ZeroMemory(copy);
            }
        }

        // True means the caller must no longer read or wipe the array.
        public bool TryTakeOwnership(string fileId, int index, byte[] data, string hash)
        {
            lock (_sync)
            {
                if (_disposed || data.Length > _maxBytes) return false;
                var key = (fileId, index);
                if (_entries.TryGetValue(key, out var current)
                    && string.Equals(current.Hash, hash, StringComparison.OrdinalIgnoreCase))
                {
                    _lru.Remove(current.Node);
                    _lru.AddFirst(current.Node);
                    return false;
                }
                if (_entries.Remove(key, out var old))
                {
                    _bytes -= old.Data.Length;
                    _lru.Remove(old.Node);
                    CryptographicOperations.ZeroMemory(old.Data);
                }
                var node = new LinkedListNode<(string FileId, int Index)>(key);
                _lru.AddFirst(node);
                _entries[key] = new CacheEntry(data, hash, node);
                _bytes += data.Length;
                Evict();
                return true;
            }
        }

        public void RemoveFile(string fileId)
        {
            lock (_sync)
            {
                foreach (var key in _entries.Keys.Where(k => k.FileId == fileId).ToArray())
                {
                    var entry = _entries[key];
                    _entries.Remove(key);
                    _lru.Remove(entry.Node);
                    _bytes -= entry.Data.Length;
                    CryptographicOperations.ZeroMemory(entry.Data);
                }
            }
        }

        private void Evict()
        {
            while (_bytes > _maxBytes && _lru.Last is not null)
            {
                var key = _lru.Last.Value;
                _lru.RemoveLast();
                if (_entries.Remove(key, out var entry))
                {
                    _bytes -= entry.Data.Length;
                    CryptographicOperations.ZeroMemory(entry.Data);
                }
            }
        }

        public void Dispose()
        {
            lock (_sync)
            {
                _disposed = true;
                foreach (var entry in _entries.Values) CryptographicOperations.ZeroMemory(entry.Data);
                _entries.Clear();
                _lru.Clear();
                _bytes = 0;
            }
        }

        private sealed record CacheEntry(byte[] Data, string Hash, LinkedListNode<(string FileId, int Index)> Node);
    }
}
