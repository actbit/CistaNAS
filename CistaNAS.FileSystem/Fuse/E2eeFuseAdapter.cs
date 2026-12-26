using System.Collections.Concurrent;

namespace CistaNAS.FileSystem.Fuse;

public enum E2eeFusePlatform
{
    LinuxFuse3,
    MacFuse,
    // Only the independently verified V8 projection may use this platform; not a legacy FUSE host.
    WindowsDokan,
}

/// <summary>FUSE層へ渡すマウントポリシー。allow_otherは明示指定時だけ許可する。</summary>
public sealed record E2eeFuseMountOptions
{
    public required string MountPoint { get; init; }
    public E2eeFusePlatform Platform { get; init; } = E2eeFusePlatform.LinuxFuse3;
    public bool AllowOther { get; init; }
    public bool ReadOnly { get; init; }
    public bool Foreground { get; init; } = true;
    /// <summary>Hold one catalog version per path while read-only handles are open.</summary>
    public bool PinOpenFileVersions { get; init; }
    public bool CommitOnRelease { get; init; } = true;
}

public sealed record E2eeFuseStat(
    string Path,
    bool IsDirectory,
    long Length,
    DateTimeOffset CreatedAt,
    DateTimeOffset ModifiedAt,
    uint Mode);

public sealed record E2eeFuseDirectoryEntry(string Name, bool IsDirectory, long Length,
    DateTimeOffset CreatedAt, DateTimeOffset ModifiedAt);

/// <summary>
/// FUSE3/macFUSEのコールバックから共通E2EE層へ渡す操作ブリッジ。
/// ネイティブFUSEホストはこの型の各操作をコールバックへ結び付けるだけでよく、
/// 暗号鍵・カタログ・チャンクの処理を複製しない。
/// </summary>
public sealed class E2eeFuseAdapter : ILinuxFuseBackend, IAsyncDisposable
{
    private readonly E2eeFileSystem _fileSystem;
    private readonly E2eeFuseMountOptions _options;
    private readonly ConcurrentDictionary<ulong, FuseHandle> _handles = new();
    private readonly object _snapshotLock = new();
    private readonly Dictionary<string, PinnedVersion> _snapshots;
    private long _nextHandle;
    private int _disposed;

    public E2eeFuseAdapter(E2eeFileSystem fileSystem, E2eeFuseMountOptions options)
    {
        _fileSystem = fileSystem ?? throw new ArgumentNullException(nameof(fileSystem));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        ValidateMountOptions(_options);
        _snapshots = new Dictionary<string, PinnedVersion>(_fileSystem.Options.CaseSensitive
            ? StringComparer.Ordinal : StringComparer.OrdinalIgnoreCase);
    }

    public E2eeFuseMountOptions Options => _options;

    public async Task<E2eeFuseStat> GetAttrAsync(string path, CancellationToken ct = default)
    {
        ThrowIfDisposed();
        string? key = GetPinnedKey(path);
        if (FindPinnedStat(key) is { } pinned) return pinned;

        E2eeFileSystemEntry? entry = await _fileSystem.GetEntryAsync(path, ct);
        // A handle can acquire a pin while the catalog request is in progress.
        return FindPinnedStat(key) ?? (entry is not null ? ToStat(entry)
            : throw new FileNotFoundException("エントリが見つかりません。", path));
    }

    E2eeFuseStat ILinuxFuseBackend.GetOpenFileAttr(ulong handle) => GetOpenFileAttr(handle);

    internal E2eeFuseStat GetOpenFileAttr(ulong handle)
    {
        ThrowIfDisposed();
        return ToStat(GetHandle(handle).File.GetHandleStat());
    }

    public async Task<IReadOnlyList<E2eeFuseDirectoryEntry>> ReadDirAsync(
        string path, CancellationToken ct = default)
    {
        ThrowIfDisposed();
        IReadOnlyList<E2eeFileSystemEntry> entries = await _fileSystem.ListDirectoryAsync(path, ct);
        if (GetPinnedKey(path) is { } directory)
        {
            var byPath = entries.ToDictionary(e => e.Path, _snapshots.Comparer);
            lock (_snapshotLock)
            {
                foreach (var (pinnedPath, version) in _snapshots)
                {
                    string parent = pinnedPath[..Math.Max(0, pinnedPath.LastIndexOf('/'))];
                    if (_snapshots.Comparer.Equals(directory, parent))
                        byPath[pinnedPath] = version.Entry;
                }
            }
            entries = byPath.Values.OrderBy(e => e.IsDirectory ? 0 : 1)
                .ThenBy(e => e.Name, StringComparer.OrdinalIgnoreCase).ToArray();
        }

        return entries.Select(entry => new E2eeFuseDirectoryEntry(entry.Name, entry.IsDirectory, entry.Length,
            entry.CreatedAt, entry.ModifiedAt)).ToArray();
    }

    public async Task<ulong> OpenAsync(string path, bool write, bool create, bool truncate,
        CancellationToken ct = default, bool exclusive = false)
    {
        ThrowIfDisposed();
        if (_options.ReadOnly && (write || create || truncate)) throw new UnauthorizedAccessException("FUSEマウントは読み取り専用です。");
        E2eeOpenDisposition disposition = create
            ? (exclusive ? E2eeOpenDisposition.CreateNew : truncate ? E2eeOpenDisposition.CreateAlways : E2eeOpenDisposition.OpenOrCreate)
            : (truncate ? E2eeOpenDisposition.Truncate : E2eeOpenDisposition.Open);
        E2eeFileHandle handle;
        try
        {
            handle = await _fileSystem.OpenFileAsync(path,
                write ? E2eeFileAccess.ReadWrite : E2eeFileAccess.Read, disposition, ct);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException or E2eePathIsDirectoryException
            && FindPinnedStat(GetPinnedKey(path)) is not null)
        {
            throw OpenVersionConflict(ex);
        }
        string? pinnedPath = null;
        if (_options.PinOpenFileVersions)
        {
            E2eeFileSystemEntry snapshot = handle.GetReadSnapshot();
            if (!TryPin(snapshot, handle.ContentGeneration))
            {
                await handle.DisposeAsync();
                throw OpenVersionConflict();
            }
            pinnedPath = snapshot.Path;
        }
        ulong id = unchecked((ulong)Interlocked.Increment(ref _nextHandle));
        _handles[id] = new FuseHandle(handle, pinnedPath);
        return id;
    }

    public async Task<int> ReadAsync(ulong handle, Memory<byte> buffer, long offset,
        CancellationToken ct = default)
        => await GetHandle(handle).File.ReadAsync(buffer, offset, ct);

    public async Task WriteAsync(ulong handle, ReadOnlyMemory<byte> buffer, long offset,
        CancellationToken ct = default)
    {
        if (_options.ReadOnly) throw new UnauthorizedAccessException("FUSEマウントは読み取り専用です。");
        await RunMutationAsync(handle, file => file.WriteAsync(buffer, offset, ct).AsTask(), ct);
    }

    public async Task FlushAsync(ulong handle, CancellationToken ct = default)
        => await RunMutationAsync(handle, file => file.FlushAsync(ct), ct);

    public Task FsyncAsync(ulong handle, CancellationToken ct = default)
        => FlushAsync(handle, ct);

    public async Task TruncateAsync(ulong handle, long length, CancellationToken ct = default)
    {
        if (_options.ReadOnly) throw new UnauthorizedAccessException("FUSEマウントは読み取り専用です。");
        await RunMutationAsync(handle, file => file.SetLengthAsync(length, ct).AsTask(), ct);
    }

    public async Task ReleaseAsync(ulong handle)
    {
        if (!_handles.TryRemove(handle, out FuseHandle? open)) return;
        try { await open.File.CloseAsync(flush: _options.CommitOnRelease); }
        finally
        {
            if (open.PinnedPath is { } path)
            {
                lock (_snapshotLock)
                {
                    if (--_snapshots[path].References == 0) _snapshots.Remove(path);
                }
            }
        }
    }

    public async Task MkdirAsync(string path, CancellationToken ct = default)
    {
        EnsureWritable();
        await _fileSystem.CreateDirectoryAsync(path, ct);
    }

    public async Task UnlinkAsync(string path, CancellationToken ct = default)
    {
        EnsureWritable();
        E2eeFileSystemEntry? entry = await _fileSystem.GetEntryAsync(path, ct);
        if (entry?.IsDirectory == true) throw new IOException("フォルダはunlinkできません。");
        await _fileSystem.DeleteAsync(path, ct);
    }

    public async Task RmdirAsync(string path, CancellationToken ct = default)
    {
        EnsureWritable();
        E2eeFileSystemEntry? entry = await _fileSystem.GetEntryAsync(path, ct);
        if (entry?.IsDirectory != true) throw new DirectoryNotFoundException(path);
        await _fileSystem.DeleteAsync(path, ct);
    }

    public async Task RenameAsync(string sourcePath, string destinationPath, bool replace,
        CancellationToken ct = default)
    {
        EnsureWritable();
        await _fileSystem.MoveAsync(sourcePath, destinationPath, replace, ct);
    }

    public async Task<IE2eeFileLock> LockAsync(ulong handle, long offset, long length,
        bool exclusive, CancellationToken ct = default)
        => await _fileSystem.LockAsync(GetHandle(handle).File, offset, length, exclusive, ct);

    public async Task MountAsync(IE2eeFuseMountHost host, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(host);
        ThrowIfDisposed();
        ValidateMountOptions(_options);
        await host.MountAsync(this, _options, ct);
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        foreach (ulong handle in _handles.Keys.ToArray()) await ReleaseAsync(handle);
    }

    private string? GetPinnedKey(string path)
        => _options.PinOpenFileVersions ? E2eeFileSystem.NormalizePath(path, _fileSystem.Options) : null;

    private static E2eeConflictException OpenVersionConflict(Exception? inner = null)
        => new("This file changed on the server. Close existing handles before reopening.", inner);

    private E2eeFuseStat? FindPinnedStat(string? path)
    {
        if (path is null) return null;
        lock (_snapshotLock)
            return _snapshots.TryGetValue(path, out var version) ? ToStat(version.Entry) : null;
    }

    private bool TryPin(E2eeFileSystemEntry entry, long generation)
    {
        lock (_snapshotLock)
        {
            if (!_snapshots.TryGetValue(entry.Path, out var existing))
            {
                _snapshots.Add(entry.Path, new PinnedVersion(entry, generation));
                return true;
            }
            if (existing.Entry.Id != entry.Id || existing.Generation != generation
                || existing.Entry.Length != entry.Length || existing.Entry.ModifiedAt != entry.ModifiedAt)
                return false;
            existing.References++;
            return true;
        }
    }

    private FuseHandle GetHandle(ulong id)
        => _handles.TryGetValue(id, out FuseHandle? handle)
            ? handle : throw new IOException("FUSEファイルハンドルが無効です。");

    private void EnsureWritable()
    {
        ThrowIfDisposed();
        if (_options.ReadOnly) throw new UnauthorizedAccessException("FUSEマウントは読み取り専用です。");
    }

    private void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(_disposed != 0, this);

    private static E2eeFuseStat ToStat(E2eeFileSystemEntry entry)
        => new(entry.Path, entry.IsDirectory, entry.Length, entry.CreatedAt, entry.ModifiedAt,
            entry.IsDirectory ? 0x41EDu : 0x81A4u);

    private static void ValidateMountOptions(E2eeFuseMountOptions options)
    {
        if (string.IsNullOrWhiteSpace(options.MountPoint) || !Path.IsPathRooted(options.MountPoint))
            throw new ArgumentException("FUSEマウントポイントは絶対パスで指定してください。", nameof(options));
        if (options.PinOpenFileVersions && !options.ReadOnly)
            throw new ArgumentException("Open-file version pinning requires a read-only mount.", nameof(options));
        if (options.Platform is not (E2eeFusePlatform.LinuxFuse3 or E2eeFusePlatform.MacFuse))
            throw new PlatformNotSupportedException("The ordinary FUSE adapter does not support Dokan.");
        if (options.Platform == E2eeFusePlatform.LinuxFuse3 && !OperatingSystem.IsLinux())
            throw new PlatformNotSupportedException("Linux FUSE3マウントはLinux上で実行してください。");
        if (options.Platform == E2eeFusePlatform.MacFuse && !OperatingSystem.IsMacOS())
            throw new PlatformNotSupportedException("macFUSEマウントはmacOS上で実行してください。");
        // allow_otherは、ホスト側でfusermountのuser_allow_other設定まで確認したうえで
        // 明示的に渡す。既定値falseのままでは他ユーザーへ平文を公開しない。
    }

    private async Task RunMutationAsync(ulong id, Func<E2eeFileHandle, Task> operation, CancellationToken ct)
    {
        var handle = GetHandle(id);
        if (_options.CommitOnRelease)
        {
            await operation(handle.File);
            return;
        }
        await handle.Mutations.WaitAsync(ct);
        try
        {
            if (handle.Failed)
                throw new IOException("Previous FUSE write or flush failed. Close and reopen the file before retrying.");
            try { await operation(handle.File); }
            catch { handle.Failed = true; throw; }
        }
        finally { handle.Mutations.Release(); }
    }

    private sealed record FuseHandle(E2eeFileHandle File, string? PinnedPath)
    {
        public SemaphoreSlim Mutations { get; } = new(1, 1);
        public bool Failed { get; set; }
    }

    private sealed class PinnedVersion(E2eeFileSystemEntry entry, long generation)
    {
        public E2eeFileSystemEntry Entry { get; } = entry;
        public long Generation { get; } = generation;
        public int References { get; set; } = 1;
    }
}

/// <summary>
/// FUSE3またはmacFUSEのネイティブランタイムとの境界。
/// プラットフォーム側のホストは、受け取った各操作をE2eeFuseAdapterへ転送する。
/// </summary>
public interface IE2eeFuseMountHost
{
    Task MountAsync(E2eeFuseAdapter adapter, E2eeFuseMountOptions options, CancellationToken ct);
    Task UnmountAsync(CancellationToken ct);
}
