using System.Collections.Concurrent;

namespace CistaNAS.FileSystem.Fuse;

public enum E2eeFusePlatform
{
    LinuxFuse3,
    MacFuse,
}

/// <summary>FUSE層へ渡すマウントポリシー。allow_otherは明示指定時だけ許可する。</summary>
public sealed record E2eeFuseMountOptions
{
    public required string MountPoint { get; init; }
    public E2eeFusePlatform Platform { get; init; } = E2eeFusePlatform.LinuxFuse3;
    public bool AllowOther { get; init; }
    public bool ReadOnly { get; init; }
    public bool Foreground { get; init; } = true;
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
public sealed class E2eeFuseAdapter : IAsyncDisposable
{
    private readonly E2eeFileSystem _fileSystem;
    private readonly E2eeFuseMountOptions _options;
    private readonly ConcurrentDictionary<ulong, FuseHandle> _handles = new();
    private long _nextHandle;
    private int _disposed;

    public E2eeFuseAdapter(E2eeFileSystem fileSystem, E2eeFuseMountOptions options)
    {
        _fileSystem = fileSystem ?? throw new ArgumentNullException(nameof(fileSystem));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        ValidateMountOptions(_options);
    }

    public E2eeFuseMountOptions Options => _options;

    public async Task<E2eeFuseStat> GetAttrAsync(string path, CancellationToken ct = default)
    {
        ThrowIfDisposed();
        E2eeFileSystemEntry? entry = await _fileSystem.GetEntryAsync(path, ct);
        if (entry is null) throw new FileNotFoundException("エントリが見つかりません。", path);
        return ToStat(entry);
    }

    internal E2eeFuseStat GetOpenFileAttr(ulong handle)
    {
        ThrowIfDisposed();
        return ToStat(GetHandle(handle).File.GetReadSnapshot());
    }

    public async Task<IReadOnlyList<E2eeFuseDirectoryEntry>> ReadDirAsync(
        string path, CancellationToken ct = default)
    {
        ThrowIfDisposed();
        return (await _fileSystem.ListDirectoryAsync(path, ct))
            .Select(entry => new E2eeFuseDirectoryEntry(entry.Name, entry.IsDirectory, entry.Length,
                entry.CreatedAt, entry.ModifiedAt))
            .ToArray();
    }

    public async Task<ulong> OpenAsync(string path, bool write, bool create, bool truncate,
        CancellationToken ct = default)
    {
        ThrowIfDisposed();
        if (_options.ReadOnly && (write || create || truncate)) throw new UnauthorizedAccessException("FUSEマウントは読み取り専用です。");
        E2eeOpenDisposition disposition = create
            ? (truncate ? E2eeOpenDisposition.CreateAlways : E2eeOpenDisposition.OpenOrCreate)
            : (truncate ? E2eeOpenDisposition.Truncate : E2eeOpenDisposition.Open);
        E2eeFileHandle handle = await _fileSystem.OpenFileAsync(path,
            write ? E2eeFileAccess.ReadWrite : E2eeFileAccess.Read, disposition, ct);
        ulong id = unchecked((ulong)Interlocked.Increment(ref _nextHandle));
        _handles[id] = new FuseHandle(handle);
        return id;
    }

    public async Task<int> ReadAsync(ulong handle, Memory<byte> buffer, long offset,
        CancellationToken ct = default)
        => await GetHandle(handle).File.ReadAsync(buffer, offset, ct);

    public async Task WriteAsync(ulong handle, ReadOnlyMemory<byte> buffer, long offset,
        CancellationToken ct = default)
    {
        if (_options.ReadOnly) throw new UnauthorizedAccessException("FUSEマウントは読み取り専用です。");
        await GetHandle(handle).File.WriteAsync(buffer, offset, ct);
    }

    public async Task FlushAsync(ulong handle, CancellationToken ct = default)
        => await GetHandle(handle).File.FlushAsync(ct);

    public Task FsyncAsync(ulong handle, CancellationToken ct = default)
        => FlushAsync(handle, ct);

    public async Task TruncateAsync(ulong handle, long length, CancellationToken ct = default)
    {
        if (_options.ReadOnly) throw new UnauthorizedAccessException("FUSEマウントは読み取り専用です。");
        await GetHandle(handle).File.SetLengthAsync(length, ct);
    }

    public async Task ReleaseAsync(ulong handle)
    {
        if (!_handles.TryRemove(handle, out FuseHandle? open)) return;
        await open.DisposeAsync();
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
        if (options.Platform == E2eeFusePlatform.LinuxFuse3 && !OperatingSystem.IsLinux())
            throw new PlatformNotSupportedException("Linux FUSE3マウントはLinux上で実行してください。");
        if (options.Platform == E2eeFusePlatform.MacFuse && !OperatingSystem.IsMacOS())
            throw new PlatformNotSupportedException("macFUSEマウントはmacOS上で実行してください。");
        // allow_otherは、ホスト側でfusermountのuser_allow_other設定まで確認したうえで
        // 明示的に渡す。既定値falseのままでは他ユーザーへ平文を公開しない。
    }

    private sealed class FuseHandle(E2eeFileHandle file) : IAsyncDisposable
    {
        public E2eeFileHandle File { get; } = file;
        public ValueTask DisposeAsync() => File.DisposeAsync();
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
