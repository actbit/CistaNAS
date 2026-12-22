namespace CistaNAS.FileSystem.Fuse;

/// <summary>Single-file Linux kernel test bridge. The caller supplies independently bound
/// handles and an authoritative committed snapshot. This is not a product path catalog.</summary>
internal sealed class V8FuseFixtureBackend : ILinuxFuseBackend, IAsyncDisposable
{
    private const string FileName = "fixture.bin";
    private readonly Func<(long Generation, long Length)?> _snapshot;
    private readonly Func<long, CancellationToken, Task<V8FuseWriteCoordinator>> _open;
    private readonly SemaphoreSlim _openGate = new(1, 1);
    private volatile OpenHandle? _active;
    private ulong _next;
    private bool _disposed;

    internal V8FuseFixtureBackend(string privateMountPath, Func<(long Generation, long Length)?> committedSnapshot,
        Func<long, CancellationToken, Task<V8FuseWriteCoordinator>> open)
    {
        if (!OperatingSystem.IsLinux() || !Path.IsPathFullyQualified(privateMountPath))
            throw new ArgumentException("A private Linux fixture mount is required.", nameof(privateMountPath));
        _snapshot = committedSnapshot ?? throw new ArgumentNullException(nameof(committedSnapshot));
        _open = open ?? throw new ArgumentNullException(nameof(open));
        Options = new() { MountPoint = privateMountPath, CommitOnRelease = false };
    }

    public E2eeFuseMountOptions Options { get; }
    internal bool HasActiveHandle => _active is not null;

    public Task<E2eeFuseStat> GetAttrAsync(string path, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        if (IsRoot(path)) return Task.FromResult(Stat("/", true, 0));
        if (!IsFile(path) || _snapshot() is not { } snapshot) throw new FileNotFoundException();
        return Task.FromResult(Stat("/" + FileName, false, snapshot.Length));
    }

    public E2eeFuseStat GetOpenFileAttr(ulong handle)
    {
        var value = Get(handle);
        return Stat("/" + FileName, false, value.File.GetLengthAsync().GetAwaiter().GetResult());
    }

    public Task<IReadOnlyList<E2eeFuseDirectoryEntry>> ReadDirAsync(string path, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        if (!IsRoot(path)) throw new DirectoryNotFoundException();
        IReadOnlyList<E2eeFuseDirectoryEntry> result = _snapshot() is { } snapshot
            ? [new(FileName, false, snapshot.Length, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch)] : [];
        return Task.FromResult(result);
    }

    public async Task<ulong> OpenAsync(string path, bool write, bool create, bool truncate,
        CancellationToken ct = default, bool exclusive = false)
    {
        await _openGate.WaitAsync(ct);
        try
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (IsRoot(path)) throw new E2eePathIsDirectoryException();
            if (!IsFile(path)) throw new FileNotFoundException();
            if (_active is not null) throw new E2eeConflictException("The fixture accepts one open file handle.");
            var existing = _snapshot();
            if (existing is null && !create) throw new FileNotFoundException();
            if (existing is not null && create && exclusive) throw new E2eeFileExistsException();
            if ((create || truncate) && !write) throw new UnauthorizedAccessException();
            var opened = await _open(existing?.Generation ?? 0, ct);
            try
            {
                if (truncate) await opened.SetLengthAsync(0, ct);
                ct.ThrowIfCancellationRequested();
                return (_active = new(++_next, write, opened)).Id;
            }
            catch { await opened.DisposeAsync(); throw; }
        }
        finally { _openGate.Release(); }
    }

    public Task<int> ReadAsync(ulong handle, Memory<byte> buffer, long offset, CancellationToken ct = default)
        => Get(handle).File.ReadAsync(buffer, offset, ct);

    public Task WriteAsync(ulong handle, ReadOnlyMemory<byte> buffer, long offset, CancellationToken ct = default)
        => Writable(handle).WriteAsync(buffer, offset, ct);

    public async Task FlushAsync(ulong handle, CancellationToken ct = default)
    {
        var open = Get(handle);
        if (open.Write) await open.File.FlushAsync(ct);
    }

    public Task FsyncAsync(ulong handle, CancellationToken ct = default) => FlushAsync(handle, ct);

    public Task TruncateAsync(ulong handle, long length, CancellationToken ct = default)
        => Writable(handle).SetLengthAsync(length, ct);

    public async Task ReleaseAsync(ulong handle)
    {
        await _openGate.WaitAsync();
        try
        {
            if (_active is not { } open || open.Id != handle) return;
            _active = null;
            await open.File.DisposeAsync();
        }
        finally { _openGate.Release(); }
    }

    public Task MkdirAsync(string path, CancellationToken ct = default) => throw new NotSupportedException();
    public Task RmdirAsync(string path, CancellationToken ct = default) => throw new NotSupportedException();
    public Task UnlinkAsync(string path, CancellationToken ct = default) => throw new NotSupportedException();
    public Task RenameAsync(string sourcePath, string destinationPath, bool replace, CancellationToken ct = default)
        => throw new NotSupportedException();

    public async ValueTask DisposeAsync()
    {
        await _openGate.WaitAsync();
        try
        {
            _disposed = true;
            if (_active is not { } open) return;
            _active = null;
            await open.File.DisposeAsync();
        }
        finally { _openGate.Release(); }
    }

    private OpenHandle Get(ulong handle)
        => _active is { } active && active.Id == handle ? active : throw new IOException("Unknown V8 fixture handle.");

    private V8FuseWriteCoordinator Writable(ulong handle)
        => Get(handle) is { Write: true } active ? active.File : throw new UnauthorizedAccessException();

    private static bool IsRoot(string path) => path is "/" or "";
    private static bool IsFile(string path) => path == "/" + FileName || path == FileName;
    private static E2eeFuseStat Stat(string path, bool directory, long length)
        => new(path, directory, length, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch, directory ? 0x41C0u : 0x8180u);
    private sealed record OpenHandle(ulong Id, bool Write, V8FuseWriteCoordinator File);
}
