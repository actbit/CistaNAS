namespace CistaNAS.FileSystem.Fuse;

/// <summary>Platform-neutral file operations consumed by the Linux FUSE callbacks.</summary>
internal interface ILinuxFuseBackend
{
    E2eeFuseMountOptions Options { get; }
    Task<E2eeFuseStat> GetAttrAsync(string path, CancellationToken ct = default);
    E2eeFuseStat GetOpenFileAttr(ulong handle);
    Task<IReadOnlyList<E2eeFuseDirectoryEntry>> ReadDirAsync(string path, CancellationToken ct = default);
    Task<ulong> OpenAsync(string path, bool write, bool create, bool truncate,
        CancellationToken ct = default, bool exclusive = false);
    Task<int> ReadAsync(ulong handle, Memory<byte> buffer, long offset, CancellationToken ct = default);
    Task WriteAsync(ulong handle, ReadOnlyMemory<byte> buffer, long offset, CancellationToken ct = default);
    Task FlushAsync(ulong handle, CancellationToken ct = default);
    Task FsyncAsync(ulong handle, CancellationToken ct = default);
    Task TruncateAsync(ulong handle, long length, CancellationToken ct = default);
    Task ReleaseAsync(ulong handle);
    Task MkdirAsync(string path, CancellationToken ct = default);
    Task RmdirAsync(string path, CancellationToken ct = default);
    Task UnlinkAsync(string path, CancellationToken ct = default);
    Task RenameAsync(string sourcePath, string destinationPath, bool replace, CancellationToken ct = default);
}
