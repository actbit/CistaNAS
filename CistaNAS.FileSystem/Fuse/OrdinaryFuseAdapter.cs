using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using CistaNAS.Client.Api;

namespace CistaNAS.FileSystem.Fuse;

internal sealed class OrdinaryFuseLimitException() : IOException("The ordinary FUSE writable RAM limit was reached.");

/// <summary>Bounded RAM-only ordinary writes with strong, atomic replacement.</summary>
public sealed class OrdinaryFuseAdapter : ILinuxFuseBackend, IAsyncDisposable
{
    internal const int WritableBytes = 8 * 1024 * 1024;
    internal const int MaxNameUtf8Bytes = 255;
    private const int WritableHandles = 8;
    internal static readonly TimeSpan BrowseLifetime = TimeSpan.FromMilliseconds(500);
    private const int BrowseEntryLimit = 1024;
    private const int BrowseNameCharacterLimit = 128 * 1024;

    private readonly CistaNasApiClient _api;
    private readonly string _volume;
    private readonly ConcurrentDictionary<ulong, Handle> _handles = new();
    private readonly SemaphoreSlim _writableSlots = new(WritableHandles);
    private readonly TimeProvider _clock;
    private readonly object _browseState = new();
    private BrowseSnapshot? _browseSnapshot;
    private BrowseFetch? _browseInFlight;
    private long _browseEpoch;
    private long _next;
    private volatile bool _disposed;

    public OrdinaryFuseAdapter(CistaNasApiClient api, string volume, string mountPoint)
        : this(api, volume, mountPoint, TimeProvider.System) { }

    internal OrdinaryFuseAdapter(CistaNasApiClient api, string volume, string mountPoint, TimeProvider clock)
    {
        _clock = clock;
        _api = api;
        _volume = volume;
        Options = new() { MountPoint = mountPoint, CommitOnRelease = false };
    }

    public E2eeFuseMountOptions Options { get; }

    public async Task<E2eeFuseStat> GetAttrAsync(string path, CancellationToken ct = default)
    {
        path = Normalize(path);
        if (path.Length == 0) return DirectoryStat(path);
        var entries = await GetBrowseEntriesAsync(ct);
        var file = entries.FirstOrDefault(f => string.Equals(f.Name, path, StringComparison.Ordinal));
        return file is not null ? FileStat(path, file.Length, file.CreatedAt, file.ModifiedAt)
            : entries.Any(f => f.Name.StartsWith(path + "/", StringComparison.Ordinal)) ? DirectoryStat(path)
            : throw new FileNotFoundException(path);
    }

    E2eeFuseStat ILinuxFuseBackend.GetOpenFileAttr(ulong handle)
    {
        var file = Find(handle);
        return FileStat(file.Path, Interlocked.Read(ref file.Length), file.CreatedAt, file.ModifiedAt);
    }

    public async Task<IReadOnlyList<E2eeFuseDirectoryEntry>> ReadDirAsync(string path, CancellationToken ct = default)
    {
        path = Normalize(path);
        string prefix = path.Length == 0 ? "" : path + "/";
        var entries = await GetBrowseEntriesAsync(ct);
        var result = new Dictionary<string, E2eeFuseDirectoryEntry>(StringComparer.Ordinal);
        foreach (var entry in entries)
        {
            if (!entry.Name.StartsWith(prefix, StringComparison.Ordinal)) continue;
            string child = entry.Name[prefix.Length..];
            int nextSlash = child.IndexOf('/');
            if (nextSlash >= 0)
            {
                string name = child[..nextSlash];
                result.TryAdd(name, new(name, true, 0, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch));
            }
            else if (child.Length > 0)
                result[child] = new(child, false, entry.Length, entry.CreatedAt, entry.ModifiedAt);
        }
        if (path.Length != 0 && result.Count == 0) throw new DirectoryNotFoundException(path);
        return result.Values.OrderBy(entry => entry.Name, StringComparer.Ordinal).ToArray();
    }

    // Only stat/readdir use this snapshot; Open must consult the server for entry identity.
    private async Task<IReadOnlyList<FileMetadata>> GetBrowseEntriesAsync(CancellationToken ct)
    {
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            BrowseFetch fetch;
            bool start;
            bool canShare;
            lock (_browseState)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                long now = _clock.GetTimestamp();
                if (_browseSnapshot is { } snapshot
                    && _clock.GetElapsedTime(snapshot.Started, now) < BrowseLifetime)
                    return snapshot.Entries;
                _browseSnapshot = null;
                start = _browseInFlight is null;
                fetch = _browseInFlight ??= new BrowseFetch(now, _browseEpoch);
                canShare = fetch.Epoch == _browseEpoch
                    && _clock.GetElapsedTime(fetch.Started, now) < BrowseLifetime;
            }

            if (start)
                _ = FetchBrowseEntriesAsync(fetch);

            if (canShare)
                return await fetch.Completion.Task.WaitAsync(ct).ConfigureAwait(false);

            // Don't use a response started before our write, but keep at most
            // one listing request in flight even while writes invalidate it.
            await ((Task)fetch.Completion.Task).WaitAsync(ct)
                .ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    private async Task FetchBrowseEntriesAsync(BrowseFetch fetch)
    {
        try
        {
            // The shared request uses the HttpClient timeout. Individual
            // callers can cancel their wait without cancelling other readers.
            var entries = await CistaNasApiClientFiles.ListFilesAsync(_api, _volume).ConfigureAwait(false);
            if (entries.Count <= BrowseEntryLimit && entries.Sum(entry => (long)entry.Name.Length) <= BrowseNameCharacterLimit)
            {
                lock (_browseState)
                {
                    if (!_disposed && fetch.Epoch == _browseEpoch && _clock.GetElapsedTime(fetch.Started) < BrowseLifetime)
                        _browseSnapshot = new(fetch.Started, entries);
                }
            }
            lock (_browseState)
            {
                _browseInFlight = null;
                fetch.Completion.TrySetResult(entries);
            }
        }
        catch (Exception ex)
        {
            lock (_browseState)
            {
                _browseInFlight = null;
                fetch.Completion.TrySetException(ex);
                // All callers may have cancelled their waits.
                _ = fetch.Completion.Task.Exception;
            }
        }
    }

    private sealed class BrowseFetch(long started, long epoch)
    {
        public readonly long Started = started;
        public readonly long Epoch = epoch;
        public readonly TaskCompletionSource<IReadOnlyList<FileMetadata>> Completion =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    private void InvalidateBrowseEntries()
    {
        lock (_browseState)
        {
            ++_browseEpoch;
            _browseSnapshot = null;
        }
    }

    private sealed record BrowseSnapshot(long Started, IReadOnlyList<FileMetadata> Entries);

    public async Task<ulong> OpenAsync(string path, bool write, bool create, bool truncate,
        CancellationToken ct = default, bool exclusive = false)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        path = Normalize(path);
        if (path.Length == 0) throw new E2eePathIsDirectoryException();
        if (create || truncate) write = true;
        var entries = await CistaNasApiClientFiles.ListFilesAsync(_api, _volume, ct);
        var entry = entries.Find(f => string.Equals(f.Name, path, StringComparison.Ordinal));
        if (entry is not null && exclusive) throw new E2eeFileExistsException();
        if (entry is null && entries.Any(f => f.Name.StartsWith(path + "/", StringComparison.Ordinal)))
            throw new E2eePathIsDirectoryException();
        if (entry is null && !create) throw new FileNotFoundException(path);
        int slash = path.LastIndexOf('/');
        // Linux FUSE advertises a byte limit. Do not make existing legacy names
        // inaccessible, but reject a new overlong component before allocating a handle.
        if (entry is null && Encoding.UTF8.GetByteCount(path.AsSpan(slash + 1)) > MaxNameUtf8Bytes)
            throw new PathTooLongException("A new FUSE filename cannot exceed 255 UTF-8 bytes.");
        if (entry is null && slash >= 0 && !entries.Any(f => f.Name.StartsWith(path[..(slash + 1)], StringComparison.Ordinal)))
            throw new DirectoryNotFoundException(path[..slash]);
        if (write && !truncate && entry?.Length > WritableBytes) throw new OrdinaryFuseLimitException();
        if (write && !_writableSlots.Wait(0)) throw new OrdinaryFuseLimitException();

        byte[]? data = null;
        try
        {
            if (write) data = new byte[WritableBytes];
            Memory<byte>? payload = write && !truncate && entry is not null ? data!.AsMemory(0, checked((int)entry.Length)) : (Memory<byte>?)null;
            FileRangeVersion? version = entry is null ? null : await _api.OpenOrdinaryVersionAsync(_volume, entry, payload, ct);
            if (write && entry is not null && (entry.EntryId is null || entry.EntryId == Guid.Empty))
                throw new IOException("Ordinary file identity is missing.");
            var file = new Handle(path, entry, version, data, truncate);
            ulong id = unchecked((ulong)Interlocked.Increment(ref _next));
            if (!_handles.TryAdd(id, file)) throw new IOException("Cannot allocate a writable file handle.");
            return id;
        }
        catch
        {
            if (data is not null) CryptographicOperations.ZeroMemory(data);
            if (write) _writableSlots.Release();
            throw;
        }
    }

    public async Task<int> ReadAsync(ulong handle, Memory<byte> buffer, long offset, CancellationToken ct = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        var file = Find(handle);
        await file.Gate.WaitAsync(ct);
        try
        {
            file.EnsureActive();
            int count = (int)Math.Min(buffer.Length, Math.Max(0, file.Length - offset));
            if (count == 0) return 0;
            if (file.Buffer is { } bytes)
                bytes.AsMemory(checked((int)offset), count).CopyTo(buffer);
            else
            {
                byte[] segment = await _api.DownloadFileRangeAsync(_volume, file.Path, offset, count,
                    ct, requireExactRange: true, version: file.Version);
                try { segment.AsMemory().CopyTo(buffer); }
                finally { CryptographicOperations.ZeroMemory(segment); }
            }
            return count;
        }
        finally { file.Gate.Release(); }
    }

    public Task WriteAsync(ulong id, ReadOnlyMemory<byte> input, long offset, CancellationToken ct = default)
        => ModifyAsync(id, ct, (file, data) =>
        {
            ArgumentOutOfRangeException.ThrowIfNegative(offset);
            if (input.IsEmpty) return;
            long end = checked(offset + input.Length);
            if (end > data.Length) throw new OrdinaryFuseLimitException();
            input.CopyTo(data.AsMemory(checked((int)offset)));
            Interlocked.Exchange(ref file.Length, Math.Max(file.Length, end));
            file.Dirty = true;
        });

    public Task TruncateAsync(ulong id, long length, CancellationToken ct = default)
        => ModifyAsync(id, ct, (file, data) =>
        {
            ArgumentOutOfRangeException.ThrowIfNegative(length);
            if (length > data.Length) throw new OrdinaryFuseLimitException();
            if (file.Length == length) return;
            if (length < file.Length) CryptographicOperations.ZeroMemory(data.AsSpan((int)length, (int)(file.Length - length)));
            Interlocked.Exchange(ref file.Length, length);
            file.Dirty = true;
        });

    private async Task ModifyAsync(ulong id, CancellationToken ct, Action<Handle, byte[]> change)
    {
        var file = Find(id);
        await file.Gate.WaitAsync(ct);
        try { file.EnsureActive(); change(file, file.Buffer ?? throw new UnauthorizedAccessException()); }
        catch { file.Failed = true; throw; }
        finally { file.Gate.Release(); }
    }

    public async Task FlushAsync(ulong id, CancellationToken ct = default)
    {
        var file = Find(id);
        await file.Gate.WaitAsync(ct);
        try
        {
            file.EnsureActive();
            if (!file.Dirty || file.Buffer is null) return;
            bool creating = file.Version is null;
            (FileMetadata Metadata, FileRangeVersion Version) saved;
            try
            {
                saved = await _api.PutOrdinaryFileAsync(_volume, file.Path,
                    file.Buffer.AsMemory(0, checked((int)file.Length)), file.Version, file.Id, ct);
            }
            catch (HttpRequestException e) when (e.StatusCode == HttpStatusCode.PreconditionFailed && creating)
            {
                throw new E2eeFileExistsException();
            }
            // Even an ambiguous response can hide a successful publication.
            finally { InvalidateBrowseEntries(); }
            var result = saved.Metadata;
            if (result.EntryId is null || result.EntryId == Guid.Empty
                || result.Length != file.Length || !string.Equals(result.Name, file.Path, StringComparison.Ordinal))
                throw new IOException("Cannot verify the result of the atomic save. Close and reopen the file.");
            file.Version = saved.Version;
            file.Id = result.EntryId;
            file.Dirty = false;
            file.ModifiedAt = result.ModifiedAt;
        }
        catch { file.Failed = true; throw; }
        finally { file.Gate.Release(); }
    }

    public Task FsyncAsync(ulong handle, CancellationToken ct = default) => FlushAsync(handle, ct);

    public async Task ReleaseAsync(ulong id)
    {
        if (!_handles.TryRemove(id, out var file)) return;
        await file.Gate.WaitAsync();
        try
        {
            file.Closed = true;
            if (file.Buffer is not null)
            {
                CryptographicOperations.ZeroMemory(file.Buffer);
                _writableSlots.Release();
            }
        }
        finally { file.Gate.Release(); }
    }

    public Task MkdirAsync(string path, CancellationToken ct = default) => throw new NotSupportedException();
    public Task RmdirAsync(string path, CancellationToken ct = default) => throw new NotSupportedException();
    public Task UnlinkAsync(string path, CancellationToken ct = default) => throw new NotSupportedException();
    public Task RenameAsync(string sourcePath, string destinationPath, bool replace, CancellationToken ct = default)
        => throw new NotSupportedException();

    public async ValueTask DisposeAsync()
    {
        _disposed = true;
        InvalidateBrowseEntries();
        foreach (var id in _handles.Keys) await ReleaseAsync(id);
    }

    private Handle Find(ulong id) => _handles.TryGetValue(id, out var file) ? file : throw new IOException("Invalid file handle.");

    private static string Normalize(string path)
    {
        string[] parts = path.Trim('/').Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Any(part => part is "." or ".." || part.Contains('\\') || part.Contains('\0') || part.Contains('%')))
            throw new ArgumentException("Invalid path segment.", nameof(path));
        return string.Join('/', parts);
    }

    private static E2eeFuseStat DirectoryStat(string path) => new(path, true, 0,
        DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch, Convert.ToUInt32("40700", 8));
    private static E2eeFuseStat FileStat(string path, long length, DateTimeOffset created, DateTimeOffset modified)
        => new(path, false, length, created, modified, Convert.ToUInt32("100600", 8));

    private sealed class Handle(string path, FileMetadata? entry, FileRangeVersion? version, byte[]? buffer, bool truncate)
    {
        public readonly string Path = path;
        public readonly SemaphoreSlim Gate = new(1, 1);
        public readonly byte[]? Buffer = buffer;
        public readonly DateTimeOffset CreatedAt = entry?.CreatedAt ?? DateTimeOffset.UtcNow;
        public DateTimeOffset ModifiedAt = entry?.ModifiedAt ?? DateTimeOffset.UtcNow;
        public long Length = truncate ? 0 : entry?.Length ?? 0;
        public FileRangeVersion? Version = version;
        public Guid? Id = entry?.EntryId;
        public bool Dirty = buffer is not null && (truncate || entry is null);
        public bool Failed;
        public bool Closed;
        public void EnsureActive()
        {
            if (Closed || Failed) throw new IOException("Close and reopen the file before retrying.");
        }
    }
}
